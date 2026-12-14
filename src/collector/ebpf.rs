//! Event-based capture and silencing on Linux (§6.1, §10.3): eBPF on the
//! root cgroup.
//!
//! Three kinds of tiny programs, attached to the root cgroup:
//!
//! - **Packets** (cgroup-skb ingress and egress) add each packet's length to
//!   a per-socket counter keyed by the kernel's socket cookie. They give UDP
//!   and QUIC sockets the byte counts Linux doesn't keep, and short-lived
//!   flows their bytes. They also drop the packets of a silenced socket to
//!   or from a far-field peer (below), and those are not counted.
//! - **Flow records** note, per socket cookie *and peer*, who (pid, uid,
//!   command name, cgroup), which peer (address, port, protocol) and when:
//!   cgroup sock_addr hooks on `connect` (IPv4, IPv6) and UDP `sendmsg`,
//!   so an unconnected UDP socket gets a record for every peer it sends to;
//!   and a sock_ops program for TCP connections a local server accepts
//!   (owned by the listener on that port). Datagrams a UDP server only
//!   receives are not recorded: remote senders could otherwise fill the
//!   map. A flow that opens and closes between two samples is then still
//!   reported, once, with its bytes. The programs count their inserts, so
//!   records lost to the map's eviction are noticed rather than silently
//!   missing. The `connect` and `sendmsg` hooks first apply the guard: a
//!   refused call fails with `EPERM`, gets an attempt record instead of a
//!   flow record, and sends nothing.
//! - **The guard** (in the packet and `connect`/`sendmsg` programs) finds
//!   the owner's rule (by process, cgroup or socket cookie, in maps
//!   farfieldd keeps up to date) and the destination's zone (an LPM trie of
//!   near, loopback and blocked ranges), and refuses exactly what
//!   [`decide`] refuses. With empty maps it refuses nothing.
//!
//! The collector matches the records and counters to sock_diag, which
//! reports the same cookie. The programs read the packet length, socket
//! cookies and fields, and the call's destination, never a byte of the
//! packet (P3). The bytecode is assembled here, instruction by instruction,
//! so no BPF toolchain is needed to build farfield; the tests run it on a
//! small interpreter against [`decide`]. The attachments are BPF links:
//! they go away with farfieldd, even if it crashes, and so does every rule.
//!
//! Needs Linux 5.7 or newer (5.11 or newer for map memory without
//! RLIMIT_MEMLOCK), cgroup v2, and CAP_BPF with CAP_NET_ADMIN; farfieldd's
//! `--ebpf` turns it on. Counted bytes are IP packet lengths, headers
//! included, since attachment; a socket's bytes aren't split by peer.

/// Sockets kept in each map; least recently used ones are evicted first.
pub const MAX_SOCKETS: u32 = 65_536;
/// Counter value: bytes in, then bytes out (u64 each).
pub const VALUE_SIZE: u32 = 16;
/// Flow record value, see [`FlowRecord::parse`].
pub const FLOW_SIZE: u32 = 64;

// ------------------------------------------------------------------ guard

/// Destination flags in the LPM trie. An address without an entry is far.
pub const NEAR: u32 = 1;
/// Loopback and unspecified addresses: never refused for a silence, even
/// one with `lan`.
pub const LOOPBACK: u32 = 2;
/// A blocked destination (`b`, §8.3): refused for every owner.
pub const BLOCKED: u32 = 4;
/// Owner value: the rule's slot (attempts name it), and whether the rule
/// also covers the near field (`silence --lan`).
pub const SLOT_MASK: u32 = 0x00ff_ffff;
pub const LAN: u32 = 1 << 30;
/// The slot of attempts refused because of a blocked destination.
pub const BLOCK_SLOT: u32 = 0;
/// LPM key: prefix length, then 16 address bytes (IPv4 as IPv4-mapped).
pub const LPM_KEY_SIZE: u32 = 20;
pub const ATTEMPT_KEY_SIZE: u32 = 32;
/// Owners (processes, cgroups, sockets) a rule set can tag.
pub const MAX_OWNERS: u32 = 65_536;
pub const MAX_DESTS: u32 = 8_192;
pub const MAX_ATTEMPTS: u32 = 4_096;

/// Whether the guard refuses a call or packet: `owner` is the owner's
/// value (0 = no rule), `flags` the destination's. The reference the
/// programs are tested against.
pub fn decide(owner: u32, flags: u32) -> bool {
    if flags & BLOCKED != 0 {
        return true;
    }
    if owner == 0 || flags & LOOPBACK != 0 {
        return false;
    }
    if flags & NEAR == 0 {
        return true;
    }
    owner & LAN != 0
}

/// One refused call, as the guard recorded it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttemptRecord {
    pub slot: u32,
    pub tgid: u32,
    pub protocol: u8,
    pub remote: std::net::SocketAddr,
}

impl AttemptRecord {
    pub fn parse(k: &[u8]) -> Option<Self> {
        if k.len() < ATTEMPT_KEY_SIZE as usize {
            return None;
        }
        let ip = std::net::Ipv6Addr::from(<[u8; 16]>::try_from(&k[16..32]).ok()?).to_canonical();
        Some(AttemptRecord {
            slot: u32::from_ne_bytes(k[0..4].try_into().ok()?),
            tgid: u32::from_ne_bytes(k[4..8].try_into().ok()?),
            protocol: k[9],
            remote: std::net::SocketAddr::new(ip, u16::from_be_bytes([k[10], k[11]])),
        })
    }
}

/// An LPM-trie key for a network (IPv4 as IPv4-mapped IPv6).
pub fn lpm_key(prefix: u32, addr: [u8; 16]) -> [u8; LPM_KEY_SIZE as usize] {
    let mut k = [0u8; LPM_KEY_SIZE as usize];
    k[..4].copy_from_slice(&prefix.to_ne_bytes());
    k[4..].copy_from_slice(&addr);
    k
}

/// The maps the guard reads, by fd.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GuardFds {
    /// tgid (u32) → owner value
    pub tgids: i32,
    /// cgroup v2 id (u64) → owner value
    pub cgroups: i32,
    /// socket cookie (u64) → owner value
    pub cookies: i32,
    /// LPM trie → destination flags
    pub dests: i32,
    /// [0]: some destination is blocked, so every socket's packets are
    /// checked, not only those of owners with a rule.
    pub config: i32,
    /// attempt key → count (LRU)
    pub attempts: i32,
}

// ------------------------------------------------------------------ asm

/// One `struct bpf_insn`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Insn {
    pub code: u8,
    pub dst: u8,
    pub src: u8,
    pub off: i16,
    pub imm: i32,
}

impl Insn {
    const fn new(code: u8, dst: u8, src: u8, off: i16, imm: i32) -> Self {
        Insn { code, dst, src, off, imm }
    }

    /// The kernel's encoding (registers packed by the host's bit order).
    pub fn encode(self) -> [u8; 8] {
        let regs = if cfg!(target_endian = "little") { (self.src << 4) | (self.dst & 0xf) } else { (self.dst << 4) | (self.src & 0xf) };
        let mut b = [0u8; 8];
        b[0] = self.code;
        b[1] = regs;
        b[2..4].copy_from_slice(&self.off.to_ne_bytes());
        b[4..8].copy_from_slice(&self.imm.to_ne_bytes());
        b
    }
}

// Opcodes (include/uapi/linux/bpf.h, bpf_common.h).
const MOV64_REG: u8 = 0xbf;
const MOV64_IMM: u8 = 0xb7;
const ADD64_IMM: u8 = 0x07;
const AND64_IMM: u8 = 0x57;
const RSH64_IMM: u8 = 0x77;
const LDX_W: u8 = 0x61;
const STX_DW: u8 = 0x7b;
const STX_W: u8 = 0x63;
const STX_H: u8 = 0x6b;
const STX_B: u8 = 0x73;
const ST_DW: u8 = 0x7a;
const ST_W: u8 = 0x62;
const ST_B: u8 = 0x72;
/// `lock *(u64 *)(dst + off) += src` (BPF_XADD; BPF_ATOMIC with BPF_ADD).
const ATOMIC_ADD_DW: u8 = 0xdb;
const LD_IMM64: u8 = 0x18;
const JEQ_IMM: u8 = 0x15;
const JNE_IMM: u8 = 0x55;
/// `if dst & imm goto`
const JSET_IMM: u8 = 0x45;
const JA: u8 = 0x05;
const CALL: u8 = 0x85;
const EXIT: u8 = 0x95;
const PSEUDO_MAP_FD: u8 = 1;

const FN_MAP_LOOKUP_ELEM: i32 = 1;
const FN_MAP_UPDATE_ELEM: i32 = 2;
const FN_KTIME_GET_NS: i32 = 5;
const FN_GET_CURRENT_PID_TGID: i32 = 14;
const FN_GET_CURRENT_UID_GID: i32 = 15;
const FN_GET_CURRENT_COMM: i32 = 16;
const FN_GET_SOCKET_COOKIE: i32 = 46;
const FN_SKB_CGROUP_ID: i32 = 79;
const FN_GET_CURRENT_CGROUP_ID: i32 = 80;
const BPF_ANY: i32 = 0;
const BPF_NOEXIST: i32 = 1;

pub const R0: u8 = 0;
const R1: u8 = 1;
const R2: u8 = 2;
const R3: u8 = 3;
const R4: u8 = 4;
const R6: u8 = 6;
const R7: u8 = 7;
const R8: u8 = 8;
const R9: u8 = 9;
const R10: u8 = 10;

/// The bytes `00 00 ff ff`, as a stored u32: the third word of an
/// IPv4-mapped IPv6 address.
const MAPPED_WORD: i32 = i32::from_ne_bytes([0, 0, 0xff, 0xff]);

/// A tiny assembler with forward labels.
struct Asm {
    p: Vec<Insn>,
    /// (instruction index, label)
    fixups: Vec<(usize, &'static str)>,
    labels: Vec<(&'static str, usize)>,
}

impl Asm {
    fn new() -> Self {
        Asm { p: Vec::new(), fixups: Vec::new(), labels: Vec::new() }
    }
    fn i(&mut self, i: Insn) -> &mut Self {
        self.p.push(i);
        self
    }
    fn jump(&mut self, code: u8, dst: u8, imm: i32, label: &'static str) -> &mut Self {
        self.fixups.push((self.p.len(), label));
        self.i(Insn::new(code, dst, 0, 0, imm))
    }
    fn label(&mut self, l: &'static str) -> &mut Self {
        assert!(!self.labels.iter().any(|(n, _)| *n == l), "label {l} defined twice");
        self.labels.push((l, self.p.len()));
        self
    }
    fn map(&mut self, dst: u8, fd: i32) -> &mut Self {
        self.i(Insn::new(LD_IMM64, dst, PSEUDO_MAP_FD, 0, fd)).i(Insn::new(0, 0, 0, 0, 0))
    }
    /// `r0 = map_lookup_elem(map, r10 + key)`
    fn lookup(&mut self, fd: i32, key: i16) -> &mut Self {
        self.map(R1, fd).i(Insn::new(MOV64_REG, R2, R10, 0, 0)).i(Insn::new(ADD64_IMM, R2, 0, 0, key as i32)).i(Insn::new(CALL, 0, 0, 0, FN_MAP_LOOKUP_ELEM))
    }
    /// `r0 = map_update_elem(map, r10 + key, r10 + value, flags)`
    fn update(&mut self, fd: i32, key: i16, value: i16, flags: i32) -> &mut Self {
        self.map(R1, fd)
            .i(Insn::new(MOV64_REG, R2, R10, 0, 0))
            .i(Insn::new(ADD64_IMM, R2, 0, 0, key as i32))
            .i(Insn::new(MOV64_REG, R3, R10, 0, 0))
            .i(Insn::new(ADD64_IMM, R3, 0, 0, value as i32))
            .i(Insn::new(MOV64_IMM, R4, 0, 0, flags))
            .i(Insn::new(CALL, 0, 0, 0, FN_MAP_UPDATE_ELEM))
    }
    fn finish(mut self) -> Vec<Insn> {
        for (at, l) in &self.fixups {
            let to = self.labels.iter().find(|(n, _)| n == l).map(|(_, i)| *i).expect("label defined");
            assert!(to > *at, "jumps go forward");
            self.p[*at].off = (to - at - 1) as i16;
        }
        self.p
    }
}

/// The guard's lookups and decision, shared by both kinds of program. On
/// entry r7 holds the owner value (0 = none) and the LPM key is on the
/// stack at `lpm`; on exit r8 holds the destination flags and control is
/// at `blocked`, `deny` or `allow`, as [`decide`] says.
fn guard_tail(a: &mut Asm, dests: i32, lpm: i16, blocked: &'static str, deny: &'static str, allow: &'static str) {
    a.lookup(dests, lpm)
        .i(Insn::new(MOV64_IMM, R8, 0, 0, 0))
        .jump(JEQ_IMM, R0, 0, "g_flags")
        .i(Insn::new(LDX_W, R8, R0, 0, 0))
        .label("g_flags")
        .jump(JSET_IMM, R8, BLOCKED as i32, blocked)
        .jump(JEQ_IMM, R7, 0, allow)
        .jump(JSET_IMM, R8, LOOPBACK as i32, allow)
        .jump(JSET_IMM, R8, NEAR as i32, "g_near")
        .jump(JA, 0, 0, deny)
        .label("g_near")
        .jump(JSET_IMM, R7, LAN as i32, deny)
        .jump(JA, 0, 0, allow);
}

/// An IPv4 address from the context at `ctx_off`, as an IPv4-mapped LPM
/// key at `lpm` (prefix length 128).
fn lpm_key_v4(a: &mut Asm, lpm: i16, ctx_off: i16) {
    a.i(Insn::new(ST_W, R10, 0, lpm, 128))
        .i(Insn::new(ST_W, R10, 0, lpm + 4, 0))
        .i(Insn::new(ST_W, R10, 0, lpm + 8, 0))
        .i(Insn::new(ST_W, R10, 0, lpm + 12, MAPPED_WORD))
        .i(Insn::new(LDX_W, R1, R6, ctx_off, 0))
        .i(Insn::new(STX_W, R10, R1, lpm + 16, 0));
}

/// An IPv6 address from the context at `ctx_off` (four words), as an LPM
/// key at `lpm`.
fn lpm_key_v6(a: &mut Asm, lpm: i16, ctx_off: i16) {
    a.i(Insn::new(ST_W, R10, 0, lpm, 128));
    for w in 0..4 {
        a.i(Insn::new(LDX_W, R1, R6, ctx_off + 4 * w, 0)).i(Insn::new(STX_W, R10, R1, lpm + 4 + 4 * w, 0));
    }
}

// ---------------------------------------------------------------- packets

// `struct __sk_buff` offsets.
const SKB_LEN: i16 = 0;
const SKB_FAMILY: i16 = 88;
const SKB_REMOTE_IP4: i16 = 92;
const SKB_REMOTE_IP6: i16 = 100;
// Stack of the packet program.
const KEY: i16 = -8;
const VALUE: i16 = -24;
const S_OKEY: i16 = -32;
const S_LPM: i16 = -56;
const S_CFG: i16 = -60;

/// The packet program for one direction. `egress` picks the half of the
/// counter it adds to; `skb_cgroup` whether it may ask for the socket's
/// cgroup (else owners are matched by socket cookie only).
///
/// ```text
///  cookie = get_socket_cookie(skb)           no socket: pass
///  owner  = cookies[cookie] ?: cgroups[skb_cgroup_id(skb)] ?: 0
///  if !owner && !config[0]: count            (the common case: no lookup)
///  flags  = dests[peer]
///  if decide(owner, flags): drop             (r0 = 0, not counted)
///  count: counters[cookie][half] += skb->len (insert if new)
///  pass:  r0 = 1
/// ```
pub fn skb_program(counters: i32, g: GuardFds, egress: bool, skb_cgroup: bool) -> Vec<Insn> {
    let half: i16 = if egress { 8 } else { 0 };
    let mut a = Asm::new();
    a.i(Insn::new(MOV64_REG, R6, R1, 0, 0))
        .i(Insn::new(CALL, 0, 0, 0, FN_GET_SOCKET_COOKIE))
        .jump(JEQ_IMM, R0, 0, "pass")
        .i(Insn::new(STX_DW, R10, R0, KEY, 0))
        .i(Insn::new(MOV64_IMM, R7, 0, 0, 0))
        .lookup(g.cookies, KEY)
        .jump(JEQ_IMM, R0, 0, "cg")
        .i(Insn::new(LDX_W, R7, R0, 0, 0))
        .jump(JA, 0, 0, "owner")
        .label("cg");
    if skb_cgroup {
        a.i(Insn::new(MOV64_REG, R1, R6, 0, 0))
            .i(Insn::new(CALL, 0, 0, 0, FN_SKB_CGROUP_ID))
            .i(Insn::new(STX_DW, R10, R0, S_OKEY, 0))
            .lookup(g.cgroups, S_OKEY)
            .jump(JEQ_IMM, R0, 0, "owner")
            .i(Insn::new(LDX_W, R7, R0, 0, 0));
    }
    a.label("owner")
        .jump(JNE_IMM, R7, 0, "dest")
        .i(Insn::new(ST_W, R10, 0, S_CFG, 0))
        .lookup(g.config, S_CFG)
        .jump(JEQ_IMM, R0, 0, "count")
        .i(Insn::new(LDX_W, R1, R0, 0, 0))
        .jump(JEQ_IMM, R1, 0, "count")
        .label("dest")
        .i(Insn::new(LDX_W, R1, R6, SKB_FAMILY, 0))
        .jump(JNE_IMM, R1, 2, "v6");
    lpm_key_v4(&mut a, S_LPM, SKB_REMOTE_IP4);
    a.jump(JA, 0, 0, "key").label("v6");
    lpm_key_v6(&mut a, S_LPM, SKB_REMOTE_IP6);
    a.label("key");
    guard_tail(&mut a, g.dests, S_LPM, "drop", "drop", "count");
    a.label("drop").i(Insn::new(MOV64_IMM, R0, 0, 0, 0)).i(Insn::new(EXIT, 0, 0, 0, 0));
    a.label("count")
        .lookup(counters, KEY)
        .jump(JEQ_IMM, R0, 0, "insert")
        .i(Insn::new(LDX_W, R1, R6, SKB_LEN, 0))
        .i(Insn::new(ATOMIC_ADD_DW, R0, R1, half, 0))
        .jump(JA, 0, 0, "pass")
        .label("insert")
        .i(Insn::new(ST_DW, R10, 0, VALUE, 0))
        .i(Insn::new(ST_DW, R10, 0, VALUE + 8, 0))
        .i(Insn::new(LDX_W, R1, R6, SKB_LEN, 0))
        .i(Insn::new(STX_DW, R10, R1, VALUE + half, 0))
        // A racing insert loses one packet's count.
        .update(counters, KEY, VALUE, BPF_NOEXIST)
        .label("pass")
        .i(Insn::new(MOV64_IMM, R0, 0, 0, 1))
        .i(Insn::new(EXIT, 0, 0, 0, 0));
    a.finish()
}

// ------------------------------------------------------------ flow records

// Stack of the record programs: the record value at V (64 bytes), its key
// at K (32 bytes), and the insert counter's array key at Z.
const V: i16 = -64;
const K: i16 = -96;
const Z: i16 = -100;
// The guard's part of the stack: the owner key, the LPM key, the attempt
// key and its value.
const G_OKEY: i16 = -112;
const G_LPM: i16 = -136;
const A_KEY: i16 = -168;
const A_VAL: i16 = -176;
// Value fields (FlowRecord::parse reads the same offsets).
const V_TGID: i16 = V;
const V_UID: i16 = V + 4;
const V_FAMILY: i16 = V + 8;
const V_PROTO: i16 = V + 9;
const V_PORT: i16 = V + 10;
const V_LOCAL_PORT: i16 = V + 12;
const V_INBOUND: i16 = V + 14;
const V_ADDR: i16 = V + 16;
const V_CGROUP: i16 = V + 32;
const V_OPENED: i16 = V + 40;
const V_COMM: i16 = V + 48;
// Key fields: socket cookie, then the destination.
const K_COOKIE: i16 = K;
const K_FAMILY: i16 = K + 8;
const K_PROTO: i16 = K + 9;
const K_PORT: i16 = K + 10;
const K_ADDR: i16 = K + 16;
pub const FLOW_KEY_SIZE: u32 = 32;

// `struct bpf_sock_addr` offsets.
const SA_USER_IP4: i16 = 4;
const SA_USER_IP6: i16 = 8;
const SA_USER_PORT: i16 = 24;
const SA_PROTOCOL: i16 = 36;
// `struct bpf_sock_ops` offsets.
const SO_OP: i16 = 0;
const SO_FAMILY: i16 = 20;
const SO_REMOTE_IP4: i16 = 24;
const SO_REMOTE_IP6: i16 = 32;
const SO_REMOTE_PORT: i16 = 64;
const SO_LOCAL_PORT: i16 = 68;
const BPF_SOCK_OPS_PASSIVE_ESTABLISHED_CB: i32 = 5;

/// Which optional helpers a flow program uses: kernels differ in what
/// cgroup sock_addr programs may call, so loading falls back to less.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlowHelpers {
    pub comm: bool,
    pub cgroup: bool,
}

impl FlowHelpers {
    /// Richest first.
    pub const FALLBACKS: [FlowHelpers; 4] = [
        FlowHelpers { comm: true, cgroup: true },
        FlowHelpers { comm: false, cgroup: true },
        FlowHelpers { comm: true, cgroup: false },
        FlowHelpers { comm: false, cgroup: false },
    ];
}

/// Opening shared by both record programs: the cookie (or out), and a
/// zeroed key and value.
fn record_prologue(a: &mut Asm) {
    a.i(Insn::new(MOV64_REG, R1, R6, 0, 0)).i(Insn::new(CALL, 0, 0, 0, FN_GET_SOCKET_COOKIE)).jump(JEQ_IMM, R0, 0, "out");
    for i in 0..4 {
        a.i(Insn::new(ST_DW, R10, 0, K + 8 * i, 0));
    }
    for i in 0..8 {
        a.i(Insn::new(ST_DW, R10, 0, V + 8 * i, 0));
    }
    a.i(Insn::new(STX_DW, R10, R0, K_COOKIE, 0));
}

/// Closing shared by both: insert once per (socket, destination), count
/// the insert, allow.
fn record_epilogue(a: &mut Asm, map_fd: i32, inserts_fd: i32) {
    a.i(Insn::new(CALL, 0, 0, 0, FN_KTIME_GET_NS))
        .i(Insn::new(STX_DW, R10, R0, V_OPENED, 0))
        .update(map_fd, K, V, BPF_NOEXIST)
        // Already recorded (or the map refused): nothing new to count.
        .jump(JNE_IMM, R0, 0, "out")
        .i(Insn::new(ST_W, R10, 0, Z, 0))
        .lookup(inserts_fd, Z)
        .jump(JEQ_IMM, R0, 0, "out")
        .i(Insn::new(MOV64_IMM, R1, 0, 0, 1))
        .i(Insn::new(ATOMIC_ADD_DW, R0, R1, 0, 0))
        .label("out")
        .i(Insn::new(MOV64_IMM, R0, 0, 0, 1))
        .i(Insn::new(EXIT, 0, 0, 0, 0));
}

/// The program for a cgroup sock_addr hook (`connect` or UDP `sendmsg`) of
/// one family.
///
/// First the guard: the owner's rule (by tgid, then by cgroup) and the
/// destination's flags. A refused call gets an attempt record (rule slot,
/// tgid, destination; counted) and fails with `EPERM`. Otherwise the flow
/// record: who (pid, uid, cgroup, command name), the destination and when,
/// once per socket and destination (until a sample consumes the record).
pub fn flow_program(map_fd: i32, inserts_fd: i32, g: GuardFds, v6: bool, h: FlowHelpers) -> Vec<Insn> {
    let family = if v6 { 10 } else { 2 };
    let mut a = Asm::new();
    a.i(Insn::new(MOV64_REG, R6, R1, 0, 0))
        .i(Insn::new(MOV64_IMM, R7, 0, 0, 0))
        .i(Insn::new(CALL, 0, 0, 0, FN_GET_CURRENT_PID_TGID))
        .i(Insn::new(RSH64_IMM, R0, 0, 0, 32))
        .i(Insn::new(MOV64_REG, R9, R0, 0, 0))
        .i(Insn::new(STX_W, R10, R0, G_OKEY, 0))
        .lookup(g.tgids, G_OKEY)
        .jump(JEQ_IMM, R0, 0, "cg")
        .i(Insn::new(LDX_W, R7, R0, 0, 0))
        .jump(JA, 0, 0, "owner")
        .label("cg");
    if h.cgroup {
        a.i(Insn::new(CALL, 0, 0, 0, FN_GET_CURRENT_CGROUP_ID))
            .i(Insn::new(STX_DW, R10, R0, G_OKEY, 0))
            .lookup(g.cgroups, G_OKEY)
            .jump(JEQ_IMM, R0, 0, "owner")
            .i(Insn::new(LDX_W, R7, R0, 0, 0));
    }
    a.label("owner");
    if v6 {
        lpm_key_v6(&mut a, G_LPM, SA_USER_IP6);
    } else {
        lpm_key_v4(&mut a, G_LPM, SA_USER_IP4);
    }
    guard_tail(&mut a, g.dests, G_LPM, "block", "deny", "allow");
    a.label("block").i(Insn::new(MOV64_IMM, R7, 0, 0, BLOCK_SLOT as i32)).label("deny");
    for i in 0..4 {
        a.i(Insn::new(ST_DW, R10, 0, A_KEY + 8 * i, 0));
    }
    a.i(Insn::new(MOV64_REG, R1, R7, 0, 0))
        .i(Insn::new(AND64_IMM, R1, 0, 0, SLOT_MASK as i32))
        .i(Insn::new(STX_W, R10, R1, A_KEY, 0))
        .i(Insn::new(STX_W, R10, R9, A_KEY + 4, 0))
        .i(Insn::new(ST_B, R10, 0, A_KEY + 8, family))
        .i(Insn::new(LDX_W, R1, R6, SA_PROTOCOL, 0))
        .i(Insn::new(STX_B, R10, R1, A_KEY + 9, 0))
        .i(Insn::new(LDX_W, R1, R6, SA_USER_PORT, 0))
        .i(Insn::new(STX_H, R10, R1, A_KEY + 10, 0));
    for w in 0..4 {
        a.i(Insn::new(LDX_W, R1, R10, G_LPM + 4 + 4 * w, 0)).i(Insn::new(STX_W, R10, R1, A_KEY + 16 + 4 * w, 0));
    }
    a.lookup(g.attempts, A_KEY)
        .jump(JEQ_IMM, R0, 0, "a_new")
        .i(Insn::new(MOV64_IMM, R1, 0, 0, 1))
        .i(Insn::new(ATOMIC_ADD_DW, R0, R1, 0, 0))
        .jump(JA, 0, 0, "denied")
        .label("a_new")
        .i(Insn::new(ST_DW, R10, 0, A_VAL, 1))
        .update(g.attempts, A_KEY, A_VAL, BPF_ANY)
        .label("denied")
        .i(Insn::new(MOV64_IMM, R0, 0, 0, 0))
        .i(Insn::new(EXIT, 0, 0, 0, 0))
        .label("allow");
    record_prologue(&mut a);
    a.i(Insn::new(STX_W, R10, R9, V_TGID, 0))
        .i(Insn::new(CALL, 0, 0, 0, FN_GET_CURRENT_UID_GID))
        .i(Insn::new(STX_W, R10, R0, V_UID, 0))
        .i(Insn::new(MOV64_IMM, R1, 0, 0, family))
        .i(Insn::new(STX_B, R10, R1, V_FAMILY, 0))
        .i(Insn::new(STX_B, R10, R1, K_FAMILY, 0))
        .i(Insn::new(LDX_W, R1, R6, SA_PROTOCOL, 0))
        .i(Insn::new(STX_B, R10, R1, V_PROTO, 0))
        .i(Insn::new(STX_B, R10, R1, K_PROTO, 0))
        .i(Insn::new(LDX_W, R1, R6, SA_USER_PORT, 0))
        .i(Insn::new(STX_H, R10, R1, V_PORT, 0))
        .i(Insn::new(STX_H, R10, R1, K_PORT, 0));
    let words: &[i16] = if v6 { &[0, 4, 8, 12] } else { &[0] };
    for &w in words {
        a.i(Insn::new(LDX_W, R1, R6, if v6 { SA_USER_IP6 + w } else { SA_USER_IP4 }, 0)).i(Insn::new(STX_W, R10, R1, V_ADDR + w, 0)).i(Insn::new(
            STX_W,
            R10,
            R1,
            K_ADDR + w,
            0,
        ));
    }
    if h.cgroup {
        a.i(Insn::new(CALL, 0, 0, 0, FN_GET_CURRENT_CGROUP_ID)).i(Insn::new(STX_DW, R10, R0, V_CGROUP, 0));
    }
    if h.comm {
        a.i(Insn::new(MOV64_REG, R1, R10, 0, 0)).i(Insn::new(ADD64_IMM, R1, 0, 0, V_COMM as i32)).i(Insn::new(MOV64_IMM, R2, 0, 0, 16)).i(Insn::new(
            CALL,
            0,
            0,
            0,
            FN_GET_CURRENT_COMM,
        ));
    }
    record_epilogue(&mut a, map_fd, inserts_fd);
    a.finish()
}

/// The record program for accepted TCP connections (sock_ops, passive
/// establish): the peer and the local port, marked inbound. It runs
/// outside the owner's context, so the owner is the listener on that port.
/// sock_ops can't refuse anything: the packet programs drop the traffic of
/// a silenced listener's connections.
pub fn accept_program(map_fd: i32, inserts_fd: i32) -> Vec<Insn> {
    let mut a = Asm::new();
    a.i(Insn::new(MOV64_REG, R6, R1, 0, 0)).i(Insn::new(LDX_W, R1, R6, SO_OP, 0)).jump(JNE_IMM, R1, BPF_SOCK_OPS_PASSIVE_ESTABLISHED_CB, "out");
    record_prologue(&mut a);
    a.i(Insn::new(LDX_W, R1, R6, SO_FAMILY, 0))
        .i(Insn::new(STX_B, R10, R1, V_FAMILY, 0))
        .i(Insn::new(STX_B, R10, R1, K_FAMILY, 0))
        .i(Insn::new(MOV64_IMM, R1, 0, 0, 6))
        .i(Insn::new(STX_B, R10, R1, V_PROTO, 0))
        .i(Insn::new(STX_B, R10, R1, K_PROTO, 0))
        .i(Insn::new(LDX_W, R1, R6, SO_REMOTE_PORT, 0));
    // The kernel shifts the big-endian port into the upper half on
    // little-endian hosts.
    if cfg!(target_endian = "little") {
        a.i(Insn::new(RSH64_IMM, R1, 0, 0, 16));
    }
    a.i(Insn::new(STX_H, R10, R1, V_PORT, 0))
        .i(Insn::new(STX_H, R10, R1, K_PORT, 0))
        .i(Insn::new(LDX_W, R1, R6, SO_LOCAL_PORT, 0))
        .i(Insn::new(STX_H, R10, R1, V_LOCAL_PORT, 0))
        .i(Insn::new(MOV64_IMM, R1, 0, 0, 1))
        .i(Insn::new(STX_B, R10, R1, V_INBOUND, 0))
        .i(Insn::new(LDX_W, R2, R6, SO_FAMILY, 0))
        .jump(JNE_IMM, R2, 10, "v4");
    for w in [0, 4, 8, 12] {
        a.i(Insn::new(LDX_W, R1, R6, SO_REMOTE_IP6 + w, 0)).i(Insn::new(STX_W, R10, R1, V_ADDR + w, 0)).i(Insn::new(STX_W, R10, R1, K_ADDR + w, 0));
    }
    a.jump(JA, 0, 0, "addr_done")
        .label("v4")
        .i(Insn::new(LDX_W, R1, R6, SO_REMOTE_IP4, 0))
        .i(Insn::new(STX_W, R10, R1, V_ADDR, 0))
        .i(Insn::new(STX_W, R10, R1, K_ADDR, 0))
        .label("addr_done");
    record_epilogue(&mut a, map_fd, inserts_fd);
    a.finish()
}

// `struct bpf_sock` offsets, in the socket-creation hook.
const SK_TYPE: i16 = 8;
const SK_PROTOCOL: i16 = 12;
const SOCK_STREAM: i32 = 1;
const SOCK_DGRAM: i32 = 2;
const IPPROTO_TCP: i32 = 6;
const IPPROTO_UDP: i32 = 17;
// Stack of the creation program.
const C_TKEY: i16 = -8;
const C_CKEY: i16 = -16;

/// The socket-creation guard (`cgroup/sock_create`, IPv4 and IPv6): a
/// process with a rule may create TCP and UDP sockets only: a stream
/// socket for TCP or a datagram socket for UDP. A raw socket can name
/// either protocol too, so the type is checked with it. Their traffic
/// is what the `connect`, `sendmsg` and packet programs decide on; a raw,
/// ICMP ("ping"), SCTP or MPTCP socket would get past them, because the
/// packet programs can't tell its peer. `socket()` then fails with EPERM.
///
/// ```text
///  if (type, protocol) is (stream, TCP) or (datagram, UDP): allow
///  if tgids[tgid] or cgroups[current cgroup]: refuse
///  allow
/// ```
pub fn create_program(g: GuardFds, cgroup: bool) -> Vec<Insn> {
    let mut a = Asm::new();
    a.i(Insn::new(MOV64_REG, R6, R1, 0, 0))
        .i(Insn::new(LDX_W, R1, R6, SK_TYPE, 0))
        .i(Insn::new(LDX_W, R2, R6, SK_PROTOCOL, 0))
        .jump(JNE_IMM, R1, SOCK_STREAM, "dgram")
        .jump(JEQ_IMM, R2, IPPROTO_TCP, "allow")
        .jump(JA, 0, 0, "owner")
        .label("dgram")
        .jump(JNE_IMM, R1, SOCK_DGRAM, "owner")
        .jump(JEQ_IMM, R2, IPPROTO_UDP, "allow")
        .label("owner")
        .i(Insn::new(CALL, 0, 0, 0, FN_GET_CURRENT_PID_TGID))
        .i(Insn::new(RSH64_IMM, R0, 0, 0, 32))
        .i(Insn::new(STX_W, R10, R0, C_TKEY, 0))
        .lookup(g.tgids, C_TKEY)
        .jump(JEQ_IMM, R0, 0, "cg")
        .i(Insn::new(LDX_W, R1, R0, 0, 0))
        .jump(JNE_IMM, R1, 0, "deny")
        .label("cg");
    if cgroup {
        a.i(Insn::new(CALL, 0, 0, 0, FN_GET_CURRENT_CGROUP_ID))
            .i(Insn::new(STX_DW, R10, R0, C_CKEY, 0))
            .lookup(g.cgroups, C_CKEY)
            .jump(JEQ_IMM, R0, 0, "allow")
            .i(Insn::new(LDX_W, R1, R0, 0, 0))
            .jump(JNE_IMM, R1, 0, "deny");
    }
    a.label("allow").i(Insn::new(MOV64_IMM, R0, 0, 0, 1)).i(Insn::new(EXIT, 0, 0, 0, 0));
    a.label("deny").i(Insn::new(MOV64_IMM, R0, 0, 0, 0)).i(Insn::new(EXIT, 0, 0, 0, 0));
    a.finish()
}

/// One flow record, as a program wrote it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowRecord {
    /// The opening process; 0 for accepted connections (see `local_port`).
    pub tgid: u32,
    pub uid: u32,
    /// IPPROTO_TCP or IPPROTO_UDP.
    pub protocol: u8,
    /// The peer: the destination, or the client of an accepted connection.
    pub remote: std::net::SocketAddr,
    /// Accepted connections: the local (listening) port.
    pub local_port: u16,
    pub inbound: bool,
    /// Cgroup v2 id (the cgroup directory's inode), if the kernel let the
    /// program read it.
    pub cgroup: Option<u64>,
    /// CLOCK_MONOTONIC nanoseconds.
    pub opened_ns: u64,
    pub comm: Option<String>,
}

impl FlowRecord {
    pub fn parse(v: &[u8]) -> Option<Self> {
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
        if v.len() < FLOW_SIZE as usize {
            return None;
        }
        let u32_at = |i: usize| u32::from_ne_bytes(v[i..i + 4].try_into().unwrap_or([0; 4]));
        let u64_at = |i: usize| u64::from_ne_bytes(v[i..i + 8].try_into().unwrap_or([0; 8]));
        let port = u16::from_be_bytes([v[10], v[11]]);
        let ip = match v[8] {
            2 => IpAddr::V4(Ipv4Addr::new(v[16], v[17], v[18], v[19])),
            10 => IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&v[16..32]).ok()?)).to_canonical(),
            _ => return None,
        };
        let comm = {
            let raw = &v[48..64];
            let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
            let s = String::from_utf8_lossy(&raw[..end]).into_owned();
            (!s.is_empty()).then(|| crate::format::printable(&s).into_owned())
        };
        let cgroup = u64_at(32);
        Some(FlowRecord {
            tgid: u32_at(0),
            uid: u32_at(4),
            protocol: v[9],
            remote: SocketAddr::new(ip, port),
            local_port: u16::from_ne_bytes([v[12], v[13]]),
            inbound: v[14] != 0,
            cgroup: (cgroup != 0).then_some(cgroup),
            opened_ns: u64_at(40),
            comm,
        })
    }
}

/// A flow-map key: socket cookie, then the peer.
pub type FlowKey = [u8; FLOW_KEY_SIZE as usize];

/// The socket cookie of a flow-map key.
pub fn key_cookie(key: &FlowKey) -> u64 {
    u64::from_ne_bytes(key[..8].try_into().unwrap_or([0; 8]))
}

#[cfg(target_os = "linux")]
pub use sys::{Ebpf, Guard, GuardMap};

#[cfg(target_os = "linux")]
mod sys {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    use anyhow::{bail, Context, Result};

    use super::{
        accept_program, create_program, flow_program, skb_program, AttemptRecord, FlowHelpers, FlowKey, FlowRecord, GuardFds, Insn, ATTEMPT_KEY_SIZE,
        FLOW_KEY_SIZE, FLOW_SIZE, LPM_KEY_SIZE, MAX_ATTEMPTS, MAX_DESTS, MAX_OWNERS, MAX_SOCKETS, VALUE_SIZE,
    };

    const BPF_MAP_CREATE: libc::c_long = 0;
    const BPF_MAP_LOOKUP_ELEM: libc::c_long = 1;
    const BPF_MAP_UPDATE_ELEM: libc::c_long = 2;
    const BPF_MAP_DELETE_ELEM: libc::c_long = 3;
    const BPF_MAP_GET_NEXT_KEY: libc::c_long = 4;
    const BPF_PROG_LOAD: libc::c_long = 5;
    const BPF_LINK_CREATE: libc::c_long = 28;
    const BPF_MAP_TYPE_HASH: u32 = 1;
    const BPF_MAP_TYPE_ARRAY: u32 = 2;
    const BPF_MAP_TYPE_LRU_HASH: u32 = 9;
    const BPF_MAP_TYPE_LPM_TRIE: u32 = 11;
    const BPF_F_NO_PREALLOC: u32 = 1;
    const BPF_PROG_TYPE_CGROUP_SKB: u32 = 8;
    const BPF_PROG_TYPE_CGROUP_SOCK: u32 = 9;
    const BPF_PROG_TYPE_SOCK_OPS: u32 = 13;
    const BPF_PROG_TYPE_CGROUP_SOCK_ADDR: u32 = 18;
    const BPF_CGROUP_INET_INGRESS: u32 = 0;
    const BPF_CGROUP_INET_EGRESS: u32 = 1;
    const BPF_CGROUP_INET_SOCK_CREATE: u32 = 2;
    const BPF_CGROUP_SOCK_OPS: u32 = 3;
    const BPF_CGROUP_INET4_CONNECT: u32 = 10;
    const BPF_CGROUP_INET6_CONNECT: u32 = 11;
    const BPF_CGROUP_UDP4_SENDMSG: u32 = 14;
    const BPF_CGROUP_UDP6_SENDMSG: u32 = 15;
    const CGROUP2_SUPER_MAGIC: i64 = 0x6367_7270;

    /// A zeroed `union bpf_attr`, filled by offset. The kernel accepts a
    /// larger buffer when the bytes it doesn't know are zero.
    struct Attr([u8; 128]);

    impl Attr {
        fn new() -> Self {
            Attr([0; 128])
        }
        fn u32(mut self, at: usize, v: u32) -> Self {
            self.0[at..at + 4].copy_from_slice(&v.to_ne_bytes());
            self
        }
        fn u64(mut self, at: usize, v: u64) -> Self {
            self.0[at..at + 8].copy_from_slice(&v.to_ne_bytes());
            self
        }
    }

    fn bpf(cmd: libc::c_long, attr: &mut Attr) -> std::io::Result<i64> {
        // SAFETY: attr is a valid, writable buffer of the size passed; every
        // pointer stored in it outlives the call (the callers keep them).
        let r = unsafe { libc::syscall(libc::SYS_bpf, cmd, attr.0.as_mut_ptr(), attr.0.len() as libc::c_uint) };
        if r < 0 {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(r)
        }
    }

    fn owned(fd: i64) -> OwnedFd {
        // SAFETY: a fresh fd the kernel just returned to us.
        unsafe { OwnedFd::from_raw_fd(fd as i32) }
    }

    fn create_map(map_type: u32, key_size: u32, value_size: u32, entries: u32) -> Result<OwnedFd> {
        let flags = if map_type == BPF_MAP_TYPE_LPM_TRIE { BPF_F_NO_PREALLOC } else { 0 };
        let mut a = Attr::new().u32(0, map_type).u32(4, key_size).u32(8, value_size).u32(12, entries).u32(16, flags);
        Ok(owned(bpf(BPF_MAP_CREATE, &mut a).context("creating a map (needs CAP_BPF; Linux 5.11+ or a higher RLIMIT_MEMLOCK)")?))
    }

    fn link(prog: &OwnedFd, cgroup: &OwnedFd, attach: u32) -> Result<OwnedFd> {
        let mut a = Attr::new().u32(0, prog.as_raw_fd() as u32).u32(4, cgroup.as_raw_fd() as u32).u32(8, attach);
        Ok(owned(bpf(BPF_LINK_CREATE, &mut a).context("attaching to the root cgroup (needs CAP_NET_ADMIN and Linux 5.7+)")?))
    }

    fn lookup(map: &OwnedFd, key: &[u8], value: &mut [u8]) -> Option<()> {
        let mut a = Attr::new().u32(0, map.as_raw_fd() as u32).u64(8, key.as_ptr() as u64).u64(16, value.as_mut_ptr() as u64);
        bpf(BPF_MAP_LOOKUP_ELEM, &mut a).ok().map(|_| ())
    }

    fn delete(map: &OwnedFd, key: &[u8]) {
        let mut a = Attr::new().u32(0, map.as_raw_fd() as u32).u64(8, key.as_ptr() as u64);
        let _ = bpf(BPF_MAP_DELETE_ELEM, &mut a);
    }

    /// Every key of a map, at most `limit`.
    fn keys(map: &OwnedFd, key_size: usize, limit: u32) -> Vec<Vec<u8>> {
        let mut out: Vec<Vec<u8>> = Vec::new();
        for _ in 0..limit {
            let mut next = vec![0u8; key_size];
            let cur = out.last().map_or(0, |k| k.as_ptr() as u64);
            let mut a = Attr::new().u32(0, map.as_raw_fd() as u32).u64(8, cur).u64(16, next.as_mut_ptr() as u64);
            if bpf(BPF_MAP_GET_NEXT_KEY, &mut a).is_err() {
                break;
            }
            out.push(next);
        }
        out
    }

    /// One of the guard's maps, for farfieldd to fill.
    pub struct GuardMap {
        fd: OwnedFd,
        pub key_size: usize,
        pub value_size: usize,
    }

    impl GuardMap {
        fn new(map_type: u32, key_size: u32, value_size: u32, entries: u32) -> Result<Self> {
            Ok(GuardMap { fd: create_map(map_type, key_size, value_size, entries)?, key_size: key_size as usize, value_size: value_size as usize })
        }
        fn raw(&self) -> i32 {
            self.fd.as_raw_fd()
        }
        pub fn set(&self, key: &[u8], value: &[u8]) -> std::io::Result<()> {
            debug_assert_eq!((key.len(), value.len()), (self.key_size, self.value_size));
            let mut a = Attr::new().u32(0, self.raw() as u32).u64(8, key.as_ptr() as u64).u64(16, value.as_ptr() as u64).u64(24, 0);
            bpf(BPF_MAP_UPDATE_ELEM, &mut a).map(|_| ())
        }
        pub fn remove(&self, key: &[u8]) {
            delete(&self.fd, key);
        }
        pub fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
            let mut v = vec![0u8; self.value_size];
            lookup(&self.fd, key, &mut v).map(|_| v)
        }
        pub fn keys(&self, limit: u32) -> Vec<Vec<u8>> {
            keys(&self.fd, self.key_size, limit)
        }
    }

    /// The guard's maps. Programs hold their own references, so the maps
    /// live as long as the links do.
    pub struct Guard {
        pub tgids: GuardMap,
        pub cgroups: GuardMap,
        pub cookies: GuardMap,
        pub dests: GuardMap,
        pub config: GuardMap,
        pub attempts: GuardMap,
        /// The `connect` and `sendmsg` hooks can see the caller's cgroup:
        /// a new process in a silenced unit is refused before farfieldd
        /// has seen it.
        pub cgroup_at_connect: bool,
        /// The packet hooks can see the socket's cgroup: an accepted
        /// connection of a silenced unit is cut before farfieldd has seen
        /// it.
        pub cgroup_at_packets: bool,
        /// Why processes with a rule can still open raw, ICMP and other
        /// non-TCP/UDP sockets, if they can (the creation hook didn't load).
        pub create_problem: Option<String>,
    }

    impl Guard {
        fn new() -> Result<Self> {
            Ok(Guard {
                tgids: GuardMap::new(BPF_MAP_TYPE_HASH, 4, 4, MAX_OWNERS)?,
                cgroups: GuardMap::new(BPF_MAP_TYPE_HASH, 8, 4, MAX_OWNERS)?,
                cookies: GuardMap::new(BPF_MAP_TYPE_HASH, 8, 4, MAX_OWNERS)?,
                dests: GuardMap::new(BPF_MAP_TYPE_LPM_TRIE, LPM_KEY_SIZE, 4, MAX_DESTS)?,
                config: GuardMap::new(BPF_MAP_TYPE_ARRAY, 4, 4, 1)?,
                attempts: GuardMap::new(BPF_MAP_TYPE_LRU_HASH, ATTEMPT_KEY_SIZE, 8, MAX_ATTEMPTS)?,
                cgroup_at_connect: false,
                cgroup_at_packets: false,
                create_problem: None,
            })
        }

        fn fds(&self) -> GuardFds {
            GuardFds {
                tgids: self.tgids.raw(),
                cgroups: self.cgroups.raw(),
                cookies: self.cookies.raw(),
                dests: self.dests.raw(),
                config: self.config.raw(),
                attempts: self.attempts.raw(),
            }
        }

        /// The refused calls since the last read, with their counts. Read
        /// entries are removed.
        pub fn take_attempts(&self) -> Vec<(AttemptRecord, u64)> {
            let mut out = Vec::new();
            for k in self.attempts.keys(MAX_ATTEMPTS) {
                if let (Some(r), Some(v)) = (AttemptRecord::parse(&k), self.attempts.get(&k)) {
                    out.push((r, u64::from_ne_bytes(v[..8].try_into().unwrap_or([0; 8]))));
                }
                self.attempts.remove(&k);
            }
            out
        }
    }

    /// The flow map and its insert counter.
    struct Flows {
        map: OwnedFd,
        inserts: OwnedFd,
    }

    /// The eBPF maps and their attachments, live while this value is.
    pub struct Ebpf {
        counters: OwnedFd,
        flows: Option<Flows>,
        /// The guard, until farfieldd takes it ([`Ebpf::take_guard`]).
        /// `None` when the flow programs (which hold the `connect` and
        /// `sendmsg` guard) didn't load: then nothing can be silenced.
        guard: Option<Guard>,
        /// Why there are no flow records.
        pub flows_problem: Option<String>,
        /// What the flow records leave out on this kernel, and why.
        pub flows_degraded: Option<String>,
        /// The links; dropping them detaches the programs.
        _links: Vec<OwnedFd>,
    }

    impl Ebpf {
        pub fn attach() -> Result<Self> {
            let cgroup = cgroup2_root()?;
            let counters = create_map(BPF_MAP_TYPE_LRU_HASH, 8, VALUE_SIZE, MAX_SOCKETS)?;
            let mut guard = Guard::new()?;
            let g = guard.fds();
            let mut links = Vec::new();
            // The socket's cgroup if the kernel allows it in packet programs.
            let mut first: Option<anyhow::Error> = None;
            for skb_cgroup in [true, false] {
                let attempt = || -> Result<Vec<OwnedFd>> {
                    let mut l = Vec::new();
                    for (egress, attach) in [(false, BPF_CGROUP_INET_INGRESS), (true, BPF_CGROUP_INET_EGRESS)] {
                        let prog = load(
                            &skb_program(counters.as_raw_fd(), g, egress, skb_cgroup),
                            BPF_PROG_TYPE_CGROUP_SKB,
                            attach,
                            if egress { "farfield_out" } else { "farfield_in" },
                        )?;
                        l.push(link(&prog, &cgroup, attach)?);
                    }
                    Ok(l)
                };
                match attempt() {
                    Ok(l) => {
                        links.extend(l);
                        guard.cgroup_at_packets = skb_cgroup;
                        first = None;
                        break;
                    }
                    Err(e) => {
                        first.get_or_insert(e);
                    }
                }
            }
            if let Some(e) = first {
                return Err(e);
            }
            let (flows, flows_problem, flows_degraded) = match attach_flows(&cgroup, g) {
                Ok((f, l, h, degraded)) => {
                    links.extend(l);
                    guard.cgroup_at_connect = h.cgroup;
                    (Some(f), None, degraded)
                }
                Err(e) => (None, Some(format!("{e:#}")), None),
            };
            if flows.is_some() {
                match attach_create(&cgroup, g) {
                    Ok(l) => links.push(l),
                    Err(e) => guard.create_problem = Some(format!("{e:#}")),
                }
            }
            let guard = flows.is_some().then_some(guard);
            Ok(Ebpf { counters, flows, guard, flows_problem, flows_degraded, _links: links })
        }

        pub fn tracks_flows(&self) -> bool {
            self.flows.is_some()
        }

        /// Hands the guard's maps to farfieldd's enforcer, once.
        pub fn take_guard(&mut self) -> Option<Guard> {
            self.guard.take()
        }

        /// Bytes in and out for a socket cookie; `None` if the socket has
        /// moved no packets since attachment (or was evicted).
        pub fn get(&self, cookie: u64) -> Option<(u64, u64)> {
            if cookie == 0 {
                return None;
            }
            let mut value = [0u8; VALUE_SIZE as usize];
            lookup(&self.counters, &cookie.to_ne_bytes(), &mut value)?;
            let half = |i: usize| u64::from_ne_bytes(value[i..i + 8].try_into().unwrap_or([0; 8]));
            Some((half(0), half(8)))
        }

        /// How many records the programs have inserted since attachment.
        pub fn inserts(&self) -> u64 {
            let Some(f) = &self.flows else { return 0 };
            let mut v = [0u8; 8];
            lookup(&f.inserts, &0u32.to_ne_bytes(), &mut v).map(|_| u64::from_ne_bytes(v)).unwrap_or(0)
        }

        /// Every flow record, by key (socket cookie and peer).
        pub fn flows(&self) -> Vec<(FlowKey, FlowRecord)> {
            let Some(f) = &self.flows else { return Vec::new() };
            let mut out = Vec::new();
            for k in keys(&f.map, FLOW_KEY_SIZE as usize, MAX_SOCKETS) {
                let Ok(key) = FlowKey::try_from(k.as_slice()) else { continue };
                let mut value = [0u8; FLOW_SIZE as usize];
                if lookup(&f.map, &key, &mut value).is_some() {
                    if let Some(r) = FlowRecord::parse(&value) {
                        out.push((key, r));
                    }
                }
            }
            out
        }

        /// Drops a record once a sample has read it.
        pub fn forget(&self, key: &FlowKey) {
            if let Some(f) = &self.flows {
                delete(&f.map, key);
            }
        }
    }

    /// The record programs on every hook, with the richest helper set this
    /// kernel accepts. All or nothing: a partial set would let flows
    /// through unseen (and unguarded) while claiming to see them.
    fn attach_flows(cgroup: &OwnedFd, g: GuardFds) -> Result<(Flows, Vec<OwnedFd>, FlowHelpers, Option<String>)> {
        let map = create_map(BPF_MAP_TYPE_LRU_HASH, FLOW_KEY_SIZE, FLOW_SIZE, MAX_SOCKETS)?;
        let inserts = create_map(BPF_MAP_TYPE_ARRAY, 4, 8, 1)?;
        let (fd, ifd) = (map.as_raw_fd(), inserts.as_raw_fd());
        let hooks = [
            (false, BPF_CGROUP_INET4_CONNECT, "farfield_c4"),
            (true, BPF_CGROUP_INET6_CONNECT, "farfield_c6"),
            (false, BPF_CGROUP_UDP4_SENDMSG, "farfield_s4"),
            (true, BPF_CGROUP_UDP6_SENDMSG, "farfield_s6"),
        ];
        let mut first: Option<anyhow::Error> = None;
        for h in FlowHelpers::FALLBACKS {
            let attempt = || -> Result<Vec<OwnedFd>> {
                let mut links = Vec::new();
                for (v6, attach, name) in hooks {
                    let prog = load(&flow_program(fd, ifd, g, v6, h), BPF_PROG_TYPE_CGROUP_SOCK_ADDR, attach, name)?;
                    links.push(link(&prog, cgroup, attach)?);
                }
                let prog = load(&accept_program(fd, ifd), BPF_PROG_TYPE_SOCK_OPS, BPF_CGROUP_SOCK_OPS, "farfield_acc")?;
                links.push(link(&prog, cgroup, BPF_CGROUP_SOCK_OPS)?);
                Ok(links)
            };
            match attempt() {
                Ok(links) => {
                    let missing: Vec<&str> = [(!h.comm).then_some("command names"), (!h.cgroup).then_some("cgroups")].into_iter().flatten().collect();
                    let degraded = (!missing.is_empty())
                        .then(|| format!("without {} ({:#})", missing.join(" or "), first.as_ref().map_or_else(String::new, |e| format!("{e:#}"))));
                    return Ok((Flows { map, inserts }, links, h, degraded));
                }
                Err(e) => {
                    first.get_or_insert(e);
                }
            }
        }
        Err(first.unwrap_or_else(|| anyhow::anyhow!("no flow program loaded")))
    }

    /// The socket-creation guard, with the caller's cgroup if the kernel
    /// allows it there.
    fn attach_create(cgroup: &OwnedFd, g: GuardFds) -> Result<OwnedFd> {
        let mut first: Option<anyhow::Error> = None;
        for with_cgroup in [true, false] {
            let attempt = || -> Result<OwnedFd> {
                let prog = load(&create_program(g, with_cgroup), BPF_PROG_TYPE_CGROUP_SOCK, BPF_CGROUP_INET_SOCK_CREATE, "farfield_sk")?;
                link(&prog, cgroup, BPF_CGROUP_INET_SOCK_CREATE)
            };
            match attempt() {
                Ok(l) => return Ok(l),
                Err(e) => {
                    first.get_or_insert(e);
                }
            }
        }
        Err(first.unwrap_or_else(|| anyhow::anyhow!("no creation program loaded")))
    }

    fn load(program: &[Insn], prog_type: u32, attach: u32, name: &str) -> Result<OwnedFd> {
        let insns: Vec<u8> = program.iter().flat_map(|i| i.encode()).collect();
        let license = CString::new("MIT").expect("no NUL");
        let mut log = vec![0u8; 64 * 1024];
        let attr = |log_level: u32, log: &mut [u8]| {
            let mut a =
                Attr::new().u32(0, prog_type).u32(4, (insns.len() / 8) as u32).u64(8, insns.as_ptr() as u64).u64(16, license.as_ptr() as u64).u32(68, attach);
            if log_level > 0 {
                a = a.u32(24, log_level).u32(28, log.len() as u32).u64(32, log.as_mut_ptr() as u64);
            }
            let n = name.len().min(15);
            a.0[48..48 + n].copy_from_slice(&name.as_bytes()[..n]);
            a
        };
        match bpf(BPF_PROG_LOAD, &mut attr(0, &mut log)) {
            Ok(fd) => Ok(owned(fd)),
            Err(e) => {
                // Load again with the verifier's log, for the error.
                let _ = bpf(BPF_PROG_LOAD, &mut attr(1, &mut log));
                let text = String::from_utf8_lossy(&log[..log.iter().position(|&b| b == 0).unwrap_or(0)]).into_owned();
                let last: Vec<&str> = text.lines().rev().take(3).collect();
                bail!("loading {name}: {e}{}", if last.is_empty() { String::new() } else { format!(" (verifier: {})", last.join(" / ")) })
            }
        }
    }

    /// The cgroup v2 root: `/sys/fs/cgroup`, or `/sys/fs/cgroup/unified` on
    /// hybrid systems.
    fn cgroup2_root() -> Result<OwnedFd> {
        for dir in ["/sys/fs/cgroup", "/sys/fs/cgroup/unified"] {
            let path = CString::new(dir).expect("no NUL");
            // SAFETY: valid C string; the fd is owned on success.
            let fd = unsafe { libc::open(path.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC) };
            if fd < 0 {
                continue;
            }
            let fd = owned(i64::from(fd));
            // SAFETY: statfs into a zeroed struct for a valid fd.
            let mut st: libc::statfs = unsafe { std::mem::zeroed() };
            #[allow(clippy::unnecessary_cast)] // f_type's width differs by target
            if unsafe { libc::fstatfs(fd.as_raw_fd(), &mut st) } == 0 && st.f_type as i64 == CGROUP2_SUPER_MAGIC {
                return Ok(fd);
            }
        }
        bail!("no cgroup v2 hierarchy at /sys/fs/cgroup")
    }
}

#[cfg(test)]
mod tests;
