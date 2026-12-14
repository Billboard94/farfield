//! Event-based capture on Linux (§6.1, F-OBS-5, M4): eBPF on the root cgroup.
//!
//! Two kinds of tiny programs, attached to the root cgroup:
//!
//! - **Counters** (cgroup-skb ingress and egress) add each packet's length to
//!   a per-socket counter keyed by the kernel's socket cookie. They give UDP
//!   and QUIC sockets the byte counts Linux doesn't keep, and short-lived
//!   flows their bytes.
//! - **Flow records** note, per socket cookie *and peer*, who (pid, uid,
//!   command name, cgroup), which peer (address, port, protocol) and when:
//!   cgroup sock_addr hooks on `connect` (IPv4, IPv6) and on UDP `sendmsg`
//!   and `recvmsg`, so an unconnected UDP socket gets a record for every
//!   peer; and a sock_ops program for TCP connections a local server
//!   accepts (owned by the listener on that port). A flow that opens and
//!   closes between two samples is then still reported, once, with its
//!   bytes. The programs count their inserts, so records lost to the map's
//!   eviction are noticed rather than silently missing.
//!
//! The collector matches both maps to sock_diag, which reports the same
//! cookie. The programs read the packet length, the cookie and the call's
//! destination, never a byte of the packet (P3), and always allow the
//! packet or call. The bytecode is assembled here, instruction by
//! instruction, so no BPF toolchain is needed to build farfield. The
//! attachments are BPF links: they go away with farfieldd, even if it
//! crashes.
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
const RSH64_IMM: u8 = 0x77;
const LDX_W: u8 = 0x61;
const STX_DW: u8 = 0x7b;
const STX_W: u8 = 0x63;
const STX_H: u8 = 0x6b;
const STX_B: u8 = 0x73;
const ST_DW: u8 = 0x7a;
/// `lock *(u64 *)(dst + off) += src` (BPF_XADD; BPF_ATOMIC with BPF_ADD).
const ATOMIC_ADD_DW: u8 = 0xdb;
const LD_IMM64: u8 = 0x18;
const JEQ_IMM: u8 = 0x15;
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
const FN_GET_CURRENT_CGROUP_ID: i32 = 80;
const BPF_NOEXIST: i32 = 1;

pub const R0: u8 = 0;
const R1: u8 = 1;
const R2: u8 = 2;
const R3: u8 = 3;
const R4: u8 = 4;
const R6: u8 = 6;
const R10: u8 = 10;

/// `offsetof(struct __sk_buff, len)`.
const SKB_LEN: i16 = 0;
const KEY: i16 = -8;
const VALUE: i16 = -24;

/// A two-slot map load.
fn load_map(dst: u8, map_fd: i32) -> [Insn; 2] {
    [Insn::new(LD_IMM64, dst, PSEUDO_MAP_FD, 0, map_fd), Insn::new(0, 0, 0, 0, 0)]
}

/// The counting program for one direction. `egress` picks the half of the
/// value it adds to.
///
/// ```text
///  0  r6 = r1                          ctx
///  1  call get_socket_cookie
///  2  if r0 == 0 goto out              no socket
///  3  *(u64 *)(r10 - 8) = r0           key
///  4  r1 = map (2 slots)
///  6  r2 = r10; r2 += -8
///  8  call map_lookup_elem
///  9  if r0 == 0 goto insert
/// 10  r1 = skb->len
/// 11  lock *(u64 *)(r0 + half) += r1
/// 12  goto out
/// 13  insert: value = {0, 0}; value[half] = skb->len
/// 17  r1 = map; r2 = &key; r3 = &value; r4 = BPF_NOEXIST
/// 24  call map_update_elem             (a racing insert loses one packet)
/// 25  out: r0 = 1                      always pass
/// 26  exit
/// ```
pub fn counter_program(map_fd: i32, egress: bool) -> Vec<Insn> {
    let half: i16 = if egress { 8 } else { 0 };
    let mut p = vec![
        Insn::new(MOV64_REG, R6, R1, 0, 0),
        Insn::new(CALL, 0, 0, 0, FN_GET_SOCKET_COOKIE),
        Insn::new(JEQ_IMM, R0, 0, 22, 0),
        Insn::new(STX_DW, R10, R0, KEY, 0),
    ];
    p.extend(load_map(R1, map_fd));
    p.extend([
        Insn::new(MOV64_REG, R2, R10, 0, 0),
        Insn::new(ADD64_IMM, R2, 0, 0, KEY as i32),
        Insn::new(CALL, 0, 0, 0, FN_MAP_LOOKUP_ELEM),
        Insn::new(JEQ_IMM, R0, 0, 3, 0),
        Insn::new(LDX_W, R1, R6, SKB_LEN, 0),
        Insn::new(ATOMIC_ADD_DW, R0, R1, half, 0),
        Insn::new(JA, 0, 0, 12, 0),
        // insert
        Insn::new(ST_DW, R10, 0, VALUE, 0),
        Insn::new(ST_DW, R10, 0, VALUE + 8, 0),
        Insn::new(LDX_W, R1, R6, SKB_LEN, 0),
        Insn::new(STX_DW, R10, R1, VALUE + half, 0),
    ]);
    p.extend(load_map(R1, map_fd));
    p.extend([
        Insn::new(MOV64_REG, R2, R10, 0, 0),
        Insn::new(ADD64_IMM, R2, 0, 0, KEY as i32),
        Insn::new(MOV64_REG, R3, R10, 0, 0),
        Insn::new(ADD64_IMM, R3, 0, 0, VALUE as i32),
        Insn::new(MOV64_IMM, R4, 0, 0, BPF_NOEXIST),
        Insn::new(CALL, 0, 0, 0, FN_MAP_UPDATE_ELEM),
        // out
        Insn::new(MOV64_IMM, R0, 0, 0, 1),
        Insn::new(EXIT, 0, 0, 0, 0),
    ]);
    p
}

// ------------------------------------------------------------ flow records

const ST_W: u8 = 0x62;
const JNE_IMM: u8 = 0x55;
const FN_MAP_LOOKUP: i32 = FN_MAP_LOOKUP_ELEM;

/// A tiny assembler with forward labels, for the flow programs.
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
        self.labels.push((l, self.p.len()));
        self
    }
    fn finish(mut self) -> Vec<Insn> {
        for (at, l) in &self.fixups {
            let to = self.labels.iter().find(|(n, _)| n == l).map(|(_, i)| *i).expect("label defined");
            self.p[*at].off = (to - at - 1) as i16;
        }
        self.p
    }
}

// Stack: the record value at V (64 bytes), its key at K (32 bytes), and the
// insert counter's array key at Z.
const V: i16 = -64;
const K: i16 = -96;
const Z: i16 = -100;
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
/// the insert, always allow.
fn record_epilogue(a: &mut Asm, map_fd: i32, inserts_fd: i32) {
    a.i(Insn::new(CALL, 0, 0, 0, FN_KTIME_GET_NS)).i(Insn::new(STX_DW, R10, R0, V_OPENED, 0));
    let [l0, l1] = load_map(R1, map_fd);
    a.i(l0).i(l1);
    a.i(Insn::new(MOV64_REG, R2, R10, 0, 0))
        .i(Insn::new(ADD64_IMM, R2, 0, 0, K as i32))
        .i(Insn::new(MOV64_REG, R3, R10, 0, 0))
        .i(Insn::new(ADD64_IMM, R3, 0, 0, V as i32))
        .i(Insn::new(MOV64_IMM, R4, 0, 0, BPF_NOEXIST))
        .i(Insn::new(CALL, 0, 0, 0, FN_MAP_UPDATE_ELEM))
        // Already recorded (or the map refused): nothing new to count.
        .jump(JNE_IMM, R0, 0, "out")
        .i(Insn::new(ST_W, R10, 0, Z, 0));
    let [c0, c1] = load_map(R1, inserts_fd);
    a.i(c0).i(c1);
    a.i(Insn::new(MOV64_REG, R2, R10, 0, 0))
        .i(Insn::new(ADD64_IMM, R2, 0, 0, Z as i32))
        .i(Insn::new(CALL, 0, 0, 0, FN_MAP_LOOKUP))
        .jump(JEQ_IMM, R0, 0, "out")
        .i(Insn::new(MOV64_IMM, R1, 0, 0, 1))
        .i(Insn::new(ATOMIC_ADD_DW, R0, R1, 0, 0))
        .label("out")
        .i(Insn::new(MOV64_IMM, R0, 0, 0, 1))
        .i(Insn::new(EXIT, 0, 0, 0, 0));
}

/// The record program for a cgroup sock_addr hook (`connect`, UDP
/// `sendmsg` or `recvmsg`) of one family: who (pid, uid, cgroup, command
/// name), the address of the call (destination, or source for `recvmsg`)
/// and when, once per socket and address. Always allows the call.
pub fn flow_program(map_fd: i32, inserts_fd: i32, v6: bool, h: FlowHelpers) -> Vec<Insn> {
    let mut a = Asm::new();
    a.i(Insn::new(MOV64_REG, R6, R1, 0, 0));
    record_prologue(&mut a);
    a.i(Insn::new(CALL, 0, 0, 0, FN_GET_CURRENT_PID_TGID))
        .i(Insn::new(RSH64_IMM, R0, 0, 0, 32))
        .i(Insn::new(STX_W, R10, R0, V_TGID, 0))
        .i(Insn::new(CALL, 0, 0, 0, FN_GET_CURRENT_UID_GID))
        .i(Insn::new(STX_W, R10, R0, V_UID, 0))
        .i(Insn::new(MOV64_IMM, R1, 0, 0, if v6 { 10 } else { 2 }))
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

/// One flow record, as a program wrote it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowRecord {
    /// The opening process; 0 for accepted connections (see `local_port`).
    pub tgid: u32,
    pub uid: u32,
    /// IPPROTO_TCP or IPPROTO_UDP.
    pub protocol: u8,
    /// The peer: destination, or source for `recvmsg` and accepted ones.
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
pub use sys::Ebpf;

#[cfg(target_os = "linux")]
mod sys {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    use anyhow::{bail, Context, Result};

    use super::{accept_program, counter_program, flow_program, FlowHelpers, FlowKey, FlowRecord, Insn, FLOW_KEY_SIZE, FLOW_SIZE, MAX_SOCKETS, VALUE_SIZE};

    const BPF_MAP_CREATE: libc::c_long = 0;
    const BPF_MAP_LOOKUP_ELEM: libc::c_long = 1;
    const BPF_MAP_DELETE_ELEM: libc::c_long = 3;
    const BPF_MAP_GET_NEXT_KEY: libc::c_long = 4;
    const BPF_PROG_LOAD: libc::c_long = 5;
    const BPF_LINK_CREATE: libc::c_long = 28;
    const BPF_MAP_TYPE_ARRAY: u32 = 2;
    const BPF_MAP_TYPE_LRU_HASH: u32 = 9;
    const BPF_PROG_TYPE_CGROUP_SKB: u32 = 8;
    const BPF_PROG_TYPE_SOCK_OPS: u32 = 13;
    const BPF_PROG_TYPE_CGROUP_SOCK_ADDR: u32 = 18;
    const BPF_CGROUP_INET_INGRESS: u32 = 0;
    const BPF_CGROUP_INET_EGRESS: u32 = 1;
    const BPF_CGROUP_SOCK_OPS: u32 = 3;
    const BPF_CGROUP_INET4_CONNECT: u32 = 10;
    const BPF_CGROUP_INET6_CONNECT: u32 = 11;
    const BPF_CGROUP_UDP4_SENDMSG: u32 = 14;
    const BPF_CGROUP_UDP6_SENDMSG: u32 = 15;
    const BPF_CGROUP_UDP4_RECVMSG: u32 = 19;
    const BPF_CGROUP_UDP6_RECVMSG: u32 = 20;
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
        let mut a = Attr::new().u32(0, map_type).u32(4, key_size).u32(8, value_size).u32(12, entries);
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

    /// The flow map and its insert counter.
    struct Flows {
        map: OwnedFd,
        inserts: OwnedFd,
    }

    /// The eBPF maps and their attachments, live while this value is.
    pub struct Ebpf {
        counters: OwnedFd,
        flows: Option<Flows>,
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
            let mut links = Vec::new();
            for (egress, attach) in [(false, BPF_CGROUP_INET_INGRESS), (true, BPF_CGROUP_INET_EGRESS)] {
                let prog = load(
                    &counter_program(counters.as_raw_fd(), egress),
                    BPF_PROG_TYPE_CGROUP_SKB,
                    attach,
                    if egress { "farfield_out" } else { "farfield_in" },
                )?;
                links.push(link(&prog, &cgroup, attach)?);
            }
            let (flows, flows_problem, flows_degraded) = match attach_flows(&cgroup) {
                Ok((f, l, degraded)) => {
                    links.extend(l);
                    (Some(f), None, degraded)
                }
                Err(e) => (None, Some(format!("{e:#}")), None),
            };
            Ok(Ebpf { counters, flows, flows_problem, flows_degraded, _links: links })
        }

        pub fn tracks_flows(&self) -> bool {
            self.flows.is_some()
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
            let mut cur: Option<FlowKey> = None;
            for _ in 0..MAX_SOCKETS {
                let mut next: FlowKey = [0; FLOW_KEY_SIZE as usize];
                let mut a =
                    Attr::new().u32(0, f.map.as_raw_fd() as u32).u64(8, cur.as_ref().map_or(0, |k| k.as_ptr() as u64)).u64(16, next.as_mut_ptr() as u64);
                if bpf(BPF_MAP_GET_NEXT_KEY, &mut a).is_err() {
                    break;
                }
                cur = Some(next);
                let mut value = [0u8; FLOW_SIZE as usize];
                if lookup(&f.map, &next, &mut value).is_some() {
                    if let Some(r) = FlowRecord::parse(&value) {
                        out.push((next, r));
                    }
                }
            }
            out
        }

        /// Drops a record once it has been reported (or seen alive).
        pub fn forget(&self, key: &FlowKey) {
            if let Some(f) = &self.flows {
                let mut a = Attr::new().u32(0, f.map.as_raw_fd() as u32).u64(8, key.as_ptr() as u64);
                let _ = bpf(BPF_MAP_DELETE_ELEM, &mut a);
            }
        }
    }

    /// The record programs on every hook, with the richest helper set this
    /// kernel accepts. All or nothing: a partial set would let flows
    /// through unseen while claiming to see them.
    fn attach_flows(cgroup: &OwnedFd) -> Result<(Flows, Vec<OwnedFd>, Option<String>)> {
        let map = create_map(BPF_MAP_TYPE_LRU_HASH, FLOW_KEY_SIZE, FLOW_SIZE, MAX_SOCKETS)?;
        let inserts = create_map(BPF_MAP_TYPE_ARRAY, 4, 8, 1)?;
        let (fd, ifd) = (map.as_raw_fd(), inserts.as_raw_fd());
        let hooks = [
            (false, BPF_CGROUP_INET4_CONNECT, "farfield_c4"),
            (true, BPF_CGROUP_INET6_CONNECT, "farfield_c6"),
            (false, BPF_CGROUP_UDP4_SENDMSG, "farfield_s4"),
            (true, BPF_CGROUP_UDP6_SENDMSG, "farfield_s6"),
            (false, BPF_CGROUP_UDP4_RECVMSG, "farfield_r4"),
            (true, BPF_CGROUP_UDP6_RECVMSG, "farfield_r6"),
        ];
        let mut first: Option<anyhow::Error> = None;
        for h in FlowHelpers::FALLBACKS {
            let attempt = || -> Result<Vec<OwnedFd>> {
                let mut links = Vec::new();
                for (v6, attach, name) in hooks {
                    let prog = load(&flow_program(fd, ifd, v6, h), BPF_PROG_TYPE_CGROUP_SOCK_ADDR, attach, name)?;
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
                    return Ok((Flows { map, inserts }, links, degraded));
                }
                Err(e) => {
                    first.get_or_insert(e);
                }
            }
        }
        Err(first.unwrap_or_else(|| anyhow::anyhow!("no flow program loaded")))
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
mod tests {
    use super::*;

    fn target(p: &[Insn], at: usize) -> usize {
        (at as i64 + 1 + i64::from(p[at].off)) as usize
    }

    /// Shared guarantees: one exit, right after `r0 = 1`; the map loads
    /// carry their fds in two slots; every jump lands inside the program.
    fn always_allows(p: &[Insn], map_fds: &[i32]) {
        assert_eq!(p.iter().filter(|i| i.code == EXIT).count(), 1);
        assert_eq!(p[p.len() - 1].code, EXIT);
        assert_eq!(p[p.len() - 2], Insn::new(MOV64_IMM, R0, 0, 0, 1));
        for (at, i) in p.iter().enumerate() {
            if i.code == LD_IMM64 {
                assert_eq!(i.src, PSEUDO_MAP_FD);
                assert!(map_fds.contains(&i.imm), "{i:?}");
                assert_eq!(p[at + 1], Insn::new(0, 0, 0, 0, 0));
            }
            if matches!(i.code, JEQ_IMM | JNE_IMM | JA) {
                assert!(target(p, at) > at && target(p, at) < p.len(), "{at}: {i:?}");
            }
        }
    }

    /// Context reads (from r6) are only these offsets; other loads read
    /// the program's own stack or map values.
    fn reads_only(p: &[Insn], allowed: &[std::ops::Range<i16>]) {
        for i in p.iter().filter(|i| i.code & 0x07 == 0x01) {
            assert_eq!(i.code, LDX_W, "{i:?}");
            assert_eq!(i.src, R6, "context reads only: {i:?}");
            assert!(allowed.iter().any(|r| r.contains(&i.off)), "{i:?}");
        }
    }

    /// Stack stores stay in the 100 bytes the programs use.
    fn stack_in_bounds(p: &[Insn]) {
        for i in p.iter().filter(|i| matches!(i.code, STX_DW | STX_W | STX_H | STX_B | ST_DW | ST_W) && i.dst == R10) {
            assert!((Z..0).contains(&i.off), "{i:?}");
        }
    }

    #[test]
    fn counter_program_shape() {
        for egress in [false, true] {
            let p = counter_program(42, egress);
            assert_eq!(p.len(), 27);
            always_allows(&p, &[42]);
            assert_eq!(target(&p, 2), 25, "no socket → out");
            assert_eq!(target(&p, 9), 13, "not found → insert");
            assert_eq!(target(&p, 12), 25, "added → out");
            // P3: the only context read is skb->len, and the only helpers
            // are the cookie and the map, so no packet byte is ever read.
            reads_only(&p, std::slice::from_ref(&(SKB_LEN..SKB_LEN + 1)));
            let calls: Vec<i32> = p.iter().filter(|i| i.code == CALL).map(|i| i.imm).collect();
            assert_eq!(calls, [FN_GET_SOCKET_COOKIE, FN_MAP_LOOKUP_ELEM, FN_MAP_UPDATE_ELEM]);
            let half = if egress { 8 } else { 0 };
            assert_eq!(p[11], Insn::new(ATOMIC_ADD_DW, R0, R1, half, 0));
            assert_eq!(p[16].off, VALUE + half);
        }
    }

    #[test]
    fn flow_program_shape() {
        for v6 in [false, true] {
            for h in FlowHelpers::FALLBACKS {
                let p = flow_program(7, 8, v6, h);
                always_allows(&p, &[7, 8]);
                stack_in_bounds(&p);
                // P3: the protocol, port and address of the call only.
                reads_only(&p, &[SA_PROTOCOL..SA_PROTOCOL + 1, SA_USER_PORT..SA_USER_PORT + 1, SA_USER_IP4..SA_USER_PORT]);
                let calls: Vec<i32> = p.iter().filter(|i| i.code == CALL).map(|i| i.imm).collect();
                let mut want = vec![FN_GET_SOCKET_COOKIE, FN_GET_CURRENT_PID_TGID, FN_GET_CURRENT_UID_GID];
                if h.cgroup {
                    want.push(FN_GET_CURRENT_CGROUP_ID);
                }
                if h.comm {
                    want.push(FN_GET_CURRENT_COMM);
                }
                want.extend([FN_KTIME_GET_NS, FN_MAP_UPDATE_ELEM, FN_MAP_LOOKUP]);
                assert_eq!(calls, want);
                // Every destination word goes into the key as well as the
                // value: one record per (socket, destination).
                let words = if v6 { 4 } else { 1 };
                assert_eq!(p.iter().filter(|i| i.code == STX_W && (K_ADDR..K_ADDR + 16).contains(&i.off)).count(), words);
            }
        }
    }

    #[test]
    fn accept_program_shape() {
        let p = accept_program(7, 8);
        always_allows(&p, &[7, 8]);
        stack_in_bounds(&p);
        // Only passive establishment is recorded.
        assert_eq!((p[1].code, p[1].off), (LDX_W, SO_OP));
        assert_eq!((p[2].code, p[2].imm), (JNE_IMM, BPF_SOCK_OPS_PASSIVE_ESTABLISHED_CB));
        assert_eq!(target(&p, 2), p.len() - 2);
        reads_only(
            &p,
            &[
                SO_OP..SO_OP + 1,
                SO_FAMILY..SO_FAMILY + 1,
                SO_REMOTE_IP4..SO_REMOTE_IP4 + 1,
                SO_REMOTE_IP6..SO_REMOTE_IP6 + 16,
                SO_REMOTE_PORT..SO_LOCAL_PORT + 1,
            ],
        );
        let calls: Vec<i32> = p.iter().filter(|i| i.code == CALL).map(|i| i.imm).collect();
        assert_eq!(calls, [FN_GET_SOCKET_COOKIE, FN_KTIME_GET_NS, FN_MAP_UPDATE_ELEM, FN_MAP_LOOKUP]);
    }

    #[test]
    fn flow_record_roundtrip() {
        let mut v = [0u8; FLOW_SIZE as usize];
        v[0..4].copy_from_slice(&4242u32.to_ne_bytes());
        v[4..8].copy_from_slice(&1000u32.to_ne_bytes());
        v[8] = 2;
        v[9] = 6;
        v[10..12].copy_from_slice(&443u16.to_be_bytes());
        v[16..20].copy_from_slice(&[93, 184, 216, 34]);
        v[32..40].copy_from_slice(&77u64.to_ne_bytes());
        v[40..48].copy_from_slice(&5_000_000u64.to_ne_bytes());
        v[48..52].copy_from_slice(b"curl");
        let r = FlowRecord::parse(&v).unwrap();
        assert_eq!((r.tgid, r.uid, r.protocol, r.cgroup, r.opened_ns, r.inbound), (4242, 1000, 6, Some(77), 5_000_000, false));
        assert_eq!(r.remote, "93.184.216.34:443".parse().unwrap());
        assert_eq!(r.comm.as_deref(), Some("curl"));
        // An accepted connection: IPv4-mapped IPv6 reads as IPv4.
        let mut m = [0u8; FLOW_SIZE as usize];
        m[8] = 10;
        m[9] = 6;
        m[10..12].copy_from_slice(&51000u16.to_be_bytes());
        m[12..14].copy_from_slice(&8080u16.to_ne_bytes());
        m[14] = 1;
        m[26..28].copy_from_slice(&[0xff, 0xff]);
        m[28..32].copy_from_slice(&[1, 2, 3, 4]);
        let r = FlowRecord::parse(&m).unwrap();
        assert_eq!(r.remote, "1.2.3.4:51000".parse().unwrap());
        assert_eq!((r.inbound, r.local_port, r.cgroup, r.comm), (true, 8080, None, None));
        m[8] = 3;
        assert_eq!(FlowRecord::parse(&m), None, "unknown family");
        assert_eq!(FlowRecord::parse(&m[..10]), None, "short");
        let mut key = [0u8; FLOW_KEY_SIZE as usize];
        key[..8].copy_from_slice(&99u64.to_ne_bytes());
        assert_eq!(key_cookie(&key), 99);
    }

    #[test]
    fn encoding() {
        let i = Insn::new(MOV64_REG, R6, R1, 0, 0).encode();
        assert_eq!(i[0], 0xbf);
        #[cfg(target_endian = "little")]
        assert_eq!(i[1], 0x16);
        let j = Insn::new(JEQ_IMM, R0, 0, 22, 0).encode();
        assert_eq!(i16::from_ne_bytes([j[2], j[3]]), 22);
    }
}
