//! The programs, checked two ways: their shape (what they may read and
//! call, where they may write), and their behaviour, run on a small
//! interpreter with mock maps and helpers against [`decide`]. The kernel's
//! verifier still has the last word; CI loads every program
//! (`scripts/farfieldd-integration.sh`).

use std::collections::HashMap;

use super::*;

// ------------------------------------------------------------------ the VM

const CTX: u64 = 1 << 40;
const STACK: u64 = 2 << 40;
const STACK_SIZE: usize = 512;
const ARENA: u64 = 3 << 40;
const SLOT: u64 = 4096;
const MAPS: u64 = 4 << 40;

#[derive(Debug, Clone, Copy, PartialEq)]
enum MapKind {
    Hash,
    Array,
    Lpm,
}

struct Map {
    kind: MapKind,
    key: usize,
    value: usize,
    /// key → arena index
    entries: Vec<(Vec<u8>, usize)>,
}

/// Just enough of the BPF machine for these programs. Reading a register
/// or stack byte nobody wrote panics, as the verifier would refuse it.
struct Vm {
    maps: HashMap<i32, Map>,
    arena: Vec<Vec<u8>>,
    ctx: Vec<u8>,
    ctx_reads: Vec<i16>,
    stack: [u8; STACK_SIZE],
    stack_init: [bool; STACK_SIZE],
    cookie: u64,
    tgid: u32,
    cgroup: u64,
    skb_cgroup: u64,
    /// (helper, map fd for map helpers)
    calls: Vec<(i32, Option<i32>)>,
}

impl Vm {
    fn new(ctx_size: usize) -> Self {
        Vm {
            maps: HashMap::new(),
            arena: Vec::new(),
            ctx: vec![0; ctx_size],
            ctx_reads: Vec::new(),
            stack: [0; STACK_SIZE],
            stack_init: [false; STACK_SIZE],
            cookie: 0xC00C1E,
            tgid: 4242,
            cgroup: 777,
            skb_cgroup: 777,
            calls: Vec::new(),
        }
    }

    fn map(&mut self, fd: i32, kind: MapKind, key: usize, value: usize, entries: usize) {
        let mut m = Map { kind, key, value, entries: Vec::new() };
        if kind == MapKind::Array {
            for i in 0..entries as u32 {
                self.arena.push(vec![0; value]);
                m.entries.push((i.to_ne_bytes().to_vec(), self.arena.len() - 1));
            }
        }
        self.maps.insert(fd, m);
    }

    fn put(&mut self, fd: i32, key: &[u8], value: &[u8]) {
        let m = self.maps.get_mut(&fd).expect("map");
        assert_eq!((key.len(), value.len()), (m.key, m.value));
        if let Some((_, i)) = m.entries.iter().find(|(k, _)| k == key) {
            self.arena[*i] = value.to_vec();
        } else {
            self.arena.push(value.to_vec());
            m.entries.push((key.to_vec(), self.arena.len() - 1));
        }
    }

    fn entries(&self, fd: i32) -> Vec<(Vec<u8>, Vec<u8>)> {
        self.maps[&fd].entries.iter().map(|(k, i)| (k.clone(), self.arena[*i].clone())).collect()
    }

    fn find(&self, fd: i32, key: &[u8]) -> Option<usize> {
        let m = &self.maps[&fd];
        if m.kind != MapKind::Lpm {
            return m.entries.iter().find(|(k, _)| k == key).map(|(_, i)| *i);
        }
        let bits = |b: &[u8], n: u32| -> Vec<bool> { (0..n).map(|i| b[(i / 8) as usize] & (0x80 >> (i % 8)) != 0).collect() };
        let want = u32::from_ne_bytes(key[..4].try_into().unwrap());
        m.entries
            .iter()
            .filter_map(|(k, i)| {
                let p = u32::from_ne_bytes(k[..4].try_into().unwrap());
                (p <= want && bits(&k[4..], p) == bits(&key[4..], p)).then_some((p, *i))
            })
            .max_by_key(|(p, _)| *p)
            .map(|(_, i)| i)
    }

    fn read(&mut self, addr: u64, len: usize) -> Vec<u8> {
        if (CTX..CTX + 4096).contains(&addr) {
            let off = (addr - CTX) as usize;
            self.ctx_reads.push(off as i16);
            return self.ctx[off..off + len].to_vec();
        }
        if (STACK..STACK + STACK_SIZE as u64).contains(&addr) {
            let off = (addr - STACK) as usize;
            assert!(off.is_multiple_of(len.min(8)), "misaligned stack read at {}", off as i64 - STACK_SIZE as i64);
            assert!(self.stack_init[off..off + len].iter().all(|&b| b), "reads uninitialised stack at {}", off as i64 - STACK_SIZE as i64);
            return self.stack[off..off + len].to_vec();
        }
        if (ARENA..MAPS).contains(&addr) {
            let (i, off) = (((addr - ARENA) / SLOT) as usize, ((addr - ARENA) % SLOT) as usize);
            return self.arena[i][off..off + len].to_vec();
        }
        panic!("read from {addr:#x}");
    }

    fn write(&mut self, addr: u64, bytes: &[u8]) {
        if (STACK..STACK + STACK_SIZE as u64).contains(&addr) {
            let off = (addr - STACK) as usize;
            assert!(off.is_multiple_of(bytes.len().min(8)), "misaligned stack write at {}", off as i64 - STACK_SIZE as i64);
            self.stack[off..off + bytes.len()].copy_from_slice(bytes);
            self.stack_init[off..off + bytes.len()].iter_mut().for_each(|b| *b = true);
            return;
        }
        if (ARENA..MAPS).contains(&addr) {
            let (i, off) = (((addr - ARENA) / SLOT) as usize, ((addr - ARENA) % SLOT) as usize);
            self.arena[i][off..off + bytes.len()].copy_from_slice(bytes);
            return;
        }
        panic!("write to {addr:#x} (the context is read-only here)");
    }

    fn map_of(&self, r: u64) -> i32 {
        assert!(r >= MAPS, "not a map: {r:#x}");
        (r - MAPS) as i32
    }

    fn run(&mut self, p: &[Insn]) -> u64 {
        let mut r = [None::<u64>; 11];
        r[1] = Some(CTX);
        r[10] = Some(STACK + STACK_SIZE as u64);
        let reg = |r: &[Option<u64>; 11], n: u8| r[n as usize].unwrap_or_else(|| panic!("r{n} read before it was set"));
        let size = |code: u8| match code & 0x18 {
            0x00 => 4,
            0x08 => 2,
            0x10 => 1,
            _ => 8,
        };
        let mut pc = 0usize;
        for _ in 0..10_000 {
            let i = p[pc];
            let imm = i.imm as i64 as u64;
            let jump = |taken: bool| if taken { pc + 1 + i.off as usize } else { pc + 1 };
            pc = match i.code {
                MOV64_REG => {
                    r[i.dst as usize] = Some(reg(&r, i.src));
                    pc + 1
                }
                MOV64_IMM => {
                    r[i.dst as usize] = Some(imm);
                    pc + 1
                }
                ADD64_IMM => {
                    r[i.dst as usize] = Some(reg(&r, i.dst).wrapping_add(imm));
                    pc + 1
                }
                AND64_IMM => {
                    r[i.dst as usize] = Some(reg(&r, i.dst) & imm);
                    pc + 1
                }
                RSH64_IMM => {
                    r[i.dst as usize] = Some(reg(&r, i.dst) >> imm);
                    pc + 1
                }
                LDX_W => {
                    let addr = reg(&r, i.src).wrapping_add(i.off as i64 as u64);
                    let b = self.read(addr, 4);
                    r[i.dst as usize] = Some(u64::from(u32::from_ne_bytes(b.try_into().unwrap())));
                    pc + 1
                }
                STX_DW | STX_W | STX_H | STX_B => {
                    let n = size(i.code);
                    let addr = reg(&r, i.dst).wrapping_add(i.off as i64 as u64);
                    let v = reg(&r, i.src).to_ne_bytes();
                    let b = if cfg!(target_endian = "little") { v[..n].to_vec() } else { v[8 - n..].to_vec() };
                    self.write(addr, &b);
                    pc + 1
                }
                ST_DW | ST_W | ST_B => {
                    let n = size(i.code);
                    let addr = reg(&r, i.dst).wrapping_add(i.off as i64 as u64);
                    let v = imm.to_ne_bytes();
                    let b = if cfg!(target_endian = "little") { v[..n].to_vec() } else { v[8 - n..].to_vec() };
                    self.write(addr, &b);
                    pc + 1
                }
                ATOMIC_ADD_DW => {
                    assert_eq!(i.imm, 0, "BPF_ADD only");
                    let addr = reg(&r, i.dst).wrapping_add(i.off as i64 as u64);
                    assert!((ARENA..MAPS).contains(&addr), "atomics on map values only");
                    let old = u64::from_ne_bytes(self.read(addr, 8).try_into().unwrap());
                    self.write(addr, &old.wrapping_add(reg(&r, i.src)).to_ne_bytes());
                    pc + 1
                }
                LD_IMM64 => {
                    assert_eq!(i.src, PSEUDO_MAP_FD);
                    assert!(self.maps.contains_key(&i.imm), "unknown map fd {}", i.imm);
                    r[i.dst as usize] = Some(MAPS + i.imm as u64);
                    pc + 2
                }
                JEQ_IMM => jump(reg(&r, i.dst) == imm),
                JNE_IMM => jump(reg(&r, i.dst) != imm),
                JSET_IMM => jump(reg(&r, i.dst) & imm != 0),
                JA => jump(true),
                CALL => {
                    let ret = self.helper(i.imm, &r);
                    r[1..=5].fill(None);
                    r[0] = Some(ret);
                    pc + 1
                }
                EXIT => return reg(&r, 0),
                other => panic!("opcode {other:#x} at {pc} is not modelled"),
            };
            assert!(pc < p.len(), "ran off the end");
        }
        panic!("no exit within 10000 steps");
    }

    fn helper(&mut self, f: i32, r: &[Option<u64>; 11]) -> u64 {
        let a = |n: usize| r[n].unwrap_or_else(|| panic!("helper {f}: r{n} not set"));
        match f {
            FN_MAP_LOOKUP_ELEM => {
                let fd = self.map_of(a(1));
                self.calls.push((f, Some(fd)));
                let key = self.read(a(2), self.maps[&fd].key);
                self.find(fd, &key).map_or(0, |i| ARENA + i as u64 * SLOT)
            }
            FN_MAP_UPDATE_ELEM => {
                let fd = self.map_of(a(1));
                self.calls.push((f, Some(fd)));
                let (ks, vs) = (self.maps[&fd].key, self.maps[&fd].value);
                let key = self.read(a(2), ks);
                let value = self.read(a(3), vs);
                if a(4) == BPF_NOEXIST as u64 && self.find(fd, &key).is_some() {
                    return (-17i64) as u64;
                }
                self.put(fd, &key, &value);
                0
            }
            _ => {
                self.calls.push((f, None));
                match f {
                    FN_KTIME_GET_NS => 1_000_000,
                    FN_GET_CURRENT_PID_TGID => (u64::from(self.tgid) << 32) | 4243,
                    FN_GET_CURRENT_UID_GID => (1000 << 32) | 1000,
                    FN_GET_CURRENT_COMM => {
                        assert_eq!(a(2), 16);
                        let mut c = [0u8; 16];
                        c[..4].copy_from_slice(b"curl");
                        self.write(a(1), &c);
                        0
                    }
                    FN_GET_SOCKET_COOKIE => {
                        assert_eq!(a(1), CTX, "the cookie of the context's socket");
                        self.cookie
                    }
                    FN_SKB_CGROUP_ID => {
                        assert_eq!(a(1), CTX);
                        self.skb_cgroup
                    }
                    FN_GET_CURRENT_CGROUP_ID => self.cgroup,
                    other => panic!("helper {other} is not modelled"),
                }
            }
        }
    }

    fn looked_up(&self, fd: i32) -> bool {
        self.calls.contains(&(FN_MAP_LOOKUP_ELEM, Some(fd)))
    }
}

// --------------------------------------------------------------- fixtures

const COUNTERS: i32 = 10;
const FLOWS: i32 = 20;
const INSERTS: i32 = 21;
const G: GuardFds = GuardFds { tgids: 11, cgroups: 12, cookies: 13, dests: 14, config: 15, attempts: 16 };

fn vm(ctx_size: usize) -> Vm {
    let mut v = Vm::new(ctx_size);
    v.map(COUNTERS, MapKind::Hash, 8, VALUE_SIZE as usize, 0);
    v.map(G.tgids, MapKind::Hash, 4, 4, 0);
    v.map(G.cgroups, MapKind::Hash, 8, 4, 0);
    v.map(G.cookies, MapKind::Hash, 8, 4, 0);
    v.map(G.dests, MapKind::Lpm, LPM_KEY_SIZE as usize, 4, 0);
    v.map(G.config, MapKind::Array, 4, 4, 1);
    v.map(G.attempts, MapKind::Hash, ATTEMPT_KEY_SIZE as usize, 8, 0);
    v.map(FLOWS, MapKind::Hash, FLOW_KEY_SIZE as usize, FLOW_SIZE as usize, 0);
    v.map(INSERTS, MapKind::Array, 4, 8, 1);
    v
}

fn mapped(ip: std::net::IpAddr) -> [u8; 16] {
    match ip {
        std::net::IpAddr::V4(a) => a.to_ipv6_mapped().octets(),
        std::net::IpAddr::V6(a) => a.octets(),
    }
}

/// Every flag combination the LPM table can hold for one address.
const FLAG_SETS: [u32; 6] = [0, NEAR, NEAR | LOOPBACK, BLOCKED, BLOCKED | NEAR, BLOCKED | NEAR | LOOPBACK];

#[derive(Debug, Clone, Copy, PartialEq)]
enum Owner {
    None,
    Process,
    Cgroup,
    /// Both maps name the owner, with different rules: the process wins.
    Both,
    Socket,
}

const SLOT_A: u32 = 7;
const SLOT_B: u32 = 9;

// ---------------------------------------------------------------- shape

fn target(p: &[Insn], at: usize) -> usize {
    (at as i64 + 1 + i64::from(p[at].off)) as usize
}

/// Shared guarantees: the exits return only 0 (refuse) or 1 (allow); the
/// map loads carry their fds in two slots; every jump lands inside the
/// program, forward.
fn well_formed(p: &[Insn], map_fds: &[i32]) {
    assert_eq!(p[p.len() - 1].code, EXIT);
    for (at, i) in p.iter().enumerate() {
        if i.code == EXIT {
            let ret = p[at - 1];
            assert!(ret == Insn::new(MOV64_IMM, R0, 0, 0, 1) || ret == Insn::new(MOV64_IMM, R0, 0, 0, 0), "{at}: exit after {ret:?}");
        }
        if i.code == LD_IMM64 {
            assert_eq!(i.src, PSEUDO_MAP_FD);
            assert!(map_fds.contains(&i.imm), "{i:?}");
            assert_eq!(p[at + 1], Insn::new(0, 0, 0, 0, 0));
        }
        if matches!(i.code, JEQ_IMM | JNE_IMM | JSET_IMM | JA) {
            assert!(target(p, at) > at && target(p, at) < p.len(), "{at}: {i:?}");
        }
    }
}

fn exits(p: &[Insn], ret: i32) -> usize {
    p.windows(2).filter(|w| w[0] == Insn::new(MOV64_IMM, R0, 0, 0, ret) && w[1].code == EXIT).count()
}

/// Context reads (from r6) are only these offsets; other loads read the
/// program's own stack (r10) or map values (r0).
fn reads_only(p: &[Insn], allowed: &[std::ops::Range<i16>]) {
    for i in p.iter().filter(|i| i.code & 0x07 == 0x01) {
        assert_eq!(i.code, LDX_W, "{i:?}");
        match i.src {
            R6 => assert!(allowed.iter().any(|r| r.contains(&i.off)), "context read {i:?}"),
            R0 | R10 => {}
            _ => panic!("load through an unexpected register: {i:?}"),
        }
    }
}

/// Stack stores stay in the 176 bytes the programs use.
fn stack_in_bounds(p: &[Insn]) {
    for i in p.iter().filter(|i| matches!(i.code, STX_DW | STX_W | STX_H | STX_B | ST_DW | ST_W | ST_B) && i.dst == R10) {
        assert!((A_VAL..0).contains(&i.off), "{i:?}");
    }
}

fn calls(p: &[Insn]) -> Vec<i32> {
    let mut c: Vec<i32> = p.iter().filter(|i| i.code == CALL).map(|i| i.imm).collect();
    c.sort();
    c.dedup();
    c
}

const SKB_READS: [std::ops::Range<i16>; 4] =
    [SKB_LEN..SKB_LEN + 1, SKB_FAMILY..SKB_FAMILY + 1, SKB_REMOTE_IP4..SKB_REMOTE_IP4 + 1, SKB_REMOTE_IP6..SKB_REMOTE_IP6 + 13];

#[test]
fn skb_program_shape() {
    for egress in [false, true] {
        for skb_cgroup in [true, false] {
            let p = skb_program(COUNTERS, G, egress, skb_cgroup);
            well_formed(&p, &[COUNTERS, G.cookies, G.cgroups, G.config, G.dests]);
            assert_eq!((exits(&p, 0), exits(&p, 1)), (1, 1));
            stack_in_bounds(&p);
            // P3: the packet's length, and its socket's family and peer
            // address; never a byte of the packet.
            reads_only(&p, &SKB_READS);
            let mut want = vec![FN_MAP_LOOKUP_ELEM, FN_MAP_UPDATE_ELEM, FN_GET_SOCKET_COOKIE];
            if skb_cgroup {
                want.push(FN_SKB_CGROUP_ID);
            }
            want.sort();
            assert_eq!(calls(&p), want);
        }
    }
}

const SA_READS: [std::ops::Range<i16>; 3] = [SA_PROTOCOL..SA_PROTOCOL + 1, SA_USER_PORT..SA_USER_PORT + 1, SA_USER_IP4..SA_USER_PORT];

#[test]
fn flow_program_shape() {
    for v6 in [false, true] {
        for h in FlowHelpers::FALLBACKS {
            let p = flow_program(FLOWS, INSERTS, G, v6, h);
            well_formed(&p, &[FLOWS, INSERTS, G.tgids, G.cgroups, G.dests, G.attempts]);
            assert_eq!((exits(&p, 0), exits(&p, 1)), (1, 1));
            stack_in_bounds(&p);
            // P3: the protocol, port and address of the call only.
            reads_only(&p, &SA_READS);
            let mut want = vec![FN_MAP_LOOKUP_ELEM, FN_MAP_UPDATE_ELEM, FN_GET_SOCKET_COOKIE, FN_GET_CURRENT_PID_TGID, FN_GET_CURRENT_UID_GID, FN_KTIME_GET_NS];
            if h.cgroup {
                want.push(FN_GET_CURRENT_CGROUP_ID);
            }
            if h.comm {
                want.push(FN_GET_CURRENT_COMM);
            }
            want.sort();
            assert_eq!(calls(&p), want);
            // Every destination word goes into the record's key as well as
            // its value: one record per (socket, destination).
            let words = if v6 { 4 } else { 1 };
            assert_eq!(p.iter().filter(|i| i.code == STX_W && (K_ADDR..K_ADDR + 16).contains(&i.off)).count(), words);
        }
    }
}

#[test]
fn accept_program_shape() {
    let p = accept_program(FLOWS, INSERTS);
    well_formed(&p, &[FLOWS, INSERTS]);
    // sock_ops can't refuse: it always allows.
    assert_eq!((exits(&p, 0), exits(&p, 1)), (0, 1));
    stack_in_bounds(&p);
    // Only passive establishment is recorded.
    assert_eq!((p[1].code, p[1].off), (LDX_W, SO_OP));
    assert_eq!((p[2].code, p[2].imm), (JNE_IMM, BPF_SOCK_OPS_PASSIVE_ESTABLISHED_CB));
    assert_eq!(target(&p, 2), p.len() - 2);
    reads_only(
        &p,
        &[SO_OP..SO_OP + 1, SO_FAMILY..SO_FAMILY + 1, SO_REMOTE_IP4..SO_REMOTE_IP4 + 1, SO_REMOTE_IP6..SO_REMOTE_IP6 + 16, SO_REMOTE_PORT..SO_LOCAL_PORT + 1],
    );
    let mut want = vec![FN_GET_SOCKET_COOKIE, FN_KTIME_GET_NS, FN_MAP_UPDATE_ELEM, FN_MAP_LOOKUP_ELEM];
    want.sort();
    assert_eq!(calls(&p), want);
}

#[test]
fn create_program_shape() {
    for cgroup in [true, false] {
        let p = create_program(G, cgroup);
        well_formed(&p, &[G.tgids, G.cgroups]);
        assert_eq!((exits(&p, 0), exits(&p, 1)), (1, 1));
        stack_in_bounds(&p);
        // The new socket's protocol, nothing else.
        reads_only(&p, &[SK_TYPE..SK_TYPE + 1, SK_PROTOCOL..SK_PROTOCOL + 1]);
        let mut want = vec![FN_MAP_LOOKUP_ELEM, FN_GET_CURRENT_PID_TGID];
        if cgroup {
            want.push(FN_GET_CURRENT_CGROUP_ID);
        }
        want.sort();
        assert_eq!(calls(&p), want);
    }
}

#[test]
fn sockets_other_than_tcp_and_udp_are_refused_to_owners() {
    // (type, protocol): TCP, UDP, ping sockets, raw sockets that name TCP,
    // UDP or nothing, ICMPv6, SCTP (stream and seqpacket), MPTCP.
    let cases: [(u32, u32); 10] = [(1, 6), (2, 17), (2, 1), (3, 6), (3, 17), (3, 255), (2, 58), (1, 132), (5, 132), (1, 262)];
    for (ty, proto) in cases {
        for cgroup in [true, false] {
            for owner in [Owner::None, Owner::Process, Owner::Cgroup] {
                let p = create_program(G, cgroup);
                let mut v = vm(32);
                v.ctx[SK_TYPE as usize..SK_TYPE as usize + 4].copy_from_slice(&ty.to_ne_bytes());
                v.ctx[SK_PROTOCOL as usize..SK_PROTOCOL as usize + 4].copy_from_slice(&proto.to_ne_bytes());
                match owner {
                    Owner::Process => v.put(G.tgids, &v.tgid.to_ne_bytes(), &SLOT_A.to_ne_bytes()),
                    Owner::Cgroup => v.put(G.cgroups, &v.cgroup.to_ne_bytes(), &(SLOT_A | LAN).to_ne_bytes()),
                    _ => {}
                }
                let owned = owner == Owner::Process || (owner == Owner::Cgroup && cgroup);
                let plain = (ty, proto) == (1, 6) || (ty, proto) == (2, 17);
                let refused = owned && !plain;
                assert_eq!(v.run(&p), u64::from(!refused), "type {ty} proto {proto} cgroup {cgroup} {owner:?}");
                if plain {
                    assert!(v.calls.is_empty(), "TCP and UDP need no lookup");
                }
            }
        }
    }
}

// ------------------------------------------------------------- behaviour

#[test]
fn decide_truth_table() {
    let silenced = SLOT_A;
    let lan = SLOT_A | LAN;
    // (owner, flags) → refused
    let cases = [
        (0, 0, false),
        (0, NEAR, false),
        (0, BLOCKED, true),
        (0, BLOCKED | NEAR | LOOPBACK, true),
        (silenced, 0, true),
        (silenced, NEAR, false),
        (silenced, NEAR | LOOPBACK, false),
        (lan, 0, true),
        (lan, NEAR, true),
        (lan, NEAR | LOOPBACK, false),
        (lan, BLOCKED | LOOPBACK, true),
    ];
    for (owner, flags, refused) in cases {
        assert_eq!(decide(owner, flags), refused, "owner {owner:#x} flags {flags}");
    }
}

/// A `bpf_sock_addr` context for a call to `dest`.
fn sock_addr_ctx(v: &mut Vm, dest: std::net::SocketAddr, proto: u8) {
    match dest.ip() {
        std::net::IpAddr::V4(a) => v.ctx[SA_USER_IP4 as usize..SA_USER_IP4 as usize + 4].copy_from_slice(&a.octets()),
        std::net::IpAddr::V6(a) => v.ctx[SA_USER_IP6 as usize..SA_USER_IP6 as usize + 16].copy_from_slice(&a.octets()),
    }
    // user_port: the big-endian port in the field's first two bytes.
    v.ctx[SA_USER_PORT as usize..SA_USER_PORT as usize + 2].copy_from_slice(&dest.port().to_be_bytes());
    v.ctx[SA_PROTOCOL as usize] = proto;
}

fn owner_value(lan: bool, slot: u32) -> u32 {
    slot | if lan { LAN } else { 0 }
}

#[test]
fn connect_and_sendmsg_refuse_exactly_what_decide_refuses() {
    let dests: [std::net::SocketAddr; 2] = ["203.0.113.5:443".parse().unwrap(), "[2001:db8::5]:443".parse().unwrap()];
    for (v6, dest) in [(false, dests[0]), (true, dests[1])] {
        for h in FlowHelpers::FALLBACKS {
            for owner in [Owner::None, Owner::Process, Owner::Cgroup, Owner::Both] {
                for lan in [false, true] {
                    for flags in FLAG_SETS {
                        let p = flow_program(FLOWS, INSERTS, G, v6, h);
                        let mut v = vm(64);
                        sock_addr_ctx(&mut v, dest, 6);
                        if flags != 0 {
                            v.put(G.dests, &lpm_key(128, mapped(dest.ip())), &flags.to_ne_bytes());
                        }
                        let (val_a, val_b) = (owner_value(lan, SLOT_A), owner_value(!lan, SLOT_B));
                        if matches!(owner, Owner::Process | Owner::Both) {
                            v.put(G.tgids, &v.tgid.to_ne_bytes(), &val_a.to_ne_bytes());
                        }
                        if owner == Owner::Cgroup {
                            v.put(G.cgroups, &v.cgroup.to_ne_bytes(), &val_a.to_ne_bytes());
                        }
                        if owner == Owner::Both {
                            v.put(G.cgroups, &v.cgroup.to_ne_bytes(), &val_b.to_ne_bytes());
                        }
                        let effective = match owner {
                            Owner::Process | Owner::Both => val_a,
                            Owner::Cgroup if h.cgroup => val_a,
                            _ => 0,
                        };
                        let refused = decide(effective, flags);
                        let ctx = format!("v6 {v6} {h:?} {owner:?} lan {lan} flags {flags}");

                        let r0 = v.run(&p);
                        assert_eq!(r0, u64::from(!refused), "{ctx}");
                        let attempts = v.entries(G.attempts);
                        let flows = v.entries(FLOWS);
                        if refused {
                            assert!(flows.is_empty(), "a refused call is no flow: {ctx}");
                            assert_eq!(attempts.len(), 1, "{ctx}");
                            let a = AttemptRecord::parse(&attempts[0].0).unwrap();
                            let slot = if flags & BLOCKED != 0 { BLOCK_SLOT } else { SLOT_A };
                            assert_eq!(a, AttemptRecord { slot, tgid: 4242, protocol: 6, remote: dest }, "{ctx}");
                            assert_eq!(attempts[0].1, 1u64.to_ne_bytes(), "{ctx}");
                            // A second try counts on the same record.
                            assert_eq!(v.run(&p), 0);
                            assert_eq!(v.entries(G.attempts)[0].1, 2u64.to_ne_bytes(), "{ctx}");
                        } else {
                            assert!(attempts.is_empty(), "{ctx}");
                            assert_eq!(flows.len(), 1, "an allowed call is recorded: {ctx}");
                            let r = FlowRecord::parse(&flows[0].1).unwrap();
                            assert_eq!((r.tgid, r.remote, r.protocol), (4242, dest, 6), "{ctx}");
                            assert_eq!(r.cgroup, h.cgroup.then_some(777), "{ctx}");
                            assert_eq!(r.comm.as_deref(), h.comm.then_some("curl"), "{ctx}");
                        }
                        // P3 at run time, too.
                        assert!(v.ctx_reads.iter().all(|o| SA_READS.iter().any(|r| r.contains(o))), "{ctx}: {:?}", v.ctx_reads);
                    }
                }
            }
        }
    }
}

/// A `__sk_buff` context: a packet of 100 bytes on a socket whose peer is
/// `peer`.
fn skb_ctx(v: &mut Vm, peer: std::net::IpAddr, v6_socket: bool) {
    v.ctx[SKB_LEN as usize..SKB_LEN as usize + 4].copy_from_slice(&100u32.to_ne_bytes());
    let family: u32 = if v6_socket { 10 } else { 2 };
    v.ctx[SKB_FAMILY as usize..SKB_FAMILY as usize + 4].copy_from_slice(&family.to_ne_bytes());
    if v6_socket {
        v.ctx[SKB_REMOTE_IP6 as usize..SKB_REMOTE_IP6 as usize + 16].copy_from_slice(&mapped(peer));
    } else if let std::net::IpAddr::V4(a) = peer {
        v.ctx[SKB_REMOTE_IP4 as usize..SKB_REMOTE_IP4 as usize + 4].copy_from_slice(&a.octets());
    }
}

#[test]
fn packets_drop_exactly_what_decide_refuses_and_count_the_rest() {
    let v4: std::net::IpAddr = "203.0.113.5".parse().unwrap();
    let v6: std::net::IpAddr = "2001:db8::5".parse().unwrap();
    // A v4 peer on a v4 socket, a v4 peer on a dual-stack v6 socket, a v6 peer.
    for (peer, v6_socket) in [(v4, false), (v4, true), (v6, true)] {
        for egress in [false, true] {
            for skb_cgroup in [true, false] {
                for owner in [Owner::None, Owner::Socket, Owner::Cgroup] {
                    for any_blocked in [false, true] {
                        for lan in [false, true] {
                            for flags in FLAG_SETS {
                                let p = skb_program(COUNTERS, G, egress, skb_cgroup);
                                let mut v = vm(160);
                                skb_ctx(&mut v, peer, v6_socket);
                                if flags != 0 {
                                    v.put(G.dests, &lpm_key(128, mapped(peer)), &flags.to_ne_bytes());
                                }
                                v.put(G.config, &0u32.to_ne_bytes(), &u32::from(any_blocked).to_ne_bytes());
                                let val = owner_value(lan, SLOT_A);
                                match owner {
                                    Owner::Socket => v.put(G.cookies, &v.cookie.to_ne_bytes(), &val.to_ne_bytes()),
                                    Owner::Cgroup => v.put(G.cgroups, &v.skb_cgroup.to_ne_bytes(), &val.to_ne_bytes()),
                                    _ => {}
                                }
                                let effective = match owner {
                                    Owner::Socket => val,
                                    Owner::Cgroup if skb_cgroup => val,
                                    _ => 0,
                                };
                                let checked = effective != 0 || any_blocked;
                                let dropped = checked && decide(effective, flags);
                                let ctx = format!("peer {peer} v6 socket {v6_socket} egress {egress} skb_cgroup {skb_cgroup} {owner:?} blocked {any_blocked} lan {lan} flags {flags}");

                                assert_eq!(v.run(&p), u64::from(!dropped), "{ctx}");
                                assert_eq!(v.looked_up(G.dests), checked, "the trie only when needed: {ctx}");
                                let counted = v.entries(COUNTERS);
                                if dropped {
                                    assert!(counted.is_empty(), "dropped packets aren't counted: {ctx}");
                                } else {
                                    assert_eq!(counted.len(), 1, "{ctx}");
                                    let half = if egress { 8 } else { 0 };
                                    assert_eq!(u64::from_ne_bytes(counted[0].1[half..half + 8].try_into().unwrap()), 100, "{ctx}");
                                    assert_eq!(u64::from_ne_bytes(counted[0].1[8 - half..16 - half].try_into().unwrap()), 0, "{ctx}");
                                    v.run(&p);
                                    let again = v.entries(COUNTERS);
                                    assert_eq!(u64::from_ne_bytes(again[0].1[half..half + 8].try_into().unwrap()), 200, "{ctx}");
                                }
                                assert!(v.ctx_reads.iter().all(|o| SKB_READS.iter().any(|r| r.contains(o))), "{ctx}: {:?}", v.ctx_reads);
                            }
                        }
                    }
                }
            }
        }
    }
    // No socket: nothing to count or check.
    let mut v = vm(160);
    v.cookie = 0;
    assert_eq!(v.run(&skb_program(COUNTERS, G, true, true)), 1);
    assert!(v.entries(COUNTERS).is_empty());
}

#[test]
fn records_of_allowed_calls_match_the_parser() {
    // The accept program's record (inbound, the listener's port), on the VM.
    let p = accept_program(FLOWS, INSERTS);
    let mut v = vm(80);
    v.ctx[SO_OP as usize..SO_OP as usize + 4].copy_from_slice(&(BPF_SOCK_OPS_PASSIVE_ESTABLISHED_CB as u32).to_ne_bytes());
    v.ctx[SO_FAMILY as usize..SO_FAMILY as usize + 4].copy_from_slice(&2u32.to_ne_bytes());
    v.ctx[SO_REMOTE_IP4 as usize..SO_REMOTE_IP4 as usize + 4].copy_from_slice(&[198, 51, 100, 9]);
    // remote_port: the big-endian port in the upper half (little-endian hosts).
    let rp: u32 = if cfg!(target_endian = "little") { u32::from(51000u16.to_be()) << 16 } else { 51000 };
    v.ctx[SO_REMOTE_PORT as usize..SO_REMOTE_PORT as usize + 4].copy_from_slice(&rp.to_ne_bytes());
    v.ctx[SO_LOCAL_PORT as usize..SO_LOCAL_PORT as usize + 4].copy_from_slice(&8080u32.to_ne_bytes());
    assert_eq!(v.run(&p), 1);
    let flows = v.entries(FLOWS);
    assert_eq!(flows.len(), 1);
    let r = FlowRecord::parse(&flows[0].1).unwrap();
    assert_eq!((r.remote, r.local_port, r.inbound), ("198.51.100.9:51000".parse().unwrap(), 8080, true));
    assert_eq!(v.entries(INSERTS)[0].1, 1u64.to_ne_bytes());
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
fn attempt_record_parse() {
    let mut k = [0u8; ATTEMPT_KEY_SIZE as usize];
    k[0..4].copy_from_slice(&5u32.to_ne_bytes());
    k[4..8].copy_from_slice(&99u32.to_ne_bytes());
    k[8] = 2;
    k[9] = 17;
    k[10..12].copy_from_slice(&53u16.to_be_bytes());
    k[16..32].copy_from_slice(&mapped("192.0.2.1".parse().unwrap()));
    assert_eq!(AttemptRecord::parse(&k), Some(AttemptRecord { slot: 5, tgid: 99, protocol: 17, remote: "192.0.2.1:53".parse().unwrap() }));
    assert_eq!(AttemptRecord::parse(&k[..20]), None);
}

#[test]
fn encoding() {
    let i = Insn::new(MOV64_REG, R6, R1, 0, 0).encode();
    assert_eq!(i[0], 0xbf);
    #[cfg(target_endian = "little")]
    assert_eq!(i[1], 0x16);
    let j = Insn::new(JEQ_IMM, R0, 0, 22, 0).encode();
    assert_eq!(i16::from_ne_bytes([j[2], j[3]]), 22);
    assert_eq!(MAPPED_WORD.to_ne_bytes(), [0, 0, 0xff, 0xff]);
}
