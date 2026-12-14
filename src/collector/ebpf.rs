//! Event-based capture on Linux (§6.1, F-OBS-5, M4): eBPF on the root cgroup.
//!
//! Two kinds of tiny programs, attached to the root cgroup:
//!
//! - **Counters** (cgroup-skb ingress and egress) add each packet's length to
//!   a per-socket counter keyed by the kernel's socket cookie. They give UDP
//!   and QUIC sockets the byte counts Linux doesn't keep, and short-lived
//!   flows their bytes.
//! - **Flow records** (cgroup sock_addr: `connect` for IPv4 and IPv6,
//!   `sendmsg` for unconnected UDP) note, per socket cookie, who opened the
//!   flow (pid, uid, command name, cgroup), where to (address, port,
//!   protocol) and when. A flow that opens and closes between two samples
//!   is then still reported, once, with its bytes.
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
//! included, since attachment. Inbound connections accepted by a listener
//! don't pass a `connect` hook, so short inbound flows are not recorded.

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

// `struct bpf_sock_addr` offsets.
const SA_USER_IP4: i16 = 4;
const SA_USER_IP6: i16 = 8;
const SA_USER_PORT: i16 = 24;
const SA_PROTOCOL: i16 = 36;

// Flow record layout on the program's stack (value at FR, key at FR_KEY).
const FR: i16 = -64;
const FR_KEY: i16 = -72;
const FR_TGID: i16 = FR;
const FR_UID: i16 = FR + 4;
const FR_FAMILY: i16 = FR + 8;
const FR_PROTO: i16 = FR + 9;
const FR_PORT: i16 = FR + 10;
const FR_ADDR: i16 = FR + 16;
const FR_CGROUP: i16 = FR + 32;
const FR_OPENED: i16 = FR + 40;
const FR_COMM: i16 = FR + 48;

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

/// The flow-record program for a `connect` or `sendmsg` hook of one
/// family. It records the first destination a socket uses, once
/// (BPF_NOEXIST), and always allows the call.
///
/// ```text
///     r6 = r1                              ctx
///     call get_socket_cookie; if r0 == 0 goto out
///     key = r0; value = 0
///     value.tgid = pid_tgid >> 32; value.uid = uid_gid (low half)
///     value.family, .proto = ctx->protocol, .port = ctx->user_port
///     value.addr = ctx->user_ip4 | ctx->user_ip6[0..4]
///     value.cgroup = cgroup id               (if available)
///     value.opened = ktime_get_ns
///     value.comm = current comm              (if available)
///     map_update_elem(map, &key, &value, BPF_NOEXIST)
/// out:
///     r0 = 1; exit                           always allow
/// ```
pub fn flow_program(map_fd: i32, v6: bool, h: FlowHelpers) -> Vec<Insn> {
    let mut p = vec![
        Insn::new(MOV64_REG, R6, R1, 0, 0),
        Insn::new(CALL, 0, 0, 0, FN_GET_SOCKET_COOKIE),
        // patched to jump to `out`
        Insn::new(JEQ_IMM, R0, 0, 0, 0),
        Insn::new(STX_DW, R10, R0, FR_KEY, 0),
    ];
    let to_out = 2;
    for i in 0..8 {
        p.push(Insn::new(ST_DW, R10, 0, FR + 8 * i, 0));
    }
    p.extend([
        Insn::new(CALL, 0, 0, 0, FN_GET_CURRENT_PID_TGID),
        Insn::new(RSH64_IMM, R0, 0, 0, 32),
        Insn::new(STX_W, R10, R0, FR_TGID, 0),
        Insn::new(CALL, 0, 0, 0, FN_GET_CURRENT_UID_GID),
        Insn::new(STX_W, R10, R0, FR_UID, 0),
        Insn::new(MOV64_IMM, R1, 0, 0, if v6 { 10 } else { 2 }),
        Insn::new(STX_B, R10, R1, FR_FAMILY, 0),
        Insn::new(LDX_W, R1, R6, SA_PROTOCOL, 0),
        Insn::new(STX_B, R10, R1, FR_PROTO, 0),
        Insn::new(LDX_W, R1, R6, SA_USER_PORT, 0),
        Insn::new(STX_H, R10, R1, FR_PORT, 0),
    ]);
    if v6 {
        for i in 0..4 {
            p.push(Insn::new(LDX_W, R1, R6, SA_USER_IP6 + 4 * i, 0));
            p.push(Insn::new(STX_W, R10, R1, FR_ADDR + 4 * i, 0));
        }
    } else {
        p.push(Insn::new(LDX_W, R1, R6, SA_USER_IP4, 0));
        p.push(Insn::new(STX_W, R10, R1, FR_ADDR, 0));
    }
    if h.cgroup {
        p.push(Insn::new(CALL, 0, 0, 0, FN_GET_CURRENT_CGROUP_ID));
        p.push(Insn::new(STX_DW, R10, R0, FR_CGROUP, 0));
    }
    p.push(Insn::new(CALL, 0, 0, 0, FN_KTIME_GET_NS));
    p.push(Insn::new(STX_DW, R10, R0, FR_OPENED, 0));
    if h.comm {
        p.extend([
            Insn::new(MOV64_REG, R1, R10, 0, 0),
            Insn::new(ADD64_IMM, R1, 0, 0, FR_COMM as i32),
            Insn::new(MOV64_IMM, R2, 0, 0, 16),
            Insn::new(CALL, 0, 0, 0, FN_GET_CURRENT_COMM),
        ]);
    }
    p.extend(load_map(R1, map_fd));
    p.extend([
        Insn::new(MOV64_REG, R2, R10, 0, 0),
        Insn::new(ADD64_IMM, R2, 0, 0, FR_KEY as i32),
        Insn::new(MOV64_REG, R3, R10, 0, 0),
        Insn::new(ADD64_IMM, R3, 0, 0, FR as i32),
        Insn::new(MOV64_IMM, R4, 0, 0, BPF_NOEXIST),
        Insn::new(CALL, 0, 0, 0, FN_MAP_UPDATE_ELEM),
    ]);
    let out = p.len();
    p[to_out].off = (out - to_out - 1) as i16;
    p.extend([Insn::new(MOV64_IMM, R0, 0, 0, 1), Insn::new(EXIT, 0, 0, 0, 0)]);
    p
}

/// One entry of the flow map, as the program wrote it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowRecord {
    pub tgid: u32,
    pub uid: u32,
    /// IPPROTO_TCP or IPPROTO_UDP.
    pub protocol: u8,
    pub remote: std::net::SocketAddr,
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
            cgroup: (cgroup != 0).then_some(cgroup),
            opened_ns: u64_at(40),
            comm,
        })
    }
}

#[cfg(target_os = "linux")]
pub use sys::Ebpf;

#[cfg(target_os = "linux")]
mod sys {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    use anyhow::{bail, Context, Result};

    use super::{counter_program, flow_program, FlowHelpers, FlowRecord, Insn, FLOW_SIZE, MAX_SOCKETS, VALUE_SIZE};

    const BPF_MAP_CREATE: libc::c_long = 0;
    const BPF_MAP_LOOKUP_ELEM: libc::c_long = 1;
    const BPF_MAP_DELETE_ELEM: libc::c_long = 3;
    const BPF_MAP_GET_NEXT_KEY: libc::c_long = 4;
    const BPF_PROG_LOAD: libc::c_long = 5;
    const BPF_LINK_CREATE: libc::c_long = 28;
    const BPF_MAP_TYPE_LRU_HASH: u32 = 9;
    const BPF_PROG_TYPE_CGROUP_SKB: u32 = 8;
    const BPF_PROG_TYPE_CGROUP_SOCK_ADDR: u32 = 18;
    const BPF_CGROUP_INET_INGRESS: u32 = 0;
    const BPF_CGROUP_INET_EGRESS: u32 = 1;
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

    fn create_map(value_size: u32) -> Result<OwnedFd> {
        let mut a = Attr::new().u32(0, BPF_MAP_TYPE_LRU_HASH).u32(4, 8).u32(8, value_size).u32(12, MAX_SOCKETS);
        Ok(owned(bpf(BPF_MAP_CREATE, &mut a).context("creating a map (needs CAP_BPF; Linux 5.11+ or a higher RLIMIT_MEMLOCK)")?))
    }

    fn link(prog: &OwnedFd, cgroup: &OwnedFd, attach: u32) -> Result<OwnedFd> {
        let mut a = Attr::new().u32(0, prog.as_raw_fd() as u32).u32(4, cgroup.as_raw_fd() as u32).u32(8, attach);
        Ok(owned(bpf(BPF_LINK_CREATE, &mut a).context("attaching to the root cgroup (needs CAP_NET_ADMIN and Linux 5.7+)")?))
    }

    /// The eBPF maps and their attachments, live while this value is.
    pub struct Ebpf {
        counters: OwnedFd,
        /// The flow map, when the flow programs loaded.
        flows: Option<OwnedFd>,
        /// Why there is no flow map.
        pub flows_problem: Option<String>,
        /// The links; dropping them detaches the programs.
        _links: Vec<OwnedFd>,
    }

    impl Ebpf {
        pub fn attach() -> Result<Self> {
            let cgroup = cgroup2_root()?;
            let counters = create_map(super::VALUE_SIZE)?;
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
            let (flows, flows_problem) = match attach_flows(&cgroup) {
                Ok((map, l)) => {
                    links.extend(l);
                    (Some(map), None)
                }
                Err(e) => (None, Some(format!("{e:#}"))),
            };
            Ok(Ebpf { counters, flows, flows_problem, _links: links })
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
            lookup(&self.counters, cookie, &mut value)?;
            let half = |i: usize| u64::from_ne_bytes(value[i..i + 8].try_into().unwrap_or([0; 8]));
            Some((half(0), half(8)))
        }

        /// Every recorded flow, by cookie.
        pub fn flows(&self) -> Vec<(u64, FlowRecord)> {
            let Some(map) = &self.flows else { return Vec::new() };
            let mut out = Vec::new();
            let mut key: Option<u64> = None;
            for _ in 0..MAX_SOCKETS {
                let cur = key.map(u64::to_ne_bytes);
                let mut next = [0u8; 8];
                let mut a = Attr::new().u32(0, map.as_raw_fd() as u32).u64(8, cur.as_ref().map_or(0, |k| k.as_ptr() as u64)).u64(16, next.as_mut_ptr() as u64);
                if bpf(BPF_MAP_GET_NEXT_KEY, &mut a).is_err() {
                    break;
                }
                let cookie = u64::from_ne_bytes(next);
                key = Some(cookie);
                let mut value = [0u8; FLOW_SIZE as usize];
                if lookup(map, cookie, &mut value).is_some() {
                    if let Some(r) = FlowRecord::parse(&value) {
                        out.push((cookie, r));
                    }
                }
            }
            out
        }

        /// Drops a flow once it has been reported (or was seen alive).
        pub fn forget(&self, cookie: u64) {
            if let Some(map) = &self.flows {
                let key = cookie.to_ne_bytes();
                let mut a = Attr::new().u32(0, map.as_raw_fd() as u32).u64(8, key.as_ptr() as u64);
                let _ = bpf(BPF_MAP_DELETE_ELEM, &mut a);
            }
        }
    }

    fn lookup(map: &OwnedFd, cookie: u64, value: &mut [u8]) -> Option<()> {
        let key = cookie.to_ne_bytes();
        let mut a = Attr::new().u32(0, map.as_raw_fd() as u32).u64(8, key.as_ptr() as u64).u64(16, value.as_mut_ptr() as u64);
        bpf(BPF_MAP_LOOKUP_ELEM, &mut a).ok().map(|_| ())
    }

    /// The four flow-record programs, with the richest helper set this
    /// kernel accepts.
    fn attach_flows(cgroup: &OwnedFd) -> Result<(OwnedFd, Vec<OwnedFd>)> {
        let map = create_map(FLOW_SIZE)?;
        let fd = map.as_raw_fd();
        let mut last = None;
        for h in FlowHelpers::FALLBACKS {
            match load(&flow_program(fd, false, h), BPF_PROG_TYPE_CGROUP_SOCK_ADDR, BPF_CGROUP_INET4_CONNECT, "farfield_c4") {
                Ok(c4) => {
                    let mut links = vec![link(&c4, cgroup, BPF_CGROUP_INET4_CONNECT)?];
                    for (v6, attach, name) in [
                        (true, BPF_CGROUP_INET6_CONNECT, "farfield_c6"),
                        (false, BPF_CGROUP_UDP4_SENDMSG, "farfield_s4"),
                        (true, BPF_CGROUP_UDP6_SENDMSG, "farfield_s6"),
                    ] {
                        let prog = load(&flow_program(fd, v6, h), BPF_PROG_TYPE_CGROUP_SOCK_ADDR, attach, name)?;
                        links.push(link(&prog, cgroup, attach)?);
                    }
                    return Ok((map, links));
                }
                Err(e) => last = Some(e),
            }
        }
        Err(last.unwrap_or_else(|| anyhow::anyhow!("no flow program loaded")))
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
    /// carry the fd in two slots; no instruction reads anything but the
    /// context fields it lists.
    fn always_allows(p: &[Insn], map_fd: i32) {
        assert_eq!(p.iter().filter(|i| i.code == EXIT).count(), 1);
        assert_eq!(p[p.len() - 1].code, EXIT);
        assert_eq!(p[p.len() - 2], Insn::new(MOV64_IMM, R0, 0, 0, 1));
        for (at, i) in p.iter().enumerate() {
            if i.code == LD_IMM64 {
                assert_eq!((i.src, i.imm), (PSEUDO_MAP_FD, map_fd));
                assert_eq!(p[at + 1], Insn::new(0, 0, 0, 0, 0));
            }
            if i.code == JEQ_IMM || i.code == JA {
                assert!(target(p, at) < p.len());
            }
        }
    }

    #[test]
    fn counter_program_shape() {
        for egress in [false, true] {
            let p = counter_program(42, egress);
            assert_eq!(p.len(), 27);
            always_allows(&p, 42);
            assert_eq!(target(&p, 2), 25, "no socket → out");
            assert_eq!(target(&p, 9), 13, "not found → insert");
            assert_eq!(target(&p, 12), 25, "added → out");
            // P3: the only context read is skb->len, and the only helpers
            // are the cookie and the map, so no packet byte is ever read.
            assert!(p.iter().filter(|i| i.code & 0x07 == 0x01).all(|i| i.code == LDX_W && i.src == R6 && i.off == SKB_LEN));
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
                let p = flow_program(7, v6, h);
                always_allows(&p, 7);
                // No socket → straight to `r0 = 1`.
                assert_eq!(target(&p, 2), p.len() - 2);
                // P3: context reads are the protocol, port and destination
                // address only (offsets 4..24 hold user_ip4 / user_ip6).
                for i in p.iter().filter(|i| i.code & 0x07 == 0x01) {
                    assert_eq!((i.code, i.src), (LDX_W, R6));
                    assert!(i.off == SA_PROTOCOL || i.off == SA_USER_PORT || (SA_USER_IP4..SA_USER_PORT).contains(&i.off), "{i:?}");
                }
                let calls: Vec<i32> = p.iter().filter(|i| i.code == CALL).map(|i| i.imm).collect();
                let mut want = vec![FN_GET_SOCKET_COOKIE, FN_GET_CURRENT_PID_TGID, FN_GET_CURRENT_UID_GID];
                if h.cgroup {
                    want.push(FN_GET_CURRENT_CGROUP_ID);
                }
                want.push(FN_KTIME_GET_NS);
                if h.comm {
                    want.push(FN_GET_CURRENT_COMM);
                }
                want.push(FN_MAP_UPDATE_ELEM);
                assert_eq!(calls, want);
                // Every stack store stays inside the 72 bytes it uses.
                for i in p.iter().filter(|i| matches!(i.code, STX_DW | STX_W | STX_H | STX_B | ST_DW) && i.dst == R10) {
                    assert!((FR_KEY..0).contains(&i.off), "{i:?}");
                }
            }
        }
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
        assert_eq!((r.tgid, r.uid, r.protocol, r.cgroup, r.opened_ns), (4242, 1000, 6, Some(77), 5_000_000));
        assert_eq!(r.remote, "93.184.216.34:443".parse().unwrap());
        assert_eq!(r.comm.as_deref(), Some("curl"));
        // IPv4-mapped IPv6 reads as IPv4; no cgroup or comm reads as None.
        let mut m = [0u8; FLOW_SIZE as usize];
        m[8] = 10;
        m[9] = 17;
        m[26..28].copy_from_slice(&[0xff, 0xff]);
        m[28..32].copy_from_slice(&[1, 2, 3, 4]);
        let r = FlowRecord::parse(&m).unwrap();
        assert_eq!(r.remote.ip(), "1.2.3.4".parse::<std::net::IpAddr>().unwrap());
        assert_eq!((r.cgroup, r.comm), (None, None));
        m[8] = 3;
        assert_eq!(FlowRecord::parse(&m), None, "unknown family");
        assert_eq!(FlowRecord::parse(&m[..10]), None, "short");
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
