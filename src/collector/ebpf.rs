//! Exact UDP (and QUIC) bytes on Linux (§6.1, M4): cgroup-skb counters.
//!
//! Two tiny eBPF programs, on the root cgroup's ingress and egress hooks,
//! add each packet's length to a per-socket counter keyed by the kernel's
//! socket cookie. The collector reads the counter of every UDP socket that
//! sock_diag lists (it reports the same cookie). The programs read
//! `skb->len` and the socket cookie, nothing else: no payload, no headers
//! (P3). They always let the packet through.
//!
//! The bytecode is assembled here, instruction by instruction, so no BPF
//! toolchain is needed to build farfield. The attachments are BPF links:
//! they go away with farfieldd, even if it crashes. Needs Linux 5.7 or newer
//! (5.11 or newer for map memory without RLIMIT_MEMLOCK), cgroup v2, and
//! CAP_BPF with CAP_NET_ADMIN; farfieldd's `--udp-bytes` turns it on.
//!
//! Counted bytes are IP packet lengths (headers included) since the
//! programs were attached.

/// Counters kept; least recently used sockets are evicted first.
pub const MAX_SOCKETS: u32 = 65_536;
/// Value layout: bytes in, then bytes out (u64 each).
pub const VALUE_SIZE: u32 = 16;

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
const LDX_W: u8 = 0x61;
const STX_DW: u8 = 0x7b;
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
const FN_GET_SOCKET_COOKIE: i32 = 46;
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
    let map = |dst| [Insn::new(LD_IMM64, dst, PSEUDO_MAP_FD, 0, map_fd), Insn::new(0, 0, 0, 0, 0)];
    let mut p = vec![
        Insn::new(MOV64_REG, R6, R1, 0, 0),
        Insn::new(CALL, 0, 0, 0, FN_GET_SOCKET_COOKIE),
        Insn::new(JEQ_IMM, R0, 0, 22, 0),
        Insn::new(STX_DW, R10, R0, KEY, 0),
    ];
    p.extend(map(R1));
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
    p.extend(map(R1));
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

#[cfg(target_os = "linux")]
pub use sys::UdpCounters;

#[cfg(target_os = "linux")]
mod sys {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    use anyhow::{bail, Context, Result};

    use super::{counter_program, MAX_SOCKETS, VALUE_SIZE};

    const BPF_MAP_CREATE: libc::c_long = 0;
    const BPF_MAP_LOOKUP_ELEM: libc::c_long = 1;
    const BPF_PROG_LOAD: libc::c_long = 5;
    const BPF_LINK_CREATE: libc::c_long = 28;
    const BPF_MAP_TYPE_LRU_HASH: u32 = 9;
    const BPF_PROG_TYPE_CGROUP_SKB: u32 = 8;
    const BPF_CGROUP_INET_INGRESS: u32 = 0;
    const BPF_CGROUP_INET_EGRESS: u32 = 1;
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

    /// Per-socket byte counters, live while this value is.
    pub struct UdpCounters {
        map: OwnedFd,
        /// The two BPF links; dropping them detaches the programs.
        _links: Vec<OwnedFd>,
    }

    impl UdpCounters {
        pub fn attach() -> Result<Self> {
            let cgroup = cgroup2_root()?;
            let mut a = Attr::new().u32(0, BPF_MAP_TYPE_LRU_HASH).u32(4, 8).u32(8, VALUE_SIZE).u32(12, MAX_SOCKETS);
            let map = owned(bpf(BPF_MAP_CREATE, &mut a).context("creating the counter map (needs CAP_BPF; Linux 5.11+ or a higher RLIMIT_MEMLOCK)")?);
            let mut links = Vec::new();
            for (egress, attach) in [(false, BPF_CGROUP_INET_INGRESS), (true, BPF_CGROUP_INET_EGRESS)] {
                let prog = load(map.as_raw_fd(), egress, attach)?;
                let mut a = Attr::new().u32(0, prog.as_raw_fd() as u32).u32(4, cgroup.as_raw_fd() as u32).u32(8, attach);
                let link = bpf(BPF_LINK_CREATE, &mut a).context("attaching to the root cgroup (needs CAP_NET_ADMIN and Linux 5.7+)")?;
                links.push(owned(link));
            }
            Ok(UdpCounters { map, _links: links })
        }

        /// Bytes in and out for a socket cookie; `None` if the socket has
        /// moved no packets since the counters were attached (or was
        /// evicted).
        pub fn get(&self, cookie: u64) -> Option<(u64, u64)> {
            if cookie == 0 {
                return None;
            }
            let key = cookie.to_ne_bytes();
            let mut value = [0u8; VALUE_SIZE as usize];
            let mut a = Attr::new().u32(0, self.map.as_raw_fd() as u32).u64(8, key.as_ptr() as u64).u64(16, value.as_mut_ptr() as u64);
            bpf(BPF_MAP_LOOKUP_ELEM, &mut a).ok()?;
            let half = |i: usize| u64::from_ne_bytes(value[i..i + 8].try_into().unwrap_or([0; 8]));
            Some((half(0), half(8)))
        }
    }

    fn load(map_fd: i32, egress: bool, attach: u32) -> Result<OwnedFd> {
        let insns: Vec<u8> = counter_program(map_fd, egress).into_iter().flat_map(|i| i.encode()).collect();
        let license = CString::new("MIT").expect("no NUL");
        let name: &[u8] = if egress { b"farfield_out" } else { b"farfield_in" };
        let mut log = vec![0u8; 64 * 1024];
        let attr = |log_level: u32, log: &mut [u8]| {
            let mut a = Attr::new()
                .u32(0, BPF_PROG_TYPE_CGROUP_SKB)
                .u32(4, (insns.len() / 8) as u32)
                .u64(8, insns.as_ptr() as u64)
                .u64(16, license.as_ptr() as u64)
                .u32(68, attach);
            if log_level > 0 {
                a = a.u32(24, log_level).u32(28, log.len() as u32).u64(32, log.as_mut_ptr() as u64);
            }
            a.0[48..48 + name.len()].copy_from_slice(name);
            a
        };
        match bpf(BPF_PROG_LOAD, &mut attr(0, &mut log)) {
            Ok(fd) => Ok(owned(fd)),
            Err(e) => {
                // Load again with the verifier's log, for the error.
                let _ = bpf(BPF_PROG_LOAD, &mut attr(1, &mut log));
                let text = String::from_utf8_lossy(&log[..log.iter().position(|&b| b == 0).unwrap_or(0)]).into_owned();
                let last: Vec<&str> = text.lines().rev().take(3).collect();
                bail!("loading the counter program: {e}{}", if last.is_empty() { String::new() } else { format!(" (verifier: {})", last.join(" / ")) })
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

    #[test]
    fn program_shape() {
        for egress in [false, true] {
            let p = counter_program(42, egress);
            assert_eq!(p.len(), 27);
            // Every jump lands where the listing says.
            assert_eq!(target(&p, 2), 25, "no socket → out");
            assert_eq!(target(&p, 9), 13, "not found → insert");
            assert_eq!(target(&p, 12), 25, "added → out");
            // It always passes the packet: out sets r0 = 1, and the only
            // exit follows it.
            assert_eq!(p[25], Insn::new(MOV64_IMM, R0, 0, 0, 1));
            assert_eq!(p[26].code, EXIT);
            assert_eq!(p.iter().filter(|i| i.code == EXIT).count(), 1);
            // Both map loads carry the fd, in two slots.
            for at in [4, 17] {
                assert_eq!((p[at].code, p[at].src, p[at].imm), (LD_IMM64, PSEUDO_MAP_FD, 42));
                assert_eq!(p[at + 1], Insn::new(0, 0, 0, 0, 0));
            }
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
    fn encoding() {
        let i = Insn::new(MOV64_REG, R6, R1, 0, 0).encode();
        assert_eq!(i[0], 0xbf);
        #[cfg(target_endian = "little")]
        assert_eq!(i[1], 0x16);
        let j = Insn::new(JEQ_IMM, R0, 0, 22, 0).encode();
        assert_eq!(i16::from_ne_bytes([j[2], j[3]]), 22);
    }
}
