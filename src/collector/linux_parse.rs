//! Pure parsers for Linux kernel interfaces: `/proc/net/{tcp,udp}{,6}`,
//! `/proc/<pid>/{stat,status,maps,fdinfo}` and `sock_diag` netlink messages.
//!
//! Compiled on every platform so the tests and fuzzing (SEC-5) run anywhere.
//! None of these functions panic on malformed input.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcNetEntry {
    pub local: SocketAddr,
    pub remote: SocketAddr,
    pub state: u8,
    pub uid: u32,
    pub inode: u64,
}

pub const TCP_ESTABLISHED: u8 = 0x01;
pub const TCP_LISTEN: u8 = 0x0A;
pub const UDP_UNCONNECTED: u8 = 0x07;

pub fn tcp_state_name(s: u8) -> &'static str {
    match s {
        0x01 => "Established",
        0x02 => "SynSent",
        0x03 => "SynRecv",
        0x04 => "FinWait1",
        0x05 => "FinWait2",
        0x06 => "TimeWait",
        0x07 => "Close",
        0x08 => "CloseWait",
        0x09 => "LastAck",
        0x0A => "Listen",
        0x0B => "Closing",
        _ => "Unknown",
    }
}

/// `/proc/net/tcp` style tables. The header line is skipped.
pub fn parse_proc_net(text: &str) -> Vec<ProcNetEntry> {
    text.lines().skip(1).filter_map(parse_proc_net_line).collect()
}

fn parse_proc_net_line(line: &str) -> Option<ProcNetEntry> {
    let f: Vec<&str> = line.split_whitespace().collect();
    if f.len() < 10 {
        return None;
    }
    Some(ProcNetEntry {
        local: parse_hex_endpoint(f[1])?,
        remote: parse_hex_endpoint(f[2])?,
        state: u8::from_str_radix(f[3], 16).ok()?,
        uid: f[7].parse().ok()?,
        inode: f[9].parse().ok()?,
    })
}

/// `0100007F:0035` (IPv4, host byte order words) or 32 hex digits for IPv6.
pub fn parse_hex_endpoint(s: &str) -> Option<SocketAddr> {
    let (addr, port) = s.split_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    let ip = match addr.len() {
        8 => {
            let v = u32::from_str_radix(addr, 16).ok()?;
            IpAddr::V4(Ipv4Addr::from(v.to_le_bytes()))
        }
        32 => {
            let mut bytes = [0u8; 16];
            for w in 0..4 {
                let v = u32::from_str_radix(addr.get(w * 8..w * 8 + 8)?, 16).ok()?;
                bytes[w * 4..w * 4 + 4].copy_from_slice(&v.to_le_bytes());
            }
            IpAddr::V6(Ipv6Addr::from(bytes))
        }
        _ => return None,
    };
    Some(SocketAddr::new(ip, port))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stat {
    pub comm: String,
    pub ppid: u32,
    /// utime + stime, in clock ticks.
    pub cpu_ticks: u64,
    /// Start time after boot, in clock ticks.
    pub start_ticks: u64,
}

/// `/proc/<pid>/stat`. The command name sits in parentheses and may itself
/// contain spaces and parentheses, so fields are counted from the last `)`.
pub fn parse_stat(text: &str) -> Option<Stat> {
    let open = text.find('(')?;
    let close = text.rfind(')')?;
    let comm = text.get(open + 1..close)?.to_string();
    let rest: Vec<&str> = text.get(close + 1..)?.split_whitespace().collect();
    // rest[0] = state (field 3); field N is rest[N - 3].
    let field = |n: usize| rest.get(n - 3).and_then(|v| v.parse::<u64>().ok());
    Some(Stat { comm, ppid: field(4)? as u32, cpu_ticks: field(14)?.saturating_add(field(15)?), start_ticks: field(22)? })
}

/// Real UID from `/proc/<pid>/status`.
pub fn parse_status_uid(text: &str) -> Option<u32> {
    text.lines().find_map(|l| l.strip_prefix("Uid:")).and_then(|r| r.split_whitespace().next()).and_then(|v| v.parse().ok())
}

/// File paths mapped into a process (`/proc/<pid>/maps`).
pub fn parse_maps_paths(text: &str) -> Vec<String> {
    let mut out: Vec<String> = text
        .lines()
        .filter_map(|l| {
            // address perms offset dev inode pathname
            let mut it = l.splitn(6, char::is_whitespace).filter(|s| !s.is_empty());
            let _ = (it.next()?, it.next()?, it.next()?, it.next()?, it.next()?);
            let path = l.split_whitespace().skip(5).collect::<Vec<_>>().join(" ");
            path.starts_with('/').then_some(path)
        })
        .collect();
    out.sort();
    out.dedup();
    out
}

/// DRM fdinfo: `drm-client-id` and the sum of `drm-engine-*` busy times (ns).
pub fn parse_drm_fdinfo(text: &str) -> Option<(u64, u64)> {
    let mut client = None;
    let mut ns: u64 = 0;
    for l in text.lines() {
        let Some((k, v)) = l.split_once(':') else { continue };
        let v = v.trim();
        if k == "drm-client-id" {
            client = v.parse().ok();
        } else if k.starts_with("drm-engine-") && !k.starts_with("drm-engine-capacity") {
            if let Some(n) = v.strip_suffix(" ns").and_then(|n| n.trim().parse::<u64>().ok()) {
                ns = ns.saturating_add(n);
            }
        }
    }
    client.map(|c| (c, ns))
}

// ------------------------------------------------------------ sock_diag

pub const NETLINK_SOCK_DIAG: i32 = 4;
pub const SOCK_DIAG_BY_FAMILY: u16 = 20;
const NLM_F_REQUEST: u16 = 0x1;
const NLM_F_DUMP: u16 = 0x300;
pub const NLMSG_ERROR: u16 = 2;
pub const NLMSG_DONE: u16 = 3;
const INET_DIAG_INFO: u16 = 2;
pub const IPPROTO_TCP: u8 = 6;
pub const IPPROTO_UDP: u8 = 17;
const TCPI_BYTES_ACKED: usize = 120;
const TCPI_BYTES_RECEIVED: usize = 128;

/// A `SOCK_DIAG_BY_FAMILY` dump request for every socket of a family and
/// protocol (TCP or UDP), asking TCP for `tcp_info` (byte counters). Built
/// from typed fields, never from strings (SEC-3).
pub fn diag_request(family: u8, protocol: u8, seq: u32) -> Vec<u8> {
    let mut b = Vec::with_capacity(16 + 56);
    let len: u32 = 16 + 56;
    b.extend_from_slice(&len.to_ne_bytes());
    b.extend_from_slice(&SOCK_DIAG_BY_FAMILY.to_ne_bytes());
    b.extend_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes());
    b.extend_from_slice(&seq.to_ne_bytes());
    b.extend_from_slice(&0u32.to_ne_bytes());
    // inet_diag_req_v2
    b.push(family);
    b.push(protocol);
    b.push(if protocol == IPPROTO_TCP { 1 << (INET_DIAG_INFO - 1) } else { 0 });
    b.push(0);
    b.extend_from_slice(&u32::MAX.to_ne_bytes()); // all states
    b.extend_from_slice(&[0u8; 48]); // inet_diag_sockid: match all
    b
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiagEntry {
    pub family: u8,
    pub state: u8,
    pub local: SocketAddr,
    pub remote: SocketAddr,
    pub uid: u32,
    pub inode: u64,
    /// The kernel's socket cookie, as eBPF's `bpf_get_socket_cookie` sees
    /// it (0 when unknown).
    pub cookie: u64,
    pub bytes_acked: Option<u64>,
    pub bytes_received: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiagChunk {
    Entries(Vec<DiagEntry>),
    Done(Vec<DiagEntry>),
    Error(i32),
}

fn u16_ne(b: &[u8], i: usize) -> Option<u16> {
    Some(u16::from_ne_bytes(b.get(i..i + 2)?.try_into().ok()?))
}
fn u32_ne(b: &[u8], i: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(b.get(i..i + 4)?.try_into().ok()?))
}
fn u64_ne(b: &[u8], i: usize) -> Option<u64> {
    Some(u64::from_ne_bytes(b.get(i..i + 8)?.try_into().ok()?))
}

/// Parses one `recv()` buffer of netlink messages.
pub fn parse_diag(buf: &[u8]) -> DiagChunk {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + 16 <= buf.len() {
        let Some(len) = u32_ne(buf, off).map(|l| l as usize) else { break };
        let Some(ty) = u16_ne(buf, off + 4) else { break };
        if len < 16 || off + len > buf.len() {
            break;
        }
        let body = &buf[off + 16..off + len];
        match ty {
            NLMSG_DONE => return DiagChunk::Done(out),
            NLMSG_ERROR => return DiagChunk::Error(body.get(0..4).and_then(|b| b.try_into().ok()).map(i32::from_ne_bytes).unwrap_or(-1)),
            SOCK_DIAG_BY_FAMILY => {
                if let Some(e) = parse_diag_msg(body) {
                    out.push(e);
                }
            }
            _ => {}
        }
        off += (len + 3) & !3;
    }
    DiagChunk::Entries(out)
}

fn parse_diag_msg(b: &[u8]) -> Option<DiagEntry> {
    if b.len() < 72 {
        return None;
    }
    let family = b[0];
    let state = b[1];
    let sport = u16::from_be_bytes([b[4], b[5]]);
    let dport = u16::from_be_bytes([b[6], b[7]]);
    let (src, dst) = match family {
        2 => (IpAddr::V4(Ipv4Addr::new(b[8], b[9], b[10], b[11])), IpAddr::V4(Ipv4Addr::new(b[24], b[25], b[26], b[27]))),
        10 => {
            let s: [u8; 16] = b[8..24].try_into().ok()?;
            let d: [u8; 16] = b[24..40].try_into().ok()?;
            (IpAddr::V6(Ipv6Addr::from(s)), IpAddr::V6(Ipv6Addr::from(d)))
        }
        _ => return None,
    };
    let uid = u32_ne(b, 64)?;
    let inode = u64::from(u32_ne(b, 68)?);
    // inet_diag_sockid.idiag_cookie: two u32, low half first.
    let cookie = u64::from(u32_ne(b, 44)?) | (u64::from(u32_ne(b, 48)?) << 32);
    let mut e = DiagEntry {
        family,
        state,
        local: SocketAddr::new(src, sport),
        remote: SocketAddr::new(dst, dport),
        uid,
        inode,
        cookie,
        bytes_acked: None,
        bytes_received: None,
    };
    // rtattrs
    let mut off = 72;
    while off + 4 <= b.len() {
        let alen = u16_ne(b, off)? as usize;
        let aty = u16_ne(b, off + 2)?;
        if alen < 4 || off + alen > b.len() {
            break;
        }
        if aty == INET_DIAG_INFO {
            let info = &b[off + 4..off + alen];
            e.bytes_acked = u64_ne(info, TCPI_BYTES_ACKED);
            e.bytes_received = u64_ne(info, TCPI_BYTES_RECEIVED);
        }
        off += (alen + 3) & !3;
    }
    Some(e)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TCP: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 3500007F:0035 00000000:0000 0A 00000000:00000000 00:00000000 00000000   101        0 23456 1 0000000000000000 100 0 0 10 0
   1: 1401A8C0:C350 22D8B85D:01BB 01 00000000:00000000 02:000A7D2D 00000000  1000        0 98765 2 0000000000000000 20 4 30 10 -1
";
    const TCP6: &str = "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000001000000:0277 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 3456 1 0000000000000000 100 0 0 10 0
   1: 0000000000000000FFFF00001401A8C0:D2F0 0000000000000000FFFF000022D8B85D:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 7777 1 0000000000000000 20 4 30 10 -1
";

    #[test]
    fn proc_net_v4() {
        let v = parse_proc_net(TCP);
        assert_eq!(v.len(), 2);
        assert_eq!(v[0].local, "127.0.0.53:53".parse().unwrap());
        assert_eq!(v[0].state, TCP_LISTEN);
        assert_eq!(v[0].uid, 101);
        assert_eq!(v[1].local, "192.168.1.20:50000".parse().unwrap());
        assert_eq!(v[1].remote, "93.184.216.34:443".parse().unwrap());
        assert_eq!(v[1].inode, 98765);
    }

    #[test]
    fn proc_net_v6() {
        let v = parse_proc_net(TCP6);
        assert_eq!(v[0].local, "[::1]:631".parse().unwrap());
        assert_eq!(v[1].remote, "[::ffff:93.184.216.34]:443".parse().unwrap());
    }

    #[test]
    fn stat_with_odd_comm() {
        let s = "1234 (my (weird) proc) S 1 1234 1234 0 -1 4194560 100 0 0 0 250 50 0 0 20 0 1 0 98765 1000 100 18446744073709551615 0 0 0 0 0 0 0 0 0 0 0 0 17 3 0 0 0 0 0";
        let st = parse_stat(s).unwrap();
        assert_eq!(st.comm, "my (weird) proc");
        assert_eq!(st.ppid, 1);
        assert_eq!(st.cpu_ticks, 300);
        assert_eq!(st.start_ticks, 98765);
        assert!(parse_stat("garbage").is_none());
        assert!(parse_stat("1 (x) S").is_none());
    }

    #[test]
    fn status_uid() {
        assert_eq!(parse_status_uid("Name:\tbash\nUid:\t1000\t1000\t1000\t1000\n"), Some(1000));
        assert_eq!(parse_status_uid("Name:\tbash\n"), None);
    }

    #[test]
    fn maps() {
        let m = "7f0000000000-7f0000100000 r--s 00000000 fd:01 123 /home/u/models/qwen 2.5.gguf
7f0000100000-7f0000200000 r-xp 00000000 fd:01 124 /usr/lib/libc.so.6
7ffd00000000-7ffd00021000 rw-p 00000000 00:00 0 [stack]
7f0000300000-7f0000400000 rw-p 00000000 00:00 0
";
        let p = parse_maps_paths(m);
        assert_eq!(p, vec!["/home/u/models/qwen 2.5.gguf".to_string(), "/usr/lib/libc.so.6".to_string()]);
    }

    #[test]
    fn drm_fdinfo() {
        let t = "pos:\t0\nflags:\t02100002\ndrm-driver:\ti915\ndrm-client-id:\t42\ndrm-engine-render:\t123456 ns\ndrm-engine-video:\t1000 ns\ndrm-engine-capacity-render:\t2\n";
        assert_eq!(parse_drm_fdinfo(t), Some((42, 124_456)));
        assert_eq!(parse_drm_fdinfo("pos: 0\n"), None);
    }

    fn diag_msg(family: u8, inode: u32, acked: u64, recv: u64) -> Vec<u8> {
        let mut body = vec![0u8; 72];
        body[0] = family;
        body[1] = 1;
        body[4..6].copy_from_slice(&50000u16.to_be_bytes());
        body[6..8].copy_from_slice(&443u16.to_be_bytes());
        body[8..12].copy_from_slice(&[192, 168, 1, 20]);
        body[24..28].copy_from_slice(&[93, 184, 216, 34]);
        body[64..68].copy_from_slice(&1000u32.to_ne_bytes());
        body[68..72].copy_from_slice(&inode.to_ne_bytes());
        body[44..48].copy_from_slice(&0xdead_beefu32.to_ne_bytes());
        body[48..52].copy_from_slice(&7u32.to_ne_bytes());
        let mut info = vec![0u8; 232];
        info[120..128].copy_from_slice(&acked.to_ne_bytes());
        info[128..136].copy_from_slice(&recv.to_ne_bytes());
        let alen = (4 + info.len()) as u16;
        body.extend_from_slice(&alen.to_ne_bytes());
        body.extend_from_slice(&INET_DIAG_INFO.to_ne_bytes());
        body.extend_from_slice(&info);
        let mut msg = Vec::new();
        msg.extend_from_slice(&((16 + body.len()) as u32).to_ne_bytes());
        msg.extend_from_slice(&SOCK_DIAG_BY_FAMILY.to_ne_bytes());
        msg.extend_from_slice(&2u16.to_ne_bytes());
        msg.extend_from_slice(&1u32.to_ne_bytes());
        msg.extend_from_slice(&0u32.to_ne_bytes());
        msg.extend_from_slice(&body);
        msg
    }

    #[test]
    fn diag_roundtrip() {
        let mut buf = diag_msg(2, 98765, 4096, 1_000_000);
        buf.extend(diag_msg(2, 5, 1, 2));
        match parse_diag(&buf) {
            DiagChunk::Entries(v) => {
                assert_eq!(v.len(), 2);
                assert_eq!(v[0].inode, 98765);
                assert_eq!(v[0].cookie, (7 << 32) | 0xdead_beef);
                assert_eq!(v[0].local, "192.168.1.20:50000".parse().unwrap());
                assert_eq!(v[0].remote, "93.184.216.34:443".parse().unwrap());
                assert_eq!(v[0].bytes_acked, Some(4096));
                assert_eq!(v[0].bytes_received, Some(1_000_000));
            }
            other => panic!("{other:?}"),
        }
        let mut done = vec![0u8; 20];
        done[0..4].copy_from_slice(&20u32.to_ne_bytes());
        done[4..6].copy_from_slice(&NLMSG_DONE.to_ne_bytes());
        assert!(matches!(parse_diag(&done), DiagChunk::Done(v) if v.is_empty()));
        assert_eq!(diag_request(2, IPPROTO_TCP, 7).len(), 72);
        let udp = diag_request(10, IPPROTO_UDP, 7);
        assert_eq!((udp[16], udp[17], udp[18]), (10, IPPROTO_UDP, 0), "UDP asks for no tcp_info");
    }

    proptest::proptest! {
        #[test]
        fn parsers_never_panic(data in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..512), text in "\\PC{0,400}") {
            let _ = parse_diag(&data);
            let _ = parse_proc_net(&text);
            let _ = parse_stat(&text);
            let _ = parse_maps_paths(&text);
            let _ = parse_drm_fdinfo(&text);
            let _ = parse_status_uid(&text);
        }
    }
}
