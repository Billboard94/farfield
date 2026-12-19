//! Parser for `nettop -L 1 -x -n -J state,bytes_in,bytes_out` CSV (§6.2).
//!
//! `nettop`'s output format is undocumented, so this module is the one place
//! that knows it, and it never panics on malformed input (SEC-5): unknown
//! lines are skipped and counted.
//!
//! Shape of one sample (a header line, then process lines each followed by
//! their flows):
//!
//! ```text
//! ,state,bytes_in,bytes_out,
//! apsd.369,,778817,1981793,
//! tcp4 192.168.178.131:49228<->17.57.146.56:5223,Established,778817,1981793,
//! mDNSResponder.483,,21403336,2308501,
//! udp6 *.5353<->*.*,,9709493,753160,
//! cloudd.620,,8102,8644,
//! quic6 2a02:908::158a.51250<->2a01:b740:a41:e80::14.443,,8102,8644,
//! ```
//!
//! IPv4 endpoints separate the port with `:`, IPv6 endpoints with `.`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::model::{Pid, Proto};
use crate::snapshot::{SockState, SocketRecord};

#[derive(Debug, Clone, PartialEq)]
pub struct NettopProcess {
    pub name: String,
    pub pid: Pid,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct NettopSample {
    pub processes: Vec<NettopProcess>,
    pub sockets: Vec<SocketRecord>,
    pub skipped: usize,
}

/// Is this line the header that starts a new sample?
/// On a terminal nettop adds a leading `time` column: `time,,state,…`.
pub fn is_header(line: &str) -> bool {
    let l = line.trim();
    (l.starts_with(',') || l.starts_with("time,")) && (l.contains("bytes_in") || l.contains("state"))
}

#[derive(Debug, Clone, Copy)]
struct Columns {
    /// The unnamed column holding `name.pid` or the flow description.
    id: usize,
    state: Option<usize>,
    bytes_in: Option<usize>,
    bytes_out: Option<usize>,
    /// Number of header fields, to detect extra commas inside a process name
    /// (NEW-11). The named columns are anchored to the end of the row.
    count: usize,
}

fn columns(header: &str) -> Columns {
    let cols: Vec<&str> = header.trim().split(',').collect();
    let find = |n: &str| cols.iter().position(|c| c.trim() == n);
    Columns { id: find("").unwrap_or(0), state: find("state"), bytes_in: find("bytes_in"), bytes_out: find("bytes_out"), count: cols.len() }
}

/// Parses one complete sample: the header line followed by its rows.
pub fn parse_sample(text: &str) -> NettopSample {
    let mut out = NettopSample::default();
    let mut cols = Columns { id: 0, state: Some(1), bytes_in: Some(2), bytes_out: Some(3), count: 5 };
    let mut current: Option<Pid> = None;
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        if is_header(line) {
            cols = columns(line);
            current = None;
            continue;
        }
        let fields: Vec<&str> = line.split(',').collect();
        // NEW-11: nettop prints the process name unquoted, so a comma in it
        // inserts extra fields before the fixed tail columns. Those columns
        // are anchored to the end of the row, so the shift is the field-count
        // difference; the id field spans cols.id..=cols.id+shift.
        let shift = fields.len() as isize - cols.count as isize;
        if shift < 0 || cols.id + shift as usize >= fields.len() {
            out.skipped += 1;
            continue;
        }
        let shift = shift as usize;
        let first = fields[cols.id..=cols.id + shift].join(",");
        let first = first.trim();
        let get = |i: Option<usize>| i.and_then(|i| fields.get(i + shift)).map(|s| s.trim()).unwrap_or("");
        let num = |i: Option<usize>| -> Option<u64> { get(i).parse().ok() };

        if let Some((proto, endpoints)) = flow_prefix(first) {
            let Some(pid) = current else {
                out.skipped += 1;
                continue;
            };
            let Some((local, remote)) = endpoints.split_once("<->") else {
                out.skipped += 1;
                continue;
            };
            let v6 = first.as_bytes().get(proto_len(first) - 1) == Some(&b'6');
            let Some(local) = parse_endpoint(local, v6) else {
                out.skipped += 1;
                continue;
            };
            let local = local.unwrap_or_else(|| SocketAddr::new(unspecified(v6), 0));
            let remote = parse_endpoint(remote, v6).flatten().filter(|r| !r.ip().is_unspecified());
            let state_text = get(cols.state).to_string();
            let state = match state_text.as_str() {
                "Listen" => SockState::Listen,
                "Established" => SockState::Established,
                "" => SockState::Stateless,
                _ => SockState::Other,
            };
            // Unconnected sockets report the peer as `*`: listening TCP or
            // unconnected UDP.
            let state = match (remote, state, proto) {
                (None, SockState::Stateless, Proto::Tcp) => SockState::Listen,
                (_, s, _) => s,
            };
            let proto = match (proto, remote) {
                (Proto::Udp, Some(r)) if r.port() == 443 || local.port() == 443 => Proto::Quic,
                (p, _) => p,
            };
            out.sockets.push(SocketRecord {
                pid,
                proto,
                local,
                remote,
                state,
                state_text,
                bytes_in: num(cols.bytes_in),
                bytes_out: num(cols.bytes_out),
                key: None,
            });
        } else if let Some((name, pid)) = parse_process(first) {
            current = Some(pid);
            out.processes.push(NettopProcess { name, pid });
        } else {
            out.skipped += 1;
            current = None;
        }
    }
    out
}

fn proto_len(first: &str) -> usize {
    first.find(' ').unwrap_or(1).max(1)
}

fn flow_prefix(first: &str) -> Option<(Proto, &str)> {
    let (kind, rest) = first.split_once(' ')?;
    let proto = match kind {
        "tcp4" | "tcp6" => Proto::Tcp,
        "udp4" | "udp6" => Proto::Udp,
        "quic4" | "quic6" => Proto::Quic,
        _ => return None,
    };
    Some((proto, rest))
}

/// `name.pid`: the name may itself contain dots and spaces.
fn parse_process(s: &str) -> Option<(String, Pid)> {
    let (name, pid) = s.rsplit_once('.')?;
    let pid: Pid = pid.parse().ok()?;
    if name.is_empty() || pid == 0 {
        return None;
    }
    Some((name.to_string(), pid))
}

fn unspecified(v6: bool) -> IpAddr {
    if v6 {
        IpAddr::V6(Ipv6Addr::UNSPECIFIED)
    } else {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    }
}

/// `1.2.3.4:443`, `*:5353`, `fe80::1%en0.50763`, `*.5353`, `*.*`.
/// Returns `None` for a fully wildcard peer (`*:*`, `*.*`).
fn parse_endpoint(s: &str, v6: bool) -> Option<Option<SocketAddr>> {
    let sep = if v6 { '.' } else { ':' };
    let (addr, port) = s.rsplit_once(sep)?;
    if addr == "*" && port == "*" {
        return Some(None);
    }
    let port: u16 = if port == "*" { 0 } else { port.parse().ok()? };
    let ip = if addr == "*" { unspecified(v6) } else { crate::net::parse_ip_scoped(addr)? };
    Some(Some(SocketAddr::new(ip, port)))
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = include_str!("../../tests/fixtures/nettop.csv");

    #[test]
    fn parses_fixture() {
        let s = parse_sample(FIXTURE);
        assert_eq!(s.skipped, 0, "{s:?}");
        let apsd = s.processes.iter().find(|p| p.name == "apsd").unwrap();
        assert_eq!(apsd.pid, 369);
        let f = s.sockets.iter().find(|x| x.pid == 369).unwrap();
        assert_eq!(f.proto, Proto::Tcp);
        assert_eq!(f.local, "192.168.1.20:49228".parse().unwrap());
        assert_eq!(f.remote, Some("17.57.146.56:5223".parse().unwrap()));
        assert_eq!(f.state, SockState::Established);
        assert_eq!(f.bytes_in, Some(778_817));
        assert_eq!(f.bytes_out, Some(1_981_793));

        let quic = s.sockets.iter().find(|x| x.proto == Proto::Quic).unwrap();
        assert_eq!(quic.remote, Some("[2a01:b740:a41:e80::14]:443".parse().unwrap()));

        let scoped = s.sockets.iter().find(|x| x.pid == 624).unwrap();
        assert_eq!(scoped.local.port(), 50763);
        assert!(matches!(scoped.remote, Some(SocketAddr::V6(_))));

        let listen: Vec<_> = s.sockets.iter().filter(|x| x.state == SockState::Listen).collect();
        assert!(listen.iter().any(|l| l.pid == 611 && l.local.port() == 7000));

        let mdns = s.sockets.iter().find(|x| x.pid == 483 && x.local.port() == 5353).unwrap();
        assert_eq!(mdns.remote, None);

        // Process names with dots and spaces.
        assert!(s.processes.iter().any(|p| p.name == "Google Chrome Helper" && p.pid == 812));
        assert!(s.processes.iter().any(|p| p.name == "com.apple.WebKit.Networking" && p.pid == 901));
    }

    #[test]
    fn comma_in_process_name_is_parsed() {
        // NEW-11: nettop prints the ≤16-char comm unquoted, so the row has
        // one extra field and the flow rows must not be dropped with it.
        let s = parse_sample(",state,bytes_in,bytes_out,\nweird,name with.86022,,0,0,\ntcp4 192.168.1.20:12345<->93.184.216.34:443,Established,10,20,\n");
        assert_eq!(s.skipped, 0, "{s:?}");
        assert!(s.processes.iter().any(|p| p.name == "weird,name with" && p.pid == 86022), "{:?}", s.processes);
        let f = s.sockets.iter().find(|x| x.pid == 86022).unwrap();
        assert_eq!(f.bytes_in, Some(10));
        assert_eq!(f.bytes_out, Some(20));

        // The terminal format's leading time column stays anchored too.
        let s = parse_sample(
            "time,,state,bytes_in,bytes_out,\n22:12:19.99,weird,name.86022,,1,2,\n22:12:19.98,tcp4 192.168.1.20:1<->93.184.216.34:443,Established,3,4,\n",
        );
        assert_eq!(s.skipped, 0, "{s:?}");
        assert_eq!(s.sockets[0].bytes_in, Some(3));
        assert_eq!(s.sockets[0].bytes_out, Some(4));
    }

    #[test]
    fn terminal_format_with_time_column() {
        let s = parse_sample("time,,state,bytes_in,bytes_out,\n22:12:19.990208,syslogd.363,,0,2869,\n22:12:19.98,tcp4 192.168.1.20:50795<->93.184.216.34:443,Established,35344,1200,\n");
        assert_eq!(s.skipped, 0);
        assert_eq!(s.processes[0].pid, 363);
        assert_eq!(s.sockets[0].bytes_in, Some(35344));
        assert_eq!(s.sockets[0].state, SockState::Established);
        assert!(is_header("time,,state,bytes_in,bytes_out,"));
    }

    #[test]
    fn header_reorders_columns() {
        let s = parse_sample(",bytes_out,bytes_in,state,\nfoo.10,1,2,,\ntcp4 1.2.3.4:5<->5.6.7.8:443,7,9,Established,\n");
        let f = &s.sockets[0];
        assert_eq!((f.bytes_out, f.bytes_in), (Some(7), Some(9)));
        assert_eq!(f.state, SockState::Established);
    }

    #[test]
    fn malformed_lines_are_skipped() {
        let s = parse_sample(",state,bytes_in,bytes_out,\ntcp4 1.2.3.4:5<->x,Established,1,1,\nnot-a-process,,,\ntcp4 orphan<->1.1.1.1:1,,,\n\u{0}\u{1}");
        assert!(s.sockets.is_empty());
        assert!(s.skipped >= 3);
    }

    proptest::proptest! {
        #[test]
        fn never_panics(input in "\\PC*") {
            let _ = parse_sample(&input);
        }

        #[test]
        fn never_panics_on_structured_garbage(lines in proptest::collection::vec("(tcp4|udp6|quic4|[a-z.]{0,8}) [0-9a-f:.*%<>-]{0,40},[A-Za-z]{0,6},[0-9]{0,22},[0-9]{0,22},", 0..20)) {
            let text = format!(",state,bytes_in,bytes_out,\nproc.1,,1,1,\n{}", lines.join("\n"));
            let _ = parse_sample(&text);
        }
    }
}
