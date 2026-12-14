//! Passive hostnames on Linux (§6.4): systemd-resolved's monitor interface.
//!
//! systemd-resolved (≥ 252) reports every query it answers on the varlink
//! socket `io.systemd.Resolve.Monitor`; `resolvectl monitor` is a client of
//! the same interface. Only root may subscribe, so farfieldd does. Nothing
//! here asks the resolver anything (P2): it hears answers the system already
//! received.
//!
//! [`WithHostnames`] wraps a collector and fills `Snapshot::hostnames`, but
//! only for remote addresses present in that snapshot. A watcher so learns
//! names of connections it can already see, and not every name any user on
//! the machine has looked up.

use std::collections::HashSet;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::IpAddr;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{bail, Result};
use serde_json::Value;

use super::Collector;
use crate::labels::dns::{sanitize_name, DnsCache};
use crate::snapshot::{Capabilities, Snapshot};

pub const MONITOR_SOCKET: &str = "/run/systemd/resolve/io.systemd.Resolve.Monitor";
const SUBSCRIBE: &[u8] = b"{\"method\":\"io.systemd.Resolve.Monitor.SubscribeQueryResults\",\"more\":true}\0";
/// One monitor message; a larger one ends the connection.
const MAX_MESSAGE: u64 = 1 << 20;
const RETRY: Duration = Duration::from_secs(60);

/// IP → name pairs from one monitor message: the `parameters` of a varlink
/// reply, or a line of `resolvectl monitor --json=short`. The name is the
/// one the application asked for (the question), not the CDN alias at the
/// end of a CNAME chain. Anything unexpected yields nothing.
pub fn parse_monitor(msg: &Value) -> Vec<(IpAddr, String)> {
    let p = msg.get("parameters").unwrap_or(msg);
    if p.get("state").and_then(Value::as_str) != Some("success") {
        return Vec::new();
    }
    let asked = p.get("question").and_then(Value::as_array).and_then(|q| q.first()).and_then(|k| k.get("name")).and_then(Value::as_str).and_then(sanitize_name);
    let Some(answers) = p.get("answer").and_then(Value::as_array) else { return Vec::new() };
    let mut out = Vec::new();
    for a in answers.iter().take(256) {
        let Some(rr) = a.get("rr") else { continue };
        let key = rr.get("key");
        let ty = key.and_then(|k| k.get("type")).and_then(Value::as_u64);
        let (Some(1 | 28), Some(ip)) = (ty, rr.get("address").and_then(address)) else { continue };
        let name = asked.clone().or_else(|| key.and_then(|k| k.get("name")).and_then(Value::as_str).and_then(sanitize_name));
        if let Some(name) = name {
            out.push((ip, name));
        }
    }
    out
}

/// An address as resolved encodes it (an array of 4 or 16 bytes), or as a
/// string.
fn address(v: &Value) -> Option<IpAddr> {
    if let Some(s) = v.as_str() {
        return s.parse().ok();
    }
    let bytes: Vec<u8> = v.as_array()?.iter().map(|b| b.as_u64().and_then(|b| u8::try_from(b).ok())).collect::<Option<_>>()?;
    match bytes.len() {
        4 => Some(IpAddr::from(<[u8; 4]>::try_from(bytes).ok()?)),
        16 => Some(IpAddr::from(<[u8; 16]>::try_from(bytes).ok()?)),
        _ => None,
    }
}

/// What the monitor thread shares with the collector.
#[derive(Default)]
struct Shared {
    cache: Mutex<DnsCache>,
    connected: AtomicBool,
    problem: Mutex<Option<String>>,
}

/// A background subscription to the resolver's monitor, reconnecting after
/// failures.
pub struct ResolvedMonitor {
    shared: Arc<Shared>,
}

impl ResolvedMonitor {
    pub fn start(path: PathBuf) -> Self {
        let shared = Arc::new(Shared::default());
        let s = shared.clone();
        let spawned = std::thread::Builder::new().name("resolved-monitor".into()).spawn(move || loop {
            let result = subscribe(&path, &s);
            s.connected.store(false, Ordering::Relaxed);
            let problem = match result {
                Ok(()) => "systemd-resolved closed the monitor connection".to_string(),
                Err(e) => format!("{e:#}"),
            };
            let mut last = s.problem.lock().unwrap_or_else(|e| e.into_inner());
            if last.as_deref() != Some(problem.as_str()) {
                // Once per change, for the journal; retried every minute.
                eprintln!("farfieldd: no passive hostnames: {problem}");
                *last = Some(problem);
            }
            drop(last);
            std::thread::sleep(RETRY);
        });
        if let Err(e) = spawned {
            *shared.problem.lock().unwrap_or_else(|e| e.into_inner()) = Some(format!("no monitor thread: {e}"));
        }
        ResolvedMonitor { shared }
    }

    pub fn connected(&self) -> bool {
        self.shared.connected.load(Ordering::Relaxed)
    }

    /// Why there are no hostnames, when there aren't.
    pub fn problem(&self) -> Option<String> {
        if self.connected() {
            return None;
        }
        self.shared.problem.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    fn names_for(&self, ips: &HashSet<IpAddr>) -> Vec<(IpAddr, String)> {
        let cache = self.shared.cache.lock().unwrap_or_else(|e| e.into_inner());
        let mut v: Vec<_> = ips.iter().filter_map(|ip| cache.get(*ip).map(|n| (*ip, n.to_string()))).collect();
        v.sort();
        v
    }
}

fn subscribe(path: &std::path::Path, s: &Shared) -> Result<()> {
    let mut stream = UnixStream::connect(path).map_err(|e| anyhow::anyhow!("{}: {e}", path.display()))?;
    stream.write_all(SUBSCRIBE)?;
    let mut reader = BufReader::new(stream);
    let mut buf = Vec::new();
    loop {
        buf.clear();
        let n = (&mut reader).take(MAX_MESSAGE).read_until(0, &mut buf)?;
        if n == 0 {
            return Ok(());
        }
        if buf.last() != Some(&0) {
            bail!("a monitor message over {MAX_MESSAGE} bytes");
        }
        buf.pop();
        let Ok(msg) = serde_json::from_slice::<Value>(&buf) else { continue };
        if let Some(err) = msg.get("error").and_then(Value::as_str) {
            bail!("systemd-resolved refused the subscription: {}", crate::format::printable(err));
        }
        s.connected.store(true, Ordering::Relaxed);
        let pairs = parse_monitor(&msg);
        if !pairs.is_empty() {
            let mut cache = s.cache.lock().unwrap_or_else(|e| e.into_inner());
            for (ip, name) in pairs {
                cache.insert(ip, name);
            }
        }
    }
}

/// A collector whose snapshots carry passive hostnames.
pub struct WithHostnames {
    inner: Box<dyn Collector>,
    monitor: ResolvedMonitor,
}

impl WithHostnames {
    pub fn new(inner: Box<dyn Collector>, monitor: ResolvedMonitor) -> Self {
        WithHostnames { inner, monitor }
    }
}

impl Collector for WithHostnames {
    fn sample(&mut self) -> Result<Snapshot> {
        let mut s = self.inner.sample()?;
        let remotes: HashSet<IpAddr> = s.sockets.iter().filter_map(|k| k.remote).map(|r| r.ip()).collect();
        s.hostnames = self.monitor.names_for(&remotes);
        Ok(s)
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities { passive_dns: self.monitor.connected(), ..self.inner.capabilities() }
    }

    fn describe(&self) -> String {
        let d = self.inner.describe();
        if self.monitor.connected() {
            format!("{d} + resolved monitor")
        } else {
            d
        }
    }

    fn paced(&self) -> bool {
        self.inner.paced()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::collector::FixtureCollector;
    use crate::model::Proto;
    use crate::snapshot::{SockState, SocketRecord};
    use serde_json::json;

    fn answer() -> Value {
        json!({"state": "success",
        "question": [{"class": 1, "type": 1, "name": "www.example.com"}],
        "collectedQuestions": [{"class": 1, "type": 1, "name": "www.example.com"}, {"class": 1, "type": 1, "name": "edge.example.net"}],
        "answer": [
            {"rr": {"key": {"class": 1, "type": 5, "name": "www.example.com"}, "name": "edge.example.net"}, "raw": "", "ifindex": 2},
            {"rr": {"key": {"class": 1, "type": 1, "name": "edge.example.net"}, "address": [93, 184, 216, 34]}, "raw": "", "ifindex": 2},
            {"rr": {"key": {"class": 1, "type": 28, "name": "edge.example.net"}, "address": [38, 6, 40, 0, 2, 32, 0, 1, 0, 0, 0, 0, 0, 0, 2, 72]}, "raw": "", "ifindex": 2}
        ]})
    }

    #[test]
    fn parses_answers_by_the_asked_name() {
        let out = parse_monitor(&answer());
        assert_eq!(
            out,
            vec![("93.184.216.34".parse().unwrap(), "www.example.com".into()), ("2606:2800:220:1::248".parse().unwrap(), "www.example.com".into())]
        );
        // The varlink envelope is the same.
        assert_eq!(parse_monitor(&json!({"parameters": answer(), "continues": true})).len(), 2);
    }

    /// Recorded from `resolvectl monitor --json=short` on systemd 259 (CI's
    /// Ubuntu runner).
    #[test]
    fn reads_real_resolved_output() {
        let lines = r#"{"state":"success","question":[{"class":1,"type":1,"name":"example.com"}],"answer":[{"rr":{"key":{"class":1,"type":1,"name":"example.com"},"address":[104,20,23,154]},"raw":"B2V4YW1wbGUDY29tAAABAAEAAAAdAARoFBea","ifindex":2},{"rr":{"key":{"class":1,"type":1,"name":"example.com"},"address":[172,66,147,243]},"raw":"B2V4YW1wbGUDY29tAAABAAEAAAAdAASsQpPz","ifindex":2}]}
{"state":"success","question":[{"class":1,"type":28,"name":"example.com"}],"answer":[{"rr":{"key":{"class":1,"type":28,"name":"example.com"},"address":[38,6,71,0,0,16,0,0,0,0,0,0,172,66,147,243]},"raw":"B2V4YW1wbGUDY29tAAAcAAEAAAEsABAmBkcAABAAAAAAAACsQpPz","ifindex":2}]}"#;
        let out: Vec<_> = lines.lines().flat_map(|l| parse_monitor(&serde_json::from_str(l).unwrap())).collect();
        let ips: Vec<String> = out.iter().map(|(ip, _)| ip.to_string()).collect();
        assert_eq!(ips, ["104.20.23.154", "172.66.147.243", "2606:4700:10::ac42:93f3"]);
        assert!(out.iter().all(|(_, n)| n == "example.com"));
    }

    #[test]
    fn ignores_what_it_does_not_understand() {
        let mut failed = answer();
        failed["state"] = json!("rcode-failure");
        assert!(parse_monitor(&failed).is_empty());
        for bad in [json!({"ready": true}), json!([1, 2]), json!(null), json!({"state": "success", "answer": "x"})] {
            assert!(parse_monitor(&bad).is_empty(), "{bad}");
        }
        let mut odd = answer();
        odd["question"][0]["name"] = json!("evil\u{1b}[31m.com");
        odd["answer"][1]["rr"]["address"] = json!([1, 2, 3]);
        odd["answer"][2]["rr"]["address"] = json!([300, 0, 0, 0]);
        let out = parse_monitor(&odd);
        assert!(out.is_empty(), "{out:?}");
        // An unusable question falls back to the record's own name.
        let mut q = answer();
        q["question"][0]["name"] = json!("evil\u{1b}[31m.com");
        assert_eq!(parse_monitor(&q)[0].1, "edge.example.net");
    }

    /// A fake systemd-resolved: checks the subscription, then sends a ready
    /// reply, an answer and a message it must skip.
    #[test]
    fn subscribes_and_names_only_this_snapshots_remotes() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("monitor");
        let listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        let (done, finished) = std::sync::mpsc::channel::<()>();
        let server = std::thread::spawn(move || {
            let (mut c, _) = listener.accept().unwrap();
            let mut req = Vec::new();
            BufReader::new(c.try_clone().unwrap()).read_until(0, &mut req).unwrap();
            assert_eq!(req, SUBSCRIBE);
            let mut other = answer();
            other["question"][0]["name"] = json!("elsewhere.example.org");
            other["answer"][1]["rr"]["address"] = json!([10, 9, 8, 7]);
            for m in [
                json!({"parameters": {"ready": true}, "continues": true}),
                json!("not an object"),
                json!({"parameters": answer(), "continues": true}),
                json!({"parameters": other, "continues": true}),
            ] {
                c.write_all(serde_json::to_string(&m).unwrap().as_bytes()).unwrap();
                c.write_all(b"\0").unwrap();
            }
            c.write_all(b"{broken\0").unwrap();
            // Keep the subscription open until the client is done.
            let _ = finished.recv_timeout(Duration::from_secs(10));
        });
        let monitor = ResolvedMonitor::start(sock);
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while monitor.names_for(&HashSet::from(["10.9.8.7".parse().unwrap()])).is_empty() {
            assert!(std::time::Instant::now() < deadline, "no names: {:?}", monitor.problem());
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(monitor.connected());

        let snap = Snapshot {
            sockets: vec![SocketRecord {
                pid: 1,
                proto: Proto::Tcp,
                local: "192.168.1.2:50000".parse().unwrap(),
                remote: Some("93.184.216.34:443".parse().unwrap()),
                state: SockState::Established,
                state_text: "ESTABLISHED".into(),
                bytes_in: None,
                bytes_out: None,
                key: None,
            }],
            ..Snapshot::default()
        };
        let mut c = WithHostnames::new(Box::new(FixtureCollector::new(vec![snap])), monitor);
        assert!(c.capabilities().passive_dns);
        assert!(c.describe().ends_with("+ resolved monitor"));
        let s = c.sample().unwrap();
        // 10.9.8.7 is cached but not in this snapshot.
        assert_eq!(s.hostnames, vec![("93.184.216.34".parse().unwrap(), "www.example.com".to_string())]);
        done.send(()).unwrap();
        server.join().unwrap();
    }

    #[test]
    fn says_why_when_there_is_no_resolver() {
        let dir = tempfile::tempdir().unwrap();
        let monitor = ResolvedMonitor::start(dir.path().join("absent"));
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while monitor.problem().is_none() {
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(monitor.problem().unwrap().contains("absent"), "{:?}", monitor.problem());
        let c = WithHostnames::new(Box::new(FixtureCollector::new(vec![Snapshot::default()])), monitor);
        assert!(!c.capabilities().passive_dns);
        assert!(!c.describe().contains("resolved"));
    }
}
