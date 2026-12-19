//! The helper protocol (§10.2): newline-delimited JSON over a Unix socket,
//! versioned, with a fixed command set. The same types are used by the
//! client here and by the helpers (farfieldd, and the Shield's Swift side
//! mirrors them).
//!
//! Requests never carry free-form rules, paths to execute, or shell
//! fragments; every field is validated on both sides (SEC-3).

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

use crate::model::{Millis, ServiceId};
use crate::net::Cidr;
use crate::snapshot::{Capabilities, Snapshot};

pub const PROTOCOL_VERSION: u32 = 1;
/// Longest request or response line accepted, in bytes.
pub const MAX_LINE: usize = 4 << 20;
/// farfieldd's snapshot replies may be larger: every socket on a busy host.
pub const MAX_SNAPSHOT_LINE: usize = 64 << 20;
/// Timestamps beyond this are rejected (SEC-3): year 2200.
pub const MAX_TIMESTAMP: Millis = 7_258_118_400_000;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Op {
    Hello,
    /// Linux: every socket with its owner (farfieldd).
    Snapshot,
    /// macOS: a stream of flow and attempt events (Shield).
    Subscribe,
    Silence {
        id: ServiceId,
        until: Option<Millis>,
        #[serde(default)]
        lan: bool,
        /// Ends with the boot session: the helper keeps it across its own
        /// restarts but not across a reboot (F-ACT-1 "until restart").
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        until_restart: bool,
    },
    Release {
        id: ServiceId,
    },
    ReleaseAll,
    BlockDest {
        cidr: Cidr,
    },
    UnblockDest {
        cidr: Cidr,
    },
    Rules,
    /// Airlock (§9.6): block every far-field flow of a runtime's session scope.
    Airlock {
        id: ServiceId,
        on: bool,
    },
    /// The user's near/far settings (`lan`, `near_networks`), so the helper
    /// classifies flows exactly as farfield does. Sent after `hello`.
    Zones {
        lan: crate::net::LanMode,
        #[serde(default)]
        near: Vec<Cidr>,
    },
}

/// Most user `near_networks` a helper accepts.
pub const MAX_NEAR_NETWORKS: usize = 256;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Request {
    pub v: u32,
    #[serde(flatten)]
    pub op: Op,
}

impl Request {
    pub fn new(op: Op) -> Self {
        Request { v: PROTOCOL_VERSION, op }
    }

    /// Strict validation, as the helper performs it (SEC-3).
    pub fn validate(&self, now: Millis) -> Result<(), String> {
        if self.v != PROTOCOL_VERSION {
            return Err(format!("unsupported protocol version {}", self.v));
        }
        match &self.op {
            Op::Silence { id, until, .. } => {
                ServiceId::parse(id.as_str())?;
                if let Some(u) = until {
                    if *u <= now || *u > MAX_TIMESTAMP {
                        return Err("silence `until` is out of range".into());
                    }
                }
            }
            Op::Release { id } | Op::Airlock { id, .. } => {
                ServiceId::parse(id.as_str())?;
            }
            Op::BlockDest { cidr } | Op::UnblockDest { cidr } => {
                if cidr.prefix() == 0 {
                    return Err("refusing to block the whole address space".into());
                }
            }
            Op::Zones { near, .. } => {
                if near.len() > MAX_NEAR_NETWORKS {
                    return Err(format!("at most {MAX_NEAR_NETWORKS} near networks"));
                }
                // Declaring the whole internet near would make silence a no-op.
                if near.iter().any(|c| c.prefix() == 0) {
                    return Err("a near network cannot cover the whole address space".into());
                }
            }
            _ => {}
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Cap {
    /// Sockets of every user, with owners.
    Attribution,
    /// Every flow, including short-lived ones (event-based capture).
    Events,
    /// Delegated traffic attributed to the originating app (§6.5).
    Delegation,
    Silence,
    BlockDest,
    Airlock,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HelloReply {
    pub v: u32,
    pub caps: Vec<Cap>,
    pub version: String,
}

/// A held silence, with its `lan` scope so clients can converge on it (NEW-6).
/// Also reads the older `[id, until]` form: the protocol version did not
/// change, so a running helper from before NEW-6 still answers that way.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(from = "SilencedWire")]
pub struct SilencedRule {
    pub id: ServiceId,
    pub until: Option<Millis>,
    /// `None` only from a pre-NEW-6 helper, which does not report the scope.
    pub lan: Option<bool>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum SilencedWire {
    Rule {
        id: ServiceId,
        #[serde(default)]
        until: Option<Millis>,
        #[serde(default)]
        lan: Option<bool>,
    },
    Legacy(ServiceId, Option<Millis>),
}

impl From<SilencedWire> for SilencedRule {
    fn from(w: SilencedWire) -> Self {
        match w {
            SilencedWire::Rule { id, until, lan } => SilencedRule { id, until, lan },
            // The old form has no scope: unknown, so clients don't keep
            // re-sending (and re-approving) a silence the helper holds.
            SilencedWire::Legacy(id, until) => SilencedRule { id, until, lan: None },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RulesReply {
    pub v: u32,
    #[serde(default)]
    pub silenced: Vec<SilencedRule>,
    #[serde(default)]
    pub blocked_dests: Vec<Cidr>,
    #[serde(default)]
    pub airlocked: Vec<ServiceId>,
}

/// farfieldd's whole sample: sockets (as §10.2 shows) and the processes
/// that own them, which an unprivileged client cannot read itself.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SnapshotReply {
    pub v: u32,
    #[serde(flatten)]
    pub snapshot: Snapshot,
    /// What the helper's collector can see.
    pub capabilities: Capabilities,
    /// The helper's collector, for `doctor`.
    pub collector: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Ack {
    pub v: u32,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Why the Shield dropped a flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DropReason {
    Silence,
    BlockDest,
    Airlock,
}

/// One event from `subscribe` (macOS Shield). Flow events are sent when a
/// far-field flow opens and when it closes, with byte counts taken from the
/// filter's data callbacks (lengths only: P3). `service` is the identity the
/// Shield computed from the flow's audit token, the same rules as the
/// engine's grouping (§5.1). `app_pid` is the originating app when the flow
/// was made on its behalf (§6.5), as `sourceAppAuditToken` reports it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum Event {
    Flow {
        /// Extension generation (M15): a changed value means the filter
        /// restarted and reused flow ids, so tracked flows must be dropped.
        #[serde(default, rename = "gen")]
        generation: u64,
        flow: u64,
        pid: crate::model::Pid,
        #[serde(default)]
        ppid: Option<crate::model::Pid>,
        #[serde(default)]
        app_pid: Option<crate::model::Pid>,
        service: ServiceId,
        proto: crate::model::Proto,
        local: Option<std::net::SocketAddr>,
        remote: std::net::SocketAddr,
        #[serde(default)]
        inbound: bool,
        opened: Millis,
        #[serde(default)]
        closed: Option<Millis>,
        #[serde(default)]
        up: u64,
        #[serde(default)]
        down: u64,
    },
    Attempt {
        service: ServiceId,
        pid: crate::model::Pid,
        remote: std::net::SocketAddr,
        at: Millis,
        reason: DropReason,
    },
    /// The subscriber fell behind and events were dropped.
    Lost {
        count: u64,
    },
}

/// A `subscribe` stream on its own connection, read on its own thread.
pub struct Subscription {
    pub rx: crossbeam_channel::Receiver<Event>,
    alive: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl Subscription {
    /// Opens a second connection and subscribes. Events arrive on `rx`
    /// until the helper goes away; `alive` then turns false.
    pub fn start(path: &Path, kind: Kind) -> Result<Self> {
        let mut c = Client::connect(path, kind)?;
        if !c.can(&Cap::Events) {
            bail!("{} does not offer events", kind.name());
        }
        c.ack(Op::Subscribe)?;
        // The stream is long-lived: no read timeout from here on. (This can
        // fail if the helper already hung up; the reader notices that.)
        let _ = c.stream.get_ref().set_read_timeout(None);
        let (tx, rx) = crossbeam_channel::bounded(65_536);
        let alive = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
        let flag = alive.clone();
        std::thread::Builder::new().name("farfield-events".into()).spawn(move || {
            let mut reader = c.stream;
            let mut line = String::new();
            let mut lost = 0u64;
            loop {
                // `line` keeps a partial line across a timeout; it is cleared
                // once a whole line has been handled.
                let budget = (MAX_LINE as u64).saturating_sub(line.len() as u64);
                match (&mut reader).take(budget).read_line(&mut line) {
                    Ok(0) => break,
                    Ok(_) if !line.ends_with('\n') && line.len() >= MAX_LINE => break, // oversized: protocol error
                    Ok(_) if !line.ends_with('\n') => continue,
                    Ok(_) => {}
                    // A quiet stream is not a dead one.
                    Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut | std::io::ErrorKind::Interrupted) => continue,
                    Err(_) => break,
                }
                // Unknown or malformed events are skipped, not fatal: a newer
                // Shield may send kinds this build does not know.
                let parsed = serde_json::from_str::<Event>(&line);
                line.clear();
                let Ok(ev) = parsed else { continue };
                match tx.try_send(ev) {
                    Ok(()) => {}
                    // The collector is behind: drop, and say so in the stream.
                    Err(crossbeam_channel::TrySendError::Full(_)) => {
                        lost += 1;
                        continue;
                    }
                    Err(crossbeam_channel::TrySendError::Disconnected(_)) => break,
                }
                if lost > 0 && tx.try_send(Event::Lost { count: lost }).is_ok() {
                    lost = 0;
                }
            }
            flag.store(false, std::sync::atomic::Ordering::Relaxed);
        })?;
        Ok(Subscription { rx, alive })
    }

    pub fn alive(&self) -> bool {
        self.alive.load(std::sync::atomic::Ordering::Relaxed)
    }
}

/// Which helper this platform uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Shield,
    Farfieldd,
}

impl Kind {
    pub fn for_platform() -> Self {
        if cfg!(target_os = "macos") {
            Kind::Shield
        } else {
            Kind::Farfieldd
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Kind::Shield => "Farfield Shield",
            Kind::Farfieldd => "farfieldd",
        }
    }

    /// What `s` says when the helper cannot silence (F-ACT-7, §13.5).
    pub fn missing_text(self) -> &'static str {
        match self {
            Kind::Shield => "Watching only. Silencing on macOS needs Farfield Shield, which is not running. Open Farfield Shield to turn it on, or see docs/shield.md to build and install it.",
            Kind::Farfieldd => "Watching only. Silencing on Linux needs farfieldd in its eBPF mode (the farfieldd-ebpf.conf drop-in; see docs/farfieldd.md).",
        }
    }
}

pub struct Client {
    stream: BufReader<UnixStream>,
    pub kind: Kind,
    pub hello: HelloReply,
    pub path: PathBuf,
    /// A call failed mid-exchange (timeout, short read): a late reply could
    /// be read as the answer to the next request, so the connection is not
    /// used again.
    broken: bool,
}

/// Rule changes may wait for the user: the Shield asks before loosening a
/// rule (a prompt that times out after 120 s).
const RULE_CHANGE_TIMEOUT: Duration = Duration::from_secs(150);

impl Client {
    /// Connects and says hello. Fails quickly when no helper is listening.
    pub fn connect(path: &Path, kind: Kind) -> Result<Self> {
        let stream = UnixStream::connect(path).with_context(|| format!("{} is not running ({})", kind.name(), path.display()))?;
        Self::handshake(stream, path, kind)
    }

    /// Says hello on a connected stream and checks the protocol version.
    fn handshake(stream: UnixStream, path: &Path, kind: Kind) -> Result<Self> {
        stream.set_read_timeout(Some(Duration::from_secs(3)))?;
        stream.set_write_timeout(Some(Duration::from_secs(3)))?;
        let mut c = Client {
            stream: BufReader::new(stream),
            kind,
            hello: HelloReply { v: 0, caps: Vec::new(), version: String::new() },
            path: path.to_path_buf(),
            broken: false,
        };
        let hello: HelloReply = c.call(Op::Hello)?;
        if hello.v != PROTOCOL_VERSION {
            bail!("{} speaks protocol v{}, farfield speaks v{PROTOCOL_VERSION}; update both", kind.name(), hello.v);
        }
        c.hello = hello;
        Ok(c)
    }

    pub fn can(&self, cap: &Cap) -> bool {
        self.hello.caps.contains(cap)
    }

    /// False once a call failed mid-exchange; reconnect instead.
    pub fn usable(&self) -> bool {
        !self.broken
    }

    fn call<T: for<'de> Deserialize<'de>>(&mut self, op: Op) -> Result<T> {
        self.call_limited(op, MAX_LINE)
    }

    fn call_limited<T: for<'de> Deserialize<'de>>(&mut self, op: Op, limit: usize) -> Result<T> {
        if self.broken {
            bail!("the connection to {} was lost", self.kind.name());
        }
        let mut line = serde_json::to_string(&Request::new(op))?;
        line.push('\n');
        let mut reply = String::new();
        let exchange = (|| -> std::io::Result<usize> {
            self.stream.get_mut().write_all(line.as_bytes())?;
            (&mut self.stream).take(limit as u64).read_line(&mut reply)
        })();
        let n = match exchange {
            Ok(n) => n,
            Err(e) => {
                self.broken = true;
                return Err(e).with_context(|| format!("no answer from {}", self.kind.name()));
            }
        };
        if n == 0 {
            self.broken = true;
            bail!("{} closed the connection", self.kind.name());
        }
        if !reply.ends_with('\n') {
            self.broken = true;
            bail!("{} sent a reply over {} MiB", self.kind.name(), limit >> 20);
        }
        // A refusal parses as an Ack with ok = false; check that first only
        // when the expected type doesn't parse, so big replies parse once.
        match serde_json::from_str::<T>(&reply) {
            Ok(t) => {
                if let Ok(Ack { ok: false, error, .. }) = serde_json::from_str::<Ack>(&reply) {
                    bail!("{}: {}", self.kind.name(), error.unwrap_or_else(|| "request refused".into()));
                }
                Ok(t)
            }
            Err(e) => match serde_json::from_str::<Ack>(&reply) {
                Ok(Ack { ok: false, error, .. }) => bail!("{}: {}", self.kind.name(), error.unwrap_or_else(|| "request refused".into())),
                _ => Err(e).with_context(|| format!("unexpected reply from {}", self.kind.name())),
            },
        }
    }

    fn ack(&mut self, op: Op) -> Result<()> {
        // Best effort: macOS refuses timeouts on a socket the peer closed
        // (EINVAL), and the call itself reports that better.
        let _ = self.stream.get_ref().set_read_timeout(Some(RULE_CHANGE_TIMEOUT));
        let a = self.call::<Ack>(op);
        let _ = self.stream.get_ref().set_read_timeout(Some(Duration::from_secs(3)));
        let a = a?;
        if a.ok {
            Ok(())
        } else {
            bail!("{}: {}", self.kind.name(), a.error.unwrap_or_default())
        }
    }

    pub fn silence(&mut self, id: &ServiceId, until: Option<Millis>, lan: bool, until_restart: bool) -> Result<()> {
        self.ack(Op::Silence { id: id.clone(), until, lan, until_restart })
    }
    pub fn release(&mut self, id: &ServiceId) -> Result<()> {
        self.ack(Op::Release { id: id.clone() })
    }
    pub fn release_all(&mut self) -> Result<()> {
        self.ack(Op::ReleaseAll)
    }
    pub fn block_dest(&mut self, cidr: Cidr) -> Result<()> {
        self.ack(Op::BlockDest { cidr })
    }
    pub fn unblock_dest(&mut self, cidr: Cidr) -> Result<()> {
        self.ack(Op::UnblockDest { cidr })
    }
    pub fn airlock(&mut self, id: &ServiceId, on: bool) -> Result<()> {
        self.ack(Op::Airlock { id: id.clone(), on })
    }
    pub fn rules(&mut self) -> Result<RulesReply> {
        self.call(Op::Rules)
    }
    /// farfieldd's current sample. Allowed longer than other calls: a full
    /// sample of a busy host takes a moment.
    pub fn snapshot(&mut self) -> Result<SnapshotReply> {
        let _ = self.stream.get_ref().set_read_timeout(Some(Duration::from_secs(10)));
        let r = self.call_limited(Op::Snapshot, MAX_SNAPSHOT_LINE);
        let _ = self.stream.get_ref().set_read_timeout(Some(Duration::from_secs(3)));
        r
    }
    pub fn zones(&mut self, lan: crate::net::LanMode, near: Vec<Cidr>) -> Result<()> {
        self.ack(Op::Zones { lan, near })
    }
}

/// Connects to this platform's helper, if one is running.
pub fn connect(paths: &crate::paths::Paths) -> Option<Client> {
    try_connect(paths).ok()
}

/// Connects to this platform's helper. `Err(None)`: nothing listens on its
/// socket (not installed, or not running). `Err(Some(why))`: something
/// listens but the handshake failed, and `why` says what went wrong, e.g.
/// the Shield's bridge answering that its filter is off.
pub fn try_connect(paths: &crate::paths::Paths) -> std::result::Result<Client, Option<String>> {
    let kind = Kind::for_platform();
    let path = match kind {
        Kind::Shield => paths.shield_socket(),
        Kind::Farfieldd => paths.farfieldd_socket(),
    };
    try_connect_at(&path, kind)
}

fn try_connect_at(path: &Path, kind: Kind) -> std::result::Result<Client, Option<String>> {
    let stream = UnixStream::connect(path).map_err(|_| None)?;
    Client::handshake(stream, path, kind).map_err(|e| Some(format!("{e:#}")))
}

/// What to tell the user when no helper can enforce rules: the helper's own
/// reason when it answered with one, else how to get one.
pub fn unavailable_text(problem: Option<&str>) -> String {
    match problem {
        Some(why) => format!("Watching only: {why}"),
        None => Kind::for_platform().missing_text().to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    #[test]
    fn rules_reply_reads_both_silence_forms() {
        let new: RulesReply = serde_json::from_str(r#"{"v":1,"silenced":[{"id":"mac:a","until":5000,"lan":true}]}"#).unwrap();
        assert_eq!(new.silenced, vec![SilencedRule { id: ServiceId::new("mac", "a"), until: Some(5000), lan: Some(true) }]);
        let old: RulesReply = serde_json::from_str(r#"{"v":1,"silenced":[["mac:a",null],["mac:b",5000]]}"#).unwrap();
        assert_eq!(old.silenced[0], SilencedRule { id: ServiceId::new("mac", "a"), until: None, lan: None });
        assert_eq!(old.silenced[1].until, Some(5000));
        let json = serde_json::to_string(&new).unwrap();
        assert!(json.contains(r#"{"id":"mac:a","until":5000,"lan":true}"#), "{json}");
    }

    #[test]
    fn wire_format() {
        let r = Request::new(Op::Silence { id: ServiceId::new("mac", "com.spotify.client"), until: None, lan: false, until_restart: false });
        assert_eq!(serde_json::to_string(&r).unwrap(), r#"{"v":1,"op":"silence","id":"mac:com.spotify.client","until":null,"lan":false}"#);
        let r: Request = serde_json::from_str(r#"{"v":1,"op":"release_all"}"#).unwrap();
        assert_eq!(r.op, Op::ReleaseAll);
        let r: Request = serde_json::from_str(r#"{"v":1,"op":"block_dest","cidr":"203.0.113.0/24"}"#).unwrap();
        assert!(matches!(r.op, Op::BlockDest { .. }));
        let z = Request::new(Op::Zones { lan: crate::net::LanMode::Near, near: vec!["100.101.0.0/16".parse().unwrap()] });
        assert_eq!(serde_json::to_string(&z).unwrap(), r#"{"v":1,"op":"zones","lan":"near","near":["100.101.0.0/16"]}"#);
        assert!(z.validate(0).is_ok());
        let all = Request::new(Op::Zones { lan: crate::net::LanMode::Near, near: vec!["0.0.0.0/0".parse().unwrap()] });
        assert!(all.validate(0).is_err());
    }

    #[test]
    fn rejects_bad_requests() {
        let now = 1_000_000;
        assert!(serde_json::from_str::<Request>(r#"{"v":1,"op":"exec","cmd":"rm -rf /"}"#).is_err());
        assert!(serde_json::from_str::<Request>(r#"{"v":1,"op":"silence","id":"bogus:x","until":null}"#).map(|r| r.validate(now)).unwrap().is_err());
        assert!(serde_json::from_str::<Request>(r#"{"v":1,"op":"release","id":"path:relative"}"#).unwrap().validate(now).is_err());
        let past = Request::new(Op::Silence { id: ServiceId::new("unit", "x.service"), until: Some(5), lan: false, until_restart: false });
        assert!(past.validate(now).is_err());
        let all = Request::new(Op::BlockDest { cidr: "0.0.0.0/0".parse().unwrap() });
        assert!(all.validate(now).is_err());
        assert!(Request { v: 2, op: Op::Hello }.validate(now).is_err());
        assert!(serde_json::from_str::<Request>(r#"{"v":1,"op":"release","id":"unit:a","extra":1}"#).is_err());
    }

    /// A fake helper on a temporary socket, speaking the protocol.
    #[test]
    fn client_against_fake_helper() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("h.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        let server = std::thread::spawn(move || {
            let (s, _) = listener.accept().unwrap();
            let mut r = BufReader::new(s.try_clone().unwrap());
            let mut w = s;
            let mut seen = Vec::new();
            loop {
                let mut line = String::new();
                if r.read_line(&mut line).unwrap() == 0 {
                    break;
                }
                let req: Request = serde_json::from_str(&line).unwrap();
                let reply = match &req.op {
                    Op::Hello => serde_json::to_string(&HelloReply { v: 1, caps: vec![Cap::Silence], version: "test".into() }).unwrap(),
                    Op::Rules => serde_json::to_string(&RulesReply {
                        v: 1,
                        silenced: vec![crate::helper::SilencedRule { id: ServiceId::new("unit", "a.service"), until: None, lan: Some(false) }],
                        blocked_dests: vec![],
                        airlocked: vec![],
                    })
                    .unwrap(),
                    Op::Release { .. } => serde_json::to_string(&Ack { v: 1, ok: false, error: Some("not silenced".into()) }).unwrap(),
                    _ => serde_json::to_string(&Ack { v: 1, ok: true, error: None }).unwrap(),
                };
                seen.push(req.op);
                writeln!(w, "{reply}").unwrap();
            }
            seen
        });
        let mut c = Client::connect(&sock, Kind::Farfieldd).unwrap();
        assert!(c.can(&Cap::Silence));
        assert!(!c.can(&Cap::Airlock));
        c.silence(&ServiceId::new("unit", "a.service"), None, false, false).unwrap();
        assert_eq!(c.rules().unwrap().silenced.len(), 1);
        let err = c.release(&ServiceId::new("unit", "b.service")).unwrap_err();
        assert!(err.to_string().contains("not silenced"));
        drop(c);
        let seen = server.join().unwrap();
        assert_eq!(seen.len(), 4);
    }

    #[test]
    fn subscription_streams_events_until_the_helper_goes() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("s.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        let server = std::thread::spawn(move || {
            let (s, _) = listener.accept().unwrap();
            let mut r = BufReader::new(s.try_clone().unwrap());
            let mut w = s;
            let mut line = String::new();
            r.read_line(&mut line).unwrap();
            writeln!(w, "{}", serde_json::to_string(&HelloReply { v: 1, caps: vec![Cap::Events], version: "t".into() }).unwrap()).unwrap();
            line.clear();
            r.read_line(&mut line).unwrap();
            assert!(line.contains("subscribe"));
            writeln!(w, r#"{{"v":1,"ok":true}}"#).unwrap();
            writeln!(
                w,
                r#"{{"event":"flow","flow":1,"pid":10,"service":"mac:com.spotify.client","proto":"tcp","local":null,"remote":"93.184.216.34:443","opened":5,"up":10,"down":20}}"#
            )
            .unwrap();
            writeln!(w, "not json at all").unwrap();
            writeln!(w, r#"{{"event":"from_the_future","x":1}}"#).unwrap();
            writeln!(w, r#"{{"event":"attempt","service":"mac:x","pid":3,"remote":"1.1.1.1:443","at":9,"reason":"airlock"}}"#).unwrap();
        });
        let sub = Subscription::start(&sock, Kind::Shield).unwrap();
        server.join().unwrap();
        let mut got = Vec::new();
        while let Ok(ev) = sub.rx.recv_timeout(Duration::from_secs(2)) {
            got.push(ev);
        }
        assert_eq!(got.len(), 2, "garbage and unknown kinds skipped: {got:?}");
        assert!(matches!(got[0], Event::Flow { up: 10, down: 20, .. }));
        assert!(matches!(got[1], Event::Attempt { reason: DropReason::Airlock, .. }));
        for _ in 0..50 {
            if !sub.alive() {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(!sub.alive());
    }

    #[test]
    fn a_failed_exchange_retires_the_connection() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("h.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        std::thread::spawn(move || {
            let (s, _) = listener.accept().unwrap();
            let mut r = BufReader::new(s.try_clone().unwrap());
            let mut w = s;
            let mut line = String::new();
            r.read_line(&mut line).unwrap();
            writeln!(w, r#"{{"v":1,"caps":["silence"],"version":"t"}}"#).unwrap();
            line.clear();
            r.read_line(&mut line).unwrap();
            // Hang up without answering.
        });
        let mut c = Client::connect(&sock, Kind::Shield).unwrap();
        assert!(c.usable());
        assert!(c.release_all().is_err());
        assert!(!c.usable());
        let err = c.rules().unwrap_err();
        assert!(format!("{err:#}").contains("lost"), "{err:#}");
    }

    /// The Shield's encoder writes this file (shield/Tests/…/Golden); both
    /// sides test against it, so the wire format can't drift.
    #[test]
    fn reads_the_shields_golden_events() {
        let golden = include_str!("../shield/Tests/ShieldCoreTests/Golden/events.jsonl");
        let events: Vec<Event> = golden.lines().map(|l| serde_json::from_str(l).unwrap_or_else(|e| panic!("{e}: {l}"))).collect();
        assert_eq!(events.len(), 4);
        match &events[0] {
            Event::Flow { flow, pid, ppid, app_pid, service, local, remote, closed, .. } => {
                assert_eq!((*flow, *pid, *ppid, *app_pid), (42, 90, Some(1), Some(500)));
                assert_eq!(service.as_str(), "mac:com.spotify.client");
                assert_eq!(local.unwrap().to_string(), "192.168.1.10:50000");
                assert_eq!(remote.to_string(), "[2a00:1450:4001::5]:443");
                assert_eq!(*closed, None);
            }
            e => panic!("{e:?}"),
        }
        assert!(matches!(events[1], Event::Flow { closed: Some(1_700_000_001_500), up: 4_000, down: 90_000, local: None, .. }));
        assert!(matches!(&events[2], Event::Attempt { reason: DropReason::Silence, pid: 77, .. }));
        assert!(matches!(events[3], Event::Lost { count: 3 }));
        // And the request the Shield's parser expects for "until restart".
        let r = Request::new(Op::Silence { id: ServiceId::new("mac", "a"), until: None, lan: true, until_restart: true });
        assert_eq!(serde_json::to_string(&r).unwrap(), r#"{"v":1,"op":"silence","id":"mac:a","until":null,"lan":true,"until_restart":true}"#);
    }

    #[test]
    fn missing_helper_fails_fast() {
        let dir = tempfile::tempdir().unwrap();
        assert!(Client::connect(&dir.path().join("none.sock"), Kind::Shield).is_err());
        // Nothing listening: no reason to give, only "not running".
        assert!(matches!(try_connect_at(&dir.path().join("none.sock"), Kind::Shield), Err(None)));
    }

    /// A helper that listens but refuses (the Shield's bridge with its
    /// filter off): its reason reaches the user instead of a bare watch-only.
    #[test]
    fn refusing_helper_says_why() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("h.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        let server = std::thread::spawn(move || {
            let (s, _) = listener.accept().unwrap();
            let mut line = String::new();
            BufReader::new(s.try_clone().unwrap()).read_line(&mut line).unwrap();
            let mut w = s;
            let reply = serde_json::to_string(&Ack { v: 1, ok: false, error: Some("the filter is not active".into()) }).unwrap();
            writeln!(w, "{reply}").unwrap();
        });
        let why = match try_connect_at(&sock, Kind::Shield) {
            Err(Some(why)) => why,
            Err(None) => panic!("reported as not running"),
            Ok(_) => panic!("connected"),
        };
        assert!(why.contains("the filter is not active"), "{why}");
        assert!(unavailable_text(Some(&why)).starts_with("Watching only: "));
        server.join().unwrap();
    }
}
