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
use crate::snapshot::{BlockedAttempt, SocketRecord};

pub const PROTOCOL_VERSION: u32 = 1;
/// Longest request or response line accepted, in bytes.
pub const MAX_LINE: usize = 4 << 20;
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
}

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

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RulesReply {
    pub v: u32,
    #[serde(default)]
    pub silenced: Vec<(ServiceId, Option<Millis>)>,
    #[serde(default)]
    pub blocked_dests: Vec<Cidr>,
    #[serde(default)]
    pub airlocked: Vec<ServiceId>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SnapshotReply {
    pub v: u32,
    pub sockets: Vec<SocketRecord>,
    #[serde(default)]
    pub blocked: Vec<BlockedAttempt>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Ack {
    pub v: u32,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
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
            Kind::Shield => "Watching only. To silence services, install Farfield Shield: `farfield doctor`.",
            Kind::Farfieldd => {
                "farfield watches only on Linux: it does not block traffic (§10.3). To silence an app on Linux, use Little Snitch for Linux or OpenSnitch."
            }
        }
    }
}

pub struct Client {
    stream: BufReader<UnixStream>,
    pub kind: Kind,
    pub hello: HelloReply,
    pub path: PathBuf,
}

impl Client {
    /// Connects and says hello. Fails quickly when no helper is listening.
    pub fn connect(path: &Path, kind: Kind) -> Result<Self> {
        let stream = UnixStream::connect(path).with_context(|| format!("{} is not running ({})", kind.name(), path.display()))?;
        stream.set_read_timeout(Some(Duration::from_secs(3)))?;
        stream.set_write_timeout(Some(Duration::from_secs(3)))?;
        let mut c =
            Client { stream: BufReader::new(stream), kind, hello: HelloReply { v: 0, caps: Vec::new(), version: String::new() }, path: path.to_path_buf() };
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

    fn call<T: for<'de> Deserialize<'de>>(&mut self, op: Op) -> Result<T> {
        let mut line = serde_json::to_string(&Request::new(op))?;
        line.push('\n');
        self.stream.get_mut().write_all(line.as_bytes())?;
        let mut reply = String::new();
        let n = (&mut self.stream).take(MAX_LINE as u64).read_line(&mut reply)?;
        if n == 0 {
            bail!("{} closed the connection", self.kind.name());
        }
        if let Ok(ack) = serde_json::from_str::<Ack>(&reply) {
            if !ack.ok {
                bail!("{}: {}", self.kind.name(), ack.error.unwrap_or_else(|| "request refused".into()));
            }
        }
        serde_json::from_str(&reply).with_context(|| format!("unexpected reply from {}", self.kind.name()))
    }

    fn ack(&mut self, op: Op) -> Result<()> {
        let a: Ack = self.call(op)?;
        if a.ok {
            Ok(())
        } else {
            bail!("{}: {}", self.kind.name(), a.error.unwrap_or_default())
        }
    }

    pub fn silence(&mut self, id: &ServiceId, until: Option<Millis>, lan: bool) -> Result<()> {
        self.ack(Op::Silence { id: id.clone(), until, lan })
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
    pub fn snapshot(&mut self) -> Result<SnapshotReply> {
        self.call(Op::Snapshot)
    }
}

/// Connects to this platform's helper, if one is running.
pub fn connect(paths: &crate::paths::Paths) -> Option<Client> {
    let kind = Kind::for_platform();
    let path = match kind {
        Kind::Shield => paths.shield_socket(),
        Kind::Farfieldd => paths.farfieldd_socket(),
    };
    Client::connect(&path, kind).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    #[test]
    fn wire_format() {
        let r = Request::new(Op::Silence { id: ServiceId::new("mac", "com.spotify.client"), until: None, lan: false });
        assert_eq!(serde_json::to_string(&r).unwrap(), r#"{"v":1,"op":"silence","id":"mac:com.spotify.client","until":null,"lan":false}"#);
        let r: Request = serde_json::from_str(r#"{"v":1,"op":"release_all"}"#).unwrap();
        assert_eq!(r.op, Op::ReleaseAll);
        let r: Request = serde_json::from_str(r#"{"v":1,"op":"block_dest","cidr":"203.0.113.0/24"}"#).unwrap();
        assert!(matches!(r.op, Op::BlockDest { .. }));
    }

    #[test]
    fn rejects_bad_requests() {
        let now = 1_000_000;
        assert!(serde_json::from_str::<Request>(r#"{"v":1,"op":"exec","cmd":"rm -rf /"}"#).is_err());
        assert!(serde_json::from_str::<Request>(r#"{"v":1,"op":"silence","id":"bogus:x","until":null}"#).map(|r| r.validate(now)).unwrap().is_err());
        assert!(serde_json::from_str::<Request>(r#"{"v":1,"op":"release","id":"path:relative"}"#).unwrap().validate(now).is_err());
        let past = Request::new(Op::Silence { id: ServiceId::new("unit", "x.service"), until: Some(5), lan: false });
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
                        silenced: vec![(ServiceId::new("unit", "a.service"), None)],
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
        c.silence(&ServiceId::new("unit", "a.service"), None, false).unwrap();
        assert_eq!(c.rules().unwrap().silenced.len(), 1);
        let err = c.release(&ServiceId::new("unit", "b.service")).unwrap_err();
        assert!(err.to_string().contains("not silenced"));
        drop(c);
        let seen = server.join().unwrap();
        assert_eq!(seen.len(), 4);
    }

    #[test]
    fn missing_helper_fails_fast() {
        let dir = tempfile::tempdir().unwrap();
        assert!(Client::connect(&dir.path().join("none.sock"), Kind::Shield).is_err());
    }
}
