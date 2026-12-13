//! Core vocabulary shared by collectors, the engine, the CLI and the TUI (§5).

use std::fmt;
use std::net::SocketAddr;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::net::Zone;

pub type Pid = u32;
/// Milliseconds since the Unix epoch. The engine never reads the clock: every
/// timestamp is passed in, so tests can drive time.
pub type Millis = u64;

/// Stable service identity (§5.1), written as `<scheme>:<value>`.
///
/// | scheme     | value                         | platform |
/// |------------|-------------------------------|----------|
/// | `platform` | Apple signing identifier      | macOS    |
/// | `mac`      | signing identifier            | macOS    |
/// | `unit`     | systemd unit name             | Linux    |
/// | `flatpak`  | Flatpak app ID                | Linux    |
/// | `snap`     | Snap name                     | Linux    |
/// | `path`     | canonical executable path     | both     |
/// | `self`     | `farfield`                    | both     |
///
/// The Team ID or executable hash is kept beside the id as the service's
/// *fingerprint*, so a change of signer or binary can be detected (rule D4)
/// instead of silently producing a new, untrusted service.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ServiceId(pub String);

pub const SERVICE_ID_SCHEMES: [&str; 7] = ["platform", "mac", "unit", "flatpak", "snap", "path", "self"];
const SERVICE_ID_MAX: usize = 1024;

impl ServiceId {
    pub fn new(scheme: &str, value: &str) -> Self {
        ServiceId(format!("{scheme}:{value}"))
    }

    pub fn self_id() -> Self {
        ServiceId::new("self", "farfield")
    }

    pub fn scheme(&self) -> &str {
        self.0.split_once(':').map(|(s, _)| s).unwrap_or("")
    }

    pub fn value(&self) -> &str {
        self.0.split_once(':').map(|(_, v)| v).unwrap_or("")
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Strict validation, as the helper performs it (SEC-3): a known scheme,
    /// a non-empty printable value, bounded length, no control characters.
    pub fn parse(s: &str) -> Result<Self, String> {
        if s.len() > SERVICE_ID_MAX {
            return Err("service id too long".into());
        }
        let (scheme, value) = s.split_once(':').ok_or("service id has no scheme")?;
        if !SERVICE_ID_SCHEMES.contains(&scheme) {
            return Err(format!("unknown service id scheme `{scheme}`"));
        }
        if value.is_empty() {
            return Err("empty service id value".into());
        }
        if value.chars().any(crate::format::is_unsafe) {
            return Err("service id contains control, invisible or bidi characters".into());
        }
        if scheme == "path" && !value.starts_with('/') {
            return Err("path service id must be absolute".into());
        }
        Ok(ServiceId(s.to_string()))
    }
}

impl fmt::Display for ServiceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    App,
    Daemon,
    Agent,
    Cli,
    System,
    #[serde(rename = "self")]
    SelfProc,
}

impl Kind {
    pub fn label(self) -> &'static str {
        match self {
            Kind::App => "app",
            Kind::Daemon => "daemon",
            Kind::Agent => "agent",
            Kind::Cli => "cli",
            Kind::System => "system",
            Kind::SelfProc => "tui",
        }
    }
}

/// What the platform could tell us about who signed or built the executable.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(tag = "status", rename_all = "lowercase")]
pub enum CodeIdentity {
    Signed {
        team: Option<String>,
        ident: String,
        platform: bool,
    },
    AdHoc {
        ident: Option<String>,
    },
    Unsigned,
    /// A signature is present but the running code is no longer valid.
    Invalid,
    #[default]
    Unknown,
}

impl CodeIdentity {
    pub fn describe(&self) -> String {
        match self {
            CodeIdentity::Signed { team, ident, platform: true } => {
                format!("Apple platform binary · {ident}{}", team.as_deref().map(|t| format!(" / {t}")).unwrap_or_default())
            }
            CodeIdentity::Signed { team: Some(t), ident, .. } => format!("signed · {ident} / {t}"),
            CodeIdentity::Signed { team: None, ident, .. } => format!("signed · {ident} (no Team ID)"),
            CodeIdentity::AdHoc { ident } => {
                format!("ad-hoc signed{}", ident.as_deref().map(|i| format!(" · {i}")).unwrap_or_default())
            }
            CodeIdentity::Unsigned => "unsigned".into(),
            CodeIdentity::Invalid => "signature invalid".into(),
            CodeIdentity::Unknown => "unknown".into(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    #[default]
    Private,
    Noisy,
    Danger,
}

impl Level {
    pub fn word(self) -> &'static str {
        match self {
            Level::Private => "PRIVATE",
            Level::Noisy => "NOISY",
            Level::Danger => "DANGER",
        }
    }

    pub fn short(self) -> &'static str {
        match self {
            Level::Private => "private",
            Level::Noisy => "noisy",
            Level::Danger => "danger",
        }
    }

    pub fn exit_code(self) -> i32 {
        match self {
            Level::Private => 0,
            Level::Noisy => 1,
            Level::Danger => 2,
        }
    }

    /// The field gauge (§13.2): the number of lit arcs encodes the level.
    pub fn arcs(self) -> usize {
        match self {
            Level::Private => 1,
            Level::Noisy => 2,
            Level::Danger => 3,
        }
    }

    pub fn meaning(self) -> &'static str {
        match self {
            Level::Private => "Everything reaching the far field is something you've approved.",
            Level::Noisy => "Services you haven't approved are talking to the far field.",
            Level::Danger => "Something is reaching the far field in a way that deserves a look now.",
        }
    }
}

/// Rule identifiers (§7.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum RuleId {
    D1,
    D2,
    D3,
    D4,
    D5,
    D6,
    D7,
    D8,
    N1,
    N2,
    N3,
    N4,
}

impl RuleId {
    pub fn level(self) -> Level {
        use RuleId::*;
        match self {
            D1 | D2 | D3 | D4 | D5 | D6 | D7 | D8 => Level::Danger,
            N1 | N2 | N3 | N4 => Level::Noisy,
        }
    }
}

impl fmt::Display for RuleId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

/// A fired rule with a plain sentence, so the UI can always answer "why?".
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reason {
    pub rule: RuleId,
    pub service: ServiceId,
    pub text: String,
    /// A DANGER reason the user acknowledged: it counts as NOISY until its
    /// condition clears (§7.4).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub acknowledged: bool,
}

impl Reason {
    pub fn effective_level(&self) -> Level {
        match (self.rule.level(), self.acknowledged) {
            (Level::Danger, true) => Level::Noisy,
            (l, _) => l,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Proto {
    Tcp,
    Udp,
    /// UDP to or from port 443: almost always QUIC.
    Quic,
}

impl Proto {
    pub fn label(self) -> &'static str {
        match self {
            Proto::Tcp => "tcp",
            Proto::Udp => "udp",
            Proto::Quic => "quic",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Direction {
    Outbound,
    Inbound,
}

/// A flow as presented to the user (§5.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Flow {
    pub pid: Pid,
    pub proto: Proto,
    pub direction: Direction,
    pub local: SocketAddr,
    pub remote: SocketAddr,
    pub zone: Zone,
    pub org: Option<String>,
    pub hostname: Option<String>,
    pub state: String,
    /// Cumulative bytes as reported by the platform, when it reports them.
    pub up: Option<u64>,
    pub down: Option<u64>,
}

/// Trust state of a service as set by the user.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(tag = "state", rename_all = "lowercase")]
pub enum TrustState {
    #[default]
    Unknown,
    Trusted,
    /// Trust exists but the identity changed (D4): suspended until re-confirmed.
    Suspended,
    Silenced {
        until: Option<Millis>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Accel {
    Gpu,
    Ane,
    Npu,
    Cpu,
}

impl Accel {
    pub fn label(self) -> &'static str {
        match self {
            Accel::Gpu => "GPU",
            Accel::Ane => "ANE?",
            Accel::Npu => "NPU",
            Accel::Cpu => "CPU",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    Silent,
    Chatter,
    Sending,
    Blocked,
    Shared,
    /// A `hybrid` runtime (or one with `expect_remote`) reached the far field.
    Remote,
}

impl Verdict {
    pub fn word(self) -> &'static str {
        match self {
            Verdict::Silent => "SILENT",
            Verdict::Chatter => "CHATTER",
            Verdict::Sending => "SENDING",
            Verdict::Blocked => "BLOCKED",
            Verdict::Shared => "SHARED",
            Verdict::Remote => "REMOTE",
        }
    }
}

/// How flows were observed: affects how strong a SILENT verdict is (§9.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum CaptureMode {
    Sampled { interval_ms: u64 },
    EventBased,
}

impl CaptureMode {
    pub fn describe(self) -> String {
        match self {
            CaptureMode::Sampled { interval_ms } => format!("sampled every {}", crate::format::duration_ms(interval_ms)),
            CaptureMode::EventBased => "event-based".into(),
        }
    }
}

/// Which privileged component, if any, is available.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Mode {
    WatchOnly,
    WatchShield,
    WatchFarfieldd,
}

impl Mode {
    pub fn label(self) -> &'static str {
        match self {
            Mode::WatchOnly => "watch-only",
            Mode::WatchShield => "watch+shield",
            Mode::WatchFarfieldd => "watch+farfieldd",
        }
    }
}

/// A path list that is serialised compactly.
pub type Paths = Vec<PathBuf>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_id_validation() {
        assert!(ServiceId::parse("mac:com.spotify.client").is_ok());
        assert!(ServiceId::parse("path:/usr/bin/curl").is_ok());
        assert!(ServiceId::parse("unit:foo.service").is_ok());
        assert!(ServiceId::parse("path:relative").is_err());
        assert!(ServiceId::parse("evil:x").is_err());
        assert!(ServiceId::parse("mac:").is_err());
        assert!(ServiceId::parse("nocolon").is_err());
        assert!(ServiceId::parse("mac:a\nb").is_err());
        for bad in ["mac:a\u{2028}b", "mac:\u{202E}evil", "mac:a\u{2066}b", "mac:a\u{E0041}b", "mac:a\u{200B}b"] {
            assert!(ServiceId::parse(bad).is_err(), "{bad:?}");
        }
        assert!(ServiceId::parse(&format!("mac:{}", "a".repeat(2000))).is_err());
        let id = ServiceId::new("platform", "com.apple.mDNSResponder");
        assert_eq!(id.scheme(), "platform");
        assert_eq!(id.value(), "com.apple.mDNSResponder");
    }

    #[test]
    fn levels_order_and_exit_codes() {
        assert!(Level::Danger > Level::Noisy && Level::Noisy > Level::Private);
        assert_eq!(Level::Private.exit_code(), 0);
        assert_eq!(Level::Noisy.exit_code(), 1);
        assert_eq!(Level::Danger.exit_code(), 2);
    }

    #[test]
    fn acknowledged_danger_counts_as_noisy() {
        let mut r = Reason { rule: RuleId::D1, service: ServiceId::self_id(), text: String::new(), acknowledged: false };
        assert_eq!(r.effective_level(), Level::Danger);
        r.acknowledged = true;
        assert_eq!(r.effective_level(), Level::Noisy);
    }
}
