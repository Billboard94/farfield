//! What a collector reports for one sample (§6.2). Raw facts only: grouping,
//! zones, rates and rules are the engine's job.

use std::net::SocketAddr;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::model::{CodeIdentity, Millis, Pid, Proto};

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Snapshot {
    /// When the sample was taken.
    pub at: Millis,
    pub sockets: Vec<SocketRecord>,
    pub processes: Vec<ProcessRecord>,
    /// Number of processes visible on the machine (the "near field" count).
    pub process_count: usize,
    /// Attempts the privileged helper blocked since the previous sample.
    #[serde(default)]
    pub blocked: Vec<BlockedAttempt>,
    /// System-wide Neural Engine power reading above idle (macOS), if known.
    #[serde(default)]
    pub ane_busy: Option<bool>,
    /// Passive hostnames for this sample's remote addresses (§6.4).
    #[serde(default)]
    pub hostnames: Vec<(std::net::IpAddr, String)>,
    /// Every flow since the previous sample is included, short-lived ones
    /// too (event-based capture: farfieldd with eBPF), so a SILENT verdict
    /// needs no `*` (§9.5).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub every_flow: bool,
    /// Non-fatal collection problems, shown in `doctor` and the TUI.
    #[serde(default)]
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SockState {
    Listen,
    Established,
    /// Any other TCP state (SYN_SENT, CLOSE_WAIT, …), kept as-is for display.
    Other,
    /// UDP sockets have no state.
    Stateless,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SocketRecord {
    pub pid: Pid,
    pub proto: Proto,
    pub local: SocketAddr,
    /// `None` for listening or unconnected sockets.
    pub remote: Option<SocketAddr>,
    pub state: SockState,
    /// Raw platform state text, for the detail view.
    pub state_text: String,
    /// Cumulative bytes received / sent, when the platform reports them.
    pub bytes_in: Option<u64>,
    pub bytes_out: Option<u64>,
    /// Stable per-socket key where the platform provides one (inode, cookie).
    #[serde(default)]
    pub key: Option<u64>,
}

/// Everything the engine needs to know about a process to group it into a
/// service and evaluate rules.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ProcessRecord {
    pub pid: Pid,
    pub ppid: Pid,
    pub name: String,
    pub exe: Option<PathBuf>,
    pub uid: Option<u32>,
    /// Process start time, used to tell PID reuse apart and to find processes
    /// spawned during an inference session.
    pub start: Millis,
    /// Total CPU time consumed, nanoseconds.
    pub cpu_ns: Option<u64>,
    pub group: GroupHint,
    pub identity: CodeIdentity,
    /// Team ID or executable hash, for rule D4.
    pub fingerprint: Option<String>,
    /// The running code no longer matches the file on disk (D2).
    pub exe_replaced: bool,
    /// Apple platform binary, or a root-owned, package-managed binary in a
    /// system unit (§7.3).
    pub os_component: bool,
    pub ai: AiProbe,
    /// The service this process belongs to, when a helper already worked it
    /// out (a process that exited before the collector could inspect it).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_hint: Option<crate::model::ServiceId>,
    /// macOS: the app this OS helper works for (§6.5), such as Safari for
    /// its `com.apple.WebKit.Networking` process. The process then joins
    /// that app's service.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub works_for: Option<Pid>,
}

/// Platform facts used for grouping (§5.1), most specific first.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupHint {
    /// macOS: outermost `.app` bundle path.
    pub bundle: Option<PathBuf>,
    /// macOS: the bundle's display name and identifier, if read.
    pub bundle_name: Option<String>,
    pub bundle_id: Option<String>,
    /// macOS: launchd label for executables outside bundles.
    pub launchd_label: Option<String>,
    /// macOS: launchd job is a daemon (system domain) rather than an agent.
    pub launchd_daemon: bool,
    /// Linux: Flatpak or Snap app ID.
    pub sandbox_app: Option<(String, String)>,
    /// Linux: systemd unit, normalised.
    pub unit: Option<String>,
    /// Linux: the unit runs in the system manager (`system.slice`).
    pub system_unit: bool,
}

/// Inference-watch probes for one process (§9.2, §9.3).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct AiProbe {
    /// Model files open or mapped (never read: P3).
    pub model_files: Vec<PathBuf>,
    /// Model names derived from paths or on-disk metadata.
    pub models: Vec<String>,
    /// Cumulative GPU time in nanoseconds, if the process holds a GPU client.
    pub gpu_ns: Option<u64>,
    pub gpu_client: bool,
    pub ane_client: bool,
    pub npu_client: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockedAttempt {
    pub service: crate::model::ServiceId,
    pub pid: Option<Pid>,
    pub remote: Option<SocketAddr>,
    pub count: u32,
}

/// What a collector can do (§6.2, F-OBS-5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Capabilities {
    /// Sockets are attributed to processes of every user, not only our own.
    pub all_users: bool,
    /// Per-flow TCP byte counters.
    pub tcp_bytes: bool,
    /// Per-flow UDP byte counters.
    pub udp_bytes: bool,
    /// Every flow is seen, including ones that open and close between samples.
    pub short_flows: bool,
    /// Code-signing identity.
    pub code_identity: bool,
    /// Per-process GPU time.
    pub gpu_time: bool,
    /// Passive hostname source active.
    pub passive_dns: bool,
}

impl Snapshot {
    /// True when no string from the outside world (process and bundle
    /// names, paths, models, hostnames) carries a control, bidi or invisible
    /// character. Such text ends up in the terminal and in JSON output.
    pub fn is_clean(&self) -> bool {
        let ok = |s: &str| !s.chars().any(crate::format::is_unsafe);
        let okp = |p: &std::path::Path| ok(&p.to_string_lossy());
        self.processes.iter().all(|p| {
            ok(&p.name)
                && p.exe.as_deref().is_none_or(okp)
                && p.group.bundle.as_deref().is_none_or(okp)
                && [&p.group.bundle_name, &p.group.bundle_id, &p.group.launchd_label, &p.group.unit, &p.fingerprint].iter().all(|o| o.as_deref().is_none_or(ok))
                && p.group.sandbox_app.as_ref().is_none_or(|(a, b)| ok(a) && ok(b))
                && p.ai.models.iter().all(|m| ok(m))
                && p.ai.model_files.iter().all(|m| okp(m))
                && p.service_hint.as_ref().is_none_or(|id| crate::model::ServiceId::parse(id.as_str()).is_ok())
                // deep#7: code-signing identity strings reach the terminal and
                // JSON output too, so they must be checked as well.
                && match &p.identity {
                    CodeIdentity::Signed { team, ident, .. } => ok(ident.as_str()) && team.as_deref().is_none_or(ok),
                    CodeIdentity::AdHoc { ident } => ident.as_deref().is_none_or(ok),
                    CodeIdentity::Unsigned | CodeIdentity::Invalid | CodeIdentity::Unknown => true,
                }
        }) && self.sockets.iter().all(|s| ok(&s.state_text))
            && self.hostnames.iter().all(|(_, h)| ok(h))
            && self.warnings.iter().all(|w| ok(w))
            // deep#7: a crafted fixture could carry an invalid service id.
            && self.blocked.iter().all(|b| crate::model::ServiceId::parse(b.service.as_str()).is_ok())
    }

    /// Replaces every unsafe character with `?` (see [`Snapshot::is_clean`]).
    /// Deterministic, so identities derived from cleaned paths stay stable.
    pub fn sanitize(&mut self) {
        use crate::format::printable;
        let fix = |s: &mut String| {
            if let std::borrow::Cow::Owned(o) = printable(s) {
                *s = o;
            }
        };
        let fixp = |p: &mut PathBuf| {
            let s = p.to_string_lossy();
            if let std::borrow::Cow::Owned(o) = printable(&s) {
                *p = PathBuf::from(o);
            }
        };
        for p in &mut self.processes {
            fix(&mut p.name);
            p.exe.as_mut().map(fixp);
            p.group.bundle.as_mut().map(fixp);
            for o in [&mut p.group.bundle_name, &mut p.group.bundle_id, &mut p.group.launchd_label, &mut p.group.unit, &mut p.fingerprint] {
                o.as_mut().map(fix);
            }
            if let Some((a, b)) = p.group.sandbox_app.as_mut() {
                fix(a);
                fix(b);
            }
            p.ai.models.iter_mut().for_each(fix);
            p.ai.model_files.iter_mut().for_each(fixp);
            // A hint is only ever a valid identity (scheme, absolute path, no
            // control characters); anything else is dropped.
            if p.service_hint.as_ref().is_some_and(|id| crate::model::ServiceId::parse(id.as_str()).is_err()) {
                p.service_hint = None;
            }
            // deep#7: clean the code-signing identity strings as well.
            match &mut p.identity {
                CodeIdentity::Signed { team, ident, .. } => {
                    fix(ident);
                    if let Some(t) = team {
                        fix(t);
                    }
                }
                CodeIdentity::AdHoc { ident } => {
                    if let Some(i) = ident {
                        fix(i);
                    }
                }
                CodeIdentity::Unsigned | CodeIdentity::Invalid | CodeIdentity::Unknown => {}
            }
        }
        // deep#7: drop a crafted invalid service id from the blocked list.
        self.blocked.retain(|b| crate::model::ServiceId::parse(b.service.as_str()).is_ok());
        self.sockets.iter_mut().for_each(|s| fix(&mut s.state_text));
        self.hostnames.iter_mut().for_each(|(_, h)| fix(h));
        self.warnings.iter_mut().for_each(fix);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitizes_hostile_names() {
        let mut s = Snapshot::default();
        s.processes.push(ProcessRecord {
            pid: 1,
            name: "evil\u{1b}]52;c;AAAA\u{7}".into(),
            exe: Some("/tmp/\u{1b}[2J/x".into()),
            ai: AiProbe { models: vec!["m\u{202E}odel".into()], ..Default::default() },
            ..Default::default()
        });
        s.processes.push(ProcessRecord { pid: 2, service_hint: Some(crate::model::ServiceId("mac:\u{1b}[31mx".into())), ..Default::default() });
        assert!(!s.is_clean());
        s.sanitize();
        assert_eq!(s.processes[1].service_hint, None, "invalid hint dropped");
        assert!(s.is_clean());
        assert_eq!(s.processes[0].name, "evil?]52;c;AAAA?");
        assert_eq!(s.processes[0].exe.as_deref(), Some(std::path::Path::new("/tmp/?[2J/x")));
        let mut again = s.clone();
        again.sanitize();
        assert_eq!(again, s, "idempotent");
    }
}
