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
    /// Passive hostnames learned since the previous sample (§6.4).
    #[serde(default)]
    pub hostnames: Vec<(std::net::IpAddr, String)>,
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
