//! The status file a running farfield keeps up to date, so `status --short`
//! answers in well under 50 ms (§14) and `list`/`ai`/`ai report` can show
//! the live picture. Metadata only (P3), mode 0600, in the runtime
//! directory, removed on exit (P4).

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::engine::ai::{InferenceSession, Runtime};
use crate::engine::State;
use crate::model::{Level, Millis, Pid, Reason};
use crate::paths::{self, Paths};

pub const VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Status {
    pub v: u32,
    pub pid: Pid,
    pub at: Millis,
    pub interval_ms: u64,
    pub mode: String,
    pub capture: String,
    pub level: Level,
    pub reasons: Vec<Reason>,
    pub process_count: usize,
    pub talkers: usize,
    pub far_up_bps: f64,
    pub far_down_bps: f64,
    pub services: Vec<ServiceSummary>,
    pub runtimes: Vec<Runtime>,
    pub sessions: Vec<InferenceSession>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ServiceSummary {
    pub id: crate::model::ServiceId,
    pub name: String,
    pub kind: crate::model::Kind,
    pub level: Level,
    pub trust: crate::model::TrustState,
    pub fingerprint: Option<String>,
    pub system: bool,
    pub ai: bool,
    pub talker: bool,
    pub up_bps: f64,
    pub down_bps: f64,
    pub up_window: u64,
    pub down_window: u64,
    pub far_conns: usize,
    pub attempts_blocked: u32,
    pub reaches: Vec<String>,
    pub exposures: Vec<std::net::SocketAddr>,
}

impl Status {
    pub fn from_state(s: &State, linger_ms: u64) -> Self {
        let services = s
            .visible(linger_ms)
            .map(|svc| ServiceSummary {
                id: svc.id.clone(),
                name: svc.display_name.clone(),
                kind: svc.kind,
                level: svc.level,
                trust: svc.trust.clone(),
                fingerprint: svc.fingerprint.clone(),
                system: svc.system_group,
                ai: svc.is_ai,
                talker: svc.is_talker(),
                up_bps: svc.stats.up_bps,
                down_bps: svc.stats.down_bps,
                up_window: svc.stats.up_bytes,
                down_window: svc.stats.down_bytes,
                far_conns: svc.far_flows().count(),
                attempts_blocked: svc.stats.attempts_blocked,
                reaches: svc.reaches.clone(),
                exposures: svc.exposures.clone(),
            })
            .collect();
        Status {
            v: VERSION,
            pid: std::process::id(),
            at: s.at,
            interval_ms: s.interval_ms,
            mode: s.mode.map(|m| m.label().to_string()).unwrap_or_default(),
            capture: s.capture.map(|c| c.describe()).unwrap_or_default(),
            level: s.level,
            reasons: s.reasons.clone(),
            process_count: s.process_count,
            talkers: s.talkers,
            far_up_bps: s.far_up_bps,
            far_down_bps: s.far_down_bps,
            services,
            runtimes: s.ai.runtimes.values().cloned().collect(),
            sessions: s.ai.all_sessions().into_iter().cloned().collect(),
        }
    }
}

pub fn write(paths: &Paths, status: &Status) -> std::io::Result<()> {
    paths::ensure_private_dir(&paths.runtime_dir)?;
    let json = serde_json::to_vec(status).map_err(std::io::Error::other)?;
    paths::write_atomic(&paths.status_file(), &json)
}

/// Removes the file, but only if it is ours (another instance may own it).
pub fn remove(paths: &Paths) {
    let p = paths.status_file();
    // L-P5: delete only when read() confirmed the file is ours. A corrupted or
    // planted file (read() -> None) is left alone, not removed.
    match read(&p) {
        Some(s) if s.pid == std::process::id() => {}
        _ => return,
    }
    let _ = std::fs::remove_file(p);
}

pub fn read(path: &Path) -> Option<Status> {
    use std::io::Read as _;
    use std::os::unix::fs::OpenOptionsExt;
    // Open once with O_NOFOLLOW and fstat the descriptor: a symlink swapped in
    // between the check and the read is never followed (L-P5). O_NONBLOCK so
    // a FIFO planted in our place cannot hang the open waiting for a writer;
    // it is then refused by the is_file check below.
    let file = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(path).ok()?;
    let md = file.metadata().ok()?;
    // Never read something huge planted in our place.
    if !md.is_file() || md.len() > 32 << 20 {
        return None;
    }
    // Only our own file: the runtime directory is ours, but be strict.
    // SAFETY: getuid has no preconditions.
    if std::os::unix::fs::MetadataExt::uid(&md) != unsafe { libc::getuid() } {
        return None;
    }
    let mut bytes = Vec::new();
    file.take(32 << 20).read_to_end(&mut bytes).ok()?;
    let s: Status = serde_json::from_slice(&bytes).ok()?;
    (s.v == VERSION).then_some(s)
}

/// The status of a live instance: written recently by a process that is
/// still running.
pub fn read_fresh(paths: &Paths, now: Millis) -> Option<Status> {
    let s = read(&paths.status_file())?;
    let max_age = (s.interval_ms * 3).max(5_000);
    if now.saturating_sub(s.at) > max_age || !alive(s.pid) {
        return None;
    }
    Some(s)
}

fn alive(pid: Pid) -> bool {
    // SAFETY: signal 0 only checks for existence and permission.
    let r = unsafe { libc::kill(pid as libc::pid_t, 0) };
    r == 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_planted_fifo_is_refused_without_blocking() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("status.json");
        let c = std::ffi::CString::new(p.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: valid C string.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        // Without O_NONBLOCK this open would wait forever for a writer.
        assert!(read(&p).is_none());
    }

    #[test]
    fn roundtrip_and_freshness() {
        let d = tempfile::tempdir().unwrap();
        let paths = Paths::for_root(d.path());
        let mut st = State::new(10_000);
        st.interval_ms = 1000;
        st.level = Level::Noisy;
        let s = Status::from_state(&st, 300_000);
        write(&paths, &s).unwrap();
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(paths.status_file()).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(read_fresh(&paths, 11_000).unwrap().level, Level::Noisy);
        assert!(read_fresh(&paths, 100_000).is_none(), "stale");
        remove(&paths);
        assert!(!paths.status_file().exists());
    }

    #[test]
    fn ignores_garbage_and_symlinks() {
        let d = tempfile::tempdir().unwrap();
        let paths = Paths::for_root(d.path());
        std::fs::create_dir_all(&paths.runtime_dir).unwrap();
        std::fs::write(paths.status_file(), b"{not json").unwrap();
        assert!(read(&paths.status_file()).is_none());
        std::fs::remove_file(paths.status_file()).unwrap();
        std::os::unix::fs::symlink("/etc/passwd", paths.status_file()).unwrap();
        assert!(read(&paths.status_file()).is_none());
    }
}
