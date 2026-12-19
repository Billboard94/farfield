//! Platform collectors behind one trait (§6.2), so they can be swapped and
//! faked in tests.

pub mod ebpf;
pub mod events;
pub mod linux_parse;
pub mod nettop;
pub mod probe;
pub mod remote;
pub mod resolved;

#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(target_os = "macos")]
pub mod macos;

use std::io::BufRead;
use std::path::Path;

use anyhow::{Context, Result};

use crate::snapshot::{Capabilities, Snapshot};

pub trait Collector: Send {
    /// One sample: sockets, per-socket counters and their processes.
    fn sample(&mut self) -> Result<Snapshot>;
    fn capabilities(&self) -> Capabilities;
    /// A short description for `doctor`, e.g. `libproc + nettop`.
    fn describe(&self) -> String;
    /// True when `sample()` itself waits for fresh data, so the caller
    /// should not sleep between samples.
    fn paced(&self) -> bool {
        false
    }
}

/// How much work a collector should do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Depth {
    /// Everything: identity, launchd labels, inference-watch probes.
    Full,
    /// As fast as possible, for `status --short` without a running farfield.
    Quick,
}

/// The collector for this platform.
pub fn platform(depth: Depth, interval_ms: u64, paths: &crate::paths::Paths, catalogue: &crate::ai::catalogue::Catalogue) -> Result<Box<dyn Collector>> {
    #[cfg(target_os = "macos")]
    {
        Ok(Box::new(macos::MacCollector::new(depth, interval_ms, paths, catalogue)?))
    }
    #[cfg(target_os = "linux")]
    {
        Ok(Box::new(linux::LinuxCollector::new(depth, interval_ms, paths, catalogue)?))
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = (depth, interval_ms, paths, catalogue);
        anyhow::bail!("farfield supports macOS and Linux only")
    }
}

/// Replays recorded snapshots (JSON lines), one per `sample()` call. Used by
/// tests, by `--fixture` for demos and TUI development, and for bug reports.
pub struct FixtureCollector {
    frames: Vec<Snapshot>,
    next: usize,
    looped: bool,
    caps: Capabilities,
    /// When set, timestamps are rewritten so replay looks live.
    rebase: Option<(crate::model::Millis, crate::model::Millis)>,
}

impl FixtureCollector {
    pub fn new(frames: Vec<Snapshot>) -> Self {
        FixtureCollector {
            frames,
            next: 0,
            looped: false,
            caps: Capabilities {
                all_users: true,
                tcp_bytes: true,
                udp_bytes: true,
                short_flows: false,
                code_identity: true,
                gpu_time: true,
                passive_dns: false,
            },
            rebase: None,
        }
    }

    pub fn load(path: &Path) -> Result<Self> {
        let f = std::fs::File::open(path).with_context(|| format!("opening fixture {}", path.display()))?;
        let mut frames = Vec::new();
        for (i, line) in std::io::BufReader::new(f).lines().enumerate() {
            let line = line?;
            if line.trim().is_empty() {
                continue;
            }
            frames.push(serde_json::from_str(&line).with_context(|| format!("{}:{}", path.display(), i + 1))?);
        }
        anyhow::ensure!(!frames.is_empty(), "fixture {} has no frames", path.display());
        Ok(Self::new(frames))
    }

    /// Replays forever with timestamps shifted to "now", for demos.
    pub fn live(mut self, now: crate::model::Millis) -> Self {
        self.looped = true;
        self.rebase = Some((self.frames[0].at, now));
        self
    }
}

impl Collector for FixtureCollector {
    fn sample(&mut self) -> Result<Snapshot> {
        if self.next >= self.frames.len() {
            anyhow::ensure!(self.looped, "fixture exhausted");
            // Loop: keep time moving forward past the last frame.
            let span = self.frames.last().map(|f| f.at).unwrap_or(0).saturating_sub(self.frames[0].at) + 1000;
            if let Some((_, now)) = self.rebase.as_mut() {
                *now += span;
            }
            self.next = 0;
        }
        let mut s = self.frames[self.next].clone();
        self.next += 1;
        if let Some((base, now)) = self.rebase {
            s.at = s.at.saturating_sub(base) + now;
        }
        Ok(s)
    }

    fn capabilities(&self) -> Capabilities {
        self.caps
    }

    fn describe(&self) -> String {
        format!("fixture ({} frames)", self.frames.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixture_replays_and_loops() {
        let frames = vec![Snapshot { at: 1000, ..Default::default() }, Snapshot { at: 2000, ..Default::default() }];
        let mut c = FixtureCollector::new(frames.clone());
        assert_eq!(c.sample().unwrap().at, 1000);
        assert_eq!(c.sample().unwrap().at, 2000);
        assert!(c.sample().is_err());
        let mut c = FixtureCollector::new(frames).live(50_000);
        let a = c.sample().unwrap().at;
        let b = c.sample().unwrap().at;
        let d = c.sample().unwrap().at;
        assert_eq!((a, b), (50_000, 51_000));
        assert!(d > b, "time keeps moving when looping");
    }

    #[test]
    fn fixture_file_roundtrip() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("f.jsonl");
        let snap = Snapshot { at: 5, process_count: 3, ..Default::default() };
        std::fs::write(&p, format!("{}\n\n", serde_json::to_string(&snap).unwrap())).unwrap();
        let mut c = FixtureCollector::load(&p).unwrap();
        assert_eq!(c.sample().unwrap(), snap);
    }
}
