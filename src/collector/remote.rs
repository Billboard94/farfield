//! Samples from farfieldd (§10.3): every user's sockets and processes, read
//! by the privileged helper. When farfieldd is gone, the local collector
//! takes over (own processes only) and farfieldd is retried.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use anyhow::Result;

use super::Collector;
use crate::helper::{Client, Kind};
use crate::snapshot::{Capabilities, Snapshot};

const RETRY: Duration = Duration::from_secs(10);

pub struct RemoteCollector {
    path: PathBuf,
    client: Option<Client>,
    retry_at: Instant,
    local: Box<dyn Collector>,
    /// What farfieldd last said about itself; `None` while on the local
    /// collector.
    remote: Option<(Capabilities, String)>,
    /// The sample taken while starting, handed out by the first `sample()`.
    primed: Option<Snapshot>,
}

impl RemoteCollector {
    /// Takes a first sample right away, so `capabilities()` and
    /// `describe()` are farfieldd's from the start (doctor and the runner
    /// ask before sampling).
    pub fn new(path: PathBuf, local: Box<dyn Collector>) -> Self {
        let mut c = RemoteCollector { path, client: None, retry_at: Instant::now(), local, remote: None, primed: None };
        c.primed = c.try_remote();
        c
    }

    fn try_remote(&mut self) -> Option<Snapshot> {
        if self.client.is_none() && Instant::now() >= self.retry_at {
            self.client = Client::connect(&self.path, Kind::Farfieldd).ok();
        }
        let c = self.client.as_mut()?;
        match c.snapshot() {
            Ok(r) => {
                self.remote = Some((r.capabilities, r.collector));
                Some(r.snapshot)
            }
            Err(_) => {
                self.client = None;
                self.remote = None;
                self.retry_at = Instant::now() + RETRY;
                None
            }
        }
    }
}

impl Collector for RemoteCollector {
    fn sample(&mut self) -> Result<Snapshot> {
        if let Some(s) = self.primed.take() {
            return Ok(s);
        }
        if let Some(s) = self.try_remote() {
            return Ok(s);
        }
        let mut s = self.local.sample()?;
        s.warnings.push("farfieldd is not answering: showing your own processes only, and nothing is silenced, until it is back.".into());
        Ok(s)
    }

    fn capabilities(&self) -> Capabilities {
        self.remote.as_ref().map(|r| r.0).unwrap_or_else(|| self.local.capabilities())
    }

    fn describe(&self) -> String {
        match &self.remote {
            Some((_, d)) => format!("farfieldd ({d})"),
            None => self.local.describe(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::collector::FixtureCollector;
    use crate::daemon::{bind, Auth, Daemon};
    use std::sync::Arc;

    #[test]
    fn uses_farfieldd_and_falls_back_when_it_goes() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("d.sock");
        let local = FixtureCollector::new(vec![Snapshot { at: 1, process_count: 1, ..Default::default() }; 4]);
        let mut c = RemoteCollector::new(sock.clone(), Box::new(local));
        assert!(!c.describe().starts_with("farfieldd"), "nothing to ask yet");

        // Not running: local, with a warning.
        let s = c.sample().unwrap();
        assert_eq!(s.process_count, 1);
        assert!(s.warnings.iter().any(|w| w.contains("farfieldd")));

        // Running: its samples, and its description.
        let listener = bind(&sock, None).unwrap();
        // SAFETY: getuid has no preconditions.
        let me = unsafe { libc::getuid() };
        let remote = FixtureCollector::new(vec![Snapshot { at: 5, process_count: 300, ..Default::default() }]);
        let d = Arc::new(Daemon::new(Box::new(remote), Auth::Uid(me)));
        std::thread::spawn(move || d.run(listener));
        c.retry_at = Instant::now();
        let s = c.sample().unwrap();
        assert_eq!(s.process_count, 300);
        assert!(s.warnings.is_empty());
        assert!(c.describe().starts_with("farfieldd ("), "{}", c.describe());

        // A collector made while farfieldd runs knows its capabilities
        // before the first sample.
        let local = FixtureCollector::new(vec![Snapshot::default(); 2]);
        let mut fresh = RemoteCollector::new(sock.clone(), Box::new(local));
        assert!(fresh.describe().starts_with("farfieldd ("), "{}", fresh.describe());
        assert_eq!(fresh.sample().unwrap().process_count, 300, "the primed sample");
    }
}
