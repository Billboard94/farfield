//! Optional history (§11, P4): with `history = true`, per-service hourly
//! far-field totals and finished inference sessions are kept for 30 days.
//!
//! Stored as one JSON-lines file per UTC day under the state directory, so
//! it stays readable with any text tool. Records are appended; the current
//! hour is re-written every few minutes and on exit, and readers keep the
//! last record per (hour, service). Only the TUI records (it is the
//! long-running watcher); one-shot commands never write here.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::engine::ai::InferenceSession;
use crate::engine::State;
use crate::model::{Millis, ServiceId};

pub const RETENTION_DAYS: u64 = 30;
const HOUR_MS: Millis = 3_600_000;
const DAY_MS: Millis = 24 * HOUR_MS;
/// The open hour is written out this often, so a crash loses little.
const CHECKPOINT: Duration = Duration::from_secs(300);
/// Longest line read back; anything longer is not ours.
const MAX_LINE: usize = 1 << 20;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Record {
    /// Far-field bytes and blocked attempts of one service in one hour.
    Hour(HourTotals),
    /// A finished inference session.
    Session(Box<InferenceSession>),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HourTotals {
    /// Start of the hour (UTC), in ms.
    pub hour: Millis,
    pub service: ServiceId,
    pub name: String,
    pub up: u64,
    pub down: u64,
    #[serde(default)]
    pub attempts: u64,
}

/// What history holds for a time range.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct Loaded {
    pub hours: Vec<HourTotals>,
    pub sessions: Vec<InferenceSession>,
}

impl Loaded {
    /// Hourly (up + down) totals of one service, oldest first, one entry per
    /// hour from `from` to `to` (zeros for quiet hours): a sparkline row.
    pub fn hourly(&self, id: &ServiceId, from: Millis, to: Millis) -> Vec<u64> {
        let first = from - from % HOUR_MS;
        let n = (to.saturating_sub(first) / HOUR_MS + 1) as usize;
        let mut v = vec![0u64; n.min(24 * RETENTION_DAYS as usize)];
        for h in self.hours.iter().filter(|h| &h.service == id && h.hour >= first) {
            if let Some(slot) = v.get_mut(((h.hour - first) / HOUR_MS) as usize) {
                *slot = (*slot).saturating_add(h.up).saturating_add(h.down);
            }
        }
        v
    }

    /// Totals per service over the whole range, busiest first.
    pub fn per_service(&self) -> Vec<HourTotals> {
        let mut m: BTreeMap<&ServiceId, HourTotals> = BTreeMap::new();
        for h in &self.hours {
            let e = m.entry(&h.service).or_insert_with(|| HourTotals {
                hour: h.hour,
                service: h.service.clone(),
                name: h.name.clone(),
                up: 0,
                down: 0,
                attempts: 0,
            });
            e.hour = e.hour.min(h.hour);
            e.name.clone_from(&h.name);
            e.up = e.up.saturating_add(h.up);
            e.down = e.down.saturating_add(h.down);
            e.attempts = e.attempts.saturating_add(h.attempts);
        }
        let mut v: Vec<HourTotals> = m.into_values().collect();
        v.sort_by_key(|t| std::cmp::Reverse(t.up + t.down));
        v
    }
}

/// Records history while the TUI runs.
pub struct Recorder {
    dir: PathBuf,
    hour: Millis,
    open: HashMap<ServiceId, HourTotals>,
    /// Lifetime counters at the last sample, to take deltas from.
    seen: HashMap<ServiceId, (u64, u64, u64)>,
    written_sessions: HashSet<(ServiceId, Millis)>,
    checkpoint: Instant,
}

impl Recorder {
    /// Opens the history directory (0700) and drops days past retention.
    pub fn open(dir: &Path, now: Millis) -> Result<Self> {
        fs::DirBuilder::new().recursive(true).mode(0o700).create(dir).with_context(|| format!("creating {}", dir.display()))?;
        // Also when it already existed: history is nobody else's business.
        fs::set_permissions(dir, std::os::unix::fs::PermissionsExt::from_mode(0o700))?;
        prune(dir, now)?;
        // Sessions already on disk (an earlier run today) are not repeated.
        let written = load(dir, now.saturating_sub(DAY_MS), now)?.sessions.into_iter().map(|s| (s.runtime, s.started)).collect();
        Ok(Recorder {
            dir: dir.to_path_buf(),
            hour: now - now % HOUR_MS,
            open: HashMap::new(),
            seen: HashMap::new(),
            written_sessions: written,
            checkpoint: Instant::now(),
        })
    }

    /// Takes one evaluated state into account.
    pub fn observe(&mut self, state: &State, at: Millis) -> Result<()> {
        let hour = at - at % HOUR_MS;
        if hour != self.hour {
            self.write_open()?;
            self.open.clear();
            self.hour = hour;
        }
        for (id, s) in &state.services {
            let now = (s.lifetime.up_bytes, s.lifetime.down_bytes, s.lifetime.attempts_blocked);
            let before = self.seen.insert(id.clone(), now).unwrap_or_default();
            let (up, down, att) = (now.0.saturating_sub(before.0), now.1.saturating_sub(before.1), now.2.saturating_sub(before.2));
            if up + down + att == 0 {
                continue;
            }
            let e = self.open.entry(id.clone()).or_insert_with(|| HourTotals {
                hour,
                service: id.clone(),
                name: s.display_name.clone(),
                up: 0,
                down: 0,
                attempts: 0,
            });
            e.up += up;
            e.down += down;
            e.attempts += att;
        }
        // Services that went away keep their last counters only while they
        // exist; a reappearing service starts again from its new lifetime.
        self.seen.retain(|id, _| state.services.contains_key(id));

        let finished: Vec<&InferenceSession> = state.ai.sessions.iter().filter(|s| !s.active && s.ended.is_some()).collect();
        let mut fresh = Vec::new();
        for s in finished {
            if self.written_sessions.insert((s.runtime.clone(), s.started)) {
                fresh.push(Record::Session(Box::new(s.clone())));
            }
        }
        if !fresh.is_empty() {
            append(&self.dir, at, &fresh)?;
        }
        if self.checkpoint.elapsed() >= CHECKPOINT {
            self.write_open()?;
        }
        Ok(())
    }

    /// Writes the open hour. Called on exit too.
    pub fn flush(&mut self) -> Result<()> {
        self.write_open()
    }

    fn write_open(&mut self) -> Result<()> {
        self.checkpoint = Instant::now();
        if self.open.is_empty() {
            return Ok(());
        }
        let mut recs: Vec<Record> = self.open.values().cloned().map(Record::Hour).collect();
        recs.sort_by(|a, b| match (a, b) {
            (Record::Hour(x), Record::Hour(y)) => x.service.cmp(&y.service),
            _ => std::cmp::Ordering::Equal,
        });
        append(&self.dir, self.hour, &recs)
    }
}

fn day_file(dir: &Path, at: Millis) -> PathBuf {
    dir.join(format!("{}.jsonl", crate::format::utc_date(at)))
}

fn append(dir: &Path, at: Millis, recs: &[Record]) -> Result<()> {
    let path = day_file(dir, at);
    let mut f = OpenOptions::new().create(true).append(true).mode(0o600).open(&path).with_context(|| format!("writing {}", path.display()))?;
    let mut buf = String::new();
    for r in recs {
        buf.push_str(&serde_json::to_string(r)?);
        buf.push('\n');
    }
    f.write_all(buf.as_bytes())?;
    Ok(())
}

/// The date in a history file name, if it is one of ours.
fn file_day(name: &str) -> Option<Millis> {
    let stem = name.strip_suffix(".jsonl")?;
    crate::format::parse_utc_date(stem)
}

/// Deletes day files older than the retention period. Touches nothing else.
pub fn prune(dir: &Path, now: Millis) -> Result<()> {
    let Ok(rd) = fs::read_dir(dir) else { return Ok(()) };
    let cutoff = now.saturating_sub(RETENTION_DAYS * DAY_MS);
    for e in rd.flatten() {
        let name = e.file_name();
        if let Some(day) = name.to_str().and_then(file_day) {
            if day + DAY_MS <= cutoff && e.file_type().is_ok_and(|t| t.is_file()) {
                let _ = fs::remove_file(e.path());
            }
        }
    }
    Ok(())
}

/// Reads history between `from` and `to`. Damaged lines are skipped: a
/// partial write after a crash must not hide the rest.
pub fn load(dir: &Path, from: Millis, to: Millis) -> Result<Loaded> {
    let mut hours: BTreeMap<(Millis, ServiceId), HourTotals> = BTreeMap::new();
    let mut sessions: BTreeMap<(ServiceId, Millis), InferenceSession> = BTreeMap::new();
    let Ok(rd) = fs::read_dir(dir) else { return Ok(Loaded::default()) };
    let first_day = from - from % DAY_MS;
    let mut files: Vec<(Millis, PathBuf)> =
        rd.flatten().filter_map(|e| e.file_name().to_str().and_then(file_day).map(|d| (d, e.path()))).filter(|(d, _)| *d >= first_day && *d <= to).collect();
    files.sort();
    for (_, path) in files {
        let Ok(f) = fs::File::open(&path) else { continue };
        let mut r = BufReader::new(f);
        let mut line = String::new();
        loop {
            line.clear();
            match std::io::Read::take(&mut r, MAX_LINE as u64).read_line(&mut line) {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
            match serde_json::from_str::<Record>(line.trim_end()) {
                Ok(Record::Hour(h)) if h.hour + HOUR_MS > from && h.hour <= to => {
                    // Checkpoints repeat an hour; the last one is complete.
                    hours.insert((h.hour, h.service.clone()), h);
                }
                Ok(Record::Session(s)) if s.ended.unwrap_or(s.started) >= from && s.started <= to => {
                    sessions.insert((s.runtime.clone(), s.started), *s);
                }
                _ => {}
            }
        }
    }
    let mut sessions: Vec<InferenceSession> = sessions.into_values().collect();
    sessions.sort_by_key(|s| s.started);
    Ok(Loaded { hours: hours.into_values().collect(), sessions })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::Service;
    use crate::model::Kind;

    fn state_with(id: &ServiceId, up: u64, down: u64) -> State {
        let mut st = State::default();
        let mut s = Service::new(id.clone(), "Spotify".into(), Kind::App, 0);
        s.lifetime.up_bytes = up;
        s.lifetime.down_bytes = down;
        st.services.insert(id.clone(), s);
        st
    }

    #[test]
    fn hourly_totals_round_trip_and_checkpoints_do_not_double_count() {
        let dir = tempfile::tempdir().unwrap();
        let id = ServiceId::new("mac", "com.spotify.client");
        let t0: Millis = 1_765_000_800_000; // an hour boundary
        assert_eq!(t0 % HOUR_MS, 0);
        let mut r = Recorder::open(dir.path(), t0).unwrap();
        r.observe(&state_with(&id, 100, 1000), t0 + 1).unwrap();
        r.flush().unwrap(); // checkpoint
        r.observe(&state_with(&id, 150, 3000), t0 + 2).unwrap();
        r.flush().unwrap(); // the hour, complete so far
        r.observe(&state_with(&id, 160, 3000), t0 + HOUR_MS + 5).unwrap(); // next hour
        r.flush().unwrap();

        let l = load(dir.path(), t0, t0 + 2 * HOUR_MS).unwrap();
        assert_eq!(l.hours.len(), 2);
        assert_eq!((l.hours[0].up, l.hours[0].down), (150, 3000), "last checkpoint wins");
        assert_eq!((l.hours[1].up, l.hours[1].down), (10, 0));
        assert_eq!(l.hourly(&id, t0, t0 + HOUR_MS), vec![3150, 10]);
        let total = &l.per_service()[0];
        assert_eq!((total.up, total.down, total.name.as_str()), (160, 3000, "Spotify"));

        // Files are private.
        use std::os::unix::fs::PermissionsExt;
        let f = fs::read_dir(dir.path()).unwrap().next().unwrap().unwrap();
        assert_eq!(f.metadata().unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(fs::metadata(dir.path()).unwrap().permissions().mode() & 0o777, 0o700);
    }

    #[test]
    fn retention_and_damage() {
        let dir = tempfile::tempdir().unwrap();
        let now: Millis = 1_765_000_800_000;
        let old = now - 31 * DAY_MS;
        let recent = now - 2 * DAY_MS;
        let id = ServiceId::new("mac", "a");
        for at in [old, recent] {
            append(dir.path(), at, &[Record::Hour(HourTotals { hour: at - at % HOUR_MS, service: id.clone(), name: "A".into(), up: 1, down: 1, attempts: 0 })])
                .unwrap();
        }
        // A torn last line, and a file that isn't ours.
        let f = day_file(dir.path(), recent);
        let mut o = OpenOptions::new().append(true).open(&f).unwrap();
        o.write_all(b"{\"kind\":\"hour\",\"hour\":").unwrap();
        fs::write(dir.path().join("notes.txt"), "keep me").unwrap();

        prune(dir.path(), now).unwrap();
        assert!(!day_file(dir.path(), old).exists(), "past retention");
        assert!(f.exists());
        assert!(dir.path().join("notes.txt").exists(), "only our files are pruned");
        let l = load(dir.path(), now - 7 * DAY_MS, now).unwrap();
        assert_eq!(l.hours.len(), 1, "the torn line is skipped, the rest kept");
    }
}
