//! Event-based capture (§10.4): the Shield's flow and attempt events merged
//! into the platform collector's samples.
//!
//! Sampling misses flows that open and close between two samples, and it
//! credits delegated traffic (`nsurlsessiond` downloading for an app) to the
//! daemon. The Shield sees every far-field flow as it opens, with the
//! originating app. Merging works per flow:
//!
//! - A flow the sampler also sees keeps the sampler's byte counters (they
//!   are the kernel's). If the Shield names a different originating app, the
//!   socket is credited to that app (§6.5).
//! - A flow the sampler never saw is added as a synthetic socket with the
//!   Shield's counts and a stable key, so the engine's per-socket deltas
//!   stay correct. Once synthetic, a flow stays synthetic, and a sampled
//!   socket with the same endpoints is dropped, so nothing is counted twice.
//! - A process that exited before the sampler could inspect it gets a
//!   minimal record carrying the identity the Shield computed.
//! - Attempts the Shield dropped become [`BlockedAttempt`]s.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use anyhow::Result;

use super::Collector;
use crate::helper::{Event, Kind, Subscription};
use crate::model::{Millis, Pid, Proto, ServiceId};
use crate::snapshot::{BlockedAttempt, Capabilities, ProcessRecord, Snapshot, SockState, SocketRecord};

/// Synthetic socket keys live in their own space, apart from inodes and
/// cookies the platform collectors use.
const SYNTH_KEY: u64 = 1 << 63;
/// Upper bound on tracked flows, so a flood of events can't grow memory
/// without limit. The oldest closed flows go first, then the oldest open.
const MAX_FLOWS: usize = 50_000;
/// Open flows the Shield never closed (it restarted, say) are forgotten
/// after this long without an update.
const STALE_MS: Millis = 15 * 60_000;
const RECONNECT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone)]
struct Tracked {
    pid: Pid,
    ppid: Option<Pid>,
    app_pid: Option<Pid>,
    service: ServiceId,
    proto: Proto,
    local: Option<SocketAddr>,
    remote: SocketAddr,
    opened: Millis,
    closed: Option<Millis>,
    up: u64,
    down: u64,
    updated: Millis,
    /// Added as a synthetic socket at least once.
    synthetic: bool,
    /// Matched a sampled socket at least once.
    sampled: bool,
}

impl Tracked {
    /// The pid the traffic belongs to: the originating app when delegated.
    fn owner(&self) -> Pid {
        self.app_pid.filter(|&a| a != 0).unwrap_or(self.pid)
    }
}

/// Where events come from: a live Shield subscription, or (in tests) a
/// channel fed by hand.
pub enum Source {
    Live { path: PathBuf, kind: Kind, sub: Option<Subscription>, retry_at: Instant },
    Channel(crossbeam_channel::Receiver<Event>),
}

impl Source {
    pub fn live(path: PathBuf, kind: Kind) -> Self {
        let sub = Subscription::start(&path, kind).ok();
        Source::Live { path, kind, sub, retry_at: Instant::now() + RECONNECT }
    }

    /// Drains pending events. Reconnects a dropped subscription at most
    /// every 10 s. Returns false while no subscription is active.
    fn drain(&mut self, out: &mut Vec<Event>) -> bool {
        match self {
            Source::Channel(rx) => {
                out.extend(rx.try_iter());
                true
            }
            Source::Live { path, kind, sub, retry_at } => {
                if sub.as_ref().is_some_and(|s| !s.alive()) {
                    if let Some(s) = sub.take() {
                        out.extend(s.rx.try_iter());
                    }
                }
                if sub.is_none() && Instant::now() >= *retry_at {
                    *sub = Subscription::start(path, *kind).ok();
                    *retry_at = Instant::now() + RECONNECT;
                }
                match sub {
                    Some(s) => {
                        out.extend(s.rx.try_iter());
                        true
                    }
                    None => false,
                }
            }
        }
    }
}

pub struct EventMerger {
    inner: Box<dyn Collector>,
    source: Source,
    flows: HashMap<u64, Tracked>,
    /// Process start times seen in platform snapshots, to tell a reused pid
    /// from the process a Shield event was attributed to (M6).
    pid_starts: HashMap<Pid, Millis>,
    /// The Shield extension generation behind the current flows (M15). A
    /// change clears the table so a restarted filter's reused ids cannot
    /// inherit the previous generation's identity and counters.
    generation: u64,
    lost: u64,
    connected: bool,
}

impl EventMerger {
    pub fn new(inner: Box<dyn Collector>, source: Source) -> Self {
        EventMerger { inner, source, flows: HashMap::new(), pid_starts: HashMap::new(), generation: 0, lost: 0, connected: false }
    }

    /// Whether events are flowing: capture is event-based only then.
    pub fn connected(&self) -> bool {
        self.connected
    }

    fn apply(&mut self, ev: Event, blocked: &mut HashMap<(ServiceId, Pid), BlockedAttempt>, now: Millis, reused: &HashSet<Pid>) {
        match ev {
            Event::Flow { generation, flow, pid, ppid, app_pid, service, proto, local, remote, inbound: _, opened, closed, up, down } => {
                // SEC-3: identities from the helper are validated like any input.
                if ServiceId::parse(service.as_str()).is_err() || pid == 0 {
                    return;
                }
                // M6: a Shield pid is only as good as the process behind it.
                // A start seen in a later sample that differs from the first
                // one means the pid was reused; and a process that started
                // after the flow opened cannot be its owner.
                if !pid_lifetime_ok(pid, opened, &self.pid_starts, reused)
                    || app_pid.is_some_and(|a| a != 0 && !pid_lifetime_ok(a, opened, &self.pid_starts, reused))
                {
                    return;
                }
                // M15: the filter restarts its id counter at 1. A generation
                // change means ids have been reused: forget the old flows
                // instead of fusing a new flow's events into stale state.
                // gen == 0 means an older Shield that doesn't report it.
                if generation != 0 {
                    if self.generation != 0 && generation != self.generation {
                        self.flows.clear();
                    }
                    self.generation = generation;
                }
                let t = self.flows.entry(flow).or_insert_with(|| Tracked {
                    pid,
                    ppid,
                    app_pid,
                    service: service.clone(),
                    proto,
                    local,
                    remote,
                    opened,
                    closed: None,
                    up: 0,
                    down: 0,
                    updated: now,
                    synthetic: false,
                    sampled: false,
                });
                // Counters only grow; a late or reordered event never lowers them.
                t.up = t.up.max(up);
                t.down = t.down.max(down);
                t.local = t.local.or(local);
                t.closed = t.closed.or(closed);
                t.updated = now;
            }
            Event::Attempt { service, pid, remote, at: _, reason: _ } => {
                if ServiceId::parse(service.as_str()).is_err() {
                    return;
                }
                let b = blocked.entry((service.clone(), pid)).or_insert(BlockedAttempt { service, pid: Some(pid), remote: Some(remote), count: 0 });
                b.count = b.count.saturating_add(1);
                b.remote = Some(remote);
            }
            Event::Lost { count } => self.lost += count,
        }
    }

    fn evict(&mut self, now: Millis) {
        self.flows.retain(|_, t| t.closed.is_some() || now.saturating_sub(t.updated) < STALE_MS);
        if self.flows.len() > MAX_FLOWS {
            let mut ids: Vec<(bool, Millis, u64)> = self.flows.iter().map(|(id, t)| (t.closed.is_none(), t.updated, *id)).collect();
            ids.sort();
            for (_, _, id) in ids.into_iter().take(self.flows.len() - MAX_FLOWS) {
                self.flows.remove(&id);
            }
        }
    }

    /// Merges tracked flows into one sample (see the module docs).
    fn merge(&mut self, snap: &mut Snapshot) {
        fn same_proto(a: Proto, b: Proto) -> bool {
            let udp = |p| matches!(p, Proto::Udp | Proto::Quic);
            a == b || (udp(a) && udp(b))
        }
        let known: HashSet<Pid> = snap.processes.iter().map(|p| p.pid).collect();
        let mut drop_sockets: HashSet<usize> = HashSet::new();
        // Each sampled socket may be claimed by at most one flow (NEW-12).
        let mut claimed: HashSet<usize> = HashSet::new();
        let mut synth: Vec<SocketRecord> = Vec::new();
        let mut minimal: HashMap<Pid, ProcessRecord> = HashMap::new();

        for (&id, t) in self.flows.iter_mut() {
            // A sampled socket for the same flow: same process, same remote,
            // and the same local endpoint when the Shield knows it.
            let hit = snap.sockets.iter().enumerate().position(|(i, s)| {
                !claimed.contains(&i)
                    && s.remote == Some(t.remote)
                    && same_proto(s.proto, t.proto)
                    && (s.pid == t.pid || s.pid == t.owner())
                    && t.local.is_none_or(|l| l.port() == 0 || l == s.local)
            });
            match hit {
                Some(i) if !t.synthetic => {
                    claimed.insert(i);
                    t.sampled = true;
                    // Delegated: credit the originating app (§6.5).
                    snap.sockets[i].pid = t.owner();
                }
                _ if t.sampled && t.closed.is_some() => {
                    // Counted by the sampler while it lasted; the last bytes
                    // between its final sample and the close are not worth
                    // a second, overlapping counter.
                }
                _ if t.sampled => {}
                other => {
                    if let Some(i) = other {
                        drop_sockets.insert(i);
                    }
                    t.synthetic = true;
                    let local = t.local.unwrap_or(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0));
                    synth.push(SocketRecord {
                        pid: t.owner(),
                        proto: t.proto,
                        local,
                        remote: Some(t.remote),
                        state: if t.closed.is_some() { SockState::Other } else { SockState::Established },
                        state_text: if t.closed.is_some() { "Closed".into() } else { "Established".into() },
                        bytes_in: Some(t.down),
                        bytes_out: Some(t.up),
                        key: Some(SYNTH_KEY | id),
                    });
                    if !known.contains(&t.owner()) {
                        minimal.entry(t.owner()).or_insert_with(|| ProcessRecord {
                            pid: t.owner(),
                            ppid: if t.owner() == t.pid { t.ppid.unwrap_or(0) } else { 0 },
                            start: t.opened,
                            service_hint: Some(t.service.clone()),
                            ..Default::default()
                        });
                    }
                }
            }
        }
        if !drop_sockets.is_empty() {
            let mut i = 0;
            snap.sockets.retain(|_| {
                let keep = !drop_sockets.contains(&i);
                i += 1;
                keep
            });
        }
        snap.sockets.extend(synth);
        snap.processes.extend(minimal.into_values());
        // A closed flow is reported once after it closes, then forgotten.
        self.flows.retain(|_, t| t.closed.is_none());
    }
}

/// M6: whether the platform collector still sees the same process that the
/// Shield named. `start == 0` means the collector could not read it, so
/// there is no lifetime to compare against (fail open for display only).
fn pid_lifetime_ok(pid: Pid, opened: Millis, starts: &HashMap<Pid, Millis>, reused: &HashSet<Pid>) -> bool {
    if reused.contains(&pid) {
        return false;
    }
    starts.get(&pid).is_none_or(|&start| start == 0 || start <= opened)
}

impl Collector for EventMerger {
    fn sample(&mut self) -> Result<Snapshot> {
        let mut snap = self.inner.sample()?;
        // M6: remember the first start time we see for each pid. A later
        // different start is a reuse, so Shield events for that pid are stale.
        let live: HashSet<Pid> = snap.processes.iter().map(|p| p.pid).collect();
        let mut reused: HashSet<Pid> = HashSet::new();
        for p in &snap.processes {
            if p.start != 0 {
                if let Some(prev) = self.pid_starts.insert(p.pid, p.start) {
                    if prev != p.start {
                        // M6: the pid now belongs to a different process.
                        // Drop flows from the old one; events carrying the
                        // old lifetime in this batch are stale too.
                        reused.insert(p.pid);
                        self.flows.retain(|_, t| t.pid != p.pid && t.app_pid != Some(p.pid));
                    }
                }
            }
        }
        // Keep the lifetime table bounded by the processes still alive.
        self.pid_starts.retain(|pid, _| live.contains(pid));
        let mut events = Vec::new();
        self.connected = self.source.drain(&mut events);
        let mut blocked: HashMap<(ServiceId, Pid), BlockedAttempt> = HashMap::new();
        for ev in events {
            self.apply(ev, &mut blocked, snap.at, &reused);
        }
        self.evict(snap.at);
        self.merge(&mut snap);
        snap.blocked.extend(blocked.into_values());
        if self.lost > 0 {
            snap.warnings.push(format!("{} Shield events were dropped because farfield fell behind", self.lost));
            self.lost = 0;
        }
        if !self.connected {
            snap.warnings.push("Farfield Shield's event stream is not connected: short-lived flows may be missed".into());
        }
        Ok(snap)
    }

    fn capabilities(&self) -> Capabilities {
        let mut c = self.inner.capabilities();
        if self.connected {
            c.short_flows = true;
            c.all_users = true;
        }
        c
    }

    fn describe(&self) -> String {
        format!("{} + Shield events", self.inner.describe())
    }

    fn paced(&self) -> bool {
        self.inner.paced()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::collector::FixtureCollector;
    use crate::helper::DropReason;

    const APP: Pid = 500;
    const DAEMON: Pid = 90;

    fn base(at: Millis, sockets: Vec<SocketRecord>, extra: Vec<ProcessRecord>) -> Snapshot {
        let mut processes = vec![
            ProcessRecord { pid: APP, ppid: 1, name: "Spotify".into(), ..Default::default() },
            ProcessRecord { pid: DAEMON, ppid: 1, name: "nsurlsessiond".into(), ..Default::default() },
        ];
        processes.extend(extra);
        Snapshot { at, sockets, process_count: processes.len(), processes, ..Default::default() }
    }

    fn sock(pid: Pid, remote: &str, up: u64, down: u64) -> SocketRecord {
        SocketRecord {
            pid,
            proto: Proto::Tcp,
            local: "192.168.1.10:50000".parse().unwrap(),
            remote: Some(remote.parse().unwrap()),
            state: SockState::Established,
            state_text: "Established".into(),
            bytes_in: Some(down),
            bytes_out: Some(up),
            key: None,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn flow(flow: u64, pid: Pid, app: Option<Pid>, service: &str, remote: &str, closed: Option<Millis>, up: u64, down: u64) -> Event {
        Event::Flow {
            generation: 0,
            flow,
            pid,
            ppid: Some(1),
            app_pid: app,
            service: ServiceId(service.into()),
            proto: Proto::Tcp,
            local: None,
            remote: remote.parse().unwrap(),
            inbound: false,
            opened: 1_000,
            closed,
            up,
            down,
        }
    }

    fn merger(frames: Vec<Snapshot>) -> (EventMerger, crossbeam_channel::Sender<Event>) {
        let (tx, rx) = crossbeam_channel::unbounded();
        (EventMerger::new(Box::new(FixtureCollector::new(frames)), Source::Channel(rx)), tx)
    }

    #[test]
    fn short_lived_flow_becomes_a_synthetic_socket_once() {
        let (mut m, tx) = merger(vec![base(1_000, vec![], vec![]), base(2_000, vec![], vec![]), base(3_000, vec![], vec![])]);
        m.sample().unwrap();
        // Opened and closed between two samples: the sampler never saw it.
        tx.send(flow(7, APP, None, "mac:com.spotify.client", "93.184.216.34:443", Some(1_500), 4_000, 90_000)).unwrap();
        let s = m.sample().unwrap();
        let synth: Vec<_> = s.sockets.iter().filter(|s| s.key == Some(SYNTH_KEY | 7)).collect();
        assert_eq!(synth.len(), 1);
        assert_eq!((synth[0].bytes_out, synth[0].bytes_in), (Some(4_000), Some(90_000)));
        assert_eq!(synth[0].pid, APP);
        // Reported once, then forgotten.
        let s = m.sample().unwrap();
        assert!(s.sockets.is_empty());
        assert!(m.capabilities().short_flows);
    }

    #[test]
    fn reused_shield_pid_drops_old_flows() {
        // M6: a Shield pid whose process start changes is a reused pid; old
        // flows must not keep crediting traffic to it.
        let proc = |start| ProcessRecord { pid: APP, ppid: 1, name: "Spotify".into(), start, ..Default::default() };
        let (mut m, tx) = merger(vec![
            Snapshot { at: 1_000, processes: vec![proc(100)], ..Default::default() },
            Snapshot { at: 2_000, processes: vec![proc(900)], ..Default::default() },
            Snapshot { at: 3_000, processes: vec![proc(900)], ..Default::default() },
        ]);
        m.sample().unwrap();
        tx.send(flow(5, APP, None, "mac:com.spotify.client", "93.184.216.34:443", None, 10, 20)).unwrap();
        let s = m.sample().unwrap();
        assert!(s.sockets.iter().all(|s| s.key != Some(SYNTH_KEY | 5)), "the reused pid must not keep the old flow");

        // Once the new process is established, its own events are credited.
        tx.send(flow(5, APP, None, "mac:com.spotify.client", "93.184.216.34:443", None, 30, 40)).unwrap();
        let s = m.sample().unwrap();
        let synth = s.sockets.iter().find(|s| s.key == Some(SYNTH_KEY | 5)).unwrap();
        assert_eq!((synth.bytes_out, synth.bytes_in), (Some(30), Some(40)));
    }

    #[test]
    fn restarted_extension_flow_does_not_merge_into_stale_id() {
        // M15: the filter restarts flow ids at 1. Without the generation
        // token, the second flow inherits the first one's pid/remote/bytes.
        let ev = |gen: u64, pid: Pid, remote: &str, up: u64| Event::Flow {
            generation: gen,
            flow: 1,
            pid,
            ppid: None,
            app_pid: None,
            service: ServiceId("mac:com.spotify.client".into()),
            proto: Proto::Tcp,
            local: None,
            remote: remote.parse().unwrap(),
            inbound: false,
            opened: 1_000,
            closed: None,
            up,
            down: 0,
        };
        let (mut m, tx) = merger(vec![base(1_000, vec![], vec![]), base(2_000, vec![], vec![]), base(3_000, vec![], vec![])]);
        m.sample().unwrap();
        tx.send(ev(1, APP, "93.184.216.34:443", 100)).unwrap();
        let s = m.sample().unwrap();
        let synth = s.sockets.iter().find(|s| s.key == Some(SYNTH_KEY | 1)).unwrap();
        assert_eq!((synth.pid, synth.bytes_out), (APP, Some(100)));

        tx.send(ev(2, DAEMON, "151.101.2.217:443", 5)).unwrap();
        let s = m.sample().unwrap();
        let synth: Vec<_> = s.sockets.iter().filter(|s| s.key == Some(SYNTH_KEY | 1)).collect();
        assert_eq!(synth.len(), 1);
        assert_eq!(synth[0].pid, DAEMON, "the recycled id must not keep the old owner");
        assert_eq!(synth[0].remote.unwrap().to_string(), "151.101.2.217:443");
        assert_eq!(synth[0].bytes_out, Some(5), "the recycled id must not keep old bytes");
    }

    #[test]
    fn delegated_flow_is_credited_to_the_app() {
        // nsurlsessiond downloads for Spotify; the sampler sees the daemon.
        let (mut m, tx) = merger(vec![base(1_000, vec![sock(DAEMON, "151.101.2.217:443", 100, 50_000)], vec![])]);
        tx.send(flow(9, DAEMON, Some(APP), "mac:com.spotify.client", "151.101.2.217:443", None, 0, 0)).unwrap();
        let s = m.sample().unwrap();
        assert_eq!(s.sockets.len(), 1, "kernel counters kept, no duplicate");
        assert_eq!(s.sockets[0].pid, APP);
        assert_eq!(s.sockets[0].bytes_in, Some(50_000));
    }

    #[test]
    fn exited_process_gets_a_minimal_record_with_the_shield_identity() {
        let (mut m, tx) = merger(vec![base(1_000, vec![], vec![])]);
        tx.send(flow(3, 4242, None, "path:/usr/bin/curl", "203.0.113.9:443", Some(1_200), 70_000, 100)).unwrap();
        let s = m.sample().unwrap();
        let p = s.processes.iter().find(|p| p.pid == 4242).expect("minimal record");
        assert_eq!(p.service_hint.as_ref().map(|i| i.as_str()), Some("path:/usr/bin/curl"));
        assert_eq!(p.ppid, 1, "kept for spawn detection");
    }

    #[test]
    fn synthetic_flows_stay_synthetic() {
        // The Shield saw it first; later the sampler picks it up too. The
        // synthetic counter keeps counting and the sampled duplicate goes.
        let (mut m, tx) = merger(vec![base(1_000, vec![], vec![]), base(2_000, vec![sock(APP, "93.184.216.34:443", 9_000, 9_000)], vec![])]);
        tx.send(flow(1, APP, None, "mac:com.spotify.client", "93.184.216.34:443", None, 100, 100)).unwrap();
        m.sample().unwrap();
        tx.send(flow(1, APP, None, "mac:com.spotify.client", "93.184.216.34:443", None, 9_000, 9_000)).unwrap();
        let s = m.sample().unwrap();
        assert_eq!(s.sockets.len(), 1);
        assert_eq!(s.sockets[0].key, Some(SYNTH_KEY | 1));
    }

    #[test]
    fn attempts_are_counted_and_bad_ids_ignored() {
        let (mut m, tx) = merger(vec![base(1_000, vec![], vec![])]);
        for _ in 0..3 {
            tx.send(Event::Attempt {
                service: ServiceId("mac:com.microsoft.autoupdate".into()),
                pid: 77,
                remote: "13.107.4.50:443".parse().unwrap(),
                at: 1_000,
                reason: DropReason::Silence,
            })
            .unwrap();
        }
        tx.send(Event::Attempt { service: ServiceId("bogus:x".into()), pid: 1, remote: "1.1.1.1:443".parse().unwrap(), at: 1, reason: DropReason::Silence })
            .unwrap();
        tx.send(flow(5, 1, None, "path:relative", "1.1.1.1:443", None, 1, 1)).unwrap();
        tx.send(Event::Lost { count: 12 }).unwrap();
        let s = m.sample().unwrap();
        assert_eq!(s.blocked.len(), 1);
        assert_eq!(s.blocked[0].count, 3);
        assert!(s.sockets.is_empty(), "invalid service id rejected (SEC-3)");
        assert!(s.warnings.iter().any(|w| w.contains("12 Shield events")));
    }

    #[test]
    fn counters_never_go_backwards_and_memory_is_bounded() {
        let (mut m, tx) = merger(vec![base(1_000, vec![], vec![])]);
        tx.send(flow(1, APP, None, "mac:com.spotify.client", "93.184.216.34:443", None, 5_000, 5_000)).unwrap();
        tx.send(flow(1, APP, None, "mac:com.spotify.client", "93.184.216.34:443", None, 10, 10)).unwrap();
        let s = m.sample().unwrap();
        assert_eq!(s.sockets[0].bytes_out, Some(5_000));
        let mut blocked = HashMap::new();
        for i in 0..(MAX_FLOWS as u64 + 500) {
            m.apply(flow(100 + i, APP, None, "mac:com.spotify.client", "93.184.216.34:443", None, 1, 1), &mut blocked, 2_000, &HashSet::new());
        }
        m.evict(2_000);
        assert!(m.flows.len() <= MAX_FLOWS);
    }
}
