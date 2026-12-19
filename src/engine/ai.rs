//! Inference watch (§9): runtime detection, the `loaded ⇄ inferring` state
//! machine, session accounting and verdicts. Pure: driven by the engine with
//! one sample at a time.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};

use serde::{Deserialize, Serialize};

use crate::ai::catalogue::{Candidate, Catalogue, Entry};
use crate::config::{AirlockMode, Config};
use crate::format;
use crate::model::{Accel, CaptureMode, Millis, Pid, Reason, RuleId, ServiceId, Verdict};
use crate::snapshot::ProcessRecord;

const MAX_SESSIONS: usize = 1000;
const MAX_FLOW_SUMMARIES: usize = 64;
/// Bound on spawned-process tracking per session (M4): pid reuse and long
/// sessions must not grow these without limit.
const MAX_SPAWNED: usize = 256;
/// GPU busy: at least this share of the sample interval spent on the GPU.
const GPU_BUSY_SHARE: f64 = 0.05;
const DOWNLOAD_WINDOW_MS: u64 = 60_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuntimeState {
    Loaded,
    Inferring,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowSummary {
    pub remote: IpAddr,
    pub org: Option<String>,
    pub process: String,
    pub up: u64,
    pub down: u64,
    pub flows: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Spawned {
    pub pid: Pid,
    pub exe: String,
    pub far_up: u64,
    pub far_down: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallerUse {
    pub service: ServiceId,
    pub name: String,
    pub far_up: u64,
    pub far_down: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InferenceSession {
    pub id: u64,
    pub runtime: ServiceId,
    pub runtime_name: String,
    pub model: Option<String>,
    pub accelerators: Vec<Accel>,
    pub started: Millis,
    pub ended: Option<Millis>,
    pub far_up: u64,
    pub far_down: u64,
    /// New far-field connections, including ones that never moved a byte.
    pub far_conns: u32,
    pub far_flows: Vec<FlowSummary>,
    pub attempts_blocked: u32,
    pub spawned: Vec<Spawned>,
    pub callers: Vec<CallerUse>,
    pub capture: CaptureMode,
    pub verdict: Verdict,
    pub shared: bool,
    pub hybrid_label: Option<String>,
    pub expected_remote: bool,
    /// Down ≥ the download threshold inside the session (still reported).
    pub download: bool,
    /// Inferring, or within the grace period.
    pub active: bool,
    #[serde(skip)]
    accounted_until: Millis,
    #[serde(skip)]
    spawned_pids: HashSet<(Pid, Millis)>,
}

impl Runtime {
    /// The runtime's services; its key alone for one saved before runtimes
    /// were grouped.
    pub fn members(&self) -> impl Iterator<Item = &ServiceId> {
        let alone = self.services.is_empty().then_some(&self.service);
        self.services.iter().chain(alone)
    }
}

impl InferenceSession {
    pub fn duration_ms(&self, now: Millis) -> u64 {
        self.ended.unwrap_or(now).saturating_sub(self.started)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Runtime {
    /// The runtime's key: one of `services`, kept while it stays running.
    pub service: ServiceId,
    /// Every service the runtime is made of. A catalogue entry can match
    /// several (Apple Intelligence runs as four daemons): they are one
    /// runtime, with one row, one session and one airlock.
    #[serde(default)]
    pub services: Vec<ServiceId>,
    pub name: String,
    pub state: RuntimeState,
    pub models: Vec<String>,
    pub accelerators: Vec<Accel>,
    pub hybrid: bool,
    pub hybrid_label: Option<String>,
    pub shared: bool,
    pub expect_remote: bool,
    pub airlock: Option<AirlockMode>,
    pub ports: Vec<u16>,
    pub callers: Vec<String>,
    pub session: Option<InferenceSession>,
    pub last_signal: Option<Millis>,
    pub last_verdict: Option<Verdict>,
    /// Most recent model download seen outside a session (at, bytes down).
    pub last_download: Option<(Millis, u64)>,
    #[serde(skip)]
    ring: VecDeque<Tick>,
    #[serde(skip)]
    download_window: VecDeque<(Millis, u64, u64)>,
}

#[derive(Debug, Clone, PartialEq, Default)]
struct Tick {
    at: Millis,
    up: u64,
    down: u64,
    new_conns: u32,
    attempts: u32,
    flows: Vec<FlowSummary>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AiState {
    pub runtimes: BTreeMap<ServiceId, Runtime>,
    /// Finished sessions, oldest first.
    pub sessions: VecDeque<InferenceSession>,
    #[serde(skip)]
    next_id: u64,
    #[serde(skip)]
    usage: HashMap<Pid, Usage>,
}

#[derive(Debug, Clone, Copy, PartialEq)]
struct Usage {
    start: Millis,
    cpu_ns: Option<u64>,
    gpu_ns: Option<u64>,
}

/// Far-field traffic of one process in this sample.
#[derive(Debug, Clone, Default)]
pub struct PidTraffic {
    pub up: u64,
    pub down: u64,
    pub new_conns: u32,
    pub flows: Vec<(SocketAddr, Option<String>, u64, u64)>,
}

/// A loopback flow and how many bytes it moved in this sample.
#[derive(Debug, Clone)]
pub struct LoopFlow {
    pub pid: Pid,
    pub local: SocketAddr,
    pub remote: SocketAddr,
    pub delta: u64,
}

pub struct AiInput<'a> {
    pub at: Millis,
    pub dt_ms: u64,
    pub first: bool,
    pub procs: &'a HashMap<Pid, &'a ProcessRecord>,
    pub parent: &'a HashMap<Pid, Pid>,
    pub pid_service: &'a HashMap<Pid, ServiceId>,
    pub service_names: &'a HashMap<ServiceId, String>,
    pub service_pids: &'a HashMap<ServiceId, BTreeSet<Pid>>,
    pub pid_far: &'a HashMap<Pid, PidTraffic>,
    pub loopback: &'a [LoopFlow],
    pub listen_ports: &'a HashMap<Pid, BTreeSet<u16>>,
    pub blocked: &'a HashMap<ServiceId, u32>,
    pub silenced: &'a HashSet<ServiceId>,
    pub ane_busy: Option<bool>,
    pub capture: CaptureMode,
    pub cfg: &'a Config,
    pub catalogue: &'a Catalogue,
}

/// Is this process an AI runtime, and which catalogue entry describes it?
pub fn classify<'c>(p: &ProcessRecord, cat: &'c Catalogue) -> Option<Option<&'c Entry>> {
    let exe_name = p.exe.as_deref().and_then(|e| e.file_name()).and_then(|n| n.to_str()).unwrap_or(&p.name);
    let entry = cat.lookup(&Candidate { exe_name: Some(exe_name), bundle_id: p.group.bundle_id.as_deref(), unit: p.group.unit.as_deref() });
    let has_model = !p.ai.model_files.is_empty();
    match entry {
        Some(e) if e.caller => None,
        Some(e) if e.require_model && !has_model => None,
        Some(e) => Some(Some(e)),
        // Generic signal: a mapped model file. A GPU client alone is not
        // enough: games and browsers use the GPU too.
        None if has_model => Some(None),
        None => None,
    }
}

impl AiState {
    /// Advances inference watch by one sample. Returns the D8/N4 reasons.
    pub fn step(&mut self, inp: &AiInput<'_>) -> Vec<Reason> {
        if !inp.cfg.ai.enabled {
            self.runtimes.clear();
            return Vec::new();
        }
        let cfg = &inp.cfg.ai;
        let at = inp.at;

        // 1. Which services are runtimes right now? A catalogue entry always
        // wins over a generic signal, and among several catalogue entries the
        // one that sorts first is chosen, so the runtime identity never depends
        // on HashMap iteration order (M3).
        let mut cat_hits: BTreeMap<ServiceId, Vec<&Entry>> = BTreeMap::new();
        let mut generic_hit: HashSet<ServiceId> = HashSet::new();
        for p in inp.procs.values() {
            let Some(svc) = inp.pid_service.get(&p.pid) else { continue };
            if let Some(entry) = classify(p, inp.catalogue) {
                match entry {
                    Some(e) => cat_hits.entry(svc.clone()).or_default().push(e),
                    None => {
                        generic_hit.insert(svc.clone());
                    }
                }
            }
        }
        let mut by_service: BTreeMap<ServiceId, Option<&Entry>> = BTreeMap::new();
        for svc in cat_hits.keys().chain(generic_hit.iter()).collect::<std::collections::BTreeSet<&ServiceId>>() {
            let entry = cat_hits.get(svc).and_then(|es| es.iter().min_by_key(|e| e.name.as_str()).copied());
            by_service.insert(svc.clone(), entry);
        }
        // Services matching the same catalogue entry are one runtime; one
        // found only by a generic signal is a runtime of its own.
        type Group<'c> = (Option<&'c Entry>, BTreeSet<ServiceId>);
        let mut groups: BTreeMap<(bool, String), Group> = BTreeMap::new();
        for (svc, entry) in by_service {
            let key = match entry {
                Some(e) => (true, e.name.clone()),
                None => (false, svc.value().to_string()),
            };
            groups.entry(key).or_insert((entry, BTreeSet::new())).1.insert(svc);
        }
        // Keyed by a member service: the one already keying the runtime, so
        // its session survives members coming and going.
        let mut found: BTreeMap<ServiceId, Group> = BTreeMap::new();
        for (entry, services) in groups.into_values() {
            let key = services.iter().find(|s| self.runtimes.contains_key(*s)).or_else(|| services.first()).expect("a group has a service").clone();
            found.insert(key, (entry, services));
        }

        // 2. Runtimes that disappeared: close their session.
        let gone: Vec<ServiceId> = self.runtimes.keys().filter(|k| !found.contains_key(*k)).cloned().collect();
        for id in gone {
            if let Some(mut rt) = self.runtimes.remove(&id) {
                if let Some(mut s) = rt.session.take() {
                    s.active = false;
                    s.ended.get_or_insert(rt.last_signal.unwrap_or(at));
                    self.finish(s);
                }
            }
        }

        let mut reasons = Vec::new();
        for (id, (entry, services)) in found {
            let display = inp.service_names.get(&id).cloned().unwrap_or_else(|| id.value().to_string());
            let name = entry.map(|e| e.name.clone()).unwrap_or(display);
            let rt = self.runtimes.entry(id.clone()).or_insert_with(|| Runtime {
                service: id.clone(),
                services: Vec::new(),
                name: name.clone(),
                state: RuntimeState::Loaded,
                models: Vec::new(),
                accelerators: Vec::new(),
                hybrid: false,
                hybrid_label: None,
                shared: false,
                expect_remote: false,
                airlock: None,
                ports: Vec::new(),
                callers: Vec::new(),
                session: None,
                last_signal: None,
                last_verdict: None,
                last_download: None,
                ring: VecDeque::new(),
                download_window: VecDeque::new(),
            });
            rt.name = name.clone();
            rt.services = services.iter().cloned().collect();
            rt.hybrid = entry.is_some_and(|e| e.hybrid);
            rt.hybrid_label = entry.and_then(|e| e.hybrid_label.clone());
            rt.shared = entry.is_some_and(|e| e.shared);
            rt.expect_remote = inp.cfg.expects_remote(&name);
            rt.airlock = inp.cfg.airlock_for(&name);

            // Runtime scope: its services' processes and all their descendants.
            let roots: HashSet<Pid> = services.iter().filter_map(|s| inp.service_pids.get(s)).flatten().copied().collect();
            // Descendants in another service that started during the
            // session are the *spawned* scope (an agent's `curl`), not the
            // runtime itself.
            let sess_start = rt.session.as_ref().map(|s| s.started).unwrap_or(at.saturating_sub(inp.dt_ms));
            let preroll_ms = cfg.preroll_s * 1000;
            let scope: HashSet<Pid> = inp
                .procs
                .values()
                .filter(|p| super::grouping::descends_from(inp.parent, p.pid, &roots))
                .filter(|p| roots.contains(&p.pid) || inp.pid_service.get(&p.pid).is_some_and(|s| services.contains(s)) || p.start + preroll_ms < sess_start)
                .map(|p| p.pid)
                .chain(roots.iter().copied())
                .collect();

            let mut models: Vec<String> = scope.iter().filter_map(|p| inp.procs.get(p)).flat_map(|p| p.ai.models.iter().cloned()).collect();
            models.sort();
            models.dedup();
            let has_model = scope.iter().filter_map(|p| inp.procs.get(p)).any(|p| !p.ai.model_files.is_empty());
            if !models.is_empty() {
                rt.models = models;
            }

            let mut ports: BTreeSet<u16> = BTreeSet::new();
            for pid in &scope {
                if let Some(ps) = inp.listen_ports.get(pid) {
                    ports.extend(ps.iter().copied());
                }
            }
            rt.ports = ports.iter().copied().collect();

            // 3. Signals (§9.3).
            let mut accels = Vec::new();
            let mut callers: BTreeSet<Pid> = BTreeSet::new();
            let mut api = false;
            if !inp.first && inp.dt_ms > 0 {
                let dt_ns = inp.dt_ms as f64 * 1e6;
                let (mut gpu, mut cpu) = (0u64, 0u64);
                for pid in &scope {
                    let Some(p) = inp.procs.get(pid) else { continue };
                    if let Some(prev) = self.usage.get(pid).filter(|u| u.start == p.start) {
                        if let (Some(a), Some(b)) = (p.ai.gpu_ns, prev.gpu_ns) {
                            gpu += a.saturating_sub(b);
                        }
                        if let (Some(a), Some(b)) = (p.cpu_ns, prev.cpu_ns) {
                            cpu += a.saturating_sub(b);
                        }
                    }
                }
                if gpu as f64 >= GPU_BUSY_SHARE * dt_ns {
                    accels.push(Accel::Gpu);
                }
                let ane = scope.iter().filter_map(|p| inp.procs.get(p)).any(|p| p.ai.ane_client);
                if ane && inp.ane_busy == Some(true) {
                    accels.push(Accel::Ane);
                }
                if has_model && cpu as f64 >= cfg.cpu_cores * dt_ns {
                    accels.push(Accel::Cpu);
                }
                for lf in inp.loopback {
                    if lf.delta == 0 {
                        continue;
                    }
                    if scope.contains(&lf.pid) {
                        if ports.contains(&lf.local.port()) {
                            api = true;
                        }
                    } else if ports.contains(&lf.remote.port()) {
                        api = true;
                        callers.insert(lf.pid);
                    }
                }
            }
            let signal = !accels.is_empty() || api;
            if signal {
                rt.last_signal = Some(at);
                rt.accelerators = accels.clone();
            }
            rt.callers = callers
                .iter()
                .filter_map(|p| inp.pid_service.get(p))
                .filter_map(|s| inp.service_names.get(s))
                .cloned()
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();

            // 4. This sample's runtime-scope far-field traffic, into the ring.
            let mut tick = Tick { at, ..Default::default() };
            for pid in &scope {
                if let Some(t) = inp.pid_far.get(pid) {
                    tick.up += t.up;
                    tick.down += t.down;
                    tick.new_conns += t.new_conns;
                    let pname = inp.procs.get(pid).map(|p| p.name.clone()).unwrap_or_default();
                    for (remote, org, up, down) in &t.flows {
                        tick.flows.push(FlowSummary { remote: remote.ip(), org: org.clone(), process: pname.clone(), up: *up, down: *down, flows: 1 });
                    }
                }
            }
            tick.attempts = services.iter().filter_map(|s| inp.blocked.get(s)).sum();
            let keep_ms = (cfg.preroll_s.max(cfg.merge_gap_s) + cfg.grace_s + 2) * 1000;
            rt.ring.push_back(tick.clone());
            while rt.ring.front().is_some_and(|t| t.at + keep_ms < at) {
                rt.ring.pop_front();
            }

            // 5. State machine.
            let grace_ms = cfg.grace_s * 1000;
            let merge_ms = cfg.merge_gap_s * 1000;
            let mut finished = None;
            match rt.session.as_mut() {
                Some(s) if s.active => {
                    if !signal && rt.last_signal.is_some_and(|ls| at.saturating_sub(ls) >= grace_ms) {
                        s.active = false;
                        s.ended = rt.last_signal;
                    }
                }
                Some(s) => {
                    let ended = s.ended.unwrap_or(at);
                    if signal && at.saturating_sub(ended) <= merge_ms {
                        // Sessions closer than merge_gap merge (§9.3); the
                        // gap's traffic is accounted below.
                        s.active = true;
                        s.ended = None;
                    } else if signal || at.saturating_sub(ended) > merge_ms {
                        finished = rt.session.take();
                    }
                }
                None => {}
            }
            if let Some(s) = finished {
                rt.last_verdict = Some(s.verdict);
                self.sessions.push_back(s);
                while self.sessions.len() > MAX_SESSIONS {
                    self.sessions.pop_front();
                }
            }
            if signal && rt.session.is_none() {
                self.next_id += 1;
                let started = at.saturating_sub(inp.dt_ms.max(1));
                rt.session = Some(InferenceSession {
                    id: self.next_id,
                    runtime: id.clone(),
                    runtime_name: name.clone(),
                    model: rt.models.first().cloned(),
                    accelerators: Vec::new(),
                    started,
                    ended: None,
                    far_up: 0,
                    far_down: 0,
                    far_conns: 0,
                    far_flows: Vec::new(),
                    attempts_blocked: 0,
                    spawned: Vec::new(),
                    callers: Vec::new(),
                    capture: inp.capture,
                    verdict: Verdict::Silent,
                    shared: rt.shared,
                    hybrid_label: rt.hybrid_label.clone(),
                    expected_remote: rt.expect_remote,
                    download: false,
                    active: true,
                    accounted_until: started.saturating_sub(preroll_ms + 1),
                    spawned_pids: HashSet::new(),
                });
            }

            // 6. Accounting while active.
            let sending = cfg.sending_bytes;
            if let Some(s) = rt.session.as_mut().filter(|s| s.active) {
                rt.state = RuntimeState::Inferring;
                for a in &accels {
                    if !s.accelerators.contains(a) {
                        s.accelerators.push(*a);
                    }
                }
                if s.model.is_none() {
                    s.model = rt.models.first().cloned();
                }
                let lower = s.started.saturating_sub(preroll_ms);
                for t in rt.ring.iter().filter(|t| t.at > s.accounted_until && t.at >= lower) {
                    s.far_up += t.up;
                    s.far_down += t.down;
                    s.far_conns += t.new_conns;
                    s.attempts_blocked += t.attempts;
                    for f in &t.flows {
                        add_flow(&mut s.far_flows, f);
                    }
                }
                s.accounted_until = at;

                // Spawned scope: started during the session by the runtime or
                // a caller, outside the runtime scope.
                let spawn_roots: HashSet<Pid> = scope.iter().copied().chain(callers.iter().copied()).collect();
                for p in inp.procs.values() {
                    if scope.contains(&p.pid) || p.start + preroll_ms < s.started {
                        continue;
                    }
                    let spawned =
                        s.spawned_pids.contains(&(p.pid, p.start)) || (p.ppid != 0 && super::grouping::descends_from(inp.parent, p.ppid, &spawn_roots));
                    if spawned && s.spawned.len() < MAX_SPAWNED && s.spawned_pids.insert((p.pid, p.start)) {
                        let exe = p.exe.as_ref().map(|e| e.to_string_lossy().into_owned()).unwrap_or_else(|| p.name.clone());
                        s.spawned.push(Spawned { pid: p.pid, exe, far_up: 0, far_down: 0 });
                    }
                }
                for sp in s.spawned.iter_mut() {
                    // Attribute only while the pid still belongs to the process
                    // we spawned (same start); a reused pid is a new process (M4).
                    let alive = inp.procs.get(&sp.pid).is_some_and(|p| s.spawned_pids.contains(&(sp.pid, p.start)));
                    if !alive {
                        continue;
                    }
                    if let Some(t) = inp.pid_far.get(&sp.pid) {
                        sp.far_up = sp.far_up.saturating_add(t.up);
                        sp.far_down = sp.far_down.saturating_add(t.down);
                        s.far_up = s.far_up.saturating_add(t.up);
                        s.far_down = s.far_down.saturating_add(t.down);
                        s.far_conns = s.far_conns.saturating_add(t.new_conns);
                        let pname = inp.procs.get(&sp.pid).map(|p| p.name.clone()).unwrap_or_default();
                        for (remote, org, up, down) in &t.flows {
                            add_flow(
                                &mut s.far_flows,
                                &FlowSummary { remote: remote.ip(), org: org.clone(), process: pname.clone(), up: *up, down: *down, flows: 1 },
                            );
                        }
                    }
                }
                // Callers: informational only.
                for cpid in &callers {
                    let Some(svc) = inp.pid_service.get(cpid) else { continue };
                    let t = inp.pid_far.get(cpid);
                    let cname = inp.service_names.get(svc).cloned().unwrap_or_else(|| svc.value().to_string());
                    let slot = match s.callers.iter_mut().position(|c| &c.service == svc) {
                        Some(i) => &mut s.callers[i],
                        None => {
                            s.callers.push(CallerUse { service: svc.clone(), name: cname, far_up: 0, far_down: 0 });
                            s.callers.last_mut().expect("just pushed")
                        }
                    };
                    if let Some(t) = t {
                        slot.far_up += t.up;
                        slot.far_down += t.down;
                    }
                }
                s.download = s.far_down >= cfg.download_bytes && s.far_down as f64 >= cfg.download_ratio * s.far_up.max(1) as f64;
                s.verdict =
                    verdict(s, rt.shared, rt.hybrid || rt.expect_remote, sending, rt.airlock.is_some() || services.iter().any(|s| inp.silenced.contains(s)));
            } else {
                rt.state = RuntimeState::Loaded;
                // Model downloads outside a session are labelled, not counted.
                rt.download_window.push_back((at, tick.up, tick.down));
                while rt.download_window.front().is_some_and(|d| d.0 + DOWNLOAD_WINDOW_MS < at) {
                    rt.download_window.pop_front();
                }
                let (up, down) = rt.download_window.iter().fold((0u64, 0u64), |a, d| (a.0 + d.1, a.1 + d.2));
                if down >= cfg.download_bytes && down as f64 >= cfg.download_ratio * up.max(1) as f64 {
                    rt.last_download = Some((at, down));
                }
            }

            // 7. Rules D8 / N4, from the current session and sessions that
            // ended within the window (hysteresis holds them afterwards).
            let window = inp.cfg.window_ms();
            let recent = rt
                .session
                .iter()
                .chain(self.sessions.iter().rev().filter(|s| s.runtime == id && s.ended.is_some_and(|e| e + window >= at)))
                .max_by_key(|s| verdict_rank(s.verdict));
            if let Some(s) = recent {
                if let Some(r) = session_reason(s, &id) {
                    reasons.push(r);
                }
            }
        }

        // Remember usage counters for the next sample.
        self.usage = inp.procs.values().map(|p| (p.pid, Usage { start: p.start, cpu_ns: p.cpu_ns, gpu_ns: p.ai.gpu_ns })).collect();
        reasons
    }

    fn finish(&mut self, s: InferenceSession) {
        self.sessions.push_back(s);
        while self.sessions.len() > MAX_SESSIONS {
            self.sessions.pop_front();
        }
    }

    /// All sessions, finished and current, oldest first.
    pub fn all_sessions(&self) -> Vec<&InferenceSession> {
        let mut v: Vec<&InferenceSession> = self.sessions.iter().chain(self.runtimes.values().filter_map(|r| r.session.as_ref())).collect();
        v.sort_by_key(|s| s.started);
        v
    }

    /// The runtime the AI line should show: an inferring one first, then the
    /// most recently active.
    pub fn headline(&self) -> Option<&Runtime> {
        self.runtimes.values().max_by_key(|r| (r.state == RuntimeState::Inferring, r.session.as_ref().map(|s| s.started).or(r.last_signal).unwrap_or(0)))
    }
}

fn add_flow(v: &mut Vec<FlowSummary>, f: &FlowSummary) {
    if let Some(x) = v.iter_mut().find(|x| x.remote == f.remote && x.process == f.process) {
        x.up += f.up;
        x.down += f.down;
        x.flows += f.flows;
    } else if v.len() < MAX_FLOW_SUMMARIES {
        v.push(f.clone());
    }
}

fn verdict_rank(v: Verdict) -> u8 {
    match v {
        Verdict::Sending => 5,
        Verdict::Blocked => 4,
        Verdict::Chatter => 3,
        Verdict::Remote => 2,
        Verdict::Shared => 1,
        Verdict::Silent => 0,
    }
}

/// Session verdicts (§9.5).
pub fn verdict(s: &InferenceSession, shared: bool, remote_ok: bool, sending_bytes: u64, enforced: bool) -> Verdict {
    if shared {
        return Verdict::Shared;
    }
    if s.far_up >= sending_bytes {
        return if remote_ok { Verdict::Remote } else { Verdict::Sending };
    }
    if s.attempts_blocked > 0 && enforced {
        return Verdict::Blocked;
    }
    if s.far_up > 0 || s.far_down > 0 || s.far_conns > 0 || s.attempts_blocked > 0 {
        return if remote_ok { Verdict::Remote } else { Verdict::Chatter };
    }
    Verdict::Silent
}

fn session_reason(s: &InferenceSession, id: &ServiceId) -> Option<Reason> {
    let n = &s.runtime_name;
    let (rule, text) = match s.verdict {
        Verdict::Silent | Verdict::Shared => return None,
        Verdict::Sending => (RuleId::D8, format!("{n} sent {} to the far field while inferring", format::bytes(s.far_up))),
        Verdict::Chatter => {
            (RuleId::N4, format!("{n} reached the far field while inferring ({} ↑ · {} ↓)", format::bytes(s.far_up), format::bytes(s.far_down)))
        }
        Verdict::Blocked => (RuleId::N4, format!("{n} tried to reach the far field while inferring · {} attempts blocked", s.attempts_blocked)),
        Verdict::Remote => match &s.hybrid_label {
            Some(l) => (RuleId::N4, format!("{n} left the device ({l})")),
            None if s.expected_remote => (RuleId::N4, format!("{n} used a remote model (expected remote, {} ↑)", format::bytes(s.far_up))),
            None => (RuleId::N4, format!("{n} left the device")),
        },
    };
    Some(Reason { rule, service: id.clone(), text, acknowledged: false })
}

/// The live AI-line verdict word, with `*` for sampled capture (§9.5).
pub fn verdict_label(v: Verdict, capture: CaptureMode) -> String {
    match (v, capture) {
        (Verdict::Silent, CaptureMode::Sampled { .. }) => "SILENT*".into(),
        (Verdict::Shared, _) => "can't tell".into(),
        (v, _) => v.word().into(),
    }
}
