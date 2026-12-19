//! The pure engine (§10.1): `evaluate(prev, snapshot, ctx) -> State`.
//!
//! No I/O and no clock: everything comes in through the snapshot and the
//! context, so zones, grouping, rates, rules, hysteresis, latching and
//! inference watch are all table-testable.

pub mod ai;
pub mod grouping;
pub mod rules;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::ai::catalogue::Catalogue;
use crate::config::{Config, SystemMode};
use crate::labels::{DnsCache, Labeler};
use crate::model::{CaptureMode, CodeIdentity, Direction, Flow, Kind, Level, Millis, Mode, Pid, Proto, Reason, RuleId, ServiceId, TrustState};
use crate::net::{is_loopback, Zone};
use crate::policy::Policy;
use crate::snapshot::{ProcessRecord, Snapshot, SockState};

pub use ai::{AiState, InferenceSession, Runtime, RuntimeState};

/// DANGER stays until acknowledged or this long with the condition clear (§7.4).
pub const DANGER_LATCH_MS: u64 = 10 * 60 * 1000;
/// Displayed rates are averaged over this span, so they track "right now".
const RATE_SPAN_MS: u64 = 3000;
const SPARK_LEN: usize = 60;

pub struct Ctx<'a> {
    pub cfg: &'a Config,
    pub policy: &'a Policy,
    pub catalogue: &'a Catalogue,
    pub labels: &'a dyn Labeler,
    pub self_pid: Pid,
    /// `~/Downloads` (a D1 location).
    pub downloads: PathBuf,
    pub capture: CaptureMode,
    pub mode: Mode,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct WindowStats {
    /// Recent rates (bytes/s), for display and sorting.
    pub up_bps: f64,
    pub down_bps: f64,
    /// Totals over window W, for rules.
    pub up_bytes: u64,
    pub down_bytes: u64,
    pub new_conns: u32,
    pub attempts_blocked: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Lifetime {
    pub up_bytes: u64,
    pub down_bytes: u64,
    pub first_seen: Millis,
    pub attempts_blocked: u64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Bucket {
    at: Millis,
    up: u64,
    down: u64,
    new_conns: u32,
    attempts: u32,
}

#[derive(Debug, Clone, Default, PartialEq)]
struct Hold {
    noisy_at: Option<Millis>,
    danger_at: Option<Millis>,
    noisy_reasons: Vec<Reason>,
    danger_reasons: Vec<Reason>,
}

/// Facts about the service's executables, from its processes (§7.2).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Facts {
    pub temp_exe: Option<PathBuf>,
    pub replaced: bool,
    pub deleted: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Service {
    pub id: ServiceId,
    pub display_name: String,
    pub kind: Kind,
    pub pids: BTreeSet<Pid>,
    pub exe_paths: BTreeSet<PathBuf>,
    pub identity: CodeIdentity,
    pub fingerprint: Option<String>,
    pub trust: TrustState,
    /// Shown under the collapsible System group; exempt from N1/N2 (§7.3).
    pub system_group: bool,
    pub flows: Vec<Flow>,
    /// Listening sockets on non-loopback addresses (§5.3).
    pub exposures: Vec<SocketAddr>,
    pub stats: WindowStats,
    pub lifetime: Lifetime,
    pub last_far_activity: Option<Millis>,
    pub last_seen: Millis,
    pub level: Level,
    pub reasons: Vec<Reason>,
    pub is_ai: bool,
    pub facts: Facts,
    /// Top far-field destinations by organisation (or address).
    pub reaches: Vec<String>,
    #[serde(skip)]
    pub spark: VecDeque<(u64, u64)>,
    #[serde(skip)]
    window: VecDeque<Bucket>,
    #[serde(skip)]
    hold: Hold,
    #[serde(skip)]
    raw: Vec<Reason>,
}

impl Service {
    pub fn new(id: ServiceId, name: String, kind: Kind, now: Millis) -> Self {
        Service {
            id,
            display_name: name,
            kind,
            pids: BTreeSet::new(),
            exe_paths: BTreeSet::new(),
            identity: CodeIdentity::Unknown,
            fingerprint: None,
            trust: TrustState::Unknown,
            system_group: false,
            flows: Vec::new(),
            exposures: Vec::new(),
            stats: WindowStats::default(),
            lifetime: Lifetime { first_seen: now, ..Default::default() },
            last_far_activity: None,
            last_seen: now,
            level: Level::Private,
            reasons: Vec::new(),
            is_ai: false,
            facts: Facts::default(),
            reaches: Vec::new(),
            spark: VecDeque::new(),
            window: VecDeque::new(),
            hold: Hold::default(),
            raw: Vec::new(),
        }
    }

    /// Has far-field traffic in the window: a talker.
    pub fn is_talker(&self) -> bool {
        self.stats.up_bytes > 0 || self.stats.down_bytes > 0 || self.stats.new_conns > 0
    }

    pub fn far_flows(&self) -> impl Iterator<Item = &Flow> {
        self.flows.iter().filter(|f| f.zone == Zone::Far)
    }

    pub fn is_silenced(&self) -> bool {
        matches!(self.trust, TrustState::Silenced { .. })
    }

    pub fn is_trusted(&self) -> bool {
        matches!(self.trust, TrustState::Trusted)
    }

    pub fn total_bps(&self) -> f64 {
        self.stats.up_bps + self.stats.down_bps
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LevelChange {
    pub from: Level,
    pub to: Level,
    pub at: Millis,
    pub text: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct FlowKey {
    pid: Pid,
    proto: Proto,
    local: SocketAddr,
    remote: Option<SocketAddr>,
    key: Option<u64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct State {
    pub at: Millis,
    pub started: Millis,
    pub samples: u64,
    pub interval_ms: u64,
    pub mode: Option<Mode>,
    pub capture: Option<CaptureMode>,
    pub level: Level,
    /// Every displayed reason, most severe first.
    pub reasons: Vec<Reason>,
    pub process_count: usize,
    pub talkers: usize,
    pub far_up_bps: f64,
    pub far_down_bps: f64,
    pub services: BTreeMap<ServiceId, Service>,
    pub ai: AiState,
    pub change: Option<LevelChange>,
    pub warnings: Vec<String>,
    #[serde(skip)]
    window_ms: u64,
    #[serde(skip)]
    counters: HashMap<FlowKey, (u64, u64)>,
    #[serde(skip)]
    acks: HashSet<(ServiceId, RuleId)>,
    #[serde(skip)]
    pub dns: DnsCache,
}

impl State {
    pub fn new(now: Millis) -> Self {
        State { at: now, started: now, ..Default::default() }
    }

    /// Acknowledge every current DANGER reason (§7.4). It trusts and silences
    /// nothing: an acknowledged reason counts as NOISY until its condition
    /// clears; if it fires again later, DANGER returns.
    pub fn acknowledge(&mut self) -> usize {
        let mut n = 0;
        for svc in self.services.values_mut() {
            for r in svc.raw.iter_mut().chain(svc.reasons.iter_mut()) {
                if r.rule.level() == Level::Danger && !r.acknowledged {
                    self.acks.insert((svc.id.clone(), r.rule));
                    r.acknowledged = true;
                    n += 1;
                }
            }
            svc.hold.danger_at = None;
            svc.hold.danger_reasons.clear();
            for r in svc.hold.noisy_reasons.iter_mut() {
                if r.rule.level() == Level::Danger {
                    r.acknowledged = true;
                }
            }
        }
        let now = self.at;
        let window = self.window_ms_hint();
        for svc in self.services.values_mut() {
            apply_hold(svc, now, window);
        }
        self.recompute_system(None);
        n
    }

    fn window_ms_hint(&self) -> u64 {
        if self.window_ms == 0 {
            60_000
        } else {
            self.window_ms
        }
    }

    /// Talkers and other rows the list shows by default, plus the self row.
    pub fn visible(&self, linger_ms: u64) -> impl Iterator<Item = &Service> {
        let now = self.at;
        self.services.values().filter(move |s| {
            s.kind == Kind::SelfProc
                || s.is_talker()
                || s.level > Level::Private
                || s.is_silenced()
                || s.last_far_activity.is_some_and(|t| now.saturating_sub(t) <= linger_ms)
        })
    }

    /// Lingering rows (no talk in W, still inside the linger period) are dimmed.
    pub fn is_lingering(&self, s: &Service) -> bool {
        !s.is_talker() && s.level == Level::Private && s.kind != Kind::SelfProc
    }

    pub fn find(&self, query: &str) -> Result<&Service, Vec<&Service>> {
        if let Some(s) = self.services.get(&ServiceId(query.to_string())) {
            return Ok(s);
        }
        let q = query.to_lowercase();
        let hits: Vec<&Service> = self.services.values().filter(|s| s.display_name.to_lowercase().starts_with(&q)).collect();
        // An exact name match wins over longer prefixes.
        if let Some(exact) = hits.iter().find(|s| s.display_name.to_lowercase() == q) {
            return Ok(exact);
        }
        if hits.len() == 1 {
            Ok(hits[0])
        } else {
            Err(hits)
        }
    }

    fn recompute_system(&mut self, prev_level: Option<Level>) {
        let prev = prev_level.unwrap_or(self.level);
        self.level = self.services.values().map(|s| s.level).max().unwrap_or(Level::Private);
        let mut reasons: Vec<Reason> = self.services.values().flat_map(|s| s.reasons.iter().cloned()).collect();
        reasons.sort_by(|a, b| b.effective_level().cmp(&a.effective_level()).then(a.rule.cmp(&b.rule)).then(a.service.cmp(&b.service)));
        reasons.dedup();
        self.reasons = reasons;
        if self.level != prev {
            let text = if self.level > prev {
                self.reasons.first().map(|r| r.text.clone()).unwrap_or_default()
            } else {
                let quiet: Vec<&str> =
                    self.services.values().filter(|s| s.level < prev && !s.hold.noisy_reasons.is_empty()).map(|s| s.display_name.as_str()).take(3).collect();
                if quiet.is_empty() {
                    "conditions cleared".into()
                } else {
                    format!("{} went quiet", quiet.join(", "))
                }
            };
            self.change = Some(LevelChange { from: prev, to: self.level, at: self.at, text });
        }
    }
}

/// One evaluation step.
pub fn evaluate(mut prev: State, snap: &Snapshot, ctx: &Ctx<'_>) -> State {
    let cfg = ctx.cfg;
    let now = snap.at;
    let first = prev.samples == 0;
    let dt_ms = if first { 0 } else { now.saturating_sub(prev.at) };
    let window_ms = cfg.window_ms();
    let zones = cfg.zone_map();

    for (ip, name) in &snap.hostnames {
        prev.dns.insert(*ip, name.clone());
    }

    // Processes, the self tree and parent links.
    let procs: HashMap<Pid, &ProcessRecord> = snap.processes.iter().map(|p| (p.pid, p)).collect();
    let parent: HashMap<Pid, Pid> = snap.processes.iter().map(|p| (p.pid, p.ppid)).collect();
    let self_tree = grouping::self_tree(&snap.processes, ctx.self_pid);

    // Group processes into services.
    let mut stubs: Vec<ProcessRecord> = Vec::new();
    for s in &snap.sockets {
        if !procs.contains_key(&s.pid) && !stubs.iter().any(|p| p.pid == s.pid) {
            stubs.push(ProcessRecord { pid: s.pid, name: format!("pid {}", s.pid), ..Default::default() });
        }
    }
    let stub_map: HashMap<Pid, &ProcessRecord> = stubs.iter().map(|p| (p.pid, p)).collect();
    let lookup = |pid: Pid| procs.get(&pid).copied().or_else(|| stub_map.get(&pid).copied());

    let mut pid_service: HashMap<Pid, ServiceId> = HashMap::new();
    let mut groups: HashMap<ServiceId, grouping::Grouped> = HashMap::new();
    for p in snap.processes.iter().chain(stubs.iter()) {
        let g = grouping::group(p, self_tree.contains(&p.pid));
        pid_service.insert(p.pid, g.id.clone());
        groups.entry(g.id.clone()).or_insert(g);
    }
    // An OS helper that works for an app joins the app's service (§6.5):
    // Safari's `com.apple.WebKit.Networking` is Safari. The helper carries
    // traffic only: the service's identity stays the app's own.
    let mut helpers: HashSet<Pid> = HashSet::new();
    for p in &snap.processes {
        let app = p.works_for.filter(|&a| a != p.pid && !self_tree.contains(&p.pid)).and_then(|a| pid_service.get(&a)).cloned();
        if let Some(id) = app {
            pid_service.insert(p.pid, id);
            helpers.insert(p.pid);
        }
    }

    // Listening ports per pid, for direction and the AI local API.
    let mut listen_ports: HashMap<Pid, BTreeSet<u16>> = HashMap::new();
    for s in &snap.sockets {
        if s.state == SockState::Listen {
            listen_ports.entry(s.pid).or_default().insert(s.local.port());
        }
    }

    // Per-socket deltas.
    #[derive(Default)]
    struct Acc {
        up: u64,
        down: u64,
        new_conns: u32,
        flows: Vec<Flow>,
        exposures: Vec<SocketAddr>,
        orgs: HashMap<String, u64>,
        blocklisted: Vec<IpAddr>,
    }
    let mut acc: HashMap<ServiceId, Acc> = HashMap::new();
    let mut pid_far: HashMap<Pid, ai::PidTraffic> = HashMap::new();
    let mut loopback: Vec<ai::LoopFlow> = Vec::new();
    let mut counters: HashMap<FlowKey, (u64, u64)> = HashMap::with_capacity(snap.sockets.len());

    for s in &snap.sockets {
        let Some(svc_id) = pid_service.get(&s.pid).cloned() else { continue };
        let a = acc.entry(svc_id.clone()).or_default();
        let Some(remote) = s.remote else {
            if s.state == SockState::Listen && !is_loopback(s.local.ip()) {
                a.exposures.push(s.local);
            }
            continue;
        };
        let key = FlowKey { pid: s.pid, proto: s.proto, local: s.local, remote: Some(remote), key: s.key };
        let (cin, cout) = (s.bytes_in.unwrap_or(0), s.bytes_out.unwrap_or(0));
        // A delegation rewrite changes only the pid between samples. Treat the
        // re-attributed flow as continuing, not brand-new, so its cumulative
        // bytes are not counted a second time under the new service (deep #3).
        let direct = prev.counters.get(&key).copied();
        let reattributed = if direct.is_none() && !first {
            prev.counters
                .iter()
                .find(|(k, _)| k.pid != s.pid && k.proto == s.proto && k.local == s.local && k.remote == Some(remote) && k.key == s.key)
                .map(|(_, v)| *v)
        } else {
            None
        };
        let prior = direct.or(reattributed);
        let is_new = !first && prior.is_none();
        let (d_in, d_out) = match prior {
            None if first => (0, 0),
            // Counters that went backwards were reset: count from zero.
            Some((pin, pout)) => (if cin >= pin { cin - pin } else { cin }, if cout >= pout { cout - pout } else { cout }),
            None => (cin, cout),
        };
        counters.insert(key, (cin, cout));

        let zone = zones.classify(remote.ip());
        let direction = if s.proto == Proto::Tcp && listen_ports.get(&s.pid).is_some_and(|ps| ps.contains(&s.local.port())) {
            Direction::Inbound
        } else {
            Direction::Outbound
        };
        let org = if zone == Zone::Far { ctx.labels.org(remote.ip()).map(String::from) } else { None };
        // A hint for display only: the latest name a passive source saw
        // for this address. Many names share CDN addresses, and anyone who
        // controls a zone can point a name at any address, so no rule,
        // block or zone ever depends on it (D6 and block_dest match IPs).
        let hostname = prev.dns.get(remote.ip()).map(String::from);
        if ctx.policy.on_blocklist(remote.ip()) {
            a.blocklisted.push(remote.ip());
        }
        if zone == Zone::Far {
            a.up = a.up.saturating_add(d_out);
            a.down = a.down.saturating_add(d_in);
            if is_new && s.state != SockState::Listen {
                a.new_conns += 1;
            }
            let org_slot = a.orgs.entry(org.clone().unwrap_or_else(|| remote.ip().to_string())).or_default();
            *org_slot = org_slot.saturating_add(cin).saturating_add(cout).saturating_add(1);
            let t = pid_far.entry(s.pid).or_default();
            t.up = t.up.saturating_add(d_out);
            t.down = t.down.saturating_add(d_in);
            if is_new {
                t.new_conns += 1;
            }
            if d_out + d_in > 0 || is_new {
                t.flows.push((remote, org.clone(), d_out, d_in));
            }
        } else if is_loopback(remote.ip()) {
            loopback.push(ai::LoopFlow { pid: s.pid, local: s.local, remote, delta: d_in + d_out });
        }
        a.flows.push(Flow {
            pid: s.pid,
            proto: s.proto,
            direction,
            local: s.local,
            remote,
            zone,
            org,
            hostname,
            state: s.state_text.clone(),
            up: s.bytes_out,
            down: s.bytes_in,
        });
    }

    let mut blocked: HashMap<ServiceId, u32> = HashMap::new();
    for b in &snap.blocked {
        *blocked.entry(b.service.clone()).or_default() += b.count;
    }

    // Services present this sample: anything with sockets, AI candidates,
    // services with blocked attempts, and the self row.
    let mut present: BTreeSet<ServiceId> = acc.keys().cloned().collect();
    present.extend(blocked.keys().cloned());
    for p in &snap.processes {
        let id = pid_service.get(&p.pid);
        // Services the user made a decision about are tracked while they
        // run, so identity changes (D4) surface even without sockets.
        if id.is_some_and(|id| ctx.policy.trusted.contains_key(id) || ctx.policy.silenced.contains_key(id)) {
            present.insert(id.cloned().expect("checked"));
        }
        if ai::classify(p, ctx.catalogue).is_some() {
            if let Some(id) = pid_service.get(&p.pid) {
                present.insert(id.clone());
            }
        }
    }
    present.insert(ServiceId::self_id());

    let mut service_pids: HashMap<ServiceId, BTreeSet<Pid>> = HashMap::new();
    for (pid, id) in &pid_service {
        service_pids.entry(id.clone()).or_default().insert(*pid);
    }

    let mut services: BTreeMap<ServiceId, Service> = BTreeMap::new();
    let old = std::mem::take(&mut prev.services);
    let mut old = old;
    for id in &present {
        let g = groups.get(id).cloned().unwrap_or_else(|| grouping::Grouped {
            id: id.clone(),
            display_name: if *id == ServiceId::self_id() { "farfield".into() } else { id.value().to_string() },
            kind: if *id == ServiceId::self_id() { Kind::SelfProc } else { Kind::Cli },
        });
        let mut svc = old.remove(id).unwrap_or_else(|| Service::new(id.clone(), g.display_name.clone(), g.kind, now));
        svc.display_name = g.display_name;
        svc.kind = g.kind;
        svc.pids = service_pids.get(id).cloned().unwrap_or_default();
        svc.last_seen = now;
        // Identity and facts from this sample's processes.
        let members: Vec<&ProcessRecord> = svc.pids.iter().filter_map(|p| lookup(*p)).collect();
        svc.exe_paths = members.iter().filter_map(|p| p.exe.clone()).collect();
        let own: Vec<&ProcessRecord> = members.iter().copied().filter(|p| !helpers.contains(&p.pid)).collect();
        if let Some(best) = own.iter().find(|p| p.identity != CodeIdentity::Unknown).or(own.first()) {
            svc.identity = worst_identity(&own).unwrap_or_else(|| best.identity.clone());
            // This sample's identity only: carrying an earlier fingerprint
            // over a missing one would let replaced code keep the old trust.
            svc.fingerprint = own.iter().find_map(|p| p.fingerprint.clone());
        }
        svc.facts = Facts {
            temp_exe: members.iter().filter_map(|p| p.exe.as_ref()).find(|e| rules::in_temp_location(e, &ctx.downloads)).cloned(),
            replaced: members.iter().any(|p| p.exe_replaced),
            deleted: members.iter().any(|p| p.exe.as_ref().is_some_and(|e| e.to_string_lossy().ends_with(" (deleted)"))),
        };
        svc.system_group = svc.kind == Kind::System && cfg.system == SystemMode::Quiet;
        let a = acc.remove(id).unwrap_or_default();
        let attempts = blocked.get(id).copied().unwrap_or(0);
        svc.flows = a.flows;
        svc.flows.sort_by(|x, y| {
            (x.zone == Zone::Near).cmp(&(y.zone == Zone::Near)).then((y.up.unwrap_or(0) + y.down.unwrap_or(0)).cmp(&(x.up.unwrap_or(0) + x.down.unwrap_or(0))))
        });
        svc.exposures = a.exposures;
        svc.exposures.sort();
        svc.exposures.dedup();
        let mut orgs: Vec<(String, u64)> = a.orgs.into_iter().collect();
        orgs.sort_by(|x, y| y.1.cmp(&x.1).then(x.0.cmp(&y.0)));
        svc.reaches = orgs.into_iter().map(|(o, _)| o).collect();

        update_window(&mut svc, Bucket { at: now, up: a.up, down: a.down, new_conns: a.new_conns, attempts }, now, window_ms);
        svc.lifetime.up_bytes = svc.lifetime.up_bytes.saturating_add(a.up);
        svc.lifetime.down_bytes = svc.lifetime.down_bytes.saturating_add(a.down);
        svc.lifetime.attempts_blocked = svc.lifetime.attempts_blocked.saturating_add(u64::from(attempts));
        if a.up + a.down > 0 || a.new_conns > 0 || attempts > 0 || svc.far_flows().next().is_some() {
            svc.last_far_activity = Some(now);
        }
        svc.trust = trust_state(&svc, ctx.policy, now);
        svc.raw = rules::evaluate_service(&svc, &a.blocklisted, ctx);
        services.insert(id.clone(), svc);
    }

    // Lingering services: no sockets now, but far-field activity within the
    // linger period (F-OBS-4), or a level still held by hysteresis.
    let linger_ms = cfg.linger_s * 1000;
    for (id, mut svc) in old {
        let lingering = svc.last_far_activity.is_some_and(|t| now.saturating_sub(t) <= linger_ms);
        let held =
            svc.hold.danger_at.is_some_and(|t| now.saturating_sub(t) < DANGER_LATCH_MS) || svc.hold.noisy_at.is_some_and(|t| now.saturating_sub(t) < window_ms);
        if !(lingering || held) {
            continue;
        }
        svc.pids.clear();
        svc.flows.clear();
        svc.exposures.clear();
        update_window(&mut svc, Bucket { at: now, ..Default::default() }, now, window_ms);
        svc.trust = trust_state(&svc, ctx.policy, now);
        svc.raw = rules::evaluate_service(&svc, &[], ctx);
        services.insert(id, svc);
    }

    // Inference watch.
    let service_names: HashMap<ServiceId, String> = services.iter().map(|(k, v)| (k.clone(), v.display_name.clone())).collect();
    let silenced: HashSet<ServiceId> = services.values().filter(|s| s.is_silenced()).map(|s| s.id.clone()).collect();
    let mut ai_state = std::mem::take(&mut prev.ai);
    let ai_reasons = ai_state.step(&ai::AiInput {
        at: now,
        dt_ms,
        first,
        procs: &procs,
        parent: &parent,
        pid_service: &pid_service,
        service_names: &service_names,
        service_pids: &service_pids,
        pid_far: &pid_far,
        loopback: &loopback,
        listen_ports: &listen_ports,
        blocked: &blocked,
        silenced: &silenced,
        ane_busy: snap.ane_busy,
        capture: ctx.capture,
        cfg,
        catalogue: ctx.catalogue,
    });
    let ai_services: HashSet<&ServiceId> = ai_state.runtimes.values().flat_map(|r| r.members()).collect();
    for svc in services.values_mut() {
        svc.is_ai = ai_services.contains(&svc.id);
    }
    for r in ai_reasons {
        if let Some(svc) = services.get_mut(&r.service) {
            svc.raw.push(r);
        }
    }

    // Acknowledgements last only while their condition keeps firing.
    let mut acks = std::mem::take(&mut prev.acks);
    acks.retain(|(sid, rule)| services.get(sid).is_some_and(|s| s.raw.iter().any(|r| r.rule == *rule)));
    for svc in services.values_mut() {
        for r in svc.raw.iter_mut() {
            r.acknowledged = acks.contains(&(svc.id.clone(), r.rule));
        }
        apply_hold(svc, now, window_ms);
    }

    let prev_level = prev.level;
    let mut st = State {
        at: now,
        started: if first { now } else { prev.started },
        samples: prev.samples + 1,
        interval_ms: if dt_ms > 0 { dt_ms } else { cfg.interval_ms },
        mode: Some(ctx.mode),
        capture: Some(ctx.capture),
        level: prev_level,
        reasons: Vec::new(),
        process_count: snap.process_count.max(snap.processes.len()),
        talkers: 0,
        far_up_bps: 0.0,
        far_down_bps: 0.0,
        services,
        ai: ai_state,
        change: prev.change.take(),
        warnings: snap.warnings.clone(),
        window_ms,
        counters,
        acks,
        dns: std::mem::take(&mut prev.dns),
    };
    st.talkers = st.services.values().filter(|s| s.is_talker() && s.kind != Kind::SelfProc).count();
    st.far_up_bps = st.services.values().map(|s| s.stats.up_bps).sum();
    st.far_down_bps = st.services.values().map(|s| s.stats.down_bps).sum();
    st.recompute_system(Some(prev_level));
    st
}

/// The least trustworthy identity among a service's processes: an invalid,
/// unsigned or ad-hoc member must not hide behind a signed one. Ranked so the
/// verdict never depends on pid order (M1).
fn worst_identity(members: &[&ProcessRecord]) -> Option<CodeIdentity> {
    fn rank(id: &CodeIdentity) -> u8 {
        match id {
            CodeIdentity::Invalid => 3,
            CodeIdentity::Unsigned => 2,
            CodeIdentity::AdHoc { .. } => 1,
            CodeIdentity::Signed { .. } | CodeIdentity::Unknown => 0,
        }
    }
    let mut worst: Option<&CodeIdentity> = None;
    for p in members {
        if worst.is_none_or(|w| rank(&p.identity) > rank(w)) {
            worst = Some(&p.identity);
        }
    }
    worst.filter(|w| rank(w) > 0).cloned()
}

fn update_window(svc: &mut Service, b: Bucket, now: Millis, window_ms: u64) {
    svc.window.push_back(b);
    while svc.window.front().is_some_and(|x| x.at + window_ms <= now) {
        svc.window.pop_front();
    }
    let mut st = WindowStats::default();
    for x in &svc.window {
        st.up_bytes = st.up_bytes.saturating_add(x.up);
        st.down_bytes = st.down_bytes.saturating_add(x.down);
        st.new_conns = st.new_conns.saturating_add(x.new_conns);
        st.attempts_blocked = st.attempts_blocked.saturating_add(x.attempts);
    }
    // Recent rate: the samples inside the last RATE_SPAN_MS, over the time
    // they actually cover.
    let recent: Vec<&Bucket> = svc.window.iter().filter(|x| x.at + RATE_SPAN_MS > now).collect();
    if !recent.is_empty() {
        let older = svc.window.iter().rev().find(|x| x.at + RATE_SPAN_MS <= now).map(|x| x.at);
        let span_start = older.or_else(|| recent.first().map(|f| f.at.saturating_sub(1000))).unwrap_or(now);
        let span = now.saturating_sub(span_start).max(1);
        let (u, d) = recent.iter().fold((0u64, 0u64), |a, x| (a.0 + x.up, a.1 + x.down));
        st.up_bps = u as f64 * 1000.0 / span as f64;
        st.down_bps = d as f64 * 1000.0 / span as f64;
    }
    svc.stats = st;
    svc.spark.push_back((b.up, b.down));
    while svc.spark.len() > SPARK_LEN {
        svc.spark.pop_front();
    }
}

fn trust_state(svc: &Service, policy: &Policy, now: Millis) -> TrustState {
    if let Some(until) = policy.silenced_until(&svc.id, now) {
        return TrustState::Silenced { until };
    }
    match policy.trusted.get(&svc.id) {
        Some(e) => match (&e.fingerprint, &svc.fingerprint) {
            (Some(a), Some(b)) if a != b => TrustState::Suspended,
            // Trust was bound to an identity that can't be verified now (an
            // unreadable or oversized executable). Fail closed as soon as it
            // matters: when the service reaches the far field. Quiet services
            // keep their state; Linux hashes only socket owners.
            (Some(_), None) if svc.last_far_activity == Some(now) => TrustState::Suspended,
            _ => TrustState::Trusted,
        },
        None => TrustState::Unknown,
    }
}

/// Hysteresis and the DANGER latch (§7.4).
fn apply_hold(svc: &mut Service, now: Millis, window_ms: u64) {
    let raw_danger: Vec<Reason> = svc.raw.iter().filter(|r| r.effective_level() == Level::Danger).cloned().collect();
    if !raw_danger.is_empty() {
        svc.hold.danger_at = Some(now);
        svc.hold.danger_reasons = raw_danger.clone();
    }
    if !svc.raw.is_empty() {
        svc.hold.noisy_at = Some(now);
        svc.hold.noisy_reasons = svc.raw.clone();
    }
    let (level, reasons) = if !raw_danger.is_empty() {
        (Level::Danger, svc.raw.clone())
    } else if svc.hold.danger_at.is_some_and(|t| now.saturating_sub(t) < DANGER_LATCH_MS) {
        let mut r = svc.hold.danger_reasons.clone();
        for x in &svc.raw {
            if !r.contains(x) {
                r.push(x.clone());
            }
        }
        (Level::Danger, r)
    } else if !svc.raw.is_empty() {
        (Level::Noisy, svc.raw.clone())
    } else if svc.hold.noisy_at.is_some_and(|t| now.saturating_sub(t) < window_ms) {
        (Level::Noisy, svc.hold.noisy_reasons.iter().filter(|r| r.effective_level() <= Level::Noisy).cloned().collect())
    } else {
        (Level::Private, Vec::new())
    };
    // A held level always has a stated reason.
    let level = if reasons.is_empty() { Level::Private } else { level };
    svc.level = level;
    svc.reasons = reasons;
}

#[cfg(test)]
mod tests;
