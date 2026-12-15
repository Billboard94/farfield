//! Engine table tests (§16.1): rates, every rule, hysteresis, latching,
//! acknowledgement and inference watch.

use std::net::SocketAddr;
use std::path::PathBuf;

use super::*;
use crate::ai::catalogue::Catalogue;
use crate::config::{AirlockMode, Config, SystemMode};
use crate::labels::NoLabels;
use crate::model::{Accel, CaptureMode, CodeIdentity, Level, Mode, Proto, RuleId, ServiceId, Verdict};
use crate::policy::{Policy, TrustEntry};
use crate::snapshot::{AiProbe, BlockedAttempt, GroupHint, ProcessRecord, Snapshot, SockState, SocketRecord};

const SELF: Pid = 1;

pub(crate) struct World {
    pub cfg: Config,
    pub policy: Policy,
    pub catalogue: Catalogue,
    pub state: State,
    pub now: Millis,
}

pub(crate) fn sock(pid: Pid, local: &str, remote: &str, up: u64, down: u64) -> SocketRecord {
    SocketRecord {
        pid,
        proto: Proto::Tcp,
        local: local.parse().unwrap(),
        remote: Some(remote.parse().unwrap()),
        state: SockState::Established,
        state_text: "Established".into(),
        bytes_in: Some(down),
        bytes_out: Some(up),
        key: None,
    }
}

pub(crate) fn listen(pid: Pid, local: &str) -> SocketRecord {
    SocketRecord {
        pid,
        proto: Proto::Tcp,
        local: local.parse().unwrap(),
        remote: None,
        state: SockState::Listen,
        state_text: "Listen".into(),
        bytes_in: None,
        bytes_out: None,
        key: None,
    }
}

pub(crate) fn app(pid: Pid, name: &str) -> ProcessRecord {
    ProcessRecord {
        pid,
        ppid: 1000,
        name: name.into(),
        exe: Some(PathBuf::from(format!("/Applications/{name}.app/Contents/MacOS/{name}"))),
        group: GroupHint {
            bundle: Some(PathBuf::from(format!("/Applications/{name}.app"))),
            bundle_name: Some(name.into()),
            bundle_id: Some(format!("com.example.{}", name.to_lowercase())),
            ..Default::default()
        },
        identity: CodeIdentity::Signed { team: Some("TEAM123456".into()), ident: format!("com.example.{}", name.to_lowercase()), platform: false },
        fingerprint: Some("TEAM123456".into()),
        ..Default::default()
    }
}

pub(crate) fn cli(pid: Pid, exe: &str, identity: CodeIdentity) -> ProcessRecord {
    ProcessRecord { pid, ppid: 1000, name: exe.rsplit('/').next().unwrap().into(), exe: Some(PathBuf::from(exe)), identity, ..Default::default() }
}

impl World {
    pub fn new() -> Self {
        World { cfg: Config::default(), policy: Policy::default(), catalogue: Catalogue::shipped(), state: State::default(), now: 1_000_000 }
    }

    pub fn tick(&mut self, processes: Vec<ProcessRecord>, sockets: Vec<SocketRecord>) -> &State {
        self.tick_with(processes, sockets, |_| {})
    }

    pub fn tick_with(&mut self, mut processes: Vec<ProcessRecord>, sockets: Vec<SocketRecord>, f: impl FnOnce(&mut Snapshot)) -> &State {
        processes.push(ProcessRecord { pid: SELF, ppid: 0, name: "farfield".into(), ..Default::default() });
        let mut snap = Snapshot { at: self.now, sockets, process_count: processes.len(), processes, ..Default::default() };
        f(&mut snap);
        let ctx = Ctx {
            cfg: &self.cfg,
            policy: &self.policy,
            catalogue: &self.catalogue,
            labels: &NoLabels,
            self_pid: SELF,
            downloads: PathBuf::from("/Users/u/Downloads"),
            capture: CaptureMode::Sampled { interval_ms: 1000 },
            mode: Mode::WatchOnly,
        };
        self.state = evaluate(std::mem::take(&mut self.state), &snap, &ctx);
        self.now += 1000;
        &self.state
    }

    pub fn svc(&self, id: &str) -> &Service {
        self.state.services.get(&ServiceId(id.into())).unwrap_or_else(|| panic!("no service {id}: {:?}", self.state.services.keys().collect::<Vec<_>>()))
    }

    pub fn rules(&self, id: &str) -> Vec<RuleId> {
        self.svc(id).reasons.iter().map(|r| r.rule).collect()
    }
}

const FAR: &str = "93.184.216.34:443";
const LOCAL: &str = "192.168.1.10:50000";

#[test]
fn first_sample_is_a_baseline() {
    let mut w = World::new();
    let st = w.tick(vec![app(10, "Spotify")], vec![sock(10, LOCAL, FAR, 5_000_000, 9_000_000)]);
    let s = st.services.get(&ServiceId::new("mac", "com.example.spotify")).unwrap();
    assert_eq!(s.stats.up_bytes, 0);
    assert_eq!(s.stats.new_conns, 0);
    assert_eq!(st.level, Level::Private);
    assert_eq!(st.talkers, 0);
}

#[test]
fn rates_and_n1() {
    let mut w = World::new();
    w.tick(vec![app(10, "Spotify")], vec![sock(10, LOCAL, FAR, 1000, 1000)]);
    w.tick(vec![app(10, "Spotify")], vec![sock(10, LOCAL, FAR, 1200, 22_000)]);
    let s = w.svc("mac:com.example.spotify");
    assert_eq!(s.stats.up_bytes, 200);
    assert_eq!(s.stats.down_bytes, 21_000);
    assert!(s.stats.down_bps > 0.0);
    assert_eq!(w.rules("mac:com.example.spotify"), vec![RuleId::N1]);
    assert_eq!(w.state.level, Level::Noisy);
    assert_eq!(w.state.talkers, 1);
    assert!(w.state.reasons[0].text.contains("Spotify is talking to the far field"));
}

#[test]
fn below_noise_floor_is_private() {
    let mut w = World::new();
    w.tick(vec![app(10, "Mail")], vec![sock(10, LOCAL, FAR, 0, 0)]);
    w.tick(vec![app(10, "Mail")], vec![sock(10, LOCAL, FAR, 100, 200)]);
    assert_eq!(w.state.level, Level::Private);
    assert!(w.svc("mac:com.example.mail").is_talker());
}

#[test]
fn new_connection_is_noisy() {
    let mut w = World::new();
    w.tick(vec![app(10, "Foo")], vec![]);
    w.tick(vec![app(10, "Foo")], vec![sock(10, LOCAL, FAR, 0, 0)]);
    assert_eq!(w.rules("mac:com.example.foo"), vec![RuleId::N1]);
}

#[test]
fn near_field_traffic_does_not_count() {
    let mut w = World::new();
    w.tick(vec![app(10, "Foo")], vec![sock(10, LOCAL, "192.168.1.20:8009", 0, 0), sock(10, "127.0.0.1:5000", "127.0.0.1:6000", 0, 0)]);
    w.tick(vec![app(10, "Foo")], vec![sock(10, LOCAL, "192.168.1.20:8009", 9_000_000, 9_000_000), sock(10, "127.0.0.1:5000", "127.0.0.1:6000", 5_000, 0)]);
    let s = w.svc("mac:com.example.foo");
    assert_eq!(s.stats.up_bytes, 0);
    assert_eq!(w.state.level, Level::Private);
    // Near-field flows are still listed (greyed out in the detail view).
    assert_eq!(s.flows.len(), 2);
}

#[test]
fn trusted_services_do_not_raise_noisy() {
    let mut w = World::new();
    w.policy.trusted.insert(
        ServiceId::new("mac", "com.example.mail"),
        TrustEntry { id: ServiceId::new("mac", "com.example.mail"), name: "Mail".into(), fingerprint: Some("TEAM123456".into()), since: 0 },
    );
    w.tick(vec![app(10, "Mail")], vec![sock(10, LOCAL, FAR, 0, 0)]);
    w.tick(vec![app(10, "Mail")], vec![sock(10, LOCAL, FAR, 50_000, 50_000)]);
    assert_eq!(w.state.level, Level::Private);
    assert!(w.svc("mac:com.example.mail").is_trusted());
}

#[test]
fn d4_identity_change_suspends_trust() {
    let mut w = World::new();
    w.policy.trusted.insert(
        ServiceId::new("mac", "com.example.mail"),
        TrustEntry { id: ServiceId::new("mac", "com.example.mail"), name: "Mail".into(), fingerprint: Some("OLDTEAM".into()), since: 0 },
    );
    w.tick(vec![app(10, "Mail")], vec![]);
    let s = w.svc("mac:com.example.mail");
    assert_eq!(s.trust, TrustState::Suspended);
    assert!(w.rules("mac:com.example.mail").contains(&RuleId::D4));
    assert_eq!(w.state.level, Level::Danger);
}

#[test]
fn unverifiable_identity_fails_closed_when_it_talks() {
    // Trust bound to a Team ID; this sample can't read the identity (an
    // unreadable or oversized executable). The old fingerprint is not
    // carried over, and reaching the far field suspends trust.
    let mut w = World::new();
    let id = ServiceId::new("mac", "com.example.mail");
    w.policy.trusted.insert(id.clone(), TrustEntry { id: id.clone(), name: "Mail".into(), fingerprint: Some("TEAM123456".into()), since: 0 });
    let blind = || ProcessRecord { fingerprint: None, ..app(10, "Mail") };
    w.tick(vec![app(10, "Mail")], vec![]);
    assert_eq!(w.svc("mac:com.example.mail").trust, TrustState::Trusted);
    w.tick(vec![blind()], vec![]);
    assert_eq!(w.svc("mac:com.example.mail").trust, TrustState::Trusted, "quiet: nothing at stake");
    assert_eq!(w.svc("mac:com.example.mail").fingerprint, None, "no carry-over");
    w.tick(vec![blind()], vec![sock(10, LOCAL, FAR, 0, 0)]);
    assert_eq!(w.svc("mac:com.example.mail").trust, TrustState::Suspended);
    let d4 = w.svc("mac:com.example.mail").reasons.iter().find(|r| r.rule == RuleId::D4).expect("D4");
    assert!(d4.text.contains("could not be verified"), "{}", d4.text);
}

#[test]
fn d1_d3_unsigned_binary_in_tmp() {
    let mut w = World::new();
    let node = cli(20, "/tmp/x/node", CodeIdentity::Unsigned);
    w.tick(vec![node.clone()], vec![sock(20, LOCAL, "167.99.1.1:443", 0, 0)]);
    // A live far-field connection is enough, even on the first sample.
    let rules = w.rules("path:/tmp/x/node");
    assert!(rules.contains(&RuleId::D1) && rules.contains(&RuleId::D3), "{rules:?}");
    assert_eq!(w.state.level, Level::Danger);
    // Without far-field traffic neither fires.
    let mut w = World::new();
    w.tick(vec![node], vec![sock(20, LOCAL, "192.168.1.1:80", 0, 0)]);
    assert_eq!(w.state.level, Level::Private);
}

#[test]
fn d1_applies_to_trusted_and_silenced_services() {
    let mut w = World::new();
    let id = ServiceId::new("path", "/tmp/x/node");
    w.policy.trusted.insert(id.clone(), TrustEntry { id: id.clone(), name: "node".into(), fingerprint: None, since: 0 });
    let node = cli(20, "/tmp/x/node", CodeIdentity::Unknown);
    w.tick(vec![node.clone()], vec![sock(20, LOCAL, FAR, 0, 0)]);
    assert!(w.rules("path:/tmp/x/node").contains(&RuleId::D1));

    let mut w = World::new();
    w.policy.silenced.insert(id.clone(), None);
    w.tick_with(vec![node], vec![], |s| s.blocked.push(BlockedAttempt { service: id.clone(), pid: Some(20), remote: None, count: 3 }));
    let s = w.svc("path:/tmp/x/node");
    assert!(s.is_silenced());
    assert_eq!(s.stats.attempts_blocked, 3);
    assert_eq!(w.rules("path:/tmp/x/node"), vec![RuleId::D1]);
}

#[test]
fn d2_replaced_binary() {
    let mut w = World::new();
    let mut p = cli(20, "/usr/local/bin/tool", CodeIdentity::Unknown);
    p.exe_replaced = true;
    w.tick(vec![p], vec![sock(20, LOCAL, FAR, 0, 0)]);
    assert!(w.rules("path:/usr/local/bin/tool").contains(&RuleId::D2));
}

#[test]
fn d5_exfiltration() {
    let mut w = World::new();
    w.tick(vec![app(10, "Up")], vec![sock(10, LOCAL, FAR, 0, 0)]);
    w.tick(vec![app(10, "Up")], vec![sock(10, LOCAL, FAR, 30_000_000, 1_000_000)]);
    let rules = w.rules("mac:com.example.up");
    assert!(rules.contains(&RuleId::D5), "{rules:?}");
    // Ratio below 4:1 → no D5.
    let mut w = World::new();
    w.tick(vec![app(10, "Up")], vec![sock(10, LOCAL, FAR, 0, 0)]);
    w.tick(vec![app(10, "Up")], vec![sock(10, LOCAL, FAR, 30_000_000, 10_000_000)]);
    assert!(!w.rules("mac:com.example.up").contains(&RuleId::D5));
}

#[test]
fn d6_blocklist() {
    let mut w = World::new();
    w.policy.blocklist.push("93.184.216.0/24".parse().unwrap());
    w.tick(vec![app(10, "Foo")], vec![sock(10, LOCAL, FAR, 0, 0)]);
    assert!(w.rules("mac:com.example.foo").contains(&RuleId::D6));
}

#[test]
fn d7_self_row() {
    let mut w = World::new();
    w.tick(vec![], vec![]);
    let s = w.svc("self:farfield");
    assert_eq!(s.kind, Kind::SelfProc);
    assert_eq!(s.lifetime.up_bytes + s.lifetime.down_bytes, 0);
    assert_eq!(w.state.level, Level::Private);
    // A child of farfield (e.g. the nettop process) belongs to the self row.
    let child = ProcessRecord { pid: 2, ppid: SELF, name: "nettop".into(), ..Default::default() };
    w.tick(vec![child], vec![sock(2, LOCAL, FAR, 0, 0)]);
    assert_eq!(w.rules("self:farfield"), vec![RuleId::D7]);
    assert_eq!(w.state.level, Level::Danger);
}

#[test]
fn n2_listening_exposure() {
    let mut w = World::new();
    w.tick(vec![app(10, "Server")], vec![listen(10, "0.0.0.0:8080"), listen(10, "127.0.0.1:9000")]);
    let s = w.svc("mac:com.example.server");
    assert_eq!(s.exposures.len(), 1);
    assert_eq!(w.rules("mac:com.example.server"), vec![RuleId::N2]);
    // Loopback-only listeners are not exposures.
    let mut w = World::new();
    w.tick(vec![app(10, "Server")], vec![listen(10, "127.0.0.1:9000")]);
    assert_eq!(w.state.level, Level::Private);
}

#[test]
fn inbound_direction() {
    let mut w = World::new();
    w.tick(vec![app(10, "Server")], vec![listen(10, "0.0.0.0:8080"), sock(10, "192.168.1.10:8080", FAR, 0, 0)]);
    let f = w.svc("mac:com.example.server").flows.iter().find(|f| f.zone == Zone::Far).unwrap().clone();
    assert_eq!(f.direction, Direction::Inbound);
}

#[test]
fn n3_ad_hoc() {
    let mut w = World::new();
    let p = cli(20, "/Users/u/dev/target/debug/tool", CodeIdentity::AdHoc { ident: Some("tool".into()) });
    w.tick(vec![p.clone()], vec![sock(20, LOCAL, FAR, 0, 0)]);
    w.tick(vec![p], vec![sock(20, LOCAL, FAR, 10, 10)]);
    let rules = w.rules("path:/Users/u/dev/target/debug/tool");
    assert!(rules.contains(&RuleId::N3));
    assert!(!rules.iter().any(|r| r.level() == Level::Danger));
}

#[test]
fn system_quiet_and_count() {
    let mut mdns = cli(30, "/usr/sbin/mDNSResponder", CodeIdentity::Signed { team: None, ident: "com.apple.mDNSResponder".into(), platform: true });
    mdns.os_component = true;
    let mut w = World::new();
    w.tick(vec![mdns.clone()], vec![sock(30, LOCAL, FAR, 0, 0)]);
    w.tick(vec![mdns.clone()], vec![sock(30, LOCAL, FAR, 50_000, 50_000)]);
    let s = w.svc("platform:com.apple.mDNSResponder");
    assert!(s.system_group);
    assert_eq!(w.state.level, Level::Private);

    let mut w = World::new();
    w.cfg.system = SystemMode::Count;
    w.tick(vec![mdns.clone()], vec![sock(30, LOCAL, FAR, 0, 0)]);
    w.tick(vec![mdns], vec![sock(30, LOCAL, FAR, 50_000, 50_000)]);
    assert_eq!(w.state.level, Level::Noisy);
}

#[test]
fn silenced_services_do_not_fire_n1() {
    let mut w = World::new();
    w.policy.silenced.insert(ServiceId::new("mac", "com.example.foo"), None);
    w.tick(vec![app(10, "Foo")], vec![sock(10, LOCAL, FAR, 0, 0)]);
    w.tick(vec![app(10, "Foo")], vec![sock(10, LOCAL, FAR, 50_000, 0)]);
    assert_eq!(w.state.level, Level::Private);
    // Expired timed silence no longer applies.
    let mut w = World::new();
    w.policy.silenced.insert(ServiceId::new("mac", "com.example.foo"), Some(1));
    w.tick(vec![app(10, "Foo")], vec![sock(10, LOCAL, FAR, 0, 0)]);
    w.tick(vec![app(10, "Foo")], vec![sock(10, LOCAL, FAR, 50_000, 0)]);
    assert_eq!(w.state.level, Level::Noisy);
}

#[test]
fn hysteresis_holds_noisy_for_the_window() {
    let mut w = World::new();
    w.cfg.window_s = 10;
    w.tick(vec![app(10, "Foo")], vec![sock(10, LOCAL, FAR, 0, 0)]);
    w.tick(vec![app(10, "Foo")], vec![sock(10, LOCAL, FAR, 5000, 5000)]);
    assert_eq!(w.state.level, Level::Noisy);
    // The traffic itself stays in W for 10 s; then hysteresis holds for another W.
    let mut levels = Vec::new();
    for _ in 0..25 {
        w.tick(vec![app(10, "Foo")], vec![sock(10, LOCAL, FAR, 5000, 5000)]);
        levels.push(w.state.level);
    }
    let first_private = levels.iter().position(|l| *l == Level::Private).expect("eventually private");
    assert!(first_private >= 17, "fell after {first_private} ticks: {levels:?}");
    assert!(levels[first_private..].iter().all(|l| *l == Level::Private));
    let change = w.state.change.as_ref().unwrap();
    assert_eq!((change.from, change.to), (Level::Noisy, Level::Private));
    assert!(change.text.contains("Foo went quiet"), "{}", change.text);
}

#[test]
fn danger_latches_for_ten_minutes() {
    let mut w = World::new();
    let node = cli(20, "/tmp/node", CodeIdentity::Unknown);
    w.tick(vec![node.clone()], vec![sock(20, LOCAL, FAR, 0, 0)]);
    assert_eq!(w.state.level, Level::Danger);
    // Condition clears: the connection closes and the process exits.
    for _ in 0..300 {
        w.tick(vec![], vec![]);
    }
    assert_eq!(w.state.level, Level::Danger, "latched");
    for _ in 0..301 {
        w.tick(vec![], vec![]);
    }
    assert_ne!(w.state.level, Level::Danger);
}

#[test]
fn acknowledge_demotes_danger_until_it_clears() {
    let mut w = World::new();
    let node = cli(20, "/tmp/node", CodeIdentity::Unknown);
    w.tick(vec![node.clone()], vec![sock(20, LOCAL, FAR, 0, 0)]);
    assert_eq!(w.state.level, Level::Danger);
    assert!(w.state.acknowledge() > 0);
    assert_eq!(w.state.level, Level::Noisy);
    // Still firing: stays acknowledged.
    w.tick(vec![node.clone()], vec![sock(20, LOCAL, FAR, 0, 0)]);
    assert_eq!(w.state.level, Level::Noisy);
    assert!(w.state.reasons.iter().any(|r| r.rule == RuleId::D1 && r.acknowledged));
    // Clears, then fires again: DANGER returns.
    w.tick(vec![], vec![]);
    w.tick(vec![node], vec![sock(20, LOCAL, "167.99.1.1:443", 0, 0)]);
    assert_eq!(w.state.level, Level::Danger);
    // Acknowledging trusted and silenced nothing.
    assert!(!w.svc("path:/tmp/node").is_trusted());
    assert!(!w.svc("path:/tmp/node").is_silenced());
}

#[test]
fn services_linger_after_their_last_far_activity() {
    let mut w = World::new();
    w.cfg.linger_s = 5;
    w.cfg.window_s = 5;
    w.tick(vec![app(10, "Foo")], vec![sock(10, LOCAL, FAR, 0, 0)]);
    w.tick(vec![app(10, "Foo")], vec![sock(10, LOCAL, FAR, 10, 10)]);
    for _ in 0..3 {
        w.tick(vec![], vec![]);
    }
    assert!(w.state.services.contains_key(&ServiceId::new("mac", "com.example.foo")));
    for _ in 0..12 {
        w.tick(vec![], vec![]);
    }
    assert!(!w.state.services.contains_key(&ServiceId::new("mac", "com.example.foo")));
}

#[test]
fn counter_reset_and_pid_reuse() {
    let mut w = World::new();
    w.tick(vec![app(10, "Foo")], vec![sock(10, LOCAL, FAR, 10_000, 10_000)]);
    // Counter went backwards: treat as a fresh counter.
    w.tick(vec![app(10, "Foo")], vec![sock(10, LOCAL, FAR, 100, 100)]);
    assert_eq!(w.svc("mac:com.example.foo").stats.up_bytes, 100);
}

#[test]
fn find_by_prefix() {
    let mut w = World::new();
    w.tick(
        vec![app(10, "Spotify"), app(11, "Spark"), app(12, "Mail")],
        vec![sock(10, LOCAL, FAR, 0, 0), sock(11, LOCAL, FAR, 0, 0), sock(12, LOCAL, FAR, 0, 0)],
    );
    assert_eq!(w.state.find("spot").unwrap().display_name, "Spotify");
    assert_eq!(w.state.find("sp").unwrap_err().len(), 2);
    assert_eq!(w.state.find("mac:com.example.mail").unwrap().display_name, "Mail");
    assert!(w.state.find("zzz").unwrap_err().is_empty());
}

// ---------------------------------------------------------------- inference

fn ollama(pid: Pid, gpu_ns: u64) -> ProcessRecord {
    ProcessRecord {
        pid,
        ppid: 1000,
        name: "ollama".into(),
        exe: Some("/usr/local/bin/ollama".into()),
        identity: CodeIdentity::Signed { team: Some("3MU9H2V9Y9".into()), ident: "ollama".into(), platform: false },
        start: 5,
        cpu_ns: Some(0),
        ai: AiProbe {
            model_files: vec!["/Users/u/.ollama/models/blobs/sha256-aaa".into()],
            models: vec!["llama3.1:8b".into()],
            gpu_ns: Some(gpu_ns),
            gpu_client: true,
            ..Default::default()
        },
        ..Default::default()
    }
}

const OLLAMA: &str = "mac:ollama";

#[test]
fn inference_session_silent() {
    let mut w = World::new();
    let mut gpu = 0;
    w.tick(vec![ollama(50, gpu)], vec![listen(50, "127.0.0.1:11434")]);
    let rt = &w.state.ai.runtimes[&ServiceId(OLLAMA.into())];
    assert_eq!(rt.state, RuntimeState::Loaded);
    assert_eq!(rt.models, vec!["llama3.1:8b".to_string()]);
    for _ in 0..5 {
        gpu += 500_000_000;
        w.tick(vec![ollama(50, gpu)], vec![listen(50, "127.0.0.1:11434")]);
    }
    let rt = &w.state.ai.runtimes[&ServiceId(OLLAMA.into())];
    assert_eq!(rt.state, RuntimeState::Inferring);
    let s = rt.session.as_ref().unwrap();
    assert_eq!(s.verdict, Verdict::Silent);
    assert_eq!(s.accelerators, vec![Accel::Gpu]);
    assert_eq!(s.model.as_deref(), Some("llama3.1:8b"));
    assert!(w.svc(OLLAMA).is_ai);
    // GPU idle: back to loaded after the 3 s grace, session ends after merge gap.
    for _ in 0..4 {
        w.tick(vec![ollama(50, gpu)], vec![listen(50, "127.0.0.1:11434")]);
    }
    assert_eq!(w.state.ai.runtimes[&ServiceId(OLLAMA.into())].state, RuntimeState::Loaded);
    for _ in 0..12 {
        w.tick(vec![ollama(50, gpu)], vec![listen(50, "127.0.0.1:11434")]);
    }
    assert_eq!(w.state.ai.sessions.len(), 1);
    assert_eq!(w.state.ai.sessions[0].verdict, Verdict::Silent);
    assert_eq!(w.state.level, Level::Private);

    // With history on, the finished session is kept, once (§11).
    let dir = tempfile::tempdir().unwrap();
    let mut rec = crate::history::Recorder::open(dir.path(), w.state.at).unwrap();
    rec.observe(&w.state, w.state.at).unwrap();
    rec.observe(&w.state, w.state.at).unwrap();
    let kept = crate::history::load(dir.path(), 0, w.state.at + 1).unwrap().sessions;
    assert_eq!(kept.len(), 1);
    let (a, b) = (&kept[0], &w.state.ai.sessions[0]);
    assert_eq!((&a.runtime, a.started, a.ended, a.verdict, &a.model), (&b.runtime, b.started, b.ended, b.verdict, &b.model));
    // A restart the same day doesn't write it again.
    let mut again = crate::history::Recorder::open(dir.path(), w.state.at).unwrap();
    again.observe(&w.state, w.state.at).unwrap();
    assert_eq!(crate::history::load(dir.path(), 0, w.state.at + 1).unwrap().sessions.len(), 1);
}

#[test]
fn sessions_merge_within_gap() {
    let mut w = World::new();
    let mut gpu = 0;
    w.tick(vec![ollama(50, gpu)], vec![]);
    let mut busy = |w: &mut World, n: usize, on: bool| {
        for _ in 0..n {
            if on {
                gpu += 500_000_000;
            }
            w.tick(vec![ollama(50, gpu)], vec![]);
        }
    };
    busy(&mut w, 3, true);
    busy(&mut w, 6, false); // grace passes, 6 s idle < 10 s merge gap
    busy(&mut w, 3, true);
    busy(&mut w, 20, false);
    assert_eq!(w.state.ai.sessions.len(), 1, "merged into one");
    let mut w2 = World::new();
    let mut gpu = 0;
    w2.tick(vec![ollama(50, gpu)], vec![]);
    for (n, on) in [(3, true), (15, false), (3, true), (20, false)] {
        for _ in 0..n {
            if on {
                gpu += 500_000_000;
            }
            w2.tick(vec![ollama(50, gpu)], vec![]);
        }
    }
    assert_eq!(w2.state.ai.sessions.len(), 2, "separate sessions");
}

#[test]
fn inference_sending_is_danger_and_counts_spawned_processes() {
    let mut w = World::new();
    let mut gpu = 0;
    w.tick(vec![ollama(50, gpu)], vec![]);
    gpu += 500_000_000;
    w.tick(vec![ollama(50, gpu)], vec![]);
    // An agent tool call: curl spawned by the runtime mid-session.
    let mut curl = cli(77, "/usr/bin/curl", CodeIdentity::Signed { team: None, ident: "com.apple.curl".into(), platform: true });
    curl.ppid = 50;
    curl.start = w.now;
    gpu += 500_000_000;
    w.tick(vec![ollama(50, gpu), curl.clone()], vec![sock(77, LOCAL, FAR, 0, 0)]);
    gpu += 500_000_000;
    w.tick(vec![ollama(50, gpu), curl], vec![sock(77, LOCAL, FAR, 200_000, 1000)]);
    let rt = &w.state.ai.runtimes[&ServiceId(OLLAMA.into())];
    let s = rt.session.as_ref().unwrap();
    assert_eq!(s.verdict, Verdict::Sending);
    assert_eq!(s.spawned.len(), 1);
    assert_eq!(s.spawned[0].far_up, 200_000);
    assert!(w.rules(OLLAMA).contains(&RuleId::D8));
    assert_eq!(w.state.level, Level::Danger);
}

#[test]
fn inference_chatter_is_noisy_even_when_trusted() {
    let mut w = World::new();
    w.policy.trusted.insert(ServiceId(OLLAMA.into()), TrustEntry { id: ServiceId(OLLAMA.into()), name: "ollama".into(), fingerprint: None, since: 0 });
    let mut gpu = 0;
    w.tick(vec![ollama(50, gpu)], vec![sock(50, LOCAL, FAR, 0, 0)]);
    gpu += 500_000_000;
    w.tick(vec![ollama(50, gpu)], vec![sock(50, LOCAL, FAR, 2000, 4000)]);
    let s = w.state.ai.runtimes[&ServiceId(OLLAMA.into())].session.clone().unwrap();
    assert_eq!(s.verdict, Verdict::Chatter);
    assert_eq!(w.rules(OLLAMA), vec![RuleId::N4]);
    assert_eq!(w.state.level, Level::Noisy);
}

#[test]
fn preroll_counts_traffic_just_before_the_session() {
    let mut w = World::new();
    let gpu = 0;
    w.tick(vec![ollama(50, gpu)], vec![sock(50, LOCAL, FAR, 0, 0)]);
    // Traffic one second before the GPU lights up.
    w.tick(vec![ollama(50, gpu)], vec![sock(50, LOCAL, FAR, 100_000, 0)]);
    w.tick(vec![ollama(50, gpu + 600_000_000)], vec![sock(50, LOCAL, FAR, 100_000, 0)]);
    let s = w.state.ai.runtimes[&ServiceId(OLLAMA.into())].session.clone().unwrap();
    assert_eq!(s.far_up, 100_000);
    assert_eq!(s.verdict, Verdict::Sending);
}

#[test]
fn expect_remote_turns_sending_into_noisy() {
    let mut w = World::new();
    w.cfg.ai.expect_remote = vec!["Ollama".into()];
    let mut gpu = 0;
    w.tick(vec![ollama(50, gpu)], vec![sock(50, LOCAL, FAR, 0, 0)]);
    gpu += 500_000_000;
    w.tick(vec![ollama(50, gpu)], vec![sock(50, LOCAL, FAR, 500_000, 0)]);
    let s = w.state.ai.runtimes[&ServiceId(OLLAMA.into())].session.clone().unwrap();
    assert_eq!(s.verdict, Verdict::Remote);
    assert_eq!(w.state.level, Level::Noisy);
}

#[test]
fn blocked_verdict_under_airlock() {
    let mut w = World::new();
    w.cfg.ai.airlock.insert("Ollama".into(), AirlockMode::Session);
    let mut gpu = 0;
    w.tick(vec![ollama(50, gpu)], vec![]);
    gpu += 500_000_000;
    let id = ServiceId(OLLAMA.into());
    w.tick_with(vec![ollama(50, gpu)], vec![], |s| s.blocked.push(BlockedAttempt { service: id.clone(), pid: Some(50), remote: None, count: 2 }));
    let s = w.state.ai.runtimes[&id].session.clone().unwrap();
    assert_eq!(s.verdict, Verdict::Blocked);
    assert_eq!(s.attempts_blocked, 2);
    assert_eq!(w.state.level, Level::Noisy);
}

#[test]
fn local_api_use_identifies_callers() {
    let mut w = World::new();
    let editor = app(60, "Zed");
    let socks = |a: u64| {
        vec![listen(50, "127.0.0.1:11434"), sock(50, "127.0.0.1:11434", "127.0.0.1:60000", a, a), sock(60, "127.0.0.1:60000", "127.0.0.1:11434", a, a)]
    };
    w.tick(vec![ollama(50, 0), editor.clone()], socks(0));
    w.tick(vec![ollama(50, 0), editor], socks(5000));
    let rt = &w.state.ai.runtimes[&ServiceId(OLLAMA.into())];
    assert_eq!(rt.state, RuntimeState::Inferring);
    assert_eq!(rt.callers, vec!["Zed".to_string()]);
    let s = rt.session.as_ref().unwrap();
    assert_eq!(s.callers.len(), 1);
    assert_eq!(s.verdict, Verdict::Silent);
}

#[test]
fn shared_runtime_gets_no_silent_verdict() {
    let mut w = World::new();
    let mut chrome = app(70, "Google Chrome");
    chrome.group.bundle_id = Some("com.google.Chrome".into());
    chrome.ai.model_files = vec!["/Users/u/Library/Application Support/Google/Chrome/OptGuideOnDeviceModel/1/weights.bin".into()];
    chrome.ai.gpu_ns = Some(0);
    w.tick(vec![chrome.clone()], vec![]);
    chrome.ai.gpu_ns = Some(900_000_000);
    w.tick(vec![chrome], vec![]);
    let rt = w.state.ai.runtimes.values().next().unwrap();
    assert!(rt.shared);
    assert_eq!(rt.session.as_ref().unwrap().verdict, Verdict::Shared);
    // A browser without a mapped model is not a runtime at all.
    let mut w = World::new();
    let mut chrome = app(70, "Google Chrome");
    chrome.group.bundle_id = Some("com.google.Chrome".into());
    w.tick(vec![chrome], vec![]);
    assert!(w.state.ai.runtimes.is_empty());
}

#[test]
fn model_download_outside_session_is_labelled_not_counted() {
    let mut w = World::new();
    w.tick(vec![ollama(50, 0)], vec![sock(50, LOCAL, FAR, 0, 0)]);
    w.tick(vec![ollama(50, 0)], vec![sock(50, LOCAL, FAR, 10_000, 60_000_000)]);
    let rt = &w.state.ai.runtimes[&ServiceId(OLLAMA.into())];
    assert!(rt.last_download.is_some());
    assert!(rt.session.is_none());
}

#[test]
fn gpu_without_model_is_not_a_runtime() {
    let mut w = World::new();
    let mut game = app(80, "Game");
    game.ai.gpu_client = true;
    game.ai.gpu_ns = Some(0);
    w.tick(vec![game.clone()], vec![]);
    game.ai.gpu_ns = Some(900_000_000);
    w.tick(vec![game], vec![]);
    assert!(w.state.ai.runtimes.is_empty());
}

// ---------------------------------------------------------------- properties

mod props {
    use super::*;
    use proptest::prelude::*;

    fn arb_tick() -> impl Strategy<Value = Vec<(u8, u8, u32, u32, bool)>> {
        // (service idx, remote idx, up delta, down delta, tmp exe)
        proptest::collection::vec((0u8..4, 0u8..4, 0u32..100_000, 0u32..100_000, any::<bool>()), 0..6)
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]
        #[test]
        fn system_level_is_max_service_level_and_silenced_never_n1(ticks in proptest::collection::vec(arb_tick(), 1..12), silence in 0u8..4) {
            let mut w = World::new();
            w.policy.silenced.insert(ServiceId::new("mac", &format!("com.example.s{silence}")), None);
            let remotes = ["93.184.216.34:443", "1.1.1.1:443", "192.168.1.5:80", "8.8.8.8:53"];
            let mut totals = std::collections::HashMap::<(u8, u8), (u64, u64)>::new();
            for t in ticks {
                let mut procs = Vec::new();
                let mut socks = Vec::new();
                for (svc, r, up, down, tmp) in t {
                    let pid = 100 + u32::from(svc);
                    if !procs.iter().any(|p: &ProcessRecord| p.pid == pid) {
                        let mut p = app(pid, &format!("S{svc}"));
                        if tmp { p.exe = Some(PathBuf::from(format!("/tmp/S{svc}"))); }
                        procs.push(p);
                    }
                    let e = totals.entry((svc, r)).or_default();
                    e.0 += u64::from(up);
                    e.1 += u64::from(down);
                    if !socks.iter().any(|s: &SocketRecord| s.pid == pid && s.remote == Some(remotes[r as usize].parse::<SocketAddr>().unwrap())) {
                        socks.push(sock(pid, LOCAL, remotes[r as usize], e.0, e.1));
                    }
                }
                let st = w.tick(procs, socks);
                let max = st.services.values().map(|s| s.level).max().unwrap_or(Level::Private);
                prop_assert_eq!(st.level, max);
                for s in st.services.values() {
                    if s.is_silenced() {
                        prop_assert!(!s.reasons.iter().any(|r| r.rule == RuleId::N1));
                    }
                    if s.level > Level::Private {
                        prop_assert!(!s.reasons.is_empty(), "every level has a reason");
                    }
                }
            }
        }
    }
}

/// Apple Intelligence runs as several daemons, each its own service: they
/// are one runtime, not one row per daemon.
#[test]
fn catalogue_runtime_spanning_services_is_one_runtime() {
    let apple = |pid: Pid, exe: &str| {
        let ident = format!("com.apple.{}", exe.rsplit('/').next().unwrap());
        cli(pid, exe, CodeIdentity::Signed { team: None, ident, platform: true })
    };
    let daemons =
        || vec![apple(60, "/usr/libexec/modelmanagerd"), apple(61, "/usr/libexec/privatecloudcomputed"), apple(62, "/usr/libexec/intelligenceplatformd")];
    let mut w = World::new();
    w.tick(daemons(), vec![]);
    assert_eq!(w.state.ai.runtimes.len(), 1, "{:?}", w.state.ai.runtimes.keys().collect::<Vec<_>>());
    let rt = w.state.ai.runtimes.values().next().unwrap();
    assert_eq!(rt.name, "Apple Intelligence");
    assert_eq!(rt.services.len(), 3);
    assert!(rt.services.contains(&rt.service));
    let key = rt.service.clone();
    for s in &rt.services {
        assert!(w.state.services[s].is_ai, "{s}");
    }
    // A member leaving keeps the runtime, and its key, as long as the key
    // service runs.
    let others: Vec<ProcessRecord> = daemons().into_iter().filter(|p| w.state.services.get(&key).is_some_and(|s| s.pids.contains(&p.pid))).collect();
    let mut keep = others.clone();
    keep.extend(daemons().into_iter().filter(|p| !others.iter().any(|o| o.pid == p.pid)).take(1));
    w.tick(keep, vec![]);
    let rt = w.state.ai.runtimes.values().next().unwrap();
    assert_eq!(w.state.ai.runtimes.len(), 1);
    assert_eq!(rt.service, key);
    assert_eq!(rt.services.len(), 2);
}

/// `com.apple.WebKit.Networking`, working for the app at `app_pid`.
fn webkit_networking(pid: Pid, app_pid: Option<Pid>) -> ProcessRecord {
    ProcessRecord {
        works_for: app_pid,
        os_component: true,
        fingerprint: Some("apple".into()),
        ..cli(
            pid,
            "/System/Library/Frameworks/WebKit.framework/Versions/A/XPCServices/com.apple.WebKit.Networking.xpc/Contents/MacOS/com.apple.WebKit.Networking",
            CodeIdentity::Signed { team: None, ident: "com.apple.WebKit.Networking".into(), platform: true },
        )
    }
}

#[test]
fn os_helper_traffic_belongs_to_the_app_it_works_for() {
    // §6.5: Safari's sockets are its WebKit networking process's.
    let mut w = World::new();
    let id = ServiceId::new("mac", "com.example.browser");
    w.policy.trusted.insert(id.clone(), TrustEntry { id: id.clone(), name: "Browser".into(), fingerprint: Some("TEAM123456".into()), since: 0 });
    // The helper's lower pid would make it the first member.
    let procs = || vec![app(20, "Browser"), webkit_networking(15, Some(20))];
    w.tick(procs(), vec![sock(15, LOCAL, FAR, 1000, 1000)]);
    w.tick(procs(), vec![sock(15, LOCAL, FAR, 1200, 22_000)]);
    let s = w.svc("mac:com.example.browser");
    assert_eq!((s.stats.up_bytes, s.stats.down_bytes), (200, 21_000));
    assert_eq!(s.pids, BTreeSet::from([15, 20]));
    assert_eq!(s.display_name, "Browser");
    // The app's own identity, so its trust holds (no D4).
    assert_eq!(s.fingerprint.as_deref(), Some("TEAM123456"));
    assert!(!w.rules("mac:com.example.browser").contains(&RuleId::D4));
    assert!(!w.state.services.contains_key(&ServiceId::new("platform", "com.apple.WebKit.Networking")));
}

#[test]
fn os_helper_without_its_app_stays_itself() {
    // The app's process isn't in this sample: nothing to join.
    let mut w = World::new();
    w.tick(vec![webkit_networking(15, Some(20))], vec![sock(15, LOCAL, FAR, 0, 0)]);
    assert!(w.state.services.contains_key(&ServiceId::new("platform", "com.apple.WebKit.Networking")));
}
