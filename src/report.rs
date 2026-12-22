//! The silence receipt (§9.8): what was observed during inference sessions.
//! Local text only; farfield never uploads or publishes it. It is a record
//! of observations, not a certificate (§18).

use std::collections::BTreeMap;
use std::net::IpAddr;

use serde::Serialize;

use crate::engine::ai::InferenceSession;
use crate::format;
use crate::model::{Millis, Verdict};

/// What farfield cannot see (§6.6). Shown in `doctor`, `?` and the receipt.
pub const LIMITATIONS: &[&str] = &[
    "traffic from other devices on the network",
    "traffic inside a VPN or proxy process (the VPN client is shown as the talker)",
    "kernel-originated traffic (some NFS, IPsec, kernel-level WireGuard)",
    "short-lived flows between samples, unless an event-based backend is active",
    #[cfg(target_os = "linux")]
    "a new process of a silenced service can reach the far field until farfieldd tags it (well under a second; the flow is then cut)",
    #[cfg(target_os = "macos")]
    "Shield judges connections as they open: one already open when a rule is made runs until it closes",
];

/// Added to the confirmation of a new rule. Shield never holds the traffic of
/// an open connection, so it can't cut one (§10.4); farfieldd can.
#[cfg(target_os = "macos")]
pub const OPEN_FLOWS_NOTE: &str = " Connections already open run until they close; restart the app to end them now.";
#[cfg(not(target_os = "macos"))]
pub const OPEN_FLOWS_NOTE: &str = "";

pub const FOOTER: &str = "Observed, not guaranteed. farfield sees this machine's sockets only; see `farfield doctor`.";
/// Shield exists on macOS only; on Linux sampling is all there is (v1.0).
#[cfg(target_os = "macos")]
pub const SAMPLED_NOTE: &str = "* Seen at 1 s sampling. Install Shield to see every flow.";
#[cfg(not(target_os = "macos"))]
pub const SAMPLED_NOTE: &str = "* Seen at 1 s sampling: flows shorter than that can be missed.";

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Receipt {
    pub version: String,
    pub from: Millis,
    pub to: Millis,
    pub capture: String,
    pub sampled: bool,
    pub groups: Vec<Group>,
    pub limitations: Vec<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Group {
    pub runtime: String,
    pub model: Option<String>,
    pub sessions: usize,
    pub inferring_ms: u64,
    pub far_up: u64,
    pub far_down: u64,
    pub attempts_blocked: u64,
    pub far_flows: u64,
    pub verdict: Verdict,
    pub label: Option<String>,
    pub destinations: Vec<Destination>,
    pub spawned: Vec<SpawnedOut>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Destination {
    pub org: Option<String>,
    /// The address with its host part masked, so a shared receipt does not
    /// publish exact endpoints.
    pub remote: String,
    pub flows: u64,
    pub up: u64,
    pub down: u64,
    pub process: String,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct SpawnedOut {
    pub exe: String,
    pub far_up: u64,
    pub far_down: u64,
}

fn rank(v: Verdict) -> u8 {
    match v {
        Verdict::Sending => 5,
        Verdict::Blocked => 4,
        Verdict::Chatter => 3,
        Verdict::Remote => 2,
        Verdict::Shared => 1,
        Verdict::Silent => 0,
    }
}

pub fn mask(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v) => {
            let o = v.octets();
            format!("{}.{}.x.x", o[0], o[1])
        }
        IpAddr::V6(v) => {
            let s = v.segments();
            format!("{:x}:{:x}:…", s[0], s[1])
        }
    }
}

pub fn build(sessions: &[InferenceSession], from: Millis, to: Millis, capture: &str, sampled: bool) -> Receipt {
    let mut groups: BTreeMap<(String, Option<String>), Group> = BTreeMap::new();
    for s in sessions.iter().filter(|s| s.ended.unwrap_or(to) >= from && s.started <= to) {
        let key = (s.runtime_name.clone(), s.model.clone());
        let g = groups.entry(key).or_insert_with(|| Group {
            runtime: s.runtime_name.clone(),
            model: s.model.clone(),
            sessions: 0,
            inferring_ms: 0,
            far_up: 0,
            far_down: 0,
            attempts_blocked: 0,
            far_flows: 0,
            verdict: Verdict::Silent,
            label: None,
            destinations: Vec::new(),
            spawned: Vec::new(),
        });
        g.sessions += 1;
        g.inferring_ms = g.inferring_ms.saturating_add(s.duration_ms(to));
        g.far_up = g.far_up.saturating_add(s.far_up);
        g.far_down = g.far_down.saturating_add(s.far_down);
        g.attempts_blocked = g.attempts_blocked.saturating_add(u64::from(s.attempts_blocked));
        g.far_flows = g.far_flows.saturating_add(u64::from(s.far_conns));
        if rank(s.verdict) > rank(g.verdict) {
            g.verdict = s.verdict;
        }
        if s.hybrid_label.is_some() {
            g.label = s.hybrid_label.clone();
        }
        for f in &s.far_flows {
            let remote = mask(f.remote);
            let process = if f.process == s.runtime_name { format!("{} (main process)", f.process) } else { f.process.clone() };
            match g.destinations.iter_mut().find(|d| d.remote == remote && d.process == process) {
                Some(d) => {
                    d.flows = d.flows.saturating_add(u64::from(f.flows));
                    d.up = d.up.saturating_add(f.up);
                    d.down = d.down.saturating_add(f.down);
                }
                None => g.destinations.push(Destination { org: f.org.clone(), remote, flows: u64::from(f.flows), up: f.up, down: f.down, process }),
            }
        }
        for sp in s.spawned.iter().filter(|sp| sp.far_up + sp.far_down > 0) {
            match g.spawned.iter_mut().find(|x| x.exe == sp.exe) {
                Some(x) => {
                    x.far_up = x.far_up.saturating_add(sp.far_up);
                    x.far_down = x.far_down.saturating_add(sp.far_down);
                }
                None => g.spawned.push(SpawnedOut { exe: sp.exe.clone(), far_up: sp.far_up, far_down: sp.far_down }),
            }
        }
    }
    let mut groups: Vec<Group> = groups.into_values().collect();
    for g in &mut groups {
        g.destinations.sort_by_key(|d| std::cmp::Reverse(d.up + d.down));
        g.far_flows = g.far_flows.max(g.destinations.iter().map(|d| d.flows).sum());
    }
    groups.sort_by(|a, b| rank(b.verdict).cmp(&rank(a.verdict)).then(b.inferring_ms.cmp(&a.inferring_ms)));
    Receipt {
        version: env!("CARGO_PKG_VERSION").into(),
        from,
        to,
        capture: capture.into(),
        sampled,
        groups,
        limitations: LIMITATIONS.iter().map(|s| s.to_string()).collect(),
    }
}

fn verdict_text(v: Verdict, sampled: bool) -> String {
    match v {
        Verdict::Silent if sampled => "SILENT*".into(),
        Verdict::Shared => "can't tell".into(),
        v => v.word().into(),
    }
}

pub fn render_text(r: &Receipt) -> String {
    let mut out = format!("farfield silence receipt · {} → {} · capture: {}\n\n", format::local_datetime(r.from), format::local_datetime(r.to), r.capture);
    if r.groups.is_empty() {
        out.push_str("No inference sessions in this period.\n\n");
    }
    for g in &r.groups {
        out.push_str(&g.runtime);
        if let Some(m) = &g.model {
            out.push_str(&format!(" · {m}"));
        }
        out.push('\n');
        let mut line = format!(
            "  {} session{} · {} inferring · far field {} ↑ · {} ↓",
            g.sessions,
            if g.sessions == 1 { "" } else { "s" },
            format::duration_ms(g.inferring_ms),
            format::bytes(g.far_up),
            format::bytes(g.far_down)
        );
        if g.far_flows > 0 {
            line.push_str(&format!(" · {} flow{}", g.far_flows, if g.far_flows == 1 { "" } else { "s" }));
        } else {
            line.push_str(&format!(" · {} attempt{}", g.attempts_blocked, if g.attempts_blocked == 1 { "" } else { "s" }));
        }
        let verdict = verdict_text(g.verdict, r.sampled);
        let pad = 78usize.saturating_sub(line.chars().count()).max(2);
        out.push_str(&format!("{line}{}{verdict}\n", " ".repeat(pad)));
        if let Some(l) = &g.label {
            out.push_str(&format!("   └ left the device: {l}\n"));
        }
        for d in g.destinations.iter().take(5) {
            let org = d.org.as_deref().unwrap_or("unknown network");
            out.push_str(&format!("   └ {org} {} · {} flow{} · {}\n", d.remote, d.flows, if d.flows == 1 { "" } else { "s" }, d.process));
        }
        for sp in &g.spawned {
            out.push_str(&format!("   └ spawned {} reached the far field · {} ↑ · {} ↓\n", sp.exe, format::bytes(sp.far_up), format::bytes(sp.far_down)));
        }
    }
    out.push('\n');
    if r.sampled {
        out.push_str(SAMPLED_NOTE);
        out.push('\n');
    }
    out.push_str(FOOTER);
    out.push_str("\nNot seen: ");
    out.push_str(&r.limitations.join("; "));
    out.push_str(&format!(".\nfarfield {}\n", r.version));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::ai::{FlowSummary, Spawned};
    use crate::model::{CaptureMode, ServiceId};

    fn session(name: &str, model: &str, start: Millis, dur: u64, up: u64, v: Verdict) -> InferenceSession {
        serde_json::from_value(serde_json::json!({
            "id": 1, "runtime": ServiceId::new("path", "/x"), "runtime_name": name, "model": model,
            "accelerators": [], "started": start, "ended": start + dur, "far_up": up, "far_down": 0, "far_conns": 0,
            "far_flows": [], "attempts_blocked": 0, "spawned": [], "callers": [],
            "capture": CaptureMode::Sampled { interval_ms: 1000 }, "verdict": v, "shared": false, "hybrid_label": null,
            "expected_remote": false, "download": false, "active": false
        }))
        .unwrap()
    }

    #[test]
    fn groups_by_runtime_and_model() {
        let mut lm = session("LM Studio", "qwen2.5-coder-14b", 5_000, 60_000, 4100, Verdict::Chatter);
        lm.far_flows.push(FlowSummary {
            remote: "104.18.3.4".parse().unwrap(),
            org: Some("Cloudflare".into()),
            process: "LM Studio".into(),
            up: 4100,
            down: 12000,
            flows: 2,
        });
        lm.spawned.push(Spawned { pid: 9, exe: "curl".into(), far_up: 10, far_down: 20 });
        let s = vec![
            session("Ollama", "llama3.1:8b", 1_000, 42_000, 0, Verdict::Silent),
            session("Ollama", "llama3.1:8b", 100_000, 18_000, 0, Verdict::Silent),
            lm,
            session("Old", "m", 0, 10, 0, Verdict::Silent),
        ];
        let r = build(&s, 500, 200_000, "sampled every 1 s", true);
        assert_eq!(r.groups.len(), 2, "the session before `from` is left out");
        assert_eq!(r.groups[0].runtime, "LM Studio", "worst verdict first");
        assert_eq!(r.groups[0].destinations[0].remote, "104.18.x.x");
        assert_eq!(r.groups[1].sessions, 2);
        assert_eq!(r.groups[1].inferring_ms, 60_000);
        let t = render_text(&r);
        assert!(t.contains("SILENT*"), "{t}");
        assert!(t.contains("└ Cloudflare 104.18.x.x · 2 flows · LM Studio (main process)"), "{t}");
        assert!(t.contains("spawned curl"), "{t}");
        assert!(t.contains(FOOTER));
        assert!(t.contains(SAMPLED_NOTE));
        let empty = render_text(&build(&[], 0, 1, "x", false));
        assert!(empty.contains("No inference sessions"));
    }

    #[test]
    fn masking() {
        assert_eq!(mask("2a00:1450:4001::1".parse().unwrap()), "2a00:1450:…");
    }
}
