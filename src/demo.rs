//! A synthetic two-minute scenario for `farfield --demo`, screenshots and
//! the TUI snapshot tests: browsers and chat apps talking, a dev server
//! listening on every interface, an Ollama session that stays silent, and
//! an unsigned binary in /tmp that calls out (DANGER).
//!
//! Addresses are from documentation and well-known public ranges; nothing
//! here describes a real machine.

use std::net::SocketAddr;
use std::path::PathBuf;

use crate::model::{CodeIdentity, Millis, Pid, Proto};
use crate::snapshot::{AiProbe, GroupHint, ProcessRecord, Snapshot, SockState, SocketRecord};

pub const FRAMES: u64 = 120;
const T0: Millis = 1_797_000_000_000;

struct P {
    pid: Pid,
    ppid: Pid,
    name: &'static str,
    exe: &'static str,
    identity: CodeIdentity,
    bundle: Option<(&'static str, &'static str, &'static str)>,
    os: bool,
    label: Option<&'static str>,
}

fn signed(team: &str, ident: &str) -> CodeIdentity {
    CodeIdentity::Signed { team: Some(team.into()), ident: ident.into(), platform: false }
}

fn processes(self_pid: Pid) -> Vec<P> {
    vec![
        P { pid: 410, ppid: 1, name: "Google Chrome", exe: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", identity: signed("EQHXZ8M8AV", "com.google.Chrome"), bundle: Some(("/Applications/Google Chrome.app", "Google Chrome", "com.google.Chrome")), os: false, label: None },
        P { pid: 411, ppid: 410, name: "Google Chrome Helper", exe: "/Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Framework.framework/Helpers/Google Chrome Helper.app/Contents/MacOS/Google Chrome Helper", identity: signed("EQHXZ8M8AV", "com.google.Chrome.helper"), bundle: Some(("/Applications/Google Chrome.app", "Google Chrome", "com.google.Chrome")), os: false, label: None },
        P { pid: 520, ppid: 1, name: "Spotify", exe: "/Applications/Spotify.app/Contents/MacOS/Spotify", identity: signed("2FNC3A47ZF", "com.spotify.client"), bundle: Some(("/Applications/Spotify.app", "Spotify", "com.spotify.client")), os: false, label: None },
        P { pid: 530, ppid: 1, name: "Slack", exe: "/Applications/Slack.app/Contents/MacOS/Slack", identity: signed("BQR82RBBHL", "com.tinyspeck.slackmacgap"), bundle: Some(("/Applications/Slack.app", "Slack", "com.tinyspeck.slackmacgap")), os: false, label: None },
        P { pid: 540, ppid: 1, name: "Mail", exe: "/System/Applications/Mail.app/Contents/MacOS/Mail", identity: CodeIdentity::Signed { team: None, ident: "com.apple.mail".into(), platform: true }, bundle: Some(("/System/Applications/Mail.app", "Mail", "com.apple.mail")), os: true, label: None },
        P { pid: 610, ppid: 1, name: "python3.12", exe: "/opt/homebrew/Cellar/python@3.12/3.12.8/bin/python3.12", identity: CodeIdentity::AdHoc { ident: Some("python3.12".into()) }, bundle: None, os: false, label: None },
        P { pid: 700, ppid: 1, name: "ollama", exe: "/Applications/Ollama.app/Contents/Resources/ollama", identity: signed("3MU9H2V9Y9", "ollama"), bundle: None, os: false, label: Some("com.ollama.ollama") },
        P { pid: 701, ppid: 700, name: "ollama", exe: "/Applications/Ollama.app/Contents/Resources/ollama", identity: signed("3MU9H2V9Y9", "ollama"), bundle: None, os: false, label: Some("com.ollama.ollama") },
        P { pid: 720, ppid: 1, name: "Zed", exe: "/Applications/Zed.app/Contents/MacOS/zed", identity: signed("MQ55VZLNZQ", "dev.zed.Zed"), bundle: Some(("/Applications/Zed.app", "Zed", "dev.zed.Zed")), os: false, label: None },
        P { pid: 300, ppid: 1, name: "mDNSResponder", exe: "/usr/sbin/mDNSResponder", identity: CodeIdentity::Signed { team: None, ident: "com.apple.mDNSResponder".into(), platform: true }, bundle: None, os: true, label: Some("com.apple.mDNSResponder") },
        P { pid: 310, ppid: 1, name: "apsd", exe: "/System/Library/PrivateFrameworks/ApplePushService.framework/apsd", identity: CodeIdentity::Signed { team: None, ident: "com.apple.apsd".into(), platform: true }, bundle: None, os: true, label: Some("com.apple.apsd") },
        P { pid: 900, ppid: 1, name: "node", exe: "/private/tmp/x/node", identity: CodeIdentity::Unsigned, bundle: None, os: false, label: None },
        P { pid: self_pid, ppid: 1, name: "farfield", exe: "/usr/local/bin/farfield", identity: CodeIdentity::AdHoc { ident: Some("farfield".into()) }, bundle: None, os: false, label: None },
    ]
}

fn sa(s: &str) -> SocketAddr {
    s.parse().expect("demo address")
}

fn tcp(pid: Pid, local: &str, remote: &str, down: u64, up: u64) -> SocketRecord {
    SocketRecord {
        pid,
        proto: Proto::Tcp,
        local: sa(local),
        remote: Some(sa(remote)),
        state: SockState::Established,
        state_text: "Established".into(),
        bytes_in: Some(down),
        bytes_out: Some(up),
        key: None,
    }
}

fn listen(pid: Pid, local: &str) -> SocketRecord {
    SocketRecord {
        pid,
        proto: Proto::Tcp,
        local: sa(local),
        remote: None,
        state: SockState::Listen,
        state_text: "Listen".into(),
        bytes_in: None,
        bytes_out: None,
        key: None,
    }
}

/// Frame `i` (0-based) of the scenario.
pub fn frame(i: u64, self_pid: Pid) -> Snapshot {
    let t = i;
    let at = T0 + t * 1000;
    let session = (20..=62).contains(&t);
    let mut sockets = vec![
        // Chrome: a busy page, then idle tabs.
        tcp(411, "192.168.1.20:50112", "142.250.185.78:443", 900_000 + t * 190_000, 40_000 + t * 12_000),
        tcp(411, "192.168.1.20:50113", "104.16.12.4:443", 300_000 + t * 9_000, 8_000 + t * 400),
        tcp(411, "192.168.1.20:50114", "151.101.2.217:443", 50_000 + t * 3_000, 2_000 + t * 100),
        tcp(411, "192.168.1.20:50115", "192.168.1.1:53", 700 + t * 10, 400 + t * 5),
        // Spotify: streaming down.
        tcp(520, "192.168.1.20:50200", "151.101.130.248:443", 2_000_000 + t * 21_000, 30_000 + t * 200),
        // Slack: a websocket.
        tcp(530, "192.168.1.20:50300", "52.94.236.248:443", 80_000 + t * 3_200, 20_000 + t * 1_400),
        // Mail (trusted in the demo policy): IMAP idle.
        tcp(540, "192.168.1.20:50400", "17.42.251.41:993", 12_000 + t * 300, 4_000 + t * 100),
        // A dev server reachable from outside this machine (N2).
        listen(610, "0.0.0.0:8000"),
        // Ollama listens on loopback only.
        listen(700, "127.0.0.1:11434"),
        // mDNSResponder and apsd: system, quiet.
        tcp(310, "192.168.1.20:49228", "17.57.146.56:5223", 700_000 + t * 50, 1_900_000 + t * 30),
        SocketRecord {
            pid: 300,
            proto: Proto::Udp,
            local: sa("0.0.0.0:5353"),
            remote: None,
            state: SockState::Stateless,
            state_text: String::new(),
            bytes_in: Some(11_693_843 + t * 200),
            bytes_out: Some(1_555_341 + t * 80),
            key: None,
        },
    ];
    // Zed talks to Ollama's local API during the session (the caller).
    let api = if t < 20 { 0 } else { (t.min(62) - 19) * 2_400 };
    sockets.push(tcp(720, "127.0.0.1:50500", "127.0.0.1:11434", api * 8, api));
    sockets.push(tcp(700, "127.0.0.1:11434", "127.0.0.1:50500", api, api * 8));
    // From t = 75, an unsigned binary in /tmp calls out (D1, D3).
    if t >= 75 {
        let k = t - 74;
        sockets.push(tcp(900, "192.168.1.20:50900", "198.51.100.23:443", 400 * k, 6_000 * k));
    }

    let gpu = |t: u64| -> u64 {
        let busy = t.clamp(20, 62) - 20;
        busy * 650_000_000
    };
    let mut procs = Vec::new();
    for p in processes(self_pid) {
        if p.pid == 900 && t < 74 {
            continue;
        }
        let mut ai = AiProbe::default();
        if p.pid == 701 {
            ai.model_files = vec![PathBuf::from("/Users/demo/.ollama/models/blobs/sha256-8eeb52dfb3bb")];
            ai.models = vec!["llama3.1:8b".into()];
            ai.gpu_client = true;
            ai.gpu_ns = Some(gpu(t) + if session { 1 } else { 0 });
        }
        if p.pid == 410 {
            ai.gpu_client = true;
            ai.gpu_ns = Some(t * 20_000_000);
        }
        let (bundle, bundle_name, bundle_id) = match p.bundle {
            Some((b, n, id)) => (Some(PathBuf::from(b)), Some(n.to_string()), Some(id.to_string())),
            None => (None, None, None),
        };
        procs.push(ProcessRecord {
            pid: p.pid,
            ppid: p.ppid,
            name: p.name.into(),
            exe: Some(PathBuf::from(p.exe)),
            uid: Some(501),
            start: if p.pid == 900 { T0 + 74_000 } else { T0 - 3_600_000 },
            cpu_ns: Some(t * if p.pid == 701 && session { 900_000_000 } else { 5_000_000 }),
            group: GroupHint { bundle, bundle_name, bundle_id, launchd_label: p.label.map(Into::into), launchd_daemon: p.os, ..Default::default() },
            fingerprint: match &p.identity {
                CodeIdentity::Signed { team: Some(t), .. } => Some(t.clone()),
                CodeIdentity::Signed { platform: true, .. } => Some("apple".into()),
                _ => Some(format!("{:064x}", p.pid)),
            },
            identity: p.identity,
            exe_replaced: false,
            os_component: p.os,
            ai,
            service_hint: None,
            works_for: None,
        });
    }
    Snapshot { at, sockets, processes: procs, process_count: 214, ..Default::default() }
}

pub fn frames(self_pid: Pid) -> Vec<Snapshot> {
    (0..FRAMES).map(|i| frame(i, self_pid)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scenario_is_consistent() {
        let f = frames(4242);
        assert_eq!(f.len(), FRAMES as usize);
        for s in &f {
            for sock in &s.sockets {
                assert!(s.processes.iter().any(|p| p.pid == sock.pid), "socket of unknown pid {}", sock.pid);
            }
        }
        assert!(f.windows(2).all(|w| w[0].at < w[1].at));
    }
}
