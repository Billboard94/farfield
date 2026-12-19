//! `farfield doctor` (§14): capabilities, helper state, paths, limitations,
//! and the P1 self-check.

use std::fmt::Write as _;

use anyhow::Result;
use serde::Serialize;

use crate::app::App;
use crate::collector::Depth;
use crate::net::Zone;
use crate::report::LIMITATIONS;
use crate::snapshot::Capabilities;

#[derive(Debug, Serialize)]
pub struct Report {
    pub version: String,
    pub platform: String,
    pub mode: String,
    pub helper: HelperState,
    pub collector: String,
    pub capture: String,
    pub capabilities: Option<Capabilities>,
    pub labels: String,
    pub catalogue_entries: usize,
    pub paths: Vec<(String, String, bool)>,
    pub self_check: SelfCheck,
    pub notes: Vec<String>,
    pub limitations: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct HelperState {
    pub name: String,
    pub socket: String,
    pub running: bool,
    pub version: Option<String>,
    pub caps: Vec<String>,
    /// Why the helper is unusable when its socket answers but the
    /// handshake fails (e.g. the Shield's bridge runs but its filter is off).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub problem: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct SelfCheck {
    pub ok: bool,
    pub sockets: usize,
    pub far: usize,
    pub detail: String,
}

pub fn run(app: &mut App) -> Result<Report> {
    let kind = crate::helper::Kind::for_platform();
    let socket = match kind {
        crate::helper::Kind::Shield => app.paths.shield_socket(),
        crate::helper::Kind::Farfieldd => app.paths.farfieldd_socket(),
    };
    let helper = HelperState {
        name: kind.name().into(),
        socket: socket.display().to_string(),
        running: app.helper.is_some(),
        version: app.helper.as_ref().map(|h| h.hello.version.clone()),
        caps: app.helper.as_ref().map(|h| h.hello.caps.iter().map(|c| format!("{c:?}").to_lowercase()).collect()).unwrap_or_default(),
        problem: if app.helper.is_some() { None } else { app.helper_problem.clone() },
    };

    // P1 self-check (§14.1): run the collector against our own PID and
    // assert zero far-field sockets.
    let (collector, caps, self_check) = match app.collector(Depth::Quick) {
        Ok(mut c) => {
            let caps = c.capabilities();
            let desc = c.describe();
            let check = match c.sample() {
                Ok(snap) => {
                    let zones = app.cfg.zone_map();
                    let mine: Vec<_> = snap.sockets.iter().filter(|s| s.pid == app.self_pid).collect();
                    let far = mine.iter().filter(|s| s.remote.is_some_and(|r| zones.classify(r.ip()) == Zone::Far)).count();
                    // M14: the invariant is zero network connections, not just
                    // zero far-field ones; a LAN or listener socket must fail too.
                    let connected = mine.iter().filter(|s| s.remote.is_some()).count();
                    // deep#4: a sample whose socket listing is incomplete is
                    // not an observation; fail closed instead of passing
                    // vacuously on an empty or failed sample. Warnings that
                    // only concern other processes don't count.
                    let blinding: Vec<&String> = snap.warnings.iter().filter(|w| blinds_self_check(w)).collect();
                    let observed = blinding.is_empty();
                    SelfCheck {
                        ok: connected == 0 && observed,
                        sockets: mine.len(),
                        far,
                        detail: if !observed {
                            format!(
                                "the sample carried {} collector warning(s), so zero connections is unproven: {}",
                                blinding.len(),
                                blinding.iter().map(|w| w.as_str()).collect::<Vec<_>>().join("; ")
                            )
                        } else if connected == 0 {
                            format!("farfield holds {} network socket{} and no connections.", mine.len(), if mine.len() == 1 { "" } else { "s" })
                        } else {
                            format!("farfield holds {connected} connection(s), {far} far-field. It never should (P1): please report this as a bug.")
                        },
                    }
                }
                Err(e) => SelfCheck { ok: false, sockets: 0, far: 0, detail: format!("could not sample: {e:#}") },
            };
            (desc, Some(caps), check)
        }
        Err(e) => (format!("unavailable: {e:#}"), None, SelfCheck { ok: false, sockets: 0, far: 0, detail: format!("no collector: {e:#}") }),
    };

    let labels = if app.labels.is_empty() {
        format!(
            "no ASN table: destinations show as addresses. {}",
            app.labels_note.clone().unwrap_or_else(|| "Build one with `cargo run -p xtask -- asn <ip2asn-combined.tsv> <out>`.".into())
        )
    } else {
        format!("ASN table with {} ranges (offline; no lookups leave this machine)", app.labels.len())
    };
    let p = &app.paths;
    let paths = vec![
        ("config".to_string(), p.config_file()),
        ("trust".to_string(), p.trust_file()),
        ("rules".to_string(), p.rules_file()),
        ("blocklists".to_string(), p.blocklist_dir()),
        ("ai catalogue".to_string(), p.user_catalogue()),
        ("history".to_string(), p.history_dir()),
        ("status file".to_string(), p.status_file()),
        ("helper socket".to_string(), socket.clone()),
    ]
    .into_iter()
    .map(|(k, v)| {
        let exists = v.exists();
        (k, v.display().to_string(), exists)
    })
    .collect();

    let mut notes = app.notes.clone();
    if cfg!(target_os = "macos") && app.helper.is_none() {
        notes.push(
            "Delegated traffic: daemons like nsurlsessiond download for other apps. Without Shield they are shown as the talker; with Shield the flow is attributed to the originating app (§6.5).".into(),
        );
    }
    if let Some(c) = &caps {
        if !c.all_users {
            notes.push("Only your own processes can be attributed. farfieldd attributes every user's sockets.".into());
        }
        if !c.udp_bytes {
            notes.push("UDP sockets have no byte counters here: UDP rows show flows without rates.".into());
        }
    }

    Ok(Report {
        version: env!("CARGO_PKG_VERSION").into(),
        platform: format!("{} ({})", platform_name(), std::env::consts::ARCH),
        mode: app.mode.label().into(),
        helper,
        collector,
        capture: app.capture.describe(),
        capabilities: caps,
        labels,
        catalogue_entries: app.catalogue.entries.len(),
        paths,
        self_check,
        notes,
        limitations: LIMITATIONS.iter().map(|s| s.to_string()).collect(),
    })
}

fn platform_name() -> String {
    #[cfg(target_os = "macos")]
    {
        let v = std::process::Command::new("/usr/bin/sw_vers")
            .arg("-productVersion")
            .env_clear()
            .output()
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string());
        format!("macOS {}", v.unwrap_or_default())
    }
    #[cfg(not(target_os = "macos"))]
    {
        let pretty = std::fs::read_to_string("/etc/os-release")
            .ok()
            .and_then(|s| s.lines().find_map(|l| l.strip_prefix("PRETTY_NAME=").map(|v| v.trim_matches('"').to_string())));
        pretty.unwrap_or_else(|| std::env::consts::OS.to_string())
    }
}

fn mark(ok: bool) -> &'static str {
    if ok {
        "✓"
    } else {
        "✗"
    }
}

pub fn render(r: &Report) -> String {
    let mut o = String::new();
    let _ = writeln!(o, "farfield {} · {}", r.version, r.platform);
    let _ = writeln!(o);
    let _ = writeln!(o, "mode        {}", r.mode);
    if r.helper.running {
        let _ = writeln!(
            o,
            "helper      {} {} · {} · caps: {}",
            r.helper.name,
            r.helper.version.as_deref().unwrap_or(""),
            r.helper.socket,
            r.helper.caps.join(", ")
        );
    } else if let Some(p) = &r.helper.problem {
        let _ = writeln!(o, "helper      {} is installed but not working ({})", r.helper.name, r.helper.socket);
        let _ = writeln!(o, "            {p}");
    } else {
        let _ = writeln!(o, "helper      {} is not running ({})", r.helper.name, r.helper.socket);
        let _ = writeln!(o, "            {}", crate::helper::Kind::for_platform().missing_text());
    }
    let _ = writeln!(o, "collector   {}", r.collector);
    let _ = writeln!(o, "capture     {}", r.capture);
    if let Some(c) = &r.capabilities {
        let _ = writeln!(o, "can see     {} every user's sockets", mark(c.all_users));
        let _ = writeln!(o, "            {} TCP byte counters", mark(c.tcp_bytes));
        let _ = writeln!(o, "            {} UDP byte counters", mark(c.udp_bytes));
        let _ = writeln!(o, "            {} short-lived flows between samples", mark(c.short_flows));
        let _ = writeln!(o, "            {} code identity (signatures)", mark(c.code_identity));
        let _ = writeln!(o, "            {} GPU time per process", mark(c.gpu_time));
        let _ = writeln!(o, "            {} passive hostnames", mark(c.passive_dns));
    }
    let _ = writeln!(o, "labels      {}", r.labels);
    let _ = writeln!(o, "ai          {} runtimes in the catalogue", r.catalogue_entries);
    let _ = writeln!(o);
    let _ = writeln!(o, "paths");
    for (k, v, exists) in &r.paths {
        let _ = writeln!(o, "  {k:<13} {v}{}", if *exists { "" } else { "  (not present)" });
    }
    let _ = writeln!(o);
    let _ = writeln!(o, "self-check  {} {}", mark(r.self_check.ok), r.self_check.detail);
    for n in &r.notes {
        let _ = writeln!(o, "note        {n}");
    }
    let _ = writeln!(o);
    let _ = writeln!(o, "farfield cannot see:");
    for l in &r.limitations {
        let _ = writeln!(o, "  · {l}");
    }
    o
}

/// Whether a collector warning means farfield's own sockets may be missing
/// from the sample. Fail closed: any warning not known to be about other
/// processes, the Shield's event stream or byte counters counts.
fn blinds_self_check(w: &str) -> bool {
    const HARMLESS: [&str; 5] = [
        // Other processes' identities (macOS without the helper).
        "could not be inspected; they are shown by name only",
        // Short-lived flows from the Shield; sampling still lists sockets.
        "event stream is not connected",
        "Shield events were dropped",
        // UDP rows are still listed, just without byte counters.
        "UDP rows have no bytes",
        // farfieldd mode falls back to this user's own processes.
        "showing your own processes only",
    ];
    !HARMLESS.iter().any(|h| w.contains(h))
}

#[cfg(test)]
mod tests {
    use super::blinds_self_check;

    #[test]
    fn only_listing_failures_fail_the_self_check() {
        assert!(!blinds_self_check("3 process(es) with network sockets could not be inspected; they are shown by name only."));
        assert!(!blinds_self_check("Farfield Shield's event stream is not connected: short-lived flows may be missed"));
        assert!(!blinds_self_check("UDP sock_diag failed (x; is the udp_diag module loaded?): UDP rows have no bytes"));
        assert!(blinds_self_check("nettop: nettop timed out"));
        assert!(blinds_self_check("nettop is stale; dropping the previous sample"));
        assert!(blinds_self_check("something new"), "unknown warnings fail closed");
    }
}
