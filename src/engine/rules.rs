//! Field status rules D1–D7 and N1–N3 (§7.2). D8 and N4 come from inference
//! watch (`ai.rs`).

use std::net::IpAddr;
use std::path::Path;

use crate::format;
use crate::model::{CodeIdentity, Kind, Reason, RuleId, TrustState};

use super::{Ctx, Service};

/// World-writable or temporary locations (D1). macOS AppTranslocation paths
/// are excluded: Gatekeeper puts quarantined apps there.
pub fn in_temp_location(exe: &Path, downloads: &Path) -> bool {
    let s = exe.to_string_lossy();
    // M2: only a genuine translocation path is exempt. A bare
    // "/AppTranslocation/" component can be created by anyone under /tmp or
    // Downloads, and must keep its D1 signal.
    let translocated = (s.starts_with("/private/var/folders/") || s.starts_with("/var/folders/")) && s.contains("/AppTranslocation/");
    if translocated {
        return false;
    }
    const TEMP: [&str; 6] = ["/tmp/", "/private/tmp/", "/var/tmp/", "/private/var/tmp/", "/dev/shm/", "/run/shm/"];
    TEMP.iter().any(|t| s.starts_with(t)) || exe.starts_with(downloads)
}

/// Evaluates the per-service rules. `blocklisted` holds remote addresses of
/// this sample's flows that are on the user's blocklists (D6).
pub fn evaluate_service(svc: &Service, blocklisted: &[IpAddr], ctx: &Ctx<'_>) -> Vec<Reason> {
    let cfg = ctx.cfg;
    let mut out = Vec::new();
    let n = &svc.display_name;
    let mut push = |rule: RuleId, text: String| out.push(Reason { rule, service: svc.id.clone(), text, acknowledged: false });

    let far_flows = svc.far_flows().count();
    let window_traffic = svc.stats.up_bytes + svc.stats.down_bytes;
    // "Has far-field traffic": bytes or new connections in W, blocked
    // attempts (a silenced binary that keeps trying), or a live far-field
    // connection.
    let reaches_far = window_traffic > 0 || svc.stats.new_conns > 0 || svc.stats.attempts_blocked > 0 || far_flows > 0;
    let trusted = svc.trust == TrustState::Trusted;
    let silenced = svc.is_silenced();
    let window = format::duration_s(cfg.window_s);

    if svc.kind == Kind::SelfProc {
        // D7 (P5): farfield must never reach the far field.
        if reaches_far || svc.lifetime.up_bytes + svc.lifetime.down_bytes > 0 {
            push(RuleId::D7, "farfield itself reached the far field. It never should (P1): please report this as a bug".into());
        }
        return out;
    }

    // DANGER rules apply to trusted services as well.
    if reaches_far {
        if let Some(exe) = &svc.facts.temp_exe {
            let dir = exe.parent().map(|d| d.to_string_lossy().into_owned()).unwrap_or_default();
            push(RuleId::D1, format!("{n} runs from {dir} and reached the far field"));
        }
        if svc.facts.replaced || svc.facts.deleted {
            push(RuleId::D2, format!("{n}'s executable was deleted or replaced on disk while running, and it reached the far field"));
        }
        match svc.identity {
            CodeIdentity::Unsigned => push(RuleId::D3, format!("{n} is an unsigned binary and reached the far field")),
            CodeIdentity::Invalid => push(RuleId::D3, format!("{n}'s code signature is invalid, and it reached the far field")),
            _ => {}
        }
    }
    if svc.trust == TrustState::Suspended {
        let now = svc.fingerprint.as_deref().unwrap_or("could not be verified");
        let was = ctx.policy.trusted.get(&svc.id).and_then(|e| e.fingerprint.as_deref()).unwrap_or("unknown");
        push(RuleId::D4, format!("{n}'s identity changed ({was} → {now}); trust is suspended until you confirm it"));
    }
    if !trusted && svc.stats.up_bytes >= cfg.exfil_bytes && svc.stats.up_bytes as f64 >= cfg.exfil_ratio * svc.stats.down_bytes as f64 {
        let ratio = if svc.stats.down_bytes == 0 {
            "no download".to_string()
        } else {
            format!("{:.0}:1 up:down", svc.stats.up_bytes as f64 / svc.stats.down_bytes as f64)
        };
        push(RuleId::D5, format!("{n} sent {} to the far field in {window} ({ratio}): possible exfiltration", format::bytes(svc.stats.up_bytes)));
    }
    if let Some(ip) = blocklisted.first() {
        push(RuleId::D6, format!("{n} reached {ip}, which is on your blocklist"));
    }

    // NOISY rules.
    let quiet_system = svc.system_group;
    if !trusted && !silenced && !quiet_system {
        let floor = cfg.noise_floor_b;
        if svc.stats.up_bytes > floor || svc.stats.down_bytes > floor || svc.stats.new_conns > 0 {
            push(
                RuleId::N1,
                format!("{n} is talking to the far field ({} ↑ · {} ↓ in {window})", format::bytes(svc.stats.up_bytes), format::bytes(svc.stats.down_bytes)),
            );
        }
        if let Some(addr) = svc.exposures.first() {
            let more = if svc.exposures.len() > 1 { format!(" and {} more", svc.exposures.len() - 1) } else { String::new() };
            push(RuleId::N2, format!("{n} is listening on {addr}{more}, reachable from outside this machine"));
        }
    }
    if !trusted
        && !silenced
        && matches!(svc.identity, CodeIdentity::AdHoc { .. })
        && (window_traffic > 0 || svc.stats.new_conns > 0 || svc.stats.attempts_blocked > 0)
    {
        push(RuleId::N3, format!("{n} is ad-hoc signed and reached the far field"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn temp_locations() {
        let dl = PathBuf::from("/Users/u/Downloads");
        for y in [
            "/tmp/x/node",
            "/private/tmp/a",
            "/var/tmp/b",
            "/dev/shm/c",
            "/Users/u/Downloads/tool",
            // M2: a crafted component named AppTranslocation is still temp.
            "/tmp/AppTranslocation/evil",
            "/Users/u/Downloads/AppTranslocation/evil",
        ] {
            assert!(in_temp_location(Path::new(y), &dl), "{y}");
        }
        for n in [
            "/usr/bin/curl",
            "/Applications/Foo.app/Contents/MacOS/Foo",
            "/private/var/folders/xy/T/AppTranslocation/ABC/d/Foo.app/Contents/MacOS/Foo",
            "/tmpfoo/x",
            "/Users/u/Downloadsx/y",
        ] {
            assert!(!in_temp_location(Path::new(n), &dl), "{n}");
        }
    }
}
