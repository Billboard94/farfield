//! Process → service grouping and stable identity (§5.1).

use std::collections::HashMap;
use std::path::Path;

use crate::model::{CodeIdentity, Kind, Pid, ServiceId};
use crate::snapshot::ProcessRecord;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grouped {
    pub id: ServiceId,
    pub display_name: String,
    pub kind: Kind,
}

/// Groups one process. `is_self` marks farfield and its children (P5).
pub fn group(p: &ProcessRecord, is_self: bool) -> Grouped {
    let mut g = group_raw(p, is_self);
    // Names come from bundles, executables and process tables: never let an
    // invisible or bidi character make one service look like another.
    g.display_name = crate::format::clean_name(&g.display_name);
    if g.display_name.is_empty() {
        g.display_name = g.id.value().to_string();
    }
    g
}

fn group_raw(p: &ProcessRecord, is_self: bool) -> Grouped {
    if is_self {
        return Grouped { id: ServiceId::self_id(), display_name: "farfield".into(), kind: Kind::SelfProc };
    }
    if let Some(id) = p.service_hint.as_ref().filter(|id| ServiceId::parse(id.as_str()).is_ok()) {
        let name = if p.name.is_empty() { id.value().rsplit(['/', '.']).next().unwrap_or(id.value()).to_string() } else { p.name.clone() };
        let kind = match id.scheme() {
            "platform" => Kind::System,
            "path" => Kind::Cli,
            _ => Kind::App,
        };
        return Grouped { id: id.clone(), display_name: name, kind };
    }
    let g = &p.group;
    let exe_name = p.exe.as_deref().and_then(|e| e.file_name()).map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| p.name.clone());

    // macOS 1: outermost .app bundle.
    if let Some(bundle) = &g.bundle {
        let display = g.bundle_name.clone().unwrap_or_else(|| bundle_stem(bundle));
        let id = signed_id(&p.identity, trusted_bundle_id(&p.identity, bundle, g.bundle_id.as_deref()))
            .unwrap_or_else(|| ServiceId::new("path", &bundle.to_string_lossy()));
        // Apps the user opens (Safari, Mail, anything in /Applications) are
        // apps. OS components that happen to be bundles (ControlCenter's
        // AirPlay receiver, Siri, …) live under /System/Library and belong
        // in the System group (§7.3).
        let os_bundle = p.os_component && bundle.starts_with("/System/Library/");
        return Grouped { id, display_name: display, kind: if os_bundle { Kind::System } else { Kind::App } };
    }
    // macOS 2: launchd label.
    if let Some(label) = &g.launchd_label {
        let id = signed_id(&p.identity, None).unwrap_or_else(|| exe_id(p));
        let kind = if p.os_component {
            Kind::System
        } else if g.launchd_daemon {
            Kind::Daemon
        } else {
            Kind::Agent
        };
        let display = if exe_name.is_empty() { label.clone() } else { exe_name };
        return Grouped { id, display_name: display, kind };
    }
    // Linux 1: Flatpak / Snap.
    if let Some((scheme, app)) = &g.sandbox_app {
        let display = app.rsplit('.').next().unwrap_or(app).to_string();
        return Grouped { id: ServiceId::new(scheme, app), display_name: display, kind: Kind::App };
    }
    // Linux 2: systemd unit.
    if let Some(unit) = &g.unit {
        let display = unit.trim_end_matches(".service").to_string();
        let kind = if p.os_component {
            Kind::System
        } else if g.system_unit {
            Kind::Daemon
        } else if unit.ends_with(".service") {
            Kind::Agent
        } else {
            Kind::App
        };
        return Grouped { id: ServiceId::new("unit", unit), display_name: display, kind };
    }
    // 3: executable path.
    let id = signed_id(&p.identity, None).unwrap_or_else(|| exe_id(p));
    let kind = if p.os_component { Kind::System } else { Kind::Cli };
    Grouped { id, display_name: exe_name, kind }
}

/// A bundle's `CFBundleIdentifier` names the service only where it can't be
/// forged into someone else's identity. Info.plist is not covered by the
/// kernel's platform flag: a copied Apple binary inside a fake `Mail.app`
/// stays a platform binary, so for platform code only bundles on the sealed
/// system volume count. Team-signed code may claim any bundle id, but trust
/// is bound to the Team ID and a mismatch fires D4.
fn trusted_bundle_id<'a>(identity: &CodeIdentity, bundle: &Path, bundle_id: Option<&'a str>) -> Option<&'a str> {
    match identity {
        CodeIdentity::Signed { platform: true, .. } if !on_sealed_volume(bundle) => None,
        _ => bundle_id,
    }
}

/// Paths on the sealed, signed system volume or in Apple's cryptexes.
/// `/System/Volumes/Data` is the writable data volume and does not count,
/// nor does any path with `..` in it.
pub(crate) fn on_sealed_volume(p: &Path) -> bool {
    const SEALED: [&str; 4] = ["/System/Applications/", "/System/Library/", "/System/Cryptexes/", "/System/Volumes/Preboot/Cryptexes/"];
    let s = p.to_string_lossy();
    !p.components().any(|c| matches!(c, std::path::Component::ParentDir)) && SEALED.iter().any(|root| s.starts_with(root))
}

fn signed_id(identity: &CodeIdentity, bundle_id: Option<&str>) -> Option<ServiceId> {
    match identity {
        CodeIdentity::Signed { ident, platform: true, .. } => Some(ServiceId::new("platform", bundle_id.unwrap_or(ident))),
        CodeIdentity::Signed { ident, team: Some(_), .. } => Some(ServiceId::new("mac", bundle_id.unwrap_or(ident))),
        _ => None,
    }
}

fn exe_id(p: &ProcessRecord) -> ServiceId {
    match &p.exe {
        // The exe path comes from the process and may carry control or bidi
        // characters; keep it printable so the id is safe to persist and show
        // (L-E6), matching ServiceId::parse's SEC-3 check.
        Some(e) => ServiceId::new("path", &crate::format::printable(&e.to_string_lossy())),
        // No readable executable (another user's process without the helper):
        // the process name is the best we have. Prefixed so it can never
        // collide with a real path.
        None => ServiceId::new("path", &format!("/?/{}", crate::format::printable(&p.name))),
    }
}

fn bundle_stem(bundle: &Path) -> String {
    bundle.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| bundle.to_string_lossy().into_owned())
}

/// Finds farfield's own process tree: our PID and every descendant (the
/// `nettop` child, for example) belong to the self row.
pub fn self_tree(processes: &[ProcessRecord], self_pid: Pid) -> std::collections::HashSet<Pid> {
    let parent: HashMap<Pid, Pid> = processes.iter().map(|p| (p.pid, p.ppid)).collect();
    let mut out = std::collections::HashSet::new();
    out.insert(self_pid);
    for p in processes {
        let mut cur = p.pid;
        for _ in 0..64 {
            if cur == self_pid {
                out.insert(p.pid);
                break;
            }
            match parent.get(&cur) {
                Some(&pp) if pp != cur && pp != 0 => cur = pp,
                _ => break,
            }
        }
    }
    out
}

/// Is `pid` a descendant of (or equal to) any pid in `roots`?
pub fn descends_from(parent: &HashMap<Pid, Pid>, pid: Pid, roots: &std::collections::HashSet<Pid>) -> bool {
    let mut cur = pid;
    for _ in 0..64 {
        if roots.contains(&cur) {
            return true;
        }
        match parent.get(&cur) {
            Some(&pp) if pp != cur && pp > 1 => cur = pp,
            _ => return false,
        }
    }
    false
}

/// Linux: normalises a cgroup v2 path to (sandbox app | unit, system?).
///
/// * `app-flatpak-org.mozilla.firefox-1234.scope` → flatpak `org.mozilla.firefox`
/// * `snap.firefox.firefox-<uuid>.scope` → snap `firefox`
/// * `app-gnome-firefox-1234.scope` → unit `firefox`
/// * `app-org.gnome.Terminal.slice/vte-spawn-….scope` → unit `org.gnome.Terminal`
/// * `system.slice/nginx.service` → unit `nginx.service`, system
pub fn normalize_cgroup(path: &str) -> (Option<(String, String)>, Option<String>, bool) {
    let parts: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    let system = parts.first().is_some_and(|p| *p == "system.slice");
    // Walk from the leaf up, so the most specific unit wins.
    for part in parts.iter().rev() {
        if let Some(rest) = part.strip_prefix("app-flatpak-") {
            let id = rest.trim_end_matches(".scope");
            let id = strip_numeric_suffix(id);
            return (Some(("flatpak".into(), id.to_string())), None, false);
        }
        if let Some(rest) = part.strip_prefix("snap.") {
            let name = rest.split('.').next().unwrap_or(rest);
            if !name.is_empty() {
                return (Some(("snap".into(), name.to_string())), None, false);
            }
        }
    }
    for part in parts.iter().rev() {
        if part.starts_with("user@") || part.starts_with("session-") || *part == "init.scope" {
            continue;
        }
        if part.ends_with(".service") {
            let unit = part.strip_prefix("app-").map(|u| strip_launcher_prefix(u.trim_end_matches(".service")).to_string() + ".service");
            let unit = unit.unwrap_or_else(|| part.to_string());
            // `app-gnome-firefox@abc.service` style template instances.
            let unit = match unit.split_once('@') {
                Some((base, _)) if !system => format!("{base}.service"),
                _ => unit,
            };
            return (None, Some(unit), system);
        }
        if let Some(rest) = part.strip_prefix("app-") {
            if let Some(scope) = rest.strip_suffix(".scope") {
                let name = strip_numeric_suffix(strip_launcher_prefix(scope));
                if !name.is_empty() && !name.starts_with("vte-spawn") {
                    return (None, Some(name.to_string()), system);
                }
            }
            if let Some(slice) = rest.strip_suffix(".slice") {
                if !slice.is_empty() && slice != "graphical-session" {
                    return (None, Some(slice.to_string()), system);
                }
            }
        }
    }
    (None, None, system)
}

fn strip_launcher_prefix(s: &str) -> &str {
    for p in ["gnome-", "kde-", "dbus-:1.", "dbus-", "xdg-autostart-"] {
        if let Some(r) = s.strip_prefix(p) {
            // `dbus-:1.2-org.freedesktop.Foo` → skip the bus address.
            if p.starts_with("dbus") {
                return r.split_once('-').map(|(_, n)| n).unwrap_or(r);
            }
            return r;
        }
    }
    s
}

/// `firefox-1234` → `firefox`; `foo-bar` stays.
fn strip_numeric_suffix(s: &str) -> &str {
    match s.rsplit_once('-') {
        Some((head, tail)) if !tail.is_empty() && tail.chars().all(|c| c.is_ascii_hexdigit() || c == '-') && tail.chars().any(|c| c.is_ascii_digit()) => head,
        _ => s,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::snapshot::GroupHint;
    use std::path::PathBuf;

    fn proc_with(exe: &str, group: GroupHint, identity: CodeIdentity) -> ProcessRecord {
        ProcessRecord { pid: 10, ppid: 1, name: "x".into(), exe: Some(PathBuf::from(exe)), group, identity, ..Default::default() }
    }

    #[test]
    fn chrome_helpers_group_into_the_app() {
        let g = GroupHint {
            bundle: Some("/Applications/Google Chrome.app".into()),
            bundle_name: Some("Google Chrome".into()),
            bundle_id: Some("com.google.Chrome".into()),
            ..Default::default()
        };
        let helper = proc_with(
            "/Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Framework.framework/Helpers/Google Chrome Helper.app/Contents/MacOS/Google Chrome Helper",
            g.clone(),
            CodeIdentity::Signed { team: Some("EQHXZ8M8AV".into()), ident: "com.google.Chrome.helper".into(), platform: false },
        );
        let main = proc_with(
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            g,
            CodeIdentity::Signed { team: Some("EQHXZ8M8AV".into()), ident: "com.google.Chrome".into(), platform: false },
        );
        let a = group(&helper, false);
        let b = group(&main, false);
        assert_eq!(a, b);
        assert_eq!(a.id.as_str(), "mac:com.google.Chrome");
        assert_eq!(a.display_name, "Google Chrome");
        assert_eq!(a.kind, Kind::App);
    }

    #[test]
    fn platform_binary_in_a_fake_bundle_cannot_claim_its_bundle_id() {
        // /usr/bin/curl copied into ~/Desktop/Mail.app keeps its platform
        // flag; the forged Info.plist must not make it `platform:com.apple.mail`.
        let mut fake = proc_with(
            "/Users/u/Desktop/Mail.app/Contents/MacOS/Mail",
            GroupHint { bundle: Some("/Users/u/Desktop/Mail.app".into()), bundle_id: Some("com.apple.mail".into()), ..Default::default() },
            CodeIdentity::Signed { team: None, ident: "com.apple.curl".into(), platform: true },
        );
        fake.os_component = true;
        assert_eq!(group(&fake, false).id.as_str(), "platform:com.apple.curl");
        // The data volume is reachable under /System too.
        for path in ["/System/Volumes/Data/Users/u/Mail.app", "/System/Applications/../Volumes/Data/x/Mail.app"] {
            fake.group.bundle = Some(path.into());
            assert_eq!(group(&fake, false).id.as_str(), "platform:com.apple.curl", "{path}");
        }
        // The real one, on the sealed system volume, keeps the bundle id.
        let mut real = proc_with(
            "/System/Applications/Mail.app/Contents/MacOS/Mail",
            GroupHint { bundle: Some("/System/Applications/Mail.app".into()), bundle_id: Some("com.apple.mail".into()), ..Default::default() },
            CodeIdentity::Signed { team: None, ident: "com.apple.mail".into(), platform: true },
        );
        real.os_component = true;
        assert_eq!(group(&real, false).id.as_str(), "platform:com.apple.mail");
    }

    #[test]
    fn os_bundles_are_system_but_apple_apps_are_apps() {
        let id = CodeIdentity::Signed { team: None, ident: "com.apple.controlcenter".into(), platform: true };
        let mut cc = proc_with(
            "/System/Library/CoreServices/ControlCenter.app/Contents/MacOS/ControlCenter",
            GroupHint {
                bundle: Some("/System/Library/CoreServices/ControlCenter.app".into()),
                bundle_id: Some("com.apple.controlcenter".into()),
                ..Default::default()
            },
            id,
        );
        cc.os_component = true;
        assert_eq!(group(&cc, false).kind, Kind::System);
        let mut mail = proc_with(
            "/System/Applications/Mail.app/Contents/MacOS/Mail",
            GroupHint { bundle: Some("/System/Applications/Mail.app".into()), bundle_id: Some("com.apple.mail".into()), ..Default::default() },
            CodeIdentity::Signed { team: None, ident: "com.apple.mail".into(), platform: true },
        );
        mail.os_component = true;
        assert_eq!(group(&mail, false).kind, Kind::App);
    }

    #[test]
    fn platform_daemon_and_unsigned_cli() {
        let mut p = proc_with(
            "/usr/sbin/mDNSResponder",
            GroupHint { launchd_label: Some("com.apple.mDNSResponder".into()), launchd_daemon: true, ..Default::default() },
            CodeIdentity::Signed { team: None, ident: "com.apple.mDNSResponder".into(), platform: true },
        );
        p.os_component = true;
        let g = group(&p, false);
        assert_eq!(g.id.as_str(), "platform:com.apple.mDNSResponder");
        assert_eq!(g.kind, Kind::System);
        assert_eq!(g.display_name, "mDNSResponder");

        let node = proc_with("/tmp/x/node", GroupHint::default(), CodeIdentity::Unsigned);
        let g = group(&node, false);
        assert_eq!(g.id.as_str(), "path:/tmp/x/node");
        assert_eq!(g.kind, Kind::Cli);
        assert_eq!(group(&node, true).id, ServiceId::self_id());
    }

    #[test]
    fn cgroup_normalisation() {
        // (cgroup, container, unit, system)
        type Case<'a> = (&'a str, Option<(&'a str, &'a str)>, Option<&'a str>, bool);
        let cases: &[Case] = &[
            ("/system.slice/nginx.service", None, Some("nginx.service"), true),
            ("/system.slice/systemd-resolved.service", None, Some("systemd-resolved.service"), true),
            ("/user.slice/user-1000.slice/user@1000.service/app.slice/app-gnome-firefox-1234.scope", None, Some("firefox"), false),
            (
                "/user.slice/user-1000.slice/user@1000.service/app.slice/app-flatpak-org.mozilla.firefox-5678.scope",
                Some(("flatpak", "org.mozilla.firefox")),
                None,
                false,
            ),
            (
                "/user.slice/user-1000.slice/user@1000.service/app.slice/snap.firefox.firefox-4f9a1c2e-1111-2222-3333-444455556666.scope",
                Some(("snap", "firefox")),
                None,
                false,
            ),
            (
                "/user.slice/user-1000.slice/user@1000.service/app.slice/app-org.gnome.Terminal.slice/vte-spawn-abc.scope",
                None,
                Some("org.gnome.Terminal"),
                false,
            ),
            ("/user.slice/user-1000.slice/user@1000.service/app.slice/syncthing.service", None, Some("syncthing.service"), false),
            ("/user.slice/user-1000.slice/session-2.scope", None, None, false),
            ("/init.scope", None, None, false),
        ];
        for (path, sandbox, unit, system) in cases {
            let (s, u, sys) = normalize_cgroup(path);
            assert_eq!(s.as_ref().map(|(a, b)| (a.as_str(), b.as_str())), *sandbox, "{path}");
            assert_eq!(u.as_deref(), *unit, "{path}");
            assert_eq!(sys, *system, "{path}");
        }
    }

    #[test]
    fn self_tree_includes_children() {
        let procs = vec![
            ProcessRecord { pid: 100, ppid: 1, ..Default::default() },
            ProcessRecord { pid: 101, ppid: 100, ..Default::default() },
            ProcessRecord { pid: 102, ppid: 101, ..Default::default() },
            ProcessRecord { pid: 200, ppid: 1, ..Default::default() },
        ];
        let t = self_tree(&procs, 100);
        assert!(t.contains(&100) && t.contains(&101) && t.contains(&102));
        assert!(!t.contains(&200));
    }
}
