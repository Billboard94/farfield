//! End-to-end tests of the `farfield` binary: the scriptable surface (§14)
//! against recorded snapshots, with every path in a temporary directory.

use std::path::Path;
use std::process::{Command, Output};

use farfield::snapshot::Snapshot;

struct Env {
    dir: tempfile::TempDir,
}

impl Env {
    fn new() -> Self {
        Env { dir: tempfile::tempdir().unwrap() }
    }

    /// Writes demo frames `range` as a JSON-lines fixture.
    fn fixture(&self, name: &str, frames: impl IntoIterator<Item = u64>) -> std::path::PathBuf {
        let p = self.dir.path().join(name);
        let lines: Vec<String> = frames.into_iter().map(|i| serde_json::to_string(&frame(i)).unwrap()).collect();
        std::fs::write(&p, lines.join("\n") + "\n").unwrap();
        p
    }

    fn run(&self, args: &[&str]) -> Output {
        let root = self.dir.path();
        Command::new(env!("CARGO_BIN_EXE_farfield"))
            .args(args)
            .env("FARFIELD_CONFIG_DIR", root.join("config"))
            .env("FARFIELD_STATE_DIR", root.join("state"))
            .env("FARFIELD_RUNTIME_DIR", root.join("run"))
            .env("FARFIELD_SHIELD_SOCKET", root.join("no-helper.sock"))
            .env("NO_COLOR", "1")
            .output()
            .unwrap()
    }
}

/// Demo frames use pid 4242 as farfield itself: a pid the test runner is not.
fn frame(i: u64) -> Snapshot {
    farfield::demo::frame(i, 4242)
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn json(o: &Output) -> serde_json::Value {
    serde_json::from_slice(&o.stdout).unwrap_or_else(|e| panic!("{e}: {}", stdout(o)))
}

#[test]
fn version_and_help() {
    let e = Env::new();
    let o = e.run(&["--version"]);
    assert!(o.status.success());
    assert!(stdout(&o).starts_with("farfield "));
    let o = e.run(&["--help"]);
    assert!(stdout(&o).contains("silence"), "{}", stdout(&o));
}

#[test]
fn status_exit_codes_follow_the_level() {
    let e = Env::new();
    // Mid-scenario: Chrome, Spotify and Slack talk, nothing is trusted → NOISY.
    let noisy = e.fixture("noisy.jsonl", [30, 31]);
    let o = e.run(&["--fixture", noisy.to_str().unwrap(), "status", "--short"]);
    assert_eq!(stdout(&o).trim(), "noisy");
    assert_eq!(o.status.code(), Some(1));

    // node from /private/tmp reaches the far field from t ≥ 75 → DANGER.
    let danger = e.fixture("danger.jsonl", [79, 80]);
    let o = e.run(&["--fixture", danger.to_str().unwrap(), "status", "--json"]);
    assert_eq!(o.status.code(), Some(2));
    let v = json(&o);
    assert_eq!(v["level"], "danger");
    let rules: Vec<&str> = v["reasons"].as_array().unwrap().iter().map(|r| r["rule"].as_str().unwrap()).collect();
    assert!(rules.contains(&"D1"), "{rules:?}");

    // Long form lists the reasons.
    let o = e.run(&["--fixture", danger.to_str().unwrap(), "status"]);
    let s = stdout(&o);
    assert!(s.contains("DANGER") && s.contains("D1"), "{s}");
}

#[test]
fn list_shows_talkers_and_self() {
    let e = Env::new();
    let f = e.fixture("f.jsonl", [30, 31]);
    let o = e.run(&["--fixture", f.to_str().unwrap(), "list", "--json"]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let v = json(&o);
    let names: Vec<&str> = v.as_array().unwrap().iter().map(|s| s["name"].as_str().unwrap()).collect();
    assert!(names.contains(&"Google Chrome"), "{names:?}");
    let o = e.run(&["--fixture", f.to_str().unwrap(), "list", "--all"]);
    let s = stdout(&o);
    assert!(s.contains("farfield") && s.contains("self"), "the self row is listed: {s}");
}

#[test]
fn trust_resolves_names_and_persists() {
    let e = Env::new();
    let f = e.fixture("f.jsonl", [30, 31]);
    let fx = f.to_str().unwrap();
    let o = e.run(&["--fixture", fx, "trust", "Spotify"]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let trust = std::fs::read_to_string(e.dir.path().join("config/trust.toml")).unwrap();
    assert!(trust.contains("mac:com.spotify.client"), "{trust}");
    // `rules` covers silence and destination rules only (§14).
    let o = e.run(&["--fixture", fx, "rules"]);
    assert!(stdout(&o).contains("No rules"), "{}", stdout(&o));
    let o = e.run(&["--fixture", fx, "trust", "--revoke", "Spotify"]);
    assert!(o.status.success());
    let trust = std::fs::read_to_string(e.dir.path().join("config/trust.toml")).unwrap();
    assert!(!trust.contains("mac:com.spotify.client"), "{trust}");
    // Unknown names fail with a message, not a panic.
    let o = e.run(&["--fixture", fx, "trust", "no-such-service"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&o.stderr).contains("no-such-service"));
}

#[test]
fn silence_without_a_helper_explains_and_changes_nothing() {
    let e = Env::new();
    let f = e.fixture("f.jsonl", [30, 31]);
    let o = e.run(&["--fixture", f.to_str().unwrap(), "silence", "Spotify", "-y"]);
    assert_ne!(o.status.code(), Some(0));
    let err = String::from_utf8_lossy(&o.stderr);
    // macOS points to the Shield; Linux explains it watches only.
    assert!(err.contains("Shield") || err.contains("watches only"), "{err}");
    assert!(!Path::new(&e.dir.path().join("config/rules.toml")).exists(), "no rule written without enforcement");
}

#[test]
fn doctor_json_has_the_self_check() {
    let e = Env::new();
    let o = e.run(&["doctor", "--json"]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let v = json(&o);
    assert!(v.get("self_check").is_some(), "{v}");
    assert!(v["limitations"].as_array().is_some_and(|a| !a.is_empty()));
}

#[test]
fn garbage_fixture_is_an_error_not_a_panic() {
    let e = Env::new();
    let p = e.dir.path().join("bad.jsonl");
    std::fs::write(&p, "{not json\n").unwrap();
    let o = e.run(&["--fixture", p.to_str().unwrap(), "status", "--short"]);
    assert_eq!(o.status.code(), Some(3), "status errors exit 3");
    assert!(!String::from_utf8_lossy(&o.stderr).contains("panicked"));
}
