//! `.app` bundles and launchd jobs: the macOS grouping facts (§5.1).

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// The outermost `.app` bundle containing `exe`, if any. Helpers nested in
/// an app (`Chrome.app/.../Google Chrome Helper.app`) group with the app.
pub fn outer_bundle(exe: &Path) -> Option<PathBuf> {
    let mut acc = PathBuf::new();
    for comp in exe.components() {
        acc.push(comp);
        if acc.extension().is_some_and(|e| e == "app") {
            return Some(acc);
        }
    }
    None
}

/// An XPC service that ships with the OS and sits outside any app, such as
/// `WebKit.framework/.../com.apple.WebKit.Networking.xpc` (which may run from
/// the OS cryptex). macOS starts one for each app that uses it, and it works
/// for that app (§6.5).
pub fn system_xpc_service(exe: &Path) -> bool {
    crate::engine::grouping::on_sealed_volume(exe)
        && outer_bundle(exe).is_none()
        && exe.components().any(|c| Path::new(c.as_os_str()).extension().is_some_and(|e| e == "xpc"))
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BundleInfo {
    /// The bundle's signed identity; `None` when it is unsigned, ad-hoc
    /// signed, or was changed after signing.
    pub signer: Option<super::codesign::BundleSigner>,
    /// Display name only: from the signature if there is one, otherwise
    /// from the Info.plist on disk.
    pub name: Option<String>,
}

pub fn read_bundle(bundle: &Path) -> BundleInfo {
    let signer = super::codesign::bundle_signer(bundle);
    let name = signer.as_ref().and_then(|s| s.name.clone()).or_else(|| disk_name(bundle));
    BundleInfo { signer, name }
}

fn disk_name(bundle: &Path) -> Option<String> {
    let v = plist::Value::from_file(bundle.join("Contents/Info.plist")).ok()?;
    let d = v.as_dictionary()?;
    let s = |k: &str| d.get(k).and_then(|v| v.as_string()).map(crate::format::clean_name).filter(|s| !s.is_empty() && s.len() <= 256);
    s("CFBundleDisplayName").or_else(|| s("CFBundleName"))
}

/// Bundles by path, re-read when the Info.plist or the main executable
/// changes (an edit after launch must not keep a validated id).
#[derive(Default)]
pub struct BundleCache {
    map: HashMap<PathBuf, (Stamp, BundleInfo)>,
}

type Stamp = (Option<std::time::SystemTime>, Option<std::time::SystemTime>);

fn stamp(bundle: &Path) -> Stamp {
    let m = |p: PathBuf| std::fs::metadata(p).and_then(|m| m.modified()).ok();
    (m(bundle.join("Contents/Info.plist")), m(bundle.join("Contents/MacOS")))
}

impl BundleCache {
    pub fn get(&mut self, bundle: &Path) -> BundleInfo {
        let now = stamp(bundle);
        if let Some((s, b)) = self.map.get(bundle) {
            if *s == now {
                return b.clone();
            }
        }
        let b = read_bundle(bundle);
        if self.map.len() > 4096 {
            self.map.clear();
        }
        self.map.insert(bundle.to_path_buf(), (now, b.clone()));
        b
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Job {
    pub label: String,
    pub daemon: bool,
}

const RESCAN: Duration = Duration::from_secs(300);

/// Maps executable paths to launchd job labels from the job plists.
#[derive(Default)]
pub struct LaunchdIndex {
    by_program: HashMap<PathBuf, Job>,
    scanned: Option<Instant>,
    dirs: Vec<(PathBuf, bool)>,
}

impl LaunchdIndex {
    pub fn new(home: Option<&Path>) -> Self {
        let mut dirs = vec![
            (PathBuf::from("/System/Library/LaunchDaemons"), true),
            (PathBuf::from("/Library/LaunchDaemons"), true),
            (PathBuf::from("/System/Library/LaunchAgents"), false),
            (PathBuf::from("/Library/LaunchAgents"), false),
        ];
        if let Some(h) = home {
            dirs.push((h.join("Library/LaunchAgents"), false));
        }
        LaunchdIndex { dirs, ..Default::default() }
    }

    #[cfg(test)]
    pub fn with_dirs(dirs: Vec<(PathBuf, bool)>) -> Self {
        LaunchdIndex { dirs, ..Default::default() }
    }

    pub fn lookup(&mut self, exe: &Path) -> Option<Job> {
        if self.scanned.is_none_or(|t| t.elapsed() > RESCAN) {
            self.scan();
        }
        self.by_program.get(exe).cloned()
    }

    fn scan(&mut self) {
        self.scanned = Some(Instant::now());
        let mut map = HashMap::new();
        for (dir, daemon) in &self.dirs {
            let Ok(rd) = std::fs::read_dir(dir) else { continue };
            for e in rd.flatten().take(5000) {
                let p = e.path();
                if p.extension().is_none_or(|x| x != "plist") {
                    continue;
                }
                if let Some((program, label)) = parse_job(&p) {
                    // System directories first: an agent cannot shadow a daemon.
                    map.entry(program).or_insert(Job { label, daemon: *daemon });
                }
            }
        }
        self.by_program = map;
    }
}

fn parse_job(path: &Path) -> Option<(PathBuf, String)> {
    let md = std::fs::metadata(path).ok()?;
    if md.len() > 1 << 20 {
        return None;
    }
    let v = plist::Value::from_file(path).ok()?;
    let d = v.as_dictionary()?;
    let label = d.get("Label")?.as_string()?.to_string();
    let program = d
        .get("Program")
        .and_then(|v| v.as_string())
        .or_else(|| d.get("ProgramArguments").and_then(|v| v.as_array()).and_then(|a| a.first()).and_then(|v| v.as_string()))?;
    let program = PathBuf::from(program);
    program.is_absolute().then_some((program, label))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn outermost_bundle() {
        let p = Path::new("/Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Framework.framework/Helpers/Google Chrome Helper.app/Contents/MacOS/Google Chrome Helper");
        assert_eq!(outer_bundle(p), Some(PathBuf::from("/Applications/Google Chrome.app")));
        assert_eq!(outer_bundle(Path::new("/usr/bin/curl")), None);
    }

    #[test]
    fn system_xpc_services() {
        let webkit =
            "/System/Library/Frameworks/WebKit.framework/Versions/A/XPCServices/com.apple.WebKit.Networking.xpc/Contents/MacOS/com.apple.WebKit.Networking";
        assert!(system_xpc_service(Path::new(webkit)));
        assert!(system_xpc_service(Path::new(&format!("/System/Volumes/Preboot/Cryptexes/Incoming/OS{webkit}"))));
        // Inside an app: grouped with the app already.
        assert!(!system_xpc_service(Path::new("/Applications/Safari.app/Contents/XPCServices/x.xpc/Contents/MacOS/x")));
        // Not on the system volume, or escaping it.
        assert!(!system_xpc_service(Path::new("/Users/u/x.xpc/Contents/MacOS/x")));
        assert!(!system_xpc_service(Path::new("/System/Library/../../Users/u/x.xpc/Contents/MacOS/x")));
        // Not an XPC service.
        assert!(!system_xpc_service(Path::new("/System/Library/CoreServices/sharingd")));
    }

    #[test]
    fn launchd_jobs() {
        let d = tempfile::tempdir().unwrap();
        let mut dict = plist::Dictionary::new();
        dict.insert("Label".into(), "com.example.sync".into());
        dict.insert("ProgramArguments".into(), plist::Value::Array(vec!["/opt/example/syncd".into(), "--quiet".into()]));
        plist::Value::Dictionary(dict).to_file_xml(d.path().join("com.example.sync.plist")).unwrap();
        std::fs::write(d.path().join("broken.plist"), "not a plist").unwrap();
        let mut idx = LaunchdIndex::with_dirs(vec![(d.path().to_path_buf(), true)]);
        assert_eq!(idx.lookup(Path::new("/opt/example/syncd")), Some(Job { label: "com.example.sync".into(), daemon: true }));
        assert_eq!(idx.lookup(Path::new("/opt/other")), None);
    }

    #[test]
    fn reads_system_bundle() {
        let b = read_bundle(Path::new("/System/Applications/Calculator.app"));
        assert_eq!(b.signer.as_ref().map(|s| s.id.as_str()), Some("com.apple.calculator"));
    }
}
