//! Platform-independent probing helpers shared by the collectors: when to
//! scan a process for model files (§15: on process start and every 10 s,
//! never every tick), model naming, and cached executable hashes.

use std::collections::HashMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

use sha2::{Digest, Sha256};

use crate::ai::catalogue::{Candidate, Catalogue};
use crate::ai::models::{self, OllamaIndex};
use crate::model::{Millis, Pid};
use crate::paths::Paths;

pub const MODEL_SCAN_EVERY: Duration = Duration::from_secs(10);
const OLLAMA_RESCAN_EVERY: Duration = Duration::from_secs(60);
/// Executables larger than this are not hashed (D4 falls back to the path).
const HASH_LIMIT: u64 = 512 << 20;

#[derive(Default)]
pub struct AiProber {
    manifests: Vec<PathBuf>,
    ollama: OllamaIndex,
    ollama_at: Option<Instant>,
    scans: HashMap<(Pid, Millis), (Instant, Vec<PathBuf>)>,
    exe_names: Vec<String>,
    bundle_ids: Vec<String>,
}

impl AiProber {
    pub fn new(cat: &Catalogue, paths: &Paths) -> Self {
        let mut manifests: Vec<PathBuf> = cat.entries.iter().filter_map(|e| e.model_names.ollama_manifests.as_deref()).map(|p| paths.expand(p)).collect();
        if let Some(m) = std::env::var_os("OLLAMA_MODELS") {
            manifests.push(PathBuf::from(m).join("manifests"));
        }
        for p in ["/usr/share/ollama/.ollama/models/manifests", "/var/lib/ollama/.ollama/models/manifests"] {
            manifests.push(PathBuf::from(p));
        }
        manifests.sort();
        manifests.dedup();
        AiProber {
            manifests,
            exe_names: cat.entries.iter().flat_map(|e| e.matcher.exe.iter().cloned()).collect(),
            bundle_ids: cat.entries.iter().flat_map(|e| e.matcher.bundle_id.iter().cloned()).collect(),
            ..Default::default()
        }
    }

    /// Catalogue processes are always worth a model scan.
    pub fn is_catalogue(&self, exe_name: &str, bundle_id: Option<&str>) -> bool {
        self.exe_names.iter().any(|n| n == exe_name) || bundle_id.is_some_and(|b| self.bundle_ids.iter().any(|x| x == b))
    }

    pub fn catalogue_match(cat: &Catalogue, exe_name: &str, bundle_id: Option<&str>, unit: Option<&str>) -> bool {
        cat.lookup(&Candidate { exe_name: Some(exe_name), bundle_id, unit }).is_some()
    }

    /// Returns the cached scan, or `None` when a new scan is due.
    pub fn cached(&self, pid: Pid, start: Millis) -> Option<&[PathBuf]> {
        self.scans.get(&(pid, start)).filter(|(at, _)| at.elapsed() < MODEL_SCAN_EVERY).map(|(_, v)| v.as_slice())
    }

    pub fn last(&self, pid: Pid, start: Millis) -> Option<&[PathBuf]> {
        self.scans.get(&(pid, start)).map(|(_, v)| v.as_slice())
    }

    pub fn store(&mut self, pid: Pid, start: Millis, files: Vec<PathBuf>) {
        self.scans.insert((pid, start), (Instant::now(), files));
    }

    /// Drops state for processes that are gone.
    pub fn retain(&mut self, alive: &std::collections::HashSet<(Pid, Millis)>) {
        self.scans.retain(|k, _| alive.contains(k));
    }

    pub fn model_names(&mut self, files: &[PathBuf]) -> Vec<String> {
        if files.is_empty() {
            return Vec::new();
        }
        if files.iter().any(|f| f.parent().and_then(|p| p.file_name()).is_some_and(|n| n == "blobs")) {
            self.refresh_ollama();
        }
        models::model_names(files, Some(&self.ollama))
    }

    fn refresh_ollama(&mut self) {
        if self.ollama_at.is_some_and(|t| t.elapsed() < OLLAMA_RESCAN_EVERY) {
            return;
        }
        self.ollama_at = Some(Instant::now());
        let mut merged = OllamaIndex::default();
        for m in &self.manifests {
            if m.is_dir() {
                merged.blobs.extend(OllamaIndex::scan(m).blobs);
            }
        }
        merged.scanned_at = Some(SystemTime::now());
        self.ollama = merged;
    }
}

/// Keeps only the paths that look like model weights, deduplicated.
pub fn filter_models(paths: impl IntoIterator<Item = PathBuf>) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = paths.into_iter().filter(|p| models::is_model_file(p)).collect();
    v.sort();
    v.dedup();
    v.truncate(32);
    v
}

/// Hashes by file identity (device, inode, size, mtime), so the same path
/// in two mount namespaces (containers) is never confused.
#[derive(Default)]
pub struct InodeHashCache {
    map: HashMap<(u64, u64), (u64, SystemTime, Option<String>)>,
}

impl InodeHashCache {
    /// Hashes the file `open` refers to, e.g. `/proc/<pid>/exe`: the running
    /// image itself, even when its path is in another mount namespace,
    /// private /tmp included, or was deleted.
    pub fn get(&mut self, open: &Path) -> Option<String> {
        use std::os::unix::fs::MetadataExt;
        let md = std::fs::metadata(open).ok()?;
        let mtime = md.modified().ok()?;
        let key = (md.dev(), md.ino());
        if let Some((len, mt, h)) = self.map.get(&key) {
            if *len == md.len() && *mt == mtime {
                return h.clone();
            }
        }
        let h = if md.len() <= HASH_LIMIT { sha256_file(open) } else { None };
        if self.map.len() > 8192 {
            self.map.clear();
        }
        self.map.insert(key, (md.len(), mtime, h.clone()));
        h
    }
}

pub fn sha256_file(path: &Path) -> Option<String> {
    let mut f = std::fs::File::open(path).ok()?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let n = f.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Some(h.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

/// Wall-clock milliseconds now.
pub fn now_ms() -> Millis {
    SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map(|d| d.as_millis() as Millis).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes_and_caches() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("bin");
        std::fs::write(&p, b"abc").unwrap();
        let mut c = InodeHashCache::default();
        assert_eq!(c.get(&p).as_deref(), Some("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
        assert_eq!(c.get(&p).as_deref(), Some("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
        assert_eq!(c.get(&d.path().join("missing")), None);
        // A different file at the same path is a different binary.
        std::fs::remove_file(&p).unwrap();
        std::fs::write(&p, b"abd").unwrap();
        assert_ne!(c.get(&p).as_deref(), Some("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
    }

    #[test]
    fn filters_model_paths() {
        let v = filter_models(vec![PathBuf::from("/x/a.gguf"), PathBuf::from("/usr/lib/libc.so"), PathBuf::from("/x/a.gguf")]);
        assert_eq!(v, vec![PathBuf::from("/x/a.gguf")]);
    }
}
