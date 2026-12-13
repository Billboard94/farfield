//! Recognising model files from their paths, and naming models (§9.2).
//!
//! farfield looks only at file *paths* and at small on-disk metadata files
//! (Ollama manifests). It never opens model weights, and never asks a
//! runtime's API (P1, P3).

use std::collections::HashMap;
use std::path::{Component, Path, PathBuf};
use std::time::SystemTime;

const MODEL_EXTS: [&str; 6] = ["gguf", "safetensors", "onnx", "ggml", "mlx", "tflite"];
const BUNDLE_DIR_EXTS: [&str; 2] = ["mlmodelc", "mlpackage"];
/// `.bin`/`.pt`/`.pth`/`.npz` and extension-less blobs only count inside a
/// directory that is known to hold models.
const WEAK_EXTS: [&str; 5] = ["bin", "pt", "pth", "npz", "ckpt"];
const MODEL_DIR_MARKERS: [&str; 10] = [
    ".ollama/models",
    "/usr/share/ollama/",
    ".lmstudio/models",
    ".cache/lm-studio",
    ".cache/huggingface",
    "huggingface/hub",
    "OptGuideOnDeviceModel",
    "/models/",
    ".cache/whisper",
    "Draw Things/Data/Documents/Models",
];

/// Whether a path looks like model weights.
pub fn is_model_file(path: &Path) -> bool {
    let s = path.to_string_lossy();
    if path.components().any(|c| match c {
        Component::Normal(n) => {
            let n = n.to_string_lossy();
            BUNDLE_DIR_EXTS.iter().any(|e| n.ends_with(&format!(".{e}")))
        }
        _ => false,
    }) {
        return true;
    }
    let ext = path.extension().map(|e| e.to_string_lossy().to_ascii_lowercase());
    if let Some(ext) = &ext {
        if MODEL_EXTS.contains(&ext.as_str()) {
            return true;
        }
    }
    let in_model_dir = MODEL_DIR_MARKERS.iter().any(|m| s.contains(m));
    if !in_model_dir {
        return false;
    }
    match &ext {
        Some(e) if WEAK_EXTS.contains(&e.as_str()) => true,
        // Ollama blobs: `.../blobs/sha256-<hex>`; Hugging Face blobs: `.../blobs/<hex>`.
        _ => path.parent().and_then(|p| p.file_name()).is_some_and(|n| n == "blobs"),
    }
}

/// Maps Ollama blob file names (`sha256-<hex>`) to model names (`llama3.1:8b`).
#[derive(Debug, Clone, Default)]
pub struct OllamaIndex {
    pub blobs: HashMap<String, String>,
    pub scanned_at: Option<SystemTime>,
}

impl OllamaIndex {
    /// Reads `manifests/<registry>/<namespace>/<model>/<tag>` files. Each is a
    /// small JSON document listing the model's layers by digest.
    pub fn scan(manifests: &Path) -> Self {
        let mut idx = OllamaIndex { blobs: HashMap::new(), scanned_at: Some(SystemTime::now()) };
        let mut stack = vec![manifests.to_path_buf()];
        let mut files = 0;
        while let Some(dir) = stack.pop() {
            let Ok(rd) = std::fs::read_dir(&dir) else { continue };
            for e in rd.flatten() {
                let p = e.path();
                let Ok(ft) = e.file_type() else { continue };
                if ft.is_dir() {
                    stack.push(p);
                } else if ft.is_file() {
                    files += 1;
                    if files > 5000 {
                        return idx;
                    }
                    // Manifests are a few hundred bytes; refuse anything large.
                    if e.metadata().map(|m| m.len() > 1 << 20).unwrap_or(true) {
                        continue;
                    }
                    if let (Ok(body), Some(name)) = (std::fs::read_to_string(&p), ollama_model_name(manifests, &p)) {
                        for digest in ollama_model_digests(&body) {
                            idx.blobs.insert(digest.replace(':', "-"), name.clone());
                        }
                    }
                }
            }
        }
        idx
    }

    pub fn name_for(&self, blob: &Path) -> Option<&str> {
        let f = blob.file_name()?.to_str()?;
        self.blobs.get(f).map(String::as_str)
    }
}

/// `manifests/registry.ollama.ai/library/llama3.1/8b` → `llama3.1:8b`;
/// other namespaces keep their prefix: `user/model:tag`.
pub fn ollama_model_name(root: &Path, manifest: &Path) -> Option<String> {
    let rel = manifest.strip_prefix(root).ok()?;
    let parts: Vec<String> = rel.components().map(|c| c.as_os_str().to_string_lossy().into_owned()).collect();
    if parts.len() < 3 {
        return None;
    }
    let tag = parts.last()?;
    let model = &parts[parts.len() - 2];
    let ns = &parts[1..parts.len() - 2];
    let registry = &parts[0];
    let prefix = match (registry.as_str(), ns.join("/").as_str()) {
        ("registry.ollama.ai", "library") => String::new(),
        ("registry.ollama.ai", n) => format!("{n}/"),
        (r, n) => format!("{r}/{n}/"),
    };
    Some(format!("{prefix}{model}:{tag}"))
}

/// Digests of the model weight layers in an Ollama manifest.
pub fn ollama_model_digests(body: &str) -> Vec<String> {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(body) else { return Vec::new() };
    v.get("layers")
        .and_then(|l| l.as_array())
        .map(|layers| {
            layers
                .iter()
                .filter(|l| {
                    l.get("mediaType").and_then(|m| m.as_str()).is_some_and(|m| m.ends_with(".model") || m.ends_with(".adapter") || m.ends_with(".projector"))
                })
                .filter_map(|l| l.get("digest").and_then(|d| d.as_str()).map(String::from))
                .collect()
        })
        .unwrap_or_default()
}

/// A readable model name from a weights path.
pub fn model_name(path: &Path, ollama: Option<&OllamaIndex>) -> Option<String> {
    if let Some(n) = ollama.and_then(|i| i.name_for(path)) {
        return Some(n.to_string());
    }
    // Core ML bundles: the bundle's name.
    for c in path.ancestors() {
        if let Some(n) = c.file_name().map(|n| n.to_string_lossy()) {
            for e in BUNDLE_DIR_EXTS {
                if let Some(stem) = n.strip_suffix(&format!(".{e}")) {
                    return Some(stem.to_string());
                }
            }
        }
    }
    let s = path.to_string_lossy();
    // Hugging Face cache: `models--org--name/snapshots/<rev>/file`.
    if let Some(i) = s.find("models--") {
        let rest = &s[i + "models--".len()..];
        let repo = rest.split('/').next().unwrap_or(rest);
        return Some(repo.replacen("--", "/", 1));
    }
    let ext = path.extension().map(|e| e.to_string_lossy().to_ascii_lowercase()).unwrap_or_default();
    let stem = path.file_stem()?.to_string_lossy().into_owned();
    match ext.as_str() {
        "gguf" | "ggml" | "onnx" | "tflite" => Some(stem),
        // Sharded or generic weight files: the containing directory names the model.
        "safetensors" | "bin" | "npz" | "pt" | "pth" | "mlx" => {
            let generic = stem.starts_with("model") || stem.starts_with("weights") || stem.starts_with("pytorch_model") || stem.contains("-of-");
            if generic {
                path.parent().and_then(|p| p.file_name()).map(|n| n.to_string_lossy().into_owned())
            } else {
                Some(stem)
            }
        }
        _ => None,
    }
}

/// Deduplicated, sorted model names for a set of paths.
pub fn model_names(paths: &[PathBuf], ollama: Option<&OllamaIndex>) -> Vec<String> {
    let mut v: Vec<String> = paths.iter().filter_map(|p| model_name(p, ollama)).collect();
    v.sort();
    v.dedup();
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> PathBuf {
        PathBuf::from(s)
    }

    #[test]
    fn recognises_model_files() {
        let yes = [
            "/Users/u/.lmstudio/models/Qwen/qwen2.5-coder-14b-q4_k_m.gguf",
            "/x/model.safetensors",
            "/x/foo.onnx",
            "/x/Model.mlmodelc/weights/weight.bin",
            "/x/thing.mlpackage/Data/com.apple.CoreML/model.mlmodel",
            "/Users/u/.ollama/models/blobs/sha256-6a0746a1ec1aef3e7ec53868f220ff6e389f6f8ef87a01d77c96807de94ca2aa",
            "/usr/share/ollama/.ollama/models/blobs/sha256-ab",
            "/Users/u/.cache/huggingface/hub/models--mlx-community--Llama-3.2-3B-Instruct-4bit/snapshots/abc/model.safetensors",
            "/Users/u/Library/Application Support/Google/Chrome/OptGuideOnDeviceModel/2024.9.25.2033/weights.bin",
            "/srv/models/llama/consolidated.00.pth",
        ];
        for y in yes {
            assert!(is_model_file(&p(y)), "{y}");
        }
        let no = [
            "/usr/lib/libSystem.B.dylib",
            "/tmp/data.bin",
            "/Users/u/Library/Caches/foo.pt.json",
            "/System/Library/Frameworks/Metal.framework/Metal",
            "/Users/u/.ollama/models/manifests/registry.ollama.ai/library/llama3.1/8b",
        ];
        for n in no {
            assert!(!is_model_file(&p(n)), "{n}");
        }
    }

    #[test]
    fn names_models() {
        assert_eq!(model_name(&p("/m/qwen2.5-coder-14b-q4_k_m.gguf"), None).as_deref(), Some("qwen2.5-coder-14b-q4_k_m"));
        assert_eq!(
            model_name(&p("/h/hub/models--mlx-community--Llama-3.2-3B-Instruct-4bit/snapshots/abc/model.safetensors"), None).as_deref(),
            Some("mlx-community/Llama-3.2-3B-Instruct-4bit")
        );
        assert_eq!(model_name(&p("/x/Phi.mlmodelc/weights/weight.bin"), None).as_deref(), Some("Phi"));
        assert_eq!(model_name(&p("/x/my-llama/model-00001-of-00004.safetensors"), None).as_deref(), Some("my-llama"));
        assert_eq!(model_name(&p("/x/blobs/sha256-ab"), None), None);
    }

    #[test]
    fn ollama_manifests() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("manifests");
        let m = root.join("registry.ollama.ai/library/llama3.1/8b-instruct-q4_K_M");
        std::fs::create_dir_all(m.parent().unwrap()).unwrap();
        std::fs::write(
            &m,
            r#"{"schemaVersion":2,"layers":[
                {"mediaType":"application/vnd.ollama.image.model","digest":"sha256:aaa","size":1},
                {"mediaType":"application/vnd.ollama.image.template","digest":"sha256:bbb","size":1}]}"#,
        )
        .unwrap();
        let m2 = root.join("registry.ollama.ai/someone/tiny/latest");
        std::fs::create_dir_all(m2.parent().unwrap()).unwrap();
        std::fs::write(&m2, r#"{"layers":[{"mediaType":"application/vnd.ollama.image.model","digest":"sha256:ccc"}]}"#).unwrap();
        std::fs::write(root.join("registry.ollama.ai/garbage"), "not json").unwrap();

        let idx = OllamaIndex::scan(&root);
        assert_eq!(idx.name_for(&p("/o/blobs/sha256-aaa")), Some("llama3.1:8b-instruct-q4_K_M"));
        assert_eq!(idx.name_for(&p("/o/blobs/sha256-bbb")), None);
        assert_eq!(idx.name_for(&p("/o/blobs/sha256-ccc")), Some("someone/tiny:latest"));
        assert_eq!(model_name(&p("/o/blobs/sha256-aaa"), Some(&idx)).as_deref(), Some("llama3.1:8b-instruct-q4_K_M"));
    }
}
