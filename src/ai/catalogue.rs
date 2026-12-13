//! The AI runtime catalogue (§9.7).

use std::path::Path;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

pub const SHIPPED: &str = include_str!("../../data/ai_runtimes.toml");

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Match {
    #[serde(default)]
    pub exe: Vec<String>,
    #[serde(default)]
    pub bundle_id: Vec<String>,
    #[serde(default)]
    pub unit: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelNames {
    #[serde(default)]
    pub ollama_manifests: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub name: String,
    #[serde(default, rename = "match")]
    pub matcher: Match,
    #[serde(default)]
    pub ports: Vec<u16>,
    #[serde(default)]
    pub model_names: ModelNames,
    #[serde(default)]
    pub hybrid: bool,
    #[serde(default)]
    pub hybrid_label: Option<String>,
    #[serde(default)]
    pub shared: bool,
    #[serde(default)]
    pub require_model: bool,
    #[serde(default)]
    pub caller: bool,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct File {
    #[serde(default)]
    runtime: Vec<Entry>,
}

#[derive(Debug, Clone, Default)]
pub struct Catalogue {
    pub entries: Vec<Entry>,
}

/// What we know about a process when matching it.
pub struct Candidate<'a> {
    pub exe_name: Option<&'a str>,
    pub bundle_id: Option<&'a str>,
    pub unit: Option<&'a str>,
}

impl Catalogue {
    pub fn shipped() -> Self {
        Self::parse(SHIPPED).expect("shipped catalogue parses (checked by tests)")
    }

    pub fn parse(s: &str) -> Result<Self> {
        let f: File = toml::from_str(s)?;
        Ok(Catalogue { entries: f.runtime })
    }

    /// The shipped catalogue, extended or overridden by the user's file.
    pub fn load(user_file: &Path) -> Result<Self> {
        let mut cat = Self::shipped();
        match std::fs::read_to_string(user_file) {
            Ok(s) => {
                let user = Self::parse(&s).with_context(|| format!("parsing {}", user_file.display()))?;
                cat.merge(user);
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e).with_context(|| format!("reading {}", user_file.display())),
        }
        Ok(cat)
    }

    pub fn merge(&mut self, other: Catalogue) {
        for e in other.entries {
            if let Some(slot) = self.entries.iter_mut().find(|x| x.name.eq_ignore_ascii_case(&e.name)) {
                *slot = e;
            } else {
                self.entries.push(e);
            }
        }
    }

    pub fn lookup(&self, c: &Candidate<'_>) -> Option<&Entry> {
        self.entries.iter().find(|e| {
            c.bundle_id.is_some_and(|b| e.matcher.bundle_id.iter().any(|x| x == b))
                || c.exe_name.is_some_and(|n| e.matcher.exe.iter().any(|x| x == n))
                || c.unit.is_some_and(|u| e.matcher.unit.iter().any(|x| x == u))
        })
    }

    pub fn by_name(&self, name: &str) -> Option<&Entry> {
        self.entries.iter().find(|e| e.name.eq_ignore_ascii_case(name))
    }

    pub fn all_ports(&self) -> impl Iterator<Item = u16> + '_ {
        self.entries.iter().flat_map(|e| e.ports.iter().copied())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shipped_catalogue_is_valid() {
        let c = Catalogue::shipped();
        assert!(c.entries.len() >= 17);
        for e in &c.entries {
            assert!(!e.name.is_empty());
        }
        let o = c.lookup(&Candidate { exe_name: Some("ollama"), bundle_id: None, unit: None }).unwrap();
        assert_eq!(o.name, "Ollama");
        assert_eq!(o.ports, vec![11434]);
        assert!(o.model_names.ollama_manifests.is_some());
        let ai = c.by_name("apple intelligence").unwrap();
        assert!(ai.hybrid);
        let chrome = c.lookup(&Candidate { exe_name: Some("Google Chrome Helper"), bundle_id: Some("com.google.Chrome"), unit: None }).unwrap();
        assert!(chrome.shared && chrome.require_model);
        assert!(c.lookup(&Candidate { exe_name: Some("bash"), bundle_id: None, unit: None }).is_none());
        assert!(c.by_name("Open WebUI").unwrap().caller);
    }

    #[test]
    fn user_entries_override_and_extend() {
        let mut c = Catalogue::shipped();
        let user = Catalogue::parse(
            r#"
[[runtime]]
name = "ollama"
match.exe = ["my-ollama"]
ports = [1]

[[runtime]]
name = "My Runtime"
match.exe = ["myrt"]
"#,
        )
        .unwrap();
        let n = c.entries.len();
        c.merge(user);
        assert_eq!(c.entries.len(), n + 1);
        assert!(c.lookup(&Candidate { exe_name: Some("ollama"), bundle_id: None, unit: None }).is_none());
        assert_eq!(c.lookup(&Candidate { exe_name: Some("my-ollama"), bundle_id: None, unit: None }).unwrap().ports, vec![1]);
        assert!(c.by_name("My Runtime").is_some());
    }

    #[test]
    fn rejects_unknown_keys() {
        assert!(Catalogue::parse("[[runtime]]\nname='x'\nbogus=1").is_err());
    }
}
