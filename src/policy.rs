//! The user's decisions: `trust.toml`, `rules.toml` and `blocklists/*.txt`
//! (§11). Plain, human-editable TOML (P4).

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::Path;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::model::{Millis, ServiceId};
use crate::net::Cidr;
use crate::paths::{write_atomic, Paths};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustEntry {
    pub id: ServiceId,
    #[serde(default)]
    pub name: String,
    /// Team ID or executable hash at the time trust was given (D4).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
    #[serde(default)]
    pub since: Millis,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustFile {
    #[serde(default, rename = "trusted")]
    pub entries: Vec<TrustEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SilenceRule {
    pub id: ServiceId,
    #[serde(default)]
    pub name: String,
    /// `None` = always. "Until restart" rules are never written here (F-ACT-8).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until: Option<Millis>,
    #[serde(default)]
    pub lan: bool,
    #[serde(default)]
    pub since: Millis,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DestRule {
    pub cidr: Cidr,
    #[serde(default)]
    pub since: Millis,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RulesFile {
    #[serde(default)]
    pub silence: Vec<SilenceRule>,
    #[serde(default)]
    pub block_dest: Vec<DestRule>,
}

impl RulesFile {
    pub fn active_silence(&self, now: Millis) -> impl Iterator<Item = &SilenceRule> {
        self.silence.iter().filter(move |r| r.until.is_none_or(|u| u > now))
    }

    /// Drops expired timed rules. Returns whether anything changed.
    pub fn prune(&mut self, now: Millis) -> bool {
        let before = self.silence.len();
        self.silence.retain(|r| r.until.is_none_or(|u| u > now));
        before != self.silence.len()
    }

    pub fn upsert_silence(&mut self, rule: SilenceRule) {
        self.silence.retain(|r| r.id != rule.id);
        self.silence.push(rule);
    }

    pub fn remove_silence(&mut self, id: &ServiceId) -> bool {
        let before = self.silence.len();
        self.silence.retain(|r| &r.id != id);
        before != self.silence.len()
    }
}

/// Everything the engine needs from the user's decisions, in lookup form.
#[derive(Debug, Clone, Default)]
pub struct Policy {
    pub trusted: BTreeMap<ServiceId, TrustEntry>,
    /// id → until (None = always / until restart).
    pub silenced: BTreeMap<ServiceId, Option<Millis>>,
    /// D6: user-supplied blocklists.
    pub blocklist: Vec<Cidr>,
    /// Destinations blocked for every service (`b`).
    pub blocked_dests: Vec<Cidr>,
}

impl Policy {
    pub fn is_trusted(&self, id: &ServiceId) -> bool {
        self.trusted.contains_key(id)
    }

    pub fn silenced_until(&self, id: &ServiceId, now: Millis) -> Option<Option<Millis>> {
        match self.silenced.get(id) {
            Some(None) => Some(None),
            Some(Some(u)) if *u > now => Some(Some(*u)),
            _ => None,
        }
    }

    pub fn on_blocklist(&self, ip: IpAddr) -> bool {
        self.blocklist.iter().any(|c| c.contains(ip))
    }
}

pub struct Store {
    pub paths: Paths,
}

impl Store {
    pub fn new(paths: Paths) -> Self {
        Store { paths }
    }

    pub fn load_trust(&self) -> Result<TrustFile> {
        load_toml(&self.paths.trust_file())
    }

    pub fn save_trust(&self, t: &TrustFile) -> Result<()> {
        save_toml(&self.paths.trust_file(), t, "# farfield trusted services. Trust is bound to the identity (§8.2).\n")
    }

    pub fn load_rules(&self) -> Result<RulesFile> {
        load_toml(&self.paths.rules_file())
    }

    pub fn save_rules(&self, r: &RulesFile) -> Result<()> {
        save_toml(&self.paths.rules_file(), r, "# farfield silence and destination rules. The source of truth, pushed to the helper on start.\n")
    }

    /// Reads every `blocklists/*.txt`. Returns the ranges and a warning per
    /// unparseable line (never fails the whole load for one bad line).
    pub fn load_blocklists(&self) -> (Vec<Cidr>, Vec<String>) {
        let dir = self.paths.blocklist_dir();
        let mut out = Vec::new();
        let mut warnings = Vec::new();
        let Ok(rd) = std::fs::read_dir(&dir) else { return (out, warnings) };
        let mut files: Vec<_> = rd.filter_map(|e| e.ok()).map(|e| e.path()).filter(|p| p.extension().is_some_and(|x| x == "txt")).collect();
        files.sort();
        for f in files {
            match std::fs::read_to_string(&f) {
                Ok(s) => {
                    let (cidrs, bad) = parse_blocklist(&s);
                    out.extend(cidrs);
                    for (line, text) in bad {
                        warnings.push(format!("{}:{line}: not an IP or CIDR: {text}", f.display()));
                    }
                }
                Err(e) => warnings.push(format!("{}: {e}", f.display())),
            }
        }
        (out, warnings)
    }

    /// Builds the engine's policy view.
    pub fn policy(&self, now: Millis, session_silences: &BTreeMap<ServiceId, Option<Millis>>) -> Result<(Policy, Vec<String>)> {
        let trust = self.load_trust()?;
        let rules = self.load_rules()?;
        let (blocklist, warnings) = self.load_blocklists();
        let mut p = Policy { blocklist, ..Policy::default() };
        for e in trust.entries {
            p.trusted.insert(e.id.clone(), e);
        }
        for r in rules.active_silence(now) {
            p.silenced.insert(r.id.clone(), r.until);
        }
        for (id, until) in session_silences {
            p.silenced.insert(id.clone(), *until);
        }
        p.blocked_dests = rules.block_dest.iter().map(|d| d.cidr).collect();
        Ok((p, warnings))
    }
}

pub fn parse_blocklist(s: &str) -> (Vec<Cidr>, Vec<(usize, String)>) {
    let mut ok = Vec::new();
    let mut bad = Vec::new();
    for (i, line) in s.lines().enumerate() {
        let t = line.split('#').next().unwrap_or("").trim();
        if t.is_empty() {
            continue;
        }
        match t.parse::<Cidr>() {
            Ok(c) => ok.push(c),
            Err(_) => bad.push((i + 1, t.to_string())),
        }
    }
    (ok, bad)
}

fn load_toml<T: Default + for<'de> Deserialize<'de>>(path: &Path) -> Result<T> {
    match std::fs::read_to_string(path) {
        Ok(s) => toml::from_str(&s).with_context(|| format!("parsing {}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(T::default()),
        Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
    }
}

fn save_toml<T: Serialize>(path: &Path, v: &T, header: &str) -> Result<()> {
    let body = toml::to_string_pretty(v)?;
    write_atomic(path, format!("{header}\n{body}").as_bytes()).with_context(|| format!("writing {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocklist_parsing() {
        let (ok, bad) = parse_blocklist("# comment\n203.0.113.0/24\n\n198.51.100.7 # host\nnope\n2001:db8::/32\n");
        assert_eq!(ok.len(), 3);
        assert_eq!(bad, vec![(5, "nope".to_string())]);
    }

    #[test]
    fn rules_roundtrip_and_expiry() {
        let d = tempfile::tempdir().unwrap();
        let store = Store::new(Paths::for_root(d.path()));
        let mut r = RulesFile::default();
        r.upsert_silence(SilenceRule { id: ServiceId::new("mac", "a"), name: "A".into(), until: None, lan: false, since: 1 });
        r.upsert_silence(SilenceRule { id: ServiceId::new("mac", "b"), name: "B".into(), until: Some(100), lan: false, since: 1 });
        r.upsert_silence(SilenceRule { id: ServiceId::new("mac", "a"), name: "A".into(), until: None, lan: true, since: 2 });
        assert_eq!(r.silence.len(), 2);
        r.block_dest.push(DestRule { cidr: "203.0.113.0/24".parse().unwrap(), since: 1 });
        store.save_rules(&r).unwrap();
        let back = store.load_rules().unwrap();
        assert_eq!(back, r);
        assert_eq!(back.active_silence(50).count(), 2);
        assert_eq!(back.active_silence(150).count(), 1);
        let (p, _) = store.policy(150, &BTreeMap::new()).unwrap();
        assert!(p.silenced_until(&ServiceId::new("mac", "a"), 150).is_some());
        assert!(p.silenced_until(&ServiceId::new("mac", "b"), 150).is_none());
        let mut back = back;
        assert!(back.prune(150));
        assert!(back.remove_silence(&ServiceId::new("mac", "a")));
        assert!(back.silence.is_empty());
    }

    #[test]
    fn trust_roundtrip() {
        let d = tempfile::tempdir().unwrap();
        let store = Store::new(Paths::for_root(d.path()));
        assert!(store.load_trust().unwrap().entries.is_empty());
        let t = TrustFile {
            entries: vec![TrustEntry { id: ServiceId::new("platform", "com.apple.mail"), name: "Mail".into(), fingerprint: Some("apple".into()), since: 5 }],
        };
        store.save_trust(&t).unwrap();
        assert_eq!(store.load_trust().unwrap(), t);
    }
}
