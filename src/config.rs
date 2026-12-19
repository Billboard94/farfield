//! `config.toml` (§11). Every field has a default, unknown keys are rejected
//! so typos surface, and values are range-checked on load.

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

use crate::net::{Cidr, LanMode, ZoneMap};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SystemMode {
    #[default]
    Quiet,
    Count,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ColorMode {
    #[default]
    Auto,
    Truecolor,
    #[serde(rename = "256")]
    Ansi256,
    None,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AirlockMode {
    Session,
    Always,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AiConfig {
    pub enabled: bool,
    pub sending_bytes: u64,
    pub preroll_s: u64,
    pub grace_s: u64,
    pub merge_gap_s: u64,
    pub cpu_cores: f64,
    pub expect_remote: Vec<String>,
    pub airlock: BTreeMap<String, AirlockMode>,
    /// Model downloads outside a session: down ≥ this many bytes …
    pub download_bytes: u64,
    /// … and down:up ≥ this ratio.
    pub download_ratio: f64,
}

impl Default for AiConfig {
    fn default() -> Self {
        AiConfig {
            enabled: true,
            sending_bytes: 65_536,
            preroll_s: 2,
            grace_s: 3,
            merge_gap_s: 10,
            cpu_cores: 1.0,
            expect_remote: Vec::new(),
            airlock: BTreeMap::new(),
            download_bytes: 50_000_000,
            download_ratio: 50.0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub interval_ms: u64,
    pub window_s: u64,
    pub lan: LanMode,
    pub near_networks: Vec<Cidr>,
    pub system: SystemMode,
    pub noise_floor_b: u64,
    pub exfil_bytes: u64,
    pub exfil_ratio: f64,
    pub linger_s: u64,
    pub history: bool,
    pub color: ColorMode,
    pub tagline: bool,
    /// Pulse the logo's field arcs. The only animation in the UI.
    pub animate: bool,
    /// Set once the first-run explanation of `system` (§7.3) has been shown.
    pub first_run_done: bool,
    pub ai: AiConfig,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            interval_ms: 1000,
            window_s: 60,
            lan: LanMode::Near,
            near_networks: Vec::new(),
            system: SystemMode::Quiet,
            noise_floor_b: 1024,
            exfil_bytes: 26_214_400,
            exfil_ratio: 4.0,
            linger_s: 300,
            history: false,
            color: ColorMode::Auto,
            tagline: true,
            animate: true,
            first_run_done: false,
            ai: AiConfig::default(),
        }
    }
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        match std::fs::read_to_string(path) {
            Ok(s) => Self::parse(&s).with_context(|| format!("in {}", path.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Config::default()),
            Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        let c: Config = toml::from_str(s)?;
        c.validate()?;
        Ok(c)
    }

    pub fn validate(&self) -> Result<()> {
        if !(500..=10_000).contains(&self.interval_ms) {
            bail!("interval_ms must be between 500 and 10000 (F-OBS-1), got {}", self.interval_ms);
        }
        if !(5..=3600).contains(&self.window_s) {
            bail!("window_s must be between 5 and 3600, got {}", self.window_s);
        }
        if !(self.exfil_ratio.is_finite() && self.exfil_ratio > 0.0) {
            bail!("exfil_ratio must be a positive number");
        }
        if !(self.ai.cpu_cores.is_finite() && self.ai.cpu_cores > 0.0) {
            bail!("ai.cpu_cores must be a positive number");
        }
        if !(self.ai.download_ratio.is_finite() && self.ai.download_ratio > 0.0) {
            bail!("ai.download_ratio must be a positive number");
        }
        if self.ai.grace_s == 0 || self.ai.grace_s > 600 {
            bail!("ai.grace_s must be between 1 and 600");
        }
        if self.ai.merge_gap_s > 3600 || self.ai.preroll_s > 60 {
            bail!("ai.merge_gap_s must be ≤ 3600 and ai.preroll_s ≤ 60");
        }
        if self.linger_s == 0 || self.linger_s > 86_400 {
            bail!("linger_s must be between 1 and 86400, got {}", self.linger_s);
        }
        if self.noise_floor_b == 0 {
            bail!("noise_floor_b must be at least 1");
        }
        if self.exfil_bytes == 0 {
            bail!("exfil_bytes must be at least 1");
        }
        if self.ai.sending_bytes == 0 {
            bail!("ai.sending_bytes must be at least 1");
        }
        if self.ai.download_bytes == 0 {
            bail!("ai.download_bytes must be at least 1");
        }
        Ok(())
    }

    pub fn zone_map(&self) -> ZoneMap {
        ZoneMap::new(self.lan, self.near_networks.clone())
    }

    pub fn window_ms(&self) -> u64 {
        self.window_s * 1000
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        let s = toml::to_string_pretty(self)?;
        crate::paths::write_atomic(path, s.as_bytes()).with_context(|| format!("writing {}", path.display()))
    }

    pub fn expects_remote(&self, runtime: &str) -> bool {
        self.ai.expect_remote.iter().any(|r| r.eq_ignore_ascii_case(runtime))
    }

    pub fn airlock_for(&self, runtime: &str) -> Option<AirlockMode> {
        self.ai.airlock.iter().find(|(k, _)| k.eq_ignore_ascii_case(runtime)).map(|(_, v)| *v)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spec_example_parses() {
        let s = r#"
interval_ms     = 1000
window_s        = 60
lan             = "near"
near_networks   = ["100.101.0.0/16"]
system          = "quiet"
noise_floor_b   = 1024
exfil_bytes     = 26_214_400
exfil_ratio     = 4.0
linger_s        = 300
history         = false
color           = "auto"
tagline         = true

[ai]
enabled         = true
sending_bytes   = 65_536
preroll_s       = 2
grace_s         = 3
merge_gap_s     = 10
cpu_cores       = 1.0
expect_remote   = []
airlock         = { "Ollama" = "session" }
"#;
        let c = Config::parse(s).unwrap();
        assert_eq!(c.near_networks.len(), 1);
        assert_eq!(c.airlock_for("ollama"), Some(AirlockMode::Session));
        assert_eq!(c.ai.sending_bytes, 65_536);
    }

    #[test]
    fn empty_is_default() {
        assert_eq!(Config::parse("").unwrap(), Config::default());
    }

    #[test]
    fn rejects_bad_values() {
        assert!(Config::parse("interval_ms = 100").is_err());
        assert!(Config::parse("interval_ms = 20000").is_err());
        assert!(Config::parse("near_networks = [\"nope\"]").is_err());
        assert!(Config::parse("typo_key = 1").is_err());
        assert!(Config::parse("color = \"pink\"").is_err());
        assert!(Config::parse("[ai]\ncpu_cores = -1.0").is_err());
    }

    #[test]
    fn roundtrip() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("config.toml");
        let mut c = Config { color: ColorMode::Ansi256, ..Default::default() };
        c.ai.airlock.insert("Ollama".into(), AirlockMode::Always);
        c.save(&p).unwrap();
        assert_eq!(Config::load(&p).unwrap(), c);
        assert_eq!(Config::load(&d.path().join("missing.toml")).unwrap(), Config::default());
    }
}
