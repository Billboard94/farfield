//! Every path farfield reads or writes (§11, P4). `farfield doctor` prints
//! them all. XDG locations are used on macOS too, on purpose: they match the
//! terminal pack's `~/.config/nearfield/`.

use std::env;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct Paths {
    pub home: PathBuf,
    pub config_dir: PathBuf,
    pub state_dir: PathBuf,
    pub runtime_dir: PathBuf,
    /// Whether `release --all` may clear the system-wide Shield rules file
    /// (§10.4) when the bridge is gone. Off for test roots: a test must
    /// never touch the machine's real Shield.
    pub system_shield: bool,
}

impl Paths {
    /// Resolves paths from the environment. `FARFIELD_CONFIG_DIR`,
    /// `FARFIELD_STATE_DIR` and `FARFIELD_RUNTIME_DIR` override, for tests and
    /// for packagers.
    pub fn from_env() -> Self {
        let home = env::var_os("HOME").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("/"));
        let xdg =
            |var: &str, fallback: &str| -> PathBuf { env::var_os(var).map(PathBuf::from).filter(|p| p.is_absolute()).unwrap_or_else(|| home.join(fallback)) };
        let config_dir = env::var_os("FARFIELD_CONFIG_DIR").map(PathBuf::from).unwrap_or_else(|| xdg("XDG_CONFIG_HOME", ".config").join("farfield"));
        let state_dir = env::var_os("FARFIELD_STATE_DIR").map(PathBuf::from).unwrap_or_else(|| xdg("XDG_STATE_HOME", ".local/state").join("farfield"));
        let runtime_dir = env::var_os("FARFIELD_RUNTIME_DIR").map(PathBuf::from).unwrap_or_else(|| default_runtime_dir(&state_dir));
        Paths { home, config_dir, state_dir, runtime_dir, system_shield: true }
    }

    pub fn for_root(root: &Path) -> Self {
        Paths { home: root.to_path_buf(), config_dir: root.join("config"), state_dir: root.join("state"), runtime_dir: root.join("run"), system_shield: false }
    }

    pub fn config_file(&self) -> PathBuf {
        self.config_dir.join("config.toml")
    }
    pub fn trust_file(&self) -> PathBuf {
        self.config_dir.join("trust.toml")
    }
    pub fn rules_file(&self) -> PathBuf {
        self.config_dir.join("rules.toml")
    }
    pub fn blocklist_dir(&self) -> PathBuf {
        self.config_dir.join("blocklists")
    }
    pub fn user_catalogue(&self) -> PathBuf {
        self.config_dir.join("ai_runtimes.toml")
    }
    /// Only written with `history = true`.
    pub fn history_dir(&self) -> PathBuf {
        self.state_dir.join("history")
    }
    /// The live status the running TUI publishes for `status --short` and
    /// `ai`. Lives in a per-user runtime directory and is removed on exit.
    pub fn status_file(&self) -> PathBuf {
        self.runtime_dir.join("status.json")
    }
    /// Farfield Shield's bridge socket (§10.4).
    pub fn shield_socket(&self) -> PathBuf {
        if let Some(p) = env::var_os("FARFIELD_SHIELD_SOCKET") {
            return PathBuf::from(p);
        }
        self.home.join("Library/Application Support/farfield/shield.sock")
    }
    /// farfieldd's socket (§10.3).
    pub fn farfieldd_socket(&self) -> PathBuf {
        env::var_os("FARFIELDD_SOCKET").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("/run/farfield/farfieldd.sock"))
    }
    /// `~/Downloads`, a D1 location.
    pub fn downloads(&self) -> PathBuf {
        self.home.join("Downloads")
    }

    /// Expands a leading `~/`.
    pub fn expand(&self, p: &str) -> PathBuf {
        match p.strip_prefix("~/") {
            Some(rest) => self.home.join(rest),
            None if p == "~" => self.home.clone(),
            None => PathBuf::from(p),
        }
    }
}

fn default_runtime_dir(state_dir: &Path) -> PathBuf {
    if let Some(d) = env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from).filter(|p| p.is_absolute()) {
        return d.join("farfield");
    }
    // macOS: the per-user temporary directory (`/var/folders/.../T/`) is
    // private to the user and cleared on reboot.
    #[cfg(target_os = "macos")]
    if let Some(d) = env::var_os("TMPDIR").map(PathBuf::from).filter(|p| p.is_absolute()) {
        return d.join("farfield");
    }
    state_dir.join("run")
}

/// Creates a directory with mode 0700 if it does not exist.
pub fn ensure_private_dir(dir: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    if dir.is_dir() {
        return Ok(());
    }
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)
}

/// Writes a file atomically (temp file + rename) with mode 0600.
pub fn write_atomic(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let dir = path.parent().ok_or_else(|| std::io::Error::other("path has no parent"))?;
    ensure_private_dir(dir)?;
    let tmp = dir.join(format!(".{}.{}.tmp", path.file_name().and_then(|n| n.to_str()).unwrap_or("f"), std::process::id()));
    {
        let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&tmp)?;
        f.write_all(contents)?;
        f.sync_all().ok();
    }
    std::fs::rename(&tmp, path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expand_tilde() {
        let p = Paths::for_root(Path::new("/home/u"));
        assert_eq!(p.expand("~/.ollama/models"), PathBuf::from("/home/u/.ollama/models"));
        assert_eq!(p.expand("/abs"), PathBuf::from("/abs"));
    }

    #[test]
    fn atomic_write_is_private() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("sub/x.toml");
        write_atomic(&f, b"a = 1").unwrap();
        assert_eq!(std::fs::read_to_string(&f).unwrap(), "a = 1");
        assert_eq!(std::fs::metadata(&f).unwrap().permissions().mode() & 0o777, 0o600);
    }
}
