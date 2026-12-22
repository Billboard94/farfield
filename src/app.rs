//! What the TUI and the CLI share: configuration, the user's decisions, the
//! engine state, the helper connection, and the actions (§8).

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};

use crate::ai::catalogue::Catalogue;
use crate::collector::{self, Collector, Depth};
use crate::config::Config;
use crate::engine::{self, Ctx, Service, State};
use crate::helper::{self, Cap};
use crate::labels::{AsnTable, Labeler};
use crate::model::{CaptureMode, Millis, Mode, Pid, ServiceId};
use crate::net::Cidr;
use crate::paths::Paths;
use crate::policy::{DestRule, Policy, RulesFile, SilenceRule, Store, TrustEntry};
use crate::report::OPEN_FLOWS_NOTE;
use crate::snapshot::Snapshot;

const POLICY_RELOAD: Duration = Duration::from_secs(2);

pub struct App {
    pub paths: Paths,
    pub cfg: Config,
    pub store: Store,
    pub catalogue: Catalogue,
    pub labels: AsnTable,
    /// Why the ASN table is missing, if it is.
    pub labels_note: Option<String>,
    pub policy: Policy,
    /// L-T1: rules.toml as of the last policy reload, so the TUI's rule list
    /// reads them from memory instead of re-reading the file per frame.
    pub rules: RulesFile,
    /// Problems with the user's files, shown in the TUI and `doctor`.
    pub notes: Vec<String>,
    /// "Until restart" silences: never written to rules.toml (F-ACT-8).
    pub session_silences: BTreeMap<ServiceId, Option<Millis>>,
    pub state: State,
    pub mode: Mode,
    pub capture: CaptureMode,
    pub helper: Option<helper::Client>,
    /// Why the helper refused us, when one listens but would not connect
    /// (the Shield's bridge with its filter off, a protocol mismatch).
    pub helper_problem: Option<String>,
    /// Never connect to a helper (M13): `--demo` must not reach a real
    /// farfieldd or Shield, not at load and not through a later reconnect.
    offline: bool,
    pub self_pid: Pid,
    policy_loaded: Option<Instant>,
    airlock: AirlockDriver,
    /// With `history = true`, the TUI's recorder (§11).
    history: Option<crate::history::Recorder>,
}

/// What farfield has asked the helper to airlock, so only changes are sent.
#[derive(Debug, Default)]
struct AirlockDriver {
    /// Runtimes currently airlocked at the helper, as far as we know.
    sealed: std::collections::BTreeSet<ServiceId>,
    /// The helper's own list has been read once (after a crash it may hold
    /// airlocks nobody wants any more).
    reconciled: bool,
    /// After a failed call, wait before trying again.
    retry_at: Option<Instant>,
}

/// The Shield extension's rules file (root-owned; ShieldConstants.rulesPath).
pub const SHIELD_RULES_FILE: &str = "/Library/Application Support/Farfield Shield/rules.json";

/// Deletes the Shield's rules file when the bridge can't be reached,
/// through the standard macOS administrator prompt. The command is fixed:
/// no part of it comes from input. Returns false when there is nothing to
/// clear (no Shield installed, not macOS, or paths under a test root).
pub fn clear_shield_rules_file(paths: &Paths) -> Result<bool> {
    if !cfg!(target_os = "macos") || !paths.system_shield || std::fs::symlink_metadata(SHIELD_RULES_FILE).is_err() {
        return Ok(false);
    }
    let script = format!("do shell script \"/bin/rm -f '{SHIELD_RULES_FILE}'\" with administrator privileges with prompt \"farfield wants to release every rule Farfield Shield enforces.\"");
    let status = std::process::Command::new("/usr/bin/osascript").arg("-e").arg(script).env_clear().status().context("running osascript")?;
    anyhow::ensure!(status.success(), "the administrator prompt was cancelled");
    Ok(true)
}

/// Adds every rule from rules.toml that the helper doesn't hold. Never
/// removes: the helper may also hold "until restart" silences, which are
/// deliberately not in the file. Returns how many rules were re-applied.
pub fn sync_rules(h: &mut helper::Client, file: &crate::policy::RulesFile, now: Millis) -> Result<usize> {
    let held = h.rules()?;
    let mut n = 0;
    for r in file.active_silence(now) {
        let same = held.silenced.iter().any(|s| s.id == r.id && s.until == r.until && s.lan.is_none_or(|l| l == r.lan));
        if !same {
            h.silence(&r.id, r.until, r.lan, false)?;
            n += 1;
        }
    }
    for d in &file.block_dest {
        if !held.blocked_dests.contains(&d.cidr) {
            h.block_dest(d.cidr)?;
            n += 1;
        }
    }
    Ok(n)
}

/// How long a silence lasts (F-ACT-1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SilenceFor {
    Minutes(u64),
    UntilRestart,
    Always,
}

impl SilenceFor {
    pub fn label(self) -> String {
        match self {
            SilenceFor::Minutes(m) if m.is_multiple_of(60) => format!("for {} h", m / 60),
            SilenceFor::Minutes(m) => format!("for {m} min"),
            SilenceFor::UntilRestart => "until restart".into(),
            SilenceFor::Always => "always".into(),
        }
    }
}

/// A guarded service needs a second confirmation (F-ACT-6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Guard {
    pub consequence: &'static str,
    /// Refused without `--force` (the current SSH session).
    pub refuse: bool,
}

pub fn guard(svc: &Service) -> Option<Guard> {
    let exes: Vec<String> = svc.exe_paths.iter().filter_map(|p| p.file_name()).map(|n| n.to_string_lossy().into_owned()).collect();
    guard_names(&svc.display_name, &exes, &svc.id)
}

pub fn guard_names(display_name: &str, exe_names: &[String], id: &ServiceId) -> Option<Guard> {
    let tail = id.value().rsplit('/').next().unwrap_or("").to_lowercase();
    let names: Vec<String> = std::iter::once(display_name.to_lowercase())
        .chain(exe_names.iter().map(|n| n.to_lowercase()))
        .chain(std::iter::once(id.value().to_lowercase()))
        .chain(std::iter::once(tail))
        .collect();
    let has = |list: &[&str]| names.iter().any(|n| list.iter().any(|g| n == g || n.trim_end_matches(".service") == *g));
    if std::env::var_os("SSH_CONNECTION").is_some() && has(&["sshd", "sshd-session", "ssh", "dropbear", "mosh-server"]) {
        return Some(Guard { consequence: "This would cut the connection you're using right now.", refuse: true });
    }
    let table: [(&[&str], &str); 6] = [
        (&["mdnsresponder", "systemd-resolved", "dnsmasq"], "Every app will stop resolving names."),
        (&["trustd", "ocspd"], "Certificate checks will fail; some sites and apps may refuse to load."),
        (&["softwareupdated", "apt", "apt-get", "dnf", "packagekitd", "unattended-upgrade"], "You will stop receiving security updates."),
        (&["nsurlsessiond"], "Background downloads for many apps will stop."),
        (
            &["networkmanager", "systemd-networkd", "dhclient", "dhcpcd", "configd", "timed", "chronyd", "systemd-timesyncd", "ntpd"],
            "Network setup or the clock may break.",
        ),
        (
            &["openvpn", "wireguard-go", "tailscaled", "tailscale", "mullvad-daemon", "nordvpnd", "protonvpn", "wg-quick", "nesessionmanager"],
            "Traffic will fall back outside the VPN or stop, depending on the VPN's kill switch.",
        ),
    ];
    table.iter().find(|(list, _)| has(list)).map(|(_, c)| Guard { consequence: c, refuse: false })
}

impl App {
    pub fn load(paths: Paths) -> Result<Self> {
        Self::load_opts(paths, true)
    }

    /// Loads without ever contacting a helper. `--demo` uses this so the
    /// synthetic scenario cannot drive a real farfieldd through its fixed
    /// `/run/farfield/farfieldd.sock` (M13).
    pub fn load_offline(paths: Paths) -> Result<Self> {
        Self::load_inner(paths, true, false)
    }

    /// `with_labels = false` skips the ASN table, for `status --short`.
    pub fn load_opts(paths: Paths, with_labels: bool) -> Result<Self> {
        Self::load_inner(paths, with_labels, true)
    }

    fn load_inner(paths: Paths, with_labels: bool, connect_helper: bool) -> Result<Self> {
        let cfg = Config::load(&paths.config_file()).with_context(|| format!("reading {}", paths.config_file().display()))?;
        let catalogue = Catalogue::load(&paths.user_catalogue())?;
        let (labels, labels_note) = if with_labels { AsnTable::discover(&paths.home) } else { (AsnTable::default(), None) };
        let store = Store::new(paths.clone());
        let (mut helper, helper_problem) = if connect_helper {
            match helper::try_connect(&paths) {
                Ok(h) => (Some(h), None),
                Err(why) => (None, why),
            }
        } else {
            (None, None)
        };
        if let Some(h) = helper.as_mut() {
            // The Shield classifies flows itself; give it our zones. An old
            // helper without the op keeps its defaults.
            if h.can(&Cap::Silence) {
                let _ = h.zones(cfg.lan, cfg.near_networks.clone());
                // rules.toml is the source of truth (§11, F-ACT-8): re-apply
                // what the helper lost (a reinstall, a cleared rules file).
                if let Ok(rules) = Store::new(paths.clone()).load_rules() {
                    let _ = sync_rules(h, &rules, crate::collector::probe::now_ms());
                }
            }
        }
        let mode = match helper.as_ref().map(|h| h.kind) {
            Some(helper::Kind::Shield) => Mode::WatchShield,
            Some(helper::Kind::Farfieldd) => Mode::WatchFarfieldd,
            None => Mode::WatchOnly,
        };
        let capture =
            if helper.as_ref().is_some_and(|h| h.can(&Cap::Events)) { CaptureMode::EventBased } else { CaptureMode::Sampled { interval_ms: cfg.interval_ms } };
        let now = crate::collector::probe::now_ms();
        let mut app = App {
            paths,
            cfg,
            store,
            catalogue,
            labels,
            labels_note,
            policy: Policy::default(),
            rules: RulesFile::default(),
            notes: Vec::new(),
            session_silences: BTreeMap::new(),
            state: State::new(now),
            mode,
            capture,
            helper,
            helper_problem,
            offline: !connect_helper,
            self_pid: std::process::id(),
            policy_loaded: None,
            airlock: AirlockDriver::default(),
            history: None,
        };
        app.reload_policy(now)?;
        Ok(app)
    }

    pub fn collector(&self, depth: Depth) -> Result<Box<dyn Collector>> {
        let inner = collector::platform(depth, self.cfg.interval_ms, &self.paths, &self.catalogue)?;
        // With a Shield that streams events, every far-field flow is seen,
        // short-lived and delegated ones included (§10.4).
        match &self.helper {
            Some(h) if depth == Depth::Full && h.can(&Cap::Events) => {
                let source = collector::events::Source::live(h.path.clone(), h.kind);
                Ok(Box::new(collector::events::EventMerger::new(inner, source)))
            }
            // farfieldd sees every user's sockets (§10.3); the local
            // collector stands in whenever it is unavailable.
            Some(h) if h.can(&Cap::Attribution) => Ok(Box::new(collector::remote::RemoteCollector::new(h.path.clone(), inner))),
            _ => Ok(inner),
        }
    }

    pub fn reload_policy(&mut self, now: Millis) -> Result<()> {
        let (p, warnings) = self.store.policy(now, &self.session_silences)?;
        self.policy = p;
        // L-T1: cache the rules at the single refresh point so the TUI's rule
        // list reads them from memory instead of re-reading rules.toml per frame.
        self.rules = self.store.load_rules().unwrap_or_default();
        self.notes = warnings;
        self.policy_loaded = Some(Instant::now());
        Ok(())
    }

    /// Feeds one sample through the engine.
    pub fn ingest(&mut self, snap: &Snapshot) {
        if self.policy_loaded.is_none_or(|t| t.elapsed() >= POLICY_RELOAD) {
            if let Err(e) = self.reload_policy(snap.at) {
                self.notes = vec![format!("{e:#}")];
            }
        }
        self.session_silences.retain(|_, u| u.is_none_or(|u| u > snap.at));
        // Event-based when the Shield streams events, or the sample itself
        // says it holds every flow (farfieldd with eBPF). Per sample, so a
        // fallback to sampling shows at once.
        let events = self.helper.as_ref().is_some_and(|h| h.can(&Cap::Events));
        self.capture = if events || snap.every_flow { CaptureMode::EventBased } else { CaptureMode::Sampled { interval_ms: self.cfg.interval_ms } };
        // H1(c): the mode label must follow the helper's actual state, not the
        // session-start one — a dead extension must not keep claiming shield.
        self.mode = match self.helper.as_ref().filter(|h| h.usable()).map(|h| h.kind) {
            Some(helper::Kind::Shield) => Mode::WatchShield,
            Some(helper::Kind::Farfieldd) => Mode::WatchFarfieldd,
            None => Mode::WatchOnly,
        };
        let ctx = Ctx {
            cfg: &self.cfg,
            policy: &self.policy,
            catalogue: &self.catalogue,
            labels: &self.labels as &dyn Labeler,
            self_pid: self.self_pid,
            downloads: self.paths.downloads(),
            capture: self.capture,
            mode: self.mode,
        };
        let prev = std::mem::take(&mut self.state);
        // Text from other processes reaches the terminal: clean it first.
        self.state = if snap.is_clean() {
            engine::evaluate(prev, snap, &ctx)
        } else {
            let mut clean = snap.clone();
            clean.sanitize();
            engine::evaluate(prev, &clean, &ctx)
        };
        self.drive_airlock();
        if let Some(h) = &mut self.history {
            if let Err(e) = h.observe(&self.state, snap.at) {
                // History is optional: a write problem must not stop watching.
                self.notes.push(format!("history is off for this session: {e:#}"));
                self.history = None;
            }
        }
    }

    /// Starts recording history, if `history = true`. Only the TUI does:
    /// it is the long-running watcher, and two recorders would count the
    /// same bytes twice.
    pub fn enable_history(&mut self) {
        if !self.cfg.history {
            return;
        }
        match crate::history::Recorder::open(&self.paths.history_dir(), self.now()) {
            Ok(r) => self.history = Some(r),
            Err(e) => self.notes.push(format!("history is off for this session: {e:#}")),
        }
    }

    /// Writes the open hour (on exit).
    pub fn flush_history(&mut self) {
        if let Some(h) = &mut self.history {
            let _ = h.flush();
        }
    }

    /// History between `from` and `to`, when it is enabled.
    pub fn history(&self, from: Millis, to: Millis) -> Option<crate::history::Loaded> {
        self.cfg.history.then(|| crate::history::load(&self.paths.history_dir(), from, to).unwrap_or_default())
    }

    pub fn now(&self) -> Millis {
        crate::collector::probe::now_ms()
    }

    pub fn service(&self, id: &ServiceId) -> Option<&Service> {
        self.state.services.get(id)
    }

    // ------------------------------------------------------------ trust

    pub fn trust(&mut self, id: &ServiceId, name: &str, fingerprint: Option<String>) -> Result<String> {
        let mut t = self.store.load_trust()?;
        t.entries.retain(|e| &e.id != id);
        t.entries.push(TrustEntry { id: id.clone(), name: name.to_string(), fingerprint, since: self.now() });
        self.store.save_trust(&t)?;
        self.reload_policy(self.now())?;
        Ok(format!("Trusted {name}. It no longer triggers N1–N3; DANGER rules still apply."))
    }

    pub fn revoke(&mut self, id: &ServiceId) -> Result<String> {
        let mut t = self.store.load_trust()?;
        let before = t.entries.len();
        let name = t.entries.iter().find(|e| &e.id == id).map(|e| e.name.clone()).unwrap_or_else(|| id.to_string());
        t.entries.retain(|e| &e.id != id);
        if t.entries.len() == before {
            bail!("{name} is not trusted");
        }
        self.store.save_trust(&t)?;
        self.reload_policy(self.now())?;
        Ok(format!("{name} is no longer trusted."))
    }

    // ---------------------------------------------------------- silence

    fn helper_for(&mut self, cap: Cap) -> Result<&mut helper::Client> {
        if self.helper.as_ref().is_some_and(|h| !h.usable()) {
            self.helper = None;
        }
        if self.helper.is_none() && !self.offline {
            match helper::try_connect(&self.paths) {
                Ok(h) => {
                    self.helper = Some(h);
                    self.helper_problem = None;
                }
                Err(why) => self.helper_problem = why,
            }
        }
        if !self.helper.as_ref().is_some_and(|h| h.can(&cap)) {
            bail!("{}", self.helper_missing_text());
        }
        Ok(self.helper.as_mut().expect("checked above"))
    }

    /// Why nothing enforces rules: the helper's own reason if it gave one.
    pub fn helper_missing_text(&self) -> String {
        helper::unavailable_text(self.helper_problem.as_deref())
    }

    pub fn silence(&mut self, id: &ServiceId, name: &str, how: SilenceFor, lan: bool) -> Result<String> {
        let now = self.now();
        let until = match how {
            SilenceFor::Minutes(m) => Some(now + m * 60_000),
            SilenceFor::UntilRestart | SilenceFor::Always => None,
        };
        // NEW-7: confirm enforcement is available before writing anything, so a
        // save failure cannot leave a rule enforced-but-unresolvable (and `release`
        // can still resolve it); with no helper, no rule is written (F-ACT-7).
        self.helper_for(Cap::Silence)?;
        match how {
            SilenceFor::UntilRestart => {
                self.session_silences.insert(id.clone(), None);
            }
            _ => {
                let mut r = self.store.load_rules()?;
                r.upsert_silence(SilenceRule { id: id.clone(), name: name.to_string(), until, lan, since: now });
                self.store.save_rules(&r)?;
            }
        }
        self.helper_for(Cap::Silence)?.silence(id, until, lan, how == SilenceFor::UntilRestart)?;
        self.reload_policy(now)?;
        Ok(format!("Silenced {name} {}. It keeps running, it just can't reach the far field. `u` undoes it.{OPEN_FLOWS_NOTE}", how.label()))
    }

    pub fn release(&mut self, id: &ServiceId, name: &str) -> Result<String> {
        let mut r = self.store.load_rules()?;
        let in_file = r.silence.iter().any(|s| &s.id == id);
        let in_session = self.session_silences.contains_key(id);
        // M12: a release is only real once the enforcer confirms it. A dead or
        // missing helper must not empty rules.toml and print success — the
        // helper (or the Shield's own rules file) can still be enforcing.
        // Fail closed and leave the file intact so the release can be retried.
        let helper = match self.helper_for(Cap::Silence) {
            Ok(h) => h,
            Err(e) if in_file || in_session => {
                return Err(e.context(format!(
                    "cannot release {name}: no helper is reachable, so the release cannot be confirmed; rules.toml was left unchanged. Use `farfield release --all` to clear Farfield Shield's rules file too."
                )));
            }
            Err(_) => bail!("{name} is not silenced"),
        };
        helper.release(id)?;
        r.remove_silence(id);
        self.session_silences.remove(id);
        if in_file {
            self.store.save_rules(&r)?;
        }
        self.reload_policy(self.now())?;
        Ok(format!("Released {name}. It can reach the far field again."))
    }

    /// `release --all` (S7): every silence and destination rule, in one go.
    pub fn release_all(&mut self) -> Result<String> {
        let mut r = self.store.load_rules()?;
        let n = r.silence.len() + r.block_dest.len() + self.session_silences.len();
        let helper_result = self.helper_for(Cap::Silence).map(|h| h.release_all());
        // deep#1/L-P6: only clear and persist rules.toml once the release is
        // actually honored. A refused helper release must leave the file intact,
        // or the helper keeps enforcing while rules.toml says released.
        match helper_result {
            Ok(Ok(())) => {
                r.silence.clear();
                r.block_dest.clear();
                self.session_silences.clear();
                self.store.save_rules(&r)?;
                self.reload_policy(self.now())?;
                Ok(format!("Released everything ({n} rules). Nothing is silenced or blocked."))
            }
            Ok(Err(e)) => Err(e),
            Err(_) => {
                r.silence.clear();
                r.block_dest.clear();
                self.session_silences.clear();
                self.store.save_rules(&r)?;
                self.reload_policy(self.now())?;
                match clear_shield_rules_file(&self.paths) {
                    // §10.4: the bridge is gone but the extension still enforces
                    // its own rules file. Deleting it releases everything.
                    Ok(true) => Ok(format!("Released everything ({n} rules). Farfield Shield's rules file was cleared; it stops enforcing within a second.")),
                    Ok(false) => Ok(format!("Cleared {n} rules from rules.toml. No helper is running, so nothing was being enforced.")),
                    Err(e) => Err(e.context(
                        "rules.toml is cleared, but Farfield Shield may still enforce its rules: open Farfield Shield, or deactivate it in System Settings",
                    )),
                }
            }
        }
    }

    pub fn block_dest(&mut self, cidr: Cidr) -> Result<String> {
        // NEW-7: confirm enforcement is available before writing anything, so a
        // save failure cannot leave a destination enforced-but-unresolvable.
        self.helper_for(Cap::BlockDest)?;
        let mut r = self.store.load_rules()?;
        r.block_dest.retain(|d| d.cidr != cidr);
        r.block_dest.push(DestRule { cidr, since: self.now() });
        self.store.save_rules(&r)?;
        self.helper_for(Cap::BlockDest)?.block_dest(cidr)?;
        self.reload_policy(self.now())?;
        Ok(format!("Blocked {cidr} for every service.{OPEN_FLOWS_NOTE}"))
    }

    pub fn unblock_dest(&mut self, cidr: Cidr) -> Result<String> {
        let mut r = self.store.load_rules()?;
        let before = r.block_dest.len();
        r.block_dest.retain(|d| d.cidr != cidr);
        if r.block_dest.len() == before {
            bail!("{cidr} is not blocked");
        }
        // M12: do not report success (or drop the file rule) unless the
        // enforcer confirms the unblock. A dead helper can leave the daemon's
        // own rules.json blocking the destination across restarts.
        let helper = self.helper_for(Cap::BlockDest).map_err(|e| {
            e.context(format!("cannot unblock {cidr}: no helper is reachable, so the unblock cannot be confirmed; rules.toml was left unchanged"))
        })?;
        helper.unblock_dest(cidr)?;
        self.store.save_rules(&r)?;
        self.reload_policy(self.now())?;
        Ok(format!("Unblocked {cidr}."))
    }

    // ---------------------------------------------------------- airlock

    /// The runtimes that should be airlocked right now (§9.6): `always`
    /// ones all the time, `session` ones while they are inferring.
    pub fn airlock_wanted(&self) -> std::collections::BTreeSet<ServiceId> {
        self.state
            .ai
            .runtimes
            .values()
            .filter(|rt| match self.cfg.airlock_for(&rt.name) {
                Some(crate::config::AirlockMode::Always) => true,
                Some(crate::config::AirlockMode::Session) => rt.session.as_ref().is_some_and(|s| s.active),
                None => false,
            })
            .flat_map(|rt| rt.members().cloned())
            .collect()
    }

    /// Sends airlock changes to the helper. Failures are retried after 5 s
    /// and reported in the notes; they never stop the watch.
    fn drive_airlock(&mut self) {
        if self.airlock.retry_at.is_some_and(|t| Instant::now() < t) {
            return;
        }
        // NEW-3: helper_for is the sole reconnect path. Using self.helper here
        // would wedge airlock driving after a helper restart: the broken client
        // is never reconnected, so every later op fails immediately.
        // Runs every sample: back off after a failed reconnect instead of
        // dialing (and handshaking with) the helper socket once a second.
        if self.helper_for(Cap::Airlock).is_err() {
            self.airlock.retry_at = Some(Instant::now() + Duration::from_secs(5));
            return;
        }
        let Some(h) = self.helper.as_mut().filter(|h| h.can(&Cap::Airlock)) else { return };
        if !self.airlock.reconciled {
            match h.rules() {
                Ok(r) => {
                    self.airlock.sealed = r.airlocked.into_iter().collect();
                    self.airlock.reconciled = true;
                }
                Err(_) => {
                    self.airlock.retry_at = Some(Instant::now() + Duration::from_secs(5));
                    return;
                }
            }
        }
        let want = self.airlock_wanted();
        let lift = self.airlock_liftable(false);
        let h = self.helper.as_mut().expect("checked above");
        // Fail closed: a seal is lifted only when it is positively known to
        // be unwanted. One we can't map to a detected runtime (an `always`
        // airlock for a runtime that isn't running yet) stays.
        let changes: Vec<(ServiceId, bool)> = want
            .difference(&self.airlock.sealed)
            .map(|id| (id.clone(), true))
            .chain(self.airlock.sealed.iter().filter(|id| !want.contains(*id) && lift.contains(*id)).map(|id| (id.clone(), false)))
            .collect();
        for (id, on) in changes {
            match h.airlock(&id, on) {
                Ok(()) => {
                    if on {
                        self.airlock.sealed.insert(id);
                    } else {
                        self.airlock.sealed.remove(&id);
                    }
                }
                Err(e) => {
                    self.notes.push(format!("airlock {}: {e:#}", if on { "on" } else { "off" }));
                    self.airlock.retry_at = Some(Instant::now() + Duration::from_secs(5));
                    return;
                }
            }
        }
    }

    /// Detected runtimes whose seal may be lifted: no airlock configured
    /// any more, or `session` mode with no active session (or, on exit,
    /// `session` mode at all). Never an `always` one, never an unknown id.
    fn airlock_liftable(&self, exiting: bool) -> std::collections::BTreeSet<ServiceId> {
        use crate::config::AirlockMode;
        self.state
            .ai
            .runtimes
            .values()
            .filter(|rt| match self.cfg.airlock_for(&rt.name) {
                None => true,
                Some(AirlockMode::Always) => false,
                Some(AirlockMode::Session) => exiting || !rt.session.as_ref().is_some_and(|s| s.active),
            })
            .flat_map(|rt| rt.members().cloned())
            .collect()
    }

    /// Lifts session airlocks before farfield exits. `always` ones, and any
    /// seal farfield can't attribute to a session runtime, stay: they hold
    /// while farfield is closed.
    pub fn release_session_airlocks(&mut self) {
        let lift = self.airlock_liftable(true);
        let Some(h) = self.helper.as_mut() else { return };
        for id in self.airlock.sealed.clone().intersection(&lift) {
            if h.airlock(id, false).is_ok() {
                self.airlock.sealed.remove(id);
            }
        }
    }

    pub fn set_airlock(&mut self, runtime: &str, mode: Option<crate::config::AirlockMode>) -> Result<String> {
        let name = self.catalogue.by_name(runtime).map(|e| e.name.clone()).unwrap_or_else(|| runtime.to_string());
        if mode.is_some() {
            // Fail before writing anything: airlock needs enforcement.
            self.helper_for(Cap::Airlock)?;
        }
        self.cfg.ai.airlock.retain(|k, _| !k.eq_ignore_ascii_case(&name));
        let text = match mode {
            Some(m) => {
                self.cfg.ai.airlock.insert(name.clone(), m);
                // NEW-2: the seal op is only sent by drive_airlock while
                // farfield is running, so say so instead of implying the
                // runtime is already sealed.
                match m {
                    crate::config::AirlockMode::Always => {
                        format!("Airlock on for {name}: it can never reach the far field while farfield is running.{OPEN_FLOWS_NOTE}")
                    }
                    crate::config::AirlockMode::Session => {
                        format!("Airlock on for {name}: no far-field traffic while it is inferring and farfield is running.{OPEN_FLOWS_NOTE}")
                    }
                }
            }
            None => format!("Airlock off for {name}."),
        };
        self.cfg.save(&self.paths.config_file())?;
        Ok(text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn svc(name: &str) -> Service {
        Service::new(ServiceId::new("unit", name), name.into(), crate::model::Kind::Daemon, 0)
    }

    #[test]
    fn guards() {
        assert!(guard(&svc("systemd-resolved")).unwrap().consequence.contains("resolving names"));
        assert!(guard(&svc("mDNSResponder")).is_some());
        assert!(guard(&svc("Spotify")).is_none());
        assert!(guard(&svc("tailscaled")).unwrap().consequence.contains("VPN"));
    }

    #[test]
    fn offline_app_never_reaches_a_helper() {
        // M13: a demo loaded offline must not reconnect later either, through
        // drive_airlock (every sample) or an action's helper_for.
        let dir = tempfile::tempdir().unwrap();
        let mut app = App::load_offline(Paths::for_root(dir.path())).unwrap();
        assert!(app.offline);
        app.drive_airlock();
        assert!(app.airlock.retry_at.is_some(), "a failed reconnect backs off");
        assert!(app.helper_for(Cap::Silence).is_err());
        assert!(app.helper.is_none());
    }

    #[test]
    fn unconfirmed_release_keeps_the_rule() {
        // M12: with no helper to confirm the release, a seeded rule must stay
        // in rules.toml and the command must fail instead of claiming success.
        let d = tempfile::tempdir().unwrap();
        let paths = Paths::for_root(d.path());
        let mut app = App::load(paths).unwrap();
        let id = ServiceId::new("mac", "com.evil.svc");
        let mut rules = app.store.load_rules().unwrap();
        rules.silence.push(crate::policy::SilenceRule { id: id.clone(), name: "EvilSvc".into(), until: None, lan: false, since: 0 });
        app.store.save_rules(&rules).unwrap();
        let err = app.release(&id, "EvilSvc").unwrap_err();
        assert!(err.to_string().contains("cannot release"), "{err}");
        let after = app.store.load_rules().unwrap();
        assert_eq!(after.silence.len(), 1, "rules.toml must survive an unconfirmed release");

        let mut rules = after;
        rules.block_dest.push(crate::policy::DestRule { cidr: "203.0.113.0/24".parse().unwrap(), since: 0 });
        app.store.save_rules(&rules).unwrap();
        let err = app.unblock_dest("203.0.113.0/24".parse().unwrap()).unwrap_err();
        assert!(err.to_string().to_lowercase().contains("helper"), "{err}");
        assert_eq!(app.store.load_rules().unwrap().block_dest.len(), 1);
    }

    #[test]
    fn trust_and_silence_without_helper() {
        let d = tempfile::tempdir().unwrap();
        let paths = Paths::for_root(d.path());
        let mut app = App::load(paths).unwrap();
        let id = ServiceId::new("mac", "com.spotify.client");
        app.trust(&id, "Spotify", Some("TEAM".into())).unwrap();
        assert!(app.policy.is_trusted(&id));
        app.revoke(&id).unwrap();
        assert!(!app.policy.is_trusted(&id));
        assert!(app.revoke(&id).is_err());
        // F-ACT-7: without a helper nothing claims to be silenced, and no
        // rule is written.
        let err = app.silence(&id, "Spotify", SilenceFor::Always, false).unwrap_err();
        assert!(err.to_string().to_lowercase().contains("farfield"), "{err}");
        assert!(app.store.load_rules().unwrap().silence.is_empty());
        assert!(app.release(&id, "Spotify").is_err());
        assert!(app.release_all().unwrap().contains("No helper"));
        // Never the machine's real Shield, even when one is installed.
        assert!(!clear_shield_rules_file(&app.paths).unwrap());
    }

    /// A fake Shield that records airlock calls and starts out holding two
    /// seals, as after a crash: an `always` one and one nobody can map.
    fn fake_shield(sock: &std::path::Path) -> std::thread::JoinHandle<Vec<(String, bool)>> {
        use crate::helper::{Ack, HelloReply, Op, Request, RulesReply};
        use std::io::{BufRead, BufReader, Write};
        let listener = std::os::unix::net::UnixListener::bind(sock).unwrap();
        std::thread::spawn(move || {
            let (s, _) = listener.accept().unwrap();
            let mut r = BufReader::new(s.try_clone().unwrap());
            let mut w = s;
            let mut calls = Vec::new();
            let mut line = String::new();
            while r.read_line(&mut line).unwrap_or(0) > 0 {
                let req: Request = serde_json::from_str(&line).unwrap();
                line.clear();
                let reply = match req.op {
                    Op::Hello => serde_json::to_string(&HelloReply { v: 1, caps: vec![Cap::Silence, Cap::Airlock], version: "t".into() }).unwrap(),
                    Op::Rules => serde_json::to_string(&RulesReply {
                        v: 1,
                        silenced: vec![],
                        blocked_dests: vec![],
                        airlocked: vec![ServiceId::new("mac", "com.electron.ollama"), ServiceId::new("path", "/opt/unknown")],
                    })
                    .unwrap(),
                    Op::Airlock { id, on } => {
                        calls.push((id.to_string(), on));
                        serde_json::to_string(&Ack { v: 1, ok: true, error: None }).unwrap()
                    }
                    _ => serde_json::to_string(&Ack { v: 1, ok: true, error: None }).unwrap(),
                };
                writeln!(w, "{reply}").unwrap();
            }
            calls
        })
    }

    fn runtime(id: &str, name: &str, active: Option<bool>) -> crate::engine::ai::Runtime {
        let session = active.map(|a| {
            serde_json::json!({
                "id": 1, "runtime": id, "runtime_name": name, "model": null, "accelerators": [], "started": 0, "ended": null,
                "far_up": 0, "far_down": 0, "far_conns": 0, "far_flows": [], "attempts_blocked": 0, "spawned": [], "callers": [],
                "capture": {"mode": "sampled", "interval_ms": 1000}, "verdict": "silent", "shared": false, "hybrid_label": null,
                "expected_remote": false, "download": false, "active": a
            })
        });
        serde_json::from_value(serde_json::json!({
            "service": id, "name": name, "state": if active == Some(true) { "inferring" } else { "loaded" }, "models": [], "accelerators": [],
            "hybrid": false, "hybrid_label": null, "shared": false, "expect_remote": false, "airlock": null, "ports": [], "callers": [],
            "session": session, "last_signal": null, "last_verdict": null, "last_download": null
        }))
        .unwrap()
    }

    #[test]
    fn capture_follows_each_sample() {
        let dir = tempfile::tempdir().unwrap();
        let mut app = App::load_opts(Paths::for_root(dir.path()), false).unwrap();
        app.helper = None;
        let at = crate::collector::probe::now_ms();
        app.ingest(&Snapshot { at, every_flow: true, ..Snapshot::default() });
        assert_eq!(app.capture, CaptureMode::EventBased, "farfieldd with eBPF");
        // farfieldd went away: the local collector samples again.
        app.ingest(&Snapshot { at: at + 1000, ..Snapshot::default() });
        assert!(matches!(app.capture, CaptureMode::Sampled { .. }));
    }

    #[test]
    fn airlock_fails_closed() {
        use crate::config::AirlockMode;
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("shield.sock");
        let server = fake_shield(&sock);
        let mut app = App::load_opts(Paths::for_root(dir.path()), false).unwrap();
        app.helper = Some(helper::Client::connect(&sock, helper::Kind::Shield).unwrap());
        app.cfg.ai.airlock.insert("Ollama".into(), AirlockMode::Always);
        app.cfg.ai.airlock.insert("LM Studio".into(), AirlockMode::Session);
        let lms = ServiceId::new("mac", "ai.elementlabs.lmstudio");

        // Nothing detected yet: the inherited seals stay (Ollama is
        // `always` but not running; the other can't be attributed).
        app.drive_airlock();
        assert!(app.airlock.sealed.contains(&ServiceId::new("mac", "com.electron.ollama")));
        assert_eq!(app.airlock.sealed.len(), 2);

        // A session starts: sealed. It ends: lifted.
        app.state.ai.runtimes.insert(lms.clone(), runtime(lms.as_str(), "LM Studio", Some(true)));
        app.drive_airlock();
        assert!(app.airlock.sealed.contains(&lms));
        app.state.ai.runtimes.insert(lms.clone(), runtime(lms.as_str(), "LM Studio", Some(false)));
        app.drive_airlock();
        assert!(!app.airlock.sealed.contains(&lms));

        // Exit while a session runs: only the session airlock is lifted.
        app.state.ai.runtimes.insert(lms.clone(), runtime(lms.as_str(), "LM Studio", Some(true)));
        let ollama = ServiceId::new("mac", "com.electron.ollama");
        app.state.ai.runtimes.insert(ollama.clone(), runtime(ollama.as_str(), "Ollama", None));
        app.drive_airlock();
        app.release_session_airlocks();
        assert!(app.airlock.sealed.contains(&ollama), "always stays");
        assert!(app.airlock.sealed.contains(&ServiceId::new("path", "/opt/unknown")), "unknown stays");
        drop(app);
        let calls = server.join().unwrap();
        assert_eq!(
            calls,
            vec![(lms.to_string(), true), (lms.to_string(), false), (lms.to_string(), true), (lms.to_string(), false),],
            "never an `off` for Ollama or the unknown seal"
        );
    }

    #[test]
    fn rules_file_is_pushed_to_the_helper() {
        use crate::helper::{Ack, HelloReply, Op, Request, RulesReply};
        use crate::policy::{DestRule, RulesFile, SilenceRule};
        use std::io::{BufRead, BufReader, Write};
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("h.sock");
        let listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        let server = std::thread::spawn(move || {
            let (s, _) = listener.accept().unwrap();
            let mut r = BufReader::new(s.try_clone().unwrap());
            let mut w = s;
            let mut seen = Vec::new();
            let mut line = String::new();
            while r.read_line(&mut line).unwrap_or(0) > 0 {
                let req: Request = serde_json::from_str(&line).unwrap();
                line.clear();
                let reply = match &req.op {
                    Op::Hello => serde_json::to_string(&HelloReply { v: 1, caps: vec![Cap::Silence], version: "t".into() }).unwrap(),
                    // The helper already holds one of the two silences.
                    Op::Rules => serde_json::to_string(&RulesReply {
                        v: 1,
                        silenced: vec![crate::helper::SilencedRule { id: ServiceId::new("mac", "held"), until: None, lan: Some(false) }],
                        blocked_dests: vec![],
                        airlocked: vec![],
                    })
                    .unwrap(),
                    _ => serde_json::to_string(&Ack { v: 1, ok: true, error: None }).unwrap(),
                };
                seen.push(req.op);
                writeln!(w, "{reply}").unwrap();
            }
            seen
        });
        let mut h = helper::Client::connect(&sock, helper::Kind::Shield).unwrap();
        let rule = |id: &str, until| SilenceRule { id: ServiceId::new("mac", id), name: String::new(), until, lan: false, since: 0 };
        let file = RulesFile {
            silence: vec![rule("held", None), rule("missing", None), rule("expired", Some(5))],
            block_dest: vec![DestRule { cidr: "203.0.113.0/24".parse().unwrap(), since: 0 }],
        };
        assert_eq!(sync_rules(&mut h, &file, 1_000).unwrap(), 2);
        drop(h);
        let seen = server.join().unwrap();
        assert!(seen.iter().any(|o| matches!(o, Op::Silence { id, .. } if id.as_str() == "mac:missing")));
        assert!(!seen.iter().any(|o| matches!(o, Op::Silence { id, .. } if id.as_str() != "mac:missing")), "{seen:?}");
        assert!(seen.iter().any(|o| matches!(o, Op::BlockDest { .. })));
        assert!(!seen.iter().any(|o| matches!(o, Op::Release { .. } | Op::ReleaseAll)), "sync never removes");
    }
}
