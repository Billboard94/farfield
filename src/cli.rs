//! The scriptable CLI (§14). Every command prints plain text by default and
//! JSON with `--json`; `status` exits 0/1/2 for PRIVATE/NOISY/DANGER.

use std::io::{IsTerminal, Write};
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};

use crate::app::{self, App, SilenceFor};
use crate::collector::{Collector, Depth, FixtureCollector};
use crate::config::AirlockMode;
use crate::format;
use crate::model::{Level, Millis, ServiceId};
use crate::present;
use crate::statefile::{self, ServiceSummary, Status};

#[derive(Debug, Parser)]
#[command(name = "farfield", version, about = "See which services talk to the far field. Silence the ones that shouldn't.", long_about = None)]
pub struct Cli {
    #[command(subcommand)]
    pub cmd: Option<Cmd>,
    /// Replay recorded snapshots (JSON lines) instead of watching this
    /// machine: for demos and bug reports.
    #[arg(long, global = true, value_name = "FILE")]
    pub fixture: Option<PathBuf>,
    /// Run as root anyway. Diagnostics only (SEC-1).
    #[arg(long, global = true)]
    pub i_know: bool,
    /// TUI: show a synthetic two-minute scenario instead of this machine.
    #[arg(long)]
    pub demo: bool,
    /// TUI: do not animate the logo.
    #[arg(long)]
    pub still: bool,
    /// TUI: record every snapshot to FILE (JSON lines), for bug reports.
    #[arg(long, value_name = "FILE", hide = true)]
    pub record: Option<PathBuf>,
}

#[derive(Debug, Subcommand)]
pub enum Cmd {
    /// Field level and reasons. Exit code 0 PRIVATE, 1 NOISY, 2 DANGER.
    Status {
        /// One word, fast (for prompts).
        #[arg(long)]
        short: bool,
        #[arg(long)]
        json: bool,
    },
    /// Services talking to the far field (every service with --all).
    List {
        #[arg(long)]
        json: bool,
        #[arg(long)]
        all: bool,
    },
    /// Block a service's far-field traffic. It keeps running.
    Silence {
        /// ServiceId or a unique name prefix.
        service: String,
        /// How long, e.g. 15m, 1h. Default: always.
        #[arg(long = "for", value_name = "DURATION", conflicts_with = "until_restart")]
        duration: Option<String>,
        /// Until the helper restarts (never written to rules.toml).
        #[arg(long)]
        until_restart: bool,
        /// Also block near-field (LAN) traffic.
        #[arg(long)]
        lan: bool,
        /// Silence even the service carrying this SSH session.
        #[arg(long)]
        force: bool,
        /// Do not ask for confirmation of guarded services.
        #[arg(long, short = 'y')]
        yes: bool,
    },
    /// Undo a silence.
    Release {
        service: Option<String>,
        /// Release every silence and destination rule.
        #[arg(long, conflicts_with = "service")]
        all: bool,
    },
    /// Trust a service: it no longer triggers N1–N3. DANGER rules still apply.
    Trust {
        service: Option<String>,
        /// Take trust back.
        #[arg(long, value_name = "SERVICE", conflicts_with = "service")]
        revoke: Option<String>,
    },
    /// Current silence and destination rules.
    Rules {
        #[arg(long)]
        json: bool,
    },
    /// Capabilities, helper state, paths, limitations, P1 self-check.
    Doctor {
        #[arg(long)]
        json: bool,
    },
    /// Local AI runtimes, their state, model and current session.
    Ai {
        #[command(subcommand)]
        sub: Option<AiCmd>,
        #[arg(long)]
        json: bool,
    },
    /// Far-field totals per service from history (needs `history = true`).
    History {
        /// How far back, e.g. 24h, 7d (at most 30d).
        #[arg(long, default_value = "7d")]
        since: String,
        #[arg(long)]
        json: bool,
    },
    /// Block a runtime's far-field traffic while it infers (or always).
    Airlock {
        runtime: Option<String>,
        /// Always, not only during sessions.
        #[arg(long)]
        always: bool,
        /// Turn airlock off for a runtime.
        #[arg(long, value_name = "RUNTIME", conflicts_with = "runtime")]
        off: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
pub enum AiCmd {
    /// The silence receipt (§9.8).
    Report {
        /// How far back, e.g. 24h, 7d.
        #[arg(long, default_value = "24h")]
        since: String,
        #[arg(long)]
        json: bool,
    },
}

/// Exit code for errors in `status` (0–2 are levels).
pub const STATUS_ERROR: i32 = 3;

pub fn run(cli: &Cli, cmd: &Cmd) -> Result<i32> {
    let paths = crate::paths::Paths::from_env();
    match cmd {
        Cmd::Status { short, json } => status(paths, cli, *short, *json),
        Cmd::List { json, all } => list(paths, cli, *json, *all),
        Cmd::Silence { service, duration, until_restart, lan, force, yes } => {
            let how = match (duration, until_restart) {
                (Some(d), _) => SilenceFor::Minutes(format::parse_duration(d).map_err(anyhow::Error::msg)?.div_ceil(60).max(1)),
                (None, true) => SilenceFor::UntilRestart,
                (None, false) => SilenceFor::Always,
            };
            silence(paths, cli, service, how, *lan, *force, *yes)
        }
        Cmd::Release { service, all } => {
            let mut app = App::load(paths)?;
            if *all {
                println!("{}", app.release_all()?);
                return Ok(0);
            }
            let Some(q) = service else { bail!("name a service, or use --all") };
            let rules = app.store.load_rules()?;
            let cands: Vec<(ServiceId, String)> = rules
                .silence
                .iter()
                .map(|r| (r.id.clone(), if r.name.is_empty() { r.id.to_string() } else { r.name.clone() }))
                .chain(app.session_silences.keys().map(|id| (id.clone(), id.to_string())))
                .collect();
            let (id, name) = match resolve(q, &cands) {
                Ok(x) => x,
                Err(_) if ServiceId::parse(q).is_ok() => (ServiceId::parse(q).map_err(anyhow::Error::msg)?, q.clone()),
                Err(e) => return Err(e),
            };
            println!("{}", app.release(&id, &name)?);
            Ok(0)
        }
        Cmd::Trust { service, revoke } => {
            if let Some(q) = revoke {
                let mut app = App::load(paths)?;
                let t = app.store.load_trust()?;
                let cands: Vec<(ServiceId, String)> =
                    t.entries.iter().map(|e| (e.id.clone(), if e.name.is_empty() { e.id.to_string() } else { e.name.clone() })).collect();
                let (id, _) = resolve(q, &cands)?;
                println!("{}", app.revoke(&id)?);
                return Ok(0);
            }
            let Some(q) = service else { bail!("name a service to trust, or --revoke one") };
            let (mut app, st) = observe_status(paths, cli, Depth::Quick)?;
            let svc = pick(&st, q)?;
            println!("{}", app.trust(&svc.id, &svc.name, svc.fingerprint.clone())?);
            Ok(0)
        }
        Cmd::Rules { json } => rules(paths, *json),
        Cmd::Doctor { json } => {
            let mut app = App::load(paths)?;
            let r = crate::doctor::run(&mut app)?;
            if *json {
                println!("{}", serde_json::to_string_pretty(&r)?);
            } else {
                print!("{}", crate::doctor::render(&r));
            }
            Ok(if r.self_check.ok { 0 } else { 1 })
        }
        Cmd::Ai { sub: None, json } => ai(paths, cli, *json),
        Cmd::Ai { sub: Some(AiCmd::Report { since, json }), .. } => ai_report(paths, cli, since, *json),
        Cmd::History { since, json } => history(paths, since, *json),
        Cmd::Airlock { runtime, always, off } => {
            let mut app = App::load(paths)?;
            let text = match (runtime, off) {
                (_, Some(r)) => app.set_airlock(r, None)?,
                (Some(r), None) => app.set_airlock(r, Some(if *always { AirlockMode::Always } else { AirlockMode::Session }))?,
                (None, None) => bail!("name a runtime, e.g. `farfield airlock Ollama`"),
            };
            println!("{text}");
            Ok(0)
        }
    }
}

/// A live instance's status, or a fresh observation: two samples one
/// interval apart so rates and new connections are real.
fn observe_status(paths: crate::paths::Paths, cli: &Cli, depth: Depth) -> Result<(App, Status)> {
    let mut app = App::load(paths)?;
    if cli.fixture.is_none() {
        if let Some(s) = statefile::read_fresh(&app.paths, app.now()) {
            return Ok((app, s));
        }
    }
    observe(&mut app, cli, depth, 2)?;
    let st = Status::from_state(&app.state, app.cfg.linger_s * 1000);
    Ok((app, st))
}

fn observe(app: &mut App, cli: &Cli, depth: Depth, samples: usize) -> Result<()> {
    let mut c: Box<dyn Collector> = match &cli.fixture {
        Some(f) => Box::new(FixtureCollector::load(f)?),
        None => app.collector(depth)?,
    };
    for i in 0..samples {
        if i > 0 && cli.fixture.is_none() && !c.paced() {
            std::thread::sleep(Duration::from_millis(app.cfg.interval_ms));
        }
        match c.sample() {
            Ok(s) => app.ingest(&s),
            Err(e) if cli.fixture.is_some() && e.to_string().contains("exhausted") => break,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn status(paths: crate::paths::Paths, cli: &Cli, short: bool, json: bool) -> Result<i32> {
    let now = crate::collector::probe::now_ms();
    let live = if cli.fixture.is_none() { statefile::read_fresh(&paths, now) } else { None };
    let probe_paths = paths.clone();
    let st = match live {
        Some(s) => s,
        None if short => {
            // §14: one quick sample. An empty baseline before it makes every
            // live far-field flow count, so talkers show up as NOISY.
            let mut app = App::load_opts(paths, false)?;
            let snap = match &cli.fixture {
                Some(f) => FixtureCollector::load(f)?.sample()?,
                None => app.collector(Depth::Quick)?.sample()?,
            };
            let base = crate::snapshot::Snapshot { at: snap.at.saturating_sub(app.cfg.interval_ms), process_count: snap.process_count, ..Default::default() };
            app.ingest(&base);
            app.ingest(&snap);
            Status::from_state(&app.state, app.cfg.linger_s * 1000)
        }
        None => observe_status(paths, cli, Depth::Quick)?.1,
    };
    // Watching only although a helper listens: say why instead of hiding it
    // (the Shield's bridge runs but its filter is off, a version mismatch).
    let helper_problem =
        if st.mode == crate::model::Mode::WatchOnly.label() && cli.fixture.is_none() { crate::helper::try_connect(&probe_paths).err().flatten() } else { None };
    if json {
        #[derive(serde::Serialize)]
        struct Out<'a> {
            level: Level,
            meaning: &'a str,
            reasons: &'a [crate::model::Reason],
            talkers: usize,
            far_up_bps: f64,
            far_down_bps: f64,
            mode: &'a str,
            #[serde(skip_serializing_if = "Option::is_none")]
            helper_problem: Option<&'a str>,
            at: Millis,
        }
        println!(
            "{}",
            serde_json::to_string_pretty(&Out {
                level: st.level,
                meaning: st.level.meaning(),
                reasons: &st.reasons,
                talkers: st.talkers,
                far_up_bps: st.far_up_bps,
                far_down_bps: st.far_down_bps,
                mode: &st.mode,
                helper_problem: helper_problem.as_deref(),
                at: st.at
            })?
        );
    } else if short {
        println!("{}", st.level.short());
    } else {
        println!("{} {}  {}", present::gauge(st.level), st.level.word(), st.level.meaning());
        println!(
            "near field {} processes · far field {} talker{} · ↑ {} ↓ {} · {}",
            st.process_count,
            st.talkers,
            if st.talkers == 1 { "" } else { "s" },
            format::rate(st.far_up_bps),
            format::rate(st.far_down_bps),
            st.mode
        );
        if let Some(why) = &helper_problem {
            println!("{}", crate::helper::unavailable_text(Some(why)));
        }
        if st.reasons.is_empty() {
            println!("\n{}", present::EMPTY_PRIVATE);
        } else {
            println!();
            for r in &st.reasons {
                let ack = if r.acknowledged { "  (acknowledged)" } else { "" };
                println!("  {:?}  {}{ack}", r.rule, r.text);
            }
        }
    }
    Ok(st.level.exit_code())
}

fn list(paths: crate::paths::Paths, cli: &Cli, json: bool, all: bool) -> Result<i32> {
    let (_app, st) = observe_status(paths, cli, Depth::Quick)?;
    let mut rows: Vec<&ServiceSummary> = st.services.iter().filter(|s| all || s.talker || s.level > Level::Private || !s.exposures.is_empty()).collect();
    rows.sort_by(|a, b| b.level.cmp(&a.level).then((b.up_bps + b.down_bps).total_cmp(&(a.up_bps + a.down_bps))).then(a.name.cmp(&b.name)));
    if json {
        println!("{}", serde_json::to_string_pretty(&rows)?);
        return Ok(0);
    }
    if rows.is_empty() {
        println!("{}", present::EMPTY_PRIVATE);
        return Ok(0);
    }
    let w = rows.iter().map(|r| r.name.chars().count()).max().unwrap_or(7).clamp(7, 32);
    println!("{:<8} {:<w$} {:<7} {:<3} {:>10} {:>10} {:>5}  REACHES", "LEVEL", "SERVICE", "KIND", "DIR", "↑/s", "↓/s", "CONN");
    for r in rows {
        let (g, word) = present::row_tag(r.level, &r.trust, r.kind, r.talker);
        let name = if r.ai { format!("◆ {}", r.name) } else { r.name.clone() };
        let reaches = if !r.exposures.is_empty() && r.far_conns == 0 { format!("listening on {}", r.exposures[0]) } else { present::reaches(&r.reaches, 3) };
        println!(
            "{g} {word:<6} {:<w$} {:<7} {:<3} {:>10} {:>10} {:>5}  {reaches}",
            format::truncate(&name, w),
            r.kind.label(),
            present::dir_arrow(r.up_bps, r.down_bps),
            format::rate(r.up_bps),
            format::rate(r.down_bps),
            r.far_conns,
        );
    }
    Ok(0)
}

/// Resolves a query to one candidate (§14): an exact ServiceId, an exact
/// name, or a unique case-insensitive name prefix.
pub fn resolve(q: &str, cands: &[(ServiceId, String)]) -> Result<(ServiceId, String)> {
    if let Some(c) = cands.iter().find(|(id, _)| id.as_str() == q) {
        return Ok(c.clone());
    }
    let ql = q.to_lowercase();
    let exact: Vec<_> = cands.iter().filter(|(_, n)| n.to_lowercase() == ql).collect();
    if exact.len() == 1 {
        return Ok(exact[0].clone());
    }
    let mut pre: Vec<_> = cands.iter().filter(|(_, n)| n.to_lowercase().starts_with(&ql)).collect();
    pre.dedup_by(|a, b| a.0 == b.0);
    match pre.len() {
        1 => Ok(pre[0].clone()),
        0 => bail!("no service matches `{q}`"),
        _ => {
            let list: Vec<String> = pre.iter().map(|(id, n)| format!("  {n}  ({id})")).collect();
            bail!("`{q}` matches more than one service:\n{}", list.join("\n"))
        }
    }
}

fn pick<'a>(st: &'a Status, q: &str) -> Result<&'a ServiceSummary> {
    let cands: Vec<(ServiceId, String)> = st.services.iter().map(|s| (s.id.clone(), s.name.clone())).collect();
    let (id, _) = resolve(q, &cands)?;
    st.services.iter().find(|s| s.id == id).context("service vanished")
}

fn confirm(question: &str) -> Result<bool> {
    if !std::io::stdin().is_terminal() {
        return Ok(false);
    }
    print!("{question} [y/N] ");
    std::io::stdout().flush()?;
    let mut line = String::new();
    std::io::stdin().read_line(&mut line)?;
    Ok(matches!(line.trim(), "y" | "Y" | "yes"))
}

fn silence(paths: crate::paths::Paths, cli: &Cli, q: &str, how: SilenceFor, lan: bool, force: bool, yes: bool) -> Result<i32> {
    let (mut app, st) = observe_status(paths, cli, Depth::Quick)?;
    let (id, name) = match pick(&st, q) {
        Ok(s) => (s.id.clone(), s.name.clone()),
        Err(e) => match ServiceId::parse(q) {
            Ok(id) => (id, q.to_string()),
            Err(_) => return Err(e),
        },
    };
    if id == ServiceId::self_id() {
        bail!("farfield makes no network connections; there is nothing to silence");
    }
    if let Some(g) = app::guard_names(&name, &[], &id) {
        if g.refuse && !force {
            bail!("{} Use --force if you really mean it.", g.consequence);
        }
        if !g.refuse && !yes && !confirm(&format!("Silence {name}? {}", g.consequence))? {
            bail!("not silenced: {name} is guarded. {} Pass --yes to confirm.", g.consequence);
        }
    }
    println!("{}", app.silence(&id, &name, how, lan)?);
    Ok(0)
}

fn rules(paths: crate::paths::Paths, json: bool) -> Result<i32> {
    let mut app = App::load(paths)?;
    let r = app.store.load_rules()?;
    // NEW-4: a watch-only helper answers Op::Rules but cannot enforce; only a
    // helper with the Silence capability counts as enforcing.
    let enforced = app.helper.as_mut().filter(|h| h.can(&crate::helper::Cap::Silence)).and_then(|h| h.rules().ok());
    if json {
        #[derive(serde::Serialize)]
        struct Out<'a> {
            file: &'a crate::policy::RulesFile,
            helper: Option<crate::helper::RulesReply>,
        }
        println!("{}", serde_json::to_string_pretty(&Out { file: &r, helper: enforced })?);
        return Ok(0);
    }
    if r.silence.is_empty() && r.block_dest.is_empty() && enforced.as_ref().is_none_or(|h| h.silenced.is_empty() && h.blocked_dests.is_empty()) {
        println!("No rules. Nothing is silenced or blocked.");
    }
    for s in &r.silence {
        let until = s.until.map(|u| format!("until {}", format::local_datetime(u))).unwrap_or_else(|| "always".into());
        let name = if s.name.is_empty() { s.id.to_string() } else { s.name.clone() };
        println!("✕ silence  {name}  ({})  {until}{}", s.id, if s.lan { " · LAN too" } else { "" });
    }
    for d in &r.block_dest {
        println!("✕ block    {}  for every service", d.cidr);
    }
    if let Some(h) = enforced {
        for s in h.silenced.iter().filter(|s| !r.silence.iter().any(|x| x.id == s.id)) {
            println!("✕ silence  {}  until restart (helper only)", s.id);
        }
    } else if !r.silence.is_empty() || !r.block_dest.is_empty() {
        match app.helper_problem {
            Some(_) => println!("\nThese rules are not enforced. {}", app.helper_missing_text()),
            None => println!("\nNo helper is running, so these rules are not enforced. {}", app.helper_missing_text()),
        }
    }
    Ok(0)
}

fn ai(paths: crate::paths::Paths, cli: &Cli, json: bool) -> Result<i32> {
    let (_app, st) = observe_status(paths, cli, Depth::Full)?;
    if json {
        #[derive(serde::Serialize)]
        struct Out<'a> {
            runtimes: &'a [crate::engine::ai::Runtime],
            sessions: &'a [crate::engine::ai::InferenceSession],
        }
        println!("{}", serde_json::to_string_pretty(&Out { runtimes: &st.runtimes, sessions: &st.sessions })?);
        return Ok(0);
    }
    if st.runtimes.is_empty() {
        println!("No local AI runtime is loaded.");
        return Ok(0);
    }
    let sampled = st.capture.starts_with("sampled");
    for r in &st.runtimes {
        let state = match r.state {
            crate::engine::ai::RuntimeState::Inferring => "◆ inferring",
            crate::engine::ai::RuntimeState::Loaded => "◇ loaded",
        };
        let model = r.models.first().cloned().unwrap_or_else(|| "model unknown".into());
        let accel: Vec<&str> = r.accelerators.iter().map(|a| a.label()).collect();
        println!("{state:<12} {} · {model}{}", r.name, if accel.is_empty() { String::new() } else { format!(" · {}", accel.join(" ")) });
        if let Some(s) = &r.session {
            println!(
                "             session {} · far field {} ↑ · {} ↓ · {}",
                format::clock(s.duration_ms(st.at) / 1000),
                format::bytes(s.far_up),
                format::bytes(s.far_down),
                crate::engine::ai::verdict_label(
                    s.verdict,
                    if sampled { crate::model::CaptureMode::Sampled { interval_ms: st.interval_ms } } else { crate::model::CaptureMode::EventBased }
                )
            );
        } else if let Some(v) = r.last_verdict {
            println!("             last session: {}", v.word());
        }
        if !r.callers.is_empty() {
            println!("             callers: {}", r.callers.join(", "));
        }
        if let Some(a) = r.airlock {
            println!("             airlock: {a:?}");
        }
    }
    if sampled {
        println!("\n{}", crate::report::SAMPLED_NOTE);
    }
    Ok(0)
}

fn ai_report(paths: crate::paths::Paths, cli: &Cli, since: &str, json: bool) -> Result<i32> {
    let secs = format::parse_duration(since).map_err(anyhow::Error::msg)?;
    let app = App::load(paths)?;
    let now = app.now();
    let from = now.saturating_sub(secs * 1000);
    let live = if cli.fixture.is_none() { statefile::read_fresh(&app.paths, now) } else { None };
    // Finished sessions from history, then the running farfield's, which
    // are newer and include the one in progress.
    let mut sessions = app.history(from, now).map(|h| h.sessions).unwrap_or_default();
    let capture = match &live {
        Some(st) => {
            for s in &st.sessions {
                sessions.retain(|h| !(h.runtime == s.runtime && h.started == s.started));
                sessions.push(s.clone());
            }
            st.capture.clone()
        }
        None if app.cfg.history => sessions.last().map(|s| s.capture.describe()).unwrap_or_else(|| "from history".into()),
        None => bail!(
            "no farfield is running, and history is off. Sessions live in the running farfield's memory (P4): start `farfield` and run this from another terminal, or set `history = true` in config.toml to keep them."
        ),
    };
    sessions.sort_by_key(|s| s.started);
    let sampled = capture.starts_with("sampled");
    let r = crate::report::build(&sessions, from, now, &capture, sampled);
    if json {
        println!("{}", serde_json::to_string_pretty(&r)?);
    } else {
        print!("{}", crate::report::render_text(&r));
    }
    Ok(0)
}

fn history(paths: crate::paths::Paths, since: &str, json: bool) -> Result<i32> {
    let secs = format::parse_duration(since).map_err(anyhow::Error::msg)?.min(crate::history::RETENTION_DAYS * 86_400);
    let app = App::load(paths)?;
    let now = app.now();
    let Some(h) = app.history(now.saturating_sub(secs * 1000), now) else {
        bail!("history is off (P4). Set `history = true` in {} to keep 30 days of hourly totals.", app.paths.config_file().display());
    };
    let totals = h.per_service();
    if json {
        println!("{}", serde_json::to_string_pretty(&totals)?);
        return Ok(0);
    }
    if totals.is_empty() {
        println!("No far-field traffic recorded in the last {since}. History counts only while farfield runs.");
        return Ok(0);
    }
    println!("{:<28} {:>10} {:>10} {:>9}  SINCE", "SERVICE", "↑", "↓", "BLOCKED");
    for t in &totals {
        println!(
            "{:<28} {:>10} {:>10} {:>9}  {}",
            format::truncate(&format::printable(&t.name), 28),
            format::bytes(t.up),
            format::bytes(t.down),
            t.attempts,
            format::local_datetime(t.hour)
        );
    }
    println!("\nHourly totals while farfield was running, from {}.", app.paths.history_dir().display());
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolution() {
        let c = vec![
            (ServiceId::new("mac", "com.spotify.client"), "Spotify".to_string()),
            (ServiceId::new("mac", "com.tinyspeck.slackmacgap"), "Slack".to_string()),
            (ServiceId::new("path", "/usr/bin/sl"), "sl".to_string()),
        ];
        assert_eq!(resolve("spot", &c).unwrap().1, "Spotify");
        assert_eq!(resolve("mac:com.spotify.client", &c).unwrap().1, "Spotify");
        assert_eq!(resolve("sl", &c).unwrap().1, "sl", "exact name beats prefix");
        assert!(resolve("s", &c).unwrap_err().to_string().contains("more than one"));
        assert!(resolve("zzz", &c).is_err());
    }

    #[test]
    fn parses_commands() {
        let c = Cli::try_parse_from(["farfield", "silence", "Spotify", "--for", "1h", "--lan"]).unwrap();
        assert!(matches!(c.cmd, Some(Cmd::Silence { ref duration, lan: true, .. }) if duration.as_deref() == Some("1h")));
        assert!(Cli::try_parse_from(["farfield", "silence", "x", "--for", "1h", "--until-restart"]).is_err());
        let c = Cli::try_parse_from(["farfield", "ai", "report", "--since", "7d", "--json"]).unwrap();
        assert!(matches!(c.cmd, Some(Cmd::Ai { sub: Some(AiCmd::Report { json: true, .. }), .. })));
        assert!(Cli::try_parse_from(["farfield"]).unwrap().cmd.is_none());
    }
}
