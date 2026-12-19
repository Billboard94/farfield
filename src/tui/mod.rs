//! The terminal UI (§13): Layout B. Stacked panels on the left pick what you
//! look at: [1] Inference watch, [2] Services, [3] Rules. The context pane
//! [0] on the right shows the selection in full. Keyboard first; the mouse
//! works too (click to focus or select, wheel to scroll, double-click to
//! open).

pub mod logo;
pub mod theme;
pub mod view;

use std::io::Write;
use std::time::{Duration, Instant};

use anyhow::Result;
use crossterm::event::{self, Event as TermEvent, KeyCode, KeyEvent, KeyEventKind, KeyModifiers, MouseButton, MouseEvent, MouseEventKind};
use ratatui::layout::Rect;

use crate::app::{self, App, SilenceFor};
use crate::cli::Cli;
use crate::collector::{Collector, Depth, FixtureCollector};
use crate::engine::ai::{InferenceSession, Runtime, RuntimeState};
use crate::engine::Service;
use crate::model::{Kind, Level, Millis, ServiceId, TrustState};
use crate::net::Cidr;
use crate::runner::{Event, Runner};
use crate::statefile;

use logo::Logo;
use theme::Theme;

pub const LOGO_COLS: usize = 14;
pub const LOGO_ROWS: usize = 6;
const DOUBLE_CLICK: Duration = Duration::from_millis(400);
const TOAST: Duration = Duration::from_secs(3);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Focus {
    Ai,
    Services,
    Rules,
    Context,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Filter {
    Talkers,
    All,
    Untrusted,
    Silenced,
}

impl Filter {
    fn next(self) -> Self {
        match self {
            Filter::Talkers => Filter::All,
            Filter::All => Filter::Untrusted,
            Filter::Untrusted => Filter::Silenced,
            Filter::Silenced => Filter::Talkers,
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Filter::Talkers => "talkers",
            Filter::All => "all",
            Filter::Untrusted => "untrusted",
            Filter::Silenced => "silenced",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sort {
    Level,
    Rate,
    Name,
    Conns,
}

impl Sort {
    fn next(self) -> Self {
        match self {
            Sort::Level => Sort::Rate,
            Sort::Rate => Sort::Name,
            Sort::Name => Sort::Conns,
            Sort::Conns => Sort::Level,
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Sort::Level => "by level",
            Sort::Rate => "by rate",
            Sort::Name => "by name",
            Sort::Conns => "by connections",
        }
    }
}

/// One row of the Services panel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Row {
    Service(ServiceId),
    /// The collapsible System group (§7.3).
    System,
}

/// One row of the Rules panel.
#[derive(Debug, Clone, PartialEq)]
pub enum RuleItem {
    Silence { id: ServiceId, name: String, until: Option<Millis> },
    Block { cidr: Cidr },
    Trust { id: ServiceId, name: String, since: Millis, fingerprint: Option<String> },
}

#[derive(Debug, Clone, PartialEq)]
pub enum Overlay {
    None,
    Help { scroll: u16 },
    Reasons { scroll: u16 },
    Receipt { text: String, scroll: u16 },
    Silence { id: ServiceId, name: String, choice: usize, lan: bool },
    Confirm { title: String, text: String, action: Pending },
    Message { title: String, text: String },
}

#[derive(Debug, Clone, PartialEq)]
pub enum Pending {
    Silence { id: ServiceId, name: String, how: SilenceFor, lan: bool },
    TrustChanged { id: ServiceId, name: String, fingerprint: Option<String> },
}

pub const SILENCE_CHOICES: [(SilenceFor, &str); 4] =
    [(SilenceFor::Minutes(15), "15 min"), (SilenceFor::Minutes(60), "1 h"), (SilenceFor::UntilRestart, "until restart"), (SilenceFor::Always, "always")];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    Info,
    Good,
    Warn,
    Danger,
}

#[derive(Debug, Clone)]
pub struct Toast {
    pub text: String,
    pub tone: Tone,
    pub until: Instant,
}

/// Screen regions from the last draw, for mouse hit-testing.
#[derive(Debug, Clone, Default)]
pub struct Hits {
    pub ai: Rect,
    pub ai_rows: Rect,
    pub services: Rect,
    pub services_rows: Rect,
    pub rules: Rect,
    pub rules_rows: Rect,
    pub context: Rect,
    pub ctx_rows: Rect,
}

pub struct Tui {
    pub app: App,
    pub theme: Theme,
    pub logo: Logo,
    pub focus: Focus,
    /// Where `esc` from the context pane goes back to.
    pub ctx_from: Focus,
    /// The last 24 h of history, re-read at most once a minute.
    history_cache: Option<(Instant, crate::history::Loaded)>,
    pub overlay: Overlay,
    pub filter: Filter,
    pub sort: Sort,
    pub search: String,
    pub searching: bool,
    pub selected: Option<Row>,
    pub svc_offset: usize,
    pub system_open: bool,
    pub ai_sel: Option<ServiceId>,
    pub rule_sel: usize,
    pub rule_offset: usize,
    pub ctx_sel: usize,
    pub ctx_offset: usize,
    pub toast: Option<Toast>,
    pub animate: bool,
    pub started: Instant,
    pub paused: bool,
    pub hits: Hits,
    pub collector: String,
    pub error: Option<String>,
    pub demo: bool,
    pub samples: u64,
    last_click: Option<(Instant, u16, u16)>,
    last_change_at: Option<Millis>,
    pub quit: bool,
}

impl Tui {
    /// Hourly far-field totals of a service over the last 24 hours, when
    /// history is on.
    pub fn history_day(&mut self, id: &ServiceId) -> Option<Vec<u64>> {
        if !self.app.cfg.history {
            return None;
        }
        let now = self.app.now();
        let from = now.saturating_sub(23 * 3_600_000);
        if self.history_cache.as_ref().is_none_or(|(at, _)| at.elapsed() >= Duration::from_secs(60)) {
            self.history_cache = self.app.history(from, now).map(|h| (Instant::now(), h));
        }
        self.history_cache.as_ref().map(|(_, h)| h.hourly(id, from, now))
    }

    pub fn new(app: App, collector: String, animate: bool, demo: bool) -> Self {
        let theme = Theme::detect(app.cfg.color);
        Tui {
            app,
            theme,
            logo: Logo::new(LOGO_COLS, LOGO_ROWS),
            focus: Focus::Services,
            ctx_from: Focus::Services,
            history_cache: None,
            overlay: Overlay::None,
            filter: Filter::Talkers,
            sort: Sort::Level,
            search: String::new(),
            searching: false,
            selected: None,
            svc_offset: 0,
            system_open: false,
            ai_sel: None,
            rule_sel: 0,
            rule_offset: 0,
            ctx_sel: 0,
            ctx_offset: 0,
            toast: None,
            animate,
            started: Instant::now(),
            paused: false,
            hits: Hits::default(),
            collector,
            error: None,
            demo,
            samples: 0,
            last_click: None,
            last_change_at: None,
            quit: false,
        }
    }

    pub fn toast(&mut self, text: impl Into<String>, tone: Tone) {
        self.toast = Some(Toast { text: text.into(), tone, until: Instant::now() + TOAST });
    }

    pub fn ingest(&mut self, snap: &crate::snapshot::Snapshot) {
        self.app.ingest(snap);
        self.samples += 1;
        self.error = None;
        if let Some(ch) = self.app.state.change.clone() {
            if self.last_change_at != Some(ch.at) && self.samples > 1 {
                let tone = match ch.to {
                    Level::Danger => Tone::Danger,
                    Level::Noisy => Tone::Warn,
                    Level::Private => Tone::Good,
                };
                let text = format!("{} → {} · {}", ch.from.word(), ch.to.word(), ch.text);
                self.toast(text, tone);
            }
            self.last_change_at = Some(ch.at);
        }
        self.clamp();
    }

    // ------------------------------------------------------------ models

    fn linger_ms(&self) -> u64 {
        self.app.cfg.linger_s * 1000
    }

    fn passes(&self, s: &Service) -> bool {
        if s.kind == Kind::SelfProc {
            return self.search.is_empty() && matches!(self.filter, Filter::Talkers | Filter::All);
        }
        let st = &self.app.state;
        let lingering = s.last_far_activity.is_some_and(|t| st.at.saturating_sub(t) <= self.linger_ms());
        let ok = match self.filter {
            Filter::Talkers => s.is_talker() || s.level > Level::Private || s.is_silenced() || s.is_ai || !s.exposures.is_empty() || lingering,
            Filter::All => true,
            Filter::Untrusted => !s.is_trusted() && !s.system_group && (s.is_talker() || s.level > Level::Private || lingering),
            Filter::Silenced => s.is_silenced(),
        };
        ok && (self.search.is_empty()
            || s.display_name.to_lowercase().contains(&self.search.to_lowercase())
            || s.id.as_str().to_lowercase().contains(&self.search.to_lowercase()))
    }

    fn sorted(&self, mut v: Vec<&Service>) -> Vec<ServiceId> {
        match self.sort {
            Sort::Level => v.sort_by(|a, b| b.level.cmp(&a.level).then(b.total_bps().total_cmp(&a.total_bps())).then(a.display_name.cmp(&b.display_name))),
            Sort::Rate => v.sort_by(|a, b| b.total_bps().total_cmp(&a.total_bps()).then(a.display_name.cmp(&b.display_name))),
            Sort::Name => v.sort_by_key(|s| s.display_name.to_lowercase()),
            Sort::Conns => v.sort_by(|a, b| b.far_flows().count().cmp(&a.far_flows().count()).then(a.display_name.cmp(&b.display_name))),
        }
        v.into_iter().map(|s| s.id.clone()).collect()
    }

    /// The Services panel's rows: services, the System group, self last.
    pub fn rows(&self) -> Vec<Row> {
        let st = &self.app.state;
        let shown: Vec<&Service> = st.services.values().filter(|s| self.passes(s)).collect();
        let (system, rest): (Vec<&Service>, Vec<&Service>) = shown.into_iter().partition(|s| s.system_group && s.level == Level::Private);
        let (selfrow, normal): (Vec<&Service>, Vec<&Service>) = rest.into_iter().partition(|s| s.kind == Kind::SelfProc);
        let mut rows: Vec<Row> = self.sorted(normal).into_iter().map(Row::Service).collect();
        let system_talking: Vec<&Service> = system.iter().copied().filter(|s| s.is_talker() || self.filter == Filter::All).collect();
        if !system_talking.is_empty() {
            rows.push(Row::System);
            if self.system_open {
                rows.extend(self.sorted(system_talking).into_iter().map(Row::Service));
            }
        }
        rows.extend(selfrow.into_iter().map(|s| Row::Service(s.id.clone())));
        rows
    }

    pub fn system_members(&self) -> Vec<&Service> {
        self.app.state.services.values().filter(|s| s.system_group && s.level == Level::Private && (s.is_talker() || self.filter == Filter::All)).collect()
    }

    pub fn selected_index(&self, rows: &[Row]) -> usize {
        self.selected.as_ref().and_then(|s| rows.iter().position(|r| r == s)).unwrap_or(0)
    }

    pub fn selected_service(&self) -> Option<&Service> {
        let rows = self.rows();
        match rows.get(self.selected_index(&rows))? {
            Row::Service(id) => self.app.state.services.get(id),
            Row::System => None,
        }
    }

    pub fn runtimes(&self) -> Vec<&Runtime> {
        let mut v: Vec<&Runtime> = self.app.state.ai.runtimes.values().collect();
        v.sort_by(|a, b| (b.state == RuntimeState::Inferring).cmp(&(a.state == RuntimeState::Inferring)).then(a.name.cmp(&b.name)));
        v
    }

    pub fn selected_runtime(&self) -> Option<&Runtime> {
        let v = self.runtimes();
        if let Some(id) = &self.ai_sel {
            if let Some(rt) = v.iter().find(|rt| &rt.service == id) {
                return Some(rt);
            }
        }
        v.first().copied()
    }

    /// Sessions of the selected runtime, newest first.
    pub fn runtime_sessions(&self) -> Vec<&InferenceSession> {
        let Some(rt) = self.selected_runtime() else { return Vec::new() };
        let mut v: Vec<&InferenceSession> = self.app.state.ai.all_sessions().into_iter().filter(|s| s.runtime == rt.service).collect();
        v.reverse();
        v
    }

    pub fn rule_items(&self) -> Vec<RuleItem> {
        let p = &self.app.policy;
        let name_of = |id: &ServiceId| self.app.state.services.get(id).map(|s| s.display_name.clone());
        // L-T1: the cached rules from the last policy reload, not a per-frame re-read.
        let rules = &self.app.rules;
        let mut v: Vec<RuleItem> = p
            .silenced
            .iter()
            .map(|(id, until)| {
                let name = rules
                    .silence
                    .iter()
                    .find(|r| &r.id == id)
                    .map(|r| r.name.clone())
                    .filter(|n| !n.is_empty())
                    .or_else(|| name_of(id))
                    .unwrap_or_else(|| id.value().to_string());
                RuleItem::Silence { id: id.clone(), name, until: *until }
            })
            .collect();
        v.extend(p.blocked_dests.iter().map(|c| RuleItem::Block { cidr: *c }));
        v.extend(p.trusted.values().map(|e| RuleItem::Trust {
            id: e.id.clone(),
            name: if e.name.is_empty() { e.id.value().to_string() } else { e.name.clone() },
            since: e.since,
            fingerprint: e.fingerprint.clone(),
        }));
        v
    }

    /// Number of selectable rows in the context pane.
    pub fn ctx_len(&self) -> usize {
        match self.ctx_from {
            Focus::Ai => self.runtime_sessions().len(),
            Focus::Services => self.selected_service().map(|s| s.flows.len()).unwrap_or(0),
            _ => 0,
        }
    }

    fn clamp(&mut self) {
        if let Some(id) = &self.ai_sel {
            if !self.runtimes().iter().any(|rt| &rt.service == id) {
                self.ai_sel = None;
            }
        }
        let r = self.rule_items().len();
        self.rule_sel = self.rule_sel.min(r.saturating_sub(1));
        let c = self.ctx_len();
        self.ctx_sel = self.ctx_sel.min(c.saturating_sub(1));
        let rows = self.rows();
        if self.selected.as_ref().is_none_or(|s| !rows.contains(s)) {
            self.selected = rows.first().cloned();
        }
    }

    // ------------------------------------------------------------- input

    pub fn on_key(&mut self, k: KeyEvent) {
        if k.kind == KeyEventKind::Release {
            return;
        }
        if k.modifiers.contains(KeyModifiers::CONTROL) && matches!(k.code, KeyCode::Char('c')) {
            self.quit = true;
            return;
        }
        if self.overlay != Overlay::None {
            self.on_overlay_key(k);
            return;
        }
        if self.searching {
            match k.code {
                KeyCode::Esc => {
                    self.searching = false;
                    self.search.clear();
                }
                KeyCode::Enter => self.searching = false,
                KeyCode::Backspace => {
                    self.search.pop();
                }
                KeyCode::Char(c) if !c.is_control() && self.search.chars().count() < 40 => self.search.push(c),
                _ => {}
            }
            self.clamp();
            return;
        }
        match k.code {
            KeyCode::Char('q') => self.quit = true,
            KeyCode::Char('?') => self.overlay = Overlay::Help { scroll: 0 },
            KeyCode::Char('r') => self.overlay = Overlay::Reasons { scroll: 0 },
            KeyCode::Char('R') => self.open_receipt(),
            KeyCode::Char('p') => {
                self.paused = !self.paused;
                self.toast(if self.paused { "Sampling paused. `p` resumes." } else { "Sampling resumed." }, Tone::Info);
            }
            KeyCode::Char('m') => {
                self.animate = !self.animate;
                self.toast(if self.animate { "Logo motion on." } else { "Logo motion off." }, Tone::Info);
            }
            KeyCode::Char('1') | KeyCode::Char('i') => self.set_focus(Focus::Ai),
            KeyCode::Char('2') => self.set_focus(Focus::Services),
            KeyCode::Char('3') => self.set_focus(Focus::Rules),
            KeyCode::Char('0') => self.open_context(),
            KeyCode::Tab => self.cycle(1),
            KeyCode::BackTab => self.cycle(-1),
            KeyCode::Char('f') => {
                self.filter = self.filter.next();
                self.svc_offset = 0;
                self.clamp();
                self.toast(format!("Showing {}.", self.filter.label()), Tone::Info);
            }
            KeyCode::Char('o') => {
                self.sort = self.sort.next();
                self.toast(format!("Sorted {}.", self.sort.label()), Tone::Info);
            }
            KeyCode::Char('/') => {
                self.searching = true;
                self.set_focus(Focus::Services);
            }
            KeyCode::Char('a') => {
                let n = self.app.state.acknowledge();
                if n > 0 {
                    self.toast(crate::present::ACKNOWLEDGED, Tone::Info);
                } else {
                    self.toast("Nothing to acknowledge: no DANGER right now.", Tone::Info);
                }
            }
            KeyCode::Esc => {
                if self.focus == Focus::Context {
                    self.focus = self.ctx_from;
                } else if !self.search.is_empty() {
                    self.search.clear();
                    self.clamp();
                }
            }
            KeyCode::Up | KeyCode::Char('k') => self.move_sel(-1),
            KeyCode::Down | KeyCode::Char('j') => self.move_sel(1),
            KeyCode::PageUp => self.move_sel(-10),
            KeyCode::PageDown => self.move_sel(10),
            KeyCode::Home | KeyCode::Char('g') => self.move_sel(-100_000),
            KeyCode::End | KeyCode::Char('G') => self.move_sel(100_000),
            KeyCode::Enter => self.activate(),
            KeyCode::Char(' ') if self.focus == Focus::Services => self.activate(),
            KeyCode::Char('s') => self.start_silence(),
            KeyCode::Char('u') => self.release_selected(),
            KeyCode::Char('t') => self.toggle_trust(),
            KeyCode::Char('b') => self.block_selected_flow(),
            KeyCode::Char('c') => self.copy_identity(),
            KeyCode::Char('A') => self.toggle_airlock(),
            _ => {}
        }
    }

    fn set_focus(&mut self, f: Focus) {
        self.focus = f;
        self.ctx_from = f;
        self.ctx_sel = 0;
        self.ctx_offset = 0;
    }

    fn open_context(&mut self) {
        if self.focus != Focus::Context {
            self.ctx_from = self.focus;
            self.focus = Focus::Context;
        }
    }

    fn cycle(&mut self, d: i32) {
        let order = [Focus::Ai, Focus::Services, Focus::Rules, Focus::Context];
        let cur = order.iter().position(|f| *f == self.focus).unwrap_or(1) as i32;
        let next = order[((cur + d).rem_euclid(order.len() as i32)) as usize];
        if next == Focus::Context {
            self.open_context();
        } else {
            self.set_focus(next);
        }
    }

    fn move_sel(&mut self, d: i64) {
        let step = |cur: usize, len: usize| -> usize {
            if len == 0 {
                return 0;
            }
            (cur as i64 + d).clamp(0, len as i64 - 1) as usize
        };
        match self.focus {
            Focus::Services => {
                let rows = self.rows();
                let i = step(self.selected_index(&rows), rows.len());
                self.selected = rows.get(i).cloned();
                self.ctx_sel = 0;
                self.ctx_offset = 0;
            }
            Focus::Ai => {
                let v = self.runtimes();
                let cur = self.ai_sel.as_ref().and_then(|id| v.iter().position(|rt| &rt.service == id));
                let i = step(cur.unwrap_or(0), v.len());
                self.ai_sel = v.get(i).map(|rt| rt.service.clone());
                self.ctx_sel = 0;
            }
            Focus::Rules => self.rule_sel = step(self.rule_sel, self.rule_items().len()),
            Focus::Context => self.ctx_sel = step(self.ctx_sel, self.ctx_len()),
        }
    }

    fn activate(&mut self) {
        match self.focus {
            Focus::Services => {
                let rows = self.rows();
                if rows.get(self.selected_index(&rows)) == Some(&Row::System) {
                    self.system_open = !self.system_open;
                } else {
                    self.open_context();
                }
            }
            Focus::Ai | Focus::Rules => self.open_context(),
            Focus::Context => {}
        }
    }

    /// The service the action keys act on, from whichever panel is active.
    fn target(&mut self) -> Option<(ServiceId, String)> {
        let from = if self.focus == Focus::Context { self.ctx_from } else { self.focus };
        match from {
            Focus::Services | Focus::Context => self.selected_service().map(|s| (s.id.clone(), s.display_name.clone())),
            Focus::Ai => {
                let r = self.selected_runtime()?;
                let (id, name, n) = (r.service.clone(), r.name.clone(), r.members().count());
                if n > 1 {
                    // Acting on one of its services would silence or trust
                    // only part of the runtime.
                    self.toast(format!("{name} runs as {n} services: act on them one by one in Services. `A` airlocks all of them."), Tone::Info);
                    return None;
                }
                Some((id, name))
            }
            Focus::Rules => match self.rule_items().get(self.rule_sel)? {
                RuleItem::Silence { id, name, .. } | RuleItem::Trust { id, name, .. } => Some((id.clone(), name.clone())),
                RuleItem::Block { .. } => None,
            },
        }
    }

    fn start_silence(&mut self) {
        let Some((id, name)) = self.target() else { return };
        if id == ServiceId::self_id() {
            self.toast(crate::present::SELF_ROW, Tone::Info);
            return;
        }
        // F-ACT-7: explain first when nothing could enforce it.
        if self.app.helper.as_ref().is_none_or(|h| !h.can(&crate::helper::Cap::Silence)) {
            self.overlay = Overlay::Message { title: "Silence needs a helper".into(), text: self.app.helper_missing_text() };
            return;
        }
        self.overlay = Overlay::Silence { id, name, choice: 3, lan: false };
    }

    fn after_silence_choice(&mut self, id: ServiceId, name: String, how: SilenceFor, lan: bool) {
        let svc = self.app.state.services.get(&id);
        let g = match svc {
            Some(s) => app::guard(s),
            None => app::guard_names(&name, &[], &id),
        };
        match g {
            Some(g) if g.refuse => {
                self.overlay = Overlay::Message {
                    title: format!("Not silencing {name}"),
                    text: format!("{} If you really mean it: `farfield silence --force`.", g.consequence),
                };
            }
            Some(g) => {
                self.overlay = Overlay::Confirm {
                    title: format!("Silence {name}?"),
                    text: format!("{} Press y to silence it anyway, n to cancel.", g.consequence),
                    action: Pending::Silence { id, name, how, lan },
                };
            }
            None => self.do_silence(id, name, how, lan),
        }
    }

    fn do_silence(&mut self, id: ServiceId, name: String, how: SilenceFor, lan: bool) {
        self.overlay = Overlay::None;
        match self.app.silence(&id, &name, how, lan) {
            Ok(t) => self.toast(t, Tone::Good),
            Err(e) => self.overlay = Overlay::Message { title: "Not silenced".into(), text: format!("{e:#}") },
        }
    }

    fn release_selected(&mut self) {
        if self.focus == Focus::Rules || (self.focus == Focus::Context && self.ctx_from == Focus::Rules) {
            match self.rule_items().get(self.rule_sel).cloned() {
                Some(RuleItem::Block { cidr }) => {
                    let r = self.app.unblock_dest(cidr);
                    self.report(r);
                    return;
                }
                Some(RuleItem::Trust { id, .. }) => {
                    let r = self.app.revoke(&id);
                    self.report(r);
                    return;
                }
                _ => {}
            }
        }
        let Some((id, name)) = self.target() else { return };
        let r = self.app.release(&id, &name);
        self.report(r);
    }

    fn report(&mut self, r: Result<String>) {
        match r {
            Ok(t) => self.toast(t, Tone::Good),
            Err(e) => self.toast(format!("{e:#}"), Tone::Warn),
        }
        self.clamp();
    }

    fn toggle_trust(&mut self) {
        let Some((id, name)) = self.target() else { return };
        if id == ServiceId::self_id() {
            return;
        }
        let r = if self.app.policy.is_trusted(&id) {
            self.app.revoke(&id)
        } else {
            let fp = self.app.state.services.get(&id).and_then(|s| s.fingerprint.clone());
            if self.app.state.services.get(&id).is_some_and(|s| s.trust == TrustState::Suspended) {
                // D4: confirming the new identity re-trusts it.
                self.overlay = Overlay::Confirm {
                    title: format!("Trust {name}'s new identity?"),
                    text: "Its identity changed since you trusted it. Press y to trust the new identity, n to keep trust suspended.".into(),
                    action: Pending::TrustChanged { id, name, fingerprint: fp },
                };
                return;
            }
            self.app.trust(&id, &name, fp)
        };
        self.report(r);
    }

    fn block_selected_flow(&mut self) {
        if !(self.focus == Focus::Context && self.ctx_from == Focus::Services) {
            self.toast("`b` blocks a destination: open a service (⏎) and pick a flow first.", Tone::Info);
            return;
        }
        let Some(f) = self.selected_service().and_then(|s| view::ordered_flows(s).get(self.ctx_sel).map(|f| f.remote)) else { return };
        let r = self.app.block_dest(Cidr::host(f.ip()));
        self.report(r);
    }

    fn copy_identity(&mut self) {
        let Some((id, name)) = self.target() else { return };
        let fp = self.app.state.services.get(&id).and_then(|s| s.fingerprint.clone()).unwrap_or_default();
        let text = if fp.is_empty() { id.to_string() } else { format!("{id} {fp}") };
        // OSC 52: the terminal puts it on the clipboard; no external process.
        let seq = format!("\x1b]52;c;{}\x07", base64(text.as_bytes()));
        let mut out = std::io::stdout();
        let _ = out.write_all(seq.as_bytes()).and_then(|_| out.flush());
        self.toast(format!("Copied {name}'s identity to the clipboard (if your terminal allows OSC 52)."), Tone::Info);
    }

    fn toggle_airlock(&mut self) {
        let Some(rt) = self.selected_runtime() else {
            self.toast("Airlock needs a local AI runtime: none is loaded.", Tone::Info);
            return;
        };
        let name = rt.name.clone();
        let on = self.app.cfg.airlock_for(&name).is_some();
        let r = self.app.set_airlock(&name, if on { None } else { Some(crate::config::AirlockMode::Session) });
        match r {
            Ok(t) => self.toast(t, Tone::Good),
            Err(e) => self.overlay = Overlay::Message { title: "Airlock".into(), text: format!("{e:#}") },
        }
    }

    fn open_receipt(&mut self) {
        let now = self.app.state.at;
        let sessions: Vec<InferenceSession> = self.app.state.ai.all_sessions().into_iter().cloned().collect();
        let sampled = matches!(self.app.capture, crate::model::CaptureMode::Sampled { .. });
        let r = crate::report::build(&sessions, self.app.state.started.min(now.saturating_sub(24 * 3_600_000)), now, &self.app.capture.describe(), sampled);
        self.overlay = Overlay::Receipt { text: crate::report::render_text(&r), scroll: 0 };
    }

    fn on_overlay_key(&mut self, k: KeyEvent) {
        let ov = std::mem::replace(&mut self.overlay, Overlay::None);
        self.overlay = match ov {
            Overlay::Help { scroll } | Overlay::Reasons { scroll } | Overlay::Receipt { scroll, .. }
                if matches!(k.code, KeyCode::Up | KeyCode::Down | KeyCode::Char('j') | KeyCode::Char('k') | KeyCode::PageUp | KeyCode::PageDown) =>
            {
                let d: i32 = match k.code {
                    KeyCode::Up | KeyCode::Char('k') => -1,
                    KeyCode::Down | KeyCode::Char('j') => 1,
                    KeyCode::PageUp => -10,
                    _ => 10,
                };
                // L-T4: clamp instead of truncating, so scrolling past the
                // bottom sticks at the end instead of wrapping to a small value.
                let s = (scroll as i32 + d).clamp(0, u16::MAX as i32) as u16;
                match ov {
                    Overlay::Help { .. } => Overlay::Help { scroll: s },
                    Overlay::Reasons { .. } => Overlay::Reasons { scroll: s },
                    Overlay::Receipt { text, .. } => Overlay::Receipt { text, scroll: s },
                    o => o,
                }
            }
            Overlay::Silence { id, name, choice, lan } => match k.code {
                KeyCode::Esc | KeyCode::Char('q') => Overlay::None,
                KeyCode::Left | KeyCode::Up | KeyCode::Char('h') | KeyCode::Char('k') => Overlay::Silence { id, name, choice: choice.saturating_sub(1), lan },
                KeyCode::Right | KeyCode::Down | KeyCode::Char('l') | KeyCode::Char('j') | KeyCode::Tab => {
                    Overlay::Silence { id, name, choice: (choice + 1).min(3), lan }
                }
                KeyCode::Char('n') => Overlay::Silence { id, name, choice, lan: !lan },
                KeyCode::Char(c @ '1'..='4') => Overlay::Silence { id, name, choice: (c as usize) - ('1' as usize), lan },
                KeyCode::Enter | KeyCode::Char('s') => {
                    self.after_silence_choice(id, name, SILENCE_CHOICES[choice].0, lan);
                    return;
                }
                _ => Overlay::Silence { id, name, choice, lan },
            },
            Overlay::Confirm { title, text, action } => match k.code {
                KeyCode::Char('y') | KeyCode::Char('Y') => {
                    match action {
                        Pending::Silence { id, name, how, lan } => self.do_silence(id, name, how, lan),
                        Pending::TrustChanged { id, name, fingerprint } => {
                            let r = self.app.trust(&id, &name, fingerprint);
                            self.report(r);
                        }
                    }
                    return;
                }
                KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Esc | KeyCode::Char('q') => Overlay::None,
                _ => Overlay::Confirm { title, text, action },
            },
            // Every other overlay closes on any key.
            _ => Overlay::None,
        };
    }

    pub fn on_mouse(&mut self, m: MouseEvent) {
        let (x, y) = (m.column, m.row);
        let inside = |r: Rect| x >= r.x && x < r.x + r.width && y >= r.y && y < r.y + r.height;
        if self.overlay != Overlay::None {
            if matches!(m.kind, MouseEventKind::Down(_)) {
                // Clicking outside a dialog closes informational overlays.
                if matches!(self.overlay, Overlay::Help { .. } | Overlay::Reasons { .. } | Overlay::Receipt { .. } | Overlay::Message { .. }) {
                    self.overlay = Overlay::None;
                }
            }
            return;
        }
        let h = self.hits.clone();
        let panel = if inside(h.ai) {
            Some(Focus::Ai)
        } else if inside(h.services) {
            Some(Focus::Services)
        } else if inside(h.rules) {
            Some(Focus::Rules)
        } else if inside(h.context) {
            Some(Focus::Context)
        } else {
            None
        };
        let Some(panel) = panel else { return };
        match m.kind {
            MouseEventKind::ScrollUp | MouseEventKind::ScrollDown => {
                let d = if m.kind == MouseEventKind::ScrollUp { -1 } else { 1 };
                if panel == Focus::Context {
                    self.open_context();
                } else if self.focus != panel {
                    self.set_focus(panel);
                }
                self.move_sel(d);
            }
            MouseEventKind::Down(MouseButton::Left) => {
                let double = self.last_click.is_some_and(|(t, cx, cy)| t.elapsed() < DOUBLE_CLICK && cx == x && cy == y);
                self.last_click = Some((Instant::now(), x, y));
                if panel == Focus::Context {
                    self.open_context();
                    if inside(h.ctx_rows) {
                        self.ctx_sel = self.ctx_offset + (y - h.ctx_rows.y) as usize;
                        self.ctx_sel = self.ctx_sel.min(self.ctx_len().saturating_sub(1));
                    }
                    return;
                }
                if self.focus != panel {
                    self.set_focus(panel);
                }
                match panel {
                    Focus::Services if inside(h.services_rows) => {
                        let rows = self.rows();
                        let i = self.svc_offset + (y - h.services_rows.y) as usize;
                        if let Some(r) = rows.get(i) {
                            self.selected = Some(r.clone());
                            self.ctx_sel = 0;
                            self.ctx_offset = 0;
                            if double {
                                self.activate();
                            }
                        }
                    }
                    Focus::Ai if inside(h.ai_rows) => {
                        if double {
                            self.activate();
                        }
                    }
                    Focus::Rules if inside(h.rules_rows) => {
                        let i = self.rule_offset + (y - h.rules_rows.y) as usize;
                        if i < self.rule_items().len() {
                            self.rule_sel = i;
                            if double {
                                self.activate();
                            }
                        }
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }
}

fn base64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for c in data.chunks(3) {
        let b = [c[0], *c.get(1).unwrap_or(&0), *c.get(2).unwrap_or(&0)];
        let n = (b[0] as u32) << 16 | (b[1] as u32) << 8 | b[2] as u32;
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        out.push(if c.len() > 1 { T[(n >> 6) as usize & 63] as char } else { '=' });
        out.push(if c.len() > 2 { T[n as usize & 63] as char } else { '=' });
    }
    out
}

/// Restores the terminal on drop, and on panic via the hook in `run`.
struct TermGuard;

fn restore_terminal() {
    let _ = crossterm::terminal::disable_raw_mode();
    let _ = crossterm::execute!(std::io::stdout(), crossterm::event::DisableMouseCapture, crossterm::terminal::LeaveAlternateScreen, crossterm::cursor::Show);
}

impl Drop for TermGuard {
    fn drop(&mut self) {
        restore_terminal();
    }
}

pub fn run(cli: &Cli, demo: bool) -> Result<i32> {
    // The demo's config lives in a fresh private directory (mkdtemp: random
    // name, created exclusively, mode 0700), removed when the TUI exits.
    let demo_dir = if demo { Some(tempfile::Builder::new().prefix("farfield-demo-").tempdir()?) } else { None };
    let paths = match &demo_dir {
        Some(d) => crate::paths::Paths::for_root(d.path()),
        None => crate::paths::Paths::from_env(),
    };
    // M13: a demo must never reach a real helper (the farfieldd socket path is
    // fixed and ignores the demo's private root), so load it fully offline.
    let mut app = if demo { App::load_offline(paths)? } else { App::load(paths)? };
    if !demo && cli.fixture.is_none() {
        app.enable_history();
    }
    let now = crate::collector::probe::now_ms();
    let collector: Box<dyn Collector> = if demo {
        // The demo trusts Mail, so every row state shows up.
        let mail = ServiceId::new("platform", "com.apple.mail");
        let _ = app.trust(&mail, "Mail", Some("apple".into()));
        Box::new(FixtureCollector::new(crate::demo::frames(std::process::id())).live(now))
    } else if let Some(f) = &cli.fixture {
        Box::new(FixtureCollector::load(f)?.live(now))
    } else {
        app.collector(Depth::Full)?
    };
    let writes_status = !demo && cli.fixture.is_none();
    let runner = Runner::start(collector, app.cfg.interval_ms);
    let animate = app.cfg.animate && !cli.still;
    let mut tui = Tui::new(app, runner.describe.clone(), animate, demo);
    let mut record = match &cli.record {
        // NEW-21: owner-only, like every other file farfield writes.
        Some(p) => {
            use std::os::unix::fs::OpenOptionsExt;
            let f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(p)?;
            Some(std::io::BufWriter::new(f))
        }
        None => None,
    };

    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        restore_terminal();
        default_hook(info);
    }));
    crossterm::terminal::enable_raw_mode()?;
    let _guard = TermGuard;
    crossterm::execute!(std::io::stdout(), crossterm::terminal::EnterAlternateScreen, crossterm::event::EnableMouseCapture, crossterm::cursor::Hide)?;
    let mut terminal = ratatui::Terminal::new(ratatui::backend::CrosstermBackend::new(std::io::stdout()))?;

    let mut dirty = true;
    let mut last_frame = u64::MAX;
    loop {
        while let Ok(ev) = runner.rx.try_recv() {
            match ev {
                Event::Sample(snap) => {
                    if let Some(w) = record.as_mut() {
                        let _ = serde_json::to_writer(&mut *w, &*snap).map(|_| w.write_all(b"\n"));
                    }
                    tui.ingest(&snap);
                    if writes_status {
                        let st = statefile::Status::from_state(&tui.app.state, tui.app.cfg.linger_s * 1000);
                        if let Err(e) = statefile::write(&tui.app.paths, &st) {
                            tui.error = Some(format!("status file: {e}"));
                        }
                    }
                }
                Event::Error(e) => tui.error = Some(e),
            }
            dirty = true;
        }
        if runner.is_paused() != tui.paused {
            runner.set_paused(tui.paused);
        }
        let elapsed = tui.started.elapsed().as_millis() as u64;
        let frame_no = if tui.animate { elapsed / Logo::frame_ms() } else { 0 };
        if frame_no != last_frame {
            last_frame = frame_no;
            dirty = true;
        }
        if tui.toast.as_ref().is_some_and(|t| Instant::now() >= t.until) {
            tui.toast = None;
            dirty = true;
        }
        if dirty {
            terminal.draw(|f| view::draw(f, &mut tui))?;
            dirty = false;
        }
        let wait = if tui.animate { Logo::frame_ms() - elapsed % Logo::frame_ms() } else { 100 };
        if event::poll(Duration::from_millis(wait.clamp(10, 100)))? {
            match event::read()? {
                TermEvent::Key(k) => tui.on_key(k),
                TermEvent::Mouse(m) => tui.on_mouse(m),
                TermEvent::Resize(..) => {}
                _ => {}
            }
            dirty = true;
        }
        if tui.quit {
            break;
        }
    }
    drop(terminal);
    // Session airlocks follow farfield's sessions; don't leave one behind.
    tui.app.release_session_airlocks();
    tui.app.flush_history();
    if writes_status {
        statefile::remove(&tui.app.paths);
    }
    if let Some(d) = demo_dir {
        let _ = std::fs::remove_dir_all(d);
    }
    Ok(0)
}

#[cfg(test)]
mod tests;
