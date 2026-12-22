//! Drawing, Layout B (§13, wireframes): header with the pulsing logo,
//! [1] Inference watch, [2] Services and [3] Rules stacked on the left, the
//! context pane [0] on the right, then the reason bar and the key bar.
//!
//! Everything is written straight into the frame buffer: exact cell
//! control, and cheap enough to redraw for the logo's animation.

use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use ratatui::style::{Modifier, Style};
use ratatui::text::Span;
use ratatui::widgets::Clear;
use ratatui::Frame;

use super::theme::{self, Rgb, Theme, AMBER, AMBER_HOT, DIM, FAR, FLARE, GROUND, IVORY, LINE, STEEL};
use super::{Focus, Overlay, Row, RuleItem, Tone, Tui, SILENCE_CHOICES};
use crate::engine::ai::{InferenceSession, RuntimeState};
use crate::engine::Service;
use crate::format;
use crate::model::{CaptureMode, Direction, Flow, Kind, Level, RuleId, TrustState, Verdict};
use crate::net::Zone;
use crate::present;

pub const MIN_W: u16 = 80;
pub const MIN_H: u16 = 24;
const HEADER_H: u16 = 8;

// ------------------------------------------------------------ primitives

fn width(s: &str) -> u16 {
    Span::raw(s).width() as u16
}

/// Writes `s` at (x, y), clipped at `max_x` (exclusive). Returns the next x.
fn put(buf: &mut Buffer, x: u16, y: u16, max_x: u16, s: &str, st: Style) -> u16 {
    if x >= max_x || y >= buf.area.bottom() {
        return x;
    }
    let avail = (max_x - x) as usize;
    let text = if width(s) as usize > avail { fit(s, avail) } else { s.to_string() };
    buf.set_stringn(x, y, &text, avail, st).0
}

/// Writes `s` right-aligned so it ends just before `right`.
fn rput(buf: &mut Buffer, right: u16, y: u16, min_x: u16, s: &str, st: Style) -> u16 {
    let w = width(s);
    let x = right.saturating_sub(w).max(min_x);
    put(buf, x, y, right, s, st);
    x
}

/// Shortens to `w` columns with an ellipsis.
fn fit(s: &str, w: usize) -> String {
    if (width(s) as usize) <= w {
        return s.to_string();
    }
    if w == 0 {
        return String::new();
    }
    let mut out = String::new();
    for c in s.chars() {
        if width(&out) as usize + width(&c.to_string()) as usize > w - 1 {
            break;
        }
        out.push(c);
    }
    out.push('…');
    out
}

fn fill_bg(buf: &mut Buffer, x: u16, y: u16, w: u16, st: Style) {
    for i in x..x.saturating_add(w).min(buf.area.right()) {
        if let Some(c) = buf.cell_mut((i, y)) {
            c.set_style(st);
        }
    }
}

fn hline(buf: &mut Buffer, x: u16, y: u16, w: u16, st: Style) {
    put(buf, x, y, x + w, &"─".repeat(w as usize), st);
}

/// A rounded panel with a numbered title: `╭[2] Services──── talkers╮`.
fn panel(buf: &mut Buffer, t: &Theme, r: Rect, num: Option<&str>, title: &str, focused: bool, right: Option<&str>) {
    if r.width < 4 || r.height < 2 {
        return;
    }
    let border = if focused { t.fg(AMBER) } else { t.fg(LINE) };
    let border = if !t.is_color() && focused { border.add_modifier(Modifier::BOLD) } else { border };
    let (x0, y0, x1, y1) = (r.x, r.y, r.right() - 1, r.bottom() - 1);
    for x in x0..=x1 {
        let (top, bot) = if x == x0 {
            ("╭", "╰")
        } else if x == x1 {
            ("╮", "╯")
        } else {
            ("─", "─")
        };
        put(buf, x, y0, x + 1, top, border);
        put(buf, x, y1, x + 1, bot, border);
    }
    for y in y0 + 1..y1 {
        put(buf, x0, y, x0 + 1, "│", border);
        put(buf, x1, y, x1 + 1, "│", border);
    }
    let mut x = x0 + 1;
    if let Some(n) = num {
        x = put(buf, x, y0, x1, "[", t.fg(STEEL));
        x = put(buf, x, y0, x1, n, t.bold(AMBER));
        x = put(buf, x, y0, x1, "] ", t.fg(STEEL));
    } else {
        x = put(buf, x, y0, x1, " ", border);
    }
    let tst = if focused { t.bold(IVORY) } else { t.fg(STEEL) };
    x = put(buf, x, y0, x1.saturating_sub(1), title, tst);
    put(buf, x, y0, x1, " ", border);
    if let Some(rt) = right {
        let s = format!(" {} ", fit(rt, (r.width as usize).saturating_sub(width(title) as usize + 10)));
        rput(buf, x1, y0, x + 2, &s, t.fg(STEEL));
    }
}

/// Inference watch's signature frame: the falloff ramp, hot left to cool
/// right. Used nowhere else.
fn ramp_panel(buf: &mut Buffer, t: &Theme, r: Rect, title: &str, focused: bool, right: Option<&str>) {
    if r.width < 4 || r.height < 2 {
        return;
    }
    let (x0, y0, x1, y1) = (r.x, r.y, r.right() - 1, r.bottom() - 1);
    let span = (x1 - x0).max(1) as f32;
    // Same weight as every other frame; only the colour sets it apart.
    let col = |x: u16| t.fg(theme::ramp((x - x0) as f32 / span));
    for x in x0..=x1 {
        let (top, bot) = if x == x0 {
            ("╭", "╰")
        } else if x == x1 {
            ("╮", "╯")
        } else {
            ("─", "─")
        };
        put(buf, x, y0, x + 1, top, col(x));
        put(buf, x, y1, x + 1, bot, col(x));
    }
    for y in y0 + 1..y1 {
        put(buf, x0, y, x0 + 1, "│", col(x0));
        put(buf, x1, y, x1 + 1, "│", col(x1));
    }
    let mut x = put(buf, x0 + 1, y0, x1, "[", col(x0 + 1));
    x = put(buf, x, y0, x1, "1", t.bold(AMBER));
    x = put(buf, x, y0, x1, "] ", col(x));
    x = put(buf, x, y0, x1, "◆ ", t.bold(AMBER_HOT));
    x = put(buf, x, y0, x1, title, t.bold(if focused { IVORY } else { AMBER_HOT }));
    x = put(buf, x, y0, x1, " ", col(x));
    if let Some(rt) = right {
        rput(buf, x1, y0, x + 1, &format!(" {rt} "), t.fg(STEEL));
    }
}

fn spark(values: &[u64], w: usize) -> String {
    const BARS: [char; 8] = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];
    let v: Vec<u64> = values.iter().rev().take(w).rev().copied().collect();
    let max = v.iter().copied().max().unwrap_or(0);
    let mut s: String = " ".repeat(w.saturating_sub(v.len()));
    for x in v {
        if x == 0 || max == 0 {
            s.push(' ');
        } else {
            let f = ((x as f64).ln_1p() / (max as f64).ln_1p()).clamp(0.0, 1.0);
            s.push(BARS[((f * 7.0).round() as usize).min(7)]);
        }
    }
    s
}

fn tone_color(tone: Tone) -> Rgb {
    match tone {
        Tone::Info => STEEL,
        Tone::Good => FAR,
        Tone::Warn => AMBER,
        Tone::Danger => FLARE,
    }
}

fn verdict_color(v: Verdict) -> Rgb {
    match v {
        Verdict::Silent => FAR,
        Verdict::Chatter | Verdict::Blocked | Verdict::Remote => AMBER,
        Verdict::Sending => FLARE,
        Verdict::Shared => STEEL,
    }
}

/// A verdict as a badge: ` SILENT* ` on its colour.
fn badge(buf: &mut Buffer, t: &Theme, x: u16, y: u16, max_x: u16, text: &str, c: Rgb) -> u16 {
    let st = if t.is_color() {
        Style::default().fg(t.color(GROUND)).bg(t.color(c)).add_modifier(Modifier::BOLD)
    } else {
        Style::default().add_modifier(Modifier::REVERSED | Modifier::BOLD)
    };
    put(buf, x, y, max_x, &format!(" {text} "), st)
}

fn gauge(buf: &mut Buffer, t: &Theme, x: u16, y: u16, max_x: u16, level: Level) -> u16 {
    let c = t.level(level);
    let mut x = put(buf, x, y, max_x, "•", t.bold(c));
    for i in 0..3 {
        let st = if i < level.arcs() { t.bold(c) } else { t.fg(LINE) };
        x = put(buf, x, y, max_x, ")", st);
    }
    x = put(buf, x, y, max_x, " ", Style::default());
    put(buf, x, y, max_x, level.word(), t.bold(c))
}

// ---------------------------------------------------------------- layout

pub struct Layout {
    pub header: Rect,
    pub ai: Rect,
    pub services: Rect,
    pub rules: Rect,
    pub context: Rect,
    pub reason: Rect,
    pub keys: Rect,
}

pub fn layout(area: Rect, has_runtime: bool) -> Layout {
    let (w, h) = (area.width, area.height);
    let left_w = if w >= 110 {
        46
    } else if w >= 96 {
        40
    } else {
        36
    };
    let main_h = h - 2;
    let ai_h: u16 = match (has_runtime, main_h) {
        (false, _) => 4,
        (true, m) if m >= 34 => 10,
        (true, m) if m >= 28 => 8,
        _ => 5,
    };
    let rules_h: u16 = if main_h >= 34 { 5 } else { 3 };
    let services_h = main_h.saturating_sub(HEADER_H + ai_h + rules_h);
    let x = area.x;
    let mut y = area.y;
    let header = Rect::new(x, y, left_w, HEADER_H);
    y += HEADER_H;
    let ai = Rect::new(x, y, left_w, ai_h);
    y += ai_h;
    let services = Rect::new(x, y, left_w, services_h);
    y += services_h;
    let rules = Rect::new(x, y, left_w, rules_h);
    Layout {
        header,
        ai,
        services,
        rules,
        context: Rect::new(x + left_w, area.y, w - left_w, main_h),
        reason: Rect::new(x, area.y + main_h, w, 1),
        keys: Rect::new(x, area.y + main_h + 1, w, 1),
    }
}

pub fn draw(f: &mut Frame, tui: &mut Tui) {
    let area = f.area();
    let t = tui.theme;
    if area.width < MIN_W || area.height < MIN_H {
        let buf = f.buffer_mut();
        let msg = format!("farfield needs at least {MIN_W}×{MIN_H} (this is {}×{}).", area.width, area.height);
        let y = area.y + area.height / 2;
        put(buf, area.x + area.width.saturating_sub(width(&msg)) / 2, y, area.right(), &msg, t.fg(IVORY));
        return;
    }
    let l = layout(area, !tui.app.state.ai.runtimes.is_empty());
    let buf = f.buffer_mut();
    draw_header(buf, tui, l.header);
    draw_ai(buf, tui, l.ai);
    draw_services(buf, tui, l.services);
    draw_rules(buf, tui, l.rules);
    draw_context(buf, tui, l.context);
    draw_reason(buf, tui, l.reason);
    draw_keys(buf, tui, l.keys);
    tui.hits.ai = l.ai;
    tui.hits.services = l.services;
    tui.hits.rules = l.rules;
    tui.hits.context = l.context;
    draw_overlay(f, tui);
}

// ---------------------------------------------------------------- header

fn draw_header(buf: &mut Buffer, tui: &Tui, r: Rect) {
    let t = &tui.theme;
    panel(buf, t, r, None, "farfield", false, None);
    let elapsed = tui.started.elapsed().as_millis() as u64;
    let frame = tui.logo.frame(elapsed, tui.animate && t.is_color());
    for (j, row) in frame.iter().enumerate() {
        for (i, cell) in row.iter().enumerate() {
            let (x, y) = (r.x + 2 + i as u16, r.y + 1 + j as u16);
            if x >= r.right() - 1 || y >= r.bottom() - 1 || cell.ch == ' ' {
                continue;
            }
            let mut st = Style::default();
            if t.is_color() {
                if let Some(c) = cell.fg {
                    st = st.fg(t.color(c));
                }
                if let Some(c) = cell.bg {
                    st = st.bg(t.color(c));
                }
            }
            if let Some(c) = buf.cell_mut((x, y)) {
                c.set_char(cell.ch).set_style(st);
            }
        }
    }
    let st = &tui.app.state;
    let x = r.x + 2 + tui.logo.cols as u16 + 2;
    let max = r.right() - 1;
    gauge(buf, t, x, r.y + 1, max, st.level);
    if tui.app.cfg.tagline {
        put(buf, x, r.y + 2, max, present::TAGLINE, t.fg(STEEL));
    }
    let (up, down) = (format::rate(st.far_up_bps), format::rate(st.far_down_bps));
    let narrow = (max - x) < 22;
    let talkers = format!("{} {}", st.talkers, if st.talkers == 1 { "talker" } else { "talkers" });
    let procs = format!(" · {} procs", st.process_count);
    let ty = if narrow { r.y + 3 } else { r.y + 4 };
    let mut cx = put(buf, x, ty, max, &talkers, t.fg(IVORY));
    if cx + width(&procs) <= max {
        cx = put(buf, cx, ty, max, &procs, t.fg(STEEL));
    }
    let _ = cx;
    if narrow {
        let cx = put(buf, x, r.y + 4, max, "↑ ", t.fg(AMBER));
        put(buf, cx, r.y + 4, max, &up, t.fg(IVORY));
        let cx = put(buf, x, r.y + 5, max, "↓ ", t.fg(FAR));
        put(buf, cx, r.y + 5, max, &down, t.fg(IVORY));
    } else {
        let mut cx = put(buf, x, r.y + 5, max, "↑ ", t.fg(AMBER));
        cx = put(buf, cx, r.y + 5, max, &up, t.fg(IVORY));
        cx = put(buf, cx, r.y + 5, max, "  ↓ ", t.fg(FAR));
        put(buf, cx, r.y + 5, max, &down, t.fg(IVORY));
    }
    let mode = st.mode.map(|m| m.label()).unwrap_or(tui.app.mode.label());
    let line = if tui.paused {
        format!("{mode} · paused")
    } else if tui.demo {
        format!("{mode} · demo")
    } else {
        format!("{mode} · {} · W {} s", format::duration_ms(tui.app.cfg.interval_ms), tui.app.cfg.window_s)
    };
    put(buf, x, r.y + 6, max, &line, if tui.paused { t.bold(AMBER) } else { t.fg(STEEL) });
}

// ------------------------------------------------------- inference watch

fn sampled(tui: &Tui) -> bool {
    matches!(tui.app.capture, CaptureMode::Sampled { .. })
}

fn draw_ai(buf: &mut Buffer, tui: &mut Tui, r: Rect) {
    let t = tui.theme;
    let focused = tui.focus == Focus::Ai || (tui.focus == Focus::Context && tui.ctx_from == Focus::Ai);
    tui.hits.ai_rows = Rect::new(r.x + 1, r.y + 1, r.width.saturating_sub(2), r.height.saturating_sub(2));
    let runtimes = tui.runtimes();
    let right = if runtimes.is_empty() { None } else { Some(format!("{} loaded", runtimes.len())) };
    ramp_panel(buf, &t, r, "Inference watch", focused, right.as_deref());
    let (x, max) = (r.x + 2, r.right() - 2);
    let inner_bottom = r.bottom() - 1;
    if runtimes.is_empty() {
        put(buf, x, r.y + 1, max, "◇ No local AI runtime is loaded.", t.fg(IVORY));
        put(buf, x, r.y + 2, max, "Watching starts when Ollama, LM Studio, … loads.", t.fg(STEEL));
        return;
    }
    let now = tui.app.state.at;
    let sel = runtimes.iter().position(|rt| tui.ai_sel.as_ref() == Some(&rt.service)).unwrap_or(0);
    let rt = runtimes[sel];
    let mut y = r.y + 1;
    // Line 1: state and name, session clock.
    match (&rt.session, rt.state) {
        (Some(s), RuntimeState::Inferring) => {
            let cx = put(buf, x, y, max, "◆ INFERRING ", t.bold(AMBER));
            put(buf, cx, y, max - 6, &rt.name, t.bold(IVORY));
            rput(buf, max, y, cx, &format::clock(s.duration_ms(now) / 1000), t.bold(IVORY));
        }
        _ => {
            let cx = put(buf, x, y, max, "◇ loaded ", t.fg(STEEL));
            put(buf, cx, y, max, &rt.name, t.bold(IVORY));
        }
    }
    y += 1;
    // Line 2: model, accelerator, caller.
    let model = rt.session.as_ref().and_then(|s| s.model.clone()).or_else(|| rt.models.first().cloned()).unwrap_or_else(|| "model unknown".into());
    let mut cx = put(buf, x, y, max, &model, t.fg(STEEL));
    let accel: Vec<&str> = rt.accelerators.iter().map(|a| a.label()).collect();
    if !accel.is_empty() {
        cx = put(buf, cx, y, max, &format!(" · {}", accel.join(" ")), t.fg(STEEL));
    }
    if let Some(c) = rt.callers.first() {
        cx = put(buf, cx, y, max, " · ", t.fg(STEEL));
        put(buf, cx, y, max, c, t.fg(IVORY));
    }
    y += 1;
    let session = rt.session.as_ref();
    if y < inner_bottom {
        if let Some(s) = session {
            let mut cx = put(buf, x, y, max, "far field ", t.fg(STEEL));
            let far_st = if s.far_up + s.far_down > 0 { t.bold(AMBER) } else { t.bold(IVORY) };
            cx = put(buf, cx, y, max, &format!("{} ↑ {} ↓", format::bytes(s.far_up), format::bytes(s.far_down)), far_st);
            put(buf, cx, y, max, &format!(" · spawned {}", s.spawned.len()), t.fg(STEEL));
        } else {
            let last = rt.last_verdict.map(|v| v.word()).unwrap_or("no session yet");
            put(buf, x, y, max, &format!("idle · last session: {last}"), t.fg(STEEL));
        }
        y += 1;
    }
    if y < inner_bottom {
        if let Some(s) = session {
            let label = crate::engine::ai::verdict_label(s.verdict, tui.app.capture);
            let cx = badge(buf, &t, x, y, max, &label, verdict_color(s.verdict));
            put(buf, cx + 1, y, max, &verdict_short(s), t.fg(IVORY));
        } else if let Some(a) = rt.airlock {
            put(buf, x, y, max, &format!("airlock: {a:?} · A toggles"), t.fg(STEEL));
        }
        y += 1;
    }
    // Lower half: today's sessions on a timeline.
    if y + 3 <= inner_bottom {
        hline(buf, x, y, max - x, t.fg(LINE));
        y += 1;
        let sessions = tui.app.state.ai.all_sessions();
        let day_start = local_midnight(now);
        let today: Vec<&&InferenceSession> = sessions.iter().filter(|s| s.started >= day_start).collect();
        let total: u64 = today.iter().map(|s| s.duration_ms(now)).sum();
        let mut cx = put(buf, x, y, max, "today ", t.fg(STEEL));
        cx = put(buf, cx, y, max, &today.len().to_string(), t.bold(IVORY));
        cx = put(buf, cx, y, max, if today.len() == 1 { " session · " } else { " sessions · " }, t.fg(STEEL));
        put(buf, cx, y, max, &format::duration_ms(total), t.bold(IVORY));
        y += 1;
        let w = (max - x) as usize;
        put(buf, x, y, max, &"·".repeat(w), t.fg(LINE));
        let span = now.saturating_sub(day_start).max(1);
        for s in &today {
            let pos = ((s.started - day_start) as u128 * (w.saturating_sub(1)) as u128 / span as u128) as u16;
            put(buf, x + pos, y, max, "▮", t.bold(verdict_color(s.verdict)));
        }
        y += 1;
        if y < inner_bottom {
            let others: Vec<String> = runtimes.iter().enumerate().filter(|(i, _)| *i != sel).map(|(_, r)| r.name.clone()).collect();
            if !others.is_empty() {
                put(buf, x, y, max, &format!("◇ {}", others.join(" · ◇ ")), t.fg(STEEL));
            } else if focused {
                put(buf, x, y, max, "⏎ sessions · A airlock · R receipt", t.fg(STEEL));
            }
        }
    }
}

fn verdict_short(s: &InferenceSession) -> String {
    match s.verdict {
        Verdict::Silent => "0 B seen leaving so far".into(),
        Verdict::Chatter => format!("reached the far field · {} ↑", format::bytes(s.far_up)),
        Verdict::Sending => format!("sent {} to the far field", format::bytes(s.far_up)),
        Verdict::Blocked => format!("tried · {} attempts blocked", s.attempts_blocked),
        Verdict::Shared => "inside a shared process".into(),
        Verdict::Remote => s.hybrid_label.clone().map(|l| format!("left the device ({l})")).unwrap_or_else(|| "expected remote".into()),
    }
}

fn local_midnight(now: crate::model::Millis) -> crate::model::Millis {
    let secs = (now / 1000) as libc::time_t;
    // SAFETY: localtime_r writes into the provided struct.
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    if unsafe { libc::localtime_r(&secs, &mut tm) }.is_null() {
        return now - now % 86_400_000;
    }
    let since = tm.tm_hour as u64 * 3600 + tm.tm_min as u64 * 60 + tm.tm_sec as u64;
    now - since * 1000 - now % 1000
}

// -------------------------------------------------------------- services

fn row_value(tui: &Tui, s: &Service) -> (String, Rgb) {
    let t = &tui.theme;
    if s.kind == Kind::SelfProc {
        let total = s.lifetime.up_bytes + s.lifetime.down_bytes;
        return if total == 0 { ("0 B ever".into(), FAR) } else { (format::bytes(total), FLARE) };
    }
    if s.is_silenced() {
        let n = s.lifetime.attempts_blocked;
        return (if n > 0 { format!("{n} blocked") } else { "silenced".into() }, if n > 0 { AMBER } else { STEEL });
    }
    if s.is_talker() {
        return (format::rate(s.total_bps()), t.rate(s.total_bps()));
    }
    if !s.exposures.is_empty() {
        return ("listening".into(), AMBER);
    }
    if s.last_far_activity.is_some() {
        return ("quiet".into(), STEEL);
    }
    ("0 B".into(), STEEL)
}

fn draw_services(buf: &mut Buffer, tui: &mut Tui, r: Rect) {
    let t = tui.theme;
    let focused = tui.focus == Focus::Services || (tui.focus == Focus::Context && tui.ctx_from == Focus::Services);
    let right = if tui.searching || !tui.search.is_empty() { format!("/{}", tui.search) } else { tui.filter.label().to_string() };
    panel(buf, &t, r, Some("2"), "Services", focused, Some(&right));
    let rows = tui.rows();
    let inner = Rect::new(r.x + 1, r.y + 1, r.width.saturating_sub(2), r.height.saturating_sub(2));
    // The position footer only when there is room for it.
    let footer = if inner.height >= 7 { 1u16 } else { 0 };
    let list_h = inner.height.saturating_sub(footer) as usize;
    let sel = tui.selected_index(&rows);
    if sel < tui.svc_offset {
        tui.svc_offset = sel;
    } else if list_h > 0 && sel >= tui.svc_offset + list_h {
        tui.svc_offset = sel + 1 - list_h;
    }
    tui.svc_offset = tui.svc_offset.min(rows.len().saturating_sub(list_h.max(1)));
    tui.hits.services_rows = Rect::new(inner.x, inner.y, inner.width, list_h as u16);
    let max = inner.right() - 1;
    if rows.is_empty() {
        let msg = if tui.search.is_empty() { present::EMPTY_PRIVATE } else { "No service matches." };
        for (y, line) in (inner.y..).zip(wrap(msg, (inner.width - 2) as usize)) {
            put(buf, inner.x + 1, y, max, &line, t.fg(STEEL));
        }
    }
    let system_members = tui.system_members();
    for (i, row) in rows.iter().enumerate().skip(tui.svc_offset).take(list_h) {
        let y = inner.y + (i - tui.svc_offset) as u16;
        let is_sel = i == sel;
        if is_sel {
            fill_bg(buf, inner.x, y, inner.width, t.selected());
            put(buf, inner.x, y, max, "›", t.bold(AMBER));
        }
        match row {
            Row::System => {
                let (up, down): (f64, f64) = system_members.iter().fold((0.0, 0.0), |a, s| (a.0 + s.stats.up_bps, a.1 + s.stats.down_bps));
                let glyph = if tui.system_open { "▾" } else { "▸" };
                put(buf, inner.x + 2, y, max, glyph, t.fg(STEEL));
                let label = format!("System ({}, quiet)", system_members.len());
                put(buf, inner.x + 4, y, max - 10, &label, t.fg(STEEL));
                rput(buf, max, y, inner.x + 4, &format::rate(up + down), t.fg(t.rate(up + down)));
            }
            Row::Service(id) => {
                let Some(s) = tui.app.state.services.get(id) else { continue };
                let (g, _) = present::row_tag(s.level, &s.trust, s.kind, s.is_talker());
                let gc = match (s.level, &s.trust) {
                    (Level::Danger, _) => FLARE,
                    (_, TrustState::Silenced { .. }) => STEEL,
                    (Level::Noisy, _) | (_, TrustState::Suspended) => AMBER,
                    _ => FAR,
                };
                let indent = if s.system_group && s.level == Level::Private { 2 } else { 0 };
                put(buf, inner.x + 2 + indent, y, max, g, t.fg(gc));
                let (value, vc) = row_value(tui, s);
                let vx = max.saturating_sub(width(&value));
                let mut nx = inner.x + 4 + indent;
                if s.is_ai {
                    nx = put(buf, nx, y, vx.saturating_sub(1), "◆ ", t.bold(AMBER));
                }
                let quiet = !s.is_talker() && s.level == Level::Private && s.kind != Kind::SelfProc;
                let name_st = if s.level == Level::Danger || is_sel {
                    t.bold(if s.level == Level::Danger { FLARE } else { IVORY })
                } else if quiet || s.system_group {
                    t.fg(STEEL)
                } else {
                    t.fg(IVORY)
                };
                put(buf, nx, y, vx.saturating_sub(1), &s.display_name, name_st);
                rput(buf, max, y, vx, &value, t.fg(vc));
            }
        }
    }
    let fy = inner.bottom().saturating_sub(1);
    if footer > 0 && fy > inner.y {
        let text = if tui.searching {
            format!("search: {}▏ · ⏎ done · esc clear", tui.search)
        } else {
            format!("{} of {} · f {} · o {} · / search", if rows.is_empty() { 0 } else { sel + 1 }, rows.len(), tui.filter.label(), tui.sort.label())
        };
        put(buf, inner.x + 2, fy, max, &text, t.fg(STEEL));
    }
}

// ----------------------------------------------------------------- rules

fn draw_rules(buf: &mut Buffer, tui: &mut Tui, r: Rect) {
    let t = tui.theme;
    let focused = tui.focus == Focus::Rules || (tui.focus == Focus::Context && tui.ctx_from == Focus::Rules);
    let items = tui.rule_items();
    let right = if items.is_empty() { None } else { Some(items.len().to_string()) };
    panel(buf, &t, r, Some("3"), "Rules", focused, right.as_deref());
    let inner = Rect::new(r.x + 1, r.y + 1, r.width.saturating_sub(2), r.height.saturating_sub(2));
    tui.hits.rules_rows = inner;
    let max = inner.right() - 1;
    if items.is_empty() {
        put(buf, inner.x + 1, inner.y, max, "Nothing silenced, blocked or trusted.", t.fg(STEEL));
        return;
    }
    let h = inner.height as usize;
    if tui.rule_sel < tui.rule_offset {
        tui.rule_offset = tui.rule_sel;
    } else if h > 0 && tui.rule_sel >= tui.rule_offset + h {
        tui.rule_offset = tui.rule_sel + 1 - h;
    }
    let now = tui.app.state.at;
    for (i, it) in items.iter().enumerate().skip(tui.rule_offset).take(h) {
        let y = inner.y + (i - tui.rule_offset) as u16;
        if i == tui.rule_sel && focused {
            fill_bg(buf, inner.x, y, inner.width, t.selected());
        }
        let (g, gc, name, right) = match it {
            RuleItem::Silence { name, until, .. } => {
                ("✕", STEEL, name.clone(), until.map(|u| format!("{} left", format::duration_ms(u.saturating_sub(now)))).unwrap_or_else(|| "always".into()))
            }
            RuleItem::Block { cidr } => ("✕", STEEL, cidr.to_string(), "blocked".into()),
            RuleItem::Trust { name, .. } => ("○", FAR, name.clone(), "trusted".into()),
        };
        put(buf, inner.x + 1, y, max, g, t.fg(gc));
        let rx = rput(buf, max, y, inner.x + 3, &right, t.fg(if right == "trusted" { FAR } else { STEEL }));
        put(buf, inner.x + 3, y, rx.saturating_sub(1), &name, t.fg(IVORY));
    }
}

// --------------------------------------------------------------- context

fn draw_context(buf: &mut Buffer, tui: &mut Tui, r: Rect) {
    let t = tui.theme;
    let focused = tui.focus == Focus::Context;
    let back = if focused { "esc back" } else { "⏎ or 0 focuses" };
    match tui.ctx_from {
        Focus::Ai => {
            let title = tui.selected_runtime().map(|r| format!("Inference watch · {}", r.name)).unwrap_or_else(|| "Inference watch".into());
            panel(buf, &t, r, Some("0"), &title, focused, Some(back));
            ctx_ai(buf, tui, r);
        }
        Focus::Rules => {
            panel(buf, &t, r, Some("0"), "Rules", focused, Some(back));
            ctx_rules(buf, tui, r);
        }
        _ => {
            let rows = tui.rows();
            let is_system = rows.get(tui.selected_index(&rows)) == Some(&Row::System);
            if is_system {
                panel(buf, &t, r, Some("0"), "System", focused, Some(back));
                ctx_system(buf, tui, r);
            } else if let Some(s) = tui.selected_service().cloned() {
                panel(buf, &t, r, Some("0"), &s.display_name, focused, Some(back));
                ctx_service(buf, tui, r, &s);
            } else {
                panel(buf, &t, r, Some("0"), "Detail", focused, None);
                let x = r.x + 2;
                put(buf, x, r.y + 1, r.right() - 2, present::EMPTY_PRIVATE, t.fg(STEEL));
            }
        }
    }
}

pub fn ordered_flows(s: &Service) -> Vec<&Flow> {
    let mut v: Vec<&Flow> = s.flows.iter().collect();
    v.sort_by(|a, b| {
        (a.zone == Zone::Near).cmp(&(b.zone == Zone::Near)).then((b.up.unwrap_or(0) + b.down.unwrap_or(0)).cmp(&(a.up.unwrap_or(0) + a.down.unwrap_or(0))))
    });
    v
}

fn why(rule: RuleId) -> &'static str {
    match rule {
        RuleId::D1 => "D1 fires when the executable runs from a temporary or world-writable place (/tmp, ~/Downloads, …) and reaches the far field. Legitimate software rarely does that.",
        RuleId::D2 => "D2 fires when the executable was deleted or replaced on disk while it runs, and it reaches the far field. The code running is not the code on disk.",
        RuleId::D3 => "D3 fires when an unsigned binary, or one whose signature is invalid, reaches the far field. Ad-hoc signatures count as NOISY (N3) instead.",
        RuleId::D4 => "D4 fires when a trusted service's identity changed: a different Team ID or executable hash. Trust is suspended until you confirm (t).",
        RuleId::D5 => "D5 fires when an untrusted service uploads at least 25 MB in the window, at 4:1 or more up:down. That shape looks like exfiltration.",
        RuleId::D6 => "D6 fires when a destination is on one of your local blocklists (blocklists/*.txt). farfield ships none and downloads none.",
        RuleId::D7 => "D7 fires if farfield itself reaches the far field. It never should: please report it.",
        RuleId::D8 => "D8 fires when a local AI runtime, or something it spawned, uploads 64 KB or more to the far field while inferring: the SENDING verdict.",
        RuleId::N1 => "N1 fires when an untrusted service moves more than the noise floor (1 KB), or opens a new far-field connection, within the window. Trusting it stops N1; DANGER rules (D1–D8) still apply.",
        RuleId::N2 => "N2 fires when an untrusted service listens on a non-loopback interface: other machines could connect to it, even with no traffic yet.",
        RuleId::N3 => "N3 fires when ad-hoc-signed code (typical of developer builds) reaches the far field.",
        RuleId::N4 => "N4 fires when a local AI runtime reached the far field while inferring (CHATTER), tried and was blocked, or a hybrid runtime left the device. It fires for trusted runtimes too.",
    }
}

fn wrap(text: &str, w: usize) -> Vec<String> {
    let mut out = Vec::new();
    let mut line = String::new();
    for word in text.split_whitespace() {
        if !line.is_empty() && width(&line) as usize + 1 + width(word) as usize > w {
            out.push(std::mem::take(&mut line));
        }
        if !line.is_empty() {
            line.push(' ');
        }
        line.push_str(word);
    }
    if !line.is_empty() {
        out.push(line);
    }
    out
}

fn section(buf: &mut Buffer, t: &Theme, x: u16, y: u16, max: u16, title: &str) {
    let label = format!("─ {title} ");
    let cx = put(buf, x, y, max, &label, t.fg(STEEL));
    hline(buf, cx, y, max.saturating_sub(cx), t.fg(LINE));
}

fn ctx_service(buf: &mut Buffer, tui: &mut Tui, r: Rect, s: &Service) {
    let t = tui.theme;
    let (x, max) = (r.x + 2, r.right() - 2);
    let bottom = r.bottom() - 1;
    let mut y = r.y + 1;
    // The level and its top reason.
    let (g, word) = present::row_tag(s.level, &s.trust, s.kind, s.is_talker());
    let lc = if s.is_silenced() { STEEL } else { t.level(s.level) };
    let mut cx = put(buf, x, y, max, &format!("{g} {} ", word.to_uppercase()), t.bold(lc));
    if let Some(rsn) = s.reasons.first() {
        cx = put(buf, cx + 1, y, max, &format!("{:?} ", rsn.rule), t.bold(lc));
        put(buf, cx, y, max, &rsn.text, t.fg(IVORY));
    } else if s.kind == Kind::SelfProc {
        put(buf, cx + 1, y, max, present::SELF_ROW, t.fg(IVORY));
    } else if s.is_trusted() {
        put(buf, cx + 1, y, max, "trusted · DANGER rules still apply", t.fg(STEEL));
    } else {
        put(buf, cx + 1, y, max, "nothing here needs a look", t.fg(STEEL));
    }
    y += 2;
    let kv = |buf: &mut Buffer, y: u16, k: &str, v: &str, st: Style| {
        put(buf, x, y, max, k, t.fg(STEEL));
        put(buf, x + 11, y, max, v, st);
    };
    kv(buf, y, "identity", s.id.as_str(), t.fg(IVORY));
    y += 1;
    let ident =
        format!("{} · {}", s.fingerprint.as_deref().map(|f| if f.len() > 16 { &f[..16] } else { f }).unwrap_or("no fingerprint"), s.identity.describe());
    kv(buf, y, "", &ident, t.fg(STEEL));
    y += 1;
    if let Some(p) = s.exe_paths.iter().next() {
        let more = if s.exe_paths.len() > 1 { format!("  +{}", s.exe_paths.len() - 1) } else { String::new() };
        kv(buf, y, "path", &format!("{}{more}", p.display()), t.fg(STEEL));
        y += 1;
    }
    let trust = match &s.trust {
        TrustState::Unknown => "not trusted".to_string(),
        TrustState::Trusted => "trusted".into(),
        TrustState::Suspended => "trust suspended (identity changed)".into(),
        TrustState::Silenced { until: None } => "silenced".into(),
        TrustState::Silenced { until: Some(u) } => format!("silenced until {}", format::local_hm(*u)),
    };
    kv(
        buf,
        y,
        "processes",
        &format!("{} · {} · {} · first seen {}", s.pids.len(), s.kind.label(), trust, format::local_hm(s.lifetime.first_seen)),
        t.fg(STEEL),
    );
    y += 2;
    // Sparklines: Amber up, Far down.
    if y + 3 < bottom {
        let w = (max - x).saturating_sub(16) as usize;
        let ups: Vec<u64> = s.spark.iter().map(|p| p.0).collect();
        let downs: Vec<u64> = s.spark.iter().map(|p| p.1).collect();
        put(buf, x, y, max, "↑ ", t.bold(AMBER));
        put(buf, x + 2, y, max, &spark(&ups, w), t.fg(AMBER));
        rput(buf, max, y, x, &format!("{}/s", format::rate(s.stats.up_bps)), t.fg(IVORY));
        y += 1;
        put(buf, x, y, max, "↓ ", t.bold(FAR));
        put(buf, x + 2, y, max, &spark(&downs, w), t.fg(FAR));
        rput(buf, max, y, x, &format!("{}/s", format::rate(s.stats.down_bps)), t.fg(IVORY));
        y += 1;
        let line = format!(
            "last {} s ↑ {} ↓ {} · lifetime ↑ {} ↓ {}",
            tui.app.cfg.window_s,
            format::bytes(s.stats.up_bytes),
            format::bytes(s.stats.down_bytes),
            format::bytes(s.lifetime.up_bytes),
            format::bytes(s.lifetime.down_bytes)
        );
        put(buf, x, y, max, &line, t.fg(STEEL));
        y += 1;
        // With history on: the last 24 hours, one cell per hour.
        if let Some(day) = tui.history_day(&s.id) {
            if day.iter().any(|&v| v > 0) && y + 2 < bottom {
                put(buf, x, y, max, "24h ", t.fg(STEEL));
                put(buf, x + 4, y, max, &spark(&day, day.len()), t.fg(AMBER_HOT));
                rput(buf, max, y, x, &format!("{} today", format::bytes(day.iter().sum())), t.fg(STEEL));
                y += 1;
            }
        }
        y += 1;
    }
    // Flow table.
    let flows = ordered_flows(s);
    let actions_h = 6u16;
    let why_h = if bottom > y + 16 { 4u16 } else { 0 };
    let table_h = bottom.saturating_sub(y + actions_h + why_h + 1) as usize;
    if table_h >= 2 && !flows.is_empty() {
        let wide = max - x >= 70;
        put(buf, x, y, max, if wide { "PROTO DIR REMOTE                  ORG           HOST" } else { "PROTO DIR REMOTE                  ORG" }, t.fg(STEEL));
        rput(buf, max - 10, y, x, "↑", t.fg(STEEL));
        rput(buf, max, y, x, "↓", t.fg(STEEL));
        y += 1;
        let rows_h = table_h - 1;
        let focused = tui.focus == Focus::Context;
        if tui.ctx_sel < tui.ctx_offset {
            tui.ctx_offset = tui.ctx_sel;
        } else if rows_h > 0 && tui.ctx_sel >= tui.ctx_offset + rows_h.saturating_sub(1) {
            tui.ctx_offset = (tui.ctx_sel + 2).saturating_sub(rows_h);
        }
        tui.hits.ctx_rows = Rect::new(r.x + 1, y, r.width - 2, rows_h as u16);
        let shown = flows.iter().enumerate().skip(tui.ctx_offset).take(rows_h.saturating_sub(1).max(1));
        for (i, f) in shown {
            let near = f.zone == Zone::Near;
            let c = if near { DIM } else { IVORY };
            let sc = if near { DIM } else { STEEL };
            if focused && i == tui.ctx_sel {
                fill_bg(buf, r.x + 1, y, r.width - 2, t.selected());
            }
            let proto = format!("{:?}", f.proto).to_lowercase();
            let dir = if f.direction == Direction::Outbound { "↗" } else { "↙" };
            let mut cx = put(buf, x, y, max, &format!("{proto:<6}"), t.fg(sc));
            cx = put(buf, cx, y, max, &format!("{dir:<4}"), t.fg(sc));
            let remote = fit(&f.remote.to_string(), 23);
            cx = put(buf, cx, y, max, &format!("{remote:<24}"), t.fg(c));
            let org = if near { "near".to_string() } else { f.org.clone().unwrap_or_else(|| "—".into()) };
            cx = put(buf, cx, y, max - 21, &format!("{:<14}", fit(&org, 13)), t.fg(sc));
            if wide {
                put(buf, cx, y, max - 21, &fit(f.hostname.as_deref().unwrap_or("—"), 12), t.fg(sc));
            }
            rput(buf, max - 10, y, x, &f.up.map(format::bytes).unwrap_or_else(|| "—".into()), t.fg(c));
            rput(buf, max, y, x, &f.down.map(format::bytes).unwrap_or_else(|| "—".into()), t.fg(c));
            y += 1;
        }
        let far = flows.iter().filter(|f| f.zone == Zone::Far).count();
        let hidden = flows.len().saturating_sub(tui.ctx_offset + rows_h.saturating_sub(1));
        let note = if hidden > 0 {
            format!("+{hidden} more · {far} far-field · near-field flows are dimmed")
        } else {
            format!("{far} far-field · near-field flows are dimmed")
        };
        put(buf, x, y, max, &note, t.fg(STEEL));
        y += 2;
    } else if flows.is_empty() {
        let text = if !s.exposures.is_empty() {
            format!("Listening on {}: reachable from outside this machine.", s.exposures.iter().map(|e| e.to_string()).collect::<Vec<_>>().join(", "))
        } else {
            "No open flows right now.".into()
        };
        put(buf, x, y, max, &text, t.fg(STEEL));
        y += 2;
    }
    // Actions.
    if y + 2 < bottom {
        section(buf, &t, x, y, max, "actions");
        y += 1;
        let mut acts: Vec<(&str, String)> = Vec::new();
        if s.kind != Kind::SelfProc {
            if s.is_silenced() {
                acts.push(("u", format!("release {}", s.display_name)));
            } else {
                acts.push(("s", format!("silence {}", s.display_name)));
            }
            acts.push((
                "t",
                if s.is_trusted() {
                    "take trust back".into()
                } else if s.trust == TrustState::Suspended {
                    "confirm the new identity".into()
                } else {
                    "trust it".into()
                },
            ));
            if tui.focus == Focus::Context {
                if let Some(f) = flows.get(tui.ctx_sel) {
                    acts.push(("b", format!("block {} for every service", f.remote.ip())));
                }
            } else if !flows.is_empty() {
                acts.push(("⏎", "pick a flow (then b blocks its destination)".into()));
            }
            acts.push(("c", "copy identity".into()));
        }
        if s.level == Level::Danger {
            acts.push(("a", "acknowledge (trusts and silences nothing)".into()));
        }
        for (k, label) in acts {
            if y >= bottom {
                break;
            }
            let cx = put(buf, x, y, max, k, t.bold(AMBER));
            put(buf, cx + 2, y, max, &label, t.fg(IVORY));
            y += 1;
        }
        y += 1;
    }
    // Why this level.
    if let Some(rsn) = s.reasons.first() {
        if y + 1 < bottom {
            section(buf, &t, x, y, max, "why this level");
            y += 1;
            for line in wrap(why(rsn.rule), (max - x) as usize) {
                if y >= bottom {
                    break;
                }
                put(buf, x, y, max, &line, t.fg(STEEL));
                y += 1;
            }
        }
    }
}

fn ctx_system(buf: &mut Buffer, tui: &mut Tui, r: Rect) {
    let t = tui.theme;
    let (x, max) = (r.x + 2, r.right() - 2);
    let mut y = r.y + 1;
    for line in wrap(
        "OS components (Apple platform binaries; on Linux, root-owned packaged binaries in system units) talk all the time: time sync, certificate checks, push, updates. In quiet mode they don't trigger N1 or N2. DANGER rules still apply. Set system = \"count\" in config.toml to treat them like any other service.",
        (max - x) as usize,
    ) {
        put(buf, x, y, max, &line, t.fg(STEEL));
        y += 1;
    }
    y += 1;
    let mut members = tui.system_members();
    members.sort_by(|a, b| b.total_bps().total_cmp(&a.total_bps()));
    for s in members {
        if y >= r.bottom() - 1 {
            break;
        }
        put(buf, x, y, max, &s.display_name, t.fg(IVORY));
        rput(buf, max, y, x, &format::rate(s.total_bps()), t.fg(t.rate(s.total_bps())));
        y += 1;
    }
    put(buf, x, r.bottom() - 2, max, "⏎ on the System row expands it in [2]", t.fg(STEEL));
}

fn ctx_rules(buf: &mut Buffer, tui: &mut Tui, r: Rect) {
    let t = tui.theme;
    let (x, max) = (r.x + 2, r.right() - 2);
    let mut y = r.y + 1;
    let items = tui.rule_items();
    // NEW-4: only a helper that can actually silence counts as enforcing; a
    // watch-only helper answers rules but enforces nothing.
    let enforced = tui.app.helper.as_ref().is_some_and(|h| h.can(&crate::helper::Cap::Silence));
    match items.get(tui.rule_sel) {
        None => {
            put(buf, x, y, max, "No rules.", t.fg(IVORY));
            y += 2;
            for line in wrap("Silence a service with s, trust it with t, or block a destination with b in a service's flows. Rules live in ~/.config/farfield/rules.toml and trust.toml: plain text you can edit.", (max - x) as usize) {
                put(buf, x, y, max, &line, t.fg(STEEL));
                y += 1;
            }
        }
        Some(RuleItem::Silence { id, name, until }) => {
            put(buf, x, y, max, &format!("✕ {name} is silenced"), t.bold(IVORY));
            y += 1;
            put(buf, x, y, max, id.as_str(), t.fg(STEEL));
            y += 1;
            let when = until.map(|u| format!("until {}", format::local_datetime(u))).unwrap_or_else(|| "always (or until restart)".into());
            put(buf, x, y, max, &when, t.fg(STEEL));
            y += 1;
            if let Some(s) = tui.app.state.services.get(id) {
                put(buf, x, y, max, &format!("{} attempts blocked so far", s.lifetime.attempts_blocked), t.fg(STEEL));
                y += 1;
            }
            y += 1;
            let cx = put(buf, x, y, max, "u", t.bold(AMBER));
            put(buf, cx + 2, y, max, "release it", t.fg(IVORY));
            y += 2;
            put(buf, x, y, max, "`farfield release --all` releases everything.", t.fg(STEEL));
        }
        Some(RuleItem::Block { cidr }) => {
            put(buf, x, y, max, &format!("✕ {cidr} is blocked for every service"), t.bold(IVORY));
            y += 2;
            let cx = put(buf, x, y, max, "u", t.bold(AMBER));
            put(buf, cx + 2, y, max, "unblock it", t.fg(IVORY));
        }
        Some(RuleItem::Trust { id, name, since, fingerprint }) => {
            put(buf, x, y, max, &format!("○ {name} is trusted"), t.bold(FAR));
            y += 1;
            put(buf, x, y, max, id.as_str(), t.fg(STEEL));
            y += 1;
            put(
                buf,
                x,
                y,
                max,
                &format!("since {} · identity {}", format::local_datetime(*since), fingerprint.as_deref().unwrap_or("not recorded")),
                t.fg(STEEL),
            );
            y += 2;
            for line in wrap(
                "Trusted services don't trigger N1–N3. DANGER rules still apply, and if the identity changes (D4) trust is suspended until you confirm it.",
                (max - x) as usize,
            ) {
                put(buf, x, y, max, &line, t.fg(STEEL));
                y += 1;
            }
            y += 1;
            let cx = put(buf, x, y, max, "u", t.bold(AMBER));
            put(buf, cx + 2, y, max, "take trust back", t.fg(IVORY));
        }
    }
    if !enforced && items.iter().any(|i| !matches!(i, RuleItem::Trust { .. })) {
        let msg = tui.app.helper_missing_text();
        let lines = wrap(&msg, (max - x) as usize);
        let top = r.bottom().saturating_sub(1 + lines.len() as u16);
        for (yy, l) in (top..).zip(lines) {
            put(buf, x, yy, max, &l, t.fg(AMBER));
        }
    }
}

fn ctx_ai(buf: &mut Buffer, tui: &mut Tui, r: Rect) {
    let t = tui.theme;
    let (x, max) = (r.x + 2, r.right() - 2);
    let bottom = r.bottom() - 1;
    let mut y = r.y + 1;
    let Some(rt) = tui.selected_runtime().cloned() else {
        for line in wrap(
            "Inference watch shows what left this machine while a local AI model was working. It starts when a runtime from the catalogue (Ollama, LM Studio, llama.cpp, MLX, …) loads, or any process maps a model file. During a session, the runtime, everything it spawns and its callers are watched; the verdict says whether anything reached the far field.",
            (max - x) as usize,
        ) {
            put(buf, x, y, max, &line, t.fg(STEEL));
            y += 1;
        }
        y += 1;
        put(buf, x, y, max, &format!("{} runtimes in the catalogue · `farfield doctor` shows them", tui.app.catalogue.entries.len()), t.fg(STEEL));
        return;
    };
    let now = tui.app.state.at;
    // The headline: verdict badge and the sentence (§13.5).
    let current = rt.session.clone();
    let last = tui.runtime_sessions().first().map(|s| (*s).clone());
    if let Some(s) = current.as_ref().or(last.as_ref()) {
        let label = crate::engine::ai::verdict_label(s.verdict, tui.app.capture);
        let cx = badge(buf, &t, x, y, max, &label, verdict_color(s.verdict));
        put(buf, cx + 1, y, max, &verdict_sentence(s, now), t.fg(IVORY));
        y += 2;
    }
    let state = match rt.state {
        RuntimeState::Inferring => "◆ inferring",
        RuntimeState::Loaded => "◇ loaded",
    };
    let facts: Vec<(&str, String)> = vec![
        ("state", state.to_string()),
        ("models", if rt.models.is_empty() { "unknown".into() } else { rt.models.join(", ") }),
        ("accel", if rt.accelerators.is_empty() { "none seen".into() } else { rt.accelerators.iter().map(|a| a.label()).collect::<Vec<_>>().join(" ") }),
        ("callers", if rt.callers.is_empty() { "none".into() } else { rt.callers.join(", ") }),
        (
            "airlock",
            match tui.app.cfg.airlock_for(&rt.name) {
                Some(m) => format!("{m:?} · A turns it off").to_lowercase(),
                None => "off · A turns it on (needs a helper)".into(),
            },
        ),
    ];
    for (k, v) in facts {
        put(buf, x, y, max, k, t.fg(STEEL));
        put(buf, x + 10, y, max, &v, t.fg(if k == "state" && rt.state == RuntimeState::Inferring { AMBER } else { IVORY }));
        y += 1;
    }
    if let Some(l) = &rt.hybrid_label {
        put(buf, x + 10, y, max, &format!("hybrid by design: larger requests may go to {l}"), t.fg(STEEL));
        y += 1;
    }
    y += 1;
    // Sessions.
    let sessions: Vec<InferenceSession> = tui.runtime_sessions().into_iter().cloned().collect();
    section(buf, &t, x, y, max, &format!("sessions · {}", sessions.len()));
    y += 1;
    if sessions.is_empty() {
        put(buf, x, y, max, "No session yet. A session starts when the runtime is busy for 1 s.", t.fg(STEEL));
        return;
    }
    put(buf, x, y, max, "TIME   DUR      MODEL", t.fg(STEEL));
    rput(buf, max - 22, y, x, "FAR ↑", t.fg(STEEL));
    rput(buf, max - 11, y, x, "FAR ↓", t.fg(STEEL));
    rput(buf, max, y, x, "VERDICT", t.fg(STEEL));
    y += 1;
    let detail_h = 7u16;
    let list_h = bottom.saturating_sub(y + detail_h).max(2) as usize;
    let sel = tui.ctx_sel.min(sessions.len() - 1);
    if sel < tui.ctx_offset {
        tui.ctx_offset = sel;
    } else if sel >= tui.ctx_offset + list_h {
        tui.ctx_offset = sel + 1 - list_h;
    }
    tui.hits.ctx_rows = Rect::new(r.x + 1, y, r.width - 2, list_h as u16);
    for (i, s) in sessions.iter().enumerate().skip(tui.ctx_offset).take(list_h) {
        if tui.focus == Focus::Context && i == sel {
            fill_bg(buf, r.x + 1, y, r.width - 2, t.selected());
        }
        let model = s.model.clone().unwrap_or_else(|| "—".into());
        put(buf, x, y, max, &format!("{:<6} {:<8} ", format::local_hm(s.started), format::duration_ms(s.duration_ms(now))), t.fg(IVORY));
        put(buf, x + 16, y, max - 30, &model, t.fg(STEEL));
        rput(buf, max - 22, y, x, &format::bytes(s.far_up), t.fg(if s.far_up > 0 { AMBER } else { IVORY }));
        rput(buf, max - 11, y, x, &format::bytes(s.far_down), t.fg(IVORY));
        let label = crate::engine::ai::verdict_label(s.verdict, tui.app.capture);
        rput(buf, max, y, x, &label, t.bold(verdict_color(s.verdict)));
        y += 1;
    }
    y += 1;
    // The selected session's flows, spawned processes, callers.
    if let Some(s) = sessions.get(sel) {
        let mut lines: Vec<(String, Rgb)> = Vec::new();
        for f in s.far_flows.iter().take(3) {
            lines.push((
                format!(
                    "↗ {} {} · {} · {} ↑ {} ↓",
                    f.org.as_deref().unwrap_or("unknown network"),
                    f.remote,
                    f.process,
                    format::bytes(f.up),
                    format::bytes(f.down)
                ),
                IVORY,
            ));
        }
        for sp in s.spawned.iter().take(3) {
            let c = if sp.far_up + sp.far_down > 0 { AMBER } else { STEEL };
            lines.push((format!("spawned {} (pid {}) · far field {} ↑ {} ↓", sp.exe, sp.pid, format::bytes(sp.far_up), format::bytes(sp.far_down)), c));
        }
        for c in s.callers.iter().take(2) {
            lines.push((format!("caller {} · not counted · its own far field {} ↑", c.name, format::bytes(c.far_up)), STEEL));
        }
        if lines.is_empty() {
            lines.push(("No far-field flows, no spawned processes that reached out.".into(), STEEL));
        }
        for (l, c) in lines {
            if y >= bottom.saturating_sub(1) {
                break;
            }
            put(buf, x, y, max, &l, t.fg(c));
            y += 1;
        }
    }
    if sampled(tui) {
        put(buf, x, bottom.saturating_sub(1), max, crate::report::SAMPLED_NOTE, t.fg(STEEL));
    }
}

/// The session sentence (§13.5 microcopy).
fn verdict_sentence(s: &InferenceSession, now: crate::model::Millis) -> String {
    let n = &s.runtime_name;
    let dur = format::duration_ms(s.duration_ms(now));
    let worked = if s.active { "has worked" } else { "worked" };
    match s.verdict {
        // §13.5 says "Nothing reached the far field"; §18 asks for what was
        // seen instead. The badge's * and the pane's note carry sampling.
        Verdict::Silent => format!("{n} {worked} for {dur}. 0 B seen reaching the far field."),
        Verdict::Sending => format!("{n} sent {} to the far field while it was inferring. ⏎ shows where.", format::bytes(s.far_up)),
        Verdict::Chatter => format!("{n} reached the far field while inferring ({} ↑ · {} ↓).", format::bytes(s.far_up), format::bytes(s.far_down)),
        Verdict::Blocked => format!("{n} tried to reach the far field while inferring. {} attempts were blocked.", s.attempts_blocked),
        Verdict::Shared => format!("This model runs inside {n}. farfield can't separate its traffic from your browsing."),
        Verdict::Remote => match &s.hybrid_label {
            Some(l) => format!("{n} left the device ({l}), by design."),
            None => format!("{n} used a remote model, as expected ({} ↑).", format::bytes(s.far_up)),
        },
    }
}

// --------------------------------------------------------- bottom lines

fn draw_reason(buf: &mut Buffer, tui: &Tui, r: Rect) {
    let t = tui.theme;
    let max = r.right() - 1;
    if let Some(toast) = &tui.toast {
        put(buf, r.x + 1, r.y, max, &toast.text, t.bold(tone_color(toast.tone)));
        return;
    }
    if let Some(e) = &tui.error {
        put(buf, r.x + 1, r.y, max, &format!("collector: {e}"), t.fg(AMBER));
        return;
    }
    let st = &tui.app.state;
    if tui.samples == 0 {
        put(buf, r.x + 1, r.y, max, &format!("Watching… first sample from {}.", tui.collector), t.fg(STEEL));
        return;
    }
    match st.reasons.first() {
        None => {
            put(buf, r.x + 1, r.y, max, present::EMPTY_PRIVATE, t.fg(STEEL));
        }
        Some(top) => {
            let level = top.effective_level();
            let rules: Vec<String> = st.reasons.iter().filter(|x| x.service == top.service).map(|x| format!("{:?}", x.rule)).collect();
            let hint = if level == Level::Danger { "a acknowledge · r all" } else { "r all reasons" };
            let hx = rput(buf, max, r.y, r.x, hint, t.fg(STEEL));
            let cx = put(buf, r.x + 1, r.y, hx, &format!("{} ", level.word()), t.bold(t.level(level)));
            let mut rules = rules;
            rules.dedup();
            put(buf, cx + 1, r.y, hx.saturating_sub(1), &format!("{} ({})", top.text, rules.join(", ")), t.fg(IVORY));
        }
    }
}

fn draw_keys(buf: &mut Buffer, tui: &Tui, r: Rect) {
    let t = tui.theme;
    let keys: Vec<(&str, &str)> = match (tui.focus, tui.ctx_from) {
        (Focus::Context, Focus::Services) => vec![
            ("esc", "back"),
            ("↑↓", "flow"),
            ("s", "silence"),
            ("u", "release"),
            ("t", "trust"),
            ("b", "block dest"),
            ("c", "copy"),
            ("a", "ack"),
            ("?", "help"),
            ("q", "quit"),
        ],
        (Focus::Ai, _) | (Focus::Context, Focus::Ai) => vec![
            ("1-3", "panels"),
            ("0", "context"),
            ("↑↓", "move"),
            ("⏎", "sessions"),
            ("A", "airlock"),
            ("R", "receipt"),
            ("s", "silence"),
            ("t", "trust"),
            ("?", "help"),
            ("q", "quit"),
        ],
        (Focus::Rules, _) | (Focus::Context, Focus::Rules) => {
            vec![("1-3", "panels"), ("0", "context"), ("↑↓", "move"), ("u", "release"), ("⏎", "open"), ("?", "help"), ("q", "quit")]
        }
        _ => vec![
            ("1-3", "panels"),
            ("0", "context"),
            ("↑↓", "move"),
            ("⏎", "open"),
            ("s", "silence"),
            ("u", "release"),
            ("t", "trust"),
            ("a", "ack"),
            ("i", "AI"),
            ("f", "filter"),
            ("/", "search"),
            ("?", "help"),
            ("q", "quit"),
        ],
    };
    let mut x = r.x + 1;
    let max = r.right();
    for (k, label) in keys {
        let need = width(k) + 1 + width(label) + 2;
        if x + need > max {
            break;
        }
        x = put(buf, x, r.y, max, k, t.bold(AMBER));
        x = put(buf, x + 1, r.y, max, label, t.fg(STEEL));
        x += 2;
    }
}

// --------------------------------------------------------------- overlays

fn centered(area: Rect, w: u16, h: u16) -> Rect {
    let w = w.min(area.width.saturating_sub(4));
    let h = h.min(area.height.saturating_sub(2));
    Rect::new(area.x + (area.width - w) / 2, area.y + (area.height - h) / 2, w, h)
}

fn dialog(f: &mut Frame, t: &Theme, w: u16, h: u16, title: &str) -> Rect {
    let r = centered(f.area(), w, h);
    f.render_widget(Clear, r);
    let buf = f.buffer_mut();
    if t.is_color() {
        for y in r.y..r.bottom() {
            fill_bg(buf, r.x, y, r.width, Style::default().bg(t.color(GROUND)));
        }
    }
    panel(buf, t, r, None, title, true, Some("esc"));
    r
}

fn text_dialog(f: &mut Frame, t: &Theme, title: &str, lines: &[(String, Style)], scroll: u16) {
    let area = f.area();
    let w = (area.width * 4 / 5).clamp(60, 100);
    let h = (lines.len() as u16 + 2).min(area.height.saturating_sub(2));
    let r = dialog(f, t, w, h.max(6), title);
    let buf = f.buffer_mut();
    let inner_h = r.height.saturating_sub(2) as usize;
    let scroll = (scroll as usize).min(lines.len().saturating_sub(inner_h));
    for (i, (l, st)) in lines.iter().skip(scroll).take(inner_h).enumerate() {
        put(buf, r.x + 2, r.y + 1 + i as u16, r.right() - 2, l, *st);
    }
}

fn draw_overlay(f: &mut Frame, tui: &Tui) {
    let t = tui.theme;
    match &tui.overlay {
        Overlay::None => {}
        Overlay::Help { scroll } => {
            let lines: Vec<(String, Style)> = help_lines().into_iter().map(|(s, head)| (s, if head { t.bold(IVORY) } else { t.fg(STEEL) })).collect();
            text_dialog(f, &t, "Help", &lines, *scroll);
        }
        Overlay::Reasons { scroll } => {
            let st = &tui.app.state;
            let mut lines: Vec<(String, Style)> =
                vec![(format!("{} · {}", st.level.word(), st.level.meaning()), t.bold(t.level(st.level))), (String::new(), Style::default())];
            if st.reasons.is_empty() {
                lines.push((present::EMPTY_PRIVATE.into(), t.fg(STEEL)));
            }
            for r in &st.reasons {
                let ack = if r.acknowledged { "  (acknowledged)" } else { "" };
                lines.push((format!("{:?}  {}{ack}", r.rule, r.text), t.fg(t.level(r.effective_level()))));
            }
            text_dialog(f, &t, "Reasons", &lines, *scroll);
        }
        Overlay::Receipt { text, scroll } => {
            let lines: Vec<(String, Style)> = text.lines().map(|l| (l.to_string(), t.fg(IVORY))).collect();
            text_dialog(f, &t, "Silence receipt · `farfield ai report` prints it", &lines, *scroll);
        }
        Overlay::Message { title, text } => {
            let w = 64u16;
            let lines = wrap(text, (w - 4) as usize);
            let r = dialog(f, &t, w, lines.len() as u16 + 4, title);
            let buf = f.buffer_mut();
            for (i, l) in lines.iter().enumerate() {
                put(buf, r.x + 2, r.y + 1 + i as u16, r.right() - 2, l, t.fg(IVORY));
            }
            put(buf, r.x + 2, r.bottom() - 2, r.right() - 2, "any key closes", t.fg(STEEL));
        }
        Overlay::Confirm { title, text, .. } => {
            let w = 64u16;
            let lines = wrap(text, (w - 4) as usize);
            let r = dialog(f, &t, w, lines.len() as u16 + 4, title);
            let buf = f.buffer_mut();
            for (i, l) in lines.iter().enumerate() {
                put(buf, r.x + 2, r.y + 1 + i as u16, r.right() - 2, l, t.fg(IVORY));
            }
            let mut cx = put(buf, r.x + 2, r.bottom() - 2, r.right() - 2, "y", t.bold(AMBER));
            cx = put(buf, cx + 1, r.bottom() - 2, r.right() - 2, "yes   ", t.fg(STEEL));
            cx = put(buf, cx, r.bottom() - 2, r.right() - 2, "n", t.bold(AMBER));
            put(buf, cx + 1, r.bottom() - 2, r.right() - 2, "no", t.fg(STEEL));
        }
        Overlay::Silence { name, choice, lan, .. } => {
            let w = 68u16;
            let text = format!("Silence {name}? It keeps running, it just can't reach the far field. `u` undoes it.{}", crate::report::OPEN_FLOWS_NOTE);
            let lines = wrap(&text, (w - 4) as usize);
            let r = dialog(f, &t, w, lines.len() as u16 + 7, "Silence");
            let buf = f.buffer_mut();
            let mut y = r.y + 1;
            for l in &lines {
                put(buf, r.x + 2, y, r.right() - 2, l, t.fg(IVORY));
                y += 1;
            }
            y += 1;
            let mut x = r.x + 2;
            for (i, (_, label)) in SILENCE_CHOICES.iter().enumerate() {
                let st = if i == *choice { t.bold(AMBER).add_modifier(Modifier::REVERSED) } else { t.fg(IVORY) };
                x = put(buf, x, y, r.right() - 2, &format!(" {label} "), st);
                x += 2;
            }
            y += 2;
            let lan_text = if *lan { "near field (LAN) too · n toggles" } else { "far field only · n adds the near field (LAN)" };
            put(buf, r.x + 2, y, r.right() - 2, lan_text, t.fg(STEEL));
            put(buf, r.x + 2, r.bottom() - 2, r.right() - 2, "←→ choose · ⏎ silence · esc cancel", t.fg(STEEL));
        }
    }
}

pub fn help_lines() -> Vec<(String, bool)> {
    let mut v: Vec<(String, bool)> = Vec::new();
    let mut head = |s: &str| v.push((s.to_string(), true));
    head("Panels");
    let add = |v: &mut Vec<(String, bool)>, s: &str| v.push((s.to_string(), false));
    add(&mut v, "1 / i   Inference watch: local AI, sessions, verdicts");
    add(&mut v, "2       Services talking to the far field");
    add(&mut v, "3       Rules: silenced, blocked, trusted");
    add(&mut v, "0 / ⏎   the context pane for the selection · esc back · tab cycles");
    v.push((String::new(), false));
    v.push(("Keys".into(), true));
    for s in [
        "↑↓ jk move · PgUp/PgDn · g/G top/bottom",
        "s silence · u release · t trust · b block destination (in a flow) · c copy identity",
        "a acknowledge DANGER (it trusts and silences nothing)",
        "f filter (talkers / all / untrusted / silenced) · o sort · / search",
        "r all reasons · R silence receipt · A airlock (AI panel) · p pause · m logo motion",
        "? help · q quit",
        "Mouse: click focuses a panel or selects a row, double-click opens, the wheel scrolls.",
    ] {
        add(&mut v, s);
    }
    v.push((String::new(), false));
    v.push(("Levels".into(), true));
    add(&mut v, "•)   PRIVATE  everything reaching the far field is something you approved");
    add(&mut v, "•))  NOISY    services you haven't approved are talking to the far field");
    add(&mut v, "•))) DANGER   something deserves a look now; it stays until a or 10 quiet minutes");
    v.push((String::new(), false));
    v.push(("farfield cannot see".into(), true));
    for l in crate::report::LIMITATIONS.iter() {
        add(&mut v, &format!("· {l}"));
    }
    v.push((String::new(), false));
    add(&mut v, present::SELF_ROW);
    v
}
