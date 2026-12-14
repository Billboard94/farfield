//! TUI snapshot tests (§16.3) on ratatui's TestBackend: 80×24 and 120×40,
//! empty, noisy, danger, detail, dialogs, and NO_COLOR.

use ratatui::backend::TestBackend;
use ratatui::Terminal;

use super::*;
use crate::paths::Paths;

fn tui_at(frames: u64) -> (Tui, tempfile::TempDir) {
    let d = tempfile::tempdir().unwrap();
    let mut app = App::load(Paths::for_root(d.path())).unwrap();
    app.trust(&ServiceId::new("platform", "com.apple.mail"), "Mail", Some("apple".into())).unwrap();
    let mut t = Tui::new(app, "fixture".into(), false, true);
    t.theme = Theme { depth: theme::Depth::True };
    for i in 0..frames {
        t.ingest(&crate::demo::frame(i, std::process::id()));
    }
    (t, d)
}

fn render(t: &mut Tui, w: u16, h: u16) -> String {
    let mut term = Terminal::new(TestBackend::new(w, h)).unwrap();
    term.draw(|f| view::draw(f, t)).unwrap();
    let buf = term.backend().buffer().clone();
    let mut out = String::new();
    for y in 0..h {
        for x in 0..w {
            out.push_str(buf[(x, y)].symbol());
        }
        out.push('\n');
    }
    out
}

#[test]
fn empty_before_first_sample() {
    let (mut t, _d) = tui_at(0);
    for (w, h) in [(80, 24), (120, 40)] {
        let s = render(&mut t, w, h);
        assert!(s.contains("Inference watch"), "{s}");
        assert!(s.contains("No local AI runtime"), "{s}");
        assert!(s.contains("Watching"), "{s}");
        assert!(s.contains("PRIVATE"), "{s}");
    }
}

#[test]
fn noisy_with_inference_session() {
    let (mut t, _d) = tui_at(40);
    assert_eq!(t.app.state.level, Level::Noisy);
    for (w, h) in [(80, 24), (120, 40)] {
        let s = render(&mut t, w, h);
        assert!(s.contains("NOISY"), "{s}");
        assert!(s.contains("INFERRING"), "{s}");
        assert!(s.contains("[2]") && s.contains("[3]") && s.contains("[0]"), "{s}");
    }
    let s = render(&mut t, 120, 40);
    assert!(s.contains("SILENT*"), "{s}");
    assert!(s.contains("Google Chrome"), "{s}");
    assert!(s.contains("Spotify") && s.contains("python3.12"), "{s}");
    assert!(s.contains("farfield") && s.contains("0 B ever"), "self row: {s}");
    assert!(s.contains("Mail"), "trusted Mail in Rules: {s}");
}

#[test]
fn danger_and_acknowledge() {
    let (mut t, _d) = tui_at(80);
    assert_eq!(t.app.state.level, Level::Danger);
    let s = render(&mut t, 120, 40);
    assert!(s.contains("NOISY → DANGER"), "the change shows as a toast: {s}");
    t.toast = None;
    let s = render(&mut t, 120, 40);
    assert!(s.contains("DANGER"), "{s}");
    assert!(s.contains("node"), "{s}");
    assert!(s.contains("D1") || s.contains("D3"), "{s}");
    t.on_key(KeyEvent::from(KeyCode::Char('a')));
    let s = render(&mut t, 120, 40);
    assert!(s.contains("Acknowledged"), "{s}");
}

#[test]
fn detail_and_flow_navigation() {
    let (mut t, _d) = tui_at(30);
    let rows = t.rows();
    let chrome = rows.iter().position(|r| matches!(r, Row::Service(id) if id.as_str() == "mac:com.google.Chrome")).expect("chrome row");
    t.selected = Some(rows[chrome].clone());
    t.on_key(KeyEvent::from(KeyCode::Enter));
    assert_eq!(t.focus, Focus::Context);
    t.on_key(KeyEvent::from(KeyCode::Down));
    let s = render(&mut t, 120, 40);
    assert!(s.contains("EQHXZ8M8AV"), "{s}");
    assert!(s.contains("why this level"), "{s}");
    assert!(s.contains("block"), "{s}");
    assert!(s.contains("near"), "near flows are listed: {s}");
    t.on_key(KeyEvent::from(KeyCode::Esc));
    assert_eq!(t.focus, Focus::Services);
}

#[test]
fn ai_context_and_receipt() {
    let (mut t, _d) = tui_at(70);
    t.on_key(KeyEvent::from(KeyCode::Char('1')));
    t.on_key(KeyEvent::from(KeyCode::Enter));
    let s = render(&mut t, 120, 40);
    assert!(s.contains("Inference watch · Ollama"), "{s}");
    assert!(s.contains("0 B seen reaching the far field."), "{s}");
    assert!(s.contains("llama3.1:8b"), "{s}");
    assert!(s.contains("Zed"), "caller: {s}");
    t.on_key(KeyEvent::from(KeyCode::Char('R')));
    let s = render(&mut t, 120, 40);
    assert!(s.contains("silence receipt"), "{s}");
}

#[test]
fn dialogs() {
    let (mut t, _d) = tui_at(10);
    // No helper: `s` explains instead of pretending (F-ACT-7).
    t.on_key(KeyEvent::from(KeyCode::Char('s')));
    assert!(matches!(t.overlay, Overlay::Message { .. }));
    let s = render(&mut t, 80, 24);
    assert!(s.contains("Silence needs a helper"), "{s}");
    t.on_key(KeyEvent::from(KeyCode::Char('x')));
    assert_eq!(t.overlay, Overlay::None);
    // The silence dialog itself, with `always` preselected (F-ACT-1).
    t.overlay = Overlay::Silence { id: ServiceId::new("mac", "com.spotify.client"), name: "Spotify".into(), choice: 3, lan: false };
    let s = render(&mut t, 80, 24);
    assert!(s.contains("Silence Spotify?"), "{s}");
    assert!(s.contains("always") && s.contains("15 min") && s.contains("until restart"), "{s}");
    t.on_key(KeyEvent::from(KeyCode::Esc));
    t.on_key(KeyEvent::from(KeyCode::Char('?')));
    let s = render(&mut t, 120, 40);
    assert!(s.contains("farfield cannot see"), "{s}");
}

#[test]
fn no_color_still_reads() {
    let (mut t, _d) = tui_at(80);
    t.theme = Theme { depth: theme::Depth::None };
    let mut term = Terminal::new(TestBackend::new(120, 40)).unwrap();
    term.draw(|f| view::draw(f, &mut t)).unwrap();
    let buf = term.backend().buffer().clone();
    for c in buf.content.iter() {
        assert_eq!(c.fg, ratatui::style::Color::Reset, "no colours with NO_COLOR");
    }
    let s = render(&mut t, 120, 40);
    assert!(s.contains("•))) DANGER"), "level reads by glyph and word: {s}");
}

#[test]
fn too_small_and_search() {
    let (mut t, _d) = tui_at(5);
    let s = render(&mut t, 60, 20);
    assert!(s.contains("at least 80×24"), "{s}");
    t.on_key(KeyEvent::from(KeyCode::Char('/')));
    for c in "spot".chars() {
        t.on_key(KeyEvent::from(KeyCode::Char(c)));
    }
    let rows = t.rows();
    assert_eq!(rows.len(), 1, "{rows:?}");
    t.on_key(KeyEvent::from(KeyCode::Esc));
    assert!(t.search.is_empty());
}

#[test]
fn mouse_selects_and_focuses() {
    let (mut t, _d) = tui_at(30);
    render(&mut t, 120, 40);
    let r = t.hits.services_rows;
    let click = |x, y| MouseEvent { kind: MouseEventKind::Down(MouseButton::Left), column: x, row: y, modifiers: KeyModifiers::NONE };
    t.on_mouse(click(r.x + 3, r.y + 1));
    assert_eq!(t.focus, Focus::Services);
    let rows = t.rows();
    assert_eq!(t.selected.as_ref(), rows.get(t.svc_offset + 1));
    t.on_mouse(click(t.hits.ai.x + 3, t.hits.ai.y + 2));
    assert_eq!(t.focus, Focus::Ai);
    let scroll = MouseEvent { kind: MouseEventKind::ScrollDown, column: r.x + 3, row: r.y + 1, modifiers: KeyModifiers::NONE };
    t.on_mouse(scroll);
    assert_eq!(t.focus, Focus::Services);
}

#[test]
#[ignore = "prints screens for manual review"]
fn print_screens() {
    let (mut t, _d) = tui_at(80);
    t.toast = None;
    println!("{}", render(&mut t, 80, 24));
    t.on_key(KeyEvent::from(KeyCode::Char('1')));
    t.on_key(KeyEvent::from(KeyCode::Enter));
    println!("{}", render(&mut t, 120, 40));
}

#[test]
fn base64_encodes() {
    assert_eq!(base64(b"farfield"), "ZmFyZmllbGQ=");
    assert_eq!(base64(b"ab"), "YWI=");
}
