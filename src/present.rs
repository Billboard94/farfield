//! Words and glyphs shared by the TUI and the CLI (§13), so both say the
//! same thing the same way.

use crate::model::{Kind, Level, TrustState};

/// The LEVEL column: a glyph and a word, readable without colour (§13.4).
pub fn row_tag(level: Level, trust: &TrustState, kind: Kind, talker: bool) -> (&'static str, &'static str) {
    match (level, trust, kind) {
        (Level::Danger, _, _) => ("●", "DANGER"),
        (_, _, Kind::SelfProc) => ("○", "self"),
        (_, TrustState::Silenced { .. }, _) => ("✕", "silent"),
        (_, TrustState::Suspended, _) => ("◐", "check"),
        (Level::Noisy, _, _) => ("◐", "noisy"),
        (_, TrustState::Trusted, _) => ("○", "trust"),
        _ if talker => ("○", "quiet"),
        _ => ("○", "quiet"),
    }
}

/// Direction of far-field traffic from the recent rates.
pub fn dir_arrow(up_bps: f64, down_bps: f64) -> &'static str {
    match (up_bps >= 1.0, down_bps >= 1.0) {
        (true, true) => "⇅",
        (true, false) => "↑",
        (false, true) => "↓",
        _ => "·",
    }
}

/// `Google, Cloudflare +6`
pub fn reaches(list: &[String], max: usize) -> String {
    if list.is_empty() {
        return "—".into();
    }
    let shown: Vec<&str> = list.iter().take(max).map(|s| s.as_str()).collect();
    let mut s = shown.join(", ");
    if list.len() > max {
        s.push_str(&format!(" +{}", list.len() - max));
    }
    s
}

/// The field gauge glyph (§13.2): lit arcs encode the level.
pub fn gauge(level: Level) -> String {
    let lit = level.arcs();
    format!("•{}{}", ")".repeat(lit), " ".repeat(3 - lit))
}

pub const TAGLINE: &str = "keep it near.";
pub const EMPTY_PRIVATE: &str = "Nothing untrusted seen reaching the far field. Your near field is quiet.";
pub const SELF_ROW: &str = "farfield makes no network connections. This row proves it.";
pub const ACKNOWLEDGED: &str = "Acknowledged. Nothing was trusted or silenced.";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tags_and_arrows() {
        assert_eq!(row_tag(Level::Danger, &TrustState::Trusted, Kind::App, true), ("●", "DANGER"));
        assert_eq!(row_tag(Level::Noisy, &TrustState::Unknown, Kind::App, true).1, "noisy");
        assert_eq!(row_tag(Level::Private, &TrustState::Silenced { until: None }, Kind::App, false).1, "silent");
        assert_eq!(dir_arrow(5.0, 0.0), "↑");
        assert_eq!(reaches(&["A".into(), "B".into(), "C".into()], 2), "A, B +1");
        assert_eq!(gauge(Level::Noisy), "•)) ");
    }
}
