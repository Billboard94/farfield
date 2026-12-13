//! Nearfield colour tokens (§13.4), downgraded to 256 colours or to none
//! (`NO_COLOR`). Every state also has a glyph and a word, so nothing depends
//! on colour alone.

use ratatui::style::{Color, Modifier, Style};

use crate::config::ColorMode;
use crate::model::Level;

pub type Rgb = (u8, u8, u8);

pub const GROUND: Rgb = (0x0D, 0x11, 0x17);
pub const PANEL: Rgb = (0x16, 0x1C, 0x24);
pub const LINE: Rgb = (0x23, 0x2C, 0x36);
pub const STEEL: Rgb = (0x86, 0x95, 0xA4);
pub const IVORY: Rgb = (0xEE, 0xF2, 0xF6);
pub const AMBER: Rgb = (0xFF, 0xB0, 0x3A);
pub const AMBER_HOT: Rgb = (0xFF, 0xC9, 0x6E);
pub const FAR: Rgb = (0x4C, 0x89, 0xAE);
/// Danger only.
pub const FLARE: Rgb = (0xFF, 0x5A, 0x4E);
/// Near-field rows, dimmer than Steel.
pub const DIM: Rgb = (0x55, 0x60, 0x6C);

/// The falloff ramp: hot near, cool far.
pub const RAMP: [(f32, Rgb); 4] = [(0.0, (0xFF, 0xC9, 0x6E)), (0.46, (0xFF, 0xAE, 0x38)), (0.74, (0xC9, 0x8F, 0x52)), (1.0, (0x4C, 0x89, 0xAE))];

pub fn ramp(t: f32) -> Rgb {
    let t = t.clamp(0.0, 1.0);
    for w in RAMP.windows(2) {
        let ((a, ca), (b, cb)) = (w[0], w[1]);
        if t <= b {
            let f = if b > a { (t - a) / (b - a) } else { 0.0 };
            let mix = |x: u8, y: u8| (x as f32 + (y as f32 - x as f32) * f).round() as u8;
            return (mix(ca.0, cb.0), mix(ca.1, cb.1), mix(ca.2, cb.2));
        }
    }
    RAMP[3].1
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Depth {
    True,
    Ansi256,
    None,
}

#[derive(Debug, Clone, Copy)]
pub struct Theme {
    pub depth: Depth,
}

impl Theme {
    pub fn detect(mode: ColorMode) -> Self {
        let no_color = std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty());
        let depth = match mode {
            ColorMode::None => Depth::None,
            ColorMode::Truecolor => Depth::True,
            ColorMode::Ansi256 => Depth::Ansi256,
            ColorMode::Auto if no_color => Depth::None,
            ColorMode::Auto => {
                let ct = std::env::var("COLORTERM").unwrap_or_default().to_lowercase();
                if ct.contains("truecolor") || ct.contains("24bit") {
                    Depth::True
                } else {
                    Depth::Ansi256
                }
            }
        };
        Theme { depth }
    }

    pub fn color(&self, c: Rgb) -> Color {
        match self.depth {
            Depth::True => Color::Rgb(c.0, c.1, c.2),
            Depth::Ansi256 => Color::Indexed(nearest_256(c)),
            Depth::None => Color::Reset,
        }
    }

    pub fn fg(&self, c: Rgb) -> Style {
        Style::default().fg(self.color(c))
    }

    pub fn bold(&self, c: Rgb) -> Style {
        self.fg(c).add_modifier(Modifier::BOLD)
    }

    /// Selected row background. Without colour, reverse video instead.
    pub fn selected(&self) -> Style {
        match self.depth {
            Depth::None => Style::default().add_modifier(Modifier::REVERSED),
            _ => Style::default().bg(self.color(PANEL)),
        }
    }

    pub fn level(&self, l: Level) -> Rgb {
        match l {
            Level::Private => FAR,
            Level::Noisy => AMBER,
            Level::Danger => FLARE,
        }
    }

    /// Rate colour by magnitude, on the falloff ramp (§13.4): hot for high
    /// rates, cool for low ones.
    pub fn rate(&self, bps: f64) -> Rgb {
        if bps < 1.0 {
            return STEEL;
        }
        // 100 B/s → cool end, 1 MB/s → hot end, logarithmic.
        let t = ((bps.log10() - 2.0) / 4.0).clamp(0.0, 1.0) as f32;
        ramp(1.0 - t)
    }

    pub fn is_color(&self) -> bool {
        self.depth != Depth::None
    }
}

/// Nearest xterm-256 colour (6×6×6 cube or grey ramp).
pub fn nearest_256(c: Rgb) -> u8 {
    const STEPS: [u8; 6] = [0, 95, 135, 175, 215, 255];
    let idx = |v: u8| STEPS.iter().enumerate().min_by_key(|(_, s)| (**s as i32 - v as i32).abs()).map(|(i, _)| i).unwrap_or(0);
    let (r, g, b) = (idx(c.0), idx(c.1), idx(c.2));
    let cube = (16 + 36 * r + 6 * g + b) as u8;
    let cube_rgb = (STEPS[r], STEPS[g], STEPS[b]);
    let avg = (c.0 as u32 + c.1 as u32 + c.2 as u32) / 3;
    let gi = (((avg as i32 - 8).max(0)) / 10).min(23) as u8;
    let grey = 8 + 10 * gi;
    let d = |a: Rgb, b: Rgb| {
        let (x, y, z) = (a.0 as i32 - b.0 as i32, a.1 as i32 - b.1 as i32, a.2 as i32 - b.2 as i32);
        x * x + y * y + z * z
    };
    if d(c, (grey, grey, grey)) < d(c, cube_rgb) {
        232 + gi
    } else {
        cube
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ramp_ends() {
        assert_eq!(ramp(0.0), (0xFF, 0xC9, 0x6E));
        assert_eq!(ramp(1.0), (0x4C, 0x89, 0xAE));
        assert_eq!(ramp(2.0), (0x4C, 0x89, 0xAE));
    }

    #[test]
    fn downgrade() {
        assert_eq!(nearest_256((0, 0, 0)), 16);
        assert_eq!(nearest_256((255, 255, 255)), 231);
        assert!(nearest_256(GROUND) >= 232, "near-black maps to the grey ramp");
        let t = Theme { depth: Depth::None };
        assert_eq!(t.color(AMBER), Color::Reset);
    }

    #[test]
    fn rates_run_hot_to_cool() {
        let t = Theme { depth: Depth::True };
        assert_eq!(t.rate(0.0), STEEL);
        assert_eq!(t.rate(10_000_000.0), ramp(0.0));
        assert_eq!(t.rate(50.0), ramp(1.0));
    }
}
