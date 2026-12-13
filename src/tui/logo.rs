//! The Nearfield mark in half-block cells (▀▄█), with field arcs that pulse
//! out from the source. Rendered from the brand geometry (a 100-unit box,
//! `nearfield-mark-terminal.svg`) with 4×4 supersampling, and cached.

use super::theme::{ramp, Rgb, GROUND};

const N: [(f32, f32); 10] = [(28., 78.), (28., 22.), (39., 22.), (61., 58.), (61., 22.), (72., 22.), (72., 78.), (61., 78.), (39., 42.), (39., 78.)];
const SRC: (f32, f32) = (33., 50.);
const BOX: (f32, f32, f32, f32) = (3., 19., 73., 81.);
/// Frames per pulse period.
pub const FRAMES: usize = 24;
/// One pulse period.
pub const PERIOD_MS: u64 = 3000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cell {
    pub ch: char,
    pub fg: Option<Rgb>,
    pub bg: Option<Rgb>,
}

pub type Frame = Vec<Vec<Cell>>;

fn in_poly(x: f32, y: f32) -> bool {
    let mut c = false;
    for i in 0..N.len() {
        let (x1, y1) = N[i];
        let (x2, y2) = N[(i + 1) % N.len()];
        if (y1 > y) != (y2 > y) && x < (x2 - x1) * (y - y1) / (y2 - y1) + x1 {
            c = !c;
        }
    }
    c
}

/// Three wavefronts leaving the source, or the two static arcs.
fn rings(phase: f32, still: bool) -> Vec<(f32, f32)> {
    if still {
        return vec![(18., 0.75), (30., 0.5)];
    }
    (0..3)
        .map(|k| {
            let p = (phase + k as f32 / 3.0).fract();
            (6.0 + p * 30.0, ((1.0 - p).powf(1.1) * 1.05).min(1.0))
        })
        .collect()
}

fn ring_px(x: f32, y: f32, rings: &[(f32, f32)]) -> Option<(Rgb, f32)> {
    if x >= 26.5 {
        return None;
    }
    let d = ((x - SRC.0).powi(2) + (y - SRC.1).powi(2)).sqrt();
    let (r, a) = rings.iter().filter(|(r, _)| (d - r).abs() < 2.6).copied().max_by(|a, b| a.1.total_cmp(&b.1))?;
    Some((ramp((r / 40.0).min(1.0) * 0.8), a))
}

pub fn render(cols: usize, rows: usize, phase: f32, still: bool) -> Frame {
    const SS: usize = 4;
    let (x0, y0, x1, y1) = BOX;
    let (w, h) = (cols, rows * 2);
    let rings = rings(phase, still);
    let mut px: Vec<Vec<Option<Rgb>>> = vec![vec![None; w]; h];
    for (j, row) in px.iter_mut().enumerate() {
        for (i, out) in row.iter_mut().enumerate() {
            let (mut ncov, mut xs, mut rcov) = (0usize, 0f32, 0usize);
            let mut rc = [0f32; 3];
            for sj in 0..SS {
                for si in 0..SS {
                    let x = x0 + (i as f32 + (si as f32 + 0.5) / SS as f32) * (x1 - x0) / w as f32;
                    let y = y0 + (j as f32 + (sj as f32 + 0.5) / SS as f32) * (y1 - y0) / h as f32;
                    if in_poly(x, y) {
                        ncov += 1;
                        xs += x;
                    } else if let Some((c, a)) = ring_px(x, y, &rings) {
                        rcov += 1;
                        rc[0] += c.0 as f32 * a + GROUND.0 as f32 * (1.0 - a);
                        rc[1] += c.1 as f32 * a + GROUND.1 as f32 * (1.0 - a);
                        rc[2] += c.2 as f32 * a + GROUND.2 as f32 * (1.0 - a);
                    }
                }
            }
            let n = (SS * SS) as f32;
            *out = if ncov as f32 / n >= 0.4 {
                Some(ramp((xs / ncov as f32 - 28.0) / 44.0))
            } else if rcov as f32 / n >= 0.3 {
                let k = rcov as f32;
                Some(((rc[0] / k).round() as u8, (rc[1] / k).round() as u8, (rc[2] / k).round() as u8))
            } else {
                None
            };
        }
    }
    px.chunks(2)
        .map(|pair| {
            (0..w)
                .map(|i| {
                    let (a, b) = (pair[0][i], pair.get(1).and_then(|r| r[i]));
                    match (a, b) {
                        (None, None) => Cell { ch: ' ', fg: None, bg: None },
                        (Some(a), None) => Cell { ch: '▀', fg: Some(a), bg: None },
                        (None, Some(b)) => Cell { ch: '▄', fg: Some(b), bg: None },
                        (Some(a), Some(b)) if a == b => Cell { ch: '█', fg: Some(a), bg: None },
                        (Some(a), Some(b)) => Cell { ch: '▀', fg: Some(a), bg: Some(b) },
                    }
                })
                .collect()
        })
        .collect()
}

/// Every animation frame plus the still frame, rendered once.
pub struct Logo {
    pub cols: usize,
    pub rows: usize,
    frames: Vec<Frame>,
    still: Frame,
}

impl Logo {
    pub fn new(cols: usize, rows: usize) -> Self {
        let frames = (0..FRAMES).map(|f| render(cols, rows, f as f32 / FRAMES as f32, false)).collect();
        Logo { cols, rows, frames, still: render(cols, rows, 0.0, true) }
    }

    pub fn frame(&self, elapsed_ms: u64, animate: bool) -> &Frame {
        if !animate {
            return &self.still;
        }
        let f = ((elapsed_ms % PERIOD_MS) * FRAMES as u64 / PERIOD_MS) as usize;
        &self.frames[f.min(FRAMES - 1)]
    }

    pub fn frame_ms() -> u64 {
        PERIOD_MS / FRAMES as u64
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_the_mark() {
        let f = render(14, 6, 0.0, true);
        assert_eq!(f.len(), 6);
        assert!(f.iter().all(|r| r.len() == 14));
        let lit = f.iter().flatten().filter(|c| c.ch != ' ').count();
        assert!(lit > 25, "the N and arcs are drawn ({lit} cells)");
        // The N's right edge is the cool end of the ramp, its left the hot end.
        let colours: Vec<Rgb> = f.iter().flatten().filter_map(|c| c.fg).collect();
        assert!(colours.iter().any(|c| c.0 > 0xF0), "hot cells");
    }

    #[test]
    fn frames_differ_while_animating() {
        let l = Logo::new(14, 6);
        assert_ne!(l.frame(0, true), l.frame(PERIOD_MS / 2, true));
        assert_eq!(l.frame(0, false), l.frame(PERIOD_MS / 2, false));
    }
}
