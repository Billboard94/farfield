//! Human-readable numbers. Decimal units (1 KB = 1000 B) like `nettop` and
//! most network tools, with one decimal place below 1000.

use crate::model::Millis;

pub fn bytes(n: u64) -> String {
    const UNITS: [&str; 5] = ["KB", "MB", "GB", "TB", "PB"];
    if n < 1000 {
        return format!("{n} B");
    }
    let mut v = n as f64;
    let mut unit = "B";
    for u in UNITS {
        v /= 1000.0;
        unit = u;
        if v < 999.95 {
            break;
        }
    }
    format!("{v:.1} {unit}")
}

/// Bytes per second; sub-kilobyte rates are still shown in KB so the column
/// stays aligned (`0.2 KB`), and zero is `0 B`.
pub fn rate(bps: f64) -> String {
    if bps <= 0.0 || !bps.is_finite() {
        return "0 B".into();
    }
    if bps < 1_000_000.0 {
        return format!("{:.1} KB", bps / 1000.0);
    }
    bytes(bps.round() as u64)
}

pub fn duration_ms(ms: u64) -> String {
    if ms < 1000 {
        return format!("{ms} ms");
    }
    if ms.is_multiple_of(1000) && ms < 60_000 {
        return format!("{} s", ms / 1000);
    }
    duration_s(ms / 1000)
}

/// `42 s`, `3m 05s`, `2h 13m`, `3d 4h`.
pub fn duration_s(s: u64) -> String {
    match s {
        0..=59 => format!("{s} s"),
        60..=3599 => format!("{}m {:02}s", s / 60, s % 60),
        3600..=86_399 => format!("{}h {:02}m", s / 3600, (s % 3600) / 60),
        _ => format!("{}d {}h", s / 86_400, (s % 86_400) / 3600),
    }
}

/// `00:42`, `12:03`, `1:02:03` for the AI line's session clock.
pub fn clock(s: u64) -> String {
    if s >= 3600 {
        format!("{}:{:02}:{:02}", s / 3600, (s % 3600) / 60, s % 60)
    } else {
        format!("{:02}:{:02}", s / 60, s % 60)
    }
}

/// Local wall-clock time `HH:MM` for a timestamp, without pulling in a time
/// zone database: uses the C library's `localtime_r`.
pub fn local_hm(t: Millis) -> String {
    let (_, _, _, h, m) = local_parts(t);
    format!("{h:02}:{m:02}")
}

/// `2026-12-13 09:00`
pub fn local_datetime(t: Millis) -> String {
    let (y, mo, d, h, m) = local_parts(t);
    format!("{y:04}-{mo:02}-{d:02} {h:02}:{m:02}")
}

fn local_parts(t: Millis) -> (i32, u32, u32, u32, u32) {
    let secs = (t / 1000) as libc::time_t;
    // SAFETY: localtime_r writes into the provided struct only.
    unsafe {
        let mut tm: libc::tm = std::mem::zeroed();
        if libc::localtime_r(&secs, &mut tm).is_null() {
            return (1970, 1, 1, 0, 0);
        }
        (tm.tm_year + 1900, (tm.tm_mon + 1) as u32, tm.tm_mday as u32, tm.tm_hour as u32, tm.tm_min as u32)
    }
}

/// Parses `90s`, `15m`, `1h`, `24h`, `7d` (used by `--for` and `--since`).
/// The UTC calendar date of `t`, as `YYYY-MM-DD`.
pub fn utc_date(t: Millis) -> String {
    let (y, m, d) = civil_from_days((t / 86_400_000) as i64);
    format!("{y:04}-{m:02}-{d:02}")
}

/// Midnight UTC of a strict `YYYY-MM-DD` date, in ms.
pub fn parse_utc_date(s: &str) -> Option<Millis> {
    let b = s.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' || !s.bytes().enumerate().all(|(i, c)| i == 4 || i == 7 || c.is_ascii_digit()) {
        return None;
    }
    let (y, m, d): (i64, u32, u32) = (s[..4].parse().ok()?, s[5..7].parse().ok()?, s[8..].parse().ok()?);
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    let days = days_from_civil(y, m, d);
    let back = civil_from_days(days);
    (back == (y, m, d) && days >= 0).then_some(days as Millis * 86_400_000)
}

// Howard Hinnant's civil-calendar algorithms (public domain).
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m as i64 + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

pub fn parse_duration(s: &str) -> Result<u64, String> {
    let s = s.trim();
    let split = s.find(|c: char| !c.is_ascii_digit()).ok_or_else(|| format!("missing unit in `{s}` (use s, m, h or d)"))?;
    let (num, unit) = s.split_at(split);
    let n: u64 = num.parse().map_err(|_| format!("invalid duration `{s}`"))?;
    let mult = match unit {
        "s" => 1,
        "m" | "min" => 60,
        "h" => 3600,
        "d" => 86_400,
        _ => return Err(format!("unknown unit `{unit}` in `{s}` (use s, m, h or d)")),
    };
    n.checked_mul(mult).filter(|&v| v > 0).ok_or_else(|| format!("duration `{s}` out of range"))
}

/// Makes a name from the outside world safe to display: drops control,
/// bidirectional and other invisible formatting characters (which can make
/// one name look like another), and trims whitespace.
pub fn clean_name(s: &str) -> String {
    s.chars().filter(|c| !is_unsafe(*c)).collect::<String>().trim().to_string()
}

/// Control characters (C0 and C1, so terminal escapes), bidirectional
/// overrides and invisible formatting characters.
pub fn is_unsafe(c: char) -> bool {
    // Controls, line/paragraph separators, and every format (Cf) character:
    // bidi overrides, invisibles, tags. Mirrored in the Shield's
    // `ServiceIdentity.isUnsafe`; keep the two lists identical.
    c.is_control()
        || matches!(c,
            '\u{00AD}' | '\u{0600}'..='\u{0605}' | '\u{061C}' | '\u{06DD}' | '\u{070F}' | '\u{0890}'..='\u{0891}' | '\u{08E2}' | '\u{180E}'
            | '\u{200B}'..='\u{200F}' | '\u{2028}'..='\u{202E}' | '\u{2060}'..='\u{2064}' | '\u{2066}'..='\u{206F}' | '\u{FEFF}'
            | '\u{FFF9}'..='\u{FFFB}' | '\u{110BD}' | '\u{110CD}' | '\u{13430}'..='\u{1343F}' | '\u{1BCA0}'..='\u{1BCA3}'
            | '\u{1D173}'..='\u{1D17A}' | '\u{E0001}' | '\u{E0020}'..='\u{E007F}')
}

/// Replaces unsafe characters with `?`, keeping everything else: for paths
/// and other text where dropping a character could make two values equal.
pub fn printable(s: &str) -> std::borrow::Cow<'_, str> {
    if s.chars().any(is_unsafe) {
        std::borrow::Cow::Owned(s.chars().map(|c| if is_unsafe(c) { '?' } else { c }).collect())
    } else {
        std::borrow::Cow::Borrowed(s)
    }
}

pub fn truncate(s: &str, width: usize) -> String {
    use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};
    if s.width() <= width {
        return s.to_string();
    }
    if width == 0 {
        return String::new();
    }
    // L-T9: count display columns, not chars — a CJK name is two columns wide.
    // Reserve one column for the ellipsis.
    let mut out = String::new();
    let mut w = 0;
    for c in s.chars() {
        let cw = UnicodeWidthChar::width(c).unwrap_or(0);
        if w + cw > width - 1 {
            break;
        }
        w += cw;
        out.push(c);
    }
    out.push('…');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utc_dates() {
        assert_eq!(utc_date(0), "1970-01-01");
        assert_eq!(utc_date(951_782_400_000), "2000-02-29");
        assert_eq!(utc_date(1_765_670_400_000), "2025-12-14");
        assert_eq!(parse_utc_date("2000-02-29"), Some(951_782_400_000));
        for t in [0, 951_782_400_000, 1_765_670_400_000, 4_102_444_800_000] {
            assert_eq!(parse_utc_date(&utc_date(t)), Some(t));
        }
        for bad in ["2001-02-29", "2025-13-01", "2025-1-01", "../../etc", "2025-12-14x", "+025-12-14", "2025-00-10"] {
            assert_eq!(parse_utc_date(bad), None, "{bad}");
        }
    }

    #[test]
    fn cleans_names() {
        assert_eq!(clean_name("\u{200E}WhatsApp"), "WhatsApp");
        assert_eq!(clean_name("evil\u{202E}gpj.exe"), "evilgpj.exe");
        assert_eq!(clean_name(" Mail\n"), "Mail");
        assert_eq!(printable("/tmp/\u{1b}[2Jx"), "/tmp/?[2Jx");
        assert_eq!(printable("/tmp/\u{9b}31m"), "/tmp/?31m", "C1 CSI too");
        assert!(matches!(printable("/usr/bin/curl"), std::borrow::Cow::Borrowed(_)));
    }

    #[test]
    fn byte_formatting() {
        assert_eq!(bytes(0), "0 B");
        assert_eq!(bytes(999), "999 B");
        assert_eq!(bytes(1000), "1.0 KB");
        assert_eq!(bytes(4100), "4.1 KB");
        assert_eq!(bytes(1_200_000), "1.2 MB");
        assert_eq!(bytes(999_960), "1.0 MB");
        assert_eq!(bytes(40_000_000), "40.0 MB");
        assert_eq!(bytes(u64::MAX), "18446.7 PB");
    }

    #[test]
    fn rate_formatting() {
        assert_eq!(rate(0.0), "0 B");
        assert_eq!(rate(200.0), "0.2 KB");
        assert_eq!(rate(190_400.0), "190.4 KB");
        assert_eq!(rate(2_500_000.0), "2.5 MB");
        assert_eq!(rate(f64::NAN), "0 B");
    }

    #[test]
    fn durations() {
        assert_eq!(duration_s(42), "42 s");
        assert_eq!(duration_s(185), "3m 05s");
        assert_eq!(duration_s(7980), "2h 13m");
        assert_eq!(duration_ms(1000), "1 s");
        assert_eq!(duration_ms(500), "500 ms");
        assert_eq!(clock(42), "00:42");
        assert_eq!(clock(3723), "1:02:03");
    }

    #[test]
    fn parse_durations() {
        assert_eq!(parse_duration("15m"), Ok(900));
        assert_eq!(parse_duration("1h"), Ok(3600));
        assert_eq!(parse_duration("24h"), Ok(86_400));
        assert_eq!(parse_duration("7d"), Ok(604_800));
        assert!(parse_duration("0h").is_err());
        assert!(parse_duration("h").is_err());
        assert!(parse_duration("10").is_err());
        assert!(parse_duration("10y").is_err());
        assert!(parse_duration("99999999999999999999h").is_err());
    }

    #[test]
    fn truncation() {
        assert_eq!(truncate("Google Chrome", 20), "Google Chrome");
        assert_eq!(truncate("Microsoft AutoUpdate", 10), "Microsoft…");
        assert_eq!(truncate("abc", 0), "");
    }
}
