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
    if s.chars().count() <= width {
        return s.to_string();
    }
    if width == 0 {
        return String::new();
    }
    let mut out: String = s.chars().take(width - 1).collect();
    out.push('…');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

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
