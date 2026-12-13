//! Passive hostnames (§6.4). Never a lookup (P2): names come only from
//! answers the system resolver already received.
//!
//! Linux: `resolvectl monitor` (systemd-resolved ≥ 252) prints every
//! transaction the resolver handles. farfield reads that stream and keeps an
//! IP → name cache. On macOS, names come from Farfield Shield's
//! `remoteHostname` when it is installed.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;

/// Bounded IP → hostname cache (oldest entries evicted first).
#[derive(Debug, Clone)]
pub struct DnsCache {
    map: HashMap<IpAddr, String>,
    order: VecDeque<IpAddr>,
    cap: usize,
}

impl Default for DnsCache {
    fn default() -> Self {
        Self::with_capacity(8192)
    }
}

impl DnsCache {
    pub fn with_capacity(cap: usize) -> Self {
        DnsCache { map: HashMap::new(), order: VecDeque::new(), cap: cap.max(1) }
    }

    pub fn insert(&mut self, ip: IpAddr, name: String) {
        if self.map.insert(ip, name).is_none() {
            self.order.push_back(ip);
            while self.order.len() > self.cap {
                if let Some(old) = self.order.pop_front() {
                    self.map.remove(&old);
                }
            }
        }
    }

    pub fn get(&self, ip: IpAddr) -> Option<&str> {
        self.map.get(&ip).map(String::as_str)
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
}

/// Only plain DNS names are kept: anything else from the stream is dropped.
pub fn sanitize_name(s: &str) -> Option<String> {
    let s = s.trim().trim_end_matches('.');
    if s.is_empty() || s.len() > 253 {
        return None;
    }
    if !s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_')) {
        return None;
    }
    Some(s.to_ascii_lowercase())
}

/// Incremental parser for `resolvectl monitor` output.
#[derive(Debug, Default)]
pub struct ResolvectlParser {
    question: Option<String>,
}

impl ResolvectlParser {
    /// Feeds one line; returns any IP → name pairs it carries. The name is the
    /// one the application asked for (the question), not the CDN alias at the
    /// end of a CNAME chain, because that is what the user recognises.
    pub fn feed(&mut self, line: &str) -> Vec<(IpAddr, String)> {
        let line = line.trim();
        // Strip arrows and markers: "→ Q: example.com IN A", "← A: example.com IN A 1.2.3.4".
        let body = line.trim_start_matches(|c: char| !c.is_ascii_alphanumeric());
        if let Some(q) = body.strip_prefix("Q:") {
            let mut it = q.split_whitespace();
            self.question = it.next().and_then(sanitize_name);
            return Vec::new();
        }
        let Some(a) = body.strip_prefix("A:") else { return Vec::new() };
        let toks: Vec<&str> = a.split_whitespace().collect();
        // name IN A|AAAA address
        if toks.len() >= 4 && toks[1] == "IN" && (toks[2] == "A" || toks[2] == "AAAA") {
            if let (Ok(ip), Some(rr_name)) = (toks[3].parse::<IpAddr>(), sanitize_name(toks[0])) {
                let name = self.question.clone().unwrap_or(rr_name);
                return vec![(ip, name)];
            }
        }
        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_monitor_stream() {
        let stream = "\
→ Q: www.example.com IN A
← S: success
← A: www.example.com IN CNAME edge.example.net
← A: edge.example.net IN A 93.184.216.34
← A: edge.example.net IN AAAA 2606:2800:220:1::248
→ Q: weird$name IN A
← A: weird$name IN A 1.2.3.4
";
        let mut p = ResolvectlParser::default();
        let out: Vec<_> = stream.lines().flat_map(|l| p.feed(l)).collect();
        assert_eq!(out.len(), 2);
        assert_eq!(out[0], ("93.184.216.34".parse().unwrap(), "www.example.com".to_string()));
        assert_eq!(out[1].1, "www.example.com");
    }

    #[test]
    fn cache_is_bounded() {
        let mut c = DnsCache::with_capacity(2);
        c.insert("1.1.1.1".parse().unwrap(), "a".into());
        c.insert("1.1.1.2".parse().unwrap(), "b".into());
        c.insert("1.1.1.3".parse().unwrap(), "c".into());
        assert_eq!(c.len(), 2);
        assert_eq!(c.get("1.1.1.1".parse().unwrap()), None);
        assert_eq!(c.get("1.1.1.3".parse().unwrap()), Some("c"));
    }

    #[test]
    fn sanitizes() {
        assert_eq!(sanitize_name("Example.COM."), Some("example.com".into()));
        assert_eq!(sanitize_name("a b"), None);
        assert_eq!(sanitize_name("\u{1b}[31m"), None);
        assert_eq!(sanitize_name(""), None);
    }
}
