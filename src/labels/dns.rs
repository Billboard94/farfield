//! Passive hostnames (§6.4). Never a lookup (P2): names come only from
//! answers the system resolver already received.
//!
//! Linux: farfieldd subscribes to systemd-resolved's monitor (see
//! `collector::resolved`). On macOS, names would come from Farfield Shield's
//! `remoteHostname`.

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

#[cfg(test)]
mod tests {
    use super::*;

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
