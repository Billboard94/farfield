//! Address ranges and the near/far classification (§5.2).
//!
//! Everything here is pure and allocation-light: it runs for every flow on
//! every tick.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// An IPv4 or IPv6 network in CIDR notation. A bare address is a /32 or /128.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Cidr {
    V4 { net: u32, prefix: u8 },
    V6 { net: u128, prefix: u8 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CidrParseError(pub String);

impl fmt::Display for CidrParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid CIDR or IP address: {}", self.0)
    }
}

impl std::error::Error for CidrParseError {}

fn mask_v4(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - u32::from(prefix))
    }
}

fn mask_v6(prefix: u8) -> u128 {
    if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - u32::from(prefix))
    }
}

impl Cidr {
    pub fn v4(a: u8, b: u8, c: u8, d: u8, prefix: u8) -> Self {
        let net = u32::from(Ipv4Addr::new(a, b, c, d)) & mask_v4(prefix);
        Cidr::V4 { net, prefix }
    }

    pub fn v6(addr: Ipv6Addr, prefix: u8) -> Self {
        Cidr::V6 { net: u128::from(addr) & mask_v6(prefix), prefix }
    }

    pub fn host(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(a) => Cidr::V4 { net: u32::from(a), prefix: 32 },
            IpAddr::V6(a) => Cidr::V6 { net: u128::from(a), prefix: 128 },
        }
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self, normalize(ip)) {
            (Cidr::V4 { net, prefix }, IpAddr::V4(a)) => u32::from(a) & mask_v4(*prefix) == *net,
            (Cidr::V6 { net, prefix }, IpAddr::V6(a)) => u128::from(a) & mask_v6(*prefix) == *net,
            _ => false,
        }
    }

    pub fn prefix(&self) -> u8 {
        match self {
            Cidr::V4 { prefix, .. } | Cidr::V6 { prefix, .. } => *prefix,
        }
    }
}

impl FromStr for Cidr {
    type Err = CidrParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let s = s.trim();
        let err = || CidrParseError(s.to_string());
        let (addr, prefix) = match s.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (s, None),
        };
        let ip: IpAddr = addr.parse().map_err(|_| err())?;
        match ip {
            IpAddr::V4(a) => {
                let prefix: u8 = match prefix {
                    Some(p) => p.parse().map_err(|_| err())?,
                    None => 32,
                };
                if prefix > 32 {
                    return Err(err());
                }
                Ok(Cidr::V4 { net: u32::from(a) & mask_v4(prefix), prefix })
            }
            IpAddr::V6(a) => {
                let prefix: u8 = match prefix {
                    Some(p) => p.parse().map_err(|_| err())?,
                    None => 128,
                };
                if prefix > 128 {
                    return Err(err());
                }
                Ok(Cidr::V6 { net: u128::from(a) & mask_v6(prefix), prefix })
            }
        }
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Cidr::V4 { net, prefix } => write!(f, "{}/{}", Ipv4Addr::from(*net), prefix),
            Cidr::V6 { net, prefix } => write!(f, "{}/{}", Ipv6Addr::from(*net), prefix),
        }
    }
}

impl Serialize for Cidr {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for Cidr {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

/// IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) are classified as the IPv4
/// address they carry.
pub fn normalize(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    }
}

/// Near field or far field (§5.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Zone {
    Near,
    Far,
}

/// How private LAN ranges are treated (`lan = "near" | "far"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LanMode {
    #[default]
    Near,
    Far,
}

/// The classifier built from config: fixed near ranges, LAN ranges and the
/// user's `near_networks`.
#[derive(Debug, Clone)]
pub struct ZoneMap {
    lan: LanMode,
    user_near: Vec<Cidr>,
}

const PRIVATE_V4: [(u8, u8, u8, u8, u8); 3] = [(10, 0, 0, 0, 8), (172, 16, 0, 0, 12), (192, 168, 0, 0, 16)];

impl ZoneMap {
    pub fn new(lan: LanMode, user_near: Vec<Cidr>) -> Self {
        ZoneMap { lan, user_near }
    }

    pub fn classify(&self, ip: IpAddr) -> Zone {
        let ip = normalize(ip);
        if always_near(ip) {
            return Zone::Near;
        }
        if self.lan == LanMode::Near && is_private(ip) {
            return Zone::Near;
        }
        if self.user_near.iter().any(|c| c.contains(ip)) {
            return Zone::Near;
        }
        Zone::Far
    }
}

impl Default for ZoneMap {
    fn default() -> Self {
        ZoneMap::new(LanMode::Near, Vec::new())
    }
}

/// Loopback, link-local, multicast, broadcast and the unspecified address:
/// near regardless of configuration.
pub fn always_near(ip: IpAddr) -> bool {
    match normalize(ip) {
        IpAddr::V4(a) => {
            a.is_loopback()
                || a.is_link_local()
                || a.is_multicast()
                || a.is_broadcast()
                || a.is_unspecified()
                // 0.0.0.0/8 "this network"
                || a.octets()[0] == 0
        }
        IpAddr::V6(a) => {
            let seg0 = a.segments()[0];
            a.is_loopback()
                || a.is_unspecified()
                || a.is_multicast()
                // fe80::/10 link-local unicast
                || (seg0 & 0xffc0) == 0xfe80
        }
    }
}

/// RFC 1918 and IPv6 ULA (`fc00::/7`).
pub fn is_private(ip: IpAddr) -> bool {
    match normalize(ip) {
        IpAddr::V4(a) => PRIVATE_V4.iter().any(|&(o1, o2, o3, o4, p)| Cidr::v4(o1, o2, o3, o4, p).contains(IpAddr::V4(a))),
        IpAddr::V6(a) => (a.segments()[0] & 0xfe00) == 0xfc00,
    }
}

pub fn is_loopback(ip: IpAddr) -> bool {
    normalize(ip).is_loopback()
}

/// Parses an address that may carry an IPv6 zone index (`fe80::1%en0`).
pub fn parse_ip_scoped(s: &str) -> Option<IpAddr> {
    let s = s.trim().trim_start_matches('[').trim_end_matches(']');
    let addr = s.split('%').next()?;
    addr.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn cidr_parse_and_contains() {
        let c: Cidr = "100.64.0.0/10".parse().unwrap();
        assert!(c.contains(ip("100.64.0.1")));
        assert!(c.contains(ip("100.127.255.255")));
        assert!(!c.contains(ip("100.128.0.0")));
        assert!(!c.contains(ip("::1")));
        let h: Cidr = "203.0.113.7".parse().unwrap();
        assert_eq!(h.prefix(), 32);
        assert!(h.contains(ip("203.0.113.7")));
        assert!(!h.contains(ip("203.0.113.8")));
        let v6: Cidr = "2001:db8::/32".parse().unwrap();
        assert!(v6.contains(ip("2001:db8:1::5")));
        assert!(!v6.contains(ip("2001:db9::")));
        assert_eq!(v6.to_string(), "2001:db8::/32");
        // Host bits are masked off on parse.
        assert_eq!("10.1.2.3/8".parse::<Cidr>().unwrap().to_string(), "10.0.0.0/8");
        assert!("0.0.0.0/0".parse::<Cidr>().unwrap().contains(ip("8.8.8.8")));
    }

    #[test]
    fn cidr_rejects_garbage() {
        for bad in ["", "1.2.3", "1.2.3.4/33", "::/129", "abc/8", "1.2.3.4/x", "1.2.3.4/-1"] {
            assert!(bad.parse::<Cidr>().is_err(), "{bad}");
        }
    }

    #[test]
    fn zone_table() {
        let z = ZoneMap::default();
        let cases = [
            ("127.0.0.1", Zone::Near),
            ("127.255.0.9", Zone::Near),
            ("::1", Zone::Near),
            ("169.254.10.1", Zone::Near),
            ("fe80::1", Zone::Near),
            ("febf::1", Zone::Near),
            ("224.0.0.251", Zone::Near),
            ("239.255.255.250", Zone::Near),
            ("255.255.255.255", Zone::Near),
            ("ff02::fb", Zone::Near),
            ("0.0.0.0", Zone::Near),
            ("::", Zone::Near),
            ("10.0.0.5", Zone::Near),
            ("172.16.0.1", Zone::Near),
            ("172.31.255.255", Zone::Near),
            ("172.32.0.1", Zone::Far),
            ("192.168.178.1", Zone::Near),
            ("fd12:3456::1", Zone::Near),
            ("fc00::1", Zone::Near),
            ("100.64.0.1", Zone::Far), // CGNAT is far by default
            ("8.8.8.8", Zone::Far),
            ("2a01:b740:a41:e80::14", Zone::Far),
            ("::ffff:192.168.1.1", Zone::Near),
            ("::ffff:1.1.1.1", Zone::Far),
            ("::ffff:127.0.0.1", Zone::Near),
        ];
        for (a, want) in cases {
            assert_eq!(z.classify(ip(a)), want, "{a}");
        }
    }

    #[test]
    fn lan_far_mode_keeps_fixed_ranges_near() {
        let z = ZoneMap::new(LanMode::Far, vec![]);
        assert_eq!(z.classify(ip("192.168.1.1")), Zone::Far);
        assert_eq!(z.classify(ip("10.0.0.1")), Zone::Far);
        assert_eq!(z.classify(ip("fd00::1")), Zone::Far);
        assert_eq!(z.classify(ip("127.0.0.1")), Zone::Near);
        assert_eq!(z.classify(ip("fe80::1")), Zone::Near);
        assert_eq!(z.classify(ip("169.254.1.1")), Zone::Near);
    }

    #[test]
    fn user_near_networks() {
        let z = ZoneMap::new(LanMode::Near, vec!["100.101.0.0/16".parse().unwrap()]);
        assert_eq!(z.classify(ip("100.101.4.4")), Zone::Near);
        assert_eq!(z.classify(ip("100.102.4.4")), Zone::Far);
    }

    #[test]
    fn scoped_parse() {
        assert_eq!(parse_ip_scoped("fe80::1%en0"), Some(ip("fe80::1")));
        assert_eq!(parse_ip_scoped("[::1]"), Some(ip("::1")));
        assert_eq!(parse_ip_scoped("1.2.3.4"), Some(ip("1.2.3.4")));
        assert_eq!(parse_ip_scoped("*"), None);
    }

    proptest::proptest! {
        #[test]
        fn cidr_roundtrip(a in proptest::prelude::any::<u32>(), p in 0u8..=32) {
            let c = Cidr::V4 { net: a & mask_v4(p), prefix: p };
            let back: Cidr = c.to_string().parse().unwrap();
            proptest::prop_assert_eq!(c, back);
            proptest::prop_assert!(c.contains(IpAddr::V4(Ipv4Addr::from(a))));
        }
    }
}
