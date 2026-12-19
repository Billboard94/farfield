//! Offline IP → organisation table (§6.4).
//!
//! Built at release time from the iptoasn.com dataset (PDDL) by
//! `cargo run -p xtask -- asn`. farfield never fetches it (P1): the table only
//! changes when farfield itself is updated.
//!
//! Binary layout, little-endian:
//!
//! ```text
//! magic   b"FFASN1\0\0"
//! u32     org count, v4 range count, v6 range count
//! orgs    (u16 len, utf-8 bytes) × org count
//! v4      (u32 start, u32 end, u32 org) × v4 count      sorted, non-overlapping
//! v6      (u128 start, u128 end, u32 org) × v6 count    sorted, non-overlapping
//! ```

use std::net::IpAddr;
use std::path::{Path, PathBuf};

use anyhow::{bail, ensure, Context, Result};

pub const MAGIC: &[u8; 8] = b"FFASN1\0\0";

#[derive(Debug, Default, Clone)]
pub struct AsnTable {
    orgs: Vec<String>,
    v4: Vec<(u32, u32, u32)>,
    v6: Vec<(u128, u128, u32)>,
    pub source: Option<PathBuf>,
}

struct Reader<'a> {
    b: &'a [u8],
    i: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.i.checked_add(n).context("overflow")?;
        ensure!(end <= self.b.len(), "truncated ASN table");
        let s = &self.b[self.i..end];
        self.i = end;
        Ok(s)
    }
    fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into()?))
    }
    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into()?))
    }
    fn u128(&mut self) -> Result<u128> {
        Ok(u128::from_le_bytes(self.take(16)?.try_into()?))
    }
}

impl AsnTable {
    pub fn is_empty(&self) -> bool {
        self.v4.is_empty() && self.v6.is_empty()
    }

    pub fn len(&self) -> usize {
        self.v4.len() + self.v6.len()
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self> {
        let mut r = Reader { b, i: 0 };
        if r.take(8)? != MAGIC {
            bail!("not a farfield ASN table (bad magic)");
        }
        let (n_org, n4, n6) = (r.u32()? as usize, r.u32()? as usize, r.u32()? as usize);
        // Bound allocations by what the file can actually hold.
        ensure!(n_org <= b.len() / 2 && n4 <= b.len() / 12 && n6 <= b.len() / 36, "ASN table header counts exceed file size");
        let mut orgs = Vec::with_capacity(n_org);
        for _ in 0..n_org {
            let len = r.u16()? as usize;
            orgs.push(crate::format::clean_name(&String::from_utf8_lossy(r.take(len)?)));
        }
        let mut v4 = Vec::with_capacity(n4);
        let mut last_end: Option<u32> = None;
        for _ in 0..n4 {
            let (s, e, o) = (r.u32()?, r.u32()?, r.u32()?);
            ensure!(s <= e && (o as usize) < n_org, "invalid v4 range");
            ensure!(last_end.is_none_or(|le| s > le), "v4 ranges not sorted");
            last_end = Some(e);
            v4.push((s, e, o));
        }
        let mut v6 = Vec::with_capacity(n6);
        let mut last_end: Option<u128> = None;
        for _ in 0..n6 {
            let (s, e, o) = (r.u128()?, r.u128()?, r.u32()?);
            ensure!(s <= e && (o as usize) < n_org, "invalid v6 range");
            ensure!(last_end.is_none_or(|le| s > le), "v6 ranges not sorted");
            last_end = Some(e);
            v6.push((s, e, o));
        }
        ensure!(r.i == b.len(), "trailing bytes in ASN table");
        Ok(AsnTable { orgs, v4, v6, source: None })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&(self.orgs.len() as u32).to_le_bytes());
        out.extend_from_slice(&(self.v4.len() as u32).to_le_bytes());
        out.extend_from_slice(&(self.v6.len() as u32).to_le_bytes());
        for o in &self.orgs {
            let b = &o.as_bytes()[..o.len().min(u16::MAX as usize)];
            out.extend_from_slice(&(b.len() as u16).to_le_bytes());
            out.extend_from_slice(b);
        }
        for (s, e, o) in &self.v4 {
            out.extend_from_slice(&s.to_le_bytes());
            out.extend_from_slice(&e.to_le_bytes());
            out.extend_from_slice(&o.to_le_bytes());
        }
        for (s, e, o) in &self.v6 {
            out.extend_from_slice(&s.to_le_bytes());
            out.extend_from_slice(&e.to_le_bytes());
            out.extend_from_slice(&o.to_le_bytes());
        }
        out
    }

    pub fn load(path: &Path) -> Result<Self> {
        let b = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
        let mut t = Self::from_bytes(&b).with_context(|| format!("in {}", path.display()))?;
        t.source = Some(path.to_path_buf());
        Ok(t)
    }

    /// Looks for `asn.bin` beside the binary (`../share/farfield/`), in the
    /// usual package prefixes, and in `~/.local/share/farfield/`.
    pub fn candidates(home: &Path) -> Vec<PathBuf> {
        let mut v = Vec::new();
        if let Some(p) = std::env::var_os("FARFIELD_ASN") {
            v.push(PathBuf::from(p));
        }
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                v.push(dir.join("../share/farfield/asn.bin"));
                v.push(dir.join("asn.bin"));
            }
        }
        for p in ["/opt/homebrew/share/farfield/asn.bin", "/usr/local/share/farfield/asn.bin", "/usr/share/farfield/asn.bin"] {
            v.push(PathBuf::from(p));
        }
        v.push(home.join(".local/share/farfield/asn.bin"));
        v
    }

    pub fn discover(home: &Path) -> (Self, Option<String>) {
        let mut last_err: Option<String> = None;
        for c in Self::candidates(home) {
            if c.is_file() {
                match Self::load(&c) {
                    Ok(t) => return (t, None),
                    Err(e) => last_err = Some(format!("ASN table unusable: {e:#}")),
                }
            }
        }
        (Self::default(), last_err)
    }

    pub fn lookup(&self, ip: IpAddr) -> Option<&str> {
        match crate::net::normalize(ip) {
            IpAddr::V4(a) => {
                let x = u32::from(a);
                let i = self.v4.partition_point(|r| r.0 <= x);
                let r = self.v4.get(i.checked_sub(1)?)?;
                (x <= r.1).then(|| self.orgs[r.2 as usize].as_str())
            }
            IpAddr::V6(a) => {
                let x = u128::from(a);
                let i = self.v6.partition_point(|r| r.0 <= x);
                let r = self.v6.get(i.checked_sub(1)?)?;
                (x <= r.1).then(|| self.orgs[r.2 as usize].as_str())
            }
        }
    }
}

/// Builds a table from iptoasn-style rows. Adjacent ranges with the same
/// organisation are merged; overlapping rows keep the first.
#[derive(Default)]
pub struct Builder {
    orgs: Vec<String>,
    org_idx: std::collections::HashMap<String, u32>,
    v4: Vec<(u32, u32, u32)>,
    v6: Vec<(u128, u128, u32)>,
}

impl Builder {
    fn org(&mut self, name: &str) -> u32 {
        if let Some(&i) = self.org_idx.get(name) {
            return i;
        }
        let i = self.orgs.len() as u32;
        self.orgs.push(name.to_string());
        self.org_idx.insert(name.to_string(), i);
        i
    }

    pub fn add(&mut self, start: IpAddr, end: IpAddr, org: &str) -> Result<()> {
        match (start, end) {
            (IpAddr::V4(s), IpAddr::V4(e)) => {
                let o = self.org(org);
                let (s, e) = (u32::from(s), u32::from(e));
                ensure!(s <= e, "range start after end");
                self.v4.push((s, e, o));
            }
            (IpAddr::V6(s), IpAddr::V6(e)) => {
                let o = self.org(org);
                let (s, e) = (u128::from(s), u128::from(e));
                ensure!(s <= e, "range start after end");
                self.v6.push((s, e, o));
            }
            _ => bail!("range mixes IPv4 and IPv6"),
        }
        Ok(())
    }

    pub fn build(mut self) -> AsnTable {
        fn merge<T: Ord + Copy + num_like::Succ>(v: &mut Vec<(T, T, u32)>) {
            v.sort();
            let mut out: Vec<(T, T, u32)> = Vec::with_capacity(v.len());
            for &(s, e, o) in v.iter() {
                if let Some(last) = out.last_mut() {
                    if s <= last.1 {
                        // Overlap: keep the earlier range, extend if same org.
                        if o == last.2 && e > last.1 {
                            last.1 = e;
                        }
                        continue;
                    }
                    if o == last.2 && last.1.succ() == Some(s) {
                        last.1 = e;
                        continue;
                    }
                }
                out.push((s, e, o));
            }
            *v = out;
        }
        merge(&mut self.v4);
        merge(&mut self.v6);
        AsnTable { orgs: self.orgs, v4: self.v4, v6: self.v6, source: None }
    }
}

mod num_like {
    pub trait Succ: Sized {
        fn succ(self) -> Option<Self>;
    }
    impl Succ for u32 {
        fn succ(self) -> Option<Self> {
            self.checked_add(1)
        }
    }
    impl Succ for u128 {
        fn succ(self) -> Option<Self> {
            self.checked_add(1)
        }
    }
}

/// A short, readable organisation name from an AS description such as
/// `CLOUDFLARENET - Cloudflare, Inc.` → `Cloudflare`, `GOOGLE` → `Google`.
pub fn org_display(desc: &str) -> String {
    let d = desc.trim();
    let d = match d.split_once(" - ") {
        Some((_, rest)) if !rest.trim().is_empty() => rest.trim(),
        _ => d,
    };
    // Drop a trailing country code (", US").
    let d = match d.rsplit_once(", ") {
        Some((head, cc)) if cc.len() == 2 && cc.chars().all(|c| c.is_ascii_uppercase()) => head,
        _ => d,
    };
    let mut s = d.to_string();
    for suffix in [
        ", Inc.",
        " Inc.",
        ", Inc",
        " Inc",
        ", LLC",
        " LLC",
        " L.L.C.",
        ", Ltd.",
        " Ltd.",
        " Ltd",
        " Limited",
        " GmbH",
        " B.V.",
        " AG",
        " S.A.",
        " Corporation",
        " Corp.",
        " Co.",
        ",",
    ] {
        if let Some(stripped) = s.strip_suffix(suffix) {
            s = stripped.trim_end().to_string();
        }
    }
    if s.chars().any(|c| c.is_ascii_lowercase()) || s.contains(' ') && s.len() > 12 {
        return s;
    }
    // ALL-CAPS single token: title-case it, dropping a trailing "-AS"/"NET".
    let base = s.trim_end_matches("-AS").trim_end_matches("-ASN");
    let mut out = String::new();
    for (i, c) in base.chars().enumerate() {
        if i == 0 {
            out.extend(c.to_uppercase());
        } else {
            out.extend(c.to_lowercase());
        }
    }
    if out.is_empty() {
        s
    } else {
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn sample() -> AsnTable {
        let mut b = Builder::default();
        b.add(ip("1.1.1.0"), ip("1.1.1.255"), "Cloudflare").unwrap();
        b.add(ip("8.8.8.0"), ip("8.8.8.255"), "Google").unwrap();
        b.add(ip("8.8.9.0"), ip("8.8.9.255"), "Google").unwrap(); // merges
        b.add(ip("17.0.0.0"), ip("17.255.255.255"), "Apple").unwrap();
        b.add(ip("2606:4700::"), ip("2606:4700:ffff:ffff:ffff:ffff:ffff:ffff"), "Cloudflare").unwrap();
        b.build()
    }

    #[test]
    fn lookup_and_merge() {
        let t = sample();
        assert_eq!(t.v4.len(), 3);
        assert_eq!(t.lookup(ip("1.1.1.1")), Some("Cloudflare"));
        assert_eq!(t.lookup(ip("8.8.9.9")), Some("Google"));
        assert_eq!(t.lookup(ip("17.57.146.56")), Some("Apple"));
        assert_eq!(t.lookup(ip("9.9.9.9")), None);
        assert_eq!(t.lookup(ip("0.0.0.1")), None);
        assert_eq!(t.lookup(ip("2606:4700::1111")), Some("Cloudflare"));
        assert_eq!(t.lookup(ip("::ffff:1.1.1.1")), Some("Cloudflare"));
        assert_eq!(t.lookup(ip("2001:db8::")), None);
    }

    #[test]
    fn binary_roundtrip() {
        let t = sample();
        let b = t.to_bytes();
        let back = AsnTable::from_bytes(&b).unwrap();
        assert_eq!(back.lookup(ip("8.8.8.8")), Some("Google"));
        assert_eq!(back.len(), t.len());
    }

    #[test]
    fn rejects_corrupt_tables() {
        let b = sample().to_bytes();
        assert!(AsnTable::from_bytes(&b[..b.len() - 1]).is_err());
        assert!(AsnTable::from_bytes(b"garbage!").is_err());
        let mut bad = b.clone();
        bad[0] = b'X';
        assert!(AsnTable::from_bytes(&bad).is_err());
        let mut huge = b.clone();
        huge[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(AsnTable::from_bytes(&huge).is_err());
        let mut trailing = b;
        trailing.push(0);
        assert!(AsnTable::from_bytes(&trailing).is_err());
    }

    #[test]
    fn org_names() {
        assert_eq!(org_display("CLOUDFLARENET - Cloudflare, Inc."), "Cloudflare");
        assert_eq!(org_display("GOOGLE"), "Google");
        assert_eq!(org_display("DIGITALOCEAN-ASN"), "Digitalocean");
        assert_eq!(org_display("APPLE-ENGINEERING - Apple Inc., US"), "Apple");
        assert_eq!(org_display("FASTLY"), "Fastly");
        assert_eq!(org_display("MICROSOFT-CORP-MSN-AS-BLOCK - Microsoft Corporation"), "Microsoft");
        assert_eq!(org_display("Hetzner Online GmbH"), "Hetzner Online");
    }

    proptest::proptest! {
        #[test]
        fn from_bytes_never_panics(data in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..256)) {
            let _ = AsnTable::from_bytes(&data);
        }
    }
}
