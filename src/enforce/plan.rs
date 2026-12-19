//! From rules to guard map entries (§10.3). Pure: farfieldd gathers the
//! processes, cgroups and sockets, these functions say what each guard map
//! must hold, and the kernel side writes the difference.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;

use super::RuleSet;
use crate::collector::ebpf::{decide, lpm_key, AttemptRecord, BLOCKED, LAN, LOOPBACK, LPM_KEY_SIZE, NEAR, SLOT_MASK};
use crate::model::{Millis, Pid, ServiceId};
use crate::net::{Cidr, LanMode};
use crate::snapshot::{BlockedAttempt, GroupHint, ProcessRecord};

// ------------------------------------------------------------ destinations

/// One entry of the destination trie: a network (IPv4 as IPv4-mapped
/// IPv6) and its flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct DestEntry {
    pub prefix: u32,
    pub addr: [u8; 16],
    pub flags: u32,
}

impl DestEntry {
    pub fn key(&self) -> [u8; LPM_KEY_SIZE as usize] {
        lpm_key(self.prefix, self.addr)
    }
}

/// IPv4 entries live inside `::ffff:0:0/96` and only inherit from each
/// other; IPv6 entries never apply to IPv4-mapped addresses, as in
/// [`crate::net::ZoneMap::classify`], which reads those as IPv4.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Domain {
    V4,
    V6,
}

const MAPPED: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 0, 0];

fn bytes(ip: IpAddr) -> [u8; 16] {
    match ip {
        IpAddr::V4(a) => a.to_ipv6_mapped().octets(),
        IpAddr::V6(a) => a.octets(),
    }
}

fn in_prefix(net: &[u8; 16], prefix: u32, addr: &[u8; 16]) -> bool {
    (0..prefix).all(|i| {
        let (b, m) = ((i / 8) as usize, 0x80u8 >> (i % 8));
        net[b] & m == addr[b] & m
    })
}

fn entry(c: &Cidr) -> Option<(Domain, u32, [u8; 16])> {
    match *c {
        Cidr::V4 { net, prefix } => Some((Domain::V4, 96 + u32::from(prefix), Ipv4Addr::from(net).to_ipv6_mapped().octets())),
        Cidr::V6 { net, prefix } => {
            let addr = Ipv6Addr::from(net).octets();
            // A range inside the IPv4-mapped space never matches (see Domain).
            (!(prefix >= 96 && in_prefix(&MAPPED, 96, &addr))).then_some((Domain::V6, u32::from(prefix), addr))
        }
    }
}

/// The destination trie for a near-field configuration and the blocked
/// destinations: the near ranges of §5.2 (as `ZoneMap` classifies them),
/// loopback, and blocked ranges. Each entry carries the flags of every
/// range containing it, so a longest-prefix lookup gives an address's
/// complete flags. An address without a match is far.
fn own_table(lan: LanMode, near: &[Cidr], blocked: &BTreeSet<Cidr>) -> BTreeMap<(Domain, u32, [u8; 16]), u32> {
    let c = |s: &str| s.parse::<Cidr>().expect("valid built-in range");
    let mut raw: Vec<(Cidr, u32)> = Vec::new();
    for s in ["127.0.0.0/8", "0.0.0.0/8", "::1/128", "::/128"] {
        raw.push((c(s), NEAR | LOOPBACK));
    }
    for s in ["169.254.0.0/16", "224.0.0.0/4", "255.255.255.255/32", "ff00::/8", "fe80::/10"] {
        raw.push((c(s), NEAR));
    }
    if lan == LanMode::Near {
        for s in ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"] {
            raw.push((c(s), NEAR));
        }
    }
    raw.extend(near.iter().map(|n| (*n, NEAR)));
    raw.extend(blocked.iter().map(|b| (*b, BLOCKED)));

    let mut own: BTreeMap<(Domain, u32, [u8; 16]), u32> = BTreeMap::new();
    // The barrier: an IPv4-mapped address in no IPv4 range is far, whatever
    // IPv6 range would otherwise contain it.
    own.insert((Domain::V4, 96, MAPPED), 0);
    for (cidr, flags) in raw {
        if let Some(k) = entry(&cidr) {
            *own.entry(k).or_insert(0) |= flags;
        }
    }
    own
}

pub fn dest_table(lan: LanMode, near: &[Cidr], blocked: &BTreeSet<Cidr>) -> Vec<DestEntry> {
    let own = own_table(lan, near, blocked);
    // M9: flags flow from a range into every more-specific range it contains.
    // `own` is a BTreeMap keyed by (domain, prefix, addr), so it is already in
    // shortest-prefix-first order: each entry's nearest existing ancestor has
    // been emitted and carries the flags of *its* whole ancestor chain. Reuse
    // that instead of re-scanning every entry for every entry (O(n^2 * 128)
    // once per second under the rules mutex — 1.39 s at 4,366 entries).
    // Every key's address is a masked network address (see entry()), so the
    // ancestor at p2 is simply `addr` with bits p2.. cleared.
    let mut out: Vec<DestEntry> = Vec::with_capacity(own.len());
    let mut at: HashMap<(Domain, u32, [u8; 16]), usize> = HashMap::with_capacity(own.len());
    for (&(domain, prefix, addr), &flags) in &own {
        let mut parent = None;
        for p2 in (0..prefix).rev() {
            let mut net = addr;
            let whole = (p2 / 8) as usize;
            if p2 % 8 == 0 {
                net[whole..].fill(0);
            } else {
                // Keep the high `p2 % 8` bits of this byte, clear the rest
                // and every following byte.
                net[whole] &= 0xffu8 << (8 - p2 % 8);
                net[whole + 1..].fill(0);
            }
            if let Some(&ix) = at.get(&(domain, p2, net)) {
                parent = Some(ix);
                break;
            }
        }
        let inherited = parent.map_or(0, |ix| out[ix].flags);
        at.insert((domain, prefix, addr), out.len());
        out.push(DestEntry { prefix, addr, flags: flags | inherited });
    }
    out
}

/// A destination's flags: what the kernel's longest-prefix lookup returns.
pub fn lookup(table: &[DestEntry], ip: IpAddr) -> u32 {
    let a = bytes(ip);
    table.iter().filter(|e| in_prefix(&e.addr, e.prefix, &a)).max_by_key(|e| e.prefix).map_or(0, |e| e.flags)
}

// ------------------------------------------------------------------ owners

/// A process, as farfieldd reads it from `/proc`, with what farfieldd
/// remembers of it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Proc {
    pub tgid: Pid,
    pub ppid: Pid,
    /// The cgroup v2 path (`/proc/<pid>/cgroup`, after `0::`).
    pub cgroup: String,
    pub exe: Option<PathBuf>,
    pub name: String,
    /// Services this process belonged to and still answers for: leaving a
    /// service's cgroup doesn't leave its rule. Kept across exec only for
    /// cgroup identities (units, scopes, sandboxed apps); a path identity
    /// is the program, so exec regroups it (§10.3).
    pub held: Memory,
    /// Every service this process or its ancestors had while farfieldd
    /// watched: for airlock and for who may change rules, so a process
    /// that execs, moves or loses its parent is still known by them.
    pub lineage: Memory,
}

/// Services by name, up to [`MEMORY`]; past that by hash, up to
/// [`FORGOTTEN`], checked against every rule, so a service remembered only
/// by hash still matches a rule added later. Past that the memory is
/// saturated and matches every rule: it fails closed. Only a process
/// that passes through hundreds of services gets there.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Memory {
    pub ids: Vec<ServiceId>,
    /// (hash, is a path identity), sorted
    hashed: Vec<(u64, bool)>,
    saturated: bool,
}

/// Services kept by name per process.
const MEMORY: usize = 16;
/// Services kept by hash per process.
const FORGOTTEN: usize = 256;

fn hash(id: &ServiceId) -> u64 {
    use std::hash::{Hash, Hasher};
    // Fixed keys: a collision only makes a match stricter.
    let mut h = std::hash::DefaultHasher::new();
    id.hash(&mut h);
    h.finish()
}

impl Memory {
    pub fn remember(&mut self, id: &ServiceId) {
        if self.saturated || self.ids.contains(id) {
            return;
        }
        if self.ids.len() < MEMORY {
            self.ids.push(id.clone());
            return;
        }
        let e = (hash(id), id.scheme() == "path");
        match self.hashed.binary_search(&e) {
            Ok(_) => {}
            Err(_) if self.hashed.len() >= FORGOTTEN => self.saturated = true,
            Err(at) => self.hashed.insert(at, e),
        }
    }

    /// Whether this memory holds `id`, by name or by hash, or is saturated.
    pub fn has(&self, id: &ServiceId) -> bool {
        self.saturated || self.ids.contains(id) || self.hashed.binary_search(&(hash(id), id.scheme() == "path")).is_ok()
    }

    /// Drops path identities (at exec: the program changed).
    fn drop_paths(&mut self) {
        self.ids.retain(|s| s.scheme() != "path");
        self.hashed.retain(|(_, path)| !path);
    }

    /// Whether it lost names: then farfieldd can't list what the process
    /// answers for, so it may tighten rules but not loosen them.
    pub fn lossy(&self) -> bool {
        self.saturated
    }

    /// The services with a rule this memory holds.
    pub fn ruled<'a>(&'a self, rules: &'a RuleSet) -> impl Iterator<Item = &'a ServiceId> + 'a {
        rules.silences.keys().chain(rules.airlocked.iter()).filter(move |s| self.has(s))
    }
}

/// What a process carries when farfieldd sees it change service: by exec
/// (`exe` differs) or by moving to another cgroup.
pub fn carry(old: &Proc, old_service: &ServiceId, new: &mut Proc, new_service: &ServiceId) {
    new.held = old.held.clone();
    new.lineage = old.lineage.clone();
    if old_service == new_service {
        return;
    }
    let exec = old.exe != new.exe;
    if exec {
        new.held.drop_paths();
    }
    if !exec || old_service.scheme() != "path" {
        new.held.remember(old_service);
    }
    new.lineage.remember(old_service);
}

/// A child at fork: its parent's program, cgroup and memory, and the
/// parent in its lineage.
pub fn forked(parent: &Proc, parent_service: &ServiceId, child_tgid: Pid) -> Proc {
    let mut c = parent.clone();
    c.tgid = child_tgid;
    c.ppid = parent.tgid;
    c.lineage.remember(parent_service);
    c
}

/// A process's service, exactly as farfield groups it (§5.1).
pub fn service_of(p: &Proc) -> ServiceId {
    let (sandbox_app, unit, system_unit) = crate::engine::grouping::normalize_cgroup(&p.cgroup);
    let rec = ProcessRecord {
        pid: p.tgid,
        name: p.name.clone(),
        exe: p.exe.clone(),
        group: GroupHint { sandbox_app, unit, system_unit, ..Default::default() },
        ..Default::default()
    };
    crate::engine::grouping::group(&rec, false).id
}

/// The service every process in a cgroup belongs to, if the cgroup names
/// one (a unit, a scope, a Flatpak or Snap app). Session scopes and slices
/// don't: their processes are grouped by executable.
pub fn cgroup_service(path: &str) -> Option<ServiceId> {
    match crate::engine::grouping::normalize_cgroup(path) {
        (Some((scheme, app)), _, _) => Some(ServiceId::new(&scheme, &app)),
        (None, Some(unit), _) => Some(ServiceId::new("unit", &unit)),
        _ => None,
    }
}

/// Rule slots: the number an attempt record names its rule by. Stable for
/// farfieldd's lifetime, so an attempt recorded under an older plan still
/// names the right service.
#[derive(Debug, Default)]
pub struct Slots {
    ids: Vec<ServiceId>,
    index: HashMap<ServiceId, u32>,
}

impl Slots {
    pub fn slot(&mut self, id: &ServiceId) -> u32 {
        if let Some(&s) = self.index.get(id) {
            return s;
        }
        // Slot 0 is BLOCK_SLOT. Past the mask (16 M distinct rules in one
        // run), attempts lose their name, never their refusal.
        let s = ((self.ids.len() + 1) as u32).min(SLOT_MASK);
        self.ids.push(id.clone());
        self.index.insert(id.clone(), s);
        s
    }

    pub fn id(&self, slot: u32) -> Option<&ServiceId> {
        self.ids.get((slot as usize).checked_sub(1)?)
    }
}

/// The guard's value for an owner: its own silence (with `lan`), else the
/// silence of a service it still holds, else an airlock on itself, a held
/// service, its lineage or a live ancestor (far field only), else 0.
pub fn owner_value(rules: &RuleSet, slots: &mut Slots, own: &ServiceId, held: &Memory, lineage: &Memory, ancestors: &[ServiceId], now: Millis) -> u32 {
    if let Some(s) = rules.active_silence(own, now) {
        return slots.slot(own) | if s.lan { LAN } else { 0 };
    }
    let silenced = rules.silences.keys().find(|id| held.has(id) && rules.active_silence(id, now).is_some()).cloned();
    if let Some(id) = silenced {
        let lan = rules.active_silence(&id, now).is_some_and(|s| s.lan);
        return slots.slot(&id) | if lan { LAN } else { 0 };
    }
    if rules.airlocked.contains(own) {
        return slots.slot(own);
    }
    let airlocked = rules.airlocked.iter().find(|a| held.has(a) || lineage.has(a) || ancestors.contains(a)).cloned();
    airlocked.map_or(0, |a| slots.slot(&a))
}

/// What the process and cgroup maps must hold.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Owners {
    pub tgids: BTreeMap<Pid, u32>,
    pub cgroups: BTreeMap<u64, u32>,
}

/// The services of a process's live ancestors, nearest first (at most 64).
pub fn ancestors(by_tgid: &HashMap<Pid, &Proc>, services: &HashMap<Pid, ServiceId>, p: &Proc) -> Vec<ServiceId> {
    let mut out = Vec::new();
    let mut cur = p;
    for _ in 0..64 {
        match by_tgid.get(&cur.ppid) {
            Some(pp) if pp.tgid != cur.tgid && pp.tgid > 1 => {
                if let Some(s) = services.get(&pp.tgid) {
                    out.push(s.clone());
                }
                cur = pp;
            }
            _ => break,
        }
    }
    out
}

/// Every process whose service (or, for airlock, an ancestor's) has a rule,
/// and every cgroup that belongs to such a service. Units are in both maps:
/// the process map is precise, the cgroup map catches processes that start
/// before farfieldd has seen them.
pub fn plan_owners(rules: &RuleSet, slots: &mut Slots, procs: &[Proc], cgroups: &[(u64, String)], now: Millis) -> (Owners, HashMap<Pid, ServiceId>) {
    let services: HashMap<Pid, ServiceId> = procs.iter().map(|p| (p.tgid, service_of(p))).collect();
    let mut o = Owners::default();
    if !rules.has_identity_rules() {
        return (o, services);
    }
    let by_tgid: HashMap<Pid, &Proc> = procs.iter().map(|p| (p.tgid, p)).collect();
    for p in procs {
        let anc = if rules.airlocked.is_empty() { Vec::new() } else { ancestors(&by_tgid, &services, p) };
        let v = owner_value(rules, slots, &services[&p.tgid], &p.held, &p.lineage, &anc, now);
        if v != 0 {
            o.tgids.insert(p.tgid, v);
        }
    }
    for (id, path) in cgroups {
        if let Some(svc) = cgroup_service(path) {
            let v = owner_value(rules, slots, &svc, &Memory::default(), &Memory::default(), &[], now);
            if v != 0 {
                o.cgroups.insert(*id, v);
            }
        }
    }
    (o, services)
}

// ----------------------------------------------------------------- sockets

/// A socket, as sock_diag lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sock {
    pub cookie: u64,
    pub inode: u64,
    pub protocol: u8,
    pub family: u8,
    /// TCP state number; connected UDP sockets are "established" (1),
    /// unconnected ones "close" (7).
    pub state: u8,
    pub local: SocketAddr,
    pub remote: SocketAddr,
}

const TCP_TIME_WAIT: u8 = 6;
const TCP_CLOSE: u8 = 7;
const TCP_LISTEN: u8 = 10;

/// The socket map's entries (every socket of a process with a rule), and
/// the sockets to destroy: connected ones whose peer the guard refuses, so
/// their programs notice at once instead of timing out (F-ACT-3).
pub fn plan_sockets(tgids: &BTreeMap<Pid, u32>, owner_of: &HashMap<u64, Pid>, socks: &[Sock], table: &[DestEntry]) -> (BTreeMap<u64, u32>, Vec<Sock>) {
    let mut cookies = BTreeMap::new();
    let mut destroy = Vec::new();
    for s in socks {
        let value = owner_of.get(&s.inode).and_then(|t| tgids.get(t)).copied().unwrap_or(0);
        if value != 0 && s.cookie != 0 {
            cookies.insert(s.cookie, value);
        }
        let connected = !matches!(s.state, TCP_TIME_WAIT | TCP_CLOSE | TCP_LISTEN) && s.remote.port() != 0 && !s.remote.ip().is_unspecified();
        if connected && decide(value, lookup(table, s.remote.ip())) {
            destroy.push(s.clone());
        }
    }
    (cookies, destroy)
}

// ---------------------------------------------------------------- attempts

/// Refused calls as the snapshot reports them: by the process's own service
/// (the engine counts them for that row and for inference sessions), else
/// by the rule's service.
pub fn attempts(records: &[(AttemptRecord, u64)], slots: &Slots, services: &HashMap<Pid, ServiceId>) -> Vec<BlockedAttempt> {
    let mut by: BTreeMap<(ServiceId, Pid), BlockedAttempt> = BTreeMap::new();
    for (r, n) in records {
        let Some(service) = services.get(&r.tgid).or_else(|| slots.id(r.slot)).cloned() else { continue };
        let b = by.entry((service.clone(), r.tgid)).or_insert(BlockedAttempt { service, pid: Some(r.tgid), remote: Some(r.remote), count: 0 });
        b.count = b.count.saturating_add(u32::try_from(*n).unwrap_or(u32::MAX));
        b.remote = Some(r.remote);
    }
    by.into_values().collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::helper::Op;
    use crate::net::{Zone, ZoneMap};
    use proptest::prelude::*;

    fn id(s: &str) -> ServiceId {
        ServiceId::parse(s).unwrap()
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn table_examples() {
        let blocked: BTreeSet<Cidr> = ["203.0.113.0/24".parse().unwrap(), "10.9.0.0/16".parse().unwrap()].into();
        let t = dest_table(LanMode::Near, &["100.64.0.0/10".parse().unwrap()], &blocked);
        assert_eq!(lookup(&t, ip("127.0.0.1")), NEAR | LOOPBACK);
        assert_eq!(lookup(&t, ip("::ffff:127.0.0.1")), NEAR | LOOPBACK, "mapped loopback");
        assert_eq!(lookup(&t, ip("::1")), NEAR | LOOPBACK);
        assert_eq!(lookup(&t, ip("0.0.0.0")), NEAR | LOOPBACK, "unconnected sockets");
        assert_eq!(lookup(&t, ip("192.168.1.2")), NEAR);
        assert_eq!(lookup(&t, ip("100.100.1.1")), NEAR, "user near");
        assert_eq!(lookup(&t, ip("10.9.1.1")), NEAR | BLOCKED, "blocked inside a near range");
        assert_eq!(lookup(&t, ip("203.0.113.9")), BLOCKED);
        assert_eq!(lookup(&t, ip("93.184.216.34")), 0, "far");
        assert_eq!(lookup(&t, ip("2001:db8::1")), 0);
        assert_eq!(lookup(&t, ip("fe80::1")), NEAR);
        let far_lan = dest_table(LanMode::Far, &[], &BTreeSet::new());
        assert_eq!(lookup(&far_lan, ip("192.168.1.2")), 0);
        assert_eq!(lookup(&far_lan, ip("fd00::1")), 0);
    }

    /// The old, deliberately naive all-ancestors fold, used as an oracle for
    /// the linear-time accumulation in dest_table (M9).
    fn reference_table(own: &BTreeMap<(Domain, u32, [u8; 16]), u32>) -> Vec<DestEntry> {
        own.keys()
            .map(|&(d, prefix, addr)| {
                let flags = own.iter().filter(|((d2, p2, a2), _)| *d2 == d && *p2 <= prefix && in_prefix(a2, *p2, &addr)).fold(0, |f, (_, v)| f | v);
                DestEntry { prefix, addr, flags }
            })
            .collect()
    }

    #[test]
    fn dest_table_handles_many_ranges_quickly() {
        // M9: the old fold took ~1.39 s here, every second under the mutex.
        use std::time::Instant;
        let near: Vec<Cidr> = (0..256u32).map(|i| format!("100.64.{}.0/24", i >> 8).parse().unwrap()).collect();
        let blocked: BTreeSet<Cidr> = (0..4096u32).map(|i| format!("198.18.{}.{}/32", i >> 8, i & 0xff).parse().unwrap()).collect();
        let start = Instant::now();
        let t = dest_table(LanMode::Near, &near, &blocked);
        let elapsed = start.elapsed();
        assert!(elapsed < std::time::Duration::from_secs(2), "dest_table took {elapsed:?}");
        assert_ne!(lookup(&t, ip("198.18.15.255")) & BLOCKED, 0);
    }

    proptest! {
        #[test]
        fn table_matches_reference_fold(far_lan in any::<bool>(), near_ix in proptest::collection::vec(0usize..15, 0..4), blocked_ix in proptest::collection::vec(0usize..15, 0..4)) {
            let pool = cidr_pool();
            let lan = if far_lan { LanMode::Far } else { LanMode::Near };
            let near: Vec<Cidr> = near_ix.iter().map(|&i| pool[i]).collect();
            let blocked: BTreeSet<Cidr> = blocked_ix.iter().map(|&i| pool[i]).collect();
            let own = own_table(lan, &near, &blocked);
            prop_assert_eq!(dest_table(lan, &near, &blocked), reference_table(&own));
        }
    }

    fn cidr_pool() -> Vec<Cidr> {
        [
            "10.0.0.0/8",
            "10.1.0.0/16",
            "10.1.2.3/32",
            "100.64.0.0/10",
            "203.0.113.0/24",
            "0.0.0.0/1",
            "128.0.0.0/2",
            "127.0.0.0/8",
            "2001:db8::/32",
            "2001:db8:1::/48",
            "::/1",
            "::ffff:0:0/96",
            "::ffff:10.0.0.0/104",
            "fc00::/7",
            "fe80::/10",
        ]
        .iter()
        .map(|s| s.parse().unwrap())
        .collect()
    }

    fn any_ip() -> impl Strategy<Value = IpAddr> {
        prop_oneof![
            any::<u32>().prop_map(|v| IpAddr::V4(Ipv4Addr::from(v))),
            any::<u128>().prop_map(|v| IpAddr::V6(Ipv6Addr::from(v))),
            any::<u32>().prop_map(|v| IpAddr::V6(Ipv4Addr::from(v).to_ipv6_mapped())),
            // Addresses near the interesting edges.
            (0usize..15, any::<u32>()).prop_map(|(i, noise)| {
                let c = cidr_pool()[i];
                match c {
                    Cidr::V4 { net, .. } => IpAddr::V4(Ipv4Addr::from(net ^ (noise & 0xff))),
                    Cidr::V6 { net, .. } => IpAddr::V6(Ipv6Addr::from(net ^ u128::from(noise & 0xff))),
                }
            }),
            Just(ip("::")),
            Just(ip("::1")),
            Just(ip("255.255.255.255")),
        ]
    }

    proptest! {
        /// The trie classifies every address exactly as the engine does,
        /// and blocks exactly the blocked ranges.
        #[test]
        fn table_matches_zone_map(addr in any_ip(), far_lan in any::<bool>(), near_ix in proptest::collection::vec(0usize..15, 0..4), blocked_ix in proptest::collection::vec(0usize..15, 0..4)) {
            let pool = cidr_pool();
            let lan = if far_lan { LanMode::Far } else { LanMode::Near };
            let near: Vec<Cidr> = near_ix.iter().map(|&i| pool[i]).collect();
            let blocked: BTreeSet<Cidr> = blocked_ix.iter().map(|&i| pool[i]).collect();
            let t = dest_table(lan, &near, &blocked);
            let flags = lookup(&t, addr);
            prop_assert_eq!(flags & NEAR != 0, ZoneMap::new(lan, near.clone()).classify(addr) == Zone::Near, "near: {} in {:?}", addr, t);
            prop_assert_eq!(flags & BLOCKED != 0, blocked.iter().any(|c| c.contains(addr)), "blocked: {}", addr);
            let local = match crate::net::normalize(addr) {
                IpAddr::V4(a) => a.octets()[0] == 127 || a.octets()[0] == 0,
                IpAddr::V6(a) => a.is_loopback() || a.is_unspecified(),
            };
            prop_assert_eq!(flags & LOOPBACK != 0, local, "loopback: {}", addr);
        }
    }

    fn proc(tgid: Pid, ppid: Pid, cgroup: &str, exe: &str) -> Proc {
        Proc { tgid, ppid, cgroup: cgroup.into(), exe: Some(exe.into()), name: exe.rsplit('/').next().unwrap().into(), ..Default::default() }
    }

    /// The escapes the security review found: leaving a silenced unit's
    /// cgroup, exec after that, and losing an airlocked parent.
    #[test]
    fn escapes_keep_their_rules() {
        let mut r = RuleSet::default();
        r.apply(&Op::Silence { id: id("unit:evil.service"), until: None, lan: false, until_restart: false }).unwrap();
        r.apply(&Op::Silence { id: id("path:/usr/bin/curl"), until: None, lan: false, until_restart: false }).unwrap();
        r.apply(&Op::Airlock { id: id("path:/usr/bin/ollama"), on: true }).unwrap();
        let mut slots = Slots::default();
        let value = |p: &Proc, slots: &mut Slots| plan_owners(&r, slots, std::slice::from_ref(p), &[], 0).0.tgids.get(&p.tgid).copied().unwrap_or(0);

        // A unit's process moves itself into a session scope: still silenced.
        let a = proc(10, 1, "/system.slice/evil.service", "/usr/bin/evil");
        let mut moved = Proc { cgroup: "/user.slice/user-0.slice/session-1.scope".into(), ..a.clone() };
        let to = service_of(&moved);
        carry(&a, &service_of(&a), &mut moved, &to);
        let evil = slots.slot(&id("unit:evil.service"));
        assert_eq!(value(&moved, &mut slots), evil);
        // ... and then execs curl's neighbour: a unit identity survives exec.
        let mut execd = Proc { exe: Some("/usr/bin/wget".into()), name: "wget".into(), ..moved.clone() };
        let to = service_of(&execd);
        carry(&moved, &service_of(&moved), &mut execd, &to);
        assert_eq!(value(&execd, &mut slots), evil);
        assert!(execd.lineage.ruled(&r).next().is_some(), "and it may not change rules");

        // A silenced program that moves into an app scope: still silenced.
        let c = proc(20, 1, "/user.slice/user-1000.slice/session-2.scope", "/usr/bin/curl");
        let mut scoped = Proc { cgroup: "/user.slice/user-1000.slice/user@1000.service/app.slice/app-gnome-x-9.scope".into(), ..c.clone() };
        let to = service_of(&scoped);
        carry(&c, &service_of(&c), &mut scoped, &to);
        assert_ne!(service_of(&scoped), id("path:/usr/bin/curl"));
        assert_eq!(value(&scoped, &mut slots), slots.slot(&id("path:/usr/bin/curl")));
        // A path identity is the program: after exec it is grouped again
        // (as on macOS), but it is still known as started by curl.
        let mut after = Proc { exe: Some("/usr/bin/git".into()), name: "git".into(), cgroup: c.cgroup.clone(), ..c.clone() };
        let to = service_of(&after);
        carry(&c, &service_of(&c), &mut after, &to);
        assert_eq!(value(&after, &mut slots), 0);
        assert!(after.lineage.ruled(&r).next().is_some());

        // An airlocked runtime's grandchild whose parent exited (reparented
        // to init) is still airlocked.
        let o = proc(30, 1, "/user.slice/user-1000.slice/session-2.scope", "/usr/bin/ollama");
        let child = forked(&o, &service_of(&o), 31);
        let mut grandchild = forked(&child, &service_of(&child), 32);
        grandchild.ppid = 1;
        let mut tool = Proc { exe: Some("/usr/bin/python3".into()), name: "python3".into(), ..grandchild.clone() };
        let to = service_of(&tool);
        carry(&grandchild, &service_of(&grandchild), &mut tool, &to);
        assert_eq!(value(&tool, &mut slots), slots.slot(&id("path:/usr/bin/ollama")));
    }

    #[test]
    fn services_match_the_engine() {
        assert_eq!(service_of(&proc(10, 1, "/system.slice/nginx.service", "/usr/sbin/nginx")), id("unit:nginx.service"));
        assert_eq!(
            service_of(&proc(11, 1, "/user.slice/user-1000.slice/user@1000.service/app.slice/app-gnome-firefox-4242.scope", "/usr/lib/firefox/firefox")),
            id("unit:firefox")
        );
        assert_eq!(
            service_of(&proc(12, 1, "/user.slice/user-1000.slice/user@1000.service/app.slice/app-flatpak-org.mozilla.firefox-77.scope", "/app/firefox")),
            id("flatpak:org.mozilla.firefox")
        );
        // A terminal session: grouped by executable.
        assert_eq!(service_of(&proc(13, 1, "/user.slice/user-1000.slice/session-3.scope", "/usr/bin/curl")), id("path:/usr/bin/curl"));
        assert_eq!(cgroup_service("/system.slice/nginx.service"), Some(id("unit:nginx.service")));
        assert_eq!(cgroup_service("/user.slice/user-1000.slice/session-3.scope"), None);
        assert_eq!(cgroup_service("/user.slice/user-1000.slice/user@1000.service/app.slice/app-gnome-firefox-99.scope"), Some(id("unit:firefox")));
    }

    #[test]
    fn owners() {
        let mut r = RuleSet::default();
        r.apply(&Op::Silence { id: id("path:/usr/bin/curl"), until: None, lan: true, until_restart: false }).unwrap();
        r.apply(&Op::Silence { id: id("unit:nginx.service"), until: Some(10_000), lan: false, until_restart: false }).unwrap();
        r.apply(&Op::Airlock { id: id("path:/usr/bin/ollama"), on: true }).unwrap();
        let session = "/user.slice/user-1000.slice/session-3.scope";
        let procs = vec![
            proc(100, 1, session, "/usr/bin/bash"),
            proc(101, 100, session, "/usr/bin/curl"),
            proc(200, 1, "/system.slice/nginx.service", "/usr/sbin/nginx"),
            proc(201, 200, "/system.slice/nginx.service", "/usr/sbin/nginx"),
            proc(300, 100, session, "/usr/bin/ollama"),
            // Started by the airlocked runtime: its own service, airlocked through it.
            proc(301, 300, session, "/usr/bin/python3"),
            proc(302, 301, session, "/usr/bin/git"),
            // Same executable elsewhere: not airlocked.
            proc(400, 100, session, "/usr/bin/python3"),
        ];
        let cgroups = vec![(5000, "/system.slice/nginx.service".to_string()), (5001, session.to_string()), (5002, "/system.slice/sshd.service".to_string())];
        let mut slots = Slots::default();
        let (o, services) = plan_owners(&r, &mut slots, &procs, &cgroups, 1000);
        let curl = slots.slot(&id("path:/usr/bin/curl"));
        let nginx = slots.slot(&id("unit:nginx.service"));
        let ollama = slots.slot(&id("path:/usr/bin/ollama"));
        assert_eq!(o.tgids, BTreeMap::from([(101, curl | LAN), (200, nginx), (201, nginx), (300, ollama), (301, ollama), (302, ollama)]));
        assert_eq!(o.cgroups, BTreeMap::from([(5000, nginx)]), "only cgroups that name a service");
        assert_eq!(services[&301], id("path:/usr/bin/python3"));
        // Slots are stable across plans; expiry empties the plan.
        let (later, _) = plan_owners(&r, &mut slots, &procs, &cgroups, 20_000);
        assert_eq!(later.tgids.get(&101), Some(&(curl | LAN)));
        assert!(!later.tgids.contains_key(&200) && later.cgroups.is_empty(), "nginx's silence expired");
        assert_eq!(slots.id(curl), Some(&id("path:/usr/bin/curl")));
        assert_eq!(slots.id(0), None);
        // No identity rules: nothing to track.
        assert_eq!(plan_owners(&RuleSet::default(), &mut slots, &procs, &cgroups, 0).0, Owners::default());
    }

    fn sock(inode: u64, cookie: u64, state: u8, remote: &str) -> Sock {
        Sock { cookie, inode, protocol: 6, family: 2, state, local: "10.0.0.2:40000".parse().unwrap(), remote: remote.parse().unwrap() }
    }

    #[test]
    fn memory_matches_rules_added_later_and_fails_closed() {
        let target = id("unit:evil.service");
        let mut m = Memory::default();
        // A long walk through services, the target among them, then more.
        for i in 0..40 {
            m.remember(&id(&format!("unit:junk{i}.service")));
        }
        m.remember(&target);
        for i in 40..60 {
            m.remember(&id(&format!("unit:junk{i}.service")));
        }
        assert!(!m.ids.contains(&target), "kept by hash only");
        assert!(m.has(&target), "and still matched");
        assert!(!m.has(&id("unit:other.service")));
        assert!(!m.lossy());
        // A rule added afterwards applies.
        let mut r = RuleSet::default();
        r.apply(&Op::Silence { id: target.clone(), until: None, lan: false, until_restart: false }).unwrap();
        let mut slots = Slots::default();
        let v = owner_value(&r, &mut slots, &id("path:/usr/bin/x"), &m, &Memory::default(), &[], 0);
        assert_eq!(v, slots.slot(&target));
        assert_eq!(m.ruled(&r).collect::<Vec<_>>(), vec![&target]);
        // Past the bound: saturated, matches every rule, and says so.
        for i in 0..400 {
            m.remember(&id(&format!("unit:more{i}.service")));
        }
        assert!(m.lossy() && m.has(&id("unit:anything.service")));
        // Exec drops path identities, by name and by hash.
        let mut p = Memory::default();
        for i in 0..20 {
            p.remember(&id(&format!("path:/bin/p{i}")));
        }
        p.remember(&target);
        p.drop_paths();
        assert!(!p.has(&id("path:/bin/p19")) && !p.has(&id("path:/bin/p0")) && p.has(&target));
    }

    #[test]
    fn sockets() {
        let blocked: BTreeSet<Cidr> = ["198.51.100.0/24".parse().unwrap()].into();
        let t = dest_table(LanMode::Near, &[], &blocked);
        let tgids = BTreeMap::from([(7, 3), (8, 4 | LAN)]);
        let owner_of = HashMap::from([(1, 7), (2, 7), (3, 7), (4, 8), (5, 9), (6, 7), (9, 7)]);
        let socks = vec![
            sock(1, 11, 1, "93.184.216.34:443"), // far, silenced: destroy
            sock(2, 12, 1, "192.168.1.5:22"),    // near: keep
            sock(3, 13, 10, "0.0.0.0:0"),        // listener: keep (its connections are cut)
            sock(4, 14, 1, "192.168.1.5:22"),    // near, silenced with lan: destroy
            sock(5, 15, 1, "198.51.100.7:443"),  // blocked, no rule: destroy
            sock(6, 16, 6, "93.184.216.34:443"), // time-wait: nothing to destroy
            sock(9, 0, 1, "127.0.0.1:631"),      // loopback, no cookie
        ];
        let (cookies, destroy) = plan_sockets(&tgids, &owner_of, &socks, &t);
        assert_eq!(cookies, BTreeMap::from([(11, 3), (12, 3), (13, 3), (14, 4 | LAN), (16, 3)]));
        assert_eq!(destroy.iter().map(|s| s.inode).collect::<Vec<_>>(), vec![1, 4, 5]);
    }

    #[test]
    fn attempts_by_service() {
        let mut slots = Slots::default();
        let curl = slots.slot(&id("path:/usr/bin/curl"));
        let rec = |slot, tgid, remote: &str| AttemptRecord { slot, tgid, protocol: 6, remote: remote.parse().unwrap() };
        let services = HashMap::from([(7, id("path:/usr/bin/curl")), (9, id("path:/usr/bin/git"))]);
        let got = attempts(
            &[
                (rec(curl, 7, "93.184.216.34:443"), 2),
                (rec(curl, 7, "93.184.216.35:443"), 1),
                // Gone already: named by the rule.
                (rec(curl, 8, "93.184.216.34:443"), 1),
                // A blocked destination: named by its own service.
                (rec(0, 9, "198.51.100.7:443"), 4),
                // Neither: dropped.
                (rec(0, 10, "198.51.100.7:443"), 1),
            ],
            &slots,
            &services,
        );
        let counts: Vec<(String, Option<Pid>, u32)> = got.iter().map(|b| (b.service.to_string(), b.pid, b.count)).collect();
        assert_eq!(
            counts,
            vec![("path:/usr/bin/curl".into(), Some(7), 3), ("path:/usr/bin/curl".into(), Some(8), 1), ("path:/usr/bin/git".into(), Some(9), 4)]
        );
    }
}
