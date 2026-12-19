//! Silencing on Linux (§10.3): farfieldd's rule set, and how it becomes
//! entries in the eBPF guard's maps ([`plan`]). Everything here is pure and
//! tested on every platform; the kernel side is `linux.rs`.
//!
//! The rule set mirrors Farfield Shield's (`shield/Sources/ShieldCore/
//! Rules.swift`): the same ops, the same file format, the same rule that a
//! silenced or airlocked process may not change the rules.

pub mod plan;

#[cfg(target_os = "linux")]
pub mod linux;

use std::collections::{BTreeMap, BTreeSet};

use crate::helper::{Op, RulesReply, SilencedRule, PROTOCOL_VERSION};
use crate::model::{Millis, ServiceId};
use crate::net::{Cidr, LanMode};
use crate::snapshot::BlockedAttempt;

/// Most silences plus airlocks farfieldd holds.
pub const MAX_RULES: usize = 4096;
/// Most blocked destinations.
pub const MAX_BLOCKED: usize = 4096;

/// True if the CIDRs' union covers a whole address family (`0.0.0.0/0` or
/// `::/0`). M10: two /1 rules tile a family, so the per-rule `prefix == 0`
/// check in `Request::validate` is not enough — the union is.
fn covers_full_space(cidrs: &[Cidr]) -> bool {
    fn spans(mut ranges: Vec<(u128, u128)>, full_end: u128) -> bool {
        ranges.sort();
        let mut merged: Vec<(u128, u128)> = Vec::new();
        for (s, e) in ranges {
            if let Some(last) = merged.last_mut() {
                if s <= last.1.saturating_add(1) {
                    last.1 = last.1.max(e);
                    continue;
                }
            }
            merged.push((s, e));
        }
        merged.iter().any(|&(s, e)| s == 0 && e == full_end)
    }
    let mut v4: Vec<(u128, u128)> = Vec::new();
    let mut v6: Vec<(u128, u128)> = Vec::new();
    for c in cidrs {
        match *c {
            Cidr::V4 { net, prefix } => {
                if prefix == 0 {
                    v4.push((0, u128::from(u32::MAX)));
                } else {
                    let host = 32 - u32::from(prefix);
                    let start = (u128::from(net) >> host) << host;
                    v4.push((start, start + (1u128 << host) - 1));
                }
            }
            Cidr::V6 { net, prefix } => {
                if prefix == 0 {
                    v6.push((0, u128::MAX));
                } else {
                    let host = 128 - u32::from(prefix);
                    let start = (net >> host) << host;
                    v6.push((start, start + (1u128 << host) - 1));
                }
            }
        }
    }
    spans(v4, u128::from(u32::MAX)) || spans(v6, u128::MAX)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Silence {
    pub until: Option<Millis>,
    /// Also the near field (`silence --lan`).
    pub lan: bool,
    /// Ends with this boot (F-ACT-1 "until restart").
    pub until_restart: bool,
}

/// Every rule farfieldd enforces.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RuleSet {
    pub silences: BTreeMap<ServiceId, Silence>,
    pub blocked: BTreeSet<Cidr>,
    pub airlocked: BTreeSet<ServiceId>,
    /// The near field, as the last `zones` op set it (§10.2).
    pub lan: LanMode,
    pub near: Vec<Cidr>,
}

impl RuleSet {
    /// Applies one rule-changing op (validated already, SEC-3). `Err` is
    /// the refusal for the ack.
    pub fn apply(&mut self, op: &Op) -> Result<(), String> {
        match op {
            Op::Silence { id, until, lan, until_restart } => {
                if !self.silences.contains_key(id) && self.silences.len() + self.airlocked.len() >= MAX_RULES {
                    return Err(format!("farfieldd holds at most {MAX_RULES} silences and airlocks"));
                }
                self.silences.insert(id.clone(), Silence { until: *until, lan: *lan, until_restart: *until_restart });
            }
            Op::Release { id } => {
                if self.silences.remove(id).is_none() {
                    return Err("not silenced".into());
                }
            }
            Op::ReleaseAll => {
                self.silences.clear();
                self.blocked.clear();
                self.airlocked.clear();
            }
            Op::BlockDest { cidr } => {
                if !self.blocked.contains(cidr) && self.blocked.len() >= MAX_BLOCKED {
                    return Err(format!("farfieldd blocks at most {MAX_BLOCKED} destinations"));
                }
                // M10: the union must not tile a whole family (two /1 rules).
                let mut all: Vec<Cidr> = self.blocked.iter().copied().collect();
                all.push(*cidr);
                if covers_full_space(&all) {
                    return Err("refusing to block the whole address space".into());
                }
                self.blocked.insert(*cidr);
            }
            Op::UnblockDest { cidr } => {
                if !self.blocked.remove(cidr) {
                    return Err("not blocked".into());
                }
            }
            Op::Airlock { id, on } => {
                if *on {
                    if !self.airlocked.contains(id) && self.silences.len() + self.airlocked.len() >= MAX_RULES {
                        return Err(format!("farfieldd holds at most {MAX_RULES} silences and airlocks"));
                    }
                    self.airlocked.insert(id.clone());
                } else {
                    self.airlocked.remove(id);
                }
            }
            Op::Zones { lan, near } => {
                // M10: a near set tiling a family makes every silence a no-op.
                if covers_full_space(near) {
                    return Err("a near network cannot cover the whole address space".into());
                }
                self.lan = *lan;
                self.near = near.clone();
            }
            Op::Hello | Op::Snapshot | Op::Subscribe | Op::Rules => return Err("not a rule change".into()),
        }
        Ok(())
    }

    /// Drops silences whose time is up. True if any was.
    pub fn expire(&mut self, now: Millis) -> bool {
        let before = self.silences.len();
        self.silences.retain(|_, s| s.until.is_none_or(|u| u > now));
        self.silences.len() != before
    }

    pub fn active_silence(&self, id: &ServiceId, now: Millis) -> Option<&Silence> {
        self.silences.get(id).filter(|s| s.until.is_none_or(|u| u > now))
    }

    /// Whether a process with these identities (its own service, then its
    /// ancestors') is silenced or airlocked. Such a process may not change
    /// the rules: a silenced program must not release itself.
    pub fn restricts(&self, ids: &[ServiceId], now: Millis) -> bool {
        ids.iter().any(|id| self.active_silence(id, now).is_some() || self.airlocked.contains(id))
    }

    /// Whether applying `op` could let through traffic that is refused now.
    pub fn loosens(&self, op: &Op) -> bool {
        match op {
            Op::Release { .. } | Op::ReleaseAll | Op::UnblockDest { .. } => true,
            Op::Airlock { on, .. } => !on,
            // Replacing a silence can shorten it or drop its `lan` scope.
            Op::Silence { id, .. } => self.silences.contains_key(id),
            // Sent on every connect; only more near field counts.
            Op::Zones { lan, near } => (*lan == LanMode::Near && self.lan == LanMode::Far) || near.iter().any(|c| !self.near.contains(c)),
            Op::BlockDest { .. } | Op::Hello | Op::Snapshot | Op::Subscribe | Op::Rules => false,
        }
    }

    /// Rules about identities, which need processes and cgroups tracked.
    pub fn has_identity_rules(&self) -> bool {
        !self.silences.is_empty() || !self.airlocked.is_empty()
    }

    pub fn reply(&self) -> RulesReply {
        RulesReply {
            v: PROTOCOL_VERSION,
            silenced: self.silences.iter().map(|(id, s)| SilencedRule { id: id.clone(), until: s.until, lan: Some(s.lan) }).collect(),
            blocked_dests: self.blocked.iter().copied().collect(),
            airlocked: self.airlocked.iter().cloned().collect(),
        }
    }

    /// The rules file: the Shield's format, so both helpers read the same.
    pub fn encode(&self, boot: &str) -> String {
        let v = serde_json::json!({
            "v": 1,
            "boot": boot,
            "silences": self.silences.iter().map(|(id, s)| serde_json::json!({
                "id": id, "until": s.until, "lan": s.lan, "until_restart": s.until_restart,
            })).collect::<Vec<_>>(),
            "blocked": self.blocked.iter().map(|c| c.to_string()).collect::<Vec<_>>(),
            "airlocked": self.airlocked,
            "lan_near": self.lan == LanMode::Near,
            "near": self.near.iter().map(|c| c.to_string()).collect::<Vec<_>>(),
        });
        serde_json::to_string_pretty(&v).unwrap_or_default()
    }

    /// Reads a rules file. Invalid entries are skipped, not fatal: a
    /// damaged file must never cost the other rules. "Until restart"
    /// silences from another boot and expired ones are dropped.
    pub fn decode(text: &str, boot: &str, now: Millis) -> RuleSet {
        let mut r = RuleSet::default();
        let Ok(d) = serde_json::from_str::<serde_json::Value>(text) else { return r };
        let same_boot = d.get("boot").and_then(|b| b.as_str()) == Some(boot);
        let strs = |k: &str| -> Vec<String> {
            d.get(k).and_then(|v| v.as_array()).map(|a| a.iter().filter_map(|s| s.as_str().map(String::from)).collect()).unwrap_or_default()
        };
        for s in d.get("silences").and_then(|v| v.as_array()).into_iter().flatten() {
            let Some(Ok(id)) = s.get("id").and_then(|v| v.as_str()).map(ServiceId::parse) else { continue };
            let until = s.get("until").and_then(|v| v.as_u64());
            let until_restart = s.get("until_restart").and_then(|v| v.as_bool()).unwrap_or(false);
            if (until_restart && !same_boot) || until.is_some_and(|u| u <= now) || r.silences.len() >= MAX_RULES {
                continue;
            }
            r.silences.insert(id, Silence { until, lan: s.get("lan").and_then(|v| v.as_bool()).unwrap_or(false), until_restart });
        }
        r.blocked = strs("blocked").iter().filter_map(|c| c.parse::<Cidr>().ok()).filter(|c| c.prefix() != 0).take(MAX_BLOCKED).collect();
        r.airlocked = strs("airlocked").iter().filter_map(|s| ServiceId::parse(s).ok()).take(MAX_RULES.saturating_sub(r.silences.len())).collect();
        r.lan = if d.get("lan_near").and_then(|v| v.as_bool()).unwrap_or(true) { LanMode::Near } else { LanMode::Far };
        r.near = strs("near").iter().filter_map(|c| c.parse::<Cidr>().ok()).filter(|c| c.prefix() != 0).take(crate::helper::MAX_NEAR_NETWORKS).collect();
        r
    }
}

/// One line for the journal per rule change (§10.2).
pub fn describe(op: &Op) -> String {
    match op {
        Op::Silence { id, until, lan, until_restart } => {
            let how = match (until, until_restart) {
                (Some(u), _) => format!("until {u}"),
                (None, true) => "until restart".into(),
                (None, false) => "always".into(),
            };
            format!("silenced {id} {how}{}", if *lan { ", near field too" } else { "" })
        }
        Op::Release { id } => format!("released {id}"),
        Op::ReleaseAll => "released everything".into(),
        Op::BlockDest { cidr } => format!("blocked {cidr}"),
        Op::UnblockDest { cidr } => format!("unblocked {cidr}"),
        Op::Airlock { id, on } => format!("airlock {} for {id}", if *on { "on" } else { "off" }),
        Op::Zones { lan, near } => format!("near field: lan {}, {} more networks", if *lan == LanMode::Near { "near" } else { "far" }, near.len()),
        Op::Hello | Op::Snapshot | Op::Subscribe | Op::Rules => "no change".into(),
    }
}

/// The process behind a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Requester {
    /// Its own service, then its ancestors' services.
    Known(Vec<ServiceId>),
    /// Its process couldn't be read (it exited, or another pid namespace).
    Unknown,
    /// Known, but farfieldd forgot part of its history (too many
    /// services): treated as known for refusals, unknown for loosening.
    Unvouched(Vec<ServiceId>),
}

/// The kernel side of silencing: farfieldd's eBPF guard on Linux, a fake in
/// tests.
pub trait Enforce: Send {
    /// Makes the kernel enforce exactly `rules`: called after every change,
    /// and every second while there are rules, which also catches what the
    /// process and cgroup events missed.
    fn sync(&mut self, rules: &RuleSet, now: Millis) -> anyhow::Result<()>;
    /// The calls refused since the last time, by service.
    fn attempts(&mut self) -> Vec<BlockedAttempt>;
    /// Who is behind a connection, from its peer pid.
    fn requester(&mut self, pid: Option<i32>) -> Requester;
    /// What silencing can do here, for `doctor` (e.g. "sockets can't be
    /// destroyed on this kernel").
    fn status(&self) -> String;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(s: &str) -> ServiceId {
        ServiceId::parse(s).unwrap()
    }

    #[test]
    fn ops_and_refusals() {
        let mut r = RuleSet::default();
        let a = id("unit:a.service");
        r.apply(&Op::Silence { id: a.clone(), until: Some(5000), lan: true, until_restart: false }).unwrap();
        r.apply(&Op::BlockDest { cidr: "203.0.113.0/24".parse().unwrap() }).unwrap();
        r.apply(&Op::Airlock { id: id("path:/usr/bin/ollama"), on: true }).unwrap();
        assert_eq!(r.apply(&Op::Release { id: id("unit:b.service") }), Err("not silenced".into()));
        assert_eq!(r.apply(&Op::UnblockDest { cidr: "198.51.100.0/24".parse().unwrap() }), Err("not blocked".into()));
        assert!(r.apply(&Op::Rules).is_err());
        let reply = r.reply();
        assert_eq!(reply.silenced, vec![crate::helper::SilencedRule { id: a.clone(), until: Some(5000), lan: Some(true) }]);
        assert_eq!(reply.blocked_dests.len(), 1);
        assert_eq!(reply.airlocked, vec![id("path:/usr/bin/ollama")]);

        // Restrictions: the silenced service, and processes it started.
        assert!(r.restricts(std::slice::from_ref(&a), 1000));
        assert!(r.restricts(&[id("path:/bin/sh"), id("path:/usr/bin/ollama")], 1000), "a child of an airlocked runtime");
        assert!(!r.restricts(&[id("path:/bin/sh")], 1000));
        assert!(!r.restricts(std::slice::from_ref(&a), 6000), "expired");

        assert!(r.loosens(&Op::Release { id: a.clone() }));
        assert!(r.loosens(&Op::Silence { id: a.clone(), until: None, lan: false, until_restart: false }), "replacing can shorten");
        assert!(!r.loosens(&Op::Silence { id: id("unit:new.service"), until: None, lan: false, until_restart: false }));
        assert!(!r.loosens(&Op::Zones { lan: LanMode::Near, near: vec![] }));
        assert!(r.loosens(&Op::Zones { lan: LanMode::Near, near: vec!["100.64.0.0/10".parse().unwrap()] }));
        assert!(r.loosens(&Op::Airlock { id: id("path:/x"), on: false }));

        assert!(r.expire(6000));
        assert!(r.silences.is_empty());
        r.apply(&Op::ReleaseAll).unwrap();
        assert!(!r.has_identity_rules() && r.blocked.is_empty());
    }

    #[test]
    fn limits() {
        let mut r = RuleSet::default();
        for i in 0..MAX_RULES {
            r.apply(&Op::Silence { id: id(&format!("unit:s{i}.service")), until: None, lan: false, until_restart: false }).unwrap();
        }
        assert!(r.apply(&Op::Silence { id: id("unit:one-more.service"), until: None, lan: false, until_restart: false }).is_err());
        assert!(r.apply(&Op::Airlock { id: id("path:/x"), on: true }).is_err());
        // Replacing an existing rule is fine.
        r.apply(&Op::Silence { id: id("unit:s0.service"), until: None, lan: true, until_restart: false }).unwrap();
    }

    #[test]
    fn file_roundtrip_boots_and_damage() {
        let mut r = RuleSet::default();
        r.apply(&Op::Silence { id: id("unit:a.service"), until: None, lan: false, until_restart: false }).unwrap();
        r.apply(&Op::Silence { id: id("path:/usr/bin/b"), until: None, lan: true, until_restart: true }).unwrap();
        r.apply(&Op::Silence { id: id("snap:c"), until: Some(9000), lan: false, until_restart: false }).unwrap();
        r.apply(&Op::BlockDest { cidr: "2001:db8::/32".parse().unwrap() }).unwrap();
        r.apply(&Op::Airlock { id: id("unit:ollama.service"), on: true }).unwrap();
        r.apply(&Op::Zones { lan: LanMode::Far, near: vec!["100.64.0.0/10".parse().unwrap()] }).unwrap();
        let text = r.encode("boot-1");
        assert_eq!(RuleSet::decode(&text, "boot-1", 1000), r);
        // Another boot: "until restart" is gone. Later: the timed one too.
        let other = RuleSet::decode(&text, "boot-2", 1000);
        assert!(!other.silences.contains_key(&id("path:/usr/bin/b")) && other.silences.len() == 2);
        assert_eq!(RuleSet::decode(&text, "boot-1", 9000).silences.len(), 2);
        // Damaged entries are skipped; a damaged file is an empty rule set.
        let bad = text.replace("unit:a.service", "bogus:x").replace("2001:db8::/32", "::/0");
        let d = RuleSet::decode(&bad, "boot-1", 1000);
        assert!(!d.silences.contains_key(&id("unit:a.service")) && d.blocked.is_empty() && d.silences.len() == 2);
        assert_eq!(RuleSet::decode("{not json", "b", 0), RuleSet::default());
    }
}
