//! The kernel side of silencing (§10.3): keeps the eBPF guard's maps equal
//! to the plan for the current rules, follows new processes (the proc
//! connector's fork and exec events) and new cgroups (inotify on cgroupfs)
//! between full syncs, and closes refused sockets (`SOCK_DESTROY`).
//!
//! The known gap: a new process or cgroup is tagged once its event has been
//! read. Until then the cgroup map covers units that already had a
//! cgroup; a flow opened in between is cut by the next sync.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};

use super::plan::{self, Proc, Slots, Sock};
use super::{Enforce, Requester, RuleSet};
use crate::collector::ebpf::{Guard, GuardMap};
use crate::collector::linux::Diag;
use crate::collector::linux_parse::{self as lp, ProcEvent};
use crate::collector::probe;
use crate::model::{Millis, Pid, ServiceId};
use crate::snapshot::BlockedAttempt;

const CGROUP_ROOT: &str = "/sys/fs/cgroup";
/// Everything is read again this often, whatever the events said.
const RESCAN: Duration = Duration::from_secs(10);
const MAX_CGROUPS: usize = 50_000;
const MAX_WATCHES: usize = 16_384;

fn log(msg: &str) {
    eprintln!("farfieldd: {msg}");
}

/// A process as last read; `start` tells a reused pid apart.
#[derive(Clone)]
struct Known {
    start: u64,
    proc_: Proc,
    service: ServiceId,
}

/// What the guard's maps hold, so only differences are written.
#[derive(Default)]
struct Written {
    tgids: BTreeMap<u32, u32>,
    cgroups: BTreeMap<u64, u32>,
    cookies: BTreeMap<u64, u32>,
    dests: BTreeMap<[u8; 20], u32>,
    any_blocked: Option<bool>,
}

#[derive(Debug, Clone, PartialEq)]
enum Destroy {
    Untried,
    Works,
    Unsupported(String),
}

/// The most sockets one sync closes (see [`Inner::destroy_all`]).
const MAX_DESTROY_PER_SYNC: usize = 256;

struct Inner {
    guard: Guard,
    rules: RuleSet,
    slots: Slots,
    known: HashMap<Pid, Known>,
    /// cgroup id → path (as `/proc/<pid>/cgroup` writes it)
    cgroups: HashMap<u64, String>,
    /// inotify watch → cgroup path
    watches: HashMap<i32, String>,
    inotify: Option<OwnedFd>,
    written: Written,
    diag: Option<Diag>,
    destroy: Destroy,
    /// Where the next sync starts closing sockets, so a capped batch
    /// rotates instead of retrying the same ones.
    destroy_from: usize,
    /// Why there are no process events, if there aren't.
    no_events: Option<String>,
    /// Last successfully planned cookie map per (family, protocol). A failed
    /// sock_diag dump must not wipe the guard's socket map (M8).
    last_family: HashMap<(u8, u8), BTreeMap<u64, u32>>,
    /// Why sock_diag cannot currently enumerate sockets (M8).
    diag_problem: Option<String>,
    last_rescan: Option<Instant>,
    /// Events were lost (a full buffer): read everything at the next sync.
    lost: bool,
}

/// Silencing through the eBPF guard. Cheap to share: the state is behind
/// one lock, taken by the daemon's requests and the event thread.
pub struct LinuxEnforcer {
    inner: Arc<Mutex<Inner>>,
}

impl LinuxEnforcer {
    pub fn new(guard: Guard) -> Self {
        let (proc_fd, no_events) = match proc_connector() {
            Ok(fd) => (Some(fd), None),
            Err(e) => (None, Some(format!("{e:#}"))),
        };
        if let Some(why) = &no_events {
            log(&format!("no process events ({why}): new processes of silenced services are matched within a second"));
        }
        // SAFETY: plain syscall; the fd is owned on success.
        let ino = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
        // SAFETY: a fresh fd the kernel just returned.
        let inotify = (ino >= 0).then(|| unsafe { OwnedFd::from_raw_fd(ino) });
        let ino_raw = inotify.as_ref().map(|f| f.as_raw_fd());
        let inner = Arc::new(Mutex::new(Inner {
            guard,
            rules: RuleSet::default(),
            slots: Slots::default(),
            known: HashMap::new(),
            cgroups: HashMap::new(),
            watches: HashMap::new(),
            inotify,
            written: Written::default(),
            diag: Diag::open().ok(),
            destroy: Destroy::Untried,
            destroy_from: 0,
            no_events,
            last_family: HashMap::new(),
            diag_problem: None,
            last_rescan: None,
            lost: false,
        }));
        if proc_fd.is_some() || ino_raw.is_some() {
            let shared = inner.clone();
            let spawned = std::thread::Builder::new().name("farfieldd-events".into()).spawn(move || events(shared, proc_fd, ino_raw));
            if let Err(e) = spawned {
                log(&format!("no event thread: {e}"));
            }
        }
        LinuxEnforcer { inner }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl Enforce for LinuxEnforcer {
    fn sync(&mut self, rules: &RuleSet, now: Millis) -> Result<()> {
        self.lock().sync(rules, now)
    }

    fn attempts(&mut self) -> Vec<BlockedAttempt> {
        let g = self.lock();
        let records = g.guard.take_attempts();
        if records.is_empty() {
            return Vec::new();
        }
        let mut services: HashMap<Pid, ServiceId> = HashMap::new();
        for (r, _) in &records {
            let svc = g.known.get(&r.tgid).map(|k| k.service.clone()).or_else(|| read_proc(r.tgid).map(|(_, p)| plan::service_of(&p)));
            if let Some(s) = svc {
                services.insert(r.tgid, s);
            }
        }
        plan::attempts(&records, &g.slots, &services)
    }

    fn requester(&mut self, pid: Option<i32>) -> Requester {
        let Some((start, first)) = pid.and_then(|p| u32::try_from(p).ok()).filter(|&p| p > 0).and_then(read_proc) else { return Requester::Unknown };
        // What farfieldd remembers of it counts too: the services it
        // left, and those of ancestors it has lost (a double fork).
        let first = self.lock().remembered(start, first);
        let unvouched = first.held.lossy() || first.lineage.lossy();
        let mut ids = vec![plan::service_of(&first)];
        {
            let g = self.lock();
            ids.extend(first.held.ruled(&g.rules).chain(first.lineage.ruled(&g.rules)).cloned());
        }
        ids.extend(first.held.ids.iter().chain(&first.lineage.ids).cloned());
        let mut cur = first;
        for _ in 0..64 {
            if cur.ppid <= 1 || cur.ppid == cur.tgid {
                break;
            }
            match read_proc(cur.ppid) {
                Some((_, p)) => {
                    ids.push(plan::service_of(&p));
                    cur = p;
                }
                None => break,
            }
        }
        if unvouched {
            Requester::Unvouched(ids)
        } else {
            Requester::Known(ids)
        }
    }

    fn status(&self) -> String {
        let g = self.lock();
        let mut caveats: Vec<String> = Vec::new();
        if !g.guard.cgroup_at_connect {
            caveats.push("units are matched by process only (no cgroup in connect hooks on this kernel)".into());
        }
        if let Some(why) = &g.no_events {
            caveats.push(format!("new processes are matched within a second (no process events: {why})"));
        }
        if let Some(why) = &g.diag_problem {
            caveats.push(why.clone());
        }
        if let Destroy::Unsupported(why) = &g.destroy {
            caveats.push(format!("open connections are cut, but apps notice only when they time out ({why})"));
        }
        if let Some(why) = &g.guard.create_problem {
            caveats.push(format!("silenced programs can still open raw and ICMP sockets ({why})"));
        }
        if caveats.is_empty() {
            "silencing (eBPF)".into()
        } else {
            format!("silencing (eBPF; {})", caveats.join("; "))
        }
    }
}

impl Inner {
    fn sync(&mut self, rules: &RuleSet, now: Millis) -> Result<()> {
        self.rules = rules.clone();
        let identity = rules.has_identity_rules();
        let any = identity || !rules.blocked.is_empty();
        let full = self.lost || self.last_rescan.is_none_or(|t| t.elapsed() >= RESCAN);
        if identity {
            self.scan_procs(full);
        }
        if identity && (full || self.cgroups.is_empty()) {
            self.scan_cgroups();
        }
        let procs: Vec<Proc> = if identity { self.known.values().map(|k| k.proc_.clone()).collect() } else { Vec::new() };
        let cgroups: Vec<(u64, String)> = self.cgroups.iter().map(|(i, p)| (*i, p.clone())).collect();
        let (owners, _) = plan::plan_owners(rules, &mut self.slots, &procs, &cgroups, now);
        let table = plan::dest_table(rules.lan, &rules.near, &rules.blocked);
        let (cookies, destroy) = if any {
            self.sockets(&owners.tgids, &table)
        } else {
            // Nothing to enforce: forget the per-family fallback so a later
            // dump failure cannot resurrect sockets from an older rule set.
            self.last_family.clear();
            self.diag_problem = None;
            (BTreeMap::new(), Vec::new())
        };

        // Destinations first, then owners: a new owner never meets an
        // empty trie.
        let dests: BTreeMap<[u8; 20], u32> = table.iter().map(|e| (e.key(), e.flags)).collect();
        let mut first: Option<anyhow::Error> = None;
        let mut note = |r: Result<()>| {
            if let Err(e) = r {
                first.get_or_insert(e);
            }
        };
        note(write_map(&self.guard.dests, &mut self.written.dests, &dests, |k| k.to_vec()));
        let blocked = !rules.blocked.is_empty();
        if self.written.any_blocked != Some(blocked) {
            note(self.guard.config.set(&0u32.to_ne_bytes(), &u32::from(blocked).to_ne_bytes()).context("updating the guard's config"));
            self.written.any_blocked = Some(blocked);
        }
        note(write_map(&self.guard.tgids, &mut self.written.tgids, &owners.tgids, |k| k.to_ne_bytes().to_vec()));
        note(write_map(&self.guard.cgroups, &mut self.written.cgroups, &owners.cgroups, |k| k.to_ne_bytes().to_vec()));
        note(write_map(&self.guard.cookies, &mut self.written.cookies, &cookies, |k| k.to_ne_bytes().to_vec()));
        self.destroy_all(&destroy);
        if full && any {
            self.last_rescan = Some(Instant::now());
            self.lost = false;
        }
        match first {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    /// Reads `/proc`: every process, re-reading only new ones (or all of
    /// them when `full`).
    fn scan_procs(&mut self, full: bool) {
        let Ok(rd) = std::fs::read_dir("/proc") else { return };
        let mut seen = HashSet::new();
        for e in rd.flatten() {
            let Some(tgid) = e.file_name().to_str().and_then(|n| n.parse::<Pid>().ok()) else { continue };
            seen.insert(tgid);
            if !full {
                // NEW-5: `start` survives exec and a cgroup move emits no
                // connector event, so start alone is not enough to keep the
                // cached identity. `comm` comes free from this stat read and
                // the cgroup file is tiny: require all three to match before
                // skipping the full read_proc + observe path.
                let st = std::fs::read_to_string(format!("/proc/{tgid}/stat")).ok().and_then(|s| lp::parse_stat(&s));
                if let (Some(st), Some(k)) = (st.as_ref(), self.known.get(&tgid)) {
                    if same_identity(st, &cgroup_of(tgid), k) {
                        continue;
                    }
                }
            }
            match read_proc(tgid) {
                Some((start, p)) => self.observe(start, p),
                None => {
                    self.known.remove(&tgid);
                }
            }
        }
        self.known.retain(|t, _| seen.contains(t));
    }

    /// A process as just read, with what farfieldd remembers of it: from
    /// its earlier self (same start time), else from its parent.
    fn remembered(&self, start: u64, mut p: Proc) -> Proc {
        let service = plan::service_of(&p);
        match self.known.get(&p.tgid) {
            Some(old) if old.start == start || old.start == 0 => plan::carry(&old.proc_, &old.service, &mut p, &service),
            _ => {
                if let Some(parent) = self.known.get(&p.ppid).filter(|_| p.ppid != p.tgid) {
                    let child = plan::forked(&parent.proc_, &parent.service, p.tgid);
                    plan::carry(&child, &parent.service, &mut p, &service);
                }
            }
        }
        p
    }

    fn observe(&mut self, start: u64, p: Proc) {
        let p = self.remembered(start, p);
        let service = plan::service_of(&p);
        self.known.insert(p.tgid, Known { start, proc_: p, service });
    }

    /// Walks cgroupfs, and watches every directory for new cgroups.
    fn scan_cgroups(&mut self) {
        use std::os::unix::fs::MetadataExt;
        self.cgroups.clear();
        let root = Path::new(CGROUP_ROOT);
        let mut stack = vec![(root.to_path_buf(), 0usize)];
        while let Some((dir, depth)) = stack.pop() {
            if self.cgroups.len() >= MAX_CGROUPS {
                break;
            }
            let Ok(md) = std::fs::metadata(&dir) else { continue };
            let rel = dir.strip_prefix(root).map(|r| format!("/{}", r.to_string_lossy())).unwrap_or_else(|_| "/".into());
            self.watch(&dir, &rel);
            self.cgroups.insert(md.ino(), rel);
            if depth < 16 {
                if let Ok(rd) = std::fs::read_dir(&dir) {
                    stack.extend(rd.flatten().filter(|e| e.file_type().is_ok_and(|t| t.is_dir())).map(|e| (e.path(), depth + 1)));
                }
            }
        }
    }

    fn watch(&mut self, dir: &Path, rel: &str) {
        let Some(fd) = &self.inotify else { return };
        if self.watches.len() >= MAX_WATCHES {
            return;
        }
        let Ok(c) = std::ffi::CString::new(dir.as_os_str().as_encoded_bytes()) else { return };
        // SAFETY: a valid fd and C string.
        let wd = unsafe { libc::inotify_add_watch(fd.as_raw_fd(), c.as_ptr(), libc::IN_CREATE | libc::IN_ONLYDIR) };
        if wd >= 0 {
            self.watches.insert(wd, rel.to_string());
        }
    }

    /// Every socket (sock_diag), the owners of those that belong to
    /// processes with a rule, and the plan for both.
    fn sockets(&mut self, tgids: &BTreeMap<Pid, u32>, table: &[plan::DestEntry]) -> (BTreeMap<u64, u32>, Vec<Sock>) {
        let mut owner_of: HashMap<u64, Pid> = HashMap::new();
        for &tgid in tgids.keys() {
            let Ok(rd) = std::fs::read_dir(format!("/proc/{tgid}/fd")) else { continue };
            for fd in rd.flatten() {
                if let Some(inode) = std::fs::read_link(fd.path()).ok().and_then(|l| l.to_str().and_then(socket_inode)) {
                    owner_of.insert(inode, tgid);
                }
            }
        }

        // A preserved entry only stands while its owner slot is still in use:
        // a released rule's (or a reassigned slot's) old sockets must not be
        // kept enforced from a stale map.
        let live: std::collections::BTreeSet<u32> = tgids.values().copied().collect();
        let keep = |(&c, &v): (&u64, &u32)| live.contains(&v).then_some((c, v));
        if self.diag.is_none() {
            let preserved: BTreeMap<u64, u32> = self.last_family.values().flat_map(|m| m.iter().filter_map(keep)).collect();
            self.diag_problem = Some("sock_diag is unavailable; existing connections may not be enforced".into());
            return (preserved, Vec::new());
        }
        let diag = self.diag.as_mut().expect("checked above");

        // M8: plan each family separately. A dump that fails or hits the cap
        // keeps its last successful cookie map instead of contributing an
        // empty family that would wipe those entries from the guard.
        let mut cookies = BTreeMap::new();
        let mut destroy = Vec::new();
        let mut problem = None;
        for (family, protocol) in [(2, lp::IPPROTO_TCP), (10, lp::IPPROTO_TCP), (2, lp::IPPROTO_UDP), (10, lp::IPPROTO_UDP)] {
            match diag.dump(family, protocol) {
                Ok(entries) => {
                    let socks: Vec<Sock> = entries
                        .into_iter()
                        .map(|e| Sock { cookie: e.cookie, inode: e.inode, protocol, family: e.family, state: e.state, local: e.local, remote: e.remote })
                        .collect();
                    let (found, to_destroy) = plan::plan_sockets(tgids, &owner_of, &socks, table);
                    self.last_family.insert((family, protocol), found.clone());
                    cookies.extend(found);
                    destroy.extend(to_destroy);
                }
                Err(e) => {
                    log(&format!("sock_diag failed for family {family} protocol {protocol}: {e}; keeping its previous socket entries"));
                    problem = Some(format!("sock_diag failed for a socket family ({e}); existing connections may not be enforced"));
                    if let Some(prev) = self.last_family.get(&(family, protocol)) {
                        cookies.extend(prev.iter().filter_map(keep));
                    }
                }
            }
        }
        self.diag_problem = problem;
        (cookies, destroy)
    }

    fn destroy_all(&mut self, socks: &[Sock]) {
        if matches!(self.destroy, Destroy::Unsupported(_)) {
            return;
        }
        let Some(diag) = self.diag.as_mut() else { return };
        // Each close is a blocking netlink round-trip under the rules lock:
        // close at most a batch per sync, rotating, and let the next sync's
        // rescan take the rest (the guard drops their packets meanwhile).
        let n = socks.len().min(MAX_DESTROY_PER_SYNC);
        let from = if socks.is_empty() { 0 } else { self.destroy_from % socks.len() };
        self.destroy_from = from + n;
        for s in socks.iter().cycle().skip(from).take(n) {
            match diag.destroy(s.protocol, s.local, s.remote, s.cookie) {
                Ok(()) => self.destroy = Destroy::Works,
                Err(e) if matches!(e.raw_os_error(), Some(libc::EOPNOTSUPP) | Some(libc::EPROTONOSUPPORT)) => {
                    let why = "this kernel can't close sockets (no CONFIG_INET_DIAG_DESTROY)".to_string();
                    log(&format!("{why}: refused connections are cut, and programs notice when they time out"));
                    self.destroy = Destroy::Unsupported(why);
                    return;
                }
                // Gone already, or not ours to close: the guard still cuts it.
                Err(_) => {}
            }
        }
    }

    fn set_tgid(&mut self, tgid: Pid, value: u32) {
        if value == 0 {
            if self.written.tgids.remove(&tgid).is_some() {
                self.guard.tgids.remove(&tgid.to_ne_bytes());
            }
        } else if self.written.tgids.get(&tgid) != Some(&value) && self.guard.tgids.set(&tgid.to_ne_bytes(), &value.to_ne_bytes()).is_ok() {
            self.written.tgids.insert(tgid, value);
        }
    }

    fn ancestors_of(&self, p: &Proc) -> Vec<ServiceId> {
        let mut out = Vec::new();
        let mut ppid = p.ppid;
        let mut cur = p.tgid;
        for _ in 0..64 {
            match self.known.get(&ppid) {
                Some(k) if ppid != cur && ppid > 1 => {
                    out.push(k.service.clone());
                    cur = ppid;
                    ppid = k.proc_.ppid;
                }
                _ => break,
            }
        }
        out
    }

    fn on_proc(&mut self, ev: ProcEvent) {
        if !self.rules.has_identity_rules() {
            return;
        }
        match ev {
            // A new process runs its parent's program in its parent's
            // cgroup until it execs: same service, same rule.
            ProcEvent::Fork { parent_tgid, child_pid, child_tgid } if child_pid == child_tgid => {
                if let Some(k) = self.known.get(&parent_tgid) {
                    let proc_ = plan::forked(&k.proc_, &k.service, child_tgid);
                    // start 0: unknown, the next scan reads it.
                    let c = Known { start: 0, proc_, service: k.service.clone() };
                    self.known.insert(child_tgid, c);
                }
                if let Some(&v) = self.written.tgids.get(&parent_tgid) {
                    self.set_tgid(child_tgid, v);
                }
            }
            ProcEvent::Exec { pid, tgid } if pid == tgid => {
                let Some((start, p)) = read_proc(tgid) else { return };
                self.observe(start, p);
                let Some(k) = self.known.get(&tgid).cloned() else { return };
                let anc = if self.rules.airlocked.is_empty() { Vec::new() } else { self.ancestors_of(&k.proc_) };
                let v = plan::owner_value(&self.rules, &mut self.slots, &k.service, &k.proc_.held, &k.proc_.lineage, &anc, probe::now_ms());
                self.set_tgid(tgid, v);
            }
            ProcEvent::Exit { pid, tgid } if pid == tgid => {
                self.known.remove(&tgid);
                self.set_tgid(tgid, 0);
            }
            _ => {}
        }
    }

    fn on_inotify(&mut self, wd: i32, mask: u32, name: &str) {
        use std::os::unix::fs::MetadataExt;
        if mask & lp::IN_Q_OVERFLOW != 0 {
            if !self.lost {
                log("cgroup events were lost (too many at once): reading cgroupfs again");
            }
            self.lost = true;
            return;
        }
        if mask & lp::IN_IGNORED != 0 {
            self.watches.remove(&wd);
            return;
        }
        if mask & lp::IN_CREATE == 0 || mask & lp::IN_ISDIR == 0 || name.is_empty() || name.contains('/') {
            return;
        }
        let Some(parent) = self.watches.get(&wd).cloned() else { return };
        let rel = format!("{}/{name}", parent.trim_end_matches('/'));
        let abs = PathBuf::from(format!("{CGROUP_ROOT}{rel}"));
        let Ok(md) = std::fs::metadata(&abs) else { return };
        self.watch(&abs, &rel);
        self.cgroups.insert(md.ino(), rel.clone());
        if !self.rules.has_identity_rules() {
            return;
        }
        if let Some(svc) = plan::cgroup_service(&rel) {
            let v = plan::owner_value(&self.rules, &mut self.slots, &svc, &Default::default(), &Default::default(), &[], probe::now_ms());
            if v != 0 && self.guard.cgroups.set(&md.ino().to_ne_bytes(), &v.to_ne_bytes()).is_ok() {
                self.written.cgroups.insert(md.ino(), v);
            }
        }
    }
}

/// Makes `map` hold exactly `want`, writing only differences. `have` is
/// kept equal to what the map holds, even when a write fails.
fn write_map<K: Ord + Copy>(map: &GuardMap, have: &mut BTreeMap<K, u32>, want: &BTreeMap<K, u32>, key: impl Fn(&K) -> Vec<u8>) -> Result<()> {
    let mut first: Option<std::io::Error> = None;
    for (k, v) in want {
        if have.get(k) != Some(v) {
            match map.set(&key(k), &v.to_ne_bytes()) {
                Ok(()) => {
                    have.insert(*k, *v);
                }
                Err(e) => {
                    first.get_or_insert(e);
                }
            }
        }
    }
    let stale: Vec<K> = have.keys().filter(|k| !want.contains_key(k)).copied().collect();
    for k in stale {
        map.remove(&key(&k));
        have.remove(&k);
    }
    match first {
        Some(e) => Err(e).context("writing the guard's maps"),
        None => Ok(()),
    }
}

/// `socket:[12345]` → 12345
fn socket_inode(link: &str) -> Option<u64> {
    link.strip_prefix("socket:[")?.strip_suffix(']')?.parse().ok()
}

/// NEW-5: whether the cheap markers from this sample still describe the
/// known process. A reused pid, an exec that changes `comm`, or a cgroup
/// move all force a full re-read.
fn same_identity(st: &lp::Stat, cgroup: &str, k: &Known) -> bool {
    st.start_ticks == k.start && st.comm == k.proc_.name && cgroup == k.proc_.cgroup
}

/// The cgroup v2 path of a process, normalised as `read_proc` reads it.
fn cgroup_of(tgid: Pid) -> String {
    std::fs::read_to_string(format!("/proc/{tgid}/cgroup"))
        .ok()
        .and_then(|c| c.lines().find_map(|l| l.strip_prefix("0::").map(String::from)))
        .unwrap_or_default()
}

/// A process from `/proc`, with its start time.
fn read_proc(tgid: Pid) -> Option<(u64, Proc)> {
    let stat = lp::parse_stat(&std::fs::read_to_string(format!("/proc/{tgid}/stat")).ok()?)?;
    let cgroup = cgroup_of(tgid);
    let exe = std::fs::read_link(format!("/proc/{tgid}/exe")).ok().map(|p| match p.to_string_lossy().strip_suffix(" (deleted)") {
        Some(s) => PathBuf::from(s),
        None => p,
    });
    Some((stat.start_ticks, Proc { tgid, ppid: stat.ppid, cgroup, exe, name: stat.comm, ..Default::default() }))
}

/// A netlink socket subscribed to the proc connector's process events
/// (needs CAP_NET_ADMIN).
fn proc_connector() -> Result<OwnedFd> {
    // SAFETY: plain socket(2); the fd is owned on success.
    let fd = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, lp::NETLINK_CONNECTOR) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error()).context("opening the proc connector");
    }
    // SAFETY: a fresh, valid fd.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    // SAFETY: zeroed sockaddr_nl is valid; fields set below.
    let mut sa: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    sa.nl_family = libc::AF_NETLINK as u16;
    sa.nl_groups = lp::CN_IDX_PROC;
    // SAFETY: valid fd and address.
    if unsafe { libc::bind(fd.as_raw_fd(), &sa as *const _ as *const libc::sockaddr, std::mem::size_of::<libc::sockaddr_nl>() as u32) } != 0 {
        return Err(std::io::Error::last_os_error()).context("binding to the proc connector");
    }
    // A bigger buffer, so a burst of process starts isn't lost (best
    // effort: FORCE needs CAP_NET_ADMIN, which this needs anyway).
    let size: libc::c_int = 4 << 20;
    // SAFETY: valid fd and option buffer.
    unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVBUFFORCE,
            &size as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as u32,
        );
    }
    let msg = lp::cn_listen(std::process::id());
    let mut to: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    to.nl_family = libc::AF_NETLINK as u16;
    // SAFETY: valid buffer and address.
    let n = unsafe {
        libc::sendto(
            fd.as_raw_fd(),
            msg.as_ptr() as *const libc::c_void,
            msg.len(),
            0,
            &to as *const _ as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_nl>() as u32,
        )
    };
    if n < 0 {
        return Err(std::io::Error::last_os_error()).context("subscribing to process events (needs CAP_NET_ADMIN)");
    }
    Ok(fd)
}

/// The event thread: process events and new cgroups, applied as they come.
fn events(inner: Arc<Mutex<Inner>>, proc_fd: Option<OwnedFd>, inotify: Option<RawFd>) {
    let mut buf = vec![0u8; 256 << 10];
    let mut fds: Vec<libc::pollfd> = Vec::new();
    if let Some(f) = &proc_fd {
        fds.push(libc::pollfd { fd: f.as_raw_fd(), events: libc::POLLIN, revents: 0 });
    }
    if let Some(f) = inotify {
        fds.push(libc::pollfd { fd: f, events: libc::POLLIN, revents: 0 });
    }
    loop {
        // SAFETY: a valid array of pollfds.
        let n = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, 1000) };
        if n < 0 {
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            log("process events stopped: poll failed");
            return;
        }
        for p in fds.iter().filter(|p| p.revents & libc::POLLIN != 0) {
            let is_proc = proc_fd.as_ref().is_some_and(|f| f.as_raw_fd() == p.fd);
            // SAFETY: valid fd and buffer; non-blocking for inotify, and
            // readable (poll said so) for the proc connector.
            let got = unsafe { libc::recv(p.fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), libc::MSG_DONTWAIT) };
            let got = if got < 0 && !is_proc {
                // SAFETY: as above; inotify fds are read with read(2).
                unsafe { libc::read(p.fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) }
            } else {
                got
            };
            let mut g = inner.lock().unwrap_or_else(|e| e.into_inner());
            if got < 0 {
                if std::io::Error::last_os_error().raw_os_error() == Some(libc::ENOBUFS) && !g.lost {
                    log("process events were lost (too many at once): reading /proc and cgroupfs again");
                    g.lost = true;
                }
                continue;
            }
            let data = &buf[..got as usize];
            if is_proc {
                for ev in lp::parse_proc_events(data) {
                    g.on_proc(ev);
                }
            } else {
                for (wd, mask, name) in lp::parse_inotify(data) {
                    g.on_inotify(wd, mask, &name);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn socket_links() {
        assert_eq!(socket_inode("socket:[4242]"), Some(4242));
        assert_eq!(socket_inode("pipe:[4242]"), None);
        assert_eq!(socket_inode("socket:[x]"), None);
    }

    #[test]
    fn fast_path_detects_exec_and_cgroup_moves() {
        // NEW-5: the start time alone must not keep a stale identity.
        let st = lp::Stat { comm: "curl".into(), ppid: 1, cpu_ticks: 0, start_ticks: 42 };
        let k = Known {
            start: 42,
            proc_: Proc { tgid: 7, name: "curl".into(), cgroup: "/user.slice".into(), ..Default::default() },
            service: ServiceId::new("path", "/usr/bin/curl"),
        };
        assert!(same_identity(&st, "/user.slice", &k));
        assert!(!same_identity(&lp::Stat { comm: "payload".into(), ..st }, "/user.slice", &k), "exec changed comm");
        assert!(!same_identity(&st, "/other.slice", &k), "cgroup moved");
        assert!(!same_identity(&lp::Stat { start_ticks: 43, ..st }, "/user.slice", &k), "pid reused");
    }

    #[test]
    fn reads_this_process() {
        let (start, p) = read_proc(std::process::id()).unwrap();
        assert!(start > 0 && p.exe.is_some() && p.tgid == std::process::id());
    }
}
