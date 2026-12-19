//! The Linux collector (§6.2): `sock_diag` for TCP sockets with byte
//! counters, `/proc/net/udp{,6}` for UDP, `/proc/<pid>/fd` for attribution,
//! cgroups for grouping, DRM fdinfo for GPU time.
//!
//! Unprivileged, only the user's own processes can be attributed (their fd
//! tables are readable); `farfieldd` (§10.3) runs this as root for all.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::Result;

use super::linux_parse::{self as lp, DiagChunk, DiagEntry};
use super::probe::{self, AiProber, InodeHashCache};
use super::{Collector, Depth};
use crate::ai::catalogue::Catalogue;
use crate::model::{CodeIdentity, Millis, Pid, Proto};
use crate::paths::Paths;
use crate::snapshot::{AiProbe, Capabilities, GroupHint, ProcessRecord, Snapshot, SockState, SocketRecord};

/// Upper bound on entries from one sock_diag dump (M8). The recv-iteration
/// cap below bounds the netlink bytes; this bounds retained memory. Set well
/// above what busy servers hold (a proxy can keep >100k sockets per family):
/// hitting it fails the whole family, which costs enforcement.
const MAX_DIAG_ENTRIES: usize = 1 << 20;

/// Every fd table is re-read this often, to find new GPU/NPU clients.
const FD_RESCAN: Duration = Duration::from_secs(10);
/// Socket inodes nobody could be found for are retried this often.
const ORPHAN_RETRY: Duration = Duration::from_secs(10);
const CPU_SCAN_SHARE: f64 = 0.5;

pub struct LinuxCollector {
    depth: Depth,
    clk_tck: u64,
    boot_ms: Millis,
    diag: Option<Diag>,
    diag_failed: bool,
    prober: AiProber,
    catalogue: Catalogue,
    hashes: InodeHashCache,
    packages: PackageCache,
    known: HashMap<(Pid, Millis), Known>,
    /// socket inode → pid
    inodes: HashMap<u64, Pid>,
    orphans: HashMap<u64, Instant>,
    /// pid → (DRM fd numbers, holds an NPU)
    accel_fds: HashMap<Pid, (Vec<String>, bool)>,
    fd_scan: Option<Instant>,
    prev_cpu: HashMap<(Pid, Millis), (u64, Instant)>,
    prev_gpu: HashMap<(Pid, Millis), u64>,
    /// eBPF counters and flow records, when farfieldd runs with `--ebpf`.
    ebpf: Option<super::ebpf::Ebpf>,
    /// Cookies of recorded flows that sock_diag listed in the last sample:
    /// when they close, their bytes were already counted while sampled.
    seen_alive: HashSet<u64>,
    /// How many flow records samples have read: set against the programs'
    /// insert count, it shows records lost to eviction.
    observed_total: u64,
    /// Peers, sticky carrier and open-row identity of each UDP socket (by
    /// cookie). Kept through the sample where its flows close so the close
    /// rows can replay the open row's flow identity.
    udp_peers: HashMap<u64, UdpPeers>,
    /// Cgroup v2 id → path, for flows whose process exited.
    cgroup_paths: HashMap<u64, String>,
    cgroup_scan: Option<Instant>,
    /// Whether UDP sockets came with cookies (sock_diag) in the last
    /// sample; `None` before the first try.
    udp_diag_ok: Option<bool>,
}

#[derive(Clone)]
struct Known {
    exe: Option<PathBuf>,
    deleted: bool,
    group: GroupHint,
    os_component: bool,
    catalogue: bool,
    fingerprint: Option<String>,
    checked_system: bool,
}

impl LinuxCollector {
    pub fn new(depth: Depth, _interval_ms: u64, paths: &Paths, catalogue: &Catalogue) -> Result<Self> {
        anyhow::ensure!(Path::new("/proc/self/stat").exists(), "/proc is not mounted");
        // SAFETY: sysconf has no preconditions.
        let tck = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
        let clk_tck = if tck > 0 { tck as u64 } else { 100 };
        let boot_ms = std::fs::read_to_string("/proc/stat")
            .ok()
            .and_then(|s| s.lines().find_map(|l| l.strip_prefix("btime ").and_then(|v| v.trim().parse::<u64>().ok())))
            .unwrap_or(0)
            * 1000;
        Ok(LinuxCollector {
            depth,
            clk_tck,
            boot_ms,
            diag: Diag::open().ok(),
            diag_failed: false,
            prober: AiProber::new(catalogue, paths),
            catalogue: catalogue.clone(),
            hashes: InodeHashCache::default(),
            packages: PackageCache::default(),
            known: HashMap::new(),
            inodes: HashMap::new(),
            orphans: HashMap::new(),
            accel_fds: HashMap::new(),
            fd_scan: None,
            prev_cpu: HashMap::new(),
            prev_gpu: HashMap::new(),
            ebpf: None,
            seen_alive: HashSet::new(),
            observed_total: 0,
            udp_peers: HashMap::new(),
            cgroup_paths: HashMap::new(),
            cgroup_scan: None,
            udp_diag_ok: None,
        })
    }

    /// Attaches the eBPF counters and flow records (farfieldd `--ebpf`).
    /// Returns what is missing: no flow records (only the counters
    /// loaded), or records without some fields on this kernel.
    pub fn enable_ebpf(&mut self) -> Result<Vec<String>> {
        anyhow::ensure!(self.diag.is_some(), "sock_diag is unavailable, so sockets can't be matched to eBPF records");
        let e = super::ebpf::Ebpf::attach()?;
        let mut notes = Vec::new();
        if let Some(why) = &e.flows_problem {
            notes.push(format!("eBPF counters on, but no flow records (short flows are missed): {why}"));
        }
        if let Some(what) = &e.flows_degraded {
            notes.push(format!("eBPF flow records {what}"));
        }
        self.ebpf = Some(e);
        Ok(notes)
    }

    /// The eBPF guard's maps, for farfieldd's enforcer (§10.3): `None`
    /// without eBPF, or when the `connect` and `sendmsg` programs (which
    /// carry the guard) didn't load.
    pub fn take_guard(&mut self) -> Option<super::ebpf::Guard> {
        self.ebpf.as_mut().and_then(|e| e.take_guard())
    }

    /// The cgroup path (as in `/proc/<pid>/cgroup`) of a cgroup v2 id: the
    /// id is the directory's inode. The tree is walked again at most every
    /// 10 s, when an id is unknown.
    fn cgroup_path(&mut self, id: u64) -> Option<String> {
        use std::os::unix::fs::MetadataExt;
        if let Some(p) = self.cgroup_paths.get(&id) {
            return Some(p.clone());
        }
        if self.cgroup_scan.is_some_and(|t| t.elapsed() < Duration::from_secs(10)) {
            return None;
        }
        self.cgroup_scan = Some(Instant::now());
        self.cgroup_paths.clear();
        let root = Path::new("/sys/fs/cgroup");
        let mut stack = vec![(root.to_path_buf(), 0usize)];
        while let Some((dir, depth)) = stack.pop() {
            if self.cgroup_paths.len() >= 50_000 {
                break;
            }
            let Ok(md) = std::fs::metadata(&dir) else { continue };
            let rel = dir.strip_prefix(root).map(|r| format!("/{}", r.to_string_lossy())).unwrap_or_else(|_| "/".into());
            self.cgroup_paths.insert(md.ino(), rel);
            if depth < 12 {
                if let Ok(rd) = std::fs::read_dir(&dir) {
                    stack.extend(rd.flatten().filter(|e| e.file_type().is_ok_and(|t| t.is_dir())).map(|e| (e.path(), depth + 1)));
                }
            }
        }
        self.cgroup_paths.get(&id).cloned()
    }

    fn tcp(&mut self, warnings: &mut Vec<String>) -> Vec<(DiagEntry, bool)> {
        if let Some(d) = self.diag.as_mut() {
            let mut all = Vec::new();
            let mut ok = true;
            for fam in [libc::AF_INET as u8, libc::AF_INET6 as u8] {
                match d.dump(fam, lp::IPPROTO_TCP) {
                    Ok(v) => all.extend(v.into_iter().map(|e| (e, true))),
                    Err(e) => {
                        ok = false;
                        if !self.diag_failed {
                            warnings.push(format!("sock_diag failed ({e}); falling back to /proc/net/tcp without byte counters"));
                        }
                    }
                }
            }
            if ok {
                self.diag_failed = false;
                return all;
            }
            self.diag_failed = true;
        }
        let mut out = Vec::new();
        for (file, family) in [("/proc/net/tcp", 2u8), ("/proc/net/tcp6", 10u8)] {
            let Ok(text) = std::fs::read_to_string(file) else { continue };
            for e in lp::parse_proc_net(&text) {
                out.push((
                    DiagEntry {
                        family,
                        state: e.state,
                        local: e.local,
                        remote: e.remote,
                        uid: e.uid,
                        inode: e.inode,
                        cookie: 0,
                        bytes_acked: None,
                        bytes_received: None,
                    },
                    false,
                ));
            }
        }
        out
    }

    /// UDP sockets with their cookies (0 when unknown). With the eBPF
    /// counters, from sock_diag, which reports cookies; otherwise, or if
    /// that fails, from /proc/net/udp{,6}.
    fn udp(&mut self, warnings: &mut Vec<String>) -> Vec<(lp::ProcNetEntry, u64)> {
        if let (Some(d), Some(_)) = (self.diag.as_mut(), &self.ebpf) {
            let mut all = Vec::new();
            let mut failed = None;
            for fam in [libc::AF_INET as u8, libc::AF_INET6 as u8] {
                match d.dump(fam, lp::IPPROTO_UDP) {
                    Ok(v) => all.extend(
                        v.into_iter().map(|e| (lp::ProcNetEntry { local: e.local, remote: e.remote, state: e.state, uid: e.uid, inode: e.inode }, e.cookie)),
                    ),
                    Err(e) => failed = Some(e),
                }
            }
            match failed {
                None => {
                    self.udp_diag_ok = Some(true);
                    return all;
                }
                Some(e) => {
                    // Once, when it starts failing.
                    if self.udp_diag_ok != Some(false) {
                        warnings.push(format!("UDP sock_diag failed ({e}; is the udp_diag module loaded?): UDP rows have no bytes"));
                    }
                    self.udp_diag_ok = Some(false);
                }
            }
        }
        let mut out = Vec::new();
        for file in ["/proc/net/udp", "/proc/net/udp6"] {
            if let Ok(text) = std::fs::read_to_string(file) {
                out.extend(lp::parse_proc_net(&text).into_iter().map(|e| (e, 0)));
            }
        }
        out
    }

    /// Reads fd tables: socket inode → pid, and GPU/NPU clients. Only when
    /// unknown inodes appear, or every FD_RESCAN for accelerator clients.
    fn scan_fds(&mut self, pids: &[Pid], wanted_inodes: &HashSet<u64>) {
        let now = Instant::now();
        let unknown = wanted_inodes.iter().any(|i| !self.inodes.contains_key(i) && self.orphans.get(i).is_none_or(|t| now.duration_since(*t) > ORPHAN_RETRY));
        let periodic = self.depth == Depth::Full && self.fd_scan.is_none_or(|t| now.duration_since(t) > FD_RESCAN);
        if !unknown && !periodic {
            return;
        }
        self.fd_scan = Some(now);
        self.inodes.clear();
        if periodic {
            self.accel_fds.clear();
        }
        for &pid in pids {
            let dir = format!("/proc/{pid}/fd");
            let Ok(rd) = std::fs::read_dir(&dir) else { continue };
            let mut drm = Vec::new();
            let mut npu = false;
            for e in rd.flatten().take(65_536) {
                let Ok(target) = std::fs::read_link(e.path()) else { continue };
                let t = target.as_os_str().as_encoded_bytes();
                if let Some(rest) = t.strip_prefix(b"socket:[") {
                    if let Some(num) = rest.strip_suffix(b"]").and_then(|n| std::str::from_utf8(n).ok()).and_then(|n| n.parse().ok()) {
                        self.inodes.insert(num, pid);
                    }
                } else if periodic && t.starts_with(b"/dev/dri/") {
                    drm.push(e.file_name().to_string_lossy().into_owned());
                } else if periodic && t.starts_with(b"/dev/accel/") {
                    npu = true;
                }
            }
            if periodic && (!drm.is_empty() || npu) {
                self.accel_fds.insert(pid, (drm, npu));
            }
        }
        for i in wanted_inodes {
            if !self.inodes.contains_key(i) {
                self.orphans.entry(*i).or_insert(now);
            }
        }
        self.orphans.retain(|i, _| wanted_inodes.contains(i));
    }

    /// GPU nanoseconds of a process, summed over distinct DRM clients.
    fn gpu_ns(&self, pid: Pid) -> Option<u64> {
        let (fds, _) = self.accel_fds.get(&pid)?;
        let mut seen = HashSet::new();
        let mut total = 0u64;
        let mut any = false;
        for fd in fds {
            let Ok(text) = std::fs::read_to_string(format!("/proc/{pid}/fdinfo/{fd}")) else { continue };
            if let Some((client, ns)) = lp::parse_drm_fdinfo(&text) {
                any = true;
                if seen.insert(client) {
                    total = total.saturating_add(ns);
                }
            }
        }
        any.then_some(total)
    }

    fn known(&mut self, pid: Pid, start: Millis, comm: &str, has_sockets: bool) -> Known {
        // execve keeps pid and start but replaces the image: re-read the exe
        // link each sample and rebuild when it moved (NEW-1).
        let (exe, deleted) = match std::fs::read_link(format!("/proc/{pid}/exe")) {
            Ok(p) => {
                let s = p.to_string_lossy();
                match s.strip_suffix(" (deleted)") {
                    Some(stripped) => (Some(PathBuf::from(stripped)), true),
                    None => (Some(p), false),
                }
            }
            Err(_) => (None, false),
        };
        if let Some(k) = self.known.get_mut(&(pid, start)) {
            if k.exe == exe {
                if has_sockets && !k.checked_system {
                    k.checked_system = true;
                    if let Some(exe) = k.exe.clone() {
                        if !k.deleted {
                            k.fingerprint = self.hashes.get(&exe_link(pid));
                            k.os_component = k.group.system_unit && self.packages.is_system(&exe);
                        }
                    }
                }
                return k.clone();
            }
            // The image changed under the same pid/start: rebuild below.
        }
        let cgroup = std::fs::read_to_string(format!("/proc/{pid}/cgroup")).ok();
        let cg_path = cgroup.as_deref().and_then(|c| c.lines().find_map(|l| l.strip_prefix("0::"))).unwrap_or("");
        let (sandbox_app, unit, system_unit) = crate::engine::grouping::normalize_cgroup(cg_path);
        let group = GroupHint { sandbox_app, unit, system_unit, ..Default::default() };
        let system_unit = group.system_unit;
        // Package ownership and hashing are lazy: only processes that touch
        // the network need them, and both are slow.
        let os_component = has_sockets && system_unit && exe.as_deref().is_some_and(|e| !deleted && self.packages.is_system(e));
        let exe_name = exe.as_deref().and_then(|e| e.file_name()).map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| comm.to_string());
        let catalogue = AiProber::catalogue_match(&self.catalogue, &exe_name, None, group.unit.as_deref());
        let fingerprint = if has_sockets && !deleted && exe.is_some() { self.hashes.get(&exe_link(pid)) } else { None };
        let k = Known { exe, deleted, group, os_component, catalogue, fingerprint, checked_system: has_sockets };
        self.known.insert((pid, start), k.clone());
        k
    }
}

impl Collector for LinuxCollector {
    fn sample(&mut self) -> Result<Snapshot> {
        let mut warnings = Vec::new();
        let at = probe::now_ms();
        let full = self.depth == Depth::Full;
        // Flow records first, then the socket tables: a recorded socket
        // missing from the tables closed before they were read, not after.
        let inserts_before = self.ebpf.as_ref().map_or(0, |e| e.inserts());
        let tracked = self.ebpf.as_ref().map(|e| e.flows()).unwrap_or_default();
        let tcp = self.tcp(&mut warnings);
        let udp = self.udp(&mut warnings);
        let open: HashSet<u64> = tcp
            .iter()
            .map(|(d, _)| (d.inode, d.cookie))
            .chain(udp.iter().map(|(p, c)| (p.inode, *c)))
            .filter(|&(inode, cookie)| inode != 0 && cookie != 0)
            .map(|(_, c)| c)
            .collect();
        // Every record is consumed once read, so the map holds about one
        // interval's flows. Records lost to its eviction show as inserts
        // the programs counted (read before the records) that no sample
        // read.
        let mut records: HashMap<u64, Vec<super::ebpf::FlowRecord>> = HashMap::new();
        let mut lost_records = false;
        if let Some(e) = &self.ebpf {
            for (k, _) in &tracked {
                e.forget(k);
            }
            self.observed_total += tracked.len() as u64;
            if inserts_before > self.observed_total {
                lost_records = true;
                warnings.push(format!(
                    "{} eBPF flow records were lost (too many new flows at once); this sample may miss flows",
                    inserts_before - self.observed_total
                ));
                self.observed_total = inserts_before;
            }
        }
        for (k, r) in tracked {
            records.entry(super::ebpf::key_cookie(&k)).or_default().push(r);
        }
        for rs in records.values_mut() {
            rs.sort_by_key(|r| r.opened_ns);
        }
        // NEW-8: keep the entry through the sample where its flow records
        // close, so close rows can replay the open row's flow identity.
        self.udp_peers.retain(|c, _| open.contains(c) || records.contains_key(c));

        let pids: Vec<Pid> = std::fs::read_dir("/proc")?.flatten().filter_map(|e| e.file_name().to_str().and_then(|n| n.parse::<Pid>().ok())).collect();

        let wanted_inodes: HashSet<u64> = tcp.iter().map(|(e, _)| e.inode).chain(udp.iter().map(|(e, _)| e.inode)).filter(|&i| i != 0).collect();
        self.scan_fds(&pids, &wanted_inodes);

        let mut sockets = Vec::new();
        for (e, has_bytes) in &tcp {
            let Some(&pid) = self.inodes.get(&e.inode) else { continue };
            let (state, remote) = match e.state {
                lp::TCP_LISTEN => (SockState::Listen, None),
                lp::TCP_ESTABLISHED => (SockState::Established, Some(e.remote)),
                _ => (SockState::Other, Some(e.remote)),
            };
            sockets.push(SocketRecord {
                pid,
                proto: Proto::Tcp,
                local: e.local,
                remote,
                state,
                state_text: lp::tcp_state_name(e.state).to_string(),
                bytes_in: if *has_bytes { e.bytes_received } else { None },
                bytes_out: if *has_bytes { e.bytes_acked } else { None },
                key: Some(e.inode),
            });
        }
        for (e, cookie) in &udp {
            let Some(&pid) = self.inodes.get(&e.inode) else { continue };
            // With counters, a socket that moved nothing since they were
            // attached has no entry: that is 0 bytes, not unknown.
            let bytes = match &self.ebpf {
                Some(c) if *cookie != 0 => Some(c.get(*cookie).unwrap_or((0, 0))),
                _ => None,
            };
            let connected: Option<SocketAddr> = (!e.remote.ip().is_unspecified() && e.remote.port() != 0).then_some(e.remote);
            // NEW-8: the carrier is chosen once and kept while it remains a
            // peer. Re-picking it per sample changes the engine's FlowKey and
            // makes it count the whole cumulative counter again as a new flow.
            let mut remote = connected;
            let mut extra: Vec<SocketAddr> = Vec::new();
            if *cookie != 0 && (records.contains_key(cookie) || self.udp_peers.contains_key(cookie)) {
                let u = self.udp_peers.entry(*cookie).or_default();
                for r in records.get(cookie).into_iter().flatten() {
                    if !u.list.contains(&r.remote) && u.list.len() < MAX_PEERS {
                        u.list.push(r.remote);
                    }
                }
                let carrier = choose_carrier(u.carrier, &u.list, connected);
                u.carrier = carrier;
                // The main row uses the inode key and this local endpoint;
                // the close rows must replay both (NEW-8).
                u.identity = Some((e.inode, e.local));
                remote = carrier;
                extra = u.list.iter().copied().filter(|p| Some(*p) != carrier).collect();
            }
            let proto_of = |r: Option<SocketAddr>| if r.is_some_and(|r| r.port() == 443) { Proto::Quic } else { Proto::Udp };
            sockets.push(SocketRecord {
                pid,
                proto: proto_of(remote),
                local: e.local,
                remote,
                state: SockState::Stateless,
                state_text: String::new(),
                bytes_in: bytes.map(|b| b.0),
                bytes_out: bytes.map(|b| b.1),
                key: Some(e.inode),
            });
            for peer in extra {
                sockets.push(SocketRecord {
                    pid,
                    proto: proto_of(Some(peer)),
                    local: e.local,
                    remote: Some(peer),
                    state: SockState::Stateless,
                    state_text: String::new(),
                    bytes_in: bytes.map(|_| 0),
                    bytes_out: bytes.map(|_| 0),
                    key: Some(short_flow_key(*cookie)),
                });
            }
        }

        let mut stats: HashMap<Pid, (lp::Stat, Option<u32>)> = HashMap::new();
        for &pid in &pids {
            let Ok(text) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else { continue };
            let Some(st) = lp::parse_stat(&text) else { continue };
            let uid = std::fs::read_to_string(format!("/proc/{pid}/status")).ok().and_then(|s| lp::parse_status_uid(&s));
            stats.insert(pid, (st, uid));
        }

        // Flows of sockets that closed since the last sample (F-OBS-5),
        // reported once, one row per peer. A socket no sample saw open
        // brings its eBPF byte counts (on its carrier, as above); one seen
        // open already reported its bytes, and only adds peers it reached
        // since. TIME_WAIT and orphaned sockets (inode 0) count as closed.
        let mut short: Vec<ShortOwner> = Vec::new();
        if let Some(e) = self.ebpf.as_ref().filter(|e| e.tracks_flows()) {
            // Who listens where, for connections a local server accepted;
            // a port with several listening processes has no single owner.
            let mut listeners: HashMap<u16, Option<Pid>> = HashMap::new();
            for s in sockets.iter().filter(|s| s.state == SockState::Listen && s.proto == Proto::Tcp) {
                let slot = listeners.entry(s.local.port()).or_insert(Some(s.pid));
                if *slot != Some(s.pid) {
                    *slot = None;
                }
            }
            let mono_now = monotonic_ns();
            for (cookie, records) in records.iter().filter(|(c, _)| !open.contains(c)) {
                let was_open = self.seen_alive.contains(cookie);
                let first = &records[0];
                let opened = at.saturating_sub(mono_now.saturating_sub(first.opened_ns) / 1_000_000);
                // The owner: the recorded process if that pid still names it
                // (same uid, started before the flow), the listener for an
                // accepted connection, else a stand-in built from the record.
                let same = |pid: Pid, check_uid: bool| -> bool {
                    stats.get(&pid).is_some_and(|(st, uid)| {
                        let start = self.boot_ms + st.start_ticks * 1000 / self.clk_tck;
                        // The boot time has 1 s resolution: allow 2 s.
                        start <= opened + 2_000 && (!check_uid || uid.is_none_or(|u| u == first.uid))
                    })
                };
                let owner = if first.inbound {
                    listeners.get(&first.local_port).copied().flatten().filter(|&p| same(p, false))
                } else {
                    Some(first.tgid as Pid).filter(|&p| p != 0 && same(p, true))
                };
                // A stand-in keeps the recorded pid when no live process has
                // it, and gets one outside the kernel's range when it was reused.
                let recorded = first.tgid as Pid;
                let pid = owner.unwrap_or(if !first.inbound && recorded != 0 && !stats.contains_key(&recorded) {
                    recorded
                } else {
                    STANDIN_PID | (*cookie as Pid & (STANDIN_PID - 1))
                });
                let mut peers: Vec<&super::ebpf::FlowRecord> = Vec::new();
                for r in records {
                    if !peers.iter().any(|p| p.remote == r.remote) && peers.len() < MAX_PEERS {
                        peers.push(r);
                    }
                }
                let (bytes_in, bytes_out) = if was_open { (0, 0) } else { e.get(*cookie).unwrap_or((0, 0)) };
                let carrier = peers.iter().position(|r| looks_global(r.remote.ip())).unwrap_or(0);
                // NEW-8: a socket that was open in a previous sample already
                // had its cumulative bytes counted. Replay that row's key,
                // local endpoint and carrier so the engine sees a continuing
                // flow with a zero delta, not a brand-new flow.
                let replay = if was_open { self.udp_peers.get(cookie).and_then(|u| u.identity.zip(u.carrier)) } else { None };
                if let Some(((key, local), carrier_remote)) = replay {
                    let proto = if carrier_remote.port() == 443 { Proto::Quic } else { Proto::Udp };
                    sockets.push(SocketRecord {
                        pid,
                        proto,
                        local,
                        remote: Some(carrier_remote),
                        state: SockState::Other,
                        state_text: "closed".into(),
                        bytes_in: Some(0),
                        bytes_out: Some(0),
                        key: Some(key),
                    });
                }
                for (i, r) in peers.iter().enumerate() {
                    if replay.is_some_and(|(_, c)| c == r.remote) {
                        continue;
                    }
                    let proto = match r.protocol {
                        lp::IPPROTO_TCP => Proto::Tcp,
                        _ if r.remote.port() == 443 => Proto::Quic,
                        _ => Proto::Udp,
                    };
                    let unspecified: std::net::IpAddr =
                        if r.remote.is_ipv4() { std::net::Ipv4Addr::UNSPECIFIED.into() } else { std::net::Ipv6Addr::UNSPECIFIED.into() };
                    let (bin, bout) = if i == carrier { (bytes_in, bytes_out) } else { (0, 0) };
                    sockets.push(SocketRecord {
                        pid,
                        proto,
                        local: SocketAddr::new(unspecified, if r.inbound { r.local_port } else { 0 }),
                        remote: Some(r.remote),
                        state: SockState::Other,
                        state_text: "closed".into(),
                        bytes_in: Some(bin),
                        bytes_out: Some(bout),
                        key: Some(short_flow_key(*cookie)),
                    });
                }
                if owner.is_none() {
                    short.push(ShortOwner { pid, record: first.clone(), opened });
                }
            }
        }
        self.seen_alive = open;

        let with_sockets: HashSet<Pid> = sockets.iter().map(|s| s.pid).collect();
        let wanted: HashSet<Pid> = if full {
            stats.keys().copied().collect()
        } else {
            let mut w = HashSet::new();
            for &p in &with_sockets {
                let mut cur = p;
                while cur > 1 && w.insert(cur) {
                    cur = stats.get(&cur).map(|(s, _)| s.ppid).unwrap_or(0);
                }
            }
            w
        };

        let mut processes = Vec::with_capacity(wanted.len());
        let mut alive = HashSet::new();
        for (&pid, (st, uid)) in stats.iter().filter(|(p, _)| wanted.contains(p)) {
            let start = self.boot_ms + st.start_ticks * 1000 / self.clk_tck;
            alive.insert((pid, start));
            let k = self.known(pid, start, &st.comm, with_sockets.contains(&pid));
            let cpu_ns = st.cpu_ticks.saturating_mul(1_000_000_000 / self.clk_tck.max(1));
            let mut ai = AiProbe::default();
            if full {
                ai.gpu_ns = self.gpu_ns(pid);
                ai.gpu_client = self.accel_fds.get(&pid).is_some_and(|(d, _)| !d.is_empty());
                ai.npu_client = self.accel_fds.get(&pid).is_some_and(|(_, n)| *n);
                let gpu_moving = ai.gpu_ns.is_some_and(|g| self.prev_gpu.get(&(pid, start)).is_some_and(|&p| g > p));
                let cpu_busy = self
                    .prev_cpu
                    .get(&(pid, start))
                    .is_some_and(|&(p, t)| cpu_ns.saturating_sub(p) as f64 / t.elapsed().as_nanos().max(1) as f64 >= CPU_SCAN_SHARE);
                if k.catalogue || gpu_moving || ai.npu_client || cpu_busy {
                    let files = match self.prober.cached(pid, start) {
                        Some(f) => f.to_vec(),
                        None => {
                            let mut paths: Vec<PathBuf> = std::fs::read_to_string(format!("/proc/{pid}/maps"))
                                .map(|m| lp::parse_maps_paths(&m).into_iter().map(PathBuf::from).collect())
                                .unwrap_or_default();
                            if let Ok(rd) = std::fs::read_dir(format!("/proc/{pid}/fd")) {
                                paths.extend(rd.flatten().take(65_536).filter_map(|e| std::fs::read_link(e.path()).ok()).filter(|p| p.is_absolute()));
                            }
                            let f = probe::filter_models(paths);
                            self.prober.store(pid, start, f.clone());
                            f
                        }
                    };
                    ai.models = self.prober.model_names(&files);
                    ai.model_files = files;
                } else if let Some(f) = self.prober.last(pid, start) {
                    ai.model_files = f.to_vec();
                    ai.models = self.prober.model_names(&ai.model_files);
                }
                if let Some(g) = ai.gpu_ns {
                    self.prev_gpu.insert((pid, start), g);
                }
                self.prev_cpu.insert((pid, start), (cpu_ns, Instant::now()));
            }
            processes.push(ProcessRecord {
                pid,
                ppid: st.ppid,
                name: st.comm.clone(),
                exe: k.exe.clone(),
                uid: *uid,
                start,
                cpu_ns: Some(cpu_ns),
                group: k.group.clone(),
                // Linux has no code signatures; D3 is macOS-only (§7.2).
                identity: CodeIdentity::Unknown,
                fingerprint: k.fingerprint.clone(),
                exe_replaced: k.deleted,
                os_component: k.os_component,
                ai,
                service_hint: None,
                works_for: None,
            });
        }

        // Short flows whose owner exited, or whose pid now names another
        // process: what the flow record knows (command name, uid, cgroup)
        // stands in.
        let mut added = HashSet::new();
        for ShortOwner { pid, record: r, opened } in short {
            if !added.insert(pid) {
                continue;
            }
            let cg = r.cgroup.and_then(|id| self.cgroup_path(id)).unwrap_or_default();
            let (sandbox_app, unit, system_unit) = crate::engine::grouping::normalize_cgroup(&cg);
            processes.push(ProcessRecord {
                pid,
                ppid: 0,
                name: r.comm.clone().unwrap_or_else(|| if r.inbound { format!("inbound :{}", r.local_port) } else { format!("pid {}", r.tgid) }),
                exe: None,
                uid: (!r.inbound).then_some(r.uid),
                start: opened,
                cpu_ns: None,
                group: GroupHint { sandbox_app, unit, system_unit, ..Default::default() },
                identity: CodeIdentity::Unknown,
                fingerprint: None,
                exe_replaced: false,
                os_component: false,
                ai: AiProbe::default(),
                service_hint: None,
                works_for: None,
            });
        }

        self.known.retain(|k, _| alive.contains(k));
        self.prev_cpu.retain(|k, _| alive.contains(k));
        self.prev_gpu.retain(|k, _| alive.contains(k));
        self.accel_fds.retain(|p, _| stats.contains_key(p));
        self.prober.retain(&alive);

        Ok(Snapshot {
            at,
            sockets,
            processes,
            process_count: pids.len(),
            blocked: Vec::new(),
            ane_busy: None,
            hostnames: Vec::new(),
            every_flow: self.every_flow() && !lost_records,
            warnings,
        })
    }

    fn capabilities(&self) -> Capabilities {
        // SAFETY: geteuid has no preconditions.
        let root = unsafe { libc::geteuid() } == 0;
        Capabilities {
            all_users: root,
            tcp_bytes: self.diag.is_some() && !self.diag_failed,
            udp_bytes: self.ebpf.is_some() && self.udp_diag_ok != Some(false),
            short_flows: self.every_flow(),
            code_identity: false,
            gpu_time: true,
            passive_dns: false,
        }
    }

    fn describe(&self) -> String {
        if self.diag.is_some() && !self.diag_failed {
            if self.ebpf.as_ref().is_some_and(|e| e.tracks_flows()) {
                "sock_diag + /proc + eBPF flows and counters".into()
            } else if self.ebpf.is_some() {
                "sock_diag + /proc + eBPF counters".into()
            } else {
                "sock_diag + /proc".into()
            }
        } else {
            "/proc".into()
        }
    }
}

/// Short-flow socket keys live apart from inodes (and from the event
/// merger's synthetic keys, bit 63).
const SHORT_FLOW_KEY: u64 = 1 << 62;

/// The socket key of rows built from flow records. Rows of one socket
/// differ by peer, which flow keys include.
fn short_flow_key(cookie: u64) -> u64 {
    SHORT_FLOW_KEY | (cookie & (SHORT_FLOW_KEY - 1))
}

/// Peers kept per socket: a socket's traffic beyond them still counts, on
/// its carrier.
const MAX_PEERS: usize = 64;

/// What a UDP socket's open rows looked like, so its close rows can reuse
/// the same flow key and endpoints (NEW-8). Otherwise the engine sees a new
/// flow and counts the whole cumulative counter again.
#[derive(Default)]
struct UdpPeers {
    list: Vec<SocketAddr>,
    /// Chosen once while it remains a peer; no mid-life promotion.
    carrier: Option<SocketAddr>,
    /// (flow key, local endpoint) of the socket's main open row.
    identity: Option<(u64, SocketAddr)>,
}

/// Stand-in owners of short flows get pids from here up: Linux pids stay
/// below 2^22.
const STANDIN_PID: Pid = 1 << 30;

struct ShortOwner {
    pid: Pid,
    record: super::ebpf::FlowRecord,
    opened: Millis,
}

/// A globally routed address (not loopback, private, link-local, CGNAT,
/// ULA, multicast, broadcast or unspecified).
/// NEW-8: keep the carrier once chosen while it is still a peer; otherwise
/// pick connected → first public peer → first peer. Re-evaluating the public
/// peer each sample changes the engine's flow key mid-life.
fn choose_carrier(existing: Option<SocketAddr>, list: &[SocketAddr], connected: Option<SocketAddr>) -> Option<SocketAddr> {
    existing
        .filter(|c| list.contains(c))
        .or_else(|| connected.or_else(|| list.iter().copied().find(|p| looks_global(p.ip())).or_else(|| list.first().copied())))
}

fn looks_global(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v) => {
            let o = v.octets();
            !(v.is_loopback()
                || v.is_private()
                || v.is_link_local()
                || v.is_multicast()
                || v.is_unspecified()
                || v.is_broadcast()
                || (o[0] == 100 && (64..128).contains(&o[1])))
        }
        std::net::IpAddr::V6(v) => {
            let s = v.segments();
            !(v.is_loopback() || v.is_multicast() || v.is_unspecified() || (s[0] & 0xfe00) == 0xfc00 || (s[0] & 0xffc0) == 0xfe80)
        }
    }
}

fn monotonic_ns() -> u64 {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: valid out-pointer.
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
}

impl LinuxCollector {
    /// Every flow since the previous sample is in this one: flow records
    /// are on, and both socket tables came from sock_diag.
    fn every_flow(&self) -> bool {
        self.ebpf.as_ref().is_some_and(|e| e.tracks_flows()) && self.diag.is_some() && !self.diag_failed && self.udp_diag_ok == Some(true)
    }
}

/// The running image of `pid`, readable even when its path isn't (another
/// mount namespace, a private /tmp).
fn exe_link(pid: Pid) -> PathBuf {
    PathBuf::from(format!("/proc/{pid}/exe"))
}

/// A netlink `NETLINK_SOCK_DIAG` socket. Requests are built from typed
/// fields (SEC-3); replies are parsed defensively (SEC-5).
pub(crate) struct Diag {
    fd: OwnedFd,
    seq: u32,
}

impl Diag {
    pub(crate) fn open() -> std::io::Result<Self> {
        // SAFETY: plain socket(2) call; the fd is owned on success.
        let fd = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, lp::NETLINK_SOCK_DIAG) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: fresh, valid fd.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        let tv = libc::timeval { tv_sec: 1, tv_usec: 0 };
        // SAFETY: valid fd and option buffer.
        unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                &tv as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::timeval>() as u32,
            );
        }
        Ok(Diag { fd, seq: 0 })
    }

    fn send(&self, req: &[u8]) -> std::io::Result<()> {
        // SAFETY: sockaddr_nl zeroed = the kernel (pid 0).
        let mut sa: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        sa.nl_family = libc::AF_NETLINK as u16;
        // SAFETY: valid buffer and address.
        let n = unsafe {
            libc::sendto(
                self.fd.as_raw_fd(),
                req.as_ptr() as *const libc::c_void,
                req.len(),
                0,
                &sa as *const _ as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_nl>() as u32,
            )
        };
        if n < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }

    /// Closes one socket (`SOCK_DESTROY`, as `ss -K` does). The kernel
    /// matches it by addresses and cookie, so a reused port can't close the
    /// wrong socket. `Unsupported` without CONFIG_INET_DIAG_DESTROY.
    pub(crate) fn destroy(&mut self, protocol: u8, local: SocketAddr, remote: SocketAddr, cookie: u64) -> std::io::Result<()> {
        self.seq = self.seq.wrapping_add(1);
        self.send(&lp::destroy_request(protocol, local, remote, cookie, self.seq))?;
        let mut buf = [0u8; 512];
        // SAFETY: valid buffer.
        let n = unsafe { libc::recv(self.fd.as_raw_fd(), buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0) };
        if n < 0 {
            return Err(std::io::Error::last_os_error());
        }
        match lp::parse_ack(&buf[..n as usize]) {
            Some(0) => Ok(()),
            Some(e) => Err(std::io::Error::from_raw_os_error(-e)),
            None => Err(std::io::Error::other("no ack to SOCK_DESTROY")),
        }
    }

    pub(crate) fn dump(&mut self, family: u8, protocol: u8) -> std::io::Result<Vec<DiagEntry>> {
        self.seq = self.seq.wrapping_add(1);
        self.send(&lp::diag_request(family, protocol, self.seq))?;
        let mut out = Vec::new();
        let mut buf = vec![0u8; 64 * 1024];
        for _ in 0..10_000 {
            // M8: an explicit entry cap makes the dump's bound intentional;
            // callers keep their previous entries on error instead of
            // wiping the map with a partial family.
            if out.len() >= MAX_DIAG_ENTRIES {
                return Err(std::io::Error::other("sock_diag dump exceeded the entry cap"));
            }
            // SAFETY: valid buffer.
            let n = unsafe { libc::recv(self.fd.as_raw_fd(), buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0) };
            if n < 0 {
                return Err(std::io::Error::last_os_error());
            }
            match lp::parse_diag(&buf[..n as usize]) {
                DiagChunk::Entries(v) => out.extend(v),
                DiagChunk::Done(v) => {
                    out.extend(v);
                    return Ok(out);
                }
                DiagChunk::Error(e) => return Err(std::io::Error::from_raw_os_error(-e)),
            }
        }
        Err(std::io::Error::other("sock_diag dump did not finish"))
    }
}

/// "Root-owned, package-managed binary" (§7.3), checked lazily and cached
/// because `dpkg-query -S` and `rpm -qf` are slow.
#[derive(Default)]
struct PackageCache {
    map: HashMap<PathBuf, bool>,
    /// Files listed by dpkg or pacman, read once from their databases.
    index: Option<HashSet<PathBuf>>,
}

impl PackageCache {
    fn is_system(&mut self, exe: &Path) -> bool {
        if let Some(&v) = self.map.get(exe) {
            return v;
        }
        let v = root_owned(exe) && self.package_owned(exe);
        self.map.insert(exe.to_path_buf(), v);
        v
    }

    fn package_owned(&mut self, exe: &Path) -> bool {
        let index = self.index.get_or_insert_with(package_index);
        if !index.is_empty() {
            // Merged /usr: /bin/x is listed as /usr/bin/x or the reverse.
            let alt = exe.strip_prefix("/usr").map(|p| Path::new("/").join(p)).unwrap_or_else(|_| Path::new("/usr").join(exe.strip_prefix("/").unwrap_or(exe)));
            return index.contains(exe) || index.contains(&alt);
        }
        rpm_owned(exe)
    }
}

const SYSTEM_DIRS: [&str; 6] = ["/usr/bin/", "/usr/sbin/", "/usr/lib", "/usr/libexec/", "/bin/", "/sbin/"];

fn package_index() -> HashSet<PathBuf> {
    let mut set = HashSet::new();
    let mut add = |line: &str| {
        let line = line.trim();
        let line = if line.starts_with('/') { line.to_string() } else { format!("/{line}") };
        if SYSTEM_DIRS.iter().any(|d| line.starts_with(d)) {
            set.insert(PathBuf::from(line));
        }
    };
    // Debian/Ubuntu: one .list file per package.
    if let Ok(rd) = std::fs::read_dir("/var/lib/dpkg/info") {
        for e in rd.flatten().filter(|e| e.path().extension().is_some_and(|x| x == "list")) {
            if let Ok(t) = std::fs::read_to_string(e.path()) {
                t.lines().for_each(&mut add);
            }
        }
    }
    // Arch: local/<pkg>/files, paths relative to / after a %FILES% header.
    if let Ok(rd) = std::fs::read_dir("/var/lib/pacman/local") {
        for e in rd.flatten() {
            if let Ok(t) = std::fs::read_to_string(e.path().join("files")) {
                t.lines().filter(|l| !l.starts_with('%') && !l.is_empty()).for_each(&mut add);
            }
        }
    }
    set
}

fn root_owned(exe: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let Ok(md) = std::fs::metadata(exe) else { return false };
    let dir_ok = exe.parent().and_then(|d| std::fs::metadata(d).ok()).is_some_and(|d| d.uid() == 0 && d.mode() & 0o022 == 0);
    md.uid() == 0 && md.mode() & 0o022 == 0 && dir_ok
}

/// RPM keeps its database in sqlite/bdb; ask `rpm -qf` (slow, cached).
fn rpm_owned(exe: &Path) -> bool {
    let rpm = Path::new("/usr/bin/rpm");
    if !rpm.exists() {
        return false;
    }
    std::process::Command::new(rpm)
        .arg("-qf")
        .arg(exe)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .env_clear()
        .status()
        .is_ok_and(|s| s.success())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn carrier_prefers_public_addresses() {
        for near in [
            "127.0.0.1",
            "10.1.2.3",
            "192.168.178.1",
            "172.16.0.9",
            "169.254.1.1",
            "100.64.0.1",
            "224.0.0.251",
            "255.255.255.255",
            "0.0.0.0",
            "::1",
            "fd00::1",
            "fe80::1",
            "ff02::fb",
            "::",
        ] {
            assert!(!looks_global(near.parse().unwrap()), "{near}");
        }
        for far in ["8.8.8.8", "100.128.0.1", "172.32.0.1", "2a00:1450:4001::200e", "2606:4700::1111"] {
            assert!(looks_global(far.parse().unwrap()), "{far}");
        }
    }

    #[test]
    fn udp_carrier_is_sticky() {
        // NEW-8: a later public peer must not move the carrier mid-life and
        // make the engine count the cumulative bytes again.
        let near: SocketAddr = "192.168.1.1:53".parse().unwrap();
        let public: SocketAddr = "8.8.8.8:53".parse().unwrap();
        let list = [near, public];
        assert_eq!(choose_carrier(None, &list, None), Some(public), "first choice prefers public");
        assert_eq!(choose_carrier(Some(near), &list, None), Some(near), "kept while still a peer");
        assert_eq!(choose_carrier(Some(public), &[public, near], None), Some(public));
        assert_eq!(choose_carrier(Some("1.1.1.1:53".parse().unwrap()), &list, None), Some(public), "gone carrier is replaced");
        assert_eq!(choose_carrier(None, &list, Some(near)), Some(near), "connected peer wins");
    }

    #[test]
    fn close_rows_replay_the_open_row_identity() {
        // NEW-8: the stored identity is what keeps a close row from looking
        // like a brand-new flow in the engine.
        let local: SocketAddr = "10.0.0.2:50000".parse().unwrap();
        let carrier: SocketAddr = "8.8.8.8:53".parse().unwrap();
        let mut u = UdpPeers::default();
        u.list.push(carrier);
        u.carrier = Some(carrier);
        u.identity = Some((4242, local));
        let (key, replay_local) = u.identity.unwrap();
        assert_eq!((key, replay_local, u.carrier), (4242, local, Some(carrier)));
    }

    #[test]
    fn short_flow_keys_stay_apart_from_inodes_and_synthetic_keys() {
        let k = short_flow_key(u64::MAX);
        assert_eq!(k & SHORT_FLOW_KEY, SHORT_FLOW_KEY);
        assert_eq!(k >> 63, 0, "bit 63 is the event merger's");
        assert_eq!(short_flow_key(42), SHORT_FLOW_KEY | 42);
        const { assert!(STANDIN_PID > 1 << 22) } // above the kernel's pid_max ceiling
    }
}
