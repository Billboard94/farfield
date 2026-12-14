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
    prev_gpu: HashMap<Pid, u64>,
    /// eBPF per-socket counters, when farfieldd runs with `--udp-bytes`.
    udp_counters: Option<super::ebpf::UdpCounters>,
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
            udp_counters: None,
            udp_diag_ok: None,
        })
    }

    /// Attaches the eBPF UDP byte counters (farfieldd `--udp-bytes`).
    pub fn count_udp_bytes(&mut self) -> Result<()> {
        anyhow::ensure!(self.diag.is_some(), "sock_diag is unavailable, so sockets can't be matched to counters");
        self.udp_counters = Some(super::ebpf::UdpCounters::attach()?);
        Ok(())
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
        if let (Some(d), Some(_)) = (self.diag.as_mut(), &self.udp_counters) {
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
        if let Some(k) = self.known.get_mut(&(pid, start)) {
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
        let tcp = self.tcp(&mut warnings);
        let udp = self.udp(&mut warnings);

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
            let bytes = match &self.udp_counters {
                Some(c) if *cookie != 0 => Some(c.get(*cookie).unwrap_or((0, 0))),
                _ => None,
            };
            let remote: Option<SocketAddr> = (!e.remote.ip().is_unspecified() && e.remote.port() != 0).then_some(e.remote);
            let proto = if remote.is_some_and(|r| r.port() == 443) { Proto::Quic } else { Proto::Udp };
            sockets.push(SocketRecord {
                pid,
                proto,
                local: e.local,
                remote,
                state: SockState::Stateless,
                state_text: String::new(),
                bytes_in: bytes.map(|b| b.0),
                bytes_out: bytes.map(|b| b.1),
                key: Some(e.inode),
            });
        }

        let mut stats: HashMap<Pid, (lp::Stat, Option<u32>)> = HashMap::new();
        for &pid in &pids {
            let Ok(text) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else { continue };
            let Some(st) = lp::parse_stat(&text) else { continue };
            let uid = std::fs::read_to_string(format!("/proc/{pid}/status")).ok().and_then(|s| lp::parse_status_uid(&s));
            stats.insert(pid, (st, uid));
        }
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
                let gpu_moving = ai.gpu_ns.is_some_and(|g| self.prev_gpu.get(&pid).is_some_and(|&p| g > p));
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
                    self.prev_gpu.insert(pid, g);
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
            });
        }

        self.known.retain(|k, _| alive.contains(k));
        self.prev_cpu.retain(|k, _| alive.contains(k));
        self.prev_gpu.retain(|p, _| stats.contains_key(p));
        self.accel_fds.retain(|p, _| stats.contains_key(p));
        self.prober.retain(&alive);

        Ok(Snapshot { at, sockets, processes, process_count: pids.len(), blocked: Vec::new(), ane_busy: None, hostnames: Vec::new(), warnings })
    }

    fn capabilities(&self) -> Capabilities {
        // SAFETY: geteuid has no preconditions.
        let root = unsafe { libc::geteuid() } == 0;
        Capabilities {
            all_users: root,
            tcp_bytes: self.diag.is_some() && !self.diag_failed,
            udp_bytes: self.udp_counters.is_some() && self.udp_diag_ok != Some(false),
            short_flows: false,
            code_identity: false,
            gpu_time: true,
            passive_dns: false,
        }
    }

    fn describe(&self) -> String {
        if self.diag.is_some() && !self.diag_failed {
            if self.udp_counters.is_some() {
                "sock_diag + /proc + eBPF UDP counters".into()
            } else {
                "sock_diag + /proc".into()
            }
        } else {
            "/proc".into()
        }
    }
}

/// The running image of `pid`, readable even when its path isn't (another
/// mount namespace, a private /tmp).
fn exe_link(pid: Pid) -> PathBuf {
    PathBuf::from(format!("/proc/{pid}/exe"))
}

/// A netlink `NETLINK_SOCK_DIAG` socket. Requests are built from typed
/// fields (SEC-3); replies are parsed defensively (SEC-5).
struct Diag {
    fd: OwnedFd,
    seq: u32,
}

impl Diag {
    fn open() -> std::io::Result<Self> {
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

    fn dump(&mut self, family: u8, protocol: u8) -> std::io::Result<Vec<DiagEntry>> {
        self.seq = self.seq.wrapping_add(1);
        let req = lp::diag_request(family, protocol, self.seq);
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
        let mut out = Vec::new();
        let mut buf = vec![0u8; 64 * 1024];
        for _ in 0..10_000 {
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
