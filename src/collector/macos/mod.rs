//! The macOS collector (§6.2): `nettop` for per-flow counters of every
//! user's sockets, libproc for processes, Security.framework for identity,
//! IORegistry for GPU/ANE clients. No privileges needed.

pub mod bundles;
pub mod codesign;
pub mod iokit;
pub mod libproc;

use std::collections::{HashMap, HashSet};
use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};

use super::nettop::{self, NettopSample};
use super::probe::{self, AiProber};
use super::{Collector, Depth};
use crate::ai::catalogue::Catalogue;
use crate::model::{CodeIdentity, Millis, Pid};
use crate::paths::Paths;
use crate::snapshot::{AiProbe, Capabilities, GroupHint, ProcessRecord, Snapshot};

const NETTOP: &str = "/usr/bin/nettop";
const NETTOP_ARGS: [&str; 5] = ["-x", "-n", "-J", "state,bytes_in,bytes_out", "-L"];
/// Executables are re-checked for replacement (D2) this often.
const REPLACED_CHECK: Duration = Duration::from_secs(10);
/// CPU share of one core that makes a process worth a model scan.
const CPU_SCAN_SHARE: f64 = 0.5;

pub struct MacCollector {
    depth: Depth,
    interval: Duration,
    stream: Option<Stream>,
    last_seq: u64,
    last_net: NettopSample,
    last_at: Millis,
    ids: codesign::IdentityCache,
    bundles: bundles::BundleCache,
    launchd: bundles::LaunchdIndex,
    prober: AiProber,
    catalogue: Catalogue,
    known: HashMap<(Pid, Millis), Known>,
    prev_cpu: HashMap<(Pid, Millis), (u64, Instant)>,
    prev_gpu: HashMap<Pid, u64>,
}

/// What does not change while a process runs, computed once.
#[derive(Clone)]
struct Known {
    exe: Option<PathBuf>,
    group: GroupHint,
    identity: CodeIdentity,
    fingerprint: Option<String>,
    os_component: bool,
    catalogue: bool,
    replaced: bool,
    replaced_checked: Option<Instant>,
}

impl MacCollector {
    pub fn new(depth: Depth, interval_ms: u64, paths: &Paths, catalogue: &Catalogue) -> Result<Self> {
        anyhow::ensure!(std::path::Path::new(NETTOP).exists(), "{NETTOP} not found");
        let home = std::env::var_os("HOME").map(PathBuf::from);
        let stream = match depth {
            Depth::Full => Some(Stream::start(interval_ms)?),
            Depth::Quick => None,
        };
        Ok(MacCollector {
            depth,
            interval: Duration::from_millis(interval_ms),
            stream,
            last_seq: 0,
            last_net: NettopSample::default(),
            last_at: 0,
            ids: Default::default(),
            bundles: Default::default(),
            launchd: bundles::LaunchdIndex::new(home.as_deref()),
            prober: AiProber::new(catalogue, paths),
            catalogue: catalogue.clone(),
            known: HashMap::new(),
            prev_cpu: HashMap::new(),
            prev_gpu: HashMap::new(),
        })
    }

    /// The next network sample and when it was taken. Streaming mode is
    /// paced by nettop: this waits for its next sample (at most a little
    /// over one interval, longer for the first).
    fn network(&mut self, warnings: &mut Vec<String>) -> (Millis, NettopSample) {
        match &self.stream {
            None => match run_once() {
                Ok(s) => (probe::now_ms(), s),
                Err(e) => {
                    warnings.push(format!("nettop: {e:#}"));
                    (probe::now_ms(), NettopSample::default())
                }
            },
            Some(st) => {
                let wait = if self.last_seq == 0 { self.interval * 2 + Duration::from_secs(2) } else { self.interval + Duration::from_millis(500) };
                match st.next_after(self.last_seq, wait) {
                    Some((seq, at, s)) => {
                        self.last_seq = seq;
                        self.last_at = at;
                        self.last_net = s;
                    }
                    None => {
                        warnings.push(st.error().unwrap_or_else(|| "nettop is late; reusing the previous sample".into()));
                        self.last_at = probe::now_ms();
                    }
                }
                (self.last_at, self.last_net.clone())
            }
        }
    }

    fn known(&mut self, pid: Pid, start: Millis, name: &str) -> Known {
        if let Some(k) = self.known.get(&(pid, start)) {
            return k.clone();
        }
        let exe = libproc::exe_path(pid);
        let mut group = GroupHint::default();
        let (identity, fingerprint, platform) = self.identity(pid, exe.as_deref());
        if let Some(exe) = &exe {
            if let Some(b) = bundles::outer_bundle(exe) {
                let info = self.bundles.get(&b);
                group.bundle = Some(b);
                group.bundle_name = info.name;
                // Only an id the bundle's own signer vouches for, and only
                // when that signer also signed the running code.
                group.bundle_id = info.signer.filter(|s| s.vouches_for(&identity)).map(|s| s.id);
            } else if self.depth == Depth::Full {
                // Labels only set the kind (daemon/agent); the quick path
                // skips the plist scan to stay fast.
                if let Some(job) = self.launchd.lookup(exe) {
                    group.launchd_label = Some(job.label);
                    group.launchd_daemon = job.daemon;
                }
            }
        }
        let exe_name = exe.as_deref().and_then(|e| e.file_name()).map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| name.to_string());
        let catalogue = AiProber::catalogue_match(&self.catalogue, &exe_name, group.bundle_id.as_deref(), None);
        let k = Known { exe, group, identity, fingerprint, os_component: platform, catalogue, replaced: false, replaced_checked: None };
        self.known.insert((pid, start), k.clone());
        k
    }

    /// Code identity from the kernel's view of the running code (csops):
    /// fast, and works for every user's processes. Security.framework reads
    /// the file on disk only when the kernel has nothing to say.
    fn identity(&mut self, pid: Pid, exe: Option<&std::path::Path>) -> (CodeIdentity, Option<String>, bool) {
        let Some(flags) = libproc::cs_status(pid) else {
            return match exe {
                Some(e) => {
                    let st = self.ids.get(e);
                    let platform = matches!(st.identity, CodeIdentity::Signed { platform: true, .. });
                    (st.identity, st.fingerprint, platform)
                }
                None => (CodeIdentity::Unknown, None, false),
            };
        };
        let platform = flags & libproc::CS_PLATFORM_BINARY != 0;
        let ident = libproc::cs_identity(pid);
        let cdhash = libproc::cs_cdhash(pid);
        match ident {
            None => match exe {
                // No signature in the kernel's view: check the file.
                Some(e) => {
                    let st = self.ids.get(e);
                    (st.identity, st.fingerprint.or(cdhash), false)
                }
                None => (CodeIdentity::Unknown, cdhash, false),
            },
            Some(_) if flags & libproc::CS_VALID == 0 => (CodeIdentity::Invalid, cdhash, false),
            Some(ident) if flags & (libproc::CS_ADHOC | libproc::CS_LINKER_SIGNED) != 0 && !platform => {
                (CodeIdentity::AdHoc { ident: Some(ident) }, cdhash, false)
            }
            Some(ident) => {
                let team = libproc::cs_team(pid);
                let fp = if platform { Some("apple".to_string()) } else { team.clone().or(cdhash) };
                (CodeIdentity::Signed { team, ident, platform }, fp, platform)
            }
        }
    }

    /// D2: the file on disk is gone, or was rewritten after the process
    /// started and no longer matches the running code.
    fn check_replaced(&mut self, pid: Pid, start: Millis) -> bool {
        let Some(k) = self.known.get_mut(&(pid, start)) else { return false };
        if k.replaced_checked.is_some_and(|t| t.elapsed() < REPLACED_CHECK) {
            return k.replaced;
        }
        k.replaced_checked = Some(Instant::now());
        let Some(exe) = &k.exe else { return false };
        k.replaced = match std::fs::metadata(exe) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
            Err(_) => false,
            Ok(md) => {
                let mtime = md.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_millis() as Millis);
                // Only a file rewritten after launch can be "replaced"; this
                // also keeps Rosetta (different slice cdhash) from tripping it.
                let rewritten = mtime.is_some_and(|m| m > start + 1000);
                rewritten && {
                    let disk = codesign::static_identity(exe).cdhash;
                    let running = libproc::cs_cdhash(pid);
                    matches!((disk, running), (Some(d), Some(r)) if d != r)
                }
            }
        };
        k.replaced
    }
}

impl Collector for MacCollector {
    fn sample(&mut self) -> Result<Snapshot> {
        let mut warnings = Vec::new();
        let (at, net) = self.network(&mut warnings);
        let pids = libproc::list_pids();
        let full = self.depth == Depth::Full;
        let accel = if full { iokit::accel_clients() } else { Default::default() };

        let with_sockets: HashSet<Pid> = net.sockets.iter().map(|s| s.pid).collect();
        let mut processes = Vec::with_capacity(pids.len());
        let mut alive = HashSet::new();
        let mut infos: HashMap<Pid, libproc::BsdInfo> = HashMap::new();
        for &pid in &pids {
            if let Some(b) = libproc::bsd_info(pid) {
                infos.insert(pid, b);
            }
        }
        // Quick mode records processes with sockets and their ancestors only.
        let wanted: HashSet<Pid> = if full {
            infos.keys().copied().collect()
        } else {
            let mut w = HashSet::new();
            for &p in &with_sockets {
                let mut cur = p;
                while cur > 1 && w.insert(cur) {
                    cur = infos.get(&cur).map(|b| b.ppid).unwrap_or(0);
                }
            }
            w
        };

        for (&pid, b) in infos.iter().filter(|(p, _)| wanted.contains(p)) {
            alive.insert((pid, b.start));
            let k = self.known(pid, b.start, &b.name);
            let exe_replaced = self.check_replaced(pid, b.start);
            let cpu_ns = libproc::cpu_ns(pid);
            let mut ai = AiProbe::default();
            if full {
                ai.gpu_ns = accel.gpu.get(&pid).copied();
                ai.gpu_client = ai.gpu_ns.is_some();
                ai.ane_client = accel.ane.contains(&pid);
                let gpu_moving = ai.gpu_ns.is_some_and(|g| self.prev_gpu.get(&pid).is_some_and(|&p| g > p));
                let cpu_busy = cpu_ns.is_some_and(|c| {
                    self.prev_cpu.get(&(pid, b.start)).is_some_and(|&(p, t)| {
                        let wall = t.elapsed().as_nanos().max(1) as f64;
                        c.saturating_sub(p) as f64 / wall >= CPU_SCAN_SHARE
                    })
                });
                let candidate = k.catalogue || gpu_moving || ai.ane_client || cpu_busy;
                if candidate {
                    let files = match self.prober.cached(pid, b.start) {
                        Some(f) => f.to_vec(),
                        None => {
                            let mut paths = libproc::mapped_paths(pid);
                            paths.extend(libproc::open_file_paths(pid));
                            let f = probe::filter_models(paths);
                            self.prober.store(pid, b.start, f.clone());
                            f
                        }
                    };
                    ai.models = self.prober.model_names(&files);
                    ai.model_files = files;
                } else if let Some(f) = self.prober.last(pid, b.start) {
                    // Keep reporting what we last saw; it is refreshed when
                    // the process becomes a candidate again.
                    ai.model_files = f.to_vec();
                    ai.models = self.prober.model_names(&ai.model_files);
                }
                if let Some(g) = ai.gpu_ns {
                    self.prev_gpu.insert(pid, g);
                }
                if let Some(c) = cpu_ns {
                    self.prev_cpu.insert((pid, b.start), (c, Instant::now()));
                }
            }
            processes.push(ProcessRecord {
                pid,
                ppid: b.ppid,
                name: b.name.clone(),
                exe: k.exe.clone(),
                uid: Some(b.uid),
                start: b.start,
                cpu_ns,
                group: k.group.clone(),
                identity: k.identity.clone(),
                fingerprint: k.fingerprint.clone(),
                exe_replaced,
                os_component: k.os_component,
                ai,
                service_hint: None,
            });
        }
        // Sockets whose process vanished between nettop and our walk, or
        // whose process info is unreadable, keep a minimal record so their
        // bytes are still counted and attributed by name.
        let mut unreadable = 0;
        for s in &net.sockets {
            if processes.iter().any(|r: &ProcessRecord| r.pid == s.pid) {
                continue;
            }
            let name = net
                .processes
                .iter()
                .find(|p| p.pid == s.pid)
                .map(|p| p.name.clone())
                .or_else(|| libproc::name(s.pid))
                .map(|n| crate::format::clean_name(&n))
                .unwrap_or_else(|| format!("pid {}", s.pid));
            if infos.contains_key(&s.pid) || libproc::exists(s.pid) {
                unreadable += 1;
            }
            processes.push(ProcessRecord { pid: s.pid, name, start: 0, ..Default::default() });
        }
        if unreadable > 0 {
            warnings.push(format!("{unreadable} process(es) with network sockets could not be inspected; they are shown by name only."));
        }

        self.known.retain(|k, _| alive.contains(k));
        self.prev_cpu.retain(|k, _| alive.contains(k));
        self.prev_gpu.retain(|p, _| infos.contains_key(p));
        self.prober.retain(&alive);
        if net.skipped > 0 {
            warnings.push(format!("nettop: skipped {} unrecognised lines", net.skipped));
        }

        Ok(Snapshot {
            at,
            sockets: net.sockets,
            processes,
            process_count: pids.len(),
            blocked: Vec::new(),
            ane_busy: None,
            hostnames: Vec::new(),
            every_flow: false,
            warnings,
        })
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities { all_users: true, tcp_bytes: true, udp_bytes: true, short_flows: false, code_identity: true, gpu_time: true, passive_dns: false }
    }

    fn describe(&self) -> String {
        "nettop + libproc + Security.framework + IORegistry".into()
    }

    fn paced(&self) -> bool {
        self.stream.is_some()
    }
}

fn nettop_command(samples: &str, delay_s: u64) -> Command {
    let mut c = Command::new(NETTOP);
    c.args(NETTOP_ARGS).arg(samples);
    if samples == "0" {
        c.arg("-s").arg(delay_s.to_string());
    }
    c.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null()).env_clear();
    c
}

/// One synchronous sample (`status --short`): ~15 ms.
fn run_once() -> Result<NettopSample> {
    let mut child = nettop_command("1", 1).spawn().context("starting nettop")?;
    let mut out = String::new();
    let stdout = child.stdout.take().context("nettop stdout")?;
    let deadline = Instant::now() + Duration::from_secs(3);
    let reader = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = std::io::Read::read_to_string(&mut BufReader::new(stdout).take(16 << 20), &mut s);
        s
    });
    loop {
        if child.try_wait()?.is_some() {
            break;
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            let _ = child.wait();
            anyhow::bail!("nettop timed out");
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    out.push_str(&reader.join().unwrap_or_default());
    Ok(nettop::parse_sample(&out))
}

use std::io::Read as _;

struct Shared {
    seq: u64,
    at: Millis,
    sample: NettopSample,
    error: Option<String>,
    stop: bool,
}

/// nettop prints a sample as one burst of lines; a pause this long ends it.
const BURST_GAP: Duration = Duration::from_millis(80);

/// A long-running `nettop -L 0`, restarted if it dies.
struct Stream {
    shared: Arc<(Mutex<Shared>, Condvar)>,
    child: Arc<Mutex<Option<Child>>>,
}

impl Stream {
    fn start(interval_ms: u64) -> Result<Self> {
        let delay = interval_ms.div_ceil(1000).max(1);
        let shared = Arc::new((Mutex::new(Shared { seq: 0, at: 0, sample: NettopSample::default(), error: None, stop: false }), Condvar::new()));
        let child: Arc<Mutex<Option<Child>>> = Arc::new(Mutex::new(None));
        let (sh, ch) = (shared.clone(), child.clone());
        std::thread::Builder::new().name("nettop".into()).spawn(move || {
            let mut backoff = Duration::from_millis(500);
            loop {
                if sh.0.lock().map(|s| s.stop).unwrap_or(true) {
                    return;
                }
                let started = Instant::now();
                match spawn_on_pty(delay) {
                    Ok((c, out)) => {
                        if let Ok(mut g) = ch.lock() {
                            *g = Some(c);
                        }
                        pump(out, &sh);
                        if let Ok(mut g) = ch.lock() {
                            if let Some(mut c) = g.take() {
                                let _ = c.kill();
                                let _ = c.wait();
                            }
                        }
                        if let Ok(mut s) = sh.0.lock() {
                            if s.stop {
                                return;
                            }
                            s.error = Some("nettop exited; restarting".into());
                        }
                    }
                    Err(e) => {
                        if let Ok(mut s) = sh.0.lock() {
                            s.error = Some(format!("cannot start nettop: {e}"));
                        }
                    }
                }
                if started.elapsed() > Duration::from_secs(30) {
                    backoff = Duration::from_millis(500);
                }
                std::thread::sleep(backoff);
                backoff = (backoff * 2).min(Duration::from_secs(10));
            }
        })?;
        Ok(Stream { shared, child })
    }

    /// The first sample newer than `seq`, waiting at most `wait`.
    fn next_after(&self, seq: u64, wait: Duration) -> Option<(u64, Millis, NettopSample)> {
        let (m, cv) = &*self.shared;
        let g = m.lock().ok()?;
        let (g, _) = cv.wait_timeout_while(g, wait, |s| s.seq <= seq && !s.stop).ok()?;
        (g.seq > seq).then(|| (g.seq, g.at, g.sample.clone()))
    }

    fn error(&self) -> Option<String> {
        self.shared.0.lock().ok().and_then(|s| s.error.clone())
    }
}

/// Starts `nettop -L 0` with its stdout on a pseudo-terminal. Through a pipe
/// nettop block-buffers its output and samples arrive seconds late; on a
/// terminal it writes each line as it goes.
fn spawn_on_pty(delay_s: u64) -> Result<(Child, std::fs::File)> {
    use std::os::fd::{FromRawFd, OwnedFd};
    let (mut master, mut slave) = (-1, -1);
    // SAFETY: openpty writes two descriptors; termios and winsize may be NULL.
    let r = unsafe { libc::openpty(&mut master, &mut slave, std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut()) };
    anyhow::ensure!(r == 0, "openpty: {}", std::io::Error::last_os_error());
    // SAFETY: both descriptors were just created and are owned here.
    let (master, slave) = unsafe { (OwnedFd::from_raw_fd(master), OwnedFd::from_raw_fd(slave)) };
    // Raw mode: no echo, no CR/LF translation.
    // SAFETY: valid fd and termios buffer.
    unsafe {
        use std::os::fd::AsRawFd;
        let mut t: libc::termios = std::mem::zeroed();
        if libc::tcgetattr(slave.as_raw_fd(), &mut t) == 0 {
            libc::cfmakeraw(&mut t);
            libc::tcsetattr(slave.as_raw_fd(), libc::TCSANOW, &t);
        }
        libc::fcntl(master.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC);
    }
    let mut cmd = nettop_command("0", delay_s);
    cmd.stdout(Stdio::from(slave));
    let child = cmd.spawn().context("starting nettop")?;
    // `cmd` (holding our copy of the slave) is dropped here, so reading the
    // master ends with EIO once nettop exits.
    drop(cmd);
    Ok((child, std::fs::File::from(master)))
}

/// Reads nettop's output; a sample is complete at the next header or when
/// the output pauses (so it is published without waiting a whole interval).
fn pump(out: std::fs::File, sh: &Arc<(Mutex<Shared>, Condvar)>) {
    let (tx, rx) = crossbeam_channel::bounded::<String>(4096);
    let reader = std::thread::Builder::new().name("nettop-read".into()).spawn(move || {
        for line in BufReader::new(out).lines() {
            let Ok(line) = line else { break };
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    if reader.is_err() {
        return;
    }
    let publish = |text: &str| {
        let parsed = nettop::parse_sample(text);
        let (m, cv) = &**sh;
        if let Ok(mut s) = m.lock() {
            s.seq += 1;
            s.at = probe::now_ms();
            s.sample = parsed;
            s.error = None;
        }
        cv.notify_all();
    };
    let mut buf = String::new();
    loop {
        match rx.recv_timeout(BURST_GAP) {
            Ok(line) => {
                if nettop::is_header(&line) && !buf.is_empty() {
                    publish(&buf);
                    buf.clear();
                }
                if (buf.is_empty() && !nettop::is_header(&line)) || buf.len() > 16 << 20 {
                    // Lines before the first header, or a runaway sample.
                    continue;
                }
                buf.push_str(&line);
                buf.push('\n');
            }
            Err(crossbeam_channel::RecvTimeoutError::Timeout) => {
                if !buf.is_empty() {
                    publish(&buf);
                    buf.clear();
                }
                if sh.0.lock().map(|s| s.stop).unwrap_or(true) {
                    return;
                }
            }
            Err(crossbeam_channel::RecvTimeoutError::Disconnected) => {
                if !buf.is_empty() {
                    publish(&buf);
                }
                return;
            }
        }
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        if let Ok(mut s) = self.shared.0.lock() {
            s.stop = true;
        }
        self.shared.1.notify_all();
        if let Ok(mut g) = self.child.lock() {
            if let Some(mut c) = g.take() {
                let _ = c.kill();
                let _ = c.wait();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn live_quick_sample() {
        let paths = Paths::for_root(tempfile::tempdir().unwrap().path());
        let mut c = MacCollector::new(Depth::Quick, 1000, &paths, &Catalogue::shipped()).unwrap();
        let s = c.sample().unwrap();
        assert!(s.process_count > 10);
        // Every socket's process is either recorded or was gone already.
        for sock in &s.sockets {
            assert!(s.processes.iter().any(|p| p.pid == sock.pid), "pid {} missing", sock.pid);
        }
    }

    #[test]
    #[ignore = "takes a few seconds; run with --ignored on a Mac"]
    fn live_full_samples() {
        let paths = Paths::for_root(tempfile::tempdir().unwrap().path());
        let mut c = MacCollector::new(Depth::Full, 1000, &paths, &Catalogue::shipped()).unwrap();
        let t = Instant::now();
        let a = c.sample().unwrap();
        eprintln!("first full sample: {:?}, {} processes, {} sockets", t.elapsed(), a.processes.len(), a.sockets.len());
        let t = Instant::now();
        let b = c.sample().unwrap();
        eprintln!("second full sample: {:?}, {} sockets, warnings {:?}", t.elapsed(), b.sockets.len(), b.warnings);
        assert!(!a.sockets.is_empty() && !b.sockets.is_empty());
        // Processing cost alone, without waiting for nettop.
        let cpu0 = libproc::cpu_ns(std::process::id()).unwrap();
        for _ in 0..5 {
            c.sample().unwrap();
        }
        let cpu = libproc::cpu_ns(std::process::id()).unwrap() - cpu0;
        eprintln!("cpu per sample: {:.1} ms", cpu as f64 / 5e6);
        assert!(b.processes.iter().any(|p| p.ai.gpu_client), "WindowServer at least holds a GPU client");
    }
}
