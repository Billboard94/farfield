//! The macOS collector (§6.2): `nettop` for per-flow counters of every
//! user's sockets, libproc for processes, Security.framework for identity,
//! IORegistry for GPU/ANE clients. No privileges needed.

pub mod bundles;
pub mod codesign;
pub mod iokit;
pub mod libproc;

use std::collections::{HashMap, HashSet};
use std::io::BufReader;
use std::path::PathBuf;
use std::process::{Command, Stdio};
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
    /// When `last_net` was last successfully fetched, to cap staleness (M5).
    last_net_at: Millis,
    ids: codesign::IdentityCache,
    bundles: bundles::BundleCache,
    launchd: bundles::LaunchdIndex,
    prober: AiProber,
    catalogue: Catalogue,
    known: HashMap<(Pid, Millis), Known>,
    prev_cpu: HashMap<(Pid, Millis), (u64, Instant)>,
    prev_gpu: HashMap<(Pid, Millis), u64>,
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
    /// For an OS XPC service, the process macOS holds responsible for it.
    responsible: Option<Pid>,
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
            last_net_at: 0,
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
    /// paced by the sampler thread: this waits for its next sample (at most a little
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
                        self.last_net_at = at;
                    }
                    None => {
                        let now = probe::now_ms();
                        // A stream error must not recycle stale network data
                        // forever: past ~30 s emit an empty sample instead (M5).
                        if now.saturating_sub(self.last_net_at) > 30_000 {
                            warnings.push("nettop is stale; dropping the previous sample".into());
                            self.last_at = now;
                            return (now, NettopSample::default());
                        }
                        warnings.push(st.error().unwrap_or_else(|| "nettop is late; reusing the previous sample".into()));
                        self.last_at = now;
                    }
                }
                (self.last_at, self.last_net.clone())
            }
        }
    }

    fn known(&mut self, pid: Pid, start: Millis, name: &str) -> Known {
        // execve keeps pid and start but replaces the image, signature and
        // bundle: re-read the exe link each sample and rebuild when it moved
        // (NEW-1).
        let exe = libproc::exe_path(pid);
        if let Some(k) = self.known.get(&(pid, start)) {
            if k.exe.as_deref() == exe.as_deref() {
                return k.clone();
            }
        }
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
        let responsible =
            exe.as_deref().filter(|e| platform && bundles::system_xpc_service(e)).and_then(|_| libproc::responsible_pid(pid)).filter(|&r| r != pid);
        let exe_name = exe.as_deref().and_then(|e| e.file_name()).map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| name.to_string());
        let catalogue = AiProber::catalogue_match(&self.catalogue, &exe_name, group.bundle_id.as_deref(), None);
        let k = Known { exe, group, identity, fingerprint, os_component: platform, catalogue, responsible, replaced: false, replaced_checked: None };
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

    /// OS helpers among `pids` that work for an app (§6.5), and that app: the
    /// process macOS holds responsible for the helper, when it is an app
    /// that was already running when the helper started (so a reused pid
    /// can't claim it).
    fn works_for(&mut self, pids: &HashSet<Pid>, infos: &HashMap<Pid, libproc::BsdInfo>) -> HashMap<Pid, Pid> {
        let mut out = HashMap::new();
        for &pid in pids {
            let Some(b) = infos.get(&pid) else { continue };
            let Some(app) = self.known(pid, b.start, &b.name).responsible else { continue };
            let Some(a) = infos.get(&app).filter(|a| a.start <= b.start) else { continue };
            if self.known(app, a.start, &a.name).group.bundle.is_some() {
                out.insert(pid, app);
            }
        }
        out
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
        let works_for = self.works_for(&wanted, &infos);
        let wanted: HashSet<Pid> = wanted.into_iter().chain(works_for.values().copied()).collect();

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
                let gpu_moving = ai.gpu_ns.is_some_and(|g| self.prev_gpu.get(&(pid, b.start)).is_some_and(|&p| g > p));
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
                    self.prev_gpu.insert((pid, b.start), g);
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
                works_for: works_for.get(&pid).copied(),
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
            if libproc::exists(s.pid) {
                unreadable += 1;
            }
            processes.push(ProcessRecord { pid: s.pid, name, start: 0, ..Default::default() });
        }
        if unreadable > 0 {
            warnings.push(format!("{unreadable} process(es) with network sockets could not be inspected; they are shown by name only."));
        }

        self.known.retain(|k, _| alive.contains(k));
        self.prev_cpu.retain(|k, _| alive.contains(k));
        self.prev_gpu.retain(|k, _| alive.contains(k));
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

/// One sample, then nettop exits (so a pipe's buffering costs nothing).
fn nettop_command() -> Command {
    let mut c = Command::new(NETTOP);
    c.args(NETTOP_ARGS).arg("1");
    c.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null()).env_clear();
    c
}

/// One synchronous sample: ~10 ms.
fn run_once() -> Result<NettopSample> {
    let mut child = nettop_command().spawn().context("starting nettop")?;
    let mut out = String::new();
    let stdout = child.stdout.take().context("nettop stdout")?;
    let deadline = Instant::now() + Duration::from_secs(3);
    let reader = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = std::io::Read::read_to_string(&mut BufReader::new(stdout).take(16 << 20), &mut s);
        s
    });
    let status = loop {
        if let Some(s) = child.try_wait()? {
            break s;
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            let _ = child.wait();
            anyhow::bail!("nettop timed out");
        }
        std::thread::sleep(Duration::from_millis(2));
    };
    out.push_str(&reader.join().unwrap_or_default());
    // A non-zero nettop exit makes the sample untrustworthy; do not report an
    // empty "successful" sample for it (L-C3).
    if !status.success() {
        anyhow::bail!("nettop exited unsuccessfully");
    }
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

/// Network samples taken in the background, one `nettop -L 1` per interval.
///
/// A long-running `nettop -L 0` would be the obvious source, but on macOS 26
/// it spins at ~140 % CPU between samples whatever its interval, while a
/// one-shot sample costs ~10 ms. Both report each flow's cumulative bytes,
/// so the samples are the same.
struct Stream {
    shared: Arc<(Mutex<Shared>, Condvar)>,
}

impl Stream {
    fn start(interval_ms: u64) -> Result<Self> {
        let period = Duration::from_millis(interval_ms.max(250));
        let shared = Arc::new((Mutex::new(Shared { seq: 0, at: 0, sample: NettopSample::default(), error: None, stop: false }), Condvar::new()));
        let sh = shared.clone();
        std::thread::Builder::new().name("nettop".into()).spawn(move || {
            let (m, cv) = &*sh;
            let mut next = Instant::now();
            loop {
                let result = run_once();
                {
                    let Ok(mut s) = m.lock() else { return };
                    if s.stop {
                        return;
                    }
                    match result {
                        Ok(sample) => {
                            s.seq += 1;
                            s.at = probe::now_ms();
                            s.sample = sample;
                            s.error = None;
                        }
                        Err(e) => s.error = Some(format!("nettop: {e:#}")),
                    }
                }
                cv.notify_all();
                // Fixed rate; after a stall, start again from now.
                next += period;
                let now = Instant::now();
                if next < now {
                    next = now;
                }
                // Sleep until the next sample, waking at once on drop.
                let Ok(g) = m.lock() else { return };
                let Ok((g, _)) = cv.wait_timeout_while(g, next - now, |s| !s.stop) else { return };
                if g.stop {
                    return;
                }
            }
        })?;
        Ok(Stream { shared })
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

impl Drop for Stream {
    fn drop(&mut self) {
        if let Ok(mut s) = self.shared.0.lock() {
            s.stop = true;
        }
        self.shared.1.notify_all();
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
