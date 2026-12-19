//! farfieldd (§10.3): the Linux helper.
//!
//! It runs the Linux collector as root, so sockets and processes of every
//! user can be attributed, and serves the result over the §10.2 socket to
//! members of the `farfield` group. In eBPF mode it also silences: it holds
//! the rule set (persisted in its state directory, in the Shield's format)
//! and an [`Enforce`]r that makes the kernel's eBPF guard match it. Without
//! eBPF every rule operation is refused with what is missing. It opens no
//! network sockets (P1): netlink and Unix only.
//!
//! The server is plain std (a thread per client, bounded), and is tested on
//! every platform with a fixture collector and a fake enforcer.

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};

use crate::collector::{probe, Collector};
use crate::enforce::{Enforce, Requester, RuleSet};
use crate::helper::{Ack, Cap, HelloReply, Op, Request, SnapshotReply, PROTOCOL_VERSION};
use crate::model::Millis;

/// Longest request line farfieldd reads. Requests are tiny.
const MAX_REQUEST: usize = 64 << 10;
/// Most clients served at once; more are turned away.
const MAX_CLIENTS: usize = 32;
/// An idle client is dropped after this long.
const IDLE: Duration = Duration::from_secs(300);
/// A sample younger than this is shared between clients, so several
/// farfield instances don't multiply the collection work.
pub const MAX_AGE: Duration = Duration::from_millis(900);

/// Rule operations without the eBPF guard (F-ACT-7: say what is missing).
pub const NO_GUARD: &str = "farfieldd can't silence here: silencing needs its eBPF mode (the farfieldd-ebpf.conf drop-in, see docs/farfieldd.md), Linux 5.7 or newer and cgroup v2. `farfield doctor` shows why it is off.";
/// Rule changes from a process the rules hold back.
pub const RESTRICTED: &str =
    "a silenced or airlocked service (or a process it started) cannot change farfieldd's rules; run farfield from a terminal that isn't silenced";

/// Who may talk to farfieldd. The socket's mode (0660, group `farfield`)
/// already limits who can connect; this is checked again per connection
/// from the peer's kernel credentials (SEC-2).
#[derive(Debug, Clone, Copy)]
pub enum Auth {
    /// root, and members of this group (primary or supplementary).
    Group(u32),
    /// Exactly this uid. For tests.
    Uid(u32),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Peer {
    pub pid: Option<i32>,
    pub uid: u32,
    pub gid: u32,
    /// The peer's start time at accept, from `/proc/<pid>/stat` field 22.
    /// A different start at check time is a reused pid (M7).
    pub start: Option<u64>,
}

impl Auth {
    fn allows(&self, peer: &Peer) -> bool {
        match *self {
            Auth::Uid(u) => peer.uid == u,
            Auth::Group(g) => {
                peer.uid == 0 || peer.gid == g || peer.pid.is_some_and(|pid| peer.start.is_some_and(|start| supplementary_groups(pid, start).contains(&g)))
            }
        }
    }
}

/// The groups of a running process, from `/proc/<pid>/status` (Linux).
/// Read from the process itself, not from NSS, so it is what the kernel
/// enforces for that process.
fn supplementary_groups(pid: i32, start: u64) -> Vec<u32> {
    // M7: `pid` comes from SO_PEERCRED at connect; `/proc` is read now. If
    // the pid was reused between the two, the groups we would read belong
    // to a different process: fail closed rather than admit the inherited
    // socket's holder.
    if proc_start(pid).is_none_or(|now| now != start) {
        return Vec::new();
    }
    std::fs::read_to_string(format!("/proc/{pid}/status"))
        .ok()
        .and_then(|s| s.lines().find_map(|l| l.strip_prefix("Groups:").map(|g| g.split_whitespace().filter_map(|n| n.parse().ok()).collect())))
        .unwrap_or_default()
}

/// `/proc/<pid>/stat` field 22, the boot-relative start time of a process.
fn proc_start(pid: i32) -> Option<u64> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    crate::collector::linux_parse::parse_stat(&stat).map(|s| s.start_ticks)
}

/// The peer's credentials as the kernel recorded them at connect time.
pub fn peer_of(stream: &UnixStream) -> Result<Peer> {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        let mut cred = libc::ucred { pid: 0, uid: 0, gid: 0 };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        // SAFETY: a valid socket fd and a buffer of `len` bytes.
        let r = unsafe { libc::getsockopt(stream.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PEERCRED, &mut cred as *mut _ as *mut libc::c_void, &mut len) };
        if r != 0 {
            return Err(std::io::Error::last_os_error()).context("SO_PEERCRED");
        }
        Ok(Peer { pid: Some(cred.pid), uid: cred.uid, gid: cred.gid, start: proc_start(cred.pid) })
    }
    #[cfg(not(target_os = "linux"))]
    {
        use std::os::fd::AsRawFd;
        let (mut uid, mut gid) = (0, 0);
        // SAFETY: a valid socket fd and two out-parameters.
        if unsafe { libc::getpeereid(stream.as_raw_fd(), &mut uid, &mut gid) } != 0 {
            return Err(std::io::Error::last_os_error()).context("getpeereid");
        }
        Ok(Peer { pid: None, uid, gid, start: None })
    }
}

struct Sampler {
    collector: Box<dyn Collector>,
    cached: Option<(Instant, Arc<String>)>,
}

/// The rule set and what enforces it.
struct Rules {
    set: RuleSet,
    enforcer: Option<Box<dyn Enforce>>,
    /// Where the rules persist (`/var/lib/farfield/rules.json`).
    file: Option<PathBuf>,
    boot: String,
    /// When the last failed sync was logged, so a persistent problem isn't
    /// logged every second.
    sync_logged: Option<Instant>,
}

impl Rules {
    fn save(&self) -> Result<()> {
        let Some(path) = &self.file else { return Ok(()) };
        let dir = path.parent().context("rules file has no directory")?;
        let mut tmp = tempfile::NamedTempFile::new_in(dir).with_context(|| format!("writing in {}", dir.display()))?;
        tmp.write_all(self.set.encode(&self.boot).as_bytes())?;
        tmp.as_file().sync_all()?;
        tmp.persist(path).with_context(|| format!("replacing {}", path.display()))?;
        Ok(())
    }
}

pub struct Daemon {
    sampler: Mutex<Sampler>,
    rules: Mutex<Rules>,
    auth: Auth,
    version: String,
    clients: AtomicUsize,
}

impl Daemon {
    /// A daemon that only watches: rule operations are refused
    /// ([`NO_GUARD`]) until [`Daemon::with_enforcer`].
    pub fn new(collector: Box<dyn Collector>, auth: Auth) -> Self {
        Daemon {
            sampler: Mutex::new(Sampler { collector, cached: None }),
            rules: Mutex::new(Rules { set: RuleSet::default(), enforcer: None, file: None, boot: String::new(), sync_logged: None }),
            auth,
            version: env!("CARGO_PKG_VERSION").into(),
            clients: AtomicUsize::new(0),
        }
    }

    /// Silencing: the rules in `file` (if any) are read and enforced at
    /// once, before the first client is served (F-ACT-8). `boot` names
    /// this boot, so "until restart" silences end with it.
    pub fn with_enforcer(self, mut enforcer: Box<dyn Enforce>, file: Option<PathBuf>, boot: String) -> Result<Self> {
        let now = probe::now_ms();
        let set = match &file {
            Some(f) => match std::fs::read_to_string(f) {
                Ok(text) => RuleSet::decode(&text, &boot, now),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => RuleSet::default(),
                Err(e) => return Err(e).with_context(|| format!("reading {}", f.display())),
            },
            None => RuleSet::default(),
        };
        enforcer.sync(&set, now).context("applying the saved rules")?;
        let n = set.silences.len() + set.airlocked.len() + set.blocked.len();
        if n > 0 {
            log(&format!("enforcing {n} saved rules"));
        }
        {
            let mut r = self.rules.lock().unwrap_or_else(|e| e.into_inner());
            *r = Rules { set, enforcer: Some(enforcer), file, boot, sync_logged: None };
            // As in `change`: an unwritable state dir must not stop the
            // enforcing (a crash loop would silence nothing).
            if let Err(e) = r.save() {
                log(&format!("the rules are enforced but not saved: {e:#}"));
            }
        }
        Ok(self)
    }

    /// The collector and, with silencing, the enforcer: what the log's first
    /// line says.
    pub fn describe(&self) -> String {
        let d = self.sampler.lock().unwrap_or_else(|e| e.into_inner()).collector.describe();
        match &self.rules.lock().unwrap_or_else(|e| e.into_inner()).enforcer {
            Some(e) => format!("{d} · {}", e.status()),
            None => format!("{d} · not silencing (watch-only)"),
        }
    }

    fn silencing(&self) -> bool {
        self.rules.lock().unwrap_or_else(|e| e.into_inner()).enforcer.is_some()
    }

    /// The reply line (newline included) to one request line. Every input is
    /// validated (SEC-3); nothing in a request is ever executed or used as a
    /// path.
    pub fn reply(&self, line: &str, peer: &Peer) -> String {
        let req: Request = match serde_json::from_str(line) {
            Ok(r) => r,
            Err(e) => return refuse(&format!("bad request: {e}")),
        };
        let now = probe::now_ms();
        if let Err(e) = req.validate(now) {
            return refuse(&e);
        }
        match req.op {
            Op::Hello => {
                let mut caps = vec![Cap::Attribution];
                if self.silencing() {
                    caps.extend([Cap::Silence, Cap::BlockDest, Cap::Airlock]);
                }
                line_of(&HelloReply { v: PROTOCOL_VERSION, caps, version: self.version.clone() })
            }
            Op::Snapshot => match self.snapshot() {
                Ok(s) => s.as_str().to_owned(),
                Err(e) => refuse(&format!("{e:#}")),
            },
            Op::Rules => line_of(&self.rules.lock().unwrap_or_else(|e| e.into_inner()).set.reply()),
            Op::Subscribe => refuse("farfieldd serves snapshots; event streams come from Farfield Shield on macOS"),
            op => match self.change(op, peer, now) {
                Ok(()) => line_of(&Ack { v: PROTOCOL_VERSION, ok: true, error: None }),
                Err(e) => refuse(&e),
            },
        }
    }

    /// One rule change: checked against who asks, enforced, then saved and
    /// logged. The ack means the kernel enforces it already.
    fn change(&self, op: Op, peer: &Peer, now: Millis) -> Result<(), String> {
        let mut guard = self.rules.lock().unwrap_or_else(|e| e.into_inner());
        let r = &mut *guard;
        let Some(enforcer) = r.enforcer.as_mut() else {
            // Without the guard nothing is classified here: zones are
            // farfield's business, so they are acknowledged.
            return if matches!(op, Op::Zones { .. }) { Ok(()) } else { Err(NO_GUARD.into()) };
        };
        let mut next = r.set.clone();
        next.apply(&op)?;
        if next == r.set {
            return Ok(());
        }
        match enforcer.requester(peer.pid) {
            Requester::Known(ids) | Requester::Unvouched(ids) if r.set.restricts(&ids, now) => return Err(RESTRICTED.into()),
            Requester::Unknown | Requester::Unvouched(_) if r.set.loosens(&op) => return Err("could not identify the process asking to loosen a rule".into()),
            _ => {}
        }
        if let Err(e) = enforcer.sync(&next, now) {
            // Put back what was enforced before; the ack says why not.
            let _ = enforcer.sync(&r.set, now);
            return Err(format!("{e:#}"));
        }
        r.set = next;
        if let Err(e) = r.save() {
            log(&format!("the rules are enforced but not saved: {e:#}"));
        }
        log(&format!("uid {}: {}", peer.uid, crate::enforce::describe(&op)));
        Ok(())
    }

    /// Once a second: ends silences whose time is up, and enforces the
    /// rules again, which picks up processes, cgroups and sockets the
    /// events missed.
    pub fn tick(&self, now: Millis) {
        let mut r = self.rules.lock().unwrap_or_else(|e| e.into_inner());
        if r.enforcer.is_none() {
            return;
        }
        let expired = r.set.expire(now);
        if expired {
            log("a timed silence ended");
            if let Err(e) = r.save() {
                log(&format!("saving the rules: {e:#}"));
            }
        }
        let active = expired || r.set.has_identity_rules() || !r.set.blocked.is_empty();
        if !active {
            return;
        }
        let set = r.set.clone();
        let result = r.enforcer.as_mut().map(|e| e.sync(&set, now));
        if let Some(Err(e)) = result {
            if r.sync_logged.is_none_or(|t| t.elapsed() > Duration::from_secs(60)) {
                log(&format!("enforcing the rules: {e:#}"));
                r.sync_logged = Some(Instant::now());
            }
        }
    }

    /// The current sample as a reply line, shared between clients for
    /// `MAX_AGE`. Sampling happens only when someone asks.
    fn snapshot(&self) -> Result<Arc<String>> {
        let mut s = self.sampler.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((at, line)) = &s.cached {
            if at.elapsed() < MAX_AGE {
                return Ok(line.clone());
            }
        }
        let mut snapshot = s.collector.sample()?;
        let mut collector = s.collector.describe();
        {
            let mut r = self.rules.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(e) = r.enforcer.as_mut() {
                snapshot.blocked.extend(e.attempts());
                collector = format!("{collector} · {}", e.status());
            }
        }
        let reply = SnapshotReply { v: PROTOCOL_VERSION, snapshot, capabilities: s.collector.capabilities(), collector };
        let line = Arc::new(line_of(&reply));
        if line.len() > crate::helper::MAX_SNAPSHOT_LINE {
            bail!("the sample is larger than {} MiB", crate::helper::MAX_SNAPSHOT_LINE >> 20);
        }
        s.cached = Some((Instant::now(), line.clone()));
        Ok(line)
    }

    /// Serves one connection until the peer hangs up or goes idle.
    pub fn serve(&self, stream: UnixStream) {
        let peer = match peer_of(&stream) {
            Ok(p) => p,
            Err(e) => {
                log(&format!("dropping a connection: {e:#}"));
                return;
            }
        };
        let mut writer = match stream.try_clone() {
            Ok(w) => w,
            Err(_) => return,
        };
        if !self.auth.allows(&peer) {
            log(&format!("refused uid {} (not in the farfield group)", peer.uid));
            // Answer the first request with the reason, so the client can
            // say why, instead of a bare hang-up.
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let mut first = String::new();
            let _ = BufReader::new(&stream).take(MAX_REQUEST as u64).read_line(&mut first);
            let _ = writer.write_all(refuse("not a member of the farfield group: `sudo usermod -aG farfield $USER`, then log in again").as_bytes());
            return;
        }
        let _ = stream.set_read_timeout(Some(IDLE));
        let _ = writer.set_write_timeout(Some(Duration::from_secs(30)));
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        loop {
            line.clear();
            match (&mut reader).take(MAX_REQUEST as u64).read_line(&mut line) {
                Ok(0) | Err(_) => return,
                Ok(_) if !line.ends_with('\n') => {
                    let _ = writer.write_all(refuse("request too long").as_bytes());
                    return;
                }
                Ok(_) => {}
            }
            if writer.write_all(self.reply(&line, &peer).as_bytes()).is_err() {
                return;
            }
        }
    }

    /// Accepts connections forever, one thread each, at most `MAX_CLIENTS`.
    /// With silencing, a ticker enforces and expires the rules every second.
    pub fn run(self: Arc<Self>, listener: UnixListener) -> Result<()> {
        if self.silencing() {
            let me = self.clone();
            std::thread::Builder::new().name("farfieldd-rules".into()).spawn(move || loop {
                std::thread::sleep(Duration::from_secs(1));
                me.tick(probe::now_ms());
            })?;
        }
        for conn in listener.incoming() {
            let stream = match conn {
                Ok(s) => s,
                Err(e) => {
                    log(&format!("accept: {e}"));
                    std::thread::sleep(Duration::from_millis(100));
                    continue;
                }
            };
            if self.clients.fetch_add(1, Ordering::SeqCst) >= MAX_CLIENTS {
                self.clients.fetch_sub(1, Ordering::SeqCst);
                let mut s = stream;
                let _ = s.write_all(refuse("too many clients").as_bytes());
                continue;
            }
            let me = self.clone();
            std::thread::spawn(move || {
                me.serve(stream);
                me.clients.fetch_sub(1, Ordering::SeqCst);
            });
        }
        Ok(())
    }
}

fn line_of<T: serde::Serialize>(v: &T) -> String {
    let mut s = serde_json::to_string(v).unwrap_or_else(|_| r#"{"v":1,"ok":false,"error":"internal error"}"#.into());
    s.push('\n');
    s
}

fn refuse(error: &str) -> String {
    line_of(&Ack { v: PROTOCOL_VERSION, ok: false, error: Some(error.into()) })
}

fn log(msg: &str) {
    // journald captures stderr; no other logging (P1, P4).
    eprintln!("farfieldd: {msg}");
}

/// Binds the socket: mode 0660, group `gid`. A stale socket is replaced;
/// a live one (another farfieldd) is an error; anything else at the path is
/// left alone.
pub fn bind(path: &Path, gid: Option<u32>) -> Result<UnixListener> {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if !meta.file_type().is_socket() {
            bail!("{} exists and is not a socket; not touching it", path.display());
        }
        if UnixStream::connect(path).is_ok() {
            bail!("another farfieldd is serving {}", path.display());
        }
        std::fs::remove_file(path).with_context(|| format!("removing the stale socket {}", path.display()))?;
    }
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    }
    // No umask games (it is process-wide): the unit runs with UMask=0077,
    // so the socket starts owner-only, and is opened to the group below.
    // NEW-13: bind to an unpredictable sibling, fix its ownership and mode
    // there, then rename it atomically onto the final path. Path-based
    // chown/chmod on the final path could follow a symlink swapped in by an
    // attacker with write access to a custom socket directory.
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
    // Keep the name short: sun_path is 104 bytes on macOS.
    let tmp_name = format!(".{name}.{}.{:03x}.t", std::process::id() & 0xffff, nonce & 0xfff);
    let tmp = path.with_file_name(tmp_name);
    let listener = UnixListener::bind(&tmp).with_context(|| format!("binding {}", tmp.display()))?;

    // Under the unit's `Group=farfield` the socket already has the right
    // group (and its syscall filter forbids chown): only fix it otherwise.
    let fd = listener.as_raw_fd();
    let current_gid = {
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: st is a valid, writable stat buffer and fd is an open socket.
        if unsafe { libc::fstat(fd, &mut st) } != 0 {
            return Err(std::io::Error::last_os_error()).context("inspecting the bound helper socket");
        }
        st.st_gid
    };
    if let Some(gid) = gid.filter(|&g| g != current_gid) {
        let c = std::ffi::CString::new(tmp.as_os_str().as_encoded_bytes())?;
        // SAFETY: valid C string; uid -1 leaves the owner unchanged.
        if unsafe { libc::chown(c.as_ptr(), u32::MAX as libc::uid_t, gid as libc::gid_t) } != 0 {
            let _ = std::fs::remove_file(&tmp);
            return Err(std::io::Error::last_os_error()).with_context(|| format!("giving {} to the farfield group", path.display()));
        }
    }
    if let Err(e) = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o660)) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e).with_context(|| format!("setting the mode of {}", path.display()));
    }
    // rename replaces a symlink itself rather than following it, and is
    // atomic: clients see either no socket or our fully configured one.
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e).with_context(|| format!("publishing {}", path.display()));
    }
    Ok(listener)
}

/// The gid of a group, by name.
pub fn group_id(name: &str) -> Option<u32> {
    let c = std::ffi::CString::new(name).ok()?;
    let mut grp: libc::group = unsafe { std::mem::zeroed() };
    let mut buf = vec![0 as libc::c_char; 16 << 10];
    let mut out: *mut libc::group = std::ptr::null_mut();
    // SAFETY: all buffers are valid for the given sizes; `out` points into `grp` on success.
    let r = unsafe { libc::getgrnam_r(c.as_ptr(), &mut grp, buf.as_mut_ptr(), buf.len(), &mut out) };
    (r == 0 && !out.is_null()).then_some(grp.gr_gid)
}

/// Command-line options of the `farfieldd` binary.
#[derive(Debug, Clone)]
pub struct Options {
    pub socket: PathBuf,
    pub group: String,
    /// eBPF counters, flow records and the guard: UDP/QUIC bytes, short
    /// flows and silencing (needs CAP_BPF and CAP_NET_ADMIN).
    pub ebpf: bool,
}

impl Options {
    pub fn parse(args: impl IntoIterator<Item = String>) -> Result<Option<Self>> {
        let mut o = Options { socket: PathBuf::from("/run/farfield/farfieldd.sock"), group: "farfield".into(), ebpf: false };
        let mut it = args.into_iter();
        while let Some(a) = it.next() {
            match a.as_str() {
                "--socket" => o.socket = it.next().map(PathBuf::from).context("--socket needs a path")?,
                "--group" => o.group = it.next().context("--group needs a name")?,
                "--ebpf" => o.ebpf = true,
                "--version" | "-V" => {
                    println!("farfieldd {}", env!("CARGO_PKG_VERSION"));
                    return Ok(None);
                }
                "--help" | "-h" => {
                    println!("farfieldd {}\n\nThe Linux helper for farfield: attributes every user's sockets, serves them to members of\nthe farfield group over {}. With --ebpf it also silences what members ask it to.\n\nOptions:\n  --socket PATH   socket to serve (default /run/farfield/farfieldd.sock)\n  --group NAME    group allowed to connect (default farfield)\n  --ebpf          eBPF on the root cgroup: UDP/QUIC bytes, short-lived flows and silencing (CAP_BPF, CAP_NET_ADMIN)", env!("CARGO_PKG_VERSION"), o.socket.display());
                    return Ok(None);
                }
                other => bail!("unknown option {other} (see --help)"),
            }
        }
        if !o.socket.is_absolute() {
            bail!("--socket must be an absolute path");
        }
        Ok(Some(o))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::collector::FixtureCollector;
    use crate::helper::{Client, Kind};
    use crate::snapshot::Snapshot;

    fn start(auth: Auth, frames: Vec<Snapshot>) -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("run/farfieldd.sock");
        let listener = bind(&sock, None).unwrap();
        let d = Arc::new(Daemon::new(Box::new(FixtureCollector::new(frames)), auth));
        std::thread::spawn(move || d.run(listener));
        (dir, sock)
    }

    fn me() -> u32 {
        // SAFETY: getuid has no preconditions.
        unsafe { libc::getuid() }
    }

    fn frame(at: u64) -> Snapshot {
        Snapshot { at, process_count: 7, ..Default::default() }
    }

    #[test]
    fn serves_snapshots_and_refuses_rules() {
        let (_d, sock) = start(Auth::Uid(me()), vec![frame(1000), frame(2000)]);
        let meta = std::fs::metadata(&sock).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o660);

        let mut c = Client::connect(&sock, Kind::Farfieldd).unwrap();
        assert!(c.can(&Cap::Attribution));
        assert!(!c.can(&Cap::Silence));
        let a = c.snapshot().unwrap();
        assert_eq!(a.snapshot.process_count, 7);
        assert!(a.collector.starts_with("fixture"), "{}", a.collector);
        // A second client within MAX_AGE gets the same sample.
        let mut c2 = Client::connect(&sock, Kind::Farfieldd).unwrap();
        assert_eq!(c2.snapshot().unwrap().snapshot.at, a.snapshot.at);
        std::thread::sleep(MAX_AGE);
        assert!(c.snapshot().unwrap().snapshot.at > a.snapshot.at, "a fresh sample after MAX_AGE");

        let err = c.silence(&crate::model::ServiceId::new("unit", "x.service"), None, false, false).unwrap_err();
        assert!(format!("{err:#}").contains("needs its eBPF mode"), "{err:#}");
        assert!(c.release_all().is_err());
        assert!(c.rules().unwrap().silenced.is_empty());
        // Zones are still acknowledged: farfield sends them on every connect.
        c.zones(crate::net::LanMode::Near, vec![]).unwrap();
    }

    /// Records what it was asked to enforce; can be told to fail.
    #[derive(Clone, Default)]
    struct Fake {
        synced: Arc<Mutex<Vec<RuleSet>>>,
        attempts: Arc<Mutex<Vec<crate::snapshot::BlockedAttempt>>>,
        requester: Arc<Mutex<Option<Requester>>>,
        fail: Arc<std::sync::atomic::AtomicBool>,
    }

    impl Enforce for Fake {
        fn sync(&mut self, rules: &RuleSet, _now: Millis) -> Result<()> {
            if self.fail.load(Ordering::SeqCst) {
                bail!("the kernel said no");
            }
            self.synced.lock().unwrap().push(rules.clone());
            Ok(())
        }
        fn attempts(&mut self) -> Vec<crate::snapshot::BlockedAttempt> {
            std::mem::take(&mut *self.attempts.lock().unwrap())
        }
        fn requester(&mut self, _pid: Option<i32>) -> Requester {
            self.requester.lock().unwrap().clone().unwrap_or(Requester::Known(vec![]))
        }
        fn status(&self) -> String {
            "silencing (fake)".into()
        }
    }

    fn start_silencing(fake: &Fake, file: &Path) -> (tempfile::TempDir, PathBuf, Arc<Daemon>) {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("run/farfieldd.sock");
        let listener = bind(&sock, None).unwrap();
        let d = Daemon::new(Box::new(FixtureCollector::new(vec![frame(1000); 50])), Auth::Uid(me()))
            .with_enforcer(Box::new(fake.clone()), Some(file.to_path_buf()), "boot-a".into())
            .unwrap();
        let d = Arc::new(d);
        let run = d.clone();
        std::thread::spawn(move || run.run(listener));
        (dir, sock, d)
    }

    #[test]
    fn silences_enforces_saves_and_reports_attempts() {
        use crate::model::ServiceId;
        let state = tempfile::tempdir().unwrap();
        let file = state.path().join("rules.json");
        let fake = Fake::default();
        let (_d, sock, daemon) = start_silencing(&fake, &file);
        let mut c = Client::connect(&sock, Kind::Farfieldd).unwrap();
        assert!(c.can(&Cap::Silence) && c.can(&Cap::BlockDest) && c.can(&Cap::Airlock));

        let a = ServiceId::new("unit", "a.service");
        c.silence(&a, None, true, false).unwrap();
        c.block_dest("203.0.113.0/24".parse().unwrap()).unwrap();
        c.airlock(&ServiceId::new("path", "/usr/bin/ollama"), true).unwrap();
        let held = c.rules().unwrap();
        assert_eq!(held.silenced, vec![crate::helper::SilencedRule { id: a.clone(), until: None, lan: Some(true) }]);
        assert_eq!(held.blocked_dests.len(), 1);
        assert_eq!(held.airlocked.len(), 1);
        // Enforced before the ack, and saved.
        let last = fake.synced.lock().unwrap().last().cloned().unwrap();
        assert!(last.silences[&a].lan && last.blocked.len() == 1);
        let saved = RuleSet::decode(&std::fs::read_to_string(&file).unwrap(), "boot-a", 0);
        assert_eq!(saved, last);
        assert!(format!("{:#}", c.release(&ServiceId::new("unit", "b.service")).unwrap_err()).contains("not silenced"));

        // Attempts reach the snapshot, and the description says silencing is on.
        fake.attempts.lock().unwrap().push(crate::snapshot::BlockedAttempt { service: a.clone(), pid: Some(7), remote: None, count: 3 });
        let snap = c.snapshot().unwrap();
        assert_eq!(snap.snapshot.blocked.len(), 1);
        assert!(snap.collector.ends_with("· silencing (fake)"), "{}", snap.collector);

        // A failed sync is refused, and the old rules stay.
        fake.fail.store(true, Ordering::SeqCst);
        assert!(format!("{:#}", c.silence(&ServiceId::new("unit", "c.service"), None, false, false).unwrap_err()).contains("kernel said no"));
        assert_eq!(c.rules().unwrap().silenced.len(), 1);
        fake.fail.store(false, Ordering::SeqCst);

        // A timed silence ends on the tick, and the file follows.
        let now = probe::now_ms();
        c.silence(&ServiceId::new("unit", "t.service"), Some(now + 60_000), false, false).unwrap();
        daemon.tick(now + 61_000);
        assert_eq!(c.rules().unwrap().silenced.len(), 1);
        assert_eq!(RuleSet::decode(&std::fs::read_to_string(&file).unwrap(), "boot-a", now).silences.len(), 1);

        c.release_all().unwrap();
        assert!(fake.synced.lock().unwrap().last().unwrap().silences.is_empty());
    }

    #[test]
    fn a_silenced_process_cannot_change_rules() {
        use crate::model::ServiceId;
        let state = tempfile::tempdir().unwrap();
        let fake = Fake::default();
        let (_d, sock, _daemon) = start_silencing(&fake, &state.path().join("rules.json"));
        let mut c = Client::connect(&sock, Kind::Farfieldd).unwrap();
        let shell = ServiceId::new("path", "/usr/bin/bash");
        c.silence(&ServiceId::new("unit", "a.service"), None, false, false).unwrap();
        c.airlock(&shell, true).unwrap();
        // The requester descends from the airlocked shell.
        *fake.requester.lock().unwrap() = Some(Requester::Known(vec![ServiceId::new("path", "/usr/bin/farfield"), shell.clone()]));
        let err = c.release(&ServiceId::new("unit", "a.service")).unwrap_err();
        assert!(format!("{err:#}").contains("cannot change farfieldd's rules"), "{err:#}");
        assert!(c.silence(&ServiceId::new("unit", "b.service"), None, false, false).is_err());
        // Unknown requesters may tighten but not loosen.
        *fake.requester.lock().unwrap() = Some(Requester::Unknown);
        c.silence(&ServiceId::new("unit", "b.service"), None, false, false).unwrap();
        assert!(format!("{:#}", c.release(&ServiceId::new("unit", "b.service")).unwrap_err()).contains("could not identify"));
    }

    #[test]
    fn saved_rules_are_enforced_at_start() {
        use crate::model::ServiceId;
        let state = tempfile::tempdir().unwrap();
        let file = state.path().join("rules.json");
        let mut set = RuleSet::default();
        set.apply(&Op::Silence { id: ServiceId::new("unit", "kept.service"), until: None, lan: false, until_restart: false }).unwrap();
        set.apply(&Op::Silence { id: ServiceId::new("unit", "boot.service"), until: None, lan: false, until_restart: true }).unwrap();
        std::fs::write(&file, set.encode("old-boot")).unwrap();
        let fake = Fake::default();
        let _d = Daemon::new(Box::new(FixtureCollector::new(vec![frame(1)])), Auth::Uid(me()))
            .with_enforcer(Box::new(fake.clone()), Some(file.clone()), "new-boot".into())
            .unwrap();
        let first = fake.synced.lock().unwrap()[0].clone();
        assert_eq!(first.silences.keys().map(|k| k.as_str()).collect::<Vec<_>>(), vec!["unit:kept.service"], "until-restart ended with the old boot");
        // A start that can't enforce the saved rules fails rather than
        // serving without them.
        let broken = Fake::default();
        broken.fail.store(true, Ordering::SeqCst);
        assert!(Daemon::new(Box::new(FixtureCollector::new(vec![frame(1)])), Auth::Uid(me())).with_enforcer(Box::new(broken), Some(file), "b".into()).is_err());
        // One that can't save them still enforces them, as a change at
        // runtime does: a crash loop would enforce nothing.
        let unwritable = state.path().join("missing/rules.json");
        let d = Daemon::new(Box::new(FixtureCollector::new(vec![frame(1)])), Auth::Uid(me())).with_enforcer(
            Box::new(Fake::default()),
            Some(unwritable),
            "b".into(),
        );
        assert!(d.unwrap().silencing());
    }

    #[test]
    fn rejects_strangers_and_garbage() {
        let (_d, sock) = start(Auth::Uid(me().wrapping_add(1)), vec![frame(1)]);
        let err = Client::connect(&sock, Kind::Farfieldd).err().expect("refused");
        assert!(format!("{err:#}").contains("farfield group"), "{err:#}");

        let (_d2, sock) = start(Auth::Uid(me()), vec![frame(1)]);
        let mut s = UnixStream::connect(&sock).unwrap();
        let mut r = BufReader::new(s.try_clone().unwrap());
        for bad in ["not json\n", "{\"v\":1,\"op\":\"exec\",\"cmd\":\"id\"}\n", "{\"v\":2,\"op\":\"hello\"}\n"] {
            s.write_all(bad.as_bytes()).unwrap();
            let mut line = String::new();
            r.read_line(&mut line).unwrap();
            assert!(line.contains("\"ok\":false"), "{bad} → {line}");
        }
        // An endless line is cut off. (The daemon may hang up before the
        // last bytes are written; the reply is still there to read.)
        let _ = s.write_all(&vec![b'x'; MAX_REQUEST + 10]);
        let mut line = String::new();
        r.read_line(&mut line).unwrap();
        assert!(line.contains("too long"));
    }

    #[test]
    fn never_takes_over_a_live_socket_or_other_files() {
        let (_d, sock) = start(Auth::Uid(me()), vec![frame(1)]);
        assert!(format!("{:#}", bind(&sock, None).unwrap_err()).contains("another farfieldd"));
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("x.sock");
        std::fs::write(&file, "data").unwrap();
        assert!(bind(&file, None).is_err());
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "data");
        // A stale socket (nobody listening) is replaced.
        let stale = dir.path().join("stale.sock");
        drop(UnixListener::bind(&stale).unwrap());
        assert!(bind(&stale, None).is_ok());
    }

    #[test]
    fn supplementary_groups_refuse_a_reused_pid() {
        // M7: a group check whose recorded start doesn't match the current
        // process must fail closed, even if /proc lists the group.
        assert!(supplementary_groups(std::process::id() as i32, u64::MAX).is_empty());
    }

    #[test]
    fn a_symlink_at_the_socket_path_is_never_followed() {
        // NEW-13: a custom socket path in a writable directory must not let a
        // planted symlink redirect chown/chmod onto an arbitrary file.
        let dir = tempfile::tempdir().unwrap();
        let victim = dir.path().join("victim");
        std::fs::write(&victim, "data").unwrap();
        let sock = dir.path().join("link.sock");
        std::os::unix::fs::symlink(&victim, &sock).unwrap();
        assert!(bind(&sock, None).is_err());
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "data");
        assert!(std::fs::symlink_metadata(&sock).unwrap().file_type().is_symlink());
    }

    #[test]
    fn group_membership() {
        let peer = |uid, gid| Peer { pid: None, uid, gid, start: None };
        assert!(Auth::Group(990).allows(&peer(0, 0)), "root");
        assert!(Auth::Group(990).allows(&peer(1000, 990)), "primary group");
        assert!(!Auth::Group(990).allows(&peer(1000, 1000)));
        assert!(Options::parse(["--socket".into(), "rel".into()]).is_err());
        assert!(Options::parse(["--bogus".into()]).is_err());
        assert_eq!(Options::parse(Vec::<String>::new()).unwrap().unwrap().group, "farfield");
    }
}
