//! farfieldd (§10.3): the Linux helper, watch-only (option C).
//!
//! It runs the Linux collector as root, so sockets and processes of every
//! user can be attributed, and serves the result over the §10.2 socket to
//! members of the `farfield` group. It never blocks traffic: every rule
//! operation is refused with a pointer to OpenSnitch and Little Snitch for
//! Linux. It opens no network sockets (P1): netlink and Unix only.
//!
//! The server is plain std (a thread per client, bounded), and is tested on
//! every platform with a fixture collector.

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};

use crate::collector::{probe, Collector};
use crate::helper::{Ack, Cap, HelloReply, Op, Request, RulesReply, SnapshotReply, PROTOCOL_VERSION};

/// Longest request line farfieldd reads. Requests are tiny.
const MAX_REQUEST: usize = 64 << 10;
/// Most clients served at once; more are turned away.
const MAX_CLIENTS: usize = 32;
/// An idle client is dropped after this long.
const IDLE: Duration = Duration::from_secs(300);
/// A sample younger than this is shared between clients, so several
/// farfield instances don't multiply the collection work.
pub const MAX_AGE: Duration = Duration::from_millis(900);

pub const WATCH_ONLY: &str =
    "farfieldd watches only: farfield does not block traffic on Linux (§10.3). To silence an app, use OpenSnitch or Little Snitch for Linux.";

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
}

impl Auth {
    fn allows(&self, peer: &Peer) -> bool {
        match *self {
            Auth::Uid(u) => peer.uid == u,
            Auth::Group(g) => peer.uid == 0 || peer.gid == g || peer.pid.is_some_and(|pid| supplementary_groups(pid).contains(&g)),
        }
    }
}

/// The groups of a running process, from `/proc/<pid>/status` (Linux).
/// Read from the process itself, not from NSS, so it is what the kernel
/// enforces for that process.
fn supplementary_groups(pid: i32) -> Vec<u32> {
    std::fs::read_to_string(format!("/proc/{pid}/status"))
        .ok()
        .and_then(|s| s.lines().find_map(|l| l.strip_prefix("Groups:").map(|g| g.split_whitespace().filter_map(|n| n.parse().ok()).collect())))
        .unwrap_or_default()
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
        Ok(Peer { pid: Some(cred.pid), uid: cred.uid, gid: cred.gid })
    }
    #[cfg(not(target_os = "linux"))]
    {
        use std::os::fd::AsRawFd;
        let (mut uid, mut gid) = (0, 0);
        // SAFETY: a valid socket fd and two out-parameters.
        if unsafe { libc::getpeereid(stream.as_raw_fd(), &mut uid, &mut gid) } != 0 {
            return Err(std::io::Error::last_os_error()).context("getpeereid");
        }
        Ok(Peer { pid: None, uid, gid })
    }
}

struct Sampler {
    collector: Box<dyn Collector>,
    cached: Option<(Instant, Arc<String>)>,
}

pub struct Daemon {
    sampler: Mutex<Sampler>,
    auth: Auth,
    version: String,
    clients: AtomicUsize,
}

impl Daemon {
    pub fn new(collector: Box<dyn Collector>, auth: Auth) -> Self {
        Daemon { sampler: Mutex::new(Sampler { collector, cached: None }), auth, version: env!("CARGO_PKG_VERSION").into(), clients: AtomicUsize::new(0) }
    }

    /// The reply line (newline included) to one request line. Every input is
    /// validated (SEC-3); nothing in a request is ever executed or used as a
    /// path.
    pub fn reply(&self, line: &str) -> String {
        let req: Request = match serde_json::from_str(line) {
            Ok(r) => r,
            Err(e) => return refuse(&format!("bad request: {e}")),
        };
        if let Err(e) = req.validate(probe::now_ms()) {
            return refuse(&e);
        }
        match req.op {
            Op::Hello => line_of(&HelloReply { v: PROTOCOL_VERSION, caps: vec![Cap::Attribution], version: self.version.clone() }),
            Op::Snapshot => match self.snapshot() {
                Ok(s) => s.as_str().to_owned(),
                Err(e) => refuse(&format!("{e:#}")),
            },
            // Nothing is enforced, so there are no rules to report.
            Op::Rules => line_of(&RulesReply { v: PROTOCOL_VERSION, silenced: vec![], blocked_dests: vec![], airlocked: vec![] }),
            // farfieldd doesn't classify flows; zones are farfield's business.
            Op::Zones { .. } => line_of(&Ack { v: PROTOCOL_VERSION, ok: true, error: None }),
            Op::Subscribe => refuse("farfieldd serves snapshots; event streams come from Farfield Shield on macOS"),
            Op::Silence { .. } | Op::Release { .. } | Op::ReleaseAll | Op::BlockDest { .. } | Op::UnblockDest { .. } | Op::Airlock { .. } => refuse(WATCH_ONLY),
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
        let snapshot = s.collector.sample()?;
        let reply = SnapshotReply { v: PROTOCOL_VERSION, snapshot, capabilities: s.collector.capabilities(), collector: s.collector.describe() };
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
            if writer.write_all(self.reply(&line).as_bytes()).is_err() {
                return;
            }
        }
    }

    /// Accepts connections forever, one thread each, at most `MAX_CLIENTS`.
    pub fn run(self: Arc<Self>, listener: UnixListener) -> Result<()> {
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
    let listener = UnixListener::bind(path).with_context(|| format!("binding {}", path.display()))?;
    // Under the unit's `Group=farfield` the socket already has the right
    // group (and its syscall filter forbids chown): only fix it otherwise.
    let current_gid = {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(path)?.gid()
    };
    if let Some(gid) = gid.filter(|&g| g != current_gid) {
        let c = std::ffi::CString::new(path.as_os_str().as_encoded_bytes())?;
        // SAFETY: valid C string; uid -1 leaves the owner unchanged.
        if unsafe { libc::chown(c.as_ptr(), u32::MAX as libc::uid_t, gid as libc::gid_t) } != 0 {
            return Err(std::io::Error::last_os_error()).with_context(|| format!("giving {} to the farfield group", path.display()));
        }
    }
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))?;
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
    /// eBPF counters and flow records: UDP/QUIC bytes and short flows
    /// (needs CAP_BPF and CAP_NET_ADMIN).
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
                    println!("farfieldd {}\n\nThe Linux helper for farfield: attributes every user's sockets, serves them to members of\nthe farfield group over {}. Watch-only: it never blocks traffic.\n\nOptions:\n  --socket PATH   socket to serve (default /run/farfield/farfieldd.sock)\n  --group NAME    group allowed to connect (default farfield)\n  --ebpf          eBPF on the root cgroup: UDP/QUIC bytes and short-lived flows (CAP_BPF, CAP_NET_ADMIN)", env!("CARGO_PKG_VERSION"), o.socket.display());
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
        assert!(format!("{err:#}").contains("watches only"), "{err:#}");
        assert!(c.release_all().is_err());
        assert!(c.rules().unwrap().silenced.is_empty());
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
    fn group_membership() {
        let peer = |uid, gid| Peer { pid: None, uid, gid };
        assert!(Auth::Group(990).allows(&peer(0, 0)), "root");
        assert!(Auth::Group(990).allows(&peer(1000, 990)), "primary group");
        assert!(!Auth::Group(990).allows(&peer(1000, 1000)));
        assert!(Options::parse(["--socket".into(), "rel".into()]).is_err());
        assert!(Options::parse(["--bogus".into()]).is_err());
        assert_eq!(Options::parse(Vec::<String>::new()).unwrap().unwrap().group, "farfield");
    }
}
