//! farfieldd: farfield's Linux helper (§10.3). Watches; with `--ebpf` it
//! also silences. See `farfield::daemon` and `contrib/systemd/`.

fn main() {
    if let Err(e) = run() {
        eprintln!("farfieldd: {e:#}");
        std::process::exit(1);
    }
}

#[cfg(target_os = "linux")]
fn run() -> anyhow::Result<()> {
    use std::path::PathBuf;
    use std::sync::Arc;

    use anyhow::Context;
    use farfield::ai::catalogue::Catalogue;
    use farfield::collector::{linux::LinuxCollector, resolved, Depth};
    use farfield::daemon::{self, Auth, Daemon, Options};
    use farfield::paths::Paths;

    let Some(opts) = Options::parse(std::env::args().skip(1))? else { return Ok(()) };
    let gid = daemon::group_id(&opts.group)
        .with_context(|| format!("there is no group `{}`: create it (the packaged farfield.sysusers does), then add the users who may watch", opts.group))?;
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        eprintln!("farfieldd: not running as root; only this user's own processes can be attributed");
    }
    // System locations; nothing under a user's home is written.
    let paths = Paths {
        home: PathBuf::from("/root"),
        config_dir: PathBuf::from("/etc/farfield"),
        state_dir: PathBuf::from("/var/lib/farfield"),
        runtime_dir: opts.socket.parent().map(PathBuf::from).unwrap_or_else(|| PathBuf::from("/run/farfield")),
        system_shield: false,
    };
    let catalogue = Catalogue::load(&paths.user_catalogue())?;
    let mut collector = LinuxCollector::new(Depth::Full, 1000, &paths, &catalogue)?;
    if opts.ebpf {
        // Optional: without it farfieldd still serves everything else.
        match collector.enable_ebpf() {
            Ok(notes) => notes.iter().for_each(|n| eprintln!("farfieldd: {n}")),
            Err(e) => eprintln!("farfieldd: no eBPF (UDP bytes, short flows and silencing are missed): {e:#}"),
        }
    }
    let guard = collector.take_guard();
    if opts.ebpf && guard.is_none() {
        eprintln!("farfieldd: silencing is off: the connect and sendmsg programs did not load");
    }
    let monitor = resolved::ResolvedMonitor::start(resolved::MONITOR_SOCKET.into());
    let collector = resolved::WithHostnames::new(Box::new(collector), monitor);
    let mut daemon = Daemon::new(Box::new(collector), Auth::Group(gid));
    if let Some(guard) = guard {
        std::fs::create_dir_all(&paths.state_dir).with_context(|| format!("creating {}", paths.state_dir.display()))?;
        let boot = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").map(|b| b.trim().to_string()).unwrap_or_default();
        let enforcer = farfield::enforce::linux::LinuxEnforcer::new(guard);
        daemon = daemon.with_enforcer(Box::new(enforcer), Some(paths.state_dir.join("rules.json")), boot)?;
    }
    let daemon = Arc::new(daemon);
    eprintln!("farfieldd {}: {} · serving {} to group {}", env!("CARGO_PKG_VERSION"), daemon.describe(), opts.socket.display(), opts.group);
    let listener = daemon::bind(&opts.socket, Some(gid))?;
    daemon.run(listener)
}

#[cfg(not(target_os = "linux"))]
fn run() -> anyhow::Result<()> {
    anyhow::bail!("farfieldd runs on Linux. On macOS the helper is Farfield Shield (see docs/shield.md).")
}
