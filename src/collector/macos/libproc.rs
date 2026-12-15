//! `libproc` and `csops` wrappers. Every call is bounded and fails soft:
//! processes of other users (without the helper) simply return `None`.

use std::ffi::{c_int, c_void, CStr};
use std::mem::{size_of, MaybeUninit};
use std::path::PathBuf;

use crate::model::{Millis, Pid};

const PROC_PIDREGIONPATHINFO: c_int = 8;
const PROC_PIDFDVNODEPATHINFO: c_int = 2;
const PROC_PIDPATHINFO_MAXSIZE: usize = 4 * 1024;
const MAXPATHLEN: usize = 1024;

#[repr(C)]
#[derive(Clone, Copy)]
struct VinfoStat {
    _dev: u32,
    _mode: u16,
    _nlink: u16,
    _ino: u64,
    _uid: u32,
    _gid: u32,
    _times: [i64; 8],
    _size: i64,
    _blocks: i64,
    _blksize: i32,
    _flags: u32,
    _gen: u32,
    _rdev: u32,
    _qspare: [i64; 2],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct VnodeInfo {
    _stat: VinfoStat,
    _type: c_int,
    _pad: c_int,
    _fsid: [i32; 2],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct VnodeInfoPath {
    _vi: VnodeInfo,
    path: [u8; MAXPATHLEN],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct ProcRegionInfo {
    _protection: u32,
    _max_protection: u32,
    _inheritance: u32,
    _flags: u32,
    _offset: u64,
    _behavior: u32,
    _user_wired_count: u32,
    _user_tag: u32,
    _pages_resident: u32,
    _pages_shared_now_private: u32,
    _pages_swapped_out: u32,
    _pages_dirtied: u32,
    _ref_count: u32,
    _shadow_depth: u32,
    _share_mode: u32,
    _private_pages_resident: u32,
    _shared_pages_resident: u32,
    _obj_id: u32,
    _depth: u32,
    address: u64,
    size: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct ProcRegionWithPathInfo {
    info: ProcRegionInfo,
    vip: VnodeInfoPath,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct ProcFileInfo {
    _openflags: u32,
    _status: u32,
    _offset: i64,
    _type: i32,
    _guardflags: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct VnodeFdInfoWithPath {
    _pfi: ProcFileInfo,
    pvip: VnodeInfoPath,
}

const _: () = assert!(size_of::<VinfoStat>() == 136);
const _: () = assert!(size_of::<VnodeInfoPath>() == 1176);
const _: () = assert!(size_of::<ProcRegionInfo>() == 96);
const _: () = assert!(size_of::<ProcRegionWithPathInfo>() == 1272);
const _: () = assert!(size_of::<VnodeFdInfoWithPath>() == 1200);

extern "C" {
    fn csops(pid: c_int, ops: u32, useraddr: *mut c_void, usersize: usize) -> c_int;
    fn mach_timebase_info(info: *mut MachTimebase) -> c_int;
}

#[repr(C)]
#[derive(Default)]
struct MachTimebase {
    numer: u32,
    denom: u32,
}

const CS_OPS_STATUS: u32 = 0;
const CS_OPS_CDHASH: u32 = 5;
const CS_OPS_IDENTITY: u32 = 11;
const CS_OPS_TEAMID: u32 = 14;
pub const CS_VALID: u32 = 0x0000_0001;
pub const CS_ADHOC: u32 = 0x0000_0002;
/// Signed by the linker (ad-hoc); the kernel reports this instead of CS_ADHOC.
pub const CS_LINKER_SIGNED: u32 = 0x0002_0000;
pub const CS_PLATFORM_BINARY: u32 = 0x0400_0000;

pub fn list_pids() -> Vec<Pid> {
    // SAFETY: a null buffer asks for the count; then we pass a buffer of that size.
    unsafe {
        let n = libc::proc_listallpids(std::ptr::null_mut(), 0);
        if n <= 0 {
            return Vec::new();
        }
        let cap = n as usize + 64;
        let mut buf: Vec<c_int> = vec![0; cap];
        let got = libc::proc_listallpids(buf.as_mut_ptr() as *mut c_void, (cap * size_of::<c_int>()) as c_int);
        if got <= 0 {
            return Vec::new();
        }
        buf.truncate(got as usize);
        buf.into_iter().filter(|&p| p > 0).map(|p| p as Pid).collect()
    }
}

pub struct BsdInfo {
    pub ppid: Pid,
    pub uid: u32,
    pub start: Millis,
    pub name: String,
}

fn pidinfo<T: Copy>(pid: Pid, flavor: c_int, arg: u64) -> Option<T> {
    let mut v = MaybeUninit::<T>::zeroed();
    // SAFETY: the buffer is exactly size_of::<T>() bytes; the kernel writes at most that.
    let n = unsafe { libc::proc_pidinfo(pid as c_int, flavor, arg, v.as_mut_ptr() as *mut c_void, size_of::<T>() as c_int) };
    // SAFETY: the kernel filled the whole struct when it returns its size.
    (n as usize == size_of::<T>()).then(|| unsafe { v.assume_init() })
}

/// Process facts for any pid. `PROC_PIDTBSDINFO` refuses other users'
/// processes without privileges; `sysctl(KERN_PROC_PID)` does not.
pub fn bsd_info(pid: Pid) -> Option<BsdInfo> {
    bsd_info_libproc(pid).or_else(|| kinfo(pid))
}

fn bsd_info_libproc(pid: Pid) -> Option<BsdInfo> {
    let i: libc::proc_bsdinfo = pidinfo(pid, libc::PROC_PIDTBSDINFO, 0)?;
    let name = cstr(&i.pbi_name).filter(|s| !s.is_empty()).or_else(|| cstr(&i.pbi_comm)).unwrap_or_default();
    Some(BsdInfo { ppid: i.pbi_ppid, uid: i.pbi_uid, start: i.pbi_start_tvsec * 1000 + i.pbi_start_tvusec / 1000, name })
}

// `struct kinfo_proc` is not in the libc crate for Apple targets. Offsets
// (arm64 and x86_64 alike): p_starttime at 0, p_pid at 40, p_comm[17] at 243,
// eproc.e_pcred.p_ruid at 392, eproc.e_ppid at 560; 648 bytes in all. They
// are checked against our own process once before first use.
const KINFO_SIZE: usize = 648;

fn kinfo_raw(pid: Pid) -> Option<[u8; KINFO_SIZE]> {
    let mut mib = [libc::CTL_KERN, libc::KERN_PROC, libc::KERN_PROC_PID, pid as c_int];
    let mut buf = [0u8; KINFO_SIZE];
    let mut len = KINFO_SIZE;
    // SAFETY: valid mib and a buffer of `len` bytes.
    let r = unsafe { libc::sysctl(mib.as_mut_ptr(), 4, buf.as_mut_ptr() as *mut c_void, &mut len, std::ptr::null_mut(), 0) };
    (r == 0 && len == KINFO_SIZE).then_some(buf)
}

fn kinfo_parse(b: &[u8; KINFO_SIZE]) -> (Pid, BsdInfo) {
    let i32_at = |o: usize| i32::from_ne_bytes(b[o..o + 4].try_into().unwrap_or([0; 4]));
    let i64_at = |o: usize| i64::from_ne_bytes(b[o..o + 8].try_into().unwrap_or([0; 8]));
    let comm = &b[243..260];
    let end = comm.iter().position(|&c| c == 0).unwrap_or(comm.len());
    let start = (i64_at(0).max(0) as u64) * 1000 + (i32_at(8).max(0) as u64) / 1000;
    (i32_at(40) as Pid, BsdInfo { ppid: i32_at(560) as Pid, uid: i32_at(392) as u32, start, name: String::from_utf8_lossy(&comm[..end]).into_owned() })
}

fn kinfo_layout_ok() -> bool {
    static OK: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *OK.get_or_init(|| {
        let me = std::process::id();
        let (Some(raw), Some(real)) = (kinfo_raw(me), bsd_info_libproc(me)) else { return false };
        let (pid, k) = kinfo_parse(&raw);
        // SAFETY: no preconditions.
        let uid = unsafe { libc::getuid() };
        pid == me && k.ppid == real.ppid && k.uid == uid && k.start == real.start
    })
}

fn kinfo(pid: Pid) -> Option<BsdInfo> {
    if !kinfo_layout_ok() {
        return None;
    }
    let raw = kinfo_raw(pid)?;
    let (p, info) = kinfo_parse(&raw);
    (p == pid).then_some(info)
}

fn cstr<const N: usize>(b: &[libc::c_char; N]) -> Option<String> {
    // SAFETY: c_char arrays from the kernel; we stop at the first NUL or the end.
    let bytes: &[u8] = unsafe { std::slice::from_raw_parts(b.as_ptr() as *const u8, N) };
    let end = bytes.iter().position(|&c| c == 0).unwrap_or(N);
    Some(String::from_utf8_lossy(&bytes[..end]).into_owned())
}

/// Total CPU time in nanoseconds (own processes only, without privileges).
pub fn cpu_ns(pid: Pid) -> Option<u64> {
    let t: libc::proc_taskinfo = pidinfo(pid, libc::PROC_PIDTASKINFO, 0)?;
    let ticks = t.pti_total_user.saturating_add(t.pti_total_system);
    Some(timebase_to_ns(ticks))
}

fn timebase_to_ns(ticks: u64) -> u64 {
    static TB: std::sync::OnceLock<(u32, u32)> = std::sync::OnceLock::new();
    let (n, d) = *TB.get_or_init(|| {
        let mut tb = MachTimebase::default();
        // SAFETY: writes two u32s.
        unsafe { mach_timebase_info(&mut tb) };
        if tb.denom == 0 {
            (1, 1)
        } else {
            (tb.numer, tb.denom)
        }
    });
    ((ticks as u128 * n as u128) / d as u128) as u64
}

pub fn exe_path(pid: Pid) -> Option<PathBuf> {
    let mut buf = vec![0u8; PROC_PIDPATHINFO_MAXSIZE];
    // SAFETY: buffer of the documented maximum size.
    let n = unsafe { libc::proc_pidpath(pid as c_int, buf.as_mut_ptr() as *mut c_void, buf.len() as u32) };
    if n <= 0 {
        return None;
    }
    buf.truncate(n as usize);
    Some(PathBuf::from(String::from_utf8_lossy(&buf).into_owned()))
}

/// Paths of open files (vnodes) of a process.
pub fn open_file_paths(pid: Pid) -> Vec<PathBuf> {
    let mut out = Vec::new();
    // SAFETY: size query, then a buffer of that size.
    let fds: Vec<libc::proc_fdinfo> = unsafe {
        let n = libc::proc_pidinfo(pid as c_int, libc::PROC_PIDLISTFDS, 0, std::ptr::null_mut(), 0);
        if n <= 0 {
            return out;
        }
        let cap = n as usize / size_of::<libc::proc_fdinfo>() + 16;
        let mut v: Vec<libc::proc_fdinfo> = Vec::with_capacity(cap);
        let got = libc::proc_pidinfo(pid as c_int, libc::PROC_PIDLISTFDS, 0, v.as_mut_ptr() as *mut c_void, (cap * size_of::<libc::proc_fdinfo>()) as c_int);
        if got <= 0 {
            return out;
        }
        v.set_len((got as usize / size_of::<libc::proc_fdinfo>()).min(cap));
        v
    };
    for fd in fds.iter().filter(|f| f.proc_fdtype == libc::PROX_FDTYPE_VNODE as u32).take(4096) {
        let mut info = MaybeUninit::<VnodeFdInfoWithPath>::zeroed();
        // SAFETY: buffer of the exact struct size.
        let n = unsafe {
            libc::proc_pidfdinfo(pid as c_int, fd.proc_fd, PROC_PIDFDVNODEPATHINFO, info.as_mut_ptr() as *mut c_void, size_of::<VnodeFdInfoWithPath>() as c_int)
        };
        if n as usize == size_of::<VnodeFdInfoWithPath>() {
            // SAFETY: fully written.
            let info = unsafe { info.assume_init() };
            if let Some(p) = path_from(&info.pvip.path) {
                out.push(p);
            }
        }
    }
    out
}

/// Paths of files mapped into a process: walks its memory regions.
pub fn mapped_paths(pid: Pid) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut addr: u64 = 0;
    for _ in 0..20_000 {
        let Some(r) = pidinfo::<ProcRegionWithPathInfo>(pid, PROC_PIDREGIONPATHINFO, addr) else { break };
        if let Some(p) = path_from(&r.vip.path) {
            if out.last() != Some(&p) {
                out.push(p);
            }
        }
        let next = r.info.address.saturating_add(r.info.size);
        if next <= addr {
            break;
        }
        addr = next;
    }
    out.sort();
    out.dedup();
    out
}

fn path_from(b: &[u8; MAXPATHLEN]) -> Option<PathBuf> {
    let end = b.iter().position(|&c| c == 0).unwrap_or(MAXPATHLEN);
    (end > 0 && b[0] == b'/').then(|| PathBuf::from(String::from_utf8_lossy(&b[..end]).into_owned()))
}

/// Code-signing status flags of the running process.
pub fn cs_status(pid: Pid) -> Option<u32> {
    let mut flags: u32 = 0;
    // SAFETY: writes one u32.
    let r = unsafe { csops(pid as c_int, CS_OPS_STATUS, &mut flags as *mut u32 as *mut c_void, size_of::<u32>()) };
    (r == 0).then_some(flags)
}

/// The cdhash of the running code, hex.
pub fn cs_cdhash(pid: Pid) -> Option<String> {
    let mut h = [0u8; 20];
    // SAFETY: writes up to 20 bytes.
    let r = unsafe { csops(pid as c_int, CS_OPS_CDHASH, h.as_mut_ptr() as *mut c_void, h.len()) };
    (r == 0 && h.iter().any(|&b| b != 0)).then(|| h.iter().map(|b| format!("{b:02x}")).collect())
}

/// A string blob from csops (`CS_OPS_IDENTITY`, `CS_OPS_TEAMID`): an
/// 8-byte header (magic, big-endian length) followed by the string.
fn cs_blob(pid: Pid, op: u32) -> Option<String> {
    let mut buf = [0u8; 512];
    // SAFETY: the kernel writes at most `buf.len()` bytes.
    let r = unsafe { csops(pid as c_int, op, buf.as_mut_ptr() as *mut c_void, buf.len()) };
    if r != 0 {
        return None;
    }
    let len = u32::from_be_bytes(buf[4..8].try_into().ok()?) as usize;
    let body = buf.get(8..len.min(buf.len()))?;
    let end = body.iter().position(|&b| b == 0).unwrap_or(body.len());
    let s = String::from_utf8_lossy(&body[..end]).trim().to_string();
    (!s.is_empty() && s.len() <= 255).then_some(s)
}

/// The signing identifier of the running code.
pub fn cs_identity(pid: Pid) -> Option<String> {
    cs_blob(pid, CS_OPS_IDENTITY)
}

/// The Team ID of the running code (absent for Apple and ad-hoc code).
pub fn cs_team(pid: Pid) -> Option<String> {
    cs_blob(pid, CS_OPS_TEAMID).filter(|t| t.chars().all(|c| c.is_ascii_alphanumeric()))
}

/// Whether `pid` is a live process (signal 0 reaches it, or it exists but
/// belongs to someone else).
pub fn exists(pid: Pid) -> bool {
    // SAFETY: signal 0 performs only the existence and permission checks.
    pid > 0 && (unsafe { libc::kill(pid as libc::pid_t, 0) } == 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM))
}

/// The process macOS holds responsible for `pid` (what TCC and Activity
/// Monitor use): the app an XPC service was launched for, the terminal for a
/// shell. The call is private API, so it is looked up at run time and its
/// absence is `None`.
pub fn responsible_pid(pid: Pid) -> Option<Pid> {
    type Responsible = unsafe extern "C" fn(libc::pid_t) -> libc::pid_t;
    static FN: std::sync::OnceLock<Option<Responsible>> = std::sync::OnceLock::new();
    let f = FN.get_or_init(|| {
        // SAFETY: a NUL-terminated name; RTLD_DEFAULT searches every loaded image.
        let sym = unsafe { libc::dlsym(libc::RTLD_DEFAULT, c"responsibility_get_pid_responsible_for_pid".as_ptr()) };
        // SAFETY: the symbol has this signature on every macOS that exports it.
        (!sym.is_null()).then(|| unsafe { std::mem::transmute::<*mut c_void, Responsible>(sym) })
    });
    // SAFETY: takes and returns a pid; fails with -1.
    let r = unsafe { (*f)?(pid as libc::pid_t) };
    (r > 0).then_some(r as Pid)
}

/// Command-line-free process name, for processes we cannot inspect.
pub fn name(pid: Pid) -> Option<String> {
    let mut buf = [0u8; 256];
    // SAFETY: fixed buffer.
    let n = unsafe { libc::proc_name(pid as c_int, buf.as_mut_ptr() as *mut c_void, buf.len() as u32) };
    if n <= 0 {
        return None;
    }
    CStr::from_bytes_until_nul(&buf).ok().map(|c| c.to_string_lossy().into_owned()).or_else(|| Some(String::from_utf8_lossy(&buf[..n as usize]).into_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inspects_own_process() {
        let me = std::process::id();
        assert!(list_pids().contains(&me));
        let b = bsd_info(me).unwrap();
        assert!(b.start > 1_600_000_000_000);
        assert!(kinfo_layout_ok(), "kinfo_proc offsets match this OS");
        // launchd (root) is readable through the sysctl fallback.
        let l = bsd_info(1).unwrap();
        assert_eq!((l.ppid, l.uid), (0, 0));
        assert_eq!(l.name, "launchd");
        assert!(exe_path(me).is_some());
        assert!(cpu_ns(me).is_some());
        assert!(!mapped_paths(me).is_empty(), "the test binary maps at least itself and dyld");
        // Test binaries are ad-hoc signed by the linker on Apple Silicon.
        let flags = cs_status(me).unwrap();
        assert!(flags & (CS_ADHOC | CS_LINKER_SIGNED) != 0, "{flags:#x}");
        assert!(cs_identity(me).is_some());
        assert!(cs_team(me).is_none());
        // launchd is Apple platform code.
        assert!(cs_status(1).is_some_and(|f| f & CS_PLATFORM_BINARY != 0));
        assert!(responsible_pid(me).is_some(), "someone (the terminal, say) is responsible for us");
    }
}
