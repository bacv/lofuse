#![expect(
    unsafe_code,
    reason = "this module is the one place that calls the C library"
)]

use std::{
    ffi::CString,
    fs,
    fs::File,
    io, mem,
    mem::MaybeUninit,
    net::TcpStream,
    os::{
        fd::{AsRawFd as _, RawFd},
        unix::{ffi::OsStrExt as _, fs::MetadataExt as _},
    },
    path::Path,
    ptr,
    sync::atomic::{AtomicBool, Ordering},
};

use libc::c_int;

use crate::wire::StatFs;

/// Idle time, then probes: a silent peer is dropped after 30 + 3 * 10 s.
const KEEPALIVE_IDLE_SECS: c_int = 30;
const KEEPALIVE_INTERVAL_SECS: c_int = 10;
const KEEPALIVE_PROBES: c_int = 3;
/// How long sent data may stay unacknowledged; keepalive does not probe then.
const UNACKNOWLEDGED_LIMIT_SECS: c_int = 60;

#[cfg(target_vendor = "apple")]
const NAME_MAX: u32 = 255;
/// From `<netinet/tcp.h>`; the libc crate does not have it.
#[cfg(target_vendor = "apple")]
const TCP_RXT_CONNDROPTIME: c_int = 0x80;

static TERMINATED: AtomicBool = AtomicBool::new(false);

#[derive(Clone, Copy)]
pub enum Time {
    Keep,
    Now,
    At { sec: u64, nsec: u64 },
}

#[must_use]
pub fn uid() -> u32 {
    // SAFETY: getuid has no preconditions and cannot fail.
    unsafe { libc::getuid() }
}

#[must_use]
pub fn gid() -> u32 {
    // SAFETY: getgid has no preconditions and cannot fail.
    unsafe { libc::getgid() }
}

/// Takes the lock that marks the one running server. It is held until the
/// file is closed.
#[must_use]
pub fn lock(file: &File) -> bool {
    // SAFETY: the descriptor belongs to `file`, which outlives the call.
    unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) == 0 }
}

/// From now on SIGTERM and SIGINT only set what [`terminated`] returns, and
/// SIGHUP does nothing.
pub fn catch_signals() {
    let note = (note_termination as extern "C" fn(c_int) as *const ()).addr();
    set_signal_action(libc::SIGTERM, note);
    set_signal_action(libc::SIGINT, note);
    set_signal_action(libc::SIGHUP, libc::SIG_IGN);
}

#[must_use]
pub fn terminated() -> bool {
    TERMINATED.load(Ordering::Relaxed)
}

/// Makes a connection whose other end went away without closing it fail
/// within about a minute, idle or not.
pub fn keepalive(stream: &TcpStream) -> io::Result<()> {
    let fd = stream.as_raw_fd();
    set_socket_option(fd, libc::SOL_SOCKET, libc::SO_KEEPALIVE, 1)?;
    set_socket_option(
        fd,
        libc::IPPROTO_TCP,
        libc::TCP_KEEPINTVL,
        KEEPALIVE_INTERVAL_SECS,
    )?;
    set_socket_option(fd, libc::IPPROTO_TCP, libc::TCP_KEEPCNT, KEEPALIVE_PROBES)?;

    set_dead_peer_limits(fd)
}

/// Sets the times of `path` itself, even if it is a symbolic link.
pub fn set_times(path: &Path, atime: Time, mtime: Time) -> io::Result<()> {
    let path = c_path(path)?;
    let times = [timespec(atime)?, timespec(mtime)?];
    // SAFETY: `path` is NUL-terminated and `times` holds the two entries
    // utimensat reads; both live until it returns.
    let result = unsafe {
        libc::utimensat(
            libc::AT_FDCWD,
            path.as_ptr(),
            times.as_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };

    check(result)
}

#[expect(
    clippy::allow_attributes,
    reason = "which of these casts are trivial differs between systems"
)]
#[allow(
    trivial_numeric_casts,
    clippy::cast_lossless,
    clippy::unnecessary_cast,
    reason = "the field types differ between systems"
)]
pub fn statfs(path: &Path) -> io::Result<StatFs> {
    let c_path = c_path(path)?;
    let mut raw = MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: `c_path` is NUL-terminated and `raw` has room for a statfs; both
    // live until the call returns.
    check(unsafe { libc::statfs(c_path.as_ptr(), raw.as_mut_ptr()) })?;
    // SAFETY: statfs succeeded, so it filled in `raw`.
    let raw = unsafe { raw.assume_init() };

    Ok(StatFs {
        fs_type: raw.f_type as u32,
        bsize: raw.f_bsize as u32,
        blocks: raw.f_blocks as u64,
        bfree: raw.f_bfree as u64,
        bavail: raw.f_bavail as u64,
        files: raw.f_files as u64,
        ffree: raw.f_ffree as u64,
        fsid: fs::metadata(path)?.dev(),
        namelen: name_max(&raw),
    })
}

extern "C" fn note_termination(_signal: c_int) {
    TERMINATED.store(true, Ordering::Relaxed);
}

fn set_signal_action(signal: c_int, handler: libc::sighandler_t) {
    // SAFETY: sigaction holds only integers, a signal set and, on some
    // systems, an optional function pointer; all zero is valid for each.
    let mut action: libc::sigaction = unsafe { mem::zeroed() };
    action.sa_sigaction = handler;
    action.sa_flags = libc::SA_RESTART;
    // SAFETY: `action.sa_mask` is a valid, writable signal set.
    unsafe { libc::sigemptyset(&raw mut action.sa_mask) };
    // SAFETY: `action` is fully initialised and its handler, if any, only
    // stores to an atomic, which is async-signal-safe.
    let result = unsafe { libc::sigaction(signal, &raw const action, ptr::null_mut()) };
    debug_assert_eq!(result, 0, "signal {signal} must accept a handler");
}

fn set_socket_option(fd: RawFd, level: c_int, name: c_int, value: c_int) -> io::Result<()> {
    // SAFETY: `value` is a live c_int and the length passed is its size.
    let result = unsafe {
        libc::setsockopt(
            fd,
            level,
            name,
            (&raw const value).cast(),
            size_of::<c_int>() as libc::socklen_t,
        )
    };

    check(result)
}

#[cfg(target_os = "linux")]
fn set_dead_peer_limits(fd: RawFd) -> io::Result<()> {
    set_socket_option(
        fd,
        libc::IPPROTO_TCP,
        libc::TCP_KEEPIDLE,
        KEEPALIVE_IDLE_SECS,
    )?;
    let limit_ms = UNACKNOWLEDGED_LIMIT_SECS * 1000;

    set_socket_option(fd, libc::IPPROTO_TCP, libc::TCP_USER_TIMEOUT, limit_ms)
}

#[cfg(target_vendor = "apple")]
fn set_dead_peer_limits(fd: RawFd) -> io::Result<()> {
    set_socket_option(
        fd,
        libc::IPPROTO_TCP,
        libc::TCP_KEEPALIVE,
        KEEPALIVE_IDLE_SECS,
    )?;

    set_socket_option(
        fd,
        libc::IPPROTO_TCP,
        TCP_RXT_CONNDROPTIME,
        UNACKNOWLEDGED_LIMIT_SECS,
    )
}

#[cfg(target_os = "linux")]
const fn name_max(raw: &libc::statfs) -> u32 {
    raw.f_namelen as u32
}

#[cfg(target_vendor = "apple")]
const fn name_max(_raw: &libc::statfs) -> u32 {
    NAME_MAX
}

fn timespec(time: Time) -> io::Result<libc::timespec> {
    let (tv_sec, tv_nsec) = match time {
        Time::Keep => (0, libc::UTIME_OMIT),
        Time::Now => (0, libc::UTIME_NOW),
        Time::At { sec, nsec } => (
            libc::time_t::try_from(sec).map_err(|_| invalid())?,
            libc::c_long::try_from(nsec).map_err(|_| invalid())?,
        ),
    };

    Ok(libc::timespec { tv_sec, tv_nsec })
}

fn c_path(path: &Path) -> io::Result<CString> {
    CString::new(path.as_os_str().as_bytes()).map_err(|_| invalid())
}

fn invalid() -> io::Error {
    io::Error::from_raw_os_error(libc::EINVAL)
}

fn check(result: c_int) -> io::Result<()> {
    if result == -1 {
        return Err(io::Error::last_os_error());
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use std::{
        env, fs::OpenOptions, net::TcpListener, os::unix::fs::symlink, path::PathBuf, process,
    };

    use super::*;

    struct Scratch(PathBuf);

    impl Scratch {
        fn new(label: &str) -> Self {
            let path = env::temp_dir().join(format!("lofuse-sys-{label}-{}", process::id()));
            drop(fs::remove_dir_all(&path));
            fs::create_dir_all(&path).unwrap();

            Self(path)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            drop(fs::remove_dir_all(&self.0));
        }
    }

    fn open(path: &Path) -> File {
        OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(path)
            .unwrap()
    }

    #[test]
    fn lock_is_held_until_its_file_closes() {
        let scratch = Scratch::new("lock");
        let path = scratch.0.join("lock");
        let first = open(&path);
        assert!(lock(&first));
        assert!(!lock(&open(&path)));
        drop(first);
        assert!(lock(&open(&path)));
    }

    #[test]
    fn set_times_changes_the_link_not_its_target() {
        let scratch = Scratch::new("times");
        let link = scratch.0.join("link");
        symlink("missing", &link).unwrap();
        set_times(&link, Time::Keep, Time::At { sec: 1000, nsec: 5 }).unwrap();
        let meta = fs::symlink_metadata(&link).unwrap();
        assert_eq!((meta.mtime(), meta.mtime_nsec()), (1000, 5));
    }

    #[test]
    fn set_times_keeps_what_it_is_told_to_keep() {
        let scratch = Scratch::new("keep");
        let file = scratch.0.join("file");
        File::create(&file).unwrap();
        set_times(
            &file,
            Time::At { sec: 2000, nsec: 0 },
            Time::At { sec: 3000, nsec: 0 },
        )
        .unwrap();
        set_times(&file, Time::Keep, Time::Now).unwrap();
        let meta = fs::symlink_metadata(&file).unwrap();
        assert_eq!(meta.atime(), 2000);
        assert!(meta.mtime() > 3000);
    }

    #[test]
    fn set_times_rejects_a_path_with_nul() {
        let err = set_times(Path::new("a\0b"), Time::Now, Time::Now).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::EINVAL));
    }

    #[test]
    fn statfs_describes_the_filesystem() {
        let dir = env::temp_dir();
        let stat = statfs(&dir).unwrap();
        assert!(stat.bsize > 0);
        assert!(stat.blocks >= stat.bfree);
        assert!(stat.namelen > 0);
        assert_eq!(stat.fsid, fs::metadata(&dir).unwrap().dev());
    }

    #[test]
    fn keepalive_applies_to_a_connection() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        keepalive(&stream).unwrap();
    }

    #[test]
    fn signals_only_set_the_flag() {
        catch_signals();
        // SAFETY: SIGHUP is ignored now, so raising it returns normally.
        assert_eq!(unsafe { libc::raise(libc::SIGHUP) }, 0);
        assert!(!terminated());
        // SAFETY: SIGTERM now runs a handler that only sets a flag.
        assert_eq!(unsafe { libc::raise(libc::SIGTERM) }, 0);
        assert!(terminated());
    }
}
