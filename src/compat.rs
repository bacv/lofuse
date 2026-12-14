pub const WIRE_EIO: u32 = 5;

pub const WIRE_O_ACCMODE: u32 = 3;

pub const WIRE_O_RDONLY: u32 = 0;

pub const WIRE_O_CREAT: u32 = 0o100;

pub const WIRE_O_EXCL: u32 = 0o200;

pub const WIRE_O_TRUNC: u32 = 0o1000;

pub const WIRE_O_APPEND: u32 = 0o2000;

pub const WIRE_O_DIRECTORY: u32 = 0o200_000;

/// Linux `AT_REMOVEDIR`, as Tunlinkat carries it.
pub const WIRE_AT_REMOVEDIR: u32 = 0x200;

/// On Linux the local numbers are the wire numbers, so an errno missing from
/// [`ERRNOS`] still passes through unchanged.
const LOCAL_ERRNOS_ARE_WIRE: bool = cfg!(any(target_os = "linux", target_os = "android"));

/// Every errno both systems name, as `(wire, local)`. The wire numbers are
/// the generic Linux ones that 9P2000.L carries.
const ERRNOS: &[(u32, i32)] = &[
    (1, libc::EPERM),
    (2, libc::ENOENT),
    (3, libc::ESRCH),
    (4, libc::EINTR),
    (WIRE_EIO, libc::EIO),
    (6, libc::ENXIO),
    (7, libc::E2BIG),
    (8, libc::ENOEXEC),
    (9, libc::EBADF),
    (10, libc::ECHILD),
    (11, libc::EAGAIN),
    (12, libc::ENOMEM),
    (13, libc::EACCES),
    (14, libc::EFAULT),
    (15, libc::ENOTBLK),
    (16, libc::EBUSY),
    (17, libc::EEXIST),
    (18, libc::EXDEV),
    (19, libc::ENODEV),
    (20, libc::ENOTDIR),
    (21, libc::EISDIR),
    (22, libc::EINVAL),
    (23, libc::ENFILE),
    (24, libc::EMFILE),
    (25, libc::ENOTTY),
    (26, libc::ETXTBSY),
    (27, libc::EFBIG),
    (28, libc::ENOSPC),
    (29, libc::ESPIPE),
    (30, libc::EROFS),
    (31, libc::EMLINK),
    (32, libc::EPIPE),
    (33, libc::EDOM),
    (34, libc::ERANGE),
    (35, libc::EDEADLK),
    (36, libc::ENAMETOOLONG),
    (37, libc::ENOLCK),
    (38, libc::ENOSYS),
    (39, libc::ENOTEMPTY),
    (40, libc::ELOOP),
    (42, libc::ENOMSG),
    (43, libc::EIDRM),
    (60, libc::ENOSTR),
    (61, libc::ENODATA),
    (62, libc::ETIME),
    (63, libc::ENOSR),
    (66, libc::EREMOTE),
    (67, libc::ENOLINK),
    (71, libc::EPROTO),
    (72, libc::EMULTIHOP),
    (74, libc::EBADMSG),
    (75, libc::EOVERFLOW),
    (84, libc::EILSEQ),
    (87, libc::EUSERS),
    (88, libc::ENOTSOCK),
    (89, libc::EDESTADDRREQ),
    (90, libc::EMSGSIZE),
    (91, libc::EPROTOTYPE),
    (92, libc::ENOPROTOOPT),
    (93, libc::EPROTONOSUPPORT),
    (94, libc::ESOCKTNOSUPPORT),
    (95, libc::EOPNOTSUPP),
    // Linux has one number for both; macOS has two, so from the wire 95
    // becomes the entry above.
    (95, libc::ENOTSUP),
    (96, libc::EPFNOSUPPORT),
    (97, libc::EAFNOSUPPORT),
    (98, libc::EADDRINUSE),
    (99, libc::EADDRNOTAVAIL),
    (100, libc::ENETDOWN),
    (101, libc::ENETUNREACH),
    (102, libc::ENETRESET),
    (103, libc::ECONNABORTED),
    (104, libc::ECONNRESET),
    (105, libc::ENOBUFS),
    (106, libc::EISCONN),
    (107, libc::ENOTCONN),
    (108, libc::ESHUTDOWN),
    (109, libc::ETOOMANYREFS),
    (110, libc::ETIMEDOUT),
    (111, libc::ECONNREFUSED),
    (112, libc::EHOSTDOWN),
    (113, libc::EHOSTUNREACH),
    (114, libc::EALREADY),
    (115, libc::EINPROGRESS),
    (116, libc::ESTALE),
    (122, libc::EDQUOT),
    (125, libc::ECANCELED),
    (130, libc::EOWNERDEAD),
    (131, libc::ENOTRECOVERABLE),
];

/// As `(wire, local)`. Local values come from `libc` because they differ
/// even between Linux architectures (`O_DIRECTORY` on arm64).
const OPEN_FLAGS: &[(u32, i32)] = &[
    (WIRE_O_CREAT, libc::O_CREAT),
    (WIRE_O_EXCL, libc::O_EXCL),
    (WIRE_O_TRUNC, libc::O_TRUNC),
    (WIRE_O_APPEND, libc::O_APPEND),
    (WIRE_O_DIRECTORY, libc::O_DIRECTORY),
];

#[must_use]
pub fn errno_to_wire(local: i32) -> u32 {
    ERRNOS
        .iter()
        .find(|&&(_, listed)| listed == local)
        .map_or_else(|| unlisted_errno_to_wire(local), |&(wire, _)| wire)
}

#[must_use]
pub fn errno_from_wire(wire: u32) -> i32 {
    ERRNOS
        .iter()
        .find(|&&(listed, _)| listed == wire)
        .map_or_else(|| unlisted_errno_from_wire(wire), |&(_, local)| local)
}

pub fn io_error_to_wire(err: &std::io::Error) -> u32 {
    err.raw_os_error().map_or(WIRE_EIO, errno_to_wire)
}

/// The access mode values (0, 1, 2) are the same on Linux and macOS.
#[must_use]
pub fn open_flags_to_wire(local: i32) -> u32 {
    let access = (local & libc::O_ACCMODE) as u32;

    OPEN_FLAGS
        .iter()
        .filter(|&&(_, flag)| local & flag != 0)
        .fold(access, |wire, &(flag, _)| wire | flag)
}

fn unlisted_errno_to_wire(local: i32) -> u32 {
    match u32::try_from(local) {
        Ok(wire) if LOCAL_ERRNOS_ARE_WIRE && wire > 0 => wire,
        _ => WIRE_EIO,
    }
}

fn unlisted_errno_from_wire(wire: u32) -> i32 {
    match i32::try_from(wire) {
        Ok(local) if LOCAL_ERRNOS_ARE_WIRE && local > 0 => local,
        _ => libc::EIO,
    }
}

#[cfg(test)]
mod tests {
    use std::io;

    use super::*;

    #[test]
    fn every_listed_errno_survives_the_round_trip() {
        for &(wire, local) in ERRNOS {
            assert_eq!(errno_to_wire(local), wire, "local {local}");
            assert_eq!(errno_to_wire(errno_from_wire(wire)), wire, "wire {wire}");
        }
    }

    #[test]
    fn unknown_errnos_become_eio() {
        assert_eq!(errno_to_wire(-1), WIRE_EIO);
        assert_eq!(errno_to_wire(0), WIRE_EIO);
        assert_eq!(errno_from_wire(0), libc::EIO);
        assert_eq!(errno_from_wire(u32::MAX), libc::EIO);
    }

    #[test]
    fn io_errors_without_an_errno_become_eio() {
        let err = io::Error::other("no errno");

        assert_eq!(io_error_to_wire(&err), WIRE_EIO);
    }

    #[test]
    fn io_errors_carry_their_errno() {
        let err = io::Error::from_raw_os_error(libc::ENOTEMPTY);

        assert_eq!(io_error_to_wire(&err), 39);
    }

    #[test]
    fn open_flags_keep_access_mode_and_translate_the_rest() {
        let local = libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_CLOEXEC;

        assert_eq!(open_flags_to_wire(local), 1 | WIRE_O_CREAT | WIRE_O_EXCL);
        assert_eq!(
            open_flags_to_wire(libc::O_RDWR | libc::O_APPEND),
            2 | WIRE_O_APPEND
        );
        assert_eq!(
            open_flags_to_wire(libc::O_RDONLY | libc::O_DIRECTORY | libc::O_TRUNC),
            WIRE_O_RDONLY | WIRE_O_DIRECTORY | WIRE_O_TRUNC
        );
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn wire_errnos_are_the_linux_numbers() {
        for &(wire, local) in ERRNOS {
            assert_eq!(wire, local as u32);
        }
        assert_eq!(errno_to_wire(libc::ENOKEY), libc::ENOKEY as u32);
        assert_eq!(errno_from_wire(libc::ENOKEY as u32), libc::ENOKEY);
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn wire_open_flags_are_the_linux_numbers() {
        for &(wire, local) in OPEN_FLAGS {
            assert_eq!(wire, local as u32);
        }
        assert_eq!(WIRE_O_ACCMODE, libc::O_ACCMODE as u32);
        assert_eq!(WIRE_AT_REMOVEDIR, libc::AT_REMOVEDIR as u32);
    }
}
