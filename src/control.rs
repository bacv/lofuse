use std::{
    env,
    ffi::OsString,
    fs, io,
    io::{Read, Write},
    os::unix::{
        ffi::{OsStrExt as _, OsStringExt as _},
        fs::{DirBuilderExt as _, MetadataExt as _},
    },
    path::{Path, PathBuf},
};

use crate::sys;

pub const CWD: u8 = b'd';

pub const ARG: u8 = b'a';

pub const END: u8 = b'.';

pub const OUT: u8 = b'o';

pub const ERR: u8 = b'e';

pub const EXIT: u8 = b'x';

const PRIVATE_MODE: u32 = 0o700;
const PERMISSION_BITS: u32 = 0o777;
/// Larger than any path, argument or line of output, so a length beyond it
/// means the stream is not speaking this protocol.
const MAX_FRAME_LEN: u32 = 1024 * 1024;
const HEADER_LEN: usize = 5;

#[derive(Debug, thiserror::Error)]
pub enum ControlError {
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error("{} must be a directory that only you can open", .0.display())]
    NotPrivate(PathBuf),
    #[error("malformed message on the control socket")]
    Malformed,
}

fn non_empty_var(name: &str) -> Option<PathBuf> {
    env::var_os(name)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

fn chosen_dir() -> PathBuf {
    non_empty_var("LOFUSE_DIR")
        .or_else(|| non_empty_var("XDG_RUNTIME_DIR").map(|runtime| runtime.join("lofuse")))
        .unwrap_or_else(|| env::temp_dir().join(format!("lofuse-{}", sys::uid())))
}

fn create_private(path: &Path) -> io::Result<()> {
    match fs::DirBuilder::new().mode(PRIVATE_MODE).create(path) {
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        result => result,
    }
}

fn is_private(metadata: &fs::Metadata) -> bool {
    metadata.is_dir()
        && metadata.uid() == sys::uid()
        && metadata.mode() & PERMISSION_BITS == PRIVATE_MODE
}

/// Where the server's socket, lock and log are.
pub fn dir() -> Result<PathBuf, ControlError> {
    let path = chosen_dir();
    create_private(&path)?;
    let metadata = fs::symlink_metadata(&path)?;
    if !is_private(&metadata) {
        return Err(ControlError::NotPrivate(path));
    }

    Ok(path)
}

pub fn write_frame(stream: &mut impl Write, kind: u8, bytes: &[u8]) -> io::Result<()> {
    let len = u32::try_from(bytes.len())
        .ok()
        .filter(|len| *len <= MAX_FRAME_LEN)
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
    let mut frame = Vec::with_capacity(HEADER_LEN + bytes.len());
    frame.push(kind);
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(bytes);

    stream.write_all(&frame)
}

pub fn read_frame(stream: &mut impl Read) -> Result<(u8, Vec<u8>), ControlError> {
    let mut header = [0u8; HEADER_LEN];
    stream.read_exact(&mut header)?;
    let [kind, len @ ..] = header;
    let len = u32::from_be_bytes(len);
    if len > MAX_FRAME_LEN {
        return Err(ControlError::Malformed);
    }
    let mut bytes = vec![0u8; len as usize];
    stream.read_exact(&mut bytes)?;

    Ok((kind, bytes))
}

pub fn send_request(stream: &mut impl Write, cwd: &Path, args: &[OsString]) -> io::Result<()> {
    write_frame(stream, CWD, cwd.as_os_str().as_bytes())?;
    for arg in args {
        write_frame(stream, ARG, arg.as_bytes())?;
    }

    write_frame(stream, END, &[])
}

pub fn read_request(stream: &mut impl Read) -> Result<(PathBuf, Vec<OsString>), ControlError> {
    let cwd = match read_frame(stream)? {
        (CWD, bytes) => PathBuf::from(OsString::from_vec(bytes)),
        _ => return Err(ControlError::Malformed),
    };
    let mut args = Vec::new();
    loop {
        match read_frame(stream)? {
            (ARG, bytes) => args.push(OsString::from_vec(bytes)),
            (END, _) => break,
            _ => return Err(ControlError::Malformed),
        }
    }

    Ok((cwd, args))
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    fn frames(parts: &[(u8, &[u8])]) -> Vec<u8> {
        let mut buffer = Vec::new();
        for (kind, bytes) in parts {
            write_frame(&mut buffer, *kind, bytes).unwrap();
        }

        buffer
    }

    #[test]
    fn request_round_trips_non_utf8_words() {
        let args = vec![
            OsString::from("share"),
            OsString::from_vec(vec![0xff, b'x']),
        ];
        let mut buffer = Vec::new();
        send_request(&mut buffer, Path::new("/home/me"), &args).unwrap();
        let (cwd, read_args) = read_request(&mut Cursor::new(buffer)).unwrap();
        assert_eq!(cwd, Path::new("/home/me"));
        assert_eq!(read_args, args);
    }

    #[test]
    fn request_must_start_with_cwd_and_end() {
        let without_cwd = frames(&[(ARG, b"list"), (END, b"")]);
        assert!(matches!(
            read_request(&mut Cursor::new(without_cwd)),
            Err(ControlError::Malformed)
        ));
        let unknown_kind = frames(&[(CWD, b"/"), (OUT, b"list")]);
        assert!(matches!(
            read_request(&mut Cursor::new(unknown_kind)),
            Err(ControlError::Malformed)
        ));
        let cut_short = frames(&[(CWD, b"/"), (ARG, b"list")]);
        assert!(matches!(
            read_request(&mut Cursor::new(cut_short)),
            Err(ControlError::Io(_))
        ));
    }

    #[test]
    fn oversized_frame_is_refused() {
        let mut header = vec![OUT];
        header.extend_from_slice(&(MAX_FRAME_LEN + 1).to_be_bytes());
        assert!(matches!(
            read_frame(&mut Cursor::new(header)),
            Err(ControlError::Malformed)
        ));
        let too_long = vec![0u8; MAX_FRAME_LEN as usize + 1];
        assert!(write_frame(&mut Vec::new(), OUT, &too_long).is_err());
    }

    #[test]
    fn only_a_private_directory_of_ours_is_accepted() {
        let base = env::temp_dir().join(format!("lofuse-control-test-{}", std::process::id()));
        let path = base.join("ctl");
        fs::create_dir_all(&base).unwrap();
        create_private(&path).unwrap();
        create_private(&path).unwrap();
        assert!(is_private(&fs::symlink_metadata(&path).unwrap()));
        fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o750)).unwrap();
        assert!(!is_private(&fs::symlink_metadata(&path).unwrap()));
        let link = base.join("link");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(!is_private(&fs::symlink_metadata(&link).unwrap()));
        fs::remove_dir_all(&base).unwrap();
    }
}
