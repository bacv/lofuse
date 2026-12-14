use std::{
    collections::HashMap,
    ffi::OsStr,
    fs,
    fs::{DirBuilder, File, FileType, Metadata, OpenOptions, Permissions},
    io,
    io::{Read, Write},
    os::unix::{
        ffi::{OsStrExt as _, OsStringExt as _},
        fs::{
            DirBuilderExt as _, DirEntryExt as _, FileExt as _, FileTypeExt as _, MetadataExt as _,
            OpenOptionsExt as _, PermissionsExt as _,
        },
    },
    path::{Path, PathBuf},
    sync::Mutex,
};

use crate::{
    compat, sys, wire,
    wire::{Attr, DecodeError, DirEntry, Qid, Rmsg, SetAttr, Tmsg},
};

/// No set-user-ID, set-group-ID or sticky bits from the network.
const PERMISSION_BITS: u32 = 0o777;
/// Bytes of an Rreaddir message around its entries.
const READDIR_HEADER: u32 = 11;
const CHANGING_OPEN_FLAGS: u32 =
    compat::WIRE_O_ACCMODE | compat::WIRE_O_TRUNC | compat::WIRE_O_APPEND | compat::WIRE_O_CREAT;
const WRITE_ONLY: u32 = 1;

/// Linux errno values, as 9P2000.L carries them.
mod errno {
    pub const EPERM: u32 = 1;
    pub const EBADF: u32 = 9;
    pub const EXDEV: u32 = 18;
    pub const ENOTDIR: u32 = 20;
    pub const EISDIR: u32 = 21;
    pub const EINVAL: u32 = 22;
    pub const EROFS: u32 = 30;
    pub const ELOOP: u32 = 40;
    pub const EOPNOTSUPP: u32 = 95;
    pub const ESTALE: u32 = 116;
}

/// Linux `DT_*` values, as Rreaddir carries them.
mod dirent {
    pub const FIFO: u8 = 1;
    pub const CHAR: u8 = 2;
    pub const DIR: u8 = 4;
    pub const BLOCK: u8 = 6;
    pub const FILE: u8 = 8;
    pub const SYMLINK: u8 = 10;
    pub const SOCKET: u8 = 12;
}

#[derive(Debug, Clone)]
pub struct Share {
    /// Canonical path of the shared directory.
    pub root: PathBuf,
    device: u64,
}

/// How a peer's connection ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ending {
    /// The peer said that it will not come back.
    Left,
    Lost,
}

/// Why a request is answered with an error.
#[derive(Debug, thiserror::Error)]
enum Refusal {
    #[error("no such fid")]
    UnknownFid,
    #[error("the fid is not open")]
    NotOpen,
    #[error("not a plain name")]
    BadName,
    #[error("not a symbolic link")]
    NotSymlink,
    #[error("a message that cannot be decoded")]
    Malformed,
    #[error("a message that lofuse does not speak")]
    Unsupported,
    #[error("the share is read-only for this peer")]
    ReadOnly,
    #[error("on another file system than the share")]
    OtherDevice,
    #[error("not a directory")]
    NotDirectory,
    #[error("a directory")]
    IsDirectory,
    #[error("a symbolic link, which the host does not follow")]
    Symlink,
    #[error("neither a file, a directory nor a symbolic link")]
    Special,
    #[error("ownership cannot be changed")]
    Ownership,
    #[error("the file changed while it was being opened")]
    Moved,
    #[error(transparent)]
    Io(#[from] io::Error),
}

type Answer = Result<Rmsg, Refusal>;

enum Handle {
    File(File),
    /// The listing that Treaddir offsets count into, once read.
    Dir(Option<Vec<DirEntry>>),
}

/// Where a fid points, as names from the share's root.
struct Fid {
    path: PathBuf,
    handle: Option<Handle>,
}

/// The state of one connection.
struct Session<'a> {
    share: &'a Share,
    read_only: bool,
    msize: u32,
    fids: HashMap<u32, Fid>,
}

/// Serves `share` to one peer until its connection ends. `on_first` runs when
/// the peer's first request arrives.
pub fn serve(
    share: &Share,
    read_only: bool,
    mut reader: impl Read,
    writer: &Mutex<impl Write>,
    on_first: impl FnOnce(),
) -> Ending {
    let mut session = Session::new(share, read_only);
    let mut on_first = Some(on_first);

    loop {
        let Ok(body) = wire::read_message(&mut reader, wire::MAX_MSIZE) else {
            return Ending::Lost;
        };
        if body.first() == Some(&wire::TBYE) {
            return Ending::Left;
        }
        if let Some(first) = on_first.take() {
            first();
        }
        if send(writer, &session.answer(&body)).is_err() {
            return Ending::Lost;
        }
    }
}

fn send(writer: &Mutex<impl Write>, reply: &[u8]) -> io::Result<()> {
    let mut writer = writer.lock().unwrap();
    writer.write_all(reply)?;

    writer.flush()
}

fn valid_name(name: &[u8]) -> bool {
    !name.is_empty() && name != b"." && name != b".." && !name.contains(&b'/') && !name.contains(&0)
}

fn child(dir: &Path, name: &[u8]) -> Result<PathBuf, Refusal> {
    if !valid_name(name) {
        return Err(Refusal::BadName);
    }

    Ok(dir.join(OsStr::from_bytes(name)))
}

/// Where `path` is after `old` was renamed to `new`, if it was moved with it.
fn renamed(path: &Path, old: &Path, new: &Path) -> Option<PathBuf> {
    let rest = path.strip_prefix(old).ok()?;
    if rest.as_os_str().is_empty() {
        return Some(new.to_path_buf());
    }

    Some(new.join(rest))
}

/// Whether a request could change anything on the host.
const fn changes(msg: &Tmsg) -> bool {
    match msg {
        Tmsg::Lopen { flags, .. } => *flags & CHANGING_OPEN_FLAGS != 0,
        Tmsg::Setattr { .. }
        | Tmsg::Lcreate { .. }
        | Tmsg::Write { .. }
        | Tmsg::Mkdir { .. }
        | Tmsg::Symlink { .. }
        | Tmsg::Link { .. }
        | Tmsg::Renameat { .. }
        | Tmsg::Unlinkat { .. } => true,
        _ => false,
    }
}

fn qid_type(kind: FileType) -> u8 {
    if kind.is_dir() {
        wire::QT_DIR
    } else if kind.is_symlink() {
        wire::QT_SYMLINK
    } else {
        wire::QT_FILE
    }
}

fn dirent_type(kind: FileType) -> u8 {
    let types = [
        (kind.is_dir(), dirent::DIR),
        (kind.is_symlink(), dirent::SYMLINK),
        (kind.is_fifo(), dirent::FIFO),
        (kind.is_char_device(), dirent::CHAR),
        (kind.is_block_device(), dirent::BLOCK),
        (kind.is_socket(), dirent::SOCKET),
    ];

    types
        .into_iter()
        .find_map(|(is, ty)| is.then_some(ty))
        .unwrap_or(dirent::FILE)
}

fn qid(meta: &Metadata) -> Qid {
    Qid {
        ty: qid_type(meta.file_type()),
        version: 0,
        path: meta.ino(),
    }
}

fn attr(meta: &Metadata) -> Attr {
    Attr {
        valid: wire::GETATTR_BASIC,
        qid: qid(meta),
        mode: meta.mode(),
        uid: meta.uid(),
        gid: meta.gid(),
        nlink: meta.nlink(),
        rdev: meta.rdev(),
        size: meta.size(),
        blksize: meta.blksize(),
        blocks: meta.blocks(),
        atime_sec: meta.atime() as u64,
        atime_nsec: meta.atime_nsec() as u64,
        mtime_sec: meta.mtime() as u64,
        mtime_nsec: meta.mtime_nsec() as u64,
        ctime_sec: meta.ctime() as u64,
        ctime_nsec: meta.ctime_nsec() as u64,
        ..Attr::default()
    }
}

fn dir_entry(index: usize, entry: &fs::DirEntry, kind: FileType) -> DirEntry {
    DirEntry {
        qid: Qid {
            ty: qid_type(kind),
            version: 0,
            path: entry.ino(),
        },
        offset: index as u64 + 1,
        ty: dirent_type(kind),
        name: entry.file_name().into_vec(),
    }
}

/// The first entries that fit in `limit` bytes.
fn fitting(entries: &[DirEntry], limit: usize) -> Vec<DirEntry> {
    let mut used = 0;

    entries
        .iter()
        .take_while(|entry| {
            used += entry.wire_len();
            used <= limit
        })
        .cloned()
        .collect()
}

fn open_options(flags: u32) -> OpenOptions {
    let mut options = OpenOptions::new();
    match flags & compat::WIRE_O_ACCMODE {
        compat::WIRE_O_RDONLY => options.read(true),
        WRITE_ONLY => options.write(true),
        _ => options.read(true).write(true),
    };
    options.append(flags & compat::WIRE_O_APPEND != 0);

    options
}

/// Creating needs write access, whatever the peer asked for.
fn create_options(flags: u32, mode: u32) -> OpenOptions {
    let mut options = open_options(flags);
    options
        .write(true)
        .create_new(true)
        .mode(mode & PERMISSION_BITS);

    options
}

fn refuse_unless_file(meta: &Metadata) -> Result<(), Refusal> {
    if meta.is_file() {
        Ok(())
    } else if meta.is_dir() {
        Err(Refusal::IsDirectory)
    } else if meta.is_symlink() {
        Err(Refusal::Symlink)
    } else {
        Err(Refusal::Special)
    }
}

/// Opens the file that `meta` describes, and nothing that took its place.
/// Truncates only once that is known.
fn open_file(abs: &Path, meta: &Metadata, flags: u32) -> Result<File, Refusal> {
    refuse_unless_file(meta)?;
    let file = open_options(flags).open(abs)?;
    let opened = file.metadata()?;
    if (opened.dev(), opened.ino()) != (meta.dev(), meta.ino()) {
        return Err(Refusal::Moved);
    }
    if flags & compat::WIRE_O_TRUNC != 0 {
        file.set_len(0)?;
    }

    Ok(file)
}

fn change_mode(abs: &Path, meta: &Metadata, mode: u32) -> Result<(), Refusal> {
    if meta.is_symlink() {
        return Err(Refusal::Symlink);
    }
    fs::set_permissions(abs, Permissions::from_mode(mode & PERMISSION_BITS))?;

    Ok(())
}

fn resize(handle: Option<&Handle>, abs: &Path, meta: &Metadata, size: u64) -> Result<(), Refusal> {
    match handle {
        Some(Handle::File(file)) => file.set_len(size)?,
        _ => open_file(abs, meta, WRITE_ONLY)?.set_len(size)?,
    }

    Ok(())
}

const fn time(valid: u32, change: u32, given: u32, sec: u64, nsec: u64) -> sys::Time {
    if valid & change == 0 {
        sys::Time::Keep
    } else if valid & given == 0 {
        sys::Time::Now
    } else {
        sys::Time::At { sec, nsec }
    }
}

fn change_times(abs: &Path, attr: &SetAttr) -> io::Result<()> {
    let atime = time(
        attr.valid,
        wire::SETATTR_ATIME,
        wire::SETATTR_ATIME_SET,
        attr.atime_sec,
        attr.atime_nsec,
    );
    let mtime = time(
        attr.valid,
        wire::SETATTR_MTIME,
        wire::SETATTR_MTIME_SET,
        attr.mtime_sec,
        attr.mtime_nsec,
    );

    sys::set_times(abs, atime, mtime)
}

/// Fills `buffer` from `offset` on, unless the file ends first.
fn read_at(file: &File, buffer: &mut [u8], offset: u64) -> io::Result<usize> {
    let mut filled = 0;
    while filled < buffer.len() {
        match file.read_at(&mut buffer[filled..], offset + filled as u64) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => return Err(err),
        }
    }

    Ok(filled)
}

const fn tag_of(body: &[u8]) -> u16 {
    u16::from_le_bytes([body[1], body[2]])
}

impl Share {
    pub fn new(dir: &Path) -> io::Result<Self> {
        let root = dir.canonicalize()?;
        let meta = fs::metadata(&root)?;
        if !meta.is_dir() {
            return Err(io::ErrorKind::NotADirectory.into());
        }

        Ok(Self {
            root,
            device: meta.dev(),
        })
    }

    fn absolute(&self, path: &Path) -> PathBuf {
        self.root.join(path)
    }

    /// The entry at `abs` itself, if it is on the share's file system.
    fn inspect(&self, abs: &Path) -> Result<Metadata, Refusal> {
        let meta = fs::symlink_metadata(abs)?;
        if meta.dev() != self.device {
            return Err(Refusal::OtherDevice);
        }

        Ok(meta)
    }

    /// The entry at `path` itself, checked anew on every use: each step on
    /// the way must be a real directory on the share's file system, since
    /// what a fid named may have been replaced by a symbolic link since.
    fn locate(&self, path: &Path) -> Result<Metadata, Refusal> {
        let mut abs = self.root.clone();
        let mut meta = self.inspect(&abs)?;
        for name in path {
            if !meta.is_dir() {
                return Err(Refusal::NotDirectory);
            }
            abs.push(name);
            meta = self.inspect(&abs)?;
        }

        Ok(meta)
    }

    /// One step of a walk from the directory at `dir`.
    fn enter(
        &self,
        dir: &Path,
        meta: &Metadata,
        name: &[u8],
    ) -> Result<(PathBuf, Metadata), Refusal> {
        if !meta.is_dir() {
            return Err(Refusal::NotDirectory);
        }
        let path = child(dir, name)?;
        let meta = self.inspect(&self.absolute(&path))?;

        Ok((path, meta))
    }

    fn list(&self, path: &Path) -> Result<Vec<DirEntry>, Refusal> {
        if !self.locate(path)?.is_dir() {
            return Err(Refusal::NotDirectory);
        }
        let entries = fs::read_dir(self.absolute(path))?
            .filter_map(Result::ok)
            .filter_map(|entry| entry.file_type().ok().map(|kind| (entry, kind)))
            .enumerate()
            .map(|(index, (entry, kind))| dir_entry(index, &entry, kind))
            .collect();

        Ok(entries)
    }
}

impl Refusal {
    fn errno(&self) -> u32 {
        match self {
            Self::UnknownFid | Self::NotOpen => errno::EBADF,
            Self::BadName | Self::NotSymlink | Self::Malformed => errno::EINVAL,
            Self::Unsupported | Self::Special => errno::EOPNOTSUPP,
            Self::ReadOnly => errno::EROFS,
            Self::OtherDevice => errno::EXDEV,
            Self::NotDirectory => errno::ENOTDIR,
            Self::IsDirectory => errno::EISDIR,
            Self::Symlink => errno::ELOOP,
            Self::Ownership => errno::EPERM,
            Self::Moved => errno::ESTALE,
            Self::Io(err) => compat::io_error_to_wire(err),
        }
    }
}

impl From<DecodeError> for Refusal {
    fn from(err: DecodeError) -> Self {
        match err {
            DecodeError::Unsupported { .. } => Self::Unsupported,
            DecodeError::Malformed => Self::Malformed,
        }
    }
}

impl Fid {
    const fn at(path: PathBuf) -> Self {
        Self { path, handle: None }
    }
}

impl<'a> Session<'a> {
    fn new(share: &'a Share, read_only: bool) -> Self {
        Self {
            share,
            read_only,
            msize: wire::MAX_MSIZE,
            fids: HashMap::new(),
        }
    }

    /// The encoded reply to one message as [`wire::read_message`] returns it.
    fn answer(&mut self, body: &[u8]) -> Vec<u8> {
        let decoded = Tmsg::decode(body).map_err(Refusal::from);
        let reply = match decoded {
            Ok((_, msg)) => self.handle(msg),
            Err(refusal) => Err(refusal),
        };
        let reply = reply.unwrap_or_else(|refusal| Rmsg::Lerror {
            ecode: refusal.errno(),
        });

        reply.encode(tag_of(body))
    }

    fn handle(&mut self, msg: Tmsg) -> Answer {
        if self.read_only && changes(&msg) {
            return Err(Refusal::ReadOnly);
        }

        match msg {
            Tmsg::Version { msize, version } => Ok(self.version(msize, &version)),
            Tmsg::Attach { fid, .. } => self.attach(fid),
            Tmsg::Flush { .. } => Ok(Rmsg::Flush),
            Tmsg::Walk { fid, newfid, names } => self.walk(fid, newfid, &names),
            Tmsg::Clunk { fid } => self.clunk(fid),
            Tmsg::Statfs { fid } => self.statfs(fid),
            Tmsg::Getattr { fid, .. } => self.getattr(fid),
            Tmsg::Setattr { fid, attr } => self.setattr(fid, &attr),
            Tmsg::Lopen { fid, flags } => self.lopen(fid, flags),
            Tmsg::Lcreate {
                fid,
                name,
                flags,
                mode,
                ..
            } => self.lcreate(fid, &name, flags, mode),
            Tmsg::Read { fid, offset, count } => self.read(fid, offset, count),
            Tmsg::Write { fid, offset, data } => self.write(fid, offset, &data),
            Tmsg::Fsync { fid, datasync } => self.fsync(fid, datasync != 0),
            Tmsg::Readdir { fid, offset, count } => self.readdir(fid, offset, count),
            Tmsg::Mkdir {
                dfid, name, mode, ..
            } => self.mkdir(dfid, &name, mode),
            Tmsg::Symlink {
                dfid, name, target, ..
            } => self.symlink(dfid, &name, &target),
            Tmsg::Readlink { fid } => self.readlink(fid),
            Tmsg::Link { dfid, fid, name } => self.link(dfid, fid, &name),
            Tmsg::Renameat {
                olddirfid,
                oldname,
                newdirfid,
                newname,
            } => self.renameat(olddirfid, &oldname, newdirfid, &newname),
            Tmsg::Unlinkat {
                dirfid,
                name,
                flags,
            } => self.unlinkat(dirfid, &name, flags),
        }
    }

    fn fid(&self, fid: u32) -> Result<&Fid, Refusal> {
        self.fids.get(&fid).ok_or(Refusal::UnknownFid)
    }

    fn fid_mut(&mut self, fid: u32) -> Result<&mut Fid, Refusal> {
        self.fids.get_mut(&fid).ok_or(Refusal::UnknownFid)
    }

    fn file(&self, fid: u32) -> Result<&File, Refusal> {
        match &self.fid(fid)?.handle {
            Some(Handle::File(file)) => Ok(file),
            Some(Handle::Dir(_)) => Err(Refusal::IsDirectory),
            None => Err(Refusal::NotOpen),
        }
    }

    /// The path of a fid that names a directory now.
    fn directory(&self, fid: u32) -> Result<PathBuf, Refusal> {
        let path = &self.fid(fid)?.path;
        if !self.share.locate(path)?.is_dir() {
            return Err(Refusal::NotDirectory);
        }

        Ok(path.clone())
    }

    fn version(&mut self, msize: u32, version: &[u8]) -> Rmsg {
        self.fids.clear();
        self.msize = msize.min(wire::MAX_MSIZE);
        let version = if version == wire::VERSION {
            wire::VERSION
        } else {
            b"unknown"
        };

        Rmsg::Version {
            msize: self.msize,
            version: version.to_vec(),
        }
    }

    fn attach(&mut self, fid: u32) -> Answer {
        let qid = qid(&self.share.locate(Path::new(""))?);
        self.fids.insert(fid, Fid::at(PathBuf::new()));

        Ok(Rmsg::Attach { qid })
    }

    /// Walks as far as it can. Only a complete walk makes `newfid`.
    fn walk(&mut self, fid: u32, newfid: u32, names: &[Vec<u8>]) -> Answer {
        let mut path = self.fid(fid)?.path.clone();
        let mut meta = self.share.locate(&path)?;
        let mut qids = Vec::new();
        for name in names {
            match self.share.enter(&path, &meta, name) {
                Ok((next, next_meta)) => {
                    qids.push(qid(&next_meta));
                    (path, meta) = (next, next_meta);
                }
                Err(refusal) if qids.is_empty() => return Err(refusal),
                Err(_) => break,
            }
        }
        if qids.len() == names.len() {
            self.fids.insert(newfid, Fid::at(path));
        }

        Ok(Rmsg::Walk { qids })
    }

    fn clunk(&mut self, fid: u32) -> Answer {
        self.fids
            .remove(&fid)
            .map(|_| Rmsg::Clunk)
            .ok_or(Refusal::UnknownFid)
    }

    fn statfs(&self, fid: u32) -> Answer {
        self.fid(fid)?;

        Ok(Rmsg::Statfs(sys::statfs(&self.share.root)?))
    }

    fn getattr(&self, fid: u32) -> Answer {
        let entry = self.fid(fid)?;
        let meta = match &entry.handle {
            Some(Handle::File(file)) => file.metadata()?,
            _ => self.share.locate(&entry.path)?,
        };

        Ok(Rmsg::Getattr(attr(&meta)))
    }

    fn setattr(&self, fid: u32, attr: &SetAttr) -> Answer {
        if attr.valid & (wire::SETATTR_UID | wire::SETATTR_GID) != 0 {
            return Err(Refusal::Ownership);
        }
        let entry = self.fid(fid)?;
        let meta = self.share.locate(&entry.path)?;
        let abs = self.share.absolute(&entry.path);
        if attr.valid & wire::SETATTR_MODE != 0 {
            change_mode(&abs, &meta, attr.mode)?;
        }
        if attr.valid & wire::SETATTR_SIZE != 0 {
            resize(entry.handle.as_ref(), &abs, &meta, attr.size)?;
        }
        if attr.valid & (wire::SETATTR_ATIME | wire::SETATTR_MTIME) != 0 {
            change_times(&abs, attr)?;
        }

        Ok(Rmsg::Setattr)
    }

    fn lopen(&mut self, fid: u32, flags: u32) -> Answer {
        let path = &self.fid(fid)?.path;
        let meta = self.share.locate(path)?;
        let handle = if !meta.is_dir() {
            Handle::File(open_file(&self.share.absolute(path), &meta, flags)?)
        } else if flags & CHANGING_OPEN_FLAGS == 0 {
            Handle::Dir(None)
        } else {
            return Err(Refusal::IsDirectory);
        };
        self.fid_mut(fid)?.handle = Some(handle);

        Ok(Rmsg::Lopen {
            qid: qid(&meta),
            iounit: 0,
        })
    }

    /// Creates a file and opens `fid` on it. Without `O_EXCL` a file that
    /// is already there is opened instead.
    fn lcreate(&mut self, fid: u32, name: &[u8], flags: u32, mode: u32) -> Answer {
        let path = child(&self.directory(fid)?, name)?;
        let abs = self.share.absolute(&path);
        let file = match create_options(flags, mode).open(&abs) {
            Err(err)
                if err.kind() == io::ErrorKind::AlreadyExists
                    && flags & compat::WIRE_O_EXCL == 0 =>
            {
                open_file(&abs, &self.share.locate(&path)?, flags)?
            }
            created => created?,
        };
        let qid = qid(&file.metadata()?);
        let entry = self.fid_mut(fid)?;
        entry.path = path;
        entry.handle = Some(Handle::File(file));

        Ok(Rmsg::Lcreate { qid, iounit: 0 })
    }

    fn read(&self, fid: u32, offset: u64, count: u32) -> Answer {
        let file = self.file(fid)?;
        let count = count.min(self.msize.saturating_sub(wire::IO_HEADER));
        let mut data = vec![0u8; count as usize];
        let len = read_at(file, &mut data, offset)?;
        data.truncate(len);

        Ok(Rmsg::Read { data })
    }

    fn write(&self, fid: u32, offset: u64, data: &[u8]) -> Answer {
        self.file(fid)?.write_all_at(data, offset)?;

        Ok(Rmsg::Write {
            count: data.len() as u32,
        })
    }

    fn fsync(&self, fid: u32, datasync: bool) -> Answer {
        match &self.fid(fid)?.handle {
            Some(Handle::File(file)) if datasync => file.sync_data()?,
            Some(Handle::File(file)) => file.sync_all()?,
            Some(Handle::Dir(_)) => {}
            None => return Err(Refusal::NotOpen),
        }

        Ok(Rmsg::Fsync)
    }

    /// The directory listing of an open fid, read anew when the peer starts
    /// over from the beginning.
    fn listing(&mut self, fid: u32, fresh: bool) -> Result<&[DirEntry], Refusal> {
        let share = self.share;
        let entry = self.fid_mut(fid)?;
        let listing = match &mut entry.handle {
            Some(Handle::Dir(listing)) => listing,
            Some(Handle::File(_)) => return Err(Refusal::NotDirectory),
            None => return Err(Refusal::NotOpen),
        };
        if fresh || listing.is_none() {
            *listing = Some(share.list(&entry.path)?);
        }

        Ok(listing.as_deref().unwrap_or_default())
    }

    fn readdir(&mut self, fid: u32, offset: u64, count: u32) -> Answer {
        let limit = count.min(self.msize.saturating_sub(READDIR_HEADER)) as usize;
        let listing = self.listing(fid, offset == 0)?;
        let rest = listing.get(offset as usize..).unwrap_or_default();

        Ok(Rmsg::Readdir {
            entries: fitting(rest, limit),
        })
    }

    fn mkdir(&self, dfid: u32, name: &[u8], mode: u32) -> Answer {
        let abs = self.share.absolute(&child(&self.directory(dfid)?, name)?);
        DirBuilder::new()
            .mode(mode & PERMISSION_BITS)
            .create(&abs)?;

        Ok(Rmsg::Mkdir {
            qid: qid(&fs::symlink_metadata(&abs)?),
        })
    }

    fn symlink(&self, dfid: u32, name: &[u8], target: &[u8]) -> Answer {
        let abs = self.share.absolute(&child(&self.directory(dfid)?, name)?);
        std::os::unix::fs::symlink(OsStr::from_bytes(target), &abs)?;

        Ok(Rmsg::Symlink {
            qid: qid(&fs::symlink_metadata(&abs)?),
        })
    }

    fn readlink(&self, fid: u32) -> Answer {
        let path = &self.fid(fid)?.path;
        if !self.share.locate(path)?.is_symlink() {
            return Err(Refusal::NotSymlink);
        }
        let target = fs::read_link(self.share.absolute(path))?;

        Ok(Rmsg::Readlink {
            target: target.into_os_string().into_vec(),
        })
    }

    fn link(&self, dfid: u32, fid: u32, name: &[u8]) -> Answer {
        let new = child(&self.directory(dfid)?, name)?;
        let existing = &self.fid(fid)?.path;
        self.share.locate(existing)?;
        fs::hard_link(self.share.absolute(existing), self.share.absolute(&new))?;

        Ok(Rmsg::Link)
    }

    /// Renames, and moves every fid below the old name along.
    fn renameat(
        &mut self,
        olddirfid: u32,
        oldname: &[u8],
        newdirfid: u32,
        newname: &[u8],
    ) -> Answer {
        let old = child(&self.directory(olddirfid)?, oldname)?;
        let new = child(&self.directory(newdirfid)?, newname)?;
        self.share.locate(&old)?;
        fs::rename(self.share.absolute(&old), self.share.absolute(&new))?;
        for fid in self.fids.values_mut() {
            if let Some(path) = renamed(&fid.path, &old, &new) {
                fid.path = path;
            }
        }

        Ok(Rmsg::Renameat)
    }

    fn unlinkat(&self, dirfid: u32, name: &[u8], flags: u32) -> Answer {
        let abs = self.share.absolute(&child(&self.directory(dirfid)?, name)?);
        if flags & compat::WIRE_AT_REMOVEDIR == 0 {
            fs::remove_file(abs)?;
        } else {
            fs::remove_dir(abs)?;
        }

        Ok(Rmsg::Unlinkat)
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use super::*;

    const ROOT: u32 = 0;
    const OTHER: u32 = 1;

    /// A directory with a `shared` directory and a `secret` file beside it,
    /// removed when dropped.
    struct Place(PathBuf);

    impl Place {
        fn new() -> Self {
            let mut random = [0u8; 8];
            getrandom::fill(&mut random).unwrap();
            let name = format!("lofuse-server-{:016x}", u64::from_le_bytes(random));
            let path = std::env::temp_dir().join(name);
            fs::create_dir_all(path.join("shared")).unwrap();
            fs::write(path.join("secret"), "secret").unwrap();
            fs::write(path.join("shared/file"), "data").unwrap();

            Self(path.canonicalize().unwrap())
        }

        fn share(&self) -> Share {
            Share::new(&self.0.join("shared")).unwrap()
        }
    }

    impl Drop for Place {
        fn drop(&mut self) {
            drop(fs::remove_dir_all(&self.0));
        }
    }

    fn attached(share: &Share, read_only: bool) -> Session<'_> {
        let mut session = Session::new(share, read_only);
        session
            .handle(Tmsg::Attach {
                fid: ROOT,
                afid: wire::NOFID,
                uname: Vec::new(),
                aname: Vec::new(),
                n_uname: 0,
            })
            .unwrap();

        session
    }

    fn walk(names: &[&str]) -> Tmsg {
        Tmsg::Walk {
            fid: ROOT,
            newfid: OTHER,
            names: names.iter().map(|name| name.as_bytes().to_vec()).collect(),
        }
    }

    fn create(name: &str) -> Tmsg {
        Tmsg::Lcreate {
            fid: OTHER,
            name: name.as_bytes().to_vec(),
            flags: 1,
            mode: 0o644,
            gid: 0,
        }
    }

    fn errno(answer: Answer) -> u32 {
        answer.unwrap_err().errno()
    }

    #[test]
    fn names_are_single_plain_components() {
        for bad in [&b""[..], b".", b"..", b"a/b", b"/", b"a\0b"] {
            assert!(!valid_name(bad), "{bad:?}");
        }
        assert!(valid_name(b"..."));
        assert!(valid_name(b".hidden"));
    }

    #[test]
    fn fids_below_a_renamed_name_move_with_it() {
        let (old, new) = (Path::new("a/b"), Path::new("c"));
        assert_eq!(renamed(Path::new("a/b"), old, new), Some("c".into()));
        assert_eq!(renamed(Path::new("a/b/d"), old, new), Some("c/d".into()));
        assert_eq!(renamed(Path::new("a/bc"), old, new), None);
        assert_eq!(renamed(Path::new("a"), old, new), None);
    }

    #[test]
    fn nothing_outside_the_share_is_reachable() {
        let place = Place::new();
        symlink(place.0.join("secret"), place.0.join("shared/link")).unwrap();
        symlink("..", place.0.join("shared/up")).unwrap();
        let share = place.share();
        let mut session = attached(&share, false);

        assert_eq!(errno(session.handle(walk(&[".."]))), errno::EINVAL);
        let partial = session.handle(walk(&["up", "secret"])).unwrap();
        assert!(matches!(partial, Rmsg::Walk { ref qids } if qids.len() == 1));
        assert!(!session.fids.contains_key(&OTHER));

        session.handle(walk(&["link"])).unwrap();
        let open = Tmsg::Lopen {
            fid: OTHER,
            flags: 0,
        };
        assert_eq!(errno(session.handle(open)), errno::ELOOP);
        let setattr = Tmsg::Setattr {
            fid: OTHER,
            attr: SetAttr {
                valid: wire::SETATTR_SIZE,
                ..SetAttr::default()
            },
        };
        assert!(session.handle(setattr).is_err());
        assert_eq!(fs::read(place.0.join("secret")).unwrap(), b"secret");

        session.handle(walk(&[])).unwrap();
        assert_eq!(errno(session.handle(create("../outside"))), errno::EINVAL);
        assert!(!place.0.join("outside").exists());
    }

    #[test]
    fn a_directory_replaced_by_a_link_is_not_followed() {
        let place = Place::new();
        fs::create_dir_all(place.0.join("shared/dir")).unwrap();
        let share = place.share();
        let mut session = attached(&share, false);
        session.handle(walk(&["dir"])).unwrap();

        fs::remove_dir(place.0.join("shared/dir")).unwrap();
        symlink(&place.0, place.0.join("shared/dir")).unwrap();
        assert_eq!(errno(session.handle(create("planted"))), errno::ENOTDIR);
        assert!(!place.0.join("planted").exists());
    }

    #[test]
    fn a_read_only_peer_changes_nothing() {
        let place = Place::new();
        let share = place.share();
        let mut session = attached(&share, true);
        session.handle(walk(&[])).unwrap();
        let name = || b"file".to_vec();

        for msg in [
            create("new"),
            Tmsg::Lopen {
                fid: OTHER,
                flags: 2,
            },
            Tmsg::Lopen {
                fid: OTHER,
                flags: compat::WIRE_O_TRUNC,
            },
            Tmsg::Mkdir {
                dfid: ROOT,
                name: name(),
                mode: 0o755,
                gid: 0,
            },
            Tmsg::Unlinkat {
                dirfid: ROOT,
                name: name(),
                flags: 0,
            },
            Tmsg::Renameat {
                olddirfid: ROOT,
                oldname: name(),
                newdirfid: ROOT,
                newname: b"moved".to_vec(),
            },
            Tmsg::Setattr {
                fid: OTHER,
                attr: SetAttr {
                    valid: wire::SETATTR_MODE,
                    ..SetAttr::default()
                },
            },
        ] {
            assert_eq!(errno(session.handle(msg)), errno::EROFS);
        }
        assert_eq!(fs::read(place.0.join("shared/file")).unwrap(), b"data");
        assert_eq!(fs::read_dir(place.0.join("shared")).unwrap().count(), 1);
    }

    #[test]
    fn pipelined_requests_are_all_answered_in_order() {
        let place = Place::new();
        let share = place.share();
        let requests = [
            Tmsg::Version {
                msize: 8192,
                version: wire::VERSION.to_vec(),
            },
            Tmsg::Attach {
                fid: ROOT,
                afid: wire::NOFID,
                uname: Vec::new(),
                aname: Vec::new(),
                n_uname: 0,
            },
            walk(&["absent"]),
            walk(&["file"]),
            Tmsg::Lopen {
                fid: OTHER,
                flags: 0,
            },
            Tmsg::Read {
                fid: OTHER,
                offset: 1,
                count: 100,
            },
        ];
        let mut input: Vec<u8> = requests
            .iter()
            .enumerate()
            .flat_map(|(tag, msg)| msg.encode(tag as u16))
            .collect();
        input.extend_from_slice(&wire::bye(wire::TBYE, 0));
        let output = Mutex::new(Vec::new());
        let mut first = 0;

        let ending = serve(&share, false, input.as_slice(), &output, || first += 1);
        assert_eq!((ending, first), (Ending::Left, 1));
        let output = output.into_inner().unwrap();
        let mut replies = output.as_slice();
        for (index, request) in requests.iter().enumerate() {
            let body = wire::read_message(&mut replies, wire::MAX_MSIZE).unwrap();
            let (tag, reply) = Rmsg::decode(&body).unwrap();
            assert_eq!(usize::from(tag), index);
            assert!(reply.answers(request), "{reply:?}");
            if index == 2 {
                assert_eq!(reply, Rmsg::Lerror { ecode: 2 });
            }
            if index == 5 {
                assert_eq!(
                    reply,
                    Rmsg::Read {
                        data: b"ata".to_vec()
                    }
                );
            }
        }
        assert_eq!(replies, b"");

        let lost = serve(&share, false, &b""[..], &Mutex::new(Vec::new()), || {});
        assert_eq!(lost, Ending::Lost);
    }

    #[test]
    fn listings_resume_where_they_stopped() {
        let place = Place::new();
        for index in 0..20 {
            fs::write(place.0.join(format!("shared/entry-{index:02}")), "").unwrap();
        }
        let share = place.share();
        let mut session = attached(&share, false);
        session.handle(walk(&[])).unwrap();
        session
            .handle(Tmsg::Lopen {
                fid: OTHER,
                flags: 0,
            })
            .unwrap();

        let mut names = Vec::new();
        loop {
            let readdir = Tmsg::Readdir {
                fid: OTHER,
                offset: names.len() as u64,
                count: 100,
            };
            let Ok(Rmsg::Readdir { entries }) = session.handle(readdir) else {
                panic!("no listing");
            };
            if entries.is_empty() {
                break;
            }
            assert!(entries.iter().map(DirEntry::wire_len).sum::<usize>() <= 100);
            names.extend(entries.into_iter().map(|entry| entry.name));
        }
        names.sort();
        names.dedup();
        assert_eq!(names.len(), 21);
    }
}
