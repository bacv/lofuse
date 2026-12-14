use std::{io, io::Read};

pub const VERSION: &[u8] = b"9P2000.L";

pub const NOFID: u32 = u32::MAX;

pub const NOTAG: u16 = u16::MAX;

/// Bytes of an Rread or Twrite message around its data.
pub const IO_HEADER: u32 = 24;

pub const MAX_MSIZE: u32 = 1024 * 1024 + IO_HEADER;

pub const MIN_MSIZE: u32 = 4096;

pub const QT_DIR: u8 = 0x80;

pub const QT_SYMLINK: u8 = 0x02;

pub const QT_FILE: u8 = 0x00;

/// Not 9P: how either end says, without a reply, that it is leaving for good.
pub const TBYE: u8 = 250;

pub const RBYE: u8 = 251;

pub const BYE_STOPPED: u8 = 1;

pub const BYE_KICKED: u8 = 2;

pub const GETATTR_BASIC: u64 = 0x7ff;

pub const SETATTR_MODE: u32 = 1 << 0;

pub const SETATTR_UID: u32 = 1 << 1;

pub const SETATTR_GID: u32 = 1 << 2;

pub const SETATTR_SIZE: u32 = 1 << 3;

pub const SETATTR_ATIME: u32 = 1 << 4;

pub const SETATTR_MTIME: u32 = 1 << 5;

pub const SETATTR_ATIME_SET: u32 = 1 << 7;

pub const SETATTR_MTIME_SET: u32 = 1 << 8;

/// size[4] type[1] tag[2]
const HEADER_LEN: usize = 7;

const SIZE_LEN: usize = 4;

const QID_LEN: usize = 13;

/// qid[13] offset[8] type[1] name length[2]
const DIR_ENTRY_FIXED_LEN: usize = QID_LEN + 8 + 1 + 2;

// Request types. In 9P every reply's type is its request's plus one.
const TLERROR: u8 = 6;
const TSTATFS: u8 = 8;
const TLOPEN: u8 = 12;
const TLCREATE: u8 = 14;
const TSYMLINK: u8 = 16;
const TREADLINK: u8 = 22;
const TGETATTR: u8 = 24;
const TSETATTR: u8 = 26;
const TREADDIR: u8 = 40;
const TFSYNC: u8 = 50;
const TLINK: u8 = 70;
const TMKDIR: u8 = 72;
const TRENAMEAT: u8 = 74;
const TUNLINKAT: u8 = 76;
const TVERSION: u8 = 100;
const TATTACH: u8 = 104;
const TFLUSH: u8 = 108;
const TWALK: u8 = 110;
const TREAD: u8 = 116;
const TWRITE: u8 = 118;
const TCLUNK: u8 = 120;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Qid {
    pub ty: u8,
    pub version: u32,
    pub path: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Attr {
    pub valid: u64,
    pub qid: Qid,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub nlink: u64,
    pub rdev: u64,
    pub size: u64,
    pub blksize: u64,
    pub blocks: u64,
    pub atime_sec: u64,
    pub atime_nsec: u64,
    pub mtime_sec: u64,
    pub mtime_nsec: u64,
    pub ctime_sec: u64,
    pub ctime_nsec: u64,
    pub btime_sec: u64,
    pub btime_nsec: u64,
    pub generation: u64,
    pub data_version: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SetAttr {
    pub valid: u32,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub size: u64,
    pub atime_sec: u64,
    pub atime_nsec: u64,
    pub mtime_sec: u64,
    pub mtime_nsec: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct StatFs {
    pub fs_type: u32,
    pub bsize: u32,
    pub blocks: u64,
    pub bfree: u64,
    pub bavail: u64,
    pub files: u64,
    pub ffree: u64,
    pub fsid: u64,
    pub namelen: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirEntry {
    pub qid: Qid,
    /// Where a later Treaddir resumes to get the entry after this one.
    pub offset: u64,
    pub ty: u8,
    pub name: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Tmsg {
    Version {
        msize: u32,
        version: Vec<u8>,
    },
    Attach {
        fid: u32,
        afid: u32,
        uname: Vec<u8>,
        aname: Vec<u8>,
        n_uname: u32,
    },
    Flush {
        oldtag: u16,
    },
    Walk {
        fid: u32,
        newfid: u32,
        names: Vec<Vec<u8>>,
    },
    Clunk {
        fid: u32,
    },
    Statfs {
        fid: u32,
    },
    Getattr {
        fid: u32,
        mask: u64,
    },
    Setattr {
        fid: u32,
        attr: SetAttr,
    },
    Lopen {
        fid: u32,
        flags: u32,
    },
    Lcreate {
        fid: u32,
        name: Vec<u8>,
        flags: u32,
        mode: u32,
        gid: u32,
    },
    Read {
        fid: u32,
        offset: u64,
        count: u32,
    },
    Write {
        fid: u32,
        offset: u64,
        data: Vec<u8>,
    },
    Fsync {
        fid: u32,
        datasync: u32,
    },
    Readdir {
        fid: u32,
        offset: u64,
        count: u32,
    },
    Mkdir {
        dfid: u32,
        name: Vec<u8>,
        mode: u32,
        gid: u32,
    },
    Symlink {
        dfid: u32,
        name: Vec<u8>,
        target: Vec<u8>,
        gid: u32,
    },
    Readlink {
        fid: u32,
    },
    Link {
        dfid: u32,
        fid: u32,
        name: Vec<u8>,
    },
    Renameat {
        olddirfid: u32,
        oldname: Vec<u8>,
        newdirfid: u32,
        newname: Vec<u8>,
    },
    Unlinkat {
        dirfid: u32,
        name: Vec<u8>,
        flags: u32,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rmsg {
    /// A Linux errno.
    Lerror {
        ecode: u32,
    },
    Version {
        msize: u32,
        version: Vec<u8>,
    },
    Attach {
        qid: Qid,
    },
    Flush,
    Walk {
        qids: Vec<Qid>,
    },
    Clunk,
    Statfs(StatFs),
    Getattr(Attr),
    Setattr,
    Lopen {
        qid: Qid,
        iounit: u32,
    },
    Lcreate {
        qid: Qid,
        iounit: u32,
    },
    Read {
        data: Vec<u8>,
    },
    Write {
        count: u32,
    },
    Fsync,
    Readdir {
        entries: Vec<DirEntry>,
    },
    Mkdir {
        qid: Qid,
    },
    Symlink {
        qid: Qid,
    },
    Readlink {
        target: Vec<u8>,
    },
    Link,
    Renameat,
    Unlinkat,
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum DecodeError {
    /// A well-formed message of a type that lofuse does not speak.
    #[error("unsupported message type {ty}")]
    Unsupported { tag: u16, ty: u8 },
    #[error("malformed message")]
    Malformed,
}

pub type Decoded<T> = Result<T, DecodeError>;

#[derive(Debug, thiserror::Error)]
enum FrameError {
    #[error("a message of {size} bytes is shorter than its header")]
    TooShort { size: u32 },
    #[error("a message of {size} bytes is over the limit of {max}")]
    TooLong { size: u32, max: u32 },
}

/// Builds the little-endian fields of a message in order.
#[derive(Default)]
struct Encoder(Vec<u8>);

/// Takes the little-endian fields of a message in order; never reads past
/// the end.
struct Decoder<'a>(&'a [u8]);

#[must_use]
pub fn bye(ty: u8, reason: u8) -> Vec<u8> {
    Encoder::message(ty, NOTAG).u8(reason).finish()
}

impl DirEntry {
    #[must_use]
    pub const fn wire_len(&self) -> usize {
        DIR_ENTRY_FIXED_LEN + self.name.len()
    }
}

impl From<DecodeError> for io::Error {
    fn from(err: DecodeError) -> Self {
        Self::new(io::ErrorKind::InvalidData, err)
    }
}

/// Reads one message and returns it without its size field.
pub fn read_message(reader: &mut impl Read, max_size: u32) -> io::Result<Vec<u8>> {
    let mut size = [0u8; SIZE_LEN];
    reader.read_exact(&mut size)?;
    let size = u32::from_le_bytes(size);
    if (size as usize) < HEADER_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            FrameError::TooShort { size },
        ));
    }
    if size > max_size {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            FrameError::TooLong {
                size,
                max: max_size,
            },
        ));
    }
    let mut body = vec![0u8; size as usize - SIZE_LEN];
    reader.read_exact(&mut body)?;

    Ok(body)
}

impl Tmsg {
    #[must_use]
    pub fn encode(&self, tag: u16) -> Vec<u8> {
        let e = Encoder::message(self.ty(), tag);
        match self {
            Self::Version { msize, version } => e.u32(*msize).bytes(version),
            Self::Attach {
                fid,
                afid,
                uname,
                aname,
                n_uname,
            } => e
                .u32(*fid)
                .u32(*afid)
                .bytes(uname)
                .bytes(aname)
                .u32(*n_uname),
            Self::Flush { oldtag } => e.u16(*oldtag),
            Self::Walk { fid, newfid, names } => e
                .u32(*fid)
                .u32(*newfid)
                .list(names, |e, name| e.bytes(name)),
            Self::Clunk { fid } | Self::Statfs { fid } | Self::Readlink { fid } => e.u32(*fid),
            Self::Getattr { fid, mask } => e.u32(*fid).u64(*mask),
            Self::Setattr { fid, attr } => e.u32(*fid).set_attr(attr),
            Self::Lopen { fid, flags } => e.u32(*fid).u32(*flags),
            Self::Lcreate {
                fid,
                name,
                flags,
                mode,
                gid,
            } => e.u32(*fid).bytes(name).u32(*flags).u32(*mode).u32(*gid),
            Self::Read { fid, offset, count } | Self::Readdir { fid, offset, count } => {
                e.u32(*fid).u64(*offset).u32(*count)
            }
            Self::Write { fid, offset, data } => e.u32(*fid).u64(*offset).data(data),
            Self::Fsync { fid, datasync } => e.u32(*fid).u32(*datasync),
            Self::Mkdir {
                dfid,
                name,
                mode,
                gid,
            } => e.u32(*dfid).bytes(name).u32(*mode).u32(*gid),
            Self::Symlink {
                dfid,
                name,
                target,
                gid,
            } => e.u32(*dfid).bytes(name).bytes(target).u32(*gid),
            Self::Link { dfid, fid, name } => e.u32(*dfid).u32(*fid).bytes(name),
            Self::Renameat {
                olddirfid,
                oldname,
                newdirfid,
                newname,
            } => e
                .u32(*olddirfid)
                .bytes(oldname)
                .u32(*newdirfid)
                .bytes(newname),
            Self::Unlinkat {
                dirfid,
                name,
                flags,
            } => e.u32(*dirfid).bytes(name).u32(*flags),
        }
        .finish()
    }

    /// Decodes a message as [`read_message`] returns it.
    pub fn decode(body: &[u8]) -> Decoded<(u16, Self)> {
        let (ty, tag, mut d) = Decoder::header(body)?;
        let msg = match ty {
            TVERSION => Self::Version {
                msize: d.u32()?,
                version: d.bytes()?,
            },
            TATTACH => Self::Attach {
                fid: d.u32()?,
                afid: d.u32()?,
                uname: d.bytes()?,
                aname: d.bytes()?,
                n_uname: d.u32()?,
            },
            TFLUSH => Self::Flush { oldtag: d.u16()? },
            TWALK => Self::Walk {
                fid: d.u32()?,
                newfid: d.u32()?,
                names: d.list(Decoder::bytes)?,
            },
            TCLUNK => Self::Clunk { fid: d.u32()? },
            TSTATFS => Self::Statfs { fid: d.u32()? },
            TGETATTR => Self::Getattr {
                fid: d.u32()?,
                mask: d.u64()?,
            },
            TSETATTR => Self::Setattr {
                fid: d.u32()?,
                attr: d.set_attr()?,
            },
            TLOPEN => Self::Lopen {
                fid: d.u32()?,
                flags: d.u32()?,
            },
            TLCREATE => Self::Lcreate {
                fid: d.u32()?,
                name: d.bytes()?,
                flags: d.u32()?,
                mode: d.u32()?,
                gid: d.u32()?,
            },
            TREAD => Self::Read {
                fid: d.u32()?,
                offset: d.u64()?,
                count: d.u32()?,
            },
            TWRITE => Self::Write {
                fid: d.u32()?,
                offset: d.u64()?,
                data: d.data()?.to_vec(),
            },
            TFSYNC => Self::Fsync {
                fid: d.u32()?,
                datasync: d.u32()?,
            },
            TREADDIR => Self::Readdir {
                fid: d.u32()?,
                offset: d.u64()?,
                count: d.u32()?,
            },
            TMKDIR => Self::Mkdir {
                dfid: d.u32()?,
                name: d.bytes()?,
                mode: d.u32()?,
                gid: d.u32()?,
            },
            TSYMLINK => Self::Symlink {
                dfid: d.u32()?,
                name: d.bytes()?,
                target: d.bytes()?,
                gid: d.u32()?,
            },
            TREADLINK => Self::Readlink { fid: d.u32()? },
            TLINK => Self::Link {
                dfid: d.u32()?,
                fid: d.u32()?,
                name: d.bytes()?,
            },
            TRENAMEAT => Self::Renameat {
                olddirfid: d.u32()?,
                oldname: d.bytes()?,
                newdirfid: d.u32()?,
                newname: d.bytes()?,
            },
            TUNLINKAT => Self::Unlinkat {
                dirfid: d.u32()?,
                name: d.bytes()?,
                flags: d.u32()?,
            },
            _ => return Err(DecodeError::Unsupported { tag, ty }),
        };
        d.finish()?;

        Ok((tag, msg))
    }

    const fn ty(&self) -> u8 {
        match self {
            Self::Version { .. } => TVERSION,
            Self::Attach { .. } => TATTACH,
            Self::Flush { .. } => TFLUSH,
            Self::Walk { .. } => TWALK,
            Self::Clunk { .. } => TCLUNK,
            Self::Statfs { .. } => TSTATFS,
            Self::Getattr { .. } => TGETATTR,
            Self::Setattr { .. } => TSETATTR,
            Self::Lopen { .. } => TLOPEN,
            Self::Lcreate { .. } => TLCREATE,
            Self::Read { .. } => TREAD,
            Self::Write { .. } => TWRITE,
            Self::Fsync { .. } => TFSYNC,
            Self::Readdir { .. } => TREADDIR,
            Self::Mkdir { .. } => TMKDIR,
            Self::Symlink { .. } => TSYMLINK,
            Self::Readlink { .. } => TREADLINK,
            Self::Link { .. } => TLINK,
            Self::Renameat { .. } => TRENAMEAT,
            Self::Unlinkat { .. } => TUNLINKAT,
        }
    }
}

impl Rmsg {
    #[must_use]
    pub fn encode(&self, tag: u16) -> Vec<u8> {
        let e = Encoder::message(self.request_ty() + 1, tag);
        match self {
            Self::Lerror { ecode } => e.u32(*ecode),
            Self::Version { msize, version } => e.u32(*msize).bytes(version),
            Self::Attach { qid } | Self::Mkdir { qid } | Self::Symlink { qid } => e.qid(*qid),
            Self::Walk { qids } => e.list(qids, |e, qid| e.qid(*qid)),
            Self::Statfs(statfs) => e.statfs(statfs),
            Self::Getattr(attr) => e.attr(attr),
            Self::Lopen { qid, iounit } | Self::Lcreate { qid, iounit } => e.qid(*qid).u32(*iounit),
            Self::Read { data } => e.data(data),
            Self::Write { count } => e.u32(*count),
            Self::Readdir { entries } => e.data(&Encoder::dir_entries(entries)),
            Self::Readlink { target } => e.bytes(target),
            Self::Flush
            | Self::Clunk
            | Self::Setattr
            | Self::Fsync
            | Self::Link
            | Self::Renameat
            | Self::Unlinkat => e,
        }
        .finish()
    }

    /// Decodes a message as [`read_message`] returns it.
    pub fn decode(body: &[u8]) -> Decoded<(u16, Self)> {
        let (ty, tag, mut d) = Decoder::header(body)?;
        let msg = match ty.wrapping_sub(1) {
            TLERROR => Self::Lerror { ecode: d.u32()? },
            TVERSION => Self::Version {
                msize: d.u32()?,
                version: d.bytes()?,
            },
            TATTACH => Self::Attach { qid: d.qid()? },
            TFLUSH => Self::Flush,
            TWALK => Self::Walk {
                qids: d.list(Decoder::qid)?,
            },
            TCLUNK => Self::Clunk,
            TSTATFS => Self::Statfs(d.statfs()?),
            TGETATTR => Self::Getattr(d.attr()?),
            TSETATTR => Self::Setattr,
            TLOPEN => Self::Lopen {
                qid: d.qid()?,
                iounit: d.u32()?,
            },
            TLCREATE => Self::Lcreate {
                qid: d.qid()?,
                iounit: d.u32()?,
            },
            TREAD => Self::Read {
                data: d.data()?.to_vec(),
            },
            TWRITE => Self::Write { count: d.u32()? },
            TFSYNC => Self::Fsync,
            TREADDIR => Self::Readdir {
                entries: Decoder(d.data()?).dir_entries()?,
            },
            TMKDIR => Self::Mkdir { qid: d.qid()? },
            TSYMLINK => Self::Symlink { qid: d.qid()? },
            TREADLINK => Self::Readlink { target: d.bytes()? },
            TLINK => Self::Link,
            TRENAMEAT => Self::Renameat,
            TUNLINKAT => Self::Unlinkat,
            _ => return Err(DecodeError::Unsupported { tag, ty }),
        };
        d.finish()?;

        Ok((tag, msg))
    }

    /// Whether this is the reply that `request` expects, or an error.
    #[must_use]
    pub const fn answers(&self, request: &Tmsg) -> bool {
        matches!(self, Self::Lerror { .. }) || self.request_ty() == request.ty()
    }

    /// The type of the request this replies to; the reply's own is one more.
    const fn request_ty(&self) -> u8 {
        match self {
            Self::Lerror { .. } => TLERROR,
            Self::Version { .. } => TVERSION,
            Self::Attach { .. } => TATTACH,
            Self::Flush => TFLUSH,
            Self::Walk { .. } => TWALK,
            Self::Clunk => TCLUNK,
            Self::Statfs(_) => TSTATFS,
            Self::Getattr(_) => TGETATTR,
            Self::Setattr => TSETATTR,
            Self::Lopen { .. } => TLOPEN,
            Self::Lcreate { .. } => TLCREATE,
            Self::Read { .. } => TREAD,
            Self::Write { .. } => TWRITE,
            Self::Fsync => TFSYNC,
            Self::Readdir { .. } => TREADDIR,
            Self::Mkdir { .. } => TMKDIR,
            Self::Symlink { .. } => TSYMLINK,
            Self::Readlink { .. } => TREADLINK,
            Self::Link => TLINK,
            Self::Renameat => TRENAMEAT,
            Self::Unlinkat => TUNLINKAT,
        }
    }
}

impl Encoder {
    fn message(ty: u8, tag: u16) -> Self {
        Self(vec![0; SIZE_LEN]).u8(ty).u16(tag)
    }

    /// Fills in the size field that [`Encoder::message`] left empty.
    fn finish(mut self) -> Vec<u8> {
        let size = u32::try_from(self.0.len()).unwrap_or(u32::MAX);
        self.0[..SIZE_LEN].copy_from_slice(&size.to_le_bytes());

        self.0
    }

    fn raw(mut self, bytes: &[u8]) -> Self {
        self.0.extend_from_slice(bytes);

        self
    }

    fn u8(self, value: u8) -> Self {
        self.raw(&[value])
    }

    fn u16(self, value: u16) -> Self {
        self.raw(&value.to_le_bytes())
    }

    fn u32(self, value: u32) -> Self {
        self.raw(&value.to_le_bytes())
    }

    fn u64(self, value: u64) -> Self {
        self.raw(&value.to_le_bytes())
    }

    // Names and link targets never reach 64 KiB, nor data 4 GiB; should one,
    // it is cut so that the message still says what it carries.

    /// A string: length[2] then the bytes.
    fn bytes(self, bytes: &[u8]) -> Self {
        let len = u16::try_from(bytes.len()).unwrap_or(u16::MAX);

        self.u16(len).raw(&bytes[..usize::from(len)])
    }

    /// count[4] then the bytes.
    fn data(self, data: &[u8]) -> Self {
        let len = u32::try_from(data.len()).unwrap_or(u32::MAX);

        self.u32(len).raw(&data[..len as usize])
    }

    /// count[2] then each item.
    fn list<T>(self, items: &[T], put: fn(Self, &T) -> Self) -> Self {
        let len = u16::try_from(items.len()).unwrap_or(u16::MAX);

        items[..usize::from(len)].iter().fold(self.u16(len), put)
    }

    fn qid(self, qid: Qid) -> Self {
        self.u8(qid.ty).u32(qid.version).u64(qid.path)
    }

    fn set_attr(self, attr: &SetAttr) -> Self {
        self.u32(attr.valid)
            .u32(attr.mode)
            .u32(attr.uid)
            .u32(attr.gid)
            .u64(attr.size)
            .u64(attr.atime_sec)
            .u64(attr.atime_nsec)
            .u64(attr.mtime_sec)
            .u64(attr.mtime_nsec)
    }

    fn attr(self, attr: &Attr) -> Self {
        self.u64(attr.valid)
            .qid(attr.qid)
            .u32(attr.mode)
            .u32(attr.uid)
            .u32(attr.gid)
            .u64(attr.nlink)
            .u64(attr.rdev)
            .u64(attr.size)
            .u64(attr.blksize)
            .u64(attr.blocks)
            .u64(attr.atime_sec)
            .u64(attr.atime_nsec)
            .u64(attr.mtime_sec)
            .u64(attr.mtime_nsec)
            .u64(attr.ctime_sec)
            .u64(attr.ctime_nsec)
            .u64(attr.btime_sec)
            .u64(attr.btime_nsec)
            .u64(attr.generation)
            .u64(attr.data_version)
    }

    fn statfs(self, statfs: &StatFs) -> Self {
        self.u32(statfs.fs_type)
            .u32(statfs.bsize)
            .u64(statfs.blocks)
            .u64(statfs.bfree)
            .u64(statfs.bavail)
            .u64(statfs.files)
            .u64(statfs.ffree)
            .u64(statfs.fsid)
            .u32(statfs.namelen)
    }

    fn dir_entry(self, entry: &DirEntry) -> Self {
        self.qid(entry.qid)
            .u64(entry.offset)
            .u8(entry.ty)
            .bytes(&entry.name)
    }

    fn dir_entries(entries: &[DirEntry]) -> Vec<u8> {
        entries.iter().fold(Self::default(), Self::dir_entry).0
    }
}

impl<'a> Decoder<'a> {
    /// Splits off type and tag; the size field is already gone.
    fn header(body: &'a [u8]) -> Decoded<(u8, u16, Self)> {
        let mut d = Self(body);

        Ok((d.u8()?, d.u16()?, d))
    }

    const fn finish(&self) -> Decoded<()> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(DecodeError::Malformed)
        }
    }

    fn take(&mut self, len: usize) -> Decoded<&'a [u8]> {
        let (taken, rest) = self.0.split_at_checked(len).ok_or(DecodeError::Malformed)?;
        self.0 = rest;

        Ok(taken)
    }

    fn array<const N: usize>(&mut self) -> Decoded<[u8; N]> {
        let (taken, rest) = self
            .0
            .split_first_chunk::<N>()
            .ok_or(DecodeError::Malformed)?;
        self.0 = rest;

        Ok(*taken)
    }

    fn u8(&mut self) -> Decoded<u8> {
        Ok(u8::from_le_bytes(self.array()?))
    }

    fn u16(&mut self) -> Decoded<u16> {
        Ok(u16::from_le_bytes(self.array()?))
    }

    fn u32(&mut self) -> Decoded<u32> {
        Ok(u32::from_le_bytes(self.array()?))
    }

    fn u64(&mut self) -> Decoded<u64> {
        Ok(u64::from_le_bytes(self.array()?))
    }

    fn bytes(&mut self) -> Decoded<Vec<u8>> {
        let len = self.u16()?;

        Ok(self.take(usize::from(len))?.to_vec())
    }

    fn data(&mut self) -> Decoded<&'a [u8]> {
        let len = self.u32()?;

        self.take(len as usize)
    }

    /// Grows only as items are read, so a false count cannot make it
    /// allocate more than the message holds.
    fn list<T>(&mut self, get: fn(&mut Self) -> Decoded<T>) -> Decoded<Vec<T>> {
        let count = self.u16()?;
        let mut items = Vec::new();
        for _ in 0..count {
            items.push(get(self)?);
        }

        Ok(items)
    }

    fn qid(&mut self) -> Decoded<Qid> {
        Ok(Qid {
            ty: self.u8()?,
            version: self.u32()?,
            path: self.u64()?,
        })
    }

    fn set_attr(&mut self) -> Decoded<SetAttr> {
        Ok(SetAttr {
            valid: self.u32()?,
            mode: self.u32()?,
            uid: self.u32()?,
            gid: self.u32()?,
            size: self.u64()?,
            atime_sec: self.u64()?,
            atime_nsec: self.u64()?,
            mtime_sec: self.u64()?,
            mtime_nsec: self.u64()?,
        })
    }

    fn attr(&mut self) -> Decoded<Attr> {
        Ok(Attr {
            valid: self.u64()?,
            qid: self.qid()?,
            mode: self.u32()?,
            uid: self.u32()?,
            gid: self.u32()?,
            nlink: self.u64()?,
            rdev: self.u64()?,
            size: self.u64()?,
            blksize: self.u64()?,
            blocks: self.u64()?,
            atime_sec: self.u64()?,
            atime_nsec: self.u64()?,
            mtime_sec: self.u64()?,
            mtime_nsec: self.u64()?,
            ctime_sec: self.u64()?,
            ctime_nsec: self.u64()?,
            btime_sec: self.u64()?,
            btime_nsec: self.u64()?,
            generation: self.u64()?,
            data_version: self.u64()?,
        })
    }

    fn statfs(&mut self) -> Decoded<StatFs> {
        Ok(StatFs {
            fs_type: self.u32()?,
            bsize: self.u32()?,
            blocks: self.u64()?,
            bfree: self.u64()?,
            bavail: self.u64()?,
            files: self.u64()?,
            ffree: self.u64()?,
            fsid: self.u64()?,
            namelen: self.u32()?,
        })
    }

    fn dir_entry(&mut self) -> Decoded<DirEntry> {
        Ok(DirEntry {
            qid: self.qid()?,
            offset: self.u64()?,
            ty: self.u8()?,
            name: self.bytes()?,
        })
    }

    /// Reads entries until the bytes run out.
    fn dir_entries(mut self) -> Decoded<Vec<DirEntry>> {
        let mut entries = Vec::new();
        while !self.0.is_empty() {
            entries.push(self.dir_entry()?);
        }

        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const QID: Qid = Qid {
        ty: QT_DIR,
        version: 7,
        path: 0x0102_0304_0506_0708,
    };

    fn all_tmsgs() -> Vec<Tmsg> {
        vec![
            Tmsg::Version {
                msize: MAX_MSIZE,
                version: VERSION.to_vec(),
            },
            Tmsg::Attach {
                fid: 1,
                afid: NOFID,
                uname: b"me".to_vec(),
                aname: b"".to_vec(),
                n_uname: 1000,
            },
            Tmsg::Flush { oldtag: 3 },
            Tmsg::Walk {
                fid: 1,
                newfid: 2,
                names: vec![b"a".to_vec(), b"bc".to_vec()],
            },
            Tmsg::Walk {
                fid: 1,
                newfid: 2,
                names: vec![],
            },
            Tmsg::Clunk { fid: 4 },
            Tmsg::Statfs { fid: 4 },
            Tmsg::Getattr {
                fid: 4,
                mask: GETATTR_BASIC,
            },
            Tmsg::Setattr {
                fid: 4,
                attr: SetAttr {
                    valid: SETATTR_MODE | SETATTR_MTIME,
                    mode: 0o644,
                    uid: 1,
                    gid: 2,
                    size: 3,
                    atime_sec: 4,
                    atime_nsec: 5,
                    mtime_sec: 6,
                    mtime_nsec: 7,
                },
            },
            Tmsg::Lopen { fid: 4, flags: 2 },
            Tmsg::Lcreate {
                fid: 4,
                name: b"new".to_vec(),
                flags: 1,
                mode: 0o600,
                gid: 9,
            },
            Tmsg::Read {
                fid: 4,
                offset: u64::MAX,
                count: 8192,
            },
            Tmsg::Write {
                fid: 4,
                offset: 10,
                data: vec![1, 2, 3],
            },
            Tmsg::Fsync {
                fid: 4,
                datasync: 1,
            },
            Tmsg::Readdir {
                fid: 4,
                offset: 2,
                count: 4096,
            },
            Tmsg::Mkdir {
                dfid: 4,
                name: b"dir".to_vec(),
                mode: 0o755,
                gid: 9,
            },
            Tmsg::Symlink {
                dfid: 4,
                name: b"link".to_vec(),
                target: b"../x".to_vec(),
                gid: 9,
            },
            Tmsg::Readlink { fid: 4 },
            Tmsg::Link {
                dfid: 4,
                fid: 5,
                name: b"hard".to_vec(),
            },
            Tmsg::Renameat {
                olddirfid: 4,
                oldname: b"a".to_vec(),
                newdirfid: 5,
                newname: b"b".to_vec(),
            },
            Tmsg::Unlinkat {
                dirfid: 4,
                name: b"gone".to_vec(),
                flags: 0x200,
            },
        ]
    }

    fn all_rmsgs() -> Vec<Rmsg> {
        vec![
            Rmsg::Lerror { ecode: 2 },
            Rmsg::Version {
                msize: MIN_MSIZE,
                version: VERSION.to_vec(),
            },
            Rmsg::Attach { qid: QID },
            Rmsg::Flush,
            Rmsg::Walk {
                qids: vec![QID, Qid::default()],
            },
            Rmsg::Clunk,
            Rmsg::Statfs(StatFs {
                fs_type: 1,
                bsize: 2,
                blocks: 3,
                bfree: 4,
                bavail: 5,
                files: 6,
                ffree: 7,
                fsid: 8,
                namelen: 255,
            }),
            Rmsg::Getattr(Attr {
                valid: GETATTR_BASIC,
                qid: QID,
                mode: 0o100_644,
                nlink: 1,
                size: 12345,
                mtime_sec: 1_700_000_000,
                data_version: u64::MAX,
                ..Attr::default()
            }),
            Rmsg::Setattr,
            Rmsg::Lopen {
                qid: QID,
                iounit: 0,
            },
            Rmsg::Lcreate {
                qid: QID,
                iounit: 4096,
            },
            Rmsg::Read {
                data: b"hello".to_vec(),
            },
            Rmsg::Write { count: 5 },
            Rmsg::Fsync,
            Rmsg::Readdir {
                entries: vec![
                    DirEntry {
                        qid: QID,
                        offset: 1,
                        ty: 4,
                        name: b"sub".to_vec(),
                    },
                    DirEntry {
                        qid: Qid::default(),
                        offset: 2,
                        ty: 8,
                        name: b"file.txt".to_vec(),
                    },
                ],
            },
            Rmsg::Readdir { entries: vec![] },
            Rmsg::Mkdir { qid: QID },
            Rmsg::Symlink { qid: QID },
            Rmsg::Readlink {
                target: b"/elsewhere".to_vec(),
            },
            Rmsg::Link,
            Rmsg::Renameat,
            Rmsg::Unlinkat,
        ]
    }

    fn framed(message: &[u8]) -> Vec<u8> {
        read_message(&mut &message[..], MAX_MSIZE).unwrap()
    }

    #[test]
    fn every_tmsg_round_trips() {
        for msg in all_tmsgs() {
            let body = framed(&msg.encode(42));
            assert_eq!(Tmsg::decode(&body), Ok((42, msg)));
        }
    }

    #[test]
    fn every_rmsg_round_trips() {
        for msg in all_rmsgs() {
            let body = framed(&msg.encode(42));
            assert_eq!(Rmsg::decode(&body), Ok((42, msg)));
        }
    }

    #[test]
    fn version_matches_the_9p_bytes() {
        let msg = Tmsg::Version {
            msize: 8192,
            version: VERSION.to_vec(),
        };
        let mut expected = vec![21, 0, 0, 0, 100, 0xff, 0xff, 0x00, 0x20, 0, 0, 8, 0];
        expected.extend_from_slice(b"9P2000.L");
        assert_eq!(msg.encode(NOTAG), expected);
    }

    #[test]
    fn every_cut_short_message_is_malformed() {
        let requests = all_tmsgs()
            .iter()
            .map(|msg| msg.encode(1))
            .collect::<Vec<_>>();
        let replies = all_rmsgs()
            .iter()
            .map(|msg| msg.encode(1))
            .collect::<Vec<_>>();
        for message in requests.iter().chain(&replies) {
            let body = &message[SIZE_LEN..];
            for len in 0..body.len() {
                assert_eq!(Tmsg::decode(&body[..len]).ok(), None);
                assert_eq!(Rmsg::decode(&body[..len]).ok(), None);
            }
        }
    }

    #[test]
    fn trailing_bytes_are_malformed() {
        let mut body = Tmsg::Clunk { fid: 1 }.encode(1)[SIZE_LEN..].to_vec();
        body.push(0);
        assert_eq!(Tmsg::decode(&body), Err(DecodeError::Malformed));
    }

    #[test]
    fn a_false_count_is_malformed() {
        let mut body = Rmsg::Read { data: vec![1; 4] }.encode(1)[SIZE_LEN..].to_vec();
        body[3..7].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(Rmsg::decode(&body), Err(DecodeError::Malformed));
        let walk = [111, 1, 0, 0xff, 0xff];
        assert_eq!(Rmsg::decode(&walk), Err(DecodeError::Malformed));
    }

    #[test]
    fn unknown_types_are_unsupported() {
        let tremove = [122, 9, 0, 1, 0, 0, 0];
        assert_eq!(
            Tmsg::decode(&tremove),
            Err(DecodeError::Unsupported { tag: 9, ty: 122 })
        );
        let rversion_as_request = [101, 9, 0];
        assert_eq!(
            Tmsg::decode(&rversion_as_request),
            Err(DecodeError::Unsupported { tag: 9, ty: 101 })
        );
        let tversion_as_reply = [100, 9, 0];
        assert_eq!(
            Rmsg::decode(&tversion_as_reply),
            Err(DecodeError::Unsupported { tag: 9, ty: 100 })
        );
    }

    #[test]
    fn read_message_enforces_the_size_limit() {
        let message = Tmsg::Clunk { fid: 1 }.encode(1);
        let size = message.len() as u32;
        assert!(read_message(&mut &message[..], size).is_ok());
        assert!(read_message(&mut &message[..], size - 1).is_err());
        assert!(read_message(&mut &[6u8, 0, 0, 0, 0, 0][..], MAX_MSIZE).is_err());
        assert!(read_message(&mut &message[..message.len() - 1], MAX_MSIZE).is_err());
    }

    #[test]
    fn bye_carries_its_reason_where_the_client_looks() {
        let body = framed(&bye(RBYE, BYE_KICKED));
        assert_eq!(body, [RBYE, 0xff, 0xff, BYE_KICKED]);
    }

    #[test]
    fn wire_len_is_the_encoded_length() {
        let entry = DirEntry {
            qid: QID,
            offset: 1,
            ty: 4,
            name: b"name".to_vec(),
        };
        assert_eq!(
            Encoder::dir_entries(core::slice::from_ref(&entry)).len(),
            entry.wire_len()
        );
    }

    #[test]
    fn replies_answer_their_own_request_or_any_as_errors() {
        let walk = Tmsg::Walk {
            fid: 1,
            newfid: 2,
            names: vec![],
        };
        assert!(Rmsg::Walk { qids: vec![] }.answers(&walk));
        assert!(Rmsg::Lerror { ecode: 2 }.answers(&walk));
        assert!(!Rmsg::Clunk.answers(&walk));
    }
}
