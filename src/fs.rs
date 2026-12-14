use std::{
    collections::{HashMap, HashSet},
    ffi::OsStr,
    io, mem,
    ops::Range,
    os::unix::ffi::OsStrExt as _,
    path::Path,
    sync::{
        Arc, Condvar, Mutex, MutexGuard,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use fuser::{
    AccessFlags, BackgroundSession, Config, Errno, FileAttr, FileHandle, FileType, Filesystem,
    FopenFlags, Generation, INodeNo, InitFlags, KernelConfig, LockOwner, MountOption, OpenAccMode,
    OpenFlags, Owner, RenameFlags, ReplyAttr, ReplyCreate, ReplyData, ReplyDirectory, ReplyEmpty,
    ReplyEntry, ReplyOpen, ReplyStatfs, ReplyWrite, Request, TimeOrNow, WriteFlags,
};

use crate::{
    client::{Client, ROOT_FID, Res},
    compat, sys, wire,
    wire::{Attr, DirEntry, Rmsg, SetAttr, StatFs, Tmsg},
};

const ROOT: u64 = INodeNo::ROOT.0;
const THREADS: usize = 16;
/// Small enough that a listing and the lookups of all its entries fit in
/// one pipeline without crowding out the tags other threads need.
const READDIR_BYTES: u32 = 32 * 1024;
const FIRST_READ: u32 = 256 * 1024;
const READ_AHEAD_BYTES: u32 = 4 * 1024 * 1024;
const WRITES_IN_FLIGHT: usize = 8;
const MISSING_LIMIT: usize = 4096;
const LISTINGS_LIMIT: usize = 1024;
/// More than any name takes in a directory listing.
const LONGEST_DIR_ENTRY: usize = 2048;
const REFRESH_WINDOW: Duration = Duration::from_secs(600);
const REFRESH_NAMES_LIMIT: usize = 4096;
const SMALL_FILE_BYTES: usize = 64 * 1024;
const SMALL_FILES_LIMIT: usize = 256;
const LISTING_ON_LOOKUP_LIMIT: usize = 2048;

const S_IFMT: u32 = 0o170_000;
const S_IFIFO: u32 = 0o010_000;
const S_IFCHR: u32 = 0o020_000;
const S_IFDIR: u32 = 0o040_000;
const S_IFBLK: u32 = 0o060_000;
const S_IFLNK: u32 = 0o120_000;
const S_IFSOCK: u32 = 0o140_000;
/// A directory entry's type is its mode's file type shifted down this far.
const DIRENT_TYPE_SHIFT: u32 = 12;

#[cfg(target_os = "macos")]
const WANTED: InitFlags = InitFlags::FUSE_ATOMIC_O_TRUNC;
#[cfg(not(target_os = "macos"))]
const WANTED: InitFlags = InitFlags::FUSE_ATOMIC_O_TRUNC.union(InitFlags::FUSE_PARALLEL_DIROPS);

/// A fid that the host forgets once nobody holds it any more.
struct Fid {
    client: Arc<Client>,
    id: u32,
}

struct CachedAttr {
    attr: Attr,
    at: Instant,
    epoch: u64,
}

struct Inode {
    fid: Arc<Fid>,
    parent: u64,
    lookups: u64,
    attr: Option<CachedAttr>,
    /// The epoch of the last change made to it through the mount.
    changed: u64,
}

/// An entry walked to and asked about before anyone looked it up.
struct Prefetched {
    fid: Arc<Fid>,
    attr: Attr,
    epoch: u64,
}

#[derive(Debug, PartialEq, Eq)]
enum Known<P> {
    Missing,
    Found(P),
    Unknown,
}

/// Every name of a directory when it was listed, with what was fetched
/// about each one and not yet used.
struct Listing<P> {
    at: Instant,
    names: HashMap<Vec<u8>, Option<P>>,
    /// What opening the directory shows, until a name in it changes.
    entries: Option<Arc<[Listed]>>,
}

/// What the mount knows about names without asking the host.
struct Names<P> {
    ttl: Duration,
    listings: HashMap<u64, Listing<P>>,
    missing: HashMap<(u64, Vec<u8>), Instant>,
    too_large_to_list: HashSet<u64>,
}

/// File data fetched ahead of the reads that want it.
struct ReadAhead {
    start: u64,
    data: Vec<u8>,
    at_end: bool,
    fetched: Instant,
    chunks: u32,
}

/// Data written but not yet confirmed by the host.
#[derive(Default)]
struct WriteBehind {
    pending: Vec<u8>,
    pending_at: u64,
    in_flight: Vec<Range<u64>>,
    failed: Option<Errno>,
}

struct OpenFile {
    ino: u64,
    fid: Fid,
    append: bool,
    reads: Mutex<ReadAhead>,
    writes: Mutex<WriteBehind>,
    written: Condvar,
}

/// The whole content of a small file as it was last read, so that opening
/// it again needs no answer from the host while the file is known not to
/// have changed. Git reads the same few files many times over.
struct SmallFile {
    data: Arc<[u8]>,
    version: FileVersion,
    epoch: u64,
}

type PrefetchedNames = HashMap<Vec<u8>, Prefetched>;

/// What tells one content of a file from the next.
#[derive(Clone, Copy, PartialEq, Eq)]
struct FileVersion {
    size: u64,
    mtime: (u64, u64),
    ctime: (u64, u64),
}

/// A listing that was asked for and not yet answered.
struct ListingRequest {
    ino: u64,
    dir: Arc<Fid>,
    cursor_id: u32,
    expected: Vec<Vec<u8>>,
    ids: Vec<u32>,
}

struct Listed {
    ino: u64,
    kind: FileType,
    name: Vec<u8>,
}

struct DirListing {
    entries: Arc<[Listed]>,
    unread: bool,
}

struct OpenDir {
    ino: u64,
    listing: Mutex<DirListing>,
}

pub struct LoFs {
    client: Arc<Client>,
    cache: Duration,
    uid: u32,
    gid: u32,
    root_path: u64,
    inodes: Mutex<HashMap<u64, Inode>>,
    names: Mutex<Names<Prefetched>>,
    files: Mutex<HashMap<u64, Arc<OpenFile>>>,
    small_files: Mutex<HashMap<u64, SmallFile>>,
    /// Held by the one listing that brings the other directories up to date.
    refreshing: Mutex<()>,
    dirs: Mutex<HashMap<u64, Arc<OpenDir>>>,
    next_handle: AtomicU64,
    /// Counts the changes made through the mount, so that attributes fetched
    /// before a change are not trusted after it.
    epoch: AtomicU64,
    ended: Arc<AtomicBool>,
}

/// A mounted share. Dropping it unmounts.
pub struct Mount {
    _session: BackgroundSession,
    ended: Arc<AtomicBool>,
}

/// The host's inode numbers, with the share's root and inode 1 swapped,
/// since FUSE knows the root as 1.
const fn kernel_ino(host: u64, root: u64) -> u64 {
    if host == root {
        ROOT
    } else if host == ROOT {
        root
    } else {
        host
    }
}

fn fresh(at: Instant, now: Instant, ttl: Duration) -> bool {
    now.saturating_duration_since(at) < ttl
}

fn errno(code: i32) -> Errno {
    Errno::from_i32(code)
}

fn reply_done(reply: Res<Rmsg>) -> Result<(), Errno> {
    reply.map(drop).map_err(errno)
}

/// Whether the host had no more entries to send: it fills each reply, so one
/// with room left for another entry is the last.
fn ends_listing(batch: &[DirEntry]) -> bool {
    let used: usize = batch.iter().map(DirEntry::wire_len).sum();

    used + LONGEST_DIR_ENTRY <= READDIR_BYTES as usize
}

fn reply_attr(reply: Res<Rmsg>) -> Result<Attr, Errno> {
    match reply.map_err(errno)? {
        Rmsg::Getattr(attr) => Ok(attr),
        _ => Err(Errno::EIO),
    }
}

fn reply_data(reply: Res<Rmsg>) -> Result<Vec<u8>, Errno> {
    match reply.map_err(errno)? {
        Rmsg::Read { data } => Ok(data),
        _ => Err(Errno::EIO),
    }
}

fn reply_entries(reply: Res<Rmsg>) -> Result<Vec<DirEntry>, Errno> {
    match reply.map_err(errno)? {
        Rmsg::Readdir { entries } => Ok(entries),
        _ => Err(Errno::EIO),
    }
}

fn next_reply(replies: &mut impl Iterator<Item = Res<Rmsg>>) -> Res<Rmsg> {
    replies.next().unwrap_or_else(|| Err(Errno::EIO.code()))
}

const fn file_kind(mode: u32) -> FileType {
    match mode & S_IFMT {
        S_IFDIR => FileType::Directory,
        S_IFLNK => FileType::Symlink,
        S_IFIFO => FileType::NamedPipe,
        S_IFSOCK => FileType::Socket,
        S_IFCHR => FileType::CharDevice,
        S_IFBLK => FileType::BlockDevice,
        _ => FileType::RegularFile,
    }
}

fn system_time(sec: u64, nsec: u64) -> SystemTime {
    Duration::from_secs(sec)
        .checked_add(Duration::from_nanos(nsec))
        .and_then(|since| UNIX_EPOCH.checked_add(since))
        .unwrap_or(UNIX_EPOCH)
}

fn since_epoch(time: SystemTime) -> (u64, u64) {
    let since = time.duration_since(UNIX_EPOCH).unwrap_or_default();

    (since.as_secs(), u64::from(since.subsec_nanos()))
}

/// The valid bits and the time to send for one of the two times.
fn wire_time(time: TimeOrNow, given: u32, exact: u32) -> (u32, u64, u64) {
    match time {
        TimeOrNow::Now => (given, 0, 0),
        TimeOrNow::SpecificTime(time) => {
            let (sec, nsec) = since_epoch(time);

            (given | exact, sec, nsec)
        }
    }
}

fn wire_set_attr(
    mode: Option<u32>,
    size: Option<u64>,
    atime: Option<TimeOrNow>,
    mtime: Option<TimeOrNow>,
) -> SetAttr {
    let mut set = SetAttr::default();
    if let Some(mode) = mode {
        set.valid |= wire::SETATTR_MODE;
        set.mode = mode;
    }
    if let Some(size) = size {
        set.valid |= wire::SETATTR_SIZE;
        set.size = size;
    }
    if let Some(atime) = atime {
        let (valid, sec, nsec) = wire_time(atime, wire::SETATTR_ATIME, wire::SETATTR_ATIME_SET);
        set.valid |= valid;
        (set.atime_sec, set.atime_nsec) = (sec, nsec);
    }
    if let Some(mtime) = mtime {
        let (valid, sec, nsec) = wire_time(mtime, wire::SETATTR_MTIME, wire::SETATTR_MTIME_SET);
        set.valid |= valid;
        (set.mtime_sec, set.mtime_nsec) = (sec, nsec);
    }

    set
}

fn listed_dir(ino: u64, name: &[u8]) -> Listed {
    Listed {
        ino,
        kind: FileType::Directory,
        name: name.to_vec(),
    }
}

fn answer_attr(reply: ReplyAttr, ttl: Duration, result: Result<FileAttr, Errno>) {
    match result {
        Ok(attr) => reply.attr(&ttl, &attr),
        Err(err) => reply.error(err),
    }
}

fn answer_entry(reply: ReplyEntry, ttl: Duration, result: Result<FileAttr, Errno>) {
    match result {
        Ok(attr) => reply.entry(&ttl, &attr, Generation(0)),
        Err(err) => reply.error(err),
    }
}

fn answer_empty(reply: ReplyEmpty, result: Result<(), Errno>) {
    match result {
        Ok(()) => reply.ok(),
        Err(err) => reply.error(err),
    }
}

fn config(read_only: bool) -> Config {
    let access = if read_only {
        MountOption::RO
    } else {
        MountOption::RW
    };
    let mut config = Config::default();
    config.mount_options = vec![
        MountOption::FSName("lofuse".to_owned()),
        MountOption::Subtype("lofuse".to_owned()),
        MountOption::DefaultPermissions,
        access,
    ];
    config.n_threads = Some(THREADS);

    config
}

/// Mounts the share that `client` is attached to. `cache` is how long to trust
/// what the host last said about names and attributes.
pub fn mount(
    client: Arc<Client>,
    mountpoint: &Path,
    read_only: bool,
    cache: Duration,
) -> io::Result<Mount> {
    let ended = Arc::new(AtomicBool::new(false));
    let fs = LoFs::new(client, cache, Arc::clone(&ended));
    let session = fuser::spawn_mount(fs, mountpoint, &config(read_only))?;

    Ok(Mount {
        _session: session,
        ended,
    })
}

impl Mount {
    #[must_use]
    pub fn ended(&self) -> bool {
        self.ended.load(Ordering::SeqCst)
    }
}

impl Drop for Fid {
    fn drop(&mut self) {
        if self.id != ROOT_FID {
            self.client.send_only(&[Tmsg::Clunk { fid: self.id }]);
        }
    }
}

impl<P> Names<P> {
    fn new(ttl: Duration) -> Self {
        Self {
            ttl,
            listings: HashMap::new(),
            missing: HashMap::new(),
            too_large_to_list: HashSet::new(),
        }
    }

    /// Takes what is known about `name`, so that a prefetched entry is used
    /// once.
    fn known(&mut self, parent: u64, name: &[u8], now: Instant) -> Known<P> {
        let ttl = self.ttl;
        let missing = self.missing.get(&(parent, name.to_vec()));
        if missing.is_some_and(|&at| fresh(at, now, ttl)) {
            return Known::Missing;
        }
        let listing = self.listings.get_mut(&parent);
        let Some(listing) = listing.filter(|listing| fresh(listing.at, now, ttl)) else {
            return Known::Unknown;
        };

        listing.names.get_mut(name).map_or(Known::Missing, |found| {
            found.take().map_or(Known::Unknown, Known::Found)
        })
    }

    /// Whether to learn the whole directory for the sake of one name. Whoever
    /// asks for one name mostly asks for more, as git does for every file it
    /// tracks and many that do not exist, and one listing answers them all.
    fn is_worth_listing(&self, parent: u64, now: Instant) -> bool {
        let has_fresh_listing = self
            .listings
            .get(&parent)
            .is_some_and(|listing| fresh(listing.at, now, self.ttl));

        !self.ttl.is_zero() && !has_fresh_listing && !self.too_large_to_list.contains(&parent)
    }

    fn listed(
        &mut self,
        parent: u64,
        names: HashMap<Vec<u8>, Option<P>>,
        entries: Option<&Arc<[Listed]>>,
        now: Instant,
    ) {
        if self.ttl.is_zero() {
            return;
        }
        if names.len() > LISTING_ON_LOOKUP_LIMIT {
            self.too_large_to_list.insert(parent);
        }
        if self.listings.len() >= LISTINGS_LIMIT {
            let ttl = self.ttl;
            self.listings
                .retain(|_, listing| fresh(listing.at, now, ttl));
        }
        self.listings.insert(
            parent,
            Listing {
                at: now,
                names,
                entries: entries.cloned(),
            },
        );
    }

    fn not_found(&mut self, parent: u64, name: &[u8], now: Instant) {
        if self.ttl.is_zero() {
            return;
        }
        if self.missing.len() >= MISSING_LIMIT {
            let ttl = self.ttl;
            self.missing.retain(|_, &mut at| fresh(at, now, ttl));
        }
        self.missing.insert((parent, name.to_vec()), now);
    }

    /// The names of a directory when it was last listed, however long ago.
    fn names_listed_before(&self, parent: u64) -> Vec<Vec<u8>> {
        self.listings
            .get(&parent)
            .map_or_else(Vec::new, |listing| listing.names.keys().cloned().collect())
    }

    /// Directories listed within [`REFRESH_WINDOW`] whose listing is no
    /// longer trusted, newest first, up to [`REFRESH_NAMES_LIMIT`] names.
    fn stale_directories(&self, except: u64, now: Instant) -> Vec<u64> {
        let mut stale: Vec<(Instant, u64, usize)> = self
            .listings
            .iter()
            .filter(|&(&ino, listing)| {
                ino != except
                    && !fresh(listing.at, now, self.ttl)
                    && fresh(listing.at, now, REFRESH_WINDOW)
                    && !self.too_large_to_list.contains(&ino)
            })
            .map(|(&ino, listing)| (listing.at, ino, listing.names.len()))
            .collect();
        stale.sort_unstable_by_key(|&(at, ..)| std::cmp::Reverse(at));
        let mut names_left = REFRESH_NAMES_LIMIT;

        stale
            .into_iter()
            .take_while(|&(.., names)| {
                let fits = names <= names_left;
                names_left = names_left.saturating_sub(names);

                fits
            })
            .map(|(_, ino, _)| ino)
            .collect()
    }

    fn fresh_entries(&self, parent: u64, now: Instant) -> Option<Arc<[Listed]>> {
        let listing = self.listings.get(&parent)?;

        listing
            .entries
            .clone()
            .filter(|_| fresh(listing.at, now, self.ttl))
    }

    fn created(&mut self, parent: u64, name: &[u8]) {
        self.missing.remove(&(parent, name.to_vec()));
        if let Some(listing) = self.listings.get_mut(&parent) {
            listing.names.insert(name.to_vec(), None);
            listing.entries = None;
        }
    }

    fn removed(&mut self, parent: u64, name: &[u8], now: Instant) {
        if let Some(listing) = self.listings.get_mut(&parent) {
            listing.names.remove(name);
            listing.entries = None;
        }
        self.not_found(parent, name, now);
    }
}

impl FileVersion {
    const fn of(attr: &Attr) -> Self {
        Self {
            size: attr.size,
            mtime: (attr.mtime_sec, attr.mtime_nsec),
            ctime: (attr.ctime_sec, attr.ctime_nsec),
        }
    }
}

impl ReadAhead {
    fn empty() -> Self {
        Self {
            start: 0,
            data: Vec::new(),
            at_end: false,
            fetched: Instant::now(),
            chunks: 0,
        }
    }

    /// Joins the replies to reads of `unit` bytes each from `start` on. A
    /// short one marks the end of the file.
    fn assembled(start: u64, unit: u32, replies: Vec<Res<Rmsg>>) -> Result<Self, Errno> {
        let mut ahead = Self {
            start,
            chunks: replies.len() as u32,
            ..Self::empty()
        };
        for (index, reply) in replies.into_iter().enumerate() {
            match reply_data(reply) {
                Ok(chunk) => {
                    ahead.at_end = chunk.len() < unit as usize;
                    ahead.data.extend_from_slice(&chunk);
                }
                Err(err) if index == 0 => return Err(err),
                Err(_) => break,
            }
            if ahead.at_end {
                break;
            }
        }

        Ok(ahead)
    }

    const fn end(&self) -> u64 {
        self.start + self.data.len() as u64
    }

    /// What a read of `size` bytes at `offset` returns, if it is known.
    /// `trust_end` says whether the end of the file is still where it was.
    fn serve(&self, offset: u64, size: u32, trust_end: bool) -> Option<&[u8]> {
        let end = self.end();
        if offset < self.start || offset > end {
            return None;
        }
        let wanted = offset.saturating_add(u64::from(size));
        if wanted > end && !(self.at_end && trust_end) {
            return None;
        }
        let from = (offset - self.start) as usize;
        let to = (wanted.min(end) - self.start) as usize;

        Some(&self.data[from..to])
    }

    /// Reading on from what was fetched doubles how much is fetched next.
    fn next_chunks(&self, offset: u64, unit: u32) -> u32 {
        let most = (READ_AHEAD_BYTES / unit).max(1);

        if offset >= self.start && offset <= self.end() {
            (self.chunks * 2).clamp(1, most)
        } else {
            1
        }
    }
}

impl WriteBehind {
    const fn continues(&self, offset: u64) -> bool {
        !self.pending.is_empty() && self.pending_at + self.pending.len() as u64 == offset
    }

    /// Whether sending `range` now could let the host apply it out of order
    /// with a write still in flight, or send too much at once.
    fn must_wait(&self, range: &Range<u64>, append: bool) -> bool {
        let overlaps = self
            .in_flight
            .iter()
            .any(|other| other.start < range.end && range.start < other.end);

        overlaps
            || self.in_flight.len() >= WRITES_IN_FLIGHT
            || (append && !self.in_flight.is_empty())
    }
}

impl OpenFile {
    fn unit(&self) -> u32 {
        self.fid.client.io_unit()
    }

    fn read(&self, offset: u64, size: u32, ttl: Duration) -> Result<Vec<u8>, Errno> {
        let mut reads = self.reads.lock().unwrap();
        let trust_end = fresh(reads.fetched, Instant::now(), ttl);
        if let Some(data) = reads.serve(offset, size, trust_end) {
            return Ok(data.to_vec());
        }
        let unit = self.unit();
        let chunks = reads.next_chunks(offset, unit).max(size.div_ceil(unit));
        *reads = self.fetch(offset, chunks, unit)?;
        let data = reads.serve(offset, size, true).map(<[u8]>::to_vec);
        drop(reads);

        data.ok_or(Errno::EIO)
    }

    fn fetch(&self, offset: u64, chunks: u32, unit: u32) -> Result<ReadAhead, Errno> {
        let msgs: Vec<_> = (0..u64::from(chunks))
            .map(|index| Tmsg::Read {
                fid: self.fid.id,
                offset: offset + index * u64::from(unit),
                count: unit,
            })
            .collect();

        ReadAhead::assembled(offset, unit, self.fid.client.pipeline(&msgs))
    }

    fn forget_reads(&self) {
        *self.reads.lock().unwrap() = ReadAhead::empty();
    }

    /// Takes the data and answers at once; the host gets it in `io_unit`
    /// chunks, several at a time.
    fn write(self: &Arc<Self>, offset: u64, data: &[u8]) -> Result<(), Errno> {
        let unit = self.unit() as usize;
        let mut writes = self.writes.lock().unwrap();
        if let Some(err) = writes.failed.take() {
            return Err(err);
        }
        if !writes.continues(offset) {
            writes = self.send_pending(writes);
            writes.pending_at = offset;
        }
        // Held apart while full chunks go out, so that nobody sends the rest
        // ahead of them.
        let mut unsent = mem::take(&mut writes.pending);
        unsent.extend_from_slice(data);
        let mut at = writes.pending_at;
        while unsent.len() >= unit {
            let rest = unsent.split_off(unit);
            writes = self.send(writes, at, mem::replace(&mut unsent, rest));
            at += unit as u64;
        }
        writes.pending = unsent;
        writes.pending_at = at;
        drop(writes);

        Ok(())
    }

    fn send_pending<'a>(
        self: &'a Arc<Self>,
        mut writes: MutexGuard<'a, WriteBehind>,
    ) -> MutexGuard<'a, WriteBehind> {
        if writes.pending.is_empty() {
            return writes;
        }
        let chunk = mem::take(&mut writes.pending);
        let at = writes.pending_at;

        self.send(writes, at, chunk)
    }

    fn send<'a>(
        self: &'a Arc<Self>,
        writes: MutexGuard<'a, WriteBehind>,
        at: u64,
        chunk: Vec<u8>,
    ) -> MutexGuard<'a, WriteBehind> {
        let range = at..at + chunk.len() as u64;
        let mut writes = self
            .written
            .wait_while(writes, |writes| writes.must_wait(&range, self.append))
            .unwrap();
        writes.in_flight.push(range.clone());
        let file = Arc::clone(self);
        let sent = range.clone();
        let spawned = thread::Builder::new()
            .name("lofuse-write".into())
            .spawn(move || file.finish_write(&sent, chunk));
        if spawned.is_err() {
            writes.in_flight.retain(|other| *other != range);
            writes.failed.get_or_insert(Errno::EAGAIN);
        }

        writes
    }

    fn finish_write(&self, range: &Range<u64>, chunk: Vec<u8>) {
        let reply = self.fid.client.call(Tmsg::Write {
            fid: self.fid.id,
            offset: range.start,
            data: chunk,
        });
        self.record(range, &reply);
    }

    fn record(&self, range: &Range<u64>, reply: &Res<Rmsg>) {
        let failure = match reply {
            Ok(Rmsg::Write { count }) if u64::from(*count) == range.end - range.start => None,
            Ok(_) => Some(Errno::EIO),
            Err(code) => Some(errno(*code)),
        };
        let mut writes = self.writes.lock().unwrap();
        writes.in_flight.retain(|other| other != range);
        if let Some(failure) = failure {
            writes.failed.get_or_insert(failure);
        }
        drop(writes);
        self.written.notify_all();
    }

    /// Takes the data not sent yet, once nothing else is in flight, for the
    /// caller to send ahead of requests that must come after it.
    fn take_unsent(&self) -> Option<(Range<u64>, Tmsg)> {
        let writes = self.writes.lock().unwrap();
        let mut writes = self
            .written
            .wait_while(writes, |writes| !writes.in_flight.is_empty())
            .unwrap();
        if writes.pending.is_empty() {
            return None;
        }
        let data = mem::take(&mut writes.pending);
        let range = writes.pending_at..writes.pending_at + data.len() as u64;
        writes.in_flight.push(range.clone());
        drop(writes);
        let write = Tmsg::Write {
            fid: self.fid.id,
            offset: range.start,
            data,
        };

        Some((range, write))
    }

    /// Waits until the host has everything written so far.
    fn settle(self: &Arc<Self>) -> MutexGuard<'_, WriteBehind> {
        let writes = self.send_pending(self.writes.lock().unwrap());

        self.written
            .wait_while(writes, |writes| !writes.in_flight.is_empty())
            .unwrap()
    }

    fn drain(self: &Arc<Self>) -> Result<(), Errno> {
        self.settle().failed.take().map_or(Ok(()), Err)
    }
}

impl LoFs {
    fn new(client: Arc<Client>, cache: Duration, ended: Arc<AtomicBool>) -> Self {
        let root = Inode {
            fid: Arc::new(Fid {
                client: Arc::clone(&client),
                id: ROOT_FID,
            }),
            parent: ROOT,
            lookups: 1,
            attr: None,
            changed: 0,
        };

        Self {
            root_path: client.root().path,
            client,
            cache,
            uid: sys::uid(),
            gid: sys::gid(),
            inodes: Mutex::new(HashMap::from([(ROOT, root)])),
            names: Mutex::new(Names::new(cache)),
            files: Mutex::new(HashMap::new()),
            small_files: Mutex::new(HashMap::new()),
            refreshing: Mutex::new(()),
            dirs: Mutex::new(HashMap::new()),
            next_handle: AtomicU64::new(1),
            epoch: AtomicU64::new(0),
            ended,
        }
    }

    fn epoch(&self) -> u64 {
        self.epoch.load(Ordering::SeqCst)
    }

    /// Marks inodes that the mount just changed on the host, so that their
    /// attributes fetched before are no longer trusted. Returns the epoch from
    /// which they are trusted again.
    fn changed(&self, inos: &[u64]) -> u64 {
        let epoch = self.epoch.fetch_add(1, Ordering::SeqCst) + 1;
        let mut inodes = self.inodes.lock().unwrap();
        for ino in inos {
            if let Some(inode) = inodes.get_mut(ino) {
                inode.changed = epoch;
            }
        }
        drop(inodes);

        epoch
    }

    /// Whether attributes of `ino` fetched at `epoch` still hold.
    fn trusted(&self, ino: u64, epoch: u64) -> bool {
        let inodes = self.inodes.lock().unwrap();

        inodes.get(&ino).is_none_or(|inode| epoch >= inode.changed)
    }

    fn exchange<const N: usize>(&self, msgs: &[Tmsg; N]) -> [Res<Rmsg>; N] {
        self.client
            .pipeline(msgs)
            .try_into()
            .expect("one reply for each request")
    }

    /// Takes charge of a fid that `reply` to its walk created.
    fn adopt(&self, reply: Res<Rmsg>, id: u32) -> Result<Fid, Errno> {
        reply_done(reply)?;

        Ok(Fid {
            client: Arc::clone(&self.client),
            id,
        })
    }

    fn fid_of(&self, ino: u64) -> Result<Arc<Fid>, Errno> {
        let inodes = self.inodes.lock().unwrap();

        inodes
            .get(&ino)
            .map(|inode| Arc::clone(&inode.fid))
            .ok_or(Errno::ESTALE)
    }

    fn parent_of(&self, ino: u64) -> u64 {
        let inodes = self.inodes.lock().unwrap();

        inodes.get(&ino).map_or(ino, |inode| inode.parent)
    }

    const fn ino_of(&self, attr: &Attr) -> u64 {
        kernel_ino(attr.qid.path, self.root_path)
    }

    fn file_attr(&self, attr: &Attr) -> FileAttr {
        let mtime = system_time(attr.mtime_sec, attr.mtime_nsec);

        FileAttr {
            ino: INodeNo(self.ino_of(attr)),
            size: attr.size,
            blocks: attr.blocks,
            atime: system_time(attr.atime_sec, attr.atime_nsec),
            mtime,
            ctime: system_time(attr.ctime_sec, attr.ctime_nsec),
            crtime: mtime,
            kind: file_kind(attr.mode),
            perm: (attr.mode & 0o7777) as u16,
            nlink: u32::try_from(attr.nlink).unwrap_or(u32::MAX),
            uid: self.uid,
            gid: self.gid,
            rdev: 0,
            blksize: u32::try_from(attr.blksize).unwrap_or(u32::MAX),
            flags: 0,
        }
    }

    /// Counts a lookup of the inode that `fid` points to, which from now on
    /// is how the inode is reached.
    fn remember(&self, parent: u64, fid: Arc<Fid>, attr: Attr, epoch: u64) -> FileAttr {
        let ino = self.ino_of(&attr);
        let cached = CachedAttr {
            attr,
            at: Instant::now(),
            epoch,
        };
        let mut inodes = self.inodes.lock().unwrap();
        let inode = inodes.entry(ino).or_insert_with(|| Inode {
            fid: Arc::clone(&fid),
            parent,
            lookups: 0,
            attr: None,
            changed: 0,
        });
        inode.lookups += 1;
        inode.attr = Some(cached);
        let replaced = (ino != ROOT).then(|| {
            inode.parent = parent;

            mem::replace(&mut inode.fid, fid)
        });
        drop(inodes);
        drop(replaced);

        self.file_attr(&attr)
    }

    fn forget_inode(&self, ino: u64, count: u64) {
        if ino == ROOT {
            return;
        }
        let mut inodes = self.inodes.lock().unwrap();
        let unused = inodes.get_mut(&ino).is_some_and(|inode| {
            inode.lookups = inode.lookups.saturating_sub(count);

            inode.lookups == 0
        });
        let removed = unused.then(|| inodes.remove(&ino));
        drop(inodes);
        drop(removed);
    }

    fn store_attr(&self, ino: u64, attr: Attr, epoch: u64) {
        if let Some(inode) = self.inodes.lock().unwrap().get_mut(&ino) {
            inode.attr = Some(CachedAttr {
                attr,
                at: Instant::now(),
                epoch,
            });
        }
    }

    fn walk_to(&self, dir: &Fid, name: &[u8]) -> Result<(Arc<Fid>, Attr), Errno> {
        let id = self.client.new_fid();
        let [walked, attr] = self.exchange(&[
            Tmsg::Walk {
                fid: dir.id,
                newfid: id,
                names: vec![name.to_vec()],
            },
            Tmsg::Getattr {
                fid: id,
                mask: wire::GETATTR_BASIC,
            },
        ]);
        let fid = self.adopt(walked, id)?;

        Ok((Arc::new(fid), reply_attr(attr)?))
    }

    fn look_up(&self, parent: u64, name: &[u8]) -> Result<FileAttr, Errno> {
        let known = self
            .names
            .lock()
            .unwrap()
            .known(parent, name, Instant::now());
        if let Some(answer) = self.answer_from_known(parent, known) {
            return answer;
        }
        if let Some(answer) = self.look_up_in_listing(parent, name) {
            return answer;
        }
        let dir = self.fid_of(parent)?;
        let epoch = self.epoch();
        let walked = self.walk_to(&dir, name);
        if walked.as_ref().is_err_and(|err| *err == Errno::ENOENT) {
            self.names
                .lock()
                .unwrap()
                .not_found(parent, name, Instant::now());
        }
        let (fid, attr) = walked?;

        Ok(self.remember(parent, fid, attr, epoch))
    }

    fn answer_from_known(
        &self,
        parent: u64,
        known: Known<Prefetched>,
    ) -> Option<Result<FileAttr, Errno>> {
        match known {
            Known::Missing => Some(Err(Errno::ENOENT)),
            Known::Found(found) if self.trusted(self.ino_of(&found.attr), found.epoch) => Some(Ok(
                self.remember(parent, found.fid, found.attr, found.epoch),
            )),
            Known::Found(_) | Known::Unknown => None,
        }
    }

    /// Lists the directory if that is likely to save round trips, and
    /// answers from the listing.
    fn look_up_in_listing(&self, parent: u64, name: &[u8]) -> Option<Result<FileAttr, Errno>> {
        let is_worth_listing = self
            .names
            .lock()
            .unwrap()
            .is_worth_listing(parent, Instant::now());
        if !is_worth_listing || self.list(parent).is_err() {
            return None;
        }
        let known = self
            .names
            .lock()
            .unwrap()
            .known(parent, name, Instant::now());

        self.answer_from_known(parent, known)
    }

    fn attr_of(&self, ino: u64) -> Result<FileAttr, Errno> {
        let epoch = self.epoch();
        let (fid, cached) = self.cached_attr(ino)?;
        if let Some(attr) = cached {
            return Ok(self.file_attr(&attr));
        }
        let getattr = Tmsg::Getattr {
            fid: fid.id,
            mask: wire::GETATTR_BASIC,
        };
        let mut replies = self.after_writes(ino, vec![getattr]).into_iter();
        let attr = reply_attr(next_reply(&mut replies))?;
        self.store_attr(ino, attr, epoch);

        Ok(self.file_attr(&attr))
    }

    /// The inode's fid, and its attributes if they can still be trusted.
    fn cached_attr(&self, ino: u64) -> Result<(Arc<Fid>, Option<Attr>), Errno> {
        let inodes = self.inodes.lock().unwrap();
        let inode = inodes.get(&ino).ok_or(Errno::ESTALE)?;
        let trusted = |cached: &&CachedAttr| {
            cached.epoch >= inode.changed && fresh(cached.at, Instant::now(), self.cache)
        };
        let cached = inode
            .attr
            .as_ref()
            .filter(trusted)
            .map(|cached| cached.attr);
        let fid = Arc::clone(&inode.fid);
        drop(inodes);

        Ok((fid, cached))
    }

    /// Changes attributes after the writes held back, and reads them back,
    /// in one round trip.
    fn set_attr(&self, ino: u64, set: SetAttr) -> Result<FileAttr, Errno> {
        let fid = self.fid_of(ino)?;
        let epoch = self.epoch();
        let setting = set.valid != 0;
        let mut msgs = vec![Tmsg::Getattr {
            fid: fid.id,
            mask: wire::GETATTR_BASIC,
        }];
        if setting {
            let setattr = Tmsg::Setattr {
                fid: fid.id,
                attr: set,
            };
            msgs.insert(0, setattr);
        }
        let mut replies = self.after_writes(ino, msgs).into_iter();
        if setting {
            reply_done(next_reply(&mut replies))?;
        }
        let attr = reply_attr(next_reply(&mut replies))?;
        let epoch = if setting { self.changed(&[ino]) } else { epoch };
        if set.valid & wire::SETATTR_SIZE != 0 {
            self.forget_reads(ino);
        }
        self.store_attr(ino, attr, epoch);

        Ok(self.file_attr(&attr))
    }

    /// Sends `msgs` after the writes that the open files of `ino` hold back,
    /// in one round trip, and returns the replies to `msgs`.
    fn after_writes(&self, ino: u64, msgs: Vec<Tmsg>) -> Vec<Res<Rmsg>> {
        let mut sent = Vec::new();
        let mut all = Vec::new();
        for file in self.files_of(ino) {
            if let Some((range, write)) = file.take_unsent() {
                all.push(write);
                sent.push((file, range));
            }
        }
        all.extend(msgs);
        let mut replies = self.client.pipeline(&all).into_iter();
        for (file, range) in &sent {
            file.record(range, &next_reply(&mut replies));
        }

        replies.collect()
    }

    /// Sends `request`, which makes `name` in `parent`, and looks the new
    /// entry up in the same round trip.
    fn make(
        &self,
        parent: u64,
        name: &[u8],
        request: impl FnOnce(u32) -> Tmsg,
    ) -> Result<FileAttr, Errno> {
        let dir = self.fid_of(parent)?;
        let id = self.client.new_fid();
        let [made, walked, attr] = self.exchange(&[
            request(dir.id),
            Tmsg::Walk {
                fid: dir.id,
                newfid: id,
                names: vec![name.to_vec()],
            },
            Tmsg::Getattr {
                fid: id,
                mask: wire::GETATTR_BASIC,
            },
        ]);
        let fid = self.adopt(walked, id);
        reply_done(made)?;
        let fid = fid?;
        let attr = reply_attr(attr)?;
        let ino = self.ino_of(&attr);
        let epoch = self.changed(&[parent, ino]);
        let mut names = self.names.lock().unwrap();
        names.created(parent, name);
        if file_kind(attr.mode) == FileType::Directory {
            names.listed(ino, HashMap::new(), None, Instant::now());
        }
        drop(names);

        Ok(self.remember(parent, Arc::new(fid), attr, epoch))
    }

    fn remove(&self, parent: u64, name: &[u8], flags: u32) -> Result<(), Errno> {
        let dir = self.fid_of(parent)?;
        reply_done(self.client.call(Tmsg::Unlinkat {
            dirfid: dir.id,
            name: name.to_vec(),
            flags,
        }))?;
        self.changed(&[parent]);
        self.names
            .lock()
            .unwrap()
            .removed(parent, name, Instant::now());

        Ok(())
    }

    fn move_entry(
        &self,
        (parent, name): (u64, &[u8]),
        (new_parent, new_name): (u64, &[u8]),
    ) -> Result<(), Errno> {
        let from = self.fid_of(parent)?;
        let to = self.fid_of(new_parent)?;
        reply_done(self.client.call(Tmsg::Renameat {
            olddirfid: from.id,
            oldname: name.to_vec(),
            newdirfid: to.id,
            newname: new_name.to_vec(),
        }))?;
        self.changed(&[parent, new_parent]);
        let mut names = self.names.lock().unwrap();
        names.removed(parent, name, Instant::now());
        names.created(new_parent, new_name);
        drop(names);

        Ok(())
    }

    fn files_of(&self, ino: u64) -> Vec<Arc<OpenFile>> {
        let files = self.files.lock().unwrap();

        files
            .values()
            .filter(|file| file.ino == ino)
            .map(Arc::clone)
            .collect()
    }

    fn settle_inode(&self, ino: u64) {
        for file in self.files_of(ino) {
            drop(file.settle());
        }
    }

    fn forget_reads(&self, ino: u64) {
        for file in self.files_of(ino) {
            file.forget_reads();
        }
    }

    fn file(&self, fh: FileHandle) -> Result<Arc<OpenFile>, Errno> {
        let files = self.files.lock().unwrap();

        files.get(&fh.0).map(Arc::clone).ok_or(Errno::EBADF)
    }

    fn dir(&self, fh: FileHandle) -> Result<Arc<OpenDir>, Errno> {
        let dirs = self.dirs.lock().unwrap();

        dirs.get(&fh.0).map(Arc::clone).ok_or(Errno::EBADF)
    }

    fn new_handle(&self) -> u64 {
        self.next_handle.fetch_add(1, Ordering::Relaxed)
    }

    fn add_file(&self, ino: u64, fid: Fid, flags: u32, reads: ReadAhead) -> FileHandle {
        let fh = self.new_handle();
        let file = OpenFile {
            ino,
            fid,
            append: flags & compat::WIRE_O_APPEND != 0,
            reads: Mutex::new(reads),
            writes: Mutex::new(WriteBehind::default()),
            written: Condvar::new(),
        };
        self.files.lock().unwrap().insert(fh, Arc::new(file));

        FileHandle(fh)
    }

    /// Opens in one round trip, which for reading also brings the start of
    /// the file.
    fn open_file(&self, ino: u64, flags: OpenFlags) -> Result<(FileHandle, FopenFlags), Errno> {
        let node = self.fid_of(ino)?;
        let flags_on_wire =
            compat::open_flags_to_wire(flags.0) & !(compat::WIRE_O_CREAT | compat::WIRE_O_EXCL);
        let read_only = flags.acc_mode() == OpenAccMode::O_RDONLY;
        let truncates = flags_on_wire & compat::WIRE_O_TRUNC != 0;
        if read_only
            && !truncates
            && let Some(reads) = self.remembered_small_file(ino)
        {
            return Ok(self.open_remembered(ino, &node, flags_on_wire, reads));
        }
        let epoch = self.epoch();
        let first = FIRST_READ.min(self.client.io_unit());
        let id = self.client.new_fid();
        let mut msgs = vec![
            Tmsg::Walk {
                fid: node.id,
                newfid: id,
                names: Vec::new(),
            },
            Tmsg::Lopen {
                fid: id,
                flags: flags_on_wire,
            },
        ];
        let write_only = flags.acc_mode() == OpenAccMode::O_WRONLY;
        if !write_only {
            msgs.push(Tmsg::Read {
                fid: id,
                offset: 0,
                count: first,
            });
        }
        if read_only {
            msgs.push(Tmsg::Getattr {
                fid: id,
                mask: wire::GETATTR_BASIC,
            });
        }
        let mut replies = self.client.pipeline(&msgs).into_iter();
        let fid = self.adopt(next_reply(&mut replies), id)?;
        reply_done(next_reply(&mut replies))?;
        let reads = replies.next().map_or_else(ReadAhead::empty, |reply| {
            ReadAhead::assembled(0, first, vec![reply]).unwrap_or_else(|_| ReadAhead::empty())
        });
        if truncates {
            self.changed(&[ino]);
            self.forget_reads(ino);
        } else if let Some(Ok(attr)) = replies.next().map(reply_attr) {
            self.store_attr(ino, attr, epoch);
            self.remember_small_file(ino, &reads, FileVersion::of(&attr), epoch);
        }
        let fh = self.add_file(ino, fid, flags_on_wire, reads);
        let open_flags = if read_only {
            FopenFlags::FOPEN_NOFLUSH
        } else {
            FopenFlags::empty()
        };

        Ok((fh, open_flags))
    }

    /// Creates, opens and looks up the new file in one round trip.
    fn create_file(
        &self,
        parent: u64,
        name: &[u8],
        mode: u32,
        flags: i32,
    ) -> Result<(FileAttr, FileHandle), Errno> {
        let dir = self.fid_of(parent)?;
        let flags = compat::open_flags_to_wire(flags);
        let (open_id, node_id) = (self.client.new_fid(), self.client.new_fid());
        let [cloned, created, attr, walked] = self.exchange(&[
            Tmsg::Walk {
                fid: dir.id,
                newfid: open_id,
                names: Vec::new(),
            },
            Tmsg::Lcreate {
                fid: open_id,
                name: name.to_vec(),
                flags,
                mode,
                gid: self.gid,
            },
            Tmsg::Getattr {
                fid: open_id,
                mask: wire::GETATTR_BASIC,
            },
            Tmsg::Walk {
                fid: dir.id,
                newfid: node_id,
                names: vec![name.to_vec()],
            },
        ]);
        let open = self.adopt(cloned, open_id);
        let node = self.adopt(walked, node_id);
        reply_done(created)?;
        let (open, node) = (open?, node?);
        let attr = reply_attr(attr)?;
        let epoch = self.changed(&[parent]);
        self.names.lock().unwrap().created(parent, name);
        let entry = self.remember(parent, Arc::new(node), attr, epoch);
        let fh = self.add_file(entry.ino.0, open, flags, ReadAhead::empty());

        Ok((entry, fh))
    }

    fn write_file(&self, fh: FileHandle, offset: u64, data: &[u8]) -> Result<u32, Errno> {
        let file = self.file(fh)?;
        file.write(offset, data)?;
        self.changed(&[file.ino]);
        self.forget_reads(file.ino);

        Ok(data.len() as u32)
    }

    fn remember_small_file(&self, ino: u64, reads: &ReadAhead, version: FileVersion, epoch: u64) {
        let is_whole = reads.start == 0 && reads.at_end;
        if !is_whole || reads.data.len() > SMALL_FILE_BYTES || self.cache.is_zero() {
            return;
        }
        let mut small_files = self.small_files.lock().unwrap();
        if small_files.len() >= SMALL_FILES_LIMIT {
            small_files.clear();
        }
        small_files.insert(
            ino,
            SmallFile {
                data: reads.data.as_slice().into(),
                version,
                epoch,
            },
        );
    }

    /// The remembered content, if the attributes that are trusted right now
    /// say that the file is still the one that was read.
    fn remembered_small_file(&self, ino: u64) -> Option<ReadAhead> {
        let small_files = self.small_files.lock().unwrap();
        let file = small_files.get(&ino)?;
        let (data, version, epoch) = (Arc::clone(&file.data), file.version, file.epoch);
        drop(small_files);
        let (_, attr) = self.cached_attr(ino).ok()?;
        let is_current = FileVersion::of(&attr?) == version
            && self.trusted(ino, epoch)
            && !self.client.is_dead();

        is_current.then(|| ReadAhead {
            start: 0,
            data: data.to_vec(),
            at_end: true,
            fetched: Instant::now(),
            chunks: 1,
        })
    }

    /// Opens a file whose content is known without waiting for the host,
    /// which opens it all the same for what may be read later.
    fn open_remembered(
        &self,
        ino: u64,
        node: &Fid,
        flags_on_wire: u32,
        reads: ReadAhead,
    ) -> (FileHandle, FopenFlags) {
        let id = self.client.new_fid();
        self.client.send_only(&[
            Tmsg::Walk {
                fid: node.id,
                newfid: id,
                names: Vec::new(),
            },
            Tmsg::Lopen {
                fid: id,
                flags: flags_on_wire,
            },
        ]);
        let fid = Fid {
            client: Arc::clone(&self.client),
            id,
        };
        let fh = self.add_file(ino, fid, flags_on_wire, reads);

        (fh, FopenFlags::FOPEN_NOFLUSH)
    }

    fn read_file(&self, fh: FileHandle, offset: u64, size: u32) -> Result<Vec<u8>, Errno> {
        let file = self.file(fh)?;
        self.settle_inode(file.ino);

        file.read(offset, size, self.cache)
    }

    fn sync_file(&self, fh: FileHandle, datasync: bool) -> Result<(), Errno> {
        let file = self.file(fh)?;
        let fsync = Tmsg::Fsync {
            fid: file.fid.id,
            datasync: u32::from(datasync),
        };
        let mut replies = self.after_writes(file.ino, vec![fsync]).into_iter();
        let synced = reply_done(next_reply(&mut replies));
        file.drain()?;

        synced
    }

    fn release_file(&self, fh: FileHandle) {
        let file = self.files.lock().unwrap().remove(&fh.0);
        if let Some(file) = file {
            drop(file.settle());
        }
    }

    /// Lists a directory, and walks to and asks about every entry in the
    /// round trips that the listing needs anyway.
    /// Lists a directory. The directories listed not long ago are brought
    /// up to date in the same round trip: whoever looks into one of them,
    /// as git does, mostly goes on to the others.
    fn list(&self, ino: u64) -> Result<Arc<[Listed]>, Errno> {
        let dir = self.fid_of(ino)?;
        let epoch = self.epoch();
        let mut msgs = Vec::new();
        let wanted = self.request_listing(ino, dir, &mut msgs);
        let only_one_refreshes = self.refreshing.try_lock();
        let others: Vec<ListingRequest> = if only_one_refreshes.is_ok() {
            self.stale_directories(ino)
                .into_iter()
                .filter_map(|other| {
                    let dir = self.fid_of(other).ok()?;

                    Some(self.request_listing(other, dir, &mut msgs))
                })
                .collect()
        } else {
            Vec::new()
        };
        let mut replies = self.client.pipeline(&msgs).into_iter();
        let dir = Arc::clone(&wanted.dir);
        let started = self.listing_started(wanted, &mut replies, epoch);
        for other in others {
            self.finish_refresh(other, &mut replies, epoch);
        }
        drop(only_one_refreshes);
        let (cursor, first, fetched) = started?;

        self.finish_listing(ino, &dir, &cursor, first, fetched, epoch)
    }

    /// Reads the rest of a directory and looks up the names not known yet.
    fn finish_listing(
        &self,
        ino: u64,
        dir: &Fid,
        cursor: &Fid,
        first: Vec<DirEntry>,
        mut fetched: PrefetchedNames,
        epoch: u64,
    ) -> Result<Arc<[Listed]>, Errno> {
        let mut batch = first;
        let mut entries = Vec::new();
        while !batch.is_empty() {
            let unfetched: Vec<Vec<u8>> = batch
                .iter()
                .filter(|entry| !fetched.contains_key(&entry.name))
                .map(|entry| entry.name.clone())
                .collect();
            let next = if ends_listing(&batch) && unfetched.is_empty() {
                Vec::new()
            } else {
                let (next, found) = self.read_on(dir, cursor, &batch, &unfetched, epoch)?;
                fetched.extend(found);

                next
            };
            entries.extend(batch);
            batch = next;
        }

        Ok(self.remember_listing(ino, entries, fetched))
    }

    fn remember_listing(
        &self,
        ino: u64,
        entries: Vec<DirEntry>,
        mut fetched: PrefetchedNames,
    ) -> Arc<[Listed]> {
        let mut listed = vec![
            listed_dir(ino, b"."),
            listed_dir(self.parent_of(ino), b".."),
        ];
        let mut names = HashMap::new();
        for entry in entries {
            listed.push(self.listed(&entry));
            let found = fetched.remove(&entry.name);
            names.insert(entry.name, found);
        }
        let listed: Arc<[Listed]> = listed.into();
        self.names
            .lock()
            .unwrap()
            .listed(ino, names, Some(&listed), Instant::now());

        listed
    }

    /// Adds to `msgs` the opening of a directory, the reading of its first
    /// entries, and a lookup of each name it had when it was last listed. If
    /// it still has those names, that is all the listing takes.
    fn request_listing(&self, ino: u64, dir: Arc<Fid>, msgs: &mut Vec<Tmsg>) -> ListingRequest {
        let expected = self.names.lock().unwrap().names_listed_before(ino);
        let cursor_id = self.client.new_fid();
        msgs.extend([
            Tmsg::Walk {
                fid: dir.id,
                newfid: cursor_id,
                names: Vec::new(),
            },
            Tmsg::Lopen {
                fid: cursor_id,
                flags: compat::WIRE_O_RDONLY | compat::WIRE_O_DIRECTORY,
            },
            Tmsg::Readdir {
                fid: cursor_id,
                offset: 0,
                count: READDIR_BYTES,
            },
        ]);
        let ids = self.prefetch_requests(&dir, &expected, msgs);

        ListingRequest {
            ino,
            dir,
            cursor_id,
            expected,
            ids,
        }
    }

    /// Takes the replies to one [`Self::request_listing`], all of them
    /// whatever they say.
    fn listing_started(
        &self,
        request: ListingRequest,
        replies: &mut impl Iterator<Item = Res<Rmsg>>,
        epoch: u64,
    ) -> Result<(Fid, Vec<DirEntry>, PrefetchedNames), Errno> {
        let cursor = self.adopt(next_reply(replies), request.cursor_id);
        let _opened = next_reply(replies);
        let first = reply_entries(next_reply(replies));
        let fetched = self.prefetched_by_name(request.expected, &request.ids, replies, epoch);

        Ok((cursor?, first?, fetched))
    }

    /// Brings a directory up to date if the one round trip was enough for
    /// it. If not, it stays out of date until it is asked for.
    fn finish_refresh(
        &self,
        request: ListingRequest,
        replies: &mut impl Iterator<Item = Res<Rmsg>>,
        epoch: u64,
    ) {
        let ino = request.ino;
        let Ok((_cursor, entries, fetched)) = self.listing_started(request, replies, epoch) else {
            return;
        };
        let is_complete = ends_listing(&entries)
            && entries
                .iter()
                .all(|entry| fetched.contains_key(&entry.name));
        if is_complete {
            self.remember_listing(ino, entries, fetched);
        }
    }

    fn stale_directories(&self, except: u64) -> Vec<u64> {
        if self.cache.is_zero() {
            return Vec::new();
        }

        self.names
            .lock()
            .unwrap()
            .stale_directories(except, Instant::now())
    }

    fn prefetched_by_name(
        &self,
        names: Vec<Vec<u8>>,
        ids: &[u32],
        replies: &mut impl Iterator<Item = Res<Rmsg>>,
        epoch: u64,
    ) -> PrefetchedNames {
        names
            .into_iter()
            .zip(ids)
            .filter_map(|(name, &id)| {
                let walked = next_reply(replies);
                let attr = next_reply(replies);

                Some((name, self.prefetched(id, walked, attr, epoch)?))
            })
            .collect()
    }

    fn listed(&self, entry: &DirEntry) -> Listed {
        Listed {
            ino: kernel_ino(entry.qid.path, self.root_path),
            kind: file_kind(u32::from(entry.ty) << DIRENT_TYPE_SHIFT),
            name: entry.name.clone(),
        }
    }

    /// Asks for the entries after `batch`, together with the lookups of
    /// the names in it that are not known yet.
    fn read_on(
        &self,
        dir: &Fid,
        cursor: &Fid,
        batch: &[DirEntry],
        unfetched: &[Vec<u8>],
        epoch: u64,
    ) -> Result<(Vec<DirEntry>, PrefetchedNames), Errno> {
        let offset = batch.last().map_or(0, |entry| entry.offset);
        let mut msgs = vec![Tmsg::Readdir {
            fid: cursor.id,
            offset,
            count: READDIR_BYTES,
        }];
        let ids = self.prefetch_requests(dir, unfetched, &mut msgs);
        let mut replies = self.client.pipeline(&msgs).into_iter();
        let next = reply_entries(next_reply(&mut replies))?;
        let found = self.prefetched_by_name(unfetched.to_vec(), &ids, &mut replies, epoch);

        Ok((next, found))
    }

    /// Adds a lookup of each name to `msgs`, unless nothing is cached.
    fn prefetch_requests(&self, dir: &Fid, names: &[Vec<u8>], msgs: &mut Vec<Tmsg>) -> Vec<u32> {
        if self.cache.is_zero() {
            return Vec::new();
        }

        names
            .iter()
            .map(|name| {
                let id = self.client.new_fid();
                msgs.push(Tmsg::Walk {
                    fid: dir.id,
                    newfid: id,
                    names: vec![name.clone()],
                });
                msgs.push(Tmsg::Getattr {
                    fid: id,
                    mask: wire::GETATTR_BASIC,
                });

                id
            })
            .collect()
    }

    fn prefetched(
        &self,
        id: u32,
        walked: Res<Rmsg>,
        attr: Res<Rmsg>,
        epoch: u64,
    ) -> Option<Prefetched> {
        let fid = self.adopt(walked, id).ok()?;
        let attr = reply_attr(attr).ok()?;

        Some(Prefetched {
            fid: Arc::new(fid),
            attr,
            epoch,
        })
    }

    /// A listing made a moment ago is shown again, unless the host is away:
    /// then opening a directory has to fail like everything else.
    fn list_unless_fresh(&self, ino: u64) -> Result<Arc<[Listed]>, Errno> {
        let fresh = self
            .names
            .lock()
            .unwrap()
            .fresh_entries(ino, Instant::now());
        match fresh {
            Some(entries) if !self.client.is_dead() => Ok(entries),
            _ => self.list(ino),
        }
    }

    fn open_dir(&self, ino: u64) -> Result<FileHandle, Errno> {
        let entries = self.list_unless_fresh(ino)?;
        let fh = self.new_handle();
        let dir = OpenDir {
            ino,
            listing: Mutex::new(DirListing {
                entries,
                unread: true,
            }),
        };
        self.dirs.lock().unwrap().insert(fh, Arc::new(dir));

        Ok(FileHandle(fh))
    }

    fn read_dir(
        &self,
        fh: FileHandle,
        offset: u64,
        reply: &mut ReplyDirectory,
    ) -> Result<(), Errno> {
        let dir = self.dir(fh)?;
        let mut listing = dir.listing.lock().unwrap();
        let unread = mem::replace(&mut listing.unread, false);
        if offset == 0 && !unread {
            listing.entries = self.list(dir.ino)?;
        }
        let entries = listing.entries.iter().enumerate();
        for (index, entry) in entries.skip(offset as usize) {
            let name = OsStr::from_bytes(&entry.name);
            if reply.add(INodeNo(entry.ino), index as u64 + 1, entry.kind, name) {
                break;
            }
        }
        drop(listing);

        Ok(())
    }

    fn read_link(&self, ino: u64) -> Result<Vec<u8>, Errno> {
        let fid = self.fid_of(ino)?;

        match self
            .client
            .call(Tmsg::Readlink { fid: fid.id })
            .map_err(errno)?
        {
            Rmsg::Readlink { target } => Ok(target),
            _ => Err(Errno::EIO),
        }
    }

    fn stat_fs(&self) -> Result<StatFs, Errno> {
        match self
            .client
            .call(Tmsg::Statfs { fid: ROOT_FID })
            .map_err(errno)?
        {
            Rmsg::Statfs(stat) => Ok(stat),
            _ => Err(Errno::EIO),
        }
    }
}

impl Filesystem for LoFs {
    fn init(&mut self, _req: &Request, config: &mut KernelConfig) -> io::Result<()> {
        for capability in WANTED.iter() {
            // Each one only saves round trips, so a kernel without it is fine.
            let _ = config.add_capabilities(capability);
        }

        Ok(())
    }

    fn destroy(&self) {
        self.ended.store(true, Ordering::SeqCst);
    }

    fn lookup(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEntry) {
        answer_entry(reply, self.cache, self.look_up(parent.0, name.as_bytes()));
    }

    fn forget(&self, _req: &Request, ino: INodeNo, nlookup: u64) {
        self.forget_inode(ino.0, nlookup);
    }

    fn getattr(&self, _req: &Request, ino: INodeNo, _fh: Option<FileHandle>, reply: ReplyAttr) {
        answer_attr(reply, self.cache, self.attr_of(ino.0));
    }

    fn setattr(
        &self,
        _req: &Request,
        ino: INodeNo,
        mode: Option<u32>,
        uid: Option<u32>,
        gid: Option<u32>,
        size: Option<u64>,
        atime: Option<TimeOrNow>,
        mtime: Option<TimeOrNow>,
        _ctime: Option<SystemTime>,
        _fh: Option<FileHandle>,
        _crtime: Option<SystemTime>,
        _chgtime: Option<SystemTime>,
        _bkuptime: Option<SystemTime>,
        _flags: Option<fuser::BsdFileFlags>,
        _kill_suid_gid: bool,
        reply: ReplyAttr,
    ) {
        let foreign =
            uid.is_some_and(|uid| uid != self.uid) || gid.is_some_and(|gid| gid != self.gid);
        let result = if foreign {
            Err(Errno::EPERM)
        } else {
            self.set_attr(ino.0, wire_set_attr(mode, size, atime, mtime))
        };
        answer_attr(reply, self.cache, result);
    }

    fn readlink(&self, _req: &Request, ino: INodeNo, reply: ReplyData) {
        match self.read_link(ino.0) {
            Ok(target) => reply.data(&target),
            Err(err) => reply.error(err),
        }
    }

    fn mkdir(
        &self,
        _req: &Request,
        parent: INodeNo,
        name: &OsStr,
        mode: u32,
        umask: u32,
        _owner: Owner,
        reply: ReplyEntry,
    ) {
        let name = name.as_bytes();
        let made = self.make(parent.0, name, |dfid| Tmsg::Mkdir {
            dfid,
            name: name.to_vec(),
            mode: mode & !umask,
            gid: self.gid,
        });
        answer_entry(reply, self.cache, made);
    }

    fn unlink(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        answer_empty(reply, self.remove(parent.0, name.as_bytes(), 0));
    }

    fn rmdir(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        let removed = self.remove(parent.0, name.as_bytes(), compat::WIRE_AT_REMOVEDIR);
        answer_empty(reply, removed);
    }

    fn symlink(
        &self,
        _req: &Request,
        parent: INodeNo,
        link_name: &OsStr,
        target: &Path,
        _owner: Owner,
        reply: ReplyEntry,
    ) {
        let name = link_name.as_bytes();
        let made = self.make(parent.0, name, |dfid| Tmsg::Symlink {
            dfid,
            name: name.to_vec(),
            target: target.as_os_str().as_bytes().to_vec(),
            gid: self.gid,
        });
        answer_entry(reply, self.cache, made);
    }

    fn rename(
        &self,
        _req: &Request,
        parent: INodeNo,
        name: &OsStr,
        newparent: INodeNo,
        newname: &OsStr,
        flags: RenameFlags,
        _owner: Option<Owner>,
        reply: ReplyEmpty,
    ) {
        let result = if flags.is_empty() {
            self.move_entry(
                (parent.0, name.as_bytes()),
                (newparent.0, newname.as_bytes()),
            )
        } else {
            Err(Errno::EINVAL)
        };
        answer_empty(reply, result);
    }

    fn link(
        &self,
        _req: &Request,
        ino: INodeNo,
        newparent: INodeNo,
        newname: &OsStr,
        reply: ReplyEntry,
    ) {
        let name = newname.as_bytes();
        let linked = self.fid_of(ino.0).and_then(|target| {
            self.make(newparent.0, name, |dfid| Tmsg::Link {
                dfid,
                fid: target.id,
                name: name.to_vec(),
            })
        });
        answer_entry(reply, self.cache, linked);
    }

    fn open(
        &self,
        _req: &Request,
        ino: INodeNo,
        flags: OpenFlags,
        _kill_suid_gid: bool,
        reply: ReplyOpen,
    ) {
        match self.open_file(ino.0, flags) {
            Ok((fh, open_flags)) => reply.opened(fh, open_flags),
            Err(err) => reply.error(err),
        }
    }

    fn read(
        &self,
        _req: &Request,
        _ino: INodeNo,
        fh: FileHandle,
        offset: u64,
        size: u32,
        _flags: OpenFlags,
        _lock_owner: Option<LockOwner>,
        reply: ReplyData,
    ) {
        match self.read_file(fh, offset, size) {
            Ok(data) => reply.data(&data),
            Err(err) => reply.error(err),
        }
    }

    fn write(
        &self,
        _req: &Request,
        _ino: INodeNo,
        fh: FileHandle,
        offset: u64,
        data: &[u8],
        _write_flags: WriteFlags,
        _flags: OpenFlags,
        _lock_owner: Option<LockOwner>,
        reply: ReplyWrite,
    ) {
        match self.write_file(fh, offset, data) {
            Ok(written) => reply.written(written),
            Err(err) => reply.error(err),
        }
    }

    fn flush(
        &self,
        _req: &Request,
        _ino: INodeNo,
        fh: FileHandle,
        _lock_owner: LockOwner,
        reply: ReplyEmpty,
    ) {
        answer_empty(reply, self.file(fh).and_then(|file| file.drain()));
    }

    fn release(
        &self,
        _req: &Request,
        _ino: INodeNo,
        fh: FileHandle,
        _flags: OpenFlags,
        _lock_owner: Option<LockOwner>,
        _flush: bool,
        reply: ReplyEmpty,
    ) {
        self.release_file(fh);
        reply.ok();
    }

    fn fsync(
        &self,
        _req: &Request,
        _ino: INodeNo,
        fh: FileHandle,
        datasync: bool,
        reply: ReplyEmpty,
    ) {
        answer_empty(reply, self.sync_file(fh, datasync));
    }

    fn opendir(&self, _req: &Request, ino: INodeNo, _flags: OpenFlags, reply: ReplyOpen) {
        match self.open_dir(ino.0) {
            Ok(fh) => reply.opened(fh, FopenFlags::empty()),
            Err(err) => reply.error(err),
        }
    }

    fn readdir(
        &self,
        _req: &Request,
        _ino: INodeNo,
        fh: FileHandle,
        offset: u64,
        mut reply: ReplyDirectory,
    ) {
        match self.read_dir(fh, offset, &mut reply) {
            Ok(()) => reply.ok(),
            Err(err) => reply.error(err),
        }
    }

    fn releasedir(
        &self,
        _req: &Request,
        _ino: INodeNo,
        fh: FileHandle,
        _flags: OpenFlags,
        reply: ReplyEmpty,
    ) {
        let dir = self.dirs.lock().unwrap().remove(&fh.0);
        drop(dir);
        reply.ok();
    }

    fn statfs(&self, _req: &Request, _ino: INodeNo, reply: ReplyStatfs) {
        match self.stat_fs() {
            Ok(stat) => reply.statfs(
                stat.blocks,
                stat.bfree,
                stat.bavail,
                stat.files,
                stat.ffree,
                stat.bsize,
                stat.namelen,
                stat.bsize,
            ),
            Err(err) => reply.error(err),
        }
    }

    /// The host checks every request, as the user who shared.
    fn access(&self, _req: &Request, _ino: INodeNo, _mask: AccessFlags, reply: ReplyEmpty) {
        reply.ok();
    }

    fn create(
        &self,
        _req: &Request,
        parent: INodeNo,
        name: &OsStr,
        mode: u32,
        umask: u32,
        flags: i32,
        _kill_suid_gid: bool,
        _owner: Owner,
        reply: ReplyCreate,
    ) {
        match self.create_file(parent.0, name.as_bytes(), mode & !umask, flags) {
            Ok((attr, fh)) => {
                reply.created(&self.cache, &attr, Generation(0), fh, FopenFlags::empty());
            }
            Err(err) => reply.error(err),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TTL: Duration = Duration::from_secs(5);

    fn read_reply(len: usize) -> Rmsg {
        Rmsg::Read { data: vec![7; len] }
    }

    #[test]
    fn the_root_and_inode_one_swap_numbers() {
        assert_eq!(kernel_ino(256, 256), ROOT);
        assert_eq!(kernel_ino(ROOT, 256), 256);
        assert_eq!(kernel_ino(9, 256), 9);
    }

    #[test]
    fn missing_names_are_known_for_the_cache_time() {
        let now = Instant::now();
        let mut names = Names::<u8>::new(TTL);
        names.not_found(ROOT, b"gone", now);
        assert_eq!(names.known(ROOT, b"gone", now), Known::Missing);
        assert_eq!(names.known(ROOT, b"gone", now + TTL), Known::Unknown);
        assert_eq!(names.known(ROOT, b"other", now), Known::Unknown);
        names.created(ROOT, b"gone");
        assert_eq!(names.known(ROOT, b"gone", now), Known::Unknown);
    }

    #[test]
    fn a_listing_answers_for_every_name_in_its_directory() {
        let now = Instant::now();
        let mut names = Names::new(TTL);
        let listed = HashMap::from([(b"a".to_vec(), Some(1)), (b"b".to_vec(), None)]);
        names.listed(ROOT, listed, None, now);
        assert_eq!(names.known(ROOT, b"a", now), Known::Found(1));
        assert_eq!(names.known(ROOT, b"a", now), Known::Unknown, "used once");
        assert_eq!(names.known(ROOT, b"b", now), Known::Unknown);
        assert_eq!(names.known(ROOT, b"c", now), Known::Missing);
        assert_eq!(names.known(2, b"c", now), Known::Unknown);
        names.created(ROOT, b"c");
        assert_eq!(names.known(ROOT, b"c", now), Known::Unknown);
        names.removed(ROOT, b"b", now);
        assert_eq!(names.known(ROOT, b"b", now), Known::Missing);
        assert_eq!(names.known(ROOT, b"c", now + TTL), Known::Unknown);
    }

    #[test]
    fn nothing_is_known_without_a_cache() {
        let now = Instant::now();
        let mut names = Names::new(Duration::ZERO);
        names.listed(ROOT, HashMap::from([(b"a".to_vec(), Some(1))]), None, now);
        names.not_found(ROOT, b"b", now);
        assert_eq!(names.known(ROOT, b"a", now), Known::Unknown);
        assert_eq!(names.known(ROOT, b"b", now), Known::Unknown);
    }

    #[test]
    fn read_ahead_serves_what_it_holds() {
        let replies = vec![Ok(read_reply(10)), Ok(read_reply(4))];
        let ahead = ReadAhead::assembled(100, 10, replies).unwrap();
        assert_eq!(ahead.data.len(), 14);
        assert!(ahead.at_end);
        assert_eq!(ahead.serve(100, 14, false).map(<[u8]>::len), Some(14));
        assert_eq!(ahead.serve(110, 100, true).map(<[u8]>::len), Some(4));
        assert_eq!(
            ahead.serve(110, 100, false),
            None,
            "the file may have grown"
        );
        assert_eq!(ahead.serve(114, 1, true).map(<[u8]>::len), Some(0));
        assert_eq!(ahead.serve(99, 1, true), None);
    }

    #[test]
    fn read_ahead_keeps_what_came_before_a_failure() {
        let replies = vec![Ok(read_reply(10)), Err(5), Ok(read_reply(10))];
        let ahead = ReadAhead::assembled(0, 10, replies).unwrap();
        assert_eq!(ahead.data.len(), 10);
        assert!(!ahead.at_end);
        assert_eq!(ahead.serve(5, 10, true), None);
        assert!(ReadAhead::assembled(0, 10, vec![Err(5)]).is_err());
    }

    #[test]
    fn reading_on_fetches_more_each_time() {
        let ahead =
            ReadAhead::assembled(0, 10, vec![Ok(read_reply(10)), Ok(read_reply(10))]).unwrap();
        assert_eq!(ahead.next_chunks(20, 1024 * 1024), 4);
        assert_eq!(
            ahead.next_chunks(5, READ_AHEAD_BYTES),
            1,
            "at most the limit"
        );
        assert_eq!(ahead.next_chunks(500, 1024 * 1024), 1, "a jump starts over");
    }

    #[test]
    fn writes_wait_for_those_they_could_overtake() {
        let mut writes = WriteBehind::default();
        writes.in_flight.push(0..10);
        assert!(writes.must_wait(&(5..15), false));
        assert!(!writes.must_wait(&(10..20), false));
        assert!(
            writes.must_wait(&(10..20), true),
            "appends go one at a time"
        );
        writes.pending = vec![1; 3];
        writes.pending_at = 10;
        assert!(writes.continues(13));
        assert!(!writes.continues(12));
    }

    #[test]
    fn times_are_set_exactly_or_to_now() {
        let at = UNIX_EPOCH + Duration::new(7, 9);
        let set = wire_set_attr(
            None,
            Some(3),
            Some(TimeOrNow::Now),
            Some(TimeOrNow::SpecificTime(at)),
        );
        let expected = wire::SETATTR_SIZE
            | wire::SETATTR_ATIME
            | wire::SETATTR_MTIME
            | wire::SETATTR_MTIME_SET;
        assert_eq!(set.valid, expected);
        assert_eq!((set.size, set.mtime_sec, set.mtime_nsec), (3, 7, 9));
    }
}
