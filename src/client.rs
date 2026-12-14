use std::{
    collections::HashMap,
    io,
    io::{Read, Write},
    sync::{
        Arc, Condvar, Mutex, MutexGuard,
        atomic::{AtomicU32, Ordering},
        mpsc,
    },
    thread,
    time::Duration,
};

use crate::{
    compat, wire,
    wire::{DecodeError, Qid, Rmsg, Tmsg},
};

pub const ROOT_FID: u32 = 0;
const NO_UID: u32 = u32::MAX;
const TAGS: usize = wire::NOTAG as usize;
/// Requests of one batch take tags this many at a time, so that a huge batch
/// waits for replies instead of running out of tags.
const BATCH: usize = 4096;
const LOST: i32 = libc::EIO;
const FAREWELL_WAIT: Duration = Duration::from_secs(2);
/// Open flags that did their work when the file was first opened.
const FIRST_OPEN_ONLY: u32 = compat::WIRE_O_CREAT | compat::WIRE_O_EXCL | compat::WIRE_O_TRUNC;

/// A local errno.
pub type Res<T> = Result<T, i32>;

#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error("{request}: {source}")]
    Rejected {
        request: &'static str,
        source: io::Error,
    },
    #[error("the connection to the host was lost")]
    ConnectionLost,
    #[error("the host speaks another 9P: {0}")]
    UnexpectedReply(String),
}

/// The two directions of an established channel, and how to shut it.
pub struct Transport {
    pub reader: Box<dyn Read + Send>,
    pub writer: Box<dyn Write + Send>,
    pub close: Box<dyn Fn() + Send + Sync>,
}

pub struct Client {
    shared: Arc<Shared>,
    root: Qid,
    next_fid: AtomicU32,
}

struct Shared {
    state: Mutex<State>,
    /// Signalled whenever tags are freed or the connection changes.
    room: Condvar,
    io_unit: AtomicU32,
}

#[derive(Default)]
struct State {
    link: Option<Arc<Link>>,
    /// Whether callers may send: false until a new link has been restored.
    live: bool,
    links_made: u64,
    next_tag: u16,
    pending: HashMap<u16, Pending>,
    fids: Fids,
    bye: Option<u8>,
}

struct Link {
    id: u64,
    writer: Mutex<Box<dyn Write + Send>>,
    close: Box<dyn Fn() + Send + Sync>,
}

/// An index into a batch, and the reply to that request.
type Answer = (usize, Res<Rmsg>);

struct Pending {
    effect: Effect,
    answer: Option<(usize, mpsc::Sender<Answer>)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Origin {
    Caller,
    /// Requests that set a new link up; they leave the tracked fids alone.
    Handshake,
}

/// Where a fid stands on the host: its path from the root, and how it was
/// opened.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Place {
    path: Vec<Vec<u8>>,
    open: Option<u32>,
}

/// Every fid the callers hold, as the requests that passed through say.
#[derive(Debug, Default)]
struct Fids(HashMap<u32, Place>);

/// What a request does to the fids once the host has carried it out.
enum Effect {
    None,
    Attach {
        fid: u32,
    },
    Walk {
        fid: u32,
        newfid: u32,
        names: Vec<Vec<u8>>,
    },
    Open {
        fid: u32,
        flags: u32,
    },
    Create {
        fid: u32,
        name: Vec<u8>,
        flags: u32,
    },
    Clunk {
        fid: u32,
    },
    Rename {
        olddirfid: u32,
        oldname: Vec<u8>,
        newdirfid: u32,
        newname: Vec<u8>,
    },
    Unlink {
        dirfid: u32,
        name: Vec<u8>,
    },
}

struct Handshake {
    msize: u32,
    root: Qid,
    restored: Vec<(u32, Place)>,
}

fn reply_or_errno(reply: Rmsg) -> Res<Rmsg> {
    match reply {
        Rmsg::Lerror { ecode } => Err(compat::errno_from_wire(ecode)),
        reply => Ok(reply),
    }
}

fn answered(request: &'static str, reply: Option<Res<Rmsg>>) -> Result<Rmsg, ClientError> {
    match reply {
        Some(Ok(reply)) => Ok(reply),
        Some(Err(errno)) => Err(ClientError::Rejected {
            request,
            source: io::Error::from_raw_os_error(errno),
        }),
        None => Err(ClientError::ConnectionLost),
    }
}

fn unexpected(reply: &Rmsg) -> ClientError {
    ClientError::UnexpectedReply(format!("{reply:?}"))
}

fn version_msize(reply: Option<Res<Rmsg>>) -> Result<u32, ClientError> {
    match answered("Tversion", reply)? {
        Rmsg::Version { msize, version } if version == wire::VERSION => Ok(msize),
        other => Err(unexpected(&other)),
    }
}

fn attached_root(reply: Option<Res<Rmsg>>) -> Result<Qid, ClientError> {
    match answered("Tattach", reply)? {
        Rmsg::Attach { qid } => Ok(qid),
        other => Err(unexpected(&other)),
    }
}

fn restore_requests(fid: u32, place: &Place) -> Vec<Tmsg> {
    let walk = Tmsg::Walk {
        fid: ROOT_FID,
        newfid: fid,
        names: place.path.clone(),
    };
    let open = place.open.map(|flags| Tmsg::Lopen { fid, flags });

    std::iter::once(walk).chain(open).collect()
}

/// Reads the replies to [`restore_requests`]: the place the fid has now, or
/// `None` if its path is gone.
fn restored(place: &Place, replies: &mut impl Iterator<Item = Option<Res<Rmsg>>>) -> Option<Place> {
    let walked = matches!(
        replies.next(),
        Some(Some(Ok(Rmsg::Walk { qids }))) if qids.len() == place.path.len()
    );
    let open = place
        .open
        .filter(|_| matches!(replies.next(), Some(Some(Ok(Rmsg::Lopen { .. })))));

    walked.then(|| Place {
        path: place.path.clone(),
        open,
    })
}

impl Place {
    fn child(&self, name: &[u8]) -> Vec<Vec<u8>> {
        let mut path = self.path.clone();
        path.push(name.to_vec());

        path
    }
}

impl Fids {
    fn child_path(&self, dirfid: u32, name: &[u8]) -> Option<Vec<Vec<u8>>> {
        Some(self.0.get(&dirfid)?.child(name))
    }

    fn forget(&mut self, fid: u32) {
        self.0.remove(&fid);
    }

    fn forget_clunked(&mut self, msgs: &[Tmsg]) {
        for msg in msgs {
            if let Tmsg::Clunk { fid } = msg {
                self.forget(*fid);
            }
        }
    }

    fn walk(&mut self, fid: u32, newfid: u32, names: Vec<Vec<u8>>) {
        let Some(from) = self.0.get(&fid) else {
            return self.forget(newfid);
        };
        let mut path = from.path.clone();
        path.extend(names);
        self.0.insert(newfid, Place { path, open: None });
    }

    fn open(&mut self, fid: u32, flags: u32) {
        if let Some(place) = self.0.get_mut(&fid) {
            place.open = Some(flags & !FIRST_OPEN_ONLY);
        }
    }

    fn create(&mut self, fid: u32, name: &[u8], flags: u32) {
        let Some(path) = self.child_path(fid, name) else {
            return self.forget(fid);
        };
        let open = Some(flags & !FIRST_OPEN_ONLY);
        self.0.insert(fid, Place { path, open });
    }

    /// Fids at or below a path that no longer names their file are not
    /// restored.
    fn forget_below(&mut self, path: &[Vec<u8>]) {
        self.0.retain(|_, place| !place.path.starts_with(path));
    }

    fn rename(&mut self, from: &[Vec<u8>], to: &[Vec<u8>]) {
        if from == to {
            return;
        }
        self.forget_below(to);
        for place in self.0.values_mut() {
            if place.path.starts_with(from) {
                place.path.splice(..from.len(), to.iter().cloned());
            }
        }
    }

    /// Every fid to recreate on a new connection; the root comes with the
    /// attach.
    fn places(&self) -> Vec<(u32, Place)> {
        self.0
            .iter()
            .filter(|(fid, _)| **fid != ROOT_FID)
            .map(|(fid, place)| (*fid, place.clone()))
            .collect()
    }

    /// Takes the restored fids as the new truth, and returns those that
    /// callers clunked while they were being restored.
    fn settle(&mut self, restored: Vec<(u32, Place)>) -> Vec<u32> {
        let mut settled = HashMap::from([(ROOT_FID, Place::default())]);
        let mut unwanted = Vec::new();
        for (fid, place) in restored {
            if self.0.contains_key(&fid) {
                settled.insert(fid, place);
            } else {
                unwanted.push(fid);
            }
        }
        self.0 = settled;

        unwanted
    }
}

impl Effect {
    fn of(msg: &Tmsg) -> Self {
        match msg {
            Tmsg::Attach { fid, .. } => Self::Attach { fid: *fid },
            Tmsg::Walk { fid, newfid, names } => Self::Walk {
                fid: *fid,
                newfid: *newfid,
                names: names.clone(),
            },
            Tmsg::Lopen { fid, flags } => Self::Open {
                fid: *fid,
                flags: *flags,
            },
            Tmsg::Lcreate {
                fid, name, flags, ..
            } => Self::Create {
                fid: *fid,
                name: name.clone(),
                flags: *flags,
            },
            Tmsg::Clunk { fid } => Self::Clunk { fid: *fid },
            Tmsg::Renameat {
                olddirfid,
                oldname,
                newdirfid,
                newname,
            } => Self::Rename {
                olddirfid: *olddirfid,
                oldname: oldname.clone(),
                newdirfid: *newdirfid,
                newname: newname.clone(),
            },
            Tmsg::Unlinkat { dirfid, name, .. } => Self::Unlink {
                dirfid: *dirfid,
                name: name.clone(),
            },
            _ => Self::None,
        }
    }

    fn apply(self, fids: &mut Fids, reply: &Res<Rmsg>) {
        match (self, reply) {
            // A clunked fid is gone whatever the host answers.
            (Self::Clunk { fid }, _) => fids.forget(fid),
            (Self::Attach { fid }, Ok(Rmsg::Attach { .. })) => {
                fids.0.insert(fid, Place::default());
            }
            (Self::Walk { fid, newfid, names }, Ok(Rmsg::Walk { qids }))
                if qids.len() == names.len() =>
            {
                fids.walk(fid, newfid, names);
            }
            (Self::Open { fid, flags }, Ok(Rmsg::Lopen { .. })) => fids.open(fid, flags),
            (Self::Create { fid, name, flags }, Ok(Rmsg::Lcreate { .. })) => {
                fids.create(fid, &name, flags);
            }
            (
                Self::Rename {
                    olddirfid,
                    oldname,
                    newdirfid,
                    newname,
                },
                Ok(Rmsg::Renameat),
            ) => {
                let from = fids.child_path(olddirfid, &oldname);
                let to = fids.child_path(newdirfid, &newname);
                if let (Some(from), Some(to)) = (from, to) {
                    fids.rename(&from, &to);
                }
            }
            (Self::Unlink { dirfid, name }, Ok(Rmsg::Unlinkat)) => {
                if let Some(path) = fids.child_path(dirfid, &name) {
                    fids.forget_below(&path);
                }
            }
            _ => {}
        }
    }
}

impl State {
    fn link_id(&self) -> Option<u64> {
        self.link.as_ref().map(|link| link.id)
    }

    fn usable_link(&self, origin: Origin) -> Option<Arc<Link>> {
        let usable = self.live || origin == Origin::Handshake;

        self.link.clone().filter(|_| usable)
    }

    fn free_tag(&mut self, msg: &Tmsg) -> u16 {
        if matches!(msg, Tmsg::Version { .. }) && !self.pending.contains_key(&wire::NOTAG) {
            return wire::NOTAG;
        }

        loop {
            let tag = self.next_tag;
            self.next_tag = self.next_tag.wrapping_add(1);
            if tag != wire::NOTAG && !self.pending.contains_key(&tag) {
                return tag;
            }
        }
    }

    /// Fails every request in flight; their clunks still count.
    fn drop_link(&mut self) {
        if let Some(link) = self.link.take() {
            (link.close)();
        }
        self.live = false;
        for (_, pending) in self.pending.drain() {
            if let Effect::Clunk { fid } = pending.effect {
                self.fids.forget(fid);
            }
        }
    }
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap()
    }

    /// Waits until the batch fits among the tags in flight.
    fn reserve(&self, count: usize, origin: Origin) -> Option<(MutexGuard<'_, State>, Arc<Link>)> {
        let mut state = self.lock();

        loop {
            let link = state.usable_link(origin)?;
            if state.pending.len() + count <= TAGS {
                return Some((state, link));
            }
            state = self.room.wait(state).unwrap();
        }
    }

    fn send(
        &self,
        msgs: &[Tmsg],
        origin: Origin,
        answers: Option<&mpsc::Sender<Answer>>,
        first_index: usize,
    ) {
        let Some((mut state, link)) = self.reserve(msgs.len(), origin) else {
            if origin == Origin::Caller {
                self.lock().fids.forget_clunked(msgs);
            }

            return;
        };
        let mut tags = Vec::with_capacity(msgs.len());
        for (index, msg) in msgs.iter().enumerate() {
            let tag = state.free_tag(msg);
            let effect = match origin {
                Origin::Caller => Effect::of(msg),
                Origin::Handshake => Effect::None,
            };
            let answer = answers.map(|sender| (first_index + index, sender.clone()));
            state.pending.insert(tag, Pending { effect, answer });
            tags.push(tag);
        }
        drop(state);
        let mut bytes = Vec::new();
        for (msg, tag) in msgs.iter().zip(tags) {
            bytes.extend_from_slice(&msg.encode(tag));
        }
        if link.writer.lock().unwrap().write_all(&bytes).is_err() {
            self.lose(link.id, None);
        }
    }

    /// Sends the requests and waits for all their replies; `None` stands for
    /// a reply that will never come.
    fn exchange(&self, msgs: &[Tmsg], origin: Origin) -> Vec<Option<Res<Rmsg>>> {
        let (sender, receiver) = mpsc::channel();
        for (number, batch) in msgs.chunks(BATCH).enumerate() {
            self.send(batch, origin, Some(&sender), number * BATCH);
        }
        drop(sender);
        let mut replies = vec![None; msgs.len()];
        for (index, reply) in receiver {
            replies[index] = Some(reply);
        }

        replies
    }

    fn deliver(&self, link_id: u64, tag: u16, reply: Res<Rmsg>) {
        let mut state = self.lock();
        if state.link_id() != Some(link_id) {
            return;
        }
        let Some(Pending { effect, answer }) = state.pending.remove(&tag) else {
            return;
        };
        effect.apply(&mut state.fids, &reply);
        drop(state);
        self.room.notify_all();
        if let Some((index, sender)) = answer {
            drop(sender.send((index, reply)));
        }
    }

    fn lose(&self, link_id: u64, bye: Option<u8>) {
        let mut state = self.lock();
        if state.link_id() != Some(link_id) {
            return;
        }
        state.bye = bye.or(state.bye);
        state.drop_link();
        drop(state);
        self.room.notify_all();
    }

    fn hang_up(&self, say_bye: bool) {
        let Some(link) = self.lock().link.clone() else {
            return;
        };
        if say_bye {
            let bye = wire::bye(wire::TBYE, 0);
            let was_sent = link.writer.lock().unwrap().write_all(&bye).is_ok();
            if was_sent {
                self.wait_for_host_to_hang_up(link.id);
            }
        }
        self.lose(link.id, None);
    }

    /// The host hangs up once it has read the farewell. Closing before that
    /// could make it lose the farewell behind replies it can no longer send.
    fn wait_for_host_to_hang_up(&self, link_id: u64) {
        let state = self.lock();
        drop(
            self.room
                .wait_timeout_while(state, FAREWELL_WAIT, |state| {
                    state.link_id() == Some(link_id)
                })
                .unwrap(),
        );
    }

    fn read_replies(&self, link_id: u64, mut reader: Box<dyn Read + Send>) {
        let mut bye = None;
        while let Ok(body) = wire::read_message(&mut reader, wire::MAX_MSIZE) {
            if body.first() == Some(&wire::RBYE) {
                bye = body.get(3).copied();
                break;
            }
            match Rmsg::decode(&body) {
                Ok((tag, reply)) => self.deliver(link_id, tag, reply_or_errno(reply)),
                Err(DecodeError::Unsupported { tag, .. }) => {
                    self.deliver(link_id, tag, Err(libc::EOPNOTSUPP));
                }
                Err(DecodeError::Malformed) => break,
            }
        }
        self.lose(link_id, bye);
    }

    fn open_link(self: &Arc<Self>, transport: Transport) -> Result<u64, ClientError> {
        let Transport {
            reader,
            writer,
            close,
        } = transport;
        let mut state = self.lock();
        state.links_made += 1;
        let id = state.links_made;
        state.link = Some(Arc::new(Link {
            id,
            writer: Mutex::new(writer),
            close,
        }));
        state.bye = None;
        drop(state);
        let shared = Arc::clone(self);
        thread::Builder::new()
            .name("lofuse-replies".into())
            .spawn(move || shared.read_replies(id, reader))
            .inspect_err(|_| self.lose(id, None))?;

        Ok(id)
    }

    /// Version, attach and every fid back in place, in one round trip.
    fn handshake(&self, places: &[(u32, Place)]) -> Result<Handshake, ClientError> {
        let mut msgs = vec![
            Tmsg::Version {
                msize: wire::MAX_MSIZE,
                version: wire::VERSION.to_vec(),
            },
            Tmsg::Attach {
                fid: ROOT_FID,
                afid: wire::NOFID,
                uname: Vec::new(),
                aname: Vec::new(),
                n_uname: NO_UID,
            },
        ];
        for (fid, place) in places {
            msgs.extend(restore_requests(*fid, place));
        }
        let mut replies = self.exchange(&msgs, Origin::Handshake).into_iter();
        let msize = version_msize(replies.next().flatten())?;
        let root = attached_root(replies.next().flatten())?;
        let restored = places
            .iter()
            .filter_map(|(fid, place)| Some((*fid, restored(place, &mut replies)?)))
            .collect();

        Ok(Handshake {
            msize,
            root,
            restored,
        })
    }

    fn go_live(&self, link_id: u64, handshake: Handshake) -> Result<(), ClientError> {
        let mut state = self.lock();
        if state.link_id() != Some(link_id) {
            return Err(ClientError::ConnectionLost);
        }
        let unwanted = state.fids.settle(handshake.restored);
        state.live = true;
        drop(state);
        let io_unit = handshake.msize.saturating_sub(wire::IO_HEADER);
        self.io_unit.store(io_unit, Ordering::Relaxed);
        let clunks: Vec<Tmsg> = unwanted
            .into_iter()
            .map(|fid| Tmsg::Clunk { fid })
            .collect();
        self.send(&clunks, Origin::Caller, None, 0);

        Ok(())
    }

    /// Replaces the link with one built on `transport`, and returns the root
    /// the host attached.
    fn establish(self: &Arc<Self>, transport: Transport) -> Result<Qid, ClientError> {
        self.hang_up(false);
        let places = self.lock().fids.places();
        let link_id = self.open_link(transport)?;
        let result = self.handshake(&places).and_then(|handshake| {
            let root = handshake.root;
            self.go_live(link_id, handshake)?;

            Ok(root)
        });
        if result.is_err() {
            self.lose(link_id, None);
        }

        result
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        self.shared.hang_up(false);
    }
}

impl Client {
    pub fn connect(transport: Transport) -> Result<Self, ClientError> {
        let shared = Arc::new(Shared {
            state: Mutex::new(State::default()),
            room: Condvar::new(),
            io_unit: AtomicU32::new(0),
        });
        let root = shared.establish(transport)?;

        Ok(Self {
            shared,
            root,
            next_fid: AtomicU32::new(ROOT_FID + 1),
        })
    }

    /// Carries on over a new connection, with every fid where it was.
    pub fn reconnect(&self, transport: Transport) -> Result<(), ClientError> {
        self.shared.establish(transport).map(drop)
    }

    pub fn is_dead(&self) -> bool {
        !self.shared.lock().live
    }

    /// Why the host ended the connection, if it said so.
    pub fn bye(&self) -> Option<u8> {
        self.shared.lock().bye
    }

    /// Tells the host that this peer will not come back, and hangs up.
    pub fn leave(&self) {
        self.shared.hang_up(true);
    }

    pub const fn root(&self) -> Qid {
        self.root
    }

    /// The most bytes a single Tread or Twrite can carry.
    pub fn io_unit(&self) -> u32 {
        self.shared.io_unit.load(Ordering::Relaxed)
    }

    pub fn new_fid(&self) -> u32 {
        loop {
            let fid = self.next_fid.fetch_add(1, Ordering::Relaxed);
            if fid != ROOT_FID && fid != wire::NOFID {
                return fid;
            }
        }
    }

    pub fn call(&self, msg: Tmsg) -> Res<Rmsg> {
        self.pipeline(&[msg]).pop().unwrap_or(Err(LOST))
    }

    /// Sends requests whose replies nobody needs, without waiting for the
    /// host.
    pub fn send_only(&self, msgs: &[Tmsg]) {
        for batch in msgs.chunks(BATCH) {
            self.shared.send(batch, Origin::Caller, None, 0);
        }
    }

    /// Sends all the requests, then collects their replies. The host handles
    /// them in order, whether or not an earlier one failed.
    pub fn pipeline(&self, msgs: &[Tmsg]) -> Vec<Res<Rmsg>> {
        self.shared
            .exchange(msgs, Origin::Caller)
            .into_iter()
            .map(|reply| reply.unwrap_or(Err(LOST)))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use std::{
        fs,
        net::Shutdown,
        os::unix::net::UnixStream,
        path::{Path, PathBuf},
    };

    use super::*;
    use crate::server::{Share, serve};

    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            let mut random = [0u8; 8];
            getrandom::fill(&mut random).unwrap();
            let name = format!("lofuse-client-{:016x}", u64::from_le_bytes(random));
            let path = std::env::temp_dir().join(name);
            fs::create_dir_all(&path).unwrap();

            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            drop(fs::remove_dir_all(&self.0));
        }
    }

    fn names(path: &[&str]) -> Vec<Vec<u8>> {
        path.iter().map(|name| name.as_bytes().to_vec()).collect()
    }

    fn place(path: &[&str], open: Option<u32>) -> Place {
        Place {
            path: names(path),
            open,
        }
    }

    fn replay(fids: &mut Fids, msg: &Tmsg, reply: Rmsg) {
        Effect::of(msg).apply(fids, &Ok(reply));
    }

    fn walk(fids: &mut Fids, fid: u32, newfid: u32, path: &[&str]) {
        let qids = vec![Qid::default(); path.len()];
        let names = names(path);
        replay(
            fids,
            &Tmsg::Walk { fid, newfid, names },
            Rmsg::Walk { qids },
        );
    }

    /// Serves `dir` over a fresh socket pair, as a host would.
    fn serve_dir(dir: &Path) -> (Transport, UnixStream) {
        let (near, far) = UnixStream::pair().unwrap();
        let share = Share::new(dir).unwrap();
        let reader = far.try_clone().unwrap();
        let cut = far.try_clone().unwrap();
        thread::spawn(move || serve(&share, false, reader, &Mutex::new(far), || {}));
        let closer = near.try_clone().unwrap();
        let transport = Transport {
            reader: Box::new(near.try_clone().unwrap()),
            writer: Box::new(near),
            close: Box::new(move || drop(closer.shutdown(Shutdown::Both))),
        };

        (transport, cut)
    }

    fn read_all(client: &Client, fid: u32) -> Res<Vec<u8>> {
        let read = Tmsg::Read {
            fid,
            offset: 0,
            count: 4096,
        };

        match client.call(read)? {
            Rmsg::Read { data } => Ok(data),
            _ => Err(libc::EIO),
        }
    }

    #[test]
    fn walks_opens_and_creates_are_tracked_without_their_one_time_flags() {
        let mut fids = Fids::default();
        fids.0.insert(ROOT_FID, Place::default());
        walk(&mut fids, ROOT_FID, 1, &["a", "b"]);
        walk(&mut fids, 1, 2, &[]);
        let open = Tmsg::Lopen {
            fid: 2,
            flags: 2 | compat::WIRE_O_TRUNC,
        };
        replay(
            &mut fids,
            &open,
            Rmsg::Lopen {
                qid: Qid::default(),
                iounit: 0,
            },
        );
        let create = Tmsg::Lcreate {
            fid: 1,
            name: b"c".to_vec(),
            flags: 1 | compat::WIRE_O_CREAT | compat::WIRE_O_EXCL,
            mode: 0o644,
            gid: 0,
        };
        replay(
            &mut fids,
            &create,
            Rmsg::Lcreate {
                qid: Qid::default(),
                iounit: 0,
            },
        );

        assert_eq!(fids.0[&1], place(&["a", "b", "c"], Some(1)));
        assert_eq!(fids.0[&2], place(&["a", "b"], Some(2)));
    }

    #[test]
    fn failed_and_partial_walks_make_no_fid() {
        let mut fids = Fids::default();
        fids.0.insert(ROOT_FID, Place::default());
        let names = names(&["a", "b"]);
        let msg = Tmsg::Walk {
            fid: ROOT_FID,
            newfid: 1,
            names,
        };
        replay(
            &mut fids,
            &msg,
            Rmsg::Walk {
                qids: vec![Qid::default()],
            },
        );
        Effect::of(&msg).apply(&mut fids, &Err(libc::ENOENT));

        assert!(!fids.0.contains_key(&1));
    }

    #[test]
    fn renames_move_fids_and_unlinks_drop_them() {
        let mut fids = Fids::default();
        fids.0.insert(ROOT_FID, Place::default());
        walk(&mut fids, ROOT_FID, 1, &["dir"]);
        walk(&mut fids, ROOT_FID, 2, &["dir", "file"]);
        walk(&mut fids, ROOT_FID, 3, &["other"]);
        walk(&mut fids, ROOT_FID, 4, &["gone"]);
        let rename = Tmsg::Renameat {
            olddirfid: ROOT_FID,
            oldname: b"dir".to_vec(),
            newdirfid: ROOT_FID,
            newname: b"other".to_vec(),
        };
        replay(&mut fids, &rename, Rmsg::Renameat);
        let unlink = Tmsg::Unlinkat {
            dirfid: ROOT_FID,
            name: b"gone".to_vec(),
            flags: 0,
        };
        replay(&mut fids, &unlink, Rmsg::Unlinkat);

        assert_eq!(fids.0[&1], place(&["other"], None));
        assert_eq!(fids.0[&2], place(&["other", "file"], None));
        assert!(!fids.0.contains_key(&3), "the old target was replaced");
        assert!(!fids.0.contains_key(&4));
    }

    #[test]
    fn a_clunk_counts_even_when_its_reply_is_an_error() {
        let mut fids = Fids::default();
        walk(&mut fids, ROOT_FID, 1, &[]);
        Effect::of(&Tmsg::Clunk { fid: 1 }).apply(&mut fids, &Err(libc::EBADF));

        assert!(!fids.0.contains_key(&1));
    }

    #[test]
    fn settling_keeps_restored_fids_and_returns_those_clunked_meanwhile() {
        let mut fids = Fids::default();
        fids.0.insert(1, place(&["a"], None));
        let restored = vec![(1, place(&["a"], None)), (2, place(&["b"], Some(0)))];

        assert_eq!(fids.settle(restored), vec![2]);
        assert_eq!(fids.0.len(), 2, "the restored fid and the root");
    }

    #[test]
    fn a_reconnect_puts_open_files_back_where_they_were() {
        let dir = TempDir::new();
        fs::create_dir_all(dir.0.join("sub")).unwrap();
        fs::write(dir.0.join("sub/file"), "data").unwrap();
        let (transport, cut) = serve_dir(&dir.0);
        let client = Client::connect(transport).unwrap();
        let (file, dropped) = (client.new_fid(), client.new_fid());
        let replies = client.pipeline(&[
            Tmsg::Walk {
                fid: ROOT_FID,
                newfid: file,
                names: names(&["sub", "file"]),
            },
            Tmsg::Lopen {
                fid: file,
                flags: 0,
            },
            Tmsg::Walk {
                fid: ROOT_FID,
                newfid: dropped,
                names: Vec::new(),
            },
            Tmsg::Renameat {
                olddirfid: ROOT_FID,
                oldname: b"sub".to_vec(),
                newdirfid: ROOT_FID,
                newname: b"moved".to_vec(),
            },
        ]);
        assert!(replies.iter().all(Result::is_ok), "{replies:?}");
        client.send_only(&[Tmsg::Clunk { fid: dropped }]);

        cut.shutdown(Shutdown::Both).unwrap();
        while !client.is_dead() {
            thread::yield_now();
        }
        assert_eq!(read_all(&client, file), Err(LOST));
        client.reconnect(serve_dir(&dir.0).0).unwrap();

        assert_eq!(read_all(&client, file).unwrap(), b"data");
        let getattr = Tmsg::Getattr {
            fid: dropped,
            mask: wire::GETATTR_BASIC,
        };
        assert_eq!(client.call(getattr), Err(libc::EBADF));
    }

    #[test]
    fn a_host_that_says_bye_is_heard() {
        let dir = TempDir::new();
        let (transport, cut) = serve_dir(&dir.0);
        let client = Client::connect(transport).unwrap();
        (&cut)
            .write_all(&wire::bye(wire::RBYE, wire::BYE_KICKED))
            .unwrap();
        while !client.is_dead() {
            thread::yield_now();
        }

        assert_eq!(client.bye(), Some(wire::BYE_KICKED));
    }
}
