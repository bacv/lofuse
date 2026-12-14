use std::{
    env,
    ffi::{OsStr, OsString},
    fmt,
    fs::{self, File, OpenOptions},
    io,
    io::Read as _,
    net::{Ipv4Addr, Shutdown, SocketAddr, SocketAddrV4, TcpListener, TcpStream},
    os::unix::{
        ffi::OsStrExt as _,
        net::{UnixListener, UnixStream},
    },
    path::{Component, Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc,
        mpsc::{Receiver, RecvTimeoutError, Sender},
    },
    thread,
    thread::JoinHandle,
    time::{Duration, Instant},
};

use crate::{
    args::{Args, ArgsError, Flag},
    client::{Client, ClientError, Transport},
    code,
    code::{CodeError, Target},
    control,
    control::ControlError,
    events::{Event, Events},
    fs::Mount,
    host::HostShare,
    net,
    net::{HANDSHAKE_TIMEOUT, JoinError, Link},
    secure,
    server::Share,
    sys, wire,
};

const POLL: Duration = Duration::from_millis(50);
/// How long the server waits for a first command, and stays after the last.
const LINGER: Duration = Duration::from_secs(1);
const LOCK_TRIES: u32 = 20;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const HANG_UP_CHECK: Duration = Duration::from_secs(1);
const DEFAULT_GIVE_UP: Duration = Duration::from_secs(600);
const FIRST_RETRY: Duration = Duration::from_millis(100);
const LAST_RETRY: Duration = Duration::from_secs(5);
const DEFAULT_CACHE_SECS: u64 = 5;
const FIRST_RANDOM_PORT: u16 = 50_000;
const RANDOM_PORTS: u16 = 10_000;
const PORT_TRIES: usize = 32;

const SHARE_FLAGS: &[Flag] = &[
    Flag::switch(&["--read"]),
    Flag::with_value(&["-p", "--port"]),
    Flag::with_value(&["-b", "--bind"]),
    Flag::with_value(&["--expire"]),
];
const INVITE_FLAGS: &[Flag] = &[Flag::switch(&["--read"]), Flag::with_value(&["--expire"])];
const CONNECT_FLAGS: &[Flag] = &[
    Flag::with_value(&["-o", "--name"]),
    Flag::with_value(&["--cache"]),
];
const STOP_FLAGS: &[Flag] = &[Flag::switch(&["--all"])];

#[derive(Debug, thiserror::Error)]
enum CommandError {
    #[error(transparent)]
    Args(#[from] ArgsError),
    #[error(transparent)]
    Code(#[from] CodeError),
    #[error(transparent)]
    Join(#[from] JoinError),
    #[error(transparent)]
    Client(#[from] ClientError),
    #[error("no command given")]
    NoCommand,
    #[error("unknown command {0:?}; see lofuse --help")]
    UnknownCommand(String),
    #[error("cannot share {}: {source}", .path.display())]
    Share { path: PathBuf, source: io::Error },
    #[error("{} is already shared; lofuse invite prints another code", .0.display())]
    AlreadyShared(PathBuf),
    #[error("the server already listens on {0}; share without -p and -b, or with these")]
    AlreadyListens(SocketAddrV4),
    #[error("cannot listen for peers: {0}")]
    Listen(#[source] io::Error),
    #[error("{} is not shared", .0.display())]
    NotShared(PathBuf),
    #[error("{} is not shared or mounted", .0.display())]
    NothingThere(PathBuf),
    #[error("kick needs the number of a peer; see lofuse peers")]
    MissingPeer,
    #[error("{0:?} is not a peer number")]
    NotAPeerNumber(String),
    #[error("there is no peer {0}")]
    NoSuchPeer(u32),
    #[error("connect needs HOST:PORT:CODE")]
    MissingTarget,
    #[error("{0:?} is not a plain name; choose one with -o NAME")]
    NotAName(OsString),
    #[error("{} already exists; choose another name with -o NAME", .0.display())]
    NameTaken(PathBuf),
    #[error("{}: {source}", .path.display())]
    Path { path: PathBuf, source: io::Error },
    #[error("cannot mount {}: {source}", .path.display())]
    Mount { path: PathBuf, source: io::Error },
    #[error("cannot start a thread: {0}")]
    Thread(#[source] io::Error),
}

/// Why a mount ended without being asked to.
#[derive(Debug, thiserror::Error)]
enum Gone {
    #[error("the host stopped sharing")]
    HostStopped,
    #[error("the host no longer accepts this peer")]
    NotAccepted,
    #[error("no connection to the host for {}", age(*.0))]
    NoConnection(Duration),
}

enum End {
    Stopped,
    UnmountedElsewhere,
    Gone(Gone),
}

enum Attempt {
    Refused,
    Failed,
}

enum Found {
    Share(Arc<HostShare>),
    Mount(Arc<Mounted>),
}

struct Daemon {
    held: Mutex<Held>,
    activity: Mutex<Activity>,
    give_up: Duration,
}

#[derive(Default)]
struct Held {
    shares: Vec<Arc<HostShare>>,
    mounts: Vec<Arc<Mounted>>,
    ended: Vec<Ended>,
    listener: Option<PeerListener>,
}

struct Activity {
    commands: usize,
    since: Instant,
}

struct Ended {
    point: PathBuf,
    reason: String,
}

struct PeerListener {
    addr: SocketAddrV4,
    closed: Arc<AtomicBool>,
}

#[derive(Clone, Copy)]
struct Wanted {
    ip: Option<Ipv4Addr>,
    port: Option<u16>,
}

struct Mounted {
    point: PathBuf,
    remote: String,
    read_only: bool,
    started: Instant,
    events: Events,
    lost_since: Mutex<Option<Instant>>,
    /// Dropping the sender tells the supervisor to stop.
    stop: Mutex<Option<Sender<()>>>,
    supervisor: Mutex<Option<JoinHandle<()>>>,
}

/// Keeps one mount connected, on a thread of its own.
struct Supervisor {
    mounted: Arc<Mounted>,
    client: Arc<Client>,
    mount: Mount,
    /// Where to reconnect, with the code for coming back.
    target: Target,
    stop: Receiver<()>,
    give_up: Duration,
}

/// What a command prints, sent back to the `lofuse` that asked.
struct Output {
    stream: UnixStream,
    gone: bool,
}

/// Returns at once if this user's server is already running.
pub fn run() -> Result<(), ControlError> {
    let dir = control::dir()?;
    let lock = OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join("lock"))?;
    if !take_lock(&lock) {
        return Ok(());
    }
    sys::catch_signals();
    let socket = dir.join("sock");
    let listener = bind_control(&socket)?;
    let daemon = Arc::new(Daemon::new(give_up_from_env()));
    serve_commands(&daemon, &listener);
    drop(fs::remove_file(&socket));
    daemon.stop_everything();

    Ok(())
}

fn take_lock(file: &File) -> bool {
    (0..LOCK_TRIES).any(|attempt| {
        if attempt > 0 {
            thread::sleep(POLL);
        }

        sys::lock(file)
    })
}

fn bind_control(socket: &Path) -> io::Result<UnixListener> {
    match fs::remove_file(socket) {
        Err(err) if err.kind() != io::ErrorKind::NotFound => return Err(err),
        _ => {}
    }
    let listener = UnixListener::bind(socket)?;
    listener.set_nonblocking(true)?;

    Ok(listener)
}

fn give_up_from_env() -> Duration {
    env::var("LOFUSE_GIVE_UP_SECS")
        .ok()
        .and_then(|secs| secs.parse().ok())
        .map_or(DEFAULT_GIVE_UP, Duration::from_secs)
}

/// Accepting is polled, so that a signal or an empty server is noticed.
fn serve_commands(daemon: &Arc<Daemon>, listener: &UnixListener) {
    while !sys::terminated() && !daemon.may_exit() {
        match listener.accept() {
            Ok((stream, _)) => daemon.start_command(stream),
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => thread::sleep(POLL),
            Err(err) => {
                eprintln!("lofuse: control socket: {err}");
                thread::sleep(POLL);
            }
        }
    }
}

fn stop_requested(stop: &Receiver<()>, wait: Duration) -> bool {
    !matches!(stop.recv_timeout(wait), Err(RecvTimeoutError::Timeout))
}

fn transport(link: Link) -> io::Result<Transport> {
    let reader = link.keys.reader(link.stream.try_clone()?);
    let closer = link.stream.try_clone()?;

    Ok(Transport {
        reader: Box::new(reader),
        writer: Box::new(link.keys.writer(link.stream)),
        close: Box::new(move || drop(closer.shutdown(Shutdown::Both))),
    })
}

fn bind_peers(wanted: Wanted) -> io::Result<TcpListener> {
    let ip = wanted.ip.unwrap_or(Ipv4Addr::UNSPECIFIED);
    if let Some(port) = wanted.port {
        return TcpListener::bind(SocketAddrV4::new(ip, port));
    }
    let mut last = io::Error::from(io::ErrorKind::AddrInUse);
    for _ in 0..PORT_TRIES {
        match TcpListener::bind(SocketAddrV4::new(ip, random_port())) {
            Ok(listener) => return Ok(listener),
            Err(err) if err.kind() == io::ErrorKind::AddrInUse => last = err,
            Err(err) => return Err(err),
        }
    }

    Err(last)
}

fn random_port() -> u16 {
    let [low, high, ..] = code::generate();

    FIRST_RANDOM_PORT + u16::from_le_bytes([low, high]) % RANDOM_PORTS
}

fn bound_addr(listener: &TcpListener) -> io::Result<SocketAddrV4> {
    match listener.local_addr()? {
        SocketAddr::V4(addr) => Ok(addr),
        SocketAddr::V6(_) => Err(io::ErrorKind::Unsupported.into()),
    }
}

fn accept_peers(daemon: &Arc<Daemon>, listener: &TcpListener, closed: &AtomicBool) {
    for stream in listener.incoming() {
        if closed.load(Ordering::SeqCst) {
            break;
        }
        match stream {
            Ok(stream) => daemon.start_peer(stream),
            Err(err) => {
                eprintln!("lofuse: accepting a peer: {err}");
                thread::sleep(POLL);
            }
        }
    }
}

/// Hands the connection to the share whose code its first message was made
/// with. Whoever has no code gets no answer at all.
fn welcome_peer(shares: Vec<Arc<HostShare>>, mut stream: TcpStream) {
    if stream.set_read_timeout(Some(HANDSHAKE_TIMEOUT)).is_err() {
        return;
    }
    let Ok(Some(first)) = secure::read_first(&mut stream) else {
        return;
    };
    for share in shares {
        match share.serve(stream, &first) {
            Ok(()) => return,
            Err(untouched) => stream = untouched,
        }
    }
}

/// `cwd` joined with what the user gave, without `.` and `..`, and with the
/// parent's symbolic links resolved. The path itself is not looked at, as it
/// may be a mount whose host is away.
fn locate(cwd: &Path, given: Option<&OsString>) -> PathBuf {
    let path = normalize(&given.map_or_else(|| cwd.to_owned(), |given| cwd.join(given)));
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return path;
    };

    parent
        .canonicalize()
        .map_or_else(|_| path.clone(), |parent| parent.join(name))
}

fn normalize(path: &Path) -> PathBuf {
    let mut normal = PathBuf::new();
    for part in path.components() {
        match part {
            Component::CurDir => {}
            Component::ParentDir => {
                normal.pop();
            }
            other => normal.push(other),
        }
    }

    normal
}

fn plain_name(name: &OsStr) -> Result<&OsStr, CommandError> {
    let mut parts = Path::new(name).components();
    match (parts.next(), parts.next()) {
        (Some(Component::Normal(plain)), None) => Ok(plain),
        _ => Err(CommandError::NotAName(name.to_owned())),
    }
}

fn check_free(path: &Path) -> Result<(), CommandError> {
    match fs::symlink_metadata(path) {
        Ok(_) => Err(CommandError::NameTaken(path.to_owned())),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(source) => Err(CommandError::Path {
            path: path.to_owned(),
            source,
        }),
    }
}

fn make_mountpoint(path: &Path) -> Result<(), CommandError> {
    #[expect(
        clippy::create_dir,
        reason = "a directory that exists already is someone else's"
    )]
    fs::create_dir(path).map_err(|source| {
        if source.kind() == io::ErrorKind::AlreadyExists {
            CommandError::NameTaken(path.to_owned())
        } else {
            CommandError::Path {
                path: path.to_owned(),
                source,
            }
        }
    })
}

fn peer_number(given: Option<&OsString>) -> Result<u32, CommandError> {
    let text = given.ok_or(CommandError::MissingPeer)?.to_string_lossy();

    text.parse()
        .map_err(|_| CommandError::NotAPeerNumber(text.into_owned()))
}

fn follow(events: &Receiver<Event>, out: &mut Output) {
    loop {
        match events.recv_timeout(HANG_UP_CHECK) {
            Ok(event) => out.line(&event),
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return,
        }
        if out.has_hung_up() {
            return;
        }
    }
}

fn share_line(share: &HostShare, port: u16) -> String {
    format!(
        "share  {}  {}  port {port}  {}  {}  up {}",
        mode(share.read_only),
        share.share.root.display(),
        count(share.peers().len(), "peer"),
        count(share.unused(), "unused code"),
        age(share.started.elapsed()),
    )
}

const fn mode(read_only: bool) -> &'static str {
    if read_only { "ro" } else { "rw" }
}

fn count(number: usize, thing: &str) -> String {
    if number == 1 {
        format!("1 {thing}")
    } else {
        format!("{number} {thing}s")
    }
}

fn age(elapsed: Duration) -> String {
    let secs = elapsed.as_secs();

    match secs {
        0..60 => format!("{secs}s"),
        60..3600 => format!("{}m", secs / 60),
        3600..86_400 => format!("{}h", secs / 3600),
        _ => format!("{}d", secs / 86_400),
    }
}

impl Daemon {
    fn new(give_up: Duration) -> Self {
        Self {
            held: Mutex::default(),
            activity: Mutex::new(Activity {
                commands: 0,
                since: Instant::now(),
            }),
            give_up,
        }
    }

    fn may_exit(&self) -> bool {
        let activity = self.activity.lock().unwrap();
        let idle = activity.commands == 0 && activity.since.elapsed() >= LINGER;
        drop(activity);

        idle && self.held.lock().unwrap().is_empty()
    }

    fn start_command(self: &Arc<Self>, stream: UnixStream) {
        self.activity.lock().unwrap().commands += 1;
        let daemon = Arc::clone(self);
        let spawned = thread::Builder::new()
            .name("lofuse-command".into())
            .spawn(move || {
                daemon.answer(stream);
                daemon.command_done();
            });
        if let Err(err) = spawned {
            eprintln!("lofuse: cannot start a thread: {err}");
            self.command_done();
        }
    }

    fn command_done(&self) {
        let mut activity = self.activity.lock().unwrap();
        activity.commands -= 1;
        activity.since = Instant::now();
    }

    fn answer(self: &Arc<Self>, mut stream: UnixStream) {
        if stream.set_nonblocking(false).is_err()
            || stream.set_read_timeout(Some(REQUEST_TIMEOUT)).is_err()
        {
            return;
        }
        let Ok((cwd, args)) = control::read_request(&mut stream) else {
            return;
        };
        let mut out = Output::new(stream);
        let status = match self.run_command(&cwd, &args, &mut out) {
            Ok(()) => 0,
            Err(err) => {
                out.error(&err);

                1
            }
        };
        out.exit(status);
    }

    fn run_command(
        self: &Arc<Self>,
        cwd: &Path,
        args: &[OsString],
        out: &mut Output,
    ) -> Result<(), CommandError> {
        let (name, args) = args.split_first().ok_or(CommandError::NoCommand)?;

        match name.to_str() {
            Some("share") => self.share(cwd, args, out),
            Some("invite") => self.invite(cwd, args, out),
            Some("connect") => self.connect(cwd, args, out),
            Some("list") => self.list(args, out),
            Some("peers") => self.peers(cwd, args, out),
            Some("kick") => self.kick(cwd, args, out),
            Some("revoke") => self.revoke(cwd, args, out),
            Some("attach") => self.attach(cwd, args, out),
            Some("stop") => self.stop(cwd, args, out),
            _ => Err(CommandError::UnknownCommand(
                name.to_string_lossy().into_owned(),
            )),
        }
    }

    fn share(
        self: &Arc<Self>,
        cwd: &Path,
        args: &[OsString],
        out: &mut Output,
    ) -> Result<(), CommandError> {
        let args = Args::parse(args, SHARE_FLAGS, 1)?;
        let wanted = Wanted {
            ip: args.value("-b", "an IPv4 address")?,
            port: args.value("-p", "a port number")?,
        };
        let lifetime = args.code_lifetime()?;
        let dir = locate(cwd, args.positional.first());
        let share = Share::new(&dir).map_err(|source| CommandError::Share { path: dir, source })?;
        let mut held = self.held.lock().unwrap();
        if held.share_at(&share.root).is_some() {
            return Err(CommandError::AlreadyShared(share.root));
        }
        let port = self.listen(&mut held, wanted)?;
        let host = Arc::new(HostShare::new(share, args.has("--read")));
        let code = host.invite(false, lifetime);
        held.shares.push(host);
        drop(held);
        out.line(format_args!("{port}:{}", code::encode(&code)));

        Ok(())
    }

    /// The port that peers reach every share on, opened if need be.
    fn listen(self: &Arc<Self>, held: &mut Held, wanted: Wanted) -> Result<u16, CommandError> {
        if let Some(listener) = &held.listener {
            if !wanted.accepts(listener.addr) {
                return Err(CommandError::AlreadyListens(listener.addr));
            }

            return Ok(listener.addr.port());
        }
        let listener = PeerListener::open(self, wanted).map_err(CommandError::Listen)?;
        let port = listener.addr.port();
        held.listener = Some(listener);

        Ok(port)
    }

    fn start_peer(self: &Arc<Self>, stream: TcpStream) {
        let shares = self.held.lock().unwrap().shares.clone();
        let spawned = thread::Builder::new()
            .name("lofuse-peer".into())
            .spawn(move || welcome_peer(shares, stream));
        if let Err(err) = spawned {
            eprintln!("lofuse: cannot start a thread: {err}");
        }
    }

    fn invite(&self, cwd: &Path, args: &[OsString], out: &mut Output) -> Result<(), CommandError> {
        let args = Args::parse(args, INVITE_FLAGS, 1)?;
        let lifetime = args.code_lifetime()?;
        let (share, port) = self.share_at(&locate(cwd, args.positional.first()))?;
        let code = share.invite(args.has("--read"), lifetime);
        out.line(format_args!("{port}:{}", code::encode(&code)));

        Ok(())
    }

    fn connect(
        self: &Arc<Self>,
        cwd: &Path,
        args: &[OsString],
        out: &mut Output,
    ) -> Result<(), CommandError> {
        let args = Args::parse(args, CONNECT_FLAGS, 1)?;
        let given = args.positional.first().ok_or(CommandError::MissingTarget)?;
        let target = code::parse_target(&given.to_string_lossy())?;
        let cache = args
            .value("--cache", "a number of seconds")?
            .unwrap_or(DEFAULT_CACHE_SECS);
        let chosen = args.value::<String>("-o", "a name")?.map(OsString::from);
        let parent = cwd.canonicalize().map_err(|source| CommandError::Path {
            path: cwd.to_owned(),
            source,
        })?;
        if let Some(chosen) = &chosen {
            check_free(&parent.join(plain_name(chosen)?))?;
        }
        let link = net::join(&target)?;
        let offered = OsStr::from_bytes(&link.hello.name).to_owned();
        let point = parent.join(plain_name(chosen.as_ref().unwrap_or(&offered))?);
        let read_only = link.hello.read_only;
        self.mount(&point, link, target, Duration::from_secs(cache))?;
        let how = if read_only { "read-only" } else { "read-write" };
        out.line(format_args!("mounted {} {how}", point.display()));

        Ok(())
    }

    fn mount(
        self: &Arc<Self>,
        point: &Path,
        link: Link,
        target: Target,
        cache: Duration,
    ) -> Result<(), CommandError> {
        let read_only = link.hello.read_only;
        let comeback = Target {
            code: link.hello.comeback,
            ..target
        };
        let failed_mount = |source| CommandError::Mount {
            path: point.to_owned(),
            source,
        };
        let client = Arc::new(Client::connect(transport(link).map_err(failed_mount)?)?);
        // The host has counted this peer in, so it is told when the mount
        // does not come about.
        make_mountpoint(point).inspect_err(|_| client.leave())?;
        let mounted = self.start_mount(point, &client, comeback, read_only, cache);
        if mounted.is_err() {
            client.leave();
            drop(fs::remove_dir(point));
        }

        mounted
    }

    fn start_mount(
        self: &Arc<Self>,
        point: &Path,
        client: &Arc<Client>,
        comeback: Target,
        read_only: bool,
        cache: Duration,
    ) -> Result<(), CommandError> {
        let mount =
            crate::fs::mount(Arc::clone(client), point, read_only, cache).map_err(|source| {
                CommandError::Mount {
                    path: point.to_owned(),
                    source,
                }
            })?;
        let (stop, stopped) = mpsc::channel();
        let mounted = Arc::new(Mounted::new(point, &comeback, read_only, stop));
        let supervisor = Supervisor {
            mounted: Arc::clone(&mounted),
            client: Arc::clone(client),
            mount,
            target: comeback,
            stop: stopped,
            give_up: self.give_up,
        };
        // Held across the spawn, so that a mount that ends at once is
        // forgotten only after it was added.
        let mut held = self.held.lock().unwrap();
        let daemon = Arc::clone(self);
        let handle = thread::Builder::new()
            .name("lofuse-mount".into())
            .spawn(move || supervisor.run(&daemon))
            .map_err(CommandError::Thread)?;
        *mounted.supervisor.lock().unwrap() = Some(handle);
        held.mounts.push(mounted);
        drop(held);

        Ok(())
    }

    fn list(&self, args: &[OsString], out: &mut Output) -> Result<(), CommandError> {
        Args::parse(args, &[], 0)?;
        let mut held = self.held.lock().unwrap();
        let shares = held.shares.clone();
        let mounts = held.mounts.clone();
        let ended = std::mem::take(&mut held.ended);
        let port = held.port();
        drop(held);
        for share in shares {
            out.line(share_line(&share, port));
        }
        for mounted in mounts {
            out.line(mounted.line());
        }
        for ended in ended {
            out.line(format_args!(
                "ended  {}  {}",
                ended.point.display(),
                ended.reason
            ));
        }

        Ok(())
    }

    fn peers(&self, cwd: &Path, args: &[OsString], out: &mut Output) -> Result<(), CommandError> {
        let args = Args::parse(args, &[], 1)?;
        let (share, _) = self.share_at(&locate(cwd, args.positional.first()))?;
        let mut peers = share.peers();
        peers.sort_by_key(|peer| peer.number);
        for peer in peers {
            let state = if peer.connected { "connected" } else { "away" };
            out.line(format_args!(
                "{}  {}  {}  {state}  {}",
                peer.number,
                peer.addr,
                mode(peer.read_only),
                age(peer.since.elapsed()),
            ));
        }

        Ok(())
    }

    fn kick(&self, cwd: &Path, args: &[OsString], out: &mut Output) -> Result<(), CommandError> {
        let args = Args::parse(args, &[], 2)?;
        let number = peer_number(args.positional.first())?;
        let (share, _) = self.share_at(&locate(cwd, args.positional.get(1)))?;
        if !share.kick(number) {
            return Err(CommandError::NoSuchPeer(number));
        }
        out.line(format_args!("peer {number} kicked"));

        Ok(())
    }

    fn revoke(&self, cwd: &Path, args: &[OsString], out: &mut Output) -> Result<(), CommandError> {
        let args = Args::parse(args, &[], 1)?;
        let (share, _) = self.share_at(&locate(cwd, args.positional.first()))?;
        out.line(format_args!(
            "{} cancelled",
            count(share.revoke(), "unused code")
        ));

        Ok(())
    }

    fn attach(&self, cwd: &Path, args: &[OsString], out: &mut Output) -> Result<(), CommandError> {
        let args = Args::parse(args, &[], 1)?;
        let path = locate(cwd, args.positional.first());
        let (followed, events) = match self.find(&path) {
            Some(Found::Share(share)) => (share.share.root.clone(), share.events.subscribe()),
            Some(Found::Mount(mounted)) => (mounted.point.clone(), mounted.events.subscribe()),
            None => return Err(CommandError::NothingThere(path)),
        };
        out.line(format_args!("following {}", followed.display()));
        follow(&events, out);

        Ok(())
    }

    fn stop(&self, cwd: &Path, args: &[OsString], out: &mut Output) -> Result<(), CommandError> {
        let args = Args::parse(args, STOP_FLAGS, 1)?;
        if args.has("--all") {
            for done in self.stop_everything() {
                out.line(done);
            }

            return Ok(());
        }
        let path = locate(cwd, args.positional.first());
        let done = match self.find(&path) {
            Some(Found::Share(share)) => self.stop_share(&share),
            Some(Found::Mount(mounted)) => mounted.stop(),
            None => return Err(CommandError::NothingThere(path)),
        };
        out.line(done);

        Ok(())
    }

    /// Stops every share and mount, and says what was stopped.
    fn stop_everything(&self) -> Vec<String> {
        let held = self.held.lock().unwrap();
        let shares = held.shares.clone();
        let mounts = held.mounts.clone();
        drop(held);
        let mut done: Vec<_> = shares.iter().map(|share| self.stop_share(share)).collect();
        done.extend(mounts.iter().map(|mounted| mounted.stop()));
        self.held.lock().unwrap().ended.clear();

        done
    }

    fn stop_share(&self, share: &Arc<HostShare>) -> String {
        let mut held = self.held.lock().unwrap();
        held.shares.retain(|held| !Arc::ptr_eq(held, share));
        let listener = if held.shares.is_empty() {
            held.listener.take()
        } else {
            None
        };
        drop(held);
        share.close();
        if let Some(listener) = listener {
            listener.close();
        }

        format!("stopped sharing {}", share.share.root.display())
    }

    fn forget_mount(&self, mounted: &Arc<Mounted>, gone: Option<&Gone>) {
        let mut held = self.held.lock().unwrap();
        held.mounts.retain(|held| !Arc::ptr_eq(held, mounted));
        if let Some(gone) = gone {
            held.ended.push(Ended {
                point: mounted.point.clone(),
                reason: gone.to_string(),
            });
        }
    }

    fn share_at(&self, dir: &Path) -> Result<(Arc<HostShare>, u16), CommandError> {
        let Some(Found::Share(share)) = self.find(dir) else {
            return Err(CommandError::NotShared(dir.to_owned()));
        };

        Ok((share, self.held.lock().unwrap().port()))
    }

    /// The share or mount at `path`. A share is also found by the path that
    /// symbolic links lead to.
    fn find(&self, path: &Path) -> Option<Found> {
        let held = self.held.lock().unwrap();
        if let Some(mounted) = held.mount_containing(path) {
            return Some(Found::Mount(Arc::clone(mounted)));
        }
        drop(held);
        let canonical = path.canonicalize().ok();
        let held = self.held.lock().unwrap();
        let found = held
            .share_containing(path)
            .or_else(|| held.share_containing(canonical.as_deref()?))
            .map(|share| Found::Share(Arc::clone(share)));
        drop(held);

        found
    }
}

impl Held {
    const fn is_empty(&self) -> bool {
        self.shares.is_empty() && self.mounts.is_empty() && self.ended.is_empty()
    }

    fn port(&self) -> u16 {
        self.listener
            .as_ref()
            .map_or(0, |listener| listener.addr.port())
    }

    fn share_at(&self, root: &Path) -> Option<&Arc<HostShare>> {
        self.shares.iter().find(|share| share.share.root == root)
    }

    /// The innermost share that `path` is in.
    fn share_containing(&self, path: &Path) -> Option<&Arc<HostShare>> {
        self.shares
            .iter()
            .filter(|share| path.starts_with(&share.share.root))
            .max_by_key(|share| share.share.root.as_os_str().len())
    }

    /// The innermost mount that `path` is in.
    fn mount_containing(&self, path: &Path) -> Option<&Arc<Mounted>> {
        self.mounts
            .iter()
            .filter(|mounted| path.starts_with(&mounted.point))
            .max_by_key(|mounted| mounted.point.as_os_str().len())
    }
}

impl PeerListener {
    fn open(daemon: &Arc<Daemon>, wanted: Wanted) -> io::Result<Self> {
        let listener = bind_peers(wanted)?;
        let addr = bound_addr(&listener)?;
        let closed = Arc::new(AtomicBool::new(false));
        let (daemon, closing) = (Arc::clone(daemon), Arc::clone(&closed));
        thread::Builder::new()
            .name("lofuse-listen".into())
            .spawn(move || accept_peers(&daemon, &listener, &closing))?;

        Ok(Self { addr, closed })
    }

    /// Stops listening. The accepting thread notices on the connection made
    /// here to wake it.
    fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
        let ip = if self.addr.ip().is_unspecified() {
            Ipv4Addr::LOCALHOST
        } else {
            *self.addr.ip()
        };
        drop(TcpStream::connect_timeout(
            &SocketAddrV4::new(ip, self.addr.port()).into(),
            HANDSHAKE_TIMEOUT,
        ));
    }
}

impl Wanted {
    /// Whether a listener at `addr` is what was asked for. Port 0 asks for
    /// any.
    fn accepts(self, addr: SocketAddrV4) -> bool {
        self.ip.is_none_or(|ip| ip == *addr.ip())
            && self
                .port
                .is_none_or(|port| port == 0 || port == addr.port())
    }
}

impl Mounted {
    fn new(point: &Path, target: &Target, read_only: bool, stop: Sender<()>) -> Self {
        Self {
            point: point.to_owned(),
            remote: format!("{}:{}", target.host, target.port),
            read_only,
            started: Instant::now(),
            events: Events::default(),
            lost_since: Mutex::new(None),
            stop: Mutex::new(Some(stop)),
            supervisor: Mutex::new(None),
        }
    }

    fn line(&self) -> String {
        let lost_since = *self.lost_since.lock().unwrap();
        let state = lost_since.map_or_else(
            || format!("up {}", age(self.started.elapsed())),
            |since| format!("reconnecting for {}", age(since.elapsed())),
        );

        format!(
            "mount  {}  {}  from {}  {state}",
            mode(self.read_only),
            self.point.display(),
            self.remote,
        )
    }

    fn mark_lost(&self) {
        *self.lost_since.lock().unwrap() = Some(Instant::now());
        self.events.emit(&Event::ConnectionLost);
    }

    fn mark_back(&self) {
        *self.lost_since.lock().unwrap() = None;
        self.events.emit(&Event::Reconnected);
    }

    /// Unmounts, and returns once the directory is gone.
    fn stop(&self) -> String {
        drop(self.stop.lock().unwrap().take());
        let supervisor = self.supervisor.lock().unwrap().take();
        if let Some(supervisor) = supervisor {
            drop(supervisor.join());
        }

        format!("unmounted {}", self.point.display())
    }
}

impl Supervisor {
    fn run(mut self, daemon: &Daemon) {
        let end = self.keep_connected();
        let Self {
            mounted,
            client,
            mount,
            ..
        } = self;
        drop(mount);
        if matches!(end, End::Stopped | End::UnmountedElsewhere) {
            client.leave();
        }
        if let Err(err) = fs::remove_dir(&mounted.point) {
            eprintln!("lofuse: removing {}: {err}", mounted.point.display());
        }
        let gone = match end {
            End::Gone(gone) => Some(gone),
            End::Stopped | End::UnmountedElsewhere => None,
        };
        let event = gone
            .as_ref()
            .map_or(Event::Unmounted, |gone| Event::MountEnded {
                reason: gone.to_string(),
            });
        mounted.events.emit(&event);
        mounted.events.end_all_streams();
        daemon.forget_mount(&mounted, gone.as_ref());
    }

    fn keep_connected(&mut self) -> End {
        loop {
            if let Err(end) = self.survive_a_loss() {
                return end;
            }
        }
    }

    fn survive_a_loss(&mut self) -> Result<(), End> {
        self.wait_until_lost()?;
        self.check_farewell()?;
        self.mounted.mark_lost();
        self.reconnect()?;
        self.mounted.mark_back();

        Ok(())
    }

    fn wait_until_lost(&self) -> Result<(), End> {
        while !self.client.is_dead() {
            self.pause(POLL)?;
        }

        Ok(())
    }

    fn pause(&self, wait: Duration) -> Result<(), End> {
        if stop_requested(&self.stop, wait) {
            return Err(End::Stopped);
        }
        if self.mount.ended() {
            return Err(End::UnmountedElsewhere);
        }

        Ok(())
    }

    /// Whether the host said why it ended the connection.
    fn check_farewell(&self) -> Result<(), End> {
        match self.client.bye() {
            None => Ok(()),
            Some(wire::BYE_STOPPED) => Err(End::Gone(Gone::HostStopped)),
            Some(_) => Err(End::Gone(Gone::NotAccepted)),
        }
    }

    fn reconnect(&mut self) -> Result<(), End> {
        let lost_at = Instant::now();
        let mut delay = FIRST_RETRY;

        loop {
            match self.try_reconnect() {
                Ok(()) => return Ok(()),
                Err(Attempt::Refused) => return Err(End::Gone(Gone::NotAccepted)),
                Err(Attempt::Failed) => {}
            }
            let left = self.give_up.saturating_sub(lost_at.elapsed());
            if left.is_zero() {
                return Err(End::Gone(Gone::NoConnection(self.give_up)));
            }
            self.pause(delay.min(left))?;
            delay = (delay * 2).min(LAST_RETRY);
        }
    }

    fn try_reconnect(&mut self) -> Result<(), Attempt> {
        let link = net::join(&self.target).map_err(|err| match err {
            JoinError::Refused => Attempt::Refused,
            JoinError::Unreachable(_) | JoinError::Incompatible => Attempt::Failed,
        })?;
        // The host takes the new code from now on, and the old one only until
        // the first request arrives.
        self.target.code = link.hello.comeback;
        let transport = transport(link).map_err(|_| Attempt::Failed)?;

        self.client.reconnect(transport).map_err(|err| {
            eprintln!(
                "lofuse: reconnecting {}: {err}",
                self.mounted.point.display()
            );
            Attempt::Failed
        })
    }
}

impl Output {
    const fn new(stream: UnixStream) -> Self {
        Self {
            stream,
            gone: false,
        }
    }

    fn line(&mut self, text: impl fmt::Display) {
        self.frame(control::OUT, text.to_string().as_bytes());
    }

    fn error(&mut self, err: &CommandError) {
        self.frame(control::ERR, err.to_string().as_bytes());
    }

    fn exit(mut self, status: u8) {
        self.frame(control::EXIT, &[status]);
    }

    fn frame(&mut self, kind: u8, bytes: &[u8]) {
        if !self.gone && control::write_frame(&mut self.stream, kind, bytes).is_err() {
            self.gone = true;
        }
    }

    /// Whether the `lofuse` that asked has gone, as it does on Ctrl-C. It
    /// sends nothing after its request, so anything to read means it has.
    fn has_hung_up(&mut self) -> bool {
        if self.gone || self.stream.set_nonblocking(true).is_err() {
            return true;
        }
        let read = self.stream.read(&mut [0u8; 1]);
        drop(self.stream.set_nonblocking(false));

        !matches!(read, Err(err) if err.kind() == io::ErrorKind::WouldBlock)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ages_are_short() {
        assert_eq!(age(Duration::from_secs(2)), "2s");
        assert_eq!(age(Duration::from_secs(600)), "10m");
        assert_eq!(age(Duration::from_secs(7300)), "2h");
        assert_eq!(age(Duration::from_secs(200_000)), "2d");
        assert_eq!(count(1, "peer"), "1 peer");
        assert_eq!(count(0, "unused code"), "0 unused codes");
    }

    #[test]
    fn paths_are_located_without_dots() {
        assert_eq!(normalize(Path::new("/a/./b/../c")), Path::new("/a/c"));
        assert_eq!(normalize(Path::new("/..")), Path::new("/"));
        let root = OsString::from("/");
        assert_eq!(locate(Path::new("/tmp"), Some(&root)), Path::new("/"));
    }

    #[test]
    fn a_mount_name_is_one_plain_name() {
        assert!(plain_name(OsStr::new("photos")).is_ok());
        for bad in ["", ".", "..", "a/b", "/abs"] {
            assert!(plain_name(OsStr::new(bad)).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_listener_matches_what_was_asked() {
        let addr = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 50_123);
        let wanted = |ip, port| Wanted { ip, port };
        assert!(wanted(None, None).accepts(addr));
        assert!(wanted(None, Some(0)).accepts(addr));
        assert!(wanted(None, Some(50_123)).accepts(addr));
        assert!(!wanted(None, Some(1)).accepts(addr));
        assert!(!wanted(Some(Ipv4Addr::LOCALHOST), None).accepts(addr));
    }
}
