#![allow(dead_code, reason = "each test file uses its own part of this")]

use std::{
    cmp::Reverse,
    collections::{BinaryHeap, HashMap},
    net::{SocketAddr, UdpSocket},
    path::{Path, PathBuf},
    process::Command,
    sync::{
        Arc, Condvar, Mutex, MutexGuard,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    thread::JoinHandle,
    time::{Duration, Instant},
};

pub const LOFUSE: &str = env!("CARGO_BIN_EXE_lofuse");
const RELAY_POLL: Duration = Duration::from_millis(20);
const MAX_REORDER_DELAY_MICROS: u64 = 3000;

/// A directory under the system's temporary one, removed when dropped.
pub struct TempDir(PathBuf);

pub struct Answer {
    pub code: i32,
    pub out: String,
    pub err: String,
}

/// One user's lofuse server, apart from any other: tests play two machines
/// with two of these.
pub struct Machine {
    control: TempDir,
    give_up_secs: Option<u64>,
    liveness_secs: Option<f64>,
}

/// What happens to datagrams on their way through a relay, each way.
#[derive(Debug, Clone, Copy, Default)]
pub struct Conditions {
    pub loss: f64,
    pub delay: Duration,
    /// The share of datagrams held back a little, so that later ones pass.
    pub reorder: f64,
    pub duplicate: f64,
    pub cut: bool,
    /// The first this many datagrams towards the host are lost.
    pub lose_first_up: usize,
    /// The first this many datagrams from the host are lost.
    pub lose_first_down: usize,
}

/// Passes UDP datagrams between peers and `upstream` under some
/// conditions, each peer from a port of its own. Stops when dropped.
pub struct Relay {
    pub port: u16,
    shared: Arc<RelayShared>,
    threads: Vec<JoinHandle<()>>,
}

struct RelayShared {
    near: UdpSocket,
    upstream: SocketAddr,
    /// The socket that speaks to the host for each peer.
    routes: Mutex<HashMap<SocketAddr, Arc<UdpSocket>>>,
    listeners: Mutex<Vec<JoinHandle<()>>>,
    conditions: Mutex<Conditions>,
    random: Mutex<u64>,
    passed: Mutex<[usize; 2]>,
    queue: Mutex<BinaryHeap<Reverse<Scheduled>>>,
    queued: Condvar,
    stopped: AtomicBool,
}

type Queue<'a> = MutexGuard<'a, BinaryHeap<Reverse<Scheduled>>>;

#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct Scheduled {
    due: Instant,
    order: u64,
    peer: SocketAddr,
    up: bool,
    bytes: Vec<u8>,
}

impl TempDir {
    pub fn new(label: &str) -> Self {
        let mut random = [0u8; 4];
        getrandom::fill(&mut random).unwrap();
        let path =
            std::env::temp_dir().join(format!("lf-{label}-{:08x}", u32::from_le_bytes(random)));
        std::fs::create_dir_all(&path).unwrap();

        Self(path.canonicalize().unwrap())
    }

    pub fn path(&self) -> &Path {
        &self.0
    }

    /// A new directory inside this one.
    pub fn dir(&self, name: &str) -> PathBuf {
        let path = self.0.join(name);
        std::fs::create_dir_all(&path).unwrap();

        path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        drop(std::fs::remove_dir_all(&self.0));
    }
}

impl Machine {
    pub fn new(label: &str) -> Self {
        Self {
            control: TempDir::new(label),
            give_up_secs: None,
            liveness_secs: None,
        }
    }

    /// Connections are lost after this much silence instead of 30 s.
    pub const fn losing_connections_after(mut self, secs: f64) -> Self {
        self.liveness_secs = Some(secs);

        self
    }

    pub fn giving_up_after(mut self, secs: u64) -> Self {
        self.give_up_secs = Some(secs);

        self
    }

    pub fn run(&self, cwd: &Path, args: &[&str]) -> Answer {
        let mut command = Command::new(LOFUSE);
        command
            .args(args)
            .current_dir(cwd)
            .env("LOFUSE_DIR", self.control.path().join("ctl"));
        if let Some(secs) = self.give_up_secs {
            command.env("LOFUSE_GIVE_UP_SECS", secs.to_string());
        }
        if let Some(secs) = self.liveness_secs {
            command.env("LOFUSE_LIVENESS_SECS", secs.to_string());
        }
        let output = command.output().unwrap();

        Answer {
            code: output.status.code().unwrap_or(-1),
            out: String::from_utf8_lossy(&output.stdout).trim().to_owned(),
            err: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
        }
    }

    /// Runs a command that must succeed, and returns what it printed.
    pub fn ok(&self, cwd: &Path, args: &[&str]) -> String {
        let answer = self.run(cwd, args);
        assert_eq!(answer.code, 0, "lofuse {args:?} failed: {}", answer.err);

        answer.out
    }

    pub fn list(&self) -> String {
        self.ok(Path::new("/"), &["list"])
    }

    pub fn running(&self) -> bool {
        self.control.path().join("ctl/sock").exists()
    }
}

impl Drop for Machine {
    fn drop(&mut self) {
        self.run(Path::new("/"), &["stop", "--all"]);
    }
}

pub fn wait_for(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(20);

    while !done() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        thread::sleep(Duration::from_millis(50));
    }
}

pub fn port_of(line: &str) -> u16 {
    line.split(':').next().unwrap().parse().unwrap()
}

impl Relay {
    pub fn new(upstream: u16, seed: u64, conditions: Conditions) -> Self {
        let near = UdpSocket::bind("127.0.0.1:0").unwrap();
        near.set_read_timeout(Some(RELAY_POLL)).unwrap();
        lofuse::sys::enlarge_buffers(&near, 4 << 20);
        let port = near.local_addr().unwrap().port();
        let shared = Arc::new(RelayShared {
            near,
            upstream: SocketAddr::from(([127, 0, 0, 1], upstream)),
            routes: Mutex::default(),
            listeners: Mutex::default(),
            conditions: Mutex::new(conditions),
            random: Mutex::new(seed),
            passed: Mutex::new([0; 2]),
            queue: Mutex::default(),
            queued: Condvar::new(),
            stopped: AtomicBool::new(false),
        });
        let loops: [fn(&Arc<RelayShared>); 2] = [relay_up, deliver];
        let threads = loops
            .into_iter()
            .map(|run| {
                let shared = Arc::clone(&shared);
                thread::spawn(move || run(&shared))
            })
            .collect();

        Self {
            port,
            shared,
            threads,
        }
    }

    pub fn set(&self, conditions: Conditions) {
        *self.shared.conditions.lock().unwrap() = conditions;
    }

    pub fn cut(&self) {
        self.shared.conditions.lock().unwrap().cut = true;
    }

    pub fn mend(&self) {
        self.shared.conditions.lock().unwrap().cut = false;
    }

    /// From now on datagrams of every peer reach the host from another port.
    pub fn roam(&self) {
        let peers: Vec<SocketAddr> = self.shared.routes.lock().unwrap().keys().copied().collect();
        for peer in peers {
            self.shared.open_route(peer);
        }
    }

    /// How many datagrams went up and down so far, lost ones included.
    pub fn passed(&self) -> [usize; 2] {
        *self.shared.passed.lock().unwrap()
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        self.shared.stopped.store(true, Ordering::SeqCst);
        self.shared.queued.notify_all();
        for thread in self.threads.drain(..) {
            thread.join().unwrap();
        }
        let listeners = std::mem::take(&mut *self.shared.listeners.lock().unwrap());
        for listener in listeners {
            listener.join().unwrap();
        }
    }
}

impl RelayShared {
    fn stopped(&self) -> bool {
        self.stopped.load(Ordering::SeqCst)
    }

    fn queue(&self) -> Queue<'_> {
        self.queue.lock().unwrap()
    }

    fn route(self: &Arc<Self>, peer: SocketAddr) -> Arc<UdpSocket> {
        let known = self.routes.lock().unwrap().get(&peer).cloned();

        known.unwrap_or_else(|| self.open_route(peer))
    }

    fn open_route(self: &Arc<Self>, peer: SocketAddr) -> Arc<UdpSocket> {
        let far = Arc::new(UdpSocket::bind("127.0.0.1:0").unwrap());
        far.set_read_timeout(Some(RELAY_POLL)).unwrap();
        lofuse::sys::enlarge_buffers(&far, 4 << 20);
        self.routes.lock().unwrap().insert(peer, Arc::clone(&far));
        let (shared, listening) = (Arc::clone(self), Arc::clone(&far));
        let listener = thread::spawn(move || relay_down(&shared, peer, &listening));
        self.listeners.lock().unwrap().push(listener);

        far
    }

    fn is_route(&self, peer: SocketAddr, far: &Arc<UdpSocket>) -> bool {
        self.routes
            .lock()
            .unwrap()
            .get(&peer)
            .is_some_and(|current| Arc::ptr_eq(current, far))
    }

    /// Splitmix64: a fraction in [0, 1).
    fn random(&self) -> f64 {
        let mut mixed = {
            let mut state = self.random.lock().unwrap();
            *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
            *state
        };
        mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        mixed ^= mixed >> 31;

        (mixed >> 11) as f64 / (1u64 << 53) as f64
    }

    /// The next datagram that is due, after waiting a little for it.
    fn next_due(&self) -> Option<Scheduled> {
        pop_due(self.wait_for_change(self.queue()))
    }

    /// Waits until the first datagram is due or another one comes.
    fn wait_for_change<'a>(&self, queue: Queue<'a>) -> Queue<'a> {
        let now = Instant::now();
        let wait = queue.peek().map_or(RELAY_POLL, |Reverse(next)| {
            next.due.saturating_duration_since(now)
        });

        self.queued.wait_timeout(queue, wait).unwrap().0
    }

    fn take(&self, peer: SocketAddr, up: bool, bytes: &[u8]) {
        let conditions = *self.conditions.lock().unwrap();
        let index = usize::from(!up);
        let count = {
            let mut passed = self.passed.lock().unwrap();
            passed[index] += 1;
            passed[index]
        };
        let lose_first = if up {
            conditions.lose_first_up
        } else {
            conditions.lose_first_down
        };
        if conditions.cut || count <= lose_first || self.random() < conditions.loss {
            return;
        }
        let copies = if self.random() < conditions.duplicate {
            2
        } else {
            1
        };
        for copy in 0..copies {
            let mut due = Instant::now() + conditions.delay;
            if self.random() < conditions.reorder {
                due +=
                    Duration::from_micros((self.random() * MAX_REORDER_DELAY_MICROS as f64) as u64);
            }
            self.queue().push(Reverse(Scheduled {
                due,
                order: ((count as u64) << 1) | copy,
                peer,
                up,
                bytes: bytes.to_vec(),
            }));
        }
        self.queued.notify_all();
    }

    fn send(self: &Arc<Self>, scheduled: &Scheduled) {
        if scheduled.up {
            drop(
                self.route(scheduled.peer)
                    .send_to(&scheduled.bytes, self.upstream),
            );
        } else {
            drop(self.near.send_to(&scheduled.bytes, scheduled.peer));
        }
    }
}

fn relay_up(shared: &Arc<RelayShared>) {
    let mut buffer = [0; 2048];
    while !shared.stopped() {
        if let Ok((len, peer)) = shared.near.recv_from(&mut buffer) {
            shared.route(peer);
            shared.take(peer, true, &buffer[..len]);
        }
    }
}

/// Passes what the host sends to `far` down to `peer`, until `far` is no
/// longer the peer's route.
fn relay_down(shared: &RelayShared, peer: SocketAddr, far: &Arc<UdpSocket>) {
    let mut buffer = [0; 2048];
    while !shared.stopped() && shared.is_route(peer, far) {
        if let Ok(len) = far.recv(&mut buffer) {
            shared.take(peer, false, &buffer[..len]);
        }
    }
}

fn pop_due(mut queue: Queue<'_>) -> Option<Scheduled> {
    let is_due = queue
        .peek()
        .is_some_and(|Reverse(next)| next.due <= Instant::now());

    is_due
        .then(|| queue.pop())
        .flatten()
        .map(|Reverse(next)| next)
}

fn deliver(shared: &Arc<RelayShared>) {
    while !shared.stopped() {
        if let Some(next) = shared.next_due() {
            shared.send(&next);
        }
    }
}
