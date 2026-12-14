#![allow(dead_code, reason = "each test file uses its own part of this")]

use std::{
    io::{Read as _, Write as _},
    net::{Shutdown, TcpListener, TcpStream},
    path::{Path, PathBuf},
    process::Command,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

pub const LOFUSE: &str = env!("CARGO_BIN_EXE_lofuse");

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
}

/// Passes TCP connections on to `upstream`, and can cut them.
pub struct Proxy {
    pub port: u16,
    open: Arc<Mutex<Vec<TcpStream>>>,
    closed: Arc<AtomicBool>,
}

impl TempDir {
    pub fn new(label: &str) -> Self {
        let mut random = [0u8; 8];
        getrandom::fill(&mut random).unwrap();
        let path = std::env::temp_dir().join(format!(
            "lofuse-test-{label}-{:016x}",
            u64::from_le_bytes(random)
        ));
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
        }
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

impl Proxy {
    pub fn new(upstream: u16) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let open = Arc::new(Mutex::new(Vec::new()));
        let closed = Arc::new(AtomicBool::new(false));
        let (streams, stop) = (Arc::clone(&open), Arc::clone(&closed));
        thread::spawn(move || {
            for near in listener.incoming() {
                if stop.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(near) = near else { continue };
                let Ok(far) = TcpStream::connect(("127.0.0.1", upstream)) else {
                    continue;
                };
                for (mut from, mut to) in [
                    (near.try_clone().unwrap(), far.try_clone().unwrap()),
                    (far.try_clone().unwrap(), near.try_clone().unwrap()),
                ] {
                    thread::spawn(move || {
                        let mut buffer = vec![0u8; 65536];
                        while let Ok(n @ 1..) = from.read(&mut buffer) {
                            if to.write_all(&buffer[..n]).is_err() {
                                break;
                            }
                        }
                        drop(to.shutdown(Shutdown::Both));
                        drop(from.shutdown(Shutdown::Both));
                    });
                }
                streams.lock().unwrap().extend([near, far]);
            }
        });

        Self { port, open, closed }
    }

    /// Breaks every connection that is open. New ones still get through.
    pub fn cut(&self) {
        for stream in self.open.lock().unwrap().drain(..) {
            drop(stream.shutdown(Shutdown::Both));
        }
    }

    /// Breaks every connection and takes no more.
    pub fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
        drop(TcpStream::connect(("127.0.0.1", self.port)));
        self.cut();
    }
}
