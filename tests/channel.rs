mod common;

use std::{
    io,
    io::{Read as _, Write as _},
    net::UdpSocket,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use common::{Conditions, Relay, wait_for};
use lofuse::{
    channel,
    channel::{Channel, ConnectError, Endpoint, Hail},
    code::{Code, generate},
    packet,
    reliable::Limits,
    secure,
};

const PATIENCE: Duration = Duration::from_secs(5);
const WELCOME: &[u8] = b"welcome";

/// An endpoint that accepts each of its codes once.
struct Host {
    endpoint: Endpoint,
    admission: Arc<Admission>,
}

#[derive(Default)]
struct Admission {
    codes: Mutex<Vec<Code>>,
    channels: Mutex<Vec<Channel>>,
    hails: AtomicUsize,
    admitted: AtomicUsize,
}

impl Host {
    fn new(limits: Limits) -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let admission = Arc::new(Admission::default());
        let admitting = Arc::clone(&admission);
        let endpoint =
            Endpoint::listen(socket, limits, Box::new(move |hail| admitting.admit(hail))).unwrap();

        Self {
            endpoint,
            admission,
        }
    }

    fn invite(&self) -> Code {
        let code = generate();
        self.admission.codes.lock().unwrap().push(code);

        code
    }

    fn port(&self) -> u16 {
        self.endpoint.local_addr().unwrap().port()
    }

    fn take(&self) -> Channel {
        wait_for("the host to accept", || {
            !self.admission.channels.lock().unwrap().is_empty()
        });

        self.admission.channels.lock().unwrap().remove(0)
    }

    fn admitted(&self) -> usize {
        self.admission.admitted.load(Ordering::SeqCst)
    }
}

impl Admission {
    fn admit(&self, hail: Hail<'_>) {
        self.hails.fetch_add(1, Ordering::SeqCst);
        let mut codes = self.codes.lock().unwrap();
        let Some(index) = codes
            .iter()
            .position(|code| secure::matches(code, hail.first()).is_some())
        else {
            return;
        };
        let code = codes.remove(index);
        drop(codes);
        let matched = secure::matches(&code, hail.first()).unwrap();
        let channel = hail.accept(matched, WELCOME).unwrap();
        self.channels.lock().unwrap().push(channel);
        self.admitted.fetch_add(1, Ordering::SeqCst);
    }
}

fn connect(port: u16, code: &Code, limits: Limits) -> Result<Channel, ConnectError> {
    let addr = ([127, 0, 0, 1], port).into();
    let (channel, welcome) = channel::connect(addr, code, PATIENCE, limits)?;
    assert_eq!(welcome, WELCOME);

    Ok(channel)
}

fn pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..len).map(|index| (index % 251) as u8 ^ seed).collect()
}

fn echo(channel: Channel) {
    let Channel {
        mut reader,
        mut writer,
        ..
    } = channel;
    drop(io::copy(&mut reader, &mut writer));
}

/// Sends `data` through the host's echo and returns what comes back.
fn round_trip(near: Channel, data: &[u8]) -> Vec<u8> {
    let Channel {
        mut reader,
        mut writer,
        closer,
    } = near;
    let sent = data.to_vec();
    let writing = thread::spawn(move || writer.write_all(&sent).unwrap());
    let mut back = vec![0; data.len()];
    reader.read_exact(&mut back).unwrap();
    writing.join().unwrap();
    closer.close();

    back
}

fn transfer_through(conditions: Conditions, seed: u64, len: usize) {
    let host = Host::new(Limits::default());
    let relay = Relay::new(host.port(), seed, conditions);
    let near = connect(relay.port, &host.invite(), Limits::default()).unwrap();
    let echoing = thread::spawn({
        let far = host.take();
        move || echo(far)
    });
    let data = pattern(len, seed as u8);
    assert!(
        round_trip(near, &data) == data,
        "the data came back changed"
    );
    echoing.join().unwrap();
}

#[test]
fn a_transfer_arrives_whole_without_loss() {
    transfer_through(Conditions::default(), 1, 4 << 20);
}

#[test]
fn a_transfer_arrives_whole_through_some_loss_reordering_and_duplicates() {
    let conditions = Conditions {
        loss: 0.1,
        delay: Duration::from_millis(1),
        reorder: 0.05,
        duplicate: 0.02,
        ..Conditions::default()
    };
    transfer_through(conditions, 2, 4 << 20);
}

#[test]
fn a_transfer_arrives_whole_through_half_lost() {
    let conditions = Conditions {
        loss: 0.5,
        delay: Duration::from_millis(1),
        ..Conditions::default()
    };
    transfer_through(conditions, 3, 3 << 20);
}

#[test]
fn a_resent_handshake_uses_one_code() {
    let host = Host::new(Limits::default());
    let lossy_start = Conditions {
        lose_first_up: 2,
        lose_first_down: 2,
        ..Conditions::default()
    };
    let relay = Relay::new(host.port(), 4, lossy_start);
    let code = host.invite();
    let near = connect(relay.port, &code, Limits::default()).unwrap();
    let [up, down] = relay.passed();
    assert!(up >= 4 && down >= 2, "{up} up, {down} down");
    assert_eq!(host.admitted(), 1);

    let echoing = thread::spawn({
        let far = host.take();
        move || echo(far)
    });
    assert_eq!(round_trip(near, b"ping"), b"ping");
    echoing.join().unwrap();
    let addr = ([127, 0, 0, 1], relay.port).into();
    let again = channel::connect(addr, &code, Duration::from_millis(500), Limits::default());
    assert!(matches!(again, Err(ConnectError::NoAnswer)));
    assert_eq!(host.admitted(), 1);
}

#[test]
fn whoever_has_no_code_hears_nothing() {
    let host = Host::new(Limits::default());
    host.invite();
    let wrong = generate();
    let addr = ([127, 0, 0, 1], host.port()).into();
    let refused = channel::connect(addr, &wrong, Duration::from_millis(500), Limits::default());
    assert!(matches!(refused, Err(ConnectError::NoAnswer)));

    let (_, first) = secure::start(&wrong).unwrap();
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_millis(500)))
        .unwrap();
    let junk = [
        packet::initiation(9, &first),
        packet::initiation(9, &first)[..100].to_vec(),
        packet::sealed(1, 0, 32),
        vec![0; packet::MAX_DATAGRAM],
    ];
    for datagram in &junk {
        socket.send_to(datagram, addr).unwrap();
    }
    assert!(socket.recv(&mut [0; 2048]).is_err(), "the host answered");
    assert_eq!(host.admitted(), 0);
    assert!(host.admission.hails.load(Ordering::SeqCst) >= 2);
}

#[test]
fn a_peer_that_moves_carries_on() {
    let host = Host::new(Limits::default());
    let relay = Relay::new(host.port(), 5, Conditions::default());
    let near = connect(relay.port, &host.invite(), Limits::default()).unwrap();
    let Channel {
        reader: mut far_reader,
        writer: mut far_writer,
        ..
    } = host.take();
    let Channel {
        mut reader,
        mut writer,
        closer,
    } = near;
    let data = pattern(2 << 20, 5);
    let sent = data.clone();
    let writing = thread::spawn(move || writer.write_all(&sent).unwrap());
    let mut received = vec![0; data.len()];
    far_reader.read_exact(&mut received[..1 << 20]).unwrap();
    relay.roam();
    far_reader.read_exact(&mut received[1 << 20..]).unwrap();
    writing.join().unwrap();
    assert!(received == data);
    far_writer.write_all(b"reply").unwrap();
    let mut reply = [0; 5];
    reader.read_exact(&mut reply).unwrap();
    assert_eq!(&reply, b"reply");
    closer.close();
}

#[test]
fn silence_loses_the_connection_on_both_ends() {
    let limits = Limits {
        liveness: Duration::from_millis(500),
        ..Limits::default()
    };
    let host = Host::new(limits);
    let relay = Relay::new(host.port(), 6, Conditions::default());
    let mut near = connect(relay.port, &host.invite(), limits).unwrap();
    let mut far = host.take();
    thread::sleep(limits.liveness * 2);
    near.writer.write_all(b"still here").unwrap();
    let mut heard = [0; 10];
    far.reader.read_exact(&mut heard).unwrap();
    assert_eq!(&heard, b"still here", "keepalives held the idle connection");
    let cut_at = Instant::now();
    relay.cut();
    for mut reader in [near.reader, far.reader] {
        let err = reader.read(&mut [0; 8]).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionAborted);
    }
    let noticed = cut_at.elapsed();
    assert!(
        noticed >= limits.liveness / 2 && noticed < limits.liveness * 4,
        "{noticed:?}"
    );
}

#[test]
fn an_orderly_close_ends_the_stream_at_once() {
    let host = Host::new(Limits::default());
    let near = connect(host.port(), &host.invite(), Limits::default()).unwrap();
    let Channel {
        reader: mut far_reader,
        writer: mut far_writer,
        ..
    } = host.take();
    let Channel {
        mut writer, closer, ..
    } = near;
    writer.write_all(b"last words").unwrap();
    let started = Instant::now();
    closer.close();
    let mut heard = Vec::new();
    far_reader.read_to_end(&mut heard).unwrap();
    assert_eq!(heard, b"last words");
    assert!(started.elapsed() < Duration::from_secs(1));
    wait_for("writing to fail", || far_writer.write_all(b"x").is_err());
    assert_eq!(
        writer.write_all(b"more").unwrap_err().kind(),
        io::ErrorKind::BrokenPipe
    );
}
