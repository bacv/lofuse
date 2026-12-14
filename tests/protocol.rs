mod common;

use std::{
    fs,
    io::{Read as _, Write as _},
    net::{Shutdown, TcpStream},
    os::unix::fs::symlink,
    path::Path,
};

use common::{Machine, TempDir, port_of, wait_for};
use lofuse::{
    client::{Client, ROOT_FID, Transport},
    code::{Target, parse_target},
    net,
    net::{JoinError, Link},
    wire,
    wire::{Rmsg, Tmsg},
};

fn target(line: &str) -> Target {
    parse_target(&format!("127.0.0.1:{line}")).unwrap()
}

fn client(link: Link) -> Client {
    let reader = link.keys.reader(link.stream.try_clone().unwrap());
    let closer = link.stream.try_clone().unwrap();

    Client::connect(Transport {
        reader: Box::new(reader),
        writer: Box::new(link.keys.writer(link.stream)),
        close: Box::new(move || drop(closer.shutdown(Shutdown::Both))),
    })
    .unwrap()
}

fn walk(client: &Client, names: &[&str]) -> Result<u32, i32> {
    let fid = client.new_fid();
    let names: Vec<_> = names.iter().map(|name| name.as_bytes().to_vec()).collect();
    let wanted = names.len();

    match client.call(Tmsg::Walk {
        fid: ROOT_FID,
        newfid: fid,
        names,
    })? {
        Rmsg::Walk { qids } if qids.len() == wanted => Ok(fid),
        _ => Err(libc::ENOENT),
    }
}

fn read(client: &Client, names: &[&str]) -> Result<Vec<u8>, i32> {
    let fid = walk(client, names)?;
    client.call(Tmsg::Lopen { fid, flags: 0 })?;

    match client.call(Tmsg::Read {
        fid,
        offset: 0,
        count: 4096,
    })? {
        Rmsg::Read { data } => Ok(data),
        _ => Err(libc::EIO),
    }
}

fn create(client: &Client, name: &str) -> Result<Rmsg, i32> {
    let fid = walk(client, &[])?;

    client.call(Tmsg::Lcreate {
        fid,
        name: name.as_bytes().to_vec(),
        flags: 1,
        mode: 0o644,
        gid: 0,
    })
}

#[test]
fn a_code_works_once_and_selects_its_share() {
    let files = TempDir::new("once");
    let (one, two) = (files.dir("one"), files.dir("two"));
    fs::write(one.join("which"), "one").unwrap();
    fs::write(two.join("which"), "two").unwrap();
    let host = Machine::new("once-host");
    let first = host.ok(&one, &["share"]);
    let second = host.ok(&two, &["s"]);
    assert_eq!(port_of(&first), port_of(&second), "one port for all shares");

    let peer = client(net::join(&target(&second)).unwrap());
    assert_eq!(read(&peer, &["which"]).unwrap(), b"two");
    assert!(matches!(
        net::join(&target(&second)),
        Err(JoinError::Refused)
    ));
    let other = client(net::join(&target(&first)).unwrap());
    assert_eq!(read(&other, &["which"]).unwrap(), b"one");

    let listed = host.list();
    assert_eq!(listed.matches("1 peer").count(), 2, "{listed}");
    assert_eq!(listed.matches("0 unused codes").count(), 2, "{listed}");
}

#[test]
fn a_host_says_nothing_to_whoever_has_no_code() {
    let files = TempDir::new("silence");
    let host = Machine::new("silence-host");
    let line = host.ok(files.path(), &["share"]);
    let mut wrong = target(&line);
    wrong.code[0] ^= 1;
    assert!(matches!(net::join(&wrong), Err(JoinError::Refused)));

    let mut first_message = vec![0, 48];
    first_message.extend_from_slice(&[7; 48]);
    for junk in [&b"GET / HTTP/1.0\r\n\r\n"[..], &first_message] {
        let mut stream = TcpStream::connect(("127.0.0.1", port_of(&line))).unwrap();
        stream.write_all(junk).unwrap();
        stream.shutdown(Shutdown::Write).unwrap();
        let mut answer = Vec::new();
        drop(stream.read_to_end(&mut answer));
        assert!(answer.is_empty(), "the host answered {answer:?}");
    }
    assert!(host.list().contains("1 unused code"));
}

#[test]
fn a_peer_cannot_leave_the_shared_directory() {
    let files = TempDir::new("escape");
    let shared = files.dir("shared");
    fs::write(files.path().join("secret"), "secret").unwrap();
    fs::write(shared.join("inside"), "inside").unwrap();
    symlink("../secret", shared.join("link")).unwrap();
    symlink("..", shared.join("up")).unwrap();
    let host = Machine::new("escape-host");
    let peer = client(net::join(&target(&host.ok(&shared, &["share"]))).unwrap());

    assert_eq!(read(&peer, &["inside"]).unwrap(), b"inside");
    assert_eq!(walk(&peer, &[".."]), Err(libc::EINVAL));
    assert_eq!(walk(&peer, &["../secret"]), Err(libc::EINVAL));
    assert!(walk(&peer, &["up", "secret"]).is_err());
    assert!(read(&peer, &["link"]).is_err(), "a link is not followed");
    let link = walk(&peer, &["link"]).unwrap();
    assert_eq!(
        peer.call(Tmsg::Readlink { fid: link }),
        Ok(Rmsg::Readlink {
            target: b"../secret".to_vec()
        })
    );
    assert!(create(&peer, "../outside").is_err());
    assert!(!files.path().join("outside").exists());
}

#[test]
fn read_only_codes_cannot_change_anything() {
    let files = TempDir::new("readonly");
    fs::write(files.path().join("file"), "data").unwrap();
    let host = Machine::new("readonly-host");
    let writable = host.ok(files.path(), &["share"]);
    let read_only = host.ok(files.path(), &["invite", "--read"]);

    let link = net::join(&target(&read_only)).unwrap();
    assert!(link.hello.read_only);
    let reader = client(link);
    assert_eq!(read(&reader, &["file"]).unwrap(), b"data");
    assert_eq!(create(&reader, "new"), Err(libc::EROFS));
    let fid = walk(&reader, &["file"]).unwrap();
    assert_eq!(reader.call(Tmsg::Lopen { fid, flags: 1 }), Err(libc::EROFS));
    let unlink = Tmsg::Unlinkat {
        dirfid: ROOT_FID,
        name: b"file".to_vec(),
        flags: 0,
    };
    assert_eq!(reader.call(unlink), Err(libc::EROFS));

    let link = net::join(&target(&writable)).unwrap();
    assert!(!link.hello.read_only);
    let writer = client(link);
    assert!(create(&writer, "new").is_ok());
    assert!(files.path().join("new").exists());
    let peers = host.ok(files.path(), &["peers"]);
    assert!(
        peers.contains("  ro  connected") && peers.contains("  rw  connected"),
        "{peers}"
    );
}

#[test]
fn only_the_same_peer_can_come_back() {
    let files = TempDir::new("comeback");
    fs::write(files.path().join("file"), "data").unwrap();
    let host = Machine::new("comeback-host");
    let invite = target(&host.ok(files.path(), &["share"]));

    let link = net::join(&invite).unwrap();
    let comeback = Target {
        code: link.hello.comeback,
        ..invite.clone()
    };
    let peer = client(link);
    assert_eq!(read(&peer, &["file"]).unwrap(), b"data");
    drop(peer);
    let peers = || host.ok(files.path(), &["p"]);
    wait_for("the peer to be away", || peers().contains("away"));

    assert!(matches!(net::join(&invite), Err(JoinError::Refused)));
    let link = net::join(&comeback).unwrap();
    let next = Target {
        code: link.hello.comeback,
        ..invite
    };
    let peer = client(link);
    assert_eq!(read(&peer, &["file"]).unwrap(), b"data");
    assert!(peers().starts_with("1  127.0.0.1  rw  connected"));
    assert!(matches!(net::join(&comeback), Err(JoinError::Refused)));

    peer.leave();
    wait_for("the peer to be forgotten", || peers().is_empty());
    assert!(matches!(net::join(&next), Err(JoinError::Refused)));
}

#[test]
fn revoked_codes_and_kicked_peers_are_refused() {
    let files = TempDir::new("revoke");
    let host = Machine::new("revoke-host");
    let first = target(&host.ok(files.path(), &["share"]));
    let second = target(&host.ok(files.path(), &["i"]));

    let link = net::join(&first).unwrap();
    let comeback = Target {
        code: link.hello.comeback,
        ..first
    };
    let peer = client(link);
    assert_eq!(
        host.ok(files.path(), &["revoke"]),
        "1 unused code cancelled"
    );
    assert!(matches!(net::join(&second), Err(JoinError::Refused)));
    assert!(walk(&peer, &[]).is_ok(), "revoke leaves joined peers alone");

    host.ok(files.path(), &["kick", "1"]);
    wait_for("the kick to arrive", || peer.is_dead());
    assert_eq!(peer.bye(), Some(wire::BYE_KICKED));
    assert!(matches!(net::join(&comeback), Err(JoinError::Refused)));
    assert_eq!(host.run(files.path(), &["kick", "1"]).code, 1);
}

#[test]
fn the_server_lives_as_long_as_there_is_something_to_hold() {
    let files = TempDir::new("lifetime");
    let host = Machine::new("lifetime-host");
    let nothing = host.run(files.path(), &["list"]);
    assert_eq!((nothing.code, nothing.out.as_str()), (0, ""));
    assert!(!host.running(), "listing does not start a server");
    assert_eq!(host.run(files.path(), &["invite"]).code, 1);

    let line = host.ok(files.path(), &["share", "--read", "-p", "0"]);
    assert!(host.running());
    let again = host.run(files.path(), &["share"]);
    assert!(again.err.contains("already shared"), "{}", again.err);
    let other = files.dir("other");
    let clash = host.run(&other, &["share", "-p", "1"]);
    assert!(clash.err.contains("already listens"), "{}", clash.err);
    assert!(host.list().starts_with("share  ro  "));
    assert_eq!(host.run(Path::new("/"), &["bogus"]).code, 2);

    host.ok(files.path(), &["stop"]);
    wait_for("the server to exit", || !host.running());
    wait_for("the port to close", || {
        TcpStream::connect(("127.0.0.1", port_of(&line))).is_err()
    });
}

#[test]
fn a_share_is_found_from_a_directory_below_it() {
    let files = TempDir::new("below");
    let shared = files.dir("shared");
    let below = shared.join("a/b");
    fs::create_dir_all(&below).unwrap();
    let host = Machine::new("below-host");
    host.ok(&shared, &["share"]);

    let invited = host.ok(&below, &["invite"]);
    assert!(invited.contains(':'), "{invited}");
    assert!(host.list().contains("2 unused codes"));
    host.ok(&below, &["stop"]);
    assert_eq!(host.list(), "");
}
