mod common;

use std::{
    fs,
    io::{Read as _, Seek as _, SeekFrom, Write as _},
    os::unix::fs::{MetadataExt as _, symlink},
    path::{Path, PathBuf},
    thread,
};

use common::{Conditions, Machine, Relay, TempDir, port_of, wait_for};

/// A host sharing `shared`, and a peer with `shared` mounted at `mounted`.
struct Pair {
    host: Machine,
    peer: Machine,
    shared: PathBuf,
    mounted: PathBuf,
    /// Last, so that both servers have let go before the files are removed.
    files: TempDir,
}

fn mounting_is_possible() -> bool {
    if cfg!(target_os = "linux") {
        Path::new("/dev/fuse").exists()
    } else {
        std::env::var_os("LOFUSE_MOUNT_TESTS").is_some()
    }
}

impl Pair {
    fn new(label: &str, share_args: &[&str], connect_args: &[&str]) -> Option<Self> {
        if !mounting_is_possible() {
            eprintln!("skipped: no FUSE here");

            return None;
        }
        let files = TempDir::new(label);
        let shared = files.dir("shared");
        let host = Machine::new(&format!("{label}-host"));
        let peer = Machine::new(&format!("{label}-peer"));
        let mut args = vec!["share"];
        args.extend(share_args);
        let line = host.ok(&shared, &args);
        let mounted = Self::connect(&files, &peer, &format!("127.0.0.1:{line}"), connect_args);

        Some(Self {
            host,
            peer,
            shared,
            mounted,
            files,
        })
    }

    fn connect(files: &TempDir, peer: &Machine, target: &str, args: &[&str]) -> PathBuf {
        let at = files.dir("at");
        let mut all = vec!["connect", target];
        all.extend(args);
        let said = peer.ok(&at, &all);
        assert!(said.starts_with("mounted "), "{said}");

        at.join("shared")
    }
}

/// Waits until a mount has ended on its own, and returns what `list` says.
fn ended(peer: &Machine) -> String {
    let mut listed = String::new();
    wait_for("the mount to end", || {
        listed = peer.list();
        listed.starts_with("ended  ")
    });

    listed
}

fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|index| (index % 251) as u8).collect()
}

#[test]
fn a_mount_is_used_like_a_directory() {
    let Some(pair) = Pair::new("usage", &[], &[]) else {
        return;
    };
    fs::write(pair.shared.join("hello.txt"), "hello").unwrap();
    fs::create_dir_all(pair.shared.join("sub")).unwrap();
    fs::write(pair.shared.join("sub/nested"), "nested").unwrap();
    let at = &pair.mounted;

    assert_eq!(fs::read_to_string(at.join("hello.txt")).unwrap(), "hello");
    assert_eq!(fs::read_to_string(at.join("sub/nested")).unwrap(), "nested");
    let mut names: Vec<_> = fs::read_dir(at)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    assert_eq!(names, ["hello.txt", "sub"]);

    let big = pattern(3_000_000);
    fs::write(at.join("big"), &big).unwrap();
    assert_eq!(fs::read(pair.shared.join("big")).unwrap(), big);
    assert_eq!(fs::read(at.join("big")).unwrap(), big);

    fs::create_dir_all(at.join("made")).unwrap();
    fs::write(at.join("made/file"), "one").unwrap();
    fs::rename(at.join("made/file"), at.join("made/moved")).unwrap();
    assert_eq!(
        fs::read_to_string(pair.shared.join("made/moved")).unwrap(),
        "one"
    );
    symlink("moved", at.join("made/link")).unwrap();
    assert_eq!(
        fs::read_link(pair.shared.join("made/link")).unwrap(),
        Path::new("moved")
    );
    fs::hard_link(at.join("made/moved"), at.join("made/hard")).unwrap();
    assert_eq!(
        fs::metadata(pair.shared.join("made/moved"))
            .unwrap()
            .nlink(),
        2
    );
    let mut file = fs::OpenOptions::new()
        .append(true)
        .open(at.join("made/moved"))
        .unwrap();
    file.write_all(b" two").unwrap();
    drop(file);
    assert_eq!(fs::read_to_string(at.join("made/hard")).unwrap(), "one two");
    fs::remove_dir_all(at.join("made")).unwrap();
    assert!(!pair.shared.join("made").exists());
    assert_eq!(
        fs::metadata(at).unwrap().uid(),
        fs::metadata(pair.files.path()).unwrap().uid()
    );

    let listed = pair.host.list();
    assert!(listed.contains("  1 peer  0 unused codes  "), "{listed}");
    let listed = pair.peer.list();
    assert!(
        listed.starts_with("mount  rw  ") && listed.contains(" from 127.0.0.1:"),
        "{listed}"
    );

    pair.peer.ok(at.parent().unwrap(), &["stop", "shared"]);
    assert!(
        fs::symlink_metadata(at).is_err(),
        "stopping a mount removes its directory"
    );
    wait_for("the host to forget the peer", || {
        pair.host.ok(&pair.shared, &["peers"]).is_empty()
    });
    wait_for("the peer's server to exit", || !pair.peer.running());
    assert!(pair.host.running());
}

#[test]
fn changes_on_the_host_show_at_once_without_a_cache() {
    let Some(pair) = Pair::new("nocache", &[], &["--cache", "0"]) else {
        return;
    };
    let (there, here) = (pair.shared.join("file"), pair.mounted.join("file"));
    assert!(!here.exists());
    fs::write(&there, "first").unwrap();
    assert_eq!(fs::read_to_string(&here).unwrap(), "first");
    fs::write(&there, "second, and longer").unwrap();
    assert_eq!(fs::read_to_string(&here).unwrap(), "second, and longer");
    fs::remove_file(&there).unwrap();
    assert!(!here.exists());
}

#[test]
fn a_file_changed_on_the_host_is_read_anew_once_the_cache_is_over() {
    let Some(pair) = Pair::new("reread", &[], &["--cache", "1"]) else {
        return;
    };
    let (there, here) = (pair.shared.join("file"), pair.mounted.join("file"));
    fs::write(&there, "first").unwrap();
    assert_eq!(fs::read_to_string(&here).unwrap(), "first");
    assert_eq!(fs::read_to_string(&here).unwrap(), "first");

    fs::write(&there, "other").unwrap();
    thread::sleep(std::time::Duration::from_millis(1200));
    assert_eq!(
        fs::read_to_string(&here).unwrap(),
        "other",
        "same size, so only the times tell the two apart"
    );
    assert_eq!(fs::read_dir(&pair.mounted).unwrap().count(), 1);
    assert_eq!(fs::read_to_string(&here).unwrap(), "other");
}

#[test]
fn directories_listed_before_are_brought_up_to_date_together() {
    let Some(pair) = Pair::new("refresh", &[], &["--cache", "1"]) else {
        return;
    };
    let names = |dir: &Path| {
        let mut names: Vec<_> = fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();

        names
    };
    for dir in ["a", "b", "c"] {
        fs::create_dir_all(pair.shared.join(dir)).unwrap();
        fs::write(pair.shared.join(dir).join("old"), dir).unwrap();
    }
    let at = &pair.mounted;
    for dir in ["a", "b", "c"] {
        assert_eq!(names(&at.join(dir)), ["old"]);
    }

    fs::write(pair.shared.join("b/new"), "new").unwrap();
    fs::remove_file(pair.shared.join("c/old")).unwrap();
    fs::write(pair.shared.join("a/old"), "changed").unwrap();
    thread::sleep(std::time::Duration::from_millis(1200));
    assert_eq!(names(&at.join("a")), ["old"]);
    assert_eq!(names(&at.join("b")), ["new", "old"]);
    assert_eq!(names(&at.join("c")), [] as [&str; 0]);
    assert_eq!(fs::read_to_string(at.join("a/old")).unwrap(), "changed");
    assert_eq!(fs::read_to_string(at.join("b/new")).unwrap(), "new");
    assert!(!at.join("c/old").exists());
}

#[test]
fn a_peer_sees_its_own_changes_despite_a_long_cache() {
    let Some(pair) = Pair::new("cache", &[], &["--cache", "30"]) else {
        return;
    };
    let at = &pair.mounted;
    assert!(!at.join("file").exists());
    fs::write(at.join("file"), "first").unwrap();
    assert_eq!(fs::read_to_string(at.join("file")).unwrap(), "first");
    fs::write(at.join("file"), "second, and longer").unwrap();
    assert_eq!(fs::metadata(at.join("file")).unwrap().len(), 18);
    fs::create_dir_all(at.join("dir")).unwrap();
    assert!(!at.join("dir/absent").exists());
    fs::write(at.join("dir/present"), "x").unwrap();
    assert!(at.join("dir/present").exists());
    fs::rename(at.join("file"), at.join("dir/file")).unwrap();
    assert!(!at.join("file").exists());
    assert_eq!(
        fs::read_to_string(at.join("dir/file")).unwrap(),
        "second, and longer"
    );
    fs::remove_file(at.join("dir/file")).unwrap();
    assert!(!at.join("dir/file").exists());
}

#[test]
fn many_threads_read_and_write_at_once() {
    let Some(pair) = Pair::new("parallel", &[], &[]) else {
        return;
    };
    thread::scope(|scope| {
        for worker in 0..16 {
            let at = &pair.mounted;
            scope.spawn(move || {
                for round in 0..10 {
                    let path = at.join(format!("file-{worker}-{round}"));
                    let data = pattern(10_000 + worker * 1000 + round);
                    fs::write(&path, &data).unwrap();
                    assert_eq!(fs::read(&path).unwrap(), data);
                }
            });
        }
    });
    assert_eq!(fs::read_dir(&pair.shared).unwrap().count(), 160);
}

#[test]
fn a_read_only_share_is_mounted_read_only() {
    let Some(pair) = Pair::new("readonly", &["--read"], &[]) else {
        return;
    };
    fs::write(pair.shared.join("file"), "data").unwrap();
    assert_eq!(
        fs::read_to_string(pair.mounted.join("file")).unwrap(),
        "data"
    );
    assert!(fs::write(pair.mounted.join("new"), "x").is_err());
    assert!(fs::remove_file(pair.mounted.join("file")).is_err());
    assert!(pair.peer.list().starts_with("mount  ro  "));
}

#[test]
fn a_read_only_code_mounts_a_writable_share_read_only() {
    let Some(pair) = Pair::new("rocode", &[], &[]) else {
        return;
    };
    let line = pair.host.ok(&pair.shared, &["invite", "--read"]);
    let other = Machine::new("rocode-other");
    let at = pair.files.dir("other");
    other.ok(&at, &["c", &format!("127.0.0.1:{line}"), "-o", "ro"]);
    fs::write(pair.mounted.join("file"), "data").unwrap();
    assert_eq!(fs::read_to_string(at.join("ro/file")).unwrap(), "data");
    assert!(fs::write(at.join("ro/new"), "x").is_err());
}

#[test]
fn a_mount_ends_when_the_host_stops_sharing() {
    let Some(pair) = Pair::new("stop", &[], &[]) else {
        return;
    };
    pair.host.ok(&pair.shared, &["stop"]);
    let listed = ended(&pair.peer);
    assert!(listed.ends_with("the host stopped sharing"), "{listed}");
    assert!(fs::symlink_metadata(&pair.mounted).is_err());
    assert_eq!(pair.peer.list(), "", "the reason is shown once");
    wait_for("the peer's server to exit", || !pair.peer.running());
}

#[test]
fn a_mount_ends_when_its_peer_is_kicked() {
    let Some(pair) = Pair::new("kick", &[], &[]) else {
        return;
    };
    pair.host.ok(&pair.shared, &["kick", "1"]);
    let listed = ended(&pair.peer);
    assert!(
        listed.ends_with("the host no longer accepts this peer"),
        "{listed}"
    );
    assert!(fs::symlink_metadata(&pair.mounted).is_err());
    assert!(pair.host.list().contains("  0 peers  "));
}

#[test]
fn connecting_needs_a_free_name() {
    if !mounting_is_possible() {
        return;
    }
    let files = TempDir::new("name");
    let shared = files.dir("shared");
    let at = files.dir("at");
    fs::create_dir_all(at.join("shared")).unwrap();
    fs::create_dir_all(at.join("taken")).unwrap();
    let (host, peer) = (Machine::new("name-host"), Machine::new("name-peer"));
    let target = format!("127.0.0.1:{}", host.ok(&shared, &["share"]));

    let taken = peer.run(&at, &["connect", &target, "-o", "taken"]);
    assert!(
        taken.code == 1 && taken.err.contains("already exists"),
        "{}",
        taken.err
    );
    assert!(
        host.list().contains("1 unused code"),
        "-o is checked before connecting"
    );
    let clash = peer.run(&at, &["connect", &target]);
    assert!(clash.code == 1 && clash.err.contains("-o"), "{}", clash.err);
    wait_for("the host to forget the peer", || {
        host.list().contains("  0 peers  ")
    });

    let target = format!("127.0.0.1:{}", host.ok(&shared, &["invite"]));
    peer.ok(&at, &["connect", &target, "-o", "free"]);
    fs::write(shared.join("file"), "data").unwrap();
    assert_eq!(fs::read_to_string(at.join("free/file")).unwrap(), "data");
    assert!(fs::read_dir(at.join("shared")).unwrap().next().is_none());
}

#[test]
fn a_mount_survives_a_lost_connection() {
    if !mounting_is_possible() {
        return;
    }
    let files = TempDir::new("reconnect");
    let shared = files.dir("shared");
    let big = pattern(4_000_000);
    fs::write(shared.join("big"), &big).unwrap();
    fs::create_dir_all(shared.join("dir")).unwrap();
    let (host, peer) = (
        Machine::new("reconnect-host").losing_connections_after(1.0),
        Machine::new("reconnect-peer").losing_connections_after(1.0),
    );
    let line = host.ok(&shared, &["share"]);
    let relay = Relay::new(port_of(&line), 1, Conditions::default());
    let code = line.split(':').nth(1).unwrap();
    let at = Pair::connect(
        &files,
        &peer,
        &format!("127.0.0.1:{}:{code}", relay.port),
        &["--cache", "0"],
    );

    let mut file = fs::File::open(at.join("big")).unwrap();
    let mut start = [0u8; 10];
    file.read_exact(&mut start).unwrap();
    let dir = fs::File::open(at.join("dir")).unwrap();

    for round in 0..3 {
        relay.cut();
        wait_for("both ends to notice", || {
            host.ok(&shared, &["peers"]).contains("away") && peer.list().contains("reconnecting")
        });
        relay.mend();
        wait_for("the peer to be back", || {
            host.ok(&shared, &["peers"]).contains("connected")
                && fs::write(at.join("dir/new"), format!("{round}")).is_ok()
        });
        assert_eq!(
            fs::read_to_string(shared.join("dir/new")).unwrap(),
            format!("{round}")
        );
    }
    file.seek(SeekFrom::Start(3_500_000)).unwrap();
    let mut rest = Vec::new();
    #[expect(
        clippy::verbose_file_reads,
        reason = "reads on from where the handle is"
    )]
    file.read_to_end(&mut rest).unwrap();
    assert_eq!(
        rest,
        big[3_500_000..],
        "a file open before the cut still reads"
    );
    assert!(dir.metadata().unwrap().is_dir());
    let peers = host.ok(&shared, &["peers"]);
    assert_eq!(peers.lines().count(), 1, "the same peer came back: {peers}");
    assert!(peer.list().contains("  up "));
}

#[test]
fn a_mount_ends_when_the_host_stays_away() {
    if !mounting_is_possible() {
        return;
    }
    let files = TempDir::new("giveup");
    let shared = files.dir("shared");
    let host = Machine::new("giveup-host").losing_connections_after(1.0);
    let peer = Machine::new("giveup-peer")
        .giving_up_after(2)
        .losing_connections_after(1.0);
    let line = host.ok(&shared, &["share"]);
    let relay = Relay::new(port_of(&line), 2, Conditions::default());
    let code = line.split(':').nth(1).unwrap();
    let at = Pair::connect(
        &files,
        &peer,
        &format!("127.0.0.1:{}:{code}", relay.port),
        &[],
    );

    relay.cut();
    wait_for("the peer to notice", || {
        peer.list().contains("reconnecting")
    });
    assert!(
        fs::read_dir(&at).is_err(),
        "files fail while there is no connection"
    );
    let listed = ended(&peer);
    assert!(
        listed.ends_with("no connection to the host for 2s"),
        "{listed}"
    );
    assert!(fs::symlink_metadata(&at).is_err());
    assert!(host.ok(&shared, &["peers"]).contains("away"));
}

#[test]
fn a_share_does_not_reach_into_what_is_mounted_inside_it() {
    let Some(inner) = Pair::new("inner", &[], &[]) else {
        return;
    };
    fs::write(inner.shared.join("secret"), "secret").unwrap();
    let outer_dir = inner.mounted.parent().unwrap();
    fs::write(outer_dir.join("plain"), "plain").unwrap();
    let line = inner.peer.ok(outer_dir, &["share"]);
    let third = Machine::new("inner-third");
    let at = inner.files.dir("third");
    third.ok(
        &at,
        &["connect", &format!("127.0.0.1:{line}"), "-o", "outer"],
    );

    assert_eq!(fs::read_to_string(at.join("outer/plain")).unwrap(), "plain");
    assert!(fs::read_to_string(at.join("outer/shared/secret")).is_err());
    assert!(fs::read_dir(at.join("outer/shared")).is_err());
}

#[test]
fn what_happens_can_be_followed() {
    let Some(pair) = Pair::new("attach", &[], &[]) else {
        return;
    };
    let host = &pair.host;
    let shared = pair.shared.clone();
    thread::scope(|scope| {
        let following = scope.spawn(|| host.ok(&shared, &["attach"]));
        wait_for("someone to follow", || !following.is_finished());
        thread::sleep(std::time::Duration::from_millis(300));
        pair.peer
            .ok(pair.mounted.parent().unwrap(), &["stop", "shared"]);
        wait_for("the peer to leave", || {
            host.ok(&shared, &["peers"]).is_empty()
        });
        host.ok(&shared, &["stop"]);
        let said = following.join().unwrap();
        assert!(said.starts_with("following "), "{said}");
        assert!(
            said.contains("peer 1 left") && said.ends_with("stopped sharing"),
            "{said}"
        );
    });
}
