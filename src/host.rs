use std::{
    io::Write as _,
    mem,
    net::IpAddr,
    os::unix::ffi::OsStrExt as _,
    sync::{Arc, Mutex, MutexGuard},
    thread,
    time::{Duration, Instant},
};

use crate::{
    channel::{AcceptError, Channel, Closer, Hail, Reader, Writer},
    code,
    code::Code,
    events::{Event, Events},
    net::Hello,
    secure,
    secure::{FirstMessage, Matched},
    server,
    server::{Ending, Share},
    wire,
};

pub struct PeerInfo {
    pub number: u32,
    pub addr: IpAddr,
    pub read_only: bool,
    pub connected: bool,
    pub since: Instant,
}

pub struct HostShare {
    pub share: Share,
    pub read_only: bool,
    pub started: Instant,
    pub events: Events,
    state: Mutex<State>,
}

type SharedWriter = Arc<Mutex<Writer>>;

struct Invitation {
    code: Code,
    read_only: bool,
    expires: Option<Instant>,
}

struct Connection {
    id: u64,
    closer: Closer,
    writer: SharedWriter,
}

struct Peer {
    number: u32,
    addr: IpAddr,
    read_only: bool,
    /// The codes this peer may come back with. More than one only while the
    /// newest connection has not yet carried a request.
    comeback_codes: Vec<Code>,
    since: Instant,
    connection: Option<Connection>,
}

#[derive(Default)]
struct State {
    invitations: Vec<Invitation>,
    peers: Vec<Peer>,
    last_number: u32,
    last_connection_id: u64,
}

/// Who a matching first message comes from.
#[derive(Clone, Copy)]
enum Admission {
    Invited { read_only: bool },
    Returning { number: u32, read_only: bool },
}

/// One peer's connection, once the handshake is done.
struct Session {
    number: u32,
    connection_id: u64,
    read_only: bool,
    comeback: Code,
    reader: Reader,
    writer: SharedWriter,
}

impl Invitation {
    fn is_expired(&self, now: Instant) -> bool {
        self.expires.is_some_and(|expires| now >= expires)
    }
}

impl Connection {
    /// Tells the peer why it is disconnected, then hangs up.
    fn end_with(&self, reason: u8) {
        let mut writer = self.writer.lock().unwrap();
        drop(writer.write_all(&wire::bye(wire::RBYE, reason)));
        drop(writer.flush());
        drop(writer);
        self.hang_up();
    }

    fn hang_up(&self) {
        self.closer.close();
    }
}

impl Peer {
    const fn info(&self) -> PeerInfo {
        PeerInfo {
            number: self.number,
            addr: self.addr,
            read_only: self.read_only,
            connected: self.connection.is_some(),
            since: self.since,
        }
    }

    fn is_on(&self, connection_id: u64) -> bool {
        self.connection
            .as_ref()
            .is_some_and(|connection| connection.id == connection_id)
    }
}

impl State {
    fn drop_expired_invitations(&mut self) {
        let now = Instant::now();
        self.invitations
            .retain(|invitation| !invitation.is_expired(now));
    }

    /// Finds the code the first message was made with. An invitation is used
    /// up by this; a comeback code only by the new connection's first request.
    fn admit(&mut self, first: &FirstMessage) -> Option<(Matched, Admission)> {
        self.drop_expired_invitations();
        let invited = self
            .invitations
            .iter()
            .enumerate()
            .find_map(|(index, invitation)| {
                Some((index, secure::matches(&invitation.code, first)?))
            });
        if let Some((index, matched)) = invited {
            let invitation = self.invitations.remove(index);

            return Some((
                matched,
                Admission::Invited {
                    read_only: invitation.read_only,
                },
            ));
        }

        self.peers.iter().find_map(|peer| {
            let matched = peer
                .comeback_codes
                .iter()
                .find_map(|code| secure::matches(code, first))?;

            Some((
                matched,
                Admission::Returning {
                    number: peer.number,
                    read_only: peer.read_only,
                },
            ))
        })
    }

    fn peer_mut(&mut self, number: u32) -> Option<&mut Peer> {
        self.peers.iter_mut().find(|peer| peer.number == number)
    }

    fn peer_on(&mut self, number: u32, connection_id: u64) -> Option<&mut Peer> {
        self.peer_mut(number)
            .filter(|peer| peer.is_on(connection_id))
    }

    /// Ends a connection, unless it was already replaced, kicked or closed.
    fn end_connection(&mut self, number: u32, connection_id: u64, ending: Ending) -> Option<Event> {
        let peer = self.peer_on(number, connection_id)?;
        match ending {
            Ending::Left => {
                self.remove_peer(number);

                Some(Event::PeerLeft { number })
            }
            Ending::Lost => {
                peer.connection = None;
                peer.since = Instant::now();

                Some(Event::PeerLostConnection { number })
            }
        }
    }

    fn remove_peer(&mut self, number: u32) -> Option<Peer> {
        let index = self.peers.iter().position(|peer| peer.number == number)?;

        Some(self.peers.remove(index))
    }

    const fn next_connection_id(&mut self) -> u64 {
        self.last_connection_id += 1;

        self.last_connection_id
    }

    const fn next_number(&mut self) -> u32 {
        self.last_number += 1;

        self.last_number
    }
}

impl HostShare {
    #[must_use]
    pub fn new(share: Share, read_only: bool) -> Self {
        Self {
            share,
            read_only,
            started: Instant::now(),
            events: Events::default(),
            state: Mutex::default(),
        }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap()
    }

    pub fn invite(&self, read_only: bool, expire: Option<Duration>) -> Code {
        let code = code::generate();
        self.state().invitations.push(Invitation {
            code,
            read_only: read_only || self.read_only,
            expires: expire.and_then(|lifetime| Instant::now().checked_add(lifetime)),
        });

        code
    }

    pub fn revoke(&self) -> usize {
        let mut state = self.state();
        state.drop_expired_invitations();

        mem::take(&mut state.invitations).len()
    }

    pub fn unused(&self) -> usize {
        let mut state = self.state();
        state.drop_expired_invitations();

        state.invitations.len()
    }

    pub fn peers(&self) -> Vec<PeerInfo> {
        self.state().peers.iter().map(Peer::info).collect()
    }

    /// Disconnects a peer for good. `false` if there is no such peer.
    pub fn kick(&self, number: u32) -> bool {
        let Some(peer) = self.state().remove_peer(number) else {
            return false;
        };
        if let Some(connection) = peer.connection {
            connection.end_with(wire::BYE_KICKED);
        }
        self.events.emit(&Event::PeerKicked { number });

        true
    }

    /// Stops sharing: every peer is told and disconnected, every code dies.
    pub fn close(&self) {
        let peers = {
            let mut state = self.state();
            state.invitations.clear();

            mem::take(&mut state.peers)
        };
        for connection in peers.into_iter().filter_map(|peer| peer.connection) {
            connection.end_with(wire::BYE_STOPPED);
        }
        self.events.emit(&Event::SharingStopped);
        self.events.end_all_streams();
    }

    /// Serves the peer if its first message was made with one of this share's
    /// codes. Otherwise gives the hail back unanswered.
    pub fn admit<'a>(self: &Arc<Self>, hail: Hail<'a>) -> Result<(), Hail<'a>> {
        let mut state = self.state();
        let Some((matched, admission)) = state.admit(hail.first()) else {
            drop(state);

            return Err(hail);
        };
        let session = self.open(&mut state, hail, matched, admission);
        drop(state);
        if let Ok(session) = session {
            self.start(session);
        }

        Ok(())
    }

    /// Completes the handshake and registers the connection. Runs under the
    /// state lock so that a kick or close cannot slip in between; nothing
    /// changes unless every step succeeds.
    fn open(
        &self,
        state: &mut State,
        hail: Hail<'_>,
        matched: Matched,
        admission: Admission,
    ) -> Result<Session, AcceptError> {
        let (Admission::Invited { read_only } | Admission::Returning { read_only, .. }) = admission;
        let comeback = code::generate();
        let addr = hail.from().ip();
        let Channel {
            reader,
            writer,
            closer,
        } = hail.accept(matched, &self.hello(read_only, comeback))?;
        let writer = Arc::new(Mutex::new(writer));
        let connection = Connection {
            id: state.next_connection_id(),
            closer,
            writer: Arc::clone(&writer),
        };
        let connection_id = connection.id;
        let number = match admission {
            Admission::Invited { .. } => {
                self.add_peer(state, addr, read_only, comeback, connection)
            }
            Admission::Returning { number, .. } => {
                self.welcome_back(state, number, addr, comeback, connection);

                number
            }
        };

        Ok(Session {
            number,
            connection_id,
            read_only,
            comeback,
            reader,
            writer,
        })
    }

    /// Serves the session on a thread of its own.
    fn start(self: &Arc<Self>, session: Session) {
        let (number, connection_id) = (session.number, session.connection_id);
        let share = Arc::clone(self);
        let spawned = thread::Builder::new()
            .name("lofuse-peer".into())
            .spawn(move || share.run(session));
        if spawned.is_err() {
            self.end(number, connection_id, Ending::Lost);
        }
    }

    fn hello(&self, read_only: bool, comeback: Code) -> Vec<u8> {
        let name = self
            .share
            .root
            .file_name()
            .map_or_else(Vec::new, |name| name.as_bytes().to_vec());

        Hello {
            read_only,
            comeback,
            name,
        }
        .encode()
    }

    fn add_peer(
        &self,
        state: &mut State,
        addr: IpAddr,
        read_only: bool,
        comeback: Code,
        connection: Connection,
    ) -> u32 {
        let number = state.next_number();
        state.peers.push(Peer {
            number,
            addr,
            read_only,
            comeback_codes: vec![comeback],
            since: Instant::now(),
            connection: Some(connection),
        });
        self.events.emit(&Event::PeerJoined { number, addr });

        number
    }

    fn welcome_back(
        &self,
        state: &mut State,
        number: u32,
        addr: IpAddr,
        comeback: Code,
        connection: Connection,
    ) {
        let Some(peer) = state.peer_mut(number) else {
            return;
        };
        peer.comeback_codes.push(comeback);
        peer.addr = addr;
        peer.since = Instant::now();
        if let Some(replaced) = peer.connection.replace(connection) {
            replaced.hang_up();
        }
        self.events.emit(&Event::PeerCameBack { number, addr });
    }

    fn run(&self, session: Session) {
        let Session {
            number,
            connection_id,
            read_only,
            comeback,
            reader,
            writer,
        } = session;
        let ending = server::serve(&self.share, read_only, reader, &writer, || {
            self.confirm_comeback(number, connection_id, comeback);
        });
        self.end(number, connection_id, ending);
    }

    /// A request on the new connection shows the peer has its new code, so
    /// the codes it could have come back with before stop working.
    fn confirm_comeback(&self, number: u32, connection_id: u64, comeback: Code) {
        if let Some(peer) = self.state().peer_on(number, connection_id) {
            peer.comeback_codes = vec![comeback];
        }
    }

    fn end(&self, number: u32, connection_id: u64, ending: Ending) {
        let event = self.state().end_connection(number, connection_id, ending);
        if let Some(event) = event {
            self.events.emit(&event);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        env,
        net::{Ipv4Addr, UdpSocket},
    };

    use super::*;
    use crate::{
        channel::Endpoint,
        code::Target,
        net,
        net::{JoinError, Link},
        packet,
        reliable::Limits,
        secure::FIRST_MESSAGE_LEN,
        wire::Tmsg,
    };

    const PATIENCE: Duration = Duration::from_millis(500);

    fn host(share: &Arc<HostShare>) -> Endpoint {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let share = Arc::clone(share);

        Endpoint::listen(
            socket,
            Limits::default(),
            Box::new(move |hail| drop(share.admit(hail))),
        )
        .unwrap()
    }

    fn shared_dir() -> Arc<HostShare> {
        Arc::new(HostShare::new(Share::new(&env::temp_dir()).unwrap(), false))
    }

    fn join(endpoint: &Endpoint, code: Code) -> Result<Link, JoinError> {
        let target = Target {
            host: "127.0.0.1".into(),
            port: endpoint.local_addr().unwrap().port(),
            code,
        };

        net::join(&target, PATIENCE, Limits::default())
    }

    fn request(link: &mut Link) {
        let version = Tmsg::Version {
            msize: wire::MAX_MSIZE,
            version: wire::VERSION.to_vec(),
        };
        link.channel.writer.write_all(&version.encode(0)).unwrap();
        wire::read_message(&mut link.channel.reader, wire::MAX_MSIZE).unwrap();
    }

    fn last_message(mut link: Link) -> Vec<u8> {
        let mut last = Vec::new();
        while let Ok(message) = wire::read_message(&mut link.channel.reader, wire::MAX_MSIZE) {
            last = message;
        }

        last
    }

    #[test]
    fn invitations_expire_and_can_be_revoked() {
        let share = shared_dir();
        share.invite(false, Some(Duration::ZERO));
        share.invite(false, None);
        share.invite(true, Some(Duration::from_secs(60)));
        assert_eq!(share.unused(), 2);
        assert_eq!(share.revoke(), 2);
        assert_eq!(share.unused(), 0);
    }

    #[test]
    fn an_unknown_first_message_gets_no_answer() {
        let share = shared_dir();
        share.invite(false, None);
        let endpoint = host(&share);
        let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        peer.set_read_timeout(Some(PATIENCE)).unwrap();
        let initiation = packet::initiation(1, &[7; FIRST_MESSAGE_LEN]);
        peer.send_to(&initiation, endpoint.local_addr().unwrap())
            .unwrap();
        assert!(peer.recv(&mut [0; packet::MAX_DATAGRAM]).is_err());
        assert_eq!(share.unused(), 1);
    }

    #[test]
    fn a_comeback_code_lasts_until_the_first_request() {
        let share = shared_dir();
        let invitation = share.invite(false, None);
        let endpoint = host(&share);

        let first = join(&endpoint, invitation).unwrap();
        assert!(matches!(
            join(&endpoint, invitation),
            Err(JoinError::NoAnswer)
        ));
        let lost_in_handshake = join(&endpoint, first.hello.comeback).unwrap();
        let mut back = join(&endpoint, first.hello.comeback).unwrap();
        request(&mut back);
        assert!(matches!(
            join(&endpoint, first.hello.comeback),
            Err(JoinError::NoAnswer)
        ));
        assert!(matches!(
            join(&endpoint, lost_in_handshake.hello.comeback),
            Err(JoinError::NoAnswer)
        ));
        let mut again = join(&endpoint, back.hello.comeback).unwrap();
        request(&mut again);
        assert_eq!(share.peers().len(), 1);
    }

    #[test]
    fn a_kicked_peer_is_told_and_cannot_come_back() {
        let share = shared_dir();
        let endpoint = host(&share);
        let link = join(&endpoint, share.invite(false, None)).unwrap();
        let comeback = link.hello.comeback;

        assert!(share.kick(1));
        assert_eq!(
            last_message(link),
            wire::bye(wire::RBYE, wire::BYE_KICKED)[4..]
        );
        assert!(matches!(
            join(&endpoint, comeback),
            Err(JoinError::NoAnswer)
        ));
        assert!(!share.kick(1));
    }

    #[test]
    fn closing_tells_every_peer() {
        let share = shared_dir();
        let endpoint = host(&share);
        let link = join(&endpoint, share.invite(true, None)).unwrap();
        assert!(link.hello.read_only);

        share.close();
        assert_eq!(
            last_message(link),
            wire::bye(wire::RBYE, wire::BYE_STOPPED)[4..]
        );
        assert!(share.peers().is_empty());
    }
}
