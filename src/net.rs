use std::{
    io,
    net::{SocketAddr, ToSocketAddrs as _},
    time::Duration,
};

use crate::{
    channel,
    channel::{Channel, ConnectError},
    code::{CODE_LEN, Code, Target},
    reliable::Limits,
};

/// How long a peer resends its first message before it gives up.
pub const JOIN_PATIENCE: Duration = Duration::from_secs(10);
/// Changes whenever a peer and a host of the old and new version could not
/// work together.
const HELLO_VERSION: u8 = 3;
const READ_ONLY_FLAG: u8 = 1;

/// What the host tells a peer once the handshake has authenticated it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hello {
    pub read_only: bool,
    /// The code that lets this peer, and nobody else, connect again.
    pub comeback: Code,
    pub name: Vec<u8>,
}

pub struct Link {
    pub channel: Channel,
    pub hello: Hello,
}

#[derive(Debug, thiserror::Error)]
pub enum JoinError {
    #[error("cannot reach the host: {0}")]
    Unreachable(#[source] io::Error),
    #[error(
        "the host did not answer: the code may be wrong, used, expired or revoked, or the host \
         cannot be reached"
    )]
    NoAnswer,
    #[error("the host runs an incompatible lofuse")]
    Incompatible,
}

impl From<ConnectError> for JoinError {
    fn from(err: ConnectError) -> Self {
        match err {
            ConnectError::Unreachable(err) => Self::Unreachable(err),
            // A host that does not accept the code stays silent.
            ConnectError::NoAnswer => Self::NoAnswer,
            // Only a host that accepted the code answers, so an answer that
            // does not decrypt speaks another protocol.
            ConnectError::Noise(_) => Self::Incompatible,
        }
    }
}

impl Hello {
    /// Version, flags, comeback code, then the name up to the end.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let flags = if self.read_only { READ_ONLY_FLAG } else { 0 };
        let mut bytes = Vec::with_capacity(2 + CODE_LEN + self.name.len());
        bytes.extend_from_slice(&[HELLO_VERSION, flags]);
        bytes.extend_from_slice(&self.comeback);
        bytes.extend_from_slice(&self.name);

        bytes
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        let (&[version, flags], rest) = bytes.split_first_chunk()?;
        if version != HELLO_VERSION {
            return None;
        }
        let (comeback, name) = rest.split_first_chunk()?;

        Some(Self {
            read_only: flags & READ_ONLY_FLAG != 0,
            comeback: *comeback,
            name: name.to_vec(),
        })
    }
}

fn resolve(target: &Target) -> io::Result<SocketAddr> {
    (target.host.as_str(), target.port)
        .to_socket_addrs()?
        .find(SocketAddr::is_ipv4)
        .ok_or_else(|| io::ErrorKind::AddrNotAvailable.into())
}

/// Joins a share. The code is used up if the host accepts it.
pub fn join(target: &Target, patience: Duration, limits: Limits) -> Result<Link, JoinError> {
    let addr = resolve(target).map_err(JoinError::Unreachable)?;
    let (channel, hello) = channel::connect(addr, &target.code, patience, limits)?;
    let hello = Hello::decode(&hello).ok_or(JoinError::Incompatible)?;

    Ok(Link { channel, hello })
}

#[cfg(test)]
mod tests {
    use std::{
        net::{Ipv4Addr, UdpSocket},
        thread,
    };

    use super::*;
    use crate::{code, packet};

    const PATIENCE: Duration = Duration::from_millis(500);

    fn hello() -> Hello {
        Hello {
            read_only: true,
            comeback: code::generate(),
            name: b"project".to_vec(),
        }
    }

    fn target(port: u16) -> Target {
        Target {
            host: "localhost".into(),
            port,
            code: code::generate(),
        }
    }

    /// A host on a local port that answers first messages with `message`
    /// if there is one, until it hears nothing for a while.
    fn host(message: Option<Vec<u8>>) -> Target {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        socket.set_read_timeout(Some(PATIENCE * 2)).unwrap();
        let port = socket.local_addr().unwrap().port();
        thread::spawn(move || answer_first_messages(&socket, message.as_deref()));

        target(port)
    }

    fn answer_first_messages(socket: &UdpSocket, message: Option<&[u8]>) {
        let mut buffer = [0; packet::MAX_DATAGRAM];
        while let Ok((_, from)) = socket.recv_from(&mut buffer) {
            let Some(packet::Datagram::Initiation { sender, .. }) = packet::parse(&buffer) else {
                panic!("the first datagram is not a first message");
            };
            if let Some(message) = message {
                socket
                    .send_to(&packet::answer(sender, 1, message), from)
                    .unwrap();
            }
        }
    }

    #[test]
    fn hello_round_trips() {
        let sent = hello();
        assert_eq!(Hello::decode(&sent.encode()), Some(sent));
        let nameless = Hello {
            read_only: false,
            name: Vec::new(),
            ..hello()
        };
        assert_eq!(Hello::decode(&nameless.encode()), Some(nameless));
    }

    #[test]
    fn hello_of_another_version_or_cut_short_is_rejected() {
        let mut bytes = hello().encode();
        assert!(Hello::decode(&bytes[..2 + CODE_LEN - 1]).is_none());
        bytes[0] += 1;
        assert!(Hello::decode(&bytes).is_none());
    }

    #[test]
    fn a_closed_port_is_unreachable() {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = socket.local_addr().unwrap().port();
        drop(socket);
        assert!(matches!(
            join(&target(port), PATIENCE, Limits::default()),
            Err(JoinError::Unreachable(_))
        ));
    }

    #[test]
    fn a_silent_host_gives_no_answer() {
        assert!(matches!(
            join(&host(None), PATIENCE, Limits::default()),
            Err(JoinError::NoAnswer)
        ));
    }

    #[test]
    fn an_answer_that_does_not_decrypt_is_incompatible() {
        assert!(matches!(
            join(&host(Some(vec![7; 48])), PATIENCE, Limits::default()),
            Err(JoinError::Incompatible)
        ));
    }
}
