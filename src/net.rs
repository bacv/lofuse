use std::{
    io,
    net::{SocketAddr, TcpStream, ToSocketAddrs as _},
    time::Duration,
};

use crate::{
    code::{CODE_LEN, Code, Target},
    secure,
    secure::{Keys, SecureError},
    sys,
};

pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Changes whenever a peer and a host of the old and new version could not
/// work together.
const HELLO_VERSION: u8 = 2;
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
    pub stream: TcpStream,
    pub keys: Keys,
    pub hello: Hello,
}

#[derive(Debug, thiserror::Error)]
pub enum JoinError {
    #[error("cannot reach the host: {0}")]
    Unreachable(#[source] io::Error),
    #[error("the host did not accept the code: it may be wrong, used, expired or revoked")]
    Refused,
    #[error("the host runs an incompatible lofuse")]
    Incompatible,
}

impl From<SecureError> for JoinError {
    fn from(err: SecureError) -> Self {
        match err {
            // A host that does not accept the code closes the connection
            // without a word.
            SecureError::Io(err) if err.kind() == io::ErrorKind::UnexpectedEof => Self::Refused,
            SecureError::Io(err) => Self::Unreachable(err),
            // Only a host that accepted the code answers, so an answer that
            // does not decrypt speaks another protocol.
            SecureError::Noise(_) => Self::Incompatible,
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

pub fn tune(stream: &TcpStream) -> io::Result<()> {
    stream.set_nodelay(true)?;

    sys::keepalive(stream)
}

fn connect(target: &Target) -> io::Result<TcpStream> {
    let mut last_err = io::Error::from(io::ErrorKind::AddrNotAvailable);
    let addrs = (target.host.as_str(), target.port).to_socket_addrs()?;
    for addr in addrs.filter(SocketAddr::is_ipv4) {
        match TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT) {
            Ok(stream) => return Ok(stream),
            Err(err) => last_err = err,
        }
    }

    Err(last_err)
}

fn limit_waits(stream: &TcpStream, limit: Option<Duration>) -> io::Result<()> {
    stream.set_read_timeout(limit)?;

    stream.set_write_timeout(limit)
}

fn open(target: &Target) -> io::Result<TcpStream> {
    let stream = connect(target)?;
    tune(&stream)?;
    limit_waits(&stream, Some(HANDSHAKE_TIMEOUT))?;

    Ok(stream)
}

/// Joins a share. The code is used up if the host accepts it.
pub fn join(target: &Target) -> Result<Link, JoinError> {
    let mut stream = open(target).map_err(JoinError::Unreachable)?;
    let (keys, hello) = secure::initiate(&mut stream, &target.code)?;
    let hello = Hello::decode(&hello).ok_or(JoinError::Incompatible)?;
    limit_waits(&stream, None).map_err(JoinError::Unreachable)?;

    Ok(Link {
        stream,
        keys,
        hello,
    })
}

#[cfg(test)]
mod tests {
    use std::{
        io::{Read as _, Write as _},
        net::{Ipv4Addr, TcpListener},
        thread,
    };

    use super::*;
    use crate::code;

    fn hello() -> Hello {
        Hello {
            read_only: true,
            comeback: code::generate(),
            name: b"project".to_vec(),
        }
    }

    /// A host on a local port that reads the first message, then answers
    /// with `reply` or closes the connection if there is none.
    fn host(reply: Option<Vec<u8>>) -> Target {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .read_exact(&mut [0u8; 2 + secure::FIRST_MESSAGE_LEN])
                .unwrap();
            if let Some(reply) = reply {
                stream.write_all(&reply).unwrap();
            }
        });

        Target {
            host: "localhost".into(),
            port,
            code: code::generate(),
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
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let target = Target {
            host: "127.0.0.1".into(),
            port,
            code: code::generate(),
        };
        assert!(matches!(join(&target), Err(JoinError::Unreachable(_))));
    }

    #[test]
    fn a_host_that_hangs_up_refuses() {
        assert!(matches!(join(&host(None)), Err(JoinError::Refused)));
    }

    #[test]
    fn an_answer_that_does_not_decrypt_is_incompatible() {
        let mut reply = vec![0, 48];
        reply.extend_from_slice(&[7; 48]);
        assert!(matches!(
            join(&host(Some(reply))),
            Err(JoinError::Incompatible)
        ));
    }
}
