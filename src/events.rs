use std::{
    fmt,
    net::IpAddr,
    sync::{Mutex, mpsc},
};

/// What happens on a share or a mount, as `lofuse attach` prints it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    PeerJoined { number: u32, addr: IpAddr },
    PeerCameBack { number: u32, addr: IpAddr },
    PeerLeft { number: u32 },
    PeerLostConnection { number: u32 },
    PeerKicked { number: u32 },
    SharingStopped,
    ConnectionLost,
    Reconnected,
    Unmounted,
    MountEnded { reason: String },
}

/// Hands every event of one share or mount to each of its followers.
#[derive(Default)]
pub struct Events {
    streams: Mutex<Streams>,
}

#[derive(Default)]
struct Streams {
    followers: Vec<mpsc::Sender<Event>>,
    have_ended: bool,
}

impl fmt::Display for Event {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PeerJoined { number, addr } => write!(f, "peer {number} joined from {addr}"),
            Self::PeerCameBack { number, addr } => write!(f, "peer {number} came back from {addr}"),
            Self::PeerLeft { number } => write!(f, "peer {number} left"),
            Self::PeerLostConnection { number } => write!(f, "peer {number} lost its connection"),
            Self::PeerKicked { number } => write!(f, "peer {number} was kicked"),
            Self::SharingStopped => f.write_str("stopped sharing"),
            Self::ConnectionLost => f.write_str("lost the connection to the host, reconnecting"),
            Self::Reconnected => f.write_str("reconnected to the host"),
            Self::Unmounted => f.write_str("unmounted"),
            Self::MountEnded { reason } => write!(f, "unmounted: {reason}"),
        }
    }
}

impl Events {
    /// A stream of every event from now on. It ends with `end_all_streams`,
    /// at once if that was already called.
    pub fn subscribe(&self) -> mpsc::Receiver<Event> {
        let (sender, receiver) = mpsc::channel();
        let mut streams = self.streams.lock().unwrap();
        if !streams.have_ended {
            streams.followers.push(sender);
        }

        receiver
    }

    /// Followers that stopped following are forgotten here.
    pub fn emit(&self, event: &Event) {
        self.streams
            .lock()
            .unwrap()
            .followers
            .retain(|follower| follower.send(event.clone()).is_ok());
    }

    pub fn end_all_streams(&self) {
        let mut streams = self.streams.lock().unwrap();
        streams.have_ended = true;
        streams.followers.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_follower_gets_every_event_in_order() {
        let events = Events::default();
        let first = events.subscribe();
        let second = events.subscribe();
        events.emit(&Event::PeerLeft { number: 1 });
        events.emit(&Event::SharingStopped);
        events.end_all_streams();
        for follower in [first, second] {
            let said: Vec<Event> = follower.iter().collect();
            assert_eq!(said, [Event::PeerLeft { number: 1 }, Event::SharingStopped]);
        }
    }

    #[test]
    fn a_follower_after_the_end_gets_an_ended_stream() {
        let events = Events::default();
        events.end_all_streams();
        let late = events.subscribe();
        events.emit(&Event::Unmounted);
        assert!(late.recv().is_err());
    }

    #[test]
    fn a_follower_that_left_is_forgotten() {
        let events = Events::default();
        drop(events.subscribe());
        let staying = events.subscribe();
        events.emit(&Event::Reconnected);
        assert_eq!(events.streams.lock().unwrap().followers.len(), 1);
        assert_eq!(staying.recv().unwrap(), Event::Reconnected);
    }

    #[test]
    fn events_read_as_sentences() {
        let addr = IpAddr::from([10, 0, 0, 2]);
        let joined = Event::PeerJoined { number: 3, addr };
        assert_eq!(joined.to_string(), "peer 3 joined from 10.0.0.2");
        assert_eq!(Event::PeerLeft { number: 1 }.to_string(), "peer 1 left");
        let ended = Event::MountEnded {
            reason: "the host stopped sharing".to_owned(),
        };
        assert_eq!(ended.to_string(), "unmounted: the host stopped sharing");
        assert!(
            Event::SharingStopped
                .to_string()
                .ends_with("stopped sharing")
        );
    }
}
