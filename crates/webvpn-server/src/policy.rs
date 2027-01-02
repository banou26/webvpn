use std::borrow::Cow;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use webvpn_proto::ErrorCode;

use crate::egress::is_public;

/// A "no" from a policy: the code a client's library acts on, and a message for a person.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub code: ErrorCode,
    pub message: Cow<'static, str>,
}

impl Refusal {
    pub fn new(code: ErrorCode, message: impl Into<Cow<'static, str>>) -> Self {
        Self { code, message: message.into() }
    }

    /// What a failed system call becomes for the client: the code its kind maps to and the system's own text, which
    /// names no address.
    pub(crate) fn from_io(error: &std::io::Error) -> Self {
        use std::io::ErrorKind;
        let code = match error.kind() {
            ErrorKind::ConnectionRefused => ErrorCode::CONNECTION_REFUSED,
            ErrorKind::TimedOut => ErrorCode::TIMED_OUT,
            ErrorKind::HostUnreachable => ErrorCode::HOST_UNREACHABLE,
            ErrorKind::NetworkUnreachable => ErrorCode::NETWORK_UNREACHABLE,
            ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted => ErrorCode::CONNECTION_RESET,
            ErrorKind::AddrInUse => ErrorCode::ADDRESS_IN_USE,
            ErrorKind::AddrNotAvailable => ErrorCode::ADDRESS_NOT_AVAILABLE,
            _ => ErrorCode::OTHER,
        };
        // an error made in this crate may hold any text, the system's own holds its message and number only
        let message = if error.raw_os_error().is_some() { error.to_string() } else { error.kind().to_string() };
        Self::new(code, message)
    }
}

/// The protocol bytes go out with, as [`Session::check_egress`] and [`Session::check_bind`] are asked about it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Proto {
    Tcp,
    Udp,
    /// A packet of an IP tunnel that carries no port the relay reads: one of another protocol, by its IP protocol
    /// number (1 for ICMP, 58 for ICMPv6), or a fragment after the first, of any protocol. The target's port is 0.
    ///
    /// A later fragment holds no port, so it is asked about without one. That keeps a port's refusal whole: a policy
    /// that refuses a port refuses the first fragment, which holds the ports, and the destination cannot put the
    /// datagram together without it.
    Other(u8),
}

/// What a socket permit is asked for. A later release may carry another kind of socket, so a match over it has a
/// wildcard arm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SocketKind {
    /// One TCP connection, dialed by the client or accepted by one of its listeners.
    Tcp,
    TcpListener,
    Udp,
    /// An IP tunnel, which carries whole packets.
    IpTunnel,
}

/// Which way relayed bytes move.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Direction {
    /// From the client to its peer.
    Up,
    /// From the peer to the client.
    Down,
}

/// Whether a relay takes credentials, which its hello tells every client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Auth {
    /// `Auth` is answered `UNSUPPORTED`.
    None,
    /// A session works without a credential and may present one.
    Optional,
    /// The server answers the requests that open a socket or a tunnel, and `DnsQuery`, `AUTH_REQUIRED` until
    /// [`Session::authenticate`] returned `Ok`. It closes a session that had no credential accepted within
    /// [`Config::setup_timeout`](crate::Config::setup_timeout).
    Required,
}

/// The rules of one relay. The server asks it once per session, and asks the [`Session`] it returns for everything
/// that session does.
pub trait Policy: Send + Sync + 'static {
    type Session: Session;

    fn auth(&self) -> Auth {
        Auth::None
    }

    /// A client at `peer` opened a transport session; nothing was read from it yet. `Err` closes it with
    /// `SESSION_LIMIT` and the refusal's message.
    ///
    /// An IPv4 client is given as IPv4 on every carrier, also where a listener on every address reported it as an
    /// IPv4-mapped IPv6 address, so a policy that counts by address finds one client under one key.
    ///
    /// The returned value lives exactly as long as the session and is dropped when it ends, which is where a policy
    /// gives back what it counted here.
    fn admit(&self, peer: IpAddr) -> Result<Self::Session, Refusal>;
}

/// The rules of one admitted session. Methods take `&self` and may be called from several sockets' tasks at once.
pub trait Session: Send + Sync + 'static {
    /// Held by the server while a socket is open. It is dropped before the client is told the socket ended, by the
    /// answer to its close or by `Closed`, or that its opening failed, by the `Error` that answers the request, except
    /// for a TCP connection closed with `TcpClose` before the server delivered the client's upload to the peer through
    /// its end: the server first delivers the rest of that upload to the peer, which may keep it waiting for 5 seconds
    /// in all, and for one more where it still sends, or sent what the client did not read, and drops the permit after
    /// the drain and the stream's finish. With `SOCKET_END`, the permit covers the wait for a TCP or UDP stream's
    /// finish, at most one second. Otherwise, as for a connection that both sides ended, or for every socket of a
    /// session that ends, it is dropped when the socket's task ends.
    type Permit: Send + 'static;

    /// The client presented `credential`. `Ok` gives the session that identity from now on: what it may open and how
    /// its bytes are counted and paced follow from it. `Err` must leave the session exactly as it was.
    ///
    /// A client may present a credential again at any time, for example a renewed one.
    fn authenticate(&self, credential: &[u8]) -> Result<(), Refusal> {
        let _ = credential;
        Err(Refusal::new(ErrorCode::UNSUPPORTED, "this relay takes no credentials"))
    }

    /// The client gave its identity up: the session is as [`Policy::admit`] made it.
    fn clear_auth(&self) {}

    /// The client asks for a socket, or one of its listeners accepted a connection. Called before the socket is
    /// counted as open; a refusal reaches the client under the request's id and leaves the session untouched.
    fn open_socket(&self, kind: SocketKind) -> Result<Self::Permit, Refusal>;

    /// Whether the session may send to `target`. Called with the literal address the bytes will go to: for a TCP
    /// connect (after its name was resolved), for the destination of every UDP datagram, for a multicast group, and
    /// for the destination of every packet of an IP tunnel, as [`Proto::Tcp`] or [`Proto::Udp`] with its port when the
    /// packet holds one, and as [`Proto::Other`] otherwise.
    ///
    /// Never called for the relay's own addresses: the server decides about those itself. It routes them to the
    /// sockets other sessions bound on it, and a UDP socket's datagrams on
    /// [`Config::host_udp_ports`](crate::Config::host_udp_ports) to the host's programs; sends a TCP connection, or an
    /// IP tunnel's TCP or UDP packet, on one of the host's public ports to that address, which the forwarder's network
    /// must send on to the tunnel that holds the port, and a tunnel's answers to what reached it there; and refuses the
    /// rest.
    fn check_egress(&self, proto: Proto, target: SocketAddr) -> Result<(), Refusal>;

    /// Whether the session may bind `local`, for a UDP socket or a listener. Port 0 asks for any free port. An IP
    /// tunnel's public ports are asked about too, each one in TCP and in UDP at the relay's public address, and the
    /// tunnel has none unless every answer is `Ok`. It has no default, so a policy that wraps another one forwards it
    /// or decides itself.
    fn check_bind(&self, proto: Proto, local: SocketAddr) -> Result<(), Refusal>;

    /// Whether the session's UDP sockets take datagrams nobody asked for. `true`, the default, keeps a socket open to
    /// whoever sends to it, so a policy that wraps another one forwards it. On `false` a socket takes only answers: a
    /// datagram from an address and port it sent a datagram to in the last 5 minutes, counted from the last one it
    /// sent there. An answer does not start them over, as a packet either way does for a UDP flow of an IP tunnel. A
    /// connected socket follows the same rule: the system keeps out all but its peer's datagrams, and those pass only
    /// as answers too. Addresses are compared as the datagrams went out and came in, so a datagram the relay turned
    /// onto another session's socket, through one of the relay's own addresses, is answered by that socket. Outside
    /// the relay's own addresses that holds only for the address dialed: a socket bound to one of the host's addresses
    /// that sends to a loopback address, where a program of the host bound on every address answers from the socket's
    /// own address, does not hear it. Any other datagram is dropped before [`relayed`](Self::relayed), so it is
    /// neither metered nor paced, and is counted as [`Counter::UdpDroppedUnasked`](crate::Counter::UdpDroppedUnasked).
    ///
    /// A socket notes where it sends only while this answers `false`, so under the default it notes nothing and holds
    /// nothing for it. The price: once a session falls back to answers only, as when it gives its identity up, a socket
    /// hears a peer again from its next datagram to that peer, not from what it sent while it took everything. It
    /// remembers at most 1792 addresses and ports, about 82 KiB at the ceiling, and keeps them while the session takes
    /// everything again, adding none, until it closes. One more first forgets those past their 5 minutes, then, when
    /// that leaves too few free, the eighth sent to longest ago, so the 1568 it sent to last are kept for their 5
    /// minutes, and an answer from one it forgot is dropped as unasked.
    ///
    /// Called for every datagram a UDP socket of the session receives or sends, from that socket's task, so that what
    /// [`authenticate`](Self::authenticate) and [`clear_auth`](Self::clear_auth) change applies to the sockets open
    /// already from their next datagram on. It must be cheap and must not block, as a read of an atomic is.
    fn takes_unasked_udp(&self) -> bool {
        true
    }

    /// Whether the session keeps the sockets of `kind` it holds once it gave its identity up. The relay asks right
    /// after [`clear_auth`](Self::clear_auth) returned, for a session that held an identity, about the two kinds
    /// through which others reach a session first: [`SocketKind::TcpListener`] and [`SocketKind::IpTunnel`], once for
    /// each it holds. `true`, the default, keeps them, so a policy that wraps another one forwards it. Called on the
    /// session's own loop, as `clear_auth` is, so it must not block: the session answers nothing meanwhile.
    ///
    /// On `false` the relay closes every one of them at once, as when it ends one itself: a listener's port is free, a
    /// tunnel's addresses and public ports go back to the forwarder, the place and the permit are given back, and then
    /// the client is told `Closed` with `AUTH_REQUIRED`, after the `Ok` that answers its `AuthClear`. The connections a
    /// listener accepted stay open, as every TCP connection does, and a UDP socket stays open under
    /// [`takes_unasked_udp`](Self::takes_unasked_udp).
    fn keeps_after_clear_auth(&self, kind: SocketKind) -> bool {
        let _ = kind;
        true
    }

    /// `bytes` are about to be relayed. The future resolves when they may move, so a policy that paces waits here
    /// and a policy that meters counts here. Called for both directions of every socket, for each packet of an IP
    /// tunnel with its whole length, and for a DNS answer as `Down`. On a UDP socket or an IP tunnel download it is
    /// called per packet before that packet is written; when the returned future does not resolve at once, the relay
    /// first writes any earlier batched packets so pacing holds nothing back longer than before, and keeps polling
    /// the future while that write waits on the client. A download that the client itself holds to a speed, with a
    /// `Pace` request, waits for that first, and is asked about here once it may go.
    ///
    /// The future is dropped before it resolved when the stream write ahead of it fails or its socket or tunnel
    /// ends, so what it holds while it waits, a lock or a place in a queue, must be given back on drop.
    fn relayed(&self, direction: Direction, bytes: usize) -> impl Future<Output = ()> + Send {
        let _ = (direction, bytes);
        std::future::ready(())
    }
}

/// One unit taken from a shared ceiling and given back on drop.
#[derive(Debug)]
pub struct Slot(Arc<AtomicUsize>);

impl Slot {
    /// One more of `held`, unless `max` are taken.
    pub fn take(held: &Arc<AtomicUsize>, max: usize) -> Option<Self> {
        let mut taken = held.load(Ordering::Acquire);
        while taken < max {
            match held.compare_exchange_weak(taken, taken + 1, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return Some(Self(held.clone())),
                Err(now) => taken = now,
            }
        }
        None
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Whether two credentials hold the same bytes. Every byte is compared, so the time taken does not depend on where
/// they differ or how much of them matched. Their lengths may be learned from it: credentials of different lengths
/// are told apart at once.
pub fn same_credential(a: &[u8], b: &[u8]) -> bool {
    // `black_box` keeps the compiler from ending the loop at the first difference
    a.len() == b.len() && a.iter().zip(b).fold(0, |differs, (x, y)| std::hint::black_box(differs | (x ^ y))) == 0
}

/// The policy of a relay with no accounts: a ceiling on sessions and on sockets, public destinations only, and no
/// low ports. It neither paces nor meters. Start from `Basic::default()` and set the fields that differ, as in
/// `Basic { max_sessions: 64, ..Basic::default() }`.
#[derive(Debug, Clone)]
pub struct Basic {
    /// Sessions the relay holds at once.
    pub max_sessions: usize,
    /// Sockets the relay holds at once, across every session.
    pub max_sockets: usize,
    /// Lets sessions reach private, local and reserved addresses. For a relay on a network its operator trusts.
    pub allow_private_targets: bool,
    /// The lowest port a session may bind. Port 0, any free port, always passes.
    pub min_bind_port: u16,
    /// The sessions and sockets held now, which every clone shares, and so does a value made from this one with
    /// struct update syntax. Leave it at its default.
    pub held: BasicHeld,
}

/// The sessions and sockets a [`Basic`] holds now. Opaque: `BasicHeld::default()` holds none.
#[derive(Debug, Clone, Default)]
pub struct BasicHeld {
    sessions: Arc<AtomicUsize>,
    sockets: Arc<AtomicUsize>,
}

impl Default for Basic {
    fn default() -> Self {
        Self {
            max_sessions: 1024,
            // an app on Android may open 32768 files, and a TCP socket takes two: with a single file left, getifaddrs
            // there leaves out addresses of the relay's own and reports no error (Android 11 to 16, 2026-12-24)
            max_sockets: if cfg!(target_os = "android") { 8192 } else { 65536 },
            allow_private_targets: false,
            min_bind_port: 1024,
            held: BasicHeld::default(),
        }
    }
}

impl Policy for Basic {
    type Session = BasicSession;

    fn admit(&self, _peer: IpAddr) -> Result<BasicSession, Refusal> {
        let slot = Slot::take(&self.held.sessions, self.max_sessions)
            .ok_or(Refusal::new(ErrorCode::CAPACITY, "the relay holds as many sessions as it allows"))?;
        Ok(BasicSession { rules: self.clone(), _slot: slot })
    }
}

/// A session [`Basic`] admitted.
#[derive(Debug)]
pub struct BasicSession {
    rules: Basic,
    _slot: Slot,
}

impl Session for BasicSession {
    type Permit = Slot;

    fn open_socket(&self, _kind: SocketKind) -> Result<Slot, Refusal> {
        Slot::take(&self.rules.held.sockets, self.rules.max_sockets)
            .ok_or(Refusal::new(ErrorCode::CAPACITY, "the relay holds as many sockets as it allows"))
    }

    fn check_egress(&self, _proto: Proto, target: SocketAddr) -> Result<(), Refusal> {
        if self.rules.allow_private_targets || is_public(target.ip()) {
            Ok(())
        } else {
            Err(Refusal::new(ErrorCode::REFUSED, "the relay reaches public addresses only"))
        }
    }

    fn check_bind(&self, _proto: Proto, local: SocketAddr) -> Result<(), Refusal> {
        if local.port() == 0 || local.port() >= self.rules.min_bind_port {
            Ok(())
        } else {
            Err(Refusal::new(ErrorCode::REFUSED, "the relay does not bind a port this low"))
        }
    }
}
