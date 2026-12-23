use std::fmt;
use std::net::IpAddr;
use std::ops::RangeInclusive;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::Semaphore;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use tracing::debug;
use webvpn_proto::{close, features};

use crate::dns::{Dns, Resolver};
use crate::hairpin::Hairpin;
use crate::metrics::Metrics;
use crate::policy::{Auth, Policy};
use crate::session::{self, Setup, UdpCarrier};
use crate::share::Shares;
use crate::transport::Transport;
use crate::tunnel::Forwarder;

/// The reason a session closed with `RESTARTING` carries, for a person.
pub(crate) const STOPPING: &str = "the relay is stopping";

/// How long a stop waits for closes to go out. It is spent twice: once for the sessions to say `Bye`, close and
/// release (a session takes at most `session::BYE_WAIT` of it, and one over the WebSocket mux a second more to send the
/// close and read the client's answer), once more for QUIC to deliver its closes (that second wait is the WebTransport
/// carrier's, on its endpoint).
pub(crate) const CLOSE_WAIT: Duration = Duration::from_secs(2);

/// How a relay is set up, apart from its policy.
#[derive(Clone)]
pub struct Config {
    /// Named in the relay's hello, for a person reading a client's log.
    pub agent: String,
    /// Whether clients may listen for inbound TCP connections.
    pub listen: bool,
    /// Where the relay looks a client's names up: this computer's resolver, one DNS server or a DNS over HTTPS
    /// endpoint, as [`Dns`] says. `None`, the default, looks up no name: the relay's hello does not offer lookups, and
    /// a lookup or a connection to a name is answered `UNSUPPORTED`.
    pub dns: Option<Dns>,
    /// Sockets one session may hold at once.
    pub max_sockets_per_session: usize,
    /// The relay's own public addresses. A connection to one of them goes to the socket another session bound on
    /// that port, or to the host's program on one of [`host_udp_ports`](Self::host_udp_ports), and is refused when
    /// there is neither. A TCP connection to an IPv4 one on one of the host's public ports, the forwarder's or
    /// [`other_public_ports`](Self::other_public_ports), goes to that address itself, which the forwarder's network
    /// must send on to the IP tunnel that holds the port (see
    /// [`Forwarder::public_ports`](crate::Forwarder::public_ports)); a UDP socket's there is refused.
    pub own_addresses: Vec<IpAddr>,
    /// UDP ports of the host's own programs, such as a VPN server, that a client's UDP socket reaches at one of the
    /// relay's own addresses. The relay sends to them at the host's loopback address, so the program listens on every
    /// address. It sees the relay at loopback, or at the address of the host the client bound its socket to. A client's
    /// socket bound so hears it as from that address, and does not hear it once connected. No client binds a UDP socket
    /// on such a port: that is answered `ADDRESS_IN_USE`. TCP connections and IP tunnels reach none of them. Empty by
    /// default.
    pub host_udp_ports: Vec<u16>,
    /// Sessions the relay holds in setup at once, from the client's arrival to its hello. A client that arrives while
    /// that many are setting up is turned away at once: the WebSocket listener drops its connection before reading
    /// anything, the WebTransport acceptor refuses it at the QUIC level, and [`Relay::serve`] closes the session with
    /// `SESSION_LIMIT`.
    ///
    /// One address, or one IPv6 /64, holds a quarter of the places at the most, and a loopback address any number. A
    /// WebTransport client that has not shown its address to be its own counts apart, a sixteenth of the places for one
    /// address. While that is taken, or half of all places are, it is first asked to show it, which takes it a round
    /// trip.
    pub max_pending_sessions: usize,
    /// How long a session's setup may take, from the client's arrival (for a carrier of your own, from its call to
    /// [`Relay::serve`]) to its hello, and with [`Auth::Required`] to the first credential the policy accepts. A
    /// session past it is closed with `PROTOCOL_ERROR`.
    pub setup_timeout: Duration,
    /// Where IP tunnels send their packets. `None` turns tunnels off: the relay's hello does not offer them, and
    /// `IpOpen` is answered `UNSUPPORTED`. With one, the relay binds no UDP socket or listener of a client on a port of
    /// 61000 to 65535, where `webvpnd`'s setup script gives the tunnels' connections their source ports, and answers
    /// `ADDRESS_IN_USE`.
    pub forwarder: Option<Arc<dyn Forwarder>>,
    /// The public ports of the other relays on the same host, such as the one a rollout replaces: the ranges of ports
    /// the host sends to the IP tunnels of another relay process. The relay treats them as its forwarder's
    /// [`public_ports`](Forwarder::public_ports): it binds no UDP socket or listener of a client there, and drops a
    /// tunnel's packet from one of them as from another tunnel's port. As with a forwarder, it binds none on a port of
    /// 61000 to 65535 either. It also dials every listed port from the host for a client's TCP connection to its own
    /// IPv4 address, with or without a forwarder, so list only ports that a setup of the host maps to a tunnel: a port
    /// that none maps leads to whatever program of the host listens on it. Each range ends under 49152, as a
    /// forwarder's does. Empty by default.
    pub other_public_ports: Vec<RangeInclusive<u16>>,
    /// IP tunnels one session may hold at once, each also one of its sockets. A forwarder has few addresses and
    /// public ports to give, and this keeps one session from taking them all.
    pub max_tunnels_per_session: usize,
    /// The packets one IP tunnel takes from its client each second, past which they are dropped. A packet costs the
    /// relay as much to check and send whatever its size, so bytes alone do not bound it. `None` lifts the ceiling.
    pub max_tunnel_packets_per_second: Option<u32>,
    /// The most client upload, in bytes, the relay lets its sessions leave unread, across all of them: what clients
    /// sent that the relay has not passed on yet, as a socket whose destination stopped reading leaves it. An upload
    /// the policy slows in [`Session::relayed`](crate::Session::relayed) counts the same way, since the relay holds its
    /// data meanwhile. 1 GiB by default. It cannot be turned off, only set high.
    ///
    /// Over WebTransport, what counts is the flow-control window each session reserved above its first 4 MiB: its
    /// client may send its window past what the relay read, whatever it sends, and no more. A session is granted a
    /// stream window, 4 MiB, at admission, and that is outside the budget. Past that, it is granted window for sockets
    /// whose upload waits unread, as when their destination stopped reading or the policy slows their upload: what
    /// keeps 4 MiB free beside what those sockets hold, so 9.1 MiB for the first and about 4.6 MiB more for each one
    /// after it when each holds a full stream window, up to 64 MiB. That takes up to about 5 MiB of the budget for one
    /// such socket, and 60 MiB for 13 or more. Each raise takes from the budget what it adds above 4 MiB, and a session
    /// waits for room while the window those sockets would need if each held a full stream window does not fit in what
    /// is left. The relay cannot take back a window it granted, but it lowers the window as what the sockets hold
    /// drains, and its reads of what they held pay the lowering back: a session's count falls as its backlog drains.
    /// Data that reaches the relay behind a lost packet and waits more than about 3 seconds for it, as on a long path
    /// that loses the packet's retransmission too, is taken as read: until the session's sockets are all read empty
    /// again, its window then stays lower by up to 8/7 of that, never under 4 MiB, and beside a backlog its other
    /// uploads have that much less room.
    ///
    /// What can stay counted once a backlog drained, until the client uploads that much again or the session ends:
    /// - for k sockets that held a full stream window each and whose client stopped at once, a seventh of a stream
    ///   window for each and one more, (k + 1) x 4/7 MiB, and what the relay read of them before its first lowering
    ///   after the stop, which bursts can make up to about 1 MiB a socket. Measured in Chromium, about 2, 3.5 and 12
    ///   MiB stay counted once a backlog of 1, 3 and 13 such sockets drained, where 0.6.0 kept the whole window, 5.1,
    ///   14.3 and 60 MiB;
    /// - for such sockets whose client stopped one after the other, about 1.1 MiB, and that last look's reads;
    /// - for sockets that held little, 4/7 MiB and 8/7 of what they held, and up to the whole window granted for them,
    ///   as in 0.6.0, when they held little beside other uploads or a download;
    /// - after a long upload, up to about 4/7 MiB more for each socket that stayed full;
    /// - the whole window granted for a socket whose stream its client resets while it holds a backlog, 5.1 MiB for
    ///   one: the client gets back what the stream held at once, and the relay reads none of it;
    /// - beside a download, upload in small writes counts the datagrams that carry it, the download's
    ///   acknowledgements in them too, up to 1472 bytes for each write, and the window gives back 8/7 of that less.
    ///
    /// A socket that ends while it holds a backlog, as one its client closes or resets behind a destination that
    /// stopped reading, gives its window back: the relay lowers the window first, then reads off what the socket held.
    ///
    /// So the WebTransport stream data clients may leave unread is at most this budget, plus 4 MiB for each admitted
    /// session, plus 1 MiB for each connection still setting up. This holds only for an endpoint made from
    /// `webtransport::server_config`, which grants that 1 MiB at the handshake.
    ///
    /// While no socket of a WebTransport session waits unread, its uploads share its one stream window: two uploads at
    /// once move 4 MiB a round trip between them. A browser sends less than that. A client faster than a browser that
    /// uploads on several sockets at once moves no more.
    ///
    /// Over the WebSocket mux, what counts is what the session's pool, control stream and datagrams not read yet hold:
    /// up to 72 MiB, its 64 MiB pool, 4 MiB on its control stream and 4 MiB of datagrams. Over both carriers, the UDP
    /// packets a session holds queued count too, up to 1 MiB. Those are counted after the fact, at each look of the
    /// session, about every 300 ms. So the count can pass the budget by what the WebSocket sessions hold, up to 72 MiB
    /// each, until each of them has its next look over its share, where it resets socket streams down to its share, and
    /// by the UDP packets queued, up to 1 MiB a session. A WebSocket session at or under its share keeps what it holds,
    /// and only socket streams are reset, never its control stream or its datagrams, so the count can stay over the
    /// budget for as long as they hold it.
    ///
    /// The relay is short of its budget while a raise waits or the count is over it. A session that counts more than
    /// its share then loses sockets. The share is this divided by the sessions that count anything or wait for a raise.
    /// Over WebTransport the session resets its sockets backlogged the longest, one for each stream window it is over,
    /// and its window is lowered toward 4 MiB and its share. Over the WebSocket mux it resets the socket stream that
    /// holds the most, until it is at or under its share. Since a raise waits rather than pass the budget, these resets
    /// can come while the count sits at the budget. A session that waits is granted what fits of 4 MiB and its share. A
    /// session at or under its share loses nothing, and no session is refused for it.
    ///
    /// A WebTransport session over its share that does not give its window back within about 3 seconds, as when its
    /// client does not upload enough, is closed with `HELD_UPLOAD`, code 6, and its client may open another session at
    /// once. What counts is the window the relay granted, not what the client sent, so this holds also when its
    /// sockets were already reset. A session that reserved no more than its first 4 MiB, as one that has uploaded and
    /// gone idle, counts nothing and is never closed for it.
    ///
    /// Size it as what all sessions together may keep waiting in backlogged sockets, up to about 5 MiB for a session
    /// with one such socket and 60 MiB for one with 13 or more, and what stays counted once backlogs drained. When it
    /// is spent, later uploads are not refused and keep their speed, since a session's first 4 MiB takes nothing from
    /// it. A session whose backlogged sockets need more keeps the window it has while its raise waits, and its other
    /// uploads and requests can then wait behind those sockets until they drain, its client resets them or the budget
    /// has room for its whole raise. At 0, every WebSocket session's socket streams are reset whenever they hold
    /// anything.
    ///
    /// [`Metrics::held_upload_waiting`](crate::Metrics::held_upload_waiting) counts the sessions whose raise waits.
    /// Above 0 for long, with [`Metrics::held_upload_bytes`](crate::Metrics::held_upload_bytes) near the budget, the
    /// budget is small for the load: a larger one lets their windows grow.
    ///
    /// The process holds more memory than the count, which leaves out the first 4 MiB of each WebTransport session, the
    /// 1 MiB of each connection in setup, what a connection holds outside its streams, such as the datagrams a
    /// WebTransport connection has not read yet, and the downloads a session's client has not acknowledged, up to 13
    /// MiB over WebTransport. Leave room for it.
    pub max_held_upload_bytes: u64,
}

impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Config")
            .field("agent", &self.agent)
            .field("listen", &self.listen)
            .field("dns", &self.dns)
            .field("max_sockets_per_session", &self.max_sockets_per_session)
            .field("own_addresses", &self.own_addresses)
            .field("host_udp_ports", &self.host_udp_ports)
            .field("max_pending_sessions", &self.max_pending_sessions)
            .field("setup_timeout", &self.setup_timeout)
            .field("forwarder", &self.forwarder.is_some())
            .field("other_public_ports", &self.other_public_ports)
            .field("max_tunnels_per_session", &self.max_tunnels_per_session)
            .field("max_tunnel_packets_per_second", &self.max_tunnel_packets_per_second)
            .field("max_held_upload_bytes", &self.max_held_upload_bytes)
            .finish()
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            agent: concat!("webvpn-server/", env!("CARGO_PKG_VERSION")).into(),
            listen: true,
            dns: None,
            max_sockets_per_session: 4096,
            own_addresses: Vec::new(),
            host_udp_ports: Vec::new(),
            max_pending_sessions: 256,
            setup_timeout: Duration::from_secs(15),
            forwarder: None,
            other_public_ports: Vec::new(),
            // a page's network stack and a virtual machine each need one
            max_tunnels_per_session: 1,
            // 20000 packets of 1500 bytes are 240 Mbit/s, more than one client's network stack sends, while 20000
            // tiny ones are a few Mbit/s whose checks and sends one core does in a few milliseconds
            max_tunnel_packets_per_second: Some(20_000),
            max_held_upload_bytes: 1 << 30,
        }
    }
}

/// What every session of one relay shares.
pub(crate) struct Shared {
    pub config: Config,
    pub hairpin: Hairpin,
    pub dns: Option<Resolver>,
    pub metrics: Arc<Metrics>,
    /// Cancelled when the stop begins: sessions are told `Draining`, and no new one is served.
    pub stopping: CancellationToken,
    /// Cancelled when the stop's grace has passed: every session still open says `Bye` and closes.
    pub closing: CancellationToken,
}

impl Shared {
    pub fn new(config: Config) -> Arc<Self> {
        let public = config.forwarder.as_ref().and_then(|forwarder| forwarder.public_ports());
        let public = public.into_iter().chain(config.other_public_ports.iter().cloned()).collect();
        Arc::new(Self {
            hairpin: Hairpin::new(config.own_addresses.clone(), public).with_host_udp(&config.host_udp_ports),
            dns: config.dns.as_ref().map(Resolver::new),
            metrics: Arc::default(),
            stopping: CancellationToken::new(),
            closing: CancellationToken::new(),
            config,
        })
    }

    /// The relay's counters as [`Relay::render_metrics`] serves them.
    pub fn render_metrics(&self, sessions: usize) -> String {
        let (full, no_tunnel) = match &self.config.forwarder {
            Some(forwarder) => (forwarder.dropped(), forwarder.dropped_no_tunnel()),
            None => (0, 0),
        };
        self.metrics.render(sessions, full, no_tunnel)
    }

    /// The feature bits of the relay's hello.
    pub fn features(&self, auth: Auth) -> u32 {
        let mut bits = features::PACE;
        if self.config.listen {
            bits |= features::LISTEN;
        }
        if self.dns.is_some() {
            bits |= features::DNS;
        }
        if self.config.forwarder.is_some() {
            bits |= features::IP;
        }
        match auth {
            Auth::None => {}
            Auth::Optional => bits |= features::AUTH,
            Auth::Required => bits |= features::AUTH | features::AUTH_REQUIRED,
        }
        bits
    }
}

/// A relay: its policy, its settings and the sessions it holds. Cheap to clone; clones are the same relay.
///
/// A carrier accepts clients and hands each one's session to [`serve`](Self::serve); [`stop`](Self::stop) ends them
/// all. Nothing in it is process-wide, so one process may run several relays, each with its own counts.
pub struct Relay<P: Policy>(Arc<Inner<P>>);

struct Inner<P> {
    policy: P,
    shared: Arc<Shared>,
    /// One permit for each session still setting up.
    setup_slots: Arc<Semaphore>,
    /// How many of those one visitor may hold.
    setup_shares: Shares,
    /// How many of those may be held by clients that named one address and have not shown it to be their own.
    #[cfg(feature = "webtransport")]
    setup_claims: Shares,
    /// The permits left under which such a client takes none: half of them.
    #[cfg(feature = "webtransport")]
    crowded_at: usize,
    /// Holds a token for each session from its admission until it ends.
    sessions: TaskTracker,
}

impl<P: Policy> Clone for Relay<P> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<P: Policy> Relay<P> {
    /// A relay that admits sessions under `policy` and runs them as `config` says. It serves nothing until a carrier
    /// hands it a session.
    pub fn new(policy: P, config: Config) -> Self {
        let places = config.max_pending_sessions.min(Semaphore::MAX_PERMITS);
        Self(Arc::new(Inner {
            policy,
            shared: Shared::new(config),
            setup_slots: Arc::new(Semaphore::new(places)),
            setup_shares: Shares::new((places / 4).max(1)),
            #[cfg(feature = "webtransport")]
            setup_claims: Shares::new((places / 16).max(1)),
            #[cfg(feature = "webtransport")]
            crowded_at: places / 2,
            sessions: TaskTracker::new(),
        }))
    }

    /// The policy the relay asks about every session.
    pub fn policy(&self) -> &P {
        &self.0.policy
    }

    /// Reads the relay's own global IPv6 addresses from the system now, then again every second, and treats each as
    /// one of [`Config::own_addresses`]. A connection to another address on the same link is refused, and a link on
    /// which the system holds no such address stays unknown. It reads `/proc/net/if_inet6` on Linux, the list
    /// `getifaddrs` gives on macOS, iOS and Android (from Android 7, API level 24, on), and the one
    /// `GetAdaptersAddresses` gives on Windows. On another system nothing is read and nothing is added, and this returns
    /// `Ok`. Call it once, before the relay takes sessions. The reading ends within a second of the relay, its clones
    /// and its sessions being dropped.
    ///
    /// An error means the system's list exists but could not be read or parsed, and nothing was started; it names no
    /// address. A later read that fails keeps the addresses read before.
    pub fn watch_own_ipv6(&self) -> std::io::Result<()> {
        self.0.shared.hairpin.watch_kernel_ipv6()
    }

    /// The relay's own addresses now: [`Config::own_addresses`], then the public IPv6 addresses
    /// [`Relay::watch_own_ipv6`] last read. For a program that reports or checks the addresses it serves from.
    pub fn own_addresses(&self) -> Vec<IpAddr> {
        self.0.shared.hairpin.own_addresses()
    }

    /// What this relay counted since it was made, and nothing another relay counted.
    pub fn metrics(&self) -> &Metrics {
        &self.0.shared.metrics
    }

    /// The same counters as [`metrics`](Self::metrics), for a carrier's tasks that outlive a borrow of the relay.
    #[cfg(feature = "websocket")]
    pub(crate) fn shared_metrics(&self) -> Arc<Metrics> {
        self.0.shared.metrics.clone()
    }

    /// Refuses `port` in `proto` to every socket of a session, at every address, until the guard is dropped: a
    /// built-in carrier holds the port it serves on so, while it serves.
    #[cfg(any(feature = "webtransport", feature = "websocket"))]
    pub(crate) fn hold_for_carrier(&self, proto: crate::Proto, port: u16) -> crate::hairpin::CarrierPort {
        self.0.shared.hairpin.hold_for_carrier(proto, port)
    }

    /// What every session of the relay shares, for a test that runs a socket of this relay by itself.
    #[cfg(test)]
    pub(crate) fn shared(&self) -> Arc<Shared> {
        self.0.shared.clone()
    }

    /// Sessions the policy admitted that have not ended yet, the ones still in their hello exchange included. A client
    /// still in its carrier's handshake, or turned away before its admission, is not counted.
    pub fn sessions(&self) -> usize {
        self.0.sessions.len()
    }

    /// The relay's counters in the Prometheus text format, with [`sessions`](Self::sessions) as the open sessions
    /// gauge. See [`Metrics::render`].
    pub fn render_metrics(&self) -> String {
        self.0.shared.render_metrics(self.sessions())
    }

    /// Runs one client's session on `transport` until it ends, on any carrier. `carrier` says how the session's UDP
    /// sockets reach the client, and must match what the carrier's clients read.
    ///
    /// The session is closed with:
    /// - `RESTARTING` once [`stop`](Self::stop) was called, before the policy is asked;
    /// - `SESSION_LIMIT` when [`Config::max_pending_sessions`] sessions are setting up already, or a quarter of that
    ///   from the client's address, and with the policy's message when [`Policy::admit`] refuses it;
    /// - `HELD_UPLOAD` over WebTransport when the session kept more window than its share of
    ///   [`Config::max_held_upload_bytes`] for about 3 seconds while the relay was short of it;
    /// - `PROTOCOL_ERROR` when its setup, from this call to the client's hello, takes longer than
    ///   [`Config::setup_timeout`], when the relay requires a credential ([`Auth::Required`]) and accepted none by
    ///   then, or when the client breaks the protocol, and `VERSION_MISMATCH` when the client's version does not suit;
    /// - `NORMAL` when the client ends it.
    ///
    /// Before each close the client is told the same code and reason in a `Bye` on the control stream, whenever the
    /// stream can carry it. A session closed before its hello gets a control stream with the `Bye` alone.
    ///
    /// Nothing is returned: what ended a session is logged at debug level, names no client, and is counted by reason in
    /// the metrics ([`Ended`](crate::Ended)).
    pub async fn serve<T: Transport>(&self, transport: T, carrier: UdpCarrier) {
        let Some(setup) = self.pending(transport.remote_ip()) else {
            let reason = "the relay holds as many sessions in setup as it allows";
            return session::refuse(&transport, close::SESSION_LIMIT, reason).await;
        };
        self.serve_setup(transport, carrier, setup).await;
    }

    /// A place among the sessions still setting up, with a deadline [`Config::setup_timeout`] from now. A built-in
    /// carrier takes it as a client arrives, before its own handshake, and hands it to
    /// [`serve_setup`](Self::serve_setup), so the place and the deadline cover the handshake too. `None` when
    /// [`Config::max_pending_sessions`] are setting up, or a quarter of that from `peer`: the carrier then turns the
    /// client away.
    pub(crate) fn pending(&self, peer: IpAddr) -> Option<Setup> {
        self.place(&self.0.setup_shares, peer)
    }

    /// [`pending`](Self::pending) for a client that has not shown that the address `named` is its own, which counts
    /// apart, or anyone could take another's part by naming it. `None` when half of the places are taken, or a
    /// sixteenth of them by such clients that named the same address: the carrier then has the client show it.
    #[cfg(feature = "webtransport")]
    pub(crate) fn pending_unproven(&self, named: IpAddr) -> Option<Setup> {
        if self.0.setup_slots.available_permits() <= self.0.crowded_at {
            return None;
        }
        self.place(&self.0.setup_claims, named)
    }

    fn place(&self, shares: &Shares, peer: IpAddr) -> Option<Setup> {
        let relay = &*self.0;
        // every client of a relay on this computer, or behind a proxy here, comes from it, so they share all the places
        let share = match peer.to_canonical().is_loopback() {
            true => None,
            false => Some(shares.of(peer).try_acquire_owned().ok()?),
        };
        let permit = relay.setup_slots.clone().try_acquire_owned().ok()?;
        Some(Setup { permit, share, deadline: Instant::now() + relay.shared.config.setup_timeout })
    }

    /// [`serve`](Self::serve) with the place and deadline a carrier took itself, from [`pending`](Self::pending).
    pub(crate) async fn serve_setup<T: Transport>(&self, transport: T, carrier: UdpCarrier, setup: Setup) {
        let relay = &*self.0;
        if self.stopping() {
            return session::refuse(&transport, close::RESTARTING, STOPPING).await;
        }
        let policy = match relay.policy.admit(transport.remote_ip().to_canonical()) {
            Ok(policy) => policy,
            Err(refusal) => return session::refuse(&transport, close::SESSION_LIMIT, &refusal.message).await,
        };
        let _open = relay.sessions.token();
        let (shared, auth) = (relay.shared.clone(), relay.policy.auth());
        if let Err(error) = session::run(Arc::new(transport), policy, shared, auth, carrier, setup).await {
            debug!("a session ended: {error:#}");
        }
    }

    /// True once [`stop`](Self::stop) was called. A carrier's listener refuses whatever arrives from then on.
    pub fn stopping(&self) -> bool {
        self.0.shared.stopping.is_cancelled()
    }

    /// Resolves once [`stop`](Self::stop) was called.
    pub async fn stopped(&self) {
        self.0.shared.stopping.cancelled().await
    }

    /// Stops the relay. Every open session is sent `Draining` once and keeps its sockets, and every session served
    /// from now on is closed with `RESTARTING`. Then waits until every session ended or `grace` passed, has the ones
    /// still open say `Bye` and close with `RESTARTING` (counted as [`Counter::DrainCapCloses`](crate::Counter)), and
    /// waits up to 2 seconds more for those closes to go out. Returns at once when no session is open.
    ///
    /// Calling it again is harmless, and a call with a shorter grace ends the wait of an earlier one. So a program
    /// that must stop taking sessions before it knows how long to wait calls `stop` with its longest grace in a task,
    /// then again with the grace it settled on.
    pub async fn stop(&self, grace: Duration) {
        let relay = &*self.0;
        relay.shared.stopping.cancel();
        relay.sessions.close();
        // a later call with a shorter grace reaches the closes first, and they end this wait too
        tokio::select! {
            _ = tokio::time::timeout(grace, relay.sessions.wait()) => {}
            () = relay.shared.closing.cancelled() => {}
        }
        relay.shared.closing.cancel();
        let _ = tokio::time::timeout(CLOSE_WAIT, relay.sessions.wait()).await;
    }

    /// Resolves once the stop began and the relay holds no session of any carrier, or its stop gave up waiting for
    /// the ones it closed.
    pub(crate) async fn idle(&self) {
        let relay = &*self.0;
        relay.shared.stopping.cancelled().await;
        let gave_up = async {
            relay.shared.closing.cancelled().await;
            tokio::time::sleep(CLOSE_WAIT).await;
        };
        tokio::select! {
            () = relay.sessions.wait() => {}
            () = gave_up => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use std::future::Future;
    use std::net::{Ipv4Addr, SocketAddr};

    use tokio::io::AsyncReadExt;
    use tokio::task::JoinHandle;
    use tokio::time::timeout;
    use webvpn_proto::{ClientPacket, ErrorCode, Hello, RelayPacket, UdpPacket, MAX_RELAY_FRAME_BYTES};

    use super::*;
    use crate::metrics::Counter;
    use crate::policy::{Basic, BasicSession, Direction, Proto, Refusal, Session, SocketKind};
    use crate::session::BYE_WAIT;
    use crate::testing::{self, settled, Client, Control, Opened, WAIT};

    const CLIENT: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    const GRACE: Duration = Duration::from_secs(1);

    async fn within<F: Future>(future: F) -> F::Output {
        timeout(WAIT, future).await.expect("done in time")
    }

    fn relay() -> Relay<Basic> {
        Relay::new(Basic::default(), Config::default())
    }

    /// A policy that admits no session.
    fn full() -> Basic {
        Basic { max_sessions: 0, ..Basic::default() }
    }

    /// A client arriving at `relay`, and the task serving its session.
    fn arrive<P: Policy>(relay: &Relay<P>) -> (Client, JoinHandle<()>) {
        let (transport, client) = testing::session(CLIENT);
        let relay = relay.clone();
        (client, tokio::spawn(async move { relay.serve(transport, UdpCarrier::Bidi).await }))
    }

    /// A client whose session is past its hello exchange.
    struct Open {
        client: Client,
        control: Control,
        serving: JoinHandle<()>,
    }

    impl Open {
        async fn ask(&mut self, request: ClientPacket) -> RelayPacket {
            self.control.send(request).await;
            self.control.next().await.expect("the relay answers")
        }

        /// Binds a UDP socket, and gives the address it was bound on.
        async fn bind(&mut self) -> SocketAddr {
            let local = "127.0.0.1:0".parse().unwrap();
            let RelayPacket::Socket { id: 1, local, .. } = self.ask(ClientPacket::UdpBind { id: 1, local }).await else {
                panic!("the bind was not answered with its socket");
            };
            local
        }
    }

    async fn open<P: Policy>(relay: &Relay<P>) -> Open {
        let (mut client, serving) = arrive(relay);
        let mut control = client.control().await;
        assert!(matches!(control.next().await, Some(RelayPacket::Hello(_))));
        control.send(ClientPacket::Hello(Hello::new(0, "client under test"))).await;
        Open { client, control, serving }
    }

    /// `Basic`, noting the address each client was admitted under.
    #[derive(Default)]
    struct Noting {
        rules: Basic,
        admitted: std::sync::Mutex<Vec<IpAddr>>,
    }

    impl Policy for Noting {
        type Session = BasicSession;

        fn admit(&self, peer: IpAddr) -> Result<BasicSession, Refusal> {
            self.admitted.lock().unwrap().push(peer);
            self.rules.admit(peer)
        }
    }

    /// A policy that turns every client away with its message.
    struct Refusing(String);

    impl Policy for Refusing {
        type Session = BasicSession;

        fn admit(&self, _: IpAddr) -> Result<BasicSession, Refusal> {
            Err(Refusal::new(ErrorCode::CAPACITY, self.0.clone()))
        }
    }

    fn stop(relay: &Relay<Basic>, grace: Duration) -> JoinHandle<()> {
        let relay = relay.clone();
        tokio::spawn(async move { relay.stop(grace).await })
    }

    // A listener on every address reports an IPv4 client as an IPv4-mapped IPv6 address, and a policy that counts by
    // address must find that client under the key any other carrier gives it.
    #[tokio::test]
    async fn a_policy_is_given_an_ipv4_client_as_ipv4_however_its_carrier_spells_the_address() {
        let relay = Relay::new(Noting::default(), Config::default());
        let IpAddr::V4(client) = CLIENT else { unreachable!() };
        let (transport, mut arrived) = testing::session(IpAddr::V6(client.to_ipv6_mapped()));
        let serving = tokio::spawn({
            let relay = relay.clone();
            async move { relay.serve(transport, UdpCarrier::Bidi).await }
        });
        let mut control = within(arrived.control()).await;
        assert!(matches!(within(control.next()).await, Some(RelayPacket::Hello(_))));
        assert_eq!(*relay.policy().admitted.lock().unwrap(), [CLIENT]);
        serving.abort();
    }

    #[tokio::test]
    async fn a_served_session_answers_counts_as_open_and_is_closed_normal_when_it_ends() {
        let relay = relay();
        let mut open = open(&relay).await;
        open.bind().await;
        assert_eq!(relay.sessions(), 1);

        open.control.finish().await;
        assert_eq!(testing::bye(&mut open.control, &mut open.client).await.0, close::NORMAL);
        within(open.serving).await.unwrap();
        assert_eq!(relay.sessions(), 0);
        let counted = [Counter::Sessions, Counter::SocketsOpened, Counter::SocketsClosed];
        assert_eq!(counted.map(|counter| relay.metrics().get(counter)), [1, 1, 1]);
    }

    #[tokio::test]
    async fn a_session_dropped_while_it_holds_a_socket_leaves_no_socket_counted_as_open() {
        let relay = relay();
        let mut open = open(&relay).await;
        open.bind().await;
        let rendered = |relay: &Relay<Basic>| relay.render_metrics().lines().any(|line| line == "webvpn_active_sockets 0");
        assert!(!rendered(&relay));

        open.serving.abort();
        assert!(within(open.serving).await.unwrap_err().is_cancelled());
        assert_eq!(relay.sessions(), 0);
        assert!(rendered(&relay), "{}", relay.render_metrics());
    }

    #[tokio::test]
    async fn a_refused_admission_closes_with_session_limit_and_the_policy_s_message() {
        let policy = full();
        let refusal = policy.admit(CLIENT).unwrap_err();
        let relay = Relay::new(policy, Config::default());
        let (mut client, serving) = arrive(&relay);
        // the `Bye` is the only frame: no hello comes before it
        let mut control = client.control().await;
        let said = testing::bye(&mut control, &mut client).await;
        assert_eq!(said, (close::SESSION_LIMIT, refusal.message.into_owned()));
        within(serving).await.unwrap();
        assert_eq!(relay.sessions(), 0);
    }

    // A client of any version reads a `Bye` that fits a relay frame (spec/protocol.md, What every version keeps).
    #[tokio::test]
    async fn a_refusal_s_message_longer_than_a_bye_holds_is_cut_on_a_character() {
        let message = format!("a{}", "é".repeat(70_000));
        let relay = Relay::new(Refusing(message.clone()), Config::default());
        let (mut client, serving) = arrive(&relay);
        let mut control = client.control().await;
        let Some(RelayPacket::Bye { code, reason }) = control.next().await else {
            panic!("the relay said no Bye")
        };
        // the "a" puts every character boundary after it on an odd byte
        assert_eq!((code, reason.len()), (close::SESSION_LIMIT, MAX_RELAY_FRAME_BYTES - 5));
        assert!(message.starts_with(&reason));
        within(serving).await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn a_client_arriving_while_setup_is_full_is_closed_with_session_limit_and_setup_has_its_timeout() {
        let config = Config { max_pending_sessions: 1, setup_timeout: Duration::from_secs(3), ..Config::default() };
        let relay = Relay::new(Basic::default(), config);
        let start = Instant::now();
        let (mut silent, first) = arrive(&relay);
        let mut never_answered = silent.control().await;
        assert!(matches!(never_answered.next().await, Some(RelayPacket::Hello(_))));

        let (mut turned_away, second) = arrive(&relay);
        let mut refused = turned_away.control().await;
        assert_eq!(testing::bye(&mut refused, &mut turned_away).await.0, close::SESSION_LIMIT);
        within(second).await.unwrap();

        assert_eq!(testing::bye(&mut never_answered, &mut silent).await.0, close::PROTOCOL_ERROR);
        assert_eq!(start.elapsed(), Duration::from_secs(3));
        within(first).await.unwrap();
        // The place the silent client held is free again.
        open(&relay).await;
    }

    #[test]
    fn one_address_takes_a_quarter_of_the_setup_places_and_this_computer_s_any_number() {
        let relay = Relay::new(Basic::default(), Config { max_pending_sessions: 8, ..Config::default() });
        let at = |last| relay.pending(IpAddr::from([198, 51, 100, last]));
        let mut first = vec![at(1), at(1)];
        assert!(first.iter().all(Option::is_some) && at(1).is_none(), "one address took more than a quarter");
        first.pop();
        first.push(at(1));
        assert!(first[1].is_some(), "a place given back is not free for its address");
        let second = [at(2), at(2)];
        assert!(second.iter().all(Option::is_some), "another address has no part of its own");
        let here: Vec<_> = ["127.0.0.1", "::1", "::ffff:127.0.0.1", "127.0.0.1"].map(|ip| ip.parse().unwrap()).into();
        let here: Vec<_> = here.into_iter().map(|ip| relay.pending(ip)).collect();
        assert!(here.iter().all(Option::is_some), "a loopback address was held to a quarter");
        assert!(at(3).is_none() && relay.pending(IpAddr::from([127, 0, 0, 1])).is_none(), "a ninth of eight places");
    }

    #[cfg(feature = "webtransport")]
    #[test]
    fn a_client_that_only_names_an_address_takes_none_of_its_part_and_none_past_half_of_the_places() {
        let relay = Relay::new(Basic::default(), Config { max_pending_sessions: 32, ..Config::default() });
        let named = |last| relay.pending_unproven(IpAddr::from([198, 51, 100, last]));
        let claims = [named(1), named(1)];
        assert!(claims.iter().all(Option::is_some) && named(1).is_none(), "one named address took over a sixteenth");
        let own: Vec<_> = (0..9).map(|_| relay.pending(IpAddr::from([198, 51, 100, 1]))).collect();
        assert_eq!(own.iter().flatten().count(), 8, "the address does not have its own quarter");
        let others: Vec<_> = (2..32).map(named).collect();
        assert_eq!(others.iter().flatten().count(), 6, "clients that proved nothing hold more than half with the rest");
    }

    #[tokio::test(start_paused = true)]
    async fn stop_sends_draining_and_waits_for_a_session_that_ends_within_the_grace() {
        let relay = relay();
        let mut open = open(&relay).await;
        let stopping = stop(&relay, Duration::from_secs(60));
        assert_eq!(open.control.next().await, Some(RelayPacket::Draining));
        within(relay.stopped()).await;
        assert!(relay.stopping());
        tokio::time::advance(Duration::from_secs(30)).await;
        assert!(!stopping.is_finished());

        open.control.finish().await;
        assert_eq!(testing::bye(&mut open.control, &mut open.client).await.0, close::NORMAL);
        within(stopping).await.unwrap();
        assert_eq!(relay.metrics().get(Counter::DrainCapCloses), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn stop_returns_at_once_when_no_session_is_open_and_twice_is_harmless() {
        let relay = relay();
        let start = Instant::now();
        for _ in 0..2 {
            within(relay.stop(Duration::from_secs(60))).await;
        }
        assert_eq!(start.elapsed(), Duration::ZERO);
        assert!(relay.stopping());
    }

    #[tokio::test(start_paused = true)]
    async fn a_second_stop_with_a_shorter_grace_ends_the_wait_of_the_first() {
        let relay = relay();
        let mut open = open(&relay).await;
        let start = Instant::now();
        let long = stop(&relay, Duration::from_secs(3600));
        assert_eq!(open.control.next().await, Some(RelayPacket::Draining));
        tokio::time::advance(Duration::from_secs(10)).await;
        assert!(!long.is_finished());

        let short = stop(&relay, GRACE);
        let bye = RelayPacket::Bye { code: close::RESTARTING, reason: STOPPING.into() };
        assert_eq!(open.control.next().await, Some(bye));
        within(short).await.unwrap();
        within(long).await.unwrap();
        assert_eq!(start.elapsed(), Duration::from_secs(10) + GRACE);
        assert_eq!(relay.metrics().get(Counter::DrainCapCloses), 1);
        // the session was told once that the relay is stopping, by the first call
        within(open.serving).await.unwrap();
        assert_eq!(relay.sessions(), 0);
    }

    // A session that outlives its close would otherwise hold the first call for its whole grace.
    #[tokio::test(start_paused = true)]
    async fn a_second_stop_ends_the_wait_of_the_first_even_when_a_session_never_ends() {
        let relay = relay();
        let never_ends = relay.0.sessions.token();
        let start = Instant::now();
        let long = stop(&relay, Duration::from_secs(3600));
        within(relay.stopped()).await;
        within(relay.stop(GRACE)).await;
        within(long).await.unwrap();
        assert_eq!(start.elapsed(), GRACE + CLOSE_WAIT);
        drop(never_ends);
    }

    /// A policy that takes credentials, whose sessions hold every UDP packet a client sends, as a pace far behind it,
    /// and fail on a credential and on a packet from a peer.
    struct HoldsUdp;

    struct HoldingUdp;

    impl Policy for HoldsUdp {
        type Session = HoldingUdp;

        fn auth(&self) -> Auth {
            Auth::Optional
        }

        fn admit(&self, _: IpAddr) -> Result<HoldingUdp, Refusal> {
            Ok(HoldingUdp)
        }
    }

    impl Session for HoldingUdp {
        type Permit = ();

        fn authenticate(&self, _credential: &[u8]) -> Result<(), Refusal> {
            panic!("the test's policy fails on a credential")
        }

        fn open_socket(&self, _kind: SocketKind) -> Result<(), Refusal> {
            Ok(())
        }

        fn check_egress(&self, _proto: Proto, _target: SocketAddr) -> Result<(), Refusal> {
            Ok(())
        }

        fn check_bind(&self, _proto: Proto, _local: SocketAddr) -> Result<(), Refusal> {
            Ok(())
        }

        fn relayed(&self, direction: Direction, _bytes: usize) -> impl Future<Output = ()> + Send {
            assert_eq!(direction, Direction::Up, "the test's policy fails on a packet from a peer");
            std::future::pending()
        }
    }

    // A session's estimate counts in the relay's sum until it ends, however it ends, and the sessions that hold
    // anything are counted right on the way.
    #[tokio::test]
    async fn a_session_s_held_upload_goes_back_however_the_session_ends() {
        const SESSIONS: u64 = 6;
        let relay = Relay::new(HoldsUdp, Config::default());
        let holding = |relay: &Relay<HoldsUdp>| relay.metrics().held_upload_sessions();
        let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let mut sessions = Vec::new();
        for _ in 0..SESSIONS {
            let mut open = open(&relay).await;
            let local = open.bind().await;
            for _ in 0..20 {
                let mut datagram = Vec::new();
                UdpPacket { socket: 0, remote: Some(peer.local_addr().unwrap()), data: &[0; 60_000] }
                    .encode(&mut datagram);
                open.client.send_datagram(datagram);
            }
            sessions.push((open, local));
        }
        settled("every session holding", || holding(&relay) == SESSIONS).await;
        assert!(relay.metrics().held_upload_bytes() > SESSIONS * 60_000, "{}", relay.metrics().held_upload_bytes());

        let (mut closed, _) = sessions.pop().unwrap();
        closed.control.finish().await;
        assert_eq!(testing::bye(&mut closed.control, &mut closed.client).await.0, close::NORMAL);
        settled("a session the client ended", || holding(&relay) == SESSIONS - 1).await;

        let (mut broken, _) = sessions.pop().unwrap();
        broken.control.send(ClientPacket::Hello(Hello::new(0, "client under test"))).await;
        assert_eq!(testing::bye(&mut broken.control, &mut broken.client).await.0, close::PROTOCOL_ERROR);
        settled("a session the relay closed", || holding(&relay) == SESSIONS - 2).await;

        // the session keeps going with nothing held
        let (mut failed_socket, local) = sessions.pop().unwrap();
        peer.send_to(b"answer", local).unwrap();
        settled("a session whose socket's task failed", || holding(&relay) == SESSIONS - 3).await;
        let closed = RelayPacket::Closed { socket: 0, code: ErrorCode::OTHER };
        assert_eq!(within(failed_socket.control.next()).await, Some(closed));
        assert_eq!(failed_socket.ask(ClientPacket::AuthClear { id: 2 }).await, RelayPacket::Ok { id: 2 });

        let (mut failed, _) = sessions.pop().unwrap();
        failed.control.send(ClientPacket::Auth { id: 3, credential: b"credential".to_vec() }).await;
        assert!(within(failed.serving).await.unwrap_err().is_panic());
        settled("a session whose task failed", || holding(&relay) == SESSIONS - 4).await;

        // as a carrier drops a session's task
        let (dropped, _) = sessions.pop().unwrap();
        dropped.serving.abort();
        settled("a session whose task was dropped", || holding(&relay) == SESSIONS - 5).await;

        let (stopped, _) = sessions.pop().unwrap();
        within(relay.stop(GRACE)).await;
        within(stopped.serving).await.unwrap();
        within(failed_socket.serving).await.unwrap();
        settled("the stopped relay", || holding(&relay) == 0 && relay.metrics().held_upload_bytes() == 0).await;

        // one turned away is never counted
        let refusing = Relay::new(Refusing("full".into()), Config::default());
        let (mut client, serving) = arrive(&refusing);
        let mut control = client.control().await;
        assert_eq!(testing::bye(&mut control, &mut client).await.0, close::SESSION_LIMIT);
        within(serving).await.unwrap();
        assert_eq!((refusing.metrics().held_upload_sessions(), refusing.metrics().held_upload_bytes()), (0, 0));
    }

    #[tokio::test]
    async fn the_own_addresses_are_the_ones_the_relay_was_made_with() {
        let own = vec!["203.0.113.7".parse().unwrap(), "2001:db8::7".parse().unwrap()];
        let relay = Relay::new(Basic::default(), Config { own_addresses: own.clone(), ..Config::default() });
        assert_eq!(relay.own_addresses(), own);
    }

    #[tokio::test(start_paused = true)]
    async fn a_session_open_after_the_grace_says_bye_restarting_ends_its_sockets_and_is_counted() {
        let relay = relay();
        let mut open = open(&relay).await;
        open.bind().await;
        let mut socket = open.client.next_stream().await;
        assert_eq!(socket.opened, Opened::UdpBi);
        within(socket.recv.read_exact(&mut [0; 4])).await.unwrap();

        let start = Instant::now();
        let stopping = stop(&relay, GRACE);
        assert_eq!(open.control.next().await, Some(RelayPacket::Draining));
        assert_eq!(within(socket.recv.read(&mut [0; 1])).await.unwrap(), 0);
        let bye = RelayPacket::Bye { code: close::RESTARTING, reason: STOPPING.into() };
        assert_eq!(open.control.next().await, Some(bye));
        assert_eq!(open.client.closed().await.0, close::RESTARTING);
        assert_eq!(relay.metrics().get(Counter::DrainCapCloses), 1);

        // The session ends by itself once it said `Bye` and closed.
        within(stopping).await.unwrap();
        within(open.serving).await.unwrap();
        assert_eq!(start.elapsed(), GRACE);
        assert_eq!(relay.sessions(), 0);
        assert_eq!(relay.metrics().get(Counter::SocketsClosed), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_session_whose_client_reads_nothing_still_closes_once_its_bye_had_its_time_and_then_ends_its_sockets() {
        let relay = relay();
        let mut open = open(&relay).await;
        open.bind().await;
        let mut socket = open.client.next_stream().await;
        within(socket.recv.read_exact(&mut [0; 4])).await.unwrap();
        // Enough answers, never read, to fill the control stream and the reply queue, so the `Bye` finds no room.
        for id in 0..8000 {
            open.control.send(ClientPacket::AuthClear { id }).await;
        }
        let start = Instant::now();
        let stopping = stop(&relay, GRACE);
        // The socket outlives the time the `Bye` is given, so a client that reads it learns why before its sockets end.
        assert_eq!(within(socket.recv.read(&mut [0; 1])).await.unwrap(), 0);
        assert_eq!(start.elapsed(), GRACE + BYE_WAIT);
        within(stopping).await.unwrap();
        assert_eq!(open.client.closed().await.0, close::RESTARTING);
        within(open.serving).await.unwrap();
        assert_eq!(start.elapsed(), GRACE + BYE_WAIT);
        assert_eq!(relay.sessions(), 0);
    }

    #[tokio::test]
    async fn a_client_arriving_after_stop_is_closed_restarting_before_the_policy_is_asked() {
        let relay = Relay::new(full(), Config::default());
        within(relay.stop(GRACE)).await;
        let (mut client, serving) = arrive(&relay);
        let mut control = client.control().await;
        assert_eq!(testing::bye(&mut control, &mut client).await, (close::RESTARTING, STOPPING.to_owned()));
        within(serving).await.unwrap();
        assert_eq!(relay.metrics().get(Counter::DrainCapCloses), 0);
    }

    #[tokio::test]
    async fn two_relays_in_one_process_keep_their_counts_and_their_stop_apart() {
        let (one, two) = (relay(), relay());
        let mut on_one = open(&one).await;
        let mut on_two = open(&two).await;
        on_one.bind().await;
        assert_eq!(on_two.ask(ClientPacket::AuthClear { id: 1 }).await, RelayPacket::Ok { id: 1 });
        assert_eq!((one.sessions(), two.sessions()), (1, 1));
        let sockets = |relay: &Relay<Basic>| relay.metrics().get(Counter::SocketsOpened);
        assert_eq!((sockets(&one), sockets(&two)), (1, 0));

        let stopping = stop(&two, Duration::from_secs(60));
        assert_eq!(on_two.control.next().await, Some(RelayPacket::Draining));
        drop(on_two.control);
        within(stopping).await.unwrap();
        assert!(!one.stopping());
        assert_eq!(on_one.ask(ClientPacket::AuthClear { id: 2 }).await, RelayPacket::Ok { id: 2 });
        assert_eq!((one.sessions(), two.sessions()), (1, 0));
    }

    #[tokio::test]
    async fn render_keeps_the_old_names_and_no_line_carries_an_address() {
        let relay = relay();
        let mut open = open(&relay).await;
        let local = open.bind().await;
        let rendered = relay.render_metrics();
        for expected in [
            "# TYPE webvpn_active_connections_total gauge",
            "webvpn_active_connections_total 1",
            "webvpn_active_sockets 1",
            "webvpn_handshakes_total 1",
            r#"webvpn_bandwidth_bytes_total{direction="down"} 0"#,
            r#"webvpn_udp_dropped_total{reason="channel_full"} 0"#,
            r#"webvpn_udp_dropped_total{reason="unasked"} 0"#,
            r#"webvpn_ip_packets_total{direction="up"} 0"#,
            r#"webvpn_ip_dropped_total{reason="queue_full"} 0"#,
            r#"webvpn_ip_dropped_total{reason="unasked"} 0"#,
            r#"webvpn_ip_dropped_total{reason="no_tunnel"} 0"#,
            r#"webvpn_ip_open_requests_total{outcome="given"} 0"#,
            r#"webvpn_ip_open_requests_total{outcome="auth_required"} 0"#,
            r#"webvpn_ip_open_requests_total{outcome="other"} 0"#,
            "# TYPE webvpn_held_upload_bytes gauge",
            "webvpn_held_upload_bytes 0",
            "# TYPE webvpn_held_upload_sessions gauge",
            "webvpn_held_upload_sessions 0",
            "# TYPE webvpn_held_upload_waiting_sessions gauge",
            "webvpn_held_upload_waiting_sessions 0",
            r#"webvpn_held_upload_resets_total{carrier="webtransport"} 0"#,
            r#"webvpn_held_upload_resets_total{carrier="websocket"} 0"#,
            "webvpn_held_upload_closed_sessions_total 0",
            "webvpn_ws_pool_resets_total 0",
            "webvpn_client_streams_stopped_total 0",
        ] {
            assert!(rendered.lines().any(|line| line == expected), "{expected:?} is not in\n{rendered}");
        }
        let addresses = [CLIENT.to_string(), local.ip().to_string(), local.port().to_string()];
        for line in rendered.lines() {
            assert!(!addresses.iter().any(|address| line.contains(address.as_str())), "{line:?} names an address");
            let labels = line.split_once('{').map_or("", |(_, labels)| labels);
            for label in labels.split(',').filter(|label| !label.is_empty()) {
                let key = label.split('=').next().unwrap();
                let keys = ["direction", "reason", "outcome", "stage", "carrier"];
                assert!(keys.contains(&key), "{line:?} has label {key}");
            }
        }
    }
}
