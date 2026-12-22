use std::fmt::Write;
use std::sync::atomic::{AtomicU64, Ordering};

use webvpn_proto::ErrorCode;

/// What a relay counts. None of them carries anything about a client or a destination. A later release may count
/// more, so a match over it has a wildcard arm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
#[non_exhaustive]
pub enum Counter {
    /// Sessions that finished the hello exchange.
    Sessions,
    /// Of those, the ones over the WebSocket mux.
    WsSessions,
    /// Bytes relayed from clients toward their peers.
    BytesUp,
    /// Bytes relayed from peers toward their clients.
    BytesDown,
    /// Connections a client's listener accepted.
    InboundAccepted,
    /// Of those, the ones announced to the client.
    InboundAnnounced,
    /// Bytes the peers of those connections sent toward the client.
    InboundBytes,
    /// TCP sockets reset at the client's request.
    TcpResets,
    /// UDP sockets whose peer the client cleared.
    UdpDisconnects,
    /// UDP packets toward the client that the carrier did not take as a datagram.
    UdpDroppedSend,
    /// UDP packets dropped because a socket's queue was full.
    UdpDroppedChannel,
    /// UDP packets dropped because they could not be written as a packet.
    UdpDroppedSerialize,
    /// UDP packets toward the relay dropped because the session's byte budget for them was spent.
    UdpUploadShed,
    /// UDP payload bytes handed off, both ways.
    UdpBytesDelivered,
    /// UDP packets toward the client dropped because their stream's write failed.
    UdpDeliverFailed,
    /// UDP packets toward a peer that the system failed to send.
    UdpSendFailed,
    /// UDP packets that came for one socket and named another.
    UdpUploadIdMismatch,
    /// UDP packets from a WebSocket client dropped because the session's queue for them was full.
    WsUdpIngressDroppedFull,
    /// UDP packets from a WebSocket client dropped because the session no longer reads them.
    WsUdpIngressDroppedClosed,
    /// Requests answered `BUSY` because their socket's queue was full.
    ControlDroppedFull,
    /// Credentials the policy accepted.
    AuthAccepted,
    /// Credentials the policy refused.
    AuthRefused,
    /// Sessions that gave their credential up.
    AuthCleared,
    /// Name lookups the resolver answered.
    DnsAnswered,
    /// Name lookups the resolver did not answer.
    DnsFailed,
    /// Name lookups refused because the session had too many waiting, the query was over 512 bytes, or the answer did
    /// not fit in the 1 MiB of a session's answers that may wait at the relay.
    DnsRefused,
    /// Sockets sessions took in: connections, listeners, UDP sockets and IP tunnels.
    SocketsOpened,
    /// Of those, the ones that ended.
    SocketsClosed,
    /// Sessions closed because a stopping relay's wait for them ran out.
    DrainCapCloses,
    /// IP tunnel packets handed to the forwarder.
    IpPacketsUp,
    /// IP tunnel packets written toward their client.
    IpPacketsDown,
    /// IP tunnel packets from a client that were not IPv4 or IPv6.
    IpDroppedNotIp,
    /// IP tunnel packets from a client whose header was cut short or could not be read.
    IpDroppedHeader,
    /// IP tunnel packets from a client whose own length was not the length of their frame.
    IpDroppedLength,
    /// IP tunnel packets longer than the tunnel's MTU, either way.
    IpDroppedTooLong,
    /// IP tunnel packets from a client from a source the relay did not give its tunnel, or ICMP errors about a packet
    /// not sent to that source.
    IpDroppedSource,
    /// IP tunnel packets from a client with an IPv4 source route or an IPv6 type 0 routing header.
    IpDroppedSourceRoute,
    /// IP tunnel packets from a client to a destination the relay or its policy refuses.
    IpDroppedRefused,
    /// IP tunnel packets from a client over the tunnel's packets a second.
    IpDroppedRate,
    /// IP tunnel packets toward a client dropped because the tunnel's queue was full.
    IpDroppedQueueFull,
    /// IP tunnel packets from the forwarder that were not a whole IPv4 or IPv6 packet.
    IpDroppedDownInvalid,
    /// IP tunnel packets from the forwarder to an address that is not their tunnel's.
    IpDroppedDownDestination,
    /// IP tunnel packets from the forwarder that answer no flow their tunnel sent.
    IpDroppedUnasked,
    /// UDP packets toward the client dropped because the session takes only answers and they are not one, as
    /// [`Session::takes_unasked_udp`](crate::Session::takes_unasked_udp) counts them.
    UdpDroppedUnasked,
    /// `IpOpen` requests answered with a tunnel.
    IpOpenGiven,
    /// `IpOpen` requests answered `UNSUPPORTED`.
    IpOpenUnsupported,
    /// `IpOpen` requests answered `REFUSED`.
    IpOpenRefused,
    /// `IpOpen` requests answered `CAPACITY`.
    IpOpenCapacity,
    /// `IpOpen` requests answered `AUTH_REQUIRED`.
    IpOpenAuthRequired,
    /// `IpOpen` requests answered `NO_STREAM`.
    IpOpenNoStream,
    /// `IpOpen` requests answered with any other code: `OTHER`, as for a forwarder under 1280 bytes, or a code a policy
    /// or a forwarder chose.
    IpOpenOther,
    /// Sessions that finished the hello exchange and ended as [`Ended::Closed`](crate::Ended::Closed) says.
    SessionsEndedClosed,
    /// Sessions that finished the hello exchange and ended as [`Ended::Lost`](crate::Ended::Lost) says.
    SessionsEndedLost,
    /// Sessions that finished the hello exchange and ended as [`Ended::Failed`](crate::Ended::Failed) says.
    SessionsEndedFailed,
    /// Sessions that finished the hello exchange and that the relay closed: it stopped, or the client broke the
    /// protocol.
    SessionsEndedRelay,
    /// Socket streams the relay gave up because the client gave the session no room for one more in time.
    StreamsGivenUpNoRoom,
    /// Socket streams the relay gave up because their first bytes were not written in time.
    StreamsGivenUpLate,
    /// Sockets the relay reset because it was short of
    /// [`Config::max_held_upload_bytes`](crate::Config::max_held_upload_bytes) and their session counted more than its
    /// share, on every carrier but the WebSocket mux.
    HeldUploadResets,
    /// Sockets reset for the same reason over the WebSocket mux.
    WsHeldUploadResets,
    /// WebSocket streams reset because their session's upload pool was full and they held the most of it.
    WsPoolResets,
    /// Streams a client opened that the protocol has no use for, which the relay stopped at once.
    ClientStreamsStopped,
    /// WebTransport sessions the relay closed with `HELD_UPLOAD` because they kept more window than their share of
    /// [`Config::max_held_upload_bytes`](crate::Config::max_held_upload_bytes) for about 3 seconds while it was short
    /// of it. They count in [`SessionsEndedRelay`](Counter::SessionsEndedRelay) too.
    HeldUploadCloses,
}

const COUNTERS: usize = Counter::HeldUploadCloses as usize + 1;

impl Counter {
    /// What counts an `IpOpen` refused with `code`.
    pub(crate) fn ip_open_refused(code: ErrorCode) -> Self {
        match code {
            ErrorCode::UNSUPPORTED => Self::IpOpenUnsupported,
            ErrorCode::REFUSED => Self::IpOpenRefused,
            ErrorCode::CAPACITY => Self::IpOpenCapacity,
            ErrorCode::AUTH_REQUIRED => Self::IpOpenAuthRequired,
            ErrorCode::NO_STREAM => Self::IpOpenNoStream,
            _ => Self::IpOpenOther,
        }
    }
}

/// A relay's counters, read one by one with [`get`](Self::get) or all at once with [`render`](Self::render), and the
/// client upload its sessions hold unread. Each relay has its own.
#[derive(Debug)]
pub struct Metrics {
    counters: [AtomicU64; COUNTERS],
    /// The sum of what the sessions count toward the relay's budget for held upload.
    held: AtomicU64,
    /// The sessions whose count is above zero.
    holding: AtomicU64,
    /// The sessions whose window waits for room in the budget.
    waiting: AtomicU64,
    /// The sessions whose count is above zero or whose window waits for room, which share the budget.
    sharing: AtomicU64,
}

// `Default` is derived for arrays of at most 32.
impl Default for Metrics {
    fn default() -> Self {
        let counters = std::array::from_fn(|_| AtomicU64::new(0));
        let none = || AtomicU64::new(0);
        Self { counters, held: none(), holding: none(), waiting: none(), sharing: none() }
    }
}

impl Metrics {
    /// Adds `amount` to `counter`.
    pub fn add(&self, counter: Counter, amount: u64) {
        self.counters[counter as usize].fetch_add(amount, Ordering::Relaxed);
    }

    /// Adds one to `counter`.
    pub fn count(&self, counter: Counter) {
        self.add(counter, 1);
    }

    /// What `counter` holds now.
    pub fn get(&self, counter: Counter) -> u64 {
        self.counters[counter as usize].load(Ordering::Relaxed)
    }

    /// The client upload, in bytes, the relay's sessions count toward
    /// [`Config::max_held_upload_bytes`](crate::Config::max_held_upload_bytes): for each WebTransport session the
    /// window it reserved above its first stream window, 4 MiB, for each WebSocket session what it holds, and for both
    /// the UDP packets it holds queued.
    pub fn held_upload_bytes(&self) -> u64 {
        self.held.load(Ordering::Relaxed)
    }

    /// The sessions whose count toward the budget is above zero.
    pub fn held_upload_sessions(&self) -> u64 {
        self.holding.load(Ordering::Relaxed)
    }

    /// The WebTransport sessions whose window waits for a raise that does not fit in what is left of the budget. They
    /// upload at the window they have, and the relay is short of its budget while any waits: above zero for long, the
    /// budget is small for the load.
    pub fn held_upload_waiting(&self) -> u64 {
        self.waiting.load(Ordering::Relaxed)
    }

    /// The sessions that share the budget: those that count anything or wait for room in it.
    pub(crate) fn held_upload_sharing(&self) -> u64 {
        self.sharing.load(Ordering::Relaxed)
    }

    /// Moves one session's count from `before` to `now`, and whether its window waits for room in the budget. With a
    /// `budget`, a rise happens only when the sum stays at or under it, and the answer says whether it happened.
    pub(crate) fn hold(&self, (before, waited): (u64, bool), (now, waits): (u64, bool), budget: Option<u64>) -> bool {
        if now > before {
            let mut held = self.held.load(Ordering::Relaxed);
            loop {
                let sum = held.saturating_add(now - before);
                if budget.is_some_and(|budget| sum > budget) {
                    return false;
                }
                match self.held.compare_exchange_weak(held, sum, Ordering::Relaxed, Ordering::Relaxed) {
                    Ok(_) => break,
                    Err(was) => held = was,
                }
            }
        } else {
            self.held.fetch_sub(before - now, Ordering::Relaxed);
        }
        let step = |counter: &AtomicU64, was: bool, is: bool| match (was, is) {
            (false, true) => counter.fetch_add(1, Ordering::Relaxed),
            (true, false) => counter.fetch_sub(1, Ordering::Relaxed),
            _ => 0,
        };
        step(&self.holding, before > 0, now > 0);
        step(&self.waiting, waited, waits);
        step(&self.sharing, before > 0 || waited, now > 0 || waits);
        true
    }

    /// Every counter in the Prometheus text format, with `sessions` as the gauge of open sessions, `forwarder_full` as
    /// the packets the forwarder dropped for a full channel ([`Forwarder::dropped`](crate::Forwarder::dropped)) and
    /// `no_tunnel` as those it dropped for an address of the relay's network that no tunnel holds
    /// ([`Forwarder::dropped_no_tunnel`](crate::Forwarder::dropped_no_tunnel)). The series keep the names an earlier
    /// relay served them under, and no label says anything about a client, an address or a destination.
    pub fn render(&self, sessions: usize, forwarder_full: u64, no_tunnel: u64) -> String {
        use Counter::*;
        let get = |counter| self.get(counter);
        let mut out = String::new();
        let mut family = |name: &str, kind: &str, help: &str, series: &[(&str, u64)]| {
            let _ = writeln!(out, "# HELP {name} {help}\n# TYPE {name} {kind}");
            for (labels, value) in series {
                let _ = writeln!(out, "{name}{labels} {value}");
            }
        };
        // A gauge despite its `_total` name, which dashboards already read.
        family("webvpn_active_connections_total", "gauge", "Currently open sessions.", &[("", sessions as u64)]);
        family(
            "webvpn_active_sockets",
            "gauge",
            "Currently open tunnelled sockets (TCP + UDP + listeners + IP tunnels).",
            // read one after the other, so a socket that opens and closes in between shows as closed only
            &[("", get(SocketsOpened).saturating_sub(get(SocketsClosed)))],
        );
        family(
            "webvpn_bandwidth_bytes_total",
            "counter",
            "Bytes tunnelled since start, by direction.",
            &[(r#"{direction="down"}"#, get(BytesDown)), (r#"{direction="up"}"#, get(BytesUp))],
        );
        family("webvpn_handshakes_total", "counter", "Sessions admitted since start.", &[("", get(Sessions))]);
        family(
            "webvpn_ws_sessions_total",
            "counter",
            "Sessions admitted over the WebSocket fallback since start.",
            &[("", get(WsSessions))],
        );
        family(
            "webvpn_udp_dropped_total",
            "counter",
            "UDP packets dropped by the relay, by reason.",
            &[
                (r#"{reason="send"}"#, get(UdpDroppedSend)),
                (r#"{reason="channel_full"}"#, get(UdpDroppedChannel)),
                (r#"{reason="serialize"}"#, get(UdpDroppedSerialize)),
                (r#"{reason="upload_budget"}"#, get(UdpUploadShed)),
                (r#"{reason="ws_ingress_full"}"#, get(WsUdpIngressDroppedFull)),
                (r#"{reason="ws_ingress_closed"}"#, get(WsUdpIngressDroppedClosed)),
                (r#"{reason="stream_write"}"#, get(UdpDeliverFailed)),
                (r#"{reason="os_send"}"#, get(UdpSendFailed)),
                (r#"{reason="id_mismatch"}"#, get(UdpUploadIdMismatch)),
                (r#"{reason="unasked"}"#, get(UdpDroppedUnasked)),
            ],
        );
        family(
            "webvpn_udp_delivered_bytes_total",
            "counter",
            "UDP payload bytes actually handed off (stream write or OS send completed), both directions.",
            &[("", get(UdpBytesDelivered))],
        );
        family(
            "webvpn_control_dropped_total",
            "counter",
            "Non-terminal control requests shed on a full per-socket queue.",
            &[("", get(ControlDroppedFull))],
        );
        family(
            "webvpn_credentials_accepted_total",
            "counter",
            "Credentials accepted for an open session since start.",
            &[("", get(AuthAccepted))],
        );
        family(
            "webvpn_credentials_refused_total",
            "counter",
            "Credentials the policy refused since start.",
            &[("", get(AuthRefused))],
        );
        family(
            "webvpn_credentials_cleared_total",
            "counter",
            "Sessions that gave their credential up since start.",
            &[("", get(AuthCleared))],
        );
        family(
            "webvpn_tcp_resets_total",
            "counter",
            "Tunnelled TCP sockets reset at client request since start.",
            &[("", get(TcpResets))],
        );
        family(
            "webvpn_udp_disconnects_total",
            "counter",
            "Tunnelled UDP socket associations dissolved at client request since start.",
            &[("", get(UdpDisconnects))],
        );
        family(
            "webvpn_dns_lookups_total",
            "counter",
            "DNS lookups made for clients since start, by outcome.",
            &[
                (r#"{outcome="answered"}"#, get(DnsAnswered)),
                (r#"{outcome="failed"}"#, get(DnsFailed)),
                (r#"{outcome="refused"}"#, get(DnsRefused)),
            ],
        );
        family(
            "webvpn_inbound_connections_total",
            "counter",
            "Connections clients' listeners accepted since start, by stage: announced ones reached the client.",
            &[(r#"{stage="accepted"}"#, get(InboundAccepted)), (r#"{stage="announced"}"#, get(InboundAnnounced))],
        );
        family(
            "webvpn_inbound_bytes_total",
            "counter",
            "Bytes the peers of accepted connections sent toward the client since start.",
            &[("", get(InboundBytes))],
        );
        family(
            "webvpn_ip_packets_total",
            "counter",
            "IP tunnel packets carried since start, by direction.",
            &[(r#"{direction="down"}"#, get(IpPacketsDown)), (r#"{direction="up"}"#, get(IpPacketsUp))],
        );
        family(
            "webvpn_ip_dropped_total",
            "counter",
            "IP tunnel packets dropped by the relay since start, by reason.",
            &[
                (r#"{reason="not_ip"}"#, get(IpDroppedNotIp)),
                (r#"{reason="header"}"#, get(IpDroppedHeader)),
                (r#"{reason="length"}"#, get(IpDroppedLength)),
                (r#"{reason="too_long"}"#, get(IpDroppedTooLong)),
                (r#"{reason="source"}"#, get(IpDroppedSource)),
                (r#"{reason="source_route"}"#, get(IpDroppedSourceRoute)),
                (r#"{reason="refused"}"#, get(IpDroppedRefused)),
                (r#"{reason="rate"}"#, get(IpDroppedRate)),
                (r#"{reason="queue_full"}"#, get(IpDroppedQueueFull)),
                (r#"{reason="forwarder_full"}"#, forwarder_full),
                (r#"{reason="no_tunnel"}"#, no_tunnel),
                (r#"{reason="down_invalid"}"#, get(IpDroppedDownInvalid)),
                (r#"{reason="down_destination"}"#, get(IpDroppedDownDestination)),
                (r#"{reason="unasked"}"#, get(IpDroppedUnasked)),
            ],
        );
        family(
            "webvpn_ip_open_requests_total",
            "counter",
            "IP tunnel requests answered since start, by outcome: a tunnel given, or the code that refused it.",
            &[
                (r#"{outcome="given"}"#, get(IpOpenGiven)),
                (r#"{outcome="unsupported"}"#, get(IpOpenUnsupported)),
                (r#"{outcome="refused"}"#, get(IpOpenRefused)),
                (r#"{outcome="capacity"}"#, get(IpOpenCapacity)),
                (r#"{outcome="auth_required"}"#, get(IpOpenAuthRequired)),
                (r#"{outcome="no_stream"}"#, get(IpOpenNoStream)),
                (r#"{outcome="other"}"#, get(IpOpenOther)),
            ],
        );
        family(
            "webvpn_drain_cap_closed_sessions_total",
            "counter",
            "Sessions still open when the stop's grace passed, closed with the restarting reason.",
            &[("", get(DrainCapCloses))],
        );
        family(
            "webvpn_session_ends_total",
            "counter",
            "Sessions admitted since start that ended, by reason: the client closed it, its connection ended with no \
             close, the client's side closed the connection with an error, or the relay closed it.",
            &[
                (r#"{reason="client_closed"}"#, get(SessionsEndedClosed)),
                (r#"{reason="lost"}"#, get(SessionsEndedLost)),
                (r#"{reason="peer_error"}"#, get(SessionsEndedFailed)),
                (r#"{reason="relay_closed"}"#, get(SessionsEndedRelay)),
            ],
        );
        family(
            "webvpn_stream_opens_given_up_total",
            "counter",
            "Socket streams the relay gave up opening since start, by stage: no room for one more stream in time, or \
             its first bytes not written in time.",
            &[(r#"{stage="credit"}"#, get(StreamsGivenUpNoRoom)), (r#"{stage="header"}"#, get(StreamsGivenUpLate))],
        );
        family(
            "webvpn_held_upload_bytes",
            "gauge",
            "Client upload the relay may hold unread, as it counts it toward its budget: for each WebTransport session \
             the window reserved above its first 4 MiB, which falls as the session's backlog drains, for each \
             WebSocket session what it holds, and the UDP packets queued.",
            &[("", self.held_upload_bytes())],
        );
        family(
            "webvpn_held_upload_sessions",
            "gauge",
            "Sessions whose count toward the budget for held upload is above zero.",
            &[("", self.held_upload_sessions())],
        );
        family(
            "webvpn_held_upload_waiting_sessions",
            "gauge",
            "WebTransport sessions whose window waits for a raise that the budget for held upload has no room for.",
            &[("", self.held_upload_waiting())],
        );
        family(
            "webvpn_held_upload_resets_total",
            "counter",
            "Sockets reset since start because the relay was short of its budget for held upload and their session \
             counted more than its share, by carrier.",
            &[
                (r#"{carrier="webtransport"}"#, get(HeldUploadResets)),
                (r#"{carrier="websocket"}"#, get(WsHeldUploadResets)),
            ],
        );
        family(
            "webvpn_held_upload_closed_sessions_total",
            "counter",
            "WebTransport sessions closed since start with HELD_UPLOAD because they kept more window than their share \
             of the budget for held upload for about 3 seconds while the relay was short of it.",
            &[("", get(HeldUploadCloses))],
        );
        family(
            "webvpn_ws_pool_resets_total",
            "counter",
            "WebSocket streams reset since start because their session's upload pool was full and they held the most.",
            &[("", get(WsPoolResets))],
        );
        family(
            "webvpn_client_streams_stopped_total",
            "counter",
            "Streams clients opened that the protocol has no use for, stopped since start.",
            &[("", get(ClientStreamsStopped))],
        );
        out
    }
}
