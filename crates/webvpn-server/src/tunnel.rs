//! An IP tunnel: the end a forwarder gave a client, and the pumps between it and the tunnel's stream.

use std::collections::VecDeque;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::ops::RangeInclusive;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use anyhow::{bail, Result};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, Notify, OwnedSemaphorePermit, Semaphore};
use tokio::time::{timeout, Instant};
use webvpn_proto::{ip, ClientPacket, ErrorCode, RelayPacket};

use crate::batch::{pace, Busy, BATCH_PACKETS, BUSY_PAUSE};
use crate::flow::{Flows, MAX_FLOWS};
use crate::held::Watched;
use crate::metrics::{Counter, Metrics};
use crate::pace::Turns;
use crate::packet;
use crate::policy::{Direction, Proto, Refusal, Session};
use crate::relay::Shared;
use crate::session::SessionHandle;
use crate::tcp::{DRAIN_FIRST_QUIET, DRAIN_QUIET};
use crate::transport::{open_ip_bi_with_prefix, SendHalf, Transport};

/// Where a relay's IP tunnels send their packets and where the packets for them come from, such as a TUN device. A
/// relay has one, in [`Config::forwarder`](crate::Config::forwarder), and offers tunnels only with one.
///
/// The relay does every check and all the accounting: a packet reaches [`send`](Self::send) only once its frame,
/// its header, its source and its destination passed, and the policy metered it.
pub trait Forwarder: Send + Sync + 'static {
    /// The largest packet a tunnel carries, its `mtu`, which the client is told. At least 1280: a forwarder under it
    /// has its tunnels refused.
    fn mtu(&self) -> u16;

    /// Gives a new tunnel its end. Called once the policy gave the tunnel its permit; a refusal, `CAPACITY` when no
    /// address is free for example, reaches the client under the request's id.
    fn attach(&self) -> Result<TunnelEnd, Refusal>;

    /// One whole packet from a tunnel toward its destination. It is called on the async runtime and must return at
    /// once, never waiting: a forwarder that cannot take the packet now drops it, as a link does.
    ///
    /// With an IPv4 address in [`Config::own_addresses`](crate::Config::own_addresses), the packet may be to that
    /// address: a tunnel's TCP or UDP packet to a port of [`public_ports`](Self::public_ports) or of
    /// [`Config::other_public_ports`](crate::Config::other_public_ports), or its answer to what reached it from that
    /// address through one of its own public ports. The forwarder's network turns each around, into the tunnel that
    /// holds the port, arriving from that address and never from the sender's tunnel address, or back toward the
    /// connection of the host that it answers. It hands none of them to another socket of the host, and a forwarder
    /// whose network cannot do so drops them.
    fn send(&self, packet: &[u8]);

    /// The ports the forwarder's network sends to tunnels, from the first to the last, when it gives tunnels public
    /// ports. The relay binds no socket of its own there: what anyone sends to such a port reaches a tunnel. A tunnel
    /// with public ports sends IPv4 TCP and UDP from none of them but its own: the relay drops its packet from another.
    /// So the range ends under 49152: a client's stack takes the ports of its own connections from 49152 to 65535, and
    /// is told only its own public ports.
    ///
    /// The relay reads it once, in [`Relay::new`](crate::Relay::new), so a later change is not seen. With an IPv4
    /// address in [`Config::own_addresses`](crate::Config::own_addresses), the relay opens a client's TCP connection
    /// to that address on one of these ports from the host, which the forwarder's network takes to the tunnel that
    /// holds the port, as it does a tunnel's packet there (see [`send`](Self::send)).
    fn public_ports(&self) -> Option<RangeInclusive<u16>> {
        None
    }

    /// The packets toward tunnels it dropped since it was made because a tunnel's channel had no room for them, which
    /// the relay serves as `webvpn_ip_dropped_total{reason="forwarder_full"}`. 0 for a forwarder that does not count
    /// them.
    fn dropped(&self) -> u64 {
        0
    }

    /// The packets its network handed it since it was made for an address of that network that no tunnel holds,
    /// which it dropped, such as those the peers of a tunnel that ended still send to its public ports. The relay
    /// serves them as `webvpn_ip_dropped_total{reason="no_tunnel"}`. 0 for a forwarder that does not count them.
    fn dropped_no_tunnel(&self) -> u64 {
        0
    }
}

/// The source ports the host gives a tunnel's TCP and UDP connections that do not leave from one of the tunnel's
/// public ports, above the host's local port range (32768 to 60999 by default). The host keeps a free source port
/// without looking at its sockets, so a tunnel that writes first to a peer from a port a socket of the host holds would
/// take that peer's packets to it: the relay binds no client's socket here while the host has tunnels.
pub(crate) const TRANSLATED_PORTS: RangeInclusive<u16> = 61000..=65535;

/// Refuses to bind a UDP socket or a listener on one of the ports the host sends to IP tunnels, the forwarder's public
/// ports and those of the host's other relays, and on a port of [`TRANSLATED_PORTS`] on a relay with a forwarder or
/// told of other relays' public ports. Port 0 always passes.
pub(crate) fn check_bind(relay: &Shared, local: SocketAddr) -> Result<(), Refusal> {
    let tunnels = relay.config.forwarder.is_some() || !relay.config.other_public_ports.is_empty();
    if relay.hairpin.is_public(local.port()) || (tunnels && TRANSLATED_PORTS.contains(&local.port())) {
        return Err(Refusal::new(ErrorCode::ADDRESS_IN_USE, "the port is one of the relay's IP tunnels'"));
    }
    Ok(())
}

/// One tunnel's end, as a [`Forwarder`] attached it.
///
/// The relay holds it while the tunnel is open and drops it when the tunnel ends, however it ends, which closes
/// `packets`: the forwarder takes the addresses back once its sender reads as closed (`Sender::is_closed`, or
/// `Sender::closed` resolving). A forwarder that drops the sender ends the tunnel, and the client is told `Closed`.
#[derive(Debug)]
pub struct TunnelEnd {
    /// The client's IPv4 address, for a tunnel that carries IPv4.
    pub ipv4: Option<Ipv4Addr>,
    /// The client's IPv6 address, for a tunnel that carries IPv6. At least one of the two is set.
    pub ipv6: Option<Ipv6Addr>,
    /// The tunnel's public ports, `ports` of them from `first_port` on, or `ports` 0 for none: a TCP or UDP packet that
    /// reaches the relay's public address on one of them reaches the tunnel's IPv4 address on the same port, as the
    /// forwarder's network maps it. The relay gives them to the client only with an IPv4 address in
    /// [`Config::own_addresses`](crate::Config::own_addresses), which it names as the public one, and only when the
    /// policy lets the session bind every one of them, in TCP and in UDP ([`Session::check_bind`]). Otherwise the
    /// tunnel has none.
    pub first_port: u16,
    pub ports: u16,
    /// The packets that arrive for those addresses, each one whole packet of at most the `mtu`. The forwarder sends
    /// with `try_send` and drops a packet the channel has no room for, so a slow client never holds it, and counts it
    /// in [`Forwarder::dropped`]. The channel holds [`FORWARDER_CHANNEL`] packets.
    pub packets: mpsc::Receiver<Vec<u8>>,
}

/// The bytes of packets one tunnel holds toward its client, beyond what its stream holds: the packets that wait and
/// those of the write its stream has not taken yet. Short, as a link's queue is, so that what flows through the
/// tunnel learns of a slow client from loss within a few dozen milliseconds: 43 packets of 1500 bytes, 52 ms at
/// 10 Mbit/s.
const QUEUE_BYTES: usize = 64 * 1024;
/// The most framed bytes a tunnel's download writes to the stream at once: a packet that would pass it goes in the
/// next write, and a packet larger than that alone. It is what one DATA frame of the WebSocket mux carries, so a
/// write is one frame there. The packets of a write keep their places in the queue until the stream took it, so a
/// write that waits on a slow client is a quarter of what the queue holds at the most, or one packet.
const BATCH_BYTES: usize = 16 * 1024;
const FRAME_HEAD_BYTES: usize = 2;

/// The packets a forwarder's channel for one tunnel holds, as [`TunnelEnd::packets`] asks. Bursts reach it faster
/// than the tunnel's task takes them, one a turn: the browser hands the page the tunnel's stream up to 256 KiB at a
/// time, the page's stack answers with that many acknowledgements at once, and servers answer those with bursts of
/// several hundred packets. At 256 the channel lost 100 to 340 packets in each 4 s measure of 2 to 8 downloads over
/// WebTransport, and the connections' windows stayed at about 500 KB together (measured 2026-11-28); this holds 8
/// windows of 512 KiB. A waiting packet is its own allocation, so the memory follows what waits.
pub const FORWARDER_CHANNEL: usize = 4096;

/// Runs a tunnel a client asked for. `requests` yields its `IpOpen` first. A code from `ending` ends it as when the
/// forwarder ends it, told with that code.
pub(crate) async fn open<T: Transport, S: Session>(
    session: Arc<SessionHandle<T, S>>,
    socket: u32,
    mut requests: mpsc::Receiver<ClientPacket>,
    ending: mpsc::Receiver<ErrorCode>,
) -> Result<()> {
    let Some(ClientPacket::IpOpen { id }) = requests.recv().await else {
        bail!("a tunnel's first request is not its open");
    };
    let Some(forwarder) = session.relay.config.forwarder.clone() else {
        bail!("a tunnel opened on a relay with no forwarder");
    };
    let mtu = forwarder.mtu();
    let attached = if mtu < ip::MIN_MTU {
        Err(Refusal::new(ErrorCode::OTHER, "the relay's forwarder carries packets under 1280 bytes"))
    } else {
        forwarder.attach()
    };
    let mut end = match attached {
        Ok(end) => end,
        Err(refusal) => {
            let code = refusal.code.0;
            session.relay.metrics.count(Counter::ip_open_refused(refusal.code));
            session.refuse_opening(socket, id, refusal).await;
            bail!("the tunnel was not attached: code {code}");
        }
    };
    let streams = match open_ip_bi_with_prefix(&session, socket).await {
        Ok((send, recv)) => (send, session.uploads.watch(recv)),
        Err(failure) => {
            // the addresses go back before the client is told, as after a close
            drop(end);
            session.relay.metrics.count(Counter::IpOpenNoStream);
            let refusal = Refusal::new(ErrorCode::NO_STREAM, "the tunnel's stream could not be opened in time");
            session.refuse_opening(socket, id, refusal).await;
            return Err(failure);
        }
    };
    let public_ipv4 = public_address(&session, &end);
    if public_ipv4.is_none() {
        (end.first_port, end.ports) = (0, 0);
    }
    let opened = RelayPacket::IpTunnel {
        id,
        socket,
        mtu,
        ipv4: end.ipv4,
        ipv6: end.ipv6,
        public_ipv4,
        public_ipv6: None,
        first_port: end.first_port,
        ports: end.ports,
    };
    session.relay.metrics.count(Counter::IpOpenGiven);
    // The session may reset the tunnel to hold less of the relay's budget while its answer waits on a client that
    // reads nothing on its control stream: its stream is then dropped before the client is told anything more.
    let (shed, mut owed) = (streams.1.shed(), VecDeque::from([opened]));
    let shed_early = tokio::select! {
        () = session.tell(&mut owed) => false,
        () = shed.cancelled() => true,
    };
    if shed_early {
        session.relay.metrics.count(Counter::HeldUploadResets);
        drop((streams, end));
        owed.push_back(RelayPacket::Closed { socket, code: ErrorCode::CAPACITY });
        session.tell_last(socket, owed).await;
        session.answer_left(&mut requests).await;
        return Ok(());
    }
    run(&session, &*forwarder, socket, usize::from(mtu), (requests, ending), end, streams).await;
    Ok(())
}

/// The relay's public IPv4 address, when the tunnel has public ports, the relay has such an address and the policy
/// lets the session bind each of the ports there, in TCP and in UDP.
fn public_address<T: Transport, S: Session>(session: &SessionHandle<T, S>, end: &TunnelEnd) -> Option<Ipv4Addr> {
    if end.ports == 0 || end.ipv4.is_none() {
        return None;
    }
    let public = session.relay.hairpin.own_addresses().into_iter().find_map(|address| match address {
        IpAddr::V4(address) => Some(address),
        IpAddr::V6(_) => None,
    })?;
    let mut ports = (0..end.ports).map(|offset| end.first_port.wrapping_add(offset));
    let bound = ports.all(|port| {
        let local = SocketAddr::from((public, port));
        [Proto::Tcp, Proto::Udp].into_iter().all(|proto| session.policy.check_bind(proto, local).is_ok())
    });
    bound.then_some(public)
}

/// Moves packets both ways until the client closes the tunnel, its stream ends, or the forwarder or the session ends
/// it.
async fn run<T: Transport, S: Session>(
    session: &SessionHandle<T, S>,
    forwarder: &dyn Forwarder,
    socket: u32,
    mtu: usize,
    (mut requests, mut ending): (mpsc::Receiver<ClientPacket>, mpsc::Receiver<ErrorCode>),
    mut end: TunnelEnd,
    (mut send, mut recv): (T::Send, Watched<T::Recv>),
) {
    let (metrics, shed) = (&session.relay.metrics, recv.shed());
    let (ipv4, ipv6) = (end.ipv4, end.ipv6);
    let budget = Arc::new(Semaphore::new(QUEUE_BYTES));
    let (queue, queued) = mpsc::unbounded_channel();
    let queued_packets = AtomicUsize::new(0);
    let flush = Notify::new();
    let flows = Mutex::new(Flows::new(MAX_FLOWS, end.first_port, end.ports));
    // A tunnel with public ports sends TCP and UDP from no other tunnel's, of this relay or another on the host: the
    // forwarder's network keeps a free source port toward a peer, so the peer's packets to that port would reach this
    // tunnel and not the one that holds it. Public ports reach IPv4 addresses only.
    let (hairpin, has_ports) = (&session.relay.hairpin, end.ports > 0);
    let own_ports = end.first_port..=end.first_port.saturating_add(end.ports.saturating_sub(1));
    let foreign_port = |proto: Proto, header: &packet::Header| {
        if !has_ports || !matches!(proto, Proto::Tcp | Proto::Udp) || !header.source.is_ipv4() {
            return false;
        }
        // `packet::check` passes a TCP or UDP packet only with its ports, the source port first
        let port = u16::from_be_bytes([header.upper[0], header.upper[1]]);
        hairpin.is_public(port) && !own_ports.contains(&port)
    };

    let mut from_forwarder = Box::pin(async {
        while let Some(packet) = end.packets.recv().await {
            if packet.len() > mtu {
                metrics.count(Counter::IpDroppedTooLong);
                continue;
            }
            if let Err(dropped) = flows.lock().unwrap().admit(&packet, ipv4, ipv6, Instant::now()) {
                metrics.count(dropped);
                continue;
            }
            // an empty packet still takes a place, so the queue's bytes bound its packets too
            let charge = packet.len().max(1) as u32;
            let should_yield = match budget.clone().try_acquire_many_owned(charge) {
                Ok(reservation) => {
                    let count = queued_packets.fetch_add(1, Ordering::AcqRel) + 1;
                    if queue.send((packet, reservation)).is_ok() {
                        let needs_flush = queue_needs_flush(count, budget.available_permits(), mtu);
                        if needs_flush {
                            flush.notify_waiters();
                        }
                        count == 1 || needs_flush
                    } else {
                        queued_packets.fetch_sub(1, Ordering::AcqRel);
                        false
                    }
                }
                Err(_) => {
                    metrics.count(Counter::IpDroppedQueueFull);
                    true
                }
            };
            // Yield only when the writer may be parked on packet 1, when a burst hit the flush threshold, or on a
            // drop so quiet single-packet latency and burst fairness hold without yielding on every packet inside a
            // busy pause.
            if should_yield {
                tokio::task::yield_now().await;
            }
        }
    });

    let turns = Turns::default();
    let mut writer = Box::pin(write_downloads(
        (&mut send, &*session.transport),
        |bytes| session.send_down(socket, bytes, &turns),
        metrics,
        (&budget, mtu),
        &queued_packets,
        &flush,
        queued,
    ));

    let mut from_client = Box::pin(async {
        let mut rate = session.relay.config.max_tunnel_packets_per_second.map(PacketRate::new);
        let mut buf = vec![0; mtu];
        loop {
            let Ok(length) = recv.read_u16().await else { return };
            let length = usize::from(length);
            if length > mtu {
                metrics.count(Counter::IpDroppedTooLong);
                let skipped = tokio::io::copy(&mut (&mut recv).take(length as u64), &mut tokio::io::sink()).await;
                if skipped.ok() != Some(length as u64) {
                    return;
                }
                continue;
            }
            let packet = &mut buf[..length];
            if recv.read_exact(packet).await.is_err() {
                return;
            }
            if rate.as_mut().is_some_and(|rate| !rate.take()) {
                metrics.count(Counter::IpDroppedRate);
                continue;
            }
            let ((proto, target), header) = match packet::check(packet, ipv4, ipv6) {
                Ok(checked) => checked,
                Err(dropped) => {
                    metrics.count(dropped);
                    continue;
                }
            };
            // The relay's own addresses are never asked about (see `Session::check_egress`). A tunnel reaches no socket
            // bound on them: only a TCP or UDP packet to an own IPv4 address on one of the host's public ports goes to
            // the host, which sends it on to the tunnel that holds the port, and one that answers what reached this
            // tunnel that way. A fragment after the first holds no port, so it does not go. An answer is judged against
            // this tunnel's own flows, which the tunnel can seed itself by writing to its own public port at the own
            // address: so for a port that is not public, it is the host's input chain, which takes nothing new from a
            // device, that keeps a tunnel from the host's programs.
            let refused = foreign_port(proto, &header)
                || if hairpin.is_own(target.ip()) {
                    !(target.is_ipv4()
                        && matches!(proto, Proto::Tcp | Proto::Udp)
                        && (hairpin.is_public(target.port())
                            || flows.lock().unwrap().answers_inbound(&header, Instant::now())))
                } else {
                    session.policy.check_egress(proto, target).is_err()
                };
            if refused {
                metrics.count(Counter::IpDroppedRefused);
                continue;
            }
            metrics.add(Counter::BytesUp, length as u64);
            session.policy.relayed(Direction::Up, length).await;
            flows.lock().unwrap().sent(&header, Instant::now());
            forwarder.send(packet);
            metrics.count(Counter::IpPacketsUp);
        }
    });

    let mut closing = None;
    // the code the client is told the tunnel ended with when it ends without the client asking
    let ended_alone = loop {
        tokio::select! {
            request = requests.recv() => match request {
                Some(ClientPacket::IpClose { id, .. }) => {
                    closing = Some(id);
                    break None;
                }
                // the session hands a tunnel only the requests of its kind
                Some(_) => {}
                None => break None,
            },
            Some(code) = ending.recv() => break Some(code),
            // the session holds more than its share of the relay's budget
            () = shed.cancelled() => {
                metrics.count(Counter::HeldUploadResets);
                break Some(ErrorCode::CAPACITY);
            }
            () = &mut from_forwarder => break Some(ErrorCode::OTHER),
            () = &mut writer => break Some(ErrorCode::OTHER),
            () = &mut from_client => break Some(ErrorCode::OTHER),
        }
    };

    drop((from_forwarder, writer));
    if closing.is_some() {
        // What the client sent ahead of its close goes out first: the page's stack writes the resets of its connections
        // into the stream just before it asks, and the request, on another stream, may overtake them. Bounded by time,
        // not by what the stream holds now, which over QUIC need not be all the client sent before the request: the
        // first wait of a TCP socket's drain, for bytes that trail a close by up to two round trips. The client
        // finishes its stream right after the request, which ends the wait at once. Before the reset of the relay's
        // side, after which Firefox stops the stream's upload (see the drain in tcp.rs).
        let _ = timeout((DRAIN_FIRST_QUIET + 2 * session.transport.rtt()).min(DRAIN_QUIET), &mut from_client).await;
        send.abandon();
    }
    drop(from_client);
    // The addresses go back before the client is answered, so a tunnel it opens next may be given them.
    drop(end);
    drop((send, recv));
    session.release(socket);
    if let Some(id) = closing {
        session.reply(RelayPacket::Ok { id }).await;
    }
    if let Some(code) = ended_alone {
        session.reply(RelayPacket::Closed { socket, code }).await;
    }
    session.answer_left(&mut requests).await;
}

/// Wakes a busy tunnel's pause before the short queue fills and drops a burst: at a wake's worth of packets, at half
/// the queue, and once the queue has no room left for a packet of the tunnel's `mtu`, which comes first on a tunnel
/// whose mtu is over half the queue. At the largest mtu, 65,535, that is every packet, so such a tunnel writes each
/// packet alone, as it did before its packets were written together. A TUN device has 1500.
fn queue_needs_flush(queued_packets: usize, available_permits: usize, mtu: usize) -> bool {
    queued_packets >= BATCH_PACKETS || available_permits <= QUEUE_BYTES / 2 || available_permits < mtu
}

/// Writes a tunnel's queued packets to its stream, each once `may_send` let its bytes go. `budget` is the queue's room,
/// with the tunnel's mtu.
async fn write_downloads<W: SendHalf, T: Transport, F: Future<Output = ()>>(
    (to_client, transport): (&mut W, &T),
    may_send: impl Fn(usize) -> F,
    metrics: &Metrics,
    (budget, mtu): (&Arc<Semaphore>, usize),
    queued_packets: &AtomicUsize,
    flush: &Notify,
    mut queued: mpsc::UnboundedReceiver<(Vec<u8>, OwnedSemaphorePermit)>,
) {
    let mut batch = Batch::default();
    let mut busy = Busy::new(Instant::now());
    loop {
        // Release retained batch capacity before parking idle: busy tunnels that went quiet and tunnels that stopped
        // on BATCH_PACKETS probe once without waiting and free on Empty.
        let mut next = if batch.has_capacity() {
            tokio::task::coop::consume_budget().await;
            match queued.try_recv() {
                Ok(item) => {
                    queued_packets.fetch_sub(1, Ordering::AcqRel);
                    Some(item)
                }
                Err(mpsc::error::TryRecvError::Empty) => {
                    batch.free();
                    None
                }
                Err(mpsc::error::TryRecvError::Disconnected) => return,
            }
        } else {
            None
        };
        if next.is_none() {
            let Some(item) = queued.recv().await else { return };
            queued_packets.fetch_sub(1, Ordering::AcqRel);
            next = Some(item);
        }
        let (mut taken, mut emptied, mut closed) = (0, false, false);
        while let Some((packet, reservation)) = next.take() {
            taken += 1;
            if !batch.fits(packet.len()) && !batch.write(to_client, transport, false, metrics).await {
                return;
            }
            // Counted and metered as it leaves the queue, so a packet the full queue drops is neither. While a
            // policy that paces waits here, any earlier frames flush first and this packet keeps its place in the
            // queue, so the queue fills and drops the newest, and the forwarder's channel stays empty.
            metrics.add(Counter::BytesDown, packet.len() as u64);
            let paced = may_send(packet.len());
            if !pace(paced, batch.write(to_client, transport, false, metrics)).await {
                return;
            }
            batch.add(&packet, reservation);
            if taken == BATCH_PACKETS {
                break;
            }
            tokio::task::coop::consume_budget().await;
            match queued.try_recv() {
                Ok(item) => {
                    queued_packets.fetch_sub(1, Ordering::AcqRel);
                    next = Some(item);
                }
                Err(mpsc::error::TryRecvError::Empty) => emptied = true,
                Err(mpsc::error::TryRecvError::Disconnected) => closed = true,
            }
        }
        if !batch.write(to_client, transport, emptied, metrics).await || closed {
            return;
        }
        let is_busy = busy.read(taken, Instant::now());
        let now_empty = queued_packets.load(Ordering::Acquire) == 0;
        if !is_busy && now_empty {
            batch.free();
        }
        if is_busy && (emptied || now_empty) {
            let wake = flush.notified();
            tokio::pin!(wake);
            wake.as_mut().enable();
            if !queue_needs_flush(queued_packets.load(Ordering::Acquire), budget.available_permits(), mtu) {
                tokio::select! {
                    biased;
                    () = wake => {}
                    () = tokio::time::sleep(BUSY_PAUSE) => {}
                }
            }
        }
    }
}

/// Packets framed for a tunnel's stream, which go to it in one write.
#[derive(Default)]
struct Batch {
    frames: Vec<u8>,
    /// The places in the queue of the packets held, as one.
    reservation: Option<OwnedSemaphorePermit>,
    packets: u64,
}

impl Batch {
    fn has_capacity(&self) -> bool {
        self.frames.capacity() > 0
    }

    /// Whether a packet of `packet_len` bytes goes in with the frames held. Any packet goes into an empty batch.
    fn fits(&self, packet_len: usize) -> bool {
        self.frames.is_empty() || self.frames.len() + FRAME_HEAD_BYTES + packet_len <= BATCH_BYTES
    }

    fn add(&mut self, packet: &[u8], reservation: OwnedSemaphorePermit) {
        // Room is taken exactly, for one frame in an empty batch and up to the bound once a second one joins it. Left
        // to grow by itself the buffer doubles, past the bound when it was kept from a frame of over half the bound.
        let room = match self.frames.is_empty() {
            true => FRAME_HEAD_BYTES + packet.len(),
            false => BATCH_BYTES.saturating_sub(self.frames.len()),
        };
        self.frames.reserve_exact(room);
        ip::encode(packet, &mut self.frames);
        match &mut self.reservation {
            Some(held) => held.merge(reservation),
            None => self.reservation = Some(reservation),
        }
        self.packets += 1;
    }

    /// Writes the frames held, if any, `ahead` of the session's downloads or in turn, and says whether the stream took
    /// them. The packets give their places in the queue back once the write ended and not before, as a packet did when
    /// each was a write of its own: the queue and the write that waits on the client never hold more than `QUEUE_BYTES`
    /// together.
    async fn write<W: SendHalf>(
        &mut self,
        stream: &mut W,
        transport: &impl Transport,
        ahead: bool,
        metrics: &Metrics,
    ) -> bool {
        if self.frames.is_empty() {
            return true;
        }
        let ahead = ahead.then_some(self.frames.len());
        let written = transport.write(ahead, stream.write_all(&self.frames)).await;
        self.reservation = None;
        if written.is_ok() {
            metrics.add(Counter::IpPacketsDown, self.packets);
        }
        if self.frames.capacity() > BATCH_BYTES {
            self.frames = Vec::new();
        } else {
            self.frames.clear();
        }
        self.packets = 0;
        written.is_ok()
    }

    /// Gives back the memory of the frames, as a tunnel that is not busy does after each write.
    fn free(&mut self) {
        self.frames = Vec::new();
    }
}

/// A ceiling on the packets one tunnel takes from its client, as a bucket of a second's worth that refills as time
/// passes. A packet costs the relay a check and a send whatever its size, so a stream of tiny ones, cheap in bytes,
/// is bounded here.
struct PacketRate {
    per_second: f64,
    tokens: f64,
    at: Instant,
}

impl PacketRate {
    fn new(per_second: u32) -> Self {
        let per_second = f64::from(per_second);
        Self { per_second, tokens: per_second, at: Instant::now() }
    }

    /// Whether one more packet passes now.
    fn take(&mut self) -> bool {
        let now = Instant::now();
        self.tokens = (self.tokens + (now - self.at).as_secs_f64() * self.per_second).min(self.per_second);
        self.at = now;
        if self.tokens < 1.0 {
            return false;
        }
        self.tokens -= 1.0;
        true
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, SocketAddr};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Mutex;
    use std::time::Duration;

    use tokio::io::{AsyncRead, DuplexStream};
    use tokio::task::JoinHandle;
    use tokio::time::timeout;
    use webvpn_proto::{features, Hello};

    use super::*;
    use crate::packet::tests::{ports, ports_back, v4, v6, CLIENT_V4, CLIENT_V6};
    use crate::policy::{Auth, Proto, Slot, SocketKind};
    use crate::relay::{Config, Shared};
    use crate::session::{run, Setup, UdpCarrier};
    use crate::testing::{self, Client, Control, Opened, TestForwarder, PUBLIC_PORTS, WAIT};

    const MTU: u16 = 1400;
    const SITE: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 9);
    const REFUSED: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 66);
    const OWN: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 7);
    const UDP: u8 = 17;
    const TCP: u8 = 6;
    const ICMP: u8 = 1;
    const ROUTER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 254);
    /// The one port the test's policy refuses to bind, in UDP only.
    const REFUSED_PORT: u16 = PUBLIC_PORTS + 5;

    /// A policy that refuses one destination, notes what it is asked and the bytes it meters each way, accepts the
    /// credential `ok`, and holds a permit for each open socket.
    #[derive(Clone, Default)]
    struct Metered {
        held: Arc<AtomicUsize>,
        kinds: Arc<Mutex<Vec<SocketKind>>>,
        asked: Arc<Mutex<Vec<(Proto, SocketAddr)>>>,
        up: Arc<AtomicUsize>,
        down: Arc<AtomicUsize>,
        /// When set, how long it holds each packet toward the client before letting it move, as a policy that paces.
        pace_down: Arc<Mutex<Option<Duration>>>,
        /// When set, each downward `relayed` call blocks on this semaphore instead of a sleep.
        pace_down_gate: Arc<Mutex<Option<Arc<Semaphore>>>>,
        /// When set, a downward call waits on its gate under this turn, which it keeps until it returns, as a policy
        /// whose sessions pace on one budget in turn.
        pace_down_turn: Arc<Mutex<Option<Arc<tokio::sync::Mutex<()>>>>>,
        /// The same for each packet from the client.
        pace_up: Arc<Mutex<Option<Duration>>>,
        /// When set, it keeps no tunnel once the session gave its identity up.
        gives_up: Arc<AtomicBool>,
        /// When set, it refuses every socket.
        refuses: Arc<AtomicBool>,
    }

    impl Metered {
        fn held(&self) -> usize {
            self.held.load(Ordering::SeqCst)
        }

        fn metered(&self) -> [usize; 2] {
            [self.up.load(Ordering::SeqCst), self.down.load(Ordering::SeqCst)]
        }
    }

    impl Session for Metered {
        type Permit = Slot;

        fn authenticate(&self, credential: &[u8]) -> Result<(), Refusal> {
            if credential == b"ok" {
                Ok(())
            } else {
                Err(Refusal::new(ErrorCode::AUTH_FAILED, "not the test's credential"))
            }
        }

        fn open_socket(&self, kind: SocketKind) -> Result<Slot, Refusal> {
            self.kinds.lock().unwrap().push(kind);
            if self.refuses.load(Ordering::SeqCst) {
                return Err(Refusal::new(ErrorCode::REFUSED, "the test refuses every socket"));
            }
            Ok(Slot::take(&self.held, usize::MAX).expect("no ceiling"))
        }

        fn check_egress(&self, proto: Proto, target: SocketAddr) -> Result<(), Refusal> {
            self.asked.lock().unwrap().push((proto, target));
            if target.ip() == REFUSED {
                Err(Refusal::new(ErrorCode::REFUSED, "the test refuses this destination"))
            } else {
                Ok(())
            }
        }

        fn check_bind(&self, proto: Proto, local: SocketAddr) -> Result<(), Refusal> {
            if (proto, local) == (Proto::Udp, SocketAddr::from((OWN, REFUSED_PORT))) {
                Err(Refusal::new(ErrorCode::REFUSED, "the test refuses this port"))
            } else {
                Ok(())
            }
        }

        fn keeps_after_clear_auth(&self, _kind: SocketKind) -> bool {
            !self.gives_up.load(Ordering::SeqCst)
        }

        fn relayed(&self, direction: Direction, bytes: usize) -> impl std::future::Future<Output = ()> + Send {
            let metered = if direction == Direction::Up { &self.up } else { &self.down };
            metered.fetch_add(bytes, Ordering::SeqCst);
            let pace = if direction == Direction::Up { &self.pace_up } else { &self.pace_down };
            let pace = *pace.lock().unwrap();
            let (gate, turn) = if direction == Direction::Down {
                (self.pace_down_gate.lock().unwrap().clone(), self.pace_down_turn.lock().unwrap().clone())
            } else {
                (None, None)
            };
            async move {
                let _turn = match &turn {
                    Some(turn) => Some(turn.lock().await),
                    None => None,
                };
                if let Some(gate) = gate {
                    gate.acquire().await.unwrap().forget();
                } else if let Some(pace) = pace {
                    tokio::time::sleep(pace).await;
                }
            }
        }
    }

    /// One session under test, past its hello exchange, on a relay with a forwarder.
    struct Harness {
        client: Client,
        control: Control,
        hello: Hello,
        relay: Arc<Shared>,
        policy: Metered,
        forwarder: Arc<TestForwarder>,
        ended: JoinHandle<anyhow::Result<()>>,
    }

    /// A session on a relay set up by `config`, with `forwarder` as its forwarder when there is one. A config with no
    /// own address is given `OWN`.
    async fn start(config: Config, forwarder: Option<TestForwarder>, auth: Auth, refuse_streams: bool) -> Harness {
        let offered = forwarder.is_some();
        let forwarder = Arc::new(forwarder.unwrap_or(TestForwarder::new(MTU, 0)));
        let own_addresses =
            if config.own_addresses.is_empty() { vec![OWN.into()] } else { config.own_addresses.clone() };
        let config =
            Config { forwarder: offered.then(|| forwarder.clone() as Arc<dyn Forwarder>), own_addresses, ..config };
        let (mut transport, mut client) = testing::session(IpAddr::from([192, 0, 2, 1]));
        transport.refuse_streams = refuse_streams;
        let relay = Shared::new(config);
        let policy = Metered::default();
        let setup = Setup {
            permit: Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap(),
            share: None,
            deadline: Instant::now() + WAIT,
        };
        let ended =
            tokio::spawn(run(Arc::new(transport), policy.clone(), relay.clone(), auth, UdpCarrier::Bidi, setup));
        let mut control = client.control().await;
        let Some(RelayPacket::Hello(hello)) = control.next().await else { panic!("the relay's first frame") };
        control.send(ClientPacket::Hello(Hello::new(0, "client under test"))).await;
        Harness { client, control, hello, relay, policy, forwarder, ended }
    }

    /// A session on a relay with a forwarder of `max_tunnels`, and the default settings otherwise.
    async fn tunnelling(max_tunnels: usize) -> Harness {
        start(Config::default(), Some(TestForwarder::new(MTU, max_tunnels)), Auth::None, false).await
    }

    /// A tunnel's stream, from the client's side.
    struct Tunnel {
        socket: u32,
        /// The public address and ports the relay named: the address, the first port and how many.
        public: (Option<Ipv4Addr>, u16, u16),
        send: DuplexStream,
        recv: DuplexStream,
    }

    impl Tunnel {
        async fn send(&mut self, packet: &[u8]) {
            self.send_frame(packet).await;
        }

        async fn send_frame(&mut self, packet: &[u8]) {
            let mut frame = Vec::new();
            ip::encode(packet, &mut frame);
            self.send.write_all(&frame).await.unwrap();
        }

        async fn next(&mut self) -> Vec<u8> {
            read_frame(&mut self.recv).await.expect("a packet in time")
        }
    }

    /// The next packet on a tunnel's stream, or `None` once the stream ended.
    async fn read_frame(recv: &mut (impl AsyncRead + Unpin)) -> Option<Vec<u8>> {
        timeout(WAIT, async {
            let length = recv.read_u16().await.ok()?;
            let mut packet = vec![0; usize::from(length)];
            recv.read_exact(&mut packet).await.ok()?;
            Some(packet)
        })
        .await
        .expect("the relay writes in time")
    }

    impl Harness {
        async fn ask(&mut self, request: ClientPacket) -> RelayPacket {
            self.control.send(request).await;
            self.control.next().await.expect("the relay answers")
        }

        /// Opens a tunnel with request `id`, which must be given the addresses of the forwarder's tunnel `index`.
        async fn open(&mut self, id: u32, index: usize) -> Tunnel {
            let answer = self.ask(ClientPacket::IpOpen { id }).await;
            let RelayPacket::IpTunnel {
                id: answered, socket, mtu, ipv4, ipv6, public_ipv4, public_ipv6, first_port, ports
            } = answer
            else {
                panic!("the open was not answered with its tunnel");
            };
            let (v4, v6) = TestForwarder::addresses(index);
            assert_eq!((answered, mtu, ipv4, ipv6, public_ipv6), (id, MTU, Some(v4), Some(v6), None));
            if ports == 0 {
                assert_eq!((public_ipv4, first_port), (None, 0), "a tunnel without ports names none");
            }
            let stream = self.client.next_stream().await;
            assert_eq!(stream.opened, Opened::IpBi);
            let mut recv = stream.recv;
            let mut named = [0; 4];
            timeout(WAIT, recv.read_exact(&mut named)).await.expect("the socket id in time").unwrap();
            assert_eq!(u32::from_be_bytes(named), socket);
            let send = stream.send.expect("a tunnel's stream goes both ways");
            Tunnel { socket, public: (public_ipv4, first_port, ports), send, recv }
        }

        fn count(&self, counter: Counter) -> u64 {
            self.relay.metrics.get(counter)
        }

        /// Resolves once the policy holds `permits`.
        async fn permits(&self, permits: usize) {
            eventually(|| self.policy.held() == permits).await;
        }
    }

    async fn eventually(done: impl Fn() -> bool) {
        let waited = async {
            while !done() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        };
        timeout(WAIT, waited).await.expect("in time");
    }

    fn code(reply: &RelayPacket) -> (u32, ErrorCode) {
        match reply {
            RelayPacket::Error { id, code, .. } => (*id, *code),
            other => panic!("expected an error, got {other:?}"),
        }
    }

    /// A UDP packet from the tunnel's IPv4 address to `target` at port 53.
    fn udp_to(target: Ipv4Addr) -> Vec<u8> {
        v4(CLIENT_V4, target, UDP, 0, &[], &ports(53))
    }

    /// A UDP packet from the forwarder's tunnel `tunnel` to `SITE` at port 53.
    fn udp_from(tunnel: usize) -> Vec<u8> {
        v4(TestForwarder::addresses(tunnel).0, SITE, UDP, 0, &[], &ports(53))
    }

    /// The answer to [`udp_from`] toward the forwarder's tunnel `tunnel`, `bytes` long, holding `index` past its
    /// header.
    fn toward_client(tunnel: usize, index: u16, bytes: usize) -> Vec<u8> {
        let mut payload = ports_back(53);
        payload.extend_from_slice(&index.to_be_bytes());
        payload.resize(bytes - 20, 0);
        v4(SITE, TestForwarder::addresses(tunnel).0, UDP, 0, &[], &payload)
    }

    /// An ICMP message of `kind` whose second word holds `identifier`, followed by `rest`.
    fn icmp(kind: u8, identifier: u16, rest: &[u8]) -> Vec<u8> {
        let mut message = vec![kind, 0, 0, 0];
        message.extend(identifier.to_be_bytes());
        message.extend([0, 1]);
        message.extend(rest);
        message
    }

    /// A session that may hold both tunnels of a forwarder that gives each of them 4 public ports, with `config`.
    async fn with_ports(config: Config) -> Harness {
        let mut forwarder = TestForwarder::new(MTU, 2);
        forwarder.ports = 4;
        start(Config { max_tunnels_per_session: 2, ..config }, Some(forwarder), Auth::None, false).await
    }

    /// A UDP packet from `SITE` to the forwarder's tunnel `tunnel` at `port`.
    fn udp_toward(tunnel: usize, port: u16) -> Vec<u8> {
        v4(SITE, TestForwarder::addresses(tunnel).0, UDP, 0, &[], &ports(port))
    }

    // As a socket's: a tunnel the session resets while its answer waits on a client that reads nothing on its control
    // stream lets its stream go at once and keeps its place, then is answered and told that it ended.
    #[tokio::test]
    async fn a_tunnel_the_session_resets_while_its_answer_waits_on_the_client_lets_its_stream_go_at_once() {
        let forwarder = Arc::new(TestForwarder::new(MTU, 1)) as Arc<dyn Forwarder>;
        let config = Config { forwarder: Some(forwarder), own_addresses: vec![OWN.into()], ..Config::default() };
        let (transport, mut client) = testing::session(IpAddr::from([192, 0, 2, 1]));
        let (session, mut replies) = crate::tcp::tests::handle(transport, Metered::default(), config);
        let permit = session.policy.open_socket(SocketKind::IpTunnel).unwrap();
        session.places.lock().unwrap().insert(7, (SocketKind::IpTunnel, permit, None));
        while session.replies.try_send(RelayPacket::Draining).is_ok() {}
        let (requests, queue) = mpsc::channel(10);
        requests.try_send(ClientPacket::IpOpen { id: 1 }).unwrap();
        let (_end, ending) = mpsc::channel(1);
        let task = tokio::spawn(open(session.clone(), 7, queue, ending));
        let stream = client.next_stream().await;
        let (mut send, mut recv) = (stream.send.expect("a tunnel's stream goes both ways"), stream.recv);
        timeout(WAIT, recv.read_exact(&mut [0; 4])).await.expect("the socket id in time").unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(session.relay.metrics.get(Counter::HeldUploadResets), 0);

        session.uploads.shed_all();
        assert_eq!(timeout(WAIT, recv.read(&mut [0; 16])).await.expect("the stream's end in time").unwrap(), 0);
        let written = timeout(Duration::from_secs(1), send.write_all(&[0; 70_000])).await;
        assert!(matches!(written, Ok(Err(_))), "the relay still holds the stream: {written:?}");
        assert_eq!(session.relay.metrics.get(Counter::HeldUploadResets), 1);
        assert!(!task.is_finished(), "the owed answer was dropped");
        assert_eq!(session.policy.held(), 1, "no ceiling counts the tunnel while the client is not told");

        let mut told = Vec::new();
        for _ in 0..session.replies.max_capacity() + 2 {
            told.push(timeout(WAIT, replies.recv()).await.expect("a reply in time").expect("a reply"));
        }
        told.retain(|reply| *reply != RelayPacket::Draining);
        assert!(matches!(told[0], RelayPacket::IpTunnel { id: 1, socket: 7, .. }), "{told:?}");
        assert_eq!(told[1], RelayPacket::Closed { socket: 7, code: ErrorCode::CAPACITY });
        assert_eq!(session.policy.held(), 0);
        timeout(WAIT, task).await.expect("the tunnel ends in time").unwrap().unwrap();
    }

    #[tokio::test]
    async fn a_packet_to_a_public_port_reaches_the_tunnel_and_its_answer_goes_back() {
        let mut harness = with_ports(Config::default()).await;
        let mut tunnel = harness.open(1, 0).await;
        assert_eq!(tunnel.public, (Some(OWN), PUBLIC_PORTS, 4));

        let past = udp_toward(0, PUBLIC_PORTS + 4);
        let inbound = udp_toward(0, PUBLIC_PORTS + 3);
        assert!(harness.forwarder.deliver(0, past));
        assert!(harness.forwarder.deliver(0, inbound.clone()));
        assert_eq!(tunnel.next().await, inbound);
        eventually(|| harness.count(Counter::IpPacketsDown) == 1).await;
        assert_eq!(harness.count(Counter::IpDroppedUnasked), 1, "one port past the block");

        let answer = v4(CLIENT_V4, SITE, UDP, 0, &[], &ports_back(PUBLIC_PORTS + 3));
        tunnel.send(&answer).await;
        assert_eq!(harness.forwarder.sent(1).await, [answer]);
        // the peer's next packet belongs to the flow it began
        assert!(harness.forwarder.deliver(0, udp_toward(0, PUBLIC_PORTS + 3)));
        assert_eq!(tunnel.next().await, udp_toward(0, PUBLIC_PORTS + 3));
    }

    #[tokio::test]
    async fn a_packet_from_another_tunnel_s_public_port_is_dropped_as_refused() {
        let mut harness = with_ports(Config::default()).await;
        let mut tunnel = harness.open(1, 0).await;
        // the second tunnel's block holds the one port the policy refuses, so that tunnel has no public port
        let mut without = harness.open(2, 1).await;
        assert_eq!((tunnel.public, without.public), ((Some(OWN), PUBLIC_PORTS, 4), (None, 0, 0)));

        // from the second tunnel's block, in UDP and in TCP
        for (protocol, port) in [(UDP, PUBLIC_PORTS + 4), (TCP, PUBLIC_PORTS + 7)] {
            tunnel.send(&v4(CLIENT_V4, SITE, protocol, 0, &[], &ports_back(port))).await;
        }
        // from its own block, from a port past the forwarder's, and with no port
        let own = v4(CLIENT_V4, SITE, UDP, 0, &[], &ports_back(PUBLIC_PORTS + 3));
        let past = v4(CLIENT_V4, SITE, UDP, 0, &[], &ports_back(PUBLIC_PORTS + 8));
        let echo = v4(CLIENT_V4, SITE, ICMP, 0, &[], &icmp(8, 1, &[]));
        for passing in [&own, &past, &echo] {
            tunnel.send(passing).await;
        }
        assert_eq!(harness.forwarder.sent(3).await, [own, past, echo]);
        assert_eq!(harness.count(Counter::IpDroppedRefused), 2);

        // a tunnel with no public port sends from any port, as before
        let unchecked = v4(TestForwarder::addresses(1).0, SITE, UDP, 0, &[], &ports_back(PUBLIC_PORTS));
        without.send(&unchecked).await;
        assert_eq!(harness.forwarder.sent(4).await[3], unchecked);
        assert_eq!(harness.count(Counter::IpDroppedRefused), 2);
    }

    #[tokio::test]
    async fn an_ipv6_packet_is_not_dropped_for_a_port_number_in_another_tunnel_s_block() {
        let mut harness = with_ports(Config::default()).await;
        let mut tunnel = harness.open(1, 0).await;
        assert_eq!(tunnel.public, (Some(OWN), PUBLIC_PORTS, 4));
        // public ports reach a tunnel's IPv4 address only, so no IPv6 port is another tunnel's
        let ipv6 = v6(CLIENT_V6, "2001:db8::9".parse().unwrap(), UDP, &ports_back(PUBLIC_PORTS + 4));
        let echo = v4(CLIENT_V4, SITE, ICMP, 0, &[], &icmp(8, 1, &[]));
        tunnel.send(&ipv6).await;
        tunnel.send(&echo).await;
        eventually(|| harness.count(Counter::IpPacketsUp) + harness.count(Counter::IpDroppedRefused) == 2).await;
        let sent = harness.forwarder.sent(0).await;
        assert_eq!((sent, harness.count(Counter::IpDroppedRefused)), (vec![ipv6, echo], 0));
    }

    #[tokio::test]
    async fn a_socket_is_not_bound_on_a_port_the_forwarder_sends_to_tunnels() {
        // two tunnels of four ports each: the eight ports from PUBLIC_PORTS on
        let mut harness = with_ports(Config::default()).await;
        let local = |port| SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        harness.control.send(ClientPacket::TcpListen { id: 1, local: local(PUBLIC_PORTS) }).await;
        assert_eq!(code(&harness.control.next().await.unwrap()), (1, ErrorCode::ADDRESS_IN_USE));
        harness.control.send(ClientPacket::UdpBind { id: 2, local: local(PUBLIC_PORTS + 7) }).await;
        assert_eq!(code(&harness.control.next().await.unwrap()), (2, ErrorCode::ADDRESS_IN_USE));
        harness.control.send(ClientPacket::UdpBind { id: 3, local: local(0) }).await;
        assert!(matches!(harness.control.next().await, Some(RelayPacket::Socket { id: 3, .. })), "any free port binds");

        for outside in [PUBLIC_PORTS - 1, PUBLIC_PORTS + 8] {
            assert!(check_bind(&harness.relay, local(outside)).is_ok(), "{outside}");
        }
        let without = start(Config::default(), None, Auth::None, false).await;
        assert!(check_bind(&without.relay, local(PUBLIC_PORTS)).is_ok(), "a relay with no forwarder binds any");
        let none = start(Config::default(), Some(TestForwarder::new(MTU, 2)), Auth::None, false).await;
        assert!(check_bind(&none.relay, local(PUBLIC_PORTS)).is_ok(), "so does one whose tunnels have none");
    }

    #[tokio::test]
    async fn no_socket_is_bound_on_a_port_the_tunnels_connections_leave_from_while_the_host_has_tunnels() {
        let local = |port| SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let others = PUBLIC_PORTS..=PUBLIC_PORTS + 7;
        let other = Config { other_public_ports: vec![others], ..Config::default() };
        // a forwarder whose tunnels have no public port, and a relay told only of another relay's public ports
        for (config, forwarder) in [(Config::default(), Some(TestForwarder::new(MTU, 1))), (other, None)] {
            let mut harness = start(config, forwarder, Auth::None, false).await;
            let listen = ClientPacket::TcpListen { id: 1, local: local(61000) };
            assert_eq!(code(&harness.ask(listen).await), (1, ErrorCode::ADDRESS_IN_USE));
            let bind = ClientPacket::UdpBind { id: 2, local: local(65535) };
            assert_eq!(code(&harness.ask(bind).await), (2, ErrorCode::ADDRESS_IN_USE));
            // under the span, asked for without a bind, since another test's socket may hold any port of the system's
            // local range, and port 0, which the system takes from that range
            assert!(check_bind(&harness.relay, local(60999)).is_ok());
            let bind = ClientPacket::UdpBind { id: 3, local: local(0) };
            assert!(matches!(harness.ask(bind).await, RelayPacket::Socket { id: 3, .. }));
        }
        let without = start(Config::default(), None, Auth::None, false).await;
        assert!(check_bind(&without.relay, local(61000)).is_ok(), "a relay with no tunnels binds");
    }

    #[tokio::test]
    async fn the_public_ports_of_another_relay_of_the_host_are_neither_bound_nor_sent_from() {
        let other = PUBLIC_PORTS + 100..=PUBLIC_PORTS + 103;
        let mut harness = with_ports(Config { other_public_ports: vec![other], ..Config::default() }).await;
        let mut tunnel = harness.open(1, 0).await;
        assert_eq!(tunnel.public, (Some(OWN), PUBLIC_PORTS, 4));
        let local = |port| SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        harness.control.send(ClientPacket::TcpListen { id: 2, local: local(PUBLIC_PORTS + 100) }).await;
        assert_eq!(code(&harness.control.next().await.unwrap()), (2, ErrorCode::ADDRESS_IN_USE));
        harness.control.send(ClientPacket::UdpBind { id: 3, local: local(PUBLIC_PORTS + 103) }).await;
        assert_eq!(code(&harness.control.next().await.unwrap()), (3, ErrorCode::ADDRESS_IN_USE));

        // from the other relay's ports, in UDP and in TCP, then from the port past them
        for (protocol, port) in [(UDP, PUBLIC_PORTS + 100), (TCP, PUBLIC_PORTS + 103)] {
            tunnel.send(&v4(CLIENT_V4, SITE, protocol, 0, &[], &ports_back(port))).await;
        }
        let past = v4(CLIENT_V4, SITE, UDP, 0, &[], &ports_back(PUBLIC_PORTS + 104));
        tunnel.send(&past).await;
        assert_eq!(harness.forwarder.sent(1).await, [past]);
        assert_eq!(harness.count(Counter::IpDroppedRefused), 2);
    }

    #[tokio::test]
    async fn a_client_of_the_relay_reaches_a_public_port_over_tcp_through_the_host_and_not_over_udp() {
        // The relay's own address is 127.0.0.1, and a listener of the test holds a public port there, as the host's map
        // would take the connection on to the tunnel that holds the port.
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let public = listener.local_addr().unwrap();
        let mut forwarder = TestForwarder::new(MTU, 1);
        (forwarder.first_port, forwarder.ports) = (public.port(), 1);
        let config = Config { own_addresses: vec![public.ip()], ..Config::default() };
        let mut harness = start(config, Some(forwarder), Auth::None, false).await;
        let mapped = SocketAddr::from((Ipv4Addr::LOCALHOST.to_ipv6_mapped(), public.port()));
        for (id, remote) in [(1, public), (2, mapped)] {
            let answer = harness.ask(ClientPacket::TcpConnect { id, remote }).await;
            let RelayPacket::Socket { socket, remote: told, .. } = answer else { panic!("{remote}: {answer:?}") };
            assert_eq!(told, Some(public));
            let (mut accepted, _) = timeout(WAIT, listener.accept()).await.unwrap().unwrap();
            let stream = harness.client.next_stream().await;
            let (mut download, mut upload) = (stream.recv, stream.send.expect("a stream both ways"));
            let mut head = [0; 4];
            timeout(WAIT, download.read_exact(&mut head)).await.unwrap().unwrap();
            assert_eq!(u32::from_be_bytes(head), socket);
            upload.write_all(b"to the tunnel").await.unwrap();
            let mut inbound = [0; 13];
            timeout(WAIT, accepted.read_exact(&mut inbound)).await.unwrap().unwrap();
            accepted.write_all(b"from it").await.unwrap();
            let mut outbound = [0; 7];
            timeout(WAIT, download.read_exact(&mut outbound)).await.unwrap().unwrap();
            assert_eq!((&inbound, &outbound), (b"to the tunnel", b"from it"));
        }
        let bind = ClientPacket::UdpBind { id: 3, local: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)) };
        let RelayPacket::Socket { socket, .. } = harness.ask(bind).await else { panic!("the socket is bound") };
        for (id, remote) in [(4, public), (5, mapped)] {
            let connect = ClientPacket::UdpConnect { id, socket, remote };
            assert_eq!(code(&harness.ask(connect).await), (id, ErrorCode::REFUSED));
        }
    }

    /// A TCP header from `source` to `target` with `flags`, or a UDP header and 12 bytes when `flags` is 0.
    fn segment(source: u16, target: u16, flags: u8) -> Vec<u8> {
        let mut header = [source.to_be_bytes(), target.to_be_bytes()].concat();
        header.resize(20, 0);
        header[13] = flags;
        header
    }

    const SYN: u8 = 0x02;
    const ACK: u8 = 0x10;

    #[tokio::test]
    async fn a_packet_to_the_own_address_on_a_public_port_goes_to_the_host_and_its_answers_come_back() {
        let mut harness = with_ports(Config::default()).await;
        // the first tunnel holds the ports from PUBLIC_PORTS to PUBLIC_PORTS + 3, the second none
        let mut receiver = harness.open(1, 0).await;
        let mut sender = harness.open(2, 1).await;
        let (to, from, port) = (TestForwarder::addresses(0).0, TestForwarder::addresses(1).0, PUBLIC_PORTS + 1);
        // Each packet the host turns around reaches the other tunnel from the own address, with the sender's port.
        let exchange = [
            (UDP, 40000, port, 0, true),
            (UDP, port, 40000, 0, false),
            (TCP, 40001, port, SYN, true),
            (TCP, port, 40001, SYN | ACK, false),
            (TCP, 40001, port, ACK, true),
        ];
        let mut metered = [0, 0];
        for (sent, (protocol, source, target, flags, forth)) in exchange.into_iter().enumerate() {
            let (tunnel, at, peer) = if forth { (&mut sender, to, 0) } else { (&mut receiver, from, 1) };
            let packet = v4(if forth { from } else { to }, OWN, protocol, 0, &[], &segment(source, target, flags));
            tunnel.send(&packet).await;
            assert_eq!(harness.forwarder.sent(sent + 1).await[sent], packet);
            let turned = v4(OWN, at, protocol, 0, &[], &segment(source, target, flags));
            assert!(harness.forwarder.deliver(peer, turned.clone()));
            let tunnel = if forth { &mut receiver } else { &mut sender };
            assert_eq!(tunnel.next().await, turned, "{sent}");
            metered = [metered[0] + packet.len(), metered[1] + turned.len()];
        }
        // each metered once, up from the tunnel that sent it and down to the one it reached, and the policy never asked
        assert_eq!(harness.policy.metered(), metered);
        assert_eq!([Counter::BytesUp, Counter::BytesDown].map(|of| harness.count(of) as usize), metered);
        assert!(harness.policy.asked.lock().unwrap().is_empty());
        assert_eq!(harness.count(Counter::IpDroppedRefused), 0);
    }

    #[tokio::test]
    async fn only_answers_to_what_reached_a_public_port_from_the_own_address_go_back_to_it() {
        let mut harness = with_ports(Config::default()).await;
        let mut tunnel = harness.open(1, 0).await;
        // what the host sends on from the own address: a datagram, and a connection's SYN
        for (protocol, source, target, flags) in [(UDP, 40000, PUBLIC_PORTS, 0), (TCP, 40001, PUBLIC_PORTS + 1, SYN)] {
            let inbound = v4(OWN, CLIENT_V4, protocol, 0, &[], &segment(source, target, flags));
            assert!(harness.forwarder.deliver(0, inbound.clone()));
            assert_eq!(tunnel.next().await, inbound);
        }
        let to_own =
            |protocol, source, target, flags| v4(CLIENT_V4, OWN, protocol, 0, &[], &segment(source, target, flags));
        let answers = [
            to_own(UDP, PUBLIC_PORTS, 40000, 0),
            to_own(TCP, PUBLIC_PORTS + 1, 40001, SYN | ACK),
            to_own(TCP, PUBLIC_PORTS + 1, 40001, ACK),
        ];
        let refused = [
            to_own(TCP, PUBLIC_PORTS + 1, 40001, SYN),
            to_own(UDP, PUBLIC_PORTS, 40002, 0),
            to_own(UDP, PUBLIC_PORTS + 2, 40000, 0),
            to_own(TCP, PUBLIC_PORTS, 40000, ACK),
        ];
        for packet in answers.iter().chain(&refused).chain(&answers[..1]) {
            tunnel.send(packet).await;
        }
        let through = harness.forwarder.sent(4).await;
        assert_eq!(through, [&answers[..], &answers[..1]].concat());
        assert_eq!(harness.count(Counter::IpDroppedRefused), refused.len() as u64);
    }

    #[tokio::test]
    async fn the_next_tunnel_at_an_address_takes_in_none_of_the_open_connections_of_the_one_before() {
        let mut harness = with_ports(Config::default()).await;
        let mut first = harness.open(1, 0).await;
        // a connection the host turns around from the own address to the tunnel's public port, and its answers
        let inbound = |flags| v4(OWN, CLIENT_V4, TCP, 0, &[], &segment(40001, PUBLIC_PORTS, flags));
        let answer = |flags| v4(CLIENT_V4, OWN, TCP, 0, &[], &segment(PUBLIC_PORTS, 40001, flags));
        assert!(harness.forwarder.deliver(0, inbound(SYN)));
        assert_eq!(first.next().await, inbound(SYN));
        first.send(&answer(SYN | ACK)).await;
        assert!(harness.forwarder.deliver(0, inbound(ACK)));
        assert_eq!(first.next().await, inbound(ACK));
        let close = ClientPacket::IpClose { id: 2, socket: first.socket };
        assert_eq!(harness.ask(close).await, RelayPacket::Ok { id: 2 });

        let mut next = harness.open(3, 0).await;
        assert!(harness.forwarder.deliver(0, inbound(ACK)));
        eventually(|| harness.count(Counter::IpDroppedUnasked) == 1).await;
        next.send(&answer(ACK)).await;
        eventually(|| harness.count(Counter::IpDroppedRefused) == 1).await;
        // a new connection to the port reaches it
        assert!(harness.forwarder.deliver(0, inbound(SYN)));
        assert_eq!(next.next().await, inbound(SYN));
        assert_eq!(harness.forwarder.sent(1).await, [answer(SYN | ACK)]);
    }

    #[tokio::test]
    async fn a_tunnel_reaches_no_socket_of_the_host_at_the_own_address_and_nothing_there_but_a_public_port() {
        let own_v6 = "2001:db8::7".parse::<Ipv6Addr>().unwrap();
        // port 53 is a program's of the host that UDP sockets reach
        let own_addresses = vec![OWN.into(), own_v6.into()];
        let mut harness = with_ports(Config { own_addresses, host_udp_ports: vec![53], ..Config::default() }).await;
        let mut tunnel = harness.open(1, 0).await;
        // a session's UDP socket and listener on every address of the host
        let any = SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0));
        let RelayPacket::Socket { local: udp, .. } = harness.ask(ClientPacket::UdpBind { id: 2, local: any }).await
        else {
            panic!("the UDP socket is bound");
        };
        let RelayPacket::Socket { local: tcp, .. } = harness.ask(ClientPacket::TcpListen { id: 3, local: any }).await
        else {
            panic!("the listener is bound");
        };
        let to_own = |protocol, fragment, upper: &[u8]| v4(CLIENT_V4, OWN, protocol, fragment, &[], upper);
        let error = icmp(3, 0, &v4(OWN, CLIENT_V4, UDP, 0, &[], &ports(53))[..28]);
        let refused = [
            to_own(UDP, 0, &ports(udp.port())),
            to_own(TCP, 0, &segment(40000, tcp.port(), SYN)),
            // the WebTransport carrier's usual port, and DNS
            to_own(UDP, 0, &ports(4433)),
            to_own(TCP, 0, &segment(40000, 53, SYN)),
            to_own(UDP, 0, &ports(53)),
            to_own(ICMP, 0, &icmp(8, 1, &[])),
            to_own(ICMP, 0, &error),
            // a fragment after the first, which holds no port, of a datagram to a public port
            to_own(UDP, 1, &[0; 8]),
            to_own(47, 0, &[0; 8]),
            v6(CLIENT_V6, own_v6, UDP, &ports(PUBLIC_PORTS + 4)),
            v6(CLIENT_V6, OWN.to_ipv6_mapped(), UDP, &ports(PUBLIC_PORTS + 4)),
        ];
        for packet in &refused {
            tunnel.send(packet).await;
        }
        let public = to_own(UDP, 0, &ports(PUBLIC_PORTS + 4));
        tunnel.send(&public).await;
        assert_eq!(harness.forwarder.sent(1).await, [public]);
        assert_eq!(harness.count(Counter::IpDroppedRefused), refused.len() as u64);
        assert!(harness.policy.asked.lock().unwrap().is_empty(), "the policy is never asked about the own address");
    }

    #[tokio::test]
    async fn a_packet_to_the_own_address_on_another_relay_s_public_port_goes_to_the_host() {
        let other = PUBLIC_PORTS + 100..=PUBLIC_PORTS + 103;
        let mut harness = with_ports(Config { other_public_ports: vec![other], ..Config::default() }).await;
        let mut tunnel = harness.open(1, 0).await;
        let from_theirs = v4(CLIENT_V4, OWN, UDP, 0, &[], &segment(PUBLIC_PORTS + 101, PUBLIC_PORTS + 102, 0));
        let to_theirs = v4(CLIENT_V4, OWN, UDP, 0, &[], &ports(PUBLIC_PORTS + 103));
        tunnel.send(&from_theirs).await;
        tunnel.send(&to_theirs).await;
        assert_eq!(harness.forwarder.sent(1).await, [to_theirs]);
        assert_eq!(harness.count(Counter::IpDroppedRefused), 1);
    }

    #[tokio::test]
    async fn a_tunnel_that_writes_from_its_own_public_port_to_another_s_gets_its_answers_with_no_flow_needed() {
        // two tunnels of two ports each, clear of the one port the test's policy refuses: both get their ports
        let mut forwarder = TestForwarder::new(MTU, 2);
        forwarder.ports = 2;
        let config = Config { max_tunnels_per_session: 2, ..Config::default() };
        let mut harness = start(config, Some(forwarder), Auth::None, false).await;
        let mut receiver = harness.open(1, 0).await;
        let mut sender = harness.open(2, 1).await;
        assert_eq!(receiver.public, (Some(OWN), PUBLIC_PORTS, 2));
        assert_eq!(sender.public, (Some(OWN), PUBLIC_PORTS + 2, 2));
        let (to, from) = (TestForwarder::addresses(0).0, TestForwarder::addresses(1).0);
        let (theirs, mine) = (PUBLIC_PORTS, PUBLIC_PORTS + 2);
        // the host keeps a held public port as the source: the receiver sees own:mine
        let exchange =
            [(TCP, mine, theirs, SYN, true), (TCP, theirs, mine, SYN | ACK, false), (TCP, mine, theirs, ACK, true)];
        for (sent, (protocol, source, target, flags, forth)) in exchange.into_iter().enumerate() {
            let (tunnel, at, peer) = if forth { (&mut sender, to, 0) } else { (&mut receiver, from, 1) };
            let packet = v4(if forth { from } else { to }, OWN, protocol, 0, &[], &segment(source, target, flags));
            tunnel.send(&packet).await;
            assert_eq!(harness.forwarder.sent(sent + 1).await[sent], packet, "{sent}");
            let turned = v4(OWN, at, protocol, 0, &[], &segment(source, target, flags));
            assert!(harness.forwarder.deliver(peer, turned.clone()));
            let tunnel = if forth { &mut receiver } else { &mut sender };
            assert_eq!(tunnel.next().await, turned, "{sent}");
        }
        // the receiver's packet to own:mine passes whatever its flags, since mine is a public port; to a port of the
        // span with no flow its peer began, it does not
        receiver.send(&v4(to, OWN, TCP, 0, &[], &segment(theirs, mine, SYN))).await;
        receiver.send(&v4(to, OWN, TCP, 0, &[], &segment(theirs, 61000, ACK))).await;
        receiver.send(&v4(to, OWN, UDP, 0, &[], &segment(theirs, 61001, 0))).await;
        eventually(|| harness.count(Counter::IpPacketsUp) + harness.count(Counter::IpDroppedRefused) == 6).await;
        assert_eq!(harness.count(Counter::IpDroppedRefused), 2);
    }

    #[tokio::test]
    async fn a_tunnel_s_packet_to_another_host_on_an_own_ipv6_link_is_refused() {
        let mut harness = tunnelling(1).await;
        // the relay holds 3000:1:2::5 on a /64 the kernel lists: any other address there is another host of the
        // relay's own network, the router among them
        harness.relay.hairpin.take_kernel_list("30000001000200000000000000000005 06 40 00 80    eth0\n");
        let mut tunnel = harness.open(1, 0).await;
        let neighbour = v6(CLIENT_V6, "3000:1:2::9".parse().unwrap(), UDP, &ports(53));
        let beyond = v6(CLIENT_V6, "3000:1:3::9".parse().unwrap(), UDP, &ports(53));
        tunnel.send(&neighbour).await;
        tunnel.send(&beyond).await;
        assert_eq!(harness.forwarder.sent(1).await, [beyond]);
        assert_eq!(harness.count(Counter::IpDroppedRefused), 1);
    }

    #[tokio::test]
    async fn a_tunnel_whose_ports_the_policy_refuses_to_bind_has_none_and_takes_only_answers() {
        let mut harness = with_ports(Config::default()).await;
        let given = harness.open(1, 0).await;
        // the second tunnel's block holds the one port the policy refuses, in UDP only
        let mut refused = harness.open(2, 1).await;
        assert_eq!(given.public, (Some(OWN), PUBLIC_PORTS, 4));
        assert_eq!(refused.public, (None, 0, 0));
        assert!(harness.forwarder.deliver(1, udp_toward(1, PUBLIC_PORTS + 4)));
        eventually(|| harness.count(Counter::IpDroppedUnasked) == 1).await;
        refused.send(&udp_from(1)).await;
        harness.forwarder.sent(1).await;
        assert!(harness.forwarder.deliver(1, toward_client(1, 1, 100)));
        assert_eq!(refused.next().await, toward_client(1, 1, 100));
    }

    #[tokio::test]
    async fn a_relay_without_an_own_ipv4_address_gives_no_public_ports() {
        let config = Config { own_addresses: vec!["2001:db8::7".parse().unwrap()], ..Config::default() };
        let mut harness = with_ports(config).await;
        let tunnel = harness.open(1, 0).await;
        assert_eq!(tunnel.public, (None, 0, 0));
        assert!(harness.forwarder.deliver(0, udp_toward(0, PUBLIC_PORTS)));
        eventually(|| harness.count(Counter::IpDroppedUnasked) == 1).await;
    }

    #[tokio::test]
    async fn a_relay_offers_tunnels_only_with_a_forwarder_and_without_one_answers_unsupported() {
        let harness = tunnelling(1).await;
        assert_ne!(harness.hello.features & features::IP, 0);

        let mut without = start(Config::default(), None, Auth::Required, false).await;
        assert_eq!(without.hello.features & features::IP, 0);
        // unsupported comes ahead of the credential, as for any request the relay has off
        assert_eq!(code(&without.ask(ClientPacket::IpOpen { id: 1 }).await), (1, ErrorCode::UNSUPPORTED));
        assert_eq!(without.policy.held(), 0);
    }

    #[tokio::test]
    async fn a_tunnel_opens_with_its_addresses_and_mtu_and_carries_a_metered_packet_each_way() {
        let mut harness = tunnelling(1).await;
        let mut tunnel = harness.open(1, 0).await;
        assert_eq!(*harness.policy.kinds.lock().unwrap(), [SocketKind::IpTunnel]);
        assert_eq!((harness.policy.held(), harness.count(Counter::SocketsOpened)), (1, 1));

        let up = udp_to(SITE);
        tunnel.send(&up).await;
        assert_eq!(harness.forwarder.sent(1).await, std::slice::from_ref(&up));
        assert_eq!(*harness.policy.asked.lock().unwrap(), [(Proto::Udp, SocketAddr::from((SITE, 53)))]);

        // one longer than the tunnel's mtu is dropped
        assert!(harness.forwarder.deliver(0, toward_client(0, 6, usize::from(MTU) + 1)));
        let down = toward_client(0, 7, 600);
        assert!(harness.forwarder.deliver(0, down.clone()));
        assert_eq!(tunnel.next().await, down);
        eventually(|| harness.count(Counter::IpPacketsDown) == 1).await;
        assert_eq!(harness.policy.metered(), [up.len(), down.len()]);
        let counted = [Counter::IpPacketsUp, Counter::BytesUp, Counter::BytesDown, Counter::IpDroppedTooLong];
        assert_eq!(counted.map(|of| harness.count(of)), [1, up.len() as u64, down.len() as u64, 1]);
    }

    #[tokio::test]
    async fn packets_that_fail_a_check_are_dropped_and_counted_and_the_stream_stays_in_step() {
        let mut harness = tunnelling(1).await;
        let mut tunnel = harness.open(1, 0).await;
        tunnel.send(&v4(Ipv4Addr::new(198, 18, 0, 9), SITE, UDP, 0, &[], &ports(53))).await;
        tunnel.send(&udp_to(REFUSED)).await;
        tunnel.send(&udp_to(OWN)).await;
        tunnel.send_frame(&vec![0x45; usize::from(MTU) + 1]).await;
        tunnel.send(&[0x45, 0, 0]).await;
        let icmp = v4(CLIENT_V4, SITE, ICMP, 0, &[], &[8, 0, 0, 0]);
        let ipv6 = v6(CLIENT_V6, "2001:db8::9".parse().unwrap(), UDP, &ports(53));
        tunnel.send(&icmp).await;
        tunnel.send(&ipv6).await;

        let passed = icmp.len() + ipv6.len();
        assert_eq!(harness.forwarder.sent(2).await, [icmp, ipv6]);
        let dropped = [
            Counter::IpDroppedSource,
            Counter::IpDroppedRefused,
            Counter::IpDroppedTooLong,
            Counter::IpDroppedHeader,
            Counter::IpPacketsUp,
        ];
        assert_eq!(dropped.map(|of| harness.count(of)), [1, 2, 1, 1, 2]);
        // the policy is asked about the refused destination and the packets that passed, never about the relay's own
        // address or a packet that failed its checks
        let asked: Vec<_> = harness.policy.asked.lock().unwrap().iter().map(|(proto, at)| (*proto, at.ip())).collect();
        let site_v6 = "2001:db8::9".parse().unwrap();
        assert_eq!(asked, [(Proto::Udp, REFUSED.into()), (Proto::Other(ICMP), SITE.into()), (Proto::Udp, site_v6)]);
        assert_eq!(harness.policy.metered()[0], passed);
    }

    #[tokio::test(start_paused = true)]
    async fn a_tunnel_s_packets_wait_for_the_group_the_client_put_it_in() {
        let mut harness = tunnelling(1).await;
        let mut tunnel = harness.open(1, 0).await;
        tunnel.send(&udp_to(SITE)).await;
        harness.forwarder.sent(1).await;
        let pace = ClientPacket::Pace { id: 2, group: 1, bytes_per_second: 10_000, sockets: vec![tunnel.socket] };
        assert_eq!(harness.ask(pace).await, RelayPacket::Ok { id: 2 });
        let started = Instant::now();
        let before = harness.policy.metered()[1];
        for index in 0..10 {
            assert!(harness.forwarder.deliver(0, toward_client(0, index, 500)));
        }
        // three packets are one turn, and the policy hears of the fourth once that may go
        for _ in 0..3 {
            tunnel.next().await;
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
        assert_eq!(harness.policy.metered()[1] - before, 1500);
        for _ in 3..10 {
            tunnel.next().await;
        }
        let took = started.elapsed().as_millis();
        assert!((400..=520).contains(&took), "5,000 bytes at 10,000 a second took {took} ms");
    }

    #[tokio::test(start_paused = true)]
    async fn packets_past_the_rate_ceiling_are_dropped_before_the_policy_is_asked() {
        let config = Config { max_tunnel_packets_per_second: Some(3), ..Config::default() };
        let mut harness = start(config, Some(TestForwarder::new(MTU, 1)), Auth::None, false).await;
        let mut tunnel = harness.open(1, 0).await;
        for _ in 0..5 {
            tunnel.send(&udp_to(SITE)).await;
        }
        eventually(|| harness.count(Counter::IpDroppedRate) == 2).await;
        assert_eq!(harness.forwarder.sent(3).await.len(), 3);
        assert_eq!(harness.policy.asked.lock().unwrap().len(), 3);

        // a third of a second gives one packet more
        tokio::time::advance(Duration::from_millis(340)).await;
        tunnel.send(&udp_to(SITE)).await;
        tunnel.send(&udp_to(SITE)).await;
        assert_eq!(harness.forwarder.sent(4).await.len(), 4);
        eventually(|| harness.count(Counter::IpDroppedRate) == 3).await;
    }

    #[tokio::test]
    async fn without_a_rate_ceiling_every_packet_passes() {
        let config = Config { max_tunnel_packets_per_second: None, ..Config::default() };
        let mut harness = start(config, Some(TestForwarder::new(MTU, 1)), Auth::None, false).await;
        let mut tunnel = harness.open(1, 0).await;
        for _ in 0..50 {
            tunnel.send(&udp_to(SITE)).await;
        }
        assert_eq!(harness.forwarder.sent(50).await.len(), 50);
        assert_eq!(harness.count(Counter::IpDroppedRate), 0);
    }

    #[tokio::test]
    async fn a_client_that_reads_nothing_loses_the_newest_packets_and_holds_neither_the_forwarder_nor_the_session() {
        let config = Config { max_tunnels_per_session: 2, ..Config::default() };
        let mut harness = start(config, Some(TestForwarder::new(MTU, 2)), Auth::None, false).await;
        let mut stuck = harness.open(1, 0).await;
        let mut other = harness.open(2, 1).await;
        stuck.send(&udp_from(0)).await;
        other.send(&udp_from(1)).await;
        harness.forwarder.sent(2).await;
        const SENT: u16 = 200;
        for index in 0..SENT {
            assert!(harness.forwarder.deliver(0, toward_client(0, index, 1400)), "the forwarder waits on no tunnel");
        }
        // every packet was taken from the forwarder, and so queued or dropped: nothing waits between the two
        eventually(|| harness.forwarder.waiting(0) == 0).await;
        let dropped = harness.count(Counter::IpDroppedQueueFull);
        assert!(dropped > 0);

        assert_eq!(harness.ask(ClientPacket::AuthClear { id: 3 }).await, RelayPacket::Ok { id: 3 });
        let unstuck = toward_client(1, 0, 100);
        assert!(harness.forwarder.deliver(1, unstuck.clone()));
        assert_eq!(other.next().await, unstuck);

        // what got through is in order, and starts with every packet the empty queue had room for: the newest were
        // dropped, never the oldest
        let mut through = Vec::new();
        for _ in 0..u64::from(SENT) - dropped {
            let packet = stuck.next().await;
            through.push(u16::from_be_bytes([packet[28], packet[29]]));
        }
        let fitted = (QUEUE_BYTES / 1400) as u16;
        assert_eq!(through[..usize::from(fitted)], (0..fitted).collect::<Vec<_>>());
        assert!(through.windows(2).all(|pair| pair[0] < pair[1]), "{through:?}");
        eventually(|| harness.count(Counter::IpPacketsDown) == u64::from(SENT) - dropped + 1).await;
        assert_eq!(harness.count(Counter::IpDroppedQueueFull), dropped);
        // only what reached the stream is metered and counted: what got through, and the other tunnel's packet
        let delivered = (u64::from(SENT) - dropped) * 1400 + 100;
        assert_eq!((harness.policy.metered()[1] as u64, harness.count(Counter::BytesDown)), (delivered, delivered));
    }

    #[tokio::test]
    async fn under_a_policy_that_paces_the_short_queue_fills_and_the_forwarder_s_channel_stays_empty() {
        let mut harness = tunnelling(1).await;
        let mut tunnel = harness.open(1, 0).await;
        tunnel.send(&udp_from(0)).await;
        harness.forwarder.sent(1).await;
        // a minute a packet, far longer than the test runs
        *harness.policy.pace_down.lock().unwrap() = Some(Duration::from_secs(60));
        const SENT: u16 = 200;
        for index in 0..SENT {
            assert!(harness.forwarder.deliver(0, toward_client(0, index, 1400)));
        }
        eventually(|| harness.forwarder.waiting(0) == 0).await;
        // the packet the policy holds keeps its place in the queue, so the queue drops the newest at once
        let fitted = (QUEUE_BYTES / 1400) as u64;
        assert_eq!(harness.count(Counter::IpDroppedQueueFull), u64::from(SENT) - fitted);
        // and only that packet is metered and counted yet
        eventually(|| harness.policy.metered()[1] == 1400).await;
        assert_eq!(harness.count(Counter::BytesDown), 1400);
    }

    #[tokio::test]
    async fn a_packet_the_forwarder_s_channel_has_no_room_for_is_counted_so_every_packet_is_accounted_for() {
        let mut harness = tunnelling(1).await;
        let mut tunnel = harness.open(1, 0).await;
        tunnel.send(&udp_from(0)).await;
        harness.forwarder.sent(1).await;
        // all handed over before the tunnel's task runs again, more than its channel holds
        const SENT: u16 = FORWARDER_CHANNEL as u16 + 100;
        let taken = (0..SENT).filter(|&index| harness.forwarder.deliver(0, toward_client(0, index, 60))).count();
        let full = u64::from(SENT) - taken as u64;
        assert!(full > 0);
        let line = format!(r#"webvpn_ip_dropped_total{{reason="forwarder_full"}} {full}"#);
        let rendered = harness.relay.render_metrics(1);
        assert!(rendered.lines().any(|rendered| rendered == line), "{line:?} is not in\n{rendered}");
        let reading = tokio::spawn(async move { tokio::io::copy(&mut tunnel.recv, &mut tokio::io::sink()).await });
        let accounted = || [Counter::IpPacketsDown, Counter::IpDroppedQueueFull].map(|of| harness.count(of));
        eventually(|| accounted().iter().sum::<u64>() + full == u64::from(SENT)).await;
        reading.abort();
    }

    #[tokio::test]
    async fn the_packets_the_forwarder_found_no_tunnel_for_are_served_as_a_reason_of_their_own() {
        let harness = tunnelling(1).await;
        harness.forwarder.no_tunnel.store(3, std::sync::atomic::Ordering::Relaxed);
        let rendered = harness.relay.render_metrics(1);
        for (reason, count) in [("no_tunnel", 3), ("forwarder_full", 0)] {
            let line = format!(r#"webvpn_ip_dropped_total{{reason="{reason}"}} {count}"#);
            assert!(rendered.lines().any(|rendered| rendered == line), "{line:?} is not in\n{rendered}");
        }
    }

    #[tokio::test]
    async fn a_burst_of_eight_full_windows_fits_the_forwarder_s_channel_and_reaches_the_client_whole() {
        let mut harness = tunnelling(1).await;
        let mut tunnel = harness.open(1, 0).await;
        tunnel.send(&udp_from(0)).await;
        harness.forwarder.sent(1).await;
        // what 8 connections whose stack offers 512 KiB each may have in flight, all before the relay takes any
        let burst = (8 * 512 * 1024 / 1400) as u16;
        for index in 0..burst {
            let taken = harness.forwarder.deliver(0, toward_client(0, index, 1400));
            assert!(taken, "packet {index} found the channel full");
        }
        for index in 0..burst {
            let packet = tunnel.next().await;
            assert_eq!(u16::from_be_bytes([packet[28], packet[29]]), index);
        }
        assert_eq!(harness.count(Counter::IpDroppedQueueFull), 0);
    }

    #[tokio::test]
    async fn a_burst_the_stream_has_room_for_is_written_whole_though_it_is_more_than_the_queue_holds() {
        let mut harness = tunnelling(1).await;
        let mut tunnel = harness.open(1, 0).await;
        tunnel.send(&udp_from(0)).await;
        harness.forwarder.sent(1).await;
        // past what the queue holds, within what the queue and the stream's buffer hold together, all in the
        // forwarder's channel before the relay sees the first of it
        let burst = (QUEUE_BYTES / 1400 + 14) as u16;
        for index in 0..burst {
            assert!(harness.forwarder.deliver(0, toward_client(0, index, 1400)));
        }
        for index in 0..burst {
            let packet = tunnel.next().await;
            assert_eq!(u16::from_be_bytes([packet[28], packet[29]]), index);
        }
        assert_eq!(harness.count(Counter::IpDroppedQueueFull), 0);
    }

    #[tokio::test]
    async fn ip_close_answers_ok_once_the_addresses_are_back_and_again_for_a_tunnel_gone() {
        let mut harness = tunnelling(1).await;
        let mut tunnel = harness.open(1, 0).await;
        let close = ClientPacket::IpClose { id: 2, socket: tunnel.socket };
        assert_eq!(harness.ask(close).await, RelayPacket::Ok { id: 2 });
        assert_eq!(harness.forwarder.held(), 0);
        assert_eq!(read_frame(&mut tunnel.recv).await, None);
        harness.permits(0).await;
        eventually(|| harness.count(Counter::SocketsClosed) == 1).await;

        let again = ClientPacket::IpClose { id: 3, socket: tunnel.socket };
        assert_eq!(harness.ask(again).await, RelayPacket::Ok { id: 3 });
        // the next tunnel is given the same addresses under a new id
        let next = harness.open(4, 0).await;
        assert!(next.socket > tunnel.socket);
    }

    #[tokio::test(start_paused = true)]
    async fn packets_sent_just_before_ip_close_reach_the_forwarder_and_a_client_that_keeps_sending_waits_no_longer() {
        let mut harness = tunnelling(1).await;
        let mut tunnel = harness.open(1, 0).await;
        // the policy holds each packet, so the close comes while the relay still has them to forward
        *harness.policy.pace_up.lock().unwrap() = Some(Duration::from_millis(20));
        let before: Vec<_> = (0..3).map(|index| v4(CLIENT_V4, SITE, TCP, 0, &[], &ports(80 + index))).collect();
        for packet in &before {
            tunnel.send(packet).await;
        }
        let started = Instant::now();
        harness.control.send(ClientPacket::IpClose { id: 2, socket: tunnel.socket }).await;
        // as a client does right after its close, which ends the wait once the packets are forwarded
        tunnel.send.shutdown().await.unwrap();
        assert_eq!(harness.control.next().await, Some(RelayPacket::Ok { id: 2 }));
        assert_eq!(harness.forwarder.sent(0).await, before);
        assert!(started.elapsed() < DRAIN_FIRST_QUIET, "{:?}", started.elapsed());

        // a client that does not finish its stream, and whose next packet the policy holds past the wait
        let mut tunnel = harness.open(3, 0).await;
        *harness.policy.pace_up.lock().unwrap() = Some(Duration::from_secs(60));
        tunnel.send(&udp_to(SITE)).await;
        let (started, close) = (Instant::now(), ClientPacket::IpClose { id: 4, socket: tunnel.socket });
        assert_eq!(harness.ask(close).await, RelayPacket::Ok { id: 4 });
        assert!(started.elapsed() < DRAIN_QUIET, "{:?}", started.elapsed());
        assert_eq!(harness.forwarder.sent(0).await.len(), 3);
    }

    #[tokio::test]
    async fn a_tunnel_the_forwarder_ends_is_told_closed_and_gives_its_permit_back() {
        let mut harness = tunnelling(1).await;
        let tunnel = harness.open(1, 0).await;
        harness.forwarder.end(0);
        let closed = RelayPacket::Closed { socket: tunnel.socket, code: ErrorCode::OTHER };
        assert_eq!(harness.control.next().await, Some(closed));
        harness.permits(0).await;
    }

    #[tokio::test]
    async fn each_answer_to_a_tunnel_request_is_counted_under_its_outcome() {
        let open = |id| ClientPacket::IpOpen { id };
        let mut without = start(Config::default(), None, Auth::None, false).await;
        assert_eq!(code(&without.ask(open(1)).await), (1, ErrorCode::UNSUPPORTED));

        let mut harness = start(Config::default(), Some(TestForwarder::new(MTU, 2)), Auth::Required, false).await;
        assert_eq!(code(&harness.ask(open(1)).await), (1, ErrorCode::AUTH_REQUIRED));
        let accepted = harness.ask(ClientPacket::Auth { id: 2, credential: b"ok".to_vec() }).await;
        assert_eq!(accepted, RelayPacket::Ok { id: 2 });
        harness.policy.refuses.store(true, Ordering::SeqCst);
        assert_eq!(code(&harness.ask(open(3)).await), (3, ErrorCode::REFUSED));
        harness.policy.refuses.store(false, Ordering::SeqCst);
        let _tunnel = harness.open(4, 0).await;
        assert_eq!(code(&harness.ask(open(5)).await), (5, ErrorCode::CAPACITY), "one tunnel a session");

        let mut no_stream = start(Config::default(), Some(TestForwarder::new(MTU, 1)), Auth::None, true).await;
        assert_eq!(code(&no_stream.ask(open(1)).await), (1, ErrorCode::NO_STREAM));
        let mut small = start(Config::default(), Some(TestForwarder::new(1279, 1)), Auth::None, false).await;
        assert_eq!(code(&small.ask(open(1)).await), (1, ErrorCode::OTHER));

        use Counter::*;
        let outcomes = [
            IpOpenGiven,
            IpOpenUnsupported,
            IpOpenRefused,
            IpOpenCapacity,
            IpOpenAuthRequired,
            IpOpenNoStream,
            IpOpenOther,
        ];
        let counted = |harness: &Harness| outcomes.map(|outcome| harness.count(outcome));
        assert_eq!(counted(&without), [0, 1, 0, 0, 0, 0, 0]);
        assert_eq!(counted(&harness), [1, 0, 1, 1, 1, 0, 0]);
        assert_eq!(counted(&no_stream), [0, 0, 0, 0, 0, 1, 0]);
        assert_eq!(counted(&small), [0, 0, 0, 0, 0, 0, 1]);
    }

    #[tokio::test]
    async fn a_session_that_gives_its_identity_up_loses_the_tunnels_its_policy_does_not_keep() {
        let mut forwarder = TestForwarder::new(MTU, 1);
        forwarder.ports = 4;
        let mut harness = start(Config::default(), Some(forwarder), Auth::Optional, false).await;
        harness.policy.gives_up.store(true, Ordering::SeqCst);
        let auth = |id| ClientPacket::Auth { id, credential: b"ok".to_vec() };
        assert_eq!(harness.ask(auth(1)).await, RelayPacket::Ok { id: 1 });
        let mut tunnel = harness.open(2, 0).await;
        assert_eq!(tunnel.public, (Some(OWN), PUBLIC_PORTS, 4));

        assert_eq!(harness.ask(ClientPacket::AuthClear { id: 3 }).await, RelayPacket::Ok { id: 3 });
        let closed = RelayPacket::Closed { socket: tunnel.socket, code: ErrorCode::AUTH_REQUIRED };
        assert_eq!(harness.control.next().await, Some(closed));
        // its permit and its addresses were back before the client was told, and its stream ended
        assert_eq!((harness.policy.held(), harness.forwarder.held()), (0, 0));
        assert_eq!(read_frame(&mut tunnel.recv).await, None);
        // so the next tunnel takes its place, its addresses and its public ports
        assert_eq!(harness.ask(auth(4)).await, RelayPacket::Ok { id: 4 });
        assert_eq!(harness.open(5, 0).await.public, (Some(OWN), PUBLIC_PORTS, 4));
    }

    #[tokio::test]
    async fn a_tunnel_whose_client_finishes_its_stream_ends_and_gives_everything_back() {
        let mut harness = tunnelling(1).await;
        let mut tunnel = harness.open(1, 0).await;
        tunnel.send.shutdown().await.unwrap();
        let closed = RelayPacket::Closed { socket: tunnel.socket, code: ErrorCode::OTHER };
        assert_eq!(harness.control.next().await, Some(closed));
        harness.forwarder.holds(0).await;
        harness.permits(0).await;
        // no half close: the relay's side ended with the tunnel
        assert_eq!(read_frame(&mut tunnel.recv).await, None);
    }

    #[tokio::test]
    async fn a_tunnel_whose_client_stops_reading_its_stream_ends_and_gives_everything_back() {
        let mut harness = tunnelling(1).await;
        let mut tunnel = harness.open(1, 0).await;
        // a packet out first, so that its answer passes the flow table and the relay writes it
        tunnel.send(&udp_from(0)).await;
        harness.forwarder.sent(1).await;
        // the side the client sends on stays open, so only the failed write can end the tunnel
        let Tunnel { socket, send: _sending, recv, .. } = tunnel;
        drop(recv);
        assert!(harness.forwarder.deliver(0, toward_client(0, 1, 100)));
        let closed = RelayPacket::Closed { socket, code: ErrorCode::OTHER };
        assert_eq!(harness.control.next().await, Some(closed));
        harness.forwarder.holds(0).await;
        harness.permits(0).await;
    }

    #[tokio::test]
    async fn a_tunnel_ends_with_its_session_however_the_session_ends_and_gives_everything_back() {
        for end in ["client", "dropped", "stop"] {
            let mut harness = tunnelling(1).await;
            let _tunnel = harness.open(1, 0).await;
            assert_eq!(harness.forwarder.held(), 1);
            match end {
                "client" => harness.control.finish().await,
                "dropped" => harness.ended.abort(),
                _ => harness.relay.closing.cancel(),
            }
            harness.forwarder.holds(0).await;
            harness.permits(0).await;
        }
    }

    #[tokio::test]
    async fn a_relay_that_requires_a_credential_opens_a_tunnel_only_after_one() {
        let mut harness = start(Config::default(), Some(TestForwarder::new(MTU, 1)), Auth::Required, false).await;
        assert_eq!(code(&harness.ask(ClientPacket::IpOpen { id: 1 }).await), (1, ErrorCode::AUTH_REQUIRED));
        assert_eq!((harness.policy.held(), harness.forwarder.held()), (0, 0));
        let accepted = harness.ask(ClientPacket::Auth { id: 2, credential: b"ok".to_vec() }).await;
        assert_eq!(accepted, RelayPacket::Ok { id: 2 });
        harness.open(3, 0).await;
    }

    #[tokio::test]
    async fn a_tunnel_the_forwarder_or_the_carrier_cannot_give_is_refused_and_keeps_nothing() {
        let mut full = tunnelling(0).await;
        assert_eq!(code(&full.ask(ClientPacket::IpOpen { id: 1 }).await), (1, ErrorCode::CAPACITY));
        full.permits(0).await;

        let mut small = start(Config::default(), Some(TestForwarder::new(1279, 1)), Auth::None, false).await;
        assert_eq!(code(&small.ask(ClientPacket::IpOpen { id: 1 }).await), (1, ErrorCode::OTHER));
        assert_eq!(small.forwarder.held(), 0);

        let mut no_room = start(Config::default(), Some(TestForwarder::new(MTU, 1)), Auth::None, true).await;
        assert_eq!(code(&no_room.ask(ClientPacket::IpOpen { id: 1 }).await), (1, ErrorCode::NO_STREAM));
        no_room.forwarder.holds(0).await;
        no_room.permits(0).await;
    }

    #[tokio::test]
    async fn a_tunnel_counts_as_one_of_the_session_s_sockets_and_takes_only_its_own_requests() {
        let config = Config { max_sockets_per_session: 1, max_tunnels_per_session: 2, ..Config::default() };
        let mut harness = start(config, Some(TestForwarder::new(MTU, 2)), Auth::None, false).await;
        let mut tunnel = harness.open(1, 0).await;
        assert_eq!(code(&harness.ask(ClientPacket::IpOpen { id: 2 }).await), (2, ErrorCode::CAPACITY));
        assert_eq!(harness.policy.held(), 1);

        let socket = tunnel.socket;
        let other_kinds = [ClientPacket::TcpClose { id: 3, socket }, ClientPacket::UdpClose { id: 3, socket }];
        for request in other_kinds {
            assert_eq!(code(&harness.ask(request).await), (3, ErrorCode::UNKNOWN_SOCKET));
        }
        tunnel.send(&udp_to(SITE)).await;
        assert_eq!(harness.forwarder.sent(1).await.len(), 1);
    }

    #[tokio::test]
    async fn a_session_holds_one_tunnel_by_default_and_one_past_its_ceiling_takes_nothing() {
        let mut harness = tunnelling(2).await;
        let tunnel = harness.open(1, 0).await;
        assert_eq!(code(&harness.ask(ClientPacket::IpOpen { id: 2 }).await), (2, ErrorCode::CAPACITY));
        // refused before the policy and the forwarder are asked
        assert_eq!(*harness.policy.kinds.lock().unwrap(), [SocketKind::IpTunnel]);
        assert_eq!((harness.policy.held(), harness.forwarder.held()), (1, 1));

        let close = ClientPacket::IpClose { id: 3, socket: tunnel.socket };
        assert_eq!(harness.ask(close).await, RelayPacket::Ok { id: 3 });
        harness.permits(0).await;
        let _reopened = harness.open(4, 0).await;
        // the ceiling counts tunnels only
        let bind = ClientPacket::UdpBind { id: 5, local: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)) };
        assert!(matches!(harness.ask(bind).await, RelayPacket::Socket { id: 5, .. }));

        let config = Config { max_tunnels_per_session: 2, ..Config::default() };
        let mut two = start(config, Some(TestForwarder::new(MTU, 3)), Auth::None, false).await;
        let _held = (two.open(1, 0).await, two.open(2, 1).await);
        assert_eq!(code(&two.ask(ClientPacket::IpOpen { id: 3 }).await), (3, ErrorCode::CAPACITY));
        assert_eq!((two.policy.held(), two.forwarder.held()), (2, 2));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_client_that_opens_and_closes_tunnels_without_reading_holds_one_tunnel_s_addresses_at_most() {
        // A tunnel asked to close still holds its addresses until its task ends, and the task may first wait on the
        // client, here on a control stream nobody reads. So the ceiling counts it until then.
        const PAIRS: u32 = 3000;
        let forwarder = TestForwarder::new(MTU, PAIRS as usize);
        let mut harness = start(Config::default(), Some(forwarder), Auth::None, false).await;
        let sent = Duration::from_millis(300);
        let mut most = 0;
        for pair in 0..PAIRS {
            let open = harness.control.send(ClientPacket::IpOpen { id: 2 * pair });
            if timeout(sent, open).await.is_err() {
                break;
            }
            let close = harness.control.send(ClientPacket::IpClose { id: 2 * pair + 1, socket: pair });
            if timeout(sent, close).await.is_err() {
                break;
            }
            most = most.max(harness.forwarder.held());
        }
        for _ in 0..500 {
            tokio::time::sleep(Duration::from_millis(2)).await;
            most = most.max(harness.forwarder.held());
        }
        assert!(most <= 1, "one session held the addresses of {most} tunnels at once");
    }

    #[tokio::test]
    async fn only_an_answer_to_a_flow_the_tunnel_sent_reaches_its_client_and_is_metered() {
        let mut harness = tunnelling(1).await;
        let mut tunnel = harness.open(1, 0).await;
        tunnel.send(&udp_to(SITE)).await;
        harness.forwarder.sent(1).await;

        let answer = toward_client(0, 1, 100);
        let mut other_port = answer.clone();
        other_port[21] += 1;
        let other_source = v4(Ipv4Addr::new(203, 0, 113, 10), CLIENT_V4, UDP, 0, &[], &answer[20..]);
        let other_protocol = v4(SITE, CLIENT_V4, TCP, 0, &[], &answer[20..]);
        for unasked in [other_port, other_source, other_protocol, answer.clone()] {
            assert!(harness.forwarder.deliver(0, unasked));
        }
        assert_eq!(tunnel.next().await, answer);
        eventually(|| harness.count(Counter::IpPacketsDown) == 1).await;
        assert_eq!(harness.count(Counter::IpDroppedUnasked), 3);
        assert_eq!(harness.policy.metered()[1], answer.len());
    }

    #[tokio::test]
    async fn nothing_reaches_a_tunnel_that_sent_nothing() {
        let mut harness = tunnelling(1).await;
        let mut tunnel = harness.open(1, 0).await;
        assert!(harness.forwarder.deliver(0, toward_client(0, 1, 100)));
        eventually(|| harness.count(Counter::IpDroppedUnasked) == 1).await;

        tunnel.send(&udp_to(SITE)).await;
        harness.forwarder.sent(1).await;
        let answer = toward_client(0, 2, 100);
        assert!(harness.forwarder.deliver(0, answer.clone()));
        assert_eq!(tunnel.next().await, answer);
        assert_eq!(harness.policy.metered()[1], answer.len());
    }

    #[tokio::test]
    async fn an_echo_reply_reaches_the_client_only_with_its_request_s_identifier() {
        let mut harness = tunnelling(1).await;
        let mut tunnel = harness.open(1, 0).await;
        tunnel.send(&v4(CLIENT_V4, SITE, ICMP, 0, &[], &icmp(8, 7, &[]))).await;
        harness.forwarder.sent(1).await;

        let reply = v4(SITE, CLIENT_V4, ICMP, 0, &[], &icmp(0, 7, &[]));
        assert!(harness.forwarder.deliver(0, v4(SITE, CLIENT_V4, ICMP, 0, &[], &icmp(0, 8, &[]))));
        assert!(harness.forwarder.deliver(0, reply.clone()));
        assert_eq!(tunnel.next().await, reply);
        assert_eq!(harness.count(Counter::IpDroppedUnasked), 1);
    }

    #[tokio::test]
    async fn a_time_exceeded_about_a_packet_the_tunnel_sent_reaches_its_client() {
        let mut harness = tunnelling(1).await;
        let mut tunnel = harness.open(1, 0).await;
        let sent = udp_to(SITE);
        tunnel.send(&sent).await;
        harness.forwarder.sent(1).await;

        let about_another = v4(CLIENT_V4, SITE, UDP, 0, &[], &ports(54));
        assert!(harness.forwarder.deliver(0, v4(ROUTER, CLIENT_V4, ICMP, 0, &[], &icmp(11, 0, &about_another))));
        let exceeded = v4(ROUTER, CLIENT_V4, ICMP, 0, &[], &icmp(11, 0, &sent[..28]));
        assert!(harness.forwarder.deliver(0, exceeded.clone()));
        assert_eq!(tunnel.next().await, exceeded);
        assert_eq!(harness.count(Counter::IpDroppedUnasked), 1);
    }

    #[tokio::test]
    async fn a_peer_that_answered_a_tunnel_reaches_no_later_tunnel_given_its_address() {
        let mut harness = tunnelling(1).await;
        let mut first = harness.open(1, 0).await;
        first.send(&udp_to(SITE)).await;
        harness.forwarder.sent(1).await;
        assert!(harness.forwarder.deliver(0, toward_client(0, 1, 100)));
        assert_eq!(first.next().await, toward_client(0, 1, 100));
        let close = ClientPacket::IpClose { id: 2, socket: first.socket };
        assert_eq!(harness.ask(close).await, RelayPacket::Ok { id: 2 });

        let mut second = harness.open(3, 0).await;
        assert!(harness.forwarder.deliver(0, toward_client(0, 2, 100)));
        eventually(|| harness.count(Counter::IpDroppedUnasked) == 1).await;
        // the second tunnel's own flow, to another port of the same peer, still gets its answers
        second.send(&v4(CLIENT_V4, SITE, UDP, 0, &[], &ports(54))).await;
        harness.forwarder.sent(2).await;
        let own = v4(SITE, CLIENT_V4, UDP, 0, &[], &ports_back(54));
        assert!(harness.forwarder.deliver(0, own.clone()));
        assert_eq!(second.next().await, own);
        assert_eq!(harness.count(Counter::IpDroppedUnasked), 1);
    }

    #[tokio::test]
    async fn download_batch_bounds_memory_counts_on_success_only_and_frees_idle() {
        let sem = Arc::new(Semaphore::new(QUEUE_BYTES));
        let mut batch = Batch::default();
        assert!(!batch.has_capacity());

        let pkt = vec![0x41u8; 1000];
        while batch.fits(pkt.len()) {
            let permit = sem.clone().try_acquire_many_owned(pkt.len() as u32).unwrap();
            batch.add(&pkt, permit);
            assert!(batch.has_capacity());
            assert!(batch.frames.len() <= BATCH_BYTES);
            assert!(batch.frames.capacity() <= BATCH_BYTES);
        }
        assert_eq!(batch.packets, (BATCH_BYTES / (FRAME_HEAD_BYTES + pkt.len())) as u64);
        assert_eq!(sem.available_permits(), QUEUE_BYTES - batch.packets as usize * pkt.len());

        // Failed write: permits return, `IpPacketsDown` stays 0, and subsequent retry on an open stream starts clean.
        let (mut closed_send, closed_recv) = tokio::io::duplex(64);
        drop(closed_recv);
        let (carrier, _client) = testing::session(IpAddr::from([192, 0, 2, 1]));
        let metrics = Metrics::default();
        assert!(!batch.write(&mut closed_send, &carrier, false, &metrics).await);
        assert_eq!(metrics.get(Counter::IpPacketsDown), 0);
        assert_eq!(sem.available_permits(), QUEUE_BYTES);
        assert!(batch.has_capacity());

        // Busy-to-idle release frees the buffer; a packet over the bound goes alone, and its buffer goes on write.
        batch.free();
        assert!(!batch.has_capacity());
        let (mut open_send, mut open_recv) = tokio::io::duplex(256 * 1024);
        let read = tokio::spawn(async move {
            let mut n = 0usize;
            let mut buf = [0u8; 4096];
            while let Ok(k) = open_recv.read(&mut buf).await {
                if k == 0 {
                    break;
                }
                n += k;
            }
            n
        });
        let jumbo = vec![0x55u8; 65_535];
        assert!(batch.fits(jumbo.len()));
        batch.add(&jumbo, sem.clone().try_acquire_many_owned(jumbo.len() as u32).unwrap());
        assert!(!batch.fits(0), "a packet joined one that is over the bound alone");
        assert!(batch.frames.capacity() > BATCH_BYTES);
        assert!(batch.write(&mut open_send, &carrier, false, &metrics).await);
        assert_eq!(metrics.get(Counter::IpPacketsDown), 1);
        assert!(!batch.has_capacity());
        assert_eq!((batch.packets, sem.available_permits()), (0, QUEUE_BYTES));
        drop(open_send);
        assert_eq!(read.await.unwrap(), FRAME_HEAD_BYTES + jumbo.len());
    }

    // As a UDP socket's: a batch keeps its buffer between the writes of one wake, and a busy tunnel's between wakes.
    #[tokio::test]
    async fn a_batch_that_kept_its_buffer_stays_within_its_bound_for_a_larger_packet() {
        let budget = Arc::new(Semaphore::new(QUEUE_BYTES));
        let place = |bytes: u32| budget.clone().try_acquire_many_owned(bytes).unwrap();
        let (mut stream, _reads) = tokio::io::duplex(1 << 20);
        let (carrier, client) = testing::session(IpAddr::from([192, 0, 2, 1]));
        let (mut batch, metrics) = (Batch::default(), Metrics::default());

        batch.add(&[1; 9000], place(9000));
        assert_eq!(batch.frames.capacity(), FRAME_HEAD_BYTES + 9000);
        // the next packet does not fit beside it, so the writer writes the batch, which keeps its buffer
        assert!(!batch.fits(12_000));
        assert!(batch.write(&mut stream, &carrier, false, &metrics).await);
        assert_eq!(*client.ahead.lock().unwrap(), [None], "the carrier did not run the write, or ran it ahead");
        assert!(batch.has_capacity() && batch.fits(12_000));

        batch.add(&[2; 12_000], place(12_000));
        let (held, room) = (batch.frames.len(), batch.frames.capacity());
        assert!(room <= BATCH_BYTES, "a frame of {held} bytes took a buffer of {room} bytes, over a batch's bound");
        // a second joins it: the buffer is the bound, and stays it
        batch.add(&[3; 100], place(100));
        assert_eq!(batch.frames.capacity(), BATCH_BYTES);
    }

    // As when each packet was a write of its own: a packet keeps its place in the queue until the stream took it, so
    // the queue and the write that waits on a slow client hold `QUEUE_BYTES` together and no more.
    #[tokio::test]
    async fn the_packets_of_a_write_keep_their_places_in_the_queue_until_the_stream_took_it() {
        let budget = Arc::new(Semaphore::new(QUEUE_BYTES));
        let (mut stream, mut client) = tokio::io::duplex(1000);
        let (carrier, _client) = testing::session(IpAddr::from([192, 0, 2, 1]));
        let (mut batch, metrics) = (Batch::default(), Metrics::default());
        for _ in 0..3 {
            batch.add(&[7; 1400], budget.clone().try_acquire_many_owned(1400).unwrap());
        }

        let mut written = std::pin::pin!(batch.write(&mut stream, &carrier, false, &metrics));
        tokio::select! {
            biased;
            _ = &mut written => panic!("the stream took more than it holds"),
            () = std::future::ready(()) => {}
        }
        assert_eq!(budget.available_permits(), QUEUE_BYTES - 3 * 1400, "a place was given back before the write ended");
        let mut frames = [0; 3 * 1402];
        let read = async { tokio::join!(written, client.read_exact(&mut frames)) };
        let (written, read) = timeout(WAIT, read).await.expect("the stream takes the write once the client reads");
        assert!(written && read.is_ok());
        assert_eq!((budget.available_permits(), metrics.get(Counter::IpPacketsDown)), (QUEUE_BYTES, 3));
    }

    // What the limits of the embedding page say of a tunnel: toward a client that reads slowly it holds its queue's
    // 64 KiB beyond what its stream holds. With the places of a write given back before the write ended, and writes
    // of 64 KiB, it held 107 KB there.
    #[tokio::test(start_paused = true)]
    async fn a_tunnel_holds_its_queue_and_no_more_beyond_its_stream_toward_a_client_that_reads_slowly() {
        const PACKET: usize = 1400;
        const FRAME: usize = FRAME_HEAD_BYTES + PACKET;
        const ROUNDS: usize = 300;
        let mut harness = tunnelling(1).await;
        let mut tunnel = harness.open(1, 0).await;
        tunnel.send(&udp_from(0)).await;
        harness.forwarder.sent(1).await;

        // The client reads nothing at first: one packet at a time, each given the time to go as far as it can, until
        // the queue drops one.
        let dropped = || harness.count(Counter::IpDroppedQueueFull) as usize;
        let mut delivered = 0;
        while dropped() == 0 {
            assert!(delivered < 1000, "1000 packets and no drop");
            assert!(harness.forwarder.deliver(0, toward_client(0, delivered as u16, PACKET)));
            delivered += 1;
            eventually(|| harness.forwarder.waiting(0) == 0).await;
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        let stalled = (delivered - dropped()) * FRAME;

        // Then it reads one packet at a time while three more come for each, as on a link slower than the sender.
        let mut most = stalled;
        for round in 1..=ROUNDS {
            tunnel.next().await;
            for _ in 0..3 {
                assert!(harness.forwarder.deliver(0, toward_client(0, delivered as u16, PACKET)));
                delivered += 1;
            }
            eventually(|| harness.forwarder.waiting(0) == 0).await;
            tokio::time::sleep(Duration::from_millis(1)).await;
            most = most.max((delivered - dropped() - round) * FRAME);
        }
        // the queue, and the frame the writer holds while the stream has no room
        let beyond = most.saturating_sub(testing::STREAM_BUFFER);
        assert!(beyond <= QUEUE_BYTES + FRAME, "the tunnel held {beyond} bytes beyond its stream, over its queue");
        assert!(beyond >= QUEUE_BYTES - 2 * FRAME, "the tunnel held {beyond} bytes: its queue never filled");
    }

    #[tokio::test]
    async fn download_writer_coalesces_queued_packets_in_order_and_reduces_writes() {
        let (mut send, mut recv, writes) = testing::recording(256 * 1024);
        let policy = Metered::default();
        let metrics = Metrics::default();
        let budget = Arc::new(Semaphore::new(QUEUE_BYTES));
        let queued_packets = AtomicUsize::new(0);
        let flush = Notify::new();
        let (queue, rx) = mpsc::unbounded_channel();

        const COUNT: usize = 100;
        let expected: Vec<Vec<u8>> = (0..COUNT)
            .map(|i| {
                let mut p = vec![(i & 0xff) as u8; 100];
                p[..2].copy_from_slice(&(i as u16).to_be_bytes());
                p
            })
            .collect();
        for pkt in &expected {
            let permit = budget.clone().try_acquire_many_owned(pkt.len() as u32).unwrap();
            queued_packets.fetch_add(1, Ordering::Relaxed);
            queue.send((pkt.clone(), permit)).unwrap();
        }
        drop(queue);

        let (carrier, _client) = testing::session(IpAddr::from([192, 0, 2, 1]));
        let room = (&budget, MTU.into());
        let metered = |bytes| policy.relayed(Direction::Down, bytes);
        write_downloads((&mut send, &carrier), metered, &metrics, room, &queued_packets, &flush, rx).await;
        drop(send);
        for want in &expected {
            assert_eq!(read_frame(&mut recv).await.as_ref(), Some(want));
        }
        assert!(read_frame(&mut recv).await.is_none());
        // a wake takes 64 packets, of 102 bytes each with their frames
        assert_eq!(writes.sizes(), [64 * 102, 36 * 102]);
        assert_eq!(metrics.get(Counter::IpPacketsDown), COUNT as u64);
        assert_eq!(metrics.get(Counter::BytesDown), (COUNT * 100) as u64);
    }

    #[tokio::test]
    async fn a_packet_with_no_other_waiting_goes_ahead_of_downloads() {
        let mut harness = tunnelling(1).await;
        let mut tunnel = harness.open(1, 0).await;
        tunnel.send(&udp_from(0)).await;
        harness.forwarder.sent(1).await;
        assert!(harness.forwarder.deliver(0, toward_client(0, 0, 1400)));
        tunnel.next().await;
        assert_eq!(harness.client.ahead.lock().unwrap().last(), Some(&Some(FRAME_HEAD_BYTES + 1400)));
    }

    #[tokio::test]
    async fn download_pacing_flushes_pending_batch_first_while_holding_paced_packet_in_queue() {
        let gate = Arc::new(Semaphore::new(0));
        let mut harness = tunnelling(1).await;
        let mut tunnel = harness.open(1, 0).await;
        tunnel.send(&udp_from(0)).await;
        harness.forwarder.sent(1).await;

        *harness.policy.pace_down_gate.lock().unwrap() = Some(gate.clone());
        // Hold packet 0 on `gate` while queuing 1 and 2, then release two permits (`0` and `1`):
        // packet 0 and 1 join one batch, packet 2 is pending in `poll_fn`, so `[0, 1]` must flush
        // immediately while packet 2 stays held in its queue slot.
        assert!(harness.forwarder.deliver(0, toward_client(0, 0, 1400)));
        eventually(|| harness.policy.metered()[1] == 1400).await;
        assert!(harness.forwarder.deliver(0, toward_client(0, 1, 1400)));
        assert!(harness.forwarder.deliver(0, toward_client(0, 2, 1400)));
        eventually(|| harness.forwarder.waiting(0) == 0).await;
        tokio::time::sleep(Duration::from_millis(5)).await;

        gate.add_permits(2);
        let p0 = tunnel.next().await;
        let p1 = tunnel.next().await;
        assert_eq!(u16::from_be_bytes([p0[28], p0[29]]), 0);
        assert_eq!(u16::from_be_bytes([p1[28], p1[29]]), 1);
        eventually(|| harness.count(Counter::IpPacketsDown) == 2).await;

        const MORE: u16 = 150;
        for index in 3..(MORE + 3) {
            assert!(harness.forwarder.deliver(0, toward_client(0, index, 1400)));
        }
        eventually(|| harness.forwarder.waiting(0) == 0).await;
        // Packet 2 holds one `1400` slot across `gate.acquire()`, leaving `QUEUE_BYTES / 1400 - 1` slots for `MORE`.
        let fitted = (QUEUE_BYTES / 1400) as u64;
        assert_eq!(harness.count(Counter::IpDroppedQueueFull), u64::from(MORE) - (fitted - 1));
        assert_eq!(harness.count(Counter::IpPacketsDown), 2);
        assert_eq!(harness.policy.metered()[1] as u64, 3 * 1400);

        gate.add_permits(MORE as usize);
        let mut got = vec![0u16, 1u16];
        for _ in 0..fitted {
            let p = tunnel.next().await;
            got.push(u16::from_be_bytes([p[28], p[29]]));
        }
        assert!(got.windows(2).all(|w| w[0] < w[1]), "{got:?}");
        eventually(|| harness.count(Counter::IpPacketsDown) == fitted + 2).await;
    }

    // As a UDP socket's: a hook that waits is polled on while the write before it waits on the client, so the turn it
    // holds is free once it answers, and the packet it answered for goes out behind that write.
    #[tokio::test]
    async fn a_client_that_does_not_read_one_tunnel_does_not_keep_the_pacing_turn_from_another_tunnel() {
        const PACKET: usize = 1000;
        // 65 frames of 1002 bytes, which leave the stream room for 406 bytes more
        const FIT: usize = testing::STREAM_BUFFER / (FRAME_HEAD_BYTES + PACKET);
        let config = Config { max_tunnels_per_session: 2, ..Config::default() };
        let mut harness = start(config, Some(TestForwarder::new(MTU, 2)), Auth::None, false).await;
        let (mut stalled, mut reading) = (harness.open(1, 0).await, harness.open(2, 1).await);
        stalled.send(&udp_from(0)).await;
        reading.send(&udp_from(1)).await;
        harness.forwarder.sent(2).await;
        let (gate, turn) = (Arc::new(Semaphore::new(FIT)), Arc::new(tokio::sync::Mutex::new(())));
        *harness.policy.pace_down_gate.lock().unwrap() = Some(gate.clone());
        *harness.policy.pace_down_turn.lock().unwrap() = Some(turn.clone());

        for index in 0..FIT as u16 {
            assert!(harness.forwarder.deliver(0, toward_client(0, index, PACKET)));
        }
        eventually(|| harness.count(Counter::IpPacketsDown) == FIT as u64).await;

        // Two more and one token. The first waits for the token and passes. The hook of the second takes the turn and
        // waits for a token, so the relay writes the first, which the full stream does not take.
        for index in [FIT, FIT + 1] {
            assert!(harness.forwarder.deliver(0, toward_client(0, index as u16, PACKET)));
        }
        eventually(|| harness.policy.metered()[1] == (FIT + 1) * PACKET).await;
        gate.add_permits(1);
        eventually(|| harness.policy.metered()[1] == (FIT + 2) * PACKET).await;
        assert!(turn.try_lock().is_err(), "the hook that waits holds the turn");
        assert_eq!(harness.count(Counter::IpPacketsDown), FIT as u64);

        // Tokens for everyone: the hook answers while the write before it still waits, and gives the turn back.
        gate.add_permits(1000);
        assert!(harness.forwarder.deliver(1, toward_client(1, 7, 100)));
        assert_eq!(reading.next().await, toward_client(1, 7, 100));
        assert_eq!(harness.count(Counter::IpPacketsDown), FIT as u64 + 1, "the first tunnel still waits");

        // The first client reads at last: all it was sent comes, in the order it came.
        for index in 0..FIT as u16 + 2 {
            assert_eq!(stalled.next().await, toward_client(0, index, PACKET));
        }
        eventually(|| harness.count(Counter::IpPacketsDown) == FIT as u64 + 3).await;
        assert_eq!(harness.policy.metered()[1], (FIT + 2) * PACKET + 100, "one call for each packet");
    }

    // As a UDP socket's: one packet at a time, the next one 100 us after the client read the last one, comes at 10,000
    // packets a second only while the relay does not pause, so a pause brings one packet and the tunnel is paused
    // only now and then.
    #[tokio::test(start_paused = true)]
    async fn an_exchange_of_one_packet_at_a_time_is_paused_only_now_and_then() {
        const EXCHANGES: u16 = 10_000;
        const ROUND_TRIP: Duration = Duration::from_micros(100);
        let mut harness = tunnelling(1).await;
        let mut tunnel = harness.open(1, 0).await;
        tunnel.send(&udp_from(0)).await;
        harness.forwarder.sent(1).await;

        let start = Instant::now();
        for index in 0..EXCHANGES {
            tokio::time::advance(ROUND_TRIP).await;
            assert!(harness.forwarder.deliver(0, toward_client(0, index, 100)));
            assert_eq!(tunnel.next().await, toward_client(0, index, 100));
        }
        let (took, unpaused) = (start.elapsed(), ROUND_TRIP * u32::from(EXCHANGES));
        assert!(took > unpaused, "the tunnel never counted as busy");
        assert!(took <= unpaused.mul_f64(1.03), "{EXCHANGES} exchanges took {took:?}, and {unpaused:?} with no pause");
    }

    /// A tunnel's writer on a stream of its own, with the test in the place of the forwarder's side.
    struct Writer {
        budget: Arc<Semaphore>,
        queued_packets: Arc<AtomicUsize>,
        flush: Arc<Notify>,
        queue: mpsc::UnboundedSender<(Vec<u8>, OwnedSemaphorePermit)>,
        client: DuplexStream,
    }

    impl Writer {
        /// Starts a writer toward a client whose stream holds `buffer` bytes unread.
        fn start(buffer: usize) -> Self {
            let (mut stream, client) = tokio::io::duplex(buffer);
            let budget = Arc::new(Semaphore::new(QUEUE_BYTES));
            let (queued_packets, flush) = (Arc::new(AtomicUsize::new(0)), Arc::new(Notify::new()));
            let (queue, queued) = mpsc::unbounded_channel();
            let writer = Self {
                budget: budget.clone(),
                queued_packets: queued_packets.clone(),
                flush: flush.clone(),
                queue,
                client,
            };
            tokio::spawn(async move {
                let (policy, metrics, room) = (Metered::default(), Metrics::default(), (&budget, MTU.into()));
                let (carrier, _client) = testing::session(IpAddr::from([192, 0, 2, 1]));
                let to_client = (&mut stream, &carrier);
                let metered = |bytes| policy.relayed(Direction::Down, bytes);
                write_downloads(to_client, metered, &metrics, room, &queued_packets, &flush, queued).await;
            });
            writer
        }

        /// Queues a packet of `bytes` bytes that begins with `index`, as the forwarder's side does.
        fn push(&self, index: u16, bytes: usize) {
            let mut packet = vec![0; bytes];
            packet[..2].copy_from_slice(&index.to_be_bytes());
            let place = self.budget.clone().try_acquire_many_owned(bytes as u32).expect("room in the queue");
            let count = self.queued_packets.fetch_add(1, Ordering::AcqRel) + 1;
            self.queue.send((packet, place)).expect("a writer");
            if queue_needs_flush(count, self.budget.available_permits(), MTU.into()) {
                self.flush.notify_waiters();
            }
        }

        /// What the next packet the client reads begins with.
        async fn next(&mut self) -> u16 {
            let packet = read_frame(&mut self.client).await.expect("a packet");
            u16::from_be_bytes([packet[0], packet[1]])
        }
    }

    // A count that only rose would say, from the 64th packet on, that a wake's worth of packets waits: no pause would
    // begin any more, and a busy tunnel would write each packet alone again.
    #[tokio::test(start_paused = true)]
    async fn the_count_of_queued_packets_is_0_again_after_packets_taken_one_at_a_time() {
        let mut writer = Writer::start(testing::STREAM_BUFFER);
        for index in 0..BATCH_PACKETS as u16 + 6 {
            writer.push(index, 100);
            assert_eq!(writer.next().await, index);
        }
        assert_eq!(writer.queued_packets.load(Ordering::Acquire), 0);
    }

    // The wake of a pause is for a writer that pauses. Packets that reach the threshold while the writer waits on its
    // stream find nobody to wake, so the writer looks at the queue itself before it pauses.
    #[tokio::test(start_paused = true)]
    async fn a_busy_tunnel_whose_queue_is_at_the_threshold_when_a_write_returns_does_not_pause() {
        // a stream that holds 1000 bytes: a write of more waits on the client
        let mut writer = Writer::start(1000);
        // busy: 11 packets in 2 ms
        writer.push(0, 64);
        assert_eq!(writer.next().await, 0);
        tokio::time::sleep(Duration::from_millis(2)).await;
        for index in 1..=10 {
            writer.push(index, 64);
        }
        for index in 1..=10 {
            assert_eq!(writer.next().await, index);
        }
        // It pauses. 20 packets come meanwhile, under the threshold, and their write waits on the client once the
        // pause ended. A wake's worth of packets comes while it waits.
        for index in 11..31 {
            writer.push(index, 100);
        }
        tokio::time::sleep(Duration::from_millis(3)).await;
        for index in 31..31 + BATCH_PACKETS as u16 {
            writer.push(index, 100);
        }
        let reading = Instant::now();
        for index in 11..31 + BATCH_PACKETS as u16 {
            assert_eq!(writer.next().await, index);
        }
        assert_eq!(Instant::now(), reading, "the writer paused with a wake's worth of packets waiting");
    }

    #[tokio::test(start_paused = true)]
    async fn a_tunnel_under_4000_packets_a_second_is_never_paused() {
        let mut harness = tunnelling(1).await;
        let mut tunnel = harness.open(1, 0).await;
        tunnel.send(&udp_from(0)).await;
        harness.forwarder.sent(1).await;

        let start = Instant::now();
        for round in 0..20u16 {
            // two packets a millisecond, each read alone: a pause after the first would hold the second
            for index in [2 * round, 2 * round + 1] {
                assert!(harness.forwarder.deliver(0, toward_client(0, index, 100)));
                assert_eq!(tunnel.next().await, toward_client(0, index, 100));
            }
            assert_eq!(start.elapsed(), Duration::from_millis(round.into()), "the relay slept: the tunnel paused");
            tokio::time::advance(Duration::from_millis(1)).await;
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_busy_tunnel_that_went_quiet_holds_no_batch_buffer() {
        let mut harness = tunnelling(1).await;
        let mut tunnel = harness.open(1, 0).await;
        tunnel.send(&udp_from(0)).await;
        harness.forwarder.sent(1).await;

        // made busy as in `busy_download_wakes_early_for_bursts_with_zero_queue_drops`, a packet at a time
        for index in 0..13u16 {
            match index {
                1 => tokio::time::sleep(Duration::from_millis(2)).await,
                12 => tokio::time::sleep(Duration::from_millis(1)).await,
                _ => {}
            }
            assert!(harness.forwarder.deliver(0, toward_client(0, index, 100)));
            assert_eq!(tunnel.next().await, toward_client(0, index, 100));
        }
        // It pauses. 20 packets come meanwhile and are written at once when the pause ends, and it pauses again with
        // the buffer that held them.
        for index in 13..33 {
            assert!(harness.forwarder.deliver(0, toward_client(0, index, 100)));
        }
        for index in 13..33 {
            assert_eq!(tunnel.next().await, toward_client(0, index, 100));
        }
        let pausing = testing::live();
        // the pause ends on an empty queue
        tokio::time::sleep(Duration::from_millis(3)).await;
        let quiet = testing::live();
        assert!(pausing - quiet >= BATCH_BYTES as isize, "a quiet tunnel gave back {} bytes", pausing - quiet);
    }

    #[tokio::test(start_paused = true)]
    async fn busy_download_wakes_early_for_bursts_with_zero_queue_drops() {
        let mut harness = tunnelling(1).await;
        let mut tunnel = harness.open(1, 0).await;
        tunnel.send(&udp_from(0)).await;
        harness.forwarder.sent(1).await;

        // Prime `is_busy = true` deterministically without sub-ms sleeps (Tokio's timer wheel is 1 ms) or multi-packet
        // `select!` batching ambiguity: reset `Busy.since` with packet 1 after 2 ms, send 10 packets one-by-one at the
        // same instant (`Busy.read = 10`), then 1 ms later packet 12 evaluates 11 packets in 1..2 ms (>= 5,500/s).
        const WARMUP: u16 = 13;
        assert!(harness.forwarder.deliver(0, toward_client(0, 0, 64)));
        let first = tunnel.next().await;
        assert_eq!(u16::from_be_bytes([first[28], first[29]]), 0);
        tokio::time::sleep(Duration::from_millis(2)).await;
        for index in 1..12u16 {
            assert!(harness.forwarder.deliver(0, toward_client(0, index, 64)));
            let packet = tunnel.next().await;
            assert_eq!(u16::from_be_bytes([packet[28], packet[29]]), index);
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
        assert!(harness.forwarder.deliver(0, toward_client(0, 12, 64)));
        let twelfth = tunnel.next().await;
        assert_eq!(u16::from_be_bytes([twelfth[28], twelfth[29]]), 12);
        for _ in 0..3 {
            tokio::task::yield_now().await;
        }
        let paused_at = Instant::now();

        // One packet below threshold stays parked in `BUSY_PAUSE`.
        assert!(harness.forwarder.deliver(0, toward_client(0, WARMUP, 400)));
        for _ in 0..3 {
            tokio::task::yield_now().await;
        }
        assert_eq!(harness.count(Counter::IpPacketsDown), u64::from(WARMUP));
        assert_eq!(Instant::now(), paused_at);

        // Enqueuing 199 more 400 B packets (200 total = 80,000 B > QUEUE_BYTES) hits threshold and wakes early.
        const COUNT: usize = 200;
        for index in (WARMUP + 1)..(WARMUP + COUNT as u16) {
            assert!(harness.forwarder.deliver(0, toward_client(0, index, 400)));
        }
        for expected in WARMUP..(WARMUP + BATCH_PACKETS as u16) {
            let packet = tunnel.next().await;
            assert_eq!(u16::from_be_bytes([packet[28], packet[29]]), expected);
        }
        assert!(Instant::now().saturating_duration_since(paused_at) < BUSY_PAUSE);
        for expected in (WARMUP + BATCH_PACKETS as u16)..(WARMUP + COUNT as u16) {
            let packet = tunnel.next().await;
            assert_eq!(u16::from_be_bytes([packet[28], packet[29]]), expected);
        }
        eventually(|| harness.count(Counter::IpPacketsDown) == u64::from(WARMUP) + COUNT as u64).await;
        assert_eq!(harness.count(Counter::IpDroppedQueueFull), 0);
        assert_eq!(harness.count(Counter::BytesDown), u64::from(WARMUP) * 64 + (COUNT * 400) as u64);
    }

    // On a tunnel whose mtu is over half the queue, a packet may find no room while over half the queue is free: the
    // pause of a busy tunnel then ends at the packet before it, which leaves less room than the mtu. Woken at half
    // the queue alone, the writer slept on, and the second packet was dropped with one packet ahead of it.
    #[tokio::test(start_paused = true)]
    async fn a_packet_over_half_the_queue_is_not_dropped_while_a_busy_tunnel_pauses() {
        const JUMBO_MTU: u16 = 60_000;
        let forwarder = TestForwarder::new(JUMBO_MTU, 1);
        let mut harness = start(Config::default(), Some(forwarder), Auth::None, false).await;
        let RelayPacket::IpTunnel { socket, mtu, .. } = harness.ask(ClientPacket::IpOpen { id: 1 }).await else {
            panic!("the open was not answered with its tunnel");
        };
        assert_eq!(mtu, JUMBO_MTU);
        let stream = harness.client.next_stream().await;
        let (mut send, mut recv) = (stream.send.expect("a tunnel's stream goes both ways"), stream.recv);
        let mut named = [0; 4];
        recv.read_exact(&mut named).await.unwrap();
        assert_eq!(u32::from_be_bytes(named), socket);
        let mut frame = Vec::new();
        ip::encode(&udp_from(0), &mut frame);
        send.write_all(&frame).await.unwrap();
        harness.forwarder.sent(1).await;

        // made busy as in `busy_download_wakes_early_for_bursts_with_zero_queue_drops`
        assert!(harness.forwarder.deliver(0, toward_client(0, 0, 64)));
        assert_eq!(read_frame(&mut recv).await.unwrap().len(), 64);
        tokio::time::sleep(Duration::from_millis(2)).await;
        for index in 1..12u16 {
            assert!(harness.forwarder.deliver(0, toward_client(0, index, 64)));
            assert_eq!(read_frame(&mut recv).await.unwrap().len(), 64);
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
        assert!(harness.forwarder.deliver(0, toward_client(0, 12, 64)));
        assert_eq!(read_frame(&mut recv).await.unwrap().len(), 64);
        for _ in 0..3 {
            tokio::task::yield_now().await;
        }

        // 30,000 bytes leave 35,536 of the queue free, over half of it and under the mtu. 40,000 more need room.
        let paused_at = Instant::now();
        for (index, bytes) in [(13, 30_000), (14, 40_000)] {
            assert!(harness.forwarder.deliver(0, toward_client(0, index, bytes)));
            for _ in 0..3 {
                tokio::task::yield_now().await;
            }
        }
        assert_eq!(read_frame(&mut recv).await.unwrap().len(), 30_000);
        assert_eq!(harness.count(Counter::IpDroppedQueueFull), 0, "dropped with one packet ahead of it");
        assert_eq!(read_frame(&mut recv).await.unwrap().len(), 40_000);
        assert_eq!(Instant::now(), paused_at, "the packets waited for the pause to end");
    }

    #[tokio::test(start_paused = true)]
    async fn busy_pause_wakes_immediately_when_flush_threshold_hits() {
        let (mut send, mut recv, writes) = testing::recording(256 * 1024);
        let policy = Metered::default();
        let metrics = Metrics::default();
        let budget = Arc::new(Semaphore::new(QUEUE_BYTES));
        let queued_packets = Arc::new(AtomicUsize::new(0));
        let flush = Arc::new(Notify::new());
        let (queue, rx) = mpsc::unbounded_channel();

        let b = budget.clone();
        let qp = queued_packets.clone();
        let fl = flush.clone();
        let writer = tokio::spawn(async move {
            let (carrier, _client) = testing::session(IpAddr::from([192, 0, 2, 1]));
            let metered = |bytes| policy.relayed(Direction::Down, bytes);
            write_downloads((&mut send, &carrier), metered, &metrics, (&b, MTU.into()), &qp, &fl, rx).await;
        });

        let push = |seq: u16, len: usize| {
            let mut pkt = vec![0x30u8; len];
            pkt[..2].copy_from_slice(&seq.to_be_bytes());
            let permit = budget.clone().try_acquire_many_owned(len as u32).unwrap();
            queued_packets.fetch_add(1, Ordering::Release);
            queue.send((pkt, permit)).unwrap();
        };

        // 1 packet initializes `Busy.since`, then 2 ms later 10 packets (`5,000/s`) set `is_busy = true`.
        push(0, 64);
        assert_eq!(read_frame(&mut recv).await.as_deref().map(|p| &p[..2]), Some(&0u16.to_be_bytes()[..]));
        tokio::time::sleep(Duration::from_millis(2)).await;
        for seq in 1..=10u16 {
            push(seq, 64);
        }
        for _ in 1..=10 {
            assert!(read_frame(&mut recv).await.is_some());
        }
        // Let `write_downloads` finish `Busy::read` and park on `BUSY_PAUSE` (`500 us`).
        tokio::task::yield_now().await;
        tokio::task::yield_now().await;
        let writes_before = writes.count();
        let paused_at = Instant::now();

        // One packet below threshold stays parked without flushing.
        push(11, 1400);
        tokio::task::yield_now().await;
        tokio::task::yield_now().await;
        assert_eq!(writes.count(), writes_before);
        assert_eq!(Instant::now(), paused_at);

        // Enqueue remaining 24 packets (25 x 1400 B = 35,000 B > QUEUE_BYTES / 2) and notify without advancing clock.
        for seq in 12..36u16 {
            push(seq, 1400);
        }
        flush.notify_waiters();

        for seq in 11..36u16 {
            let p = read_frame(&mut recv).await.unwrap();
            assert_eq!(u16::from_be_bytes([p[0], p[1]]), seq);
        }
        assert!(Instant::now().saturating_duration_since(paused_at) < BUSY_PAUSE);
        // 25 packets of 1402 bytes with their frames, 11 to a write
        assert_eq!(writes.sizes()[writes_before..], [11 * 1402, 11 * 1402, 3 * 1402]);
        drop(queue);
        writer.await.unwrap();
    }

    // The other half of the wake below the mtu: the forwarder's side wakes a writer that pauses, and finds nobody to
    // wake while the writer waits on its stream. A packet queued then leaves less room than the mtu with over half
    // the queue free, so the writer must look at the mtu itself before it pauses, or the next large packet is dropped
    // with one packet ahead of it.
    #[tokio::test(start_paused = true)]
    async fn a_packet_queued_during_a_write_is_taken_before_a_busy_tunnel_of_a_large_mtu_pauses() {
        const JUMBO_MTU: u16 = 60_000;
        let forwarder = TestForwarder::new(JUMBO_MTU, 1);
        let mut harness = start(Config::default(), Some(forwarder), Auth::None, false).await;
        let RelayPacket::IpTunnel { socket, mtu, .. } = harness.ask(ClientPacket::IpOpen { id: 1 }).await else {
            panic!("the open was not answered with its tunnel");
        };
        assert_eq!(mtu, JUMBO_MTU);
        let stream = harness.client.next_stream().await;
        let (mut send, mut recv) = (stream.send.expect("a tunnel's stream goes both ways"), stream.recv);
        let mut named = [0; 4];
        recv.read_exact(&mut named).await.unwrap();
        assert_eq!(u32::from_be_bytes(named), socket);
        let mut frame = Vec::new();
        ip::encode(&udp_from(0), &mut frame);
        send.write_all(&frame).await.unwrap();
        harness.forwarder.sent(1).await;

        // made busy as in `a_packet_over_half_the_queue_is_not_dropped_while_a_busy_tunnel_pauses`
        assert!(harness.forwarder.deliver(0, toward_client(0, 0, 64)));
        assert_eq!(read_frame(&mut recv).await.unwrap().len(), 64);
        tokio::time::sleep(Duration::from_millis(2)).await;
        for index in 1..12u16 {
            assert!(harness.forwarder.deliver(0, toward_client(0, index, 64)));
            assert_eq!(read_frame(&mut recv).await.unwrap().len(), 64);
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
        assert!(harness.forwarder.deliver(0, toward_client(0, 12, 64)));
        assert_eq!(read_frame(&mut recv).await.unwrap().len(), 64);
        let turns = || async {
            for _ in 0..5 {
                tokio::task::yield_now().await;
            }
        };
        turns().await;

        // 40,000 bytes go into the stream, which holds 64 KiB. The 30,000 behind them do not fit: their write waits
        // on the client. 30,000 more are queued meanwhile: nobody pauses, so the wake wakes nobody.
        let paused_at = Instant::now();
        for (index, bytes) in [(13, 40_000), (14, 30_000), (15, 30_000)] {
            assert!(harness.forwarder.deliver(0, toward_client(0, index, bytes)));
            turns().await;
        }
        assert_eq!(harness.count(Counter::IpDroppedQueueFull), 0);
        // The client reads the first: the write that waited ends, with 30,000 bytes queued, 35,536 of the queue free.
        assert_eq!(read_frame(&mut recv).await.unwrap().len(), 40_000);
        turns().await;
        // 40,000 more need room, which they have only if the writer took the queued packet in place of pausing.
        assert!(harness.forwarder.deliver(0, toward_client(0, 16, 40_000)));
        turns().await;
        assert_eq!(Instant::now(), paused_at, "the clock moved: the test no longer shows what the writer did");
        assert_eq!(harness.count(Counter::IpDroppedQueueFull), 0, "dropped with one packet ahead of it");
        for bytes in [30_000, 30_000, 40_000] {
            assert_eq!(read_frame(&mut recv).await.unwrap().len(), bytes);
        }
    }
}
