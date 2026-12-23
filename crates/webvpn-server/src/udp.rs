//! A UDP socket: the socket the relay holds for a client, and the two pumps between it and the client.

use std::collections::HashMap;
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::AtomicUsize;
use std::sync::{Arc, Mutex};

use anyhow::{anyhow, bail, Result};
use socket2::{SockAddr, SockRef};
use tokio::io::AsyncWriteExt;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::time::Instant;
use tracing::debug;
use webvpn_proto::{ClientPacket, ErrorCode, RelayPacket, UdpOption, UdpPacket, MAX_UDP_PAYLOAD_BYTES};

use crate::batch::{pace, Busy, BATCH_PACKETS as BATCH_DATAGRAMS, BUSY_PAUSE};
use crate::flow::UDP_LIFE;
use crate::hairpin::{Hairpin, Lease};
use crate::metrics::{Counter, Metrics};
use crate::policy::{Direction, Proto, Refusal, Session};
use crate::session::{error, read_upload_stream, QueuedDatagram, SessionHandle, UdpCarrier, PER_SOCKET_CHANNEL_BUFFER};
use crate::tcp::MAX_CLIENT_SOCKET_BUFFER_BYTES;
use crate::transport::{open_udp_bi_with_prefix, open_uni_with_prefix, SendHalf, Transport};

/// Tries at locking the port of a port-0 bind: another socket on the host can take the port between the disconnect
/// that frees it and the bind that locks it.
#[cfg(any(target_os = "linux", target_os = "android"))]
const UDP_PORT_LOCK_ATTEMPTS: usize = 3;

/// The addresses and ports one socket remembers sending to: the most a hash table of 2048 slots holds. One and the
/// time it was last sent to take 40 bytes and a slot one more, so a socket at the ceiling holds about 82 KiB for them,
/// 83,976 bytes measured, and 71,680 bytes more for a moment while it makes room.
const MAX_ASKED: usize = 1792;

/// The most framed bytes a socket's download writes to the stream at once: a frame that would pass it goes in the
/// next write, and a frame larger than that alone.
const BATCH_BYTES: usize = 64 * 1024;
/// The most a frame adds to its payload: the frame's length, the socket id, an IPv6 address with its tag and port,
/// and the payload's length.
const FRAME_HEAD_BYTES: usize = 4 + 4 + 19 + 4;

/// Runs a socket a client asked for. `requests` yields its `UdpBind` first. `datagrams` yields the client's packets
/// for this socket that came outside its own stream, and `queue` is where the socket puts the ones its stream
/// brings.
pub(crate) async fn bind<T: Transport, S: Session>(
    session: Arc<SessionHandle<T, S>>,
    socket: u32,
    mut requests: mpsc::Receiver<ClientPacket>,
    mut datagrams: mpsc::Receiver<QueuedDatagram>,
    queue: mpsc::Sender<QueuedDatagram>,
) -> Result<()> {
    let Some(ClientPacket::UdpBind { id, local }) = requests.recv().await else {
        bail!("a UDP socket's first request is not its bind");
    };
    let allowed = session.policy.check_bind(Proto::Udp, local);
    if let Err(refusal) = allowed.and_then(|()| crate::tunnel::check_bind(&session.relay, local)) {
        session.refuse_opening(socket, id, refusal).await;
        bail!("a UDP bind was refused");
    }
    let hairpin = &session.relay.hairpin;
    // The record after the socket, so it goes before the system frees the port.
    let (udp, bound, bound_port) = match hairpin.bind_on_record(Proto::Udp, local, || bind_port_locked(local)).await {
        Ok(bound) => bound,
        Err(refusal) => {
            let code = refusal.code.0;
            session.refuse_opening(socket, id, refusal).await;
            bail!("a UDP bind failed: code {code}");
        }
    };
    let (metrics, transport) = (&session.relay.metrics, &*session.transport);

    let reply = RelayPacket::Socket { id, socket, local: hairpin.public_spelling(bound), remote: None };
    let (mut stream, upload) = match session.udp_carrier {
        UdpCarrier::Bidi => {
            session.reply(reply).await;
            match open_udp_bi_with_prefix(&session, socket).await {
                Ok((send, recv)) => (Some(send), Some(recv)),
                Err(failure) => {
                    debug!(socket, "a UDP socket's stream did not open, so it falls back to datagrams: {failure:#}");
                    (None, None)
                }
            }
        }
        UdpCarrier::UniStreamRequired => match open_uni_with_prefix(&session, socket).await {
            Ok(send) => {
                session.reply(reply).await;
                (Some(send), None)
            }
            Err(_) => {
                // the port is free before the client is told, as after a close
                drop(bound_port);
                drop(udp);
                let refusal = Refusal::new(ErrorCode::NO_STREAM, "the socket's stream could not be opened in time");
                session.refuse_opening(socket, id, refusal).await;
                bail!("a UDP socket's stream did not open");
            }
        },
    };

    let connected = Connected::default();
    let lease = || connected.lock().unwrap().and_then(|(_, lease)| lease);
    let asked = Mutex::new(Asked::default());

    let mut download = Box::pin(async {
        let mut buffer = vec![0; MAX_UDP_PAYLOAD_BYTES];
        let mut batch = Batch::default();
        let (mut busy, turn) = (Busy::new(Instant::now()), AtomicUsize::new(0));
        loop {
            // Release a retained batch buffer before parking idle: busy sockets that went quiet and sockets that
            // stopped on BATCH_DATAGRAMS probe once without waiting and free it on WouldBlock.
            let mut next = if batch.has_capacity() {
                tokio::task::coop::consume_budget().await;
                match udp.try_recv_from(&mut buffer) {
                    Ok(received) => Some(received),
                    Err(failure) if failure.kind() == ErrorKind::WouldBlock => {
                        batch.free();
                        None
                    }
                    Err(failure) => {
                        debug!(socket, "a UDP receive failed: {:?}", failure.kind());
                        continue;
                    }
                }
            } else {
                None
            };
            if next.is_none() {
                next = match udp.recv_from(&mut buffer).await {
                    Ok(received) => Some(received),
                    Err(failure) => {
                        debug!(socket, "a UDP receive failed: {:?}", failure.kind());
                        continue;
                    }
                };
            }
            // What the socket holds already is read without waiting, at most a batch, and written in one write, in
            // the order it came.
            let (mut taken, mut emptied) = (0, false);
            while let Some((size, from)) = next.take() {
                taken += 1;
                // The policy first, so that one that takes everything costs nothing more here.
                if !session.policy.takes_unasked_udp() && !asked.lock().unwrap().answers(from, Instant::now()) {
                    metrics.count(Counter::UdpDroppedUnasked);
                } else {
                    if !batch.fits(size) && !batch.write(stream.as_mut(), transport, false, metrics, socket).await {
                        return;
                    }
                    metrics.add(Counter::BytesDown, size as u64);
                    let paced = session.send_down(socket, size, &turn);
                    if !pace(paced, batch.write(stream.as_mut(), transport, false, metrics, socket)).await {
                        metrics.count(Counter::UdpDeliverFailed);
                        return;
                    }
                    if lease().is_some_and(|lease| !hairpin.is_live(&lease)) && udp.peer_addr().is_ok() {
                        debug!(socket, "the relay socket a UDP socket is connected to closed, so it closes too");
                        batch.write(stream.as_mut(), transport, false, metrics, socket).await;
                        return;
                    }
                    let remote = Some(hairpin.public_spelling(from));
                    let packet = UdpPacket { socket, remote, data: &buffer[..size] };
                    if stream.is_some() {
                        batch.add(&packet);
                    } else {
                        let mut frame = Vec::new();
                        packet.encode(&mut frame);
                        match transport.send_datagram(frame) {
                            Ok(()) => metrics.add(Counter::UdpBytesDelivered, size as u64),
                            Err(failure) => {
                                metrics.count(Counter::UdpDroppedSend);
                                debug!(socket, "a UDP datagram toward the client was dropped: {failure:#}");
                            }
                        }
                    }
                }
                if taken == BATCH_DATAGRAMS {
                    break;
                }
                // One unit of tokio's budget for each datagram, as an awaited read spends, so that a socket its peers
                // keep full yields to the session's other tasks as often as before.
                tokio::task::coop::consume_budget().await;
                next = match udp.try_recv_from(&mut buffer) {
                    Ok(received) => Some(received),
                    Err(failure) if failure.kind() == ErrorKind::WouldBlock => {
                        emptied = true;
                        None
                    }
                    Err(failure) => {
                        debug!(socket, "a UDP receive failed: {:?}", failure.kind());
                        None
                    }
                };
            }
            if stream.is_some() {
                if !batch.write(stream.as_mut(), transport, emptied, metrics, socket).await {
                    return;
                }
                let is_busy = busy.read(taken, Instant::now());
                if !is_busy && emptied {
                    batch.free();
                }
                // A busy socket read empty waits before it reads again. One that stopped on its bound reads on at once.
                if is_busy && emptied {
                    tokio::time::sleep(BUSY_PAUSE).await;
                }
            }
        }
    });

    let mut upload_pump = Box::pin(async {
        // packets taken since the pump last yielded here, which the loop below gives the reason for
        let mut taken = 0;
        while let Some(queued) = datagrams.recv().await {
            taken += 1;
            if taken == PER_SOCKET_CHANNEL_BUFFER {
                taken = 0;
                tokio::task::yield_now().await;
            }
            // The reservation lives to the end of this pass, so the session's budget gets the bytes back only once
            // the packet is sent.
            let QueuedDatagram { socket: named, remote, data, reservation: _reservation } = queued;
            if named != socket {
                metrics.count(Counter::UdpUploadIdMismatch);
                continue;
            }
            let peer = udp.peer_addr().ok();
            let is_connected = peer.is_some();
            let (sent, sent_to) = if let Some(peer) = peer {
                session.policy.relayed(Direction::Up, data.len()).await;
                (send_revalidated(&udp, None, lease, hairpin, &data).await, (peer, None))
            } else {
                let Some(remote) = remote else {
                    debug!(socket, "a packet with no destination, on a socket with no peer, was dropped");
                    continue;
                };
                let route = match crate::hairpin::route(hairpin, &*session.policy, Proto::Udp, remote) {
                    Ok(route) => route,
                    Err(refusal) => {
                        debug!(socket, code = refusal.code.0, "a packet to a refused destination was dropped");
                        continue;
                    }
                };
                session.policy.relayed(Direction::Up, data.len()).await;
                let sent = send_revalidated(&udp, Some(route.dial), || route.lease, hairpin, &data).await;
                (sent, (route.dial, route.lease))
            };
            match sent {
                LeaseSend::Sent(sent) => {
                    // Noted before the next await, so that no answer is read before it, and only while the session
                    // takes answers only, so that a policy that takes everything costs nothing more here.
                    if !session.policy.takes_unasked_udp() {
                        // a connect while the datagram waited moved its peer
                        let (to, onto) = match is_connected {
                            true => connected.lock().unwrap().unwrap_or(sent_to),
                            false => sent_to,
                        };
                        let (mut noted, now) = (asked.lock().unwrap(), Instant::now());
                        noted.sent(to, now);
                        // A relay socket bound on every address, which the relay reaches at a loopback address,
                        // answers a socket bound to one address from that address.
                        if !bound.ip().is_unspecified() && onto.is_some_and(|onto| hairpin.binds_every(&onto)) {
                            noted.sent(SocketAddr::new(bound.ip(), to.port()), now);
                        }
                    }
                    metrics.add(Counter::BytesUp, sent as u64);
                    metrics.add(Counter::UdpBytesDelivered, sent as u64);
                }
                LeaseSend::Stale if is_connected => {
                    debug!(socket, "the relay socket a UDP socket is connected to closed, so it closes too");
                    return;
                }
                LeaseSend::Stale => debug!(socket, "a packet to a relay socket that closed was dropped"),
                LeaseSend::Failed(failure) => {
                    metrics.count(Counter::UdpSendFailed);
                    debug!(socket, "a UDP send failed: {:?}", failure.kind());
                }
            }
        }
    });

    let mut upload_reader = Box::pin(async {
        if let Some(upload) = upload {
            let mut upload = session.uploads.count(upload);
            if let Err(failure) = read_upload_stream(&mut upload, &queue, &session.upload_budget, metrics).await {
                debug!(socket, "a UDP socket's upload half ended: {failure:#}");
            }
        }
        std::future::pending::<()>().await
    });

    // A reply waits in a branch of its own, so a client that stops reading its control stream holds up this
    // socket's requests and never its pumps.
    let mut staged: Option<RelayPacket> = None;
    let mut closing = None;
    // set when the socket ends without the client asking, which the client is then told
    let mut ended_alone = None;
    let ended = loop {
        // Polled in this order: the upload pump comes before the upload reader, which yields to it on a full queue
        // (within `session::UPLOAD_HOLD`) so that the pump drains it first. It also comes before the download, whose
        // reads spend tokio's budget for the task and would leave the pump none while the download is busy. The pump's
        // takes spend that budget too, and the session's main loop can refill the queue from another task while the
        // pump drains it, so the pump yields after each queue's worth of packets: it never takes more of a poll than
        // its queue holds, and the download keeps the rest of the budget.
        tokio::select! {
            biased;
            request = requests.recv(), if staged.is_none() => match request {
                Some(ClientPacket::UdpClose { id, .. }) => {
                    closing = Some(id);
                    break Ok(());
                }
                Some(ClientPacket::UdpConnect { id, remote, .. }) => {
                    staged = Some(answer(id, connect(&udp, hairpin, &*session.policy, &connected, remote).await));
                    #[cfg(not(any(target_os = "linux", target_os = "android")))]
                    if !address_kept(&udp, bound) {
                        session.reply(staged.take().expect("a reply is staged")).await;
                        ended_alone = Some(ErrorCode::ADDRESS_NOT_AVAILABLE);
                        break Ok(());
                    }
                }
                Some(ClientPacket::UdpDisconnect { id, .. }) => {
                    let (disconnected, lost_port) = disconnect(&udp, bound, &connected);
                    if lost_port {
                        // answered here, since the branch that sends staged replies ends with the loop
                        session.reply(answer(id, disconnected)).await;
                        ended_alone = Some(ErrorCode::ADDRESS_NOT_AVAILABLE);
                        break Ok(());
                    }
                    if disconnected.is_ok() {
                        metrics.count(Counter::UdpDisconnects);
                    }
                    staged = Some(answer(id, disconnected));
                }
                Some(ClientPacket::UdpSetOption { id, option, .. }) => {
                    staged = Some(answer(id, set_option(&udp, &*session.policy, option)));
                }
                // the session hands a socket only the requests of its kind
                Some(_) => {}
                None => break Ok(()),
            },
            permit = session.replies.reserve(), if staged.is_some() => match permit {
                Ok(permit) => permit.send(staged.take().expect("a reply is staged")),
                Err(_) => break Err(anyhow!("the session's control stream closed")),
            },
            () = &mut upload_pump => {
                ended_alone = Some(ErrorCode::OTHER);
                break Ok(());
            }
            () = &mut download => {
                ended_alone = Some(ErrorCode::OTHER);
                break Ok(());
            }
            () = &mut upload_reader => unreachable!("the upload reader waits forever once its stream ends"),
        }
    };

    drop(download);
    if closing.is_some() {
        if let Some(stream) = stream.as_mut() {
            stream.abandon();
        }
    }
    drop((upload_pump, upload_reader));
    // The port is free before the close is answered, so a client may bind it again at once.
    drop(bound_port);
    drop(udp);
    session.release(socket);
    if let Some(id) = closing {
        session.reply(RelayPacket::Ok { id }).await;
    }
    if let Some(code) = ended_alone {
        session.reply(RelayPacket::Closed { socket, code }).await;
    }
    session.answer_left(&mut requests).await;
    ended
}

/// Datagrams framed for a socket's stream, which go to it in one write.
#[derive(Default)]
struct Batch {
    frames: Vec<u8>,
    datagrams: u64,
    payload: u64,
}

impl Batch {
    fn has_capacity(&self) -> bool {
        self.frames.capacity() > 0
    }

    /// Whether the frame of a payload of `size` bytes goes in with the frames held. Any frame goes into an empty batch.
    fn fits(&self, size: usize) -> bool {
        self.frames.is_empty() || self.frames.len() + FRAME_HEAD_BYTES + size <= BATCH_BYTES
    }

    fn add(&mut self, packet: &UdpPacket) {
        // Room is taken exactly, for one frame in an empty batch and up to the bound once a second one joins it. Left
        // to grow by itself the buffer doubles, past the bound when it was kept from a frame of over half the bound.
        let room = match self.frames.is_empty() {
            true => FRAME_HEAD_BYTES + packet.data.len(),
            false => BATCH_BYTES.saturating_sub(self.frames.len()),
        };
        self.frames.reserve_exact(room);
        packet.encode_framed(&mut self.frames);
        self.datagrams += 1;
        self.payload += packet.data.len() as u64;
    }

    /// Writes the frames held, if any, `ahead` of the session's downloads or in turn, and says whether the stream took
    /// them. A failed write counts every datagram of the write as lost, whatever part of it the stream took.
    async fn write<W: SendHalf>(
        &mut self,
        stream: Option<&mut W>,
        transport: &impl Transport,
        ahead: bool,
        metrics: &Metrics,
        socket: u32,
    ) -> bool {
        let (Some(stream), false) = (stream, self.frames.is_empty()) else {
            return true;
        };
        let ahead = ahead.then_some(self.frames.len());
        let written = transport.write(ahead, stream.write_all(&self.frames)).await;
        match &written {
            Ok(()) => metrics.add(Counter::UdpBytesDelivered, self.payload),
            Err(failure) => {
                metrics.add(Counter::UdpDeliverFailed, self.datagrams);
                debug!(socket, "a UDP socket's stream write failed: {:?}", failure.kind());
            }
        }
        if self.frames.capacity() > BATCH_BYTES {
            self.frames = Vec::new();
        } else {
            self.frames.clear();
        }
        (self.datagrams, self.payload) = (0, 0);
        written.is_ok()
    }

    /// Gives back the memory of the frames, as a socket that is not busy does after each write.
    fn free(&mut self) {
        self.frames = Vec::new();
    }
}

/// Binds as BSD does: port 0 takes a free port, any other port is bound exactly or refused. A named port is never
/// swapped for a free one: the policy decides which ports a client may bind, and the system refuses one that is
/// taken. The port stays the socket's through a later disconnect.
#[cfg(any(target_os = "linux", target_os = "android"))]
async fn bind_port_locked(local: SocketAddr) -> std::io::Result<(UdpSocket, SocketAddr)> {
    let mut attempt = 1;
    loop {
        let udp = UdpSocket::bind(local).await?;
        let bound = udp.local_addr()?;
        // A named port is locked already, and a second bind of a bound socket fails with EINVAL.
        if local.port() != 0 {
            return Ok((udp, bound));
        }
        // Only a bind that names its port locks it: a port-0 socket loses its port on a later disconnect, so the
        // port it was given is bound again by number.
        match kernel_disconnect(&udp).and_then(|()| SockRef::from(&udp).bind(&SockAddr::from(bound))) {
            Ok(()) => return Ok((udp, bound)),
            Err(failure) if failure.kind() == ErrorKind::AddrInUse && attempt < UDP_PORT_LOCK_ATTEMPTS => attempt += 1,
            Err(failure) => return Err(failure),
        }
    }
}

// macOS 27.2.1, measured 2026-11-28: a port-0 bind keeps its port through a disconnect, connected or not, and a
// second bind of a bound socket fails with EINVAL.
#[cfg(not(any(target_os = "linux", target_os = "android", windows)))]
async fn bind_port_locked(local: SocketAddr) -> std::io::Result<(UdpSocket, SocketAddr)> {
    let udp = UdpSocket::bind(local).await?;
    let bound = udp.local_addr()?;
    Ok((udp, bound))
}

// Windows Server 2025, measured 2026-12-11: a bind keeps its port and its address through a disconnect, and a second
// bind of a bound socket fails with WSAEINVAL.
#[cfg(windows)]
async fn bind_port_locked(local: SocketAddr) -> std::io::Result<(UdpSocket, SocketAddr)> {
    use socket2::{Domain, Protocol, Socket, Type};
    let socket = Socket::new(Domain::for_address(local), Type::DGRAM, Some(Protocol::UDP))?;
    crate::windows::own_port(SockRef::from(&socket), local)?;
    socket.set_nonblocking(true)?;
    socket.bind(&local.into()).map_err(crate::windows::bind_failure)?;
    let udp = UdpSocket::from_std(socket.into())?;
    let bound = udp.local_addr()?;
    Ok((udp, bound))
}

/// Drops the socket's peer, as connect(2) with AF_UNSPEC does (udp(7)).
fn kernel_disconnect(udp: &UdpSocket) -> std::io::Result<()> {
    // SAFETY: `try_init` zeroes the storage, so it holds a whole address whose family is AF_UNSPEC.
    let (_, unspecified) = unsafe { SockAddr::try_init(|_, _| Ok(())) }?;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    match SockRef::from(udp).connect(&unspecified) {
        // some systems report EAFNOSUPPORT once they have dropped the peer already
        Err(failure) if failure.raw_os_error() == Some(libc::EAFNOSUPPORT) => Ok(()),
        done => done,
    }
    // macOS 27.2.1, measured 2026-11-28: the call drops the peer, then fails with EINVAL (EADDRNOTAVAIL for an IPv6
    // socket with an IPv4 peer), and fails with EINVAL on a socket with no peer. Windows Server 2025, measured
    // 2026-12-11: the call drops the peer and succeeds, and fails with WSAEAFNOSUPPORT on a socket with no peer.
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    match SockRef::from(udp).connect(&unspecified) {
        Err(_) if udp.peer_addr().is_err() => Ok(()),
        done => done,
    }
}

/// The peer a socket is connected to, and the lease of the route to it when that route leads to a socket bound on this
/// relay.
type Connected = Mutex<Option<(SocketAddr, Option<Lease>)>>;

/// Drops the socket's peer, and says whether the socket lost its address or port doing so, in which case it must
/// close alone: the client was told that address and port.
fn disconnect(udp: &UdpSocket, bound: SocketAddr, connected: &Connected) -> (Result<(), Refusal>, bool) {
    if udp.peer_addr().is_err() {
        // never connected, or disconnected already: a disconnect now would free the port
        return (Ok(()), false);
    }
    if let Err(failure) = kernel_disconnect(udp) {
        return (Err(Refusal::from_io(&failure)), false);
    }
    // the peer and its lease go only once the system dropped the peer
    *connected.lock().unwrap() = None;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        if udp.local_addr().is_ok_and(|local| local.port() == bound.port()) {
            return (Ok(()), false);
        }
        match SockRef::from(udp).bind(&SockAddr::from(bound)) {
            Ok(()) => (Ok(()), false),
            Err(failure) => (Err(Refusal::from_io(&failure)), true),
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    (Ok(()), !address_kept(udp, bound))
}

/// `target` in the spelling the socket's family takes. macOS 27.2.1, measured 2026-11-28: an IPv6 socket refuses an
/// IPv4 address with EINVAL, in sendto and connect alike, and takes its IPv4-mapped spelling.
#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn in_family(udp: &UdpSocket, target: SocketAddr) -> SocketAddr {
    match target {
        SocketAddr::V4(v4) if udp.local_addr().is_ok_and(|local| local.is_ipv6()) => {
            SocketAddr::from((v4.ip().to_ipv6_mapped(), v4.port()))
        }
        _ => target,
    }
}

/// Whether the socket still has the address and port it was bound to. macOS 27.2.1, measured 2026-11-28: a
/// disconnect keeps the port and puts back the unspecified address, and a connect of a connected socket first
/// disconnects it, so a socket bound to one address can come out of either on another address.
#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn address_kept(udp: &UdpSocket, bound: SocketAddr) -> bool {
    udp.local_addr().is_ok_and(|local| {
        local.port() == bound.port() && (bound.ip().is_unspecified() || local.ip() == bound.ip())
    })
}

async fn connect<S: Session>(
    udp: &UdpSocket,
    hairpin: &Hairpin,
    policy: &S,
    connected: &Connected,
    remote: SocketAddr,
) -> Result<(), Refusal> {
    let route = crate::hairpin::route(hairpin, policy, Proto::Udp, remote)?;
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let route = crate::hairpin::Route { dial: in_family(udp, route.dial), ..route };
    udp.connect(route.dial).await.map_err(|failure| Refusal::from_io(&failure))?;
    *connected.lock().unwrap() = Some((route.dial, route.lease));
    Ok(())
}

fn set_option<S: Session>(udp: &UdpSocket, policy: &S, option: UdpOption) -> Result<(), Refusal> {
    let buffer = |bytes: u32| (bytes as usize).min(MAX_CLIENT_SOCKET_BUFFER_BYTES);
    let applied = match option {
        // Whether a datagram leaves as a broadcast is up to the system at send time, not to a destination the policy
        // can be asked about (a network's broadcast address looks like any other), so broadcast goes on only for a
        // policy that lets the limited broadcast address through.
        UdpOption::Broadcast(on) => {
            if on {
                policy.check_egress(Proto::Udp, SocketAddr::from((Ipv4Addr::BROADCAST, 0)))?;
            }
            udp.set_broadcast(on)
        }
        UdpOption::Ttl(ttl) => udp.set_ttl(ttl),
        UdpOption::MulticastTtlV4(ttl) => udp.set_multicast_ttl_v4(ttl),
        UdpOption::MulticastLoopV4(on) => udp.set_multicast_loop_v4(on),
        UdpOption::MulticastLoopV6(on) => udp.set_multicast_loop_v6(on),
        UdpOption::AddMembershipV4 { group, interface } => {
            policy.check_egress(Proto::Udp, SocketAddr::from((group, 0)))?;
            udp.join_multicast_v4(group, interface)
        }
        UdpOption::DropMembershipV4 { group, interface } => udp.leave_multicast_v4(group, interface),
        UdpOption::AddMembershipV6 { group, interface } => {
            policy.check_egress(Proto::Udp, SocketAddr::from((group, 0)))?;
            udp.join_multicast_v6(&group, interface)
        }
        UdpOption::DropMembershipV6 { group, interface } => udp.leave_multicast_v6(&group, interface),
        UdpOption::SendBufferSize(bytes) => SockRef::from(udp).set_send_buffer_size(buffer(bytes)),
        UdpOption::RecvBufferSize(bytes) => SockRef::from(udp).set_recv_buffer_size(buffer(bytes)),
        UdpOption::Unknown(_) => {
            return Err(Refusal::new(ErrorCode::UNSUPPORTED, "the relay does not know this option"));
        }
    };
    applied.map_err(|failure| Refusal::from_io(&failure))
}

fn answer(id: u32, done: Result<(), Refusal>) -> RelayPacket {
    match done {
        Ok(()) => RelayPacket::Ok { id },
        Err(refusal) => error(id, refusal),
    }
}

enum LeaseSend {
    Sent(usize),
    /// The socket bound on this relay that the route led to has closed.
    Stale,
    Failed(std::io::Error),
}

/// Sends `data` to `target`, or to the socket's peer when it is `None`. The lease is checked after `writable`, the
/// only await, and right before the send, which does not wait, so a relay socket that closed while the packet waited
/// on pacing never receives it. No lease sends unchecked.
async fn send_revalidated(
    udp: &UdpSocket,
    target: Option<SocketAddr>,
    lease: impl Fn() -> Option<Lease>,
    hairpin: &Hairpin,
    data: &[u8],
) -> LeaseSend {
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let target = target.map(|target| in_family(udp, target));
    loop {
        if let Err(failure) = udp.writable().await {
            return LeaseSend::Failed(failure);
        }
        if lease().is_some_and(|lease| !hairpin.is_live(&lease)) {
            return LeaseSend::Stale;
        }
        let sent = match target {
            Some(target) => udp.try_send_to(data, target),
            None => udp.try_send(data),
        };
        match sent {
            Ok(sent) => return LeaseSend::Sent(sent),
            Err(failure) if failure.kind() == ErrorKind::WouldBlock => continue,
            Err(failure) => return LeaseSend::Failed(failure),
        }
    }
}

/// Where a socket sent datagrams, and when it last sent to each: what an answer comes from, for a session that takes
/// answers only. At most [`MAX_ASKED`] of them.
#[derive(Default)]
struct Asked(HashMap<(IpAddr, u16), Instant>);

impl Asked {
    /// Notes a datagram sent to `to` at `now`. One more address at the ceiling first forgets those past their life
    /// and, if that frees too few, an eighth of them at once, the ones sent to longest ago, so that a socket that
    /// sends to a new address with every datagram costs a few steps a datagram.
    fn sent(&mut self, to: SocketAddr, now: Instant) {
        let to = endpoint(to);
        if self.0.len() >= MAX_ASKED && !self.0.contains_key(&to) {
            // Taken out and put back: removed one at a time, they leave marks in the table that make it grow to twice
            // its slots under a steady stream of new addresses.
            let mut kept = Vec::with_capacity(self.0.len());
            kept.extend(self.0.drain().filter(|&(_, sent)| sent + UDP_LIFE > now));
            let keep = MAX_ASKED - MAX_ASKED / 8;
            if kept.len() > keep {
                let pushed = kept.len() - keep;
                kept.select_nth_unstable_by_key(pushed - 1, |&(_, sent)| sent);
                kept.drain(..pushed);
            }
            self.0.extend(kept);
        }
        self.0.insert(to, now);
    }

    /// Whether a datagram from `from` at `now` answers one sent there within [`UDP_LIFE`].
    fn answers(&self, from: SocketAddr, now: Instant) -> bool {
        self.0.get(&endpoint(from)).is_some_and(|&sent| sent + UDP_LIFE > now)
    }
}

/// `address` as the system sends to it and receives from it: an IPv4 address in its IPv6 form is that IPv4 address,
/// and an IPv6 flow label or scope is not part of it.
fn endpoint(address: SocketAddr) -> (IpAddr, u16) {
    (address.ip().to_canonical(), address.port())
}

#[cfg(test)]
mod tests {
    use std::future::Future;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, DuplexStream};
    use tokio::sync::mpsc::error::TrySendError;
    use tokio::sync::Semaphore;
    use tokio::task::JoinHandle;
    use tokio::time::timeout;

    use super::*;
    use crate::policy::{Basic, BasicSession, Policy, SocketKind};
    use crate::relay::{Config, Shared};
    use crate::session::UPLOAD_HOLD;
    use crate::testing::{self, Client, MemoryTransport, Opened, STREAM_BUFFER, WAIT};

    const SOCKET: u32 = 7;
    const OWN: &str = "203.0.113.7";

    fn sa(text: &str) -> SocketAddr {
        text.parse().unwrap()
    }

    /// The IPv6 wildcard at a port that no socket holds at 127.0.0.1. macOS gives `[::]:0` a port without a look at
    /// the sockets bound to 127.0.0.1, and a datagram to 127.0.0.1 at that port then goes to the other socket, a
    /// test's that runs beside this one. A named port it refuses while 127.0.0.1 holds it.
    fn wildcard() -> SocketAddr {
        let free = std::net::UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        sa(&format!("[::]:{free}"))
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    /// A policy for these tests: it allows every destination but `refuses`, takes unasked datagrams while `unasked`
    /// holds, and records each pacing call before it waits on that direction's gate.
    struct Probe {
        refuses: Option<SocketAddr>,
        unasked: AtomicBool,
        up: Semaphore,
        down: Semaphore,
        paced: Mutex<Vec<(Direction, usize)>>,
        /// What a pacing call does first once this many calls were made, once.
        at_call: Mutex<Option<(usize, Act)>>,
    }

    type Act = Box<dyn FnOnce() + Send>;

    impl Probe {
        fn with_gates(permits: usize) -> Self {
            let (gate, unasked, paced) = (|| Semaphore::new(permits), AtomicBool::new(true), Mutex::default());
            Self { refuses: None, unasked, up: gate(), down: gate(), paced, at_call: Mutex::default() }
        }

        fn answers_only() -> Self {
            Self { unasked: AtomicBool::new(false), ..Self::open() }
        }

        fn take_unasked(&self, takes: bool) {
            self.unasked.store(takes, Ordering::Relaxed);
        }

        fn open() -> Self {
            Self::with_gates(Semaphore::MAX_PERMITS)
        }

        /// Paces nothing through until the test adds permits.
        fn holding() -> Self {
            Self::with_gates(0)
        }

        fn refusing(target: SocketAddr) -> Self {
            Self { refuses: Some(target), ..Self::open() }
        }

        fn paced(&self) -> Vec<(Direction, usize)> {
            self.paced.lock().unwrap().clone()
        }
    }

    impl Session for Probe {
        type Permit = ();

        fn open_socket(&self, _kind: SocketKind) -> Result<(), Refusal> {
            Ok(())
        }

        fn check_egress(&self, _proto: Proto, target: SocketAddr) -> Result<(), Refusal> {
            match self.refuses {
                Some(refused) if refused == target => Err(Refusal::new(ErrorCode::REFUSED, "the test refuses it")),
                _ => Ok(()),
            }
        }

        fn check_bind(&self, _proto: Proto, _local: SocketAddr) -> Result<(), Refusal> {
            Ok(())
        }

        fn takes_unasked_udp(&self) -> bool {
            self.unasked.load(Ordering::Relaxed)
        }

        async fn relayed(&self, direction: Direction, bytes: usize) {
            let calls = {
                let mut paced = self.paced.lock().unwrap();
                paced.push((direction, bytes));
                paced.len()
            };
            let due = self.at_call.lock().unwrap().take_if(|(at, _)| *at == calls);
            if let Some((_, act)) = due {
                act();
            }
            let gate = match direction {
                Direction::Up => &self.up,
                Direction::Down => &self.down,
            };
            gate.acquire().await.expect("the gate stays open").forget();
        }
    }

    /// How a socket under test is opened.
    struct Opening<S> {
        policy: S,
        relay: Arc<Shared>,
        carrier: UdpCarrier,
        refuse_streams: bool,
        local: SocketAddr,
        budget: usize,
    }

    impl<S: Session> Opening<S> {
        fn new(policy: S) -> Self {
            Self {
                policy,
                relay: Shared::new(Config::default()),
                carrier: UdpCarrier::Bidi,
                refuse_streams: false,
                local: sa("127.0.0.1:0"),
                budget: 1 << 20,
            }
        }

        /// Sends the bind and reads what answers it.
        async fn start(self) -> (Harness<S>, RelayPacket) {
            let (mut transport, client) = testing::session(IpAddr::from([127, 0, 0, 1]));
            transport.refuse_streams = self.refuse_streams;
            let (replies, reply_queue) = mpsc::channel(16);
            let handle = Arc::new(SessionHandle {
                transport: Arc::new(transport),
                policy: Arc::new(self.policy),
                relay: self.relay,
                replies,
                udp_carrier: self.carrier,
                upload_budget: Arc::new(Semaphore::new(self.budget)),
                lookup_slots: None,
                places: Arc::default(),
                uploads: Default::default(),
                pace: Default::default(),
            });
            let (requests, request_queue) = mpsc::channel(16);
            let (datagrams, datagram_queue) = mpsc::channel(16);
            requests.send(ClientPacket::UdpBind { id: 1, local: self.local }).await.unwrap();
            let task = tokio::spawn(bind(handle.clone(), SOCKET, request_queue, datagram_queue, datagrams.clone()));
            let mut harness = Harness { client, replies: reply_queue, requests, datagrams, handle, task };
            let reply = harness.reply().await;
            (harness, reply)
        }

        /// Binds, and takes the socket's stream both ways.
        async fn bind(self) -> (Harness<S>, SocketAddr, UdpStream) {
            let (mut harness, reply) = self.start().await;
            let RelayPacket::Socket { id: 1, socket: SOCKET, local, remote: None } = reply else {
                panic!("expected the socket, got {reply:?}");
            };
            let stream = UdpStream::take(&mut harness.client, Opened::UdpBi).await;
            (harness, local, stream)
        }
    }

    /// A socket under test, driven from its client's side.
    struct Harness<S: Session> {
        client: Client,
        replies: mpsc::Receiver<RelayPacket>,
        requests: mpsc::Sender<ClientPacket>,
        datagrams: mpsc::Sender<QueuedDatagram>,
        handle: Arc<SessionHandle<MemoryTransport, S>>,
        task: JoinHandle<Result<()>>,
    }

    impl<S: Session> Harness<S> {
        async fn reply(&mut self) -> RelayPacket {
            timeout(WAIT, self.replies.recv()).await.expect("the socket answers in time").expect("a reply")
        }

        async fn ask(&mut self, request: ClientPacket) -> RelayPacket {
            self.requests.send(request).await.unwrap();
            self.reply().await
        }

        async fn set(&mut self, id: u32, option: UdpOption) -> RelayPacket {
            self.ask(ClientPacket::UdpSetOption { id, socket: SOCKET, option }).await
        }

        /// Hands the socket a packet as the session does with one that came outside the socket's stream.
        async fn queue(&self, remote: SocketAddr, data: &[u8]) {
            let reservation = self.handle.upload_budget.clone().try_acquire_many_owned(data.len() as u32).unwrap();
            let queued = QueuedDatagram { socket: SOCKET, remote: Some(remote), data: data.to_vec(), reservation };
            self.datagrams.send(queued).await.unwrap();
        }

        fn metric(&self, counter: Counter) -> u64 {
            self.handle.relay.metrics.get(counter)
        }

        async fn ended(&mut self) -> Result<()> {
            timeout(WAIT, &mut self.task).await.expect("the socket ends in time").expect("the socket does not panic")
        }
    }

    /// A socket's stream, from the client's side.
    struct UdpStream {
        send: Option<DuplexStream>,
        recv: DuplexStream,
        /// What the relay wrote on it, the socket id first.
        writes: testing::Writes,
    }

    impl UdpStream {
        /// The next stream the relay opened, which must be `opened` for this socket. The client writes its own side's
        /// socket id at once, as a client does.
        async fn take(client: &mut Client, opened: Opened) -> Self {
            let stream = client.next_stream().await;
            assert_eq!(stream.opened, opened);
            let mut stream = Self { send: stream.send, recv: stream.recv, writes: stream.writes };
            let mut prefix = [0; 4];
            timeout(WAIT, stream.recv.read_exact(&mut prefix)).await.unwrap().unwrap();
            assert_eq!(u32::from_be_bytes(prefix), SOCKET);
            if let Some(send) = stream.send.as_mut() {
                send.write_all(&SOCKET.to_be_bytes()).await.unwrap();
            }
            stream
        }

        async fn send_as(&mut self, socket: u32, remote: Option<SocketAddr>, data: &[u8]) {
            let mut frame = Vec::new();
            UdpPacket { socket, remote, data }.encode_framed(&mut frame);
            self.send.as_mut().expect("a stream both ways").write_all(&frame).await.unwrap();
        }

        async fn send(&mut self, remote: Option<SocketAddr>, data: &[u8]) {
            self.send_as(SOCKET, remote, data).await;
        }

        async fn next(&mut self) -> (Option<SocketAddr>, Vec<u8>) {
            timeout(WAIT, self.next_untimed()).await.expect("a packet in time")
        }

        /// The next packet, however long it takes to come: for a test under [`paused`].
        async fn next_untimed(&mut self) -> (Option<SocketAddr>, Vec<u8>) {
            let mut length = [0; 4];
            self.recv.read_exact(&mut length).await.unwrap();
            let mut frame = vec![0; u32::from_be_bytes(length) as usize];
            self.recv.read_exact(&mut frame).await.unwrap();
            let packet = UdpPacket::decode(&frame).unwrap();
            assert_eq!(packet.socket, SOCKET);
            (packet.remote, packet.data.to_vec())
        }
    }

    async fn outside() -> (UdpSocket, SocketAddr) {
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = udp.local_addr().unwrap();
        (udp, address)
    }

    /// A peer for the tests that need what it sent to be in the relay's socket before the relay runs again.
    fn outside_blocking() -> (std::net::UdpSocket, SocketAddr) {
        let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        udp.set_read_timeout(Some(WAIT)).unwrap();
        let address = udp.local_addr().unwrap();
        (udp, address)
    }

    /// Sends each of `datagrams` from `peer` to `to`, and returns once they are all in the socket at `to`: the
    /// loopback interface hands over what it carries in order, and a datagram `peer` sent to itself behind them came.
    /// Nothing else runs on the test's thread meanwhile, so the relay finds them together.
    fn send_all(peer: &std::net::UdpSocket, to: SocketAddr, datagrams: impl IntoIterator<Item = Vec<u8>>) {
        for datagram in datagrams {
            peer.send_to(&datagram, to).unwrap();
        }
        peer.send_to(b"behind", peer.local_addr().unwrap()).unwrap();
        assert_eq!(peer.recv(&mut [0; 8]).expect("the peer's own datagram in time"), 6);
    }

    async fn receive(udp: &UdpSocket) -> (Vec<u8>, SocketAddr) {
        let mut buffer = [0; 2048];
        let (size, from) = timeout(WAIT, udp.recv_from(&mut buffer)).await.expect("a datagram in time").unwrap();
        (buffer[..size].to_vec(), from)
    }

    async fn until(done: impl Fn() -> bool) {
        let waited = timeout(WAIT, async {
            while !done() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        });
        waited.await.expect("the condition holds in time");
    }

    /// Threads that each repeat a step until this is dropped, so that they stop with the test, also one that fails.
    #[derive(Default)]
    struct Threads {
        stop: Arc<AtomicBool>,
        running: Vec<std::thread::JoinHandle<()>>,
    }

    impl Threads {
        fn repeat(&mut self, mut step: impl FnMut() + Send + 'static) {
            let stop = self.stop.clone();
            self.running.push(std::thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    step();
                }
            }));
        }
    }

    impl Drop for Threads {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Relaxed);
            for thread in self.running.drain(..) {
                let _ = thread.join();
            }
        }
    }

    fn code(reply: &RelayPacket) -> (u32, ErrorCode) {
        match reply {
            RelayPacket::Error { id, code, .. } => (*id, *code),
            other => panic!("expected an error, got {other:?}"),
        }
    }

    /// A session of the default policy, which may reach private addresses when `private` is set.
    fn admitted(private: bool) -> BasicSession {
        Basic { allow_private_targets: private, ..Basic::default() }.admit(IpAddr::from([127, 0, 0, 1])).unwrap()
    }

    #[tokio::test]
    async fn a_bind_answers_with_the_address_it_took() {
        let (_any, reply) = Opening::new(Probe::open()).start().await;
        let RelayPacket::Socket { id: 1, socket: SOCKET, local, remote: None } = reply else { panic!("{reply:?}") };
        assert_eq!(local.ip(), ip("127.0.0.1"));
        assert_ne!(local.port(), 0, "port 0 takes a free port");

        let wanted = std::net::UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        let (_named, reply) = Opening { local: wanted, ..Opening::new(Probe::open()) }.start().await;
        assert!(matches!(reply, RelayPacket::Socket { local, .. } if local == wanted), "{reply:?}");

        let (_held, taken) = outside().await;
        let (mut refused, reply) = Opening { local: taken, ..Opening::new(Probe::open()) }.start().await;
        assert_eq!(code(&reply), (1, ErrorCode::ADDRESS_IN_USE));
        assert!(refused.ended().await.is_err());
    }

    #[tokio::test]
    async fn a_bind_the_policy_refuses_is_answered_with_the_policy_s_code() {
        let (mut refused, reply) = Opening { local: sa("127.0.0.1:53"), ..Opening::new(admitted(false)) }.start().await;
        assert_eq!(code(&reply), (1, ErrorCode::REFUSED));
        assert!(refused.ended().await.is_err());
    }

    // The systems refuse most of these binds themselves: Linux each of them, macOS all but `::` beside `0.0.0.0`, and
    // Windows some with WSAEACCES (measured 2026-12-11).
    #[tokio::test]
    async fn a_socket_beside_one_at_every_address_on_its_port_is_refused_and_the_first_keeps_its_datagrams() {
        for every in ["[::]", "0.0.0.0"] {
            let relay = Shared::new(Config::default());
            let opening = |local: String| {
                let local = sa(&local);
                Opening { relay: relay.clone(), local, ..Opening::new(Probe::open()) }
            };
            // a port no socket holds at 127.0.0.1, where the test sends
            let wanted = std::net::UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
            let (_first, _, mut stream) = opening(format!("{every}:{wanted}")).bind().await;
            // `::1` overlaps `::` and not `0.0.0.0`
            let seconds = [("127.0.0.1", true), ("[::]", true), ("0.0.0.0", true), ("[::1]", every == "[::]")];
            for (second, refused) in seconds {
                let (mut beside, reply) = opening(format!("{second}:{wanted}")).start().await;
                match refused {
                    true => {
                        assert_eq!(code(&reply), (1, ErrorCode::ADDRESS_IN_USE), "{second} beside {every}");
                        assert!(beside.ended().await.is_err());
                    }
                    false => assert!(matches!(reply, RelayPacket::Socket { .. }), "{second} beside {every}: {reply:?}"),
                }
            }
            let (peer, _) = outside().await;
            peer.send_to(b"still", ("127.0.0.1", wanted)).await.unwrap();
            assert_eq!(stream.next().await.1, b"still", "{every}");
        }
    }

    #[cfg(feature = "webtransport")]
    #[tokio::test]
    async fn a_socket_on_the_port_of_the_webtransport_carrier_is_refused_at_every_address_while_it_serves() {
        use crate::webtransport::{self, wtransport};
        let relay = crate::Relay::new(Basic::default(), Config::default());
        let (identity, socket) = (wtransport::Identity::self_signed(["localhost"]).unwrap(), sa("127.0.0.1:0"));
        let bind = wtransport::ServerConfig::builder().with_bind_socket(webtransport::bind_socket(socket).unwrap());
        let endpoint = wtransport::Endpoint::server(webtransport::server_config(bind, identity)).unwrap();
        let carried = endpoint.local_addr().unwrap().port();
        let serving = tokio::spawn(webtransport::serve(relay.clone(), Arc::new(endpoint)));
        let shared = relay.shared();
        until(|| shared.hairpin.carrier_holds(Proto::Udp, carried)).await;
        let opening = |address: &str| {
            let local = sa(&format!("{address}:{carried}"));
            Opening { relay: shared.clone(), local, ..Opening::new(Probe::open()) }
        };
        // the system takes a socket at ::1 beside the carrier's at 127.0.0.1
        for address in ["[::1]", "127.0.0.1", "[::]", "0.0.0.0"] {
            let (_, reply) = opening(address).start().await;
            assert_eq!(code(&reply), (1, ErrorCode::ADDRESS_IN_USE), "{address}");
        }
        relay.stop(Duration::ZERO).await;
        timeout(WAIT, serving).await.expect("the carrier stops").unwrap();
        let (_after, reply) = opening("[::1]").start().await;
        assert!(matches!(reply, RelayPacket::Socket { .. }), "free once the carrier stopped: {reply:?}");
    }

    // macOS gives `[::]:0` a port without a look at the sockets bound to 127.0.0.1 (see `wildcard`), which the relay
    // then refuses beside its own socket there, and binds again. As far as a test can show, no client sees it.
    #[tokio::test]
    async fn a_bind_of_port_0_is_not_refused_for_a_port_another_socket_of_the_relay_holds() {
        let relay = Shared::new(Config::default());
        let mut held = Vec::new();
        for local in ["127.0.0.1:0", "[::]:0"].into_iter().flat_map(|local| std::iter::repeat_n(sa(local), 128)) {
            let (harness, reply) = Opening { relay: relay.clone(), local, ..Opening::new(Probe::open()) }.start().await;
            assert!(matches!(reply, RelayPacket::Socket { .. }), "{local}: {reply:?}");
            held.push(harness);
        }
    }

    #[tokio::test]
    async fn a_packet_goes_each_way_on_the_stream_and_names_its_source() {
        let (harness, local, mut stream) = Opening::new(Probe::open()).bind().await;
        let (peer, peer_address) = outside().await;

        stream.send(Some(peer_address), b"up").await;
        assert_eq!(receive(&peer).await, (b"up".to_vec(), local));
        peer.send_to(b"down", local).await.unwrap();
        assert_eq!(stream.next().await, (Some(peer_address), b"down".to_vec()));

        // A packet that names another socket is dropped, and the next passes.
        stream.send_as(SOCKET + 1, Some(peer_address), b"astray").await;
        stream.send(Some(peer_address), b"again").await;
        assert_eq!(receive(&peer).await.0, b"again");
        assert_eq!(harness.metric(Counter::UdpUploadIdMismatch), 1);
        let counted = [Counter::BytesUp, Counter::BytesDown, Counter::UdpBytesDelivered].map(|c| harness.metric(c));
        assert_eq!(counted, [7, 4, 11]);
    }

    #[tokio::test]
    async fn a_socket_whose_stream_cannot_open_falls_back_to_datagrams() {
        let (mut harness, reply) = Opening { refuse_streams: true, ..Opening::new(Probe::open()) }.start().await;
        let RelayPacket::Socket { local, .. } = reply else { panic!("{reply:?}") };
        let (peer, peer_address) = outside().await;

        peer.send_to(b"down", local).await.unwrap();
        let datagram = harness.client.datagram().await;
        let packet = UdpPacket::decode(&datagram).unwrap();
        assert_eq!((packet.socket, packet.remote, packet.data), (SOCKET, Some(peer_address), &b"down"[..]));

        harness.queue(peer_address, b"up").await;
        assert_eq!(receive(&peer).await, (b"up".to_vec(), local));
    }

    #[tokio::test]
    async fn the_stream_only_carrier_sends_on_a_stream_toward_the_client_or_refuses_the_socket() {
        let opening = || Opening { carrier: UdpCarrier::UniStreamRequired, ..Opening::new(Probe::open()) };
        let (mut harness, reply) = opening().start().await;
        let RelayPacket::Socket { local, .. } = reply else { panic!("{reply:?}") };
        let mut stream = UdpStream::take(&mut harness.client, Opened::Uni).await;
        let (peer, peer_address) = outside().await;
        peer.send_to(b"down", local).await.unwrap();
        assert_eq!(stream.next().await, (Some(peer_address), b"down".to_vec()));
        harness.queue(peer_address, b"up").await;
        assert_eq!(receive(&peer).await, (b"up".to_vec(), local));

        let (mut refused, reply) = Opening { refuse_streams: true, ..opening() }.start().await;
        assert_eq!(code(&reply), (1, ErrorCode::NO_STREAM));
        assert!(refused.ended().await.is_err());
    }

    #[tokio::test]
    async fn a_client_that_does_not_read_holds_back_its_own_direction_one_batch_past_what_its_stream_took() {
        const PAYLOAD: usize = 1000;
        let (mut harness, local, mut stream) = Opening::new(Probe::open()).bind().await;
        assert_eq!(harness.set(2, UdpOption::RecvBufferSize(256 * 1024)).await, RelayPacket::Ok { id: 2 });
        let (peer, peer_address) = outside().await;
        // The length, the socket id, an IPv4 address and the payload's length come ahead of each payload. The download
        // reads and counts up to one batch before it writes it, so it stops within one batch past the first datagram
        // the stream has no room for.
        let frame = 4 + 4 + 7 + 4 + PAYLOAD;
        let fit = STREAM_BUFFER / frame;
        for _ in 0..fit + BATCH_DATAGRAMS + 5 {
            peer.send_to(&[0; PAYLOAD], local).await.unwrap();
        }
        until(|| harness.metric(Counter::BytesDown) > (fit * PAYLOAD) as u64).await;

        stream.send(Some(peer_address), b"through").await;
        assert_eq!(receive(&peer).await, (b"through".to_vec(), local));
        tokio::time::sleep(Duration::from_millis(50)).await;
        let stalled = harness.metric(Counter::BytesDown);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(harness.metric(Counter::BytesDown), stalled);
        assert!(stalled <= ((fit + BATCH_DATAGRAMS) * PAYLOAD) as u64, "read past one batch: {stalled}");
    }

    #[tokio::test]
    async fn a_connected_socket_sends_with_no_address_and_a_disconnect_keeps_its_port() {
        let (mut harness, local, mut stream) = Opening::new(Probe::open()).bind().await;
        let (peer, peer_address) = outside().await;
        let (other, other_address) = outside().await;

        let connect = ClientPacket::UdpConnect { id: 2, socket: SOCKET, remote: peer_address };
        assert_eq!(harness.ask(connect).await, RelayPacket::Ok { id: 2 });
        stream.send(None, b"to the peer").await;
        assert_eq!(receive(&peer).await, (b"to the peer".to_vec(), local));
        // The system takes a connected socket's datagrams from its peer only.
        other.send_to(b"stray", local).await.unwrap();
        peer.send_to(b"reply", local).await.unwrap();
        assert_eq!(stream.next().await, (Some(peer_address), b"reply".to_vec()));

        assert_eq!(harness.ask(ClientPacket::UdpDisconnect { id: 3, socket: SOCKET }).await, RelayPacket::Ok { id: 3 });
        // macOS puts the unspecified address back on a disconnect, so a socket bound to one address ends and says so
        if cfg!(not(any(target_os = "linux", target_os = "android", windows))) {
            let closed = RelayPacket::Closed { socket: SOCKET, code: ErrorCode::ADDRESS_NOT_AVAILABLE };
            assert_eq!(harness.reply().await, closed);
            assert!(harness.ended().await.is_ok());
            return;
        }
        assert_eq!(harness.metric(Counter::UdpDisconnects), 1);
        stream.send(None, b"nowhere").await;
        stream.send(Some(other_address), b"after").await;
        assert_eq!(receive(&other).await, (b"after".to_vec(), local), "the port the client was told is kept");
        assert!(peer.try_recv_from(&mut [0; 16]).is_err(), "a packet with no address went nowhere");

        // With no peer left, a disconnect changes nothing.
        assert_eq!(harness.ask(ClientPacket::UdpDisconnect { id: 4, socket: SOCKET }).await, RelayPacket::Ok { id: 4 });
        other.send_to(b"kept", local).await.unwrap();
        assert_eq!(stream.next().await, (Some(other_address), b"kept".to_vec()));
    }

    #[tokio::test]
    async fn a_socket_bound_to_every_address_keeps_its_port_through_a_disconnect() {
        let opening = Opening { local: sa("0.0.0.0:0"), ..Opening::new(Probe::open()) };
        let (mut harness, local, mut stream) = opening.bind().await;
        let on_loopback = sa(&format!("127.0.0.1:{}", local.port()));
        let (peer, peer_address) = outside().await;
        let (other, other_address) = outside().await;

        let connect = ClientPacket::UdpConnect { id: 2, socket: SOCKET, remote: peer_address };
        assert_eq!(harness.ask(connect).await, RelayPacket::Ok { id: 2 });
        stream.send(None, b"to the peer").await;
        assert_eq!(receive(&peer).await, (b"to the peer".to_vec(), on_loopback));

        assert_eq!(harness.ask(ClientPacket::UdpDisconnect { id: 3, socket: SOCKET }).await, RelayPacket::Ok { id: 3 });
        assert_eq!(harness.metric(Counter::UdpDisconnects), 1);
        stream.send(Some(other_address), b"after").await;
        assert_eq!(receive(&other).await, (b"after".to_vec(), on_loopback));
        other.send_to(b"kept", on_loopback).await.unwrap();
        assert_eq!(stream.next().await, (Some(other_address), b"kept".to_vec()));
    }

    #[tokio::test]
    async fn a_destination_the_policy_refuses_is_dropped_and_the_next_packet_passes() {
        let (refused, refused_address) = outside().await;
        let (passed, passed_address) = outside().await;
        let (mut harness, _, mut stream) = Opening::new(Probe::refusing(refused_address)).bind().await;

        stream.send(Some(refused_address), b"refused").await;
        stream.send(Some(passed_address), b"passed").await;
        assert_eq!(receive(&passed).await.0, b"passed");
        // The pump sends in order and loopback delivers at once, so a sent packet would be there by now.
        assert!(refused.try_recv_from(&mut [0; 16]).is_err());

        let connect = ClientPacket::UdpConnect { id: 2, socket: SOCKET, remote: refused_address };
        assert_eq!(code(&harness.ask(connect).await), (2, ErrorCode::REFUSED));
    }

    // Two sockets bound to [::] on a relay that holds IPv6: an app that matches replies by address (STUN, uTP, a DHT)
    // needs the reply to come from the address it dialed.
    #[tokio::test]
    async fn a_hairpin_reply_comes_from_the_address_the_sender_dialed() {
        let relay = Shared::new(Config { own_addresses: vec![ip(OWN), ip("3000:1:2::1")], ..Config::default() });
        let opening = || Opening { relay: relay.clone(), local: wildcard(), ..Opening::new(Probe::open()) };
        let (_a, _, mut a) = opening().bind().await;
        let (_b, b_local, mut b) = opening().bind().await;
        let b_port = b_local.port();
        for (dialed, reply_from) in [
            (OWN, "[::ffff:203.0.113.7]"),
            ("[::ffff:203.0.113.7]", "[::ffff:203.0.113.7]"),
            ("[3000:1:2::1]", "[3000:1:2::1]"),
        ] {
            a.send(Some(sa(&format!("{dialed}:{b_port}"))), b"x").await;
            let (a_as_b_sees_it, _) = b.next().await;
            b.send(a_as_b_sees_it, b"y").await;
            let (reply, _) = a.next().await;
            assert_eq!(reply, Some(sa(&format!("{reply_from}:{b_port}"))), "a reply to {dialed}");
        }
    }

    #[tokio::test]
    async fn a_socket_connected_onto_a_relay_socket_that_closed_ends_at_its_next_send() {
        let relay = Shared::new(Config { own_addresses: vec![ip(OWN)], ..Config::default() });
        let (mut a, _, mut a_stream) = Opening { relay: relay.clone(), ..Opening::new(Probe::holding()) }.bind().await;
        let (mut b, b_local, mut b_stream) = Opening { relay, ..Opening::new(Probe::open()) }.bind().await;

        let connect =
            ClientPacket::UdpConnect { id: 2, socket: SOCKET, remote: sa(&format!("{OWN}:{}", b_local.port())) };
        assert_eq!(a.ask(connect).await, RelayPacket::Ok { id: 2 });
        a.handle.policy.up.add_permits(1);
        a_stream.send(None, b"first").await;
        assert_eq!(b_stream.next().await.1, b"first");

        // The route was live when the packet left for pacing, and is not by the time it is sent.
        a_stream.send(None, b"second").await;
        until(|| a.handle.policy.paced().len() == 2).await;
        assert_eq!(b.ask(ClientPacket::UdpClose { id: 2, socket: SOCKET }).await, RelayPacket::Ok { id: 2 });
        a.handle.policy.up.add_permits(1);
        assert!(a.ended().await.is_ok());
        assert_eq!(a.metric(Counter::BytesUp), 5, "the second packet was not sent");
    }

    #[tokio::test]
    async fn a_send_to_a_relay_socket_that_closed_while_it_waited_makes_nothing_an_answer() {
        let relay = Shared::new(Config { own_addresses: vec![ip(OWN)], ..Config::default() });
        let policy = Probe { unasked: AtomicBool::new(false), ..Probe::holding() };
        let (a, a_local, mut a_stream) = Opening { relay: relay.clone(), ..Opening::new(policy) }.bind().await;
        let (mut b, b_local, _b_stream) = Opening { relay, ..Opening::new(Probe::open()) }.bind().await;
        let (peer, peer_address) = outside().await;

        a_stream.send(Some(sa(&format!("{OWN}:{}", b_local.port()))), b"held").await;
        until(|| a.handle.policy.paced().len() == 1).await;
        assert_eq!(b.ask(ClientPacket::UdpClose { id: 2, socket: SOCKET }).await, RelayPacket::Ok { id: 2 });
        a_stream.send(Some(peer_address), b"next").await;
        a.handle.policy.up.add_permits(2);
        assert_eq!(receive(&peer).await.0, b"next");
        assert_eq!(a.metric(Counter::BytesUp), 4, "the held datagram was not sent");
        // the next holder of the port is not answered for the datagram that never went to it
        let next = std::net::UdpSocket::bind(sa(&format!("127.0.0.1:{}", b_local.port()))).unwrap();
        next.send_to(b"unasked", sa(&format!("127.0.0.1:{}", a_local.port()))).unwrap();
        until(|| a.metric(Counter::UdpDroppedUnasked) == 1).await;
    }

    #[tokio::test]
    async fn a_socket_connected_onto_a_relay_socket_that_closed_ends_at_its_next_packet_and_says_so() {
        let relay = Shared::new(Config { own_addresses: vec![ip(OWN)], ..Config::default() });
        let (mut a, _, mut a_stream) = Opening { relay: relay.clone(), ..Opening::new(Probe::open()) }.bind().await;
        let (mut b, b_local, mut b_stream) = Opening { relay, ..Opening::new(Probe::open()) }.bind().await;

        let connect =
            ClientPacket::UdpConnect { id: 2, socket: SOCKET, remote: sa(&format!("{OWN}:{}", b_local.port())) };
        assert_eq!(a.ask(connect).await, RelayPacket::Ok { id: 2 });
        a_stream.send(None, b"first").await;
        let (a_as_b_sees_it, _) = b_stream.next().await;
        b_stream.send(a_as_b_sees_it, b"reply").await;
        assert_eq!(a_stream.next().await.1, b"reply");

        assert_eq!(b.ask(ClientPacket::UdpClose { id: 2, socket: SOCKET }).await, RelayPacket::Ok { id: 2 });
        // Another socket on the freed port is the peer the system lets through, though it is not the relay socket
        // the lease named.
        let stranger = std::net::UdpSocket::bind(sa(&format!("127.0.0.1:{}", b_local.port()))).unwrap();
        let a_port = a_as_b_sees_it.unwrap().port();
        stranger.send_to(b"stale", sa(&format!("127.0.0.1:{a_port}"))).unwrap();
        assert_eq!(a.reply().await, RelayPacket::Closed { socket: SOCKET, code: ErrorCode::OTHER });
        assert!(a.ended().await.is_ok());
        let read = timeout(WAIT, a_stream.recv.read(&mut [0; 1])).await.expect("the stream ends in time");
        assert_eq!(read.unwrap(), 0, "the packet was not delivered");
    }

    #[tokio::test]
    async fn a_send_checks_the_lease_right_before_it_goes() {
        let hairpin = Hairpin::new(vec![ip(OWN)], Vec::new());
        let (receiver, target) = outside().await;
        let (sender, _) = outside().await;
        let bound = hairpin.register(Proto::Udp, target).unwrap();
        let route =
            crate::hairpin::route(&hairpin, &Probe::open(), Proto::Udp, sa(&format!("{OWN}:{}", target.port())));
        let route = route.unwrap();
        assert!(route.lease.is_some());

        let to_target = || send_revalidated(&sender, Some(route.dial), || route.lease, &hairpin, b"ping");
        assert!(matches!(to_target().await, LeaseSend::Sent(4)));
        assert_eq!(receive(&receiver).await.0, b"ping");
        sender.connect(route.dial).await.unwrap();
        let connected = || send_revalidated(&sender, None, || route.lease, &hairpin, b"hi");
        assert!(matches!(connected().await, LeaseSend::Sent(2)));
        assert!(matches!(send_revalidated(&sender, None, || None, &hairpin, b"x").await, LeaseSend::Sent(1)));

        drop(bound);
        assert!(matches!(to_target().await, LeaseSend::Stale));
        assert!(matches!(connected().await, LeaseSend::Stale));
        assert!(matches!(send_revalidated(&sender, None, || None, &hairpin, b"x").await, LeaseSend::Sent(1)));
    }

    #[tokio::test]
    async fn a_disconnect_keeps_the_port_and_drops_the_lease_only_with_the_peer() {
        let (udp, bound) = bind_port_locked(sa("127.0.0.1:0")).await.unwrap();
        let hairpin = Hairpin::new(vec![ip(OWN)], Vec::new());
        let _bound = hairpin.register(Proto::Udp, bound).unwrap();
        let route = hairpin.own_route(Proto::Udp, sa(&format!("{OWN}:{}", bound.port()))).unwrap().unwrap();
        let connected = Mutex::new(Some((route.dial, route.lease)));

        assert_eq!(disconnect(&udp, bound, &connected), (Ok(()), false));
        assert!(connected.lock().unwrap().is_some(), "a socket with no peer keeps its lease");

        let (_peer, peer_address) = outside().await;
        udp.connect(peer_address).await.unwrap();
        // macOS puts the unspecified address back, which a socket bound to one address cannot keep. Windows keeps
        // the address the socket was bound to.
        let lost = cfg!(not(any(target_os = "linux", target_os = "android", windows)));
        assert_eq!(disconnect(&udp, bound, &connected), (Ok(()), lost));
        assert!(connected.lock().unwrap().is_none());
        assert!(udp.peer_addr().is_err());
        let local = if lost { SocketAddr::from((Ipv4Addr::UNSPECIFIED, bound.port())) } else { bound };
        assert_eq!(udp.local_addr().unwrap(), local);
    }

    #[tokio::test]
    async fn a_port_0_bind_locks_the_port_it_was_given_against_a_kernel_disconnect() {
        let (_peer, peer_address) = outside().await;
        // The control: on Linux a port the system gave is lost on a disconnect, with or without a peer, and macOS and
        // Windows keep it.
        for connected in [false, true] {
            let unlocked = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let given = unlocked.local_addr().unwrap().port();
            if connected {
                unlocked.connect(peer_address).await.unwrap();
            }
            kernel_disconnect(&unlocked).unwrap();
            let kept = if cfg!(any(target_os = "linux", target_os = "android")) { 0 } else { given };
            assert_eq!(unlocked.local_addr().unwrap().port(), kept, "connected: {connected}");
        }

        for connected in [false, true] {
            let (udp, bound) = bind_port_locked(sa("127.0.0.1:0")).await.unwrap();
            assert_ne!(bound.port(), 0);
            if connected {
                udp.connect(peer_address).await.unwrap();
            }
            kernel_disconnect(&udp).unwrap();
            // macOS puts the unspecified address back once a peer is dropped
            let local = match connected && cfg!(not(any(target_os = "linux", target_os = "android", windows))) {
                true => SocketAddr::from((Ipv4Addr::UNSPECIFIED, bound.port())),
                false => bound,
            };
            assert_eq!(udp.local_addr().unwrap(), local, "connected: {connected}");
        }
    }

    #[tokio::test]
    async fn options_are_applied_and_buffer_sizes_clamped() {
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let policy = Probe::open();
        for option in [
            UdpOption::Ttl(7),
            UdpOption::MulticastLoopV4(false),
            UdpOption::SendBufferSize(u32::MAX),
            UdpOption::RecvBufferSize(u32::MAX),
        ] {
            set_option(&udp, &policy, option).unwrap();
        }
        assert_eq!(udp.ttl().unwrap(), 7);
        assert!(!udp.multicast_loop_v4().unwrap());
        // Linux cuts the size it is given to the system's ceiling, then doubles it and reports that; macOS 27.2.1
        // reports the size given (2026-11-28).
        let sizes = [SockRef::from(&udp).send_buffer_size().unwrap(), SockRef::from(&udp).recv_buffer_size().unwrap()];
        let expected = |ceiling: &str| match cfg!(any(target_os = "linux", target_os = "android")) {
            true => {
                let ceiling = std::fs::read_to_string(format!("/proc/sys/net/core/{ceiling}")).unwrap();
                2 * MAX_CLIENT_SOCKET_BUFFER_BYTES.min(ceiling.trim().parse().unwrap())
            }
            false => MAX_CLIENT_SOCKET_BUFFER_BYTES,
        };
        assert_eq!(sizes, [expected("wmem_max"), expected("rmem_max")]);
    }

    #[tokio::test]
    async fn options_are_answered_and_an_unknown_one_is_unsupported() {
        let (mut harness, ..) = Opening::new(Probe::open()).bind().await;
        let options = [UdpOption::Ttl(64), UdpOption::MulticastTtlV4(2), UdpOption::RecvBufferSize(1 << 30)];
        for (id, option) in (2..).zip(options) {
            assert_eq!(harness.set(id, option).await, RelayPacket::Ok { id });
        }
        assert_eq!(code(&harness.set(9, UdpOption::Unknown(42)).await), (9, ErrorCode::UNSUPPORTED));
    }

    #[tokio::test]
    async fn broadcast_and_multicast_groups_follow_the_policy() {
        let (mut harness, ..) = Opening::new(admitted(false)).bind().await;
        assert_eq!(code(&harness.set(2, UdpOption::Broadcast(true)).await), (2, ErrorCode::REFUSED));
        assert_eq!(harness.set(3, UdpOption::Broadcast(false)).await, RelayPacket::Ok { id: 3 });
        let v4 = UdpOption::AddMembershipV4 { group: "239.1.2.3".parse().unwrap(), interface: Ipv4Addr::UNSPECIFIED };
        assert_eq!(code(&harness.set(4, v4).await), (4, ErrorCode::REFUSED));
        let v6 = UdpOption::AddMembershipV6 { group: "ff02::1:3".parse().unwrap(), interface: 0 };
        assert_eq!(code(&harness.set(5, v6).await), (5, ErrorCode::REFUSED));

        let (mut harness, ..) = Opening::new(admitted(true)).bind().await;
        assert_eq!(harness.set(2, UdpOption::Broadcast(true)).await, RelayPacket::Ok { id: 2 });
    }

    #[tokio::test]
    async fn each_direction_waits_on_the_pacing_hook() {
        let (harness, local, mut stream) = Opening::new(Probe::holding()).bind().await;
        let (peer, peer_address) = outside().await;
        let policy = &harness.handle.policy;

        stream.send(Some(peer_address), b"up").await;
        until(|| policy.paced() == [(Direction::Up, 2)]).await;
        assert_eq!(harness.metric(Counter::BytesUp), 0, "held in the hook");
        policy.up.add_permits(1);
        assert_eq!(receive(&peer).await.0, b"up");

        peer.send_to(b"down!", local).await.unwrap();
        until(|| policy.paced().len() == 2).await;
        assert_eq!(policy.paced()[1], (Direction::Down, 5));
        assert_eq!(harness.metric(Counter::UdpBytesDelivered), 2, "held in the hook");
        policy.down.add_permits(1);
        assert_eq!(stream.next().await, (Some(peer_address), b"down!".to_vec()));
    }

    #[tokio::test]
    async fn a_socket_held_by_the_pacing_hook_drops_what_its_queue_cannot_hold_and_keeps_reading_its_stream() {
        let (harness, _, mut stream) = Opening::new(Probe::holding()).bind().await;
        let (peer, peer_address) = outside().await;
        // twice what the stream holds unread, so the writes end only if the relay keeps reading
        let count = 2 * STREAM_BUFFER / 100;
        let writes = async {
            for index in 0..count as u16 {
                stream.send(Some(peer_address), &[&index.to_be_bytes()[..], &[0; 98]].concat()).await;
            }
        };
        timeout(WAIT, writes).await.expect("the relay reads the stream while its sends wait on the hook");
        // one packet waits in the hook and the queue holds the next ones; the rest is dropped
        let held = 1 + harness.datagrams.max_capacity();
        until(|| harness.metric(Counter::UdpDroppedChannel) == (count - held) as u64).await;

        for index in 0..held as u16 {
            harness.handle.policy.up.add_permits(1);
            assert_eq!(receive(&peer).await.0[..2], index.to_be_bytes());
        }
        harness.handle.policy.up.add_permits(1);
        stream.send(Some(peer_address), b"after").await;
        assert_eq!(receive(&peer).await.0, b"after");
    }

    #[tokio::test]
    async fn a_burst_larger_than_the_queue_is_sent_whole_once_the_pacing_hook_lets_go() {
        let (harness, _, mut stream) = Opening::new(Probe::holding()).bind().await;
        let (peer, peer_address) = outside().await;
        // one packet waits in the hook and the queue holds the next ones; the ten after them are dropped
        let held = 1 + harness.datagrams.max_capacity();
        for index in 0..(held + 10) as u16 {
            stream.send(Some(peer_address), &index.to_be_bytes()).await;
        }
        until(|| harness.metric(Counter::UdpDroppedChannel) == 10).await;
        harness.handle.policy.up.add_permits(1 << 20);
        for _ in 0..held {
            receive(&peer).await;
        }

        // Later than the hold, as a later burst comes, and fewer frames than the in-memory stream gives before tokio's
        // budget makes its reader yield, which a QUIC stream's reader never does.
        tokio::time::sleep(UPLOAD_HOLD).await;
        let mut frames = Vec::new();
        for index in 0..48u16 {
            let packet = UdpPacket { socket: SOCKET, remote: Some(peer_address), data: &index.to_be_bytes() };
            packet.encode_framed(&mut frames);
        }
        stream.send.as_mut().unwrap().write_all(&frames).await.unwrap();
        let sent = 2 * (held as u64 + 48);
        until(|| harness.metric(Counter::BytesUp) == sent || harness.metric(Counter::UdpDroppedChannel) > 10).await;
        assert_eq!((harness.metric(Counter::BytesUp), harness.metric(Counter::UdpDroppedChannel)), (sent, 10));
    }

    // The session's main loop refills a socket's queue from another task, here two threads, so the pump may find a
    // packet waiting every time it takes one, while a peer keeps the socket's download busy.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_socket_s_download_keeps_its_turn_while_another_task_keeps_its_queue_full() {
        let (harness, local, mut stream) = Opening::new(Probe::open()).bind().await;
        let (_sink, sink_address) = outside().await;
        let mut threads = Threads::default();
        for _ in 0..2 {
            let (datagrams, budget) = (harness.datagrams.clone(), harness.handle.upload_budget.clone());
            let mut unsent = None;
            threads.repeat(move || {
                let queued = unsent.take().or_else(|| {
                    let reservation = budget.clone().try_acquire_many_owned(200).ok()?;
                    Some(QueuedDatagram { socket: SOCKET, remote: Some(sink_address), data: vec![0; 200], reservation })
                });
                if let Some(Err(TrySendError::Full(queued))) = queued.map(|queued| datagrams.try_send(queued)) {
                    unsent = Some(queued);
                }
            });
        }
        let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        threads.repeat(move || {
            let _ = peer.send_to(&[0; 200], local);
        });
        until(|| harness.metric(Counter::BytesUp) > 0).await;

        // Counted against the pump's own sends, which machines of any speed share: a pump that yields after every
        // `PER_SOCKET_CHANNEL_BUFFER` packets sent 4 to 5 for each frame that reached the client, and one that takes
        // the whole budget of each poll sent over a thousand for each frame, when any came through (2026-12-05).
        let sent = || harness.metric(Counter::BytesUp) / 200;
        let (from, mut frames) = (sent(), 0);
        while frames < 1000 && sent() - from < 50 * 1000 {
            stream.next().await;
            frames += 1;
        }
        assert_eq!(frames, 1000, "frames that reached the client while the pump sent {} packets", sent() - from);
    }

    #[tokio::test]
    async fn the_upload_budget_sheds_a_packet_it_cannot_hold_and_frees_once_one_is_sent() {
        let (harness, _, mut stream) = Opening { budget: 8, ..Opening::new(Probe::holding()) }.bind().await;
        let (peer, peer_address) = outside().await;
        let budget = harness.handle.upload_budget.clone();

        stream.send(Some(peer_address), b"aaaaaa").await;
        until(|| harness.handle.policy.paced().len() == 1).await;
        assert_eq!(budget.available_permits(), 2, "held while it waits on pacing");
        stream.send(Some(peer_address), b"bbbbbb").await;
        until(|| harness.metric(Counter::UdpUploadShed) == 1).await;

        harness.handle.policy.up.add_permits(2);
        assert_eq!(receive(&peer).await.0, b"aaaaaa");
        until(|| budget.available_permits() == 8).await;
        stream.send(Some(peer_address), b"cccccc").await;
        assert_eq!(receive(&peer).await.0, b"cccccc");
    }

    #[tokio::test]
    async fn a_close_ends_the_socket_and_its_stream_and_frees_the_port_before_it_is_answered() {
        let (mut harness, local, mut stream) = Opening::new(Probe::open()).bind().await;
        // A full reply queue holds the answer back, so the port must be free while the answer still waits.
        let mut held = 0;
        while harness.handle.replies.try_send(RelayPacket::Draining).is_ok() {
            held += 1;
        }
        harness.requests.send(ClientPacket::UdpClose { id: 2, socket: SOCKET }).await.unwrap();
        until(|| std::net::UdpSocket::bind(local).is_ok()).await;
        for _ in 0..held {
            assert_eq!(harness.reply().await, RelayPacket::Draining);
        }
        assert_eq!(harness.reply().await, RelayPacket::Ok { id: 2 });
        assert!(harness.ended().await.is_ok());
        let read = timeout(WAIT, stream.recv.read(&mut [0; 1])).await.expect("the stream ends in time");
        assert_eq!(read.unwrap(), 0);
    }

    /// Moves the runtime's clock on by `by` at once, then lets it run in real time again.
    async fn later(by: Duration) {
        tokio::time::pause();
        tokio::time::advance(by).await;
        tokio::time::resume();
    }

    /// Runs `run` with the runtime's clock paused, so that the clock tells what the relay slept: it moves only as `run`
    /// advances it, and to the end of the relay's next sleep whenever the runtime has nothing left to do, which is at
    /// once. A timeout of the runtime's would end at once too while `run` waits on a socket, so `run` uses none, and
    /// the test fails when `run` takes a minute of real time.
    async fn paused<F: Future>(run: F) -> F::Output {
        let (expired, expiry) = tokio::sync::oneshot::channel();
        std::thread::spawn(move || {
            let started = std::time::Instant::now();
            while !expired.is_closed() && started.elapsed() < Duration::from_secs(60) {
                std::thread::sleep(Duration::from_millis(20));
            }
            let _ = expired.send(());
        });
        tokio::time::pause();
        let output = tokio::select! {
            output = run => output,
            _ = expiry => panic!("a minute passed under the paused clock"),
        };
        tokio::time::resume();
        output
    }

    #[tokio::test]
    async fn under_the_default_policy_a_socket_takes_a_datagram_from_anyone() {
        let (harness, local, mut stream) = Opening::new(admitted(true)).bind().await;
        let (stranger, stranger_address) = outside().await;
        stranger.send_to(b"unasked", local).await.unwrap();
        assert_eq!(stream.next().await, (Some(stranger_address), b"unasked".to_vec()));
        assert_eq!(harness.metric(Counter::UdpDroppedUnasked), 0);
    }

    #[tokio::test]
    async fn a_socket_that_takes_answers_only_drops_and_counts_what_comes_unasked_and_meters_none_of_it() {
        let opening = Opening { local: wildcard(), ..Opening::new(Probe::answers_only()) };
        let (harness, local, mut stream) = opening.bind().await;
        let port = local.port();
        let (peer, peer_address) = outside().await;
        let stranger = UdpSocket::bind("[::1]:0").await.unwrap();

        stranger.send_to(b"unasked", sa(&format!("[::1]:{port}"))).await.unwrap();
        until(|| harness.metric(Counter::UdpDroppedUnasked) == 1).await;
        stream.send(Some(peer_address), b"up").await;
        assert_eq!(receive(&peer).await.0, b"up");
        peer.send_to(b"answer", sa(&format!("127.0.0.1:{port}"))).await.unwrap();
        // the answer comes to an IPv6 socket, which spells the IPv4 address it was sent to in its IPv6 form
        let spelled = SocketAddr::from((Ipv4Addr::LOCALHOST.to_ipv6_mapped(), peer_address.port()));
        assert_eq!(stream.next().await, (Some(spelled), b"answer".to_vec()));

        assert_eq!(harness.handle.policy.paced(), [(Direction::Up, 2), (Direction::Down, 6)]);
        let counted = [Counter::BytesUp, Counter::BytesDown, Counter::UdpBytesDelivered].map(|c| harness.metric(c));
        assert_eq!(counted, [2, 6, 8]);
        let line = r#"webvpn_udp_dropped_total{reason="unasked"} 1"#;
        let rendered = harness.handle.relay.render_metrics(1);
        assert!(rendered.lines().any(|rendered| rendered == line), "{line:?} is not in\n{rendered}");
    }

    #[tokio::test]
    async fn an_answer_comes_from_the_port_the_socket_sent_to() {
        let (harness, local, mut stream) = Opening::new(Probe::answers_only()).bind().await;
        let (peer, peer_address) = outside().await;
        let (next_door, next_door_address) = outside().await;
        assert_eq!(next_door_address.ip(), peer_address.ip());

        stream.send(Some(peer_address), b"up").await;
        assert_eq!(receive(&peer).await.0, b"up");
        next_door.send_to(b"another port", local).await.unwrap();
        until(|| harness.metric(Counter::UdpDroppedUnasked) == 1).await;
        peer.send_to(b"answer", local).await.unwrap();
        assert_eq!(stream.next().await, (Some(peer_address), b"answer".to_vec()));
    }

    #[tokio::test]
    async fn an_answer_passes_for_five_minutes_from_the_last_datagram_sent_there() {
        let (harness, local, mut stream) = Opening::new(Probe::answers_only()).bind().await;
        let (peer, peer_address) = outside().await;
        let margin = Duration::from_secs(10);

        stream.send(Some(peer_address), b"first").await;
        receive(&peer).await;
        later(UDP_LIFE - margin).await;
        peer.send_to(b"in time", local).await.unwrap();
        assert_eq!(stream.next().await.1, b"in time");
        // the answer did not start the five minutes over
        later(margin).await;
        peer.send_to(b"too late", local).await.unwrap();
        until(|| harness.metric(Counter::UdpDroppedUnasked) == 1).await;

        // a send does
        stream.send(Some(peer_address), b"again").await;
        receive(&peer).await;
        later(UDP_LIFE - margin).await;
        peer.send_to(b"in time again", local).await.unwrap();
        assert_eq!(stream.next().await.1, b"in time again");
        assert_eq!(UDP_LIFE, Duration::from_secs(5 * 60));
    }

    #[tokio::test]
    async fn a_change_of_the_policy_s_answer_holds_from_the_next_datagram_and_only_what_is_sent_under_answers_counts() {
        let (harness, local, mut stream) = Opening::new(Probe::open()).bind().await;
        let policy = &harness.handle.policy;
        let (peer, peer_address) = outside().await;
        let (stranger, stranger_address) = outside().await;

        stream.send(Some(peer_address), b"up").await;
        assert_eq!(receive(&peer).await.0, b"up");
        stranger.send_to(b"taken", local).await.unwrap();
        assert_eq!(stream.next().await, (Some(stranger_address), b"taken".to_vec()));

        // as when the session gives its identity up: what the socket sent while it took everything was not noted
        policy.take_unasked(false);
        stranger.send_to(b"dropped", local).await.unwrap();
        peer.send_to(b"not an answer yet", local).await.unwrap();
        until(|| harness.metric(Counter::UdpDroppedUnasked) == 2).await;
        stream.send(Some(peer_address), b"again").await;
        assert_eq!(receive(&peer).await.0, b"again");
        peer.send_to(b"answer", local).await.unwrap();
        assert_eq!(stream.next().await, (Some(peer_address), b"answer".to_vec()));

        // as when it presents a credential again, then gives it up once more
        policy.take_unasked(true);
        stranger.send_to(b"taken again", local).await.unwrap();
        assert_eq!(stream.next().await, (Some(stranger_address), b"taken again".to_vec()));
        stream.send(Some(stranger_address), b"sent while it takes everything").await;
        assert_eq!(receive(&stranger).await.0, b"sent while it takes everything");
        policy.take_unasked(false);
        stranger.send_to(b"dropped again", local).await.unwrap();
        until(|| harness.metric(Counter::UdpDroppedUnasked) == 3).await;
        peer.send_to(b"still an answer", local).await.unwrap();
        assert_eq!(stream.next().await, (Some(peer_address), b"still an answer".to_vec()));
    }

    // A send, a send the relay turns onto a socket bound on every address, and a connected send.
    #[tokio::test]
    async fn under_the_default_policy_a_socket_notes_none_of_what_it_sends() {
        let relay = Shared::new(Config { own_addresses: vec![ip(OWN)], ..Config::default() });
        // Windows passes nothing between the loopback address and the computer's other addresses (measured
        // 2026-12-11), so there the first socket is on loopback too, as on a host with no route out
        let host = Some(()).filter(|()| cfg!(not(windows))).and_then(|()| host_address(ip("0.0.0.0"), "192.0.2.1:9"));
        let host = host.unwrap_or(ip("127.0.0.1"));
        let opening = |local, policy| Opening { relay: relay.clone(), local, ..Opening::new(policy) };
        let (a, a_local, mut a_stream) = opening(SocketAddr::new(host, 0), Probe::open()).bind().await;
        let (_b, b_local, mut b_stream) = opening(sa("0.0.0.0:0"), Probe::open()).bind().await;
        let (mut c, c_local, mut c_stream) = opening(sa("127.0.0.1:0"), Probe::open()).bind().await;
        let (peer, peer_address) = outside().await;

        a_stream.send(Some(peer_address), b"sent").await;
        assert_eq!(receive(&peer).await.0, b"sent");
        a_stream.send(Some(SocketAddr::new(ip(OWN), b_local.port())), b"turned").await;
        let (a_as_b_sees_it, _) = b_stream.next().await;
        let connect = ClientPacket::UdpConnect { id: 2, socket: SOCKET, remote: peer_address };
        assert_eq!(c.ask(connect).await, RelayPacket::Ok { id: 2 });
        c_stream.send(None, b"connected").await;
        assert_eq!(receive(&peer).await.0, b"connected");

        a.handle.policy.take_unasked(false);
        c.handle.policy.take_unasked(false);
        peer.send_to(b"unasked", SocketAddr::new(host, a_local.port())).await.unwrap();
        b_stream.send(a_as_b_sees_it, b"unasked").await;
        peer.send_to(b"unasked", sa(&format!("127.0.0.1:{}", c_local.port()))).await.unwrap();
        until(|| a.metric(Counter::UdpDroppedUnasked) == 3).await;
    }

    #[tokio::test]
    async fn a_connected_socket_takes_its_peer_s_answers_and_the_system_keeps_the_others_out() {
        let opening = Opening { local: sa("0.0.0.0:0"), ..Opening::new(Probe::answers_only()) };
        let (mut harness, local, mut stream) = opening.bind().await;
        let on_loopback = sa(&format!("127.0.0.1:{}", local.port()));
        let (peer, peer_address) = outside().await;
        let (stranger, _) = outside().await;

        let connect = ClientPacket::UdpConnect { id: 2, socket: SOCKET, remote: peer_address };
        assert_eq!(harness.ask(connect).await, RelayPacket::Ok { id: 2 });
        // a connect sends the peer nothing, so what it sends first is unasked, and the stranger's datagram never
        // reaches the relay
        stranger.send_to(b"stray", on_loopback).await.unwrap();
        peer.send_to(b"first", on_loopback).await.unwrap();
        until(|| harness.metric(Counter::UdpDroppedUnasked) == 1).await;

        stream.send(None, b"up").await;
        assert_eq!(receive(&peer).await, (b"up".to_vec(), on_loopback));
        peer.send_to(b"answer", on_loopback).await.unwrap();
        assert_eq!(stream.next().await, (Some(peer_address), b"answer".to_vec()));
        assert_eq!(harness.metric(Counter::UdpDroppedUnasked), 1);
        assert_eq!(harness.ask(ClientPacket::UdpDisconnect { id: 3, socket: SOCKET }).await, RelayPacket::Ok { id: 3 });
        // once disconnected, the peer is answered for what the socket sent it while connected
        stranger.send_to(b"unasked", on_loopback).await.unwrap();
        until(|| harness.metric(Counter::UdpDroppedUnasked) == 2).await;
        peer.send_to(b"answer again", on_loopback).await.unwrap();
        assert_eq!(stream.next().await, (Some(peer_address), b"answer again".to_vec()));
    }

    #[tokio::test]
    async fn a_connected_socket_s_peer_passes_only_for_five_minutes_from_the_last_datagram_sent_to_it() {
        let (mut harness, local, mut stream) = Opening::new(Probe::answers_only()).bind().await;
        let (peer, peer_address) = outside().await;
        let connect = ClientPacket::UdpConnect { id: 2, socket: SOCKET, remote: peer_address };
        assert_eq!(harness.ask(connect).await, RelayPacket::Ok { id: 2 });

        stream.send(None, b"up").await;
        receive(&peer).await;
        let margin = Duration::from_secs(10);
        later(UDP_LIFE - margin).await;
        peer.send_to(b"in time", local).await.unwrap();
        assert_eq!(stream.next().await.1, b"in time");
        later(margin).await;
        peer.send_to(b"too late", local).await.unwrap();
        until(|| harness.metric(Counter::UdpDroppedUnasked) == 1).await;
    }

    #[tokio::test]
    async fn a_send_held_by_pacing_across_a_reconnect_notes_the_peer_it_went_to() {
        let policy = Probe { unasked: AtomicBool::new(false), ..Probe::holding() };
        policy.down.add_permits(1);
        // on every address: macOS ends a socket bound to one address at its disconnect
        let opening = Opening { local: sa("0.0.0.0:0"), ..Opening::new(policy) };
        let (mut harness, local, mut stream) = opening.bind().await;
        let on_loopback = sa(&format!("127.0.0.1:{}", local.port()));
        let (first, first_address) = outside().await;
        let (second, second_address) = outside().await;
        let connect = |id, remote| ClientPacket::UdpConnect { id, socket: SOCKET, remote };

        assert_eq!(harness.ask(connect(2, first_address)).await, RelayPacket::Ok { id: 2 });
        stream.send(None, b"held").await;
        until(|| harness.handle.policy.paced().len() == 1).await;
        assert_eq!(harness.ask(connect(3, second_address)).await, RelayPacket::Ok { id: 3 });
        harness.handle.policy.up.add_permits(1);
        assert_eq!(receive(&second).await.0, b"held");
        second.send_to(b"answer", on_loopback).await.unwrap();
        assert_eq!(stream.next().await, (Some(second_address), b"answer".to_vec()));

        assert_eq!(harness.ask(ClientPacket::UdpDisconnect { id: 4, socket: SOCKET }).await, RelayPacket::Ok { id: 4 });
        first.send_to(b"never sent to", on_loopback).await.unwrap();
        until(|| harness.metric(Counter::UdpDroppedUnasked) == 1).await;
    }

    #[tokio::test]
    async fn a_datagram_of_length_0_is_noted_and_judged_as_any_other() {
        let (harness, local, mut stream) = Opening::new(Probe::answers_only()).bind().await;
        let (peer, peer_address) = outside().await;
        let (stranger, _) = outside().await;
        stranger.send_to(b"", local).await.unwrap();
        until(|| harness.metric(Counter::UdpDroppedUnasked) == 1).await;
        stream.send(Some(peer_address), b"").await;
        assert_eq!(receive(&peer).await.0, b"");
        peer.send_to(b"", local).await.unwrap();
        assert_eq!(stream.next().await, (Some(peer_address), Vec::new()));
    }

    #[tokio::test]
    async fn a_send_in_the_ipv4_mapped_spelling_is_answered() {
        let opening = Opening { local: wildcard(), ..Opening::new(Probe::answers_only()) };
        let (harness, local, mut stream) = opening.bind().await;
        let (peer, peer_address) = outside().await;
        let mapped = SocketAddr::from((Ipv4Addr::LOCALHOST.to_ipv6_mapped(), peer_address.port()));
        stream.send(Some(mapped), b"up").await;
        assert_eq!(receive(&peer).await.0, b"up");
        peer.send_to(b"answer", sa(&format!("127.0.0.1:{}", local.port()))).await.unwrap();
        assert_eq!(stream.next().await.1, b"answer");
        assert_eq!(harness.metric(Counter::UdpDroppedUnasked), 0);
    }

    // The client's datagrams come outside the socket's stream on both carriers, and the answers go on a stream toward
    // the client or as datagrams.
    #[tokio::test]
    async fn the_stream_only_carrier_and_the_datagram_fallback_take_answers_only() {
        for (carrier, refuse_streams) in [(UdpCarrier::UniStreamRequired, false), (UdpCarrier::Bidi, true)] {
            let opening = Opening { carrier, refuse_streams, ..Opening::new(Probe::answers_only()) };
            let (mut harness, reply) = opening.start().await;
            let RelayPacket::Socket { local, .. } = reply else { panic!("{reply:?}") };
            let stream = match refuse_streams {
                true => None,
                false => Some(UdpStream::take(&mut harness.client, Opened::Uni).await),
            };
            let (peer, peer_address) = outside().await;
            let (stranger, _) = outside().await;
            stranger.send_to(b"unasked", local).await.unwrap();
            until(|| harness.metric(Counter::UdpDroppedUnasked) == 1).await;
            harness.queue(peer_address, b"up").await;
            assert_eq!(receive(&peer).await.0, b"up");
            peer.send_to(b"answer", local).await.unwrap();
            let answer = match stream {
                Some(mut stream) => stream.next().await,
                None => {
                    let datagram = harness.client.datagram().await;
                    let packet = UdpPacket::decode(&datagram).unwrap();
                    (packet.remote, packet.data.to_vec())
                }
            };
            assert_eq!(answer, (Some(peer_address), b"answer".to_vec()), "{carrier:?}");
        }
    }

    // The datagram goes to the other socket's loopback address and its answer comes from there, while each client sees
    // the relay's public spelling.
    #[tokio::test]
    async fn a_send_the_relay_turns_onto_another_session_s_socket_is_answered_by_that_socket() {
        let relay = Shared::new(Config { own_addresses: vec![ip(OWN), ip("3000:1:2::1")], ..Config::default() });
        let opening = |policy| Opening { relay: relay.clone(), local: wildcard(), ..Opening::new(policy) };
        let (a, a_local, mut a_stream) = opening(Probe::answers_only()).bind().await;
        let (_b, b_local, mut b_stream) = opening(Probe::open()).bind().await;

        b_stream.send(Some(sa(&format!("{OWN}:{}", a_local.port()))), b"unasked").await;
        until(|| a.metric(Counter::UdpDroppedUnasked) == 1).await;
        for dialed in [OWN, "[::ffff:203.0.113.7]", "[3000:1:2::1]"] {
            a_stream.send(Some(sa(&format!("{dialed}:{}", b_local.port()))), b"x").await;
            let (a_as_b_sees_it, _) = b_stream.next().await;
            b_stream.send(a_as_b_sees_it, b"y").await;
            assert_eq!(a_stream.next().await.1, b"y", "an answer to {dialed}");
        }
        assert_eq!(a.metric(Counter::UdpDroppedUnasked), 1);
    }

    // Sent to with each datagram and connected to, by a socket that takes answers only.
    #[tokio::test]
    async fn a_program_of_the_host_on_a_named_port_is_reached_at_an_own_address_and_answers_from_there() {
        let program = UdpSocket::bind("0.0.0.0:0").await.unwrap();
        let port = program.local_addr().unwrap().port();
        let named = Config { own_addresses: vec![ip(OWN)], host_udp_ports: vec![port], ..Config::default() };
        let opening = |config| Opening { relay: Shared::new(config), ..Opening::new(Probe::answers_only()) };
        let (mut harness, _, mut stream) = opening(named.clone()).bind().await;
        let program_address = sa(&format!("{OWN}:{port}"));

        for remote in [Some(program_address), None] {
            if remote.is_none() {
                let connect = ClientPacket::UdpConnect { id: 2, socket: SOCKET, remote: program_address };
                assert_eq!(harness.ask(connect).await, RelayPacket::Ok { id: 2 });
            }
            stream.send(remote, b"up").await;
            let (data, from) = receive(&program).await;
            assert_eq!(data, b"up");
            assert!(from.ip().is_loopback());
            program.send_to(b"down", from).await.unwrap();
            assert_eq!(stream.next().await, (Some(program_address), b"down".to_vec()));
        }

        // The program is bound on every address, so it answers a socket bound to the host's address from that address.
        // On Windows nothing passes between that one and loopback, where the program is dialed.
        if let Some(host) = host_address(ip("0.0.0.0"), "192.0.2.1:9").filter(|_| cfg!(not(windows))) {
            let bound = Opening { local: SocketAddr::new(host, 0), ..opening(named.clone()) };
            let (_harness, _, mut stream) = bound.bind().await;
            stream.send(Some(program_address), b"up").await;
            let (_, from) = receive(&program).await;
            assert_eq!(from.ip(), host);
            program.send_to(b"down", from).await.unwrap();
            assert_eq!(stream.next().await, (Some(SocketAddr::new(host, port)), b"down".to_vec()));
        }

        let (mut harness, ..) = opening(Config { host_udp_ports: Vec::new(), ..named }).bind().await;
        let connect = ClientPacket::UdpConnect { id: 2, socket: SOCKET, remote: program_address };
        assert_eq!(code(&harness.ask(connect).await), (2, ErrorCode::REFUSED), "a port no setting names");
    }

    /// The address the host sends from toward `out`, from a socket bound to `every`, when it has a route there.
    fn host_address(every: IpAddr, out: &str) -> Option<IpAddr> {
        let probe = std::net::UdpSocket::bind(SocketAddr::new(every, 0)).ok()?;
        probe.connect(out).ok()?;
        probe.local_addr().ok().map(|local| local.ip())
    }

    // Through an own address that is the host's or another, the sender bound on every address or to the host's, and
    // the other socket too. A socket bound on every address is dialed at its loopback address, and answers a socket
    // bound to the host's address from that address. A host with no route out of a family skips that family.
    #[tokio::test]
    async fn an_answer_through_an_own_address_comes_whatever_each_socket_is_bound_to() {
        let families = [(ip("0.0.0.0"), "192.0.2.1:9", OWN), (ip("::"), "[2001:db8::1]:9", "3000:1:2::1")];
        for (every, out, elsewhere) in families {
            let Some(host) = host_address(every, out) else { continue };
            for own in [host, ip(elsewhere)] {
                for (a_bound, b_bound) in [(every, every), (every, host), (host, every), (host, host)] {
                    // Windows passes nothing between the loopback address, where a socket bound on every address is
                    // dialed, and the computer's other addresses (measured 2026-12-11): there a socket bound to one
                    // address reaches the sockets at that address only.
                    if cfg!(windows) && a_bound != b_bound {
                        continue;
                    }
                    let relay = Shared::new(Config { own_addresses: vec![own], ..Config::default() });
                    let opening = |bound, policy| {
                        Opening { relay: relay.clone(), local: SocketAddr::new(bound, 0), ..Opening::new(policy) }
                    };
                    let (a, _, mut a_stream) = opening(a_bound, Probe::answers_only()).bind().await;
                    let (_b, b_local, mut b_stream) = opening(b_bound, Probe::open()).bind().await;

                    a_stream.send(Some(SocketAddr::new(own, b_local.port())), b"x").await;
                    let (a_as_b_sees_it, _) = b_stream.next().await;
                    b_stream.send(a_as_b_sees_it, b"y").await;
                    let pairing = format!("A on {a_bound}, B on {b_bound}, through {own}");
                    let answer = timeout(WAIT / 2, a_stream.next()).await.expect(&pairing);
                    assert_eq!(answer.1, b"y", "{pairing}");
                    assert_eq!(a.metric(Counter::UdpDroppedUnasked), 0, "{pairing}");
                }
            }
        }
    }

    // Only the socket the datagram went to answers it, not another one at the host's address and that port.
    #[tokio::test]
    async fn a_socket_at_the_host_address_and_the_port_of_a_relay_socket_on_loopback_does_not_answer() {
        // on Windows a socket at the host's address reaches none on loopback, so the case does not come up
        let Some(host) = host_address(ip("0.0.0.0"), "192.0.2.1:9").filter(|_| cfg!(not(windows))) else { return };
        let relay = Shared::new(Config { own_addresses: vec![ip(OWN)], ..Config::default() });
        let opening = |local, policy| Opening { relay: relay.clone(), local, ..Opening::new(policy) };
        let (a, a_local, mut a_stream) = opening(SocketAddr::new(host, 0), Probe::answers_only()).bind().await;
        let (_b, b_local, mut b_stream) = opening(sa("127.0.0.1:0"), Probe::open()).bind().await;
        a_stream.send(Some(SocketAddr::new(ip(OWN), b_local.port())), b"x").await;
        b_stream.next().await;
        let other = UdpSocket::bind(SocketAddr::new(host, b_local.port())).await.unwrap();
        other.send_to(b"not an answer", SocketAddr::new(host, a_local.port())).await.unwrap();
        until(|| a.metric(Counter::UdpDroppedUnasked) == 1).await;
    }

    #[tokio::test]
    async fn a_send_the_policy_refuses_asks_nothing_of_its_destination() {
        let (refused, refused_address) = outside().await;
        let policy = Probe { unasked: AtomicBool::new(false), ..Probe::refusing(refused_address) };
        let (harness, local, mut stream) = Opening::new(policy).bind().await;
        let (peer, peer_address) = outside().await;

        stream.send(Some(refused_address), b"refused").await;
        stream.send(Some(peer_address), b"up").await;
        assert_eq!(receive(&peer).await.0, b"up");
        refused.send_to(b"unasked", local).await.unwrap();
        until(|| harness.metric(Counter::UdpDroppedUnasked) == 1).await;
        peer.send_to(b"answer", local).await.unwrap();
        assert_eq!(stream.next().await, (Some(peer_address), b"answer".to_vec()));
    }

    // A datagram longer than IPv4 carries fails in the system, so its destination is no answer.
    #[tokio::test]
    async fn a_send_the_system_fails_makes_nothing_an_answer() {
        let (harness, local, mut stream) = Opening::new(Probe::answers_only()).bind().await;
        let (peer, peer_address) = outside().await;
        stream.send(Some(peer_address), &vec![0; 65_520]).await;
        until(|| harness.metric(Counter::UdpSendFailed) == 1).await;
        peer.send_to(b"unasked", local).await.unwrap();
        until(|| harness.metric(Counter::UdpDroppedUnasked) == 1).await;
    }

    #[test]
    fn an_address_sent_to_is_answered_for_its_life_from_the_last_send_in_any_spelling() {
        const MS: Duration = Duration::from_millis(1);
        let start = Instant::now();
        let mut asked = Asked::default();
        let to = sa("192.0.2.1:3478");
        asked.sent(to, start);
        assert!(asked.answers(to, start + UDP_LIFE - MS));
        assert!(!asked.answers(to, start + UDP_LIFE));
        assert!(!asked.answers(sa("192.0.2.1:3479"), start), "another port");
        assert!(!asked.answers(sa("192.0.2.2:3478"), start), "another address");
        asked.sent(to, start + UDP_LIFE);
        assert!(asked.answers(to, start + 2 * UDP_LIFE - MS), "a send starts it over");

        // an IPv6 socket spells an IPv4 address in its IPv6 form, and names the scope of a link-local source
        assert!(asked.answers(sa("[::ffff:192.0.2.1]:3478"), start + UDP_LIFE));
        asked.sent(sa("[::ffff:198.51.100.7]:53"), start);
        assert!(asked.answers(sa("198.51.100.7:53"), start));
        asked.sent(sa("[fe80::1]:5000"), start);
        assert!(asked.answers(sa("[fe80::1%2]:5000"), start));
    }

    #[test]
    fn a_socket_at_its_ceiling_forgets_first_where_it_sent_longest_ago_and_takes_answers_from_the_newest() {
        let start = Instant::now();
        let at = |n: usize| start + Duration::from_millis(n as u64);
        let to = |n: usize| SocketAddr::from(([198, 51, 100, 1], 10000 + n as u16));
        let mut asked = Asked::default();
        for n in 0..MAX_ASKED {
            asked.sent(to(n), at(n));
        }
        // sent again, the first is the newest
        asked.sent(to(0), at(MAX_ASKED));
        assert_eq!(asked.0.len(), MAX_ASKED);
        assert!((0..MAX_ASKED).all(|n| asked.answers(to(n), at(MAX_ASKED))));

        // one more frees an eighth at once, the ones sent to longest ago
        asked.sent(to(MAX_ASKED), at(MAX_ASKED + 1));
        let now = at(MAX_ASKED + 1);
        assert_eq!(asked.0.len(), MAX_ASKED - MAX_ASKED / 8 + 1);
        for n in 0..=MAX_ASKED {
            assert_eq!(asked.answers(to(n), now), !(1..=MAX_ASKED / 8).contains(&n), "{n}");
        }

        // those past their life go first, and when that frees enough, alone
        let mut asked = Asked::default();
        let past = 300;
        for n in 0..MAX_ASKED {
            asked.sent(to(n), if n < past { start } else { start + UDP_LIFE / 2 });
        }
        asked.sent(to(MAX_ASKED), start + UDP_LIFE);
        assert_eq!(asked.0.len(), MAX_ASKED - past + 1);
        assert!((past..=MAX_ASKED).all(|n| asked.answers(to(n), start + UDP_LIFE)));
    }

    #[test]
    fn what_a_socket_remembers_stays_in_the_table_its_ceiling_is_priced_at() {
        assert_eq!(std::mem::size_of::<((IpAddr, u16), Instant)>(), 40);
        // A new address with every datagram, many times the ceiling. The table's room is what it holds and what it
        // can still take without growing, so it is the most 2048 slots hold, and twice that had it grown.
        let start = Instant::now();
        let mut asked = Asked::default();
        for n in 0..40 * MAX_ASKED {
            let to = SocketAddr::from((Ipv4Addr::from_bits(0xc633_0000 + n as u32), 4000));
            asked.sent(to, start + Duration::from_micros(n as u64));
            assert!(asked.0.len() <= MAX_ASKED);
        }
        assert_eq!(asked.0.capacity(), MAX_ASKED);
    }

    #[tokio::test]
    async fn a_datagram_the_hook_let_through_goes_out_before_the_hook_waits_again() {
        let (harness, local, mut stream) = Opening::new(Probe::holding()).bind().await;
        let (peer, peer_address) = outside().await;
        for index in 0..10u8 {
            peer.send_to(&[index], local).await.unwrap();
        }
        until(|| harness.handle.policy.paced().len() == 1).await;

        for index in 0..10u8 {
            harness.handle.policy.down.add_permits(1);
            assert_eq!(stream.next().await, (Some(peer_address), vec![index]));
        }
        assert_eq!(harness.handle.policy.paced().len(), 10);
    }

    #[tokio::test]
    async fn every_datagram_of_a_failed_write_counts_once_as_read_and_once_as_lost() {
        // Whole batch write failure once all 6 permits let the batch through.
        let (mut harness, local, stream) = Opening::new(Probe::holding()).bind().await;
        let (peer, _) = outside().await;
        for _ in 0..6 {
            peer.send_to(&[0; 100], local).await.unwrap();
        }
        until(|| harness.handle.policy.paced().len() == 1).await;
        drop(stream);
        harness.handle.policy.down.add_permits(6);
        assert_eq!(harness.reply().await, RelayPacket::Closed { socket: SOCKET, code: ErrorCode::OTHER });
        assert!(harness.ended().await.is_ok());
        assert_eq!(harness.metric(Counter::BytesDown), 600);
        assert_eq!(harness.metric(Counter::UdpDeliverFailed), 6);
        assert_eq!(harness.metric(Counter::UdpBytesDelivered), 0);
        assert_eq!(harness.handle.policy.paced().len(), 6);

        // Flush failure when a hook waits mid-batch: the batch and the waiting datagram both count as lost.
        let (mut harness, local, stream) = Opening::new(Probe::holding()).bind().await;
        let (peer, _) = outside().await;
        for _ in 0..3 {
            peer.send_to(&[0; 100], local).await.unwrap();
        }
        until(|| harness.handle.policy.paced().len() == 1).await;
        drop(stream);
        harness.handle.policy.down.add_permits(2);
        assert_eq!(harness.reply().await, RelayPacket::Closed { socket: SOCKET, code: ErrorCode::OTHER });
        assert!(harness.ended().await.is_ok());
        assert_eq!(harness.metric(Counter::BytesDown), 300);
        assert_eq!(harness.metric(Counter::UdpDeliverFailed), 3);
        assert_eq!(harness.metric(Counter::UdpBytesDelivered), 0);
        assert_eq!(harness.handle.policy.paced().len(), 3);
    }

    /// What sessions that pace in turn share: the turn, the tokens, and the calls made.
    struct Bucket {
        turn: tokio::sync::Mutex<()>,
        tokens: Semaphore,
        calls: AtomicUsize,
    }

    /// A policy whose sessions pace on one bucket in turn, as a relay with one budget for several sessions may: a call
    /// takes the turn, waits under it for a token, and gives the turn back when it returns.
    struct Turns(Arc<Bucket>);

    impl Session for Turns {
        type Permit = ();

        fn open_socket(&self, _kind: SocketKind) -> Result<(), Refusal> {
            Ok(())
        }

        fn check_egress(&self, _proto: Proto, _target: SocketAddr) -> Result<(), Refusal> {
            Ok(())
        }

        fn check_bind(&self, _proto: Proto, _local: SocketAddr) -> Result<(), Refusal> {
            Ok(())
        }

        async fn relayed(&self, direction: Direction, _bytes: usize) {
            if direction == Direction::Down {
                self.0.calls.fetch_add(1, Ordering::Relaxed);
                let _turn = self.0.turn.lock().await;
                self.0.tokens.acquire().await.expect("the bucket stays open").forget();
            }
        }
    }

    const TURN_PAYLOAD: usize = 1000;
    /// The datagrams of `TURN_PAYLOAD` bytes a socket's stream holds unread: 64 frames of 1019 bytes, which leave room
    /// for 320 bytes more.
    const TURN_FIT: usize = STREAM_BUFFER / (4 + 4 + 7 + 4 + TURN_PAYLOAD);

    /// Two sockets that pace on one bucket, and a peer. The first socket's client reads nothing: its stream is full,
    /// the relay waits on it to write one datagram more, and the hook of the datagram behind that one holds the turn
    /// and waits for a token.
    async fn a_hook_holding_the_turn_behind_a_write_that_waits(
    ) -> (Arc<Bucket>, [Harness<Turns>; 2], [UdpStream; 2], SocketAddr, UdpSocket, SocketAddr) {
        let bucket =
            Arc::new(Bucket { turn: Default::default(), tokens: Semaphore::new(0), calls: AtomicUsize::new(0) });
        let (mut stalled, stalled_local, stalled_stream) = Opening::new(Turns(bucket.clone())).bind().await;
        assert_eq!(stalled.set(2, UdpOption::RecvBufferSize(256 * 1024)).await, RelayPacket::Ok { id: 2 });
        let (reading, reading_local, reading_stream) = Opening::new(Turns(bucket.clone())).bind().await;
        let (peer, peer_address) = outside().await;

        bucket.tokens.add_permits(TURN_FIT);
        for _ in 0..TURN_FIT {
            peer.send_to(&[0; TURN_PAYLOAD], stalled_local).await.unwrap();
        }
        until(|| stalled.metric(Counter::UdpBytesDelivered) == (TURN_FIT * TURN_PAYLOAD) as u64).await;

        // Two more and one token. The first waits for the token and passes. The hook of the second takes the turn and
        // waits for a token, so the relay writes the first, which the full stream does not take.
        peer.send_to(&[1; TURN_PAYLOAD], stalled_local).await.unwrap();
        peer.send_to(&[2; TURN_PAYLOAD], stalled_local).await.unwrap();
        until(|| bucket.calls.load(Ordering::Relaxed) == TURN_FIT + 1).await;
        bucket.tokens.add_permits(1);
        until(|| bucket.calls.load(Ordering::Relaxed) == TURN_FIT + 2).await;
        assert!(bucket.turn.try_lock().is_err(), "the hook that waits holds the turn");
        assert_eq!(stalled.metric(Counter::UdpBytesDelivered), (TURN_FIT * TURN_PAYLOAD) as u64);
        (bucket, [stalled, reading], [stalled_stream, reading_stream], reading_local, peer, peer_address)
    }

    // In 0.6.2 the hook was polled once, then only the write: the turn stayed with a hook nobody polled for as long
    // as the first client read nothing, and every socket on the bucket stopped.
    #[tokio::test]
    async fn a_client_that_does_not_read_one_socket_does_not_keep_the_pacing_turn_from_another_socket() {
        let (bucket, [stalled, _reading], [_never_read, mut stream], local, peer, peer_address) =
            a_hook_holding_the_turn_behind_a_write_that_waits().await;

        // Tokens for everyone: the hook answers while the write before it still waits, and gives the turn back.
        bucket.tokens.add_permits(1000);
        peer.send_to(b"for the other", local).await.unwrap();
        assert_eq!(stream.next().await, (Some(peer_address), b"for the other".to_vec()));
        assert_eq!(stalled.metric(Counter::UdpBytesDelivered), (TURN_FIT * TURN_PAYLOAD) as u64, "it still waits");
    }

    #[tokio::test]
    async fn a_datagram_whose_hook_answered_while_the_write_before_it_waited_goes_out_behind_that_write() {
        let (bucket, [stalled, _reading], [mut stalled_stream, mut stream], local, peer, peer_address) =
            a_hook_holding_the_turn_behind_a_write_that_waits().await;
        bucket.tokens.add_permits(1000);
        peer.send_to(b"for the other", local).await.unwrap();
        assert_eq!(stream.next().await, (Some(peer_address), b"for the other".to_vec()));

        // The first client reads at last: all it was sent comes, in the order it came.
        for index in 0..TURN_FIT + 2 {
            let mark = index.saturating_sub(TURN_FIT - 1) as u8;
            assert_eq!(stalled_stream.next().await, (Some(peer_address), vec![mark; TURN_PAYLOAD]), "datagram {index}");
        }
        until(|| stalled.metric(Counter::UdpBytesDelivered) == ((TURN_FIT + 2) * TURN_PAYLOAD) as u64).await;
        assert_eq!(bucket.calls.load(Ordering::Relaxed), TURN_FIT + 3, "one call for each datagram");
        assert_eq!(stalled.metric(Counter::UdpDeliverFailed), 0);
    }

    // One datagram at a time: a peer answers each datagram the client sends, and the client sends the next one 100 us
    // after it read the answer, as on a path with a short round trip. The datagrams come at 10,000 a second only while
    // the relay does not pause, so a pause brings one of them. In 0.6.2 a socket that counted as busy paused after
    // every read, which held this exchange at about 4,000 a second: it took 2.5 times as long as with no pause.
    #[tokio::test]
    async fn an_exchange_of_one_datagram_at_a_time_is_paused_only_now_and_then() {
        const EXCHANGES: u32 = 10_000;
        const ROUND_TRIP: Duration = Duration::from_micros(100);
        let (_harness, local, mut stream) = Opening::new(Probe::open()).bind().await;
        let (echo, echo_address) = outside().await;

        let took = paused(async {
            let (start, mut buffer) = (Instant::now(), [0; 16]);
            for index in 0..EXCHANGES {
                tokio::time::advance(ROUND_TRIP).await;
                stream.send(Some(echo_address), &index.to_be_bytes()).await;
                let (size, from) = echo.recv_from(&mut buffer).await.unwrap();
                assert_eq!((&buffer[..size], from), (&index.to_be_bytes()[..], local));
                echo.send_to(&buffer[..size], from).await.unwrap();
                assert_eq!(stream.next_untimed().await, (Some(echo_address), index.to_be_bytes().to_vec()));
            }
            start.elapsed()
        })
        .await;
        let unpaused = ROUND_TRIP * EXCHANGES;
        assert!(took > unpaused, "the socket never counted as busy");
        assert!(took <= unpaused.mul_f64(1.03), "{EXCHANGES} exchanges took {took:?}, and {unpaused:?} with no pause");
    }

    #[tokio::test]
    async fn datagrams_that_wait_together_reach_the_stream_whole_and_in_order() {
        let (mut harness, local, mut stream) = Opening::new(Probe::open()).bind().await;
        assert_eq!(harness.set(2, UdpOption::RecvBufferSize(256 * 1024)).await, RelayPacket::Ok { id: 2 });
        let (peer, peer_address) = outside().await;

        let rounds: [Vec<usize>; 4] = [
            vec![100; 80],
            (0..70).map(|i| 800 + (i * 101) % 601).collect(),
            (0..80).map(|i| 4 + (i * 199) % 1397).collect(),
            vec![8_000; 10],
        ];
        let mut seq = 0u32;
        for sizes in rounds {
            let mut expected = Vec::with_capacity(sizes.len());
            for size in sizes {
                let mut payload = vec![(seq & 0xff) as u8; size];
                payload[..4].copy_from_slice(&seq.to_be_bytes());
                peer.send_to(&payload, local).await.unwrap();
                expected.push(payload);
                seq += 1;
            }
            for payload in expected {
                assert_eq!(stream.next().await, (Some(peer_address), payload));
            }
        }

        // Cross the busy-to-idle transition and then receive again once the retained batch buffer is freed.
        tokio::time::sleep(Duration::from_millis(2)).await;
        let mut marker = vec![0x11u8; 100];
        marker[..4].copy_from_slice(&seq.to_be_bytes());
        peer.send_to(&marker, local).await.unwrap();
        assert_eq!(stream.next().await, (Some(peer_address), marker));
        seq += 1;

        tokio::time::sleep(Duration::from_millis(2)).await;
        let mut burst = Vec::with_capacity(BATCH_DATAGRAMS);
        for _ in 0..BATCH_DATAGRAMS {
            let mut payload = vec![(seq & 0xff) as u8; 100];
            payload[..4].copy_from_slice(&seq.to_be_bytes());
            peer.send_to(&payload, local).await.unwrap();
            burst.push(payload);
            seq += 1;
        }
        for payload in burst {
            assert_eq!(stream.next().await, (Some(peer_address), payload));
        }
        tokio::time::sleep(Duration::from_millis(3)).await;
        for _ in 0..2 {
            let mut payload = vec![(seq & 0xff) as u8; 100];
            payload[..4].copy_from_slice(&seq.to_be_bytes());
            peer.send_to(&payload, local).await.unwrap();
            assert_eq!(stream.next().await, (Some(peer_address), payload));
            seq += 1;
        }
    }

    #[tokio::test]
    async fn a_batch_never_passes_its_bound_and_a_frame_adds_at_most_its_head() {
        let remote = Some(sa("[2001:db8::1]:443"));
        let mut batch = Batch::default();
        assert!(!batch.has_capacity());
        let data = vec![0u8; 100];
        batch.add(&UdpPacket { socket: SOCKET, remote, data: &data });
        assert!(batch.has_capacity());
        assert_eq!(batch.frames.len(), FRAME_HEAD_BYTES + data.len());

        let mut batch = Batch::default();
        let chunk = vec![0x5au8; 1000];
        while batch.fits(chunk.len()) {
            batch.add(&UdpPacket { socket: SOCKET, remote, data: &chunk });
            assert!(batch.frames.len() <= BATCH_BYTES);
            assert!(batch.frames.capacity() <= BATCH_BYTES);
        }
        assert!(batch.datagrams > 1);
        let delivered = batch.datagrams * 1000;
        let (mut relay_send, mut client_recv) = tokio::io::duplex(256 * 1024);
        let (carrier, _client) = testing::session(IpAddr::from([192, 0, 2, 1]));
        let metrics = Metrics::default();
        let read = tokio::spawn(async move {
            let mut total = 0;
            let mut scratch = [0u8; 8192];
            loop {
                let n = client_recv.read(&mut scratch).await.unwrap();
                if n == 0 {
                    return total;
                }
                total += n;
            }
        });
        assert!(batch.write(Some(&mut relay_send), &carrier, false, &metrics, SOCKET).await);
        assert!(batch.has_capacity());
        batch.free();
        assert!(!batch.has_capacity());

        let empty = Batch::default();
        assert!(empty.fits(65_000));

        // A single frame past BATCH_BYTES still fits an empty batch, and its oversized capacity is released on write.
        let mut large = Batch::default();
        let jumbo = vec![0x33u8; 65_536];
        assert!(large.fits(jumbo.len()));
        large.add(&UdpPacket { socket: SOCKET, remote, data: &jumbo });
        assert!(large.frames.capacity() > BATCH_BYTES);
        assert!(large.write(Some(&mut relay_send), &carrier, false, &metrics, SOCKET).await);
        assert!(!large.has_capacity());
        assert_eq!(large.frames.capacity(), 0);
        drop(relay_send);
        assert_eq!(metrics.get(Counter::UdpBytesDelivered), delivered + 65_536);
        assert!(read.await.unwrap() > delivered as usize + 65_536);
    }

    // A batch keeps its buffer between the writes of one wake, and a busy socket's between wakes.
    #[tokio::test]
    async fn a_batch_that_kept_its_buffer_stays_within_its_bound_for_a_larger_frame() {
        let remote = Some(sa("192.0.2.1:443"));
        let (mut relay_send, _client_recv) = tokio::io::duplex(1 << 20);
        let (carrier, client) = testing::session(IpAddr::from([192, 0, 2, 1]));
        let metrics = Metrics::default();
        let mut batch = Batch::default();

        let first = vec![1; 40_000];
        batch.add(&UdpPacket { socket: SOCKET, remote, data: &first });
        assert!(batch.frames.capacity() <= FRAME_HEAD_BYTES + first.len());
        // the next datagram does not fit beside it, so the download writes the batch, which keeps its buffer
        let second = vec![2; 50_000];
        assert!(!batch.fits(second.len()));
        assert!(batch.write(Some(&mut relay_send), &carrier, false, &metrics, SOCKET).await);
        assert_eq!(*client.ahead.lock().unwrap(), [None], "the carrier did not run the write, or ran it ahead");
        assert!(batch.has_capacity() && batch.fits(second.len()));

        batch.add(&UdpPacket { socket: SOCKET, remote, data: &second });
        let (held, room) = (batch.frames.len(), batch.frames.capacity());
        assert!(room <= BATCH_BYTES, "a frame of {held} bytes took a buffer of {room} bytes, over a batch's bound");
        // a third joins them: the buffer is the bound, and stays it
        batch.add(&UdpPacket { socket: SOCKET, remote, data: &[3; 100] });
        assert_eq!(batch.frames.capacity(), BATCH_BYTES);
    }

    #[tokio::test]
    async fn a_socket_under_4000_datagrams_a_second_is_never_paused() {
        let (_harness, local, mut stream) = Opening::new(Probe::open()).bind().await;
        let (peer, peer_address) = outside_blocking();
        paused(async {
            let start = Instant::now();
            for round in 0..20u8 {
                // two datagrams a millisecond, each read alone: a pause after the first would hold the second
                for _ in 0..2 {
                    send_all(&peer, local, [vec![round]]);
                    assert_eq!(stream.next_untimed().await, (Some(peer_address), vec![round]));
                }
                assert_eq!(start.elapsed(), Duration::from_millis(round.into()), "the relay slept: the socket paused");
                tokio::time::advance(Duration::from_millis(1)).await;
            }
        })
        .await;
    }

    const BUSY_ROUND: u8 = 16;

    /// Sends a round of `BUSY_ROUND` datagrams that reach the socket together, and reads them.
    async fn round(peer: &std::net::UdpSocket, local: SocketAddr, stream: &mut UdpStream, round: u8) {
        send_all(peer, local, (0..BUSY_ROUND).map(|index| vec![round, index]));
        for index in 0..BUSY_ROUND {
            assert_eq!(stream.next_untimed().await.1, [round, index]);
        }
    }

    /// Under [`paused`]: makes a socket's download count as busy. It has then read a round of datagrams at one wake,
    /// written them at once, and waits in its pause with the batch's buffer kept.
    async fn make_busy(peer: &std::net::UdpSocket, local: SocketAddr, stream: &mut UdpStream) {
        // A first read ends the count that began with the socket, a round is counted with the clock held, and the
        // round that comes a millisecond later finds 4,000 a second or more.
        send_all(peer, local, [vec![0]]);
        assert_eq!(stream.next_untimed().await.1, [0]);
        round(peer, local, stream, 0).await;
        tokio::time::advance(Duration::from_millis(1)).await;
        round(peer, local, stream, 1).await;
    }

    // The clock moves only as the relay sleeps: 500 us, which tokio ends 1 or 2 ms later on a thread nothing else
    // wakes. A round comes while the socket pauses, and is read at one wake once the pause ended.
    #[tokio::test]
    async fn a_busy_socket_is_read_once_a_pause_and_a_pause_lasts_a_millisecond_or_two() {
        const ROUNDS: u8 = 10;
        let (_harness, local, mut stream) = Opening::new(Probe::open()).bind().await;
        let (peer, _) = outside_blocking();
        paused(async {
            make_busy(&peer, local, &mut stream).await;
            let (start, written) = (Instant::now(), stream.writes.count());
            for at in 0..ROUNDS {
                round(&peer, local, &mut stream, 2 + at).await;
            }
            assert_eq!(stream.writes.count() - written, usize::from(ROUNDS), "one write for each round");
            let (slept, pause) = (start.elapsed(), Duration::from_millis(1));
            assert!(slept >= pause * ROUNDS.into(), "{ROUNDS} rounds, and the relay slept {slept:?}: it did not pause");
            assert!(slept <= 2 * pause * ROUNDS.into(), "{ROUNDS} pauses took {slept:?}");
        })
        .await;
    }

    #[tokio::test]
    async fn a_busy_socket_that_went_quiet_holds_no_batch_buffer() {
        let (_harness, local, mut stream) = Opening::new(Probe::open()).bind().await;
        let (peer, _) = outside_blocking();
        paused(async {
            make_busy(&peer, local, &mut stream).await;
            let pausing = testing::live();
            // the pause ends on a socket with nothing to read
            tokio::time::advance(Duration::from_millis(2)).await;
            tokio::task::yield_now().await;
            let quiet = testing::live();
            assert!(pausing - quiet >= BATCH_BYTES as isize, "a quiet socket gave back {} bytes", pausing - quiet);
        })
        .await;
    }

    // Under a policy whose hook answers at once. One that takes a permit of tokio's, as the test's own does, waits
    // each time the task's budget is spent, which cuts a wake's write in two there.
    #[tokio::test]
    async fn datagrams_that_wait_together_go_out_in_writes_of_at_most_64_datagrams_and_64_kib() {
        let (mut harness, local, mut stream) = Opening::new(admitted(true)).bind().await;
        assert_eq!(harness.set(2, UdpOption::RecvBufferSize(256 * 1024)).await, RelayPacket::Ok { id: 2 });
        let (peer, _) = outside_blocking();
        // an IPv4 address: the length, the socket id, the address and the payload's length come ahead of a payload
        let head = 4 + 4 + 7 + 4;
        let written = stream.writes.count();

        send_all(&peer, local, (0..200).map(|_| vec![0; 10]));
        for _ in 0..200 {
            stream.next().await;
        }
        let small = [64, 64, 64, 8].map(|datagrams| datagrams * (head + 10));
        assert_eq!(stream.writes.sizes()[written..], small);

        send_all(&peer, local, (0..10).map(|_| vec![0; 8000]));
        for _ in 0..10 {
            stream.next().await;
        }
        assert_eq!(stream.writes.sizes()[written + small.len()..], [8 * (head + 8000), 2 * (head + 8000)]);
    }

    // The datagram that does not fit goes into the next write: it is counted, and passed to the hook, only once the
    // write before it ended, so that a client that does not read holds back nothing that was counted for it yet.
    #[tokio::test]
    async fn a_datagram_that_does_not_fit_a_batch_is_not_counted_before_that_batch_is_written() {
        const PAYLOAD: usize = 8000;
        let (mut harness, local, _never_read) = Opening::new(Probe::open()).bind().await;
        assert_eq!(harness.set(2, UdpOption::RecvBufferSize(256 * 1024)).await, RelayPacket::Ok { id: 2 });
        let (peer, _) = outside_blocking();

        // 8 frames of 8019 bytes fill the stream but for 1384 bytes
        send_all(&peer, local, (0..8).map(|_| vec![0; PAYLOAD]));
        until(|| harness.metric(Counter::UdpBytesDelivered) == (8 * PAYLOAD) as u64).await;
        // 9 more: 8 make a batch, which the stream does not take, and the ninth waits for that write
        send_all(&peer, local, (0..9).map(|_| vec![1; PAYLOAD]));
        until(|| harness.metric(Counter::BytesDown) >= (16 * PAYLOAD) as u64).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(harness.metric(Counter::BytesDown), (16 * PAYLOAD) as u64);
        assert_eq!(harness.handle.policy.paced().len(), 16);
        assert_eq!(harness.metric(Counter::UdpBytesDelivered), (8 * PAYLOAD) as u64);
    }

    // The relay socket a socket is connected to closes between two datagrams of one wake: here the hook closes it as
    // it is asked about the third. The two before it were counted and passed to the hook, so they are written.
    #[tokio::test]
    async fn a_socket_that_ends_for_its_relay_peer_s_close_first_writes_the_datagrams_it_took_before() {
        let relay = Shared::new(Config { own_addresses: vec![ip(OWN)], ..Config::default() });
        let (target, target_address) = outside_blocking();
        let registered = relay.hairpin.register(Proto::Udp, target_address).unwrap();
        let closes = Mutex::new(Some((3, Box::new(move || drop(registered)) as Act)));
        let policy = Probe { at_call: closes, ..Probe::open() };
        let (mut harness, local, mut stream) = Opening { relay, ..Opening::new(policy) }.bind().await;
        let remote = sa(&format!("{OWN}:{}", target_address.port()));
        let connect = ClientPacket::UdpConnect { id: 2, socket: SOCKET, remote };
        assert_eq!(harness.ask(connect).await, RelayPacket::Ok { id: 2 });

        let local = sa(&format!("127.0.0.1:{}", local.port()));
        send_all(&target, local, [b"one".to_vec(), b"two".to_vec(), b"three".to_vec()]);
        assert_eq!(stream.next().await.1, b"one");
        assert_eq!(stream.next().await.1, b"two");
        assert_eq!(harness.reply().await, RelayPacket::Closed { socket: SOCKET, code: ErrorCode::OTHER });
        let read = timeout(WAIT, stream.recv.read(&mut [0; 1])).await.expect("the stream ends in time");
        assert_eq!(read.unwrap(), 0, "the third datagram was delivered");
        assert_eq!(stream.writes.count(), 2, "the socket id, then both datagrams at once");
        let counted = [Counter::BytesDown, Counter::UdpBytesDelivered].map(|counter| harness.metric(counter));
        assert_eq!(counted, [11, 6]);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_socket_that_finds_many_datagrams_waiting_lets_other_tasks_run_every_128() {
        let (mut harness, reply) = Opening { refuse_streams: true, ..Opening::new(admitted(true)) }.start().await;
        let RelayPacket::Socket { local, .. } = reply else { panic!("{reply:?}") };
        assert_eq!(harness.set(2, UdpOption::RecvBufferSize(256 * 1024)).await, RelayPacket::Ok { id: 2 });
        let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        for _ in 0..300 {
            peer.send_to(&[0; 10], local).unwrap();
        }

        let mut seen = vec![0];
        for _ in 0..300 {
            harness.client.datagram().await;
            let delivered = harness.metric(Counter::UdpBytesDelivered) / 10;
            if Some(&delivered) != seen.last() {
                seen.push(delivered);
            }
        }
        assert!(seen.iter().any(|&n| n > 0 && n < 300), "socket never yielded mid-burst: {seen:?}");
        assert!(seen.windows(2).all(|w| w[1] - w[0] <= 128), "jumped past one coop budget: {seen:?}");
    }
}
