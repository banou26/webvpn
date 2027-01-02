//! One client's session: the hello exchange, the control stream, and the sockets the client holds.

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::io::ErrorKind;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll};
use std::time::Duration;

use anyhow::{anyhow, bail, Result};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{mpsc, watch, OwnedSemaphorePermit, Semaphore};
use tokio::task::{self, AbortHandle, JoinError, JoinSet};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tokio_util::task::AbortOnDropHandle;
use tracing::{debug, warn};
use webvpn_proto::{
    close, ClientFrame, ClientPacket, DecodeError, ErrorCode, Hello, RelayFrame, RelayPacket, UdpPacket,
    MAX_RELAY_FRAME_BYTES,
};

use crate::dns::{self, MAX_LOOKUPS_PER_SESSION};
use crate::held::{self, Uploads, Watched};
use crate::metrics::{Counter, Metrics};
use crate::pace::{Pace, Turns};
use crate::policy::{Auth, Direction, Refusal, Session, SocketKind};
use crate::relay::{Shared, STOPPING};
use crate::transport::{Ended, SendHalf, Transport, SOCKET_STREAM_SETUP_TIMEOUT};

/// How a session's UDP sockets reach the client, which a carrier picks once for each session it hands to
/// [`Relay::serve`](crate::Relay::serve). It must match what the carrier's clients read. A later carrier may reach its
/// clients another way, so a match over it has a wildcard arm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum UdpCarrier {
    /// One stream both ways for each socket ([`Transport::open_udp_bi`]), as over WebTransport. A socket whose
    /// stream cannot be opened in time sends its packets as datagrams ([`Transport::send_datagram`]) instead, so
    /// only a carrier whose clients read datagrams from the relay may pick it.
    Bidi,
    /// One stream toward the client for each socket ([`Transport::open_uni`]), as over the WebSocket mux, whose
    /// clients send their packets as datagrams and read none. A socket whose stream cannot be opened in time is
    /// refused. Sessions on it count as [`Counter::WsSessions`].
    UniStreamRequired,
}

/// One UDP packet from the client, waiting for its socket. Dropping it gives its bytes back to the session's budget
/// for such packets, so it is kept until its payload has been used.
pub(crate) struct QueuedDatagram {
    pub socket: u32,
    pub remote: Option<SocketAddr>,
    pub data: Vec<u8>,
    pub reservation: OwnedSemaphorePermit,
}

/// What a socket's task shares with its session.
pub(crate) struct SessionHandle<T: Transport, S: Session> {
    pub transport: Arc<T>,
    pub policy: Arc<S>,
    pub relay: Arc<Shared>,
    /// Frames for the client's control stream, written in order by the session.
    pub replies: mpsc::Sender<RelayFrame>,
    /// Both hellos contained `SOCKET_END`. The client reads each socket's stream to the end even after a close.
    pub socket_end: bool,
    pub udp_carrier: UdpCarrier,
    /// The bytes of client UDP packets the session may hold queued.
    pub upload_budget: Arc<Semaphore>,
    /// This visitor's share of the resolver, when the relay looks names up.
    pub lookup_slots: Option<Arc<Semaphore>>,
    /// The places the session's sockets hold, which a socket's task gives back with [`release`](Self::release).
    pub places: Places<S::Permit>,
    /// What the session's estimate of the client upload it holds reads.
    pub uploads: Uploads,
    /// What the client asked to be sent at most, over everything the session holds. Empty until it first asks for a
    /// pace, a group's too, so that a session that never does pays nothing for it.
    pub pace: OnceLock<Pace>,
}

/// A socket holds its permit and group membership until it ends. Stopping only the download releases neither.
pub(crate) struct Place<P> {
    kind: SocketKind,
    _permit: P,
    pace: Option<Arc<Pace>>,
    stop_download: Option<CancellationToken>,
    /// The byte the relay writes a TCP socket's stream up to, as the client named it last. `None` is no such byte.
    pub window: watch::Sender<Option<u32>>,
    /// How many bytes the client wrote on a TCP socket's stream before its close, where that said so, and 0 elsewhere.
    pub upload: u64,
}

impl<P> Place<P> {
    pub(crate) fn new(kind: SocketKind, permit: P) -> Self {
        Self { kind, _permit: permit, pace: None, stop_download: None, window: watch::Sender::default(), upload: 0 }
    }
}

pub(crate) type Places<P> = Arc<Mutex<HashMap<u32, Place<P>>>>;

/// Gives back the place `socket` holds, and its permit with it, when it still holds one, and says whether it did.
fn give_back<P>(places: &Places<P>, socket: u32) -> bool {
    // taken out first, so that the permit is dropped outside the lock
    let place = places.lock().unwrap().remove(&socket);
    place.is_some()
}

pub(crate) type SocketFuture = Pin<Box<dyn Future<Output = Result<()>> + Send>>;

/// A socket for the session to take in, from the session itself for a request or from a listener for a connection
/// it accepted.
pub(crate) struct RegisterSocket {
    pub kind: SocketKind,
    /// The socket's control requests, which its task reads. The opening request is already in it.
    pub requests: mpsc::Sender<ClientPacket>,
    pub datagrams: mpsc::Sender<QueuedDatagram>,
    /// For a listener or a tunnel, where the session tells its task to end as when the relay ends it, with the code
    /// the client is told.
    pub end: Option<mpsc::Sender<ErrorCode>>,
    /// The socket's task, given the id the session assigned.
    pub run: Box<dyn FnOnce(u32) -> SocketFuture + Send>,
    /// Runs when the session does not take the socket in, before `run` and what it holds are dropped.
    pub refused: Box<dyn FnOnce(Refusal) + Send>,
}

/// The part of a session's setup the carrier started: the place it holds among sessions still setting up, its part of
/// its visitor's share of them, for a client that showed its address to be its own, and when setup must be over.
pub(crate) struct Setup {
    pub permit: OwnedSemaphorePermit,
    pub share: Option<OwnedSemaphorePermit>,
    pub deadline: Instant,
}

/// The session never waits for room in these queues, it only `try_send`s, so one stuck socket cannot hold up the
/// routing of the whole session.
pub(crate) const PER_SOCKET_CHANNEL_BUFFER: usize = 100;

/// One queue for the packets of every upload stream of a session, as deep as the WebSocket mux's datagram queue.
const UPLOAD_CHANNEL_BUFFER: usize = 512;

/// Checked before a frame is allocated. `UdpPacket::decode` bounds the payload; this bounds the frame around it.
const MAX_UPLOAD_FRAME_BYTES: usize = 66_000;

/// How long a UDP upload stream's reader may yield to its queue's taker, from its first yield since it last read all
/// the stream held. It lets the taker send on a burst that reaches the reader whole; past it, the packets a slower
/// taker has no room for are dropped until the reader catches up, so the stream does not fill with stale packets. In a
/// debug build of this crate's tests, a burst of 1000 packets beside a busy download needed 6 to 12 ms of it, and
/// beside other work up to 24 ms, with about one run in 200 needing more than all of it (macOS, measured 2026-12-05).
pub(crate) const UPLOAD_HOLD: Duration = Duration::from_millis(25);

/// The client UDP payload bytes one session holds queued, across the upload queue and every socket's queue, so that
/// the queues' item limits alone cannot hold gigabytes across sockets. A packet the budget cannot hold is dropped
/// alone; nothing waits or closes. A packet keeps its bytes while the policy paces it, so a session paced below what
/// its client sends keeps the whole budget queued: 1 MiB is about 0.1 s at 80 Mbit/s. Bursts of 5000 and 20000 packets
/// a second from a page lost none to it at 60 and 200 ms (Chromium 156, measured 2026-12-06).
pub(crate) const UDP_UPLOAD_QUEUED_BYTES_BUDGET: usize = 1024 * 1024;

/// The bytes of lookups' answers one session holds while they wait for its policy or for room in the reply queue, so
/// that a client that asks for long answers and reads none holds no more of them. The answers of ordinary names are a
/// few hundred bytes, so as many as a session may ask at once fit several times.
const WAITING_ANSWERS_BYTES: usize = 1024 * 1024;

const NOT_TAKEN: &str = "the relay does not take this request";

/// The reason a session closed for the relay's bound on held upload carries, for a person.
pub(crate) const HELD_OVER: &str = "the session kept more of the relay's budget for upload than its share";

/// How long the relay gives its `Bye` to reach the client before it closes the session anyway. It covers the wait for
/// room in the reply queue, the write and [`SendHalf::deliver`] together. A client that reads ends the session within a
/// round trip of the `Bye`, so a second covers round trips up to about 900 ms. One that reads nothing, or that does not
/// end the session once it read the `Bye`, holds a closing session for this and the carrier's close, a second at most:
/// together no more than the 2 seconds a stop waits for its sessions to end (`relay::CLOSE_WAIT`).
pub(crate) const BYE_WAIT: Duration = Duration::from_secs(1);

/// Runs one session until the client or the relay ends it, then says `Bye` and closes it.
///
/// `policy` is the session the relay's policy admitted. The relay's `stopping` sends the client `Draining` once and
/// changes nothing else; its `closing` ends the session with `RESTARTING`. Every end closes the session here, with
/// the matching `webvpn_proto::close` code, after a `Bye` with the same code whenever the control stream can carry
/// it. A session whose setup fails or that breaks the protocol ends in `Err`.
pub(crate) async fn run<T: Transport, S: Session>(
    transport: Arc<T>,
    policy: S,
    relay: Arc<Shared>,
    auth: Auth,
    udp_carrier: UdpCarrier,
    setup: Setup,
) -> Result<()> {
    let hello = Hello::new(relay.features(auth), relay.config.agent.clone());
    let (uploads, mut control) = (Uploads::default(), None);
    let greeted = tokio::select! {
        greeted = tokio::time::timeout_at(setup.deadline, greet(&*transport, &uploads, &mut control, hello)) => {
            greeted.unwrap_or(Err(Closing::SETUP_FAILED))
        }
        closing = cut(&relay) => Err(closing),
    };
    drop((setup.permit, setup.share));
    let socket_end = match greeted {
        Ok(socket_end) => socket_end,
        Err(closing) => return closing.close(&*transport, control.as_mut().map(|(send, _)| send)).await,
    };
    let (send, mut reader) = control.expect("a greeting holds the control stream");
    relay.metrics.count(Counter::Sessions);
    if udp_carrier == UdpCarrier::UniStreamRequired {
        relay.metrics.count(Counter::WsSessions);
    }

    let (replies, mut reply_queue) = mpsc::channel(100);
    let carrier = transport.clone();
    let mut writer = AbortOnDropHandle::new(tokio::spawn(async move {
        let mut send = send;
        while let Some(packet) = reply_queue.recv().await {
            carrier.write(Some(0), write(&mut send, &packet)).await?;
            if matches!(packet, RelayFrame::Packet(RelayPacket::Bye { .. })) {
                send.deliver().await;
                break;
            }
        }
        Ok::<_, std::io::Error>(())
    }));

    let lookup_slots = relay.dns.as_ref().map(|dns| dns.visitor_slots(transport.remote_ip()));
    let (register, mut register_queue) = mpsc::channel(100);
    let sockets = Registry::new(
        relay.config.max_sockets_per_session,
        relay.config.max_tunnels_per_session,
        relay.metrics.clone(),
    );
    let mut state = State {
        handle: Arc::new(SessionHandle {
            transport,
            policy: Arc::new(policy),
            relay: relay.clone(),
            replies,
            socket_end,
            udp_carrier,
            upload_budget: Arc::new(Semaphore::new(UDP_UPLOAD_QUEUED_BYTES_BUDGET)),
            lookup_slots,
            places: sockets.places.clone(),
            uploads,
            pace: OnceLock::new(),
        }),
        sockets,
        auth,
        authenticated: false,
        accepted: CancellationToken::new(),
        register,
        lookups: JoinSet::new(),
        answers: Arc::new(Semaphore::new(WAITING_ANSWERS_BYTES)),
    };
    let (upload_sender, mut upload_queue) = mpsc::channel(UPLOAD_CHANNEL_BUFFER);
    let accepting = AbortOnDropHandle::new(tokio::spawn(accept_upload_streams(state.handle.clone(), upload_sender)));
    let watching = AbortOnDropHandle::new(tokio::spawn(held::watch(state.handle.clone())));
    let held_over = state.handle.uploads.over.clone();
    let accepted = state.accepted.clone();

    let mut writer_done = false;
    let serving = async {
        let mut drain_announced = false;
        loop {
            tokio::select! {
                // A failed write is a client that went away, which ends the session as any other end does.
                _ = &mut writer, if !writer_done => {
                    writer_done = true;
                    break Closing::ENDED;
                }
                _ = relay.stopping.cancelled(), if !drain_announced => {
                    drain_announced = true;
                    state.handle.reply(RelayPacket::Draining).await;
                }
                Some(registered) = register_queue.recv() => {
                    match state.sockets.register(&*state.handle.policy, registered) {
                        Ok(_) => state.handle.uploads.wake(),
                        Err(refusal) => {
                            debug!(code = refusal.code.0, "the session did not take in a listener's connection");
                        }
                    }
                }
                Some(_) = state.lookups.join_next(), if !state.lookups.is_empty() => {}
                Some(joined) = state.sockets.tasks.join_next_with_id(), if !state.sockets.tasks.is_empty() => {
                    if let Some(closed) = state.sockets.reap(joined) {
                        state.handle.reply(closed).await;
                    }
                }
                read = reader.next() => match read {
                    Ok(Some(ClientFrame::TcpStop { id, socket })) => {
                        state.handle.reply(state.handle.stop_download(id, socket)).await;
                    }
                    Ok(Some(ClientFrame::TcpWindow { id, socket, bytes })) => {
                        state.handle.reply(state.handle.set_window(id, socket, bytes)).await;
                    }
                    Ok(Some(frame)) => {
                        if let ClientFrame::TcpCloseAfter { socket, bytes, .. } = frame {
                            if let Some(place) = state.handle.places.lock().unwrap().get_mut(&socket) {
                                place.upload = bytes;
                            }
                        }
                        if let Err(closing) = state.dispatch(frame.into_packet()).await {
                            break closing;
                        }
                    }
                    Ok(None) => break Closing::ENDED,
                    Err(_) => break Closing::UNREADABLE,
                },
                Some(queued) = upload_queue.recv() => state.sockets.deliver(queued, &state.handle.relay.metrics),
                datagram = state.handle.transport.recv_datagram() => {
                    let Ok(datagram) = datagram else { break Closing::ENDED };
                    state.datagram(&datagram);
                }
            }
        }
    };
    // Raced rather than one more branch of the loop, which may be waiting on a client that reads nothing.
    let closing = tokio::select! {
        closing = serving => closing,
        closing = cut(&relay) => closing,
        () = held_over.cancelled() => {
            relay.metrics.count(Counter::HeldUploadCloses);
            Closing::HELD_OVER
        }
        Err(_) = tokio::time::timeout_at(setup.deadline, accepted.cancelled()), if auth == Auth::Required => {
            Closing::NO_CREDENTIAL
        }
    };
    // asked before the relay closes the session, since a carrier could take that close for the client's
    relay.metrics.count(match closing.0 {
        close::NORMAL => match state.handle.transport.ended() {
            Ended::Closed => Counter::SessionsEndedClosed,
            Ended::Lost => Counter::SessionsEndedLost,
            Ended::Failed => Counter::SessionsEndedFailed,
        },
        _ => Counter::SessionsEndedRelay,
    });

    // The `Bye` goes behind the replies already queued, and the close goes out while the session's streams are still
    // open, so the client reads why before any of its sockets ends.
    if !writer_done {
        let said = async {
            state.handle.reply(closing.bye()).await;
            let _ = (&mut writer).await;
        };
        writer_done = tokio::time::timeout(BYE_WAIT, said).await.is_ok();
    }
    state.handle.transport.close(closing.0, closing.1).await;

    register_queue.close();
    while register_queue.try_recv().is_ok() {}
    state.sockets.tasks.abort_all();
    while let Some(joined) = state.sockets.tasks.join_next_with_id().await {
        state.sockets.reap(joined);
    }
    // A listener may have reserved a place in the queue before it closed, and can fill it until it is reaped, so
    // only now is no registration left to come.
    while register_queue.try_recv().is_ok() {}
    accepting.abort();
    let _ = accepting.await;
    // its estimate goes back as it is dropped, which the wait makes happen before the session ends
    watching.abort();
    let _ = watching.await;
    state.lookups.shutdown().await;
    if !writer_done {
        writer.abort();
        let _ = writer.await;
    }
    closing.result()
}

/// Closes a session that never ran, before any hello: says `Bye` with `code` and `reason` on a control stream opened
/// for it alone, within [`BYE_WAIT`], then closes the carrier with the same code and reason.
pub(crate) async fn refuse(transport: &impl Transport, code: u32, reason: &str) {
    let said = async {
        let (mut send, _recv) = transport.control_stream().await?;
        say_bye(&mut send, code, reason).await?;
        anyhow::Ok(())
    };
    let _ = tokio::time::timeout(BYE_WAIT, said).await;
    transport.close(code, reason).await;
}

/// Writes `Bye` as the last frame of the control stream and waits for the carrier to deliver it. Unbounded: the
/// caller bounds it with [`BYE_WAIT`]. A reason longer than a relay frame holds after the code is cut on a character,
/// so that a client of any version reads the `Bye`.
async fn say_bye(send: &mut impl SendHalf, code: u32, reason: &str) -> std::io::Result<()> {
    let reason = &reason[..reason.floor_char_boundary(MAX_RELAY_FRAME_BYTES - 4)];
    write(send, &RelayPacket::Bye { code, reason: reason.to_owned() }.into()).await?;
    send.deliver().await;
    Ok(())
}

/// Resolves once the relay's stop gave up waiting for this session, which then closes with `RESTARTING`. Counted as
/// [`Counter::DrainCapCloses`].
async fn cut(relay: &Shared) -> Closing {
    relay.closing.cancelled().await;
    relay.metrics.count(Counter::DrainCapCloses);
    Closing::RESTARTING
}

/// A reason for the relay to close the session: the `close` code the client reads, and a reason for a person.
struct Closing(u32, &'static str);

impl Closing {
    const ENDED: Self = Self(close::NORMAL, "the session ended");
    const RESTARTING: Self = Self(close::RESTARTING, STOPPING);
    const SETUP_FAILED: Self = Self(close::PROTOCOL_ERROR, "the session setup failed");
    const UNREADABLE: Self = Self(close::PROTOCOL_ERROR, "a control frame could not be read");
    const HELD_OVER: Self = Self(close::HELD_UPLOAD, HELD_OVER);
    const NO_CREDENTIAL: Self = Self(close::PROTOCOL_ERROR, "the relay needs a credential, and accepted none");

    fn bye(&self) -> RelayPacket {
        RelayPacket::Bye { code: self.0, reason: self.1.to_owned() }
    }

    /// What `run` ends with: `Err` for a session that failed its setup or broke the protocol.
    fn result(&self) -> Result<()> {
        match self.0 {
            close::NORMAL | close::RESTARTING => Ok(()),
            _ => Err(anyhow!(self.1)),
        }
    }

    /// Says `Bye` on `send`, the control stream when the session has it, within [`BYE_WAIT`], then closes the session.
    async fn close<T: Transport>(self, transport: &T, send: Option<&mut T::Send>) -> Result<()> {
        if let Some(send) = send {
            let _ = tokio::time::timeout(BYE_WAIT, say_bye(send, self.0, self.1)).await;
        }
        transport.close(self.0, self.1).await;
        self.result()
    }
}

/// Opens the control stream into `control`, writes the relay's hello and reads the client's, which must be its first
/// frame.
///
/// Both halves stay with the caller, also when the greeting fails or is cut short, so the receive half is still open
/// while the `Bye` is written. Dropping it sends STOP_SENDING, and Firefox then fails the client's read of the other
/// half as well (bug 1986138): with the receive half dropped first, Firefox 157 read the `Bye` of a hello of another
/// minor version in 0 of 20 sessions, and in 20 of 20 with it held (measured 2026-11-28; Chromium 156 read it either
/// way).
async fn greet<T: Transport>(
    transport: &T,
    uploads: &Uploads,
    control: &mut Option<ControlStream<T>>,
    hello: Hello,
) -> Result<bool, Closing> {
    let offered = hello.features;
    let (send, recv) = transport.control_stream().await.map_err(|_| Closing::SETUP_FAILED)?;
    let (send, reader) = control.insert((send, ControlReader { recv: uploads.count(recv), buf: Vec::new() }));
    write(send, &RelayPacket::Hello(hello).into()).await.map_err(|_| Closing::SETUP_FAILED)?;
    match reader.next().await {
        Ok(Some(ClientFrame::Packet(ClientPacket::Hello(hello)))) if hello.compatible() => {
            Ok(hello.features & offered & webvpn_proto::features::SOCKET_END != 0)
        }
        Ok(Some(ClientFrame::Packet(ClientPacket::Hello(_)))) => {
            Err(Closing(close::VERSION_MISMATCH, "the client's version does not suit the relay"))
        }
        _ => Err(Closing::SETUP_FAILED),
    }
}

async fn write(send: &mut (impl AsyncWrite + Unpin), packet: &RelayFrame) -> std::io::Result<()> {
    let mut frame = Vec::new();
    packet.encode(&mut frame);
    send.write_all(&frame).await?;
    send.flush().await
}

/// The control stream as the session holds it: the relay's side, and the reader of the client's.
type ControlStream<T> = (<T as Transport>::Send, ControlReader<Watched<<T as Transport>::Recv>>);

/// Reads the client's frames off the control stream.
struct ControlReader<R> {
    recv: R,
    buf: Vec<u8>,
}

impl<R: AsyncRead + Unpin> ControlReader<R> {
    /// The next packet, or `None` once the stream ended or failed.
    ///
    /// The control loop polls this in a `select!` and drops it whenever another branch is ready first, so it loses
    /// nothing when dropped: `read_buf` keeps what it read, and a frame leaves the buffer only when it is returned.
    async fn next(&mut self) -> Result<Option<ClientFrame>, DecodeError> {
        loop {
            if let Some((packet, taken)) = ClientFrame::decode(&self.buf)? {
                self.buf.drain(..taken);
                return Ok(Some(packet));
            }
            match self.recv.read_buf(&mut self.buf).await {
                Ok(0) | Err(_) => return Ok(None),
                Ok(_) => {}
            }
        }
    }
}

impl<T: Transport, S: Session> SessionHandle<T, S> {
    /// Register before announcing the socket, so a stop right behind the announcement cannot be lost.
    pub(crate) fn watch_download(&self, socket: u32) -> Option<CancellationToken> {
        if !self.socket_end {
            return None;
        }
        let mut places = self.places.lock().unwrap();
        let place = places.get_mut(&socket)?;
        let stop = CancellationToken::new();
        place.stop_download = Some(stop.clone());
        Some(stop)
    }

    pub(crate) fn stop_download(&self, id: u32, socket: u32) -> RelayPacket {
        if !self.socket_end {
            return error(id, Refusal::new(ErrorCode::UNSUPPORTED, NOT_TAKEN));
        }
        let stop = match self.places.lock().unwrap().get_mut(&socket) {
            Some(place) if place.kind == SocketKind::Tcp => place.stop_download.take(),
            Some(_) => return error(id, Refusal::new(ErrorCode::UNKNOWN_SOCKET, "no TCP socket has this id")),
            None => None,
        };
        if let Some(stop) = stop {
            stop.cancel();
        }
        RelayPacket::Ok { id }
    }

    /// Has the download of `socket` go up to byte `bytes`, or on without such a byte. It does not wait in the socket's
    /// queue of requests, so it is never `BUSY`.
    pub(crate) fn set_window(&self, id: u32, socket: u32, bytes: Option<u32>) -> RelayPacket {
        if let Some(place) = self.places.lock().unwrap().get(&socket) {
            if place.kind != SocketKind::Tcp {
                return error(id, Refusal::new(ErrorCode::UNKNOWN_SOCKET, "no TCP socket has this id"));
            }
            place.window.send_replace(bytes);
        }
        RelayPacket::Ok { id }
    }

    /// Called after a client close, before the upload is dropped so its stop cannot overtake the finish.
    pub(crate) async fn close_stream(&self, download: &mut impl SendHalf) {
        if self.socket_end {
            let rtt = self.transport.rtt();
            // The client may have a full receive window to drain. With ten 1 MiB replies at a time, Chromium
            // 159 kept 10 to 16 of 200 streams at 250 ms plus two round trips, and one with a second to finish.
            if tokio::time::timeout(Duration::from_secs(1), download.finish_close(rtt)).await.is_ok() {
                return;
            }
        }
        download.abandon();
    }

    /// Queues a frame for the control stream. The writer task drains the queue, so this waits only on the client
    /// reading its control stream.
    pub(crate) async fn reply(&self, packet: RelayPacket) {
        let _ = self.replies.send(packet.into()).await;
    }

    /// Sets what the client is sent at most: over everything the session holds for `group` 0, and for any other over
    /// the group's sockets, which `sockets` join. A group is no more than the pace its sockets hold in common, so it
    /// goes with the last of them.
    fn set_pace(&self, group: u32, bytes_per_second: u32, sockets: &[u32]) {
        let whole = self.pace.get_or_init(|| Pace::new(0));
        if group == 0 {
            return whole.set(bytes_per_second);
        }
        let mut places = self.places.lock().unwrap();
        let held = places.values().find_map(|place| place.pace.as_ref().filter(|pace| pace.group == group).cloned());
        let pace = held.unwrap_or_else(|| Arc::new(Pace::new(group)));
        pace.set(bytes_per_second);
        for socket in sockets {
            if let Some(place) = places.get_mut(socket) {
                place.pace = Some(pace.clone());
            }
        }
    }

    /// Waits until some of the `bytes` that `socket` has for the client may go by what the client asked for, over the
    /// socket's group and then over the session, and says how many. `turns` are the socket's own.
    pub(crate) async fn take_turn(&self, socket: u32, bytes: usize, turns: &Turns) -> usize {
        let Some(whole) = self.pace.get() else { return bytes };
        let group = self.places.lock().unwrap().get(&socket).and_then(|place| place.pace.clone());
        let [in_group, in_session] = turns;
        let bytes = match group {
            // no more than the session lets go with it, or the group would pay twice for the rest
            Some(group) => group.take(bytes.min(whole.room(in_session)), in_group).await,
            None => bytes,
        };
        whole.take(bytes, in_session).await
    }

    /// Waits until a datagram or a packet of `socket` may go to the client whole: for what the client asked for, then
    /// for the policy, which so hears of nothing that still waits here.
    pub(crate) async fn send_down(&self, socket: u32, bytes: usize, turns: &Turns) {
        let mut paid = 0;
        while paid < bytes {
            paid += self.take_turn(socket, bytes - paid, turns).await;
        }
        self.policy.relayed(Direction::Down, bytes).await;
    }

    /// Queues the frames `owed` holds, in order, each of which leaves it only once it is queued: a wait cut short, as
    /// when the relay resets a socket whose task waits here, loses nothing.
    pub(crate) async fn tell(&self, owed: &mut VecDeque<RelayPacket>) {
        while !owed.is_empty() {
            let Ok(permit) = self.replies.reserve().await else { return };
            permit.send(owed.pop_front().expect("a frame is owed").into());
        }
    }

    /// Whether the session holds a socket, whose upload its watch looks at.
    pub(crate) fn watched(&self) -> bool {
        !self.places.lock().unwrap().is_empty()
    }

    /// Gives back the place `socket` holds among the session's sockets, and its permit with it. A socket's task calls
    /// it before it tells the client that the socket ended, by the answer to its close or by `Closed`, so that a client
    /// at a ceiling may open its next socket as soon as it read either. A TCP socket that drains after its close does
    /// not: it keeps its place until its task ends, so that the ceilings bound the connections it holds.
    pub(crate) fn release(&self, socket: u32) {
        give_back(&self.places, socket);
    }

    /// Answers the opening `id` of `socket` with why it failed, as [`tell_last`](Self::tell_last) tells it.
    pub(crate) async fn refuse_opening(&self, socket: u32, id: u32, refusal: Refusal) {
        self.tell_last(socket, VecDeque::from([error(id, refusal)])).await;
    }

    /// Tells the client `owed`, the last frames about a `socket` whose opening failed or which the session reset. Its
    /// place is given back just before the first of them is queued, as [`release`](Self::release) asks, and stays held
    /// while that one waits for room, so that the ceilings also bound the sockets that ended this way for a client that
    /// reads nothing.
    pub(crate) async fn tell_last(&self, socket: u32, mut owed: VecDeque<RelayPacket>) {
        let room = if owed.is_empty() { None } else { self.replies.reserve().await.ok() };
        self.release(socket);
        if let Some(room) = room {
            room.send(owed.pop_front().expect("a frame is owed").into());
            self.tell(&mut owed).await;
        }
    }

    /// Answers the requests left in a socket's queue once its task reads it no more, as the session answers a request
    /// for a socket that is gone: `Ok` for one that ends a socket, `UNKNOWN_SOCKET` for any other. The queue is closed
    /// first, so the session answers every later request itself. A concurrent `try_send` may have reserved
    /// space without writing yet. Only `recv` returning `None` says no such request is left.
    pub(crate) async fn answer_left(&self, requests: &mut mpsc::Receiver<ClientPacket>) {
        requests.close();
        while let Some(request) = requests.recv().await {
            if let Some(answer) = answer_as_gone(request) {
                self.reply(answer).await;
            }
        }
    }
}

/// The answer to a request on an open socket, as for a socket that is gone: `Ok` for one that ends a socket,
/// `UNKNOWN_SOCKET` for any other. None for a request that is not on an open socket.
pub(crate) fn answer_as_gone(request: ClientPacket) -> Option<RelayPacket> {
    Some(match request {
        ClientPacket::TcpClose { id, .. }
        | ClientPacket::TcpReset { id, .. }
        | ClientPacket::TcpUnlisten { id, .. }
        | ClientPacket::UdpClose { id, .. }
        | ClientPacket::IpClose { id, .. } => RelayPacket::Ok { id },
        ClientPacket::TcpSetOption { id, .. }
        | ClientPacket::UdpSetOption { id, .. }
        | ClientPacket::UdpConnect { id, .. }
        | ClientPacket::UdpDisconnect { id, .. } => {
            error(id, Refusal::new(ErrorCode::UNKNOWN_SOCKET, "no open socket has this id"))
        }
        _ => return None,
    })
}

/// What the session's control loop holds between requests.
struct State<T: Transport, S: Session> {
    handle: Arc<SessionHandle<T, S>>,
    auth: Auth,
    authenticated: bool,
    /// Cancelled once a credential was accepted, for good.
    accepted: CancellationToken,
    sockets: Registry<S::Permit>,
    /// Given to each listener, for the connections it accepts.
    register: mpsc::Sender<RegisterSocket>,
    lookups: JoinSet<()>,
    /// The bytes of lookups' answers that may wait to be queued.
    answers: Arc<Semaphore>,
}

impl<T: Transport, S: Session> State<T, S> {
    /// Answers one request, or hands it to what answers it. `Err` closes the session.
    async fn dispatch(&mut self, packet: ClientPacket) -> Result<(), Closing> {
        let reply = match packet {
            ClientPacket::Hello(_) => return Err(Closing(close::PROTOCOL_ERROR, "the client sent a second hello")),
            ClientPacket::Auth { id, credential } => Some(self.authenticate(id, &credential)),
            ClientPacket::Pace { id, group, bytes_per_second, sockets } => {
                self.handle.set_pace(group, bytes_per_second, &sockets);
                Some(RelayPacket::Ok { id })
            }
            ClientPacket::AuthClear { id } => {
                let policy = &self.handle.policy;
                policy.clear_auth();
                let held = std::mem::take(&mut self.authenticated);
                let given_up: Vec<_> = [SocketKind::TcpListener, SocketKind::IpTunnel]
                    .into_iter()
                    .filter(|&kind| held && self.sockets.holds(kind) && !policy.keeps_after_clear_auth(kind))
                    .collect();
                self.handle.relay.metrics.count(Counter::AuthCleared);
                // answered first, so that the client reads the `Ok` before the `Closed` of each socket ended for it
                self.handle.reply(RelayPacket::Ok { id }).await;
                for kind in given_up {
                    self.sockets.end_alone(kind, ErrorCode::AUTH_REQUIRED);
                }
                None
            }
            ClientPacket::TcpConnect { id, .. } => self.open(id, SocketKind::Tcp, true, packet),
            ClientPacket::TcpConnectName { id, .. } => {
                self.open(id, SocketKind::Tcp, self.handle.relay.dns.is_some(), packet)
            }
            ClientPacket::TcpListen { id, .. } => {
                self.open(id, SocketKind::TcpListener, self.handle.relay.config.listen, packet)
            }
            ClientPacket::UdpBind { id, .. } => self.open(id, SocketKind::Udp, true, packet),
            ClientPacket::IpOpen { id } => {
                let refused = self.open(id, SocketKind::IpTunnel, self.handle.relay.config.forwarder.is_some(), packet);
                // the tunnel's task counts the answers it gives
                if let Some(RelayPacket::Error { code, .. }) = &refused {
                    self.handle.relay.metrics.count(Counter::ip_open_refused(*code));
                }
                refused
            }
            ClientPacket::TcpClose { id, socket }
            | ClientPacket::TcpReset { id, socket }
            | ClientPacket::TcpUnlisten { id, socket }
            | ClientPacket::UdpClose { id, socket }
            | ClientPacket::IpClose { id, socket } => self.sockets.end(id, socket, packet),
            ClientPacket::TcpSetOption { id, socket, .. }
            | ClientPacket::UdpSetOption { id, socket, .. }
            | ClientPacket::UdpConnect { id, socket, .. }
            | ClientPacket::UdpDisconnect { id, socket } => {
                self.sockets.forward(id, socket, packet, &self.handle.relay.metrics)
            }
            ClientPacket::DnsQuery { id, query } => self.lookup(id, query),
            ClientPacket::Unknown { id: Some(id), .. } => {
                Some(error(id, Refusal::new(ErrorCode::UNSUPPORTED, NOT_TAKEN)))
            }
            ClientPacket::Unknown { id: None, .. } => None,
        };
        if let Some(reply) = reply {
            self.handle.reply(reply).await;
        }
        Ok(())
    }

    fn authenticate(&mut self, id: u32, credential: &[u8]) -> RelayPacket {
        if self.auth == Auth::None {
            return error(id, Refusal::new(ErrorCode::UNSUPPORTED, "the relay takes no credentials"));
        }
        let metrics = &self.handle.relay.metrics;
        match self.handle.policy.authenticate(credential) {
            Ok(()) => {
                self.authenticated = true;
                self.accepted.cancel();
                metrics.count(Counter::AuthAccepted);
                RelayPacket::Ok { id }
            }
            Err(refusal) => {
                metrics.count(Counter::AuthRefused);
                error(id, refusal)
            }
        }
    }

    /// Why the session may not open what a request asks for, given whether the relay offers it.
    fn refusal_to_open(&self, offered: bool) -> Option<Refusal> {
        if !offered {
            Some(Refusal::new(ErrorCode::UNSUPPORTED, NOT_TAKEN))
        } else if self.auth == Auth::Required && !self.authenticated {
            Some(Refusal::new(ErrorCode::AUTH_REQUIRED, "the relay takes this request only after a credential"))
        } else {
            None
        }
    }

    /// Takes in the socket `request` opens, with the request waiting in its queue for its task to answer. Gives the
    /// session's own answer when the socket is refused.
    fn open(&mut self, id: u32, kind: SocketKind, offered: bool, request: ClientPacket) -> Option<RelayPacket> {
        if let Some(refusal) = self.refusal_to_open(offered) {
            return Some(error(id, refusal));
        }
        let (requests, request_queue) = mpsc::channel(PER_SOCKET_CHANNEL_BUFFER);
        requests.try_send(request).expect("a new queue has room");
        let (datagrams, datagram_queue) = mpsc::channel(PER_SOCKET_CHANNEL_BUFFER);
        let handle = self.handle.clone();
        let mut end = None;
        let run: Box<dyn FnOnce(u32) -> SocketFuture + Send> = match kind {
            SocketKind::Tcp => Box::new(move |socket| Box::pin(crate::tcp::connect(handle, socket, request_queue))),
            SocketKind::TcpListener => {
                let register = self.register.clone();
                let (sender, ending) = mpsc::channel(1);
                end = Some(sender);
                Box::new(move |socket| {
                    Box::pin(crate::listener::listen(handle, socket, request_queue, register, ending))
                })
            }
            SocketKind::Udp => {
                let queue = datagrams.clone();
                Box::new(move |socket| Box::pin(crate::udp::bind(handle, socket, request_queue, datagram_queue, queue)))
            }
            SocketKind::IpTunnel => {
                let (sender, ending) = mpsc::channel(1);
                end = Some(sender);
                Box::new(move |socket| Box::pin(crate::tunnel::open(handle, socket, request_queue, ending)))
            }
        };
        // The session answers a refused request itself, under the request's id.
        let register = RegisterSocket { kind, requests, datagrams, end, run, refused: Box::new(|_| {}) };
        let registered = self.sockets.register(&*self.handle.policy, register);
        if registered.is_ok() {
            self.handle.uploads.wake();
        }
        registered.err().map(|refusal| error(id, refusal))
    }

    /// Starts a lookup, which answers itself. Gives the session's own answer when it may not start.
    fn lookup(&mut self, id: u32, query: Vec<u8>) -> Option<RelayPacket> {
        if let Some(refusal) = self.refusal_to_open(self.handle.relay.dns.is_some()) {
            return Some(error(id, refusal));
        }
        if let Err(refusal) = dns::check_query(&query, &self.handle.relay.metrics) {
            return Some(error(id, refusal));
        }
        if self.lookups.len() >= MAX_LOOKUPS_PER_SESSION {
            self.handle.relay.metrics.count(Counter::DnsRefused);
            return Some(error(id, Refusal::new(ErrorCode::CAPACITY, "the session has too many lookups waiting")));
        }
        let (handle, answers) = (self.handle.clone(), self.answers.clone());
        self.lookups.spawn(async move {
            let (Some(dns), Some(slots)) = (&handle.relay.dns, &handle.lookup_slots) else { return };
            let Some(answer) = dns.lookup(slots, query).await else {
                handle.relay.metrics.count(Counter::DnsFailed);
                let refusal = Refusal::new(ErrorCode::LOOKUP_FAILED, "the resolver did not answer");
                return handle.reply(error(id, refusal)).await;
            };
            // Taken until the answer is queued: it may wait for the policy, and for a client that reads nothing.
            let Ok(_waiting) = answers.try_acquire_many_owned(answer.len() as u32) else {
                handle.relay.metrics.count(Counter::DnsRefused);
                let refusal = Refusal::new(ErrorCode::CAPACITY, "the session leaves too many answers waiting");
                return handle.reply(error(id, refusal)).await;
            };
            // An answer is up to 64 KiB the relay delivers, so it is metered as a socket's bytes are.
            handle.policy.relayed(Direction::Down, answer.len()).await;
            handle.relay.metrics.count(Counter::DnsAnswered);
            handle.reply(RelayPacket::DnsAnswer { id, answer }).await;
        });
        None
    }

    /// Queues a UDP packet the client sent outside any stream for its socket.
    fn datagram(&self, datagram: &[u8]) {
        let metrics = &self.handle.relay.metrics;
        match UdpPacket::decode(datagram) {
            Ok(packet) => {
                if let Some(queued) = reserve(&packet, &self.handle.upload_budget, metrics) {
                    self.sockets.deliver(queued, metrics);
                }
            }
            Err(error) => debug!("a client UDP datagram could not be read: {error}"),
        }
    }
}

/// The `Error` that answers request `id` with `refusal`, whose message is cut on a character to what a relay frame
/// holds after the id and the code.
pub(crate) fn error(id: u32, refusal: Refusal) -> RelayPacket {
    let message = &refusal.message[..refusal.message.floor_char_boundary(MAX_RELAY_FRAME_BYTES - 6)];
    RelayPacket::Error { id, code: refusal.code, message: message.to_owned() }
}

/// The sockets of one session.
///
/// Ids rise through the session and are never used twice: the client holds a stream whose socket it does not know
/// yet and routes UDP packets by id, so a reused id could join a stale stream or a late packet to the next socket
/// given that id.
struct Registry<P> {
    sockets: HashMap<u32, Entry>,
    /// What the ceilings count: a socket's task gives its place back before it tells the client the socket ended, and
    /// a TCP socket that drains after its close keeps it until its task ends.
    places: Places<P>,
    tasks: JoinSet<Result<()>>,
    task_sockets: HashMap<task::Id, u32>,
    next_id: u32,
    max: usize,
    /// The IP tunnels among the sockets, at most.
    max_tunnels: usize,
    metrics: Arc<Metrics>,
}

struct Entry {
    kind: SocketKind,
    requests: mpsc::Sender<ClientPacket>,
    datagrams: mpsc::Sender<QueuedDatagram>,
    end: Option<mpsc::Sender<ErrorCode>>,
    /// Stops the task only. Reaping it then removes the entry and gives the place back, when the task did not.
    abort: AbortHandle,
}

impl<P> Registry<P> {
    fn new(max: usize, max_tunnels: usize, metrics: Arc<Metrics>) -> Self {
        Self {
            sockets: HashMap::new(),
            places: Places::default(),
            tasks: JoinSet::new(),
            task_sockets: HashMap::new(),
            next_id: 0,
            max,
            max_tunnels,
            metrics,
        }
    }

    /// Takes a socket in under the next id, or refuses it when the session holds as many sockets, or for a tunnel as
    /// many tunnels, as it allows, the policy refuses a permit, or the ids are spent. A refusal calls `refused` before
    /// what `run` holds is dropped, and leaves the session as it was.
    fn register<S: Session<Permit = P>>(&mut self, policy: &S, register: RegisterSocket) -> Result<u32, Refusal> {
        let RegisterSocket { kind, requests, datagrams, end, run, refused } = register;
        let (held, tunnels) = {
            let places = self.places.lock().unwrap();
            let tunnels = if kind == SocketKind::IpTunnel {
                places.values().filter(|place| place.kind == SocketKind::IpTunnel).count()
            } else {
                0
            };
            (places.len(), tunnels)
        };
        let admitted = if held >= self.max {
            Err(Refusal::new(ErrorCode::CAPACITY, "the session holds as many sockets as it allows"))
        } else if kind == SocketKind::IpTunnel && tunnels >= self.max_tunnels {
            Err(Refusal::new(ErrorCode::CAPACITY, "the session holds as many IP tunnels as it allows"))
        } else {
            policy.open_socket(kind).and_then(|permit| {
                let socket =
                    self.next_id().ok_or(Refusal::new(ErrorCode::CAPACITY, "the session has no socket id left"))?;
                Ok((socket, permit))
            })
        };
        let (socket, permit) = match admitted {
            Ok(admitted) => admitted,
            Err(refusal) => {
                refused(refusal.clone());
                return Err(refusal);
            }
        };
        // before the task starts, which may give the place back
        self.places.lock().unwrap().insert(socket, Place::new(kind, permit));
        let abort = self.tasks.spawn(run(socket));
        self.task_sockets.insert(abort.id(), socket);
        self.sockets.insert(socket, Entry { kind, requests, datagrams, end, abort });
        self.metrics.count(Counter::SocketsOpened);
        Ok(socket)
    }

    fn holds(&self, kind: SocketKind) -> bool {
        self.sockets.values().any(|entry| entry.kind == kind)
    }

    /// Has the task of every socket of `kind` that can be told so end as when the relay ends it on its own, which
    /// frees what it holds and gives its place back before it tells the client `Closed` with `code`.
    fn end_alone(&mut self, kind: SocketKind, code: ErrorCode) {
        for entry in self.sockets.values_mut().filter(|entry| entry.kind == kind) {
            if let Some(end) = entry.end.take() {
                let _ = end.try_send(code);
            }
        }
    }

    fn next_id(&mut self) -> Option<u32> {
        let id = self.next_id;
        self.next_id = id.checked_add(1)?;
        Some(id)
    }

    /// Removes the socket whose task ended, and gives its place back when the task did not. A listener, UDP socket or
    /// tunnel whose task failed with its place still held never told the client that it ended, since a task gives its
    /// place back just before it does: for one, this gives a `Closed`. A task that failed before it answered the
    /// opening leaves the request unanswered, and its `Closed` names an id the client was never given, which a client
    /// ignores. A TCP socket needs none, since its stream ends.
    fn reap(&mut self, joined: Result<(task::Id, Result<()>), JoinError>) -> Option<RelayPacket> {
        let task = match &joined {
            Ok((task, _)) => *task,
            Err(error) => error.id(),
        };
        let socket = self.task_sockets.remove(&task)?;
        let kind = self.sockets.remove(&socket).map(|entry| entry.kind);
        let untold = give_back(&self.places, socket);
        self.metrics.count(Counter::SocketsClosed);
        let failed = match joined {
            Ok((_, Err(error))) => {
                debug!(socket, "a socket's task failed: {error:#}");
                true
            }
            Err(error) if error.is_panic() => {
                warn!(socket, "a socket's task panicked");
                true
            }
            _ => false,
        };
        let told = failed && untold && kind != Some(SocketKind::Tcp);
        told.then_some(RelayPacket::Closed { socket, code: ErrorCode::OTHER })
    }

    /// The socket `request` names, when it is of the kind the request is for. A socket of another kind is not the
    /// one the client means, so its task is never handed the request.
    fn of_kind(&self, socket: u32, request: &ClientPacket) -> Option<&Entry> {
        self.sockets.get(&socket).filter(|entry| Some(entry.kind) == kind_of(request))
    }

    /// Hands a request the client awaits to its socket's task, which answers it. When the task cannot take it, the
    /// session's own answer: `BUSY` when its queue is full, and `UNKNOWN_SOCKET` when the socket is gone or ending.
    fn forward(&self, id: u32, socket: u32, request: ClientPacket, metrics: &Metrics) -> Option<RelayPacket> {
        let refusal = match self.of_kind(socket, &request).map(|entry| entry.requests.try_send(request)) {
            Some(Ok(())) => return None,
            Some(Err(TrySendError::Full(_))) => {
                metrics.count(Counter::ControlDroppedFull);
                Refusal::new(ErrorCode::BUSY, "the socket has too many requests waiting")
            }
            None | Some(Err(TrySendError::Closed(_))) => {
                Refusal::new(ErrorCode::UNKNOWN_SOCKET, "no open socket has this id")
            }
        };
        Some(error(id, refusal))
    }

    /// Hands a request that ends a socket to its task, which answers it. When the task cannot take it, the session
    /// answers `Ok` itself: a full queue is a task stuck, which is aborted and gives its place back, and a socket gone
    /// or ending is answered so that a repeated or late close never waits. A TCP socket that drains after its close
    /// keeps its place until its task gives it back or is reaped. The queue of any other socket closes only once its
    /// task gave its place back or ended, so a place it still holds is a failed task's, given back before the `Ok`.
    fn end(&self, id: u32, socket: u32, request: ClientPacket) -> Option<RelayPacket> {
        if self.sockets.get(&socket).is_some_and(|entry| Some(entry.kind) != kind_of(&request)) {
            return Some(error(id, Refusal::new(ErrorCode::UNKNOWN_SOCKET, "no open socket of this kind has this id")));
        }
        if let Some(entry) = self.sockets.get(&socket) {
            match entry.requests.try_send(request) {
                Ok(()) => return None,
                Err(TrySendError::Full(_)) => {
                    entry.abort.abort();
                    give_back(&self.places, socket);
                }
                Err(TrySendError::Closed(_)) if entry.kind != SocketKind::Tcp => {
                    give_back(&self.places, socket);
                }
                Err(TrySendError::Closed(_)) => {}
            }
        }
        Some(RelayPacket::Ok { id })
    }

    /// Hands a client UDP packet to its socket's queue. A packet for a socket that is gone arrived after it closed,
    /// and is dropped; one the queue has no room for is dropped and counted.
    fn deliver(&self, queued: QueuedDatagram, metrics: &Metrics) {
        if let Some(entry) = self.sockets.get(&queued.socket) {
            if entry.datagrams.try_send(queued).is_err() {
                metrics.count(Counter::UdpDroppedChannel);
            }
        }
    }
}

/// A session dropped before its teardown reaped its sockets still counts them as closed, which the open sockets gauge
/// reads, and gives their places back, which the tasks it aborts would otherwise hold until they are dropped.
impl<P> Drop for Registry<P> {
    fn drop(&mut self) {
        self.metrics.add(Counter::SocketsClosed, self.sockets.len() as u64);
        let places = std::mem::take(&mut *self.places.lock().unwrap());
        drop(places);
    }
}

/// The kind of socket a request on an open socket is for.
fn kind_of(request: &ClientPacket) -> Option<SocketKind> {
    match request {
        ClientPacket::TcpClose { .. } | ClientPacket::TcpReset { .. } | ClientPacket::TcpSetOption { .. } => {
            Some(SocketKind::Tcp)
        }
        ClientPacket::TcpUnlisten { .. } => Some(SocketKind::TcpListener),
        ClientPacket::UdpClose { .. }
        | ClientPacket::UdpConnect { .. }
        | ClientPacket::UdpDisconnect { .. }
        | ClientPacket::UdpSetOption { .. } => Some(SocketKind::Udp),
        ClientPacket::IpClose { .. } => Some(SocketKind::IpTunnel),
        _ => None,
    }
}

/// `packet` as a socket's queue holds it, its payload's bytes taken from `budget`. `None`, counted, when the budget
/// is spent: that one packet is dropped, and nothing waits or closes.
fn reserve(packet: &UdpPacket, budget: &Arc<Semaphore>, metrics: &Metrics) -> Option<QueuedDatagram> {
    let bytes = u32::try_from(packet.data.len()).ok();
    let Some(reservation) = bytes.and_then(|bytes| budget.clone().try_acquire_many_owned(bytes).ok()) else {
        metrics.count(Counter::UdpUploadShed);
        return None;
    };
    Some(QueuedDatagram { socket: packet.socket, remote: packet.remote, data: packet.data.to_vec(), reservation })
}

/// Takes in the streams the client opens until the session ends. The protocol has one: a unidirectional stream for a
/// UDP socket whose own stream did not reach the client, which starts with the socket's id. Such a stream is read
/// into `queue` while it names a UDP socket of the session and no other stream the client opened is read for that
/// socket. Every other stream is stopped as soon as it is told apart, a bidirectional one at once and a unidirectional
/// one once its id came, or once [`SOCKET_STREAM_SETUP_TIMEOUT`] passed without it, so that what the client sends on
/// it holds none of the session's flow credit.
async fn accept_upload_streams<T: Transport, S: Session>(
    handle: Arc<SessionHandle<T, S>>,
    queue: mpsc::Sender<QueuedDatagram>,
) {
    // The streams belong to these sets rather than to detached tasks: each holds a QUIC receive stream, which keeps
    // the connection referenced, and QUIC sends its close promptly only once they are dropped.
    let (mut naming, mut readers) = (JoinSet::new(), JoinSet::new());
    // the socket each reader reads for, by its task, so that one that panicked frees its socket too
    let mut read_for = HashMap::new();
    loop {
        tokio::select! {
            accepted = handle.transport.accept_uni() => {
                let Ok(mut stream) = accepted else { break };
                let metrics = handle.relay.metrics.clone();
                naming.spawn(async move {
                    let mut id = [0; 4];
                    match tokio::time::timeout(SOCKET_STREAM_SETUP_TIMEOUT, stream.read_exact(&mut id)).await {
                        Ok(Ok(_)) => Some((u32::from_be_bytes(id), stream)),
                        Ok(Err(_)) => None,
                        // dropped, which stops it
                        Err(_) => {
                            metrics.count(Counter::ClientStreamsStopped);
                            None
                        }
                    }
                });
            }
            refused = handle.transport.refuse_stream() => {
                if refused.is_err() {
                    break;
                }
                handle.relay.metrics.count(Counter::ClientStreamsStopped);
            }
            Some(Ok(Some((socket, stream)))) = naming.join_next(), if !naming.is_empty() => {
                let udp = handle.places.lock().unwrap().get(&socket).is_some_and(|place| place.kind == SocketKind::Udp);
                if !udp || read_for.values().any(|&read| read == socket) {
                    handle.relay.metrics.count(Counter::ClientStreamsStopped);
                    continue;
                }
                let (queue, budget) = (queue.clone(), handle.upload_budget.clone());
                let metrics = handle.relay.metrics.clone();
                let mut stream = handle.uploads.count(stream);
                let reader = readers.spawn(async move {
                    if let Err(error) = read_upload_frames(&mut stream, &queue, &budget, &metrics).await {
                        debug!("a UDP upload stream ended: {error:#}");
                    }
                });
                read_for.insert(reader.id(), socket);
            }
            Some(read) = readers.join_next_with_id(), if !readers.is_empty() => {
                let task = match read {
                    Ok((task, ())) => task,
                    Err(error) => error.id(),
                };
                read_for.remove(&task);
            }
        }
    }
}

/// Reads a UDP socket's upload: the socket id once, which routing does not use since every packet names its own
/// socket, then what [`read_upload_frames`] reads.
pub(crate) async fn read_upload_stream(
    stream: &mut (impl AsyncRead + Unpin),
    queue: &mpsc::Sender<QueuedDatagram>,
    budget: &Arc<Semaphore>,
    metrics: &Metrics,
) -> Result<()> {
    stream.read_exact(&mut [0; 4]).await?;
    read_upload_frames(stream, queue, budget, metrics).await
}

/// Reads `[u32 length][UdpPacket]` from a UDP socket's upload, past its socket id, until the client finishes it. A
/// frame over the limit ends this stream only; a packet that cannot be read, or that the budget cannot hold, is
/// dropped alone.
async fn read_upload_frames(
    stream: &mut (impl AsyncRead + Unpin),
    queue: &mpsc::Sender<QueuedDatagram>,
    budget: &Arc<Semaphore>,
    metrics: &Metrics,
) -> Result<()> {
    let mut stream = UploadStream { stream, held_since: None };
    let mut frame = Vec::new();
    // set when a packet found no room in the queue, and cleared once the queue takes one
    let mut full = false;
    loop {
        let mut length = [0; 4];
        if let Err(error) = stream.read_exact(&mut length).await {
            return if error.kind() == ErrorKind::UnexpectedEof { Ok(()) } else { Err(error.into()) };
        }
        let length = u32::from_be_bytes(length) as usize;
        if length > MAX_UPLOAD_FRAME_BYTES {
            bail!("an upload frame is over the limit");
        }
        frame.resize(length, 0);
        stream.read_exact(&mut frame).await?;
        match UdpPacket::decode(&frame) {
            Ok(packet) => {
                // A full queue drops the packet rather than stall this reader, which would hold back the stream's
                // flow credit. A QUIC stream's reads do not yield while it holds data, so a burst would fill the
                // queue before its taker ran: the reader yields once first. A taker that took nothing during that
                // yield is taken as held up, and the packets that find the queue full are dropped with no more yields
                // until it takes one: a yield for each would let the reader take one packet a scheduling round. A
                // taker that takes some, but fewer than the stream brings, holds the reader back for `UPLOAD_HOLD`
                // at most.
                if let Some(queued) = reserve(&packet, budget, metrics) {
                    let sent = match queue.try_send(queued) {
                        Err(TrySendError::Full(queued)) if !full && stream.may_hold() => {
                            task::yield_now().await;
                            queue.try_send(queued)
                        }
                        sent => sent,
                    };
                    full = sent.is_err();
                    if full {
                        metrics.count(Counter::UdpDroppedChannel);
                    }
                }
            }
            Err(error) => debug!("a UDP upload frame could not be read: {error}"),
        }
    }
}

/// A UDP upload stream, which notes how long its reader has held it back to let the queue's taker run.
struct UploadStream<R> {
    stream: R,
    /// When the reader first yielded since it last read all the stream held, which a read that finds nothing clears.
    held_since: Option<Instant>,
}

impl<R> UploadStream<R> {
    /// Whether the reader may yield, which it may for [`UPLOAD_HOLD`] from its first yield.
    fn may_hold(&mut self) -> bool {
        self.held_since.get_or_insert_with(Instant::now).elapsed() < UPLOAD_HOLD
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for UploadStream<R> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        let read = Pin::new(&mut self.stream).poll_read(cx, buf);
        if read.is_pending() {
            self.held_since = None;
        }
        read
    }
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::net::{IpAddr, Ipv4Addr};
    use std::pin::pin;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::Duration;

    use tokio::sync::oneshot;
    use tokio::task::JoinHandle;
    use tokio::time::timeout;
    use webvpn_proto::{features, ip, TcpOption, UdpOption, MAX_CLIENT_FRAME_BYTES, VERSION};

    use super::*;
    use crate::dns::Dns;
    use crate::packet::tests::{ports, v4};
    use crate::plain_dns::tests::{self as plain, Server, LOOPBACK};
    use crate::policy::{Proto, Slot};
    use crate::relay::Config;
    use crate::testing::{self, Client, Control, TestForwarder, WAIT};

    const SITE: &str = "192.0.2.7:443";
    const ANY: &str = "0.0.0.0:0";
    const ACCEPTED: &[u8] = b"accepted";
    const SETUP_TIME: Duration = Duration::from_secs(10);

    fn address(text: &str) -> SocketAddr {
        text.parse().unwrap()
    }

    fn in_use() -> Refusal {
        Refusal::new(ErrorCode::CAPACITY, "the credential's sessions are all open")
    }

    /// A policy for these tests: it accepts one credential, refuses any other with a code of its own, opens at most
    /// `max_sockets` sockets, none by default, so that no test reaches a socket's task, and reaches loopback only.
    #[derive(Clone, Default)]
    struct Probe {
        max_sockets: usize,
        sockets: Arc<AtomicUsize>,
        cleared: Arc<AtomicUsize>,
        /// How many times a socket was asked for.
        asked: Arc<AtomicUsize>,
        /// Where the next `clear_auth` waits, when set.
        stall: Arc<Mutex<Option<std::sync::mpsc::Receiver<()>>>>,
        /// When set, where the bytes a client uploads wait before they move, for a permit each time.
        up_gate: Option<Arc<Semaphore>>,
        /// The same for the bytes it is sent.
        down_gate: Option<Arc<Semaphore>>,
        /// Makes `relayed` panic, as a policy that fails inside a socket's task.
        fails: bool,
        /// Keeps no listener and no tunnel once the session gave its identity up.
        gives_up: bool,
        /// The kinds `keeps_after_clear_auth` was asked about.
        kept: Arc<Mutex<Vec<SocketKind>>>,
    }

    impl Probe {
        fn opening(max_sockets: usize) -> Self {
            Self { max_sockets, ..Self::default() }
        }

        fn held(&self) -> usize {
            self.sockets.load(Ordering::SeqCst)
        }

        /// Makes the next `clear_auth` hold the session's loop until the returned sender is dropped, so that the
        /// session reaps no socket meanwhile. Only on a runtime of several threads.
        fn stall(&self) -> std::sync::mpsc::Sender<()> {
            let (release, stall) = std::sync::mpsc::channel();
            *self.stall.lock().unwrap() = Some(stall);
            release
        }
    }

    impl Session for Probe {
        type Permit = Slot;

        fn authenticate(&self, credential: &[u8]) -> Result<(), Refusal> {
            if credential == ACCEPTED {
                Ok(())
            } else {
                Err(in_use())
            }
        }

        fn clear_auth(&self) {
            self.cleared.fetch_add(1, Ordering::SeqCst);
            let stall = self.stall.lock().unwrap().take();
            if let Some(stall) = stall {
                tokio::task::block_in_place(|| stall.recv().ok());
            }
        }

        fn open_socket(&self, _kind: SocketKind) -> Result<Slot, Refusal> {
            self.asked.fetch_add(1, Ordering::SeqCst);
            Slot::take(&self.sockets, self.max_sockets)
                .ok_or(Refusal::new(ErrorCode::REFUSED, "the test opens no more sockets"))
        }

        fn check_egress(&self, _proto: Proto, target: SocketAddr) -> Result<(), Refusal> {
            if target.ip().is_loopback() {
                Ok(())
            } else {
                Err(Refusal::new(ErrorCode::REFUSED, "the test reaches loopback only"))
            }
        }

        fn check_bind(&self, _proto: Proto, _local: SocketAddr) -> Result<(), Refusal> {
            Ok(())
        }

        fn keeps_after_clear_auth(&self, kind: SocketKind) -> bool {
            self.kept.lock().unwrap().push(kind);
            !self.gives_up
        }

        fn relayed(&self, direction: Direction, _bytes: usize) -> impl Future<Output = ()> + Send {
            assert!(!self.fails, "the test's policy fails inside a socket's task");
            let gate = if direction == Direction::Up { self.up_gate.clone() } else { self.down_gate.clone() };
            async move {
                if let Some(gate) = gate {
                    gate.acquire().await.expect("the gate stays open").forget();
                }
            }
        }
    }

    /// One session under test, driven from the client's side.
    struct Harness {
        client: Client,
        control: Control,
        /// The relay's hello.
        hello: Hello,
        relay: Arc<Shared>,
        policy: Probe,
        setup_slots: Arc<Semaphore>,
        ended: JoinHandle<Result<()>>,
    }

    impl Harness {
        /// A session whose relay wrote its hello, which the client has not answered yet.
        async fn start(config: Config, auth: Auth, udp_carrier: UdpCarrier) -> Self {
            Self::start_with(Probe::default(), config, auth, udp_carrier).await
        }

        async fn start_with(policy: Probe, config: Config, auth: Auth, udp_carrier: UdpCarrier) -> Self {
            let (transport, mut client) = testing::session(IpAddr::from([192, 0, 2, 1]));
            let relay = Shared::new(config);
            let setup_slots = Arc::new(Semaphore::new(1));
            let setup = Setup {
                permit: setup_slots.clone().try_acquire_owned().unwrap(),
                share: None,
                deadline: Instant::now() + SETUP_TIME,
            };
            let ended = tokio::spawn(run(Arc::new(transport), policy.clone(), relay.clone(), auth, udp_carrier, setup));
            let mut control = client.control().await;
            let Some(RelayPacket::Hello(hello)) = control.next().await else { panic!("the relay's first frame") };
            Self { client, control, hello, relay, policy, setup_slots, ended }
        }

        /// A session past its hello exchange.
        async fn open(config: Config, auth: Auth) -> Self {
            let mut harness = Self::start(config, auth, UdpCarrier::Bidi).await;
            harness.control.send(client_hello()).await;
            harness
        }

        /// Sends a request and reads the frame that answers it.
        async fn ask(&mut self, request: ClientPacket) -> RelayPacket {
            self.control.send(request).await;
            self.control.next().await.expect("the relay answers")
        }

        /// Sends each request and reads the error that answers it, as its id and code.
        async fn codes(&mut self, requests: impl IntoIterator<Item = ClientPacket>) -> Vec<(u32, ErrorCode)> {
            let mut codes = Vec::new();
            for request in requests {
                codes.push(code(&self.ask(request).await));
            }
            codes
        }

        /// Sends `request`, under request `id`, and an `AuthClear` behind it that holds the session's loop until the
        /// client read the request's answer. The answer, and what the policy holds at that moment, which the session
        /// could not have changed by reaping a socket's task.
        async fn held_once_answered(&mut self, id: u32, request: ClientPacket) -> (RelayPacket, usize) {
            let stalled = self.policy.stall();
            let mut frames = Vec::new();
            request.encode(&mut frames);
            ClientPacket::AuthClear { id: id + 1 }.encode(&mut frames);
            self.control.write(&frames).await;
            let answer = self.control.next().await.expect("the relay answers");
            let held = self.policy.held();
            drop(stalled);
            assert_eq!(self.control.next().await, Some(RelayPacket::Ok { id: id + 1 }));
            (answer, held)
        }

        /// What the policy holds once the client read the `Ok` of `close`, as [`held_once_answered`] tells it.
        ///
        /// [`held_once_answered`]: Self::held_once_answered
        async fn held_once_closed(&mut self, id: u32, close: ClientPacket) -> usize {
            let (answer, held) = self.held_once_answered(id, close).await;
            assert_eq!(answer, RelayPacket::Ok { id });
            held
        }
    }

    /// What the session ended with, once it ended.
    async fn ended(session: JoinHandle<Result<()>>) -> Result<()> {
        timeout(WAIT, session).await.expect("the session ends in time").expect("the session does not panic")
    }

    /// The next socket task to end.
    async fn next_ended(registry: &mut Registry<Slot>) -> Result<(task::Id, Result<()>), JoinError> {
        timeout(WAIT, registry.tasks.join_next_with_id()).await.expect("a task ends in time").expect("a task")
    }

    fn client_hello() -> ClientPacket {
        ClientPacket::Hello(Hello::new(0, "client under test"))
    }

    /// The id and code of an `Error`.
    fn code(reply: &RelayPacket) -> (u32, ErrorCode) {
        match reply {
            RelayPacket::Error { id, code, .. } => (*id, *code),
            other => panic!("expected an error, got {other:?}"),
        }
    }

    /// A request for each kind of socket, under ids from `first` up.
    fn openers(first: u32) -> [ClientPacket; 3] {
        [
            ClientPacket::TcpConnect { id: first, remote: address(SITE) },
            ClientPacket::TcpListen { id: first + 1, local: address(ANY) },
            ClientPacket::UdpBind { id: first + 2, local: address(ANY) },
        ]
    }

    /// The bytes of `socket` that go in three seconds, or in 4,000 turns, when it always has more.
    async fn busy<T: Transport, S: Session>(session: Arc<SessionHandle<T, S>>, socket: u32) -> usize {
        let (begun, turns, mut went) = (Instant::now(), Turns::default(), 0);
        for _ in 0..4000 {
            if begun.elapsed() < Duration::from_secs(3) {
                went += session.take_turn(socket, 64 * 1024, &turns).await;
            }
        }
        went
    }

    /// Fifty datagrams of 160 bytes a second, as a call or a game has, beside 20 downloads under one number.
    #[tokio::test(start_paused = true)]
    async fn small_datagrams_come_in_time_beside_busy_downloads() {
        let (transport, _client) = testing::session(IpAddr::V4(Ipv4Addr::LOCALHOST));
        let (session, _replies) = crate::tcp::tests::handle(transport, crate::tcp::tests::local(), Config::default());
        session.set_pace(0, 2_000_000, &[]);
        for socket in 0..20 {
            tokio::spawn(busy(session.clone(), socket));
        }
        let (begun, turns) = (Instant::now(), Turns::default());
        let mut late = Vec::new();
        for sent in (0..3000).step_by(20).map(Duration::from_millis) {
            tokio::time::sleep_until(begun + sent).await;
            session.send_down(20, 160, &turns).await;
            late.push(begun.elapsed() - sent);
        }
        late.sort();
        // with a turn for each datagram they come later and later
        assert!(late[142] < Duration::from_millis(100), "95% came within {:?}, half within {:?}", late[142], late[75]);
    }

    /// A session with the sockets 0 to 9, and what it goes on for.
    fn holding_ten() -> (Arc<SessionHandle<impl Transport, impl Session>>, impl Sized) {
        let (transport, client) = testing::session(IpAddr::V4(Ipv4Addr::LOCALHOST));
        let (session, replies) = crate::tcp::tests::handle(transport, crate::tcp::tests::local(), Config::default());
        for socket in 0..10 {
            let permit = session.policy.open_socket(SocketKind::Tcp).unwrap();
            session.places.lock().unwrap().insert(socket, Place::new(SocketKind::Tcp, permit));
        }
        (session, (client, replies))
    }

    #[tokio::test(start_paused = true)]
    async fn sockets_in_a_group_get_the_group_s_whole_number_and_their_part_of_the_session_s() {
        let (session, _held) = holding_ten();
        // Beside ten busy ones in no group they get the group's number, or half the session's where that is less, also
        // with timers that come late, as on a busy machine. At 50 MB/s one comes late for more than one turn anyway.
        for (whole, group, late, due) in [
            (10_000_000, 1_000_000, 0, 3_000_000),
            (10_000_000, 5_500_000, 0, 15_000_000),
            (50_000_000, 40_000_000, 0, 75_000_000),
            (10_000_000, 2_500_000, 10, 7_500_000),
            (10_000_000, 4_500_000, 10, 13_500_000),
            (10_000_000, 4_500_000, 30, 13_500_000),
        ] {
            session.set_pace(0, whole, &[]);
            session.set_pace(1, group, &Vec::from_iter(0..10));
            let mut held_up = JoinSet::new();
            if late > 0 {
                held_up.spawn(async move {
                    loop {
                        tokio::time::advance(Duration::from_millis(late)).await;
                        tokio::time::sleep(Duration::from_micros(200)).await;
                    }
                });
            }
            let grouped: JoinSet<_> = (0..10).map(|socket| busy(session.clone(), socket)).collect();
            let others: JoinSet<_> = (10..20).map(|socket| busy(session.clone(), socket)).collect();
            let went: usize = grouped.join_all().await.iter().sum();
            others.join_all().await;
            // a tenth of a second of the group's may come on top
            assert!(went > due / 100 * 99 && went < due / 100 * 104, "{went} of {due} bytes, {late} ms late");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn what_a_group_and_the_session_left_unused_goes_at_once() {
        let (session, _held) = holding_ten();
        session.set_pace(0, 10_000_000, &[]);
        session.set_pace(1, 1_000_000, &[0]);
        tokio::time::advance(Duration::from_millis(100)).await;
        let read = 64 * 1024;
        assert_eq!(session.take_turn(0, read, &Turns::default()).await, read);
    }

    #[tokio::test(start_paused = true)]
    async fn a_group_pays_for_what_the_session_lets_go_and_for_no_more() {
        let (session, _held) = holding_ten();
        session.set_pace(0, 10_000_000, &[]);
        session.set_pace(1, 10_000, &[0, 1]);
        // the session's is used up, but for what socket 0 has left of a turn
        session.take_turn(2, 10_000, &Turns::default()).await;
        let (begun, turns) = (Instant::now(), [0, 100].map(AtomicUsize::new));
        assert_eq!(session.take_turn(0, 1000, &turns).await, 100);
        assert_eq!(turns[0].load(Ordering::Relaxed), 1400, "of the socket's turn in the group");
        session.take_turn(1, 1, &Turns::default()).await;
        assert_eq!(begun.elapsed().as_millis(), 10, "100 bytes at 10,000 a second");
    }

    #[tokio::test]
    async fn the_relay_s_hello_offers_what_its_config_and_auth_mode_allow() {
        let offers = [
            (true, Auth::None, features::PACE | features::LISTEN),
            (true, Auth::Optional, features::PACE | features::LISTEN | features::AUTH),
            (false, Auth::Required, features::PACE | features::AUTH | features::AUTH_REQUIRED),
        ];
        for (listen, auth, offered) in offers {
            let config = Config { agent: "relay under test".into(), listen, ..Config::default() };
            let harness = Harness::start(config, auth, UdpCarrier::Bidi).await;
            let always = features::SOCKET_END | features::TCP_STOP | features::TCP_WINDOW;
            assert_eq!(harness.hello, Hello::new(offered | always, "relay under test"));
        }
    }

    #[tokio::test]
    async fn an_answer_and_the_stream_of_each_kind_of_socket_go_ahead_of_downloads() {
        let site = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (remote, local) = (site.local_addr().unwrap(), address("127.0.0.1:0"));
        for (carrier, opening) in [
            (UdpCarrier::Bidi, ClientPacket::TcpConnect { id: 1, remote }),
            (UdpCarrier::Bidi, ClientPacket::UdpBind { id: 1, local }),
            (UdpCarrier::UniStreamRequired, ClientPacket::UdpBind { id: 1, local }),
            (UdpCarrier::Bidi, ClientPacket::IpOpen { id: 1 }),
        ] {
            let config = Config { forwarder: Some(Arc::new(TestForwarder::new(1400, 1))), ..Config::default() };
            let mut harness = Harness::start_with(Probe::opening(1), config, Auth::None, carrier).await;
            harness.control.send(client_hello()).await;
            harness.control.send(opening.clone()).await;
            let ahead = harness.client.ahead.clone();
            testing::settled(&format!("{opening:?}"), || *ahead.lock().unwrap() == [Some(0); 2]).await;
        }
    }

    // The task of a socket whose opening failed waits to answer it for as long as the client reads nothing.
    #[tokio::test]
    async fn openings_that_fail_count_toward_the_ceiling_until_their_answers_have_room() {
        const CEILING: usize = 100;
        // the frames of so many openings fit the control stream unread, 16 bytes each, and their answers do not
        const MOST: u32 = 4000;
        // 192.0.2.7 is no address of this host, and the policy reaches loopback only
        let nowhere = address("192.0.2.7:0");
        let openers: [fn(u32, SocketAddr) -> ClientPacket; 3] = [
            |id, remote| ClientPacket::TcpConnect { id, remote },
            |id, local| ClientPacket::TcpListen { id, local },
            |id, local| ClientPacket::UdpBind { id, local },
        ];
        for opener in openers {
            let config = Config { max_sockets_per_session: CEILING, ..Config::default() };
            let mut harness = Harness::start_with(Probe::opening(CEILING), config, Auth::None, UdpCarrier::Bidi).await;
            harness.control.send(client_hello()).await;
            let metrics = harness.relay.metrics.clone();
            let mut sent = 0;
            // half a ceiling at a time, each once the relay took in the sockets before it, until it takes in no more
            while sent < MOST {
                for _ in 0..CEILING / 2 {
                    harness.control.send(opener(sent, nowhere)).await;
                    sent += 1;
                }
                let taken_in = async {
                    while metrics.get(Counter::SocketsOpened) < u64::from(sent) {
                        tokio::time::sleep(Duration::from_millis(1)).await;
                    }
                };
                if timeout(Duration::from_millis(200), taken_in).await.is_err() {
                    break;
                }
            }
            let open = metrics.get(Counter::SocketsOpened) - metrics.get(Counter::SocketsClosed);
            let kind = opener(0, nowhere);
            assert!(open <= CEILING as u64, "{open} sockets' tasks past the ceiling, for {sent} times {kind:?}");
            assert!(sent < MOST, "the relay took in every one of {sent} times {kind:?}");

            // a client that reads on gets an answer to each, and has every place again
            for _ in 0..sent {
                code(&harness.control.next().await.expect("each request is answered"));
            }
            testing::settled("every place is given back", || harness.policy.held() == 0).await;
        }
    }

    #[tokio::test]
    async fn an_opening_keeps_its_place_until_its_answer_has_room_wherever_it_failed() {
        let site = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (remote, any) = (site.local_addr().unwrap(), address("127.0.0.1:0"));
        // 192.0.2.7 is no address of this host, and the policy reaches loopback only
        let nowhere = address("192.0.2.7:0");
        let of_tunnels = SocketAddr::from(([127, 0, 0, 1], *crate::tunnel::TRANSLATED_PORTS.start()));
        // each with whether its session has room for streams, and how many tunnels the forwarder has addresses for
        let cases = [
            (ClientPacket::TcpConnect { id: 1, remote: nowhere }, true, 1, ErrorCode::REFUSED),
            (ClientPacket::TcpConnect { id: 1, remote }, false, 1, ErrorCode::NO_STREAM),
            (ClientPacket::TcpListen { id: 1, local: nowhere }, true, 1, ErrorCode::ADDRESS_NOT_AVAILABLE),
            (ClientPacket::UdpBind { id: 1, local: of_tunnels }, true, 1, ErrorCode::ADDRESS_IN_USE),
            (ClientPacket::UdpBind { id: 1, local: nowhere }, true, 1, ErrorCode::ADDRESS_NOT_AVAILABLE),
            (ClientPacket::UdpBind { id: 1, local: any }, false, 1, ErrorCode::NO_STREAM),
            (ClientPacket::IpOpen { id: 1 }, true, 0, ErrorCode::CAPACITY),
            (ClientPacket::IpOpen { id: 1 }, false, 1, ErrorCode::NO_STREAM),
        ];
        for (opening, has_streams, tunnels, refused) in cases {
            let (mut transport, _client) = testing::session(IpAddr::from([192, 0, 2, 1]));
            transport.refuse_streams = !has_streams;
            let config = Config { forwarder: Some(Arc::new(TestForwarder::new(1400, tunnels))), ..Config::default() };
            let (relay, policy) = (Shared::new(config), Probe::opening(1));
            let (mut session, mut replies) = crate::tcp::tests::handle_on(relay, transport, policy.clone());
            // the carrier on which a UDP socket needs its stream
            Arc::get_mut(&mut session).expect("held once").udp_carrier = UdpCarrier::UniStreamRequired;
            let permit = policy.open_socket(SocketKind::Tcp).unwrap();
            session.places.lock().unwrap().insert(7, Place::new(SocketKind::Tcp, permit));
            while session.replies.try_send(RelayPacket::Draining.into()).is_ok() {}

            let (requests, queue) = mpsc::channel(1);
            requests.try_send(opening.clone()).unwrap();
            let ((datagrams, datagram_queue), (_end, ending)) = (mpsc::channel(1), mpsc::channel(1));
            let task: SocketFuture = match opening {
                ClientPacket::TcpConnect { .. } => Box::pin(crate::tcp::connect(session, 7, queue)),
                ClientPacket::TcpListen { .. } => {
                    Box::pin(crate::listener::listen(session, 7, queue, mpsc::channel(1).0, ending))
                }
                ClientPacket::UdpBind { .. } => {
                    Box::pin(crate::udp::bind(session, 7, queue, datagram_queue, datagrams))
                }
                _ => Box::pin(crate::tunnel::open(session, 7, queue, ending)),
            };
            let task = tokio::spawn(task);
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert_eq!(policy.held(), 1, "no ceiling counts the socket while its answer waits: {opening:?}");

            let answer = loop {
                match timeout(WAIT, replies.recv()).await.expect("an answer in time").expect("an answer") {
                    RelayPacket::Draining => {}
                    answer => break answer,
                }
            };
            assert_eq!((code(&answer), policy.held()), ((1, refused), 0), "{opening:?}");
            assert!(timeout(WAIT, task).await.expect("the task ends in time").unwrap().is_err(), "{opening:?}");
        }
    }

    #[tokio::test]
    async fn a_finished_setup_gives_its_slot_back_and_counts_the_session() {
        for (udp_carrier, ws_sessions) in [(UdpCarrier::Bidi, 0), (UdpCarrier::UniStreamRequired, 1)] {
            let mut harness = Harness::start(Config::default(), Auth::None, udp_carrier).await;
            assert_eq!(harness.setup_slots.available_permits(), 0);
            harness.control.send(client_hello()).await;
            assert_eq!(harness.ask(ClientPacket::AuthClear { id: 1 }).await, RelayPacket::Ok { id: 1 });
            assert_eq!(harness.setup_slots.available_permits(), 1);
            let metrics = &harness.relay.metrics;
            assert_eq!((metrics.get(Counter::Sessions), metrics.get(Counter::WsSessions)), (1, ws_sessions));
        }
    }

    #[tokio::test]
    async fn a_client_hello_of_another_version_closes_with_version_mismatch() {
        for (major, minor) in [(VERSION.0, VERSION.1 + 1), (VERSION.0 + 1, VERSION.1)] {
            let mut harness = Harness::start(Config::default(), Auth::None, UdpCarrier::Bidi).await;
            let hello = Hello { major, minor, ..Hello::new(0, "client under test") };
            harness.control.send(ClientPacket::Hello(hello)).await;
            let code = testing::bye(&mut harness.control, &mut harness.client).await.0;
            assert_eq!(code, close::VERSION_MISMATCH, "{major}.{minor}");
            assert!(ended(harness.ended).await.is_err());
            assert_eq!(harness.setup_slots.available_permits(), 1);
            assert_eq!(harness.relay.metrics.get(Counter::Sessions), 0);
        }
    }

    // What every version keeps (spec/protocol.md): a client of another version reads the hello and closes, so the
    // relay says nothing more until the client's hello, here not even the `Draining` of a stop that began meanwhile.
    #[tokio::test(start_paused = true)]
    async fn after_its_hello_the_relay_writes_nothing_and_opens_no_stream_until_the_client_s_hello() {
        let mut harness = Harness::start(Config::default(), Auth::None, UdpCarrier::Bidi).await;
        harness.relay.stopping.cancel();
        let said = timeout(Duration::from_secs(4), harness.control.next()).await;
        assert!(said.is_err(), "the relay wrote after its hello");
        assert!(!harness.client.stream_waiting(), "the relay opened a stream before the client's hello");
        harness.control.send(client_hello()).await;
        assert_eq!(harness.control.next().await, Some(RelayPacket::Draining));
    }

    // A client reads no longer frame, and a policy's message has no bound of its own.
    #[test]
    fn an_error_s_message_longer_than_a_relay_frame_holds_is_cut_on_a_character() {
        let message = format!("a{}", "é".repeat(70_000));
        let mut frame = Vec::new();
        error(1, Refusal::new(ErrorCode::REFUSED, message.clone())).encode(&mut frame);
        let Ok(Some((RelayPacket::Error { message: cut, .. }, _))) = RelayPacket::decode(&frame) else {
            panic!("a client does not read the frame")
        };
        // the "a" puts every character boundary after it on an odd byte
        assert_eq!(cut.len(), MAX_RELAY_FRAME_BYTES - 7);
        assert!(message.starts_with(&cut));
    }

    #[tokio::test]
    async fn a_first_frame_that_is_not_a_hello_closes_with_protocol_error() {
        let mut harness = Harness::start(Config::default(), Auth::None, UdpCarrier::Bidi).await;
        harness.control.send(ClientPacket::AuthClear { id: 1 }).await;
        assert_eq!(testing::bye(&mut harness.control, &mut harness.client).await.0, close::PROTOCOL_ERROR);
        assert!(ended(harness.ended).await.is_err());
    }

    #[tokio::test]
    async fn a_second_hello_or_an_unreadable_frame_closes_with_protocol_error() {
        let mut second_hello = Vec::new();
        client_hello().encode(&mut second_hello);
        // A `TcpConnect` header announcing one byte more than a client frame may hold.
        let mut too_long = vec![0x10];
        too_long.extend_from_slice(&(MAX_CLIENT_FRAME_BYTES as u32 + 1).to_be_bytes());
        for frame in [second_hello, too_long] {
            let mut harness = Harness::open(Config::default(), Auth::None).await;
            harness.control.write(&frame).await;
            assert_eq!(testing::bye(&mut harness.control, &mut harness.client).await.0, close::PROTOCOL_ERROR);
            assert!(ended(harness.ended).await.is_err());
        }
    }

    #[tokio::test]
    async fn a_credential_is_accepted_refused_with_the_policy_s_code_and_cleared() {
        let mut harness = Harness::open(Config::default(), Auth::Optional).await;
        let accepted = harness.ask(ClientPacket::Auth { id: 1, credential: ACCEPTED.to_vec() }).await;
        assert_eq!(accepted, RelayPacket::Ok { id: 1 });
        let refused = harness.ask(ClientPacket::Auth { id: 2, credential: b"another".to_vec() }).await;
        assert_eq!(refused, error(2, in_use()));
        assert_eq!(harness.ask(ClientPacket::AuthClear { id: 3 }).await, RelayPacket::Ok { id: 3 });

        let metrics = &harness.relay.metrics;
        let counted = [Counter::AuthAccepted, Counter::AuthRefused, Counter::AuthCleared].map(|of| metrics.get(of));
        assert_eq!(counted, [1, 1, 1]);
        assert_eq!(harness.policy.cleared.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_relay_that_requires_a_credential_opens_nothing_before_one_is_accepted() {
        let mut harness = Harness::open(Config::default(), Auth::Required).await;
        assert_eq!(harness.codes(openers(1)).await, [1, 2, 3].map(|id| (id, ErrorCode::AUTH_REQUIRED)));

        let accepted = harness.ask(ClientPacket::Auth { id: 10, credential: ACCEPTED.to_vec() }).await;
        assert_eq!(accepted, RelayPacket::Ok { id: 10 });
        // A refused credential leaves the session as it was, authenticated.
        let refused = harness.ask(ClientPacket::Auth { id: 11, credential: b"another".to_vec() }).await;
        assert_eq!(code(&refused), (11, ErrorCode::CAPACITY));
        // Past the requirement, the probe's own refusal answers, so no socket's task starts.
        assert_eq!(harness.codes(openers(20)).await, [20, 21, 22].map(|id| (id, ErrorCode::REFUSED)));

        assert_eq!(harness.ask(ClientPacket::AuthClear { id: 30 }).await, RelayPacket::Ok { id: 30 });
        assert_eq!(harness.codes(openers(40)).await, [40, 41, 42].map(|id| (id, ErrorCode::AUTH_REQUIRED)));
    }

    #[tokio::test(start_paused = true)]
    async fn a_relay_that_requires_a_credential_closes_a_session_with_none_accepted_in_its_setup_s_time() {
        let past = SETUP_TIME + Duration::from_secs(1);
        let asked = |id| ClientPacket::TcpConnect { id, remote: address(SITE) };
        let mut harness = Harness::open(Config::default(), Auth::Required).await;
        let refused = ClientPacket::Auth { id: 2, credential: b"another".to_vec() };
        let codes = [(1, ErrorCode::AUTH_REQUIRED), (2, ErrorCode::CAPACITY)];
        assert_eq!(harness.codes([asked(1), refused]).await, codes);
        tokio::time::advance(past).await;
        assert_eq!(testing::bye(&mut harness.control, &mut harness.client).await.0, close::PROTOCOL_ERROR);

        // nor does a client stay that asks on and reads no answer, for which the session's loop waits
        let mut harness = Harness::open(Config::default(), Auth::Required).await;
        for id in 0..4000 {
            harness.control.send(asked(id)).await;
        }
        tokio::time::advance(past).await;
        assert_eq!(harness.client.closed().await.0, close::PROTOCOL_ERROR);

        // one accepted in time keeps the session, also once it is given up
        for auth in [Auth::Required, Auth::Optional] {
            let mut harness = Harness::open(Config::default(), auth).await;
            if auth == Auth::Required {
                harness.ask(ClientPacket::Auth { id: 1, credential: ACCEPTED.to_vec() }).await;
                harness.ask(ClientPacket::AuthClear { id: 2 }).await;
            }
            tokio::time::advance(past).await;
            assert_eq!(harness.ask(ClientPacket::TcpClose { id: 3, socket: 9 }).await, RelayPacket::Ok { id: 3 });
        }
    }

    #[tokio::test]
    async fn a_relay_whose_policy_takes_no_credentials_answers_auth_unsupported() {
        let mut harness = Harness::open(Config::default(), Auth::None).await;
        let reply = harness.ask(ClientPacket::Auth { id: 1, credential: ACCEPTED.to_vec() }).await;
        assert_eq!(code(&reply), (1, ErrorCode::UNSUPPORTED));
        assert_eq!(harness.relay.metrics.get(Counter::AuthAccepted), 0);
        assert_eq!(harness.codes(openers(2)).await, [2, 3, 4].map(|id| (id, ErrorCode::REFUSED)));
    }

    #[tokio::test]
    async fn an_unknown_request_is_answered_unsupported_and_one_without_an_id_is_ignored() {
        let mut harness = Harness::open(Config::default(), Auth::None).await;
        harness.control.send(ClientPacket::Unknown { kind: 0x7f, id: None }).await;
        let reply = harness.ask(ClientPacket::Unknown { kind: 0x7f, id: Some(5) }).await;
        assert_eq!(code(&reply), (5, ErrorCode::UNSUPPORTED));
    }

    #[tokio::test]
    async fn a_request_the_client_awaits_on_no_socket_is_answered_unknown_socket() {
        let mut harness = Harness::open(Config::default(), Auth::None).await;
        let requests = [
            ClientPacket::TcpSetOption { id: 1, socket: 9, option: TcpOption::NoDelay(true) },
            ClientPacket::UdpSetOption { id: 2, socket: 9, option: UdpOption::Ttl(64) },
            ClientPacket::UdpConnect { id: 3, socket: 9, remote: address(SITE) },
            ClientPacket::UdpDisconnect { id: 4, socket: 9 },
        ];
        assert_eq!(harness.codes(requests).await, [1, 2, 3, 4].map(|id| (id, ErrorCode::UNKNOWN_SOCKET)));
    }

    #[tokio::test]
    async fn a_request_that_ends_a_socket_is_answered_ok_also_when_there_is_no_socket() {
        let mut harness = Harness::open(Config::default(), Auth::None).await;
        // Twice, since a repeated close is answered as the first was.
        for first in [1, 11] {
            let ends = [
                ClientPacket::TcpClose { id: first, socket: 9 },
                ClientPacket::TcpReset { id: first + 1, socket: 9 },
                ClientPacket::TcpUnlisten { id: first + 2, socket: 9 },
                ClientPacket::UdpClose { id: first + 3, socket: 9 },
            ];
            for (id, request) in (first..).zip(ends) {
                assert_eq!(harness.ask(request).await, RelayPacket::Ok { id });
            }
        }
    }

    #[tokio::test]
    async fn requests_for_what_the_relay_has_off_are_answered_unsupported_even_before_a_credential() {
        let mut harness = Harness::open(Config { listen: false, ..Config::default() }, Auth::Required).await;
        let query = vec![0; 12];
        let requests = [
            ClientPacket::DnsQuery { id: 1, query: query.clone() },
            ClientPacket::TcpConnectName { id: 2, port: 443, query },
            ClientPacket::TcpListen { id: 3, local: address(ANY) },
        ];
        assert_eq!(harness.codes(requests).await, [1, 2, 3].map(|id| (id, ErrorCode::UNSUPPORTED)));
    }

    #[tokio::test]
    async fn a_query_over_512_bytes_is_refused_and_one_of_512_goes_to_the_resolver() {
        let nobody = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap();
        let config = Config { dns: Some(Dns::Https(format!("http://{nobody}/dns-query"))), ..Config::default() };
        let mut harness = Harness::open(config, Auth::None).await;
        let lookups = [
            ClientPacket::DnsQuery { id: 1, query: vec![0; dns::MAX_QUERY_BYTES] },
            ClientPacket::DnsQuery { id: 2, query: vec![0; dns::MAX_QUERY_BYTES + 1] },
        ];
        assert_eq!(harness.codes(lookups).await, [(1, ErrorCode::LOOKUP_FAILED), (2, ErrorCode::REFUSED)]);
        let metrics = &harness.relay.metrics;
        assert_eq!((metrics.get(Counter::DnsFailed), metrics.get(Counter::DnsRefused)), (1, 1));
    }

    /// Whether the hello of a relay set to `dns` offers lookups, and its reply to `query`, asked under request id 1.
    async fn looked_up(dns: Option<Dns>, query: &[u8]) -> (bool, RelayPacket) {
        let mut harness = Harness::open(Config { dns, ..Config::default() }, Auth::None).await;
        let offered = harness.hello.features & features::DNS != 0;
        (offered, harness.ask(ClientPacket::DnsQuery { id: 1, query: query.to_vec() }).await)
    }

    #[tokio::test]
    async fn each_form_of_the_dns_setting_answers_through_its_own_path_and_none_offers_no_lookups() {
        // An A question of 127.0.0.1 under id 2: the computer answers it without asking anyone, the test's DNS server
        // with 192.0.2.7, and the test's DNS over HTTPS resolver with no record, as it answers every query of id 2.
        let name = [3, b'1', b'2', b'7', 1, b'0', 1, b'0', 1, b'1', 0];
        let a = [&[0, 2, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0][..], &name, &[0, 1, 0, 1]].concat();
        let mut txt = a.clone();
        txt[a.len() - 3] = 16;
        let server = Server::start(LOOPBACK, |_, query| vec![plain::answer(query, 7)], None).await;
        let endpoint = crate::tcp::tests::resolver().await;
        let answer = |reply: RelayPacket| match reply {
            RelayPacket::DnsAnswer { id: 1, answer } => answer,
            other => panic!("not an answer: {other:?}"),
        };

        let (offered, reply) = looked_up(None, &a).await;
        assert_eq!((offered, code(&reply)), (false, (1, ErrorCode::UNSUPPORTED)));

        let (offered, reply) = looked_up(Some(Dns::System), &a).await;
        assert!(offered);
        assert_eq!(dns::first_a_record(&answer(reply)), Some(Ipv4Addr::LOCALHOST));
        let (_, reply) = looked_up(Some(Dns::System), &txt).await;
        assert_eq!(answer(reply)[3] & 0x0f, 4, "the computer's resolver answers a TXT question NOTIMP");

        // the server's whole answer under the client's id, for a TXT question too
        for question in [&a, &txt] {
            let (offered, reply) = looked_up(Some(Dns::Server(server.address)), question).await;
            assert!(offered);
            assert_eq!(answer(reply), plain::answer(question, 7));
        }

        let (offered, reply) = looked_up(Some(Dns::Https(endpoint)), &a).await;
        assert!(offered);
        let answered = answer(reply);
        assert_eq!((answered[3] & 0x0f, dns::first_a_record(&answered)), (3, None));
        // the library takes a value as given: an endpoint that names nothing is offered, and fails each lookup
        let (offered, reply) = looked_up(Some(Dns::Https(String::new())), &a).await;
        assert_eq!((offered, code(&reply)), (true, (1, ErrorCode::LOOKUP_FAILED)));
        assert_eq!(server.queries().len(), 2, "only the server form asked the server");
    }

    #[tokio::test(start_paused = true)]
    async fn a_lookup_a_dns_server_never_answers_is_answered_lookup_failed_at_5_seconds_and_leaves_no_socket() {
        let server = Server::start(LOOPBACK, |_, _| Vec::new(), None).await;
        let config = Config { dns: Some(Dns::Server(server.address)), ..Config::default() };
        let mut harness = Harness::open(config, Auth::None).await;
        harness.control.send(ClientPacket::DnsQuery { id: 1, query: plain::query(0, "public.example") }).await;
        // the client's read waits 5 seconds at most, as long as the lookup, so it starts after the lookup ended
        tokio::time::sleep(Duration::from_millis(4999)).await;
        assert_eq!(harness.relay.metrics.get(Counter::DnsFailed), 0, "the lookup still waits at 4.999 s");
        tokio::time::sleep(Duration::from_millis(2)).await;
        let reply = harness.control.next().await.expect("the relay answers");
        assert_eq!((code(&reply), harness.relay.metrics.get(Counter::DnsFailed)), ((1, ErrorCode::LOOKUP_FAILED), 1));

        tokio::time::resume();
        server.until_received(1).await;
        let port = server.received.lock().unwrap()[0].0.port();
        assert!(std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, port)).is_ok(), "the lookup's socket is closed");
    }

    // The answer to a lookup is up to 64 KiB, and may wait in the relay for the policy, or for a client that reads
    // nothing.
    #[tokio::test]
    async fn the_answers_that_wait_for_the_policy_fit_the_session_s_budget_and_hold_up_no_other_reply() {
        const ANSWER: usize = 8 * 1024;
        let padded = |_: usize, query: &[u8]| {
            let mut answer = plain::answer(query, 7);
            answer.resize(ANSWER, 0);
            vec![answer]
        };
        let server = Server::start(LOOPBACK, padded, None).await;
        let config = Config { dns: Some(Dns::Server(server.address)), ..Config::default() };
        let gate = Arc::new(Semaphore::new(0));
        let policy = Probe { down_gate: Some(gate.clone()), ..Probe::default() };
        let mut harness = Harness::start_with(policy, config, Auth::None, UdpCarrier::Bidi).await;
        harness.control.send(client_hello()).await;
        let (asked, fit) = (dns::MAX_LOOKUPS_PER_SESSION as u32, WAITING_ANSWERS_BYTES / ANSWER);
        for id in 0..asked {
            harness.control.send(ClientPacket::DnsQuery { id, query: plain::query(0, "public.example") }).await;
        }
        let mut answered = Vec::new();
        for _ in fit..asked as usize {
            let (id, why) = code(&harness.control.next().await.expect("an answer that does not fit is refused"));
            assert_eq!(why, ErrorCode::CAPACITY);
            answered.push(id);
        }
        // more answers wait for the policy than the reply queue has room for
        assert_eq!(harness.ask(ClientPacket::AuthClear { id: asked }).await, RelayPacket::Ok { id: asked });
        gate.add_permits(fit);
        for _ in 0..fit {
            let Some(RelayPacket::DnsAnswer { id, .. }) = harness.control.next().await else { panic!("not an answer") };
            answered.push(id);
        }
        answered.sort();
        assert!(answered.into_iter().eq(0..asked), "a lookup was answered twice, or not at all");
    }

    #[tokio::test]
    async fn the_relay_s_stop_sends_draining_once_and_the_session_carries_on() {
        let mut harness = Harness::open(Config::default(), Auth::None).await;
        harness.relay.stopping.cancel();
        assert_eq!(harness.control.next().await, Some(RelayPacket::Draining));
        for id in [7, 8] {
            assert_eq!(harness.ask(ClientPacket::AuthClear { id }).await, RelayPacket::Ok { id });
        }
        assert!(!harness.ended.is_finished());
    }

    #[tokio::test]
    async fn a_request_queued_behind_the_end_of_its_socket_is_answered_as_for_a_socket_that_is_gone() {
        let mut harness = Harness::start_with(Probe::opening(8), Config::default(), Auth::None, UdpCarrier::Bidi).await;
        harness.control.send(client_hello()).await;
        let local = address("127.0.0.1:0");
        let RelayPacket::Socket { socket: udp, .. } = harness.ask(ClientPacket::UdpBind { id: 1, local }).await else {
            panic!("the bind was not answered with its socket");
        };
        let RelayPacket::Socket { socket: listener, local: listening, .. } =
            harness.ask(ClientPacket::TcpListen { id: 2, local }).await
        else {
            panic!("the listen was not answered with its socket");
        };
        let _peer = tokio::net::TcpStream::connect(listening).await.unwrap();
        let Some(RelayPacket::Accepted { socket: tcp, .. }) = harness.control.next().await else {
            panic!("the connection was not announced");
        };

        // One write, so the session hands each socket both of its requests before the socket's task reads the first.
        let mut queued = Vec::new();
        for request in [
            ClientPacket::UdpClose { id: 10, socket: udp },
            ClientPacket::UdpSetOption { id: 11, socket: udp, option: UdpOption::Ttl(64) },
            ClientPacket::TcpUnlisten { id: 12, socket: listener },
            ClientPacket::TcpUnlisten { id: 13, socket: listener },
            ClientPacket::TcpClose { id: 14, socket: tcp },
            ClientPacket::TcpSetOption { id: 15, socket: tcp, option: TcpOption::NoDelay(true) },
        ] {
            request.encode(&mut queued);
        }
        harness.control.write(&queued).await;

        let mut answered = Vec::new();
        for _ in 0..6 {
            answered.push(match harness.control.next().await.expect("the relay answers") {
                RelayPacket::Ok { id } => (id, None),
                RelayPacket::Error { id, code, .. } => (id, Some(code.0)),
                other => panic!("expected an answer, got {other:?}"),
            });
        }
        answered.sort();
        let gone = Some(ErrorCode::UNKNOWN_SOCKET.0);
        assert_eq!(answered, [(10, None), (11, gone), (12, None), (13, None), (14, None), (15, gone)]);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_socket_s_place_is_free_once_its_close_is_answered() {
        // Two places: the listener holds one, and each socket below takes the other in turn.
        let config = Config { forwarder: Some(Arc::new(TestForwarder::new(1400, 1))), ..Config::default() };
        let mut harness = Harness::start_with(Probe::opening(2), config, Auth::None, UdpCarrier::Bidi).await;
        harness.control.send(client_hello()).await;
        let local = address("127.0.0.1:0");
        let RelayPacket::Socket { socket: listener, local: listening, .. } =
            harness.ask(ClientPacket::TcpListen { id: 1, local }).await
        else {
            panic!("the listen was not answered with its socket");
        };

        // No TCP socket here drains after its answer: a reset never does, and a close does not once the peer read the
        // end of the client's upload.
        let mut held = Vec::new();
        for (id, reset) in [(10, false), (20, true)] {
            let mut peer = tokio::net::TcpStream::connect(listening).await.unwrap();
            let next = harness.control.next().await;
            let Some(RelayPacket::Accepted { socket, .. }) = next else {
                panic!("the connection was not announced: {next:?}");
            };
            let mut upload = harness.client.next_stream().await.send.expect("a stream both ways");
            let close = if reset {
                ClientPacket::TcpReset { id, socket }
            } else {
                upload.shutdown().await.unwrap();
                assert_eq!(timeout(WAIT, peer.read(&mut [0; 1])).await.unwrap().unwrap(), 0);
                ClientPacket::TcpClose { id, socket }
            };
            assert_eq!(harness.held_once_closed(id, close).await, 1, "an accepted connection, reset: {reset}");
            held.push((peer, upload));
        }

        let site = tokio::net::TcpListener::bind(local).await.unwrap();
        let remote = site.local_addr().unwrap();
        let RelayPacket::Socket { socket, .. } = harness.ask(ClientPacket::TcpConnect { id: 30, remote }).await else {
            panic!("the connect was not answered with its socket");
        };
        let mut upload = harness.client.next_stream().await.send.expect("a stream both ways");
        upload.shutdown().await.unwrap();
        let (mut peer, _) = site.accept().await.unwrap();
        assert_eq!(timeout(WAIT, peer.read(&mut [0; 1])).await.unwrap().unwrap(), 0);
        assert_eq!(harness.held_once_closed(31, ClientPacket::TcpClose { id: 31, socket }).await, 1, "a connection");

        let RelayPacket::Socket { socket, .. } = harness.ask(ClientPacket::UdpBind { id: 40, local }).await else {
            panic!("the bind was not answered with its socket");
        };
        assert_eq!(harness.held_once_closed(41, ClientPacket::UdpClose { id: 41, socket }).await, 1, "a UDP socket");

        let RelayPacket::IpTunnel { socket, .. } = harness.ask(ClientPacket::IpOpen { id: 50 }).await else {
            panic!("the open was not answered with its tunnel");
        };
        assert_eq!(harness.held_once_closed(51, ClientPacket::IpClose { id: 51, socket }).await, 1, "a tunnel");

        let unlisten = ClientPacket::TcpUnlisten { id: 60, socket: listener };
        assert_eq!(harness.held_once_closed(60, unlisten).await, 0, "a listener");
    }

    #[tokio::test]
    async fn a_udp_socket_or_a_tunnel_whose_task_fails_is_told_closed_and_gives_its_place_back() {
        let config = Config { forwarder: Some(Arc::new(TestForwarder::new(1400, 1))), ..Config::default() };
        let policy = Probe { fails: true, ..Probe::opening(2) };
        let mut harness = Harness::start_with(policy, config, Auth::None, UdpCarrier::Bidi).await;
        harness.control.send(client_hello()).await;

        // The policy fails as it meters a datagram toward the UDP socket. The client keeps every stream open, so only
        // the failure ends the socket.
        let bind = ClientPacket::UdpBind { id: 1, local: address("127.0.0.1:0") };
        let RelayPacket::Socket { socket, local, .. } = harness.ask(bind).await else {
            panic!("the bind was not answered with its socket");
        };
        let _udp_stream = harness.client.next_stream().await;
        std::net::UdpSocket::bind("127.0.0.1:0").unwrap().send_to(b"down", local).unwrap();
        assert_eq!(harness.control.next().await, Some(RelayPacket::Closed { socket, code: ErrorCode::OTHER }));

        // The policy fails as it meters a packet from the tunnel.
        let RelayPacket::IpTunnel { socket, .. } = harness.ask(ClientPacket::IpOpen { id: 2 }).await else {
            panic!("the open was not answered with its tunnel");
        };
        let mut tunnel_stream = harness.client.next_stream().await.send.expect("a stream both ways");
        let mut frame = Vec::new();
        ip::encode(&v4(TestForwarder::addresses(0).0, Ipv4Addr::LOCALHOST, 17, 0, &[], &ports(53)), &mut frame);
        tunnel_stream.write_all(&frame).await.unwrap();
        assert_eq!(harness.control.next().await, Some(RelayPacket::Closed { socket, code: ErrorCode::OTHER }));
        assert_eq!(harness.policy.held(), 0);
    }

    /// A session of `policy` that the client holds an identity on, past its hello exchange.
    async fn signed_in(policy: Probe) -> Harness {
        let mut harness = Harness::start_with(policy, Config::default(), Auth::Optional, UdpCarrier::Bidi).await;
        harness.control.send(client_hello()).await;
        let accepted = harness.ask(ClientPacket::Auth { id: 1, credential: ACCEPTED.to_vec() }).await;
        assert_eq!(accepted, RelayPacket::Ok { id: 1 });
        harness
    }

    /// A listener on a free port of loopback: its id and the address it took.
    async fn listen_on_loopback(harness: &mut Harness, id: u32) -> (u32, SocketAddr) {
        let RelayPacket::Socket { socket, local, .. } =
            harness.ask(ClientPacket::TcpListen { id, local: address("127.0.0.1:0") }).await
        else {
            panic!("the listen was not answered with its socket");
        };
        (socket, local)
    }

    #[tokio::test]
    async fn a_session_that_gives_its_identity_up_loses_the_listeners_its_policy_does_not_keep() {
        let mut harness = signed_in(Probe { gives_up: true, ..Probe::opening(2) }).await;
        let (listener, listening) = listen_on_loopback(&mut harness, 2).await;
        let bind = ClientPacket::UdpBind { id: 3, local: address("127.0.0.1:0") };
        assert!(matches!(harness.ask(bind).await, RelayPacket::Socket { id: 3, .. }));

        assert_eq!(harness.ask(ClientPacket::AuthClear { id: 4 }).await, RelayPacket::Ok { id: 4 });
        let closed = RelayPacket::Closed { socket: listener, code: ErrorCode::AUTH_REQUIRED };
        assert_eq!(harness.control.next().await, Some(closed));
        // its permit and its port were free before the client was told, and the UDP socket stays
        assert_eq!(harness.policy.held(), 1);
        tokio::net::TcpListener::bind(listening).await.expect("the listener's port is free");
        assert_eq!(*harness.policy.kept.lock().unwrap(), [SocketKind::TcpListener]);
    }

    #[tokio::test]
    async fn a_session_keeps_what_its_policy_keeps_and_one_that_held_no_identity_is_not_asked() {
        let gives_up = Probe { gives_up: true, ..Probe::opening(2) };
        let mut never = Harness::start_with(gives_up, Config::default(), Auth::Optional, UdpCarrier::Bidi).await;
        never.control.send(client_hello()).await;
        let asked: [&[SocketKind]; 2] = [&[SocketKind::TcpListener], &[]];
        for (mut harness, asked) in [signed_in(Probe::opening(2)).await, never].into_iter().zip(asked) {
            let (listener, listening) = listen_on_loopback(&mut harness, 2).await;
            assert_eq!(harness.ask(ClientPacket::AuthClear { id: 3 }).await, RelayPacket::Ok { id: 3 });
            let _peer = tokio::net::TcpStream::connect(listening).await.unwrap();
            let Some(RelayPacket::Accepted { listener: accepted, .. }) = harness.control.next().await else {
                panic!("the connection was not announced");
            };
            assert_eq!(accepted, listener);
            assert_eq!(*harness.policy.kept.lock().unwrap(), asked);
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_socket_whose_opening_fails_gives_its_place_back_before_its_error() {
        // a forwarder with no address to give, so that it refuses every tunnel
        let config = Config { forwarder: Some(Arc::new(TestForwarder::new(1400, 0))), ..Config::default() };
        let mut harness = Harness::start_with(Probe::opening(1), config, Auth::None, UdpCarrier::Bidi).await;
        harness.control.send(client_hello()).await;
        let nobody = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap();
        let udp_taken = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let tcp_taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let openings = [
            (10, ClientPacket::TcpConnect { id: 10, remote: nobody }),
            (20, ClientPacket::UdpBind { id: 20, local: udp_taken.local_addr().unwrap() }),
            (30, ClientPacket::TcpListen { id: 30, local: tcp_taken.local_addr().unwrap() }),
            (40, ClientPacket::IpOpen { id: 40 }),
        ];
        let mut answered = Vec::new();
        for (id, opening) in openings {
            let (answer, held) = harness.held_once_answered(id, opening).await;
            answered.push((code(&answer), held));
        }
        let refused = [
            (10, ErrorCode::CONNECTION_REFUSED),
            (20, ErrorCode::ADDRESS_IN_USE),
            (30, ErrorCode::ADDRESS_IN_USE),
            (40, ErrorCode::CAPACITY),
        ];
        assert_eq!(answered, refused.map(|refused| (refused, 0)));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_closed_socket_that_still_drains_holds_its_place_until_the_drain_ends() {
        // The policy holds the client's upload, so the drain after the close lasts until the test lets it go.
        let gate = Arc::new(Semaphore::new(0));
        let policy = Probe { up_gate: Some(gate.clone()), ..Probe::opening(1) };
        let mut harness = Harness::start_with(policy, Config::default(), Auth::None, UdpCarrier::Bidi).await;
        harness.control.send(client_hello()).await;
        let site = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let remote = site.local_addr().unwrap();
        let RelayPacket::Socket { socket, .. } = harness.ask(ClientPacket::TcpConnect { id: 1, remote }).await else {
            panic!("the connect was not answered with its socket");
        };
        let mut upload = harness.client.next_stream().await.send.expect("a stream both ways");
        upload.write_all(b"rest").await.unwrap();

        assert_eq!(harness.held_once_closed(2, ClientPacket::TcpClose { id: 2, socket }).await, 1);
        // While it drains, a close again is answered and changes nothing, and the ceiling still counts the socket.
        assert_eq!(harness.ask(ClientPacket::TcpClose { id: 4, socket }).await, RelayPacket::Ok { id: 4 });
        assert_eq!(code(&harness.ask(ClientPacket::TcpConnect { id: 5, remote }).await), (5, ErrorCode::REFUSED));

        // The upload ends, and the drain with it: the peer reads the rest, and the place is free.
        upload.shutdown().await.unwrap();
        gate.add_permits(1);
        let (mut peer, _) = site.accept().await.unwrap();
        let mut rest = Vec::new();
        timeout(WAIT, peer.read_to_end(&mut rest)).await.unwrap().unwrap();
        assert_eq!(rest, b"rest");
        let freed = async {
            while harness.policy.held() > 0 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        };
        timeout(WAIT, freed).await.expect("the place is given back once the drain ends");
        let reopened = harness.ask(ClientPacket::TcpConnect { id: 6, remote }).await;
        assert!(matches!(reopened, RelayPacket::Socket { id: 6, .. }), "{reopened:?}");
    }

    #[tokio::test]
    async fn packets_for_no_socket_are_dropped_and_an_oversized_upload_frame_ends_only_its_stream() {
        let mut harness = Harness::start_with(Probe::opening(1), Config::default(), Auth::None, UdpCarrier::Bidi).await;
        harness.control.send(client_hello()).await;
        let mut datagram = Vec::new();
        UdpPacket { socket: 9, remote: Some(address(SITE)), data: b"lost" }.encode(&mut datagram);
        harness.client.send_datagram(datagram);
        harness.client.send_datagram(vec![0xff; 3]);

        let (socket, _) = bind_on_loopback(&mut harness, 1).await;
        let mut upload = harness.client.open_uni();
        let mut head = socket.to_be_bytes().to_vec();
        head.extend_from_slice(&(MAX_UPLOAD_FRAME_BYTES as u32 + 1).to_be_bytes());
        upload.write_all(&head).await.unwrap();
        // The relay drops the stream on the length alone, so the client reads its end with no frame bytes sent.
        assert!(dropped(&mut upload).await, "the relay kept a stream with a frame over the limit");

        assert_eq!(harness.ask(ClientPacket::AuthClear { id: 2 }).await, RelayPacket::Ok { id: 2 });
    }

    // A policy that holds a socket's upload, as a pace far behind its client: the session keeps no more of the packets
    // queued than its budget, and drops the rest one by one.
    #[tokio::test]
    async fn a_session_keeps_no_more_udp_upload_queued_than_its_budget() {
        const MOST_QUEUED: usize = 1 << 20;
        const PAYLOAD: usize = 60_000;
        const SENT: usize = 100;
        let policy = Probe { up_gate: Some(Arc::new(Semaphore::new(0))), ..Probe::opening(1) };
        let mut harness = Harness::start_with(policy, Config::default(), Auth::None, UdpCarrier::Bidi).await;
        harness.control.send(client_hello()).await;
        let (socket, _) = bind_on_loopback(&mut harness, 1).await;
        let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        for _ in 0..SENT {
            let mut datagram = Vec::new();
            UdpPacket { socket, remote: Some(peer.local_addr().unwrap()), data: &[0; PAYLOAD] }.encode(&mut datagram);
            harness.client.send_datagram(datagram);
        }

        let metrics = harness.relay.metrics.clone();
        let dropped = move || (metrics.get(Counter::UdpUploadShed) + metrics.get(Counter::UdpDroppedChannel)) as usize;
        let most = MOST_QUEUED / PAYLOAD;
        let shed = async {
            while dropped() < SENT - most {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        };
        assert!(timeout(WAIT, shed).await.is_ok(), "{} of {SENT} packets are queued", SENT - dropped());
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(SENT - dropped(), most, "packets of {PAYLOAD} bytes queued");
        assert_eq!(harness.relay.metrics.get(Counter::UdpDroppedChannel), 0);
    }

    /// A UDP socket bound on loopback: its id and the address it took. Its own stream is left unread.
    async fn bind_on_loopback(harness: &mut Harness, id: u32) -> (u32, SocketAddr) {
        let bind = ClientPacket::UdpBind { id, local: address("127.0.0.1:0") };
        let RelayPacket::Socket { socket, local, .. } = harness.ask(bind).await else {
            panic!("the bind was not answered with its socket");
        };
        (socket, local)
    }

    /// Whether the relay dropped the client's stream `upload` in time: the client then reads its end.
    async fn dropped(upload: &mut tokio::io::DuplexStream) -> bool {
        matches!(timeout(WAIT, upload.read(&mut [0; 1])).await, Ok(Ok(0)))
    }

    // The protocol has a client open one stream for a UDP socket whose own stream did not reach it. A stream the relay
    // reads holds up to a frame of 66 KB outside the flow credit, so one that names another socket, or a second one
    // for the same socket, is dropped.
    #[tokio::test]
    async fn a_client_s_stream_is_read_as_the_upload_of_one_of_its_udp_sockets_and_dropped_otherwise() {
        let mut harness = Harness::start_with(Probe::opening(2), Config::default(), Auth::None, UdpCarrier::Bidi).await;
        harness.control.send(client_hello()).await;
        let (udp, _) = bind_on_loopback(&mut harness, 1).await;
        let listen = ClientPacket::TcpListen { id: 2, local: address("127.0.0.1:0") };
        let RelayPacket::Socket { socket: listener, .. } = harness.ask(listen).await else {
            panic!("the listen was not answered with its socket");
        };
        let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let to_peer = |data: &[u8]| {
            let mut frame = Vec::new();
            UdpPacket { socket: udp, remote: Some(peer.local_addr().unwrap()), data }.encode_framed(&mut frame);
            frame
        };

        let mut upload = harness.client.open_uni();
        upload.write_all(&udp.to_be_bytes()).await.unwrap();
        upload.write_all(&to_peer(b"first")).await.unwrap();
        let mut received = [0; 16];
        let (n, _) = timeout(WAIT, peer.recv_from(&mut received)).await.unwrap().unwrap();
        assert_eq!(&received[..n], b"first");

        for (named, what) in [(udp, "a socket read already"), (listener, "a listener"), (99, "no socket")] {
            let mut other = harness.client.open_uni();
            other.write_all(&named.to_be_bytes()).await.unwrap();
            assert!(dropped(&mut other).await, "the relay kept a stream that names {what}");
        }
        upload.write_all(&to_peer(b"still")).await.expect("the socket's upload stream was dropped");
        let (n, _) = timeout(WAIT, peer.recv_from(&mut received)).await.unwrap().unwrap();
        assert_eq!(&received[..n], b"still");

        // once the client finished it, the socket may have another; one named before the relay read that end is dropped
        upload.shutdown().await.unwrap();
        let read_again = async {
            loop {
                let mut again = harness.client.open_uni();
                again.write_all(&[&udp.to_be_bytes()[..], &to_peer(b"again")].concat()).await.unwrap();
                tokio::select! {
                    true = dropped(&mut again) => {}
                    read = peer.recv_from(&mut received) => return read.unwrap().0,
                }
            }
        };
        let n = timeout(WAIT, read_again).await.expect("a stream for the socket is read again");
        assert_eq!(&received[..n], b"again");
        assert_eq!(harness.ask(ClientPacket::AuthClear { id: 3 }).await, RelayPacket::Ok { id: 3 });
    }

    /// A stream a client opened, as `accept_upload_streams` reads it: its bytes, then a panic, or nothing more.
    struct Handed {
        bytes: Vec<u8>,
        read: usize,
        panics: bool,
    }

    impl AsyncRead for Handed {
        fn poll_read(mut self: Pin<&mut Self>, _cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
            let at = self.read;
            let n = (self.bytes.len() - at).min(buf.remaining());
            if n == 0 {
                assert!(!self.panics, "the test's stream fails inside its reader");
                return Poll::Pending;
            }
            buf.put_slice(&self.bytes[at..at + n]);
            self.read += n;
            Poll::Ready(Ok(()))
        }
    }

    /// A carrier whose client opens the streams a test hands it, and has no other use.
    struct Handing(tokio::sync::Mutex<mpsc::UnboundedReceiver<Handed>>);

    impl Transport for Handing {
        type Send = tokio::io::DuplexStream;
        type Recv = Handed;

        fn remote_ip(&self) -> IpAddr {
            IpAddr::from([192, 0, 2, 1])
        }

        async fn close(&self, _code: u32, _reason: &str) {}

        fn send_datagram(&self, _data: Vec<u8>) -> Result<()> {
            bail!("no datagrams")
        }

        async fn control_stream(&self) -> Result<(Self::Send, Handed)> {
            bail!("no stream")
        }

        async fn open_bi(&self) -> Result<(Self::Send, Handed)> {
            bail!("no stream")
        }

        async fn open_uni(&self) -> Result<Self::Send> {
            bail!("no stream")
        }

        async fn open_udp_bi(&self) -> Result<(Self::Send, Handed)> {
            bail!("no stream")
        }

        async fn recv_datagram(&self) -> Result<Vec<u8>> {
            std::future::pending().await
        }

        async fn accept_uni(&self) -> Result<Handed> {
            self.0.lock().await.recv().await.ok_or_else(|| anyhow!("the client is gone"))
        }
    }

    #[tokio::test]
    async fn a_udp_socket_whose_stream_s_reader_panicked_may_have_its_upload_read_from_another_stream() {
        const SOCKET: u32 = 1;
        let (hand, handed) = mpsc::unbounded_channel();
        let (replies, _replied) = mpsc::channel(1);
        let handle = Arc::new(SessionHandle {
            transport: Arc::new(Handing(tokio::sync::Mutex::new(handed))),
            policy: Arc::new(Probe::default()),
            relay: Shared::new(Config::default()),
            replies,
            socket_end: false,
            udp_carrier: UdpCarrier::Bidi,
            upload_budget: Arc::new(Semaphore::new(UDP_UPLOAD_QUEUED_BYTES_BUDGET)),
            lookup_slots: None,
            places: Places::default(),
            uploads: Uploads::default(),
            pace: OnceLock::new(),
        });
        let taken = Arc::new(AtomicUsize::new(0));
        handle.places.lock().unwrap().insert(SOCKET, Place::new(SocketKind::Udp, Slot::take(&taken, 1).unwrap()));
        let (queue, mut queued) = mpsc::channel(8);
        let _accepting = AbortOnDropHandle::new(tokio::spawn(accept_upload_streams(handle, queue)));

        hand.send(Handed { bytes: SOCKET.to_be_bytes().to_vec(), read: 0, panics: true }).unwrap();
        // a stream named while the panicked reader is not reaped yet is dropped, so the client tries again
        let read_again = async {
            loop {
                let mut bytes = SOCKET.to_be_bytes().to_vec();
                bytes.extend(framed(SOCKET, b"again"));
                hand.send(Handed { bytes, read: 0, panics: false }).unwrap();
                if let Ok(Some(packet)) = timeout(Duration::from_millis(100), queued.recv()).await {
                    return packet;
                }
            }
        };
        let packet = timeout(WAIT, read_again).await.expect("a stream for the socket is read again");
        assert_eq!((packet.socket, &packet.data[..]), (SOCKET, &b"again"[..]));
    }

    fn framed(socket: u32, data: &[u8]) -> Vec<u8> {
        let mut frame = Vec::new();
        UdpPacket { socket, remote: None, data }.encode_framed(&mut frame);
        frame
    }

    /// What `read_upload_stream` makes of `wire`, and the packets it queued.
    async fn read_upload(wire: &[u8], budget: &Arc<Semaphore>, metrics: &Metrics) -> (Result<()>, Vec<QueuedDatagram>) {
        let (queue, mut queued) = mpsc::channel(8);
        let read = read_upload_stream(&mut &wire[..], &queue, budget, metrics).await;
        (read, std::iter::from_fn(|| queued.try_recv().ok()).collect())
    }

    #[tokio::test]
    async fn an_upload_stream_queues_each_packet_under_its_own_socket_id() {
        let mut wire = 7u32.to_be_bytes().to_vec();
        wire.extend(framed(7, b"hello"));
        wire.extend(framed(8, b"world"));
        let (read, queued) = read_upload(&wire, &Arc::new(Semaphore::new(1024)), &Metrics::default()).await;
        assert!(read.is_ok());
        let queued: Vec<_> = queued.iter().map(|packet| (packet.socket, packet.data.as_slice())).collect();
        assert_eq!(queued, [(7, &b"hello"[..]), (8, &b"world"[..])]);
    }

    #[tokio::test]
    async fn an_unreadable_upload_frame_is_dropped_alone() {
        let mut wire = 3u32.to_be_bytes().to_vec();
        // A frame of three bytes, which hold no packet.
        wire.extend([0, 0, 0, 3, 0xff, 0xff, 0xff]);
        wire.extend(framed(3, b"ok"));
        let (read, queued) = read_upload(&wire, &Arc::new(Semaphore::new(1024)), &Metrics::default()).await;
        assert!(read.is_ok());
        assert_eq!(queued.iter().map(|packet| packet.data.as_slice()).collect::<Vec<_>>(), [b"ok"]);
    }

    #[tokio::test]
    async fn the_upload_budget_sheds_a_packet_it_cannot_hold_and_takes_bytes_back_once_used() {
        let budget = Arc::new(Semaphore::new(8));
        let metrics = Metrics::default();
        let mut wire = 5u32.to_be_bytes().to_vec();
        wire.extend(framed(5, b"aaaaaa"));
        wire.extend(framed(5, b"bbbbbb"));
        let (read, queued) = read_upload(&wire, &budget, &metrics).await;
        assert!(read.is_ok());
        assert_eq!(queued.iter().map(|packet| packet.data.as_slice()).collect::<Vec<_>>(), [b"aaaaaa"]);
        assert_eq!(metrics.get(Counter::UdpUploadShed), 1);
        assert_eq!(budget.available_permits(), 2);
        drop(queued);
        assert_eq!(budget.available_permits(), 8);
    }

    // Each time the reader yields, the taker sends one packet and a millisecond passes: a pump paced at one packet a
    // millisecond, on a worker busy enough that a yield takes that long, so that every yield finds room again.
    #[tokio::test(start_paused = true)]
    async fn a_taker_slower_than_its_upload_stream_holds_the_reader_back_for_the_hold_at_most() {
        let mut wire = 5u32.to_be_bytes().to_vec();
        for _ in 0..2000 {
            wire.extend(framed(5, &[0; 100]));
        }
        let (budget, metrics) = (Arc::new(Semaphore::new(1 << 20)), Metrics::default());
        let (queue, mut queued) = mpsc::channel(16);
        let mut taker = pin!(async {
            while queued.recv().await.is_some() {
                tokio::time::advance(Duration::from_millis(1)).await;
            }
        });
        let (started, mut stream) = (Instant::now(), &wire[..]);
        // one task polls both, the taker first, as a socket's task polls its pump and its stream's reader
        let read = tokio::select! {
            biased;
            () = &mut taker => unreachable!("the queue stays open"),
            read = read_upload_stream(&mut stream, &queue, &budget, &metrics) => read,
        };
        assert!(read.is_ok());
        let held = started.elapsed();
        assert!(held >= UPLOAD_HOLD && held < 2 * UPLOAD_HOLD, "the reader held its stream for {held:?}");
        assert!(metrics.get(Counter::UdpDroppedChannel) > 1900);
    }

    // A taker held up for good, polled first, on a worker where each round takes a millisecond: the reader yields once,
    // then drops the rest at once, where a yield for each full packet would hold it back for all of `UPLOAD_HOLD`.
    #[tokio::test(start_paused = true)]
    async fn a_taker_that_takes_nothing_costs_its_upload_stream_s_reader_one_yield() {
        let mut wire = 5u32.to_be_bytes().to_vec();
        for _ in 0..200 {
            wire.extend(framed(5, &[0; 100]));
        }
        let (budget, metrics) = (Arc::new(Semaphore::new(1 << 20)), Metrics::default());
        let (queue, _queued) = mpsc::channel(16);
        let mut taker = pin!(async {
            loop {
                tokio::time::advance(Duration::from_millis(1)).await;
            }
        });
        let (started, mut stream) = (Instant::now(), &wire[..]);
        let read = tokio::select! {
            biased;
            () = &mut taker => unreachable!("the taker never ends"),
            read = read_upload_stream(&mut stream, &queue, &budget, &metrics) => read,
        };
        assert!(read.is_ok());
        let held = started.elapsed();
        assert!(held <= Duration::from_millis(2), "the reader held its stream for {held:?}");
        assert_eq!(metrics.get(Counter::UdpDroppedChannel), 200 - 16);
    }

    /// Sets its flag when dropped.
    struct DropProbe(Arc<AtomicBool>);

    impl Drop for DropProbe {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    /// A socket whose task runs until it is aborted.
    fn pending() -> RegisterSocket {
        RegisterSocket {
            kind: SocketKind::Udp,
            requests: mpsc::channel(1).0,
            datagrams: mpsc::channel(1).0,
            end: None,
            run: Box::new(|_| Box::pin(std::future::pending())),
            refused: Box::new(|_| {}),
        }
    }

    /// A `refused` that hands its refusal to the receiver.
    fn telling() -> (Box<dyn FnOnce(Refusal) + Send>, oneshot::Receiver<Refusal>) {
        let (tell, told) = oneshot::channel();
        (Box::new(move |refusal| drop(tell.send(refusal))), told)
    }

    async fn abort_and_reap(registry: &mut Registry<Slot>, socket: u32) {
        registry.sockets[&socket].abort.abort();
        let joined = next_ended(registry).await;
        registry.reap(joined);
    }

    #[tokio::test]
    async fn socket_ids_rise_and_are_never_used_twice() {
        let policy = Probe::opening(8);
        let mut registry = Registry::new(8, 0, Arc::default());
        let first = registry.register(&policy, pending()).unwrap();
        let second = registry.register(&policy, pending()).unwrap();
        assert_eq!((first, second), (0, 1));
        abort_and_reap(&mut registry, first).await;
        assert_eq!(registry.register(&policy, pending()).unwrap(), 2);
    }

    #[tokio::test]
    async fn an_exhausted_id_space_refuses_only_the_new_socket() {
        let policy = Probe::opening(8);
        let mut registry = Registry::new(8, 0, Arc::default());
        registry.next_id = u32::MAX - 1;
        assert_eq!(registry.register(&policy, pending()).unwrap(), u32::MAX - 1);
        // Twice, since the ids stay spent.
        for _ in 0..2 {
            let (refused, mut told) = telling();
            let refusal = registry.register(&policy, RegisterSocket { refused, ..pending() }).unwrap_err();
            assert_eq!(refusal.code, ErrorCode::CAPACITY);
            assert_eq!(told.try_recv().unwrap(), refusal);
        }
        assert_eq!((registry.sockets.len(), registry.tasks.len(), policy.held()), (1, 1, 1));
    }

    #[tokio::test]
    async fn the_session_s_ceiling_refuses_one_socket_more_without_asking_the_policy() {
        let policy = Probe::opening(8);
        let mut registry = Registry::new(2, 0, Arc::default());
        for _ in 0..2 {
            registry.register(&policy, pending()).unwrap();
        }
        let (refused, mut told) = telling();
        let refusal = registry.register(&policy, RegisterSocket { refused, ..pending() }).unwrap_err();
        assert_eq!(refusal.code, ErrorCode::CAPACITY);
        assert_eq!(told.try_recv().unwrap(), refusal);
        assert_eq!(policy.held(), 2);
        assert_eq!(policy.asked.load(Ordering::SeqCst), 2);

        abort_and_reap(&mut registry, 0).await;
        assert_eq!(registry.register(&policy, pending()).unwrap(), 2);
    }

    #[tokio::test]
    async fn a_permit_the_policy_refuses_is_told_while_the_socket_is_still_whole() {
        let policy = Probe::opening(0);
        let mut registry = Registry::new(8, 0, Arc::default());
        let dropped = Arc::new(AtomicBool::new(false));
        let (probe, seen) = (DropProbe(dropped.clone()), dropped.clone());
        let (tell, mut told) = oneshot::channel();
        let register = RegisterSocket {
            run: Box::new(move |_| {
                drop(probe);
                Box::pin(std::future::pending())
            }),
            refused: Box::new(move |refusal| drop(tell.send((refusal, seen.load(Ordering::SeqCst))))),
            ..pending()
        };
        let refusal = registry.register(&policy, register).unwrap_err();
        assert_eq!(refusal.code, ErrorCode::REFUSED);
        assert_eq!(told.try_recv().unwrap(), (refusal, false));
        assert!(dropped.load(Ordering::SeqCst));
        assert!(registry.tasks.is_empty() && registry.sockets.is_empty());
    }

    #[tokio::test]
    async fn aborting_a_socket_drops_its_future_and_its_permit_once_reaped() {
        let policy = Probe::opening(8);
        let mut registry = Registry::new(8, 0, Arc::default());
        let dropped = Arc::new(AtomicBool::new(false));
        let probe = DropProbe(dropped.clone());
        let run: Box<dyn FnOnce(u32) -> SocketFuture + Send> = Box::new(move |_| {
            Box::pin(async move {
                let _probe = probe;
                std::future::pending::<Result<()>>().await
            })
        });
        let socket = registry.register(&policy, RegisterSocket { run, ..pending() }).unwrap();
        tokio::task::yield_now().await;
        assert!(!dropped.load(Ordering::SeqCst));

        registry.sockets[&socket].abort.abort();
        let joined = next_ended(&mut registry).await;
        assert!(joined.as_ref().is_err_and(JoinError::is_cancelled));
        assert!(dropped.load(Ordering::SeqCst));
        // The entry, and the permit in it, outlive the task until it is reaped.
        assert_eq!((registry.sockets.len(), policy.held()), (1, 1));
        registry.reap(joined);
        assert_eq!((registry.sockets.len(), policy.held()), (0, 0));
    }

    /// A socket of `kind` whose task runs `first` on its id, then fails.
    fn failing(kind: SocketKind, first: impl FnOnce(u32) + Send + 'static) -> RegisterSocket {
        let run: Box<dyn FnOnce(u32) -> SocketFuture + Send> = Box::new(move |socket| {
            Box::pin(async move {
                first(socket);
                Err(anyhow!("the task failed"))
            })
        });
        RegisterSocket { kind, run, ..pending() }
    }

    /// What reaping the next socket task to end gives.
    async fn reap_next(registry: &mut Registry<Slot>) -> Option<RelayPacket> {
        let joined = next_ended(registry).await;
        registry.reap(joined)
    }

    #[tokio::test]
    async fn a_socket_whose_task_failed_untold_is_told_closed_once_reaped_unless_it_is_tcp() {
        let policy = Probe::opening(8);
        let mut registry = Registry::new(8, 8, Arc::default());
        for kind in [SocketKind::Udp, SocketKind::TcpListener, SocketKind::IpTunnel, SocketKind::Tcp] {
            let socket = registry.register(&policy, failing(kind, |_| {})).unwrap();
            let closed = RelayPacket::Closed { socket, code: ErrorCode::OTHER };
            assert_eq!(reap_next(&mut registry).await, (kind != SocketKind::Tcp).then_some(closed), "{kind:?}");
        }
        let run: Box<dyn FnOnce(u32) -> SocketFuture + Send> = Box::new(|_| Box::pin(async { panic!("it panics") }));
        let socket = registry.register(&policy, RegisterSocket { run, ..pending() }).unwrap();
        let closed = RelayPacket::Closed { socket, code: ErrorCode::OTHER };
        assert_eq!(reap_next(&mut registry).await, Some(closed), "a task that panicked");

        // No notice for a task that gave its place back, and so told the client, before it failed, or for one the
        // session stopped.
        let places = registry.places.clone();
        let told_first = failing(SocketKind::Udp, move |socket| {
            give_back(&places, socket);
        });
        registry.register(&policy, told_first).unwrap();
        assert_eq!(reap_next(&mut registry).await, None);
        let stopped = registry.register(&policy, pending()).unwrap();
        registry.sockets[&stopped].abort.abort();
        assert_eq!(reap_next(&mut registry).await, None);
        assert_eq!(policy.held(), 0);
    }

    #[tokio::test]
    async fn a_full_request_queue_answers_busy_and_keeps_the_socket_or_aborts_it_for_a_close() {
        let policy = Probe::opening(8);
        let metrics = Metrics::default();
        let mut registry = Registry::new(8, 0, Arc::default());
        let (requests, mut queue) = mpsc::channel(1);
        let socket = registry.register(&policy, RegisterSocket { requests, ..pending() }).unwrap();
        let disconnect = |id| ClientPacket::UdpDisconnect { id, socket };

        // With room, the request waits for the socket's task, which answers it.
        assert_eq!(registry.forward(1, socket, disconnect(1), &metrics), None);
        let busy = registry.forward(2, socket, disconnect(2), &metrics);
        assert_eq!(busy.as_ref().map(code), Some((2, ErrorCode::BUSY)));
        assert_eq!(metrics.get(Counter::ControlDroppedFull), 1);
        tokio::task::yield_now().await;
        assert!(!registry.sockets[&socket].abort.is_finished());
        assert_eq!(queue.try_recv().ok(), Some(disconnect(1)));
        assert!(queue.try_recv().is_err());

        // A full queue is a task that does not read it, which only an abort ends.
        assert_eq!(registry.forward(3, socket, disconnect(3), &metrics), None);
        let close = ClientPacket::UdpClose { id: 4, socket };
        assert_eq!(registry.end(4, socket, close), Some(RelayPacket::Ok { id: 4 }));
        let joined = next_ended(&mut registry).await;
        assert!(joined.as_ref().is_err_and(JoinError::is_cancelled));
        registry.reap(joined);
        assert!(registry.sockets.is_empty());
    }

    #[tokio::test]
    async fn a_close_the_session_answers_itself_frees_a_stuck_socket_and_not_a_draining_tcp_one() {
        let policy = Probe::opening(8);
        let metrics = Metrics::default();
        let mut registry = Registry::new(8, 0, Arc::default());
        // One task whose queue is full, which the close aborts, and one whose queue is closed while it runs on, as the
        // queue of a TCP socket that drains after its close.
        let (requests, _queue) = mpsc::channel(1);
        let stuck = registry.register(&policy, RegisterSocket { requests, ..pending() }).unwrap();
        assert_eq!(registry.forward(1, stuck, ClientPacket::UdpDisconnect { id: 1, socket: stuck }, &metrics), None);
        let draining = registry.register(&policy, RegisterSocket { kind: SocketKind::Tcp, ..pending() }).unwrap();
        assert_eq!(policy.held(), 2);
        let closes = [
            (stuck, ClientPacket::UdpClose { id: 2, socket: stuck }),
            (draining, ClientPacket::TcpClose { id: 3, socket: draining }),
        ];
        for (id, (socket, close)) in (2..).zip(closes) {
            assert_eq!(registry.end(id, socket, close), Some(RelayPacket::Ok { id }));
        }
        assert_eq!(policy.held(), 1);
    }

    #[tokio::test]
    async fn a_close_the_session_answers_for_a_failed_socket_gives_its_place_back_so_reap_tells_nothing() {
        let policy = Probe::opening(8);
        let mut registry = Registry::new(8, 8, Arc::default());
        let panicking: Box<dyn FnOnce(u32) -> SocketFuture + Send> =
            Box::new(|_| Box::pin(async { panic!("it panics") }));
        let failed = [
            (SocketKind::Udp, RegisterSocket { run: panicking, ..pending() }),
            (SocketKind::Udp, failing(SocketKind::Udp, |_| {})),
            (SocketKind::TcpListener, failing(SocketKind::TcpListener, |_| {})),
            (SocketKind::IpTunnel, failing(SocketKind::IpTunnel, |_| {})),
        ];
        for (kind, register) in failed {
            let socket = registry.register(&policy, register).unwrap();
            // the task ended with its place held, and the client closes the socket before the session reaps it
            let joined = next_ended(&mut registry).await;
            let id = 10 + socket;
            let close = match kind {
                SocketKind::Udp => ClientPacket::UdpClose { id, socket },
                SocketKind::TcpListener => ClientPacket::TcpUnlisten { id, socket },
                _ => ClientPacket::IpClose { id, socket },
            };
            assert_eq!(registry.end(id, socket, close), Some(RelayPacket::Ok { id }), "{kind:?}");
            assert_eq!(policy.held(), 0, "{kind:?} holds its place at the answer to its close");
            assert_eq!(registry.reap(joined), None, "{kind:?} is told Closed after its close was answered");
        }
    }

    #[tokio::test]
    async fn a_packet_its_socket_has_no_room_for_is_dropped_and_counted() {
        let policy = Probe::opening(8);
        let metrics = Metrics::default();
        let budget = Arc::new(Semaphore::new(1024));
        let mut registry = Registry::new(8, 0, Arc::default());
        let (datagrams, mut queue) = mpsc::channel(1);
        let socket = registry.register(&policy, RegisterSocket { datagrams, ..pending() }).unwrap();
        let packet = UdpPacket { socket, remote: None, data: b"data" };
        for _ in 0..3 {
            registry.deliver(reserve(&packet, &budget, &metrics).unwrap(), &metrics);
        }
        assert_eq!(metrics.get(Counter::UdpDroppedChannel), 2);
        // A dropped packet gives its bytes back at once.
        assert_eq!(budget.available_permits(), 1024 - 4);
        assert_eq!(queue.try_recv().unwrap().data, b"data");

        let stray = UdpPacket { socket: socket + 1, ..packet };
        registry.deliver(reserve(&stray, &budget, &metrics).unwrap(), &metrics);
        assert_eq!(metrics.get(Counter::UdpDroppedChannel), 2);
    }
}
