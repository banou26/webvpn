//! A TCP socket: the connection the relay holds for a client, and the two pumps between it and the socket's stream.

use std::collections::VecDeque;
use std::future::Future;
use std::io::ErrorKind;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::task::{Context, Waker};
use std::time::Duration;

use anyhow::{bail, Result};
use socket2::{SockRef, Socket, TcpKeepalive};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, Interest};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::{sleep, sleep_until, timeout, timeout_at, Instant};
use tracing::debug;
use webvpn_proto::{ClientPacket, ErrorCode, RelayFrame, RelayPacket, TcpOption};

use crate::dns::{check_query, first_a_record};
use crate::hairpin;
use crate::held::Watched;
use crate::metrics::Counter;
use crate::pace::Turns;
use crate::policy::{Direction, Proto, Refusal, Session};
use crate::session::{answer_as_gone, error, Place, SessionHandle};
use crate::transport::{open_bi_with_prefix, SendHalf, Transport};

/// The largest send or receive buffer a client may set on one socket. One left alone grows as the system lets it, to 4
/// MiB on most Linux hosts for an upload whose destination stopped reading.
pub(crate) const MAX_CLIENT_SOCKET_BUFFER_BYTES: usize = 256 * 1024;

const TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(8);

// Bounds a connect from its request to its reply, which a lookup, the connect and the stream's setup (5 + 8 + 5
// seconds) would otherwise exceed: the protocol's limit on the relay's answer to a connect (spec/protocol.md, Limits),
// under the 12 seconds a client's library waits for it.
const TCP_SETUP_TIMEOUT: Duration = Duration::from_secs(10);

// After a close (not a reset) the relay keeps writing to the peer what the client sent before it, as Node's destroy()
// leaves the kernel to send what was written, waits until the peer's kernel has it, and then closes. The peer may make
// it wait this long in all. What the relay's kernel did not take by then is cut, and the peer is reset, so that the
// upload does not read as whole. What the kernel took it goes on with by itself, unless the peer sends again or, but on
// macOS (see `Last`), the client left something of the peer's unread: that is answered with a reset. What the policy
// makes the bytes wait does not count.
const DRAIN_LIMIT: Duration = Duration::from_secs(5);

// A client library's plain destroy() never ends its stream, and a drain holds the stream's credit: draining until the
// end or 5 s made 320 sockets destroyed in waves of 32 take 15 s instead of 0.3 s in Firefox 151 and Chromium,
// which allow 100 open streams (measured 2026-11-10). So a drain also ends when nothing arrives just after the close,
// or when it later goes quiet. The first wait adds two round trips: an app's end() then destroy() sends the close
// ahead of its data, which trailed it by up to 1.8 round trips (548 ms at a 300 ms round trip in Chromium; 100 ms
// alone delivered nothing on 4 of 8 sockets at a 100 ms round trip, measured 2026-11-11).
pub(crate) const DRAIN_FIRST_QUIET: Duration = Duration::from_millis(100);
pub(crate) const DRAIN_QUIET: Duration = Duration::from_secs(1);

// Neither ends a drain before all the bytes came that the close counted. Should some never come, the peer is reset once
// the relay read nothing at all of the client's between two looks this far apart. That one stream is silent says
// little, since Firefox 157 sends its streams one after the other: of 30 uploads of 1 MiB on a line of 1 MB/s, the last
// began 30 s behind its close (measured 2027-01-02). Two of these waits are shorter than the 30 s after which a
// WebTransport session whose client is gone ends, and its sockets in order.
const DRAIN_COUNTED_QUIET: Duration = Duration::from_secs(12);

// A socket whose peer reset waits this long for the client's close, which follows the reset of its stream, before it
// ends itself. Chrome 156 fails the upload with an error of its own once the STOP_SENDING of that end arrives, and
// that error reached the app ahead of the peer's reset in 5 to 17 sockets of 32 when the relay did not wait
// (measured 2026-11-11).
pub(crate) const PEER_RESET_CLOSE_LIMIT: Duration = Duration::from_secs(5);

// A socket's stream is reset this long plus two round trips, at most DRAIN_QUIET, after its peer's reset, since a reset
// drops what the client has not read yet and a peer's last bytes come just ahead of its reset. Over WebTransport,
// against a peer that answers and resets right behind its answer (Node reads all of it, measured 2026-11-11):
// resetting at once lost a 1 KiB answer in 62 of 64 sockets in Chromium 149 and Firefox 151; 100 ms lost part of a
// 64 KiB answer in 59 of 64 sockets opened 32 at a time in Chromium; 250 ms lost none of 64 in either.
pub(crate) const PEER_RESET_GRACE: Duration = Duration::from_millis(250);

// What the relay reads and drops of the client's upload after a write to the peer failed, while the download still
// carries what the peer sent before its reset: the client's writes go on, so a client that writes before it reads
// still gets what of that answer the download holds. Past it the relay holds the upload unread, and a write of the
// download that waits for the client resets the stream, so a client that writes on past it learns of the reset. The
// write waits the grace above, or PEER_RESET_MUX_WAIT on a carrier that measures no round trip. A download the client
// keeps taking is never cut, since each write it takes starts the wait again. Once the download passed on the peer's
// last bytes and met its reset, it resets the stream the grace above later, held or not: over WebTransport that drops
// what the client has not read, and over the mux the client still reads it first.
pub(crate) const PEER_RESET_DISCARD_BYTES: usize = 4 * 1024 * 1024;

// How long a write of the download waits for the client once the upload is held, on a carrier that measures no round
// trip: the WebSocket mux. There the CREDIT of a page's read goes out behind what the client already sent of its
// uploads, which the client bounds for each stream to about 128 KiB plus what is in flight, and 5 s lets that pass on
// an uplink of about 250 kbit/s. A carrier that measures its round trip, WebTransport, keeps PEER_RESET_GRACE plus two
// round trips, at most DRAIN_QUIET, since its flow control frames do not wait behind stream data. A page that only
// writes over the mux then learns of the reset 5 s after the hold, about as late as over WebTransport, where the relay
// stops the upload up to PEER_RESET_CLOSE_LIMIT after it resets the stream.
pub(crate) const PEER_RESET_MUX_WAIT: Duration = Duration::from_secs(5);

/// Runs a socket a client asked for. `requests` yields its `TcpConnect` or `TcpConnectName` first.
pub(crate) async fn connect<T: Transport, S: Session>(
    session: Arc<SessionHandle<T, S>>,
    socket: u32,
    mut requests: mpsc::Receiver<ClientPacket>,
) -> Result<()> {
    let setup_deadline = Instant::now() + TCP_SETUP_TIMEOUT;
    let (id, target) = match requests.recv().await {
        Some(ClientPacket::TcpConnect { id, remote }) => (id, Ok(remote)),
        Some(ClientPacket::TcpConnectName { id, port, query }) => (id, resolve(&session, port, query).await),
        _ => bail!("a TCP socket's first request is not a connect"),
    };
    let connected = async {
        let route = hairpin::route(&session.relay.hairpin, &*session.policy, Proto::Tcp, target?)?;
        let deadline = setup_deadline.min(Instant::now() + TCP_CONNECT_TIMEOUT);
        let connected = timeout_at(deadline, TcpStream::connect(route.dial)).await;
        let connected = connected.unwrap_or_else(|_| Err(ErrorKind::TimedOut.into()));
        connected.and_then(Connection::new).map_err(|failure| Refusal::from_io(&failure))
    };
    let connection = match connected.await {
        Ok(connection) => connection,
        Err(refusal) => {
            let code = refusal.code.0;
            session.refuse_opening(socket, id, refusal).await;
            bail!("the socket did not connect: code {code}");
        }
    };
    let streams = match open_bi_with_prefix(&session, socket, Some(setup_deadline)).await {
        Ok(streams) => streams,
        Err(failure) => {
            drop(connection);
            let refusal = Refusal::new(ErrorCode::NO_STREAM, "the socket's stream could not be opened in time");
            session.refuse_opening(socket, id, refusal).await;
            return Err(failure);
        }
    };
    run(&session, socket, Origin::Connect(id), requests, connection, streams).await
}

/// Runs a socket one of the client's listeners accepted: announces it with `Accepted`, then moves its bytes. A
/// connection whose stream cannot be opened, or whose peer reset it before that, is never announced.
pub(crate) async fn accepted<T: Transport, S: Session>(
    session: Arc<SessionHandle<T, S>>,
    socket: u32,
    listener: u32,
    connection: TcpStream,
    requests: mpsc::Receiver<ClientPacket>,
) -> Result<()> {
    let connection = Connection::new(connection)?;
    let streams = open_bi_with_prefix(&session, socket, None).await?;
    run(&session, socket, Origin::Listener(listener), requests, connection, streams).await
}

/// The address the first A record of the answer to `query` names, at `port`. No refusal names the query.
async fn resolve<T: Transport, S: Session>(
    session: &SessionHandle<T, S>,
    port: u16,
    query: Vec<u8>,
) -> Result<SocketAddr, Refusal> {
    check_query(&query, &session.relay.metrics)?;
    let answer = match (&session.relay.dns, &session.lookup_slots) {
        (Some(dns), Some(slots)) => dns.lookup(slots, query).await,
        _ => None,
    };
    session.relay.metrics.count(if answer.is_some() { Counter::DnsAnswered } else { Counter::DnsFailed });
    let answer = answer.ok_or(Refusal::new(ErrorCode::LOOKUP_FAILED, "the resolver did not answer"))?;
    let address = first_a_record(&answer).ok_or_else(|| match answer.get(3).map(|flags| flags & 0x0f) {
        // NOERROR and NXDOMAIN
        Some(0 | 3) => Refusal::new(ErrorCode::NAME_NOT_FOUND, "the name has no address"),
        _ => Refusal::new(ErrorCode::LOOKUP_FAILED, "the resolver could not look the name up"),
    })?;
    Ok(SocketAddr::from((address, port)))
}

/// A connection with what the relay reads of it before it opens a stream for it.
struct Connection {
    stream: TcpStream,
    /// A second descriptor of its kernel socket, taken before the stream is split, so that options set on it apply to
    /// the connection. It is the last one to close, so that its close with SO_LINGER 0 sends a reset.
    options: Socket,
    local: SocketAddr,
    peer: SocketAddr,
}

impl Connection {
    /// Fails when the peer reset the connection already: getpeername then fails, with ENOTCONN on Linux.
    fn new(stream: TcpStream) -> std::io::Result<Self> {
        let (local, peer) = (stream.local_addr()?, stream.peer_addr().map_err(|_| ErrorKind::ConnectionReset)?);
        let options = SockRef::from(&stream).try_clone()?;
        Ok(Self { stream, options, local, peer })
    }
}

/// The last descriptor of a connection to close, but where the session ends while [`run`] waits behind a close: it goes
/// first there, to the same end. On macOS a close with something unread resets the peer behind the last byte of the
/// upload, and its program may not have read that yet. So what is unread is dropped first, and only a peer that sends
/// again is reset.
struct Last {
    socket: Socket,
    /// The close has to reset the peer. What is unread stays then: once both sides ended, macOS refuses SO_LINGER, and
    /// only that still makes the close a reset.
    resets: bool,
}

impl Drop for Last {
    fn drop(&mut self) {
        if cfg!(target_vendor = "apple") && !self.resets && self.socket.shutdown(std::net::Shutdown::Read).is_err() {
            // refused once the peer ended its side, and then no more can come
            while matches!(std::io::Read::read(&mut &self.socket, &mut [0; 16 * 1024]), Ok(1..)) {}
        }
    }
}

/// Whose socket is announced: the client's connect, by its request id, or one of its listeners', by its socket id.
#[derive(Debug, Clone, Copy)]
enum Origin {
    Connect(u32),
    Listener(u32),
}

/// Announces the socket, then moves its bytes both ways until both ended or the client closed it.
///
/// The session may reset the socket to hold less of the relay's budget ([`Watched::shed`]) wherever its task waits,
/// on a client that reads nothing on its control stream too: the reset reaches the peer as a reset and the client as
/// the peer's, and the upload is dropped, which stops its stream, before anything more is said to the client. A reset
/// of its stream by the carrier ([`SendHalf::carrier_reset`]) reaches the peer the same way, and is not counted here.
async fn run<T, S, W, R>(
    session: &SessionHandle<T, S>,
    socket: u32,
    origin: Origin,
    mut requests: mpsc::Receiver<ClientPacket>,
    Connection { stream, options, local, peer }: Connection,
    (mut download, upload): (W, R),
) -> Result<()>
where
    T: Transport,
    S: Session,
    W: SendHalf,
    R: AsyncRead + Unpin + Send + 'static,
{
    let mut upload = session.uploads.watch(upload);
    let (shed, cut) = (upload.shed(), download.carrier_reset());
    let metrics = &session.relay.metrics;
    let [local, peer] = [local, peer].map(|address| session.relay.hairpin.public_spelling(address));
    let mut options = Last { socket: options, resets: false };
    // The write half finishes as it is dropped, also where the end of the session drops this task: a close alone resets
    // a peer whose last bytes were not read.
    let (mut peer_read, mut peer_write) = stream.into_split();
    // What the client is owed and has not been told yet, in order, and the id of the client's TcpClose or TcpReset
    // until its Ok is owed: both stay here, where a reset that cuts a wait short cannot drop them.
    let mut owed = VecDeque::from([match origin {
        Origin::Connect(id) => RelayPacket::Socket { id, socket, local, remote: Some(peer) },
        Origin::Listener(listener) => RelayPacket::Accepted { listener, socket, local, remote: peer },
    }]);
    let mut close = None;
    // set when the carrier reset the stream itself, which then needs no reset nor count of the relay's
    let mut by_carrier = false;
    let moved = tokio::select! {
        moved = move_bytes(session, (socket, origin), &mut requests, (&mut peer_read, &mut peer_write), &options.socket,
            (&mut download, &mut upload), (&mut owed, &mut close)) => Some(moved),
        () = shed.cancelled() => None,
        () = cut => {
            by_carrier = true;
            None
        }
    };
    let (closed, abort, patience) = moved.unwrap_or((false, true, None));
    let end_connection = async {
        // A close with something of the peer's unread, or that still comes, drops what the peer's kernel does not have
        // yet: none of 16 uploads of 4 MiB was whole to a peer that sent meanwhile (Linux 7.3, measured 2027-01-02).
        if let Some(patience) = patience {
            let _ = timeout(patience, delivered(&options.socket)).await;
            // Its program may still have to read it. One that sends meanwhile meets the reset of this close, and many
            // drop what they have not read then. To a peer that takes 40 ms for each 64 KiB and answers it, 31 of 60
            // uploads of 1 MiB came cut with a wait of 100 ms, and none with this one (measured 2027-01-02).
            let _ = timeout(DRAIN_QUIET, peer_finished(peer_read.as_ref())).await;
        }
        if abort {
            // No shutdown of the write side first, which would put a FIN ahead of the RST and read as a clean end to
            // the peer. `options` stays the last descriptor of the kernel socket, so its close with SO_LINGER 0 sends
            // the RST.
            options.resets = true;
            if let Err(failure) = options.socket.set_linger(Some(Duration::ZERO)) {
                debug!(socket, "a reset's linger was not applied: {failure}");
            }
            peer_write.forget();
        } else {
            drop(peer_write);
        }
        drop(peer_read);
        drop(options);
    };
    // Finish the download after the drain, since a reset cut an upload of 4 MiB to 64 KiB in Firefox 151, and before
    // dropping the upload (see SendHalf::abandon). Over the mux its drop is what finishes it.
    let end_stream = async move {
        if closed {
            session.close_stream(&mut download).await;
        } else if moved.is_none() && !by_carrier {
            download.fail();
            metrics.count(Counter::HeldUploadResets);
        }
        drop(upload);
        drop(download);
    };
    // at once, so that neither a slow client holds the peer, nor a slow peer one of the 100 streams a browser allows
    tokio::join!(end_connection, end_stream);
    if moved.is_none() || close.is_some() {
        // an inbound connection reset before its announcement is never announced
        owed.retain(|packet| !matches!(packet, RelayPacket::Accepted { .. }));
        owed.extend(close.map(|id| RelayPacket::Ok { id }));
        // answered with the rest, so that the socket keeps its place until then: one reset before its announcement
        // owes nothing else, and a client may ask of it by the id its stream starts with
        while let Ok(request) = requests.try_recv() {
            owed.extend(answer_as_gone(request));
        }
        session.tell_last(socket, owed).await;
        session.answer_left(&mut requests).await;
    }
    Ok(())
}

/// The part of [`run`] that a reset of the session's cuts short: the announcement, the bytes both ways, and the
/// replies and the drain after them. What the client is owed goes through `owed`, and the id of its `TcpClose` or
/// `TcpReset` through `close` until its `Ok` is put in `owed`, so that `run` tells whatever a cut left. Returns
/// whether the download still needs closing, whether the peer is to be reset, and behind a close in order, where the
/// peer's kernel does not have all of the upload yet, for how long it may still take.
async fn move_bytes<T, S, W, R>(
    session: &SessionHandle<T, S>,
    (socket, origin): (u32, Origin),
    requests: &mut mpsc::Receiver<ClientPacket>,
    (peer_read, peer_write): (&mut OwnedReadHalf, &mut OwnedWriteHalf),
    options: &Socket,
    (download, upload): (&mut W, &mut Watched<R>),
    (owed, close): (&mut VecDeque<RelayPacket>, &mut Option<u32>),
) -> (bool, bool, Option<Duration>)
where
    T: Transport,
    S: Session,
    W: SendHalf,
    R: AsyncRead + Unpin + Send + 'static,
{
    let metrics = &session.relay.metrics;
    let stop_download = session.watch_download(socket);
    // a socket that holds no place any more is being aborted
    let named = |place: &Place<_>| place.window.subscribe();
    let mut window = session.places.lock().unwrap().get(&socket).map_or_else(|| watch::channel(None).1, named);
    session.tell(owed).await;
    let inbound = matches!(origin, Origin::Listener(_));
    if inbound {
        metrics.count(Counter::InboundAnnounced);
    }
    // Linux hands a reset's error to the first read or write that meets it, and later reads see an end, so a write
    // that met it first tells the read side that the end is a reset.
    let peer_failed = &AtomicBool::new(false);
    // Set when the upload's end was its carrier's reset of the stream, which resolves ahead of that end and also cuts
    // this short in `run`, whichever comes first, or when a drain waited DRAIN_LIMIT for the peer or lacked bytes that
    // the close counted: the peer is then reset, and never told that the upload ended.
    let (cut, upload_cut) = (download.carrier_reset(), &AtomicBool::new(false));
    let grace = || (PEER_RESET_GRACE + 2 * session.transport.rtt()).min(DRAIN_QUIET);
    let held_wait = || if session.transport.rtt().is_zero() { PEER_RESET_MUX_WAIT } else { grace() };

    let (hold, mut upload_held) = oneshot::channel::<()>();
    let mut hold = Some(hold);
    let mut reset_pending = false;
    let resetting = &mut reset_pending;
    let (finish_upload, upload_done) = oneshot::channel();
    let stop = stop_download.as_ref();
    let to_client = download;
    let mut down = Box::pin(async move {
        let forward = async {
            let mut buf = vec![0; 64 * 1024];
            // what the peer sent in the running second: an answer is less than the buffer takes, and a download more
            let (mut second, mut sent, turns) = (Instant::now(), 0, Turns::default());
            // set once the upload is held: how long a write may wait for the client before the stream is reset
            let mut stall: Option<Duration> = None;
            // what the stream carries after the socket id, as `PeerReset` counts it
            let mut bytes = 0u32;
            let peer_reset = loop {
                match peer_read.read(&mut buf).await {
                    Ok(0) => break peer_failed.load(Ordering::Relaxed),
                    Ok(n) => {
                        metrics.add(Counter::BytesDown, n as u64);
                        if inbound {
                            metrics.add(Counter::InboundBytes, n as u64);
                        }
                        let (mut paid, mut written) = (0, 0);
                        while written < n {
                            let ahead = (sent < buf.len()).then_some(paid - written);
                            // biased, so a write the client takes always comes ahead of the wait
                            let write = tokio::select! {
                                biased;
                                // Behind the read, so that an end or a reset of the peer's with nothing left to send
                                // passes, and ahead of the turn, which a socket that waits here must not pay for.
                                room = room(&mut window, bytes), if paid == written => {
                                    // a piece at a time, or what is small on another socket would wait behind the whole
                                    // of each
                                    let piece = session.take_turn(socket, room.min(n - paid), &turns).await;
                                    session.policy.relayed(Direction::Down, piece).await;
                                    paid += piece;
                                    if second.elapsed() >= Duration::from_secs(1) {
                                        (second, sent) = (Instant::now(), 0);
                                    }
                                    sent += piece;
                                    continue;
                                }
                                // in a block, or an arm that is off would still ask the carrier for its write
                                write = async {
                                    session.transport.write(ahead, to_client.write(&buf[written..paid])).await
                                }, if paid > written => write,
                                _ = &mut upload_held, if stall.is_none() => {
                                    stall = Some(held_wait());
                                    continue;
                                }
                                _ = sleep(stall.unwrap_or_default()), if stall.is_some() => {
                                    to_client.fail();
                                    return true;
                                }
                            };
                            let Ok(taken @ 1..) = write else {
                                // A stop can arrive just ahead of TcpReset after a half close. Keep accepting requests
                                // while the upload runs, counting the wait from the stop even if the upload ends later.
                                sleep(PEER_RESET_CLOSE_LIMIT).await;
                                return false;
                            };
                            written += taken;
                            bytes = bytes.wrapping_add(taken as u32);
                        }
                    }
                    Err(_) => break true,
                }
            };
            if peer_reset {
                // Told ahead of the stream's reset, so that a client that read all of it leaves the stream first: Chromium
                // keeps what it holds of a stream that was reset until its session ends. The wait for a client that leaves
                // its control stream unread is part of the grace.
                let reset = Instant::now() + grace();
                if session.socket_end {
                    *resetting = true;
                    let _ = timeout_at(reset, session.replies.send(RelayFrame::PeerReset { socket, bytes })).await;
                }
                sleep_until(reset).await;
                to_client.fail();
            } else {
                let _ = to_client.shutdown().await;
            }
            peer_reset
        };
        let Some(stop) = stop else { return forward.await };
        // A stop can interrupt a paced or blocked write, but never interrupts the upload. The client reads
        // the bytes already on their way through the FIN, even after cancelling its own reader.
        tokio::select! {
            biased;
            () = stop.cancelled() => {}
            reset = forward => return reset,
        }
        let _ = to_client.shutdown().await;
        if *resetting {
            return true;
        }
        // The peer may still be sending. Closing with its bytes unread can reset it and discard the end of
        // our upload. Give the peer time to read after the upload finishes, and keep taking a close or reset.
        tokio::select! {
            () = async {
                let _ = upload_done.await;
                sleep(PEER_RESET_CLOSE_LIMIT).await;
            } => false,
            () = peer_reset_after_stop(peer_read.as_ref()) => {
                *resetting = true;
                true
            }
        }
    });

    let (start_drain, mut drain_started) = oneshot::channel::<(Option<Duration>, u64)>();
    let to_peer = peer_write;
    let mut up = Box::pin(async move {
        let mut cut = std::pin::pin!(cut);
        let mut buf = vec![0; 64 * 1024];
        // set once draining: how long a read may wait with nothing arriving before the drain ends, and how many bytes
        // have to come before that, 0 where the close did not say
        let (mut quiet, mut counted) = (None, 0);
        // how many came, and what the session had read of its client at the last look
        let (mut received, mut heard) = (0, 0);
        // how much longer a drain may wait for the peer
        let mut patience = DRAIN_LIMIT;
        let mut sent_after_stop = false;
        // whether bytes that the client counted stayed away
        let missing = loop {
            let short = received < counted;
            let limit = if short { DRAIN_COUNTED_QUIET } else { quiet.unwrap_or_default() };
            // biased, so bytes already there always come ahead of the quiet limit
            let read = tokio::select! {
                biased;
                started = &mut drain_started, if quiet.is_none() => {
                    (quiet, counted) = started.unwrap_or((Some(DRAIN_FIRST_QUIET), 0));
                    continue;
                }
                read = upload.read(&mut buf) => read,
                _ = sleep(limit), if quiet.is_some() => {
                    let before = std::mem::replace(&mut heard, session.uploads.read());
                    if short && heard != before {
                        continue;
                    }
                    break short;
                }
            };
            let n = match read {
                // All of it came, whatever the close counted: a browser refuses what a page writes behind the end of
                // its stream, which its close may count all the same.
                Ok(0) => break false,
                Ok(n) => n,
                Err(_) => break short,
            };
            received += n as u64;
            quiet = quiet.map(|_| DRAIN_QUIET);
            metrics.add(Counter::BytesUp, n as u64);
            session.policy.relayed(Direction::Up, n).await;
            let mut written = 0;
            while written < n {
                let asked = Instant::now();
                let write = tokio::select! {
                    biased;
                    write = to_peer.write(&buf[written..n]) => write,
                    started = &mut drain_started, if quiet.is_none() => {
                        (quiet, counted) = started.unwrap_or((Some(DRAIN_FIRST_QUIET), 0));
                        continue;
                    }
                    _ = sleep(patience), if quiet.is_some() => {
                        upload_cut.store(true, Ordering::Relaxed);
                        return (upload, Duration::ZERO);
                    }
                };
                if quiet.is_some() {
                    patience = patience.saturating_sub(asked.elapsed());
                }
                let Ok(taken @ 1..) = write else {
                    peer_failed.store(true, Ordering::Relaxed);
                    return (upload, Duration::ZERO);
                };
                written += taken;
                if !sent_after_stop {
                    sent_after_stop = stop.is_some_and(|token| token.is_cancelled());
                }
            }
        };
        if missing || resolved(cut.as_mut()) {
            upload_cut.store(true, Ordering::Relaxed);
            return (upload, Duration::ZERO);
        }
        let _ = to_peer.shutdown().await;
        let _ = finish_upload.send(());
        // The peer's kernel can acknowledge the entire upload before its application reads a byte.
        // Closing while it still writes then gave Node EPIPE and it dropped its unread input. Wait for
        // its FIN without reading any more of the cancelled download, within the same drain budget.
        if sent_after_stop {
            let started = Instant::now();
            let _ = timeout(patience, peer_finished(to_peer.as_ref())).await;
            patience = patience.saturating_sub(started.elapsed());
        }
        (upload, patience)
    });

    let (mut down_ended, mut up_ended, mut requests_closed) = (false, false, false);
    let mut remaining = DRAIN_LIMIT;
    // An answer goes out through a place reserved in its own arm, so a client that stalls its own control stream
    // cannot hold this socket's pumps.
    let (mut drain, mut abort, mut download_failed) = (false, false, false);
    // the client's stream once the upload ended
    let mut finished_upload = None;
    // Set while the stream is held after a failed write to the peer: what the client still sends on it is read and
    // dropped, so that the stream's credit goes on and a write of the client's does not wait on a peer that is gone,
    // until PEER_RESET_DISCARD_BYTES are dropped. The download is then told that the upload is held.
    let (mut discarding, mut dropped) = (false, 0);
    while !(down_ended && up_ended) {
        tokio::select! {
            request = requests.recv(), if !requests_closed && owed.is_empty() => match request {
                Some(ClientPacket::TcpClose { id, .. }) => {
                    *close = Some(id);
                    drain = true;
                    break;
                }
                Some(ClientPacket::TcpReset { id, .. }) => {
                    *close = Some(id);
                    abort = true;
                    metrics.count(Counter::TcpResets);
                    break;
                }
                Some(ClientPacket::TcpSetOption { id, option, .. }) => {
                    owed.push_back(match apply(options, option) {
                        Ok(()) => RelayPacket::Ok { id },
                        Err(refusal) => error(id, refusal),
                    });
                }
                // the session hands a socket only the requests of its kind
                Some(_) => {}
                None => requests_closed = true,
            },
            permit = session.replies.reserve(), if !owed.is_empty() => match permit {
                Ok(permit) => permit.send(owed.pop_front().expect("an answer is owed").into()),
                Err(_) => {
                    owed.clear();
                    requests_closed = true;
                }
            },
            failed = &mut down, if !down_ended => {
                (down_ended, download_failed) = (true, failed);
                // A peer reset ends both directions. An idle upload could otherwise keep this socket forever.
                if failed {
                    break;
                }
            }
            (stream, patience) = &mut up, if !up_ended => {
                remaining = patience;
                up_ended = true;
                discarding = peer_failed.load(Ordering::Relaxed);
                finished_upload = Some(stream);
            }
            () = drop_unread(&mut finished_upload, &mut dropped), if discarding => {
                discarding = false;
                if dropped >= PEER_RESET_DISCARD_BYTES {
                    if let Some(hold) = hold.take() {
                        let _ = hold.send(());
                    }
                }
            }
        }
    }

    drop(down);
    // The control stream can deliver TcpStop and TcpClose together. The close may be polled first.
    let stopped = stop.is_some_and(|token| token.is_cancelled());
    session.tell(owed).await;
    if download_failed && close.is_none() && !requests_closed {
        let client_close = async {
            while let Some(request) = requests.recv().await {
                match request {
                    ClientPacket::TcpClose { id, .. } | ClientPacket::TcpReset { id, .. } => return Some(id),
                    // the socket moves no more bytes, so it is answered as one that is gone
                    other => {
                        owed.extend(answer_as_gone(other));
                        session.tell(owed).await;
                    }
                }
            }
            None
        };
        *close = timeout(PEER_RESET_CLOSE_LIMIT, client_close).await.unwrap_or(None);
    }
    // There is no peer left to drain the upload to. A client closing before it read all the bytes still
    // needs an orderly finish. A client that already stopped its stream needs no acknowledgement.
    if reset_pending && close.is_some() {
        return (stopped || !download_failed, abort, None);
    }
    // A drain keeps its place until the task ends, so it can answer at once, and so does an upload that ended but is
    // not all at the peer's kernel. Otherwise a negotiated finish must keep the place until the stream ends. In that
    // case run() sends the Ok just after giving the place back.
    let drains = drain && (!up_ended || undelivered(options));
    let closed = close.is_some();
    if drains || !closed || !session.socket_end {
        if !drains {
            session.release(socket);
        }
        owed.extend(close.take().map(|id| RelayPacket::Ok { id }));
        session.tell(owed).await;
        // Drain to None as in SessionHandle::answer_left, keeping each reply in `owed` in case the session cuts in.
        requests.close();
        while let Some(request) = requests.recv().await {
            owed.extend(answer_as_gone(request));
            session.tell(owed).await;
        }
    }
    if drain && !up_ended {
        let first_quiet = (DRAIN_FIRST_QUIET + 2 * session.transport.rtt()).min(DRAIN_QUIET);
        let counted = session.places.lock().unwrap().get(&socket).map_or(0, |place| place.upload);
        let _ = start_drain.send((Some(first_quiet), counted));
        // The end of the session cuts this short, and the peer reads a clean end after what it got. Most clients never
        // end their stream before a close, so without a count the relay cannot tell whether that was all: a reset here
        // also took 18 of 96 whole uploads of 4 MiB from a peer (Chromium 156 and Firefox 157, measured 2026-12-23).
        remaining = up.await.1;
    }
    abort |= upload_cut.load(Ordering::Relaxed);
    (closed, abort, (drain && !abort && undelivered(options)).then_some(remaining))
}

#[cfg(not(windows))]
async fn peer_reset_after_stop(peer: &TcpStream) {
    // Check SO_ERROR so a spurious readiness event cannot end a working upload.
    let _ = peer
        .async_io(Interest::ERROR, || match SockRef::from(peer).take_error()? {
            Some(_) => Ok(()),
            None => Err(ErrorKind::WouldBlock.into()),
        })
        .await;
}

#[cfg(windows)]
async fn peer_reset_after_stop(peer: &TcpStream) {
    // mio reports an established socket's reset as read closure on Windows. A peek sees the reset
    // even after unread bytes arrived. A clean half close still allows the client to upload.
    while peer.peek(&mut [0]).await.is_ok() {
        sleep(Duration::from_secs(1)).await;
    }
}

async fn peer_finished(peer: &TcpStream) {
    // Between two writes the receive queue can be empty. Give the next write the first quiet interval.
    if !matches!(timeout(DRAIN_FIRST_QUIET, peer.peek(&mut [0])).await, Ok(Ok(1))) {
        return;
    }
    // With data still queued, readable stays set until the peer's FIN or reset adds another flag.
    let mut interval = Duration::from_millis(2);
    while let Ok(ready) = peer.ready(Interest::READABLE | Interest::ERROR).await {
        if ready.is_read_closed() || ready.is_error() {
            break;
        }
        sleep(interval).await;
        interval = (2 * interval).min(Duration::from_millis(100));
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn queued_bytes(socket: &impl std::os::fd::AsRawFd) -> std::io::Result<libc::c_int> {
    let mut bytes: libc::c_int = 0;
    // SAFETY: the socket stays open for the call and bytes is the c_int TIOCOUTQ writes.
    if unsafe { libc::ioctl(socket.as_raw_fd(), libc::TIOCOUTQ, &raw mut bytes) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(bytes)
}

#[cfg(target_vendor = "apple")]
fn queued_bytes(socket: &impl std::os::fd::AsRawFd) -> std::io::Result<libc::c_int> {
    // getpeername returns EINVAL after both FINs even with 147820 bytes still queued on macOS.
    // Only TCPS_CLOSED (0) means those bytes can no longer be sent.
    // SAFETY: the fields are integers. Zero the whole struct since the kernel may write only its prefix.
    let mut info: libc::tcp_connection_info = unsafe { std::mem::zeroed() };
    let mut size = size_of::<libc::tcp_connection_info>() as libc::socklen_t;
    // SAFETY: the socket and the buffer of size bytes stay valid throughout the call.
    let read = unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_CONNECTION_INFO,
            (&raw mut info).cast(),
            &mut size,
        )
    };
    if read < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(if info.tcpi_state == 0 { 0 } else { info.tcpi_snd_sbbytes as libc::c_int })
}

/// Whether the kernel holds bytes of `socket`'s upload, which ended, that the peer's may still acknowledge.
#[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
fn undelivered(socket: &Socket) -> bool {
    // Linux counts the end as one more byte, and can keep the count after a reset, even when a write has consumed
    // SO_ERROR.
    let linux = cfg!(any(target_os = "linux", target_os = "android"));
    let gone = linux && socket.peer_addr().is_err();
    !gone && queued_bytes(socket).is_ok_and(|bytes| bytes > libc::c_int::from(linux))
}

#[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
fn undelivered(_: &Socket) -> bool {
    false
}

/// Waits until the peer's kernel has all of `socket`'s upload, or gets no more of it.
async fn delivered(socket: &Socket) {
    let mut interval = Duration::from_millis(2);
    while undelivered(socket) {
        sleep(interval).await;
        interval = (2 * interval).min(Duration::from_millis(100));
    }
}

/// Waits until a stream that carries `bytes` so far may carry more, and says how many more: up to the byte the client
/// named in `window`.
async fn room(window: &mut watch::Receiver<Option<u32>>, bytes: u32) -> usize {
    // both count modulo 2^32, and a byte less than 2^31 past is ahead
    let past = |named: u32| (named.wrapping_sub(bytes) as i32).max(0) as usize;
    let left = |named: &Option<u32>| named.map_or(usize::MAX, past);
    // it fails once the socket's place is gone, and its task is aborted then
    window.wait_for(|named| left(named) > 0).await.map_or(usize::MAX, |named| left(&named))
}

/// Whether `future` is done, polled once without waiting.
fn resolved(future: Pin<&mut impl Future<Output = ()>>) -> bool {
    future.poll(&mut Context::from_waker(Waker::noop())).is_ready()
}

/// Reads the client's stream and drops what it reads, until its end, an error, or [`PEER_RESET_DISCARD_BYTES`] in
/// `dropped`, which counts what it read.
async fn drop_unread<R: AsyncRead + Unpin>(upload: &mut Option<R>, dropped: &mut usize) {
    let Some(upload) = upload else { return };
    let mut buf = vec![0; 64 * 1024];
    while *dropped < PEER_RESET_DISCARD_BYTES {
        let room = buf.len().min(PEER_RESET_DISCARD_BYTES - *dropped);
        let Ok(n @ 1..) = upload.read(&mut buf[..room]).await else { return };
        *dropped += n;
    }
}

/// Sets `option` on the connection. A buffer size is cut to [`MAX_CLIENT_SOCKET_BUFFER_BYTES`].
fn apply(socket: &Socket, option: TcpOption) -> Result<(), Refusal> {
    let applied = match option {
        TcpOption::NoDelay(on) => socket.set_nodelay(on),
        TcpOption::Ttl(ttl) => socket.set_ttl(ttl),
        TcpOption::KeepAlive { enabled: false, .. } => socket.set_keepalive(false),
        TcpOption::KeepAlive { enabled: true, initial_delay_seconds } => {
            let keepalive = TcpKeepalive::new();
            socket.set_tcp_keepalive(&match initial_delay_seconds {
                0 => keepalive,
                seconds => keepalive.with_time(Duration::from_secs(seconds.into())),
            })
        }
        TcpOption::SendBufferSize(bytes) => {
            socket.set_send_buffer_size((bytes as usize).min(MAX_CLIENT_SOCKET_BUFFER_BYTES))
        }
        TcpOption::RecvBufferSize(bytes) => {
            socket.set_recv_buffer_size((bytes as usize).min(MAX_CLIENT_SOCKET_BUFFER_BYTES))
        }
        TcpOption::Unknown(_) => {
            return Err(Refusal::new(ErrorCode::UNSUPPORTED, "the relay does not know this option"));
        }
    };
    applied.map_err(|failure| Refusal::from_io(&failure))
}

#[cfg(test)]
pub(crate) mod tests {
    use std::future::Future;
    use std::net::{IpAddr, Ipv4Addr};
    use std::pin::Pin;
    use std::sync::atomic::AtomicUsize;
    use std::sync::Mutex;
    use std::task::{Context, Poll};

    use tokio::io::{duplex, AsyncWrite, DuplexStream, ReadBuf};
    use tokio::net::{TcpListener, TcpSocket};
    use tokio::sync::{watch, Semaphore};
    use tokio::task::JoinHandle;
    use tokio_util::sync::CancellationToken;

    use super::*;
    use crate::dns::Dns;
    use crate::plain_dns::tests::{query as asking, Server, LOOPBACK};
    use crate::policy::{Basic, BasicSession, Policy, SocketKind};
    use crate::relay::{Config, Shared};
    use crate::session::UdpCarrier;
    use crate::testing::{self, Opened, WAIT};

    pub(crate) const CLIENT: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    /// The relay's own address, where a test sets one.
    pub(crate) const PUBLIC: IpAddr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));
    const MIB: usize = 1 << 20;
    const NO_RTT: Duration = Duration::ZERO;

    pub(crate) async fn within<F: Future>(future: F) -> F::Output {
        timeout(WAIT, future).await.expect("in time")
    }

    /// A session's handle over `transport`, and the queue its replies go to.
    pub(crate) fn handle<T: Transport, S: Session>(
        transport: T,
        policy: S,
        config: Config,
    ) -> (Arc<SessionHandle<T, S>>, testing::Replies) {
        handle_on(Shared::new(config), transport, policy)
    }

    /// [`handle`] for a session of `relay`.
    pub(crate) fn handle_on<T: Transport, S: Session>(
        relay: Arc<Shared>,
        transport: T,
        policy: S,
    ) -> (Arc<SessionHandle<T, S>>, testing::Replies) {
        let (replies, replied) = mpsc::channel(16);
        let lookup_slots = relay.dns.as_ref().map(|dns| dns.visitor_slots(CLIENT));
        let handle = SessionHandle {
            transport: Arc::new(transport),
            policy: Arc::new(policy),
            relay,
            replies,
            socket_end: true,
            udp_carrier: UdpCarrier::Bidi,
            upload_budget: Arc::new(Semaphore::new(0)),
            lookup_slots,
            places: Arc::default(),
            uploads: Default::default(),
            pace: Default::default(),
        };
        (Arc::new(handle), testing::Replies { frames: replied })
    }

    /// The policy of a relay that reaches loopback addresses.
    pub(crate) fn local() -> BasicSession {
        Basic { allow_private_targets: true, ..Basic::default() }.admit(CLIENT).unwrap()
    }

    /// The id and code of an `Error`.
    pub(crate) fn code(reply: &RelayPacket) -> (u32, ErrorCode) {
        match reply {
            RelayPacket::Error { id, code, .. } => (*id, *code),
            other => panic!("expected an error, got {other:?}"),
        }
    }

    /// A carrier with a fixed round trip, on which no stream opens.
    struct Distant(Duration);

    impl Transport for Distant {
        type Send = DuplexStream;
        type Recv = DuplexStream;

        fn remote_ip(&self) -> IpAddr {
            CLIENT
        }

        fn rtt(&self) -> Duration {
            self.0
        }

        async fn close(&self, _code: u32, _reason: &str) {}

        fn send_datagram(&self, _data: Vec<u8>) -> Result<()> {
            bail!("no datagrams")
        }

        async fn control_stream(&self) -> Result<(DuplexStream, DuplexStream)> {
            bail!("no room for a stream")
        }

        async fn open_bi(&self) -> Result<(DuplexStream, DuplexStream)> {
            bail!("no room for a stream")
        }

        async fn open_uni(&self) -> Result<DuplexStream> {
            bail!("no room for a stream")
        }

        async fn open_udp_bi(&self) -> Result<(DuplexStream, DuplexStream)> {
            bail!("no room for a stream")
        }

        async fn recv_datagram(&self) -> Result<Vec<u8>> {
            std::future::pending().await
        }

        async fn accept_uni(&self) -> Result<DuplexStream> {
            std::future::pending().await
        }
    }

    /// A policy that reaches every address and notes the bytes it is asked to relay each way. It lets them move once
    /// its gate is open, at `pace` bytes a second when set.
    #[derive(Clone)]
    struct Probe {
        asked: Arc<[AtomicUsize; 2]>,
        gate: watch::Receiver<bool>,
        pace: Option<f64>,
    }

    impl Probe {
        fn open() -> Self {
            Self::gated(true).0
        }

        fn gated(open: bool) -> (Self, watch::Sender<bool>) {
            let (gate, opened) = watch::channel(open);
            (Self { asked: Arc::default(), gate: opened, pace: None }, gate)
        }

        /// The bytes asked for, up then down.
        fn asked(&self) -> [usize; 2] {
            self.asked.each_ref().map(|asked| asked.load(Ordering::SeqCst))
        }
    }

    impl Session for Probe {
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

        fn relayed(&self, direction: Direction, bytes: usize) -> impl Future<Output = ()> + Send {
            self.asked[direction as usize].fetch_add(bytes, Ordering::SeqCst);
            let mut gate = self.gate.clone();
            let pace = self.pace.map_or(Duration::ZERO, |rate| Duration::from_secs_f64(bytes as f64 / rate));
            async move {
                let _ = gate.wait_for(|open| *open).await;
                sleep(pace).await;
            }
        }
    }

    type Events = Arc<Mutex<Vec<&'static str>>>;

    /// The relay's ends of a socket's stream, noting when the download finishes, fails or is reset and when the
    /// upload is let go.
    struct Download(DuplexStream, Events);
    struct Upload(DuplexStream, Events);

    impl AsyncWrite for Download {
        fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
            let result = Pin::new(&mut self.0).poll_write(cx, buf);
            if matches!(result, Poll::Ready(Err(_))) {
                self.1.lock().unwrap().push("download stopped");
            }
            result
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.0).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            let done = Pin::new(&mut self.0).poll_shutdown(cx);
            if done.is_ready() {
                self.1.lock().unwrap().push("download finished");
            }
            done
        }
    }

    impl SendHalf for Download {
        fn fail(&mut self) {
            self.1.lock().unwrap().push("download failed");
        }

        fn abandon(&mut self) {
            self.1.lock().unwrap().push("download reset");
        }

        async fn finish_close(&mut self, _rtt: Duration) {
            self.0.read_u8().await.unwrap();
            self.1.lock().unwrap().push("acknowledged");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_client_close_allows_a_slow_acknowledgement_but_still_bounds_the_wait() {
        let (session, _) = handle(Distant(NO_RTT), Probe::open(), Config::default());
        let (stream, mut client) = duplex(1);
        let mut download = Download(stream, Events::default());
        let ack = async {
            sleep(Duration::from_millis(600)).await;
            client.write_u8(1).await.unwrap();
        };
        tokio::join!(session.close_stream(&mut download), ack);
        assert_eq!(*download.1.lock().unwrap(), ["acknowledged"]);

        let started = Instant::now();
        within(session.close_stream(&mut download)).await;
        assert_eq!(*download.1.lock().unwrap(), ["acknowledged", "download reset"]);
        assert!(started.elapsed().abs_diff(Duration::from_secs(1)) < Duration::from_millis(10));
    }

    /// A [`Download`] whose carrier resets the stream itself once the token is cancelled.
    struct Cut(Download, CancellationToken, crate::session::Places<()>);

    impl AsyncWrite for Cut {
        fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
            Pin::new(&mut self.0).poll_write(cx, buf)
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.0).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.0).poll_shutdown(cx)
        }
    }

    impl SendHalf for Cut {
        fn fail(&mut self) {
            self.0.fail();
        }

        fn abandon(&mut self) {
            self.0.abandon();
        }

        async fn finish_close(&mut self, _rtt: Duration) {
            assert!(self.2.lock().unwrap().contains_key(&7), "the finish outlived the socket's place");
            self.abandon();
        }

        fn carrier_reset(&self) -> impl Future<Output = ()> + Send + use<> {
            self.1.clone().cancelled_owned()
        }
    }

    impl AsyncRead for Upload {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            // as the mux's stream does while it holds nothing
            if buf.remaining() == 0 {
                return Poll::Pending;
            }
            Pin::new(&mut self.0).poll_read(cx, buf)
        }
    }

    impl Drop for Upload {
        fn drop(&mut self) {
            self.1.lock().unwrap().push("upload dropped");
        }
    }

    /// The client's side of a socket's control requests.
    struct Control {
        requests: mpsc::Sender<ClientPacket>,
        replies: testing::Replies,
    }

    impl Control {
        async fn ask(&mut self, request: ClientPacket) -> RelayPacket {
            self.requests.send(request).await.unwrap();
            within(self.replies.recv()).await.expect("an answer")
        }

        /// Sends the client's `TcpClose`, or its `TcpReset`, under id 9, and reads the `Ok` that answers it at once.
        async fn end(&mut self, reset: bool) {
            let request = match reset {
                true => ClientPacket::TcpReset { id: 9, socket: 7 },
                false => ClientPacket::TcpClose { id: 9, socket: 7 },
            };
            self.requests.send(request).await.unwrap();
            let answer = timeout(Duration::from_secs(2), self.replies.recv()).await.expect("the answer at once");
            assert_eq!(answer, Some(RelayPacket::Ok { id: 9 }));
        }
    }

    /// Socket 7, relayed to a local peer once its connect was answered, driven from the client's side.
    struct Relayed {
        control: Control,
        /// The client's side of the stream.
        upload: DuplexStream,
        download: DuplexStream,
        peer: TcpStream,
        task: JoinHandle<Result<()>>,
        events: Events,
        session: Arc<SessionHandle<Distant, Probe>>,
    }

    /// A loopback connection: the relay's end and the peer's. Tiny buffers make the relay's writes wait at once when
    /// the peer does not read.
    async fn pair(tiny_buffers: bool) -> (TcpStream, TcpStream) {
        let listen = TcpSocket::new_v4().unwrap();
        let dial = TcpSocket::new_v4().unwrap();
        if tiny_buffers {
            listen.set_recv_buffer_size(4096).unwrap();
            dial.set_send_buffer_size(4096).unwrap();
        }
        listen.bind(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
        let listener = listen.listen(1).unwrap();
        let (dialed, accepted) = tokio::join!(dial.connect(listener.local_addr().unwrap()), listener.accept());
        (dialed.unwrap(), accepted.unwrap().0)
    }

    /// Closes socket 7 as a client that says it wrote `bytes` on its stream so far.
    async fn close_after(session: &SessionHandle<Distant, Probe>, control: &mut Control, bytes: u64) {
        session.places.lock().unwrap().get_mut(&7).unwrap().upload = bytes;
        control.end(false).await;
    }

    /// More than a [`pair`] with tiny buffers takes in while its peer does not read. macOS 27.2.1 takes in about 132
    /// KiB whatever sizes are asked, the receive window its handshake advertised (measured 2026-11-28).
    #[cfg(any(target_os = "linux", target_os = "android"))]
    const UNREAD: usize = 60 * 1024;
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    const UNREAD: usize = 200 * 1024;

    /// Relays `connection` over a carrier with this round trip.
    async fn relayed(policy: Probe, pair: (TcpStream, TcpStream), rtt: Duration) -> Relayed {
        relayed_cut(policy, pair, rtt).await.0
    }

    /// [`relayed`], and the token whose cancelling is the carrier's own reset of the socket's stream.
    async fn relayed_cut(
        policy: Probe,
        (connection, peer): (TcpStream, TcpStream),
        rtt: Duration,
    ) -> (Relayed, CancellationToken) {
        let (session, mut replies) = handle(Distant(rtt), policy, Config::default());
        session.places.lock().unwrap().insert(7, crate::session::Place::new(SocketKind::Tcp, ()));
        let (requests, queue) = mpsc::channel(10);
        let (upload, relay_upload) = duplex(64 * 1024);
        let (relay_download, download) = duplex(64 * 1024);
        let (events, cut) = (Events::default(), CancellationToken::new());
        let download_half = Cut(Download(relay_download, events.clone()), cut.clone(), session.places.clone());
        let streams = (download_half, Upload(relay_upload, events.clone()));
        let held = session.clone();
        let connection = Connection::new(connection).unwrap();
        let task = tokio::spawn(async move { run(&held, 7, Origin::Connect(1), queue, connection, streams).await });
        let announced = within(replies.recv()).await;
        assert!(matches!(announced, Some(RelayPacket::Socket { id: 1, socket: 7, .. })), "{announced:?}");
        (Relayed { control: Control { requests, replies }, upload, download, peer, task, events, session }, cut)
    }

    /// Starts `connect` for `request`: the reply it sends first, its task, and the queue for its later requests.
    async fn start<T: Transport, S: Session>(
        session: &Arc<SessionHandle<T, S>>,
        replies: &mut testing::Replies,
        socket: u32,
        request: ClientPacket,
    ) -> (RelayPacket, JoinHandle<Result<()>>, mpsc::Sender<ClientPacket>) {
        let (requests, queue) = mpsc::channel(4);
        requests.try_send(request).unwrap();
        let task = tokio::spawn(connect(session.clone(), socket, queue));
        (within(replies.recv()).await.expect("a reply"), task, requests)
    }

    /// The socket's task, which ends without an error within `limit`.
    async fn ends(task: JoinHandle<Result<()>>, limit: Duration) {
        timeout(limit, task).await.expect("the socket ends in time").unwrap().unwrap();
    }

    /// What the peer reads until its end: the byte count at a clean end, the error at a reset.
    async fn count_until_end(mut peer: impl AsyncRead + Unpin) -> std::io::Result<usize> {
        let mut buf = vec![0; 64 * 1024];
        let mut total = 0;
        loop {
            match peer.read(&mut buf).await? {
                0 => return Ok(total),
                n => total += n,
            }
        }
    }

    /// Writes `chunks` of 64 KiB, or fewer once the relay lets the client's stream go.
    fn flood(mut upload: DuplexStream, chunks: usize) -> JoinHandle<()> {
        tokio::spawn(async move {
            let chunk = vec![1; 64 * 1024];
            for _ in 0..chunks {
                if upload.write_all(&chunk).await.is_err() {
                    return;
                }
            }
        })
    }

    fn reset(peer: TcpStream) {
        SockRef::from(&peer).set_linger(Some(Duration::ZERO)).unwrap();
        drop(peer);
    }

    async fn first_event(events: &Events) -> &'static str {
        within(async {
            loop {
                if let Some(event) = events.lock().unwrap().first() {
                    return *event;
                }
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
    }

    /// `bytes` of a peer's answer, each byte its place modulo 251, so that a byte lost or out of order shows.
    pub(crate) fn answer(bytes: usize) -> Vec<u8> {
        (0..bytes).map(|at| (at % 251) as u8).collect()
    }

    /// Waits until the kernel holds nothing written on `socket` that its peer did not acknowledge, so that all of it
    /// reached the peer's kernel.
    pub(crate) async fn until_sent(socket: &TcpStream) {
        within(async {
            while unacknowledged(socket) > 0 {
                sleep(Duration::from_millis(1)).await;
            }
        })
        .await;
    }

    #[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
    fn unacknowledged(socket: &TcpStream) -> libc::c_int {
        queued_bytes(socket).unwrap()
    }

    // elsewhere the tests do not wait
    #[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
    fn unacknowledged(_: &TcpStream) -> libc::c_int {
        0
    }

    /// A peer that takes in little and reads nothing, as a server that refuses an upload: it sends `answer`, and resets
    /// once the trigger fired. All of the answer has reached the relay by then, since a reset whose sequence passes a
    /// receive window the relay shut can go unheeded. So the answer passes what the relay reads in by little: with
    /// 96 KiB more, the relay's kernel shut its window with 10 to 13 KiB unsent in 4 of 6 runs of three such tests at
    /// once on Linux 7.2.12. Its address, and the trigger.
    pub(crate) async fn answers_then_resets(answer: Vec<u8>) -> (SocketAddr, oneshot::Sender<()>) {
        let socket = TcpSocket::new_v4().unwrap();
        socket.set_recv_buffer_size(4096).unwrap();
        socket.bind(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
        let listener = socket.listen(1).unwrap();
        let address = listener.local_addr().unwrap();
        let (trigger, fired) = oneshot::channel();
        tokio::spawn(async move {
            let (mut peer, _) = listener.accept().await.unwrap();
            peer.write_all(&answer).await.unwrap();
            until_sent(&peer).await;
            let _ = fired.await;
            reset(peer);
        });
        (address, trigger)
    }

    /// Writes 64 KiB at a time while it wrote less than `limit` holds, and counts what the relay took, until the relay
    /// lets the client's stream go or the limit's sender goes.
    fn counted_flood(
        mut upload: DuplexStream,
        mut limit: watch::Receiver<usize>,
    ) -> (Arc<AtomicUsize>, JoinHandle<()>) {
        let wrote = Arc::new(AtomicUsize::new(0));
        let counted = wrote.clone();
        let flood = tokio::spawn(async move {
            let chunk = vec![1; 64 * 1024];
            while limit.wait_for(|limit| counted.load(Ordering::SeqCst) < *limit).await.is_ok() {
                let Ok(n @ 1..) = upload.write(&chunk).await else { return };
                counted.fetch_add(n, Ordering::SeqCst);
            }
        });
        (wrote, flood)
    }

    #[tokio::test]
    async fn a_connect_is_answered_with_both_addresses_and_carries_bytes_and_ends_both_ways() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = listener.local_addr().unwrap();
        let (transport, mut client) = testing::session(CLIENT);
        let config = Config { own_addresses: vec![PUBLIC], ..Config::default() };
        let (session, mut replies) = handle(transport, local(), config);
        let (reply, task, _requests) =
            start(&session, &mut replies, 5, ClientPacket::TcpConnect { id: 3, remote: target }).await;
        let (mut peer, relay_end) = within(listener.accept()).await.unwrap();
        let (local, remote) = (SocketAddr::new(PUBLIC, relay_end.port()), Some(SocketAddr::new(PUBLIC, target.port())));
        assert_eq!(reply, RelayPacket::Socket { id: 3, socket: 5, local, remote });

        let stream = client.next_stream().await;
        assert_eq!(stream.opened, Opened::Bi);
        let (mut download, mut upload) = (stream.recv, stream.send.expect("a stream both ways"));
        let mut head = [0; 4];
        within(download.read_exact(&mut head)).await.unwrap();
        assert_eq!(u32::from_be_bytes(head), 5);

        upload.write_all(b"request").await.unwrap();
        let mut up = [0; 7];
        within(peer.read_exact(&mut up)).await.unwrap();
        peer.write_all(b"answer").await.unwrap();
        let mut down = [0; 6];
        within(download.read_exact(&mut down)).await.unwrap();
        assert_eq!((&up, &down), (b"request", b"answer"));

        // the peer's end finishes the client's stream, and the client's finish reaches the peer
        peer.shutdown().await.unwrap();
        assert_eq!(within(download.read(&mut [0; 1])).await.unwrap(), 0);
        upload.shutdown().await.unwrap();
        assert_eq!(within(peer.read(&mut [0; 1])).await.unwrap(), 0);
        ends(task, WAIT).await;
        assert!(replies.try_recv().is_err(), "a socket that ended by itself answers nothing more");
        let metrics = &session.relay.metrics;
        assert_eq!((metrics.get(Counter::BytesUp), metrics.get(Counter::BytesDown)), (7, 6));
    }

    fn query(id: u8) -> Vec<u8> {
        [&[0, id, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0][..], &[4, b'h', b'o', b's', b't', 0, 0, 1, 0, 1]].concat()
    }

    /// The address of a local DNS over HTTPS resolver that answers by a query's id: 1 with an A record of 127.0.0.1,
    /// 2 with no record, and any other with an HTTP error.
    pub(crate) async fn resolver() -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(resolve_one(stream));
            }
        });
        format!("http://{address}/dns-query")
    }

    async fn resolve_one(mut stream: TcpStream) -> std::io::Result<()> {
        let mut request = Vec::new();
        let query = loop {
            let mut chunk = [0; 1024];
            let read = stream.read(&mut chunk).await?;
            if read == 0 {
                return Ok(());
            }
            request.extend_from_slice(&chunk[..read]);
            let Some(end) = request.windows(4).position(|window| window == b"\r\n\r\n") else { continue };
            let head = String::from_utf8_lossy(&request[..end]).to_ascii_lowercase();
            let length = head.lines().find_map(|line| line.strip_prefix("content-length: ")?.parse().ok());
            if let Some(query) = request.get(end + 4..end + 4 + length.unwrap_or(0)) {
                break query.to_vec();
            }
        };
        let (status, answer) = match query[1] {
            1 => {
                let mut answer = query;
                answer[2..4].copy_from_slice(&[0x81, 0x80]);
                answer[7] = 1;
                answer.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 127, 0, 0, 1]);
                ("200 OK", answer)
            }
            2 => {
                let mut answer = query;
                answer[2..4].copy_from_slice(&[0x81, 0x83]);
                ("200 OK", answer)
            }
            _ => ("502 Bad Gateway", Vec::new()),
        };
        let length = answer.len();
        let head = format!(
            "HTTP/1.1 {status}\r\ncontent-type: application/dns-message\r\ncontent-length: {length}\r\n\
             connection: close\r\n\r\n"
        );
        stream.write_all(head.as_bytes()).await?;
        stream.write_all(&answer).await
    }

    #[tokio::test]
    async fn a_name_connects_to_its_first_address_or_answers_why_it_cannot() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (transport, _client) = testing::session(CLIENT);
        let config = Config { dns: Some(Dns::Https(resolver().await)), ..Config::default() };
        let (session, mut replies) = handle(transport, local(), config);
        let name = |id: u8| ClientPacket::TcpConnectName { id: id.into(), port, query: query(id) };

        let (resolved, _task, _requests) = start(&session, &mut replies, 1, name(1)).await;
        let target = SocketAddr::from(([127, 0, 0, 1], port));
        assert!(matches!(resolved, RelayPacket::Socket { id: 1, remote: Some(remote), .. } if remote == target));
        within(listener.accept()).await.unwrap();
        let (no_address, ..) = start(&session, &mut replies, 2, name(2)).await;
        assert_eq!(code(&no_address), (2, ErrorCode::NAME_NOT_FOUND));
        let (failed, ..) = start(&session, &mut replies, 3, name(3)).await;
        assert_eq!(code(&failed), (3, ErrorCode::LOOKUP_FAILED));
        let mut long = query(1);
        long.resize(crate::dns::MAX_QUERY_BYTES + 1, 0);
        let request = ClientPacket::TcpConnectName { id: 4, port, query: long };
        let (refused, ..) = start(&session, &mut replies, 4, request).await;
        assert_eq!(code(&refused), (4, ErrorCode::REFUSED));
        let metrics = &session.relay.metrics;
        let counted = [Counter::DnsAnswered, Counter::DnsFailed, Counter::DnsRefused].map(|of| metrics.get(of));
        assert_eq!(counted, [2, 1, 1], "the long query never reached the resolver");
    }

    #[tokio::test]
    async fn a_name_the_computer_answers_is_dialed_only_where_the_policy_allows() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        // an A question of 127.0.0.1, a name std reads as an address and asks no one about
        let name = [3, b'1', b'2', b'7', 1, b'0', 1, b'0', 1, b'1', 0];
        let query = [&[0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0][..], &name, &[0, 1, 0, 1]].concat();
        let public_only = Basic::default().admit(CLIENT).unwrap();
        for (policy, reached) in [(local(), true), (public_only, false)] {
            let (transport, _client) = testing::session(CLIENT);
            let config = Config { dns: Some(Dns::System), ..Config::default() };
            let (session, mut replies) = handle(transport, policy, config);
            let request = ClientPacket::TcpConnectName { id: 1, port, query: query.clone() };
            let (reply, _task, _requests) = start(&session, &mut replies, 1, request).await;
            let dialed = timeout(Duration::from_millis(300), listener.accept()).await.is_ok();
            if reached {
                let target = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
                assert!(matches!(reply, RelayPacket::Socket { id: 1, remote: Some(remote), .. } if remote == target));
                assert!(dialed, "the computer's answer was dialed");
            } else {
                assert_eq!(code(&reply), (1, ErrorCode::REFUSED));
                assert!(!dialed, "a target the policy refuses is never dialed");
            }
            let metrics = &session.relay.metrics;
            assert_eq!((metrics.get(Counter::DnsAnswered), metrics.get(Counter::DnsFailed)), (1, 0));
        }
    }

    /// A DNS server's answer by the first letter of the name asked: `l` with an A record of 127.0.0.1, `e` with no
    /// record, `f` with SERVFAIL, and any other cut short, which the server does not give over TCP.
    fn by_name(_: usize, query: &[u8]) -> Vec<Vec<u8>> {
        let mut answer = query.to_vec();
        answer[2] |= 0x80;
        match query[13] {
            b'l' => {
                answer[7] = 1;
                answer.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 127, 0, 0, 1]);
            }
            b'e' => {}
            b'f' => answer[3] |= 2,
            _ => answer[2] |= 0x02,
        }
        vec![answer]
    }

    #[tokio::test]
    async fn a_name_a_dns_server_answers_connects_to_its_first_address_or_answers_why_it_cannot() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = Server::start(LOOPBACK, by_name, None).await;
        let (transport, _client) = testing::session(CLIENT);
        let config = Config { dns: Some(Dns::Server(server.address)), ..Config::default() };
        let (session, mut replies) = handle(transport, local(), config);
        let name = |id: u8, name| ClientPacket::TcpConnectName { id: id.into(), port, query: asking(0, name) };

        let (resolved, _task, _requests) = start(&session, &mut replies, 1, name(1, "loopback.example")).await;
        let target = SocketAddr::from(([127, 0, 0, 1], port));
        assert!(matches!(resolved, RelayPacket::Socket { id: 1, remote: Some(remote), .. } if remote == target));
        within(listener.accept()).await.unwrap();
        let (no_address, ..) = start(&session, &mut replies, 2, name(2, "empty.example")).await;
        assert_eq!(code(&no_address), (2, ErrorCode::NAME_NOT_FOUND));
        for (id, asked) in [(3, "failed.example"), (4, "cut.example")] {
            let (failed, ..) = start(&session, &mut replies, id.into(), name(id, asked)).await;
            assert_eq!(code(&failed), (id.into(), ErrorCode::LOOKUP_FAILED), "{asked}");
        }
        let metrics = &session.relay.metrics;
        assert_eq!((metrics.get(Counter::DnsAnswered), metrics.get(Counter::DnsFailed)), (3, 1));
        assert_eq!(server.queries().len(), 4);
    }

    // A listener with no room left in its accept queue drops a further connection's handshake, which then waits.
    // macOS answers it with a reset instead (27.2.1, measured 2026-11-28). On Android the shortest queue has room for
    // none (16, measured 2026-12-24).
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[tokio::test(start_paused = true)]
    async fn a_connect_past_its_limit_answers_timed_out() {
        let full = TcpSocket::new_v4().unwrap();
        full.bind(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
        let full = full.listen(0).unwrap();
        let target = full.local_addr().unwrap();
        #[cfg(not(target_os = "android"))]
        let _queued = std::net::TcpStream::connect(target).unwrap();
        let (session, mut replies) = handle(Distant(NO_RTT), local(), Config::default());
        let (requests, queue) = mpsc::channel(1);
        requests.try_send(ClientPacket::TcpConnect { id: 1, remote: target }).unwrap();
        let started = Instant::now();
        let ended = timeout(TCP_CONNECT_TIMEOUT + WAIT, connect(session, 1, queue)).await.expect("the limit ends it");
        assert!(ended.is_err());
        assert_eq!(code(&replies.try_recv().unwrap()), (1, ErrorCode::TIMED_OUT));
        assert_eq!(started.elapsed(), TCP_CONNECT_TIMEOUT);
    }

    #[tokio::test]
    async fn options_are_set_on_the_connection_and_one_the_relay_does_not_know_is_refused() {
        let (connection, peer) = pair(false).await;
        let options = SockRef::from(&connection).try_clone().unwrap();
        let mut relayed = relayed(Probe::open(), (connection, peer), NO_RTT).await;
        let set = |option| ClientPacket::TcpSetOption { id: 2, socket: 7, option };
        let wide = 4 * MIB as u32;
        for option in [
            TcpOption::NoDelay(true),
            TcpOption::Ttl(42),
            TcpOption::KeepAlive { enabled: true, initial_delay_seconds: 30 },
            TcpOption::SendBufferSize(wide),
            TcpOption::RecvBufferSize(wide),
        ] {
            assert_eq!(relayed.control.ask(set(option)).await, RelayPacket::Ok { id: 2 }, "{option:?}");
        }
        assert!(options.nodelay().unwrap());
        assert_eq!(options.ttl().unwrap(), 42);
        assert!(options.keepalive().unwrap());
        // Linux doubles the size it is given
        assert!(options.send_buffer_size().unwrap() <= 2 * MAX_CLIENT_SOCKET_BUFFER_BYTES);
        assert!(options.recv_buffer_size().unwrap() <= 2 * MAX_CLIENT_SOCKET_BUFFER_BYTES);

        // the system refuses a TTL over 255
        assert_eq!(code(&relayed.control.ask(set(TcpOption::Ttl(256))).await), (2, ErrorCode::OTHER));
        assert_eq!(code(&relayed.control.ask(set(TcpOption::Unknown(9))).await), (2, ErrorCode::UNSUPPORTED));
    }

    #[tokio::test]
    async fn the_policy_is_asked_before_bytes_move_either_way() {
        let (probe, gate) = Probe::gated(false);
        let mut relayed = relayed(probe.clone(), pair(false).await, NO_RTT).await;
        relayed.upload.write_all(b"up").await.unwrap();
        relayed.peer.write_all(b"down!").await.unwrap();
        let (mut up, mut down) = ([0; 2], [0; 5]);
        let held = Duration::from_millis(200);
        assert!(timeout(held, relayed.peer.read_exact(&mut up)).await.is_err(), "the upload waits on the policy");
        assert!(timeout(held, relayed.download.read_exact(&mut down)).await.is_err(), "so does the download");
        assert_eq!(probe.asked(), [2, 5]);

        gate.send(true).unwrap();
        within(relayed.peer.read_exact(&mut up)).await.unwrap();
        within(relayed.download.read_exact(&mut down)).await.unwrap();
        assert_eq!((&up, &down), (b"up", b"down!"));
        let metrics = &relayed.session.relay.metrics;
        assert_eq!((metrics.get(Counter::BytesUp), metrics.get(Counter::BytesDown)), (2, 5));
    }

    #[tokio::test]
    async fn an_answer_waits_for_room_without_holding_the_pumps() {
        let mut relayed = relayed(Probe::open(), pair(false).await, NO_RTT).await;
        let replies = &relayed.session.replies;
        let room = replies.capacity();
        for _ in 0..room {
            replies.try_send(RelayPacket::Draining.into()).unwrap();
        }
        let requests = &relayed.control.requests;
        requests.send(ClientPacket::TcpSetOption { id: 4, socket: 7, option: TcpOption::NoDelay(true) }).await.unwrap();
        within(async {
            while requests.capacity() < requests.max_capacity() {
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await;

        relayed.upload.write_all(b"ping").await.unwrap();
        within(relayed.peer.read_exact(&mut [0; 4])).await.unwrap();
        relayed.peer.write_all(b"pong").await.unwrap();
        within(relayed.download.read_exact(&mut [0; 4])).await.unwrap();
        for _ in 0..room {
            assert_eq!(within(relayed.control.replies.recv()).await, Some(RelayPacket::Draining));
        }
        assert_eq!(within(relayed.control.replies.recv()).await, Some(RelayPacket::Ok { id: 4 }));
    }

    #[tokio::test]
    async fn a_download_waits_at_the_byte_the_client_named_until_it_names_one_ahead_or_none() {
        let policy = Probe::open();
        let Relayed { mut download, mut peer, session, control: _control, upload: _upload, .. } =
            relayed(policy.clone(), pair(false).await, NO_RTT).await;
        session.set_window(8, 7, Some(100_000));
        let sent = answer(300_000);
        let all = sent.clone();
        let _peer = tokio::spawn(async move {
            peer.write_all(&all).await.unwrap();
            peer
        });

        let mut received = Vec::new();
        for (named, reached) in
            [(Some(100_000), 100_000), (Some(50_000), 100_000), (Some(100_001), 100_001), (None, 300_000)]
        {
            assert_eq!(session.set_window(8, 7, named), RelayPacket::Ok { id: 8 });
            let from = received.len();
            received.resize(reached, 0);
            within(download.read_exact(&mut received[from..])).await.unwrap();
            if named.is_some() {
                let more = timeout(Duration::from_millis(100), download.read(&mut [0])).await;
                assert!(more.is_err(), "the relay wrote past byte {reached} with {named:?} named");
                assert_eq!(policy.asked(), [0, reached], "the socket paid for what waits");
            }
        }
        assert!(received == sent, "the client got other bytes");
    }

    #[tokio::test(start_paused = true)]
    async fn a_named_byte_is_compared_modulo_2_to_the_32() {
        let (window, mut named) = watch::channel(None);
        for (to, bytes, left) in [
            (Some(90), u32::MAX - 9, Some(100)),
            (Some(90), 90, None),
            (Some(89), 90, None),
            (Some(u32::MAX - 9), 90, None),
            (None, 90, Some(usize::MAX)),
        ] {
            window.send_replace(to);
            let room = timeout(Duration::from_secs(1), room(&mut named, bytes)).await;
            assert_eq!(room.ok(), left, "past {bytes} with {to:?} named");
        }
    }

    #[tokio::test]
    async fn a_peer_s_end_its_reset_and_a_stop_end_a_download_that_waits_at_a_byte() {
        for end in ["finish", "reset", "stop"] {
            let Relayed { mut control, mut download, mut peer, session, upload: _upload, .. } =
                relayed(Probe::open(), pair(false).await, NO_RTT).await;
            session.set_window(8, 7, Some(4));
            peer.write_all(b"last").await.unwrap();
            within(download.read_exact(&mut [0; 4])).await.unwrap();
            match end {
                "finish" => peer.shutdown().await.unwrap(),
                "reset" => {
                    reset(peer);
                    let notice = within(control.replies.frames.recv()).await;
                    assert_eq!(notice, Some(RelayFrame::PeerReset { socket: 7, bytes: 4 }));
                    continue;
                }
                _ => {
                    peer.write_all(b"more").await.unwrap();
                    let read = || session.relay.metrics.get(Counter::BytesDown) == 8;
                    testing::settled("the download waiting at the byte", read).await;
                    session.stop_download(9, 7);
                }
            }
            assert_eq!(within(download.read(&mut [0])).await.unwrap(), 0, "{end}");
        }
    }

    // The relay reads 128 KiB of the peer's answer at most before it waits for the client, so the rest stays in its
    // kernel. The upload is less than that kernel takes, and more than the peer's does.
    #[cfg(any(target_os = "linux", target_vendor = "apple"))]
    #[tokio::test]
    async fn a_close_delivers_the_upload_over_an_answer_left_unread() {
        for (named, counted) in [(None, false), (None, true), (Some(1000), true)] {
            let (connection, peer) = pair(true).await;
            SockRef::from(&connection).set_send_buffer_size(256 * 1024).unwrap();
            let Relayed { mut control, mut upload, download: _unread, mut peer, task, session, .. } =
                relayed(Probe::open(), (connection, peer), NO_RTT).await;
            session.set_window(8, 7, named);
            within(peer.write_all(&answer(160 * 1024))).await.unwrap();
            until_sent(&peer).await;
            let body = answer(UNREAD);
            upload.write_all(&body).await.unwrap();
            match counted {
                true => close_after(&session, &mut control, body.len() as u64).await,
                false => control.end(false).await,
            }
            // the relay would have closed by now
            sleep(DRAIN_QUIET * 3 / 2).await;
            let mut received = Vec::new();
            let end = within(peer.read_to_end(&mut received)).await;
            let case = format!("{named:?} named, counted: {counted}");
            assert!(received == body && end.is_ok(), "{case}: received {} bytes, end {end:?}", received.len());
            ends(task, WAIT).await;
        }
    }

    // The whole upload fits in the relay's send buffer but not in the peer's receive window.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_close_waits_for_a_slow_peer_up_to_its_limit_and_its_client_does_not() {
        let closed = async |ended: bool| {
            let (connection, peer) = pair(true).await;
            SockRef::from(&connection).set_send_buffer_size(256 * 1024).unwrap();
            let Relayed { mut control, mut upload, mut download, peer, task, events, session } =
                relayed(Probe::open(), (connection, peer), NO_RTT).await;
            let body = answer(UNREAD);
            upload.write_all(&body).await.unwrap();
            let started = if ended {
                // both directions are done with before the close
                assert_eq!(session.stop_download(8, 7), RelayPacket::Ok { id: 8 });
                assert_eq!(within(download.read(&mut [0])).await.unwrap(), 0);
                upload.shutdown().await.unwrap();
                sleep(4 * DRAIN_FIRST_QUIET).await;
                let started = Instant::now();
                control.end(false).await;
                started
            } else {
                let started = Instant::now();
                close_after(&session, &mut control, body.len() as u64).await;
                started
            };
            // the client's stream goes meanwhile, both ways
            let gone = || events.lock().unwrap().ends_with(&["download reset", "upload dropped"]);
            testing::settled("the client's stream", gone).await;
            assert!(started.elapsed() < DRAIN_LIMIT / 2, "the client waited for {:?}", started.elapsed());
            ends(task, DRAIN_LIMIT + Duration::from_secs(2)).await;
            // less the moment that a stopped socket gave its peer before the close
            let limit = DRAIN_LIMIT - 2 * DRAIN_FIRST_QUIET;
            assert!(started.elapsed() >= limit, "the peer had {:?}", started.elapsed());
            // the kernel has the rest, and goes on with it
            let received = timeout(2 * WAIT, count_until_end(peer)).await.expect("an end in time");
            assert_eq!(received.expect("a clean end"), body.len(), "ended: {ended}");
        };
        tokio::join!(closed(true), closed(false));
    }

    // First the relay cannot write, then its kernel cannot deliver.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_close_gives_its_peer_one_limit_for_both_waits() {
        let (connection, peer) = pair(true).await;
        let relay_end = SockRef::from(&connection).try_clone().unwrap();
        let Relayed { mut control, mut upload, peer: _unread, task, session, .. } =
            relayed(Probe::open(), (connection, peer), NO_RTT).await;
        upload.write_all(&[1; UNREAD]).await.unwrap();
        let started = Instant::now();
        close_after(&session, &mut control, UNREAD as u64).await;
        sleep(DRAIN_LIMIT / 2).await;
        relay_end.set_send_buffer_size(256 * 1024).unwrap();
        drop(relay_end);
        ends(task, 2 * WAIT).await;
        let lasted = started.elapsed();
        // with a second in which no more came
        assert!(lasted >= DRAIN_LIMIT && lasted < DRAIN_LIMIT * 3 / 2, "the peer had {lasted:?}");
    }

    // Its place is free with the answer, so nothing may stay that no place counts.
    #[tokio::test]
    async fn a_close_behind_an_upload_that_ended_and_arrived_leaves_nothing_to_wait_for() {
        let Relayed { mut control, mut upload, download: _unread, mut peer, task, .. } =
            relayed(Probe::open(), pair(false).await, NO_RTT).await;
        upload.write_all(b"all of it").await.unwrap();
        upload.shutdown().await.unwrap();
        within(peer.read_to_end(&mut Vec::new())).await.unwrap();
        // Linux may acknowledge the end 40 ms late
        sleep(2 * DRAIN_FIRST_QUIET).await;
        tokio::time::pause();
        let started = Instant::now();
        control.end(false).await;
        ends(task, WAIT).await;
        assert!(started.elapsed() < DRAIN_FIRST_QUIET, "the connection stayed for {:?}", started.elapsed());
    }

    // The close resets a peer that still sends, whose program is behind its kernel.
    #[cfg(any(target_os = "linux", target_vendor = "apple"))]
    #[tokio::test]
    async fn a_peer_that_still_sends_has_a_second_more_for_an_upload_its_kernel_took_and_one_that_ended_none() {
        for sends in [true, false] {
            let (connection, peer) = pair(true).await;
            SockRef::from(&connection).set_send_buffer_size(256 * 1024).unwrap();
            let relay_end = SockRef::from(&connection).try_clone().unwrap();
            let Relayed { mut control, mut upload, download: _unread, mut peer, task, .. } =
                relayed(Probe::open(), (connection, peer), NO_RTT).await;
            upload.write_all(&answer(UNREAD)).await.unwrap();
            upload.shutdown().await.unwrap();
            sleep(2 * DRAIN_FIRST_QUIET).await;
            control.end(false).await;
            within(peer.read_exact(&mut vec![0; UNREAD - 9])).await.unwrap();
            testing::settled("the peer's kernel having the rest", || !undelivered(&relay_end)).await;
            // the relay's connection ends with the last of its descriptors
            drop(relay_end);
            let started = Instant::now();
            match sends {
                true => within(async { while peer.write_all(&[0; 1024]).await.is_ok() {} }).await,
                false => peer.shutdown().await.unwrap(),
            }
            ends(task, WAIT).await;
            let lasted = started.elapsed();
            assert_eq!(lasted >= DRAIN_QUIET / 2, sends, "sends: {sends}, and the connection stayed for {lasted:?}");
        }
    }

    #[cfg(target_vendor = "apple")]
    #[tokio::test]
    async fn a_peer_reads_all_of_the_upload_and_a_clean_end_also_where_the_client_left_its_bytes_unread() {
        // The upload, what the peer read of it before the end, and how that came: by a close, by the session's end, or
        // by both, as the relay then still waits for the peer. And whether the peer had ended its side.
        for (bytes, read, closes, session_ends, peer_ended) in [
            (9, 0, true, false, false),
            (9, 0, false, true, false),
            (UNREAD, UNREAD - 9, true, true, false),
            (UNREAD, 0, true, true, true),
        ] {
            let (connection, peer) = pair(true).await;
            SockRef::from(&connection).set_send_buffer_size(256 * 1024).unwrap();
            let Relayed { mut control, mut upload, download: _unread, mut peer, task, .. } =
                relayed(Probe::open(), (connection, peer), NO_RTT).await;
            // the relay takes 128 KiB of it
            within(peer.write_all(&answer(192 * 1024))).await.unwrap();
            until_sent(&peer).await;
            if peer_ended {
                peer.shutdown().await.unwrap();
            }
            upload.write_all(&answer(bytes)).await.unwrap();
            upload.shutdown().await.unwrap();
            sleep(2 * DRAIN_FIRST_QUIET).await;
            if closes {
                control.end(false).await;
                sleep(DRAIN_FIRST_QUIET).await;
            }
            let mut received = vec![0; read];
            within(peer.read_exact(&mut received)).await.unwrap();
            sleep(DRAIN_FIRST_QUIET).await;
            if session_ends {
                assert!(!task.is_finished(), "{bytes} bytes: the relay waited for nothing");
                task.abort();
            }
            let _ = within(task).await;
            let end = within(peer.read_to_end(&mut received)).await;
            assert!(received == answer(bytes) && end.is_ok(), "{} of {bytes} bytes, end {end:?}", received.len());
        }
    }

    #[cfg(target_vendor = "apple")]
    #[tokio::test]
    async fn a_reset_cuts_the_upload_also_where_both_sides_had_ended() {
        let (connection, peer) = pair(true).await;
        SockRef::from(&connection).set_send_buffer_size(256 * 1024).unwrap();
        let Relayed { mut control, mut upload, download: _unread, mut peer, task, .. } =
            relayed(Probe::open(), (connection, peer), NO_RTT).await;
        // the relay takes 128 KiB of it
        within(peer.write_all(&answer(192 * 1024))).await.unwrap();
        peer.shutdown().await.unwrap();
        upload.write_all(&answer(UNREAD)).await.unwrap();
        upload.shutdown().await.unwrap();
        sleep(2 * DRAIN_FIRST_QUIET).await;
        control.end(true).await;
        ends(task, WAIT).await;
        let end = within(peer.read_to_end(&mut Vec::new())).await;
        assert_eq!(end.expect_err("a clean end").kind(), ErrorKind::ConnectionReset);
    }

    #[tokio::test]
    async fn a_close_ends_for_no_silence_before_the_bytes_it_counts_came_and_from_then_on_as_ever() {
        let Relayed { mut control, mut upload, peer, task, session, .. } =
            relayed(Probe::open(), pair(false).await, Duration::from_millis(200)).await;
        let peer = tokio::spawn(count_until_end(peer));
        upload.write_all(&[1; 1000]).await.unwrap();
        tokio::time::pause();
        close_after(&session, &mut control, 2000).await;
        // the last one is what a page wrote behind its close
        for gap in [Duration::from_millis(1500), DRAIN_COUNTED_QUIET * 9 / 10, DRAIN_QUIET * 9 / 10] {
            sleep(gap).await;
            upload.write_all(&[1; 600]).await.expect("the drain ended first");
        }
        // the kernel goes by the real clock
        tokio::time::resume();
        ends(task, 2 * DRAIN_QUIET).await;
        assert_eq!(within(peer).await.unwrap().expect("a clean end"), 2800);
    }

    // A browser may send the other uploads of a slow line first.
    #[tokio::test]
    async fn a_close_waits_for_the_bytes_it_counts_while_others_of_the_client_s_come() {
        let Relayed { mut control, mut upload, peer, task, session, .. } =
            relayed(Probe::open(), pair(false).await, NO_RTT).await;
        let (mut other, its_reader) = duplex(64);
        let mut its_reader = session.uploads.watch(its_reader);
        upload.write_all(b"head").await.unwrap();
        tokio::time::pause();
        close_after(&session, &mut control, 8).await;
        for _ in 0..5 {
            sleep(DRAIN_COUNTED_QUIET * 9 / 10).await;
            other.write_all(b"x").await.unwrap();
            its_reader.read_exact(&mut [0]).await.unwrap();
        }
        upload.write_all(b"tail").await.expect("the drain ended first");
        tokio::time::resume();
        assert_eq!(within(count_until_end(peer)).await.expect("a clean end"), 8);
        ends(task, WAIT).await;
    }

    #[tokio::test]
    async fn a_close_waits_for_the_bytes_it_counts_also_where_it_finds_the_relay_at_a_write() {
        let Relayed { mut control, mut upload, peer, task, session, .. } =
            relayed(Probe::open(), pair(true).await, NO_RTT).await;
        upload.write_all(&[1; UNREAD]).await.unwrap();
        // it waits for the peer to take the rest by now
        sleep(DRAIN_FIRST_QUIET).await;
        close_after(&session, &mut control, UNREAD as u64 + 4).await;
        sleep(DRAIN_FIRST_QUIET).await;
        let peer = tokio::spawn(count_until_end(peer));
        sleep(DRAIN_QUIET * 3 / 2).await;
        upload.write_all(b"tail").await.expect("the drain ended first");
        assert_eq!(within(peer).await.unwrap().expect("a clean end"), UNREAD + 4);
        ends(task, WAIT).await;
    }

    // A client that finished its stream sent all of it, and a browser may count what it refused to write behind that.
    #[tokio::test]
    async fn the_peer_of_an_upload_that_stays_short_of_its_count_is_reset_unless_the_client_finished_it() {
        for finished in [false, true] {
            let Relayed { mut control, mut upload, peer, task, session, .. } =
                relayed(Probe::open(), pair(false).await, NO_RTT).await;
            upload.write_all(b"head").await.unwrap();
            tokio::time::pause();
            let started = Instant::now();
            // whose low 32 bits say that all of it came
            close_after(&session, &mut control, (1 << 32) + 4).await;
            if finished {
                sleep(DRAIN_QUIET * 2).await;
                upload.shutdown().await.unwrap();
            }
            ends(task, 2 * DRAIN_COUNTED_QUIET + Duration::from_secs(1)).await;
            let lasted = started.elapsed();
            assert_eq!(lasted < DRAIN_COUNTED_QUIET, finished, "the drain lasted {lasted:?}, finished: {finished}");
            tokio::time::resume();
            match within(count_until_end(peer)).await {
                Ok(received) => assert_eq!((received, finished), (4, true)),
                Err(failure) => assert_eq!((failure.kind(), finished), (ErrorKind::ConnectionReset, false)),
            }
        }
    }

    #[tokio::test]
    async fn a_close_delivers_what_the_client_sent_before_it() {
        let Relayed { mut control, mut upload, peer, task, session, .. } =
            relayed(Probe::open(), pair(false).await, NO_RTT).await;
        let peer = tokio::spawn(count_until_end(peer));
        let data = vec![1; 4 * MIB];

        upload.write_all(&data[..MIB]).await.unwrap();
        control.end(false).await;
        // a relay that dropped the stream at the close fails these writes; the pause is shorter than the quiet limit
        let _ = upload.write_all(&data[MIB..5 * MIB / 2]).await;
        sleep(Duration::from_millis(300)).await;
        let _ = upload.write_all(&data[5 * MIB / 2..]).await;
        let _ = upload.shutdown().await;

        let delivered = timeout(Duration::from_secs(10), peer).await.expect("the peer sees the end").unwrap();
        assert_eq!(delivered.expect("a clean end"), 4 * MIB);
        ends(task, WAIT).await;
        assert_eq!(session.relay.metrics.get(Counter::BytesUp), 4 * MIB as u64);
    }

    #[tokio::test]
    async fn a_drain_counts_quiet_only_while_it_waits_on_the_client() {
        let Relayed { mut control, mut upload, peer, task, .. } =
            relayed(Probe::open(), pair(true).await, NO_RTT).await;
        let chunk = vec![1; UNREAD];

        control.end(false).await;
        upload.write_all(&chunk).await.unwrap();
        // the peer takes nothing for longer than the quiet limit, and the rest follows its first read within that limit
        sleep(DRAIN_QUIET + Duration::from_millis(500)).await;
        let peer = tokio::spawn(count_until_end(peer));
        sleep(Duration::from_millis(300)).await;
        let _ = upload.write_all(&chunk).await;
        let _ = upload.shutdown().await;

        let delivered = within(peer).await.unwrap();
        assert_eq!(delivered.expect("a clean end"), 2 * chunk.len());
        ends(task, WAIT).await;
    }

    #[tokio::test]
    async fn a_drain_resets_a_peer_that_reads_nothing_or_little_at_its_limit() {
        let drained = async |little: bool| {
            let Relayed { mut control, upload, mut peer, task, .. } =
                relayed(Probe::open(), pair(true).await, NO_RTT).await;
            // far more than the relay and the tiny buffers hold, so only the limit ends the drain
            let writer = flood(upload, 64);
            sleep(Duration::from_millis(200)).await;

            let started = Instant::now();
            control.end(false).await;
            let mut ended = std::pin::pin!(ends(task, DRAIN_LIMIT + WAIT));
            loop {
                tokio::select! {
                    () = &mut ended => break,
                    () = sleep(Duration::from_millis(100)), if little => {
                        within(peer.read(&mut [0; 4096])).await.unwrap();
                    }
                }
            }
            let held = started.elapsed();
            assert!(held >= DRAIN_LIMIT && held < DRAIN_LIMIT + Duration::from_secs(3), "{little}: held for {held:?}");
            // a reset, so that the cut upload does not read as whole
            let end = within(count_until_end(peer)).await;
            assert_eq!(end.expect_err("the peer saw a clean end").kind(), ErrorKind::ConnectionReset);
            within(writer).await.unwrap();
        };
        tokio::join!(drained(false), drained(true));
    }

    // A page closes its session right behind its last socket, whose stream it did not end.
    #[tokio::test]
    async fn an_upload_that_arrived_ends_clean_when_the_session_ends_during_its_drain() {
        // a second for what may still come behind the close
        let far = Duration::from_millis(500);
        let Relayed { mut control, mut upload, mut peer, task, .. } =
            relayed(Probe::open(), pair(false).await, far).await;
        upload.write_all(b"all of it").await.unwrap();
        control.end(false).await;
        let mut arrived = [0; 9];
        within(peer.read_exact(&mut arrived)).await.unwrap();
        assert_eq!(&arrived, b"all of it");
        // An answer the relay reads no more: Linux makes a close alone a reset then, and macOS one behind a FIN too.
        if cfg!(any(target_os = "linux", target_os = "android", target_vendor = "apple")) {
            peer.write_all(b"an answer").await.unwrap();
            sleep(Duration::from_millis(20)).await;
        }
        assert!(!task.is_finished(), "the drain ended first");

        // the session drops the task of each of its sockets as it ends
        task.abort();
        assert_eq!(within(count_until_end(peer)).await.expect("a clean end"), 0);
    }

    #[tokio::test]
    async fn a_drain_lasts_as_long_as_the_policy_makes_the_upload_wait() {
        let paced = Probe { pace: Some(MIB as f64), ..Probe::open() };
        let Relayed { mut control, mut upload, mut peer, task, .. } = relayed(paced, pair(true).await, NO_RTT).await;
        // The peer makes the relay wait for a second too, once the pace alone took longer than the limit.
        let peer = tokio::spawn(async move {
            let mut first = vec![0; 5 * MIB + MIB / 2];
            peer.read_exact(&mut first).await?;
            sleep(Duration::from_secs(1)).await;
            Ok::<_, std::io::Error>(first.len() + count_until_end(peer).await?)
        });
        let writer = tokio::spawn(async move {
            upload.write_all(&vec![1; 6 * MIB]).await.unwrap();
            upload.shutdown().await.unwrap();
        });
        sleep(Duration::from_millis(200)).await;

        let started = Instant::now();
        control.end(false).await;
        ends(task, DRAIN_LIMIT + WAIT).await;
        assert!(started.elapsed() > DRAIN_LIMIT, "too fast to tell: {:?}", started.elapsed());
        assert_eq!(within(peer).await.unwrap().expect("a clean end"), 6 * MIB);
        within(writer).await.unwrap();
    }

    // A client that reads nothing on its control stream holds the socket's task in its replies, where the reset still
    // reaches it: the client's stream is reset as the peer's and let go, and the peer is reset, before the replies.
    // Whatever the client was owed is told after the reset, in order: the announcement, the answer to a TcpSetOption,
    // the Ok of a TcpClose, also one queued behind such an answer. The socket keeps its place until the client is told.
    // A reset of the stream by its carrier goes the same way, less the reset of the client's stream and the count,
    // which are the carrier's.
    #[tokio::test]
    async fn a_socket_the_session_resets_while_a_reply_waits_on_the_client_lets_its_upload_go_at_once() {
        let set = ClientPacket::TcpSetOption { id: 5, socket: 7, option: TcpOption::NoDelay(true) };
        let close = ClientPacket::TcpClose { id: 9, socket: 7 };
        let (set_ok, close_ok) = (RelayPacket::Ok { id: 5 }, RelayPacket::Ok { id: 9 });
        let cases = [
            ("announcement", vec![], vec![]),
            ("close", vec![close.clone()], vec![close_ok.clone()]),
            ("option", vec![set.clone()], vec![set_ok.clone()]),
            ("option, then close", vec![set.clone(), close.clone()], vec![set_ok.clone(), close_ok.clone()]),
        ];
        let twice = [false, true].into_iter().flat_map(|by_carrier| cases.clone().map(|case| (by_carrier, case)));
        for (by_carrier, (waits, asked, answers)) in twice {
            let (session, mut replies) = handle(Distant(NO_RTT), Probe::open(), Config::default());
            session.places.lock().unwrap().insert(7, crate::session::Place::new(SocketKind::Tcp, ()));
            let (requests, queue) = mpsc::channel(10);
            let (mut upload, relay_upload) = duplex(64 * 1024);
            let (relay_download, _download) = duplex(64 * 1024);
            let (events, cut) = (Events::default(), CancellationToken::new());
            let download_half = Cut(Download(relay_download, events.clone()), cut.clone(), session.places.clone());
            let streams = (download_half, Upload(relay_upload, events.clone()));
            let fill = |session: &SessionHandle<Distant, Probe>| {
                let mut filled = 0;
                while session.replies.try_send(RelayPacket::Draining.into()).is_ok() {
                    filled += 1;
                }
                filled
            };
            let mut filled = 0;
            if waits == "announcement" {
                filled = fill(&session);
            }
            let (connection, peer) = pair(false).await;
            let (held, connection) = (session.clone(), Connection::new(connection).unwrap());
            let task = tokio::spawn(async move { run(&held, 7, Origin::Connect(1), queue, connection, streams).await });
            if waits != "announcement" {
                assert!(matches!(within(replies.recv()).await, Some(RelayPacket::Socket { id: 1, .. })));
                upload.write_all(&[1; 1024]).await.unwrap();
                filled = fill(&session);
                for request in &asked {
                    requests.send(request.clone()).await.unwrap();
                }
            }
            // the socket's task follows its stream and took the first request, and a close behind an answer waits for
            // it in the queue
            let taken = requests.max_capacity() - usize::from(asked.len() == 2);
            within(async {
                while session.uploads.watching() == 0 || requests.capacity() < taken {
                    sleep(Duration::from_millis(5)).await;
                }
            })
            .await;
            assert!(events.lock().unwrap().is_empty(), "{waits}: the socket ended before its reset");

            let (ended, counted): (&[&str], u64) = if by_carrier {
                cut.cancel();
                (&["upload dropped"], 0)
            } else {
                session.uploads.shed_all();
                (&["download failed", "upload dropped"], 1)
            };
            let end = within(count_until_end(peer)).await;
            assert_eq!(end.expect_err("the peer saw a clean end").kind(), ErrorKind::ConnectionReset, "{waits}");
            assert_eq!(*events.lock().unwrap(), ended, "{waits}, by the carrier: {by_carrier}");
            assert_eq!(session.relay.metrics.get(Counter::HeldUploadResets), counted, "{waits}");
            assert!(upload.write_all(&[1; 64 * 1024]).await.is_err(), "{waits}: the upload was not let go");
            assert!(!task.is_finished(), "{waits}: the owed reply was dropped");
            assert!(session.watched(), "{waits}: no ceiling counts the socket while the client is not told");

            // what was owed comes behind what filled the queue
            let owed = usize::max(asked.len(), 1);
            let mut told = Vec::new();
            for _ in 0..filled + owed {
                match timeout(WAIT, replies.recv()).await {
                    Ok(reply) => told.push(reply.expect("a reply")),
                    Err(_) => panic!("{waits}: past what filled the queue, the client was told {:?}", &told[filled..]),
                }
            }
            told.retain(|reply| *reply != RelayPacket::Draining);
            let owed = match waits {
                "announcement" => matches!(told[..], [RelayPacket::Socket { id: 1, socket: 7, .. }]),
                _ => told == answers,
            };
            assert!(owed, "{waits}: the client was told {told:?}");
            assert!(!session.watched(), "{waits}: the client was told before the socket's place was free");
            ends(task, WAIT).await;
        }
    }

    #[tokio::test]
    async fn an_inbound_socket_reset_before_its_announcement_keeps_its_place_until_a_request_for_it_is_answered() {
        let (session, mut replies) = handle(Distant(NO_RTT), Probe::open(), Config::default());
        session.places.lock().unwrap().insert(7, crate::session::Place::new(SocketKind::Tcp, ()));
        let mut filled = 0;
        while session.replies.try_send(RelayPacket::Draining.into()).is_ok() {
            filled += 1;
        }
        let (requests, queue) = mpsc::channel(10);
        let option = TcpOption::NoDelay(true);
        requests.try_send(ClientPacket::TcpSetOption { id: 5, socket: 7, option }).unwrap();
        let (connection, _peer) = pair(false).await;
        let ((relay_download, _download), (_upload, relay_upload)) = (duplex(1024), duplex(1024));
        let (held, streams) = (session.clone(), (relay_download, relay_upload));
        let connection = Connection::new(connection).unwrap();
        let task = tokio::spawn(async move { run(&held, 7, Origin::Listener(99), queue, connection, streams).await });
        within(async {
            while session.uploads.watching() == 0 {
                sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
        session.uploads.shed_all();
        sleep(Duration::from_millis(100)).await;
        assert!(session.watched() && !task.is_finished(), "no ceiling counts the socket while a request for it waits");

        for _ in 0..filled {
            assert_eq!(within(replies.recv()).await, Some(RelayPacket::Draining));
        }
        assert_eq!(code(&within(replies.recv()).await.unwrap()), (5, ErrorCode::UNKNOWN_SOCKET));
        assert!(!session.watched());
        ends(task, WAIT).await;
    }

    // A stream its carrier reset reads as ended, as one its client finished does, and the upload's pump may read that
    // end before the socket's task looks at the reset: it must not then finish the peer's side. Here a second
    // descriptor of the relay's socket holds the reset back, so an end sent ahead of it would show at the peer.
    // Windows resets the connection at the close of one descriptor, whatever others are kept (seen on Windows 11
    // build 26300), so there the reset may come at once.
    #[tokio::test]
    async fn a_stream_its_carrier_reset_as_its_upload_ended_sends_the_peer_no_end_ahead_of_the_reset() {
        for round in 0..20 {
            let (connection, peer) = pair(false).await;
            let kept = SockRef::from(&connection).try_clone().unwrap();
            let (Relayed { control: _control, mut upload, mut peer, task, .. }, cut) =
                relayed_cut(Probe::open(), (connection, peer), NO_RTT).await;
            upload.write_all(b"head").await.unwrap();
            within(peer.read_exact(&mut [0; 4])).await.unwrap();
            cut.cancel();
            drop(upload);
            ends(task, WAIT).await;
            let reset = |read: &std::io::Result<usize>| {
                matches!(read, Err(failure) if failure.kind() == ErrorKind::ConnectionReset)
            };
            match timeout(Duration::from_millis(50), peer.read(&mut [0; 16])).await {
                Err(_) => {}
                Ok(read) if cfg!(windows) && reset(&read) => continue,
                Ok(read) => panic!("round {round}: the peer read {read:?} before the reset"),
            }
            drop(kept);
            let end = within(peer.read(&mut [0; 16])).await;
            assert!(reset(&end), "round {round}: the peer read {end:?}");
        }
    }

    // A peer that finished its own side first is reset all the same once the carrier reset the stream and the upload
    // ended with it: the socket's task would else end as at a client's own end, and its peer read a clean end.
    #[tokio::test]
    async fn a_stream_its_carrier_reset_once_its_peer_finished_resets_the_peer() {
        for round in 0..40 {
            let (Relayed { control: _control, mut upload, peer, task, events, .. }, cut) =
                relayed_cut(Probe::open(), pair(false).await, NO_RTT).await;
            let (peer_read, mut peer_write) = peer.into_split();
            let peer_end = tokio::spawn(count_until_end(peer_read));
            upload.write_all(b"head").await.unwrap();
            peer_write.shutdown().await.unwrap();
            assert_eq!(first_event(&events).await, "download finished");
            cut.cancel();
            drop(upload);
            ends(task, WAIT).await;
            let end = within(peer_end).await.unwrap();
            assert_eq!(end.expect_err("a clean end").kind(), ErrorKind::ConnectionReset, "round {round}");
        }
    }

    #[tokio::test]
    async fn a_tcp_close_reserved_just_before_the_queue_closed_is_answered() {
        let Relayed { mut control, peer: _peer, upload: _upload, task, .. } =
            relayed(Probe::open(), pair(false).await, NO_RTT).await;
        let sender = control.requests.clone();
        let last = sender.try_reserve().unwrap();
        control.end(true).await;
        within(sender.closed()).await;
        last.send(ClientPacket::TcpClose { id: 10, socket: 7 });
        ends(task, WAIT).await;
        assert_eq!(control.replies.try_recv(), Ok(RelayPacket::Ok { id: 10 }));
    }

    #[tokio::test]
    async fn a_close_with_nothing_in_flight_ends_at_once() {
        // the client's stream stays open, as a plain destroy() leaves it
        let Relayed { mut control, upload: _upload, peer, task, .. } =
            relayed(Probe::open(), pair(false).await, NO_RTT).await;
        let started = Instant::now();
        control.end(false).await;
        ends(task, WAIT).await;
        assert!(started.elapsed() < DRAIN_QUIET, "a quiet stream held its drain for {:?}", started.elapsed());
        // a clean end, as Node's destroy() sends
        assert_eq!(within(count_until_end(peer)).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn a_drain_resets_the_download_only_once_the_upload_is_done_with() {
        let Relayed { mut control, mut upload, peer, task, events, .. } =
            relayed(Probe::open(), pair(true).await, NO_RTT).await;
        // the drain waits on a peer that is not reading yet
        let chunk = vec![1; UNREAD];
        upload.write_all(&chunk).await.unwrap();
        control.end(false).await;
        sleep(Duration::from_millis(300)).await;
        let seen = events.lock().unwrap().clone();
        assert!(seen.is_empty(), "{seen:?} while the drain still writes");

        let peer = tokio::spawn(count_until_end(peer));
        let _ = upload.write_all(&chunk).await;
        let _ = upload.shutdown().await;
        ends(task, WAIT).await;
        assert_eq!(*events.lock().unwrap(), ["download reset", "upload dropped"]);
        let delivered = within(peer).await.unwrap();
        assert_eq!(delivered.expect("a clean end"), 2 * chunk.len());
    }

    #[tokio::test]
    async fn a_drain_waits_on_data_that_trails_the_close_by_a_round_trip() {
        let rtt = Duration::from_millis(400);
        let Relayed { mut control, mut upload, peer, task, .. } = relayed(Probe::open(), pair(false).await, rtt).await;
        let peer = tokio::spawn(count_until_end(peer));

        control.end(false).await;
        sleep(Duration::from_millis(300)).await;
        let chunk = vec![1; 60 * 1024];
        let _ = upload.write_all(&chunk).await;
        let _ = upload.shutdown().await;

        let delivered = within(peer).await.unwrap();
        assert_eq!(delivered.expect("a clean end"), chunk.len());
        ends(task, WAIT).await;
    }

    // A client's socket library reads a peer's reset as ECONNRESET, where a finished stream reads as the peer's own
    // close.
    #[tokio::test]
    async fn a_peer_reset_fails_the_download_after_its_last_bytes() {
        let Relayed { mut control, upload: _upload, mut download, mut peer, task, events, session } =
            relayed(Probe::open(), pair(false).await, NO_RTT).await;
        peer.write_all(&[2; 32 * 1024]).await.unwrap();
        // Windows gives a reader nothing of the bytes it had not read yet when a reset came (measured 2026-12-11), so
        // there the relay reads them all first
        if cfg!(windows) {
            within(async {
                while session.relay.metrics.get(Counter::BytesDown) < 32 * 1024 {
                    sleep(Duration::from_millis(1)).await;
                }
            })
            .await;
        }
        let started = Instant::now();
        reset(peer);
        assert_eq!(within(control.replies.frames.recv()).await, Some(RelayFrame::PeerReset { socket: 7, bytes: 32 * 1024 }));
        assert!(events.lock().unwrap().is_empty(), "the client was told once the stream had failed");
        assert_eq!(first_event(&events).await, "download failed");
        assert!(started.elapsed() >= PEER_RESET_GRACE, "the stream failed {:?} after the reset", started.elapsed());

        control.end(false).await;
        ends(task, WAIT).await;
        let mut received = Vec::new();
        within(download.read_to_end(&mut received)).await.unwrap();
        assert!(received == [2; 32 * 1024], "the client got {} other bytes than the peer's last", received.len());
        assert!(!events.lock().unwrap().contains(&"download finished"));
    }

    #[tokio::test]
    async fn a_close_right_after_the_reset_notice_skips_the_drain_but_still_ends_the_stream() {
        let Relayed { mut control, peer, upload: _upload, task, events, .. } =
            relayed(Probe::open(), pair(false).await, NO_RTT).await;
        reset(peer);
        assert_eq!(within(control.replies.frames.recv()).await, Some(RelayFrame::PeerReset { socket: 7, bytes: 0 }));
        tokio::time::pause();
        control.end(false).await;
        ends(task, DRAIN_FIRST_QUIET / 2).await;
        assert_eq!(*events.lock().unwrap(), ["download reset", "upload dropped"]);
    }

    #[tokio::test]
    async fn a_full_control_queue_does_not_hold_up_the_stream_reset() {
        let Relayed { session, peer, mut control, task, events, upload: _upload, .. } =
            relayed(Probe::open(), pair(false).await, NO_RTT).await;
        let room = session.replies.capacity();
        for _ in 0..room {
            session.replies.try_send(RelayPacket::Draining.into()).unwrap();
        }
        reset(peer);
        assert_eq!(first_event(&events).await, "download failed");
        for _ in 0..room {
            assert_eq!(control.replies.try_recv(), Ok(RelayPacket::Draining));
        }
        control.end(false).await;
        ends(task, WAIT).await;
    }

    // A peer that reset while the client kept writing, with the read side held by a client that does not read yet, so
    // only the relay's writes meet the reset; the client then reads its download.
    async fn reset_under_writes(
        mut peer: TcpStream,
        upload: DuplexStream,
        mut download: DuplexStream,
    ) -> JoinHandle<()> {
        peer.write_all(&vec![1; 192 * 1024]).await.unwrap();
        let writer = flood(upload, 64);
        sleep(Duration::from_millis(200)).await;
        reset(peer);
        sleep(Duration::from_millis(200)).await;
        tokio::spawn(async move {
            let mut buf = vec![0; 64 * 1024];
            while download.read(&mut buf).await.is_ok_and(|n| n > 0) {}
        });
        writer
    }

    #[tokio::test]
    async fn a_peer_reset_answers_a_request_that_comes_while_it_waits_for_the_close() {
        let Relayed { mut control, upload, download, peer, task, events, .. } =
            relayed(Probe::open(), pair(false).await, NO_RTT).await;
        let writer = reset_under_writes(peer, upload, download).await;
        assert_eq!(first_event(&events).await, "download failed");
        sleep(Duration::from_millis(300)).await;
        assert_eq!(*events.lock().unwrap(), ["download failed"], "the socket waits for the client's close");

        assert!(matches!(control.replies.frames.try_recv(), Ok(RelayFrame::PeerReset { socket: 7, .. })));
        let set = ClientPacket::TcpSetOption { id: 4, socket: 7, option: TcpOption::NoDelay(true) };
        control.requests.send(set).await.unwrap();
        let answer = timeout(Duration::from_secs(2), control.replies.recv()).await.expect("an answer in time");
        assert_eq!(code(&answer.expect("an answer")), (4, ErrorCode::UNKNOWN_SOCKET));
        control.end(false).await;
        ends(task, WAIT).await;
        assert_eq!(events.lock().unwrap().last(), Some(&"upload dropped"));
        within(writer).await.unwrap();
    }

    #[tokio::test]
    async fn tcp_stop_still_allows_a_reset_after_the_upload_finishes() {
        let Relayed { mut upload, mut download, mut peer, mut control, task, session, .. } =
            relayed(Probe::open(), pair(false).await, NO_RTT).await;
        upload.shutdown().await.unwrap();
        assert_eq!(within(peer.read(&mut [0])).await.unwrap(), 0);
        assert_eq!(session.stop_download(8, 7), RelayPacket::Ok { id: 8 });
        assert_eq!(within(download.read(&mut [0])).await.unwrap(), 0);
        control.end(true).await;
        ends(task, WAIT).await;
        assert_eq!(session.relay.metrics.get(Counter::TcpResets), 1);
        #[cfg(target_os = "linux")]
        expect_peer_reset(&peer).await;
    }

    #[cfg(any(target_os = "linux", target_vendor = "apple"))]
    #[tokio::test]
    async fn tcp_stop_does_not_wait_for_an_acknowledgement_after_a_reset() {
        let (mut connection, peer) = pair(true).await;
        let socket = SockRef::from(&connection).try_clone().unwrap();
        socket.set_send_buffer_size(256 * 1024).unwrap();
        within(connection.write_all(&answer(UNREAD))).await.unwrap();
        assert!(unacknowledged(&connection) > 0);
        reset(peer);
        // The first read or write consumes the error. Linux can still report unsent bytes afterwards.
        assert_eq!(within(connection.read(&mut [0])).await.unwrap_err().kind(), ErrorKind::ConnectionReset);
        timeout(Duration::from_secs(1), delivered(&socket)).await.expect("the peer is gone");
    }

    #[cfg(target_vendor = "apple")]
    #[tokio::test]
    async fn tcp_stop_delivers_the_upload_when_the_peer_finishes_first() {
        let (connection, peer) = pair(true).await;
        SockRef::from(&connection).set_send_buffer_size(512 * 1024).unwrap();
        let Relayed { mut upload, mut download, mut peer, mut control, task, session, .. } =
            relayed(Probe::open(), (connection, peer), NO_RTT).await;
        assert_eq!(session.stop_download(8, 7), RelayPacket::Ok { id: 8 });
        assert_eq!(within(download.read(&mut [0])).await.unwrap(), 0);
        peer.write_all(b"reply").await.unwrap();
        peer.shutdown().await.unwrap();
        until_sent(&peer).await;
        let body = answer(256 * 1024);
        within(upload.write_all(&body)).await.unwrap();
        upload.shutdown().await.unwrap();
        control.requests.send(ClientPacket::TcpClose { id: 9, socket: 7 }).await.unwrap();
        sleep(Duration::from_millis(100)).await;
        let mut received = Vec::new();
        let end = within(peer.read_to_end(&mut received)).await;
        assert!(received == body && end.is_ok(), "received {} bytes, end {end:?}", received.len());
        assert_eq!(within(control.replies.recv()).await, Some(RelayPacket::Ok { id: 9 }));
        ends(task, WAIT).await;
    }

    #[cfg(any(target_os = "linux", target_vendor = "apple"))]
    #[tokio::test]
    async fn tcp_stop_gives_a_peer_time_to_write_after_the_upload_finishes() {
        let Relayed { mut upload, mut download, mut peer, mut control, task, session, .. } =
            relayed(Probe::open(), pair(false).await, NO_RTT).await;
        assert_eq!(session.stop_download(8, 7), RelayPacket::Ok { id: 8 });
        assert_eq!(within(download.read(&mut [0])).await.unwrap(), 0);
        upload.write_all(b"x").await.unwrap();
        upload.shutdown().await.unwrap();
        assert_eq!(within(peer.peek(&mut [0])).await.unwrap(), 1);
        control.end(false).await;
        peer.write_all(b"next").await.unwrap();
        until_sent(&peer).await;
        sleep(Duration::from_millis(150)).await;
        assert!(!task.is_finished(), "the peer is still writing");
        assert_eq!(within(peer.read_u8()).await.unwrap(), b'x');
        assert_eq!(within(peer.read(&mut [0])).await.unwrap(), 0);
        // Never finish the peer's write side. The drain must still end on its own.
        tokio::time::pause();
        ends(task, DRAIN_LIMIT + Duration::from_secs(1)).await;
    }

    #[cfg(any(target_os = "linux", target_vendor = "apple"))]
    #[tokio::test]
    async fn tcp_stop_keeps_a_peer_that_writes_before_reading_a_small_upload() {
        let Relayed { mut upload, mut download, mut peer, mut control, task, session, .. } =
            relayed(Probe::open(), pair(false).await, NO_RTT).await;
        assert_eq!(session.stop_download(8, 7), RelayPacket::Ok { id: 8 });
        assert_eq!(within(download.read(&mut [0])).await.unwrap(), 0);
        peer.write_all(b"more").await.unwrap();
        until_sent(&peer).await;
        upload.write_all(b"x").await.unwrap();
        upload.shutdown().await.unwrap();
        assert_eq!(within(peer.peek(&mut [0])).await.unwrap(), 1);
        control.end(false).await;
        // A write error can close the peer's reader before it has read even a single acknowledged byte.
        for _ in 0..3 {
            sleep(Duration::from_millis(50)).await;
            peer.write_all(b"more").await.unwrap();
        }
        assert_eq!(within(peer.read_u8()).await.unwrap(), b'x');
        assert_eq!(within(peer.read(&mut [0])).await.unwrap(), 0);
        peer.shutdown().await.unwrap();
        ends(task, Duration::from_secs(2)).await;
    }

    #[cfg(any(target_os = "linux", target_vendor = "apple"))]
    #[tokio::test]
    async fn tcp_stop_preserves_an_upload_while_the_peer_still_sends_and_reads_late() {
        for close in [false, true] {
            let Relayed { mut upload, mut download, mut peer, mut control, task, session, .. } =
                relayed(Probe::open(), pair(false).await, NO_RTT).await;
            assert_eq!(session.stop_download(8, 7), RelayPacket::Ok { id: 8 });
            assert_eq!(within(download.read(&mut [0])).await.unwrap(), 0);
            peer.write_all(b"still sending").await.unwrap();
            let body = answer(512 * 1024);
            upload.write_all(&body[..1]).await.unwrap();
            let sent = body.clone();
            let writer = tokio::spawn(async move {
                upload.write_all(&sent[1..]).await.unwrap();
                upload.shutdown().await.unwrap();
            });
            if close {
                control.requests.send(ClientPacket::TcpClose { id: 9, socket: 7 }).await.unwrap();
            }
            sleep(Duration::from_millis(100)).await;
            let mut received = Vec::new();
            let end = within(peer.read_to_end(&mut received)).await;
            within(writer).await.unwrap();
            assert!(received == body && end.is_ok(), "close {close}, received {} bytes, end {end:?}", received.len());
            peer.shutdown().await.unwrap();
            if close {
                assert_eq!(within(control.replies.recv()).await, Some(RelayPacket::Ok { id: 9 }));
            } else {
                control.end(false).await;
            }
            ends(task, WAIT).await;
        }
    }

    #[cfg(any(target_os = "linux", target_vendor = "apple", windows))]
    #[tokio::test]
    async fn tcp_stop_releases_an_idle_upload_when_the_peer_resets_later() {
        let Relayed { mut download, peer, upload: _upload, task, session, control: _control, .. } =
            relayed(Probe::open(), pair(false).await, NO_RTT).await;
        assert_eq!(session.stop_download(8, 7), RelayPacket::Ok { id: 8 });
        assert_eq!(within(download.read(&mut [0])).await.unwrap(), 0);
        reset(peer);
        ends(task, PEER_RESET_CLOSE_LIMIT + WAIT).await;
        assert!(!session.watched());
    }

    #[tokio::test]
    async fn tcp_stop_interrupts_a_paced_download_but_the_upload_keeps_its_place() {
        let (policy, gate) = Probe::gated(false);
        let Relayed { mut upload, mut download, mut peer, task, session, control: _control, .. } =
            relayed(policy.clone(), pair(false).await, NO_RTT).await;
        peer.write_all(b"x").await.unwrap();
        testing::settled("download waiting for the policy", || policy.asked() == [0, 1]).await;
        assert_eq!(session.stop_download(8, 7), RelayPacket::Ok { id: 8 });
        assert_eq!(within(download.read(&mut [0])).await.unwrap(), 0);
        assert!(session.watched());
        upload.write_all(b"y").await.unwrap();
        upload.shutdown().await.unwrap();
        gate.send(true).unwrap();
        assert_eq!(within(peer.read_u8()).await.unwrap(), b'y');
        assert_eq!(within(peer.read(&mut [0])).await.unwrap(), 0);
        tokio::time::pause();
        ends(task, PEER_RESET_CLOSE_LIMIT + Duration::from_secs(1)).await;
        assert_eq!(policy.asked(), [1, 1]);
        assert!(!session.watched());
    }

    #[tokio::test]
    async fn tcp_stop_during_a_peer_reset_finishes_before_releasing_the_upload() {
        let Relayed { mut control, mut download, peer, upload: _upload, task, session, events } =
            relayed(Probe::open(), pair(false).await, NO_RTT).await;
        reset(peer);
        assert_eq!(within(control.replies.frames.recv()).await, Some(RelayFrame::PeerReset { socket: 7, bytes: 0 }));
        assert_eq!(session.stop_download(8, 7), RelayPacket::Ok { id: 8 });
        assert_eq!(within(download.read(&mut [0])).await.unwrap(), 0);
        control.end(false).await;
        ends(task, WAIT).await;
        assert_eq!(*events.lock().unwrap(), ["download finished", "download reset", "upload dropped"]);
    }

    #[tokio::test]
    async fn stopping_a_download_during_a_peer_reset_does_not_leave_an_idle_upload() {
        let Relayed { mut control, peer, upload: _upload, task, session, .. } =
            relayed(Probe::open(), pair(false).await, NO_RTT).await;
        reset(peer);
        assert_eq!(within(control.replies.frames.recv()).await, Some(RelayFrame::PeerReset { socket: 7, bytes: 0 }));
        tokio::time::pause();
        assert_eq!(session.stop_download(8, 7), RelayPacket::Ok { id: 8 });
        ends(task, PEER_RESET_CLOSE_LIMIT + Duration::from_secs(1)).await;
        assert!(!session.watched());
    }

    #[tokio::test]
    async fn a_peer_reset_ends_a_socket_even_when_the_client_leaves_its_upload_open_and_idle() {
        let Relayed { mut control, upload: _upload, peer, task, events, .. } =
            relayed(Probe::open(), pair(false).await, NO_RTT).await;
        let started = Instant::now();
        reset(peer);
        assert_eq!(first_event(&events).await, "download failed");
        ends(task, PEER_RESET_CLOSE_LIMIT + Duration::from_secs(2)).await;
        assert!(started.elapsed() >= PEER_RESET_GRACE + PEER_RESET_CLOSE_LIMIT);
        assert_eq!(*events.lock().unwrap(), ["download failed", "upload dropped"]);
        assert_eq!(control.replies.frames.try_recv(), Ok(RelayFrame::PeerReset { socket: 7, bytes: 0 }));
    }

    #[tokio::test]
    async fn a_peer_reset_ends_the_socket_itself_once_the_client_is_past_its_limit() {
        let Relayed { mut control, upload, download, peer, task, events, .. } =
            relayed(Probe::open(), pair(false).await, NO_RTT).await;
        let writer = reset_under_writes(peer, upload, download).await;
        assert_eq!(first_event(&events).await, "download failed");
        let failed = Instant::now();

        ends(task, PEER_RESET_CLOSE_LIMIT + Duration::from_secs(2)).await;
        let waited = failed.elapsed();
        assert!(waited >= PEER_RESET_CLOSE_LIMIT - Duration::from_millis(100), "it waited {waited:?} for the client");
        assert_eq!(*events.lock().unwrap(), ["download failed", "upload dropped"]);
        assert!(matches!(control.replies.frames.try_recv(), Ok(RelayFrame::PeerReset { socket: 7, .. })));
        assert!(control.replies.try_recv().is_err(), "an end the client did not ask for answers nothing");
        within(writer).await.unwrap();
    }

    // A half open client still writing to a peer that ended and then reset, as a client's write gets EPIPE at once.
    #[tokio::test]
    async fn a_peer_that_ended_before_a_write_met_its_reset_ends_the_socket_at_once() {
        let Relayed { mut control, upload, mut peer, task, events, .. } =
            relayed(Probe::open(), pair(false).await, NO_RTT).await;
        peer.shutdown().await.unwrap();
        assert_eq!(first_event(&events).await, "download finished");
        let writer = flood(upload, 64);
        sleep(Duration::from_millis(200)).await;
        reset(peer);

        ends(task, Duration::from_secs(2)).await;
        assert_eq!(*events.lock().unwrap(), ["download finished", "upload dropped"]);
        assert!(control.replies.try_recv().is_err(), "an end the client did not ask for answers nothing");
        within(writer).await.unwrap();
    }

    /// What a peer that resets under an upload sends ahead of its reset: more than the download's buffer takes, so the
    /// download waits on the client with the rest, and the reset, still to read.
    const ANSWER: usize = 72 * 1024;

    /// What the client writes before the relay drops its upload: more than the relay holds toward a peer that reads
    /// nothing, and far under PEER_RESET_DISCARD_BYTES.
    const FIRST: usize = UNREAD + 3 * 64 * 1024;

    /// Socket 7 once its peer sent ANSWER, which the client leaves unread, and reset while the client's upload waited
    /// on it, so that the relay's write failed and it reads and drops the upload. `flood` wrote FIRST of it so far, and
    /// writes on up to what `limit` holds.
    struct ResetUnderUpload {
        control: Control,
        download: DuplexStream,
        task: JoinHandle<Result<()>>,
        events: Events,
        wrote: Arc<AtomicUsize>,
        limit: watch::Sender<usize>,
        flood: JoinHandle<()>,
    }

    async fn reset_under_upload(rtt: Duration, window: Option<u32>) -> ResetUnderUpload {
        let Relayed { control, upload, download, mut peer, task, events, session } =
            relayed(Probe::open(), pair(true).await, rtt).await;
        session.set_window(8, 7, window);
        peer.write_all(&answer(ANSWER)).await.unwrap();
        until_sent(&peer).await;
        let (limit, allowed) = watch::channel(FIRST);
        let (wrote, flood) = counted_flood(upload, allowed);
        sleep(Duration::from_millis(200)).await;
        reset(peer);
        within(async {
            while wrote.load(Ordering::SeqCst) < FIRST {
                sleep(Duration::from_millis(1)).await;
            }
        })
        .await;
        ResetUnderUpload { control, download, task, events, wrote, limit, flood }
    }

    #[tokio::test]
    async fn a_peer_reset_under_an_upload_holds_it_past_the_limit_and_resets_a_download_the_client_leaves() {
        resets_a_download_the_client_leaves(None).await;
    }

    #[tokio::test]
    async fn a_peer_reset_under_an_upload_resets_a_download_that_waits_at_a_byte_too() {
        resets_a_download_the_client_leaves(Some(1000)).await;
    }

    async fn resets_a_download_the_client_leaves(window: Option<u32>) {
        // 250 ms and two round trips of 400 ms are more than the cap, so the wait is DRAIN_QUIET
        let ResetUnderUpload { mut control, mut download, task, events, wrote, limit, flood } =
            reset_under_upload(Duration::from_millis(400), window).await;
        // the paused clock from here measures the waits exactly
        tokio::time::pause();
        sleep(10 * DRAIN_QUIET).await;
        assert!(events.lock().unwrap().is_empty(), "the relay reset an upload under its limit");

        limit.send(64 * MIB).unwrap();
        sleep(DRAIN_QUIET - Duration::from_millis(1)).await;
        let taken = wrote.load(Ordering::SeqCst);
        let most = PEER_RESET_DISCARD_BYTES + FIRST + 64 * 1024;
        assert!((PEER_RESET_DISCARD_BYTES..most).contains(&taken), "the relay took {taken} bytes of the upload");
        assert!(events.lock().unwrap().is_empty(), "the stream was reset within the wait");
        sleep(Duration::from_millis(2)).await;
        assert_eq!(*events.lock().unwrap(), ["download failed"]);
        assert_eq!(wrote.load(Ordering::SeqCst), taken, "the relay read on past its limit");

        control.end(false).await;
        ends(task, WAIT).await;
        assert_eq!(*events.lock().unwrap(), ["download failed", "download reset", "upload dropped"]);
        within(flood).await.unwrap();
        let mut received = Vec::new();
        download.read_to_end(&mut received).await.unwrap();
        assert!(received.len() < ANSWER, "the whole answer reached a client that did not read");
    }

    #[tokio::test]
    async fn a_peer_reset_under_an_upload_gives_its_answer_to_a_client_that_takes_it_within_each_wait() {
        let rtt = Duration::from_millis(100);
        let wait = PEER_RESET_GRACE + 2 * rtt;
        let ResetUnderUpload { control: _control, mut download, task, events, wrote, limit, flood } =
            reset_under_upload(rtt, None).await;
        tokio::time::pause();
        let held = Instant::now();
        limit.send(64 * MIB).unwrap();
        // The client reads half the wait after the relay held the upload, then 4 KiB at a time, each three quarters of
        // the wait after the last, so that the download waits on its reads for more than one wait.
        sleep(wait / 2).await;
        assert!(wrote.load(Ordering::SeqCst) >= PEER_RESET_DISCARD_BYTES, "the relay did not hold the upload");
        let (mut received, mut piece) = (Vec::new(), vec![0; 4 * 1024]);
        while received.len() < ANSWER {
            let n = download.read(&mut piece).await.unwrap();
            assert!(n > 0, "the download ended after {} bytes", received.len());
            received.extend_from_slice(&piece[..n]);
            sleep(wait * 3 / 4).await;
        }
        assert!(received == answer(ANSWER), "the client got other bytes");
        assert!(held.elapsed() > 2 * wait);
        // the download met the peer's reset after the answer and failed after its own grace, and the socket ended
        // itself once the client did not close it
        ends(task, PEER_RESET_CLOSE_LIMIT + WAIT).await;
        assert_eq!(*events.lock().unwrap(), ["download failed", "upload dropped"]);
        within(flood).await.unwrap();
    }

    #[tokio::test]
    async fn a_peer_reset_under_an_upload_that_ends_under_the_limit_leaves_the_download_waiting() {
        let ResetUnderUpload { control: _control, mut download, events, limit, flood, .. } =
            reset_under_upload(Duration::from_millis(100), None).await;
        drop(limit);
        within(flood).await.unwrap();
        tokio::time::pause();
        sleep(10 * DRAIN_QUIET).await;
        assert!(events.lock().unwrap().is_empty(), "the relay cut a download whose upload ended under the limit");
        let mut received = vec![0; ANSWER];
        download.read_exact(&mut received).await.unwrap();
        assert!(received == answer(ANSWER), "the client got other bytes");
    }

    #[tokio::test]
    async fn the_relay_drops_no_more_of_an_unread_upload_than_its_limit() {
        // a first read short of a whole buffer, so that whole buffers after it would pass the limit
        let bytes = vec![1; 2 * PEER_RESET_DISCARD_BYTES];
        let mut upload = Some((&bytes[..64 * 1024 - 1]).chain(&bytes[..]));
        let mut dropped = 0;
        drop_unread(&mut upload, &mut dropped).await;
        assert_eq!(dropped, PEER_RESET_DISCARD_BYTES);
    }

    #[tokio::test]
    async fn a_reset_drops_what_is_in_flight_at_once() {
        let Relayed { mut control, upload, peer, task, events, session, .. } =
            relayed(Probe::open(), pair(true).await, NO_RTT).await;
        let writer = flood(upload, 64);
        sleep(Duration::from_millis(200)).await;

        control.end(true).await;
        ends(task, Duration::from_secs(2)).await;
        assert_eq!(*events.lock().unwrap(), ["download reset", "upload dropped"]);
        let end = within(count_until_end(peer)).await;
        assert_eq!(end.expect_err("the peer saw a clean end").kind(), ErrorKind::ConnectionReset);
        assert_eq!(session.relay.metrics.get(Counter::TcpResets), 1);
        within(writer).await.unwrap();
    }

    #[tokio::test]
    async fn a_download_stopped_long_before_the_upload_ends_does_not_start_another_wait() {
        let Relayed { mut upload, download, mut peer, task, events, control: _control, .. } =
            relayed(Probe::open(), pair(false).await, NO_RTT).await;
        drop(download);
        peer.write_all(b"answer").await.unwrap();
        assert_eq!(first_event(&events).await, "download stopped");
        tokio::time::pause();
        sleep(PEER_RESET_CLOSE_LIMIT + Duration::from_millis(10)).await;
        upload.write_all(b"tail").await.unwrap();
        upload.shutdown().await.unwrap();
        ends(task, Duration::from_secs(1)).await;
        tokio::time::resume();
        let mut tail = [0; 4];
        within(peer.read_exact(&mut tail)).await.unwrap();
        assert_eq!(&tail, b"tail");
    }

    #[tokio::test]
    async fn a_download_stopped_after_a_half_close_still_honours_the_clients_reset() {
        let Relayed { mut control, mut upload, download, mut peer, task, session, events } =
            relayed(Probe::open(), pair(false).await, NO_RTT).await;
        upload.shutdown().await.unwrap();
        assert_eq!(within(peer.read(&mut [0; 1])).await.unwrap(), 0);
        // STOP_SENDING can reach a blocked write ahead of TcpReset on the control stream.
        drop(download);
        peer.write_all(b"last").await.unwrap();
        assert_eq!(first_event(&events).await, "download stopped");
        control.end(true).await;
        ends(task, WAIT).await;
        assert_eq!(session.relay.metrics.get(Counter::TcpResets), 1);
        #[cfg(target_os = "linux")]
        expect_peer_reset(&peer).await;
    }

    #[cfg(target_os = "linux")]
    async fn expect_peer_reset(peer: &TcpStream) {
        within(async {
            loop {
                if let Some(error) = SockRef::from(peer).take_error().unwrap() {
                    assert!(matches!(error.kind(), ErrorKind::ConnectionReset | ErrorKind::BrokenPipe), "{error}");
                    break;
                }
                sleep(Duration::from_millis(2)).await;
            }
        })
        .await;
    }

    #[tokio::test]
    async fn a_reset_reaches_the_peer_with_no_finish_ahead_of_it() {
        let Relayed { mut control, upload: _upload, mut peer, task, session, .. } =
            relayed(Probe::open(), pair(false).await, NO_RTT).await;
        control.end(true).await;
        assert!(!session.watched(), "the client was told before the socket's place was free");
        ends(task, WAIT).await;
        let read = within(peer.read(&mut [0; 1024])).await;
        assert_eq!(read.expect_err("the peer saw a clean end before the reset").kind(), ErrorKind::ConnectionReset);
    }

    // Linux getpeername fails with ENOTCONN once a peer's reset closed the socket. No stream is opened for such a
    // connection, which the transport here would refuse with another error.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[tokio::test]
    async fn a_connection_its_peer_reset_already_is_not_announced_and_gets_no_stream() {
        let (mut connection, peer) = pair(false).await;
        reset(peer);
        let read = within(connection.read(&mut [0; 16])).await;
        assert_eq!(read.unwrap_err().kind(), ErrorKind::ConnectionReset);

        let (session, mut replies) = handle(Distant(NO_RTT), Probe::open(), Config::default());
        let ended = within(accepted(session.clone(), 7, 99, connection, mpsc::channel(1).1)).await;
        let failure = ended.unwrap_err().downcast::<std::io::Error>().expect("the address was asked for first");
        assert_eq!(Refusal::from_io(&failure).code, ErrorCode::CONNECTION_RESET);
        assert!(replies.try_recv().is_err(), "the connection was announced");
    }

    #[tokio::test]
    async fn a_name_that_resolves_to_the_own_address_reaches_a_public_port_and_nothing_else_there() {
        // The own address is 127.0.0.1, which the test's resolver answers, and a listener of the test stands in for the
        // host's map on the public port. The policy reaches public addresses only: the own address is never asked.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let only = port..=port;
        let mut forwarder = testing::TestForwarder::new(1400, 1);
        (forwarder.first_port, forwarder.ports) = (port, 1);
        let forwarder: Arc<dyn crate::tunnel::Forwarder> = Arc::new(forwarder);
        for (label, other, forwarder) in [
            ("other_public_ports", vec![only.clone()], None),
            ("the forwarder's public ports", Vec::new(), Some(forwarder)),
            ("neither", Vec::new(), None),
        ] {
            let config = Config {
                own_addresses: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
                other_public_ports: other,
                forwarder,
                dns: Some(Dns::Https(resolver().await)),
                ..Config::default()
            };
            let (transport, _client) = testing::session(CLIENT);
            let (session, mut replies) = handle(transport, Basic::default().admit(CLIENT).unwrap(), config);
            let name = ClientPacket::TcpConnectName { id: 1, port, query: query(1) };
            let (reply, _task, _requests) = start(&session, &mut replies, 1, name).await;
            let dialed = timeout(Duration::from_millis(300), listener.accept()).await.is_ok();
            if label == "neither" {
                assert_eq!(code(&reply), (1, ErrorCode::REFUSED));
                assert!(!dialed);
            } else {
                let target = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
                assert!(matches!(reply, RelayPacket::Socket { id: 1, remote: Some(remote), .. } if remote == target));
                assert!(dialed, "{label}");
                // a port of the own address that is not public is not dialed
                let other = ClientPacket::TcpConnectName { id: 2, port: port.wrapping_add(1), query: query(1) };
                let (reply, ..) = start(&session, &mut replies, 2, other).await;
                assert_eq!(code(&reply), (2, ErrorCode::REFUSED), "{label}");
            }
        }
    }

    #[tokio::test]
    async fn a_connect_to_the_own_address_in_any_spelling_on_a_public_port_dials_its_ipv4_spelling() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let only = port..=port;
        let config = Config {
            own_addresses: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
            other_public_ports: vec![only],
            ..Config::default()
        };
        let (transport, _client) = testing::session(CLIENT);
        let (session, mut replies) = handle(transport, Basic::default().admit(CLIENT).unwrap(), config);
        // the address itself, then mapped, compatible, translated, NAT64 and 6to4
        let spellings = [
            "127.0.0.1", "::ffff:127.0.0.1", "::127.0.0.1",
            "::ffff:0:127.0.0.1", "64:ff9b::127.0.0.1", "2002:7f00:1::1",
        ];
        for (at, spelled) in spellings.into_iter().enumerate() {
            let id = at as u32 + 1;
            let connect = ClientPacket::TcpConnect { id, remote: SocketAddr::new(spelled.parse().unwrap(), port) };
            let (reply, _task, _requests) = start(&session, &mut replies, id, connect).await;
            let (_, from) = within(listener.accept()).await.unwrap();
            assert!(matches!(reply, RelayPacket::Socket { .. }), "{spelled}: {reply:?}");
            assert!(from.ip().is_ipv4(), "{spelled}: dialed in its IPv4 spelling");
        }
    }
}
