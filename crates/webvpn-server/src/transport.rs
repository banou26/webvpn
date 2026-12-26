//! What the session and socket code asks of a carrier, so it runs unchanged over WebTransport (one QUIC stream for
//! each socket) and over the WebSocket mux (one connection carrying the same streams).

use std::future::Future;
use std::net::IpAddr;
use std::time::Duration;

use anyhow::{Context, Result};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::time::Instant;

use crate::metrics::{Counter, Metrics};
use crate::policy::Session;
use crate::session::SessionHandle;

/// Covers opening a socket's stream and writing its 4-byte socket id. Either can wait without end on stream credit
/// the client does not give. It also bounds the wait for the socket id that starts a stream the client opens.
pub(crate) const SOCKET_STREAM_SETUP_TIMEOUT: Duration = Duration::from_secs(5);

/// How long the WebTransport carrier waits, past four of the session's round trips, for the client to give the session
/// room for one more socket stream, which a browser does once one of the session's streams closed (Chromium 156 lets a
/// session hold 100). A connect is then answered `NO_STREAM`, an accepted connection is dropped, and a UDP socket sends
/// datagrams. After a page closed another socket, room came back once the relay's first drain wait (100 ms and two
/// round trips) and about two round trips more had passed: 51 to 99 ms at a 0 ms round trip, 290 to 360 ms at 60 ms,
/// 370 to 525 ms at 100 ms and 530 to 735 ms at 150 ms. So 250 ms alone would refuse a page that closes one socket and
/// opens the next at 60 ms, and 500 ms alone refused all 10 such sockets at 150 ms; with the four round trips, all 10
/// opened at 60, 100, 150 and 300 ms. At the ceiling on a fast link, 38 of 70 opens that waited had room within 500
/// ms, 30 within 250 ms and 47 within 1 s, the rest up to 5 s later (Chromium 156, measured 2026-12-06).
pub(crate) const STREAM_WAIT: Duration = Duration::from_millis(500);

/// What a carrier's open of a socket's stream fails with when the client gave the session no room for one more
/// stream in time.
#[derive(Debug)]
pub(crate) struct NoRoom;

impl std::fmt::Display for NoRoom {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the client gave the session no room for one more stream in time")
    }
}

impl std::error::Error for NoRoom {}

/// How the client's side ended a session, as its carrier tells it: see [`Transport::ended`]. A later release may tell
/// more, so a match over it has a wildcard arm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Ended {
    /// The client closed the session, or its connection with no error.
    Closed,
    /// The connection was lost with no close: it timed out or was reset.
    Lost,
    /// The client's side closed the connection with an error, as a browser does when it takes what the relay sent for
    /// a breach of its protocol.
    Failed,
}

/// The windows of a carrier's flow control for a client's upload, in bytes, as
/// [`Transport::upload_windows`] gives them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UploadWindows {
    /// What every connection may send across its streams past what the relay read until its session is admitted: what
    /// the endpoint grants at the handshake, which the relay raises to `stream` at admission.
    pub small: u64,
    /// What a client may send on one stream past what the relay read of it, and how much of a session's window is
    /// outside the relay's budget.
    pub stream: u64,
    /// The most a session's window grows to.
    pub most: u64,
}

/// What a carrier's connection received from its client since it opened, as [`Transport::upload_received`] gives it.
/// Each count only grows. A later release may count more, so a carrier makes it with [`new`](Self::new):
///
/// ```
/// let received = webvpn_server::UploadReceived::new(3, 4278, 3);
/// assert_eq!((received.datagrams, received.bytes, received.stream_frames), (3, 4278, 3));
/// ```
///
/// A struct literal does not compile outside this crate:
///
/// ```compile_fail,E0639
/// let received = webvpn_server::UploadReceived { datagrams: 3, bytes: 4278, stream_frames: 3 };
/// ```
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct UploadReceived {
    /// The datagrams the connection received, of every kind.
    pub datagrams: u64,
    /// The bytes of those datagrams, headers and all.
    pub bytes: u64,
    /// The frames among them that carried stream data, QUIC's STREAM frames, however many bytes each carried.
    pub stream_frames: u64,
}

impl UploadReceived {
    /// The counts a carrier read off its connection, in the order of the fields.
    pub fn new(datagrams: u64, bytes: u64, stream_frames: u64) -> Self {
        Self { datagrams, bytes, stream_frames }
    }
}

/// The relay's side of a stream it opened for a socket.
pub trait SendHalf: AsyncWrite + Unpin + Send + 'static {
    /// Ends the stream at once with `webvpn_proto::reset::PEER_RESET`, dropping what is unsent, for a socket whose
    /// peer reset its connection. Finishing the stream instead would tell the client the peer closed in order.
    fn fail(&mut self) {}

    /// Ends the stream for a socket the client closed, dropping what is unsent, and a socket's stream the relay gave up
    /// before it wrote the whole socket id. The default does nothing, which leaves the stream to finish when it is
    /// dropped.
    ///
    /// Over WebTransport this must be a reset with `webvpn_proto::reset::CLOSED` and not that finish. Firefox (151 and 158
    /// measured, bug 1986138) forgets a stream on the STOP_SENDING that dropping its receive side sends, and quinn
    /// writes that frame ahead of the finish, so the finish is never read, the stream is kept, and its credit never
    /// returns: a session stopped opening streams after about 100 such closes. A reset ends the client's receive
    /// side without a read.
    fn abandon(&mut self) {}

    /// Ends the download of a TCP or UDP socket a client with `SOCKET_END` closed. The client reads to the end, so
    /// a carrier may finish in order. Wait for delivery before the relay drops the upload. The relay calls
    /// [`abandon`](Self::abandon) if the wait times out. The default keeps the usual close.
    fn finish_close(&mut self, _rtt: Duration) -> impl Future<Output = ()> + Send {
        self.abandon();
        std::future::ready(())
    }

    /// Resolves once the client read what was written on the stream, as far as the carrier can tell. The relay calls it
    /// on the control stream after its `Bye`, within a bound, and closes the session once it resolved, so a carrier
    /// whose close can overtake what was written waits here. The default resolves at once, which suits a carrier whose
    /// close goes out behind what the control stream wrote.
    fn deliver(&mut self) -> impl Future<Output = ()> + Send {
        std::future::ready(())
    }

    /// Resolves once the carrier reset the stream itself, both ways, and dropped what it held of the client's upload,
    /// as a carrier does to the stream [`Transport::reset_largest_holder`] resets. It must resolve before a read of the
    /// stream's receive side ends or fails for that reset. The relay then resets the socket's peer at once, wherever
    /// the socket's task waits, so that the peer never reads an upload the carrier cut for a whole one. The default
    /// never resolves, for a carrier that resets no stream on its own.
    fn carrier_reset(&self) -> impl Future<Output = ()> + Send + use<Self> {
        std::future::pending()
    }
}

/// One client's session on a carrier.
///
/// The relay opens every stream. A client writes only on its side of a stream the relay opened, and in datagrams.
/// The one kind of stream a client opens is the one [`accept_uni`](Transport::accept_uni) returns, and the relay stops
/// any other with [`refuse_stream`](Transport::refuse_stream).
pub trait Transport: Send + Sync + 'static {
    type Send: SendHalf;
    /// A stream the relay reads a UDP socket's packets from, which is the one [`open_udp_bi`](Transport::open_udp_bi)
    /// gives or [`accept_uni`](Transport::accept_uni) returns, should return `Pending` from a read only when nothing is
    /// left to read, as a QUIC stream does: its reader yields to the socket's sender for 25 ms at most between two such
    /// reads, so a stream that also returns `Pending` for tokio's cooperative budget lets a slower sender hold that
    /// reader back for longer.
    type Recv: AsyncRead + Unpin + Send + 'static;

    /// The client's address as the carrier saw it, which the policy is asked about.
    fn remote_ip(&self) -> IpAddr;

    /// The smoothed round trip time, or zero where the carrier measures none.
    fn rtt(&self) -> Duration {
        Duration::ZERO
    }

    /// Closes the session with a `webvpn_proto::close` code and a reason for a person, and resolves once the carrier
    /// holds the close and will send it before its connection ends. A carrier that drops its connection sooner loses
    /// both, and a client then reads the end of its streams as its peers closing. The relay says `Bye` with the same
    /// code and reason on the control stream first, whenever it has one, and waits for [`SendHalf::deliver`].
    ///
    /// Each carrier documents how far its close reaches. The WebTransport carrier's default close is a QUIC
    /// connection close, whose code and reason a native client reads and a browser does not; its `close-capsule`
    /// feature sends the close a browser reads, a CLOSE_WEBTRANSPORT_SESSION capsule.
    fn close(&self, code: u32, reason: &str) -> impl Future<Output = ()> + Send;

    /// Sends one UDP packet outside any stream. Used for a UDP socket whose stream could not be opened.
    fn send_datagram(&self, data: Vec<u8>) -> Result<()>;

    /// The control stream. Called exactly once, and before any other stream is opened, so the client sees it first.
    fn control_stream(&self) -> impl Future<Output = Result<(Self::Send, Self::Recv)>> + Send;

    /// A stream for one TCP socket.
    fn open_bi(&self) -> impl Future<Output = Result<(Self::Send, Self::Recv)>> + Send;

    /// A stream that carries a UDP socket's packets toward the client only.
    fn open_uni(&self) -> impl Future<Output = Result<Self::Send>> + Send;

    /// A stream that carries a UDP socket's packets both ways. WebTransport only.
    fn open_udp_bi(&self) -> impl Future<Output = Result<(Self::Send, Self::Recv)>> + Send;

    /// A stream for one IP tunnel. The default opens it as a TCP socket's stream, which suits a carrier whose streams
    /// carry no type, as WebTransport's do.
    fn open_ip_bi(&self) -> impl Future<Output = Result<(Self::Send, Self::Recv)>> + Send {
        self.open_bi()
    }

    fn recv_datagram(&self) -> impl Future<Output = Result<Vec<u8>>> + Send;

    /// The stream a client opens for a UDP socket whose own stream did not reach it. Never resolves on a carrier
    /// whose clients open no streams. The relay drops a stream it does not read, which must stop it.
    fn accept_uni(&self) -> impl Future<Output = Result<Self::Recv>> + Send;

    /// Waits for a stream the client opened of a kind the protocol does not have, a bidirectional one, and stops it
    /// at once both ways, so that what the client sends on it holds none of the session's flow credit. Fails once the
    /// connection ended. The default never resolves, for a carrier whose clients cannot open such a stream.
    fn refuse_stream(&self) -> impl Future<Output = Result<()>> + Send {
        std::future::pending()
    }

    /// The windows of the carrier's flow control for the client's upload, for a carrier that lets its client send what
    /// it was granted however long the relay leaves it unread, and never takes credit back, as QUIC does. The relay
    /// then sizes each session's window itself with [`set_upload_window`](Transport::set_upload_window), to `stream` at
    /// admission and past that as its uploads need, and counts what it reserved above `stream` toward
    /// [`Config::max_held_upload_bytes`](crate::Config::max_held_upload_bytes). The default, `None`, is a carrier that
    /// holds no more than [`held_upload`](Transport::held_upload) says.
    fn upload_windows(&self) -> Option<UploadWindows> {
        None
    }

    /// Sets the session's window, what its client may send across all its streams past what the relay read, to
    /// `bytes`, from the `small` to the `most` of [`upload_windows`](Transport::upload_windows). A larger window is
    /// granted at once. A smaller one takes effect only as the relay reads, as quinn's `set_receive_window` does: what
    /// the client was granted stays granted. The default does nothing.
    fn set_upload_window(&self, bytes: u64) {
        let _ = bytes;
    }

    /// What the connection received from the client so far, for a carrier with
    /// [`upload_windows`](Transport::upload_windows). From it the relay takes an upper bound of the stream data the
    /// client sent, for a client that keeps to QUIC: a datagram carries at least 26 bytes besides its frames, and a
    /// STREAM frame at most 1472 bytes of data, the largest datagram the endpoint of
    /// `webtransport::server_config` takes. It then lowers the session's window as what its streams hold drains, so
    /// that the relay's reads pay the lowering back. The bound on held upload never rests on it: a report too low
    /// lowers only this session's own window, and one too high gives back less. The default, `None`, keeps the window
    /// the session's backlogged sockets were granted until they were no longer backlogged for about a second.
    fn upload_received(&self) -> Option<UploadReceived> {
        None
    }

    /// Runs `write`, one on a stream toward the client of an admitted session. With `ahead` it has room of its own in
    /// what the carrier holds of the session's downloads, which keep that full on a slow path. The relay writes so what
    /// must not wait behind them: with 0 bytes what it says itself, its answers on the control stream and a socket's
    /// stream as it opens, and with their number the first 64 KiB a TCP socket's peer sends in a second, and UDP
    /// packets and an IP tunnel's when no more wait. The carrier bounds those bytes, so that a session of many busy
    /// sockets holds back neither the relay's own words nor its downloads. `write` must not itself run another with
    /// this. The default runs `write` as it is, for a carrier whose downloads leave room to the other streams.
    fn write<F: Future + Send>(&self, ahead: Option<usize>, write: F) -> impl Future<Output = F::Output> + Send {
        let _ = ahead;
        write
    }

    /// Fits what the carrier holds of the session's downloads to what its path carries now. The relay calls it about
    /// every 300 ms while the session holds a socket. The default does nothing, for a carrier whose hold is fixed.
    fn follow_path(&self) {}

    /// What the carrier holds of the client's upload that the relay has not read, in bytes, which the relay counts
    /// toward [`Config::max_held_upload_bytes`](crate::Config::max_held_upload_bytes). The default counts nothing, for
    /// a carrier that holds no upload of its own or sizes it by [`upload_windows`](Transport::upload_windows).
    fn held_upload(&self) -> u64 {
        0
    }

    /// Resolves once what [`held_upload`](Transport::held_upload) counts rose from nothing, also when it rose before
    /// the call and after the last time this resolved. The relay waits on it while the session holds no socket, so that
    /// what a client leaves unread outside its sockets, as requests on the control stream, still counts. The default
    /// never resolves, for a carrier whose `held_upload` counts nothing.
    fn held_upload_rose(&self) -> impl Future<Output = ()> + Send {
        std::future::pending()
    }

    /// Resets the stream that holds the most of the client's upload the relay has not read, as the carrier's own bound
    /// on a session does, for a session over its share of
    /// [`Config::max_held_upload_bytes`](crate::Config::max_held_upload_bytes), and says whether one held anything.
    /// The stream's send half then resolves [`SendHalf::carrier_reset`]. `None`, the default, is a carrier that cannot
    /// tell what each stream holds: the relay then resets the socket whose stream has been backlogged the longest.
    fn reset_largest_holder(&self) -> Option<bool> {
        None
    }

    /// How the client's side ended the session, which the relay asks once the client's control stream, its datagrams
    /// or its connection ended, before it closes the session, and counts in the relay's metrics. The default, for a
    /// carrier that cannot tell, is [`Ended::Closed`].
    fn ended(&self) -> Ended {
        Ended::Closed
    }
}

fn stream_setup_deadline(session_setup: Option<Instant>) -> Instant {
    let own = Instant::now() + SOCKET_STREAM_SETUP_TIMEOUT;
    session_setup.map_or(own, |deadline| deadline.min(own))
}

/// Opens a socket's stream with `opening` and writes the socket's 4-byte id on it, both by the stream's deadline. A
/// stream left before its whole id is written, at the deadline or when this future is dropped, as when its socket's
/// task is aborted, is abandoned rather than finished, since a browser may take a stream that ends there for a broken
/// one: Firefox 157 closed the whole connection on a stream that ended right after its WebTransport header, and kept it
/// when such a stream was reset (measured 2026-12-06). A stream given up is counted by its stage: [`NoRoom`] from the
/// carrier, or the deadline.
pub(crate) async fn with_prefix<S: SendHalf, R>(
    metrics: &Metrics,
    opening: impl Future<Output = Result<(S, R)>>,
    socket: u32,
    session_setup: Option<Instant>,
    what: &'static str,
) -> Result<(S, R)> {
    let deadline = stream_setup_deadline(session_setup);
    let opened = tokio::time::timeout_at(deadline, opening).await.inspect_err(|_| {
        metrics.count(Counter::StreamsGivenUpLate);
    });
    let (mut send, recv) = opened.context(what)?.inspect_err(|failure| {
        if failure.is::<NoRoom>() {
            metrics.count(Counter::StreamsGivenUpNoRoom);
        }
    })?;
    let unwritten = Unwritten(&mut send);
    let written = tokio::time::timeout_at(deadline, unwritten.0.write_all(&socket.to_be_bytes())).await;
    written.inspect_err(|_| metrics.count(Counter::StreamsGivenUpLate)).context(what)??;
    std::mem::forget(unwritten);
    Ok((send, recv))
}

/// A socket's stream whose id is not all written yet, which it abandons when dropped. Forgotten once the id is written.
struct Unwritten<'a, S: SendHalf>(&'a mut S);

impl<S: SendHalf> Drop for Unwritten<'_, S> {
    fn drop(&mut self) {
        self.0.abandon();
    }
}

pub(crate) async fn open_bi_with_prefix<T: Transport, S: Session>(
    session: &SessionHandle<T, S>,
    socket: u32,
    deadline: Option<Instant>,
) -> Result<(T::Send, T::Recv)> {
    let what = "the socket's stream was not open in time";
    let opening = with_prefix(&session.relay.metrics, session.transport.open_bi(), socket, deadline, what);
    session.transport.write(Some(0), opening).await
}

pub(crate) async fn open_udp_bi_with_prefix<T: Transport, S: Session>(
    session: &SessionHandle<T, S>,
    socket: u32,
) -> Result<(T::Send, T::Recv)> {
    let what = "the UDP socket's stream was not open in time";
    let opening = with_prefix(&session.relay.metrics, session.transport.open_udp_bi(), socket, None, what);
    session.transport.write(Some(0), opening).await
}

pub(crate) async fn open_ip_bi_with_prefix<T: Transport, S: Session>(
    session: &SessionHandle<T, S>,
    socket: u32,
) -> Result<(T::Send, T::Recv)> {
    let what = "the tunnel's stream was not open in time";
    let opening = with_prefix(&session.relay.metrics, session.transport.open_ip_bi(), socket, None, what);
    session.transport.write(Some(0), opening).await
}

pub(crate) async fn open_uni_with_prefix<T: Transport, S: Session>(
    session: &SessionHandle<T, S>,
    socket: u32,
) -> Result<T::Send> {
    let opening = async { Ok((session.transport.open_uni().await?, ())) };
    let what = "the UDP socket's stream was not open in time";
    let opening = with_prefix(&session.relay.metrics, opening, socket, None, what);
    let (send, ()) = session.transport.write(Some(0), opening).await?;
    Ok(send)
}

#[cfg(test)]
mod tests {
    use std::pin::Pin;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::task::{Context, Poll};

    use super::*;

    /// A send half that takes one byte and then waits without end, and notes whether it was abandoned.
    struct OneByte(bool, Arc<AtomicBool>);

    impl AsyncWrite for OneByte {
        fn poll_write(mut self: Pin<&mut Self>, _: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
            match std::mem::replace(&mut self.0, true) {
                false => Poll::Ready(Ok(buf.len().min(1))),
                true => Poll::Pending,
            }
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl SendHalf for OneByte {
        fn abandon(&mut self) {
            self.1.store(true, Ordering::Relaxed);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_stream_given_up_before_its_whole_socket_id_is_written_is_abandoned() {
        let abandoned = Arc::new(AtomicBool::new(false));
        let opening = async { Ok((OneByte(false, abandoned.clone()), ())) };
        let (metrics, started) = (Metrics::default(), Instant::now());
        assert!(with_prefix(&metrics, opening, 7, None, "the stream").await.is_err());
        assert_eq!(started.elapsed(), SOCKET_STREAM_SETUP_TIMEOUT);
        assert!(abandoned.load(Ordering::Relaxed), "the stream was dropped, which finishes it");
        let given_up = [Counter::StreamsGivenUpNoRoom, Counter::StreamsGivenUpLate].map(|stage| metrics.get(stage));
        assert_eq!(given_up, [0, 1]);
    }
}
