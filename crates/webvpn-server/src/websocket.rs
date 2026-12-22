//! The WebSocket carrier: a listener whose clients carry their session over the WebSocket mux.
//!
//! The TLS settings [`Options::tls`] takes are of [`rustls`], at the version this crate builds with, which is
//! re-exported here so a program needs no dependency of its own on it.

use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};

use anyhow::{anyhow, bail, Context, Result};
use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
pub use tokio_rustls::rustls;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::server::TlsStream;
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::WebSocketStream;
use tokio_util::either::Either;
use tracing::{debug, warn};

use crate::policy::{Policy, Proto};
use crate::relay::Relay;
use crate::session::{Setup, UdpCarrier};
use crate::{tls, ws};

/// The most the listener reads of a request head, from the request line to the blank line that ends it.
const MAX_REQUEST_HEAD_BYTES: usize = 8 * 1024;
/// The bound on what a connection holds unsent in its kernel send buffer (`TCP_NOTSENT_LOWAT`). Linux otherwise lets a
/// fast download queue megabytes there, ahead of every frame that follows, a control frame or another stream's
/// included. Bounded, the rest waits in the mux, where the streams take turns. Linux checks the bound only as it
/// starts a new send buffer, which it then fills, up to about 64 KiB with segmentation offload: up to about 190 KiB
/// was seen unsent with it at 128 KiB.
#[cfg(any(target_os = "linux", target_os = "android"))]
const UNSENT_BOUND_BYTES: libc::c_int = 128 * 1024;
/// The receive window a connection may open to from its start, twice a stream's window toward the relay. Linux
/// otherwise starts a connection's window at about 64 KiB and opens it only as it measures the reads: an upload held
/// by a stream's window toward the relay was seen held at 64 to 100 KiB for up to more than 3 s, and on a link with a
/// 20 ms round trip and no loss it ran under 100 Mbit/s in 6 of 27 runs, and in none of the 27 beside them with this.
/// In return, a connection's receive buffer is large from its start, where it otherwise grows as it is used: the
/// kernel sizes it for this window by its default ratio of payload to memory, which gives twice this on most kernels
/// and more on one whose default ratio is lower.
#[cfg(any(target_os = "linux", target_os = "android"))]
const RECEIVE_START_BYTES: libc::c_int = 2 * 1024 * 1024;

/// Answers a request that is not a WebSocket upgrade. It is given the request's method and its path without the
/// query, and returns the JSON body of a `200` answer, or `None` for a `404`. It is called on the async runtime, so
/// it must answer at once and never block.
pub type Handler = Arc<dyn Fn(&str, &str) -> Option<String> + Send + Sync>;

/// How [`serve`] takes its connections. `Options::default()` serves plain `ws://` and answers every request that is
/// not an upgrade with a `404`.
#[derive(Clone, Default)]
pub struct Options {
    /// The TLS settings, for `wss://`. A connection takes the value the receiver holds when it is accepted, so a new
    /// value (a renewed certificate, say) applies to the connections accepted after it and leaves open ones as they
    /// are. Make it with [`server_config`]. The listener speaks HTTP/1.1 only: the ALPN protocols of a config made
    /// otherwise must be empty or `http/1.1`.
    ///
    /// `None` serves plain `ws://`, for tests and for a relay behind something that ends TLS for it.
    pub tls: Option<watch::Receiver<Arc<ServerConfig>>>,
    /// Answers the requests that are not a WebSocket upgrade. A body is sent as JSON that any origin may read
    /// (`access-control-allow-origin: *`) and nothing may cache (`cache-control: no-store`), to anyone who asks, so
    /// it should carry counts only. Such a request takes the same TCP and TLS path as a session, so a client that
    /// times one, a load probe for example, measures the round trip its session would have.
    ///
    /// `None` answers every such request with a `404`.
    pub http: Option<Handler>,
}

/// The TLS settings for [`Options::tls`], with `chain` as the listener's certificate, its own first, and `key` as the
/// private key of that one. They take TLS 1.2 and 1.3.
///
/// A client that offers X25519MLKEM768 gets that key exchange, at no round trip more when it sent a key for it, as
/// Chrome, Firefox and Safari 26 do: what is recorded of its session does not open to a quantum computer later. Any
/// other gets X25519 or P-256. Settings made with rustls's own builder do not offer X25519MLKEM768, which its *ring*
/// provider does not have: a program that needs the builder, to ask for a client's certificate say, gives it this
/// config's `crypto_provider()`, which is for a server only.
///
/// An error says that the key is not the certificate's, or that one of them cannot be used.
pub fn server_config(
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<ServerConfig, rustls::Error> {
    tls::server_config(chain, key, rustls::ALL_VERSIONS, b"http/1.1")
}

type Upgraded = WebSocketStream<Prefixed<Either<TlsStream<TcpStream>, TcpStream>>>;

/// Accepts clients on `listener` and serves each one's session on `relay` over the WebSocket mux, until
/// [`Relay::stop`] is called. Then it returns and drops the listener, so a client connecting later reaches whatever
/// else listens on the port, or is refused and tries another relay. Sessions open by then are left to the stop.
///
/// Each connection runs as a task of its own, and:
/// - is dropped when it is accepted once the relay is stopping, and closed with `RESTARTING` once upgraded when the
///   stop comes during its setup;
/// - starts, on Linux from 4.18 and on Android, with a receive buffer for a 2 MiB window: `serve` raises the receive
///   buffer of the listener it is given, which each connection whose handshake completes after that takes, unless the
///   listener has a receive buffer size of its own (`SO_RCVBUF`), which its connections keep. On a kernel without the
///   upstream commit 21b29e74ffe5 (it is in 6.18 and was taken into some stable series), this also keeps each
///   connection's receive window at most 4 MiB for its life;
/// - has what waits unsent bounded near 128 KiB (`TCP_NOTSENT_LOWAT`), on Linux and Android;
/// - takes a place among the sessions setting up as it is accepted, before anything is read from it, and is dropped
///   when [`Config::max_pending_sessions`](crate::Config::max_pending_sessions) are setting up already, or a quarter of
///   that from its address, for the client to try again later. Behind something that ends TLS for the relay and dials
///   it from another address than a loopback one, every client comes from that address, and they share its part;
/// - has [`Config::setup_timeout`](crate::Config::setup_timeout) from its accept for the TLS handshake, the request
///   head, the WebSocket upgrade and the session's hello exchange, and is dropped past it, or closed with
///   `PROTOCOL_ERROR` once upgraded;
/// - is dropped when its request head is longer than 8 KiB;
/// - is pinged every 15 seconds, and ends as one whose network is gone when no whole message came for 90 seconds, not
///   even an answer to a ping;
/// - is closed on a WebSocket frame or message from the client longer than 256 KiB and 5 bytes;
/// - is answered by [`Options::http`] when it is not a WebSocket upgrade.
///
/// The relay asks its policy about the session after the upgrade, so a refusal reaches the client as a `Bye` with
/// `SESSION_LIMIT` and the policy's message, then a WebSocket close with code 4003 (4000 plus `SESSION_LIMIT`) and the
/// same message. Nothing it logs names a client.
///
/// While it runs, the relay refuses a client's listener on the listener's port, at any address, with
/// `ADDRESS_IN_USE`, so that no client takes the connections meant for the relay.
pub async fn serve<P: Policy>(relay: Relay<P>, listener: TcpListener, options: Options) {
    let _port = listener.local_addr().ok().map(|local| relay.hold_for_carrier(Proto::Tcp, local.port()));
    #[cfg(any(target_os = "linux", target_os = "android"))]
    raise_receive_buffer(&listener);
    loop {
        // The accept goes first: a connection the listener holds when the stop comes is taken and dropped below,
        // the same way every time.
        let accepted = tokio::select! {
            biased;
            accepted = listener.accept() => accepted,
            () = relay.stopped() => return,
        };
        let (tcp, peer) = match accepted {
            Ok(accepted) => accepted,
            Err(error) => {
                warn!("the WebSocket listener could not accept a connection: {error}");
                continue;
            }
        };
        if relay.stopping() {
            return;
        }
        // A mux frame is written whole and sent at once. Held back until the client acknowledges the frame before it,
        // a small one costs its request another round trip.
        let _ = tcp.set_nodelay(true);
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            bound_unsent(&tcp);
            reset_receive_mark(&tcp);
        }
        // Turned away before a task or a buffer is spent on it; the client's retry recovers.
        let Some(setup) = relay.pending(peer.ip()) else {
            continue;
        };
        let tls = options.tls.as_ref().map(|tls| tls.borrow().clone());
        tokio::spawn(connection(relay.clone(), tcp, peer.ip(), tls, options.http.clone(), setup));
    }
}

/// Raises the receive buffer of the listener, which each connection it accepts takes, to hold
/// [`RECEIVE_START_BYTES`]. From Linux 4.18, before which nothing is raised, the kernel raises a socket's receive
/// buffer, and the window it may give, to hold the mark `SO_RCVLOWAT` asks for, at most half of the last value of
/// `net.ipv4.tcp_rmem`, and keeps it when the mark goes back to 1. Unlike `SO_RCVBUF`, this leaves the kernel's own
/// growth of the buffer on and is not held by `net.core.rmem_max`. A failure is ignored: the connections then start as
/// the system's settings make them.
///
/// It is raised on the listener and not on each connection: on a connection the kernel sizes the buffer by the memory
/// its last segment took for each byte, so a client could choose a buffer many times larger with a short or
/// fragmented first segment. A listener has received nothing, so its buffer is sized at the kernel's default ratio,
/// the same for every connection. In return, on a kernel where a mark on a listener also sets the window
/// scale of what it accepts (one without the upstream commit 21b29e74ffe5, which is in 6.18 and was taken into some
/// stable series), a connection's receive window stays at most 4 MiB for its life. A listener given with a receive
/// buffer size of its own (`SO_RCVBUF`) keeps it, and its connections with it.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn raise_receive_buffer(listener: &TcpListener) {
    use std::os::fd::AsRawFd;
    for mark in [RECEIVE_START_BYTES, 1] {
        set_receive_mark(listener.as_raw_fd(), mark);
    }
}

/// Sets the connection's receive mark back to 1 byte, and logs an error when it does not read back as 1. A
/// connection made between the two calls of [`raise_receive_buffer`] takes the listener's raised mark, and each of its
/// reads would wait for that many bytes. From Linux 4.18, setting the mark makes the kernel check readiness again, so
/// bytes that came at the raised mark still wake the reader.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn reset_receive_mark(tcp: &TcpStream) {
    use std::os::fd::AsRawFd;
    let fd = tcp.as_raw_fd();
    set_receive_mark(fd, 1);
    let (mut mark, mut size): (libc::c_int, _) = (0, size_of::<libc::c_int>() as libc::socklen_t);
    // SAFETY: `fd` is an open socket, and `mark` is a c_int of `size` bytes that outlives the call.
    let read = unsafe {
        libc::getsockopt(fd, libc::SOL_SOCKET, libc::SO_RCVLOWAT, (&raw mut mark).cast(), &mut size)
    };
    if read != 0 || mark != 1 {
        tracing::error!(
            "a WebSocket connection's receive mark (SO_RCVLOWAT) is not back at 1 byte, so each of its reads may wait \
             for {RECEIVE_START_BYTES} bytes and its session stall"
        );
    }
}

/// Sets the receive mark (`SO_RCVLOWAT`) of the socket `fd`. A failure is ignored.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn set_receive_mark(fd: std::os::fd::RawFd, mark: libc::c_int) {
    let size = size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: `fd` is an open socket, and `mark` is a c_int of `size` bytes that outlives the call.
    unsafe { libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_RCVLOWAT, (&raw const mark).cast(), size) };
}

/// Sets [`UNSENT_BOUND_BYTES`] on the connection. A failure is ignored, as `set_nodelay`'s is: the session runs
/// without the bound.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn bound_unsent(tcp: &TcpStream) {
    use std::os::fd::AsRawFd;
    let value = UNSENT_BOUND_BYTES;
    let size = size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: `tcp` is an open socket, and `value` is a c_int of `size` bytes that outlives the call.
    unsafe {
        libc::setsockopt(tcp.as_raw_fd(), libc::IPPROTO_TCP, libc::TCP_NOTSENT_LOWAT, (&raw const value).cast(), size)
    };
}

async fn connection<P: Policy>(
    relay: Relay<P>,
    tcp: TcpStream,
    peer: IpAddr,
    tls: Option<Arc<ServerConfig>>,
    http: Option<Handler>,
    setup: Setup,
) {
    let upgraded = tokio::time::timeout_at(setup.deadline, handshake(tcp, tls, http)).await;
    let ws = match upgraded.unwrap_or_else(|_| Err(anyhow!("the setup's time ran out"))) {
        Ok(Some(ws)) => ws,
        Ok(None) => return,
        Err(error) => {
            debug!("a WebSocket connection ended before its session: {error:#}");
            return;
        }
    };
    let transport = ws::spawn_session(ws, peer, relay.shared_metrics());
    relay.serve_setup(transport, UdpCarrier::UniStreamRequired, setup).await;
}

/// The TLS handshake, the request head, then the WebSocket upgrade, or `None` once a plain request was answered.
async fn handshake(tcp: TcpStream, tls: Option<Arc<ServerConfig>>, http: Option<Handler>) -> Result<Option<Upgraded>> {
    let mut stream = match tls {
        Some(config) => Either::Left(TlsAcceptor::from(config).accept(tcp).await.context("the TLS handshake failed")?),
        None => Either::Right(tcp),
    };
    let head = read_head(&mut stream).await?;
    if !is_websocket_upgrade(&head) {
        answer(stream, &head, http).await?;
        return Ok(None);
    }
    let stream = Prefixed { head: head.into(), inner: stream };
    let config = Some(ws::websocket_config());
    let ws = tokio_tungstenite::accept_async_with_config(stream, config).await.context("the upgrade failed")?;
    Ok(Some(ws))
}

/// Reads up to the blank line that ends a request head, and returns every byte read, the ones past the head
/// included, for the upgrade to read again.
async fn read_head<S: AsyncRead + Unpin>(stream: &mut S) -> Result<Vec<u8>> {
    let mut head = Vec::with_capacity(1024);
    let mut buf = [0; 1024];
    loop {
        let n = stream.read(&mut buf).await?;
        if n == 0 {
            bail!("the connection ended inside its request head");
        }
        head.extend_from_slice(&buf[..n]);
        if head.windows(4).any(|w| w == b"\r\n\r\n") {
            return Ok(head);
        }
        if head.len() > MAX_REQUEST_HEAD_BYTES {
            bail!("the request head is longer than the listener reads");
        }
    }
}

fn is_websocket_upgrade(head: &[u8]) -> bool {
    let head = head.to_ascii_lowercase();
    let Some(at) = head.windows(10).position(|w| w == b"\r\nupgrade:") else {
        return false;
    };
    let value = &head[at + 10..];
    let end = value.windows(2).position(|w| w == b"\r\n").unwrap_or(value.len());
    value[..end].windows(9).any(|w| w == b"websocket")
}

/// The request's method and path. The query is cut off, so a probe that adds one to get past caches still routes.
fn request_line(head: &[u8]) -> Option<(&str, &str)> {
    let end = head.windows(2).position(|w| w == b"\r\n")?;
    let mut parts = std::str::from_utf8(&head[..end]).ok()?.split(' ');
    let (method, target) = (parts.next()?, parts.next()?);
    Some((method, target.split('?').next()?))
}

async fn answer<S: AsyncWrite + Unpin>(mut stream: S, head: &[u8], http: Option<Handler>) -> Result<()> {
    let body = request_line(head).zip(http).and_then(|((method, path), handler)| handler(method, path));
    let response = match body {
        Some(body) => format!(
            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\naccess-control-allow-origin: *\r\n\
             cache-control: no-store\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
            body.len(),
        ),
        None => "HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\nconnection: close\r\n\r\n".to_owned(),
    };
    stream.write_all(response.as_bytes()).await?;
    stream.shutdown().await?;
    Ok(())
}

/// A stream whose first reads give `head`, the bytes the listener already took off the connection, so the upgrade
/// reads the request as the client sent it, and any frame the client sent right after it.
struct Prefixed<S> {
    head: Bytes,
    inner: S,
}

impl<S: AsyncRead + Unpin> AsyncRead for Prefixed<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if self.head.is_empty() {
            return Pin::new(&mut self.inner).poll_read(cx, buf);
        }
        let n = self.head.len().min(buf.remaining());
        buf.put_slice(&self.head.split_to(n));
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Prefixed<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::future::Future;
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use futures::{SinkExt, StreamExt};
    use tokio::io::DuplexStream;
    use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
    use tokio::net::TcpSocket;
    use tokio::sync::mpsc;
    use tokio::task::JoinHandle;
    use tokio::time::{sleep, sleep_until, timeout, Instant};
    use tokio_rustls::client;
    use tokio_rustls::rustls::pki_types::{PrivatePkcs8KeyDer, ServerName};
    use tokio_rustls::rustls::{ClientConfig, RootCertStore};
    use tokio_rustls::TlsConnector;
    use tokio_tungstenite::tungstenite::protocol::{CloseFrame, Role};
    use tokio_tungstenite::tungstenite::Message;
    use webvpn_proto::mux::{self, kind, stream_type, CONTROL_STREAM};
    use webvpn_proto::{close, features, ip, ClientPacket, Hello, RelayPacket, UdpOption, UdpPacket};

    use super::*;
    use crate::held;
    use crate::packet::tests::{ports, ports_back, v4, CLIENT_V4, CLIENT_V6};
    use crate::relay::STOPPING;
    use crate::tcp::tests::{answer, answers_then_resets};
    use crate::tcp::{PEER_RESET_DISCARD_BYTES, PEER_RESET_MUX_WAIT};
    use crate::testing::{settled, TestForwarder, WAIT};
    use crate::{Basic, BasicSession, Config, Counter, Direction, Proto, Refusal, Session, Slot, SocketKind};

    async fn within<F: Future>(future: F) -> F::Output {
        timeout(WAIT, future).await.expect("done in time")
    }

    /// A relay whose policy lets sessions reach loopback.
    fn relay(config: Config) -> Relay<Basic> {
        Relay::new(Basic { allow_private_targets: true, ..Basic::default() }, config)
    }

    /// `serve` on a loopback port of its own: the port, and the task serving it.
    async fn start<P: Policy>(relay: &Relay<P>, options: Options) -> (SocketAddr, JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        (address, tokio::spawn(serve(relay.clone(), listener, options)))
    }

    /// A certificate for `localhost` signed with its own key: the relay's TLS settings with it, and a client that
    /// trusts it and nothing else.
    fn certificate() -> (Arc<ServerConfig>, TlsConnector) {
        let rcgen::CertifiedKey { cert, signing_key } =
            rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let key = PrivatePkcs8KeyDer::from(signing_key.serialize_der());
        let server = server_config(vec![cert.der().clone()], key.into()).unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(cert.der().clone()).unwrap();
        let client = ClientConfig::builder().with_root_certificates(roots).with_no_client_auth();
        (Arc::new(server), TlsConnector::from(Arc::new(client)))
    }

    async fn tls_connect(address: SocketAddr, connector: &TlsConnector) -> io::Result<client::TlsStream<TcpStream>> {
        let tcp = within(TcpStream::connect(address)).await?;
        within(connector.connect(ServerName::try_from("localhost").unwrap(), tcp)).await
    }

    /// Whether the relay ended the connection without answering: it reads its end or a reset.
    async fn dropped(tcp: &mut TcpStream) -> bool {
        matches!(within(tcp.read(&mut [0; 1])).await, Ok(0) | Err(_))
    }

    /// Sends `request` as it is and reads the whole answer.
    async fn ask(address: SocketAddr, request: &str) -> String {
        let mut tcp = within(TcpStream::connect(address)).await.unwrap();
        within(tcp.write_all(request.as_bytes())).await.unwrap();
        let mut answer = String::new();
        within(tcp.read_to_string(&mut answer)).await.unwrap();
        answer
    }

    /// The client's side of a session over the mux.
    struct Client<S> {
        ws: WebSocketStream<S>,
        /// Control stream bytes not decoded yet.
        control: Vec<u8>,
    }

    /// What the relay sent: a control packet, or a frame of another stream.
    #[derive(Debug, PartialEq)]
    enum Received {
        Control(RelayPacket),
        Frame(u8, u32, Vec<u8>),
    }

    async fn upgrade<S: AsyncRead + AsyncWrite + Unpin>(stream: S) -> Client<S> {
        let (ws, _) = within(tokio_tungstenite::client_async("ws://localhost/", stream)).await.expect("an upgrade");
        Client { ws, control: Vec::new() }
    }

    async fn connect(address: SocketAddr) -> Client<TcpStream> {
        upgrade(within(TcpStream::connect(address)).await.unwrap()).await
    }

    /// The client's side of a session on `relay` whose connection holds `unsent` bytes each way that the other end has
    /// not read, as a short socket buffer does.
    async fn connect_holding<P: Policy>(relay: &Relay<P>, unsent: usize) -> Client<DuplexStream> {
        connect_with_pool(relay, unsent, ws::SESSION_INBOUND_BYTES).await
    }

    /// [`connect_holding`] for a session whose pool holds `pool` bytes.
    async fn connect_with_pool<P: Policy>(relay: &Relay<P>, unsent: usize, pool: usize) -> Client<DuplexStream> {
        let (server, client) = tokio::io::duplex(unsent);
        let server = WebSocketStream::from_raw_socket(server, Role::Server, Some(ws::websocket_config())).await;
        let client = WebSocketStream::from_raw_socket(client, Role::Client, None).await;
        let (relay, peer) = (relay.clone(), [127, 0, 0, 1].into());
        let setup = relay.pending(peer).expect("a place among the sessions setting up");
        let metrics = relay.shared_metrics();
        let transport = ws::spawn_session_with_pool(server, peer, metrics, pool);
        tokio::spawn(async move { relay.serve_setup(transport, UdpCarrier::UniStreamRequired, setup).await });
        Client { ws: client, control: Vec::new() }
    }

    impl<S: AsyncRead + AsyncWrite + Unpin> Client<S> {
        async fn frame(&mut self, frame_kind: u8, stream: u32, payload: &[u8]) {
            within(self.ws.send(Message::Binary(mux::encode(frame_kind, stream, payload).into()))).await.unwrap();
        }

        async fn send(&mut self, packet: ClientPacket) {
            let mut bytes = Vec::new();
            packet.encode(&mut bytes);
            self.frame(kind::DATA, CONTROL_STREAM, &bytes).await;
        }

        /// The next control packet or frame, past the CREDIT frames, which only an upload has a use for.
        async fn next(&mut self) -> Received {
            within(async {
                loop {
                    if let Some((packet, taken)) = RelayPacket::decode(&self.control).unwrap() {
                        self.control.drain(..taken);
                        return Received::Control(packet);
                    }
                    let Message::Binary(data) = self.ws.next().await.expect("an open WebSocket").unwrap() else {
                        continue;
                    };
                    let (frame_kind, stream, payload) = mux::decode(&data).expect("a whole frame");
                    if frame_kind == kind::CREDIT {
                        continue;
                    }
                    if (frame_kind, stream) != (kind::DATA, CONTROL_STREAM) {
                        return Received::Frame(frame_kind, stream, payload.to_vec());
                    }
                    self.control.extend_from_slice(payload);
                }
            })
            .await
        }

        /// Reads the relay's hello and answers with the client's.
        async fn hello(&mut self) {
            assert!(matches!(self.next().await, Received::Control(RelayPacket::Hello(_))));
            self.send(ClientPacket::Hello(Hello::new(0, "client under test"))).await;
        }

        /// The close the relay ended the WebSocket with.
        async fn closed(&mut self) -> CloseFrame {
            within(async {
                loop {
                    match self.ws.next().await {
                        Some(Ok(Message::Close(Some(frame)))) => return frame,
                        Some(Ok(_)) => {}
                        other => panic!("the WebSocket ended without a close: {other:?}"),
                    }
                }
            })
            .await
        }

        /// The next frame of any stream, a CREDIT or the control stream's included.
        async fn raw(&mut self) -> (u8, u32, Vec<u8>) {
            loop {
                let Message::Binary(data) = self.ws.next().await.expect("an open WebSocket").unwrap() else {
                    continue;
                };
                let (frame_kind, stream, payload) = mux::decode(&data).expect("a whole frame");
                return (frame_kind, stream, payload.to_vec());
            }
        }

        /// Connects socket 1 to `remote`: the socket, its stream, the window the stream's OPEN gives the client, and
        /// the bytes of the stream's DATA that came meanwhile.
        async fn tcp_connect(&mut self, remote: SocketAddr) -> (u32, u32, u64, Vec<u8>) {
            self.send(ClientPacket::TcpConnect { id: 1, remote }).await;
            let (mut socket, mut stream, mut window, mut data) = (None, None, 0, Vec::new());
            while socket.is_none() || stream.is_none() {
                match self.next().await {
                    Received::Control(RelayPacket::Socket { id: 1, socket: named, .. }) => socket = Some(named),
                    Received::Frame(kind::OPEN, opened, payload) => {
                        stream = Some(opened);
                        window = u64::from(u32::from_be_bytes(payload[1..5].try_into().unwrap()));
                    }
                    Received::Frame(kind::DATA, on, payload) if Some(on) == stream => data.extend(payload),
                    Received::Frame(kind::DATA, ..) => {}
                    other => panic!("expected the socket and its stream, got {other:?}"),
                }
            }
            (socket.unwrap(), stream.unwrap(), window, data)
        }

        /// Opens an IP tunnel with request 1 and sends a packet to 192.0.2.7 at port 53 through it, which the relay
        /// then takes answers to: the tunnel's stream.
        async fn ip_open(&mut self, forwarder: &TestForwarder) -> u32 {
            self.send(ClientPacket::IpOpen { id: 1 }).await;
            let (mut opened, mut stream, mut id) = (false, None, 0);
            while !opened || id < 4 {
                match self.next().await {
                    Received::Control(RelayPacket::IpTunnel { id: 1, .. }) => opened = true,
                    Received::Frame(kind::OPEN, on, _) => stream = Some(on),
                    Received::Frame(kind::DATA, on, payload) if Some(on) == stream => id += payload.len(),
                    other => panic!("expected the tunnel and its stream, got {other:?}"),
                }
            }
            let stream = stream.expect("the tunnel's stream");
            let mut frame = Vec::new();
            ip::encode(&v4(CLIENT_V4, [192, 0, 2, 7].into(), 17, 0, &[], &ports(53)), &mut frame);
            self.frame(kind::DATA, stream, &frame).await;
            forwarder.sent(1).await;
            stream
        }

        /// The next DATA frame on `stream`, which the client credits as it reads it.
        async fn credited(&mut self, stream: u32) -> Vec<u8> {
            loop {
                match self.next().await {
                    Received::Frame(kind::DATA, on, payload) if on == stream => {
                        self.frame(kind::CREDIT, stream, &(payload.len() as u32).to_be_bytes()).await;
                        return payload;
                    }
                    Received::Frame(..) => {}
                    other => panic!("expected DATA on stream {stream}, got {other:?}"),
                }
            }
        }

        /// The bytes of DATA frames on `stream` until there are `bytes` of them.
        async fn data(&mut self, stream: u32, bytes: usize) -> Vec<u8> {
            let mut data = Vec::new();
            while data.len() < bytes {
                match self.next().await {
                    Received::Frame(kind::DATA, id, payload) if id == stream => data.extend(payload),
                    other => panic!("expected DATA on stream {stream}, got {other:?}"),
                }
            }
            data
        }
    }

    /// A local server that sends back what it reads.
    async fn echo() -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut peer, _) = listener.accept().await.unwrap();
            let (mut from, mut to) = peer.split();
            let _ = tokio::io::copy(&mut from, &mut to).await;
        });
        address
    }

    /// Hellos both ways, then a `TcpConnect` to an echo server, whose stream is announced with OPEN and carries bytes
    /// both ways.
    async fn a_whole_session<S: AsyncRead + AsyncWrite + Unpin>(client: &mut Client<S>) {
        let remote = echo().await;
        client.hello().await;
        client.send(ClientPacket::TcpConnect { id: 1, remote }).await;
        // The reply and the stream may come in either order.
        let (mut socket, mut stream, mut id) = (None, None, Vec::new());
        while socket.is_none() || id.len() < 4 {
            match client.next().await {
                Received::Control(RelayPacket::Socket { id: 1, socket: named, .. }) => socket = Some(named),
                Received::Frame(kind::OPEN, opened, payload) => {
                    assert_eq!(payload[0], stream_type::TCP);
                    stream = Some(opened);
                }
                Received::Frame(kind::DATA, on, payload) if Some(on) == stream => id.extend(payload),
                other => panic!("expected the socket and its stream, got {other:?}"),
            }
        }
        assert_eq!(id, socket.unwrap().to_be_bytes());
        let stream = stream.unwrap();
        client.frame(kind::DATA, stream, b"ping").await;
        assert_eq!(client.data(stream, 4).await, b"ping");
    }

    // The system would keep the connection of a client whose network went away for about 16 minutes.
    #[tokio::test(start_paused = true)]
    async fn a_client_that_answers_no_ping_loses_its_session_and_one_that_only_answers_them_keeps_it() {
        let relay = relay(Config::default());
        let (mut gone, mut quiet) = (connect_holding(&relay, 1 << 16).await, connect_holding(&relay, 1 << 16).await);
        gone.hello().await;
        quiet.hello().await;
        // Reading a ping answers it.
        tokio::spawn(async move { while let Some(Ok(_)) = quiet.ws.next().await {} });
        sleep(Duration::from_secs(89)).await;
        assert_eq!(relay.sessions(), 2);
        sleep(Duration::from_secs(4)).await;
        assert_eq!(relay.sessions(), 1);
        sleep(Duration::from_secs(600)).await;
        assert_eq!(relay.sessions(), 1);
        drop(gone);
    }

    #[tokio::test]
    async fn a_session_runs_end_to_end_over_plain_websocket() {
        let relay = relay(Config::default());
        let (address, _serving) = start(&relay, Options::default()).await;
        a_whole_session(&mut connect(address).await).await;
        assert_eq!(relay.metrics().get(Counter::WsSessions), 1);
    }

    #[tokio::test]
    async fn a_session_runs_end_to_end_over_tls() {
        let (config, connector) = certificate();
        let (_config, tls) = watch::channel(config);
        let relay = relay(Config::default());
        let (address, _serving) = start(&relay, Options { tls: Some(tls), http: None }).await;
        a_whole_session(&mut upgrade(tls_connect(address, &connector).await.unwrap()).await).await;
    }

    #[tokio::test]
    async fn an_upload_faster_than_its_destination_is_held_by_credit_not_reset() {
        const UPLOAD: usize = 6 << 20;
        const FRAME: usize = 16 * 1024;
        // A destination that reads at most 64 KiB every 5 ms, far slower than the client sends.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let remote = listener.local_addr().unwrap();
        let destination = tokio::spawn(async move {
            let (mut peer, _) = listener.accept().await.unwrap();
            let (mut got, mut buf) = (Vec::with_capacity(UPLOAD), vec![0; 64 * 1024]);
            while got.len() < UPLOAD {
                match peer.read(&mut buf).await.unwrap() {
                    0 => break,
                    n => got.extend_from_slice(&buf[..n]),
                }
                sleep(Duration::from_millis(5)).await;
            }
            got
        });
        let relay = relay(Config::default());
        let (address, _serving) = start(&relay, Options::default()).await;
        let mut client = connect(address).await;
        client.hello().await;
        client.send(ClientPacket::TcpConnect { id: 1, remote }).await;
        let (mut socket, mut stream, mut window) = (false, None, 0);
        while !socket || stream.is_none() {
            match client.next().await {
                Received::Control(RelayPacket::Socket { id: 1, .. }) => socket = true,
                Received::Frame(kind::OPEN, opened, payload) => {
                    stream = Some(opened);
                    window = u64::from(u32::from_be_bytes(payload[1..5].try_into().unwrap()));
                }
                Received::Frame(kind::DATA, ..) => {}
                other => panic!("expected the socket and its stream, got {other:?}"),
            }
        }
        let stream = stream.unwrap();

        // Every frame is longer than the 512 bytes a DATA frame counts at least, so it counts its length.
        let upload: Vec<u8> = (0..UPLOAD).map(|at| at as u8).collect();
        let mut sent = 0;
        while sent < UPLOAD {
            if window >= FRAME as u64 {
                client.frame(kind::DATA, stream, &upload[sent..sent + FRAME]).await;
                (sent, window) = (sent + FRAME, window - FRAME as u64);
                continue;
            }
            let Message::Binary(data) = within(client.ws.next()).await.expect("an open WebSocket").unwrap() else {
                continue;
            };
            match mux::decode(&data).expect("a whole frame") {
                (kind::CREDIT, on, amount) if on == stream => {
                    window += u64::from(u32::from_be_bytes(amount.try_into().unwrap()));
                }
                (kind::RESET, on, _) if on == stream => panic!("the relay reset the upload"),
                _ => {}
            }
        }
        client.frame(kind::FIN, stream, &[]).await;
        assert!(within(destination).await.unwrap() == upload, "the destination got other bytes");
    }

    /// The window of a stream toward the client.
    const STREAM_WINDOW: usize = 1 << 20;

    /// What a destination that resets under an upload sends ahead of its reset: more than the stream's window, so the
    /// download waits on the client with the rest, and the reset, still to read.
    const ANSWER: usize = STREAM_WINDOW + 4 * 1024;

    /// What a CREDIT frame's payload adds to a window.
    fn credit(payload: &[u8]) -> u64 {
        u64::from(u32::from_be_bytes(payload.try_into().unwrap()))
    }

    // The relay's write to the destination fails while its download waits on a client that sends no CREDIT, so the
    // relay holds the client's stream until the download ends, and reads and drops an upload under its limit.
    #[tokio::test]
    async fn an_upload_goes_on_after_a_destination_reset_that_the_waiting_download_did_not_see() {
        // What the client sends after the reset: with the window it may have sent ahead, under the relay's limit.
        const AFTER: usize = 5 << 19;
        const FRAME: usize = 16 * 1024;
        // The destination resets once the client counted the stream's whole window, so that the download waits on the
        // client's CREDIT with the rest of the answer, and the reset, still to read.
        let (remote, counted) = answers_then_resets(answer(ANSWER)).await;
        let relay = relay(Config::default());
        let (address, _serving) = start(&relay, Options::default()).await;
        let mut client = connect(address).await;
        client.hello().await;
        let (_, stream, mut window, data) = client.tcp_connect(remote).await;
        let (mut received, mut counted) = (data.len(), Some(counted));

        // The client's upload goes on after the reset within the wait, and no RESET comes for the stream.
        within(async {
            let (mut sent, mut reset_at) = (0, None);
            while reset_at.is_none_or(|at| sent < at + AFTER) {
                if let Some(counted) = counted.take_if(|_| received >= STREAM_WINDOW) {
                    let _ = counted.send(());
                    reset_at = Some(sent);
                }
                if window >= FRAME as u64 {
                    assert!(sent < 64 << 20, "the relay credited 64 MiB toward a destination that reads nothing");
                    client.frame(kind::DATA, stream, &[3; FRAME]).await;
                    (sent, window) = (sent + FRAME, window - FRAME as u64);
                    continue;
                }
                match client.raw().await {
                    (kind::CREDIT, on, amount) if on == stream => window += credit(&amount),
                    (kind::DATA, on, payload) if on == stream => received += payload.len(),
                    (kind::RESET, on, _) if on == stream => panic!("the relay reset the upload after {sent} bytes"),
                    _ => {}
                }
            }
        })
        .await;
        // nor later, for longer than a held upload waits for its download
        let reset = timeout(PEER_RESET_MUX_WAIT + Duration::from_millis(500), async {
            while !matches!(client.raw().await, (kind::RESET, on, _) if on == stream) {}
        })
        .await;
        assert!(reset.is_err(), "the relay reset the stream after the upload");
    }

    #[tokio::test]
    async fn a_destination_reset_under_an_upload_resets_the_stream_of_a_client_that_only_writes() {
        const FRAME: usize = 16 * 1024;
        let (remote, reset) = answers_then_resets(answer(ANSWER)).await;
        let relay = relay(Config::default());
        let (address, _serving) = start(&relay, Options::default()).await;
        let mut client = connect(address).await;
        client.hello().await;
        let (_, stream, mut window, data) = client.tcp_connect(remote).await;
        let (mut received, mut reset) = (data.len(), Some(reset));

        // The client keeps to its window and takes nothing of the download, which waits on it with the rest of the
        // answer: past its limit the relay holds the upload, and resets the stream once the download waited
        // PEER_RESET_MUX_WAIT, on the mux, whose round trip the relay does not measure. The relay read every frame it
        // credited before the hold, so the hold comes after the client sent the last of them.
        let (mut sent, mut reset_at, mut credited, mut sent_at) = (0, None, 0, Vec::new());
        let reading = timeout(PEER_RESET_MUX_WAIT + WAIT, async {
            loop {
                if let Some(reset) = reset.take_if(|_| received >= STREAM_WINDOW) {
                    let _ = reset.send(());
                    reset_at = Some(sent);
                }
                if window >= FRAME as u64 {
                    assert!(sent < 64 << 20, "the relay took 64 MiB after the destination's reset");
                    client.frame(kind::DATA, stream, &[3; FRAME]).await;
                    (sent, window) = (sent + FRAME, window - FRAME as u64);
                    sent_at.push(Instant::now());
                    continue;
                }
                match client.raw().await {
                    (kind::CREDIT, on, amount) if on == stream => {
                        window += credit(&amount);
                        credited += credit(&amount) as usize;
                    }
                    (kind::DATA, on, payload) if on == stream => received += payload.len(),
                    (kind::RESET, on, code) if on == stream => return (code, Instant::now()),
                    _ => {}
                }
            }
        });
        let (code, at) = reading.await.expect("the stream was reset in time");
        assert_eq!(code, webvpn_proto::reset::PEER_RESET.to_be_bytes());
        let waited = at - sent_at[credited / FRAME - 1];
        let most = PEER_RESET_MUX_WAIT + Duration::from_secs(1);
        assert!((PEER_RESET_MUX_WAIT..most).contains(&waited), "the stream was reset {waited:?} after the last read");
        // at least the limit after the failed write, and at most the window more
        let before = reset_at.expect("the destination reset");
        let after = sent - before;
        assert!(sent >= PEER_RESET_DISCARD_BYTES, "the stream was reset after {sent} bytes of upload");
        assert!(after < PEER_RESET_DISCARD_BYTES + 2 * STREAM_WINDOW, "the relay took {after} bytes after the reset");
    }

    /// A loopback proxy to `to` that holds what it carries for `one_way` each way, as a link with a round trip of twice
    /// that.
    async fn delayed(to: SocketAddr, one_way: Duration) -> SocketAddr {
        async fn carry(mut from: OwnedReadHalf, mut to: OwnedWriteHalf, one_way: Duration) {
            let (queue, mut queued) = mpsc::unbounded_channel();
            tokio::spawn(async move {
                let mut buf = vec![0; 64 * 1024];
                while let Ok(n @ 1..) = from.read(&mut buf).await {
                    if queue.send((Instant::now() + one_way, buf[..n].to_vec())).is_err() {
                        return;
                    }
                }
            });
            while let Some((due, bytes)) = queued.recv().await {
                sleep_until(due).await;
                if to.write_all(&bytes).await.is_err() {
                    return;
                }
            }
        }
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (client, _) = listener.accept().await.unwrap();
            let relay = TcpStream::connect(to).await.unwrap();
            client.set_nodelay(true).unwrap();
            relay.set_nodelay(true).unwrap();
            let ((client_read, client_write), (relay_read, relay_write)) = (client.into_split(), relay.into_split());
            tokio::spawn(carry(client_read, relay_write, one_way));
            carry(relay_read, client_write, one_way).await;
        });
        address
    }

    #[tokio::test]
    async fn a_destination_reset_under_an_upload_gives_its_answer_to_a_distant_client_that_reads_within_the_wait() {
        const FRAME: usize = 16 * 1024;
        // a round trip of 150 ms, which the relay does not measure on the mux
        const ONE_WAY: Duration = Duration::from_millis(75);
        let (remote, reset) = answers_then_resets(answer(ANSWER)).await;
        let relay = relay(Config::default());
        let (address, _serving) = start(&relay, Options::default()).await;
        let mut client = connect(delayed(address, ONE_WAY).await).await;
        client.hello().await;
        let (socket, stream, mut window, mut data) = client.tcp_connect(remote).await;
        let mut reset = Some(reset);

        // The client keeps to its window and takes nothing of the download until the relay holds the upload: after a
        // CREDIT that followed the reset, no frame for two round trips, longer than the CREDITs of a dropped upload
        // leave between them. The CREDIT of its read then reaches the relay three round trips after the hold: past
        // 250 ms, and within the PEER_RESET_MUX_WAIT the relay waits for it.
        within(async {
            let (mut sent, mut dropping) = (0, false);
            loop {
                if let Some(reset) = reset.take_if(|_| data.len() >= STREAM_WINDOW) {
                    let _ = reset.send(());
                }
                if window >= FRAME as u64 {
                    assert!(sent < 64 << 20, "the relay took 64 MiB after the destination's reset");
                    client.frame(kind::DATA, stream, &[3; FRAME]).await;
                    (sent, window) = (sent + FRAME, window - FRAME as u64);
                    continue;
                }
                match timeout(4 * ONE_WAY, client.raw()).await {
                    Ok((kind::CREDIT, on, amount)) if on == stream => {
                        window += credit(&amount);
                        dropping |= reset.is_none();
                    }
                    Ok((kind::DATA, on, payload)) if on == stream => data.extend(payload),
                    Ok((kind::RESET, on, _)) if on == stream => panic!("the relay reset the stream before the read"),
                    Ok(_) => {}
                    Err(_) if dropping && sent >= PEER_RESET_DISCARD_BYTES => break,
                    Err(_) => {}
                }
            }
        })
        .await;
        // It then reads: it credits what it took, and each DATA frame as it comes.
        client.frame(kind::CREDIT, stream, &(data.len() as u32).to_be_bytes()).await;
        let code = within(async {
            loop {
                match client.raw().await {
                    (kind::DATA, on, payload) if on == stream => {
                        client.frame(kind::CREDIT, stream, &(payload.len() as u32).to_be_bytes()).await;
                        data.extend(payload);
                    }
                    (kind::RESET, on, code) if on == stream => return code,
                    _ => {}
                }
            }
        })
        .await;
        assert_eq!(code, webvpn_proto::reset::PEER_RESET.to_be_bytes());
        let whole = [&socket.to_be_bytes()[..], &answer(ANSWER)].concat();
        assert!(came_before_the_reset(&data, &whole), "the client got {} bytes of {}", data.len(), whole.len());
    }

    /// Whether a client that got `data` got what the destination sent before its reset, `whole`. Windows gives a
    /// reader nothing of the bytes it had not read yet when a reset came (measured 2026-12-11), so there the relay may
    /// lose the end of them.
    fn came_before_the_reset(data: &[u8], whole: &[u8]) -> bool {
        match cfg!(windows) {
            true => whole.starts_with(data),
            false => data == whole,
        }
    }

    // On a slow uplink the CREDIT of a read goes out behind what the client sent of its upload before it, about
    // 150 KiB, which takes more than a second under about 1.1 Mbit/s. This client sends nothing for 2 s instead.
    #[tokio::test]
    async fn a_destination_reset_under_an_upload_gives_its_answer_to_a_client_that_first_reads_2_s_after_the_hold() {
        const FRAME: usize = 16 * 1024;
        // how long nothing comes on the stream before the client takes the upload for held
        const QUIET: Duration = Duration::from_millis(250);
        let (remote, reset) = answers_then_resets(answer(ANSWER)).await;
        let relay = relay(Config::default());
        let (address, _serving) = start(&relay, Options::default()).await;
        let mut client = connect(address).await;
        client.hello().await;
        let (socket, stream, mut window, mut data) = client.tcp_connect(remote).await;
        let mut reset = Some(reset);

        // The client keeps to its window and takes nothing of the download until the relay holds the upload: after a
        // CREDIT that followed the reset, nothing for QUIET.
        within(async {
            let (mut sent, mut dropping) = (0, false);
            loop {
                if let Some(reset) = reset.take_if(|_| data.len() >= STREAM_WINDOW) {
                    let _ = reset.send(());
                }
                if window >= FRAME as u64 {
                    assert!(sent < 64 << 20, "the relay took 64 MiB after the destination's reset");
                    client.frame(kind::DATA, stream, &[3; FRAME]).await;
                    (sent, window) = (sent + FRAME, window - FRAME as u64);
                    continue;
                }
                match timeout(QUIET, client.raw()).await {
                    Ok((kind::CREDIT, on, amount)) if on == stream => {
                        window += credit(&amount);
                        dropping |= reset.is_none();
                    }
                    Ok((kind::DATA, on, payload)) if on == stream => data.extend(payload),
                    Ok((kind::RESET, on, _)) if on == stream => panic!("the relay reset the stream before the hold"),
                    Ok(_) => {}
                    Err(_) if dropping && sent >= PEER_RESET_DISCARD_BYTES => break,
                    Err(_) => {}
                }
            }
        })
        .await;
        // It reads 2 s after the hold: it credits what it took, and each DATA frame as it comes.
        sleep(Duration::from_secs(2) - QUIET).await;
        client.frame(kind::CREDIT, stream, &(data.len() as u32).to_be_bytes()).await;
        let code = within(async {
            loop {
                match client.raw().await {
                    (kind::DATA, on, payload) if on == stream => {
                        client.frame(kind::CREDIT, stream, &(payload.len() as u32).to_be_bytes()).await;
                        data.extend(payload);
                    }
                    (kind::RESET, on, code) if on == stream => return code,
                    _ => {}
                }
            }
        })
        .await;
        assert_eq!(code, webvpn_proto::reset::PEER_RESET.to_be_bytes());
        let whole = [&socket.to_be_bytes()[..], &answer(ANSWER)].concat();
        assert!(came_before_the_reset(&data, &whole), "the client got {} bytes of {}", data.len(), whole.len());
    }

    #[tokio::test]
    async fn a_reset_of_a_socket_whose_destination_stopped_reading_ends_the_client_window() {
        const FRAME: usize = 16 * 1024;
        // A destination that takes in little and reads nothing.
        let socket = TcpSocket::new_v4().unwrap();
        socket.set_recv_buffer_size(4096).unwrap();
        socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let listener = socket.listen(1).unwrap();
        let remote = listener.local_addr().unwrap();
        let _destination = tokio::spawn(async move { listener.accept().await.unwrap() });
        let relay = relay(Config::default());
        let (address, _serving) = start(&relay, Options::default()).await;
        let mut client = connect(address).await;
        client.hello().await;
        let (socket, stream, mut window, _) = client.tcp_connect(remote).await;

        // The client keeps to its window until less than a frame is left and no CREDIT came for 100 ms.
        let mut frames = 0;
        loop {
            if window >= FRAME as u64 {
                assert!(frames < 1024, "16 MiB were credited toward a destination that reads nothing");
                client.frame(kind::DATA, stream, &[4; FRAME]).await;
                (frames, window) = (frames + 1, window - FRAME as u64);
                continue;
            }
            match timeout(Duration::from_millis(100), client.raw()).await {
                Ok((kind::CREDIT, on, amount)) if on == stream => {
                    window += u64::from(u32::from_be_bytes(amount[..].try_into().unwrap()));
                }
                Ok(_) => {}
                Err(_) => break,
            }
        }
        client.send(ClientPacket::TcpReset { id: 2, socket }).await;
        within(async {
            while client.raw().await != (kind::CREDIT, stream, u32::MAX.to_be_bytes().to_vec()) {}
        })
        .await;
    }

    #[tokio::test]
    async fn a_frame_header_over_the_cap_closes_the_connection_before_its_payload() {
        let relay = relay(Config::default());
        let (address, _serving) = start(&relay, Options::default()).await;
        // tungstenite's default frame cap, whose whole length it set aside on the header alone, and a byte over the cap
        for declared in [16u64 << 20, ws::MAX_WS_MESSAGE_BYTES as u64 + 1] {
            let mut client = connect(address).await;
            client.hello().await;
            // a final binary frame, masked as a client's are, with a 64-bit length and none of its payload
            let mut header = vec![0x82, 0x80 | 127];
            header.extend_from_slice(&declared.to_be_bytes());
            header.extend_from_slice(&[1, 2, 3, 4]);
            within(client.ws.get_mut().write_all(&header)).await.unwrap();
            within(async {
                loop {
                    match client.ws.next().await {
                        None | Some(Ok(Message::Close(_))) | Some(Err(_)) => break,
                        Some(Ok(_)) => {}
                    }
                }
            })
            .await;
        }
    }

    /// `Basic` that reaches loopback, holding every upload chunk longer than 1 KiB until its gate opens, or for good
    /// once nobody can open it, as a destination that stopped reading holds the relay's write, whatever the system's
    /// buffers take first: the stream of a socket that sends such chunks then holds what its window lets the client
    /// send.
    struct HoldingLongUploads(Basic, watch::Receiver<bool>);

    struct HoldingSession(BasicSession, watch::Receiver<bool>);

    impl HoldingLongUploads {
        fn for_good() -> Self {
            Self::gated().0
        }

        /// One whose gate opens once its sender sends `true`.
        fn gated() -> (Self, watch::Sender<bool>) {
            let (gate, opens) = watch::channel(false);
            (Self(Basic { allow_private_targets: true, ..Basic::default() }, opens), gate)
        }
    }

    impl Policy for HoldingLongUploads {
        type Session = HoldingSession;

        fn admit(&self, peer: IpAddr) -> Result<HoldingSession, Refusal> {
            self.0.admit(peer).map(|session| HoldingSession(session, self.1.clone()))
        }
    }

    impl Session for HoldingSession {
        type Permit = Slot;

        fn open_socket(&self, kind: SocketKind) -> Result<Slot, Refusal> {
            self.0.open_socket(kind)
        }

        fn check_egress(&self, proto: Proto, target: SocketAddr) -> Result<(), Refusal> {
            self.0.check_egress(proto, target)
        }

        fn check_bind(&self, proto: Proto, local: SocketAddr) -> Result<(), Refusal> {
            self.0.check_bind(proto, local)
        }

        fn relayed(&self, direction: Direction, bytes: usize) -> impl Future<Output = ()> + Send {
            let (held, mut gate) = (direction == Direction::Up && bytes > 1024, self.1.clone());
            async move {
                if held && gate.wait_for(|open| *open).await.is_err() {
                    std::future::pending::<()>().await;
                }
            }
        }
    }

    /// Sends a `TcpConnect` to `remote` for each of `ids`: the window each stream's OPEN gave, and the socket its first
    /// bytes name, by stream.
    async fn tcp_connect_all<S: AsyncRead + AsyncWrite + Unpin>(
        client: &mut Client<S>,
        ids: std::ops::Range<u32>,
        remote: SocketAddr,
    ) -> (HashMap<u32, u64>, HashMap<u32, u32>) {
        let count = ids.len();
        for id in ids {
            client.send(ClientPacket::TcpConnect { id, remote }).await;
        }
        let (mut windows, mut sockets, mut replies) = (HashMap::new(), HashMap::new(), 0);
        while replies < count || sockets.len() < count {
            match client.next().await {
                Received::Control(RelayPacket::Socket { .. }) => replies += 1,
                Received::Frame(kind::OPEN, stream, payload) => {
                    windows.insert(stream, u64::from(u32::from_be_bytes(payload[1..5].try_into().unwrap())));
                }
                Received::Frame(kind::DATA, stream, payload) => {
                    sockets.insert(stream, u32::from_be_bytes(payload[..4].try_into().unwrap()));
                }
                other => panic!("expected the sockets and their streams, got {other:?}"),
            }
        }
        (windows, sockets)
    }

    // A client that fills more whole windows than its session's pool holds, toward destinations that read nothing,
    // loses the sockets that hold the most, each with a stream reset, and its control stream, its other sockets, a new
    // socket and a close still go through.
    #[tokio::test]
    async fn a_session_over_its_pool_loses_the_sockets_that_hold_the_most_and_goes_on() {
        const FRAME: usize = 16 * 1024;
        let (pool_windows, least) = (ws::SESSION_INBOUND_BYTES / STREAM_WINDOW, u64::from(mux::MIN_DATA_COUNT));
        let held = pool_windows + 4;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let holding = listener.local_addr().unwrap();
        let _destination = tokio::spawn(async move {
            let mut peers = Vec::new();
            while let Ok((peer, _)) = listener.accept().await {
                peers.push(peer);
            }
        });
        let relay = Relay::new(HoldingLongUploads::for_good(), Config::default());
        let (address, _serving) = start(&relay, Options::default()).await;
        let mut client = connect(address).await;
        client.hello().await;
        let (_, echoing, _, mut named) = client.tcp_connect(echo().await).await;
        named.extend(client.data(echoing, 4 - named.len()).await);

        let (mut windows, sockets) = tcp_connect_all(&mut client, 2..2 + held as u32, holding).await;
        assert!(windows.values().all(|window| *window == STREAM_WINDOW as u64));
        // What the windows let it send, then a request: a RESET goes out ahead of the control stream, so the answer
        // comes behind the RESET of every stream that what was sent before it overflowed. Again while a CREDIT came.
        let mut shed = Vec::new();
        for asked in 2000.. {
            for (&stream, left) in windows.iter_mut() {
                while *left >= least {
                    let n = (*left as usize).min(FRAME);
                    client.frame(kind::DATA, stream, &[7; FRAME][..n]).await;
                    *left -= n as u64;
                }
            }
            client.send(ClientPacket::AuthClear { id: asked }).await;
            let mut credited = false;
            loop {
                match within(client.raw()).await {
                    (kind::CREDIT, stream, amount) => {
                        *windows.get_mut(&stream).unwrap() += credit(&amount);
                        credited = true;
                    }
                    (kind::RESET, stream, _) => {
                        assert!(windows.remove(&stream).is_some(), "the relay reset stream {stream}");
                        shed.push(stream);
                    }
                    (kind::DATA, CONTROL_STREAM, bytes) => {
                        client.control.extend_from_slice(&bytes);
                        let answered = RelayPacket::decode(&client.control).unwrap();
                        if let Some((answer, taken)) = answered {
                            client.control.drain(..taken);
                            if answer == (RelayPacket::Ok { id: asked }) {
                                break;
                            }
                        }
                    }
                    other => panic!("expected a CREDIT, a RESET or an answer, got {other:?}"),
                }
            }
            if !credited {
                break;
            }
        }
        // Each socket left holds its whole window at the relay, and they fit in the pool.
        assert!(windows.len() <= pool_windows, "{} sockets were reset of {held}", shed.len());

        client.send(ClientPacket::AuthClear { id: 1000 }).await;
        within(async { while client.next().await != Received::Control(RelayPacket::Ok { id: 1000 }) {} }).await;

        // The session holds as much as its pool, so a chunk on another stream resets the socket that holds the most.
        client.frame(kind::DATA, echoing, b"after").await;
        assert_eq!(data_noting_resets(&mut client, echoing, 5, &mut shed).await, b"after");

        let (_, fresh, window, mut echoed) = client.tcp_connect(echo().await).await;
        assert_eq!(window, STREAM_WINDOW as u64, "the window of a socket opened after the shed");
        for _ in 0..4 {
            client.frame(kind::DATA, fresh, &[5; 1024]).await;
        }
        echoed.extend(data_noting_resets(&mut client, fresh, 4 + 4096 - echoed.len(), &mut shed).await);
        assert!(echoed[4..].iter().all(|byte| *byte == 5));
        assert!(shed.iter().all(|stream| sockets.contains_key(stream)), "the relay reset a stream that held nothing");

        let open = sockets.iter().find(|(stream, _)| !shed.contains(stream));
        client.send(ClientPacket::TcpClose { id: 1001, socket: *open.unwrap().1 }).await;
        within(async { while client.next().await != Received::Control(RelayPacket::Ok { id: 1001 }) {} }).await;
        assert_eq!(relay.metrics().get(Counter::WsPoolResets), shed.len() as u64);
    }

    /// The bytes of DATA frames on `stream` until there are `bytes` of them, noting the streams reset meanwhile.
    async fn data_noting_resets<S: AsyncRead + AsyncWrite + Unpin>(
        client: &mut Client<S>,
        stream: u32,
        bytes: usize,
        resets: &mut Vec<u32>,
    ) -> Vec<u8> {
        let mut data = Vec::new();
        while data.len() < bytes {
            match client.next().await {
                Received::Frame(kind::DATA, id, payload) if id == stream => data.extend(payload),
                Received::Frame(kind::RESET, id, _) => resets.push(id),
                other => panic!("expected DATA on stream {stream}, got {other:?}"),
            }
        }
        data
    }

    // 99 sockets upload at once to destinations that read, each keeping its whole window in flight, until together they
    // sent the session's pool several times over: the relay resets none of them and credits every byte it took.
    #[tokio::test]
    async fn an_honest_session_uploading_on_99_sockets_past_its_pool_is_never_reset() {
        const SOCKETS: usize = 99;
        const FRAME: usize = 16 * 1024;
        let each = (3 * ws::SESSION_INBOUND_BYTES / SOCKETS).next_multiple_of(FRAME);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let sink = listener.local_addr().unwrap();
        let received = Arc::new(AtomicUsize::new(0));
        let counting = received.clone();
        let _sink = tokio::spawn(async move {
            while let Ok((mut peer, _)) = listener.accept().await {
                let counting = counting.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0; 64 * 1024];
                    while let Ok(n @ 1..) = peer.read(&mut buf).await {
                        counting.fetch_add(n, Ordering::Relaxed);
                    }
                });
            }
        });
        let relay = relay(Config::default());
        let (address, _serving) = start(&relay, Options::default()).await;
        let mut client = connect(address).await;
        client.hello().await;

        let (mut windows, _) = tcp_connect_all(&mut client, 1..1 + SOCKETS as u32, sink).await;
        assert!(windows.values().all(|window| *window == STREAM_WINDOW as u64));
        let mut unsent: HashMap<u32, usize> = windows.keys().map(|stream| (*stream, each)).collect();
        let (mut sent, mut credited) = (0, 0);
        while sent < SOCKETS * each || credited < sent {
            for (stream, left) in windows.iter_mut() {
                let unsent = unsent.get_mut(stream).unwrap();
                while *left >= FRAME as u64 && *unsent > 0 {
                    client.frame(kind::DATA, *stream, &[7; FRAME]).await;
                    (*left, *unsent, sent) = (*left - FRAME as u64, *unsent - FRAME, sent + FRAME);
                }
            }
            match within(client.raw()).await {
                (kind::CREDIT, stream, amount) => {
                    let amount = credit(&amount);
                    let whole_chunks = amount.is_multiple_of(FRAME as u64);
                    assert!(whole_chunks && amount <= STREAM_WINDOW as u64, "a CREDIT of {amount}");
                    *windows.get_mut(&stream).unwrap() += amount;
                    credited += amount as usize;
                }
                (kind::RESET, stream, _) => panic!("the relay reset stream {stream} of an honest upload"),
                other => panic!("expected a CREDIT, got {other:?}"),
            }
        }
        assert_eq!(credited, sent);
        assert!(windows.values().all(|window| *window == STREAM_WINDOW as u64));
        within(async {
            while received.load(Ordering::Relaxed) < SOCKETS * each {
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
    }

    #[tokio::test]
    async fn a_new_tls_config_is_used_by_the_connections_accepted_after_it() {
        let (first, trusts_first) = certificate();
        let (second, trusts_second) = certificate();
        let (renew, tls) = watch::channel(first);
        let relay = relay(Config::default());
        let (address, _serving) = start(&relay, Options { tls: Some(tls), http: None }).await;
        let mut before = upgrade(tls_connect(address, &trusts_first).await.unwrap()).await;

        renew.send(second).unwrap();
        upgrade(tls_connect(address, &trusts_second).await.unwrap()).await.hello().await;
        assert!(tls_connect(address, &trusts_first).await.is_err());
        before.hello().await;
    }

    // As a client of any version reads it (spec/protocol.md, What every version keeps): a binary message of DATA (1)
    // on stream 0 that holds a `Bye`, of type 0x21, its length, its code, then the reason.
    #[tokio::test]
    async fn a_refused_admission_reaches_the_client_as_a_bye_then_a_close_with_the_session_code_and_message() {
        let policy = Basic { max_sessions: 0, ..Basic::default() };
        let refusal = policy.admit(IpAddr::from([127, 0, 0, 1])).unwrap_err();
        let relay = Relay::new(policy, Config::default());
        let (address, _serving) = start(&relay, Options::default()).await;
        let mut client = connect(address).await;
        let reason = refusal.message.as_bytes();
        let mut bye = vec![1, 0, 0, 0, 0, 0x21];
        bye.extend_from_slice(&(4 + reason.len() as u32).to_be_bytes());
        bye.extend_from_slice(&close::SESSION_LIMIT.to_be_bytes());
        bye.extend_from_slice(reason);
        let first = within(async {
            loop {
                if let Message::Binary(data) = client.ws.next().await.expect("an open WebSocket").unwrap() {
                    return data;
                }
            }
        })
        .await;
        assert_eq!(first[..], bye[..]);
        let close = client.closed().await;
        assert_eq!(u16::from(close.code), 4003);
        assert_eq!(close.reason.as_str(), refusal.message);
    }

    #[tokio::test]
    async fn a_stop_past_its_grace_says_bye_with_restarting_before_the_close() {
        let relay = relay(Config::default());
        let (address, _serving) = start(&relay, Options::default()).await;
        let mut client = connect(address).await;
        client.hello().await;
        let stopping = tokio::spawn({
            let relay = relay.clone();
            async move { relay.stop(Duration::from_millis(100)).await }
        });
        assert_eq!(client.next().await, Received::Control(RelayPacket::Draining));
        let bye = RelayPacket::Bye { code: close::RESTARTING, reason: STOPPING.into() };
        assert_eq!(client.next().await, Received::Control(bye));
        let close = client.closed().await;
        assert_eq!((u16::from(close.code), close.reason.as_str()), (4004, STOPPING));
        within(stopping).await.unwrap();
    }

    #[tokio::test]
    async fn a_session_ends_as_closed_after_the_client_s_websocket_close_and_as_lost_without_one() {
        let relay = relay(Config::default());
        let (address, _serving) = start(&relay, Options::default()).await;
        let counted = |expected: [u64; 2]| {
            let relay = relay.clone();
            within(async move {
                let ends = [Counter::SessionsEndedClosed, Counter::SessionsEndedLost];
                while ends.map(|end| relay.metrics().get(end)) != expected {
                    sleep(Duration::from_millis(1)).await;
                }
            })
        };
        for (closes, expected) in [(true, [1, 0]), (false, [1, 1])] {
            let mut client = connect(address).await;
            client.hello().await;
            client.send(ClientPacket::AuthClear { id: 1 }).await;
            assert_eq!(client.next().await, Received::Control(RelayPacket::Ok { id: 1 }));
            if closes {
                within(client.ws.close(None)).await.unwrap();
            }
            drop(client);
            counted(expected).await;
        }
    }

    /// A listener that takes every connection and reads nothing from it: its address.
    async fn holds_connections() -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let mut peers = Vec::new();
            while let Ok((peer, _)) = listener.accept().await {
                peers.push(peer);
            }
        });
        address
    }

    // However the client's side ends a session, the relay's sum gives back what the session's pool held.
    #[tokio::test]
    async fn a_session_s_held_upload_goes_back_when_its_client_closes_or_is_lost() {
        let relay = Relay::new(HoldingLongUploads::for_good(), Config::default());
        let (address, _serving) = start(&relay, Options::default()).await;
        let destination = holds_connections().await;
        let mut clients = Vec::new();
        for _ in 0..2 {
            let mut client = connect(address).await;
            client.hello().await;
            let (_, stream, _, _) = client.tcp_connect(destination).await;
            for _ in 0..4 {
                client.frame(kind::DATA, stream, &[7; 16 * 1024]).await;
            }
            clients.push(client);
        }
        let holding = || relay.metrics().held_upload_sessions();
        settled("every session holding", || holding() == 2).await;

        let mut closing = clients.remove(0);
        within(closing.ws.close(None)).await.unwrap();
        settled("a session its client closed", || holding() == 1).await;
        drop(clients);
        settled("a session whose client was lost", || holding() == 0).await;
        assert_eq!(relay.metrics().held_upload_bytes(), 0);
        let ends = [Counter::SessionsEndedClosed, Counter::SessionsEndedLost];
        assert_eq!(ends.map(|end| relay.metrics().get(end)), [1, 1]);
    }

    // Over the relay's budget, a session over its share resets the stream that holds the most of its pool, though it
    // is the newest and as backlogged as the others, until the session is at or under its share, and a session at or
    // under its share loses nothing.
    #[tokio::test]
    async fn a_session_over_its_share_of_the_budget_resets_the_stream_that_holds_the_most() {
        const FRAME: usize = 16 * 1024;
        let config = Config { max_held_upload_bytes: 64 * FRAME as u64, ..Config::default() };
        let relay = Relay::new(HoldingLongUploads::for_good(), config);
        let (address, _serving) = start(&relay, Options::default()).await;
        let destination = holds_connections().await;
        // the policy holds the first frame a socket reads, and the session's pool what comes after it
        let mut over = connect(address).await;
        over.hello().await;
        let (_, sockets) = tcp_connect_all(&mut over, 1..4, destination).await;
        let mut streams: Vec<_> = sockets.into_keys().collect();
        streams.sort();
        for (&stream, frames) in streams.iter().zip([4, 12, 40]) {
            for _ in 0..frames {
                over.frame(kind::DATA, stream, &[7; FRAME]).await;
            }
        }
        let mut under = connect(address).await;
        under.hello().await;
        let (_, sockets) = tcp_connect_all(&mut under, 1..2, destination).await;
        let kept = *sockets.keys().next().unwrap();
        for _ in 0..25 {
            under.frame(kind::DATA, kept, &[7; FRAME]).await;
        }

        // 3 + 11 + 39 and 24 frames held, over a budget of 64: a share of 32, so the first resets its 39 frames
        let held = || relay.metrics().held_upload_bytes();
        let resets = || relay.metrics().get(Counter::WsHeldUploadResets);
        let mut reset = Vec::new();
        within(async {
            while held() != (3 + 11 + 24) * FRAME as u64 || resets() == 0 {
                if let Ok((kind::RESET, stream, _)) = timeout(Duration::from_millis(10), over.raw()).await {
                    reset.push(stream);
                }
            }
        })
        .await;
        assert_eq!((reset, resets()), (vec![streams[2]], 1));
        assert_eq!(relay.metrics().get(Counter::WsPoolResets), 0, "the session's own pool reset nothing");
        let watched = Instant::now();
        while watched.elapsed() < 2 * held::PERIOD {
            assert_eq!((held(), resets()), ((3 + 11 + 24) * FRAME as u64, 1));
            sleep(Duration::from_millis(20)).await;
        }
    }

    /// A destination that takes one connection and reads all of it: its address, the bytes it read so far, and how its
    /// reads end, with the bytes they read at a clean end or with the error at a reset.
    async fn far_end() -> (SocketAddr, Arc<AtomicUsize>, JoinHandle<io::Result<usize>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (address, read) = (listener.local_addr().unwrap(), Arc::new(AtomicUsize::new(0)));
        let reading = read.clone();
        let ends = tokio::spawn(async move {
            let (mut peer, _) = listener.accept().await.unwrap();
            let mut buf = vec![0; 64 * 1024];
            loop {
                match peer.read(&mut buf).await? {
                    0 => return Ok(reading.load(Ordering::SeqCst)),
                    n => reading.fetch_add(n, Ordering::SeqCst),
                };
            }
        });
        (address, read, ends)
    }

    /// What a client sends on a socket ahead of its frames: short enough that `HoldingLongUploads` lets it go.
    const HEAD: &[u8] = b"what reached the peer first";

    /// A socket of `client` to a [`far_end`] of its own, which read [`HEAD`] before the client sent `frames` frames of
    /// 16 KiB, one after the other: the socket's stream, what the far end read, and how its reads end.
    async fn sending<S: AsyncRead + AsyncWrite + Unpin>(
        client: &mut Client<S>,
        frames: usize,
    ) -> (u32, Arc<AtomicUsize>, JoinHandle<io::Result<usize>>) {
        let (remote, read, ends) = far_end().await;
        let (_, stream, _, _) = client.tcp_connect(remote).await;
        client.frame(kind::DATA, stream, HEAD).await;
        settled("the head at the far end", || read.load(Ordering::SeqCst) == HEAD.len()).await;
        for _ in 0..frames {
            client.frame(kind::DATA, stream, &[7; 16 * 1024]).await;
        }
        (stream, read, ends)
    }

    /// The payload of the next RESET frame on `stream`, past the frames of any other kind or stream.
    async fn reset_code<S: AsyncRead + AsyncWrite + Unpin>(client: &mut Client<S>, stream: u32) -> Vec<u8> {
        within(async {
            loop {
                if let (kind::RESET, on, code) = client.raw().await {
                    if on == stream {
                        return code;
                    }
                }
            }
        })
        .await
    }

    /// Whether the far end of a socket the relay reset read `HEAD`, which reached it before the reset, and then the
    /// reset, never a clean end: what it read, and how its reads ended.
    async fn reset_after_the_head(read: &AtomicUsize, ends: JoinHandle<io::Result<usize>>) -> (bool, String) {
        let ended = within(ends).await.unwrap();
        let read = read.load(Ordering::SeqCst);
        let reset = matches!(&ended, Err(failure) if failure.kind() == io::ErrorKind::ConnectionReset);
        (reset && read == HEAD.len(), format!("{read} bytes, then {ended:?}"))
    }

    /// The streams the relay reset for the budget over the WebSocket and over WebTransport, and for a full pool.
    fn resets<P: Policy>(relay: &Relay<P>) -> [u64; 3] {
        let counters = [Counter::WsHeldUploadResets, Counter::HeldUploadResets, Counter::WsPoolResets];
        counters.map(|counter| relay.metrics().get(counter))
    }

    // The stream a session over its share of the budget loses is reset at both ends at once, as over WebTransport,
    // though the socket's task waits on the policy with a frame it took: the client reads the code of a peer's reset,
    // and the peer what reached it before, then a reset, never a clean end, which would pass a cut upload for a whole
    // one. The WebSocket counter counts it once. A session at or under its share loses nothing, and neither do the
    // other sockets of the one over it.
    #[tokio::test]
    async fn the_stream_a_session_over_its_share_loses_is_reset_at_both_ends() {
        const FRAME: usize = 16 * 1024;
        let (policy, gate) = HoldingLongUploads::gated();
        let relay = Relay::new(policy, Config { max_held_upload_bytes: 64 * FRAME as u64, ..Config::default() });
        let (address, _serving) = start(&relay, Options::default()).await;
        let held = || relay.metrics().held_upload_bytes();
        // the policy holds the first frame a socket reads, and the session's pool what comes after it
        let mut over = connect(address).await;
        over.hello().await;
        let mut kept = vec![(4, sending(&mut over, 4).await), (12, sending(&mut over, 12).await)];
        let (lost, lost_read, lost_ends) = sending(&mut over, 40).await;
        settled("the frames of the first session held", || held() == (3 + 11 + 39) * FRAME as u64).await;
        let mut under = connect(address).await;
        under.hello().await;
        kept.push((25, sending(&mut under, 25).await));

        // 3 + 11 + 39 and 24 frames held, over a budget of 64: a share of 32, so the first resets its 39 frames
        let mut reset = Vec::new();
        within(async {
            while reset.is_empty() || held() != (3 + 11 + 24) * FRAME as u64 {
                if let Ok((kind::RESET, stream, code)) = timeout(Duration::from_millis(10), over.raw()).await {
                    reset.push((stream, code));
                }
            }
        })
        .await;
        let peer_reset = webvpn_proto::reset::PEER_RESET.to_be_bytes().to_vec();
        let watched = Instant::now();
        while watched.elapsed() < 2 * held::PERIOD {
            assert_eq!((held(), resets(&relay)), ((3 + 11 + 24) * FRAME as u64, [1, 0, 0]));
            if let Ok((kind::RESET, stream, code)) = timeout(Duration::from_millis(20), over.raw()).await {
                reset.push((stream, code));
            }
        }

        // the policy lets go what it held: the lost socket's task took a frame, and the others' too
        gate.send(true).unwrap();
        let (reset_after_the_head, read) = reset_after_the_head(&lost_read, lost_ends).await;
        assert!(reset_after_the_head, "the peer of the lost socket read {read}");
        assert_eq!(reset, [(lost, peer_reset)], "the streams reset, with their codes");
        for (frames, (_, read, ends)) in &kept {
            let all = HEAD.len() + frames * FRAME;
            settled("the frames of a socket kept at its peer", || read.load(Ordering::SeqCst) == all).await;
            assert!(!ends.is_finished(), "the peer of a socket kept read its end");
        }
        assert_eq!(resets(&relay), [1, 0, 0]);
    }

    // A client that sends past what the relay holds for one stream, 4 MiB, loses the socket as one over its share of
    // the budget does: its stream is reset with the code of a peer's reset, and the peer reads what reached it before,
    // then a reset. Nothing counts it.
    #[tokio::test]
    async fn a_stream_whose_client_sends_past_its_bound_is_reset_at_both_ends() {
        let (policy, gate) = HoldingLongUploads::gated();
        let relay = Relay::new(policy, Config::default());
        let (address, _serving) = start(&relay, Options::default()).await;
        let mut client = connect(address).await;
        client.hello().await;
        // the policy holds the first frame, and the stream the next 4 MiB of them, which leaves no room for the last
        let (stream, read, ends) = sending(&mut client, 1 + ws::INBOUND_STREAM_BYTES / (16 * 1024) + 1).await;
        let code = reset_code(&mut client, stream).await;

        gate.send(true).unwrap();
        let (reset_after_the_head, read) = reset_after_the_head(&read, ends).await;
        assert!(reset_after_the_head, "the peer read {read}");
        assert_eq!(code, webvpn_proto::reset::PEER_RESET.to_be_bytes());
        assert_eq!(resets(&relay), [0, 0, 0]);
    }

    // A session whose pool is full resets the stream that holds the most of it at both ends, as a session over its
    // share of the budget does: here a pool of 8 frames, 5 on one socket and 3 on another, whose next frame takes the
    // first one's room. The pool's counter counts it once, and the other socket loses nothing.
    #[tokio::test]
    async fn the_stream_a_full_pool_resets_is_reset_at_both_ends() {
        const FRAME: usize = 16 * 1024;
        let (policy, gate) = HoldingLongUploads::gated();
        let relay = Relay::new(policy, Config::default());
        let mut client = connect_with_pool(&relay, 1 << 20, 8 * FRAME).await;
        client.hello().await;
        // the policy holds the first frame a socket reads, and the pool what comes after it
        let (lost, lost_read, lost_ends) = sending(&mut client, 6).await;
        let (_, read, ends) = sending(&mut client, 5).await;
        let code = reset_code(&mut client, lost).await;

        gate.send(true).unwrap();
        let (reset_after_the_head, lost_read) = reset_after_the_head(&lost_read, lost_ends).await;
        assert!(reset_after_the_head, "the peer of the lost socket read {lost_read}");
        assert_eq!(code, webvpn_proto::reset::PEER_RESET.to_be_bytes());
        settled("the frames of the socket kept at its peer", || read.load(Ordering::SeqCst) == HEAD.len() + 5 * FRAME)
            .await;
        assert!(!ends.is_finished(), "the peer of the socket kept read its end");
        assert_eq!(resets(&relay), [0, 0, 1]);
    }

    // A session with no socket whose client sends requests and reads no answer leaves them unread on its control
    // stream once its answers wait on the client, and the relay counts what that stream holds toward its budget.
    #[tokio::test]
    async fn a_session_with_no_socket_counts_the_requests_its_client_left_unread() {
        // 3.24 MB of requests of 9 bytes, under the 4 MiB the control stream may hold unread
        const MESSAGES: u32 = 60;
        const REQUESTS: u32 = 6000;
        let relay = relay(Config::default());
        let (address, _serving) = start(&relay, Options::default()).await;
        // a client that takes in little, so that the relay's answers soon wait on it
        let socket = TcpSocket::new_v4().unwrap();
        socket.set_recv_buffer_size(4096).unwrap();
        let mut client = upgrade(within(socket.connect(address)).await.unwrap()).await;
        client.hello().await;
        for message in 0..MESSAGES {
            let mut requests = Vec::new();
            for id in message * REQUESTS..(message + 1) * REQUESTS {
                ClientPacket::AuthClear { id }.encode(&mut requests);
            }
            client.frame(kind::DATA, CONTROL_STREAM, &requests).await;
        }
        settled("the requests left unread counted", || relay.metrics().held_upload_bytes() >= 1 << 20).await;
    }

    #[tokio::test]
    async fn serve_ends_with_the_stop_and_a_connection_waiting_for_it_then_is_dropped() {
        let relay = relay(Config::default());
        let (_, serving) = start(&relay, Options::default()).await;
        within(relay.stop(Duration::ZERO)).await;
        within(serving).await.unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let waiting = within(TcpStream::connect(listener.local_addr().unwrap())).await.unwrap();
        within(serve(relay, listener, Options::default())).await;
        let upgrade = within(tokio_tungstenite::client_async("ws://localhost/", waiting)).await;
        assert!(upgrade.is_err(), "a connection was upgraded after the stop");
    }

    #[tokio::test]
    async fn two_relays_on_ports_the_system_picked_serve_and_stop_apart() {
        let (one, two) = (relay(Config::default()), relay(Config::default()));
        let (at_one, serving_one) = start(&one, Options::default()).await;
        let (at_two, serving_two) = start(&two, Options::default()).await;
        assert_ne!(at_one.port(), at_two.port());
        a_whole_session(&mut connect(at_one).await).await;
        a_whole_session(&mut connect(at_two).await).await;

        within(two.stop(Duration::ZERO)).await;
        within(serving_two).await.unwrap();
        assert!(!one.stopping());
        a_whole_session(&mut connect(at_one).await).await;
        assert!(!serving_one.is_finished());
        let sessions = |relay: &Relay<Basic>| relay.metrics().get(Counter::WsSessions);
        assert_eq!((sessions(&one), sessions(&two)), (2, 1));
    }

    #[tokio::test]
    async fn a_connection_that_sends_nothing_is_dropped_at_the_setup_deadline_and_frees_its_place() {
        let setup_timeout = Duration::from_millis(500);
        let relay = relay(Config { max_pending_sessions: 1, setup_timeout, ..Config::default() });
        let (address, _serving) = start(&relay, Options::default()).await;
        let began = Instant::now();
        let mut silent = within(TcpStream::connect(address)).await.unwrap();
        assert!(dropped(&mut silent).await);
        assert!(began.elapsed() >= setup_timeout);
        connect(address).await.hello().await;
    }

    #[tokio::test]
    async fn a_connection_finding_no_place_free_is_dropped_before_anything_is_read() {
        let relay = relay(Config { max_pending_sessions: 1, ..Config::default() });
        let (address, _serving) = start(&relay, Options::default()).await;
        let _holding = within(TcpStream::connect(address)).await.unwrap();
        // The setup's deadline is 15 seconds away, so an end within the wait comes before any read.
        let mut turned_away = within(TcpStream::connect(address)).await.unwrap();
        assert!(dropped(&mut turned_away).await);
    }

    #[tokio::test]
    async fn a_plain_request_gets_the_handler_s_body_or_a_404() {
        let load: Handler = Arc::new(|method: &str, path: &str| {
            (method == "GET" && path == "/load").then(|| r#"{"sessions":0}"#.to_owned())
        });
        let relay = relay(Config::default());
        let (address, _serving) = start(&relay, Options { tls: None, http: Some(load) }).await;
        let answer = ask(address, "GET /load?t=1 HTTP/1.1\r\nHost: relay\r\n\r\n").await;
        assert!(answer.starts_with("HTTP/1.1 200 OK\r\n"), "{answer}");
        for header in ["content-type: application/json", "access-control-allow-origin: *", "cache-control: no-store"] {
            assert!(answer.contains(&format!("\r\n{header}\r\n")), "{answer}");
        }
        assert!(answer.ends_with("\r\ncontent-length: 14\r\nconnection: close\r\n\r\n{\"sessions\":0}"), "{answer}");
        for request in ["GET /other HTTP/1.1\r\n\r\n", "POST /load HTTP/1.1\r\n\r\n"] {
            assert!(ask(address, request).await.starts_with("HTTP/1.1 404 Not Found\r\n"));
        }

        let (address, _serving) = start(&relay, Options::default()).await;
        assert!(ask(address, "GET /load HTTP/1.1\r\n\r\n").await.starts_with("HTTP/1.1 404 Not Found\r\n"));
    }

    #[tokio::test]
    async fn a_request_head_over_the_bound_is_refused() {
        let relay = relay(Config::default());
        let (address, _serving) = start(&relay, Options::default()).await;
        let filler = "a".repeat(MAX_REQUEST_HEAD_BYTES - 1024);
        let answer = ask(address, &format!("GET / HTTP/1.1\r\nx-filler: {filler}\r\n\r\n")).await;
        assert!(answer.starts_with("HTTP/1.1 404 Not Found\r\n"));

        let mut tcp = within(TcpStream::connect(address)).await.unwrap();
        let filler = "a".repeat(MAX_REQUEST_HEAD_BYTES);
        let _ = within(tcp.write_all(format!("GET / HTTP/1.1\r\nx-filler: {filler}\r\n").as_bytes())).await;
        // The setup's deadline is 15 seconds away, so an end within the wait is the bound's.
        assert!(dropped(&mut tcp).await);
    }

    #[tokio::test]
    async fn a_client_that_reads_nothing_loses_its_connection_a_second_after_its_session_ends() {
        let source = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let remote = source.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut peer, _) = source.accept().await.unwrap();
            let _ = peer.write_all(&vec![0; 2 << 20]).await;
        });
        // Small socket buffers on both sides, so the relay's writer soon waits on a client that reads nothing.
        let socket = TcpSocket::new_v4().unwrap();
        socket.set_send_buffer_size(4096).unwrap();
        socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let listener = socket.listen(16).unwrap();
        let address = listener.local_addr().unwrap();
        let relay = relay(Config::default());
        tokio::spawn(serve(relay.clone(), listener, Options::default()));
        let socket = TcpSocket::new_v4().unwrap();
        socket.set_recv_buffer_size(4096).unwrap();
        let mut client = upgrade(within(socket.connect(address)).await.unwrap()).await;
        client.hello().await;
        client.send(ClientPacket::TcpConnect { id: 1, remote }).await;

        // The relay read far more of the peer than both socket buffers hold. Linux keeps them that small, and there,
        // ahead of a client that reads nothing, the relay reads one read of the peer, 64 KiB: the stream's share of the
        // bulk lane keeps the rest of its window in the peer's socket.
        let down = || relay.metrics().get(Counter::BytesDown);
        for _ in 0..100 {
            if down() >= 64 * 1024 {
                break;
            }
            sleep(Duration::from_millis(20)).await;
        }
        assert!(down() >= 64 * 1024);
        // The read stops short of the stream's window: the stream's share of the lane stays full, so the writer takes
        // no more of its frames, and waits on the client.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            let (mut last, mut still) = (down(), 0);
            while still < 5 {
                sleep(Duration::from_millis(20)).await;
                let now = down();
                still = if now == last { still + 1 } else { 0 };
                last = now;
            }
            let window = 1 << 20;
            assert!(last < window, "the relay read {last} bytes of the peer");
        }

        // The close ends the session. Stopping the writer then closes the connection, and the relay resets it at the
        // next byte the client writes, which the write after that meets.
        within(client.ws.send(Message::Close(None))).await.unwrap();
        let began = Instant::now();
        let tcp = client.ws.get_mut();
        let mut writes = 0;
        while writes < 100 && within(tcp.write_all(b"x")).await.is_ok() {
            writes += 1;
            sleep(Duration::from_millis(50)).await;
        }
        assert!(writes < 100, "the connection outlived its session by 5 seconds");
        // The writer's second, and not a second wait after it.
        assert!(began.elapsed() < Duration::from_millis(1500), "the connection lasted {:?}", began.elapsed());
    }

    #[tokio::test]
    async fn a_stop_returns_once_the_bye_and_the_close_reached_a_client_that_reads_slowly() {
        // The relay runs on a runtime of its own, shut down as soon as its stop returns, as a program ends after it.
        let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
        let source = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let remote = source.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut peer, _) = source.accept().await.unwrap();
            let _ = peer.write_all(&vec![0; 2 << 20]).await;
            let _ = peer.read(&mut [0; 1]).await;
        });
        let relay = relay(Config::default());
        let address = runtime
            .spawn({
                let relay = relay.clone();
                async move {
                    let socket = TcpSocket::new_v4().unwrap();
                    socket.set_send_buffer_size(4096).unwrap();
                    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
                    let listener = socket.listen(16).unwrap();
                    let address = listener.local_addr().unwrap();
                    tokio::spawn(serve(relay, listener, Options::default()));
                    address
                }
            })
            .await
            .unwrap();
        let socket = TcpSocket::new_v4().unwrap();
        socket.set_recv_buffer_size(4096).unwrap();
        let mut client = upgrade(within(socket.connect(address)).await.unwrap()).await;
        client.hello().await;
        client.send(ClientPacket::TcpConnect { id: 1, remote }).await;
        // The relay read far more of the peer than both socket buffers hold. Where the kernel keeps them that small, as
        // Linux does, the relay's writer then waits on the client.
        let enough = || relay.metrics().get(Counter::BytesDown) >= 64 * 1024;
        for _ in 0..100 {
            if enough() {
                break;
            }
            sleep(Duration::from_millis(20)).await;
        }
        assert!(enough());

        // The client reads again a moment into the stop, well within the second the writer is given.
        let reading = tokio::spawn(async move {
            sleep(Duration::from_millis(300)).await;
            let (mut control, mut bye) = (Vec::new(), None);
            loop {
                match within(client.ws.next()).await {
                    Some(Ok(Message::Binary(data))) => {
                        let Some((kind::DATA, CONTROL_STREAM, payload)) = mux::decode(&data) else { continue };
                        control.extend_from_slice(payload);
                        while let Some((packet, taken)) = RelayPacket::decode(&control).unwrap() {
                            control.drain(..taken);
                            if let RelayPacket::Bye { code, .. } = packet {
                                bye = Some(code);
                            }
                        }
                    }
                    Some(Ok(Message::Close(frame))) => return (bye, frame.map(|frame| u16::from(frame.code))),
                    Some(Ok(_)) => {}
                    None | Some(Err(_)) => return (bye, None),
                }
            }
        });
        within(runtime.spawn(async move { relay.stop(Duration::ZERO).await })).await.unwrap();
        runtime.shutdown_background();
        assert_eq!(within(reading).await.unwrap(), (Some(close::RESTARTING), Some(4004)));
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[tokio::test]
    async fn bound_unsent_sets_the_bound_on_a_connection() {
        use std::os::fd::AsRawFd;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let _client = within(TcpStream::connect(listener.local_addr().unwrap())).await.unwrap();
        let (tcp, _) = within(listener.accept()).await.unwrap();
        bound_unsent(&tcp);
        let (mut value, mut size): (libc::c_int, _) = (0, size_of::<libc::c_int>() as libc::socklen_t);
        let (fd, option) = (tcp.as_raw_fd(), libc::TCP_NOTSENT_LOWAT);
        // SAFETY: `tcp` is an open socket, and `value` is a c_int of `size` bytes that outlives the call.
        let read = unsafe { libc::getsockopt(fd, libc::IPPROTO_TCP, option, (&raw mut value).cast(), &mut size) };
        assert_eq!((read, value), (0, UNSENT_BOUND_BYTES));
    }

    /// A `SOL_SOCKET` option of the connection.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn socket_option(tcp: &TcpStream, option: libc::c_int) -> libc::c_int {
        use std::os::fd::AsRawFd;
        let (mut value, mut size): (libc::c_int, _) = (0, size_of::<libc::c_int>() as libc::socklen_t);
        // SAFETY: `tcp` is an open socket, and `value` is a c_int of `size` bytes that outlives the call.
        let read = unsafe {
            libc::getsockopt(tcp.as_raw_fd(), libc::SOL_SOCKET, option, (&raw mut value).cast(), &mut size)
        };
        assert_eq!(read, 0);
        value
    }

    /// A connection accepted from `listener`, and its client.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    async fn accept_one(listener: &TcpListener) -> (TcpStream, TcpStream) {
        let client = within(TcpStream::connect(listener.local_addr().unwrap())).await.unwrap();
        let (tcp, _) = within(listener.accept()).await.unwrap();
        (tcp, client)
    }

    /// Waits until `bytes` wait in the connection's receive queue.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    async fn until_queued(tcp: &TcpStream, bytes: libc::c_int) {
        use std::os::fd::AsRawFd;
        within(async {
            loop {
                let mut queued: libc::c_int = 0;
                // SAFETY: `tcp` is an open socket, and `queued` is the c_int FIONREAD writes, which outlives the call.
                assert_eq!(unsafe { libc::ioctl(tcp.as_raw_fd(), libc::FIONREAD, &raw mut queued) }, 0);
                if queued == bytes {
                    return;
                }
                sleep(Duration::from_millis(1)).await;
            }
        })
        .await;
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[tokio::test]
    async fn a_connection_from_a_raised_listener_has_a_larger_receive_buffer_and_a_mark_of_1() {
        let raised = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let plain = TcpListener::bind("127.0.0.1:0").await.unwrap();
        raise_receive_buffer(&raised);
        let ((tcp, _client), (other, _other_client)) = (accept_one(&raised).await, accept_one(&plain).await);
        reset_receive_mark(&tcp);
        let (buffer, default) = (socket_option(&tcp, libc::SO_RCVBUF), socket_option(&other, libc::SO_RCVBUF));
        println!("a connection's receive buffer: {buffer} bytes from a raised listener, {default} from a plain one");
        assert_eq!(socket_option(&tcp, libc::SO_RCVLOWAT), 1);
        // Nothing is raised where a connection already starts with the buffer the raise asks for, or where half of the
        // last value of tcp_rmem caps the raise at what a connection starts with. Without that file, no cap is known.
        let last = std::fs::read_to_string("/proc/sys/net/ipv4/tcp_rmem").ok();
        let last = last.and_then(|values| values.split_whitespace().last()?.parse::<libc::c_int>().ok());
        let target = 2 * last.map_or(RECEIVE_START_BYTES, |last| RECEIVE_START_BYTES.min(last / 2));
        assert!(buffer > default || default >= target);
    }

    // The buffer is the listener's, the same for every connection whatever its client sends first. Raised on the
    // connection itself, the kernel sizes it by the memory the last segment took for each byte, and a short first
    // segment gives a larger one.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[tokio::test]
    async fn a_raised_listener_gives_each_connection_the_same_receive_buffer_whatever_its_client_sent_first() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        raise_receive_buffer(&listener);
        let (silent, _silent_client) = accept_one(&listener).await;
        let (spoken, mut client) = accept_one(&listener).await;
        within(client.write_all(&[7; 600])).await.unwrap();
        until_queued(&spoken, 600).await;
        reset_receive_mark(&silent);
        reset_receive_mark(&spoken);
        let (nothing, short) = (socket_option(&silent, libc::SO_RCVBUF), socket_option(&spoken, libc::SO_RCVBUF));
        println!("a connection's receive buffer: {nothing} bytes when its client sent nothing, {short} after 600");
        assert_eq!(nothing, short);
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[tokio::test]
    async fn reset_receive_mark_wakes_the_reader_for_bytes_that_came_at_the_raised_mark() {
        use std::os::fd::AsRawFd;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        // The listener as it stands between the two calls of raise_receive_buffer: what it accepts takes the mark.
        set_receive_mark(listener.as_raw_fd(), RECEIVE_START_BYTES);
        let (mut tcp, mut client) = accept_one(&listener).await;
        // Tokio takes an accepted connection as readable until a read finds nothing.
        assert_eq!(tcp.try_read(&mut [0; 1]).unwrap_err().kind(), io::ErrorKind::WouldBlock);
        within(client.write_all(b"bytes")).await.unwrap();
        until_queued(&tcp, 5).await;
        // Queued under the raised mark, they leave the connection unreadable.
        assert!(timeout(Duration::from_millis(50), tcp.readable()).await.is_err());
        reset_receive_mark(&tcp);
        let mut read = [0; 5];
        timeout(Duration::from_secs(1), tcp.read_exact(&mut read)).await.expect("read within a second").unwrap();
        assert_eq!(&read, b"bytes");
    }

    #[test]
    fn requests_are_told_apart_by_their_upgrade_header_and_routed_by_method_and_path() {
        assert!(is_websocket_upgrade(
            b"GET / HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"
        ));
        assert!(is_websocket_upgrade(b"GET / HTTP/1.1\r\nUpGrAdE: WebSocket\r\n\r\n"));
        let probe: &[u8] = b"GET /load HTTP/1.1\r\nHost: x\r\n\r\n";
        assert!(!is_websocket_upgrade(probe));
        assert_eq!(request_line(probe), Some(("GET", "/load")));
        assert_eq!(request_line(b"GET /load?t=123 HTTP/1.1\r\n\r\n"), Some(("GET", "/load")));
        assert_eq!(request_line(b"POST /load HTTP/1.1\r\n\r\n"), Some(("POST", "/load")));
        assert_eq!(request_line(b"GET\r\n\r\n"), None);
    }

    #[tokio::test]
    async fn prefixed_replays_the_head_before_the_inner_stream() {
        let (mut far, near) = tokio::io::duplex(64);
        far.write_all(b"tail").await.unwrap();
        let mut stream = Prefixed { head: Bytes::from_static(b"head-"), inner: near };
        let mut out = [0; 9];
        within(stream.read_exact(&mut out)).await.unwrap();
        assert_eq!(&out, b"head-tail");
    }

    #[tokio::test]
    async fn read_head_keeps_the_bytes_past_the_blank_line_for_the_upgrade() {
        let (mut far, mut near) = tokio::io::duplex(64);
        far.write_all(b"GET / HTTP/1.1\r\n\r\nextra").await.unwrap();
        assert_eq!(within(read_head(&mut near)).await.unwrap(), b"GET / HTTP/1.1\r\n\r\nextra");
    }

    #[tokio::test]
    async fn an_ip_tunnel_opens_its_stream_as_type_2_and_carries_a_packet_each_way() {
        let forwarder = Arc::new(TestForwarder::new(1500, 1));
        let relay = relay(Config { forwarder: Some(forwarder.clone()), ..Config::default() });
        let (address, _serving) = start(&relay, Options::default()).await;
        let mut client = connect(address).await;
        let Received::Control(RelayPacket::Hello(hello)) = client.next().await else { panic!("the relay's hello") };
        assert_ne!(hello.features & features::IP, 0);
        client.send(ClientPacket::Hello(Hello::new(0, "client under test"))).await;

        client.send(ClientPacket::IpOpen { id: 1 }).await;
        let (mut tunnel, mut stream, mut id) = (None, None, Vec::new());
        while tunnel.is_none() || id.len() < 4 {
            match client.next().await {
                Received::Control(RelayPacket::IpTunnel { id: 1, socket, mtu: 1500, ipv4, ipv6, .. }) => {
                    assert_eq!((ipv4, ipv6), (Some(CLIENT_V4), Some(CLIENT_V6)));
                    tunnel = Some(socket);
                }
                Received::Frame(kind::OPEN, opened, payload) => {
                    assert_eq!(payload, [stream_type::IP]);
                    stream = Some(opened);
                }
                Received::Frame(kind::DATA, on, payload) if Some(on) == stream => id.extend(payload),
                other => panic!("expected the tunnel and its stream, got {other:?}"),
            }
        }
        let (tunnel, stream) = (tunnel.unwrap(), stream.unwrap());
        assert_eq!(id, tunnel.to_be_bytes());

        let up = v4(CLIENT_V4, [192, 0, 2, 7].into(), 17, 0, &[], &ports(53));
        let mut frame = Vec::new();
        ip::encode(&up, &mut frame);
        client.frame(kind::DATA, stream, &frame).await;
        assert_eq!(forwarder.sent(1).await, [up]);

        let down = v4([192, 0, 2, 7].into(), CLIENT_V4, 17, 0, &[], &ports_back(53));
        assert!(forwarder.deliver(0, down.clone()));
        let mut frame = Vec::new();
        ip::encode(&down, &mut frame);
        assert_eq!(client.data(stream, frame.len()).await, frame);

        client.send(ClientPacket::IpClose { id: 2, socket: tunnel }).await;
        loop {
            match client.next().await {
                Received::Control(packet) => {
                    assert_eq!(packet, RelayPacket::Ok { id: 2 });
                    break;
                }
                Received::Frame(..) => {}
            }
        }
        assert_eq!(forwarder.held(), 0);
    }

    #[tokio::test]
    async fn a_udp_socket_s_datagrams_reach_a_websocket_client_whole_and_in_order() {
        let relay = relay(Config::default());
        let (address, _serving) = start(&relay, Options::default()).await;
        let mut client = connect(address).await;
        client.hello().await;

        client.send(ClientPacket::UdpBind { id: 1, local: "127.0.0.1:0".parse().unwrap() }).await;
        let (mut socket, mut local, mut stream, mut id) = (None, None, None, Vec::new());
        while socket.is_none() || id.len() < 4 {
            match client.next().await {
                Received::Control(RelayPacket::Socket { id: 1, socket: s, local: l, .. }) => {
                    socket = Some(s);
                    local = Some(l);
                }
                Received::Frame(kind::OPEN, opened, payload) => {
                    assert_eq!(payload, [stream_type::UDP_DOWNLOAD]);
                    stream = Some(opened);
                }
                Received::Frame(kind::DATA, on, payload) if Some(on) == stream => {
                    client.frame(kind::CREDIT, on, &(payload.len() as u32).to_be_bytes()).await;
                    id.extend(payload);
                }
                other => panic!("expected the socket and its stream, got {other:?}"),
            }
        }
        let (socket, local, stream) = (socket.unwrap(), local.unwrap(), stream.unwrap());
        assert_eq!(id, socket.to_be_bytes());
        client.send(ClientPacket::UdpSetOption { id: 2, socket, option: UdpOption::RecvBufferSize(256 * 1024) }).await;
        assert_eq!(client.next().await, Received::Control(RelayPacket::Ok { id: 2 }));

        let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_address = peer.local_addr().unwrap();
        let mut buf = Vec::new();
        let mut seq = 0u32;
        for _round in 0..4 {
            let mut expected = Vec::with_capacity(50);
            for _ in 0..50 {
                let size = 100 + ((seq as usize * 197) % 7901);
                let mut payload = vec![(seq & 0xff) as u8; size];
                payload[..4].copy_from_slice(&seq.to_be_bytes());
                peer.send_to(&payload, local).await.unwrap();
                expected.push(payload);
                seq += 1;
            }
            for want in expected {
                while buf.len() < 4 {
                    match client.next().await {
                        Received::Frame(kind::DATA, on, payload) if on == stream => {
                            client.frame(kind::CREDIT, on, &(payload.len() as u32).to_be_bytes()).await;
                            buf.extend(payload);
                        }
                        other => panic!("expected DATA on stream {stream}, got {other:?}"),
                    }
                }
                let frame_len = u32::from_be_bytes(buf[..4].try_into().unwrap()) as usize;
                while buf.len() < 4 + frame_len {
                    match client.next().await {
                        Received::Frame(kind::DATA, on, payload) if on == stream => {
                            client.frame(kind::CREDIT, on, &(payload.len() as u32).to_be_bytes()).await;
                            buf.extend(payload);
                        }
                        other => panic!("expected DATA on stream {stream}, got {other:?}"),
                    }
                }
                let packet = UdpPacket::decode(&buf[4..4 + frame_len]).unwrap();
                assert_eq!((packet.socket, packet.remote), (socket, Some(peer_address)));
                assert_eq!(packet.data, want.as_slice());
                buf.drain(..4 + frame_len);
            }
        }
        assert!(buf.is_empty());
    }

    /// The answer to the packet [`Client::ip_open`] sent, `bytes` long, holding `index` past its header.
    fn tunnel_answer(index: u16, bytes: usize) -> Vec<u8> {
        let mut payload = ports_back(53);
        payload.extend(index.to_be_bytes());
        payload.resize(bytes - 20, 0);
        v4([192, 0, 2, 7].into(), CLIENT_V4, 17, 0, &[], &payload)
    }

    /// What a test's connection holds unread each way, as a short socket buffer.
    const SLOW_CONNECTION: usize = 16 * 1024;
    const TUNNEL_PACKET: usize = 1400;
    /// A packet as the tunnel's stream carries it, behind its 2 bytes of length.
    const TUNNEL_FRAME: usize = 2 + TUNNEL_PACKET;
    /// A tunnel's queue toward its client (`QUEUE_BYTES` in tunnel.rs).
    const TUNNEL_QUEUE: usize = 64 * 1024;
    /// What the bulk lane held of a tunnel while each of its packets was a frame of the mux: 64 of them, each with
    /// the mux's 5 bytes and up to 14 of the WebSocket's.
    const LANE_OF_PACKETS: usize = 64 * (TUNNEL_FRAME + 5 + 14);
    /// The most a frame of the mux carries (`MAX_DATA_PAYLOAD` in ws.rs), which a write of a tunnel now fills.
    const MUX_FRAME: usize = 16 * 1024;

    // A tunnel writes up to a frame of the mux at once, and the lane counts frames: without a share of it in bytes a
    // tunnel filled the lane's 64 frames with 16 KiB each, and a slow client had 1 MiB of it waiting where it had
    // 171 KB while each packet was a frame.
    #[tokio::test(start_paused = true)]
    async fn a_slow_websocket_client_holds_no_more_of_a_tunnel_than_its_queue_and_its_share_of_the_lane() {
        const ROUNDS: usize = 300;
        let forwarder = Arc::new(TestForwarder::new(1500, 1));
        let relay = relay(Config { forwarder: Some(forwarder.clone()), ..Config::default() });
        let mut client = connect_holding(&relay, SLOW_CONNECTION).await;
        client.hello().await;
        let stream = client.ip_open(&forwarder).await;

        // The client reads nothing at first. One packet at a time, each given the time to go as far as it can, until
        // the tunnel's queue drops one: everything before it is held somewhere between the forwarder and the client.
        let dropped = || relay.metrics().get(Counter::IpDroppedQueueFull) as usize;
        let mut delivered = 0;
        while dropped() == 0 {
            assert!(delivered < 1000, "1000 packets and no drop: the tunnel holds over {} bytes", delivered * 1400);
            assert!(forwarder.deliver(0, tunnel_answer(delivered as u16, TUNNEL_PACKET)));
            delivered += 1;
            settled("the forwarder's channel", || forwarder.waiting(0) == 0).await;
            sleep(Duration::from_millis(1)).await;
        }
        let stalled = (delivered - dropped()) * TUNNEL_FRAME;

        // Then it reads slowly, a frame at a time with its credit, while packets keep coming faster than it reads: as
        // a download through the tunnel does on a slow link, whose sender fills the queue until it loses a packet.
        let mut received = 0;
        for _ in 0..ROUNDS {
            let payload = client.credited(stream).await;
            received += payload.len();
            for _ in 0..payload.len().div_ceil(TUNNEL_FRAME) + 2 {
                assert!(forwarder.deliver(0, tunnel_answer(delivered as u16, TUNNEL_PACKET)));
                delivered += 1;
            }
            settled("the forwarder's channel", || forwarder.waiting(0) == 0).await;
            sleep(Duration::from_millis(1)).await;
        }
        let held = (delivered - dropped()) * TUNNEL_FRAME - received;

        // What it held while each packet was a frame: the tunnel's queue, the lane full of packets, the connection's
        // buffer, and a packet in the hand of the mux's writer and one in the tunnel's.
        let before = TUNNEL_QUEUE + LANE_OF_PACKETS + SLOW_CONNECTION + 2 * (TUNNEL_FRAME + 5 + 14);
        assert!(stalled <= before, "the tunnel held {stalled} bytes toward a client that read nothing, over {before}");
        // Toward a client that reads, the frames are full: the tunnel's share of the lane (80 KiB) and the frame that
        // may pass it, and in the hand of the mux's writer a frame where it was a packet.
        let bound = TUNNEL_QUEUE + (5 + 1 + 1) * (MUX_FRAME + 5 + 14) + SLOW_CONNECTION;
        assert!(held <= bound, "the tunnel holds {held} bytes toward a client that reads slowly, over {bound}");
    }

    // The same client, on a link that carries 2 MB a second (16 Mbit/s), while 3,000 packets a second come, twice what
    // the link carries: a packet waits behind what the relay holds for the tunnel, and no longer than it did while
    // each packet was a frame.
    #[tokio::test(start_paused = true)]
    async fn a_packet_toward_a_slow_websocket_client_waits_no_longer_than_its_queue_and_a_lane_of_packets() {
        const LINK: usize = 2_000_000;
        const SENDING: Duration = Duration::from_secs(3);
        let forwarder = Arc::new(TestForwarder::new(1500, 1));
        let relay = relay(Config { forwarder: Some(forwarder.clone()), ..Config::default() });
        let mut client = connect_holding(&relay, SLOW_CONNECTION).await;
        client.hello().await;
        let stream = client.ip_open(&forwarder).await;

        // the sender: 3 packets each millisecond, each noted with the time it was handed over
        let start = Instant::now();
        let count = 3 * SENDING.as_millis() as usize;
        let sender = forwarder.clone();
        tokio::spawn(async move {
            for index in 0..count {
                sleep_until(start + Duration::from_millis(index as u64 / 3)).await;
                sender.deliver(0, tunnel_answer(index as u16, TUNNEL_PACKET));
            }
        });

        // the client: reads a frame, credits it, and waits for as long as its link takes to carry it
        let (mut read, mut bytes, mut waits) = (0, Vec::new(), Vec::new());
        while start.elapsed() < SENDING {
            let payload = client.credited(stream).await;
            read += payload.len();
            bytes.extend(payload);
            while let Some((packet, taken)) = ip::decode(&bytes).map(|(packet, taken)| (packet.to_vec(), taken)) {
                bytes.drain(..taken);
                let sent = Duration::from_millis(u64::from(u16::from_be_bytes([packet[28], packet[29]])) / 3);
                // the packets sent in the last second, once the queues stood
                if sent >= SENDING - Duration::from_secs(1) {
                    waits.push(start.elapsed() - sent);
                }
            }
            sleep_until(start + Duration::from_secs_f64(read as f64 / LINK as f64)).await;
        }
        waits.sort();
        let median = waits[waits.len() / 2];

        // What stood ahead of a packet while each was a frame, at the link's rate: the tunnel's queue, the lane full of
        // packets and the connection. A tenth more for the frame in the hand of the mux's writer, 16 KiB now.
        let ahead = TUNNEL_QUEUE + LANE_OF_PACKETS + SLOW_CONNECTION;
        let bound = Duration::from_secs_f64(ahead as f64 / LINK as f64 * 1.1);
        assert!(median <= bound, "a packet waits {median:?} at the median toward a slow client, over {bound:?}");
    }
}
