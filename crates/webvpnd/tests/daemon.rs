//! Whole relays started in this process on loopback, with ports the system picks, and the built program itself.

use std::env::VarError;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant};

use futures::{SinkExt, StreamExt};
use rustls_graviola::kx;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::Command;
use tokio::sync::oneshot;
use tokio::time::{sleep, timeout};
use tokio_rustls::client::TlsStream;
use tokio_rustls::rustls::crypto::ring::{self, kx_group};
use tokio_rustls::rustls::crypto::{CryptoProvider, SupportedKxGroup};
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::rustls::{ClientConfig, HandshakeKind, NamedGroup, RootCertStore};
use tokio_rustls::TlsConnector;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;
use webvpn_proto::mux::{self, kind, stream_type, CONTROL_STREAM};
use webvpn_proto::{close, features, ClientPacket, ErrorCode, Hello, RelayPacket};
use webvpn_server::webtransport::wtransport;
use webvpn_server::webtransport::wtransport::tls::{Sha256Digest, Sha256DigestFmt};
use webvpn_server::webtransport::wtransport::{Connection, Endpoint, Identity, RecvStream, SendStream};
use webvpn_server::Basic;
use webvpnd::{CertificateFiles, Daemon, Settings};

/// How long a test waits on the relay, or on the program, before it fails.
const WAIT: Duration = Duration::from_secs(5);
const LOCALHOST: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

async fn within<F: Future>(future: F) -> F::Output {
    timeout(WAIT, future).await.expect("done in time")
}

/// The default settings, on loopback ports the system picks, for a relay that may reach loopback.
fn settings() -> Settings {
    let mut settings = Settings::parse(|_| Err(VarError::NotPresent)).unwrap();
    settings.address = LOCALHOST;
    (settings.webtransport_port, settings.websocket_port, settings.http_port) = (0, 0, 0);
    settings.policy = Basic { allow_private_targets: true, ..settings.policy };
    settings
}

/// A certificate for `localhost` signed with its own key, written as a PEM pair in a directory of its own.
struct Pair {
    files: CertificateFiles,
    der: Vec<u8>,
    hash: Sha256Digest,
}

impl Pair {
    fn new(name: &str) -> Self {
        let directory = std::env::temp_dir().join(format!("webvpnd-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        let files = CertificateFiles { cert: directory.join("chain.pem"), key: directory.join("key.pem") };
        let mut pair = Self { files, der: Vec::new(), hash: Sha256Digest::new([0; 32]) };
        pair.renew();
        pair
    }

    /// Writes a new certificate and key over the files.
    // Not with wtransport's `store_pemfile`, whose write may land after it returned: it does not flush its file.
    fn renew(&mut self) {
        let identity = Identity::self_signed(["localhost"]).unwrap();
        let leaf = &identity.certificate_chain().as_slice()[0];
        std::fs::write(&self.files.key, identity.private_key().to_secret_pem()).unwrap();
        std::fs::write(&self.files.cert, leaf.to_pem()).unwrap();
        (self.der, self.hash) = (leaf.der().to_vec(), leaf.hash());
    }

    /// A TLS client that trusts this certificate and nothing else.
    fn trusted(&self) -> TlsConnector {
        self.trusted_offering(ring::DEFAULT_KX_GROUPS)
    }

    /// Such a client that offers these groups for the key exchange and no other.
    #[allow(deprecated)] // rustls deprecates *ring*'s provider for its own groups
    fn trusted_offering(&self, kx_groups: &[&'static dyn SupportedKxGroup]) -> TlsConnector {
        let mut roots = RootCertStore::empty();
        roots.add(self.der.clone().into()).unwrap();
        let provider = CryptoProvider { kx_groups: kx_groups.to_vec(), ..ring::default_provider() };
        let config = ClientConfig::builder_with_provider(Arc::new(provider)).with_safe_default_protocol_versions();
        TlsConnector::from(Arc::new(config.unwrap().with_root_certificates(roots).with_no_client_auth()))
    }
}

impl Drop for Pair {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(self.files.cert.parent().unwrap());
    }
}

/// A started relay serving the certificate `pair` holds.
async fn start(mut settings: Settings, pair: &Pair) -> Daemon {
    settings.certificate = Some(pair.files.clone());
    within(Daemon::start(settings)).await.unwrap()
}

async fn tls(port: u16, connector: &TlsConnector) -> std::io::Result<TlsStream<TcpStream>> {
    let tcp = within(TcpStream::connect((LOCALHOST, port))).await?;
    within(connector.connect(ServerName::try_from("localhost").unwrap(), tcp)).await
}

/// Sends `GET path` and reads the whole answer: its head in lower case, and its body.
async fn get<S: AsyncRead + AsyncWrite + Unpin>(mut stream: S, path: &str) -> (String, String) {
    let request = format!("GET {path} HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\r\n");
    within(stream.write_all(request.as_bytes())).await.unwrap();
    let mut answer = String::new();
    within(stream.read_to_string(&mut answer)).await.unwrap();
    let (head, body) = answer.split_once("\r\n\r\n").expect("a whole answer");
    (head.to_ascii_lowercase(), body.to_owned())
}

/// `GET path` on the plain HTTP listener.
async fn http(port: u16, path: &str) -> (String, String) {
    get(within(TcpStream::connect((LOCALHOST, port))).await.unwrap(), path).await
}

fn status(head: &str) -> &str {
    head.lines().next().unwrap()
}

/// A local server that sends back what it reads.
async fn echo() -> SocketAddr {
    let listener = TcpListener::bind((LOCALHOST, 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut peer, _) = listener.accept().await.unwrap();
        let (mut from, mut to) = peer.split();
        let _ = tokio::io::copy(&mut from, &mut to).await;
    });
    address
}

/// A client's session over the WebSocket mux.
struct Mux {
    ws: WebSocketStream<TlsStream<TcpStream>>,
    /// Control stream bytes not decoded yet.
    control: Vec<u8>,
}

#[derive(Debug)]
enum Received {
    Control(RelayPacket),
    Frame(u8, u32, Vec<u8>),
}

impl Mux {
    async fn open(port: u16, connector: &TlsConnector) -> Self {
        let tls = tls(port, connector).await.unwrap();
        let (ws, _) = within(tokio_tungstenite::client_async("wss://localhost/", tls)).await.expect("an upgrade");
        Self { ws, control: Vec::new() }
    }

    async fn frame(&mut self, frame_kind: u8, stream: u32, payload: &[u8]) {
        within(self.ws.send(Message::Binary(mux::encode(frame_kind, stream, payload).into()))).await.unwrap();
    }

    async fn send(&mut self, packet: ClientPacket) {
        let mut bytes = Vec::new();
        packet.encode(&mut bytes);
        self.frame(kind::DATA, CONTROL_STREAM, &bytes).await;
    }

    async fn next(&mut self) -> Received {
        within(async {
            loop {
                if let Some((packet, taken)) = RelayPacket::decode(&self.control).unwrap() {
                    self.control.drain(..taken);
                    return Received::Control(packet);
                }
                match self.ws.next().await.expect("an open WebSocket").unwrap() {
                    Message::Binary(data) => {
                        let (frame_kind, stream, payload) = mux::decode(&data).expect("a whole frame");
                        // A CREDIT holds back an upload, which no test here makes.
                        if frame_kind == kind::CREDIT {
                            continue;
                        }
                        if (frame_kind, stream) != (kind::DATA, CONTROL_STREAM) {
                            return Received::Frame(frame_kind, stream, payload.to_vec());
                        }
                        self.control.extend_from_slice(payload);
                    }
                    Message::Close(frame) => panic!("the relay closed the session: {frame:?}"),
                    _ => {}
                }
            }
        })
        .await
    }

    async fn ask(&mut self, request: ClientPacket) -> RelayPacket {
        self.send(request).await;
        match self.next().await {
            Received::Control(packet) => packet,
            other => panic!("expected a reply, got {other:?}"),
        }
    }

    /// Reads the relay's hello and answers with the client's. Returns the relay's feature bits.
    async fn hello(&mut self) -> u32 {
        let Received::Control(RelayPacket::Hello(hello)) = self.next().await else {
            panic!("the relay did not start with its hello");
        };
        self.send(ClientPacket::Hello(Hello::new(0, "client under test"))).await;
        hello.features
    }

    /// Connects to `remote` and checks that bytes go there and back over the socket's stream.
    async fn connect_and_echo(&mut self, id: u32, remote: SocketAddr) {
        self.send(ClientPacket::TcpConnect { id, remote }).await;
        // The reply and the stream may come in either order.
        let (mut socket, mut stream, mut socket_id) = (None, None, Vec::new());
        while socket.is_none() || socket_id.len() < 4 {
            match self.next().await {
                Received::Control(RelayPacket::Socket { id: answered, socket: named, .. }) if answered == id => {
                    socket = Some(named)
                }
                Received::Frame(kind::OPEN, opened, payload) => {
                    assert_eq!(payload[0], stream_type::TCP);
                    stream = Some(opened);
                }
                Received::Frame(kind::DATA, on, payload) if Some(on) == stream => socket_id.extend(payload),
                other => panic!("expected the socket and its stream, got {other:?}"),
            }
        }
        assert_eq!(socket_id, socket.unwrap().to_be_bytes());
        let stream = stream.unwrap();
        self.frame(kind::DATA, stream, b"ping").await;
        match self.next().await {
            Received::Frame(kind::DATA, on, payload) if on == stream => assert_eq!(payload, b"ping"),
            other => panic!("expected the echo, got {other:?}"),
        }
    }

    /// The WebSocket close code the relay ended the session with.
    async fn closed(&mut self) -> u16 {
        within(async {
            loop {
                match self.ws.next().await {
                    Some(Ok(Message::Close(Some(frame)))) => return u16::from(frame.code),
                    Some(Ok(_)) => {}
                    other => panic!("the WebSocket ended without a close: {other:?}"),
                }
            }
        })
        .await
    }
}

#[tokio::test]
async fn the_http_listener_answers_health_ready_metrics_and_the_certificate_hash() {
    let pair = Pair::new("http");
    let daemon = start(settings(), &pair).await;
    let port = daemon.ports().http;

    let (head, body) = http(port, "/health").await;
    assert_eq!((status(&head), body.as_str()), ("http/1.1 200 ok", "OK"));
    let (head, body) = http(port, "/ready").await;
    assert_eq!((status(&head), body.as_str()), ("http/1.1 200 ok", "Ready"));
    let (head, body) = http(port, "/metrics").await;
    assert_eq!(status(&head), "http/1.1 200 ok");
    assert!(body.lines().any(|line| line == "webvpn_active_connections_total 0"), "{body}");

    let (head, body) = http(port, "/cert-hash").await;
    assert_eq!(status(&head), "http/1.1 200 ok");
    for header in ["access-control-allow-origin: *", "content-type: application/json"] {
        assert!(head.lines().any(|line| line == header), "{header:?} is not in {head}");
    }
    assert_eq!(body, pair.hash.fmt(Sha256DigestFmt::BytesArray));

    assert_eq!(status(&http(port, "/other").await.0), "http/1.1 404 not found");

    // as a health check written in a shell asks, with /dev/tcp and echo
    let mut plain = within(TcpStream::connect((LOCALHOST, port))).await.unwrap();
    plain.write_all(b"GET /ready HTTP/1.0\n\n").await.unwrap();
    let mut answer = String::new();
    within(plain.read_to_string(&mut answer)).await.unwrap();
    assert!(answer.ends_with("\r\n\r\nReady"), "{answer}");
}

#[tokio::test]
async fn a_websocket_session_runs_end_to_end_and_load_counts_it() {
    let pair = Pair::new("websocket");
    let mut settings = settings();
    settings.policy = Basic { max_sessions: 7, ..settings.policy };
    let daemon = start(settings, &pair).await;
    let port = daemon.ports().websocket.unwrap();
    let load = |sessions: usize| {
        format!(r#"{{"sessions":{sessions},"maxSessions":7,"version":"{}"}}"#, env!("CARGO_PKG_VERSION"))
    };

    let (head, body) = get(tls(port, &pair.trusted()).await.unwrap(), "/load?t=1").await;
    assert_eq!(status(&head), "http/1.1 200 ok");
    for header in ["content-type: application/json", "access-control-allow-origin: *", "cache-control: no-store"] {
        assert!(head.lines().any(|line| line == header), "{header:?} is not in {head}");
    }
    assert_eq!(body, load(0));

    let mut client = Mux::open(port, &pair.trusted()).await;
    assert_eq!(client.hello().await & features::AUTH, 0, "a relay without credentials takes none");
    client.connect_and_echo(1, echo().await).await;
    assert_eq!(get(tls(port, &pair.trusted()).await.unwrap(), "/load").await.1, load(1));
}

#[tokio::test]
async fn the_websocket_gives_x25519mlkem768_to_a_client_that_offers_it_and_x25519_to_one_that_does_not() {
    let pair = Pair::new("key-exchange");
    let daemon = start(settings(), &pair).await;
    let port = daemon.ports().websocket.unwrap();
    // a browser's groups, in its order
    let groups = [kx::X25519MLKEM768, kx_group::X25519, kx_group::SECP256R1, kx_group::SECP384R1];
    for (offered, used) in [(&groups[..], NamedGroup::X25519MLKEM768), (&groups[1..], NamedGroup::X25519)] {
        let mut client = Mux::open(port, &pair.trusted_offering(offered)).await;
        client.hello().await;
        let (_, tls) = client.ws.get_ref().get_ref();
        assert_eq!(tls.negotiated_key_exchange_group().unwrap().name(), used);
        assert_eq!(tls.handshake_kind(), Some(HandshakeKind::Full), "a round trip more, for {used:?}");
    }
}

/// The client's side of a WebTransport stream, as control frames.
struct Control {
    send: SendStream,
    recv: RecvStream,
    buf: Vec<u8>,
}

impl Control {
    async fn send(&mut self, packet: ClientPacket) {
        let mut frame = Vec::new();
        packet.encode(&mut frame);
        within(self.send.write_all(&frame)).await.unwrap();
    }

    async fn next(&mut self) -> RelayPacket {
        within(async {
            loop {
                if let Some((packet, taken)) = RelayPacket::decode(&self.buf).unwrap() {
                    self.buf.drain(..taken);
                    return packet;
                }
                assert_ne!(self.recv.read_buf(&mut self.buf).await.unwrap(), 0, "the control stream ended");
            }
        })
        .await
    }
}

/// A WebTransport session with `daemon`, which serves its self-signed certificate, and its control stream.
async fn webtransport(daemon: &Daemon) -> (Connection, Control) {
    let ports = daemon.ports();
    let (head, body) = http(ports.http, "/cert-hash").await;
    assert!(head.lines().any(|line| line == "access-control-allow-origin: *"), "{head}");
    let hash = Sha256Digest::from_str_fmt(&body, Sha256DigestFmt::BytesArray).expect("a hash");

    let config = wtransport::ClientConfig::builder()
        .with_bind_address((LOCALHOST, 0).into())
        .with_server_certificate_hashes([hash])
        .build();
    let endpoint = Endpoint::client(config).unwrap();
    let connection = within(endpoint.connect(format!("https://127.0.0.1:{}/", ports.webtransport))).await.unwrap();
    let (send, recv) = within(connection.accept_bi()).await.unwrap();
    (connection, Control { send, recv, buf: Vec::new() })
}

#[tokio::test]
async fn a_webtransport_session_runs_end_to_end_on_the_self_signed_certificate_by_its_hash() {
    let daemon = within(Daemon::start(settings())).await.unwrap();
    let (connection, mut control) = webtransport(&daemon).await;
    assert!(matches!(control.next().await, RelayPacket::Hello(_)));
    control.send(ClientPacket::Hello(Hello::new(0, "client under test"))).await;

    let remote = echo().await;
    control.send(ClientPacket::TcpConnect { id: 1, remote }).await;
    let RelayPacket::Socket { id: 1, socket, .. } = control.next().await else {
        panic!("the connect was not answered with its socket");
    };
    let (mut send, mut recv) = within(connection.accept_bi()).await.unwrap();
    let mut id = [0; 4];
    within(recv.read_exact(&mut id)).await.unwrap();
    assert_eq!(u32::from_be_bytes(id), socket);
    within(send.write_all(b"ping")).await.unwrap();
    let mut echoed = [0; 4];
    within(recv.read_exact(&mut echoed)).await.unwrap();
    assert_eq!(&echoed, b"ping");
}

#[tokio::test]
async fn with_credentials_a_socket_waits_for_an_accepted_one() {
    let pair = Pair::new("credentials");
    let mut settings = settings();
    settings.credentials = vec!["right-credential".into(), "another".into()];
    let daemon = start(settings, &pair).await;
    let mut client = Mux::open(daemon.ports().websocket.unwrap(), &pair.trusted()).await;
    assert_eq!(client.hello().await & features::AUTH_REQUIRED, features::AUTH_REQUIRED);

    let remote = echo().await;
    let refused = |reply: RelayPacket| match reply {
        RelayPacket::Error { code, .. } => code,
        other => panic!("expected a refusal, got {other:?}"),
    };
    assert_eq!(refused(client.ask(ClientPacket::TcpConnect { id: 1, remote }).await), ErrorCode::AUTH_REQUIRED);
    for (id, wrong) in (2..).zip(["wrong", "right-credentia", "right-credential!", ""]) {
        let reply = client.ask(ClientPacket::Auth { id, credential: wrong.into() }).await;
        assert_eq!(refused(reply), ErrorCode::AUTH_FAILED, "{wrong:?} was not refused");
    }
    let reply = client.ask(ClientPacket::Auth { id: 10, credential: "right-credential".into() }).await;
    assert_eq!(reply, RelayPacket::Ok { id: 10 });
    client.connect_and_echo(11, remote).await;
}

#[tokio::test]
async fn the_stop_drains_turns_ready_off_and_returns_within_the_grace() {
    const GRACE: Duration = Duration::from_secs(1);
    let pair = Pair::new("stop");
    let mut settings = settings();
    settings.drain = GRACE;
    let daemon = start(settings, &pair).await;
    let ports = daemon.ports();
    let mut client = Mux::open(ports.websocket.unwrap(), &pair.trusted()).await;
    client.hello().await;

    let (stop, stopped) = oneshot::channel::<()>();
    let running = tokio::spawn(daemon.run(async {
        let _ = stopped.await;
    }));
    let began = Instant::now();
    stop.send(()).unwrap();
    assert!(matches!(client.next().await, Received::Control(RelayPacket::Draining)));
    let (head, body) = http(ports.http, "/ready").await;
    assert_eq!((status(&head), body.as_str()), ("http/1.1 503 service unavailable", "Draining"));

    // the session stays open, so the grace runs out and closes it with RESTARTING, said first in a `Bye`
    let bye = RelayPacket::Bye { code: close::RESTARTING, reason: "the relay is stopping".into() };
    assert!(matches!(client.next().await, Received::Control(packet) if packet == bye));
    assert_eq!(client.closed().await, 4004);
    within(running).await.unwrap();
    let took = began.elapsed();
    assert!(took >= GRACE && took < GRACE + Duration::from_secs(4), "the stop took {took:?}");
}

#[tokio::test]
async fn a_renewed_certificate_is_served_to_the_next_connection_after_the_reread() {
    let mut pair = Pair::new("reread");
    let first = pair.trusted();
    let mut settings = settings();
    settings.renew = Duration::from_millis(100);
    let daemon = start(settings, &pair).await;
    let ports = daemon.ports();
    let port = ports.websocket.unwrap();
    let mut before = Mux::open(port, &first).await;
    before.hello().await;

    pair.renew();
    let renewed = pair.trusted();
    let next = within(async {
        loop {
            if let Ok(next) = tls(port, &renewed).await {
                break next;
            }
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    let (mut ws, _) = within(tokio_tungstenite::client_async("wss://localhost/", next)).await.unwrap();
    assert!(matches!(within(ws.next()).await, Some(Ok(Message::Binary(_)))), "the relay's hello");
    assert!(tls(port, &first).await.is_err(), "the old certificate is still served");
    assert_eq!(http(ports.http, "/cert-hash").await.1, pair.hash.fmt(Sha256DigestFmt::BytesArray));
    // a session open before the renewal is untouched
    before.connect_and_echo(1, echo().await).await;
}

#[tokio::test]
async fn a_self_signed_certificate_is_renewed_by_the_clock_and_not_by_timers() {
    let mut settings = settings();
    settings.renew = Duration::from_secs(3600);
    let daemon = within(Daemon::start(settings)).await.unwrap();
    let port = daemon.ports().http;
    let first = http(port, "/cert-hash").await.1;
    // the timers go three hours ahead of the clock, as they fall behind it while a computer sleeps
    tokio::time::pause();
    for _ in 0..3 {
        tokio::time::advance(Duration::from_secs(3600)).await;
        tokio::task::yield_now().await;
    }
    tokio::time::resume();
    assert_eq!(http(port, "/cert-hash").await.1, first);
}

// A browser takes a certificate by its hash for 14 days, however long the relay runs.
#[tokio::test]
async fn a_new_self_signed_certificate_and_its_hash_follow_the_first() {
    let mut settings = settings();
    settings.renew = Duration::from_secs(1);
    let daemon = within(Daemon::start(settings)).await.unwrap();
    let port = daemon.ports().http;
    let first = http(port, "/cert-hash").await.1;
    within(async {
        while http(port, "/cert-hash").await.1 == first {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    let (_connection, mut control) = webtransport(&daemon).await;
    assert!(matches!(control.next().await, RelayPacket::Hello(_)));
}

// By the real clock: a paused one goes on by itself when nothing runs, also while the system still delivers a packet.
#[tokio::test]
async fn the_http_listener_ends_a_connection_that_asks_nothing_in_10_seconds() {
    let daemon = within(Daemon::start(settings())).await.unwrap();
    let began = Instant::now();
    let mut idle = TcpStream::connect((LOCALHOST, daemon.ports().http)).await.unwrap();
    idle.write_all(b"GET /health HTTP/1.1\r\n").await.unwrap();
    let ended = timeout(Duration::from_secs(20), idle.read(&mut [0])).await;
    assert_eq!(ended.expect("the connection was left open").unwrap(), 0);
    assert!(began.elapsed() >= Duration::from_secs(10), "ended after {:?}", began.elapsed());
}

#[tokio::test]
async fn a_websocket_port_that_is_taken_leaves_webtransport_serving() {
    let pair = Pair::new("taken");
    let taken = TcpListener::bind((LOCALHOST, 0)).await.unwrap();
    let mut settings = settings();
    settings.websocket_port = taken.local_addr().unwrap().port();
    let daemon = start(settings, &pair).await;
    assert_eq!(daemon.ports().websocket, None);
    assert_eq!(status(&http(daemon.ports().http, "/ready").await.0), "http/1.1 200 ok");
}

#[tokio::test]
async fn the_program_refuses_a_value_that_does_not_parse_by_its_name() {
    let program = Command::new(env!("CARGO_BIN_EXE_webvpnd")).env_clear().env("WEBVPN_MAX_SESSIONS", "lots").output();
    let output = within(program).await.unwrap();
    assert!(!output.status.success());
    let said = String::from_utf8_lossy(&output.stderr);
    assert!(said.contains("WEBVPN_MAX_SESSIONS does not parse"), "{said}");
}

#[tokio::test]
async fn the_program_answers_health_and_exits_0_on_sigterm() {
    // an IPv6 address or a private one alone leaves it open where the host's public IPv4 one leads
    let warned = "no public IPv4 address of the host is known";
    for (own, warns) in [("2606:4700:4700::1111,10.0.0.7", true), ("8.8.8.8", false)] {
        let said = started_and_stopped(own).await;
        assert!(said.contains("no credential is set: the relay is open to every client"), "{said}");
        assert_eq!(said.contains(warned), warns, "{said}");
    }
}

/// Runs the program with those own addresses, asks for its health and stops it. Returns what it logged as it started.
async fn started_and_stopped(own: &str) -> String {
    let mut program = Command::new(env!("CARGO_BIN_EXE_webvpnd"))
        .env_clear()
        .envs([
            ("WEBVPN_ADDRESS", "127.0.0.1"),
            ("WEBVPN_WEBTRANSPORT_PORT", "0"),
            ("WEBVPN_WEBSOCKET_PORT", "0"),
            ("WEBVPN_HTTP_PORT", "0"),
            ("WEBVPN_OWN_ADDRESSES", own),
        ])
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(program.stdout.take().unwrap()).lines();
    let mut said = String::new();
    let port: u16 = within(async {
        loop {
            let line = lines.next_line().await.unwrap().expect("the program logs its HTTP port");
            if let Some((_, rest)) = line.split_once("HTTP listening on tcp/") {
                break rest.chars().take_while(char::is_ascii_digit).collect::<String>().parse().unwrap();
            }
            said += &line;
        }
    })
    .await;
    tokio::spawn(async move { while let Ok(Some(_)) = lines.next_line().await {} });

    let (head, body) = http(port, "/health").await;
    assert_eq!((status(&head), body.as_str()), ("http/1.1 200 ok", "OK"));
    let pid = program.id().unwrap().to_string();
    assert!(within(Command::new("kill").args(["-TERM", &pid]).status()).await.unwrap().success());
    assert_eq!(within(program.wait()).await.unwrap().code(), Some(0));
    said
}

// macOS drops a connection it has no file for, and then has none to accept.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_relay_out_of_open_files_waits_between_its_accepts_and_keeps_a_client_s_listener() {
    let pair = Pair::new("open-files");
    let mut program = Command::new("/bin/sh")
        .args(["-c", "ulimit -n 64 && exec \"$0\"", env!("CARGO_BIN_EXE_webvpnd")])
        .env_clear()
        .envs([
            ("WEBVPN_ADDRESS", "127.0.0.1"),
            ("WEBVPN_WEBTRANSPORT_PORT", "0"),
            ("WEBVPN_WEBSOCKET_PORT", "0"),
            ("WEBVPN_HTTP_PORT", "0"),
            ("WEBVPN_ALLOW_PRIVATE_TARGETS", "true"),
            ("WEBVPN_CERT", pair.files.cert.to_str().unwrap()),
            ("WEBVPN_KEY", pair.files.key.to_str().unwrap()),
        ])
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(program.stdout.take().unwrap()).lines();
    let port = within(async {
        loop {
            let line = lines.next_line().await.unwrap().expect("the program logs its WebSocket port");
            if let Some((_, port)) = line.split_once("WebSocket listening on tcp/") {
                break port.parse().unwrap();
            }
        }
    })
    .await;
    let mut client = Mux::open(port, &pair.trusted()).await;
    client.hello().await;
    let local = (LOCALHOST, 0).into();
    let listen = client.ask(ClientPacket::TcpListen { id: 1, local }).await;
    let RelayPacket::Socket { socket: listener, local: listening, .. } = listen else {
        panic!("expected a listener, got {listen:?}");
    };

    // each UDP socket takes a file, until none is left for the next
    let mut held = Vec::new();
    for id in 2..100 {
        client.send(ClientPacket::UdpBind { id, local }).await;
        // the answer comes behind the frames that open the socket's stream
        let answer = loop {
            if let Received::Control(answer) = client.next().await {
                break answer;
            }
        };
        let RelayPacket::Socket { socket, .. } = answer else { break };
        held.push(socket);
    }
    let _waiting = within(TcpStream::connect((LOCALHOST, port))).await.unwrap();
    let _peer = within(TcpStream::connect(listening)).await.unwrap();
    let mut failed = 0;
    let _ = timeout(Duration::from_secs(1), async {
        while failed < 100 {
            let line = lines.next_line().await.unwrap().expect("the program runs");
            failed += usize::from(line.contains("could not accept a connection"));
        }
    })
    .await;
    assert!((1..100).contains(&failed), "{failed} accepts failed in a second");

    for socket in held {
        client.send(ClientPacket::UdpClose { id: 100, socket }).await;
    }
    let told = loop {
        match client.next().await {
            Received::Control(RelayPacket::Ok { .. }) | Received::Frame(..) => {}
            Received::Control(told) => break told,
        }
    };
    assert!(matches!(told, RelayPacket::Accepted { listener: on, .. } if on == listener), "{told:?}");
    Mux::open(port, &pair.trusted()).await.hello().await;
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn the_program_stops_at_start_on_a_tun_device_it_cannot_open() {
    let program = Command::new(env!("CARGO_BIN_EXE_webvpnd"))
        .env_clear()
        .envs([
            ("WEBVPN_ADDRESS", "127.0.0.1"),
            ("WEBVPN_WEBTRANSPORT_PORT", "0"),
            ("WEBVPN_WEBSOCKET_PORT", "0"),
            ("WEBVPN_HTTP_PORT", "0"),
            ("WEBVPN_IP_DEVICE", "webvpn-none0"),
            ("WEBVPN_IP_POOL", "198.18.0.0/16"),
        ])
        .output();
    let output = within(program).await.unwrap();
    assert!(!output.status.success());
    let said = String::from_utf8_lossy(&output.stderr);
    assert!(said.contains("the TUN device webvpn-none0 does not exist"), "{said}");
    assert!(!said.contains("198.18"), "{said}");
}
