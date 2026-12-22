use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, UdpSocket};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use anyhow::{Context, Result};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinSet;
use tracing::{error, info, warn};
#[cfg(target_os = "linux")]
use webvpn_server::tun::TunForwarder;
use webvpn_server::websocket::rustls;
use webvpn_server::websocket::rustls::pki_types::{CertificateDer, PrivateKeyDer};
use webvpn_server::webtransport::wtransport::endpoint::endpoint_side::Server;
use webvpn_server::webtransport::wtransport::tls::Sha256DigestFmt;
use webvpn_server::webtransport::wtransport::{Endpoint, Identity, ServerConfig};
use webvpn_server::{egress, websocket, webtransport, Counter, Forwarder, Relay};

use crate::policy::Credentials;
use crate::settings::{CertificateFiles, Settings};

/// How long the stop waits for the carriers once the relay stopped: the WebTransport acceptor's own wait for QUIC to
/// send the closes still owed. A client still in its handshake does not hold the stop past it.
const SEND_CLOSES: Duration = Duration::from_secs(2);

/// How long a connection to the HTTP listener has for its one request and the answer.
const ANSWERED: Duration = Duration::from_secs(10);

/// The ports a started [`Daemon`] holds. A setting of port 0 leaves the port to the system, and this says which.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ports {
    pub webtransport: u16,
    /// `None` when the WebSocket listener could not start.
    pub websocket: Option<u16>,
    pub http: u16,
}

/// One relay with the program's policy, serving on WebTransport and WebSocket, with its plain HTTP listener.
///
/// [`start`](Self::start) takes the ports and serves at once; [`run`](Self::run) waits for the stop signal and stops
/// the relay. Dropping it ends the accept loops, the HTTP listener and the certificate's renewal; a session already
/// open runs on until it ends.
pub struct Daemon {
    relay: Relay<Credentials>,
    ports: Ports,
    drain: Duration,
    /// The accept loops of the two carriers, which end with the stop.
    carriers: JoinSet<()>,
    /// The HTTP listener and the certificate's renewal, which run until the daemon is dropped.
    background: JoinSet<()>,
}

impl Daemon {
    /// Loads the certificate or makes a self-signed one, takes the ports and serves.
    ///
    /// An error is a certificate that cannot be read, a WebTransport or HTTP port that cannot be taken, the system's
    /// IPv6 addresses that cannot be read when they are watched, or a TUN device that cannot be opened. A WebSocket
    /// port that cannot be taken is logged and leaves WebTransport serving alone. Logs name the ports the daemon holds
    /// and never an address.
    pub async fn start(settings: Settings) -> Result<Self> {
        if settings.certificate.is_none() {
            warn!("no certificate is set: a self-signed one is served, which browsers take only by its hash");
        }
        let Certificate { identity, tls, hash } = Certificate::load(&settings.certificate, settings.address).await?;
        let taken = || format!("WebTransport could not take udp/{}", settings.webtransport_port);
        let address = (settings.address, settings.webtransport_port).into();
        let bind = ServerConfig::builder().with_bind_socket(webtransport::bind_socket(address).with_context(taken)?);
        let endpoint = Endpoint::server(webtransport::server_config(bind, identity)).with_context(taken)?;
        let endpoint = Arc::new(endpoint);
        let webtransport_port = endpoint.local_addr()?.port();

        let (max_sessions, public_only) = (settings.policy.max_sessions, !settings.policy.allow_private_targets);
        if settings.credentials.is_empty() {
            warn!("no credential is set: the relay is open to every client");
        } else {
            info!("a client presents a credential before it opens a socket");
        }
        let forwarder = forwarder(&settings)?;
        let mut config = settings.config;
        if forwarder.is_some() {
            config.forwarder = forwarder;
        }
        if settings.find_own_ipv4 {
            let bound = Some(settings.address).filter(|&ip| egress::is_public(ip));
            config.own_addresses.extend(public_ipv4().into_iter().chain(bound));
        }
        let relay = Relay::new(Credentials::new(settings.policy, settings.credentials), config);
        if settings.watch_own_ipv6 {
            relay.watch_own_ipv6().context("WEBVPN_WATCH_OWN_IPV6: the system's IPv6 addresses could not be read")?;
        }
        if public_only {
            match relay.own_addresses().iter().any(IpAddr::is_ipv4) {
                true => info!("a client that connects to the host's public IPv4 address reaches none of its programs"),
                false => warn!(
                    "no public IPv4 address of the host is known: if it has one, name it in WEBVPN_OWN_ADDRESSES, or a \
                     client that connects to it does so from inside the host's network"
                ),
            }
        }

        let mut carriers = JoinSet::new();
        carriers.spawn(webtransport::serve(relay.clone(), endpoint.clone()));
        let (tls_sender, tls) = watch::channel(tls);
        // WebSocket is the fallback carrier: a listener that cannot start must not take WebTransport down with it.
        let websocket = match TcpListener::bind((settings.address, settings.websocket_port)).await {
            Ok(listener) => {
                let options = websocket::Options { tls: Some(tls), http: Some(load(relay.clone(), max_sessions)) };
                let port = listener.local_addr()?.port();
                carriers.spawn(websocket::serve(relay.clone(), listener, options));
                Some(port)
            }
            Err(error) => {
                error!("WebSocket could not take tcp/{}, WebTransport serves alone: {error}", settings.websocket_port);
                None
            }
        };

        // Last, so `/ready` answers only once both carriers serve.
        let http = TcpListener::bind((settings.http_address, settings.http_port))
            .await
            .with_context(|| format!("the HTTP listener could not take tcp/{}", settings.http_port))?;
        let ports = Ports { webtransport: webtransport_port, websocket, http: http.local_addr()?.port() };
        let (hash_sender, hash) = watch::channel(hash);
        let mut background = JoinSet::new();
        background.spawn(serve_http(http, relay.clone(), hash));
        let (files, address) = (settings.certificate, settings.address);
        background.spawn(renew(files, address, settings.renew, endpoint, tls_sender, hash_sender));

        info!("WebTransport listening on udp/{}", ports.webtransport);
        if let Some(port) = ports.websocket {
            info!("WebSocket listening on tcp/{port}");
        }
        info!("HTTP listening on tcp/{}", ports.http);
        Ok(Self { relay, ports, drain: settings.drain, carriers, background })
    }

    /// The ports the daemon holds, the ones the system picked included.
    pub fn ports(&self) -> Ports {
        self.ports
    }

    /// Serves until `stop` resolves, then stops the relay: open sessions are sent `Draining`, `/ready` answers 503,
    /// and nothing new is taken. Returns once every session ended or was closed when the drain's grace passed, and
    /// the closes went out: within the grace and 4 seconds.
    pub async fn run(mut self, stop: impl Future<Output = ()>) {
        stop.await;
        info!("stopping: no new session is taken");
        self.relay.stop(self.drain).await;
        let carriers = async { while self.carriers.join_next().await.is_some() {} };
        let _ = tokio::time::timeout(SEND_CLOSES, carriers).await;
        // the counter rarely outlives the process to a scrape, so its last value goes here
        let closed = self.relay.metrics().get(Counter::DrainCapCloses);
        info!("stopped, {closed} sessions closed when the grace ran out");
        self.background.shutdown().await;
    }
}

/// The public IPv4 address the host sends from, if it has one. A UDP connect sends nothing: it looks up the route.
fn public_ipv4() -> Option<IpAddr> {
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    socket.connect((Ipv4Addr::new(1, 1, 1, 1), 53)).ok()?;
    socket.local_addr().ok().map(|from| from.ip()).filter(|&ip| egress::is_public(ip))
}

/// The forwarder over the TUN device the settings name, if they name one.
#[cfg(target_os = "linux")]
fn forwarder(settings: &Settings) -> Result<Option<Arc<dyn Forwarder>>> {
    let Some(tunnel) = &settings.ip_tunnel else { return Ok(None) };
    let forwarder =
        TunForwarder::open(&tunnel.device, tunnel.pool, tunnel.ports).context("IP tunnels could not start")?;
    info!("IP tunnels go through the TUN device {}", tunnel.device);
    Ok(Some(Arc::new(forwarder)))
}

#[cfg(not(target_os = "linux"))]
fn forwarder(_: &Settings) -> Result<Option<Arc<dyn Forwarder>>> {
    Ok(None)
}

/// The relay's certificate, in the forms the two carriers and `/cert-hash` take it.
struct Certificate {
    identity: Identity,
    tls: Arc<rustls::ServerConfig>,
    /// The SHA-256 of the leaf certificate as `/cert-hash` serves it: JSON, an array of 32 numbers.
    hash: String,
}

impl Certificate {
    /// The one `files` hold, or without files a new self-signed one, which names `address`.
    async fn load(files: &Option<CertificateFiles>, address: IpAddr) -> Result<Self> {
        let Some(files) = files else { return Self::self_signed(address) };
        let identity =
            Identity::load_pemfiles(&files.cert, &files.key).await.context("the certificate was not read")?;
        Self::new(identity)
    }

    /// A browser takes a certificate by its hash (`serverCertificateHashes`) only when it is valid for 14 days at
    /// most, which is what wtransport makes.
    fn self_signed(address: IpAddr) -> Result<Self> {
        let mut names = vec!["localhost".to_owned(), "127.0.0.1".to_owned(), "::1".to_owned()];
        if !address.is_unspecified() && !address.is_loopback() {
            names.push(address.to_string());
        }
        Self::new(Identity::self_signed(names)?)
    }

    fn new(identity: Identity) -> Result<Self> {
        let chain = identity.certificate_chain().as_slice();
        let leaf = chain.first().context("the certificate file holds no certificate")?;
        let hash = leaf.hash().fmt(Sha256DigestFmt::BytesArray);
        let chain = chain.iter().map(|certificate| CertificateDer::from(certificate.der().to_vec())).collect();
        let key = PrivateKeyDer::try_from(identity.private_key().secret_der().to_vec()).map_err(anyhow::Error::msg)?;
        let tls = websocket::server_config(chain, key).context("the certificate and its key do not go together")?;
        Ok(Self { identity, tls: Arc::new(tls), hash })
    }
}

/// Loads the certificate again every `every` and hands it to both carriers and `/cert-hash`, so a renewed certificate
/// is served without closing a session: open sessions keep the one they started with. A self-signed one is renewed by
/// the clock, which its end is told by too: a timer stands still while a computer sleeps.
async fn renew(
    files: Option<CertificateFiles>,
    address: IpAddr,
    every: Duration,
    endpoint: Arc<Endpoint<Server>>,
    tls: watch::Sender<Arc<rustls::ServerConfig>>,
    hash: watch::Sender<String>,
) {
    let mut loaded = SystemTime::now();
    loop {
        tokio::time::sleep(every.min(Duration::from_secs(60))).await;
        if files.is_none() && loaded.elapsed().is_ok_and(|age| age < every) {
            continue;
        }
        loaded = SystemTime::now();
        let certificate = match Certificate::load(&files, address).await {
            Ok(certificate) => certificate,
            Err(error) => {
                warn!("the certificate in use is kept: {error:#}");
                continue;
            }
        };
        // the bind is ignored: the endpoint keeps its socket
        let config = webtransport::server_config(ServerConfig::builder().with_bind_default(0), certificate.identity);
        if let Err(error) = endpoint.reload_config(config, false) {
            warn!("the certificate in use is kept: {error}");
            continue;
        }
        tls.send_replace(certificate.tls);
        if hash.send_replace(certificate.hash.clone()) != certificate.hash {
            info!("a renewed certificate is served");
        }
    }
}

/// The answer to `GET /load` on the WebSocket port, so one request from a client measures the round trip of the
/// path its session would take and reads the relay's load. Counts only.
fn load(relay: Relay<Credentials>, max_sessions: usize) -> websocket::Handler {
    Arc::new(move |method: &str, path: &str| {
        (method == "GET" && path == "/load").then(|| {
            let (sessions, version) = (relay.sessions(), env!("CARGO_PKG_VERSION"));
            format!(r#"{{"sessions":{sessions},"maxSessions":{max_sessions},"version":"{version}"}}"#)
        })
    })
}

/// Answers one request for each connection.
async fn serve_http(listener: TcpListener, relay: Relay<Credentials>, hash: watch::Receiver<String>) {
    loop {
        match listener.accept().await {
            Ok((tcp, _)) => {
                let answered = answer(tcp, relay.clone(), hash.clone());
                tokio::spawn(tokio::time::timeout(ANSWERED, answered));
            }
            // too many open files, for one, which another try at once would meet again
            Err(_) => tokio::time::sleep(Duration::from_secs(1)).await,
        }
    }
}

async fn answer(mut tcp: TcpStream, relay: Relay<Credentials>, hash: watch::Receiver<String>) -> Result<()> {
    let mut head = Vec::new();
    // lines that end without a carriage return too, as a check written in a shell sends them
    while !head.windows(3).any(|end| end == b"\n\r\n" || end.ends_with(b"\n\n")) {
        if head.len() > 8192 || tcp.read_buf(&mut head).await? == 0 {
            return Ok(());
        }
    }
    const TEXT: &str = "content-type: text/plain; version=0.0.4";
    const JSON: &str = "content-type: application/json\r\naccess-control-allow-origin: *";
    let path = head.split(|&byte| byte == b' ' || byte == b'?').nth(1);
    let (status, headers, body) = match path.unwrap_or_default() {
        b"/health" => ("200 OK", TEXT, "OK".to_owned()),
        b"/ready" if relay.stopping() => ("503 Service Unavailable", TEXT, "Draining".to_owned()),
        b"/ready" => ("200 OK", TEXT, "Ready".to_owned()),
        b"/metrics" => ("200 OK", TEXT, relay.render_metrics()),
        b"/cert-hash" => ("200 OK", JSON, hash.borrow().clone()),
        _ => ("404 Not Found", TEXT, String::new()),
    };
    let length = body.len();
    let answer =
        format!("HTTP/1.1 {status}\r\n{headers}\r\ncontent-length: {length}\r\nconnection: close\r\n\r\n{body}");
    tcp.write_all(answer.as_bytes()).await?;
    Ok(tcp.shutdown().await?)
}
