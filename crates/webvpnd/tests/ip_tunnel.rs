//! IP tunnels through a running `webvpnd`, over a real TUN device and a real network. `tests/ip-tunnel.sh` builds that
//! network in namespaces of its own, starts the relay and runs this test there; a plain `cargo test` skips it.
//!
//! The network: the relay's host routes the pool 13.0.0.0/29 to its TUN device, under `ip-tunnel-setup.sh`, and
//! reaches "the internet" at 11.0.0.0/24 by a veth pair, its default route, and at 12.0.0.0/24 by a second one. The
//! peer, at 11.0.0.2 and 12.0.0.2, answers ICMP echoes, writes what reaches UDP port 7002 to a file, accepts TCP on
//! port 7003 and keeps each connection open, has nothing on UDP port 7004, and drops TCP to port 7005, so that an
//! opening there gets no answer, and counts it. It is reached at the private address 10.0.0.2 too, and counts what
//! reaches it with an address of the pool as its source. The setup keeps at most 8 connections that one tunnel address
//! opens, and apart from those, 8 to its public ports. The relay's public address is 11.0.0.1, and its public ports are
//! 30000 to 30039 in blocks of 8: 13.0.0.2 holds 30000 to 30007, up to 13.0.0.6, which holds 30032 to 30039.
//!
//! A second relay runs on the same host, as two relays run there during a rollout, with a second device and setup of
//! its own: the pool 198.18.0.8/29, a reserved network as relays' pools usually are, the public ports 31000 to 31039,
//! and the same public address. Each relay is given the other's public ports.
//!
//! This test is the peer's UDP port 7001 itself, from a socket it makes in the peer's namespace, and answers each
//! datagram there with the source address it came from. socat's forking responder left a datagram that closely
//! followed another without an answer, about once in a hundred.
#![cfg(target_os = "linux")]

use std::env::VarError;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::process::Stdio;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::process::Command;
use tokio::sync::mpsc;
use tokio::time::{sleep, timeout, Instant};
use webvpn_proto::{features, ip, ClientPacket, ErrorCode, Hello, RelayPacket, UdpPacket};
use webvpn_server::webtransport::wtransport;
use webvpn_server::webtransport::wtransport::tls::{Sha256Digest, Sha256DigestFmt};
use webvpn_server::webtransport::wtransport::{Connection, Endpoint, RecvStream, SendStream};
use webvpnd::{Daemon, Settings};

const WAIT: Duration = Duration::from_secs(5);
/// How long a packet that must not arrive is waited for.
const QUIET: Duration = Duration::from_millis(1500);

const LOCALHOST: Ipv4Addr = Ipv4Addr::LOCALHOST;
const HTTP_PORT: u16 = 8080;
const WEBTRANSPORT_PORT: u16 = 4433;
const WEBSOCKET_PORT: u16 = 8443;

const PEER: Ipv4Addr = Ipv4Addr::new(11, 0, 0, 2);
/// The relay host's address as the peer sees it, which tunnels' packets are translated to.
const OUTSIDE: Ipv4Addr = Ipv4Addr::new(11, 0, 0, 1);
/// The peer and the relay's host on the second interface, which the default route does not take.
const PEER_2: Ipv4Addr = Ipv4Addr::new(12, 0, 0, 2);
const OUTSIDE_2: Ipv4Addr = Ipv4Addr::new(12, 0, 0, 1);
/// A private address outside the pool that the peer holds.
const PRIVATE: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);
/// The connections the setup keeps that one tunnel address opens, and apart from those, to its public ports, from
/// `WEBVPN_IP_FLOWS_PER_ADDRESS` in tests/ip-tunnel.sh.
const FLOWS_PER_ADDRESS: u16 = 8;
/// The relay's life of a quiet open TCP flow, in seconds, after which the setup has the kernel forget it too.
const TCP_OPEN_LIFE: u32 = 7440;
/// How long, in seconds, the kernel keeps a TCP connection whose SYN got no answer, from that SYN: nftables' own time,
/// which the setup keeps.
const SYN_SENT_LIFE: u32 = 120;
/// The TUN device's own address, the pool's first host.
const DEVICE: Ipv4Addr = Ipv4Addr::new(13, 0, 0, 1);
const POOL: [Ipv4Addr; 5] = [
    Ipv4Addr::new(13, 0, 0, 2),
    Ipv4Addr::new(13, 0, 0, 3),
    Ipv4Addr::new(13, 0, 0, 4),
    Ipv4Addr::new(13, 0, 0, 5),
    Ipv4Addr::new(13, 0, 0, 6),
];

/// The public ports, from `WEBVPN_IP_PORTS` in tests/ip-tunnel.sh, in blocks of the default 8.
const PUBLIC_PORTS: (u16, u16) = (30000, 30039);
const PORTS_PER_TUNNEL: u16 = 8;
/// Where the setup takes a port for a tunnel's TCP or UDP source port that is not one of its public ports.
const PRIVATE_PORTS: std::ops::RangeInclusive<u16> = 61000..=65535;
/// The second relay's pool and public ports.
const POOL_2: [Ipv4Addr; 5] = [
    Ipv4Addr::new(198, 18, 0, 10),
    Ipv4Addr::new(198, 18, 0, 11),
    Ipv4Addr::new(198, 18, 0, 12),
    Ipv4Addr::new(198, 18, 0, 13),
    Ipv4Addr::new(198, 18, 0, 14),
];
const PUBLIC_PORTS_2: (u16, u16) = (31000, 31039);

/// A relay tests/ip-tunnel.sh starts: the ports of its HTTP listener and of its WebTransport carrier, and its pool.
#[derive(Clone, Copy)]
struct Relay {
    http: u16,
    webtransport: u16,
    pool: [Ipv4Addr; 5],
}

const RELAY: Relay = Relay { http: HTTP_PORT, webtransport: WEBTRANSPORT_PORT, pool: POOL };
const RELAY_2: Relay = Relay { http: 8081, webtransport: 4434, pool: POOL_2 };

const UDP_WHO: u16 = 7001;
const UDP_SINK: u16 = 7002;
const TCP_LISTENER: u16 = 7003;
const UDP_SILENT: u16 = 7004;
const TCP_SILENT: u16 = 7005;
/// Where the test listens in the peer's network namespace, and resets the connection it accepts.
const TCP_RESETTING: u16 = 7006;

const ICMP: u8 = 1;
const TCP: u8 = 6;
const UDP: u8 = 17;

async fn within<F: std::future::Future>(future: F) -> F::Output {
    timeout(WAIT, future).await.expect("done in time")
}

fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("{name} is set by tests/ip-tunnel.sh"))
}

/// `GET path` on the HTTP listener on `port`: the body.
async fn http(port: u16, path: &str) -> String {
    let mut stream = within(TcpStream::connect((LOCALHOST, port))).await.unwrap();
    let request = format!("GET {path} HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\r\n");
    within(stream.write_all(request.as_bytes())).await.unwrap();
    let mut answer = String::new();
    within(stream.read_to_string(&mut answer)).await.unwrap();
    answer.split_once("\r\n\r\n").expect("a whole answer").1.to_owned()
}

/// The value of the series `series`, labels included, among the first relay's metrics.
async fn metric(series: &str) -> u64 {
    let line = format!("{series} ");
    let metrics = http(HTTP_PORT, "/metrics").await;
    let count = metrics.lines().find_map(|text| text.strip_prefix(line.as_str()));
    count.unwrap_or_else(|| panic!("no {line:?} in the metrics")).parse().unwrap()
}

/// The relay's count of tunnel packets dropped for `reason`.
async fn dropped(reason: &str) -> u64 {
    metric(&format!("webvpn_ip_dropped_total{{reason=\"{reason}\"}}")).await
}

/// The bytes the relay metered `direction`, `up` or `down`, of tunnels and sockets together.
async fn metered(direction: &str) -> u64 {
    metric(&format!("webvpn_bandwidth_bytes_total{{direction=\"{direction}\"}}")).await
}

/// The packets the setup's counter `name` counted.
async fn counted(name: &str) -> u64 {
    let listed = within(Command::new("nft").args(["list", "counter", "inet", "webvpn_webvpn0", name]).output()).await;
    let text = String::from_utf8_lossy(&listed.unwrap().stdout).into_owned();
    let count = text.split_whitespace().skip_while(|&word| word != "packets").nth(1);
    count.unwrap_or_else(|| panic!("no counter {name} in the setup's table")).parse().unwrap()
}

/// The TCP packets to [`TCP_SILENT`] that reached the peer.
async fn reached_silent() -> u64 {
    let listed = Command::new("nsenter")
        .arg(format!("--net={}", env("WEBVPN_TEST_PEER_NETNS")))
        .args(["nft", "list", "chain", "ip", "peer", "silent"])
        .output();
    let text = String::from_utf8_lossy(&within(listed).await.unwrap().stdout).into_owned();
    let count = text.split_whitespace().skip_while(|&word| word != "packets").nth(1);
    count.expect("a counter on the peer's rule for TCP to its silent port").parse().unwrap()
}

/// The seconds the host's connection tracking still keeps the TCP connection that `selected` names, in options of
/// `conntrack -L`, in `state`, such as `ESTABLISHED`. Waits until it is in that state.
async fn tracked_life(state: &str, selected: &[&str]) -> u32 {
    let state = format!(" {state} ");
    within(async {
        loop {
            let listed = Command::new("conntrack")
                .args(["-L", "-p", "tcp"])
                .args(selected)
                .stderr(Stdio::null())
                .output()
                .await
                .unwrap();
            let text = String::from_utf8_lossy(&listed.stdout);
            if let Some(line) = text.lines().find(|line| line.contains(&state)) {
                return line.split_whitespace().nth(2).unwrap().parse().unwrap();
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
}

/// Waits until the host's connection tracking lists no TCP connection that `selected` names, in options of
/// `conntrack -L`, and then for the ceilings to see them gone: a ceiling's count looks for connections that ended at
/// most once a kernel tick, so one that ended in the tick of its last look still counts.
async fn forgotten(selected: &[&str]) {
    within(async {
        loop {
            let mut listed = Command::new("conntrack");
            listed.args(["-L", "-p", "tcp"]).args(selected).stderr(Stdio::null());
            if listed.output().await.unwrap().stdout.is_empty() {
                return;
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    sleep(Duration::from_millis(50)).await;
}

/// Runs `script` with `sh` in the peer's network namespace.
async fn on_peer(script: &str) {
    let status = Command::new("nsenter")
        .arg(format!("--net={}", env("WEBVPN_TEST_PEER_NETNS")))
        .args(["sh", "-c", script])
        .stdin(Stdio::null())
        .status();
    assert!(within(status).await.unwrap().success(), "{script} failed on the peer");
}

/// Runs `work` on a thread of its own in the peer's network namespace. A socket stays in the namespace it was made in,
/// so only that thread moves there.
fn in_peer<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> std::thread::JoinHandle<T> {
    std::thread::spawn(move || {
        let namespace = std::fs::File::open(env("WEBVPN_TEST_PEER_NETNS")).unwrap();
        // SAFETY: `namespace` is an open file, and the call moves this thread only.
        let moved = unsafe { libc::setns(namespace.as_raw_fd(), libc::CLONE_NEWNET) };
        assert_eq!(moved, 0, "the test runs as root of both namespaces");
        work()
    })
}

/// A UDP socket on `port` in the peer's network namespace.
fn peer_socket(port: u16) -> UdpSocket {
    let made = in_peer(move || {
        let socket = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, port)).unwrap();
        socket.set_nonblocking(true).unwrap();
        socket
    });
    UdpSocket::from_std(made.join().unwrap()).unwrap()
}

/// A TCP socket in the peer's network namespace, bound to `port`, which a socket closed there before may have held.
fn peer_tcp(port: u16) -> tokio::net::TcpSocket {
    let made = in_peer(move || {
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.set_reuseaddr(true).unwrap();
        socket.bind((Ipv4Addr::UNSPECIFIED, port).into()).unwrap();
        socket
    });
    made.join().unwrap()
}

/// Sends `segment`, a TCP segment from [`PEER`], to `target` through a raw socket in the peer's network namespace, as
/// no connection of the peer's own TCP would.
fn raw_from_peer(target: Ipv4Addr, segment: Vec<u8>) {
    let sent = in_peer(move || {
        // SAFETY: a plain call, whose descriptor is owned from here on
        let socket = unsafe { libc::socket(libc::AF_INET, libc::SOCK_RAW, libc::IPPROTO_TCP) };
        assert!(socket >= 0, "the test opens a raw socket in the peer's namespace");
        // SAFETY: `socket` is open, and owned by nothing else
        let socket = unsafe { OwnedFd::from_raw_fd(socket) };
        let to = libc::sockaddr_in {
            sin_family: libc::AF_INET as libc::sa_family_t,
            sin_port: 0,
            sin_addr: libc::in_addr { s_addr: u32::from(target).to_be() },
            sin_zero: [0; 8],
        };
        let address = (&to as *const libc::sockaddr_in).cast();
        let size = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
        let data = segment.as_ptr().cast();
        // SAFETY: `socket` is open, and `data` and `address` point to `segment.len()` and `size` bytes
        let sent = unsafe { libc::sendto(socket.as_raw_fd(), data, segment.len(), 0, address, size) };
        (sent, segment.len())
    });
    let (sent, length) = sent.join().unwrap();
    assert_eq!(sent, length as isize, "the raw socket sent the whole segment");
}

/// Closes `stream` with a reset, as a server that closes with a linger of 0 does.
fn close_with_reset(stream: std::net::TcpStream) {
    let linger = libc::linger { l_onoff: 1, l_linger: 0 };
    let size = std::mem::size_of::<libc::linger>() as libc::socklen_t;
    let option = (&linger as *const libc::linger).cast();
    // SAFETY: `stream` is an open socket, and `option` points to a linger of `size` bytes.
    let set = unsafe { libc::setsockopt(stream.as_raw_fd(), libc::SOL_SOCKET, libc::SO_LINGER, option, size) };
    assert_eq!(set, 0, "SO_LINGER is set");
}

/// Waits for a thread [`in_peer`] started.
async fn joined<T>(thread: std::thread::JoinHandle<T>) -> T {
    within(async {
        while !thread.is_finished() {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    thread.join().unwrap()
}

/// The public ports a relay gives a tunnel at `address`, of either pool: its first port and how many.
fn block(address: Ipv4Addr) -> (u16, u16) {
    let (pool, first) = if POOL_2.contains(&address) { (POOL_2, PUBLIC_PORTS_2.0) } else { (POOL, PUBLIC_PORTS.0) };
    let k = pool.iter().position(|&held| held == address).expect("an address of a pool") as u16;
    (first + k * PORTS_PER_TUNNEL, PORTS_PER_TUNNEL)
}

/// Sends a datagram from `peer` to the tunnel's first public port, and waits for it on the tunnel.
async fn to_public_port(tunnel: &mut Tunnel, peer: &UdpSocket) {
    let (address, public, from) = (tunnel.address, tunnel.first_port, peer.local_addr().unwrap().port());
    within(peer.send_to(b"in", (OUTSIDE, public))).await.unwrap();
    let arrived = |p: &Packet| from_peer(p, UDP) && p.target == address && p.ports() == (from, public);
    tunnel.expect("a datagram to a public port under its ceiling", arrived).await;
}

/// From `from` to the public ports of `to` at the host's own address: a datagram from the port `udp.0` to `udp.1` and
/// its answer, then a TCP connection from `tcp.0` to `tcp.1` with data both ways, which `from` then resets. `to` sees
/// each come from the own address, from the same port when it is one of `from`'s public ports and from a port of
/// [`PRIVATE_PORTS`] when not, and `from` sees the answers come from `to`'s ports. The host keeps the open connection
/// no longer than the relay. Gives the bytes of the packets sent, each of which arrives once.
async fn reach(from: &mut Tunnel, to: &mut Tunnel, udp: (u16, u16), tcp: (u16, u16)) -> usize {
    let (source, target) = (from.address, to.address);
    let block = from.first_port..from.first_port + PORTS_PER_TUNNEL;
    let seen_from = |port: u16, seen: u16| {
        if block.contains(&port) { seen == port } else { PRIVATE_PORTS.contains(&seen) }
    };
    let to_target = |p: &Packet, protocol: u8, port: u16| {
        p.source == OUTSIDE && p.target == target && p.protocol == protocol && p.whole() && p.ports().1 == port
    };
    let back = |p: &Packet, protocol: u8, ports: (u16, u16)| {
        p.source == OUTSIDE && p.target == source && p.protocol == protocol && p.whole() && p.ports() == ports
    };

    let datagram = udp_packet((source, udp.0), (OUTSIDE, udp.1), b"over");
    from.send(&datagram).await;
    let arrived = to.expect("a datagram from another tunnel", |p| to_target(p, UDP, udp.1)).await;
    let seen = arrived.ports().0;
    assert!(seen_from(udp.0, seen) && arrived.payload[8..] == *b"over", "from {udp:?}: {arrived:?}");
    let answer = udp_packet((target, udp.1), (OUTSIDE, seen), b"back");
    to.send(&answer).await;
    let answered = from.expect("the answer to it", |p| back(p, UDP, (udp.1, udp.0))).await;
    assert_eq!(&answered.payload[8..], b"back");

    let segment = |(address, port): (Ipv4Addr, u16), to: u16, numbers: (u32, u32), flags: u8, data: &[u8]| {
        whole(address, OUTSIDE, TCP, &tcp_carrying((address, port), (OUTSIDE, to), numbers, flags, data))
    };
    let syn = segment((source, tcp.0), tcp.1, (9000, 0), 0x02, b"");
    from.send(&syn).await;
    let opening = to.expect("a SYN from another tunnel", |p| to_target(p, TCP, tcp.1) && p.payload[13] == 0x02).await;
    let seen = opening.ports().0;
    assert!(seen_from(tcp.0, seen), "from {tcp:?}: {opening:?}");
    let syn_ack = segment((target, tcp.1), seen, (3000, 9001), 0x12, b"");
    to.send(&syn_ack).await;
    from.expect("its SYN and ACK", |p| back(p, TCP, (tcp.1, tcp.0)) && p.payload[13] == 0x12).await;
    let ping = segment((source, tcp.0), tcp.1, (9001, 3001), 0x18, b"ping");
    from.send(&ping).await;
    let data = to.expect("the sender's data", |p| to_target(p, TCP, tcp.1) && !tcp_data(p).is_empty()).await;
    assert_eq!((data.ports().0, tcp_data(&data)), (seen, &b"ping"[..]));
    let pong = segment((target, tcp.1), seen, (3001, 9005), 0x18, b"pong");
    to.send(&pong).await;
    let data = from.expect("the receiver's data", |p| back(p, TCP, (tcp.1, tcp.0)) && !tcp_data(p).is_empty()).await;
    assert_eq!(tcp_data(&data), b"pong");
    let ack = segment((source, tcp.0), tcp.1, (9005, 3005), 0x10, b"");
    from.send(&ack).await;
    to.expect("the sender's acknowledgment", |p| to_target(p, TCP, tcp.1) && p.payload[13] == 0x10).await;
    // once every byte is acknowledged: the host keeps a connection with bytes in flight 5 minutes at most anyway
    let life = tracked_life("ESTABLISHED", &["--orig-src", &source.to_string(), "--sport", &tcp.0.to_string()]).await;
    assert!(life <= TCP_OPEN_LIFE, "the host keeps the quiet open connection between tunnels {life} s");
    let reset = segment((source, tcp.0), tcp.1, (9005, 0), 0x04, b"");
    from.send(&reset).await;
    to.expect("the sender's reset", |p| to_target(p, TCP, tcp.1) && p.payload[13] & 0x04 != 0).await;
    [datagram, answer, syn, syn_ack, ping, pong, ack, reset].iter().map(Vec::len).sum()
}

/// Asks `session`'s relay for a TCP connection to the public port `port` of `tunnel` at the host's own address, plays
/// the tunnel's end of it, and carries bytes both ways on it. The tunnel sees it come from the own address, and the
/// host keeps the open connection no longer than the relay. Gives the socket, left open, and its stream.
async fn connect_to_tunnel(session: &mut Session, tunnel: &mut Tunnel, port: u16) -> (u32, (SendStream, RecvStream)) {
    let (address, remote) = (tunnel.address, SocketAddr::from((OUTSIDE, port)));
    let id = session.next_id;
    session.next_id += 1;
    session.send(ClientPacket::TcpConnect { id, remote }).await;
    let opening = |p: &Packet| p.source == OUTSIDE && p.protocol == TCP && p.ports().1 == port && p.payload[13] == 0x02;
    let syn = tunnel.expect("the host's SYN", opening).await;
    let (from, sequence) = (syn.ports().0, u32::from_be_bytes(syn.payload[4..8].try_into().unwrap()));
    let segment = |numbers: (u32, u32), flags: u8, data: &[u8]| {
        whole(address, OUTSIDE, TCP, &tcp_carrying((address, port), (OUTSIDE, from), numbers, flags, data))
    };
    tunnel.send(&segment((5000, sequence + 1), 0x12, b"")).await;
    let opened = session.next().await;
    let RelayPacket::Socket { id: answered, socket, remote: told, .. } = opened else { panic!("{opened:?}") };
    assert_eq!((answered, told), (id, Some(remote)));
    let (reply_source, reply_port) = (address.to_string(), port.to_string());
    let life = tracked_life("ESTABLISHED", &["--reply-src", &reply_source, "--reply-port-src", &reply_port]).await;
    assert!(life <= TCP_OPEN_LIFE, "the host keeps a client's quiet open connection to a tunnel {life} s");
    let (mut send, mut recv) = session.socket_stream(socket).await;
    within(send.write_all(b"to the tunnel")).await.unwrap();
    let on_it = |p: &Packet| p.source == OUTSIDE && p.target == address && p.ports() == (from, port);
    let data = tunnel.expect("the client's bytes", |p| on_it(p) && !tcp_data(p).is_empty()).await;
    assert_eq!(tcp_data(&data), b"to the tunnel");
    tunnel.send(&segment((5001, sequence + 14), 0x18, b"from the tunnel")).await;
    let mut back = [0; 15];
    within(recv.read_exact(&mut back)).await.unwrap();
    assert_eq!(&back, b"from the tunnel");
    // the host's acknowledgment, after which nothing of this connection is on its way to the tunnel
    tunnel.expect("the host's acknowledgment", |p| on_it(p) && p.payload[8..12] == 5016u32.to_be_bytes()).await;
    (socket, (send, recv))
}

/// Answers each datagram on the peer's [`UDP_WHO`] with the source address it came from.
fn answer_who() {
    let socket = peer_socket(UDP_WHO);
    tokio::spawn(async move {
        let mut buf = [0; 64];
        while let Ok((_, from)) = socket.recv_from(&mut buf).await {
            let _ = socket.send_to(from.ip().to_string().as_bytes(), from).await;
        }
    });
}

/// A session with a relay, over WebTransport on its self-signed certificate.
struct Session {
    relay: Relay,
    /// What the relay's hello offers.
    features: u32,
    connection: Connection,
    control: SendStream,
    replies: RecvStream,
    buf: Vec<u8>,
    next_id: u32,
}

impl Session {
    async fn open(relay: Relay) -> Self {
        let hash = Sha256Digest::from_str_fmt(&http(relay.http, "/cert-hash").await, Sha256DigestFmt::BytesArray);
        let config = wtransport::ClientConfig::builder()
            .with_bind_address((LOCALHOST, 0).into())
            .with_server_certificate_hashes([hash.unwrap()])
            .build();
        let endpoint = Endpoint::client(config).unwrap();
        let url = format!("https://127.0.0.1:{}/", relay.webtransport);
        let connection = within(endpoint.connect(url)).await.unwrap();
        let (control, replies) = within(connection.accept_bi()).await.unwrap();
        let mut session = Self { relay, features: 0, connection, control, replies, buf: Vec::new(), next_id: 1 };
        let RelayPacket::Hello(hello) = session.next().await else { panic!("the relay did not start with its hello") };
        session.features = hello.features;
        session.send(ClientPacket::Hello(Hello::new(0, "ip tunnel test"))).await;
        session
    }

    async fn send(&mut self, packet: ClientPacket) {
        let mut frame = Vec::new();
        packet.encode(&mut frame);
        within(self.control.write_all(&frame)).await.unwrap();
    }

    async fn next(&mut self) -> RelayPacket {
        within(async {
            loop {
                if let Some((packet, taken)) = RelayPacket::decode(&self.buf).unwrap() {
                    self.buf.drain(..taken);
                    return packet;
                }
                assert_ne!(self.replies.read_buf(&mut self.buf).await.unwrap(), 0, "the control stream ended");
            }
        })
        .await
    }

    async fn tunnel(&mut self) -> Tunnel {
        assert_eq!(self.features & features::IP, features::IP, "the relay offers IP tunnels");
        let id = self.next_id;
        self.next_id += 1;
        self.send(ClientPacket::IpOpen { id }).await;
        let RelayPacket::IpTunnel { id: answered, socket, mtu, ipv4, ipv6, public_ipv4, first_port, ports, .. } =
            self.next().await
        else {
            panic!("the tunnel was not opened");
        };
        assert_eq!((answered, mtu, ipv6), (id, 1500, None));
        let address = ipv4.expect("an IPv4 address");
        assert!(self.relay.pool.contains(&address), "{address} is not one of the pool's");
        let public = (ports > 0).then_some(OUTSIDE);
        assert_eq!((public_ipv4, first_port, ports), (public, block(address).0, block(address).1), "{address}");
        let (send, mut recv) = within(self.connection.accept_bi()).await.unwrap();
        let mut named = [0; 4];
        within(recv.read_exact(&mut named)).await.unwrap();
        assert_eq!(u32::from_be_bytes(named), socket);
        let (arrived, packets) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            let mut buf = Vec::new();
            loop {
                while let Some((packet, taken)) = ip::decode(&buf) {
                    let _ = arrived.send(packet.to_vec());
                    buf.drain(..taken);
                }
                if !matches!(recv.read_buf(&mut buf).await, Ok(1..)) {
                    return;
                }
            }
        });
        Tunnel { socket, address, first_port, send, packets }
    }

    /// The stream the relay opened for the socket `socket`, past the socket's number it starts with.
    async fn socket_stream(&mut self, socket: u32) -> (SendStream, RecvStream) {
        let (send, mut recv) = within(self.connection.accept_bi()).await.unwrap();
        let mut named = [0; 4];
        within(recv.read_exact(&mut named)).await.unwrap();
        assert_eq!(u32::from_be_bytes(named), socket);
        (send, recv)
    }

    /// Sends `request`, made with the next id, and gives the relay's answer to it, which must be the next packet on the
    /// control stream.
    async fn ask(&mut self, request: impl FnOnce(u32) -> ClientPacket) -> RelayPacket {
        let id = self.next_id;
        self.next_id += 1;
        self.send(request(id)).await;
        let answer = self.next().await;
        let answered = match answer {
            RelayPacket::Ok { id } | RelayPacket::Error { id, .. } | RelayPacket::Socket { id, .. } => id,
            _ => panic!("{answer:?} answers no request"),
        };
        assert_eq!(answered, id, "{answer:?}");
        answer
    }

    async fn close(&mut self, tunnel: Tunnel) {
        let id = self.next_id;
        self.next_id += 1;
        self.send(ClientPacket::IpClose { id, socket: tunnel.socket }).await;
        assert_eq!(self.next().await, RelayPacket::Ok { id });
    }
}

struct Tunnel {
    socket: u32,
    address: Ipv4Addr,
    /// The first of its public ports, or 0 for none.
    first_port: u16,
    send: SendStream,
    packets: mpsc::UnboundedReceiver<Vec<u8>>,
}

impl Tunnel {
    async fn send(&mut self, packet: &[u8]) {
        let mut frame = Vec::new();
        ip::encode(packet, &mut frame);
        within(self.send.write_all(&frame)).await.unwrap();
    }

    /// The first packet to arrive that `wanted` takes, skipping others.
    async fn expect(&mut self, what: &str, wanted: impl Fn(&Packet) -> bool) -> Packet {
        let deadline = Instant::now() + WAIT;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let packet = timeout(left, self.packets.recv()).await.unwrap_or_else(|_| panic!("no {what} arrived"));
            let packet = Packet::read(&packet.expect("the tunnel's stream is open"));
            if wanted(&packet) {
                return packet;
            }
        }
    }

    /// Fails when anything arrives for a while.
    async fn quiet(&mut self, what: &str) {
        if let Ok(Some(packet)) = timeout(QUIET, self.packets.recv()).await {
            panic!("{what}: a packet arrived: {:?}", Packet::read(&packet));
        }
    }
}

/// An IPv4 packet, as far as the test reads one.
#[derive(Debug, Clone)]
struct Packet {
    source: Ipv4Addr,
    target: Ipv4Addr,
    protocol: u8,
    id: u16,
    more_fragments: bool,
    /// In bytes.
    offset: usize,
    payload: Vec<u8>,
}

impl Packet {
    fn read(bytes: &[u8]) -> Self {
        assert_eq!(bytes[0] >> 4, 4, "an IPv4 packet");
        let header = usize::from(bytes[0] & 0x0f) * 4;
        let total = usize::from(u16::from_be_bytes([bytes[2], bytes[3]]));
        assert_eq!(total, bytes.len());
        let flags = u16::from_be_bytes([bytes[6], bytes[7]]);
        Self {
            source: Ipv4Addr::new(bytes[12], bytes[13], bytes[14], bytes[15]),
            target: Ipv4Addr::new(bytes[16], bytes[17], bytes[18], bytes[19]),
            protocol: bytes[9],
            id: u16::from_be_bytes([bytes[4], bytes[5]]),
            more_fragments: flags & 0x2000 != 0,
            offset: usize::from(flags & 0x1fff) * 8,
            payload: bytes[header..].to_vec(),
        }
    }

    fn whole(&self) -> bool {
        !self.more_fragments && self.offset == 0
    }

    /// The source and destination ports of a whole TCP or UDP packet.
    fn ports(&self) -> (u16, u16) {
        let p = &self.payload;
        (u16::from_be_bytes([p[0], p[1]]), u16::from_be_bytes([p[2], p[3]]))
    }
}

fn checksum(chunks: &[&[u8]]) -> u16 {
    let mut sum = 0u32;
    for chunk in chunks {
        for pair in chunk.chunks(2) {
            sum += u32::from(u16::from_be_bytes([pair[0], *pair.get(1).unwrap_or(&0)]));
        }
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// One IPv4 packet, or a fragment of one: `offset` in bytes, a multiple of 8.
fn ipv4(
    source: Ipv4Addr,
    target: Ipv4Addr,
    protocol: u8,
    ttl: u8,
    (id, offset, more): (u16, usize, bool),
    payload: &[u8],
) -> Vec<u8> {
    let total = (20 + payload.len()) as u16;
    let flags = (offset / 8) as u16 | if more { 0x2000 } else { 0 };
    let mut packet = vec![0x45, 0];
    packet.extend_from_slice(&total.to_be_bytes());
    packet.extend_from_slice(&id.to_be_bytes());
    packet.extend_from_slice(&flags.to_be_bytes());
    packet.extend_from_slice(&[ttl, protocol, 0, 0]);
    packet.extend_from_slice(&source.octets());
    packet.extend_from_slice(&target.octets());
    let sum = checksum(&[&packet]);
    packet[10..12].copy_from_slice(&sum.to_be_bytes());
    packet.extend_from_slice(payload);
    packet
}

fn whole(source: Ipv4Addr, target: Ipv4Addr, protocol: u8, payload: &[u8]) -> Vec<u8> {
    ipv4(source, target, protocol, 64, (0x4242, 0, false), payload)
}

fn icmp_echo(id: u16, sequence: u16, data: &[u8]) -> Vec<u8> {
    let mut message = vec![8, 0, 0, 0];
    message.extend_from_slice(&id.to_be_bytes());
    message.extend_from_slice(&sequence.to_be_bytes());
    message.extend_from_slice(data);
    let sum = checksum(&[&message]);
    message[2..4].copy_from_slice(&sum.to_be_bytes());
    message
}

fn pseudo(source: Ipv4Addr, target: Ipv4Addr, protocol: u8, length: usize) -> Vec<u8> {
    let mut header = Vec::new();
    header.extend_from_slice(&source.octets());
    header.extend_from_slice(&target.octets());
    header.extend_from_slice(&[0, protocol]);
    header.extend_from_slice(&(length as u16).to_be_bytes());
    header
}

fn udp(source: (Ipv4Addr, u16), target: (Ipv4Addr, u16), data: &[u8]) -> Vec<u8> {
    let length = 8 + data.len();
    let mut datagram = Vec::new();
    datagram.extend_from_slice(&source.1.to_be_bytes());
    datagram.extend_from_slice(&target.1.to_be_bytes());
    datagram.extend_from_slice(&(length as u16).to_be_bytes());
    datagram.extend_from_slice(&[0, 0]);
    datagram.extend_from_slice(data);
    let sum = checksum(&[&pseudo(source.0, target.0, UDP, length), &datagram]);
    datagram[6..8].copy_from_slice(&sum.to_be_bytes());
    datagram
}

fn tcp(source: (Ipv4Addr, u16), target: (Ipv4Addr, u16), sequence: u32, flags: u8) -> Vec<u8> {
    tcp_acking(source, target, (sequence, 0), flags)
}

/// A TCP segment with its sequence and acknowledgment numbers.
fn tcp_acking(source: (Ipv4Addr, u16), target: (Ipv4Addr, u16), numbers: (u32, u32), flags: u8) -> Vec<u8> {
    tcp_carrying(source, target, numbers, flags, &[])
}

/// A TCP segment with its sequence and acknowledgment numbers, and `data`.
fn tcp_carrying(
    source: (Ipv4Addr, u16),
    target: (Ipv4Addr, u16),
    (sequence, ack): (u32, u32),
    flags: u8,
    data: &[u8],
) -> Vec<u8> {
    let mut segment = Vec::new();
    segment.extend_from_slice(&source.1.to_be_bytes());
    segment.extend_from_slice(&target.1.to_be_bytes());
    segment.extend_from_slice(&sequence.to_be_bytes());
    segment.extend_from_slice(&ack.to_be_bytes());
    segment.extend_from_slice(&[5 << 4, flags]);
    segment.extend_from_slice(&64240u16.to_be_bytes());
    segment.extend_from_slice(&[0, 0, 0, 0]);
    segment.extend_from_slice(data);
    let sum = checksum(&[&pseudo(source.0, target.0, TCP, segment.len()), &segment]);
    segment[16..18].copy_from_slice(&sum.to_be_bytes());
    segment
}

/// The data a TCP segment carries, past its header and options.
fn tcp_data(packet: &Packet) -> &[u8] {
    &packet.payload[usize::from(packet.payload[12] >> 4) * 4..]
}

fn udp_packet(source: (Ipv4Addr, u16), target: (Ipv4Addr, u16), data: &[u8]) -> Vec<u8> {
    whole(source.0, target.0, UDP, &udp(source, target, data))
}

fn from_peer(packet: &Packet, protocol: u8) -> bool {
    packet.source == PEER && packet.protocol == protocol && packet.whole()
}

/// This relay runs in the test, with no setting but its loopback ports.
#[tokio::test]
#[ignore = "needs the network tests/ip-tunnel.sh builds"]
async fn a_relay_told_of_no_address_leads_no_client_to_the_host_s_own_programs() {
    let mut settings = Settings::parse(|_| Err(VarError::NotPresent)).unwrap();
    settings.address = LOCALHOST.into();
    (settings.webtransport_port, settings.websocket_port, settings.http_port) = (0, 0, 0);
    let daemon = within(Daemon::start(settings)).await.unwrap();
    let ports = daemon.ports();
    let mut session = Session::open(Relay { http: ports.http, webtransport: ports.webtransport, pool: POOL }).await;
    let program = std::net::TcpListener::bind((OUTSIDE, 0)).unwrap();
    let remote = program.local_addr().unwrap();
    let refused = session.ask(|id| ClientPacket::TcpConnect { id, remote }).await;
    assert!(matches!(refused, RelayPacket::Error { code: ErrorCode::REFUSED, .. }), "{refused:?}");
    println!("ok: a relay told of no address refuses a connection to the host's public one");
}

#[tokio::test]
#[ignore = "needs the network tests/ip-tunnel.sh builds"]
async fn tunnels_reach_a_real_network_and_take_only_answers() {
    answer_who();
    let mut session = Session::open(RELAY).await;
    let mut first = session.tunnel().await;
    let me = first.address;

    first.send(&whole(me, PEER, ICMP, &icmp_echo(0x1234, 1, b"tunnel"))).await;
    let reply = first.expect("echo reply", |p| from_peer(p, ICMP) && p.payload[0] == 0).await;
    assert_eq!((&reply.payload[4..6], &reply.payload[8..]), (&0x1234u16.to_be_bytes()[..], &b"tunnel"[..]));
    println!("ok 1: an ICMP echo request gets its echo reply");

    first.send(&udp_packet((me, 40002), (PEER, UDP_WHO), b"who")).await;
    let answer = first.expect("UDP answer", |p| from_peer(p, UDP) && p.ports() == (UDP_WHO, 40002)).await;
    let seen = String::from_utf8_lossy(&answer.payload[8..]).trim().to_owned();
    assert_eq!(seen.parse::<IpAddr>().ok(), Some(OUTSIDE.into()), "the peer saw {seen:?}");
    first.send(&udp_packet((me, 40012), (PEER_2, UDP_WHO), b"who")).await;
    let answer = first
        .expect("UDP answer on the second interface", |p| p.source == PEER_2 && p.ports() == (UDP_WHO, 40012))
        .await;
    let seen = String::from_utf8_lossy(&answer.payload[8..]).trim().to_owned();
    assert_eq!(seen.parse::<IpAddr>().ok(), Some(OUTSIDE_2.into()), "the peer saw {seen:?} on the second interface");
    println!("ok 2: a UDP datagram gets its answer, from the address translated on either interface");

    first.send(&whole(me, PEER, TCP, &tcp((me, 40003), (PEER, TCP_LISTENER), 1000, 0x02))).await;
    let syn_ack = first
        .expect("SYN and ACK", |p| from_peer(p, TCP) && p.ports() == (TCP_LISTENER, 40003) && p.payload[13] == 0x12)
        .await;
    assert_eq!(syn_ack.payload[8..12], 1001u32.to_be_bytes(), "the SYN is acknowledged");
    let theirs = u32::from_be_bytes(syn_ack.payload[4..8].try_into().unwrap());
    first.send(&whole(me, PEER, TCP, &tcp_acking((me, 40003), (PEER, TCP_LISTENER), (1001, theirs + 1), 0x10))).await;
    let life = tracked_life("ESTABLISHED", &["--orig-src", &me.to_string(), "--sport", "40003"]).await;
    assert!(life <= TCP_OPEN_LIFE, "the host keeps the quiet open connection {life} s");
    first.send(&whole(me, PEER, TCP, &tcp((me, 40003), (PEER, TCP_LISTENER), 1001, 0x04))).await;
    println!("ok 3: a TCP SYN gets a SYN and ACK, and the host keeps the open connection no longer than the relay");

    first.send(&whole(me, PEER, TCP, &tcp((me, 40013), (PEER, TCP_SILENT), 3000, 0x02))).await;
    let opening = ["--orig-src", &me.to_string(), "--sport", "40013"];
    let life = tracked_life("SYN_SENT", &opening).await;
    assert!(life > SYN_SENT_LIFE - 5, "the host keeps a TCP opening that gets no answer only {life} s");
    // as the page's stack resets an opening it gives up. The relay writes a tunnel's packets in order, so the host took
    // the reset once the echo sent after it is answered.
    first.send(&whole(me, PEER, TCP, &tcp((me, 40013), (PEER, TCP_SILENT), 3001, 0x04))).await;
    first.send(&whole(me, PEER, ICMP, &icmp_echo(0x2020, 1, b"after the reset"))).await;
    first.expect("echo reply", |p| from_peer(p, ICMP) && p.payload[0] == 0).await;
    let listed = Command::new("conntrack").args(["-L", "-p", "tcp"]).args(opening).stderr(Stdio::null()).output();
    let listed = within(listed).await.unwrap().stdout;
    assert!(listed.is_empty(), "the host keeps an opening its opener reset: {}", String::from_utf8_lossy(&listed));
    println!(
        "ok 20: the host keeps a TCP opening that gets no answer {SYN_SENT_LIFE} s, and forgets it at once when its \
         opener resets it"
    );

    let expiring = ipv4(me, PEER, UDP, 1, (0x4343, 0, false), &udp((me, 40004), (PEER, UDP_WHO), b"ttl"));
    first.send(&expiring).await;
    let exceeded = first.expect("time exceeded", |p| p.protocol == ICMP && p.payload[0] == 11).await;
    assert_eq!(exceeded.source, DEVICE, "the hop is the relay's host");
    assert_eq!(&exceeded.payload[8 + 12..8 + 20], &[me.octets(), PEER.octets()].concat()[..], "it quotes the datagram");
    println!("ok 4: a time to live of 1 gets a time exceeded from the relay's host");

    let data: Vec<u8> = (0..2892u32).map(|i| i as u8).collect();
    let echo = icmp_echo(0x5678, 2, &data);
    first.send(&ipv4(me, PEER, ICMP, 64, (0x4444, 0, true), &echo[..1480])).await;
    first.send(&ipv4(me, PEER, ICMP, 64, (0x4444, 1480, false), &echo[1480..])).await;
    let mut pieces = Vec::new();
    let mut whole_reply = None;
    while whole_reply.is_none() {
        let piece =
            first.expect("a fragment of the reply", |p| p.source == PEER && p.protocol == ICMP && !p.whole()).await;
        pieces.push(piece);
        let id = pieces[0].id;
        let mut ours: Vec<_> = pieces.iter().filter(|p| p.id == id).collect();
        ours.sort_by_key(|p| p.offset);
        let mut joined = Vec::new();
        for piece in &ours {
            if piece.offset == joined.len() {
                joined.extend_from_slice(&piece.payload);
            }
        }
        if ours.last().is_some_and(|last| !last.more_fragments) && joined.len() == echo.len() {
            whole_reply = Some((ours.len(), joined));
        }
    }
    let (count, reply) = whole_reply.unwrap();
    assert!(count >= 2, "the reply came in {count} pieces");
    assert_eq!((reply[0], &reply[4..6], &reply[8..]), (0, &0x5678u16.to_be_bytes()[..], &data[..]));
    println!("ok 5: an echo of about 3000 bytes in two fragments gets its reply, in {count} fragments");

    let before = dropped("source").await;
    let other = *POOL.iter().rev().find(|&&address| address != me).unwrap();
    first.send(&udp_packet((other, 40006), (PEER, UDP_SINK), b"not mine")).await;
    sleep(QUIET).await;
    let sink = std::fs::read(env("WEBVPN_TEST_SINK")).unwrap_or_default();
    assert!(sink.is_empty(), "the peer received {} bytes", sink.len());
    assert_eq!(dropped("source").await, before + 1);
    println!("ok 6: a packet from another source is dropped and counted, the peer received nothing");

    let mut second = session.tunnel().await;
    let them = second.address;
    second.send(&udp_packet((them, 5000), (me, 6000), b"to the first")).await;
    first.send(&udp_packet((me, 6000), (them, 5000), b"to the second")).await;
    second.quiet("the second tunnel").await;
    first.quiet("the first tunnel").await;
    println!("ok 7: a second tunnel's address cannot be reached from the first");

    session.close(first).await;
    let mut third = session.tunnel().await;
    assert_ne!(third.address, me, "the address just freed was given again");
    println!("ok 9: after a close, the next tunnel gets another address than the one freed");

    let held = third.address;
    // from a port the host keeps toward the peer, so that the peer's answer to it reaches the relay
    third.send(&udp_packet((held, 61008), (PEER, UDP_SILENT), b"earlier holder")).await;
    sleep(Duration::from_millis(200)).await;
    session.close(third).await;
    let mut later = loop {
        let tunnel = session.tunnel().await;
        if tunnel.address == held {
            break tunnel;
        }
        session.close(tunnel).await;
    };
    let before = dropped("unasked").await;
    on_peer(&format!("printf unasked | socat -u - UDP-SENDTO:{held}:61008,sourceport={UDP_SILENT}")).await;
    later.quiet("a datagram straight to the address").await;
    assert_eq!(dropped("unasked").await, before, "the host's rules drop it before the relay");
    on_peer(&format!("printf unasked | socat -u - UDP-SENDTO:{OUTSIDE}:61008,sourceport={UDP_SILENT}")).await;
    later.quiet("an answer to the earlier holder").await;
    assert_eq!(dropped("unasked").await, before + 1, "the relay drops the earlier holder's answer");
    println!(
        "ok 8: a datagram the peer sends unasked does not arrive, and the relay counts the one that passed the host"
    );

    // the peer is there, by the host's own route: only the host's rules keep the tunnel's echo from its reply
    let host = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await.unwrap();
    host.send_to(b"who", (PRIVATE, UDP_WHO)).await.unwrap();
    within(host.recv(&mut [0; 64])).await.expect("the peer is reached at its private address");
    let before = dropped("refused").await;
    later.send(&whole(held, PRIVATE, ICMP, &icmp_echo(0x1010, 1, b"private"))).await;
    // Another firewall of tests/ip-tunnel.sh takes the first datagram out of connection tracking, so that it would
    // leave with the tunnel's address, and maps the second, to a public address no one holds, on to the peer's sink
    // at its private address.
    later.send(&udp_packet((held, 40011), (PRIVATE, UDP_WHO), b"untracked")).await;
    later.send(&udp_packet((held, 40010), (Ipv4Addr::new(11, 0, 0, 3), 7010), b"mapped")).await;
    later.quiet("an echo reply from a reserved destination").await;
    assert_eq!(dropped("refused").await, before, "the relay lets private targets through: the host's rules drop it");
    on_peer("nft list chain ip peer from_pool | grep -q 'counter packets 0 '").await;
    let sink = std::fs::read(env("WEBVPN_TEST_SINK")).unwrap_or_default();
    assert!(sink.is_empty(), "the datagram mapped to a private address reached it: {sink:?}");
    println!(
        "ok 10: a private destination outside the pool, which the peer answers, is not reached, also when another \
         firewall takes the packet out of connection tracking or maps a public destination to it"
    );
    session.close(later).await;

    // The second tunnel's address holds no connection since check 7, and the openings' resets leave it so.
    let opening = |port: u16, sequence: u32, flags: u8| {
        whole(them, PEER, TCP, &tcp((them, port), (PEER, TCP_SILENT), sequence, flags))
    };
    let before = (counted("flows_over_ceiling").await, reached_silent().await);
    let ports = 42000..42000 + FLOWS_PER_ADDRESS;
    for port in ports.clone() {
        second.send(&opening(port, 4000, 0x02)).await;
    }
    for refused in ports.end..ports.end + 3 {
        second.send(&opening(refused, 4000, 0x02)).await;
        second.send(&opening(ports.start, 4000, 0x02)).await;
    }
    sleep(QUIET).await;
    let after = (counted("flows_over_ceiling").await, reached_silent().await);
    let reached = before.1 + u64::from(FLOWS_PER_ADDRESS) + 3;
    assert_eq!(after, (before.0 + 3, reached), "only the refused openings are dropped and counted");
    for port in ports {
        second.send(&opening(port, 4001, 0x04)).await;
    }
    println!(
        "ok 21: at a full ceiling, a SYN sent again on an opening the host tracks passes right after a refused \
         attempt, and only the refused attempts are counted"
    );

    // A connection the peer resets stays tracked as closed for nft's 10 s, which no ceiling counts. The listener stays,
    // so that the connection's ports opened again would be answered if their SYN passed.
    let silent = ["--orig-src", &them.to_string(), "--dport", &TCP_SILENT.to_string()];
    forgotten(&silent).await;
    let listener = in_peer(|| std::net::TcpListener::bind((Ipv4Addr::UNSPECIFIED, TCP_RESETTING)).unwrap());
    let listener = listener.join().unwrap();
    let resetting = std::thread::spawn(move || {
        close_with_reset(listener.accept().unwrap().0);
        listener
    });
    let to_resetting = |(sequence, ack): (u32, u32), flags: u8| {
        whole(them, PEER, TCP, &tcp_acking((them, 43000), (PEER, TCP_RESETTING), (sequence, ack), flags))
    };
    second.send(&to_resetting((5000, 0), 0x02)).await;
    let answer = |p: &Packet| from_peer(p, TCP) && p.ports() == (TCP_RESETTING, 43000) && p.payload[13] == 0x12;
    let syn_ack = second.expect("SYN and ACK", answer).await;
    let theirs = u32::from_be_bytes(syn_ack.payload[4..8].try_into().unwrap());
    second.send(&to_resetting((5001, theirs + 1), 0x10)).await;
    let _listening = joined(resetting).await;
    let reset = |p: &Packet| from_peer(p, TCP) && p.ports() == (TCP_RESETTING, 43000) && p.payload[13] & 0x04 != 0;
    second.expect("the peer's reset", reset).await;
    tracked_life("CLOSE", &["--orig-src", &them.to_string(), "--sport", "43000"]).await;
    let silent_before = reached_silent().await;
    let ports = 43100..43100 + FLOWS_PER_ADDRESS;
    for port in ports.clone() {
        second.send(&opening(port, 4000, 0x02)).await;
    }
    within(async {
        while reached_silent().await < silent_before + u64::from(FLOWS_PER_ADDRESS) {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    let before = counted("flows_over_ceiling").await;
    second.send(&to_resetting((6000, 0), 0x02)).await;
    second.send(&opening(ports.end, 4000, 0x02)).await;
    second.quiet("a connection the peer reset, opened again on its ports at a full ceiling").await;
    assert_eq!(counted("flows_over_ceiling").await, before + 1, "the ceiling is full, and counts a new opening");
    for port in ports {
        second.send(&opening(port, 4001, 0x04)).await;
    }
    forgotten(&silent).await;
    println!(
        "ok 23: a connection the peer reset, opened again on its ports at a full ceiling while the host still \
         tracks it, gets no answer"
    );

    // A SYN sent again after a lost answer meets the entry of an answered opening, which the host keeps nft's 60 s,
    // and passes. The peer answers with SYN cookies, so it keeps no state, and does not send its answer again itself.
    on_peer("echo 2 >/proc/sys/net/ipv4/tcp_syncookies").await;
    let to_listener = |(sequence, ack): (u32, u32), flags: u8| {
        whole(them, PEER, TCP, &tcp_acking((them, 43300), (PEER, TCP_LISTENER), (sequence, ack), flags))
    };
    let answer = |p: &Packet| from_peer(p, TCP) && p.ports() == (TCP_LISTENER, 43300) && p.payload[13] == 0x12;
    second.send(&to_listener((7000, 0), 0x02)).await;
    second.expect("SYN and ACK", answer).await;
    second.send(&to_listener((7000, 0), 0x02)).await;
    let syn_ack = second.expect("SYN and ACK to the SYN sent again", answer).await;
    let theirs = u32::from_be_bytes(syn_ack.payload[4..8].try_into().unwrap());
    second.send(&to_listener((7001, theirs + 1), 0x10)).await;
    tracked_life("ESTABLISHED", &["--orig-src", &them.to_string(), "--sport", "43300"]).await;
    second.send(&to_listener((7001, theirs + 1), 0x04)).await;
    on_peer("echo 1 >/proc/sys/net/ipv4/tcp_syncookies").await;
    println!("ok 24: a SYN sent again after its answer was lost gets an answer, and the connection opens");

    let sent_from = [me, them, held];
    let mut fresh = loop {
        let tunnel = session.tunnel().await;
        if !sent_from.contains(&tunnel.address) {
            break tunnel;
        }
        session.close(tunnel).await;
    };
    let address = fresh.address;
    // The peer fills the count of connections to the address's public ports, from as many source ports, and the
    // tunnel's own still pass. The reverse runs on the second tunnel, held open since check 7 left its address with no
    // connection, which checks 21, 23 and 24 leave closed.
    let before = (counted("flows_over_ceiling").await, counted("inbound_over_ceiling").await);
    let peers: Vec<_> = (0..=FLOWS_PER_ADDRESS).map(|_| peer_socket(0)).collect();
    for peer in &peers[..usize::from(FLOWS_PER_ADDRESS)] {
        to_public_port(&mut fresh, peer).await;
    }
    for tunnel in [&mut fresh, &mut second] {
        let own = tunnel.address;
        for port in 41000..41000 + FLOWS_PER_ADDRESS {
            tunnel.send(&udp_packet((own, port), (PEER, UDP_WHO), b"who")).await;
            let answer = |p: &Packet| from_peer(p, UDP) && p.ports() == (UDP_WHO, port);
            tunnel.expect("an answer on the tunnel's own flow under its ceiling", answer).await;
        }
    }
    to_public_port(&mut second, &peers[0]).await;
    fresh.send(&udp_packet((address, 41000 + FLOWS_PER_ADDRESS), (PEER, UDP_WHO), b"who")).await;
    within(peers[usize::from(FLOWS_PER_ADDRESS)].send_to(b"in", (OUTSIDE, fresh.first_port))).await.unwrap();
    // sent again on a flow the host tracks, right after the refused one, it passes and is the only packet to arrive
    within(peers[0].send_to(b"in", (OUTSIDE, fresh.first_port))).await.unwrap();
    let again = fresh.expect("a datagram sent again to a public port at its ceiling", |_| true).await;
    let from = peers[0].local_addr().unwrap().port();
    assert_eq!((again.source, again.ports()), (PEER, (from, fresh.first_port)), "{again:?}");
    fresh.quiet("an answer or a datagram to a public port past its ceiling").await;
    let after = (counted("flows_over_ceiling").await, counted("inbound_over_ceiling").await);
    assert_eq!(after, (before.0 + 1, before.1 + 1), "each ceiling counts the packet it dropped");
    println!(
        "ok 11: an address takes {FLOWS_PER_ADDRESS} connections to its public ports and {FLOWS_PER_ADDRESS} of its \
         own, either count full leaves the other open, and the next of either does not pass and is counted"
    );
    session.close(second).await;

    let before = dropped("refused").await;
    // the relay's own public address, OUTSIDE, the relay drops itself
    fresh.send(&whole(address, OUTSIDE_2, ICMP, &icmp_echo(0x1212, 1, b"host"))).await;
    fresh.send(&whole(address, OUTSIDE_2, TCP, &tcp((address, 40012), (OUTSIDE_2, HTTP_PORT), 1000, 0x02))).await;
    // a segment of no connection the host opened, to a port another firewall of tests/ip-tunnel.sh maps on to a closed
    // port of the host: the host's TCP would answer it with a reset
    let ack = tcp_acking((address, 40013), (OUTSIDE_2, 7014), (1000, 1), 0x10);
    fresh.send(&whole(address, OUTSIDE_2, TCP, &ack)).await;
    fresh.quiet("an answer from the relay's host").await;
    // A TCP opening of the host straight to the tunnel's address on a public port, which the relay passes: the
    // tunnel's SYN and ACK answers a connection no map made, which the host's input chain does not take.
    let port = fresh.first_port;
    let opening = tokio::spawn(timeout(QUIET, TcpStream::connect((address, port))));
    let syn = fresh.expect("the host's SYN", |p| p.protocol == TCP && p.ports().1 == port).await;
    let (from, sequence) = (syn.ports().0, u32::from_be_bytes(syn.payload[4..8].try_into().unwrap()));
    let answer = tcp_acking((address, port), (syn.source, from), (5000, sequence + 1), 0x12);
    fresh.send(&whole(address, syn.source, TCP, &answer)).await;
    assert!(opening.await.unwrap().is_err(), "the host's opening straight to a tunnel's address opened");
    assert_eq!(dropped("refused").await, before, "the relay sends them on: the host's rules drop them");
    println!(
        "ok 12: an echo request, a TCP SYN and a TCP segment of no connection to the host's address get no answer, \
         and a TCP opening of the host straight to a tunnel's address does not open"
    );
    session.close(fresh).await;

    public_ports(&mut session).await;
    own_address(&mut session).await;

    let mut last = session.tunnel().await;
    let address = last.address;
    // connection tracking calls it invalid, and no address translation applies to such a packet
    last.send(&whole(address, PEER, TCP, &tcp((address, 40018), (PEER, TCP_LISTENER), 5555, 0x04))).await;
    sleep(QUIET).await;
    on_peer("nft list chain ip peer from_pool | grep -q 'counter packets 0 '").await;
    println!(
        "ok 18: no packet reached the peer with an address of the pool as its source, nor a TCP RST that starts no \
         connection"
    );
    // the TUN forwarder's own count is served, and no burst of these checks filled a tunnel's channel
    assert_eq!(dropped("forwarder_full").await, 0);

    // the last check, since the device is gone after it
    let deleted = Command::new("ip").args(["link", "delete", "dev", "webvpn0"]).status();
    assert!(within(deleted).await.unwrap().success(), "the device is deleted");
    assert_eq!(session.next().await, RelayPacket::Closed { socket: last.socket, code: ErrorCode::OTHER });
    let id = session.next_id;
    session.send(ClientPacket::IpOpen { id }).await;
    let refused = session.next().await;
    assert!(matches!(refused, RelayPacket::Error { id: of, code: ErrorCode::OTHER, .. } if of == id), "{refused:?}");
    println!("ok 19: a tunnel ends with its device, and the next is refused");
}

/// The checks of the tunnels' public ports. Every tunnel address is held, so each is known: the tunnels at
/// 13.0.0.3 and .4 took few connections to their public ports before, and stay far under that ceiling, and the one at
/// .2 took none.
async fn public_ports(session: &mut Session) {
    let mut tunnels = Vec::new();
    for _ in 0..POOL.len() {
        tunnels.push(Some(session.tunnel().await));
    }
    let mut take = |address: Ipv4Addr| {
        tunnels.iter_mut().find(|held| held.as_ref().is_some_and(|tunnel| tunnel.address == address)).unwrap().take()
    };
    let (mut one, mut next, mut last) = (take(POOL[1]).unwrap(), take(POOL[2]).unwrap(), take(POOL[4]).unwrap());
    let mut unused = take(POOL[0]).unwrap();
    let rest: Vec<_> = tunnels.into_iter().flatten().collect();
    assert_eq!((one.first_port, next.first_port, last.first_port), (30008, 30016, 30032));
    let me = one.address;

    let connected = in_peer(|| std::net::TcpStream::connect_timeout(&SocketAddr::from((OUTSIDE, 30009)), WAIT));
    let opening = |p: &Packet| {
        from_peer(p, TCP) && p.target == me && p.ports().1 == 30009 && p.payload[13] & 0x12 == 0x02
    };
    let syn = one.expect("a SYN to a public port", opening).await;
    let (port, sequence) = (syn.ports().0, u32::from_be_bytes(syn.payload[4..8].try_into().unwrap()));
    one.send(&whole(me, PEER, TCP, &tcp_acking((me, 30009), (PEER, port), (7000, sequence + 1), 0x12))).await;
    let stream = joined(connected).await.expect("the peer's connection opens on the tunnel's SYN and ACK");
    assert_eq!(stream.peer_addr().unwrap(), SocketAddr::from((OUTSIDE, 30009)));
    one.expect("the peer's ACK", |p| from_peer(p, TCP) && p.ports() == (port, 30009) && p.payload[13] & 0x10 != 0)
        .await;
    let life = tracked_life("ESTABLISHED", &["--reply-src", &me.to_string(), "--reply-port-src", "30009"]).await;
    assert!(life <= TCP_OPEN_LIFE, "the host keeps the quiet open connection to a public port {life} s");
    println!(
        "ok 13: a TCP SYN to a tunnel's public port reaches it on the same port, its SYN and ACK the peer, and the \
         host keeps the open connection no longer than the relay"
    );

    let peer = peer_socket(0);
    within(peer.send_to(b"in", (OUTSIDE, 30010))).await.unwrap();
    let datagram = one.expect("a datagram to a public port", |p| from_peer(p, UDP) && p.target == me).await;
    assert_eq!((datagram.ports().1, &datagram.payload[8..]), (30010, &b"in"[..]));
    one.send(&udp_packet((me, 30010), (PEER, datagram.ports().0), b"back")).await;
    let mut answer = [0; 16];
    let (length, from) = within(peer.recv_from(&mut answer)).await.unwrap();
    assert_eq!((&answer[..length], from), (&b"back"[..], SocketAddr::from((OUTSIDE, 30010))));
    println!("ok 14: a UDP datagram to a tunnel's public port reaches it, and its answer the peer from that port");

    within(peer.send_to(b"past", (OUTSIDE, 30016))).await.unwrap();
    let theirs = next.expect("a datagram to the next tunnel's port", |p| from_peer(p, UDP)).await;
    assert_eq!((theirs.target, theirs.ports().1), (next.address, 30016));
    one.quiet("a datagram one port past the tunnel's block").await;
    println!("ok 15: a port just past a tunnel's block reaches the tunnel that holds it, and not the first");

    let before = dropped("unasked").await;
    within(peer.send_to(b"past", (OUTSIDE, PUBLIC_PORTS.1 + 1))).await.unwrap();
    // straight to another tunnel's address: the host's rule maps only its own addresses, so this is not sent on
    within(peer.send_to(b"straight", (last.address, 30016))).await.unwrap();
    on_peer(&format!("socat -u OPEN:/dev/null TCP:{OUTSIDE}:{},connect-timeout=1 || true", PUBLIC_PORTS.1 + 1)).await;
    last.quiet("a datagram or a SYN to the port just past the range").await;
    next.quiet("a datagram to its public port straight to another tunnel's address").await;
    assert_eq!(dropped("unasked").await, before, "the host's rules drop them before the relay");
    println!("ok 16: a port past the range reaches no tunnel, and a public port is reached only by the host's address");

    // from the last tunnel, and not `one`, whose address still holds the ceiling of connections it opened in check 11
    let before = (dropped("refused").await, metered("up").await, metered("down").await);
    let kept = last.first_port + 2;
    let sent = reach(&mut last, &mut next, (40017, 30017), (kept, 30018)).await;
    let (up, down) = (metered("up").await, metered("down").await);
    assert_eq!((up, down), (before.1 + sent as u64, before.2 + sent as u64), "each packet is metered once each way");
    last.send(&udp_packet((last.address, 40017), (OUTSIDE_2, 30016), b"host")).await;
    next.quiet("a datagram from another tunnel to its public port at the host's other address").await;
    assert_eq!(dropped("refused").await, before.0);
    println!(
        "ok 17: a tunnel reaches another tunnel's public port at the host's own address, UDP and TCP both ways, seen \
         from that address and metered once each way, and not at the host's other address"
    );

    // `next` sends from a port of the last tunnel's block, and not `one`, whose address still holds the ceiling of
    // connections it opened in check 11
    let (port, peer) = (last.first_port + 1, peer_socket(0));
    let at = (PEER, peer.local_addr().unwrap().port());
    let before = dropped("refused").await;
    next.send(&udp_packet((next.address, port), at, b"foreign")).await;
    let mut seen = [0; 16];
    let reached = timeout(QUIET, peer.recv_from(&mut seen)).await;
    assert!(reached.is_err(), "a datagram from another tunnel's public port reached the peer: {reached:?}");
    assert_eq!(dropped("refused").await, before + 1, "the relay drops it");
    last.send(&udp_packet((last.address, port), at, b"own")).await;
    let (length, from) = within(peer.recv_from(&mut seen)).await.unwrap();
    assert_eq!((&seen[..length], from), (&b"own"[..], SocketAddr::from((OUTSIDE, port))), "the port is kept");
    within(peer.send_to(b"in", (OUTSIDE, port))).await.unwrap();
    let arrived = |p: &Packet| from_peer(p, UDP) && p.ports() == (at.1, port);
    let back = last.expect("a datagram to its own public port", arrived).await;
    assert_eq!((back.target, &back.payload[8..]), (last.address, &b"in"[..]));
    println!(
        "ok 22: a datagram from another tunnel's public port is dropped and counted, and that tunnel's own datagram \
         from it then leaves on it, and the peer's answer to it reaches that tunnel"
    );

    // A connection to a public port that the tunnel resets stays tracked as closed for nft's 10 s, which no ceiling
    // counts.
    let (address, public) = (unused.address, unused.first_port);
    let socket = peer_tcp(0);
    let from = socket.local_addr().unwrap().port();
    let connecting = tokio::spawn(socket.connect((OUTSIDE, public).into()));
    let opening = |p: &Packet| from_peer(p, TCP) && p.ports() == (from, public) && p.payload[13] & 0x12 == 0x02;
    let syn = unused.expect("a SYN to a public port", opening).await;
    let sequence = u32::from_be_bytes(syn.payload[4..8].try_into().unwrap());
    let from_tunnel = |(sequence, ack): (u32, u32), flags: u8| {
        whole(address, PEER, TCP, &tcp_acking((address, public), (PEER, from), (sequence, ack), flags))
    };
    unused.send(&from_tunnel((8000, sequence + 1), 0x12)).await;
    let reset_peer = within(connecting).await.unwrap().expect("the peer's connection opens on the tunnel's answer");
    unused.expect("the peer's ACK", |p| from_peer(p, TCP) && p.ports() == (from, public) && p.payload[13] & 0x10 != 0)
        .await;
    unused.send(&from_tunnel((8001, 0), 0x04)).await;
    tracked_life("CLOSE", &["--reply-src", &address.to_string(), "--reply-port-src", &public.to_string()]).await;
    drop(reset_peer);
    // the count of the public ports sees the closed connection gone at its next look, a kernel tick on (see forgotten)
    sleep(Duration::from_millis(50)).await;
    let peers: Vec<_> = (0..=FLOWS_PER_ADDRESS).map(|_| peer_socket(0)).collect();
    for peer in &peers[..usize::from(FLOWS_PER_ADDRESS)] {
        to_public_port(&mut unused, peer).await;
    }
    let before = counted("inbound_over_ceiling").await;
    let reopening = tokio::spawn(peer_tcp(from).connect((OUTSIDE, public).into()));
    within(peers[usize::from(FLOWS_PER_ADDRESS)].send_to(b"in", (OUTSIDE, public))).await.unwrap();
    unused.quiet("a connection the tunnel reset, opened again on its ports at a full ceiling").await;
    reopening.abort();
    assert_eq!(counted("inbound_over_ceiling").await, before + 1, "the ceiling is full, and counts a new datagram");
    println!(
        "ok 25: a connection to a public port that the tunnel reset, opened again on its ports at a full ceiling while \
         the host still tracks it, does not reach the tunnel"
    );

    // `next` and `last` opened few connections of their own, and stay far under that ceiling
    let peer = peer_socket(0);
    let at = (PEER, peer.local_addr().unwrap().port());
    let mut seen = [0; 16];
    // from a port of the host's local port range, which a program of the host may hold
    next.send(&udp_packet((next.address, 50026), at, b"private")).await;
    let (_, from) = within(peer.recv_from(&mut seen)).await.unwrap();
    assert!(from.ip() == OUTSIDE && PRIVATE_PORTS.contains(&from.port()), "the peer saw {from}");
    within(peer.send_to(b"back", from)).await.unwrap();
    next.expect("the peer's answer", |p| from_peer(p, UDP) && p.ports() == (at.1, 50026)).await;
    println!(
        "ok 26: a datagram from a port under {} that is not one of the tunnel's public ports leaves from a port of {} \
         to {}, and the peer's answer reaches the tunnel",
        PRIVATE_PORTS.start(),
        PRIVATE_PORTS.start(),
        PRIVATE_PORTS.end()
    );

    // Each to a peer's port of its own from here on: toward one port of the peer, the port the host gave an earlier
    // connection could be the very one the next means to keep.
    let peer = peer_socket(0);
    let at = (PEER, peer.local_addr().unwrap().port());
    next.send(&udp_packet((next.address, 61027), at, b"kept")).await;
    let (_, from) = within(peer.recv_from(&mut seen)).await.unwrap();
    assert_eq!(from, SocketAddr::from((OUTSIDE, 61027)), "the port is kept");
    println!("ok 27: a datagram from a port of {} and more leaves from that port", PRIVATE_PORTS.start());

    // Four times: a port taken from all of 1024 to 65535 would be one of PRIVATE_PORTS one time in fourteen.
    for port in 61028..61032 {
        let peer = peer_socket(0);
        let at = (PEER, peer.local_addr().unwrap().port());
        next.send(&udp_packet((next.address, port), at, b"first")).await;
        let (_, first) = within(peer.recv_from(&mut seen)).await.unwrap();
        assert_eq!(first, SocketAddr::from((OUTSIDE, port)), "the first keeps the port");
        last.send(&udp_packet((last.address, port), at, b"second")).await;
        let (_, second) = within(peer.recv_from(&mut seen)).await.unwrap();
        let moved = second.ip() == OUTSIDE && second.port() != port && PRIVATE_PORTS.contains(&second.port());
        assert!(moved, "the second left from {second}");
    }
    println!(
        "ok 28: two tunnels that send from one port to one peer's port both arrive, the second from another port of \
         {} to {}",
        PRIVATE_PORTS.start(),
        PRIVATE_PORTS.end()
    );

    // held open until here, so that its end reaches no check that waits for quiet
    drop(stream);
    for tunnel in [one, next, last, unused].into_iter().chain(rest) {
        session.close(tunnel).await;
    }
}

/// What the setup's ceilings dropped: connections of the tunnels' own, then connections to their public ports.
async fn ceilings() -> (u64, u64) {
    (counted("flows_over_ceiling").await, counted("inbound_over_ceiling").await)
}

/// Sends a datagram from `from`'s port `port` to a public port of `to` at the host's own address, a connection of its
/// own toward both ceilings, and checks whether it arrives.
async fn counted_toward(from: &mut Tunnel, to: &mut Tunnel, port: u16, arrives: bool) {
    let target = to.first_port + port % PORTS_PER_TUNNEL;
    from.send(&udp_packet((from.address, port), (OUTSIDE, target), b"counted")).await;
    if arrives {
        let arrived = |p: &Packet| p.source == OUTSIDE && p.protocol == UDP && p.ports().1 == target;
        to.expect("a datagram from another tunnel under both ceilings", arrived).await;
    } else {
        to.quiet("a datagram from another tunnel past a ceiling").await;
    }
}

/// The checks of the tunnels' public ports at the host's own address, from the host, from the first relay's other
/// tunnels and from the second relay's. Every tunnel address of the first relay is held again, and the host forgets
/// their connections first, so that each ceiling counts from nothing.
async fn own_address(session: &mut Session) {
    let mut tunnels = Vec::new();
    for _ in 0..POOL.len() {
        tunnels.push(session.tunnel().await);
    }
    tunnels.sort_by_key(|tunnel| tunnel.address);
    let Ok([mut a, mut b, mut c, mut d, mut e]) = <[Tunnel; 5]>::try_from(tunnels) else { panic!("five tunnels") };
    for side in ["--orig-src", "--reply-src"] {
        for address in POOL {
            within(Command::new("conntrack").args(["-D", side, &address.to_string()]).output()).await.unwrap();
        }
    }
    // the ceilings see them gone at their next look (see forgotten)
    sleep(Duration::from_millis(50)).await;

    // held open to the end: one of the connections b's public ports take in check 32
    let (ports_of_b, ports_of_c) = (b.first_port, c.first_port);
    let (connected, connected_stream) = connect_to_tunnel(session, &mut b, ports_of_b).await;
    println!(
        "ok 29: a client's TCP connection to the host's own address on a tunnel's public port reaches the tunnel, from \
         that address, and carries bytes both ways"
    );

    let any = SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0));
    let bound = session.ask(|id| ClientPacket::UdpBind { id, local: any }).await;
    let RelayPacket::Socket { socket: udp, local: udp_local, .. } = bound else { panic!("{bound:?}") };
    let (mut upload, mut download) = session.socket_stream(udp).await;
    let public = SocketAddr::from((OUTSIDE, ports_of_b + 1));
    let refused = session.ask(|id| ClientPacket::UdpConnect { id, socket: udp, remote: public }).await;
    assert!(matches!(refused, RelayPacket::Error { code: ErrorCode::REFUSED, .. }), "{refused:?}");
    let up = metered("up").await;
    let mut frames = udp.to_be_bytes().to_vec();
    for remote in [public, SocketAddr::from((PEER, UDP_WHO))] {
        UdpPacket { socket: udp, remote: Some(remote), data: b"who" }.encode_framed(&mut frames);
    }
    within(upload.write_all(&frames)).await.unwrap();
    // the relay sends a socket's datagrams in order, so the first was handled once the peer answers the second
    let mut length = [0; 4];
    within(download.read_exact(&mut length)).await.unwrap();
    let mut frame = vec![0; u32::from_be_bytes(length) as usize];
    within(download.read_exact(&mut frame)).await.unwrap();
    assert_eq!(UdpPacket::decode(&frame).unwrap().remote, Some(SocketAddr::from((PEER, UDP_WHO))));
    b.quiet("a client's datagram to a public port at the host's own address").await;
    assert_eq!(metered("up").await, up + 3, "the relay sent the datagram to the peer only");
    println!(
        "ok 30: a client's UDP socket is refused a connection to a tunnel's public port at the host's own address, and \
         its datagram there is dropped"
    );

    let listening = session.ask(|id| ClientPacket::TcpListen { id, local: any }).await;
    let RelayPacket::Socket { socket: listener, local: listened, .. } = listening else { panic!("{listening:?}") };
    let before = dropped("refused").await;
    let ports = [WEBTRANSPORT_PORT, WEBSOCKET_PORT, HTTP_PORT, listened.port(), udp_local.port()];
    for port in ports {
        c.send(&whole(c.address, OUTSIDE, TCP, &tcp((c.address, 40031), (OUTSIDE, port), 1000, 0x02))).await;
        c.send(&udp_packet((c.address, 40031), (OUTSIDE, port), b"host")).await;
    }
    c.quiet("an answer from the host").await;
    assert_eq!(dropped("refused").await, before + 2 * ports.len() as u64, "the relay drops each");
    let received = timeout(Duration::from_millis(10), download.read_u8()).await;
    assert!(received.is_err(), "the client's UDP socket received a datagram from a tunnel");
    // the listener accepted nothing: the answer to its close is the next packet on the control stream
    let unlistened = session.ask(|id| ClientPacket::TcpUnlisten { id, socket: listener }).await;
    let closed = session.ask(|id| ClientPacket::UdpClose { id, socket: udp }).await;
    assert!(matches!((&unlistened, &closed), (RelayPacket::Ok { .. }, RelayPacket::Ok { .. })), "{unlistened:?}");
    drop((upload, download));
    println!(
        "ok 31: a tunnel's SYN and datagram to the host's own address on the relay's carrier and HTTP ports, and on \
         the ports of a client's listener and UDP socket, are dropped and counted, and nothing answers or arrives"
    );

    // b's public ports hold the client's connection: a and d fill their count, and the next, from a, is dropped and
    // counted there. a's own count then fills with connections to e's, and its next is dropped and counted there.
    let before = ceilings().await;
    for port in 44000..44004 {
        counted_toward(&mut a, &mut b, port, true).await;
    }
    for port in 44010..44013 {
        counted_toward(&mut d, &mut b, port, true).await;
    }
    counted_toward(&mut a, &mut b, 44004, false).await;
    assert_eq!(ceilings().await, (before.0, before.1 + 1), "the count of the receiver's public ports drops it");
    for port in 44005..44009 {
        counted_toward(&mut a, &mut e, port, true).await;
    }
    counted_toward(&mut a, &mut e, 44009, false).await;
    assert_eq!(ceilings().await, (before.0 + 1, before.1 + 1), "the sender's own count drops it");
    println!(
        "ok 32: connections from other tunnels and from the host fill the count of a tunnel's public ports, \
         connections to other tunnels fill the sender's own, and the next of either is dropped and counted"
    );

    // d's public ports took nothing yet, nor did e send anything. Seven segments that are not a SYN go to d's first
    // public port, four from the peer and three from e, one short of d's count: e's datagram after them shows the host
    // took them, and the peer's datagram next still finds room.
    let to_d = (OUTSIDE, d.first_port);
    let ack = |from: (Ipv4Addr, u16)| tcp_acking(from, to_d, (1000, 1), 0x10);
    for port in 7020..7024 {
        raw_from_peer(OUTSIDE, ack((PEER, port)));
    }
    for port in 46100..46103 {
        e.send(&whole(e.address, OUTSIDE, TCP, &ack((e.address, port)))).await;
    }
    counted_toward(&mut e, &mut d, 46103, true).await;
    let listed = Command::new("conntrack").args(["-L", "-p", "tcp", "--reply-src", &d.address.to_string()]).output();
    let listed = within(listed).await.unwrap().stdout;
    assert!(listed.is_empty(), "the host tracks segments that are not a SYN: {}", String::from_utf8_lossy(&listed));
    to_public_port(&mut d, &peer_socket(0)).await;
    println!(
        "ok 35: a TCP segment that is not a SYN, to a tunnel's public port from outside or from another tunnel, \
         leaves no connection the host tracks and takes no place of the count of that tunnel's public ports"
    );

    let mut other = Session::open(RELAY_2).await;
    let mut y = other.tunnel().await;
    // c's ceilings are free: the relay passed none of its packets of check 31
    let ports_of_y = y.first_port;
    reach(&mut c, &mut y, (45000, ports_of_y), (ports_of_c + 1, ports_of_y + 1)).await;
    reach(&mut y, &mut c, (ports_of_y + 2, ports_of_c + 2), (45001, ports_of_c + 3)).await;
    let (at_c, at_y) = (c.address, y.address);
    c.send(&udp_packet((at_c, 45002), (at_y, 5000), b"private")).await;
    c.send(&whole(at_c, at_y, TCP, &tcp((at_c, 45003), (at_y, 5001), 1000, 0x02))).await;
    y.send(&udp_packet((at_y, 45002), (at_c, 5000), b"private")).await;
    y.send(&whole(at_y, at_c, TCP, &tcp((at_y, 45003), (at_c, 5001), 1000, 0x02))).await;
    c.send(&udp_packet((at_c, 45004), (OUTSIDE_2, ports_of_y + 4), b"other address")).await;
    y.send(&udp_packet((at_y, 45004), (OUTSIDE_2, ports_of_c + 5), b"other address")).await;
    let what = "a packet from a tunnel of the other relay to the tunnel's own address or to the host's other address";
    tokio::join!(y.quiet(what), c.quiet(what));
    println!(
        "ok 33: a tunnel of each of two relays of one host reaches a public port of the other's tunnel at the host's \
         own address, UDP and TCP both ways, and not at the host's other address, nor that tunnel's own address"
    );

    let (theirs, theirs_stream) = connect_to_tunnel(&mut other, &mut c, ports_of_c + 4).await;
    let (ours, ours_stream) = connect_to_tunnel(session, &mut y, ports_of_y + 3).await;
    println!(
        "ok 34: a client of each of two relays of one host reaches a tunnel of the other through a TCP connection to \
         the host's own address on the tunnel's public port"
    );

    for socket in [connected, ours] {
        assert!(matches!(session.ask(|id| ClientPacket::TcpClose { id, socket }).await, RelayPacket::Ok { .. }));
    }
    assert!(matches!(other.ask(|id| ClientPacket::TcpClose { id, socket: theirs }).await, RelayPacket::Ok { .. }));
    drop((connected_stream, ours_stream, theirs_stream));
    other.close(y).await;
    for tunnel in [a, b, c, d, e] {
        session.close(tunnel).await;
    }
}
