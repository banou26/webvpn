//! Whole sessions over the in-memory transport: the session, the socket modules and the default policy together.

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Semaphore;
use tokio::time::{timeout, Instant};
use webvpn_proto::{ClientFrame, ClientPacket, ErrorCode, Hello, RelayPacket, TcpOption, UdpPacket};

use crate::policy::{Auth, Basic, Policy};
use crate::relay::{Config, Shared};
use crate::session::{run, Setup, UdpCarrier};
use crate::testing::{self, Client, Control, Opened, Stream, WAIT};

struct Harness {
    client: Client,
    control: Control,
}

/// A session past its hello exchange, on a relay whose policy lets it reach loopback.
async fn open() -> Harness {
    let peer = IpAddr::from([192, 0, 2, 1]);
    let (transport, mut client) = testing::session(peer);
    let policy = Basic { allow_private_targets: true, ..Basic::default() };
    let setup = Setup {
        permit: Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap(),
        share: None,
        deadline: Instant::now() + WAIT,
    };
    tokio::spawn(run(
        Arc::new(transport),
        policy.admit(peer).unwrap(),
        Shared::new(Config::default()),
        Auth::None,
        UdpCarrier::Bidi,
        setup,
    ));
    let mut control = client.control().await;
    assert!(matches!(control.next().await, Some(RelayPacket::Hello(_))));
    control.send(ClientPacket::Hello(Hello::new(0, "test"))).await;
    Harness { client, control }
}

impl Harness {
    async fn reply(&mut self) -> RelayPacket {
        timeout(WAIT, self.control.next()).await.expect("a frame in time").expect("an open control stream")
    }

    /// The next stream the relay opened, which must be `socket`'s and of the kind `opened`.
    async fn stream(&mut self, opened: Opened, socket: u32) -> Stream {
        let mut stream = timeout(WAIT, self.client.next_stream()).await.expect("a stream in time");
        assert_eq!(stream.opened, opened);
        let mut id = [0; 4];
        timeout(WAIT, stream.recv.read_exact(&mut id)).await.expect("the socket id in time").unwrap();
        assert_eq!(u32::from_be_bytes(id), socket);
        stream
    }
}

#[tokio::test]
async fn a_byte_named_before_the_socket_has_its_stream_holds_the_download() {
    let site = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut session = open().await;
    // right behind the dial, ahead of the connection and its stream
    session.control.send(ClientPacket::TcpConnect { id: 1, remote: site.local_addr().unwrap() }).await;
    session.control.send(ClientFrame::TcpWindow { id: 2, socket: 0, bytes: Some(1000) }).await;
    assert_eq!(session.reply().await, RelayPacket::Ok { id: 2 });
    let RelayPacket::Socket { socket, .. } = session.reply().await else { panic!("no socket") };
    let mut stream = session.stream(Opened::Bi, socket).await;
    let (mut peer, _) = site.accept().await.unwrap();
    peer.write_all(&[7; 1001]).await.unwrap();
    timeout(WAIT, stream.recv.read_exact(&mut [0; 1000])).await.expect("the bytes in time").unwrap();
    let more = timeout(Duration::from_millis(200), stream.recv.read_u8()).await;
    assert!(more.is_err(), "the relay wrote past the byte: {more:?}");
}

#[tokio::test]
async fn a_download_that_waited_at_a_byte_goes_on_no_faster_than_its_pace() {
    let site = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut session = open().await;
    session.control.send(ClientPacket::TcpConnect { id: 1, remote: site.local_addr().unwrap() }).await;
    let RelayPacket::Socket { socket, .. } = session.reply().await else { panic!("no socket") };
    let mut stream = session.stream(Opened::Bi, socket).await;
    let (mut peer, _) = site.accept().await.unwrap();

    session.control.send(ClientPacket::Pace { id: 2, group: 1, bytes_per_second: 40_000, sockets: vec![socket] }).await;
    assert_eq!(session.reply().await, RelayPacket::Ok { id: 2 });
    session.control.send(ClientFrame::TcpWindow { id: 3, socket, bytes: Some(1000) }).await;
    assert_eq!(session.reply().await, RelayPacket::Ok { id: 3 });
    peer.write_all(&[7; 21_000]).await.unwrap();
    timeout(WAIT, stream.recv.read_exact(&mut [0; 1000])).await.expect("the bytes in time").unwrap();

    let started = Instant::now();
    session.control.send(ClientFrame::TcpWindow { id: 4, socket, bytes: None }).await;
    assert_eq!(session.reply().await, RelayPacket::Ok { id: 4 });
    timeout(WAIT, stream.recv.read_exact(&mut [0; 20_000])).await.expect("the bytes in time").unwrap();
    // half a second, less the tenth it may make up for at once and the last turn, which is paid for afterwards
    assert!(started.elapsed() > Duration::from_millis(300), "20,000 bytes came within {:?}", started.elapsed());
}

#[tokio::test]
async fn what_a_tcp_socket_s_peer_sends_goes_ahead_of_downloads_up_to_64_kib_a_second() {
    let site = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut session = open().await;
    let started = Instant::now();
    session.control.send(ClientPacket::TcpConnect { id: 1, remote: site.local_addr().unwrap() }).await;
    let RelayPacket::Socket { socket, .. } = session.reply().await else { panic!("no socket") };
    let mut stream = session.stream(Opened::Bi, socket).await;
    let (mut peer, _) = site.accept().await.unwrap();
    let ahead = session.client.ahead.clone();
    let own = ahead.lock().unwrap().len();

    for _ in 0..70 {
        peer.write_all(&[7; 1024]).await.unwrap();
        timeout(WAIT, stream.recv.read_exact(&mut [0; 1024])).await.expect("the bytes in time").unwrap();
    }
    // what a machine too busy for that did in more than a second says nothing
    if started.elapsed() < Duration::from_secs(1) {
        let ahead = ahead.lock().unwrap();
        assert_eq!(ahead[own..], [[Some(1024); 63].as_slice(), &[None; 7]].concat());
    }
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(1)).await;
    tokio::time::resume();
    ahead.lock().unwrap().clear();
    peer.write_all(b"more").await.unwrap();
    timeout(WAIT, stream.recv.read_exact(&mut [0; 4])).await.expect("the bytes in time").unwrap();
    assert_eq!(*ahead.lock().unwrap(), [Some(4)]);
}

#[tokio::test]
async fn a_udp_socket_carries_packets_both_ways_through_a_whole_session() {
    let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let remote = echo.local_addr().unwrap();
    tokio::spawn(async move {
        let mut bytes = [0; 16];
        let (length, from) = echo.recv_from(&mut bytes).await.unwrap();
        echo.send_to(&bytes[..length], from).await.unwrap();
    });

    let mut session = open().await;
    session.control.send(ClientPacket::UdpBind { id: 1, local: "127.0.0.1:0".parse().unwrap() }).await;
    let RelayPacket::Socket { id: 1, socket, local, remote: None } = session.reply().await else {
        panic!("the bind was not answered with its socket");
    };
    assert_ne!(local.port(), 0);

    let mut stream = session.stream(Opened::UdpBi, socket).await;
    let send = stream.send.as_mut().unwrap();
    let mut framed = socket.to_be_bytes().to_vec();
    UdpPacket { socket, remote: Some(remote), data: b"ping" }.encode_framed(&mut framed);
    send.write_all(&framed).await.unwrap();

    let mut length = [0; 4];
    timeout(WAIT, stream.recv.read_exact(&mut length)).await.expect("the echo in time").unwrap();
    let mut packet = vec![0; u32::from_be_bytes(length) as usize];
    timeout(WAIT, stream.recv.read_exact(&mut packet)).await.expect("the echo in time").unwrap();
    assert_eq!(UdpPacket::decode(&packet), Ok(UdpPacket { socket, remote: Some(remote), data: b"ping" }));
    assert_eq!(session.client.ahead.lock().unwrap().last(), Some(&Some(4 + packet.len())), "it did not go ahead");

    session.control.send(ClientPacket::UdpClose { id: 2, socket }).await;
    assert_eq!(session.reply().await, RelayPacket::Ok { id: 2 });
}

#[tokio::test]
async fn a_listener_hands_its_connections_to_the_session_and_takes_only_its_own_requests() {
    let mut session = open().await;
    session.control.send(ClientPacket::TcpListen { id: 1, local: "127.0.0.1:0".parse().unwrap() }).await;
    let RelayPacket::Socket { id: 1, socket: listener, local, remote: None } = session.reply().await else {
        panic!("the listen was not answered with its socket");
    };

    let mut peer = TcpStream::connect(local).await.unwrap();
    let RelayPacket::Accepted { listener: from, socket, remote, .. } = session.reply().await else {
        panic!("the connection was not announced");
    };
    assert_eq!((from, remote), (listener, peer.local_addr().unwrap()));
    assert!(socket > listener);

    let mut stream = session.stream(Opened::Bi, socket).await;
    peer.write_all(b"knock").await.unwrap();
    let mut heard = [0; 5];
    timeout(WAIT, stream.recv.read_exact(&mut heard)).await.expect("the bytes in time").unwrap();
    assert_eq!(&heard, b"knock");

    // the listener's id names no UDP socket and no TCP connection, so the listener lives on
    let other_kinds = [
        ClientPacket::UdpClose { id: 5, socket: listener },
        ClientPacket::TcpClose { id: 5, socket: listener },
        ClientPacket::TcpSetOption { id: 5, socket: listener, option: TcpOption::NoDelay(true) },
    ];
    for request in other_kinds {
        session.control.send(request).await;
        let RelayPacket::Error { id: 5, code, .. } = session.reply().await else {
            panic!("a request for another kind of socket was not refused");
        };
        assert_eq!(code, ErrorCode::UNKNOWN_SOCKET);
    }
    drop(TcpStream::connect(local).await.unwrap());
    assert!(matches!(session.reply().await, RelayPacket::Accepted { .. }));

    session.control.send(ClientPacket::TcpUnlisten { id: 7, socket: listener }).await;
    assert_eq!(session.reply().await, RelayPacket::Ok { id: 7 });
}

/// A site that sends to each connection without end.
async fn flooding() -> SocketAddr {
    let site = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let at = site.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut peer, _)) = site.accept().await {
            tokio::spawn(async move { while peer.write_all(&[7; 64 * 1024]).await.is_ok() {} });
        }
    });
    at
}

/// The bytes that came to the client on one of its streams.
#[derive(Clone, Default)]
struct Came(Arc<AtomicUsize>);

impl Came {
    fn on(mut stream: Stream) -> Self {
        let came = Self::default();
        let count = came.clone();
        tokio::spawn(async move {
            let mut bytes = vec![0; 64 * 1024];
            while let Ok(read @ 1..) = stream.recv.read(&mut bytes).await {
                count.0.fetch_add(read, Ordering::Relaxed);
            }
        });
        came
    }

    fn bytes(&self) -> usize {
        self.0.load(Ordering::Relaxed)
    }

    async fn reaches(&self, bytes: usize) {
        let all = async {
            while self.bytes() < bytes {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        timeout(WAIT, all).await.unwrap_or_else(|_| panic!("{} of {bytes} bytes came in time", self.bytes()));
    }
}

/// More comes in time than a number of the tests below lets through in twice the time.
async fn is_free(came: &Came) {
    came.reaches(came.bytes() + 2 * PACED as usize * WAIT.as_secs() as usize).await;
}

/// The sockets together get what `bytes_per_second` lets through, and no more once what was on its way came: there is
/// a half second that shows it, for which a slow machine may take its time.
async fn is_held(sockets: &[&Came], bytes_per_second: u32) {
    let bytes = || sockets.iter().map(|came| came.bytes()).sum::<usize>();
    let slow = async {
        loop {
            let (from, before) = (Instant::now(), bytes());
            tokio::time::sleep(Duration::from_millis(500)).await;
            let speed = (bytes() - before) as f64 / from.elapsed().as_secs_f64();
            if (1.0..f64::from(bytes_per_second) * 1.2).contains(&speed) {
                return;
            }
        }
    };
    timeout(WAIT, slow).await.unwrap_or_else(|_| panic!("more or less than {bytes_per_second} bytes a second came"));
}

const PACED: u32 = 300_000;

impl Harness {
    async fn ok(&mut self, request: ClientPacket) {
        self.control.send(request).await;
        assert!(matches!(self.reply().await, RelayPacket::Ok { .. }));
    }

    async fn pace(&mut self, group: u32, bytes_per_second: u32, sockets: &[u32]) {
        self.ok(ClientPacket::Pace { id: 90, group, bytes_per_second, sockets: sockets.to_vec() }).await;
    }

    /// A socket to `site`, whose bytes the client reads as they come.
    async fn download(&mut self, site: SocketAddr) -> (u32, Came) {
        self.control.send(ClientPacket::TcpConnect { id: 1, remote: site }).await;
        let RelayPacket::Socket { socket, .. } = self.reply().await else { panic!("no socket") };
        (socket, Came::on(self.stream(Opened::Bi, socket).await))
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_group_of_sockets_and_the_whole_session_are_each_sent_what_the_client_asked_at_most() {
    let site = flooding().await;
    let mut session = open().await;
    let (first, one) = session.download(site).await;
    let (second, two) = session.download(site).await;
    let (_, other) = session.download(site).await;

    // sockets that already run
    session.pace(5, PACED, &[first, second]).await;
    is_held(&[&one, &two], PACED).await;
    is_free(&other).await;

    // a byte waits for both, so the lower number counts
    session.pace(0, PACED / 3, &[]).await;
    is_held(&[&one, &two, &other], PACED / 3).await;
    session.pace(0, 0, &[]).await;
    is_free(&other).await;
    is_held(&[&one, &two], PACED).await;

    // the number changes for the sockets already in the group, and a socket goes over to the group that lists it last
    session.pace(6, 0, &[second]).await;
    session.pace(5, PACED / 3, &[]).await;
    is_free(&two).await;
    is_held(&[&one], PACED / 3).await;
    session.pace(5, 0, &[]).await;
    is_free(&one).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn what_the_relay_read_comes_a_piece_at_a_time_and_a_new_number_reaches_the_rest() {
    let site = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut session = open().await;
    let (socket, came) = session.download(site.local_addr().unwrap()).await;
    let from = Instant::now();
    session.pace(5, 5000, &[socket]).await;
    let (mut peer, _) = site.accept().await.unwrap();
    // one read of the relay, and twelve seconds at the first number
    peer.write_all(&[7; 60_000]).await.unwrap();
    came.reaches(1).await;
    let (bytes, most) = (came.bytes(), 2000 + 5 * from.elapsed().as_millis() as usize);
    assert!(bytes <= most, "{bytes} bytes came where {most} may");
    session.pace(5, 1_000_000, &[]).await;
    came.reaches(60_000).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_group_holds_only_sockets_of_the_session_and_goes_with_the_last_of_them() {
    let site = flooding().await;
    let mut session = open().await;
    session.pace(5, PACED, &[0, 1, 77]).await;
    let (first, one) = session.download(site).await;
    assert_eq!(first, 0, "the first socket's id");
    is_free(&one).await;

    session.pace(5, PACED, &[first]).await;
    is_held(&[&one], PACED).await;
    session.ok(ClientPacket::TcpReset { id: 2, socket: first }).await;
    session.pace(5, PACED, &[]).await;
    let (_, two) = session.download(site).await;
    is_free(&two).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_datagrams_of_a_udp_socket_wait_for_its_group_too() {
    let site = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let remote = site.local_addr().unwrap();
    tokio::spawn(async move {
        let (_, from) = site.recv_from(&mut [0; 16]).await.unwrap();
        // ten times what the group lets through
        let mut ticks = tokio::time::interval(Duration::from_millis(1));
        while site.send_to(&[7; 3000], from).await.is_ok() {
            ticks.tick().await;
        }
    });
    let mut session = open().await;
    session.control.send(ClientPacket::UdpBind { id: 1, local: "127.0.0.1:0".parse().unwrap() }).await;
    let RelayPacket::Socket { socket, .. } = session.reply().await else { panic!("no socket") };
    let mut stream = session.stream(Opened::UdpBi, socket).await;
    session.pace(5, PACED, &[socket]).await;
    let mut asking = socket.to_be_bytes().to_vec();
    UdpPacket { socket, remote: Some(remote), data: b"flood" }.encode_framed(&mut asking);
    stream.send.as_mut().unwrap().write_all(&asking).await.unwrap();
    is_held(&[&Came::on(stream)], PACED).await;
}
