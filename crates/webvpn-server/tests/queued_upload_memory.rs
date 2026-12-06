//! What the relay keeps in memory of small chunks that a WebSocket client sent and its session has not read, measured
//! with an allocator that counts the bytes allocated and not freed, in this test's process alone.
#![cfg(feature = "websocket")]

use std::alloc::{GlobalAlloc, Layout, System};
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicIsize, Ordering};
use std::time::Duration;

use futures::{SinkExt, StreamExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;
use webvpn_proto::mux::{self, kind, CONTROL_STREAM};
use webvpn_proto::{ClientPacket, Hello, RelayPacket};
use webvpn_server::websocket::{serve, Options};
use webvpn_server::{Basic, BasicSession, Config, Direction, Policy, Proto, Refusal, Relay, Session, Slot, SocketKind};

/// The bytes allocated and not freed yet, across the process.
static LIVE: AtomicIsize = AtomicIsize::new(0);

struct Counting;

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            LIVE.fetch_add(layout.size() as isize, Ordering::Relaxed);
        }
        ptr
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc_zeroed(layout) };
        if !ptr.is_null() {
            LIVE.fetch_add(layout.size() as isize, Ordering::Relaxed);
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) };
        LIVE.fetch_sub(layout.size() as isize, Ordering::Relaxed);
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let moved = unsafe { System.realloc(ptr, layout, new_size) };
        if !moved.is_null() {
            LIVE.fetch_add(new_size as isize - layout.size() as isize, Ordering::Relaxed);
        }
        moved
    }
}

#[global_allocator]
static COUNTING: Counting = Counting;

/// `Basic`, holding every upload chunk for good, as a destination that stopped reading holds the relay's write: a
/// socket's stream keeps every chunk after the one its socket took.
struct HoldingUploads(Basic);

struct HoldingSession(BasicSession);

impl Policy for HoldingUploads {
    type Session = HoldingSession;

    fn admit(&self, peer: IpAddr) -> Result<HoldingSession, Refusal> {
        self.0.admit(peer).map(HoldingSession)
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

    fn relayed(&self, direction: Direction, _bytes: usize) -> impl Future<Output = ()> + Send {
        let held = direction == Direction::Up;
        async move {
            if held {
                std::future::pending::<()>().await;
            }
        }
    }
}

type Client = WebSocketStream<TcpStream>;

async fn within<F: Future>(future: F) -> F::Output {
    timeout(Duration::from_secs(5), future).await.expect("done in time")
}

async fn send(ws: &mut Client, message: impl Into<Message>) {
    within(ws.send(message.into())).await.unwrap();
}

async fn send_packet(ws: &mut Client, packet: ClientPacket) {
    let mut bytes = Vec::new();
    packet.encode(&mut bytes);
    send(ws, mux::encode(kind::DATA, CONTROL_STREAM, &bytes)).await;
}

/// Reads frames until the control stream carried a packet `wanted` accepts, and returns the streams OPEN announced.
async fn read_until(ws: &mut Client, control: &mut Vec<u8>, wanted: impl Fn(&RelayPacket) -> bool) -> Vec<u32> {
    let mut opened = Vec::new();
    within(async {
        loop {
            while let Some((packet, taken)) = RelayPacket::decode(control).unwrap() {
                control.drain(..taken);
                if wanted(&packet) {
                    return;
                }
            }
            let Message::Binary(data) = ws.next().await.expect("an open WebSocket").unwrap() else { continue };
            match mux::decode(&data).expect("a whole frame") {
                (kind::DATA, CONTROL_STREAM, payload) => control.extend_from_slice(payload),
                (kind::OPEN, stream, _) => opened.push(stream),
                _ => {}
            }
        }
    })
    .await;
    opened
}

// Each small chunk comes with a long frame for a stream the relay does not hold, which it drops: the chunk is then the
// only part of its receive buffer that the relay keeps.
#[tokio::test]
async fn small_chunks_that_a_session_holds_unread_take_no_more_memory_than_its_pool_counts() {
    const CHUNKS: usize = 1024;
    let destination = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let remote = destination.local_addr().unwrap();
    let _destination = tokio::spawn(async move {
        let mut peers = Vec::new();
        while let Ok((peer, _)) = destination.accept().await {
            peers.push(peer);
        }
    });
    let policy = HoldingUploads(Basic { allow_private_targets: true, ..Basic::default() });
    let relay = Relay::new(policy, Config::default());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let _serving = tokio::spawn(serve(relay, listener, Options::default()));
    let tcp = within(TcpStream::connect(address)).await.unwrap();
    let (mut ws, _) = within(tokio_tungstenite::client_async("ws://localhost/", tcp)).await.unwrap();
    let mut control = Vec::new();
    read_until(&mut ws, &mut control, |packet| matches!(packet, RelayPacket::Hello(_))).await;
    send_packet(&mut ws, ClientPacket::Hello(Hello::new(0, "client under test"))).await;
    send_packet(&mut ws, ClientPacket::TcpConnect { id: 1, remote }).await;
    let opened = read_until(&mut ws, &mut control, |packet| matches!(packet, RelayPacket::Socket { id: 1, .. })).await;
    let stream = *opened.first().expect("the socket's stream");

    // the socket takes the first chunk and holds it, and the buffers reach the size they keep
    send_chunks(&mut ws, &mut control, stream, 16, 2).await;
    let before = LIVE.load(Ordering::Relaxed);
    send_chunks(&mut ws, &mut control, stream, CHUNKS, 3).await;
    let held = LIVE.load(Ordering::Relaxed) - before;

    let counted = (CHUNKS * mux::MIN_DATA_COUNT as usize) as isize;
    assert!(held <= counted, "{CHUNKS} chunks of 1 byte, counted {counted} bytes, hold {held}");
}

/// Sends `count` chunks of 1 byte on `stream`, each followed by 64 KiB for a stream the relay does not hold, and
/// returns once the relay answered a request `id` sent after them, which it reads after them.
async fn send_chunks(ws: &mut Client, control: &mut Vec<u8>, stream: u32, count: usize, id: u32) {
    let dropped = mux::encode(kind::DATA, u32::MAX, &[0; 64 * 1024]);
    for _ in 0..count {
        send(ws, mux::encode(kind::DATA, stream, &[1])).await;
        send(ws, dropped.clone()).await;
    }
    send_packet(ws, ClientPacket::AuthClear { id }).await;
    read_until(ws, control, |packet| *packet == RelayPacket::Ok { id }).await;
}
