//! What the relay keeps of the datagrams a WebTransport client sent and nothing read yet, measured with an allocator
//! that counts the bytes allocated and not freed, in this test's process alone.
#![cfg(feature = "webtransport")]

use std::alloc::{GlobalAlloc, Layout, System};
use std::future::Future;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicIsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use tokio::time::timeout;
use webvpn_server::webtransport::wtransport::{quinn, ClientConfig, Endpoint, Identity, ServerConfig};
use webvpn_server::webtransport::{serve, server_config};
use webvpn_server::{Basic, Config, Relay};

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

async fn within<F: Future>(future: F) -> F::Output {
    timeout(Duration::from_secs(10), future).await.expect("done in time")
}

fn loopback() -> SocketAddr {
    (Ipv4Addr::LOCALHOST, 0).into()
}

// A client still in its setup: no session reads its datagrams, which wait in the connection's receive buffer. It
// sends 16 times what that buffer holds.
#[tokio::test]
async fn datagrams_nothing_reads_are_held_up_to_the_connection_s_receive_buffer() {
    const BUFFER: isize = 1 << 20;
    const SENT: usize = 16 << 20;
    let identity = Identity::self_signed(["localhost"]).unwrap();
    let hash = identity.certificate_chain().as_slice()[0].hash();
    let endpoint = Endpoint::server(server_config(ServerConfig::builder().with_bind_address(loopback()), identity));
    let endpoint = Arc::new(endpoint.unwrap());
    let address = endpoint.local_addr().unwrap();
    let _serving = tokio::spawn(serve(Relay::new(Basic::default(), Config::default()), endpoint));

    let client = quinn::Endpoint::client(loopback()).unwrap();
    let config = ClientConfig::builder().with_bind_address(loopback()).with_server_certificate_hashes([hash]).build();
    let connecting = client.connect_with(config.quic_config().clone(), address, "localhost").unwrap();
    let connection = within(connecting).await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let before = LIVE.load(Ordering::Relaxed);

    // a WebTransport datagram of the session on stream 0: its quarter stream id, then the payload
    let datagram = Bytes::from(vec![0; 1100]);
    let mut sent = 0;
    while sent < SENT {
        within(connection.send_datagram_wait(datagram.clone())).await.unwrap();
        sent += datagram.len();
    }
    // what the client buffered goes out and is acknowledged
    tokio::time::sleep(Duration::from_millis(500)).await;
    let held = LIVE.load(Ordering::Relaxed) - before;
    assert!(held <= 2 * BUFFER, "{SENT} bytes of datagrams nothing read hold {held} bytes");
    assert!(connection.close_reason().is_none(), "the relay closed the connection");
}
