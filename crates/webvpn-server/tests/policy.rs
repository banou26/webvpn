use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::task::{Context, Poll, Waker};

use webvpn_proto::ErrorCode;
use webvpn_server::{Auth, Basic, Direction, Policy, Proto, Session, SocketKind};

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

fn address(text: &str) -> SocketAddr {
    text.parse().unwrap()
}

/// The output of a future that is ready at once, as a policy's `relayed` is when it does not pace.
fn now<F: Future>(future: F) -> F::Output {
    match std::pin::pin!(future).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("the future was not ready"),
    }
}

// A TCP socket takes two files.
#[cfg(target_os = "android")]
#[test]
fn basic_s_sockets_leave_an_app_on_android_half_of_its_files() {
    let limits = std::fs::read_to_string("/proc/self/limits").unwrap();
    let files = limits.lines().find_map(|line| line.strip_prefix("Max open files")).unwrap();
    let files: usize = files.split_whitespace().next().unwrap().parse().unwrap();
    assert!(Basic::default().max_sockets * 2 <= files / 2, "{files}");
}

#[test]
fn basic_holds_sessions_and_sockets_under_their_ceilings_and_frees_them_on_drop() {
    let relay = Basic { max_sessions: 2, max_sockets: 3, ..Basic::default() };
    let first = relay.admit(ip("203.0.113.1")).unwrap();
    let second = relay.admit(ip("203.0.113.2")).unwrap();
    assert_eq!(relay.admit(ip("203.0.113.3")).unwrap_err().code, ErrorCode::CAPACITY);
    drop(second);
    let third = relay.admit(ip("203.0.113.3")).unwrap();

    let held = [
        first.open_socket(SocketKind::Tcp).unwrap(),
        first.open_socket(SocketKind::Udp).unwrap(),
        third.open_socket(SocketKind::TcpListener).unwrap(),
    ];
    assert_eq!(third.open_socket(SocketKind::Tcp).unwrap_err().code, ErrorCode::CAPACITY);
    drop(held);
    assert!(third.open_socket(SocketKind::Tcp).is_ok());
}

#[test]
fn basic_reaches_public_addresses_only_unless_told_otherwise() {
    let session = Basic::default().admit(ip("203.0.113.1")).unwrap();
    assert!(session.check_egress(Proto::Tcp, address("1.1.1.1:443")).is_ok());
    for target in ["10.0.0.1:80", "127.0.0.1:22", "169.254.169.254:80", "[::1]:80", "[::ffff:192.168.0.1]:80"] {
        let refusal = session.check_egress(Proto::Udp, address(target)).unwrap_err();
        assert_eq!(refusal.code, ErrorCode::REFUSED, "{target}");
    }

    let trusting = Basic { allow_private_targets: true, ..Basic::default() };
    let trusted = trusting.admit(ip("10.0.0.2")).unwrap();
    assert!(trusted.check_egress(Proto::Tcp, address("10.0.0.1:80")).is_ok());
}

#[test]
fn basic_binds_any_free_port_and_no_port_under_its_floor() {
    let session = Basic::default().admit(ip("203.0.113.1")).unwrap();
    assert!(session.check_bind(Proto::Tcp, address("0.0.0.0:0")).is_ok());
    assert!(session.check_bind(Proto::Udp, address("[::]:1024")).is_ok());
    assert_eq!(session.check_bind(Proto::Tcp, address("0.0.0.0:1023")).unwrap_err().code, ErrorCode::REFUSED);
}

#[test]
fn basic_takes_no_credentials_lets_bytes_through_at_once_takes_unasked_datagrams_and_keeps_its_sockets() {
    let relay = Basic::default();
    assert_eq!(relay.auth(), Auth::None);
    let session = relay.admit(ip("203.0.113.1")).unwrap();
    assert_eq!(session.authenticate(b"anything").unwrap_err().code, ErrorCode::UNSUPPORTED);
    now(session.relayed(Direction::Down, 1 << 20));
    assert!(session.takes_unasked_udp());
    let kinds = [SocketKind::TcpListener, SocketKind::IpTunnel];
    assert!(kinds.into_iter().all(|kind| session.keeps_after_clear_auth(kind)));
}
