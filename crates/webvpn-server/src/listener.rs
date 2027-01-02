//! A TCP listener: a port the relay holds for a client, whose connections become sockets of the client's session.

use std::io::ErrorKind;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Result};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tracing::debug;
use webvpn_proto::{ClientPacket, ErrorCode, RelayPacket};

use crate::metrics::Counter;
use crate::policy::{Proto, Refusal, Session, SocketKind};
use crate::session::{PER_SOCKET_CHANNEL_BUFFER, RegisterSocket, SessionHandle};
use crate::transport::Transport;

/// Runs a listener a client asked for. `requests` yields its `TcpListen` first. Each connection it accepts is handed
/// to the session through `register`. A code from `ending` ends it, as the system itself can, and the client is told.
pub(crate) async fn listen<T: Transport, S: Session>(
    session: Arc<SessionHandle<T, S>>,
    socket: u32,
    mut requests: mpsc::Receiver<ClientPacket>,
    register: mpsc::Sender<RegisterSocket>,
    mut ending: mpsc::Receiver<ErrorCode>,
) -> Result<()> {
    let Some(ClientPacket::TcpListen { id, local }) = requests.recv().await else {
        bail!("a listener's first request is not a listen");
    };
    // Port 0 takes a free port and any other is bound exactly or refused, as BSD sockets bind. The port is never
    // forced to 0: the policy's floor, the system's AddrInUse and the relay's record keep a port from being taken over.
    let bound = async {
        session.policy.check_bind(Proto::Tcp, local)?;
        crate::tunnel::check_bind(&session.relay, local)?;
        let bind = || async {
            let listener = bind(local).await?;
            let bound = listener.local_addr()?;
            Ok((listener, bound))
        };
        session.relay.hairpin.bind_on_record(Proto::Tcp, local, bind).await
    };
    // the record after the listener, so it drops before the system frees the port
    let (listener, bound, on_record) = match bound.await {
        Ok(bound) => bound,
        Err(refusal) => {
            let code = refusal.code.0;
            session.refuse_opening(socket, id, refusal).await;
            bail!("the listener did not bind: code {code}");
        }
    };
    let local = session.relay.hairpin.public_spelling(bound);
    session.reply(RelayPacket::Socket { id, socket, local, remote: None }).await;

    let mut unlisten = None;
    let mut closed = None;
    let mut pending: Option<RegisterSocket> = None;
    loop {
        tokio::select! {
            request = requests.recv() => match request {
                Some(ClientPacket::TcpUnlisten { id, .. }) => {
                    unlisten = Some(id);
                    break;
                }
                // the session hands a listener no other request
                Some(_) => {}
                None => break,
            },
            accepted = accept(&listener), if pending.is_none() => match accepted {
                Ok((connection, peer)) => {
                    session.relay.metrics.count(Counter::InboundAccepted);
                    pending = Some(registration(&session, socket, connection, peer));
                }
                Err(failure) => {
                    debug!(socket, "a listener could not accept a connection: {failure}");
                    // EINVAL: the system ended the listener, as Android does when its address goes. macOS gives the
                    // kind without a code for one connection that was lost before this.
                    if failure.kind() == ErrorKind::InvalidInput && failure.raw_os_error().is_some() {
                        closed = Some(Refusal::from_io(&failure).code);
                        break;
                    }
                }
            },
            permit = register.reserve(), if pending.is_some() => match permit {
                Ok(permit) => permit.send(pending.take().expect("a registration is pending")),
                Err(_) => break,
            },
            Some(code) = ending.recv() => {
                closed = Some(code);
                break;
            }
        }
    }
    // The port is free before the client is told the listener ended, so it may listen on it again at once.
    drop(on_record);
    drop(listener);
    session.release(socket);
    if let Some(id) = unlisten {
        session.reply(RelayPacket::Ok { id }).await;
    }
    if let Some(code) = closed {
        session.reply(RelayPacket::Closed { socket, code }).await;
    }
    session.answer_left(&mut requests).await;
    Ok(())
}

/// What the session takes in for a connection the listener accepted. A connection it turns away is told to the
/// client with `AcceptRefused`.
fn registration<T: Transport, S: Session>(
    session: &Arc<SessionHandle<T, S>>,
    listener: u32,
    connection: TcpStream,
    peer: SocketAddr,
) -> RegisterSocket {
    let (requests, queue) = mpsc::channel(PER_SOCKET_CHANNEL_BUFFER);
    let remote = session.relay.hairpin.public_spelling(peer);
    let replies = session.replies.clone();
    let session = session.clone();
    RegisterSocket {
        kind: SocketKind::Tcp,
        requests,
        // a TCP socket takes no datagrams
        datagrams: mpsc::channel(1).0,
        end: None,
        run: Box::new(move |socket| Box::pin(crate::tcp::accepted(session, socket, listener, connection, queue))),
        // try_send: this runs on the session's own loop, which must never wait on the client reading its control
        // stream, so a full queue drops the notice
        refused: Box::new(move |refusal| {
            let _ = replies.try_send(RelayPacket::AcceptRefused { listener, code: refusal.code, remote }.into());
        }),
    }
}

/// Accepts as `TcpListener::accept` does, but returns an error a tenth of a second late, since a try right after it may
/// well fail again: in a process with no file left each one fails at once, also while no connection waits.
pub(crate) async fn accept(listener: &TcpListener) -> std::io::Result<(TcpStream, SocketAddr)> {
    let accepted = listener.accept().await;
    if accepted.is_err() {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    accepted
}

#[cfg(not(windows))]
async fn bind(local: SocketAddr) -> std::io::Result<TcpListener> {
    TcpListener::bind(local).await
}

// As `TcpListener::bind` makes one, told first what a client's socket is told on Windows.
#[cfg(windows)]
async fn bind(local: SocketAddr) -> std::io::Result<TcpListener> {
    let socket = match local {
        SocketAddr::V4(_) => tokio::net::TcpSocket::new_v4()?,
        SocketAddr::V6(_) => tokio::net::TcpSocket::new_v6()?,
    };
    crate::windows::own_port(socket2::SockRef::from(&socket), local)?;
    socket.bind(local).map_err(crate::windows::bind_failure)?;
    socket.listen(1024)
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::task::JoinHandle;

    use super::*;
    use crate::relay::{Config, Shared};
    use crate::tcp::tests::{code, handle_on, local, within, CLIENT, PUBLIC};
    use crate::testing::{self, Client, MemoryTransport};

    const LISTENER: u32 = 4;

    /// A listener of a relay whose own address is `PUBLIC`, after it answered its `TcpListen`.
    struct Listening<S: Session> {
        session: Arc<SessionHandle<MemoryTransport, S>>,
        replies: testing::Replies,
        requests: mpsc::Sender<ClientPacket>,
        registered: mpsc::Receiver<RegisterSocket>,
        task: JoinHandle<Result<()>>,
        client: Client,
        answer: RelayPacket,
    }

    async fn listening<S: Session>(policy: S, local: &str) -> Listening<S> {
        listening_on(relay(), policy, local).await
    }

    fn relay() -> Arc<Shared> {
        Shared::new(Config { own_addresses: vec![PUBLIC], ..Config::default() })
    }

    /// [`listening`], for a session of `relay`.
    async fn listening_on<S: Session>(relay: Arc<Shared>, policy: S, local: &str) -> Listening<S> {
        let (transport, client) = testing::session(CLIENT);
        let (session, mut replies) = handle_on(relay, transport, policy);
        let (requests, queue) = mpsc::channel(4);
        requests.try_send(ClientPacket::TcpListen { id: 1, local: local.parse().unwrap() }).unwrap();
        let (register, registered) = mpsc::channel(4);
        let task = tokio::spawn(listen(session.clone(), LISTENER, queue, register, mpsc::channel(1).1));
        let answer = within(replies.recv()).await.expect("an answer");
        Listening { session, replies, requests, registered, task, client, answer }
    }

    /// The port a listener's `Socket` answer carries.
    fn port(answer: &RelayPacket) -> u16 {
        match answer {
            RelayPacket::Socket { local, .. } => local.port(),
            other => panic!("expected a socket, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn a_listener_answers_its_public_address_and_holds_its_port_on_record_until_unlisten() {
        let mut listening = listening(local(), "127.0.0.1:0").await;
        let RelayPacket::Socket { id: 1, socket: LISTENER, local, remote: None } = listening.answer else {
            panic!("expected the listener's socket, got {:?}", listening.answer);
        };
        assert_eq!(local.ip(), PUBLIC);
        assert_ne!(local.port(), 0);
        let hairpin = &listening.session.relay.hairpin;
        let route = hairpin.own_route(Proto::Tcp, local).unwrap().unwrap();
        assert_eq!(route.dial, SocketAddr::from(([127, 0, 0, 1], local.port())));

        listening.requests.send(ClientPacket::TcpUnlisten { id: 2, socket: LISTENER }).await.unwrap();
        assert_eq!(within(listening.replies.recv()).await, Some(RelayPacket::Ok { id: 2 }));
        within(listening.task).await.unwrap().unwrap();
        assert_eq!(hairpin.own_route(Proto::Tcp, local).unwrap().unwrap_err().code, ErrorCode::REFUSED);
        TcpListener::bind(("127.0.0.1", local.port())).await.expect("the port is free again");
    }

    #[tokio::test]
    async fn a_listener_s_port_and_record_are_free_once_its_unlisten_is_answered() {
        let first = listening(local(), "127.0.0.1:0").await;
        let wanted = port(&first.answer);
        // The reply queue is full once the first unlisten is answered, so the task then waits to answer the second.
        while first.session.replies.capacity() > 1 {
            first.session.replies.try_send(RelayPacket::Draining.into()).unwrap();
        }
        for id in [2, 3] {
            first.requests.send(ClientPacket::TcpUnlisten { id, socket: LISTENER }).await.unwrap();
        }
        within(async {
            while first.session.replies.capacity() > 0 {
                tokio::task::yield_now().await;
            }
        })
        .await;

        let again = listening(local(), &format!("127.0.0.1:{wanted}")).await;
        assert_eq!(port(&again.answer), wanted);
        let route = first.session.relay.hairpin.own_route(Proto::Tcp, SocketAddr::new(PUBLIC, wanted)).unwrap();
        assert_eq!(route.unwrap_err().code, ErrorCode::REFUSED);
        assert!(!first.task.is_finished(), "the first listener's task still waits on the client");
    }

    #[tokio::test]
    async fn a_port_other_than_0_is_bound_exactly_or_refused_when_taken() {
        let wanted = TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap();
        let bound = listening(local(), &wanted.to_string()).await;
        assert_eq!(port(&bound.answer), wanted.port());

        let holder = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let taken = listening(local(), &holder.local_addr().unwrap().to_string()).await;
        assert_eq!(code(&taken.answer), (1, ErrorCode::ADDRESS_IN_USE));
        assert!(within(taken.task).await.unwrap().is_err());
    }

    // Linux refuses each bind refused here itself. macOS takes a listener at 127.0.0.1 beside one at every address, as
    // tokio's listener asks for SO_REUSEADDR there, and Windows refuses it with WSAEACCES (measured 2026-12-11).
    #[tokio::test]
    async fn a_listener_beside_one_at_every_address_on_its_port_is_refused_and_the_first_keeps_its_connections() {
        for every in ["[::]", "0.0.0.0"] {
            let relay = relay();
            // a port no socket holds at 127.0.0.1, where the test connects
            let wanted = TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap().port();
            let mut first = listening_on(relay.clone(), local(), &format!("{every}:{wanted}")).await;
            assert_eq!(port(&first.answer), wanted, "{every}");
            // `::1` overlaps `::` and not `0.0.0.0`
            let seconds = [("127.0.0.1", true), ("[::]", true), ("0.0.0.0", true), ("[::1]", every == "[::]")];
            for (second, refused) in seconds {
                let beside = listening_on(relay.clone(), local(), &format!("{second}:{wanted}")).await;
                match refused {
                    true => {
                        assert_eq!(code(&beside.answer), (1, ErrorCode::ADDRESS_IN_USE), "{second} beside {every}");
                        assert!(within(beside.task).await.unwrap().is_err());
                    }
                    false => assert_eq!(port(&beside.answer), wanted, "{second} beside {every}"),
                }
            }
            let _peer = TcpStream::connect(("127.0.0.1", wanted)).await.unwrap();
            let accepted = within(first.registered.recv()).await.expect("the first listener takes the connection");
            assert_eq!(accepted.kind, SocketKind::Tcp, "{every}");
        }
    }

    #[cfg(feature = "websocket")]
    #[tokio::test]
    async fn a_listener_on_the_port_of_the_websocket_carrier_is_refused_at_every_address_while_it_serves() {
        let relay = crate::Relay::new(crate::Basic::default(), Config::default());
        let carrier = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let carried = carrier.local_addr().unwrap().port();
        let serving = tokio::spawn(crate::websocket::serve(relay.clone(), carrier, Default::default()));
        let shared = relay.shared();
        within(async {
            while !shared.hairpin.carrier_holds(Proto::Tcp, carried) {
                tokio::task::yield_now().await;
            }
        })
        .await;
        // the system takes a listener at ::1 beside the carrier's at 127.0.0.1
        for address in ["[::1]", "127.0.0.1", "[::]", "0.0.0.0"] {
            let refused = listening_on(shared.clone(), local(), &format!("{address}:{carried}")).await;
            assert_eq!(code(&refused.answer), (1, ErrorCode::ADDRESS_IN_USE), "{address}");
        }
        relay.stop(std::time::Duration::ZERO).await;
        within(serving).await.unwrap();
        let after = listening_on(shared, local(), &format!("[::1]:{carried}")).await;
        assert_eq!(port(&after.answer), carried, "the port is free once the carrier stopped");
    }

    #[tokio::test]
    async fn a_port_the_policy_refuses_is_not_bound() {
        let refused = listening(local(), "127.0.0.1:80").await;
        assert_eq!(code(&refused.answer), (1, ErrorCode::REFUSED));
        assert!(within(refused.task).await.unwrap().is_err());
    }

    #[tokio::test]
    async fn an_accepted_connection_is_announced_and_carries_bytes_both_ways() {
        let mut listening = listening(local(), "127.0.0.1:0").await;
        let port = port(&listening.answer);
        let mut peer = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let registration = within(listening.registered.recv()).await.unwrap();
        assert_eq!(registration.kind, SocketKind::Tcp);
        let socket = tokio::spawn((registration.run)(9));

        let stream = listening.client.next_stream().await;
        let (mut download, mut upload) = (stream.recv, stream.send.expect("a stream both ways"));
        let mut head = [0; 4];
        within(download.read_exact(&mut head)).await.unwrap();
        assert_eq!(u32::from_be_bytes(head), 9);
        let remote = SocketAddr::new(PUBLIC, peer.local_addr().unwrap().port());
        let announced =
            RelayPacket::Accepted { listener: LISTENER, socket: 9, local: SocketAddr::new(PUBLIC, port), remote };
        assert_eq!(within(listening.replies.recv()).await, Some(announced));

        peer.write_all(b"handshake").await.unwrap();
        let mut inbound = [0; 9];
        within(download.read_exact(&mut inbound)).await.unwrap();
        upload.write_all(b"reply").await.unwrap();
        let mut outbound = [0; 5];
        within(peer.read_exact(&mut outbound)).await.unwrap();
        assert_eq!((&inbound, &outbound), (b"handshake", b"reply"));

        registration.requests.send(ClientPacket::TcpClose { id: 5, socket: 9 }).await.unwrap();
        assert_eq!(within(listening.replies.recv()).await, Some(RelayPacket::Ok { id: 5 }));
        within(socket).await.unwrap().unwrap();
        let metrics = &listening.session.relay.metrics;
        let counted =
            [Counter::InboundAccepted, Counter::InboundAnnounced, Counter::InboundBytes].map(|of| metrics.get(of));
        assert_eq!(counted, [1, 1, 9]);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_listener_the_system_ended_is_told_as_closed() {
        let mut listening = listening(local(), "127.0.0.1:0").await;
        let bound = SocketAddr::from(([127, 0, 0, 1], port(&listening.answer)));
        // what the system does to one whose address goes, to the only descriptor at that address
        for entry in std::fs::read_dir("/proc/self/fd").unwrap() {
            let Ok(fd) = entry.unwrap().file_name().to_string_lossy().parse() else { continue };
            // SAFETY: one that another test closed meanwhile gives an error
            let fd = unsafe { std::os::fd::BorrowedFd::borrow_raw(fd) };
            let socket = socket2::SockRef::from(&fd);
            if socket.local_addr().is_ok_and(|address| address.as_socket() == Some(bound)) {
                socket.shutdown(std::net::Shutdown::Both).unwrap();
            }
        }
        let told = RelayPacket::Closed { socket: LISTENER, code: ErrorCode::OTHER };
        assert_eq!(within(listening.replies.recv()).await, Some(told));
        within(listening.task).await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn a_connection_the_session_turns_away_is_told_with_accept_refused() {
        let mut listening = listening(local(), "127.0.0.1:0").await;
        let mut peer = TcpStream::connect(("127.0.0.1", port(&listening.answer))).await.unwrap();
        let RegisterSocket { run, refused, .. } = within(listening.registered.recv()).await.unwrap();
        refused(Refusal::new(ErrorCode::CAPACITY, "the session holds as many sockets as it allows"));
        drop(run);

        let remote = SocketAddr::new(PUBLIC, peer.local_addr().unwrap().port());
        let told = RelayPacket::AcceptRefused { listener: LISTENER, code: ErrorCode::CAPACITY, remote };
        assert_eq!(within(listening.replies.recv()).await, Some(told));
        assert_eq!(within(peer.read(&mut [0; 1])).await.unwrap(), 0, "the connection is closed");
        let metrics = &listening.session.relay.metrics;
        assert_eq!((metrics.get(Counter::InboundAccepted), metrics.get(Counter::InboundAnnounced)), (1, 0));
    }
}
