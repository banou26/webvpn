//! Name lookups at one DNS server (`Dns::Server`): a client's whole DNS query goes to the server over UDP, and over
//! TCP when the answer is cut short, and the server's whole answer comes back. Only the id is changed on the way and
//! put back. A message of another kind, such as an UPDATE or a NOTIFY, is answered `NOTIMP` and never sent. To know
//! the answer, the module reads the id, the kind and two flag bits, the question count and the bytes of the first
//! question, which it compares and never reads as a name. It keeps nothing and logs nothing of a lookup.

use std::hash::{BuildHasher, Hasher, RandomState};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::{sleep_until, Instant};

use crate::system_dns;

// A send with no answer goes again a second later, so the caller's 5 seconds hold sends at 0, 1, 2, 3 and 4 s: a lost
// datagram costs one second, a slow server is asked five times at most, and the last send has a second for its answer.
const RESEND_AFTER: Duration = Duration::from_secs(1);
const SENDS: usize = 5;

// the longest DNS message, since its length over TCP is two bytes, and longer than any datagram
const MAX_MESSAGE: usize = u16::MAX as usize;

const HEADER: usize = 12;

// in the header's third byte: the message is an answer, its kind (0 for a standard query), and the answer is cut short
const QR: u8 = 0x80;
const OPCODE: u8 = 0x78;
const TC: u8 = 0x02;

/// The whole answer of the DNS server `server` to the DNS message `query`, under `query`'s own id, or `None` when
/// there is none to give.
///
/// The query goes over UDP under a fresh random id, from a socket of this lookup alone connected to `server`: at once,
/// and again every second while no answer came, five times in all. Only a datagram with that id, the answer bit and
/// the query's first question is taken, and any other is ignored. A refusal (nothing listens at `server`) ends the
/// wait for that send, and ends the lookup only after the last send. An answer cut short is asked again over TCP from
/// the same server, under the same checks, and a server that refuses TCP gives `None`. A query shorter than a header,
/// or whose first question is cut short or holds a compression pointer, gives `None` and is never sent. A message that
/// is not a standard query, such as an UPDATE or a NOTIFY, is answered `NOTIMP` and never sent.
///
/// Silence never ends it: the caller bounds the lookup and drops the future, which closes its socket at once. It holds
/// no thread, spawns no task and keeps nothing between lookups.
pub(crate) async fn forward(server: SocketAddr, query: &[u8]) -> Option<Vec<u8>> {
    let question = question(query)?;
    // the server would take an UPDATE or a NOTIFY from the relay's address, which a server may trust to change a zone
    if query[2] & OPCODE != 0 {
        return Some(system_dns::not_implemented(query));
    }
    let mut sent = query.to_vec();
    sent[..2].copy_from_slice(&random_id());
    let mut answer = over_udp(server, &sent, question).await?;
    if answer[2] & TC != 0 {
        answer = over_tcp(server, &sent, question).await?;
    }
    answer[..2].copy_from_slice(&query[..2]);
    Some(answer)
}

async fn over_udp(server: SocketAddr, sent: &[u8], question: (usize, usize)) -> Option<Vec<u8>> {
    let unspecified = match server {
        SocketAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        SocketAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    };
    let socket = UdpSocket::bind((unspecified, 0)).await.ok()?;
    socket.connect(server).await.ok()?;
    let mut buffer = vec![0; MAX_MESSAGE];
    for send in 1..=SENDS {
        if socket.send(sent).await.is_err() {
            // Linux and macOS report the refusal of an earlier send on the next call on the socket, and when that
            // call is a send, the datagram does not leave
            let _ = socket.send(sent).await;
        }
        let resend_at = Instant::now() + RESEND_AFTER;
        loop {
            tokio::select! {
                received = socket.recv(&mut buffer) => match received {
                    Ok(length) if answers(sent, question, &buffer[..length]) => {
                        buffer.truncate(length);
                        return Some(buffer);
                    }
                    Ok(_) => {}
                    // A refusal, or another error: this send gets no answer, but the server may be there for the
                    // next one, as when it restarts. Waiting for that send also keeps an error from repeating here.
                    Err(_) if send < SENDS => {
                        sleep_until(resend_at).await;
                        break;
                    }
                    Err(_) => return None,
                },
                () = sleep_until(resend_at), if send < SENDS => break,
            }
        }
    }
    None
}

async fn over_tcp(server: SocketAddr, sent: &[u8], question: (usize, usize)) -> Option<Vec<u8>> {
    let mut stream = TcpStream::connect(server).await.ok()?;
    let length = u16::try_from(sent.len()).ok()?.to_be_bytes();
    // the length and the message in one write, as RFC 7766 asks of a client, so that both leave in one segment
    stream.write_all(&[&length[..], sent].concat()).await.ok()?;
    let mut length = [0; 2];
    stream.read_exact(&mut length).await.ok()?;
    let mut answer = vec![0; u16::from_be_bytes(length).into()];
    stream.read_exact(&mut answer).await.ok()?;
    answers(sent, question, &answer).then_some(answer)
}

// Where the query's first question name ends and where that question ends, both at the end of the header for a query
// with no question. None for a query shorter than a header, or whose first question is cut short or holds a label
// that is not a length, such as a pointer, which is never followed.
fn question(query: &[u8]) -> Option<(usize, usize)> {
    if query.len() < HEADER {
        return None;
    }
    if query[4..6] == [0, 0] {
        return Some((HEADER, HEADER));
    }
    let mut at = HEADER;
    loop {
        match *query.get(at)? {
            0 => break,
            length @ 1..=63 => at += 1 + length as usize,
            _ => return None,
        }
    }
    let name_end = at + 1;
    (query.len() >= name_end + 4).then_some((name_end, name_end + 4))
}

// Whether `answer` answers `sent`: the same id, the answer bit, the same question count and the same first question,
// its name in any ASCII case (RFC 4343) and its type and class byte for byte. A label's length byte is under 64, never
// a letter, so the case is ignored in the labels only.
fn answers(sent: &[u8], (name_end, end): (usize, usize), answer: &[u8]) -> bool {
    answer.len() >= end
        && answer[..2] == sent[..2]
        && answer[2] & QR != 0
        && answer[4..6] == sent[4..6]
        && answer[HEADER..name_end].eq_ignore_ascii_case(&sent[HEADER..name_end])
        && answer[name_end..end] == sent[name_end..end]
}

// std seeds RandomState from the system's random source once per thread and moves one key on at each new(), and its
// SipHash is keyed, so each call gives a new value that nothing outside the process can foresee
fn random_id() -> [u8; 2] {
    (RandomState::new().build_hasher().finish() as u16).to_be_bytes()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use tokio::net::{TcpListener, TcpSocket};
    use tokio::time::timeout;

    // what the caller gives a whole lookup (dns.rs)
    const LIMIT: Duration = Duration::from_secs(5);

    // how long a test waits on its server before it fails
    const WAIT: Duration = Duration::from_secs(5);

    pub(crate) const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

    pub(crate) fn query(id: u16, name: &str) -> Vec<u8> {
        let mut message = [&id.to_be_bytes()[..], &[1, 0, 0, 1, 0, 0, 0, 0, 0, 0]].concat();
        for label in name.split('.') {
            message.push(label.len() as u8);
            message.extend_from_slice(label.as_bytes());
        }
        message.extend_from_slice(&[0, 0, 1, 0, 1]);
        message
    }

    /// The answer to `query` with one A record, whose address ends in `last`.
    pub(crate) fn answer(query: &[u8], last: u8) -> Vec<u8> {
        let mut message = query.to_vec();
        message[2..4].copy_from_slice(&[0x81, 0x80]);
        message[7] = 1;
        message.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, last]);
        message
    }

    pub(crate) fn cut(_: usize, query: &[u8]) -> Vec<Vec<u8>> {
        let mut cut = query.to_vec();
        cut[2] |= QR | TC;
        vec![cut]
    }

    fn longest(query: &[u8]) -> Vec<u8> {
        let mut message = answer(query, 1);
        message.resize(MAX_MESSAGE, 0);
        message
    }

    // longer than 4096 bytes, the size a client usually offers over EDNS, and no longer than the 9216 bytes that macOS
    // sends in one datagram
    fn long(query: &[u8]) -> Vec<u8> {
        let mut message = answer(query, 1);
        message.resize(9000, 0);
        message
    }

    /// `forward` under the caller's bound, as dns.rs runs it.
    async fn lookup(server: SocketAddr, query: &[u8]) -> Option<Vec<u8>> {
        timeout(LIMIT, forward(server, query)).await.ok().flatten()
    }

    // a loopback port that nothing is bound to, as long as no other test takes it in the meantime
    fn free_port() -> SocketAddr {
        std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap().local_addr().unwrap()
    }

    /// The datagrams a test server sends back for the query it received with this number, counted from 0: none for
    /// silence.
    pub(crate) type Datagrams = fn(usize, &[u8]) -> Vec<Vec<u8>>;

    /// The message a test server writes back for a query that came over TCP.
    pub(crate) type Message = fn(&[u8]) -> Vec<u8>;

    /// Each query a test server received over UDP, and the address it came from.
    pub(crate) type Received = Arc<Mutex<Vec<(SocketAddr, Vec<u8>)>>>;

    /// A DNS server on loopback that a test scripts, over UDP and TCP on one port.
    pub(crate) struct Server {
        pub address: SocketAddr,
        pub received: Received,
        over_tcp: Arc<AtomicUsize>,
    }

    impl Server {
        /// A server on `ip` that answers over UDP as `datagrams` says, and over TCP as `message` says, or refuses TCP
        /// with no `message`: nothing is bound to its port over TCP then, since macOS drops a connection to a socket
        /// bound without listening where Linux refuses it.
        pub(crate) async fn start(ip: IpAddr, datagrams: Datagrams, message: Option<Message>) -> Server {
            Self::start_at(SocketAddr::new(ip, 0), datagrams, message).await
        }

        /// As [`Server::start`], at `local`, whose port is 0 and whose scope id, for a link-local address, is kept.
        async fn start_at(local: SocketAddr, datagrams: Datagrams, message: Option<Message>) -> Server {
            for _ in 0..100 {
                let udp = UdpSocket::bind(local).await.unwrap();
                let address = udp.local_addr().unwrap();
                let tcp = match local {
                    SocketAddr::V4(_) => TcpSocket::new_v4(),
                    SocketAddr::V6(_) => TcpSocket::new_v6(),
                };
                let tcp = tcp.unwrap();
                // another test may hold the port over TCP
                if tcp.bind(address).is_err() {
                    continue;
                }
                let received = Received::default();
                tokio::spawn(serve_udp(udp, datagrams, received.clone()));
                let over_tcp = Arc::new(AtomicUsize::new(0));
                if let Some(message) = message {
                    tokio::spawn(serve_tcp(tcp.listen(16).unwrap(), message, over_tcp.clone()));
                }
                return Server { address, received, over_tcp };
            }
            panic!("no port free over both UDP and TCP");
        }

        pub(crate) fn queries(&self) -> Vec<Vec<u8>> {
            self.received.lock().unwrap().iter().map(|(_, query)| query.clone()).collect()
        }

        fn tcp_queries(&self) -> usize {
            self.over_tcp.load(Ordering::SeqCst)
        }

        /// Waits in real time until `count` queries came over UDP.
        pub(crate) async fn until_received(&self, count: usize) {
            let started = std::time::Instant::now();
            loop {
                let received = self.received.lock().unwrap().len();
                if received >= count {
                    return;
                }
                assert!(started.elapsed() < WAIT, "the server received {received} queries, not {count}");
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }
    }

    async fn serve_udp(udp: UdpSocket, datagrams: Datagrams, received: Received) -> Option<()> {
        let mut buffer = vec![0; MAX_MESSAGE];
        loop {
            let (length, from) = udp.recv_from(&mut buffer).await.ok()?;
            let query = buffer[..length].to_vec();
            let number = {
                let mut received = received.lock().unwrap();
                received.push((from, query.clone()));
                received.len() - 1
            };
            for datagram in datagrams(number, &query) {
                udp.send_to(&datagram, from).await.ok()?;
            }
        }
    }

    async fn serve_tcp(listener: TcpListener, message: Message, over_tcp: Arc<AtomicUsize>) -> Option<()> {
        loop {
            let (mut stream, _) = listener.accept().await.ok()?;
            let mut length = [0; 2];
            stream.read_exact(&mut length).await.ok()?;
            let mut query = vec![0; u16::from_be_bytes(length).into()];
            stream.read_exact(&mut query).await.ok()?;
            over_tcp.fetch_add(1, Ordering::SeqCst);
            let reply = message(&query);
            stream.write_all(&[&(reply.len() as u16).to_be_bytes()[..], &reply].concat()).await.ok()?;
        }
    }

    #[tokio::test]
    async fn the_server_s_whole_answer_comes_back_under_the_client_s_id() {
        let server = Server::start(LOOPBACK, |_, query| vec![long(query)], None).await;
        let asked = query(0, "public.example");
        for _ in 0..4 {
            let answered = lookup(server.address, &asked).await;
            assert!(answered == Some(long(&asked)), "{:?}", answered.map(|answer| answer.len()));
        }
        let sent = server.queries();
        assert!(sent.iter().all(|sent| sent[2..] == asked[2..]), "only the id changes on the way: {sent:?}");
        // four lookups under one id would be a fixed id, or a chance of one in 2^48
        assert!(sent.iter().any(|id| id[..2] != sent[0][..2]), "{sent:?}");
    }

    #[tokio::test]
    async fn a_datagram_with_another_id_or_another_question_is_ignored_and_the_answer_after_it_is_taken() {
        let noisy = |_: usize, query: &[u8]| {
            let mut other_id = answer(query, 2);
            other_id[1] ^= 1;
            let mut other_name = query.to_vec();
            other_name[13] = b'q';
            let mut no_answer_bit = answer(query, 4);
            no_answer_bit[2] &= !QR;
            // a wrong datagram for each send, so that a lookup that sends again at a wrong datagram gets no answer
            let wrong = [other_id, answer(&other_name, 3), no_answer_bit];
            wrong.into_iter().cycle().take(SENDS).chain([answer(query, 1)]).collect()
        };
        let server = Server::start(LOOPBACK, noisy, None).await;
        let asked = query(0, "public.example");
        assert_eq!(lookup(server.address, &asked).await, Some(answer(&asked, 1)));
    }

    #[tokio::test]
    async fn a_cut_answer_is_asked_again_over_tcp() {
        let server = Server::start(LOOPBACK, cut, Some(longest)).await;
        let asked = query(0, "public.example");
        let answered = lookup(server.address, &asked).await;
        let head = answered.as_ref().map(|answer| (answer.len(), answer.iter().take(16).copied().collect::<Vec<_>>()));
        assert!(answered == Some(longest(&asked)), "{head:?}");
        assert_eq!((server.queries().len(), server.tcp_queries()), (1, 1));
    }

    #[tokio::test]
    async fn a_cut_answer_from_a_server_that_refuses_tcp_is_no_answer() {
        let server = Server::start(LOOPBACK, cut, None).await;
        let started = std::time::Instant::now();
        assert_eq!(lookup(server.address, &query(0, "public.example")).await, None);
        assert!(started.elapsed() < LIMIT, "the refusal ends the lookup, not the limit");
    }

    #[tokio::test]
    async fn an_answer_over_tcp_to_another_query_is_no_answer() {
        let other_id = |query: &[u8]| {
            let mut message = answer(query, 1);
            message[1] ^= 1;
            message
        };
        let server = Server::start(LOOPBACK, cut, Some(other_id)).await;
        assert_eq!(lookup(server.address, &query(0, "public.example")).await, None);
        assert_eq!(server.tcp_queries(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_silent_server_is_asked_every_second_and_the_dropped_lookup_leaves_no_socket_and_no_task() {
        let server = Server::start(LOOPBACK, |_, _| Vec::new(), None).await;
        let tasks = tokio::runtime::Handle::current().metrics().num_alive_tasks();
        let started = Instant::now();
        assert_eq!(lookup(server.address, &query(0, "public.example")).await, None);
        assert_eq!(started.elapsed(), LIMIT);

        tokio::time::resume();
        server.until_received(SENDS).await;
        let received = server.received.lock().unwrap().clone();
        assert_eq!(received.len(), SENDS);
        assert!(received.iter().all(|sent| *sent == received[0]), "one socket and one message: {received:?}");
        let port = received[0].0.port();
        assert!(std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, port)).is_ok(), "the lookup's socket is closed");
        assert_eq!(tokio::runtime::Handle::current().metrics().num_alive_tasks(), tasks);
    }

    #[tokio::test]
    async fn a_query_sent_again_is_answered_on_the_second_send() {
        let second = |number: usize, query: &[u8]| if number == 0 { Vec::new() } else { vec![answer(query, 1)] };
        let server = Server::start(LOOPBACK, second, None).await;
        let asked = query(0, "public.example");
        let started = std::time::Instant::now();
        assert_eq!(lookup(server.address, &asked).await, Some(answer(&asked, 1)), "after {:?}", started.elapsed());
        assert!(started.elapsed() >= RESEND_AFTER);
        let sent = server.queries();
        assert!(sent.len() >= 2 && sent.iter().all(|again| *again == sent[0]), "the same message again: {sent:?}");
    }

    #[tokio::test]
    async fn a_refusal_does_not_end_the_lookup_while_a_later_send_may_be_answered() {
        // holds the port against the other tests: connected to itself, it takes no datagram of the lookup's, which is
        // refused all the same
        let held = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = held.local_addr().unwrap();
        held.connect(address).unwrap();
        let asked = query(0, "public.example");
        let asking = tokio::spawn({
            let asked = asked.clone();
            async move { lookup(address, &asked).await }
        });
        // nothing is bound yet, so the first send is refused at once on loopback: the server is there for the second
        tokio::time::sleep(RESEND_AFTER / 4).await;
        drop(held);
        let server = UdpSocket::bind(address).await.expect("the port is still free");
        let mut buffer = [0; 512];
        let received = timeout(LIMIT, server.recv_from(&mut buffer)).await.expect("a send after the refusal");
        let (length, from) = received.unwrap();
        server.send_to(&answer(&buffer[..length], 1), from).await.unwrap();
        assert_eq!(asking.await.unwrap(), Some(answer(&asked, 1)));
    }

    #[tokio::test(start_paused = true)]
    async fn a_server_that_is_not_there_is_asked_until_the_last_send_and_gives_no_answer() {
        let started = Instant::now();
        assert_eq!(lookup(free_port(), &query(0, "public.example")).await, None);
        // the refusal of the last send ends the lookup, which a paused clock may see only at the limit
        let last_send = RESEND_AFTER * (SENDS as u32 - 1);
        assert!(started.elapsed() >= last_send, "ended after {:?}", started.elapsed());
    }

    #[tokio::test]
    async fn a_server_at_an_ipv6_address_is_asked_over_udp_and_tcp() {
        let server = Server::start(IpAddr::V6(Ipv6Addr::LOCALHOST), cut, Some(|query| answer(query, 1))).await;
        let asked = query(0, "public.example");
        assert_eq!(lookup(server.address, &asked).await, Some(answer(&asked, 1)));
        assert_eq!((server.queries().len(), server.tcp_queries()), (1, 1));
    }

    // macOS gives its loopback interface, number 1, the link-local address fe80::1, which only that scope id reaches.
    // Linux gives its loopback no link-local address, so a test there cannot reach one without root.
    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn a_server_at_a_link_local_address_is_asked_through_its_scope_id_over_udp_and_tcp() {
        let link_local = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
        let local = std::net::SocketAddrV6::new(link_local, 0, 0, 1);
        let server = Server::start_at(local.into(), cut, Some(|query| answer(query, 1))).await;
        let scoped = std::net::SocketAddrV6::new(link_local, server.address.port(), 0, 1);
        let asked = query(0, "public.example");
        assert_eq!(lookup(scoped.into(), &asked).await, Some(answer(&asked, 1)));
        assert_eq!((server.queries().len(), server.tcp_queries()), (1, 1));
    }

    #[test]
    fn only_a_message_with_the_id_the_answer_bit_and_the_question_sent_answers_it() {
        let sent = query(0x1234, "public.example");
        let asked = question(&sent).unwrap();
        let right = answer(&sent, 1);
        let changed = |at: usize, byte: u8| {
            let mut message = right.clone();
            message[at] = byte;
            message
        };
        assert!(answers(&sent, asked, &right));
        assert!(answers(&sent, asked, &changed(13, b'P')), "a name in another case is the same name");
        let (kind, class) = (sent.len() - 3, sent.len() - 1);
        for (what, message) in [
            ("another id", changed(1, 0x35)),
            ("no answer bit", changed(2, 0x01)),
            ("another question count", changed(5, 2)),
            ("another name", changed(13, b'q')),
            ("another type", changed(kind, 28)),
            ("another class", changed(class, 3)),
            ("a message cut in its question", right[..sent.len() - 1].to_vec()),
        ] {
            assert!(!answers(&sent, asked, &message), "{what}");
        }

        // type 65 is the letter A, and type 97 the letter a
        let mut https = sent.clone();
        https[kind] = 65;
        let mut other_type = answer(&https, 1);
        other_type[kind] = 97;
        assert!(!answers(&https, question(&https).unwrap(), &other_type), "a type is compared byte for byte");

        let bare = [0x12, 0x34, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        assert_eq!(question(&bare), Some((HEADER, HEADER)));
        assert!(answers(&bare, (HEADER, HEADER), &[0x12, 0x34, 0x81, 0x80, 0, 0, 0, 0, 0, 0, 0, 0]));
        let with_a_question = [&bare[..2], &right[2..]].concat();
        assert!(!answers(&bare, (HEADER, HEADER), &with_a_question), "an answer to a question that was not asked");
    }

    #[tokio::test]
    async fn a_query_whose_question_cannot_be_read_is_never_sent() {
        let server = Server::start(LOOPBACK, |_, query| vec![answer(query, 1)], None).await;
        let asked = query(0, "public.example");
        // long enough that a reader taking either first byte as a length would land inside the message
        let pointer = [&asked[..HEADER], &[0xc0, 12, 0, 1, 0, 1], &[0; 300]].concat();
        let label_type = [&asked[..HEADER], &[0x40, 0, 0, 1, 0, 1], &[0; 300]].concat();
        for (what, unreadable) in [
            ("shorter than a header", asked[..HEADER - 1].to_vec()),
            ("cut in its question", asked[..asked.len() - 1].to_vec()),
            ("a pointer for a name", pointer),
            ("a label that is not a length", label_type),
        ] {
            assert_eq!(question(&unreadable), None, "{what}");
            assert_eq!(lookup(server.address, &unreadable).await, None, "{what}");
        }
        assert_eq!(lookup(server.address, &asked).await, Some(answer(&asked, 1)));
        assert_eq!(server.queries().len(), 1, "only the readable query reached the server");
    }

    #[tokio::test]
    async fn a_message_that_is_not_a_standard_query_is_answered_notimp_and_never_sent() {
        let server = Server::start(LOOPBACK, |_, query| vec![answer(query, 1)], None).await;
        let asked = query(0x1234, "public.example");
        // IQUERY, STATUS, NOTIFY and UPDATE, whose zone reads as a question
        for opcode in [1, 2, 4, 5] {
            let mut other = asked.clone();
            other[2] |= opcode << 3;
            let notimp = vec![0x12, 0x34, QR | opcode << 3 | 1, 0x84, 0, 0, 0, 0, 0, 0, 0, 0];
            assert_eq!(lookup(server.address, &other).await, Some(notimp), "opcode {opcode}");
        }
        assert!(server.queries().is_empty(), "{:?}", server.queries());
    }
}
