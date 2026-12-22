//! Name lookups, at the one source a relay is set to ([`Dns`]): a DNS over HTTPS endpoint, to which a client's whole
//! DNS message is posted and from which the whole answer comes back; one DNS server, which `plain_dns` asks with the
//! whole message over UDP and TCP; or this computer's resolver, for which the relay reads the message's one question,
//! asks the computer for the name's addresses on a thread of its own and builds the answer (`system_dns`). The first
//! reads no name, and the second compares the answer's question with the one it sent without reading it as a name.
//! The relay keeps nothing and logs nothing of a lookup on any of them.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex, Weak};
use std::thread;
use std::time::Duration;

use reqwest::header::{ACCEPT, CONTENT_TYPE};
use reqwest::redirect;
use tokio::sync::{oneshot, Semaphore};
use webvpn_proto::ErrorCode;

use crate::metrics::{Counter, Metrics};
use crate::plain_dns;
use crate::policy::Refusal;
use crate::system_dns;

/// Where a relay looks its clients' names up, in [`Config::dns`](crate::Config::dns). A client asks with a whole DNS
/// message and gets a whole DNS message back, or `LOOKUP_FAILED` when none came within 5 seconds. The relay holds at
/// most 64 lookups at a time, and 16 for the sessions of one client address, and keeps and logs nothing of a lookup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Dns {
    /// This computer's own resolver, which answers as it answers the computer's other programs: from its hosts file,
    /// its DNS servers and search domains, and the rules the system adds to them. The relay reads a query's one
    /// question and answers an `A` or `AAAA` question with the addresses of that family the system gives, under the
    /// name asked and with a time to live of 0, or `NXDOMAIN` when the system finds no address at all or fails. It
    /// answers any other query with a response code and no record, such as `NOTIMP`. A client then learns every name
    /// the computer resolves and its addresses, private ones included, while the policy still decides what a session
    /// reaches.
    ///
    /// The system cannot be interrupted, so each lookup runs on a thread of its own that keeps the lookup's place until
    /// the system returns, also after the client was answered `LOOKUP_FAILED` at 5 seconds: at most 64 for the relay
    /// and 16 for the sessions of one client address. The pages of a relay on this computer all come from one address,
    /// so 16 names the system is slow to answer hold up every lookup of every page until it does.
    System,
    /// One DNS server, at this address and port. The client's whole DNS message goes to it over UDP, and again over
    /// TCP when its answer is cut short, and its whole answer comes back, so every record type works. The lookup
    /// travels in clear text. On the way the message's id becomes a random one, which the answer must carry with the
    /// question asked, and the client's id is put back. A server that gives no answer is asked again every second, and
    /// the lookup's socket closes when the client is answered `LOOKUP_FAILED` at 5 seconds. Only a standard query is
    /// sent: a message of another kind, such as an UPDATE or a NOTIFY, is answered `NOTIMP`, since the server would
    /// take it from the relay's address.
    Server(SocketAddr),
    /// A DNS over HTTPS endpoint (RFC 8484), such as `https://dns.example/dns-query`. The client's whole DNS message is
    /// posted to it, and its whole answer comes back. An `http://` URL carries each name and its answer in clear text.
    /// A redirect is not followed, since it may lead to such a URL: the lookup then fails. The value is taken as it is
    /// given: one that names no endpoint, an empty one included, fails every lookup with `LOOKUP_FAILED`.
    Https(String),
}

/// Lookups one session may have waiting or in flight. One more is answered `CAPACITY`.
pub(crate) const MAX_LOOKUPS_PER_SESSION: usize = 256;

// each one holds a connection of its own to the endpoint, since reqwest is built here without HTTP/2, a socket of its
// own toward a DNS server, or a thread of its own in this computer's resolver until the system returns
const MAX_LOOKUPS: usize = 64;

// so the names of one visitor that never answer wait on each other and leave the other slots to everyone else
const MAX_VISITOR_LOOKUPS: usize = 16;

// counted from the call, the wait for a slot included, so a lookup that cannot finish is answered, not left waiting:
// the protocol's limit on the relay's answer to a lookup (spec/protocol.md, Limits)
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(5);

/// The longest query the protocol carries (spec/protocol.md, Limits). One question fits in about 270 bytes.
pub(crate) const MAX_QUERY_BYTES: usize = 512;

// the longest DNS message, since its length over TCP is two bytes
const MAX_ANSWER_BYTES: usize = u16::MAX as usize;

const DNS_MESSAGE: &str = "application/dns-message";

// the addresses a computer gives for a name
type Addresses = dyn Fn(&str) -> io::Result<Vec<IpAddr>> + Send + Sync;

/// Where the relay's lookups go.
enum Upstream {
    /// A DNS over HTTPS endpoint (RFC 8484), posted to with `client`.
    Https { client: reqwest::Client, url: String },
    /// One DNS server, asked by `plain_dns::forward`.
    Server(SocketAddr),
    /// This computer's resolver, asked on a thread of its own: the addresses it gives for a name.
    System(Arc<Addresses>),
}

/// The relay's resolver, and the share of it each visitor gets.
pub(crate) struct Resolver {
    upstream: Upstream,
    slots: Arc<Semaphore>,
    visitors: Mutex<HashMap<IpAddr, Weak<Semaphore>>>,
}

impl Resolver {
    /// The resolver `dns` names.
    pub fn new(dns: &Dns) -> Self {
        match dns {
            Dns::System => Self::asking(system_dns::addresses),
            Dns::Server(server) => Self::with(Upstream::Server(*server)),
            Dns::Https(url) => {
                // reqwest takes a proxy from the environment unless told not to, and would follow a redirect also to a
                // plain http address, where anyone on the way reads the names
                let client = reqwest::Client::builder().no_proxy().redirect(redirect::Policy::none()).build();
                let client = client.expect("an HTTP client");
                Self::with(Upstream::Https { client, url: url.clone() })
            }
        }
    }

    // answers from the addresses `addresses` gives for a name: the computer's, or a test's
    fn asking(addresses: impl Fn(&str) -> io::Result<Vec<IpAddr>> + Send + Sync + 'static) -> Self {
        Self::with(Upstream::System(Arc::new(addresses)))
    }

    fn with(upstream: Upstream) -> Self {
        Self { upstream, slots: Arc::new(Semaphore::new(MAX_LOOKUPS)), visitors: Mutex::default() }
    }

    /// The lookups one visitor may have at the resolver at once, shared by every session from its address. It is
    /// kept only while one of those sessions holds it.
    pub fn visitor_slots(&self, ip: IpAddr) -> Arc<Semaphore> {
        let mut visitors = self.visitors.lock().unwrap();
        visitors.retain(|_, slots| slots.strong_count() > 0);
        let visitor = visitor(ip);
        if let Some(slots) = visitors.get(&visitor).and_then(Weak::upgrade) {
            return slots;
        }
        let slots = Arc::new(Semaphore::new(MAX_VISITOR_LOOKUPS));
        visitors.insert(visitor, Arc::downgrade(&slots));
        slots
    }

    /// The resolver's whole answer to `query`, or `None` when it gave none in time. The caller refuses a query over
    /// [`MAX_QUERY_BYTES`] first, with [`check_query`]. No reason is kept, since an error could carry what was asked.
    /// A lookup at a DNS server holds one socket at a time, closed with the lookup at the time limit. A lookup of this
    /// computer's resolver keeps both slots on its thread until the system returns, after the time limit too, so the
    /// slots bound the threads the system holds.
    pub async fn lookup(&self, visitor_slots: &Arc<Semaphore>, query: Vec<u8>) -> Option<Vec<u8>> {
        let answer = async {
            let visitor_slot = visitor_slots.clone().acquire_owned().await.ok()?;
            let slot = self.slots.clone().acquire_owned().await.ok()?;
            let mut answer: Vec<u8> = match &self.upstream {
                Upstream::Https { client, url } => {
                    let mut response = client
                        .post(url)
                        .header(CONTENT_TYPE, DNS_MESSAGE)
                        .header(ACCEPT, DNS_MESSAGE)
                        .body(query)
                        .send()
                        .await
                        .ok()
                        .filter(|response| response.status().is_success())?;
                    // read no further than a DNS message goes, however long the response is
                    let mut message = Vec::new();
                    while let Some(chunk) = response.chunk().await.ok()? {
                        if message.len() + chunk.len() > MAX_ANSWER_BYTES {
                            return None;
                        }
                        message.extend_from_slice(&chunk);
                    }
                    message
                }
                Upstream::Server(server) => plain_dns::forward(*server, &query).await?,
                Upstream::System(addresses) => {
                    let (addresses, (sender, answer)) = (addresses.clone(), oneshot::channel());
                    // a call to the system cannot be stopped: it keeps both slots until it returns, after the time
                    // limit too, so the slots bound the threads. They go back before the answer leaves, and a panic
                    // drops them before the sender, so they are free once either reaches this side.
                    let ask = move || {
                        let slots = (visitor_slot, slot);
                        let answer = system_dns::answer(&query, &*addresses);
                        drop(slots);
                        let _ = sender.send(answer);
                    };
                    thread::Builder::new().name("webvpn-dns".into()).spawn(ask).ok()?;
                    answer.await.ok()?
                }
            };
            // The answer may then wait, its slots free, with every other answer of its session, for a client that does
            // not read. So it keeps its length and not the buffer it was read into: 64 KiB for a DNS server's
            // datagram, up to twice its length for an endpoint's response.
            answer.shrink_to_fit();
            (answer.len() <= MAX_ANSWER_BYTES).then_some(answer)
        };
        tokio::time::timeout(LOOKUP_TIMEOUT, answer).await.ok().flatten()
    }
}

/// `REFUSED`, counted as [`Counter::DnsRefused`], for a query longer than [`MAX_QUERY_BYTES`], which then never
/// reaches the resolver. The refusal names nothing of the query.
pub(crate) fn check_query(query: &[u8], metrics: &Metrics) -> Result<(), Refusal> {
    if query.len() <= MAX_QUERY_BYTES {
        return Ok(());
    }
    metrics.count(Counter::DnsRefused);
    Err(Refusal::new(ErrorCode::REFUSED, "a DNS query holds at most 512 bytes"))
}

// IPv4 as it is, IPv6 as its /64: a client may take any address in its /64, so all of them are one visitor
fn visitor(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => {
            let s = v6.segments();
            IpAddr::V6(Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
        }
    }
}

// a name is walked by its length bytes and never read, and a pointer always ends one
fn past_name(message: &[u8], mut at: usize) -> Option<usize> {
    loop {
        match *message.get(at)? {
            0 => return Some(at + 1),
            0xc0.. => return Some(at + 2),
            length => at += 1 + length as usize,
        }
    }
}

/// The first A record of a DNS answer, past its questions and any CNAME, or `None` when it has none or ends early.
pub(crate) fn first_a_record(message: &[u8]) -> Option<Ipv4Addr> {
    let u16_at = |at: usize| Some(u16::from_be_bytes(message.get(at..at + 2)?.try_into().ok()?));
    let (questions, answers) = (u16_at(4)?, u16_at(6)?);
    let mut at = 12;
    for _ in 0..questions {
        at = past_name(message, at)? + 4;
    }
    for _ in 0..answers {
        at = past_name(message, at)?;
        let (kind, length) = (u16_at(at)?, u16_at(at + 8)? as usize);
        let data = message.get(at + 10..at + 10 + length)?;
        match <[u8; 4]>::try_from(data) {
            Ok(octets) if kind == 1 => return Some(Ipv4Addr::from(octets)),
            _ => at += 10 + length,
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plain_dns::tests::{self as plain, Server};
    use std::collections::HashSet;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Condvar;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    fn query(name: &str) -> Vec<u8> {
        let mut message = vec![0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in name.split('.') {
            message.push(label.len() as u8);
            message.extend_from_slice(label.as_bytes());
        }
        message.extend_from_slice(&[0, 0, 1, 0, 1]);
        message
    }

    fn asked_name(query: &[u8]) -> String {
        let mut labels = Vec::new();
        let mut at = 12;
        while query[at] != 0 {
            let end = at + 1 + query[at] as usize;
            labels.push(String::from_utf8_lossy(&query[at + 1..end]).into_owned());
            at = end;
        }
        labels.join(".")
    }

    fn with_a_record(query: &[u8]) -> Vec<u8> {
        let mut message = query.to_vec();
        message[2..4].copy_from_slice(&[0x81, 0x80]);
        message[7] = 1;
        message.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1]);
        message
    }

    /// A relay's resolver posting to a local one, which answers by the name asked, and the count of lookups that
    /// reached the local one.
    async fn upstream() -> (Resolver, Arc<AtomicUsize>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dns = Resolver::new(&Dns::Https(format!("http://{}/dns-query", listener.local_addr().unwrap())));
        let seen = Arc::new(AtomicUsize::new(0));
        let counter = seen.clone();
        tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                tokio::spawn(answer(stream, counter.clone()));
            }
        });
        (dns, seen)
    }

    async fn answer(mut stream: TcpStream, seen: Arc<AtomicUsize>) -> Option<()> {
        let mut request = Vec::new();
        let head_end = loop {
            let mut chunk = [0; 1024];
            let read = stream.read(&mut chunk).await.ok()?;
            if read == 0 {
                return None;
            }
            request.extend_from_slice(&chunk[..read]);
            if let Some(at) = request.windows(4).position(|w| w == b"\r\n\r\n") {
                break at + 4;
            }
        };
        let head = String::from_utf8(request[..head_end].to_vec()).ok()?.to_ascii_lowercase();
        let length: usize = head.split("\r\n").find_map(|line| line.strip_prefix("content-length: "))?.parse().ok()?;
        let mut query = request.split_off(head_end);
        let mut rest = vec![0; length - query.len()];
        stream.read_exact(&mut rest).await.ok()?;
        query.extend(rest);
        seen.fetch_add(1, Ordering::SeqCst);

        let rfc_8484 = head.starts_with("post /dns-query ")
            && head.contains("\r\ncontent-type: application/dns-message\r\n")
            && head.contains("\r\naccept: application/dns-message\r\n");
        let (status, body) = match asked_name(&query).as_str() {
            _ if head.starts_with("post /elsewhere ") => ("200 OK", with_a_record(&query)),
            _ if !rfc_8484 => ("400 Bad Request", Vec::new()),
            "moved.example" => ("307 Temporary Redirect\r\nlocation: /elsewhere", Vec::new()),
            "endless.example" => {
                let head = format!("HTTP/1.1 200 OK\r\ncontent-type: {DNS_MESSAGE}\r\nconnection: close\r\n\r\n");
                stream.write_all(head.as_bytes()).await.ok()?;
                loop {
                    stream.write_all(&[0; 16 * 1024]).await.ok()?;
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            }
            "public.example" => ("200 OK", with_a_record(&query)),
            "missing.example" => {
                let mut message = query.clone();
                message[2..4].copy_from_slice(&[0x81, 0x83]);
                ("200 OK", message)
            }
            "longest.example" => ("200 OK", vec![0; MAX_ANSWER_BYTES]),
            "oversized.example" => ("200 OK", vec![0; MAX_ANSWER_BYTES + 1]),
            "hangs.example" => std::future::pending().await,
            _ => ("502 Bad Gateway", Vec::new()),
        };
        let head = format!(
            "HTTP/1.1 {status}\r\ncontent-type: {DNS_MESSAGE}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
            body.len()
        );
        stream.write_all(head.as_bytes()).await.ok()?;
        stream.write_all(&body).await.ok()
    }

    fn hang(dns: &Arc<Resolver>, visitor: IpAddr, lookups: usize) {
        let slots = dns.visitor_slots(visitor);
        for _ in 0..lookups {
            let (dns, slots) = (dns.clone(), slots.clone());
            tokio::spawn(async move { dns.lookup(&slots, query("hangs.example")).await });
        }
    }

    // The time is in the message: every lookup ends at LOOKUP_TIMEOUT, so one of these tests on a machine that
    // stops the test program for that long fails here, and the time tells that from a lookup that failed at once.
    async fn until_seen(seen: &AtomicUsize, lookups: usize) {
        let started = std::time::Instant::now();
        for _ in 0..400 {
            if seen.load(Ordering::SeqCst) >= lookups {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("the resolver saw {} lookups, not {lookups}, in {:?}", seen.load(Ordering::SeqCst), started.elapsed());
    }

    #[test]
    fn a_visitor_is_every_session_from_one_address_kept_only_while_one_holds_it() {
        let dns = Resolver::new(&Dns::Https(String::new()));
        let first = dns.visitor_slots(IpAddr::from([198, 51, 100, 60]));
        assert!(Arc::ptr_eq(&first, &dns.visitor_slots(IpAddr::from([198, 51, 100, 60]))));
        assert!(Arc::ptr_eq(&first, &dns.visitor_slots("::ffff:198.51.100.60".parse().unwrap())));
        assert!(!Arc::ptr_eq(&first, &dns.visitor_slots(IpAddr::from([198, 51, 100, 61]))));
        let v6 = dns.visitor_slots("2001:db8:1:2::7".parse().unwrap());
        assert!(Arc::ptr_eq(&v6, &dns.visitor_slots("2001:db8:1:2:ffff::9".parse().unwrap())));
        assert!(!Arc::ptr_eq(&v6, &dns.visitor_slots("2001:db8:1:3::7".parse().unwrap())));

        drop((first, v6));
        let _next = dns.visitor_slots(IpAddr::from([198, 51, 100, 62]));
        let visitors = dns.visitors.lock().unwrap();
        assert_eq!(visitors.keys().collect::<Vec<_>>(), [&IpAddr::from([198, 51, 100, 62])]);
    }

    #[tokio::test]
    async fn the_resolver_s_answer_comes_back_whole() {
        let (dns, _) = upstream().await;
        let answer = dns.lookup(&Arc::new(Semaphore::new(1)), query("public.example")).await;
        assert_eq!(answer, Some(with_a_record(&query("public.example"))));
    }

    #[tokio::test]
    async fn a_name_with_no_records_is_an_answer_not_a_failure() {
        let (dns, _) = upstream().await;
        let answer = dns.lookup(&Arc::new(Semaphore::new(1)), query("missing.example")).await.expect("an answer");
        assert_eq!(answer[3] & 0x0f, 3, "the NXDOMAIN code reaches the client");
    }

    #[tokio::test]
    async fn a_resolver_error_is_no_answer() {
        let (dns, seen) = upstream().await;
        assert_eq!(dns.lookup(&Arc::new(Semaphore::new(1)), query("broken.example")).await, None);
        assert_eq!(seen.load(Ordering::SeqCst), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_resolver_that_never_answers_ends_at_the_limit() {
        let (dns, _) = upstream().await;
        let started = tokio::time::Instant::now();
        assert_eq!(dns.lookup(&Arc::new(Semaphore::new(1)), query("hangs.example")).await, None);
        assert_eq!(started.elapsed(), LOOKUP_TIMEOUT);
    }

    #[tokio::test]
    async fn an_answer_longer_than_a_dns_message_is_no_answer() {
        let (dns, _) = upstream().await;
        let slots = Arc::new(Semaphore::new(1));
        assert_eq!(dns.lookup(&slots, query("longest.example")).await.map(|a| a.len()), Some(MAX_ANSWER_BYTES));
        assert_eq!(dns.lookup(&slots, query("oversized.example")).await, None);
        let computer = Resolver::asking(|_| Ok((0..5000u32).map(|n| IpAddr::from(n.to_be_bytes())).collect()));
        assert_eq!(computer.lookup(&slots, query("many.example")).await, None);
        // one with no end is given up at that length, not at the time limit
        let endless = tokio::time::timeout(LOOKUP_TIMEOUT / 2, dns.lookup(&slots, query("endless.example"))).await;
        assert_eq!(endless, Ok(None));
    }

    #[tokio::test]
    async fn an_endpoint_s_redirect_is_no_answer_and_takes_the_name_nowhere_else() {
        let (dns, seen) = upstream().await;
        assert_eq!(dns.lookup(&Arc::new(Semaphore::new(1)), query("moved.example")).await, None);
        assert_eq!(seen.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn an_answer_from_each_source_keeps_only_its_length_of_memory() {
        let server = Server::start(plain::LOOPBACK, |_, query| vec![plain::answer(query, 1)], None).await;
        let at_server = Resolver::new(&Dns::Server(server.address));
        let (endpoint, _) = upstream().await;
        let computer = Resolver::asking(|_| Ok(vec![IpAddr::from([192, 0, 2, 1])]));
        for (what, dns) in [("server", at_server), ("endpoint", endpoint), ("computer", computer)] {
            let answer = dns.lookup(&Arc::new(Semaphore::new(1)), query("public.example")).await.expect(what);
            assert_eq!(answer.capacity(), answer.len(), "{what}");
        }
    }

    #[test]
    fn a_query_over_512_bytes_is_refused_and_counted() {
        let metrics = Metrics::default();
        assert_eq!(check_query(&[0; MAX_QUERY_BYTES], &metrics), Ok(()));
        let refusal = check_query(&[0; MAX_QUERY_BYTES + 1], &metrics).unwrap_err();
        assert_eq!((refusal.code, metrics.get(Counter::DnsRefused)), (ErrorCode::REFUSED, 1));
    }

    #[tokio::test]
    async fn one_visitor_s_slow_names_leave_the_resolver_to_every_other_visitor() {
        let (dns, seen) = upstream().await;
        let dns = Arc::new(dns);
        hang(&dns, IpAddr::from([198, 51, 100, 1]), 2 * MAX_VISITOR_LOOKUPS);
        until_seen(&seen, MAX_VISITOR_LOOKUPS).await;
        assert_eq!(dns.slots.available_permits(), MAX_LOOKUPS - MAX_VISITOR_LOOKUPS);

        let other = dns.visitor_slots(IpAddr::from([198, 51, 100, 2]));
        let asked = std::time::Instant::now();
        let answer = tokio::time::timeout(Duration::from_secs(1), dns.lookup(&other, query("public.example")))
            .await
            .expect("no wait behind the slow visitor");
        assert!(answer.is_some(), "no answer, {:?} after the lookup began", asked.elapsed());
        assert_eq!(seen.load(Ordering::SeqCst), MAX_VISITOR_LOOKUPS + 1);
    }

    #[tokio::test]
    async fn the_relay_holds_at_most_its_lookups_at_the_resolver() {
        let (dns, seen) = upstream().await;
        let dns = Arc::new(dns);
        for visitor in 0..=(MAX_LOOKUPS / MAX_VISITOR_LOOKUPS) as u8 {
            hang(&dns, IpAddr::from([198, 51, 100, visitor]), MAX_VISITOR_LOOKUPS);
        }
        until_seen(&seen, MAX_LOOKUPS).await;

        let other = dns.visitor_slots(IpAddr::from([203, 0, 113, 1]));
        let waited =
            tokio::time::timeout(Duration::from_millis(200), dns.lookup(&other, query("public.example"))).await;
        assert!(waited.is_err(), "a lookup past the relay's bound waits");
        assert_eq!(seen.load(Ordering::SeqCst), MAX_LOOKUPS);
    }

    /// The sockets that asked `server` something, each lookup's own.
    fn askers(server: &Server) -> usize {
        server.received.lock().unwrap().iter().map(|(from, _)| *from).collect::<HashSet<_>>().len()
    }

    // The time is in the message, as in until_seen.
    async fn until_askers(server: &Server, count: usize) {
        let started = std::time::Instant::now();
        for _ in 0..400 {
            if askers(server) >= count {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("{} lookups asked the server, not {count}, in {:?}", askers(server), started.elapsed());
    }

    #[tokio::test]
    async fn a_dns_server_is_asked_16_lookups_of_one_visitor_at_a_time_and_another_visitor_s_still_reaches_it() {
        let server = Server::start(plain::LOOPBACK, |_, _| Vec::new(), None).await;
        let dns = Arc::new(Resolver::new(&Dns::Server(server.address)));
        hang(&dns, IpAddr::from([198, 51, 100, 1]), 2 * MAX_VISITOR_LOOKUPS);
        until_askers(&server, MAX_VISITOR_LOOKUPS).await;
        assert_eq!(dns.slots.available_permits(), MAX_LOOKUPS - MAX_VISITOR_LOOKUPS);

        hang(&dns, IpAddr::from([198, 51, 100, 2]), 1);
        until_askers(&server, MAX_VISITOR_LOOKUPS + 1).await;
        // time for the first visitor's other lookups to reach the server, were they not waiting for a slot
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(askers(&server), MAX_VISITOR_LOOKUPS + 1);
    }

    /// The test's own computer, whose lookups each wait until the test opens its gate.
    #[derive(Default)]
    struct Gate {
        began: AtomicUsize,
        open: Mutex<bool>,
        opened: Condvar,
    }

    impl Gate {
        fn pass(&self) {
            self.began.fetch_add(1, Ordering::SeqCst);
            let open = self.open.lock().unwrap();
            drop(self.opened.wait_while(open, |open| !*open).unwrap());
        }

        fn open(&self) {
            *self.open.lock().unwrap() = true;
            self.opened.notify_all();
        }
    }

    /// Opens the gate when the test ends, as it fails too, so that no thread waits on it for ever.
    struct Opens(Arc<Gate>);

    impl Drop for Opens {
        fn drop(&mut self) {
            self.0.open();
        }
    }

    /// A resolver of a computer that finds no address for any name, once the gate is open.
    fn gated() -> (Resolver, Arc<Gate>, Opens) {
        let gate = Arc::new(Gate::default());
        let passing = gate.clone();
        let dns = Resolver::asking(move |_| {
            passing.pass();
            Ok(Vec::new())
        });
        (dns, gate.clone(), Opens(gate))
    }

    // A lookup's thread gives its slots back, so this waits for them on the computer's clock: a paused tokio clock
    // would end any timer at once, since a thread of the test's own is no work tokio waits for.
    fn until_free(dns: &Resolver, visitor: &Semaphore) {
        let started = std::time::Instant::now();
        let free = || (dns.slots.available_permits(), visitor.available_permits());
        for _ in 0..5000 {
            if free() == (MAX_LOOKUPS, MAX_VISITOR_LOOKUPS) {
                return;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        panic!("the free slots are {:?} after {:?}", free(), started.elapsed());
    }

    #[tokio::test(start_paused = true)]
    async fn a_system_lookup_past_the_limit_is_answered_then_keeps_its_slots_until_it_returns() {
        let (dns, gate, _opens) = gated();
        let visitor = dns.visitor_slots(IpAddr::from([198, 51, 100, 1]));
        let started = tokio::time::Instant::now();
        assert_eq!(dns.lookup(&visitor, query("slow.example")).await, None);
        assert_eq!(started.elapsed(), LOOKUP_TIMEOUT);
        // the slots went to the thread before the time could run out
        let free = (dns.slots.available_permits(), visitor.available_permits());
        assert_eq!(free, (MAX_LOOKUPS - 1, MAX_VISITOR_LOOKUPS - 1));

        gate.open();
        until_free(&dns, &visitor);
        assert_eq!(gate.began.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn the_system_holds_16_lookups_of_one_visitor_and_64_in_all() {
        let (dns, gate, _opens) = gated();
        let dns = Arc::new(dns);
        hang(&dns, IpAddr::from([198, 51, 100, 1]), 2 * MAX_VISITOR_LOOKUPS);
        until_seen(&gate.began, MAX_VISITOR_LOOKUPS).await;
        assert_eq!(dns.slots.available_permits(), MAX_LOOKUPS - MAX_VISITOR_LOOKUPS);

        for visitor in 2..=(MAX_LOOKUPS / MAX_VISITOR_LOOKUPS) as u8 {
            hang(&dns, IpAddr::from([198, 51, 100, visitor]), MAX_VISITOR_LOOKUPS);
        }
        until_seen(&gate.began, MAX_LOOKUPS).await;
        let other = dns.visitor_slots(IpAddr::from([203, 0, 113, 1]));
        let waited = tokio::time::timeout(Duration::from_millis(200), dns.lookup(&other, query("slow.example"))).await;
        assert!(waited.is_err(), "a lookup past the relay's bound waits");
        assert_eq!(gate.began.load(Ordering::SeqCst), MAX_LOOKUPS);
    }

    #[tokio::test]
    async fn a_system_lookup_that_panics_is_no_answer_and_gives_its_slots_back() {
        let dns = Resolver::asking(|_| panic!("this test's computer fails on purpose"));
        let visitor = dns.visitor_slots(IpAddr::from([198, 51, 100, 1]));
        let started = std::time::Instant::now();
        assert_eq!(dns.lookup(&visitor, query("public.example")).await, None);
        assert!(started.elapsed() < LOOKUP_TIMEOUT, "the panic was seen only after {:?}", started.elapsed());
        let free = (dns.slots.available_permits(), visitor.available_permits());
        assert_eq!(free, (MAX_LOOKUPS, MAX_VISITOR_LOOKUPS));
    }

    /// Every event and span field, as text.
    struct Captured(Arc<Mutex<String>>);

    struct Fields<'a>(&'a mut String);

    impl tracing::field::Visit for Fields<'_> {
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            self.0.push_str(&format!(" {field}={value:?}"));
        }
    }

    impl tracing::Subscriber for Captured {
        fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
            true
        }

        fn new_span(&self, span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            span.record(&mut Fields(&mut self.0.lock().unwrap()));
            tracing::span::Id::from_u64(1)
        }

        fn record(&self, _: &tracing::span::Id, values: &tracing::span::Record<'_>) {
            values.record(&mut Fields(&mut self.0.lock().unwrap()));
        }

        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}

        fn event(&self, event: &tracing::Event<'_>) {
            let mut text = self.0.lock().unwrap();
            text.push_str(event.metadata().target());
            event.record(&mut Fields(&mut text));
            text.push('\n');
        }

        fn enter(&self, _: &tracing::span::Id) {}

        fn exit(&self, _: &tracing::span::Id) {}
    }

    /// What this thread's subscriber captures while the guards live: every event and span field, as text.
    fn capturing() -> (Arc<Mutex<String>>, (tracing::subscriber::DefaultGuard, tracing::Dispatch)) {
        let log = Arc::new(Mutex::new(String::new()));
        let subscriber = tracing::subscriber::set_default(Captured(log.clone()));
        // with one dispatcher alive, tracing settles a callsite for good by the first thread to reach it, which may
        // have none
        let second = tracing::Dispatch::new(Captured(Arc::default()));
        (log, (subscriber, second))
    }

    // tokio::test's single thread runs every task, so this thread's subscriber sees them all
    #[tokio::test]
    async fn no_log_line_carries_a_name_at_any_level() {
        let (dns, _) = upstream().await;
        let (log, _capturing) = capturing();

        let slots = Arc::new(Semaphore::new(1));
        assert!(dns.lookup(&slots, query("public.example")).await.is_some());
        assert_eq!(dns.lookup(&slots, query("secretsite.example")).await, None);

        // control: this subscriber does capture, and the HTTP client under the lookup wrote through it
        tracing::info!("control secretsite");
        let text = log.lock().unwrap().clone();
        assert_eq!(text.matches("secretsite").count(), 1, "{text}");
        assert!(text.contains("hyper"), "{text}");
        assert!(!text.contains("public"), "{text}");
    }

    // A lookup at a DNS server runs on this thread too, inside the test's own future: the UDP send and its answer, then
    // an answer cut short and the refused TCP connection after it. Nothing under it writes to tracing at all, so the
    // control is the test's own line. A line written on another thread would not be seen here.
    #[tokio::test]
    async fn no_log_line_of_a_lookup_at_a_dns_server_carries_a_name_at_any_level() {
        let answering = |_: usize, query: &[u8]| match query[13] {
            b'p' => vec![plain::answer(query, 1)],
            _ => plain::cut(0, query),
        };
        let server = Server::start(plain::LOOPBACK, answering, None).await;
        let dns = Resolver::new(&Dns::Server(server.address));
        let (log, _capturing) = capturing();

        let slots = Arc::new(Semaphore::new(1));
        assert!(dns.lookup(&slots, query("public.example")).await.is_some());
        assert_eq!(dns.lookup(&slots, query("secretsite.example")).await, None);

        tracing::info!("control secretsite");
        let text = log.lock().unwrap().clone();
        assert_eq!(text.matches("secretsite").count(), 1, "{text}");
        assert!(!text.contains("public"), "{text}");
        assert_eq!(server.queries().len(), 2);
    }

    const QUESTION: &[u8] = &[7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0, 0, 1, 0, 1];

    fn answer_with(answers: u8, records: &[&[u8]]) -> Vec<u8> {
        let mut message = vec![0, 1, 0x81, 0x80, 0, 1, 0, answers, 0, 0, 0, 0];
        message.extend_from_slice(QUESTION);
        for record in records {
            message.extend_from_slice(record);
        }
        message
    }

    #[test]
    fn the_first_a_record_is_read_past_the_question_and_a_cname() {
        let cname = [0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 4, 1, b'x', 0xc0, 12];
        let first = [0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 198, 51, 100, 7];
        let second = [0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 198, 51, 100, 8];
        let answer = answer_with(3, &[&cname, &first, &second]);
        assert_eq!(first_a_record(&answer), Some(Ipv4Addr::new(198, 51, 100, 7)));

        // a name spelled out in the record, where a server may compress it or not
        let spelled = [&QUESTION[..13], &[0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 203, 0, 113, 9]].concat();
        assert_eq!(first_a_record(&answer_with(1, &[&spelled])), Some(Ipv4Addr::new(203, 0, 113, 9)));
    }

    #[test]
    fn an_answer_with_no_a_record_has_no_address() {
        let aaaa = [&[0xc0, 12, 0, 28, 0, 1, 0, 0, 0, 60, 0, 16][..], &[0x20; 16]].concat();
        assert_eq!(first_a_record(&answer_with(1, &[&aaaa])), None);
        assert_eq!(first_a_record(&answer_with(0, &[])), None);
    }

    #[test]
    fn an_answer_that_ends_early_has_no_address() {
        let record = [0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 198, 51, 100, 7];
        let answer = answer_with(1, &[&record]);
        assert!(first_a_record(&answer).is_some());
        for length in 0..answer.len() {
            assert_eq!(first_a_record(&answer[..length]), None, "cut at {length}");
        }
    }
}
