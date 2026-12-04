//! Lookups this computer's own resolver answers. It gives addresses and nothing else, so the relay reads a query's
//! one question, asks it for the name's addresses and builds the answer. The name is read only to ask the computer,
//! and nothing of it is kept or logged.

use std::io;
use std::net::{IpAddr, ToSocketAddrs};

const NOERROR: u8 = 0;
const FORMERR: u8 = 1;
const NXDOMAIN: u8 = 3;
const NOTIMP: u8 = 4;
const REFUSED: u8 = 5;

const A: u16 = 1;
const AAAA: u16 = 28;
const IN: u16 = 1;

/// The addresses this computer's resolver gives for `name`, asked as its other programs ask: getaddrinfo through std,
/// for every family at once, so one call serves an `A` and an `AAAA` question.
pub(crate) fn addresses(name: &str) -> io::Result<Vec<IpAddr>> {
    Ok((name, 0).to_socket_addrs()?.map(|found| found.ip()).collect())
}

/// The whole answer to `query`. The name of its one `A` or `AAAA` question goes to `addresses` as dotted text without
/// the root's dot, so that the computer applies its search domains as for its other programs. No other query reaches
/// `addresses`.
pub(crate) fn answer(query: &[u8], addresses: impl FnOnce(&str) -> io::Result<Vec<IpAddr>>) -> Vec<u8> {
    let flags = query.get(2).copied().unwrap_or(0);
    if query.len() < 12 || flags & 0x80 != 0 {
        return reply(query, FORMERR, None, &[]);
    }
    if flags & 0x78 != 0 {
        return not_implemented(query);
    }
    let Some(end) = question_end(query) else { return reply(query, FORMERR, None, &[]) };
    let question = &query[12..end];
    let u16_at = |at: usize| u16::from_be_bytes([question[at], question[at + 1]]);
    let (kind, class) = (u16_at(question.len() - 4), u16_at(question.len() - 2));
    if class != IN || (kind != A && kind != AAAA) {
        return reply(query, NOTIMP, Some(question), &[]);
    }
    let Some(name) = name(question) else { return reply(query, REFUSED, Some(question), &[]) };
    let Ok(found) = addresses(&name) else { return reply(query, NXDOMAIN, Some(question), &[]) };
    let mut records = Vec::new();
    for address in found.into_iter().map(|address| address.to_canonical()) {
        if address.is_ipv4() == (kind == A) && !records.contains(&address) {
            records.push(address);
        }
    }
    reply(query, NOERROR, Some(question), &records)
}

/// `NOTIMP` for `query`, a message of a kind the relay does not pass on, such as an UPDATE or a NOTIFY: its id, kind
/// and RD behind QR and RA, and no question or record.
pub(crate) fn not_implemented(query: &[u8]) -> Vec<u8> {
    reply(query, NOTIMP, None, &[])
}

// where the one question ends: the header counts one, its name is labels under 64 bytes each, so no pointer, and 255
// bytes in all, and its type and class follow; what comes after it, an OPT record included, is left unread
fn question_end(query: &[u8]) -> Option<usize> {
    if query.get(4..6)? != [0, 1] {
        return None;
    }
    let mut at = 12;
    loop {
        let length = *query.get(at)?;
        at += 1 + length as usize;
        if length >= 0x40 || at - 12 > 255 {
            return None;
        }
        if length == 0 {
            break;
        }
    }
    (at + 4 <= query.len()).then_some(at + 4)
}

// the name as dotted text, when it is not the root and each byte is a letter, a digit, '-' or '_', so that the system
// reads nothing in it but a name
fn name(question: &[u8]) -> Option<String> {
    let mut labels = Vec::new();
    let mut at = 0;
    loop {
        let length = *question.get(at)? as usize;
        if length == 0 {
            break;
        }
        let label = question.get(at + 1..at + 1 + length)?;
        if !label.iter().all(|&byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_') {
            return None;
        }
        labels.push(std::str::from_utf8(label).ok()?);
        at += 1 + length;
    }
    (!labels.is_empty()).then(|| labels.join("."))
}

// the query's id, opcode and RD behind QR and RA, then `rcode`, the question when there is one, and for each address a
// record of the question's type that names it by a pointer and lives 0 seconds, since the system tells no time
fn reply(query: &[u8], rcode: u8, question: Option<&[u8]>, records: &[IpAddr]) -> Vec<u8> {
    let id = query.get(..2).unwrap_or(&[0, 0]);
    let flags = query.get(2).map_or(0, |flags| flags & 0x79);
    let mut message = [id, &[0x80 | flags, 0x80 | rcode, 0, u8::from(question.is_some())]].concat();
    // past 4095 records the message is longer than a DNS message, and the relay drops it, so the count is exact
    message.extend_from_slice(&(records.len() as u16).to_be_bytes());
    message.extend_from_slice(&[0, 0, 0, 0]);
    message.extend_from_slice(question.unwrap_or_default());
    for record in records {
        let (kind, data) = match record {
            IpAddr::V4(v4) => (A, v4.octets().to_vec()),
            IpAddr::V6(v6) => (AAAA, v6.octets().to_vec()),
        };
        message.extend_from_slice(&[0xc0, 12]);
        message.extend_from_slice(&kind.to_be_bytes());
        message.extend_from_slice(&IN.to_be_bytes());
        message.extend_from_slice(&[0, 0, 0, 0, 0, data.len() as u8]);
        message.extend_from_slice(&data);
    }
    message
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::*;

    const RD: u8 = 0x01;
    const TXT: u16 = 16;
    const CH: u16 = 3;

    /// A question of `labels`, of `kind` in `class`.
    fn labelled(labels: &[&[u8]], kind: u16, class: u16) -> Vec<u8> {
        let mut question = Vec::new();
        for label in labels {
            question.push(label.len() as u8);
            question.extend_from_slice(label);
        }
        question.push(0);
        question.extend_from_slice(&kind.to_be_bytes());
        question.extend_from_slice(&class.to_be_bytes());
        question
    }

    /// A question of `name`, split on its dots, of `kind` in class `IN`.
    fn question(name: &str, kind: u16) -> Vec<u8> {
        labelled(&name.split('.').map(str::as_bytes).collect::<Vec<_>>(), kind, IN)
    }

    /// A query with `id`, the first flags byte `flags` (QR, the opcode and RD), and `question` as its one question.
    fn query(id: u16, flags: u8, question: &[u8]) -> Vec<u8> {
        [&id.to_be_bytes()[..], &[flags, 0, 0, 1, 0, 0, 0, 0, 0, 0], question].concat()
    }

    /// A reply's header.
    fn header(id: u16, flags: u8, rcode: u8, questions: u8, answers: u8) -> Vec<u8> {
        [&id.to_be_bytes()[..], &[0x80 | flags, 0x80 | rcode, 0, questions, 0, answers, 0, 0, 0, 0]].concat()
    }

    fn a(octets: [u8; 4]) -> Vec<u8> {
        [&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4][..], &octets].concat()
    }

    fn aaaa(address: Ipv6Addr) -> Vec<u8> {
        [&[0xc0, 12, 0, 28, 0, 1, 0, 0, 0, 0, 0, 16][..], &address.octets()].concat()
    }

    /// The addresses in the records of a reply to `question`.
    fn records(reply: &[u8], question: &[u8]) -> Vec<IpAddr> {
        assert_eq!(&reply[12..12 + question.len()], question);
        let mut found = Vec::new();
        let mut at = 12 + question.len();
        for _ in 0..u16::from_be_bytes([reply[6], reply[7]]) {
            let length = reply[at + 11] as usize;
            let data = &reply[at + 12..at + 12 + length];
            found.push(match <[u8; 4]>::try_from(data) {
                Ok(v4) => IpAddr::from(v4),
                Err(_) => IpAddr::from(<[u8; 16]>::try_from(data).unwrap()),
            });
            at += 12 + length;
        }
        assert_eq!(at, reply.len());
        found
    }

    fn never(_: &str) -> io::Result<Vec<IpAddr>> {
        panic!("the system was asked")
    }

    /// What a test's computer gives: both families, an IPv4 address in its IPv6 form, and a repeat.
    fn found(_: &str) -> io::Result<Vec<IpAddr>> {
        let found = ["2001:db8::1", "192.0.2.2", "192.0.2.1", "::ffff:192.0.2.3", "192.0.2.2"];
        Ok(found.map(|address| address.parse().unwrap()).to_vec())
    }

    /// A label of `length` letters.
    fn label(length: u8) -> Vec<u8> {
        [vec![length], vec![b'a'; length.into()]].concat()
    }

    #[test]
    fn an_a_question_is_answered_with_the_system_s_ipv4_addresses_in_its_order() {
        let asked = question("PuBlic.Example", A);
        // the query's AA and TC bits are set too, and the reply leaves them out
        let reply = answer(&query(0x1234, RD | 0x06, &asked), found);
        let records = [a([192, 0, 2, 2]), a([192, 0, 2, 1]), a([192, 0, 2, 3])].concat();
        assert_eq!(reply, [header(0x1234, RD, NOERROR, 1, 3), asked, records].concat());
        assert_eq!(crate::dns::first_a_record(&reply), Some(Ipv4Addr::new(192, 0, 2, 2)));
    }

    #[test]
    fn an_aaaa_question_is_answered_with_the_ipv6_addresses_alone() {
        let asked = question("public.example", AAAA);
        let reply = answer(&query(7, RD, &asked), found);
        let record = aaaa("2001:db8::1".parse().unwrap());
        assert_eq!(reply, [header(7, RD, NOERROR, 1, 1), asked, record].concat());
        assert_eq!(crate::dns::first_a_record(&reply), None);
    }

    #[test]
    fn a_name_the_system_does_not_find_is_nxdomain_and_one_without_the_family_is_nodata() {
        let asked = question("missing.example", A);
        let reply = answer(&query(1, RD, &asked), |_| Err(io::Error::other("x")));
        assert_eq!(reply, [header(1, RD, NXDOMAIN, 1, 0), asked.clone()].concat());

        let reply = answer(&query(1, RD, &asked), |_| Ok(vec!["2001:db8::1".parse().unwrap()]));
        assert_eq!(reply, [header(1, RD, NOERROR, 1, 0), asked].concat());
    }

    #[test]
    fn another_type_class_or_opcode_is_notimp_and_never_asks() {
        // TXT example.com, with id 0 and RD
        let txt = [
            &[0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7][..],
            b"example",
            &[3],
            b"com",
            &[0, 0, 16, 0, 1],
        ]
        .concat();
        let notimp = [&[0, 0, 0x81, 0x84][..], &txt[4..]].concat();
        assert_eq!(answer(&txt, never), notimp);

        // SRV, HTTPS, PTR, MX and ANY, then A in class CH
        let mut questions = [33, 65, 12, 15, 255].map(|kind| question("example.com", kind)).to_vec();
        questions.extend([question("example.com", TXT), labelled(&[b"example", b"com"], A, CH)]);
        for asked in questions {
            let reply = answer(&query(9, RD, &asked), never);
            assert_eq!(reply, [header(9, RD, NOTIMP, 1, 0), asked].concat());
        }

        // every opcode but 0, one bit of it at a time, with the opcode copied
        for opcode in [1, 2, 4, 8] {
            let flags = (opcode << 3) | RD;
            let reply = answer(&query(9, flags, &question("example.com", A)), never);
            assert_eq!(reply, header(9, flags, NOTIMP, 0, 0));
        }
    }

    #[test]
    fn a_message_that_is_not_one_readable_question_is_formerr() {
        // the id when there is one, and the opcode and RD behind QR
        let formerr = |message: &[u8]| {
            let id = message.get(..2).map_or(0, |id| u16::from_be_bytes([id[0], id[1]]));
            header(id, message.get(2).map_or(0, |flags| flags & 0x79), FORMERR, 0, 0)
        };

        // 11 bytes with id 12 34 and RD
        let short = [0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0];
        assert_eq!(answer(&short, never), [0x12, 0x34, 0x81, 0x81, 0, 0, 0, 0, 0, 0, 0, 0]);

        let asked = question("example.com", A);
        let one = query(5, RD, &asked);
        let with_count = |count: u8| [&one[..5], &[count], &one[6..]].concat();
        let name = |name: &[u8]| [&one[..12], name, &[0, 1, 0, 1]].concat();
        let longest = [label(63), label(63), label(63), label(61), vec![0]].concat();
        let too_long = [label(63), label(63), label(63), label(62), vec![0]].concat();
        let cases = [
            ("empty", Vec::new()),
            ("1 byte", vec![0x12]),
            ("11 bytes", short.to_vec()),
            ("QR set", query(5, 0x80 | RD, &asked)),
            ("no question", with_count(0)),
            ("two questions", [with_count(2), asked.clone()].concat()),
            ("a pointer", name(&[0xc0, 12])),
            ("a label of type 0x40", name(&[0x40, b'x', 0])),
            ("a label of type 0x80", name(&[0x80, b'x', 0])),
            ("a label past the end", [&one[..12], &[10, b'a', b'b']].concat()),
            ("a name of 256 bytes", name(&too_long)),
            ("no type or class", [&one[..12], &asked[..asked.len() - 2]].concat()),
        ];
        for (label, message) in cases {
            assert_eq!(answer(&message, never), formerr(&message), "{label}");
        }

        // a name of 255 bytes is a name
        let reply = answer(&name(&longest), |_| Ok(Vec::new()));
        assert_eq!(reply[3], 0x80 | NOERROR);
    }

    #[test]
    fn a_query_with_an_opt_record_is_answered_without_one() {
        let asked = question("public.example", A);
        let mut asking = query(3, RD, &asked);
        asking[11] = 1;
        // the root's name, OPT, 4096 bytes, no extended code or flags, no data
        asking.extend_from_slice(&[0, 0, 41, 0x10, 0, 0, 0, 0, 0, 0, 0]);
        let reply = answer(&asking, |_| Ok(vec![IpAddr::from([192, 0, 2, 1])]));
        assert_eq!(reply, [header(3, RD, NOERROR, 1, 1), asked, a([192, 0, 2, 1])].concat());
    }

    #[test]
    fn a_name_the_system_cannot_be_asked_is_refused() {
        let labels: [&[u8]; 7] = [b"a.b", b"a\0b", b"a b", b"a%b", b"a:b", b"a\\b", b"a\x80b"];
        let mut questions = labels.map(|label| labelled(&[label, b"example"], A, IN)).to_vec();
        questions.push(labelled(&[], A, IN));
        for asked in questions {
            let reply = answer(&query(4, RD, &asked), never);
            assert_eq!(reply, [header(4, RD, REFUSED, 1, 0), asked.clone()].concat(), "{asked:?}");
        }
    }

    #[test]
    fn the_name_goes_to_the_system_as_written_without_a_final_dot() {
        for name in ["Printer.Corp-1.example", "_dmarc.example"] {
            let mut asked = String::new();
            answer(&query(1, RD, &question(name, A)), |given| {
                asked = given.to_owned();
                Ok(Vec::new())
            });
            assert_eq!(asked, name);
        }
    }

    #[test]
    fn an_address_written_as_a_name_is_answered_without_the_system() {
        let asked = question("192.0.2.1", A);
        let reply = answer(&query(1, RD, &asked), addresses);
        assert_eq!(reply, [header(1, RD, NOERROR, 1, 1), asked, a([192, 0, 2, 1])].concat());

        let asked = question("192.0.2.1", AAAA);
        let reply = answer(&query(1, RD, &asked), addresses);
        assert_eq!(reply, [header(1, RD, NOERROR, 1, 0), asked].concat());
    }

    // the one test that asks this computer: localhost is in its hosts file or its resolver, never on the network
    #[test]
    fn localhost_is_answered_with_a_loopback_address() {
        let asked = question("localhost", A);
        let reply = answer(&query(1, RD, &asked), addresses);
        assert_eq!(reply[..12], header(1, RD, NOERROR, 1, reply[7]));
        let found = records(&reply, &asked);
        assert!(found.contains(&IpAddr::from([127, 0, 0, 1])), "{found:?}");
        assert!(found.iter().all(IpAddr::is_loopback), "{found:?}");

        let asked = question("localhost", AAAA);
        let reply = answer(&query(1, RD, &asked), addresses);
        assert_eq!(reply[3], 0x80 | NOERROR);
        let found = records(&reply, &asked);
        assert!(found.iter().all(|address| *address == IpAddr::from(Ipv6Addr::LOCALHOST)), "{found:?}");
    }
}
