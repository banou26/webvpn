---
title: How it works
description: The session to a relay, the streams that carry each socket, the real sockets on the relay, and what each side sees.
---

## The session

A client opens one session to a relay and carries every socket over it.

The session is **WebTransport**, which is HTTP/3 over QUIC, or a **WebSocket** over TLS where WebTransport is missing or does not open. [`webvpnd`](/docs/running-a-relay/#ports) takes WebTransport on UDP port 4433 and the WebSocket on TCP port 8443 by default. `@webvpn/client` takes the WebSocket when:

- the browser has no WebTransport, or the page gave no WebTransport URL, or
- the WebTransport session fails to open, or is not ready within 4 seconds by default.

Both carry the same protocol. When a session ends, every socket on it closes.

### Where the client runs

`@webvpn/client` runs in the page or the worker that calls `connect`, and the session it opens belongs to that page or worker. Two pages that each call `connect` hold two sessions. Nothing is shared between them, and no session outlives its page.

## The protocol

**Setup.** The relay opens the session's first stream, the control stream, and writes its hello: the protocol's version, the optional parts it offers, and the name of its implementation for a person. The optional parts are listening ports, name lookups, credentials, IP tunnels and a speed the relay keeps to, and the hello says whether the relay requires a credential. The client answers with its own hello. A side whose peer's version does not suit it closes the session with `VERSION_MISMATCH`. A relay that turns a client away writes a `Bye` instead of its hello. Every later version keeps the start of this setup, as [what every version keeps](/docs/protocol/#what-every-version-keeps) says, so a client never takes a relay that serves none of its versions for a broken one.

**Control frames.** Everything else on the control stream is a frame: a one-byte type, a length, then big-endian fields. The client asks to:

- open a TCP connection to an address, or to a name in a single round trip,
- close or reset a connection,
- open or close a listening port,
- bind, connect, disconnect or close a UDP socket,
- set a socket option, such as `TCP_NODELAY`, keepalive or a buffer size,
- look a name up,
- open or close an IP tunnel, which carries whole IP packets,
- send no faster than a number it names, over the whole session or over some of its sockets,
- present a credential, or give it up.

The relay answers each request under the request's id, with the socket it opened or with an error code and a message, and announces each connection that arrives on a listening port. It numbers sockets in the order they open, and never reuses a number within a session. A frame of a type one side does not know is skipped by its length, or refused under its id, so the protocol can grow.

**Credentials.** A credential is bytes whose meaning the relay's operator defines. The client may present one at any time, and again later, for example a renewed one. A refused credential leaves the session as it was. A relay that requires a credential refuses socket requests, tunnel requests and lookups with `AUTH_REQUIRED` until the client has presented one, and closes a session that presents none it accepts in time. `webvpnd` takes the credentials listed in [`WEBVPN_CREDENTIALS`](/docs/running-a-relay/#credentials).

**Draining and closing.** A relay that is about to stop sends `Draining` once. The session keeps its sockets, and the client opens new sockets on a new session. Before the relay closes a session on its own, it sends a `Bye` on the control stream, with a close code and a reason for a person, such as `RESTARTING` once it stops. The client reads the code from the `Bye`. The relay then closes with the same: over WebTransport with the session's own close code and reason, and over the WebSocket with close code 4000 plus the code.

[The protocol](/docs/protocol/) lists every frame, code and limit.

**Data streams.** Each socket's bytes travel on a stream of its own, so one busy socket does not hold up the others:

- **A TCP connection** gets a bidirectional stream, opened by the relay. It starts with the socket's 4-byte number, then carries the connection's bytes both ways, unchanged.
- **A UDP socket** gets a bidirectional stream too, opened by the relay once the socket is bound. It starts with the socket's number, then carries one frame per datagram, with the datagram's length and the peer's address. Datagrams that wait in the socket together are written to the stream together, still one frame per datagram, in the order they came. When a socket receives about 4,000 datagrams a second or more, the relay also pauses between its reads, and reads the socket about once a millisecond. This costs each datagram up to about two milliseconds, about one under a steady stream, and saves most of the relay's work for each one. An exchange of one datagram at a time, where the next one is sent once the last one was answered, comes that fast only while the relay does not pause. A pause then brings one datagram, and the relay stops pausing for a while, 4 ms the first time and up to 256 ms, so such an exchange pays one pause now and then. An exchange that keeps about five datagrams or more in flight, on a path whose round trip is far under a millisecond, as beside the relay, is still held back: each pause brings all of them, which is a busy rate, so it moves one such group a pause. When that stream cannot be opened, the socket's datagrams use WebTransport datagrams and a one-way stream instead.
- **An IP tunnel** gets a bidirectional stream too, opened by the relay. The relay's side starts with the tunnel's number, then each side carries one whole IP packet at a time, behind its 2-byte length. Packets that wait for the client together are written together, up to 16 KiB at once, still one frame per packet, in order. When a tunnel receives about 4,000 packets a second or more for the client, the relay also pauses between its reads of the tunnel's queue, as it does for a UDP socket, and ends a pause early when a burst fills half the 64 KiB queue or brings 64 packets. From that rate on every packet of the tunnel, whatever its flow, waits about half a millisecond at the median and at most about two.

UDP rides streams rather than WebTransport datagrams because Chromium paces datagrams, and both ends queue them in small buffers that drop on a burst, which a protocol such as uTP reads as congestion.

**Over WebTransport, the relay sends as fast as the path to the client carries,** unless the client asked for less. Each round trip it measures how much arrived and how long that took, and it keeps on its way what the path holds and a quarter more. So a session's downloads fill the line, but not the queue of the client's router: what a page asks for beside them waits behind about a quarter of a round trip. Where many sessions share a line, its queue does fill, as with any other downloads. A line that loses packets whatever is sent, as a radio link does, keeps its speed.

**Over the WebSocket,** the same streams are frames on the one connection: a one-byte kind, a 4-byte stream id, then the payload. Stream 0 is the control stream, and goes ahead of bulk data. The relay announces each new stream with an `OPEN` frame, and the client grants each stream credit for the bytes it can take, so a slow reader on one stream does not stall the rest. The other way, a TCP socket's `OPEN` gives the client a window, and the relay credits each frame once it has taken the frame's bytes off the stream, so an upload faster than the peer waits for it, as on a direct connection, instead of being reset. After a peer's reset, the relay drops and credits at most 4 MiB more, then credits nothing, as [Open a TCP connection](/docs/using/#open-a-tcp-connection) says. Of an upload, the client holds sent and not yet credited at most twice what the way to the relay carries in flight, or that and 128 KiB when that is more, so the send buffer of its connection does not keep the whole window ahead of the session's other frames. It reads what the way carries from the shortest time a credit took in the session, so an upload whose credits wait behind a download that fills the way back carries less than the way could. A UDP socket there gets a one-way stream from the relay, and the client sends its datagrams in `DATAGRAM` frames.

## The relay opens the real connections

For each socket the relay opens a real operating system socket, from its own address:

- **A TCP connection** is dialed by the relay. Given a name, the relay looks it up and dials its first IPv4 address, in the same round trip.
- **A UDP socket** is bound on the relay, and its datagrams leave from the relay's address.
- **A listening port** is a port on the relay's address. Each connection to it is announced on the control stream and carried on a new stream.
- **A name** is looked up by the relay. The client sends a whole DNS query. The relay sends it to the resolver its operator set, a DNS over HTTPS endpoint or one DNS server, and passes the whole answer back, or, set to its computer's own resolver, asks that resolver for the name's addresses and builds the answer. A relay with no resolver set looks no name up.
- **An IP tunnel** is routed by the relay. It forwards the client's packets as a router does, under the same rules as a socket's destination, and sends back only what answers them, or a datagram or a new TCP connection to a public port it gave the tunnel.

The relay's policy decides which addresses a session may reach and which ports it may bind, and may pace and count its bytes. Whatever the policy says, the relay keeps a session's sockets off the port one of its carriers serves on, in that carrier's protocol, and off a port another of its sockets of the same protocol holds at an overlapping address, as [Listen on a port](/docs/using/#listen-on-a-port) says. The default rules of `webvpnd` reach public addresses only, bind ports from 1024 up, and neither pace nor count: see [what the default rules allow](/docs/running-a-relay/#what-the-default-rules-allow).

## Who sees what

| Who | What they see |
| --- | --- |
| The person's network | An encrypted connection to the relay: its name, its address and how much data passes. Not where the sockets go or what they carry. |
| The relay | The person's IP address, each socket's destination address and port, and how much data passes. It carries the bytes as the app sent them: what the app's protocol encrypts, such as HTTPS, it cannot read. |
| The DNS resolver | The names looked up, asked by the relay's address. |
| The network between the relay and its resolver | With a DNS server or an `http://` endpoint, the names looked up and their answers, in clear text. The computer's own resolver asks its servers as the computer's settings say, often in clear text too. |
| The other end | A connection from the relay's address, never the person's. |
