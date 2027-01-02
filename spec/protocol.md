# WebVPN protocol, version 0.1

WebVPN gives a client real TCP and UDP sockets through a relay. The client asks for a socket on a control stream, the
relay opens the operating system socket, and the socket's bytes travel on a stream of their own. A relay may also
carry whole IP packets, for a client that brings its own network stack.

Version 0 is not stable: the wire may change between minor versions, except for what the section
[What every version keeps](#what-every-version-keeps) names, and peers need the same minor. Every integer is
big-endian. A boolean is one byte, 0 for false and any other value for true.

## Session

A session is one WebTransport session, or one WebSocket connection carrying the [mux](#websocket-mux). The relay
opens every stream. The first bidirectional stream it opens is the control stream. Over WebTransport, a relay stops,
both ways, a bidirectional stream its client opens, since the relay opens every bidirectional stream.

1. The relay writes `Hello`. A relay that turns the session away writes `Bye` instead, as its only frame.
2. The client reads it. If the version does not suit it, it closes the session with `VERSION_MISMATCH`.
3. The client writes `Hello` as its first frame. A relay that the version does not suit closes with
   `VERSION_MISMATCH`.
4. Requests and replies follow, in any order and interleaved.

Either side may close the session at any time. Closing it closes every socket it holds.

## What every version keeps

Version 0 is not stable, but every later version keeps what this section names, so that a client never takes a relay
of another version for a broken one. It holds for every session over WebTransport or the WebSocket mux, except one
whose client asks for a WebTransport protocol or a WebSocket subprotocol that a later version defines: that version
opens such a session in its own way.

A relay:

- Opens the session whatever version its client speaks. It may turn a client away before the session opens, as when
  too many sessions are setting up, but never because of its version.
- Over WebTransport, opens the control stream as its first bidirectional stream, and no other bidirectional stream
  before it has read the client's `Hello`. Over the mux, the control stream is stream 0, and its bytes travel in
  binary messages `[u8 1][u32 0][bytes]`.
- Writes its first frame on the control stream at once, without waiting for the client. The frame is one of:
  - `Hello`: type `0x00`, a `u32` length of 10 to 131072, and a body that starts with `WVPN`, `u8 major` and
    `u8 minor`. It offers the version it names, and whatever else a later version lets a `Hello` offer.
  - `Bye`: type `0x21`, a `u32` length of 4 to 131072, and a body that starts with `u32 code`, a session close code.
- After its `Hello`, writes nothing on the control stream before it has read the client's `Hello`, except such a
  `Bye`, and does not close the session before the client has answered or closed, except after such a `Bye` or when
  its setup time runs out.
- After such a `Bye`, over WebTransport, neither resets the control stream nor closes the session before the client
  has closed it or stopped the control stream, or a second has passed since it began to send the `Bye`; over the mux,
  closes the WebSocket with close code 4000 plus the `Bye`'s code.
- Offers in its `Hello` only versions it serves.

A client:

- Ends the session with the code of a `Bye` that is the relay's first frame, also a code it does not know, and never
  fails on the reason's encoding.
- Closes the session with `VERSION_MISMATCH`, and writes nothing on the control stream, after a `Hello` that offers
  no version it speaks.
- Writes its own `Hello` only in a version the relay's `Hello` offered.

The session close codes keep their numbers and meanings; a later version may add codes under 1000, so that 4000 plus
a code stays a code a WebSocket may close with.

Everything else may change: the addresses, paths and ports a relay serves; what happens before a session opens,
other than a refusal for the version; the meaning of the 4 bytes after `minor` (today's `features`) and the `Hello`
body after them; the `Bye` reason; other carriers; and everything after the client's `Hello`.

## Control frames

```
[u8 type][u32 length][body: length bytes]
```

- A frame holds at most the body bytes [Limits](#limits) gives for its direction. A longer one ends the session with
  `PROTOCOL_ERROR`.
- A receiver ignores bytes that follow the fields it knows, so a later version may append fields.
- Every request body starts with `id u32`, chosen by the client and unique among its unanswered requests. Every reply
  starts with the id it answers. A relay answers a request type it does not know with `Error` and `UNSUPPORTED`.
- After the relay's `Hello`, a client skips a relay frame whose type it does not know.

### Addresses

| Name | Layout |
| --- | --- |
| `Address` | `u8 family`, then `0`: 4 address bytes and `u16 port`, or `1`: 16 address bytes and `u16 port` |
| `OptionalAddress` | an `Address`, or `u8 family` = `2` and nothing after it |

### Hello

Type `0x00` in both directions.

| Field | Type | Meaning |
| --- | --- | --- |
| `magic` | 4 bytes | `WVPN` |
| `major`, `minor` | `u8`, `u8` | the version, `0`, `1` |
| `features` | `u32` | a set of bits. A client sends 0 or echoes `SOCKET_END` if offered. |
| `agent` | the rest, UTF-8, at most 255 bytes | names the implementation for a person; nothing branches on it |

A receiver reads the version first, then at most 255 bytes of `agent`, and never fails on its encoding.

Feature bits a relay sets:

| Bit | Name | The relay takes |
| --- | --- | --- |
| 0 | `LISTEN` | `TcpListen`, `TcpUnlisten` |
| 1 | `DNS` | `DnsQuery`, `TcpConnectName` |
| 2 | `AUTH` | `Auth`, `AuthClear` |
| 3 | `AUTH_REQUIRED` | no socket, tunnel or `DnsQuery` request until an `Auth` succeeded; it answers `AUTH_REQUIRED` before that |
| 4 | `IP` | `IpOpen`, `IpClose` |
| 5 | `PACE` | `Pace` |
| 6 | `SOCKET_END` | The client can read closed TCP and UDP streams to the end and receive `PeerReset`. |
| 7 | `TCP_STOP` | `TcpStop` when both hellos set `SOCKET_END`. |
| 8 | `TCP_WINDOW` | `TcpWindow` |

A client sends a request only when the relay set its bit. Unknown bits are ignored.

### Requests, client to relay

| Type | Name | Body after `id u32` | Answered by |
| --- | --- | --- | --- |
| `0x01` | `Auth` | `credential`, the rest | `Ok` |
| `0x02` | `AuthClear` | nothing | `Ok` |
| `0x03` | `Pace` | `group u32`, `bytes_per_second u32`, `sockets`, the rest: the `u32` id of each | `Ok` |
| `0x10` | `TcpConnect` | `remote Address` | `Socket` |
| `0x11` | `TcpConnectName` | `port u16`, `query`, the rest: a whole DNS message asking for A records | `Socket` |
| `0x12` | `TcpClose` | `socket u32`, then `bytes u64` or nothing | `Ok` |
| `0x13` | `TcpReset` | `socket u32` | `Ok` |
| `0x14` | `TcpSetOption` | `socket u32`, `TcpOption` | `Ok` |
| `0x15` | `TcpStop` | `socket u32` | `Ok` |
| `0x16` | `TcpWindow` | `socket u32`, then `bytes u32` or nothing | `Ok` |
| `0x20` | `TcpListen` | `local Address` | `Socket` |
| `0x21` | `TcpUnlisten` | `socket u32` | `Ok` |
| `0x30` | `UdpBind` | `local Address` | `Socket` |
| `0x31` | `UdpClose` | `socket u32` | `Ok` |
| `0x32` | `UdpConnect` | `socket u32`, `remote Address` | `Ok` |
| `0x33` | `UdpDisconnect` | `socket u32` | `Ok` |
| `0x34` | `UdpSetOption` | `socket u32`, `UdpOption` | `Ok` |
| `0x40` | `DnsQuery` | `query`, the rest: a whole DNS message | `DnsAnswer` |
| `0x50` | `IpOpen` | nothing | `IpTunnel` |
| `0x51` | `IpClose` | `socket u32` | `Ok` |

Any request may be answered by `Error` instead.

### Replies and notices, relay to client

| Type | Name | Body |
| --- | --- | --- |
| `0x01` | `Ok` | `id u32` |
| `0x02` | `Error` | `id u32`, `code u16`, `message`, the rest, UTF-8, for a person |
| `0x03` | `Socket` | `id u32`, `socket u32`, `local Address`, `remote OptionalAddress` |
| `0x04` | `DnsAnswer` | `id u32`, `answer`, the rest: the resolver's whole DNS message |
| `0x05` | `IpTunnel` | `id u32`, `socket u32`, `mtu u16`, `ipv4`: 4 address bytes, `ipv6`: 16 address bytes, `public ipv4`: 4 address bytes, `public ipv6`: 16 address bytes, `first port u16`, `ports u16` |
| `0x10` | `Accepted` | `listener u32`, `socket u32`, `local Address`, `remote Address` |
| `0x11` | `AcceptRefused` | `listener u32`, `code u16`, `remote Address` |
| `0x12` | `Closed` | `socket u32`, `code u16` |
| `0x13` | `PeerReset` | `socket u32`, `bytes u32` |
| `0x20` | `Draining` | nothing |
| `0x21` | `Bye` | `code u32`, a session close code, then `reason`, the rest, UTF-8, for a person |

### Error codes

| Code | Name | Meaning |
| --- | --- | --- |
| 1 | `UNSUPPORTED` | the relay does not know the request, the option, or has the feature off |
| 2 | `REFUSED` | the relay's policy refuses this target, port or option |
| 3 | `CAPACITY` | a limit is reached; the same request may pass later |
| 4 | `BUSY` | the socket has too many requests waiting; nothing was applied |
| 5 | `AUTH_REQUIRED` | the relay takes this only after an `Auth`; in `Closed`, the session gave its identity up |
| 6 | `AUTH_FAILED` | the credential was not accepted; the session is as it was |
| 7 | `UNKNOWN_SOCKET` | no open socket has this id |
| 8 | `NO_STREAM` | the relay could not open the socket's stream in time; the session has no room for more streams, and a new session has |
| 16 | `CONNECTION_REFUSED` | the peer refused the connection |
| 17 | `TIMED_OUT` | the peer did not answer in time |
| 18 | `HOST_UNREACHABLE` | no route to the host |
| 19 | `NETWORK_UNREACHABLE` | no route to the network |
| 20 | `CONNECTION_RESET` | the peer reset the connection |
| 21 | `ADDRESS_IN_USE` | the local address is taken |
| 22 | `ADDRESS_NOT_AVAILABLE` | the relay cannot bind the local address |
| 23 | `NAME_NOT_FOUND` | the name has no address |
| 24 | `LOOKUP_FAILED` | the resolver did not answer, or could not look the name up; a later try may pass |
| 65535 | `OTHER` | the message says what happened |

A client keeps a code it does not know and treats it as `OTHER`.

## Authentication

A credential is opaque to the protocol: the relay's operator defines its bytes and what it grants. A client may send
`Auth` at any time and again later, for example with a renewed credential. `Ok` means the session now carries that
identity. `Error` leaves the session exactly as it was. `AuthClear` returns the session to no identity.

A relay may then close what the session could not open without its identity: a listener, a UDP socket or a tunnel.
It tells each one with `Closed` and `AUTH_REQUIRED`, after the `Ok` that answers `AuthClear`.

A relay that requires a credential may close a session with `PROTOCOL_ERROR` when it accepted none within the session's
setup time.

A credential, like every request body, fits one client frame: it holds at most 4092 bytes, the frame's 4096 less the
`id`.

## Sockets

The relay names each socket with a `u32` id. Ids rise through a session and are never used twice, and TCP sockets,
listeners, UDP sockets and [IP tunnels](#ip-tunnels) share them. A relay that runs out of ids refuses new sockets with `CAPACITY`.
A client ignores `Closed` for a socket id it does not hold: a socket that fails as it opens may be told so.

A socket counts toward the relay's limits until the answer to the request that closes it, or until `Closed`, so a
client at a limit may open its next socket once it read either. A TCP socket closed with `TcpClose` still counts
until the peer has the last bytes of the upload, for which it may keep the relay waiting for 5 seconds in all, and for
one more where it still sends, or sent what the client did not read. A client that must open its next socket at once
sends `TcpReset`.

A relay may reset a socket's stream when it holds more of its clients' upload unread than it allows, and close the
session with `HELD_UPLOAD` when the session keeps more room for unread upload than its share while the relay is short
of it.

For every TCP socket the relay opens one bidirectional stream whose first four bytes are the socket id. The stream and
the reply that names the socket may arrive in either order, so a client holds a stream whose socket it does not know
yet. The same holds for a UDP socket's stream and its `Socket` reply. A relay may reset a stream it opened before its
socket id is complete; a client discards such a stream.

### TCP

- `TcpConnect` connects to an address. `TcpConnectName` connects to the first A record the relay's resolver answers
  for the query, in one round trip.
- After the id, the stream carries the connection's bytes in both directions.
- The client finishing its side of the stream is a half close toward the peer. The peer's half close finishes the
  relay's side.
- The client resetting its side of the stream is a half close too: the peer reads a clean end, and what the reset
  dropped never reaches it. A client resets the connection with `TcpReset`.
- Over WebTransport, stopping the relay's side of the stream leaves the upload open. The relay still forwards what
  the client sends until the client finishes, the connection ends or the client closes the socket.
- When the relay offers `TCP_STOP` and both hellos set `SOCKET_END`, the client can send `TcpStop` to stop
  just the download. The relay stops forwarding the peer's bytes and finishes its side of the stream. The client
  reads and discards bytes already in flight through the end of the stream. Its upload stays open and the socket
  still counts toward limits. A peer reset or socket close can still end the connection.
- `Ok` means the relay accepted the stop. The end of the stream may arrive before or after it. Stops for a
  finished download or a socket already gone also get `Ok`. A socket of another kind gets `UNKNOWN_SOCKET`.
  Without `SOCKET_END` in both hellos the relay answers `UNSUPPORTED`.
- `TcpWindow` names the byte the relay writes the socket's stream up to, so that a client can leave a download unread
  without filling the window its other streams share. `bytes` counts the bytes after the socket id, modulo
  4294967296, as `PeerReset` counts them. The relay waits at that byte until the client names another. It compares
  `bytes` with what it wrote: a number less than 2147483648 past that is ahead, and any other stops the stream where
  it is. Bytes already in flight still arrive, as may up to 65536 that the relay had begun to send.
- Without `bytes` the relay writes on with no such byte, which is how every socket starts. The speed a `Pace` set stays.
- The peer's end, or its reset, reaches the client as soon as the relay wrote all that came ahead of it. A `TcpStop`, a
  `TcpClose` and a `TcpReset` do not wait for another byte.
- `Ok` answers a `TcpWindow` also for a socket already gone. A socket of another kind gets `UNKNOWN_SOCKET`. A client
  over the mux needs no `TcpWindow`, since its `CREDIT` holds each stream back there.
- A peer that resets the connection makes the relay reset its side of the stream with code 1. With `SOCKET_END` in both
  hellos the relay may also send `PeerReset` after `Socket` or `Accepted` on the control stream. Its `bytes` counts
  the bytes the relay wrote to the socket's stream after the id, modulo 4294967296. The relay gives the client time
  to read the notice and the last bytes before resetting the stream, unless the client closes the socket first.
  The notice may arrive before the stream, after its reset or never. A client ignores it for a socket it no longer holds.
- A client that gets `PeerReset` and has received all those bytes may stop reading the stream and report the reset
  after the last byte. A browser may then free the stream sooner. If the count could be a whole multiple of
  4294967296 bytes ahead, keep reading until the stream resets.
- `TcpClose` ends the socket in order. `TcpReset` ends it with a reset toward the peer and drops what was not sent.
  Both are answered `Ok`. For a socket that is closed already, or gone, they do nothing.
- After a `TcpClose` the relay passes on what the client had sent, and keeps the connection until the peer's system
  has acknowledged it: ended sooner, a connection whose peer still sends loses the end of the upload. The peer may keep
  the relay waiting for 5 seconds in all. It is reset when the relay still has bytes to write then. When all are
  written, the relay's system goes on with them alone. A peer that sends again meanwhile is reset and loses the rest,
  and so may be one that sent what the client did not read.
- The relay also passes on what still comes behind the `TcpClose`, until nothing came for one second, or for less before
  the first of it where the round trip is short. Then the peer reads a clean end.
- In `bytes` a client can say how many bytes it wrote on its side of the stream before the `TcpClose`. There is no id on
  that side. Then that wait begins only once so many came, however late they do. Should some never come, the relay
  resets the peer, which would else take a cut upload for a whole one: when the client resets the stream, or when it
  sends nothing on any stream for 12 to 24 seconds. An upload that the client finishes is whole, whatever `bytes` says.
- The relay may read a reset of the stream ahead of the `TcpClose`, and the peer then reads a clean end. So a client whose
  peer has to hear of a cut upload resets the stream only once it has the `Ok`.
- No feature bit tells whether a relay reads `bytes`: one that does not ignores them.
- The reply to `TcpClose` confirms the request. A client that needs confirmation of delivery waits for the
  peer's acknowledgement before sending `TcpStop` or `TcpClose`. A peer that keeps sending as the socket
  closes can lose what its system took and its application has not read yet.
- On a client close or reset, the relay ends its side of the stream with a reset of code 0 over WebTransport, or
  with `FIN` over the mux. With `SOCKET_END` in both hellos the relay may finish the WebTransport stream in order
  instead. The client reads the stream to its end as soon as it asks to close. The reply and the end may arrive in
  either order. A `TcpReset` still resets the TCP connection to the peer.
- When the session ends, the relay closes its connections in order, also those it still delivers to after a
  `TcpClose`: a peer may read a clean end, though what the relay had not delivered by then never reaches it.

| `TcpOption` tag | Name | Value |
| --- | --- | --- |
| 0 | `NoDelay` | boolean |
| 1 | `Ttl` | `u32` |
| 2 | `KeepAlive` | boolean, then `u32` seconds idle before the first probe, 0 for the system's default |
| 3 | `SendBufferSize` | `u32` bytes |
| 4 | `RecvBufferSize` | `u32` bytes |

### TCP listeners

`TcpListen` binds as a BSD socket does: port 0 takes a free port, any other port is bound exactly or refused. A port is
refused with `ADDRESS_IN_USE` where a carrier of the relay serves on it in that protocol, at any address, and where
another socket of the relay holds it at an address that overlaps the one asked for: `::` overlaps every address of both
families, `0.0.0.0` every IPv4 address and `::`, and two other addresses overlap when they are one address, an
IPv4-mapped one read as its IPv4 address. A relay that carries IP tunnels refuses with `ADDRESS_IN_USE` the ports it
keeps for them too. `Socket` carries the bound address and no remote address. For each connection the listener accepts,
the relay sends `Accepted` and opens that socket's stream. A connection the relay had to turn away is told with
`AcceptRefused`. A listener the relay has to end on its own is told with `Closed`, and is gone from then on.

### UDP

`UdpBind` binds as `TcpListen` does. `UdpConnect` fixes the peer, `UdpDisconnect` clears it, and both are answered
`Ok`. `UdpClose` ends the socket. A socket the relay has to end on its own is told with `Closed`.

A relay may deliver to a UDP socket only the datagrams that answer it: those from an address and port the socket sent
a datagram to. Such a relay keeps each address and port for a time it chooses, no less than two minutes after the
last datagram the socket sent there, may forget the ones sent to longest ago when the socket sent to many, and drops
the other datagrams and says nothing. A relay that begins to deliver only answers to a socket that took every datagram
before may count only the datagrams the socket sends from then on. A client cannot count on a UDP socket to hear first
from a peer it has not sent to, and one that needs a quiet peer heard sends to it more often than every two minutes.

A datagram travels as a `UdpPacket`:

| Field | Type | Meaning |
| --- | --- | --- |
| `socket` | `u32` | the socket it belongs to |
| `remote` | `OptionalAddress` | toward the relay: where to send it, none on a connected socket. Toward the client: where it came from |
| `length` | `u32` | at most 65536 |
| `data` | `length` bytes | the payload |

A stream that carries datagrams starts with the socket id and then repeats `[u32 length][UdpPacket]`.

| `UdpOption` tag | Name | Value |
| --- | --- | --- |
| 0 | `Broadcast` | boolean |
| 1 | `Ttl` | `u32` |
| 2 | `MulticastTtlV4` | `u32` |
| 3 | `MulticastLoopV4` | boolean |
| 4 | `MulticastLoopV6` | boolean |
| 5, 6 | `AddMembershipV4`, `DropMembershipV4` | 4 group bytes, 4 interface bytes, `0.0.0.0` for any |
| 7, 8 | `AddMembershipV6`, `DropMembershipV6` | 16 group bytes, `u32` interface index, 0 for the default |
| 9 | `SendBufferSize` | `u32` bytes |
| 10 | `RecvBufferSize` | `u32` bytes |

### UDP carriers over WebTransport

1. After `Socket`, the relay opens one bidirectional stream for the socket. Datagrams toward the client travel on the
   relay's side, datagrams toward the relay on the client's side, each side starting with the socket id.
2. If the relay cannot open that stream, it sends each datagram as one WebTransport datagram holding one
   `UdpPacket`. It gives the stream up within 5 seconds, and sooner when the session has no room for one more stream.
3. Until its stream arrives the client sends WebTransport datagrams. If no stream arrived after 8 seconds, the client
   may open one unidirectional stream and write the socket id and its framed packets there. The relay reads one such
   stream for each UDP socket of the session, and stops any other stream a client opens: one whose first four bytes
   are not the id of a UDP socket the session holds, one more for a socket it already reads one for, and one whose id
   is not complete within 5 seconds.
4. With `SOCKET_END` in both hellos, the client reads the relay's stream to the end even after `UdpClose`.
   The relay may finish that stream in order or reset it with code 0. If the client stops the relay's stream,
   the relay may end the UDP socket and send `Closed`.

A reliable stream under UDP is deliberate: a browser paces and drops WebTransport datagrams, which a protocol on top
reads as loss on the path.

## Pace

`Pace` says how much the relay may send the client from then on, in bytes a second. 0 is no limit, which is what a
session and a group start with. A relay that sets the bit answers `Ok` and goes by the number from then on, also for
what waits under an earlier one. Without the bit there is nothing to ask for: the relay sends as fast as its own policy
lets it.

- `group` 0 is the whole session: what the relay sends over its TCP sockets, UDP sockets and [IP tunnels](#ip-tunnels),
  those that open later included. It takes no `sockets`, and a relay ignores the ones it is given.
- Any other `group` is a number the client picks. The sockets and tunnels that `sockets` lists join it, also while they
  carry bytes, and leave the group they were in, where a piece that already waits for its turn still goes at that
  group's number. A request that lists none changes the number of those in the group.
- What a session holds in a group is sent within both numbers, the group's and the session's.
- A group is the number its sockets share and nothing more. It ends with the last of them, and a request for a group
  that has no socket, and lists none the session holds, changes nothing. So a session has at most as many groups as it
  has sockets, and there is no other limit on them.
- A relay passes over a socket the session does not hold, since a socket may close while the request is on its way. A
  listener is held to nothing by itself, and a socket it accepts is in no group until the client lists it.
- A TCP socket's bytes count, a datagram's payload and a whole IP packet, without what the carrier adds. Replies,
  notices and `DnsAnswer` are not held. What the client sends is for the client to hold back.
- Those under one number take turns. A turn should carry several small datagrams or writes of one socket, or a few busy
  downloads would hold each of them for a round of its own.

What the relay gave the carrier before the request still arrives, as may what it had read from a peer by then, and a
socket's own stream may be ahead of the request that lists it. A relay may let through at once what a group or a session
left unused over the last tenth of a second. One frame lists 1021 sockets at most. A client with more sends several,
each with the number.

## IP tunnels

A relay that sets `IP` also carries whole IP packets, for a client that brings its own network stack, such as a
virtual machine. A tunnel is one more thing a session holds beside its sockets, and it is named by a socket id.

`IpOpen` asks for a tunnel. `IpTunnel` answers with its id, the largest packet it carries (`mtu`, at least 1280) and
the addresses the relay gives the client's end: an IPv4 address, an IPv6 address, or both. A family the relay gives
no address of is all zero bytes. `IpClose` ends the tunnel and is answered `Ok`, also for a tunnel that is already
gone. The relay first forwards the packets the client sent ahead of it, reading the tunnel's stream until the client
finishes its side, for at most 100 milliseconds and two round trips, 1 second at most. A client finishes its side right
after `IpClose`, so that the answer does not wait. A tunnel the relay has to end on its own is told with `Closed`.

The relay opens one bidirectional stream for the tunnel, as for a TCP socket: the relay's side starts with the id,
the client's side does not. Then each side repeats:

```
[u16 length][packet: length bytes]
```

A packet is one whole IPv4 or IPv6 packet, with no link header in front of it. A tunnel has two ends and nothing
between them: there is no gateway address to learn, and a client whose stack wants one makes one up.

The stream lasts as long as the tunnel, and has no half close. A client that finishes or resets its side ends the
tunnel, which the relay tells with `Closed`. The relay ends its side only once the tunnel ended, and after `IpClose`
ends it as after `TcpClose`: over WebTransport with a reset of code 0, over the mux with `FIN`.

- **From the client.** The relay forwards a packet as a router does. It drops, and says nothing about, a packet that
  is not IPv4 or IPv6, whose header is cut short, whose own length is not `length`, that is longer than `mtu`, whose
  source is not an address the relay gave this tunnel, that is an ICMP error that does not quote a packet sent to that
  address, that carries an IPv4 source route or an IPv6 type 0 routing header, that is an IPv4 TCP or UDP packet from
  a public port of the relay's host that the relay knows of, its own or another relay's, and that is not one of this
  tunnel's, on a tunnel with public ports, or whose destination the relay's rules refuse. A relay applies its egress
  rules to a packet's destination exactly as to a socket's, with one difference: it decides itself about a packet to
  one of its own addresses. Such a packet never reaches the listeners and UDP sockets other sessions bound on the
  relay. It reaches another tunnel's public port, or answers a flow that reached one of this tunnel's public ports from
  that address, only on a relay that lets it, as below, and is dropped otherwise.
- **Toward the client.** The relay sends only what answers the tunnel: a packet of a flow the client sent on before
  (the same protocol, the same peer address and, where the packet holds them, the same ports or echo identifier),
  and an ICMP error about a packet the tunnel sent. Whatever else arrives for the tunnel's addresses is dropped, so
  nothing reaches a tunnel unasked, and nothing that answers an earlier holder of its address. The one exception is
  a packet to one of the tunnel's public ports that begins a flow, as below.
- **Public ports.** A relay may give a tunnel public ports, so that the client's own stack can listen. `IpTunnel` then
  names the relay's public address, as others dial it (`public ipv4`, `public ipv6`, all zero bytes for a family it has
  none of), and `ports` ports from `first port` on. A UDP datagram, or a TCP segment that opens a connection (a SYN
  without ACK), that anyone sends to that address on one of those ports reaches the tunnel's own address on the same
  port, and begins a flow as a packet from the client does. Another TCP segment to such a port that belongs to no flow
  of the tunnel is dropped, so that a tunnel takes in none of the connections an earlier holder of its address had open.
  Whether the relay's own clients reach them is the relay's choice. A relay that keeps them out answers their
  `TcpConnect` or `UdpConnect` there `REFUSED`, and drops their datagrams and their tunnels' packets there. A relay that
  lets some through sends them from its public address, so that the tunnel never learns another client's tunnel address.
  The relay this project ships, on a host set up for it, lets a client's `TcpConnect` and another tunnel's TCP and UDP
  packets reach them at its public IPv4 address, from that address: a tunnel's packet from one of its own public ports
  keeps that port while no other connection of the host holds it toward the same peer, and one from any other port comes
  from a port of 61000 to 65535. It answers `UdpConnect` there `REFUSED`, and drops a client's datagram there. The ports
  are the tunnel's for as long as it lives. A relay's public ports are all under 49152, so a client that sends TCP and
  UDP only from its own public ports and from 49152 to 65535 is never dropped for its source port. A tunnel with `ports`
  0 has none and is reached only by answers.
- **Flows.** A relay bounds the flows one tunnel holds, and forgets a flow that stays silent: after no less than two
  minutes, and for an open TCP connection after no less than two hours. A program that needs a quiet flow kept
  sends on it more often than that. A new flow that finds the bound reached pushes out first the flows only their
  peers sent on or that the tunnel only refused, then the ones silent longest, an open TCP connection last.
- **Loss.** A tunnel is a link that may drop. Each side holds a bounded queue for the stream and drops the newest
  packet once the queue is full, so neither side waits on the other and what flows through a tunnel paces itself, as
  on any link. Nothing is sent again and nothing is reordered.
- **Addresses.** They are the relay's to choose, and may be private ones that it translates where its packets leave.
  They last as long as the tunnel does.

A reliable stream under IP is deliberate, for the reason it is under UDP, and because a WebTransport datagram holds
less than the 1280 bytes an IPv6 link has to carry.

## Names

`DnsQuery` carries a whole DNS message. The relay hands it to its resolver and returns the resolver's whole message
in `DnsAnswer`, so a name with no records is an answer and not an error. A relay applies its egress rules to the
address a name resolves to exactly as to an address the client gave.

A relay's resolver may answer only some kinds of question, such as `A` and `AAAA` alone. It answers another kind with
a whole DNS message that holds a response code, such as `NOTIMP`, and no record.

A query, in `DnsQuery` or in `TcpConnectName`, holds at most 512 bytes. The relay answers a longer one `REFUSED`, and
does not send it to its resolver.

## Draining

A relay that is about to stop sends `Draining` once. The session keeps its sockets until they end or the relay
closes it with `RESTARTING`. The client opens new sockets on a new session.

## Closing a session

| Code | Name | Meaning |
| --- | --- | --- |
| 0 | `NORMAL` | the side that closed was done |
| 1 | `PROTOCOL_ERROR` | a frame could not be read, setup did not finish in time, or no credential was accepted where one is required |
| 2 | `VERSION_MISMATCH` | the peer's version does not suit |
| 3 | `SESSION_LIMIT` | the relay holds as many sessions as it allows for this client or in all |
| 4 | `RESTARTING` | the relay is stopping; another session may be opened at once |
| 5 | `LOST` | never sent: what a client reports when its carrier ended with neither a `Bye` nor a code |
| 6 | `HELD_UPLOAD` | the session kept more room for its client's unread upload than its share of what the relay allows, while the relay was short of it; another session may be opened at once |

Before the relay closes a session on its own, it sends `Bye` on the control stream, whenever the stream can carry
it. `Bye` holds the code and the reason the relay closes with, and is the last frame on the control stream. A relay
that closes a session before its `Hello` opens the control stream for the `Bye` alone.

A client that read a `Bye` closes the session at once. Over WebTransport the relay waits for that close, or for the
client to stop the control stream, at most a second, before its own: a browser may drop a stream it already received
when the connection's close comes right behind it.

A client that read a `Bye` takes the code and the reason from it: it keeps a code it does not know, and never fails
on the reason's encoding. It takes the carrier's own only when no `Bye` came:
WebTransport carries a code and a reason in its session close, and a WebSocket closes with close code 4000 plus the
code. A browser shows a page no code of a QUIC connection close, and not always that of a session close which one
follows at once. That is why the `Bye` exists.

## WebSocket mux

For a client without WebTransport, one WebSocket carries the same streams. Every message is binary:

```
[u8 kind][u32 stream][payload]
```

| Kind | Name | Sent by | Payload |
| --- | --- | --- | --- |
| 0 | `OPEN` | relay | `u8` stream type: 0 a TCP socket's stream, 1 a UDP socket's stream toward the client, 2 an IP tunnel's stream; on a stream both ways, optionally a `u32` after it: the client's window toward the relay |
| 1 | `DATA` | both | bytes of the stream |
| 2 | `FIN` | both | nothing; this side of the stream is finished |
| 3 | `RESET` | both | nothing, or a `u32` code as a stream reset carries it |
| 4 | `DATAGRAM` | client | one `UdpPacket` |
| 5 | `CREDIT` | both | `u32`: how much more the other side may send on this stream |

- Stream 0 is the control stream. It is never opened, never credited, and its frames go ahead of other streams'.
- Every other stream starts with a window of 1048576 bytes toward the client. The relay sends no `DATA` byte past the
  window, and each `CREDIT` from the client adds to it. A client credits the bytes it has taken off a stream, so a
  slow reader on one stream holds back that stream only.
- A relay may give the client a window toward the relay in a stream's `OPEN`, of at least 512 bytes. A `DATA` frame
  that carries bytes counts against it as their number, or as 512 when it carries fewer; one that carries none counts
  nothing and is not credited. The client sends a `DATA` frame only when its count fits in what is left of the window,
  and the window then drops by that count. The relay credits what a frame counted once it has taken the frame's bytes
  off the stream, so a slow peer holds back that stream only.
- A relay that stops reading a stream whose `OPEN` gave a window, and whose client has not finished it, sends a
  `CREDIT` of 4294967295. That value adds nothing: it ends the window, and the client sends on that stream without one
  from then on. The relay drops what follows and credits that stream no more.
- On a stream whose `OPEN` gives no window, the client has no window toward the relay and ignores a `CREDIT`. An
  `OPEN` whose payload ends inside the window's four bytes gives none. A relay may reset a stream whose client sent
  past its window, or, on a stream without one, sent more than the relay holds for it.
- A client reads the fields of `OPEN` it knows and ignores the bytes after them. A `CREDIT` whose payload is not four
  bytes is ignored.
- Every other stream starts as its WebTransport twin does, with the socket id.
- A client's `RESET` ends both sides of the stream.
- A UDP socket has one stream toward the client, and its datagrams toward the relay travel as `DATAGRAM` frames. A
  `DATAGRAM` frame's stream is 0.
- An IP tunnel's stream carries packets both ways, and has no half close: the client's `FIN` ends the tunnel.
- A receiver ignores a message shorter than five bytes, a kind it does not know, and a frame other than `OPEN` for a
  stream it does not hold: frames cross a stream's end in both directions.
- A message toward the relay holds at most 262149 bytes: 262144 of a stream and the five bytes before them. The relay
  closes the connection on a longer one. A client should send 16 KiB of a stream or less in one message, so that its
  streams take turns.
- A relay may end the session of a client from which no whole message came for 90 seconds, not even an answer to the
  WebSocket pings the relay sent meanwhile: its network is gone, or it stands still.

## Limits

| What | Limit |
| --- | --- |
| A frame's body toward the relay | 4096 bytes |
| A frame's body toward the client | 131072 bytes |
| A WebSocket message toward the relay | 262149 bytes |
| A DNS query | 512 bytes |
| A UDP payload | 65536 bytes |
| An IP packet | the tunnel's `mtu` |
| The relay's answer to `TcpConnect` or `TcpConnectName` | within 10 seconds |
| The relay's answer to `DnsQuery` | within 5 seconds |

A client waits a little longer than each answer's limit before it gives up, so it reads the relay's own answer, such as
`TIMED_OUT` or `LOOKUP_FAILED`.
