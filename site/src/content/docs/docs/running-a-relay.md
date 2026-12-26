---
title: Running a relay
description: Host a WebVPN relay with webvpnd, installed with cargo or built with its Dockerfile, with its ports, its certificate, its settings and its endpoints.
---

`webvpnd` is the WebVPN relay as a program. It runs one relay on WebTransport and on a WebSocket, under the default rules, and takes every setting from an environment variable. It runs on Linux and macOS. On Windows, [embed the relay](/docs/embedding/#on-windows) in a program of your own.

## Start it

With cargo:

```sh
cargo install --locked webvpnd
webvpnd
```

`--locked` takes the versions of the libraries that the release was tested with.

With no setting, the relay listens on every IPv4 address, serves a self-signed certificate and is open to every client. It writes its logs to stdout, and `RUST_LOG` sets their level, `info` by default.

With the `Dockerfile` at the root of a checkout of [the source](https://github.com/banou26/webvpn):

```sh
docker build -t webvpnd .
docker run --rm -p 4433:4433/udp -p 8443:8443/tcp -e WEBVPN_OWN_ADDRESSES=203.0.113.7 webvpnd
```

The image takes the same settings, with `docker run -e`. Set `WEBVPN_OWN_ADDRESSES` there to the host's public addresses, IPv4 and IPv6: inside the container the relay can't tell them. It exposes the two carrier ports, and runs `webvpnd` as a user with no rights, 65534. That user must be able to read a mounted private key, and takes a port under 1024 only as [Ports](#ports) says: `docker run --user` names another user. The HTTP listener binds `127.0.0.1` by default, so to reach it from outside the container, set `WEBVPN_HTTP_ADDRESS=0.0.0.0` and publish its port:

```sh
docker run --rm -p 4433:4433/udp -p 8443:8443/tcp -p 127.0.0.1:8080:8080/tcp -e WEBVPN_HTTP_ADDRESS=0.0.0.0 webvpnd
```

`docker stop` sends SIGTERM, which [stops the relay](#stopping).

## Ports

| Port | Setting | What it serves |
| --- | --- | --- |
| UDP `4433` | `WEBVPN_WEBTRANSPORT_PORT` | WebTransport, HTTP/3 over QUIC. |
| TCP `8443` | `WEBVPN_WEBSOCKET_PORT` | The WebSocket over TLS, and [`GET /load`](#the-load-probe). |
| TCP `8080`, on `127.0.0.1` | `WEBVPN_HTTP_PORT` | Plain HTTP: [`/health`, `/ready`, `/metrics` and `/cert-hash`](#health-readiness-and-metrics). |

Both carriers bind `WEBVPN_ADDRESS`, `0.0.0.0` by default. While they serve, the relay refuses a client's UDP socket on the WebTransport port and its listener on the WebSocket port, at any address: with `ADDRESS_IN_USE`, or with `REFUSED` when the port is under `WEBVPN_MIN_BIND_PORT`. A port set to `0` is left to the system. The log names each port the relay takes, as in `WebTransport listening on udp/4433`. A relay that runs with no capability takes a port under 1024, such as 443, only when the system's lowest unprivileged port, `net.ipv4.ip_unprivileged_port_start`, is at or under that port.

A WebTransport or HTTP port that cannot be taken stops the program at start. A WebSocket port that cannot be taken is logged as an error, and the relay serves on WebTransport alone.

The relay asks the system for a receive buffer of 8 MiB on its WebTransport socket, where the packets of every client wait until it reads them. Linux gives a program no more than `net.core.rmem_max`, about 208 KiB on many hosts, and a client whose own network stack rides an IP tunnel sends in bursts that such a buffer loses. Where the relay carries IP tunnels, raise it: `sysctl -w net.core.rmem_max=8388608`. On Linux, what waits unsent on a connection to the WebSocket port is bounded near 128 KiB and, from 4.18, the connection starts with a receive buffer for a window of 2 MiB. Neither needs a setting: `net.core.rmem_max` does not limit the buffer, and that window is smaller only where the last value of `net.ipv4.tcp_rmem` is under 4 MiB, of which it is then half. On a kernel without the upstream commit 21b29e74ffe5 (it is in 6.18 and was taken into some stable series), the window also stays at most 4 MiB for the connection's life.

## The certificate

Both carriers serve the same certificate.

**A certificate of your own:** set `WEBVPN_CERT` to the path of a PEM certificate chain and `WEBVPN_KEY` to the path of its private key. A certificate that cannot be read stops the program at start. The relay reads the two files again every 60 seconds and serves a renewed certificate to every session that opens after it, so a renewal needs no restart and closes no session. A read that fails keeps the certificate in use, and the log says so.

**The self-signed certificate,** for development: with neither variable set, the relay makes one at start, and the log says so. It names `localhost`, `127.0.0.1`, `::1`, and `WEBVPN_ADDRESS` when that is an address other than `0.0.0.0`, `::` or loopback. It is valid for 14 days. Each start makes a new one, with a new hash, and so does a relay that runs on, every 7 days.

A browser takes the self-signed certificate only by its hash, which it does for a certificate valid for 14 days at most. `/cert-hash` on the HTTP listener answers the SHA-256 of the certificate in use, as a JSON array of 32 numbers that any origin may read:

```sh
curl http://127.0.0.1:8080/cert-hash
```

A page asks for it before each session, since it changes with the certificate, and passes that array to `new WebTransport()` in the `serverCertificateHashes` option, as `{ algorithm: 'sha-256', value: new Uint8Array(hash) }`.

**The key exchange** has no setting. A browser that offers X25519MLKEM768, as Chrome, Firefox and Safari 26 do, gets it on both carriers, so what is recorded of a session today does not open to a quantum computer later. Any other client gets X25519 or P-256. With OpenSSL 3.5 or newer, this prints the group the WebSocket port gave:

```sh
openssl s_client -connect relay.example.com:8443 -groups X25519MLKEM768 </dev/null 2>/dev/null | grep 'TLS1.3 group'
```

## Settings

Every setting is optional. A boolean is `true` or `false`, and a list is comma separated. A value that does not parse stops the program at start, with a message that names the variable and never repeats its value.

### Addresses and ports

| Setting | Default | What it does |
| --- | --- | --- |
| `WEBVPN_ADDRESS` | `0.0.0.0` | The address both carriers bind. |
| `WEBVPN_WEBTRANSPORT_PORT` | `4433` | The UDP port of WebTransport. |
| `WEBVPN_WEBSOCKET_PORT` | `8443` | The TCP port of the WebSocket and of `/load`. |
| `WEBVPN_HTTP_ADDRESS` | `127.0.0.1` | The address of the plain HTTP listener. |
| `WEBVPN_HTTP_PORT` | `8080` | The port of the plain HTTP listener. |
| `WEBVPN_OWN_ADDRESSES` | the public IPv4 address the host sends from, and `WEBVPN_ADDRESS` when that is public, or none with `WEBVPN_ALLOW_PRIVATE_TARGETS` | A list of the relay's own public addresses. See [own addresses](#own-addresses). |
| `WEBVPN_WATCH_OWN_IPV6` | `true`, or `false` with `WEBVPN_ALLOW_PRIVATE_TARGETS` | Reads the relay's own global IPv6 addresses from the system at start and every second after, and treats each as an own address. Linux and macOS only. |

### Certificate

| Setting | Default | What it does |
| --- | --- | --- |
| `WEBVPN_CERT` | none | The path of a PEM certificate chain. |
| `WEBVPN_KEY` | none | The path of its private key. |

Set both or neither. With neither, the relay serves a [self-signed certificate](#the-certificate).

### What clients may do

| Setting | Default | What it does |
| --- | --- | --- |
| `WEBVPN_LISTEN` | `true` | Lets clients listen for inbound TCP connections. |
| `WEBVPN_DNS_UPSTREAM` | none | The DNS over HTTPS endpoint (RFC 8484) that answers the clients' name lookups. A redirect is not followed. Unset, empty or blank, the relay looks up no names, for a lookup or for a connection to a name. Any other value must start with `https://` or `http://`: `webvpnd` asks neither the host's own resolver nor a plain DNS server. |
| `WEBVPN_ALLOW_PRIVATE_TARGETS` | `false` | Lets clients reach private, local and reserved addresses. |
| `WEBVPN_MIN_BIND_PORT` | `1024` | The lowest port a client may bind a UDP socket or listen on. Port `0`, any free port, always passes. |

### Limits

| Setting | Default | What it does |
| --- | --- | --- |
| `WEBVPN_MAX_SESSIONS` | `1024` | Sessions the relay holds at once. |
| `WEBVPN_MAX_SOCKETS` | `65536` | Sockets the relay holds at once, across sessions. |
| `WEBVPN_MAX_SOCKETS_PER_SESSION` | `4096` | Sockets one session holds at once. |
| `WEBVPN_MAX_HELD_UPLOAD_BYTES` | `1073741824` (1 GiB) | The most client upload, in bytes, the relay lets its sessions leave unread, across all of them. |

A socket stops counting toward these limits once its close is answered, so a client at a limit may open its next socket after the answer. A TCP connection closed in order counts until the relay has delivered to the peer what the client sent. The peer may keep the relay waiting for 5 seconds in all, and is reset then. A client that must open its next socket at once resets the connection.

A TCP connection a client holds takes two open files, a listener or a UDP socket one, and the connection of a session over the WebSocket one, in setup too. The program raises its open-files limit as far as the system allows, and says so in its log when the limit stays under twice `WEBVPN_MAX_SOCKETS`, plus `WEBVPN_MAX_SESSIONS` and the 256 sessions in setup, plus a few dozen for its own files.

What a client sent that the relay has not passed on yet, as an upload to a destination that stopped reading leaves it, counts toward `WEBVPN_MAX_HELD_UPLOAD_BYTES`. A session over WebTransport is granted a stream window of 4 MiB at admission, outside the budget. It is granted more for sockets whose upload waits unread, as when their destination stopped reading: what keeps 4 MiB free beside what those sockets hold, up to 9.1 MiB for the first and about 4.6 MiB more for each one after it, up to 64 MiB, which takes up to about 5 MiB of the budget for one such socket and 60 MiB for 13 or more. Each raise takes from the budget what it adds above 4 MiB, and a session waits for room while the window those sockets would need if each held a full stream window does not fit. The relay lowers the window as what the sockets hold drains, so a session's count falls as its backlog drains. Once it drained, what stays counted until the client uploads that much again is a seventh of a stream window for each of k full sockets whose client stopped at once and one more, (k + 1) x 4/7 MiB, and what the relay read of them before its first lowering after the stop, which bursts can make up to about 1 MiB a socket. Measured in Chromium, about 2, 3.5 and 12 MiB stay counted once a backlog of 1, 3 and 13 full sockets drained, where 0.6.0 kept the whole window, 5.1, 14.3 and 60 MiB. It is about 1.1 MiB for full sockets stopped one after the other, 4/7 MiB and 8/7 of what they held for sockets that held little, up to the whole window granted for them, as in 0.6.0, when they held little beside other uploads or a download, and up to about 4/7 MiB more for each socket that stayed full through a long upload. Small writes of upload beside a download count their datagrams, acknowledgements and all, up to 1472 bytes each, so the window gives back that much less. When a client resets the stream of a socket that holds a backlog, the whole window granted for it stays counted, 5.1 MiB for one, since the client gets back what the stream held and the relay reads none of it. A socket that ends while it holds a backlog, as one closed behind a destination that stopped reading, gives its window back. So what WebTransport clients may leave unread on their streams is at most the budget, plus 4 MiB for each session, plus 1 MiB for each connection in setup. A session over the WebSocket counts what it holds, up to 72 MiB: its 64 MiB pool, 4 MiB on its control stream and 4 MiB of datagrams. On both carriers the UDP packets a session holds queued count too, up to 1 MiB. Those are counted after the fact, at each session's look, about every 300 ms. So the count can pass the budget by what the WebSocket sessions hold, up to 72 MiB each, until each of them has its next look over its share, where it resets socket streams down to its share, and by the UDP packets queued, up to 1 MiB a session. A WebSocket session at or under its share keeps what it holds, and only socket streams are reset, never its control stream or its datagrams, so the count can stay over the budget for as long as they hold it.

When the budget is short, because a raise waits or the count is over it, a session over its share has sockets reset, and a WebTransport session that does not give its window back within about 3 seconds, as when its client does not upload enough, is closed with `HELD_UPLOAD`, code 6, after which its client may open another session at once. What counts is the window the relay granted, not what the client sent, so this holds also when its sockets were already reset. A session that reserved no more than its first 4 MiB, as one that has uploaded and gone idle, counts nothing and is never closed for it. The share is the budget divided by the sessions that count anything or wait for a raise. Since a raise waits rather than pass the budget, resets can come while the count sits at the budget. A session at or under its share loses nothing, and no client is turned away for it.

Set it to what all sessions together may keep waiting in backlogged sockets, up to about 5 MiB for a session with one such socket and 60 MiB for one with 13 or more, and what stays counted once backlogs drained. When the budget is spent, later uploads are not refused and keep their speed, since a session's first 4 MiB takes nothing from it. A session whose backlogged sockets need more keeps the window it has while its raise waits, and its other uploads and requests can then wait behind those sockets until they drain, its client resets them or the budget has room for its whole raise. Leave room: the process takes more memory than it counts, which leaves out the first 4 MiB of each WebTransport session, up to 13 MiB of its downloads that its client has not acknowledged, the 1 MiB of each connection in setup and the datagrams a connection has not read yet. With the default 1024 sessions, those first 4 MiB come to about 4 GiB beside the budget, and downloads that all of their clients leave unacknowledged to 13 GiB. A value of 0 stops the program at start.

`webvpn_held_upload_waiting_sessions` counts the sessions whose raise waits. Above 0 for long, with `webvpn_held_upload_bytes` near the budget, the budget is small for the load: a larger one lets their windows grow.

A UDP socket of `webvpnd` holds no memory for the addresses it sent to, since its rules take every datagram. A relay built on the library whose rules take only answers, for some sessions or for all ([unasked datagrams](/docs/embedding/#unasked-datagrams)), holds for each UDP socket of such a session up to 1792 addresses and ports it sent to, about 82 KiB for a socket that sent to that many, until the socket closes: size its memory for its UDP sockets times that, about 5 GiB for 65536 of them.

A UDP socket holds up to 64 KiB of datagrams for as long as it takes to write them to the client together, whenever more than one waits, and keeps that buffer between its reads while it receives 4,000 datagrams a second or more. A client that stops reading a UDP socket's stream holds back up to 64 KiB that the relay already read from the system and counted. An IP tunnel writes up to 16 KiB of packets together in the same way. Its packets keep their places in its 64 KiB queue, which drops the newest, until the stream took them, so a client that stops reading a tunnel's stream holds back 64 KiB at the most beyond that stream, at any rate. Over the WebSocket, the stream of a tunnel holds less than 112 KiB of the session's frames toward the client, and the connection what it holds unsent.

Some limits have no setting. The relay holds 256 sessions in setup at once, 64 of them at most from one address or one IPv6 /64, and a client that arrives while that many are in setup is turned away at once. A loopback address may take them all. Behind a proxy that ends TLS for the relay and dials it from any other address, as one in a container does, every client comes from that address, so 64 are in setup at once. Over WebTransport, 16 more may come from an address before they showed that it is theirs. While 16 such clients of one address or 128 clients in all are in setup, one more over WebTransport is first asked to show it, which takes it a round trip. A session has 15 seconds from its client's arrival to the client's hello, and is closed past that. On a relay with credentials, the first accepted one must come in that time too. A session whose client lost its network ends 30 seconds later over WebTransport and 90 over the WebSocket. The relay asks `WEBVPN_DNS_UPSTREAM` at most 64 lookups at a time, and 16 for the sessions of one client address, or of one IPv6 /64, and answers a lookup that has no answer within 5 seconds, its wait for its turn included, with `LOOKUP_FAILED`.

### Credentials

| Setting | Default | What it does |
| --- | --- | --- |
| `WEBVPN_CREDENTIALS` | none | A list of credentials. When it holds one or more, a client presents one of them before it opens a socket or looks a name up. Unset, empty or only white space, the relay is open to every client. |

Each credential in the list is trimmed, so none can hold a comma or begin or end with white space. An empty item stops the program at start. Whoever guesses one is in, so make each at random:

```sh
openssl rand -hex 16
```

### Stopping

| Setting | Default | What it does |
| --- | --- | --- |
| `WEBVPN_DRAIN_SECONDS` | `5` | How long open sessions keep their sockets once the relay is stopping. |

## What the default rules allow

`webvpnd` runs `Basic`, the library's [default policy](/docs/embedding/#basic), with `WEBVPN_CREDENTIALS` on top of it.

- **Public addresses only.** A client reaches addresses on the public internet, as IANA's special-purpose address registries define them, and no private, loopback, link-local, shared, documentation, multicast or reserved address, nor `168.63.129.16`, where Azure's own service answers inside a virtual machine. An IPv6 address that spells an IPv4 one, such as `::ffff:10.0.0.1`, counts as that IPv4 address. The rule applies to every TCP connection, after its name is looked up, to the destination of every UDP datagram, and to every multicast group a socket joins.
- **No port under 1024.** A client binds a UDP socket or listens on port 1024 or above, or on port `0` for any free port. With [IP tunnels](#ip-tunnels), the tunnels' ports are not bound either, as [public ports](#public-ports) says.
- **Ceilings.** The relay holds 1024 sessions, 65536 sockets across sessions, and 4096 sockets in one session. A session over the ceiling is told `SESSION_LIMIT` in a `Bye` and closed. A socket over a ceiling is refused with `CAPACITY`, and the same request may pass later.
- **No pacing and no count per client.** The rules do not limit how fast a client moves bytes, or how many. To pace or meter, [embed the relay](/docs/embedding/) with a policy of your own.
- **Open to every client.** Any client that reaches the relay may open sockets.

`WEBVPN_ALLOW_PRIVATE_TARGETS=true` lifts the first rule: clients also reach private, local and reserved addresses, such as the other machines on the relay's network. It is for a relay on a network you trust.

`WEBVPN_CREDENTIALS` lifts the last rule. The relay's hello tells each client that a credential is required. Until the client presents one from the list, the relay answers its socket requests and its lookups with `AUTH_REQUIRED`. A credential not on the list is answered `AUTH_FAILED`, and the session stays as it was. A session with none accepted within 15 seconds of its client's arrival is closed. The other rules still apply.

### Own addresses

The relay decides about its own addresses itself, before the rules above. A connection or a datagram to one of them reaches the client socket bound on the relay at that port, or is refused. With [IP tunnels](#ip-tunnels), a TCP connection to an IPv4 one on a tunnel's [public port](#public-ports) reaches that tunnel instead, when `up` was given the same address (see [users of one host](#users-of-one-host)): without it, the connection reaches whatever program of the host listens on that port. With `WEBVPN_WATCH_OWN_IPV6`, the relay also refuses the other addresses on the links of its own IPv6 addresses.

A known limit, under any rules: a UDP socket that a client connected through an own address to another client's socket does not hear that socket's answers in two cases, when it is bound to one of the host's addresses and the other socket on every address, and when it is bound on every address and the other socket to one of the host's addresses while the own address is one the host holds. Without a connect, or with both bound alike, the answers arrive.

The relay finds the public IPv4 address its host sends from, once, as it starts, and with `WEBVPN_WATCH_OWN_IPV6` every global IPv6 one, at start and every second after. `WEBVPN_ADDRESS` is one of its own too when that is public. So start it once the network is up, and again when the IPv4 address changes. It can't find an address its host does not hold itself, as in a container or behind a NAT, nor a second IPv4 one: set `WEBVPN_OWN_ADDRESSES` to every public address that leads to the host, in a container the IPv6 ones too. When you set it, even to nothing, no other IPv4 address is an own one. An address left out is a public address like any other, and a client that connects to it reaches whatever answers there, from inside the host's network. The log says so when the relay knows of no public IPv4 one.

Up to version 0.6.8, the relay knew no address of its own unless it was told. So since 0.6.9 its clients reach no program of its host at the host's public addresses, such as a web server beside it. To let them, at every port of the host, set `WEBVPN_OWN_ADDRESSES` to nothing and `WEBVPN_WATCH_OWN_IPV6` to `false`.

Other machines of the relay's network that have public IPv4 addresses are public addresses like any other: a client reaches them from inside that network, behind its firewall.

## IP tunnels

A relay can also carry whole IP packets, for a client that brings its own network stack, such as a virtual machine. Each tunnel is given an address, and its packets go out through the relay's host as through a router. IP tunnels are Linux only, and off unless `WEBVPN_IP_DEVICE` is set: without it, the relay's hello does not offer them.

They come in two halves:

- **The setup step, with privilege.** Run as root once, before the relay starts, it makes a TUN device owned by the relay's user, gives it its network, turns forwarding on and loads the host's rules for it. `ip-tunnel-setup.sh` does all of it. It ships in the `webvpnd` crate, so take the copy of the relay's own version, which `cargo install --list` shows: `curl -fsSL https://static.crates.io/crates/webvpnd/webvpnd-VERSION.crate | tar -xzO webvpnd-VERSION/ip-tunnel-setup.sh > ip-tunnel-setup.sh`, with that version for `VERSION`. In a checkout of the source it is `crates/webvpnd/ip-tunnel-setup.sh`.
- **The relay, with none.** It only opens the device that exists and belongs to its user, and needs no capability. A device that is missing, belongs to another user, has an MTU under 1280, or does not hold the first host address of `WEBVPN_IP_POOL` with its prefix length, stops the program at start, with a message that says what to check.

### Settings

| Setting | Default | What it does |
| --- | --- | --- |
| `WEBVPN_IP_DEVICE` | none | The TUN device's name. Unset, the relay carries no tunnels. |
| `WEBVPN_IP_POOL` | none | The device's IPv4 network, such as `198.18.0.0/28`, with a prefix length of 8 to 30. Required with the device, refused without it. The device holds the first host address, and each tunnel is given one of the others. |
| `WEBVPN_MAX_TUNNEL_PACKETS_PER_SECOND` | `20000` | The packets one tunnel takes from its client each second, past which they are dropped. `0` lifts the ceiling. |
| `WEBVPN_MAX_TUNNELS_PER_SESSION` | `1` | The tunnels one session holds at once, at least 1, past which one more is refused with `CAPACITY`. A page's network stack or a virtual machine needs one. A closed tunnel counts until its `IpClose` is answered `Ok`, so a client opens the next one after the `Ok`. |
| `WEBVPN_IP_PORTS` | none | The tunnels' [public ports](#public-ports), a range written `first-last` that ends with the last tunnel address's block, under 49152, such as `20000-20103` for a `/28` pool. Unset, tunnels have none. |
| `WEBVPN_IP_PORTS_PER_TUNNEL` | `8` | How many public ports each tunnel address holds. |
| `WEBVPN_IP_OTHER_PORTS` | none | The public ports of the other relays on the same host, each one's `WEBVPN_IP_PORTS`, up to the end of its last tunnel address's block for a relay of an earlier version, as ranges written `first-last` and separated by commas, such as `31000-31039`. The relay dials every listed port from the host for a client's TCP connection to its own IPv4 address. See [a second relay on one host](#a-second-relay-on-one-host). |

On another system than Linux, any of these stops the program at start, with a message that says IP tunnels need Linux. A tunnel is one of the session's sockets: it counts toward `WEBVPN_MAX_SOCKETS` and `WEBVPN_MAX_SOCKETS_PER_SESSION`, and `WEBVPN_CREDENTIALS` applies to it. `WEBVPN_MAX_TUNNELS_PER_SESSION` bounds one session only: a bound on the tunnels one client holds across its sessions is for a [policy of your own](/docs/embedding/) to give. The relay checks the destination of every packet against [the default rules](#what-the-default-rules-allow), as for a socket's: public addresses only, unless `WEBVPN_ALLOW_PRIVATE_TARGETS` is set. The setup script's table drops a tunnel's packets to private, local and reserved addresses again, whatever the relay allows, so with the script that setting opens them to sockets only, and not to tunnels. A tunnel's address is given again only once every other address of the network was given, so that a freed address stays unused as long as possible.

### The setup script

```sh
WEBVPN_IP_DEVICE=webvpn0 WEBVPN_IP_POOL=198.18.0.0/28 WEBVPN_IP_USER=webvpnd sh ip-tunnel-setup.sh up
```

It takes `WEBVPN_IP_DEVICE` (`webvpn0` by default), `WEBVPN_IP_POOL`, `WEBVPN_IP_PORTS` and `WEBVPN_IP_PORTS_PER_TUNNEL` as the relay does, `WEBVPN_OWN_ADDRESSES`, of which it reads only the IPv4 addresses, for the [users of one host](#users-of-one-host), `WEBVPN_IP_USER`, the user the relay runs as, which is required (a device with no owner is open to every local user), `WEBVPN_IP_MTU` (`1500` by default), and `WEBVPN_IP_FLOWS_PER_ADDRESS`, the open connections the kernel tracks that one tunnel address opens, and apart from those, to its public ports (`4096` by default, a little above the 3584 flows the relay keeps for a tunnel, so that the relay's own bound acts first). `up` prints nothing unless something fails. Running it again with the same values changes nothing: it keeps the table it loaded, and with it what the ceilings count and the timeouts of the connections the kernel tracks. With another pool, other public ports, another block size, another `WEBVPN_IP_FLOWS_PER_ADDRESS` or other own addresses, or with any change to the rules the script loads, their comments included, as a new version of the script may bring, it loads the table again, which counts from nothing and puts the connections open at that moment back on the host's timeouts. A new `WEBVPN_IP_MTU` is set on the device, and the table stays. A new `WEBVPN_IP_USER` takes effect only after `down`, since `up` keeps a device that exists, with its owner. A new `WEBVPN_IP_DEVICE` makes a second device and table beside the first, which only `down` with the old name removes. To change a setting, run `down`, then `up`, with the relay stopped. It:

1. makes the device for its user, gives it the network's first host address, as its only IPv4 address, sets its MTU and a queue of 4096 packets, which takes about 8.5 MB of kernel memory when full, outside any container's memory limit, and brings it up;
2. turns IPv4 forwarding on, when it is off;
3. loads one nftables table of its own, named after the device, with:
   - packets from the device to the device dropped, so that no tunnel reaches another's own address, unless a public port sent them there with the reach rules (below);
   - IPv6 packets from the device dropped, until tunnels have IPv6 addresses;
   - packets from the device that connection tracking does not follow, which another table may make, dropped: no address translation applies to them, and no ceiling counts them;
   - packets from the device to private, loopback, link-local, shared, multicast and reserved addresses dropped, the same list as the relay's own rule, as a second layer under it, which `WEBVPN_ALLOW_PRIVATE_TARGETS` does not lift. With the reach rules, the address checked is the one the tunnel wrote, before a public port sent it on, and a tunnel's connection that any table sent on leaves only by a device of the interface group 1597, so that another program's rule cannot send it to a reserved address behind another device. An ICMP error from the device goes on as part of the connection it quotes, to wherever that connection's translation leads, so one that would go into a tunnel of this setup or of any setup with the reach rules, or to a reserved address, is dropped;
   - a ceiling on the connections the kernel tracks that one tunnel address opens, `WEBVPN_IP_FLOWS_PER_ADDRESS`, past which a new one is dropped, and its packets counted in the table's counter `flows_over_ceiling` (below). It counts the address's connections the kernel still tracks until they close, an earlier tunnel's at that address too: an established TCP connection until 2 hours 4 minutes after its last packet, one whose SYN got no answer until 2 minutes after the SYN that made it or until its opener resets it (below), and any connection for as long as its peer keeps sending on it. Clearing them when an address is freed would take `conntrack -D` and the right to change the network, which the relay does not have. A closed TCP connection does not count, though the kernel keeps it for 2 minutes (`nf_conntrack_tcp_timeout_time_wait`), as it does every closed connection on the host;
   - packets from the device that connection tracking calls invalid dropped, such as a TCP segment outside its connection's window: no address translation applies to them, and they would leave with the network's own address as their source;
   - a TCP SYN from the device or toward it dropped when it meets a connection the kernel tracks and forgets within 10 seconds. A connection whose far side reset it stays tracked as closed for nftables' 10 seconds, which no ceiling counts, and a SYN on its four ports in that time would pass as part of that connection, and open one that counts toward neither ceiling. The rule rests on nftables keeping a connection longer in every other state, 30 seconds and more: a SYN sent again after its answer was lost, to a server that keeps no state for an opening, meets the 60 seconds of an answered opening and passes. Its cost: a new connection on the four ports of one reset less than 10 seconds before gets no answer until then, which a client's stack rarely meets, since it takes another port for each connection;
   - every other packet from the device accepted;
   - packets toward the device accepted only when they belong to, or relate to, a connection that began from the device, or with `WEBVPN_IP_PORTS`, a new connection to a public port that the rule below sent there, begun by a UDP datagram or a TCP SYN without ACK, as the relay begins a flow there, which counts toward a ceiling of `WEBVPN_IP_FLOWS_PER_ADDRESS` for each tunnel address apart from the tunnel's own connections, so that what others send to its ports does not stop them, and past which its packets are counted in `inbound_over_ceiling`; every other packet toward the device dropped;
   - the tunnels' established TCP connections, those to public ports included, forgotten 2 hours 4 minutes (7440 seconds) after their last packet, as the relay forgets them, where the host's own timeout (`nf_conntrack_tcp_timeout_established`) is 5 days by default; their other states take nftables' own timeouts, not the host's. A connection whose SYN got no answer is forgotten 2 minutes after the SYN that made it, which a SYN sent again does not extend. The stack of `@webvpn/client` resets an opening it gives up, which ends it at once: that is what keeps unanswered openings from filling a ceiling;
   - with `WEBVPN_IP_PORTS`, a TCP or UDP packet that does not come from the device, nor with the reach rules from any device of the group, to one of the host's own addresses on a public port, sent to the tunnel address that holds the port, on the same port;
   - with `WEBVPN_IP_PORTS` and an IPv4 address in `WEBVPN_OWN_ADDRESSES`, the reach rules: a tunnel's TCP or UDP packet to one of those addresses on a public port, of this setup or of another setup of the host with the same rules, and a TCP connection a program of the host opens there, sent to the tunnel address that holds the port, on the same port, from the address dialed. Such a connection from a tunnel counts toward the sender's own ceiling, and every one toward the receiver's ceiling of connections to its public ports, with the same counters, and an open TCP connection is forgotten after the same time. Without public ports or an IPv4 own address, `up` loads none of these rules, and the device leaves the group;
   - nothing from the device accepted for the host itself, but, with the reach rules, TCP that answers a connection a program of the host opened to a public port, never a SYN alone;
   - the network's addresses translated to the host's where packets leave by any other interface, and with the reach rules to the address dialed where they go back into a tunnel, with the source ports that [the span of translated ports](#the-span-of-translated-ports) says;
   - that translation in chains of priority -101 in prerouting and output, and 99 in postrouting, one ahead of other programs' at the usual priorities, `dstnat` (-100) and `srcnat` (100), so that another table's rules there do not override it: at one priority the table made last decides. The setup's rules match only its own pool and its own public ports, so going first takes nothing from other programs. A table at a lower priority, or one made later at the same, still translates first, and the forward rules then judge where its packets go;
4. with the reach rules (below), puts the device in the interface group 1597 once the table is loaded, and otherwise takes it out of the group.

`down` removes that table and the device. It leaves the connections the kernel tracks for the network: no ceiling counts them any more, and they last up to the host's own timeouts, for an open TCP connection `nf_conntrack_tcp_timeout_established`, 5 days by default, which some container platforms set to 1 day. With the relay stopped, `conntrack -D --orig-src ADDRESS` and `conntrack -D --reply-src ADDRESS` clear those of a tunnel address. When IPv4 forwarding is off, `up` turns it on for the whole host, which then routes between all of its interfaces and not only the device's, and `down` leaves it on, since other things on the host may need it. Run `down` only with the relay stopped: a relay whose device is removed ends its tunnels, logs `the TUN device failed`, and refuses new ones until it restarts, even once `up` made the device again. `up` refuses a pool whose prefix length is not 8 to 30, as the relay does, a range of public ports that does not end with the last tunnel address's block, as the relay does too, or that overlaps the host's local port range (`/proc/sys/net/ipv4/ip_local_port_range`), a local port range that reaches 61000 (see [the span of translated ports](#the-span-of-translated-ports)), and a pool too large for the host's connection table (below), and then changes nothing. The table needs a kernel with connection tracking timeout policies (`CONFIG_NF_CONNTRACK_TIMEOUT`): without them `up` stops and says so, before it loads the table. Its comment, which tells a second `up` whether the table holds the same rules, needs kernel 5.10 and nft 0.9.7 or later.

The connections the kernel tracks for a tunnel address outlast its tunnel, so `up` refuses a pool whose tunnel addresses times `WEBVPN_IP_FLOWS_PER_ADDRESS`, plus the addresses that hold public ports times it again, take more than half of the host's connection table (`/proc/sys/net/netfilter/nf_conntrack_max`), which every program on the host shares. `up` counts only its own pool: on a host with several relays, size their pools and ceilings so that together they stay under half of `nf_conntrack_max`. That bound is on open connections. Closed TCP connections stay in the table for the host's TIME_WAIT timeout outside the ceiling, as those of every program on the host do. A tunnel that opens and closes connections fast holds more, and so does anyone who opens and closes connections to the host's own ports, such as the WebSocket port. With 262144, the kernel's default on a 64-bit host with more than 4 GiB of memory, and the default ceiling, the largest pool is a `/27`, for 29 tunnels at once, or a `/28`, for 13, when each address holds public ports. With 65536, its default on a host with more than 1 GiB and at most 4 GiB, it is a `/29`, for 5, or a `/30`, for 1, and a host with less memory has a smaller table still. A lower ceiling allows a larger pool. For more tunnels at the same ceiling, raise `nf_conntrack_max` on the host.

The two ceilings drop without a word. Past its own ceiling, a tunnel's connect times out and its datagram is lost. Past the ceiling of its public ports, the remote peer's connect times out and its datagram is lost, and the tunnel's client sees nothing of either. Each ceiling counts the packets it drops, for every tunnel address together, in a counter of the table, which the relay's metrics do not show: `flows_over_ceiling` for the connections tunnels open, and `inbound_over_ceiling` for those to their public ports. Read them on the host:

```sh
nft list counters table inet webvpn_webvpn0
```

The table is named `webvpn_` and the device's name, in which each character other than an ASCII letter, a digit or `_` becomes `_`: the device `webvpn-1` has the table `webvpn_webvpn_1`. Each packet of a connection that a ceiling refuses counts, a SYN sent again too. A packet sent again on a connection the host already tracks, such as the SYN of an opening it let through, is neither dropped nor counted, unless it is a SYN that meets a connection the host forgets within 10 seconds (above). The counters start from 0 when `up` loads the table, and stay through an `up` with the same values. To find the address that fills a ceiling, list the connections of each tunnel address: `conntrack -L --orig-src ADDRESS` shows those it opened, and `conntrack -L --reply-src ADDRESS` those to its public ports. Each counts until it closes: a TCP connection in `TIME_WAIT` or `CLOSE` no longer does. `--orig-src` also takes the whole network, such as `198.18.0.0/28`.

The relay itself holds up to 4096 packets for each tunnel while a burst waits for the tunnel's turn, about 6 MB a tunnel at an MTU of 1500. Size the relay's memory for its tunnels times that.

The script needs the right to change the network (`CAP_NET_ADMIN`) and `/dev/net/tun`, and to turn forwarding on, the right to write the system's settings. On a host whose forwarding is already on, as on a Kubernetes node, a container with `CAP_NET_ADMIN` alone and `/dev/net/tun` mounted can run it. The relay's own container then needs only `/dev/net/tun` mounted and no capability.

The script does not raise `net.core.rmem_max`, which the relay's WebTransport socket needs raised to carry tunnels well (see [Ports](#ports)). Set it on the host itself, in `/etc/sysctl.d` so that it outlasts a restart. On Kubernetes that is the node's own configuration, since a container with `CAP_NET_ADMIN` alone cannot write it.

The table does not assume it is the only firewall on the host. Another table that drops forwarded packets, such as a firewall manager's, still drops the tunnels' packets: let packets from and toward the device through there too. With the reach rules, a client's TCP connection to a tunnel also needs the tunnel's answers, TCP from the device to the host's own addresses, let through such a table's input.

### The span of translated ports

In every setup, a tunnel's TCP or UDP source port stays when it is one of the tunnel's public ports. Any other becomes a port of 61000 to 65535: the same one when it is in that span and no connection the host tracks holds it toward the same peer address and port, and another port of the span otherwise. So a tunnel's connection from a port that is not one of its public ports is never given another tunnel's public port toward a peer, even when two connections collide. ICMP and the other protocols keep the host's usual translation.

The host keeps a free source port without looking at its programs' sockets. A tunnel that writes first to a peer from a port that a program of the host holds would keep that port toward the peer, whose packets to that port would then reach the tunnel and not the program, for as long as the host tracks the connection. So the span lies above the host's local port range (`net.ipv4.ip_local_port_range`, 32768 to 60999 by default), where the system gives its programs' sockets their ports, and `up` refuses a local port range that reaches 61000, even with no public ports: a host whose range runs to 65535 sets it lower first. Keep the programs of the host that bind a fixed port, such as a VPN between hosts, out of the span too. A relay of this version with IP tunnels, or told of another relay's public ports in `WEBVPN_IP_OTHER_PORTS`, binds no client's UDP socket or listener there, and answers `ADDRESS_IN_USE`. A relay of the host that has neither does not know of the span, and binds its clients' sockets there.

All the tunnels of a host hold at most 4536 connections open at once, or UDP flows tracked at once, toward one peer address, port and protocol, from ports that are not their public ones.

### Public ports

With `WEBVPN_IP_PORTS`, a client's own network stack can listen. The relay tells each tunnel its public address, the first IPv4 address of `WEBVPN_OWN_ADDRESSES` (which the setting needs), and its ports. A TCP connection that anyone outside the relay opens to the host on one of those ports, or a UDP datagram anyone sends there, reaches the tunnel's own address on the same port, and the tunnel's answers leave from the host's address and that port. Users of the relay reach them too, as [users of one host](#users-of-one-host) says. Containers of the host behind an address translation of their own, such as a container platform's pods, do not when the pool is a reserved network: the tunnel sees their connection come from the device's own address, and its answers, to a reserved address, are dropped.

The ports are split into fixed blocks, one for each tunnel address, which the relay and the setup script both follow, so the host's rules never change while the relay runs. The k-th tunnel address, counting from 0 at the network's second host address (the device holds the first), holds the ports from `first + k * size` to `first + (k + 1) * size - 1`, where `size` is `WEBVPN_IP_PORTS_PER_TUNNEL`. The relay at start and `up` both refuse a pool with more tunnel addresses than the range has blocks, and a range that does not end exactly with the last tunnel address's block, at `first + addresses * size - 1` where `addresses` is the pool's tunnel addresses, with a message that names that port. So every address holds one block, and every port of the range is in one. A `/28` pool has 13 tunnel addresses: with `198.18.0.0/28`, `20000-20103` and 8, `198.18.0.2` holds 20000 to 20007, `198.18.0.3` holds 20008 to 20015, and so on up to `198.18.0.14`, which holds 20096 to 20103.

- **Keep the range clear of every port something on the host uses.** A new connection or datagram to the host on a port of the range goes to a tunnel, whatever listens there: the relay's carriers, its HTTP listener, or any other program. A range that holds `WEBVPN_WEBTRANSPORT_PORT`, `WEBVPN_WEBSOCKET_PORT` or `WEBVPN_HTTP_PORT` stops the program at start, with a message that names the setting; the relay cannot see the ports of other programs. `up` refuses a range that overlaps the host's local port range, where the system takes the ports of its own connections, and the relay refuses to bind a client's UDP socket or listener on a port of the range, of `WEBVPN_IP_OTHER_PORTS` or of [the span of translated ports](#the-span-of-translated-ports) (`ADDRESS_IN_USE`). Another program's address translation may still give one of its connections a public port toward a remote address and port, as a container platform's does for its pods' connections, which take any port of 1024 to 65535. While it holds it, a tunnel's connection from that public port to that same address and port leaves from another port, any port of 1024 to 65535, which may be another tunnel's public port.
- **End the range under 49152.** A client's stack takes the ports of its own connections from 49152 to 65535, as the stack of `@webvpn/client` does, and is told only its own public ports. A tunnel sends TCP and UDP from no public port of the host but its own: the relay drops its packet from a port of another tunnel's block, or of `WEBVPN_IP_OTHER_PORTS`, and counts it as `refused`. The host keeps a tunnel's source port only when it is one of the tunnel's public ports, or a port of 61000 and more that is free toward that peer, and gives any other a port of 61000 to 65535 (see [the span of translated ports](#the-span-of-translated-ports)). In a range that reached 49152, a connection from a private port in the range would have its packets dropped and time out, so such a range stops the program at start. `up` does not check it: of where the range lies, it checks only that it is clear of the host's local port range, 32768 to 60999 by default.
- **The policy decides.** A tunnel is given its ports only when the policy lets the session bind every one of them, in TCP and in UDP, as for a listener, and otherwise opens with no public port. Under the default rules that means ports of `WEBVPN_MIN_BIND_PORT` and above, and a range that starts under it stops the program at start.
- **Fragments.** A datagram in fragments to a public port passes when its first fragment comes first, as the host's connection tracking sends it.
- **IPv4 only.** Tunnels have no IPv6 address yet, so they have no IPv6 public address either.

### Users of one host

With `WEBVPN_IP_PORTS`, and the same IPv4 address in `WEBVPN_OWN_ADDRESSES` given to the relay and to `up`, users of the relay reach a tunnel's public ports at that address:

- **From another tunnel**, over TCP and UDP. The relay sends a tunnel's packet to that address on one of the host's public ports to the host, and the host turns it around into the tunnel that holds the port. The receiver sees it come from that address, never from the sender's tunnel address: from the sender's own port when it is one of the sender's public ports, and from a port of [the span](#the-span-of-translated-ports), 61000 to 65535, otherwise. Its answers go back the same way. Each packet is metered once up, for the tunnel that sent it, and once down, for the one it reached.
- **From a client's TCP connection.** The relay opens a client's `TcpConnect` to that address on a tunnel's public port from the host, and the tunnel sees it come from that address.
- **The ceilings count them.** A connection from a tunnel counts toward the sender's own ceiling, and each one, from a tunnel or from the host, toward the receiver's ceiling of connections to its public ports, with the same counters.

What stays refused:

- **A tunnel reaches no other port of the host.** The relay drops a tunnel's packet to its own addresses on a port that is not public, whatever listens there, a client's listener or UDP socket, the relay's carriers or any other program, and counts it as `refused`, unless it is TCP or UDP that answers a connection or a datagram that reached one of the tunnel's public ports from that address, and never a SYN alone. The host's rules take nothing new from a device for the host itself, whatever the relay sends on: the host gives a packet to whatever program holds its port, and cannot tell a client's listener from any other program there. The relay judges an answer against the tunnel's own flows, which the tunnel can begin itself by writing to its own public port at that address, so for a port that is not public, it is the host's rules that keep a tunnel from the host's programs.
- **A client's UDP does not reach a tunnel's public port.** Its `UdpConnect` there is answered `REFUSED`, and its datagram there is dropped. The host would give the tunnel's answers to whatever socket holds the client's port when each one arrives. Once the client's socket closed, the tunnel's own datagrams would keep the host's connection open, and would reach any program that took that port next. A TCP segment reaches only the socket of its own connection, and the host takes no SYN alone from a device.
- **ICMP and fragments do not cross.** The relay drops a tunnel's ICMP, any protocol other than TCP and UDP, and a fragment after the first, to its own addresses, so a datagram in fragments never reaches another user of the host.
- **Nothing reaches another tunnel's own address**, nor a public port at the host's other addresses.

The own address must be a public one. The host checks the address a tunnel wrote against the reserved destinations, so with an own address in a private or reserved range, a tunnel's packet to it is dropped, as one to every reserved destination is. It must also be held by an interface of the host: the relay opens a client's TCP connection to a tunnel from the host, and with an own address on no interface, as behind a provider's one to one translation, the connection leaves from the address of the interface it is routed by, and the tunnel sees that address instead.

`up` puts the device in the interface group 1597 once its table is loaded, a number fixed in the script and the same for every setup of a host, and lets a tunnel's connection that any table sent on leave only by a device of that group. Keep every other device out of it. Going back to an earlier version of the script starts with `down`, which removes the device and so its group: an earlier version may leave the device in the group under rules that let other setups' tunnels reach its tunnels at every address of the host.

### Upgrading from an earlier version

From 0.4.0, 0.4.1, 0.4.2, 0.5.0, 0.5.1, 0.5.2, 0.5.3, 0.6.0, 0.6.1, 0.6.2, 0.6.3, 0.6.4 or 0.6.5, this version's `up` keeps the table, whose rules did not change.

From an earlier version, this version's `up` loads the table again, since its rules changed, and with the reach rules puts the device in the interface group 1597, so run it with the earlier relay stopped, or for a new device. Before it:

- End `WEBVPN_IP_PORTS` under 49152 and exactly with the last tunnel address's block, at `first + addresses * WEBVPN_IP_PORTS_PER_TUNNEL - 1`. The relay now refuses a range that reaches 49152, and the relay and `up` one that runs past that block, such as the earlier example `20000-29999` with a `/28` pool, and name the port to end it at.
- End the host's local port range, `net.ipv4.ip_local_port_range`, under 61000: `up` now refuses one that reaches 61000, also with no public ports. Move any program of the host that binds a fixed port of 61000 to 65535 out of that span, the relay's own ports too.
- Give `up` the relay's `WEBVPN_OWN_ADDRESSES`, which an earlier `up` did not read. Without an IPv4 address there, `up` loads no reach rules and says nothing: no user of the host reaches a tunnel's public port, and the TCP connection the relay opens for a client to its own IPv4 address on a public port reaches whatever program of the host listens on that port.
- With a second relay on the host, give each relay the other's public ports in `WEBVPN_IP_OTHER_PORTS`, as [a second relay on one host](#a-second-relay-on-one-host) says.
- If the earlier relay had IP tunnels, clear the connections on which its tunnels kept their source ports, once it stopped and before this version's relay starts, with `conntrack -D --orig-src NETWORK`, its `WEBVPN_IP_POOL` for `NETWORK`. An earlier setup kept every free source port, and such a connection outlasts `down` and this version's `up` for as long as its peer keeps sending, so that peer's packets to a program of the host on that port, such as a VPN between hosts, still go to the pool.

Clients see these changes. A relay with IP tunnels, or with `WEBVPN_IP_OTHER_PORTS`, answers a client's listener or UDP socket on a port of 61000 to 65535 with `ADDRESS_IN_USE`. A client's TCP connection, or a tunnel's TCP or UDP packet, to the relay's own IPv4 address on a public port reaches the tunnel that holds the port, where it was refused or dropped. A tunnel's TCP or UDP connection from a port that is not one of its public ports leaves from a port of 61000 to 65535, where an earlier setup kept its port when it was free, and on a tunnel with public ports, a packet from another tunnel's public port or from a port of `WEBVPN_IP_OTHER_PORTS` is dropped. A TCP segment to a public port reaches the tunnel only as a SYN without ACK or on a flow the tunnel holds, where any segment began a flow.

To go back to an earlier version, run this version's `down` first, with the relay stopped: an earlier `up` keeps the device it finds, and with it the group 1597.

### A second relay on one host

During a rollout, two relays run on one host for a while, each with its own device, pool, range of public ports, carrier ports and HTTP port. Run `up` for each, with the same `WEBVPN_OWN_ADDRESSES`, and give each relay the other's `WEBVPN_IP_PORTS` in `WEBVPN_IP_OTHER_PORTS`. A tunnel of each then reaches the public ports of the other's tunnels, over TCP and UDP, and a client of each reaches a tunnel of the other over TCP, as [users of one host](#users-of-one-host) says. Each relay treats those ports as public ports of its own host: it binds no client's UDP socket or listener there, nor on [the span of translated ports](#the-span-of-translated-ports), and drops a tunnel's packet from one of them. It also dials every port listed there from the host for a client's TCP connection to its own IPv4 address, so list only ports that a setup of the host maps to a tunnel: a port that none maps leads to whatever program of the host listens on it. A range of `WEBVPN_IP_OTHER_PORTS` that overlaps `WEBVPN_IP_PORTS`, reaches 49152, holds `WEBVPN_WEBTRANSPORT_PORT`, `WEBVPN_WEBSOCKET_PORT` or `WEBVPN_HTTP_PORT`, or starts under `WEBVPN_MIN_BIND_PORT` stops the program at start.

A connection between a tunnel of one setup and a tunnel of the other keeps the timeouts of one of the two tables only, which can be either. So a `down`, or a table loaded again, of one setup can put the open connections between its tunnels and the other setup's back on the host's timeouts.

Users of the two relays reach each other's tunnels only when both relays and both setups are of this version or later. A relay of an earlier version drops a tunnel's packet to its own addresses and refuses a client's connection there. Its setup reads no `WEBVPN_OWN_ADDRESSES` and leaves its device outside the group 1597, and this version's rules let a tunnel's connection that a table sent on leave only into a device of that group. So in a rollout from an earlier version, users of the two relays reach none of the other's tunnels until the earlier relay stops. Give the new relay the earlier one's ports in `WEBVPN_IP_OTHER_PORTS` all the same, from its first port to the end of its last tunnel address's block, so that its clients bind nothing there and its tunnels send from none of them, and keep the pools in a reserved range, such as `198.18.0.0/15`: with public pools, a tunnel of the earlier relay reaches the new relay's public ports at the host's other local addresses, as between two relays of the earlier version. The earlier setup maps those ports only for packets from outside the host, so until the earlier relay stops, a client of the new relay that connects over TCP to the own address on one of them reaches the host itself there, whatever program listens on that port: keep every program of the host off them, as the earlier relay's range already must be. An earlier relay without tunnels maps none of the ports the new relay lists for it, and lets its own clients listen there, so such a connection can reach the listener of one of them.

Until it stops, a relay of an earlier version binds its clients' UDP sockets and listeners on the new relay's public ports and on the span, 61000 to 65535, where a tunnel of the new relay that writes first to a peer from such a port takes the datagrams that peer sends to that port while the host tracks the flow. With tunnels, the earlier relay's setup also keeps every free source port, so its tunnels can send from the new relay's public ports, from a port a program of the host holds and from the span, and take that peer's datagrams to that port. So give the new relay IP tunnels only once no relay of an earlier version runs on the host: until then run it without them, with `WEBVPN_IP_OTHER_PORTS` as above, or stop the earlier relay before the new one starts, as [upgrading from an earlier version](#upgrading-from-an-earlier-version) says. When a relay of an earlier version that had IP tunnels stops, the connections on which its tunnels kept their ports outlast it, its setup's `down` and this version's `up` while their peers keep sending: clear them once it stopped, and before a relay of this version takes its pool, with `conntrack -D --orig-src NETWORK`, the earlier pool.

### In a container

The device lives in the host's network, so the relay's container shares it, and needs the device node `/dev/net/tun`, which a plain container does not have. Run the setup step on the host with the user the container runs as, then:

```sh
docker run --rm --network host --device /dev/net/tun --user 1000:1000 \
  -e WEBVPN_IP_DEVICE=webvpn0 -e WEBVPN_IP_POOL=198.18.0.0/28 webvpnd
```

With `--network host`, the relay binds its ports on the host itself, so no `-p` is needed.

### What a client can expect

- **Its address is private, and translated.** It is one of the network's addresses, and the host translates it to its own where packets leave. It lasts as long as the tunnel does.
- **A tunnel takes only answers.** A packet reaches the client only when it answers a flow the client sent on, or is an ICMP error about a packet it sent, or is a UDP datagram or a TCP SYN without ACK to one of its [public ports](#public-ports), which begins a flow. Nothing else reaches a tunnel unasked. Nothing that answers the address's earlier holder reaches the next tunnel at that address, nor any segment of the TCP connections open on its public ports: their peers' segments are dropped until those peers give up. A datagram to one of those ports still reaches it, as it would from anyone.
- **Flows are bounded and forgotten when silent.** The relay keeps at most 3584 flows a tunnel, and forgets a flow silent for 2 minutes, 5 for UDP, and 2 hours 4 minutes for an open TCP connection. A client that needs a quiet flow kept sends on it more often than that.
- **Packets may be dropped.** A tunnel is a link that may drop, when a queue is full or a packet is refused, and nothing is sent again.

`webvpn_ip_packets_total` counts the tunnels' packets by direction, `webvpn_ip_dropped_total` the relay's drops by reason, and `webvpn_ip_open_requests_total` how it answered the requests for a tunnel. The reason `no_tunnel` counts the packets the device handed the relay for an address of the relay's network that no tunnel holds, such as those the peers of a tunnel that closed still send to its public ports, until they give up. Packets the device drops when its queue is full reach no counter of the relay: they show as TX dropped in `ip -s link show dev webvpn0`.

## Health, readiness and metrics

The HTTP listener speaks plain HTTP, on `127.0.0.1:8080` by default. It starts after both carriers, so it answers once they serve.

| Request | Answer |
| --- | --- |
| `GET /health` | `200` and `OK`. |
| `GET /ready` | `200` and `Ready`, or `503` and `Draining` once the relay is stopping. |
| `GET /metrics` | The relay's counters in the Prometheus text format. |
| `GET /cert-hash` | The SHA-256 of the certificate in use, as a JSON array of 32 numbers, with `access-control-allow-origin: *`. |

```sh
curl http://127.0.0.1:8080/health
```

The metrics include `webvpn_active_connections_total`, the open sessions, `webvpn_active_sockets`, `webvpn_bandwidth_bytes_total` by direction, and `webvpn_handshakes_total`, the sessions admitted, of which `webvpn_ws_sessions_total` counts those over the WebSocket. `webvpn_dns_lookups_total` counts the name lookups by outcome, `answered`, `failed` or `refused`, `webvpn_credentials_accepted_total`, `webvpn_credentials_refused_total` and `webvpn_credentials_cleared_total` the credentials taken, refused and given up, `webvpn_inbound_connections_total` the connections the clients' listeners accepted, by stage, `accepted`, or `announced` once the client was told, and `webvpn_inbound_bytes_total` what their peers sent. `webvpn_tcp_resets_total` and `webvpn_udp_disconnects_total` count the TCP resets and UDP disconnects clients asked for, `webvpn_udp_delivered_bytes_total` the UDP payload handed off both ways, `webvpn_control_dropped_total` the requests answered `BUSY` because their socket had too many waiting, and `webvpn_drain_cap_closed_sessions_total` the sessions a stop closed once its grace ran out. `webvpn_udp_dropped_total` counts the UDP datagrams the relay dropped, by reason. Its reason `unasked` counts the datagrams kept from a session's sockets under a policy that takes only answers, because they were not answers: from no address and port the socket sent to while it took only answers, in the 5 minutes since its last datagram there ([unasked datagrams](/docs/embedding/#unasked-datagrams)). On a public relay it counts the scans and stray datagrams of the internet too, so it rises with no client at fault. `webvpnd`'s rules take every datagram, so for it `unasked` stays at 0. Its reason `stream_write` counts each datagram of a write to a client's stream that failed. This includes datagrams in flight when a page closes its session with a busy UDP socket. `webvpn_ip_open_requests_total` counts the requests for an IP tunnel by how the relay answered them: `outcome="given"` for a tunnel given, and for a refusal its code, `unsupported` (the relay offers no tunnels), `refused`, `capacity`, `auth_required`, `no_stream` or `other` for any other code. On `webvpnd`, `capacity` rises when the pool has no free address or a session or the relay holds as many sockets or tunnels as it allows, `auth_required` before a credential under `WEBVPN_CREDENTIALS`, and `other` when the TUN device failed, after which every request for a tunnel is refused until the relay restarts. `refused` stays at 0, and `unsupported` counts only a client that ignored the relay's hello. `webvpn_session_ends_total` counts the sessions admitted, as `webvpn_handshakes_total` counts them, that ended, by reason: `client_closed` when the client closed it, or its connection with no error; `lost` when its connection ended with no close, as when it timed out; `peer_error` when the client's side closed the connection with an error, as a browser does when it takes what the relay sent for a breach of its protocol; and `relay_closed` when the relay closed it, because it stopped, the client broke the protocol, or the session kept more window than its share of `WEBVPN_MAX_HELD_UPLOAD_BYTES` for about 3 seconds, which it closes with `HELD_UPLOAD`. A Chromium tab that closes, or a browser that quits, sends no close, so its session counts as `lost` once the idle timeout passes, about 35 s later (measured with Chromium 156). The code and reason of a connection closed with an error are logged at debug level. `webvpn_stream_opens_given_up_total` counts the socket streams the relay gave up opening, by stage. `credit` counts those for which the client gave the session no room for one more stream within half a second and four round trips, over WebTransport: a browser lets a session hold only so many streams at once, 100 by default in Chromium, and gives room back as they close. A connect is then answered `NO_STREAM`, a connection a listener accepted is dropped, and a UDP socket sends its datagrams outside a stream. `header` counts those whose first bytes were not written by the socket's deadline, at most 5 seconds after the relay began to open it, as when the client takes the session's bytes more slowly than its peers send them. `webvpn_held_upload_bytes` is what the sessions count toward `WEBVPN_MAX_HELD_UPLOAD_BYTES` now, `webvpn_held_upload_sessions` the sessions that count anything, and `webvpn_held_upload_waiting_sessions` the sessions whose raise waits for room in it. `webvpn_held_upload_resets_total` counts the sockets reset because the budget was short and their session over its share, by carrier, `webtransport` or `websocket`. It rises only while the budget is short, which includes while a raise waits and the count sits at the budget. `webvpn_held_upload_closed_sessions_total` counts the sessions closed with `HELD_UPLOAD` because they kept more window than their share for about 3 seconds, which `relay_closed` counts too. `webvpn_ws_pool_resets_total` counts the WebSocket streams reset because their session's own upload pool was full and they held the most of it, and `webvpn_client_streams_stopped_total` the streams clients opened that the protocol has no use for, which the relay stops at once. No series carries a label about a client, an address or a destination.

## The load probe

The WebSocket port answers `GET /load` with the open sessions, `WEBVPN_MAX_SESSIONS` and the relay's version, as JSON:

```json
{"sessions":0,"maxSessions":1024,"version":"0.6.12"}
```

Any origin may read the answer, and nothing may cache it. The relay ignores the query string. The request takes the same TCP and TLS path as a session, so a client that times it measures the round trip its session would have. Every other request that is not a WebSocket upgrade is answered `404`.

```sh
curl -k https://127.0.0.1:8443/load
```

`-k` lets curl take the self-signed certificate.

## Stopping

On SIGTERM or SIGINT, the relay:

1. takes no new session: WebTransport refuses each arrival, the WebSocket port closes, and `/ready` answers `503`;
2. sends each open session `Draining` once, and the session keeps its sockets;
3. after `WEBVPN_DRAIN_SECONDS`, sends each session still open a `Bye` with `RESTARTING` and the reason `the relay is stopping`, then closes it with the same, which a WebSocket client also reads as close code `4004`;
4. exits with code `0`, as soon as every session has ended and at most 4 seconds after the grace. Its last log line counts the sessions it closed when the grace ran out.

## On macOS

`webvpnd` builds and runs on macOS as on Linux. A client can see these differences there:

- A UDP socket bound to one address, and not to `0.0.0.0` or `::`, ends when it disconnects from a peer, or connects while it already has one, if macOS moved it to another address. The relay answers the request first, then sends `Closed` with `ADDRESS_NOT_AVAILABLE`.
- A UDP connect that fails on a socket that already has a peer leaves the socket with no peer. On Linux the socket keeps the peer it had.
- A TTL of 0 is accepted. Linux refuses it.
- [IP tunnels](#ip-tunnels) are not available, and their settings stop the program at start.
- Over the WebSocket, connections get neither the 128 KiB bound on what waits unsent nor the 2 MiB receive window, so a large download can hold up the session's other sockets longer than on Linux.
