# webvpnd

The WebVPN relay as a program. It runs one relay on WebTransport and on WebSocket, with the default policy, and takes
its settings from environment variables only.

```sh
cargo install webvpnd
webvpnd
```

[Running a relay](https://webvpn.dev/docs/running-a-relay/) is the guide.

## Settings

Every setting is optional. A boolean is `true` or `false`, and a list is comma separated. A value that does not parse
stops the program at start, with a message that names the variable. Logs go to stdout, and `RUST_LOG` sets their
level (`info` by default).

| Name | Default | Meaning |
| --- | --- | --- |
| `WEBVPN_ADDRESS` | `0.0.0.0` | The address both carriers bind. |
| `WEBVPN_WEBTRANSPORT_PORT` | `4433` | The UDP port of the WebTransport carrier. |
| `WEBVPN_WEBSOCKET_PORT` | `8443` | The TCP port of the WebSocket carrier. It also answers `GET /load` with the open sessions, `WEBVPN_MAX_SESSIONS` and the version, as JSON. When the port cannot be taken, the relay serves on WebTransport alone. |
| `WEBVPN_HTTP_ADDRESS` | `127.0.0.1` | The address of the plain HTTP listener. |
| `WEBVPN_HTTP_PORT` | `8080` | The port of the plain HTTP listener: `/health`, `/ready` (503 once the relay is stopping), `/metrics` in the Prometheus format, and `/cert-hash`, the SHA-256 of the certificate for `serverCertificateHashes`. |
| `WEBVPN_CERT`, `WEBVPN_KEY` | none | The paths of a PEM certificate chain and of its private key. Set both or neither. Both carriers use them, and the files are read again every 60 seconds, so a renewed certificate is served without closing a session. With neither, the relay makes a self-signed certificate at start, which a browser takes only by its hash and for 14 days at most. |
| `WEBVPN_OWN_ADDRESSES` | none | The relay's own public addresses. A client that connects to one of them reaches a socket another client bound on the relay, or is refused. With IP tunnels, a TCP connection to an IPv4 one on a tunnel's public port reaches that tunnel instead, when the setup step was given the same address in its `WEBVPN_OWN_ADDRESSES`: without it, that connection reaches whatever program of the host listens on the port. |
| `WEBVPN_WATCH_OWN_IPV6` | `false` | Reads the relay's own global IPv6 addresses from the system every second, and treats them as own addresses. Linux and macOS only: on another system the setting does nothing. |
| `WEBVPN_LISTEN` | `true` | Lets clients listen for inbound TCP connections. |
| `WEBVPN_DNS_UPSTREAM` | none | The DNS over HTTPS endpoint (RFC 8484) that answers the clients' name lookups. Unset, empty or blank, the relay looks up no names. Any other value is taken as an endpoint: `webvpnd` asks neither the host's own resolver nor a plain DNS server. |
| `WEBVPN_MAX_SOCKETS_PER_SESSION` | `4096` | Sockets one session may hold at once. |
| `WEBVPN_MAX_SESSIONS` | `1024` | Sessions the relay holds at once. |
| `WEBVPN_MAX_SOCKETS` | `65536` | Sockets the relay holds at once, across sessions. The program raises its open-files limit, and warns when the limit stays under this. |
| `WEBVPN_MAX_HELD_UPLOAD_BYTES` | `1073741824` | The most client upload, in bytes, the relay lets its sessions leave unread, across all of them: what clients sent that the relay has not passed on yet. A WebTransport session keeps 1 MiB outside it, takes about 3 MiB of it once it uploads, and up to 63 MiB with sockets whose destination stopped reading, and keeps what it was granted until it ends or its client has uploaded that much again, also while it is idle. A WebSocket session takes what it holds, up to 72 MiB (its 64 MiB pool, 4 MiB control stream and 4 MiB of datagrams), and the UDP packets a session holds queued count too, up to 1 MiB; those are counted after the fact, about every 300 ms, so the count can pass the budget by what the WebSocket sessions hold until each one's next look over its share, and by the UDP packets queued. When it is short, because a raise waits or the count is over it, a session over its share, this divided by the sessions that take any or wait, has sockets reset, also while the count sits at the budget. A WebTransport session is closed only when its window is more than one stream window, 4 MiB, so more than 3 MiB of this, and it stays over its share for about 3 seconds, also when its sockets were already reset: the window granted counts, not what was sent. One whose window is 4 MiB or less is never closed for it. Set it to about 3 MiB for each open session that has uploaded, plus up to 64 MiB for each one expected to keep 13 or more sockets backlogged. When it is spent, later uploads are not refused: their sessions keep the 1 MiB window, which is slower on a long path, and a backlogged socket then holds up the session's other uploads sooner. `webvpn_held_upload_waiting_sessions` counts the sessions whose raise waits: above 0 for long, with `webvpn_held_upload_bytes` near this, the budget is small for the load, and when `webvpn_held_upload_resets_total` does not rise with it, windows that only uploads give back hold the budget. It cannot be turned off, only set high, and 0 is refused. The process takes more memory than this counts, so leave room. |
| `WEBVPN_ALLOW_PRIVATE_TARGETS` | `false` | Lets clients reach private, local and reserved addresses. For a relay on a network you trust. |
| `WEBVPN_MIN_BIND_PORT` | `1024` | The lowest port a client may bind. Port 0, any free port, always passes. |
| `WEBVPN_CREDENTIALS` | none | When it holds one or more credentials, a client must present one of them before it opens a socket. Unset, empty or only white space, the relay is open to every client. |
| `WEBVPN_IP_DEVICE` | none | The TUN device IP tunnels go through, which a setup step made for the relay's user (see `ip-tunnel-setup.sh`). Unset, the relay carries no tunnels. Linux only. |
| `WEBVPN_IP_POOL` | none | The device's IPv4 network, such as `198.18.0.0/28`. Required with `WEBVPN_IP_DEVICE`, refused without it. Linux only. |
| `WEBVPN_MAX_TUNNEL_PACKETS_PER_SECOND` | `20000` | The packets one IP tunnel takes from its client each second. `0` lifts the ceiling. Linux only. |
| `WEBVPN_MAX_TUNNELS_PER_SESSION` | `1` | The IP tunnels one session may hold at once, at least 1. Each is also one of its sockets. Linux only. |
| `WEBVPN_IP_PORTS` | none | The tunnels' public ports, a range written `first-last` such as `20000-20103` for the 13 tunnel addresses of a `/28` pool, which the setup step maps with the same setting. Each tunnel address holds its block of them (see `ip-tunnel-setup.sh`), and the range ends with the last address's block, at `first + addresses * WEBVPN_IP_PORTS_PER_TUNNEL - 1`: a pool with more tunnel addresses than blocks, or a range that ends anywhere else, stops the program at start, with the port it must end at. Needs an IPv4 address in `WEBVPN_OWN_ADDRESSES`, which tunnels are told as the public one. Refused when it reaches 49152, where a client's stack takes the ports of its own connections, holds `WEBVPN_WEBTRANSPORT_PORT`, `WEBVPN_WEBSOCKET_PORT` or `WEBVPN_HTTP_PORT`, or starts under `WEBVPN_MIN_BIND_PORT`. Unset, tunnels have none. Linux only. |
| `WEBVPN_IP_PORTS_PER_TUNNEL` | `8` | The size of a tunnel address's block of public ports, the same as the setup step's. Linux only. |
| `WEBVPN_IP_OTHER_PORTS` | none | The public ports of the other relays on the same host, as during a rollout: ranges written `first-last` and separated by commas, such as `31000-31039`, each the other relay's `WEBVPN_IP_PORTS`, up to the end of its last tunnel address's block for a relay of an earlier version. The relay binds no client socket there and drops a tunnel's packet from one of them. When the other relay and its setup are of this version, its users reach that relay's tunnels there at the own address. An earlier setup maps its ports only for packets from outside the host, so until that relay stops, a client's TCP connection there reaches the host itself. It dials every listed port from the host for a client's TCP connection to its own IPv4 address, so list only ports a setup of the host maps: a port that none maps leads to whatever program of the host listens on it. Refused when a range overlaps `WEBVPN_IP_PORTS`, reaches 49152, holds `WEBVPN_WEBTRANSPORT_PORT`, `WEBVPN_WEBSOCKET_PORT` or `WEBVPN_HTTP_PORT`, or starts under `WEBVPN_MIN_BIND_PORT`. Linux only. |
| `WEBVPN_DRAIN_SECONDS` | `5` | On SIGTERM or SIGINT the relay takes no new session and tells the open ones it is stopping. They keep their sockets this long, then the relay closes them and the program exits with code 0. |

## IP tunnels

On Linux the relay can carry whole IP packets through a TUN device: a privileged setup step makes the device and the
host's rules, and the relay opens it with no privilege. [IP tunnels](https://webvpn.dev/docs/running-a-relay/#ip-tunnels)
in the guide explains both halves and the setup script. The setup step gives a tunnel's connection that does not leave
from one of its public ports a source port of 61000 to 65535, above the host's local port range, and refuses a local
port range that reaches 61000. A relay with IP tunnels or `WEBVPN_IP_OTHER_PORTS` binds no client socket on those
ports, and answers `ADDRESS_IN_USE`. An upgrade from an earlier version changes settings of both halves: see
[upgrading](https://webvpn.dev/docs/running-a-relay/#upgrading-from-an-earlier-version).

`sh crates/webvpnd/tests/ip-tunnel.sh`, from the repository's root, runs IP tunnels over a real TUN device and a real
network, in namespaces of its own, with no change to the host. When a check fails, it prints the relay's log and
counters, the connections the kernel tracks, the rules and the neighbours. Set `WEBVPN_TEST_CAPTURE` to a directory to
also capture every interface the tunnels' packets cross there, with tcpdump:

```sh
WEBVPN_TEST_CAPTURE=target/ip-tunnel-capture sh crates/webvpnd/tests/ip-tunnel.sh
```

## On macOS

The relay builds, serves and passes its tests on macOS too. A client can see these differences there:

- A UDP socket bound to one address, not to `0.0.0.0` or `::`, comes out of a disconnect, or of a connect while it already has a peer, on another address, since macOS puts the unspecified address back. The relay answers the request, then ends the socket with `Closed` and `ADDRESS_NOT_AVAILABLE`.
- A connect that fails on a UDP socket that already has a peer leaves the socket with no peer, where Linux keeps the one it had.
- A TTL of 0 is accepted, where Linux refuses it.
- IP tunnels are not available, and their settings stop the program at start.
- Over the WebSocket, connections get neither the 128 KiB bound on what waits unsent nor the 2 MiB receive window, so a large download can hold up the session's other sockets longer than on Linux.
