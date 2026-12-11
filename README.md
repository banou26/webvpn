# WebVPN

Real TCP and UDP sockets for a web page, through a relay, over WebTransport with a WebSocket fallback.

- [`spec/protocol.md`](spec/protocol.md): the wire protocol, version 0.1. Version 0 is not stable, apart from
  [what every version keeps](spec/protocol.md#what-every-version-keeps).
- [`spec/vectors/v0.txt`](spec/vectors/v0.txt): the bytes every implementation's tests are checked against.
- [`crates/webvpn-proto`](crates/webvpn-proto): the protocol in Rust, with no I/O and no dependencies.
- [`crates/webvpn-server`](crates/webvpn-server): the relay as a library: sessions, sockets, both carriers, and the policy a relay's operator plugs in. It runs on Linux, macOS and Windows.
- [`crates/webvpnd`](crates/webvpnd): the relay as a program for Linux and macOS, set up by environment variables. The
  [`Dockerfile`](Dockerfile) builds it into an image.
- [`crates/webvpn-stack`](crates/webvpn-stack): the client's TCP/IP stack on smoltcp, built to WebAssembly and bundled into `@webvpn/client/stack`, not published as a crate.
- [`packages/client`](packages/client): `@webvpn/client`, the client for a page or a worker: sessions over WebTransport or the WebSocket mux, with TCP and UDP sockets, listeners, name lookups and IP tunnels.
- [`packages/net`](packages/net) and [`packages/dgram`](packages/dgram): `@webvpn/net` and `@webvpn/dgram`, Node's `net` and `dgram` modules on a session, for code written for Node.
- [`site`](site): the [webvpn.dev](https://webvpn.dev) site, whose protocol page is the spec above.

## Use it

```sh
cargo install webvpnd            # the relay as a program
cargo add webvpn-server          # the relay as a library
npm install @webvpn/client       # the client for a page
npm install @webvpn/net @webvpn/dgram
```

The documentation is at [webvpn.dev](https://webvpn.dev/docs/).

## Work on it

```sh
rustup target add wasm32-unknown-unknown   # the client's build and tests compile crates/webvpn-stack
cargo test
npm install && npm test
```

`sh crates/webvpnd/tests/ip-tunnel.sh` runs IP tunnels over a real network on Linux, in namespaces of its own.
