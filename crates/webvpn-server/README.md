# webvpn-server

The [WebVPN](https://webvpn.dev) relay as a library. It holds the sessions and the sockets and moves the bytes, over
WebTransport and over a WebSocket. A policy you write decides who may open a session, what a credential means, which
sockets and destinations a session may use, and how fast its bytes move.

- [Embedding the relay](https://webvpn.dev/docs/embedding/) is the guide.
- `examples/embed.rs` is a whole program with a policy of its own.
- `examples/local.rs` is a relay for one person on this computer, over WebTransport with a self-signed certificate.
- [`webvpnd`](https://webvpn.dev/docs/running-a-relay/) is the relay as a program, built on this crate with its
  default policy.

The two carriers are cargo features, `webtransport` and `websocket`, both on by default. The feature `close-capsule`
needs a patched `wtransport` and is off by default. The feature `tun` adds `tun::TunForwarder`, a forwarder for IP
tunnels over a TUN device, on Linux only; elsewhere it adds nothing.

This crate runs on Linux, macOS and Windows, and `webvpnd` on Linux and macOS. A client sees a few things differently on
[macOS](https://webvpn.dev/docs/running-a-relay/#on-macos) and on
[Windows](https://webvpn.dev/docs/embedding/#on-windows), where the program that holds the relay asks the system for
timers of a millisecond.

Version 0 of the protocol is not stable: a new minor version of this crate may change its own interfaces, and the
wire apart from [what every version keeps](https://webvpn.dev/docs/protocol/#what-every-version-keeps).
