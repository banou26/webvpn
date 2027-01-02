# webvpn-proto

The [WebVPN](https://webvpn.dev) wire protocol in Rust: the control frames, the UDP data packet, the frame of an IP
tunnel's stream and the WebSocket mux frame of [protocol 0.1](https://webvpn.dev/docs/protocol/). It does no I/O and
has no dependencies: the caller owns the streams and hands bytes in.

A relay or a client of your own encodes and decodes with it. `webvpn-server` is the relay built on it. Its tests check
the codec both ways against the spec's byte vectors, `spec/vectors/v0.txt` in the repository.

To use the optional TCP and UDP stream endings, echo `features::SOCKET_END` in the client's hello when the relay
offers it. Keep reading each stream to the end after asking to close its socket. Use `RelayFrame::decode` to read
`PeerReset`. It returns the other replies and notices as `RelayFrame::Packet`. Code that uses `RelayPacket::decode`
can keep matching the same variants. It sees the new notice as `Unknown` and skips it by its frame length.

With `SOCKET_END` agreed and `features::TCP_STOP` offered, `ClientFrame::TcpStop` ends just a TCP download.
Keep reading through the end of the stream and discard the remaining bytes. Use `ClientFrame::decode` on the relay
to read the request. The original `ClientPacket::decode` still returns `Unknown` with the request id.

With `features::TCP_WINDOW` offered, `ClientFrame::TcpWindow` names the byte a TCP download may reach before it waits.
`ClientFrame::TcpCloseAfter` needs no feature: it closes a socket, and says how many bytes the client wrote on it
before. A relay that does not use that number takes `ClientFrame::into_packet`, which gives the plain `TcpClose`.

Version 0 of the protocol is not stable: a new minor version of this crate may change the wire, apart from
[what every version keeps](https://webvpn.dev/docs/protocol/#what-every-version-keeps).
