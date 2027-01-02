# @webvpn/client

The [WebVPN](https://webvpn.dev) client for a web page or a worker: real TCP connections, listening ports, UDP sockets
and name lookups, through a relay, as Web Streams. It runs over WebTransport, and over a WebSocket where WebTransport
is missing or fails.

It also opens IP tunnels (`session.ipOpen()`) on a relay that offers them, and runs TCP and UDP over a tunnel in a
TCP/IP stack in the page: `import { openStack } from '@webvpn/client/stack'`.

## Use

```sh
npm install @webvpn/client
```

```js
import { connect } from '@webvpn/client'

const session = await connect({ url: 'https://relay.example:4433', webSocketUrl: 'wss://relay.example:8443' })
const socket = await session.tcpConnect({ name: 'example.org', port: 80 })

const writer = socket.writable.getWriter()
await writer.write(new TextEncoder().encode('GET / HTTP/1.0\r\nHost: example.org\r\n\r\n'))
await writer.close()

const reader = socket.readable.getReader()
const decoder = new TextDecoder()
while (true) {
  const { value, done } = await reader.read()
  if (done) break
  console.log(decoder.decode(value))
}
```

A page may leave a socket unread: past 1 MiB the client has the relay wait, and the session's other sockets go on. A
`socket.close()` right behind the last write still delivers what was written. Both have limits, above all on a relay of
an earlier version, and [Open a TCP connection](https://webvpn.dev/docs/using/#open-a-tcp-connection) names them.

[Using it from an app](https://webvpn.dev/docs/using/) is the guide: listening ports, UDP sockets, name lookups,
credentials, more than 99 sockets on one session (`sockets`), and how a session ends. `@webvpn/net` and
`@webvpn/dgram` put Node's `net` and `dgram` modules on a session, for code written for Node.

## What it needs

- A relay to connect to: [run your own](https://webvpn.dev/docs/running-a-relay/).
- A browser with WebTransport or WebSocket. The tests run in Chromium and in Firefox.

Version 0 of the protocol is not stable: a new minor version of this package may change its own interfaces, and the
wire apart from [what every version keeps](https://webvpn.dev/docs/protocol/#what-every-version-keeps).
