# @webvpn/net

Node's `net` module for a web page, with every TCP connection and server on a WebVPN relay through a
`@webvpn/client` session. Code written for Node's `net`, such as a torrent engine or an IRC client, runs in the page
as it is.

## Use

```sh
npm install @webvpn/client @webvpn/net
```

```js
import { connect as openSession } from '@webvpn/client'
import net, { setProvider } from '@webvpn/net'

// the session opens at the first socket, and again once it ended; a session already open is taken too
const open = () => openSession({ url: 'https://relay.example:4433', webSocketUrl: 'wss://relay.example:8443' })
setProvider(open)

const socket = net.connect(6667, 'irc.example')
socket.on('data', (data) => console.log(data.toString()))
socket.write('NICK page\r\n')
```

`createNet(session)` builds a copy of the module of its own, on that session alone. `@webvpn/dgram` given `open` too
shares its session.

## Alias `net` to it

With Vite:

```js
export default {
  resolve: { alias: { net: '@webvpn/net', 'node:net': '@webvpn/net' } },
}
```

webpack and esbuild have the same setting, `resolve.alias` and `alias`. The package brings the browser builds of
`stream` and `events` it needs (`readable-stream` and `events`), so the page needs no Node polyfills for it.

## What it does not have

- IPC paths and file descriptors.
- `server.getConnections`, `maxConnections` and `connections`; `BlockList`, `SocketAddress` and `Stream`; the auto
  family selection settings.
- The `lookup` event, and `connect` options other than `host`, `port`, `family` and `allowHalfOpen`.
- `createServer` options other than `allowHalfOpen`, and `listen` options other than `host` and `port`: `signal`,
  `pauseOnConnect`, `noDelay`, `keepAlive`, `ipv6Only` and the others are ignored. `Socket` and `Server` need `new`.
- A connect to a host name goes to its first IPv4 address. With `family: 6`, or when the name has no IPv4 address and
  `family` is not 4, it goes to its first IPv6 one, as it always does on a stack over a tunnel without IPv4. A `listen`
  takes the IPv4 one alone. The relay looks names up and needs its `DNS` feature for them; a server needs its `LISTEN`
  feature.
- A failed connect to the IPv4 address of a host name names the host in its message, where Node names the address it
  tried, and has no `address`: the relay does not say which address of the name it tried. Only one address is tried, so
  there is no `AggregateError`, which Node gives for a name with several.
- `server.close()` emits `close` once the relay closed the listener, without waiting for the accepted sockets to end.
- `bytesWritten` counts what the relay took, not what waits in the buffer.
- One write that takes longer than the time given to `setTimeout` emits `timeout` though its bytes move: a page does not
  see how far a write is.
- A destroyed socket may connect again at once, as in Node, but what is written before the `close` of its old connection
  is lost, where Node emits an `error`. Write after that `close`, or once connected.
- A socket option the relay refuses emits `error`. `setTypeOfService` keeps the value but does not send it.
- Over the WebSocket, a `for await` loop over a socket reads a few megabytes a second at most: in a page, the stream
  hands it each piece on a timer. A `data` listener and `pipe` have no such limit.
