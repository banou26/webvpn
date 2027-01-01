// loads Node's types for a project that names none in its `types`: this package's types are written with them
/// <reference types="node" preserve="true" />
import type { Session } from '@webvpn/client'
import type * as NodeNet from 'node:net'

import { openOnce } from '@webvpn/client'

import { build } from './net.js'

/**
 * What the module needs of a relay. A `@webvpn/client` `Session` is one as it is. A host name given to `connect` goes
 * to the relay with the connect (the relay's `DNS` feature); one given to `listen`, or whose IPv6 address a `connect`
 * needs, is looked up with `lookup` first.
 */
export type Provider = Pick<Session, 'tcpConnect' | 'tcpListen' | 'lookup'> & {
  closed?: Promise<unknown>,
  draining?: Promise<unknown>,
}

/**
 * A provider, or a function that makes one, so that an app can open its session at the first socket. The function goes
 * to `openOnce` of `@webvpn/client`: it is called at the first call that needs a provider, and again once the session it
 * gave closed or its relay is about to stop. `net` and `dgram` share the session of a function given to both.
 */
export type ProviderSource = Provider | (() => Promise<Provider>)

/**
 * Node's `net` as far as this package has it, typed with Node's own types. Every socket and server reaches the relay
 * through one provider. A socket has no path (IPC) form and no file descriptor; `getConnections`,
 * `maxConnections`, `connections`, `BlockList`, `SocketAddress`, `Stream` and the auto family selection settings are
 * missing, and the classes need `new`.
 */
export type Net = {
  /**
   * Node's `net.Socket`, a Duplex: `connect`, `write`, `end` as a half close, `destroy`, `resetAndDestroy`, the events
   * in Node's order (`connect`, `ready`, `data`, `end`, `finish`, `timeout`, `error`, `close`), `setNoDelay`,
   * `setKeepAlive`, `setTimeout`, `address()`, the local and remote endpoint getters, `bytesRead` and `bytesWritten`,
   * and, beyond Node, `setSendBufferSize` and `setRecvBufferSize`. Unlike Node: `bytesWritten` counts what the relay
   * took, not what waits in the buffer; an option the relay refuses emits an `error`; the type of service is kept but
   * not sent; there is no `lookup` event, and `connect` reads only `host`, `port`, `family` and `allowHalfOpen`; a
   * failed connect to the IPv4 address of a host name names the host in its message where Node names the address it
   * tried, and has no `address`, since the relay does not say which.
   */
  Socket: typeof NodeNet.Socket,
  /**
   * Node's `net.Server`: `listen` on a port, a port and a host (a name is looked up through the relay, for its IPv4
   * address), or an options object, `close`, `address`, and the `listening`, `connection`, `error` and `close` events.
   * The backlog argument is taken and ignored: the relay holds its own. So is every option but `allowHalfOpen` of the
   * server and `host` and `port` of `listen`. Sockets the relay accepted wait in order until they are handed out, and
   * those left when the server closes are closed. Unlike Node, `close` is emitted once the relay closed the listener,
   * without waiting for the accepted sockets to end.
   */
  Server: typeof NodeNet.Server,
  /**
   * Node's `net.connect`: a new `Socket`, connecting. A connect to a host name goes to its first IPv4 address. With
   * `family: 6`, or when the name has no IPv4 address and `family` is not 4, it goes to its first IPv6 one.
   */
  connect: typeof NodeNet.connect,
  /** The same as `connect`. */
  createConnection: typeof NodeNet.createConnection,
  /** Node's `net.createServer`. */
  createServer: typeof NodeNet.createServer,
  /** 4 for an IPv4 address in dotted decimal, 6 for an IPv6 address (a zone is allowed), 0 for anything else. */
  isIP: typeof NodeNet.isIP,
  /** Whether the text is an IPv4 address in dotted decimal, with no leading zero. */
  isIPv4: typeof NodeNet.isIPv4,
  /** Whether the text is an IPv6 address, a zone allowed. */
  isIPv6: typeof NodeNet.isIPv6,
}

const lazy = (source: ProviderSource): (() => Promise<Provider>) =>
  typeof source === 'function' ? () => openOnce(source) : () => Promise.resolve(source)

/** Builds the module for one provider, apart from the module-level one `setProvider` sets. */
export const createNet = (provider: ProviderSource): Net => build(lazy(provider)) as unknown as Net

let current: (() => Promise<Provider>) | undefined

/**
 * Sets the provider of the module-level exports, the ones an app reaches by aliasing `net` to this package. It
 * replaces the one set before for the sockets and servers made from then on. Until it is called, `connect`,
 * `Socket.connect` and `Server.listen` throw.
 */
export const setProvider = (provider: ProviderSource) => {
  current = lazy(provider)
}

const net = build(() => {
  if (!current) throw new Error('no provider is set: call setProvider() from @webvpn/net first')
  return current()
}) as unknown as Net

/** `Net.Socket`, on the provider `setProvider` set. */
export const Socket = net.Socket
/** `Net.Server`, on the provider `setProvider` set. */
export const Server = net.Server
/** `Net.connect`, on the provider `setProvider` set. */
export const connect = net.connect
/** `Net.createConnection`, on the provider `setProvider` set. */
export const createConnection = net.createConnection
/** `Net.createServer`, on the provider `setProvider` set. */
export const createServer = net.createServer
/** `Net.isIP`. */
export const isIP = net.isIP
/** `Net.isIPv4`. */
export const isIPv4 = net.isIPv4
/** `Net.isIPv6`. */
export const isIPv6 = net.isIPv6

/** The module-level exports as one object, for `import net from 'net'`, with `setProvider` and `createNet`. */
export default { ...net, setProvider, createNet }
