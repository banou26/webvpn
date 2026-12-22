// loads Node's types for a project that names none in its `types`: this package's types are written with them
/// <reference types="node" preserve="true" />
import type { Address, Session, UdpSocket } from '@webvpn/client'
import type * as NodeDgram from 'node:dgram'

import { openOnce } from '@webvpn/client'

import { build } from './dgram.js'

/**
 * What the module needs of a relay. A `@webvpn/client` `Session` is one as it is, and so is a stack from `openStack`.
 * A host name given to `bind`, `connect` or `send` is looked up with `lookup`: an A record for a udp4 socket, an AAAA
 * record for a udp6 one. The bind that a `send` or a `connect` before `bind` makes asks `udpBind` for
 * `{ private: true }`, which a stack takes as a private port that only answers reach, and a session does not read.
 */
export type Provider = Pick<Session, 'lookup'> & {
  udpBind: (local: Address, options?: { private?: boolean }) => Promise<UdpSocket>,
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
 * Node's `dgram` as far as this package has it, typed with Node's own types, every socket on one provider. Missing:
 * the `reuseAddr`, `ipv6Only`, buffer size, `lookup` and `signal` options of `createSocket`; `setMulticastInterface`
 * and the source specific memberships are there but do nothing.
 */
export type Dgram = {
  /**
   * Node's `dgram.Socket`: `bind` in its forms, `send` in its forms (with an offset and a length, a list of buffers,
   * to a name, on a connected socket with no address), `connect`, `disconnect`, `close`, `address`, `remoteAddress`,
   * the broadcast, TTL, multicast TTL and loopback, buffer size and membership options, and the `listening`,
   * `message`, `connect`, `error` and `close` events. A `send` or `connect` before `bind` binds to a free port on
   * every address first, and the sends made meanwhile go out in order once it is bound. A datagram over 65507 bytes to
   * IPv4, or 65527 to IPv6, fails with EMSGSIZE as on Linux, and so does one over the `maxPayload` of a stack's
   * socket; one to a family the stack's tunnel does not carry fails with ENETUNREACH, and so does a connect to it, as
   * on a host without a route for that family. Unlike Node: an option set before `bind` emits an `error`, and so does
   * one the relay refuses; the relay closing the socket, or the session ending, emits an `error` when there is a
   * listener for it, then `close`; `close` is emitted once the relay closed the socket; the send queue getters answer
   * 0, and the buffer size getters the last value set.
   */
  Socket: typeof NodeDgram.Socket,
  /** Node's `dgram.createSocket`, from a type or an options object, with an optional `message` listener. */
  createSocket: typeof NodeDgram.createSocket,
}

const lazy = (source: ProviderSource): (() => Promise<Provider>) =>
  typeof source === 'function' ? () => openOnce(source) : () => Promise.resolve(source)

/** Builds the module for one provider, apart from the module-level one `setProvider` sets. */
export const createDgram = (provider: ProviderSource): Dgram => build(lazy(provider)) as unknown as Dgram

let current: (() => Promise<Provider>) | undefined

/**
 * Sets the provider of the module-level exports, the ones an app reaches by aliasing `dgram` to this package. It
 * replaces the one set before for the sockets bound from then on. Until it is called, `bind`, `send` and `connect`
 * throw.
 */
export const setProvider = (provider: ProviderSource) => {
  current = lazy(provider)
}

const dgram = build(() => {
  if (!current) throw new Error('no provider is set: call setProvider() from @webvpn/dgram first')
  return current()
}) as unknown as Dgram

/** `Dgram.Socket`, on the provider `setProvider` set. */
export const Socket = dgram.Socket
/** `Dgram.createSocket`, on the provider `setProvider` set. */
export const createSocket = dgram.createSocket

/** The module-level exports as one object, for `import dgram from 'dgram'`, with `setProvider` and `createDgram`. */
export default { ...dgram, setProvider, createDgram }
