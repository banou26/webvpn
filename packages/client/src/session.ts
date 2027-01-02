import type { Carrier, CloseInfo, Context, Opened, Opens, Owner, Request, SocketStream } from './context.js'
import type { IpTunnel } from './ip.js'
import type { TcpListener } from './listener.js'
import type { Address, ClientFrame, RelayFrame, RelayPacket } from './protocol/index.js'
import type { TcpSocket } from './tcp.js'
import type { UdpSocket } from './udp.js'

import { closeError, concat, EMPTY, framed, noop, ok, readU32, unexpected, WebVpnError, within } from './context.js'
import { dnsQuery } from './dns.js'
import { ipTunnel } from './ip.js'
import { tcpListener } from './listener.js'
import {
  CloseCode,
  compatible,
  decodeRelayFrame,
  decodeUdpPacket,
  encodeClientPacket,
  ErrorCode,
  Feature,
  hello,
  MAX_CLIENT_FRAME_BYTES,
  ProtocolError,
} from './protocol/index.js'
import { tcpSocket } from './tcp.js'
import { udpSocket } from './udp.js'

const AGENT = '@webvpn/client'

// the relay answers a lookup within 5 seconds and every other request but a connect at once (spec/protocol.md,
// Limits), so the client waits longer and reads the relay's own answer rather than giving up first
const REQUEST_TIMEOUT_MS = 10_000
// the relay answers a connect within 10 seconds (spec/protocol.md, Limits), the same way
const CONNECT_TIMEOUT_MS = 12_000
// A page that stood still or slept runs the timers that are due before it reads what came meanwhile. So the last second
// of a request is a timer of its own, in which such a page still reads its answer.
const LAST_SECOND_MS = 1000
// a WebTransport session can be ready and then never deliver its control stream (seen on Firefox)
const SETUP_TIMEOUT_MS = 4000

const UNCLAIMED_STREAM_MS = 30_000
const RETIRED_SOCKET_MS = 30_000
const RETIRED_SOCKET_MAX = 4096
const LATE_REPLY_MS = 60_000
const LATE_REPLY_MAX = 512

const FRAME_HEADER_BYTES = 5
// the sockets one `pace` lists at most: what a client frame holds after its three fields
const PACE_SOCKETS = (MAX_CLIENT_FRAME_BYTES - 12) / 4

const CLOSES = { tcp: 'tcpClose', listener: 'tcpUnlisten', udp: 'udpClose', ip: 'ipClose' } as const

/**
 * One session with a relay, over WebTransport or the WebSocket mux, from `connect`. Every request rejects with a
 * `WebVpnError`: the relay's own refusal, `UNSUPPORTED` for a feature the relay's hello did not offer (the request
 * is then never sent), `TIMED_OUT` when the relay gave no answer in 10 seconds (12 for a connect), and once the
 * session is closed, the session's `CloseCode` as its `closeCode`, with `CAPACITY` for `SESSION_LIMIT` and
 * `HELD_UPLOAD`, `UNSUPPORTED` for `VERSION_MISMATCH` and `OTHER` for any other code. An address, a port or a name that
 * no request can carry rejects with a `TypeError`. Closing the session ends every socket it holds.
 */
export type Session = {
  carrier: 'webtransport' | 'websocket',
  /** The `Feature` bits of the relay's hello. */
  features: number,
  /**
   * Resolves when the session ended, with a `CloseCode` and a reason: the relay's `bye` when it said one, else the
   * carrier's close, else `LOST` for a carrier that ended with no code. A lost network ends a WebTransport session
   * after about 30 seconds. A WebSocket finds out only after minutes, so there a request that timed out ends the
   * session, with `PROTOCOL_ERROR`, when nothing came from the relay since it was sent. That can also be a request
   * that waits behind more datagrams than a slow line carries in that time. Never rejects.
   */
  closed: Promise<CloseInfo>,
  /** Resolves when the relay says it is about to stop. The sockets keep working; new ones belong on a new session. */
  draining: Promise<void>,
  /** Presents a credential; a refusal leaves the session as it was. Needs the `AUTH` feature. */
  authenticate: (credential: Uint8Array) => Promise<void>,
  /** Returns the session to no identity. Needs the `AUTH` feature. */
  clearAuth: () => Promise<void>,
  /**
   * The most the relay sends the client a second from now on, 0 for no limit: over everything the session holds, or with
   * a `group`, a number of the caller's own but 0, over the sockets of that group, which `sockets` join by their ids. A
   * group lasts as long as its sockets, and a socket is in one group at most. What the client sends is its own to hold
   * back. Rejects with `RangeError` for a number that is not a whole one from 0 to 4294967295, and for `sockets` with no
   * `group` to join. Needs the `PACE` feature.
   */
  pace: (options: { bytesPerSecond: number, group?: number, sockets?: readonly number[] }) => Promise<void>,
  /** Connects to an address, or to the first A record of a name, which the relay looks up (the `DNS` feature). */
  tcpConnect: (target: Address | { name: string, port: number }) => Promise<TcpSocket>,
  /** Listens for connections on the relay. Port 0 takes a free port. Needs the `LISTEN` feature. */
  tcpListen: (local: Address) => Promise<TcpListener>,
  /** Binds a UDP socket on the relay. Port 0 takes a free port. */
  udpBind: (local: Address) => Promise<UdpSocket>,
  /** Puts a whole DNS message to the relay's resolver and returns its whole answer. Needs the `DNS` feature. */
  lookup: (query: Uint8Array) => Promise<Uint8Array>,
  /**
   * Opens an IP tunnel, which carries whole IP packets for a program that brings its own network stack. Resolves once
   * the tunnel's stream arrived, and rejects with `NO_STREAM` when it did not in 30 seconds. Needs the `IP` feature.
   * The request is sent only once the relay answered every tunnel close sent before it, since the relay counts a
   * tunnel until then.
   */
  ipOpen: () => Promise<IpTunnel>,
  /** Closes the session with `NORMAL`. */
  close: () => void,
}

// keeps the map in stamping order, so the oldest entries go first once they outlive `ms` or outnumber `max`
const remember = <V extends { at: number }>(map: Map<number, V>, key: number, value: V, ms: number, max: number) => {
  map.delete(key)
  map.set(key, value)
  for (const [old, { at }] of map) {
    if (value.at - at <= ms && map.size <= max) break
    map.delete(old)
  }
}

const opened = (reply: RelayPacket): Opened => {
  if (reply.type !== 'socket') throw unexpected(reply)
  return reply
}

const connected = (reply: RelayPacket) => {
  const socket = opened(reply)
  if (!socket.remote) throw unexpected(reply)
  return { ...socket, remote: socket.remote }
}

const dispose = ({ reader, writable }: Omit<SocketStream, 'head'>) => {
  reader.cancel().catch(noop)
  writable?.abort().catch(noop)
}

/**
 * Runs a session on `carrier`: reads the relay's hello from the first stream the relay opens, answers with the
 * client's, and serves requests from then on. Rejects, with the carrier closed, when the relay's version does not
 * suit (`VERSION_MISMATCH`), when the relay closes the session in its setup (the error's `closeCode` says why, as
 * `SESSION_LIMIT` for a full relay), when the setup breaks the protocol, ends, or does not finish within 4 seconds.
 */
export const openSession = async (carrier: Carrier, options: { agent?: string } = {}): Promise<Session> => {
  let ended: WebVpnError | undefined
  // Set by the first frame after the hello. A request with no answer on a session that read nothing since, or nothing
  // since the request on a carrier that counts its messages, is a session that is stuck, not one slow target.
  let heard = false
  const pending = new Map<number, { settle: (reply: RelayPacket) => void, fail: (error: WebVpnError) => void }>()
  const late = new Map<number, { at: number, opens?: Opens }>()
  const retired = new Map<number, { at: number }>()
  const parked = new Map<number, { stream: SocketStream, timer: ReturnType<typeof setTimeout> }>()
  const claims = new Map<number, { resolve: (stream: SocketStream) => void, reject: (error: WebVpnError) => void }>()
  const owners = new Map<number, Owner>()
  const peerResets = new Map<number, (bytes: number) => void>()
  let announceDraining!: () => void
  const draining = new Promise<void>((resolve) => { announceDraining = resolve })
  let lastId = 0

  const end = (info: CloseInfo) => {
    if (ended) return
    ended = closeError(info)
    for (const { fail } of pending.values()) fail(ended)
    for (const { reject } of claims.values()) reject(ended)
    for (const { stream, timer } of parked.values()) {
      clearTimeout(timer)
      dispose(stream)
    }
    for (const owner of [...owners.values()]) owner.end()
    for (const map of [pending, claims, parked, owners, peerResets, late, retired]) map.clear()
  }
  carrier.closed.then(end)
  const fail = (code: number, reason: string) => carrier.close(code, reason)

  const incoming = carrier.incoming.getReader()
  const setup = async () => {
    const { value: control } = await incoming.read()
    if (!control) throw new WebVpnError(ErrorCode.OTHER, 'the relay opened no control stream')
    const reader = control.readable.getReader()
    const take = framed(decodeRelayFrame)
    const backlog: RelayFrame[] = []
    const next = async () => {
      while (!backlog.length) {
        const { value, done } = await reader.read()
        if (done) return undefined
        backlog.push(...take(value).map(({ packet }) => packet))
      }
      return backlog.shift()
    }
    const relayHello = await next()
    if (relayHello?.type === 'bye') {
      fail(relayHello.code, relayHello.reason)
      throw closeError(relayHello)
    }
    if (relayHello?.type !== 'hello') throw new ProtocolError('the relay did not start with its hello')
    if (!compatible(relayHello)) {
      const reason = `the relay speaks WebVPN ${relayHello.major}.${relayHello.minor}`
      fail(CloseCode.VERSION_MISMATCH, reason)
      throw closeError({ code: CloseCode.VERSION_MISMATCH, reason })
    }
    const writer = control.writable.getWriter()
    const agreed = carrier.releaseStream ? relayHello.features & Feature.SOCKET_END : 0
    await writer.write(encodeClientPacket(hello(agreed, options.agent ?? AGENT)))
    return { next, writer, features: relayHello.features, agreed }
  }
  const { next, writer, features, agreed } = await within(
    Promise.race([setup(), carrier.closed.then((info) => { throw closeError(info) })]),
    SETUP_TIMEOUT_MS,
    ErrorCode.TIMED_OUT,
    'the relay did not finish the session setup in time',
  ).catch((error: unknown) => {
    fail(CloseCode.PROTOCOL_ERROR, error instanceof Error ? error.message : 'the session setup failed')
    throw error
  })

  const nextId = () => {
    do lastId = (lastId + 1) >>> 0
    while (pending.has(lastId) || late.has(lastId))
    return lastId
  }

  // the deadline is armed and the id registered before the bytes are written, so no reply can slip past its waiter
  const request: Context['request'] = (packet, take, { timeoutMs = REQUEST_TIMEOUT_MS, opens } = {}) =>
    new Promise((resolve, reject) => {
      if (ended) return reject(ended)
      const id = nextId()
      const frame = encodeClientPacket({ ...packet, id } as ClientFrame)
      if (frame.byteLength - FRAME_HEADER_BYTES > MAX_CLIENT_FRAME_BYTES) {
        return reject(new WebVpnError(ErrorCode.OTHER, `a request holds at most ${MAX_CLIENT_FRAME_BYTES} bytes`))
      }
      const before = carrier.heard?.()
      const giveUp = () => {
        pending.delete(id)
        remember(late, id, { at: Date.now(), opens }, LATE_REPLY_MS, LATE_REPLY_MAX)
        const stuck = carrier.heard ? carrier.heard() === before : !heard
        // before the caller hears, who may ask again at once: on another session then
        if (stuck) fail(CloseCode.PROTOCOL_ERROR, 'the relay answers nothing')
        reject(new WebVpnError(ErrorCode.TIMED_OUT, `the relay did not answer in ${timeoutMs} ms`))
      }
      let timer = setTimeout(() => { timer = setTimeout(giveUp, LAST_SECOND_MS) }, timeoutMs - LAST_SECOND_MS)
      pending.set(id, {
        settle: (reply) => {
          clearTimeout(timer)
          if (reply.type === 'error') return reject(new WebVpnError(reply.code, reply.message))
          try {
            resolve(take(reply))
          } catch (error) {
            reject(error)
          }
        },
        fail: (error) => {
          clearTimeout(timer)
          reject(error)
        },
      })
      writer.write(frame).catch(() => fail(CloseCode.PROTOCOL_ERROR, 'the control stream failed'))
    })

  const isRetired = (socket: number) => Date.now() - (retired.get(socket)?.at ?? -Infinity) <= RETIRED_SOCKET_MS

  const retire = (socket: number) => {
    if (ended) return
    const held = parked.get(socket)
    if (held) {
      clearTimeout(held.timer)
      dispose(held.stream)
    }
    claims.get(socket)?.reject(new WebVpnError(ErrorCode.OTHER, 'the socket closed'))
    parked.delete(socket)
    claims.delete(socket)
    remember(retired, socket, { at: Date.now() }, RETIRED_SOCKET_MS, RETIRED_SOCKET_MAX)
  }

  // settles once every ipClose sent so far did; `then` keeps its value flat, so a long chain holds no nested results
  let ipClosing: Promise<unknown> = Promise.resolve()
  const closingIp = (asked: Promise<unknown>) => { ipClosing = Promise.allSettled([ipClosing, asked]).then(noop) }

  const release = (opens: Opens, socket: number) => {
    retire(socket)
    const asked = request({ type: CLOSES[opens], socket }, ok)
    asked.catch(noop)
    if (opens === 'ip') closingIp(asked)
  }

  const claim = (socket: number, timeoutMs?: number) => {
    if (ended) return Promise.reject(ended)
    const held = parked.get(socket)
    if (held) {
      clearTimeout(held.timer)
      parked.delete(socket)
      return Promise.resolve(held.stream)
    }
    const arrival = new Promise<SocketStream>((resolve, reject) => claims.set(socket, { resolve, reject }))
    if (timeoutMs === undefined) return arrival
    const message = 'the relay did not open the socket\'s stream in time'
    return within(arrival, timeoutMs, ErrorCode.NO_STREAM, message).catch((error: unknown) => {
      claims.delete(socket)
      throw error
    })
  }

  // a stream may come before or after the reply that names its socket: one whose socket nobody claimed yet waits here
  const arrive = (socket: number, stream: SocketStream) => {
    if (ended || isRetired(socket)) return dispose(stream)
    const claimed = claims.get(socket)
    if (claimed) {
      claims.delete(socket)
      return claimed.resolve(stream)
    }
    const previous = parked.get(socket)
    if (previous) {
      clearTimeout(previous.timer)
      dispose(previous.stream)
    }
    const timer = setTimeout(() => {
      parked.delete(socket)
      dispose(stream)
    }, UNCLAIMED_STREAM_MS)
    parked.set(socket, { stream, timer })
  }

  // the 4 bytes of the id can come split across reads
  const readId = async (readable: ReadableStream<Uint8Array>, writable?: WritableStream<Uint8Array>) => {
    const reader = readable.getReader()
    let head = EMPTY
    try {
      while (head.byteLength < 4) {
        const { value, done } = await reader.read()
        if (done) return dispose({ reader, writable })
        head = concat(head, value)
      }
    } catch {
      return dispose({ reader, writable })
    }
    arrive(readU32(head), { head: head.subarray(4), reader, writable })
  }

  const acceptStreams = async <T>(reader: ReadableStreamDefaultReader<T>, accept: (stream: T) => void) => {
    try {
      for (let read = await reader.read(); !read.done; read = await reader.read()) accept(read.value)
    } catch {}
  }
  acceptStreams(incoming, ({ readable, writable }) => readId(readable, writable))
  acceptStreams(carrier.incomingUni.getReader(), (readable) => readId(readable))
  if (carrier.datagrams) {
    acceptStreams(carrier.datagrams.getReader(), (datagram) => {
      try {
        const packet = decodeUdpPacket(datagram)
        owners.get(packet.socket)?.packet?.(packet)
      } catch {}
    })
  }

  const reply = (packet: RelayPacket & { id: number }) => {
    const waiting = pending.get(packet.id)
    if (waiting) {
      pending.delete(packet.id)
      return waiting.settle(packet)
    }
    const given = late.get(packet.id)
    if (!given) return
    late.delete(packet.id)
    // a socket opened for a request that already gave up is closed, since nobody holds it
    if ((packet.type === 'socket' || packet.type === 'ipTunnel') && given.opens) release(given.opens, packet.socket)
  }

  const notify = (socket: number, packet: RelayPacket) => {
    const owner = owners.get(socket)
    if (owner) return owner.notice(packet)
    // a connection a listener accepted as it closed
    if (packet.type === 'accepted') release('tcp', packet.socket)
  }

  const readControl = async () => {
    try {
      for (let packet = await next(); packet; packet = await next()) {
        heard = true
        switch (packet.type) {
          case 'ok':
          case 'error':
          case 'socket':
          case 'dnsAnswer':
          case 'ipTunnel':
            reply(packet)
            break
          case 'accepted':
          case 'acceptRefused':
            notify(packet.listener, packet)
            break
          case 'closed':
            notify(packet.socket, packet)
            break
          case 'peerReset':
            peerResets.get(packet.socket)?.(packet.bytes)
            break
          case 'draining':
            announceDraining()
            break
          // the last frame: closing the carrier with its code and reason makes them the session's
          case 'bye':
            return fail(packet.code, packet.reason)
        }
      }
      fail(CloseCode.PROTOCOL_ERROR, 'the relay ended the control stream')
    } catch (error) {
      fail(CloseCode.PROTOCOL_ERROR, error instanceof ProtocolError ? error.message : 'the control stream failed')
    }
  }
  readControl()

  const context: Context = {
    carrier,
    canStopDownload: Boolean(agreed & Feature.SOCKET_END && features & Feature.TCP_STOP),
    canBoundDownload: carrier.kind === 'webtransport' && Boolean(features & Feature.TCP_WINDOW),
    request,
    claim,
    retire,
    release,
    closingIp,
    own: (socket, owner) => {
      owners.set(socket, owner)
      return () => {
        if (owners.get(socket) === owner) owners.delete(socket)
      }
    },
    onPeerReset: (socket, told) => {
      // The mux delivers the reset after the data. A watch here would hold every socket that its page let go of
      // with more unread than the client reads ahead.
      if (!(agreed & Feature.SOCKET_END)) return noop
      peerResets.set(socket, told)
      return () => { peerResets.delete(socket) }
    },
    ended: () => ended,
    unread: { bytes: 0 },
    spareUnread: 8 * 1024 * 1024,
  }

  const offered = (bit: number, what: string) => {
    if (!(features & bit)) throw new WebVpnError(ErrorCode.UNSUPPORTED, `the relay does not take ${what}`)
  }

  return {
    carrier: carrier.kind,
    features,
    closed: carrier.closed,
    draining,
    authenticate: async (credential) => {
      offered(Feature.AUTH, 'credentials')
      await request({ type: 'auth', credential }, ok)
    },
    clearAuth: async () => {
      offered(Feature.AUTH, 'credentials')
      await request({ type: 'authClear' }, ok)
    },
    pace: async ({ bytesPerSecond, group = 0, sockets = [] }) => {
      offered(Feature.PACE, 'a pace')
      // on the wire any other value would be another number, 0 among them: no limit, the whole session, or its first
      // socket
      if ([bytesPerSecond, group, ...sockets].some((value) => value !== value >>> 0)) {
        throw new RangeError('a pace takes whole numbers from 0 to 4294967295')
      }
      // the relay would pace the whole session and leave the sockets out
      if (!group && sockets.length) throw new RangeError('a pace of some sockets takes a group other than 0')
      const asked = []
      // all sent at once, so that a later pace is the last the relay reads
      for (let from = 0; from === 0 || from < sockets.length; from += PACE_SOCKETS) {
        asked.push(request({ type: 'pace', group, bytesPerSecond, sockets: sockets.slice(from, from + PACE_SOCKETS) }, ok))
      }
      await Promise.all(asked)
    },
    tcpConnect: async (target) => {
      let packet: Request = { type: 'tcpConnect', remote: target as Address }
      if ('name' in target) {
        offered(Feature.DNS, 'names')
        packet = { type: 'tcpConnectName', port: target.port, query: dnsQuery(target.name, 'A') }
      }
      return request(packet, (reply) => tcpSocket(context, connected(reply)), { timeoutMs: CONNECT_TIMEOUT_MS, opens: 'tcp' })
    },
    tcpListen: async (local) => {
      offered(Feature.LISTEN, 'listeners')
      return request({ type: 'tcpListen', local }, (reply) => tcpListener(context, opened(reply)), { opens: 'listener' })
    },
    udpBind: (local) => request({ type: 'udpBind', local }, (reply) => udpSocket(context, opened(reply)), { opens: 'udp' }),
    lookup: async (query) => {
      offered(Feature.DNS, 'names')
      return request({ type: 'dnsQuery', query }, (reply) => {
        if (reply.type !== 'dnsAnswer') throw unexpected(reply)
        return reply.answer
      })
    },
    ipOpen: async () => {
      offered(Feature.IP, 'IP tunnels')
      await ipClosing
      return request({ type: 'ipOpen' }, (reply) => ipTunnel(context, reply), { opens: 'ip' })
    },
    close: () => fail(CloseCode.NORMAL, 'the client closed the session'),
  }
}
