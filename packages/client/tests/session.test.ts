import type { IpTunnel, Session, UdpSocket } from '../src'
import type { ClientFrame, RelayPacket } from '../src/protocol'
import type { FakeRelay, RelayStream } from './relay'

import { setFlagsFromString } from 'node:v8'
import { runInNewContext } from 'node:vm'
import { afterEach, describe, expect, it, vi } from 'vite-plus/test'

import { WebVpnError } from '../src'
import { concat, u32 } from '../src/context'
import { dnsQuery } from '../src/dns'
import {
  CloseCode,
  encodeFramedUdpPacket,
  encodeIpFrame,
  encodeRelayPacket,
  ErrorCode,
  Feature,
  hello,
  MAX_RELAY_FRAME_BYTES,
  ResetCode,
} from '../src/protocol'
import { openSession } from '../src/session'
import { openStack } from '../src/stack'
import { fakeRelay, opened, settle, v4 } from './relay'

const SITE = v4('192.0.2.7', 443)
const RELAY_END = v4('198.51.100.4', 50000)
const ANY = v4('0.0.0.0', 0)
const QUERY = Uint8Array.of(1, 2, 3)

const idOf = (packet: ClientFrame) => (packet as { id: number }).id

/** What a promise settled with, a value or an error, so a rejection is never left unhandled. */
const outcome = <T>(promise: Promise<T>) => promise.then((value) => value, (error: unknown) => error)

/** Lets every callback already due run, however long the chain of promises is. */
const turn = () => new Promise((resolve) => setTimeout(resolve))

const isPending = async (promise: Promise<unknown>) => {
  let pending = true
  promise.then(() => { pending = false }, () => { pending = false })
  await settle()
  return pending
}

const answer = async (relay: FakeRelay, reply: (id: number, packet: ClientFrame) => RelayPacket) => {
  const packet = await relay.next()
  relay.send(reply(idOf(packet), packet))
  return packet
}

const connected = async (relay: FakeRelay, session: Session, socket = 5) => {
  const connecting = session.tcpConnect(SITE)
  const stream = relay.open(socket)
  await answer(relay, (id) => ({ type: 'socket', id, socket, local: RELAY_END, remote: SITE }))
  return { socket: await connecting, stream }
}

const bound = async (relay: FakeRelay, session: Session, socket = 7) => {
  const binding = session.udpBind(ANY)
  await answer(relay, (id) => ({ type: 'socket', id, socket, local: v4('0.0.0.0', 5000) }))
  return binding
}

afterEach(() => {
  vi.useRealTimers()
})

describe('the hello exchange', () => {
  it('answers the relay\'s hello with the client\'s, as its first frame, and keeps the relay\'s features', async () => {
    const { relay, session, clientHello } = await opened(Feature.LISTEN | Feature.DNS)
    expect(clientHello).toEqual(hello(0, 'test client'))
    expect(relay.packets).toHaveLength(1)
    expect(session.features).toBe(Feature.LISTEN | Feature.DNS)
    expect(session.carrier).toBe('webtransport')
  })

  it('echoes only SOCKET_END when offered over WebTransport', async () => {
    const offered = Feature.DNS | Feature.SOCKET_END | 0x1000
    expect((await opened(offered)).clientHello).toEqual(hello(Feature.SOCKET_END, 'test client'))
    expect((await opened(offered, 'websocket')).clientHello).toEqual(hello(0, 'test client'))
  })

  it('closes the session with PROTOCOL_ERROR when the relay does not start with its hello', async () => {
    const relay = fakeRelay()
    relay.start()
    const session = outcome(openSession(relay.carrier))
    relay.send({ type: 'draining' })
    expect(await session).toBeInstanceOf(Error)
    expect((await relay.carrier.closed).code).toBe(CloseCode.PROTOCOL_ERROR)
  })

  it('gives up after 4 seconds without a hello', async () => {
    vi.useFakeTimers()
    const relay = fakeRelay()
    relay.start()
    const session = outcome(openSession(relay.carrier))
    await vi.advanceTimersByTimeAsync(3999)
    expect(await isPending(session)).toBe(true)
    await vi.advanceTimersByTimeAsync(1)
    expect(await session).toMatchObject({ code: ErrorCode.TIMED_OUT })
    expect((await relay.carrier.closed).code).toBe(CloseCode.PROTOCOL_ERROR)
  })

  it('reads a hello split at every byte', async () => {
    const frame = encodeRelayPacket(hello(Feature.DNS, 'a relay with a longer agent'))
    for (let cut = 1; cut < frame.byteLength; cut++) {
      const relay = fakeRelay()
      relay.start()
      const session = openSession(relay.carrier)
      relay.write(frame.subarray(0, cut))
      await settle()
      relay.write(frame.subarray(cut))
      expect((await session).features, `cut at ${cut}`).toBe(Feature.DNS)
    }
  })
})

describe('the session\'s end', () => {
  const BYE = { code: CloseCode.RESTARTING, reason: 'the relay is stopping' }

  it('takes the code and reason of the relay\'s bye over the carrier\'s close that follows it', async () => {
    const { relay, session } = await opened(Feature.DNS)
    const waiting = outcome(session.lookup(QUERY))
    await relay.next()
    relay.send({ type: 'bye', ...BYE })
    await settle()
    // as a browser reports the relay's QUIC close over WebTransport
    relay.close(CloseCode.LOST, 'Connection lost.')
    expect(await session.closed).toEqual(BYE)
    expect(await waiting).toMatchObject({ code: ErrorCode.OTHER, closeCode: CloseCode.RESTARTING })
    expect(await relay.carrier.closed).toEqual(BYE)
  })

  it('takes the carrier\'s code and reason when no bye came', async () => {
    const { relay, session } = await opened()
    relay.close(CloseCode.SESSION_LIMIT, 'full')
    expect(await session.closed).toEqual({ code: CloseCode.SESSION_LIMIT, reason: 'full' })
    expect(await outcome(session.udpBind(ANY))).toMatchObject({ closeCode: CloseCode.SESSION_LIMIT })
  })

  it('keeps HELD_UPLOAD from the relay\'s bye, and rejects the requests in flight with CAPACITY', async () => {
    const { relay, session } = await opened(Feature.DNS)
    const waiting = outcome(session.lookup(QUERY))
    await relay.next()
    const bye = { code: CloseCode.HELD_UPLOAD, reason: 'the session kept more of the budget for upload than its share' }
    relay.send({ type: 'bye', ...bye })
    expect(await session.closed).toEqual(bye)
    expect(await waiting).toMatchObject({ code: ErrorCode.CAPACITY, closeCode: CloseCode.HELD_UPLOAD })
    expect(await outcome(session.udpBind(ANY))).toMatchObject({ code: ErrorCode.CAPACITY, closeCode: 6 })
    expect((await relay.carrier.closed).code).toBe(CloseCode.HELD_UPLOAD)
  })

  it('keeps a code of the relay\'s bye that this package does not name, and rejects requests with OTHER', async () => {
    const { relay, session } = await opened(Feature.DNS)
    const waiting = outcome(session.lookup(QUERY))
    await relay.next()
    relay.send({ type: 'bye', code: 7, reason: 'a code of a later version' })
    expect(await session.closed).toEqual({ code: 7, reason: 'a code of a later version' })
    expect(await waiting).toMatchObject({ code: ErrorCode.OTHER, closeCode: 7 })
  })

  it('reads as LOST when the carrier ended with no code and no bye came', async () => {
    const { relay, session } = await opened(Feature.DNS)
    const waiting = outcome(session.lookup(QUERY))
    await relay.next()
    relay.close(CloseCode.LOST, '')
    expect(await session.closed).toEqual({ code: CloseCode.LOST, reason: '' })
    expect(await waiting).toMatchObject({ code: ErrorCode.OTHER, closeCode: CloseCode.LOST })
  })

  it('rejects a session the relay refuses in its setup with the bye\'s close code, and sends no hello', async () => {
    const relay = fakeRelay()
    relay.start()
    const session = outcome(openSession(relay.carrier))
    relay.send({ type: 'bye', code: CloseCode.SESSION_LIMIT, reason: 'the relay holds as many sessions as it allows' })
    const error = await session
    expect(error).toBeInstanceOf(WebVpnError)
    expect(error).toMatchObject({ code: ErrorCode.CAPACITY, closeCode: CloseCode.SESSION_LIMIT })
    expect((await relay.carrier.closed).code).toBe(CloseCode.SESSION_LIMIT)
    expect(relay.packets).toEqual([])
  })
})

describe('requests', () => {
  it('match their replies by id, in whatever order the replies come', async () => {
    const { relay, session } = await opened(Feature.DNS)
    const first = session.lookup(Uint8Array.of(1))
    const second = session.lookup(Uint8Array.of(2))
    const [a, b] = [await relay.next(), await relay.next()]
    expect(a).toMatchObject({ type: 'dnsQuery', query: Uint8Array.of(1) })
    expect(idOf(a)).not.toBe(idOf(b))
    relay.send({ type: 'dnsAnswer', id: idOf(b), answer: Uint8Array.of(20) })
    relay.send({ type: 'dnsAnswer', id: idOf(a), answer: Uint8Array.of(10) })
    expect(await first).toEqual(Uint8Array.of(10))
    expect(await second).toEqual(Uint8Array.of(20))
  })

  it('reject with the relay\'s code and message when it refuses them', async () => {
    const { relay, session } = await opened()
    const connecting = outcome(session.tcpConnect(SITE))
    const request = await answer(relay, (id) => ({
      type: 'error',
      id,
      code: ErrorCode.CONNECTION_REFUSED,
      message: 'connection refused',
    }))
    expect(request).toEqual({ type: 'tcpConnect', id: idOf(request), remote: SITE })
    const error = await connecting
    expect(error).toBeInstanceOf(WebVpnError)
    expect(error).toMatchObject({ code: ErrorCode.CONNECTION_REFUSED, message: 'connection refused' })
  })

  it('reject after 10 seconds without an answer, and a late answer that opened a socket closes it', async () => {
    vi.useFakeTimers()
    const { relay, session } = await opened()
    await bound(relay, session, 1)
    const late = outcome(session.udpBind(ANY))
    const request = await relay.next()
    await vi.advanceTimersByTimeAsync(9999)
    expect(await isPending(late)).toBe(true)
    await vi.advanceTimersByTimeAsync(1)
    expect(await late).toMatchObject({ code: ErrorCode.TIMED_OUT })

    relay.send({ type: 'socket', id: idOf(request), socket: 2, local: ANY })
    expect(await relay.next()).toMatchObject({ type: 'udpClose', socket: 2 })
    // the session carries on, and a stream for the late socket is dropped
    const stream = relay.open(2)
    await vi.waitFor(() => expect(stream.seen.cancelled).toBe(true))
    const next = bound(relay, session, 3)
    expect((await next).id).toBe(3)
  })

  it('close a session that answered nothing since its hello when one times out', async () => {
    vi.useFakeTimers()
    const { relay, session } = await opened()
    const order: string[] = []
    void session.closed.then(({ code }) => order.push(`closed with ${code}`))
    void session.udpBind(ANY).catch(({ code }: WebVpnError) => order.push(`failed with ${code}`))
    await relay.next()
    await vi.advanceTimersByTimeAsync(9999)
    expect(order).toEqual([])
    await vi.advanceTimersByTimeAsync(1)
    // in this order, so that whoever asks again at once opens another session
    expect(order).toEqual([`closed with ${CloseCode.PROTOCOL_ERROR}`, `failed with ${ErrorCode.TIMED_OUT}`])
  })

  it('wait 12 seconds for a connect, which the relay bounds at 10', async () => {
    vi.useFakeTimers()
    const { relay, session } = await opened()
    await bound(relay, session, 1)
    const connecting = outcome(session.tcpConnect(SITE))
    await relay.next()
    await vi.advanceTimersByTimeAsync(11_999)
    expect(await isPending(connecting)).toBe(true)
    await vi.advanceTimersByTimeAsync(1)
    expect(await connecting).toMatchObject({ code: ErrorCode.TIMED_OUT })
  })

  it('are refused without being sent when they are longer than a relay reads', async () => {
    const { relay, session } = await opened(Feature.AUTH)
    expect(await outcome(session.authenticate(new Uint8Array(5000)))).toMatchObject({ code: ErrorCode.OTHER })
    await settle()
    expect(relay.packets).toHaveLength(1)
  })
})

describe('the control stream', () => {
  it('skips frames of a type the client does not know', async () => {
    const { relay, session } = await opened(Feature.AUTH)
    const cleared = session.clearAuth()
    const request = await relay.next()
    relay.write(Uint8Array.of(0x7f, 0, 0, 0, 3, 1, 2, 3))
    relay.send({ type: 'ok', id: idOf(request) })
    await cleared
  })

  it('resolves draining on the relay\'s notice and keeps serving', async () => {
    const { relay, session } = await opened(Feature.AUTH)
    let drained = false
    session.draining.then(() => { drained = true })
    await settle()
    expect(drained).toBe(false)
    relay.send({ type: 'draining' })
    await vi.waitFor(() => expect(drained).toBe(true))
    const cleared = session.clearAuth()
    await answer(relay, (id) => ({ type: 'ok', id }))
    await cleared
  })

  it('closes the session and rejects every waiting request when it ends', async () => {
    const { relay, session } = await opened(Feature.DNS)
    const waiting = outcome(session.lookup(QUERY))
    await relay.next()
    relay.endControl()
    expect(await waiting).toMatchObject({ code: ErrorCode.OTHER })
    expect(await session.closed).toMatchObject({ code: CloseCode.PROTOCOL_ERROR })
    expect(await outcome(session.lookup(QUERY))).toBeInstanceOf(WebVpnError)
    expect(await outcome(session.udpBind(ANY))).toBeInstanceOf(WebVpnError)
  })

  it('closes the session with PROTOCOL_ERROR on a frame over the limit', async () => {
    const { relay, session } = await opened()
    const header = Uint8Array.of(0x01, 0, 0, 0, 0)
    new DataView(header.buffer).setUint32(1, MAX_RELAY_FRAME_BYTES + 1)
    relay.write(header)
    expect(await session.closed).toMatchObject({ code: CloseCode.PROTOCOL_ERROR })
  })

  // the old wire's desync came from a packet cut inside its last field, read as whole: every cut of a recorded
  // sequence must give the same frames, each exactly once
  it('reads a recorded sequence split at every byte exactly as whole, each frame once', async () => {
    vi.useFakeTimers()
    const LISTENER = v4('0.0.0.0', 4000)
    const sequence = [
      Uint8Array.of(0x7f, 0, 0, 0, 3, 9, 9, 9),
      encodeRelayPacket({ type: 'ok', id: 1 }),
      encodeRelayPacket({ type: 'error', id: 2, code: ErrorCode.LOOKUP_FAILED, message: 'the resolver did not answer' }),
      encodeRelayPacket({ type: 'dnsAnswer', id: 3, answer: Uint8Array.from({ length: 40 }, (_, at) => at) }),
      encodeRelayPacket({ type: 'socket', id: 4, socket: 20, local: LISTENER }),
      encodeRelayPacket({ type: 'accepted', listener: 20, socket: 21, local: LISTENER, remote: SITE }),
      encodeRelayPacket({ type: 'accepted', listener: 20, socket: 22, local: LISTENER, remote: RELAY_END }),
      encodeRelayPacket({ type: 'socket', id: 5, socket: 23, local: ANY }),
      encodeRelayPacket({ type: 'closed', socket: 23, code: ErrorCode.CAPACITY }),
      encodeRelayPacket({ type: 'draining' }),
    ].reduce(concat)
    const pieces = (cut: number) => cut < 0
      ? Array.from(sequence, (byte) => Uint8Array.of(byte))
      : [sequence.subarray(0, cut), sequence.subarray(cut)]

    for (let cut = -1; cut < sequence.byteLength; cut++) {
      const { relay, session } = await opened(Feature.AUTH | Feature.DNS | Feature.LISTEN, 'websocket')
      const auth = session.authenticate(Uint8Array.of(1))
      const failed = outcome(session.lookup(QUERY))
      const looked = session.lookup(QUERY)
      const listening = session.tcpListen(LISTENER)
      const binding = session.udpBind(ANY)
      for (let request = 0; request < 5; request++) await relay.next()
      relay.open(21)
      relay.open(22)
      for (const piece of pieces(cut)) {
        relay.write(piece)
        await settle()
      }

      const at = `cut at ${cut}`
      await auth
      expect(await failed, at).toMatchObject({ code: ErrorCode.LOOKUP_FAILED, message: 'the resolver did not answer' })
      expect(await looked, at).toEqual(Uint8Array.from({ length: 40 }, (_, at) => at))
      const connections = (await listening).connections.getReader()
      expect((await connections.read()).value, at).toMatchObject({ id: 21, remote: SITE })
      expect((await connections.read()).value, at).toMatchObject({ id: 22, remote: RELAY_END })
      expect(await (await binding).closed, at).toEqual({ by: 'relay', code: ErrorCode.CAPACITY })
      await session.draining
      // a frame read twice would claim its socket again, give up after 30 seconds and close it
      await vi.advanceTimersByTimeAsync(30_000)
      expect(relay.packets, at).toHaveLength(6)
      session.close()
    }
  })
})

describe('socket streams', () => {
  it('wait for the reply that names their socket when they come first', async () => {
    const { relay, session } = await opened()
    const connecting = session.tcpConnect(SITE)
    const request = await relay.next()
    relay.open(5).write(Uint8Array.of(1, 2))
    await settle()
    relay.send({ type: 'socket', id: idOf(request), socket: 5, local: RELAY_END, remote: SITE })
    const socket = await connecting
    expect(socket).toMatchObject({ id: 5, local: RELAY_END, remote: SITE })
    expect((await socket.readable.getReader().read()).value).toEqual(Uint8Array.of(1, 2))
  })

  it('are taken by a socket whose reply came first, with an id split across reads', async () => {
    const { relay, session } = await opened()
    const connecting = session.tcpConnect(SITE)
    await answer(relay, (id) => ({ type: 'socket', id, socket: 5, local: RELAY_END, remote: SITE }))
    await settle()
    const stream = relay.open(5, true, Uint8Array.of(0, 0))
    stream.write(Uint8Array.of(0, 5, 7))
    const socket = await connecting
    expect((await socket.readable.getReader().read()).value).toEqual(Uint8Array.of(7))
  })

  it('are dropped after 30 seconds when no socket claims them', async () => {
    vi.useFakeTimers()
    const { relay } = await opened()
    const stray = relay.open(9)
    await vi.advanceTimersByTimeAsync(29_999)
    expect(stray.seen.cancelled).toBe(false)
    await vi.advanceTimersByTimeAsync(1)
    expect(stray.seen).toMatchObject({ cancelled: true, aborted: true })
  })

  it('give up a connect whose stream does not come in 30 seconds, and close its socket', async () => {
    vi.useFakeTimers()
    const { relay, session } = await opened()
    const connecting = outcome(session.tcpConnect(SITE))
    await answer(relay, (id) => ({ type: 'socket', id, socket: 5, local: RELAY_END, remote: SITE }))
    await vi.advanceTimersByTimeAsync(30_000)
    expect(await connecting).toMatchObject({ code: ErrorCode.NO_STREAM })
    expect(await relay.next()).toMatchObject({ type: 'tcpClose', socket: 5 })
  })

  it('are dropped at once for a socket that ended', async () => {
    const { relay, session } = await opened()
    const udp = await bound(relay, session, 7)
    const closing = udp.close()
    await answer(relay, (id) => ({ type: 'ok', id }))
    await closing
    const late = relay.open(7)
    await vi.waitFor(() => expect(late.seen.cancelled).toBe(true))
  })
})

describe('a TCP socket', () => {
  const PIECE = new Uint8Array(64 * 1024)
  const MIB = 1024 * 1024

  const send = async (stream: RelayStream, pieces: number, piece = PIECE) => {
    for (let at = 0; at < pieces; at++) stream.write(piece)
    await turn()
  }

  /** Reads exactly `bytes`, in as many pieces as they come. */
  const take = async (reader: ReadableStreamDefaultReader<Uint8Array>, bytes: number) => {
    for (let left = bytes; left > 0;) {
      const { done, value } = await reader.read()
      expect(done, `${left} of ${bytes} bytes missing`).toBe(false)
      left -= value!.byteLength
      expect(left).toBeGreaterThanOrEqual(0)
    }
    await turn()
  }

  // the bytes the client named to the relay so far, undefined where it took the last one away
  const named = (relay: FakeRelay) =>
    relay.packets.flatMap((packet) => packet.type === 'tcpWindow' ? [packet.bytes] : [])

  it('errors its readable with CONNECTION_RESET when the peer reset the connection', async () => {
    const { relay, session } = await opened()
    const { socket, stream } = await connected(relay, session)
    stream.reset(ResetCode.PEER_RESET)
    const error = await outcome(socket.readable.getReader().read())
    expect(error).toBeInstanceOf(WebVpnError)
    expect(error).toMatchObject({ code: ErrorCode.CONNECTION_RESET })
  })

  it('leaves its stream once it read all the relay counted before the peer\'s reset, and tells of the reset then', async () => {
    const { relay, session } = await opened(Feature.SOCKET_END)
    const { socket, stream } = await connected(relay, session)
    const reader = socket.readable.getReader()
    stream.write(Uint8Array.of(1, 2))
    expect((await reader.read()).value).toEqual(Uint8Array.of(1, 2))
    const reading = reader.read()
    relay.send({ type: 'peerReset', socket: 5, bytes: 3 })
    await settle()
    expect(stream.seen.cancelled).toBe(false)
    stream.write(Uint8Array.of(3))
    expect((await reading).value).toEqual(Uint8Array.of(3))
    await settle()
    expect(stream.seen.cancelled).toBe(true)
    expect(await outcome(reader.read())).toMatchObject({ code: ErrorCode.CONNECTION_RESET })
    stream.breakWrites(new Error('error writing data'))
    expect(await outcome(socket.writable.getWriter().write(Uint8Array.of(1)))).toMatchObject({ code: ErrorCode.CONNECTION_RESET })
  })

  it('knows the last byte before a peer\'s reset past 4 GiB too, where the relay\'s count begins again', async () => {
    const { relay, session } = await opened(Feature.SOCKET_END)
    const { socket, stream } = await connected(relay, session)
    const reader = socket.readable.getReader()
    // only its length is read of a piece that the page waits for
    for (const piece of [{ byteLength: 2 ** 32 } as Uint8Array, Uint8Array.of(1)]) {
      const reading = reader.read()
      stream.write(piece)
      expect((await reading).value).toBe(piece)
    }
    relay.send({ type: 'peerReset', socket: 5, bytes: 1 })
    await settle()
    expect(stream.seen.cancelled).toBe(true)
    expect(await outcome(reader.read())).toMatchObject({ code: ErrorCode.CONNECTION_RESET })
  })

  it('tells of a peer\'s reset that came ahead of its stream, behind the bytes that came with the id', async () => {
    const { relay, session } = await opened(Feature.SOCKET_END)
    const connecting = session.tcpConnect(SITE)
    await answer(relay, (id) => ({ type: 'socket', id, socket: 5, local: RELAY_END, remote: SITE }))
    relay.send({ type: 'peerReset', socket: 5, bytes: 1 })
    await settle()
    const stream = relay.open(5, true, Uint8Array.of(0, 0, 0, 5, 7))
    const reader = (await connecting).readable.getReader()
    expect(stream.seen.cancelled).toBe(true)
    expect((await reader.read()).value).toEqual(Uint8Array.of(7))
    expect(await outcome(reader.read())).toMatchObject({ code: ErrorCode.CONNECTION_RESET })
  })

  it('fails a write with CONNECTION_RESET when the upload fails just ahead of the peer\'s reset', async () => {
    const { relay, session } = await opened()
    const { socket, stream } = await connected(relay, session)
    socket.readable.getReader().read().catch(() => {})
    stream.breakWrites(new Error('error writing data'))
    const written = outcome(socket.writable.getWriter().write(Uint8Array.of(1)))
    await new Promise((resolve) => setTimeout(resolve, 20))
    stream.reset(ResetCode.PEER_RESET)
    expect(await written).toMatchObject({ code: ErrorCode.CONNECTION_RESET })
  })

  it('fails a write with CONNECTION_RESET at once when the peer reset a socket nobody reads', async () => {
    const { relay, session } = await opened()
    const { socket, stream } = await connected(relay, session)
    // more than the client reads ahead
    await send(stream, 20)
    stream.reset(ResetCode.PEER_RESET)
    stream.breakWrites(new Error('error writing data'))
    const started = Date.now()
    const written = outcome(socket.writable.getWriter().write(Uint8Array.of(1)))
    expect(await written).toMatchObject({ code: ErrorCode.CONNECTION_RESET })
    expect(Date.now() - started).toBeLessThan(500)
  })

  it('half closes when its writable closes, and keeps reading', async () => {
    const { relay, session } = await opened()
    const { socket, stream } = await connected(relay, session)
    await socket.writable.close()
    expect(stream.seen.finished).toBe(true)
    stream.write(Uint8Array.of(4))
    stream.finish()
    const reader = socket.readable.getReader()
    expect(await reader.read()).toEqual({ done: false, value: Uint8Array.of(4) })
    expect(await reader.read()).toEqual({ done: true, value: undefined })
  })

  it('drains a closed socket through the last byte and the FIN even while the app holds a reader', async () => {
    const { relay, session } = await opened(Feature.SOCKET_END)
    const { socket, stream } = await connected(relay, session)
    const reader = socket.readable.getReader()
    const closing = socket.close()
    // told to an app that waits for it and reads nothing, too
    expect(await isPending(reader.closed)).toBe(false)
    const request = await relay.next()
    expect(request).toEqual({ type: 'tcpClose', id: idOf(request), socket: 5, bytes: 0 })
    expect(await isPending(closing)).toBe(true)
    expect(stream.seen.cancelled).toBe(false)
    stream.write(new Uint8Array(64 * 1024))
    await settle()
    expect(stream.desiredSize()).toBe(1)
    relay.send({ type: 'ok', id: idOf(request) })
    await closing
    stream.write(Uint8Array.of(1))
    await settle()
    expect(stream.desiredSize()).toBe(1)
    stream.finish()
    expect(await reader.read()).toEqual({ done: true, value: undefined })
    expect(await isPending(socket.reset())).toBe(false)
    // which in Firefox cuts the end of what was written before the close
    expect(stream.seen.aborted).toBe(false)
    // the hello, the connect and the one close
    expect(relay.packets).toHaveLength(3)
  })

  it.for([0, Feature.SOCKET_END, Feature.TCP_STOP])('uses a native stop without both capabilities (features %i)', async (features) => {
    vi.useFakeTimers()
    const { relay, session } = await opened(features)
    const { socket, stream } = await connected(relay, session)
    const reader = socket.readable.getReader()
    const read = reader.read()
    await reader.cancel()
    expect((await read).done).toBe(true)
    await vi.advanceTimersByTimeAsync(1)
    expect(stream.seen.cancelled).toBe(true)
    const writer = socket.writable.getWriter()
    await writer.write(Uint8Array.of(3))
    await writer.close()
    expect(stream.received()).toEqual(Uint8Array.of(3))
    expect(stream.seen.finished).toBe(true)
    expect(relay.packets.map(({ type }) => type)).toEqual(['hello', 'tcpConnect'])
  })

  it('asks the relay to stop a cancelled download and drains only the bytes in flight', async () => {
    vi.useFakeTimers()
    const { relay, session } = await opened(Feature.SOCKET_END | Feature.TCP_STOP)
    const { socket, stream } = await connected(relay, session)
    const reader = socket.readable.getReader()
    const read = reader.read()
    await reader.cancel()
    expect((await read).done).toBe(true)
    await vi.advanceTimersByTimeAsync(1)
    expect(relay.packets.map(({ type }) => type)).toEqual(['hello', 'tcpConnect', 'tcpStop'])
    const stop = await relay.next()
    expect(stop).toEqual({ type: 'tcpStop', id: idOf(stop), socket: 5 })
    relay.send({ type: 'ok', id: idOf(stop) })
    stream.write(Uint8Array.of(9))
    stream.write(Uint8Array.of(8))
    await settle()
    expect(stream.desiredSize()).toBe(1)
    expect(stream.seen.cancelled).toBe(false)
    stream.finish()
    await socket.writable.getWriter().write(Uint8Array.of(7))
    expect(stream.received()).toEqual(Uint8Array.of(7))
    const close = socket.close()
    expect((await answer(relay, (id) => ({ type: 'ok', id }))).type).toBe('tcpClose')
    await close
  })

  it('orders the first upload after a cancelled read behind the stop, without waiting for a timer', async () => {
    vi.useFakeTimers()
    const { relay, session } = await opened(Feature.SOCKET_END | Feature.TCP_STOP)
    const { socket, stream } = await connected(relay, session)
    await socket.readable.cancel()
    const writer = socket.writable.getWriter()
    const upload = Promise.all([writer.write(Uint8Array.of(1)), writer.write(Uint8Array.of(2)), writer.close()])
    const close = socket.close()
    await settle()
    expect(relay.packets.map(({ type }) => type)).toEqual(['hello', 'tcpConnect', 'tcpStop'])
    const stop = await relay.next()
    await vi.advanceTimersByTimeAsync(1)
    expect(stream.received()).toHaveLength(0)
    expect(await isPending(upload)).toBe(true)
    relay.send({ type: 'ok', id: idOf(stop) })
    await upload
    expect(stream.received()).toEqual(Uint8Array.of(1, 2))
    expect(stream.seen.finished).toBe(true)
    const request = await answer(relay, (id) => ({ type: 'ok', id }))
    expect(request).toMatchObject({ type: 'tcpClose', bytes: 2 })
    stream.finish()
    await close
    expect(relay.packets.map(({ type }) => type)).toEqual(['hello', 'tcpConnect', 'tcpStop', 'tcpClose'])
  })

  it('sends an upload that waits for the stop before it closes, however late the relay answers', async () => {
    vi.useFakeTimers()
    const { relay, session } = await opened(Feature.SOCKET_END | Feature.TCP_STOP)
    const { socket, stream } = await connected(relay, session)
    await socket.readable.cancel()
    const write = outcome(socket.writable.getWriter().write(Uint8Array.of(1)))
    const close = socket.close()
    const stop = await relay.next()
    await vi.advanceTimersByTimeAsync(5000)
    expect(relay.packets.map(({ type }) => type)).toEqual(['hello', 'tcpConnect', 'tcpStop'])
    relay.send({ type: 'ok', id: idOf(stop) })
    expect(await answer(relay, (id) => ({ type: 'ok', id }))).toMatchObject({ type: 'tcpClose', bytes: 1 })
    expect(await write).toBeUndefined()
    expect(stream.received()).toEqual(Uint8Array.of(1))
    stream.finish()
    await close
  })

  it('passes on what was written before a cancel and a close of the same turn', async () => {
    const { relay, session } = await opened(Feature.SOCKET_END | Feature.TCP_STOP)
    const { socket, stream } = await connected(relay, session)
    const writer = socket.writable.getWriter()
    const upload = Promise.all([writer.write(Uint8Array.of(1)), writer.write(Uint8Array.of(2))])
    const cancelled = socket.readable.cancel()
    const closing = socket.close()
    expect((await answer(relay, (id) => ({ type: 'ok', id }))).type).toBe('tcpClose')
    stream.finish()
    await Promise.all([upload, cancelled, closing])
    expect(stream.received()).toEqual(Uint8Array.of(1, 2))
  })

  it('drops an upload waiting for the stop when the app resets the socket', async () => {
    vi.useFakeTimers()
    const { relay, session } = await opened(Feature.SOCKET_END | Feature.TCP_STOP)
    const { socket, stream } = await connected(relay, session)
    await socket.readable.cancel()
    const write = outcome(socket.writable.getWriter().write(Uint8Array.of(1)))
    const stop = await relay.next()
    expect(stop.type).toBe('tcpStop')
    const reset = socket.reset()
    expect((await answer(relay, (id) => ({ type: 'ok', id }))).type).toBe('tcpReset')
    stream.finish()
    await reset
    relay.send({ type: 'ok', id: idOf(stop) })
    await vi.advanceTimersByTimeAsync(1)
    expect(await write).toBeInstanceOf(WebVpnError)
    expect(stream.received()).toHaveLength(0)
  })

  it('stops the reader locally if the relay refuses to stop the download', async () => {
    vi.useFakeTimers()
    const { relay, session } = await opened(Feature.SOCKET_END | Feature.TCP_STOP)
    const { socket, stream } = await connected(relay, session)
    await socket.readable.cancel()
    await vi.advanceTimersByTimeAsync(1)
    const request = await answer(relay, (id) => ({ type: 'error', id, code: ErrorCode.UNSUPPORTED, message: 'unsupported' }))
    expect(request.type).toBe('tcpStop')
    await settle()
    expect(stream.seen.cancelled).toBe(true)
    expect(stream.seen.aborted).toBe(false)
  })

  it.for([Feature.SOCKET_END, Feature.SOCKET_END | Feature.TCP_STOP])('drains on cancel with close or reset (features %i)', async (features) => {
    vi.useFakeTimers()
    for (const type of ['close', 'reset'] as const) {
      const { relay, session } = await opened(features)
      const { socket, stream } = await connected(relay, session)
      const resume = stream.holdWrites()
      const write = socket.writable.getWriter().write(Uint8Array.of(1))
      await socket.readable.cancel()
      const closing = socket[type]()
      await vi.advanceTimersByTimeAsync(1)
      expect(stream.seen.cancelled).toBe(false)
      resume()
      await write
      const request = await relay.next()
      expect(request.type).toBe(type === 'reset' ? 'tcpReset' : 'tcpClose')
      stream.write(new Uint8Array(16384))
      await settle()
      expect(stream.desiredSize()).toBe(1)
      stream.finish()
      relay.send({ type: 'ok', id: idOf(request) })
      await closing
    }
  })

  it('asks for a close at once, and still passes on the upload behind it with its queued finish', async () => {
    vi.useFakeTimers()
    const { relay, session } = await opened(Feature.SOCKET_END)
    const { socket, stream } = await connected(relay, session)
    const resume = stream.holdWrites()
    const writer = socket.writable.getWriter()
    const upload = Promise.all([writer.write(Uint8Array.of(1)), writer.write(Uint8Array.of(2)), writer.close()])
    const closing = socket.close()
    // with no timer run
    await settle()
    expect(relay.packets.map(({ type }) => type)).toEqual(['hello', 'tcpConnect', 'tcpClose'])
    relay.send({ type: 'ok', id: idOf(await relay.next()) })
    stream.finish()
    await closing
    expect(stream.received()).toHaveLength(0)
    resume()
    await upload
    expect(stream.received()).toEqual(Uint8Array.of(1, 2))
    expect(stream.seen.finished).toBe(true)
  })

  it('reads the relay\'s reset of code 0 as a clean end', async () => {
    const { relay, session } = await opened()
    const { socket, stream } = await connected(relay, session)
    const reader = socket.readable.getReader()
    stream.reset(ResetCode.CLOSED)
    expect(await reader.read()).toEqual({ done: true, value: undefined })
  })

  it('resets with TcpReset', async () => {
    const { relay, session } = await opened()
    const { socket } = await connected(relay, session)
    const resetting = socket.reset()
    expect(await answer(relay, (id) => ({ type: 'ok', id }))).toMatchObject({ type: 'tcpReset', socket: 5 })
    await resetting
  })

  it('closes where a close and a reset of the same turn come in that order', async () => {
    const { relay, session } = await opened()
    const { socket } = await connected(relay, session)
    const both = [socket.close(), socket.reset()]
    expect((await answer(relay, (id) => ({ type: 'ok', id }))).type).toBe('tcpClose')
    await Promise.all(both)
    expect(relay.packets.map(({ type }) => type)).toEqual(['hello', 'tcpConnect', 'tcpClose'])
  })

  it('tells the relay how far to send as the page stops, reads on and catches up, and nothing while it reads at once', async () => {
    const { relay, session } = await opened(Feature.TCP_WINDOW)
    const { socket, stream } = await connected(relay, session)
    const reader = socket.readable.getReader()
    for (let at = 0; at < 64; at++) {
      const reading = take(reader, PIECE.byteLength)
      stream.write(PIECE)
      await reading
    }
    expect(named(relay)).toEqual([])

    await send(stream, 16)
    expect(named(relay)).toEqual([5 * MIB])
    // what was on its way does not stay in the browser
    await send(stream, 4)
    expect(stream.desiredSize()).toBe(1)
    await take(reader, 8 * PIECE.byteLength)
    expect(named(relay)).toEqual([5 * MIB])
    // a quarter of 1 MiB more may come than did: 1 MiB from what the page took, 76 pieces, less 256 bytes for each that waits
    await take(reader, 4 * PIECE.byteLength)
    const first = 76 * PIECE.byteLength + MIB - 8 * 256
    expect(named(relay)).toEqual([5 * MIB, first])
    await send(stream, 7)
    await take(reader, 4 * PIECE.byteLength)
    expect(named(relay)).toEqual([5 * MIB, first])
    await take(reader, 4 * PIECE.byteLength)
    const second = 84 * PIECE.byteLength + MIB - 7 * 256
    expect(named(relay)).toEqual([5 * MIB, first, second])
    // the last of them, and then the page waits for more
    await take(reader, 7 * PIECE.byteLength)
    const last = 88 * PIECE.byteLength + MIB - 3 * 256
    expect(named(relay)).toEqual([5 * MIB, first, second, last])
    const reading = take(reader, PIECE.byteLength)
    await turn()
    expect(named(relay)).toEqual([5 * MIB, first, second, last, undefined])
    await send(stream, 1)
    await reading
  })

  it('lets more wait each time that the page has to wait for the relay, up to 8 MiB more in a session', async () => {
    const { relay, session } = await opened(Feature.TCP_WINDOW)
    const half = new Uint8Array(MIB / 2)
    const sockets: Awaited<ReturnType<typeof connected>>[] = []
    for (let socket = 5; socket < 13; socket++) sockets.push(await connected(relay, session, socket))
    // how many pieces of half a MiB waited on the next socket each time that its relay was told to wait
    const waited = async (rounds: number) => {
      const { socket, stream } = sockets.shift()!
      const reader = socket.readable.getReader()
      const counts: number[] = []
      for (let round = 0; round < rounds; round++) {
        const before = named(relay).length
        let count = 0
        for (; named(relay).length === before && count < 40; count++) await send(stream, 1, half)
        counts.push(count)
        await take(reader, count * half.byteLength)
        // and then the page waits for the next one
        const reading = take(reader, half.byteLength)
        await send(stream, 1, half)
        await reading
      }
      reader.releaseLock()
      return { counts, socket, stream }
    }
    let first = await waited(5)
    expect(first.counts).toEqual([2, 4, 8, 16, 16])
    expect((await waited(3)).counts).toEqual([2, 4, 4])
    expect((await waited(2)).counts).toEqual([2, 2])
    // the next one may have what it had, however it ends
    for (const way of ['finish', 'fail', 'cancel', 'close', 'reset'] as const) {
      const { socket, stream } = first
      if (way === 'cancel') void socket.readable.cancel()
      if (way === 'close' || way === 'reset') void socket[way]()
      await turn()
      if (way === 'fail') stream.fail(new Error('broken'))
      else if (way !== 'cancel') stream.finish()
      await turn()
      await turn()
      first = await waited(5)
      expect(first.counts, way).toEqual([2, 4, 8, 16, 16])
    }
  })

  // a wait for the end would take from the spare of the session what nothing gives back
  it('asks nothing more of the relay once the peer finished, also as the page catches up', async () => {
    const { relay, session } = await opened(Feature.TCP_WINDOW)
    const { socket, stream } = await connected(relay, session)
    await send(stream, 16)
    expect(named(relay)).toEqual([MIB])
    stream.finish()
    const reader = socket.readable.getReader()
    await take(reader, 16 * PIECE.byteLength)
    expect(await reader.read()).toEqual({ done: true, value: undefined })
    await turn()
    expect(named(relay)).toEqual([MIB])
  })

  it('keeps nothing in memory of what the page has read', async () => {
    const { relay, session } = await opened()
    const { socket, stream } = await connected(relay, session)
    const reader = socket.readable.getReader()
    const passed = async () => {
      const piece = new Uint8Array(1024)
      stream.write(piece)
      expect((await reader.read()).value).toBe(piece)
      return new WeakRef(piece)
    }
    const piece = await passed()
    await turn()
    setFlagsFromString('--expose-gc')
    runInNewContext('gc')()
    expect(piece.deref()).toBeUndefined()
  })

  it('gives what waits in pieces of 256 KiB or a little more, and a piece alone as it came', async () => {
    const { relay, session } = await opened()
    const { socket, stream } = await connected(relay, session)
    const reader = socket.readable.getReader()
    const alone = [Uint8Array.of(0), Uint8Array.of(0)]
    const reads = alone.map(() => reader.read())
    for (const piece of alone) await send(stream, 1, piece)
    for (const [at, read] of reads.entries()) expect((await read).value).toBe(alone[at])
    const joined = [1, 2, 3, 4, 5].map((bytes) => Array<number>(bytes).fill(bytes))
    for (const piece of joined) stream.write(Uint8Array.from(piece))
    await turn()
    expect((await reader.read()).value).toEqual(Uint8Array.from(joined.flat()))
    await send(stream, 5)
    await send(stream, 1, new Uint8Array(300 * 1024))
    await send(stream, 1)
    const lengths: number[] = []
    while (lengths.length < 3) lengths.push((await reader.read()).value!.byteLength / 1024)
    expect(lengths).toEqual([256, 364, 64])
  })

  it.for([
    ['a relay without TCP_WINDOW', Feature.SOCKET_END | Feature.TCP_STOP, 'webtransport'],
    ['the WebSocket mux', Feature.TCP_WINDOW, 'websocket'],
  ] as const)('reads 1 MiB ahead over %s, and on once the page reads, cancels or closes', async ([, features, kind]) => {
    for (const way of ['read', 'cancel', 'close', 'reset'] as const) {
      const { relay, session } = await opened(features, kind)
      const { socket, stream } = await connected(relay, session)
      await send(stream, 40)
      // the rest stays on the relay's side of the stream
      expect(stream.desiredSize()).toBe(1 - 24)
      const other = await connected(relay, session, 6)
      other.stream.write(Uint8Array.of(9))
      expect((await other.socket.readable.getReader().read()).value).toEqual(Uint8Array.of(9))

      if (way === 'read') {
        await take(socket.readable.getReader(), 4 * PIECE.byteLength)
        expect(stream.desiredSize()).toBe(1 - 20)
      } else {
        void (way === 'cancel' ? socket.readable.cancel() : socket[way]())
        await turn()
        if (way === 'cancel' && kind === 'websocket') expect(stream.seen.cancelled).toBe(true)
        else expect(stream.desiredSize(), way).toBe(1)
      }
      expect(named(relay)).toEqual([])
    }
  })

  it('counts 256 bytes beside each piece in what waits for the page', async () => {
    const byte = Uint8Array.of(1)
    const old = await opened()
    const unbounded = await connected(old.relay, old.session)
    await send(unbounded.stream, 5000, byte)
    // 4081 times 257 bytes
    expect(unbounded.stream.desiredSize()).toBe(1 - 919)

    const { relay, session } = await opened(Feature.TCP_WINDOW)
    const { socket, stream } = await connected(relay, session)
    await send(stream, 4081, byte)
    expect(named(relay)).toEqual([4081])
    await take(socket.readable.getReader(), 4081)
    const ahead = 4081 + MIB
    expect(named(relay)).toEqual([4081, ahead])
    // far from that byte, and again as many pieces wait
    await send(stream, 4081, byte)
    expect(named(relay)).toEqual([4081, ahead, 2 * 4081])
  })

  it.for(['notice', 'reset', 'session', 'failure'] as const)('gives a page that reads late all that came, then the error (%s)', async (end) => {
    const { relay, session } = await opened(Feature.SOCKET_END | Feature.TCP_WINDOW)
    const { socket, stream } = await connected(relay, session)
    await send(stream, 20)
    const broken = new Error('broken')
    if (end === 'notice') relay.send({ type: 'peerReset', socket: 5, bytes: 20 * PIECE.byteLength })
    if (end === 'reset') stream.reset(ResetCode.PEER_RESET)
    if (end === 'session') relay.close(CloseCode.RESTARTING, 'the relay is stopping')
    if (end === 'failure') stream.fail(broken)
    await turn()
    await turn()
    const reader = socket.readable.getReader()
    await take(reader, 20 * PIECE.byteLength)
    const error = await outcome(reader.read())
    if (end === 'failure') expect(error).toBe(broken)
    else if (end === 'session') expect(error).toMatchObject({ closeCode: CloseCode.RESTARTING })
    else expect(error).toMatchObject({ code: ErrorCode.CONNECTION_RESET })
    expect(await outcome(reader.closed)).toBe(error)
  })

  it('gives a piece that came once the page had let go of its reader, and the error behind it', async () => {
    const { relay, session } = await opened()
    const { socket, stream } = await connected(relay, session)
    const gone = socket.readable.getReader()
    const reading = outcome(gone.read())
    gone.releaseLock()
    expect(await reading).toBeInstanceOf(TypeError)
    stream.write(Uint8Array.of(1))
    stream.reset(ResetCode.PEER_RESET)
    await turn()
    const reader = socket.readable.getReader()
    expect((await reader.read()).value).toEqual(Uint8Array.of(1))
    expect(await outcome(reader.read())).toMatchObject({ code: ErrorCode.CONNECTION_RESET })
  })

  it.for(['notice', 'reset'] as const)('ends without an error behind a close, also where the peer had reset before (%s)', async (told) => {
    const { relay, session } = await opened(Feature.SOCKET_END)
    const { socket, stream } = await connected(relay, session)
    await send(stream, 1)
    if (told === 'notice') relay.send({ type: 'peerReset', socket: 5, bytes: PIECE.byteLength })
    else stream.reset(ResetCode.PEER_RESET)
    await settle()
    const closing = socket.close()
    expect((await answer(relay, (id) => ({ type: 'ok', id }))).type).toBe('tcpClose')
    await closing
    const reader = socket.readable.getReader()
    await take(reader, PIECE.byteLength)
    expect(await reader.read()).toEqual({ done: true, value: undefined })
    await reader.cancel()
  })

  it('gives what had come after a close, then the end, and leaves the relay waiting at its byte', async () => {
    const { relay, session } = await opened(Feature.SOCKET_END | Feature.TCP_WINDOW)
    const { socket, stream } = await connected(relay, session)
    await send(stream, 16)
    expect(await answer(relay, (id) => ({ type: 'ok', id }))).toMatchObject({ type: 'tcpWindow', bytes: MIB })
    const closing = socket.close()
    expect((await answer(relay, (id) => ({ type: 'ok', id }))).type).toBe('tcpClose')
    await closing
    await send(stream, 1)
    stream.finish()
    const reader = socket.readable.getReader()
    await take(reader, 16 * PIECE.byteLength)
    expect(await reader.read()).toEqual({ done: true, value: undefined })
    // what the relay sent past it would reach nobody
    expect(named(relay)).toEqual([MIB])
  })

  it('counts in its close all that the page wrote before it, also what still waits behind another write', async () => {
    const { relay, session } = await opened()
    const { socket, stream } = await connected(relay, session)
    const resume = stream.holdWrites()
    const writer = socket.writable.getWriter()
    const writes = [1, 2, 3, 4].map((byte) => writer.write(Uint8Array.of(byte, byte)))
    const closing = socket.close()
    expect(await answer(relay, (id) => ({ type: 'ok', id }))).toMatchObject({ type: 'tcpClose', bytes: 8 })
    await closing
    resume()
    await Promise.all(writes)
    expect(stream.received()).toEqual(Uint8Array.of(1, 1, 2, 2, 3, 3, 4, 4))
  })

  it('counts a write that waited for the writer to be ready when the close was asked', async () => {
    const { relay, session } = await opened()
    const { socket, stream } = await connected(relay, session)
    const writer = socket.writable.getWriter()
    const writing = (async () => {
      await writer.ready
      await writer.write(Uint8Array.of(1, 2))
    })()
    const closing = socket.close()
    expect(await answer(relay, (id) => ({ type: 'ok', id }))).toMatchObject({ type: 'tcpClose', bytes: 2 })
    await Promise.all([writing, closing])
    expect(stream.received()).toEqual(Uint8Array.of(1, 2))
  })

  it('counts nothing in its close once the page aborted its side, whose end the relay then passes on', async () => {
    const { relay, session } = await opened()
    const { socket, stream } = await connected(relay, session)
    stream.holdWrites()
    const writer = socket.writable.getWriter()
    const dropped = outcome(writer.write(Uint8Array.of(1, 2)))
    const aborted = writer.abort()
    const closing = socket.close()
    const request = await answer(relay, (id) => ({ type: 'ok', id }))
    expect(request).toEqual({ type: 'tcpClose', id: idOf(request), socket: 5, bytes: undefined })
    await Promise.all([aborted, closing, dropped])
  })

  it('counts nothing in its close once a write failed, since the relay would wait for it', async () => {
    const { relay, session } = await opened()
    const { socket, stream } = await connected(relay, session)
    stream.breakWrites(new TypeError('the browser takes no such chunk'))
    const refused = outcome(socket.writable.getWriter().write(Uint8Array.of(1, 2)))
    await settle()
    const closing = socket.close()
    const request = await answer(relay, (id) => ({ type: 'ok', id }))
    expect(request).toEqual({ type: 'tcpClose', id: idOf(request), socket: 5, bytes: undefined })
    stream.finish()
    await closing
    expect(await refused).toBeInstanceOf(TypeError)
  })

  it('counts more than 4 GiB in full', async () => {
    const { relay, session } = await opened()
    const { socket, stream } = await connected(relay, session)
    stream.holdWrites()
    const writer = socket.writable.getWriter()
    for (let chunk = 0; chunk < 5; chunk++) void outcome(writer.write({ byteLength: 1024 ** 3 } as Uint8Array))
    const closing = socket.close()
    expect(await answer(relay, (id) => ({ type: 'ok', id }))).toMatchObject({ type: 'tcpClose', bytes: 5 * 1024 ** 3 })
    await closing
  })

  it.for([undefined, null, 'text'])('sends what was written ahead of a chunk that is no bytes (%s), and counts nothing', async (chunk) => {
    const { relay, session } = await opened()
    const { socket, stream } = await connected(relay, session)
    const writer = socket.writable.getWriter()
    const writes = [1, 2].map((byte) => writer.write(Uint8Array.of(byte)))
    const failed = outcome(writer.write(chunk as never))
    // it goes the way of the chunk ahead of it, and no count may have it
    const dropped = outcome(writer.write(Uint8Array.of(3)))
    const closing = socket.close()
    const request = await answer(relay, (id) => ({ type: 'ok', id }))
    expect(request).toEqual({ type: 'tcpClose', id: idOf(request), socket: 5, bytes: undefined })
    await closing
    await Promise.all(writes)
    expect(stream.received()).toEqual(Uint8Array.of(1, 2))
    stream.finish()
    expect(await failed).toBeInstanceOf(TypeError)
    await dropped
  })

  it('keeps the session\'s error on the readable even if the socket is closed afterwards', async () => {
    const { relay, session } = await opened()
    const { socket } = await connected(relay, session)
    const other = await connected(relay, session, 6)
    relay.close(CloseCode.RESTARTING, 'the relay is stopping')
    expect(await outcome(socket.readable.getReader().read())).toMatchObject({ code: ErrorCode.OTHER })
    expect(await session.closed).toEqual({ code: CloseCode.RESTARTING, reason: 'the relay is stopping' })
    await other.socket.close()
    expect(await outcome(other.socket.readable.getReader().read())).toMatchObject({ closeCode: CloseCode.RESTARTING })
  })

  it('ends a read that waits without an error where the page closes its session and then the socket', async () => {
    const { relay, session } = await opened()
    const { socket } = await connected(relay, session)
    const read = socket.readable.getReader().read()
    session.close()
    const closing = socket.close()
    expect(await read).toEqual({ done: true, value: undefined })
    await closing
  })

  it('fails the write in flight and later ones with the session\'s error, though the browser never settles them', async () => {
    const { relay, session } = await opened()
    const [first, second] = [await connected(relay, session), await connected(relay, session, 6)]
    first.stream.holdWrites()
    second.stream.holdWrites()
    const writing = outcome(first.socket.writable.getWriter().write(Uint8Array.of(1)))
    await settle()
    relay.close(CloseCode.RESTARTING, 'the relay is stopping')
    expect(await writing).toMatchObject({ closeCode: CloseCode.RESTARTING })
    const later = outcome(second.socket.writable.getWriter().write(Uint8Array.of(1)))
    expect(await later).toMatchObject({ closeCode: CloseCode.RESTARTING })
  })

  it.for([false, true])('fails the write in flight once the relay stopped the upload, though the browser never settles it (reader cancelled first: %s)', async (cancelled) => {
    const { relay, session } = await opened(Feature.SOCKET_END | Feature.TCP_STOP)
    const { socket, stream } = await connected(relay, session)
    stream.holdWrites()
    if (cancelled) await socket.readable.cancel()
    const writing = outcome(socket.writable.getWriter().write(Uint8Array.of(1)))
    if (cancelled) expect((await answer(relay, (id) => ({ type: 'ok', id }))).type).toBe('tcpStop')
    await settle()
    const reset = socket.reset()
    expect((await answer(relay, (id) => ({ type: 'ok', id }))).type).toBe('tcpReset')
    await reset
    stream.finish()
    expect(await isPending(writing)).toBe(true)
    const stopped = new Error('stopped')
    stream.stopWrites(stopped)
    expect(await writing).toBe(stopped)
  })

  it('fails the write in flight at once when its writable is aborted, though the browser holds it', async () => {
    const { relay, session } = await opened()
    const { socket, stream } = await connected(relay, session)
    stream.holdWrites()
    const writer = socket.writable.getWriter()
    const writing = outcome(writer.write(Uint8Array.of(1)))
    await settle()
    const reason = new Error('stop')
    expect(await isPending(writer.abort(reason))).toBe(false)
    expect(await writing).toBe(reason)
  })

  it('gives the session\'s error where the browser failed the stream just ahead of the session\'s end', async () => {
    const { relay, session } = await opened()
    const { socket, stream } = await connected(relay, session)
    const reading = outcome(socket.readable.getReader().read())
    stream.breakWrites(new Error('Connection lost.'))
    const writing = outcome(socket.writable.getWriter().write(Uint8Array.of(1)))
    stream.fail(new Error('Connection lost.'))
    await settle()
    relay.close(CloseCode.LOST, '')
    expect(await reading).toMatchObject({ closeCode: CloseCode.LOST })
    expect(await writing).toMatchObject({ closeCode: CloseCode.LOST })
  })
})

describe('a TCP listener', () => {
  const listening = async (relay: FakeRelay, session: Session) => {
    const listen = session.tcpListen(ANY)
    await answer(relay, (id) => ({ type: 'socket', id, socket: 4, local: v4('0.0.0.0', 4000) }))
    return listen
  }

  it('gives each accepted connection with its stream', async () => {
    const { relay, session } = await opened(Feature.LISTEN)
    const listener = await listening(relay, session)
    expect(listener).toMatchObject({ id: 4, local: v4('0.0.0.0', 4000) })
    relay.send({ type: 'accepted', listener: 4, socket: 9, local: v4('192.0.2.1', 4000), remote: SITE })
    await settle()
    relay.open(9).write(Uint8Array.of(3))
    const { value: connection } = await listener.connections.getReader().read()
    expect(connection).toMatchObject({ id: 9, remote: SITE })
    expect((await connection!.readable.getReader().read()).value).toEqual(Uint8Array.of(3))
  })

  it('resolves closed with the code of the relay\'s Closed notice, and ends its connections', async () => {
    const { relay, session } = await opened(Feature.LISTEN)
    const listener = await listening(relay, session)
    relay.send({ type: 'closed', socket: 4, code: ErrorCode.OTHER })
    expect(await listener.closed).toEqual({ by: 'relay', code: ErrorCode.OTHER })
    expect((await listener.connections.getReader().read()).done).toBe(true)
  })

  it('closes with TcpUnlisten, and closes a connection accepted after that', async () => {
    const { relay, session } = await opened(Feature.LISTEN)
    const listener = await listening(relay, session)
    const closing = listener.close()
    expect(await answer(relay, (id) => ({ type: 'ok', id }))).toMatchObject({ type: 'tcpUnlisten', socket: 4 })
    await closing
    expect(await listener.closed).toEqual({ by: 'client' })
    const late = relay.open(10)
    relay.send({ type: 'accepted', listener: 4, socket: 10, local: v4('192.0.2.1', 4000), remote: SITE })
    expect(await relay.next()).toMatchObject({ type: 'tcpClose', socket: 10 })
    await vi.waitFor(() => expect(late.seen.cancelled).toBe(true))
  })

  it('resolves closed as the session\'s when the session ends', async () => {
    const { relay, session } = await opened(Feature.LISTEN)
    const listener = await listening(relay, session)
    session.close()
    expect(await listener.closed).toEqual({ by: 'session' })
  })

  it('closes the connections it did not hand out, whichever way it stops', async () => {
    for (const way of ['close', 'notice', 'session'] as const) {
      const { relay, session } = await opened(Feature.LISTEN)
      const listener = await listening(relay, session)
      // the last one's stream is late
      for (const socket of [9, 10, 11]) {
        if (socket < 11) relay.open(socket)
        relay.send({ type: 'accepted', listener: 4, socket, local: v4('192.0.2.1', 4000), remote: SITE })
      }
      await settle()
      if (way === 'close') {
        const closing = listener.close()
        await answer(relay, (id) => ({ type: 'ok', id }))
        await closing
      }
      if (way === 'notice') relay.send({ type: 'closed', socket: 4, code: ErrorCode.OTHER })
      if (way === 'session') session.close()
      await listener.closed
      expect((await listener.connections.getReader().read()).done, way).toBe(true)
      const closes = () => relay.packets.flatMap((packet) => packet.type === 'tcpClose' ? [packet.socket] : [])
      // a session that ended has no relay left to tell
      if (way === 'session') expect(closes()).toEqual([])
      else {
        await vi.waitFor(() => expect(closes(), way).toEqual([9, 10]))
        relay.open(11)
        await vi.waitFor(() => expect(closes(), way).toEqual([9, 10, 11]))
      }
    }
  })

  it('gives its port back once its connections are cancelled, and closes one that still comes', async () => {
    const { relay, session } = await opened(Feature.LISTEN)
    const listener = await listening(relay, session)
    const reader = listener.connections.getReader()
    const read = reader.read()
    const cancelled = reader.cancel()
    expect(await read).toEqual({ done: true, value: undefined })
    expect(await answer(relay, (id) => ({ type: 'ok', id }))).toMatchObject({ type: 'tcpUnlisten', socket: 4 })
    await cancelled
    expect(await listener.closed).toEqual({ by: 'client' })
    relay.open(9)
    relay.send({ type: 'accepted', listener: 4, socket: 9, local: v4('192.0.2.1', 4000), remote: SITE })
    const closes = () => relay.packets.flatMap((packet) => packet.type === 'tcpClose' ? [packet.socket] : [])
    await vi.waitFor(() => expect(closes()).toEqual([9]))
  })
})

describe('a UDP socket over WebTransport', () => {
  it('sends datagrams until its stream comes, then sends and reads on the stream', async () => {
    const { relay, session } = await opened()
    const udp = await bound(relay, session)
    const writer = udp.writable.getWriter()
    await writer.write({ remote: SITE, data: Uint8Array.of(1) })
    expect(relay.sentDatagrams).toEqual([{ socket: 7, remote: SITE, data: Uint8Array.of(1) }])

    const stream = relay.open(7)
    await settle()
    await writer.write({ remote: SITE, data: Uint8Array.of(2) })
    await writer.write({ data: Uint8Array.of(3) })
    const sent = concat(
      encodeFramedUdpPacket({ socket: 7, remote: SITE, data: Uint8Array.of(2) }),
      encodeFramedUdpPacket({ socket: 7, data: Uint8Array.of(3) }),
    )
    await vi.waitFor(() => expect(stream.received()).toEqual(concat(u32(7), sent)))
    expect(relay.sentDatagrams).toHaveLength(1)

    // a frame split across reads, then one in a datagram
    const framed = encodeFramedUdpPacket({ socket: 7, remote: RELAY_END, data: Uint8Array.of(4, 4) })
    stream.write(framed.subarray(0, 6))
    stream.write(framed.subarray(6))
    const reader = udp.readable.getReader()
    expect((await reader.read()).value).toEqual({ remote: RELAY_END, data: Uint8Array.of(4, 4) })
    relay.datagram({ socket: 7, remote: SITE, data: Uint8Array.of(5) })
    expect((await reader.read()).value).toEqual({ remote: SITE, data: Uint8Array.of(5) })
  })

  it('opens a stream of its own when none came in 8 seconds', async () => {
    vi.useFakeTimers()
    const { relay, session } = await opened()
    const udp = await bound(relay, session)
    await vi.advanceTimersByTimeAsync(7999)
    expect(relay.uplinks).toHaveLength(0)
    await vi.advanceTimersByTimeAsync(1)
    expect(relay.uplinks).toHaveLength(1)
    await udp.writable.getWriter().write({ remote: SITE, data: Uint8Array.of(6) })
    const sent = encodeFramedUdpPacket({ socket: 7, remote: SITE, data: Uint8Array.of(6) })
    await vi.waitFor(() => expect(relay.uplinks[0]!.received()).toEqual(concat(u32(7), sent)))
    expect(relay.sentDatagrams).toEqual([])
  })

  it('resolves closed with the code of the relay\'s Closed notice, and ends its readable', async () => {
    const { relay, session } = await opened()
    const udp = await bound(relay, session)
    relay.send({ type: 'closed', socket: 7, code: ErrorCode.CAPACITY })
    expect(await udp.closed).toEqual({ by: 'relay', code: ErrorCode.CAPACITY })
    expect((await udp.readable.getReader().read()).done).toBe(true)
  })

  it('drains a closed UDP stream through its last split frame, then releases it', async () => {
    const { relay, session } = await opened(Feature.SOCKET_END)
    const udp = await bound(relay, session)
    const stream = relay.open(7)
    await settle()
    const closing = udp.close()
    expect(await answer(relay, (id) => ({ type: 'ok', id }))).toMatchObject({ type: 'udpClose', socket: 7 })
    await closing
    expect(await udp.closed).toEqual({ by: 'client' })
    const frame = encodeFramedUdpPacket({ socket: 7, remote: SITE, data: u32(0xffffffff) })
    stream.write(frame.subarray(0, -4))
    stream.write(frame.subarray(-4))
    await settle()
    expect(stream.seen.cancelled).toBe(false)
    expect(stream.desiredSize()).toBe(1)
    stream.finish()
    expect((await udp.readable.getReader().read()).done).toBe(true)
  })

  it('resolves closed as the session\'s when the session ends', async () => {
    const { relay, session } = await opened()
    const udp = await bound(relay, session)
    session.close()
    expect(await udp.closed).toEqual({ by: 'session' })
  })

  it('fails a write over 65536 bytes with a WebVpnError, which errors its writable and leaves the socket open', async () => {
    const { relay, session } = await opened()
    const udp = await bound(relay, session)
    const writer = udp.writable.getWriter()
    await writer.write({ remote: SITE, data: new Uint8Array(65_536) })
    const error = await outcome(writer.write({ remote: SITE, data: new Uint8Array(65_537) }))
    expect(error).toBeInstanceOf(WebVpnError)
    expect(error).toMatchObject({ code: ErrorCode.OTHER, message: expect.stringContaining('the datagram is too large') })
    expect(await outcome(writer.write({ remote: SITE, data: Uint8Array.of(1) }))).toBe(error)
    expect(relay.sentDatagrams.map(({ data }) => data.byteLength)).toEqual([65_536])
    relay.datagram({ socket: 7, remote: SITE, data: Uint8Array.of(2) })
    expect((await udp.readable.getReader().read()).value).toEqual({ remote: SITE, data: Uint8Array.of(2) })
  })

  it('holds at most 4 MiB unread for one socket and 32 MiB for the session, and drops the rest', async () => {
    const { relay, session } = await opened()
    const data = new Uint8Array(65_536)
    const sockets: UdpSocket[] = []
    for (let socket = 10; socket < 19; socket++) sockets.push(await bound(relay, session, socket))
    for (const { id } of sockets) {
      for (let packet = 0; packet < 70; packet++) relay.datagram({ socket: id, remote: SITE, data })
    }
    // datagrams are taken in order, so once this one is read every one before it was taken or dropped
    const last = await bound(relay, session, 19)
    relay.datagram({ socket: 19, remote: SITE, data: Uint8Array.of(0) })
    expect((await last.readable.getReader().read()).value?.data).toEqual(Uint8Array.of(0))
    // each packet counts its payload and 256 bytes: 63 fit in 4 MiB, 8 sockets of them leave room for 6 more
    const reads = async (socket: UdpSocket, expected: number) => {
      const reader = socket.readable.getReader()
      for (let packet = 0; packet < expected; packet++) expect((await reader.read()).value?.data.byteLength).toBe(65_536)
      relay.datagram({ socket: socket.id, remote: SITE, data: Uint8Array.of(1) })
      expect((await reader.read()).value?.data).toEqual(Uint8Array.of(1))
      reader.releaseLock()
    }
    await reads(sockets[8]!, 6)
    await reads(sockets[0]!, 63)
  })
})

describe('a UDP socket over the WebSocket mux', () => {
  it('reads the stream the relay opens toward it before the reply, and sends datagrams', async () => {
    vi.useFakeTimers()
    const { relay, session } = await opened(0, 'websocket')
    const binding = session.udpBind(ANY)
    const request = await relay.next()
    const stream = relay.open(7, false)
    relay.send({ type: 'socket', id: idOf(request), socket: 7, local: v4('0.0.0.0', 5000) })
    const udp = await binding
    stream.write(encodeFramedUdpPacket({ socket: 7, remote: SITE, data: Uint8Array.of(1) }))
    expect((await udp.readable.getReader().read()).value).toEqual({ remote: SITE, data: Uint8Array.of(1) })
    await vi.advanceTimersByTimeAsync(8000)
    await udp.writable.getWriter().write({ remote: SITE, data: Uint8Array.of(2) })
    expect(relay.sentDatagrams).toEqual([{ socket: 7, remote: SITE, data: Uint8Array.of(2) }])
  })
})

describe('an IP tunnel', () => {
  const MTU = 1500
  const TUNNEL_V4 = Uint8Array.of(198, 18, 0, 2)
  const TUNNEL_V6 = Uint8Array.of(0xfd, ...new Uint8Array(14), 2)
  const BOTH = { ipv4: TUNNEL_V4, ipv6: TUNNEL_V6, firstPort: 0, ports: 0 }

  const packet = (length: number, fill = length & 0xff) => new Uint8Array(length).fill(fill)

  const framed = (packets: Uint8Array[]) => packets.map(encodeIpFrame).reduce<Uint8Array>(concat, new Uint8Array(0))

  // the reply first, then the stream
  type Given = { ipv4?: Uint8Array, ipv6?: Uint8Array, publicIpv4?: Uint8Array, firstPort?: number, ports?: number }
  const tunnelled = async (relay: FakeRelay, session: Session, given: Given = BOTH) => {
    const opening = session.ipOpen()
    const request = await answer(relay, (id) => ({ type: 'ipTunnel', id, socket: 12, mtu: MTU, firstPort: 0, ports: 0, ...given }))
    await settle()
    const stream = relay.open(12)
    return { tunnel: await opening, stream, request }
  }

  const reads = async (tunnel: IpTunnel, count: number) => {
    const reader = tunnel.readable.getReader()
    const read: Uint8Array[] = []
    for (let at = 0; at < count; at++) read.push((await reader.read()).value!)
    reader.releaseLock()
    return read
  }

  it('is refused with UNSUPPORTED, and not asked for, when the relay does not offer it', async () => {
    const { relay, session } = await opened(Feature.DNS)
    expect(await outcome(session.ipOpen())).toMatchObject({ code: ErrorCode.UNSUPPORTED })
    await settle()
    expect(relay.packets).toHaveLength(1)
  })

  it('opens with IpOpen and gives the relay\'s addresses and mtu', async () => {
    const { relay, session } = await opened(Feature.IP)
    const { tunnel, request } = await tunnelled(relay, session)
    expect(request).toEqual({ type: 'ipOpen', id: idOf(request) })
    expect(tunnel).toMatchObject({ id: 12, ipv4: '198.18.0.2', ipv6: 'fd00::2', mtu: MTU, ports: 0 })
    expect(tunnel.carrier).toBe(session.carrier)
    expect(tunnel.publicIpv4).toBeUndefined()
    expect(tunnel.publicIpv6).toBeUndefined()
  })

  it('gives the public address and ports the relay gave', async () => {
    const { relay, session } = await opened(Feature.IP)
    const publicIpv4 = Uint8Array.of(203, 0, 113, 9)
    const { tunnel } = await tunnelled(relay, session, { ...BOTH, publicIpv4, firstPort: 40000, ports: 8 })
    expect(tunnel).toMatchObject({ publicIpv4: '203.0.113.9', firstPort: 40000, ports: 8 })
    expect(tunnel.publicIpv6).toBeUndefined()
  })

  it('gives no IPv6 address when the relay gave only an IPv4 one', async () => {
    const { relay, session } = await opened(Feature.IP)
    const { tunnel } = await tunnelled(relay, session, { ipv4: TUNNEL_V4 })
    expect(tunnel.ipv4).toBe('198.18.0.2')
    expect(tunnel.ipv6).toBeUndefined()
  })

  it('rejects with the relay\'s refusal', async () => {
    const { relay, session } = await opened(Feature.IP)
    const opening = outcome(session.ipOpen())
    await answer(relay, (id) => ({ type: 'error', id, code: ErrorCode.CAPACITY, message: 'no address is free' }))
    expect(await opening).toMatchObject({ code: ErrorCode.CAPACITY, message: 'no address is free' })
  })

  it('refuses a tunnel under 1280 bytes and closes it at the relay', async () => {
    const { relay, session } = await opened(Feature.IP)
    const opening = outcome(session.ipOpen())
    await answer(relay, (id) => ({ type: 'ipTunnel', id, socket: 12, mtu: 1279, ...BOTH }))
    await settle()
    relay.open(12)
    expect(await opening).toMatchObject({ code: ErrorCode.OTHER })
    expect(await answer(relay, (id) => ({ type: 'ok', id }))).toMatchObject({ type: 'ipClose', socket: 12 })

    const next = session.ipOpen()
    await answer(relay, (id) => ({ type: 'ipTunnel', id, socket: 13, mtu: 1280, ...BOTH }))
    await settle()
    relay.open(13)
    expect((await next).mtu).toBe(1280)
  })

  it('waits for the reply when its stream comes first', async () => {
    const { relay, session } = await opened(Feature.IP)
    const opening = session.ipOpen()
    const request = await relay.next()
    relay.open(12, true, concat(u32(12), encodeIpFrame(packet(40))))
    await settle()
    relay.send({ type: 'ipTunnel', id: idOf(request), socket: 12, mtu: MTU, ...BOTH })
    const tunnel = await opening
    expect(await reads(tunnel, 1)).toEqual([packet(40)])
  })

  it('gives up when its stream does not come in 30 seconds, and closes the tunnel', async () => {
    vi.useFakeTimers()
    const { relay, session } = await opened(Feature.IP)
    const opening = outcome(session.ipOpen())
    await answer(relay, (id) => ({ type: 'ipTunnel', id, socket: 12, mtu: MTU, ...BOTH }))
    await vi.advanceTimersByTimeAsync(29_999)
    expect(await isPending(opening)).toBe(true)
    await vi.advanceTimersByTimeAsync(1)
    expect(await opening).toMatchObject({ code: ErrorCode.NO_STREAM })
    expect(await relay.next()).toMatchObject({ type: 'ipClose', socket: 12 })
  })

  it('opens the next tunnel only once the relay answered the close of one whose stream did not come', async () => {
    vi.useFakeTimers()
    const { relay, session } = await opened(Feature.IP)
    const opening = outcome(session.ipOpen())
    await answer(relay, (id) => ({ type: 'ipTunnel', id, socket: 12, mtu: MTU, ...BOTH }))
    await vi.advanceTimersByTimeAsync(30_000)
    await opening
    const reopening = outcome(session.ipOpen())
    const close = await relay.next()
    expect(close).toMatchObject({ type: 'ipClose', socket: 12 })
    await settle()
    expect(relay.packets.map(({ type }) => type)).toEqual(['hello', 'ipOpen', 'ipClose'])
    relay.send({ type: 'ok', id: idOf(close) })
    const reopen = await relay.next()
    expect(reopen).toEqual({ type: 'ipOpen', id: idOf(reopen) })
    relay.send({ type: 'error', id: idOf(reopen), code: ErrorCode.CAPACITY, message: 'no address is free' })
    expect(await reopening).toMatchObject({ code: ErrorCode.CAPACITY })
  })

  it('closes a tunnel the relay gave after the request gave up', async () => {
    vi.useFakeTimers()
    const { relay, session } = await opened(Feature.IP)
    await bound(relay, session, 1)
    const opening = outcome(session.ipOpen())
    const request = await relay.next()
    await vi.advanceTimersByTimeAsync(10_000)
    expect(await opening).toMatchObject({ code: ErrorCode.TIMED_OUT })
    relay.send({ type: 'ipTunnel', id: idOf(request), socket: 12, mtu: MTU, ...BOTH })
    expect(await relay.next()).toMatchObject({ type: 'ipClose', socket: 12 })
  })

  it('gives each packet whole, however its frames are cut across the stream\'s chunks', async () => {
    const { relay, session } = await opened(Feature.IP)
    const { tunnel, stream } = await tunnelled(relay, session)
    const sent = [packet(20), packet(1500), packet(1), packet(300), packet(60)]
    const bytes = framed(sent)
    // one byte, then a cut inside the second frame's length, then the rest with several frames in one chunk
    stream.write(bytes.subarray(0, 1))
    stream.write(bytes.subarray(1, 23))
    stream.write(bytes.subarray(23))
    expect(await reads(tunnel, sent.length)).toEqual(sent)
  })

  it('gives each packet in a buffer of its own', async () => {
    const { relay, session } = await opened(Feature.IP)
    const { tunnel, stream } = await tunnelled(relay, session)
    stream.write(concat(encodeIpFrame(packet(20)), encodeIpFrame(packet(30))))
    for (const read of await reads(tunnel, 2)) {
      expect(read.byteOffset).toBe(0)
      expect(read.buffer.byteLength).toBe(read.byteLength)
    }
  })

  it('reads its stream only as its readable is read', async () => {
    const { relay, session } = await opened(Feature.IP)
    const { tunnel, stream } = await tunnelled(relay, session)
    for (let at = 0; at < 10; at++) stream.write(encodeIpFrame(packet(100)))
    await settle()
    // the relay's side holds what nobody read, so its own queue fills and drops
    expect(stream.desiredSize()).toBe(-9)
    await reads(tunnel, 1)
    await settle()
    expect(stream.desiredSize()).toBe(-8)
  })

  it('sends a packet behind its length on the stream', async () => {
    const { relay, session } = await opened(Feature.IP)
    const { tunnel, stream } = await tunnelled(relay, session)
    expect(tunnel.send(packet(20))).toBe(true)
    expect(tunnel.send(packet(MTU))).toBe(true)
    await vi.waitFor(() => expect(stream.received()).toEqual(concat(encodeIpFrame(packet(20)), encodeIpFrame(packet(MTU)))))
  })

  it('drops a packet that is empty or longer than its mtu', async () => {
    const { relay, session } = await opened(Feature.IP)
    const { tunnel, stream } = await tunnelled(relay, session)
    expect(tunnel.send(new Uint8Array(0))).toBe(false)
    expect(tunnel.send(packet(MTU + 1))).toBe(false)
    tunnel.send(packet(7))
    await vi.waitFor(() => expect(stream.received()).toEqual(encodeIpFrame(packet(7))))
  })

  it('drops the newest packets once 256 KiB wait for the stream, and sends the earlier ones in order', async () => {
    const { relay, session } = await opened(Feature.IP)
    const { tunnel, stream } = await tunnelled(relay, session)
    const resume = stream.holdWrites()
    const taken: Uint8Array[] = []
    for (let at = 0; at < 200; at++) {
      const sent = packet(1400, at)
      if (tunnel.send(sent)) taken.push(sent)
    }
    // 1402 bytes a frame, 186 of them in 256 KiB
    expect(taken).toHaveLength(186)
    expect(taken.at(-1)![0]).toBe(185)
    resume()
    await vi.waitFor(() => expect(stream.received()).toEqual(framed(taken)))
    expect(tunnel.send(packet(1400, 99))).toBe(true)
  })

  it('closes with IpClose, resolves on its Ok, and stops', async () => {
    const { relay, session } = await opened(Feature.IP)
    const { tunnel, stream } = await tunnelled(relay, session)
    const reader = tunnel.readable.getReader()
    const reading = reader.read()
    const closing = tunnel.close()
    const request = await relay.next()
    expect(request).toEqual({ type: 'ipClose', id: idOf(request), socket: 12 })
    expect(await isPending(closing)).toBe(true)
    expect(await tunnel.closed).toEqual({ by: 'client' })
    expect(await reading).toEqual({ done: true, value: undefined })
    expect(tunnel.send(packet(20))).toBe(false)
    relay.send({ type: 'ok', id: idOf(request) })
    await closing
    await vi.waitFor(() => expect(stream.seen.finished).toBe(true))
  })

  it('opens the next tunnel only once the relay answered the close before it', async () => {
    const { relay, session } = await opened(Feature.IP)
    const { tunnel } = await tunnelled(relay, session)
    const closing = tunnel.close()
    const reopening = outcome(session.ipOpen())
    const close = await relay.next()
    expect(close).toEqual({ type: 'ipClose', id: idOf(close), socket: 12 })
    // the relay counts the tunnel until it answers, so an IpOpen sent now would be refused with CAPACITY
    await settle()
    expect(relay.packets.map(({ type }) => type)).toEqual(['hello', 'ipOpen', 'ipClose'])
    relay.send({ type: 'ok', id: idOf(close) })
    await closing
    const reopen = await relay.next()
    expect(reopen).toEqual({ type: 'ipOpen', id: idOf(reopen) })
    relay.send({ type: 'error', id: idOf(reopen), code: ErrorCode.CAPACITY, message: 'no address is free' })
    expect(await reopening).toMatchObject({ code: ErrorCode.CAPACITY })
  })

  it('stops at the relay\'s Closed notice', async () => {
    const { relay, session } = await opened(Feature.IP)
    const { tunnel } = await tunnelled(relay, session)
    relay.send({ type: 'closed', socket: 12, code: ErrorCode.OTHER })
    expect(await tunnel.closed).toEqual({ by: 'relay', code: ErrorCode.OTHER })
    expect((await tunnel.readable.getReader().read()).done).toBe(true)
    expect(tunnel.send(packet(20))).toBe(false)
    await settle()
    expect(relay.packets).toHaveLength(2)
  })

  it('stops as closed by the relay when its stream ends with no notice, and ends a stack\'s sockets', async () => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'performance'] })
    const { relay, session } = await opened(Feature.IP)
    const publicIpv4 = Uint8Array.of(203, 0, 113, 9)
    const { tunnel, stream } = await tunnelled(relay, session, { ...BOTH, publicIpv4, firstPort: 40000, ports: 8 })
    const stack = await openStack(tunnel)
    const udp = await stack.udpBind(ANY)
    const listener = await stack.tcpListen(ANY)
    const connecting = outcome(stack.tcpConnect(SITE))
    stream.finish()
    await vi.advanceTimersByTimeAsync(4999)
    expect(await isPending(tunnel.closed)).toBe(true)
    await vi.advanceTimersByTimeAsync(1)
    expect(await isPending(tunnel.closed)).toBe(false)
    const ended = { by: 'relay', code: ErrorCode.OTHER }
    expect(await tunnel.closed).toEqual(ended)
    expect(await udp.closed).toEqual(ended)
    expect(await listener.closed).toEqual(ended)
    expect(await connecting).toMatchObject({ code: ErrorCode.OTHER, message: 'the relay closed the tunnel' })
  })

  it('keeps the code of a notice that comes after its stream ended', async () => {
    vi.useFakeTimers()
    const { relay, session } = await opened(Feature.IP)
    const { tunnel, stream } = await tunnelled(relay, session)
    stream.finish()
    expect((await tunnel.readable.getReader().read()).done).toBe(true)
    await vi.advanceTimersByTimeAsync(4000)
    relay.send({ type: 'closed', socket: 12, code: ErrorCode.CAPACITY })
    expect(await tunnel.closed).toEqual({ by: 'relay', code: ErrorCode.CAPACITY })
  })

  it('stops when the session ends', async () => {
    const { relay, session } = await opened(Feature.IP)
    const { tunnel } = await tunnelled(relay, session)
    session.close()
    expect(await tunnel.closed).toEqual({ by: 'session' })
    expect(tunnel.send(packet(20))).toBe(false)
  })
})

describe('the relay\'s features', () => {
  it('are checked before a request is sent', async () => {
    const { relay, session } = await opened(0)
    const attempts: Promise<unknown>[] = [
      session.lookup(QUERY),
      session.tcpConnect({ name: 'example.com', port: 443 }),
      session.tcpListen(ANY),
      session.authenticate(Uint8Array.of(1)),
      session.clearAuth(),
    ]
    for (const attempt of attempts) expect(await outcome(attempt)).toMatchObject({ code: ErrorCode.UNSUPPORTED })
    await settle()
    expect(relay.packets).toHaveLength(1)
  })

  it('let a connect by name ask for the name\'s A records', async () => {
    const { relay, session } = await opened(Feature.DNS)
    session.tcpConnect({ name: 'example.com', port: 443 }).catch(() => {})
    expect(await relay.next()).toMatchObject({ type: 'tcpConnectName', port: 443, query: dnsQuery('example.com', 'A') })
  })
})

describe('a port outside 0 to 65535', () => {
  it.for([65616, -1, Number.NaN])('is refused, and not cut to another one (%i)', async (port) => {
    const { relay, session } = await opened(Feature.DNS | Feature.LISTEN)
    const attempts: Promise<unknown>[] = [
      session.tcpConnect({ ...SITE, port }),
      session.tcpConnect({ name: 'example.com', port }),
      session.tcpListen({ ...ANY, port }),
      session.udpBind({ ...ANY, port }),
    ]
    for (const attempt of attempts) expect(await outcome(attempt)).toBeInstanceOf(TypeError)
    await settle()
    expect(relay.packets).toHaveLength(1)
  })

  it('fails the write of a datagram to it', async () => {
    const { relay, session } = await opened()
    const udp = await bound(relay, session)
    const writing = udp.writable.getWriter().write({ remote: { ...SITE, port: 65616 }, data: Uint8Array.of(1) })
    expect(await outcome(writing)).toBeInstanceOf(TypeError)
    expect(relay.sentDatagrams).toEqual([])
  })
})

describe('two sessions', () => {
  it('share nothing', async () => {
    const one = await opened(Feature.AUTH)
    const two = await opened(Feature.AUTH)
    const cleared = [one.session.clearAuth(), two.session.clearAuth()]
    const [first, second] = [await one.relay.next(), await two.relay.next()]
    expect(idOf(first)).toBe(idOf(second))
    one.relay.send({ type: 'ok', id: idOf(first) })
    two.relay.send({ type: 'ok', id: idOf(second) })
    await Promise.all(cleared)

    let drained = 0
    one.session.draining.then(() => { drained++ })
    two.session.draining.then(() => { drained += 10 })
    one.relay.send({ type: 'draining' })
    await vi.waitFor(() => expect(drained).toBe(1))

    // a socket id retired in one is a new socket in the other
    const udp = await bound(one.relay, one.session, 7)
    const closing = udp.close()
    await answer(one.relay, (id) => ({ type: 'ok', id }))
    await closing
    await connected(two.relay, two.session, 7)

    one.session.close()
    expect(await one.session.closed).toMatchObject({ code: CloseCode.NORMAL })
    const again = two.session.clearAuth()
    await answer(two.relay, (id) => ({ type: 'ok', id }))
    await again
  })
})

describe('a pace', () => {
  it('is refused with UNSUPPORTED, and not asked for, when the relay does not offer it', async () => {
    const { relay, session } = await opened(Feature.LISTEN)
    const asked = relay.packets.length
    expect(await outcome(session.pace({ bytesPerSecond: 1_000_000 }))).toMatchObject({ code: ErrorCode.UNSUPPORTED })
    expect(relay.packets).toHaveLength(asked)
  })

  it('says the group, the number and the sockets, and resolves once the relay answered', async () => {
    const { relay, session } = await opened(Feature.PACE)
    const pacing = session.pace({ group: 3, bytesPerSecond: 1_000_000, sockets: [5, 9] })
    expect(await isPending(pacing)).toBe(true)
    expect(await answer(relay, (id) => ({ type: 'ok', id }))).toMatchObject({ type: 'pace', group: 3, bytesPerSecond: 1_000_000, sockets: [5, 9] })
    await pacing
    const lifting = session.pace({ bytesPerSecond: 0 })
    expect(await answer(relay, (id) => ({ type: 'ok', id }))).toMatchObject({ group: 0, bytesPerSecond: 0, sockets: [] })
    await lifting
  })

  it('refuses a number that the wire would carry as another one', async () => {
    const { relay, session } = await opened(Feature.PACE)
    const asked = relay.packets.length
    for (const wrong of [0.4, NaN, -1, 2 ** 32, undefined as unknown as number]) {
      expect(await outcome(session.pace({ bytesPerSecond: wrong }))).toBeInstanceOf(RangeError)
      expect(await outcome(session.pace({ group: wrong ?? 0.4, bytesPerSecond: 1 }))).toBeInstanceOf(RangeError)
      expect(await outcome(session.pace({ group: 1, bytesPerSecond: 1, sockets: [5, wrong] }))).toBeInstanceOf(RangeError)
    }
    expect(relay.packets).toHaveLength(asked)
  })

  it('refuses sockets with no group to join, which would pace the whole session', async () => {
    const { relay, session } = await opened(Feature.PACE)
    const asked = relay.packets.length
    expect(await outcome(session.pace({ bytesPerSecond: 1, sockets: [5] }))).toBeInstanceOf(RangeError)
    expect(await outcome(session.pace({ group: 0, bytesPerSecond: 1, sockets: [5] }))).toBeInstanceOf(RangeError)
    expect(relay.packets).toHaveLength(asked)
  })

  it('goes in as many frames as its sockets need, all sent before the first answer', async () => {
    const { relay, session } = await opened(Feature.PACE)
    const sockets = Array.from({ length: 2000 }, (_, at) => at)
    const pacing = session.pace({ group: 3, bytesPerSecond: 1_000_000, sockets })
    const later = session.pace({ group: 3, bytesPerSecond: 2_000_000 })
    const packets = [await relay.next(), await relay.next(), await relay.next()] as Extract<ClientFrame, { type: 'pace' }>[]
    expect(packets.map((packet) => packet.sockets.length)).toEqual([1021, 979, 0])
    expect(packets.flatMap((packet) => packet.sockets)).toEqual(sockets)
    expect(packets.map((packet) => packet.bytesPerSecond)).toEqual([1_000_000, 1_000_000, 2_000_000])
    relay.send({ type: 'ok', id: packets[0]!.id })
    expect(await isPending(pacing)).toBe(true)
    for (const { id } of packets.slice(1)) relay.send({ type: 'ok', id })
    await Promise.all([pacing, later])
  })
})
