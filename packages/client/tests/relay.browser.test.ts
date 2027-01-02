import type { ConnectOptions, Session } from '../src'
import type { RelayInfo } from './browser/rig'

import { commands, server } from 'vite-plus/test/browser'
import { afterEach, describe, expect, inject, it, vi } from 'vite-plus/test'

import { CloseCode, connect, dnsAddresses, dnsQuery, ErrorCode, Feature, formatIp, WebVpnError } from '../src'

const { open, locked } = inject('relays')
const echo = inject('echo')
const LOOPBACK = Uint8Array.of(127, 0, 0, 1)
const encoder = new TextEncoder()
const decoder = new TextDecoder()

const outcome = <T>(promise: Promise<T>) => promise.then((value) => value, (error: unknown) => error)

const limited = <T>(promise: Promise<T>, ms = 5000) => {
  let timer: ReturnType<typeof setTimeout> | undefined
  return Promise.race([
    promise,
    new Promise<never>((_, reject) => { timer = setTimeout(() => reject(new Error(`no result in ${ms} ms`)), ms) }),
  ]).finally(() => clearTimeout(timer))
}

/** Reads text off `readable` until `expected` came, or until its end when `expected` is not given. */
const readText = async (readable: ReadableStream<Uint8Array>, expected?: string) => {
  const reader = readable.getReader()
  let text = ''
  try {
    while (expected === undefined || text.length < expected.length) {
      const { value, done } = await limited(reader.read())
      if (done) break
      text += decoder.decode(value)
    }
    return text
  } finally {
    reader.releaseLock()
  }
}

const sessions: Session[] = []
afterEach(() => {
  for (const session of sessions.splice(0)) session.close()
})

describe.for(['webtransport', 'websocket'] as const)('over %s', (transport) => {
  const options = (relay: RelayInfo): ConnectOptions => ({
    url: relay.url,
    webSocketUrl: relay.webSocketUrl,
    transport,
    serverCertificateHashes: [{ algorithm: 'sha-256', value: Uint8Array.from(relay.certHash) }],
  })

  const opened = async (relay = open, credential?: Uint8Array) => {
    const session = await connect({ ...options(relay), credential })
    sessions.push(session)
    return session
  }

  it('connects and reads the relay\'s features', async () => {
    const session = await opened()
    expect(session.carrier).toBe(transport)
    expect(session.features & (Feature.LISTEN | Feature.DNS)).toBe(Feature.LISTEN | Feature.DNS)
  })

  it('opens a socket on a session that asks for more sockets, where the browser honours it or not', async () => {
    const session = await connect({ ...options(open), sockets: 500 })
    sessions.push(session)
    const socket = await session.tcpConnect({ ip: LOOPBACK, port: echo.tcp })
    await socket.writable.getWriter().write(encoder.encode('many'))
    expect(await readText(socket.readable, 'many')).toBe('many')
    await socket.close()
  })

  it('echoes over TCP, half closes and reads the peer\'s end', async () => {
    const session = await opened()
    const socket = await session.tcpConnect({ ip: LOOPBACK, port: echo.tcp })
    expect(socket.remote).toEqual({ ip: LOOPBACK, port: echo.tcp })
    const writer = socket.writable.getWriter()
    await writer.write(encoder.encode('hello'))
    expect(await readText(socket.readable, 'hello')).toBe('hello')
    await writer.write(encoder.encode('bye'))
    await writer.close()
    expect(await readText(socket.readable)).toBe('bye')
    await socket.close()
  })

  it('closes a socket with its readable ended cleanly, and resets another', async () => {
    const session = await opened()
    const closing = await session.tcpConnect({ ip: LOOPBACK, port: echo.tcp })
    const reading = readText(closing.readable)
    await closing.close()
    expect(await reading).toBe('')

    const resetting = await session.tcpConnect({ ip: LOOPBACK, port: echo.tcp })
    await resetting.reset()
    expect(await readText(resetting.readable)).toBe('')
  })

  it('errors the readable with CONNECTION_RESET when the peer resets', async () => {
    const session = await opened()
    const socket = await session.tcpConnect({ ip: LOOPBACK, port: echo.tcp })
    await socket.writable.getWriter().write(encoder.encode('reset'))
    const error = await outcome(readText(socket.readable))
    expect(error).toBeInstanceOf(WebVpnError)
    expect(error).toMatchObject({ code: ErrorCode.CONNECTION_RESET })
  })

  it('fails a write that waits for the peer, at the socket\'s abort and reset and at the session\'s end', async () => {
    const session = await opened()
    const waiting = async () => {
      const socket = await session.tcpConnect({ ip: LOOPBACK, port: echo.tcp })
      const writer = socket.writable.getWriter()
      await writer.write(encoder.encode('pause'))
      // a peer that is slow to read would take that word and the rest as one
      await limited(socket.readable.getReader().read())
      let written = 0
      const failed = outcome((async () => {
        for (;; written++) await writer.write(new Uint8Array(1024 * 1024))
      })())
      for (let before = -1; before < written;) {
        before = written
        await new Promise((resolve) => setTimeout(resolve, 500))
      }
      return { socket, writer, failed }
    }
    const [aborted, reset, open] = [await waiting(), await waiting(), await waiting()]
    const reason = new Error('stop')
    await limited(aborted.writer.abort(reason))
    expect(await limited(aborted.failed)).toBe(reason)
    await limited(reset.socket.reset())
    expect(await limited(reset.failed)).toBeInstanceOf(Error)
    session.close()
    expect(await limited(open.failed)).toMatchObject({ closeCode: CloseCode.NORMAL })
    expect(await limited(outcome(open.writer.write(Uint8Array.of(1))))).toMatchObject({ closeCode: CloseCode.NORMAL })
  })

  // Chromium keeps a receive stream reset by the relay for as long as the session stays open.
  it('opens many more sockets than it holds at once, and keeps no stream of those that ended', async () => {
    const session = await opened()
    const [held, udp] = [await session.tcpConnect({ ip: LOOPBACK, port: echo.tcp }), await session.udpBind({ ip: LOOPBACK, port: 0 })]
    const finished: WeakRef<ReadableStream<Uint8Array>>[] = []
    const ended = async (at: number) => {
      const socket = await session.tcpConnect({ ip: LOOPBACK, port: echo.tcp })
      const writer = socket.writable.getWriter()
      await writer.write(encoder.encode(at % 2 ? 'reset' : 'echo'))
      if (at % 4 === 0) {
        // A reader can stop after the last byte without ever asking for the end behind it.
        await writer.close()
        expect(await readText(socket.readable, 'echo')).toBe('echo')
        finished.push(new WeakRef(socket.readable))
        return
      }
      if (at % 2) expect(await outcome(readText(socket.readable))).toMatchObject({ code: ErrorCode.CONNECTION_RESET })
      else expect(await readText(socket.readable, 'echo')).toBe('echo')
      if (at % 8 === 2) await socket.reset()
      else await socket.close()
    }
    for (let from = 0; from < 120; from += 20) await Promise.all(Array.from({ length: 20 }, (_, at) => ended(from + at)))
    if (server.browser === 'chromium') {
      expect(finished).toHaveLength(30)
      // The relay answers a close before draining the upload. Let the last streams finish on the same session.
      await vi.waitFor(async () => {
        const kept = await commands.keptStreams()
        if (transport === 'webtransport') {
          // The counter must see at least the control stream and the TCP socket we kept open.
          expect(kept).toBeGreaterThanOrEqual(2)
          expect(kept).toBeLessThan(10)
        }
        expect(finished.filter((ref) => ref.deref()).length).toBeLessThan(3)
      }, { interval: 200, timeout: 5000 })
    }
    await held.writable.getWriter().write(encoder.encode('still here'))
    expect(await readText(held.readable, 'still here')).toBe('still here')
    const ping = { remote: { ip: LOOPBACK, port: echo.udp }, data: encoder.encode('still here') }
    await udp.writable.getWriter().write(ping)
    expect((await limited(udp.readable.getReader().read())).value).toEqual(ping)
    await udp.close()
  })

  it('keeps a session moving when a close crosses the end of a large answer', async () => {
    const session = await opened()
    const held = await session.tcpConnect({ ip: LOOPBACK, port: echo.tcp })
    const partial = async (cancel: boolean) => {
      const socket = await session.tcpConnect({ ip: LOOPBACK, port: echo.tcp })
      await socket.writable.getWriter().write(encoder.encode('answer'))
      const reader = socket.readable.getReader()
      const { value } = await limited(reader.read())
      expect(value?.length).toBeGreaterThan(0)
      if (cancel) {
        await reader.cancel()
        // Let the cancellation reach the carrier before asking to close the socket.
        await new Promise((resolve) => setTimeout(resolve))
      }
      await socket.close()
    }
    // More than twice Chromium's 15 MiB connection window, which a cancelled read could consume for good.
    for (const cancel of transport === 'webtransport' ? [false, true] : [false]) {
      for (let wave = 0; wave < 16; wave++) await Promise.all(Array.from({ length: 10 }, () => partial(cancel)))
    }
    await held.writable.getWriter().write(encoder.encode('still here'))
    expect(await readText(held.readable, 'still here')).toBe('still here')
  })

  it('goes on with a session beside sockets whose peers send on and nobody reads', async () => {
    const session = await opened()
    const connected = () => limited(session.tcpConnect({ ip: LOOPBACK, port: echo.tcp }))
    const held = await connected()
    const writer = held.writable.getWriter()
    const unread = await Promise.all(Array.from({ length: 30 }, connected))
    for (const { writable } of unread) void outcome(writable.getWriter().write(encoder.encode('flood')))
    // until the relay waits for all of them, or the browser's window is full, and five times more
    let still = 0
    for (let turn = 0, sent = 0; turn < 200 && still < 5; turn++) {
      await limited(writer.write(encoder.encode('still here')))
      expect(await readText(held.readable, 'still here')).toBe('still here')
      const asking = await connected()
      await limited(asking.writable.getWriter().write(encoder.encode('flooded')))
      const now = Number(await readText(asking.readable))
      await limited(asking.close())
      still = now > sent ? 0 : still + 1
      sent = now
      await new Promise((resolve) => setTimeout(resolve, 100))
    }
    expect(still).toBe(5)
  })

  // over the mux a socket's unread bytes hold nothing but its own credit
  it.runIf(transport === 'webtransport')('keeps a session moving when it closes sockets whose peers send on and read nothing', async () => {
    const session = await opened()
    const [held, ...stuck] = await Promise.all(Array.from({ length: 5 }, () => session.tcpConnect({ ip: LOOPBACK, port: echo.tcp })))
    let reading = true
    for (const socket of stuck) {
      const [reader, writer] = [socket.readable.getReader(), socket.writable.getWriter()]
      await writer.write(encoder.encode('flood'))
      await limited(reader.read())
      void outcome((async () => { while (reading && !(await reader.read()).done) {} })())
      void outcome(writer.write(new Uint8Array(24 * 1024 * 1024)))
    }
    await new Promise((resolve) => setTimeout(resolve, 500))
    reading = false
    const closing = Promise.all(stuck.map((socket) => socket.close()))
    await held!.writable.getWriter().write(encoder.encode('still here'))
    expect(await readText(held!.readable, 'still here')).toBe('still here')
    await limited(closing)
  })

  it('accepts a connection on a listener', async () => {
    const session = await opened()
    const listener = await session.tcpListen({ ip: LOOPBACK, port: 0 })
    expect(listener.local.port).toBeGreaterThan(0)
    const dialed = commands.dialTcp(listener.local.port, 'from node')
    const { value: connection } = await limited(listener.connections.getReader().read())
    expect(await readText(connection!.readable)).toBe('from node')
    const writer = connection!.writable.getWriter()
    await writer.write(encoder.encode('from the page'))
    await writer.close()
    expect(await limited(dialed)).toBe('from the page')
    await listener.close()
    expect(await listener.closed).toEqual({ by: 'client' })
  })

  it('preserves resets and queued writes after the peer has finished its side', async () => {
    const session = await opened()
    const listener = await session.tcpListen({ ip: LOOPBACK, port: 0 })
    const connections = listener.connections.getReader()
    const accepted = async () => {
      const dialed = outcome(commands.dialTcp(listener.local.port, 'from node'))
      const { value: connection } = await limited(connections.read())
      expect(await readText(connection!.readable)).toBe('from node')
      return { connection: connection!, writer: connection!.writable.getWriter(), dialed }
    }
    for (let turn = 0; turn < 5; turn++) {
      const { connection, writer, dialed } = await accepted()
      await writer.write(encoder.encode('half of it'))
      await connection.reset()
      expect(String(await limited(dialed))).toContain('ECONNRESET')
    }
    const { connection, writer, dialed } = await accepted()
    for (const word of ['one ', 'two ', 'three ', 'four']) writer.write(encoder.encode(word)).catch(() => {})
    await connection.close()
    expect(await limited(dialed)).toBe('one two three four')
    await listener.close()
  })

  it('delivers four writes that nobody awaited before the close', async () => {
    const session = await opened()
    const listener = await session.tcpListen({ ip: LOOPBACK, port: 0 })
    const connections = listener.connections.getReader()
    const words = ['one ', 'two ', 'three ', 'four'].map((word) => word.repeat(20_000))
    for (let turn = 0; turn < 5; turn++) {
      const dialed = commands.dialTcp(listener.local.port, 'from node')
      const { value: connection } = await limited(connections.read())
      const writer = connection!.writable.getWriter()
      for (const word of words) void outcome(writer.write(encoder.encode(word)))
      await connection!.close()
      const received = await limited(dialed)
      expect(received.length).toBe(words.join('').length)
      expect(received === words.join('')).toBe(true)
    }
    await listener.close()
  })

  it('reaches the peer as a half close when the page aborts its side of a socket', async () => {
    const session = await opened()
    const listener = await session.tcpListen({ ip: LOOPBACK, port: 0 })
    const dialed = commands.dialTcp(listener.local.port, 'from node')
    const { value: connection } = await limited(listener.connections.getReader().read())
    expect(await readText(connection!.readable)).toBe('from node')
    await connection!.writable.abort()
    // a reset toward Node would reject this with ECONNRESET
    expect(await limited(dialed)).toBe('')
    await listener.close()
  })

  it('echoes over UDP', async () => {
    const session = await opened()
    const udp = await session.udpBind({ ip: LOOPBACK, port: 0 })
    const writer = udp.writable.getWriter()
    const reader = udp.readable.getReader()
    // WebTransport sends datagrams until the socket's stream comes, and a browser may drop those, so a few go out
    for (let attempt = 0; attempt < 5; attempt++) await writer.write({ remote: { ip: LOOPBACK, port: echo.udp }, data: encoder.encode('ping') })
    const { value } = await limited(reader.read())
    expect(value).toEqual({ remote: { ip: LOOPBACK, port: echo.udp }, data: encoder.encode('ping') })
    await udp.close()
    expect(await udp.closed).toEqual({ by: 'client' })
  })

  it('connects by name and looks a name up through the relay\'s resolver', async () => {
    const session = await opened()
    const socket = await session.tcpConnect({ name: 'echo.test', port: echo.tcp })
    expect(socket.remote).toEqual({ ip: LOOPBACK, port: echo.tcp })
    await socket.writable.getWriter().write(encoder.encode('named'))
    expect(await readText(socket.readable, 'named')).toBe('named')
    expect(dnsAddresses(await session.lookup(dnsQuery('echo.test'))).map(formatIp)).toEqual(['127.0.0.1'])
    expect(dnsAddresses(await session.lookup(dnsQuery('other.test')))).toEqual([])
    const missing = await outcome(session.tcpConnect({ name: 'other.test', port: echo.tcp }))
    expect(missing).toMatchObject({ code: ErrorCode.NAME_NOT_FOUND })
  })

  it('opens sockets on a relay that requires a credential only with the right one', async () => {
    const anonymous = await opened(locked)
    expect(anonymous.features & Feature.AUTH_REQUIRED).toBe(Feature.AUTH_REQUIRED)
    expect(await outcome(anonymous.tcpConnect({ ip: LOOPBACK, port: echo.tcp }))).toMatchObject({ code: ErrorCode.AUTH_REQUIRED })
    expect(await outcome(anonymous.lookup(dnsQuery('echo.test')))).toMatchObject({ code: ErrorCode.UNSUPPORTED })
    expect(await outcome(anonymous.tcpListen({ ip: LOOPBACK, port: 0 }))).toMatchObject({ code: ErrorCode.UNSUPPORTED })

    expect(await outcome(opened(locked, encoder.encode('wrong')))).toMatchObject({ code: ErrorCode.AUTH_FAILED })

    const session = await opened(locked, encoder.encode('right'))
    const socket = await session.tcpConnect({ ip: LOOPBACK, port: echo.tcp })
    await socket.close()
  })

  it('resolves draining, then closed with RESTARTING, when the relay stops', async () => {
    const relay = await commands.startRelay()
    const session = await opened(relay)
    let drained = false
    session.draining.then(() => { drained = true })
    const stopped = commands.stopRelay(relay.id)
    await limited(session.draining)
    const closed = await limited(session.closed)
    expect(drained).toBe(true)
    await stopped
    expect(closed).toEqual({ code: CloseCode.RESTARTING, reason: 'the relay is stopping' })
  })

  it('reads a full relay\'s refusal as SESSION_LIMIT', async () => {
    const full = await commands.startRelay({ WEBVPN_MAX_SESSIONS: '1' })
    try {
      await opened(full)
      const refused = await outcome(limited(connect(options(full))))
      expect(refused).toBeInstanceOf(WebVpnError)
      expect(refused).toMatchObject({ code: ErrorCode.CAPACITY, closeCode: CloseCode.SESSION_LIMIT })
    } finally {
      await commands.stopRelay(full.id)
    }
  })
})

// no engine finds the same in every one of them
it.for(['a％41.example', 'a＊.example', 'a\u3000b.example'])('asks for the name as given where a URL would hold another (%s)', (name) => {
  expect(new TextDecoder().decode(dnsQuery(name))).toContain(name.split('.')[0])
  expect(dnsQuery('München.example')).toEqual(dnsQuery('xn--mnchen-3ya.example'))
})
