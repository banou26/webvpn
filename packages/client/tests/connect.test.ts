import { afterEach, describe, expect, it, vi } from 'vite-plus/test'

import { connect, openOnce } from '../src'
import { CloseCode, CONTROL_STREAM, encodeRelayPacket, hello, MuxKind } from '../src/protocol'
import { FakeSocket } from './relay'

const OPTION = 'anticipatedConcurrentIncomingBidirectionalStreams'
const UNI_OPTION = 'anticipatedConcurrentIncomingUnidirectionalStreams'

const outcome = <T>(promise: Promise<T>) => promise.then((value) => value, (error: unknown) => error)

/** The arguments of every `new` of the global `name` from now on. Each one throws, so `connect` stops there. */
const made = (name: 'WebTransport' | 'WebSocket') => {
  const calls: unknown[][] = []
  vi.stubGlobal(name, function (...args: unknown[]) {
    calls.push(args)
    throw new Error(`no ${name} here`)
  })
  return calls
}

/** The two stream counts each `new WebTransport()` was given. */
const asked = (calls: unknown[][]) => calls.map(([, init]) => {
  const options = init as Record<string, unknown>
  return [options[OPTION], options[UNI_OPTION]]
})

afterEach(() => {
  vi.unstubAllGlobals()
})

describe('openOnce', () => {
  /** A source of numbered sessions, the ends of each, and the error it fails with once set. */
  const numbered = () => {
    const sessions: { close: () => void, drain: () => void }[] = []
    const made: { failure?: Error, sessions: typeof sessions, source: () => Promise<{ at: number }> } = {
      sessions,
      source: () => {
        if (made.failure) throw made.failure
        let [close, drain] = [() => {}, () => {}]
        const closed = new Promise<void>((resolve) => { close = resolve })
        const draining = new Promise<void>((resolve) => { drain = resolve })
        sessions.push({ close, drain })
        return Promise.resolve({ at: sessions.length, closed, draining })
      },
    }
    return { ...made, made, at: async () => (await openOnce(made.source)).at }
  }

  it('gives every call with one function the same session, until it closes or drains, or did not open', async () => {
    const { made, sessions, at } = numbered()
    expect(await Promise.all([at(), at()])).toEqual([1, 1])
    expect(await at()).toBe(1)
    sessions[0]!.close()
    expect([await at(), await at()]).toEqual([2, 2])
    sessions[1]!.drain()
    expect(await at()).toBe(3)
    // the end of an earlier session takes nothing from the one that followed it
    sessions[1]!.close()
    expect(await at()).toBe(3)
    made.failure = new Error('the relay is down')
    sessions[2]!.close()
    expect(await outcome(at())).toBe(made.failure)
    made.failure = undefined
    expect(await at()).toBe(4)
  })

  it('gives the session of a relay that is about to stop while no other opens, until that one closed', async () => {
    const { made, sessions, at } = numbered()
    expect(await at()).toBe(1)
    made.failure = new Error('the relay takes no new session')
    sessions[0]!.drain()
    expect(await Promise.all([at(), at()])).toEqual([1, 1])
    expect(await at()).toBe(1)
    sessions[0]!.close()
    expect(await outcome(at())).toBe(made.failure)

    made.failure = undefined
    const both = at()
    sessions[1]!.drain()
    sessions[1]!.close()
    expect(await both).toBe(2)
    made.failure = new Error('the relay is gone')
    expect(await outcome(at())).toBe(made.failure)

    made.failure = undefined
    expect(await at()).toBe(3)
    sessions[2]!.drain()
    expect(await at()).toBe(4)
    sessions[3]!.drain()
    // it takes nothing from the one that is given now
    sessions[2]!.close()
    made.failure = new Error('the relay is gone')
    expect(await at()).toBe(4)
  })

  it('gives a new session also to what the function itself put on the end of the last one', async () => {
    const ends: (() => void)[] = []
    const again: Promise<{ at: number }>[] = []
    const source = async () => {
      const session = { at: ends.length + 1, closed: new Promise<void>((resolve) => ends.push(resolve)) }
      session.closed.then(() => again.push(openOnce(source)))
      return session
    }
    expect((await openOnce(source)).at).toBe(1)
    ends[0]!()
    await vi.waitFor(() => expect(again).toHaveLength(1))
    expect((await again[0]!).at).toBe(2)
  })

  it('takes a provider of one\'s own, whose end may reject, or which has none', async () => {
    let made = 0
    const lost = async () => ({ at: ++made, closed: Promise.reject(new Error('the connection was lost')) })
    expect((await openOnce(lost)).at).toBe(1)
    expect((await openOnce(lost)).at).toBe(2)
    const endless = async () => ({ at: ++made })
    expect([(await openOnce(endless)).at, (await openOnce(endless)).at]).toEqual([3, 3])
  })
})

describe('a WebTransport that stays silent', () => {
  afterEach(() => { vi.useRealTimers() })

  it.each([[undefined, 4000], [700, 700]])('given %s ms, is closed after %s, and the WebSocket is next', async (webTransportTimeoutMs, limit) => {
    vi.useFakeTimers()
    const closedWith: number[] = []
    vi.stubGlobal('WebTransport', function () {
      return {
        ready: new Promise(() => {}),
        closed: new Promise(() => {}),
        incomingBidirectionalStreams: new ReadableStream(),
        close: ({ closeCode }: { closeCode: number }) => { closedWith.push(closeCode) },
      }
    })
    const webSockets = made('WebSocket')
    const ended = outcome(connect({ url: 'https://relay.test', webSocketUrl: 'wss://relay.test', webTransportTimeoutMs }))
    await vi.advanceTimersByTimeAsync(limit - 1)
    expect([closedWith, webSockets]).toEqual([[], []])
    await vi.advanceTimersByTimeAsync(1)
    expect(closedWith).toEqual([CloseCode.PROTOCOL_ERROR])
    expect(webSockets).toHaveLength(1)
    await ended
  })
})

describe('connect with sockets', () => {
  it('asks WebTransport for one stream more than `sockets`, for the control stream, with both options', async () => {
    const webTransports = made('WebTransport')
    await outcome(connect({ url: 'https://relay.test', transport: 'webtransport', sockets: 500 }))
    const init = { congestionControl: 'throughput', [OPTION]: 501, [UNI_OPTION]: 501 }
    expect(webTransports).toEqual([['https://relay.test', init]])
  })

  it('gives WebTransport neither option when `sockets` is unset', async () => {
    const webTransports = made('WebTransport')
    await outcome(connect({ url: 'https://relay.test', transport: 'webtransport' }))
    expect(webTransports).toHaveLength(1)
    expect(OPTION in (webTransports[0]![1] as object)).toBe(false)
    expect(UNI_OPTION in (webTransports[0]![1] as object)).toBe(false)
  })

  it('asks for as many unidirectional streams as bidirectional ones, and for 100 at least', async () => {
    const webTransports = made('WebTransport')
    for (const sockets of [1, 98, 499, 70_000]) {
      await outcome(connect({ url: 'https://relay.test', transport: 'webtransport', sockets }))
    }
    expect(asked(webTransports)).toEqual([[100, 100], [100, 100], [500, 500], [65535, 65535]])
  })

  it('asks for 65535 streams at most', async () => {
    const webTransports = made('WebTransport')
    for (const sockets of [65533, 65534, 65535, 1_000_000]) {
      await outcome(connect({ url: 'https://relay.test', transport: 'webtransport', sockets }))
    }
    expect(asked(webTransports)).toEqual([[65534, 65534], [65535, 65535], [65535, 65535], [65535, 65535]])
  })

  it('rejects with RangeError a value that is not a whole number of at least 1, making no carrier', async () => {
    const [webTransports, webSockets] = [made('WebTransport'), made('WebSocket')]
    for (const sockets of [0, -1, 0.5, 1.5, Number.NaN, Number.POSITIVE_INFINITY]) {
      const refused = await outcome(connect({ url: 'https://relay.test', webSocketUrl: 'wss://relay.test', sockets }))
      expect(refused, String(sockets)).toBeInstanceOf(RangeError)
      expect((refused as Error).message).toBe(`\`sockets\` takes a whole number of at least 1, not ${sockets}`)
    }
    expect(webTransports).toEqual([])
    expect(webSockets).toEqual([])
  })

  it('opens the WebSocket as without it', async () => {
    const webSockets: unknown[][] = []
    const socket = new FakeSocket()
    vi.stubGlobal('WebSocket', function (...args: unknown[]) {
      webSockets.push(args)
      // once the carrier listens
      setTimeout(() => socket.receive(MuxKind.DATA, CONTROL_STREAM, encodeRelayPacket(hello(0, 'relay'))))
      return socket
    })
    const session = await connect({ webSocketUrl: 'wss://relay.test', transport: 'websocket', sockets: 500 })
    expect(session.carrier).toBe('websocket')
    expect(webSockets).toEqual([['wss://relay.test']])
    session.close()
  })
})
