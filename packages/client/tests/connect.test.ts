import { afterEach, describe, expect, it, vi } from 'vite-plus/test'

import { connect, openOnce } from '../src'
import { CONTROL_STREAM, encodeRelayPacket, hello, MuxKind } from '../src/protocol'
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
  it('gives every call with one function the same session, until it closes or drains, or did not open', async () => {
    const sessions: { close: () => void, drain: () => void }[] = []
    let failure: Error | undefined
    const source = () => {
      if (failure) throw failure
      let [close, drain] = [() => {}, () => {}]
      const closed = new Promise<void>((resolve) => { close = resolve })
      const draining = new Promise<void>((resolve) => { drain = resolve })
      sessions.push({ close, drain })
      return Promise.resolve({ at: sessions.length, closed, draining })
    }
    const at = async () => (await openOnce(source)).at
    expect(await Promise.all([at(), at()])).toEqual([1, 1])
    expect(await at()).toBe(1)
    sessions[0]!.close()
    expect([await at(), await at()]).toEqual([1, 2])
    sessions[1]!.drain()
    await Promise.resolve()
    expect(await at()).toBe(3)
    // the end of an earlier session takes nothing from the one that followed it
    sessions[1]!.close()
    await Promise.resolve()
    expect(await at()).toBe(3)
    failure = new Error('the relay is down')
    sessions[2]!.close()
    await Promise.resolve()
    expect(await outcome(at())).toBe(failure)
    failure = undefined
    expect(await at()).toBe(4)
  })

  it('takes a provider of one\'s own, whose end may reject, or which has none', async () => {
    let made = 0
    const lost = async () => ({ at: ++made, closed: Promise.reject(new Error('the connection was lost')) })
    expect((await openOnce(lost)).at).toBe(1)
    await Promise.resolve()
    expect((await openOnce(lost)).at).toBe(2)
    const endless = async () => ({ at: ++made, closed: undefined })
    expect([(await openOnce(endless)).at, (await openOnce(endless)).at]).toEqual([3, 3])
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
