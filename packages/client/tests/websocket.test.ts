import type { Carrier, Duplex } from '../src/context'

import { afterEach, describe, expect, it, vi } from 'vite-plus/test'

import { concat, noop, readU32, u32, WebVpnError } from '../src/context'
import {
  CloseCode,
  CONTROL_STREAM,
  decodeClientPacket,
  decodeIpFrame,
  encodeIpFrame,
  encodeRelayPacket,
  ErrorCode,
  Feature,
  hello,
  MIN_DATA_COUNT,
  MuxKind,
  MuxStreamType,
} from '../src/protocol'
import { openSession } from '../src/session'
import { openStack } from '../src/stack'
import { webSocketCarrier } from '../src/websocket'
import { FakeSocket, settle } from './relay'

const mux = async () => {
  const socket = new FakeSocket()
  const carrier = await webSocketCarrier(socket as unknown as WebSocket)
  const incoming = carrier.incoming.getReader()
  const control = (await incoming.read()).value!
  // with `window`, the OPEN gives the client that window toward the relay, or carries those bytes after the type
  const open = async (stream: number, type: number = MuxStreamType.TCP, window?: number | Uint8Array) => {
    const after = typeof window === 'number' ? u32(window) : window
    const payload = after === undefined ? Uint8Array.of(type) : concat(Uint8Array.of(type), after)
    socket.receive(MuxKind.OPEN, stream, payload)
    return (await incoming.read()).value as Duplex
  }
  return { socket, carrier, control, open }
}

const credits = (socket: FakeSocket, stream: number) => socket.frames(MuxKind.CREDIT, stream).map(({ payload }) => readU32(payload))

const sizes = (socket: FakeSocket, stream: number) => socket.frames(MuxKind.DATA, stream).map(({ payload }) => payload.byteLength)

const total = (socket: FakeSocket, stream: number) => sizes(socket, stream).reduce((sum, size) => sum + size, 0)

// sets the mux's clock to 0, and returns a relay that credits all stream 3 holds at `at` ms, and what it then sent
const clocked = (socket: FakeSocket) => {
  let now = 0
  vi.spyOn(performance, 'now').mockImplementation(() => now)
  let credited = 0
  return (at: number) => {
    now = at
    const from = total(socket, 3)
    socket.receive(MuxKind.CREDIT, 3, u32(from - credited))
    credited = from
    return total(socket, 3) - from
  }
}

// the client's requests on the control stream
const requests = (socket: FakeSocket) =>
  socket.frames(MuxKind.DATA, CONTROL_STREAM).map(({ payload }) => decodeClientPacket(payload)!.packet)

// the bytes of stream 7 sent ahead of the first request of `type`, or undefined before that request
const ahead = (socket: FakeSocket, type: string) => {
  const at = socket.sent.findIndex(({ kind, stream, payload }) =>
    kind === MuxKind.DATA && stream === CONTROL_STREAM && decodeClientPacket(payload)!.packet.type === type)
  if (at < 0) return undefined
  return socket.sent.slice(0, at).reduce((sum, { kind, stream, payload }) =>
    kind === MuxKind.DATA && stream === 7 ? sum + payload.byteLength : sum, 0)
}

// a TCP socket of a session over `socket`, on stream 7, whose OPEN gives `window`
const tcpOver = async (socket: FakeSocket, window: number) => {
  const opening = openSession(await webSocketCarrier(socket as unknown as WebSocket))
  socket.receive(MuxKind.DATA, CONTROL_STREAM, encodeRelayPacket(hello(0, 'relay')))
  const session = await opening
  const remote = { ip: Uint8Array.of(203, 0, 113, 9), port: 80 }
  const connecting = session.tcpConnect(remote)
  await settle()
  const asked = socket.frames(MuxKind.DATA, CONTROL_STREAM).at(-1)!
  const { id } = decodeClientPacket(asked.payload)!.packet as { id: number }
  socket.receive(MuxKind.OPEN, 7, concat(Uint8Array.of(MuxStreamType.TCP), u32(window)))
  socket.receive(MuxKind.DATA, 7, u32(7))
  const local = { ip: Uint8Array.of(198, 18, 0, 1), port: 4000 }
  socket.receive(MuxKind.DATA, CONTROL_STREAM, encodeRelayPacket({ type: 'socket', id, socket: 7, local, remote }))
  return connecting
}

// an engine whose writable's controller has no signal, as Safari before 16.4 and Chrome before 98
const withoutControllerSignal = () =>
  vi.spyOn(WritableStreamDefaultController.prototype, 'signal', 'get').mockReturnValue(undefined as never)

afterEach(() => {
  vi.useRealTimers()
  vi.restoreAllMocks()
})

describe('the WebSocket mux', () => {
  it('opens with the control stream, whose frames go on stream 0', async () => {
    const { socket, control } = await mux()
    expect(socket.binaryType).toBe('arraybuffer')
    await control.writable.getWriter().write(Uint8Array.of(1, 2))
    expect(socket.sent).toEqual([{ kind: MuxKind.DATA, stream: CONTROL_STREAM, payload: Uint8Array.of(1, 2) }])
    socket.receive(MuxKind.DATA, CONTROL_STREAM, Uint8Array.of(3))
    expect((await control.readable.getReader().read()).value).toEqual(Uint8Array.of(3))
    expect(socket.frames(MuxKind.CREDIT)).toEqual([])
  })

  it('grants no credit up front, and credits the bytes the reader took off the stream', async () => {
    const { socket, open } = await mux()
    const { readable } = await open(3)
    socket.receive(MuxKind.DATA, 3, new Uint8Array(1000))
    socket.receive(MuxKind.DATA, 3, new Uint8Array(500))
    await settle()
    expect(credits(socket, 3)).toEqual([])
    const reader = readable.getReader()
    expect((await reader.read()).value?.byteLength).toBe(1000)
    expect(credits(socket, 3)).toEqual([1000])
    expect((await reader.read()).value?.byteLength).toBe(500)
    expect(credits(socket, 3)).toEqual([1000, 500])
  })

  it('resets a stream the relay sent past its window', async () => {
    const { socket, open } = await mux()
    const { readable } = await open(3)
    socket.receive(MuxKind.DATA, 3, new Uint8Array(1048576))
    expect(socket.frames(MuxKind.RESET, 3)).toEqual([])
    socket.receive(MuxKind.DATA, 3, Uint8Array.of(1))
    expect(socket.frames(MuxKind.RESET, 3)).toHaveLength(1)
    await expect(readable.getReader().read()).rejects.toThrow('the relay sent past the window')
  })

  it('cuts what a stream writes into DATA frames of at most 16 KiB', async () => {
    const { socket, open } = await mux()
    const { writable } = await open(3)
    await writable.getWriter().write(new Uint8Array(40 * 1024))
    expect(sizes(socket, 3)).toEqual([16384, 16384, 8192])
  })

  it('sends control frames and CREDITs at once, ahead of bulk data waiting for the socket\'s buffer to drain', async () => {
    vi.useFakeTimers()
    const { socket, control, open } = await mux()
    const [one, two] = [await open(3), await open(5)]
    socket.bufferedAmount = 2 * 1024 * 1024
    const written = one.writable.getWriter().write(Uint8Array.of(7))
    await control.writable.getWriter().write(Uint8Array.of(1))
    socket.receive(MuxKind.DATA, 5, Uint8Array.of(2, 3))
    await two.readable.getReader().read()
    await vi.advanceTimersByTimeAsync(100)
    const kinds = () => socket.sent.map(({ kind, stream }) => [kind, stream])
    expect(kinds()).toEqual([[MuxKind.DATA, CONTROL_STREAM], [MuxKind.CREDIT, 5]])
    socket.bufferedAmount = 0
    await vi.advanceTimersByTimeAsync(40)
    await written
    expect(kinds()).toEqual([[MuxKind.DATA, CONTROL_STREAM], [MuxKind.CREDIT, 5], [MuxKind.DATA, 3]])
  })

  it('holds a stream with a window at 128 KiB sent and not credited until a CREDIT measures the way', async () => {
    vi.useFakeTimers()
    const { socket, open } = await mux()
    const { writable } = await open(3, MuxStreamType.TCP, 1024 * 1024)
    void writable.getWriter().write(new Uint8Array(400 * 1024))
    await settle()
    expect(sizes(socket, 3)).toEqual(Array(8).fill(16384))
    await vi.advanceTimersByTimeAsync(100)
    expect(total(socket, 3)).toBe(128 * 1024)
    socket.receive(MuxKind.CREDIT, 3, u32(16384))
    expect(total(socket, 3)).toBeGreaterThan(128 * 1024)
  })

  it('bounds a stream by twice what its CREDITs show in flight, or that and 128 KiB when more', async () => {
    const { socket, open } = await mux()
    const creditAll = clocked(socket)
    const { writable } = await open(3, MuxStreamType.TCP, 4 * 1024 * 1024)
    void writable.getWriter().write(new Uint8Array(3 * 1024 * 1024))
    await settle()
    expect(total(socket, 3)).toBe(128 * 1024)
    // credited 50 ms after it went, the shortest time yet: all it held was in flight, so it may send twice as much
    expect(creditAll(50)).toBe(256 * 1024)
    expect(creditAll(100)).toBe(512 * 1024)
    // 150 ms, three times the shortest: a third of the 512 KiB it held was in flight, and it may hold twice that
    expect(creditAll(250)).toBe(Math.floor(2 * 512 * 1024 / 3))
    // 1000 ms, 20 times the shortest: a twentieth was in flight, and it may hold that and 128 KiB
    expect(creditAll(1250)).toBe(Math.floor(Math.floor(2 * 512 * 1024 / 3) / 20 + 128 * 1024))
  })

  it('takes no time from a CREDIT that comes within one step of the clock', async () => {
    const { socket, open } = await mux()
    const creditAll = clocked(socket)
    const { writable } = await open(3, MuxStreamType.TCP, 4 * 1024 * 1024)
    void writable.getWriter().write(new Uint8Array(3 * 1024 * 1024))
    await settle()
    // the same reading as the frames: all it held was in flight
    expect(creditAll(0)).toBe(256 * 1024)
    // 60 ms, the first time measured: all it held was in flight again
    expect(creditAll(60)).toBe(512 * 1024)
  })

  it('measures the way by the shortest time any stream of the session took to its CREDIT', async () => {
    let now = 0
    vi.spyOn(performance, 'now').mockImplementation(() => now)
    const { socket, open } = await mux()
    const window = 4 * 1024 * 1024
    const [one, two] = [await open(3, MuxStreamType.TCP, window), await open(5, MuxStreamType.TCP, window)]
    void one.writable.getWriter().write(new Uint8Array(16384))
    await settle()
    now = 50
    socket.receive(MuxKind.CREDIT, 3, u32(16384))
    void two.writable.getWriter().write(new Uint8Array(3 * 1024 * 1024))
    await settle()
    expect(total(socket, 5)).toBe(128 * 1024)
    now = 500
    socket.receive(MuxKind.CREDIT, 5, u32(128 * 1024))
    // 450 ms, nine times the session's shortest: a ninth of what it held was in flight
    expect(total(socket, 5) - 128 * 1024).toBe(Math.floor(128 * 1024 / 9 + 128 * 1024))
  })

  it('counts a DATA frame shorter than 512 bytes as 512 in what the stream holds', async () => {
    vi.spyOn(performance, 'now').mockReturnValue(0)
    const { socket, open } = await mux()
    const { writable } = await open(3, MuxStreamType.TCP, 4 * 1024 * 1024)
    const writer = writable.getWriter()
    await writer.write(new Uint8Array(10))
    socket.receive(MuxKind.CREDIT, 3, u32(512))
    void writer.write(new Uint8Array(400 * 1024))
    await settle()
    // the 512 it held were credited at once, so all were in flight: it holds nothing, and may hold 512 and 128 KiB
    expect(total(socket, 3)).toBe(10 + 512 + 128 * 1024)
  })

  it('sends control frames and CREDITs at once, ahead of a stream\'s data that waits for its CREDITs', async () => {
    const { socket, control, open } = await mux()
    const [one, two] = [await open(3, MuxStreamType.TCP, 1024 * 1024), await open(5)]
    void one.writable.getWriter().write(new Uint8Array(200 * 1024))
    await settle()
    const from = socket.sent.length
    await control.writable.getWriter().write(Uint8Array.of(1))
    socket.receive(MuxKind.DATA, 5, Uint8Array.of(2, 3))
    await two.readable.getReader().read()
    const kinds = () => socket.sent.slice(from).map(({ kind, stream }) => [kind, stream])
    expect(kinds()).toEqual([[MuxKind.DATA, CONTROL_STREAM], [MuxKind.CREDIT, 5]])
    socket.receive(MuxKind.CREDIT, 3, u32(16384))
    expect(kinds().slice(0, 3)).toEqual([[MuxKind.DATA, CONTROL_STREAM], [MuxKind.CREDIT, 5], [MuxKind.DATA, 3]])
  })

  it('takes turns between streams, one piece each', async () => {
    vi.useFakeTimers()
    const { socket, open } = await mux()
    const [one, two] = [await open(3), await open(5)]
    socket.bufferedAmount = 2 * 1024 * 1024
    const written = Promise.all([
      one.writable.getWriter().write(new Uint8Array(40 * 1024)),
      two.writable.getWriter().write(new Uint8Array(20 * 1024)),
    ])
    await vi.advanceTimersByTimeAsync(10)
    socket.bufferedAmount = 0
    await vi.advanceTimersByTimeAsync(40)
    await written
    expect(socket.frames(MuxKind.DATA).map(({ stream, payload }) => [stream, payload.byteLength]))
      .toEqual([[3, 16384], [5, 16384], [3, 16384], [5, 4096], [3, 8192]])
  })

  it('keeps a stream\'s bytes in order between other frames, and sends its FIN after its last byte', async () => {
    vi.useFakeTimers()
    const { socket, control, open } = await mux()
    const [one, two] = [await open(3, MuxStreamType.TCP, 1024 * 1024), await open(5)]
    socket.bufferedAmount = 2 * 1024 * 1024
    const bytes = Uint8Array.from({ length: 300 * 1024 }, (_, at) => at % 251)
    const writer = one.writable.getWriter()
    const ending = Promise.all([
      writer.write(bytes.subarray(0, 100 * 1024)),
      writer.write(bytes.subarray(100 * 1024)),
      writer.close(),
    ])
    void two.writable.getWriter().write(new Uint8Array(50 * 1024))
    await control.writable.getWriter().write(Uint8Array.of(1))
    socket.bufferedAmount = 0
    await vi.advanceTimersByTimeAsync(40)
    expect(total(socket, 3)).toBe(128 * 1024)
    expect(socket.frames(MuxKind.FIN, 3)).toEqual([])
    let ended = false
    void ending.then(() => { ended = true })
    for (let credited = 0, turn = 0; turn < 20 && !ended; turn++) {
      const held = total(socket, 3) - credited
      socket.receive(MuxKind.CREDIT, 3, u32(held))
      credited += held
      await settle()
    }
    await ending
    const frames = socket.sent.filter(({ stream }) => stream === 3)
    expect(frames.map(({ kind }) => kind)).toEqual([...frames.slice(1).map(() => MuxKind.DATA), MuxKind.FIN])
    expect(frames.map(({ payload }) => payload).reduce(concat)).toEqual(bytes)
    // the other stream's pieces came between this one's
    const streams = socket.frames(MuxKind.DATA).map(({ stream }) => stream)
    expect(streams.filter((stream) => stream !== CONTROL_STREAM).slice(0, 4)).toEqual([3, 5, 3, 5])
  })

  it('drops what waits for its CREDITs when the WebSocket closes, and sends nothing more', async () => {
    vi.useFakeTimers()
    const { socket, carrier, open } = await mux()
    const { writable } = await open(3, MuxStreamType.TCP, 1024 * 1024)
    const written = writable.getWriter().write(new Uint8Array(200 * 1024)).catch((error: unknown) => error)
    await settle()
    expect(total(socket, 3)).toBe(128 * 1024)
    carrier.close(CloseCode.NORMAL, 'done')
    socket.end(4000, 'done')
    expect(await written).toMatchObject({ message: 'the WebSocket closed' })
    await vi.advanceTimersByTimeAsync(100)
    expect(total(socket, 3)).toBe(128 * 1024)
  })

  it('sends as before where the OPEN gives no window, and ignores a CREDIT there or on an unknown stream', async () => {
    const { socket, open } = await mux()
    const { writable } = await open(3)
    socket.receive(MuxKind.CREDIT, 3, u32(1))
    socket.receive(MuxKind.CREDIT, 9, u32(1))
    await writable.getWriter().write(new Uint8Array(2 * 1024 * 1024))
    expect(total(socket, 3)).toBe(2 * 1024 * 1024)
  })

  it('sends no byte past the window a stream\'s OPEN gives, and goes on with each CREDIT', async () => {
    const { socket, open } = await mux()
    const { writable } = await open(3, MuxStreamType.TCP, 40 * 1024)
    let done = false
    const written = writable.getWriter().write(new Uint8Array(100 * 1024)).then(() => { done = true })
    await settle()
    expect(sizes(socket, 3)).toEqual([16384, 16384, 8192])
    socket.receive(MuxKind.CREDIT, 3, u32(36 * 1024))
    await settle()
    expect(sizes(socket, 3)).toEqual([16384, 16384, 8192, 16384, 16384, 4096])
    expect(done).toBe(false)
    socket.receive(MuxKind.CREDIT, 3, u32(1024 * 1024))
    await written
    expect(total(socket, 3)).toBe(100 * 1024)
  })

  it('counts a DATA frame shorter than 512 bytes as 512 against the window', async () => {
    const { socket, open } = await mux()
    const { writable } = await open(3, MuxStreamType.TCP, 1024)
    const writer = writable.getWriter()
    await writer.write(new Uint8Array(10))
    await writer.write(new Uint8Array(10))
    const third = writer.write(new Uint8Array(10))
    await settle()
    expect(sizes(socket, 3)).toEqual([10, 10])
    socket.receive(MuxKind.CREDIT, 3, u32(512))
    await third
    expect(sizes(socket, 3)).toEqual([10, 10, 10])
  })

  it('sends nothing for an empty write, and counts nothing for it against the window', async () => {
    const { socket, open } = await mux()
    const { writable } = await open(3, MuxStreamType.TCP, 512)
    const writer = writable.getWriter()
    await writer.write(new Uint8Array(0))
    const second = writer.write(new Uint8Array(10))
    await settle()
    expect(sizes(socket, 3)).toEqual([10])
    await second
  })

  it('gives the other streams their turns while one waits for credit', async () => {
    const { socket, open } = await mux()
    const [one, two] = [await open(3, MuxStreamType.TCP, 1024), await open(5)]
    const waiting = one.writable.getWriter().write(new Uint8Array(4096))
    await two.writable.getWriter().write(new Uint8Array(40 * 1024))
    expect(socket.frames(MuxKind.DATA).map(({ stream, payload }) => [stream, payload.byteLength]))
      .toEqual([[3, 1024], [5, 16384], [5, 16384], [5, 8192]])
    socket.receive(MuxKind.CREDIT, 3, u32(3072))
    await waiting
    expect(sizes(socket, 3)).toEqual([1024, 3072])
  })

  it('puts a stream a CREDIT brings back at the end of the turns', async () => {
    vi.useFakeTimers()
    const { socket, open } = await mux()
    const [one, two] = [await open(3, MuxStreamType.TCP, 1024), await open(5)]
    const waiting = one.writable.getWriter().write(new Uint8Array(4096))
    await settle()
    socket.bufferedAmount = 2 * 1024 * 1024
    const written = two.writable.getWriter().write(new Uint8Array(20 * 1024))
    socket.receive(MuxKind.CREDIT, 3, u32(3072))
    socket.bufferedAmount = 0
    await vi.advanceTimersByTimeAsync(40)
    await Promise.all([waiting, written])
    expect(socket.frames(MuxKind.DATA).map(({ stream, payload }) => [stream, payload.byteLength]))
      .toEqual([[3, 1024], [5, 16384], [3, 3072], [5, 4096]])
  })

  it('rejects a write that waits for credit when the relay resets the stream', async () => {
    const { socket, open } = await mux()
    const { writable } = await open(3, MuxStreamType.TCP, 0)
    const written = writable.getWriter().write(Uint8Array.of(1))
    socket.receive(MuxKind.RESET, 3)
    await expect(written).rejects.toThrow('the relay reset the stream')
    expect(socket.frames(MuxKind.DATA, 3)).toEqual([])
  })

  it('goes on with an upload on a CREDIT that comes after the relay finished its side', async () => {
    const { socket, open } = await mux()
    const { readable, writable } = await open(3, MuxStreamType.TCP, 0)
    socket.receive(MuxKind.FIN, 3)
    expect(await readable.getReader().read()).toEqual({ done: true, value: undefined })
    const written = writable.getWriter().write(Uint8Array.of(1, 2))
    await settle()
    expect(socket.frames(MuxKind.DATA, 3)).toEqual([])
    socket.receive(MuxKind.CREDIT, 3, u32(512))
    await written
    expect(socket.frames(MuxKind.DATA, 3).map(({ payload }) => payload)).toEqual([Uint8Array.of(1, 2)])
  })

  it('ends the window on a CREDIT of 4294967295, and sends without one from then on', async () => {
    const { socket, open } = await mux()
    const { writable } = await open(3, MuxStreamType.TCP, 1024)
    const writer = writable.getWriter()
    const waiting = writer.write(new Uint8Array(4096))
    await settle()
    expect(sizes(socket, 3)).toEqual([1024])
    socket.receive(MuxKind.CREDIT, 3, u32(0xffffffff))
    await waiting
    await writer.write(new Uint8Array(2 * 1024 * 1024))
    expect(total(socket, 3)).toBe(4096 + 2 * 1024 * 1024)
  })

  it('ignores a CREDIT that is not 4 bytes', async () => {
    const { socket, open } = await mux()
    const { writable } = await open(3, MuxStreamType.TCP, 0)
    const written = writable.getWriter().write(Uint8Array.of(1))
    socket.receive(MuxKind.CREDIT, 3, Uint8Array.of(0, 0, 2, 0, 0))
    socket.receive(MuxKind.CREDIT, 3, Uint8Array.of(0, 2, 0))
    await settle()
    expect(socket.frames(MuxKind.DATA, 3)).toEqual([])
    socket.receive(MuxKind.CREDIT, 3, u32(512))
    await written
  })

  it('takes an OPEN cut short inside its window as one that gives none', async () => {
    const { socket, open } = await mux()
    const { writable } = await open(3, MuxStreamType.TCP, Uint8Array.of(0, 0, 0))
    await writable.getWriter().write(new Uint8Array(2 * 1024 * 1024))
    expect(total(socket, 3)).toBe(2 * 1024 * 1024)
  })

  it('keeps one turn for a stream a CREDIT comes for while it waits for the socket\'s buffer', async () => {
    vi.useFakeTimers()
    const { socket, open } = await mux()
    const [one, two] = [await open(3, MuxStreamType.TCP, 1024 * 1024), await open(5)]
    socket.bufferedAmount = 2 * 1024 * 1024
    const written = Promise.all([
      one.writable.getWriter().write(new Uint8Array(40 * 1024)),
      two.writable.getWriter().write(new Uint8Array(20 * 1024)),
    ])
    await vi.advanceTimersByTimeAsync(10)
    socket.receive(MuxKind.CREDIT, 3, u32(1))
    socket.bufferedAmount = 0
    await vi.advanceTimersByTimeAsync(40)
    await written
    expect(socket.frames(MuxKind.DATA).map(({ stream }) => stream)).toEqual([3, 5, 3, 5, 3])
  })

  it('resets a stream at once when its writable is aborted while a write waits for credit', async () => {
    const { socket, open } = await mux()
    const { writable } = await open(3, MuxStreamType.TCP, 0)
    const writer = writable.getWriter()
    const written = writer.write(Uint8Array.of(1))
    await settle()
    const aborted = writer.abort(new Error('stop'))
    await expect(written).rejects.toThrow('the stream was aborted')
    await aborted
    expect(socket.frames(MuxKind.RESET, 3)).toHaveLength(1)
    expect(socket.frames(MuxKind.DATA, 3)).toEqual([])
  })

  it('runs a stream where the engine gives the writable\'s controller no signal', async () => {
    withoutControllerSignal()
    const { socket, open } = await mux()
    const { writable } = await open(3, MuxStreamType.TCP, 1024)
    const writer = writable.getWriter()
    await writer.write(Uint8Array.of(1))
    expect(sizes(socket, 3)).toEqual([1])
    socket.receive(MuxKind.RESET, 3)
    await expect(writer.close()).rejects.toThrow()
    await expect(writer.closed).rejects.toThrow('the relay reset the stream')
    expect(socket.frames(MuxKind.FIN, 3)).toEqual([])
  })

  it('runs a TCP socket where the engine gives the writable\'s controller no signal', async () => {
    vi.useFakeTimers()
    withoutControllerSignal()
    const socket = new FakeSocket()
    const writer = (await tcpOver(socket, 1024)).writable.getWriter()
    await writer.write(Uint8Array.of(1))
    expect(sizes(socket, 7)).toEqual([1])
    socket.receive(MuxKind.RESET, 7)
    const closed = writer.close().catch((error: unknown) => error)
    // a failed close waits a second for the download to tell whether the peer reset, and a turn for the session's end
    await vi.advanceTimersByTimeAsync(1001)
    expect(await closed).toBeInstanceOf(Error)
    expect(socket.frames(MuxKind.FIN, 7)).toEqual([])
  })

  it('fails a TCP socket\'s write with CONNECTION_RESET at once when the relay resets its stream for the peer', async () => {
    vi.useFakeTimers()
    const socket = new FakeSocket()
    const tcp = await tcpOver(socket, 0)
    socket.receive(MuxKind.DATA, 7, Uint8Array.of(5, 6))
    let written: unknown
    void tcp.writable.getWriter().write(Uint8Array.of(1)).catch((error: unknown) => { written = error })
    await settle()
    socket.receive(MuxKind.RESET, 7, Uint8Array.of(0, 0, 0, 1))
    // with no timer run: the write does not wait for the readable, which holds bytes ahead of the reset
    await settle()
    expect(written).toBeInstanceOf(WebVpnError)
    expect(written).toMatchObject({ code: ErrorCode.CONNECTION_RESET })
    const reader = tcp.readable.getReader()
    expect((await reader.read()).value).toEqual(Uint8Array.of(5, 6))
    expect(await reader.read().catch((error: unknown) => error)).toMatchObject({ code: ErrorCode.CONNECTION_RESET })
  })

  it('fails a TCP socket\'s finish with CONNECTION_RESET at once after the peer\'s reset, and closes', async () => {
    vi.useFakeTimers()
    const socket = new FakeSocket()
    const tcp = await tcpOver(socket, 1024)
    socket.receive(MuxKind.DATA, 7, Uint8Array.of(5, 6))
    socket.receive(MuxKind.RESET, 7, Uint8Array.of(0, 0, 0, 1))
    await settle()
    let finished: unknown
    void tcp.writable.getWriter().close().catch((error: unknown) => { finished = error })
    void tcp.close()
    // with no timer run, though nobody reads the socket, which would tell of the reset too
    await settle()
    expect(finished).toMatchObject({ code: ErrorCode.CONNECTION_RESET })
    expect(ahead(socket, 'tcpClose')).toBeDefined()
  })

  it('fails a TCP socket\'s write with the session\'s error at once when the session ends', async () => {
    vi.useFakeTimers()
    const socket = new FakeSocket()
    const tcp = await tcpOver(socket, 0)
    let written: unknown
    void tcp.writable.getWriter().write(Uint8Array.of(1)).catch((error: unknown) => { written = error })
    await settle()
    socket.end(4004, 'stopping')
    // with no timer run, though nobody reads the socket, which would tell that its download ended too
    await settle()
    expect(written).toMatchObject({ closeCode: CloseCode.RESTARTING })
  })

  it('resets a TCP socket\'s stream at once when its writable is aborted while a write waits for credit', async () => {
    vi.useFakeTimers()
    const socket = new FakeSocket()
    const writer = (await tcpOver(socket, 0)).writable.getWriter()
    let written: unknown
    void writer.write(Uint8Array.of(1)).catch((error: unknown) => { written = error })
    await settle()
    const reason = new Error('stop')
    let aborted = false
    void writer.abort(reason).then(() => { aborted = true })
    await settle()
    expect(socket.frames(MuxKind.RESET, 7)).toHaveLength(1)
    expect(written).toBe(reason)
    expect(aborted).toBe(true)
    expect(socket.frames(MuxKind.DATA, 7)).toEqual([])
  })

  it('sends a TCP socket\'s close after the write in flight, which waits for the relay\'s CREDITs', async () => {
    const socket = new FakeSocket()
    const tcp = await tcpOver(socket, 4 * 1024 * 1024)
    void tcp.writable.getWriter().write(new Uint8Array(1024 * 1024))
    await settle()
    expect(total(socket, 7)).toBe(128 * 1024)
    let closed = false
    const closing = tcp.close().then(() => { closed = true })
    await settle()
    expect(ahead(socket, 'tcpClose')).toBeUndefined()
    for (let credited = 0, turn = 0; turn < 20 && total(socket, 7) < 1024 * 1024; turn++) {
      const held = total(socket, 7) - credited
      socket.receive(MuxKind.CREDIT, 7, u32(held))
      credited += held
      await settle()
    }
    await settle()
    expect(ahead(socket, 'tcpClose')).toBe(1024 * 1024)
    expect(closed).toBe(false)
    const { id } = requests(socket).at(-1) as { id: number }
    socket.receive(MuxKind.DATA, CONTROL_STREAM, encodeRelayPacket({ type: 'ok', id }))
    await closing
  })

  it.for(['before it', 'once the writer was ready'] as const)('sends a TCP socket\'s close after every write and the finish that were queued %s', async (when) => {
    const socket = new FakeSocket()
    const tcp = await tcpOver(socket, 0)
    const writer = tcp.writable.getWriter()
    const queue = () => Promise.all([writer.write(Uint8Array.of(1)), writer.write(Uint8Array.of(2)), writer.close()]).catch(noop)
    void (when === 'before it' ? queue() : writer.ready.then(queue))
    void tcp.close().catch(noop)
    for (let sent = 0; sent < 2; sent++) {
      await settle()
      expect(total(socket, 7)).toBe(sent)
      expect(ahead(socket, 'tcpClose')).toBeUndefined()
      socket.receive(MuxKind.CREDIT, 7, u32(MIN_DATA_COUNT))
    }
    await settle()
    await settle()
    expect(ahead(socket, 'tcpClose')).toBe(2)
    expect(socket.sent.at(-2)).toMatchObject({ kind: MuxKind.FIN, stream: 7 })
  })

  it('sends a TCP socket\'s close after 10 s when its write gets no CREDIT, and a reset at once', async () => {
    vi.useFakeTimers()
    const sockets = [new FakeSocket(), new FakeSocket()]
    const [late, stopped] = await Promise.all(sockets.map((socket) => tcpOver(socket, 4 * 1024 * 1024)))
    for (const tcp of [late!, stopped!]) void tcp.writable.getWriter().write(new Uint8Array(1024 * 1024)).catch(noop)
    void late!.close().catch(noop)
    await vi.advanceTimersByTimeAsync(9999)
    expect(ahead(sockets[0]!, 'tcpClose')).toBeUndefined()
    await vi.advanceTimersByTimeAsync(1)
    expect(ahead(sockets[0]!, 'tcpClose')).toBe(128 * 1024)
    void stopped!.close().catch(noop)
    void stopped!.reset().catch(noop)
    await settle()
    expect(ahead(sockets[1]!, 'tcpReset')).toBe(128 * 1024)
    await vi.advanceTimersByTimeAsync(10_000)
    expect(requests(sockets[1]!).map(({ type }) => type)).toEqual(['hello', 'tcpConnect', 'tcpReset'])
  })

  it('keeps a mux abort behind the reply to TcpReset when the peer finished first', async () => {
    const socket = new FakeSocket()
    const tcp = await tcpOver(socket, 1 << 20)
    socket.receive(MuxKind.FIN, 7)
    expect((await tcp.readable.getReader().read()).done).toBe(true)
    const resetting = tcp.reset()
    await settle()
    const request = requests(socket).at(-1)!
    if (request.type !== 'tcpReset') throw new Error('the reset was not sent')
    expect(socket.frames(MuxKind.RESET, 7)).toHaveLength(0)
    socket.receive(MuxKind.DATA, CONTROL_STREAM, encodeRelayPacket({ type: 'ok', id: request.id }))
    await resetting
    await settle()
    expect(socket.frames(MuxKind.RESET, 7)).toHaveLength(1)
  })

  it.for([0, 2])('ends both directions when the page cancels a TCP socket whose peer finished, with %i bytes unread', async (bytes) => {
    const socket = new FakeSocket()
    const tcp = await tcpOver(socket, 1 << 20)
    if (bytes) socket.receive(MuxKind.DATA, 7, new Uint8Array(bytes))
    socket.receive(MuxKind.FIN, 7)
    await settle()
    await tcp.readable.cancel()
    expect(socket.frames(MuxKind.RESET, 7)).toHaveLength(1)
  })

  it('leaves the relay to pass on the upload when the page cancels a TCP socket it closed', async () => {
    const socket = new FakeSocket()
    const tcp = await tcpOver(socket, 1 << 20)
    socket.receive(MuxKind.DATA, 7, Uint8Array.of(5, 6))
    await settle()
    void tcp.close().catch(noop)
    await tcp.readable.cancel()
    await settle()
    expect(ahead(socket, 'tcpClose')).toBe(0)
    expect(socket.frames(MuxKind.RESET, 7)).toEqual([])
  })

  it('stops a TCP socket\'s upload once the relay ended the stream of the closed socket', async () => {
    const socket = new FakeSocket()
    const tcp = await tcpOver(socket, 4 * 1024 * 1024)
    const writer = tcp.writable.getWriter()
    const written = writer.write(new Uint8Array(1024 * 1024)).catch((error: unknown) => error)
    await settle()
    const resetting = tcp.reset()
    await settle()
    const { id } = requests(socket).at(-1) as { id: number }
    socket.receive(MuxKind.DATA, CONTROL_STREAM, encodeRelayPacket({ type: 'ok', id }))
    await resetting
    expect(socket.frames(MuxKind.RESET, 7)).toEqual([])
    socket.receive(MuxKind.FIN, 7)
    expect(await written).toBeInstanceOf(Error)
    expect(socket.frames(MuxKind.RESET, 7)).toHaveLength(1)
    socket.receive(MuxKind.CREDIT, 7, u32(128 * 1024))
    expect(total(socket, 7)).toBe(128 * 1024)
    expect(await writer.write(Uint8Array.of(1)).catch((error: unknown) => error)).toBeInstanceOf(Error)
  })

  it('closes a session that read nothing since a request that got no answer, as when the network is gone', async () => {
    vi.useFakeTimers()
    const sockets = Array.from({ length: 3 }, () => new FakeSocket())
    for (const socket of sockets) {
      const tcp = await tcpOver(socket, 0)
      void tcp.setOption({ type: 'noDelay', value: true }).catch(noop)
    }
    // not an answer, but the network is there
    await vi.advanceTimersByTimeAsync(5000)
    sockets[1]!.receive(MuxKind.DATA, 7, Uint8Array.of(1))
    await vi.advanceTimersByTimeAsync(4999)
    sockets[2]!.receive(MuxKind.DATA, 7, Uint8Array.of(1))
    expect(sockets[0]!.closedWith).toBeUndefined()
    await vi.advanceTimersByTimeAsync(1)
    const closed = sockets.map(({ closedWith }) => closedWith)
    expect(closed).toEqual([[4001, 'the relay answers nothing'], undefined, undefined])
  })

  it('lets a page that stood still for a minute read the answer that came meanwhile', async () => {
    vi.useFakeTimers()
    const socket = new FakeSocket()
    const tcp = await tcpOver(socket, 0)
    const asked = tcp.setOption({ type: 'noDelay', value: true })
    await vi.advanceTimersByTimeAsync(2000)
    // each timer that is due runs once, ahead of the messages
    const { clock } = Date as unknown as { clock: { jump: (ms: number) => void } }
    clock.jump(60_000)
    const { id } = requests(socket).at(-1) as { id: number }
    socket.receive(MuxKind.DATA, CONTROL_STREAM, encodeRelayPacket({ type: 'ok', id }))
    await asked
    expect(socket.closedWith).toBeUndefined()
  })

  it('finishes and resets streams both ways', async () => {
    const { socket, open } = await mux()
    const first = await open(3)
    socket.receive(MuxKind.FIN, 3)
    expect(await first.readable.getReader().read()).toEqual({ done: true, value: undefined })
    await first.writable.close()
    expect(socket.frames(MuxKind.FIN, 3)).toHaveLength(1)

    const second = await open(5)
    socket.receive(MuxKind.RESET, 5, Uint8Array.of(0, 0, 0, 1))
    await expect(second.readable.getReader().read()).rejects.toMatchObject({ streamErrorCode: 1 })
    await expect(second.writable.getWriter().write(Uint8Array.of(1))).rejects.toThrow()

    const third = await open(7)
    await third.readable.cancel()
    expect(socket.frames(MuxKind.RESET, 7)).toHaveLength(1)
  })

  it('hands a UDP stream over as a stream toward the client, and sends datagrams as DATAGRAM frames', async () => {
    const { socket, carrier } = await mux()
    socket.receive(MuxKind.OPEN, 9, Uint8Array.of(MuxStreamType.UDP_DOWNLOAD))
    const readable = (await carrier.incomingUni.getReader().read()).value!
    socket.receive(MuxKind.DATA, 9, Uint8Array.of(4))
    expect((await readable.getReader().read()).value).toEqual(Uint8Array.of(4))
    carrier.sendDatagram(Uint8Array.of(5))
    socket.bufferedAmount = 3 * 1024 * 1024
    carrier.sendDatagram(Uint8Array.of(6))
    expect(socket.frames(MuxKind.DATAGRAM).map(({ payload }) => payload)).toEqual([Uint8Array.of(5)])
  })

  it('carries an IP tunnel\'s stream both ways, as a TCP socket\'s', async () => {
    const { socket, open } = await mux()
    const { readable, writable } = await open(11, MuxStreamType.IP)
    socket.receive(MuxKind.DATA, 11, Uint8Array.of(0, 1, 7))
    expect((await readable.getReader().read()).value).toEqual(Uint8Array.of(0, 1, 7))
    expect(credits(socket, 11)).toEqual([3])
    await writable.getWriter().write(Uint8Array.of(0, 1, 8))
    expect(socket.frames(MuxKind.DATA, 11).map(({ payload }) => payload)).toEqual([Uint8Array.of(0, 1, 8)])
  })

  it('reads the session close code from the WebSocket close code, and LOST from any other', async () => {
    const closes: [number, Promise<unknown>][] = []
    for (const code of [4004, 1006]) {
      const { socket, carrier } = await mux()
      socket.end(code, 'stopping')
      closes.push([code, carrier.closed])
    }
    expect(await closes[0]![1]).toEqual({ code: CloseCode.RESTARTING, reason: 'stopping' })
    expect(await closes[1]![1]).toEqual({ code: CloseCode.LOST, reason: 'stopping' })
  })

  it('reads a close before the WebSocket opened as the session\'s end when it carries the relay\'s code', async () => {
    const outcomes: unknown[] = []
    for (const code of [4003, 1006]) {
      const socket = new FakeSocket()
      socket.readyState = 0
      const opening = webSocketCarrier(socket as unknown as WebSocket).catch((error: unknown) => error)
      socket.end(code, 'the relay is full')
      outcomes.push(await opening)
    }
    expect(outcomes[0]).toBeInstanceOf(WebVpnError)
    expect(outcomes[0]).toMatchObject({
      code: ErrorCode.CAPACITY,
      closeCode: CloseCode.SESSION_LIMIT,
      message: 'the session closed: the relay is full',
    })
    expect(outcomes[1]).toMatchObject({ code: ErrorCode.OTHER, closeCode: undefined, message: 'the WebSocket did not open' })
  })

  it('closes the WebSocket with 4000 and the session close code', async () => {
    const { socket, carrier } = await mux()
    const ending: Carrier['closed'] = carrier.closed
    carrier.close(CloseCode.NORMAL, 'done')
    expect(socket.closedWith).toEqual([4000, 'done'])
    expect(await ending).toEqual({ code: CloseCode.NORMAL, reason: 'done' })
  })

  it('ends its streams as the client closes it, not at the close event, which a lost network holds up', async () => {
    const { carrier, control, open } = await mux()
    const { readable, writable } = await open(3, MuxStreamType.TCP, 0)
    const reading = readable.getReader().read().catch((error: unknown) => error)
    const writing = writable.getWriter().write(Uint8Array.of(1)).catch((error: unknown) => error)
    carrier.close(CloseCode.NORMAL, 'done')
    expect(await reading).toBeInstanceOf(Error)
    expect(await writing).toBeInstanceOf(Error)
    expect(await control.readable.getReader().read()).toEqual({ done: true, value: undefined })
  })

  it('cuts a close reason to the 123 UTF-8 bytes a WebSocket close takes, on a character', async () => {
    const { socket, carrier } = await mux()
    // each character takes 2 bytes, so byte 123 falls inside one
    carrier.close(CloseCode.SESSION_LIMIT, 'é'.repeat(100))
    expect(socket.closedWith).toEqual([4003, 'é'.repeat(61)])
  })
})

describe('an IP tunnel over the WebSocket mux', () => {
  // a session on `socket` with a tunnel on the stream the relay opens with type 2, whose first packet is 0x45 1 2
  const tunnelled = async (socket: FakeSocket) => {
    const opening = openSession(await webSocketCarrier(socket as unknown as WebSocket))
    socket.receive(MuxKind.DATA, CONTROL_STREAM, encodeRelayPacket(hello(Feature.IP, 'relay')))
    const session = await opening
    // the client writes each control frame whole
    const requests = async () => {
      await settle()
      return socket.frames(MuxKind.DATA, CONTROL_STREAM).map(({ payload }) => decodeClientPacket(payload)!.packet)
    }
    expect(await requests()).toMatchObject([{ type: 'hello' }])

    const tunnelling = session.ipOpen()
    const request = (await requests())[1]!
    expect(request.type).toBe('ipOpen')
    socket.receive(MuxKind.OPEN, 5, Uint8Array.of(MuxStreamType.IP))
    socket.receive(MuxKind.DATA, 5, concat(u32(5), encodeIpFrame(Uint8Array.of(0x45, 1, 2))))
    const id = (request as { id: number }).id
    const ipv4 = Uint8Array.of(198, 18, 0, 2)
    socket.receive(MuxKind.DATA, CONTROL_STREAM, encodeRelayPacket({ type: 'ipTunnel', id, socket: 5, mtu: 1500, ipv4, firstPort: 0, ports: 0 }))
    return { session, tunnel: await tunnelling }
  }

  it('carries packets both ways on the stream the relay opens with type 2', async () => {
    const socket = new FakeSocket()
    const { tunnel } = await tunnelled(socket)
    expect((await tunnel.readable.getReader().read()).value).toEqual(Uint8Array.of(0x45, 1, 2))
    tunnel.send(Uint8Array.of(0x60, 3))
    await settle()
    expect(socket.frames(MuxKind.DATA, 5).map(({ payload }) => payload)).toEqual([encodeIpFrame(Uint8Array.of(0x60, 3))])
  })

  it('drops the newest packets once 256 KiB wait for the relay, with what the WebSocket holds unsent', async () => {
    const socket = new FakeSocket()
    socket.drains = false
    const { tunnel } = await tunnelled(socket)
    socket.bufferedAmount = 0
    let taken = 0
    for (let at = 0; at < 200; at++) {
      if (tunnel.send(new Uint8Array(1400))) taken++
      // the write resolves once the WebSocket took its frame
      await settle()
    }
    // 1407 bytes a frame with the mux's header, 186 of them in 256 KiB
    expect(taken).toBe(186)
  })

  it('drops every packet while a socket of the session uploads', async () => {
    vi.useFakeTimers()
    const socket = new FakeSocket()
    socket.drains = false
    const { session, tunnel } = await tunnelled(socket)
    const remote = { ip: Uint8Array.of(203, 0, 113, 9), port: 80 }
    const connecting = session.tcpConnect(remote)
    await settle()
    const asked = socket.frames(MuxKind.DATA, CONTROL_STREAM).at(-1)!
    const { id } = decodeClientPacket(asked.payload)!.packet as { id: number }
    socket.receive(MuxKind.OPEN, 7, Uint8Array.of(MuxStreamType.TCP))
    socket.receive(MuxKind.DATA, 7, u32(7))
    const local = { ip: Uint8Array.of(198, 18, 0, 1), port: 4000 }
    socket.receive(MuxKind.DATA, CONTROL_STREAM, encodeRelayPacket({ type: 'socket', id, socket: 7, local, remote }))
    void (await connecting).writable.getWriter().write(new Uint8Array(2 * 1024 * 1024))
    await settle()
    // the mux fills the WebSocket's buffer to 1 MiB for the upload, and the tunnel counts it as its own queue
    expect(socket.bufferedAmount).toBeGreaterThanOrEqual(1024 * 1024)
    expect(tunnel.send(Uint8Array.of(0x45))).toBe(false)
  })

  it('carries a stack\'s resets at its close ahead of the stream\'s end, none while the queue is full', async () => {
    // what the tunnel's stream carried from the close on: each packet as its reset flag and the TCP port it goes to
    const carried: string[][] = []
    for (const buffered of [0, 300 * 1024]) {
      const socket = new FakeSocket()
      const { tunnel } = await tunnelled(socket)
      const stack = await openStack(tunnel)
      // nothing answers, so both connections stay opening
      const opening = [80, 81].map((port) => stack.tcpConnect({ ip: Uint8Array.of(203, 0, 113, 9), port }).catch(noop))
      await settle()
      const from = socket.sent.length
      socket.bufferedAmount = buffered
      const closing = stack.close()
      await settle()
      const asked = socket.frames(MuxKind.DATA, CONTROL_STREAM).at(-1)!
      const { id } = decodeClientPacket(asked.payload)!.packet as { id: number }
      socket.receive(MuxKind.DATA, CONTROL_STREAM, encodeRelayPacket({ type: 'ok', id }))
      await closing
      await Promise.all(opening)
      const frames = socket.sent.slice(from).filter(({ kind, stream }) => stream === 5 && kind !== MuxKind.CREDIT)
      carried.push(frames.map(({ kind, payload }) => {
        if (kind !== MuxKind.DATA) return kind === MuxKind.FIN ? 'end' : `frame ${kind}`
        const packet = decodeIpFrame(payload)!.packet
        const port = new DataView(packet.buffer, packet.byteOffset).getUint16(22)
        return `${packet[33]! & 0x04 ? 'reset' : 'packet'} to ${port}`
      }))
    }
    expect(carried).toEqual([['reset to 80', 'reset to 81', 'end'], ['end']])
  })
})
