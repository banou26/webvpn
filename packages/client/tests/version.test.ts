import type { Carrier } from '../src/context'

import { afterEach, describe, expect, it, vi } from 'vite-plus/test'

import { connect, WebVpnError } from '../src'
import { concat } from '../src/context'
import { CONTROL_STREAM, encodeRelayPacket, hello, MuxKind, VERSION } from '../src/protocol'
import { openSession } from '../src/session'
import { webSocketCarrier } from '../src/websocket'
import { webTransportCarrier } from '../src/webtransport'
import { FakeSocket } from './relay'

// The bytes a relay of any version writes first, as spec/protocol.md's "What every version keeps" lays them out, so
// that these cases do not lean on the client's own encoder.
const frame = (type: number, body: Uint8Array) => {
  const bytes = new Uint8Array(5 + body.byteLength)
  bytes[0] = type
  new DataView(bytes.buffer).setUint32(1, body.byteLength)
  bytes.set(body, 5)
  return bytes
}
// the 4 bytes after the version are whatever that version puts there
const helloOf = (major: number, minor: number, tail = new Uint8Array(0)) =>
  frame(0x00, concat(Uint8Array.of(0x57, 0x56, 0x50, 0x4e, major, minor, 0xff, 0xff, 0xff, 0xff), tail))
const bye = (code: number, reason: string | Uint8Array) => {
  const body = concat(new Uint8Array(4), typeof reason === 'string' ? new TextEncoder().encode(reason) : reason)
  new DataView(body.buffer).setUint32(0, code)
  return frame(0x21, body)
}

const NEXT_MINOR = helloOf(VERSION.major, VERSION.minor + 1)

// The close codes are numbers here, since every version keeps them, so that a client that renumbered them fails.
const CASES = [
  { name: 'a hello of the next minor, of a 10 byte body', chunks: [NEXT_MINOR], closeCode: 2 },
  { name: 'a hello of the next major', chunks: [helloOf(VERSION.major + 1, VERSION.minor)], closeCode: 2 },
  {
    name: 'a hello with a long tail that is not UTF-8',
    chunks: [helloOf(VERSION.major, VERSION.minor + 1, new Uint8Array(300).fill(0xff))],
    closeCode: 2,
  },
  {
    name: 'a hello of the next minor, of a 131072 byte body',
    chunks: [helloOf(VERSION.major, VERSION.minor + 1, new Uint8Array(131062))],
    closeCode: 2,
  },
  {
    name: 'a hello split over a read for each byte',
    chunks: Array.from(NEXT_MINOR, (byte) => Uint8Array.of(byte)),
    closeCode: 2,
  },
  {
    name: 'a hello and a whole bye in one read',
    chunks: [concat(NEXT_MINOR, bye(4, 'the relay is stopping'))],
    closeCode: 2,
  },
  {
    name: 'a bye with VERSION_MISMATCH as the first frame',
    chunks: [bye(2, 'the client\'s version does not suit the relay')],
    closeCode: 2,
  },
  { name: 'a bye of another code as the first frame', chunks: [bye(4, 'the relay is stopping')], closeCode: 4 },
  { name: 'a bye of 4 bytes, with no reason, as the first frame', chunks: [bye(3, '')], closeCode: 3 },
  { name: 'a bye with a code a later version adds, as the first frame', chunks: [bye(7, 'moved')], closeCode: 7 },
  {
    name: 'a bye with a reason that is not UTF-8, as the first frame',
    chunks: [bye(3, Uint8Array.of(0xff, 0xfe, 0x80))],
    closeCode: 3,
  },
]

/** The relay's end of a carrier: what it writes on the control stream, and what the client wrote and closed with. */
type RelayEnd = {
  carrier: Carrier,
  write: (bytes: Uint8Array) => void,
  written: () => number,
  closedWith: () => number | undefined,
}

/** A WebTransport that is ready at once, whose first stream is the control stream, of which the test is the relay. */
const fakeWebTransport = () => {
  let control!: ReadableStreamDefaultController<Uint8Array>
  const written: Uint8Array[] = []
  const closes: (number | undefined)[] = []
  const transport = {
    ready: Promise.resolve(),
    closed: new Promise(() => {}),
    incomingBidirectionalStreams: new ReadableStream({
      start: (streams) => streams.enqueue({
        readable: new ReadableStream({ start: (controller) => { control = controller } }),
        writable: new WritableStream({ write: (chunk) => { written.push(chunk) } }),
      }),
    }),
    incomingUnidirectionalStreams: new ReadableStream(),
    datagrams: { readable: new ReadableStream(), createWritable: () => new WritableStream() },
    close: ({ closeCode }: WebTransportCloseInfo) => { closes.push(closeCode) },
    createUnidirectionalStream: async () => new WritableStream(),
  } as unknown as WebTransport
  return {
    transport,
    write: (bytes: Uint8Array) => control.enqueue(bytes),
    written: () => written.length,
    closedWith: () => closes[0],
  }
}

const CARRIERS: Record<Carrier['kind'], () => Promise<RelayEnd>> = {
  webtransport: async () => {
    const { transport, ...relay } = fakeWebTransport()
    return { carrier: await webTransportCarrier(transport, 1000), ...relay }
  },
  websocket: async () => {
    const socket = new FakeSocket()
    return {
      carrier: await webSocketCarrier(socket as unknown as WebSocket),
      // the control stream's bytes as the relay sends them: a binary message of DATA (1) on stream 0
      write: (bytes) => socket.onmessage?.({ data: concat(Uint8Array.of(1, 0, 0, 0, 0), bytes).buffer as ArrayBuffer }),
      written: () => socket.sent.length,
      closedWith: () => socket.closedWith && socket.closedWith[0] - 4000,
    }
  },
}

describe('a relay of another version', () => {
  for (const [kind, relayEnd] of Object.entries(CARRIERS)) {
    it(`ends the session over ${kind} with the code an embedder reads, and the client writes nothing`, async () => {
      for (const { name, chunks, closeCode } of CASES) {
        const relay = await relayEnd()
        const session = openSession(relay.carrier).then(() => undefined, (error: unknown) => error)
        for (const chunk of chunks) relay.write(chunk)
        const error = await session
        expect(error, name).toBeInstanceOf(WebVpnError)
        expect(error, name).toMatchObject({ closeCode })
        expect(relay.closedWith(), name).toBe(closeCode)
        expect(relay.written(), name).toBe(0)
      }
    })
  }
})

describe('connect with the transport on auto', () => {
  afterEach(() => {
    vi.unstubAllGlobals()
  })

  // `second` is what the WebSocket relay writes first, or nothing for a WebSocket that does not open
  const BRANCHES = [
    {
      name: 'a relay of another version over WebTransport, then a WebSocket that does not open',
      first: NEXT_MINOR,
      second: undefined,
      outcome: { closeCode: 2 },
    },
    {
      name: 'another end over WebTransport, then a WebSocket that does not open',
      first: bye(4, 'the relay is stopping'),
      second: undefined,
      outcome: { message: 'the WebSocket did not open', closeCode: undefined },
    },
    {
      name: 'a relay of another version over WebTransport, then a WebSocket session',
      first: NEXT_MINOR,
      second: encodeRelayPacket(hello(0, 'relay')),
      outcome: { carrier: 'websocket' },
    },
    {
      name: 'a relay of another version over WebTransport, then a full relay over the WebSocket',
      first: NEXT_MINOR,
      second: bye(3, 'the relay is full'),
      outcome: { closeCode: 2 },
    },
  ]

  it('rejects with the version refusal only when the WebSocket fails too', async () => {
    for (const { name, first, second, outcome } of BRANCHES) {
      const webTransport = fakeWebTransport()
      webTransport.write(first)
      vi.stubGlobal('WebTransport', function () {
        return webTransport.transport
      })
      const socket = new FakeSocket()
      socket.readyState = second ? 1 : 0
      vi.stubGlobal('WebSocket', function () {
        // once the carrier listens
        setTimeout(() => {
          if (second) socket.receive(MuxKind.DATA, CONTROL_STREAM, second)
          else socket.end(1006, '')
        })
        return socket
      })
      const opened = connect({ url: 'https://relay.test', webSocketUrl: 'wss://relay.test' })
      expect(await opened.catch((error: unknown) => error), name).toMatchObject(outcome)
    }
  })
})
