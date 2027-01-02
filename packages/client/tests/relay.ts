import type { Carrier, CloseInfo, Duplex } from '../src/context'
import type { Address, ClientFrame, Hello, RelayFrame, UdpPacket } from '../src/protocol'

import { concat, framed, u32 } from '../src/context'
import {
  decodeClientFrame,
  decodeMuxFrame,
  decodeUdpPacket,
  encodeMuxFrame,
  encodeRelayPacket,
  encodeUdpPacket,
  hello,
} from '../src/protocol'
import { openSession } from '../src/session'

/** Lets every callback already due run, timers at 0 included. */
export const settle = async () => {
  for (let turn = 0; turn < 20; turn++) await Promise.resolve()
}

export const v4 = (text: string, port: number): Address => ({ ip: Uint8Array.from(text.split('.'), Number), port })

/** A WebSocket that is open from the start and keeps what the client sends, as mux frames. */
export class FakeSocket {
  readyState = 1
  bufferedAmount = 0
  /** Whether what the client sends leaves at once, and does not wait in `bufferedAmount`. */
  drains = true
  binaryType = 'blob'
  sent: { kind: number, stream: number, payload: Uint8Array }[] = []
  closedWith: [number, string] | undefined
  onmessage: ((event: { data: ArrayBuffer }) => void) | undefined
  onclose: ((event: { code: number, reason: string }) => void) | undefined
  closeListeners: ((event: { code: number, reason: string }) => void)[] = []

  send(data: Uint8Array) {
    if (!this.drains) this.bufferedAmount += data.byteLength
    this.sent.push(decodeMuxFrame(data.slice())!)
  }

  /** Keeps the first close, as a browser ignores a close of a socket that is closing. */
  close(code: number, reason: string) {
    this.closedWith ??= [code, reason]
  }

  addEventListener(type: string, listener: (event: { code: number, reason: string }) => void) {
    if (type === 'close') this.closeListeners.push(listener)
  }

  receive(kind: number, stream: number, payload?: Uint8Array) {
    this.onmessage?.({ data: encodeMuxFrame(kind, stream, payload).buffer as ArrayBuffer })
  }

  end(code: number, reason: string) {
    this.readyState = 3
    this.onclose?.({ code, reason })
    for (const listener of this.closeListeners) listener({ code, reason })
  }

  frames(kind: number, stream?: number) {
    return this.sent.filter((frame) => frame.kind === kind && (stream === undefined || frame.stream === stream))
  }
}

/** The relay's end of one stream: what it writes, and what the client did with its own side. */
export type RelayStream = ReturnType<typeof relayStream>

const relayStream = () => {
  let down!: ReadableStreamDefaultController<Uint8Array>
  let up!: WritableStreamDefaultController
  const seen = { cancelled: false, aborted: false, finished: false, received: [] as Uint8Array[] }
  let broken: unknown
  let held: Promise<void> | undefined
  const readable = new ReadableStream<Uint8Array>({
    start: (controller) => { down = controller },
    cancel: () => { seen.cancelled = true },
  })
  const writable = new WritableStream<Uint8Array>({
    start: (controller) => { up = controller },
    write: async (chunk) => {
      if (broken) throw broken
      // as a browser's stream
      if (!(chunk instanceof Uint8Array)) throw new TypeError('a chunk holds bytes')
      await held
      seen.received.push(chunk.slice())
    },
    close: () => { seen.finished = true },
    abort: () => { seen.aborted = true },
  })
  return {
    readable,
    writable,
    seen,
    write: (bytes: Uint8Array) => down.enqueue(bytes),
    finish: () => down.close(),
    reset: (code: number) => down.error(Object.assign(new Error('reset'), { streamErrorCode: code })),
    fail: (error: unknown) => down.error(error),
    /** Fails the client's writes from now on. */
    breakWrites: (error: unknown) => { broken = error },
    /** Stops the upload. A write that `holdWrites` keeps does not settle by it, as in Firefox. */
    stopWrites: (error: unknown) => up.error(error),
    /** Takes none of the client's writes until the call it returns, as a stream with no room left. */
    holdWrites: () => {
      let release!: () => void
      held = new Promise((resolve) => { release = resolve })
      return () => {
        held = undefined
        release()
      }
    },
    /** 1 once the client read all the relay wrote, 0 or less while it holds some unread. */
    desiredSize: () => down.desiredSize,
    received: () => seen.received.reduce(concat, new Uint8Array(0)),
  }
}

/**
 * A relay played over in-memory streams: it hands the session a `Carrier`, writes relay frames on the control stream
 * and reads the client's.
 */
export const fakeRelay = (kind: Carrier['kind'] = 'webtransport') => {
  let incoming!: ReadableStreamDefaultController<Duplex>
  let incomingUni!: ReadableStreamDefaultController<ReadableStream<Uint8Array>>
  let datagrams!: ReadableStreamDefaultController<Uint8Array>
  let settleClosed!: (info: CloseInfo) => void
  const closed = new Promise<CloseInfo>((resolve) => { settleClosed = resolve })
  const streams: RelayStream[] = []
  const sentDatagrams: UdpPacket[] = []
  const uplinks: RelayStream[] = []
  const packets: ClientFrame[] = []
  let waiting: (() => void) | undefined

  const control = relayStream()
  const take = framed(decodeClientFrame)
  const controlUp = new WritableStream<Uint8Array>({
    write: (chunk) => {
      packets.push(...take(chunk).map(({ packet }) => packet))
      waiting?.()
    },
  })

  const end = () => {
    for (const stream of [control, ...streams]) {
      try {
        stream.fail(new Error('the session closed'))
      } catch {}
    }
    for (const controller of [incoming, incomingUni, datagrams]) {
      try {
        controller.close()
      } catch {}
    }
  }

  const carrier: Carrier = {
    kind,
    incoming: new ReadableStream({ start: (controller) => { incoming = controller } }),
    incomingUni: new ReadableStream({ start: (controller) => { incomingUni = controller } }),
    datagrams: kind === 'webtransport' ? new ReadableStream({ start: (controller) => { datagrams = controller } }) : undefined,
    sendDatagram: (packet) => { sentDatagrams.push(decodeUdpPacket(packet.slice())) },
    openUni: kind === 'webtransport'
      ? async () => {
        const uplink = relayStream()
        uplinks.push(uplink)
        return uplink.writable
      }
      : undefined,
    releaseStream: kind === 'webtransport' ? (reader) => reader.cancel().catch(() => {}) : undefined,
    closed,
    close: (code, reason) => {
      settleClosed({ code, reason })
      end()
    },
  }

  let read = 0
  const relay = {
    carrier,
    /** What the client wrote on the control stream, every frame so far. */
    packets,
    sentDatagrams,
    uplinks,
    streams,
    /** Opens the control stream, as the relay's first stream. */
    start: () => incoming.enqueue({ readable: control.readable, writable: controlUp }),
    send: (packet: RelayFrame) => control.write(encodeRelayPacket(packet)),
    write: (bytes: Uint8Array) => control.write(bytes),
    endControl: () => control.finish(),
    /** The client's next control frame. */
    next: async () => {
      while (read >= packets.length) await new Promise<void>((resolve) => { waiting = resolve })
      return packets[read++]!
    },
    /** Opens a stream for `socket`, both ways or toward the client only, and writes `first`, its id by default. */
    open: (socket: number, both = true, first: Uint8Array = u32(socket)) => {
      const stream = relayStream()
      streams.push(stream)
      if (both) incoming.enqueue({ readable: stream.readable, writable: stream.writable })
      else incomingUni.enqueue(stream.readable)
      stream.write(first)
      return stream
    },
    datagram: (packet: UdpPacket) => datagrams.enqueue(encodeUdpPacket(packet)),
    /** Ends the session from the relay's side. */
    close: (code: number, reason: string) => {
      settleClosed({ code, reason })
      end()
    },
  }
  return relay
}

export type FakeRelay = ReturnType<typeof fakeRelay>

/** A session through a fake relay that offered `features`, past the hello exchange. */
export const opened = async (features = 0, kind: Carrier['kind'] = 'webtransport', relayHello: Partial<Hello> = {}) => {
  const relay = fakeRelay(kind)
  relay.start()
  const session = openSession(relay.carrier, { agent: 'test client' })
  relay.send({ ...hello(features, 'test relay'), ...relayHello })
  const clientHello = await relay.next()
  return { relay, session: await session, clientHello }
}
