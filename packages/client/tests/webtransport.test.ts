import { afterEach, describe, expect, it, vi } from 'vite-plus/test'

import { CloseCode } from '../src/protocol'
import { webTransportCarrier } from '../src/webtransport'

/** A WebTransport that is ready at once and ends as `closed` settles. */
const fakeWebTransport = (closed: Promise<WebTransportCloseInfo>) => ({
  ready: Promise.resolve(),
  closed,
  incomingBidirectionalStreams: new ReadableStream(),
  incomingUnidirectionalStreams: new ReadableStream(),
  datagrams: { readable: new ReadableStream(), createWritable: () => new WritableStream() },
  close: () => {},
  createUnidirectionalStream: async () => new WritableStream(),
}) as unknown as WebTransport

describe('the WebTransport carrier', () => {
  afterEach(() => { vi.unstubAllGlobals() })

  it.each([['Firefox/159.0', false], ['Chrome/159.0', true]] as const)(
    'releases the stream after the last byte in %s', async (userAgent, cancels) => {
      vi.stubGlobal('navigator', { userAgent })
      const carrier = await webTransportCarrier(fakeWebTransport(new Promise(() => {})), 1000)
      const cancel = vi.fn()
      let end!: () => void
      const stream = new ReadableStream<Uint8Array>({
        start: (controller) => { end = () => controller.close() },
        cancel,
      })
      const reader = stream.getReader()
      carrier.releaseStream!(reader)
      expect(cancel.mock.calls.length).toBe(cancels ? 1 : 0)
      if (!cancels) end()
      await reader.closed
    },
  )

  it('reads the session close code of a session close, and LOST from an end that carried none', async () => {
    const closing = await webTransportCarrier(fakeWebTransport(Promise.resolve({ closeCode: 3, reason: 'full' })), 1000)
    expect(await closing.closed).toEqual({ code: CloseCode.SESSION_LIMIT, reason: 'full' })
    const lost = await webTransportCarrier(fakeWebTransport(Promise.reject(new Error('Connection lost.'))), 1000)
    expect(await lost.closed).toEqual({ code: CloseCode.LOST, reason: 'Connection lost.' })
  })
})
