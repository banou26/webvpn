import type { Context, SocketStream } from './context.js'
import type { Address, TcpOption } from './protocol/index.js'

import { EMPTY, noop, ok, streamErrorCode, WebVpnError, within } from './context.js'
import { ErrorCode, ResetCode } from './protocol/index.js'

// Firefox 151 fails a stream's upload as the relay resets its download, and that error came up to 20 ms ahead of the
// reset (36 of 256 sockets writing as their peer reset, on a machine at load 40, measured 2026-11-11), so a failed
// write waits this long for the download to tell whether the peer reset
const PEER_RESET_WAIT_MS = 1000

/**
 * A TCP connection through the relay, from `Session.tcpConnect` or a listener.
 *
 * `readable` carries the peer's bytes and ends when the peer finished its side. It errors with a `WebVpnError` of
 * `CONNECTION_RESET` when the peer reset the connection, and with the session's error when the session ended first.
 * A write may still resolve after the peer's reset, although the relay drops what it wrote. Once the relay passed on
 * the peer's last bytes and met the reset behind them, it resets the socket's stream 250 ms plus two round trips
 * later, at most 1 s, and 250 ms later over the WebSocket mux, where it measures no round trip. Over WebTransport that
 * reset drops what `readable` has not given yet, so read `readable` within that time to get the peer's last bytes.
 * Over the WebSocket mux, `readable` still gives them first. While the peer's bytes wait for a read of `readable`, the
 * relay reads and drops at most 4 MiB more of the writes, which all resolve, so only `readable` tells of the reset.
 * Past that the relay reads no more of the writes, and resets the stream once `readable` went unread for 250 ms plus
 * two round trips, at most 1 s, or for 5 s over the WebSocket mux. Once the stream is reset, the writes fail with
 * `CONNECTION_RESET`: at once over the WebSocket mux, and over WebTransport when the relay stops the upload, at most
 * 5 s later.
 * `writable` carries bytes to the peer, and closing it is a half close: the peer reads its end, and `readable` stays
 * open. Once the session ended, every write fails with the session's error, the one in flight too.
 * Aborting it resets this side of the socket's stream, which the relay also takes as a half close, so the peer
 * reads a clean end and never gets what the abort dropped; over the WebSocket mux it ends `readable` too. A `pipeTo`
 * whose signal aborts still waits for its write in flight, as the Streams standard asks, and so does an abort where the
 * engine gives the controller no signal; over the WebSocket mux that write may wait for the relay's credit: `reset`
 * ends it at once. `reset` is the way to reset the connection. After `close` or `reset`, `readable` ends without an
 * error, what the relay still sends is dropped, and writes fail.
 */
export type TcpSocket = {
  /** The socket's id in its session. */
  id: number,
  /** The relay's end of the connection. */
  local: Address,
  remote: Address,
  readable: ReadableStream<Uint8Array>,
  writable: WritableStream<Uint8Array>,
  setOption: (option: TcpOption) => Promise<void>,
  /**
   * Ends the connection in order: the relay sends the peer what it holds of this side, then closes. It resolves before
   * the peer has it all, so closing the session right after may cut the end. Over the WebSocket mux it first waits up
   * to 10 seconds for the write in flight to go out, since that write may wait for credit. After a peer reset, once the
   * relay reads no more of the writes, that wait lasts until the relay resets the stream, and `reset` goes at once.
   */
  close: () => Promise<void>,
  /** Ends the connection with a reset toward the peer, dropping what was not sent. */
  reset: () => Promise<void>,
}

const peerReset = () => new WebVpnError(ErrorCode.CONNECTION_RESET, 'the peer reset the connection')

// The WebSocket mux holds part of a write back until the relay's credit, so a TcpClose sent at once would reach the
// relay ahead of those bytes, and the relay stops passing on a closed socket's bytes once they pause for about 100 ms,
// or after 5 s. So a close first waits for the write in flight, as long as the session waits for an answer.
const CLOSE_WAIT_MS = 10_000

export const tcpSocket = (
  context: Context,
  { socket, local, remote }: { socket: number, local: Address, remote: Address },
  { head, reader, writable: upload }: SocketStream,
): TcpSocket => {
  let closing = false
  let stopped = false
  let ending: Promise<void> | undefined
  let downloadEnded!: (error?: unknown) => void
  const downloadEnd = new Promise<unknown>((resolve) => { downloadEnded = resolve })
  // watched on the reader rather than in pull, so a write learns of the peer's reset on a socket nobody reads
  reader.closed.then(() => downloadEnded(), downloadEnded)
  let controller!: ReadableStreamDefaultController<Uint8Array>
  // the session's error when its end is why a stream failed, which a browser tells of a moment after the failure
  const cause = async (error: unknown) => {
    await new Promise((resolve) => setTimeout(resolve))
    return context.ended() ?? error
  }

  // pulled only as the reader reads, so a slow reader holds back this socket's stream and nothing else
  const readable = new ReadableStream<Uint8Array>({
    start: (started) => { controller = started },
    pull: async () => {
      if (head.byteLength) {
        controller.enqueue(head)
        head = EMPTY
        return
      }
      try {
        const { value, done } = await reader.read()
        if (stopped) return
        if (done) return controller.close()
        controller.enqueue(value)
      } catch (error) {
        if (stopped) return
        const code = streamErrorCode(error)
        if (code === ResetCode.PEER_RESET) return controller.error(peerReset())
        // the relay resets its side with code 0 once the client closed the socket, which is no error to the reader
        if (closing || code === ResetCode.CLOSED) return controller.close()
        controller.error(await cause(error))
      }
    },
    cancel: (reason) => reader.cancel(reason),
  }, { highWaterMark: 0 })

  // Chrome 156 counts a stream's unread bytes against the whole session's flow-control window: 1 MiB left unread in
  // each of 14 to 22 closed sockets stalled every stream, then Chrome closed the session (2026-11-06). So the stream
  // is read to its end and dropped, even under a reader that holds the lock and stopped reading. Not cancelled:
  // Firefox 151 and 158 free a stream only once they read its end, and a cancel lost one in up to 39 of 48 sockets
  // closed as that end landed.
  const stopReading = async () => {
    if (stopped) return
    stopped = true
    try {
      controller.close()
    } catch {}
    try {
      while (!(await reader.read()).done) {}
    } catch {}
    // The relay reads no more of this side either. Over WebTransport, where Firefox 157 then cut the end of uploads
    // already written, the relay stops this side itself.
    if (context.carrier.kind === 'websocket') {
      writer.abort(new WebVpnError(ErrorCode.OTHER, 'the socket is closed')).catch(noop)
    }
  }

  const writer = upload!.getWriter()
  let signal: AbortSignal | undefined
  const failed = async (error: unknown): Promise<never> => {
    // an abort fails with the caller's reason at once, as the session's end does with its error: the wait below only
    // tells a peer's reset from other failures
    if (signal?.aborted) throw signal.reason
    if (context.ended()) throw context.ended()
    // over the mux the stream's reset carries the peer's reset itself, and the readable errors only once a read gets
    // past the bytes ahead of the reset
    if (streamErrorCode(error) === ResetCode.PEER_RESET) throw peerReset()
    let timer: ReturnType<typeof setTimeout> | undefined
    const end = await Promise.race([downloadEnd, new Promise((resolve) => { timer = setTimeout(resolve, PEER_RESET_WAIT_MS) })])
    clearTimeout(timer)
    throw streamErrorCode(end) === ResetCode.PEER_RESET ? peerReset() : await cause(error)
  }
  // Firefox 157 never settles a WebTransport write that waited for the peer when the session ended, nor one that was
  // aborted before the peer reads again, so the write in flight is failed from here too.
  let cut = noop
  const passed = (sent: Promise<void>) => new Promise<void>((resolve, reject) => {
    cut = reject
    sent.then(resolve, reject)
    if (context.ended()) cut()
  }).catch(failed).finally(context.own(socket, { notice: noop, end: () => cut() }))
  const writable = new WritableStream<Uint8Array>({
    // passed on at once: the sink's abort runs only once the write in flight settled, which may wait for credit
    start: (controller) => {
      signal = controller.signal
      signal?.addEventListener('abort', () => {
        writer.abort(signal!.reason).catch(noop)
        cut()
      }, { once: true })
    },
    write: (chunk) => passed(writer.write(chunk)),
    close: () => passed(writer.close()),
    abort: (reason) => { writer.abort(reason).catch(noop) },
  })

  // close and reset share it, so a socket sends at most one of them
  const end = (type: 'tcpClose' | 'tcpReset') => ending ??= (async () => {
    closing = true
    if (context.ended()) return
    try {
      await context.request({ type, socket }, ok)
    } catch (error) {
      if (!context.ended()) throw error
      return
    }
    // only once the relay answered, so that it sends no more of what nobody would read
    stopReading()
  })()

  return {
    id: socket,
    local,
    remote,
    readable,
    writable,
    setOption: (option) => context.request({ type: 'tcpSetOption', socket, option }, ok),
    // outside `end`, so that a reset asked for during the wait goes at once
    close: async () => {
      if (!ending && context.carrier.kind === 'websocket') {
        await within(writer.ready, CLOSE_WAIT_MS, ErrorCode.TIMED_OUT, 'the write did not go out').catch(noop)
      }
      return end('tcpClose')
    },
    reset: () => end('tcpReset'),
  }
}
