import type { Context } from './context.js'
import type { Address, TcpOption } from './protocol/index.js'

import { drain, EMPTY, noop, ok, streamErrorCode, WebVpnError, within } from './context.js'
import { ErrorCode, ResetCode } from './protocol/index.js'

// Firefox 151 fails a stream's upload as the relay resets its download, and that error came up to 20 ms ahead of the
// reset (36 of 256 sockets writing as their peer reset, on a machine at load 40, measured 2026-11-11), so a failed
// write waits this long for the download to tell whether the peer reset
const PEER_RESET_WAIT_MS = 1000

/**
 * A TCP connection through the relay, from `Session.tcpConnect` or a listener.
 *
 * On WebTransport, cancelling the reader stops the download and leaves the upload open. With `TCP_STOP`
 * and `SOCKET_END`, the relay ends its stream in order while the client discards bytes in flight. The first
 * write after cancellation waits for the relay's reply to the stop, and so does a `close` behind it. With the reader
 * cancelled, writes behind a peer's reset go on to resolve for up to 5 s, then fail with the browser's own error. To
 * end both directions use `close` or `reset` directly. Cancelling a WebSocket mux stream ends both directions.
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
 * error, and what the relay still sends is dropped. Writes fail soon after a `reset`, while an app that goes on writing
 * after a `close` may go on for long: end the writer or abort the pipe first.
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
   * Ends the connection in order. Over the WebSocket mux it first waits up to 10 seconds for pending writes and a
   * queued finish, and a `reset` during that wait goes at once. Over WebTransport it asks the relay at once, which
   * still passes on what comes behind that, until no byte came for 1 second, or for 100 ms and two round trips before
   * the first, at most 1 second. Over both, the relay resets a peer that keeps it waiting for 5 seconds in all. So an
   * upload may lose its end when the peer reads slowly, on a slow or lossy line in Firefox, which sends a write long
   * after it took it, when the session closes right after, or while the peer still sends. If you need confirmation,
   * keep the reader open, finish the writer and read the peer's acknowledgement before closing.
   */
  close: () => Promise<void>,
  /**
   * Ends the connection with a reset toward the peer, dropping what was not sent. Does nothing once `close` has asked
   * the relay.
   */
  reset: () => Promise<void>,
}

const STREAM_MS = 30_000

const peerReset = () => new WebVpnError(ErrorCode.CONNECTION_RESET, 'the peer reset the connection')

// Over the WebSocket mux a close could overtake writes that wait for credit, and the queued finish behind them, so it
// waits for both, up to the same bound as a control reply. Over WebTransport it must not wait: an upload that its peer
// does not take holds the window of the whole session, the control stream's too. With 30 of them, 2.5 s old, a close
// that waited came too late, and the session never answered again (Chromium 156 and Firefox 157, measured 2026-12-31).
const CLOSE_WAIT_MS = 10_000

/** The TCP socket that a `socket` reply or an `accepted` notice names, once its stream arrived. */
export const tcpSocket = async (
  context: Context,
  { socket, local, remote }: { socket: number, local: Address, remote: Address },
): Promise<TcpSocket> => {
  // what was read of the stream after its id, and what it carries in all once the relay told of the peer's reset
  let taken = 0
  let carried: number | undefined
  let checkReset = noop
  // heard before the stream is awaited, so a notice that comes first is not missed
  const unheard = context.onPeerReset(socket, (bytes) => {
    carried = bytes
    checkReset()
  })
  const stream = await context.claim(socket, STREAM_MS).catch((error: unknown) => {
    unheard()
    context.release('tcp', socket)
    throw error
  })
  const { reader } = stream
  let { head } = stream
  taken = head.byteLength
  let stopped = false
  let closing = false
  let ending: Promise<void> | undefined
  let draining: Promise<void> | undefined
  let beforeWrite: (() => Promise<void>) | undefined
  // the relay's answer to a stop, once a write waits for it
  let answered: Promise<void> | undefined
  const discard = () => draining ??= drain(reader)
  let endDownload!: (byPeerReset: boolean) => void
  const downloadEnd = new Promise<boolean>((resolve) => { endDownload = resolve })
  // watched on the reader rather than in pull, so a write learns of the peer's reset on a socket nobody reads
  reader.closed.then(() => endDownload(false), (error) => endDownload(streamErrorCode(error) === ResetCode.PEER_RESET))
  downloadEnd.then(unheard)
  // a stream that gave all the peer sent is left before the relay resets it (see `releaseStream` in webtransport.ts)
  checkReset = () => {
    if (taken !== carried) return
    endDownload(true)
    context.carrier.releaseStream?.(reader)
  }
  checkReset()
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
        if (done) return taken === carried ? controller.error(peerReset()) : controller.close()
        taken = (taken + value.byteLength) >>> 0
        controller.enqueue(value)
        checkReset()
      } catch (error) {
        if (stopped) return
        const code = streamErrorCode(error)
        if (code === ResetCode.PEER_RESET) return controller.error(peerReset())
        if (code === ResetCode.CLOSED) return controller.close()
        controller.error(await cause(error))
      }
    },
    cancel: (reason) => {
      stopped = true
      head = EMPTY
      if (context.carrier.kind !== 'webtransport') return reader.cancel(reason)
      // Cancelling just the read side stops the download and leaves the upload open. Give a close or reset
      // in this turn precedence, even when the close still has to wait for the upload.
      const stop = async () => {
        if (closing || ending || context.ended()) return
        if (context.canStopDownload) {
          const asked = context.request({ type: 'tcpStop', socket }, ok)
          discard()
          try {
            await asked
            return
          } catch {
            if (closing || ending || context.ended()) return
          }
        }
        reader.cancel(reason).catch(noop)
      }
      // The upload and the stop travel on different streams. If the app keeps writing, the relay must
      // know about the stop first so a close behind the upload gives a peer that still sends time to read.
      if (context.canStopDownload) {
        let asked: Promise<void> | undefined
        beforeWrite = () => asked ??= stop().finally(() => { beforeWrite = undefined })
      }
      setTimeout(beforeWrite ?? stop)
    },
  }, { highWaterMark: 0 })

  // A cancel that crosses a FIN with bytes unread can exhaust the whole session's window. In Chromium 159 the
  // download and UDP socket beside 64 KiB replies stopped after 190 closes. Read to the end even if the app stopped.
  const stopReading = async (asked: Promise<void>) => {
    stopped = true
    try {
      controller.close()
    } catch {}
    await discard()
    // The relay reads no more of this side either. Over WebTransport, where Firefox 157 then cut the end of uploads
    // already written, the relay stops this side itself.
    if (context.carrier.kind === 'websocket') {
      // A mux abort ahead of the answer can finish the peer's upload before the relay processes TcpReset.
      await asked.catch(noop)
      writer.abort(new WebVpnError(ErrorCode.OTHER, 'the socket is closed')).catch(noop)
    }
  }

  const writer = stream.writable!.getWriter()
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
    const byPeerReset = await Promise.race([downloadEnd, new Promise((resolve) => { timer = setTimeout(resolve, PEER_RESET_WAIT_MS) })])
    clearTimeout(timer)
    throw byPeerReset ? peerReset() : await cause(error)
  }
  // Firefox 157 never settles a WebTransport write that waited for the peer when the session ended, nor one that was
  // aborted before the peer reads again, so the write in flight is failed from here too.
  let cut = noop
  let pending: Promise<void> | undefined
  const passed = (sent: Promise<void>) => {
    const unown = context.own(socket, { notice: noop, end: () => cut() })
    pending = new Promise<void>((resolve, reject) => {
      cut = reject
      sent.then(resolve, reject)
      if (context.ended()) cut()
    }).catch(failed).finally(() => {
      pending = undefined
      unown()
    })
    return pending
  }
  // Firefox 157 never settles a write that waits for the peer when the relay stops the upload. It fails `ready`, of
  // which each write has its own.
  const send = (chunk: Uint8Array) => {
    const sent = writer.write(chunk)
    return Promise.race([sent, writer.ready.then(() => sent)])
  }
  // The writable starts its next queued operation as soon as the previous one settles.
  const flushed = async () => {
    while (pending && !ending) await pending
  }
  const writable = new WritableStream<Uint8Array>({
    // passed on at once: the sink's abort runs only once the write in flight settled, which may wait for credit
    start: (controller) => {
      signal = controller.signal
      signal?.addEventListener('abort', () => {
        writer.abort(signal!.reason).catch(noop)
        cut()
      }, { once: true })
    },
    write: (chunk) => {
      // a close that came first lets no stop go any more
      if (!beforeWrite || closing) return passed(send(chunk))
      answered = beforeWrite()
      return passed(answered.then(() => {
        if (ending || context.ended()) throw new WebVpnError(ErrorCode.OTHER, 'the socket is closed')
        return send(chunk)
      }))
    },
    // the close of a stream that failed gives a TypeError, and `closed` the failure itself
    close: () => passed(writer.close().catch(() => writer.closed)),
    abort: (reason) => { writer.abort(reason).catch(noop) },
  })

  // close and reset share it, so a socket sends at most one of them
  const end = (type: 'tcpClose' | 'tcpReset') => ending ??= (async () => {
    if (context.ended()) return
    const asked = context.request({ type, socket }, ok)
    stopReading(asked)
    try {
      await asked
    } catch (error) {
      if (!context.ended()) throw error
    }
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
      closing = true
      if (!ending && pending && !context.ended()) {
        if (context.carrier.kind === 'websocket') {
          await within(flushed(), CLOSE_WAIT_MS, ErrorCode.TIMED_OUT, 'the write did not go out').catch(noop)
        }
        // The browser has no byte of a write that waits for the answer to a stop. Let go at the close instead, it
        // overtook the stop, and a peer that still sent got nothing on up to 8 of 20 sockets (Chromium 156 and
        // Firefox 157, measured 2027-01-01).
        if (answered) await answered
      }
      return end('tcpClose')
    },
    reset: () => end('tcpReset'),
  }
}
