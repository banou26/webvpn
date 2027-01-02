import type { Context } from './context.js'
import type { Address, TcpOption } from './protocol/index.js'

import { noop, ok, streamErrorCode, WebVpnError, within } from './context.js'
import { ErrorCode, ResetCode } from './protocol/index.js'

// What may wait for the page on one socket before the relay is told to wait, or the client reads no more. Each piece
// counts `PIECE_COST_BYTES` beside its own, since one of a single byte takes about 200 bytes of memory.
const UNREAD_BYTES = 1024 * 1024
const PIECE_COST_BYTES = 256

// What waits is given in pieces of this size or a little more. A browser hands the client about 1 to 10 KiB at a time,
// and an app that takes a moment for each piece, as to write it to a disk, would fall ever further behind.
const PIECE_BYTES = 256 * 1024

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
 * `CONNECTION_RESET` when the peer reset the connection, and with the session's error when the session ended first,
 * each time behind the bytes that had come.
 *
 * The client reads ahead of the page, and gives what waits in pieces of some 256 KiB. Once 1 MiB waits, where each
 * piece that came counts 256 bytes more than it holds, it has the relay wait, and the session's other sockets go on.
 * What was on its way by then still comes, 5 to 6 MiB a socket in all for ten on a line of 500 Mbit/s and 100 ms.
 * Where the page took all of it before more could come, as on a long and fast line, twice as much may wait the next
 * time, up to 8 MiB more over all sockets of a session. A relay without `TCP_WINDOW` cannot be told: over WebTransport
 * what comes past that 1 MiB then stays in the browser, in a window that all sockets of the session share, and once it
 * is full none of them gets anything more. Over the WebSocket mux each socket has a window of its own.
 *
 * A write may still resolve after the peer's reset, although the relay drops what it wrote. Once the relay passed on
 * the peer's last bytes and met the reset behind them, it resets the socket's stream 250 ms plus two round trips
 * later, at most 1 s, and 250 ms later over the WebSocket mux, where it measures no round trip. Over WebTransport that
 * reset drops what the client has not read yet, so the peer's last bytes can be lost on a slow line, while the page's
 * thread stands still, and past 1 MiB unread on a relay without `TCP_WINDOW`. Over the WebSocket mux none are. While
 * the relay waits with more of the peer's bytes, it reads and drops at most 4 MiB more of the writes, which all
 * resolve, so only `readable` tells of the reset. Past that it reads no more of the writes, and resets the stream once
 * it could send nothing on it for 250 ms plus two round trips, at most 1 s, or for 5 s over the WebSocket mux. Once the
 * stream is reset, the writes fail with `CONNECTION_RESET`: at once over the WebSocket mux, and over WebTransport when
 * the relay stops the upload, at most 5 s later.
 *
 * `writable` carries bytes to the peer, and closing it is a half close: the peer reads its end, and `readable` stays
 * open. Once the session ended, every write fails with the session's error, the one in flight too.
 * Aborting it resets this side of the socket's stream, which the relay also takes as a half close, so the peer
 * reads a clean end and never gets what the abort dropped; over the WebSocket mux it ends `readable` too. A `pipeTo`
 * whose signal aborts still waits for its write in flight, as the Streams standard asks, and so does an abort where the
 * engine gives the controller no signal; over the WebSocket mux that write may wait for the relay's credit: `reset`
 * ends it at once. `reset` is the way to reset the connection. After `close` or `reset`, `readable` gives what the
 * client had read ahead, unless it is cancelled, and then ends without an error. All else is dropped: what the relay
 * still sends, and what had come past that 1 MiB where the client could not read it ahead. Writes fail soon after a
 * `reset`, while an app that goes on writing after a `close` may go on for long: end the writer, or abort the pipe,
 * first.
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
   * queued finish, and a `reset` during that wait goes at once. Over WebTransport it asks the relay at once. It tells
   * the relay how many bytes were written until then, also those that did not go out yet, and the relay waits for the
   * last of them. It resets the peer when some never come: once the upload is aborted after the close resolved, or
   * nothing at all came from the page for 12 to 24 seconds. What is written later it still passes on, until no byte
   * came for 1 second, or for 100 ms and two round trips before the first, at most 1 second. A relay that does not know
   * that number, as `webvpnd` 0.7.0, goes by those times from the start: there an upload may lose its end in Firefox on
   * a slow or lossy line, which sends a write long after it took it, and in every browser when the peer still sends.
   * Every relay gives up on a peer that keeps it waiting for 5 seconds in all, and one that still sends has at most a
   * second to read what its system took. So an upload may also lose its end when the peer reads slowly, or when the
   * session closes right after. If you need confirmation, keep the reader open, finish the writer and read the peer's
   * acknowledgement before closing.
   */
  close: () => Promise<void>,
  /**
   * Ends the connection with a reset toward the peer, dropping what was not sent. Does nothing once `close` has asked
   * the relay.
   */
  reset: () => Promise<void>,
}

/** Takes as many of `pieces` as make one of `PIECE_BYTES` or a little more, or all of them. */
const gathered = (pieces: Uint8Array[]) => {
  let count = 1
  let bytes = pieces[0]!.byteLength
  while (count < pieces.length && bytes < PIECE_BYTES) bytes += pieces[count++]!.byteLength
  const first = pieces.splice(0, count)
  if (count === 1) return first[0]!
  const whole = new Uint8Array(bytes)
  let at = 0
  for (const piece of first) {
    whole.set(piece, at)
    at += piece.byteLength
  }
  return whole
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
  // what the stream carries after its id, modulo 2^32, once the relay told of the peer's reset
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
  const { head, reader } = stream
  // what was read of the stream after its id
  let taken = head.byteLength
  let stopped = false
  let closing = false
  let ending: Promise<void> | undefined
  let beforeWrite: (() => Promise<void>) | undefined
  // the relay's answer to a stop, once a write waits for it
  let answered: Promise<void> | undefined
  let endDownload!: (byPeerReset: boolean) => void
  const downloadEnd = new Promise<boolean>((resolve) => { endDownload = resolve })
  // watched beside the loop below, which waits for the page at times, so a write learns of the peer's reset meanwhile
  reader.closed.then(() => endDownload(false), (error) => endDownload(streamErrorCode(error) === ResetCode.PEER_RESET))
  downloadEnd.then(unheard)
  // a stream that gave all the peer sent is left before the relay resets it (see `releaseStream` in webtransport.ts)
  checkReset = () => {
    if (taken >>> 0 !== carried) return
    endDownload(true)
    context.carrier.releaseStream?.(reader)
  }
  checkReset()
  // the session's error when its end is why a stream failed, which a browser tells of a moment after the failure
  const cause = async (error: unknown) => {
    await new Promise((resolve) => setTimeout(resolve))
    return context.ended() ?? error
  }

  let controller!: ReadableStreamDefaultController<Uint8Array>
  // what came and the page has not taken yet, and the bytes it took
  const unread = head.byteLength ? [head] : []
  let given = 0
  const waiting = () => taken - given + unread.length * PIECE_COST_BYTES
  // as much as may wait
  let limit = UNREAD_BYTES
  // the byte the relay was told to write up to, counted as `taken` is, and Infinity for none
  let bound = Infinity
  const stopAt = (byte: number) => {
    bound = byte
    context.request({ type: 'tcpWindow', socket, bytes: byte < Infinity ? byte >>> 0 : undefined }, ok).catch(noop)
  }
  let wake = noop
  const woken = () => new Promise<void>((resolve) => { wake = resolve })
  // the page waits for a piece
  let reading = false
  // ends `readable`, once it is known how
  let over: (() => void) | undefined
  // gives the page what waits once it asks, and behind all of it the end
  const give = () => {
    if (reading && unread.length) {
      reading = false
      const piece = gathered(unread)
      given += piece.byteLength
      controller.enqueue(piece)
      wake()
      const next = taken + limit - waiting()
      // never so without a bound
      if (!over && next - Math.max(bound, taken) >= limit / 4) stopAt(next)
    }
    // told only as the page reads, since a page that let go of its reader may find a piece in the stream that an error
    // would drop, and a mux stream whose `readable` closed would take no cancel any more
    if (over && !unread.length && (reading || stopped)) {
      over()
      over = noop
    }
  }
  const finish = (error?: unknown) => {
    over ??= () => error && !stopped && !closing ? controller.error(error) : controller.close()
    give()
  }
  const readable = new ReadableStream<Uint8Array>({
    start: (started) => { controller = started },
    pull: () => {
      reading = true
      // The page took all that came, and takes what comes from here on. That it has to wait for it now tells that less
      // may wait here than it takes while a byte of the relay's is on its way.
      if (!unread.length && !over && bound < Infinity) {
        if (context.spareUnread >= limit) {
          context.spareUnread -= limit
          limit *= 2
        }
        stopAt(Infinity)
      }
      give()
    },
    cancel: (reason) => {
      stopped = true
      unread.length = 0
      over = noop
      wake()
      // the close or the reset ends both directions, and a cancel behind it only drops what the page left unread
      if (closing || ending) return
      // a mux stream whose end was read takes no cancel any more, and its upload ends too
      if (context.carrier.kind !== 'webtransport') return reader.cancel(reason).catch(noop).then(abandon)
      // Cancelling just the read side stops the download and leaves the upload open. Give a close or reset
      // in this turn precedence, even when the close still has to wait for the upload.
      const stop = async () => {
        if (closing || ending || context.ended()) return
        if (context.canStopDownload) {
          try {
            return await context.request({ type: 'tcpStop', socket }, ok)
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

  // Apart from the loop below: held in there, a piece stays in memory until the next one comes, 114 KB for each socket
  // that waits (Chromium 161, measured 2027-01-02).
  const took = ({ done, value }: ReadableStreamReadResult<Uint8Array>) => {
    if (done) return false
    taken += value.byteLength
    if (!stopped) {
      unread.push(value)
      give()
    }
    checkReset()
    return true
  }
  // Reads the stream to its end, also while the page reads nothing and once it stopped: what stays in the browser takes
  // room in the window that the session's streams share, the control stream too. A cancel that crosses a FIN with bytes
  // unread takes its room for good: in Chromium 159 the download and UDP socket beside 64 KiB replies stopped after 190
  // closes.
  const readAll = async () => {
    let error: unknown
    try {
      while (took(await reader.read())) {
        if (stopped || waiting() < limit) continue
        if (!context.canBoundDownload) await woken()
        else if (bound > taken) stopAt(taken)
      }
      if (taken >>> 0 === carried) error = peerReset()
    } catch (failure) {
      const code = streamErrorCode(failure)
      if (code !== ResetCode.CLOSED) error = code === ResetCode.PEER_RESET ? peerReset() : await cause(failure)
    }
    context.spareUnread += limit - UNREAD_BYTES
    finish(error)
  }
  const allRead = readAll()

  const stopReading = async (asked: Promise<void>) => {
    stopped = true
    wake()
    finish()
    await allRead
    // The relay reads no more of this side either. Over WebTransport, where Firefox 157 then cut the end of uploads
    // already written, the relay stops this side itself.
    if (context.carrier.kind === 'websocket') {
      // A mux abort ahead of the answer can finish the peer's upload before the relay processes TcpReset.
      await asked.catch(noop)
      abandon()
    }
  }

  const writer = stream.writable!.getWriter()
  // over the mux this ends both directions
  const abandon = () => writer.abort(new WebVpnError(ErrorCode.OTHER, 'the socket is closed')).catch(noop)
  let signal: AbortSignal | undefined
  // all that the page wrote, or NaN once it wrote a chunk that is no bytes or a write failed, as what follows may then
  // never go out
  let written = 0
  const failed = async (error: unknown): Promise<never> => {
    written = NaN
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
  }, {
    // It runs within each `write` of the page, so the count has the writes too that still wait behind another. Were it
    // to throw, those would be dropped.
    size: (chunk: Uint8Array | undefined) => {
      written += chunk?.byteLength ?? NaN
      return 1
    },
  })

  // close and reset share it, so a socket sends at most one of them
  const end = (type: 'tcpClose' | 'tcpReset') => ending ??= (async () => {
    if (context.ended()) return
    // an abort of the page's dropped what was not sent, and the peer reads the end of the rest
    const bytes = signal?.aborted || Number.isNaN(written) ? undefined : written
    const asked = context.request(type === 'tcpClose' ? { type, socket, bytes } : { type, socket }, ok)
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
      closing ||= !context.ended()
      // an app that waits for the writer's `ready` makes its last write a microtask behind a close of the same turn, as
      // `@webvpn/net` does
      await Promise.resolve()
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
    // behind a close of the same turn, which waits that microtask
    reset: () => closing ? Promise.resolve().then(() => end('tcpReset')) : end('tcpReset'),
  }
}
