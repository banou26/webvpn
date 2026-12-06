import type { Session } from './session.js'

import { WebVpnError } from './context.js'
import { CloseCode } from './protocol/index.js'
import { openSession } from './session.js'
import { webSocketCarrier } from './websocket.js'
import { webTransportCarrier } from './webtransport.js'

const WEBTRANSPORT_TIMEOUT_MS = 4000
// the option is an unsigned short, and a browser that reads it throws a TypeError past that
const MAX_STREAMS = 65535

// TypeScript's DOM types do not name this option yet
type WebTransportInit = WebTransportOptions & { anticipatedConcurrentIncomingBidirectionalStreams?: number }

/** Where and how `connect` reaches a relay. */
export type ConnectOptions = {
  /** The relay's WebTransport URL, `https://host:port`. */
  url?: string,
  /** The relay's WebSocket URL, `wss://host:port`. */
  webSocketUrl?: string,
  /**
   * `auto`, the default, takes WebTransport when the page has it and `url` is given, and the WebSocket when either
   * is missing or the WebTransport session does not open. When the WebTransport relay's version did not suit and the
   * WebSocket fails too, `connect` rejects with that `VERSION_MISMATCH`. The other two take that carrier only.
   */
  transport?: 'auto' | 'webtransport' | 'websocket',
  /** The certificate hashes of a relay with a self-signed certificate, for WebTransport only. */
  serverCertificateHashes?: { algorithm: string, value: BufferSource }[],
  /** How long WebTransport may take to be ready, 4000 ms by default. */
  webTransportTimeoutMs?: number,
  /**
   * The most sockets the page expects this session to hold at once. Over WebTransport, `connect` asks the browser to
   * let the relay open that many streams at once and one more for the control stream, 65535 at most, with
   * `anticipatedConcurrentIncomingBidirectionalStreams`. Unset, a browser lets a session hold 99 sockets. Chrome from
   * 158 and Firefox from 161 honour it, and older browsers ignore it:
   * `'anticipatedConcurrentIncomingBidirectionalStreams' in WebTransport.prototype` is true where it is honoured.
   * Nothing tells the page how many streams it was granted, and it raises no flow-control window. The WebSocket has
   * no such limit and ignores it.
   */
  sockets?: number,
  /** Presented right after the hello. `connect` rejects, with the session closed, when the relay refuses it. */
  credential?: Uint8Array,
  /** Names this client in its hello, for a person reading the relay's logs. */
  agent?: string,
}

/**
 * Opens a session with a relay. Rejects with `RangeError` when `sockets` is not a whole number of at least 1, with
 * `TypeError` when the options name no URL for the carrier to take, both before anything goes to the network, and
 * otherwise with the last carrier's failure, or with the first's when that is a version that does not suit: a
 * `WebVpnError` (the relay closed or refused the session, a version that does not suit, a refused credential, a setup
 * that took too long) or the browser's own error. A `WebVpnError` the session's end caused carries its `closeCode`,
 * so a relay of another version (`VERSION_MISMATCH`), a full relay (`SESSION_LIMIT`) or one that is stopping
 * (`RESTARTING`) reads apart from one that could not be reached.
 */
export const connect = async (options: ConnectOptions): Promise<Session> => {
  const { url, webSocketUrl, transport = 'auto', sockets, agent } = options
  if (sockets !== undefined && !(sockets >= 1 && Number.isInteger(sockets))) {
    throw new RangeError(`\`sockets\` takes a whole number of at least 1, not ${sockets}`)
  }
  let session: Session | undefined
  // a WebTransport relay of another version: the WebSocket may reach one of this client's, and if not, this is why
  let refusal: WebVpnError | undefined
  if (transport === 'webtransport' || (transport === 'auto' && url && typeof WebTransport === 'function')) {
    if (!url) throw new TypeError('WebTransport needs `url`')
    try {
      const { serverCertificateHashes, webTransportTimeoutMs = WEBTRANSPORT_TIMEOUT_MS } = options
      const init: WebTransportInit = { congestionControl: 'throughput', serverCertificateHashes }
      if (sockets !== undefined) {
        init.anticipatedConcurrentIncomingBidirectionalStreams = Math.min(sockets + 1, MAX_STREAMS)
      }
      const webTransport = new WebTransport(url, init)
      session = await openSession(await webTransportCarrier(webTransport, webTransportTimeoutMs), { agent })
    } catch (error) {
      if (transport === 'webtransport' || !webSocketUrl) throw error
      if (error instanceof WebVpnError && error.closeCode === CloseCode.VERSION_MISMATCH) refusal = error
    }
  }
  if (!session) {
    if (!webSocketUrl) throw new TypeError('the WebSocket needs `webSocketUrl`')
    try {
      session = await openSession(await webSocketCarrier(new WebSocket(webSocketUrl)), { agent })
    } catch (error) {
      throw refusal ?? error
    }
  }
  if (options.credential) {
    const opened = session
    await opened.authenticate(options.credential).catch((error: unknown) => {
      opened.close()
      throw error
    })
  }
  return session
}
