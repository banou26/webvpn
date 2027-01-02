import type { ClosedBy } from '../context.js'
import type { Address } from '../protocol/index.js'
import type { UdpDatagram, UdpSocket } from '../udp.js'
import type { Engine } from './engine.js'
import type { Buffers } from './tcp.js'

import { noop, WebVpnError } from '../context.js'
import { ErrorCode } from '../protocol/index.js'
import { wholePort } from '../protocol/wire.js'
import { changes, stackError, unmapped } from './engine.js'

const same = (one: Address, other: Address) =>
  one.port === other.port && one.ip.byteLength === other.ip.byteLength && one.ip.every((byte, at) => byte === other.ip[at])

// taken without effect, so that code which sets them on every socket goes on: a socket's buffers are fixed, and the
// stack neither broadcasts nor multicasts. Joining a multicast group is refused.
const WITHOUT_EFFECT = new Set<string>([
  'sendBufferSize', 'recvBufferSize', 'broadcast', 'multicastTtlV4', 'multicastLoopV4', 'multicastLoopV6',
])

/**
 * Binds a UDP socket on `port` of the stack, or on a free private port for 0, and gives it as a session's `UdpSocket`
 * whose local address is `ip` with the port it got. Datagrams wait for the reader in the stack's receive buffer,
 * and one that finds it full is dropped; a send never waits, and one that finds the send buffer full, or that
 * `maxPayload` refuses, is dropped. A connect to a family the tunnel does not carry rejects with `NETWORK_UNREACHABLE`,
 * as a session's does. An IPv4 address in its IPv6 form is taken as IPv4, to send to and to connect to.
 */
export const stackUdpBind = (engine: Engine, port: number, ip: Uint8Array, buffers: Buffers): UdpSocket => {
  const { calls, kick } = engine
  const error = engine.ended()
  if (error) throw error
  const id = calls.udp_bind(wholePort(port), buffers.receive, buffers.send)
  if (id < 0) throw stackError(-id)
  const { next, wake } = changes()
  let peer: Address | undefined
  let done = false
  let finish!: (by: ClosedBy | Promise<ClosedBy>) => void
  const closed = new Promise<ClosedBy>((resolve) => { finish = resolve })

  const stop = (by: ClosedBy | Promise<ClosedBy>) => {
    if (done) return
    done = true
    unwatch()
    try {
      if (!engine.ended()) {
        calls.stack_release(id)
        kick()
      }
    } finally {
      // a trap in the release ends the stack, whose end no longer reaches this socket
      wake()
      finish(by)
    }
  }

  // stopped at once, so that the reads end now, and closed with who stopped the tunnel, which a trap knows only later
  const unwatch = engine.watch(id, () => {
    if (engine.ended()) stop(engine.closed)
    wake()
  })

  const close = async () => stop({ by: 'client' })

  const readable = new ReadableStream<UdpDatagram>({
    pull: async (controller) => {
      for (;;) {
        if (done) return controller.close()
        const length = calls.udp_recv(id)
        if (length < 0) {
          await next()
          continue
        }
        const { address: remote, end } = engine.readAddress(0)
        const data = engine.buffer().slice(end, end + length)
        if (peer && !same(peer, remote)) continue
        return controller.enqueue({ remote, data })
      }
    },
    cancel: () => close().catch(noop),
  }, { highWaterMark: 0 })

  const writable = new WritableStream<{ remote?: Address, data: Uint8Array }>({
    // what the tunnel cannot carry is dropped: a failed write would error the stream and so fail every later send
    write: ({ remote = peer, data }) => {
      if (done) throw engine.ended() ?? new WebVpnError(ErrorCode.OTHER, 'the socket is closed')
      const max = remote && engine.maxPayload(remote)
      if (!remote || max === undefined || data.byteLength > max) return
      engine.buffer().set(data, engine.putAddress(unmapped(remote)))
      calls.udp_send(id, data.byteLength)
      kick()
    },
  })

  return {
    id,
    local: { ip, port: calls.udp_port(id) },
    maxPayload: engine.maxPayload,
    readable,
    writable,
    connect: async (remote) => {
      if (engine.maxPayload(remote) === undefined) throw stackError(ErrorCode.NETWORK_UNREACHABLE)
      peer = unmapped(remote)
    },
    disconnect: async () => { peer = undefined },
    setOption: async (option) => {
      if (done) throw engine.ended() ?? stackError(ErrorCode.UNKNOWN_SOCKET)
      const code = option.type === 'ttl' ? calls.udp_ttl(id, option.value)
        : WITHOUT_EFFECT.has(option.type) ? 0
        : -ErrorCode.UNSUPPORTED
      if (code < 0) throw stackError(-code)
    },
    closed,
    close,
  }
}
