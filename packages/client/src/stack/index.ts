import type { ClosedBy } from '../context.js'
import type { IpTunnel } from '../ip.js'
import type { Address } from '../protocol/index.js'
import type { Session } from '../session.js'
import type { UdpSocket } from '../udp.js'

import { formatIp, parseIp } from '../address.js'
import { dnsAddresses, dnsQuery } from '../dns.js'
import { ErrorCode } from '../protocol/index.js'
import { stackError, startEngine } from './engine.js'
import { stackListen } from './listener.js'
import { bindRandom, stackLookup } from './lookup.js'
import { stackConnect } from './tcp.js'
import { stackUdpBind } from './udp.js'

const KIB = 1024
const RESOLVER_V4: Address = { ip: Uint8Array.of(1, 1, 1, 1), port: 53 }
const RESOLVER_V6: Address = { ip: parseIp('2606:4700:4700::1111')!, port: 53 }

/**
 * How a stack sizes its sockets and where it looks names up. Every size is in bytes and fixed when a socket is made.
 * A TCP socket takes both of its buffers in the page's memory when it is made, 640 KiB by default over WebTransport
 * and 256 KiB over the WebSocket, and a listener takes `backlog` of them at once. A closed socket keeps them until its
 * connection ends, a minute at most. The stack uses freed memory again but gives none back to the page until it
 * closes, so 100 sockets open at once hold about 64 MiB over WebTransport. A connect, a listen or a bind whose buffers
 * the page's memory cannot hold, with 1 MiB more for the stack's own use, rejects with `CAPACITY`, and the other
 * sockets go on. So does a connect or a listen whose TCP receive buffer is over 1 GiB, the largest window TCP offers.
 */
export type StackOptions = {
  /** The DNS resolver `lookup` asks through the tunnel: 1.1.1.1 port 53, or 2606:4700:4700::1111 on a tunnel without IPv4. */
  resolver?: Address,
  /**
   * A TCP socket's receive buffer: 512 KiB by default over WebTransport, 128 KiB over the WebSocket. It is the most
   * the socket's window offers, so a connection carries at most this much per round trip: about 40 Mbit/s and 10 Mbit/s
   * at a 100 ms round trip. Over the WebSocket, whose own TCP is the slower link, a larger window bought no speed in
   * measurements and only made the tunnel's other connections wait behind what it holds.
   */
  tcpReceiveBuffer?: number,
  /**
   * A TCP socket's send buffer, 128 KiB by default, which bounds what it sends per round trip the same way. A larger
   * one carried more in measurements, but over WebTransport the path's loss does not reach the stack, so the window
   * grows to the whole buffer: at 512 KiB on a 3 Mbit/s path the tunnel's other connections waited 2 s behind it.
   */
  tcpSendBuffer?: number,
  /** A UDP socket's receive buffer, 64 KiB by default. A datagram that finds it full is dropped. */
  udpReceiveBuffer?: number,
  /** A UDP socket's send buffer, 64 KiB by default. A datagram that finds it full is dropped. */
  udpSendBuffer?: number,
  /** How many connections a listener holds while they open or wait to be taken, 8 by default; one more is refused. */
  backlog?: number,
  /** How long a connect waits for the peer before it fails with `TIMED_OUT`: 10 seconds, as long as a relay waits. */
  connectTimeoutMs?: number,
  /** How long `lookup` waits for the resolver before it fails with `LOOKUP_FAILED`: 5 seconds, as a relay waits. */
  lookupTimeoutMs?: number,
}

/**
 * TCP and UDP over an IP tunnel, from `openStack`: the socket calls of a `Session`, with the same arguments, results
 * and `WebVpnError` codes, so code written against a session's sockets runs on a tunnel unchanged. TCP and UDP run
 * in the page, in a TCP/IP stack (smoltcp, as WebAssembly), and the tunnel carries only IP packets.
 *
 * What differs from a session: `tcpListen` takes one of the tunnel's public ports (port 0 takes a free one, another
 * port must be one of them, or it rejects with `ADDRESS_NOT_AVAILABLE`), rejects with `UNSUPPORTED` on a tunnel with
 * none, and names the relay's public address, which a peer dials. Its listener holds at most `backlog` connections that
 * open or wait to be taken, and refuses one more with a reset. `udpBind` on port 0 takes a free public port while the
 * tunnel has one, and a private port otherwise, which only answers reach; its local address says which. Another port
 * must be a public one on a tunnel that has some, or it rejects with `ADDRESS_NOT_AVAILABLE`. A name is looked up by
 * the resolver in `StackOptions`, through the tunnel, and a connect by name takes its first A record, or its first AAAA
 * record on a tunnel without IPv4. Each socket's buffers are fixed when it is made: a TCP or UDP socket takes the
 * `sendBufferSize` and `recvBufferSize` options without effect, and a UDP socket takes its broadcast, multicast TTL
 * and multicast loopback options the same way, but refuses to join a multicast group with `UNSUPPORTED`. A UDP datagram
 * must fit the tunnel's MTU, since the stack does not fragment: a longer one is dropped, and the socket's `maxPayload`
 * tells the longest. An IPv4 address in its IPv6 form (`::ffff:a.b.c.d`) is reached over IPv4, and the stack gives
 * every IPv4 address in its IPv4 form, as a TCP socket's `local` and `remote` and a UDP datagram's `remote`, also on a
 * socket bound on `::`, where a session gives the IPv6 form, as Linux does for a socket of both families.
 *
 * The stack owns the tunnel: it reads every packet from `tunnel.readable` and sends with `tunnel.send`, whose dropped
 * packets its TCP treats as loss on the path. When the tunnel ends, `closed` resolves with the tunnel's `ClosedBy`,
 * and every socket ends with who ended it: a listener's and a UDP socket's `closed` resolve with the same `ClosedBy`,
 * and a TCP socket fails with the relay's code and 'the relay closed the tunnel' when the relay closed it, else with
 * `OTHER` and 'the tunnel closed'. If the stack itself fails (its WebAssembly module traps, for example when its memory
 * cannot grow even for one packet), it closes the tunnel: `closed` resolves with `{ by: 'client' }` as after `close()`,
 * and the sockets end as at a tunnel end, their errors with `OTHER` and 'the stack failed'.
 */
export type Stack = Pick<Session, 'tcpConnect' | 'tcpListen' | 'lookup'> & {
  /**
   * A session's `udpBind`, with port 0 as above. With `{ private: true }`, port 0 takes a random private port even
   * while a public one is free, as a lookup's socket does, for a socket that needs only answers.
   */
  udpBind: (local: Address, options?: { private?: boolean }) => Promise<UdpSocket>,
  /** Resolves once the tunnel stopped, with who stopped it. Never rejects. */
  closed: Promise<ClosedBy>,
  /**
   * Resets every TCP connection that is open or opening, the ones closed but not ended yet among them, then closes the
   * tunnel, and so every socket. The resets go out first, so that whatever tracks the connections on the way, such as
   * the relay's host, lets go of them at once rather than when its own timeout ends. A reset that finds the tunnel's
   * queue toward the relay full is dropped, as `send` drops any packet then, and its connection is let go of only at
   * that timeout. Rejects with the relay's refusal while the session lasts.
   */
  close: () => Promise<void>,
}

/**
 * Starts a stack on `tunnel`, which nothing else may read or send on from then on. It compiles WebAssembly, so a page
 * whose Content Security Policy sets `script-src` needs `'wasm-unsafe-eval'`: without it this rejects with a
 * `WebAssembly.CompileError` and leaves the tunnel open.
 */
export const openStack = async (tunnel: IpTunnel, options: StackOptions = {}): Promise<Stack> => {
  const {
    resolver = tunnel.ipv4 ? RESOLVER_V4 : RESOLVER_V6,
    tcpReceiveBuffer = tunnel.carrier === 'webtransport' ? 512 * KIB : 128 * KIB,
    tcpSendBuffer = 128 * KIB,
    udpReceiveBuffer = 64 * KIB,
    udpSendBuffer = 64 * KIB,
    backlog = 8,
    connectTimeoutMs = 10_000,
    lookupTimeoutMs = 5000,
  } = options
  const engine = await startEngine(tunnel, connectTimeoutMs)
  const tcp = { receive: tcpReceiveBuffer, send: tcpSendBuffer }
  const udp = { receive: udpReceiveBuffer, send: udpSendBuffer }

  const isPublic = (port: number) => port >= tunnel.firstPort && port < tunnel.firstPort + tunnel.ports

  // the address a bind is reached at: the relay's public one on a public port, the tunnel's own otherwise, of the
  // family asked for first; the stack's sockets take both families, so an unspecified address is either
  const reachedAt = ({ ip }: Address, port: number) => {
    const v4 = ip.byteLength === 4
    const owns = v4 ? [tunnel.ipv4, tunnel.ipv6] : [tunnel.ipv6, tunnel.ipv4]
    const opens = v4 ? [tunnel.publicIpv4, tunnel.publicIpv6] : [tunnel.publicIpv6, tunnel.publicIpv4]
    if (!ip.every((byte) => byte === 0)) {
      const named = formatIp(ip)
      if (named !== owns[0] && named !== opens[0]) throw stackError(ErrorCode.ADDRESS_NOT_AVAILABLE)
      return parseIp(isPublic(port) && opens[0] ? opens[0] : owns[0]!)!
    }
    return parseIp((isPublic(port) && (opens[0] ?? opens[1])) || owns[0] || owns[1]!)!
  }

  const lookup = (query: Uint8Array) => stackLookup(engine, resolver, query, lookupTimeoutMs, udp, isPublic)

  return {
    closed: tunnel.closed,
    close: () => {
      engine.resetAll()
      return tunnel.close()
    },
    tcpConnect: async (target) => {
      if (!('name' in target)) return stackConnect(engine, target, tcp)
      const v4 = Boolean(tunnel.ipv4)
      const answer = await lookup(dnsQuery(target.name, v4 ? 'A' : 'AAAA'))
      const ip = dnsAddresses(answer).find((address) => address.byteLength === (v4 ? 4 : 16))
      if (!ip) throw stackError(ErrorCode.NAME_NOT_FOUND, 'the name has no address')
      return stackConnect(engine, { ip, port: target.port }, tcp)
    },
    tcpListen: async (local) => {
      if (!tunnel.ports) throw stackError(ErrorCode.UNSUPPORTED, 'the tunnel has no public port to listen on')
      const port = local.port || engine.calls.stack_public_port(0)
      if (!port) throw stackError(ErrorCode.ADDRESS_IN_USE, 'every public port of the tunnel is taken')
      if (!isPublic(port)) throw stackError(ErrorCode.ADDRESS_NOT_AVAILABLE, 'the port is not a public port of the tunnel')
      return stackListen(engine, { ip: reachedAt(local, port), port }, backlog, tcp)
    },
    udpBind: async (local, options) => {
      if (!local.port && options?.private) return bindRandom(engine, isPublic, reachedAt(local, 0), udp)
      if (local.port && tunnel.ports && !isPublic(local.port)) {
        throw stackError(ErrorCode.ADDRESS_NOT_AVAILABLE, 'the port is not a public port of the tunnel')
      }
      const port = local.port || engine.calls.stack_public_port(1)
      return stackUdpBind(engine, port, reachedAt(local, port), udp)
    },
    lookup,
  }
}
