import type { Socket } from 'node:dgram'

import { ErrorCode } from '@webvpn/client'
import { describe, expect, it, vi } from 'vite-plus/test'

import { at, CLIENT, CLIENT_PUBLIC, FIRST_PORT, internet, SITE } from '../../client/tests/stack/internet'
import { createDgram } from '../src'

/**
 * The module on a stack over a tunnel instead of a session: `createDgram` takes the stack as its provider unchanged,
 * and a second stack plays the internet (see the client's `tests/stack/internet.ts`).
 */
const message = (socket: Socket) =>
  new Promise<[Buffer, { address: string, port: number }]>((resolve) => socket.once('message', (data, info) => resolve([data, info])))

/** A UDP echo server on the site's port 7, which notes where each datagram came from. */
const echo = async (site: Awaited<ReturnType<typeof internet>>['site']) => {
  const socket = await site.udpBind(at('0.0.0.0', 7))
  const writer = socket.writable.getWriter()
  const from: string[] = []
  void (async () => {
    for await (const { remote, data } of socket.readable) {
      from.push(`${remote.ip.join('.')}:${remote.port}`)
      writer.write({ remote, data })
    }
  })()
  return from
}

describe('dgram on a stack over a tunnel', () => {
  it('echoes a datagram from the implicit bind of a first send, on a private port', async () => {
    const { client, site } = await internet()
    const from = await echo(site)
    const socket = createDgram(client).createSocket('udp4')
    const echoed = message(socket)
    socket.send('ping', 7, SITE)
    const [data, info] = await echoed
    expect([data.toString(), info.address, info.port]).toEqual(['ping', SITE, 7])
    const { address, port, family } = socket.address()
    expect([address, family]).toEqual([CLIENT, 'IPv4'])
    expect(port).toBeGreaterThanOrEqual(49152)
    expect(from).toEqual([`${CLIENT_PUBLIC}:${port}`])
    socket.close()
  })

  it('binds a connect before bind on a private port, and a bind on port 0 on a public one', async () => {
    const { client } = await internet()
    const dgram = createDgram(client)
    const connected = dgram.createSocket('udp4')
    await new Promise<void>((resolve) => connected.connect(7, SITE, resolve))
    const bound = dgram.createSocket('udp4')
    await new Promise<void>((resolve) => bound.bind(0, resolve))
    expect(connected.address().address).toBe(CLIENT)
    expect(bound.address()).toMatchObject({ address: CLIENT_PUBLIC, port: FIRST_PORT })
    connected.close()
    bound.close()
  })

  it('fails a bind on a port that is not one of the tunnel\'s public ports with EADDRNOTAVAIL', async () => {
    const { client } = await internet()
    const socket = createDgram(client).createSocket('udp4')
    const error = new Promise<Error>((resolve) => socket.once('error', resolve))
    socket.bind(6881)
    const refused = { code: 'EADDRNOTAVAIL', errno: -99, syscall: 'bind', address: '0.0.0.0', port: 6881 }
    expect(await error).toMatchObject(refused)
  })

  it('fails one datagram longer than the tunnel carries with EMSGSIZE, and goes on sending', async () => {
    const { client, site } = await internet()
    const from = await echo(site)
    const socket = createDgram(client).createSocket('udp4')
    await new Promise<void>((resolve) => socket.bind(0, resolve))
    const send = (size: number) => new Promise<Error | number | undefined>((resolve) => {
      socket.send(Buffer.alloc(size), 7, SITE, (error, bytes) => resolve(error ?? bytes))
    })
    // the MTU of 1500 less the IP and UDP headers
    expect(await send(1473)).toMatchObject({ code: 'EMSGSIZE', errno: -90, syscall: 'send', address: SITE, port: 7 })
    for (const size of [1472, 5]) {
      const echoed = message(socket)
      expect(await send(size)).toBe(size)
      expect((await echoed)[0].byteLength).toBe(size)
    }
    expect(from).toEqual([`${CLIENT_PUBLIC}:${FIRST_PORT}`, `${CLIENT_PUBLIC}:${FIRST_PORT}`])
    socket.close()
  })

  it('fails a send to a family the tunnel has not with ENETUNREACH, and sends to IPv4 in its IPv6 form', async () => {
    const { client, site } = await internet({ ipv6: false })
    const from = await echo(site)
    const socket = createDgram(client).createSocket('udp6')
    await new Promise<void>((resolve) => socket.bind(0, resolve))
    const send = (address: string) => new Promise<Error | number | undefined>((resolve) => {
      socket.send('ping', 7, address, (error, bytes) => resolve(error ?? bytes))
    })
    const unreachable = { code: 'ENETUNREACH', errno: -101, syscall: 'send', address: '2001:db8::1', port: 7 }
    expect(await send('2001:db8::1')).toMatchObject(unreachable)
    const echoed = message(socket)
    expect(await send(`::ffff:${SITE}`)).toBe(4)
    expect((await echoed)[1]).toMatchObject({ address: SITE, port: 7 })
    expect(from).toHaveLength(1)
    socket.close()
  })

  it('fails a connect to a family the tunnel has not with ENETUNREACH, and stays unconnected', async () => {
    const { client } = await internet({ ipv6: false })
    const socket = createDgram(client).createSocket('udp6')
    const error = new Promise<Error>((resolve) => socket.once('error', resolve))
    socket.connect(7, '2001:db8::1')
    const unreachable = { message: 'connect ENETUNREACH 2001:db8::1:7', errno: -101, syscall: 'connect', port: 7 }
    expect(await error).toMatchObject({ ...unreachable, code: 'ENETUNREACH', address: '2001:db8::1' })
    expect(() => socket.remoteAddress()).toThrow(expect.objectContaining({ code: 'ERR_SOCKET_DGRAM_NOT_CONNECTED' }))
    socket.close()
  })

  it('takes the buffer size, broadcast and multicast TTL and loopback options, and joins no group', async () => {
    const { client } = await internet()
    const socket = createDgram(client).createSocket('udp4')
    const errors: Error[] = []
    socket.on('error', (error) => errors.push(error))
    await new Promise<void>((resolve) => socket.bind(0, resolve))
    socket.setRecvBufferSize(1 << 20)
    socket.setSendBufferSize(1 << 19)
    socket.setMulticastTTL(1)
    socket.setMulticastLoopback(true)
    socket.setBroadcast(true)
    // the options are set in the order they are called, so the membership's error comes after any of theirs
    socket.addMembership('239.1.2.3')
    await vi.waitFor(() => expect(errors).not.toEqual([]))
    expect(errors).toMatchObject([{ code: ErrorCode.UNSUPPORTED }])
    expect([socket.getRecvBufferSize(), socket.getSendBufferSize()]).toEqual([1 << 20, 1 << 19])
    socket.close()
  })

  it('emits the relay\'s error, then close, when the relay closed the tunnel', async () => {
    const { client, clientTunnel } = await internet()
    const socket = createDgram(client).createSocket('udp4')
    await new Promise<void>((resolve) => socket.bind(0, resolve))
    const errors: string[] = []
    socket.on('error', (error: Error & { code?: number }) => errors.push(`${error.code} ${error.message}`))
    const closed = new Promise((resolve) => socket.once('close', resolve))
    clientTunnel.end({ by: 'relay', code: ErrorCode.CAPACITY })
    await closed
    expect(errors).toEqual([`${ErrorCode.CAPACITY} the relay closed the socket`])
  })

  it('echoes on a connected socket, from a private port once the public ones are taken', async () => {
    const { client, site } = await internet({ ports: 1 })
    await echo(site)
    const dgram = createDgram(client)
    const first = dgram.createSocket('udp4')
    await new Promise<void>((resolve) => first.bind(0, resolve))
    const socket = dgram.createSocket('udp4')
    await new Promise<void>((resolve) => socket.connect(7, SITE, resolve))
    expect(socket.address().address).toBe(CLIENT)
    expect(socket.remoteAddress()).toMatchObject({ address: SITE, port: 7 })
    const echoed = message(socket)
    socket.send('connected')
    expect((await echoed)[0].toString()).toBe('connected')
    first.close()
    socket.close()
  })
})
