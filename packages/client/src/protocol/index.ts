/**
 * The WebVPN wire protocol as `spec/protocol.md` lays it out: control frames, the UDP data packet, the IP tunnel's
 * frame and the WebSocket mux frame. No I/O: the caller owns the streams and hands bytes in.
 */
export * from './codes.js'
export * from './control.js'
export * from './ip.js'
export * from './mux.js'
export type { TcpOption, UdpOption } from './options.js'
export * from './udp.js'
export { ProtocolError } from './wire.js'
export type { Address } from './wire.js'
