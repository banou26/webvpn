//! What a socket the relay binds is told on Windows, so that it takes both families at an IPv6 address and keeps its
//! port to itself, as on Linux (measured on Windows Server 2025, build 26100, on 2026-12-11).

use std::net::SocketAddr;
use std::os::windows::io::AsRawSocket;

use socket2::SockRef;
use windows_sys::Win32::Networking::WinSock::{setsockopt, SOCKET, SOL_SOCKET, SO_EXCLUSIVEADDRUSE};

/// Told to a socket the relay binds, a client's or the WebTransport carrier's, before it binds `local`:
///
/// - At an IPv6 address it takes IPv4 too. Windows keeps an IPv6 socket to IPv6 alone unless it is told otherwise
///   before the bind: a socket at `[::]` then hears no IPv4 peer and sends to none.
/// - Its port is its own (`SO_EXCLUSIVEADDRUSE`). Left alone, Windows lets a later socket bind the same port at
///   another address, at 127.0.0.1 beside `[::]` for one, and gives that socket the port's packets, so one client would
///   take another's. With this Windows refuses a later bind at an address this socket holds. A later socket at a
///   wildcard address may still bind beside it, and Microsoft says that one beside a socket at a single address takes
///   every address but that one ("Using SO_REUSEADDR and SO_EXCLUSIVEADDRUSE"). The relay's record refuses such a
///   bind among its own sockets (`Hairpin::register`).
pub(crate) fn own_port(socket: SockRef<'_>, local: SocketAddr) -> std::io::Result<()> {
    if local.is_ipv6() {
        socket.set_only_v6(false)?;
    }
    let on = 1_i32;
    let (value, length) = ((&raw const on).cast(), size_of::<i32>() as i32);
    // SAFETY: the option takes an int, and `value` points at one for `length` bytes.
    match unsafe { setsockopt(socket.as_raw_socket() as SOCKET, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, value, length) } {
        0 => Ok(()),
        _ => Err(std::io::Error::last_os_error()),
    }
}
