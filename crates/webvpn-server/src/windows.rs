//! What a socket is told on Windows so that it binds as one does on Linux and macOS (measured on Windows Server
//! 2025, build 26100, on 2026-12-11).

use std::net::SocketAddr;
use std::os::windows::io::AsRawSocket;

use socket2::SockRef;
use windows_sys::Win32::Networking::WinSock::{setsockopt, SOCKET, SOL_SOCKET, SO_EXCLUSIVEADDRUSE};

/// Told to a client's socket before it binds `local`:
///
/// - At an IPv6 address it takes IPv4 too. Windows keeps an IPv6 socket to IPv6 alone unless it is told otherwise
///   before the bind: a socket at `[::]` then hears no IPv4 peer and sends to none.
/// - Its port is its own at every address. Left alone, Windows lets a later socket bind the same port at another
///   address, at 127.0.0.1 beside `[::]` for one, and gives that socket the port's packets, so one client would take
///   another's. With this the later bind is refused, as Linux and macOS refuse it.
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
