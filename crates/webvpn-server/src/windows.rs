//! What a socket the relay binds is told on Windows, so that it takes both families at an IPv6 address and keeps its
//! port to itself, as on Linux (measured on Windows Server 2025, build 26100, on 2026-12-11).

use std::net::SocketAddr;
use std::os::windows::io::AsRawSocket;

use socket2::SockRef;
use windows_sys::Win32::Networking::WinSock::{setsockopt, SOCKET, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, WSAEACCES};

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

/// A failed bind of a client's socket as the client reads it. Windows refuses some binds beside a socket that keeps its
/// port to itself, as one at 127.0.0.1 beside one at `[::]`, with WSAEACCES, a lack of permission, where Linux and
/// macOS fail with EADDRINUSE (measured 2026-12-11), so that one becomes `AddrInUse`. Only for a bind: a connect or a
/// send fails with WSAEACCES for other reasons.
pub(crate) fn bind_failure(failure: std::io::Error) -> std::io::Error {
    match failure.raw_os_error() {
        Some(WSAEACCES) => std::io::ErrorKind::AddrInUse.into(),
        _ => failure,
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Error, ErrorKind};

    use webvpn_proto::ErrorCode;

    use super::*;
    use crate::policy::Refusal;

    #[test]
    fn a_bind_refused_as_a_lack_of_permission_reads_as_a_port_in_use_and_any_other_failure_as_it_was() {
        let refused = bind_failure(Error::from_raw_os_error(WSAEACCES));
        assert_eq!(refused.kind(), ErrorKind::AddrInUse);
        assert_eq!(Refusal::from_io(&refused).code, ErrorCode::ADDRESS_IN_USE);
        for code in [10048, 10049, 10022] {
            assert_eq!(bind_failure(Error::from_raw_os_error(code)).raw_os_error(), Some(code));
        }
    }
}
