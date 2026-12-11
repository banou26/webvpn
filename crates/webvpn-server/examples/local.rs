//! A relay for one person on this computer: WebTransport on 127.0.0.1, on a port the system picks, under a self-signed
//! certificate that a page takes by its hash. A client's names are looked up as this computer's other programs look
//! them up, or at the DNS server or the DNS over HTTPS endpoint the first argument names instead. Prints the address
//! and the hash, serves a new certificate once the one in use is 7 days old and prints its hash, and stops on Ctrl+C.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use anyhow::{bail, Result};
use webvpn_server::webtransport::wtransport::endpoint::endpoint_side::Server;
use webvpn_server::webtransport::wtransport::tls::{Sha256Digest, Sha256DigestFmt};
use webvpn_server::webtransport::wtransport::{Endpoint, Identity, ServerConfig};
use webvpn_server::{webtransport, Basic, Config, Dns, Relay};

/// A browser takes a certificate by its hash only while it is valid, 14 days at most from when it was made.
const RENEW: Duration = Duration::from_secs(7 * 24 * 60 * 60);

/// How often the renewal reads the computer's clock: on macOS and Linux a tokio timer does not count the time the
/// computer sleeps, so a timer of [`RENEW`] alone could end after the certificate.
const CHECK: Duration = Duration::from_secs(60);

#[tokio::main]
async fn main() -> Result<()> {
    // Windows ends a timer up to 16 ms late unless the program asks for timers of a millisecond, and QUIC paces its
    // packets with timers: left alone, an upload moved 3 to 5 times slower
    #[cfg(windows)]
    // SAFETY: the call takes a number of milliseconds and nothing else.
    unsafe {
        windows_sys::Win32::Media::timeBeginPeriod(1);
    }
    // a TCP socket takes two open files, and the default limit of a program on macOS is 256
    let policy = Basic { max_sessions: 16, max_sockets: 100, ..Basic::default() };
    let config = Config {
        listen: false,
        dns: Some(dns(std::env::args().nth(1).as_deref())?),
        max_pending_sessions: 16,
        ..Config::default()
    };
    let relay = Relay::new(policy, config);
    // keeps out the other hosts on this computer's IPv6 links
    relay.watch_own_ipv6()?;

    let (identity, hash) = certificate()?;
    let bind = ServerConfig::builder().with_bind_socket(webtransport::bind_socket((Ipv4Addr::LOCALHOST, 0).into())?);
    let endpoint = Arc::new(Endpoint::server(webtransport::server_config(bind, identity))?);
    println!("https://{} {}", endpoint.local_addr()?, hash.fmt(Sha256DigestFmt::BytesArray));

    let serving = tokio::spawn(webtransport::serve(relay.clone(), endpoint.clone()));
    tokio::select! {
        stop = tokio::signal::ctrl_c() => stop?,
        renewed = renew(endpoint) => renewed?,
    }
    relay.stop(Duration::from_secs(5)).await;
    serving.await?;
    // Microsoft asks that each call for timers be matched with its end
    #[cfg(windows)]
    // SAFETY: the call takes the number of milliseconds asked for above and nothing else.
    unsafe {
        windows_sys::Win32::Media::timeEndPeriod(1);
    }
    Ok(())
}

/// Where names are looked up, read as a settings field would be: nothing, or an empty value, for this computer's own
/// resolver, an address that starts with `http://` or `https://` for a DNS over HTTPS endpoint, and an IP address,
/// with or without a port, for a DNS server: port 53 when it has none, and an IPv6 address in brackets when a port
/// follows.
fn dns(argument: Option<&str>) -> Result<Dns> {
    let text = match argument {
        None | Some("") => return Ok(Dns::System),
        Some(text) => text,
    };
    if text.starts_with("http://") || text.starts_with("https://") {
        return Ok(Dns::Https(text.to_owned()));
    }
    if let Ok(server) = text.parse::<SocketAddr>() {
        return Ok(Dns::Server(server));
    }
    match text.parse::<IpAddr>() {
        Ok(ip) => Ok(Dns::Server(SocketAddr::new(ip, 53))),
        Err(_) => {
            bail!("the argument is not an http:// or https:// address, nor an IP address with or without a port")
        }
    }
}

fn certificate() -> Result<(Identity, Sha256Digest)> {
    let identity = Identity::self_signed(["localhost", "127.0.0.1", "::1"])?;
    let hash = identity.certificate_chain().as_slice()[0].hash();
    Ok((identity, hash))
}

/// Serves a new certificate once the one in use is [`RENEW`] old by the computer's clock: the endpoint keeps its
/// socket, so the bind binds nothing, and open sessions keep the certificate they started with.
async fn renew(endpoint: Arc<Endpoint<Server>>) -> Result<()> {
    let mut made = SystemTime::now();
    loop {
        tokio::time::sleep(CHECK).await;
        // a clock set back counts as old, since the certificate may not be valid yet
        if made.elapsed().unwrap_or(RENEW) >= RENEW {
            let (identity, hash) = certificate()?;
            let config = webtransport::server_config(ServerConfig::builder().with_bind_default(0), identity);
            endpoint.reload_config(config, false)?;
            println!("https://{} {}", endpoint.local_addr()?, hash.fmt(Sha256DigestFmt::BytesArray));
            made = SystemTime::now();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_argument_is_read_as_the_computer_s_resolver_an_endpoint_or_a_dns_server() {
        assert_eq!(dns(None).unwrap(), Dns::System);
        assert_eq!(dns(Some("")).unwrap(), Dns::System);
        for url in ["https://dns.example/dns-query", "http://127.0.0.1:8053/dns-query"] {
            assert_eq!(dns(Some(url)).unwrap(), Dns::Https(url.into()));
        }
        for (text, server) in [
            ("192.0.2.53", "192.0.2.53:53"),
            ("192.0.2.53:5353", "192.0.2.53:5353"),
            ("2001:db8::53", "[2001:db8::53]:53"),
            ("[2001:db8::53]:5353", "[2001:db8::53]:5353"),
        ] {
            assert_eq!(dns(Some(text)).unwrap(), Dns::Server(server.parse().unwrap()), "{text}");
        }
        for refused in ["dns.example", "dns.example:53", "[2001:db8::53]", "192.0.2.300", "ftp://dns.example", " "] {
            assert!(dns(Some(refused)).is_err(), "{refused}");
        }
    }
}
