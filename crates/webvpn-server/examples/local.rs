//! A relay for one person on this computer: WebTransport on 127.0.0.1, on a port the system picks, under a self-signed
//! certificate that a page takes by its hash. A client's names are looked up as this computer's other programs look
//! them up, or at the DNS over HTTPS endpoint the first argument names instead. Prints the address and the hash,
//! serves a new certificate once the one in use is 7 days old and prints its hash, and stops on Ctrl+C.

use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use anyhow::Result;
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
    // a TCP socket takes two open files, and the default limit of a program on macOS is 256
    let policy = Basic { max_sessions: 16, max_sockets: 100, ..Basic::default() };
    let config = Config {
        listen: false,
        // the computer's own resolver, unless the argument names a DNS over HTTPS endpoint to take its place
        dns: Some(std::env::args().nth(1).filter(|url| !url.trim().is_empty()).map_or(Dns::System, Dns::Https)),
        max_pending_sessions: 16,
        ..Config::default()
    };
    let relay = Relay::new(policy, config);
    // on Linux, keeps out the other hosts on this computer's IPv6 links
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
    Ok(())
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
