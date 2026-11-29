use std::io::IsTerminal;

use anyhow::{Context, Result};
use tokio::signal::unix::{signal, SignalKind};
use tracing::warn;
use tracing_subscriber::filter::LevelFilter;
use tracing_subscriber::EnvFilter;
use webvpnd::{Daemon, Settings};

#[tokio::main]
async fn main() -> Result<()> {
    // Before anything else: the relay may be process 1 of its container, which the kernel hands a SIGTERM only
    // through a handler, and a tokio `Signal` made later does not see one that came before it (tokio's
    // `signal/registry.rs`, a watch `subscribe`).
    let mut terminate = signal(SignalKind::terminate()).context("the SIGTERM handler could not be installed")?;
    let mut interrupt = signal(SignalKind::interrupt()).context("the SIGINT handler could not be installed")?;
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::builder().with_default_directive(LevelFilter::INFO.into()).from_env_lossy())
        .with_ansi(std::io::stdout().is_terminal())
        .init();

    let settings = Settings::from_env()?;
    let sessions = settings.policy.max_sessions.saturating_add(settings.config.max_pending_sessions);
    raise_open_files(settings.policy.max_sockets, sessions);
    let stop = async {
        tokio::select! {
            _ = terminate.recv() => {}
            _ = interrupt.recv() => {}
        }
    };
    Daemon::start(settings).await?.run(stop).await;
    Ok(())
}

/// A TCP socket a client holds takes two open files, a listener or a UDP socket one, and the connection of a session
/// over the WebSocket one, in setup too, so the limit is raised as far as the system lets it.
fn raise_open_files(max_sockets: usize, sessions: usize) {
    match rlimit::increase_nofile_limit(rlimit::INFINITY) {
        Ok(limit) if too_few_open_files(limit, max_sockets, sessions) => warn!(
            "the open-files limit is {limit}, under twice WEBVPN_MAX_SOCKETS ({max_sockets}) plus one for each of \
             {sessions} sessions, those in setup included: sockets will fail first"
        ),
        Ok(_) => {}
        Err(error) => warn!("the open-files limit could not be raised: {error}"),
    }
}

/// The program's own open files, with room to spare: the standard streams, the carriers' sockets, the HTTP listener,
/// the TUN device and the runtime's.
const OWN_FILES: u64 = 64;

fn too_few_open_files(limit: u64, max_sockets: usize, sessions: usize) -> bool {
    limit < (max_sockets as u64).saturating_mul(2).saturating_add(sessions as u64).saturating_add(OWN_FILES)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_open_files_limit_falls_short_under_two_for_each_socket_and_one_for_each_session() {
        // 1000 sockets, and 120 sessions with those in setup
        let needed = 2000 + 120 + OWN_FILES;
        assert!(too_few_open_files(needed - 1, 1000, 120));
        assert!(!too_few_open_files(needed, 1000, 120));
        assert!(too_few_open_files(2000, 1000, 120), "two for each socket leave no file for a session");
        assert!(!too_few_open_files(u64::MAX, usize::MAX, usize::MAX));
    }
}
