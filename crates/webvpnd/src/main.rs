use std::io::IsTerminal;

use anyhow::{Context, Result};
use tokio::signal::unix::{signal, SignalKind};
use tracing::{warn, Subscriber};
use tracing_subscriber::filter::{filter_fn, LevelFilter};
use tracing_subscriber::prelude::*;
use tracing_subscriber::EnvFilter;
use webvpnd::{Daemon, Settings};

#[tokio::main]
async fn main() -> Result<()> {
    // Before anything else: the relay may be process 1 of its container, which the kernel hands a SIGTERM only
    // through a handler, and a tokio `Signal` made later does not see one that came before it (tokio's
    // `signal/registry.rs`, a watch `subscribe`).
    let mut terminate = signal(SignalKind::terminate()).context("the SIGTERM handler could not be installed")?;
    let mut interrupt = signal(SignalKind::interrupt()).context("the SIGINT handler could not be installed")?;
    log(&std::env::var("RUST_LOG").unwrap_or_default()).init();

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
    // not by a return, which would wait for a name lookup of the system that is still under way
    std::process::exit(0)
}

/// The program's log, `info` and above unless `rust_log` says otherwise. quinn-udp's warning of a send that failed is
/// left out whatever it says: of all that is logged at `info` and above, that line alone names a client's address.
fn log(rust_log: &str) -> impl Subscriber + Send + Sync {
    let filter = EnvFilter::builder().with_default_directive(LevelFilter::INFO.into()).parse_lossy(rust_log);
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_ansi(std::io::stdout().is_terminal())
        .finish()
        .with(filter_fn(|line| line.target() != "quinn_udp"))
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

    use tracing::Level;

    #[test]
    fn a_send_that_failed_is_never_logged_since_its_line_names_a_client() {
        for rust_log in ["", "debug", "quinn_udp=warn", "[drive]=debug"] {
            tracing::subscriber::with_default(log(rust_log), || {
                // the span quinn sends in, whose directive lets through whatever is logged inside it
                let _drive = tracing::debug_span!("drive").entered();
                assert!(!tracing::enabled!(target: "quinn_udp", Level::WARN), "{rust_log:?}");
            });
        }
    }

    #[test]
    fn the_log_holds_info_and_above_unless_rust_log_says_otherwise() {
        for (rust_log, info, debug) in [("", true, false), ("debug", true, true), ("error", false, false)] {
            tracing::subscriber::with_default(log(rust_log), || {
                assert_eq!(tracing::enabled!(target: "webvpn_server", Level::INFO), info, "{rust_log:?}");
                assert_eq!(tracing::enabled!(target: "webvpn_server", Level::DEBUG), debug, "{rust_log:?}");
                // where quinn-udp says that it sends each packet alone from now on, which names no one
                assert_eq!(tracing::enabled!(target: "quinn_udp::imp", Level::INFO), info, "{rust_log:?}");
            });
        }
    }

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
