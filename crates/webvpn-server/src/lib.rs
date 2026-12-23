//! The WebVPN relay as a library. The server holds the sockets and moves the bytes; a [`Policy`] decides who may open
//! a session, what a credential means, which sockets and destinations are allowed, and how fast bytes move. A
//! [`Relay`] runs sessions under a policy: a carrier hands it each client's session. A relay given a [`Forwarder`]
//! also carries IP tunnels.

mod batch;
#[cfg(feature = "webtransport")]
mod congestion;
mod dns;
#[cfg(test)]
mod e2e;
pub mod egress;
mod flow;
mod hairpin;
mod held;
mod listener;
mod metrics;
mod pace;
mod packet;
mod plain_dns;
mod policy;
mod relay;
mod session;
mod share;
mod system_dns;
mod tcp;
#[cfg(test)]
mod testing;
#[cfg(any(feature = "webtransport", feature = "websocket"))]
mod tls;
mod transport;
#[cfg(all(feature = "tun", target_os = "linux"))]
pub mod tun;
mod tunnel;
mod udp;
#[cfg(feature = "websocket")]
pub mod websocket;
#[cfg(feature = "webtransport")]
pub mod webtransport;
#[cfg(windows)]
mod windows;
#[cfg(feature = "websocket")]
mod ws;

pub use dns::Dns;
pub use metrics::{Counter, Metrics};
pub use policy::{
    same_credential, Auth, Basic, BasicHeld, BasicSession, Direction, Policy, Proto, Refusal, Session, Slot,
    SocketKind,
};
pub use relay::{Config, Relay};
pub use session::UdpCarrier;
pub use transport::{Ended, SendHalf, Transport, UploadReceived, UploadWindows};
pub use tunnel::{Forwarder, TunnelEnd, FORWARDER_CHANNEL};
