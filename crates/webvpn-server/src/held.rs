//! What a session holds of its client's upload that the relay has not passed on yet, as the relay counts it toward
//! [`Config::max_held_upload_bytes`](crate::Config::max_held_upload_bytes).

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::Notify;

use crate::metrics::Metrics;
use crate::policy::Session;
use crate::session::{SessionHandle, UDP_UPLOAD_QUEUED_BYTES_BUDGET};
use crate::transport::Transport;

/// How often a session refreshes its estimate.
pub(crate) const PERIOD: Duration = Duration::from_secs(1);

/// What a session's watch shares with the session.
#[derive(Default)]
pub(crate) struct Uploads {
    /// Wakes the watch from its rest: the session took a socket in, or its control stream may have stopped being read.
    wake: Notify,
}

impl Uploads {
    pub(crate) fn wake(&self) {
        self.wake.notify_one();
    }
}

/// One session's part of the relay's sum, given back when dropped.
struct Holding<'a> {
    metrics: &'a Metrics,
    estimate: u64,
}

impl Holding<'_> {
    fn set(&mut self, estimate: u64) {
        self.metrics.hold(self.estimate, estimate);
        self.estimate = estimate;
    }
}

impl Drop for Holding<'_> {
    fn drop(&mut self) {
        self.set(0);
    }
}

/// Refreshes the session's estimate every [`PERIOD`] until it is dropped, which gives the estimate back. It rests,
/// with no timer, while the session holds no socket, its control stream is read and its estimate is zero.
///
/// It runs in a task of its own: the session's loop waits on its client to read the control stream before it reads
/// the next request, so a client that reads nothing there would hold the loop, and with it an estimate refreshed there.
pub(crate) async fn watch<T: Transport, S: Session>(session: Arc<SessionHandle<T, S>>) {
    let mut holding = Holding { metrics: &session.relay.metrics, estimate: 0 };
    loop {
        if holding.estimate == 0 && !session.watched() {
            session.uploads.wake.notified().await;
            continue;
        }
        tokio::time::sleep(PERIOD).await;
        let queued = UDP_UPLOAD_QUEUED_BYTES_BUDGET - session.upload_budget.available_permits();
        holding.set(session.transport.held_upload(0).saturating_add(queued as u64));
    }
}
