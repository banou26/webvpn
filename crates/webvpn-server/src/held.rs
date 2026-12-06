//! What a session holds of its client's upload that the relay has not passed on yet, as the relay counts it toward
//! [`Config::max_held_upload_bytes`](crate::Config::max_held_upload_bytes).

use std::cmp::Reverse;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, ReadBuf};
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

use crate::metrics::{Counter, Metrics};
use crate::policy::Session;
use crate::session::{SessionHandle, UdpCarrier, UDP_UPLOAD_QUEUED_BYTES_BUDGET};
use crate::transport::Transport;

/// How often a session refreshes its estimate. A stream counts once its reader went a whole period without waiting
/// for data, so at the second refresh after its last wait at the latest: two periods of 900 ms keep that within two
/// seconds of the wait. With periods of 1 s, a paced stream counted 2.003 to 2.010 s after its first paced chunk, in
/// 10 runs of the test that checks it (measured 2026-12-06).
pub(crate) const PERIOD: Duration = Duration::from_millis(900);

/// What a session's watch shares with the session.
#[derive(Default)]
pub(crate) struct Uploads {
    /// Wakes the watch from its rest: the session took a socket in, or its control stream may have stopped being read.
    wake: Notify,
    /// The marks of the streams that carry the upload of the session's sockets, one for each reader still there.
    streams: Mutex<Vec<Weak<Mark>>>,
    control: Arc<Mark>,
    /// Cancelled when the session holds more than its share with only its control stream left backlogged, which ends
    /// the session: its loop waits on a client that reads nothing there.
    pub over: CancellationToken,
}

impl Uploads {
    pub(crate) fn wake(&self) {
        self.wake.notify_one();
    }

    /// `recv`, a stream that carries a socket's upload, whose reader the watch counts.
    pub(crate) fn watch<R>(&self, recv: R) -> Watched<R> {
        let mark = Arc::new(Mark::default());
        self.streams.lock().unwrap().push(Arc::downgrade(&mark));
        Watched { recv, mark }
    }

    /// `recv`, the control stream, whose reader the watch counts.
    pub(crate) fn watch_control<R>(&self, recv: R) -> Watched<R> {
        Watched { recv, mark: self.control.clone() }
    }

    /// The sockets' streams that were backlogged during the period that ends now, the longest backlogged first and
    /// the oldest first of those backlogged as long, and whether the control stream was. Starts the next period. A
    /// stream whose socket the session reset counts until its reader is dropped.
    fn backlogged(&self) -> (Vec<Arc<Mark>>, bool) {
        let mut streams = self.streams.lock().unwrap();
        streams.retain(|mark| mark.strong_count() > 0);
        let live = streams.iter().filter_map(Weak::upgrade);
        let backlogged = live.filter(|mark| mark.backlogged());
        let mut backlogged: Vec<_> = backlogged.collect();
        drop(streams);
        backlogged.sort_by_key(|mark| Reverse(mark.periods.load(Ordering::Relaxed)));
        (backlogged, self.control.backlogged())
    }
}

#[cfg(test)]
impl Uploads {
    /// Has the session reset the socket of every stream it watches, as it does to hold less of the relay's budget.
    pub(crate) fn shed_all(&self) {
        for mark in self.streams.lock().unwrap().iter().filter_map(Weak::upgrade) {
            mark.shed.cancel();
        }
    }
}

/// What one upload stream's reader tells the watch.
struct Mark {
    /// Set each time the reader waits for data, and cleared by the watch each period.
    waited: AtomicBool,
    /// Whether the reader waits for data now: its last read found none. A reader that waits is not read again until
    /// data comes, so it tells nothing more during a period it waits through.
    waiting: AtomicBool,
    /// Set once the reader read the stream's end or an error: the stream holds nothing more.
    ended: AtomicBool,
    /// The periods in a row the watch found the stream backlogged. Only the watch writes it.
    periods: AtomicU32,
    /// Cancelled when the session resets the stream's socket to hold less.
    shed: CancellationToken,
}

// A stream is not backlogged in the period it starts in.
impl Default for Mark {
    fn default() -> Self {
        let no = || AtomicBool::new(false);
        let periods = AtomicU32::new(0);
        Self { waited: AtomicBool::new(true), waiting: no(), ended: no(), periods, shed: CancellationToken::new() }
    }
}

impl Mark {
    /// Whether the stream was backlogged during the period that ends now: its reader never had to wait for data. That
    /// is a stream whose destination stopped reading, since its reader does not read at all, and a stream whose upload
    /// the policy paces, since data always waits for its reader. A stream whose client is the slow side has its reader
    /// wait, and holds almost nothing. Starts the next period.
    fn backlogged(&self) -> bool {
        let waited = self.waited.swap(false, Ordering::Relaxed) || self.waiting.load(Ordering::Relaxed);
        let backlogged = !waited && !self.ended.load(Ordering::Relaxed);
        let periods = if backlogged { self.periods.load(Ordering::Relaxed) + 1 } else { 0 };
        self.periods.store(periods, Ordering::Relaxed);
        backlogged
    }
}

/// A reader of a client's upload that notes in its mark each time it waits for data, and once it read the end.
pub(crate) struct Watched<R> {
    recv: R,
    mark: Arc<Mark>,
}

impl<R> Watched<R> {
    /// Cancelled when the session resets the socket to hold less: its task then resets it.
    pub(crate) fn shed(&self) -> CancellationToken {
        self.mark.shed.clone()
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for Watched<R> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let (room, filled) = (buf.remaining(), buf.filled().len());
        let read = Pin::new(&mut self.recv).poll_read(cx, buf);
        self.mark.waiting.store(read.is_pending(), Ordering::Relaxed);
        match &read {
            Poll::Pending => self.mark.waited.store(true, Ordering::Relaxed),
            Poll::Ready(Ok(())) if room == 0 || buf.filled().len() > filled => {}
            Poll::Ready(_) => self.mark.ended.store(true, Ordering::Relaxed),
        }
        read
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
/// While the relay's sum is over its budget and the estimate over the budget divided by the sessions that hold
/// anything, it resets sockets until the estimate is at or under that share: the stream the carrier says holds the
/// most, or else the socket backlogged the longest. The shares add up to the budget, so a session at or under its
/// share is never the one reset. A session left over its share with only its control stream backlogged is ended.
///
/// It runs in a task of its own: the session's loop waits on its client to read the control stream before it reads
/// the next request, so a client that reads nothing there would hold the loop, and with it an estimate refreshed there.
pub(crate) async fn watch<T: Transport, S: Session>(session: Arc<SessionHandle<T, S>>) {
    let (metrics, budget) = (&*session.relay.metrics, session.relay.config.max_held_upload_bytes);
    let reset = match session.udp_carrier {
        UdpCarrier::UniStreamRequired => Counter::WsHeldUploadResets,
        _ => Counter::HeldUploadResets,
    };
    let mut holding = Holding { metrics, estimate: 0 };
    loop {
        if holding.estimate == 0 && !session.watched() {
            session.uploads.wake.notified().await;
            continue;
        }
        tokio::time::sleep(PERIOD).await;
        let (streams, control) = session.uploads.backlogged();
        let queued = (UDP_UPLOAD_QUEUED_BYTES_BUDGET - session.upload_budget.available_permits()) as u64;
        let estimate = |backlogged: usize| session.transport.held_upload(backlogged).saturating_add(queued);
        let mut backlogged = streams.len() + usize::from(control);
        holding.set(estimate(backlogged));
        if metrics.held_upload_bytes() <= budget {
            continue;
        }
        let share = budget / metrics.held_upload_sessions().max(1);
        // a socket's task counts its reset where it applies it, and its stream counts until then
        let mut streams = streams.iter().filter(|stream| !stream.shed.is_cancelled());
        let mut planned = holding.estimate;
        while planned > share {
            match session.transport.reset_largest_holder() {
                Some(true) => {
                    metrics.count(reset);
                    holding.set(estimate(backlogged));
                    planned = holding.estimate;
                }
                Some(false) => break,
                None => match streams.next() {
                    Some(stream) => {
                        stream.shed.cancel();
                        backlogged -= 1;
                        planned = estimate(backlogged);
                    }
                    None => break,
                },
            }
        }
        if planned > share && control {
            session.uploads.over.cancel();
        }
    }
}
