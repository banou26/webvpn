//! Download batching bounds and busy-rate detector shared by UDP sockets and IP tunnels, and how a policy's hook waits
//! behind a stream write.

use std::future::{poll_fn, Future};
use std::pin::pin;
use std::task::Poll;
use std::time::Duration;

use tokio::time::Instant;

/// The most packets a busy download reads at one wake before it writes them, and the most framed bytes it writes to
/// the stream at once: a frame that would pass `BATCH_BYTES` goes in the next write, and a frame larger than that
/// alone.
pub(crate) const BATCH_PACKETS: usize = 64;
pub(crate) const BATCH_BYTES: usize = 64 * 1024;

/// A download is busy while it reads a packet every `BUSY_GAP` or sooner on average, over the last [`BUSY_SPAN`] or
/// more: 4,000 packets a second.
const BUSY_GAP: Duration = Duration::from_micros(250);
const BUSY_SPAN: Duration = Duration::from_millis(1);
/// How long a busy download waits once it read the source empty, so that one wake, one stream write and the
/// connection's next packets carry what came meanwhile. tokio's timer ends a sleep at a millisecond tick, so this
/// lasts 0.5 to 1.5 ms, 1 ms on average.
pub(crate) const BUSY_PAUSE: Duration = Duration::from_micros(500);

/// Whether a download is busy, from the packets it read over the last [`BUSY_SPAN`] or more, counted anew each time
/// that much time passed.
pub(crate) struct Busy {
    since: Instant,
    read: u32,
    busy: bool,
}

impl Busy {
    pub(crate) fn new(now: Instant) -> Self {
        Self { since: now, read: 0, busy: false }
    }

    /// Counts `read` packets more at `now`, and says whether the download is busy.
    pub(crate) fn read(&mut self, read: usize, now: Instant) -> bool {
        self.read = self.read.saturating_add(read as u32);
        let counted = now.saturating_duration_since(self.since);
        if counted >= BUSY_SPAN {
            self.busy = counted <= BUSY_GAP * self.read;
            (self.since, self.read) = (now, 0);
        }
        self.busy
    }
}

/// Waits for `hook`, a policy's answer for a packet that is about to join the frames a download holds. A hook that
/// answers at its first poll leaves those frames where they are. One that waits has them written by `flush` first, so
/// that pacing holds no packet back longer than it did one packet at a time, and it is polled on while that write
/// waits on the client: what a hook holds for its turn, such as a lock on a budget that sessions share, is free as
/// soon as it answers, whatever that client reads.
///
/// `flush` resolves to whether the stream took the frames. Returns whether the packet may go on: when the stream did
/// not take them, the hook is dropped without its answer.
pub(crate) async fn pace(hook: impl Future<Output = ()>, flush: impl Future<Output = bool>) -> bool {
    let (mut hook, mut flush) = (pin!(hook), pin!(flush));
    let (mut waits, mut flushing, mut flushed) = (true, false, false);
    poll_fn(|cx| {
        // never polled again once it answered
        if waits {
            waits = hook.as_mut().poll(cx).is_pending();
        }
        // a write that began runs to its end, also once the hook answered
        flushing |= waits;
        if flushing && !flushed {
            match flush.as_mut().poll(cx) {
                Poll::Ready(true) => flushed = true,
                Poll::Ready(false) => return Poll::Ready(false),
                Poll::Pending => return Poll::Pending,
            }
        }
        match waits {
            true => Poll::Pending,
            false => Poll::Ready(true),
        }
    })
    .await
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    use tokio::sync::{Notify, Semaphore};

    use super::*;

    #[test]
    fn busy_only_while_reading_4000_packets_a_second_or_more() {
        let start = Instant::now();
        let at = |us: u64| start + Duration::from_micros(us);

        let mut busy = Busy::new(start);
        for ms in 1..=10 {
            assert!(!busy.read(1, at(ms * 1000)), "1,000/s at {ms} ms");
        }

        let mut busy = Busy::new(start);
        for step in 1..=20 {
            assert!(!busy.read(1, at(step * 333)), "3,000/s at step {step}");
        }

        let mut busy = Busy::new(start);
        for step in 1..=4 {
            assert!(!busy.read(1, at(step * 200)));
        }
        assert!(busy.read(1, at(1000)), "5,000/s becomes busy after 1 ms");
        assert!(busy.read(20, at(2000)), "20 after a 1 ms pause stays busy");
        assert!(!busy.read(1, at(1_002_000)), "quiet second clears busy");

        let mut busy = Busy::new(start);
        assert!(busy.read(4, at(1000)), "4,000/s at 1 ms is busy");
        let mut busy = Busy::new(start);
        assert!(!busy.read(4, at(1001)), "just under 4,000/s is not busy");

        // A short burst after quiet time does not flip the threshold to busy.
        let mut busy = Busy::new(start);
        assert!(!busy.read(10, at(20_000)));
        assert!(!busy.read(1, at(20_100)));
    }

    /// A hook that takes a turn, waits under it for a permit, and gives the turn back when it answers or is dropped.
    async fn hook(turn: &tokio::sync::Mutex<()>, permits: &Semaphore, answered: &AtomicUsize) {
        let _turn = turn.lock().await;
        permits.acquire().await.unwrap().forget();
        answered.fetch_add(1, Ordering::Relaxed);
    }

    #[tokio::test]
    async fn a_hook_that_answers_at_once_leaves_the_frames_unwritten() {
        let (turn, permits, answered) = (tokio::sync::Mutex::new(()), Semaphore::new(1), AtomicUsize::new(0));
        let flushes = AtomicUsize::new(0);
        let flush = async {
            flushes.fetch_add(1, Ordering::Relaxed);
            true
        };
        assert!(pace(hook(&turn, &permits, &answered), flush).await);
        assert_eq!((answered.load(Ordering::Relaxed), flushes.load(Ordering::Relaxed)), (1, 0));
    }

    #[tokio::test]
    async fn a_hook_that_waits_is_polled_on_while_the_write_before_it_waits() {
        let turn = Arc::new(tokio::sync::Mutex::new(()));
        let (permits, answered) = (Arc::new(Semaphore::new(0)), Arc::new(AtomicUsize::new(0)));
        let stream = Arc::new(Notify::new());
        let paced = {
            let (turn, permits, answered, stream) = (turn.clone(), permits.clone(), answered.clone(), stream.clone());
            tokio::spawn(async move {
                let flush = async {
                    stream.notified().await;
                    true
                };
                pace(hook(&turn, &permits, &answered), flush).await
            })
        };
        tokio::task::yield_now().await;
        assert!(turn.try_lock().is_err(), "the hook holds its turn while it waits");

        // The hook answers while the stream takes nothing: its turn is free, and the packet still waits for the write.
        permits.add_permits(1);
        tokio::task::yield_now().await;
        assert_eq!(answered.load(Ordering::Relaxed), 1);
        assert!(turn.try_lock().is_ok(), "the hook kept its turn while the write waited");
        assert!(!paced.is_finished());

        stream.notify_one();
        assert!(paced.await.unwrap());
        assert_eq!(answered.load(Ordering::Relaxed), 1, "the hook was polled after it answered");
    }

    #[tokio::test]
    async fn a_hook_is_waited_for_once_the_write_before_it_ended_and_dropped_when_that_write_fails() {
        let turn = Arc::new(tokio::sync::Mutex::new(()));
        let (permits, answered) = (Arc::new(Semaphore::new(0)), Arc::new(AtomicUsize::new(0)));
        let paced = {
            let (turn, permits, answered) = (turn.clone(), permits.clone(), answered.clone());
            tokio::spawn(async move { pace(hook(&turn, &permits, &answered), async { true }).await })
        };
        tokio::task::yield_now().await;
        assert!(!paced.is_finished(), "the packet went on before its hook answered");
        permits.add_permits(1);
        assert!(paced.await.unwrap());

        let stream = Arc::new(Notify::new());
        let failed = {
            let (turn, permits, answered, stream) = (turn.clone(), permits.clone(), answered.clone(), stream.clone());
            tokio::spawn(async move {
                let flush = async {
                    stream.notified().await;
                    false
                };
                pace(hook(&turn, &permits, &answered), flush).await
            })
        };
        tokio::task::yield_now().await;
        assert!(turn.try_lock().is_err());
        stream.notify_one();
        assert!(!failed.await.unwrap());
        assert!(turn.try_lock().is_ok(), "a hook dropped without its answer gives its turn back");
        assert_eq!(answered.load(Ordering::Relaxed), 1, "the hook of the failed write answered");
    }
}
