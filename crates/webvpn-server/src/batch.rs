//! Download batching bounds and busy-rate detector shared by UDP sockets and IP tunnels.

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

#[cfg(test)]
mod tests {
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
}
