//! What a client asked to be sent at most.

use std::time::Duration;

use tokio::sync::watch;
use tokio::time::{sleep_until, Instant};

/// How much of its speed a pace that nothing used for a while makes up for at once.
const KEPT: Duration = Duration::from_millis(100);
/// A small answer waits for one piece of each transfer beside it.
const PIECES_PER_SEC: usize = 768;
const MIN_PIECE: usize = 1500;
const MAX_PIECE: usize = 16 * 1024;

/// The most a client is sent a second, first come, first served: over everything its session holds, which is group 0,
/// or over the sockets of the group it named in a `Pace`.
pub(crate) struct Pace {
    pub group: u32,
    line: watch::Sender<Line>,
}

/// What stands in line for a pace, in bytes: kept as the times they may go at, those that wait would not hear of a new
/// number.
struct Line {
    /// 0 is no limit.
    bytes_per_second: u32,
    /// The bytes that came into the line so far, and how many of them may have gone by `at`.
    came: f64,
    gone: f64,
    at: Instant,
}

impl Line {
    fn settle(&mut self) {
        let (now, rate) = (Instant::now(), f64::from(self.bytes_per_second));
        let gone = self.gone + rate * (now - self.at).as_secs_f64();
        (self.gone, self.at) = (gone.min(self.came + rate * KEPT.as_secs_f64()), now);
    }

    /// When the byte at `place` may go, `None` for now.
    fn due(&self, place: f64) -> Option<Instant> {
        let ahead = place - self.gone;
        (self.bytes_per_second != 0 && ahead > 0.0)
            .then(|| self.at + Duration::from_secs_f64(ahead / f64::from(self.bytes_per_second)))
    }
}

impl Pace {
    /// With no limit yet.
    pub fn new(group: u32) -> Self {
        let line = Line { bytes_per_second: 0, came: 0.0, gone: 0.0, at: Instant::now() };
        Self { group, line: watch::Sender::new(line) }
    }

    /// 0 is no limit. It counts for what waits in line too, which keeps its place.
    pub fn set(&self, bytes_per_second: u32) {
        self.line.send_modify(|line| {
            line.settle();
            if line.bytes_per_second == 0 {
                // all that waited as the limit was lifted went
                line.gone = line.came;
            }
            line.bytes_per_second = bytes_per_second;
        });
    }

    /// The most a transfer takes at once.
    pub fn piece(&self) -> usize {
        match self.line.borrow().bytes_per_second {
            0 => usize::MAX,
            rate => (rate as usize / PIECES_PER_SEC).clamp(MIN_PIECE, MAX_PIECE),
        }
    }

    /// Counts `bytes` that go to the client. The answer waits until they may, or not at all for what goes on a turn
    /// that was waited for.
    pub async fn take(&self, bytes: usize, waits: bool) {
        let mut place = 0.0;
        // nobody in line has to hear of one more behind them
        self.line.send_if_modified(|line| {
            line.settle();
            if line.bytes_per_second != 0 {
                line.came += bytes as f64;
            }
            place = line.came;
            false
        });
        if !waits {
            return;
        }
        let mut line = self.line.subscribe();
        loop {
            let Some(due) = line.borrow_and_update().due(place) else { return };
            tokio::select! {
                () = sleep_until(due) => return,
                _ = line.changed() => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use tokio::task::JoinSet;

    use super::*;

    /// Puts `transfers` of 1,000 bytes each in line, one after the other.
    async fn line_up(pace: &Arc<Pace>, transfers: usize) -> JoinSet<()> {
        let mut line = JoinSet::new();
        for _ in 0..transfers {
            let pace = pace.clone();
            line.spawn(async move { pace.take(1000, true).await });
            tokio::task::yield_now().await;
        }
        line
    }

    #[tokio::test(start_paused = true)]
    async fn a_number_told_again_lets_nothing_in_line_through_early() {
        let pace = Arc::new(Pace::new(1));
        pace.set(100_000);
        let started = Instant::now();
        let mut line = line_up(&pace, 100).await;
        for gone in 1..=100 {
            pace.set(100_000);
            line.join_next().await.unwrap().unwrap();
            assert_eq!(started.elapsed().as_millis(), gone * 10);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_new_number_counts_for_what_waits_and_what_comes_after_it() {
        let pace = Arc::new(Pace::new(1));
        pace.set(1);
        let started = Instant::now();
        // a day of waiting at the first number
        let line = line_up(&pace, 100).await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        pace.set(100_000);
        line.join_all().await;
        assert_eq!(started.elapsed().as_millis(), 2000);
        pace.take(1000, true).await;
        assert_eq!(started.elapsed().as_millis(), 2010);

        pace.set(1);
        let line = line_up(&pace, 100).await;
        pace.set(0);
        line.join_all().await;
        pace.set(100_000);
        pace.take(1000, true).await;
        assert_eq!(started.elapsed().as_millis(), 2020, "what went without a limit is not paid for later");
    }

    #[tokio::test(start_paused = true)]
    async fn a_pace_at_rest_makes_up_for_a_tenth_of_a_second() {
        let pace = Pace::new(1);
        pace.set(100_000);
        tokio::time::advance(Duration::from_secs(60)).await;
        let started = Instant::now();
        pace.take(50_000, true).await;
        assert_eq!(started.elapsed().as_millis(), 400);
        pace.set(0);
        pace.take(1 << 30, true).await;
        assert_eq!(started.elapsed().as_millis(), 400);
    }
}
