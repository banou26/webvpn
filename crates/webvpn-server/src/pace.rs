//! What a client asked to be sent at most.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::sync::{watch, Mutex};
use tokio::time::{sleep_until, Instant};

/// How much of its speed a pace that nothing used for a while makes up for at once.
const KEPT: Duration = Duration::from_millis(100);
/// A small answer waits for one turn of each transfer beside it.
const TURNS_PER_SEC: usize = 768;
const MIN_TURN: usize = 1500;
const MAX_TURN: usize = 16 * 1024;

/// What is left of the last turn a socket waited for, in the line of its group and in the session's.
pub(crate) type Turns = [AtomicUsize; 2];

/// The most a client is sent a second, first come, first served: over everything its session holds, which is group 0,
/// or over the sockets of the group it named in a `Pace`.
pub(crate) struct Pace {
    pub group: u32,
    budget: watch::Sender<Budget>,
    /// Held by the first in line, which alone waits for the time and hears of a new number. One that gives up leaves
    /// nothing behind, since nothing is paid for before it goes.
    line: Mutex<watch::Receiver<Budget>>,
}

struct Budget {
    /// 0 is no limit.
    bytes_per_second: u32,
    /// The bytes that may go at `at`, under 0 until the last that went are paid for.
    left: f64,
    at: Instant,
}

impl Budget {
    fn left_at(&self, now: Instant) -> f64 {
        let rate = f64::from(self.bytes_per_second);
        (self.left + rate * (now - self.at).as_secs_f64()).min(rate * KEPT.as_secs_f64())
    }

    fn settle(&mut self) {
        let now = Instant::now();
        (self.left, self.at) = (self.left_at(now), now);
    }

    /// What is left of a socket's turn, a whole one for 0.
    fn turn(&self, left: &AtomicUsize) -> usize {
        let whole = (self.bytes_per_second as usize / TURNS_PER_SEC).clamp(MIN_TURN, MAX_TURN);
        match left.load(Ordering::Relaxed) {
            0 => whole,
            left => left.min(whole),
        }
    }

    /// When the first in line may go, `None` for now.
    fn due(&self) -> Option<Instant> {
        (self.bytes_per_second != 0 && self.left < 0.0)
            .then(|| self.at + Duration::from_secs_f64(-self.left / f64::from(self.bytes_per_second)))
    }
}

impl Pace {
    /// With no limit yet.
    pub fn new(group: u32) -> Self {
        let (budget, first) = watch::channel(Budget { bytes_per_second: 0, left: 0.0, at: Instant::now() });
        Self { group, budget, line: Mutex::new(first) }
    }

    /// 0 is no limit. It counts for what waits in line too, which keeps its place.
    pub fn set(&self, bytes_per_second: u32) {
        self.budget.send_modify(|budget| {
            budget.settle();
            budget.bytes_per_second = bytes_per_second;
            if bytes_per_second == 0 {
                budget.left = 0.0;
            }
        });
    }

    /// The most that goes at once for a socket with `turn` left, `usize::MAX` with no limit: its turn, or all that
    /// nobody used. With turns alone a socket would get less than its part of a line behind this one, such as that of
    /// the relay's own policy, where every call may have the same part however short it is.
    pub fn room(&self, turn: &AtomicUsize) -> usize {
        let budget = self.budget.borrow();
        match budget.bytes_per_second {
            0 => usize::MAX,
            // what a late timer left is for all those in line
            _ if self.line.try_lock().is_err() => budget.turn(turn),
            _ => budget.turn(turn).max(budget.left_at(Instant::now()) as usize),
        }
    }

    /// Waits for a turn unless some of the last one is left in `turn`, 0 at first, and says how many of `bytes` go on
    /// it. A turn is good for more than one small datagram, or each would wait for one of its own.
    pub async fn take(&self, bytes: usize, turn: &AtomicUsize) -> usize {
        // before the wait, or the first in line would take what is for all of them
        let (room, mut line) = (self.room(turn), None);
        if turn.load(Ordering::Relaxed) == 0 {
            let first = line.insert(self.line.lock().await);
            loop {
                let Some(due) = first.borrow_and_update().due() else { break };
                tokio::select! {
                    () = sleep_until(due) => break,
                    _ = first.changed() => {}
                }
            }
        }
        let mut went = bytes;
        // before the next in line looks, and it needs no word of it
        self.budget.send_if_modified(|budget| {
            budget.settle();
            if budget.bytes_per_second != 0 {
                let left = budget.turn(turn);
                went = bytes.min(left.max(room.min(budget.left as usize)));
                turn.store(left.saturating_sub(went), Ordering::Relaxed);
                budget.left -= went as f64;
            }
            false
        });
        went
    }
}

#[cfg(test)]
mod tests {
    use std::future::Future;
    use std::sync::Arc;
    use std::task::{Context, Wake, Waker};

    use tokio::task::JoinSet;

    use super::*;

    /// Puts `transfers` of 1,000 bytes each in line, one after the other.
    async fn line_up(pace: &Arc<Pace>, transfers: usize) -> JoinSet<usize> {
        let mut line = JoinSet::new();
        for _ in 0..transfers {
            let pace = pace.clone();
            line.spawn(async move { pace.take(1000, &AtomicUsize::new(0)).await });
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
        for gone in 0..100 {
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
        let line = line_up(&pace, 101).await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        pace.set(100_000);
        line.join_all().await;
        assert_eq!(started.elapsed().as_millis(), 2000);
        pace.take(1000, &AtomicUsize::new(0)).await;
        assert_eq!(started.elapsed().as_millis(), 2010);

        pace.set(1);
        let line = line_up(&pace, 100).await;
        pace.set(0);
        line.join_all().await;
        pace.set(100_000);
        pace.take(1000, &AtomicUsize::new(0)).await;
        assert_eq!(started.elapsed().as_millis(), 2010, "what went without a limit is not paid for later");
    }

    #[tokio::test(start_paused = true)]
    async fn a_lower_number_makes_the_turns_shorter_that_wait_or_are_not_used_up() {
        let pace = Arc::new(Pace::new(1));
        pace.set(50_000_000);
        let begun = AtomicUsize::new(0);
        assert_eq!(pace.take(1, &begun).await, 1);
        let waits = tokio::spawn({
            let pace = pace.clone();
            async move { pace.take(64 * 1024, &AtomicUsize::new(0)).await }
        });
        tokio::task::yield_now().await;
        pace.set(100_000);
        assert_eq!(waits.await.unwrap(), MIN_TURN);
        assert_eq!(pace.take(64 * 1024, &begun).await, MIN_TURN);
    }

    #[tokio::test(start_paused = true)]
    async fn what_a_late_timer_left_is_for_all_in_line() {
        let pace = Arc::new(Pace::new(1));
        pace.set(1_000_000);
        let mut line = JoinSet::new();
        for _ in 0..10 {
            let pace = pace.clone();
            line.spawn(async move { pace.take(64 * 1024, &AtomicUsize::new(0)).await });
        }
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_millis(50)).await;
        assert_eq!(pace.take(64 * 1024, &AtomicUsize::new(100)).await, 100, "one with that much left of its turn");
        assert_eq!(line.join_all().await, [MIN_TURN; 10]);
    }

    #[tokio::test(start_paused = true)]
    async fn those_that_give_up_in_line_leave_nothing_in_it() {
        let pace = Arc::new(Pace::new(1));
        pace.set(100_000);
        let started = Instant::now();
        let mut line = line_up(&pace, 100).await;
        tokio::time::sleep(Duration::from_millis(5)).await;
        line.shutdown().await;
        pace.take(1000, &AtomicUsize::new(0)).await;
        assert_eq!(started.elapsed().as_millis(), 10, "after the one that went");
    }

    #[tokio::test(start_paused = true)]
    async fn a_pace_at_rest_makes_up_for_a_tenth_of_a_second() {
        let pace = Pace::new(1);
        pace.set(100_000);
        tokio::time::advance(Duration::from_secs(60)).await;
        let (started, turn) = (Instant::now(), AtomicUsize::new(0));
        let mut went = pace.take(50_000, &turn).await;
        assert_eq!(went, 10_000, "in one turn");
        while went < 50_000 {
            went += pace.take(50_000 - went, &turn).await;
        }
        // the last turn begins once all before it but the first is paid for
        assert_eq!(started.elapsed().as_millis(), 390);
        pace.set(0);
        assert_eq!(pace.take(1 << 30, &turn).await, 1 << 30);
        assert_eq!(started.elapsed().as_millis(), 390);
    }

    struct Woken(AtomicUsize);

    impl Wake for Woken {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// A client may tell numbers as fast as it likes, and a session may hold thousands of sockets.
    #[tokio::test(start_paused = true)]
    async fn a_new_number_wakes_only_the_first_in_line() {
        let pace = Pace::new(1);
        pace.set(1);
        pace.take(1000, &AtomicUsize::new(0)).await;
        let (woken, turns) = (Arc::new(Woken(AtomicUsize::new(0))), [const { AtomicUsize::new(0) }; 10]);
        let waker = Waker::from(woken.clone());
        let mut line: Vec<_> = turns.iter().map(|turn| Box::pin(pace.take(1000, turn))).collect();
        for waits in &mut line {
            assert!(waits.as_mut().poll(&mut Context::from_waker(&waker)).is_pending());
        }
        pace.set(2);
        assert_eq!(woken.0.load(Ordering::Relaxed), 1);
    }
}
