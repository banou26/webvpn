//! Download batching bounds and busy-rate detector shared by UDP sockets and IP tunnels, and how a policy's hook waits
//! behind a stream write.

use std::future::{poll_fn, Future};
use std::pin::pin;
use std::task::Poll;
use std::time::Duration;

use tokio::time::Instant;

/// The most packets a download reads at one wake before it writes them. What waits together goes to the stream
/// together at any rate, within the bound in bytes of its kind of download: only the pause is for a busy one.
pub(crate) const BATCH_PACKETS: usize = 64;

/// A download is busy while it reads a packet every `BUSY_GAP` or sooner on average, over the last [`BUSY_SPAN`] or
/// more: 4,000 packets a second.
const BUSY_GAP: Duration = Duration::from_micros(250);
const BUSY_SPAN: Duration = Duration::from_millis(1);
/// How long a busy download waits once it read the source empty, so that one wake, one stream write and the
/// connection's next packets carry what came meanwhile. tokio ends a sleep at a millisecond tick and parks a thread
/// for whole milliseconds, so the pause lasts about 1 ms under a steady stream, whose packets wake the thread, and
/// 1 or 2 ms on a thread nothing else wakes.
pub(crate) const BUSY_PAUSE: Duration = Duration::from_micros(500);
/// How long a download is not judged busy again once a pause brought it less than a busy rate, the first time and at
/// the most: the time doubles each time the next pause brings as little, and starts over once a pause brought a busy
/// rate. Such a download came fast only while the relay did not pause, as an exchange of one packet at a time does,
/// whose next packet is sent once the last one arrived: paused after every read it would be held at 4,000 packets a
/// second, and this way it pays one pause each time the doubt ends.
const DOUBT_LEAST: Duration = Duration::from_millis(4);
const DOUBT_MOST: Duration = Duration::from_millis(256);

/// Whether a download is busy, from the packets it read over the last [`BUSY_SPAN`] or more, counted anew each time
/// that much time passed.
pub(crate) struct Busy {
    since: Instant,
    read: u32,
    busy: bool,
    /// Not busy before this time, whatever it reads.
    doubted_until: Instant,
    /// The doubt the next pause that brings too little is answered with.
    doubt: Duration,
}

impl Busy {
    pub(crate) fn new(now: Instant) -> Self {
        Self { since: now, read: 0, busy: false, doubted_until: now, doubt: DOUBT_LEAST }
    }

    /// Counts `read` packets more at `now`, and says whether the download is busy.
    pub(crate) fn read(&mut self, read: usize, now: Instant) -> bool {
        self.read = self.read.saturating_add(read as u32);
        let counted = now.saturating_duration_since(self.since);
        if counted >= BUSY_SPAN {
            let fast = counted <= BUSY_GAP * self.read;
            if self.busy && fast {
                self.doubt = DOUBT_LEAST;
            } else if self.busy {
                // Counted from when the pause began, so that a silence after it, as between two bursts, uses the
                // doubt up: the next burst is judged anew.
                self.doubted_until = self.since + self.doubt;
                self.doubt = (self.doubt * 2).min(DOUBT_MOST);
            }
            self.busy = fast && now >= self.doubted_until;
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
/// not take them, the hook is dropped, answered or not.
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
    use tokio::time::timeout;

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

    /// Where a download's packets come from, on a clock in microseconds.
    trait Source {
        /// The packets that wait at `now`, which the download takes, at most `most` of them.
        fn take(&mut self, now: u64, most: usize) -> usize;
        /// When the next packet comes, with none waiting now.
        fn next(&self) -> Option<u64>;
    }

    /// Packets that come at their times whatever the download does.
    struct Open(std::collections::VecDeque<u64>);

    impl Source for Open {
        fn take(&mut self, now: u64, most: usize) -> usize {
            let waiting = self.0.iter().take_while(|at| **at <= now).count().min(most);
            self.0.drain(..waiting);
            waiting
        }

        fn next(&self) -> Option<u64> {
            self.0.front().copied()
        }
    }

    /// One packet at a time: the next one comes `round_trip` after the download took the last one, `left` times.
    struct Exchange {
        round_trip: u64,
        next: u64,
        left: usize,
    }

    impl Source for Exchange {
        fn take(&mut self, now: u64, _most: usize) -> usize {
            if self.left == 0 || self.next > now {
                return 0;
            }
            (self.next, self.left) = (now + self.round_trip, self.left - 1);
            1
        }

        fn next(&self) -> Option<u64> {
            (self.left > 0).then_some(self.next)
        }
    }

    /// Runs a download over `source` as the relay's loops do, with a pause of `pause` microseconds, and returns when
    /// each pause began and when the last packet was taken.
    fn pauses(mut source: impl Source, pause: u64) -> (Vec<u64>, u64) {
        let start = Instant::now();
        let mut busy = Busy::new(start);
        let (mut now, mut ended, mut paused) = (0, 0, Vec::new());
        loop {
            let mut taken = source.take(now, BATCH_PACKETS);
            if taken == 0 {
                let Some(next) = source.next() else { return (paused, ended) };
                now = next.max(now);
                taken = source.take(now, BATCH_PACKETS);
            }
            ended = now;
            if busy.read(taken, start + Duration::from_micros(now)) && taken < BATCH_PACKETS {
                paused.push(now);
                now += pause;
            }
        }
    }

    fn every(gap: u64, count: u64) -> Open {
        Open((1..=count).map(|index| index * gap).collect())
    }

    #[test]
    fn a_steady_stream_of_5000_to_100000_packets_a_second_pauses_after_every_read() {
        for (rate, pause) in [(5_000, 1000), (5_000, 2000), (20_000, 1000), (100_000, 1000), (100_000, 2000)] {
            let gap = 1_000_000 / rate;
            let (paused, ended) = pauses(every(gap, rate), pause);
            // busy from the first evaluation on, a millisecond in, and a pause after each read from then on
            let expected = (ended - 1000) / pause;
            assert!(paused[0] <= 1000 + gap, "{rate}/s: the first pause at {} us", paused[0]);
            assert!(paused.len() as u64 >= expected, "{rate}/s: {} pauses of {pause} us in a second", paused.len());
            assert!(paused.windows(2).all(|pair| pair[1] - pair[0] == pause), "{rate}/s: a read that did not pause");
        }
    }

    #[test]
    fn a_stream_in_bursts_pauses_in_every_burst() {
        // 30 bursts a second, each of 20 packets over 3 ms, as the frames of a video are
        let bursts = 30;
        let packets = (0..bursts).flat_map(|burst| (0..20).map(move |index| burst * 33_000 + index * 150));
        let (paused, _) = pauses(Open(packets.collect()), 1000);
        for burst in 0..bursts {
            let within = paused.iter().filter(|at| (burst * 33_000..burst * 33_000 + 4000).contains(at)).count();
            assert!(within >= 2, "burst {burst} had {within} pauses: {paused:?}");
        }
    }

    #[test]
    fn an_exchange_of_one_packet_at_a_time_pays_a_pause_only_when_its_doubt_ends() {
        // 10,000 exchanges a second while the relay does not pause, for a second of them
        for pause in [1000, 2000] {
            let (paused, ended) = pauses(Exchange { round_trip: 100, next: 0, left: 10_000 }, pause);
            // 4, 8, 16, 32, 64, 128 and 256 ms of doubt are 508 ms, and each later pause comes 256 ms after the last
            assert!((8..=10).contains(&paused.len()), "{} pauses, the first at {:?}", paused.len(), paused.first());
            let gaps: Vec<u64> = paused.windows(2).map(|pair| (pair[1] - pair[0]) / 1000).collect();
            assert!(gaps.windows(2).all(|pair| pair[1] >= pair[0]), "the doubt shrank: {gaps:?}");
            assert!(gaps.iter().all(|gap| *gap <= 256 + 4), "a doubt past its ceiling: {gaps:?}");
            assert!(ended <= 1_000_000 + 10 * pause, "the exchanges took {ended} us");
        }
    }

    #[test]
    fn a_doubt_doubles_until_a_pause_brings_a_busy_rate_and_then_starts_over() {
        let start = Instant::now();
        let at = |us: u64| start + Duration::from_micros(us);
        let mut busy = Busy::new(start);
        assert!(busy.read(5, at(1000)));
        assert!(!busy.read(1, at(2000)), "the pause brought one packet");
        assert!(!busy.read(5, at(3000)) && !busy.read(5, at(4000)), "doubted for 4 ms from when the pause began");
        assert!(busy.read(5, at(5000)), "busy once the doubt ended");
        assert!(!busy.read(1, at(6000)), "the pause brought one packet again");
        assert!(!busy.read(40, at(12_000)), "doubted for 8 ms the second time");
        assert!(busy.read(5, at(13_000)));
        assert!(busy.read(5, at(14_000)), "the pause brought a busy rate");
        assert!(!busy.read(1, at(15_000)));
        assert!(!busy.read(5, at(16_000)) && !busy.read(5, at(17_000)));
        assert!(busy.read(5, at(18_000)), "doubted for 4 ms again");

        // The doubt has a ceiling: a pause every 256 ms at the least, for a download that reads fast between them.
        let mut busy = Busy::new(start);
        let (mut now, mut paused) = (0, Vec::new());
        while now < 3_000_000 {
            now += 1000;
            if busy.read(5, at(now)) {
                paused.push(now);
                now += 1000;
                assert!(!busy.read(1, at(now)));
            }
        }
        let last = paused.windows(2).map(|pair| pair[1] - pair[0]).next_back().unwrap();
        assert!((256_000..=258_000).contains(&last), "the last two pauses were {last} us apart");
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
        // within a limit: a `pace` that went on after the failed write would wait for a permit nobody adds
        assert!(!timeout(Duration::from_secs(5), failed).await.expect("the failed write ends the wait").unwrap());
        assert!(turn.try_lock().is_ok(), "a hook dropped without its answer gives its turn back");
        assert_eq!(answered.load(Ordering::Relaxed), 1, "the hook of the failed write answered");
    }
}
