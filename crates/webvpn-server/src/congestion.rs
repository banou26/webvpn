//! The congestion controller of a WebTransport session: how many bytes may be on their way to its client at once.
//! The numbers in the comments are of simulated lines (2026-12-23).

use std::any::Any;
use std::sync::Arc;
use std::time::{Duration, Instant};

use quinn_proto::congestion::{Controller, ControllerFactory};
use quinn_proto::RttEstimator;

/// What may be under way before anything is known of the path, as with quinn's BBR. With half of it, 100 KB or 1 MB
/// over 100 ms takes a fifth longer.
const FIRST_WINDOW: f64 = 200.0 * 1200.0;

/// How much more than the path holds is under way, in parts of that, and how much longer than usual a packet took that
/// waited in a queue. With 0.15, downloads are 7% slower beside an upload, and up to a third beside other downloads.
const MARGIN: f64 = 0.25;

/// Packets on top of that, so that a slow path has some to acknowledge when others were lost.
const MORE: f64 = 3.0;

/// The round trips the highest rate is taken from. With 5, downloads are 5% slower beside an upload, which keeps
/// acknowledgements waiting.
const MEMORY: usize = 10;

/// The part of a round trip's bytes that is lost only when the path's queue is full, and the packets it takes besides:
/// one lost of the few that a small answer has says nothing. With 0.05, a path that loses 10% whatever is sent falls to
/// a quarter of its rate.
const FULL: f64 = 0.1;
const FEW: f64 = 2.0;

/// How often two round trips go with less than the path holds, and with what part of it. With 10 s, downloads are a
/// fifth slower beside an upload.
const EVERY: Duration = Duration::from_secs(3);
const LESS: f64 = 0.95;

/// Makes a [`Measured`] for each connection.
pub(crate) struct MeasuredConfig;

impl ControllerFactory for MeasuredConfig {
    fn build(self: Arc<Self>, now: Instant, mtu: u16) -> Box<dyn Controller> {
        Box::new(Measured::new(now, mtu))
    }
}

/// A window of what the path was measured to hold, and a quarter.
///
/// What it holds is the highest rate of the last ten round trips, for as long as a packet takes when none of ours
/// waits in its queue. The quarter finds out when the path has more to give, and waits in the queue when it has not.
/// After the start and every 3 s, two round trips go with less: the first empties the queue, and the second shows how
/// long a packet takes without it. Two more follow for as long as that gets shorter. Sessions that share a path see its
/// queue empty at the same time, so from then on they do this together.
///
/// At first, and again when a round trip delivers clearly more than any before, the window grows with each packet that
/// did not wait, to three times what it was in a round trip.
///
/// quinn's BBR takes the bytes between two acknowledgements for the path's rate, however close together a browser sent
/// them. Its window went to many times what the path holds, and the path dropped the rest: over 20 Mbit/s and 100 ms it
/// sent 2.5 bytes for each one that arrived.
#[derive(Clone)]
pub(crate) struct Measured {
    mtu: f64,
    window: f64,
    starting: bool,
    round: Round,
    /// Bytes a second in the last round trips that showed what the path carries, the newest first.
    rates: [f64; MEMORY],
    /// The seconds a packet takes when none of ours waits, the mean of a round trip, and when that was last seen.
    trip: f64,
    seen: Instant,
    /// How many of the two round trips with less are left.
    quiet: u8,
    /// The round trips in a row with something to send all the time, up to two. What one of them delivers was sent in
    /// the one before, so the second is the first that shows what the path carries.
    busy: u8,
}

/// From one moment until a packet sent after it is acknowledged.
#[derive(Clone)]
struct Round {
    began: Instant,
    /// The window then.
    window: f64,
    delivered: f64,
    lost: f64,
    /// Each delivered byte times the seconds it was under way.
    waited: f64,
    over: bool,
}

impl Round {
    fn new(began: Instant, window: f64) -> Self {
        Self { began, window, delivered: 0.0, lost: 0.0, waited: 0.0, over: false }
    }
}

impl Measured {
    fn new(now: Instant, mtu: u16) -> Self {
        Self {
            mtu: mtu.into(),
            window: FIRST_WINDOW,
            starting: true,
            round: Round::new(now, FIRST_WINDOW),
            rates: [0.0; MEMORY],
            trip: f64::INFINITY,
            seen: now,
            quiet: 0,
            busy: 0,
        }
    }

    /// The highest rate of the last round trips.
    fn most(&self) -> f64 {
        self.rates.iter().copied().fold(0.0, f64::max)
    }

    /// One packet of `bytes`, sent at `sent`, was acknowledged. `limited` says that there was less to send than the
    /// window allowed.
    fn acknowledged(&mut self, now: Instant, sent: Instant, bytes: f64, limited: bool) {
        let took = (now - sent).as_secs_f64();
        self.round.over |= sent >= self.round.began;
        self.round.delivered += bytes;
        self.round.waited += bytes * took;
        // The first round trip counts in any case: quinn works out how much to send in one go when the window changes,
        // and until then sends as over a round trip of 333 ms.
        if self.starting && (!limited || self.rates[0] == 0.0) {
            self.window = match took > self.trip * (1.0 + MARGIN) {
                false => self.window + 2.0 * bytes,
                // half, so that the path stays busy while its queue empties
                true => (self.window - bytes / 2.0).max(MORE * self.mtu),
            };
        }
    }

    /// The end of a batch of them, with `in_flight` bytes still under way.
    fn batch_ended(&mut self, now: Instant, in_flight: f64, limited: bool) {
        if limited {
            self.busy = 0;
        }
        if self.starting && !limited {
            // or it would grow for as long as something else holds the relay back, such as the client's credit
            self.window = self.window.min(FIRST_WINDOW.max(2.0 * (in_flight + self.round.delivered)));
        }
        if self.round.over {
            self.end_round(now);
            self.busy = if limited { 0 } else { 2.min(self.busy + 1) };
        }
    }

    fn end_round(&mut self, now: Instant) {
        let Round { began, window, delivered, lost, waited, .. } = self.round;
        let limited = self.busy < 2;
        // a clock may read the same twice, and then the rate would have no end
        let rate = delivered / (now - began).as_secs_f64().max(1e-6);
        let before = self.most();
        if !limited || rate > before {
            self.rates.rotate_right(1);
            self.rates[0] = rate;
        }
        // the mean and not the least: with jitter or late acknowledgements the path holds more than its quickest packet
        let trip = waited / delivered;
        let shorter = trip < self.trip * (1.0 + LESS) / 2.0;
        if self.quiet == 1 || trip <= self.trip {
            (self.trip, self.seen) = (trip, now);
        }
        let full = lost > FULL * (lost + delivered) + FEW * self.mtu;
        let starts = match self.starting {
            true => limited || self.window > window,
            false => !limited && rate > before * (1.0 + MARGIN / 2.0),
        };
        self.quiet = match self.quiet {
            0 if self.starting && (full || !starts) || now - self.seen > EVERY => 2,
            1 if shorter => 2,
            left => left.saturating_sub(1),
        };
        self.starting = starts && !full;
        if !self.starting {
            let margin = if full { 0.0 } else { MARGIN };
            self.window = match self.quiet {
                0 => self.most() * self.trip * (1.0 + margin) + MORE * self.mtu,
                // the newest rate, since the highest can be from before the path got slower
                _ => (self.rates[0] * self.trip * LESS).max(MORE * self.mtu),
            };
        }
        self.round = Round::new(now, self.window);
    }
}

impl Controller for Measured {
    fn on_ack(&mut self, now: Instant, sent: Instant, bytes: u64, app_limited: bool, _rtt: &RttEstimator) {
        self.acknowledged(now, sent, bytes as f64, app_limited);
    }

    fn on_end_acks(&mut self, now: Instant, in_flight: u64, app_limited: bool, _largest_acked: Option<u64>) {
        self.batch_ended(now, in_flight as f64, app_limited);
    }

    fn on_congestion_event(&mut self, _now: Instant, _sent: Instant, _persistent: bool, lost: u64) {
        self.round.lost += lost as f64;
    }

    fn on_mtu_update(&mut self, mtu: u16) {
        self.mtu = mtu.into();
    }

    fn window(&self) -> u64 {
        self.window as u64
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }

    fn initial_window(&self) -> u64 {
        FIRST_WINDOW as u64
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::collections::VecDeque;

    const PACKET: f64 = 1200.0;
    const FAST: Path = Path { mbit: 100.0, trip: 0.03, queue: 0.1, others: 0.0, loses: 0, late: 0.0 };

    #[derive(Clone, Copy)]
    struct Path {
        mbit: f64,
        /// The seconds there and back, and those its queue holds.
        trip: f64,
        queue: f64,
        /// The seconds of its queue that the packets of others keep filled.
        others: f64,
        /// Of so many packets it loses one whatever is sent, or none for 0.
        loses: usize,
        /// The seconds by which some packets come later than others, as over a radio link.
        late: f64,
    }

    /// Downloads without end over one path after another, in virtual time.
    struct Sender {
        controller: Measured,
        base: Instant,
        now: f64,
        /// When the next packet may go, since quinn spreads a window over four fifths of a round trip, and that one.
        next: f64,
        trip: f64,
        /// When the path has sent what it holds.
        idle: f64,
        /// When each packet under way was sent, when word of it comes back, and whether it was dropped.
        flight: VecDeque<(f64, f64, bool)>,
        packets: usize,
    }

    /// What a time on a path came to.
    #[derive(Debug)]
    struct Came {
        /// What arrived, in parts of what the path carries.
        rate: f64,
        /// What was sent for each byte that arrived.
        sent: f64,
        /// The mean of the seconds a packet waited in the queue.
        waited: f64,
    }

    impl Sender {
        fn new() -> Self {
            let base = Instant::now();
            let controller = Measured::new(base, PACKET as u16);
            Self { controller, base, now: 0.0, next: 0.0, trip: 0.0, idle: 0.0, flight: VecDeque::new(), packets: 0 }
        }

        fn at(&self, seconds: f64) -> Instant {
            self.base + Duration::from_secs_f64(seconds)
        }

        fn run(&mut self, path: Path, seconds: f64) -> Came {
            let took = PACKET * 8.0 / (path.mbit * 1e6);
            let until = self.now + seconds;
            let (mut sent, mut arrived, mut waited) = (0.0, 0.0, 0.0);
            while self.now < until {
                let back = self.flight.front().map_or(f64::INFINITY, |(_, back, _)| *back);
                if self.next < back && (self.flight.len() + 1) as f64 * PACKET < self.controller.window {
                    assert!(self.flight.len() < 1 << 16, "a window without end");
                    self.now = self.now.max(self.next);
                    self.next = self.now + 0.8 * self.trip * PACKET / self.controller.window;
                    let wait = (self.idle - self.now).max(path.others);
                    self.packets += 1;
                    let full = wait > path.queue;
                    if !full {
                        self.idle = self.now + wait + took;
                    }
                    let dropped = full || path.loses > 0 && self.packets.is_multiple_of(path.loses);
                    let late = path.late * (self.packets * 7 % 11) as f64 / 10.0;
                    // none overtakes another
                    let last = self.flight.back().map_or(0.0, |(_, back, _)| *back);
                    self.flight.push_back((self.now, last.max(self.now + wait + took + path.trip + late), dropped));
                    (sent, waited) = (sent + 1.0, waited + wait);
                    continue;
                }
                let (went, back, dropped) = self.flight.pop_front().expect("the window has room for a packet");
                self.now = self.now.max(back);
                self.trip += (self.now - went - self.trip) / 8.0;
                let (now, went) = (self.at(self.now), self.at(went));
                if dropped {
                    self.controller.on_congestion_event(now, went, false, PACKET as u64);
                    continue;
                }
                arrived += 1.0;
                self.controller.acknowledged(now, went, PACKET, false);
                self.controller.batch_ended(now, self.flight.len() as f64 * PACKET, false);
            }
            Came { rate: arrived * took / seconds, sent: sent / arrived, waited: waited / sent }
        }
    }

    #[test]
    fn downloads_fill_a_path_and_about_a_quarter_of_a_round_trip_of_its_queue() {
        let slow = [(0.5, 0.01, 0.2), (5.0, 0.04, 0.2)];
        for (mbit, trip, queue) in slow.into_iter().chain([(20.0, 0.1, 0.1), (100.0, 0.03, 0.1), (300.0, 0.1, 0.05)]) {
            let path = Path { mbit, trip, queue, ..FAST };
            let mut sender = Sender::new();
            sender.run(path, 2.0);
            let came = sender.run(path, 10.0);
            let few = MORE * PACKET * 8.0 / (mbit * 1e6);
            assert!(came.rate > 0.97 && came.sent < 1.01 && came.waited < 0.27 * trip + few, "{mbit}: {came:?}");
        }
    }

    #[test]
    fn a_path_that_loses_packets_whatever_is_sent_keeps_its_rate() {
        for loses in [100, 20, 10] {
            let mut sender = Sender::new();
            sender.run(Path { loses, ..FAST }, 2.0);
            let came = sender.run(Path { loses, ..FAST }, 10.0);
            assert!(came.rate > 0.97 * (1.0 - 1.0 / loses as f64), "one of {loses}: {came:?}");
        }
    }

    // The few packets of the first round trips say less of how long such a path is than the many of a later one.
    #[test]
    fn a_path_whose_packets_are_late_by_more_than_it_is_long_keeps_its_rate() {
        let path = Path { mbit: 400.0, trip: 0.005, late: 0.02, ..FAST };
        let mut sender = Sender::new();
        sender.run(path, 1.0);
        let came = sender.run(path, 2.0);
        assert!(came.rate > 0.97, "{came:?}");
    }

    // As with a rate limit that drops what is over it: the quarter goes, and comes back to look for more.
    #[test]
    fn a_path_whose_queue_is_shorter_than_the_quarter_drops_little() {
        let path = Path { mbit: 50.0, trip: 0.1, queue: 0.005, ..FAST };
        let mut sender = Sender::new();
        sender.run(path, 3.0);
        let came = sender.run(path, 20.0);
        assert!(came.rate > 0.9 && came.sent < 1.15, "{came:?}");
    }

    #[test]
    fn the_window_follows_a_path_that_gets_faster_slower_or_longer() {
        let slow = Path { mbit: 10.0, trip: 0.1, queue: 0.3, ..FAST };
        let mut sender = Sender::new();
        sender.run(slow, 5.0);
        // by growing as at the start, and not by a quarter each time
        sender.run(Path { mbit: 200.0, ..slow }, 1.5);
        let came = sender.run(Path { mbit: 200.0, ..slow }, 5.0);
        assert!(came.rate > 0.97, "faster: {came:?}");
        sender.run(slow, 6.0);
        let came = sender.run(slow, 5.0);
        assert!(came.rate > 0.97 && came.waited < 0.035, "slower: {came:?}");
        sender.run(Path { trip: 0.25, ..slow }, 6.0);
        let came = sender.run(Path { trip: 0.25, ..slow }, 10.0);
        assert!(came.rate > 0.95, "longer: {came:?}");
    }

    // As a player does that fetches a part of a video every few seconds, with something small now and then between.
    #[test]
    fn a_download_after_a_pause_begins_as_fast_as_the_last_one_was() {
        let mut sender = Sender::new();
        sender.run(FAST, 2.0);
        for small in 8..17 {
            let mut left: Vec<_> = sender.flight.drain(..).map(|(went, back, _)| (went, back, true)).collect();
            // a browser takes a little longer to acknowledge a packet that comes alone
            let alone = |nth| sender.now + 0.25 * nth as f64;
            left.extend((1..=small).map(|nth| (alone(nth), alone(nth) + FAST.trip + 0.015, nth < small)));
            for (went, back, limited) in left {
                sender.now = back;
                let (now, went) = (sender.at(back), sender.at(went));
                sender.controller.acknowledged(now, went, PACKET, limited);
                // the next part is there to send by the time the last of them is acknowledged
                sender.controller.batch_ended(now, 0.0, limited);
            }
            let came = sender.run(FAST, 0.2);
            assert!(came.rate > 0.7, "after {small}: {came:?}");
        }
    }

    // The session then holds that queue itself, for all it knows as part of how long the path is.
    #[test]
    fn a_queue_that_someone_else_filled_is_gone_soon_after_they_left() {
        let crowded = Path { queue: 0.4, others: 0.3, ..FAST };
        let mut sender = Sender::new();
        sender.run(crowded, 5.0);
        sender.run(Path { others: 0.0, ..crowded }, 20.0);
        let came = sender.run(Path { others: 0.0, ..crowded }, 5.0);
        assert!(came.rate > 0.97 && came.waited < 0.01, "{came:?}");
    }

    #[test]
    fn a_session_with_little_to_send_for_a_while_keeps_its_window() {
        let mut sender = Sender::new();
        sender.run(FAST, 5.0);
        let before = sender.controller.window;
        for _ in 0..90 {
            // something more is there to send as the second of them comes back
            let began = sender.now;
            for (went, limited) in [(began - FAST.trip / 2.0, true), (began, false)] {
                sender.now = went + FAST.trip;
                let (now, went) = (sender.at(sender.now), sender.at(went));
                sender.controller.acknowledged(now, went, PACKET, limited);
                sender.controller.batch_ended(now, 0.0, limited);
            }
        }
        assert!(sender.controller.window > 0.7 * before, "{} of {before}", sender.controller.window);
    }

    #[test]
    fn a_clock_that_stands_still_leaves_a_window() {
        let now = Instant::now();
        let mut controller = Measured::new(now, PACKET as u16);
        for _ in 0..20 {
            controller.acknowledged(now, now, PACKET, false);
            controller.batch_ended(now, 0.0, false);
            assert!((MORE * PACKET..1e7).contains(&controller.window), "{}", controller.window);
        }
    }

    #[test]
    fn at_the_start_the_window_grows_to_twice_what_was_under_way_and_not_while_there_is_little_to_send() {
        let base = Instant::now();
        let mut controller = Measured::new(base, PACKET as u16);
        let mut now = base;
        // a round trip in which a batch of so many packets is acknowledged, with as many more under way
        let mut batch = |packets: f64, limited| {
            let sent = now;
            now += Duration::from_millis(30);
            controller.acknowledged(now, sent, packets * PACKET, limited);
            controller.batch_ended(now, packets * PACKET, limited);
            controller.window
        };
        // the first says how long the path is, which quinn takes into account once the window changes
        let first = batch(4.0, true);
        assert_eq!(first, FIRST_WINDOW + 8.0 * PACKET);
        assert_eq!((0..100).map(|_| batch(4.0, true)).fold(0.0, f64::max), first);
        assert_eq!(batch(100.0, false), first + 192.0 * PACKET);
        assert_eq!(batch(1000.0, false), 2400.0 * PACKET);
    }
}
