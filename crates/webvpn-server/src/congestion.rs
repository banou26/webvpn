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
/// waited in a queue. With 0.15, downloads are 4% slower beside an upload, and 15 to 28% beside other downloads.
const MARGIN: f64 = 0.25;

/// Packets on top of that, so that a slow path has some to acknowledge when others were lost.
const MORE: f64 = 3.0;

/// The least seconds a packet is taken to need there and back. On one computer the turns of the programs take about
/// that, and with a window for less quinn sends a few packets at a time: 8 downloads over loopback moved 305 MB/s
/// without it, 471 so and 350 with quinn's BBR (Linux 7.3, measured 2026-12-23).
const LEAST_TRIP: f64 = 0.0001;

/// The round trips the highest rate is taken from. With 5, downloads are 5% slower beside an upload, which keeps
/// acknowledgements waiting.
const MEMORY: usize = 10;

/// The part of a round trip's bytes that is lost only when the path's queue is full, and the packets it takes besides:
/// one lost of the few that a small answer has says nothing. With 0.05, a path that loses 10% whatever is sent falls to
/// a quarter of its rate, as one that loses 15% does now.
const FULL: f64 = 0.1;
const FEW: f64 = 2.0;

/// The bytes that have to have waited in the path's queue to say that it is ours. With 3 packets, jitter passes for it:
/// over 100 Mbit/s and 20 ms with 20 ms of jitter, 10 MB took twice as long after small files. With 200, a path that
/// fell to 1 Mbit/s keeps seconds of queue.
const WAITING: f64 = 50.0 * 1200.0;

/// How often two round trips go with less than the path holds, and with what part of it. With 10 s, downloads are a
/// fifth slower beside an upload.
const EVERY: Duration = Duration::from_secs(3);
const LESS: f64 = 0.95;

/// A path that said nothing for so long stood still.
const SILENCE: Duration = Duration::from_secs(1);

/// quinn sends a window within this part of its own mean of a round trip.
const SPREAD: f64 = 0.8;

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
/// long a packet takes without it. Two more follow for as long as that gets shorter. Two sessions that share a path see
/// its queue empty at the same time, so from then on they do this together. Between five the queue stays full.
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
    pub(crate) window: f64,
    starting: bool,
    round: Round,
    /// Bytes a second in the last round trips that showed what the path carries, the newest first.
    rates: [f64; MEMORY],
    /// The seconds a packet takes when none of ours waits, the mean of a round trip, and when that was last seen.
    trip: f64,
    seen: Instant,
    /// The seconds a packet took in the last round trip, or what all of that took where it is less.
    last: f64,
    /// When the last batch of packets was acknowledged.
    heard: Instant,
    /// The bytes under way now, the seconds that quinn takes a round trip to need, and those the newest packet took.
    under_way: f64,
    pub(crate) smoothed: f64,
    newest: f64,
    /// How many of the two round trips with less are left.
    quiet: u8,
    /// The round trips in a row that ended with something to send, up to two. What one of them delivers was sent in the
    /// one before, so the second is the first that shows what the path carries.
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
    /// Each delivered byte times the seconds it was under way, and the fewest of those.
    waited: f64,
    least: f64,
    over: bool,
    /// Whether the path stood still in it.
    silent: bool,
}

impl Round {
    fn new(began: Instant, window: f64) -> Self {
        Self { began, window, delivered: 0.0, lost: 0.0, waited: 0.0, least: f64::INFINITY, over: false, silent: false }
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
            last: 0.0,
            heard: now,
            under_way: 0.0,
            smoothed: 0.0,
            newest: 0.0,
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
        self.round.least = self.round.least.min(took);
        self.newest = took;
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
        let silent = now - self.heard > SILENCE;
        (self.heard, self.under_way) = (now, in_flight);
        self.round.silent |= silent;
        if self.starting && !limited {
            // or it would grow for as long as something else holds the relay back, such as the client's credit
            self.window = self.window.min(FIRST_WINDOW.max(2.0 * (in_flight + self.round.delivered)));
        }
        if self.round.over {
            self.end_round(now);
            self.busy = if limited { 0 } else { 2.min(self.busy + 1) };
        }
        if silent {
            // What it lost counts as under way until something sent later arrives, so there has to be room for that.
            // Without it, downloads beside an upload with 4 s of queue can be four times as slow.
            self.window = self.window.max(in_flight + MORE * self.mtu);
        }
    }

    fn end_round(&mut self, now: Instant) {
        let Round { began, window, delivered, lost, waited, least, silent, .. } = self.round;
        // a clock may read the same twice, and then the rate would have no end
        let lasted = (now - began).as_secs_f64().max(1e-6);
        let rate = delivered / lasted;
        // the mean and not the least: with jitter or late acknowledgements the path holds more than its quickest packet
        let trip = (waited / delivered).max(LEAST_TRIP);
        let full = lost > FULL * (lost + delivered) + FEW * self.mtu;
        // More was under way than the window for this rate, so the rest waited in the path's queue. A path that got
        // slower shows only by that or by its losses once the window is larger than all the relay holds to send.
        let queued = trip > self.trip * (1.0 + MARGIN) + WAITING / rate;
        // a few packets say nothing of what the path carries
        let used = delivered > window / 2.0;
        let counts = !silent && (self.busy == 2 && used || queued || full);
        let before = self.most();
        if counts || rate > before {
            self.rates.rotate_right(1);
            self.rates[0] = rate;
        }
        let shorter = trip < self.trip * (1.0 + LESS) / 2.0;
        if trip < self.last / 3.0 {
            // Most of what was under way had waited in the queue, which is empty now. What the path delivered in the
            // round trip before is all it carries: the higher rates are from before it got slower.
            self.rates = [self.rates[1]; MEMORY];
        }
        // The path got slower or stood still in it: the first packets were as quick as ever, and the others waited.
        let changed = trip > 3.0 * least && rate < before / 3.0;
        if self.quiet == 1 && !changed || trip <= self.trip {
            (self.trip, self.seen) = (trip, now);
        }
        let starts = match self.starting {
            true => !counts || self.window > window,
            false => rate > before * (1.0 + MARGIN / 2.0),
        };
        self.quiet = match self.quiet {
            0 if self.starting && (full || !starts) || now - self.seen > EVERY => 2,
            1 if shorter || changed => 2,
            left => left.saturating_sub(1),
        };
        self.starting = starts && !full;
        if !self.starting {
            let margin = if full { 0.0 } else { MARGIN };
            self.window = match self.quiet {
                0 => self.most() * self.trip * (1.0 + margin) + MORE * self.mtu,
                // the newest rate, since the highest can be from before the path got slower
                _ => (rate.max(self.rates[0]) * self.trip * LESS).max(MORE * self.mtu),
            };
        }
        // After a silence a round trip is over long before the mean of its packets, which waited for the end of that.
        self.last = trip.min(lasted);
        self.round = Round::new(now, self.window);
    }
}

impl Controller for Measured {
    fn on_sent(&mut self, _now: Instant, bytes: u64, _last: u64) {
        self.under_way += bytes as f64;
    }

    fn on_ack(&mut self, now: Instant, sent: Instant, bytes: u64, app_limited: bool, rtt: &RttEstimator) {
        self.smoothed = rtt.get().as_secs_f64();
        self.acknowledged(now, sent, bytes as f64, app_limited);
    }

    fn on_end_acks(&mut self, now: Instant, in_flight: u64, app_limited: bool, _largest_acked: Option<u64>) {
        self.batch_ended(now, in_flight as f64, app_limited);
    }

    fn on_congestion_event(&mut self, _now: Instant, _sent: Instant, _persistent: bool, lost: u64) {
        self.round.lost += lost as f64;
        self.under_way -= lost as f64;
    }

    fn on_mtu_update(&mut self, mtu: u16) {
        self.mtu = mtu.into();
    }

    /// quinn asks for how much may be under way, and for how fast to send that. Its mean of a round trip is seconds for
    /// long after a silence or a deep queue. A window of a few packets then stood still for up to 4 s, since quinn
    /// waits until it may send ten at once. So while there is room, the window it hears of is larger by as much as that
    /// mean is outdated. The newest packet says by how much: the mean of the last round trip can still hold the queue,
    /// and right after a gap it let quinn send ten packets into a short queue that was full.
    fn window(&self) -> u64 {
        let late = match self.under_way + self.mtu < self.window {
            true => SPREAD * self.smoothed / self.newest.max(self.trip),
            false => 1.0,
        };
        (self.window * late.max(1.0)) as u64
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
    #[derive(Clone)]
    struct Sender {
        controller: Measured,
        base: Instant,
        now: f64,
        /// What quinn's pacer lets go at once, when it last looked, its mean of a round trip, and when word of a packet
        /// last came.
        tokens: f64,
        looked: f64,
        trip: f64,
        heard: f64,
        /// When the path has sent what it holds.
        idle: f64,
        /// When each packet under way was sent, when word of it comes back, and whether it was dropped.
        flight: VecDeque<(f64, f64, bool)>,
        packets: usize,
        /// How many packets the relay has to send at the most, those under way included.
        holds: usize,
    }

    /// What a time on a path came to.
    #[derive(Debug)]
    struct Came {
        /// What arrived, in parts of what the path carries.
        rate: f64,
        /// What was sent for each byte that arrived.
        sent: f64,
        /// The mean of the seconds a packet waited in the queue, and the longest time without word of any.
        waited: f64,
        still: f64,
    }

    impl Sender {
        fn new() -> Self {
            let base = Instant::now();
            let controller = Measured::new(base, PACKET as u16);
            let (flight, holds) = (VecDeque::new(), usize::MAX);
            let (now, tokens, looked, trip, heard, idle, packets) = (0.0, 10.0 * PACKET, 0.0, 0.0, 0.0, 0.0, 0);
            Self { controller, base, now, tokens, looked, trip, heard, idle, flight, packets, holds }
        }

        fn at(&self, seconds: f64) -> Instant {
            self.base + Duration::from_secs_f64(seconds)
        }

        fn run(&mut self, path: Path, seconds: f64) -> Came {
            let took = PACKET * 8.0 / (path.mbit * 1e6);
            let until = self.now + seconds;
            let (mut sent, mut arrived, mut waited, mut still) = (0.0, 0.0, 0.0, 0.0f64);
            while self.now < until {
                // quinn sends up to ten packets in one go, and tells the controller of them at the end of that
                let (mut batch, mut due) = (0, f64::INFINITY);
                while batch < 10 && self.flight.len() < self.holds {
                    let window = self.controller.window() as f64;
                    if (self.flight.len() + 1) as f64 * PACKET >= window {
                        break;
                    }
                    if self.tokens < PACKET {
                        // Its pacer: a window in four fifths of its mean of a round trip. When it has to wait, it does
                        // so until ten packets may go, or what goes in 2 ms, unless word of a packet comes before.
                        let (spread, most) = (SPREAD * self.trip, (window * 0.002 / self.trip).clamp(12e3, 307.2e3));
                        self.tokens = (self.tokens + window * (self.now - self.looked) / spread).min(most);
                        self.looked = self.now;
                        if self.tokens < PACKET {
                            due = self.now + spread * (most - self.tokens) / window;
                            break;
                        }
                    }
                    assert!(self.flight.len() < 1 << 16, "a window without end");
                    self.tokens -= PACKET;
                    batch += 1;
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
                }
                if batch > 0 {
                    self.controller.on_sent(self.at(self.now), batch * PACKET as u64, 0);
                    continue;
                }
                // a browser acknowledges every tenth packet, or what came within 25 ms
                let mut come = self.flight.iter().filter(|(.., dropped)| !dropped).map(|(_, back, _)| *back);
                let word = match come.next() {
                    Some(first) => come.nth(8).unwrap_or(f64::INFINITY).min(first + 0.025),
                    // When none sent later arrives, quinn finds out by a probe.
                    None => self.flight.back().map_or(f64::INFINITY, |(went, ..)| went + 3.0 * self.trip),
                };
                if due < word {
                    self.now = due.max(self.now + 1e-6);
                    continue;
                }
                assert!(word.is_finite(), "the window has room for a packet");
                self.now = self.now.max(word);
                let (limited, now, mut newest) = (self.flight.len() >= self.holds, self.at(self.now), None);
                self.controller.smoothed = self.trip;
                let there = self.flight.partition_point(|(_, back, _)| *back <= word);
                let last = self.flight.range(..there).rposition(|(.., dropped)| !dropped);
                let known: Vec<_> = self.flight.drain(..last.map_or(self.flight.len(), |nth| nth + 1)).collect();
                for (went, back, dropped) in known {
                    if dropped {
                        self.controller.on_congestion_event(now, self.at(went), false, PACKET as u64);
                        continue;
                    }
                    self.controller.acknowledged(now, self.at(went), PACKET, limited);
                    (arrived, newest) = (arrived + 1.0, Some(back - went));
                }
                if let Some(took) = newest {
                    (still, self.heard) = (still.max(self.now - self.heard), self.now);
                    self.controller.batch_ended(now, self.flight.len() as f64 * PACKET, limited);
                    // quinn leaves out what the browser waited before it said so
                    self.trip += (took - self.trip) / 8.0;
                }
            }
            Came { rate: arrived * took / seconds, sent: sent / arrived, waited: waited / sent, still }
        }

        /// A round trip of so many seconds, with word of all its packets at the end of it and none left under way.
        fn round(&mut self, seconds: f64, packets: f64, limited: bool) {
            let went = self.at(self.now);
            self.now += seconds;
            let now = self.at(self.now);
            self.controller.acknowledged(now, went, packets * PACKET, limited);
            self.controller.batch_ended(now, 0.0, limited);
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
            // the quarter, three packets, and as long as a browser waits with word of some
            let packet = PACKET * 8.0 / (mbit * 1e6);
            let most = 0.28 * trip + 3.3 * packet + (10.0 * packet).min(0.025);
            assert!(came.rate > 0.97 && came.sent < 1.01 && came.waited < most, "{mbit}: {came:?}");
        }
    }

    #[test]
    fn a_path_within_one_computer_gets_a_window_of_more_than_a_few_packets() {
        let mut sender = Sender::new();
        sender.run(Path { mbit: 4000.0, trip: 0.00002, queue: 0.001, ..FAST }, 0.1);
        let packets = sender.controller.window / PACKET;
        assert!((40.0..100.0).contains(&packets), "{packets}");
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
        assert!(came.rate > 0.8 && came.sent < 1.2, "{came:?}");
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

    // The relay holds 4 MiB of a session's downloads at the least, here 200 packets. While the window is larger, there
    // is always too little to send, and the path's queue fills all the same.
    #[test]
    fn a_path_that_gets_slower_shows_also_while_the_relay_has_less_to_send_than_the_window() {
        // at any moment of the 3 s between two quiet round trips
        for tenth in 0..30 {
            let fast = Path { trip: 0.005, queue: 1.0, ..FAST };
            let slow = Path { mbit: 5.0, trip: 0.04, ..fast };
            let mut sender = Sender::new();
            sender.holds = 200;
            sender.run(fast, 1.0 + f64::from(tenth) / 10.0);
            sender.run(slow, 5.0);
            let came = sender.run(slow, 5.0);
            assert!(came.rate > 0.9 && came.waited < 0.035, "{tenth}: {came:?}");
        }
    }

    // As over a path with next to no queue, where what arrives takes no longer.
    #[test]
    fn round_trips_that_lose_most_of_their_bytes_count_however_little_there_was_to_send() {
        let mut sender = Sender::new();
        sender.run(FAST, 2.0);
        let before = sender.controller.window;
        // the first of them began before
        for _ in 0..=MEMORY {
            sender.controller.on_congestion_event(sender.base, sender.base, false, (0.95 * before) as u64);
            sender.round(FAST.trip, 0.05 * before / PACKET, true);
        }
        assert!(sender.controller.window < 0.1 * before, "{} of {before}", sender.controller.window);
    }

    #[test]
    fn a_round_trip_with_little_under_way_or_a_pause_says_nothing_of_the_rate() {
        for (pause, seconds, packets, limited) in [
            // something small now and then, over a radio link with much jitter
            (0.0, 2.0 * FAST.trip, 20.0, [true, true]),
            // and another that is there to send just as word of it comes
            (0.0, 2.0 * FAST.trip, 20.0, [false, false]),
            // one file after another, and each begun a little before the last one was there
            (0.1, FAST.trip, 300.0, [true, true]),
            (0.1, FAST.trip, 300.0, [true, false]),
        ] {
            let mut sender = Sender::new();
            sender.run(FAST, 2.0);
            let before = sender.controller.window;
            for nth in 0..2 * MEMORY {
                sender.now += pause;
                sender.round(seconds, packets, limited[nth % 2]);
            }
            let window = sender.controller.window;
            assert!(window > 0.7 * before, "{packets} packets, {limited:?}: {window} of {before}");
        }
    }

    // They are 200 whatever the path, which takes a second to carry them here.
    #[test]
    fn the_first_packets_leave_the_queue_of_a_slow_path_before_long() {
        let slow = Path { mbit: 2.0, queue: 2.0, ..FAST };
        let mut sender = Sender::new();
        sender.run(slow, 0.5);
        // it gets shorter while something is still sent
        let came = sender.run(slow, 0.5);
        assert!(came.waited < 0.8, "{came:?}");
        sender.run(slow, 0.5);
        let came = sender.run(slow, 1.0);
        assert!(came.waited < 0.06, "{came:?}");
    }

    // As in a lift, or on a computer that slept. What it lost counts as under way until something sent later arrives.
    #[test]
    fn after_the_path_stood_still_there_is_room_to_send_and_the_rate_is_soon_back() {
        // with so many of the two round trips with less left as it began, and a packet sent in the present one
        for quiet in 0..3 {
            for seconds in [1.5, 4.0] {
                let mut sender = Sender::new();
                sender.run(FAST, 2.0);
                let there = (0..5000).any(|_| {
                    sender.run(FAST, 0.001);
                    let last = sender.at(sender.flight.back().unwrap().0);
                    sender.controller.quiet == quiet && last > sender.controller.round.began
                });
                assert!(there, "{quiet}");
                let (went, ..) = sender.flight.pop_back().unwrap();
                let lost = sender.flight.drain(..).len() as f64 * PACKET;
                let after = sender.now + seconds;
                // the last packet before, of which word comes now, and the first one after
                for (went, back) in [(went, after), (after, after + FAST.trip)] {
                    assert!(went < after || sender.controller.window > lost + PACKET, "{quiet} {seconds}: no room");
                    sender.now = back;
                    let (now, went) = (sender.at(back), sender.at(went));
                    sender.controller.acknowledged(now, went, PACKET, false);
                    sender.controller.batch_ended(now, lost, false);
                }
                let now = sender.at(sender.now);
                sender.controller.on_congestion_event(now, now, false, lost as u64);
                let came = sender.run(FAST, 0.5);
                assert!(came.rate > 0.7, "{quiet} {seconds}: {came:?}");
            }
        }
    }

    // As over a radio link that sends again what it lost, and in order. quinn takes packets to need seconds after that,
    // and spreads what it sends over as long. Only a packet sent after it shows that the path is as short as before.
    #[test]
    fn after_the_path_held_all_for_seconds_the_rate_is_soon_back() {
        for (path, seconds, least) in [(FAST, 8.0, 0.9), (Path { trip: 0.2, ..FAST }, 2.0, 0.6)] {
            let mut before = Sender::new();
            // 4 MiB, or a gap in the second quiet round trip would let it send without end for two more
            before.holds = 3495;
            // at any moment of the 3 s between two quiet round trips
            for tenth in 0..35 {
                before.run(path, 3.0 + f64::from(tenth) / 10.0 - before.now);
                let mut sender = before.clone();
                for (_, back, _) in &mut sender.flight {
                    *back += seconds;
                }
                sender.run(path, seconds + 0.4);
                let came = sender.run(path, 1.0);
                assert!(came.rate > least, "{seconds} {tenth}: {came:?}");
            }
        }
    }

    // As on a phone in a car. What was under way for the fast path fills seconds of the slow one's queue.
    #[test]
    fn a_path_that_gets_a_hundred_times_slower_is_found_within_15_s() {
        let mut fast = Sender::new();
        // at any moment of the 3 s between two quiet round trips, and also in one of them
        for moment in 0..320 {
            let slow = Path { mbit: 1.0, queue: 30.0, ..FAST };
            fast.run(FAST, 2.0 + f64::from(moment) / 100.0 - fast.now);
            let mut sender = fast.clone();
            // quinn waits until it may send ten packets, with a mean of a round trip that is seconds by then
            let came = sender.run(slow, 15.0);
            assert!(came.still < 0.2, "{moment}: {came:?}");
            let came = sender.run(slow, 5.0);
            assert!(came.rate > 0.9 && came.waited < 0.05, "{moment}: {came:?}");
        }
    }

    // Its queue of seconds is gone by then, and quinn still takes packets to need as long as they waited in that.
    #[test]
    fn a_path_that_was_slow_for_seconds_and_is_fast_again_is_filled_within_half_a_second() {
        // at any moment of the 3 s between two quiet round trips
        for tenth in 0..30 {
            let slow = Path { mbit: 1.0, queue: 30.0, ..FAST };
            let mut sender = Sender::new();
            sender.run(FAST, 2.0 + f64::from(tenth) / 10.0);
            sender.run(slow, 1.0);
            let gone = (0..200).any(|_| {
                sender.run(slow, 0.05);
                sender.idle < sender.now + 0.05
            });
            assert!(gone && sender.trip > 1.0, "{tenth}: {}", sender.trip);
            sender.run(FAST, 0.5);
            let came = sender.run(FAST, 1.0);
            assert!(came.rate > 0.9, "{tenth}: {came:?}");
        }
    }

    // It drops the end of what goes at once while its queue is still full, and then only a probe says so.
    #[test]
    fn a_path_with_a_short_queue_that_held_all_for_seconds_does_not_stand_still_after_it() {
        let path = Path { mbit: 1.0, trip: 0.04, queue: 0.16, ..FAST };
        // at any moment of the 3 s between two quiet round trips
        for tenth in 0..30 {
            let mut sender = Sender::new();
            sender.run(path, 5.0 + f64::from(tenth) / 10.0);
            for (_, back, _) in &mut sender.flight {
                *back += 4.0;
            }
            // quinn probed meanwhile
            sender.idle = sender.now + 4.0 + path.queue;
            sender.run(path, 4.1);
            let came = sender.run(path, 10.0);
            assert!(came.still < 0.5, "{tenth}: {came:?}");
        }
    }

    // Its packets say that the path is as long as the gap, until the next round trip ends.
    #[test]
    fn a_gap_in_the_quiet_round_trip_that_measures_does_not_let_everything_go_at_once() {
        let path = Path { mbit: 5.0, trip: 0.04, queue: 1.0, ..FAST };
        // a round trip is 40 ms
        for moment in 0..160 {
            let mut sender = Sender::new();
            sender.run(path, 5.0 + f64::from(moment) / 50.0);
            for (_, back, _) in &mut sender.flight {
                *back += 4.0;
            }
            sender.idle = sender.now + 4.0;
            sender.run(path, 4.0);
            let came = sender.run(path, 1.0);
            assert!(came.waited < 0.2, "{moment}: {came:?}");
        }
    }

    // As beside an upload that fills a queue of seconds on the way up, where the acknowledgements wait.
    #[test]
    fn a_path_that_gets_seconds_longer_is_measured_again() {
        let path = |trip| Path { mbit: 20.0, trip, ..FAST };
        for tenth in 0..30 {
            let mut sender = Sender::new();
            sender.run(path(0.03), 2.0 + f64::from(tenth) / 10.0);
            for part in 1..=20 {
                sender.run(path(0.2 * f64::from(part)), 0.2);
            }
            sender.run(path(4.0), 30.0);
            let came = sender.run(path(4.0), 30.0);
            assert!(came.rate > 0.52, "{tenth}: {came:?}");
        }
    }

    // While all the relay holds is under way none counts, so the newest that did can be from when the path was slower.
    #[test]
    fn a_quiet_round_trip_goes_by_the_one_before_it_where_that_was_faster_than_the_newest_that_counted() {
        let mut sender = Sender::new();
        sender.run(FAST, 2.0);
        // the first of them began before
        for _ in 0..2 {
            sender.round(2.5 * FAST.trip, 150.0, true);
        }
        // a little longer than the path is, or each of them would show how long that is
        let quiet = (0..200).any(|_| {
            sender.round(1.1 * FAST.trip, 200.0, true);
            sender.controller.quiet == 2
        });
        assert!(quiet && sender.controller.window > 170.0 * PACKET, "{}", sender.controller.window);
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

    // As with a radio that sleeps between two packets: one of each round trip is there in a fifth of the time.
    #[test]
    fn a_path_that_carries_single_packets_much_quicker_than_the_others_keeps_its_window() {
        let mut sender = Sender::new();
        sender.run(FAST, 2.0);
        // a little longer than the path is, or each of them would show how long that is
        let (before, lasts) = (sender.controller.window, 1.1 * FAST.trip);
        let carries = FAST.mbit * 1e6 / 8.0 * lasts;
        for _ in 0..300 {
            let went = sender.now;
            sender.now += lasts;
            let now = sender.at(sender.now);
            let bytes = sender.controller.window.min(carries);
            sender.controller.acknowledged(now, sender.at(went), bytes - PACKET, false);
            sender.controller.acknowledged(now, sender.at(went + 0.8 * lasts), PACKET, false);
            sender.controller.batch_ended(now, 0.0, false);
        }
        assert!(sender.controller.window > 0.7 * before, "{} of {before}", sender.controller.window);
    }

    // The session then holds that queue itself, for all it knows as part of how long the path is.
    #[test]
    fn a_queue_of_300_ms_that_someone_else_filled_is_gone_12_s_after_they_left() {
        let crowded = Path { queue: 0.4, others: 0.3, ..FAST };
        let mut sender = Sender::new();
        sender.run(crowded, 5.0);
        sender.run(Path { others: 0.0, ..crowded }, 12.0);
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
    fn a_clock_that_stands_still_for_a_while_leaves_a_window() {
        let mut sender = Sender::new();
        for seconds in [0.0; 5].into_iter().chain([FAST.trip; 20]) {
            sender.round(seconds, 100.0, false);
            let window = sender.controller.window;
            assert!(window >= MORE * PACKET && window.is_finite(), "{window}");
        }
    }

    // quinn asks before each packet, and a session with a small window may not send more than that.
    #[test]
    fn the_window_quinn_hears_of_is_larger_only_while_there_is_room_and_its_round_trip_is_outdated() {
        let mut sender = Sender::new();
        sender.run(FAST, 2.0);
        let controller = &mut sender.controller;
        let window = controller.window;
        let asked = |controller: &Measured| controller.window() as f64 / window;
        controller.batch_ended(sender.base + Duration::from_secs(2), 0.0, true);
        assert!((0.99..=1.0).contains(&asked(controller)), "{}", asked(controller));
        controller.smoothed = 100.0 * FAST.trip;
        assert!((60.0..=80.0).contains(&asked(controller)), "{}", asked(controller));
        controller.on_sent(sender.base, window as u64, 0);
        assert!(asked(controller) <= 1.0, "{}", asked(controller));
        controller.on_congestion_event(sender.base, sender.base, false, window as u64 / 2);
        assert!(asked(controller) > 60.0, "{}", asked(controller));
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
