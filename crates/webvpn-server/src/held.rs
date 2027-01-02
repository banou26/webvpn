//! What a session may hold of its client's upload that the relay has not passed on yet, as the relay counts it toward
//! [`Config::max_held_upload_bytes`](crate::Config::max_held_upload_bytes), and the window that bounds it over a
//! carrier whose flow control grants credit it never takes back.

use std::cmp::Reverse;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use tokio::io::{AsyncRead, ReadBuf};
use tokio::sync::Notify;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::metrics::{Counter, Metrics};
use crate::policy::Session;
use crate::session::{SessionHandle, UdpCarrier, UDP_UPLOAD_QUEUED_BYTES_BUDGET};
use crate::transport::{Transport, UploadReceived, UploadWindows};

/// How often a session looks at its uploads. A stream counts as backlogged once its reader went a whole period
/// without waiting for data, so at the second look after its last wait at the latest. Over WebTransport the session's
/// window grows for such a stream only then, and until then the stream holds window the session's other uploads need:
/// two periods of 300 ms keep that wait short.
pub(crate) const PERIOD: Duration = Duration::from_millis(300);

/// The looks in a row a session's uploads need less than its window before it is lowered, so that an upload that
/// pauses between two bursts keeps its window.
pub(crate) const LOWER_AFTER: u32 = 4;

/// The looks in a row the bound of what a session's streams hold may stay above what its readers that do not wait can
/// hold, a stream window each, before that much of it is dropped: as many as [`OVER_PERIODS`], 2.7 to 3 s. A reader
/// that waits for data has nothing it could read, so what is above is what the bound counted too much, which never
/// drains, or data a reader will read soon: data that came out of order behind a lost packet, or that a reader woken
/// for it has not taken yet. The second stays in the bound while the lost packet comes again within that time, which
/// takes about two round trips when its retransmission is lost too, and the first is dropped.
///
/// Data that waits behind a lost packet for longer is dropped from the bound, and counts as read twice once its reader
/// takes it. The bound then stays under what the streams hold by that much, the largest such amount and not their
/// sum, until the session's readers have read everything: the window follows it down, never under one stream window,
/// and beside a backlog the session's other uploads have that much less room than a stream window. The bound on held
/// upload does not change.
pub(crate) const SHED_AFTER: usize = OVER_PERIODS as usize;

/// The least a datagram of a client carries besides its frames, in bytes: a short header's first byte, the relay's
/// connection id of 8 bytes (quinn-proto 0.11.19, cid_generator.rs:168), a packet number of one byte or more, and the
/// AEAD tag of 16 bytes.
const DATAGRAM_OVERHEAD: u64 = 26;

/// The most stream data a STREAM frame of a client that keeps to QUIC carries, in bytes: the largest UDP payload the
/// endpoint of `webtransport::server_config` takes (quinn-proto 0.11.19, config/mod.rs:60), since a frame never spans
/// two datagrams.
const FRAME_PAYLOAD: u64 = 1472;

/// The periods in a row a session may stay over its share of the budget while the relay is short of it, before it is
/// closed. Over a carrier with windows, a session over its share has reserved more than one stream window. The sockets
/// it resets are read off as they go, which counts at its next look, and what its window still owes its client is paid
/// back as the client sends more: 3 seconds let a client that sends at least that much in that time keep its session,
/// and close one that sends nothing more, whose window the relay can never take back.
pub(crate) const OVER_PERIODS: u32 = 10;

/// The look after one due at `next` that came at `now`, and the periods from `next` to it. Looks keep to one grid of
/// periods however late each comes, so that a busy relay stretches no session's periods, and a look more than a period
/// late skips the ones it missed rather than taking them all at once.
fn following(next: Instant, now: Instant) -> (Instant, u32) {
    let late = now.saturating_duration_since(next).as_nanos() / PERIOD.as_nanos();
    let periods = u32::try_from(late).unwrap_or(u32::MAX - 1) + 1;
    (next + PERIOD * periods, periods)
}

/// What a session's watch shares with the session.
#[derive(Default)]
pub(crate) struct Uploads {
    /// What the readers of the session's upload read.
    reads: Arc<Reads>,
    /// The marks of the streams of the session's TCP sockets and IP tunnels, one for each reader still there.
    streams: Mutex<Vec<Weak<Mark>>>,
    /// Cancelled when the session stayed over its share of the budget for [`OVER_PERIODS`] periods in a row, which
    /// closes it.
    pub over: CancellationToken,
    /// The looks the watch took, which a test reads to tell that it rests.
    #[cfg(test)]
    looks: AtomicU32,
}

/// What the readers of a session's upload read, and how they wake its watch.
struct Reads {
    /// The bytes the readers read that pay back what a lowered window owes, the control stream's too: those of each
    /// read during which the window was not lowered, from the load of `lowerings` before it to its count here.
    paid: Mutex<u64>,
    /// All the bytes the readers read, the control stream's and those read off a stream that went too.
    read: AtomicU64,
    /// The readers that do not wait for data now: those whose last read took data, and those not read yet.
    busy: AtomicU64,
    /// The lowerings of the session's window so far. The watch adds one with `paid` locked, once the carrier lowered.
    lowerings: AtomicU64,
    /// Where `paid` wakes the watch while the session's window owes its client: what the relay read since paid part of
    /// the debt, which grants the client nothing, so an upload that resumed is raised back as it goes.
    repay_at: AtomicU64,
    /// Set while the session's window owes its client what a lowering left it, which only the relay's reads pay back.
    owing: AtomicBool,
    /// Set by a watch over a carrier with windows, which then takes the streams of [`ended`](Self::ended).
    takes_ended: AtomicBool,
    /// The streams of sockets that ended while they were backlogged and not reset by the session, with what they hold
    /// unread, which the watch lowers the window for before it reads them off. Each counts in `busy` until then.
    ended: Mutex<Vec<Box<dyn AsyncRead + Send + Unpin>>>,
    wake: Notify,
}

impl Default for Reads {
    fn default() -> Self {
        let (none, never, no) = (|| AtomicU64::new(0), || AtomicU64::new(u64::MAX), || AtomicBool::new(false));
        let (paid, ended, wake) = (Mutex::new(0), Mutex::default(), Notify::new());
        let (read, busy, lowerings, repay_at) = (none(), none(), none(), never());
        Self { paid, read, busy, lowerings, repay_at, owing: no(), takes_ended: no(), ended, wake }
    }
}

impl Reads {
    /// Counts a read of `bytes`, before which the readers loaded `lowerings`.
    fn add(&self, bytes: usize, lowerings: u64) {
        let bytes = bytes as u64;
        self.read.fetch_add(bytes, Ordering::SeqCst);
        let paid = {
            let mut paid = self.paid.lock().unwrap();
            if self.lowerings.load(Ordering::SeqCst) == lowerings {
                *paid += bytes;
            }
            *paid
        };
        if paid >= self.repay_at.load(Ordering::Relaxed) {
            self.repay_at.store(u64::MAX, Ordering::Relaxed);
            self.wake.notify_one();
        }
    }
}

impl Uploads {
    /// Wakes the watch from its rest: the session took a socket in.
    pub(crate) fn wake(&self) {
        self.reads.wake.notify_one();
    }

    /// How many bytes the relay read of the session's client so far, on all its streams.
    pub(crate) fn read(&self) -> u64 {
        self.reads.read.load(Ordering::Relaxed)
    }

    /// `recv`, the stream of a TCP socket or an IP tunnel, whose reader the watch follows.
    pub(crate) fn watch<R: AsyncRead + Unpin + Send + 'static>(&self, recv: R) -> Watched<R> {
        let mark = Arc::new(Mark::default());
        self.streams.lock().unwrap().push(Arc::downgrade(&mark));
        self.watched(recv, Some(mark))
    }

    /// `recv`, whose reads the watch counts: a UDP socket's upload, whose reader never stops for long, or the control
    /// stream.
    pub(crate) fn count<R: AsyncRead + Unpin + Send + 'static>(&self, recv: R) -> Watched<R> {
        self.watched(recv, None)
    }

    fn watched<R: AsyncRead + Unpin + Send + 'static>(&self, recv: R, mark: Option<Arc<Mark>>) -> Watched<R> {
        self.reads.busy.fetch_add(1, Ordering::SeqCst);
        Watched { recv: Some(recv), mark, reads: self.reads.clone(), busy: true }
    }

    /// The streams that were backlogged during the period that ends now, the longest backlogged first and the oldest
    /// first of those backlogged as long. Starts the next period.
    fn backlogged(&self) -> Vec<Arc<Mark>> {
        let mut streams = self.streams.lock().unwrap();
        streams.retain(|mark| mark.strong_count() > 0);
        let backlogged = streams.iter().filter_map(Weak::upgrade).filter(|mark| mark.backlogged());
        let mut backlogged: Vec<_> = backlogged.collect();
        drop(streams);
        backlogged.sort_by_key(|mark| Reverse(mark.periods.load(Ordering::Relaxed)));
        backlogged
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

    /// The streams whose reader the session follows now.
    pub(crate) fn watching(&self) -> usize {
        self.streams.lock().unwrap().iter().filter(|mark| mark.strong_count() > 0).count()
    }
}

/// What one socket's reader tells the watch.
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

/// A reader of a client's upload that counts what it reads and whether it waits for data now, and for a socket's
/// stream notes in its mark each time it waits for data, and once it read the end.
pub(crate) struct Watched<R: AsyncRead + Unpin + Send + 'static> {
    /// Taken only when it is dropped.
    recv: Option<R>,
    mark: Option<Arc<Mark>>,
    reads: Arc<Reads>,
    /// Whether it counts in [`Reads::busy`].
    busy: bool,
}

impl<R: AsyncRead + Unpin + Send + 'static> Watched<R> {
    /// Cancelled when the session resets the socket to hold less: its task then resets it.
    pub(crate) fn shed(&self) -> CancellationToken {
        self.mark.as_ref().map_or_else(CancellationToken::new, |mark| mark.shed.clone())
    }

    fn set_busy(&mut self, busy: bool) {
        if busy != self.busy {
            self.busy = busy;
            match busy {
                true => self.reads.busy.fetch_add(1, Ordering::SeqCst),
                false => self.reads.busy.fetch_sub(1, Ordering::SeqCst),
            };
        }
    }
}

impl<R: AsyncRead + Unpin + Send + 'static> AsyncRead for Watched<R> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let (room, filled) = (buf.remaining(), buf.filled().len());
        let lowerings = self.reads.lowerings.load(Ordering::SeqCst);
        let recv = self.recv.as_mut().expect("a reader still there holds its stream");
        let read = Pin::new(recv).poll_read(cx, buf);
        let taken = buf.filled().len() - filled;
        let ended = match &read {
            Poll::Ready(Ok(())) => room > 0 && taken == 0,
            Poll::Ready(Err(_)) => true,
            Poll::Pending => false,
        };
        if let Some(mark) = &self.mark {
            // a reader that waited since the period began waited during it, however late its data came
            let waited = mark.waiting.swap(read.is_pending(), Ordering::Relaxed);
            if waited || read.is_pending() {
                mark.waited.store(true, Ordering::Relaxed);
            }
            if ended {
                mark.ended.store(true, Ordering::Relaxed);
            }
        }
        if taken > 0 {
            self.reads.add(taken, lowerings);
            self.set_busy(true);
        } else if read.is_pending() || ended {
            self.set_busy(false);
        }
        read
    }
}

/// Dropped, it reads off what its stream holds, without waiting, so that it counts as read: quinn gives the client the
/// same credit for what a dropped stream held, but only what the relay reads pays back what a lowered window owes. A
/// socket's stream that was backlogged at the last look, holds what it has not read the end of, and that the session
/// did not reset goes to the watch instead, over a carrier with windows: the watch first lowers the window by what the
/// stream needed, so that the read pays that lowering back. Otherwise it reads off only once its socket was reset, or
/// while the session's window owes its client.
impl<R: AsyncRead + Unpin + Send + 'static> Drop for Watched<R> {
    fn drop(&mut self) {
        let Some(mut recv) = self.recv.take() else { return };
        let shed = self.mark.as_ref().is_some_and(|mark| mark.shed.is_cancelled());
        let backlogged = self.mark.as_ref().is_some_and(|mark| {
            mark.periods.load(Ordering::Relaxed) > 0 && !mark.ended.load(Ordering::Relaxed)
        });
        if !shed && backlogged && self.reads.takes_ended.load(Ordering::Relaxed) {
            // it counts in `busy` until the watch read it off
            self.set_busy(true);
            self.busy = false;
            self.reads.ended.lock().unwrap().push(Box::new(recv));
            self.reads.wake.notify_one();
            return;
        }
        if shed || self.reads.owing.load(Ordering::Relaxed) {
            read_off(&mut recv, &self.reads);
        }
        self.set_busy(false);
    }
}

/// Reads what `recv` holds, without waiting, and counts it in `reads`: the bytes it read.
fn read_off(recv: &mut (impl AsyncRead + Unpin + ?Sized), reads: &Reads) -> u64 {
    let (mut cx, mut buf, mut taken) = (Context::from_waker(Waker::noop()), vec![0; 64 * 1024], 0);
    loop {
        let mut read = ReadBuf::new(&mut buf);
        let lowerings = reads.lowerings.load(Ordering::SeqCst);
        match Pin::new(&mut *recv).poll_read(&mut cx, &mut read) {
            Poll::Ready(Ok(())) if !read.filled().is_empty() => {
                reads.add(read.filled().len(), lowerings);
                taken += read.filled().len() as u64;
            }
            _ => return taken,
        }
    }
}

/// One session's part of the relay's sum, and whether it waits for room in the budget, given back when dropped.
struct Holding<'a> {
    metrics: &'a Metrics,
    count: u64,
    waits: bool,
}

impl Holding<'_> {
    fn set(&mut self, count: u64) {
        self.metrics.hold((self.count, self.waits), (count, self.waits), None);
        self.count = count;
    }

    fn wait(&mut self, waits: bool) {
        self.metrics.hold((self.count, self.waits), (self.count, waits), None);
        self.waits = waits;
    }

    /// Whether the relay's sum would stay at or under `budget` with `more` added now.
    fn fits(&self, more: u64, budget: u64) -> bool {
        self.metrics.held_upload_bytes().saturating_add(more) <= budget
    }

    /// Adds `more` when the relay's sum stays at or under `budget` with it, and says whether it did.
    fn raise(&mut self, more: u64, budget: u64) -> bool {
        let raised = self.metrics.hold((self.count, self.waits), (self.count + more, self.waits), Some(budget));
        if raised {
            self.count += more;
        }
        raised
    }
}

impl Drop for Holding<'_> {
    fn drop(&mut self) {
        self.metrics.hold((self.count, self.waits), (0, false), None);
    }
}

/// A session's window over a carrier whose flow control grants credit it never takes back, as quinn's does: what its
/// client may send across all its streams past what the relay read.
///
/// What the session reserved, `now + owed`, is never under what its client may still send: quinn lets the client send
/// its receive window and its shrink debt past what it credited (quinn-proto 0.11.19, streams/state.rs:939-951 and
/// 976-983), and step by step:
/// - `now` is quinn's receive window: the relay alone sets it, from the small window the endpoint grants at the
///   handshake.
/// - A lowering adds to `owed` what quinn adds to its debt, and a raise adds to `now` what quinn adds to its window.
/// - quinn pays its debt with each credit, in the order it credits. `owed` is paid only with the bytes of
///   [`Reads::paid`], and only those counted since the last time it was paid. A read counts there only when no lowering
///   came between the start of its read and its count, so a read counted after a lowering began after it, and quinn,
///   which credits as the relay reads, paid that lowering's debt with it too. One counted before a lowering pays what
///   was owed before it, wherever quinn put its credit, since paying the older debt first leaves `owed` at least as
///   large as quinn's debt: from `owed` at least quinn's debt d, a read of b and a lowering of s leave
///   max(owed - b, 0) + s, which is at least quinn's max(d - b, 0) + s when it credited the read first and its
///   max(d + s - b, 0) when it lowered first.
/// - quinn also pays its debt with credits `owed` never sees: stops, resets and the reads of wtransport's own. That
///   leaves `owed` the larger, which only costs budget.
struct Window {
    sizes: UploadWindows,
    /// The window the carrier was last set to.
    now: u64,
    /// What lowerings of the window left the client free to send past it, which only reads pay back.
    owed: u64,
    /// What [`Reads::paid`] held when it last paid `owed`.
    paid: u64,
}

impl Window {
    fn new(sizes: UploadWindows) -> Self {
        Self { sizes, now: sizes.small, owed: 0, paid: 0 }
    }

    /// What the client may have sent past what the relay read, at most. A lowered window takes effect only as the relay
    /// reads: quinn keeps the difference as a debt that what the relay reads pays back before the client is granted
    /// more.
    fn reserved(&self) -> u64 {
        self.now + self.owed
    }

    /// What counts toward the budget: what is reserved above one stream window. The session's first stream window,
    /// which it is granted at admission, stays outside the budget.
    fn counted(&self) -> u64 {
        self.reserved().saturating_sub(self.sizes.stream)
    }

    /// What a raise of `more` adds to [`counted`](Self::counted): nothing while the reservation stays at or under one
    /// stream window.
    fn costs(&self, more: u64) -> u64 {
        (self.reserved() + more).saturating_sub(self.sizes.stream) - self.counted()
    }

    /// Pays back what the window owes with what the relay read since, as quinn does first with what it credits.
    fn pay(&mut self, reads: &Reads) {
        let paid = *reads.paid.lock().unwrap();
        self.pay_up_to(paid);
    }

    fn pay_up_to(&mut self, paid: u64) {
        self.owed = self.owed.saturating_sub(paid - self.paid);
        self.paid = paid;
    }

    /// The window that `backlogged` streams and the session's other uploads need, from one stream window up to the
    /// most: for k backlogged streams 8 (k + 1) / 7 stream windows. A backlogged stream gives back no credit, and quinn
    /// holds back the credit the others give back until it is an eighth of the window (streams/state.rs:994-995), so
    /// the rest past the k stream windows, less that eighth, is still one whole stream window for the other uploads:
    /// with stream windows of 4 MiB, 9.1 MiB for one such stream, and at the most, 64 MiB, the other uploads keep their
    /// speed beside 13.
    fn wanted(&self, backlogged: usize) -> u64 {
        let UploadWindows { stream, most, .. } = self.sizes;
        match backlogged as u64 {
            0 => stream,
            backlogged => (8 * (backlogged + 1) * stream).div_ceil(7).clamp(stream, most),
        }
    }

    /// The window the session needs: what `backlogged` streams need, and no more than what keeps one whole stream
    /// window free for the session's other uploads past what its streams hold unread, `parked`, and past the eighth of
    /// the window quinn holds back: 8 (parked + stream) / 7, one stream window at the least. With no `parked`, from a
    /// carrier that reports nothing, what `backlogged` streams need.
    fn target(&self, backlogged: usize, parked: Option<u64>) -> u64 {
        let stream = self.sizes.stream;
        let follows = |parked: u64| (8 * (parked.saturating_add(stream))).div_ceil(7).max(stream);
        self.wanted(backlogged).min(parked.map_or(u64::MAX, follows))
    }

    fn raise(&mut self, more: u64, transport: &impl Transport) {
        self.now += more;
        transport.set_upload_window(self.now);
    }

    /// Lowers the window to `to`, which leaves the client free to send what it was granted until reads pay it back.
    /// The reads counted before the carrier lowered pay what was owed before, and from then on only reads that began
    /// after it count.
    fn lower(&mut self, to: u64, transport: &impl Transport, reads: &Reads) {
        if to < self.now {
            transport.set_upload_window(to);
            let paid = reads.paid.lock().unwrap();
            reads.lowerings.fetch_add(1, Ordering::SeqCst);
            self.pay_up_to(*paid);
            drop(paid);
            self.owed += self.now - to;
            self.now = to;
        }
    }
}

/// What the client sent on its streams between two reports of its carrier, at most, for a client that keeps to QUIC:
/// what the datagrams carried past [`DATAGRAM_OVERHEAD`] each, and no more than [`FRAME_PAYLOAD`] for each STREAM
/// frame. The frames make a download harmless: the datagrams that only acknowledge it carry none.
fn sent(now: UploadReceived, before: UploadReceived) -> u64 {
    let datagrams = now.datagrams.saturating_sub(before.datagrams);
    let carried = now.bytes.saturating_sub(before.bytes).saturating_sub(DATAGRAM_OVERHEAD.saturating_mul(datagrams));
    carried.min(FRAME_PAYLOAD.saturating_mul(now.stream_frames.saturating_sub(before.stream_frames)))
}

/// An upper bound of what a session's streams hold that their readers have not read, the control stream's and those
/// of its UDP sockets too: what the carrier says its client sent since the session's connection opened, less what the
/// readers read, never under nothing.
///
/// For a client that keeps to QUIC it is never under what the streams hold of the data the carrier reported. At each
/// look or wake the readers' count is read before the carrier's report, so `read` is at most what the readers had read
/// when the report was made, and `sent` at least what came: what the streams hold then is at most the bound before,
/// plus `sent`, less `read`, and never under nothing. What a stream held that the relay dropped unread, as a stream its
/// client reset, leaves the bound the larger. [`shed`](Self::shed) takes off only what stayed above what the readers
/// that do not wait could hold for [`SHED_AFTER`] looks, and a reader that waits holds nothing it could read: so the
/// bound stays an upper bound unless data a reader cannot read yet, behind a lost packet, stays at every one of those
/// looks. That much is then dropped, and the bound stays under what the streams hold by it, at most until the next
/// time the readers have read everything.
#[derive(Default)]
struct Held {
    bytes: u64,
    /// What the carrier reported at the last look or wake, and what the readers had read then.
    seen: UploadReceived,
    read: u64,
    /// How far the bound was above what the readers that do not wait can hold, at each of the last looks.
    above: [u64; SHED_AFTER],
}

impl Held {
    fn update(&mut self, seen: UploadReceived, read: u64) {
        self.bytes = self.bytes.saturating_add(sent(seen, self.seen)).saturating_sub(read - self.read);
        (self.seen, self.read) = (seen, read);
    }

    /// At a look: drops what stayed above `room`, what the readers that do not wait can hold, for [`SHED_AFTER`] looks
    /// in a row, which is what the bound counted too much, so that it does not grow over a long session.
    fn shed(&mut self, room: u64) {
        self.above.rotate_right(1);
        self.above[0] = self.bytes.saturating_sub(room);
        let stayed = self.above.iter().copied().min().unwrap_or(0);
        self.bytes -= stayed;
        self.above.iter_mut().for_each(|above| *above -= stayed);
    }
}

/// Whether the relay is short of its budget: a session's window waits for room in it, or the sessions hold more than
/// it allows, as WebSocket sessions and UDP queues can.
fn short(metrics: &Metrics, budget: u64) -> bool {
    metrics.held_upload_waiting() > 0 || metrics.held_upload_bytes() > budget
}

/// Counts what the session may hold toward the relay's budget until it is dropped, which gives it back, and looks at
/// its uploads every [`PERIOD`]. It rests, with no timer, while the session holds no socket and counts nothing, until
/// the session takes a socket in or what its carrier holds rises from nothing ([`Transport::held_upload_rose`]).
///
/// Over a carrier with [`Transport::upload_windows`], the session is granted one stream window when the watch starts,
/// which takes nothing from the budget. Past that, its window follows [`Window::target`]: what its backlogged streams
/// need, at once when more turned backlogged and only after [`LOWER_AFTER`] looks with fewer, and, over a carrier that
/// reports what its connection received, no more than what keeps a stream window free beside what its streams that do
/// not wait hold of the [`Held`] bound, a stream window each at most. The count is what the session reserved above one
/// stream window, and a raise takes from the budget what it adds to the count. The session waits for room while the
/// window its backlogged streams need would not fit, whatever its target. The window is lowered to its target at each
/// look it is above it, and at a wake once it is above it by an eighth of a stream window, so that the relay's reads
/// of what the streams held pay the lowering back as a backlog drains. While a lowered window still owes its client,
/// each eighth of a stream window the relay reads wakes the watch, so that an upload that resumes is raised back as it
/// goes.
///
/// While the relay is short of its budget, a session over its share, the budget divided by the sessions that count
/// anything or wait for room, loses sockets and window, and a session at or under its share loses nothing. Over a
/// carrier with windows, it resets the sockets backlogged the longest, one for each stream window it is over, lowers
/// its window toward one stream window and its share, and is closed after [`OVER_PERIODS`] periods still over it; a
/// session that waits takes what fits of one stream window and its share. Over another carrier, it resets the stream
/// that holds the most until it is at or under its share, or, where the carrier cannot tell, one socket backlogged the
/// longest at each look.
///
/// It runs in a task of its own: the session's loop waits on its client to read the control stream before it reads
/// the next request, so a client that reads nothing there would hold the loop, and with it anything done there.
pub(crate) async fn watch<T: Transport, S: Session>(session: Arc<SessionHandle<T, S>>) {
    let (metrics, budget) = (&*session.relay.metrics, session.relay.config.max_held_upload_bytes);
    let (uploads, transport) = (&session.uploads, &*session.transport);
    let reads = &uploads.reads;
    let reset = match session.udp_carrier {
        UdpCarrier::UniStreamRequired => Counter::WsHeldUploadResets,
        _ => Counter::HeldUploadResets,
    };
    let mut holding = Holding { metrics, count: 0, waits: false };
    let mut window = transport.upload_windows().map(Window::new);
    if let Some(window) = &mut window {
        // costs nothing: the first stream window is outside the budget
        window.raise(window.sizes.stream.saturating_sub(window.now), transport);
        reads.takes_ended.store(true, Ordering::Relaxed);
    }
    let mut held = Held::default();
    // the backlogged streams the window is for: as many as at the last look once that is as many or more, and fewer
    // only once that many fewer were backlogged for LOWER_AFTER looks in a row
    let mut backlogged = 0;
    // the looks in a row fewer streams were backlogged, and the periods the session stayed over its share
    let (mut next, mut lowering, mut over) = (Instant::now() + PERIOD, 0, 0);
    loop {
        let resting = !session.watched() && transport.held_upload() == 0 && reads.ended.lock().unwrap().is_empty();
        if holding.count == 0 && !holding.waits && resting {
            tokio::select! {
                () = reads.wake.notified() => {}
                () = transport.held_upload_rose() => {}
            }
            next = Instant::now() + PERIOD;
            continue;
        }
        tokio::select! {
            () = tokio::time::sleep_until(next) => {}
            () = reads.wake.notified() => {}
        }
        #[cfg(test)]
        uploads.looks.fetch_add(1, Ordering::Relaxed);
        let now = Instant::now();
        let ticked = now >= next;
        if ticked {
            transport.follow_path();
        }
        let streams = if ticked { uploads.backlogged() } else { Vec::new() };
        let mut live = streams.iter().filter(|mark| !mark.shed.is_cancelled());
        let (mut periods, live_count) = (0, live.clone().count());
        if ticked {
            (next, periods) = following(next, now);
            lowering = if live_count < backlogged { lowering + 1 } else { 0 };
            if live_count >= backlogged || lowering >= LOWER_AFTER {
                (backlogged, lowering) = (live_count, 0);
            }
        }
        let queued = (UDP_UPLOAD_QUEUED_BYTES_BUDGET - session.upload_budget.available_permits()) as u64;
        let share = || budget / metrics.held_upload_sharing().max(1);

        let Some(window) = &mut window else {
            holding.set(transport.held_upload() + queued);
            let pressed = ticked && short(metrics, budget);
            while pressed && holding.count > share() {
                match transport.reset_largest_holder() {
                    Some(true) => {
                        metrics.count(reset);
                        holding.set(transport.held_upload() + queued);
                    }
                    Some(false) => break,
                    None => {
                        // the socket's task counts its reset where it applies it
                        if let Some(mark) = live.next() {
                            mark.shed.cancel();
                        }
                        break;
                    }
                }
            }
            continue;
        };
        // the readers' count before the carrier's report, which `Held` rests on, and the readers that wait right after
        let read = reads.read.load(Ordering::SeqCst);
        let seen = transport.upload_received();
        let stream = window.sizes.stream;
        let room = || reads.busy.load(Ordering::SeqCst).saturating_mul(stream);
        if let Some(seen) = seen {
            held.update(seen, read);
            if ticked {
                held.shed(room());
            }
        }
        window.pay(reads);
        let ended = std::mem::take(&mut *reads.ended.lock().unwrap());
        if !ended.is_empty() {
            // the window as if the streams that ended held a stream window each, read off once it is lowered to it
            let (streams, gone) = (ended.len(), ended.len() as u64 * stream);
            backlogged = backlogged.saturating_sub(streams);
            let parked = seen.map(|_| held.bytes.saturating_sub(gone).min(room().saturating_sub(gone)));
            window.lower(window.target(backlogged, parked), transport, reads);
            let taken: u64 = ended.into_iter().map(|mut recv| read_off(&mut *recv, reads)).sum();
            reads.busy.fetch_sub(streams as u64, Ordering::SeqCst);
            (held.bytes, held.read) = (held.bytes.saturating_sub(taken), held.read + taken);
            window.pay(reads);
        }
        let parked = seen.map(|_| held.bytes.min(room()));
        let target = window.target(backlogged, parked);
        if (ticked && target < window.now) || target.saturating_add(window.sizes.stream / 8) <= window.now {
            window.lower(target, transport, reads);
        }
        holding.set(window.counted() + queued);
        // A session waits while the window its backlogged streams need does not fit in the budget, whatever its
        // target: raises up to its target that each fit would otherwise take it past its share before it waits, and
        // its own wait would then reset its sockets.
        let wants = window.wanted(backlogged).saturating_sub(window.reserved());
        let mut waits = wants > 0 && !holding.fits(window.costs(wants), budget);
        let short_by = target.saturating_sub(window.reserved());
        if short_by > 0 && !waits {
            waits = !holding.raise(window.costs(short_by), budget);
            if !waits {
                window.raise(short_by, transport);
            }
        }
        holding.wait(waits);
        // after its own raise, so that a session whose raise was just granted does not take its own wait for the
        // relay's
        let pressed = ticked && short(metrics, budget);
        if pressed && waits {
            let fits = target.min(window.sizes.stream + share()).saturating_sub(window.reserved());
            if fits > 0 && holding.raise(window.costs(fits), budget) {
                window.raise(fits, transport);
            }
        }
        let share = share();
        if pressed && window.counted() > share {
            let resets = (window.counted() - share).div_ceil(window.sizes.stream);
            let mut kept = live_count;
            for mark in live.take(usize::try_from(resets).unwrap_or(usize::MAX)) {
                // the socket's task counts its reset where it applies it
                mark.shed.cancel();
                kept -= 1;
            }
            (backlogged, lowering) = (kept, 0);
            window.lower(window.target(kept, parked).min(window.sizes.stream + share), transport, reads);
            over += periods;
            if over >= OVER_PERIODS {
                uploads.over.cancel();
            }
        } else if ticked {
            over = 0;
        }
        reads.owing.store(window.owed > 0, Ordering::Relaxed);
        // quinn grants new credit in eighths of its window too
        let repay = if window.owed > 0 { window.paid.saturating_add(window.sizes.stream / 8) } else { u64::MAX };
        reads.repay_at.store(repay, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;
    use std::sync::atomic::AtomicUsize;

    use anyhow::{bail, Result};
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
    use tokio_util::task::AbortOnDropHandle;

    use super::*;
    use crate::policy::{BasicSession, Slot, SocketKind};
    use crate::relay::Config;
    use crate::tcp::tests::{handle, local, CLIENT};

    const MIB: u64 = 1 << 20;

    /// A carrier with QUIC's windows and no stream, as the watch sees a WebTransport session, the window it was last
    /// set to, for one that reports it, what its connection received, as the test says with
    /// [`received`](Windowed::received), and how often it was told to follow its path.
    struct Windowed(AtomicU64, Option<Mutex<UploadReceived>>, AtomicUsize);

    impl Windowed {
        /// Reports `bytes` more of stream data received, in datagrams that carry 1400 bytes of it each.
        fn received(&self, bytes: u64) {
            let mut received = self.1.as_ref().expect("a carrier that reports").lock().unwrap();
            let datagrams = bytes.div_ceil(1400);
            received.datagrams += datagrams;
            received.bytes += bytes + DATAGRAM_OVERHEAD * datagrams;
            received.stream_frames += datagrams;
        }
    }

    impl Transport for Windowed {
        type Send = DuplexStream;
        type Recv = DuplexStream;

        fn remote_ip(&self) -> IpAddr {
            CLIENT
        }

        async fn close(&self, _code: u32, _reason: &str) {}

        fn send_datagram(&self, _data: Vec<u8>) -> Result<()> {
            bail!("no datagrams")
        }

        async fn control_stream(&self) -> Result<(DuplexStream, DuplexStream)> {
            bail!("no stream")
        }

        async fn open_bi(&self) -> Result<(DuplexStream, DuplexStream)> {
            bail!("no stream")
        }

        async fn open_uni(&self) -> Result<DuplexStream> {
            bail!("no stream")
        }

        async fn open_udp_bi(&self) -> Result<(DuplexStream, DuplexStream)> {
            bail!("no stream")
        }

        async fn recv_datagram(&self) -> Result<Vec<u8>> {
            std::future::pending().await
        }

        async fn accept_uni(&self) -> Result<DuplexStream> {
            std::future::pending().await
        }

        fn upload_windows(&self) -> Option<UploadWindows> {
            Some(UploadWindows { small: MIB, stream: 4 * MIB, most: 64 * MIB })
        }

        fn set_upload_window(&self, bytes: u64) {
            self.0.store(bytes, Ordering::Relaxed);
        }

        fn upload_received(&self) -> Option<UploadReceived> {
            self.1.as_ref().map(|received| *received.lock().unwrap())
        }

        fn follow_path(&self) {
            self.2.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// A session over [`Windowed`] that holds one socket, and no UDP packet queued.
    fn session_with_a_socket(config: Config) -> Arc<SessionHandle<Windowed, BasicSession>> {
        with_a_socket(Windowed(AtomicU64::new(MIB), None, AtomicUsize::new(0)), config)
    }

    /// A session over a [`Windowed`] that reports what its connection received, that holds one socket.
    fn reporting_session(config: Config) -> Arc<SessionHandle<Windowed, BasicSession>> {
        with_a_socket(Windowed(AtomicU64::new(MIB), Some(Mutex::default()), AtomicUsize::new(0)), config)
    }

    fn with_a_socket(transport: Windowed, config: Config) -> Arc<SessionHandle<Windowed, BasicSession>> {
        let (session, _replies) = handle(transport, local(), config);
        session.upload_budget.add_permits(UDP_UPLOAD_QUEUED_BYTES_BUDGET);
        let taken = Arc::new(AtomicUsize::new(0));
        let place = crate::session::Place::new(SocketKind::Tcp, Slot::take(&taken, 1).unwrap());
        session.places.lock().unwrap().insert(1, place);
        session
    }

    /// The client's side of a socket's stream, and what the relay read of it.
    struct Sending {
        client: DuplexStream,
        read: Arc<AtomicU64>,
        sent: u64,
    }

    impl Sending {
        /// Sends `bytes`, and lets the relay read them all, with no time passing.
        async fn all(&mut self, bytes: u64) {
            self.client.write_all(&vec![1; bytes as usize]).await.unwrap();
            self.sent += bytes;
            let (read, sent) = (&self.read, self.sent);
            assert!(at_once(|| read.load(Ordering::Relaxed) == sent).await, "the reader read what was sent");
        }
    }

    /// A stream of `session`'s socket that the relay reads as it comes: the client's side, and the reader's task.
    fn reading(session: &SessionHandle<Windowed, BasicSession>) -> (Sending, AbortOnDropHandle<()>) {
        let (client, stream) = tokio::io::duplex(64 * 1024);
        let mut stream = session.uploads.watch(stream);
        let read = Arc::new(AtomicU64::new(0));
        let reading = read.clone();
        let reader = AbortOnDropHandle::new(tokio::spawn(async move {
            let mut buf = vec![0; 64 * 1024];
            while let Ok(n @ 1..) = stream.read(&mut buf).await {
                reading.fetch_add(n as u64, Ordering::Relaxed);
            }
        }));
        (Sending { client, read, sent: 0 }, reader)
    }

    /// Lets the other tasks run until `done` holds, with no time passing, for many turns at most: whether it held.
    async fn at_once(done: impl Fn() -> bool) -> bool {
        for _ in 0..10_000 {
            if done() {
                return true;
            }
            tokio::task::yield_now().await;
        }
        false
    }

    /// The window the relay grants for `backlogged` streams that hold a stream window each.
    fn wanted(backlogged: u64) -> u64 {
        (8 * (backlogged + 1) * 4 * MIB).div_ceil(7).min(64 * MIB)
    }

    /// A stream of a socket of `session` whose relay side reads 64 KiB every 50 ms, 1.25 MiB/s, as a destination that
    /// reads slowly or a policy that paces leaves it, and whose client keeps its stream window of 4 MiB full until it
    /// stops, and reports to the carrier what it sends as it sends it.
    struct Paced {
        stop: Arc<AtomicBool>,
        sent: Arc<AtomicU64>,
        read: Arc<AtomicU64>,
        _tasks: [AbortOnDropHandle<()>; 2],
    }

    impl Paced {
        fn new(session: &Arc<SessionHandle<Windowed, BasicSession>>) -> Self {
            let (mut client, stream) = tokio::io::duplex(4 * MIB as usize);
            let mut stream = session.uploads.watch(stream);
            let (stop, sent, read) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicU64::new(0)), Arc::default());
            let (stopping, sending, reading): (_, _, Arc<AtomicU64>) = (stop.clone(), sent.clone(), Arc::clone(&read));
            let carrier = session.clone();
            let client = tokio::spawn(async move {
                let chunk = vec![1; 64 * 1024];
                while !stopping.load(Ordering::Relaxed) {
                    carrier.transport.received(chunk.len() as u64);
                    sending.fetch_add(chunk.len() as u64, Ordering::Relaxed);
                    client.write_all(&chunk).await.unwrap();
                }
                std::future::pending::<()>().await;
            });
            let reader = tokio::spawn(async move {
                let mut buf = vec![0; 64 * 1024];
                while let Ok(n @ 1..) = stream.read(&mut buf).await {
                    reading.fetch_add(n as u64, Ordering::Relaxed);
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            });
            Self { stop, sent, read, _tasks: [client, reader].map(AbortOnDropHandle::new) }
        }

        /// Stops the client, and waits until the relay read all it sent.
        async fn stop_and_drain(&self) {
            self.stop.store(true, Ordering::Relaxed);
            while self.read.load(Ordering::Relaxed) < self.sent.load(Ordering::Relaxed) {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_session_with_a_socket_follows_its_path_once_a_period() {
        let session = session_with_a_socket(Config::default());
        let _watching = AbortOnDropHandle::new(tokio::spawn(watch(session.clone())));
        tokio::time::sleep(10 * PERIOD + PERIOD / 2).await;
        assert_eq!(session.transport.2.load(Ordering::Relaxed), 10);
    }

    // Full frames count what their datagrams carried. A download's acknowledgements, which carry no STREAM frame, count
    // nothing: as many as here would leave a window that never follows its backlog down. Beside small writes they count
    // with them, up to 1472 bytes for each write.
    #[test]
    fn what_a_client_sent_counts_no_acknowledgement_past_1472_bytes_for_each_stream_frame() {
        let before = UploadReceived::new(10, 5_000, 7);
        let sent = |datagrams: u64, carried: u64, frames: u64| {
            sent(UploadReceived::new(10 + datagrams, 5_000 + 26 * datagrams + carried, 7 + frames), before)
        };
        assert_eq!(sent(375, 526_600, 370), 526_600, "an upload");
        assert_eq!(sent(5_000, 73_000, 0), 0, "a download");
        assert_eq!(sent(100, 10_300, 100), 10_300, "small writes");
        assert_eq!(sent(3_600, 63_000, 10), 10 * 1472, "small writes beside a download");
    }

    // Once the readers read what a backlog held, the window has followed it down as it drained, and the relay's reads
    // of it paid the lowerings back. Here three streams paced at 1.25 MiB/s were granted the 18.3 MiB of 3 full ones,
    // and their client stops on one after the other. While another still uploads, its reads pay back what the window
    // was lowered by. The last one alone pays back a seventh less than its window fell by, 8/7 of what it held, and the
    // reads before the first look after its client stopped pay nothing back: what stays counted is 2/7 of a stream
    // window and at most that look's reads, 1.5 MiB, where the window granted for one such stream until its client
    // uploads that much again kept 5.1 MiB.
    #[tokio::test(start_paused = true)]
    async fn streams_whose_client_stops_one_after_the_other_give_their_window_back_as_they_drain() {
        let session = reporting_session(Config::default());
        let held = || session.relay.metrics.held_upload_bytes();
        let _watching = AbortOnDropHandle::new(tokio::spawn(watch(session.clone())));
        let streams = [(); 3].map(|()| Paced::new(&session));
        tokio::time::sleep(4 * PERIOD).await;
        assert!(held() >= wanted(3) - 4 * MIB - 3 * 64 * 1024 * 8 / 7, "the backlog counts {}", held());

        for stream in &streams {
            stream.stop_and_drain().await;
        }
        tokio::time::sleep((LOWER_AFTER + SHED_AFTER as u32 + 2) * PERIOD).await;
        let stays = 2 * 4 * MIB / 7 + 6 * 64 * 1024 + 2 * 64 * 1024;
        assert!(held() <= stays, "{} bytes stay counted, over {stays}", held());
    }

    // A backlog that held little is granted little: what keeps a stream window free beside what its streams hold, not
    // the window of full streams. Here 13 streams whose destination stopped reading hold 256 KiB each, and count 4.3
    // MiB where full ones count 60 MiB. Once their destinations read it all at once, before any look, nothing paid the
    // window back, and what it was granted, a seventh of a stream window and 8/7 of what the streams held, stays
    // counted.
    #[tokio::test(start_paused = true)]
    async fn a_backlog_that_held_little_is_granted_little_and_that_little_stays_counted() {
        const HELD: u64 = 256 * 1024;
        let session = reporting_session(Config::default());
        let held = || session.relay.metrics.held_upload_bytes();
        let _watching = AbortOnDropHandle::new(tokio::spawn(watch(session.clone())));
        let mut streams = Vec::new();
        for _ in 0..13 {
            let (mut client, stream) = tokio::io::duplex(4 * MIB as usize);
            session.transport.received(HELD);
            client.write_all(&vec![1; HELD as usize]).await.unwrap();
            streams.push((client, session.uploads.watch(stream)));
        }
        tokio::time::sleep(3 * PERIOD).await;
        let granted = (8 * (13 * HELD + 4 * MIB)).div_ceil(7) - 4 * MIB;
        assert_eq!(held(), granted, "what 13 streams of 256 KiB count");

        let read = |(client, mut stream): (DuplexStream, Watched<DuplexStream>)| {
            AbortOnDropHandle::new(tokio::spawn(async move {
                let _client = client;
                tokio::io::copy(&mut stream, &mut tokio::io::sink()).await.unwrap();
            }))
        };
        let _readers: Vec<_> = streams.into_iter().map(read).collect();
        tokio::time::sleep((LOWER_AFTER + SHED_AFTER as u32 + 2) * PERIOD).await;
        assert_eq!(held(), granted, "what stays counted once the streams were read");
    }

    // A backlogged stream that ends with what it holds unread, as one whose socket ended behind a destination that
    // stopped reading, goes to the watch, which lowers the window by what the stream needed before it reads the stream
    // off: the read pays the lowering back, and what stays counted is a seventh of a stream window and one more, 8/7 of
    // a stream window less the stream window read, 1.1 MiB. Read off before the lowering, or not at all, the stream
    // would leave the 5.1 MiB granted for it counted. The same holds over a carrier that reports nothing.
    #[tokio::test(start_paused = true)]
    async fn a_backlogged_stream_that_ends_is_read_off_once_the_window_was_lowered_for_it() {
        for reports in [true, false] {
            let session = match reports {
                true => reporting_session(Config::default()),
                false => session_with_a_socket(Config::default()),
            };
            let window = || session.transport.0.load(Ordering::Relaxed);
            let held = || session.relay.metrics.held_upload_bytes();
            let (mut client, stream) = tokio::io::duplex(4 * MIB as usize);
            let stuck = session.uploads.watch(stream);
            if reports {
                session.transport.received(4 * MIB);
            }
            client.write_all(&vec![1; 4 * MIB as usize]).await.unwrap();
            let _watching = AbortOnDropHandle::new(tokio::spawn(watch(session.clone())));
            tokio::time::sleep(3 * PERIOD).await;
            assert_eq!((window(), held()), (wanted(1), wanted(1) - 4 * MIB), "reports {reports}");

            // its socket's task ends
            drop(stuck);
            assert!(at_once(|| held() == wanted(1) - 8 * MIB).await, "reports {reports}: {} bytes counted", held());
            assert_eq!(window(), 4 * MIB, "reports {reports}");
        }
    }

    // Data the carrier counts before its reader can take it, as data that came behind a lost packet, never lowers the
    // window under what the session's backlogged streams need: here a full stream whose destination stopped reading,
    // beside a stream read as it comes whose data the carrier reports a look before its reader takes it, again and
    // again. A reader that waits holds nothing it can read, but what it reads at the next look was in the bound all
    // along.
    #[tokio::test(start_paused = true)]
    async fn data_counted_before_its_reader_can_take_it_never_lowers_the_window_beside_a_stuck_stream() {
        let session = reporting_session(Config::default());
        let window = || session.transport.0.load(Ordering::Relaxed);
        let (mut stuck_client, stuck) = tokio::io::duplex(4 * MIB as usize);
        let _stuck = session.uploads.watch(stuck);
        session.transport.received(4 * MIB);
        stuck_client.write_all(&vec![1; 4 * MIB as usize]).await.unwrap();
        let (mut send, _reading) = reading(&session);
        let _watching = AbortOnDropHandle::new(tokio::spawn(watch(session.clone())));
        // half a period off the looks, so that one look comes between each step and the next
        tokio::time::sleep(3 * PERIOD + PERIOD / 2).await;
        assert_eq!(window(), wanted(1));

        for round in 0..2 * SHED_AFTER {
            // what came after a lost packet, which the reader cannot take until the packet comes again
            session.transport.received(MIB);
            tokio::time::sleep(PERIOD).await;
            assert_eq!(window(), wanted(1), "round {round}, while the reader waits");
            send.client.write_all(&vec![1; MIB as usize]).await.unwrap();
            send.sent += MIB;
            let (read, sent) = (&send.read, send.sent);
            assert!(at_once(|| read.load(Ordering::Relaxed) == sent).await, "the reader read what was sent");
            tokio::time::sleep(PERIOD).await;
            assert_eq!(window(), wanted(1), "round {round}, once the reader took it");
        }
    }

    // Data that waits behind a lost packet for longer, as when the packet's retransmission is lost too on a long path,
    // stays in the bound for SHED_AFTER looks: here 3 MiB waits 6 periods beside a full stream whose destination
    // stopped reading, and once its reader takes it the window is still what the backlog needs. Dropped from the bound
    // after 4 looks, the 3 MiB would count as read twice, and the window would stay 3.4 MiB lower for as long as the
    // stuck stream holds its backlog, leaving the other uploads 1 MiB beside it.
    #[tokio::test(start_paused = true)]
    async fn data_that_waits_6_periods_behind_a_lost_packet_never_lowers_the_window_beside_a_stuck_stream() {
        let session = reporting_session(Config::default());
        let window = || session.transport.0.load(Ordering::Relaxed);
        let (mut stuck_client, stuck) = tokio::io::duplex(4 * MIB as usize);
        let _stuck = session.uploads.watch(stuck);
        session.transport.received(4 * MIB);
        stuck_client.write_all(&vec![1; 4 * MIB as usize]).await.unwrap();
        let (mut send, _reading) = reading(&session);
        let _watching = AbortOnDropHandle::new(tokio::spawn(watch(session.clone())));
        // half a period off the looks, so that each sleep of a period takes one look
        tokio::time::sleep(3 * PERIOD + PERIOD / 2).await;
        assert_eq!(window(), wanted(1));

        session.transport.received(3 * MIB);
        for period in 0..6 {
            tokio::time::sleep(PERIOD).await;
            assert_eq!(window(), wanted(1), "period {period}, while the reader waits");
        }
        send.all(3 * MIB).await;
        for period in 0..2 * SHED_AFTER {
            tokio::time::sleep(PERIOD).await;
            assert_eq!(window(), wanted(1), "period {period}, once the reader took it");
        }
    }

    // A WebTransport session that holds no socket costs the relay no timer, however long it lasts and whatever its
    // client sends on the control stream. A socket wakes its watch, which looks each period from then on.
    #[tokio::test(start_paused = true)]
    async fn a_session_with_windows_and_no_socket_takes_no_look_until_it_takes_a_socket() {
        let carrier = Windowed(AtomicU64::new(MIB), None, AtomicUsize::new(0));
        let (session, _replies) = handle(carrier, local(), Config::default());
        let looks = || session.uploads.looks.load(Ordering::Relaxed);
        let _watching = AbortOnDropHandle::new(tokio::spawn(watch(session.clone())));
        let mut control = session.uploads.count(&[1; 64 * 1024][..]);
        tokio::io::copy(&mut control, &mut tokio::io::sink()).await.unwrap();
        tokio::time::sleep(20 * PERIOD).await;
        assert_eq!(looks(), 0);

        let taken = Arc::new(AtomicUsize::new(0));
        let place = crate::session::Place::new(SocketKind::Tcp, Slot::take(&taken, 1).unwrap());
        session.places.lock().unwrap().insert(1, place);
        session.uploads.wake();
        tokio::time::sleep(10 * PERIOD + PERIOD / 2).await;
        assert_eq!(looks(), 10);
    }

    // A session is granted one stream window when its watch starts, before it uploads anything and with no look, and
    // that counts nothing toward the budget. An upload that stops never has the window lowered under it.
    #[tokio::test(start_paused = true)]
    async fn a_session_is_granted_a_stream_window_at_admission_and_is_never_lowered_under_it() {
        let session = session_with_a_socket(Config::default());
        let window = || session.transport.0.load(Ordering::Relaxed);
        let (mut send, _reading) = reading(&session);
        let _watching = AbortOnDropHandle::new(tokio::spawn(watch(session.clone())));
        assert!(at_once(|| window() == 4 * MIB).await, "the session was granted {} bytes", window());
        let metrics = &session.relay.metrics;
        assert_eq!((session.uploads.looks.load(Ordering::Relaxed), metrics.held_upload_bytes()), (0, 0));

        send.all(2 * MIB).await;
        tokio::time::sleep((LOWER_AFTER + 2) * PERIOD).await;
        assert_eq!((window(), metrics.held_upload_bytes()), (4 * MIB, 0), "the window of an upload that stopped");
    }

    /// A stream with one read: it takes its bytes, as quinn credits a read, says so, then blocks its thread until it is
    /// released, before its count.
    struct Handed(Option<(std::sync::mpsc::Sender<()>, std::sync::mpsc::Receiver<()>)>);

    impl AsyncRead for Handed {
        fn poll_read(mut self: Pin<&mut Self>, _: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
            let Some((taken, hold)) = self.0.take() else { return Poll::Pending };
            buf.put_slice(&vec![1; buf.remaining()]);
            let _ = taken.send(());
            let _ = hold.recv();
            Poll::Ready(Ok(()))
        }
    }

    // A read that quinn credited before a lowering, and that the relay counts after it, paid what was owed before the
    // lowering, not the debt the lowering left: the session keeps all of that reserved. Here the read takes its bytes
    // while the window is the 9.1 MiB of a stream nothing reads, and is counted once that stream went and the window
    // was lowered to a stream window. Another stream nothing reads then wants 9.1 MiB again, which what the session
    // reserved covers whole: no raise.
    #[tokio::test(start_paused = true)]
    async fn a_read_counted_after_a_lowering_it_began_before_pays_nothing_of_its_debt() {
        const CHUNK: usize = 64 * 1024;
        let session = session_with_a_socket(Config::default());
        let window = || session.transport.0.load(Ordering::Relaxed);
        let _watching = AbortOnDropHandle::new(tokio::spawn(watch(session.clone())));
        let (_first_client, unread) = tokio::io::duplex(CHUNK);
        let first = session.uploads.watch(unread);
        tokio::time::sleep(3 * PERIOD).await;
        assert_eq!(window(), wanted(1), "the stream nothing reads was not raised for");

        // on a thread of its own, since the read blocks between taking its bytes and its count
        let ((taken, took), (release, hold)) = (std::sync::mpsc::channel(), std::sync::mpsc::channel());
        let mut stream = session.uploads.watch(Handed(Some((taken, hold))));
        let reader = std::thread::spawn(move || {
            let (mut cx, mut buf) = (Context::from_waker(Waker::noop()), vec![0; CHUNK]);
            while Pin::new(&mut stream).poll_read(&mut cx, &mut ReadBuf::new(&mut buf)).is_ready() {}
            stream
        });
        took.recv().unwrap();
        drop(first);
        assert!(at_once(|| window() == 4 * MIB).await, "the window was not lowered");
        release.send(()).unwrap();
        let _stream = reader.join().unwrap();
        tokio::time::sleep(2 * PERIOD).await;
        let (_client, unread) = tokio::io::duplex(CHUNK);
        let _unread = session.uploads.watch(unread);
        tokio::time::sleep(3 * PERIOD).await;
        assert_eq!(window(), 4 * MIB, "a raise past what the session reserved, {} bytes", wanted(1));
        assert_eq!(session.relay.metrics.held_upload_bytes(), wanted(1) - 4 * MIB);
    }

    // A session's first stream window is outside the budget: one that reserved no more than that, as one upload leaves
    // it, counts nothing and shares none of the budget, so it is never over its share or closed for it, however long
    // the relay stays short. Its window stays one stream window once its upload stopped.
    #[tokio::test(start_paused = true)]
    async fn a_session_with_a_stream_window_reserved_counts_nothing_and_is_never_closed() {
        let session = session_with_a_socket(Config { max_held_upload_bytes: 4 * MIB, ..Config::default() });
        let window = || session.transport.0.load(Ordering::Relaxed);
        let (mut send, _reading) = reading(&session);
        let _watching = AbortOnDropHandle::new(tokio::spawn(watch(session.clone())));
        send.all(2 * MIB).await;
        assert!(at_once(|| window() == 4 * MIB).await, "the upload was granted a stream window");

        // another session waits for room: the relay is short of its budget
        let metrics = &session.relay.metrics;
        metrics.hold((0, false), (0, true), None);
        tokio::time::sleep(2 * OVER_PERIODS * PERIOD).await;
        assert!(!session.uploads.over.is_cancelled(), "the session was closed");
        assert_eq!((window(), metrics.held_upload_bytes(), metrics.held_upload_sharing()), (4 * MIB, 0, 1));
        metrics.hold((0, true), (0, false), None);
    }

    // A session over its share while the relay is short of its budget, with more than a stream window reserved, is
    // closed once it stayed over it for 3 seconds of its periods, however late its looks come: here each comes 100 ms
    // late, as on a busy relay. Its window was granted for a backlogged stream, whose socket it resets first, and the
    // relay cannot take it back.
    #[tokio::test(start_paused = true)]
    async fn a_session_over_its_share_is_closed_after_3_seconds_however_late_its_looks_come() {
        let session = session_with_a_socket(Config { max_held_upload_bytes: 8 * MIB, ..Config::default() });
        let window = || session.transport.0.load(Ordering::Relaxed);
        // a stream that nothing reads, backlogged from the second look on
        let (_client, stream) = tokio::io::duplex(64 * 1024);
        let held = session.uploads.watch(stream);
        let _watching = AbortOnDropHandle::new(tokio::spawn(watch(session.clone())));
        let granted = (8 * 2 * 4 * MIB).div_ceil(7);
        tokio::time::sleep(3 * PERIOD).await;
        let metrics = &session.relay.metrics;
        assert_eq!((window(), metrics.held_upload_bytes()), (granted, granted - 4 * MIB));

        // another session waits for room: the relay is short of its budget, and the share is 4 MiB
        metrics.hold((0, false), (0, true), None);
        let short = Instant::now();
        while !session.uploads.over.is_cancelled() {
            assert!(short.elapsed() < 2 * OVER_PERIODS * PERIOD, "the session was not closed");
            tokio::time::advance(PERIOD + Duration::from_millis(100)).await;
            at_once(|| false).await;
        }
        let took = short.elapsed();
        let soonest = (OVER_PERIODS - 1) * PERIOD;
        let latest = OVER_PERIODS * PERIOD + PERIOD + Duration::from_millis(100);
        assert!((soonest..=latest).contains(&took), "the session was closed {took:?} after the relay was short");
        assert!(held.shed().is_cancelled(), "the backlogged stream's socket was not reset");
        assert_eq!((window(), metrics.held_upload_bytes()), (4 * MIB, granted - 4 * MIB));
        metrics.hold((0, true), (0, false), None);
    }

    // Up to one stream window a raise takes nothing from the budget, so the one at admission never waits, also while
    // the relay counts more than its budget, as WebSocket sessions can make it: an upload has its stream window at
    // once. A raise past that, for a stream nothing reads, waits.
    #[tokio::test(start_paused = true)]
    async fn the_stream_window_of_admission_never_waits_also_while_the_relay_counts_more_than_its_budget() {
        let session = session_with_a_socket(Config { max_held_upload_bytes: 4 * MIB, ..Config::default() });
        let window = || session.transport.0.load(Ordering::Relaxed);
        let metrics = &session.relay.metrics;
        metrics.hold((0, false), (5 * MIB, false), None);
        let (mut send, _reading) = reading(&session);
        let _watching = AbortOnDropHandle::new(tokio::spawn(watch(session.clone())));
        send.all(MIB / 2).await;
        assert!(at_once(|| window() == 4 * MIB).await, "the session was not granted a stream window at once");
        assert_eq!((metrics.held_upload_bytes(), metrics.held_upload_waiting()), (5 * MIB, 0));

        let (_client, stream) = tokio::io::duplex(64 * 1024);
        let _held = session.uploads.watch(stream);
        tokio::time::sleep(3 * PERIOD).await;
        assert_eq!((window(), metrics.held_upload_bytes(), metrics.held_upload_waiting()), (4 * MIB, 5 * MIB, 1));
        metrics.hold((5 * MIB, false), (0, false), None);
    }

    // What a session counts is what it reserved, its window and what a lowering left it owing its client, above one
    // stream window: a window lowered to one stream window takes nothing back while the client may still send what it
    // was granted. Here 13 streams nothing read had the window grown to 64 MiB before their client reset them. An
    // upload that resumes takes no raise, since what the session reserved covers it, and while the relay is short of
    // its budget the session is over its share and is closed.
    #[tokio::test(start_paused = true)]
    async fn a_session_that_owes_its_client_a_large_window_counts_it_and_is_closed_over_its_share() {
        let session = session_with_a_socket(Config { max_held_upload_bytes: 64 * MIB, ..Config::default() });
        let window = || session.transport.0.load(Ordering::Relaxed);
        let metrics = &session.relay.metrics;
        let streams = (0..13).map(|_| tokio::io::duplex(64 * 1024));
        let held: Vec<_> = streams.map(|(client, stream)| (client, session.uploads.watch(stream))).collect();
        let _watching = AbortOnDropHandle::new(tokio::spawn(watch(session.clone())));
        tokio::time::sleep(3 * PERIOD).await;
        assert_eq!((window(), metrics.held_upload_bytes()), (64 * MIB, 60 * MIB));

        // their sockets' tasks end and drop their streams
        drop(held);
        tokio::time::sleep((LOWER_AFTER + 1) * PERIOD).await;
        assert_eq!((window(), metrics.held_upload_bytes()), (4 * MIB, 60 * MIB), "the window owes its client 60 MiB");
        let (mut send, _reading) = reading(&session);
        send.all(MIB / 2).await;
        tokio::time::sleep(2 * PERIOD).await;
        assert_eq!((window(), metrics.held_upload_bytes()), (4 * MIB, 60 * MIB - MIB / 2), "what the read paid back");

        // another session waits for room: the relay is short of its budget, and the share is 32 MiB
        metrics.hold((0, false), (0, true), None);
        let short = Instant::now();
        while !session.uploads.over.is_cancelled() {
            assert!(short.elapsed() < 2 * OVER_PERIODS * PERIOD, "the session was not closed");
            tokio::time::advance(PERIOD).await;
            at_once(|| false).await;
        }
        let took = short.elapsed();
        let (soonest, latest) = ((OVER_PERIODS - 1) * PERIOD, (OVER_PERIODS + 1) * PERIOD);
        assert!((soonest..=latest).contains(&took), "the session was closed {took:?} after the relay was short");
        metrics.hold((0, true), (0, false), None);
    }
}
