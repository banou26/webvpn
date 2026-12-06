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
use crate::transport::{Transport, UploadWindows};

/// How often a session looks at its uploads. A stream counts as backlogged once its reader went a whole period
/// without waiting for data, so at the second look after its last wait at the latest. Over WebTransport the session's
/// window grows for such a stream only then, and until then the stream holds window the session's other uploads need:
/// two periods of 300 ms keep that wait short.
pub(crate) const PERIOD: Duration = Duration::from_millis(300);

/// The looks in a row a session's uploads need less than its window before it is lowered, so that an upload that
/// pauses between two bursts keeps its window.
pub(crate) const LOWER_AFTER: u32 = 4;

/// The periods in a row a session that reserved more than one stream window may stay over its share of the budget
/// while the relay is short of it, before it is closed. The sockets it resets are read off as they go, which counts at
/// its next look, and what its window still owes its client is paid back as the client sends more: 3 seconds let a
/// client that sends at least that much in that time keep its session, and close one that sends nothing more, whose
/// window the relay can never take back.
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
    /// Cancelled when the session stayed over its share of the budget, with more than one stream window reserved, for
    /// [`OVER_PERIODS`] periods in a row, which closes it.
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
    /// The lowerings of the session's window so far. The watch adds one with `paid` locked, once the carrier lowered.
    lowerings: AtomicU64,
    /// The bytes of the sockets' streams the readers read.
    uploaded: AtomicU64,
    /// Where `uploaded` wakes the watch: past it, an upload started that the session's window may be too small for.
    wake_at: AtomicU64,
    /// Where `paid` wakes the watch while the session's window owes its client: what the relay read since paid part of
    /// the debt, which grants the client nothing, so an upload that resumed is raised back as it goes.
    repay_at: AtomicU64,
    /// Set while the session's window owes its client what a lowering left it, which only the relay's reads pay back.
    owing: AtomicBool,
    wake: Notify,
}

impl Default for Reads {
    fn default() -> Self {
        let (none, never) = (|| AtomicU64::new(0), || AtomicU64::new(u64::MAX));
        let (paid, owing, wake) = (Mutex::new(0), AtomicBool::new(false), Notify::new());
        Self { paid, lowerings: none(), uploaded: none(), wake_at: never(), repay_at: never(), owing, wake }
    }
}

impl Reads {
    /// Counts a read of `bytes`, before which the readers loaded `lowerings`.
    fn add(&self, bytes: usize, upload: bool, lowerings: u64) {
        let bytes = bytes as u64;
        let paid = {
            let mut paid = self.paid.lock().unwrap();
            if self.lowerings.load(Ordering::SeqCst) == lowerings {
                *paid += bytes;
            }
            *paid
        };
        let paid = paid >= self.repay_at.load(Ordering::Relaxed);
        if paid {
            self.repay_at.store(u64::MAX, Ordering::Relaxed);
        }
        let started =
            upload && self.uploaded.fetch_add(bytes, Ordering::Relaxed) + bytes >= self.wake_at.load(Ordering::Relaxed);
        if started {
            self.wake_at.store(u64::MAX, Ordering::Relaxed);
        }
        if paid || started {
            self.wake.notify_one();
        }
    }
}

impl Uploads {
    /// Wakes the watch from its rest: the session took a socket in.
    pub(crate) fn wake(&self) {
        self.reads.wake.notify_one();
    }

    /// `recv`, the stream of a TCP socket or an IP tunnel, whose reader the watch follows.
    pub(crate) fn watch<R: AsyncRead + Unpin>(&self, recv: R) -> Watched<R> {
        let mark = Arc::new(Mark::default());
        self.streams.lock().unwrap().push(Arc::downgrade(&mark));
        Watched { recv, mark: Some(mark), reads: self.reads.clone(), upload: true }
    }

    /// `recv`, whose reads the watch counts: a UDP socket's upload, whose reader never stops for long, or with
    /// `upload` false the control stream.
    pub(crate) fn count<R: AsyncRead + Unpin>(&self, recv: R, upload: bool) -> Watched<R> {
        Watched { recv, mark: None, reads: self.reads.clone(), upload }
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

/// A reader of a client's upload that counts what it reads, and for a socket's stream notes in its mark each time it
/// waits for data, and once it read the end.
pub(crate) struct Watched<R: AsyncRead + Unpin> {
    recv: R,
    mark: Option<Arc<Mark>>,
    reads: Arc<Reads>,
    /// Whether its reads are a socket's upload, rather than the control stream's.
    upload: bool,
}

impl<R: AsyncRead + Unpin> Watched<R> {
    /// Cancelled when the session resets the socket to hold less: its task then resets it.
    pub(crate) fn shed(&self) -> CancellationToken {
        self.mark.as_ref().map_or_else(CancellationToken::new, |mark| mark.shed.clone())
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for Watched<R> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let (room, filled) = (buf.remaining(), buf.filled().len());
        let lowerings = self.reads.lowerings.load(Ordering::SeqCst);
        let read = Pin::new(&mut self.recv).poll_read(cx, buf);
        let taken = buf.filled().len() - filled;
        if let Some(mark) = &self.mark {
            // a reader that waited since the period began waited during it, however late its data came
            let waited = mark.waiting.swap(read.is_pending(), Ordering::Relaxed);
            if waited || read.is_pending() {
                mark.waited.store(true, Ordering::Relaxed);
            }
            let ended = match &read {
                Poll::Ready(Ok(())) => room > 0 && taken == 0,
                Poll::Ready(Err(_)) => true,
                Poll::Pending => false,
            };
            if ended {
                mark.ended.store(true, Ordering::Relaxed);
            }
        }
        if taken > 0 {
            self.reads.add(taken, self.upload, lowerings);
        }
        read
    }
}

/// Dropped once its socket was reset, or while the session's window owes its client, it first reads off what its
/// stream holds, without waiting, so that it counts as read. quinn gives the client the same credit for what a dropped
/// stream held, but only what the relay reads pays back what a lowered window owes.
impl<R: AsyncRead + Unpin> Drop for Watched<R> {
    fn drop(&mut self) {
        let shed = self.mark.as_ref().is_some_and(|mark| mark.shed.is_cancelled());
        if !shed && !self.reads.owing.load(Ordering::Relaxed) {
            return;
        }
        let (mut cx, mut buf) = (Context::from_waker(Waker::noop()), vec![0; 64 * 1024]);
        loop {
            let mut read = ReadBuf::new(&mut buf);
            let lowerings = self.reads.lowerings.load(Ordering::SeqCst);
            match Pin::new(&mut self.recv).poll_read(&mut cx, &mut read) {
                Poll::Ready(Ok(())) if !read.filled().is_empty() => {
                    self.reads.add(read.filled().len(), false, lowerings);
                }
                _ => return,
            }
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
/// - `now` is quinn's receive window: the relay alone sets it, from the small window the endpoint grants.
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

    /// What counts toward the budget: what is reserved above one stream window. The session's first stream window, the
    /// small one it starts with and the rest it is granted once it uploads, stays outside the budget.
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

    /// The window that `backlogged` streams and the session's other uploads need, from the small window up to the
    /// most: one stream window for an upload, and for k backlogged streams 8 (k + 1) / 7 stream windows. A backlogged
    /// stream gives back no credit, and quinn holds back the credit the others give back until it is an eighth of the
    /// window (streams/state.rs:994-995), so the rest past the k stream windows, less that eighth, is still one whole
    /// stream window for the other uploads: with stream windows of 4 MiB, 9.1 MiB for one such stream, and at the most,
    /// 64 MiB, the other uploads keep their speed beside 13.
    fn wanted(&self, backlogged: usize, uploading: bool) -> u64 {
        let UploadWindows { small, stream, most } = self.sizes;
        let wanted = match (backlogged as u64, uploading) {
            (0, false) => small,
            (0, true) => stream,
            (backlogged, _) => (8 * (backlogged + 1) * stream).div_ceil(7),
        };
        wanted.clamp(small, most)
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

/// Whether the relay is short of its budget: a session's window waits for room in it, or the sessions hold more than
/// it allows, as WebSocket sessions and UDP queues can.
fn short(metrics: &Metrics, budget: u64) -> bool {
    metrics.held_upload_waiting() > 0 || metrics.held_upload_bytes() > budget
}

/// Counts what the session may hold toward the relay's budget until it is dropped, which gives it back, and looks at
/// its uploads every [`PERIOD`]. It rests, with no timer, while the session holds no socket and counts nothing, until
/// the session takes a socket in or what its carrier holds rises from nothing ([`Transport::held_upload_rose`]).
///
/// Over a carrier with [`Transport::upload_windows`], the session holds its small window until its uploads need more:
/// at once when its sockets' streams read a quarter of the small window within a period, and at each look for the
/// streams that turned backlogged. The count is what the session reserved above one stream window, and a raise takes
/// from the budget what it adds to the count: nothing up to one stream window, so that raise never waits. A raise
/// that does not fit waits. When its uploads needed less for [`LOWER_AFTER`] looks, the window is lowered, which gives
/// the budget back as the relay reads. While a lowered window still owes its client, each eighth of a stream window the
/// relay reads wakes the watch, so that an upload that resumes is raised back as it goes.
///
/// While the relay is short of its budget, a session over its share, the budget divided by the sessions that count
/// anything or wait for room, loses sockets and window, and a session at or under its share loses nothing. Over a
/// carrier with windows, it resets the sockets backlogged the longest, one for each stream window it is over, lowers
/// its window toward one stream window and its share, and is closed after [`OVER_PERIODS`] periods still over it with
/// more than one stream window reserved; a session that waits takes what fits of one stream window and its share. Over
/// another carrier, it resets the stream that holds the most until it is at or under its share, or, where the carrier
/// cannot tell, one socket backlogged the longest at each look.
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
    let starts = window.as_ref().map_or(u64::MAX, |window| window.sizes.small / 4);
    // what the readers had read of the sockets' streams at the last period's end
    let mut uploaded = 0;
    // the streams not reset yet that were backlogged at the last period's end
    let mut backlogged = 0;
    // the looks in a row the session's uploads needed less than its window, and the periods it stayed over its share
    let (mut next, mut lowering, mut over) = (Instant::now() + PERIOD, 0, 0);
    loop {
        let started = reads.uploaded.load(Ordering::Relaxed) - uploaded >= starts;
        reads.wake_at.store(if started { u64::MAX } else { uploaded.saturating_add(starts) }, Ordering::Relaxed);
        if holding.count == 0 && !holding.waits && !session.watched() && transport.held_upload() == 0 {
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
        let streams = if ticked { uploads.backlogged() } else { Vec::new() };
        let mut live = streams.iter().filter(|mark| !mark.shed.is_cancelled());
        let total = reads.uploaded.load(Ordering::Relaxed);
        let uploading = total - uploaded >= starts;
        let mut periods = 0;
        if ticked {
            (next, periods) = following(next, now);
            backlogged = live.clone().count();
            uploaded = total;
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
        window.pay(reads);
        let wanted = window.wanted(backlogged, uploading);
        if ticked {
            lowering = if wanted < window.now { lowering + 1 } else { 0 };
            if lowering >= LOWER_AFTER {
                window.lower(wanted, transport, reads);
            }
        }
        holding.set(window.counted() + queued);
        let short_by = wanted.saturating_sub(window.reserved());
        let waits = short_by > 0 && !holding.raise(window.costs(short_by), budget);
        if short_by > 0 && !waits {
            window.raise(short_by, transport);
        }
        holding.wait(waits);
        // after its own raise, so that a session whose raise was just granted does not take its own wait for the
        // relay's
        let pressed = ticked && short(metrics, budget);
        if pressed && waits {
            let fits = wanted.min(window.sizes.stream + share()).saturating_sub(window.reserved());
            if fits > 0 && holding.raise(window.costs(fits), budget) {
                window.raise(fits, transport);
            }
        }
        let share = share();
        if pressed && window.counted() > share {
            let resets = (window.counted() - share).div_ceil(window.sizes.stream);
            let mut kept = backlogged;
            for mark in live.take(usize::try_from(resets).unwrap_or(usize::MAX)) {
                // the socket's task counts its reset where it applies it
                mark.shed.cancel();
                kept -= 1;
            }
            backlogged = kept;
            window.lower(window.wanted(kept, uploading).min(window.sizes.stream + share), transport, reads);
            // one upload reserves a stream window, which a client that uploads nothing more never gives back: a session
            // that reserved no more than that is lowered, never closed, so that it keeps its downloads
            over = if window.reserved() > window.sizes.stream { over + periods } else { 0 };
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

    /// A carrier with QUIC's windows and no stream, as the watch sees a WebTransport session, and the window it was
    /// last set to.
    struct Windowed(AtomicU64);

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
    }

    /// A session over [`Windowed`] that holds one socket, and no UDP packet queued.
    fn session_with_a_socket(config: Config) -> Arc<SessionHandle<Windowed, BasicSession>> {
        let (session, _replies) = handle(Windowed(AtomicU64::new(MIB)), local(), config);
        session.upload_budget.add_permits(UDP_UPLOAD_QUEUED_BYTES_BUDGET);
        let taken = Arc::new(AtomicUsize::new(0));
        session.places.lock().unwrap().insert(1, (SocketKind::Tcp, Slot::take(&taken, 1).unwrap()));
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

    // A WebTransport session that holds no socket costs the relay no timer, however long it lasts and whatever its
    // client sends on the control stream. A socket wakes its watch, which looks each period from then on.
    #[tokio::test(start_paused = true)]
    async fn a_session_with_windows_and_no_socket_takes_no_look_until_it_takes_a_socket() {
        let (session, _replies) = handle(Windowed(AtomicU64::new(MIB)), local(), Config::default());
        let looks = || session.uploads.looks.load(Ordering::Relaxed);
        let _watching = AbortOnDropHandle::new(tokio::spawn(watch(session.clone())));
        let mut control = session.uploads.count(&[1; 64 * 1024][..], false);
        tokio::io::copy(&mut control, &mut tokio::io::sink()).await.unwrap();
        tokio::time::sleep(20 * PERIOD).await;
        assert_eq!(looks(), 0);

        let taken = Arc::new(AtomicUsize::new(0));
        session.places.lock().unwrap().insert(1, (SocketKind::Tcp, Slot::take(&taken, 1).unwrap()));
        session.uploads.wake();
        tokio::time::sleep(10 * PERIOD + PERIOD / 2).await;
        assert_eq!(looks(), 10);
    }

    // A window lowered once its uploads stopped still owes its client what it granted, and what the relay reads pays
    // that back before the client is granted more: an upload that resumes is raised back as it pays, not at the next
    // look. Time stands still here, so no look comes.
    #[tokio::test(start_paused = true)]
    async fn an_upload_that_resumes_on_a_lowered_window_is_raised_back_as_it_pays_it_off() {
        let session = session_with_a_socket(Config::default());
        let window = || session.transport.0.load(Ordering::Relaxed);
        let (mut send, _reading) = reading(&session);
        let _watching = AbortOnDropHandle::new(tokio::spawn(watch(session.clone())));

        send.all(2 * MIB).await;
        assert!(at_once(|| window() == 4 * MIB).await, "the upload was granted a stream window");
        tokio::time::sleep((LOWER_AFTER + 2) * PERIOD).await;
        assert_eq!(window(), MIB, "the window of an upload that stopped");

        // past a quarter of the small window an upload starts, which the watch raises for
        send.all(MIB / 4 + 64 * 1024).await;
        assert!(at_once(|| window() > MIB).await, "the upload that resumed was raised");
        // the debt is paid off within the same period, and each eighth of a stream window paid is granted back
        send.all(3 * MIB).await;
        assert!(at_once(|| window() >= 4 * MIB - MIB / 2).await, "the window stayed at {} bytes", window());
    }

    /// A stream whose reads the test hands out, one chunk of `bytes` at a time. A read given a `hold` takes its bytes,
    /// as quinn credits a read, then blocks its thread until `hold` is released, before its count.
    struct Handed(tokio::sync::mpsc::UnboundedReceiver<(usize, Option<std::sync::mpsc::Receiver<()>>)>);

    impl AsyncRead for Handed {
        fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
            let Poll::Ready(handed) = self.0.poll_recv(cx) else { return Poll::Pending };
            if let Some((bytes, hold)) = handed {
                buf.put_slice(&vec![1; bytes]);
                if let Some(hold) = hold {
                    let _ = hold.recv();
                }
            }
            Poll::Ready(Ok(()))
        }
    }

    // A read that quinn credited before a lowering, and that the relay counts after it, paid what was owed before the
    // lowering, not the debt the lowering left: the session keeps all of that reserved. Here the read takes its bytes
    // while the window is a stream window, and is counted once the window was lowered. A stream nothing reads then
    // wants 9.1 MiB, and its raise grants what the session reserved short of that.
    #[tokio::test(flavor = "multi_thread", worker_threads = 3)]
    async fn a_read_counted_after_a_lowering_it_began_before_pays_nothing_of_its_debt() {
        const CHUNK: usize = 64 * 1024;
        let session = session_with_a_socket(Config::default());
        let window = || session.transport.0.load(Ordering::Relaxed);
        let looks = || session.uploads.looks.load(Ordering::Relaxed);
        let (hand, handed) = tokio::sync::mpsc::unbounded_channel();
        let mut stream = session.uploads.watch(Handed(handed));
        let _reader = AbortOnDropHandle::new(tokio::spawn(async move {
            let mut buf = vec![0; CHUNK];
            while let Ok(1..) = stream.read(&mut buf).await {}
        }));
        let _watching = AbortOnDropHandle::new(tokio::spawn(watch(session.clone())));
        let until = async |done: &dyn Fn() -> bool| {
            let waited = tokio::time::timeout((LOWER_AFTER + 4) * PERIOD, async {
                while !done() {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            });
            waited.await.is_ok()
        };

        for _ in 0..32 {
            hand.send((CHUNK, None)).unwrap();
        }
        assert!(until(&|| window() == 4 * MIB).await, "the upload was not granted a stream window");
        let (release, hold) = std::sync::mpsc::channel();
        hand.send((CHUNK, Some(hold))).unwrap();
        assert!(until(&|| window() == MIB).await, "the window was not lowered");
        release.send(()).unwrap();
        let looked = looks();
        assert!(until(&|| looks() >= looked + 2).await, "the watch took no look");
        let (_client, unread) = tokio::io::duplex(CHUNK);
        let _unread = session.uploads.watch(unread);
        assert!(until(&|| window() > MIB).await, "the stream nothing reads was not raised for");
        let granted = (8 * 2 * 4 * MIB).div_ceil(7);
        assert_eq!(window(), MIB + granted - 4 * MIB, "the raise from what the session reserved, a stream window");
    }

    // A session's first stream window is outside the budget: one that reserved no more than that, as one upload leaves
    // it, counts nothing and shares none of the budget, so it is never over its share or closed for it, however long
    // the relay stays short. Its window is lowered once its upload stopped.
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
        assert_eq!((window(), metrics.held_upload_bytes(), metrics.held_upload_sharing()), (MIB, 0, 1));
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
        assert_eq!((window(), metrics.held_upload_bytes()), (MIB, granted - 4 * MIB));
        metrics.hold((0, true), (0, false), None);
    }

    // Up to one stream window a raise takes nothing from the budget, so it never waits, also while the relay counts
    // more than its budget, as WebSocket sessions can make it: an upload that starts is granted its stream window at
    // once. A raise past that, for a stream nothing reads, waits.
    #[tokio::test(start_paused = true)]
    async fn a_raise_to_one_stream_window_never_waits_also_while_the_relay_counts_more_than_its_budget() {
        let session = session_with_a_socket(Config { max_held_upload_bytes: 4 * MIB, ..Config::default() });
        let window = || session.transport.0.load(Ordering::Relaxed);
        let metrics = &session.relay.metrics;
        metrics.hold((0, false), (5 * MIB, false), None);
        let (mut send, _reading) = reading(&session);
        let _watching = AbortOnDropHandle::new(tokio::spawn(watch(session.clone())));
        send.all(MIB / 2).await;
        assert!(at_once(|| window() == 4 * MIB).await, "the upload was not granted a stream window at once");
        assert_eq!((metrics.held_upload_bytes(), metrics.held_upload_waiting()), (5 * MIB, 0));

        let (_client, stream) = tokio::io::duplex(64 * 1024);
        let _held = session.uploads.watch(stream);
        tokio::time::sleep(3 * PERIOD).await;
        assert_eq!((window(), metrics.held_upload_bytes(), metrics.held_upload_waiting()), (4 * MIB, 5 * MIB, 1));
        metrics.hold((5 * MIB, false), (0, false), None);
    }

    // What a session counts is what it reserved, its window and what a lowering left it owing its client, above one
    // stream window: a window lowered to the small one takes nothing back while the client may still send what it was
    // granted. Here 13 streams nothing read had the window grown to 64 MiB before their client reset them. An upload
    // that resumes takes no raise, since what the session reserved covers it, and while the relay is short of its
    // budget the session is over its share and is closed.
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
        assert_eq!((window(), metrics.held_upload_bytes()), (MIB, 60 * MIB), "the window owes its client 63 MiB");
        let (mut send, _reading) = reading(&session);
        send.all(MIB / 2).await;
        tokio::time::sleep(2 * PERIOD).await;
        assert_eq!((window(), metrics.held_upload_bytes()), (MIB, 60 * MIB - MIB / 2), "what the read paid back");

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
