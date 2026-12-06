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

/// The looks in a row a session may stay over its share of the budget while the relay is short of it, before it is
/// closed. The sockets it resets are read off as they go, which counts at its next look, and what its window still
/// owes its client is paid back as the client sends more: 3 seconds let a client that sends at least that much in
/// that time keep its session, and close one that sends nothing more, whose window the relay can never take back.
const OVER_PERIODS: u32 = 10;

/// What a session's watch shares with the session.
#[derive(Default)]
pub(crate) struct Uploads {
    /// What the readers of the session's upload read.
    reads: Arc<Reads>,
    /// The marks of the streams of the session's TCP sockets and IP tunnels, one for each reader still there.
    streams: Mutex<Vec<Weak<Mark>>>,
    /// Cancelled when the session stayed over its share of the budget for [`OVER_PERIODS`] looks in a row, which
    /// closes it.
    pub over: CancellationToken,
    /// The looks the watch took, which a test reads to tell that it rests.
    #[cfg(test)]
    looks: AtomicU32,
}

/// What the readers of a session's upload read, and how they wake its watch.
struct Reads {
    /// The bytes every reader read, the control stream's too: what quinn gives back to the client as credit.
    all: AtomicU64,
    /// Of those, the bytes of the sockets' streams.
    uploaded: AtomicU64,
    /// Where `uploaded` wakes the watch: past it, an upload started that the session's window may be too small for.
    wake_at: AtomicU64,
    /// Set while the session's window owes its client what a lowering left it, which only the relay's reads pay back.
    owing: AtomicBool,
    wake: Notify,
}

impl Default for Reads {
    fn default() -> Self {
        let none = || AtomicU64::new(0);
        let (wake_at, owing, wake) = (AtomicU64::new(u64::MAX), AtomicBool::new(false), Notify::new());
        Self { all: none(), uploaded: none(), wake_at, owing, wake }
    }
}

impl Reads {
    fn add(&self, bytes: usize, upload: bool) {
        let bytes = bytes as u64;
        self.all.fetch_add(bytes, Ordering::Relaxed);
        if upload && self.uploaded.fetch_add(bytes, Ordering::Relaxed) + bytes >= self.wake_at.load(Ordering::Relaxed) {
            self.wake_at.store(u64::MAX, Ordering::Relaxed);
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
            self.reads.add(taken, self.upload);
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
            match Pin::new(&mut self.recv).poll_read(&mut cx, &mut read) {
                Poll::Ready(Ok(())) if !read.filled().is_empty() => self.reads.add(read.filled().len(), false),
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
struct Window {
    sizes: UploadWindows,
    /// The window the carrier was last set to.
    now: u64,
    /// What lowerings of the window left the client free to send past it.
    owed: u64,
}

impl Window {
    fn new(sizes: UploadWindows) -> Self {
        Self { sizes, now: sizes.small, owed: 0 }
    }

    /// What the client may have sent past what the relay read, at most. A lowered window takes effect only as the relay
    /// reads: quinn keeps the difference as a debt that what the relay reads pays back before the client is granted
    /// more (quinn-proto 0.11.19, streams/state.rs:939-951 and 976-983). The relay counts only its own reads against
    /// it, which quinn counts too, so this is never under what quinn lets the client send.
    fn reserved(&self) -> u64 {
        self.now + self.owed
    }

    /// What counts toward the budget: what is reserved above the small window, which stays outside it.
    fn counted(&self) -> u64 {
        self.reserved() - self.sizes.small
    }

    /// `bytes` the relay read pay back what the window owes first, as in quinn.
    fn read(&mut self, bytes: u64) {
        self.owed = self.owed.saturating_sub(bytes);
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
    fn lower(&mut self, to: u64, transport: &impl Transport) {
        if to < self.now {
            self.owed += self.now - to;
            self.now = to;
            transport.set_upload_window(to);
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
/// streams that turned backlogged. A raise takes the difference from the budget, and waits while it does not fit.
/// The count is what the session reserved above its small window. When its uploads needed less for [`LOWER_AFTER`]
/// looks, the window is lowered.
///
/// While the relay is short of its budget, a session over its share, the budget divided by the sessions that count
/// anything or wait for room, loses sockets and window, and a session at or under its share loses nothing. Over a
/// carrier with windows, it resets the sockets backlogged the longest, one for each stream window it is over, lowers
/// its window toward its share, and is closed after [`OVER_PERIODS`] looks still over it; a session that waits takes
/// what fits of its own share. Over another carrier, it resets the stream that holds the most until it is at or under
/// its share, or, where the carrier cannot tell, one socket backlogged the longest at each look.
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
    // what the readers had read at the last look, all of it and of the sockets' streams at the last period's end
    let (mut read, mut uploaded) = (0, 0);
    // the streams not reset yet that were backlogged at the last period's end
    let mut backlogged = 0;
    // the looks in a row the session's uploads needed less than its window, and the ones it stayed over its share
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
        let ticked = Instant::now() >= next;
        let streams = if ticked { uploads.backlogged() } else { Vec::new() };
        let mut live = streams.iter().filter(|mark| !mark.shed.is_cancelled());
        let total = reads.uploaded.load(Ordering::Relaxed);
        let uploading = total - uploaded >= starts;
        if ticked {
            next = Instant::now() + PERIOD;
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
        let all = reads.all.load(Ordering::Relaxed);
        window.read(all - read);
        read = all;
        let wanted = window.wanted(backlogged, uploading);
        if ticked {
            lowering = if wanted < window.now { lowering + 1 } else { 0 };
            if lowering >= LOWER_AFTER {
                window.lower(wanted, transport);
            }
        }
        holding.set(window.counted() + queued);
        let short_by = wanted.saturating_sub(window.reserved());
        let waits = short_by > 0 && !holding.raise(short_by, budget);
        if short_by > 0 && !waits {
            window.raise(short_by, transport);
        }
        holding.wait(waits);
        // after its own raise, so that a session whose raise was just granted does not take its own wait for the
        // relay's
        let pressed = ticked && short(metrics, budget);
        if pressed && waits {
            let fits = wanted.min(window.sizes.small + share()).saturating_sub(window.reserved());
            if fits > 0 && holding.raise(fits, budget) {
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
            window.lower(window.wanted(kept, uploading).min(window.sizes.small + share), transport);
            over += 1;
            if over >= OVER_PERIODS {
                uploads.over.cancel();
            }
        } else if ticked {
            over = 0;
        }
        reads.owing.store(window.owed > 0, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;
    use std::sync::atomic::AtomicUsize;

    use anyhow::{bail, Result};
    use tokio::io::DuplexStream;
    use tokio_util::task::AbortOnDropHandle;

    use super::*;
    use crate::policy::{Slot, SocketKind};
    use crate::relay::Config;
    use crate::tcp::tests::{handle, local, CLIENT};

    /// A carrier with QUIC's windows and no stream, as the watch sees a WebTransport session.
    struct Windowed;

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
            Some(UploadWindows { small: 1 << 20, stream: 4 << 20, most: 64 << 20 })
        }
    }

    // A WebTransport session that holds no socket costs the relay no timer, however long it lasts and whatever its
    // client sends on the control stream. A socket wakes its watch, which looks each period from then on.
    #[tokio::test(start_paused = true)]
    async fn a_session_with_windows_and_no_socket_takes_no_look_until_it_takes_a_socket() {
        let (session, _replies) = handle(Windowed, local(), Config::default());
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
}
