//! The WebSocket mux: a session's streams as frames on one WebSocket, for a client without WebTransport.
//!
//! Each mux stream carries the same bytes as the WebTransport stream it stands for (the socket id first, the same UDP
//! framing), so the session and socket code runs unchanged over [`Transport`].
//!
//! The reader never pauses, since that would stop the control stream with the rest and can deadlock the session.
//! Backpressure toward the client comes from stream credit, each socket or tunnel stream's share of the small bulk
//! lane (in bytes, see [`MAX_DATA_PAYLOAD`]), the lane filling and [`MuxSend`] pending. On a TCP socket's stream, the
//! relay's CREDIT holds back what the client sends: the stream's OPEN gives the client a window, and the relay credits
//! each frame once it has read it. What the client sends is held within byte bounds per stream and per session, and
//! going over resets the streams that hold the most rather than stalling the session.

use std::cmp::Reverse;
use std::collections::{HashMap, HashSet, VecDeque};
use std::future::Future;
use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use anyhow::Result;
use bytes::{Buf, Bytes};
use futures::stream::{SplitSink, SplitStream};
use futures::{SinkExt, StreamExt};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc, Mutex as AsyncMutex, Notify};
use tokio::time::MissedTickBehavior;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::protocol::{CloseFrame, WebSocketConfig};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;
use tokio_util::sync::{CancellationToken, DropGuard, PollSender};
use tokio_util::task::AbortOnDropHandle;
use tracing::{debug, warn};
use webvpn_proto::mux::{self, kind, stream_type, CONTROL_STREAM};

use crate::metrics::{Counter, Metrics};
use crate::transport::{Ended, SendHalf, Transport};

/// The most a DATA frame toward the client carries, and the share of the bulk lane a socket's stream may hold, in
/// bytes: it queues a frame only while it has fewer payload bytes than this in the lane, and the writer releases the
/// share as it takes the frame. The rest of a stream's window waits in its peer's socket, ahead of no other stream. A
/// stream that writes whole frames holds one frame in the lane, so busy streams take turns one frame each. A stream
/// holds less than twice this there (two frames when a write ends in a short one, or many short frames), so a stream
/// that becomes busy waits in the mux behind the frame being written, less than 32 KiB of each busy socket stream and
/// less than 96 KiB of a tunnel's stream, and on the connection behind what it holds unsent (see websocket.rs).
///
/// With the share, 16 KiB frames and the unsent bound together, on a link with a 60 ms round trip and 0.1% loss, an
/// echo beside a download took a median of 227 ms against 824 ms as released (64 KiB frames, neither share nor bound),
/// and the longest gap among 8 downloads at once was 220 ms against 2014 ms. A short lane, counted in frames, in place
/// of the share gave the same echo time but cost a tunnel its queue, since a tunnel's packets are frames too.
///
/// The control stream and a tunnel's stream have a larger share, [`CONTROL_SHARE`] and [`TUNNEL_SHARE`].
const MAX_DATA_PAYLOAD: usize = 16 * 1024;
/// The share of the bulk lane a tunnel's stream may hold, in bytes: five frames' worth, so that it holds less than
/// 96 KiB there, what 64 packets of 1500 bytes took while each packet was a frame of its own. A tunnel's packets wait
/// in the lane, since its sender holds only a short queue ahead of the stream and drops what does not fit: under a
/// socket's share, a tunnel lost packets in single downloads that lost none with the lane to itself. Its sender now
/// writes up to a frame's worth of packets at once, so with no share in bytes a tunnel filled the lane's 64 frames
/// with 16 KiB each, and a client that read slowly had 1 MiB of it waiting.
const TUNNEL_SHARE: usize = 5 * MAX_DATA_PAYLOAD;
/// The share of the priority lane, which it has with the OPEN frames, the control stream may hold, in bytes. The lane
/// counts frames, and the answer to a lookup is up to 64 KiB, so a client that reads nothing had 15 MiB of them there.
const CONTROL_SHARE: usize = 5 * MAX_DATA_PAYLOAD;
/// The window every stream but the control stream starts with, in bytes.
const INITIAL_STREAM_WINDOW: u64 = 1_048_576;

/// Outbound lane depths, in frames. The bulk lane is small so a client that reads slowly soon holds back the read from
/// the peer; the priority lane never drops a control frame.
const PRIORITY_LANE_CAP: usize = 1024;
const BULK_LANE_CAP: usize = 64;
/// After this many priority frames in a row with bulk frames waiting, the writer sends one bulk frame, so control
/// traffic cannot starve downloads.
const PRIORITY_QUANTUM: usize = 32;
/// The bytes of a mux frame ahead of its payload: its kind and its stream.
const FRAME_HEADER_BYTES: usize = 5;
/// The most bytes of a stream one frame toward the relay carries, which is what `@webvpn/client` put in one up to 0.5.5
/// (16 KiB since).
const MAX_UPLOAD_PAYLOAD: usize = 256 * 1024;
/// The largest WebSocket frame and message the listener takes. tungstenite sets aside a frame's declared length,
/// zero-filled, as soon as it has read the frame's header, before the payload arrives and before the session is
/// admitted, so this also bounds what a header makes a connection hold. A larger frame or message ends the connection.
pub(crate) const MAX_WS_MESSAGE_BYTES: usize = FRAME_HEADER_BYTES + MAX_UPLOAD_PAYLOAD;
/// What a connection's reads go into, which it holds for as long as it is open. A longer frame makes it grow.
const READ_BUFFER_BYTES: usize = 16 * 1024;
/// Every queued inbound chunk is charged at least this many bytes, so the cost of each item stays bounded. The item
/// caps derive from it so the byte bound refuses first: many tiny frames cannot force a false stream reset.
const MIN_CHUNK_CHARGE: usize = 512;
pub(crate) const INBOUND_STREAM_BYTES: usize = 4 * 1024 * 1024;
const INBOUND_STREAM_CAP: usize = INBOUND_STREAM_BYTES / MIN_CHUNK_CHARGE;
/// The most a session holds, in bytes counted, of what the client sent on its socket and tunnel streams and the session
/// has not read. A chunk that does not fit resets the stream that holds the most, which frees what that stream held,
/// until the chunk fits or its own stream was reset: its own stream goes first when it holds as much as the most, and
/// of the others that hold as much, the oldest. Nothing is taken past it, so a stream that holds little is reset too
/// when it holds the most.
pub(crate) const SESSION_INBOUND_BYTES: usize = 64 * 1024 * 1024;
/// The window a TCP stream's OPEN gives the client toward the relay, in bytes: the window a stream has toward the
/// client too, so an upload has the ceiling a download has. A client that keeps to it is never reset by the stream
/// bound or the item cap, and by the session's pool only when its stream holds the most of a session at the pool.
const UPLOAD_WINDOW: u32 = 1_048_576;
// Every chunk counts at least MIN_CHUNK_CHARGE, so this also keeps the window under INBOUND_STREAM_CAP chunks.
const _: () = assert!((UPLOAD_WINDOW as usize) < INBOUND_STREAM_BYTES);
// The relay credits a chunk's stream charge, so the charge's floor is the wire's count of a short frame.
const _: () = assert!(MIN_CHUNK_CHARGE == mux::MIN_DATA_COUNT as usize);
const _: () = assert!(UPLOAD_WINDOW >= mux::MIN_DATA_COUNT);
/// The control stream is a byte stream and must never lose bytes, so going over here means the control plane is stuck
/// and the session ends. Its own byte pool keeps socket-stream backlog from failing a control enqueue.
const INBOUND_CONTROL_CAP: usize = 4096;
const INBOUND_CONTROL_BYTES: usize = 4 * 1024 * 1024;
/// UDP packets from the client, which may be dropped, with their own byte pool so a burst never takes the reliable
/// streams' budget.
const DATAGRAM_IN_CAP: usize = 512;
const DATAGRAM_IN_BYTES: usize = 4 * 1024 * 1024;
/// RFC 6455 holds a Close frame to 125 bytes, two of them the code. A receiver fails the connection on a longer one,
/// which loses the code too, so a longer reason is cut.
const MAX_CLOSE_REASON_BYTES: usize = 123;
/// The most a connection holds written and not sent. The writer sends one frame at a time, so past that frame these are
/// pongs: tungstenite answers each ping as it reads it, and would hold the pongs of a client that reads nothing without
/// end. Past this it keeps the newest one only, as RFC 6455 allows. A client that leaves so many unread that the
/// relay's next frame does not fit ends its connection.
const MAX_UNSENT_BYTES: usize = 256 * 1024;
/// How long the writer is given to send what is queued ahead of the close, and the close, and the client to answer it.
const WRITER_WAIT: Duration = Duration::from_secs(1);
/// How often the writer pings the client.
const PING_EVERY: Duration = Duration::from_secs(15);
/// How long no whole message may come from a client, not even an answer to a ping, before its network counts as gone
/// and the session ends. The system would take about 16 minutes to say so. A ping waits behind what the connection
/// holds unsent, up to 190 KiB: on a line of 48 kbit/s, with a download that the page left unread, the first answer
/// came after 65 s (Chromium, measured 2026-12-23).
const QUIET_LIMIT: Duration = Duration::from_secs(90);

const PEER_RESET_PAYLOAD: [u8; 4] = webvpn_proto::reset::PEER_RESET.to_be_bytes();

/// The WebSocket settings of a session's connection.
pub(crate) fn websocket_config() -> WebSocketConfig {
    WebSocketConfig::default()
        .max_frame_size(Some(MAX_WS_MESSAGE_BYTES))
        .max_message_size(Some(MAX_WS_MESSAGE_BYTES))
        .max_write_buffer_size(MAX_UNSENT_BYTES)
        .read_buffer_size(READ_BUFFER_BYTES)
}

fn broken_pipe() -> io::Error {
    io::Error::from(io::ErrorKind::BrokenPipe)
}

fn frame_stream_id(frame: &[u8]) -> u32 {
    u32::from_be_bytes([frame[1], frame[2], frame[3], frame[4]])
}

struct ByteBudget {
    used: AtomicUsize,
    cap: usize,
    /// The most `used` reached.
    #[cfg(test)]
    peak: AtomicUsize,
}

impl ByteBudget {
    fn new(cap: usize) -> Arc<Self> {
        Arc::new(Self {
            used: AtomicUsize::new(0),
            cap,
            #[cfg(test)]
            peak: AtomicUsize::new(0),
        })
    }

    fn try_charge(budget: &Arc<Self>, len: usize) -> Option<ByteReservation> {
        Self::try_charge_noting(budget, len).map(|(charge, _)| charge)
    }

    /// [`try_charge`](Self::try_charge), and whether the budget held nothing before the charge.
    fn try_charge_noting(budget: &Arc<Self>, len: usize) -> Option<(ByteReservation, bool)> {
        let amount = len.max(MIN_CHUNK_CHARGE);
        let mut used = budget.used.load(Ordering::Relaxed);
        loop {
            let next = used.checked_add(amount).filter(|next| *next <= budget.cap)?;
            match budget.used.compare_exchange_weak(used, next, Ordering::Relaxed, Ordering::Relaxed) {
                Ok(_) => {
                    #[cfg(test)]
                    budget.peak.fetch_max(next, Ordering::Relaxed);
                    return Some((ByteReservation { budget: budget.clone(), amount }, used == 0));
                }
                Err(actual) => used = actual,
            }
        }
    }
}

struct ByteReservation {
    budget: Arc<ByteBudget>,
    amount: usize,
}

impl Drop for ByteReservation {
    fn drop(&mut self) {
        self.budget.used.fetch_sub(self.amount, Ordering::Relaxed);
    }
}

struct InboundChunk {
    data: Bytes,
    /// What it counts against its stream's bounds and window: its length, or MIN_CHUNK_CHARGE when shorter.
    counted: usize,
    /// Its place in the session's pool, given back when the chunk goes.
    _pool: Option<ByteReservation>,
}

/// What the client sent on one stream and the session has not read. The reader task adds chunks at the back and the
/// stream's [`MuxRecv`] reads the front one in place, so a chunk keeps its count in the stream's bounds and in the
/// session's pool until it is read whole. A reset of the relay's empties it, which frees what it held at once.
struct Inbound {
    state: Mutex<InboundState>,
    max_bytes: usize,
    max_chunks: usize,
}

#[derive(Default)]
struct InboundState {
    chunks: VecDeque<InboundChunk>,
    /// What the chunks count.
    held: usize,
    /// No chunk is taken any more: the client finished or reset the stream, the relay reset it, its reader went, or
    /// the session ended.
    ended: bool,
    waker: Option<Waker>,
}

impl InboundState {
    /// Drops the front chunk, read whole, and returns what it counted.
    fn pop_front(&mut self) -> usize {
        let chunk = self.chunks.pop_front().expect("a chunk was read");
        self.held -= chunk.counted;
        // A queue keeps its room as it empties, so the room of a burst would stay with the stream, outside its bounds.
        if self.chunks.capacity() > 64 && self.chunks.len() < self.chunks.capacity() / 4 {
            self.chunks.shrink_to(self.chunks.capacity() / 2);
        }
        chunk.counted
    }
}

impl Inbound {
    fn new(max_bytes: usize, max_chunks: usize) -> Arc<Self> {
        Arc::new(Self { state: Mutex::default(), max_bytes, max_chunks })
    }

    fn held(&self) -> usize {
        self.state.lock().unwrap().held
    }

    fn is_open(&self) -> bool {
        !self.state.lock().unwrap().ended
    }

    /// Whether a chunk of `len` bytes fits under the stream's own bounds.
    fn fits(&self, len: usize) -> bool {
        let state = self.state.lock().unwrap();
        state.chunks.len() < self.max_chunks && state.held + len.max(MIN_CHUNK_CHARGE) <= self.max_bytes
    }

    /// Queues a chunk, unless the stream ended, and says whether the stream held nothing before it.
    fn push(&self, data: Bytes, pool: Option<ByteReservation>) -> bool {
        let (first, waker) = {
            let mut state = self.state.lock().unwrap();
            if state.ended {
                return false;
            }
            let counted = data.len().max(MIN_CHUNK_CHARGE);
            let first = state.held == 0;
            state.held += counted;
            state.chunks.push_back(InboundChunk { data, counted, _pool: pool });
            (first, state.waker.take())
        };
        if let Some(waker) = waker {
            waker.wake();
        }
        first
    }

    /// Takes no chunk from now on, and with `drop_held` drops what it holds, so its reader reads the end at once.
    /// Returns whether it was open.
    fn end(&self, drop_held: bool) -> bool {
        let (open, dropped, waker) = {
            let mut state = self.state.lock().unwrap();
            let open = !std::mem::replace(&mut state.ended, true);
            let mut dropped = VecDeque::new();
            if drop_held {
                state.held = 0;
                dropped = std::mem::take(&mut state.chunks);
            }
            (open, dropped, state.waker.take())
        };
        drop(dropped);
        if let Some(waker) = waker {
            waker.wake();
        }
        open
    }
}

/// FIN and RESET frames owed to the client, and the CREDIT owed for each stream's upload. `MuxSend::drop`,
/// `MuxSend::fail`, the overflow path and `MuxRecv` cannot wait for room in a lane, so they park here and the writer
/// sends them ahead of the lanes, a CREDIT first. A stream is owed one terminal: a RESET replaces a FIN, and the first
/// RESET stays. A terminal goes out only once its stream's OPEN is written and none of its DATA is still queued, which
/// keeps OPEN, DATA, FIN in that order on the wire. A CREDIT waits for its stream's OPEN only.
#[derive(Default)]
struct Terminals {
    state: Mutex<TerminalState>,
    notify: Notify,
}

#[derive(Default)]
struct TerminalState {
    /// The FIN or RESET owed for each stream, with the frame's payload.
    pending: HashMap<u32, (u8, &'static [u8])>,
    queued_data: HashMap<u32, usize>,
    /// The CREDIT owed for each stream, merged while the writer is busy.
    credits: HashMap<u32, u64>,
}

impl Terminals {
    fn credit(&self, id: u32, amount: u64) {
        {
            let mut state = self.state.lock().unwrap();
            let owed = state.credits.entry(id).or_insert(0);
            *owed = owed.saturating_add(amount);
        }
        self.notify.notify_one();
    }

    /// One CREDIT. A stream owed `u32::MAX` or more gets `u32::MAX`, which ends its window, and nothing after it: only
    /// a dropped `MuxRecv` owes that much, and it credits no more.
    fn pop_credit(&self, opened: &HashSet<u32>) -> Option<(u32, u32)> {
        let mut state = self.state.lock().unwrap();
        let id = state.credits.keys().copied().find(|id| opened.contains(id))?;
        let owed = state.credits.remove(&id)?;
        Some((id, owed.min(u64::from(u32::MAX)) as u32))
    }

    fn push(&self, id: u32, frame_kind: u8, payload: &'static [u8]) {
        {
            let mut state = self.state.lock().unwrap();
            let slot = state.pending.entry(id).or_insert((frame_kind, payload));
            if frame_kind == kind::RESET && slot.0 == kind::FIN {
                *slot = (frame_kind, payload);
            }
        }
        self.notify.notify_one();
    }

    /// Must run before the frame is queued, so the writer's decrement never misses it.
    fn note_data_queued(&self, id: u32) {
        *self.state.lock().unwrap().queued_data.entry(id).or_insert(0) += 1;
    }

    fn note_data_written(&self, id: u32) {
        let mut state = self.state.lock().unwrap();
        if let Some(count) = state.queued_data.get_mut(&id) {
            *count -= 1;
            if *count == 0 {
                state.queued_data.remove(&id);
            }
        }
    }

    fn has_eligible(&self, opened: &HashSet<u32>) -> bool {
        let state = self.state.lock().unwrap();
        state.credits.keys().any(|id| opened.contains(id))
            || state.pending.keys().any(|id| opened.contains(id) && !state.queued_data.contains_key(id))
    }

    fn pop_eligible(&self, opened: &HashSet<u32>) -> Option<(u32, u8, &'static [u8])> {
        let mut state = self.state.lock().unwrap();
        let id = state.pending.keys().copied().find(|id| opened.contains(id) && !state.queued_data.contains_key(id))?;
        let (frame_kind, payload) = state.pending.remove(&id)?;
        Some((id, frame_kind, payload))
    }

    async fn notified(&self) {
        self.notify.notified().await;
    }
}

/// The streams whose upload the session holds, ended ones included until their reader goes, since what they hold
/// counts in the session's pool.
type StreamRegistry = Arc<Mutex<HashMap<u32, Arc<Inbound>>>>;
/// A UDP packet from the client, with its place in the datagrams' pool.
type InboundDatagram = (Bytes, ByteReservation);
type SendStates = Arc<Mutex<HashMap<u32, Arc<SendState>>>>;

/// `granted` and `sent` are cumulative, so a CREDIT counts the bytes sent before it arrived.
struct SendFlow {
    granted: u64,
    sent: u64,
    reset: bool,
    write_waker: Option<Waker>,
    /// The payload bytes of the stream's DATA frames in its lane.
    in_lane: usize,
}

struct SendState {
    flow: Mutex<SendFlow>,
    /// Cancelled once the relay reset the stream itself. A client's RESET and the session's end set `flow.reset` only.
    reset_here: CancellationToken,
}

impl SendState {
    fn new(window: u64) -> Self {
        let flow = Mutex::new(SendFlow { granted: window, sent: 0, reset: false, write_waker: None, in_lane: 0 });
        Self { flow, reset_here: CancellationToken::new() }
    }

    /// The writer took `bytes` of the stream's payload off its lane.
    fn release_share(&self, bytes: usize) {
        let waker = {
            let mut flow = self.flow.lock().unwrap();
            flow.in_lane = flow.in_lane.saturating_sub(bytes);
            flow.write_waker.clone()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    fn grant(&self, amount: u32) {
        if amount == 0 {
            return;
        }
        let waker = {
            let mut flow = self.flow.lock().unwrap();
            if flow.reset {
                return;
            }
            flow.granted = flow.granted.saturating_add(u64::from(amount));
            if flow.granted > flow.sent {
                flow.write_waker.clone()
            } else {
                None
            }
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    fn reset(&self) {
        let waker = {
            let mut flow = self.flow.lock().unwrap();
            flow.reset = true;
            flow.write_waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    fn register_waker(&self, waker: &Waker) {
        self.flow.lock().unwrap().write_waker = Some(waker.clone());
    }

    fn clear_waker(&self) {
        self.flow.lock().unwrap().write_waker = None;
    }
}

/// The relay's side of one mux stream. A write sends one DATA frame of at most `MAX_DATA_PAYLOAD` bytes and pends while
/// the stream's window is spent or its lane is full; it fails once the stream is reset. Dropping it finishes the
/// stream with FIN, unless it was shut down or reset.
pub(crate) struct MuxSend {
    id: u32,
    lane: PollSender<Vec<u8>>,
    send_states: SendStates,
    state: Arc<SendState>,
    terminals: Arc<Terminals>,
    fin_sent: bool,
    /// The stream's share of its lane in bytes (see [`MAX_DATA_PAYLOAD`]).
    share: usize,
}

impl MuxSend {
    fn poll_allowance(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut flow = self.state.flow.lock().unwrap();
        flow.write_waker = Some(cx.waker().clone());
        if flow.reset {
            return Poll::Ready(Err(broken_pipe()));
        }
        // The writer's release of the share wakes it.
        if flow.in_lane >= self.share {
            return Poll::Pending;
        }
        if flow.granted > flow.sent {
            return Poll::Ready(Ok(()));
        }
        Poll::Pending
    }
}

impl AsyncWrite for MuxSend {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let this = self.get_mut();
        let max = buf.len().min(MAX_DATA_PAYLOAD);
        match this.poll_allowance(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(err)) => {
                this.state.clear_waker();
                return Poll::Ready(Err(err));
            }
            Poll::Pending => {
                this.lane.abort_send();
                return Poll::Pending;
            }
        }
        match this.lane.poll_reserve(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(_)) => {
                this.state.clear_waker();
                return Poll::Ready(Err(broken_pipe()));
            }
            Poll::Pending => return Poll::Pending,
        }

        // Credit is charged while the frame is queued, so a CREDIT or RESET arriving meanwhile cannot let one extra
        // frame through.
        let state = this.state.clone();
        let mut flow = state.flow.lock().unwrap();
        if flow.reset {
            flow.write_waker = None;
            this.lane.abort_send();
            return Poll::Ready(Err(broken_pipe()));
        }
        let n = flow.granted.saturating_sub(flow.sent).min(max as u64) as usize;
        if n == 0 {
            flow.write_waker = Some(cx.waker().clone());
            drop(flow);
            this.lane.abort_send();
            return Poll::Pending;
        }
        if this.id != CONTROL_STREAM {
            this.terminals.note_data_queued(this.id);
        }
        let result = match this.lane.send_item(mux::encode(kind::DATA, this.id, &buf[..n])) {
            Ok(()) => {
                flow.sent = flow.sent.saturating_add(n as u64);
                flow.in_lane += n;
                Ok(n)
            }
            Err(_) => {
                if this.id != CONTROL_STREAM {
                    this.terminals.note_data_written(this.id);
                }
                Err(broken_pipe())
            }
        };
        flow.write_waker = None;
        Poll::Ready(result)
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.fin_sent {
            return Poll::Ready(Ok(()));
        }
        this.state.register_waker(cx.waker());
        if this.state.flow.lock().unwrap().reset {
            this.state.clear_waker();
            this.fin_sent = true;
            return Poll::Ready(Ok(()));
        }
        match this.lane.poll_reserve(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(_)) => {
                this.state.clear_waker();
                this.fin_sent = true;
                return Poll::Ready(Ok(()));
            }
            Poll::Pending => return Poll::Pending,
        }
        let state = this.state.clone();
        let mut flow = state.flow.lock().unwrap();
        if flow.reset {
            this.lane.abort_send();
        } else {
            let _ = this.lane.send_item(mux::encode(kind::FIN, this.id, &[]));
        }
        flow.write_waker = None;
        this.fin_sent = true;
        Poll::Ready(Ok(()))
    }
}

// `abandon` keeps the trait's no-op here: the drop that follows finishes the stream with FIN.
impl SendHalf for MuxSend {
    fn fail(&mut self) {
        self.state.reset();
        self.terminals.push(self.id, kind::RESET, &PEER_RESET_PAYLOAD);
    }

    fn carrier_reset(&self) -> impl Future<Output = ()> + Send + use<> {
        self.state.reset_here.clone().cancelled_owned()
    }
}

impl Drop for MuxSend {
    fn drop(&mut self) {
        // A socket closed over the control stream still owes the client its end. The control stream's end is the
        // session's.
        let reset = self.state.flow.lock().unwrap().reset;
        if !self.fin_sent && !reset && self.id != CONTROL_STREAM {
            self.terminals.push(self.id, kind::FIN, &[]);
        }
        // Only the send side goes: a FIN is a half close, and the client may still be sending.
        if let Ok(mut map) = self.send_states.lock() {
            map.remove(&self.id);
        }
    }
}

/// What the client sends on one mux stream. FIN, RESET and the end of the session all read as the end of the stream.
/// On a stream whose OPEN gave the client a window (`credit` is set), each chunk read whole is credited for what it
/// counted. A reset of the relay's drops what the stream held and reads as its end too.
pub(crate) struct MuxRecv {
    id: u32,
    inbound: Arc<Inbound>,
    registry: StreamRegistry,
    credit: Option<Arc<Terminals>>,
}

impl Drop for MuxRecv {
    fn drop(&mut self) {
        // The reader may have removed it already. Ids are never reused, so this then removes nothing.
        if let Ok(mut map) = self.registry.lock() {
            map.remove(&self.id);
        }
        // It was open: the client has neither finished nor reset its side, and a write of its may wait on its window.
        // What it sends from now on is dropped, so the CREDIT of u32::MAX ends the window.
        if let (true, Some(terminals)) = (self.inbound.end(true), &self.credit) {
            terminals.credit(self.id, u64::from(u32::MAX));
        }
    }
}

impl AsyncRead for MuxRecv {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let counted = {
            let mut state = this.inbound.state.lock().unwrap();
            let Some(front) = state.chunks.front_mut() else {
                if state.ended {
                    return Poll::Ready(Ok(()));
                }
                state.waker = Some(cx.waker().clone());
                return Poll::Pending;
            };
            let n = front.data.len().min(buf.remaining());
            buf.put_slice(&front.data[..n]);
            front.data.advance(n);
            if !front.data.is_empty() {
                return Poll::Ready(Ok(()));
            }
            // The chunk's counts go first, so what the client sends on the credit finds room.
            state.pop_front()
        };
        if let Some(terminals) = &this.credit {
            terminals.credit(this.id, counted as u64);
        }
        Poll::Ready(Ok(()))
    }
}

struct Inner {
    peer: IpAddr,
    priority_tx: mpsc::Sender<Vec<u8>>,
    bulk_tx: mpsc::Sender<Vec<u8>>,
    next_id: AtomicU32,
    inbound: StreamRegistry,
    /// The session's pool, which the reader takes from.
    pool: Arc<ByteBudget>,
    /// What the datagrams waiting for the session take.
    datagram_pool: Arc<ByteBudget>,
    /// Notified when the control stream or the datagrams' pool takes a chunk while it holds nothing.
    held_rose: Arc<Notify>,
    send_states: SendStates,
    terminals: Arc<Terminals>,
    datagram_in: AsyncMutex<mpsc::Receiver<InboundDatagram>>,
    close_tx: mpsc::Sender<(u16, String)>,
    cancel: CancellationToken,
    /// Cancelled once the writer task ended, and the reader task before it.
    written: CancellationToken,
    /// Set once the client sent its WebSocket close.
    closed_by_client: Arc<AtomicBool>,
    /// The writer, which holds the reader. Dropped with the session, however that ends, this stops both at once: a
    /// session that closed gave them their time in [`WsTransport::close`].
    _tasks: AbortOnDropHandle<()>,
}

/// One client's session over the WebSocket mux.
pub(crate) struct WsTransport {
    inner: Arc<Inner>,
}

impl WsTransport {
    /// Ids are never reused within a session, so wrapping would collide with live streams. Running out refuses only
    /// the new stream, never the session.
    fn alloc_id(&self) -> Result<u32> {
        let mut current = self.inner.next_id.load(Ordering::Relaxed);
        loop {
            let Some(next) = current.checked_add(1) else {
                anyhow::bail!("the WebSocket mux has no stream id left");
            };
            match self.inner.next_id.compare_exchange_weak(current, next, Ordering::Relaxed, Ordering::Relaxed) {
                Ok(_) => return Ok(current),
                Err(actual) => current = actual,
            }
        }
    }

    fn make_send(&self, id: u32, control: bool) -> MuxSend {
        // The control stream is never credited, so its window has no end.
        let (lane, window, share) = if control {
            (self.inner.priority_tx.clone(), u64::MAX, CONTROL_SHARE)
        } else {
            (self.inner.bulk_tx.clone(), INITIAL_STREAM_WINDOW, MAX_DATA_PAYLOAD)
        };
        let state = Arc::new(SendState::new(window));
        self.inner.send_states.lock().unwrap().insert(id, state.clone());
        MuxSend {
            id,
            lane: PollSender::new(lane),
            send_states: self.inner.send_states.clone(),
            state,
            terminals: self.inner.terminals.clone(),
            fin_sent: false,
            share,
        }
    }

    fn register_bidi(&self, id: u32, control: bool) -> (MuxSend, MuxRecv) {
        let inbound = if control {
            Inbound::new(INBOUND_CONTROL_BYTES, INBOUND_CONTROL_CAP)
        } else {
            Inbound::new(INBOUND_STREAM_BYTES, INBOUND_STREAM_CAP)
        };
        self.inner.inbound.lock().unwrap().insert(id, inbound.clone());
        let send = self.make_send(id, control);
        let recv = MuxRecv { id, inbound, registry: self.inner.inbound.clone(), credit: None };
        (send, recv)
    }

    /// OPEN goes on the priority lane so it reaches the client before the stream's DATA on the bulk lane.
    async fn open(&self, id: u32, payload: &[u8]) -> Result<()> {
        self.inner
            .priority_tx
            .send(mux::encode(kind::OPEN, id, payload))
            .await
            .map_err(|_| anyhow::anyhow!("the WebSocket session is closed"))
    }
}

impl Transport for WsTransport {
    type Send = MuxSend;
    type Recv = MuxRecv;

    fn remote_ip(&self) -> IpAddr {
        self.inner.peer
    }

    async fn close(&self, code: u32, reason: &str) {
        // A connection that ended by itself carries no code: a client that comes back in that moment would read it as
        // an end it asked for.
        if !self.inner.cancel.is_cancelled() {
            let reason = &reason[..reason.floor_char_boundary(MAX_CLOSE_REASON_BYTES)];
            let _ = self.inner.close_tx.try_send((webvpn_proto::close::websocket(code), reason.to_owned()));
            self.inner.cancel.cancel();
        }
        // The writer may wait on a client that reads slowly. Waiting for it here keeps the session open until the
        // `Bye` and the close went out, so a stop, which waits for its sessions and then lets its program end, does
        // not drop them.
        let _ = tokio::time::timeout(WRITER_WAIT, self.inner.written.cancelled()).await;
    }

    fn send_datagram(&self, _data: Vec<u8>) -> Result<()> {
        anyhow::bail!("the WebSocket mux sends no datagrams toward the client")
    }

    async fn control_stream(&self) -> Result<(Self::Send, Self::Recv)> {
        // Never opened: the client knows stream 0 as the control stream.
        Ok(self.register_bidi(CONTROL_STREAM, true))
    }

    async fn open_bi(&self) -> Result<(Self::Send, Self::Recv)> {
        let id = self.alloc_id()?;
        let (send, mut recv) = self.register_bidi(id, false);
        let [a, b, c, d] = UPLOAD_WINDOW.to_be_bytes();
        self.open(id, &[stream_type::TCP, a, b, c, d]).await?;
        // Only once the OPEN is queued: a CREDIT waits for its stream's OPEN, so one owed to a stream whose OPEN never
        // went out would stay owed for the session's life.
        recv.credit = Some(self.inner.terminals.clone());
        Ok((send, recv))
    }

    async fn open_uni(&self) -> Result<Self::Send> {
        let id = self.alloc_id()?;
        let send = self.make_send(id, false);
        self.open(id, &[stream_type::UDP_DOWNLOAD]).await?;
        Ok(send)
    }

    async fn open_udp_bi(&self) -> Result<(Self::Send, Self::Recv)> {
        anyhow::bail!("the WebSocket mux has no UDP stream both ways")
    }

    async fn open_ip_bi(&self) -> Result<(Self::Send, Self::Recv)> {
        let id = self.alloc_id()?;
        let (mut send, recv) = self.register_bidi(id, false);
        send.share = TUNNEL_SHARE;
        self.open(id, &[stream_type::IP]).await?;
        Ok((send, recv))
    }

    async fn recv_datagram(&self) -> Result<Vec<u8>> {
        let mut rx = self.inner.datagram_in.lock().await;
        match rx.recv().await {
            // Its own buffer becomes the vector, with no copy.
            Some((data, _pool)) => Ok(Vec::from(data)),
            None => Err(anyhow::anyhow!("the WebSocket session is closed")),
        }
    }

    async fn accept_uni(&self) -> Result<Self::Recv> {
        std::future::pending().await
    }

    /// What the session's pool holds, and what its control stream and the datagrams waiting for it hold outside it,
    /// all as the reader counts them.
    fn held_upload(&self) -> u64 {
        let control = self.inner.inbound.lock().unwrap().get(&CONTROL_STREAM).map_or(0, |entry| entry.held());
        let pools = [&self.inner.pool, &self.inner.datagram_pool].map(|pool| pool.used.load(Ordering::Relaxed));
        (pools.iter().sum::<usize>() + control) as u64
    }

    /// Resolves once the control stream or the datagrams' pool took a chunk while it held nothing. A socket's stream
    /// does not wake it: the session looks at its uploads for as long as it holds a socket.
    async fn held_upload_rose(&self) {
        self.inner.held_rose.notified().await;
    }

    /// Resets the stream of the pool that holds the most, the oldest of those that hold as much, as the pool resets one
    /// for a chunk that does not fit, which frees what it held at once.
    fn reset_largest_holder(&self) -> Option<bool> {
        let inner = &self.inner;
        let largest = largest_holder(&inner.inbound, CONTROL_STREAM);
        let holds = inner.inbound.lock().unwrap().get(&largest).is_some_and(|entry| entry.held() > 0);
        let reset = holds && largest != CONTROL_STREAM;
        if reset {
            reset_inbound_stream(&inner.inbound, &inner.send_states, &inner.terminals, largest);
            debug!("WS stream {largest} reset for the relay's bound on held upload");
        }
        Some(reset)
    }

    /// A WebSocket close from the client is [`Ended::Closed`], and a connection that ended without one is
    /// [`Ended::Lost`].
    fn ended(&self) -> Ended {
        match self.inner.closed_by_client.load(Ordering::Acquire) {
            true => Ended::Closed,
            false => Ended::Lost,
        }
    }
}

/// Runs the mux on an upgraded WebSocket. The session ends when the client closes the WebSocket, on
/// [`Transport::close`], or when the transport is dropped.
pub(crate) fn spawn_session<S>(
    ws: WebSocketStream<S>,
    peer: IpAddr,
    metrics: Arc<Metrics>,
) -> WsTransport
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    spawn_with_session_budget(ws, peer, metrics, ByteBudget::new(SESSION_INBOUND_BYTES))
}

/// [`spawn_session`] with a pool of `bytes`.
#[cfg(test)]
pub(crate) fn spawn_session_with_pool<S>(
    ws: WebSocketStream<S>,
    peer: IpAddr,
    metrics: Arc<Metrics>,
    bytes: usize,
) -> WsTransport
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    spawn_with_session_budget(ws, peer, metrics, ByteBudget::new(bytes))
}

fn spawn_with_session_budget<S>(
    ws: WebSocketStream<S>,
    peer: IpAddr,
    metrics: Arc<Metrics>,
    session_budget: Arc<ByteBudget>,
) -> WsTransport
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (ws_sink, ws_stream) = ws.split();
    let (priority_tx, priority_rx) = mpsc::channel::<Vec<u8>>(PRIORITY_LANE_CAP);
    let (bulk_tx, bulk_rx) = mpsc::channel::<Vec<u8>>(BULK_LANE_CAP);
    let (close_tx, close_rx) = mpsc::channel::<(u16, String)>(1);
    let (datagram_in_tx, datagram_in_rx) = mpsc::channel::<InboundDatagram>(DATAGRAM_IN_CAP);
    let inbound: StreamRegistry = Arc::default();
    let send_states: SendStates = Arc::default();
    let terminals = Arc::new(Terminals::default());
    let cancel = CancellationToken::new();
    let written = CancellationToken::new();
    let closed_by_client = Arc::new(AtomicBool::new(false));
    let datagram_pool = ByteBudget::new(DATAGRAM_IN_BYTES);
    let held_rose = Arc::new(Notify::new());

    let reader = tokio::spawn(reader_task(
        ws_stream,
        inbound.clone(),
        send_states.clone(),
        terminals.clone(),
        session_budget.clone(),
        (datagram_pool.clone(), datagram_in_tx),
        held_rose.clone(),
        metrics,
        cancel.clone(),
        closed_by_client.clone(),
    ));
    let writer = tokio::spawn(writer_task(
        ws_sink,
        priority_rx,
        bulk_rx,
        close_rx,
        terminals.clone(),
        send_states.clone(),
        cancel.clone(),
        written.clone().drop_guard(),
        AbortOnDropHandle::new(reader),
    ));

    WsTransport {
        inner: Arc::new(Inner {
            peer,
            priority_tx,
            bulk_tx,
            next_id: AtomicU32::new(1),
            inbound,
            pool: session_budget,
            datagram_pool,
            held_rose,
            send_states,
            terminals,
            datagram_in: AsyncMutex::new(datagram_in_rx),
            close_tx,
            written,
            closed_by_client,
            cancel,
            _tasks: AbortOnDropHandle::new(writer),
        }),
    }
}

/// Stops routing the stream's upload and drops what the session holds of it, marks its send side so the download stops
/// counting bytes the client will discard, and parks a RESET that goes out even with both lanes full. The RESET carries
/// the code of a peer's reset, since the socket's peer is reset too: the send side's `carrier_reset` resolves first, so
/// that a socket's task that reads the stream's end knows it for the reset, and never tells the peer the upload ended.
fn reset_inbound_stream(inbound: &StreamRegistry, send_states: &SendStates, terminals: &Terminals, id: u32) {
    let state = send_states.lock().unwrap().get(&id).cloned();
    if let Some(state) = state {
        state.reset();
        state.reset_here.cancel();
    }
    let entry = inbound.lock().unwrap().remove(&id);
    if let Some(entry) = entry {
        entry.end(true);
    }
    terminals.push(id, kind::RESET, &PEER_RESET_PAYLOAD);
}

/// The stream of the session's pool that holds the most: `arriving` when it holds as much as any other, and otherwise
/// the oldest of those that hold the most.
fn largest_holder(inbound: &StreamRegistry, arriving: u32) -> u32 {
    let map = inbound.lock().unwrap();
    let holders = map.iter().filter(|(id, _)| **id != CONTROL_STREAM);
    let ranked = holders.map(|(&id, entry)| (entry.held(), id == arriving, Reverse(id)));
    ranked.max().map_or(arriving, |(.., Reverse(id))| id)
}

/// Takes room in the session's pool for a chunk of `len` bytes on stream `id`. While the chunk does not fit, the stream
/// that holds the most is reset, which frees what it held. `None` once that stream was `id`.
fn take_from_pool(
    pool: &Arc<ByteBudget>,
    len: usize,
    id: u32,
    (inbound, send_states, terminals): (&StreamRegistry, &SendStates, &Terminals),
    metrics: &Metrics,
) -> Option<ByteReservation> {
    loop {
        if let Some(charge) = ByteBudget::try_charge(pool, len) {
            return Some(charge);
        }
        let victim = largest_holder(inbound, id);
        reset_inbound_stream(inbound, send_states, terminals, victim);
        metrics.count(Counter::WsPoolResets);
        debug!("WS stream {victim} reset for the session's inbound bound");
        if victim == id {
            return None;
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn reader_task<S>(
    mut ws_stream: SplitStream<WebSocketStream<S>>,
    inbound: StreamRegistry,
    send_states: SendStates,
    terminals: Arc<Terminals>,
    session_budget: Arc<ByteBudget>,
    (datagram_budget, datagram_in_tx): (Arc<ByteBudget>, mpsc::Sender<InboundDatagram>),
    held_rose: Arc<Notify>,
    metrics: Arc<Metrics>,
    cancel: CancellationToken,
    closed_by_client: Arc<AtomicBool>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    loop {
        let msg = tokio::select! {
            _ = cancel.cancelled() => break,
            m = tokio::time::timeout(QUIET_LIMIT, ws_stream.next()) => m.unwrap_or(None),
        };
        let Some(msg) = msg else { break };
        let data: Bytes = match msg {
            Ok(Message::Binary(data)) => data,
            Ok(Message::Close(_)) => {
                closed_by_client.store(true, Ordering::Release);
                break;
            }
            Ok(Message::Ping(_) | Message::Pong(_) | Message::Text(_) | Message::Frame(_)) => continue,
            Err(e) => {
                debug!("WS read error: {e}");
                break;
            }
        };
        // What is queued is copied out of the message, which is a slice of the connection's receive buffer: a slice
        // would keep that whole buffer alive, 64 KiB or more, while the bounds count only the chunk. 1024 chunks of 1
        // byte, each with a long frame the relay drops behind it, held 95 MB as slices and 115 KB copied.
        let Some((frame_kind, id, payload)) = mux::decode(&data) else {
            continue;
        };

        match frame_kind {
            kind::DATA => {
                if payload.is_empty() {
                    continue;
                }
                let entry = inbound.lock().unwrap().get(&id).cloned();
                let Some(entry) = entry.filter(|entry| entry.is_open()) else { continue };
                if !entry.fits(payload.len()) {
                    if id == CONTROL_STREAM {
                        warn!("WS control stream backlog over its bound, closing the session");
                        break;
                    }
                    reset_inbound_stream(&inbound, &send_states, &terminals, id);
                    debug!("WS stream {id} inbound backlog over its bound, reset");
                    continue;
                }
                let pool = match id {
                    CONTROL_STREAM => None,
                    _ => {
                        let streams = (&inbound, &send_states, &*terminals);
                        let Some(charge) = take_from_pool(&session_budget, payload.len(), id, streams, &metrics) else {
                            continue;
                        };
                        Some(charge)
                    }
                };
                if entry.push(Bytes::copy_from_slice(payload), pool) && id == CONTROL_STREAM {
                    held_rose.notify_one();
                }
            }
            kind::FIN => {
                // A half close: the download keeps flowing, and what the stream holds is still read.
                let entry = inbound.lock().unwrap().get(&id).cloned();
                if let Some(entry) = entry {
                    entry.end(false);
                }
            }
            kind::RESET => {
                // Both sides. A UDP stream toward the client has no inbound entry, only a send state.
                let entry = inbound.lock().unwrap().get(&id).cloned();
                if let Some(entry) = entry {
                    entry.end(false);
                }
                let state = send_states.lock().unwrap().get(&id).cloned();
                if let Some(state) = state {
                    state.reset();
                }
            }
            kind::CREDIT if id != CONTROL_STREAM => {
                let Ok(amount) = <[u8; 4]>::try_from(payload) else {
                    continue;
                };
                let state = send_states.lock().unwrap().get(&id).cloned();
                if let Some(state) = state {
                    state.grant(u32::from_be_bytes(amount));
                }
            }
            kind::DATAGRAM => {
                if payload.is_empty() {
                    continue;
                }
                let Some((charge, first)) = ByteBudget::try_charge_noting(&datagram_budget, payload.len()) else {
                    metrics.count(Counter::WsUdpIngressDroppedFull);
                    continue;
                };
                match datagram_in_tx.try_send((Bytes::copy_from_slice(payload), charge)) {
                    Ok(()) if first => held_rose.notify_one(),
                    Ok(()) => {}
                    Err(mpsc::error::TrySendError::Full(_)) => metrics.count(Counter::WsUdpIngressDroppedFull),
                    Err(mpsc::error::TrySendError::Closed(_)) => metrics.count(Counter::WsUdpIngressDroppedClosed),
                }
            }
            _ => {}
        }
    }
    let streams: Vec<_> = inbound.lock().unwrap().drain().map(|(_, entry)| entry).collect();
    for entry in streams {
        entry.end(false);
    }
    let states: Vec<_> = send_states.lock().unwrap().values().cloned().collect();
    for state in states {
        state.reset();
    }
    cancel.cancel();
    // Read on until the client answered the close: a connection dropped with bytes unread, or that some reach later, is
    // reset, and the reset drops what is still on its way to the client, the `Bye` and the close.
    while let Some(Ok(_)) = ws_stream.next().await {}
}

/// Gives a stream back the share of its lane that a DATA frame held, which the writer took off it.
fn release_share(send_states: &SendStates, frame: &[u8]) {
    if frame[0] == kind::DATA {
        let state = send_states.lock().unwrap().get(&frame_stream_id(frame)).cloned();
        if let Some(state) = state {
            state.release_share(frame.len() - FRAME_HEADER_BYTES);
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn writer_task<S>(
    mut ws_sink: SplitSink<WebSocketStream<S>, Message>,
    mut priority_rx: mpsc::Receiver<Vec<u8>>,
    mut bulk_rx: mpsc::Receiver<Vec<u8>>,
    mut close_rx: mpsc::Receiver<(u16, String)>,
    terminals: Arc<Terminals>,
    send_states: SendStates,
    cancel: CancellationToken,
    _written: DropGuard,
    reader: AbortOnDropHandle<()>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut ping = tokio::time::interval(PING_EVERY);
    ping.set_missed_tick_behavior(MissedTickBehavior::Skip);
    ping.tick().await;

    // A bulk frame waits for its stream's OPEN, or the client drops it. The set grows by one u32 per stream, which
    // costs less than tracking when each stream ends.
    let mut opened: HashSet<u32> = HashSet::new();
    // While a frame is held here the bulk lane is not polled, since taking more would reorder them, so one slot
    // is enough.
    let mut stash: Option<Vec<u8>> = None;
    let mut priority_run = 0usize;

    enum Next {
        Close(u16, String),
        Terminal,
        Priority(Vec<u8>),
        Bulk(Vec<u8>),
        Wake,
        Ping,
    }

    loop {
        if let Some(frame) = stash.take_if(|f| opened.contains(&frame_stream_id(f))) {
            let id = frame_stream_id(&frame);
            let is_data = frame[0] == kind::DATA;
            if ws_sink.send(Message::Binary(Bytes::from(frame))).await.is_err() {
                break;
            }
            if is_data {
                terminals.note_data_written(id);
            }
            priority_run = 0;
            continue;
        }

        let has_terminal = terminals.has_eligible(&opened);
        let prefer_bulk = stash.is_none() && priority_run >= PRIORITY_QUANTUM;
        let next = if prefer_bulk {
            tokio::select! {
                biased;
                Some((code, reason)) = close_rx.recv() => Next::Close(code, reason),
                _ = cancel.cancelled() => break,
                _ = ping.tick() => Next::Ping,
                _ = std::future::ready(()), if has_terminal => Next::Terminal,
                Some(frame) = bulk_rx.recv() => Next::Bulk(frame),
                Some(frame) = priority_rx.recv() => Next::Priority(frame),
                _ = terminals.notified() => Next::Wake,
                else => break,
            }
        } else {
            tokio::select! {
                biased;
                // A queued close must win over cancellation, or the client never reads its code and reason.
                Some((code, reason)) = close_rx.recv() => Next::Close(code, reason),
                _ = cancel.cancelled() => break,
                // Ahead of the lanes, which a slow line may keep full for longer than the client may stay quiet.
                _ = ping.tick() => Next::Ping,
                _ = std::future::ready(()), if has_terminal => Next::Terminal,
                Some(frame) = priority_rx.recv() => Next::Priority(frame),
                Some(frame) = bulk_rx.recv(), if stash.is_none() => Next::Bulk(frame),
                _ = terminals.notified() => Next::Wake,
                else => break,
            }
        };

        match next {
            Next::Close(code, reason) => {
                // What the control stream queued ahead of the close, its `Bye` last, goes out first. The lane holds at
                // most PRIORITY_LANE_CAP frames, and `WsTransport::close` gives this writer a second in all.
                while let Ok(frame) = priority_rx.try_recv() {
                    if ws_sink.send(Message::Binary(Bytes::from(frame))).await.is_err() {
                        break;
                    }
                }
                let close = CloseFrame { code: CloseCode::from(code), reason: reason.into() };
                let _ = ws_sink.send(Message::Close(Some(close))).await;
                let _ = ws_sink.flush().await;
                break;
            }
            Next::Terminal => {
                // Only the writer removes entries, so the peek above still holds.
                let frame = if let Some((id, amount)) = terminals.pop_credit(&opened) {
                    mux::encode(kind::CREDIT, id, &amount.to_be_bytes())
                } else if let Some((id, frame_kind, payload)) = terminals.pop_eligible(&opened) {
                    mux::encode(frame_kind, id, payload)
                } else {
                    continue;
                };
                if ws_sink.send(Message::Binary(Bytes::from(frame))).await.is_err() {
                    break;
                }
            }
            Next::Priority(frame) => {
                let frame_kind = frame[0];
                let id = frame_stream_id(&frame);
                release_share(&send_states, &frame);
                if ws_sink.send(Message::Binary(Bytes::from(frame))).await.is_err() {
                    break;
                }
                if frame_kind == kind::OPEN {
                    opened.insert(id);
                }
                // Preferring bulk polled the bulk lane first and found it empty, so this starts a new run rather than
                // extending the last one.
                priority_run = if prefer_bulk { 1 } else { priority_run + 1 };
            }
            Next::Bulk(frame) => {
                let id = frame_stream_id(&frame);
                release_share(&send_states, &frame);
                if id != CONTROL_STREAM && !opened.contains(&id) {
                    stash = Some(frame);
                } else {
                    let is_data = frame[0] == kind::DATA;
                    if ws_sink.send(Message::Binary(Bytes::from(frame))).await.is_err() {
                        break;
                    }
                    if is_data {
                        terminals.note_data_written(id);
                    }
                    priority_run = 0;
                }
            }
            Next::Wake => {}
            Next::Ping => {
                if ws_sink.send(Message::Ping(Bytes::new())).await.is_err() {
                    break;
                }
            }
        }
    }
    // bounded, since a client that reads nothing never takes what is written ahead of the close
    let _ = tokio::time::timeout(WRITER_WAIT, ws_sink.close()).await;
    cancel.cancel();
    // the connection is dropped once both tasks ended
    let _ = reader.await;
}

#[cfg(test)]
mod tests {
    use super::*;

    use futures::FutureExt;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
    use tokio_tungstenite::tungstenite::protocol::frame::coding::{Data, OpCode};
    use tokio_tungstenite::tungstenite::protocol::frame::Frame;
    use tokio_tungstenite::tungstenite::protocol::Role;
    use webvpn_proto::close;

    use crate::testing;

    type Client = WebSocketStream<DuplexStream>;

    const TEST_TIMEOUT: Duration = Duration::from_secs(5);
    const LOCALHOST: IpAddr = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);

    async fn ws_ends() -> (WebSocketStream<DuplexStream>, Client) {
        ws_ends_holding(1 << 20).await
    }

    /// The two ends of a connection that holds at most `unsent` bytes each way that the other end has not read.
    async fn ws_ends_holding(unsent: usize) -> (WebSocketStream<DuplexStream>, Client) {
        let (server_io, client_io) = tokio::io::duplex(unsent);
        let server = WebSocketStream::from_raw_socket(server_io, Role::Server, Some(websocket_config())).await;
        let client = WebSocketStream::from_raw_socket(client_io, Role::Client, None).await;
        (server, client)
    }

    async fn ws_pair() -> (WsTransport, Client) {
        let (server, client) = ws_ends().await;
        let transport = spawn_session(server, LOCALHOST, Arc::default());
        (transport, client)
    }

    async fn ws_pair_with(pool: Arc<ByteBudget>, metrics: Arc<Metrics>) -> (WsTransport, Client) {
        let (server, client) = ws_ends().await;
        let transport = spawn_with_session_budget(server, LOCALHOST, metrics, pool);
        (transport, client)
    }

    async fn next_raw(ws: &mut Client) -> Bytes {
        loop {
            if let Message::Binary(data) = ws.next().await.expect("ws ended").expect("ws error") {
                return data;
            }
        }
    }

    /// The next frame that is not a CREDIT, which the tests that do not look at the upload's window skip.
    async fn next_binary(ws: &mut Client) -> Bytes {
        loop {
            let frame = next_raw(ws).await;
            if frame[0] != kind::CREDIT {
                return frame;
            }
        }
    }

    /// The CREDIT frames that come within `wait` of each other, as stream and amount. Fails on any other frame.
    async fn credits_within(ws: &mut Client, wait: Duration) -> Vec<(u32, u32)> {
        let mut credits = Vec::new();
        while let Ok(frame) = tokio::time::timeout(wait, next_raw(ws)).await {
            let (frame_kind, id, payload) = parts(&frame);
            assert_eq!(frame_kind, kind::CREDIT, "a frame other than CREDIT came");
            credits.push((id, u32::from_be_bytes(payload.try_into().expect("a u32"))));
        }
        credits
    }

    /// Reads frames until the CREDITs on stream `id` add up to `amount`. Fails on any other frame.
    async fn read_credit(ws: &mut Client, id: u32, amount: u64) {
        let mut credited = 0;
        while credited < amount {
            let frame = next_raw(ws).await;
            let (frame_kind, on, payload) = parts(&frame);
            assert_eq!((frame_kind, on), (kind::CREDIT, id));
            credited += u64::from(u32::from_be_bytes(payload.try_into().expect("a u32")));
        }
        assert_eq!(credited, amount);
    }

    async fn next_close(ws: &mut Client) -> CloseFrame {
        loop {
            if let Message::Close(frame) = ws.next().await.expect("ws ended").expect("ws error") {
                return frame.expect("a close code");
            }
        }
    }

    /// The id an OPEN frame announces.
    async fn next_open(ws: &mut Client) -> u32 {
        let open = next_binary(ws).await;
        assert_eq!(open[0], kind::OPEN);
        frame_stream_id(&open)
    }

    fn parts(frame: &[u8]) -> (u8, u32, &[u8]) {
        mux::decode(frame).expect("a whole frame")
    }

    async fn send_frame(ws: &mut Client, frame_kind: u8, id: u32, payload: &[u8]) {
        ws.send(Message::Binary(mux::encode(frame_kind, id, payload).into())).await.unwrap();
    }

    /// Reads the DATA frames that carry `bytes` bytes on stream `id`, written in frames of at most `MAX_DATA_PAYLOAD`.
    async fn read_data(ws: &mut Client, id: u32, bytes: usize) {
        let mut got = 0;
        for _ in 0..bytes.div_ceil(MAX_DATA_PAYLOAD) {
            let frame = next_binary(ws).await;
            let (frame_kind, stream, payload) = parts(&frame);
            assert_eq!((frame_kind, stream), (kind::DATA, id));
            got += payload.len();
        }
        assert_eq!(got, bytes);
    }

    // The client decodes these exact bytes.
    #[tokio::test]
    async fn frames_are_kind_then_big_endian_stream_then_payload() {
        tokio::time::timeout(TEST_TIMEOUT, async {
            let (transport, mut client) = ws_pair().await;
            transport.inner.next_id.store(0x0102_0304, Ordering::Relaxed);
            let (mut send, _recv) = transport.open_bi().await.unwrap();
            let _udp = transport.open_uni().await.unwrap();
            send.write_all(b"hi").await.unwrap();
            drop(send);

            assert_eq!(&next_binary(&mut client).await[..], [0, 1, 2, 3, 4, 0, 0, 0x10, 0, 0]);
            assert_eq!(&next_binary(&mut client).await[..], [0, 1, 2, 3, 5, 1]);
            assert_eq!(&next_binary(&mut client).await[..], [1, 1, 2, 3, 4, b'h', b'i']);
            assert_eq!(&next_binary(&mut client).await[..], [2, 1, 2, 3, 4]);
        })
        .await
        .expect("the frames never arrived");
    }

    #[tokio::test]
    async fn control_frames_go_ahead_of_queued_bulk_data() {
        tokio::time::timeout(TEST_TIMEOUT, async {
            let (transport, mut client) = ws_pair().await;
            let (mut control, _control_recv) = transport.control_stream().await.unwrap();
            let (mut send, _recv) = transport.open_bi().await.unwrap();
            // Nothing here yields on a current-thread runtime, so the writer first runs with both lanes holding a
            // frame, the bulk one queued first.
            send.write_all(b"bulk").await.unwrap();
            control.write_all(b"ctl").await.unwrap();

            let id = next_open(&mut client).await;
            let frame = next_binary(&mut client).await;
            assert_eq!(parts(&frame), (kind::DATA, CONTROL_STREAM, b"ctl".as_slice()));
            let frame = next_binary(&mut client).await;
            assert_eq!(parts(&frame), (kind::DATA, id, b"bulk".as_slice()));
        })
        .await
        .expect("the frames never arrived");
    }

    #[tokio::test]
    async fn control_churn_cannot_starve_bulk_downloads() {
        tokio::time::timeout(TEST_TIMEOUT, async {
            let (transport, mut client) = ws_pair().await;
            let (mut control, _control_recv) = transport.control_stream().await.unwrap();
            let (mut send, _recv) = transport.open_bi().await.unwrap();
            let id = next_open(&mut client).await;
            send.write_all(b"bulk").await.unwrap();

            for _ in 0..(PRIORITY_LANE_CAP / 2) {
                transport.inner.priority_tx.try_send(mux::encode(kind::DATA, CONTROL_STREAM, &[0u8; 16])).unwrap();
            }
            let churn = tokio::spawn(async move {
                for _ in 0..(2 * PRIORITY_LANE_CAP) {
                    if control.write_all(&[0u8; 16]).await.is_err() {
                        break;
                    }
                }
            });

            let mut saw_bulk = false;
            for _ in 0..PRIORITY_LANE_CAP {
                let frame = next_binary(&mut client).await;
                if frame[0] == kind::DATA && frame_stream_id(&frame) == id {
                    saw_bulk = true;
                    break;
                }
            }
            churn.abort();
            assert!(saw_bulk, "bulk DATA starved behind continuous control traffic");
        })
        .await
        .expect("fairness test stalled");
    }

    #[tokio::test]
    async fn quantum_bulk_service_keeps_open_before_data() {
        tokio::time::timeout(TEST_TIMEOUT, async {
            let (transport, mut client) = ws_pair().await;
            for _ in 0..(PRIORITY_QUANTUM + 8) {
                transport.inner.priority_tx.try_send(mux::encode(kind::DATA, CONTROL_STREAM, &[0u8; 8])).unwrap();
            }
            let (mut send, _recv) = transport.open_bi().await.unwrap();
            send.write_all(b"first").await.unwrap();

            let mut open_seen = false;
            let mut saw_data = false;
            for _ in 0..(PRIORITY_QUANTUM + 10) {
                let frame = next_binary(&mut client).await;
                match parts(&frame) {
                    (kind::OPEN, _, _) => open_seen = true,
                    (kind::DATA, id, payload) if id != CONTROL_STREAM => {
                        assert!(open_seen, "bulk DATA overtook its OPEN");
                        assert_eq!(payload, b"first");
                        saw_data = true;
                        break;
                    }
                    _ => {}
                }
            }
            assert!(saw_data, "the stream's DATA never arrived");
        })
        .await
        .expect("the held frame was never sent");
    }

    #[tokio::test]
    async fn a_new_stream_waits_behind_one_frame_of_each_busy_stream_not_behind_a_window() {
        tokio::time::timeout(TEST_TIMEOUT, async {
            // As a kernel's send buffer under a small bound does, the connection holds 16 KiB the client did not read.
            let unsent = 16 * 1024;
            let (server, mut client) = ws_ends_holding(unsent).await;
            let transport = spawn_session(server, LOCALHOST, Arc::default());
            let (busy, window) = (3, INITIAL_STREAM_WINDOW as usize);
            let (mut sends, mut recvs) = (Vec::new(), Vec::new());
            let mut fresh_id = 0;
            for _ in 0..=busy {
                let (send, recv) = transport.open_bi().await.unwrap();
                fresh_id = next_open(&mut client).await;
                sends.push(send);
                recvs.push(recv);
            }
            let mut fresh = sends.pop().unwrap();

            for mut send in sends {
                tokio::spawn(async move { send.write_all(&vec![0; window]).await });
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
            tokio::spawn(async move { fresh.write_all(b"new").await });
            tokio::time::sleep(Duration::from_millis(20)).await;

            let mut ahead = 0;
            loop {
                let frame = next_raw(&mut client).await;
                if parts(&frame) == (kind::DATA, fresh_id, b"new".as_slice()) {
                    break;
                }
                ahead += frame.len();
            }
            // What the connection holds, the frame being written, and the one frame each busy stream has in the lane.
            let bound = unsent + (busy + 1) * (5 + MAX_DATA_PAYLOAD);
            assert!(ahead <= bound, "{ahead} bytes went ahead of the new stream's frame, over {bound}");
            assert!(ahead < window / 4, "{ahead} bytes went ahead of the new stream's frame, near a window");
        })
        .await
        .expect("the new stream's frame never came");
    }

    #[tokio::test]
    async fn busy_streams_take_turns_on_the_bulk_lane_one_frame_each() {
        tokio::time::timeout(TEST_TIMEOUT, async {
            let (server, mut client) = ws_ends_holding(16 * 1024).await;
            let transport = spawn_session(server, LOCALHOST, Arc::default());
            let (mut sends, mut recvs) = (Vec::new(), Vec::new());
            for _ in 0..4 {
                let (send, recv) = transport.open_bi().await.unwrap();
                next_open(&mut client).await;
                sends.push(send);
                recvs.push(recv);
            }
            for mut send in sends {
                tokio::spawn(async move { send.write_all(&vec![0; 32 * MAX_DATA_PAYLOAD]).await });
            }

            let mut order = Vec::new();
            while order.len() < 64 {
                let frame = next_raw(&mut client).await;
                let (frame_kind, id, _) = parts(&frame);
                assert_eq!(frame_kind, kind::DATA);
                order.push(id);
            }
            for turn in order.windows(4) {
                let streams: HashSet<u32> = turn.iter().copied().collect();
                assert_eq!(streams.len(), 4, "a stream missed its turn in {order:?}");
            }
        })
        .await
        .expect("the streams' frames never came");
    }

    #[tokio::test]
    async fn a_tunnel_s_and_the_control_stream_hold_five_frames_worth_of_their_lane_and_a_socket_s_stream_one() {
        tokio::time::timeout(TEST_TIMEOUT, async {
            let (transport, mut client) = ws_pair().await;
            let (mut control, _control_recv) = transport.control_stream().await.unwrap();
            let (mut socket, _socket_recv) = transport.open_bi().await.unwrap();
            let (mut tunnel, _tunnel_recv) = transport.open_ip_bi().await.unwrap();
            next_open(&mut client).await;
            next_open(&mut client).await;
            // Nothing here yields on a current-thread runtime, so the writer takes no frame off the lane meanwhile.
            let queued = |stream: &mut MuxSend, write: &[u8]| {
                let mut queued = 0;
                while queued < BULK_LANE_CAP && stream.write_all(write).now_or_never().is_some() {
                    queued += 1;
                }
                queued
            };

            let packet = [0; 1500];
            assert_eq!(queued(&mut socket, &packet), MAX_DATA_PAYLOAD.div_ceil(packet.len()), "past a socket's share");
            // a tunnel's writer hands the stream up to a frame of packets at once
            let packets = [0; 10 * 1502];
            assert_eq!(queued(&mut tunnel, &packets), TUNNEL_SHARE.div_ceil(packets.len()), "past a tunnel's share");
            let held = tunnel.state.flow.lock().unwrap().in_lane;
            assert!((TUNNEL_SHARE..TUNNEL_SHARE + MAX_DATA_PAYLOAD).contains(&held), "a tunnel holds {held} bytes");
            assert!(transport.inner.bulk_tx.capacity() > 0, "the lane filled before the shares did");
            assert_eq!(queued(&mut control, &packets), CONTROL_SHARE.div_ceil(packets.len()), "past the control share");

            // each frame the client read gives its part back
            for _ in 0..CONTROL_SHARE.div_ceil(packets.len()) {
                while frame_stream_id(&next_binary(&mut client).await) != CONTROL_STREAM {}
            }
            tokio::time::timeout(TEST_TIMEOUT, control.write_all(&packets)).await.expect("the share is back").unwrap();
        })
        .await
        .expect("the lane never filled");
    }

    #[tokio::test]
    async fn a_stream_reset_or_dropped_with_a_frame_in_the_lane_holds_no_share_after_it() {
        tokio::time::timeout(TEST_TIMEOUT, async {
            let (transport, mut client) = ws_pair().await;
            let (mut reset, _reset_recv) = transport.open_bi().await.unwrap();
            let (mut dropped, _dropped_recv) = transport.open_bi().await.unwrap();
            let (mut other, _other_recv) = transport.open_bi().await.unwrap();
            next_open(&mut client).await;
            let dropped_id = next_open(&mut client).await;
            let other_id = next_open(&mut client).await;
            let frame = [1; MAX_DATA_PAYLOAD];

            // Nothing here yields, so the writer takes both frames only after the reset and the drop.
            reset.write_all(&frame).await.unwrap();
            dropped.write_all(&frame).await.unwrap();
            reset.fail();
            drop(dropped);
            while next_binary(&mut client).await != mux::encode(kind::FIN, dropped_id, &[]) {}

            assert_eq!(reset.state.flow.lock().unwrap().in_lane, 0);
            let write = reset.write(b"x").now_or_never().expect("a reset stream's write waited");
            write.expect_err("a reset stream took a write");
            other.write_all(&frame).now_or_never().expect("another stream's write waited").unwrap();
            assert_eq!(parts(&next_binary(&mut client).await), (kind::DATA, other_id, &frame[..]));
        })
        .await
        .expect("the frames never came");
    }

    #[tokio::test]
    async fn a_stream_sends_no_byte_past_its_window_until_credit() {
        tokio::time::timeout(TEST_TIMEOUT, async {
            let (transport, mut client) = ws_pair().await;
            let (mut send, _recv) = transport.open_bi().await.unwrap();
            let id = next_open(&mut client).await;
            let window = INITIAL_STREAM_WINDOW as usize;

            let mut write = tokio::spawn(async move {
                send.write_all(&vec![7u8; window + 1]).await?;
                Ok::<_, io::Error>(send)
            });
            read_data(&mut client, id, window).await;
            assert!(tokio::time::timeout(Duration::from_millis(50), next_binary(&mut client)).await.is_err());
            assert!(tokio::time::timeout(Duration::from_millis(20), &mut write).await.is_err());

            send_frame(&mut client, kind::CREDIT, id, &1u32.to_be_bytes()).await;
            let _send = write.await.unwrap().unwrap();
            let frame = next_binary(&mut client).await;
            assert_eq!(parts(&frame), (kind::DATA, id, [7u8].as_slice()));
        })
        .await
        .expect("a write within the window stalled");
    }

    #[tokio::test]
    async fn credit_adds_to_the_window_and_counts_bytes_already_sent() {
        tokio::time::timeout(TEST_TIMEOUT, async {
            let (transport, mut client) = ws_pair().await;
            let (_control_send, mut control_recv) = transport.control_stream().await.unwrap();
            let (mut send, _recv) = transport.open_bi().await.unwrap();
            let id = next_open(&mut client).await;
            let window = INITIAL_STREAM_WINDOW as usize;

            send.write_all(&vec![0u8; window - 1]).await.unwrap();
            read_data(&mut client, id, window - 1).await;

            // One byte of the window is left, so the CREDIT makes five, not four.
            send_frame(&mut client, kind::CREDIT, id, &4u32.to_be_bytes()).await;
            send_frame(&mut client, kind::DATA, CONTROL_STREAM, b"mark").await;
            control_recv.read_exact(&mut [0u8; 4]).await.unwrap();
            let mut write = tokio::spawn(async move {
                send.write_all(b"abcdef").await?;
                Ok::<_, io::Error>(send)
            });
            let frame = next_binary(&mut client).await;
            assert_eq!(parts(&frame), (kind::DATA, id, b"abcde".as_slice()));
            assert!(tokio::time::timeout(Duration::from_millis(20), &mut write).await.is_err());

            send_frame(&mut client, kind::CREDIT, id, &1u32.to_be_bytes()).await;
            let _send = write.await.unwrap().unwrap();
            let frame = next_binary(&mut client).await;
            assert_eq!(parts(&frame), (kind::DATA, id, b"f".as_slice()));
        })
        .await
        .expect("a credited write stalled");
    }

    #[tokio::test]
    async fn reset_wakes_a_writer_waiting_for_credit() {
        tokio::time::timeout(TEST_TIMEOUT, async {
            let (transport, mut client) = ws_pair().await;
            let (mut send, _recv) = transport.open_bi().await.unwrap();
            let id = next_open(&mut client).await;
            let window = INITIAL_STREAM_WINDOW as usize;

            let write = tokio::spawn(async move { send.write_all(&vec![0u8; window + 1]).await });
            read_data(&mut client, id, window).await;

            send_frame(&mut client, kind::RESET, id, &[]).await;
            write.await.unwrap().expect_err("a writer waiting for credit survived RESET");
        })
        .await
        .expect("RESET did not wake the writer waiting for credit");
    }

    #[tokio::test]
    async fn reset_wakes_a_writer_waiting_for_the_lane() {
        tokio::time::timeout(TEST_TIMEOUT, async {
            let (lane, _lane_rx) = mpsc::channel::<Vec<u8>>(1);
            lane.try_send(vec![0]).unwrap();
            let state = Arc::new(SendState::new(INITIAL_STREAM_WINDOW));
            let send_states: SendStates = Arc::default();
            send_states.lock().unwrap().insert(7, state.clone());
            let mut send = MuxSend {
                id: 7,
                lane: PollSender::new(lane),
                send_states,
                state: state.clone(),
                terminals: Arc::default(),
                fin_sent: false,
                share: MAX_DATA_PAYLOAD,
            };

            let write = tokio::spawn(async move { send.write_all(b"x").await });
            tokio::task::yield_now().await;
            assert!(state.flow.lock().unwrap().write_waker.is_some());

            state.reset();
            write.await.unwrap().expect_err("a writer waiting for the lane survived RESET");
        })
        .await
        .expect("RESET did not wake the writer waiting for the lane");
    }

    #[tokio::test]
    async fn download_fin_keeps_client_upload_flowing() {
        tokio::time::timeout(TEST_TIMEOUT, async {
            let (transport, mut client) = ws_pair().await;
            let (send, mut recv) = transport.open_bi().await.unwrap();
            let id = next_open(&mut client).await;

            drop(send);
            assert_eq!(next_binary(&mut client).await, mux::encode(kind::FIN, id, &[]));

            send_frame(&mut client, kind::DATA, id, b"tail").await;
            let mut buf = [0u8; 4];
            recv.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"tail");

            send_frame(&mut client, kind::FIN, id, &[]).await;
            assert_eq!(recv.read(&mut buf).await.unwrap(), 0);
        })
        .await
        .expect("the upload stalled after the download finished");
    }

    #[tokio::test]
    async fn drop_fin_survives_a_full_bulk_lane() {
        tokio::time::timeout(TEST_TIMEOUT, async {
            let (transport, mut client) = ws_pair().await;
            let (send, _recv) = transport.open_bi().await.unwrap();
            let id = next_open(&mut client).await;
            let (mut other, _other_recv) = transport.open_bi().await.unwrap();

            for _ in 0..BULK_LANE_CAP {
                other.write_all(&[0u8; 8]).await.unwrap();
            }
            assert_eq!(transport.inner.bulk_tx.capacity(), 0);
            drop(send);

            let mut saw_fin = false;
            for _ in 0..(BULK_LANE_CAP + 2) {
                let frame = next_binary(&mut client).await;
                if parts(&frame) == (kind::FIN, id, &[][..]) {
                    saw_fin = true;
                    break;
                }
            }
            assert!(saw_fin, "the dropped stream's FIN never arrived");
        })
        .await
        .expect("the FIN was lost while the bulk lane was full");
    }

    #[tokio::test]
    async fn drop_fin_follows_queued_stream_data() {
        tokio::time::timeout(TEST_TIMEOUT, async {
            let (transport, mut client) = ws_pair().await;
            let (mut send, _recv) = transport.open_bi().await.unwrap();
            let id = next_open(&mut client).await;

            send.write_all(b"tail").await.unwrap();
            drop(send);

            let frame = next_binary(&mut client).await;
            assert_eq!(parts(&frame), (kind::DATA, id, b"tail".as_slice()));
            assert_eq!(next_binary(&mut client).await, mux::encode(kind::FIN, id, &[]));
        })
        .await
        .expect("the FIN never arrived after the DATA");
    }

    #[tokio::test]
    async fn a_failed_stream_resets_with_the_peer_reset_code_after_its_data() {
        tokio::time::timeout(TEST_TIMEOUT, async {
            let (transport, mut client) = ws_pair().await;
            let (mut send, _recv) = transport.open_bi().await.unwrap();
            let id = next_open(&mut client).await;

            send.write_all(b"tail").await.unwrap();
            send.fail();
            drop(send);

            let frame = next_binary(&mut client).await;
            assert_eq!(parts(&frame), (kind::DATA, id, b"tail".as_slice()));
            assert_eq!(next_binary(&mut client).await, mux::encode(kind::RESET, id, &[0, 0, 0, 1]));
            // A FIN still owed for the stream would go out ahead of the next stream's OPEN.
            let _next = transport.open_bi().await.unwrap();
            assert_eq!(next_binary(&mut client).await[0], kind::OPEN);
        })
        .await
        .expect("the stream's RESET never arrived");
    }

    #[test]
    fn a_terminal_reset_replaces_fin_and_is_never_replaced() {
        let terminals = Terminals::default();
        let opened = HashSet::from([3u32, 4]);

        terminals.push(3, kind::FIN, &[]);
        terminals.push(3, kind::RESET, &[]);
        assert_eq!(terminals.pop_eligible(&opened), Some((3, kind::RESET, &[][..])));
        assert_eq!(terminals.pop_eligible(&opened), None);

        terminals.push(4, kind::RESET, &PEER_RESET_PAYLOAD);
        terminals.push(4, kind::FIN, &[]);
        terminals.push(4, kind::RESET, &[]);
        assert_eq!(terminals.pop_eligible(&opened), Some((4, kind::RESET, &PEER_RESET_PAYLOAD[..])));
    }

    #[test]
    fn terminals_wait_for_open_and_queued_data() {
        let terminals = Terminals::default();
        terminals.note_data_queued(5);
        terminals.push(5, kind::FIN, &[]);

        let opened = HashSet::from([5u32]);
        assert_eq!(terminals.pop_eligible(&opened), None);
        terminals.note_data_written(5);
        assert_eq!(terminals.pop_eligible(&HashSet::new()), None);
        assert_eq!(terminals.pop_eligible(&opened), Some((5, kind::FIN, &[][..])));
    }

    #[tokio::test]
    async fn inbound_overflow_resets_both_sides() {
        tokio::time::timeout(TEST_TIMEOUT, async {
            let (transport, mut client) = ws_pair().await;
            let (mut send, _recv) = transport.open_bi().await.unwrap();
            let id = next_open(&mut client).await;

            let chunk = vec![0u8; MAX_DATA_PAYLOAD];
            for _ in 0..(INBOUND_STREAM_BYTES / MAX_DATA_PAYLOAD + 8) {
                send_frame(&mut client, kind::DATA, id, &chunk).await;
            }
            assert_eq!(next_binary(&mut client).await, mux::encode(kind::RESET, id, &PEER_RESET_PAYLOAD));
            assert!(send.carrier_reset().now_or_never().is_some(), "the socket's peer would not be reset");
            send.write(b"x").await.expect_err("the download survived its own RESET");
        })
        .await
        .expect("the overflow RESET never arrived");
    }

    /// Sends `bytes` bytes on stream `id`, in frames of at most `MAX_DATA_PAYLOAD`.
    async fn send_bytes(ws: &mut Client, id: u32, bytes: usize) {
        let frame = [7; MAX_DATA_PAYLOAD];
        for at in (0..bytes).step_by(MAX_DATA_PAYLOAD) {
            send_frame(ws, kind::DATA, id, &frame[..MAX_DATA_PAYLOAD.min(bytes - at)]).await;
        }
    }

    /// Returns once the reader took every frame sent before it, since it handles them in order.
    async fn mark(ws: &mut Client, control: &mut MuxRecv) {
        send_frame(ws, kind::DATA, CONTROL_STREAM, b"mark").await;
        control.read_exact(&mut [0; 4]).await.unwrap();
    }

    /// The streams of the RESET frames that come within `wait` of each other, each with the code of a peer's reset.
    /// Fails on any other frame.
    async fn resets_within(ws: &mut Client, wait: Duration) -> Vec<u32> {
        let mut resets = Vec::new();
        while let Ok(frame) = tokio::time::timeout(wait, next_raw(ws)).await {
            let (frame_kind, id, payload) = parts(&frame);
            assert_eq!((frame_kind, payload), (kind::RESET, &PEER_RESET_PAYLOAD[..]), "a frame other than RESET came");
            resets.push(id);
        }
        resets
    }

    /// A client fills the whole window of each of `windows + more` streams in turn, on a session whose pool holds
    /// `windows` windows, and nothing reads them.
    async fn a_client_fills_more_windows_than_the_pool_holds(windows: usize, more: usize) {
        let window = UPLOAD_WINDOW as usize;
        let pool = ByteBudget::new(windows * window);
        let (transport, mut client) = ws_pair_with(pool.clone(), Arc::default()).await;
        let (_control_send, mut control) = transport.control_stream().await.unwrap();
        let mut streams = Vec::new();
        for _ in 0..windows + more {
            let (send, recv) = transport.open_bi().await.unwrap();
            streams.push((next_open(&mut client).await, send, recv));
        }
        let (used, wait) = (|| pool.used.load(Ordering::Relaxed), Duration::from_millis(50));

        for (id, ..) in &streams[..windows] {
            send_bytes(&mut client, *id, window).await;
        }
        mark(&mut client, &mut control).await;
        assert_eq!(resets_within(&mut client, wait).await, []);
        assert_eq!(used(), windows * window);
        // Each window past the pool resets the oldest of the streams that hold a whole window, at the new stream's
        // first chunk, and the new stream then holds its whole window.
        for (shed, (id, ..)) in streams[windows..].iter().enumerate() {
            send_bytes(&mut client, *id, window).await;
            mark(&mut client, &mut control).await;
            assert_eq!(resets_within(&mut client, wait).await, [streams[shed].0]);
            assert_eq!(used(), windows * window);
        }
        assert_eq!(pool.peak.load(Ordering::Relaxed), windows * window);

        // What a shed stream held is gone, so its reader reads its end at once, its download fails, and its socket's
        // peer is to be reset.
        for (_, send, recv) in &mut streams[..more] {
            assert_eq!(recv.read(&mut [0; 1]).await.unwrap(), 0);
            send.write(b"x").await.expect_err("a shed stream's download went on");
            assert!(send.carrier_reset().now_or_never().is_some(), "a shed stream's peer would not be reset");
        }
        // The others still carry their bytes both ways, and a new stream opens with a whole window.
        let mut buf = vec![0; window];
        for (id, send, recv) in &mut streams[more..] {
            assert!(send.carrier_reset().now_or_never().is_none(), "a stream kept would reset its peer");
            recv.read_exact(&mut buf).await.unwrap();
            read_credit(&mut client, *id, window as u64).await;
            send.write_all(b"down").await.unwrap();
            assert_eq!(parts(&next_binary(&mut client).await), (kind::DATA, *id, b"down".as_slice()));
        }
        assert_eq!(used(), 0);
        let _fresh = transport.open_bi().await.unwrap();
        let open = next_raw(&mut client).await;
        assert_eq!(parts(&open).2, [&[stream_type::TCP][..], &UPLOAD_WINDOW.to_be_bytes()].concat());
    }

    #[tokio::test]
    async fn a_session_never_holds_more_than_its_pool_and_sheds_the_oldest_whole_window_one_at_a_time() {
        let fills = a_client_fills_more_windows_than_the_pool_holds(4, 3);
        tokio::time::timeout(TEST_TIMEOUT, fills).await.expect("the session stalled");
    }

    #[tokio::test]
    async fn a_session_never_holds_more_than_its_64_mib_pool() {
        let fills = a_client_fills_more_windows_than_the_pool_holds(SESSION_INBOUND_BYTES / UPLOAD_WINDOW as usize, 4);
        tokio::time::timeout(TEST_TIMEOUT, fills).await.expect("the session stalled");
    }

    #[tokio::test]
    async fn a_chunk_over_the_pool_resets_the_streams_that_hold_the_most_and_on_a_tie_its_own() {
        tokio::time::timeout(TEST_TIMEOUT, async {
            const K: usize = 1024;
            // what each stream holds, the room the pool has left, the chunk that then comes on the last stream, and
            // the streams it resets
            let cases: [(&[usize], usize, usize, &[usize]); 6] = [
                (&[300 * K, 500 * K, 200 * K], 0, 16 * K, &[1]),
                (&[300 * K, 200 * K, 500 * K], 0, 16 * K, &[2]),
                (&[400 * K, 200 * K, 400 * K], 0, 16 * K, &[2]),
                (&[400 * K, 400 * K, 200 * K], 0, 16 * K, &[0]),
                (&[100 * K, 100 * K, 100 * K, 0], 0, 150 * K, &[0, 1]),
                (&[0, 0], 512, 1024, &[1]),
            ];
            for (held, room, chunk, reset) in cases {
                let pool = ByteBudget::new(held.iter().sum::<usize>() + room);
                let (transport, mut client) = ws_pair_with(pool.clone(), Arc::default()).await;
                let (_control_send, mut control) = transport.control_stream().await.unwrap();
                let mut streams = Vec::new();
                for &bytes in held {
                    let (send, recv) = transport.open_bi().await.unwrap();
                    let id = next_open(&mut client).await;
                    send_bytes(&mut client, id, bytes).await;
                    streams.push((id, send, recv));
                }
                let last = held.len() - 1;
                send_frame(&mut client, kind::DATA, streams[last].0, &vec![9; chunk]).await;
                mark(&mut client, &mut control).await;

                let shed = resets_within(&mut client, Duration::from_millis(50)).await;
                let shed: HashSet<u32> = shed.into_iter().collect();
                assert_eq!(shed, reset.iter().map(|&at| streams[at].0).collect(), "{held:?}, a chunk of {chunk}");
                let kept = |at: usize| match (reset.contains(&at), at == last) {
                    (true, _) => 0,
                    (false, true) => held[at] + chunk,
                    (false, false) => held[at],
                };
                assert_eq!(pool.used.load(Ordering::Relaxed), (0..held.len()).map(kept).sum::<usize>());
                for (at, (_, _, recv)) in streams.iter_mut().enumerate() {
                    recv.read_exact(&mut vec![0; kept(at)]).await.unwrap();
                    if reset.contains(&at) {
                        assert_eq!(recv.read(&mut [0; 1]).await.unwrap(), 0);
                    }
                }
            }
        })
        .await
        .expect("the session stalled");
    }

    #[tokio::test]
    async fn a_stream_the_client_finished_or_reset_counts_in_the_pool_until_it_is_read() {
        tokio::time::timeout(TEST_TIMEOUT, async {
            const K: usize = 1024;
            for end in [kind::FIN, kind::RESET] {
                let pool = ByteBudget::new(1000 * K);
                let (transport, mut client) = ws_pair_with(pool.clone(), Arc::default()).await;
                let (_control_send, mut control) = transport.control_stream().await.unwrap();
                let (_ended_send, mut ended_recv) = transport.open_bi().await.unwrap();
                let (_send, mut recv) = transport.open_bi().await.unwrap();
                let ended = next_open(&mut client).await;
                let id = next_open(&mut client).await;

                send_bytes(&mut client, ended, 600 * K).await;
                send_frame(&mut client, end, ended, &[]).await;
                send_bytes(&mut client, id, 400 * K).await;
                send_bytes(&mut client, id, 16 * K).await;
                mark(&mut client, &mut control).await;

                assert_eq!(resets_within(&mut client, Duration::from_millis(50)).await, [ended]);
                assert_eq!(pool.used.load(Ordering::Relaxed), 416 * K);
                assert_eq!(ended_recv.read(&mut [0; 1]).await.unwrap(), 0);
                recv.read_exact(&mut vec![0; 416 * K]).await.unwrap();
            }
        })
        .await
        .expect("the session stalled");
    }

    // A client's FIN or RESET leaves a stream's `carrier_reset` pending, so that its socket's peer reads the clean end
    // the client asked for once the stream is read, and a reset of the relay's that drops what the stream still holds
    // resolves it, also on a stream the client ended first. The session's end leaves it pending too.
    #[tokio::test]
    async fn only_a_reset_of_the_relay_s_own_resolves_a_stream_s_carrier_reset() {
        tokio::time::timeout(TEST_TIMEOUT, async {
            for end in [kind::FIN, kind::RESET] {
                let (transport, mut client) = ws_pair().await;
                let (_control_send, mut control) = transport.control_stream().await.unwrap();
                let (send, mut recv) = transport.open_bi().await.unwrap();
                let id = next_open(&mut client).await;
                send_bytes(&mut client, id, 1024).await;
                send_frame(&mut client, end, id, &[]).await;
                mark(&mut client, &mut control).await;
                assert!(send.carrier_reset().now_or_never().is_none(), "the client's end resolved it");

                assert_eq!(transport.reset_largest_holder(), Some(true));
                assert!(send.carrier_reset().now_or_never().is_some(), "the relay's reset left it pending");
                assert_eq!(recv.read(&mut [0; 1]).await.unwrap(), 0);
            }

            let (transport, client) = ws_pair().await;
            let (mut send, _recv) = transport.open_bi().await.unwrap();
            drop(client);
            transport.inner.written.cancelled().await;
            send.write(b"x").await.expect_err("the stream outlived its session");
            assert!(send.carrier_reset().now_or_never().is_none(), "the session's end resolved it");
        })
        .await
        .expect("the session stalled");
    }

    #[test]
    fn the_largest_holder_is_the_arriving_stream_on_a_tie_then_the_oldest_and_never_the_control_stream() {
        let inbound: StreamRegistry = Arc::default();
        let insert = |id: u32, held: usize| {
            let entry = Inbound::new(INBOUND_STREAM_BYTES, INBOUND_STREAM_CAP);
            if held > 0 {
                entry.push(Bytes::from(vec![0; held]), None);
            }
            inbound.lock().unwrap().insert(id, entry);
        };

        insert(CONTROL_STREAM, 4096);
        insert(9, 0);
        assert_eq!(largest_holder(&inbound, 9), 9);
        insert(7, MIN_CHUNK_CHARGE);
        assert_eq!(largest_holder(&inbound, 9), 7);
        insert(8, MIN_CHUNK_CHARGE);
        assert_eq!(largest_holder(&inbound, 9), 7);
        assert_eq!(largest_holder(&inbound, 8), 8);
        insert(10, MIN_CHUNK_CHARGE + 1);
        assert_eq!(largest_holder(&inbound, 8), 10);
    }

    #[tokio::test]
    async fn what_a_session_queues_of_a_message_has_a_buffer_of_its_own() {
        tokio::time::timeout(TEST_TIMEOUT, async {
            let (transport, mut client) = ws_pair().await;
            let (_control_send, _control_recv) = transport.control_stream().await.unwrap();
            let (_tcp_send, _tcp_recv) = transport.open_bi().await.unwrap();
            let (_ip_send, _ip_recv) = transport.open_ip_bi().await.unwrap();
            let tcp = next_open(&mut client).await;
            let ip = next_open(&mut client).await;

            for id in [tcp, ip, CONTROL_STREAM] {
                send_frame(&mut client, kind::DATA, id, b"queued").await;
            }
            send_frame(&mut client, kind::DATAGRAM, 0, b"queued").await;
            let (datagram, _pool) = transport.inner.datagram_in.lock().await.recv().await.unwrap();
            assert_eq!(&datagram[..], b"queued");
            assert!(datagram.is_unique(), "the datagram shares the message's buffer");
            // The reader handles frames in order, so the streams' chunks are queued too.
            let inbound = transport.inner.inbound.lock().unwrap();
            for id in [tcp, ip, CONTROL_STREAM] {
                let state = inbound[&id].state.lock().unwrap();
                assert_eq!(&state.chunks[0].data[..], b"queued");
                assert!(state.chunks[0].data.is_unique(), "stream {id}'s chunk shares the message's buffer");
            }
        })
        .await
        .expect("the frames were never queued");
    }

    #[tokio::test]
    async fn tiny_write_bursts_do_not_force_a_reset() {
        tokio::time::timeout(TEST_TIMEOUT, async {
            let (transport, mut client) = ws_pair().await;
            let (mut send, mut recv) = transport.open_bi().await.unwrap();
            let id = next_open(&mut client).await;

            for i in 0..=255u8 {
                send_frame(&mut client, kind::DATA, id, &[i]).await;
            }
            send_frame(&mut client, kind::FIN, id, &[]).await;

            let mut buf = Vec::new();
            recv.read_to_end(&mut buf).await.unwrap();
            assert_eq!(buf.len(), 256);

            send.write_all(b"ok").await.unwrap();
            let frame = next_binary(&mut client).await;
            assert_eq!(parts(&frame), (kind::DATA, id, b"ok".as_slice()));
        })
        .await
        .expect("a burst of tiny writes stalled the stream");
    }

    #[tokio::test]
    async fn a_tcp_stream_opens_with_the_client_window_and_the_others_without() {
        tokio::time::timeout(TEST_TIMEOUT, async {
            let (transport, mut client) = ws_pair().await;
            let _tcp = transport.open_bi().await.unwrap();
            let _udp = transport.open_uni().await.unwrap();
            let _ip = transport.open_ip_bi().await.unwrap();

            let window = [&[stream_type::TCP][..], &UPLOAD_WINDOW.to_be_bytes()].concat();
            assert_eq!(parts(&next_raw(&mut client).await), (kind::OPEN, 1, &window[..]));
            assert_eq!(parts(&next_raw(&mut client).await), (kind::OPEN, 2, &[stream_type::UDP_DOWNLOAD][..]));
            assert_eq!(parts(&next_raw(&mut client).await), (kind::OPEN, 3, &[stream_type::IP][..]));
        })
        .await
        .expect("the OPEN frames never arrived");
    }

    #[tokio::test]
    async fn the_pongs_a_client_leaves_unread_are_bounded_and_the_last_ping_is_answered() {
        const PINGS: u32 = 16 * 1024;
        let (server, mut client) = ws_ends_holding(16 * 1024).await;
        let transport = spawn_session(server, LOCALHOST, Arc::default());
        let (_control, mut requests) = transport.control_stream().await.unwrap();
        let before = testing::live();
        for ping in 0..PINGS {
            let mut payload = vec![0; 125];
            payload[..4].copy_from_slice(&ping.to_be_bytes());
            client.send(Message::Ping(payload.into())).await.unwrap();
        }
        // the relay reads in order, so it answered every ping once it read this
        client.send(Message::Binary(mux::encode(kind::DATA, CONTROL_STREAM, b"last").into())).await.unwrap();
        tokio::time::timeout(TEST_TIMEOUT, requests.read_exact(&mut [0; 4])).await.unwrap().unwrap();
        let held = testing::live() - before;
        assert!(held < 1 << 20, "{held} bytes held for {PINGS} pongs of 127 bytes");

        let last = async {
            loop {
                if let Message::Pong(payload) = client.next().await.expect("the session goes on").unwrap() {
                    if payload[..4] == (PINGS - 1).to_be_bytes() {
                        break;
                    }
                }
            }
        };
        tokio::time::timeout(TEST_TIMEOUT, last).await.expect("the last ping is answered");
    }

    #[tokio::test]
    async fn a_client_whose_unread_pongs_leave_no_room_for_a_frame_loses_its_session() {
        let (server, mut client) = ws_ends_holding(16 * 1024).await;
        let transport = spawn_session(server, LOCALHOST, Arc::default());
        let (mut control, mut requests) = transport.control_stream().await.unwrap();
        for _ in 0..4096 {
            client.send(Message::Ping(vec![0; 125].into())).await.unwrap();
        }
        // the relay reads in order, so it answered every ping once it read this
        client.send(Message::Binary(mux::encode(kind::DATA, CONTROL_STREAM, b"last").into())).await.unwrap();
        tokio::time::timeout(TEST_TIMEOUT, requests.read_exact(&mut [0; 4])).await.unwrap().unwrap();
        assert!(!transport.inner.cancel.is_cancelled(), "unread pongs alone end nothing");

        control.write_all(&[0; 1024]).await.unwrap();
        let ended = tokio::time::timeout(TEST_TIMEOUT, transport.inner.cancel.cancelled()).await;
        assert!(ended.is_ok(), "a session that can send nothing more goes on");
    }

    #[tokio::test]
    async fn the_relay_credits_a_chunk_once_read_whole_and_a_small_one_as_512() {
        tokio::time::timeout(TEST_TIMEOUT, async {
            let (transport, mut client) = ws_pair().await;
            let (_send, mut recv) = transport.open_bi().await.unwrap();
            let id = next_open(&mut client).await;
            let wait = Duration::from_millis(50);

            send_frame(&mut client, kind::DATA, id, &[1; 1000]).await;
            send_frame(&mut client, kind::DATA, id, &[]).await;
            send_frame(&mut client, kind::DATA, id, &[2; 10]).await;
            assert_eq!(credits_within(&mut client, wait).await, []);
            recv.read_exact(&mut [0; 1010]).await.unwrap();
            read_credit(&mut client, id, 1000 + MIN_CHUNK_CHARGE as u64).await;

            send_frame(&mut client, kind::DATA, id, &[3; 100 * 1024]).await;
            let mut buf = vec![0; 64 * 1024];
            recv.read_exact(&mut buf).await.unwrap();
            assert_eq!(credits_within(&mut client, wait).await, []);
            recv.read_exact(&mut buf[..36 * 1024]).await.unwrap();
            assert_eq!(credits_within(&mut client, wait).await, [(id, 100 * 1024)]);
        })
        .await
        .expect("the credit never came");
    }

    #[tokio::test]
    async fn the_ip_and_control_streams_are_never_credited() {
        tokio::time::timeout(TEST_TIMEOUT, async {
            let (transport, mut client) = ws_pair().await;
            let (_control_send, mut control_recv) = transport.control_stream().await.unwrap();
            let (_ip_send, mut ip_recv) = transport.open_ip_bi().await.unwrap();
            let id = next_open(&mut client).await;

            send_frame(&mut client, kind::DATA, id, b"packet").await;
            send_frame(&mut client, kind::DATA, CONTROL_STREAM, b"ctl").await;
            ip_recv.read_exact(&mut [0; 6]).await.unwrap();
            control_recv.read_exact(&mut [0; 3]).await.unwrap();
            drop(ip_recv);
            assert_eq!(credits_within(&mut client, Duration::from_millis(50)).await, []);
        })
        .await
        .expect("the streams stalled");
    }

    #[tokio::test]
    async fn a_client_that_keeps_to_its_window_is_never_reset() {
        tokio::time::timeout(TEST_TIMEOUT, async {
            let (transport, mut client) = ws_pair().await;
            let (_send, mut recv) = transport.open_bi().await.unwrap();
            let id = next_open(&mut client).await;
            let window = UPLOAD_WINDOW as usize;
            let frame = vec![5; 16 * 1024];
            let mut buf = vec![0; window];

            for _ in 0..window / frame.len() {
                send_frame(&mut client, kind::DATA, id, &frame).await;
            }
            assert!(tokio::time::timeout(Duration::from_millis(100), next_raw(&mut client)).await.is_err());
            recv.read_exact(&mut buf).await.unwrap();
            read_credit(&mut client, id, window as u64).await;

            for _ in 0..window / frame.len() {
                send_frame(&mut client, kind::DATA, id, &frame).await;
            }
            recv.read_exact(&mut buf).await.unwrap();
            read_credit(&mut client, id, window as u64).await;
        })
        .await
        .expect("an upload within its window stalled");
    }

    /// Waits for the session to end, as the relay's writer and the client see it.
    async fn ended(transport: &WsTransport, client: &mut Client) {
        transport.inner.written.cancelled().await;
        loop {
            match client.next().await {
                None | Some(Ok(Message::Close(_))) | Some(Err(_)) => break,
                Some(Ok(_)) => {}
            }
        }
    }

    #[tokio::test]
    async fn a_message_at_the_limit_passes_and_a_frame_or_message_a_byte_longer_ends_the_session() {
        tokio::time::timeout(TEST_TIMEOUT, async {
            let most = MAX_UPLOAD_PAYLOAD;
            let (transport, mut client) = ws_pair().await;
            let (_send, mut recv) = transport.open_bi().await.unwrap();
            let id = next_open(&mut client).await;
            let frame = mux::encode(kind::DATA, id, &vec![9; most]);
            assert_eq!(frame.len(), MAX_WS_MESSAGE_BYTES);
            client.send(Message::Binary(frame.into())).await.unwrap();
            let mut got = vec![0; most];
            recv.read_exact(&mut got).await.unwrap();
            assert!(got.iter().all(|byte| *byte == 9));
            read_credit(&mut client, id, most as u64).await;

            // The relay ends the connection at the frame's header, so the rest of the frame may not go out.
            let _ = client.send(Message::Binary(mux::encode(kind::DATA, id, &vec![9; most + 1]).into())).await;
            ended(&transport, &mut client).await;

            // The same message in two frames, each under the cap.
            let (transport, mut client) = ws_pair().await;
            let (_send, _recv) = transport.open_bi().await.unwrap();
            let id = next_open(&mut client).await;
            let mut first = mux::encode(kind::DATA, id, &vec![9; most + 1]);
            let rest = first.split_off(first.len() / 2);
            client.send(Message::Frame(Frame::message(first, OpCode::Data(Data::Binary), false))).await.unwrap();
            let _ = client.send(Message::Frame(Frame::message(rest, OpCode::Data(Data::Continue), true))).await;
            ended(&transport, &mut client).await;
        })
        .await
        .expect("the session outlived a frame or a message over the cap");
    }

    #[tokio::test]
    async fn credit_goes_ahead_of_queued_bulk_frames() {
        tokio::time::timeout(TEST_TIMEOUT, async {
            let (transport, mut client) = ws_pair().await;
            let (mut send, mut recv) = transport.open_bi().await.unwrap();
            let id = next_open(&mut client).await;

            send_frame(&mut client, kind::DATA, id, b"up").await;
            recv.read_exact(&mut [0; 2]).await.unwrap();
            // Nothing from here on yields on a current-thread runtime, so the writer next runs with the CREDIT owed
            // and the bulk lane full.
            for _ in 0..BULK_LANE_CAP {
                send.write_all(b"down").await.unwrap();
            }
            assert_eq!(transport.inner.bulk_tx.capacity(), 0);

            let charge = (MIN_CHUNK_CHARGE as u32).to_be_bytes();
            let mut ahead = 0;
            loop {
                let frame = next_raw(&mut client).await;
                match parts(&frame) {
                    (kind::DATA, on, _) if on == id => ahead += 1,
                    credit => {
                        assert_eq!(credit, (kind::CREDIT, id, &charge[..]));
                        break;
                    }
                }
            }
            // The writer waited on the lanes when the CREDIT came, so it may write the frame it took first.
            assert!(ahead <= 1, "{ahead} queued frames went ahead of the CREDIT");
        })
        .await
        .expect("the frames never arrived");
    }

    #[tokio::test]
    async fn a_stream_the_relay_stops_reading_frees_the_client_window() {
        tokio::time::timeout(TEST_TIMEOUT, async {
            let (transport, mut client) = ws_pair().await;
            let (_control_send, mut control_recv) = transport.control_stream().await.unwrap();
            let (_send, recv) = transport.open_bi().await.unwrap();
            let (_finished_send, finished_recv) = transport.open_bi().await.unwrap();
            let id = next_open(&mut client).await;
            let finished = next_open(&mut client).await;

            drop(recv);
            assert_eq!(parts(&next_raw(&mut client).await), (kind::CREDIT, id, &u32::MAX.to_be_bytes()[..]));

            send_frame(&mut client, kind::FIN, finished, &[]).await;
            // The reader handles frames in order, so the mark arriving means it took the FIN.
            send_frame(&mut client, kind::DATA, CONTROL_STREAM, b"mark").await;
            control_recv.read_exact(&mut [0; 4]).await.unwrap();
            drop(finished_recv);
            assert_eq!(credits_within(&mut client, Duration::from_millis(50)).await, []);
        })
        .await
        .expect("the credit never came");
    }

    #[tokio::test]
    async fn a_stream_dropped_with_bytes_queued_and_part_read_ends_its_window_and_credits_nothing_else() {
        tokio::time::timeout(TEST_TIMEOUT, async {
            let (transport, mut client) = ws_pair().await;
            let (_send, mut recv) = transport.open_bi().await.unwrap();
            let id = next_open(&mut client).await;
            let wait = Duration::from_millis(50);

            send_frame(&mut client, kind::DATA, id, &[1; 1000]).await;
            send_frame(&mut client, kind::DATA, id, &[2; 1000]).await;
            recv.read_exact(&mut [0; 600]).await.unwrap();
            assert_eq!(credits_within(&mut client, wait).await, []);
            drop(recv);
            assert_eq!(credits_within(&mut client, wait).await, [(id, u32::MAX)]);
        })
        .await
        .expect("the credit never came");
    }

    #[test]
    fn a_credit_of_u32_max_goes_out_alone_and_nothing_follows_it() {
        let terminals = Terminals::default();
        let opened = HashSet::from([3u32]);
        terminals.credit(3, 512);
        terminals.credit(3, u64::from(u32::MAX));
        assert_eq!(terminals.pop_credit(&opened), Some((3, u32::MAX)));
        assert_eq!(terminals.pop_credit(&opened), None);
    }

    #[tokio::test]
    async fn a_stream_whose_open_was_never_queued_owes_no_credit() {
        tokio::time::timeout(TEST_TIMEOUT, async {
            let (transport, client) = ws_pair().await;
            drop(client);
            transport.inner.written.cancelled().await;
            assert!(transport.open_bi().await.is_err());
            assert!(transport.inner.terminals.state.lock().unwrap().credits.is_empty());
        })
        .await
        .expect("the session never ended");
    }

    #[test]
    fn byte_budget_floors_charges_and_releases_on_drop() {
        let budget = ByteBudget::new(4 * MIN_CHUNK_CHARGE);
        let small = ByteBudget::try_charge(&budget, 1).unwrap();
        assert_eq!(small.amount, MIN_CHUNK_CHARGE);
        let rest = ByteBudget::try_charge(&budget, 3 * MIN_CHUNK_CHARGE).unwrap();
        assert!(ByteBudget::try_charge(&budget, 1).is_none());
        drop(small);
        assert!(ByteBudget::try_charge(&budget, MIN_CHUNK_CHARGE).is_some());
        drop(rest);
        assert!(ByteBudget::try_charge(&budget, usize::MAX).is_none());
        assert!(ByteBudget::try_charge(&budget, MIN_CHUNK_CHARGE).is_some());
    }

    #[tokio::test]
    async fn datagram_ingress_drops_and_counts_what_it_cannot_hold() {
        tokio::time::timeout(TEST_TIMEOUT, async {
            let metrics = Arc::new(Metrics::default());
            let pool = ByteBudget::new(SESSION_INBOUND_BYTES);
            let (transport, mut client) = ws_pair_with(pool, metrics.clone()).await;
            let (_control_send, mut control_recv) = transport.control_stream().await.unwrap();
            let mut mark = [0u8; 4];

            for _ in 0..(DATAGRAM_IN_CAP + 16) {
                send_frame(&mut client, kind::DATAGRAM, 0, &[1u8; 16]).await;
            }
            // The reader handles frames in order, so the mark arriving means every datagram before it was handled.
            send_frame(&mut client, kind::DATA, CONTROL_STREAM, b"mark").await;
            control_recv.read_exact(&mut mark).await.unwrap();
            assert_eq!(metrics.get(Counter::WsUdpIngressDroppedFull), 16);

            for _ in 0..DATAGRAM_IN_CAP {
                transport.recv_datagram().await.unwrap();
            }
            send_frame(&mut client, kind::DATAGRAM, 0, b"after").await;
            assert_eq!(transport.recv_datagram().await.unwrap(), b"after");

            transport.inner.datagram_in.lock().await.close();
            send_frame(&mut client, kind::DATAGRAM, 0, b"late").await;
            send_frame(&mut client, kind::DATA, CONTROL_STREAM, b"mark").await;
            control_recv.read_exact(&mut mark).await.unwrap();
            assert_eq!(metrics.get(Counter::WsUdpIngressDroppedClosed), 1);
            assert_eq!(metrics.get(Counter::WsUdpIngressDroppedFull), 16);
        })
        .await
        .expect("datagram overflow stalled the session");
    }

    // What the session has not read counts, each as the reader counts it: in the pool, on the control stream and in
    // the datagrams waiting for it. What it read counts no more.
    #[tokio::test]
    async fn the_estimate_counts_what_the_pool_the_control_stream_and_the_datagrams_hold_unread() {
        tokio::time::timeout(TEST_TIMEOUT, async {
            let (transport, mut client) = ws_pair().await;
            let (_control_send, mut control_recv) = transport.control_stream().await.unwrap();
            let (_send, mut recv) = transport.open_bi().await.unwrap();
            let stream = next_open(&mut client).await;
            send_frame(&mut client, kind::DATA, stream, &[1; 1000]).await;
            send_frame(&mut client, kind::DATA, CONTROL_STREAM, &[2; 700]).await;
            for _ in 0..3 {
                send_frame(&mut client, kind::DATAGRAM, 0, &[3; 600]).await;
            }
            while transport.held_upload() < 1000 + 700 + 3 * 600 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            assert_eq!(transport.held_upload(), 1000 + 700 + 3 * 600);
            recv.read_exact(&mut [0; 1000]).await.unwrap();
            assert_eq!(transport.held_upload(), 700 + 3 * 600);
            control_recv.read_exact(&mut [0; 700]).await.unwrap();
            assert_eq!(transport.held_upload(), 3 * 600);
            for _ in 0..3 {
                transport.recv_datagram().await.unwrap();
            }
            assert_eq!(transport.held_upload(), 0);
        })
        .await
        .expect("the session took its frames in time");
    }

    #[tokio::test]
    async fn malformed_frames_are_ignored() {
        tokio::time::timeout(TEST_TIMEOUT, async {
            let (transport, mut client) = ws_pair().await;
            let (_control_send, mut control_recv) = transport.control_stream().await.unwrap();

            for bad in [
                vec![kind::DATA],
                mux::encode(kind::CREDIT, 1, &[1, 2]),
                mux::encode(9, 1, b"?"),
                mux::encode(kind::DATA, 1, &[]),
                mux::encode(kind::DATAGRAM, 0, &[]),
            ] {
                client.send(Message::Binary(bad.into())).await.unwrap();
            }
            send_frame(&mut client, kind::DATA, CONTROL_STREAM, b"ok").await;
            let mut buf = [0u8; 2];
            control_recv.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"ok");
        })
        .await
        .expect("malformed frames stalled the reader");
    }

    #[tokio::test]
    async fn close_sends_the_session_code_and_reason_before_the_tasks_stop() {
        tokio::time::timeout(TEST_TIMEOUT, async {
            let (server, mut client) = ws_ends().await;
            let transport = spawn_session(server, LOCALHOST, Arc::default());
            transport.close(close::RESTARTING, "the relay is stopping").await;
            drop(transport);
            let frame = next_close(&mut client).await;
            assert_eq!(u16::from(frame.code), 4004);
            assert_eq!(frame.reason.as_str(), "the relay is stopping");
        })
        .await
        .expect("the Close frame never arrived");
    }

    #[tokio::test]
    async fn a_long_close_reason_is_cut_on_a_character_and_keeps_the_code() {
        tokio::time::timeout(TEST_TIMEOUT, async {
            let (transport, mut client) = ws_pair().await;
            transport.close(close::SESSION_LIMIT, &"é".repeat(100)).await;
            let frame = next_close(&mut client).await;
            assert_eq!(u16::from(frame.code), 4003);
            assert_eq!(frame.reason.as_str(), "é".repeat(61));
        })
        .await
        .expect("the Close frame never arrived");
    }

    #[tokio::test]
    async fn dropping_the_transport_ends_the_session() {
        tokio::time::timeout(TEST_TIMEOUT, async {
            let (transport, mut client) = ws_pair().await;
            drop(transport);
            loop {
                match client.next().await {
                    None | Some(Ok(Message::Close(_))) | Some(Err(_)) => break,
                    Some(Ok(_)) => continue,
                }
            }
        })
        .await
        .expect("the client never saw the session end");
    }

    // As when the policy's code panics: nothing gave the writer its time then, and here it waits on the client.
    #[tokio::test]
    async fn dropping_the_transport_lets_go_of_a_client_that_reads_nothing() {
        tokio::time::timeout(TEST_TIMEOUT, async {
            let (server, mut client) = ws_ends_holding(MAX_DATA_PAYLOAD).await;
            let transport = spawn_session(server, LOCALHOST, Arc::default());
            let (mut send, recv) = transport.open_bi().await.unwrap();
            // The second frame finds room once the writer took the first, which the connection cannot hold.
            send.write_all(&vec![1; 2 * MAX_DATA_PAYLOAD]).await.unwrap();
            drop((send, recv, transport));
            while client.send(Message::Binary(vec![2].into())).await.is_ok() {}
        })
        .await
        .expect("the connection is still held");
    }

    // A connection dropped while the client still sends is reset, and the reset drops what is on its way to the client.
    #[tokio::test(start_paused = true)]
    async fn a_close_keeps_the_connection_until_the_client_answered_it_or_a_second_passed() {
        for answers in [true, false] {
            let (transport, mut client) = ws_pair().await;
            let start = tokio::time::Instant::now();
            let closing = tokio::spawn(async move { transport.close(close::RESTARTING, "a restart").await });
            tokio::time::sleep(WRITER_WAIT / 2).await;
            // Part of an upload that was on its way.
            send_frame(&mut client, kind::DATA, 1, b"late").await;
            assert!(!closing.is_finished());
            if answers {
                assert_eq!(u16::from(next_close(&mut client).await.code), 4004);
                assert!(client.next().await.is_none());
            }
            closing.await.unwrap();
            assert_eq!(start.elapsed().as_millis() / 100, if answers { 5 } else { 10 });
        }
    }

    // As when a page stood still for that long and goes on.
    #[tokio::test(start_paused = true)]
    async fn a_client_that_reads_again_just_after_the_session_ended_for_its_silence_gets_no_code() {
        let (server, mut client) = ws_ends_holding(MAX_DATA_PAYLOAD).await;
        let transport = spawn_session(server, LOCALHOST, Arc::default());
        let (mut send, _recv) = transport.open_bi().await.unwrap();
        // the writer waits on the connection, which cannot hold the first frame
        send.write_all(&vec![1; 2 * MAX_DATA_PAYLOAD]).await.unwrap();
        transport.inner.cancel.cancelled().await;
        let closing = tokio::spawn(async move { transport.close(close::NORMAL, "the session ended").await });
        tokio::time::sleep(WRITER_WAIT / 2).await;
        let close = loop {
            if let Message::Close(frame) = client.next().await.expect("ws ended").expect("ws error") {
                break frame;
            }
        };
        assert_eq!(close, None);
        closing.await.unwrap();
    }

    // What it sends is its answers to pings alone, as from a page that does not read its downloads yet. Each ping waits
    // behind 190 KiB, the most a connection was seen to hold unsent: 62 here and the 128 this client reads ahead.
    #[tokio::test(start_paused = true)]
    async fn a_client_whose_line_is_full_for_minutes_is_pinged_and_keeps_its_session() {
        let (server, mut client) = ws_ends_holding(62 * 1024).await;
        let transport = spawn_session(server, LOCALHOST, Arc::default());
        let (window, mut left) = (INITIAL_STREAM_WINDOW as usize, 8 * INITIAL_STREAM_WINDOW as usize);
        for _ in 0..8 {
            let (mut send, recv) = transport.open_bi().await.unwrap();
            tokio::spawn(async move {
                send.write_all(&vec![1; window]).await.unwrap();
                std::future::pending::<()>().await;
                drop((send, recv));
            });
        }
        let start = tokio::time::Instant::now();
        while left > 0 {
            // 32 kbit/s
            tokio::time::sleep(Duration::from_secs(4)).await;
            let frame = next_raw(&mut client).await;
            if let (kind::DATA, _, payload) = parts(&frame) {
                left -= payload.len();
            }
        }
        assert!(start.elapsed() > 2 * QUIET_LIMIT, "too short to tell");
    }

    #[tokio::test]
    async fn stream_id_exhaustion_refuses_only_new_streams() {
        tokio::time::timeout(TEST_TIMEOUT, async {
            let (transport, mut client) = ws_pair().await;
            let (mut send, _recv) = transport.open_bi().await.unwrap();
            let id = next_open(&mut client).await;

            transport.inner.next_id.store(u32::MAX, Ordering::Relaxed);
            assert!(transport.open_bi().await.is_err());
            assert!(transport.open_uni().await.is_err());
            assert_eq!(transport.inner.next_id.load(Ordering::Relaxed), u32::MAX);

            send.write_all(b"still-open").await.unwrap();
            let frame = next_binary(&mut client).await;
            assert_eq!(parts(&frame), (kind::DATA, id, b"still-open".as_slice()));
        })
        .await
        .expect("running out of ids disturbed the live session");
    }

    #[tokio::test]
    async fn the_mux_refuses_what_only_webtransport_carries() {
        let (transport, _client) = ws_pair().await;
        assert!(transport.open_udp_bi().await.is_err());
        assert!(transport.send_datagram(vec![0u8; 8]).is_err());
    }
}
