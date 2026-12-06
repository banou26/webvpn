//! The WebSocket mux: a session's streams as frames on one WebSocket, for a client without WebTransport.
//!
//! Each mux stream carries the same bytes as the WebTransport stream it stands for (the socket id first, the same UDP
//! framing), so the session and socket code runs unchanged over [`Transport`].
//!
//! The reader never pauses, since that would stop the control stream with the rest and can deadlock the session.
//! Backpressure toward the client comes from stream credit, each socket stream's share of the small bulk lane (in
//! bytes, see [`MAX_DATA_PAYLOAD`]), the lane filling and [`MuxSend`] pending. On a TCP socket's stream, the relay's
//! CREDIT holds back what the client sends: the stream's OPEN gives the client a window, and the relay credits each
//! frame once it has read it. What the client sends is held within byte bounds per stream and per session, and going
//! over resets one backlogged stream rather than stalling the session.

use std::collections::{HashMap, HashSet};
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
/// what a tunnel's stream holds in the lane, and on the connection behind what it holds unsent (see websocket.rs).
///
/// With the share, 16 KiB frames and the unsent bound together, on a link with a 60 ms round trip and 0.1% loss, an
/// echo beside a download took a median of 227 ms against 824 ms as released (64 KiB frames, neither share nor bound),
/// and the longest gap among 8 downloads at once was 220 ms against 2014 ms. A short lane, counted in frames, in place
/// of the share gave the same echo time but cost a tunnel its queue, since a tunnel's packets are frames too.
///
/// A tunnel's stream is outside the share, and so is the control stream, which has the priority lane. A tunnel's
/// packets wait in the lane itself, since its sender holds only a short queue ahead of the stream and drops what does
/// not fit: under the share, a tunnel lost packets in single downloads that lost none outside it.
const MAX_DATA_PAYLOAD: usize = 16 * 1024;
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
/// The largest WebSocket frame and message the listener takes: a DATA frame that carries a whole window toward the
/// relay. tungstenite sets aside a frame's declared length, zero-filled, as soon as it has read the frame's header,
/// before the payload arrives and before the session is admitted, so this also bounds what a header makes a connection
/// hold. A larger frame or message ends the connection.
pub(crate) const MAX_WS_MESSAGE_BYTES: usize = FRAME_HEADER_BYTES + UPLOAD_WINDOW as usize;
/// Every queued inbound chunk is charged at least this many bytes, so the cost of each item stays bounded. The item
/// caps derive from it so the byte bound refuses before a channel reports full: many tiny frames cannot force a false
/// stream reset.
const MIN_CHUNK_CHARGE: usize = 512;
const INBOUND_STREAM_BYTES: usize = 4 * 1024 * 1024;
const INBOUND_STREAM_CAP: usize = INBOUND_STREAM_BYTES / MIN_CHUNK_CHARGE;
/// The ceiling across the inbound buffers of a session's socket streams. When it refuses, the stream with the largest
/// backlog is reset, not the one the chunk arrived for (that would cascade resets across healthy streams), and the
/// arriving chunk is taken over the ceiling, since dropping it would break a reliable stream.
const SESSION_INBOUND_BYTES: usize = 64 * 1024 * 1024;
/// The least backlog a stream holds to be reset for the session's ceiling. Below it the ceiling is held by chunks of
/// streams already gone and not yet read, and a reset would free nothing.
const SESSION_VICTIM_FLOOR_BYTES: usize = INBOUND_STREAM_BYTES / 2;
/// The window a TCP stream's OPEN gives the client toward the relay, in bytes: the window a stream has toward the
/// client too, so an upload has the ceiling a download has. It stays under the victim floor, so a client that keeps to
/// it is never reset by the stream bound, the session ceiling's victim rule or the item cap.
const UPLOAD_WINDOW: u32 = 1_048_576;
// Every chunk counts at least MIN_CHUNK_CHARGE, so this also keeps the window under INBOUND_STREAM_BYTES and
// INBOUND_STREAM_CAP chunks.
const _: () = assert!((UPLOAD_WINDOW as usize) < SESSION_VICTIM_FLOOR_BYTES);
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
/// How long the writer is given to send what is queued ahead of the close, and the close.
const WRITER_WAIT: Duration = Duration::from_secs(1);

const PEER_RESET_PAYLOAD: [u8; 4] = webvpn_proto::reset::PEER_RESET.to_be_bytes();

/// The WebSocket settings of a session's connection.
pub(crate) fn websocket_config() -> WebSocketConfig {
    WebSocketConfig::default().max_frame_size(Some(MAX_WS_MESSAGE_BYTES)).max_message_size(Some(MAX_WS_MESSAGE_BYTES))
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
}

impl ByteBudget {
    fn new(cap: usize) -> Arc<Self> {
        Arc::new(Self { used: AtomicUsize::new(0), cap })
    }

    fn try_charge(budget: &Arc<Self>, len: usize) -> Option<ByteReservation> {
        let amount = len.max(MIN_CHUNK_CHARGE);
        let mut used = budget.used.load(Ordering::Relaxed);
        loop {
            let next = used.checked_add(amount).filter(|next| *next <= budget.cap)?;
            match budget.used.compare_exchange_weak(used, next, Ordering::Relaxed, Ordering::Relaxed) {
                Ok(_) => return Some(ByteReservation { budget: budget.clone(), amount }),
                Err(actual) => used = actual,
            }
        }
    }

    /// Charges past the cap. Only for a chunk that must not be refused: a reliable stream cannot lose bytes without a
    /// reset.
    fn charge(budget: &Arc<Self>, len: usize) -> ByteReservation {
        let amount = len.max(MIN_CHUNK_CHARGE);
        budget.used.fetch_add(amount, Ordering::Relaxed);
        ByteReservation { budget: budget.clone(), amount }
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

/// The reservations stay held through partial reads (`MuxRecv::leftover`) until the whole chunk is read.
struct InboundChunk {
    data: Bytes,
    charges: [Option<ByteReservation>; 2],
}

impl InboundChunk {
    fn empty() -> Self {
        Self { data: Bytes::new(), charges: [None, None] }
    }
}

#[derive(Clone)]
struct InboundEntry {
    tx: mpsc::Sender<InboundChunk>,
    budget: Arc<ByteBudget>,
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

type StreamRegistry = Arc<Mutex<HashMap<u32, InboundEntry>>>;
type SendStates = Arc<Mutex<HashMap<u32, Arc<SendState>>>>;

/// `granted` and `sent` are cumulative, so a CREDIT counts the bytes sent before it arrived.
struct SendFlow {
    granted: u64,
    sent: u64,
    reset: bool,
    write_waker: Option<Waker>,
    /// The payload bytes of the stream's DATA frames in the bulk lane, on a stream that has a share of it.
    in_lane: usize,
}

struct SendState {
    flow: Mutex<SendFlow>,
}

impl SendState {
    fn new(window: u64) -> Self {
        Self { flow: Mutex::new(SendFlow { granted: window, sent: 0, reset: false, write_waker: None, in_lane: 0 }) }
    }

    /// The writer took `bytes` of the stream's payload off the bulk lane.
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
    /// Whether the stream has a share of the bulk lane (see [`MAX_DATA_PAYLOAD`]).
    shared: bool,
}

impl MuxSend {
    fn poll_allowance(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut flow = self.state.flow.lock().unwrap();
        flow.write_waker = Some(cx.waker().clone());
        if flow.reset {
            return Poll::Ready(Err(broken_pipe()));
        }
        // The writer's release of the share wakes it.
        if self.shared && flow.in_lane >= MAX_DATA_PAYLOAD {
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
                if this.shared {
                    flow.in_lane += n;
                }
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
/// On a stream whose OPEN gave the client a window (`credit` is set), each chunk read whole is credited for what its
/// stream charge counted.
pub(crate) struct MuxRecv {
    id: u32,
    inbound: mpsc::Receiver<InboundChunk>,
    registry: StreamRegistry,
    leftover: InboundChunk,
    credit: Option<Arc<Terminals>>,
}

impl Drop for MuxRecv {
    fn drop(&mut self) {
        // The reader may have removed it already. Ids are never reused, so this then removes nothing.
        let held = self.registry.lock().is_ok_and(|mut map| map.remove(&self.id).is_some());
        // The entry was there: the client has neither finished nor reset its side, and a write of its may wait on its
        // window. What it sends from now on is dropped, so the CREDIT of u32::MAX ends the window.
        if let (true, Some(terminals)) = (held, &self.credit) {
            terminals.credit(self.id, u64::from(u32::MAX));
        }
    }
}

impl AsyncRead for MuxRecv {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.leftover.data.is_empty() {
            match this.inbound.poll_recv(cx) {
                Poll::Ready(Some(chunk)) => this.leftover = chunk,
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Pending => return Poll::Pending,
            }
        }
        let n = this.leftover.data.len().min(buf.remaining());
        buf.put_slice(&this.leftover.data[..n]);
        this.leftover.data.advance(n);
        if this.leftover.data.is_empty() {
            let counted = this.leftover.charges[0].as_ref().map(|charge| charge.amount as u64);
            // The charges go first, so what the client sends on the credit finds room in both budgets.
            this.leftover = InboundChunk::empty();
            if let (Some(terminals), Some(amount)) = (&this.credit, counted) {
                terminals.credit(this.id, amount);
            }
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
    send_states: SendStates,
    terminals: Arc<Terminals>,
    datagram_in: AsyncMutex<mpsc::Receiver<InboundChunk>>,
    close_tx: mpsc::Sender<(u16, String)>,
    cancel: CancellationToken,
    /// Cancelled once the writer task ended.
    written: CancellationToken,
    /// Set once the client sent its WebSocket close.
    closed_by_client: Arc<AtomicBool>,
    // A session can end without `close`; the guard then stops the tasks, which would otherwise hold the connection.
    _cancel_guard: DropGuard,
}

/// One client's session over the WebSocket mux.
pub(crate) struct WsTransport {
    inner: Arc<Inner>,
}

/// The reader and writer tasks of one session.
pub(crate) struct WsSessionTasks {
    cancel: CancellationToken,
    reader: tokio::task::JoinHandle<()>,
    writer: tokio::task::JoinHandle<()>,
}

impl WsSessionTasks {
    /// Stops both tasks at once. A session that closed gave its writer its time in `WsTransport::close`, so waiting
    /// again here would hold the connection of a client that reads nothing a second longer.
    pub(crate) async fn shutdown(self) {
        self.cancel.cancel();
        self.reader.abort();
        self.writer.abort();
        let _ = self.reader.await;
        let _ = self.writer.await;
    }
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
        let (lane, window) = if control {
            (self.inner.priority_tx.clone(), u64::MAX)
        } else {
            (self.inner.bulk_tx.clone(), INITIAL_STREAM_WINDOW)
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
            shared: !control,
        }
    }

    fn register_bidi(&self, id: u32, control: bool) -> (MuxSend, MuxRecv) {
        let (cap, bytes) = if control {
            (INBOUND_CONTROL_CAP, INBOUND_CONTROL_BYTES)
        } else {
            (INBOUND_STREAM_CAP, INBOUND_STREAM_BYTES)
        };
        let (in_tx, in_rx) = mpsc::channel::<InboundChunk>(cap);
        let entry = InboundEntry { tx: in_tx, budget: ByteBudget::new(bytes) };
        self.inner.inbound.lock().unwrap().insert(id, entry);
        let send = self.make_send(id, control);
        let recv = MuxRecv {
            id,
            inbound: in_rx,
            registry: self.inner.inbound.clone(),
            leftover: InboundChunk::empty(),
            credit: None,
        };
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
        let reason = &reason[..reason.floor_char_boundary(MAX_CLOSE_REASON_BYTES)];
        let _ = self.inner.close_tx.try_send((webvpn_proto::close::websocket(code), reason.to_owned()));
        self.inner.cancel.cancel();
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
        send.shared = false;
        self.open(id, &[stream_type::IP]).await?;
        Ok((send, recv))
    }

    async fn recv_datagram(&self) -> Result<Vec<u8>> {
        let mut rx = self.inner.datagram_in.lock().await;
        match rx.recv().await {
            Some(chunk) => Ok(chunk.data.to_vec()),
            None => Err(anyhow::anyhow!("the WebSocket session is closed")),
        }
    }

    async fn accept_uni(&self) -> Result<Self::Recv> {
        std::future::pending().await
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
) -> (WsTransport, WsSessionTasks)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    spawn_with_session_budget(ws, peer, metrics, SESSION_INBOUND_BYTES)
}

fn spawn_with_session_budget<S>(
    ws: WebSocketStream<S>,
    peer: IpAddr,
    metrics: Arc<Metrics>,
    session_inbound_bytes: usize,
) -> (WsTransport, WsSessionTasks)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (ws_sink, ws_stream) = ws.split();
    let (priority_tx, priority_rx) = mpsc::channel::<Vec<u8>>(PRIORITY_LANE_CAP);
    let (bulk_tx, bulk_rx) = mpsc::channel::<Vec<u8>>(BULK_LANE_CAP);
    let (close_tx, close_rx) = mpsc::channel::<(u16, String)>(1);
    let (datagram_in_tx, datagram_in_rx) = mpsc::channel::<InboundChunk>(DATAGRAM_IN_CAP);
    let inbound: StreamRegistry = Arc::default();
    let send_states: SendStates = Arc::default();
    let terminals = Arc::new(Terminals::default());
    let cancel = CancellationToken::new();
    let written = CancellationToken::new();
    let closed_by_client = Arc::new(AtomicBool::new(false));

    let writer = tokio::spawn(writer_task(
        ws_sink,
        priority_rx,
        bulk_rx,
        close_rx,
        terminals.clone(),
        send_states.clone(),
        cancel.clone(),
        written.clone().drop_guard(),
    ));
    let reader = tokio::spawn(reader_task(
        ws_stream,
        inbound.clone(),
        send_states.clone(),
        terminals.clone(),
        ByteBudget::new(session_inbound_bytes),
        ByteBudget::new(DATAGRAM_IN_BYTES),
        datagram_in_tx,
        metrics,
        cancel.clone(),
        closed_by_client.clone(),
    ));

    let transport = WsTransport {
        inner: Arc::new(Inner {
            peer,
            priority_tx,
            bulk_tx,
            next_id: AtomicU32::new(1),
            inbound,
            send_states,
            terminals,
            datagram_in: AsyncMutex::new(datagram_in_rx),
            close_tx,
            written,
            closed_by_client,
            _cancel_guard: cancel.clone().drop_guard(),
            cancel: cancel.clone(),
        }),
    };
    let tasks = WsSessionTasks { cancel, reader, writer };
    (transport, tasks)
}

/// Stops routing the stream's upload, marks its send side so the download stops counting bytes the client will
/// discard, and parks a RESET that goes out even with both lanes full.
fn reset_inbound_stream(inbound: &StreamRegistry, send_states: &SendStates, terminals: &Terminals, id: u32) {
    inbound.lock().unwrap().remove(&id);
    let state = send_states.lock().unwrap().get(&id).cloned();
    if let Some(state) = state {
        state.reset();
    }
    terminals.push(id, kind::RESET, &[]);
}

fn session_pool_victim(inbound: &StreamRegistry) -> Option<u32> {
    inbound
        .lock()
        .unwrap()
        .iter()
        .map(|(id, entry)| (*id, entry.budget.used.load(Ordering::Relaxed)))
        .filter(|(id, _)| *id != CONTROL_STREAM)
        .max_by_key(|(_, used)| *used)
        .filter(|(_, used)| *used >= SESSION_VICTIM_FLOOR_BYTES)
        .map(|(id, _)| id)
}

#[allow(clippy::too_many_arguments)]
async fn reader_task<S>(
    mut ws_stream: SplitStream<WebSocketStream<S>>,
    inbound: StreamRegistry,
    send_states: SendStates,
    terminals: Arc<Terminals>,
    session_budget: Arc<ByteBudget>,
    datagram_budget: Arc<ByteBudget>,
    datagram_in_tx: mpsc::Sender<InboundChunk>,
    metrics: Arc<Metrics>,
    cancel: CancellationToken,
    closed_by_client: Arc<AtomicBool>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    loop {
        let msg = tokio::select! {
            _ = cancel.cancelled() => break,
            m = ws_stream.next() => m,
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
        let Some((frame_kind, id, payload)) = mux::decode(&data) else {
            continue;
        };
        let payload = data.slice_ref(payload);

        match frame_kind {
            kind::DATA => {
                if payload.is_empty() {
                    continue;
                }
                let entry = inbound.lock().unwrap().get(&id).cloned();
                let Some(entry) = entry else { continue };
                if id == CONTROL_STREAM {
                    let Some(charge) = ByteBudget::try_charge(&entry.budget, payload.len()) else {
                        warn!("WS control stream backlog over its bound, closing the session");
                        break;
                    };
                    let chunk = InboundChunk { data: payload, charges: [Some(charge), None] };
                    match entry.tx.try_send(chunk) {
                        Ok(()) => {}
                        Err(mpsc::error::TrySendError::Full(_)) => {
                            warn!("WS control stream backlog over its bound, closing the session");
                            break;
                        }
                        Err(mpsc::error::TrySendError::Closed(_)) => {
                            inbound.lock().unwrap().remove(&id);
                        }
                    }
                    continue;
                }
                let Some(stream_charge) = ByteBudget::try_charge(&entry.budget, payload.len()) else {
                    reset_inbound_stream(&inbound, &send_states, &terminals, id);
                    debug!("WS stream {id} inbound backlog over its bound, reset");
                    continue;
                };
                let session_charge = match ByteBudget::try_charge(&session_budget, payload.len()) {
                    Some(charge) => charge,
                    None => {
                        if let Some(victim) = session_pool_victim(&inbound) {
                            reset_inbound_stream(&inbound, &send_states, &terminals, victim);
                            debug!("WS stream {victim} reset for the session's inbound bound");
                            if victim == id {
                                continue;
                            }
                        }
                        ByteBudget::charge(&session_budget, payload.len())
                    }
                };
                match entry
                    .tx
                    .try_send(InboundChunk { data: payload, charges: [Some(stream_charge), Some(session_charge)] })
                {
                    Ok(()) => {}
                    Err(mpsc::error::TrySendError::Full(_)) => {
                        reset_inbound_stream(&inbound, &send_states, &terminals, id);
                        debug!("WS stream {id} inbound backlog over its bound, reset");
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => {
                        inbound.lock().unwrap().remove(&id);
                    }
                }
            }
            kind::FIN => {
                // A half close: the download keeps flowing.
                inbound.lock().unwrap().remove(&id);
            }
            kind::RESET => {
                // Both sides. A UDP stream toward the client has no inbound entry, only a send state.
                inbound.lock().unwrap().remove(&id);
                let state = send_states.lock().unwrap().get(&id).cloned();
                if let Some(state) = state {
                    state.reset();
                }
            }
            kind::CREDIT if id != CONTROL_STREAM => {
                let Ok(amount) = <[u8; 4]>::try_from(&payload[..]) else {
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
                let Some(charge) = ByteBudget::try_charge(&datagram_budget, payload.len()) else {
                    metrics.count(Counter::WsUdpIngressDroppedFull);
                    continue;
                };
                let chunk = InboundChunk { data: payload, charges: [Some(charge), None] };
                match datagram_in_tx.try_send(chunk) {
                    Ok(()) => {}
                    Err(mpsc::error::TrySendError::Full(_)) => metrics.count(Counter::WsUdpIngressDroppedFull),
                    Err(mpsc::error::TrySendError::Closed(_)) => metrics.count(Counter::WsUdpIngressDroppedClosed),
                }
            }
            _ => {}
        }
    }
    inbound.lock().unwrap().clear();
    let states: Vec<_> = send_states.lock().unwrap().values().cloned().collect();
    for state in states {
        state.reset();
    }
    cancel.cancel();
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
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut ping = tokio::time::interval(Duration::from_secs(15));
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
                _ = std::future::ready(()), if has_terminal => Next::Terminal,
                Some(frame) = bulk_rx.recv() => Next::Bulk(frame),
                Some(frame) = priority_rx.recv() => Next::Priority(frame),
                _ = terminals.notified() => Next::Wake,
                _ = ping.tick() => Next::Ping,
                else => break,
            }
        } else {
            tokio::select! {
                biased;
                // A queued close must win over cancellation, or the client never reads its code and reason.
                Some((code, reason)) = close_rx.recv() => Next::Close(code, reason),
                _ = cancel.cancelled() => break,
                _ = std::future::ready(()), if has_terminal => Next::Terminal,
                Some(frame) = priority_rx.recv() => Next::Priority(frame),
                Some(frame) = bulk_rx.recv(), if stash.is_none() => Next::Bulk(frame),
                _ = terminals.notified() => Next::Wake,
                _ = ping.tick() => Next::Ping,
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
                if frame[0] == kind::DATA {
                    let state = send_states.lock().unwrap().get(&id).cloned();
                    if let Some(state) = state {
                        // The payload, past the frame's 5 bytes of kind and stream.
                        state.release_share(frame.len() - 5);
                    }
                }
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
    let _ = ws_sink.close().await;
    cancel.cancel();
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
        let (transport, _tasks) = spawn_session(server, LOCALHOST, Arc::default());
        (transport, client)
    }

    async fn ws_pair_with(session_bytes: usize, metrics: Arc<Metrics>) -> (WsTransport, Client) {
        let (server, client) = ws_ends().await;
        let (transport, _tasks) = spawn_with_session_budget(server, LOCALHOST, metrics, session_bytes);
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
            let (transport, _tasks) = spawn_session(server, LOCALHOST, Arc::default());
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
            let (transport, _tasks) = spawn_session(server, LOCALHOST, Arc::default());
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
    async fn a_tunnel_s_stream_may_fill_the_bulk_lane_and_a_socket_s_stream_only_its_share() {
        tokio::time::timeout(TEST_TIMEOUT, async {
            let (transport, mut client) = ws_pair().await;
            let (mut socket, _socket_recv) = transport.open_bi().await.unwrap();
            let (mut tunnel, _tunnel_recv) = transport.open_ip_bi().await.unwrap();
            next_open(&mut client).await;
            next_open(&mut client).await;
            let packet = [0; 1500];

            // Nothing here yields on a current-thread runtime, so the writer takes no frame off the lane meanwhile.
            let mut queued = 0;
            while queued < BULK_LANE_CAP && socket.write_all(&packet).now_or_never().is_some() {
                queued += 1;
            }
            assert_eq!(queued, MAX_DATA_PAYLOAD.div_ceil(packet.len()), "a socket's stream queued past its share");
            for _ in queued..BULK_LANE_CAP {
                let write = tunnel.write_all(&packet).now_or_never();
                write.expect("a tunnel's packet waited with room in the lane").unwrap();
            }
            assert_eq!(transport.inner.bulk_tx.capacity(), 0);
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
                shared: true,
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
            assert_eq!(next_binary(&mut client).await, mux::encode(kind::RESET, id, &[]));
            send.write(b"x").await.expect_err("the download survived its own RESET");
        })
        .await
        .expect("the overflow RESET never arrived");
    }

    #[tokio::test]
    async fn session_pool_refusal_resets_largest_holder_not_arriving_stream() {
        tokio::time::timeout(TEST_TIMEOUT, async {
            let session_bytes = SESSION_VICTIM_FLOOR_BYTES;
            let (transport, mut client) = ws_pair_with(session_bytes, Arc::default()).await;
            let (mut stalled_send, _stalled_recv) = transport.open_bi().await.unwrap();
            let (mut send, mut recv) = transport.open_bi().await.unwrap();
            let stalled_id = next_open(&mut client).await;
            let id = next_open(&mut client).await;

            let chunk = vec![0u8; MAX_DATA_PAYLOAD];
            for _ in 0..(session_bytes / MAX_DATA_PAYLOAD) {
                send_frame(&mut client, kind::DATA, stalled_id, &chunk).await;
            }
            send_frame(&mut client, kind::DATA, id, b"hi").await;

            let mut buf = [0u8; 2];
            recv.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"hi");
            assert_eq!(next_binary(&mut client).await, mux::encode(kind::RESET, stalled_id, &[]));
            stalled_send.write(b"x").await.expect_err("the reset stream's download survived");
            send.write_all(b"ok").await.unwrap();
            let frame = next_binary(&mut client).await;
            assert_eq!(parts(&frame), (kind::DATA, id, b"ok".as_slice()));
        })
        .await
        .expect("the session's bound disturbed the healthy stream");
    }

    #[tokio::test]
    async fn session_pool_refusal_resets_arriving_stream_when_it_is_largest() {
        tokio::time::timeout(TEST_TIMEOUT, async {
            let session_bytes = SESSION_VICTIM_FLOOR_BYTES;
            let (transport, mut client) = ws_pair_with(session_bytes, Arc::default()).await;
            let (mut other_send, mut other_recv) = transport.open_bi().await.unwrap();
            let (_stalled_send, _stalled_recv) = transport.open_bi().await.unwrap();
            let other_id = next_open(&mut client).await;
            let stalled_id = next_open(&mut client).await;

            let chunk = vec![0u8; MAX_DATA_PAYLOAD];
            for _ in 0..(session_bytes / MAX_DATA_PAYLOAD + 1) {
                send_frame(&mut client, kind::DATA, stalled_id, &chunk).await;
            }
            assert_eq!(next_binary(&mut client).await, mux::encode(kind::RESET, stalled_id, &[]));

            send_frame(&mut client, kind::DATA, other_id, b"hi").await;
            let mut buf = [0u8; 2];
            other_recv.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"hi");
            other_send.write_all(b"ok").await.unwrap();
            let frame = next_binary(&mut client).await;
            assert_eq!(parts(&frame), (kind::DATA, other_id, b"ok".as_slice()));
        })
        .await
        .expect("resetting the largest holder disturbed the session");
    }

    #[tokio::test]
    async fn session_pool_refusal_below_floor_resets_nobody() {
        tokio::time::timeout(TEST_TIMEOUT, async {
            let session_bytes = MAX_DATA_PAYLOAD;
            let (transport, mut client) = ws_pair_with(session_bytes, Arc::default()).await;
            let (mut idle_send, mut idle_recv) = transport.open_bi().await.unwrap();
            let (mut send, mut recv) = transport.open_bi().await.unwrap();
            let idle_id = next_open(&mut client).await;
            let id = next_open(&mut client).await;

            let payload = vec![7u8; MAX_DATA_PAYLOAD];
            send_frame(&mut client, kind::DATA, idle_id, &payload).await;
            send_frame(&mut client, kind::DATA, id, b"hi").await;

            let mut buf = [0u8; 2];
            recv.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"hi");
            let mut got = vec![0u8; MAX_DATA_PAYLOAD];
            idle_recv.read_exact(&mut got).await.unwrap();
            assert_eq!(got, payload);
            idle_send.write_all(b"a").await.unwrap();
            send.write_all(b"b").await.unwrap();
            let frame = next_binary(&mut client).await;
            assert_eq!(parts(&frame), (kind::DATA, idle_id, b"a".as_slice()));
            let frame = next_binary(&mut client).await;
            assert_eq!(parts(&frame), (kind::DATA, id, b"b".as_slice()));
        })
        .await
        .expect("a refusal below the floor disturbed the session");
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
    async fn a_message_of_a_whole_window_passes_and_a_frame_or_message_a_byte_longer_ends_the_session() {
        tokio::time::timeout(TEST_TIMEOUT, async {
            let window = UPLOAD_WINDOW as usize;
            let (transport, mut client) = ws_pair().await;
            let (_send, mut recv) = transport.open_bi().await.unwrap();
            let id = next_open(&mut client).await;
            let frame = mux::encode(kind::DATA, id, &vec![9; window]);
            assert_eq!(frame.len(), MAX_WS_MESSAGE_BYTES);
            client.send(Message::Binary(frame.into())).await.unwrap();
            let mut got = vec![0; window];
            recv.read_exact(&mut got).await.unwrap();
            assert!(got.iter().all(|byte| *byte == 9));
            read_credit(&mut client, id, window as u64).await;

            // The relay ends the connection at the frame's header, so the rest of the frame may not go out.
            let _ = client.send(Message::Binary(mux::encode(kind::DATA, id, &vec![9; window + 1]).into())).await;
            ended(&transport, &mut client).await;

            // The same message in two frames, each under the cap.
            let (transport, mut client) = ws_pair().await;
            let (_send, _recv) = transport.open_bi().await.unwrap();
            let id = next_open(&mut client).await;
            let mut first = mux::encode(kind::DATA, id, &vec![9; window + 1]);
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

    #[test]
    fn byte_budget_unconditional_charge_goes_over_cap_and_releases() {
        let budget = ByteBudget::new(MIN_CHUNK_CHARGE);
        let first = ByteBudget::try_charge(&budget, MIN_CHUNK_CHARGE).unwrap();
        assert!(ByteBudget::try_charge(&budget, 1).is_none());
        let over = ByteBudget::charge(&budget, 1);
        assert_eq!(over.amount, MIN_CHUNK_CHARGE);
        drop(first);
        assert!(ByteBudget::try_charge(&budget, 1).is_none());
        drop(over);
        assert!(ByteBudget::try_charge(&budget, 1).is_some());
    }

    #[test]
    fn session_pool_victim_picks_largest_holder_above_the_floor() {
        let inbound: StreamRegistry = Arc::default();
        let insert = |id: u32, used: usize| {
            let (tx, _rx) = mpsc::channel::<InboundChunk>(1);
            let entry = InboundEntry { tx, budget: ByteBudget::new(SESSION_INBOUND_BYTES) };
            entry.budget.used.store(used, Ordering::Relaxed);
            inbound.lock().unwrap().insert(id, entry);
        };

        assert_eq!(session_pool_victim(&inbound), None);

        insert(CONTROL_STREAM, SESSION_INBOUND_BYTES);
        assert_eq!(session_pool_victim(&inbound), None);

        insert(7, SESSION_VICTIM_FLOOR_BYTES - 1);
        assert_eq!(session_pool_victim(&inbound), None);

        insert(8, SESSION_VICTIM_FLOOR_BYTES);
        insert(9, SESSION_VICTIM_FLOOR_BYTES + 1);
        assert_eq!(session_pool_victim(&inbound), Some(9));
    }

    #[tokio::test]
    async fn datagram_ingress_drops_and_counts_what_it_cannot_hold() {
        tokio::time::timeout(TEST_TIMEOUT, async {
            let metrics = Arc::new(Metrics::default());
            let (transport, mut client) = ws_pair_with(SESSION_INBOUND_BYTES, metrics.clone()).await;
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
            let (transport, tasks) = spawn_session(server, LOCALHOST, Arc::default());
            transport.close(close::RESTARTING, "the relay is stopping").await;
            drop(transport);
            tasks.shutdown().await;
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
