//! Eternal Relay (v4 Hyperdrive): carries a shared singleplayer world's
//! connections between its host and the friends it let in.
//!
//! The relay keeps no database and never asks the friends server anything: a
//! connection's ticket, signed by `eternal-friends` with Ed25519, says which
//! room it is for and whether it is the host. Rooms live in memory while their
//! host is connected. Guests' Minecraft streams are passed through as they
//! are; with `online-mode` on, they're encrypted end to end, so the relay only
//! sees ciphertext. Wire format: `eternal_friends_proto::relay`.
//!
//! v4 Hyperdrive architecture:
//! - Direct L1-hot non-blocking `try_write` / `try_write_vectored` (`writev`)
//!   fast path on BOTH host->guest and guest->host directions (`DirectWriter`),
//!   with automatic FIFO async backlog draining on `WouldBlock` — eliminates
//!   `mpsc` channel hops, cross-core task wakeups, and per-frame heap copies
//!   in steady state while preserving strict backpressure & slow-guest drops.
//! - Streaming `64 KiB` `BytesMut` slab reader (`try_read_buf` fast path that
//!   skips `tokio::select!`, timer polling, and watch wakers when kernel data
//!   is ready) with zero-refcount slab reuse for small frames.
//! - Host-local L1-resident flat guest dispatch table synced via an `AtomicU64`
//!   version counter — zero `RwLock`, zero `SipHash`, and zero `Arc::clone`
//!   on the hot frame path.
//! - Lock-free GCRA `AtomicU64` per-room bandwidth limiter (zero `Mutex`, zero
//!   floating-point arithmetic, batched once per read syscall).
//! - 16-shard room registry, 16-shard zero-allocation `[u8; 64]` replay cache,
//!   16-shard IP connection/handshake guard, and lock-free accept loop.

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::hash::{BuildHasher, RandomState};
use std::io::IoSlice;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};

use bytes::{Buf, Bytes, BytesMut};
use ed25519_dalek::VerifyingKey;
use eternal_friends_proto::relay::{
    CLOSE, DATA, Header, MAX_FRAME, MAX_HELLO, OPEN, PING, PING_SECS, Status,
};
use eternal_friends_proto::{RelayRole, RoomId, SignedTicket, sign};
use socket2::{Domain, Protocol, Socket, TcpKeepalive, Type};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::OwnedWriteHalf;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, watch};

const LISTEN_BACKLOG: i32 = 8192;
const SOCKET_BUF_BYTES: usize = 2 * 1024 * 1024;
const SHARDS: usize = 16;
const WRITEV_BATCH: usize = 64;
const READ_SLAB_BYTES: usize = 128 * 1024;
const SMALL_COALESCE_MAX: usize = 4 * 1024;
const GUEST_FLUSH_BYTES: usize = 64 * 1024;
const MAX_NONBLOCK_BURST: usize = 64;
const MAX_USED_TICKETS: usize = 200_000;
const MAX_TRACKED_IPS: usize = 100_000;
/// Maximum queued bytes for a slow guest before dropping it rather than
/// stalling the host and other guests (~4 MiB).
const MAX_GUEST_BACKLOG_BYTES: usize = 4 * 1024 * 1024;
/// Maximum queued bytes for the host writer before applying async backpressure (~4 MiB).
const MAX_HOST_BACKLOG_BYTES: usize = 4 * 1024 * 1024;

/// Process-monotonic nanosecond clock anchored once at first use.
fn monotonic_ns() -> u64 {
    static EPOCH: OnceLock<Instant> = OnceLock::new();
    let origin = EPOCH.get_or_init(Instant::now);
    Instant::now().duration_since(*origin).as_nanos() as u64
}

/// Binds a TCP listener with high backlog (`8192`), `SO_REUSEADDR`, `TCP_NODELAY`,
/// `2 MiB` OS buffer hints, and TCP keepalives tuned for game relay tunnels.
pub fn bind_tcp(addr: &str) -> std::io::Result<TcpListener> {
    let sock_addr: SocketAddr = addr.parse().map_err(std::io::Error::other)?;
    let domain = match sock_addr {
        SocketAddr::V4(_) => Domain::IPV4,
        SocketAddr::V6(_) => Domain::IPV6,
    };
    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    socket.set_reuse_address(true)?;
    socket.set_tcp_nodelay(true)?;
    let _ = socket.set_recv_buffer_size(SOCKET_BUF_BYTES);
    let _ = socket.set_send_buffer_size(SOCKET_BUF_BYTES);
    let keepalive = TcpKeepalive::new()
        .with_time(Duration::from_secs(60))
        .with_interval(Duration::from_secs(15));
    let _ = socket.set_tcp_keepalive(&keepalive);
    socket.set_nonblocking(true)?;
    socket.bind(&sock_addr.into())?;
    socket.listen(LISTEN_BACKLOG)?;
    TcpListener::from_std(socket.into())
}

pub struct Config {
    /// The friends server's ticket key (its public half).
    pub key: VerifyingKey,
    /// Bytes per second each room may move, both ways together.
    pub room_bytes_per_sec: u64,
    /// Rooms at once.
    pub max_rooms: usize,
    /// A guest silent this long is dropped.
    pub guest_idle: Duration,
    /// Maximum time allowed to send a signed hello after TCP connect.
    pub hello_timeout: Duration,
    /// Concurrent TCP connections allowed per client IP.
    pub max_conns_per_ip: usize,
    /// Global ceiling on concurrent TCP connections.
    pub max_total_conns: usize,
    /// Maximum handshake attempts per client IP per minute.
    pub handshakes_per_minute: usize,
}

impl Config {
    pub fn new(key: VerifyingKey) -> Self {
        Self {
            key,
            room_bytes_per_sec: 4 * 1024 * 1024,
            max_rooms: 1000,
            guest_idle: Duration::from_secs(300),
            hello_timeout: Duration::from_secs(5),
            max_conns_per_ip: 32,
            max_total_conns: 16_384,
            handshakes_per_minute: 120,
        }
    }
}

/// Lock-free GCRA token bucket (1-second burst window, identical semantics to a
/// classic token bucket) backed by a single `AtomicU64` — zero `Mutex` and zero
/// floating-point arithmetic.
struct Limiter {
    rate: u64,
    next_free_ns: AtomicU64,
}

const BURST_NS: u64 = 1_000_000_000;

impl Limiter {
    fn new(rate: u64) -> Self {
        let now = monotonic_ns();
        Self {
            rate: rate.max(1),
            next_free_ns: AtomicU64::new(now),
        }
    }

    /// How long to wait before `n` bytes may pass (zero when within budget).
    #[inline]
    fn take(&self, n: usize) -> Duration {
        if n == 0 || self.rate >= (u64::MAX / 8) {
            return Duration::ZERO;
        }
        let cost_ns = ((n as u128) * 1_000_000_000u128)
            .div_ceil(self.rate as u128)
            .min(u64::MAX as u128) as u64;
        let now_virtual = monotonic_ns().saturating_add(BURST_NS);
        let floor = now_virtual - BURST_NS;

        let mut cur = self.next_free_ns.load(Ordering::Relaxed);
        loop {
            let base = cur.max(floor);
            let updated = base.saturating_add(cost_ns);
            match self.next_free_ns.compare_exchange_weak(
                cur,
                updated,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    return if updated > now_virtual {
                        Duration::from_nanos(updated - now_virtual)
                    } else {
                        Duration::ZERO
                    };
                }
                Err(actual) => cur = actual,
            }
        }
    }
}

/// Zero-copy direct `try_write` / `try_write_vectored` writer with lazy FIFO
/// async backlog draining on `WouldBlock`.
///
/// In steady state, callers write straight to the kernel TCP send buffer on
/// the same core with zero channel hops, zero allocations, and **zero spawned
/// writer tasks**. Only when the kernel buffer fills (`WouldBlock` or partial
/// write) is a drain task lazily spawned to flush the backlog in FIFO order
/// and hand `OwnedWriteHalf` back when empty.
struct DirectWriter {
    state: Mutex<WriterState>,
    closed_notify: Notify,
    space_notify: Notify,
    max_backlog: usize,
}

struct WriterState {
    writer: Option<OwnedWriteHalf>,
    backlog: VecDeque<Bytes>,
    backlog_bytes: usize,
    draining: bool,
    closing: bool,
    closed: bool,
}

enum WriteResult {
    Sent,
    Full,
    Closed,
}

impl DirectWriter {
    fn new(writer: OwnedWriteHalf, max_backlog: usize) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(WriterState {
                writer: Some(writer),
                backlog: VecDeque::new(),
                backlog_bytes: 0,
                draining: false,
                closing: false,
                closed: false,
            }),
            closed_notify: Notify::new(),
            space_notify: Notify::new(),
            max_backlog,
        })
    }

    fn is_closed(&self) -> bool {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).closed
    }

    /// Writes `data` directly if uncontended and the kernel accepts it;
    /// otherwise queues the remainder and lazily spawns the FIFO drain task.
    /// Returns `false` if closed or over `max_backlog` (slow guest).
    #[inline]
    fn write_drop_on_full(self: &Arc<Self>, data: &[u8]) -> bool {
        if data.is_empty() {
            return true;
        }
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.closed || st.closing {
            return false;
        }
        let mut offset = 0usize;
        if let Some(ref w) = st.writer {
            match w.try_write(data) {
                Ok(n) if n == data.len() => return true,
                Ok(0) => {
                    st.closed = true;
                    st.writer.take();
                    drop(st);
                    self.closed_notify.notify_waiters();
                    return false;
                }
                Ok(n) => offset = n,
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(_) => {
                    st.closed = true;
                    st.writer.take();
                    drop(st);
                    self.closed_notify.notify_waiters();
                    return false;
                }
            }
        }
        let rem = data.len() - offset;
        if st.backlog_bytes + rem > self.max_backlog {
            st.closed = true;
            st.backlog.clear();
            st.backlog_bytes = 0;
            st.writer.take();
            drop(st);
            self.closed_notify.notify_waiters();
            return false;
        }
        st.backlog.push_back(Bytes::copy_from_slice(&data[offset..]));
        st.backlog_bytes += rem;
        let spawn_w = if !st.draining {
            st.draining = true;
            st.writer.take()
        } else {
            None
        };
        drop(st);
        if let Some(w) = spawn_w {
            tokio::spawn(Arc::clone(self).run_drain(w));
        }
        true
    }

    /// Enqueues a large zero-copy `Bytes` chunk directly onto the guest's
    /// lazy parallel `writev` drain task so multi-guest chunk bursts execute
    /// kernel TCP copies in parallel across CPU cores while the host thread
    /// immediately continues reading the next slab.
    #[inline]
    fn enqueue_large_drop_on_full(self: &Arc<Self>, data: Bytes) -> bool {
        if data.is_empty() {
            return true;
        }
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.closed || st.closing {
            return false;
        }
        let rem = data.len();
        if st.backlog_bytes + rem > self.max_backlog {
            st.closed = true;
            st.backlog.clear();
            st.backlog_bytes = 0;
            st.writer.take();
            drop(st);
            self.closed_notify.notify_waiters();
            return false;
        }
        st.backlog.push_back(data);
        st.backlog_bytes += rem;
        let spawn_w = if !st.draining {
            st.draining = true;
            st.writer.take()
        } else {
            None
        };
        drop(st);
        if let Some(w) = spawn_w {
            tokio::spawn(Arc::clone(self).run_drain(w));
        }
        true
    }

    /// Writes a framed `[header, payload]` pair via `try_write_vectored`
    /// directly to the host socket, falling back to lazy FIFO backlog (with
    /// async backpressure instead of dropping) when the host socket is busy.
    async fn write_host_frame(
        self: &Arc<Self>,
        header: [u8; Header::SIZE],
        payload: &[u8],
    ) -> bool {
        loop {
            let notified = self.space_notify.notified();
            match self.try_write_host_frame(header, payload) {
                WriteResult::Sent => return true,
                WriteResult::Closed => return false,
                WriteResult::Full => notified.await,
            }
        }
    }

    #[inline]
    fn try_write_host_frame(
        self: &Arc<Self>,
        header: [u8; Header::SIZE],
        payload: &[u8],
    ) -> WriteResult {
        let total = header.len() + payload.len();
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.closed || st.closing {
            return WriteResult::Closed;
        }
        let mut written = 0usize;
        if let Some(ref w) = st.writer {
            let res = if payload.is_empty() {
                w.try_write(&header)
            } else {
                let slices = [IoSlice::new(&header), IoSlice::new(payload)];
                w.try_write_vectored(&slices)
            };
            match res {
                Ok(n) if n == total => return WriteResult::Sent,
                Ok(0) => {
                    st.closed = true;
                    st.writer.take();
                    drop(st);
                    self.closed_notify.notify_waiters();
                    self.space_notify.notify_waiters();
                    return WriteResult::Closed;
                }
                Ok(n) => written = n,
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(_) => {
                    st.closed = true;
                    st.writer.take();
                    drop(st);
                    self.closed_notify.notify_waiters();
                    self.space_notify.notify_waiters();
                    return WriteResult::Closed;
                }
            }
        }
        let rem = total - written;
        if st.backlog_bytes > 0 && st.backlog_bytes + rem > self.max_backlog {
            return WriteResult::Full;
        }
        let mut buf = BytesMut::with_capacity(rem);
        if written < header.len() {
            buf.extend_from_slice(&header[written..]);
            buf.extend_from_slice(payload);
        } else {
            buf.extend_from_slice(&payload[written - header.len()..]);
        }
        st.backlog.push_back(buf.freeze());
        st.backlog_bytes += rem;
        let spawn_w = if !st.draining {
            st.draining = true;
            st.writer.take()
        } else {
            None
        };
        drop(st);
        if let Some(w) = spawn_w {
            tokio::spawn(Arc::clone(self).run_drain(w));
        }
        WriteResult::Sent
    }

    /// Graceful close: stops accepting new writes, lets any in-flight `run_drain`
    /// finish flushing its queued FIFO backlog, then shuts down the socket.
    fn finish_and_close(&self) {
        let taken = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.closing = true;
            if st.backlog.is_empty() && !st.draining {
                st.closed = true;
                st.writer.take()
            } else {
                None
            }
        };
        if taken.is_some() {
            drop(taken);
            self.closed_notify.notify_waiters();
            self.space_notify.notify_waiters();
        }
    }

    fn close(&self) {
        let taken = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.closing = true;
            st.closed = true;
            st.backlog.clear();
            st.backlog_bytes = 0;
            st.writer.take()
        };
        drop(taken);
        self.closed_notify.notify_waiters();
        self.space_notify.notify_waiters();
    }

    async fn wait_closed(&self) {
        loop {
            let notified = self.closed_notify.notified();
            if self.is_closed() {
                return;
            }
            notified.await;
        }
    }

    /// Lazily-spawned drain task: flushes queued backlog chunks via `writev` in
    /// strict FIFO order and returns `OwnedWriteHalf` to the fast path once
    /// empty, then exits cleanly (zero idle tasks).
    async fn run_drain(self: Arc<Self>, mut w: OwnedWriteHalf) {
        let mut batch: Vec<Bytes> = Vec::with_capacity(WRITEV_BATCH);
        loop {
            batch.clear();
            let mut popped_bytes = 0usize;
            let action = {
                let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                if st.closed {
                    Err(false)
                } else {
                    while batch.len() < WRITEV_BATCH {
                        let Some(chunk) = st.backlog.pop_front() else {
                            break;
                        };
                        popped_bytes += chunk.len();
                        batch.push(chunk);
                    }
                    st.backlog_bytes = st.backlog_bytes.saturating_sub(popped_bytes);
                    if batch.is_empty() {
                        if st.closing {
                            st.closed = true;
                            st.draining = false;
                            Err(true)
                        } else {
                            // Backlog completely empty: hand writer back to fast path and exit!
                            st.writer = Some(w);
                            st.draining = false;
                            drop(st);
                            self.space_notify.notify_waiters();
                            return;
                        }
                    } else {
                        Ok(())
                    }
                }
            };
            if let Err(notify_closed) = action {
                if notify_closed {
                    self.closed_notify.notify_waiters();
                    self.space_notify.notify_waiters();
                }
                let _ = w.shutdown().await;
                return;
            }
            self.space_notify.notify_waiters();

            let res = if batch.len() == 1 {
                w.write_all(&batch[0]).await
            } else {
                let mut bufs: [&[u8]; WRITEV_BATCH] = [&[]; WRITEV_BATCH];
                for (i, c) in batch.iter().enumerate() {
                    bufs[i] = c;
                }
                write_vectored_all(&mut w, &mut bufs[..batch.len()]).await
            };
            if res.is_err() {
                {
                    let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                    st.closed = true;
                    st.draining = false;
                    st.backlog.clear();
                    st.backlog_bytes = 0;
                }
                self.closed_notify.notify_waiters();
                self.space_notify.notify_waiters();
                let _ = w.shutdown().await;
                return;
            }
        }
    }
}

struct Room {
    host: Arc<DirectWriter>,
    /// So a stale host's cleanup leaves a newer room alone.
    epoch: u64,
    guests: RwLock<HashMap<u32, Arc<DirectWriter>>>,
    /// Monotonically bumped on every guest insert/remove so the host read loop
    /// keeps an L1-resident flat guest table with zero lock/hash per frame.
    guests_version: AtomicU64,
    next_stream: AtomicU32,
    max_guests: u8,
    limiter: Limiter,
}

impl Room {
    fn guests_read(
        &self,
    ) -> std::sync::RwLockReadGuard<'_, HashMap<u32, Arc<DirectWriter>>> {
        self.guests.read().unwrap_or_else(|e| e.into_inner())
    }

    fn guests_write(
        &self,
    ) -> std::sync::RwLockWriteGuard<'_, HashMap<u32, Arc<DirectWriter>>> {
        self.guests.write().unwrap_or_else(|e| e.into_inner())
    }

    #[inline]
    fn take_budget(&self, n: usize) -> Duration {
        self.limiter.take(n)
    }

    fn drop_guest(&self, stream: u32) {
        if let Some(gw) = self.guests_write().remove(&stream) {
            self.guests_version.fetch_add(1, Ordering::Release);
            gw.close();
        }
    }

    fn finish_all_guests(&self) {
        let guests: Vec<Arc<DirectWriter>> = {
            let mut map = self.guests_write();
            map.drain().map(|(_, g)| g).collect()
        };
        self.guests_version.fetch_add(1, Ordering::Release);
        for g in guests {
            g.finish_and_close();
        }
    }

    fn close_all_guests(&self) {
        let guests: Vec<Arc<DirectWriter>> = {
            let mut map = self.guests_write();
            map.drain().map(|(_, g)| g).collect()
        };
        self.guests_version.fetch_add(1, Ordering::Release);
        for g in guests {
            g.close();
        }
    }
}

/// 16-shard per-IP active TCP connection counter + handshake rate limiter.
struct IpGuard {
    hasher: RandomState,
    active: [Mutex<HashMap<IpAddr, usize>>; SHARDS],
    handshakes: [Mutex<HashMap<IpAddr, VecDeque<u64>>>; SHARDS],
    total: AtomicUsize,
}

impl Default for IpGuard {
    fn default() -> Self {
        Self {
            hasher: RandomState::new(),
            active: std::array::from_fn(|_| Mutex::new(HashMap::new())),
            handshakes: std::array::from_fn(|_| Mutex::new(HashMap::new())),
            total: AtomicUsize::new(0),
        }
    }
}

impl IpGuard {
    #[inline]
    fn idx(&self, ip: IpAddr) -> usize {
        (self.hasher.hash_one(ip) as usize) & (SHARDS - 1)
    }

    fn check_handshake_rate(&self, ip: IpAddr, limit: usize, now: u64) -> bool {
        let idx = self.idx(ip);
        let mut map = self.handshakes[idx]
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let max_per_shard = (MAX_TRACKED_IPS / SHARDS).max(1);
        if map.len() > max_per_shard {
            map.retain(|_, q| {
                while q.front().is_some_and(|&ts| ts.saturating_add(60) <= now) {
                    q.pop_front();
                }
                !q.is_empty()
            });
            if map.len() >= max_per_shard && !map.contains_key(&ip) {
                return false;
            }
        }
        let q = map.entry(ip).or_default();
        while q.front().is_some_and(|&ts| ts.saturating_add(60) <= now) {
            q.pop_front();
        }
        if q.len() >= limit {
            return false;
        }
        q.push_back(now);
        true
    }

    fn try_acquire(&self, ip: IpAddr, max_per_ip: usize, max_total: usize) -> bool {
        let prev = self.total.fetch_add(1, Ordering::Relaxed);
        if prev >= max_total {
            self.total.fetch_sub(1, Ordering::Relaxed);
            return false;
        }
        let idx = self.idx(ip);
        let mut map = self.active[idx].lock().unwrap_or_else(|e| e.into_inner());
        let count = map.entry(ip).or_insert(0);
        if *count >= max_per_ip {
            if *count == 0 {
                map.remove(&ip);
            }
            drop(map);
            self.total.fetch_sub(1, Ordering::Relaxed);
            return false;
        }
        *count += 1;
        true
    }

    fn release(&self, ip: IpAddr) {
        let idx = self.idx(ip);
        let mut map = self.active[idx].lock().unwrap_or_else(|e| e.into_inner());
        if let Some(count) = map.get_mut(&ip) {
            if *count <= 1 {
                map.remove(&ip);
            } else {
                *count -= 1;
            }
        }
        self.total.fetch_sub(1, Ordering::Relaxed);
    }
}

/// 16-shard zero-allocation Ed25519 signature replay cache (`[u8; 64]` keys).
struct ReplayCache {
    shards: [Mutex<HashMap<[u8; 64], u64>>; SHARDS],
}

impl Default for ReplayCache {
    fn default() -> Self {
        Self {
            shards: std::array::from_fn(|_| Mutex::new(HashMap::new())),
        }
    }
}

impl ReplayCache {
    fn record_if_new(&self, sig_hex: &str, expires_at: u64, now: u64) -> Result<(), Status> {
        let Some(sig) = decode_hex_64(sig_hex) else {
            return Err(Status::BadTicket);
        };
        let shard_idx = (sig[0] as usize) & (SHARDS - 1);
        let max_per_shard = (MAX_USED_TICKETS / SHARDS).max(1);
        let mut used = self.shards[shard_idx]
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if used.len() >= max_per_shard {
            used.retain(|_, exp| *exp > now);
            if used.len() >= max_per_shard {
                return Err(Status::Busy);
            }
        } else if used.len() > 512 && used.len().is_multiple_of(256) {
            used.retain(|_, exp| *exp > now);
        }
        if used.insert(sig, expires_at).is_some() {
            return Err(Status::BadTicket);
        }
        Ok(())
    }
}

fn decode_hex_64(hex: &str) -> Option<[u8; 64]> {
    let b = hex.as_bytes();
    if b.len() != 128 {
        return None;
    }
    let mut out = [0u8; 64];
    for (i, dst) in out.iter_mut().enumerate() {
        let hi = hex_nibble(b[i * 2])?;
        let lo = hex_nibble(b[i * 2 + 1])?;
        *dst = (hi << 4) | lo;
    }
    Some(out)
}

#[inline]
const fn hex_nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

struct ActiveTasks {
    count: AtomicUsize,
    drained: Notify,
}

impl Default for ActiveTasks {
    fn default() -> Self {
        Self {
            count: AtomicUsize::new(0),
            drained: Notify::new(),
        }
    }
}

struct ConnLease {
    relay: Arc<Relay>,
    ip: IpAddr,
}

impl Drop for ConnLease {
    fn drop(&mut self) {
        self.relay.ip_guard.release(self.ip);
        if self.relay.active_tasks.count.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.relay.active_tasks.drained.notify_waiters();
        }
    }
}

pub struct Relay {
    config: Config,
    hasher: RandomState,
    rooms: [RwLock<HashMap<RoomId, Arc<Room>>>; SHARDS],
    room_count: AtomicUsize,
    used: ReplayCache,
    ip_guard: IpGuard,
    active_tasks: ActiveTasks,
    next_epoch: AtomicU64,
    shutdown_tx: watch::Sender<bool>,
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

impl Relay {
    pub fn new(config: Config) -> Arc<Self> {
        let (shutdown_tx, _) = watch::channel(false);
        Arc::new(Self {
            config,
            hasher: RandomState::new(),
            rooms: std::array::from_fn(|_| RwLock::default()),
            room_count: AtomicUsize::new(0),
            used: ReplayCache::default(),
            ip_guard: IpGuard::default(),
            active_tasks: ActiveTasks::default(),
            next_epoch: AtomicU64::new(0),
            shutdown_tx,
        })
    }

    #[inline]
    fn room_shard(&self, room_id: &str) -> usize {
        (self.hasher.hash_one(room_id) as usize) & (SHARDS - 1)
    }

    fn get_room(&self, room_id: &str) -> Option<Arc<Room>> {
        self.rooms[self.room_shard(room_id)]
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(room_id)
            .cloned()
    }

    pub fn room_count(&self) -> usize {
        self.room_count.load(Ordering::Relaxed)
    }

    /// Signals active host and guest sessions to close and clears all rooms.
    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
        let mut drained = Vec::new();
        for shard in &self.rooms {
            let mut map = shard.write().unwrap_or_else(|e| e.into_inner());
            drained.extend(map.drain().map(|(_, r)| r));
        }
        self.room_count.store(0, Ordering::Relaxed);
        for room in drained {
            room.close_all_guests();
            room.host.close();
        }
    }

    /// Accepts connections until the listener fails.
    pub async fn serve(self: Arc<Self>, listener: TcpListener) -> std::io::Result<()> {
        self.serve_with_shutdown(listener, std::future::pending())
            .await
    }

    /// Accepts connections until `signal` resolves, closes the listener, and
    /// shuts down active rooms cleanly.
    pub async fn serve_with_shutdown<F>(
        self: Arc<Self>,
        listener: TcpListener,
        signal: F,
    ) -> std::io::Result<()>
    where
        F: Future<Output = ()> + Send,
    {
        tokio::pin!(signal);
        let accept_err = loop {
            tokio::select! {
                biased;
                _ = &mut signal => {
                    tracing::info!("shutdown signal received; closing listener and active rooms");
                    break None;
                }
                res = listener.accept() => match res {
                    Ok((socket, peer)) => {
                        let ip = peer.ip();
                        if !self.ip_guard.check_handshake_rate(
                            ip,
                            self.config.handshakes_per_minute,
                            now(),
                        ) {
                            tracing::debug!(%peer, "dropped: handshake rate limit");
                            drop(socket);
                            continue;
                        }
                        if !self.ip_guard.try_acquire(
                            ip,
                            self.config.max_conns_per_ip,
                            self.config.max_total_conns,
                        ) {
                            tracing::debug!(%peer, "dropped: per-ip or global connection cap");
                            drop(socket);
                            continue;
                        }
                        self.active_tasks.count.fetch_add(1, Ordering::Relaxed);
                        let lease = ConnLease {
                            relay: Arc::clone(&self),
                            ip,
                        };
                        let relay = Arc::clone(&self);
                        tokio::spawn(async move {
                            let _lease = lease;
                            let _ = socket.set_nodelay(true);
                            if let Err(e) = relay.connection(socket).await {
                                tracing::debug!(%peer, "connection ended: {e}");
                            }
                        });
                    }
                    Err(e) => break Some(e),
                }
            }
        };
        drop(listener);
        self.shutdown();
        let drain = async {
            loop {
                let notified = self.active_tasks.drained.notified();
                if self.active_tasks.count.load(Ordering::Acquire) == 0 {
                    break;
                }
                notified.await;
            }
        };
        if tokio::time::timeout(Duration::from_secs(5), drain)
            .await
            .is_err()
        {
            tracing::warn!("timed out waiting for relay connections to close");
        }
        match accept_err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    async fn connection(self: Arc<Self>, mut socket: TcpStream) -> std::io::Result<()> {
        let signed = tokio::time::timeout(self.config.hello_timeout, read_hello(&mut socket))
            .await
            .map_err(|_| std::io::Error::other("no hello"))??;
        let t = now();
        let ticket = match sign::verify(&self.config.key, &signed, t) {
            Ok(ticket) => ticket.clone(),
            Err(_) => return refuse(&mut socket, Status::BadTicket).await,
        };
        if let Err(status) = self
            .used
            .record_if_new(&signed.signature, ticket.expires_at, t)
        {
            return refuse(&mut socket, status).await;
        }
        match ticket.role {
            RelayRole::Host { max_guests } => self.host(socket, ticket.room_id, max_guests).await,
            RelayRole::Guest => self.guest(socket, ticket.room_id).await,
        }
    }

    async fn host(
        self: Arc<Self>,
        socket: TcpStream,
        room_id: RoomId,
        max_guests: u8,
    ) -> std::io::Result<()> {
        let shard_idx = self.room_shard(&room_id);
        let epoch = self.next_epoch.fetch_add(1, Ordering::Relaxed) + 1;

        let (mut reader, writer) = socket.into_split();
        // Register the room atomically BEFORE sending `Status::Ok` so a guest
        // arriving immediately after `Status::Ok` never races ahead of insertion.
        let host_writer = DirectWriter::new(writer, MAX_HOST_BACKLOG_BYTES);
        let room = Arc::new(Room {
            host: Arc::clone(&host_writer),
            epoch,
            guests: RwLock::default(),
            guests_version: AtomicU64::new(0),
            next_stream: AtomicU32::new(1),
            max_guests,
            limiter: Limiter::new(self.config.room_bytes_per_sec),
        });
        let refused = {
            let mut rooms = self.rooms[shard_idx]
                .write()
                .unwrap_or_else(|e| e.into_inner());
            if rooms.contains_key(&room_id) {
                Some(Status::RoomTaken)
            } else {
                let prev = self.room_count.fetch_add(1, Ordering::Relaxed);
                if prev >= self.config.max_rooms {
                    self.room_count.fetch_sub(1, Ordering::Relaxed);
                    Some(Status::Busy)
                } else {
                    rooms.insert(room_id.clone(), Arc::clone(&room));
                    None
                }
            }
        };
        if let Some(status) = refused {
            let taken = host_writer.state.lock().unwrap_or_else(|e| e.into_inner()).writer.take();
            if let Some(mut w) = taken {
                let _ = w.write_all(&[status as u8]).await;
                let _ = w.shutdown().await;
            }
            return Ok(());
        }

        // Send Status::Ok while holding the writer slot before any guest's OPEN
        // frame can be emitted (write_drop_on_full preserves strict FIFO order).
        if !host_writer.write_drop_on_full(&[Status::Ok as u8]) {
            let mut rooms = self.rooms[shard_idx]
                .write()
                .unwrap_or_else(|e| e.into_inner());
            if rooms.get(&room_id).is_some_and(|r| r.epoch == epoch) {
                rooms.remove(&room_id);
                self.room_count.fetch_sub(1, Ordering::Relaxed);
            }
            host_writer.close();
            return Ok(());
        }

        tracing::info!(room = %room_id, "host connected");

        let mut shutdown_rx = self.shutdown_tx.subscribe();
        let read = async {
            let idle = Duration::from_secs(PING_SECS * 2);
            let mut slab = BytesMut::with_capacity(READ_SLAB_BYTES);
            let mut local_guests: Vec<LocalGuest> = Vec::with_capacity(max_guests as usize);
            let mut cached_version: u64 = u64::MAX;

            let idle_sleep = tokio::time::sleep(idle);
            tokio::pin!(idle_sleep);
            let mut last_reset_ns = monotonic_ns();
            let mut nonblock_streak = 0usize;
            let mut touched_guests = false;
            let mut batch_bytes = 0usize;

            loop {
                if slab.capacity() - slab.len() < 32 * 1024 {
                    slab.reserve(READ_SLAB_BYTES);
                }

                let n = if nonblock_streak < MAX_NONBLOCK_BURST {
                    match reader.try_read_buf(&mut slab) {
                        Ok(n) => {
                            nonblock_streak += 1;
                            n
                        }
                        Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            if batch_bytes > 0 {
                                let wait = room.take_budget(batch_bytes);
                                batch_bytes = 0;
                                if !wait.is_zero() {
                                    tokio::time::sleep(wait).await;
                                }
                            }
                            if touched_guests {
                                flush_all_guests(&room, &mut local_guests);
                                touched_guests = false;
                            }
                            nonblock_streak = 0;
                            if *shutdown_rx.borrow() {
                                return Ok(());
                            }
                            let now_ns = monotonic_ns();
                            if now_ns.saturating_sub(last_reset_ns) >= 2_000_000_000 {
                                idle_sleep.as_mut().reset(tokio::time::Instant::now() + idle);
                                last_reset_ns = now_ns;
                            }
                            tokio::select! {
                                biased;
                                res = reader.read_buf(&mut slab) => res?,
                                _ = shutdown_rx.changed() => return Ok(()),
                                _ = &mut idle_sleep => {
                                    return Err(std::io::Error::other("host went quiet"));
                                }
                            }
                        }
                        Err(e) => return Err(e),
                    }
                } else {
                    if batch_bytes > 0 {
                        let wait = room.take_budget(batch_bytes);
                        batch_bytes = 0;
                        if !wait.is_zero() {
                            tokio::time::sleep(wait).await;
                        }
                    }
                    if touched_guests {
                        flush_all_guests(&room, &mut local_guests);
                        touched_guests = false;
                    }
                    nonblock_streak = 0;
                    if *shutdown_rx.borrow() {
                        return Ok(());
                    }
                    tokio::task::yield_now().await;
                    continue;
                };

                if n == 0 {
                    if touched_guests {
                        flush_all_guests(&room, &mut local_guests);
                    }
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "host closed",
                    ));
                }

                let cur_ver = room.guests_version.load(Ordering::Acquire);
                if cur_ver != cached_version {
                    if touched_guests {
                        flush_all_guests(&room, &mut local_guests);
                        touched_guests = false;
                    }
                    let map = room.guests_read();
                    local_guests.clear();
                    for (&sid, gw) in map.iter() {
                        local_guests.push(LocalGuest::new(sid, Arc::clone(gw)));
                    }
                    cached_version = cur_ver;
                }

                while slab.len() >= Header::SIZE {
                    let hb: [u8; Header::SIZE] = slab[..Header::SIZE]
                        .try_into()
                        .expect("header slice length");
                    let h = Header::decode(hb);
                    if h.len > MAX_FRAME {
                        return Err(std::io::Error::other("frame too large"));
                    }
                    let len = h.len as usize;
                    let total = Header::SIZE + len;
                    if slab.len() < total {
                        if slab.capacity() < total {
                            slab.reserve(total - slab.len());
                        }
                        break;
                    }
                    slab.advance(Header::SIZE);

                    match h.kind {
                        DATA => {
                            batch_bytes += len;
                            if len == 0 {
                                continue;
                            }
                            if len <= SMALL_COALESCE_MAX {
                                if let Some(pos) =
                                    local_guests.iter().position(|g| g.stream == h.stream)
                                {
                                    let g = &mut local_guests[pos];
                                    g.buf.extend_from_slice(&slab[..len]);
                                    touched_guests = true;
                                    if g.buf.len() >= GUEST_FLUSH_BYTES && !g.flush() {
                                        let sid = g.stream;
                                        room.drop_guest(sid);
                                        local_guests.swap_remove(pos);
                                    }
                                }
                                slab.advance(len);
                            } else {
                                // Large chunk (>4 KiB): zero-copy offload to guest's parallel
                                // `writev` drain task so multi-guest chunk bursts scale across
                                // CPU cores while the host thread keeps draining the socket!
                                let data = slab.split_to(len).freeze();
                                if let Some(pos) =
                                    local_guests.iter().position(|g| g.stream == h.stream)
                                {
                                    let g = &mut local_guests[pos];
                                    let ok = g.flush() && g.writer.enqueue_large_drop_on_full(data);
                                    if !ok {
                                        let sid = g.stream;
                                        room.drop_guest(sid);
                                        local_guests.swap_remove(pos);
                                    }
                                }
                            }
                        }
                        CLOSE => {
                            slab.advance(len);
                            room.drop_guest(h.stream);
                            if let Some(pos) =
                                local_guests.iter().position(|g| g.stream == h.stream)
                            {
                                local_guests.swap_remove(pos);
                            }
                        }
                        PING => {
                            slab.advance(len);
                        }
                        _ => return Err(std::io::Error::other("unknown frame")),
                    }
                }

                if batch_bytes >= READ_SLAB_BYTES {
                    let wait = room.take_budget(batch_bytes);
                    batch_bytes = 0;
                    if !wait.is_zero() {
                        if touched_guests {
                            flush_all_guests(&room, &mut local_guests);
                            touched_guests = false;
                        }
                        tokio::time::sleep(wait).await;
                    }
                }
            }
        };
        let result: std::io::Result<()> = read.await;
        {
            let mut rooms = self.rooms[shard_idx]
                .write()
                .unwrap_or_else(|e| e.into_inner());
            if rooms.get(&room_id).is_some_and(|r| r.epoch == epoch) {
                rooms.remove(&room_id);
                self.room_count.fetch_sub(1, Ordering::Relaxed);
            }
        }
        room.finish_all_guests();
        host_writer.finish_and_close();
        tracing::info!(room = %room_id, "host left");
        result
    }

    async fn guest(self: Arc<Self>, mut socket: TcpStream, room_id: RoomId) -> std::io::Result<()> {
        let Some(room) = self.get_room(&room_id) else {
            return refuse(&mut socket, Status::NoRoom).await;
        };
        // Pre-check capacity before sending Status::Ok.
        if room.guests_read().len() >= room.max_guests as usize {
            return refuse(&mut socket, Status::RoomFull).await;
        }
        socket.write_all(&[Status::Ok as u8]).await?;
        let (mut reader, writer) = socket.into_split();
        let guest_writer = DirectWriter::new(writer, MAX_GUEST_BACKLOG_BYTES);

        let stream = {
            let mut guests = room.guests_write();
            if guests.len() >= room.max_guests as usize {
                None
            } else {
                let stream = loop {
                    let id = room.next_stream.fetch_add(1, Ordering::Relaxed);
                    let id = if id == 0 {
                        room.next_stream.fetch_add(1, Ordering::Relaxed)
                    } else {
                        id
                    };
                    if !guests.contains_key(&id) {
                        break id;
                    }
                };
                guests.insert(stream, Arc::clone(&guest_writer));
                room.guests_version.fetch_add(1, Ordering::Release);
                Some(stream)
            }
        };
        let Some(stream) = stream else {
            guest_writer.close();
            return Ok(());
        };

        let open_hdr = Header {
            kind: OPEN,
            stream,
            len: 0,
        }
        .encode();
        if !room.host.write_host_frame(open_hdr, &[]).await {
            room.drop_guest(stream);
            return Ok(());
        }
        tracing::debug!(room = %room_id, stream, "guest joined");

        let idle = self.config.guest_idle;
        let read = async {
            let mut buf = vec![0u8; READ_SLAB_BYTES];
            let idle_sleep = tokio::time::sleep(idle);
            tokio::pin!(idle_sleep);
            let mut last_reset_ns = monotonic_ns();
            let mut nonblock_streak = 0usize;

            loop {
                let n = if nonblock_streak < MAX_NONBLOCK_BURST {
                    match reader.try_read(&mut buf) {
                        Ok(n) => {
                            nonblock_streak += 1;
                            n
                        }
                        Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            nonblock_streak = 0;
                            let now_ns = monotonic_ns();
                            if now_ns.saturating_sub(last_reset_ns) >= 2_000_000_000 {
                                idle_sleep.as_mut().reset(tokio::time::Instant::now() + idle);
                                last_reset_ns = now_ns;
                            }
                            tokio::select! {
                                biased;
                                res = reader.read(&mut buf) => res?,
                                _ = &mut idle_sleep => {
                                    return Err(std::io::Error::other("guest went quiet"));
                                }
                            }
                        }
                        Err(e) => return Err(e),
                    }
                } else {
                    nonblock_streak = 0;
                    tokio::task::yield_now().await;
                    continue;
                };
                if n == 0 {
                    return Ok(());
                }
                let wait = room.take_budget(n);
                if !wait.is_zero() {
                    tokio::time::sleep(wait).await;
                }
                let mut offset = 0usize;
                while offset < n {
                    let take = (n - offset).min(MAX_FRAME as usize);
                    let hdr = Header {
                        kind: DATA,
                        stream,
                        len: take as u32,
                    }
                    .encode();
                    if !room
                        .host
                        .write_host_frame(hdr, &buf[offset..offset + take])
                        .await
                    {
                        return Ok(());
                    }
                    offset += take;
                }
            }
        };

        let mut shutdown_rx = self.shutdown_tx.subscribe();
        let result: std::io::Result<()> = if *shutdown_rx.borrow() {
            Ok(())
        } else {
            tokio::select! {
                biased;
                _ = shutdown_rx.changed() => Ok(()),
                r = read => r,
                _ = guest_writer.wait_closed() => Ok(()),
            }
        };
        let still_here = room.guests_write().remove(&stream).is_some();
        if still_here {
            room.guests_version.fetch_add(1, Ordering::Release);
            let close_hdr = Header {
                kind: CLOSE,
                stream,
                len: 0,
            }
            .encode();
            let _ = room.host.write_host_frame(close_hdr, &[]).await;
        }
        guest_writer.close();
        tracing::debug!(room = %room_id, stream, "guest left");
        result
    }
}

/// Flushes all staged payloads for active guests, dropping any slow/closed guest.
#[inline]
fn flush_all_guests(room: &Room, local_guests: &mut Vec<LocalGuest>) {
    let mut i = 0;
    while i < local_guests.len() {
        if !local_guests[i].flush() {
            let sid = local_guests[i].stream;
            room.drop_guest(sid);
            local_guests.swap_remove(i);
        } else {
            i += 1;
        }
    }
}

/// Host-local dispatch slot for one guest. Coalesces small frames into a
/// reusable `Vec<u8>` (zero malloc/free) and flushes via direct `try_write`.
struct LocalGuest {
    stream: u32,
    writer: Arc<DirectWriter>,
    buf: Vec<u8>,
}

impl LocalGuest {
    fn new(stream: u32, writer: Arc<DirectWriter>) -> Self {
        Self {
            stream,
            writer,
            buf: Vec::with_capacity(GUEST_FLUSH_BYTES),
        }
    }

    #[inline]
    fn flush(&mut self) -> bool {
        if self.buf.is_empty() {
            return true;
        }
        let ok = self.writer.write_drop_on_full(&self.buf);
        self.buf.clear();
        ok
    }
}

/// Writes all byte slices via `write_vectored` (`writev`), cleanly advancing
/// across any partial kernel writes with zero payload copies.
async fn write_vectored_all<W: tokio::io::AsyncWrite + Unpin>(
    writer: &mut W,
    mut bufs: &mut [&[u8]],
) -> std::io::Result<()> {
    let mut slices = [IoSlice::new(&[]); WRITEV_BATCH];
    while !bufs.is_empty() {
        let count = bufs.len().min(WRITEV_BATCH);
        for (dst, src) in slices[..count].iter_mut().zip(&bufs[..count]) {
            *dst = IoSlice::new(src);
        }
        let mut n = writer.write_vectored(&slices[..count]).await?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "failed to write whole vectored buffer",
            ));
        }
        while !bufs.is_empty() && n >= bufs[0].len() {
            n -= bufs[0].len();
            bufs = &mut bufs[1..];
        }
        if !bufs.is_empty() && n > 0 {
            bufs[0] = &bufs[0][n..];
        }
    }
    Ok(())
}

async fn read_hello(socket: &mut TcpStream) -> std::io::Result<SignedTicket> {
    let mut buf = BytesMut::with_capacity(512);
    while buf.len() < 4 {
        if socket.read_buf(&mut buf).await? == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "eof reading hello length",
            ));
        }
    }
    let len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
    if len == 0 || len > MAX_HELLO {
        return Err(std::io::Error::other("hello invalid size"));
    }
    let total = 4 + len as usize;
    if buf.capacity() < total {
        buf.reserve(total - buf.len());
    }
    while buf.len() < total {
        if socket.read_buf(&mut buf).await? == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "eof reading hello body",
            ));
        }
    }
    serde_json::from_slice(&buf[4..total]).map_err(std::io::Error::other)
}

async fn refuse(socket: &mut TcpStream, status: Status) -> std::io::Result<()> {
    socket.write_all(&[status as u8]).await?;
    socket.shutdown().await
}

/// Writes a hello: what host and guest clients send first.
pub async fn write_hello(socket: &mut TcpStream, ticket: &SignedTicket) -> std::io::Result<Status> {
    let json = serde_json::to_vec(ticket).map_err(std::io::Error::other)?;
    let mut out = Vec::with_capacity(4 + json.len());
    out.extend_from_slice(&(json.len() as u32).to_be_bytes());
    out.extend_from_slice(&json);
    socket.write_all(&out).await?;
    let b = socket.read_u8().await?;
    Status::from_byte(b).ok_or_else(|| std::io::Error::other("unknown status"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_limiter_waits_once_the_budget_is_spent() {
        let l = Limiter::new(1000);
        assert_eq!(l.take(1000), Duration::ZERO);
        let wait = l.take(500);
        assert!(
            wait > Duration::from_millis(400) && wait <= Duration::from_millis(550),
            "{wait:?}"
        );
    }

    #[test]
    fn ip_guard_enforces_and_releases_connection_caps() {
        let guard = IpGuard::default();
        let ip: IpAddr = "198.51.100.1".parse().unwrap();
        assert!(guard.try_acquire(ip, 2, 10));
        assert!(guard.try_acquire(ip, 2, 10));
        assert!(!guard.try_acquire(ip, 2, 10));
        guard.release(ip);
        assert!(guard.try_acquire(ip, 2, 10));
    }
}
