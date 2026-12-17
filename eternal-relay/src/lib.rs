//! Eternal Relay: carries a shared singleplayer world's connections between
//! its host and the friends it let in.
//!
//! The relay keeps no database and never asks the friends server anything: a
//! connection's ticket, signed by `eternal-friends` with Ed25519, says which
//! room it is for and whether it is the host. Rooms live in memory while their
//! host is connected. Guests' Minecraft streams are passed through as they
//! are; with `online-mode` on, they're encrypted end to end, so the relay only
//! sees ciphertext. Wire format: `eternal_friends_proto::relay`.
//!
//! Performance & security design:
//! - Zero-copy `BytesMut` slab-slicing (`read_buf` + `split().freeze()`) avoids
//!   per-packet heap allocations on both host and guest read paths.
//! - Coalesced write batching packs header + payload (and up to 32 queued
//!   frames) into a single `write_all` syscall.
//! - Per-IP concurrent connection caps, global connection ceiling, per-IP
//!   handshake rate limiting, a 5-second hello timeout, and a bounded replay
//!   cache defend public TCP port `25600` against slowloris and connection floods.

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::hash::{BuildHasher, RandomState};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use bytes::{BufMut, Bytes, BytesMut};
use ed25519_dalek::VerifyingKey;
use eternal_friends_proto::relay::{
    CLOSE, DATA, Header, MAX_FRAME, MAX_HELLO, OPEN, PING, PING_SECS, Status,
};
use eternal_friends_proto::{RelayRole, RoomId, SignedTicket, sign};
use socket2::{Domain, Protocol, Socket, TcpKeepalive, Type};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};

const LISTEN_BACKLOG: i32 = 8192;

/// Binds a TCP listener with high backlog (`8192`), `SO_REUSEADDR`, `TCP_NODELAY`,
/// and TCP keepalives tuned for long-lived game relay tunnels.
pub fn bind_tcp(addr: &str) -> std::io::Result<TcpListener> {
    let sock_addr: SocketAddr = addr.parse().map_err(std::io::Error::other)?;
    let domain = match sock_addr {
        SocketAddr::V4(_) => Domain::IPV4,
        SocketAddr::V6(_) => Domain::IPV6,
    };
    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    socket.set_reuse_address(true)?;
    socket.set_tcp_nodelay(true)?;
    let keepalive = TcpKeepalive::new()
        .with_time(Duration::from_secs(60))
        .with_interval(Duration::from_secs(15));
    let _ = socket.set_tcp_keepalive(&keepalive);
    socket.set_nonblocking(true)?;
    socket.bind(&sock_addr.into())?;
    socket.listen(LISTEN_BACKLOG)?;
    TcpListener::from_std(socket.into())
}

const IP_SHARDS: usize = 16;
const WRITE_BATCH_MAX: usize = 32;
const WRITE_BATCH_BYTES: usize = 128 * 1024;
const READ_SLAB_BYTES: usize = 64 * 1024;
const MAX_USED_TICKETS: usize = 200_000;
const MAX_TRACKED_IPS: usize = 100_000;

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

/// What the relay sends the host.
enum ToHost {
    Open(u32),
    Data(u32, Bytes),
    Close(u32),
}

/// A token bucket: `take` returns how long to wait until `n` bytes fit in the room's budget.
struct Limiter {
    rate: u64,
    tokens: f64,
    last: Instant,
}

impl Limiter {
    fn new(rate: u64) -> Self {
        Self {
            rate,
            tokens: rate as f64,
            last: Instant::now(),
        }
    }

    /// How long to wait before `n` bytes may pass (zero when now).
    fn take(&mut self, n: usize) -> Duration {
        let now = Instant::now();
        let rate = self.rate as f64;
        self.tokens = (self.tokens + now.duration_since(self.last).as_secs_f64() * rate).min(rate);
        self.last = now;
        self.tokens -= n as f64;
        if self.tokens >= 0.0 {
            Duration::ZERO
        } else {
            Duration::from_secs_f64(-self.tokens / rate)
        }
    }
}

struct Room {
    host: mpsc::Sender<ToHost>,
    /// So a stale host's cleanup leaves a newer room alone.
    epoch: u64,
    guests: RwLock<HashMap<u32, mpsc::Sender<Bytes>>>,
    next_stream: AtomicU32,
    max_guests: u8,
    limiter: Mutex<Limiter>,
}

impl Room {
    fn guests_read(&self) -> std::sync::RwLockReadGuard<'_, HashMap<u32, mpsc::Sender<Bytes>>> {
        self.guests.read().unwrap_or_else(|e| e.into_inner())
    }

    fn guests_write(&self) -> std::sync::RwLockWriteGuard<'_, HashMap<u32, mpsc::Sender<Bytes>>> {
        self.guests.write().unwrap_or_else(|e| e.into_inner())
    }

    fn take_budget(&self, n: usize) -> Duration {
        self.limiter
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take(n)
    }

    fn drop_guest(&self, stream: u32) {
        self.guests_write().remove(&stream);
    }

    fn close_all_guests(&self) {
        self.guests_write().clear();
    }
}

/// 16-shard per-IP active TCP connection counter + handshake rate limiter.
struct IpGuard {
    hasher: RandomState,
    active: [Mutex<HashMap<IpAddr, usize>>; IP_SHARDS],
    handshakes: [Mutex<HashMap<IpAddr, VecDeque<u64>>>; IP_SHARDS],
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
    fn idx(&self, ip: IpAddr) -> usize {
        (self.hasher.hash_one(ip) as usize) & (IP_SHARDS - 1)
    }

    fn check_handshake_rate(&self, ip: IpAddr, limit: usize, now: u64) -> bool {
        let idx = self.idx(ip);
        let mut map = self.handshakes[idx]
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let max_per_shard = (MAX_TRACKED_IPS / IP_SHARDS).max(1);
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

struct ConnLease {
    relay: Arc<Relay>,
    ip: IpAddr,
}

impl Drop for ConnLease {
    fn drop(&mut self) {
        self.relay.ip_guard.release(self.ip);
    }
}

pub struct Relay {
    config: Config,
    rooms: RwLock<HashMap<RoomId, Arc<Room>>>,
    /// Used tickets' signatures, until they expire: a ticket works once.
    used: Mutex<HashMap<String, u64>>,
    ip_guard: IpGuard,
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
            rooms: RwLock::default(),
            used: Mutex::default(),
            ip_guard: IpGuard::default(),
            next_epoch: AtomicU64::new(0),
            shutdown_tx,
        })
    }

    fn rooms_read(&self) -> std::sync::RwLockReadGuard<'_, HashMap<RoomId, Arc<Room>>> {
        self.rooms.read().unwrap_or_else(|e| e.into_inner())
    }

    fn rooms_write(&self) -> std::sync::RwLockWriteGuard<'_, HashMap<RoomId, Arc<Room>>> {
        self.rooms.write().unwrap_or_else(|e| e.into_inner())
    }

    pub fn room_count(&self) -> usize {
        self.rooms_read().len()
    }

    /// Signals active host and guest sessions to close and clears all rooms.
    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
        let rooms: Vec<Arc<Room>> = {
            let mut map = self.rooms_write();
            map.drain().map(|(_, r)| r).collect()
        };
        for room in rooms {
            room.close_all_guests();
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
        let mut tasks = tokio::task::JoinSet::new();
        let accept_err = loop {
            tokio::select! {
                biased;
                _ = &mut signal => {
                    tracing::info!("shutdown signal received; closing listener and active rooms");
                    break None;
                }
                Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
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
                        let lease = ConnLease {
                            relay: Arc::clone(&self),
                            ip,
                        };
                        let relay = Arc::clone(&self);
                        tasks.spawn(async move {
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
            while tasks.join_next().await.is_some() {}
        };
        if tokio::time::timeout(Duration::from_secs(5), drain)
            .await
            .is_err()
        {
            tracing::warn!("timed out waiting for relay connections to close; aborting");
            tasks.abort_all();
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
        let replay_result = {
            let mut used = self.used.lock().unwrap_or_else(|e| e.into_inner());
            if used.len() >= MAX_USED_TICKETS {
                used.retain(|_, exp| *exp > t);
                if used.len() >= MAX_USED_TICKETS {
                    Err(Status::Busy)
                } else if used
                    .insert(signed.signature.clone(), ticket.expires_at)
                    .is_some()
                {
                    Err(Status::BadTicket)
                } else {
                    Ok(())
                }
            } else {
                if used.len() > 4096 {
                    used.retain(|_, exp| *exp > t);
                }
                if used
                    .insert(signed.signature.clone(), ticket.expires_at)
                    .is_some()
                {
                    Err(Status::BadTicket)
                } else {
                    Ok(())
                }
            }
        };
        if let Err(status) = replay_result {
            return refuse(&mut socket, status).await;
        }
        match ticket.role {
            RelayRole::Host { max_guests } => self.host(socket, ticket.room_id, max_guests).await,
            RelayRole::Guest => self.guest(socket, ticket.room_id).await,
        }
    }

    async fn host(
        self: Arc<Self>,
        mut socket: TcpStream,
        room_id: RoomId,
        max_guests: u8,
    ) -> std::io::Result<()> {
        let (tx, mut rx) = mpsc::channel::<ToHost>(256);
        let epoch = self.next_epoch.fetch_add(1, Ordering::Relaxed) + 1;
        let room = Arc::new(Room {
            host: tx,
            epoch,
            guests: RwLock::default(),
            next_stream: AtomicU32::new(1),
            max_guests,
            limiter: Mutex::new(Limiter::new(self.config.room_bytes_per_sec)),
        });
        let refused = {
            let mut rooms = self.rooms_write();
            if rooms.contains_key(&room_id) {
                Some(Status::RoomTaken)
            } else if rooms.len() >= self.config.max_rooms {
                Some(Status::Busy)
            } else {
                rooms.insert(room_id.clone(), Arc::clone(&room));
                None
            }
        };
        if let Some(status) = refused {
            return refuse(&mut socket, status).await;
        }
        tracing::info!(room = %room_id, "host connected");
        let (mut reader, mut writer) = socket.into_split();
        writer.write_all(&[Status::Ok as u8]).await?;

        let write = tokio::spawn(async move {
            let mut out = BytesMut::with_capacity(64 * 1024);
            while let Some(msg) = rx.recv().await {
                out.clear();
                push_to_host(&mut out, msg);
                let mut batched = 1usize;
                while batched < WRITE_BATCH_MAX && out.len() < WRITE_BATCH_BYTES {
                    match rx.try_recv() {
                        Ok(next_msg) => {
                            push_to_host(&mut out, next_msg);
                            batched += 1;
                        }
                        Err(_) => break,
                    }
                }
                if writer.write_all(&out).await.is_err() {
                    break;
                }
            }
        });

        let mut shutdown_rx = self.shutdown_tx.subscribe();
        let read = async {
            let idle = Duration::from_secs(PING_SECS * 2);
            let mut slab = BytesMut::with_capacity(READ_SLAB_BYTES);
            loop {
                if *shutdown_rx.borrow() {
                    return Ok(());
                }
                let mut hb = [0u8; Header::SIZE];
                tokio::select! {
                    biased;
                    _ = shutdown_rx.changed() => return Ok(()),
                    res = tokio::time::timeout(idle, reader.read_exact(&mut hb)) => {
                        res.map_err(|_| std::io::Error::other("host went quiet"))??;
                    }
                }
                let h = Header::decode(hb);
                if h.len > MAX_FRAME {
                    return Err(std::io::Error::other("frame too large"));
                }
                let len = h.len as usize;
                let data = if len == 0 {
                    Bytes::new()
                } else {
                    if slab.capacity() < len {
                        slab.reserve(len.max(READ_SLAB_BYTES));
                    }
                    slab.resize(len, 0);
                    reader.read_exact(&mut slab[..len]).await?;
                    slab.split_to(len).freeze()
                };
                match h.kind {
                    DATA => {
                        let wait = room.take_budget(data.len());
                        if !wait.is_zero() {
                            tokio::time::sleep(wait).await;
                        }
                        let guest = room.guests_read().get(&h.stream).cloned();
                        if let Some(g) = guest {
                            // A guest that can't keep up is dropped rather than stalling the others.
                            if g.try_send(data).is_err() {
                                room.drop_guest(h.stream);
                            }
                        }
                    }
                    CLOSE => room.drop_guest(h.stream),
                    PING => {}
                    _ => return Err(std::io::Error::other("unknown frame")),
                }
            }
        };
        let result: std::io::Result<()> = read.await;
        {
            let mut rooms = self.rooms_write();
            if rooms.get(&room_id).is_some_and(|r| r.epoch == epoch) {
                rooms.remove(&room_id);
            }
        }
        room.close_all_guests();
        write.abort();
        tracing::info!(room = %room_id, "host left");
        result
    }

    async fn guest(self: Arc<Self>, mut socket: TcpStream, room_id: RoomId) -> std::io::Result<()> {
        let Some(room) = self.rooms_read().get(&room_id).cloned() else {
            return refuse(&mut socket, Status::NoRoom).await;
        };
        let (tx, mut rx) = mpsc::channel::<Bytes>(256);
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
                guests.insert(stream, tx);
                Some(stream)
            }
        };
        let Some(stream) = stream else {
            return refuse(&mut socket, Status::RoomFull).await;
        };
        socket.write_all(&[Status::Ok as u8]).await?;
        if room.host.send(ToHost::Open(stream)).await.is_err() {
            room.drop_guest(stream);
            return Ok(());
        }
        tracing::debug!(room = %room_id, stream, "guest joined");
        let (mut reader, mut writer) = socket.into_split();

        let mut write = tokio::spawn(async move {
            let mut out = BytesMut::with_capacity(64 * 1024);
            while let Some(data) = rx.recv().await {
                // Fast path: single chunk when nothing else is queued avoids copying.
                match rx.try_recv() {
                    Err(_) => {
                        if writer.write_all(&data).await.is_err() {
                            break;
                        }
                    }
                    Ok(second) => {
                        out.clear();
                        out.extend_from_slice(&data);
                        out.extend_from_slice(&second);
                        let mut batched = 2usize;
                        while batched < WRITE_BATCH_MAX && out.len() < WRITE_BATCH_BYTES {
                            match rx.try_recv() {
                                Ok(more) => {
                                    out.extend_from_slice(&more);
                                    batched += 1;
                                }
                                Err(_) => break,
                            }
                        }
                        if writer.write_all(&out).await.is_err() {
                            break;
                        }
                    }
                }
            }
            let _ = writer.shutdown().await;
        });

        let read = async {
            let mut slab = BytesMut::with_capacity(READ_SLAB_BYTES);
            loop {
                if slab.capacity() < 16 * 1024 {
                    slab.reserve(READ_SLAB_BYTES);
                }
                let n = tokio::time::timeout(self.config.guest_idle, reader.read_buf(&mut slab))
                    .await
                    .map_err(|_| std::io::Error::other("guest went quiet"))??;
                if n == 0 {
                    return Ok(());
                }
                let chunk = slab.split().freeze();
                let wait = room.take_budget(chunk.len());
                if !wait.is_zero() {
                    tokio::time::sleep(wait).await;
                }
                if room.host.send(ToHost::Data(stream, chunk)).await.is_err() {
                    return Ok(());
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
                // Zero-polling wakeup when the host closes this guest or leaves.
                _ = &mut write => Ok(()),
            }
        };
        let still_here = room.guests_write().remove(&stream).is_some();
        if still_here {
            let _ = room.host.send(ToHost::Close(stream)).await;
        }
        write.abort();
        tracing::debug!(room = %room_id, stream, "guest left");
        result
    }
}

fn push_to_host(out: &mut BytesMut, msg: ToHost) {
    match msg {
        ToHost::Open(stream) => {
            out.put_slice(
                &Header {
                    kind: OPEN,
                    stream,
                    len: 0,
                }
                .encode(),
            );
        }
        ToHost::Data(stream, data) => {
            out.put_slice(
                &Header {
                    kind: DATA,
                    stream,
                    len: data.len() as u32,
                }
                .encode(),
            );
            out.put_slice(&data);
        }
        ToHost::Close(stream) => {
            out.put_slice(
                &Header {
                    kind: CLOSE,
                    stream,
                    len: 0,
                }
                .encode(),
            );
        }
    }
}

async fn read_hello(socket: &mut TcpStream) -> std::io::Result<SignedTicket> {
    let len = socket.read_u32().await?;
    if len == 0 || len > MAX_HELLO {
        return Err(std::io::Error::other("hello invalid size"));
    }
    let mut buf = vec![0u8; len as usize];
    socket.read_exact(&mut buf).await?;
    serde_json::from_slice(&buf).map_err(std::io::Error::other)
}

async fn refuse(socket: &mut TcpStream, status: Status) -> std::io::Result<()> {
    socket.write_all(&[status as u8]).await?;
    socket.shutdown().await
}

/// Writes a hello: what host and guest clients send first.
pub async fn write_hello(socket: &mut TcpStream, ticket: &SignedTicket) -> std::io::Result<Status> {
    let json = serde_json::to_vec(ticket).map_err(std::io::Error::other)?;
    socket.write_u32(json.len() as u32).await?;
    socket.write_all(&json).await?;
    let b = socket.read_u8().await?;
    Status::from_byte(b).ok_or_else(|| std::io::Error::other("unknown status"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_limiter_waits_once_the_budget_is_spent() {
        let mut l = Limiter::new(1000);
        assert_eq!(l.take(1000), Duration::ZERO);
        let wait = l.take(500);
        assert!(
            wait > Duration::from_millis(400) && wait <= Duration::from_millis(500),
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
