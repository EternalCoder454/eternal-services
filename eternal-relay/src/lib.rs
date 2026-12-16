//! Eternal Relay: carries a shared singleplayer world's connections between
//! its host and the friends it let in.
//!
//! The relay keeps no database and never asks the friends server anything: a
//! connection's ticket, signed by `eternal-friends` with Ed25519, says which
//! room it is for and whether it is the host. Rooms live in memory while their
//! host is connected. Guests' Minecraft streams are passed through as they
//! are; with `online-mode` on, they're encrypted end to end, so the relay only
//! sees ciphertext. Wire format: `eternal_friends_proto::relay`.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ed25519_dalek::VerifyingKey;
use eternal_friends_proto::relay::{
    CLOSE, DATA, Header, MAX_FRAME, MAX_HELLO, OPEN, PING, PING_SECS, Status,
};
use eternal_friends_proto::{RelayRole, RoomId, SignedTicket, sign};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

pub struct Config {
    /// The friends server's ticket key (its public half).
    pub key: VerifyingKey,
    /// Bytes per second each room may move, both ways together.
    pub room_bytes_per_sec: u64,
    /// Rooms at once.
    pub max_rooms: usize,
    /// A guest silent this long is dropped.
    pub guest_idle: Duration,
}

impl Config {
    pub fn new(key: VerifyingKey) -> Self {
        Self {
            key,
            room_bytes_per_sec: 4 * 1024 * 1024,
            max_rooms: 1000,
            guest_idle: Duration::from_secs(300),
        }
    }
}

/// What the relay sends the host.
enum ToHost {
    Open(u32),
    Data(u32, Vec<u8>),
    Close(u32),
}

/// A token bucket: `take` waits until `n` bytes fit in the room's budget.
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
    guests: HashMap<u32, mpsc::Sender<Vec<u8>>>,
    next_stream: u32,
    max_guests: u8,
    limiter: Arc<tokio::sync::Mutex<Limiter>>,
}

#[derive(Default)]
struct State {
    rooms: HashMap<RoomId, Room>,
    /// Used tickets' signatures, until they expire: a ticket works once.
    used: HashMap<String, u64>,
    next_epoch: u64,
}

pub struct Relay {
    config: Config,
    state: Mutex<State>,
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

impl Relay {
    pub fn new(config: Config) -> Arc<Self> {
        Arc::new(Self {
            config,
            state: Mutex::default(),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn room_count(&self) -> usize {
        self.lock().rooms.len()
    }

    /// Accepts connections until the listener fails.
    pub async fn serve(self: Arc<Self>, listener: TcpListener) -> std::io::Result<()> {
        loop {
            let (socket, peer) = listener.accept().await?;
            let relay = self.clone();
            tokio::spawn(async move {
                let _ = socket.set_nodelay(true);
                if let Err(e) = relay.connection(socket).await {
                    tracing::debug!(%peer, "connection ended: {e}");
                }
            });
        }
    }

    async fn connection(self: Arc<Self>, mut socket: TcpStream) -> std::io::Result<()> {
        let signed = tokio::time::timeout(Duration::from_secs(10), read_hello(&mut socket))
            .await
            .map_err(|_| std::io::Error::other("no hello"))??;
        let t = now();
        let ticket = match sign::verify(&self.config.key, &signed, t) {
            Ok(ticket) => ticket.clone(),
            Err(_) => return refuse(&mut socket, Status::BadTicket).await,
        };
        let reused = {
            let mut st = self.lock();
            st.used.retain(|_, exp| *exp > t);
            st.used
                .insert(signed.signature.clone(), ticket.expires_at)
                .is_some()
        };
        if reused {
            return refuse(&mut socket, Status::BadTicket).await;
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
        let (tx, mut rx) = mpsc::channel::<ToHost>(256);
        let limiter = Arc::new(tokio::sync::Mutex::new(Limiter::new(
            self.config.room_bytes_per_sec,
        )));
        let refused = {
            let st = self.lock();
            if st.rooms.contains_key(&room_id) {
                Some(Status::RoomTaken)
            } else if st.rooms.len() >= self.config.max_rooms {
                Some(Status::Busy)
            } else {
                None
            }
        };
        if let Some(status) = refused {
            let mut socket = socket;
            return refuse(&mut socket, status).await;
        }
        let epoch = {
            let mut st = self.lock();
            st.next_epoch += 1;
            let epoch = st.next_epoch;
            st.rooms.insert(
                room_id.clone(),
                Room {
                    host: tx,
                    epoch,
                    guests: HashMap::new(),
                    next_stream: 1,
                    max_guests,
                    limiter: limiter.clone(),
                },
            );
            epoch
        };
        tracing::info!(room = %room_id, "host connected");
        let (mut reader, mut writer) = socket.into_split();
        writer.write_all(&[Status::Ok as u8]).await?;

        let write = tokio::spawn(async move {
            while let Some(msg) = rx.recv().await {
                let (kind, stream, data) = match msg {
                    ToHost::Open(s) => (OPEN, s, Vec::new()),
                    ToHost::Data(s, d) => (DATA, s, d),
                    ToHost::Close(s) => (CLOSE, s, Vec::new()),
                };
                let h = Header {
                    kind,
                    stream,
                    len: data.len() as u32,
                };
                if writer.write_all(&h.encode()).await.is_err()
                    || writer.write_all(&data).await.is_err()
                {
                    break;
                }
            }
        });

        let read = async {
            let idle = Duration::from_secs(PING_SECS * 2);
            loop {
                let mut hb = [0u8; Header::SIZE];
                tokio::time::timeout(idle, reader.read_exact(&mut hb))
                    .await
                    .map_err(|_| std::io::Error::other("host went quiet"))??;
                let h = Header::decode(hb);
                if h.len > MAX_FRAME {
                    return Err(std::io::Error::other("frame too large"));
                }
                let mut data = vec![0u8; h.len as usize];
                reader.read_exact(&mut data).await?;
                match h.kind {
                    DATA => {
                        let wait = limiter.lock().await.take(data.len());
                        if !wait.is_zero() {
                            tokio::time::sleep(wait).await;
                        }
                        let guest = self
                            .lock()
                            .rooms
                            .get(&room_id)
                            .and_then(|r| r.guests.get(&h.stream).cloned());
                        if let Some(g) = guest {
                            // A guest that can't keep up is dropped rather than stalling the others.
                            if g.try_send(data).is_err() {
                                self.drop_guest(&room_id, h.stream);
                            }
                        }
                    }
                    CLOSE => self.drop_guest(&room_id, h.stream),
                    PING => {}
                    _ => return Err(std::io::Error::other("unknown frame")),
                }
            }
        };
        let result: std::io::Result<()> = read.await;
        {
            let mut st = self.lock();
            if st.rooms.get(&room_id).is_some_and(|r| r.epoch == epoch) {
                // Dropping the room drops every guest's sender, which closes them.
                st.rooms.remove(&room_id);
            }
        }
        write.abort();
        tracing::info!(room = %room_id, "host left");
        result
    }

    fn drop_guest(&self, room_id: &str, stream: u32) {
        if let Some(r) = self.lock().rooms.get_mut(room_id) {
            r.guests.remove(&stream);
        }
    }

    async fn guest(self: Arc<Self>, mut socket: TcpStream, room_id: RoomId) -> std::io::Result<()> {
        let (tx, mut rx) = mpsc::channel::<Vec<u8>>(256);
        let joined = {
            let mut st = self.lock();
            match st.rooms.get_mut(&room_id) {
                None => Err(Status::NoRoom),
                Some(r) if r.guests.len() >= r.max_guests as usize => Err(Status::RoomFull),
                Some(r) => {
                    let stream = r.next_stream;
                    r.next_stream = r.next_stream.wrapping_add(1).max(1);
                    r.guests.insert(stream, tx);
                    Ok((stream, r.host.clone(), r.limiter.clone()))
                }
            }
        };
        let (stream, host, limiter) = match joined {
            Ok(j) => j,
            Err(status) => return refuse(&mut socket, status).await,
        };
        socket.write_all(&[Status::Ok as u8]).await?;
        if host.send(ToHost::Open(stream)).await.is_err() {
            return Ok(());
        }
        tracing::debug!(room = %room_id, stream, "guest joined");
        let (mut reader, mut writer) = socket.into_split();

        let write = tokio::spawn(async move {
            while let Some(data) = rx.recv().await {
                if writer.write_all(&data).await.is_err() {
                    break;
                }
            }
            let _ = writer.shutdown().await;
        });

        let read = async {
            let mut buf = vec![0u8; 16 * 1024];
            loop {
                let n = tokio::time::timeout(self.config.guest_idle, reader.read(&mut buf))
                    .await
                    .map_err(|_| std::io::Error::other("guest went quiet"))??;
                if n == 0 {
                    return Ok(());
                }
                let wait = limiter.lock().await.take(n);
                if !wait.is_zero() {
                    tokio::time::sleep(wait).await;
                }
                if host
                    .send(ToHost::Data(stream, buf[..n].to_vec()))
                    .await
                    .is_err()
                {
                    return Ok(());
                }
            }
        };
        let result: std::io::Result<()> = tokio::select! {
            r = read => r,
            // The host closed this guest, or left.
            _ = write_finished(&write) => Ok(()),
        };
        let still_here = self
            .lock()
            .rooms
            .get_mut(&room_id)
            .is_some_and(|r| r.guests.remove(&stream).is_some());
        if still_here {
            let _ = host.send(ToHost::Close(stream)).await;
        }
        write.abort();
        tracing::debug!(room = %room_id, stream, "guest left");
        result
    }
}

async fn write_finished(task: &tokio::task::JoinHandle<()>) {
    while !task.is_finished() {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn read_hello(socket: &mut TcpStream) -> std::io::Result<SignedTicket> {
    let len = socket.read_u32().await?;
    if len > MAX_HELLO {
        return Err(std::io::Error::other("hello too large"));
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
}
