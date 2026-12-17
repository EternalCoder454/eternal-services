//! The WebSocket hub: who is online and doing what, friend requests,
//! invites, and shared worlds.
//!
//! Architecture:
//! - 64-shard lock-striped `ShardedOnline` (SipHash-1-3) prevents connect/
//!   disconnect storms from blocking concurrent broadcasts or snapshots.
//! - Each WebSocket runs in a **single** Tokio task (no `socket.split()`
//!   `BiLock`, half the tasks and lower per-connection RAM), coalescing up to
//!   32 outbound frames per TCP flush syscall.
//! - Outbound frames are serialized once into zero-copy `Utf8Bytes` over
//!   bounded per-user channels (`OUTBOUND_CAPACITY`), with `Arc<[PlayerId]>`
//!   Copy-on-Write friend caches for zero-allocation presence/chat fan-out.
//! - Defense-in-depth: per-IP WS upgrade rate limit, per-IP concurrent WS cap
//!   (RAII lease), global WS cap, strict UUID/room_id validation, and string
//!   length + control-character sanitization.

use std::collections::{HashMap, HashSet, VecDeque};
use std::hash::{BuildHasher, RandomState};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use axum::extract::ws::{Message, Utf8Bytes, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use eternal_friends_proto::{
    Activity, ClientMessage, DM_HISTORY_PAGE, ErrorCode, Friend, GROUP_HISTORY_PAGE, GroupId,
    INVITE_TTL_SECS, InviteTarget, MAX_DM_CHARS, MAX_FRIENDS, MAX_GROUP_MEMBERS,
    MAX_GROUP_NAME_CHARS, MAX_REQUESTS_PER_HOUR, MAX_ROOM_GUESTS, PlayerId, Privacy, RelayRole,
    RelayTicket, RoomAccess, RoomId, ServerMessage, Status, is_private_address, sign,
};
use futures_util::{SinkExt, StreamExt};
use tokio::sync::{Notify, mpsc, watch};

use crate::db::{AddMemberError, Relation, RemoveMemberResult, SnapshotLists};
use crate::rate_limit::RateLimiter;
use crate::{App, PeerAddr, now, now_ms, random_hex};

/// A text frame larger than this closes the connection.
const MAX_MESSAGE: usize = 16 * 1024;
/// Per-connection WebSocket read/write buffer size (default tungstenite is 128 KiB).
const WS_BUFFER_SIZE: usize = 4 * 1024;
/// Upper bound on buffered outbound bytes before flushing.
const WS_MAX_WRITE_BUFFER: usize = 32 * 1024;
/// Maximum queued outbound frames per connection before backpressure drops frames.
const OUTBOUND_CAPACITY: usize = 256;
/// Maximum frames fed into the WebSocket write buffer before flushing once.
const WRITE_BATCH_MAX: usize = 64;
/// Messages a player may send per 10 seconds.
const MESSAGES_PER_10S: usize = 60;
/// Chat messages (DM + group) a player may send per 10 seconds.
pub const CHAT_MSGS_PER_10S: usize = 15;
/// Group chats a player may create per hour.
const GROUP_CREATES_PER_HOUR: usize = 10;
/// Invites a player may send per minute.
const INVITES_PER_MINUTE: usize = 10;
/// Maximum tracked UUIDs in the friend-request rate limiter before pruning.
const MAX_TRACKED_PLAYERS: usize = 100_000;
/// Concurrent WebSocket connections allowed per client IP.
pub const MAX_WS_PER_IP: usize = 32;
/// Hard ceiling on total concurrent WebSocket connections.
pub const MAX_WS_TOTAL: usize = 50_000;
/// Disconnect a connection after this many unparseable JSON frames.
const MAX_BAD_FRAMES: u32 = 10;
/// Disconnect a stalled consumer after this many consecutive dropped outbound frames.
const MAX_DROPPED_FRAMES: u32 = 16;
/// Maximum display name length for server/world names.
const MAX_DISPLAY_LEN: usize = 64;
/// Maximum server address length (RFC 1035 hostname + `:port`).
const MAX_ADDR_LEN: usize = 255;
/// How long a relay ticket is good for connecting.
const TICKET_TTL_SECS: u64 = 120;
const PING_EVERY: Duration = Duration::from_secs(30);
/// No frame (a pong counts) for this long closes the connection.
const IDLE_LIMIT: Duration = Duration::from_secs(90);

const ONLINE_SHARDS: usize = 64;
const IP_SHARDS: usize = 16;

struct UserState {
    privacy: Privacy,
    activity: Option<Activity>,
    /// Copy-on-Write friend UUID slice: zero heap allocations on fan-out.
    friends: Arc<[PlayerId]>,
    recent: VecDeque<u64>,
    invites_sent: VecDeque<u64>,
}

struct Online {
    conn: u64,
    tx: mpsc::Sender<Utf8Bytes>,
    username: String,
    state: Mutex<UserState>,
    dropped_frames: AtomicU32,
    kicked: AtomicBool,
    kick: Notify,
}

impl Online {
    fn lock_state(&self) -> std::sync::MutexGuard<'_, UserState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn kick_now(&self) {
        self.kicked.store(true, Ordering::Release);
        self.kick.notify_one();
    }

    fn try_send_frame(&self, frame: Utf8Bytes) {
        match self.tx.try_send(frame) {
            Ok(()) => {
                if self.dropped_frames.load(Ordering::Relaxed) != 0 {
                    self.dropped_frames.store(0, Ordering::Relaxed);
                }
            }
            Err(mpsc::error::TrySendError::Full(_)) => {
                if self.dropped_frames.fetch_add(1, Ordering::Relaxed) + 1 >= MAX_DROPPED_FRAMES {
                    self.kick_now();
                }
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {}
        }
    }
}

struct ShardedOnline {
    hasher: RandomState,
    shards: [RwLock<HashMap<PlayerId, Arc<Online>>>; ONLINE_SHARDS],
    count: AtomicUsize,
}

impl Default for ShardedOnline {
    fn default() -> Self {
        Self {
            hasher: RandomState::new(),
            shards: std::array::from_fn(|_| RwLock::new(HashMap::new())),
            count: AtomicUsize::new(0),
        }
    }
}

impl ShardedOnline {
    fn idx(&self, uuid: &str) -> usize {
        (self.hasher.hash_one(uuid) as usize) & (ONLINE_SHARDS - 1)
    }

    fn get(&self, uuid: &str) -> Option<Arc<Online>> {
        self.shards[self.idx(uuid)]
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(uuid)
            .cloned()
    }

    fn contains(&self, uuid: &str) -> bool {
        self.shards[self.idx(uuid)]
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .contains_key(uuid)
    }

    fn insert(&self, uuid: PlayerId, entry: Arc<Online>) -> Option<Arc<Online>> {
        let mut shard = self.shards[self.idx(&uuid)]
            .write()
            .unwrap_or_else(|e| e.into_inner());
        let old = shard.insert(uuid, entry);
        if old.is_none() {
            self.count.fetch_add(1, Ordering::Relaxed);
        }
        old
    }

    fn remove_if_conn(&self, uuid: &str, conn: u64) -> Option<Arc<Online>> {
        let mut shard = self.shards[self.idx(uuid)]
            .write()
            .unwrap_or_else(|e| e.into_inner());
        if shard.get(uuid).is_some_and(|o| o.conn == conn) {
            let old = shard.remove(uuid);
            if old.is_some() {
                self.count.fetch_sub(1, Ordering::Relaxed);
            }
            old
        } else {
            None
        }
    }

    fn clear(&self) {
        for shard in &self.shards {
            shard.write().unwrap_or_else(|e| e.into_inner()).clear();
        }
        self.count.store(0, Ordering::Relaxed);
    }

    fn len(&self) -> usize {
        self.count.load(Ordering::Relaxed)
    }
}

/// 16-shard per-IP active WebSocket counter with RAII release.
struct IpTracker {
    hasher: RandomState,
    shards: [Mutex<HashMap<IpAddr, usize>>; IP_SHARDS],
    total: AtomicUsize,
}

impl Default for IpTracker {
    fn default() -> Self {
        Self {
            hasher: RandomState::new(),
            shards: std::array::from_fn(|_| Mutex::new(HashMap::new())),
            total: AtomicUsize::new(0),
        }
    }
}

impl IpTracker {
    fn idx(&self, ip: IpAddr) -> usize {
        (self.hasher.hash_one(ip) as usize) & (IP_SHARDS - 1)
    }

    fn try_acquire(&self, ip: IpAddr, max_per_ip: usize, max_total: usize) -> bool {
        let prev = self.total.fetch_add(1, Ordering::Relaxed);
        if prev >= max_total {
            self.total.fetch_sub(1, Ordering::Relaxed);
            return false;
        }
        let mut shard = self.shards[self.idx(ip)]
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let count = shard.entry(ip).or_insert(0);
        if *count >= max_per_ip {
            if *count == 0 {
                shard.remove(&ip);
            }
            drop(shard);
            self.total.fetch_sub(1, Ordering::Relaxed);
            return false;
        }
        *count += 1;
        true
    }

    fn release(&self, ip: IpAddr) {
        let mut shard = self.shards[self.idx(ip)]
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(count) = shard.get_mut(&ip) {
            if *count <= 1 {
                shard.remove(&ip);
            } else {
                *count -= 1;
            }
        }
        self.total.fetch_sub(1, Ordering::Relaxed);
    }
}

struct IpLease {
    app: Arc<App>,
    ip: IpAddr,
}

impl Drop for IpLease {
    fn drop(&mut self) {
        self.app.hub.ip_tracker.release(self.ip);
    }
}

struct Room {
    host: PlayerId,
    access: RoomAccess,
    relay_addr: String,
    invited: HashSet<PlayerId>,
}

struct Invite {
    from: PlayerId,
    to: PlayerId,
    expires_at: u64,
}

pub struct Hub {
    online: ShardedOnline,
    ip_tracker: IpTracker,
    rooms: RwLock<HashMap<RoomId, Room>>,
    /// CoW group member rosters for zero-SQLite group chat authorization & fan-out.
    groups: RwLock<HashMap<GroupId, Arc<[PlayerId]>>>,
    invites: Mutex<HashMap<String, Invite>>,
    next_conn: AtomicU64,
    next_relay: AtomicU64,
    friend_requests: RateLimiter<PlayerId>,
    chat_limiter: RateLimiter<PlayerId>,
    group_create_limiter: RateLimiter<PlayerId>,
    shutdown_tx: watch::Sender<bool>,
}

impl Default for Hub {
    fn default() -> Self {
        let (shutdown_tx, _) = watch::channel(false);
        Self {
            online: ShardedOnline::default(),
            ip_tracker: IpTracker::default(),
            rooms: RwLock::default(),
            groups: RwLock::default(),
            invites: Mutex::default(),
            next_conn: AtomicU64::new(0),
            next_relay: AtomicU64::new(0),
            friend_requests: RateLimiter::new(MAX_REQUESTS_PER_HOUR, 3600, MAX_TRACKED_PLAYERS),
            chat_limiter: RateLimiter::new(CHAT_MSGS_PER_10S, 10, MAX_TRACKED_PLAYERS),
            group_create_limiter: RateLimiter::new(
                GROUP_CREATES_PER_HOUR,
                3600,
                MAX_TRACKED_PLAYERS,
            ),
            shutdown_tx,
        }
    }
}

/// Validates a canonical hyphenated lowercase UUID (`xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`).
fn valid_uuid(s: &str) -> bool {
    if s.len() != 36 {
        return false;
    }
    s.bytes().enumerate().all(|(i, b)| match i {
        8 | 13 | 18 | 23 => b == b'-',
        _ => matches!(b, b'0'..=b'9' | b'a'..=b'f'),
    })
}

/// Validates a 32-character lowercase hex room id.
fn valid_room_id(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Strips control characters and caps length for user-supplied display strings.
fn sanitize_text(s: &str, max_chars: usize) -> String {
    s.chars()
        .filter(|c| !c.is_control())
        .take(max_chars)
        .collect::<String>()
        .trim()
        .to_owned()
}

/// Sanitizes a DM or group chat message: forbids control characters and Minecraft's `§`,
/// trims whitespace, and enforces `1..=MAX_DM_CHARS`.
fn sanitize_chat_text(raw: &str) -> Result<String, &'static str> {
    if raw.len() > MAX_DM_CHARS * 4 + 64 {
        return Err("message too long");
    }
    let cleaned: String = raw
        .chars()
        .filter(|&c| !c.is_control() && c != '\u{00A7}')
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return Err("empty message");
    }
    if trimmed.chars().count() > MAX_DM_CHARS {
        return Err("message too long");
    }
    Ok(trimmed.to_owned())
}

/// Sanitizes a group chat name: forbids control characters and `§`, trims whitespace,
/// and enforces `1..=MAX_GROUP_NAME_CHARS`.
fn sanitize_group_name(raw: &str) -> Result<String, &'static str> {
    if raw.len() > MAX_GROUP_NAME_CHARS * 4 + 32 {
        return Err("group name too long");
    }
    let cleaned: String = raw
        .chars()
        .filter(|&c| !c.is_control() && c != '\u{00A7}')
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return Err("group name is empty");
    }
    if trimmed.chars().count() > MAX_GROUP_NAME_CHARS {
        return Err("group name too long");
    }
    Ok(trimmed.to_owned())
}

/// Validates and trims a server address (`host` or `host:port`), rejecting control/whitespace.
fn sanitize_addr(addr: &str) -> Option<String> {
    let trimmed = addr.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_ADDR_LEN
        || trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f)
        || is_private_address(trimmed)
    {
        return None;
    }
    Some(trimmed.to_owned())
}

/// What a friend may see of a player.
pub fn visible(privacy: Privacy, activity: &Option<Activity>) -> (Status, Option<Activity>) {
    match privacy {
        Privacy::None => (Status::Offline, None),
        Privacy::Limited => (Status::Online, None),
        Privacy::All => (Status::Online, activity.clone()),
    }
}

/// Strips private addresses, control chars, and oversized strings from activity.
fn sanitize(activity: Option<Activity>) -> Option<Activity> {
    match activity {
        Some(Activity::Multiplayer {
            server_name,
            server_addr,
            joinable,
        }) => {
            let server_name = sanitize_text(&server_name, MAX_DISPLAY_LEN);
            let server_addr = server_addr.and_then(|a| sanitize_addr(&a));
            let joinable = joinable && server_addr.is_some();
            Some(Activity::Multiplayer {
                server_name,
                server_addr,
                joinable,
            })
        }
        other => other,
    }
}

fn encode(msg: &ServerMessage) -> Option<Utf8Bytes> {
    let mut buf = Vec::with_capacity(256);
    serde_json::to_writer(&mut buf, msg).ok()?;
    String::from_utf8(buf).ok().map(Utf8Bytes::from)
}

fn error(code: ErrorCode, message: &str) -> ServerMessage {
    ServerMessage::Error {
        code,
        message: message.to_owned(),
    }
}

impl Hub {
    fn rooms_read(&self) -> std::sync::RwLockReadGuard<'_, HashMap<RoomId, Room>> {
        self.rooms.read().unwrap_or_else(|e| e.into_inner())
    }

    fn rooms_write(&self) -> std::sync::RwLockWriteGuard<'_, HashMap<RoomId, Room>> {
        self.rooms.write().unwrap_or_else(|e| e.into_inner())
    }

    fn groups_read(&self) -> std::sync::RwLockReadGuard<'_, HashMap<GroupId, Arc<[PlayerId]>>> {
        self.groups.read().unwrap_or_else(|e| e.into_inner())
    }

    fn groups_write(&self) -> std::sync::RwLockWriteGuard<'_, HashMap<GroupId, Arc<[PlayerId]>>> {
        self.groups.write().unwrap_or_else(|e| e.into_inner())
    }

    fn cache_group_members(&self, group_id: &str, members: &[eternal_friends_proto::Player]) {
        let uuids: Arc<[PlayerId]> = members
            .iter()
            .map(|p| p.uuid.clone())
            .collect::<Vec<_>>()
            .into();
        self.groups_write().insert(group_id.to_owned(), uuids);
    }

    fn evict_group(&self, group_id: &str) {
        self.groups_write().remove(group_id);
    }

    fn invites_lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, Invite>> {
        self.invites.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn get_online(&self, uuid: &str) -> Option<Arc<Online>> {
        self.online.get(uuid)
    }

    fn send(&self, to: &str, msg: ServerMessage) {
        if let Some(frame) = encode(&msg)
            && let Some(o) = self.online.get(to)
        {
            o.try_send_frame(frame);
        }
    }

    /// Sends a pre-encoded zero-copy frame to one online player (ready for future DM chat).
    pub fn send_frame(&self, to: &str, frame: Utf8Bytes) {
        if let Some(o) = self.online.get(to) {
            o.try_send_frame(frame);
        }
    }

    /// Fans out a pre-encoded zero-copy frame to many recipients (ready for future room/party chat).
    pub fn broadcast_frame(&self, recipients: &[PlayerId], frame: &Utf8Bytes) {
        for uuid in recipients {
            if let Some(o) = self.online.get(uuid) {
                o.try_send_frame(frame.clone());
            }
        }
    }

    /// Serializes `msg` once and fans out the same zero-copy `Utf8Bytes` to
    /// every online recipient across lock-striped shards.
    pub fn broadcast_to(&self, recipients: &[PlayerId], msg: &ServerMessage) {
        if recipients.is_empty() {
            return;
        }
        let Some(frame) = encode(msg) else { return };
        self.broadcast_frame(recipients, &frame);
    }

    pub fn is_online(&self, uuid: &str) -> bool {
        self.online.contains(uuid)
    }

    pub fn online_count(&self) -> usize {
        self.online.len()
    }

    /// Adds a friendship edge to CoW friend slices for whichever sides are online.
    fn cache_add_friend(&self, a: &str, b: &str) {
        for (owner, friend) in [(a, b), (b, a)] {
            if let Some(o) = self.online.get(owner) {
                let mut st = o.lock_state();
                if !st.friends.iter().any(|u| u == friend) {
                    let mut next = Vec::with_capacity(st.friends.len() + 1);
                    next.extend(st.friends.iter().cloned());
                    next.push(friend.to_owned());
                    st.friends = next.into();
                }
            }
        }
    }

    /// Removes a friendship edge from CoW friend slices for whichever sides are online.
    fn cache_remove_friend(&self, a: &str, b: &str) {
        for (owner, friend) in [(a, b), (b, a)] {
            if let Some(o) = self.online.get(owner) {
                let mut st = o.lock_state();
                if st.friends.iter().any(|u| u == friend) {
                    let next: Vec<PlayerId> = st
                        .friends
                        .iter()
                        .filter(|u| u.as_str() != friend)
                        .cloned()
                        .collect();
                    st.friends = next.into();
                }
            }
        }
    }

    /// Signals active WebSocket connections to close and clears in-memory state.
    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
        self.online.clear();
        self.rooms_write().clear();
        self.groups_write().clear();
    }
}

fn build_snapshot(hub: &Hub, lists: SnapshotLists) -> ServerMessage {
    let friends = lists
        .friends
        .into_iter()
        .map(|p| {
            let (status, activity) = match hub.online.get(&p.uuid) {
                Some(o) => {
                    let st = o.lock_state();
                    visible(st.privacy, &st.activity)
                }
                None => (Status::Offline, None),
            };
            Friend {
                uuid: p.uuid,
                username: p.username,
                status,
                activity,
            }
        })
        .collect();
    ServerMessage::Snapshot {
        friends,
        incoming: lists.incoming,
        outgoing: lists.outgoing,
        blocked: lists.blocked,
    }
}

fn send_snapshot(app: &App, uuid: &str) {
    let Some(target) = app.hub.get_online(uuid) else {
        return;
    };
    match app.db.snapshot_lists(uuid) {
        Ok(lists) => {
            let msg = build_snapshot(&app.hub, lists);
            if let Some(frame) = encode(&msg) {
                target.try_send_frame(frame);
            }
        }
        Err(e) => tracing::error!("snapshot: {e}"),
    }
}

/// Broadcasts `uuid`'s current visible presence to `friends` using a single
/// serialized frame and zero SQLite queries.
fn broadcast_presence_to(
    hub: &Hub,
    uuid: &str,
    friends: &[PlayerId],
    status: Status,
    activity: Option<Activity>,
) {
    if friends.is_empty() {
        return;
    }
    let msg = ServerMessage::PresenceUpdate {
        uuid: uuid.to_owned(),
        status,
        activity,
    };
    hub.broadcast_to(friends, &msg);
}

fn ticket(
    app: &App,
    room_id: &str,
    user: &str,
    role: RelayRole,
) -> eternal_friends_proto::SignedTicket {
    sign::sign(
        &app.config.signing_key,
        RelayTicket {
            room_id: room_id.to_owned(),
            user_uuid: user.to_owned(),
            role,
            expires_at: now() + TICKET_TTL_SECS,
        },
    )
}

pub async fn ws(
    State(app): State<Arc<App>>,
    ConnectInfo(peer): ConnectInfo<PeerAddr>,
    headers: HeaderMap,
    upgrade: WebSocketUpgrade,
) -> Response {
    let ip = crate::auth::client_ip(&app, &headers, peer);
    if !app.auth.check_ws_rate(ip, now()) {
        return (StatusCode::TOO_MANY_REQUESTS, "too many connections").into_response();
    }
    let Some(uuid) = crate::auth::session_player(&app, &headers) else {
        return (StatusCode::UNAUTHORIZED, "sign in first").into_response();
    };
    if !app
        .hub
        .ip_tracker
        .try_acquire(ip, MAX_WS_PER_IP, MAX_WS_TOTAL)
    {
        return (StatusCode::TOO_MANY_REQUESTS, "too many active connections").into_response();
    }
    let lease = IpLease {
        app: Arc::clone(&app),
        ip,
    };
    upgrade
        .read_buffer_size(WS_BUFFER_SIZE)
        .write_buffer_size(WS_BUFFER_SIZE)
        .max_write_buffer_size(WS_MAX_WRITE_BUFFER)
        .max_message_size(MAX_MESSAGE)
        .max_frame_size(MAX_MESSAGE)
        .on_upgrade(move |socket| connection(app, uuid, lease, socket))
}

async fn connection(app: Arc<App>, uuid: PlayerId, _lease: IpLease, mut socket: WebSocket) {
    let mut shutdown_rx = app.hub.shutdown_tx.subscribe();
    if *shutdown_rx.borrow() {
        return;
    }

    let connect = match app.db.connect_data(&uuid) {
        Ok(data) => data,
        Err(e) => {
            tracing::error!(%uuid, "loading connect data: {e}");
            return;
        }
    };
    let friend_uuids: Arc<[PlayerId]> = connect
        .lists
        .friends
        .iter()
        .map(|p| p.uuid.clone())
        .collect::<Vec<_>>()
        .into();
    let initial_privacy = connect.privacy;
    let initial_activity = Some(Activity::Menus);

    let (tx, mut rx) = mpsc::channel::<Utf8Bytes>(OUTBOUND_CAPACITY);
    let conn = app.hub.next_conn.fetch_add(1, Ordering::Relaxed);
    let entry = Arc::new(Online {
        conn,
        tx,
        username: connect.username,
        state: Mutex::new(UserState {
            privacy: initial_privacy,
            activity: initial_activity.clone(),
            friends: Arc::clone(&friend_uuids),
            recent: VecDeque::new(),
            invites_sent: VecDeque::new(),
        }),
        dropped_frames: AtomicU32::new(0),
        kicked: AtomicBool::new(false),
        kick: Notify::new(),
    });
    let old = app.hub.online.insert(uuid.clone(), Arc::clone(&entry));
    if let Some(old) = old {
        if let Some(frame) = encode(&error(ErrorCode::Unavailable, "signed in elsewhere")) {
            old.try_send_frame(frame);
        }
        old.kick_now();
    }
    tracing::info!(%uuid, conn, "connected");

    // Queue initial Snapshot directly from connect_data (no extra SQLite query).
    let snap = build_snapshot(&app.hub, connect.lists);
    if let Some(frame) = encode(&snap) {
        entry.try_send_frame(frame);
    }
    let (status, activity) = visible(initial_privacy, &initial_activity);
    broadcast_presence_to(&app.hub, &uuid, &friend_uuids, status, activity);

    // Single-task event loop: eliminates `socket.split()` BiLock, halves Tokio
    // tasks, checks idle timeout on the 30s ping tick (zero per-frame timer
    // churn!), and dispatches chat writes through the group-commit DB writer.
    let mut ping = tokio::time::interval(PING_EVERY);
    ping.tick().await;
    let mut last_rx = tokio::time::Instant::now();
    let mut bad_frames = 0u32;

    loop {
        tokio::select! {
            biased;
            _ = shutdown_rx.changed() => break,
            _ = entry.kick.notified() => break,
            msg = rx.recv() => {
                let Some(frame) = msg else { break };
                if socket.feed(Message::Text(frame)).await.is_err() {
                    break;
                }
                let mut batched = 1usize;
                while batched < WRITE_BATCH_MAX {
                    match rx.try_recv() {
                        Ok(next_frame) => {
                            if socket.feed(Message::Text(next_frame)).await.is_err() {
                                break;
                            }
                            batched += 1;
                        }
                        Err(_) => break,
                    }
                }
                if socket.flush().await.is_err() {
                    break;
                }
            }
            frame = socket.next() => {
                let Some(Ok(frame)) = frame else { break };
                last_rx = tokio::time::Instant::now();
                // 1ns lock-free check if a newer connection took over.
                if entry.kicked.load(Ordering::Acquire) {
                    break;
                }
                match frame {
                    Message::Text(text) => {
                        let msg = match serde_json::from_str::<ClientMessage>(&text) {
                            Ok(m) => m,
                            Err(_) => {
                                bad_frames += 1;
                                if let Some(frame) =
                                    encode(&error(ErrorCode::BadMessage, "not a message"))
                                {
                                    entry.try_send_frame(frame);
                                }
                                if bad_frames >= MAX_BAD_FRAMES {
                                    tracing::warn!(%uuid, "closing connection after repeated malformed frames");
                                    break;
                                }
                                continue;
                            }
                        };
                        if let Err(e) = handle_ws_message(&app, &uuid, &entry, msg).await {
                            tracing::error!(%uuid, "handling a message: {e}");
                            if let Some(frame) =
                                encode(&error(ErrorCode::Internal, "server error"))
                            {
                                entry.try_send_frame(frame);
                            }
                        }
                    }
                    Message::Close(_) => break,
                    _ => {}
                }
            }
            _ = ping.tick() => {
                if last_rx.elapsed() >= IDLE_LIMIT {
                    break;
                }
                if socket.send(Message::Ping(Vec::new().into())).await.is_err() {
                    break;
                }
            }
        }
    }

    let removed_friends = app.hub.online.remove_if_conn(&uuid, conn).map(|old| {
        app.hub.rooms_write().retain(|_, r| r.host != uuid);
        Arc::clone(&old.lock_state().friends)
    });
    drop(entry);
    if let Some(friends) = removed_friends {
        broadcast_presence_to(&app.hub, &uuid, &friends, Status::Offline, None);
    }
    let _ = tokio::time::timeout(Duration::from_millis(200), socket.close()).await;
    tracing::info!(%uuid, conn, "disconnected");
}

/// Async WebSocket message dispatcher: routes hot-path persisted chat messages
/// (`SendDirectMessage` and `SendGroupMessage`) through `Db`'s group-commit
/// writer so concurrent chat bursts commit in one WAL transaction without
/// blocking Tokio workers; all other commands delegate directly to
/// `handle_with_entry`.
async fn handle_ws_message(
    app: &App,
    me: &str,
    entry: &Online,
    msg: ClientMessage,
) -> rusqlite::Result<()> {
    match msg {
        ClientMessage::SendDirectMessage {
            to_uuid,
            text,
            nonce,
        } => {
            let t = now();
            if !check_ws_rate(entry, t) {
                return Ok(());
            }
            let reject = |code: ErrorCode, msg: &str| -> rusqlite::Result<()> {
                if let Some(frame) = encode(&ServerMessage::DirectMessageRejected {
                    nonce,
                    code,
                    message: msg.to_owned(),
                }) {
                    entry.try_send_frame(frame);
                }
                Ok(())
            };
            if !valid_uuid(&to_uuid) || to_uuid == me {
                return reject(ErrorCode::BadMessage, "invalid recipient");
            }
            if !app.hub.chat_limiter.check(me.to_owned(), t) {
                return reject(ErrorCode::RateLimited, "slow down");
            }
            let is_friend = entry.lock_state().friends.iter().any(|u| u == &to_uuid);
            if !is_friend {
                let code = match app.db.relation(me, &to_uuid)? {
                    Relation::Blocking => ErrorCode::Blocked,
                    _ => ErrorCode::NotFriends,
                };
                let msg = if code == ErrorCode::Blocked {
                    "unblock them first"
                } else {
                    "only friends can be messaged"
                };
                return reject(code, msg);
            }
            let text = match sanitize_chat_text(&text) {
                Ok(s) => s,
                Err(msg) => return reject(ErrorCode::BadMessage, msg),
            };
            let from_name = resolve_username(app, me, Some(entry))?;
            let dm = app
                .db
                .add_direct_message_async(me.to_owned(), to_uuid.clone(), text, now_ms())
                .await?;
            if let Some(frame) = encode(&ServerMessage::DirectMessageSent {
                message: dm.clone(),
                nonce,
            }) {
                entry.try_send_frame(frame);
            }
            app.hub.send(
                &to_uuid,
                ServerMessage::DirectMessageReceived {
                    message: dm,
                    from_name,
                },
            );
            Ok(())
        }
        ClientMessage::SendGroupMessage {
            group_id,
            text,
            nonce,
        } => {
            let t = now();
            if !check_ws_rate(entry, t) {
                return Ok(());
            }
            let reject = |code: ErrorCode, msg: &str| -> rusqlite::Result<()> {
                if let Some(frame) = encode(&ServerMessage::GroupMessageRejected {
                    group_id: group_id.clone(),
                    nonce,
                    code,
                    message: msg.to_owned(),
                }) {
                    entry.try_send_frame(frame);
                }
                Ok(())
            };
            if !valid_room_id(&group_id) {
                return reject(ErrorCode::BadMessage, "invalid group id");
            }
            if !app.hub.chat_limiter.check(me.to_owned(), t) {
                return reject(ErrorCode::RateLimited, "slow down");
            }
            let Some(members) = cached_group_members(app, &group_id)? else {
                return reject(ErrorCode::NotInGroup, "group not found");
            };
            if !members.iter().any(|u| u == me) {
                return reject(ErrorCode::NotInGroup, "you are not in that group");
            }
            let text = match sanitize_chat_text(&text) {
                Ok(s) => s,
                Err(msg) => return reject(ErrorCode::BadMessage, msg),
            };
            let from_name = resolve_username(app, me, Some(entry))?;
            let gm = app
                .db
                .add_group_message_async(group_id, me.to_owned(), from_name, text, now_ms())
                .await?;
            if let Some(frame) = encode(&ServerMessage::GroupMessageSent {
                message: gm.clone(),
                nonce,
            }) {
                entry.try_send_frame(frame);
            }
            if let Some(frame) = encode(&ServerMessage::GroupMessageReceived { message: gm }) {
                for u in members.iter() {
                    if u != me {
                        app.hub.send_frame(u, frame.clone());
                    }
                }
            }
            Ok(())
        }
        other => handle_with_entry(app, me, Some(entry), other),
    }
}

fn check_ws_rate(o: &Online, t: u64) -> bool {
    let mut st = o.lock_state();
    while st.recent.front().is_some_and(|&s| s + 10 <= t) {
        st.recent.pop_front();
    }
    if st.recent.len() >= MESSAGES_PER_10S {
        drop(st);
        if let Some(frame) = encode(&error(ErrorCode::RateLimited, "slow down")) {
            o.try_send_frame(frame);
        }
        return false;
    }
    st.recent.push_back(t);
    true
}

/// Handles one message from `me`; errors the player should see are sent here,
/// the `Err` is a database failure.
pub fn handle(app: &App, me: &str, msg: ClientMessage) -> rusqlite::Result<()> {
    let me_online = app.hub.get_online(me);
    handle_with_entry(app, me, me_online.as_deref(), msg)
}

fn handle_with_entry(
    app: &App,
    me: &str,
    me_online: Option<&Online>,
    msg: ClientMessage,
) -> rusqlite::Result<()> {
    let t = now();
    if let Some(o) = me_online {
        let mut st = o.lock_state();
        while st.recent.front().is_some_and(|&s| s + 10 <= t) {
            st.recent.pop_front();
        }
        if st.recent.len() >= MESSAGES_PER_10S {
            drop(st);
            if let Some(frame) = encode(&error(ErrorCode::RateLimited, "slow down")) {
                o.try_send_frame(frame);
            }
            return Ok(());
        }
        st.recent.push_back(t);
    }
    let reply = |m: ServerMessage| {
        if let Some(o) = me_online {
            if let Some(frame) = encode(&m) {
                o.try_send_frame(frame);
            }
        } else {
            app.hub.send(me, m);
        }
    };
    let fail = |code: ErrorCode, message: &str| -> rusqlite::Result<()> {
        reply(error(code, message));
        Ok(())
    };
    match msg {
        ClientMessage::SetPresence { privacy, activity } => {
            let activity = sanitize(activity);
            let update = me_online.and_then(|o| {
                let mut st = o.lock_state();
                let privacy_changed = st.privacy != privacy;
                let activity_changed = st.activity != activity;
                if !privacy_changed && !activity_changed {
                    return None;
                }
                st.privacy = privacy;
                st.activity = activity;
                let (vis_status, vis_activity) = visible(st.privacy, &st.activity);
                // Arc::clone is an O(1) refcount bump — zero heap allocations.
                Some((
                    privacy_changed,
                    Arc::clone(&st.friends),
                    vis_status,
                    vis_activity,
                ))
            });
            if let Some((privacy_changed, friends, vis_status, vis_activity)) = update {
                if privacy_changed {
                    app.db.set_privacy(me, privacy)?;
                }
                broadcast_presence_to(&app.hub, me, &friends, vis_status, vis_activity);
            }
        }
        ClientMessage::SendFriendRequest { username } => {
            let trimmed = username.trim();
            if trimmed.is_empty() || trimmed.len() > 16 {
                return fail(
                    ErrorCode::UnknownPlayer,
                    "no Eternal Client player has that name",
                );
            }
            let Some(other) = app.db.player_by_name(trimmed)? else {
                return fail(
                    ErrorCode::UnknownPlayer,
                    "no Eternal Client player has that name",
                );
            };
            if other.uuid == me {
                return fail(ErrorCode::BadMessage, "that's you");
            }
            match app.db.relation(me, &other.uuid)? {
                Relation::Friends => return fail(ErrorCode::AlreadyFriends, "already friends"),
                Relation::Blocking => return fail(ErrorCode::Blocked, "unblock them first"),
                // Being blocked looks like not existing.
                Relation::BlockedBy => {
                    return fail(
                        ErrorCode::UnknownPlayer,
                        "no Eternal Client player has that name",
                    );
                }
                Relation::Outgoing => {
                    send_snapshot(app, me);
                    return Ok(());
                }
                Relation::Incoming => return accept(app, me, &other.uuid),
                Relation::None => {}
            }
            if app.db.friend_count(me)? >= MAX_FRIENDS {
                return fail(ErrorCode::TooManyFriends, "friend list full");
            }
            if app.db.requests_sent_since(me, t.saturating_sub(3600))? >= MAX_REQUESTS_PER_HOUR
                || !app.hub.friend_requests.check(me.to_owned(), t)
            {
                return fail(ErrorCode::RateLimited, "too many requests this hour");
            }
            app.db.add_request(me, &other.uuid, t)?;
            send_snapshot(app, me);
            let sender_name = match me_online {
                Some(o) if !o.username.is_empty() => Some(o.username.clone()),
                _ => app.db.player(me)?.map(|p| p.username),
            };
            if let Some(username) = sender_name {
                app.hub.send(
                    &other.uuid,
                    ServerMessage::RequestReceived {
                        from_uuid: me.to_owned(),
                        username,
                    },
                );
            }
            send_snapshot(app, &other.uuid);
        }
        ClientMessage::AcceptRequest { uuid } => {
            if !valid_uuid(&uuid) {
                return fail(ErrorCode::BadMessage, "invalid uuid");
            }
            if app.db.relation(me, &uuid)? != Relation::Incoming {
                send_snapshot(app, me);
                return Ok(());
            }
            accept(app, me, &uuid)?;
        }
        ClientMessage::DeclineRequest { uuid } => {
            if !valid_uuid(&uuid) {
                return fail(ErrorCode::BadMessage, "invalid uuid");
            }
            app.db.remove_request(&uuid, me)?;
            send_snapshot(app, me);
            send_snapshot(app, &uuid);
        }
        ClientMessage::CancelRequest { uuid } => {
            if !valid_uuid(&uuid) {
                return fail(ErrorCode::BadMessage, "invalid uuid");
            }
            app.db.remove_request(me, &uuid)?;
            send_snapshot(app, me);
            send_snapshot(app, &uuid);
        }
        ClientMessage::RemoveFriend { uuid } => {
            if !valid_uuid(&uuid) {
                return fail(ErrorCode::BadMessage, "invalid uuid");
            }
            if app.db.remove_friendship(me, &uuid)? {
                app.hub.cache_remove_friend(me, &uuid);
                app.hub.send(
                    &uuid,
                    ServerMessage::FriendRemoved {
                        uuid: me.to_owned(),
                    },
                );
                send_snapshot(app, &uuid);
            }
            send_snapshot(app, me);
        }
        ClientMessage::Block { uuid } => {
            if !valid_uuid(&uuid) || uuid == me || app.db.player(&uuid)?.is_none() {
                return fail(ErrorCode::UnknownPlayer, "unknown player");
            }
            let was_friend = app.db.relation(me, &uuid)? == Relation::Friends;
            app.db.block(me, &uuid)?;
            app.hub.cache_remove_friend(me, &uuid);
            app.hub
                .invites_lock()
                .retain(|_, i| !(i.from == uuid && i.to == me));
            if was_friend {
                app.hub.send(
                    &uuid,
                    ServerMessage::FriendRemoved {
                        uuid: me.to_owned(),
                    },
                );
            }
            send_snapshot(app, &uuid);
            send_snapshot(app, me);
        }
        ClientMessage::Unblock { uuid } => {
            if !valid_uuid(&uuid) {
                return fail(ErrorCode::BadMessage, "invalid uuid");
            }
            app.db.unblock(me, &uuid)?;
            send_snapshot(app, me);
        }
        ClientMessage::SendInvite { to_uuid, target } => {
            if !valid_uuid(&to_uuid) {
                return fail(ErrorCode::BadMessage, "invalid uuid");
            }
            let is_friend = match me_online {
                Some(o) => o.lock_state().friends.iter().any(|u| u == &to_uuid),
                None => app.db.relation(me, &to_uuid)? == Relation::Friends,
            };
            if !is_friend {
                return fail(ErrorCode::NotFriends, "only friends can be invited");
            }
            let target = match target {
                InviteTarget::Server { addr, name } => {
                    if is_private_address(&addr) {
                        return fail(
                            ErrorCode::PrivateAddress,
                            "that address only works on your network",
                        );
                    }
                    let Some(addr) = sanitize_addr(&addr) else {
                        return fail(ErrorCode::BadMessage, "invalid server address");
                    };
                    InviteTarget::Server {
                        addr,
                        name: sanitize_text(&name, MAX_DISPLAY_LEN),
                    }
                }
                InviteTarget::RelayRoom {
                    room_id,
                    world_name,
                } => {
                    if !valid_room_id(&room_id) {
                        return fail(ErrorCode::Unavailable, "that world isn't shared");
                    }
                    let mut rooms = app.hub.rooms_write();
                    match rooms.get_mut(&room_id) {
                        Some(r) if r.host == me => {
                            r.invited.insert(to_uuid.clone());
                        }
                        _ => {
                            drop(rooms);
                            return fail(ErrorCode::Unavailable, "that world isn't shared");
                        }
                    }
                    InviteTarget::RelayRoom {
                        room_id,
                        world_name: sanitize_text(&world_name, MAX_DISPLAY_LEN),
                    }
                }
            };
            let Some(recipient) = app.hub.get_online(&to_uuid) else {
                return fail(ErrorCode::Unavailable, "they're offline");
            };
            let Some(o) = me_online else {
                return Ok(());
            };
            {
                let mut st = o.lock_state();
                while st.invites_sent.front().is_some_and(|&s| s + 60 <= t) {
                    st.invites_sent.pop_front();
                }
                if st.invites_sent.len() >= INVITES_PER_MINUTE {
                    drop(st);
                    return fail(ErrorCode::RateLimited, "too many invites");
                }
                st.invites_sent.push_back(t);
            }
            let from_name = if !o.username.is_empty() {
                o.username.clone()
            } else {
                match app.db.player(me)? {
                    Some(p) => p.username,
                    None => return Ok(()),
                }
            };
            let invite_id = random_hex(16);
            let expires_at = t + INVITE_TTL_SECS;
            {
                let mut invites = app.hub.invites_lock();
                if invites.len() > 1024 {
                    invites.retain(|_, i| i.expires_at > t);
                }
                invites.insert(
                    invite_id.clone(),
                    Invite {
                        from: me.to_owned(),
                        to: to_uuid,
                        expires_at,
                    },
                );
            }
            if let Some(frame) = encode(&ServerMessage::InviteReceived {
                invite_id,
                from_uuid: me.to_owned(),
                from_name,
                target,
                expires_at,
            }) {
                recipient.try_send_frame(frame);
            }
        }
        ClientMessage::CreateRelayRoom {
            world_name: _,
            max_players,
            access,
        } => {
            let relays = &app.config.relays;
            if relays.is_empty() {
                return fail(ErrorCode::Unavailable, "no relay is running");
            }
            let i = app.hub.next_relay.fetch_add(1, Ordering::Relaxed) as usize % relays.len();
            let relay_addr = relays[i].clone();
            let room_id = random_hex(16);
            {
                let mut rooms = app.hub.rooms_write();
                // One shared world per host.
                rooms.retain(|_, r| r.host != me);
                rooms.insert(
                    room_id.clone(),
                    Room {
                        host: me.to_owned(),
                        access,
                        relay_addr: relay_addr.clone(),
                        invited: HashSet::new(),
                    },
                );
            }
            let max_guests = max_players.clamp(1, MAX_ROOM_GUESTS);
            let ticket = ticket(app, &room_id, me, RelayRole::Host { max_guests });
            reply(ServerMessage::RelayRoomReady {
                room_id,
                relay_addr,
                ticket,
            });
        }
        ClientMessage::CloseRelayRoom { room_id } => {
            if !valid_room_id(&room_id) {
                return Ok(());
            }
            let mut rooms = app.hub.rooms_write();
            if rooms.get(&room_id).is_some_and(|r| r.host == me) {
                rooms.remove(&room_id);
            }
        }
        ClientMessage::RequestRelayJoin { room_id } => {
            if !valid_room_id(&room_id) {
                return fail(ErrorCode::Unavailable, "that world isn't shared any more");
            }
            let room = {
                let rooms = app.hub.rooms_read();
                rooms.get(&room_id).map(|r| {
                    (
                        r.host.clone(),
                        r.access,
                        r.relay_addr.clone(),
                        r.invited.contains(me),
                    )
                })
            };
            let Some((host, access, relay_addr, invited)) = room else {
                return fail(ErrorCode::Unavailable, "that world isn't shared any more");
            };
            if host == me {
                return fail(ErrorCode::BadMessage, "that's your world");
            }
            let allowed = match app.db.relation(me, &host)? {
                Relation::Blocking | Relation::BlockedBy => false,
                Relation::Friends => invited || access == RoomAccess::FriendsOnly,
                _ => invited,
            };
            if !allowed {
                return fail(ErrorCode::Unavailable, "that world isn't shared with you");
            }
            let ticket = ticket(app, &room_id, me, RelayRole::Guest);
            reply(ServerMessage::RelayJoinReady {
                room_id,
                relay_addr,
                ticket,
            });
        }
        ClientMessage::SendDirectMessage {
            to_uuid,
            text,
            nonce,
        } => {
            let reject = |code: ErrorCode, msg: &str| -> rusqlite::Result<()> {
                reply(ServerMessage::DirectMessageRejected {
                    nonce,
                    code,
                    message: msg.to_owned(),
                });
                Ok(())
            };
            if !valid_uuid(&to_uuid) || to_uuid == me {
                return reject(ErrorCode::BadMessage, "invalid recipient");
            }
            if !app.hub.chat_limiter.check(me.to_owned(), t) {
                return reject(ErrorCode::RateLimited, "slow down");
            }
            let is_friend = match me_online {
                Some(o) => o.lock_state().friends.iter().any(|u| u == &to_uuid),
                None => app.db.relation(me, &to_uuid)? == Relation::Friends,
            };
            if !is_friend {
                let code = match app.db.relation(me, &to_uuid)? {
                    Relation::Blocking => ErrorCode::Blocked,
                    _ => ErrorCode::NotFriends,
                };
                let msg = if code == ErrorCode::Blocked {
                    "unblock them first"
                } else {
                    "only friends can be messaged"
                };
                return reject(code, msg);
            }
            let text = match sanitize_chat_text(&text) {
                Ok(s) => s,
                Err(msg) => return reject(ErrorCode::BadMessage, msg),
            };
            let from_name = resolve_username(app, me, me_online)?;
            let dm = app.db.add_direct_message(me, &to_uuid, &text, now_ms())?;
            reply(ServerMessage::DirectMessageSent {
                message: dm.clone(),
                nonce,
            });
            app.hub.send(
                &to_uuid,
                ServerMessage::DirectMessageReceived {
                    message: dm,
                    from_name,
                },
            );
        }
        ClientMessage::RequestDirectHistory { with_uuid, before } => {
            if !valid_uuid(&with_uuid) || with_uuid == me {
                return fail(ErrorCode::BadMessage, "invalid uuid");
            }
            let is_friend = match me_online {
                Some(o) => o.lock_state().friends.iter().any(|u| u == &with_uuid),
                None => app.db.relation(me, &with_uuid)? == Relation::Friends,
            };
            if !is_friend {
                return fail(ErrorCode::NotFriends, "only friends' history is available");
            }
            let (messages, more) = app
                .db
                .direct_history(me, &with_uuid, before, DM_HISTORY_PAGE)?;
            reply(ServerMessage::DirectHistory {
                with_uuid,
                messages,
                more,
            });
        }
        ClientMessage::MarkDirectRead { with_uuid, up_to } => {
            if !valid_uuid(&with_uuid) || with_uuid == me {
                return fail(ErrorCode::BadMessage, "invalid uuid");
            }
            app.db.mark_direct_read(me, &with_uuid, up_to)?;
        }
        ClientMessage::RequestUnreadCounts => {
            let unread = app.db.direct_unread_counts(me)?;
            reply(ServerMessage::UnreadCounts { unread });
        }
        ClientMessage::CreateGroup { name, member_uuids } => {
            let name = match sanitize_group_name(&name) {
                Ok(n) => n,
                Err(msg) => return fail(ErrorCode::BadMessage, msg),
            };
            if !app.hub.group_create_limiter.check(me.to_owned(), t) {
                return fail(ErrorCode::RateLimited, "too many groups created this hour");
            }
            let mut seen = HashSet::with_capacity(member_uuids.len().min(MAX_GROUP_MEMBERS));
            let mut unique = Vec::with_capacity(member_uuids.len().min(MAX_GROUP_MEMBERS));
            for u in member_uuids {
                if u == me {
                    continue;
                }
                if !valid_uuid(&u) {
                    return fail(ErrorCode::BadMessage, "invalid member uuid");
                }
                if seen.insert(u.clone()) {
                    unique.push(u);
                }
            }
            if 1 + unique.len() > MAX_GROUP_MEMBERS {
                return fail(
                    ErrorCode::GroupFull,
                    "a group chat can have at most 10 members",
                );
            }
            // Every invited member must be a friend of the creator (excludes blocked users).
            let cached_friends = me_online.map(|o| Arc::clone(&o.lock_state().friends));
            for u in &unique {
                let is_friend = match &cached_friends {
                    Some(list) => list.iter().any(|f| f == u),
                    None => app.db.relation(me, u)? == Relation::Friends,
                };
                if !is_friend {
                    return fail(
                        ErrorCode::NotFriends,
                        "only friends can be added to a group",
                    );
                }
            }
            let group_id = random_hex(16);
            match app.db.create_group(&group_id, &name, me, &unique, now_ms())? {
                Ok(group) => {
                    app.hub.cache_group_members(&group.id, &group.members);
                    let recipients: Vec<PlayerId> =
                        group.members.iter().map(|p| p.uuid.clone()).collect();
                    app.hub
                        .broadcast_to(&recipients, &ServerMessage::GroupUpdated { group });
                }
                Err(AddMemberError::GroupFull) => {
                    return fail(
                        ErrorCode::GroupFull,
                        "a group chat can have at most 10 members",
                    );
                }
                Err(AddMemberError::TooManyGroups) => {
                    return fail(ErrorCode::TooManyGroups, "too many groups");
                }
                Err(_) => return fail(ErrorCode::Internal, "could not create group"),
            }
        }
        ClientMessage::AddGroupMember { group_id, uuid } => {
            if !valid_room_id(&group_id) || !valid_uuid(&uuid) {
                return fail(ErrorCode::BadMessage, "invalid group or player id");
            }
            let Some(members) = cached_group_members(app, &group_id)? else {
                return fail(ErrorCode::NotInGroup, "group not found");
            };
            if !members.iter().any(|u| u == me) {
                return fail(ErrorCode::NotInGroup, "you are not in that group");
            }
            let is_friend = match me_online {
                Some(o) => o.lock_state().friends.iter().any(|f| f == &uuid),
                None => app.db.relation(me, &uuid)? == Relation::Friends,
            };
            if !is_friend {
                return fail(
                    ErrorCode::NotFriends,
                    "only friends can be added to a group",
                );
            }
            match app.db.add_group_member(&group_id, &uuid, now_ms())? {
                Ok(group) => {
                    app.hub.cache_group_members(&group.id, &group.members);
                    let recipients: Vec<PlayerId> =
                        group.members.iter().map(|p| p.uuid.clone()).collect();
                    app.hub
                        .broadcast_to(&recipients, &ServerMessage::GroupUpdated { group });
                }
                Err(AddMemberError::GroupFull) => {
                    return fail(
                        ErrorCode::GroupFull,
                        "a group chat can have at most 10 members",
                    );
                }
                Err(AddMemberError::TooManyGroups) => {
                    return fail(ErrorCode::TooManyGroups, "they are in too many groups");
                }
                Err(AddMemberError::AlreadyMember) => {
                    if let Some(group) = app.db.group_info(&group_id)? {
                        reply(ServerMessage::GroupUpdated { group });
                    }
                }
                Err(AddMemberError::NotFound) => {
                    return fail(ErrorCode::NotInGroup, "group not found");
                }
            }
        }
        ClientMessage::LeaveGroup { group_id } => {
            if !valid_room_id(&group_id) {
                return fail(ErrorCode::BadMessage, "invalid group id");
            }
            match app.db.remove_group_member(&group_id, me)? {
                RemoveMemberResult::NotMember => {
                    return fail(ErrorCode::NotInGroup, "you are not in that group");
                }
                RemoveMemberResult::Dissolved => {
                    app.hub.evict_group(&group_id);
                    reply(ServerMessage::GroupRemoved { group_id });
                }
                RemoveMemberResult::Updated(group) => {
                    app.hub.cache_group_members(&group.id, &group.members);
                    reply(ServerMessage::GroupRemoved { group_id });
                    let recipients: Vec<PlayerId> =
                        group.members.iter().map(|p| p.uuid.clone()).collect();
                    app.hub
                        .broadcast_to(&recipients, &ServerMessage::GroupUpdated { group });
                }
            }
        }
        ClientMessage::KickGroupMember { group_id, uuid } => {
            if !valid_room_id(&group_id) || !valid_uuid(&uuid) || uuid == me {
                return fail(ErrorCode::BadMessage, "invalid group or player id");
            }
            let Some(info) = app.db.group_info(&group_id)? else {
                return fail(ErrorCode::NotInGroup, "group not found");
            };
            if info.owner_uuid != me {
                return fail(
                    ErrorCode::Unavailable,
                    "only the group owner can remove members",
                );
            }
            match app.db.remove_group_member(&group_id, &uuid)? {
                RemoveMemberResult::NotMember => {
                    return fail(ErrorCode::UnknownPlayer, "player is not in that group");
                }
                RemoveMemberResult::Dissolved => {
                    app.hub.evict_group(&group_id);
                    app.hub.send(
                        &uuid,
                        ServerMessage::GroupRemoved {
                            group_id: group_id.clone(),
                        },
                    );
                    reply(ServerMessage::GroupRemoved { group_id });
                }
                RemoveMemberResult::Updated(group) => {
                    app.hub.cache_group_members(&group.id, &group.members);
                    app.hub.send(&uuid, ServerMessage::GroupRemoved { group_id });
                    let recipients: Vec<PlayerId> =
                        group.members.iter().map(|p| p.uuid.clone()).collect();
                    app.hub
                        .broadcast_to(&recipients, &ServerMessage::GroupUpdated { group });
                }
            }
        }
        ClientMessage::RenameGroup { group_id, name } => {
            if !valid_room_id(&group_id) {
                return fail(ErrorCode::BadMessage, "invalid group id");
            }
            let name = match sanitize_group_name(&name) {
                Ok(n) => n,
                Err(msg) => return fail(ErrorCode::BadMessage, msg),
            };
            match app.db.rename_group(&group_id, me, &name)? {
                Some(group) => {
                    let recipients: Vec<PlayerId> =
                        group.members.iter().map(|p| p.uuid.clone()).collect();
                    app.hub
                        .broadcast_to(&recipients, &ServerMessage::GroupUpdated { group });
                }
                None => {
                    return fail(
                        ErrorCode::Unavailable,
                        "only the group owner can rename the group",
                    );
                }
            }
        }
        ClientMessage::RequestGroups => {
            let groups = app.db.player_groups(me)?;
            for g in &groups {
                app.hub.cache_group_members(&g.id, &g.members);
            }
            reply(ServerMessage::GroupList { groups });
        }
        ClientMessage::SendGroupMessage {
            group_id,
            text,
            nonce,
        } => {
            let reject = |code: ErrorCode, msg: &str| -> rusqlite::Result<()> {
                reply(ServerMessage::GroupMessageRejected {
                    group_id: group_id.clone(),
                    nonce,
                    code,
                    message: msg.to_owned(),
                });
                Ok(())
            };
            if !valid_room_id(&group_id) {
                return reject(ErrorCode::BadMessage, "invalid group id");
            }
            if !app.hub.chat_limiter.check(me.to_owned(), t) {
                return reject(ErrorCode::RateLimited, "slow down");
            }
            let Some(members) = cached_group_members(app, &group_id)? else {
                return reject(ErrorCode::NotInGroup, "group not found");
            };
            if !members.iter().any(|u| u == me) {
                return reject(ErrorCode::NotInGroup, "you are not in that group");
            }
            let text = match sanitize_chat_text(&text) {
                Ok(s) => s,
                Err(msg) => return reject(ErrorCode::BadMessage, msg),
            };
            let from_name = resolve_username(app, me, me_online)?;
            let gm = app
                .db
                .add_group_message(&group_id, me, &from_name, &text, now_ms())?;
            reply(ServerMessage::GroupMessageSent {
                message: gm.clone(),
                nonce,
            });
            // Single zero-copy JSON serialization fanned out to all other online members.
            if let Some(frame) = encode(&ServerMessage::GroupMessageReceived { message: gm }) {
                for u in members.iter() {
                    if u != me {
                        app.hub.send_frame(u, frame.clone());
                    }
                }
            }
        }
        ClientMessage::RequestGroupHistory { group_id, before } => {
            if !valid_room_id(&group_id) {
                return fail(ErrorCode::BadMessage, "invalid group id");
            }
            let Some(members) = cached_group_members(app, &group_id)? else {
                return fail(ErrorCode::NotInGroup, "group not found");
            };
            if !members.iter().any(|u| u == me) {
                return fail(ErrorCode::NotInGroup, "you are not in that group");
            }
            let (messages, more) = app
                .db
                .group_history(&group_id, before, GROUP_HISTORY_PAGE)?;
            reply(ServerMessage::GroupHistory {
                group_id,
                messages,
                more,
            });
        }
        ClientMessage::MarkGroupRead { group_id, up_to } => {
            if !valid_room_id(&group_id) {
                return fail(ErrorCode::BadMessage, "invalid group id");
            }
            let Some(members) = cached_group_members(app, &group_id)? else {
                return fail(ErrorCode::NotInGroup, "group not found");
            };
            if !members.iter().any(|u| u == me) {
                return fail(ErrorCode::NotInGroup, "you are not in that group");
            }
            app.db.mark_group_read(&group_id, me, up_to)?;
        }
        ClientMessage::RequestGroupUnreadCounts => {
            let unread = app.db.group_unread_counts(me)?;
            reply(ServerMessage::GroupUnreadCounts { unread });
        }
    }
    Ok(())
}

fn resolve_username(app: &App, me: &str, me_online: Option<&Online>) -> rusqlite::Result<String> {
    if let Some(o) = me_online
        && !o.username.is_empty()
    {
        return Ok(o.username.clone());
    }
    Ok(app
        .db
        .player(me)?
        .map(|p| p.username)
        .unwrap_or_default())
}

fn cached_group_members(app: &App, group_id: &str) -> rusqlite::Result<Option<Arc<[PlayerId]>>> {
    if let Some(m) = app.hub.groups_read().get(group_id).cloned() {
        return Ok(Some(m));
    }
    let Some(uuids) = app.db.group_member_uuids(group_id)? else {
        return Ok(None);
    };
    let arc: Arc<[PlayerId]> = uuids.into();
    app.hub
        .groups_write()
        .insert(group_id.to_owned(), Arc::clone(&arc));
    Ok(Some(arc))
}

fn accept(app: &App, me: &str, other: &str) -> rusqlite::Result<()> {
    if app.db.friend_count(me)? >= MAX_FRIENDS || app.db.friend_count(other)? >= MAX_FRIENDS {
        app.hub
            .send(me, error(ErrorCode::TooManyFriends, "friend list full"));
        return Ok(());
    }
    app.db.add_friendship(me, other, now())?;
    app.hub.cache_add_friend(me, other);
    send_snapshot(app, me);
    send_snapshot(app, other);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn privacy_hides_what_it_says() {
        let a = Some(Activity::Singleplayer);
        assert_eq!(visible(Privacy::None, &a), (Status::Offline, None));
        assert_eq!(visible(Privacy::Limited, &a), (Status::Online, None));
        assert_eq!(visible(Privacy::All, &a), (Status::Online, a.clone()));
    }

    #[test]
    fn private_server_addresses_are_dropped() {
        let a = sanitize(Some(Activity::Multiplayer {
            server_name: "Home".into(),
            server_addr: Some("192.168.1.4:25565".into()),
            joinable: true,
        }));
        assert_eq!(
            a,
            Some(Activity::Multiplayer {
                server_name: "Home".into(),
                server_addr: None,
                joinable: false
            })
        );
        let b = Some(Activity::Multiplayer {
            server_name: "Hub".into(),
            server_addr: Some("play.example.net".into()),
            joinable: true,
        });
        assert_eq!(sanitize(b.clone()), b);
    }

    #[test]
    fn sanitize_strips_control_chars_and_bounds_lengths() {
        let long = format!(" \x00Bad\r\nName{} ", "a".repeat(200));
        let cleaned = sanitize_text(&long, MAX_DISPLAY_LEN);
        assert!(cleaned.len() <= MAX_DISPLAY_LEN);
        assert!(!cleaned.chars().any(|c| c.is_control()));
        assert!(cleaned.starts_with("BadName"));
        assert!(sanitize_addr("bad host\r\n").is_none());
        assert!(sanitize_addr("play.eterneon.net:25565").is_some());
    }

    #[test]
    fn uuid_and_room_id_validation() {
        assert!(valid_uuid("11111111-1111-1111-1111-111111111111"));
        assert!(!valid_uuid("not-a-uuid"));
        assert!(!valid_uuid("11111111-1111-1111-1111-11111111111G"));
        assert!(valid_room_id("0123456789abcdef0123456789abcdef"));
        assert!(!valid_room_id("short"));
    }
}
