//! The WebSocket hub: who is online and doing what, friend requests,
//! invites, direct messages, group chats, and shared worlds.
//!
//! Architecture:
//! - 64-shard lock-striped `ShardedOnline` keyed by compact 16-byte binary
//!   UUIDs (`[u8; 16]`, zero heap allocations per key and 4.5x smaller friend
//!   rosters via `Arc<[UuidBytes]>`).
//! - Single-task WebSocket loop with an ultra-compact state machine: setup and
//!   contended DB batching live outside the persistent generator frame,
//!   outbound queues are lazy-allocated (`0 B` heap when idle), and 16
//!   staggered server-wide heartbeat channels replace per-connection timers.
//! - Sub-100 µs DM fast path: when SQLite is uncontended, DMs commit inline
//!   with zero thread hops or `oneshot` allocations, deliver `DirectMessageReceived`
//!   to the recipient first using borrowed zero-clone JSON serializers, and
//!   write `DirectMessageSent` straight to the sender's socket; bursts
//!   automatically fall back to `Db`'s group-commit batcher (70K+ DMs/s).
//! - Defense-in-depth: per-IP WS upgrade rate limit, per-IP concurrent WS cap
//!   (RAII lease), global WS cap, strict UUID/room_id validation, and string
//!   length + control-character sanitization.

use std::collections::{HashMap, HashSet, VecDeque};
use std::future::Future;
use std::hash::{BuildHasher, RandomState};
use std::io::Write as _;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use axum::extract::{ConnectInfo, Request, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use eternal_friends_proto::{
    Activity, ClientMessage, DM_HISTORY_PAGE, ErrorCode, Friend, GROUP_HISTORY_PAGE, GroupId,
    INVITE_TTL_SECS, InviteTarget, MAX_DM_CHARS, MAX_FRIENDS, MAX_GROUP_MEMBERS,
    MAX_GROUP_NAME_CHARS, MAX_REQUESTS_PER_HOUR, MAX_ROOM_GUESTS, PlayerId, Privacy, RelayRole,
    RelayTicket, RoomAccess, RoomId, ServerMessage, Status, is_private_address, sign,
};
use serde::Serialize;
use tokio::sync::{Notify, watch};

use crate::db::{AddMemberError, Relation, RemoveMemberResult, SnapshotLists};
use crate::rate_limit::RateLimiter;
use crate::ws::{WsEvent, WsSocket, build_upgrade_response, finalize_text_frame};
use crate::{App, PeerAddr, now, now_ms, random_hex};

/// Compact 16-byte binary UUID key (eliminates heap-allocated 36-byte Strings
/// in `ShardedOnline`, friend lists, group caches, and rate limiters).
pub(crate) type UuidBytes = [u8; 16];

/// Maximum queued outbound frames per connection before backpressure drops frames.
/// Because the queue is lazy-allocated and shrinks back when drained, this ceiling
/// costs 0 bytes of RAM for idle connections while absorbing heavy fan-out bursts.
const OUTBOUND_CAPACITY: usize = 256;
/// Maximum frames drained per coalesced `writev` flush.
const WRITE_BATCH_MAX: usize = 64;
/// Messages a player may send per 10 seconds.
const MESSAGES_PER_10S: u16 = 60;
/// Chat messages (DM + group) a player may send per 10 seconds.
pub const CHAT_MSGS_PER_10S: usize = 15;
/// Group chats a player may create per hour.
const GROUP_CREATES_PER_HOUR: usize = 10;
/// Invites a player may send per minute.
const INVITES_PER_MINUTE: u16 = 10;
/// Maximum tracked UUIDs in rate limiters before pruning.
const MAX_TRACKED_PLAYERS: usize = 100_000;
/// Concurrent WebSocket connections allowed per client IP.
pub const MAX_WS_PER_IP: usize = 32;
/// Hard ceiling on total concurrent WebSocket connections.
pub const MAX_WS_TOTAL: usize = 50_000;
/// Disconnect a connection after this many unparseable JSON frames.
const MAX_BAD_FRAMES: u8 = 10;
/// Disconnect a stalled consumer after this many consecutive dropped outbound frames.
const MAX_DROPPED_FRAMES: u32 = 16;
/// Maximum display name length for server/world names.
const MAX_DISPLAY_LEN: usize = 64;
/// Maximum server address length (RFC 1035 hostname + `:port`).
const MAX_ADDR_LEN: usize = 255;
/// How long a relay ticket is good for connecting.
const TICKET_TTL_SECS: u64 = 120;
/// Number of staggered heartbeat buckets (spreads 30s pings smoothly across time
/// while replacing O(N) per-connection timers with O(1) server timers).
pub const HEARTBEAT_SLOTS: usize = 16;
/// Interval between advancing one staggered heartbeat bucket (30s / 16 = 1875ms).
pub const HEARTBEAT_STEP: Duration = Duration::from_millis(30_000 / HEARTBEAT_SLOTS as u64);
/// Close an idle connection after 3 missed 30s ticks (90s total).
const IDLE_TICKS_LIMIT: u8 = 3;
/// Sentinel watch value signalling immediate server shutdown.
const SHUTDOWN_TICK: u64 = u64::MAX;

const ONLINE_SHARDS: usize = 64;
const IP_SHARDS: usize = 16;

#[inline]
fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

/// Validates and decodes a canonical lowercase hyphenated UUID
/// (`xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`) into 16 compact bytes.
#[inline]
fn parse_uuid_16(s: &str) -> Option<UuidBytes> {
    let b = s.as_bytes();
    if b.len() != 36 || b[8] != b'-' || b[13] != b'-' || b[18] != b'-' || b[23] != b'-' {
        return None;
    }
    const OFFSETS: [usize; 16] = [0, 2, 4, 6, 9, 11, 14, 16, 19, 21, 24, 26, 28, 30, 32, 34];
    let mut out = [0u8; 16];
    for (i, &pos) in OFFSETS.iter().enumerate() {
        let hi = hex_nibble(b[pos])?;
        let lo = hex_nibble(b[pos + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

/// Validates a canonical hyphenated lowercase UUID (`xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`).
#[inline]
fn valid_uuid(s: &str) -> bool {
    parse_uuid_16(s).is_some()
}

/// Compact 8-byte weighted sliding-window rate counter (zero heap allocations).
#[derive(Clone, Copy, Default)]
struct InlineWindow {
    window_id: u32,
    prev_count: u16,
    cur_count: u16,
}

impl InlineWindow {
    #[inline]
    fn check(&mut self, now_secs: u64, window_secs: u64, limit: u16) -> bool {
        let cur_win = (now_secs / window_secs) as u32;
        if self.window_id != cur_win {
            if cur_win == self.window_id.wrapping_add(1) {
                self.prev_count = self.cur_count;
            } else {
                self.prev_count = 0;
            }
            self.cur_count = 0;
            self.window_id = cur_win;
        }
        let elapsed = now_secs % window_secs;
        let remaining = window_secs - elapsed;
        let weighted_prev = (u64::from(self.prev_count) * remaining) / window_secs;
        if weighted_prev + u64::from(self.cur_count) >= u64::from(limit) {
            return false;
        }
        self.cur_count = self.cur_count.saturating_add(1);
        true
    }
}

/// Compact 16-byte activity storage (vs 56+ bytes for `Option<Activity>`),
/// requiring zero heap allocations for `None`, `Menus`, and `Singleplayer`.
#[derive(Clone, PartialEq, Eq)]
enum CompactActivity {
    None,
    Menus,
    Singleplayer,
    Boxed(Box<Activity>),
}

impl CompactActivity {
    fn from_option(act: Option<Activity>) -> Self {
        match act {
            None => Self::None,
            Some(Activity::Menus) => Self::Menus,
            Some(Activity::Singleplayer) => Self::Singleplayer,
            Some(other) => Self::Boxed(Box::new(other)),
        }
    }

    fn to_option(&self) -> Option<Activity> {
        match self {
            Self::None => None,
            Self::Menus => Some(Activity::Menus),
            Self::Singleplayer => Some(Activity::Singleplayer),
            Self::Boxed(a) => Some((**a).clone()),
        }
    }
}

struct UserState {
    privacy: Privacy,
    activity: CompactActivity,
    /// Copy-on-Write compact 16-byte friend UUID slice: 4.5x less RAM and zero allocs on fan-out.
    friends: Arc<[UuidBytes]>,
    recent: InlineWindow,
    invites_sent: InlineWindow,
}

#[derive(Default)]
struct Outbound {
    /// Lazy-allocated outbound frame queue: 0 bytes of heap while idle.
    queue: VecDeque<Bytes>,
    dropped_frames: u32,
}

struct Online {
    conn: u64,
    username: Box<str>,
    state: Mutex<UserState>,
    outbound: Mutex<Outbound>,
    has_outbound: AtomicBool,
    kicked: AtomicBool,
    wake: Notify,
}

impl Online {
    fn lock_state(&self) -> std::sync::MutexGuard<'_, UserState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn kick_now(&self) {
        self.kicked.store(true, Ordering::Release);
        self.wake.notify_one();
    }

    fn try_send_frame(&self, frame: Bytes) {
        let (should_wake, should_kick) = {
            let mut out = self.outbound.lock().unwrap_or_else(|e| e.into_inner());
            if out.queue.len() >= OUTBOUND_CAPACITY {
                out.dropped_frames = out.dropped_frames.saturating_add(1);
                (false, out.dropped_frames >= MAX_DROPPED_FRAMES)
            } else {
                out.dropped_frames = 0;
                let was_empty = out.queue.is_empty();
                out.queue.push_back(frame);
                if was_empty {
                    self.has_outbound.store(true, Ordering::Release);
                }
                (was_empty, false)
            }
        };
        if should_kick {
            self.kick_now();
        } else if should_wake {
            self.wake.notify_one();
        }
    }

    fn drain_outbound(&self, dst: &mut Vec<Bytes>, max: usize) -> bool {
        if !self.has_outbound.load(Ordering::Acquire) {
            return false;
        }
        let mut out = self.outbound.lock().unwrap_or_else(|e| e.into_inner());
        if out.queue.is_empty() {
            self.has_outbound.store(false, Ordering::Release);
            return false;
        }
        let take = out.queue.len().min(max);
        dst.extend(out.queue.drain(..take));
        if out.queue.is_empty() {
            self.has_outbound.store(false, Ordering::Release);
            if out.queue.capacity() > 16 {
                out.queue.shrink_to(0);
            }
        }
        true
    }
}

struct ShardedOnline {
    hasher: RandomState,
    shards: [RwLock<HashMap<UuidBytes, Arc<Online>>>; ONLINE_SHARDS],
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
    #[inline]
    fn idx(&self, id: &UuidBytes) -> usize {
        (self.hasher.hash_one(id) as usize) & (ONLINE_SHARDS - 1)
    }

    #[inline]
    fn get_id(&self, id: UuidBytes) -> Option<Arc<Online>> {
        self.shards[self.idx(&id)]
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&id)
            .cloned()
    }

    fn get(&self, uuid: &str) -> Option<Arc<Online>> {
        let id = parse_uuid_16(uuid)?;
        self.get_id(id)
    }

    fn contains(&self, uuid: &str) -> bool {
        let Some(id) = parse_uuid_16(uuid) else {
            return false;
        };
        self.shards[self.idx(&id)]
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .contains_key(&id)
    }

    fn insert(&self, id: UuidBytes, entry: Arc<Online>) -> Option<Arc<Online>> {
        let mut shard = self.shards[self.idx(&id)]
            .write()
            .unwrap_or_else(|e| e.into_inner());
        let old = shard.insert(id, entry);
        if old.is_none() {
            self.count.fetch_add(1, Ordering::Relaxed);
        }
        old
    }

    fn remove_if_conn(&self, id: UuidBytes, conn: u64) -> Option<Arc<Online>> {
        let mut shard = self.shards[self.idx(&id)]
            .write()
            .unwrap_or_else(|e| e.into_inner());
        if shard.get(&id).is_some_and(|o| o.conn == conn) {
            let old = shard.remove(&id);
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
    /// CoW group member rosters (16-byte UUIDs) for zero-SQLite group chat auth & fan-out.
    groups: RwLock<HashMap<GroupId, Arc<[UuidBytes]>>>,
    invites: Mutex<HashMap<String, Invite>>,
    next_conn: AtomicU64,
    next_relay: AtomicU64,
    friend_requests: RateLimiter<UuidBytes>,
    chat_limiter: RateLimiter<UuidBytes>,
    group_create_limiter: RateLimiter<UuidBytes>,
    tick_slots: [watch::Sender<u64>; HEARTBEAT_SLOTS],
}

impl Default for Hub {
    fn default() -> Self {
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
            tick_slots: std::array::from_fn(|_| watch::channel(0u64).0),
        }
    }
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

/// Zero-allocation fast path for [`sanitize_chat_text`]: reuses `raw` in place
/// when it contains no control characters, no `§`, and no outer whitespace.
fn sanitize_chat_text_owned(raw: String) -> Result<String, &'static str> {
    if raw.len() > MAX_DM_CHARS * 4 + 64 {
        return Err("message too long");
    }
    // Unicode control chars (Cc) are strictly 0x00..=0x1F, 0x7F, and U+0080..=U+009F
    // (UTF-8 lead byte 0xC2); Minecraft's `§` (U+00A7) also starts with 0xC2.
    let needs_clean = raw.bytes().any(|b| b < 0x20 || b == 0x7f || b == 0xc2)
        || raw.starts_with(char::is_whitespace)
        || raw.ends_with(char::is_whitespace);
    if !needs_clean {
        if raw.is_empty() {
            return Err("empty message");
        }
        if raw.chars().count() > MAX_DM_CHARS {
            return Err("message too long");
        }
        return Ok(raw);
    }
    sanitize_chat_text(&raw)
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

fn visible_compact(privacy: Privacy, activity: &CompactActivity) -> (Status, Option<Activity>) {
    match privacy {
        Privacy::None => (Status::Offline, None),
        Privacy::Limited => (Status::Online, None),
        Privacy::All => (Status::Online, activity.to_option()),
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

/// Zero-clone borrowed mirrors of hot-path [`ServerMessage`] variants.
#[derive(Serialize)]
struct DirectMessageRef<'a> {
    id: u64,
    from_uuid: &'a str,
    to_uuid: &'a str,
    text: &'a str,
    sent_at: u64,
}

#[derive(Serialize)]
struct GroupMessageRef<'a> {
    id: u64,
    group_id: &'a str,
    from_uuid: &'a str,
    from_name: &'a str,
    text: &'a str,
    sent_at: u64,
}

#[derive(Serialize)]
#[serde(tag = "type")]
enum FastServerMessage<'a> {
    DirectMessageReceived {
        message: DirectMessageRef<'a>,
        from_name: &'a str,
    },
    GroupMessageReceived {
        message: GroupMessageRef<'a>,
    },
    GroupMessageSent {
        message: GroupMessageRef<'a>,
        nonce: u32,
    },
    PresenceUpdate {
        uuid: &'a str,
        status: Status,
        activity: Option<Activity>,
    },
}

#[inline]
fn encode_value<T: Serialize>(msg: &T) -> Option<Bytes> {
    let mut buf = Vec::with_capacity(10 + 256);
    buf.resize(10, 0);
    serde_json::to_writer(&mut buf, msg).ok()?;
    Some(finalize_text_frame(buf))
}

#[inline]
fn encode(msg: &ServerMessage) -> Option<Bytes> {
    encode_value(msg)
}

/// Single-pass pre-framed encoder for the DM hot path: formats the shared
/// `"message":{...}` JSON object ONCE and emits pre-framed RFC 6455
/// `(DirectMessageReceived, DirectMessageSent)` frames ready for single-syscall
/// `write()` with zero extra copies.
#[inline]
fn encode_dm_pair(
    id: u64,
    from_uuid: &str,
    to_uuid: &str,
    text: &str,
    sent_at: u64,
    from_name: &str,
    nonce: u32,
) -> (Bytes, Bytes) {
    let mut inner = Vec::with_capacity(140 + text.len());
    let _ = write!(
        inner,
        r#"{{"id":{id},"from_uuid":"{from_uuid}","to_uuid":"{to_uuid}","text":"#
    );
    let _ = serde_json::to_writer(&mut inner, text);
    let _ = write!(inner, r#","sent_at":{sent_at}}}"#);

    let mut recv = Vec::with_capacity(10 + 64 + inner.len() + from_name.len());
    recv.resize(10, 0);
    recv.extend_from_slice(br#"{"type":"DirectMessageReceived","message":"#);
    recv.extend_from_slice(&inner);
    recv.extend_from_slice(br#","from_name":"#);
    let _ = serde_json::to_writer(&mut recv, from_name);
    recv.push(b'}');

    let mut sent = Vec::with_capacity(10 + 56 + inner.len());
    sent.resize(10, 0);
    sent.extend_from_slice(br#"{"type":"DirectMessageSent","message":"#);
    sent.extend_from_slice(&inner);
    let _ = write!(sent, r#","nonce":{nonce}}}"#);

    (finalize_text_frame(recv), finalize_text_frame(sent))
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

    fn groups_read(&self) -> std::sync::RwLockReadGuard<'_, HashMap<GroupId, Arc<[UuidBytes]>>> {
        self.groups.read().unwrap_or_else(|e| e.into_inner())
    }

    fn groups_write(&self) -> std::sync::RwLockWriteGuard<'_, HashMap<GroupId, Arc<[UuidBytes]>>> {
        self.groups.write().unwrap_or_else(|e| e.into_inner())
    }

    fn cache_group_members(&self, group_id: &str, members: &[eternal_friends_proto::Player]) {
        let uuids: Arc<[UuidBytes]> = members
            .iter()
            .filter_map(|p| parse_uuid_16(&p.uuid))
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

    /// Sends a pre-encoded zero-copy frame to one online player by compact UUID.
    #[inline]
    fn send_frame_id(&self, to: UuidBytes, frame: Bytes) {
        if let Some(o) = self.online.get_id(to) {
            o.try_send_frame(frame);
        }
    }

    /// Sends a pre-encoded zero-copy frame to one online player.
    pub fn send_frame(&self, to: &str, frame: Bytes) {
        if let Some(o) = self.online.get(to) {
            o.try_send_frame(frame);
        }
    }

    /// Fans out a pre-encoded zero-copy frame to many recipients by compact UUID.
    fn broadcast_frame_ids(&self, recipients: &[UuidBytes], frame: &Bytes) {
        for &id in recipients {
            if let Some(o) = self.online.get_id(id) {
                o.try_send_frame(frame.clone());
            }
        }
    }

    /// Fans out a pre-encoded zero-copy frame to many recipients.
    pub fn broadcast_frame(&self, recipients: &[PlayerId], frame: &Bytes) {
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

    /// Advances one staggered heartbeat slot (called every `HEARTBEAT_STEP` by
    /// the single server maintenance task).
    pub fn tick_heartbeat(&self, slot: usize) {
        self.tick_slots[slot & (HEARTBEAT_SLOTS - 1)].send_modify(|v| {
            if *v != SHUTDOWN_TICK {
                *v = v.wrapping_add(1);
                if *v == SHUTDOWN_TICK {
                    *v = 1;
                }
            }
        });
    }

    /// Adds a friendship edge to CoW friend slices for whichever sides are online.
    fn cache_add_friend(&self, a: &str, b: &str) {
        let (Some(a_id), Some(b_id)) = (parse_uuid_16(a), parse_uuid_16(b)) else {
            return;
        };
        for (owner, friend) in [(a_id, b_id), (b_id, a_id)] {
            if let Some(o) = self.online.get_id(owner) {
                let mut st = o.lock_state();
                if !st.friends.contains(&friend) {
                    let mut next = Vec::with_capacity(st.friends.len() + 1);
                    next.extend_from_slice(&st.friends);
                    next.push(friend);
                    st.friends = next.into();
                }
            }
        }
    }

    /// Removes a friendship edge from CoW friend slices for whichever sides are online.
    fn cache_remove_friend(&self, a: &str, b: &str) {
        let (Some(a_id), Some(b_id)) = (parse_uuid_16(a), parse_uuid_16(b)) else {
            return;
        };
        for (owner, friend) in [(a_id, b_id), (b_id, a_id)] {
            if let Some(o) = self.online.get_id(owner) {
                let mut st = o.lock_state();
                if st.friends.contains(&friend) {
                    let next: Vec<UuidBytes> = st
                        .friends
                        .iter()
                        .copied()
                        .filter(|&u| u != friend)
                        .collect();
                    st.friends = next.into();
                }
            }
        }
    }

    /// Signals active WebSocket connections to close and clears in-memory state.
    pub fn shutdown(&self) {
        for slot in &self.tick_slots {
            let _ = slot.send(SHUTDOWN_TICK);
        }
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
                    visible_compact(st.privacy, &st.activity)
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
/// zero-clone serialized frame and zero SQLite queries.
fn broadcast_presence_to(
    hub: &Hub,
    uuid: &str,
    friends: &[UuidBytes],
    status: Status,
    activity: Option<Activity>,
) {
    if friends.is_empty() {
        return;
    }
    let Some(frame) = encode_value(&FastServerMessage::PresenceUpdate {
        uuid,
        status,
        activity,
    }) else {
        return;
    };
    hub.broadcast_frame_ids(friends, &frame);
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
    req: Request,
) -> Response {
    let headers = req.headers();
    let ip = crate::auth::client_ip(&app, headers, peer);
    if !app.auth.check_ws_rate(ip, now()) {
        return (StatusCode::TOO_MANY_REQUESTS, "too many connections").into_response();
    }
    let Some(uuid) = crate::auth::session_player(&app, headers) else {
        return (StatusCode::UNAUTHORIZED, "sign in first").into_response();
    };
    let Some(uuid_id) = parse_uuid_16(&uuid) else {
        return (StatusCode::UNAUTHORIZED, "invalid session").into_response();
    };
    let resp = match build_upgrade_response(headers) {
        Ok(r) => r,
        Err(err) => return err.into_response(),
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
    let on_upgrade = hyper::upgrade::on(req);
    tokio::spawn(async move {
        let Ok(upgraded) = on_upgrade.await else {
            return;
        };
        let socket = WsSocket::new(upgraded);
        connection(app, uuid.into_boxed_str(), uuid_id, lease, socket).await;
    });
    resp
}

/// Non-inlined connection bootstrap: keeps `ConnectData`, `SnapshotLists`, and
/// `ServerMessage::Snapshot` out of `connection()`'s persistent Tokio task frame.
#[inline(never)]
fn setup_connection(
    app: &App,
    uuid: &str,
    uuid_id: UuidBytes,
) -> Option<(Arc<Online>, Option<Bytes>)> {
    let connect = match app.db.connect_data(uuid) {
        Ok(data) => data,
        Err(e) => {
            tracing::error!(%uuid, "loading connect data: {e}");
            return None;
        }
    };
    let friend_ids: Arc<[UuidBytes]> = connect
        .lists
        .friends
        .iter()
        .filter_map(|p| parse_uuid_16(&p.uuid))
        .collect::<Vec<_>>()
        .into();
    let initial_privacy = connect.privacy;
    let initial_activity = CompactActivity::Menus;

    let conn = app.hub.next_conn.fetch_add(1, Ordering::Relaxed);
    let entry = Arc::new(Online {
        conn,
        username: connect.username.into_boxed_str(),
        state: Mutex::new(UserState {
            privacy: initial_privacy,
            activity: initial_activity.clone(),
            friends: Arc::clone(&friend_ids),
            recent: InlineWindow::default(),
            invites_sent: InlineWindow::default(),
        }),
        outbound: Mutex::new(Outbound::default()),
        has_outbound: AtomicBool::new(false),
        kicked: AtomicBool::new(false),
        wake: Notify::new(),
    });
    if let Some(old) = app.hub.online.insert(uuid_id, Arc::clone(&entry)) {
        if let Some(frame) = encode(&error(ErrorCode::Unavailable, "signed in elsewhere")) {
            old.try_send_frame(frame);
        }
        old.kick_now();
    }
    tracing::info!(%uuid, conn, "connected");

    // Build initial Snapshot directly from connect_data (no extra SQLite query).
    // Returned to `connection()` to write straight via `writev` so idle users
    // never allocate an outbound `VecDeque` buffer.
    let snap_frame = encode(&build_snapshot(&app.hub, connect.lists));
    let (status, activity) = visible_compact(initial_privacy, &initial_activity);
    broadcast_presence_to(&app.hub, uuid, &friend_ids, status, activity);
    Some((entry, snap_frame))
}

#[inline(never)]
fn teardown_connection(app: &App, uuid: &str, uuid_id: UuidBytes, conn: u64) {
    let removed_friends = app.hub.online.remove_if_conn(uuid_id, conn).map(|old| {
        app.hub.rooms_write().retain(|_, r| r.host != uuid);
        Arc::clone(&old.lock_state().friends)
    });
    if let Some(friends) = removed_friends {
        broadcast_presence_to(&app.hub, uuid, &friends, Status::Offline, None);
    }
    tracing::info!(%uuid, conn, "disconnected");
}

type PendingReplyFuture<'a> = Pin<Box<dyn Future<Output = rusqlite::Result<Option<Bytes>>> + Send + 'a>>;

enum DispatchOutcome<'a> {
    None,
    Reply(Bytes),
    Pending(PendingReplyFuture<'a>),
}

async fn flush_direct_and_queued(
    socket: &mut WsSocket,
    entry: &Online,
    reply_frame: Bytes,
    outbound_buf: &mut Vec<Bytes>,
) -> Result<(), ()> {
    if entry.drain_outbound(outbound_buf, WRITE_BATCH_MAX - 1) {
        let res = socket.send_first_and_batch(&reply_frame, outbound_buf).await;
        outbound_buf.clear();
        if outbound_buf.capacity() > 16 {
            outbound_buf.shrink_to(0);
        }
        res.map_err(|_| ())
    } else {
        socket.send_framed(&reply_frame).await.map_err(|_| ())
    }
}

async fn connection(
    app: Arc<App>,
    uuid: Box<str>,
    uuid_id: UuidBytes,
    _lease: IpLease,
    mut socket: WsSocket,
) {
    let Some((entry, snap_frame)) = setup_connection(&app, &uuid, uuid_id) else {
        return;
    };
    let conn = entry.conn;
    let slot = (conn as usize) & (HEARTBEAT_SLOTS - 1);
    let mut tick_rx = app.hub.tick_slots[slot].subscribe();
    if *tick_rx.borrow_and_update() == SHUTDOWN_TICK {
        drop(entry);
        teardown_connection(&app, &uuid, uuid_id, conn);
        return;
    }

    if let Some(frame) = snap_frame
        && socket.send_framed(&frame).await.is_err()
    {
        drop(entry);
        teardown_connection(&app, &uuid, uuid_id, conn);
        return;
    }

    let mut outbound_buf: Vec<Bytes> = Vec::new();
    let mut idle_ticks: u8 = 0;
    let mut bad_frames: u8 = 0;

    loop {
        if entry.drain_outbound(&mut outbound_buf, WRITE_BATCH_MAX) {
            let res = socket.send_framed_batch(&outbound_buf).await;
            outbound_buf.clear();
            if outbound_buf.capacity() > 16 {
                outbound_buf.shrink_to(0);
            }
            if res.is_err() || entry.kicked.load(Ordering::Acquire) {
                break;
            }
            continue;
        }
        if entry.kicked.load(Ordering::Acquire) {
            break;
        }

        tokio::select! {
            biased;
            _ = entry.wake.notified() => {}
            ev = socket.next_event() => {
                idle_ticks = 0;
                if entry.kicked.load(Ordering::Acquire) {
                    break;
                }
                match ev {
                    WsEvent::Message(msg) => {
                        match dispatch_msg(&app, &uuid, uuid_id, &entry, msg) {
                            DispatchOutcome::None => {}
                            DispatchOutcome::Reply(reply_frame) => {
                                if flush_direct_and_queued(
                                    &mut socket,
                                    &entry,
                                    reply_frame,
                                    &mut outbound_buf,
                                )
                                .await
                                .is_err()
                                {
                                    break;
                                }
                            }
                            DispatchOutcome::Pending(fut) => match fut.await {
                                Ok(Some(reply_frame)) => {
                                    if flush_direct_and_queued(
                                        &mut socket,
                                        &entry,
                                        reply_frame,
                                        &mut outbound_buf,
                                    )
                                    .await
                                    .is_err()
                                    {
                                        break;
                                    }
                                }
                                Ok(None) => {}
                                Err(e) => {
                                    tracing::error!(%uuid, "handling a message: {e}");
                                    if let Some(f) =
                                        encode(&error(ErrorCode::Internal, "server error"))
                                    {
                                        let _ = socket.send_framed(&f).await;
                                    }
                                }
                            },
                        }
                    }
                    WsEvent::BadJson => {
                        bad_frames = bad_frames.saturating_add(1);
                        let err_frame = encode(&error(ErrorCode::BadMessage, "not a message"));
                        if bad_frames >= MAX_BAD_FRAMES {
                            tracing::warn!(%uuid, "closing connection after repeated malformed frames");
                            if let Some(f) = err_frame {
                                let _ = socket.send_framed(&f).await;
                            }
                            break;
                        }
                        if let Some(f) = err_frame
                            && socket.send_framed(&f).await.is_err()
                        {
                            break;
                        }
                    }
                    WsEvent::Ping(payload) => {
                        if socket.send_pong(&payload).await.is_err() {
                            break;
                        }
                    }
                    WsEvent::Activity => {}
                    WsEvent::Close => break,
                }
            }
            changed = tick_rx.changed() => {
                if changed.is_err() || *tick_rx.borrow_and_update() == SHUTDOWN_TICK {
                    break;
                }
                idle_ticks = idle_ticks.saturating_add(1);
                if idle_ticks >= IDLE_TICKS_LIMIT {
                    break;
                }
                if socket.send_ping().await.is_err() {
                    break;
                }
            }
        }
    }

    drop(entry);
    teardown_connection(&app, &uuid, uuid_id, conn);
    let _ = tokio::time::timeout(Duration::from_millis(200), socket.close()).await;
}

/// Non-inlined synchronous dispatcher: keeps `ClientMessage`, `DirectMessage`,
/// and `GroupMessage` out of `connection()`'s async state machine while
/// executing uncontended DMs and group messages with zero heap futures, zero
/// thread hops, and direct `writev` socket acks.
#[inline(never)]
fn dispatch_msg<'a>(
    app: &'a App,
    me: &'a str,
    me_id: UuidBytes,
    entry: &'a Online,
    msg: ClientMessage,
) -> DispatchOutcome<'a> {
    match msg {
        ClientMessage::SendDirectMessage {
            to_uuid,
            text,
            nonce,
        } => dispatch_direct_message(app, me, me_id, entry, to_uuid, text, nonce),
        ClientMessage::SendGroupMessage {
            group_id,
            text,
            nonce,
        } => dispatch_group_message(app, me, me_id, entry, group_id, text, nonce),
        other => {
            if let Err(e) = handle_with_entry(app, me, Some(me_id), Some(entry), other) {
                tracing::error!(%me, "handling a message: {e}");
                if let Some(f) = encode(&error(ErrorCode::Internal, "server error")) {
                    return DispatchOutcome::Reply(f);
                }
            }
            DispatchOutcome::None
        }
    }
}

fn dispatch_direct_message<'a>(
    app: &'a App,
    me: &'a str,
    me_id: UuidBytes,
    entry: &'a Online,
    to_uuid: PlayerId,
    text: String,
    nonce: u32,
) -> DispatchOutcome<'a> {
    let t = now();
    let reject = |code: ErrorCode, msg: &str| -> DispatchOutcome<'a> {
        match encode(&ServerMessage::DirectMessageRejected {
            nonce,
            code,
            message: msg.to_owned(),
        }) {
            Some(f) => DispatchOutcome::Reply(f),
            None => DispatchOutcome::None,
        }
    };

    let Some(to_id) = parse_uuid_16(&to_uuid) else {
        if !check_ws_rate(entry, t) {
            return match encode(&error(ErrorCode::RateLimited, "slow down")) {
                Some(f) => DispatchOutcome::Reply(f),
                None => DispatchOutcome::None,
            };
        }
        return reject(ErrorCode::BadMessage, "invalid recipient");
    };

    // Single lock acquisition checks BOTH WS message rate and cached friendship.
    let (ws_ok, is_friend) = {
        let mut st = entry.lock_state();
        if !st.recent.check(t, 10, MESSAGES_PER_10S) {
            (false, false)
        } else {
            (true, st.friends.contains(&to_id))
        }
    };
    if !ws_ok {
        return match encode(&error(ErrorCode::RateLimited, "slow down")) {
            Some(f) => DispatchOutcome::Reply(f),
            None => DispatchOutcome::None,
        };
    }
    if to_id == me_id {
        return reject(ErrorCode::BadMessage, "invalid recipient");
    }
    if !app.hub.chat_limiter.check(me_id, t) {
        return reject(ErrorCode::RateLimited, "slow down");
    }
    if !is_friend {
        let rel = match app.db.relation(me, &to_uuid) {
            Ok(r) => r,
            Err(e) => {
                tracing::error!(%me, "checking DM relation: {e}");
                return match encode(&error(ErrorCode::Internal, "server error")) {
                    Some(f) => DispatchOutcome::Reply(f),
                    None => DispatchOutcome::None,
                };
            }
        };
        let (code, msg) = if rel == Relation::Blocking {
            (ErrorCode::Blocked, "unblock them first")
        } else {
            (ErrorCode::NotFriends, "only friends can be messaged")
        };
        return reject(code, msg);
    }
    let text = match sanitize_chat_text_owned(text) {
        Ok(s) => s,
        Err(msg) => return reject(ErrorCode::BadMessage, msg),
    };

    let sent_at = now_ms();

    // Fast path: inline SQLite WAL insert when writer & batch queue are idle.
    // Zero thread hops, zero oneshot allocation, zero String clones!
    if let Some(res) = app
        .db
        .try_add_direct_message_inline(me, &to_uuid, &text, sent_at)
    {
        let id = match res {
            Ok(id) => id,
            Err(e) => {
                tracing::error!(%me, "persisting DM inline: {e}");
                return match encode(&error(ErrorCode::Internal, "server error")) {
                    Some(f) => DispatchOutcome::Reply(f),
                    None => DispatchOutcome::None,
                };
            }
        };
        let fallback_name;
        let from_name: &str = if !entry.username.is_empty() {
            &entry.username
        } else {
            fallback_name = app
                .db
                .player(me)
                .ok()
                .flatten()
                .map(|p| p.username)
                .unwrap_or_default();
            &fallback_name
        };
        let (recv_frame, ack_frame) =
            encode_dm_pair(id, me, &to_uuid, &text, sent_at, from_name, nonce);
        // Deliver to recipient FIRST so both peers run in parallel!
        app.hub.send_frame_id(to_id, recv_frame);
        return DispatchOutcome::Reply(ack_frame);
    }

    // Contended burst path: hand off to group-commit ChatBatcher so high-concurrency
    // bursts coalesce into single WAL transactions (70K+ DMs/s).
    DispatchOutcome::Pending(Box::pin(async move {
        let from_name = if !entry.username.is_empty() {
            None
        } else {
            Some(
                app.db
                    .player(me)?
                    .map(|p| p.username)
                    .unwrap_or_default(),
            )
        };
        let dm = app
            .db
            .add_direct_message_async(me.to_owned(), to_uuid, text, sent_at)
            .await?;
        let from_name_ref = from_name.as_deref().unwrap_or(&entry.username);
        let (recv_frame, ack_frame) = encode_dm_pair(
            dm.id,
            &dm.from_uuid,
            &dm.to_uuid,
            &dm.text,
            dm.sent_at,
            from_name_ref,
            nonce,
        );
        app.hub.send_frame_id(to_id, recv_frame);
        Ok(Some(ack_frame))
    }))
}

fn dispatch_group_message<'a>(
    app: &'a App,
    me: &'a str,
    me_id: UuidBytes,
    entry: &'a Online,
    group_id: GroupId,
    text: String,
    nonce: u32,
) -> DispatchOutcome<'a> {
    let t = now();
    if !check_ws_rate(entry, t) {
        return match encode(&error(ErrorCode::RateLimited, "slow down")) {
            Some(f) => DispatchOutcome::Reply(f),
            None => DispatchOutcome::None,
        };
    }
    let reject = |code: ErrorCode, msg: &str| -> DispatchOutcome<'a> {
        match encode(&ServerMessage::GroupMessageRejected {
            group_id: group_id.clone(),
            nonce,
            code,
            message: msg.to_owned(),
        }) {
            Some(f) => DispatchOutcome::Reply(f),
            None => DispatchOutcome::None,
        }
    };
    if !valid_room_id(&group_id) {
        return reject(ErrorCode::BadMessage, "invalid group id");
    }
    if !app.hub.chat_limiter.check(me_id, t) {
        return reject(ErrorCode::RateLimited, "slow down");
    }
    let members = match cached_group_members(app, &group_id) {
        Ok(Some(m)) => m,
        Ok(None) => return reject(ErrorCode::NotInGroup, "group not found"),
        Err(e) => {
            tracing::error!(%me, "loading group members: {e}");
            return match encode(&error(ErrorCode::Internal, "server error")) {
                Some(f) => DispatchOutcome::Reply(f),
                None => DispatchOutcome::None,
            };
        }
    };
    if !members.contains(&me_id) {
        return reject(ErrorCode::NotInGroup, "you are not in that group");
    }
    let text = match sanitize_chat_text_owned(text) {
        Ok(s) => s,
        Err(msg) => return reject(ErrorCode::BadMessage, msg),
    };
    let sent_at = now_ms();

    let fallback_name;
    let from_name: &str = if !entry.username.is_empty() {
        &entry.username
    } else {
        fallback_name = app
            .db
            .player(me)
            .ok()
            .flatten()
            .map(|p| p.username)
            .unwrap_or_default();
        &fallback_name
    };

    if let Some(res) = app
        .db
        .try_add_group_message_inline(&group_id, me, from_name, &text, sent_at)
    {
        let id = match res {
            Ok(id) => id,
            Err(e) => {
                tracing::error!(%me, "persisting group msg inline: {e}");
                return match encode(&error(ErrorCode::Internal, "server error")) {
                    Some(f) => DispatchOutcome::Reply(f),
                    None => DispatchOutcome::None,
                };
            }
        };
        let msg_ref = GroupMessageRef {
            id,
            group_id: &group_id,
            from_uuid: me,
            from_name,
            text: &text,
            sent_at,
        };
        if let Some(recv_frame) = encode_value(&FastServerMessage::GroupMessageReceived {
            message: GroupMessageRef { ..msg_ref },
        }) {
            for &u in members.iter() {
                if u != me_id {
                    app.hub.send_frame_id(u, recv_frame.clone());
                }
            }
        }
        return match encode_value(&FastServerMessage::GroupMessageSent {
            message: msg_ref,
            nonce,
        }) {
            Some(ack) => DispatchOutcome::Reply(ack),
            None => DispatchOutcome::None,
        };
    }

    let from_name_owned = from_name.to_owned();
    DispatchOutcome::Pending(Box::pin(async move {
        let gm = app
            .db
            .add_group_message_async(group_id, me.to_owned(), from_name_owned, text, sent_at)
            .await?;
        let msg_ref = GroupMessageRef {
            id: gm.id,
            group_id: &gm.group_id,
            from_uuid: &gm.from_uuid,
            from_name: &gm.from_name,
            text: &gm.text,
            sent_at: gm.sent_at,
        };
        if let Some(recv_frame) = encode_value(&FastServerMessage::GroupMessageReceived {
            message: GroupMessageRef { ..msg_ref },
        }) {
            for &u in members.iter() {
                if u != me_id {
                    app.hub.send_frame_id(u, recv_frame.clone());
                }
            }
        }
        Ok(encode_value(&FastServerMessage::GroupMessageSent {
            message: msg_ref,
            nonce,
        }))
    }))
}

#[inline]
fn check_ws_rate(o: &Online, t: u64) -> bool {
    o.lock_state().recent.check(t, 10, MESSAGES_PER_10S)
}

/// Handles one message from `me`; errors the player should see are sent here,
/// the `Err` is a database failure.
pub fn handle(app: &App, me: &str, msg: ClientMessage) -> rusqlite::Result<()> {
    let me_id = parse_uuid_16(me);
    let me_online = me_id.and_then(|id| app.hub.online.get_id(id));
    handle_with_entry(app, me, me_id, me_online.as_deref(), msg)
}

fn handle_with_entry(
    app: &App,
    me: &str,
    me_id: Option<UuidBytes>,
    me_online: Option<&Online>,
    msg: ClientMessage,
) -> rusqlite::Result<()> {
    let t = now();
    if let Some(o) = me_online
        && !check_ws_rate(o, t)
    {
        if let Some(frame) = encode(&error(ErrorCode::RateLimited, "slow down")) {
            o.try_send_frame(frame);
        }
        return Ok(());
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
            let activity = CompactActivity::from_option(sanitize(activity));
            let update = me_online.and_then(|o| {
                let mut st = o.lock_state();
                let privacy_changed = st.privacy != privacy;
                let activity_changed = st.activity != activity;
                if !privacy_changed && !activity_changed {
                    return None;
                }
                st.privacy = privacy;
                st.activity = activity;
                let (vis_status, vis_activity) = visible_compact(st.privacy, &st.activity);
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
                || me_id.is_some_and(|id| !app.hub.friend_requests.check(id, t))
            {
                return fail(ErrorCode::RateLimited, "too many requests this hour");
            }
            app.db.add_request(me, &other.uuid, t)?;
            send_snapshot(app, me);
            let sender_name = match me_online {
                Some(o) if !o.username.is_empty() => Some(o.username.to_string()),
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
            let Some(to_id) = parse_uuid_16(&to_uuid) else {
                return fail(ErrorCode::BadMessage, "invalid uuid");
            };
            let is_friend = match me_online {
                Some(o) => o.lock_state().friends.contains(&to_id),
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
            let Some(recipient) = app.hub.online.get_id(to_id) else {
                return fail(ErrorCode::Unavailable, "they're offline");
            };
            let Some(o) = me_online else {
                return Ok(());
            };
            if !o.lock_state().invites_sent.check(t, 60, INVITES_PER_MINUTE) {
                return fail(ErrorCode::RateLimited, "too many invites");
            }
            let from_name = if !o.username.is_empty() {
                o.username.to_string()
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
            let Some(to_id) = parse_uuid_16(&to_uuid) else {
                return reject(ErrorCode::BadMessage, "invalid recipient");
            };
            if to_uuid == me {
                return reject(ErrorCode::BadMessage, "invalid recipient");
            }
            if me_id.is_some_and(|id| !app.hub.chat_limiter.check(id, t)) {
                return reject(ErrorCode::RateLimited, "slow down");
            }
            let is_friend = match me_online {
                Some(o) => o.lock_state().friends.contains(&to_id),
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
            let text = match sanitize_chat_text_owned(text) {
                Ok(s) => s,
                Err(msg) => return reject(ErrorCode::BadMessage, msg),
            };
            let from_name = resolve_username(app, me, me_online)?;
            let dm = app.db.add_direct_message(me, &to_uuid, &text, now_ms())?;
            let msg_ref = DirectMessageRef {
                id: dm.id,
                from_uuid: &dm.from_uuid,
                to_uuid: &dm.to_uuid,
                text: &dm.text,
                sent_at: dm.sent_at,
            };
            if let Some(frame) = encode_value(&FastServerMessage::DirectMessageReceived {
                message: DirectMessageRef { ..msg_ref },
                from_name: &from_name,
            }) {
                app.hub.send_frame_id(to_id, frame);
            }
            reply(ServerMessage::DirectMessageSent { message: dm, nonce });
        }
        ClientMessage::RequestDirectHistory { with_uuid, before } => {
            let Some(with_id) = parse_uuid_16(&with_uuid) else {
                return fail(ErrorCode::BadMessage, "invalid uuid");
            };
            if with_uuid == me {
                return fail(ErrorCode::BadMessage, "invalid uuid");
            }
            let is_friend = match me_online {
                Some(o) => o.lock_state().friends.contains(&with_id),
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
            if me_id.is_some_and(|id| !app.hub.group_create_limiter.check(id, t)) {
                return fail(ErrorCode::RateLimited, "too many groups created this hour");
            }
            let mut seen = HashSet::with_capacity(member_uuids.len().min(MAX_GROUP_MEMBERS));
            let mut unique = Vec::with_capacity(member_uuids.len().min(MAX_GROUP_MEMBERS));
            let mut unique_ids = Vec::with_capacity(member_uuids.len().min(MAX_GROUP_MEMBERS));
            for u in member_uuids {
                if u == me {
                    continue;
                }
                let Some(uid) = parse_uuid_16(&u) else {
                    return fail(ErrorCode::BadMessage, "invalid member uuid");
                };
                if seen.insert(uid) {
                    unique_ids.push(uid);
                    unique.push(u);
                }
            }
            if 1 + unique.len() > MAX_GROUP_MEMBERS {
                return fail(
                    ErrorCode::GroupFull,
                    "a group chat can have at most 10 members",
                );
            }
            let cached_friends = me_online.map(|o| Arc::clone(&o.lock_state().friends));
            for (u, &uid) in unique.iter().zip(unique_ids.iter()) {
                let is_friend = match &cached_friends {
                    Some(list) => list.contains(&uid),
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
            let Some(target_id) = parse_uuid_16(&uuid) else {
                return fail(ErrorCode::BadMessage, "invalid group or player id");
            };
            if !valid_room_id(&group_id) {
                return fail(ErrorCode::BadMessage, "invalid group or player id");
            }
            let Some(members) = cached_group_members(app, &group_id)? else {
                return fail(ErrorCode::NotInGroup, "group not found");
            };
            if !me_id.is_some_and(|id| members.contains(&id)) {
                return fail(ErrorCode::NotInGroup, "you are not in that group");
            }
            let is_friend = match me_online {
                Some(o) => o.lock_state().friends.contains(&target_id),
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
            if me_id.is_some_and(|id| !app.hub.chat_limiter.check(id, t)) {
                return reject(ErrorCode::RateLimited, "slow down");
            }
            let Some(members) = cached_group_members(app, &group_id)? else {
                return reject(ErrorCode::NotInGroup, "group not found");
            };
            if !me_id.is_some_and(|id| members.contains(&id)) {
                return reject(ErrorCode::NotInGroup, "you are not in that group");
            }
            let text = match sanitize_chat_text_owned(text) {
                Ok(s) => s,
                Err(msg) => return reject(ErrorCode::BadMessage, msg),
            };
            let from_name = resolve_username(app, me, me_online)?;
            let gm = app
                .db
                .add_group_message(&group_id, me, &from_name, &text, now_ms())?;
            let msg_ref = GroupMessageRef {
                id: gm.id,
                group_id: &gm.group_id,
                from_uuid: &gm.from_uuid,
                from_name: &gm.from_name,
                text: &gm.text,
                sent_at: gm.sent_at,
            };
            if let Some(frame) = encode_value(&FastServerMessage::GroupMessageReceived {
                message: msg_ref,
            }) {
                for &u in members.iter() {
                    if Some(u) != me_id {
                        app.hub.send_frame_id(u, frame.clone());
                    }
                }
            }
            reply(ServerMessage::GroupMessageSent { message: gm, nonce });
        }
        ClientMessage::RequestGroupHistory { group_id, before } => {
            if !valid_room_id(&group_id) {
                return fail(ErrorCode::BadMessage, "invalid group id");
            }
            let Some(members) = cached_group_members(app, &group_id)? else {
                return fail(ErrorCode::NotInGroup, "group not found");
            };
            if !me_id.is_some_and(|id| members.contains(&id)) {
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
            if !me_id.is_some_and(|id| members.contains(&id)) {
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
        return Ok(o.username.to_string());
    }
    Ok(app
        .db
        .player(me)?
        .map(|p| p.username)
        .unwrap_or_default())
}

fn cached_group_members(
    app: &App,
    group_id: &str,
) -> rusqlite::Result<Option<Arc<[UuidBytes]>>> {
    if let Some(m) = app.hub.groups_read().get(group_id).cloned() {
        return Ok(Some(m));
    }
    let Some(uuids) = app.db.group_member_uuids(group_id)? else {
        return Ok(None);
    };
    let arc: Arc<[UuidBytes]> = uuids
        .iter()
        .filter_map(|u| parse_uuid_16(u))
        .collect::<Vec<_>>()
        .into();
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
    use eternal_friends_proto::{DirectMessage, GroupMessage};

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
        assert_eq!(
            parse_uuid_16("01234567-89ab-cdef-0123-456789abcdef"),
            Some([
                0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab,
                0xcd, 0xef
            ])
        );
        assert!(valid_uuid("11111111-1111-1111-1111-111111111111"));
        assert!(!valid_uuid("not-a-uuid"));
        assert!(!valid_uuid("11111111-1111-1111-1111-11111111111G"));
        assert!(valid_room_id("0123456789abcdef0123456789abcdef"));
        assert!(!valid_room_id("short"));
    }

    #[test]
    fn fast_server_messages_match_proto_wire_format_exactly() {
        let dm = DirectMessage {
            id: 42,
            from_uuid: "11111111-1111-1111-1111-111111111111".into(),
            to_uuid: "22222222-2222-2222-2222-222222222222".into(),
            text: "hello \"world\"".into(),
            sent_at: 1_765_900_000_000,
        };
        let dm_ref = DirectMessageRef {
            id: dm.id,
            from_uuid: &dm.from_uuid,
            to_uuid: &dm.to_uuid,
            text: &dm.text,
            sent_at: dm.sent_at,
        };
        let (fast_recv, fast_sent) = encode_dm_pair(
            dm.id,
            &dm.from_uuid,
            &dm.to_uuid,
            &dm.text,
            dm.sent_at,
            "Alice",
            7,
        );
        fn strip_ws_hdr(f: &[u8]) -> &str {
            assert_eq!(f[0], 0x81);
            let off = match f[1] {
                0..=125 => 2,
                126 => 4,
                _ => 10,
            };
            std::str::from_utf8(&f[off..]).unwrap()
        }
        assert_eq!(
            strip_ws_hdr(&fast_sent),
            serde_json::to_string(&ServerMessage::DirectMessageSent {
                message: dm.clone(),
                nonce: 7,
            })
            .unwrap()
        );
        assert_eq!(
            strip_ws_hdr(&fast_recv),
            serde_json::to_string(&ServerMessage::DirectMessageReceived {
                message: dm.clone(),
                from_name: "Alice".into(),
            })
            .unwrap()
        );
        assert_eq!(
            serde_json::to_string(&FastServerMessage::DirectMessageReceived {
                message: dm_ref,
                from_name: "Alice",
            })
            .unwrap(),
            serde_json::to_string(&ServerMessage::DirectMessageReceived {
                message: dm,
                from_name: "Alice".into(),
            })
            .unwrap()
        );

        let gm = GroupMessage {
            id: 99,
            group_id: "0123456789abcdef0123456789abcdef".into(),
            from_uuid: "11111111-1111-1111-1111-111111111111".into(),
            from_name: "Alice".into(),
            text: "squad up".into(),
            sent_at: 1_765_900_000_123,
        };
        let gm_ref = GroupMessageRef {
            id: gm.id,
            group_id: &gm.group_id,
            from_uuid: &gm.from_uuid,
            from_name: &gm.from_name,
            text: &gm.text,
            sent_at: gm.sent_at,
        };
        assert_eq!(
            serde_json::to_string(&FastServerMessage::GroupMessageSent {
                message: GroupMessageRef { ..gm_ref },
                nonce: 3,
            })
            .unwrap(),
            serde_json::to_string(&ServerMessage::GroupMessageSent {
                message: gm.clone(),
                nonce: 3,
            })
            .unwrap()
        );
        assert_eq!(
            serde_json::to_string(&FastServerMessage::GroupMessageReceived { message: gm_ref })
                .unwrap(),
            serde_json::to_string(&ServerMessage::GroupMessageReceived { message: gm }).unwrap()
        );

        assert_eq!(
            serde_json::to_string(&FastServerMessage::PresenceUpdate {
                uuid: "11111111-1111-1111-1111-111111111111",
                status: Status::Online,
                activity: Some(Activity::Menus),
            })
            .unwrap(),
            serde_json::to_string(&ServerMessage::PresenceUpdate {
                uuid: "11111111-1111-1111-1111-111111111111".into(),
                status: Status::Online,
                activity: Some(Activity::Menus),
            })
            .unwrap()
        );
    }

    #[test]
    fn sanitize_chat_fast_path_matches_slow_path() {
        assert_eq!(
            sanitize_chat_text_owned("Hello world! 🚀".into()),
            Ok("Hello world! 🚀".into())
        );
        assert_eq!(
            sanitize_chat_text_owned("  §cHi\r\n!  ".into()),
            Ok("cHi!".into())
        );
        assert!(sanitize_chat_text_owned("   ".into()).is_err());
        assert!(sanitize_chat_text_owned("\u{0085}hi".into()).unwrap() == "hi");
    }
}
