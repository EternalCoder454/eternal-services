//! The WebSocket hub: who is online and doing what, friend requests,
//! invites, and shared worlds.
//!
//! One connection per player; a newer one replaces the older. Every change to
//! a player's lists is answered with a fresh `Snapshot` to both sides, so a
//! client never patches its lists by hand. Presence goes to online friends,
//! filtered by the player's privacy here, never on the client.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::State;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use eternal_friends_proto::{
    Activity, ClientMessage, ErrorCode, Friend, INVITE_TTL_SECS, InviteTarget, MAX_FRIENDS,
    MAX_REQUESTS_PER_HOUR, MAX_ROOM_GUESTS, PlayerId, Privacy, RelayRole, RelayTicket, RoomAccess,
    RoomId, ServerMessage, Status, is_private_address, sign,
};
use futures_util::{SinkExt, StreamExt};
use tokio::sync::mpsc;

use crate::db::Relation;
use crate::{App, now, random_hex};

/// A text frame larger than this closes the connection.
const MAX_MESSAGE: usize = 16 * 1024;
/// Messages a player may send per 10 seconds.
const MESSAGES_PER_10S: usize = 60;
/// Invites a player may send per minute.
const INVITES_PER_MINUTE: usize = 10;
/// How long a relay ticket is good for connecting.
const TICKET_TTL_SECS: u64 = 120;
const PING_EVERY: Duration = Duration::from_secs(30);
/// No frame (a pong counts) for this long closes the connection.
const IDLE_LIMIT: Duration = Duration::from_secs(90);

struct Online {
    conn: u64,
    tx: mpsc::UnboundedSender<ServerMessage>,
    privacy: Privacy,
    activity: Option<Activity>,
    recent: Vec<u64>,
    invites_sent: Vec<u64>,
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

#[derive(Default)]
struct State_ {
    online: HashMap<PlayerId, Online>,
    rooms: HashMap<RoomId, Room>,
    invites: HashMap<String, Invite>,
}

#[derive(Default)]
pub struct Hub {
    state: Mutex<State_>,
    next_conn: AtomicU64,
    next_relay: AtomicU64,
}

/// What a friend may see of a player.
pub fn visible(privacy: Privacy, activity: &Option<Activity>) -> (Status, Option<Activity>) {
    match privacy {
        Privacy::None => (Status::Offline, None),
        Privacy::Limited => (Status::Online, None),
        Privacy::All => (Status::Online, activity.clone()),
    }
}

/// A private server address is never passed on.
fn sanitize(activity: Option<Activity>) -> Option<Activity> {
    match activity {
        Some(Activity::Multiplayer {
            server_name,
            server_addr,
            joinable,
        }) => {
            let server_addr = server_addr.filter(|a| !is_private_address(a));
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

fn error(code: ErrorCode, message: &str) -> ServerMessage {
    ServerMessage::Error {
        code,
        message: message.to_owned(),
    }
}

impl Hub {
    fn lock(&self) -> std::sync::MutexGuard<'_, State_> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn send(&self, to: &str, msg: ServerMessage) {
        if let Some(o) = self.lock().online.get(to) {
            let _ = o.tx.send(msg);
        }
    }

    pub fn is_online(&self, uuid: &str) -> bool {
        self.lock().online.contains_key(uuid)
    }

    fn presence_of(&self, uuid: &str) -> (Status, Option<Activity>) {
        match self.lock().online.get(uuid) {
            Some(o) => visible(o.privacy, &o.activity),
            None => (Status::Offline, None),
        }
    }
}

fn snapshot(app: &App, uuid: &str) -> rusqlite::Result<ServerMessage> {
    let friends = app
        .db
        .friends(uuid)?
        .into_iter()
        .map(|p| {
            let (status, activity) = app.hub.presence_of(&p.uuid);
            Friend {
                uuid: p.uuid,
                username: p.username,
                status,
                activity,
            }
        })
        .collect();
    Ok(ServerMessage::Snapshot {
        friends,
        incoming: app.db.incoming(uuid)?,
        outgoing: app.db.outgoing(uuid)?,
        blocked: app.db.blocked(uuid)?,
    })
}

fn send_snapshot(app: &App, uuid: &str) {
    if !app.hub.is_online(uuid) {
        return;
    }
    match snapshot(app, uuid) {
        Ok(s) => app.hub.send(uuid, s),
        Err(e) => tracing::error!("snapshot: {e}"),
    }
}

/// Tells online friends what they may now see of `uuid`.
fn broadcast_presence(app: &App, uuid: &str) {
    let (status, activity) = app.hub.presence_of(uuid);
    let friends = match app.db.friends(uuid) {
        Ok(f) => f,
        Err(e) => return tracing::error!("friends: {e}"),
    };
    for f in friends {
        app.hub.send(
            &f.uuid,
            ServerMessage::PresenceUpdate {
                uuid: uuid.to_owned(),
                status,
                activity: activity.clone(),
            },
        );
    }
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
    headers: HeaderMap,
    upgrade: WebSocketUpgrade,
) -> Response {
    let Some(uuid) = crate::auth::session_player(&app, &headers) else {
        return (StatusCode::UNAUTHORIZED, "sign in first").into_response();
    };
    upgrade
        .max_message_size(MAX_MESSAGE)
        .on_upgrade(move |socket| connection(app, uuid, socket))
}

async fn connection(app: Arc<App>, uuid: PlayerId, socket: WebSocket) {
    let (mut sink, mut stream) = socket.split();
    let (tx, mut rx) = mpsc::unbounded_channel::<ServerMessage>();
    let conn = app.hub.next_conn.fetch_add(1, Ordering::Relaxed);
    let privacy = app.db.privacy(&uuid).unwrap_or_default();
    let old = app.hub.lock().online.insert(
        uuid.clone(),
        Online {
            conn,
            tx,
            privacy,
            activity: Some(Activity::Menus),
            recent: Vec::new(),
            invites_sent: Vec::new(),
        },
    );
    if let Some(old) = old {
        let _ = old
            .tx
            .send(error(ErrorCode::Unavailable, "signed in elsewhere"));
    }
    tracing::info!(%uuid, conn, "connected");
    send_snapshot(&app, &uuid);
    broadcast_presence(&app, &uuid);

    let writer = tokio::spawn(async move {
        let mut ping = tokio::time::interval(PING_EVERY);
        ping.tick().await;
        loop {
            tokio::select! {
                msg = rx.recv() => {
                    let Some(msg) = msg else { break };
                    let Ok(text) = serde_json::to_string(&msg) else { continue };
                    if sink.send(Message::Text(text.into())).await.is_err() {
                        break;
                    }
                }
                _ = ping.tick() => {
                    if sink.send(Message::Ping(Vec::new().into())).await.is_err() {
                        break;
                    }
                }
            }
        }
        let _ = sink.close().await;
    });

    loop {
        let frame = match tokio::time::timeout(IDLE_LIMIT, stream.next()).await {
            Ok(Some(Ok(f))) => f,
            _ => break,
        };
        // A newer connection took over.
        if app
            .hub
            .lock()
            .online
            .get(&uuid)
            .is_none_or(|o| o.conn != conn)
        {
            break;
        }
        match frame {
            Message::Text(text) => {
                let msg = match serde_json::from_str::<ClientMessage>(&text) {
                    Ok(m) => m,
                    Err(_) => {
                        app.hub
                            .send(&uuid, error(ErrorCode::BadMessage, "not a message"));
                        continue;
                    }
                };
                if let Err(e) = handle(&app, &uuid, msg) {
                    tracing::error!(%uuid, "handling a message: {e}");
                    app.hub
                        .send(&uuid, error(ErrorCode::Internal, "server error"));
                }
            }
            Message::Close(_) => break,
            _ => {}
        }
    }

    let removed = {
        let mut st = app.hub.lock();
        if st.online.get(&uuid).is_some_and(|o| o.conn == conn) {
            st.online.remove(&uuid);
            st.rooms.retain(|_, r| r.host != uuid);
            true
        } else {
            false
        }
    };
    writer.abort();
    if removed {
        broadcast_presence(&app, &uuid);
    }
    tracing::info!(%uuid, conn, "disconnected");
}

/// Handles one message from `me`; errors the player should see are sent here,
/// the `Err` is a database failure.
pub fn handle(app: &App, me: &str, msg: ClientMessage) -> rusqlite::Result<()> {
    let t = now();
    {
        let mut st = app.hub.lock();
        if let Some(o) = st.online.get_mut(me) {
            o.recent.retain(|&s| s + 10 > t);
            if o.recent.len() >= MESSAGES_PER_10S {
                let _ = o.tx.send(error(ErrorCode::RateLimited, "slow down"));
                return Ok(());
            }
            o.recent.push(t);
        }
    }
    let reply = |m: ServerMessage| app.hub.send(me, m);
    let fail = |code: ErrorCode, message: &str| -> rusqlite::Result<()> {
        app.hub.send(me, error(code, message));
        Ok(())
    };
    match msg {
        ClientMessage::SetPresence { privacy, activity } => {
            let activity = sanitize(activity);
            let changed = {
                let mut st = app.hub.lock();
                match st.online.get_mut(me) {
                    Some(o) if o.privacy != privacy || o.activity != activity => {
                        o.privacy = privacy;
                        o.activity = activity;
                        true
                    }
                    _ => false,
                }
            };
            if changed {
                app.db.set_privacy(me, privacy)?;
                broadcast_presence(app, me);
            }
        }
        ClientMessage::SendFriendRequest { username } => {
            let Some(other) = app.db.player_by_name(username.trim())? else {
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
                    return {
                        send_snapshot(app, me);
                        Ok(())
                    };
                }
                Relation::Incoming => return accept(app, me, &other.uuid),
                Relation::None => {}
            }
            if app.db.friend_count(me)? >= MAX_FRIENDS {
                return fail(ErrorCode::TooManyFriends, "friend list full");
            }
            if app.db.requests_sent_since(me, t.saturating_sub(3600))? >= MAX_REQUESTS_PER_HOUR {
                return fail(ErrorCode::RateLimited, "too many requests this hour");
            }
            app.db.add_request(me, &other.uuid, t)?;
            send_snapshot(app, me);
            if let Some(p) = app.db.player(me)? {
                app.hub.send(
                    &other.uuid,
                    ServerMessage::RequestReceived {
                        from_uuid: p.uuid,
                        username: p.username,
                    },
                );
            }
            send_snapshot(app, &other.uuid);
        }
        ClientMessage::AcceptRequest { uuid } => {
            if app.db.relation(me, &uuid)? != Relation::Incoming {
                return {
                    send_snapshot(app, me);
                    Ok(())
                };
            }
            accept(app, me, &uuid)?;
        }
        ClientMessage::DeclineRequest { uuid } => {
            app.db.remove_request(&uuid, me)?;
            send_snapshot(app, me);
            send_snapshot(app, &uuid);
        }
        ClientMessage::CancelRequest { uuid } => {
            app.db.remove_request(me, &uuid)?;
            send_snapshot(app, me);
            send_snapshot(app, &uuid);
        }
        ClientMessage::RemoveFriend { uuid } => {
            if app.db.remove_friendship(me, &uuid)? {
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
            if uuid == me || app.db.player(&uuid)?.is_none() {
                return fail(ErrorCode::UnknownPlayer, "unknown player");
            }
            let was_friend = app.db.relation(me, &uuid)? == Relation::Friends;
            app.db.block(me, &uuid)?;
            app.hub
                .lock()
                .invites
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
            app.db.unblock(me, &uuid)?;
            send_snapshot(app, me);
        }
        ClientMessage::SendInvite { to_uuid, target } => {
            if app.db.relation(me, &to_uuid)? != Relation::Friends {
                return fail(ErrorCode::NotFriends, "only friends can be invited");
            }
            match &target {
                InviteTarget::Server { addr, .. } if is_private_address(addr) => {
                    return fail(
                        ErrorCode::PrivateAddress,
                        "that address only works on your network",
                    );
                }
                InviteTarget::Server { .. } => {}
                InviteTarget::RelayRoom { room_id, .. } => {
                    let mut st = app.hub.lock();
                    match st.rooms.get_mut(room_id) {
                        Some(r) if r.host == me => {
                            r.invited.insert(to_uuid.clone());
                        }
                        _ => {
                            drop(st);
                            return fail(ErrorCode::Unavailable, "that world isn't shared");
                        }
                    }
                }
            }
            if !app.hub.is_online(&to_uuid) {
                return fail(ErrorCode::Unavailable, "they're offline");
            }
            {
                let mut st = app.hub.lock();
                let Some(o) = st.online.get_mut(me) else {
                    return Ok(());
                };
                o.invites_sent.retain(|&s| s + 60 > t);
                if o.invites_sent.len() >= INVITES_PER_MINUTE {
                    drop(st);
                    return fail(ErrorCode::RateLimited, "too many invites");
                }
                o.invites_sent.push(t);
                st.invites.retain(|_, i| i.expires_at > t);
            }
            let Some(p) = app.db.player(me)? else {
                return Ok(());
            };
            let invite_id = random_hex(16);
            let expires_at = t + INVITE_TTL_SECS;
            app.hub.lock().invites.insert(
                invite_id.clone(),
                Invite {
                    from: me.to_owned(),
                    to: to_uuid.clone(),
                    expires_at,
                },
            );
            app.hub.send(
                &to_uuid,
                ServerMessage::InviteReceived {
                    invite_id,
                    from_uuid: p.uuid,
                    from_name: p.username,
                    target,
                    expires_at,
                },
            );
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
                let mut st = app.hub.lock();
                // One shared world per host.
                st.rooms.retain(|_, r| r.host != me);
                st.rooms.insert(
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
            let mut st = app.hub.lock();
            if st.rooms.get(&room_id).is_some_and(|r| r.host == me) {
                st.rooms.remove(&room_id);
            }
        }
        ClientMessage::RequestRelayJoin { room_id } => {
            let room = {
                let st = app.hub.lock();
                st.rooms.get(&room_id).map(|r| {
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
    }
    Ok(())
}

fn accept(app: &App, me: &str, other: &str) -> rusqlite::Result<()> {
    if app.db.friend_count(me)? >= MAX_FRIENDS || app.db.friend_count(other)? >= MAX_FRIENDS {
        app.hub
            .send(me, error(ErrorCode::TooManyFriends, "friend list full"));
        return Ok(());
    }
    app.db.add_friendship(me, other, now())?;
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
}
