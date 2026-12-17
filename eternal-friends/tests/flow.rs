//! The whole server, run against a stand-in for Mojang's session server:
//! sign-in, requests, presence privacy, blocks, invites and relay tickets.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::get;
use ed25519_dalek::SigningKey;
use eternal_friends::{App, Config, db::Db};
use eternal_friends_proto::e2ee::{
    IdentityKeyPair, decrypt_dm, decrypt_group, encrypt_dm, encrypt_group, parse_public_key_hex,
};
use eternal_friends_proto::{
    Activity, ChallengeRequest, ChallengeResponse, ClientMessage, ErrorCode, InviteTarget, Privacy,
    RelayRole, RoomAccess, ServerMessage, Status, VerifyRequest, VerifyResponse, sign,
};
use futures_util::{SinkExt, StreamExt};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};

/// (username, serverId) -> (id, name): the joins Mojang knows of.
type Joins = Arc<Mutex<HashMap<(String, String), (String, String)>>>;

async fn has_joined(
    State(joins): State<Joins>,
    Query(q): Query<HashMap<String, String>>,
) -> impl IntoResponse {
    let key = (q["username"].clone(), q["serverId"].clone());
    match joins.lock().unwrap().get(&key) {
        Some((id, name)) => (
            StatusCode::OK,
            axum::Json(serde_json::json!({"id": id, "name": name})),
        )
            .into_response(),
        None => StatusCode::NO_CONTENT.into_response(),
    }
}

struct World {
    base: String,
    joins: Joins,
    key: SigningKey,
    http: reqwest::Client,
}

async fn start() -> World {
    start_with_proxy(false).await
}

async fn start_with_proxy(trust_proxy: bool) -> World {
    let joins: Joins = Arc::default();
    let mojang = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mojang_addr = mojang.local_addr().unwrap();
    let router = axum::Router::new()
        .route("/session/minecraft/hasJoined", get(has_joined))
        .with_state(joins.clone());
    tokio::spawn(async move { axum::serve(mojang, router).await.unwrap() });

    let key = SigningKey::from_bytes(&[9; 32]);
    let app = App::new(
        Db::in_memory().unwrap(),
        Config {
            session_server: format!("http://{mojang_addr}"),
            signing_key: key.clone(),
            relays: vec!["relay.test:25600".into()],
            trust_proxy,
        },
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    tokio::spawn(async move { eternal_friends::serve(listener, app).await.unwrap() });
    World {
        base: format!("http://{addr}"),
        joins,
        key,
        http: reqwest::Client::new(),
    }
}

const ALICE: (&str, &str) = ("11111111111111111111111111111111", "Alice");
const BOB: (&str, &str) = ("22222222222222222222222222222222", "Bob");
const CAROL: (&str, &str) = ("33333333333333333333333333333333", "Carol");

fn hyphen(id: &str) -> String {
    eternal_friends_proto::hyphenate_uuid(id)
}

impl World {
    async fn challenge(&self, (id, name): (&str, &str)) -> String {
        let r: ChallengeResponse = self
            .http
            .post(format!("{}/v1/auth/challenge", self.base))
            .json(&ChallengeRequest {
                uuid: hyphen(id),
                username: name.into(),
            })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        r.server_id
    }

    async fn verify(&self, name: &str, server_id: &str) -> reqwest::Response {
        self.http
            .post(format!("{}/v1/auth/verify", self.base))
            .json(&VerifyRequest {
                username: name.into(),
                server_id: server_id.into(),
            })
            .send()
            .await
            .unwrap()
    }

    async fn sign_in(&self, who: (&str, &str)) -> String {
        let server_id = self.challenge(who).await;
        // What the client's join to Mojang leaves behind.
        self.joins.lock().unwrap().insert(
            (who.1.into(), server_id.clone()),
            (who.0.into(), who.1.into()),
        );
        let r = self.verify(who.1, &server_id).await;
        assert_eq!(r.status(), 200);
        let v: VerifyResponse = r.json().await.unwrap();
        assert_eq!(v.uuid, hyphen(who.0));
        v.token
    }

    async fn connect(&self, who: (&str, &str)) -> Client {
        let token = self.sign_in(who).await;
        let mut req = format!("{}/v1/ws", self.base.replace("http", "ws"))
            .into_client_request()
            .unwrap();
        req.headers_mut()
            .insert("authorization", format!("Bearer {token}").parse().unwrap());
        let (ws, _) = tokio_tungstenite::connect_async(req).await.unwrap();
        let mut c = Client { ws };
        assert!(matches!(c.recv().await, ServerMessage::Snapshot { .. }));
        c
    }
}

struct Client {
    ws: WebSocketStream<MaybeTlsStream<TcpStream>>,
}

impl Client {
    async fn send(&mut self, m: ClientMessage) {
        self.ws
            .send(Message::Text(serde_json::to_string(&m).unwrap().into()))
            .await
            .unwrap();
    }

    async fn recv(&mut self) -> ServerMessage {
        loop {
            let frame = tokio::time::timeout(Duration::from_secs(5), self.ws.next())
                .await
                .expect("a message within 5 s")
                .unwrap()
                .unwrap();
            if let Message::Text(t) = frame {
                return serde_json::from_str(&t).unwrap();
            }
        }
    }

    /// The next message matching `f`, skipping others.
    async fn until<T>(&mut self, mut f: impl FnMut(ServerMessage) -> Option<T>) -> T {
        loop {
            if let Some(t) = f(self.recv().await) {
                return t;
            }
        }
    }

    async fn snapshot(&mut self) -> (Vec<String>, Vec<String>, Vec<String>, Vec<String>) {
        self.until(|m| match m {
            ServerMessage::Snapshot {
                friends,
                incoming,
                outgoing,
                blocked,
            } => Some((
                friends.into_iter().map(|f| f.username).collect(),
                incoming.into_iter().map(|p| p.username).collect(),
                outgoing.into_iter().map(|p| p.username).collect(),
                blocked.into_iter().map(|p| p.username).collect(),
            )),
            _ => None,
        })
        .await
    }

    async fn error(&mut self) -> ErrorCode {
        self.until(|m| match m {
            ServerMessage::Error { code, .. } => Some(code),
            _ => None,
        })
        .await
    }
}

async fn befriend(w: &World) -> (Client, Client) {
    let mut a = w.connect(ALICE).await;
    let mut b = w.connect(BOB).await;
    a.send(ClientMessage::SendFriendRequest {
        username: "bob".into(),
    })
    .await;
    assert_eq!(a.snapshot().await.2, vec!["Bob"]);
    let from = b
        .until(|m| match m {
            ServerMessage::RequestReceived { username, .. } => Some(username),
            _ => None,
        })
        .await;
    assert_eq!(from, "Alice");
    assert_eq!(b.snapshot().await.1, vec!["Alice"]);
    b.send(ClientMessage::AcceptRequest {
        uuid: hyphen(ALICE.0),
    })
    .await;
    assert_eq!(b.snapshot().await.0, vec!["Alice"]);
    assert_eq!(a.snapshot().await.0, vec!["Bob"]);
    (a, b)
}

#[tokio::test]
async fn sign_in_needs_mojang_to_know_the_join() {
    let w = start().await;
    let server_id = w.challenge(ALICE).await;
    // No join at Mojang: refused.
    assert_eq!(w.verify("Alice", &server_id).await.status(), 401);
    // A challenge is good once.
    w.joins.lock().unwrap().insert(
        ("Alice".into(), server_id.clone()),
        (ALICE.0.into(), "Alice".into()),
    );
    assert_eq!(w.verify("Alice", &server_id).await.status(), 401);
    // Mojang vouching for a different account than the challenge named: refused.
    let server_id = w.challenge(ALICE).await;
    w.joins.lock().unwrap().insert(
        ("Alice".into(), server_id.clone()),
        (BOB.0.into(), "Alice".into()),
    );
    assert_eq!(w.verify("Alice", &server_id).await.status(), 401);
    // A bad token can't open the WebSocket.
    let mut req = format!("{}/v1/ws", w.base.replace("http", "ws"))
        .into_client_request()
        .unwrap();
    req.headers_mut()
        .insert("authorization", "Bearer nope".parse().unwrap());
    assert!(tokio_tungstenite::connect_async(req).await.is_err());
}

#[tokio::test]
async fn requests_presence_and_privacy() {
    let w = start().await;
    let (mut a, mut b) = befriend(&w).await;
    let activity = Activity::Multiplayer {
        server_name: "Hub".into(),
        server_addr: Some("play.example.net".into()),
        joinable: true,
    };
    a.send(ClientMessage::SetPresence {
        privacy: Privacy::All,
        activity: Some(activity.clone()),
    })
    .await;
    let seen = b
        .until(|m| match m {
            ServerMessage::PresenceUpdate {
                status, activity, ..
            } => Some((status, activity)),
            _ => None,
        })
        .await;
    assert_eq!(seen, (Status::Online, Some(activity.clone())));
    a.send(ClientMessage::SetPresence {
        privacy: Privacy::Limited,
        activity: Some(activity.clone()),
    })
    .await;
    let seen = b
        .until(|m| match m {
            ServerMessage::PresenceUpdate {
                status, activity, ..
            } => Some((status, activity)),
            _ => None,
        })
        .await;
    assert_eq!(seen, (Status::Online, None));
    a.send(ClientMessage::SetPresence {
        privacy: Privacy::None,
        activity: Some(activity),
    })
    .await;
    let seen = b
        .until(|m| match m {
            ServerMessage::PresenceUpdate {
                status, activity, ..
            } => Some((status, activity)),
            _ => None,
        })
        .await;
    assert_eq!(seen, (Status::Offline, None));
    // Leaving reads as offline too.
    a.send(ClientMessage::SetPresence {
        privacy: Privacy::All,
        activity: None,
    })
    .await;
    b.until(|m| {
        matches!(
            m,
            ServerMessage::PresenceUpdate {
                status: Status::Online,
                ..
            }
        )
        .then_some(())
    })
    .await;
    drop(a);
    b.until(|m| {
        matches!(
            m,
            ServerMessage::PresenceUpdate {
                status: Status::Offline,
                ..
            }
        )
        .then_some(())
    })
    .await;
}

#[tokio::test]
async fn blocks_end_friendships_and_hide_the_blocker() {
    let w = start().await;
    let (mut a, mut b) = befriend(&w).await;
    b.send(ClientMessage::Block {
        uuid: hyphen(ALICE.0),
    })
    .await;
    a.until(|m| matches!(m, ServerMessage::FriendRemoved { .. }).then_some(()))
        .await;
    assert!(a.snapshot().await.0.is_empty());
    let (friends, _, _, blocked) = b.snapshot().await;
    assert!(friends.is_empty());
    assert_eq!(blocked, vec!["Alice"]);
    // Alice can't tell she's blocked: Bob looks like nobody.
    a.send(ClientMessage::SendFriendRequest {
        username: "Bob".into(),
    })
    .await;
    assert_eq!(a.error().await, ErrorCode::UnknownPlayer);
    a.send(ClientMessage::SendFriendRequest {
        username: "Nobody".into(),
    })
    .await;
    assert_eq!(a.error().await, ErrorCode::UnknownPlayer);
}

#[tokio::test]
async fn invites_and_shared_worlds() {
    let w = start().await;
    let (mut a, mut b) = befriend(&w).await;
    let mut c = w.connect(CAROL).await;

    a.send(ClientMessage::SendInvite {
        to_uuid: hyphen(BOB.0),
        target: InviteTarget::Server {
            addr: "192.168.0.10:25565".into(),
            name: "Home".into(),
        },
    })
    .await;
    assert_eq!(a.error().await, ErrorCode::PrivateAddress);
    a.send(ClientMessage::SendInvite {
        to_uuid: hyphen(CAROL.0),
        target: InviteTarget::Server {
            addr: "play.example.net".into(),
            name: "Hub".into(),
        },
    })
    .await;
    assert_eq!(a.error().await, ErrorCode::NotFriends);
    a.send(ClientMessage::SendInvite {
        to_uuid: hyphen(BOB.0),
        target: InviteTarget::Server {
            addr: "play.example.net".into(),
            name: "Hub".into(),
        },
    })
    .await;
    let (from, target) = b
        .until(|m| match m {
            ServerMessage::InviteReceived {
                from_name, target, ..
            } => Some((from_name, target)),
            _ => None,
        })
        .await;
    assert_eq!(from, "Alice");
    assert_eq!(
        target,
        InviteTarget::Server {
            addr: "play.example.net".into(),
            name: "Hub".into()
        }
    );

    a.send(ClientMessage::CreateRelayRoom {
        world_name: "Island".into(),
        max_players: 50,
        access: RoomAccess::FriendsOnly,
    })
    .await;
    let (room_id, relay_addr, ticket) = a
        .until(|m| match m {
            ServerMessage::RelayRoomReady {
                room_id,
                relay_addr,
                ticket,
            } => Some((room_id, relay_addr, ticket)),
            _ => None,
        })
        .await;
    assert_eq!(relay_addr, "relay.test:25600");
    let t = sign::verify(&w.key.verifying_key(), &ticket, eternal_friends::now()).unwrap();
    assert_eq!(t.role, RelayRole::Host { max_guests: 8 });
    assert_eq!(t.user_uuid, hyphen(ALICE.0));

    // A friend may join a friends-only world; a stranger may not.
    b.send(ClientMessage::RequestRelayJoin {
        room_id: room_id.clone(),
    })
    .await;
    let ticket = b
        .until(|m| match m {
            ServerMessage::RelayJoinReady { ticket, .. } => Some(ticket),
            _ => None,
        })
        .await;
    let t = sign::verify(&w.key.verifying_key(), &ticket, eternal_friends::now()).unwrap();
    assert_eq!(
        (t.role, t.user_uuid.clone(), t.room_id.clone()),
        (RelayRole::Guest, hyphen(BOB.0), room_id.clone())
    );
    c.send(ClientMessage::RequestRelayJoin {
        room_id: room_id.clone(),
    })
    .await;
    assert_eq!(c.error().await, ErrorCode::Unavailable);

    // Closed worlds can't be joined.
    a.send(ClientMessage::CloseRelayRoom {
        room_id: room_id.clone(),
    })
    .await;
    b.send(ClientMessage::RequestRelayJoin { room_id }).await;
    assert_eq!(b.error().await, ErrorCode::Unavailable);
}

#[tokio::test]
async fn health_endpoint_verifies_sqlite_and_returns_ok_json() {
    let w = start().await;
    let resp = w
        .http
        .get(format!("{}/health", w.base))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body, serde_json::json!({ "ok": true }));
}

#[tokio::test]
async fn auth_challenge_and_verify_are_rate_limited_per_forwarded_ip() {
    let w = start_with_proxy(true).await;

    for _ in 0..eternal_friends::auth::CHALLENGES_PER_MINUTE {
        let resp = w
            .http
            .post(format!("{}/v1/auth/challenge", w.base))
            .header("x-forwarded-for", "203.0.113.10")
            .json(&ChallengeRequest {
                uuid: hyphen(ALICE.0),
                username: ALICE.1.into(),
            })
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
    }
    let blocked = w
        .http
        .post(format!("{}/v1/auth/challenge", w.base))
        .header("x-forwarded-for", "203.0.113.10")
        .json(&ChallengeRequest {
            uuid: hyphen(ALICE.0),
            username: ALICE.1.into(),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(blocked.status(), 429);

    let other_ip = w
        .http
        .post(format!("{}/v1/auth/challenge", w.base))
        .header("x-forwarded-for", "203.0.113.11")
        .json(&ChallengeRequest {
            uuid: hyphen(ALICE.0),
            username: ALICE.1.into(),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(other_ip.status(), 200);

    for _ in 0..eternal_friends::auth::VERIFIES_PER_MINUTE {
        let resp = w
            .http
            .post(format!("{}/v1/auth/verify", w.base))
            .header("x-forwarded-for", "203.0.113.20")
            .json(&VerifyRequest {
                username: "Alice".into(),
                server_id: "nonexistent".into(),
            })
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 401);
    }
    let blocked_verify = w
        .http
        .post(format!("{}/v1/auth/verify", w.base))
        .header("x-forwarded-for", "203.0.113.20")
        .json(&VerifyRequest {
            username: "Alice".into(),
            server_id: "nonexistent".into(),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(blocked_verify.status(), 429);

    let other_verify = w
        .http
        .post(format!("{}/v1/auth/verify", w.base))
        .header("x-forwarded-for", "203.0.113.21")
        .json(&VerifyRequest {
            username: "Alice".into(),
            server_id: "nonexistent".into(),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(other_verify.status(), 401);
}

#[tokio::test]
async fn outgoing_friend_requests_are_rate_limited_per_uuid_even_after_cancel() {
    let w = start().await;
    let mut a = w.connect(ALICE).await;
    let mut b = w.connect(BOB).await;

    for _ in 0..eternal_friends_proto::MAX_REQUESTS_PER_HOUR {
        a.send(ClientMessage::SendFriendRequest {
            username: "Bob".into(),
        })
        .await;
        assert_eq!(a.snapshot().await.2, vec!["Bob"]);
        let _ = b.snapshot().await;

        a.send(ClientMessage::CancelRequest {
            uuid: hyphen(BOB.0),
        })
        .await;
        assert!(a.snapshot().await.2.is_empty());
        let _ = b.snapshot().await;
    }

    a.send(ClientMessage::SendFriendRequest {
        username: "Bob".into(),
    })
    .await;
    assert_eq!(a.error().await, ErrorCode::RateLimited);
}

#[tokio::test]
async fn graceful_shutdown_closes_listener_and_checkpoints_wal() {
    let dir = std::env::temp_dir().join(format!(
        "eternal-friends-shutdown-test-{}",
        eternal_friends::random_hex(8)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let db_path = dir.join("friends.db");

    let key = SigningKey::from_bytes(&[7; 32]);
    let db = Db::open(&db_path).unwrap();
    db.upsert_player(&hyphen(ALICE.0), ALICE.1).unwrap();
    let app = App::new(
        db,
        Config {
            session_server: "http://127.0.0.1:1".into(),
            signing_key: key,
            relays: Vec::new(),
            trust_proxy: false,
        },
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(eternal_friends::serve_with_shutdown(listener, app, async {
        let _ = rx.await;
    }));

    let resp = reqwest::get(format!("http://{addr}/health")).await.unwrap();
    assert_eq!(resp.status(), 200);

    tx.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(5), server)
        .await
        .expect("server shuts down promptly")
        .unwrap()
        .unwrap();

    // After TRUNCATE checkpoint, WAL file (if present) should be 0 bytes.
    let wal_path = dir.join("friends.db-wal");
    if wal_path.exists() {
        assert_eq!(std::fs::metadata(&wal_path).unwrap().len(), 0);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn security_headers_and_body_size_limit_are_enforced() {
    let w = start().await;
    let resp = w
        .http
        .get(format!("{}/health", w.base))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.headers().get("x-content-type-options").unwrap(),
        "nosniff"
    );
    assert_eq!(resp.headers().get("x-frame-options").unwrap(), "DENY");
    assert_eq!(
        resp.headers().get("referrer-policy").unwrap(),
        "no-referrer"
    );
    assert_eq!(resp.headers().get("cache-control").unwrap(), "no-store");

    // Oversized JSON body (> 4 KiB) must be rejected before deserialization.
    let huge = format!("{{\"uuid\":\"{}\",\"username\":\"{}\"}}", hyphen(ALICE.0), "A".repeat(8192));
    let too_big = w
        .http
        .post(format!("{}/v1/auth/challenge", w.base))
        .header("content-type", "application/json")
        .body(huge)
        .send()
        .await
        .unwrap();
    assert_eq!(too_big.status(), 413);
}

#[tokio::test]
async fn malformed_uuid_and_control_chars_are_rejected_or_sanitized() {
    let w = start().await;
    let (mut a, mut b) = befriend(&w).await;

    a.send(ClientMessage::AcceptRequest {
        uuid: "not-a-valid-uuid".into(),
    })
    .await;
    assert_eq!(a.error().await, ErrorCode::BadMessage);

    let dirty_name = format!(" \x00Evil\r\nServer{}", "X".repeat(120));
    a.send(ClientMessage::SetPresence {
        privacy: Privacy::All,
        activity: Some(Activity::Multiplayer {
            server_name: dirty_name,
            server_addr: Some("play.eterneon.net".into()),
            joinable: true,
        }),
    })
    .await;
    let seen = b
        .until(|m| match m {
            ServerMessage::PresenceUpdate {
                activity: Some(Activity::Multiplayer { server_name, .. }),
                ..
            } => Some(server_name),
            _ => None,
        })
        .await;
    assert!(seen.len() <= 64);
    assert!(!seen.chars().any(|c| c.is_control()));
    assert!(seen.starts_with("EvilServer"));
}

#[tokio::test]
async fn websocket_per_ip_connection_cap_blocks_excess_connections() {
    let db = Db::in_memory().unwrap();
    let t = eternal_friends::now();
    let mut tokens = Vec::new();
    for i in 0..=(eternal_friends::hub::MAX_WS_PER_IP + 1) {
        let uuid = format!("00000000-0000-4000-8000-{i:012x}");
        db.upsert_player(&uuid, &format!("NatUser{i}")).unwrap();
        let tok = format!("nat-tok-{i}");
        db.add_session(&eternal_friends::auth::hash_token(&tok), &uuid, t + 3600)
            .unwrap();
        tokens.push(tok);
    }
    let app = App::new(
        db,
        Config {
            session_server: "http://127.0.0.1:1".into(),
            signing_key: SigningKey::from_bytes(&[9; 32]),
            relays: Vec::new(),
            trust_proxy: true,
        },
    );
    let listener = eternal_friends::bind_tcp("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let base_ws = format!("ws://{addr}");
    tokio::spawn(async move { eternal_friends::serve(listener, app).await.unwrap() });

    let mut held = Vec::new();
    for tok in &tokens[..eternal_friends::hub::MAX_WS_PER_IP] {
        let mut req = format!("{base_ws}/v1/ws").into_client_request().unwrap();
        req.headers_mut()
            .insert("authorization", format!("Bearer {tok}").parse().unwrap());
        req.headers_mut()
            .insert("x-forwarded-for", "198.51.100.77".parse().unwrap());
        let (ws, _) = tokio_tungstenite::connect_async(req).await.unwrap();
        held.push(ws);
    }

    // One more distinct user from the same IP must be rejected with 429.
    let mut blocked_req = format!("{base_ws}/v1/ws").into_client_request().unwrap();
    blocked_req.headers_mut().insert(
        "authorization",
        format!("Bearer {}", tokens[eternal_friends::hub::MAX_WS_PER_IP])
            .parse()
            .unwrap(),
    );
    blocked_req
        .headers_mut()
        .insert("x-forwarded-for", "198.51.100.77".parse().unwrap());
    assert!(tokio_tungstenite::connect_async(blocked_req).await.is_err());

    // A different client IP is still allowed.
    let mut other_req = format!("{base_ws}/v1/ws").into_client_request().unwrap();
    other_req.headers_mut().insert(
        "authorization",
        format!("Bearer {}", tokens[eternal_friends::hub::MAX_WS_PER_IP + 1])
            .parse()
            .unwrap(),
    );
    other_req
        .headers_mut()
        .insert("x-forwarded-for", "198.51.100.78".parse().unwrap());
    assert!(tokio_tungstenite::connect_async(other_req).await.is_ok());

    drop(held);
}

#[tokio::test]
async fn repeated_malformed_ws_frames_disconnect_the_client() {
    let w = start().await;
    let mut a = w.connect(ALICE).await;
    for _ in 0..10 {
        let _ = a.ws.send(Message::Text("not valid json {{{".into())).await;
    }
    let closed = tokio::time::timeout(Duration::from_secs(3), async {
        while let Some(item) = a.ws.next().await {
            match item {
                Ok(Message::Close(_)) | Err(_) => return true,
                _ => {}
            }
        }
        true
    })
    .await
    .unwrap_or(false);
    assert!(closed, "server must close connection after 10 bad frames");
}

#[cfg(unix)]
#[tokio::test]
async fn unix_domain_socket_serves_health_and_cleans_up_on_shutdown() {
    let dir = std::env::temp_dir().join(format!(
        "eternal-friends-uds-test-{}",
        eternal_friends::random_hex(6)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let sock_path = dir.join("friends.sock");

    let key = SigningKey::from_bytes(&[4; 32]);
    let app = App::new(
        Db::in_memory().unwrap(),
        Config {
            session_server: "http://127.0.0.1:1".into(),
            signing_key: key,
            relays: Vec::new(),
            trust_proxy: true,
        },
    );
    let listener = tokio::net::UnixListener::bind(&sock_path).unwrap();
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(eternal_friends::serve_unix_with_shutdown(
        listener,
        app,
        async {
            let _ = rx.await;
        },
    ));

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::net::UnixStream::connect(&sock_path).await.unwrap();
    stream
        .write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut resp = String::new();
    stream.read_to_string(&mut resp).await.unwrap();
    assert!(resp.starts_with("HTTP/1.1 200 OK"), "{resp}");
    assert!(resp.contains(r#"{"ok":true}"#), "{resp}");

    tx.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(5), server)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn direct_messages_enforce_e2ee_persist_paginate_and_track_unreads() {
    let w = start().await;
    let (mut a, mut b) = befriend(&w).await;
    let c = w.connect(CAROL).await;

    // Publish X25519 identity keys and verify online friend broadcast + key directory lookup.
    let key_a = IdentityKeyPair::generate().unwrap();
    let key_b = IdentityKeyPair::generate().unwrap();
    a.send(ClientMessage::SetIdentityKey {
        public_key: key_a.public_key_hex(),
    })
    .await;
    let pushed_key = b
        .until(|m| match m {
            ServerMessage::IdentityKeyUpdated { uuid, public_key } => Some((uuid, public_key)),
            _ => None,
        })
        .await;
    assert_eq!(pushed_key, (hyphen(ALICE.0), key_a.public_key_hex()));

    b.send(ClientMessage::SetIdentityKey {
        public_key: key_b.public_key_hex(),
    })
    .await;
    let _ = a
        .until(|m| matches!(m, ServerMessage::IdentityKeyUpdated { .. }).then_some(()))
        .await;

    a.send(ClientMessage::RequestIdentityKeys {
        uuids: vec![hyphen(BOB.0)],
    })
    .await;
    let fetched = a
        .until(|m| match m {
            ServerMessage::IdentityKeys { keys } => Some(keys),
            _ => None,
        })
        .await;
    assert_eq!(fetched.len(), 1);
    let bob_pub = parse_public_key_hex(&fetched[0].public_key).unwrap();
    assert_eq!(bob_pub, key_b.public_key_bytes());

    // Non-friend DM is rejected with NotFriends.
    let fake_env = encrypt_dm(&key_a, &hyphen(ALICE.0), &hyphen(CAROL.0), &bob_pub, "stranger").unwrap();
    a.send(ClientMessage::SendDirectMessage {
        to_uuid: hyphen(CAROL.0),
        text: fake_env,
        nonce: 1,
    })
    .await;
    let rej = a
        .until(|m| match m {
            ServerMessage::DirectMessageRejected { nonce, code, .. } => Some((nonce, code)),
            _ => None,
        })
        .await;
    assert_eq!(rej, (1, ErrorCode::NotFriends));

    // Plaintext DM MUST be rejected by the server (zero-knowledge enforcement!).
    a.send(ClientMessage::SendDirectMessage {
        to_uuid: hyphen(BOB.0),
        text: "unencrypted secret".into(),
        nonce: 100,
    })
    .await;
    let pt_rej = a
        .until(|m| match m {
            ServerMessage::DirectMessageRejected { nonce, code, .. } => Some((nonce, code)),
            _ => None,
        })
        .await;
    assert_eq!(pt_rej, (100, ErrorCode::BadMessage));

    // Real E2EE DM succeeds: server only sees opaque ciphertext, both Alice & Bob decrypt.
    let ct1 = encrypt_dm(&key_a, &hyphen(ALICE.0), &hyphen(BOB.0), &bob_pub, "Hello Bob!").unwrap();
    assert!(!ct1.contains("Hello Bob!"));
    a.send(ClientMessage::SendDirectMessage {
        to_uuid: hyphen(BOB.0),
        text: ct1.clone(),
        nonce: 2,
    })
    .await;
    let sent = a
        .until(|m| match m {
            ServerMessage::DirectMessageSent { message, nonce } => Some((message, nonce)),
            _ => None,
        })
        .await;
    assert_eq!(sent.1, 2);
    assert_eq!(sent.0.text, ct1);
    assert!(sent.0.sent_at > 1_000_000_000_000); // Unix ms

    let (recv_msg, from_name) = b
        .until(|m| match m {
            ServerMessage::DirectMessageReceived { message, from_name } => {
                Some((message, from_name))
            }
            _ => None,
        })
        .await;
    assert_eq!(from_name, "Alice");
    assert_eq!(recv_msg, sent.0);
    assert_eq!(
        decrypt_dm(
            &key_b,
            &recv_msg.from_uuid,
            &recv_msg.to_uuid,
            &key_a.public_key_bytes(),
            &recv_msg.text,
        )
        .unwrap(),
        "Hello Bob!"
    );

    // Second message to verify unread counts + history ordering (oldest first) + decryption.
    let ct2 = encrypt_dm(&key_a, &hyphen(ALICE.0), &hyphen(BOB.0), &bob_pub, "second").unwrap();
    a.send(ClientMessage::SendDirectMessage {
        to_uuid: hyphen(BOB.0),
        text: ct2,
        nonce: 3,
    })
    .await;
    let msg2 = a
        .until(|m| match m {
            ServerMessage::DirectMessageSent { message, nonce: 3 } => Some(message),
            _ => None,
        })
        .await;
    let _ = b
        .until(|m| matches!(m, ServerMessage::DirectMessageReceived { .. }).then_some(()))
        .await;

    b.send(ClientMessage::RequestUnreadCounts).await;
    let unread = b
        .until(|m| match m {
            ServerMessage::UnreadCounts { unread } => Some(unread),
            _ => None,
        })
        .await;
    assert_eq!(unread.len(), 1);
    assert_eq!(unread[0].from_uuid, hyphen(ALICE.0));
    assert_eq!(unread[0].count, 2);

    // Mark up to first message read -> 1 unread left.
    b.send(ClientMessage::MarkDirectRead {
        with_uuid: hyphen(ALICE.0),
        up_to: sent.0.id,
    })
    .await;
    b.send(ClientMessage::RequestUnreadCounts).await;
    let unread = b
        .until(|m| match m {
            ServerMessage::UnreadCounts { unread } => Some(unread),
            _ => None,
        })
        .await;
    assert_eq!(unread[0].count, 1);

    // History returns oldest-first ciphertext and supports cursor pagination (`before`).
    b.send(ClientMessage::RequestDirectHistory {
        with_uuid: hyphen(ALICE.0),
        before: None,
    })
    .await;
    let (hist, more) = b
        .until(|m| match m {
            ServerMessage::DirectHistory { messages, more, .. } => Some((messages, more)),
            _ => None,
        })
        .await;
    assert!(!more);
    assert_eq!(hist.len(), 2);
    assert_eq!(hist[0].id, sent.0.id);
    assert_eq!(hist[1].id, msg2.id);
    assert_eq!(
        decrypt_dm(
            &key_b,
            &hist[1].from_uuid,
            &hist[1].to_uuid,
            &key_a.public_key_bytes(),
            &hist[1].text,
        )
        .unwrap(),
        "second"
    );

    b.send(ClientMessage::RequestDirectHistory {
        with_uuid: hyphen(ALICE.0),
        before: Some(msg2.id),
    })
    .await;
    let (older, more) = b
        .until(|m| match m {
            ServerMessage::DirectHistory { messages, more, .. } => Some((messages, more)),
            _ => None,
        })
        .await;
    assert!(!more);
    assert_eq!(older.len(), 1);
    assert_eq!(older[0].id, sent.0.id);

    // Rate limiting kicks in after CHAT_MSGS_PER_10S messages.
    let spam_ct = encrypt_dm(&key_a, &hyphen(ALICE.0), &hyphen(BOB.0), &bob_pub, "spam").unwrap();
    for n in 4..=(eternal_friends::hub::CHAT_MSGS_PER_10S as u32 + 5) {
        a.send(ClientMessage::SendDirectMessage {
            to_uuid: hyphen(BOB.0),
            text: spam_ct.clone(),
            nonce: n,
        })
        .await;
    }
    let limited = a
        .until(|m| match m {
            ServerMessage::DirectMessageRejected {
                code: ErrorCode::RateLimited,
                ..
            } => Some(()),
            _ => None,
        })
        .await;
    assert_eq!(limited, ());
    drop(c);
}

#[tokio::test]
async fn group_chats_enforce_max_10_members_fanout_history_and_lifecycle() {
    let db = Db::in_memory().unwrap();
    let t = eternal_friends::now();
    // Create 12 players; player 0 is friends with players 1..=11.
    let mut tokens = Vec::new();
    let mut uuids = Vec::new();
    for i in 0..12usize {
        let uuid = format!("00000000-0000-4000-8000-{i:012x}");
        db.upsert_player(&uuid, &format!("GUser{i}")).unwrap();
        let tok = format!("g-tok-{i}");
        db.add_session(&eternal_friends::auth::hash_token(&tok), &uuid, t + 3600)
            .unwrap();
        uuids.push(uuid);
        tokens.push(tok);
    }
    for i in 1..12usize {
        db.add_friendship(&uuids[0], &uuids[i], t).unwrap();
    }
    let app = App::new(
        db,
        Config {
            session_server: "http://127.0.0.1:1".into(),
            signing_key: SigningKey::from_bytes(&[3; 32]),
            relays: Vec::new(),
            trust_proxy: false,
        },
    );
    let listener = eternal_friends::bind_tcp("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let base_ws = format!("ws://{addr}");
    tokio::spawn(async move { eternal_friends::serve(listener, app).await.unwrap() });

    let connect_one = |tok: String| {
        let base_ws = base_ws.clone();
        async move {
            let mut req = format!("{base_ws}/v1/ws").into_client_request().unwrap();
            req.headers_mut()
                .insert("authorization", format!("Bearer {tok}").parse().unwrap());
            let (ws, _) = tokio_tungstenite::connect_async(req).await.unwrap();
            let mut c = Client { ws };
            assert!(matches!(c.recv().await, ServerMessage::Snapshot { .. }));
            c
        }
    };

    let mut owner = connect_one(tokens[0].clone()).await;
    let mut member1 = connect_one(tokens[1].clone()).await;
    let mut member2 = connect_one(tokens[2].clone()).await;

    // Creating a group with 10 other friends (= 11 total) must fail with GroupFull.
    owner
        .send(ClientMessage::CreateGroup {
            name: "TooBig".into(),
            member_uuids: uuids[1..=10].to_vec(),
        })
        .await;
    assert_eq!(owner.error().await, ErrorCode::GroupFull);

    // Create a 9-member group (owner + 8 friends), then add a 10th, then verify 11th is rejected!
    owner
        .send(ClientMessage::CreateGroup {
            name: "§6Squad\nChat".into(),
            member_uuids: uuids[1..=8].to_vec(),
        })
        .await;
    let group = owner
        .until(|m| match m {
            ServerMessage::GroupUpdated { group } => Some(group),
            _ => None,
        })
        .await;
    assert_eq!(group.name, "6SquadChat");
    assert_eq!(group.members.len(), 9);
    assert_eq!(group.owner_uuid, uuids[0]);

    // Online members immediately receive GroupUpdated.
    let m1_group = member1
        .until(|m| match m {
            ServerMessage::GroupUpdated { group } => Some(group),
            _ => None,
        })
        .await;
    assert_eq!(m1_group.id, group.id);

    // Adding 10th member succeeds.
    owner
        .send(ClientMessage::AddGroupMember {
            group_id: group.id.clone(),
            uuid: uuids[9].clone(),
        })
        .await;
    let full_group = owner
        .until(|m| match m {
            ServerMessage::GroupUpdated { group } => Some(group),
            _ => None,
        })
        .await;
    assert_eq!(full_group.members.len(), 10);

    // Adding 11th member MUST fail with GroupFull!
    owner
        .send(ClientMessage::AddGroupMember {
            group_id: group.id.clone(),
            uuid: uuids[10].clone(),
        })
        .await;
    assert_eq!(owner.error().await, ErrorCode::GroupFull);

    // Plaintext group message MUST be rejected by the server.
    owner
        .send(ClientMessage::SendGroupMessage {
            group_id: group.id.clone(),
            text: "unencrypted group chat".into(),
            nonce: 8,
        })
        .await;
    let pt_grp_rej = owner
        .until(|m| match m {
            ServerMessage::GroupMessageRejected { nonce: 8, code, .. } => Some(code),
            _ => None,
        })
        .await;
    assert_eq!(pt_grp_rej, ErrorCode::BadMessage);

    // Group E2EE messaging: encrypt for all 10 members, fan-out, decrypt on both members.
    let gkeys: Vec<IdentityKeyPair> = (0..10)
        .map(|_| IdentityKeyPair::generate().unwrap())
        .collect();
    let recip_slice: Vec<(&str, [u8; 32])> = (0..10)
        .map(|i| (uuids[i].as_str(), gkeys[i].public_key_bytes()))
        .collect();
    let gct = encrypt_group(
        &gkeys[0],
        &uuids[0],
        &group.id,
        &recip_slice,
        "ready for dungeon?",
    )
    .unwrap();
    assert!(!gct.contains("ready for dungeon?"));

    owner
        .send(ClientMessage::SendGroupMessage {
            group_id: group.id.clone(),
            text: gct.clone(),
            nonce: 9,
        })
        .await;
    let sent = owner
        .until(|m| match m {
            ServerMessage::GroupMessageSent { message, nonce: 9 } => Some(message),
            _ => None,
        })
        .await;
    assert_eq!(sent.text, gct);
    assert_eq!(sent.from_name, "GUser0");

    let recv1 = member1
        .until(|m| match m {
            ServerMessage::GroupMessageReceived { message } => Some(message),
            _ => None,
        })
        .await;
    let recv2 = member2
        .until(|m| match m {
            ServerMessage::GroupMessageReceived { message } => Some(message),
            _ => None,
        })
        .await;
    assert_eq!(recv1, sent);
    assert_eq!(recv2, sent);
    assert_eq!(
        decrypt_group(
            &gkeys[1],
            &uuids[1],
            &group.id,
            &recv1.from_uuid,
            &gkeys[0].public_key_bytes(),
            &recv1.text,
        )
        .unwrap(),
        "ready for dungeon?"
    );
    assert_eq!(
        decrypt_group(
            &gkeys[2],
            &uuids[2],
            &group.id,
            &recv2.from_uuid,
            &gkeys[0].public_key_bytes(),
            &recv2.text,
        )
        .unwrap(),
        "ready for dungeon?"
    );

    member1.send(ClientMessage::RequestGroupUnreadCounts).await;
    let gunread = member1
        .until(|m| match m {
            ServerMessage::GroupUnreadCounts { unread } => Some(unread),
            _ => None,
        })
        .await;
    assert_eq!(gunread.len(), 1);
    assert_eq!(gunread[0].count, 1);

    member1
        .send(ClientMessage::MarkGroupRead {
            group_id: group.id.clone(),
            up_to: sent.id,
        })
        .await;
    member1.send(ClientMessage::RequestGroupUnreadCounts).await;
    let gunread = member1
        .until(|m| match m {
            ServerMessage::GroupUnreadCounts { unread } => Some(unread),
            _ => None,
        })
        .await;
    assert!(gunread.is_empty());

    member1
        .send(ClientMessage::RequestGroupHistory {
            group_id: group.id.clone(),
            before: None,
        })
        .await;
    let (ghist, gmore) = member1
        .until(|m| match m {
            ServerMessage::GroupHistory { messages, more, .. } => Some((messages, more)),
            _ => None,
        })
        .await;
    assert!(!gmore);
    assert_eq!(ghist, vec![sent]);

    // Rename (owner succeeds, non-owner fails).
    member1
        .send(ClientMessage::RenameGroup {
            group_id: group.id.clone(),
            name: "Hijack".into(),
        })
        .await;
    assert_eq!(member1.error().await, ErrorCode::Unavailable);

    owner
        .send(ClientMessage::RenameGroup {
            group_id: group.id.clone(),
            name: "Dungeon Crew".into(),
        })
        .await;
    let renamed = owner
        .until(|m| match m {
            ServerMessage::GroupUpdated { group } => Some(group),
            _ => None,
        })
        .await;
    assert_eq!(renamed.name, "Dungeon Crew");

    // Kick member2 -> member2 receives GroupRemoved and can no longer message the group.
    owner
        .send(ClientMessage::KickGroupMember {
            group_id: group.id.clone(),
            uuid: uuids[2].clone(),
        })
        .await;
    let kicked_gid = member2
        .until(|m| match m {
            ServerMessage::GroupRemoved { group_id } => Some(group_id),
            _ => None,
        })
        .await;
    assert_eq!(kicked_gid, group.id);
    member2
        .send(ClientMessage::SendGroupMessage {
            group_id: group.id.clone(),
            text: "still here?".into(),
            nonce: 10,
        })
        .await;
    let rejected = member2
        .until(|m| match m {
            ServerMessage::GroupMessageRejected { nonce: 10, code, .. } => Some(code),
            _ => None,
        })
        .await;
    assert_eq!(rejected, ErrorCode::NotInGroup);

    // Owner leaves -> ownership automatically transfers to earliest remaining member (`uuids[1]`).
    owner
        .send(ClientMessage::LeaveGroup {
            group_id: group.id.clone(),
        })
        .await;
    let left_gid = owner
        .until(|m| match m {
            ServerMessage::GroupRemoved { group_id } => Some(group_id),
            _ => None,
        })
        .await;
    assert_eq!(left_gid, group.id);
    let transferred = member1
        .until(|m| match m {
            ServerMessage::GroupUpdated { group } if group.owner_uuid == uuids[1] => Some(group),
            _ => None,
        })
        .await;
    assert_eq!(transferred.owner_uuid, uuids[1]);
}
