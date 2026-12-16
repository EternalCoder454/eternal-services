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
            trust_proxy: false,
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
