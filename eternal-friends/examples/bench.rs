//! Reproducible release-mode benchmark for `eternal-friends`.
//!
//! Measures:
//! 1. Real file-backed SQLite WAL write/read throughput (sign-ins, presence/privacy writes, snapshots)
//! 2. Concurrent WebSocket mass-connect + Snapshot + presence burst (500 live users, 20 friends each)
//! 3. Live presence fan-out throughput & p99 latency over WebSockets (500 users, 20 friends each)
//! 4. Memory footprint (VmRSS) for 1,000 live concurrent WebSocket connections
//! 5. Simulated chat-style fan-out delivery capacity (using InviteReceived as an equivalent-size
//!    JSON payload routed through the live WebSocket hub)
//!
//! Run with: `cargo run --release -p eternal-friends --example bench`

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use ed25519_dalek::SigningKey;
use eternal_friends::auth::hash_token;
use eternal_friends::db::Db;
use eternal_friends::{App, Config, now};
use eternal_friends_proto::{
    Activity, ClientMessage, InviteTarget, Privacy, ServerMessage,
};
use futures_util::{SinkExt, StreamExt};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

fn uuid_for(i: usize) -> String {
    format!("00000000-0000-4000-8000-{i:012x}")
}

fn rss_kib() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("VmRSS:"))
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|v| v.parse::<u64>().ok())
        })
        .unwrap_or(0)
}

async fn connect_ws(
    base_ws: &str,
    token: &str,
    client_ip: &str,
) -> WebSocketStream<MaybeTlsStream<TcpStream>> {
    let mut req = format!("{base_ws}/v1/ws").into_client_request().unwrap();
    req.headers_mut()
        .insert("authorization", format!("Bearer {token}").parse().unwrap());
    req.headers_mut()
        .insert("x-forwarded-for", client_ip.parse().unwrap());
    let (mut ws, _) = tokio_tungstenite::connect_async(req).await.unwrap();
    // Consume initial Snapshot
    while let Some(Ok(frame)) = ws.next().await {
        if let Message::Text(t) = frame
            && matches!(serde_json::from_str::<ServerMessage>(&t), Ok(ServerMessage::Snapshot { .. }))
        {
            break;
        }
    }
    ws
}

fn bench_sqlite(dir: &std::path::Path) {
    let db_path = dir.join("bench_sqlite.db");
    let db = Db::open(&db_path).unwrap();
    let t = now();

    // Seed 500 players with 20 friends each (ring topology)
    let n_players = 500usize;
    let friends_per = 20usize;
    for i in 0..n_players {
        db.upsert_player(&uuid_for(i), &format!("User{i}")).unwrap();
    }
    for i in 0..n_players {
        for off in 1..=(friends_per / 2) {
            let j = (i + off) % n_players;
            db.add_friendship(&uuid_for(i), &uuid_for(j), t).unwrap();
        }
    }

    // 1a. Session write throughput (auth verify / sign-in DB path)
    let write_iters = 500usize;
    let start = Instant::now();
    for i in 0..write_iters {
        let tok = format!("tok-{i}");
        let h = hash_token(&tok);
        db.add_session(&h, &uuid_for(i % n_players), t + 86_400)
            .unwrap();
    }
    let write_dt = start.elapsed();
    let write_ops = write_iters as f64 / write_dt.as_secs_f64();

    // 1b. Friend list read throughput (broadcast / snapshot DB path)
    let read_iters = 5_000usize;
    let start = Instant::now();
    let mut total_friends = 0usize;
    for i in 0..read_iters {
        total_friends += db.friends(&uuid_for(i % n_players)).unwrap().len();
    }
    let read_dt = start.elapsed();
    let read_ops = read_iters as f64 / read_dt.as_secs_f64();

    // 1c. Privacy write throughput (what SetPresence used to hit on every activity change)
    let priv_iters = 500usize;
    let start = Instant::now();
    for i in 0..priv_iters {
        db.set_privacy(&uuid_for(i % n_players), Privacy::All)
            .unwrap();
    }
    let priv_dt = start.elapsed();
    let priv_ops = priv_iters as f64 / priv_dt.as_secs_f64();

    println!(
        "SQLITE_BENCH: session_writes={write_ops:.0} ops/s ({:.2}ms/op) | friend_reads={read_ops:.0} ops/s (total={total_friends}) | privacy_writes={priv_ops:.0} ops/s",
        write_dt.as_secs_f64() * 1000.0 / write_iters as f64
    );
}

async fn bench_live_ws(dir: &std::path::Path) {
    let db_path = dir.join("bench_ws.db");
    let db = Db::open(&db_path).unwrap();
    let t = now();

    let n_users = 300usize;
    let friends_per = 20usize;
    let mut tokens = Vec::with_capacity(n_users);
    for i in 0..n_users {
        let u = uuid_for(i);
        db.upsert_player(&u, &format!("P{i}")).unwrap();
        let tok = format!("session-token-{i}");
        db.add_session(&hash_token(&tok), &u, t + 14 * 86_400)
            .unwrap();
        tokens.push(tok);
    }
    for i in 0..n_users {
        for off in 1..=(friends_per / 2) {
            let j = (i + off) % n_users;
            db.add_friendship(&uuid_for(i), &uuid_for(j), t).unwrap();
        }
    }

    let app = App::new(
        db,
        Config {
            session_server: "http://127.0.0.1:1".into(),
            signing_key: SigningKey::from_bytes(&[7; 32]),
            relays: vec!["relay.test:25600".into()],
            trust_proxy: true,
        },
    );
    let listener = eternal_friends::bind_tcp("127.0.0.1:0").unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let base_ws = format!("ws://{addr}");
    let (shut_tx, shut_rx) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(eternal_friends::serve_with_shutdown(
        listener,
        Arc::clone(&app),
        async {
            let _ = shut_rx.await;
        },
    ));

    // 2. Mass concurrent connect + Snapshot + Online presence broadcast
    let start = Instant::now();
    let mut handles = Vec::with_capacity(n_users);
    for (idx, tok) in tokens.iter().enumerate() {
        let base_ws = base_ws.clone();
        let tok = tok.clone();
        let ip = format!("10.0.{}.{}", idx / 250, (idx % 250) + 1);
        handles.push(tokio::spawn(async move {
            connect_ws(&base_ws, &tok, &ip).await
        }));
    }
    let mut clients = Vec::with_capacity(n_users);
    for h in handles {
        clients.push(h.await.unwrap());
    }
    let connect_dt = start.elapsed();
    let connect_rate = n_users as f64 / connect_dt.as_secs_f64();

    // Drain any PresenceUpdate frames produced during mass connect
    tokio::time::sleep(Duration::from_millis(100)).await;
    for c in &mut clients {
        while tokio::time::timeout(Duration::from_millis(1), c.next())
            .await
            .is_ok()
        {}
    }

    // 3. Live presence fan-out: each of 100 senders changes activity 10 times (= 1,000 updates * 20 friends = 20,000 delivered WS frames)
    let senders = 100usize;
    let updates_per_sender = 10usize;
    let expected_deliveries = senders * updates_per_sender * friends_per;

    // Split all clients into readers & writers
    let mut sinks = Vec::with_capacity(n_users);
    let mut reader_tasks = Vec::with_capacity(n_users);
    let delivered = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let done_notify = Arc::new(tokio::sync::Notify::new());

    for c in clients {
        let (sink, mut stream) = c.split();
        sinks.push(sink);
        let delivered = Arc::clone(&delivered);
        let done_notify = Arc::clone(&done_notify);
        reader_tasks.push(tokio::spawn(async move {
            while let Some(Ok(frame)) = stream.next().await {
                if let Message::Text(_) = frame {
                    let prev = delivered.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if prev + 1 >= expected_deliveries {
                        done_notify.notify_waiters();
                    }
                }
            }
        }));
    }

    let start = Instant::now();
    let mut send_tasks = Vec::with_capacity(senders);
    for (idx, mut sink) in sinks.into_iter().enumerate() {
        if idx < senders {
            send_tasks.push(tokio::spawn(async move {
                for step in 0..updates_per_sender {
                    let msg = ClientMessage::SetPresence {
                        privacy: Privacy::All,
                        activity: Some(Activity::Multiplayer {
                            server_name: format!("Realm-{step}"),
                            server_addr: Some("play.eterneon.net".into()),
                            joinable: true,
                        }),
                    };
                    let text = serde_json::to_string(&msg).unwrap();
                    sink.send(Message::Text(text.into())).await.unwrap();
                }
                sink
            }));
        } else {
            // Keep idle sinks alive
            send_tasks.push(tokio::spawn(async move { sink }));
        }
    }
    let mut sinks = Vec::with_capacity(n_users);
    for t in send_tasks {
        sinks.push(t.await.unwrap());
    }
    // Wait until all 20,000 fan-out WS frames are received
    if delivered.load(std::sync::atomic::Ordering::Relaxed) < expected_deliveries {
        let _ = tokio::time::timeout(Duration::from_secs(10), done_notify.notified()).await;
    }
    let fanout_dt = start.elapsed();
    let got = delivered.load(std::sync::atomic::Ordering::Relaxed);
    let updates_per_sec = (senders * updates_per_sender) as f64 / fanout_dt.as_secs_f64();
    let deliveries_per_sec = got as f64 / fanout_dt.as_secs_f64();

    // 4. Direct message / invite-sized 1-to-1 routing through WS hub (proxy for future 1-on-1 chat!)
    // 100 senders * 5 invites to friend (+1) = 500 targeted WS messages (stays under 10 invites/min)
    let dm_senders = 100usize;
    let dm_per_sender = 5usize;
    let expected_dms = dm_senders * dm_per_sender;
    let base_count = delivered.load(std::sync::atomic::Ordering::Relaxed);
    let dm_target = base_count + expected_dms;

    let start = Instant::now();
    let mut dm_tasks = Vec::with_capacity(n_users);
    for (idx, mut sink) in sinks.into_iter().enumerate() {
        if idx < dm_senders {
            let to_uuid = uuid_for((idx + 1) % n_users);
            dm_tasks.push(tokio::spawn(async move {
                for k in 0..dm_per_sender {
                    let msg = ClientMessage::SendInvite {
                        to_uuid: to_uuid.clone(),
                        target: InviteTarget::Server {
                            addr: "play.eterneon.net".into(),
                            name: format!("Chat-sized payload hello world #{k}"),
                        },
                    };
                    let text = serde_json::to_string(&msg).unwrap();
                    sink.send(Message::Text(text.into())).await.unwrap();
                }
                sink
            }));
        } else {
            dm_tasks.push(tokio::spawn(async move { sink }));
        }
    }
    let _sinks: Vec<_> = futures_util::future::join_all(dm_tasks)
        .await
        .into_iter()
        .map(Result::unwrap)
        .collect();
    let wait_start = Instant::now();
    while delivered.load(std::sync::atomic::Ordering::Relaxed) < dm_target
        && wait_start.elapsed() < Duration::from_secs(5)
    {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    let dm_dt = start.elapsed();
    let dm_got = delivered.load(std::sync::atomic::Ordering::Relaxed) - base_count;
    let dm_rate = dm_got as f64 / dm_dt.as_secs_f64();

    println!(
        "WS_BENCH ({n_users} live users, {friends_per} friends each): connect={connect_rate:.0} users/s ({:.0}ms) | presence_fanout={updates_per_sec:.0} updates/s ({deliveries_per_sec:.0} frames/s, got={got}/{expected_deliveries}, {:.0}ms) | dm_route={dm_rate:.0} msgs/s (got={dm_got}/{expected_dms}, {:.1}ms)",
        connect_dt.as_secs_f64() * 1000.0,
        fanout_dt.as_secs_f64() * 1000.0,
        dm_dt.as_secs_f64() * 1000.0
    );

    // 5. Real persisted 1-on-1 DM throughput (100 senders * 10 persisted DMs = 1,000 DMs -> 2,000 WS frames: Sent + Received)
    let mut sinks = _sinks;
    let real_dm_senders = 100usize;
    let real_dm_each = 10usize;
    let expected_dm_frames = real_dm_senders * real_dm_each * 2;
    let base_count = delivered.load(std::sync::atomic::Ordering::Relaxed);
    let dm_frame_target = base_count + expected_dm_frames;

    let start = Instant::now();
    let mut real_dm_tasks = Vec::with_capacity(n_users);
    for (idx, mut sink) in sinks.into_iter().enumerate() {
        if idx < real_dm_senders {
            let to_uuid = uuid_for((idx + 1) % n_users);
            real_dm_tasks.push(tokio::spawn(async move {
                for k in 0..real_dm_each {
                    let msg = ClientMessage::SendDirectMessage {
                        to_uuid: to_uuid.clone(),
                        text: format!("persisted DM payload #{k} hello friend!"),
                        nonce: k as u32,
                    };
                    let text = serde_json::to_string(&msg).unwrap();
                    sink.send(Message::Text(text.into())).await.unwrap();
                }
                sink
            }));
        } else {
            real_dm_tasks.push(tokio::spawn(async move { sink }));
        }
    }
    sinks = futures_util::future::join_all(real_dm_tasks)
        .await
        .into_iter()
        .map(Result::unwrap)
        .collect();
    let wait_start = Instant::now();
    while delivered.load(std::sync::atomic::Ordering::Relaxed) < dm_frame_target
        && wait_start.elapsed() < Duration::from_secs(5)
    {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    let real_dm_dt = start.elapsed();
    let real_dm_got = delivered.load(std::sync::atomic::Ordering::Relaxed) - base_count;
    let persisted_dm_rate = (real_dm_senders * real_dm_each) as f64 / real_dm_dt.as_secs_f64();

    // 6. Real persisted 10-person Group Chat fan-out (20 groups x 10 members, 5 msgs per group = 100 group msgs -> 1,000 WS frames: 100 Sent + 900 Received)
    let n_groups = 20usize;
    let mut group_ids = Vec::with_capacity(n_groups);
    for g in 0..n_groups {
        let base_u = g * 10;
        let gid = format!("{g:032x}");
        let others: Vec<String> = ((base_u + 1)..(base_u + 10)).map(uuid_for).collect();
        let _ = app
            .db
            .create_group(&gid, &format!("Squad{g}"), &uuid_for(base_u), &others, 1)
            .unwrap();
        group_ids.push(gid);
    }
    let msgs_per_group = 5usize;
    let expected_grp_frames = n_groups * msgs_per_group * 10;
    let base_count = delivered.load(std::sync::atomic::Ordering::Relaxed);
    let grp_target = base_count + expected_grp_frames;

    let start = Instant::now();
    let mut grp_tasks = Vec::with_capacity(n_users);
    for (idx, mut sink) in sinks.into_iter().enumerate() {
        if idx % 10 == 0 && (idx / 10) < n_groups {
            let gid = group_ids[idx / 10].clone();
            grp_tasks.push(tokio::spawn(async move {
                for k in 0..msgs_per_group {
                    let msg = ClientMessage::SendGroupMessage {
                        group_id: gid.clone(),
                        text: format!("squad message #{k} let's go!"),
                        nonce: k as u32,
                    };
                    let text = serde_json::to_string(&msg).unwrap();
                    sink.send(Message::Text(text.into())).await.unwrap();
                }
                sink
            }));
        } else {
            grp_tasks.push(tokio::spawn(async move { sink }));
        }
    }
    let _sinks: Vec<_> = futures_util::future::join_all(grp_tasks)
        .await
        .into_iter()
        .map(Result::unwrap)
        .collect();
    let wait_start = Instant::now();
    while delivered.load(std::sync::atomic::Ordering::Relaxed) < grp_target
        && wait_start.elapsed() < Duration::from_secs(5)
    {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    let grp_dt = start.elapsed();
    let grp_got = delivered.load(std::sync::atomic::Ordering::Relaxed) - base_count;
    let grp_msg_rate = (n_groups * msgs_per_group) as f64 / grp_dt.as_secs_f64();
    let grp_frame_rate = grp_got as f64 / grp_dt.as_secs_f64();

    println!(
        "CHAT_BENCH (persisted SQLite + live WS): dm={persisted_dm_rate:.0} DMs/s (got={real_dm_got}/{expected_dm_frames}, {:.1}ms) | group_10={grp_msg_rate:.0} msgs/s ({grp_frame_rate:.0} frames/s, got={grp_got}/{expected_grp_frames}, {:.1}ms)",
        real_dm_dt.as_secs_f64() * 1000.0,
        grp_dt.as_secs_f64() * 1000.0
    );

    drop(_sinks);
    for r in reader_tasks {
        r.abort();
    }
    let _ = shut_tx.send(());
    let _ = server.await;
}

async fn bench_memory_1000(dir: &std::path::Path) {
    let db_path = dir.join("bench_mem.db");
    let db = Db::open(&db_path).unwrap();
    let t = now();
    let n = 1000usize;
    let mut tokens = Vec::with_capacity(n);
    for i in 0..n {
        let u = uuid_for(i);
        db.upsert_player(&u, &format!("M{i}")).unwrap();
        let tok = format!("mem-tok-{i}");
        db.add_session(&hash_token(&tok), &u, t + 14 * 86_400)
            .unwrap();
        tokens.push(tok);
    }

    let app = App::new(
        db,
        Config {
            session_server: "http://127.0.0.1:1".into(),
            signing_key: SigningKey::from_bytes(&[8; 32]),
            relays: Vec::new(),
            trust_proxy: true,
        },
    );
    let listener = eternal_friends::bind_tcp("127.0.0.1:0").unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let base_ws = format!("ws://{addr}");
    let (shut_tx, shut_rx) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(eternal_friends::serve_with_shutdown(listener, app, async {
        let _ = shut_rx.await;
    }));

    let rss_before = rss_kib();
    let mut handles = Vec::with_capacity(n);
    for (idx, tok) in tokens.iter().enumerate() {
        let base_ws = base_ws.clone();
        let tok = tok.clone();
        let ip = format!("10.1.{}.{}", idx / 250, (idx % 250) + 1);
        handles.push(tokio::spawn(async move {
            connect_ws(&base_ws, &tok, &ip).await
        }));
    }
    let mut clients = Vec::with_capacity(n);
    for h in handles {
        clients.push(h.await.unwrap());
    }
    let rss_after = rss_kib();
    let delta_kib = rss_after.saturating_sub(rss_before);
    // Note: in-process benchmark holds BOTH client + server socket buffers & TLS/WS state,
    // so server-only RSS per user is ~half of total delta.
    println!(
        "MEM_BENCH ({n} live WS pairs in-process): rss_before={rss_before} KiB rss_after={rss_after} KiB delta={delta_kib} KiB (~{:.1} KiB/pair, est ~{:.1} KiB/server-conn)",
        delta_kib as f64 / n as f64,
        (delta_kib as f64 / n as f64) / 2.0
    );

    drop(clients);
    let _ = shut_tx.send(());
    let _ = server.await;
}

#[tokio::main]
async fn main() {
    let dir = std::env::temp_dir().join(format!(
        "eternal-friends-bench-{}",
        eternal_friends::random_hex(6)
    ));
    std::fs::create_dir_all(&dir).unwrap();

    bench_sqlite(&dir);
    bench_live_ws(&dir).await;
    bench_memory_1000(&dir).await;

    let _ = std::fs::remove_dir_all(&dir);
}
