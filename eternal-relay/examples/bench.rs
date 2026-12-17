//! Reproducible release-mode benchmark for `eternal-relay`.
//!
//! Measures:
//! 1. Idle CPU time with 50 rooms x 4 guests (= 200 active guest streams) over 2 seconds
//! 2. Sustained guest <-> host throughput (MB/s) across 8 active rooms
//!
//! Run with: `cargo run --release -p eternal-relay --example bench`

use std::sync::Arc;
use std::time::{Duration, Instant};

use ed25519_dalek::SigningKey;
use eternal_friends_proto::relay::{DATA, Header, OPEN, Status};
use eternal_friends_proto::{RelayRole, RelayTicket, sign};
use eternal_relay::{Config, Relay, write_hello};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// Process CPU time (user + sys) in milliseconds from `/proc/self/stat`.
fn proc_cpu_ms() -> u64 {
    let s = std::fs::read_to_string("/proc/self/stat").unwrap_or_default();
    let after_comm = s.rsplit(')').next().unwrap_or("");
    let fields: Vec<&str> = after_comm.split_whitespace().collect();
    // utime = index 11, stime = index 12 after ') '
    let utime: u64 = fields.get(11).and_then(|v| v.parse().ok()).unwrap_or(0);
    let stime: u64 = fields.get(12).and_then(|v| v.parse().ok()).unwrap_or(0);
    // Linux USER_HZ is 100 -> 10 ms per tick
    (utime + stime) * 10
}

#[tokio::main]
async fn main() {
    let key = SigningKey::from_bytes(&[5; 32]);
    let mut cfg = Config::new(key.verifying_key());
    // High per-room cap & loopback IP caps so we measure pure relay forwarding overhead
    cfg.room_bytes_per_sec = 512 * 1024 * 1024;
    cfg.max_conns_per_ip = 1024;
    cfg.handshakes_per_minute = 10_000;
    let relay = Relay::new(cfg);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let (shut_tx, shut_rx) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(Arc::clone(&relay).serve_with_shutdown(listener, async {
        let _ = shut_rx.await;
    }));

    // 1. Idle CPU with 50 rooms x 4 guests = 200 active guest streams
    let n_rooms = 50usize;
    let guests_per_room = 4usize;
    let mut hosts = Vec::with_capacity(n_rooms);
    let mut guests = Vec::with_capacity(n_rooms * guests_per_room);

    for r in 0..n_rooms {
        let room_id = format!("idle-room-{r:04}");
        let ht = sign::sign(
            &key,
            RelayTicket {
                room_id: room_id.clone(),
                user_uuid: format!("host-{r}"),
                role: RelayRole::Host { max_guests: 8 },
                expires_at: now() + 120,
            },
        );
        let mut h = TcpStream::connect(&addr).await.unwrap();
        assert_eq!(write_hello(&mut h, &ht).await.unwrap(), Status::Ok);
        for g in 0..guests_per_room {
            let gt = sign::sign(
                &key,
                RelayTicket {
                    room_id: room_id.clone(),
                    user_uuid: format!("guest-{r}-{g}"),
                    role: RelayRole::Guest,
                    expires_at: now() + 120,
                },
            );
            let mut gs = TcpStream::connect(&addr).await.unwrap();
            assert_eq!(write_hello(&mut gs, &gt).await.unwrap(), Status::Ok);
            // Read OPEN header on host
            let mut hb = [0u8; Header::SIZE];
            h.read_exact(&mut hb).await.unwrap();
            assert_eq!(Header::decode(hb).kind, OPEN);
            guests.push(gs);
        }
        hosts.push(h);
    }

    let cpu_before = proc_cpu_ms();
    tokio::time::sleep(Duration::from_secs(2)).await;
    let cpu_after = proc_cpu_ms();
    let idle_cpu_ms = cpu_after.saturating_sub(cpu_before);

    drop(guests);
    drop(hosts);
    tokio::time::sleep(Duration::from_millis(50)).await;

    // 2. Sustained throughput across 8 parallel rooms (each guest sends 8 MiB -> host echoes? No, guest -> host 16 MiB each = 128 MiB total)
    let tp_rooms = 8usize;
    let bytes_per_room = 16 * 1024 * 1024usize;
    let chunk = vec![0xABu8; 16 * 1024];

    let start = Instant::now();
    let mut tasks = Vec::with_capacity(tp_rooms);
    for r in 0..tp_rooms {
        let addr = addr.clone();
        let key = key.clone();
        let chunk = chunk.clone();
        tasks.push(tokio::spawn(async move {
            let room_id = format!("tp-room-{r:04}");
            let ht = sign::sign(
                &key,
                RelayTicket {
                    room_id: room_id.clone(),
                    user_uuid: format!("h-{r}"),
                    role: RelayRole::Host { max_guests: 2 },
                    expires_at: now() + 120,
                },
            );
            let mut host = TcpStream::connect(&addr).await.unwrap();
            assert_eq!(write_hello(&mut host, &ht).await.unwrap(), Status::Ok);

            let gt = sign::sign(
                &key,
                RelayTicket {
                    room_id,
                    user_uuid: format!("g-{r}"),
                    role: RelayRole::Guest,
                    expires_at: now() + 120,
                },
            );
            let mut guest = TcpStream::connect(&addr).await.unwrap();
            assert_eq!(write_hello(&mut guest, &gt).await.unwrap(), Status::Ok);

            let writer = tokio::spawn(async move {
                let mut sent = 0usize;
                while sent < bytes_per_room {
                    guest.write_all(&chunk).await.unwrap();
                    sent += chunk.len();
                }
                let _ = guest.shutdown().await;
            });

            let mut received = 0usize;
            let mut buf = vec![0u8; 64 * 1024];
            while received < bytes_per_room {
                let mut hb = [0u8; Header::SIZE];
                host.read_exact(&mut hb).await.unwrap();
                let h = Header::decode(hb);
                let len = h.len as usize;
                if buf.len() < len {
                    buf.resize(len, 0);
                }
                host.read_exact(&mut buf[..len]).await.unwrap();
                if h.kind == DATA {
                    received += len;
                }
            }
            writer.await.unwrap();
        }));
    }
    for t in tasks {
        t.await.unwrap();
    }
    let tp_dt = start.elapsed();
    let total_mib = (tp_rooms * bytes_per_room) as f64 / (1024.0 * 1024.0);
    let mib_s = total_mib / tp_dt.as_secs_f64();

    println!(
        "RELAY_BENCH: idle_cpu_2s ({n_rooms} rooms x {guests_per_room} guests)={idle_cpu_ms} ms | throughput ({tp_rooms} rooms, {total_mib:.0} MiB)={mib_s:.1} MiB/s ({:.0}ms)",
        tp_dt.as_secs_f64() * 1000.0
    );

    let _ = shut_tx.send(());
    let _ = server.await;
}
