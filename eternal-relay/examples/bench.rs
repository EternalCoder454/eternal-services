//! Reproducible release-mode benchmark for `eternal-relay`.
//!
//! Measures end-to-end TCP throughput, frame rate, multi-room concurrency, and
//! Ed25519 ticket handshake rate against a live `Relay` instance:
//! 1. Small-packet tick storm (1 room, 7 guests, 256B frames — entity/PvP traffic)
//! 2. Bulk chunk burst (1 room, 4 guests, 16 KiB frames — world join / elytra)
//! 3. Multi-room concurrency storm (32 rooms x 4 guests = 160 TCP streams)
//! 4. Ed25519 handshake + replay-cache throughput (400 authenticated connects)
//!
//! Run with: `cargo run --release -p eternal-relay --example bench`

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use ed25519_dalek::SigningKey;
use eternal_friends_proto::relay::{DATA, Header, OPEN, Status};
use eternal_friends_proto::{RelayRole, RelayTicket, SignedTicket, sign};
use eternal_relay::{Config, Relay, bind_tcp, write_hello};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn make_ticket(key: &SigningKey, room_id: &str, user_id: usize, role: RelayRole) -> SignedTicket {
    sign::sign(
        key,
        RelayTicket {
            room_id: room_id.to_owned(),
            user_uuid: format!("00000000-0000-4000-8000-{user_id:012x}"),
            role,
            expires_at: now() + 3600,
        },
    )
}

async fn start_relay(key: &SigningKey) -> (SocketAddr, tokio::sync::oneshot::Sender<()>, tokio::task::JoinHandle<()>) {
    let mut cfg = Config::new(key.verifying_key());
    // Uncap room bandwidth & per-IP limits so the benchmark measures raw engine throughput.
    cfg.room_bytes_per_sec = u64::MAX / 4;
    cfg.max_rooms = 2_000;
    cfg.max_conns_per_ip = 10_000;
    cfg.max_total_conns = 16_384;
    cfg.handshakes_per_minute = 100_000;

    let relay = Relay::new(cfg);
    let listener = bind_tcp("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let handle = tokio::spawn(async move {
        let _ = relay
            .serve_with_shutdown(listener, async {
                let _ = rx.await;
            })
            .await;
    });
    (addr, tx, handle)
}

/// Opens 1 host + `num_guests` guests on `room_id`, returning the host stream,
/// guest streams, and their assigned stream IDs.
async fn setup_room(
    addr: SocketAddr,
    key: &SigningKey,
    room_id: &str,
    num_guests: usize,
    uid_base: usize,
) -> (TcpStream, Vec<(u32, TcpStream)>) {
    let mut host = TcpStream::connect(addr).await.unwrap();
    let _ = host.set_nodelay(true);
    let st = write_hello(
        &mut host,
        &make_ticket(
            key,
            room_id,
            uid_base,
            RelayRole::Host {
                max_guests: num_guests as u8,
            },
        ),
    )
    .await
    .unwrap();
    assert_eq!(st, Status::Ok);

    let mut guests = Vec::with_capacity(num_guests);
    for g in 0..num_guests {
        let mut guest = TcpStream::connect(addr).await.unwrap();
        let _ = guest.set_nodelay(true);
        let st = write_hello(
            &mut guest,
            &make_ticket(key, room_id, uid_base + 1 + g, RelayRole::Guest),
        )
        .await
        .unwrap();
        assert_eq!(st, Status::Ok);

        // Read OPEN frame on host
        let mut hb = [0u8; Header::SIZE];
        host.read_exact(&mut hb).await.unwrap();
        let h = Header::decode(hb);
        assert_eq!(h.kind, OPEN);
        assert_eq!(h.len, 0);
        guests.push((h.stream, guest));
    }

    (host, guests)
}

struct BenchSpec<'a> {
    label: &'a str,
    rooms: usize,
    guests_per_room: usize,
    iters_per_guest: usize,
    payload_bytes: usize,
    uid_offset: usize,
}

/// Benchmarks Host -> Guests multiplexed fan-out at a fixed frame payload size.
async fn bench_host_to_guests(addr: SocketAddr, key: &SigningKey, spec: BenchSpec<'_>) {
    let BenchSpec {
        label,
        rooms,
        guests_per_room,
        iters_per_guest: frames_per_guest,
        payload_bytes,
        uid_offset,
    } = spec;
    let mut room_handles = Vec::with_capacity(rooms);
    for r in 0..rooms {
        let room_id = format!("{label}-room-{r}");
        room_handles.push(
            setup_room(
                addr,
                key,
                &room_id,
                guests_per_room,
                uid_offset + r * (guests_per_room + 1),
            )
            .await,
        );
    }

    let expected_bytes_per_guest = frames_per_guest * payload_bytes;
    let payload = vec![0xA5u8; payload_bytes];

    let start = Instant::now();
    let mut join_handles = Vec::new();
    for (mut host, guests) in room_handles {
        let stream_ids: Vec<u32> = guests.iter().map(|(id, _)| *id).collect();
        for (_, mut guest) in guests {
            join_handles.push(tokio::spawn(async move {
                let mut buf = vec![0u8; 64 * 1024];
                let mut got = 0usize;
                while got < expected_bytes_per_guest {
                    let n = guest.read(&mut buf).await.unwrap();
                    assert!(n > 0, "guest EOF at {got}/{expected_bytes_per_guest}");
                    got += n;
                }
            }));
        }
        let payload = payload.clone();
        join_handles.push(tokio::spawn(async move {
            // Pre-build one round-robin batch across all guests in this room
            let mut batch = Vec::with_capacity(stream_ids.len() * (Header::SIZE + payload.len()));
            for &sid in &stream_ids {
                batch.extend_from_slice(
                    &Header {
                        kind: DATA,
                        stream: sid,
                        len: payload.len() as u32,
                    }
                    .encode(),
                );
                batch.extend_from_slice(&payload);
            }
            for _ in 0..frames_per_guest {
                host.write_all(&batch).await.unwrap();
            }
            // Keep host alive briefly until readers drain
            let _ = host.shutdown().await;
        }));
    }

    for h in join_handles {
        h.await.unwrap();
    }
    let dt = start.elapsed();
    let total_frames = rooms * guests_per_room * frames_per_guest;
    let total_bytes = total_frames * payload_bytes;
    let frames_per_sec = total_frames as f64 / dt.as_secs_f64();
    let mib_per_sec = (total_bytes as f64 / (1024.0 * 1024.0)) / dt.as_secs_f64();
    let gbps = (total_bytes as f64 * 8.0 / 1e9) / dt.as_secs_f64();
    println!(
        "RELAY_{label}: frames={frames_per_sec:.0}/s | throughput={mib_per_sec:.1} MiB/s ({gbps:.2} Gbps) | total={total_frames} frames ({:.1} MiB) in {:.1}ms",
        total_bytes as f64 / (1024.0 * 1024.0),
        dt.as_secs_f64() * 1000.0
    );
}

/// Benchmarks Guests -> Host multiplexed fan-in (all guests blasting into host).
async fn bench_guests_to_host(addr: SocketAddr, key: &SigningKey, spec: BenchSpec<'_>) {
    let BenchSpec {
        label,
        rooms,
        guests_per_room,
        iters_per_guest: chunks_per_guest,
        payload_bytes: chunk_bytes,
        uid_offset,
    } = spec;
    let mut room_handles = Vec::with_capacity(rooms);
    for r in 0..rooms {
        let room_id = format!("{label}-room-{r}");
        room_handles.push(
            setup_room(
                addr,
                key,
                &room_id,
                guests_per_room,
                uid_offset + r * (guests_per_room + 1),
            )
            .await,
        );
    }

    let expected_payload_per_room = guests_per_room * chunks_per_guest * chunk_bytes;
    let chunk = Arc::new(vec![0x5Au8; chunk_bytes]);

    let start = Instant::now();
    let mut join_handles = Vec::new();
    for (mut host, guests) in room_handles {
        join_handles.push(tokio::spawn(async move {
            let mut got_payload = 0usize;
            let mut hb = [0u8; Header::SIZE];
            let mut discard = vec![0u8; 64 * 1024];
            while got_payload < expected_payload_per_room {
                host.read_exact(&mut hb).await.unwrap();
                let h = Header::decode(hb);
                let len = h.len as usize;
                if len > discard.len() {
                    discard.resize(len, 0);
                }
                if len > 0 {
                    host.read_exact(&mut discard[..len]).await.unwrap();
                }
                if h.kind == DATA {
                    got_payload += len;
                }
            }
        }));
        for (_, mut guest) in guests {
            let chunk = Arc::clone(&chunk);
            join_handles.push(tokio::spawn(async move {
                for _ in 0..chunks_per_guest {
                    guest.write_all(&chunk).await.unwrap();
                }
                let _ = guest.shutdown().await;
            }));
        }
    }

    for h in join_handles {
        h.await.unwrap();
    }
    let dt = start.elapsed();
    let total_bytes = rooms * expected_payload_per_room;
    let mib_per_sec = (total_bytes as f64 / (1024.0 * 1024.0)) / dt.as_secs_f64();
    let gbps = (total_bytes as f64 * 8.0 / 1e9) / dt.as_secs_f64();
    println!(
        "RELAY_{label}: throughput={mib_per_sec:.1} MiB/s ({gbps:.2} Gbps) | total={:.1} MiB in {:.1}ms",
        total_bytes as f64 / (1024.0 * 1024.0),
        dt.as_secs_f64() * 1000.0
    );
}

async fn bench_handshakes(addr: SocketAddr, key: &SigningKey, pairs: usize) {
    let start = Instant::now();
    let mut tasks = Vec::with_capacity(pairs);
    for i in 0..pairs {
        let room_id = format!("hs-room-{i}");
        let host_ticket = make_ticket(
            key,
            &room_id,
            100_000 + i * 2,
            RelayRole::Host { max_guests: 4 },
        );
        let guest_ticket = make_ticket(key, &room_id, 100_000 + i * 2 + 1, RelayRole::Guest);
        tasks.push(tokio::spawn(async move {
            let mut host = TcpStream::connect(addr).await.unwrap();
            let _ = host.set_nodelay(true);
            assert_eq!(write_hello(&mut host, &host_ticket).await.unwrap(), Status::Ok);
            let mut guest = TcpStream::connect(addr).await.unwrap();
            let _ = guest.set_nodelay(true);
            assert_eq!(write_hello(&mut guest, &guest_ticket).await.unwrap(), Status::Ok);
            let _ = guest.shutdown().await;
            let _ = host.shutdown().await;
        }));
    }
    for t in tasks {
        t.await.unwrap();
    }
    let dt = start.elapsed();
    let total = pairs * 2;
    println!(
        "RELAY_HANDSHAKES: {:.0} handshakes/s ({total} Ed25519-verified connects in {:.1}ms)",
        total as f64 / dt.as_secs_f64(),
        dt.as_secs_f64() * 1000.0
    );
}

#[tokio::main]
async fn main() {
    let key = SigningKey::from_bytes(&[42u8; 32]);
    let (addr, shut_tx, srv) = start_relay(&key).await;

    // 1. Small-packet tick storm: 1 room, 7 guests, 256B frames
    bench_host_to_guests(
        addr,
        &key,
        BenchSpec {
            label: "SMALL_TICK_1X7",
            rooms: 1,
            guests_per_room: 7,
            iters_per_guest: 20_000,
            payload_bytes: 256,
            uid_offset: 1_000,
        },
    )
    .await;

    // 2. Bulk chunk burst: 1 room, 4 guests, 16 KiB frames
    bench_host_to_guests(
        addr,
        &key,
        BenchSpec {
            label: "CHUNK_BURST_1X4",
            rooms: 1,
            guests_per_room: 4,
            iters_per_guest: 2_000,
            payload_bytes: 16 * 1024,
            uid_offset: 2_000,
        },
    )
    .await;

    // 3. Guests -> Host fan-in: 4 rooms, 7 guests each, 4 KiB chunks
    bench_guests_to_host(
        addr,
        &key,
        BenchSpec {
            label: "FANIN_4X7",
            rooms: 4,
            guests_per_room: 7,
            iters_per_guest: 1_000,
            payload_bytes: 4 * 1024,
            uid_offset: 3_000,
        },
    )
    .await;

    // 4. Multi-room concurrency storm: 32 rooms x 4 guests = 160 active TCP sockets
    bench_host_to_guests(
        addr,
        &key,
        BenchSpec {
            label: "MULTI_ROOM_32X4",
            rooms: 32,
            guests_per_room: 4,
            iters_per_guest: 2_000,
            payload_bytes: 512,
            uid_offset: 10_000,
        },
    )
    .await;

    // 5. Handshake storm: 200 host+guest pairs = 400 Ed25519 handshakes
    bench_handshakes(addr, &key, 200).await;

    let _ = shut_tx.send(());
    let _ = tokio::time::timeout(Duration::from_secs(5), srv).await;
}
