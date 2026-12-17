//! Reproducible release-mode benchmark for `eternal-telemetry`.
//!
//! Measures:
//! 1. Validation & crash-signature CPU throughput (small hardware/perf + 64 KiB crash reports)
//! 2. Concurrent HTTP `POST /v1/events` ingestion + real file-backed SQLite WAL persistence
//! 3. `GET /v1/admin/summary` latency & throughput (after writes + repeated reads)
//!
//! Run with: `cargo run --release -p eternal-telemetry --example bench`

use std::sync::Arc;
use std::time::{Duration, Instant};

use eternal_telemetry::db::Db;
use eternal_telemetry::limits::RateLimits;
use eternal_telemetry::validate::parse_and_validate;
use eternal_telemetry::{App, Config, bind_tcp, serve_with_shutdown};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

const ADMIN_TOKEN: &str = "bench-admin-token-secret";

fn make_perf_json(idx: usize) -> String {
    format!(
        r#"{{"schema":1,"install_id":"00000000-0000-4000-8000-{idx:012x}","client_version":"0.1.0","build":"release","os":"linux","arch":"x86_64","kind":"performance","sent_at":1765900000,"data":{{"minutes":14.5,"frames":104400,"avg_fps":120.0,"low1_fps":72.0,"peak_ram_mb":1120,"resolution":[2560,1440],"render_distance":16,"shader_pack":false,"distant_terrain":true,"mode":"multiplayer"}}}}"#
    )
}

fn make_hw_json(idx: usize) -> String {
    format!(
        r#"{{"schema":1,"install_id":"00000000-0000-4000-8000-{idx:012x}","client_version":"0.1.0","build":"release","os":"linux","arch":"x86_64","kind":"hardware","sent_at":1765900000,"data":{{"os_version":"Fedora Linux 45","cpu":"AMD Ryzen 7 9800X3D","cpu_threads":16,"ram_mb":32768,"gpu":"AMD Radeon RX 7900 XTX","gpu_vendor":"AMD","gpu_driver":"Vulkan 1.3.296","vram_mb":24576,"display":[3840,2160],"refresh_hz":144}}}}"#
    )
}

fn make_crash_json(idx: usize, report_kb: usize) -> String {
    let report = "stack frame at eternal_render::chunk::mesh+0x1234abcd\n".repeat((report_kb * 1024) / 54);
    serde_json::json!({
        "schema": 1,
        "install_id": format!("00000000-0000-4000-8000-{idx:012x}"),
        "client_version": "0.1.0",
        "build": "release",
        "os": "linux",
        "arch": "x86_64",
        "kind": "crash",
        "sent_at": 1765900000u64,
        "data": {
            "file": format!("crash-2026-12-16_18.30.{:02}-client.txt", idx % 60),
            "summary": format!("thread 'worker-{}' panicked at src/chunk.rs:{}:19: index out of bounds at 0x{:012x}", idx % 16, 100 + (idx % 50), 0x7fff00000000u64 + idx as u64),
            "report": report,
        }
    })
    .to_string()
}

fn bench_validation() {
    let perf = make_perf_json(1);
    let crash_64k = make_crash_json(1, 64);

    let iters = 50_000usize;
    let start = Instant::now();
    for _ in 0..iters {
        let ev = parse_and_validate(perf.as_bytes()).unwrap();
        std::hint::black_box(ev);
    }
    let dt = start.elapsed();
    let perf_rate = iters as f64 / dt.as_secs_f64();

    let crash_iters = 5_000usize;
    let start = Instant::now();
    for _ in 0..crash_iters {
        let ev = parse_and_validate(crash_64k.as_bytes()).unwrap();
        std::hint::black_box(ev);
    }
    let dt = start.elapsed();
    let crash_rate = crash_iters as f64 / dt.as_secs_f64();

    println!(
        "TELEMETRY_VALIDATE: perf={perf_rate:.0} events/s | crash_64k={crash_rate:.0} events/s ({:.1} MiB/s)",
        (crash_iters * crash_64k.len()) as f64 / (1024.0 * 1024.0) / dt.as_secs_f64()
    );
}

/// Sends `count` HTTP/1.1 keep-alive POST requests on a single TCP connection.
async fn post_keepalive_burst(
    addr: std::net::SocketAddr,
    payloads: Arc<Vec<Vec<u8>>>,
    start_idx: usize,
    count: usize,
) {
    let mut sock = TcpStream::connect(addr).await.unwrap();
    let _ = sock.set_nodelay(true);
    let mut resp_buf = [0u8; 512];
    for i in 0..count {
        let req = &payloads[(start_idx + i) % payloads.len()];
        sock.write_all(req).await.unwrap();
        // Read until "\r\n\r\n" (204 No Content has no body)
        let mut filled = 0usize;
        loop {
            let n = sock.read(&mut resp_buf[filled..]).await.unwrap();
            assert!(n > 0, "unexpected EOF");
            filled += n;
            if resp_buf[..filled].windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        assert!(resp_buf[..filled].starts_with(b"HTTP/1.1 204"));
    }
}

async fn get_summary_once(addr: std::net::SocketAddr) -> usize {
    let mut sock = TcpStream::connect(addr).await.unwrap();
    let _ = sock.set_nodelay(true);
    let req = format!(
        "GET /v1/admin/summary HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {ADMIN_TOKEN}\r\nConnection: close\r\n\r\n"
    );
    sock.write_all(req.as_bytes()).await.unwrap();
    let mut out = Vec::with_capacity(16 * 1024);
    sock.read_to_end(&mut out).await.unwrap();
    assert!(out.starts_with(b"HTTP/1.1 200"));
    out.len()
}

#[tokio::main]
async fn main() {
    bench_validation();

    let dir = std::env::temp_dir().join(format!(
        "eternal-telemetry-bench-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let db_path = dir.join("bench.db");
    let db = Db::open(&db_path).unwrap();

    let app = App::new(
        db,
        Config {
            admin_token_hash: Some(Config::hash_token(ADMIN_TOKEN)),
            trust_proxy: true,
            rate_limits: RateLimits {
                events_per_install_hour: 100_000,
                crashes_per_install_day: 100_000,
                global_events_per_hour: 1_000_000,
            },
            max_conns_per_ip: 1024,
            max_total_conns: 4096,
        },
    );

    let listener = bind_tcp("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (shut_tx, shut_rx) = tokio::sync::oneshot::channel::<()>();
    let srv = tokio::spawn(serve_with_shutdown(listener, Arc::clone(&app), async {
        let _ = shut_rx.await;
    }));

    // Pre-build 2,000 mixed HTTP POST requests (45% perf, 45% hw, 10% 4KiB crash)
    let mut reqs = Vec::with_capacity(2000);
    for i in 0..2000usize {
        let body = match i % 10 {
            0 => make_crash_json(i, 4),
            1..=5 => make_perf_json(i),
            _ => make_hw_json(i),
        };
        let http = format!(
            "POST /v1/events HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nX-Forwarded-For: 198.51.{}.{}\r\nConnection: keep-alive\r\n\r\n{}",
            body.len(),
            (i / 250) + 1,
            (i % 250) + 1,
            body
        );
        reqs.push(http.into_bytes());
    }
    let reqs = Arc::new(reqs);

    // 1. Concurrent HTTP + persisted SQLite WAL ingestion: 64 workers x 100 events = 6,400 events
    let workers = 64usize;
    let per_worker = 100usize;
    let total_events = workers * per_worker;
    let start = Instant::now();
    let mut handles = Vec::with_capacity(workers);
    for w in 0..workers {
        handles.push(tokio::spawn(post_keepalive_burst(
            addr,
            Arc::clone(&reqs),
            w * per_worker,
            per_worker,
        )));
    }
    for h in handles {
        h.await.unwrap();
    }
    let dt = start.elapsed();
    let ingest_rate = total_events as f64 / dt.as_secs_f64();
    println!(
        "TELEMETRY_INGEST ({workers} workers, {total_events} persisted SQLite events): {ingest_rate:.0} events/s ({:.1}ms)",
        dt.as_secs_f64() * 1000.0
    );

    // 2. Admin summary latency (cold after writes + 20x repeated reads)
    let start = Instant::now();
    let bytes = get_summary_once(addr).await;
    let cold_ms = start.elapsed().as_secs_f64() * 1000.0;

    let repeats = 20usize;
    let start = Instant::now();
    for _ in 0..repeats {
        let _ = get_summary_once(addr).await;
    }
    let warm_dt = start.elapsed();
    let warm_rps = repeats as f64 / warm_dt.as_secs_f64();
    println!(
        "TELEMETRY_SUMMARY ({bytes} B JSON): cold={cold_ms:.2}ms | warm={warm_rps:.0} req/s ({:.2}ms/req)",
        warm_dt.as_secs_f64() * 1000.0 / repeats as f64
    );

    let _ = shut_tx.send(());
    let _ = tokio::time::timeout(Duration::from_secs(5), srv).await;
    let _ = std::fs::remove_dir_all(&dir);
}
