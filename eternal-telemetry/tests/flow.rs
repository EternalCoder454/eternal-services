use axum::body::Body;
use axum::http::{Request, StatusCode};
use eternal_telemetry::db::{CRASH_RETENTION_SECS, Db, OTHER_RETENTION_SECS};
use eternal_telemetry::limits::RateLimits;
use eternal_telemetry::validate::{MAX_BODY_BYTES, parse_and_validate};
use eternal_telemetry::{App, Config, now, router};
use http_body_util::BodyExt;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tower::ServiceExt;

const ADMIN_TOKEN: &str = "test-super-secret-admin-token-12345";
const ID_A: &str = "00000000-0000-4000-8000-000000000001";
const ID_B: &str = "00000000-0000-4000-8000-000000000002";

fn make_app(rate_limits: RateLimits) -> std::sync::Arc<App> {
    let db = Db::open_memory().unwrap();
    App::new(
        db,
        Config {
            admin_token_hash: Some(Config::hash_token(ADMIN_TOKEN)),
            trust_proxy: true,
            rate_limits,
            max_conns_per_ip: 16,
            max_total_conns: 1024,
        },
    )
}

async fn post_event(app: &std::sync::Arc<App>, body: impl Into<Body>) -> StatusCode {
    let req = Request::builder()
        .method("POST")
        .uri("/v1/events")
        .header("content-type", "application/json")
        .body(body.into())
        .unwrap();
    router(app.clone()).oneshot(req).await.unwrap().status()
}

async fn get_summary(app: &std::sync::Arc<App>, auth: Option<&str>) -> (StatusCode, serde_json::Value) {
    let mut b = Request::builder().method("GET").uri("/v1/admin/summary");
    if let Some(a) = auth {
        b = b.header("authorization", a);
    }
    let resp = router(app.clone()).oneshot(b.body(Body::empty()).unwrap()).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let json = if bytes.is_empty() {
        serde_json::Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null)
    };
    (status, json)
}

#[tokio::test]
async fn validation_rejects_malformed_and_oversized_and_drops_unknown() {
    let app = make_app(RateLimits::default());

    // >300 KiB -> 413 Payload Too Large
    let huge = vec![b' '; MAX_BODY_BYTES + 1];
    assert_eq!(post_event(&app, huge).await, StatusCode::PAYLOAD_TOO_LARGE);

    // Malformed JSON -> 400
    assert_eq!(post_event(&app, "{not json").await, StatusCode::BAD_REQUEST);

    // Bad UUID -> 400
    let bad_uuid = r#"{"schema":1,"install_id":"not-a-uuid","os":"linux","arch":"x86_64","kind":"hardware","data":{}}"#;
    assert_eq!(post_event(&app, bad_uuid).await, StatusCode::BAD_REQUEST);

    // Insane FPS -> 400
    let bad_fps = format!(
        r#"{{"schema":1,"install_id":"{ID_A}","os":"linux","arch":"x86_64","kind":"performance","data":{{"avg_fps":999999.0}}}}"#
    );
    assert_eq!(post_event(&app, bad_fps).await, StatusCode::BAD_REQUEST);

    // Insane minutes -> 400
    let bad_min = format!(
        r#"{{"schema":1,"install_id":"{ID_A}","os":"linux","arch":"x86_64","kind":"performance","data":{{"minutes":2000.0}}}}"#
    );
    assert_eq!(post_event(&app, bad_min).await, StatusCode::BAD_REQUEST);

    // Unknown schema -> 204 and dropped
    let future_schema = format!(
        r#"{{"schema":2,"install_id":"{ID_A}","os":"linux","arch":"x86_64","kind":"hardware","data":{{"gpu":"Future"}}}}"#
    );
    assert_eq!(post_event(&app, future_schema).await, StatusCode::NO_CONTENT);

    // Unknown kind -> 204 and dropped
    let unknown_kind = format!(
        r#"{{"schema":1,"install_id":"{ID_A}","os":"linux","arch":"x86_64","kind":"audio_glitch","data":{{}}}}"#
    );
    assert_eq!(post_event(&app, unknown_kind).await, StatusCode::NO_CONTENT);

    // Nothing should have been persisted
    let summary = app.db.admin_summary(now()).unwrap();
    assert_eq!(summary.totals.crash, 0);
    assert_eq!(summary.totals.performance, 0);
    assert_eq!(summary.totals.hardware, 0);
}

#[tokio::test]
async fn rate_limits_answer_2xx_and_drop_excess() {
    let app = make_app(RateLimits {
        events_per_install_hour: 3,
        crashes_per_install_day: 2,
        global_events_per_hour: 4,
    });

    let crash_payload = |id: &str| {
        format!(
            r#"{{"schema":1,"install_id":"{id}","client_version":"0.1.0","build":"release","os":"linux","arch":"x86_64","kind":"crash","sent_at":1765900000,"data":{{"file":"crash-1.txt","summary":"panicked at src/main.rs:10:5","report":"full backtrace"}}}}"#
        )
    };
    let hw_payload = |id: &str| {
        format!(
            r#"{{"schema":1,"install_id":"{id}","client_version":"0.1.0","build":"release","os":"linux","arch":"x86_64","kind":"hardware","sent_at":1765900000,"data":{{"gpu":"RX 7900 XTX","gpu_vendor":"AMD","ram_mb":32000}}}}"#
        )
    };

    // 2 crashes stored, 3rd crash dropped with 204
    assert_eq!(post_event(&app, crash_payload(ID_A)).await, StatusCode::NO_CONTENT);
    assert_eq!(post_event(&app, crash_payload(ID_A)).await, StatusCode::NO_CONTENT);
    assert_eq!(post_event(&app, crash_payload(ID_A)).await, StatusCode::NO_CONTENT);

    // 1 hardware event stored (3rd event for ID_A), 2nd hardware dropped with 204
    assert_eq!(post_event(&app, hw_payload(ID_A)).await, StatusCode::NO_CONTENT);
    assert_eq!(post_event(&app, hw_payload(ID_A)).await, StatusCode::NO_CONTENT);

    // ID_B gets 1 event (4th global), then 2nd for ID_B is dropped by global cap with 204
    assert_eq!(post_event(&app, hw_payload(ID_B)).await, StatusCode::NO_CONTENT);
    assert_eq!(post_event(&app, hw_payload(ID_B)).await, StatusCode::NO_CONTENT);

    let summary = app.db.admin_summary(now()).unwrap();
    assert_eq!(summary.totals.crash, 2);
    assert_eq!(summary.totals.hardware, 2);
}

#[test]
fn cleanup_respects_90_day_crash_and_180_day_other_retention() {
    let db = Db::open_memory().unwrap();
    let t_now = 2_000_000_000u64;

    let crash = parse_and_validate(
        format!(
            r#"{{"schema":1,"install_id":"{ID_A}","client_version":"0.1.0","build":"release","os":"linux","arch":"x86_64","kind":"crash","sent_at":1,"data":{{"file":"c.txt","summary":"panicked at x.rs:1:1","report":"boom"}}}}"#
        )
        .as_bytes(),
    )
    .unwrap();
    let perf = parse_and_validate(
        format!(
            r#"{{"schema":1,"install_id":"{ID_A}","client_version":"0.1.0","build":"release","os":"linux","arch":"x86_64","kind":"performance","sent_at":1,"data":{{"minutes":5.0,"frames":30000,"avg_fps":100.0,"low1_fps":60.0,"render_distance":12,"mode":"singleplayer"}}}}"#
        )
        .as_bytes(),
    )
    .unwrap();
    let hw = parse_and_validate(
        format!(
            r#"{{"schema":1,"install_id":"{ID_A}","client_version":"0.1.0","build":"release","os":"linux","arch":"x86_64","kind":"hardware","sent_at":1,"data":{{"gpu":"RX 7900 XTX","ram_mb":32000}}}}"#
        )
        .as_bytes(),
    )
    .unwrap();

    // Old crash (>90d) vs fresh crash (<90d)
    db.insert_event(&crash, t_now - CRASH_RETENTION_SECS - 1).unwrap();
    db.insert_event(&crash, t_now - CRASH_RETENTION_SECS + 100).unwrap();

    // Old perf & hw (>180d) vs 120d-old perf & hw (must survive!)
    db.insert_event(&perf, t_now - OTHER_RETENTION_SECS - 1).unwrap();
    db.insert_event(&perf, t_now - 120 * 86_400).unwrap();
    db.insert_event(&hw, t_now - OTHER_RETENTION_SECS - 1).unwrap();
    db.insert_event(&hw, t_now - 120 * 86_400).unwrap();

    let stats = db.cleanup(t_now).unwrap();
    assert_eq!(stats.crashes_deleted, 1);
    assert_eq!(stats.performance_deleted, 1);
    assert_eq!(stats.hardware_deleted, 1);

    let summary = db.admin_summary(t_now).unwrap();
    assert_eq!(summary.totals.crash, 1);
    assert_eq!(summary.totals.performance, 1);
    assert_eq!(summary.totals.hardware, 1);
}

#[tokio::test]
async fn admin_summary_requires_token_and_aggregates_crashes_fps_and_hardware() {
    let app = make_app(RateLimits::default());

    // Auth checks
    let (status, _) = get_summary(&app, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = get_summary(&app, Some("Bearer wrong-token")).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Seed hardware, performance, and two crashes with different addresses/lines that share a signature
    assert_eq!(
        post_event(
            &app,
            format!(
                r#"{{"schema":1,"install_id":"{ID_A}","client_version":"0.1.0","build":"release","os":"linux","arch":"x86_64","kind":"hardware","sent_at":1765900000,"data":{{"os_version":"Fedora 45","cpu":"Ryzen 7","cpu_threads":16,"ram_mb":32000,"gpu":"AMD Radeon RX 7900 XTX","gpu_vendor":"AMD","gpu_driver":"Vulkan 1.3","vram_mb":24000,"display":[3840,2160],"refresh_hz":144}}}}"#
            )
        )
        .await,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        post_event(
            &app,
            format!(
                r#"{{"schema":1,"install_id":"{ID_A}","client_version":"0.1.0","build":"release","os":"linux","arch":"x86_64","kind":"performance","sent_at":1765900000,"data":{{"minutes":12.5,"frames":90000,"avg_fps":120.0,"low1_fps":60.0,"peak_ram_mb":900,"resolution":[1920,1080],"render_distance":12,"shader_pack":false,"distant_terrain":true,"mode":"singleplayer"}}}}"#
            )
        )
        .await,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        post_event(
            &app,
            format!(
                r#"{{"schema":1,"install_id":"{ID_A}","client_version":"0.1.0","build":"release","os":"linux","arch":"x86_64","kind":"crash","sent_at":1765900000,"data":{{"file":"crash-a.txt","summary":"thread 'main' panicked at src/world.rs:42:9: out of bounds at 0x1234abcd","report":"report-A"}}}}"#
            )
        )
        .await,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        post_event(
            &app,
            format!(
                r#"{{"schema":1,"install_id":"{ID_B}","client_version":"0.1.0","build":"release","os":"windows","arch":"x86_64","kind":"crash","sent_at":1765900001,"data":{{"file":"crash-b.txt","summary":"thread 'main' panicked at src/world.rs:99:12: out of bounds at 0xdeadbeef","report":"report-B"}}}}"#
            )
        )
        .await,
        StatusCode::NO_CONTENT
    );

    let (status, body) = get_summary(&app, Some(&format!("Bearer {ADMIN_TOKEN}"))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["totals"]["crash"], 2);
    assert_eq!(body["totals"]["performance"], 1);
    assert_eq!(body["totals"]["hardware"], 1);
    assert_eq!(body["crashes_last_7d"].as_array().unwrap().len(), 1);
    assert_eq!(body["crashes_last_7d"][0]["count"], 2);
    assert_eq!(body["crashes_last_7d"][0]["unique_installs"], 2);
    assert_eq!(body["top_crash_signatures"][0]["sample_report"], "report-B");
    assert_eq!(
        body["fps_by_gpu_vendor_and_render_distance"][0]["gpu_vendor"],
        "AMD"
    );
    assert_eq!(
        body["fps_by_gpu_vendor_and_render_distance"][0]["render_distance"],
        12
    );
    assert_eq!(
        body["fps_by_gpu_vendor_and_render_distance"][0]["avg_fps_p50"],
        120.0
    );
    assert_eq!(body["hardware_buckets"]["os"]["linux"], 1);
    assert_eq!(body["hardware_buckets"]["ram_buckets"]["32 GB"], 1);
}

#[tokio::test]
async fn end_to_end_tcp_post_and_health() {
    let listener = eternal_telemetry::bind_tcp("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let app = make_app(RateLimits::default());
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let srv_app = app.clone();
    let server = tokio::spawn(async move {
        eternal_telemetry::serve_with_shutdown(listener, srv_app, async {
            let _ = rx.await;
        })
        .await
        .unwrap();
    });

    // 1. GET /health
    let mut sock = tokio::net::TcpStream::connect(addr).await.unwrap();
    sock.write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut resp = String::new();
    sock.read_to_string(&mut resp).await.unwrap();
    assert!(resp.starts_with("HTTP/1.1 200 OK"), "{resp}");
    assert!(resp.contains(r#"{"ok":true}"#), "{resp}");

    // 2. POST /v1/events with the exact smoke-test payload
    let body = r#"{"schema":1,"install_id":"00000000-0000-4000-8000-000000000000","client_version":"0.1.0","build":"release","os":"linux","arch":"x86_64","kind":"hardware","sent_at":1765900000,"data":{"gpu":"Test"}}"#;
    let req = format!(
        "POST /v1/events HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    let mut sock = tokio::net::TcpStream::connect(addr).await.unwrap();
    sock.write_all(req.as_bytes()).await.unwrap();
    let mut resp = String::new();
    sock.read_to_string(&mut resp).await.unwrap();
    assert!(resp.starts_with("HTTP/1.1 204 No Content"), "{resp}");

    let summary = app.db.admin_summary(now()).unwrap();
    assert_eq!(summary.totals.hardware, 1);

    let _ = tx.send(());
    server.await.unwrap();
}
