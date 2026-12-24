// telegateway — Copyright (C) 2026 Rezha Julio
// SPDX-License-Identifier: AGPL-3.0-or-later
//! Webhook ingress: routing, secret validation, rate limiting, and
//! outbox persistence, through the real router.
use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use serde_json::json;
use std::net::SocketAddr;
use telegateway::{app, config::Config};
use tower::ServiceExt;

const SECRET: &str = "test-secret";
const ADMIN_SECRET: &str = "admin-secret-0123456789-abcdefghijklmnop";

fn test_config(downstream_url: String, rate_limit_per_minute: u32) -> (tempfile::TempDir, Config) {
    test_config_full(downstream_url, rate_limit_per_minute, false)
}

fn test_config_full(
    downstream_url: String,
    rate_limit_per_minute: u32,
    with_admin: bool,
) -> (tempfile::TempDir, Config) {
    test_config_with_admin(
        downstream_url,
        rate_limit_per_minute,
        with_admin,
        None,
        10_000,
    )
}

fn test_config_with_admin(
    downstream_url: String,
    rate_limit_per_minute: u32,
    with_admin: bool,
    admin_listen: Option<&str>,
    max_pending: u64,
) -> (tempfile::TempDir, Config) {
    let tmp = tempfile::tempdir().expect("create temp dir");
    let db = tmp.path().join("outbox.db").to_str().unwrap().to_owned();
    let admin = if with_admin {
        if let Some(listen) = admin_listen {
            format!("[admin]\ntoken = \"{ADMIN_SECRET}\"\nlisten = \"{listen}\"\n")
        } else {
            format!("[admin]\ntoken = \"{ADMIN_SECRET}\"\n")
        }
    } else {
        String::new()
    };
    let toml = format!(
        r#"
listen = "127.0.0.1:0"

[outbox]
path = "{db}"
max_pending = {max_pending}

{admin}
[[bots]]
id = "demo"
downstream_url = "{downstream_url}"
webhook_secret = "{SECRET}"
rate_limit_per_minute = {rate_limit_per_minute}
"#
    );
    let cfg = telegateway::config::load_from_str(&toml).unwrap();
    (tmp, cfg)
}

fn authed(path: &str, body: serde_json::Value) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri(path)
        .header("content-type", "application/json")
        .header("x-telegram-bot-api-secret-token", SECRET)
        .body(Body::from(body.to_string()))
        .unwrap()
}

fn update(id: i64, chat: i64) -> serde_json::Value {
    json!({
        "update_id": id,
        "message": {
            "message_id": 1,
            "chat": { "id": chat, "type": "private" },
            "text": "hello"
        }
    })
}

/// Spin up a stub downstream bot that records bodies and answers 200.
async fn stub_downstream() -> (String, tokio::sync::mpsc::UnboundedReceiver<String>) {
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    let router = axum::Router::new().route(
        "/webhook",
        axum::routing::post(move |body: String| {
            let tx = tx.clone();
            async move {
                let _ = tx.send(body);
                "ok"
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    (format!("http://{addr}/webhook"), rx)
}

#[tokio::test]
async fn health_endpoints_answer_ok() {
    let (downstream, _rx) = stub_downstream().await;
    let (_tmp, config) = test_config(downstream, 30);
    let built = app::build_router(config).await.unwrap();

    for path in ["/healthz", "/readyz"] {
        let resp = built
            .router
            .clone()
            .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "path {path}");
    }
}

#[tokio::test]
async fn unknown_bot_is_404() {
    let (downstream, _rx) = stub_downstream().await;
    let (_tmp, config) = test_config(downstream, 30);
    let built = app::build_router(config).await.unwrap();

    let resp = built
        .router
        .oneshot(authed("/webhooks/nope", update(1, 7)))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn bad_secret_is_401() {
    let (downstream, _rx) = stub_downstream().await;
    let (_tmp, config) = test_config(downstream, 30);
    let built = app::build_router(config).await.unwrap();

    let req = Request::builder()
        .method("POST")
        .uri("/webhooks/demo")
        .header("content-type", "application/json")
        .header("x-telegram-bot-api-secret-token", "wrong")
        .body(Body::from(update(1, 7).to_string()))
        .unwrap();
    let resp = built.router.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn accepted_update_is_persisted_then_forwarded() {
    let (downstream, mut rx) = stub_downstream().await;
    let (_tmp, config) = test_config(downstream, 30);
    let built = app::build_router(config).await.unwrap();

    // Ingest answers 200 once the update is persisted, without waiting
    // for downstream.
    let resp = built
        .router
        .clone()
        .oneshot(authed("/webhooks/demo", update(99, 7)))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(rx.try_recv().is_err(), "delivery is asynchronous");

    built.dispatchers[0].drain_once().await;
    let forwarded = rx.recv().await.expect("downstream should be called");
    let body: serde_json::Value = serde_json::from_str(&forwarded).unwrap();
    assert_eq!(body["update_id"], 99);
    assert_eq!(
        built.store.status_of("demo", 99).await.unwrap(),
        "delivered"
    );
}

#[tokio::test]
async fn duplicate_update_is_accepted_once() {
    let (downstream, mut rx) = stub_downstream().await;
    let (_tmp, config) = test_config(downstream, 30);
    let built = app::build_router(config).await.unwrap();

    for _ in 0..2 {
        let resp = built
            .router
            .clone()
            .oneshot(authed("/webhooks/demo", update(5, 7)))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    built.dispatchers[0].drain_once().await;
    assert!(rx.recv().await.is_some());
    assert!(
        rx.try_recv().is_err(),
        "duplicate must not be delivered twice"
    );
}

#[tokio::test]
async fn webhook_stores_chat_key_for_message_update() {
    let (downstream, _rx) = stub_downstream().await;
    let (_tmp, config) = test_config(downstream, 30);
    let built = app::build_router(config).await.unwrap();

    let resp = built
        .router
        .clone()
        .oneshot(authed("/webhooks/demo", update(1001, 77)))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let rows = built.store.claim_due("demo", 10).await.unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].update_id, 1001);
    assert_eq!(rows[0].chat_key, Some(77));
}

#[tokio::test]
async fn rate_limited_updates_answer_200_without_forwarding() {
    let (downstream, mut rx) = stub_downstream().await;
    // Quota of 1 per minute: the second update from the same chat is rejected.
    let (_tmp, config) = test_config(downstream, 1);
    let built = app::build_router(config).await.unwrap();

    let first = built
        .router
        .clone()
        .oneshot(authed("/webhooks/demo", update(1, 7)))
        .await
        .unwrap();
    assert_eq!(first.status(), StatusCode::OK);
    built.dispatchers[0].drain_once().await;
    assert!(rx.recv().await.is_some());

    let second = built
        .router
        .oneshot(authed("/webhooks/demo", update(2, 7)))
        .await
        .unwrap();
    // 200, not 429: Telegram must not retry a policy rejection.
    assert_eq!(second.status(), StatusCode::OK);
    built.dispatchers[0].drain_once().await;
    assert!(
        rx.try_recv().is_err(),
        "rate-limited update must not reach downstream"
    );
}

#[tokio::test]
async fn downstream_outage_is_accepted_for_retry() {
    // Nothing listens on this port.
    let (_tmp, config) = test_config("http://127.0.0.1:1/webhook".to_owned(), 30);
    let built = app::build_router(config).await.unwrap();

    let resp = built
        .router
        .oneshot(authed("/webhooks/demo", update(1, 7)))
        .await
        .unwrap();
    // 200, not 502: the update is persisted and retried in the background.
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(built.store.status_of("demo", 1).await.unwrap(), "pending");
}

fn admin_get(path: &str, token: Option<&str>) -> Request<Body> {
    let mut builder = Request::builder().method("GET").uri(path);
    if let Some(token) = token {
        builder = builder.header("authorization", format!("Bearer {token}"));
    }
    builder.body(Body::empty()).unwrap()
}

fn admin_post(path: &str, token: Option<&str>, body: serde_json::Value) -> Request<Body> {
    let mut builder = Request::builder()
        .method("POST")
        .uri(path)
        .header("content-type", "application/json");
    if let Some(token) = token {
        builder = builder.header("authorization", format!("Bearer {token}"));
    }
    builder.body(Body::from(body.to_string())).unwrap()
}

async fn read_json(router: axum::Router, req: Request<Body>) -> (StatusCode, serde_json::Value) {
    let resp = router.oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let value = if bytes.is_empty() {
        serde_json::Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap()
    };
    (status, value)
}

#[tokio::test]
async fn outbox_list_needs_admin_token() {
    let (downstream, _rx) = stub_downstream().await;
    let (_tmp, config) = test_config_full(downstream, 30, true);
    let built = app::build_router(config).await.unwrap();

    let no_token = built
        .router
        .clone()
        .oneshot(admin_get("/outbox", None))
        .await
        .unwrap();
    assert_eq!(no_token.status(), StatusCode::UNAUTHORIZED);

    let wrong = built
        .router
        .clone()
        .oneshot(admin_get("/outbox", Some("wrong")))
        .await
        .unwrap();
    assert_eq!(wrong.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn outbox_list_filters_and_validates() {
    let (downstream, _rx) = stub_downstream().await;
    let (_tmp, config) = test_config_full(downstream, 30, true);
    let built = app::build_router(config).await.unwrap();

    // Seed one pending row via the webhook.
    let resp = built
        .router
        .clone()
        .oneshot(authed("/webhooks/demo", update(11, 7)))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // Default status is dead: nothing there.
    let (status, rows) = read_json(
        built.router.clone(),
        admin_get("/outbox", Some(ADMIN_SECRET)),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(rows, json!([]));

    let (status, rows) = read_json(
        built.router.clone(),
        admin_get("/outbox?status=pending&bot_id=demo", Some(ADMIN_SECRET)),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(rows.as_array().unwrap().len(), 1);
    assert_eq!(rows[0]["update_id"], 11);
    assert_eq!(rows[0]["status"], "pending");

    let resp = built
        .router
        .oneshot(admin_get("/outbox?status=bogus", Some(ADMIN_SECRET)))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn admin_routes_missing_without_token_config() {
    let (downstream, _rx) = stub_downstream().await;
    let (_tmp, config) = test_config(downstream, 30);
    let built = app::build_router(config).await.unwrap();

    for req in [
        admin_get("/outbox", Some(ADMIN_SECRET)),
        admin_post(
            "/outbox/replay",
            Some(ADMIN_SECRET),
            json!({"bot_id": "demo", "update_id": 1}),
        ),
        admin_post(
            "/outbox/requeue",
            Some(ADMIN_SECRET),
            json!({"bot_id": "demo"}),
        ),
        admin_get("/status", Some(ADMIN_SECRET)),
    ] {
        let resp = built.router.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }
}

#[tokio::test]
async fn replay_delivers_stored_update() {
    let (downstream, mut rx) = stub_downstream().await;
    let (_tmp, config) = test_config_full(downstream, 30, true);
    let built = app::build_router(config).await.unwrap();

    built
        .router
        .clone()
        .oneshot(authed("/webhooks/demo", update(21, 7)))
        .await
        .unwrap();

    let (status, replayed) = read_json(
        built.router,
        admin_post(
            "/outbox/replay",
            Some(ADMIN_SECRET),
            json!({"bot_id": "demo", "update_id": 21}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(replayed["ok"], true);
    assert_eq!(replayed["update_id"], 21);
    assert_eq!(replayed["downstream_status"], 200);

    let forwarded = rx.recv().await.expect("downstream should be called");
    let body: serde_json::Value = serde_json::from_str(&forwarded).unwrap();
    assert_eq!(body["update_id"], 21);
}

#[tokio::test]
async fn replay_accepts_adhoc_payload() {
    let (downstream, mut rx) = stub_downstream().await;
    let (_tmp, config) = test_config_full(downstream, 30, true);
    let built = app::build_router(config).await.unwrap();

    let (status, _) = read_json(
        built.router,
        admin_post(
            "/outbox/replay",
            Some(ADMIN_SECRET),
            json!({"bot_id": "demo", "payload": update(22, 7)}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let forwarded = rx.recv().await.expect("downstream should be called");
    let body: serde_json::Value = serde_json::from_str(&forwarded).unwrap();
    assert_eq!(body["update_id"], 22);
}

#[tokio::test]
async fn replay_rejects_bad_requests() {
    let (downstream, _rx) = stub_downstream().await;
    let (_tmp, config) = test_config_full(downstream, 30, true);
    let built = app::build_router(config).await.unwrap();

    let post = async |body: serde_json::Value, token: Option<&str>| {
        built
            .router
            .clone()
            .oneshot(admin_post("/outbox/replay", token, body))
            .await
            .unwrap()
            .status()
    };

    // Unknown stored update.
    assert_eq!(
        post(
            json!({"bot_id": "demo", "update_id": 999}),
            Some(ADMIN_SECRET)
        )
        .await,
        StatusCode::NOT_FOUND
    );
    // Unknown bot.
    assert_eq!(
        post(
            json!({"bot_id": "nope", "update_id": 1}),
            Some(ADMIN_SECRET)
        )
        .await,
        StatusCode::NOT_FOUND
    );
    // Both identifiers.
    assert_eq!(
        post(
            json!({"bot_id": "demo", "update_id": 1, "payload": update(1, 7)}),
            Some(ADMIN_SECRET)
        )
        .await,
        StatusCode::BAD_REQUEST
    );
    // Neither identifier.
    assert_eq!(
        post(json!({"bot_id": "demo"}), Some(ADMIN_SECRET)).await,
        StatusCode::BAD_REQUEST
    );
    // Payload without update_id.
    assert_eq!(
        post(
            json!({"bot_id": "demo", "payload": {"nope": true}}),
            Some(ADMIN_SECRET)
        )
        .await,
        StatusCode::BAD_REQUEST
    );
    // Bad token.
    assert_eq!(
        post(json!({"bot_id": "demo", "update_id": 1}), Some("wrong")).await,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn replay_surfaces_downstream_failure() {
    // Nothing listens on this port.
    let (_tmp, config) = test_config_full("http://127.0.0.1:1/webhook".to_owned(), 30, true);
    let built = app::build_router(config).await.unwrap();
    let (status, replayed) = read_json(
        built.router,
        admin_post(
            "/outbox/replay",
            Some(ADMIN_SECRET),
            json!({"bot_id": "demo", "payload": update(23, 7)}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert_eq!(replayed["ok"], false);
    assert!(replayed["error"].is_string());
}

#[tokio::test]
async fn unauthenticated_non_json_body_is_401() {
    let (downstream, _rx) = stub_downstream().await;
    let (_tmp, config) = test_config(downstream, 30);
    let built = app::build_router(config).await.unwrap();

    let req = Request::builder()
        .method("POST")
        .uri("/webhooks/demo")
        .header("content-type", "application/json")
        .header("x-telegram-bot-api-secret-token", "wrong-secret")
        .body(Body::from("this is definitely not json"))
        .unwrap();
    let resp = built.router.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn authenticated_invalid_json_is_400() {
    let (downstream, _rx) = stub_downstream().await;
    let (_tmp, config) = test_config(downstream, 30);
    let built = app::build_router(config).await.unwrap();

    let req = Request::builder()
        .method("POST")
        .uri("/webhooks/demo")
        .header("content-type", "application/json")
        .header("x-telegram-bot-api-secret-token", SECRET)
        .body(Body::from("not json at all"))
        .unwrap();
    let resp = built.router.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn stored_payload_preserves_exact_bytes() {
    let (downstream, _rx) = stub_downstream().await;
    let (_tmp, config) = test_config(downstream, 30);
    let built = app::build_router(config).await.unwrap();

    let raw_payload =
        r#"{"z":1,"update_id":9007199254740999,"a":2,"message":{"chat":{"id":7},"text":"hi"}}"#;
    let req = Request::builder()
        .method("POST")
        .uri("/webhooks/demo")
        .header("content-type", "application/json")
        .header("x-telegram-bot-api-secret-token", SECRET)
        .body(Body::from(raw_payload))
        .unwrap();
    let resp = built.router.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let stored = built
        .store
        .find_payload("demo", 9007199254740999)
        .await
        .unwrap()
        .expect("payload should be found in outbox");
    assert_eq!(stored, raw_payload);
}

#[tokio::test]
async fn duplicate_does_not_consume_rate_limit_quota() {
    let (downstream, mut rx) = stub_downstream().await;
    // Rate limit 1 per minute: update A is accepted, duplicate A is accepted without
    // consuming extra quota or being blocked, and new update B is rate-limited.
    let (_tmp, config) = test_config(downstream, 1);
    let built = app::build_router(config).await.unwrap();

    // 1. Initial update A is accepted.
    let resp_a1 = built
        .router
        .clone()
        .oneshot(authed("/webhooks/demo", update(10, 7)))
        .await
        .unwrap();
    assert_eq!(resp_a1.status(), StatusCode::OK);

    // 2. Duplicate update A is sent again: must be accepted as duplicate (status 200),
    // not rejected by rate limiting.
    let resp_a2 = built
        .router
        .clone()
        .oneshot(authed("/webhooks/demo", update(10, 7)))
        .await
        .unwrap();
    assert_eq!(resp_a2.status(), StatusCode::OK);

    // 3. New update B for same chat is rate-limited (quota of 1 was consumed by A1).
    let resp_b = built
        .router
        .clone()
        .oneshot(authed("/webhooks/demo", update(11, 7)))
        .await
        .unwrap();
    assert_eq!(resp_b.status(), StatusCode::OK);

    built.dispatchers[0].drain_once().await;
    // Only update A should have been delivered to downstream.
    let forwarded = rx.recv().await.expect("update 10 delivered");
    let body: serde_json::Value = serde_json::from_str(&forwarded).unwrap();
    assert_eq!(body["update_id"], 10);
    assert!(
        rx.try_recv().is_err(),
        "neither duplicate nor rate-limited update reaches downstream"
    );
}

#[tokio::test]
async fn duplicate_does_not_burn_remaining_quota() {
    let (downstream, mut rx) = stub_downstream().await;
    // Rate limit 2 per minute: update A (uses 1), duplicate A (uses 0), update B (uses 1), update C (rate-limited).
    let (_tmp, config) = test_config(downstream, 2);
    let built = app::build_router(config).await.unwrap();

    let resp_a1 = built
        .router
        .clone()
        .oneshot(authed("/webhooks/demo", update(30, 7)))
        .await
        .unwrap();
    assert_eq!(resp_a1.status(), StatusCode::OK);

    let resp_a2 = built
        .router
        .clone()
        .oneshot(authed("/webhooks/demo", update(30, 7)))
        .await
        .unwrap();
    assert_eq!(resp_a2.status(), StatusCode::OK);

    // If duplicate A burned quota, B would be rejected. With duplicate dedupe first, B is admitted.
    let resp_b = built
        .router
        .clone()
        .oneshot(authed("/webhooks/demo", update(31, 7)))
        .await
        .unwrap();
    assert_eq!(resp_b.status(), StatusCode::OK);

    // Third unique update is rejected by rate limit.
    let resp_c = built
        .router
        .clone()
        .oneshot(authed("/webhooks/demo", update(32, 7)))
        .await
        .unwrap();
    assert_eq!(resp_c.status(), StatusCode::OK);

    built.dispatchers[0].drain_once().await;
    let f1 = rx.recv().await.unwrap();
    let body1: serde_json::Value = serde_json::from_str(&f1).unwrap();
    assert_eq!(body1["update_id"], 30);
    let f2 = rx.recv().await.unwrap();
    let body2: serde_json::Value = serde_json::from_str(&f2).unwrap();
    assert_eq!(body2["update_id"], 31);
    assert!(rx.try_recv().is_err());
}

#[tokio::test]
async fn rate_limited_update_is_not_persisted() {
    let (downstream, _rx) = stub_downstream().await;
    let (_tmp, config) = test_config(downstream, 1);
    let built = app::build_router(config).await.unwrap();

    let resp1 = built
        .router
        .clone()
        .oneshot(authed("/webhooks/demo", update(100, 7)))
        .await
        .unwrap();
    assert_eq!(resp1.status(), StatusCode::OK);
    assert!(
        built
            .store
            .find_payload("demo", 100)
            .await
            .unwrap()
            .is_some()
    );

    let resp2 = built
        .router
        .clone()
        .oneshot(authed("/webhooks/demo", update(101, 7)))
        .await
        .unwrap();
    assert_eq!(resp2.status(), StatusCode::OK);

    let stored = built.store.find_payload("demo", 101).await.unwrap();
    assert_eq!(stored, None, "rate-limited update must not be persisted");
}

#[tokio::test]
async fn queue_cap_returns_503_when_max_pending_reached() {
    let (downstream, _rx) = stub_downstream().await;
    let (_tmp, config) = test_config_with_admin(downstream, 30, false, None, 1);
    let built = app::build_router(config).await.unwrap();

    let resp1 = built
        .router
        .clone()
        .oneshot(authed("/webhooks/demo", update(201, 7)))
        .await
        .unwrap();
    assert_eq!(resp1.status(), StatusCode::OK);

    let resp2 = built
        .router
        .clone()
        .oneshot(authed("/webhooks/demo", update(202, 8)))
        .await
        .unwrap();
    assert_eq!(resp2.status(), StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn queue_cap_holds_under_concurrent_burst() {
    let (downstream, _rx) = stub_downstream().await;
    let (_tmp, config) = test_config_with_admin(downstream, 30, false, None, 5);
    let built = app::build_router(config).await.unwrap();

    let mut set = tokio::task::JoinSet::new();
    for id in 0..20 {
        let router = built.router.clone();
        set.spawn(async move {
            router
                .oneshot(authed("/webhooks/demo", update(400 + id, 7)))
                .await
                .unwrap()
        });
    }
    let mut shed = 0;
    while let Some(resp) = set.join_next().await {
        let status = resp.unwrap().status();
        if status == StatusCode::SERVICE_UNAVAILABLE {
            shed += 1;
        } else {
            assert_eq!(status, StatusCode::OK, "unexpected status {status}");
        }
    }

    assert_eq!(shed, 15, "every request past the cap is shed");
    assert_eq!(
        built.store.pending_total("demo").await.unwrap(),
        5,
        "concurrent webhook calls must not overshoot max_pending"
    );
}

#[tokio::test]
async fn queue_cap_shed_does_not_burn_rate_limit_quota() {
    let (downstream, mut rx) = stub_downstream().await;
    // Two tokens for chat 7, and room for exactly one pending update.
    let (_tmp, config) = test_config_with_admin(downstream, 2, false, None, 1);
    let built = app::build_router(config).await.unwrap();

    // 201 spends the first token and fills the queue.
    let resp1 = built
        .router
        .clone()
        .oneshot(authed("/webhooks/demo", update(301, 7)))
        .await
        .unwrap();
    assert_eq!(resp1.status(), StatusCode::OK);

    // 202 is shed by the cap check; it must not spend the second token.
    let resp2 = built
        .router
        .clone()
        .oneshot(authed("/webhooks/demo", update(302, 7)))
        .await
        .unwrap();
    assert_eq!(resp2.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        built.store.find_payload("demo", 302).await.unwrap(),
        None,
        "shed update must not be persisted"
    );

    // Draining frees the queue. The retry of 302 must be admitted and stored:
    // if the shed had burned a token, the bucket would be empty and the retry
    // would be rate-limited instead.
    built.dispatchers[0].drain_once().await;
    let delivered = rx.recv().await.expect("update 301 delivered");
    let body: serde_json::Value = serde_json::from_str(&delivered).unwrap();
    assert_eq!(body["update_id"], 301);

    let retry = built
        .router
        .clone()
        .oneshot(authed("/webhooks/demo", update(302, 7)))
        .await
        .unwrap();
    assert_eq!(retry.status(), StatusCode::OK);
    assert!(
        built
            .store
            .find_payload("demo", 302)
            .await
            .unwrap()
            .is_some(),
        "retry after shed must be stored; the shed must not burn quota"
    );
}

#[tokio::test]
async fn admin_replay_without_token_returns_401_before_body_parsing() {
    let (downstream, _rx) = stub_downstream().await;
    let (_tmp, config) = test_config_full(downstream, 30, true);
    let built = app::build_router(config).await.unwrap();

    let req = Request::builder()
        .method("POST")
        .uri("/outbox/replay")
        .header("content-type", "application/json")
        .body(Body::from("this is definitely not valid json"))
        .unwrap();
    let resp = built.router.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn admin_on_separate_router_when_admin_listen_set() {
    let (downstream, _rx) = stub_downstream().await;
    let (_tmp, config) =
        test_config_with_admin(downstream, 30, true, Some("127.0.0.1:8089"), 10_000);
    let built = app::build_router(config).await.unwrap();

    assert!(built.admin_router.is_some());
    let admin_router = built.admin_router.unwrap();

    for req in [
        admin_get("/outbox", Some(ADMIN_SECRET)),
        admin_post(
            "/outbox/requeue",
            Some(ADMIN_SECRET),
            json!({"bot_id": "demo"}),
        ),
        admin_get("/status", Some(ADMIN_SECRET)),
    ] {
        let resp_pub = built.router.clone().oneshot(req).await.unwrap();
        assert_eq!(resp_pub.status(), StatusCode::NOT_FOUND);
    }

    // Separate admin listener must enforce bearer auth on all admin endpoints
    // (including /status and /outbox/requeue) before body parsing.
    for req in [
        admin_get("/status", None),
        admin_get("/status", Some("wrong")),
        admin_post("/outbox/requeue", None, json!({"bot_id": "demo"})),
        admin_post("/outbox/requeue", Some("wrong"), json!({"bot_id": "demo"})),
        Request::builder()
            .method("POST")
            .uri("/outbox/requeue")
            .header("content-type", "application/json")
            .body(Body::from("not valid json"))
            .unwrap(),
    ] {
        let resp_unauth = admin_router.clone().oneshot(req).await.unwrap();
        assert_eq!(resp_unauth.status(), StatusCode::UNAUTHORIZED);
    }

    for req in [
        admin_get("/outbox", Some(ADMIN_SECRET)),
        admin_post(
            "/outbox/requeue",
            Some(ADMIN_SECRET),
            json!({"bot_id": "demo"}),
        ),
        admin_get("/status", Some(ADMIN_SECRET)),
    ] {
        let resp_admin = admin_router.clone().oneshot(req).await.unwrap();
        assert_eq!(resp_admin.status(), StatusCode::OK);
    }
}

#[tokio::test]
async fn admin_list_without_token_returns_401_before_query_parsing() {
    let (downstream, _rx) = stub_downstream().await;
    let (_tmp, config) = test_config_full(downstream, 30, true);
    let built = app::build_router(config).await.unwrap();

    // `limit=notanumber` would fail Query<ListQuery> with 400 if auth did not
    // run in middleware before extractors.
    let resp = built
        .router
        .oneshot(admin_get("/outbox?limit=notanumber", None))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn outbox_list_cursor_pagination_and_validation() {
    let (downstream, _rx) = stub_downstream().await;
    let (_tmp, config) = test_config_full(downstream, 30, true);
    let built = app::build_router(config).await.unwrap();

    for uid in 1..=5 {
        let resp = built
            .router
            .clone()
            .oneshot(authed("/webhooks/demo", update(uid, 7)))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    // Page 1: newest 2 rows (5, 4).
    let (s1, p1) = read_json(
        built.router.clone(),
        admin_get("/outbox?status=pending&limit=2", Some(ADMIN_SECRET)),
    )
    .await;
    assert_eq!(s1, StatusCode::OK);
    let p1_arr = p1.as_array().unwrap();
    assert_eq!(p1_arr.len(), 2);
    assert_eq!(p1_arr[0]["update_id"], 5);
    assert_eq!(p1_arr[1]["update_id"], 4);
    let cursor1 = p1_arr[1]["id"].as_i64().unwrap();

    // Page 2: next 2 rows (3, 2).
    let (s2, p2) = read_json(
        built.router.clone(),
        admin_get(
            &format!("/outbox?status=pending&limit=2&before_id={cursor1}"),
            Some(ADMIN_SECRET),
        ),
    )
    .await;
    assert_eq!(s2, StatusCode::OK);
    let p2_arr = p2.as_array().unwrap();
    assert_eq!(p2_arr.len(), 2);
    assert_eq!(p2_arr[0]["update_id"], 3);
    assert_eq!(p2_arr[1]["update_id"], 2);
    let cursor2 = p2_arr[1]["id"].as_i64().unwrap();

    // Page 3: last row (1).
    let (s3, p3) = read_json(
        built.router.clone(),
        admin_get(
            &format!("/outbox?status=pending&limit=2&before_id={cursor2}"),
            Some(ADMIN_SECRET),
        ),
    )
    .await;
    assert_eq!(s3, StatusCode::OK);
    let p3_arr = p3.as_array().unwrap();
    assert_eq!(p3_arr.len(), 1);
    assert_eq!(p3_arr[0]["update_id"], 1);
    let cursor3 = p3_arr[0]["id"].as_i64().unwrap();

    // Page 4: empty.
    let (s4, p4) = read_json(
        built.router.clone(),
        admin_get(
            &format!("/outbox?status=pending&limit=2&before_id={cursor3}"),
            Some(ADMIN_SECRET),
        ),
    )
    .await;
    assert_eq!(s4, StatusCode::OK);
    assert_eq!(p4, json!([]));

    // Non-positive / non-numeric before_id and unknown query params are rejected with 400.
    for bad in [
        "/outbox?status=pending&before_id=0",
        "/outbox?status=pending&before_id=-5",
        "/outbox?status=pending&before_id=abc",
        "/outbox?before=123",
        "/outbox?status=pending&unknown_param=1",
    ] {
        let resp = built
            .router
            .clone()
            .oneshot(admin_get(bad, Some(ADMIN_SECRET)))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "path {bad}");
    }
}

#[tokio::test]
async fn requeue_requires_auth_and_validates_payload() {
    let (downstream, _rx) = stub_downstream().await;
    let (_tmp, config) = test_config_full(downstream, 30, true);
    let built = app::build_router(config).await.unwrap();

    // Auth runs before body parsing: invalid JSON without token -> 401.
    let bad_unauthed = Request::builder()
        .method("POST")
        .uri("/outbox/requeue")
        .header("content-type", "application/json")
        .body(Body::from("not valid json"))
        .unwrap();
    let resp = built.router.clone().oneshot(bad_unauthed).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // Wrong token -> 401.
    let resp = built
        .router
        .clone()
        .oneshot(admin_post(
            "/outbox/requeue",
            Some("wrong"),
            json!({"bot_id": "demo"}),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // Unknown bot -> 404.
    let resp = built
        .router
        .clone()
        .oneshot(admin_post(
            "/outbox/requeue",
            Some(ADMIN_SECRET),
            json!({"bot_id": "nope"}),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    // Bad payloads -> 400.
    let too_many_ids: Vec<i64> = (1..=501).collect();
    for bad_body in [
        json!({"bot_id": "demo", "update_ids": []}),
        json!({"bot_id": "demo", "update_ids": too_many_ids}),
        json!({"bot_id": "demo", "update_ids": [1], "limit": 10}),
        json!({"bot_id": "demo", "limit": 0}),
        json!({"bot_id": "demo", "limit": -1}),
        json!({"bot_id": "demo", "limit": 501}),
        json!({"bot_id": "demo", "unknown_field": true}),
    ] {
        let resp = built
            .router
            .clone()
            .oneshot(admin_post(
                "/outbox/requeue",
                Some(ADMIN_SECRET),
                bad_body.clone(),
            ))
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "expected 400 for body {bad_body}"
        );
    }
}

#[tokio::test]
async fn requeue_resets_dead_rows_and_wakes_dispatcher_for_delivery() {
    use std::sync::{
        Arc,
        atomic::{AtomicU16, Ordering},
    };

    let status_code = Arc::new(AtomicU16::new(400));
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    let status_for_handler = Arc::clone(&status_code);
    let downstream_router = axum::Router::new().route(
        "/webhook",
        axum::routing::post(move |body: String| {
            let tx = tx.clone();
            let code = status_for_handler.load(Ordering::Relaxed);
            async move {
                if code == 200 {
                    let _ = tx.send(body);
                    (StatusCode::OK, "ok")
                } else {
                    (StatusCode::from_u16(code).unwrap(), "bad request")
                }
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, downstream_router).await.unwrap();
    });
    let downstream_url = format!("http://{addr}/webhook");

    // Use a long poll interval (60s) so waking via Notify is genuinely tested.
    let tmp = tempfile::tempdir().expect("tempdir");
    let db = tmp.path().join("outbox.db").to_str().unwrap().to_owned();
    let toml = format!(
        r#"
listen = "127.0.0.1:0"

[outbox]
path = "{db}"
poll_interval_ms = 60000

[admin]
token = "{ADMIN_SECRET}"

[[bots]]
id = "demo"
downstream_url = "{downstream_url}"
webhook_secret = "{SECRET}"
rate_limit_per_minute = 30
"#
    );
    let cfg = telegateway::config::load_from_str(&toml).unwrap();
    let built = app::build_router(cfg).await.unwrap();

    // Ingest 4 updates while downstream answers 400 -> all 4 dead-letter.
    for uid in 101..=104 {
        let resp = built
            .router
            .clone()
            .oneshot(authed("/webhooks/demo", update(uid, 7)))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }
    built.dispatchers[0].drain_once().await;
    for uid in 101..=104 {
        assert_eq!(built.store.status_of("demo", uid).await.unwrap(), "dead");
    }

    // Fix downstream to answer 200 OK.
    status_code.store(200, Ordering::Relaxed);

    // 1. Requeue oldest 2 dead rows by limit (101, 102).
    let (st, body) = read_json(
        built.router.clone(),
        admin_post(
            "/outbox/requeue",
            Some(ADMIN_SECRET),
            json!({"bot_id": "demo", "limit": 2}),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        body,
        json!({"ok": true, "bot_id": "demo", "requeued": 2, "update_ids": [101, 102]})
    );

    let (st, pending) = read_json(
        built.router.clone(),
        admin_get("/outbox?status=pending&bot_id=demo", Some(ADMIN_SECRET)),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let pending_arr = pending.as_array().unwrap();
    assert_eq!(pending_arr.len(), 2);
    for entry in pending_arr {
        assert_eq!(entry["attempts"], 0);
        assert!(entry["next_attempt_at"].is_null());
        assert!(entry["last_error"].is_null());
    }

    built.dispatchers[0].drain_once().await;
    let mut delivered_ids = Vec::new();
    for _ in 0..2 {
        let raw = rx.recv().await.expect("requeued update delivered");
        let v: serde_json::Value = serde_json::from_str(&raw).unwrap();
        delivered_ids.push(v["update_id"].as_i64().unwrap());
    }
    assert_eq!(delivered_ids, vec![101, 102]);
    assert_eq!(
        built.store.status_of("demo", 101).await.unwrap(),
        "delivered"
    );
    assert_eq!(
        built.store.status_of("demo", 102).await.unwrap(),
        "delivered"
    );
    assert_eq!(built.store.status_of("demo", 103).await.unwrap(), "dead");
    assert_eq!(built.store.status_of("demo", 104).await.unwrap(), "dead");

    // 2. Spawn the real dispatcher loop (with 60s poll interval) and requeue
    // update 104 by explicit update_ids (mixing in delivered 101 and missing 999)
    // to prove `POST /outbox/requeue` wakes the dispatcher immediately.
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let dispatcher_task = tokio::spawn(built.dispatchers[0].clone().run(shutdown_rx));
    tokio::time::sleep(std::time::Duration::from_millis(25)).await;

    let (st, body) = read_json(
        built.router.clone(),
        admin_post(
            "/outbox/requeue",
            Some(ADMIN_SECRET),
            json!({"bot_id": "demo", "update_ids": [104, 104, 101, 999]}),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        body,
        json!({"ok": true, "bot_id": "demo", "requeued": 1, "update_ids": [104]})
    );

    let delivered_104 = tokio::time::timeout(std::time::Duration::from_secs(3), rx.recv())
        .await
        .expect("dispatcher should wake and deliver within 3s")
        .expect("channel open");
    let v104: serde_json::Value = serde_json::from_str(&delivered_104).unwrap();
    assert_eq!(v104["update_id"], 104);

    let _ = shutdown_tx.send(true);
    dispatcher_task.await.unwrap();

    assert_eq!(
        built.store.status_of("demo", 104).await.unwrap(),
        "delivered"
    );
    assert_eq!(built.store.status_of("demo", 103).await.unwrap(), "dead");

    // Retrying the same update_ids is idempotent (104 is already delivered).
    let (st, retry_body) = read_json(
        built.router.clone(),
        admin_post(
            "/outbox/requeue",
            Some(ADMIN_SECRET),
            json!({"bot_id": "demo", "update_ids": [104]}),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        retry_body,
        json!({"ok": true, "bot_id": "demo", "requeued": 0, "update_ids": []})
    );
}

#[tokio::test]
async fn status_requires_auth_and_reports_counts_and_live_breaker_state() {
    use std::sync::{
        Arc,
        atomic::{AtomicU16, Ordering},
    };

    let status_code = Arc::new(AtomicU16::new(200));
    let status_for_handler = Arc::clone(&status_code);
    let downstream_router = axum::Router::new().route(
        "/webhook",
        axum::routing::post(move || {
            let code = status_for_handler.load(Ordering::Relaxed);
            async move { (StatusCode::from_u16(code).unwrap(), "resp") }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, downstream_router).await.unwrap();
    });
    let downstream_url = format!("http://{addr}/webhook");

    let tmp = tempfile::tempdir().expect("tempdir");
    let db = tmp.path().join("outbox.db").to_str().unwrap().to_owned();
    // List `zeta` before `alpha` to verify `/status` sorts deterministically.
    let toml = format!(
        r#"
listen = "127.0.0.1:0"

[outbox]
path = "{db}"
max_attempts = 10

[circuit_breaker]
failure_threshold = 2
cooldown_secs = 60
max_cooldown_secs = 120

[admin]
token = "{ADMIN_SECRET}"

[[bots]]
id = "zeta"
downstream_url = "{downstream_url}"
webhook_secret = "{SECRET}"

[[bots]]
id = "alpha"
downstream_url = "{downstream_url}"
webhook_secret = "{SECRET}"
"#
    );
    let cfg = telegateway::config::load_from_str(&toml).unwrap();
    let built = app::build_router(cfg).await.unwrap();

    // Unauthenticated / wrong token -> 401.
    for token in [None, Some("wrong")] {
        let resp = built
            .router
            .clone()
            .oneshot(admin_get("/status", token))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    // Initial state: sorted bots, both closed, all counts zero.
    let (st, initial) = read_json(
        built.router.clone(),
        admin_get("/status", Some(ADMIN_SECRET)),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        initial,
        json!({
            "bots": [
                {
                    "bot_id": "alpha",
                    "breaker": "closed",
                    "outbox": { "pending": 0, "in_flight": 0, "delivered": 0, "dead": 0 }
                },
                {
                    "bot_id": "zeta",
                    "breaker": "closed",
                    "outbox": { "pending": 0, "in_flight": 0, "delivered": 0, "dead": 0 }
                }
            ]
        })
    );

    let alpha_dispatcher = built
        .dispatchers
        .iter()
        .find(|d| d.bot_id() == "alpha")
        .expect("alpha dispatcher");

    // 1 delivered row on alpha.
    built.store.insert("alpha", 1, Some(1), "{}").await.unwrap();
    alpha_dispatcher.drain_once().await;

    // 1 dead row on alpha (400 permanent failure, does not trip breaker).
    status_code.store(400, Ordering::Relaxed);
    built.store.insert("alpha", 2, Some(2), "{}").await.unwrap();
    alpha_dispatcher.drain_once().await;

    // 2 failing deliveries (500) on alpha to trip the circuit breaker (threshold = 2).
    status_code.store(500, Ordering::Relaxed);
    built.store.insert("alpha", 3, Some(3), "{}").await.unwrap();
    built.store.insert("alpha", 4, Some(4), "{}").await.unwrap();
    alpha_dispatcher.drain_once().await;

    // 1 in_flight row on alpha (claimed directly).
    built.store.insert("alpha", 5, Some(5), "{}").await.unwrap();
    let claimed = built.store.claim_due("alpha", 1).await.unwrap();
    assert_eq!(claimed.len(), 1);
    assert_eq!(claimed[0].update_id, 5);

    let (st, after) = read_json(
        built.router.clone(),
        admin_get("/status", Some(ADMIN_SECRET)),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        after,
        json!({
            "bots": [
                {
                    "bot_id": "alpha",
                    "breaker": "open",
                    "outbox": { "pending": 2, "in_flight": 1, "delivered": 1, "dead": 1 }
                },
                {
                    "bot_id": "zeta",
                    "breaker": "closed",
                    "outbox": { "pending": 0, "in_flight": 0, "delivered": 0, "dead": 0 }
                }
            ]
        })
    );
}

#[tokio::test]
async fn status_reports_unknown_breaker_when_handle_is_missing() {
    use std::{collections::HashMap, sync::Arc};
    use telegateway::{
        metrics::MetricsRegistry, outbox::Store, policy::AdmissionPolicy, routes::admin,
        state::AppState,
    };

    let tmp = tempfile::tempdir().expect("tempdir");
    let db = tmp.path().join("outbox.db");
    let store = Store::open(db.to_str().unwrap()).await.unwrap();
    let cfg = telegateway::config::load_from_str(&format!(
        r#"
listen = "127.0.0.1:0"

[outbox]
path = "{}"

[admin]
token = "{ADMIN_SECRET}"

[[bots]]
id = "demo"
downstream_url = "http://127.0.0.1:9999/webhook"
webhook_secret = "{SECRET}"
"#,
        db.to_str().unwrap()
    ))
    .unwrap();

    let policy = AdmissionPolicy::new(&cfg.bots);
    let bots: HashMap<String, _> = cfg.bots.into_iter().map(|b| (b.id.clone(), b)).collect();
    let state = AppState {
        bots: Arc::new(bots),
        policy,
        http: reqwest::Client::new(),
        store,
        notifies: Arc::new(HashMap::new()),
        // Deliberately omit breaker wiring to verify `/status` reports "unknown"
        // instead of silently masking the missing handle as "closed".
        breakers: Arc::new(HashMap::new()),
        bot_attrs: Arc::new(HashMap::new()),
        bot_rejection_attrs: Arc::new(HashMap::new()),
        metrics: Arc::new(MetricsRegistry::new(std::iter::once("demo".to_owned()))),
        admin_token: Some(ADMIN_SECRET.to_owned()),
        max_pending: 10_000,
    };

    let router = axum::Router::new()
        .route("/status", axum::routing::get(admin::status))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            admin::require_admin_auth,
        ))
        .with_state(state);

    let (st, body) = read_json(router, admin_get("/status", Some(ADMIN_SECRET))).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        body,
        json!({
            "bots": [
                {
                    "bot_id": "demo",
                    "breaker": "unknown",
                    "outbox": { "pending": 0, "in_flight": 0, "delivered": 0, "dead": 0 }
                }
            ]
        })
    );
}

async fn read_text(
    router: axum::Router,
    req: Request<Body>,
) -> (StatusCode, Option<String>, String) {
    let resp = router.oneshot(req).await.unwrap();
    let status = resp.status();
    let content_type = resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    (
        status,
        content_type,
        String::from_utf8(bytes.to_vec()).unwrap(),
    )
}

#[tokio::test]
async fn metrics_route_is_404_when_admin_metrics_disabled() {
    let (downstream, _rx) = stub_downstream().await;
    let (_tmp, config) = test_config_full(downstream, 30, true);
    let built = app::build_router(config).await.unwrap();

    let resp = built
        .router
        .oneshot(admin_get("/metrics", Some(ADMIN_SECRET)))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn metrics_route_requires_admin_auth_and_isolates_on_admin_listen() {
    let (downstream, _rx) = stub_downstream().await;
    let tmp = tempfile::tempdir().expect("create temp dir");
    let db = tmp.path().join("outbox.db").to_str().unwrap().to_owned();
    let toml = format!(
        r#"
listen = "127.0.0.1:0"

[outbox]
path = "{db}"

[admin]
token = "{ADMIN_SECRET}"
listen = "127.0.0.1:9099"
metrics = true

[[bots]]
id = "demo"
downstream_url = "{downstream}"
webhook_secret = "{SECRET}"
"#
    );
    let cfg = telegateway::config::load_from_str(&toml).unwrap();
    let built = app::build_router(cfg).await.unwrap();
    let admin_router = built.admin_router.expect("admin router present");

    // Public router does not expose /metrics.
    let pub_resp = built
        .router
        .oneshot(admin_get("/metrics", Some(ADMIN_SECRET)))
        .await
        .unwrap();
    assert_eq!(pub_resp.status(), StatusCode::NOT_FOUND);

    // Admin router requires valid bearer token.
    let unauth = admin_router
        .clone()
        .oneshot(admin_get("/metrics", None))
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    let (status, content_type, body) =
        read_text(admin_router, admin_get("/metrics", Some(ADMIN_SECRET))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        content_type.as_deref(),
        Some("text/plain; version=0.0.4; charset=utf-8")
    );
    assert!(body.contains("telegateway_updates_accepted_total{bot_id=\"demo\"} 0\n"));
}

#[tokio::test]
async fn metrics_endpoint_reflects_live_counters_gauges_and_breaker() {
    // Controllable downstream: answers 200, 400 (permanent dead-letter), or 500 (transient/breaker).
    let mode = std::sync::Arc::new(std::sync::atomic::AtomicU16::new(200));
    let mode_clone = std::sync::Arc::clone(&mode);
    let downstream_router = axum::Router::new().route(
        "/webhook",
        axum::routing::post(move || {
            let mode = std::sync::Arc::clone(&mode_clone);
            async move {
                let code = mode.load(std::sync::atomic::Ordering::SeqCst);
                StatusCode::from_u16(code).unwrap()
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, downstream_router).await.unwrap();
    });
    let downstream = format!("http://{addr}/webhook");

    let tmp = tempfile::tempdir().expect("create temp dir");
    let db = tmp.path().join("outbox.db").to_str().unwrap().to_owned();
    let toml = format!(
        r#"
listen = "127.0.0.1:0"

[outbox]
path = "{db}"
max_pending = 2
max_attempts = 5

[circuit_breaker]
failure_threshold = 1
cooldown_secs = 60
max_cooldown_secs = 600

[admin]
token = "{ADMIN_SECRET}"
metrics = true

[[bots]]
id = "demo"
downstream_url = "{downstream}"
webhook_secret = "{SECRET}"
rate_limit_per_minute = 2
"#
    );
    let cfg = telegateway::config::load_from_str(&toml).unwrap();
    let built = app::build_router(cfg).await.unwrap();

    // 1. Rejections: unknown_bot (404), bad_secret (401), invalid_utf8 (400), bad_envelope (400).
    let r = built
        .router
        .clone()
        .oneshot(authed("/webhooks/untrusted_attacker_id", update(1, 1)))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::NOT_FOUND);

    let r = built
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/webhooks/demo")
                .header("content-type", "application/json")
                .header("x-telegram-bot-api-secret-token", "wrong-secret")
                .body(Body::from(update(1, 1).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);

    let r = built
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/webhooks/demo")
                .header("content-type", "application/json")
                .header("x-telegram-bot-api-secret-token", SECRET)
                .body(Body::from(vec![0xffu8, 0xfe]))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);

    let r = built
        .router
        .clone()
        .oneshot(authed("/webhooks/demo", json!({"not_an_update": true})))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);

    // 2. Accept update 10 (chat 1) -> duplicate 10 -> deliver 10.
    assert_eq!(
        built
            .router
            .clone()
            .oneshot(authed("/webhooks/demo", update(10, 1)))
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        built
            .router
            .clone()
            .oneshot(authed("/webhooks/demo", update(10, 1)))
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    built.dispatchers[0].drain_once().await;

    // 3. Admin replay of update 10 (downstream returns 200).
    let (status, _) = read_json(
        built.router.clone(),
        admin_post(
            "/outbox/replay",
            Some(ADMIN_SECRET),
            json!({"bot_id": "demo", "update_id": 10}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // 4. Permanent 400 dead-letter on update 11 (chat 1; exhausts chat 1's quota of 2).
    mode.store(400, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(
        built
            .router
            .clone()
            .oneshot(authed("/webhooks/demo", update(11, 1)))
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    built.dispatchers[0].drain_once().await;

    // 5. Rate-limited update 12 on chat 1 (3rd unique update for chat 1 within 1 minute).
    assert_eq!(
        built
            .router
            .clone()
            .oneshot(authed("/webhooks/demo", update(12, 1)))
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    // 6. Queue cap (max_pending = 2): accept 20 (chat 2) and 21 (chat 3), then 22 is shed (503).
    assert_eq!(
        built
            .router
            .clone()
            .oneshot(authed("/webhooks/demo", update(20, 2)))
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        built
            .router
            .clone()
            .oneshot(authed("/webhooks/demo", update(21, 3)))
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        built
            .router
            .clone()
            .oneshot(authed("/webhooks/demo", update(22, 4)))
            .await
            .unwrap()
            .status(),
        StatusCode::SERVICE_UNAVAILABLE
    );

    // 7. Transient 500 trips circuit breaker (threshold = 1) leaving 2 rows pending.
    mode.store(500, std::sync::atomic::Ordering::SeqCst);
    built.dispatchers[0].drain_once().await;

    // 8. Scrape /metrics and assert every counter and gauge!
    let (status, content_type, body) = read_text(
        built.router.clone(),
        admin_get("/metrics", Some(ADMIN_SECRET)),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        content_type.as_deref(),
        Some("text/plain; version=0.0.4; charset=utf-8")
    );
    assert!(
        !body.contains("untrusted_attacker_id"),
        "untrusted bot_id must never appear in metrics:\n{body}"
    );
    for expected in [
        "telegateway_updates_accepted_total{bot_id=\"demo\"} 4\n",
        "telegateway_updates_delivered_total{bot_id=\"demo\"} 1\n",
        "telegateway_updates_failed_total{bot_id=\"demo\"} 2\n",
        "telegateway_updates_dead_lettered_total{bot_id=\"demo\"} 1\n",
        "telegateway_updates_replayed_total{bot_id=\"demo\"} 1\n",
        "telegateway_updates_rate_limited_total{bot_id=\"demo\"} 1\n",
        "telegateway_updates_duplicate_total{bot_id=\"demo\"} 1\n",
        "telegateway_updates_shed_total{bot_id=\"demo\"} 1\n",
        "telegateway_updates_rejected_total{bot_id=\"demo\",reason=\"bad_secret\"} 1\n",
        "telegateway_updates_rejected_total{bot_id=\"demo\",reason=\"invalid_utf8\"} 1\n",
        "telegateway_updates_rejected_total{bot_id=\"demo\",reason=\"bad_envelope\"} 1\n",
        "telegateway_updates_rejected_total{reason=\"unknown_bot\"} 1\n",
        "telegateway_breaker_state{bot_id=\"demo\"} 1\n",
        "telegateway_outbox_pending{bot_id=\"demo\"} 2\n",
        "telegateway_outbox_dead{bot_id=\"demo\"} 1\n",
    ] {
        assert!(
            body.contains(expected),
            "expected line `{expected}` in /metrics output:\n{body}"
        );
    }
}

#[tokio::test]
async fn metrics_route_requires_admin_auth_on_public_listener() {
    let (downstream, _rx) = stub_downstream().await;
    let tmp = tempfile::tempdir().expect("create temp dir");
    let db = tmp.path().join("outbox.db").to_str().unwrap().to_owned();
    let toml = format!(
        r#"
listen = "127.0.0.1:0"

[outbox]
path = "{db}"

[admin]
token = "{ADMIN_SECRET}"
metrics = true

[[bots]]
id = "demo"
downstream_url = "{downstream}"
webhook_secret = "{SECRET}"
"#
    );
    let cfg = telegateway::config::load_from_str(&toml).unwrap();
    let built = app::build_router(cfg).await.unwrap();
    assert!(built.admin_router.is_none());

    // Missing token -> 401.
    let missing = built
        .router
        .clone()
        .oneshot(admin_get("/metrics", None))
        .await
        .unwrap();
    assert_eq!(missing.status(), StatusCode::UNAUTHORIZED);

    // Wrong token -> 401.
    let wrong = built
        .router
        .clone()
        .oneshot(admin_get("/metrics", Some("wrong-admin-token")))
        .await
        .unwrap();
    assert_eq!(wrong.status(), StatusCode::UNAUTHORIZED);

    // Valid token -> 200.
    let (status, content_type, body) =
        read_text(built.router, admin_get("/metrics", Some(ADMIN_SECRET))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        content_type.as_deref(),
        Some("text/plain; version=0.0.4; charset=utf-8")
    );
    assert!(body.contains("telegateway_updates_accepted_total{bot_id=\"demo\"} 0\n"));
}

#[tokio::test]
async fn metrics_endpoint_renders_half_open_breaker_state() {
    let phase = std::sync::Arc::new(std::sync::atomic::AtomicU8::new(0));
    let phase_clone = std::sync::Arc::clone(&phase);
    let probe_entered = std::sync::Arc::new(tokio::sync::Notify::new());
    let probe_entered_clone = std::sync::Arc::clone(&probe_entered);
    let release_probe = std::sync::Arc::new(tokio::sync::Notify::new());
    let release_probe_clone = std::sync::Arc::clone(&release_probe);

    let downstream_router = axum::Router::new().route(
        "/webhook",
        axum::routing::post(move || {
            let phase = std::sync::Arc::clone(&phase_clone);
            let probe_entered = std::sync::Arc::clone(&probe_entered_clone);
            let release_probe = std::sync::Arc::clone(&release_probe_clone);
            async move {
                if phase.load(std::sync::atomic::Ordering::SeqCst) == 0 {
                    StatusCode::INTERNAL_SERVER_ERROR
                } else {
                    probe_entered.notify_one();
                    release_probe.notified().await;
                    StatusCode::OK
                }
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, downstream_router).await.unwrap();
    });
    let downstream = format!("http://{addr}/webhook");

    let tmp = tempfile::tempdir().expect("create temp dir");
    let db = tmp.path().join("outbox.db").to_str().unwrap().to_owned();
    let toml = format!(
        r#"
listen = "127.0.0.1:0"

[outbox]
path = "{db}"
poll_interval_ms = 25

[circuit_breaker]
failure_threshold = 1
cooldown_secs = 1
max_cooldown_secs = 2

[admin]
token = "{ADMIN_SECRET}"
metrics = true

[[bots]]
id = "demo"
downstream_url = "{downstream}"
webhook_secret = "{SECRET}"
"#
    );
    let cfg = telegateway::config::load_from_str(&toml).unwrap();
    let built = app::build_router(cfg).await.unwrap();

    // Queue an update and fail once to open the circuit breaker (state = 1).
    assert_eq!(
        built
            .router
            .clone()
            .oneshot(authed("/webhooks/demo", update(1, 1)))
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    built.dispatchers[0].drain_once().await;

    let (status, _, body) = read_text(
        built.router.clone(),
        admin_get("/metrics", Some(ADMIN_SECRET)),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        body.contains("telegateway_breaker_state{bot_id=\"demo\"} 1\n"),
        "expected open breaker (1):\n{body}"
    );

    // Switch downstream to pause during the half-open probe and run the dispatcher loop.
    phase.store(1, std::sync::atomic::Ordering::SeqCst);
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let run_handle = tokio::spawn(built.dispatchers[0].clone().run(shutdown_rx));

    // Wait for cooldown to elapse and the half-open probe to reach downstream.
    tokio::time::timeout(std::time::Duration::from_secs(5), probe_entered.notified())
        .await
        .expect("probe should start after 1s cooldown");

    let (status, _, body) = read_text(
        built.router.clone(),
        admin_get("/metrics", Some(ADMIN_SECRET)),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        body.contains("telegateway_breaker_state{bot_id=\"demo\"} 2\n"),
        "expected half-open breaker (2) during probe:\n{body}"
    );

    // Release the probe to succeed -> breaker closes back to 0.
    release_probe.notify_one();
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            let (_, _, body) = read_text(
                built.router.clone(),
                admin_get("/metrics", Some(ADMIN_SECRET)),
            )
            .await;
            if body.contains("telegateway_breaker_state{bot_id=\"demo\"} 0\n") {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("breaker should return to closed (0) after probe succeeds");

    let _ = shutdown_tx.send(true);
    run_handle.await.unwrap();
}

#[tokio::test]
async fn metrics_endpoint_degrades_gracefully_when_outbox_db_is_closed() {
    let (downstream, _rx) = stub_downstream().await;
    let tmp = tempfile::tempdir().expect("create temp dir");
    let db = tmp.path().join("outbox.db").to_str().unwrap().to_owned();
    let toml = format!(
        r#"
listen = "127.0.0.1:0"

[outbox]
path = "{db}"

[admin]
token = "{ADMIN_SECRET}"
metrics = true

[[bots]]
id = "demo"
downstream_url = "{downstream}"
webhook_secret = "{SECRET}"
"#
    );
    let cfg = telegateway::config::load_from_str(&toml).unwrap();
    let built = app::build_router(cfg).await.unwrap();

    // Populate in-memory counters before closing the database.
    assert_eq!(
        built
            .router
            .clone()
            .oneshot(authed("/webhooks/demo", update(1, 1)))
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        built
            .router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/webhooks/demo")
                    .header("content-type", "application/json")
                    .header("x-telegram-bot-api-secret-token", "wrong-secret")
                    .body(Body::from(update(2, 1).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );

    // Close the SQLite pool so Store::gauge_counts() returns an error.
    built.store.close().await;

    let (status, content_type, body) =
        read_text(built.router, admin_get("/metrics", Some(ADMIN_SECRET))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        content_type.as_deref(),
        Some("text/plain; version=0.0.4; charset=utf-8")
    );
    assert!(
        body.contains("telegateway_updates_accepted_total{bot_id=\"demo\"} 1\n"),
        "in-memory accepted counter must still be served:\n{body}"
    );
    assert!(
        body.contains(
            "telegateway_updates_rejected_total{bot_id=\"demo\",reason=\"bad_secret\"} 1\n"
        ),
        "in-memory rejected counter must still be served:\n{body}"
    );
    assert!(
        body.contains("telegateway_breaker_state{bot_id=\"demo\"} 0\n"),
        "in-memory breaker state must still be served:\n{body}"
    );
    assert!(
        !body.contains("telegateway_outbox_pending"),
        "DB-backed outbox_pending gauge must be omitted on DB error:\n{body}"
    );
    assert!(
        !body.contains("telegateway_outbox_dead"),
        "DB-backed outbox_dead gauge must be omitted on DB error:\n{body}"
    );
}

#[tokio::test]
async fn per_bot_max_pending_overrides_global_cap() {
    let (downstream, _rx) = stub_downstream().await;
    let tmp = tempfile::tempdir().expect("create temp dir");
    let db = tmp.path().join("outbox.db").to_str().unwrap().to_owned();
    let toml = format!(
        r#"
listen = "127.0.0.1:0"

[outbox]
path = "{db}"
max_pending = 100

[[bots]]
id = "capped"
downstream_url = "{downstream}"
webhook_secret = "{SECRET}"
max_pending = 1

[[bots]]
id = "default_cap"
downstream_url = "{downstream}"
webhook_secret = "{SECRET}"
"#
    );
    let config = telegateway::config::load_from_str(&toml).unwrap();
    let built = app::build_router(config).await.unwrap();

    // `capped` accepts its first update, then sheds the second with 503 even
    // though global `outbox.max_pending` is 100.
    let r1 = built
        .router
        .clone()
        .oneshot(authed("/webhooks/capped", update(1, 7)))
        .await
        .unwrap();
    assert_eq!(r1.status(), StatusCode::OK);

    let r2 = built
        .router
        .clone()
        .oneshot(authed("/webhooks/capped", update(2, 8)))
        .await
        .unwrap();
    assert_eq!(r2.status(), StatusCode::SERVICE_UNAVAILABLE);

    // `default_cap` inherits global `outbox.max_pending = 100` and accepts both.
    let d1 = built
        .router
        .clone()
        .oneshot(authed("/webhooks/default_cap", update(1, 7)))
        .await
        .unwrap();
    assert_eq!(d1.status(), StatusCode::OK);

    let d2 = built
        .router
        .oneshot(authed("/webhooks/default_cap", update(2, 8)))
        .await
        .unwrap();
    assert_eq!(d2.status(), StatusCode::OK);
}

#[tokio::test]
async fn per_bot_delivery_concurrency_wires_through_build_router() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;
    use tokio::sync::Barrier;

    let fast_barrier = Arc::new(Barrier::new(4));
    let serial_in_flight = Arc::new(AtomicUsize::new(0));
    let serial_peak = Arc::new(AtomicUsize::new(0));

    let b = fast_barrier.clone();
    let cur = serial_in_flight.clone();
    let peak = serial_peak.clone();
    let downstream_router = axum::Router::new()
        .route(
            "/fast",
            axum::routing::post(move || {
                let b = b.clone();
                async move {
                    // Only completes when all 4 requests are in flight simultaneously.
                    tokio::time::timeout(Duration::from_secs(5), b.wait())
                        .await
                        .expect("expected 4 concurrent deliveries for bot `fast`");
                    StatusCode::OK
                }
            }),
        )
        .route(
            "/serial",
            axum::routing::post(move || {
                let cur = cur.clone();
                let peak = peak.clone();
                async move {
                    let now = cur.fetch_add(1, Ordering::SeqCst) + 1;
                    peak.fetch_max(now, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(25)).await;
                    cur.fetch_sub(1, Ordering::SeqCst);
                    StatusCode::OK
                }
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, downstream_router).await.unwrap();
    });

    let tmp = tempfile::tempdir().expect("create temp dir");
    let db = tmp.path().join("outbox.db").to_str().unwrap().to_owned();
    let toml = format!(
        r#"
listen = "127.0.0.1:0"

[outbox]
path = "{db}"
delivery_concurrency = 1

[[bots]]
id = "fast"
downstream_url = "http://{addr}/fast"
webhook_secret = "{SECRET}"
delivery_concurrency = 4

[[bots]]
id = "serial"
downstream_url = "http://{addr}/serial"
webhook_secret = "{SECRET}"
"#
    );
    let config = telegateway::config::load_from_str(&toml).unwrap();
    let built = app::build_router(config).await.unwrap();

    // Enqueue 4 updates across 4 distinct chats for each bot.
    for i in 1..=4 {
        let r_fast = built
            .router
            .clone()
            .oneshot(authed("/webhooks/fast", update(i, i)))
            .await
            .unwrap();
        assert_eq!(r_fast.status(), StatusCode::OK);

        let r_serial = built
            .router
            .clone()
            .oneshot(authed("/webhooks/serial", update(i, i)))
            .await
            .unwrap();
        assert_eq!(r_serial.status(), StatusCode::OK);
    }

    let fast_disp = built
        .dispatchers
        .iter()
        .find(|d| d.bot_id() == "fast")
        .expect("fast dispatcher");
    let serial_disp = built
        .dispatchers
        .iter()
        .find(|d| d.bot_id() == "serial")
        .expect("serial dispatcher");

    assert_eq!(fast_disp.drain_once().await, 4);
    assert_eq!(serial_disp.drain_once().await, 4);
    assert_eq!(
        serial_peak.load(Ordering::SeqCst),
        1,
        "bot without override must inherit global outbox.delivery_concurrency = 1"
    );
}
