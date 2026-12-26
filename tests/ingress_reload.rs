// telegateway — Copyright (C) 2026 Rezha Julio
// SPDX-License-Identifier: AGPL-3.0-or-later
//! Integration tests for `[ingress]` source-IP CIDR allowlist enforcement and
//! `SIGHUP` live configuration hot-reload.
use std::net::SocketAddr;
use std::time::Duration;

use axum::{Router, routing::post};
use reqwest::StatusCode;
use serde_json::json;
use telegateway::{app, config};

const ADMIN_TOKEN: &str = "admin-secret-0123456789-abcdefghijklmnop";

fn update_payload(id: i64, chat: i64) -> String {
    json!({
        "update_id": id,
        "message": {
            "message_id": 1,
            "chat": { "id": chat, "type": "private" },
            "text": "hello"
        }
    })
    .to_string()
}

/// Spin up a stub downstream bot that records received payloads and answers 200.
async fn stub_downstream() -> (String, tokio::sync::mpsc::UnboundedReceiver<String>) {
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    let router = Router::new().route(
        "/webhook",
        post(move |body: String| {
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

/// Serve a router on an ephemeral loopback port with `ConnectInfo<SocketAddr>`.
async fn serve_with_connect_info(router: Router) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });
    addr
}

#[tokio::test]
async fn disallowed_peer_ip_gets_403_while_probes_and_admin_succeed() {
    let (downstream, mut rx) = stub_downstream().await;
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("outbox.db");
    let toml = format!(
        r#"
listen = "127.0.0.1:0"

[outbox]
path = "{}"

[admin]
token = "{ADMIN_TOKEN}"

[ingress]
telegram_ip_allowlist = true
trust_proxy_headers = false

[[bots]]
id = "demo"
downstream_url = "{downstream}"
webhook_secret = "secret-v1"
"#,
        db.display()
    );
    let cfg = config::load_from_str(&toml).unwrap();
    let built = app::build_router(cfg).await.unwrap();
    let addr = serve_with_connect_info(built.router).await;
    let client = reqwest::Client::new();

    // Disallowed peer (127.0.0.1) is rejected with 403 BEFORE secret/bot checks.
    let resp = client
        .post(format!("http://{addr}/webhooks/demo"))
        .header("content-type", "application/json")
        .header("x-telegram-bot-api-secret-token", "wrong-secret")
        .body("not even valid json")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // Even a spoofed Telegram X-Forwarded-For is ignored when trust_proxy_headers = false.
    let resp = client
        .post(format!("http://{addr}/webhooks/demo"))
        .header("content-type", "application/json")
        .header("x-telegram-bot-api-secret-token", "secret-v1")
        .header("x-forwarded-for", "149.154.167.197")
        .body(update_payload(1, 10))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // Unknown bot also gets 403 before bot lookup.
    let resp = client
        .post(format!("http://{addr}/webhooks/nonexistent"))
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // Health probes and admin routes remain accessible regardless of webhook allowlist.
    for path in ["/healthz", "/readyz"] {
        let resp = client
            .get(format!("http://{addr}{path}"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "probe {path}");
    }
    let admin_resp = client
        .get(format!("http://{addr}/outbox"))
        .header("authorization", format!("Bearer {ADMIN_TOKEN}"))
        .send()
        .await
        .unwrap();
    assert_eq!(admin_resp.status(), StatusCode::OK);

    // Nothing reached the outbox or downstream.
    built.dispatchers[0].drain_once().await;
    assert!(rx.try_recv().is_err());
}

#[tokio::test]
async fn allowed_loopback_cidr_accepts_request_over_tcp() {
    let (downstream, mut rx) = stub_downstream().await;
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("outbox.db");
    let toml = format!(
        r#"
listen = "127.0.0.1:0"

[outbox]
path = "{}"

[ingress]
allow_cidrs = ["127.0.0.0/8", "::1/128"]
trust_proxy_headers = false

[[bots]]
id = "demo"
downstream_url = "{downstream}"
webhook_secret = "secret-v1"
"#,
        db.display()
    );
    let cfg = config::load_from_str(&toml).unwrap();
    let built = app::build_router(cfg).await.unwrap();
    let addr = serve_with_connect_info(built.router).await;
    let client = reqwest::Client::new();

    let resp = client
        .post(format!("http://{addr}/webhooks/demo"))
        .header("content-type", "application/json")
        .header("x-telegram-bot-api-secret-token", "secret-v1")
        .body(update_payload(10, 77))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    built.dispatchers[0].drain_once().await;
    let body = rx.recv().await.expect("downstream should receive update");
    let parsed: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(parsed["update_id"], 10);
}

#[tokio::test]
async fn trusted_proxy_headers_enforces_rightmost_xff_and_rejects_blank() {
    let (downstream, mut rx) = stub_downstream().await;
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("outbox.db");
    let toml = format!(
        r#"
listen = "127.0.0.1:0"

[outbox]
path = "{}"

[ingress]
telegram_ip_allowlist = true
trust_proxy_headers = true
trusted_proxy_cidrs = ["127.0.0.1/32"]

[[bots]]
id = "demo"
downstream_url = "{downstream}"
webhook_secret = "secret-v1"
"#,
        db.display()
    );
    let cfg = config::load_from_str(&toml).unwrap();
    let built = app::build_router(cfg).await.unwrap();
    let addr = serve_with_connect_info(built.router).await;
    let client = reqwest::Client::new();

    // Valid Telegram IP in X-Forwarded-For from trusted proxy -> 200 OK
    let resp = client
        .post(format!("http://{addr}/webhooks/demo"))
        .header("content-type", "application/json")
        .header("x-telegram-bot-api-secret-token", "secret-v1")
        .header("x-forwarded-for", "149.154.167.197")
        .body(update_payload(100, 1))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // Spoofed leftmost Telegram IP + disallowed rightmost proxy-observed IP -> 403 Forbidden
    let resp = client
        .post(format!("http://{addr}/webhooks/demo"))
        .header("content-type", "application/json")
        .header("x-telegram-bot-api-secret-token", "secret-v1")
        .header("x-forwarded-for", "149.154.167.197, 203.0.113.9")
        .body(update_payload(101, 1))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // Blank/whitespace/commas-only X-Forwarded-For fails closed (403) even if X-Real-IP is valid
    for blank in ["", "   ", ", , "] {
        let resp = client
            .post(format!("http://{addr}/webhooks/demo"))
            .header("content-type", "application/json")
            .header("x-telegram-bot-api-secret-token", "secret-v1")
            .header("x-forwarded-for", blank)
            .header("x-real-ip", "91.108.5.42")
            .body(update_payload(102, 2))
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "blank XFF `{blank}` must return 403"
        );
    }

    // Absent X-Forwarded-For does NOT cross-fall back to X-Real-IP -> evaluates peer 127.0.0.1 -> 403
    let resp = client
        .post(format!("http://{addr}/webhooks/demo"))
        .header("content-type", "application/json")
        .header("x-telegram-bot-api-secret-token", "secret-v1")
        .header("x-real-ip", "91.108.5.42")
        .body(update_payload(103, 3))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // No forwarding headers -> falls back to loopback peer 127.0.0.1 -> 403 Forbidden
    let resp = client
        .post(format!("http://{addr}/webhooks/demo"))
        .header("content-type", "application/json")
        .header("x-telegram-bot-api-secret-token", "secret-v1")
        .body(update_payload(104, 3))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    built.dispatchers[0].drain_once().await;
    let mut ids = Vec::new();
    while let Ok(body) = rx.try_recv() {
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        ids.push(v["update_id"].as_i64().unwrap());
    }
    assert_eq!(ids, vec![100]);
}

#[tokio::test]
async fn spoofed_xff_from_untrusted_peer_is_rejected_even_when_trust_proxy_headers_enabled() {
    let (downstream, mut rx) = stub_downstream().await;
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("outbox.db");
    let toml = format!(
        r#"
listen = "127.0.0.1:0"

[outbox]
path = "{}"

[ingress]
telegram_ip_allowlist = true
trust_proxy_headers = true
trusted_proxy_cidrs = ["10.0.0.0/8"]

[[bots]]
id = "demo"
downstream_url = "{downstream}"
webhook_secret = "secret-v1"
"#,
        db.display()
    );
    let cfg = config::load_from_str(&toml).unwrap();
    let built = app::build_router(cfg).await.unwrap();
    let addr = serve_with_connect_info(built.router).await;
    let client = reqwest::Client::new();

    // Caller connects from 127.0.0.1 (NOT in trusted_proxy_cidrs 10.0.0.0/8)
    // and spoofs a Telegram IP in X-Forwarded-For -> must be rejected with 403.
    let resp = client
        .post(format!("http://{addr}/webhooks/demo"))
        .header("content-type", "application/json")
        .header("x-telegram-bot-api-secret-token", "secret-v1")
        .header("x-forwarded-for", "149.154.167.197")
        .body(update_payload(200, 1))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    built.dispatchers[0].drain_once().await;
    assert!(rx.try_recv().is_err());
}

#[tokio::test]
async fn proxy_header_x_real_ip_ignores_spoofed_xff_and_uses_x_real_ip() {
    let (downstream, mut rx) = stub_downstream().await;
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("outbox.db");
    let toml = format!(
        r#"
listen = "127.0.0.1:0"

[outbox]
path = "{}"

[ingress]
telegram_ip_allowlist = true
trust_proxy_headers = true
trusted_proxy_cidrs = ["127.0.0.1/32"]
proxy_header = "x-real-ip"

[[bots]]
id = "demo"
downstream_url = "{downstream}"
webhook_secret = "secret-v1"
"#,
        db.display()
    );
    let cfg = config::load_from_str(&toml).unwrap();
    let built = app::build_router(cfg).await.unwrap();
    let addr = serve_with_connect_info(built.router).await;
    let client = reqwest::Client::new();

    // Spoofed X-Forwarded-For cannot override X-Real-IP -> 403 Forbidden
    let resp = client
        .post(format!("http://{addr}/webhooks/demo"))
        .header("content-type", "application/json")
        .header("x-telegram-bot-api-secret-token", "secret-v1")
        .header("x-forwarded-for", "149.154.167.197")
        .header("x-real-ip", "203.0.113.77")
        .body(update_payload(300, 1))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // Valid Telegram X-Real-IP with disallowed X-Forwarded-For -> 200 OK
    let resp = client
        .post(format!("http://{addr}/webhooks/demo"))
        .header("content-type", "application/json")
        .header("x-telegram-bot-api-secret-token", "secret-v1")
        .header("x-forwarded-for", "203.0.113.77")
        .header("x-real-ip", "91.108.5.42")
        .body(update_payload(301, 1))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // Blank X-Real-IP fails closed -> 403 Forbidden
    let resp = client
        .post(format!("http://{addr}/webhooks/demo"))
        .header("content-type", "application/json")
        .header("x-telegram-bot-api-secret-token", "secret-v1")
        .header("x-forwarded-for", "149.154.167.197")
        .header("x-real-ip", "   ")
        .body(update_payload(302, 1))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    built.dispatchers[0].drain_once().await;
    let body = rx
        .recv()
        .await
        .expect("downstream should receive update 301");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&body).unwrap()["update_id"],
        301
    );
    assert!(rx.try_recv().is_err());
}

#[tokio::test]
async fn reload_from_path_updates_secret_downstream_replay_and_ingress_and_rejects_invalid() {
    let (downstream1, mut rx1) = stub_downstream().await;
    let (downstream2, mut rx2) = stub_downstream().await;
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("outbox.db");
    let cfg_path = dir.path().join("config.toml");

    let v1_toml = format!(
        r#"
listen = "127.0.0.1:0"

[outbox]
path = "{}"

[admin]
token = "{ADMIN_TOKEN}"

[[bots]]
id = "demo"
downstream_url = "{downstream1}"
webhook_secret = "secret-v1"
rate_limit_per_minute = 30
"#,
        db.display()
    );
    std::fs::write(&cfg_path, &v1_toml).unwrap();

    let cfg = config::load(&cfg_path).unwrap();
    let built = app::build_router(cfg).await.unwrap();
    let addr = serve_with_connect_info(built.router).await;
    let client = reqwest::Client::new();

    // v1: secret-v1 accepted, delivers to downstream1
    let resp = client
        .post(format!("http://{addr}/webhooks/demo"))
        .header("content-type", "application/json")
        .header("x-telegram-bot-api-secret-token", "secret-v1")
        .body(update_payload(1, 5))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    built.dispatchers[0].drain_once().await;
    assert!(rx1.recv().await.is_some());
    assert!(rx2.try_recv().is_err());

    // Rewrite config with secret-v2, downstream2, and ingress allowlist
    let v2_toml = format!(
        r#"
listen = "127.0.0.1:0"

[outbox]
path = "{}"

[admin]
token = "{ADMIN_TOKEN}"

[ingress]
allow_cidrs = ["198.51.100.0/24"]
trust_proxy_headers = true
trusted_proxy_cidrs = ["127.0.0.1/32"]

[[bots]]
id = "demo"
downstream_url = "{downstream2}"
webhook_secret = "secret-v2"
rate_limit_per_minute = 30
"#,
        db.display()
    );
    std::fs::write(&cfg_path, &v2_toml).unwrap();
    let report = built.state.reload_from_path(&cfg_path).unwrap();
    assert_eq!(report.updated_bots, vec!["demo".to_owned()]);
    assert!(report.ingress_changed);

    // Without allowed X-Forwarded-For -> 403
    let resp = client
        .post(format!("http://{addr}/webhooks/demo"))
        .header("content-type", "application/json")
        .header("x-telegram-bot-api-secret-token", "secret-v2")
        .body(update_payload(2, 5))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // Old secret with allowed IP -> 401
    let resp = client
        .post(format!("http://{addr}/webhooks/demo"))
        .header("content-type", "application/json")
        .header("x-telegram-bot-api-secret-token", "secret-v1")
        .header("x-forwarded-for", "198.51.100.42")
        .body(update_payload(2, 5))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // New secret with allowed IP -> 200 and delivers to downstream2
    let resp = client
        .post(format!("http://{addr}/webhooks/demo"))
        .header("content-type", "application/json")
        .header("x-telegram-bot-api-secret-token", "secret-v2")
        .header("x-forwarded-for", "198.51.100.42")
        .body(update_payload(2, 5))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    built.dispatchers[0].drain_once().await;
    let body2 = rx2.recv().await.expect("downstream2 should receive update");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&body2).unwrap()["update_id"],
        2
    );
    assert!(rx1.try_recv().is_err());

    // Admin replay also uses reloaded downstream2
    let replay_resp = client
        .post(format!("http://{addr}/outbox/replay"))
        .header("authorization", format!("Bearer {ADMIN_TOKEN}"))
        .json(&json!({ "bot_id": "demo", "update_id": 1 }))
        .send()
        .await
        .unwrap();
    assert_eq!(replay_resp.status(), StatusCode::OK);
    let replayed = rx2
        .recv()
        .await
        .expect("downstream2 should receive replayed update");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&replayed).unwrap()["update_id"],
        1
    );

    // Write broken TOML containing an inline secret -> reload fails, error does NOT
    // leak the secret via Display, Debug, or anyhow chains, and old v2 config stays active.
    std::fs::write(
        &cfg_path,
        format!(
            "listen = \"127.0.0.1:0\"\n[[bots]]\nid = \"demo\"\ndownstream_url = \"{downstream2}\"\nwebhook_secret = \"never-leak-on-reload\" bad_token\n"
        ),
    )
    .unwrap();
    let reload_err = built.state.reload_from_path(&cfg_path).unwrap_err();
    assert!(
        matches!(&reload_err, config::ConfigError::Parse(_)),
        "expected Parse error, got: {reload_err}"
    );
    let reload_display = reload_err.to_string();
    let reload_debug = format!("{reload_err:?}");
    assert!(
        !reload_display.contains("never-leak-on-reload"),
        "reload parse error Display leaked secret: {reload_display}"
    );
    assert!(
        !reload_debug.contains("never-leak-on-reload"),
        "reload parse error Debug leaked secret: {reload_debug}"
    );
    let reload_anyhow = anyhow::Error::from(reload_err);
    assert!(
        !format!("{reload_anyhow:?}").contains("never-leak-on-reload"),
        "reload anyhow Debug leaked secret"
    );
    assert!(
        !format!("{reload_anyhow:#}").contains("never-leak-on-reload"),
        "reload anyhow alternate Display leaked secret"
    );

    // Type mismatch with numeric/string literals on reload must also redact values.
    std::fs::write(
        &cfg_path,
        format!(
            "listen = \"127.0.0.1:0\"\n[[bots]]\nid = \"demo\"\ndownstream_url = \"{downstream2}\"\nwebhook_secret = 9876543210\n"
        ),
    )
    .unwrap();
    let num_err = built.state.reload_from_path(&cfg_path).unwrap_err();
    assert!(matches!(&num_err, config::ConfigError::Parse(_)));
    let num_display = num_err.to_string();
    let num_debug = format!("{num_err:?}");
    assert!(
        !num_display.contains("9876543210") && !num_debug.contains("9876543210"),
        "numeric reload literal leaked: display={num_display} debug={num_debug}"
    );
    assert!(
        num_display.contains("invalid type: <redacted>, expected"),
        "expected redacted invalid type diagnostic, got: {num_display}"
    );

    std::fs::write(
        &cfg_path,
        format!(
            "listen = \"127.0.0.1:0\"\n[outbox]\nmax_pending = \"never-leak-string-secret\"\n[[bots]]\nid = \"demo\"\ndownstream_url = \"{downstream2}\"\nwebhook_secret = \"secret-v2\"\n"
        ),
    )
    .unwrap();
    let str_err = built.state.reload_from_path(&cfg_path).unwrap_err();
    assert!(matches!(&str_err, config::ConfigError::Parse(_)));
    let str_display = str_err.to_string();
    let str_debug = format!("{str_err:?}");
    assert!(
        !str_display.contains("never-leak-string-secret")
            && !str_debug.contains("never-leak-string-secret"),
        "string reload literal leaked: display={str_display} debug={str_debug}"
    );
    assert!(
        str_display.contains("invalid type: <redacted>, expected"),
        "expected redacted invalid type diagnostic, got: {str_display}"
    );

    let resp = client
        .post(format!("http://{addr}/webhooks/demo"))
        .header("content-type", "application/json")
        .header("x-telegram-bot-api-secret-token", "secret-v2")
        .header("x-forwarded-for", "198.51.100.42")
        .body(update_payload(3, 5))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    built.dispatchers[0].drain_once().await;
    assert!(rx2.recv().await.is_some());
}

#[tokio::test]
async fn downstream_url_hot_reload_resets_open_circuit_breaker_immediately() {
    // Bind and drop a listener to guarantee a closed (failing) downstream port.
    let dead_port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let dead_url = format!("http://127.0.0.1:{dead_port}/webhook");
    let (healthy_url, mut rx) = stub_downstream().await;

    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("outbox.db");
    let make_toml = |url: &str| {
        format!(
            r#"
listen = "127.0.0.1:0"

[outbox]
path = "{}"
poll_interval_ms = 50

[circuit_breaker]
failure_threshold = 2
cooldown_secs = 60
max_cooldown_secs = 600

[[bots]]
id = "demo"
downstream_url = "{url}"
webhook_secret = "secret-v1"
"#,
            db.display()
        )
    };

    let cfg1 = config::load_from_str(&make_toml(&dead_url)).unwrap();
    let built = app::build_router(cfg1).await.unwrap();
    let dispatcher = std::sync::Arc::clone(&built.dispatchers[0]);
    let state = built.state.clone();
    let addr = serve_with_connect_info(built.router).await;
    let client = reqwest::Client::new();

    // Run the real dispatcher loop in the background so we also verify that
    // hot-reload wakes it out of its 60s `Decision::Deny` cooldown sleep.
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let disp_handle = tokio::spawn(std::sync::Arc::clone(&dispatcher).run(shutdown_rx));

    // Send 2 updates in different chats to trip the threshold-2 breaker against dead_url.
    for id in [1i64, 2i64] {
        let resp = client
            .post(format!("http://{addr}/webhooks/demo"))
            .header("content-type", "application/json")
            .header("x-telegram-bot-api-secret-token", "secret-v1")
            .body(update_payload(id, id))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    // Wait until the circuit breaker opens (`Decision::Deny`).
    let mut opened = false;
    for _ in 0..100 {
        if matches!(
            dispatcher.decide(),
            telegateway::outbox::Decision::Deny { .. }
        ) {
            opened = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(opened, "circuit breaker should open after 2 failures");

    // Hot-reload downstream_url to healthy_url -> breaker resets immediately.
    let cfg2 = config::load_from_str(&make_toml(&healthy_url)).unwrap();
    let report = state.reload_from_config(&cfg2).unwrap();
    assert_eq!(report.updated_bots, vec!["demo".to_owned()]);
    assert_eq!(dispatcher.decide(), telegateway::outbox::Decision::Allow);

    // Next update must deliver immediately without waiting out the 60s cooldown.
    let resp = client
        .post(format!("http://{addr}/webhooks/demo"))
        .header("content-type", "application/json")
        .header("x-telegram-bot-api-secret-token", "secret-v1")
        .body(update_payload(3, 99))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let delivered = tokio::time::timeout(Duration::from_secs(3), rx.recv())
        .await
        .expect("update should deliver immediately after downstream_url reload, not wait 60s")
        .expect("downstream channel closed");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&delivered).unwrap()["update_id"],
        3
    );

    let _ = shutdown_tx.send(true);
    let _ = disp_handle.await;
}

#[tokio::test]
async fn https_server_with_connect_info_enforces_ingress_allowlist() {
    telegateway::ensure_crypto_provider();
    let (downstream, mut rx) = stub_downstream().await;
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("outbox.db");

    let certified_key = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let cert_path = dir.path().join("cert.pem");
    let key_path = dir.path().join("key.pem");
    std::fs::write(&cert_path, certified_key.cert.pem()).unwrap();
    std::fs::write(&key_path, certified_key.signing_key.serialize_pem()).unwrap();

    let make_toml = |allow_loopback: bool| {
        let ingress_block = if allow_loopback {
            r#"allow_cidrs = ["127.0.0.1/32", "::1/128"]"#
        } else {
            "telegram_ip_allowlist = true"
        };
        format!(
            r#"
listen = "127.0.0.1:0"

[outbox]
path = "{}"

[tls]
cert_path = "{}"
key_path = "{}"

[ingress]
{ingress_block}

[[bots]]
id = "demo"
downstream_url = "{downstream}"
webhook_secret = "secret-v1"
"#,
            db.display(),
            cert_path.display(),
            key_path.display()
        )
    };

    let cfg = config::load_from_str(&make_toml(false)).unwrap();
    let built = app::build_router(cfg).await.unwrap();
    let rustls_config = axum_server::tls_rustls::RustlsConfig::from_pem_file(&cert_path, &key_path)
        .await
        .unwrap();
    let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    std_listener.set_nonblocking(true).unwrap();
    let addr = std_listener.local_addr().unwrap();
    let router = built.router;
    tokio::spawn(async move {
        axum_server::from_tcp_rustls(std_listener, rustls_config)
            .unwrap()
            .serve(router.into_make_service_with_connect_info::<SocketAddr>())
            .await
            .unwrap();
    });

    let client = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .build()
        .unwrap();

    // Wait for HTTPS server to accept requests on /healthz.
    let mut ready = false;
    for _ in 0..50 {
        if let Ok(resp) = client.get(format!("https://{addr}/healthz")).send().await
            && resp.status() == StatusCode::OK
        {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(ready, "HTTPS server did not become ready");

    // Loopback peer rejected by Telegram allowlist over HTTPS -> 403 Forbidden.
    let resp = client
        .post(format!("https://{addr}/webhooks/demo"))
        .header("content-type", "application/json")
        .header("x-telegram-bot-api-secret-token", "secret-v1")
        .body(update_payload(500, 1))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // Hot-reload allowlist to permit loopback -> 200 OK over HTTPS and delivers.
    let cfg_allow = config::load_from_str(&make_toml(true)).unwrap();
    let report = built.state.reload_from_config(&cfg_allow).unwrap();
    assert!(report.ingress_changed);

    let resp = client
        .post(format!("https://{addr}/webhooks/demo"))
        .header("content-type", "application/json")
        .header("x-telegram-bot-api-secret-token", "secret-v1")
        .body(update_payload(501, 1))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    built.dispatchers[0].drain_once().await;
    let body = rx
        .recv()
        .await
        .expect("downstream should receive HTTPS update");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&body).unwrap()["update_id"],
        501
    );
}

#[cfg(unix)]
struct ChildGuard(std::process::Child);

#[cfg(unix)]
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[cfg(unix)]
fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

#[cfg(unix)]
#[tokio::test]
async fn sighup_hot_reloads_running_binary_secret_and_downstream_without_tls() {
    let (downstream1, mut rx1) = stub_downstream().await;
    let (downstream2, mut rx2) = stub_downstream().await;
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("outbox.db");
    let cfg_path = dir.path().join("config.toml");
    let port = free_port();

    let v1_toml = format!(
        r#"
listen = "127.0.0.1:{port}"

[outbox]
path = "{}"
poll_interval_ms = 50

[[bots]]
id = "demo"
downstream_url = "{downstream1}"
webhook_secret = "secret-v1"
rate_limit_per_minute = 30
"#,
        db.display()
    );
    std::fs::write(&cfg_path, &v1_toml).unwrap();

    let child = std::process::Command::new(env!("CARGO_BIN_EXE_telegateway"))
        .arg("--config")
        .arg(&cfg_path)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("spawn telegateway binary");
    let pid = child.id();
    let mut guard = ChildGuard(child);

    let client = reqwest::Client::new();
    let base = format!("http://127.0.0.1:{port}");

    // Wait for /healthz to answer 200
    let mut ready = false;
    for _ in 0..50 {
        if let Ok(resp) = client.get(format!("{base}/healthz")).send().await
            && resp.status() == StatusCode::OK
        {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(ready, "telegateway did not become ready on {base}");

    // Verify v1 secret works and delivers to downstream1
    let resp = client
        .post(format!("{base}/webhooks/demo"))
        .header("content-type", "application/json")
        .header("x-telegram-bot-api-secret-token", "secret-v1")
        .body(update_payload(1, 9))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let delivered1 = tokio::time::timeout(Duration::from_secs(5), rx1.recv())
        .await
        .expect("timed out waiting for downstream1")
        .expect("downstream1 channel closed");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&delivered1).unwrap()["update_id"],
        1
    );

    // Rewrite config with secret-v2 and downstream2, then send SIGHUP
    let v2_toml = format!(
        r#"
listen = "127.0.0.1:{port}"

[outbox]
path = "{}"
poll_interval_ms = 50

[[bots]]
id = "demo"
downstream_url = "{downstream2}"
webhook_secret = "secret-v2"
rate_limit_per_minute = 30
"#,
        db.display()
    );
    std::fs::write(&cfg_path, &v2_toml).unwrap();

    let kill_status = std::process::Command::new("kill")
        .args(["-HUP", &pid.to_string()])
        .status()
        .expect("run kill -HUP");
    assert!(kill_status.success(), "kill -HUP failed");

    // Wait until secret-v1 is rejected with 401
    let mut reloaded = false;
    for _ in 0..50 {
        let resp = client
            .post(format!("{base}/webhooks/demo"))
            .header("content-type", "application/json")
            .header("x-telegram-bot-api-secret-token", "secret-v1")
            .body(update_payload(2, 9))
            .send()
            .await
            .unwrap();
        if resp.status() == StatusCode::UNAUTHORIZED {
            reloaded = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(reloaded, "secret-v1 was not rejected after SIGHUP");

    // Send update with secret-v2 -> must be accepted and delivered to downstream2
    let resp = client
        .post(format!("{base}/webhooks/demo"))
        .header("content-type", "application/json")
        .header("x-telegram-bot-api-secret-token", "secret-v2")
        .body(update_payload(2, 9))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let delivered2 = tokio::time::timeout(Duration::from_secs(5), rx2.recv())
        .await
        .expect("timed out waiting for downstream2")
        .expect("downstream2 channel closed");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&delivered2).unwrap()["update_id"],
        2
    );
    assert!(
        rx1.try_recv().is_err(),
        "downstream1 must not receive v2 update"
    );

    // Gracefully terminate with SIGTERM
    let term_status = std::process::Command::new("kill")
        .args(["-TERM", &pid.to_string()])
        .status()
        .expect("run kill -TERM");
    assert!(term_status.success());
    let exit_status = tokio::task::spawn_blocking(move || guard.0.wait())
        .await
        .unwrap()
        .unwrap();
    assert!(
        exit_status.success(),
        "expected clean exit on SIGTERM, got {exit_status}"
    );
}

#[tokio::test]
async fn reload_applies_per_bot_tuning_and_downstream_secret_live() {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<(axum::http::HeaderMap, String)>();
    let downstream_router = Router::new().route(
        "/webhook",
        post(move |headers: axum::http::HeaderMap, body: String| {
            let tx = tx.clone();
            async move {
                let _ = tx.send((headers, body));
                "ok"
            }
        }),
    );
    let ds_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ds_url = format!("http://{}/webhook", ds_listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(ds_listener, downstream_router).await.unwrap();
    });

    // Slow downstream (sleeps 2.5s) to verify reloaded delivery_timeout_secs = 1.
    let slow_router = Router::new().route(
        "/webhook",
        post(|| async {
            tokio::time::sleep(Duration::from_millis(2500)).await;
            "ok"
        }),
    );
    let slow_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let slow_url = format!("http://{}/webhook", slow_listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(slow_listener, slow_router).await.unwrap();
    });

    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("outbox.db");
    let v1_toml = format!(
        r#"
listen = "127.0.0.1:0"

[outbox]
path = "{}"
max_pending = 10

[admin]
token = "{ADMIN_TOKEN}"
metrics = false

[[bots]]
id = "demo"
downstream_url = "{ds_url}"
webhook_secret = "secret-v1"
rate_limit_per_minute = 60
rate_limit_burst = 10
delivery_timeout_secs = 25
delivery_concurrency = 2
"#,
        db.display()
    );
    let cfg = config::load_from_str(&v1_toml).unwrap();
    let built = app::build_router(cfg).await.unwrap();
    let state = built.state.clone();
    let base = format!("http://{}", serve_with_connect_info(built.router).await);
    let client = reqwest::Client::new();

    // Update 1 delivered without downstream_secret -> no signature header.
    let resp = client
        .post(format!("{base}/webhooks/demo"))
        .header("content-type", "application/json")
        .header("x-telegram-bot-api-secret-token", "secret-v1")
        .body(update_payload(1, 10))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    built.dispatchers[0].drain_once().await;
    let (h1, _) = rx.recv().await.unwrap();
    assert!(!h1.contains_key("x-telegateway-signature"));
    assert!(!h1.contains_key("x-telegateway-timestamp"));

    // Reload: enable downstream_secret, tighten max_pending=1, burst=2, global=3,
    // delivery_timeout_secs=1, and change restart-only delivery_concurrency + admin.metrics.
    let hmac_secret = "live-reloaded-hmac-secret-0123456789";
    let v2_toml = format!(
        r#"
listen = "127.0.0.1:0"

[outbox]
path = "{}"
max_pending = 10

[admin]
token = "{ADMIN_TOKEN}"
metrics = true

[[bots]]
id = "demo"
downstream_url = "{ds_url}"
webhook_secret = "secret-v1"
rate_limit_per_minute = 60
rate_limit_burst = 2
global_rate_limit_per_minute = 3
delivery_timeout_secs = 1
delivery_concurrency = 8
max_pending = 1
downstream_secret = "{hmac_secret}"
"#,
        db.display()
    );
    let v2_cfg = config::load_from_str(&v2_toml).unwrap();
    let report = state.reload_from_config(&v2_cfg).unwrap();
    assert_eq!(report.updated_bots, vec!["demo".to_owned()]);
    assert!(
        report
            .restart_required_changes
            .contains(&"bots[demo].delivery_concurrency".to_owned())
    );
    assert!(
        report
            .restart_required_changes
            .contains(&"admin.metrics".to_owned())
    );
    assert_eq!(state.bot("demo").unwrap().delivery_concurrency, Some(2));

    // Update 2 accepted; update 3 hits reloaded per-bot max_pending=1 -> 503.
    let resp = client
        .post(format!("{base}/webhooks/demo"))
        .header("content-type", "application/json")
        .header("x-telegram-bot-api-secret-token", "secret-v1")
        .body(update_payload(2, 10))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let resp = client
        .post(format!("{base}/webhooks/demo"))
        .header("content-type", "application/json")
        .header("x-telegram-bot-api-secret-token", "secret-v1")
        .body(update_payload(3, 10))
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::SERVICE_UNAVAILABLE,
        "reloaded per-bot max_pending=1 must shed 2nd pending update"
    );

    // Drain update 2 and verify live-reloaded HMAC-SHA256 signature.
    built.dispatchers[0].drain_once().await;
    let (h2, body2) = rx.recv().await.unwrap();
    let ts: i64 = h2
        .get("x-telegateway-timestamp")
        .expect("timestamp header after reload")
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    let sig = h2
        .get("x-telegateway-signature")
        .expect("signature header after reload")
        .to_str()
        .unwrap();
    let expected = telegateway::outbox::sign_downstream_payload(hmac_secret, "demo", ts, 2, &body2);
    assert_eq!(sig, expected);

    // Relax max_pending=10, keep burst=2 and global=3, and point at slow_url with timeout=1s.
    let v3_toml = format!(
        r#"
listen = "127.0.0.1:0"

[outbox]
path = "{}"
max_pending = 10

[admin]
token = "{ADMIN_TOKEN}"
metrics = false

[[bots]]
id = "demo"
downstream_url = "{slow_url}"
webhook_secret = "secret-v1"
rate_limit_per_minute = 60
rate_limit_burst = 2
global_rate_limit_per_minute = 3
delivery_timeout_secs = 1
delivery_concurrency = 2
max_pending = 10
"#,
        db.display()
    );
    let v3_cfg = config::load_from_str(&v3_toml).unwrap();
    state.reload_from_config(&v3_cfg).unwrap();

    // Update 4 accepted (chat 10, burst token 2/2 and global token 2/3) — wait: burst/global were
    // unchanged between v2 and v3 so update 2 already spent 1 token on chat 10 and 1 global token!
    // Chat 10 has 1 burst token left; next chat 10 update is rate limited.
    let resp = client
        .post(format!("{base}/webhooks/demo"))
        .header("content-type", "application/json")
        .header("x-telegram-bot-api-secret-token", "secret-v1")
        .body(update_payload(4, 10))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.text().await.unwrap(), "ok");

    let resp = client
        .post(format!("{base}/webhooks/demo"))
        .header("content-type", "application/json")
        .header("x-telegram-bot-api-secret-token", "secret-v1")
        .body(update_payload(5, 10))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.text().await.unwrap(),
        "rate limited",
        "reloaded burst=2 must rate-limit 3rd update in chat 10"
    );

    // Chat 20 uses the 3rd global token; chat 30 is blocked by global=3.
    let resp = client
        .post(format!("{base}/webhooks/demo"))
        .header("content-type", "application/json")
        .header("x-telegram-bot-api-secret-token", "secret-v1")
        .body(update_payload(6, 20))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.text().await.unwrap(), "ok");

    let resp = client
        .post(format!("{base}/webhooks/demo"))
        .header("content-type", "application/json")
        .header("x-telegram-bot-api-secret-token", "secret-v1")
        .body(update_payload(7, 30))
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp.text().await.unwrap(),
        "rate limited",
        "reloaded global_rate_limit_per_minute=3 must cap aggregate traffic"
    );

    // Live-reloaded delivery_timeout_secs=1 times out against slow_url (~2.5s).
    let started = std::time::Instant::now();
    built.dispatchers[0].drain_once().await;
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "delivery should time out in ~1s per reloaded delivery_timeout_secs, took {:?}",
        started.elapsed()
    );
    let rows = built.store.list("pending", Some("demo"), 10).await.unwrap();
    assert!(
        rows.iter()
            .any(|r| r.update_id == 4 && r.last_error.is_some()),
        "update 4 should have failed with timeout and stayed pending: {rows:?}"
    );
}

#[tokio::test]
async fn reload_downstream_url_resets_breaker_in_status_and_prometheus_metrics() {
    let fail_router = Router::new().route(
        "/webhook",
        post(|| async { axum::http::StatusCode::INTERNAL_SERVER_ERROR }),
    );
    let fail_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fail_url = format!("http://{}/webhook", fail_listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(fail_listener, fail_router).await.unwrap();
    });

    let (ok_url, _rx) = stub_downstream().await;
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("outbox.db");
    let make_toml = |url: &str| {
        format!(
            r#"
listen = "127.0.0.1:0"

[outbox]
path = "{}"

[circuit_breaker]
failure_threshold = 1
cooldown_secs = 300
max_cooldown_secs = 600

[admin]
token = "{ADMIN_TOKEN}"
metrics = true

[[bots]]
id = "demo"
downstream_url = "{url}"
webhook_secret = "secret-v1"
"#,
            db.display()
        )
    };

    let built = app::build_router(config::load_from_str(&make_toml(&fail_url)).unwrap())
        .await
        .unwrap();
    let state = built.state.clone();
    let base = format!("http://{}", serve_with_connect_info(built.router).await);
    let client = reqwest::Client::new();

    // Trigger 1 failure to open the breaker.
    let resp = client
        .post(format!("{base}/webhooks/demo"))
        .header("content-type", "application/json")
        .header("x-telegram-bot-api-secret-token", "secret-v1")
        .body(update_payload(100, 1))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    built.dispatchers[0].drain_once().await;

    // Both /status and /metrics report breaker open.
    let status_open: serde_json::Value = client
        .get(format!("{base}/status"))
        .header("authorization", format!("Bearer {ADMIN_TOKEN}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(status_open["bots"][0]["breaker"], "open");

    let metrics_open = client
        .get(format!("{base}/metrics"))
        .header("authorization", format!("Bearer {ADMIN_TOKEN}"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        metrics_open.contains("telegateway_breaker_state{bot_id=\"demo\"} 1\n"),
        "expected open breaker gauge in /metrics:\n{metrics_open}"
    );

    // Reload downstream_url -> breaker resets immediately in /status AND /metrics.
    let report = state
        .reload_from_config(&config::load_from_str(&make_toml(&ok_url)).unwrap())
        .unwrap();
    assert_eq!(report.updated_bots, vec!["demo".to_owned()]);

    let status_closed: serde_json::Value = client
        .get(format!("{base}/status"))
        .header("authorization", format!("Bearer {ADMIN_TOKEN}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(status_closed["bots"][0]["breaker"], "closed");

    let metrics_closed = client
        .get(format!("{base}/metrics"))
        .header("authorization", format!("Bearer {ADMIN_TOKEN}"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        metrics_closed.contains("telegateway_breaker_state{bot_id=\"demo\"} 0\n"),
        "expected closed breaker gauge in /metrics immediately after reload:\n{metrics_closed}"
    );
}

#[tokio::test]
async fn reload_from_path_rereads_rotated_webhook_and_downstream_secret_files() {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<(axum::http::HeaderMap, String)>();
    let downstream_router = Router::new().route(
        "/webhook",
        post(move |headers: axum::http::HeaderMap, body: String| {
            let tx = tx.clone();
            async move {
                let _ = tx.send((headers, body));
                "ok"
            }
        }),
    );
    let ds_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ds_url = format!("http://{}/webhook", ds_listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(ds_listener, downstream_router).await.unwrap();
    });

    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("outbox.db");
    let secrets_dir = dir.path().join("secrets");
    std::fs::create_dir(&secrets_dir).unwrap();

    let webhook_file = secrets_dir.join("webhook.secret");
    let downstream_file = secrets_dir.join("downstream.secret");
    let downstream_v1 = "downstream-secret-v1-0123456789abcdef";
    let downstream_v2 = "downstream-secret-v2-fedcba9876543210";
    std::fs::write(&webhook_file, "webhook-secret-v1\n").unwrap();
    std::fs::write(&downstream_file, format!("{downstream_v1}\n")).unwrap();

    let cfg_path = dir.path().join("config.toml");
    let cfg_toml = format!(
        r#"
listen = "127.0.0.1:0"

[outbox]
path = "{}"

[[bots]]
id = "demo"
downstream_url = "{ds_url}"
webhook_secret_file = "secrets/webhook.secret"
downstream_secret_file = "secrets/downstream.secret"
"#,
        db.display()
    );
    std::fs::write(&cfg_path, &cfg_toml).unwrap();

    let cfg = config::load(&cfg_path).unwrap();
    let built = app::build_router(cfg).await.unwrap();
    let addr = serve_with_connect_info(built.router).await;
    let client = reqwest::Client::new();

    // v1 secrets active before rotation
    let resp = client
        .post(format!("http://{addr}/webhooks/demo"))
        .header("content-type", "application/json")
        .header("x-telegram-bot-api-secret-token", "webhook-secret-v1")
        .body(update_payload(1, 10))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    built.dispatchers[0].drain_once().await;
    let (h1, body1) = rx.recv().await.unwrap();
    let ts1: i64 = h1
        .get("x-telegateway-timestamp")
        .expect("timestamp header before reload")
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(
        h1.get("x-telegateway-signature").unwrap().to_str().unwrap(),
        telegateway::outbox::sign_downstream_payload(downstream_v1, "demo", ts1, 1, &body1)
    );

    // Rotate ONLY the secret files on disk (config.toml is untouched) and hot-reload
    std::fs::write(&webhook_file, "webhook-secret-v2\r\n").unwrap();
    std::fs::write(&downstream_file, format!("{downstream_v2}\r\n")).unwrap();
    let report = built.state.reload_from_path(&cfg_path).unwrap();
    assert_eq!(report.updated_bots, vec!["demo".to_owned()]);

    // Old webhook secret is rejected with 401
    let resp = client
        .post(format!("http://{addr}/webhooks/demo"))
        .header("content-type", "application/json")
        .header("x-telegram-bot-api-secret-token", "webhook-secret-v1")
        .body(update_payload(2, 10))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // New webhook secret is accepted and outbound request is signed with rotated downstream_secret_file
    let resp = client
        .post(format!("http://{addr}/webhooks/demo"))
        .header("content-type", "application/json")
        .header("x-telegram-bot-api-secret-token", "webhook-secret-v2")
        .body(update_payload(2, 10))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    built.dispatchers[0].drain_once().await;
    let (h2, body2) = rx.recv().await.unwrap();
    let ts2: i64 = h2
        .get("x-telegateway-timestamp")
        .expect("timestamp header after reload")
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(
        h2.get("x-telegateway-signature").unwrap().to_str().unwrap(),
        telegateway::outbox::sign_downstream_payload(downstream_v2, "demo", ts2, 2, &body2)
    );

    // Rotating a secret file to an invalid value fails reload cleanly and keeps v2 active
    std::fs::write(&downstream_file, "too-short-rotated-secret\n").unwrap();
    let err = built.state.reload_from_path(&cfg_path).unwrap_err();
    let err_msg = err.to_string();
    assert!(
        matches!(err, config::ConfigError::Validation(_)),
        "expected validation error, got: {err_msg}"
    );
    assert!(err_msg.contains("downstream_secret_file"), "{err_msg}");
    assert!(!err_msg.contains("too-short-rotated-secret"), "{err_msg}");

    let resp = client
        .post(format!("http://{addr}/webhooks/demo"))
        .header("content-type", "application/json")
        .header("x-telegram-bot-api-secret-token", "webhook-secret-v2")
        .body(update_payload(3, 10))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    built.dispatchers[0].drain_once().await;
    let (h3, body3) = rx.recv().await.unwrap();
    let ts3: i64 = h3
        .get("x-telegateway-timestamp")
        .unwrap()
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(
        h3.get("x-telegateway-signature").unwrap().to_str().unwrap(),
        telegateway::outbox::sign_downstream_payload(downstream_v2, "demo", ts3, 3, &body3)
    );
}

#[tokio::test]
async fn stale_in_flight_failure_does_not_retrip_breaker_after_downstream_reload() {
    use std::sync::Arc;
    use tokio::sync::Barrier;

    let entered = Arc::new(Barrier::new(2));
    let release = Arc::new(Barrier::new(2));

    // Old downstream (URL 1): pauses at `entered`, waits for `release`, then returns 500.
    let entered_srv = Arc::clone(&entered);
    let release_srv = Arc::clone(&release);
    let failing_router = Router::new().route(
        "/webhook",
        post(move |_body: String| {
            let entered_srv = Arc::clone(&entered_srv);
            let release_srv = Arc::clone(&release_srv);
            async move {
                entered_srv.wait().await;
                release_srv.wait().await;
                axum::http::StatusCode::INTERNAL_SERVER_ERROR
            }
        }),
    );
    let fail_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url1 = format!("http://{}/webhook", fail_listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(fail_listener, failing_router).await.unwrap();
    });

    // Healthy replacement downstream (URL 2).
    let (url2, mut rx2) = stub_downstream().await;

    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("outbox.db");
    let make_toml = |downstream_url: &str| {
        format!(
            r#"
listen = "127.0.0.1:0"

[outbox]
path = "{}"

[circuit_breaker]
failure_threshold = 1
cooldown_secs = 300
max_cooldown_secs = 600

[[bots]]
id = "demo"
downstream_url = "{downstream_url}"
webhook_secret = "secret-v1"
"#,
            db.display()
        )
    };

    let cfg1 = config::load_from_str(&make_toml(&url1)).unwrap();
    let built = app::build_router(cfg1).await.unwrap();

    // Enqueue update 1 and start draining against URL 1.
    built
        .store
        .insert("demo", 1, Some(10), &update_payload(1, 10))
        .await
        .unwrap();
    let dispatcher = Arc::clone(&built.dispatchers[0]);
    let drain_task = tokio::spawn(async move { dispatcher.drain_once().await });

    // Wait deterministically until URL 1 has received update 1 (request is in flight).
    entered.wait().await;

    // Hot-reload downstream_url from URL 1 to healthy URL 2 while update 1 is still in flight.
    let cfg2 = config::load_from_str(&make_toml(&url2)).unwrap();
    let report = built.state.reload_from_config(&cfg2).unwrap();
    assert_eq!(report.updated_bots, vec!["demo".to_owned()]);
    assert_eq!(
        built.state.breaker("demo").unwrap().state(),
        telegateway::outbox::BreakerState::Closed
    );

    // Release URL 1 so the stale in-flight request completes with HTTP 500.
    release.wait().await;
    drain_task.await.unwrap();

    // Because URL 1 was started under the pre-reload breaker generation, its 500
    // MUST NOT trip the freshly reset threshold-1 breaker.
    assert_eq!(
        built.state.breaker("demo").unwrap().state(),
        telegateway::outbox::BreakerState::Closed,
        "stale in-flight failure must not re-trip breaker after downstream_url reload"
    );

    // Enqueue update 2 on a different chat and verify it delivers immediately to URL 2.
    built
        .store
        .insert("demo", 2, Some(20), &update_payload(2, 20))
        .await
        .unwrap();
    built.dispatchers[0].drain_once().await;
    let body = rx2
        .recv()
        .await
        .expect("update 2 must deliver immediately to healthy URL 2");
    let parsed: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(parsed["update_id"], 2);
}
