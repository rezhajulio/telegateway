// telegateway — Copyright (C) 2026 Rezha Julio
// SPDX-License-Identifier: AGPL-3.0-or-later
//! OpenTelemetry configuration, initialization, and the instruments the
//! pipeline records on.
use telegateway::{config, otel, outbox::Store};
use tempfile::NamedTempFile;

fn temp_db() -> NamedTempFile {
    NamedTempFile::new().unwrap()
}

fn base_toml(extra: &str) -> String {
    format!(
        r#"
listen = "127.0.0.1:0"

{extra}
[[bots]]
id = "demo"
downstream_url = "http://127.0.0.1:9/"
webhook_secret = "secret"
"#
    )
}

#[test]
fn otel_config_parses_with_defaults() {
    let cfg = config::load_from_str(&base_toml("[otel]\nendpoint = \"http://localhost:4318\"\n"))
        .unwrap();
    let otel = cfg.otel.expect("otel should be configured");
    assert_eq!(otel.endpoint, "http://localhost:4318");
    assert_eq!(otel.service_name, "telegateway");
}

#[test]
fn otel_config_accepts_custom_service_name() {
    let cfg = config::load_from_str(&base_toml(
        "[otel]\nendpoint = \"http://localhost:4318\"\nservice_name = \"gw-prod\"\n",
    ))
    .unwrap();
    assert_eq!(cfg.otel.unwrap().service_name, "gw-prod");
}

#[test]
fn otel_absent_by_default() {
    let cfg = config::load_from_str(&base_toml("")).unwrap();
    assert!(cfg.otel.is_none());
}

#[test]
fn otel_endpoint_must_be_a_url() {
    let err = config::load_from_str(&base_toml("[otel]\nendpoint = \"not a url\"\n"))
        .expect_err("invalid endpoint should fail validation");
    assert!(err.to_string().contains("otel.endpoint"), "{err}");
}

#[test]
fn otel_init_without_config_is_noop() {
    let mut otel = otel::init(None).unwrap();
    assert!(otel.take_tracing_layer().is_none());
    // Recording on no-op instruments must never panic.
    let m = otel::metrics();
    let attrs = otel::bot_attrs("demo");
    m.updates_accepted.add(1, &attrs);
    m.updates_delivered.add(1, &attrs);
    m.updates_failed.add(1, &attrs);
    m.updates_dead_lettered.add(1, &attrs);
    m.updates_replayed.add(1, &attrs);
    m.updates_rate_limited.add(1, &attrs);
    m.updates_duplicate.add(1, &attrs);
    m.updates_shed.add(1, &attrs);
    m.updates_rejected
        .add(1, otel::unknown_bot_rejection_attrs());
    let precomputed = otel::BotRejectionAttrs::new("demo");
    m.updates_rejected.add(
        1,
        precomputed.for_reason(telegateway::metrics::RejectionReason::BadSecret),
    );
    m.updates_rejected
        .add(1, &otel::bot_rejection_attrs("demo", "bad_secret"));
    m.delivery_latency_ms.record(12.5, &attrs);
    m.outbox_pending.record(3, &attrs);
    m.outbox_dead.record(2, &attrs);
    m.breaker_state.record(0, &attrs);
}

#[test]
fn otel_init_with_dead_endpoint_still_succeeds() {
    // Telemetry must never break the gateway: exporter setup is lazy, so
    // an unreachable collector is fine at startup.
    let cfg = config::OtelConfig {
        endpoint: "http://127.0.0.1:1".to_owned(),
        service_name: "telegateway".to_owned(),
    };
    let mut otel = otel::init(Some(&cfg)).unwrap();
    assert!(otel.take_tracing_layer().is_some());
    otel.shutdown();
}

#[tokio::test]
async fn otel_https_endpoint_initiates_tls_handshake() {
    use tokio::io::AsyncReadExt;
    use tracing_subscriber::layer::SubscriberExt;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let (tx, rx) = tokio::sync::oneshot::channel::<u8>();
    tokio::spawn(async move {
        if let Ok((mut socket, _)) = listener.accept().await {
            let mut first_byte = [0u8; 1];
            if socket.read_exact(&mut first_byte).await.is_ok() {
                let _ = tx.send(first_byte[0]);
            }
        }
    });

    let cfg = config::OtelConfig {
        endpoint: format!("https://{addr}"),
        service_name: "telegateway".to_owned(),
    };
    let mut otel = otel::init(Some(&cfg)).unwrap();
    let layer = otel.take_tracing_layer().expect("tracing layer present");
    let subscriber = tracing_subscriber::registry().with(layer);

    tracing::subscriber::with_default(subscriber, || {
        let span = tracing::info_span!("test.otlp.tls");
        let _enter = span.enter();
    });

    // Flush the span exporter on a blocking thread so the OTLP client connects
    // and initiates the TLS handshake. Without TLS compiled into the OTLP
    // reqwest client, it rejects the `https` scheme before touching TCP.
    let flush = tokio::task::spawn_blocking(move || otel.shutdown());
    let first_byte = tokio::time::timeout(std::time::Duration::from_secs(5), rx)
        .await
        .expect("timed out waiting for OTLP HTTPS connection (TLS missing?)")
        .expect("listener failed to read first byte");
    let _ = flush.await;

    // 0x16 is the TLS record content type for Handshake (ClientHello).
    assert_eq!(first_byte, 0x16, "expected TLS ClientHello record byte");
}

#[tokio::test]
async fn pending_counts_groups_by_bot() {
    let file = temp_db();
    let path = file.path().to_str().unwrap();
    let store = Store::open(path).await.unwrap();
    store.insert("bot-a", 1, None, "{}").await.unwrap();
    store.insert("bot-a", 2, None, "{}").await.unwrap();
    store.insert("bot-b", 3, None, "{}").await.unwrap();
    store.insert("bot-b", 3, None, "{}").await.unwrap(); // duplicate, ignored

    let mut counts = store.pending_counts().await.unwrap();
    counts.sort();
    assert_eq!(
        counts,
        vec![("bot-a".to_owned(), 2), ("bot-b".to_owned(), 1)]
    );
}

#[tokio::test]
async fn pending_counts_empty_when_nothing_pending() {
    let file = temp_db();
    let path = file.path().to_str().unwrap();
    let store = Store::open(path).await.unwrap();
    assert!(store.pending_counts().await.unwrap().is_empty());
}

#[tokio::test]
async fn gauge_counts_returns_pending_and_dead_in_one_query() {
    let file = temp_db();
    let path = file.path().to_str().unwrap();
    let store = Store::open(path).await.unwrap();

    // Empty store returns empty maps.
    let empty = store.gauge_counts().await.unwrap();
    assert!(empty.pending.is_empty());
    assert!(empty.dead.is_empty());

    // bot-a: 1 pending, 1 delivered, 1 dead.
    store.insert("bot-a", 1, None, "{}").await.unwrap();
    store.insert("bot-a", 2, None, "{}").await.unwrap();
    store.insert("bot-a", 3, None, "{}").await.unwrap();
    let claimed_a = store.claim_due("bot-a", 2).await.unwrap();
    store.mark_delivered(claimed_a[0].id).await.unwrap();
    store.mark_dead(claimed_a[1].id, "400").await.unwrap();

    // bot-b: 2 dead, 0 pending.
    store.insert("bot-b", 10, None, "{}").await.unwrap();
    store.insert("bot-b", 11, None, "{}").await.unwrap();
    let claimed_b = store.claim_due("bot-b", 2).await.unwrap();
    for row in claimed_b {
        store.mark_dead(row.id, "400").await.unwrap();
    }

    let counts = store.gauge_counts().await.unwrap();
    assert_eq!(counts.pending.get("bot-a").copied(), Some(1));
    assert_eq!(counts.pending.get("bot-b").copied(), None);
    assert_eq!(counts.dead.get("bot-a").copied(), Some(1));
    assert_eq!(counts.dead.get("bot-b").copied(), Some(2));
}
