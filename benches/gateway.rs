// telegateway — Copyright (C) 2026 Rezha Julio
// SPDX-License-Identifier: AGPL-3.0-or-later
//! Reproducible release benchmarks covering:
//! 1. JSON envelope extraction (`envelope_from_str` vs DOM `Value` + `envelope`)
//! 2. SQLite outbox queries over 50k retained rows (with `EXPLAIN QUERY PLAN`)
//! 3. End-to-end Axum webhook ingress (duplicate redelivery & new update ingest)
//!
//! Run with `cargo bench`.
use std::hint::black_box;
use std::time::{Duration, Instant};

use axum::{body::Body, http::Request};
use sqlx::Row;
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use telegateway::{app, config, outbox::Store, telegram};
use tower::ServiceExt;

fn small_update_bytes() -> Vec<u8> {
    r#"{"update_id":999001,"message":{"message_id":42,"from":{"id":12345,"is_bot":false,"first_name":"Alice","username":"alice"},"chat":{"id":-1001234567890,"title":"Test Group","type":"supergroup"},"date":1791861980,"text":"hello world"}}"#
        .as_bytes()
        .to_vec()
}

fn large_update_bytes(update_id: i64) -> Vec<u8> {
    let mut entities = String::new();
    for i in 0..80 {
        if i > 0 {
            entities.push(',');
        }
        entities.push_str(&format!(
            r#"{{"offset":{},"length":10,"type":"text_link","url":"https://example.com/item/{i}?ref=telegram_update_payload_padding"}}"#,
            i * 12
        ));
    }
    let text = "x".repeat(4096);
    format!(
        r#"{{"update_id":{update_id},"message":{{"message_id":42,"from":{{"id":12345,"is_bot":false,"first_name":"Alice","last_name":"Example","username":"alice","language_code":"en"}},"chat":{{"id":-1001234567890,"title":"Large Group","type":"supergroup"}},"date":1791861980,"text":"{text}","entities":[{entities}],"reply_markup":{{"inline_keyboard":[[{{"text":"Button 1","callback_data":"cb_1"}},{{"text":"Button 2","callback_data":"cb_2"}}]]}}}}}}"#
    )
    .into_bytes()
}

async fn seed_db(path: &str) {
    let store = Store::open(path).await.unwrap();
    store.close().await;

    let opts = SqliteConnectOptions::new().filename(path);
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(opts)
        .await
        .unwrap();

    let payload = String::from_utf8(large_update_bytes(1)).unwrap();
    let base_ts: i64 = 1_700_000_000_000;
    let mut tx = pool.begin().await.unwrap();

    // 50,000 delivered rows across 5 bots (5,000 expired, 45,000 retained)
    for i in 0..50_000i64 {
        let bot = format!("bot-{}", i % 5);
        let created = if i < 5_000 {
            base_ts - 10 * 86_400_000
        } else {
            base_ts + i
        };
        sqlx::query(
            "INSERT INTO outbox(bot_id, update_id, chat_key, payload, status, attempts, created_at)
             VALUES(?, ?, ?, ?, 'delivered', 1, ?)",
        )
        .bind(&bot)
        .bind(i + 1)
        .bind(1000 + (i % 200))
        .bind(&payload)
        .bind(created)
        .execute(&mut *tx)
        .await
        .unwrap();
    }

    for i in 0..50i64 {
        let bot = format!("bot-{}", i % 5);
        sqlx::query(
            "INSERT INTO outbox(bot_id, update_id, chat_key, payload, status, attempts, created_at)
             VALUES(?, ?, ?, ?, 'pending', 0, ?)",
        )
        .bind(&bot)
        .bind(100_000 + i)
        .bind(2000 + i)
        .bind(&payload)
        .bind(base_ts + 100_000 + i)
        .execute(&mut *tx)
        .await
        .unwrap();
    }

    for i in 0..50i64 {
        let bot = format!("bot-{}", i % 5);
        sqlx::query(
            "INSERT INTO outbox(bot_id, update_id, chat_key, payload, status, attempts, last_error, created_at)
             VALUES(?, ?, ?, ?, 'dead', 25, 'downstream answered 500', ?)",
        )
        .bind(&bot)
        .bind(300_000 + i)
        .bind(4000 + i)
        .bind(&payload)
        .bind(base_ts + 300_000 + i)
        .execute(&mut *tx)
        .await
        .unwrap();
    }

    let dup_payload = String::from_utf8(large_update_bytes(999_999)).unwrap();
    sqlx::query(
        "INSERT INTO outbox(bot_id, update_id, chat_key, payload, status, attempts, created_at)
         VALUES('bot-24', 999999, -1001234567890, ?, 'delivered', 1, ?)",
    )
    .bind(&dup_payload)
    .bind(base_ts + 500_000)
    .execute(&mut *tx)
    .await
    .unwrap();

    tx.commit().await.unwrap();

    let plans = [
        (
            "reset_in_flight",
            "EXPLAIN QUERY PLAN UPDATE outbox SET status = 'pending' WHERE status = 'in_flight' AND (next_attempt_at IS NULL OR next_attempt_at <= 1000)",
        ),
        (
            "pending_counts",
            "EXPLAIN QUERY PLAN SELECT bot_id, COUNT(*) FROM outbox WHERE status = 'pending' GROUP BY bot_id",
        ),
        (
            "list_dead",
            "EXPLAIN QUERY PLAN SELECT id, bot_id, update_id, status, attempts, next_attempt_at, last_error, created_at FROM outbox WHERE 1 = 1 AND status = 'dead' ORDER BY id DESC LIMIT 50",
        ),
        (
            "prune_delivered",
            "EXPLAIN QUERY PLAN DELETE FROM outbox WHERE id IN (SELECT id FROM outbox WHERE status = 'delivered' AND created_at < 1000 LIMIT 1000)",
        ),
    ];
    println!("== SQLite query plans (50k retained rows, no ANALYZE) ==");
    for (name, sql) in plans {
        let rows = sqlx::query(sql).fetch_all(&pool).await.unwrap();
        let detail: Vec<String> = rows.iter().map(|r| r.get::<String, _>("detail")).collect();
        println!("  {name:18} {}", detail.join(" | "));
    }

    pool.close().await;
}

fn percentile(sorted: &[u128], p: f64) -> f64 {
    let idx = ((sorted.len() as f64 * p) as usize).min(sorted.len() - 1);
    sorted[idx] as f64
}

#[tokio::main]
async fn main() {
    let small = small_update_bytes();
    let large = large_update_bytes(999_002);

    println!(
        "== JSON envelope parsing (small={}B, large={}B) ==",
        small.len(),
        large.len()
    );

    // Warmup
    for _ in 0..1_000 {
        let s = std::str::from_utf8(black_box(&small)).unwrap();
        black_box(telegram::envelope_from_str(s).unwrap());
    }

    let n_small = 100_000usize;
    let t0 = Instant::now();
    for _ in 0..n_small {
        let v: serde_json::Value = serde_json::from_slice(black_box(&small)).unwrap();
        black_box(telegram::envelope(&v).unwrap());
    }
    let dt_small_dom = t0.elapsed();

    let t0 = Instant::now();
    for _ in 0..n_small {
        let s = std::str::from_utf8(black_box(&small)).unwrap();
        black_box(telegram::envelope_from_str(s).unwrap());
    }
    let dt_small_stream = t0.elapsed();
    println!(
        "  small DOM vs streaming:  {:.2} us -> {:.2} us ({:.2}x faster)",
        dt_small_dom.as_secs_f64() * 1e6 / n_small as f64,
        dt_small_stream.as_secs_f64() * 1e6 / n_small as f64,
        dt_small_dom.as_secs_f64() / dt_small_stream.as_secs_f64(),
    );

    let n_large = 20_000usize;
    let t0 = Instant::now();
    for _ in 0..n_large {
        let v: serde_json::Value = serde_json::from_slice(black_box(&large)).unwrap();
        black_box(telegram::envelope(&v).unwrap());
    }
    let dt_large_dom = t0.elapsed();

    let t0 = Instant::now();
    for _ in 0..n_large {
        let s = std::str::from_utf8(black_box(&large)).unwrap();
        black_box(telegram::envelope_from_str(s).unwrap());
    }
    let dt_large_stream = t0.elapsed();
    println!(
        "  large DOM vs streaming:  {:.2} us -> {:.2} us ({:.2}x faster)",
        dt_large_dom.as_secs_f64() * 1e6 / n_large as f64,
        dt_large_stream.as_secs_f64() * 1e6 / n_large as f64,
        dt_large_dom.as_secs_f64() / dt_large_stream.as_secs_f64(),
    );

    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("outbox.db");
    let db_str = db_path.to_str().unwrap();
    seed_db(db_str).await;
    let store = Store::open(db_str).await.unwrap();

    // Seed 5 in_flight rows after Store::open startup recovery.
    {
        let opts = SqliteConnectOptions::new().filename(db_str);
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(opts)
            .await
            .unwrap();
        for i in 0..5i64 {
            sqlx::query(
                "INSERT INTO outbox(bot_id, update_id, chat_key, payload, status, attempts, next_attempt_at, created_at)
                 VALUES(?, ?, ?, '{}', 'in_flight', 1, ?, 1700000200000)",
            )
            .bind(format!("bot-{}", i % 5))
            .bind(200_000 + i)
            .bind(3000 + i)
            .bind(i64::MAX / 2)
            .execute(&pool)
            .await
            .unwrap();
        }
        pool.close().await;
    }

    // Warmup page cache (seeded in_flight rows have next_attempt_at = i64::MAX / 2,
    // so none are stale and all 5 remain in_flight across the timed sweep iterations).
    let warmup_requeued = store
        .reset_in_flight(Some(Duration::from_secs(600)))
        .await
        .unwrap();
    assert_eq!(warmup_requeued, 0);
    let _ = store.pending_counts().await.unwrap();
    let _ = store.list("dead", None, 50).await.unwrap();
    let _ = store.exists("bot-24", 999_999).await.unwrap();

    println!("== SQLite outbox queries (50k retained rows) ==");
    let mut times = Vec::with_capacity(1_000);

    for _ in 0..50 {
        let t = Instant::now();
        black_box(
            store
                .reset_in_flight(Some(Duration::from_secs(600)))
                .await
                .unwrap(),
        );
        times.push(t.elapsed().as_micros());
    }
    times.sort();
    println!(
        "  reset_in_flight (max_age=600s, 5 active): p50={:.1} us  p95={:.1} us",
        percentile(&times, 0.5),
        percentile(&times, 0.95),
    );

    times.clear();
    for _ in 0..50 {
        let t = Instant::now();
        black_box(store.pending_counts().await.unwrap());
        times.push(t.elapsed().as_micros());
    }
    times.sort();
    println!(
        "  pending_counts (50 pending):              p50={:.1} us  p95={:.1} us",
        percentile(&times, 0.5),
        percentile(&times, 0.95),
    );

    times.clear();
    for _ in 0..50 {
        let t = Instant::now();
        black_box(store.list("dead", None, 50).await.unwrap());
        times.push(t.elapsed().as_micros());
    }
    times.sort();
    println!(
        "  list dead (GET /outbox): p50={:.1} us  p95={:.1} us",
        percentile(&times, 0.5),
        percentile(&times, 0.95),
    );

    times.clear();
    for _ in 0..1_000 {
        let t = Instant::now();
        black_box(store.exists("bot-24", 999_999).await.unwrap());
        times.push(t.elapsed().as_micros());
    }
    times.sort();
    println!(
        "  exists (14KB row):       p50={:.1} us  p95={:.1} us",
        percentile(&times, 0.5),
        percentile(&times, 0.95),
    );

    let mut toml = format!("listen = \"127.0.0.1:0\"\n[outbox]\npath = \"{db_str}\"\n");
    for i in 0..25 {
        toml.push_str(&format!(
            "\n[[bots]]\nid = \"bot-{i}\"\ndownstream_url = \"http://127.0.0.1:1/webhook\"\nwebhook_secret = \"secret-{i}\"\nrate_limit_per_minute = 100000\n"
        ));
    }
    let cfg = config::load_from_str(&toml).unwrap();
    let built = app::build_router(cfg).await.unwrap();
    let dup_body = String::from_utf8(large_update_bytes(999_999)).unwrap();

    for _ in 0..20 {
        let req = Request::builder()
            .method("POST")
            .uri("/webhooks/bot-24")
            .header("content-type", "application/json")
            .header("x-telegram-bot-api-secret-token", "secret-24")
            .body(Body::from(dup_body.clone()))
            .unwrap();
        assert_eq!(
            built.router.clone().oneshot(req).await.unwrap().status(),
            200
        );
    }

    println!("== End-to-end Axum webhook ingress (25 bots, 50k rows, 14KB payload) ==");
    times.clear();
    let t_all = Instant::now();
    for _ in 0..500 {
        let req = Request::builder()
            .method("POST")
            .uri("/webhooks/bot-24")
            .header("content-type", "application/json")
            .header("x-telegram-bot-api-secret-token", "secret-24")
            .body(Body::from(dup_body.clone()))
            .unwrap();
        let t = Instant::now();
        assert_eq!(
            built.router.clone().oneshot(req).await.unwrap().status(),
            200
        );
        times.push(t.elapsed().as_micros());
    }
    let dt = t_all.elapsed();
    times.sort();
    println!(
        "  duplicate redelivery:    p50={:.1} us  p95={:.1} us  ({:.0} req/s)",
        percentile(&times, 0.5),
        percentile(&times, 0.95),
        500.0 / dt.as_secs_f64(),
    );

    times.clear();
    let t_all = Instant::now();
    for i in 0..500i64 {
        let body = String::from_utf8(large_update_bytes(1_000_000 + i)).unwrap();
        let req = Request::builder()
            .method("POST")
            .uri("/webhooks/bot-24")
            .header("content-type", "application/json")
            .header("x-telegram-bot-api-secret-token", "secret-24")
            .body(Body::from(body))
            .unwrap();
        let t = Instant::now();
        assert_eq!(
            built.router.clone().oneshot(req).await.unwrap().status(),
            200
        );
        times.push(t.elapsed().as_micros());
    }
    let dt = t_all.elapsed();
    times.sort();
    println!(
        "  new update ingest:       p50={:.1} us  p95={:.1} us  ({:.0} req/s)",
        percentile(&times, 0.5),
        percentile(&times, 0.95),
        500.0 / dt.as_secs_f64(),
    );

    let t = Instant::now();
    store
        .prune(1_700_000_000_000 - 7 * 86_400_000, 0, 10_000)
        .await
        .unwrap();
    println!(
        "  prune (5k of 50k rows):  {:.2} ms",
        t.elapsed().as_secs_f64() * 1e3
    );
}
