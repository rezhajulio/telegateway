// telegateway — Copyright (C) 2026 Rezha Julio
// SPDX-License-Identifier: AGPL-3.0-or-later
//! Webhook ingress: validate the secret, rate-limit per chat, persist to
//! the outbox, and answer Telegram.
use std::net::SocketAddr;

use axum::{
    body::Bytes,
    extract::{ConnectInfo, Path, Request, State},
    http::{HeaderMap, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
};

use crate::{metrics::RejectionReason, outbox::InsertOutcome, state::AppState, telegram};

/// Telegram's header carrying the webhook secret configured via `setWebhook`.
const SECRET_HEADER: &str = "x-telegram-bot-api-secret-token";

/// Middleware enforcing the optional `[ingress]` source-IP CIDR allowlist on
/// `POST /webhooks/{bot_id}` before body reading, secret verification, rate
/// limiting, or outbox insertion.
///
/// Reads the current [`crate::state::RuntimeSnapshot`]. If a `SIGHUP` reload
/// swaps the snapshot after a request passes this middleware, the downstream
/// [`webhook_handler`] reads the post-swap `BotConfig` (failing closed with
/// `401` on secret mismatch).
pub async fn require_allowed_ip(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    let peer = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0);
    let snapshot = state.snapshot();
    let denied = if snapshot.ingress.is_enabled() {
        let client_ip = snapshot.ingress.extract_client_ip(req.headers(), peer);
        match client_ip {
            Some(ip) if snapshot.ingress.allowlist.allows(ip) => None,
            other => Some(other),
        }
    } else {
        None
    };
    if let Some(client_ip) = denied {
        let raw_bot_id = req.uri().path().strip_prefix("/webhooks/").unwrap_or("");
        let bot_id = if (1..=64).contains(&raw_bot_id.len())
            && raw_bot_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            raw_bot_id
        } else {
            "<invalid>"
        };
        match client_ip {
            Some(ip) => tracing::warn!(
                bot_id,
                client_ip = %ip,
                "rejected: source IP not in ingress allowlist"
            ),
            None => tracing::warn!(
                bot_id,
                client_ip = "unknown",
                "rejected: source IP could not be determined for ingress allowlist"
            ),
        }
        return (StatusCode::FORBIDDEN, "forbidden").into_response();
    }
    next.run(req).await
}

/// Receive a Telegram webhook update, apply admission policy, and persist it
/// to the outbox. Delivery to the downstream bot happens asynchronously.
///
/// Response contract with Telegram:
/// - `200` for accepted, duplicate, or policy-rejected updates. Telegram
///   retries anything else, and retrying a rate-limited update only makes
///   the abuse worse.
/// - `403` when the optional `[ingress]` source-IP allowlist rejects the caller.
/// - `4xx` for malformed requests (unknown bot, bad secret, bad envelope).
/// - `503` when the outbox is unavailable, so Telegram retries the delivery
///   later. A downed downstream bot no longer surfaces here: the dispatcher
///   retries delivery in the background.
#[tracing::instrument(
    name = "webhook.ingress",
    skip(state, headers, body),
    fields(bot_id = tracing::field::Empty, update_id = tracing::field::Empty)
)]
pub async fn webhook_handler(
    State(state): State<AppState>,
    Path(bot_id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let bot = match state.bot(&bot_id) {
        Some(bot) => bot,
        None => {
            crate::otel::metrics()
                .updates_rejected
                .add(1, crate::otel::unknown_bot_rejection_attrs());
            state.metrics.inc_rejected_unknown_bot();
            tracing::warn!("unknown bot");
            return (StatusCode::NOT_FOUND, "unknown bot").into_response();
        }
    };

    tracing::Span::current().record("bot_id", bot.id.as_str());

    if !secret_ok(&headers, &bot.webhook_secret) {
        record_bot_rejection(&state, &bot.id, RejectionReason::BadSecret);
        tracing::warn!(bot_id = %bot.id, "rejected: bad webhook secret");
        return (StatusCode::UNAUTHORIZED, "bad webhook secret").into_response();
    }

    let body_str = match std::str::from_utf8(&body) {
        Ok(s) => s,
        Err(_) => {
            record_bot_rejection(&state, &bot.id, RejectionReason::InvalidUtf8);
            tracing::warn!(bot_id = %bot.id, "rejected: invalid utf-8 payload");
            return (StatusCode::BAD_REQUEST, "invalid utf-8 payload").into_response();
        }
    };

    let envelope = match telegram::envelope_from_str(body_str) {
        Ok(envelope) => envelope,
        Err(err) => {
            record_bot_rejection(&state, &bot.id, RejectionReason::BadEnvelope);
            tracing::warn!(bot_id = %bot.id, error = %err, "rejected: bad update envelope");
            return (StatusCode::BAD_REQUEST, "bad update envelope").into_response();
        }
    };

    tracing::Span::current().record("update_id", envelope.update_id);

    // Ordering note: `admit` spends a token from the chat's bucket and
    // governor has no refund, so every check that can reject an update
    // without inserting it runs first. Redeliveries already in the outbox
    // never reach `admit`, and an outbox-full 503 sheds without burning
    // quota. Both pre-checks run in a single index-only SQLite query to
    // minimize round-trips on the ingress hot path. Two concurrent
    // redeliveries of the same `update_id` can still both miss `exists` and
    // both spend a token; `INSERT ... ON CONFLICT DO NOTHING` keeps one row.
    // The cap itself is enforced atomically by `insert_with_cap`, so the
    // `pending_total` check below is only a cheap pre-filter to keep the
    // common shed path from spending a token. An insert that loses the cap
    // race after `admit` cannot give the token back.
    let max_pending = bot.max_pending.unwrap_or(state.max_pending);

    match state
        .store
        .ingress_precheck(&bot_id, envelope.update_id)
        .await
    {
        Ok(precheck) if precheck.exists => {
            if let Some(attrs) = state.bot_attrs(&bot_id) {
                crate::otel::metrics().updates_duplicate.add(1, attrs);
            }
            state.metrics.inc_duplicate(&bot.id);
            tracing::debug!(
                bot_id = %bot.id,
                update_id = envelope.update_id,
                "duplicate update ignored"
            );
            return (StatusCode::OK, "ok").into_response();
        }
        Ok(precheck) if (precheck.pending_total as u64) >= max_pending => {
            if let Some(attrs) = state.bot_attrs(&bot_id) {
                crate::otel::metrics().updates_shed.add(1, attrs);
            }
            state.metrics.inc_shed(&bot.id);
            tracing::warn!(
                bot_id = %bot_id,
                pending = precheck.pending_total,
                max_pending,
                "outbox full"
            );
            return (StatusCode::SERVICE_UNAVAILABLE, "outbox full").into_response();
        }
        Ok(_) => {}
        Err(err) => {
            if let Some(attrs) = state.bot_attrs(&bot_id) {
                crate::otel::metrics().updates_shed.add(1, attrs);
            }
            state.metrics.inc_shed(&bot.id);
            tracing::error!(
                bot_id = %bot.id,
                update_id = envelope.update_id,
                error = %err,
                "outbox precheck failed"
            );
            return (StatusCode::SERVICE_UNAVAILABLE, "outbox unavailable").into_response();
        }
    }

    // Admission policy: rate limit check for new updates. This spends a
    // token, and only the insert below can still fail (503, token stays
    // spent). The error path is rare; the cheap rejections already returned.
    if !state.policy.admit(&bot_id, envelope.chat_key) {
        if let Some(attrs) = state.bot_attrs(&bot_id) {
            crate::otel::metrics().updates_rate_limited.add(1, attrs);
        }
        state.metrics.inc_rate_limited(&bot.id);
        tracing::warn!(
            bot_id = %bot_id,
            update_id = envelope.update_id,
            chat_key = ?envelope.chat_key,
            "rejected: rate limited"
        );
        return (StatusCode::OK, "rate limited").into_response();
    }

    // Persist original payload bytes. The count-and-insert happens in one
    // statement, so concurrent handlers cannot overshoot `max_pending`.
    match state
        .store
        .insert_with_cap(
            &bot_id,
            envelope.update_id,
            envelope.chat_key,
            body_str,
            max_pending,
        )
        .await
    {
        Ok(InsertOutcome::Inserted) => {
            if let Some(attrs) = state.bot_attrs(&bot_id) {
                crate::otel::metrics().updates_accepted.add(1, attrs);
            }
            state.metrics.inc_accepted(&bot.id);
            tracing::info!(
                bot_id = %bot_id,
                update_id = envelope.update_id,
                kind = ?envelope.kind,
                chat_key = ?envelope.chat_key,
                "update accepted"
            );
        }
        Ok(InsertOutcome::Duplicate) => {
            if let Some(attrs) = state.bot_attrs(&bot_id) {
                crate::otel::metrics().updates_duplicate.add(1, attrs);
            }
            state.metrics.inc_duplicate(&bot.id);
            tracing::debug!(
                bot_id = %bot_id,
                update_id = envelope.update_id,
                "duplicate update ignored"
            );
        }
        Ok(InsertOutcome::CapExceeded) => {
            // Lost the cap race after `admit` spent its token. The row was not
            // stored, so Telegram's retry can still land it.
            if let Some(attrs) = state.bot_attrs(&bot_id) {
                crate::otel::metrics().updates_shed.add(1, attrs);
            }
            state.metrics.inc_shed(&bot.id);
            tracing::warn!(
                bot_id = %bot_id,
                update_id = envelope.update_id,
                max_pending,
                "outbox full"
            );
            return (StatusCode::SERVICE_UNAVAILABLE, "outbox full").into_response();
        }
        Err(err) => {
            if let Some(attrs) = state.bot_attrs(&bot_id) {
                crate::otel::metrics().updates_shed.add(1, attrs);
            }
            state.metrics.inc_shed(&bot.id);
            tracing::error!(
                bot_id = %bot_id,
                update_id = envelope.update_id,
                error = %err,
                "outbox write failed"
            );
            return (StatusCode::SERVICE_UNAVAILABLE, "outbox unavailable").into_response();
        }
    }

    if let Some(notify) = state.notifies.get(&bot_id) {
        notify.notify_one();
    }
    (StatusCode::OK, "ok").into_response()
}

/// Record a validation rejection on a configured bot using precomputed
/// OpenTelemetry attributes (zero per-request heap allocation).
fn record_bot_rejection(state: &AppState, bot_id: &str, reason: RejectionReason) {
    if let Some(attrs) = state.bot_rejection_attrs(bot_id, reason) {
        crate::otel::metrics().updates_rejected.add(1, attrs);
    }
    state.metrics.inc_rejected(bot_id, reason);
}

/// Constant-time comparison so the secret cannot be probed byte-by-byte
/// through timing differences. Note: length differences may leak length,
/// which is acceptable.
fn secret_ok(headers: &HeaderMap, expected: &str) -> bool {
    let provided = headers
        .get(SECRET_HEADER)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    constant_time_eq::constant_time_eq(provided.as_bytes(), expected.as_bytes())
}
