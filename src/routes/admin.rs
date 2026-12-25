// telegateway — Copyright (C) 2026 Rezha Julio
// SPDX-License-Identifier: AGPL-3.0-or-later
//! Admin routes, guarded by the `[admin]` token. Only registered when the
//! token is configured.
use axum::{
    Json,
    body::Bytes,
    extract::{Query, Request, State},
    http::{HeaderMap, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{
    outbox::{BreakerState, OUTBOX_STATUSES, OutboxCounts, deliver_payload},
    state::AppState,
    telegram,
};

const DEFAULT_REQUEUE_LIMIT: i64 = 100;
const MAX_REQUEUE_LIMIT: i64 = 500;
const MAX_REQUEUE_IDS: usize = 500;

/// Query parameters for the outbox listing.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListQuery {
    /// One of `pending`, `in_flight`, `delivered`, `dead`, `all`.
    /// Defaults to `dead`.
    pub status: Option<String>,
    /// Filter to one bot.
    pub bot_id: Option<String>,
    /// Cursor for pagination: return only rows with `id < before_id`.
    /// Must be a positive integer when provided.
    pub before_id: Option<i64>,
    /// Max rows, clamped to 1..=500. Defaults to 50.
    pub limit: Option<i64>,
}

/// List outbox rows, newest first.
///
/// Assumes [`require_admin_auth`] middleware has already verified the bearer token.
pub async fn list_outbox(
    State(state): State<AppState>,
    Query(query): Query<ListQuery>,
) -> Response {
    let status = query.status.as_deref().unwrap_or("dead");
    if !OUTBOX_STATUSES.contains(&status) && status != "all" {
        return (
            StatusCode::BAD_REQUEST,
            format!("unknown status `{status}`: expected one of pending, in_flight, delivered, dead, all"),
        )
            .into_response();
    }
    if let Some(before_id) = query.before_id
        && before_id <= 0
    {
        return (
            StatusCode::BAD_REQUEST,
            "before_id must be a positive integer",
        )
            .into_response();
    }
    let limit = query.limit.unwrap_or(50).clamp(1, 500);

    match state
        .store
        .list_before(status, query.bot_id.as_deref(), query.before_id, limit)
        .await
    {
        Ok(rows) => (StatusCode::OK, Json(rows)).into_response(),
        Err(err) => {
            tracing::error!(error = %err, "failed to list outbox");
            (StatusCode::INTERNAL_SERVER_ERROR, "outbox unavailable").into_response()
        }
    }
}

/// Body of a replay request: either a stored update or an ad-hoc payload.
#[derive(Debug, Deserialize)]
pub struct ReplayRequest {
    /// Which bot's downstream receives the replay.
    pub bot_id: String,
    /// Re-fire the newest stored payload for this update. Exactly one of
    /// `update_id` and `payload` is required.
    pub update_id: Option<i64>,
    /// Ad-hoc payload to fire instead of a stored one.
    pub payload: Option<Value>,
}

#[derive(Debug, Serialize)]
struct ReplayResponse {
    ok: bool,
    bot_id: String,
    update_id: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    downstream_status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

/// Re-deliver a past update to a bot's downstream, synchronously, for
/// debugging. The downstream sees the original `update_id`, so the bot
/// treats it like the real thing.
///
/// Assumes [`require_admin_auth`] middleware has already verified the bearer token.
#[tracing::instrument(name = "admin.replay", skip(state, body))]
pub async fn replay(State(state): State<AppState>, body: Bytes) -> Response {
    let req: ReplayRequest = match serde_json::from_slice(&body) {
        Ok(req) => req,
        Err(err) => {
            return (StatusCode::BAD_REQUEST, format!("invalid json body: {err}")).into_response();
        }
    };
    let bot = match state.bot(&req.bot_id) {
        Some(bot) => bot,
        None => return (StatusCode::NOT_FOUND, "unknown bot").into_response(),
    };

    let (update_id, payload) = match (req.update_id, req.payload) {
        (Some(_), Some(_)) => {
            return (
                StatusCode::BAD_REQUEST,
                "pass exactly one of `update_id` and `payload`",
            )
                .into_response();
        }
        (None, None) => {
            return (
                StatusCode::BAD_REQUEST,
                "pass exactly one of `update_id` and `payload`",
            )
                .into_response();
        }
        (Some(update_id), None) => match state.store.find_payload(&req.bot_id, update_id).await {
            Ok(Some(payload)) => (update_id, payload),
            Ok(None) => {
                return (
                    StatusCode::NOT_FOUND,
                    "no stored update for this bot and update_id",
                )
                    .into_response();
            }
            Err(err) => {
                tracing::error!(error = %err, "replay lookup failed");
                return (StatusCode::INTERNAL_SERVER_ERROR, "outbox unavailable").into_response();
            }
        },
        (None, Some(payload)) => {
            let parsed_id = match telegram::envelope(&payload) {
                Ok(envelope) => envelope.update_id,
                Err(err) => {
                    return (
                        StatusCode::BAD_REQUEST,
                        format!("bad update envelope: {err}"),
                    )
                        .into_response();
                }
            };
            (parsed_id, payload.to_string())
        }
    };

    tracing::info!(
        bot_id = %bot.id,
        update_id,
        replay = true,
        "replaying update"
    );
    match deliver_payload(&state.http, &bot, update_id, &payload).await {
        Ok(status) => {
            if let Some(attrs) = state.bot_attrs(&bot.id) {
                crate::otel::metrics().updates_replayed.add(1, attrs);
            }
            state.metrics.inc_replayed(&bot.id);
            (
                StatusCode::OK,
                Json(ReplayResponse {
                    ok: true,
                    bot_id: bot.id.clone(),
                    update_id,
                    downstream_status: Some(status.as_u16()),
                    error: None,
                }),
            )
                .into_response()
        }
        Err(error) => (
            StatusCode::BAD_GATEWAY,
            Json(ReplayResponse {
                ok: false,
                bot_id: bot.id.clone(),
                update_id,
                downstream_status: None,
                error: Some(error.to_string()),
            }),
        )
            .into_response(),
    }
}

/// Body of a bulk dead-letter requeue request.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequeueRequest {
    /// Bot whose dead-lettered updates should be requeued.
    pub bot_id: String,
    /// Optional list of specific `update_id`s to requeue (1..=500 entries).
    /// Mutually exclusive with `limit`.
    pub update_ids: Option<Vec<i64>>,
    /// Optional maximum number of oldest dead rows to requeue (1..=500,
    /// defaults to 100 when `update_ids` is omitted). Mutually exclusive with
    /// `update_ids`.
    pub limit: Option<i64>,
}

#[derive(Debug, Serialize)]
struct RequeueResponse {
    ok: bool,
    bot_id: String,
    requeued: usize,
    update_ids: Vec<i64>,
}

/// Bulk-requeue dead-lettered updates for a bot back to `pending` so the
/// dispatcher retries them with reset attempts and backoff.
///
/// Assumes [`require_admin_auth`] middleware has already verified the bearer token.
#[tracing::instrument(name = "admin.requeue", skip(state, body))]
pub async fn requeue(State(state): State<AppState>, body: Bytes) -> Response {
    let req: RequeueRequest = match serde_json::from_slice(&body) {
        Ok(req) => req,
        Err(err) => {
            return (StatusCode::BAD_REQUEST, format!("invalid json body: {err}")).into_response();
        }
    };
    let bot = match state.bot(&req.bot_id) {
        Some(bot) => bot,
        None => return (StatusCode::NOT_FOUND, "unknown bot").into_response(),
    };

    let (update_ids, limit) = match (req.update_ids.as_deref(), req.limit) {
        (Some(_), Some(_)) => {
            return (
                StatusCode::BAD_REQUEST,
                "pass at most one of `update_ids` and `limit`",
            )
                .into_response();
        }
        (Some(ids), None) => {
            if ids.is_empty() {
                return (StatusCode::BAD_REQUEST, "update_ids must not be empty").into_response();
            }
            if ids.len() > MAX_REQUEUE_IDS {
                return (
                    StatusCode::BAD_REQUEST,
                    format!("update_ids cannot exceed {MAX_REQUEUE_IDS} entries"),
                )
                    .into_response();
            }
            (Some(ids), 0)
        }
        (None, Some(limit)) => {
            if !(1..=MAX_REQUEUE_LIMIT).contains(&limit) {
                return (
                    StatusCode::BAD_REQUEST,
                    format!("limit must be between 1 and {MAX_REQUEUE_LIMIT}"),
                )
                    .into_response();
            }
            (None, limit)
        }
        (None, None) => (None, DEFAULT_REQUEUE_LIMIT),
    };

    let mode = if update_ids.is_some() {
        "update_ids"
    } else {
        "limit"
    };

    let requeued_ids = match state.store.requeue_dead(&bot.id, update_ids, limit).await {
        Ok(ids) => ids,
        Err(err) => {
            tracing::error!(bot_id = %bot.id, error = %err, "failed to requeue dead letters");
            return (StatusCode::INTERNAL_SERVER_ERROR, "outbox unavailable").into_response();
        }
    };

    let requeued = requeued_ids.len();
    if requeued > 0 {
        if let Some(notify) = state.notifies.get(&bot.id) {
            notify.notify_one();
        }
        tracing::info!(
            bot_id = %bot.id,
            mode,
            requeued,
            update_ids = ?requeued_ids,
            "requeued dead-letter updates"
        );
    }

    (
        StatusCode::OK,
        Json(RequeueResponse {
            ok: true,
            bot_id: bot.id.clone(),
            requeued,
            update_ids: requeued_ids,
        }),
    )
        .into_response()
}

#[derive(Debug, Serialize)]
struct StatusResponse {
    bots: Vec<BotStatus>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
enum ReportedBreakerState {
    Closed,
    Open,
    HalfOpen,
    Unknown,
}

impl From<BreakerState> for ReportedBreakerState {
    fn from(state: BreakerState) -> Self {
        match state {
            BreakerState::Closed => Self::Closed,
            BreakerState::Open => Self::Open,
            BreakerState::HalfOpen => Self::HalfOpen,
        }
    }
}

#[derive(Debug, Serialize)]
struct BotStatus {
    bot_id: String,
    breaker: ReportedBreakerState,
    outbox: OutboxCounts,
}

/// Return a per-bot operational status snapshot (circuit-breaker state and
/// outbox counts by status), sorted by `bot_id`.
///
/// Assumes [`require_admin_auth`] middleware has already verified the bearer token.
#[tracing::instrument(name = "admin.status", skip(state))]
pub async fn status(State(state): State<AppState>) -> Response {
    let counts = match state.store.status_counts().await {
        Ok(counts) => counts,
        Err(err) => {
            tracing::error!(error = %err, "failed to query outbox status counts");
            return (StatusCode::INTERNAL_SERVER_ERROR, "outbox unavailable").into_response();
        }
    };

    let snapshot = state.snapshot();
    let mut bot_ids: Vec<&String> = snapshot.bots.keys().collect();
    bot_ids.sort();

    let bots = bot_ids
        .into_iter()
        .map(|bot_id| {
            let breaker = match state.breaker(bot_id) {
                Some(handle) => ReportedBreakerState::from(handle.state()),
                None => {
                    tracing::warn!(
                        bot_id = %bot_id,
                        "missing circuit-breaker handle in AppState.breakers; reporting breaker state as unknown"
                    );
                    ReportedBreakerState::Unknown
                }
            };
            let outbox = counts.get(bot_id).copied().unwrap_or_default();
            BotStatus {
                bot_id: bot_id.clone(),
                breaker,
                outbox,
            }
        })
        .collect();

    (StatusCode::OK, Json(StatusResponse { bots })).into_response()
}

/// Prometheus text exposition endpoint (`GET /metrics`).
///
/// Assumes [`require_admin_auth`] middleware has already verified the bearer token.
/// If querying the outbox database fails, logs a warning and still returns
/// `200 OK` with all in-memory counters and circuit breaker gauges while
/// omitting the SQLite-backed outbox gauge families.
///
/// Note: `/status` computes live breaker state under the breaker mutex, whereas
/// `/metrics` renders the dispatcher's last-recorded breaker state from
/// `MetricsRegistry` without locking the breaker (converging within one poll
/// interval).
pub async fn metrics(State(state): State<AppState>) -> Response {
    let gauges = match state.store.gauge_counts().await {
        Ok(gauges) => Some(gauges),
        Err(err) => {
            tracing::warn!("metrics scrape: failed to query outbox gauges: {err}");
            None
        }
    };
    let body = state.metrics.render_prometheus(gauges.as_ref());
    (
        StatusCode::OK,
        [(
            axum::http::header::CONTENT_TYPE,
            crate::metrics::PROMETHEUS_CONTENT_TYPE,
        )],
        body,
    )
        .into_response()
}

/// Middleware enforcing admin bearer-token authentication before any
/// request extractors (such as `Query` or body parsers) execute.
pub async fn require_admin_auth(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    if !admin_ok(&state, req.headers()) {
        return admin_denied(&state);
    }
    next.run(req).await
}

/// Whether the request carries the admin token. When no token is
/// configured the admin routes are not registered at all, so this only
/// runs with a token present.
fn admin_ok(state: &AppState, headers: &HeaderMap) -> bool {
    match state.admin_token.as_deref() {
        Some(expected) => bearer_ok(headers, expected),
        None => false,
    }
}

fn admin_denied(state: &AppState) -> Response {
    if state.admin_token.is_none() {
        StatusCode::NOT_FOUND.into_response()
    } else {
        (StatusCode::UNAUTHORIZED, "bad admin token").into_response()
    }
}

/// Constant-time check for the bearer token. Length difference may leak length.
fn bearer_ok(headers: &HeaderMap, expected: &str) -> bool {
    let provided = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or("");
    constant_time_eq::constant_time_eq(provided.as_bytes(), expected.as_bytes())
}
