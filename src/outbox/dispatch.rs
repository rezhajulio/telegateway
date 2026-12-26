// telegateway — Copyright (C) 2026 Rezha Julio
// SPDX-License-Identifier: AGPL-3.0-or-later
//! Asynchronous delivery: one task per bot drains its outbox rows,
//! forwarding each downstream with retries. A circuit breaker per bot
//! stops delivery attempts entirely while the downstream is known down.
//! A separate janitor prunes old delivered and dead rows, and a sweeper
//! requeues stale in-flight rows so one stuck claim cannot block its chat.
use std::collections::HashMap;
use std::sync::{
    Arc, Mutex, OnceLock, RwLock,
    atomic::{AtomicU8, Ordering},
};
use std::time::{Duration, Instant, SystemTime};

use tokio::sync::Notify;

use crate::{
    config::BotConfig, ingress::IngressPolicy, metrics::MetricsRegistry, state::RuntimeSnapshot,
};

use super::{
    BreakerHandle, BreakerState, CircuitBreaker, Decision, MarkFailedOutcome, OutboxRow, Store,
    now_millis, now_secs,
};

fn decision_gauge_state(decision: &Decision) -> u8 {
    match decision {
        Decision::Allow => 0,
        Decision::Deny { .. } => 1,
        Decision::Probe => 2,
    }
}

/// Minimum rows one drain pass claims at most; scales up with concurrency.
const MIN_CLAIM_LIMIT: i64 = 32;

/// Outcome of delivering a single claimed row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DeliveryOutcome {
    /// Delivered with a 2xx downstream status.
    Delivered,
    /// Permanent 4xx failure: row was dead-lettered and no longer blocks its chat.
    DeadLettered,
    /// Transient failure: row stays pending/retried and blocks later rows in its chat.
    RetryableFailure,
}

/// Delivery error from downstream HTTP request.
#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum DeliveryError {
    /// Network / protocol / timeout transport error without credential URLs.
    #[error("{0}")]
    Transport(String),
    /// Downstream HTTP status code and optional `Retry-After` duration.
    #[error("downstream answered {status}")]
    Status {
        /// Downstream HTTP response status.
        status: reqwest::StatusCode,
        /// Optional Retry-After duration.
        retry_after: Option<Duration>,
    },
}

impl DeliveryError {
    /// Returns the status code if this is a Status error.
    pub fn status(&self) -> Option<reqwest::StatusCode> {
        match self {
            Self::Status { status, .. } => Some(*status),
            Self::Transport(_) => None,
        }
    }

    /// Returns the Retry-After duration if present.
    pub fn retry_after(&self) -> Option<Duration> {
        match self {
            Self::Status { retry_after, .. } => *retry_after,
            Self::Transport(_) => None,
        }
    }
}

fn is_permanent(err: &DeliveryError) -> bool {
    match err {
        DeliveryError::Status { status, .. } => {
            status.is_client_error()
                && *status != reqwest::StatusCode::REQUEST_TIMEOUT
                && *status != reqwest::StatusCode::TOO_EARLY
                && *status != reqwest::StatusCode::TOO_MANY_REQUESTS
        }
        DeliveryError::Transport(_) => false,
    }
}

/// Parse a `Retry-After` header: delta-seconds or an HTTP-date (RFC 9110
/// §10.2.3 accepts the IMF-fixdate, RFC 850, and asctime forms). The result is
/// clamped to one hour, matching the store's backoff ceiling.
fn parse_retry_after(value: &str) -> Option<Duration> {
    const MAX: Duration = Duration::from_secs(3600);
    let value = value.trim();
    let delay = match value.parse::<u64>() {
        Ok(secs) => Duration::from_secs(secs),
        Err(_) => httpdate::parse_http_date(value)
            .ok()?
            .duration_since(SystemTime::now())
            .unwrap_or(Duration::ZERO),
    };
    Some(delay.min(MAX))
}

/// Compute the downstream `X-Telegateway-Signature` header value for a payload
/// using HMAC-SHA256 over `"{bot_id}.{timestamp}.{update_id}.{payload}"`.
///
/// Streams the message directly into `aws_lc_rs::hmac::Context` to avoid
/// allocating an extra copy of large (up to 1 MiB) payloads, and returns a
/// lowercase hex-encoded digest prefixed with `"sha256="`.
pub fn sign_downstream_payload(
    secret: &str,
    bot_id: &str,
    timestamp: i64,
    update_id: i64,
    payload: &str,
) -> String {
    const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";
    let key = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, secret.as_bytes());
    let mut ctx = aws_lc_rs::hmac::Context::with_key(&key);
    ctx.update(bot_id.as_bytes());
    ctx.update(b".");
    ctx.update(timestamp.to_string().as_bytes());
    ctx.update(b".");
    ctx.update(update_id.to_string().as_bytes());
    ctx.update(b".");
    ctx.update(payload.as_bytes());
    let tag = ctx.sign();
    let bytes = tag.as_ref();
    let mut out = String::with_capacity(7 + bytes.len() * 2);
    out.push_str("sha256=");
    for &b in bytes {
        out.push(HEX_LOWER[(b >> 4) as usize] as char);
        out.push(HEX_LOWER[(b & 0x0f) as usize] as char);
    }
    out
}

/// Forward one payload to the downstream bot. Shared by the dispatcher
/// and the replay API.
pub async fn deliver_payload(
    http: &reqwest::Client,
    bot: &BotConfig,
    update_id: i64,
    payload: &str,
) -> Result<axum::http::StatusCode, DeliveryError> {
    let mut trace_headers = reqwest::header::HeaderMap::new();
    crate::otel::inject_trace_context(&mut trace_headers);
    let timeout_secs = bot
        .delivery_timeout_secs
        .unwrap_or(crate::config::DEFAULT_DELIVERY_TIMEOUT_SECS);
    let mut req = http
        .post(&bot.downstream_url)
        .timeout(Duration::from_secs(timeout_secs))
        .headers(trace_headers)
        .header("content-type", "application/json")
        .header("x-telegateway-bot", &bot.id)
        .header("x-telegateway-update-id", update_id.to_string());
    if let Some(secret) = &bot.downstream_secret {
        let timestamp = now_secs();
        let sig = sign_downstream_payload(secret, &bot.id, timestamp, update_id, payload);
        req = req
            .header("x-telegateway-timestamp", timestamp.to_string())
            .header("x-telegateway-signature", sig);
    }
    let resp = req
        .body(payload.to_owned())
        .send()
        .await
        .map_err(|e| DeliveryError::Transport(e.without_url().to_string()))?;
    let status = resp.status();
    if status.is_success() {
        Ok(status)
    } else {
        let retry_after = resp
            .headers()
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|h| h.to_str().ok())
            .and_then(parse_retry_after);
        Err(DeliveryError::Status {
            status,
            retry_after,
        })
    }
}

/// Per-bot delivery task: drains due outbox rows while the circuit
/// breaker allows it, backs off on failure, and probes for recovery.
pub struct Dispatcher {
    inner: Arc<DispatcherInner>,
    concurrency: usize,
}

struct DispatcherInner {
    store: Store,
    http: reqwest::Client,
    bot_id: String,
    initial_bot: Arc<BotConfig>,
    runtime: Arc<RwLock<Arc<RuntimeSnapshot>>>,
    bot_attrs: [opentelemetry::KeyValue; 1],
    metrics: OnceLock<Arc<MetricsRegistry>>,
    last_breaker_state: AtomicU8,
    max_attempts: u32,
    poll_interval: Duration,
    notify: Arc<Notify>,
    breaker: Arc<Mutex<CircuitBreaker>>,
    breaker_reset: Arc<Notify>,
}

impl Dispatcher {
    /// Build a dispatcher with a static [`BotConfig`]. `notify` wakes the
    /// delivery loop when new updates are accepted.
    pub fn new(
        store: Store,
        http: reqwest::Client,
        bot: BotConfig,
        max_attempts: u32,
        poll_interval: Duration,
        notify: Arc<Notify>,
        breaker: CircuitBreaker,
    ) -> Self {
        let bot = Arc::new(bot);
        let mut bots = HashMap::with_capacity(1);
        bots.insert(bot.id.clone(), Arc::clone(&bot));
        let runtime = Arc::new(RwLock::new(Arc::new(RuntimeSnapshot {
            bots,
            ingress: IngressPolicy::default(),
        })));
        Self::new_with_shared_runtime(
            store,
            http,
            bot,
            runtime,
            max_attempts,
            poll_interval,
            notify,
            Arc::new(Mutex::new(breaker)),
            Arc::new(Notify::new()),
        )
    }

    /// Build a dispatcher backed by the shared reloadable [`RuntimeSnapshot`]
    /// and shared [`CircuitBreaker`] handle so `SIGHUP` updates to
    /// reloadable per-bot settings (`downstream_url`, `downstream_secret`,
    /// `delivery_timeout_secs`) take effect immediately (including resetting an
    /// open circuit breaker and waking out of cooldown) without restarting the
    /// dispatcher.
    #[allow(clippy::too_many_arguments)]
    pub fn new_with_shared_runtime(
        store: Store,
        http: reqwest::Client,
        bot: Arc<BotConfig>,
        runtime: Arc<RwLock<Arc<RuntimeSnapshot>>>,
        max_attempts: u32,
        poll_interval: Duration,
        notify: Arc<Notify>,
        breaker: Arc<Mutex<CircuitBreaker>>,
        breaker_reset: Arc<Notify>,
    ) -> Self {
        let bot_id = bot.id.clone();
        let bot_attrs = crate::otel::bot_attrs(&bot_id);
        let initial_state = {
            let guard = breaker.lock().unwrap_or_else(|e| e.into_inner());
            decision_gauge_state(&guard.decide(Instant::now()))
        };
        crate::otel::metrics()
            .breaker_state
            .record(i64::from(initial_state), &bot_attrs);
        Self {
            inner: Arc::new(DispatcherInner {
                store,
                http,
                bot_id,
                initial_bot: bot,
                runtime,
                bot_attrs,
                metrics: OnceLock::new(),
                last_breaker_state: AtomicU8::new(initial_state),
                max_attempts,
                poll_interval: poll_interval.max(Duration::from_millis(1)),
                notify,
                breaker,
                breaker_reset,
            }),
            concurrency: 1,
        }
    }

    /// The bot id this dispatcher serves.
    pub fn bot_id(&self) -> &str {
        &self.inner.bot_id
    }

    /// Return a shared, read-only handle to this dispatcher's circuit breaker.
    pub fn breaker_handle(&self) -> BreakerHandle {
        BreakerHandle::new(Arc::clone(&self.inner.breaker))
    }

    /// Inspect this dispatcher's live circuit-breaker state.
    pub fn breaker_state(&self) -> BreakerState {
        self.inner.lock_breaker().state(Instant::now())
    }

    /// Set bounded delivery concurrency. Clamped to at least 1.
    pub fn with_concurrency(mut self, n: usize) -> Self {
        self.concurrency = n.max(1);
        self
    }

    /// Attach an in-process metrics registry for Prometheus scraping.
    ///
    /// Sets the registry once; subsequent calls are ignored so this method
    /// never panics even if internal handles were already cloned.
    pub fn with_metrics_registry(self, registry: Arc<MetricsRegistry>) -> Self {
        if self.inner.metrics.set(registry).is_ok() {
            self.inner.refresh_breaker_gauge();
        }
        self
    }

    /// Synchronize the current circuit breaker state into the attached
    /// [`MetricsRegistry`] (if any) and the OpenTelemetry gauge (recording to
    /// OpenTelemetry only when the state changed since the last observation).
    pub fn refresh_breaker_gauge(&self) {
        self.inner.refresh_breaker_gauge();
    }

    fn claim_limit(&self) -> i64 {
        i64::try_from(self.concurrency)
            .unwrap_or(i64::MAX)
            .saturating_mul(2)
            .max(MIN_CLAIM_LIMIT)
    }

    #[doc(hidden)] // test support
    pub fn decide(&self) -> Decision {
        self.inner.decide()
    }

    /// Process every currently-due row once. Returns the
    /// number of rows handled. Stops early (requeueing unattempted rows)
    /// when the circuit breaker opens mid-drain or shutdown occurs.
    pub async fn drain_once(&self) -> usize {
        let (_tx, rx) = tokio::sync::watch::channel(false);
        self.drain_once_with_shutdown(&rx).await
    }

    /// Process due rows while checking shutdown and breaker between rows.
    pub async fn drain_once_with_shutdown(
        &self,
        shutdown: &tokio::sync::watch::Receiver<bool>,
    ) -> usize {
        let mut done = 0;
        let claim_limit = self.claim_limit();
        loop {
            let decision = self.decide();
            self.inner.sync_breaker_gauge(&decision);
            if *shutdown.borrow() || !matches!(decision, Decision::Allow) {
                break;
            }
            let rows = match self
                .inner
                .store
                .claim_due(&self.inner.bot_id, claim_limit)
                .await
            {
                Ok(rows) => rows,
                Err(e) => {
                    tracing::error!(bot_id = %self.inner.bot_id, error = %e, "outbox claim failed");
                    return done;
                }
            };
            if rows.is_empty() {
                break;
            }

            // Partition claimed rows into chat groups preserving id order inside each group.
            // Rows with Some(chat_key) group by chat_key; None rows are each their own group.
            let mut groups: Vec<Vec<OutboxRow>> = Vec::new();
            let mut key_to_group_idx: std::collections::HashMap<i64, usize> =
                std::collections::HashMap::new();
            for row in rows {
                match row.chat_key {
                    Some(key) => {
                        if let Some(&idx) = key_to_group_idx.get(&key) {
                            groups[idx].push(row);
                        } else {
                            let idx = groups.len();
                            key_to_group_idx.insert(key, idx);
                            groups.push(vec![row]);
                        }
                    }
                    None => {
                        groups.push(vec![row]);
                    }
                }
            }

            if self.concurrency == 1 {
                let mut groups_iter = groups.into_iter();
                while let Some(group) = groups_iter.next() {
                    if *shutdown.borrow() || !matches!(self.decide(), Decision::Allow) {
                        let ids: Vec<i64> = group
                            .into_iter()
                            .map(|r| r.id)
                            .chain(groups_iter.flat_map(|g| g.into_iter().map(|r| r.id)))
                            .collect();
                        if !ids.is_empty()
                            && let Err(e) = self.inner.store.requeue(&ids).await
                        {
                            tracing::error!(
                                bot_id = %self.inner.bot_id,
                                error = %e,
                                "failed to requeue rows after breaker opened or shutdown"
                            );
                        }
                        break;
                    }
                    done += self.inner.deliver_chat_group(group, shutdown).await;
                }
                continue;
            }

            let sem = Arc::new(tokio::sync::Semaphore::new(self.concurrency));
            let mut set = tokio::task::JoinSet::new();

            let mut groups_iter = groups.into_iter();
            while let Some(group) = groups_iter.next() {
                if *shutdown.borrow() || !matches!(self.decide(), Decision::Allow) {
                    let ids: Vec<i64> = group
                        .into_iter()
                        .map(|r| r.id)
                        .chain(groups_iter.flat_map(|g| g.into_iter().map(|r| r.id)))
                        .collect();
                    if !ids.is_empty()
                        && let Err(e) = self.inner.store.requeue(&ids).await
                    {
                        tracing::error!(
                            bot_id = %self.inner.bot_id,
                            error = %e,
                            "failed to requeue rows after breaker opened or shutdown"
                        );
                    }
                    break;
                }

                let permit = match Arc::clone(&sem).acquire_owned().await {
                    Ok(p) => p,
                    Err(_) => break,
                };
                let inner = Arc::clone(&self.inner);
                let shutdown = shutdown.clone();
                set.spawn(async move {
                    let _permit = permit;
                    inner.deliver_chat_group(group, &shutdown).await
                });
            }

            while let Some(res) = set.join_next().await {
                match res {
                    Ok(n) => done += n,
                    Err(e) => {
                        tracing::error!(bot_id = %self.inner.bot_id, error = %e, "group task joined with error")
                    }
                }
            }
        }
        done
    }

    /// Run one half-open circuit-breaker probe delivery, waking the oldest
    /// pending row if none are currently due. Returns `true` when a probe
    /// attempt was executed.
    #[tracing::instrument(name = "outbox.probe", skip(self), fields(bot_id = %self.inner.bot_id))]
    pub async fn probe(&self) -> bool {
        self.inner.probe().await
    }

    /// Run the delivery loop: drain while the breaker allows, sleep while
    /// it denies, probe while half-open. Exits gracefully when shutdown is signaled.
    pub async fn run(self: Arc<Self>, mut shutdown: tokio::sync::watch::Receiver<bool>) {
        loop {
            if *shutdown.borrow() {
                break;
            }
            let decision = self.decide();
            self.inner.sync_breaker_gauge(&decision);
            match decision {
                Decision::Allow => {
                    self.drain_once_with_shutdown(&shutdown).await;
                    if *shutdown.borrow() {
                        break;
                    }
                    tokio::select! {
                        _ = shutdown.changed() => {
                            if *shutdown.borrow() { break; }
                        }
                        () = self.inner.notify.notified() => {},
                        () = tokio::time::sleep(self.inner.poll_interval) => {},
                    }
                }
                Decision::Deny { retry_after } => {
                    // Incoming webhooks cannot close an open breaker; sleep
                    // until the cooldown elapses, a config reload resets the
                    // breaker, or shutdown is requested.
                    tokio::select! {
                        _ = shutdown.changed() => {
                            if *shutdown.borrow() { break; }
                        }
                        () = self.inner.breaker_reset.notified() => {},
                        () = tokio::time::sleep(retry_after) => {},
                    }
                }
                Decision::Probe => {
                    if !self.probe().await {
                        tokio::select! {
                            _ = shutdown.changed() => {
                                if *shutdown.borrow() { break; }
                            }
                            () = self.inner.notify.notified() => {},
                            () = tokio::time::sleep(self.inner.poll_interval) => {},
                        }
                    }
                }
            }
        }
    }
}

impl DispatcherInner {
    fn current_bot(&self) -> Arc<BotConfig> {
        let snapshot = Arc::clone(&self.runtime.read().unwrap_or_else(|e| e.into_inner()));
        snapshot
            .bots
            .get(&self.bot_id)
            .cloned()
            .unwrap_or_else(|| Arc::clone(&self.initial_bot))
    }

    fn lock_breaker(&self) -> std::sync::MutexGuard<'_, CircuitBreaker> {
        self.breaker.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn breaker_generation(&self) -> u64 {
        self.lock_breaker().generation()
    }

    fn decide(&self) -> Decision {
        self.lock_breaker().decide(Instant::now())
    }

    fn sync_breaker_state(&self, state: u8) -> Option<u8> {
        if let Some(registry) = self.metrics.get() {
            registry.set_breaker_state(&self.bot_id, state);
        }
        (self.last_breaker_state.swap(state, Ordering::Relaxed) != state).then_some(state)
    }

    fn sync_breaker_gauge(&self, decision: &Decision) {
        if let Some(state) = self.sync_breaker_state(decision_gauge_state(decision)) {
            crate::otel::metrics()
                .breaker_state
                .record(i64::from(state), &self.bot_attrs);
        }
    }

    fn refresh_breaker_gauge(&self) {
        let otel_update = {
            let breaker = self.lock_breaker();
            let state = decision_gauge_state(&breaker.decide(Instant::now()));
            self.sync_breaker_state(state)
        };
        if let Some(state) = otel_update {
            crate::otel::metrics()
                .breaker_state
                .record(i64::from(state), &self.bot_attrs);
        }
    }

    #[cfg(test)]
    fn record_breaker_success(&self) {
        let generation = self.breaker_generation();
        self.record_breaker_success_for(generation);
    }

    fn record_breaker_success_for(&self, expected_generation: u64) {
        let otel_update = {
            let mut breaker = self.lock_breaker();
            if !breaker.on_success_if_generation(expected_generation) {
                tracing::debug!(
                    bot_id = %self.bot_id,
                    expected_generation,
                    current_generation = breaker.generation(),
                    "ignoring stale delivery success after circuit breaker reset"
                );
                return;
            }
            let state = decision_gauge_state(&breaker.decide(Instant::now()));
            self.sync_breaker_state(state)
        };
        if let Some(state) = otel_update {
            crate::otel::metrics()
                .breaker_state
                .record(i64::from(state), &self.bot_attrs);
        }
    }

    #[cfg(test)]
    fn record_breaker_failure(&self, now: Instant) {
        let generation = self.breaker_generation();
        self.record_breaker_failure_for(generation, now);
    }

    fn record_breaker_failure_for(&self, expected_generation: u64, now: Instant) {
        let otel_update = {
            let mut breaker = self.lock_breaker();
            if !breaker.on_failure_if_generation(expected_generation, now) {
                tracing::debug!(
                    bot_id = %self.bot_id,
                    expected_generation,
                    current_generation = breaker.generation(),
                    "ignoring stale delivery failure after circuit breaker reset"
                );
                return;
            }
            let state = decision_gauge_state(&breaker.decide(now));
            self.sync_breaker_state(state)
        };
        if let Some(state) = otel_update {
            crate::otel::metrics()
                .breaker_state
                .record(i64::from(state), &self.bot_attrs);
        }
    }

    /// Deliver a single chat's rows in order, requeueing remaining rows if
    /// shutdown is requested, the breaker opens, or a retryable failure occurs.
    async fn deliver_chat_group(
        &self,
        group: Vec<OutboxRow>,
        shutdown: &tokio::sync::watch::Receiver<bool>,
    ) -> usize {
        let mut attempted = 0;
        let mut rows_iter = group.into_iter();
        while let Some(row) = rows_iter.next() {
            if *shutdown.borrow() || !matches!(self.decide(), Decision::Allow) {
                let ids: Vec<i64> = std::iter::once(row.id)
                    .chain(rows_iter.map(|r| r.id))
                    .collect();
                if let Err(e) = self.store.requeue(&ids).await {
                    tracing::error!(
                        bot_id = %self.bot_id,
                        error = %e,
                        "failed to requeue rows after breaker opened or shutdown"
                    );
                }
                break;
            }

            let outcome = self.deliver_row(&row).await;
            attempted += 1;
            if outcome == DeliveryOutcome::RetryableFailure {
                let ids: Vec<i64> = rows_iter.map(|r| r.id).collect();
                if !ids.is_empty()
                    && let Err(e) = self.store.requeue(&ids).await
                {
                    tracing::error!(
                        bot_id = %self.bot_id,
                        error = %e,
                        "failed to requeue remaining rows after failure"
                    );
                }
                break;
            }
        }
        attempted
    }

    async fn mark_delivered_with_retry(&self, row_id: i64, update_id: i64) {
        const RETRY_DELAYS: [Duration; 3] = [
            Duration::from_millis(50),
            Duration::from_millis(200),
            Duration::from_millis(800),
        ];
        let mut last_err = match self.store.mark_delivered(row_id).await {
            Ok(()) => return,
            Err(e) => e,
        };
        for delay in RETRY_DELAYS {
            tokio::time::sleep(delay).await;
            match self.store.mark_delivered(row_id).await {
                Ok(()) => return,
                Err(e) => last_err = e,
            }
        }
        tracing::error!(
            bot_id = %self.bot_id,
            update_id,
            error = %last_err,
            "failed to mark update delivered after retries"
        );
    }

    async fn record_transient_failure(
        &self,
        row: &OutboxRow,
        error: &DeliveryError,
        context: &'static str,
        breaker_generation: u64,
    ) {
        let err_str = error.to_string();
        let metrics = crate::otel::metrics();
        self.record_breaker_failure_for(breaker_generation, Instant::now());
        metrics.updates_failed.add(1, &self.bot_attrs);
        if let Some(registry) = self.metrics.get() {
            registry.inc_failed(&self.bot_id);
        }
        let min_delay = match error {
            DeliveryError::Status {
                status,
                retry_after,
            } if *status == reqwest::StatusCode::TOO_MANY_REQUESTS
                || *status == reqwest::StatusCode::SERVICE_UNAVAILABLE =>
            {
                *retry_after
            }
            _ => None,
        };
        match self
            .store
            .mark_failed_with_outcome(row.id, &err_str, self.max_attempts, min_delay)
            .await
        {
            Ok(MarkFailedOutcome::RetryScheduled(delay)) => tracing::warn!(
                bot_id = %self.bot_id,
                update_id = row.update_id,
                attempt = row.attempts,
                retry_in_secs = delay.as_secs(),
                error = %err_str,
                "{context} failed, retrying"
            ),
            Ok(MarkFailedOutcome::DeadLettered) => {
                metrics.updates_dead_lettered.add(1, &self.bot_attrs);
                if let Some(registry) = self.metrics.get() {
                    registry.inc_dead_lettered(&self.bot_id);
                }
                tracing::warn!(
                    bot_id = %self.bot_id,
                    update_id = row.update_id,
                    attempts = row.attempts,
                    error = %err_str,
                    "{context} failed, dead-lettered"
                );
            }
            Ok(MarkFailedOutcome::NotInFlight) => tracing::warn!(
                bot_id = %self.bot_id,
                update_id = row.update_id,
                error = %err_str,
                "{context} failed, row no longer in_flight; skipping dead-letter counter"
            ),
            Err(e) => tracing::error!(
                bot_id = %self.bot_id,
                update_id = row.update_id,
                error = %e,
                "failed to record {context} failure"
            ),
        }
    }

    #[tracing::instrument(
        name = "outbox.deliver",
        skip(self, row),
        fields(bot_id = %self.bot_id, update_id = row.update_id)
    )]
    async fn deliver_row(&self, row: &OutboxRow) -> DeliveryOutcome {
        let started = Instant::now();
        let metrics = crate::otel::metrics();
        // Capture `breaker_gen` BEFORE reading `current_bot()`: config reload
        // swaps the snapshot first and resets the breaker second, so a delivery
        // that reads an old `downstream_url` is guaranteed to hold a stale
        // generation and cannot trip the freshly reset breaker.
        let breaker_gen = self.breaker_generation();
        let bot = self.current_bot();
        match deliver_payload(&self.http, &bot, row.update_id, &row.payload).await {
            Ok(_) => {
                self.record_breaker_success_for(breaker_gen);
                metrics.updates_delivered.add(1, &self.bot_attrs);
                if let Some(registry) = self.metrics.get() {
                    registry.inc_delivered(&self.bot_id);
                }
                metrics
                    .delivery_latency_ms
                    .record(started.elapsed().as_millis() as f64, &self.bot_attrs);
                self.mark_delivered_with_retry(row.id, row.update_id).await;
                tracing::info!(
                    bot_id = %self.bot_id,
                    update_id = row.update_id,
                    latency_ms = started.elapsed().as_millis(),
                    "update delivered"
                );
                DeliveryOutcome::Delivered
            }
            Err(error) => {
                if is_permanent(&error) {
                    let err_str = error.to_string();
                    metrics.updates_failed.add(1, &self.bot_attrs);
                    if let Some(registry) = self.metrics.get() {
                        registry.inc_failed(&self.bot_id);
                    }
                    match self.store.mark_dead(row.id, &err_str).await {
                        Ok(true) => {
                            metrics.updates_dead_lettered.add(1, &self.bot_attrs);
                            if let Some(registry) = self.metrics.get() {
                                registry.inc_dead_lettered(&self.bot_id);
                            }
                            tracing::warn!(
                                bot_id = %self.bot_id,
                                update_id = row.update_id,
                                error = %err_str,
                                "permanent delivery failure, dead-lettered"
                            );
                        }
                        Ok(false) => {
                            tracing::warn!(
                                bot_id = %self.bot_id,
                                update_id = row.update_id,
                                error = %err_str,
                                "permanent delivery failure, row no longer in_flight; skipping dead-letter counter"
                            );
                        }
                        Err(e) => {
                            tracing::error!(
                                bot_id = %self.bot_id,
                                update_id = row.update_id,
                                error = %e,
                                "failed to mark permanent failure dead"
                            );
                        }
                    }
                    DeliveryOutcome::DeadLettered
                } else {
                    self.record_transient_failure(row, &error, "delivery", breaker_gen)
                        .await;
                    DeliveryOutcome::RetryableFailure
                }
            }
        }
    }

    async fn probe(&self) -> bool {
        self.refresh_breaker_gauge();
        let mut rows = match self.store.claim_due(&self.bot_id, 1).await {
            Ok(rows) => rows,
            Err(e) => {
                tracing::error!(bot_id = %self.bot_id, error = %e, "outbox claim failed");
                return false;
            }
        };
        if rows.is_empty() {
            // Every pending row may be waiting out a backoff of up to an hour,
            // far past the breaker cooldown. Wake the oldest one so recovery is
            // tested at cooldown cadence instead of waiting on a row timer.
            match self.store.wake_oldest_pending(&self.bot_id).await {
                Ok(true) => {}
                Ok(false) => return false,
                Err(e) => {
                    tracing::error!(
                        bot_id = %self.bot_id,
                        error = %e,
                        "failed to wake a pending row for the probe"
                    );
                    return false;
                }
            }
            rows = match self.store.claim_due(&self.bot_id, 1).await {
                Ok(rows) => rows,
                Err(e) => {
                    tracing::error!(bot_id = %self.bot_id, error = %e, "outbox claim failed");
                    return false;
                }
            };
        }
        let Some(row) = rows.into_iter().next() else {
            return false;
        };
        tracing::info!(
            bot_id = %self.bot_id,
            update_id = row.update_id,
            "circuit breaker probe"
        );
        let started = Instant::now();
        let metrics = crate::otel::metrics();
        // Capture `breaker_gen` BEFORE reading `current_bot()` (see `deliver_row`).
        let breaker_gen = self.breaker_generation();
        let bot = self.current_bot();
        match deliver_payload(&self.http, &bot, row.update_id, &row.payload).await {
            Ok(_) => {
                self.record_breaker_success_for(breaker_gen);
                metrics.updates_delivered.add(1, &self.bot_attrs);
                if let Some(registry) = self.metrics.get() {
                    registry.inc_delivered(&self.bot_id);
                }
                metrics
                    .delivery_latency_ms
                    .record(started.elapsed().as_millis() as f64, &self.bot_attrs);
                self.mark_delivered_with_retry(row.id, row.update_id).await;
                tracing::info!(
                    bot_id = %self.bot_id,
                    update_id = row.update_id,
                    latency_ms = started.elapsed().as_millis(),
                    probe = true,
                    "update delivered"
                );
                if let Err(e) = self.store.wake_pending(&self.bot_id).await {
                    tracing::error!(
                        bot_id = %self.bot_id,
                        error = %e,
                        "failed to wake pending rows after recovery"
                    );
                }
                self.notify.notify_one();
            }
            Err(error) => {
                if is_permanent(&error) {
                    // A 4xx answer proves the endpoint is reachable, so close
                    // the breaker instead of leaving it half-open: there each
                    // probe would consume and dead-letter the next row at HTTP
                    // round-trip speed. The row goes back to the queue, where
                    // normal delivery decides its fate (and records failure /
                    // dead-letter metrics once). Wake at most one other
                    // backed-off row rather than the whole queue so recovery
                    // is not wedged, while preserving backoff on remaining
                    // rows if normal deliveries are still failing.
                    let err_str = error.to_string();
                    self.record_breaker_success_for(breaker_gen);
                    if let Err(e) = self.store.requeue(&[row.id]).await {
                        tracing::error!(
                            bot_id = %self.bot_id,
                            update_id = row.update_id,
                            error = %e,
                            "failed to requeue the probe row after a permanent error"
                        );
                    }
                    if let Err(e) = self
                        .store
                        .wake_oldest_pending_excluding(&self.bot_id, row.id)
                        .await
                    {
                        tracing::error!(
                            bot_id = %self.bot_id,
                            error = %e,
                            "failed to wake next pending row after permanent-error probe"
                        );
                    }
                    self.notify.notify_one();
                    tracing::warn!(
                        bot_id = %self.bot_id,
                        update_id = row.update_id,
                        error = %err_str,
                        "probe rejected with a permanent error, breaker closed, row requeued"
                    );
                    return false;
                }
                self.record_transient_failure(&row, &error, "probe delivery", breaker_gen)
                    .await;
            }
        }
        true
    }
}

/// Periodically requeue `in_flight` rows whose claim is older than `max_age`
/// back to `pending`. A row whose delivery task died, or whose
/// `mark_delivered` gave up on a wedged database, would otherwise stay
/// `in_flight` forever and head-of-line block later updates in its chat.
/// Exits gracefully when shutdown is signaled.
pub async fn in_flight_sweeper(
    store: Store,
    sweep_interval: Duration,
    max_age: Duration,
    shutdown: tokio::sync::watch::Receiver<bool>,
) {
    in_flight_sweeper_inner(store, sweep_interval, max_age, None, None, shutdown).await;
}

/// Like [`in_flight_sweeper`], but dead-letters stale `in_flight` rows whose
/// attempt count has already reached `max_attempts` so crash-looping rows
/// cannot cycle indefinitely.
pub async fn in_flight_sweeper_with_max_attempts(
    store: Store,
    sweep_interval: Duration,
    max_age: Duration,
    max_attempts: u32,
    shutdown: tokio::sync::watch::Receiver<bool>,
) {
    in_flight_sweeper_inner(
        store,
        sweep_interval,
        max_age,
        Some(max_attempts),
        None,
        shutdown,
    )
    .await;
}

/// Like [`in_flight_sweeper_with_max_attempts`], also incrementing the
/// attached [`MetricsRegistry`] (in addition to OpenTelemetry
/// `telegateway.updates.dead_lettered`) whenever the sweeper dead-letters stale
/// `in_flight` rows.
pub async fn in_flight_sweeper_with_metrics(
    store: Store,
    sweep_interval: Duration,
    max_age: Duration,
    max_attempts: u32,
    metrics: Option<Arc<MetricsRegistry>>,
    shutdown: tokio::sync::watch::Receiver<bool>,
) {
    in_flight_sweeper_inner(
        store,
        sweep_interval,
        max_age,
        Some(max_attempts),
        metrics,
        shutdown,
    )
    .await;
}

async fn in_flight_sweeper_inner(
    store: Store,
    sweep_interval: Duration,
    max_age: Duration,
    max_attempts: Option<u32>,
    metrics: Option<Arc<MetricsRegistry>>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    let period = sweep_interval.max(Duration::from_secs(1));
    let mut interval = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        if *shutdown.borrow() {
            break;
        }
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() { break; }
            }
            _ = interval.tick() => {}
        }
        if *shutdown.borrow() {
            break;
        }
        match store
            .reset_in_flight_with_report(Some(max_age), max_attempts)
            .await
        {
            Ok(report) => {
                for (bot_id, count) in report.dead_lettered_by_bot {
                    crate::otel::metrics()
                        .updates_dead_lettered
                        .add(count, &crate::otel::bot_attrs(&bot_id));
                    if let Some(registry) = &metrics {
                        registry.inc_dead_lettered_by(&bot_id, count);
                    }
                }
            }
            Err(e) => {
                tracing::error!(error = %e, "outbox in-flight sweep failed");
            }
        }
    }
}

/// Periodically prune delivered rows older than `delivered_retention_days`
/// and dead letters older than 30 days or beyond `max_dead_per_bot` per bot.
/// Exits gracefully when shutdown is signaled.
pub async fn janitor(
    store: Store,
    delivered_retention_days: u64,
    max_dead_per_bot: u64,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    // Defer the first prune by 5 minutes to avoid a startup write-lock spike
    // while still pruning promptly in deployments with frequent restarts.
    let initial_delay = Duration::from_secs(300);
    let period = Duration::from_secs(3600);
    let mut interval =
        tokio::time::interval_at(tokio::time::Instant::now() + initial_delay, period);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        if *shutdown.borrow() {
            break;
        }
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() { break; }
            }
            _ = interval.tick() => {}
        }
        if *shutdown.borrow() {
            break;
        }
        let now = now_millis();
        let days = delivered_retention_days.min(36500) as i64;
        let delivered_cutoff = now.saturating_sub(days.saturating_mul(86_400_000));
        let dead_cutoff = now.saturating_sub(30 * 86_400_000);
        if let Err(e) = store
            .prune(
                delivered_cutoff,
                dead_cutoff,
                i64::try_from(max_dead_per_bot).unwrap_or(i64::MAX),
            )
            .await
        {
            tracing::error!(error = %e, "outbox prune failed");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::parse_retry_after;
    use std::time::{Duration, SystemTime};

    #[test]
    fn parses_delta_seconds() {
        assert_eq!(parse_retry_after("120"), Some(Duration::from_secs(120)));
        assert_eq!(parse_retry_after(" 30 "), Some(Duration::from_secs(30)));
    }

    #[test]
    fn parses_http_date_into_delay() {
        let header = httpdate::fmt_http_date(SystemTime::now() + Duration::from_secs(600));
        let parsed = parse_retry_after(&header).expect("http-date accepted");
        assert!(
            (560..=600).contains(&parsed.as_secs()),
            "expected roughly 600s, got {parsed:?}"
        );
    }

    #[test]
    fn accepts_legacy_date_formats_as_past_dates() {
        assert_eq!(
            parse_retry_after("Sunday, 06-Nov-94 08:49:37 GMT"),
            Some(Duration::ZERO)
        );
        assert_eq!(
            parse_retry_after("Sun Nov  6 08:49:37 1994"),
            Some(Duration::ZERO)
        );
    }

    #[test]
    fn clamps_to_one_hour() {
        assert_eq!(parse_retry_after("999999"), Some(Duration::from_secs(3600)));
        let far = httpdate::fmt_http_date(SystemTime::now() + Duration::from_secs(86_400 * 30));
        assert_eq!(parse_retry_after(&far), Some(Duration::from_secs(3600)));
    }

    #[test]
    fn rejects_garbage() {
        assert_eq!(parse_retry_after("soon"), None);
        assert_eq!(parse_retry_after(""), None);
    }

    async fn test_dispatcher(cooldown: Duration) -> (tempfile::TempDir, super::Dispatcher) {
        let tmp = tempfile::tempdir().expect("tempdir");
        let db = tmp.path().join("outbox.db");
        let store = super::Store::open(db.to_str().unwrap())
            .await
            .expect("open store");
        let bot = super::BotConfig {
            id: "demo".to_owned(),
            bot_token: None,
            downstream_url: "http://127.0.0.1:9/webhook".to_owned(),
            webhook_secret: "secret".to_owned(),
            rate_limit_per_minute: 30,
            rate_limit_burst: None,
            global_rate_limit_per_minute: None,
            delivery_timeout_secs: None,
            delivery_concurrency: None,
            max_pending: None,
            downstream_secret: None,
            allowed_updates: None,
        };
        let breaker = super::CircuitBreaker::new("demo".to_owned(), 1, cooldown, cooldown * 2);
        let dispatcher = super::Dispatcher::new(
            store,
            reqwest::Client::new(),
            bot,
            5,
            Duration::from_millis(50),
            std::sync::Arc::new(tokio::sync::Notify::new()),
            breaker,
        );
        (tmp, dispatcher)
    }

    #[tokio::test]
    async fn with_metrics_registry_never_panics_when_shared_or_called_twice() {
        let (_tmp, dispatcher) = test_dispatcher(Duration::from_secs(60)).await;
        // Simulate an already-shared inner Arc (previously caused Arc::get_mut().expect() panic).
        let _extra_ref = std::sync::Arc::clone(&dispatcher.inner);
        let reg1 = std::sync::Arc::new(super::MetricsRegistry::new(["demo".to_owned()]));
        let reg2 = std::sync::Arc::new(super::MetricsRegistry::new(["demo".to_owned()]));

        let dispatcher = dispatcher
            .with_metrics_registry(std::sync::Arc::clone(&reg1))
            .with_metrics_registry(reg2);
        assert!(std::sync::Arc::ptr_eq(
            dispatcher.inner.metrics.get().expect("first registry set"),
            &reg1
        ));
    }

    #[tokio::test]
    async fn decide_is_pure_and_tracks_otel_breaker_state_without_metrics_registry() {
        let (_tmp, dispatcher) = test_dispatcher(Duration::from_millis(20)).await;

        // Starts closed (0) without any MetricsRegistry attached.
        assert_eq!(
            dispatcher
                .inner
                .last_breaker_state
                .load(super::Ordering::Relaxed),
            0
        );
        assert_eq!(dispatcher.decide(), super::Decision::Allow);

        // Failure transitions to open (1).
        dispatcher
            .inner
            .record_breaker_failure(super::Instant::now());
        assert_eq!(
            dispatcher
                .inner
                .last_breaker_state
                .load(super::Ordering::Relaxed),
            1
        );

        // Wait for cooldown to elapse -> decide() returns Probe without mutating gauge state.
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(dispatcher.decide(), super::Decision::Probe);
        assert_eq!(
            dispatcher
                .inner
                .last_breaker_state
                .load(super::Ordering::Relaxed),
            1,
            "decide() must be side-effect free"
        );

        // Explicit refresh syncs half-open (2) independently of MetricsRegistry.
        dispatcher.refresh_breaker_gauge();
        assert_eq!(
            dispatcher
                .inner
                .last_breaker_state
                .load(super::Ordering::Relaxed),
            2
        );

        // Success closes breaker back to 0.
        dispatcher.inner.record_breaker_success();
        assert_eq!(
            dispatcher
                .inner
                .last_breaker_state
                .load(super::Ordering::Relaxed),
            0
        );
    }

    #[test]
    fn sign_downstream_payload_matches_known_hmac_sha256_vector() {
        // Independently verified with Python:
        // hmac.new(b"0123456789abcdef0123456789abcdef",
        //          b"demo.1700000000.42.{\"update_id\":42}",
        //          hashlib.sha256).hexdigest()
        let secret = "0123456789abcdef0123456789abcdef";
        let payload = r#"{"update_id":42}"#;
        let sig = super::sign_downstream_payload(secret, "demo", 1_700_000_000, 42, payload);
        assert_eq!(
            sig,
            "sha256=ae1012b39d758ed7aaad20d5ed96952beced66e597293f0e401f3925b696127d"
        );
        assert_eq!(sig.len(), 7 + 64);

        // Changing bot_id or timestamp must change the MAC.
        assert_ne!(
            sig,
            super::sign_downstream_payload(secret, "other", 1_700_000_000, 42, payload)
        );
        assert_ne!(
            sig,
            super::sign_downstream_payload(secret, "demo", 1_700_000_001, 42, payload)
        );
    }

    #[tokio::test]
    async fn record_transient_failure_skips_dead_letter_counter_when_row_requeued() {
        let (_tmp, dispatcher) = test_dispatcher(Duration::from_secs(60)).await;
        let registry = std::sync::Arc::new(super::MetricsRegistry::new(["demo".to_owned()]));
        let dispatcher = dispatcher.with_metrics_registry(std::sync::Arc::clone(&registry));

        let store = dispatcher.inner.store.clone();
        store.insert("demo", 1, None, "{}").await.unwrap();
        let claimed = store.claim_due("demo", 1).await.unwrap();
        let row = &claimed[0];

        // Simulate the in-flight sweeper reclaiming the row back to `pending`
        // before the slow in-flight delivery finishes with a transient error.
        store.reset_in_flight(Some(Duration::ZERO)).await.unwrap();
        assert_eq!(store.status_of("demo", 1).await.unwrap(), "pending");

        let err = super::DeliveryError::Status {
            status: reqwest::StatusCode::INTERNAL_SERVER_ERROR,
            retry_after: None,
        };
        let breaker_gen = dispatcher.inner.breaker_generation();
        dispatcher
            .inner
            .record_transient_failure(row, &err, "delivery", breaker_gen)
            .await;

        let rendered = registry.render_prometheus(None);
        assert!(
            rendered.contains("telegateway_updates_failed_total{bot_id=\"demo\"} 1\n"),
            "failed counter should still reflect the failed attempt:\n{rendered}"
        );
        assert!(
            rendered.contains("telegateway_updates_dead_lettered_total{bot_id=\"demo\"} 0\n"),
            "dead-letter counter must NOT increment when row was not in_flight:\n{rendered}"
        );
    }
}
