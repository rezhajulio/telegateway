// telegateway — Copyright (C) 2026 Rezha Julio
// SPDX-License-Identifier: AGPL-3.0-or-later
//! Router assembly: builds the axum router, the shared [`AppState`], and
//! per-bot outbox dispatchers from the config.
use std::{
    collections::HashMap,
    sync::{Arc, Mutex, RwLock},
    time::Duration,
};

use anyhow::Context;
use axum::{
    Router,
    error_handling::HandleErrorLayer,
    http::StatusCode,
    routing::{get, post},
};
use tokio::sync::Notify;
use tower::{limit::ConcurrencyLimitLayer, load_shed::LoadShedLayer};
use tower_http::{limit::RequestBodyLimitLayer, timeout::TimeoutLayer, trace::TraceLayer};

use crate::{
    config::{BotConfig, Config},
    ingress::IngressPolicy,
    outbox::{CircuitBreaker, Dispatcher, Store},
    policy::AdmissionPolicy,
    routes,
    state::{AppState, RuntimeSnapshot, StartupConfig},
};

/// Everything `build_router` produces: the router plus the background
/// workers the caller must spawn.
pub struct BuiltApp {
    /// The axum router, ready to serve.
    pub router: Router,
    /// Optional separate router for admin API when `config.admin.listen` is set.
    pub admin_router: Option<Router>,
    /// One dispatcher per bot; spawn each with `Dispatcher::run`.
    pub dispatchers: Vec<Arc<Dispatcher>>,
    /// The outbox store, shared with the dispatchers.
    pub store: Store,
    /// Admission policy for rate limiting and pruning.
    pub policy: AdmissionPolicy,
    /// Shared gateway state, usable for live configuration reload (`SIGHUP`).
    pub state: AppState,
}

/// Build the router and the per-bot outbox dispatchers.
///
/// Middleware execution order: in Axum, calling `.layer(...)` on a router
/// wraps from the inside out, meaning the last `.layer` added is outermost.
/// When using `tower::ServiceBuilder`, layers are declared outside-in:
/// the first layer declared is the outermost layer encountering requests.
///
/// The request pipeline here processes:
/// - All routes: tracing -> request timeout (504 Gateway Timeout after 30s).
/// - Webhook routes: optional `[ingress]` source-IP allowlist (403 Forbidden)
///   -> body size limit (1 MiB) -> load shedding / concurrency limit (503
///   Service Unavailable when 512 in-flight requests are exceeded) -> route
///   handler.
/// - Admin routes: body size limit (1 MiB) -> load shedding / concurrency
///   limit -> admin auth -> route handler.
/// - Health probes (`/healthz`, `/readyz`) intentionally bypass the
///   concurrency guard, load shedder, and webhook IP allowlist so orchestrator
///   liveness checks remain responsive under webhook traffic spikes.
///
/// # Serving requirement for `[ingress]` allowlist
///
/// When the `[ingress]` source-IP allowlist is enabled (either at startup or
/// later via `SIGHUP`), callers **must** serve `BuiltApp::router` with
/// `router.into_make_service_with_connect_info::<std::net::SocketAddr>()`.
/// Without `ConnectInfo<SocketAddr>`, peer addresses are unavailable and every
/// webhook request fails closed with `403 Forbidden`.
pub async fn build_router(config: Config) -> anyhow::Result<BuiltApp> {
    let max_delivery_timeout_secs = config
        .bots
        .iter()
        .map(|b| {
            b.delivery_timeout_secs
                .unwrap_or(crate::config::DEFAULT_DELIVERY_TIMEOUT_SECS)
        })
        .max()
        .unwrap_or(crate::config::DEFAULT_DELIVERY_TIMEOUT_SECS);
    if config.outbox.in_flight_max_age_secs <= max_delivery_timeout_secs {
        tracing::warn!(
            in_flight_max_age_secs = config.outbox.in_flight_max_age_secs,
            max_delivery_timeout_secs,
            "outbox.in_flight_max_age_secs is at or below the maximum effective downstream \
             delivery timeout ({max_delivery_timeout_secs}s); slow deliveries may be requeued \
             and duplicated while still in flight"
        );
    }
    if config.ingress.trust_proxy_headers
        && !config.ingress.telegram_ip_allowlist
        && config.ingress.allow_cidrs.is_empty()
    {
        tracing::warn!(
            "ingress.trust_proxy_headers is true, but no IP allowlist is enabled \
             (telegram_ip_allowlist is false and allow_cidrs is empty); setting has no effect"
        );
    }
    for (bot_id, update_type) in config.unknown_allowed_updates() {
        tracing::warn!(
            bot_id,
            update_type,
            "unrecognized update type in `allowed_updates`; forwarding to Telegram anyway \
             (check for typos — Telegram silently ignores unknown update types)"
        );
    }
    let ingress_policy = IngressPolicy::from_config(&config.ingress)
        .context("failed to build webhook ingress IP allowlist")?;
    if ingress_policy.has_wildcard_allow_cidr() {
        tracing::warn!(
            "ingress.allow_cidrs contains a `/0` wildcard CIDR (e.g. `0.0.0.0/0` or `::/0`); \
             matching all addresses of that IP family effectively disables source-IP filtering"
        );
    }
    if ingress_policy.trust_proxy_headers && ingress_policy.has_wildcard_trusted_proxy() {
        tracing::warn!(
            "ingress.trusted_proxy_cidrs contains a `/0` wildcard CIDR while \
             ingress.trust_proxy_headers is true; trusting all peers allows any direct \
             caller to spoof forwarded IP headers"
        );
    }
    let startup_config = Arc::new(StartupConfig::from_config(&config));
    let (store, startup_reset) =
        Store::open_with_report(&config.outbox.path, Some(config.outbox.max_attempts))
            .await
            .context("failed to open outbox database")?;
    crate::ensure_crypto_provider();
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(5))
        .build()
        .context("failed to build outbound HTTP client")?;

    let metrics = Arc::new(crate::metrics::MetricsRegistry::new(
        config.bots.iter().map(|b| b.id.clone()),
    ));
    let policy = AdmissionPolicy::new(&config.bots);
    let admin_listen = config.admin.as_ref().and_then(|a| a.listen.clone());
    let admin_has_tls = config.admin_tls().is_some();
    let admin_metrics = config.admin.as_ref().is_some_and(|a| a.metrics);
    let bot_attrs: HashMap<String, _> = config
        .bots
        .iter()
        .map(|b| (b.id.clone(), crate::otel::bot_attrs(&b.id)))
        .collect();
    for (bot_id, count) in startup_reset.dead_lettered_by_bot {
        if let Some(attrs) = bot_attrs.get(&bot_id) {
            crate::otel::metrics()
                .updates_dead_lettered
                .add(count, attrs);
        } else {
            crate::otel::metrics()
                .updates_dead_lettered
                .add(count, &crate::otel::bot_attrs(&bot_id));
        }
        metrics.inc_dead_lettered_by(&bot_id, count);
    }
    let bot_rejection_attrs: HashMap<String, _> = config
        .bots
        .iter()
        .map(|b| (b.id.clone(), crate::otel::BotRejectionAttrs::new(&b.id)))
        .collect();
    let bot_arcs: Vec<Arc<BotConfig>> = config.bots.into_iter().map(Arc::new).collect();
    let bots_map: HashMap<String, Arc<BotConfig>> = bot_arcs
        .iter()
        .map(|b| (b.id.clone(), Arc::clone(b)))
        .collect();
    let shared_runtime = Arc::new(RwLock::new(Arc::new(RuntimeSnapshot {
        bots: bots_map,
        ingress: ingress_policy,
    })));

    let mut notifies = HashMap::new();
    let mut breakers = HashMap::new();
    let mut breaker_resets = HashMap::new();
    let mut dispatchers = Vec::new();
    for bot in bot_arcs {
        let notify = Arc::new(Notify::new());
        notifies.insert(bot.id.clone(), notify.clone());
        let breaker = Arc::new(Mutex::new(CircuitBreaker::new(
            bot.id.clone(),
            config.circuit_breaker.failure_threshold,
            Duration::from_secs(config.circuit_breaker.cooldown_secs),
            Duration::from_secs(config.circuit_breaker.max_cooldown_secs),
        )));
        let breaker_reset = Arc::new(Notify::new());
        breaker_resets.insert(bot.id.clone(), Arc::clone(&breaker_reset));
        let concurrency = bot
            .delivery_concurrency
            .unwrap_or(config.outbox.delivery_concurrency);
        let dispatcher = Arc::new(
            Dispatcher::new_with_shared_runtime(
                store.clone(),
                http.clone(),
                Arc::clone(&bot),
                Arc::clone(&shared_runtime),
                config.outbox.max_attempts,
                Duration::from_millis(config.outbox.poll_interval_ms),
                notify,
                breaker,
                breaker_reset,
            )
            .with_concurrency(concurrency)
            .with_metrics_registry(Arc::clone(&metrics)),
        );
        breakers.insert(bot.id.clone(), dispatcher.breaker_handle());
        dispatchers.push(dispatcher);
    }

    let state = AppState::new(
        shared_runtime,
        policy.clone(),
        http,
        store.clone(),
        Arc::new(notifies),
        Arc::new(breakers),
        Arc::new(breaker_resets),
        Arc::new(bot_attrs),
        Arc::new(bot_rejection_attrs),
        metrics,
        config.admin.map(|a| a.token),
        config.outbox.max_pending,
        startup_config,
    );

    let base_middleware = tower::ServiceBuilder::new()
        .layer(TraceLayer::new_for_http())
        .layer(TimeoutLayer::with_status_code(
            StatusCode::GATEWAY_TIMEOUT,
            Duration::from_secs(30),
        ));

    let make_guard = || {
        tower::ServiceBuilder::new()
            .layer(RequestBodyLimitLayer::new(1024 * 1024))
            .layer(HandleErrorLayer::new(handle_middleware_error))
            .layer(LoadShedLayer::new())
            .layer(ConcurrencyLimitLayer::new(512))
    };

    let probe_routes = Router::new()
        .route("/healthz", get(routes::health::healthz))
        .route("/readyz", get(routes::health::readyz));

    let webhook_routes = Router::new()
        .route("/webhooks/{bot_id}", post(routes::webhook::webhook_handler))
        .layer(make_guard())
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            routes::webhook::require_allowed_ip,
        ));

    let build_admin_routes = |state: &AppState, enable_metrics: bool| {
        let mut r = Router::new()
            .route("/outbox", get(routes::admin::list_outbox))
            .route("/outbox/replay", post(routes::admin::replay))
            .route("/outbox/requeue", post(routes::admin::requeue))
            .route("/status", get(routes::admin::status));
        if enable_metrics {
            r = r.route("/metrics", get(routes::admin::metrics));
        }
        r.layer(axum::middleware::from_fn_with_state(
            state.clone(),
            routes::admin::require_admin_auth,
        ))
        .layer(make_guard())
    };

    let (router, admin_router) = match admin_listen {
        Some(listen_addr) => {
            if !admin_has_tls
                && listen_addr
                    .parse::<std::net::SocketAddr>()
                    .is_ok_and(|addr| !addr.ip().is_loopback())
            {
                tracing::warn!(
                    admin_listen = %listen_addr,
                    "admin.listen is bound to a non-loopback address without TLS; \
                     the admin bearer token will travel in cleartext — bind to a loopback \
                     address, enable [tls]/[admin.tls], or terminate TLS in front of it"
                );
            }
            let admin_router = build_admin_routes(&state, admin_metrics)
                .layer(base_middleware.clone())
                .with_state(state.clone());
            let public_router = probe_routes
                .merge(webhook_routes)
                .layer(base_middleware)
                .with_state(state.clone());
            (public_router, Some(admin_router))
        }
        None => {
            let mut router = probe_routes.merge(webhook_routes);
            if state.admin_token.is_some() {
                let paths = if admin_metrics {
                    "/outbox, /outbox/replay, /outbox/requeue, /status, /metrics"
                } else {
                    "/outbox, /outbox/replay, /outbox/requeue, /status"
                };
                tracing::warn!(
                    "admin routes ({paths}) are mounted on the public listener \
                     because [admin] token is set but admin.listen is not; these endpoints are \
                     reachable by anyone who can reach `listen` — set a dedicated admin.listen \
                     to isolate them"
                );
                router = router.merge(build_admin_routes(&state, admin_metrics));
            }
            let router = router.layer(base_middleware).with_state(state.clone());
            (router, None)
        }
    };

    Ok(BuiltApp {
        router,
        admin_router,
        dispatchers,
        store,
        policy,
        state,
    })
}

async fn handle_middleware_error(err: tower::BoxError) -> (StatusCode, &'static str) {
    if err.is::<tower::load_shed::error::Overloaded>() {
        (StatusCode::SERVICE_UNAVAILABLE, "service overloaded")
    } else {
        (StatusCode::INTERNAL_SERVER_ERROR, "internal error")
    }
}
