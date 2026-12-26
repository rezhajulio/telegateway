// telegateway — Copyright (C) 2026 Rezha Julio
// SPDX-License-Identifier: AGPL-3.0-or-later
//! Shared handler state and live (`SIGHUP`) configuration hot-reload.
//!
//! Lives apart from `app` and `routes` so both can depend on it without
//! depending on each other.
use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex, RwLock};

use opentelemetry::KeyValue;
use tokio::sync::Notify;

use crate::{
    config::{
        AdminConfig, AdminTlsConfig, BotConfig, CircuitBreakerConfig, Config, ConfigError,
        OtelConfig, OutboxConfig, TlsConfig,
    },
    ingress::IngressPolicy,
    metrics::{MetricsRegistry, RejectionReason},
    otel::BotRejectionAttrs,
    outbox::{BreakerHandle, Store},
    policy::AdmissionPolicy,
};

/// Snapshot of hot-reloadable runtime state (bot configs and webhook ingress
/// source-IP policy).
///
/// `bots` and `ingress` are swapped together as a single snapshot on `SIGHUP`
/// (with concurrent reloads serialized), with rate-limiter updates and
/// circuit-breaker resets applied alongside the swap so readers observing the
/// post-swap snapshot immediately see the matching limiters and reset breaker
/// state. Note that an in-flight webhook request that already passed
/// [`crate::routes::webhook::require_allowed_ip`] before the swap may still
/// read the post-swap [`BotConfig`] in the handler (which fails closed with
/// `401` on secret mismatch).
#[derive(Debug, Clone)]
pub struct RuntimeSnapshot {
    /// Bot configs indexed by id for O(1) routing and forwarding.
    pub bots: HashMap<String, Arc<BotConfig>>,
    /// Webhook source-IP allowlist and reverse-proxy trust policy.
    pub ingress: IngressPolicy,
}

/// Snapshot of startup-only configuration settings captured when the gateway
/// starts, used during `SIGHUP` reload to warn operators when a changed field
/// requires a full restart.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartupConfig {
    /// Main listen socket address.
    pub listen: String,
    /// Public base URL for webhook registration.
    pub public_url: Option<String>,
    /// Whether webhooks are registered on startup.
    pub auto_register: bool,
    /// Durable outbox settings.
    pub outbox: OutboxConfig,
    /// Per-bot circuit breaker settings.
    pub circuit_breaker: CircuitBreakerConfig,
    /// Optional admin API settings.
    pub admin: Option<AdminConfig>,
    /// Optional OpenTelemetry export settings.
    pub otel: Option<OtelConfig>,
    /// Optional TLS termination settings.
    pub tls: Option<TlsConfig>,
}

impl StartupConfig {
    /// Capture startup-only settings from a parsed [`Config`].
    ///
    /// Destructures `Config` and every startup-only sub-struct exhaustively
    /// (intentionally omitting `..`) so adding any new configuration field
    /// forces a compile-time decision on whether it is live-reloaded or
    /// restart-required.
    pub fn from_config(config: &Config) -> Self {
        let Config {
            listen,
            bots: _, // live-reloaded per-bot in `AppState::reload_from_config`
            public_url,
            auto_register,
            tls,
            outbox,
            circuit_breaker,
            admin,
            otel,
            ingress: _, // live-reloaded via `RuntimeSnapshot::ingress`
        } = config;

        let OutboxConfig {
            path,
            max_attempts,
            poll_interval_ms,
            delivered_retention_days,
            max_pending,
            max_dead_letters,
            delivery_concurrency,
            in_flight_sweep_secs,
            in_flight_max_age_secs,
        } = outbox;

        let CircuitBreakerConfig {
            failure_threshold,
            cooldown_secs,
            max_cooldown_secs,
        } = circuit_breaker;

        let admin = admin.as_ref().map(
            |AdminConfig {
                 token,
                 listen,
                 tls,
                 metrics,
             }| AdminConfig {
                token: token.clone(),
                listen: listen.clone(),
                tls: tls.clone(),
                metrics: *metrics,
            },
        );

        let otel = otel.as_ref().map(
            |OtelConfig {
                 endpoint,
                 service_name,
             }| OtelConfig {
                endpoint: endpoint.clone(),
                service_name: service_name.clone(),
            },
        );

        let tls = tls.as_ref().map(
            |TlsConfig {
                 cert_path,
                 key_path,
             }| TlsConfig {
                cert_path: cert_path.clone(),
                key_path: key_path.clone(),
            },
        );

        Self {
            listen: listen.clone(),
            public_url: public_url.clone(),
            auto_register: *auto_register,
            outbox: OutboxConfig {
                path: path.clone(),
                max_attempts: *max_attempts,
                poll_interval_ms: *poll_interval_ms,
                delivered_retention_days: *delivered_retention_days,
                max_pending: *max_pending,
                max_dead_letters: *max_dead_letters,
                delivery_concurrency: *delivery_concurrency,
                in_flight_sweep_secs: *in_flight_sweep_secs,
                in_flight_max_age_secs: *in_flight_max_age_secs,
            },
            circuit_breaker: CircuitBreakerConfig {
                failure_threshold: *failure_threshold,
                cooldown_secs: *cooldown_secs,
                max_cooldown_secs: *max_cooldown_secs,
            },
            admin,
            otel,
            tls,
        }
    }

    /// Compare startup-only settings against `new_config` and return the list
    /// of changed keys that require a full restart.
    ///
    /// Destructures `StartupConfig`, `Config`, and every startup-only
    /// sub-struct exhaustively (intentionally omitting `..`) so adding any new
    /// configuration field fails to compile until explicitly classified here
    /// or wired into live reload.
    fn diff_restart_required(&self, new_config: &Config) -> Vec<String> {
        let Self {
            listen: old_listen,
            public_url: old_public_url,
            auto_register: old_auto_register,
            outbox: old_outbox,
            circuit_breaker: old_cb,
            admin: old_admin,
            otel: old_otel,
            tls: old_tls,
        } = self;

        let Config {
            listen: new_listen,
            bots: _, // diffed per-bot in `AppState::reload_from_config`
            public_url: new_public_url,
            auto_register: new_auto_register,
            tls: new_tls,
            outbox: new_outbox,
            circuit_breaker: new_cb,
            admin: new_admin,
            otel: new_otel,
            ingress: _, // live-reloaded via `RuntimeSnapshot::ingress`
        } = new_config;

        let mut changed: Vec<String> = Vec::new();
        if old_listen != new_listen {
            changed.push("listen".to_owned());
        }
        if old_public_url != new_public_url {
            changed.push("public_url".to_owned());
        }
        if old_auto_register != new_auto_register {
            changed.push("auto_register".to_owned());
        }

        {
            let OutboxConfig {
                path: old_path,
                max_attempts: old_max_attempts,
                poll_interval_ms: old_poll_interval_ms,
                delivered_retention_days: old_delivered_retention_days,
                max_pending: old_max_pending,
                max_dead_letters: old_max_dead_letters,
                delivery_concurrency: old_delivery_concurrency,
                in_flight_sweep_secs: old_in_flight_sweep_secs,
                in_flight_max_age_secs: old_in_flight_max_age_secs,
            } = old_outbox;
            let OutboxConfig {
                path: new_path,
                max_attempts: new_max_attempts,
                poll_interval_ms: new_poll_interval_ms,
                delivered_retention_days: new_delivered_retention_days,
                max_pending: new_max_pending,
                max_dead_letters: new_max_dead_letters,
                delivery_concurrency: new_delivery_concurrency,
                in_flight_sweep_secs: new_in_flight_sweep_secs,
                in_flight_max_age_secs: new_in_flight_max_age_secs,
            } = new_outbox;

            if old_path != new_path {
                changed.push("outbox.path".to_owned());
            }
            if old_max_attempts != new_max_attempts {
                changed.push("outbox.max_attempts".to_owned());
            }
            if old_poll_interval_ms != new_poll_interval_ms {
                changed.push("outbox.poll_interval_ms".to_owned());
            }
            if old_delivered_retention_days != new_delivered_retention_days {
                changed.push("outbox.delivered_retention_days".to_owned());
            }
            if old_max_pending != new_max_pending {
                changed.push("outbox.max_pending".to_owned());
            }
            if old_max_dead_letters != new_max_dead_letters {
                changed.push("outbox.max_dead_letters".to_owned());
            }
            if old_delivery_concurrency != new_delivery_concurrency {
                changed.push("outbox.delivery_concurrency".to_owned());
            }
            if old_in_flight_sweep_secs != new_in_flight_sweep_secs {
                changed.push("outbox.in_flight_sweep_secs".to_owned());
            }
            if old_in_flight_max_age_secs != new_in_flight_max_age_secs {
                changed.push("outbox.in_flight_max_age_secs".to_owned());
            }
        }

        {
            let CircuitBreakerConfig {
                failure_threshold: old_failure_threshold,
                cooldown_secs: old_cooldown_secs,
                max_cooldown_secs: old_max_cooldown_secs,
            } = old_cb;
            let CircuitBreakerConfig {
                failure_threshold: new_failure_threshold,
                cooldown_secs: new_cooldown_secs,
                max_cooldown_secs: new_max_cooldown_secs,
            } = new_cb;

            if old_failure_threshold != new_failure_threshold {
                changed.push("circuit_breaker.failure_threshold".to_owned());
            }
            if old_cooldown_secs != new_cooldown_secs {
                changed.push("circuit_breaker.cooldown_secs".to_owned());
            }
            if old_max_cooldown_secs != new_max_cooldown_secs {
                changed.push("circuit_breaker.max_cooldown_secs".to_owned());
            }
        }

        match (old_admin, new_admin) {
            (None, None) => {}
            (
                Some(AdminConfig {
                    token: old_token,
                    listen: old_listen,
                    tls: old_tls,
                    metrics: old_metrics,
                }),
                Some(AdminConfig {
                    token: new_token,
                    listen: new_listen,
                    tls: new_tls,
                    metrics: new_metrics,
                }),
            ) => {
                if old_token != new_token {
                    changed.push("admin.token".to_owned());
                }
                if old_listen != new_listen {
                    changed.push("admin.listen".to_owned());
                }
                match (old_tls, new_tls) {
                    (
                        Some(AdminTlsConfig::Custom(TlsConfig {
                            cert_path: _old_cert_path,
                            key_path: _old_key_path,
                        })),
                        Some(AdminTlsConfig::Custom(TlsConfig {
                            cert_path: _new_cert_path,
                            key_path: _new_key_path,
                        })),
                    ) => {
                        // When custom `[admin.tls]` is enabled at startup,
                        // changing `cert_path` or `key_path` is live-reloaded
                        // on `SIGHUP`.
                    }
                    _ if old_tls != new_tls => {
                        changed.push("admin.tls".to_owned());
                    }
                    _ => {}
                }
                if old_metrics != new_metrics {
                    changed.push("admin.metrics".to_owned());
                }
            }
            _ => changed.push("admin".to_owned()),
        }

        match (old_otel, new_otel) {
            (None, None) => {}
            (
                Some(OtelConfig {
                    endpoint: old_endpoint,
                    service_name: old_service_name,
                }),
                Some(OtelConfig {
                    endpoint: new_endpoint,
                    service_name: new_service_name,
                }),
            ) => {
                if old_endpoint != new_endpoint {
                    changed.push("otel.endpoint".to_owned());
                }
                if old_service_name != new_service_name {
                    changed.push("otel.service_name".to_owned());
                }
            }
            _ => changed.push("otel".to_owned()),
        }

        match (old_tls, new_tls) {
            (None, None) => {}
            (
                Some(TlsConfig {
                    cert_path: _old_cert_path,
                    key_path: _old_key_path,
                }),
                Some(TlsConfig {
                    cert_path: _new_cert_path,
                    key_path: _new_key_path,
                }),
            ) => {
                // When `[tls]` is enabled at startup, changing `tls.cert_path`
                // or `tls.key_path` is live-reloaded on `SIGHUP`.
            }
            _ => changed.push("tls".to_owned()),
        }

        changed
    }
}

/// Summary of a live configuration reload (`SIGHUP`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReloadReport {
    /// Bot IDs whose live-reloadable settings (`webhook_secret`,
    /// `downstream_url`, `downstream_secret`, `delivery_timeout_secs`,
    /// `max_pending`, `rate_limit_per_minute`, `rate_limit_burst`, or
    /// `global_rate_limit_per_minute`) changed.
    pub updated_bots: Vec<String>,
    /// Whether the `[ingress]` allowlist or proxy-header trust policy changed.
    pub ingress_changed: bool,
    /// Bot IDs present in the new config that were not running at startup
    /// (ignored until a full restart).
    pub added_bots_ignored: Vec<String>,
    /// Bot IDs running at startup that are absent from the new config
    /// (retained with their prior settings until a full restart).
    pub removed_bots_ignored: Vec<String>,
    /// Startup-only configuration keys (including per-bot `bot_token`,
    /// `allowed_updates`, and `delivery_concurrency`) that changed and require
    /// a full restart (or manual `setWebhook`).
    pub restart_required_changes: Vec<String>,
}

/// Shared state injected into every handler.
#[derive(Clone)]
pub struct AppState {
    /// Atomic snapshot of hot-reloadable bot configs and `[ingress]` policy.
    pub runtime: Arc<RwLock<Arc<RuntimeSnapshot>>>,
    /// Per-chat and per-bot global rate limiters (updated live on `SIGHUP`).
    pub policy: AdmissionPolicy,
    /// Outbound HTTP client for downstream delivery.
    pub http: reqwest::Client,
    /// The durable outbox.
    pub store: Store,
    /// Wake signals for each bot's dispatcher, keyed by bot id.
    pub notifies: Arc<HashMap<String, Arc<Notify>>>,
    /// Shared handles to each bot's live circuit breaker, keyed by bot id.
    /// Used by `/status` to report breaker state and by `SIGHUP` reload to
    /// reset a bot's breaker when its `downstream_url` changes.
    pub breakers: Arc<HashMap<String, BreakerHandle>>,
    /// Per-bot wake signals that interrupt an open circuit-breaker cooldown
    /// sleep when `downstream_url` changes on `SIGHUP`.
    pub breaker_resets: Arc<HashMap<String, Arc<Notify>>>,
    /// Precomputed OpenTelemetry attributes keyed by bot id.
    pub bot_attrs: Arc<HashMap<String, [KeyValue; 1]>>,
    /// Precomputed OpenTelemetry rejection attributes keyed by bot id.
    pub bot_rejection_attrs: Arc<HashMap<String, BotRejectionAttrs>>,
    /// In-process atomic metrics registry (powers optional Prometheus `/metrics`).
    pub metrics: Arc<MetricsRegistry>,
    /// Bearer token for the admin routes; `None` means they are not
    /// registered.
    pub admin_token: Option<String>,
    /// Maximum allowed pending updates before rejecting with 503.
    pub max_pending: u64,
    /// Startup-only configuration snapshot used to detect restart-only changes on reload.
    pub startup_config: Arc<StartupConfig>,
    /// Serializes concurrent calls to [`Self::reload_from_config`] so reloads
    /// never interleave across bot configs, ingress policy, rate limiters, or
    /// circuit-breaker resets.
    reload_lock: Arc<Mutex<()>>,
}

impl AppState {
    /// Assemble [`AppState`] from its shared runtime components.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        runtime: Arc<RwLock<Arc<RuntimeSnapshot>>>,
        policy: AdmissionPolicy,
        http: reqwest::Client,
        store: Store,
        notifies: Arc<HashMap<String, Arc<Notify>>>,
        breakers: Arc<HashMap<String, BreakerHandle>>,
        breaker_resets: Arc<HashMap<String, Arc<Notify>>>,
        bot_attrs: Arc<HashMap<String, [KeyValue; 1]>>,
        bot_rejection_attrs: Arc<HashMap<String, BotRejectionAttrs>>,
        metrics: Arc<MetricsRegistry>,
        admin_token: Option<String>,
        max_pending: u64,
        startup_config: Arc<StartupConfig>,
    ) -> Self {
        Self {
            runtime,
            policy,
            http,
            store,
            notifies,
            breakers,
            breaker_resets,
            bot_attrs,
            bot_rejection_attrs,
            metrics,
            admin_token,
            max_pending,
            startup_config,
            reload_lock: Arc::new(Mutex::new(())),
        }
    }

    /// Return the current atomic runtime snapshot (bots and ingress policy).
    pub fn snapshot(&self) -> Arc<RuntimeSnapshot> {
        Arc::clone(&self.runtime.read().unwrap_or_else(|e| e.into_inner()))
    }

    /// Look up a bot's current config by id.
    pub fn bot(&self, id: &str) -> Option<Arc<BotConfig>> {
        self.snapshot().bots.get(id).cloned()
    }

    /// Return a clone of the active webhook [`IngressPolicy`].
    pub fn ingress(&self) -> IngressPolicy {
        self.snapshot().ingress.clone()
    }

    /// Look up a bot's live circuit-breaker handle by id.
    pub fn breaker(&self, id: &str) -> Option<&BreakerHandle> {
        self.breakers.get(id)
    }

    /// Look up precomputed OpenTelemetry attributes for a bot id.
    pub fn bot_attrs(&self, id: &str) -> Option<&[KeyValue; 1]> {
        self.bot_attrs.get(id)
    }

    /// Look up precomputed OpenTelemetry rejection attributes for a configured
    /// bot and rejection reason without allocating.
    pub fn bot_rejection_attrs(&self, id: &str, reason: RejectionReason) -> Option<&[KeyValue]> {
        if reason == RejectionReason::UnknownBot {
            return Some(crate::otel::unknown_bot_rejection_attrs());
        }
        self.bot_rejection_attrs
            .get(id)
            .map(|attrs| attrs.for_reason(reason))
    }
    /// Validate `new_config` and apply all hot-reloadable settings: per-bot
    /// `webhook_secret`, `downstream_url`, `downstream_secret`,
    /// `delivery_timeout_secs`, `max_pending`, `rate_limit_per_minute`,
    /// `rate_limit_burst`, `global_rate_limit_per_minute`, and `[ingress]` IP
    /// allowlist settings.
    ///
    /// `bots` and `ingress` are swapped together inside a single
    /// [`RuntimeSnapshot`] while concurrent reloads are serialized, with
    /// rate-limiter updates and circuit-breaker resets applied alongside the
    /// swap so readers observing the post-swap snapshot immediately see the
    /// updated limiters and reset breaker state. An in-flight request that
    /// already passed [`crate::routes::webhook::require_allowed_ip`] before the
    /// swap may still read the post-swap [`BotConfig`] in the handler (failing
    /// closed with `401` on secret mismatch).
    ///
    /// If validation fails, the existing runtime configuration is left
    /// completely untouched. When a bot's `downstream_url` changes, its circuit
    /// breaker is reset immediately so failover to a healthy downstream does
    /// not wait for an open cooldown. Changes to startup-only fields (including
    /// per-bot `bot_token`, `allowed_updates`, and `delivery_concurrency`) or
    /// adding/removing bot IDs are logged as warnings and reported in
    /// [`ReloadReport`].
    pub fn reload_from_config(&self, new_config: &Config) -> Result<ReloadReport, ConfigError> {
        crate::config::validate(new_config)?;
        let new_ingress = IngressPolicy::from_config(&new_config.ingress)?;

        // Serialize concurrent reloads so bots, ingress, rate limiters, and
        // circuit-breaker resets never interleave.
        let _reload_guard = self.reload_lock.lock().unwrap_or_else(|e| e.into_inner());

        let mut restart_required_changes = self.startup_config.diff_restart_required(new_config);

        if new_config.ingress.trust_proxy_headers
            && !new_config.ingress.telegram_ip_allowlist
            && new_config.ingress.allow_cidrs.is_empty()
        {
            tracing::warn!(
                "ingress.trust_proxy_headers is true, but no IP allowlist is enabled \
                 (telegram_ip_allowlist is false and allow_cidrs is empty); setting has no effect"
            );
        }
        if new_ingress.has_wildcard_allow_cidr() {
            tracing::warn!(
                "ingress.allow_cidrs contains a `/0` wildcard CIDR (e.g. `0.0.0.0/0` or `::/0`); \
                 matching all addresses of that IP family effectively disables source-IP filtering"
            );
        }
        if new_ingress.trust_proxy_headers && new_ingress.has_wildcard_trusted_proxy() {
            tracing::warn!(
                "ingress.trusted_proxy_cidrs contains a `/0` wildcard CIDR while \
                 ingress.trust_proxy_headers is true; trusting all peers allows any direct \
                 caller to spoof forwarded IP headers"
            );
        }

        let new_bots_by_id: HashMap<&str, &BotConfig> =
            new_config.bots.iter().map(|b| (b.id.as_str(), b)).collect();

        let current_snapshot = self.snapshot();
        let mut next_bots = current_snapshot.bots.clone();

        let mut updated_bots = Vec::new();
        let mut downstream_changed_bots = Vec::new();
        let mut rate_limit_updates: Vec<(String, u32, Option<u32>, Option<u32>)> = Vec::new();
        let mut added_bots_ignored = Vec::new();
        let mut removed_bots_ignored = Vec::new();
        let mut bot_restart_changes = Vec::new();

        for id in new_bots_by_id.keys() {
            if !current_snapshot.bots.contains_key(*id) {
                added_bots_ignored.push((*id).to_owned());
            }
        }
        for (id, current) in &current_snapshot.bots {
            match new_bots_by_id.get(id.as_str()) {
                Some(new_bot) => {
                    // Exhaustively destructure both `BotConfig` values (intentionally
                    // omitting `..`) so adding any new per-bot field fails to compile
                    // until explicitly classified as live-reloaded or restart-required.
                    let BotConfig {
                        id: existing_id,
                        bot_token: existing_bot_token,
                        downstream_url: existing_downstream_url,
                        webhook_secret: existing_webhook_secret,
                        rate_limit_per_minute: existing_rate_limit_per_minute,
                        allowed_updates: existing_allowed_updates,
                        rate_limit_burst: existing_rate_limit_burst,
                        global_rate_limit_per_minute: existing_global_rate_limit_per_minute,
                        delivery_timeout_secs: existing_delivery_timeout_secs,
                        delivery_concurrency: existing_delivery_concurrency,
                        max_pending: existing_max_pending,
                        downstream_secret: existing_downstream_secret,
                    } = current.as_ref();
                    let BotConfig {
                        id: incoming_id,
                        bot_token: incoming_bot_token,
                        downstream_url: incoming_downstream_url,
                        webhook_secret: incoming_webhook_secret,
                        rate_limit_per_minute: incoming_rate_limit_per_minute,
                        allowed_updates: incoming_allowed_updates,
                        rate_limit_burst: incoming_rate_limit_burst,
                        global_rate_limit_per_minute: incoming_global_rate_limit_per_minute,
                        delivery_timeout_secs: incoming_delivery_timeout_secs,
                        delivery_concurrency: incoming_delivery_concurrency,
                        max_pending: incoming_max_pending,
                        downstream_secret: incoming_downstream_secret,
                    } = *new_bot;
                    debug_assert_eq!(existing_id, incoming_id);

                    if existing_allowed_updates != incoming_allowed_updates {
                        bot_restart_changes.push(format!("bots[{id}].allowed_updates"));
                    }
                    if existing_bot_token != incoming_bot_token {
                        bot_restart_changes.push(format!("bots[{id}].bot_token"));
                    }
                    if existing_delivery_concurrency != incoming_delivery_concurrency {
                        bot_restart_changes.push(format!("bots[{id}].delivery_concurrency"));
                    }

                    let secret_changed = existing_webhook_secret != incoming_webhook_secret;
                    let downstream_changed = existing_downstream_url != incoming_downstream_url;
                    let downstream_secret_changed =
                        existing_downstream_secret != incoming_downstream_secret;
                    let delivery_timeout_changed =
                        existing_delivery_timeout_secs != incoming_delivery_timeout_secs;
                    let max_pending_changed = existing_max_pending != incoming_max_pending;
                    let rate_changed = existing_rate_limit_per_minute
                        != incoming_rate_limit_per_minute
                        || existing_rate_limit_burst != incoming_rate_limit_burst
                        || existing_global_rate_limit_per_minute
                            != incoming_global_rate_limit_per_minute;

                    if secret_changed
                        || downstream_changed
                        || downstream_secret_changed
                        || delivery_timeout_changed
                        || max_pending_changed
                        || rate_changed
                    {
                        if delivery_timeout_changed {
                            let effective_timeout = incoming_delivery_timeout_secs
                                .unwrap_or(crate::config::DEFAULT_DELIVERY_TIMEOUT_SECS);
                            if self.startup_config.outbox.in_flight_max_age_secs
                                <= effective_timeout
                            {
                                tracing::warn!(
                                    bot_id = %id,
                                    in_flight_max_age_secs = self.startup_config.outbox.in_flight_max_age_secs,
                                    delivery_timeout_secs = effective_timeout,
                                    "outbox.in_flight_max_age_secs is at or below the reloaded \
                                     downstream delivery timeout ({effective_timeout}s); slow \
                                     deliveries may be requeued and duplicated while still in flight"
                                );
                            }
                        }

                        // Preserve startup-only per-bot fields (`bot_token`, `allowed_updates`,
                        // `delivery_concurrency`) because `auto_register` / `setWebhook` does not
                        // re-run and dispatcher concurrency is fixed at build time.
                        let merged = BotConfig {
                            id: existing_id.clone(),
                            bot_token: existing_bot_token.clone(),
                            downstream_url: incoming_downstream_url.clone(),
                            webhook_secret: incoming_webhook_secret.clone(),
                            rate_limit_per_minute: *incoming_rate_limit_per_minute,
                            allowed_updates: existing_allowed_updates.clone(),
                            rate_limit_burst: *incoming_rate_limit_burst,
                            global_rate_limit_per_minute: *incoming_global_rate_limit_per_minute,
                            delivery_timeout_secs: *incoming_delivery_timeout_secs,
                            delivery_concurrency: *existing_delivery_concurrency,
                            max_pending: *incoming_max_pending,
                            downstream_secret: incoming_downstream_secret.clone(),
                        };
                        next_bots.insert(id.clone(), Arc::new(merged));
                        updated_bots.push(id.clone());
                        if downstream_changed {
                            downstream_changed_bots.push(id.clone());
                        }
                        if rate_changed {
                            rate_limit_updates.push((
                                id.clone(),
                                *incoming_rate_limit_per_minute,
                                *incoming_rate_limit_burst,
                                *incoming_global_rate_limit_per_minute,
                            ));
                        }
                    }
                }
                None => {
                    removed_bots_ignored.push(id.clone());
                }
            }
        }

        updated_bots.sort();
        downstream_changed_bots.sort();
        added_bots_ignored.sort();
        removed_bots_ignored.sort();
        bot_restart_changes.sort();
        restart_required_changes.extend(bot_restart_changes);

        if !restart_required_changes.is_empty() {
            tracing::warn!(
                fields = ?restart_required_changes,
                "config reload detected changes to startup-only settings that require a full restart (or manual setWebhook)"
            );
        }

        let ingress_changed = current_snapshot.ingress != new_ingress;
        if !updated_bots.is_empty() || ingress_changed {
            let next_snapshot = Arc::new(RuntimeSnapshot {
                bots: next_bots,
                ingress: new_ingress,
            });
            // Apply snapshot swap, rate-limiter updates, and circuit-breaker
            // resets together while holding `runtime.write()` so no reader can
            // observe the post-swap `BotConfig` with pre-swap rate limits or
            // breaker state (neither `AdmissionPolicy` nor `CircuitBreaker`
            // ever acquires `runtime`).
            let mut runtime_guard = self.runtime.write().unwrap_or_else(|e| e.into_inner());
            *runtime_guard = next_snapshot;
            for (id, rpm, burst, global_rpm) in rate_limit_updates {
                self.policy.update_bot_limits(&id, rpm, burst, global_rpm);
            }
            for id in &downstream_changed_bots {
                if let Some(breaker) = self.breakers.get(id) {
                    breaker.reset();
                }
            }
        }

        for id in &downstream_changed_bots {
            if self.breakers.contains_key(id) {
                if let Some(attrs) = self.bot_attrs.get(id) {
                    crate::otel::metrics().breaker_state.record(0, attrs);
                }
                self.metrics.set_breaker_state(id, 0);
                tracing::info!(
                    bot_id = %id,
                    "circuit breaker reset after downstream_url reload"
                );
            }
            if let Some(reset_notify) = self.breaker_resets.get(id) {
                reset_notify.notify_one();
            }
            if let Some(notify) = self.notifies.get(id) {
                notify.notify_one();
            }
        }

        if !added_bots_ignored.is_empty() || !removed_bots_ignored.is_empty() {
            tracing::warn!(
                added = ?added_bots_ignored,
                removed = ?removed_bots_ignored,
                "adding or removing bots requires a full restart; matching existing bots were reloaded"
            );
        }

        tracing::info!(
            updated_bots = updated_bots.len(),
            bots = ?updated_bots,
            ingress_changed,
            "configuration reloaded"
        );

        Ok(ReloadReport {
            updated_bots,
            ingress_changed,
            added_bots_ignored,
            removed_bots_ignored,
            restart_required_changes,
        })
    }

    /// Read, parse, validate, and apply reloadable configuration from `path`,
    /// returning both the [`ReloadReport`] and the validated [`Config`].
    ///
    /// On I/O, parse, or validation error, the existing runtime configuration
    /// is left completely untouched.
    pub fn reload_from_path_with_config(
        &self,
        path: &Path,
    ) -> Result<(ReloadReport, Config), ConfigError> {
        let new_config = crate::config::load(path)?;
        let report = self.reload_from_config(&new_config)?;
        Ok((report, new_config))
    }

    /// Read, parse, validate, and apply reloadable configuration from `path`.
    ///
    /// On I/O, parse, or validation error, the existing runtime configuration
    /// is left completely untouched.
    pub fn reload_from_path(&self, path: &Path) -> Result<ReloadReport, ConfigError> {
        self.reload_from_path_with_config(path)
            .map(|(report, _)| report)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };

    use crate::app;

    fn base_toml(db_path: &str) -> String {
        format!(
            r#"
listen = "127.0.0.1:0"

[outbox]
path = "{db_path}"

[[bots]]
id = "alpha"
bot_token = "111111:initial-token"
downstream_url = "http://127.0.0.1:8081/v1"
webhook_secret = "secret-alpha-v1"
rate_limit_per_minute = 1

[[bots]]
id = "beta"
downstream_url = "http://127.0.0.1:8082/v1"
webhook_secret = "secret-beta-v1"
rate_limit_per_minute = 1
"#
        )
    }

    #[tokio::test]
    async fn reload_updates_mutable_bot_and_ingress_settings_and_preserves_unchanged_limiter() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("outbox.db");
        let db_str = db.to_str().unwrap();
        let cfg = crate::config::load_from_str(&base_toml(db_str)).unwrap();
        let built = app::build_router(cfg).await.unwrap();
        let state = built.state;

        // Exhaust both bots' rate limiters (quota 1 each).
        assert!(state.policy.admit("alpha", Some(42)));
        assert!(!state.policy.admit("alpha", Some(42)));
        assert!(state.policy.admit("beta", Some(42)));
        assert!(!state.policy.admit("beta", Some(42)));

        let updated_toml = format!(
            r#"
listen = "127.0.0.1:0"

[outbox]
path = "{db_str}"

[ingress]
telegram_ip_allowlist = true
allow_cidrs = ["10.0.0.0/8"]
trust_proxy_headers = true
trusted_proxy_cidrs = ["127.0.0.1/32"]

[[bots]]
id = "alpha"
bot_token = "111111:initial-token"
downstream_url = "http://127.0.0.1:9091/v2"
webhook_secret = "secret-alpha-v2"
rate_limit_per_minute = 3

[[bots]]
id = "beta"
downstream_url = "http://127.0.0.1:8082/v1"
webhook_secret = "secret-beta-v1"
rate_limit_per_minute = 1
"#
        );
        let new_cfg = crate::config::load_from_str(&updated_toml).unwrap();
        let report = state.reload_from_config(&new_cfg).unwrap();

        assert_eq!(report.updated_bots, vec!["alpha".to_owned()]);
        assert!(report.ingress_changed);
        assert!(report.added_bots_ignored.is_empty());
        assert!(report.removed_bots_ignored.is_empty());
        assert!(report.restart_required_changes.is_empty());

        let alpha = state.bot("alpha").unwrap();
        assert_eq!(alpha.webhook_secret, "secret-alpha-v2");
        assert_eq!(alpha.downstream_url, "http://127.0.0.1:9091/v2");
        assert_eq!(alpha.rate_limit_per_minute, 3);

        // `alpha` got a fresh limiter with quota 3; `beta` kept its exhausted bucket.
        assert!(state.policy.admit("alpha", Some(42)));
        assert!(state.policy.admit("alpha", Some(42)));
        assert!(state.policy.admit("alpha", Some(42)));
        assert!(!state.policy.admit("alpha", Some(42)));
        assert!(!state.policy.admit("beta", Some(42)));

        // Ingress policy updated.
        let ingress = state.ingress();
        assert!(ingress.is_enabled());
        assert!(ingress.trust_proxy_headers);
        assert!(ingress.is_trusted_proxy("127.0.0.1".parse().unwrap()));
        assert!(ingress.allowlist.allows("149.154.167.197".parse().unwrap()));
        assert!(ingress.allowlist.allows("10.1.2.3".parse().unwrap()));
        assert!(!ingress.allowlist.allows("203.0.113.1".parse().unwrap()));
    }

    #[tokio::test]
    async fn reload_records_allowed_updates_and_bot_token_as_restart_required() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("outbox.db");
        let db_str = db.to_str().unwrap();
        let cfg = crate::config::load_from_str(&base_toml(db_str)).unwrap();
        let built = app::build_router(cfg).await.unwrap();
        let state = built.state;

        let updated_toml = format!(
            r#"
listen = "127.0.0.1:0"

[outbox]
path = "{db_str}"

[[bots]]
id = "alpha"
bot_token = "111111:rotated-token"
downstream_url = "http://127.0.0.1:8081/v1"
webhook_secret = "secret-alpha-v1"
rate_limit_per_minute = 1
allowed_updates = ["message"]

[[bots]]
id = "beta"
downstream_url = "http://127.0.0.1:8082/v1"
webhook_secret = "secret-beta-v1"
rate_limit_per_minute = 1
"#
        );
        let new_cfg = crate::config::load_from_str(&updated_toml).unwrap();
        let report = state.reload_from_config(&new_cfg).unwrap();

        assert!(
            report.updated_bots.is_empty(),
            "allowed_updates and bot_token are not live-reloaded"
        );
        assert!(
            report
                .restart_required_changes
                .contains(&"bots[alpha].allowed_updates".to_owned())
        );
        assert!(
            report
                .restart_required_changes
                .contains(&"bots[alpha].bot_token".to_owned())
        );

        // Runtime bot config preserves the startup values for non-reloaded fields.
        let alpha = state.bot("alpha").unwrap();
        assert_eq!(alpha.bot_token.as_deref(), Some("111111:initial-token"));
        assert_eq!(alpha.allowed_updates, None);
    }

    #[tokio::test]
    async fn reload_from_invalid_file_retains_existing_config() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("outbox.db");
        let db_str = db.to_str().unwrap();
        let cfg = crate::config::load_from_str(&base_toml(db_str)).unwrap();
        let built = app::build_router(cfg).await.unwrap();
        let state = built.state;

        let bad_path = dir.path().join("bad.toml");
        std::fs::write(&bad_path, "this is = [not valid toml").unwrap();
        assert!(state.reload_from_path(&bad_path).is_err());

        // Validation error (invalid CIDR) also preserves old state.
        let bad_cidr_path = dir.path().join("bad_cidr.toml");
        std::fs::write(
            &bad_cidr_path,
            format!(
                "{}\n[ingress]\nallow_cidrs = [\"999.999.999.999/32\"]\n",
                base_toml(db_str)
            ),
        )
        .unwrap();
        assert!(state.reload_from_path(&bad_cidr_path).is_err());

        assert_eq!(
            state.bot("alpha").unwrap().webhook_secret,
            "secret-alpha-v1"
        );
        assert!(!state.ingress().is_enabled());
    }

    #[tokio::test]
    async fn reload_reports_added_removed_bots_and_startup_changes_without_failing() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("outbox.db");
        let db_str = db.to_str().unwrap();
        let cfg = crate::config::load_from_str(&base_toml(db_str)).unwrap();
        let built = app::build_router(cfg).await.unwrap();
        let state = built.state;

        let changed_toml = format!(
            r#"
listen = "127.0.0.1:9999"

[outbox]
path = "{db_str}"
max_pending = 500

[[bots]]
id = "alpha"
bot_token = "111111:initial-token"
downstream_url = "http://127.0.0.1:8081/v2"
webhook_secret = "secret-alpha-v2"
rate_limit_per_minute = 5

[[bots]]
id = "gamma"
downstream_url = "http://127.0.0.1:8083/v1"
webhook_secret = "secret-gamma-v1"
"#
        );
        let new_cfg = crate::config::load_from_str(&changed_toml).unwrap();
        let report = state.reload_from_config(&new_cfg).unwrap();

        assert_eq!(report.updated_bots, vec!["alpha".to_owned()]);
        assert_eq!(report.added_bots_ignored, vec!["gamma".to_owned()]);
        assert_eq!(report.removed_bots_ignored, vec!["beta".to_owned()]);
        assert!(
            report
                .restart_required_changes
                .contains(&"listen".to_owned())
        );
        assert!(
            report
                .restart_required_changes
                .contains(&"outbox.max_pending".to_owned())
        );

        // Matching bot updated, removed bot retained, added bot not inserted.
        assert_eq!(
            state.bot("alpha").unwrap().webhook_secret,
            "secret-alpha-v2"
        );
        assert_eq!(state.bot("beta").unwrap().webhook_secret, "secret-beta-v1");
        assert!(state.bot("gamma").is_none());
    }

    #[tokio::test]
    async fn concurrent_reloads_preserve_atomic_snapshot_consistency() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("outbox.db");
        let db_str = db.to_str().unwrap();

        let make_cfg = |secret: &str, cidr: &str| {
            crate::config::load_from_str(&format!(
                r#"
listen = "127.0.0.1:0"

[outbox]
path = "{db_str}"

[ingress]
allow_cidrs = ["{cidr}"]

[[bots]]
id = "alpha"
downstream_url = "http://127.0.0.1:8081/v1"
webhook_secret = "{secret}"
rate_limit_per_minute = 10
"#
            ))
            .unwrap()
        };

        let cfg_a = Arc::new(make_cfg("secret-A", "198.51.100.0/24"));
        let cfg_b = Arc::new(make_cfg("secret-B", "203.0.113.0/24"));
        let built = app::build_router((*cfg_a).clone()).await.unwrap();
        let state = built.state;

        let done = Arc::new(AtomicBool::new(false));
        let ip_a: std::net::IpAddr = "198.51.100.1".parse().unwrap();
        let ip_b: std::net::IpAddr = "203.0.113.1".parse().unwrap();

        let reader_state = state.clone();
        let reader_done = Arc::clone(&done);
        let reader = std::thread::spawn(move || {
            let mut reads = 0usize;
            while !reader_done.load(Ordering::Relaxed) || reads < 200 {
                let snap = reader_state.snapshot();
                let secret = snap.bots["alpha"].webhook_secret.as_str();
                match secret {
                    "secret-A" => {
                        assert!(snap.ingress.allowlist.allows(ip_a));
                        assert!(!snap.ingress.allowlist.allows(ip_b));
                    }
                    "secret-B" => {
                        assert!(snap.ingress.allowlist.allows(ip_b));
                        assert!(!snap.ingress.allowlist.allows(ip_a));
                    }
                    other => panic!("unexpected secret {other}"),
                }
                reads += 1;
            }
        });

        let w1_state = state.clone();
        let w1_a = Arc::clone(&cfg_a);
        let w1_b = Arc::clone(&cfg_b);
        let w1 = std::thread::spawn(move || {
            for i in 0..100 {
                let target = if i % 2 == 0 { &w1_a } else { &w1_b };
                w1_state.reload_from_config(target).unwrap();
            }
        });

        let w2_state = state.clone();
        let w2_a = Arc::clone(&cfg_a);
        let w2_b = Arc::clone(&cfg_b);
        let w2 = std::thread::spawn(move || {
            for i in 0..100 {
                let target = if i % 2 == 0 { &w2_b } else { &w2_a };
                w2_state.reload_from_config(target).unwrap();
            }
        });

        w1.join().unwrap();
        w2.join().unwrap();
        done.store(true, Ordering::Relaxed);
        reader.join().unwrap();
    }

    #[test]
    fn startup_config_diff_detects_sub_struct_field_changes() {
        let dir = tempfile::tempdir().unwrap();
        let cert1 = dir.path().join("cert1.pem");
        let key1 = dir.path().join("key1.pem");
        let cert2 = dir.path().join("cert2.pem");
        let key2 = dir.path().join("key2.pem");
        for p in [&cert1, &key1, &cert2, &key2] {
            std::fs::write(p, "dummy").unwrap();
        }
        let db = dir.path().join("outbox.db");

        let cfg1 = crate::config::load_from_str(&format!(
            r#"
listen = "127.0.0.1:8080"
public_url = "https://gw1.example.com"
auto_register = false

[outbox]
path = "{}"

[circuit_breaker]
failure_threshold = 5
cooldown_secs = 60
max_cooldown_secs = 600

[admin]
token = "12345678901234567890123456789012"
listen = "127.0.0.1:9090"
tls = false
metrics = false

[otel]
endpoint = "http://localhost:4318"
service_name = "gw-one"

[tls]
cert_path = "{}"
key_path = "{}"

[[bots]]
id = "alpha"
downstream_url = "http://127.0.0.1:8081/v1"
webhook_secret = "secret-alpha-v1"
"#,
            db.display(),
            cert1.display(),
            key1.display()
        ))
        .unwrap();

        let cfg2 = crate::config::load_from_str(&format!(
            r#"
listen = "127.0.0.1:8080"
public_url = "https://gw2.example.com"
auto_register = true

[outbox]
path = "{}"

[circuit_breaker]
failure_threshold = 7
cooldown_secs = 30
max_cooldown_secs = 900

[admin]
token = "abcdefghijklmnopqrstuvwxyz123456"
listen = "127.0.0.1:9091"
tls = true
metrics = true

[otel]
endpoint = "http://localhost:4319"
service_name = "gw-two"

[tls]
cert_path = "{}"
key_path = "{}"

[[bots]]
id = "alpha"
downstream_url = "http://127.0.0.1:8081/v1"
webhook_secret = "secret-alpha-v1"
"#,
            db.display(),
            cert2.display(),
            key2.display()
        ))
        .unwrap();

        let startup = super::StartupConfig::from_config(&cfg1);
        assert!(startup.diff_restart_required(&cfg1).is_empty());

        let diff = startup.diff_restart_required(&cfg2);
        for expected in [
            "public_url",
            "auto_register",
            "circuit_breaker.failure_threshold",
            "circuit_breaker.cooldown_secs",
            "circuit_breaker.max_cooldown_secs",
            "admin.token",
            "admin.listen",
            "admin.tls",
            "admin.metrics",
            "otel.endpoint",
            "otel.service_name",
        ] {
            assert!(
                diff.contains(&expected.to_owned()),
                "expected `{expected}` in restart_required_changes, got {diff:?}"
            );
        }
        // Changing `[tls]` cert_path/key_path when TLS is already enabled is live-reloaded.
        assert!(
            !diff.iter().any(|k| k.starts_with("tls")),
            "tls path changes should be live-reloaded, not restart-required: {diff:?}"
        );

        // Toggling `[tls]` off still requires a restart.
        let mut cfg_no_tls = cfg1.clone();
        cfg_no_tls.tls = None;
        assert!(
            startup
                .diff_restart_required(&cfg_no_tls)
                .contains(&"tls".to_owned())
        );

        // Changing custom `[admin.tls]` paths when both configs use custom `[admin.tls]`
        // is live-reloaded; switching custom `[admin.tls]` to `false` requires a restart.
        let mut cfg_custom_admin1 = cfg1.clone();
        cfg_custom_admin1.admin.as_mut().unwrap().tls = Some(
            crate::config::AdminTlsConfig::Custom(crate::config::TlsConfig {
                cert_path: cert1.display().to_string(),
                key_path: key1.display().to_string(),
            }),
        );
        let mut cfg_custom_admin2 = cfg_custom_admin1.clone();
        cfg_custom_admin2.admin.as_mut().unwrap().tls = Some(
            crate::config::AdminTlsConfig::Custom(crate::config::TlsConfig {
                cert_path: cert2.display().to_string(),
                key_path: key2.display().to_string(),
            }),
        );
        let startup_custom = super::StartupConfig::from_config(&cfg_custom_admin1);
        assert!(
            startup_custom
                .diff_restart_required(&cfg_custom_admin2)
                .is_empty(),
            "custom [admin.tls] path changes should be live-reloaded"
        );
        assert!(
            startup_custom
                .diff_restart_required(&cfg1)
                .contains(&"admin.tls".to_owned()),
            "switching custom [admin.tls] to admin.tls = false must require a restart"
        );
    }

    #[tokio::test]
    async fn reload_updates_per_bot_tuning_and_marks_delivery_concurrency_restart_required() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("outbox.db");
        let db_str = db.to_str().unwrap();

        let initial_toml = format!(
            r#"
listen = "127.0.0.1:0"

[outbox]
path = "{db_str}"

[[bots]]
id = "alpha"
downstream_url = "http://127.0.0.1:8081/v1"
webhook_secret = "secret-alpha-v1"
rate_limit_per_minute = 60
rate_limit_burst = 10
delivery_concurrency = 2
"#
        );
        let cfg = crate::config::load_from_str(&initial_toml).unwrap();
        let built = app::build_router(cfg).await.unwrap();
        let state = built.state;

        let new_downstream_secret = "rotated-hmac-secret-0123456789abcdef";
        let updated_toml = format!(
            r#"
listen = "127.0.0.1:0"

[outbox]
path = "{db_str}"

[[bots]]
id = "alpha"
downstream_url = "http://127.0.0.1:8081/v1"
webhook_secret = "secret-alpha-v1"
rate_limit_per_minute = 60
rate_limit_burst = 2
global_rate_limit_per_minute = 3
delivery_timeout_secs = 12
delivery_concurrency = 8
max_pending = 42
downstream_secret = "{new_downstream_secret}"
"#
        );
        let new_cfg = crate::config::load_from_str(&updated_toml).unwrap();
        let report = state.reload_from_config(&new_cfg).unwrap();

        assert_eq!(report.updated_bots, vec!["alpha".to_owned()]);
        assert_eq!(
            report.restart_required_changes,
            vec!["bots[alpha].delivery_concurrency".to_owned()]
        );

        let alpha = state.bot("alpha").unwrap();
        assert_eq!(alpha.rate_limit_burst, Some(2));
        assert_eq!(alpha.global_rate_limit_per_minute, Some(3));
        assert_eq!(alpha.delivery_timeout_secs, Some(12));
        assert_eq!(alpha.max_pending, Some(42));
        assert_eq!(
            alpha.downstream_secret.as_deref(),
            Some(new_downstream_secret)
        );
        // Startup-only `delivery_concurrency` is preserved.
        assert_eq!(alpha.delivery_concurrency, Some(2));

        // New burst (2) and global (3) rate limits are active immediately.
        assert!(state.policy.admit("alpha", Some(1)));
        assert!(state.policy.admit("alpha", Some(1)));
        assert!(
            !state.policy.admit("alpha", Some(1)),
            "burst=2 caps chat 1 at 2"
        );
        assert!(
            state.policy.admit("alpha", Some(2)),
            "chat 2 uses 3rd global token"
        );
        assert!(
            !state.policy.admit("alpha", Some(3)),
            "global=3 blocks chat 3"
        );
    }
}
