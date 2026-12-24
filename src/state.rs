// telegateway — Copyright (C) 2026 Rezha Julio
// SPDX-License-Identifier: AGPL-3.0-or-later
//! Shared handler state. Lives apart from `app` and `routes` so both can
//! depend on it without depending on each other.
use std::{collections::HashMap, sync::Arc};

use opentelemetry::KeyValue;
use tokio::sync::Notify;

use crate::{
    config::BotConfig,
    metrics::{MetricsRegistry, RejectionReason},
    otel::BotRejectionAttrs,
    outbox::{BreakerHandle, Store},
    policy::AdmissionPolicy,
};

/// Shared state injected into every handler.
#[derive(Clone)]
pub struct AppState {
    /// Bot configs indexed by id for O(1) routing and forwarding.
    pub bots: Arc<HashMap<String, BotConfig>>,
    /// Per-chat rate limiters.
    pub policy: AdmissionPolicy,
    /// Outbound HTTP client for downstream delivery.
    pub http: reqwest::Client,
    /// The durable outbox.
    pub store: Store,
    /// Wake signals for each bot's dispatcher, keyed by bot id.
    pub notifies: Arc<HashMap<String, Arc<Notify>>>,
    /// Read-only handles to each bot's live circuit breaker, keyed by bot id.
    pub breakers: Arc<HashMap<String, BreakerHandle>>,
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
}

impl AppState {
    /// Look up a bot's config by id.
    pub fn bot(&self, id: &str) -> Option<&BotConfig> {
        self.bots.get(id)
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
}
