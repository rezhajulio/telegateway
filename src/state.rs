// telegateway — Copyright (C) 2026 Rezha Julio
// SPDX-License-Identifier: AGPL-3.0-or-later
//! Shared handler state. Lives apart from `app` and `routes` so both can
//! depend on it without depending on each other.
use std::{borrow::Cow, collections::HashMap, sync::Arc};

use opentelemetry::KeyValue;
use tokio::sync::Notify;

use crate::{config::BotConfig, outbox::Store, policy::AdmissionPolicy};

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
    /// Precomputed OpenTelemetry attributes keyed by bot id.
    pub bot_attrs: Arc<HashMap<String, [KeyValue; 1]>>,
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

    /// Look up precomputed OpenTelemetry attributes for a bot id.
    pub fn bot_attrs(&self, id: &str) -> Option<&[KeyValue; 1]> {
        self.bot_attrs.get(id)
    }

    /// Return the precomputed OpenTelemetry attributes for `id`, falling back
    /// to constructing them if `bot_attrs` was populated externally without `id`.
    pub(crate) fn metrics_attrs<'a>(&'a self, id: &str) -> Cow<'a, [KeyValue]> {
        match self.bot_attrs.get(id) {
            Some(attrs) => Cow::Borrowed(attrs.as_slice()),
            None => Cow::Owned(crate::otel::bot_attrs(id).to_vec()),
        }
    }
}
