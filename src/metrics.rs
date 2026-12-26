// telegateway — Copyright (C) 2026 Rezha Julio
// SPDX-License-Identifier: AGPL-3.0-or-later
//! Lightweight, zero-dependency in-process metrics registry and Prometheus
//! text exposition renderer.
//!
//! Tracks per-bot counters and circuit-breaker state with lock-free atomics so
//! the optional `GET /metrics` admin endpoint works even when `[otel]` is not
//! configured. Label cardinality is strictly bounded to configured bot IDs and
//! a fixed set of rejection reasons; untrusted `bot_id` values on HTTP 404
//! requests are never attached as labels.
use std::{
    collections::HashMap,
    fmt::Write as _,
    sync::atomic::{AtomicU8, AtomicU64, Ordering},
};

use crate::outbox::OutboxGaugeCounts;

/// Reason an inbound webhook request was rejected during ingress validation
/// (unknown bot, bad secret, invalid UTF-8, or malformed update envelope).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RejectionReason {
    /// Request targeted an unconfigured bot id (HTTP 404).
    UnknownBot,
    /// Missing or invalid `X-Telegram-Bot-Api-Secret-Token` header (HTTP 401).
    BadSecret,
    /// Request body was not valid UTF-8 (HTTP 400).
    InvalidUtf8,
    /// Request body was not a valid Telegram update envelope (HTTP 400).
    BadEnvelope,
}

impl RejectionReason {
    /// Stable low-cardinality label value for OpenTelemetry and Prometheus.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnknownBot => "unknown_bot",
            Self::BadSecret => "bad_secret",
            Self::InvalidUtf8 => "invalid_utf8",
            Self::BadEnvelope => "bad_envelope",
        }
    }
}

/// Prometheus text exposition content type (version 0.0.4).
pub const PROMETHEUS_CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

#[derive(Debug, Default)]
struct BotCounters {
    accepted: AtomicU64,
    delivered: AtomicU64,
    failed: AtomicU64,
    dead_lettered: AtomicU64,
    replayed: AtomicU64,
    rate_limited: AtomicU64,
    duplicate: AtomicU64,
    shed: AtomicU64,
    rejected_bad_secret: AtomicU64,
    rejected_invalid_utf8: AtomicU64,
    rejected_bad_envelope: AtomicU64,
    breaker_state: AtomicU8,
}

/// In-process atomic metrics registry shared across webhook, admin, and
/// dispatcher tasks.
#[derive(Debug)]
pub struct MetricsRegistry {
    /// Sorted, deduplicated list of configured bot IDs for deterministic rendering.
    bot_ids: Vec<String>,
    /// Per-bot atomic counters and gauges, keyed by configured `bot_id`.
    bots: HashMap<String, BotCounters>,
    /// Inbound 404 rejections for unconfigured bot IDs (never labeled by `bot_id`).
    rejected_unknown_bot: AtomicU64,
}

impl MetricsRegistry {
    /// Create a registry pre-populated with entries for every configured bot.
    pub fn new(bot_ids: impl IntoIterator<Item = String>) -> Self {
        let mut ids: Vec<String> = bot_ids.into_iter().collect();
        ids.sort();
        ids.dedup();
        let bots = ids
            .iter()
            .map(|id| (id.clone(), BotCounters::default()))
            .collect();
        Self {
            bot_ids: ids,
            bots,
            rejected_unknown_bot: AtomicU64::new(0),
        }
    }

    /// Increment `telegateway_updates_accepted_total` for a configured bot.
    pub fn inc_accepted(&self, bot_id: &str) {
        if let Some(c) = self.bots.get(bot_id) {
            c.accepted.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Increment `telegateway_updates_delivered_total` for a configured bot.
    pub fn inc_delivered(&self, bot_id: &str) {
        if let Some(c) = self.bots.get(bot_id) {
            c.delivered.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Increment `telegateway_updates_failed_total` for a configured bot.
    pub fn inc_failed(&self, bot_id: &str) {
        if let Some(c) = self.bots.get(bot_id) {
            c.failed.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Increment `telegateway_updates_dead_lettered_total` for a configured bot.
    pub fn inc_dead_lettered(&self, bot_id: &str) {
        self.inc_dead_lettered_by(bot_id, 1);
    }

    /// Increment `telegateway_updates_dead_lettered_total` for a configured bot
    /// by `count`. Unknown or removed bot IDs are ignored so label cardinality
    /// remains strictly bounded to configured bots.
    pub fn inc_dead_lettered_by(&self, bot_id: &str, count: u64) {
        if count == 0 {
            return;
        }
        if let Some(c) = self.bots.get(bot_id) {
            c.dead_lettered.fetch_add(count, Ordering::Relaxed);
        }
    }

    /// Increment `telegateway_updates_replayed_total` for a configured bot.
    pub fn inc_replayed(&self, bot_id: &str) {
        if let Some(c) = self.bots.get(bot_id) {
            c.replayed.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Increment `telegateway_updates_rate_limited_total` for a configured bot.
    pub fn inc_rate_limited(&self, bot_id: &str) {
        if let Some(c) = self.bots.get(bot_id) {
            c.rate_limited.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Increment `telegateway_updates_duplicate_total` for a configured bot.
    pub fn inc_duplicate(&self, bot_id: &str) {
        if let Some(c) = self.bots.get(bot_id) {
            c.duplicate.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Increment `telegateway_updates_shed_total` for a configured bot.
    pub fn inc_shed(&self, bot_id: &str) {
        if let Some(c) = self.bots.get(bot_id) {
            c.shed.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Increment `telegateway_updates_rejected_total{reason="unknown_bot"}`
    /// without attaching the untrusted path parameter.
    pub fn inc_rejected_unknown_bot(&self) {
        self.rejected_unknown_bot.fetch_add(1, Ordering::Relaxed);
    }

    /// Increment `telegateway_updates_rejected_total` for a configured bot and
    /// rejection reason. Calling with [`RejectionReason::UnknownBot`] routes to
    /// the unlabeled `unknown_bot` counter so untrusted IDs are never stored.
    pub fn inc_rejected(&self, bot_id: &str, reason: RejectionReason) {
        match reason {
            RejectionReason::UnknownBot => self.inc_rejected_unknown_bot(),
            RejectionReason::BadSecret => {
                if let Some(c) = self.bots.get(bot_id) {
                    c.rejected_bad_secret.fetch_add(1, Ordering::Relaxed);
                }
            }
            RejectionReason::InvalidUtf8 => {
                if let Some(c) = self.bots.get(bot_id) {
                    c.rejected_invalid_utf8.fetch_add(1, Ordering::Relaxed);
                }
            }
            RejectionReason::BadEnvelope => {
                if let Some(c) = self.bots.get(bot_id) {
                    c.rejected_bad_envelope.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    }

    /// Atomically update `telegateway_breaker_state` for a configured bot (`0`
    /// closed, `1` open, `2` half-open) and return the previous value if the
    /// bot is registered.
    pub fn set_breaker_state(&self, bot_id: &str, state: u8) -> Option<u8> {
        let c = self.bots.get(bot_id)?;
        Some(c.breaker_state.swap(state, Ordering::Relaxed))
    }

    /// Render all registered counters, last recorded circuit breaker state per
    /// bot, and optional SQLite outbox gauges in Prometheus text exposition
    /// format (version 0.0.4).
    ///
    /// Passing `None` for `gauges` omits the two SQLite-backed gauge families
    /// (`telegateway_outbox_pending` and `telegateway_outbox_dead`) rather than
    /// reporting synthetic zeros when the outbox database is unavailable.
    pub fn render_prometheus(&self, gauges: Option<&OutboxGaugeCounts>) -> String {
        let mut out = String::with_capacity(2048);

        self.write_bot_counter(
            &mut out,
            "telegateway_updates_accepted_total",
            "Updates accepted into the outbox.",
            |c| c.accepted.load(Ordering::Relaxed),
        );
        self.write_bot_counter(
            &mut out,
            "telegateway_updates_delivered_total",
            "Updates delivered downstream.",
            |c| c.delivered.load(Ordering::Relaxed),
        );
        self.write_bot_counter(
            &mut out,
            "telegateway_updates_failed_total",
            "Delivery attempts that failed.",
            |c| c.failed.load(Ordering::Relaxed),
        );
        self.write_bot_counter(
            &mut out,
            "telegateway_updates_dead_lettered_total",
            "Updates that exhausted retries or failed permanently.",
            |c| c.dead_lettered.load(Ordering::Relaxed),
        );
        self.write_bot_counter(
            &mut out,
            "telegateway_updates_replayed_total",
            "Admin replay deliveries.",
            |c| c.replayed.load(Ordering::Relaxed),
        );
        self.write_bot_counter(
            &mut out,
            "telegateway_updates_rate_limited_total",
            "Updates rejected by per-chat rate limiting.",
            |c| c.rate_limited.load(Ordering::Relaxed),
        );
        self.write_bot_counter(
            &mut out,
            "telegateway_updates_duplicate_total",
            "Duplicate updates ignored on ingress.",
            |c| c.duplicate.load(Ordering::Relaxed),
        );
        self.write_bot_counter(
            &mut out,
            "telegateway_updates_shed_total",
            "Updates shed with HTTP 503 due to queue cap or outbox error.",
            |c| c.shed.load(Ordering::Relaxed),
        );

        let _ = writeln!(
            out,
            "# HELP telegateway_updates_rejected_total Inbound webhook requests rejected by ingress validation (unknown bot, bad secret, invalid UTF-8, or malformed update)."
        );
        let _ = writeln!(out, "# TYPE telegateway_updates_rejected_total counter");
        for bot_id in &self.bot_ids {
            let c = &self.bots[bot_id];
            let escaped = escape_label_value(bot_id);
            let _ = writeln!(
                out,
                "telegateway_updates_rejected_total{{bot_id=\"{escaped}\",reason=\"bad_secret\"}} {}",
                c.rejected_bad_secret.load(Ordering::Relaxed)
            );
            let _ = writeln!(
                out,
                "telegateway_updates_rejected_total{{bot_id=\"{escaped}\",reason=\"invalid_utf8\"}} {}",
                c.rejected_invalid_utf8.load(Ordering::Relaxed)
            );
            let _ = writeln!(
                out,
                "telegateway_updates_rejected_total{{bot_id=\"{escaped}\",reason=\"bad_envelope\"}} {}",
                c.rejected_bad_envelope.load(Ordering::Relaxed)
            );
        }
        let _ = writeln!(
            out,
            "telegateway_updates_rejected_total{{reason=\"unknown_bot\"}} {}",
            self.rejected_unknown_bot.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP telegateway_breaker_state Circuit breaker state per bot: 0 closed, 1 open, 2 half-open."
        );
        let _ = writeln!(out, "# TYPE telegateway_breaker_state gauge");
        for bot_id in &self.bot_ids {
            let c = &self.bots[bot_id];
            let escaped = escape_label_value(bot_id);
            let _ = writeln!(
                out,
                "telegateway_breaker_state{{bot_id=\"{escaped}\"}} {}",
                c.breaker_state.load(Ordering::Relaxed)
            );
        }

        if let Some(gauges) = gauges {
            let _ = writeln!(
                out,
                "# HELP telegateway_outbox_pending Pending outbox rows per bot."
            );
            let _ = writeln!(out, "# TYPE telegateway_outbox_pending gauge");
            for bot_id in &self.bot_ids {
                let escaped = escape_label_value(bot_id);
                let pending = gauges.pending.get(bot_id).copied().unwrap_or(0);
                let _ = writeln!(
                    out,
                    "telegateway_outbox_pending{{bot_id=\"{escaped}\"}} {pending}"
                );
            }

            let _ = writeln!(
                out,
                "# HELP telegateway_outbox_dead Dead-lettered outbox rows per bot."
            );
            let _ = writeln!(out, "# TYPE telegateway_outbox_dead gauge");
            for bot_id in &self.bot_ids {
                let escaped = escape_label_value(bot_id);
                let dead = gauges.dead.get(bot_id).copied().unwrap_or(0);
                let _ = writeln!(
                    out,
                    "telegateway_outbox_dead{{bot_id=\"{escaped}\"}} {dead}"
                );
            }
        }

        out
    }

    fn write_bot_counter(
        &self,
        out: &mut String,
        name: &str,
        help: &str,
        read: impl Fn(&BotCounters) -> u64,
    ) {
        let _ = writeln!(out, "# HELP {name} {help}");
        let _ = writeln!(out, "# TYPE {name} counter");
        for bot_id in &self.bot_ids {
            let c = &self.bots[bot_id];
            let escaped = escape_label_value(bot_id);
            let val = read(c);
            let _ = writeln!(out, "{name}{{bot_id=\"{escaped}\"}} {val}");
        }
    }
}

/// Escape a Prometheus label value per the text exposition specification:
/// backslash (`\`), double quote (`"`), and newline (`\n`).
pub fn escape_label_value(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' => escaped.push_str("\\\\"),
            '"' => escaped.push_str("\\\""),
            '\n' => escaped.push_str("\\n"),
            other => escaped.push(other),
        }
    }
    escaped
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_prometheus_label_values() {
        assert_eq!(escape_label_value("simple-bot_1"), "simple-bot_1");
        assert_eq!(escape_label_value("a\\b\"c\nd"), "a\\\\b\\\"c\\nd");
    }

    #[test]
    fn renders_deterministic_sorted_prometheus_text_with_headers() {
        let reg = MetricsRegistry::new(["zeta".to_owned(), "alpha".to_owned(), "alpha".to_owned()]);
        reg.inc_accepted("zeta");
        reg.inc_accepted("zeta");
        reg.inc_delivered("alpha");
        reg.inc_failed("alpha");
        reg.inc_dead_lettered("zeta");
        reg.inc_replayed("alpha");
        reg.inc_rate_limited("alpha");
        reg.inc_duplicate("zeta");
        reg.inc_shed("alpha");
        reg.inc_rejected("alpha", RejectionReason::BadSecret);
        reg.inc_rejected("alpha", RejectionReason::InvalidUtf8);
        reg.inc_rejected("zeta", RejectionReason::BadEnvelope);
        reg.inc_rejected_unknown_bot();
        reg.inc_rejected("untrusted-evil-bot", RejectionReason::UnknownBot);
        reg.set_breaker_state("zeta", 1);

        let mut gauges = OutboxGaugeCounts::default();
        gauges.pending.insert("zeta".to_owned(), 4);
        gauges.dead.insert("alpha".to_owned(), 2);

        let rendered = reg.render_prometheus(Some(&gauges));

        // HELP and TYPE headers present for every family.
        for (name, kind) in [
            ("telegateway_updates_accepted_total", "counter"),
            ("telegateway_updates_delivered_total", "counter"),
            ("telegateway_updates_failed_total", "counter"),
            ("telegateway_updates_dead_lettered_total", "counter"),
            ("telegateway_updates_replayed_total", "counter"),
            ("telegateway_updates_rate_limited_total", "counter"),
            ("telegateway_updates_duplicate_total", "counter"),
            ("telegateway_updates_shed_total", "counter"),
            ("telegateway_updates_rejected_total", "counter"),
            ("telegateway_breaker_state", "gauge"),
            ("telegateway_outbox_pending", "gauge"),
            ("telegateway_outbox_dead", "gauge"),
        ] {
            assert!(
                rendered.contains(&format!("# HELP {name} ")),
                "missing HELP for {name}"
            );
            assert!(
                rendered.contains(&format!("# TYPE {name} {kind}\n")),
                "missing TYPE for {name}"
            );
        }

        // Deterministic sorting: alpha comes before zeta, deduplicated.
        let alpha_pos = rendered
            .find("telegateway_updates_accepted_total{bot_id=\"alpha\"} 0\n")
            .expect("alpha accepted line");
        let zeta_pos = rendered
            .find("telegateway_updates_accepted_total{bot_id=\"zeta\"} 2\n")
            .expect("zeta accepted line");
        assert!(alpha_pos < zeta_pos, "bots must be sorted alphabetically");
        assert_eq!(
            rendered
                .matches("telegateway_updates_accepted_total{bot_id=\"alpha\"}")
                .count(),
            1,
            "duplicate bot_ids must be deduplicated"
        );

        // Values & zero-cardinality-leak check for unknown_bot.
        assert!(rendered.contains("telegateway_updates_delivered_total{bot_id=\"alpha\"} 1\n"));
        assert!(rendered.contains("telegateway_updates_failed_total{bot_id=\"alpha\"} 1\n"));
        assert!(rendered.contains("telegateway_updates_dead_lettered_total{bot_id=\"zeta\"} 1\n"));
        assert!(rendered.contains("telegateway_updates_replayed_total{bot_id=\"alpha\"} 1\n"));
        assert!(rendered.contains("telegateway_updates_rate_limited_total{bot_id=\"alpha\"} 1\n"));
        assert!(rendered.contains("telegateway_updates_duplicate_total{bot_id=\"zeta\"} 1\n"));
        assert!(rendered.contains("telegateway_updates_shed_total{bot_id=\"alpha\"} 1\n"));
        assert!(rendered.contains(
            "telegateway_updates_rejected_total{bot_id=\"alpha\",reason=\"bad_secret\"} 1\n"
        ));
        assert!(rendered.contains(
            "telegateway_updates_rejected_total{bot_id=\"alpha\",reason=\"invalid_utf8\"} 1\n"
        ));
        assert!(rendered.contains(
            "telegateway_updates_rejected_total{bot_id=\"zeta\",reason=\"bad_envelope\"} 1\n"
        ));
        assert!(
            rendered.contains("telegateway_updates_rejected_total{reason=\"unknown_bot\"} 2\n")
        );
        assert!(
            !rendered.contains("untrusted-evil-bot"),
            "unknown_bot must never leak untrusted bot_id into Prometheus output"
        );
        assert!(rendered.contains("telegateway_breaker_state{bot_id=\"alpha\"} 0\n"));
        assert!(rendered.contains("telegateway_breaker_state{bot_id=\"zeta\"} 1\n"));
        assert!(rendered.contains("telegateway_outbox_pending{bot_id=\"alpha\"} 0\n"));
        assert!(rendered.contains("telegateway_outbox_pending{bot_id=\"zeta\"} 4\n"));
        assert!(rendered.contains("telegateway_outbox_dead{bot_id=\"alpha\"} 2\n"));
        assert!(rendered.contains("telegateway_outbox_dead{bot_id=\"zeta\"} 0\n"));
    }

    #[test]
    fn renders_escaped_label_values_for_unusual_bot_ids() {
        let reg = MetricsRegistry::new(["bot\"a\\b\nc".to_owned()]);
        reg.inc_accepted("bot\"a\\b\nc");
        let rendered = reg.render_prometheus(Some(&OutboxGaugeCounts::default()));
        assert!(
            rendered
                .contains("telegateway_updates_accepted_total{bot_id=\"bot\\\"a\\\\b\\nc\"} 1\n"),
            "rendered output:\n{rendered}"
        );
    }

    #[test]
    fn set_breaker_state_swaps_atomically_and_renders_half_open() {
        let reg = MetricsRegistry::new(["demo".to_owned()]);
        assert_eq!(reg.set_breaker_state("unknown", 1), None);
        assert_eq!(reg.set_breaker_state("demo", 1), Some(0));
        assert_eq!(reg.set_breaker_state("demo", 2), Some(1));

        let rendered = reg.render_prometheus(Some(&OutboxGaugeCounts::default()));
        assert!(
            rendered.contains("telegateway_breaker_state{bot_id=\"demo\"} 2\n"),
            "expected half-open breaker state (2):\n{rendered}"
        );

        assert_eq!(reg.set_breaker_state("demo", 0), Some(2));
    }

    #[test]
    fn render_prometheus_with_none_gauges_omits_outbox_families() {
        let reg = MetricsRegistry::new(["demo".to_owned()]);
        reg.inc_accepted("demo");
        reg.inc_rejected("demo", RejectionReason::BadSecret);
        reg.set_breaker_state("demo", 2);

        let rendered = reg.render_prometheus(None);
        assert!(rendered.contains("telegateway_updates_accepted_total{bot_id=\"demo\"} 1\n"));
        assert!(rendered.contains(
            "telegateway_updates_rejected_total{bot_id=\"demo\",reason=\"bad_secret\"} 1\n"
        ));
        assert!(rendered.contains("telegateway_breaker_state{bot_id=\"demo\"} 2\n"));
        assert!(
            !rendered.contains("telegateway_outbox_pending"),
            "outbox_pending family must be omitted when gauges are None:\n{rendered}"
        );
        assert!(
            !rendered.contains("telegateway_outbox_dead"),
            "outbox_dead family must be omitted when gauges are None:\n{rendered}"
        );
    }

    #[test]
    fn inc_dead_lettered_by_batches_counts_and_ignores_unknown_bots() {
        let reg = MetricsRegistry::new(["demo".to_owned()]);
        reg.inc_dead_lettered_by("demo", 3);
        reg.inc_dead_lettered_by("demo", 0);
        reg.inc_dead_lettered_by("removed-bot", 5);

        let rendered = reg.render_prometheus(None);
        assert!(rendered.contains("telegateway_updates_dead_lettered_total{bot_id=\"demo\"} 3\n"));
        assert!(
            !rendered.contains("removed-bot"),
            "unknown/removed bot must not be added to Prometheus output:\n{rendered}"
        );
    }
}
