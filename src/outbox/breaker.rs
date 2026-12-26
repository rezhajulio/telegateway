// telegateway — Copyright (C) 2026 Rezha Julio
// SPDX-License-Identifier: AGPL-3.0-or-later
//! Circuit breaker per downstream bot. When a bot fails repeatedly, the
//! breaker opens and the dispatcher stops attempting delivery entirely
//! (fast-fail) instead of burning retry attempts against a dead endpoint.
//! After a cooldown, one probe delivery goes out: success closes the
//! breaker, failure reopens it with a doubled cooldown.
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// What the dispatcher may do right now.
#[derive(Debug, PartialEq, Eq)]
pub enum Decision {
    /// Deliver normally.
    Allow,
    /// The breaker is open; try again after this delay.
    Deny {
        /// How long to wait before the next attempt.
        retry_after: Duration,
    },
    /// The cooldown elapsed; one trial delivery is allowed.
    Probe,
}

/// Current state of a circuit breaker, suitable for operational status
/// reporting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BreakerState {
    /// Breaker is closed; deliveries proceed normally.
    Closed,
    /// Breaker is open; deliveries are paused until the cooldown elapses.
    Open,
    /// Cooldown has elapsed; one probe delivery is allowed to test recovery.
    HalfOpen,
}

/// Shared handle to a bot's live [`CircuitBreaker`].
#[derive(Clone)]
pub struct BreakerHandle {
    inner: Arc<Mutex<CircuitBreaker>>,
}

impl std::fmt::Debug for BreakerHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BreakerHandle")
            .field("state", &self.state())
            .finish()
    }
}

impl BreakerHandle {
    /// Wrap a shared circuit-breaker mutex into a handle.
    pub fn new(inner: Arc<Mutex<CircuitBreaker>>) -> Self {
        Self { inner }
    }

    /// Inspect the live circuit-breaker state as of right now.
    pub fn state(&self) -> BreakerState {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.state(Instant::now())
    }

    /// Force the underlying circuit breaker back to `Closed` with zero
    /// consecutive failures (used on `SIGHUP` when `downstream_url` changes).
    pub fn reset(&self) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.reset();
    }

    /// Return the underlying circuit breaker's current reset generation.
    pub fn generation(&self) -> u64 {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.generation()
    }
}

enum State {
    Closed {
        consecutive_failures: u32,
    },
    Open {
        opened_at: Instant,
        cooldown: Duration,
    },
}

/// Per-bot circuit breaker: trips after consecutive delivery failures,
/// fast-fails while open, and lets one probe through per cooldown.
pub struct CircuitBreaker {
    bot_id: String,
    failure_threshold: u32,
    cooldown: Duration,
    max_cooldown: Duration,
    state: State,
    generation: u64,
}

impl CircuitBreaker {
    /// Create a closed breaker. A threshold below 1 is treated as 1, and
    /// a max cooldown below the base cooldown is raised to it.
    pub fn new(
        bot_id: String,
        failure_threshold: u32,
        cooldown: Duration,
        max_cooldown: Duration,
    ) -> Self {
        Self {
            bot_id,
            failure_threshold: failure_threshold.max(1),
            cooldown,
            max_cooldown: max_cooldown.max(cooldown),
            state: State::Closed {
                consecutive_failures: 0,
            },
            generation: 0,
        }
    }

    /// Monotonic counter incremented each time [`Self::reset`] is called.
    ///
    /// Dispatchers capture the generation before starting a delivery and pass
    /// it to [`Self::on_success_if_generation`] or
    /// [`Self::on_failure_if_generation`] so stale in-flight outcomes from
    /// before a `downstream_url` hot-reload cannot affect the freshly reset
    /// breaker.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Decide whether a delivery may proceed at `now`.
    pub fn decide(&self, now: Instant) -> Decision {
        match &self.state {
            State::Closed { .. } => Decision::Allow,
            State::Open {
                opened_at,
                cooldown,
            } => {
                if now >= *opened_at + *cooldown {
                    Decision::Probe
                } else {
                    Decision::Deny {
                        retry_after: (*opened_at + *cooldown).saturating_duration_since(now),
                    }
                }
            }
        }
    }

    /// Current breaker state at `now`.
    pub fn state(&self, now: Instant) -> BreakerState {
        match self.decide(now) {
            Decision::Allow => BreakerState::Closed,
            Decision::Deny { .. } => BreakerState::Open,
            Decision::Probe => BreakerState::HalfOpen,
        }
    }

    /// Numeric state for the `telegateway.breaker.state` gauge:
    /// 0 closed, 1 open, 2 half-open (cooldown elapsed, probe due).
    pub fn gauge_value(&self, now: Instant) -> i64 {
        match self.state(now) {
            BreakerState::Closed => 0,
            BreakerState::Open => 1,
            BreakerState::HalfOpen => 2,
        }
    }

    /// A delivery succeeded: close the breaker and reset the counter.
    pub fn on_success(&mut self) {
        if matches!(self.state, State::Open { .. }) {
            tracing::info!(bot_id = %self.bot_id, "circuit breaker closed");
        }
        self.state = State::Closed {
            consecutive_failures: 0,
        };
    }

    /// Record a delivery success only when [`Self::generation`] matches
    /// `expected_generation`. Returns `true` when applied, or `false` when
    /// ignored as stale.
    pub fn on_success_if_generation(&mut self, expected_generation: u64) -> bool {
        if self.generation != expected_generation {
            return false;
        }
        self.on_success();
        true
    }

    /// Force the breaker back to `Closed` with zero consecutive failures and
    /// advance [`Self::generation`].
    ///
    /// Used when a bot's `downstream_url` changes during live configuration
    /// reload so failover to a new healthy downstream takes effect immediately
    /// without waiting out an open cooldown or being re-tripped by an
    /// already-in-flight failure against the old URL.
    pub fn reset(&mut self) {
        self.state = State::Closed {
            consecutive_failures: 0,
        };
        self.generation = self.generation.wrapping_add(1);
    }

    /// Record a delivery failure only when [`Self::generation`] matches
    /// `expected_generation`. Returns `true` when applied, or `false` when
    /// ignored as stale.
    pub fn on_failure_if_generation(&mut self, expected_generation: u64, now: Instant) -> bool {
        if self.generation != expected_generation {
            return false;
        }
        self.on_failure(now);
        true
    }

    /// A delivery failed. Trips the breaker at the threshold; a failed
    /// probe (once the cooldown has elapsed) reopens it with a doubled
    /// cooldown. Failures from already-in-flight deliveries arriving while
    /// the breaker is still in its open window do not re-double the cooldown.
    pub fn on_failure(&mut self, now: Instant) {
        match &self.state {
            State::Closed {
                consecutive_failures,
            } => {
                let next = consecutive_failures.saturating_add(1);
                if next >= self.failure_threshold {
                    tracing::warn!(
                        bot_id = %self.bot_id,
                        consecutive_failures = next,
                        cooldown_secs = self.cooldown.as_secs(),
                        "circuit breaker opened"
                    );
                    self.state = State::Open {
                        opened_at: now,
                        cooldown: self.cooldown,
                    };
                } else {
                    self.state = State::Closed {
                        consecutive_failures: next,
                    };
                }
            }
            State::Open {
                opened_at,
                cooldown,
            } => {
                if now < *opened_at + *cooldown {
                    return;
                }
                let next_cooldown = cooldown.saturating_mul(2).min(self.max_cooldown);
                tracing::warn!(
                    bot_id = %self.bot_id,
                    cooldown_secs = next_cooldown.as_secs(),
                    "circuit breaker probe failed, reopening"
                );
                self.state = State::Open {
                    opened_at: now,
                    cooldown: next_cooldown,
                };
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn breaker() -> CircuitBreaker {
        CircuitBreaker::new(
            "demo".to_owned(),
            3,
            Duration::from_millis(100),
            Duration::from_millis(400),
        )
    }

    #[test]
    fn starts_closed() {
        let b = breaker();
        assert_eq!(b.decide(Instant::now()), Decision::Allow);
    }

    #[test]
    fn gauge_reports_state_transitions() {
        let mut b = breaker();
        let now = Instant::now();
        assert_eq!(b.gauge_value(now), 0, "closed");
        b.on_failure(now);
        b.on_failure(now);
        b.on_failure(now);
        assert_eq!(b.gauge_value(now), 1, "open");
        assert_eq!(
            b.gauge_value(now + Duration::from_millis(500)),
            2,
            "half-open once the cooldown elapsed"
        );
        b.on_success();
        assert_eq!(b.gauge_value(now), 0, "closed again");
    }

    #[test]
    fn opens_after_threshold_consecutive_failures() {
        let mut b = breaker();
        let now = Instant::now();
        b.on_failure(now);
        b.on_failure(now);
        assert_eq!(b.decide(now), Decision::Allow);
        b.on_failure(now);
        match b.decide(now) {
            Decision::Deny { retry_after } => {
                assert!(retry_after <= Duration::from_millis(100));
            }
            d => panic!("expected Deny, got {d:?}"),
        }
    }

    #[test]
    fn success_resets_the_counter() {
        let mut b = breaker();
        let now = Instant::now();
        b.on_failure(now);
        b.on_failure(now);
        b.on_success();
        b.on_failure(now);
        b.on_failure(now);
        assert_eq!(b.decide(now), Decision::Allow);
    }

    #[test]
    fn probe_after_cooldown_then_reopen_with_doubled_cooldown() {
        let mut b = breaker();
        let t0 = Instant::now();
        for _ in 0..3 {
            b.on_failure(t0);
        }
        assert_eq!(b.decide(t0 + Duration::from_millis(150)), Decision::Probe);

        // Failed probe: reopen, cooldown doubles to 200ms.
        b.on_failure(t0 + Duration::from_millis(150));
        match b.decide(t0 + Duration::from_millis(300)) {
            Decision::Deny { .. } => {}
            d => panic!("expected Deny, got {d:?}"),
        }
        assert_eq!(b.decide(t0 + Duration::from_millis(400)), Decision::Probe);
    }

    #[test]
    fn cooldown_doubling_caps_at_max() {
        let mut b = breaker();
        let mut t = Instant::now();
        for _ in 0..3 {
            b.on_failure(t);
        }
        // Fail probes repeatedly; cooldown must not exceed 400ms.
        for _ in 0..5 {
            t += Duration::from_millis(500);
            assert_eq!(b.decide(t), Decision::Probe);
            b.on_failure(t);
            match b.decide(t) {
                Decision::Deny { retry_after } => {
                    assert!(
                        retry_after <= Duration::from_millis(400),
                        "capped: {retry_after:?}"
                    );
                }
                d => panic!("expected Deny, got {d:?}"),
            }
        }
    }

    #[test]
    fn successful_probe_closes() {
        let mut b = breaker();
        let t0 = Instant::now();
        for _ in 0..3 {
            b.on_failure(t0);
        }
        assert_eq!(b.decide(t0 + Duration::from_millis(150)), Decision::Probe);
        b.on_success();
        assert_eq!(b.decide(t0 + Duration::from_millis(150)), Decision::Allow);
    }

    #[test]
    fn concurrent_failures_while_already_open_do_not_double_cooldown() {
        let mut b = breaker();
        let t0 = Instant::now();
        // Trip the breaker at t0 (cooldown = 100ms).
        for _ in 0..3 {
            b.on_failure(t0);
        }
        // In-flight concurrent failures arrive 5ms and 10ms later while still open.
        b.on_failure(t0 + Duration::from_millis(5));
        b.on_failure(t0 + Duration::from_millis(10));

        // Cooldown must still be 100ms from t0 (probe due at t0 + 100ms),
        // NOT doubled to 200ms/400ms.
        assert_eq!(b.decide(t0 + Duration::from_millis(100)), Decision::Probe);
    }

    #[test]
    fn breaker_state_and_handle_track_transitions() {
        let shared = Arc::new(Mutex::new(CircuitBreaker::new(
            "demo".to_owned(),
            2,
            Duration::from_secs(60),
            Duration::from_secs(120),
        )));
        let handle = BreakerHandle::new(Arc::clone(&shared));
        assert_eq!(handle.state(), BreakerState::Closed);
        assert_eq!(
            serde_json::to_value(BreakerState::Closed).unwrap(),
            serde_json::json!("closed")
        );
        assert_eq!(
            serde_json::to_value(BreakerState::Open).unwrap(),
            serde_json::json!("open")
        );
        assert_eq!(
            serde_json::to_value(BreakerState::HalfOpen).unwrap(),
            serde_json::json!("half_open")
        );

        let now = Instant::now();
        {
            let mut guard = shared.lock().unwrap();
            guard.on_failure(now);
            guard.on_failure(now);
            assert_eq!(guard.state(now), BreakerState::Open);
            assert_eq!(
                guard.state(now + Duration::from_secs(60)),
                BreakerState::HalfOpen
            );
        }
        assert_eq!(handle.state(), BreakerState::Open);

        handle.reset();
        assert_eq!(handle.state(), BreakerState::Closed);

        shared.lock().unwrap().on_success();
        assert_eq!(handle.state(), BreakerState::Closed);
    }

    #[test]
    fn reset_closes_open_breaker_and_clears_failure_count() {
        let mut b = breaker();
        let t0 = Instant::now();
        for _ in 0..3 {
            b.on_failure(t0);
        }
        assert!(matches!(b.decide(t0), Decision::Deny { .. }));
        b.reset();
        assert_eq!(b.decide(t0), Decision::Allow);
        assert_eq!(b.gauge_value(t0), 0);

        // Two failures after reset should not trip a threshold-3 breaker.
        b.on_failure(t0);
        b.on_failure(t0);
        assert_eq!(b.decide(t0), Decision::Allow);
    }

    #[test]
    fn reset_advances_generation_and_ignores_stale_generation_outcomes() {
        let mut b = CircuitBreaker::new(
            "demo".to_owned(),
            1,
            Duration::from_secs(60),
            Duration::from_secs(120),
        );
        let t0 = Instant::now();
        let gen0 = b.generation();
        assert_eq!(gen0, 0);

        b.reset();
        let gen1 = b.generation();
        assert_eq!(gen1, 1);

        // Stale failure from generation 0 must be ignored and leave breaker closed.
        assert!(!b.on_failure_if_generation(gen0, t0));
        assert_eq!(b.state(t0), BreakerState::Closed);

        // Current-generation failure trips the threshold-1 breaker.
        assert!(b.on_failure_if_generation(gen1, t0));
        assert_eq!(b.state(t0), BreakerState::Open);

        // Stale success from generation 0 must NOT close the breaker.
        assert!(!b.on_success_if_generation(gen0));
        assert_eq!(b.state(t0), BreakerState::Open);

        // Current-generation success closes the breaker.
        assert!(b.on_success_if_generation(gen1));
        assert_eq!(b.state(t0), BreakerState::Closed);

        // BreakerHandle also exposes generation.
        let handle = BreakerHandle::new(Arc::new(Mutex::new(b)));
        assert_eq!(handle.generation(), 1);
        handle.reset();
        assert_eq!(handle.generation(), 2);
    }
}
