// telegateway — Copyright (C) 2026 Rezha Julio
// SPDX-License-Identifier: AGPL-3.0-or-later
//! Per-chat admission policy: token-bucket rate limiting keyed by bot
//! and chat.
use std::collections::HashMap;
use std::num::NonZeroU32;
use std::sync::{Arc, RwLock};

use governor::DefaultDirectRateLimiter;
use governor::clock::DefaultClock;
use governor::state::keyed::DashMapStateStore;
use governor::{Quota, RateLimiter};

use crate::config::BotConfig;

type KeyedLimiter = RateLimiter<i64, DashMapStateStore<i64>, DefaultClock>;

/// Sentinel key for chat-less updates that have no associated user either.
const CHATLESS_KEY: i64 = 0;

struct BotLimiters {
    rate_limit_per_minute: u32,
    rate_limit_burst: Option<u32>,
    global_rate_limit_per_minute: Option<u32>,
    per_chat: Arc<KeyedLimiter>,
    global: Option<DefaultDirectRateLimiter>,
}

impl BotLimiters {
    fn build(
        rate_limit_per_minute: u32,
        rate_limit_burst: Option<u32>,
        global_rate_limit_per_minute: Option<u32>,
    ) -> Self {
        let effective_rpm = rate_limit_per_minute.max(1);
        let effective_burst = rate_limit_burst.map(|b| b.clamp(1, effective_rpm));
        let effective_global = global_rate_limit_per_minute.map(|g| g.max(1));

        let per_minute =
            NonZeroU32::new(effective_rpm).expect("rate_limit_per_minute validated to be >= 1");
        let mut quota = Quota::per_minute(per_minute);
        if let Some(burst) = effective_burst {
            let burst = NonZeroU32::new(burst).expect("rate_limit_burst clamped to 1..=per_minute");
            quota = quota.allow_burst(burst);
        }
        let global = effective_global.map(|limit| {
            let global_per_minute =
                NonZeroU32::new(limit).expect("global_rate_limit_per_minute validated to be >= 1");
            RateLimiter::direct(Quota::per_minute(global_per_minute))
        });

        Self {
            rate_limit_per_minute: effective_rpm,
            rate_limit_burst: effective_burst,
            global_rate_limit_per_minute: effective_global,
            per_chat: Arc::new(RateLimiter::dashmap(quota)),
            global,
        }
    }
}

/// Per-bot, per-chat admission control backed by token buckets.
///
/// Each bot gets its own per-chat limiter configured from
/// `rate_limit_per_minute` (and optional `rate_limit_burst`), plus an optional
/// aggregate per-bot limiter configured from `global_rate_limit_per_minute`.
/// Buckets are keyed by chat so one abusive chat cannot starve the others.
#[derive(Clone)]
pub struct AdmissionPolicy {
    limiters: Arc<RwLock<HashMap<String, BotLimiters>>>,
}

impl AdmissionPolicy {
    /// Build the per-bot limiters from config. A quota of 0 is treated
    /// as 1; unknown bots are never admitted.
    pub fn new(bots: &[BotConfig]) -> Self {
        let mut limiters = HashMap::with_capacity(bots.len());
        for bot in bots {
            limiters.insert(
                bot.id.clone(),
                BotLimiters::build(
                    bot.rate_limit_per_minute,
                    bot.rate_limit_burst,
                    bot.global_rate_limit_per_minute,
                ),
            );
        }
        Self {
            limiters: Arc::new(RwLock::new(limiters)),
        }
    }

    /// Returns `true` when the update is admitted, `false` when the chat's
    /// bucket or the bot's optional global bucket is empty. Unknown bots are
    /// never admitted.
    pub fn admit(&self, bot_id: &str, chat_key: Option<i64>) -> bool {
        let key = chat_key.unwrap_or(CHATLESS_KEY);
        let guard = self.limiters.read().unwrap_or_else(|e| e.into_inner());
        let Some(bot_limiters) = guard.get(bot_id) else {
            return false;
        };
        // Ordering note: check the per-chat limiter BEFORE the optional
        // per-bot global limiter. Governor cannot refund a spent token, so
        // checking per-chat first ensures a single spamming chat that has
        // already exhausted its own quota cannot burn the bot's shared global
        // quota and starve other chats.
        if bot_limiters.per_chat.check_key(&key).is_err() {
            return false;
        }
        if let Some(global) = &bot_limiters.global
            && global.check().is_err()
        {
            return false;
        }
        true
    }

    /// Update an existing bot's per-chat (`rate_limit_per_minute`,
    /// `rate_limit_burst`) and optional global (`global_rate_limit_per_minute`)
    /// rate limiters.
    ///
    /// Rebuilds the bot's limiters only when at least one of the three
    /// effective settings actually changed, preserving active token-bucket
    /// state for unchanged bots. Returns `true` if the bot existed and its
    /// limiters were rebuilt.
    pub fn update_bot_limits(
        &self,
        bot_id: &str,
        rate_limit_per_minute: u32,
        rate_limit_burst: Option<u32>,
        global_rate_limit_per_minute: Option<u32>,
    ) -> bool {
        let effective_rpm = rate_limit_per_minute.max(1);
        let effective_burst = rate_limit_burst.map(|b| b.clamp(1, effective_rpm));
        let effective_global = global_rate_limit_per_minute.map(|g| g.max(1));

        let mut guard = self.limiters.write().unwrap_or_else(|e| e.into_inner());
        let Some(entry) = guard.get_mut(bot_id) else {
            return false;
        };
        if entry.rate_limit_per_minute == effective_rpm
            && entry.rate_limit_burst == effective_burst
            && entry.global_rate_limit_per_minute == effective_global
        {
            return false;
        }
        *entry = BotLimiters::build(effective_rpm, effective_burst, effective_global);
        true
    }

    /// Evict stale rate limiting state and reclaim unused capacity.
    pub fn prune(&self) {
        let snapshot: Vec<Arc<KeyedLimiter>> = {
            let guard = self.limiters.read().unwrap_or_else(|e| e.into_inner());
            guard.values().map(|e| Arc::clone(&e.per_chat)).collect()
        };
        for limiter in snapshot {
            limiter.retain_recent();
            limiter.shrink_to_fit();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bot_with(
        rate_limit_per_minute: u32,
        rate_limit_burst: Option<u32>,
        global_rate_limit_per_minute: Option<u32>,
    ) -> BotConfig {
        BotConfig {
            id: "demo".to_owned(),
            bot_token: None,
            downstream_url: "http://127.0.0.1:8081/webhook".to_owned(),
            webhook_secret: "s3cret".to_owned(),
            rate_limit_per_minute,
            allowed_updates: None,
            rate_limit_burst,
            global_rate_limit_per_minute,
            delivery_timeout_secs: None,
            delivery_concurrency: None,
            max_pending: None,
            downstream_secret: None,
        }
    }

    fn bots() -> Vec<BotConfig> {
        vec![bot_with(2, None, None)]
    }

    #[test]
    fn admits_within_quota_then_rejects() {
        let policy = AdmissionPolicy::new(&bots());
        assert!(policy.admit("demo", Some(1)));
        assert!(policy.admit("demo", Some(1)));
        assert!(!policy.admit("demo", Some(1)));
    }

    #[test]
    fn buckets_are_isolated_per_chat() {
        let policy = AdmissionPolicy::new(&bots());
        assert!(policy.admit("demo", Some(1)));
        assert!(policy.admit("demo", Some(1)));
        assert!(!policy.admit("demo", Some(1)));
        // A different chat still has its own full bucket.
        assert!(policy.admit("demo", Some(2)));
    }

    #[test]
    fn unknown_bot_is_never_admitted() {
        let policy = AdmissionPolicy::new(&bots());
        assert!(!policy.admit("nope", Some(1)));
    }

    #[test]
    fn chatless_updates_use_sentinel_key() {
        let policy = AdmissionPolicy::new(&bots());
        assert!(policy.admit("demo", None));
        assert!(policy.admit("demo", None));
        assert!(!policy.admit("demo", None));
        // Explicit chat key still has its own quota.
        assert!(policy.admit("demo", Some(1)));
    }

    #[test]
    fn rate_limit_burst_caps_burst_below_per_minute_quota() {
        // 60/min allows 60 in 1ms by default, but burst = 3 caps immediate burst at 3.
        let policy = AdmissionPolicy::new(&[bot_with(60, Some(3), None)]);
        assert!(policy.admit("demo", Some(1)));
        assert!(policy.admit("demo", Some(1)));
        assert!(policy.admit("demo", Some(1)));
        assert!(!policy.admit("demo", Some(1)));
        // A different chat still gets its own burst of 3.
        assert!(policy.admit("demo", Some(2)));
        assert!(policy.admit("demo", Some(2)));
        assert!(policy.admit("demo", Some(2)));
        assert!(!policy.admit("demo", Some(2)));
    }

    #[test]
    fn global_rate_limit_caps_aggregate_traffic_across_chats() {
        // Per-chat allows 10/min, but global allows only 3/min across all chats.
        let policy = AdmissionPolicy::new(&[bot_with(10, None, Some(3))]);
        assert!(policy.admit("demo", Some(1)));
        assert!(policy.admit("demo", Some(2)));
        assert!(policy.admit("demo", Some(3)));
        // Fourth chat is rejected by global limit even though its per-chat bucket is full.
        assert!(!policy.admit("demo", Some(4)));
    }

    #[test]
    fn per_chat_rejection_does_not_burn_global_quota() {
        // Per-chat allows 1/min; global allows 2/min.
        let policy = AdmissionPolicy::new(&[bot_with(1, None, Some(2))]);
        // Chat 1 spends 1 per-chat token and 1 global token.
        assert!(policy.admit("demo", Some(1)));
        // Chat 1 spams 10 more times: all rejected by per-chat limiter, must NOT burn
        // the remaining global token.
        for _ in 0..10 {
            assert!(!policy.admit("demo", Some(1)));
        }
        // Chat 2 can still consume the remaining global token.
        assert!(policy.admit("demo", Some(2)));
        // Now global quota (2) is exhausted, so chat 3 is rejected.
        assert!(!policy.admit("demo", Some(3)));
    }

    #[test]
    fn prune_does_not_panic() {
        let policy = AdmissionPolicy::new(&bots());
        policy.admit("demo", Some(1));
        policy.prune();
    }

    #[test]
    fn update_bot_limits_preserves_unchanged_and_replaces_changed() {
        let mut all_bots = bots();
        let mut other = bot_with(1, None, None);
        other.id = "other".to_owned();
        all_bots.push(other);
        let policy = AdmissionPolicy::new(&all_bots);

        // Exhaust both bots' buckets for chat 1.
        assert!(policy.admit("demo", Some(1)));
        assert!(policy.admit("demo", Some(1)));
        assert!(!policy.admit("demo", Some(1)));
        assert!(policy.admit("other", Some(1)));
        assert!(!policy.admit("other", Some(1)));

        // Re-applying same limits for `other` keeps its exhausted bucket intact.
        assert!(!policy.update_bot_limits("other", 1, None, None));
        assert!(!policy.admit("other", Some(1)));

        // Updating `demo` rpm to 4 replaces its limiter with the new quota.
        assert!(policy.update_bot_limits("demo", 4, None, None));
        for _ in 0..4 {
            assert!(policy.admit("demo", Some(1)));
        }
        assert!(!policy.admit("demo", Some(1)));

        // Updating `demo` burst to 2 caps immediate burst at 2 even with rpm=60.
        assert!(policy.update_bot_limits("demo", 60, Some(2), None));
        assert!(policy.admit("demo", Some(1)));
        assert!(policy.admit("demo", Some(1)));
        assert!(!policy.admit("demo", Some(1)));
        // Re-applying identical (60, Some(2), None) preserves exhausted bucket.
        assert!(!policy.update_bot_limits("demo", 60, Some(2), None));
        assert!(!policy.admit("demo", Some(1)));

        // Updating `demo` global_rate_limit_per_minute to 3 caps aggregate traffic across chats.
        assert!(policy.update_bot_limits("demo", 60, Some(2), Some(3)));
        assert!(policy.admit("demo", Some(10)));
        assert!(policy.admit("demo", Some(11)));
        assert!(policy.admit("demo", Some(12)));
        assert!(!policy.admit("demo", Some(13)));

        // Clearing global_rate_limit_per_minute removes the aggregate cap.
        assert!(policy.update_bot_limits("demo", 60, Some(2), None));
        assert!(policy.admit("demo", Some(13)));

        // Unknown bot update is a no-op.
        assert!(!policy.update_bot_limits("unknown", 10, None, None));
    }
}
