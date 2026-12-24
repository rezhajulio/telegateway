// telegateway — Copyright (C) 2026 Rezha Julio
// SPDX-License-Identifier: AGPL-3.0-or-later
//! Per-chat admission policy: token-bucket rate limiting keyed by bot
//! and chat.
use std::collections::HashMap;
use std::num::NonZeroU32;
use std::sync::Arc;

use governor::DefaultDirectRateLimiter;
use governor::clock::DefaultClock;
use governor::state::keyed::DashMapStateStore;
use governor::{Quota, RateLimiter};

use crate::config::BotConfig;

type KeyedLimiter = RateLimiter<i64, DashMapStateStore<i64>, DefaultClock>;

/// Sentinel key for chat-less updates that have no associated user either.
const CHATLESS_KEY: i64 = 0;

struct BotLimiters {
    per_chat: KeyedLimiter,
    global: Option<DefaultDirectRateLimiter>,
}

/// Per-bot, per-chat admission control backed by token buckets.
///
/// Each bot gets its own per-chat limiter configured from
/// `rate_limit_per_minute` (and optional `rate_limit_burst`), plus an optional
/// aggregate per-bot limiter configured from `global_rate_limit_per_minute`.
/// Buckets are keyed by chat so one abusive chat cannot starve the others.
#[derive(Clone)]
pub struct AdmissionPolicy {
    limiters: Arc<HashMap<String, BotLimiters>>,
}

impl AdmissionPolicy {
    /// Build the per-bot limiters from config. A quota of 0 is treated
    /// as 1; unknown bots are never admitted.
    pub fn new(bots: &[BotConfig]) -> Self {
        let mut limiters = HashMap::with_capacity(bots.len());
        for bot in bots {
            let per_minute = NonZeroU32::new(bot.rate_limit_per_minute.max(1))
                .expect("rate_limit_per_minute validated to be >= 1");
            let mut quota = Quota::per_minute(per_minute);
            if let Some(burst) = bot.rate_limit_burst {
                let burst = NonZeroU32::new(burst.clamp(1, per_minute.get()))
                    .expect("rate_limit_burst clamped to 1..=per_minute");
                quota = quota.allow_burst(burst);
            }
            let global = bot.global_rate_limit_per_minute.map(|limit| {
                let global_per_minute = NonZeroU32::new(limit.max(1))
                    .expect("global_rate_limit_per_minute validated to be >= 1");
                RateLimiter::direct(Quota::per_minute(global_per_minute))
            });
            limiters.insert(
                bot.id.clone(),
                BotLimiters {
                    per_chat: RateLimiter::dashmap(quota),
                    global,
                },
            );
        }
        Self {
            limiters: Arc::new(limiters),
        }
    }

    /// Returns `true` when the update is admitted, `false` when the chat's
    /// bucket or the bot's optional global bucket is empty. Unknown bots are
    /// never admitted.
    pub fn admit(&self, bot_id: &str, chat_key: Option<i64>) -> bool {
        let key = chat_key.unwrap_or(CHATLESS_KEY);
        let Some(bot_limiters) = self.limiters.get(bot_id) else {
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

    /// Evict stale rate limiting state and reclaim unused capacity.
    pub fn prune(&self) {
        for limiter in self.limiters.values() {
            limiter.per_chat.retain_recent();
            limiter.per_chat.shrink_to_fit();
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
}
