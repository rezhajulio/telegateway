// telegateway — Copyright (C) 2026 Rezha Julio
// SPDX-License-Identifier: AGPL-3.0-or-later
//! Webhook self-registration: when `auto_register` is set, point each bot's
//! Telegram webhook at this gateway on startup, instead of doing it by hand
//! with curl.
use std::time::Duration;

use reqwest::redirect::Policy;
use thiserror::Error;

use crate::config::{BotConfig, Config};

/// Telegram Bot API base URL. A parameter (not a constant) so tests can
/// point it at a stub server.
pub const TELEGRAM_API_BASE: &str = "https://api.telegram.org";

/// Build a hardened HTTP client for Telegram Bot API calls.
pub fn default_client() -> reqwest::Client {
    crate::ensure_crypto_provider();
    reqwest::Client::builder()
        .redirect(Policy::none())
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(10))
        .build()
        .expect("failed to build reqwest client")
}

/// Everything that can go wrong while registering a webhook.
#[derive(Debug, Error)]
pub enum RegisterError {
    /// The HTTP request itself failed (URL stripped to prevent token leak).
    #[error("request failed: {0}")]
    Request(reqwest::Error),
    /// Telegram answered with HTTP status (e.g. 5xx, 429). Retryable.
    #[error("server status: {0}")]
    Status(reqwest::StatusCode),
    /// Telegram answered, but with `ok: false` and client error. Not retried.
    #[error("telegram refused: {0}")]
    Refused(String),
}

impl RegisterError {
    /// Whether this error is retryable (transient transport error, 5xx, or 429).
    pub fn is_retryable(&self) -> bool {
        match self {
            RegisterError::Request(_) => true,
            RegisterError::Status(s) => {
                s.is_server_error() || *s == reqwest::StatusCode::TOO_MANY_REQUESTS
            }
            RegisterError::Refused(_) => false,
        }
    }
}

/// The public webhook URL Telegram will call for this bot.
pub fn webhook_url(public_url: &str, bot_id: &str) -> String {
    format!("{}/webhooks/{bot_id}", public_url.trim_end_matches('/'),)
}

/// Register one bot's webhook with Telegram via `setWebhook`.
#[tracing::instrument(
    name = "telegram.register",
    skip(client, bot),
    fields(bot_id = %bot.id)
)]
pub async fn register_bot(
    client: &reqwest::Client,
    api_base: &str,
    bot: &BotConfig,
    public_url: &str,
) -> Result<(), RegisterError> {
    let token = bot
        .bot_token
        .as_deref()
        .filter(|t| !t.is_empty())
        .ok_or_else(|| RegisterError::Refused("missing bot_token".to_owned()))?;
    let url = format!("{}/bot{token}/setWebhook", api_base.trim_end_matches('/'));
    let mut payload = serde_json::json!({
        "url": webhook_url(public_url, &bot.id),
        "secret_token": bot.webhook_secret,
    });
    if let Some(allowed) = &bot.allowed_updates {
        payload["allowed_updates"] = serde_json::json!(allowed);
    }
    let resp = client
        .post(&url)
        .json(&payload)
        .send()
        .await
        .map_err(reqwest::Error::without_url)
        .map_err(RegisterError::Request)?;

    let status = resp.status();
    if status.is_server_error() || status == reqwest::StatusCode::TOO_MANY_REQUESTS {
        return Err(RegisterError::Status(status));
    }
    if !status.is_success() {
        let description = resp
            .json::<serde_json::Value>()
            .await
            .ok()
            .and_then(|body| {
                body.get("description")
                    .and_then(|v| v.as_str())
                    .map(str::to_owned)
            })
            .unwrap_or_else(|| format!("HTTP {status}"));
        return Err(RegisterError::Refused(description));
    }
    let body: serde_json::Value = resp
        .json()
        .await
        .map_err(reqwest::Error::without_url)
        .map_err(RegisterError::Request)?;

    if body.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) {
        Ok(())
    } else {
        let description = body
            .get("description")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown error");
        Err(RegisterError::Refused(description.to_owned()))
    }
}

/// Retry registering a single bot up to 5 attempts with backoff.
pub async fn register_bot_with_backoff(
    client: &reqwest::Client,
    api_base: &str,
    bot: &BotConfig,
    public_url: &str,
    base_delay: Duration,
) -> Result<(), RegisterError> {
    let mut attempts = 0;
    let mut delay = base_delay;
    loop {
        attempts += 1;
        match register_bot(client, api_base, bot, public_url).await {
            Ok(()) => return Ok(()),
            Err(err) => {
                if attempts >= 5 || !err.is_retryable() {
                    return Err(err);
                }
                tracing::warn!(
                    bot_id = %bot.id,
                    attempt = attempts,
                    retry_in = ?delay,
                    error = %err,
                    "webhook registration failed; retrying"
                );
                tokio::time::sleep(delay).await;
                delay = delay.saturating_mul(2);
            }
        }
    }
}

/// Internal implementation of `register_all` taking an injectable base delay.
#[doc(hidden)]
pub async fn register_all_with_delay(config: &Config, api_base: &str, base_delay: Duration) {
    let Some(public_url) = config.public_url.as_deref() else {
        return;
    };
    let client = default_client();
    let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(8));
    let mut set = tokio::task::JoinSet::new();

    for bot in &config.bots {
        if bot.bot_token.as_deref().is_none_or(str::is_empty) {
            tracing::debug!(
                bot_id = %bot.id,
                "skipping webhook registration: no bot_token"
            );
            continue;
        }
        let client = client.clone();
        let api_base = api_base.to_owned();
        let bot = bot.clone();
        let public_url = public_url.to_owned();
        let sem = std::sync::Arc::clone(&sem);
        set.spawn(async move {
            let Ok(_permit) = sem.acquire_owned().await else {
                return;
            };
            match register_bot_with_backoff(&client, &api_base, &bot, &public_url, base_delay).await
            {
                Ok(()) => tracing::info!(
                    bot_id = %bot.id,
                    url = webhook_url(&public_url, &bot.id),
                    "webhook registered"
                ),
                Err(e) => tracing::warn!(
                    bot_id = %bot.id,
                    error = %e,
                    "webhook registration failed"
                ),
            }
        });
    }

    while set.join_next().await.is_some() {}
}

/// Outcome status for a single bot's webhook registration.
#[derive(Debug)]
pub enum BotRegisterStatus {
    /// Webhook was registered with Telegram at the given public webhook URL.
    Registered {
        /// Public webhook URL registered with Telegram.
        webhook_url: String,
    },
    /// Bot has no `bot_token` configured and was skipped.
    Skipped,
    /// Webhook registration failed after any applicable retries, or its task
    /// terminated abnormally.
    Failed(String),
}

/// Per-bot outcome produced by [`register_all_with_report`].
#[derive(Debug)]
pub struct BotRegisterOutcome {
    /// Bot identifier from configuration.
    pub bot_id: String,
    /// Registration result for this bot.
    pub status: BotRegisterStatus,
}

/// Aggregate report from registering every configured bot.
#[derive(Debug)]
pub struct RegisterReport {
    /// Per-bot outcomes in the order bots appear in configuration.
    pub outcomes: Vec<BotRegisterOutcome>,
}

impl RegisterReport {
    /// Count of bots successfully registered.
    pub fn registered_count(&self) -> usize {
        self.outcomes
            .iter()
            .filter(|o| matches!(o.status, BotRegisterStatus::Registered { .. }))
            .count()
    }

    /// Count of bots skipped because they lack a `bot_token`.
    pub fn skipped_count(&self) -> usize {
        self.outcomes
            .iter()
            .filter(|o| matches!(o.status, BotRegisterStatus::Skipped))
            .count()
    }

    /// Count of bots whose registration failed.
    pub fn failed_count(&self) -> usize {
        self.outcomes
            .iter()
            .filter(|o| matches!(o.status, BotRegisterStatus::Failed(_)))
            .count()
    }

    /// Returns `true` if any bot failed registration.
    pub fn has_failures(&self) -> bool {
        self.failed_count() > 0
    }
}

/// Drain a `JoinSet` of per-bot registration tasks into `indexed`, turning any
/// panicked/cancelled task into a [`BotRegisterStatus::Failed`] entry via
/// `task_meta` and guaranteeing every bot slot is populated.
async fn collect_registration_outcomes(
    mut set: tokio::task::JoinSet<(usize, BotRegisterOutcome)>,
    task_meta: &std::collections::HashMap<tokio::task::Id, (usize, String)>,
    bots: &[BotConfig],
    mut indexed: Vec<Option<BotRegisterOutcome>>,
) -> RegisterReport {
    while let Some(res) = set.join_next().await {
        match res {
            Ok((idx, outcome)) => {
                indexed[idx] = Some(outcome);
            }
            Err(join_err) => {
                let task_id = join_err.id();
                if let Some((idx, bot_id)) = task_meta.get(&task_id) {
                    tracing::error!(
                        bot_id = %bot_id,
                        error = %join_err,
                        "webhook registration task panicked"
                    );
                    indexed[*idx] = Some(BotRegisterOutcome {
                        bot_id: bot_id.clone(),
                        status: BotRegisterStatus::Failed(format!(
                            "registration task panicked: {join_err}"
                        )),
                    });
                } else {
                    tracing::error!(
                        task_id = %task_id,
                        error = %join_err,
                        "unknown webhook registration task panicked"
                    );
                }
            }
        }
    }

    let outcomes = indexed
        .into_iter()
        .enumerate()
        .map(|(idx, slot)| {
            slot.unwrap_or_else(|| {
                let bot_id = bots[idx].id.clone();
                tracing::error!(
                    bot_id = %bot_id,
                    "webhook registration task ended without recording an outcome"
                );
                BotRegisterOutcome {
                    bot_id,
                    status: BotRegisterStatus::Failed(
                        "registration task did not produce an outcome".to_owned(),
                    ),
                }
            })
        })
        .collect();
    RegisterReport { outcomes }
}

/// Internal implementation of [`register_all_with_report`] taking an injectable
/// base delay.
#[doc(hidden)]
pub async fn register_all_with_report_and_delay(
    config: &Config,
    public_url: &str,
    api_base: &str,
    base_delay: Duration,
) -> RegisterReport {
    let client = default_client();
    let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(8));
    let mut set = tokio::task::JoinSet::new();
    let mut task_meta: std::collections::HashMap<tokio::task::Id, (usize, String)> =
        std::collections::HashMap::new();
    let mut indexed: Vec<Option<BotRegisterOutcome>> =
        (0..config.bots.len()).map(|_| None).collect();

    for (idx, bot) in config.bots.iter().enumerate() {
        if bot.bot_token.as_deref().is_none_or(str::is_empty) {
            indexed[idx] = Some(BotRegisterOutcome {
                bot_id: bot.id.clone(),
                status: BotRegisterStatus::Skipped,
            });
            continue;
        }
        let client = client.clone();
        let api_base = api_base.to_owned();
        let bot = bot.clone();
        let bot_id_for_meta = bot.id.clone();
        let public_url = public_url.to_owned();
        let sem = std::sync::Arc::clone(&sem);
        let handle = set.spawn(async move {
            let Ok(_permit) = sem.acquire_owned().await else {
                return (
                    idx,
                    BotRegisterOutcome {
                        bot_id: bot.id,
                        status: BotRegisterStatus::Failed(
                            "registration semaphore closed".to_owned(),
                        ),
                    },
                );
            };
            let status =
                match register_bot_with_backoff(&client, &api_base, &bot, &public_url, base_delay)
                    .await
                {
                    Ok(()) => BotRegisterStatus::Registered {
                        webhook_url: webhook_url(&public_url, &bot.id),
                    },
                    Err(err) => BotRegisterStatus::Failed(err.to_string()),
                };
            (
                idx,
                BotRegisterOutcome {
                    bot_id: bot.id,
                    status,
                },
            )
        });
        task_meta.insert(handle.id(), (idx, bot_id_for_meta));
    }

    collect_registration_outcomes(set, &task_meta, &config.bots, indexed).await
}

/// Register every bot that has a `bot_token` using bounded concurrency and
/// return a per-bot [`RegisterReport`] preserving configuration order.
///
/// Requires `public_url` to be supplied directly so one-shot CLI registration
/// works even when `config.auto_register` is `false`.
pub async fn register_all_with_report(
    config: &Config,
    public_url: &str,
    api_base: &str,
) -> RegisterReport {
    register_all_with_report_and_delay(config, public_url, api_base, Duration::from_secs(2)).await
}

/// Register every bot that has a token. Failures are logged, never fatal:
/// Telegram being unreachable must not take down the gateway.
pub async fn register_all(config: &Config, api_base: &str) {
    register_all_with_delay(config, api_base, Duration::from_secs(2)).await;
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn webhook_url_joins_bot_route() {
        assert_eq!(
            webhook_url("https://gw.example.com", "echo-python"),
            "https://gw.example.com/webhooks/echo-python"
        );
    }

    #[test]
    fn webhook_url_tolerates_trailing_slash() {
        assert_eq!(
            webhook_url("https://gw.example.com/", "echo-go"),
            "https://gw.example.com/webhooks/echo-go"
        );
    }

    #[tokio::test]
    async fn register_bot_includes_allowed_updates_when_configured() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 2048];
            let n = tokio::io::AsyncReadExt::read(&mut socket, &mut buf)
                .await
                .unwrap();
            let req_str = String::from_utf8_lossy(&buf[..n]);
            let json_start = req_str.find("\r\n\r\n").map(|i| i + 4).unwrap_or(0);
            let body: serde_json::Value = serde_json::from_str(&req_str[json_start..]).unwrap();
            assert_eq!(
                body["allowed_updates"],
                serde_json::json!(["message", "chat_member"])
            );

            let resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\n\r\n{\"ok\":true}";
            tokio::io::AsyncWriteExt::write_all(&mut socket, resp.as_bytes())
                .await
                .unwrap();
        });

        let bot = BotConfig {
            id: "test-bot".to_owned(),
            bot_token: Some("dummy-token".to_owned()),
            downstream_url: "http://127.0.0.1:8081/webhook".to_owned(),
            webhook_secret: "secret123".to_owned(),
            rate_limit_per_minute: 30,
            allowed_updates: Some(vec!["message".to_owned(), "chat_member".to_owned()]),
            rate_limit_burst: None,
            global_rate_limit_per_minute: None,
            delivery_timeout_secs: None,
            delivery_concurrency: None,
            max_pending: None,
            downstream_secret: None,
        };

        let client = default_client();
        let res = register_bot(
            &client,
            &format!("http://{addr}"),
            &bot,
            "https://gw.example.com",
        )
        .await;
        assert!(res.is_ok());
    }

    #[tokio::test]
    async fn register_bot_omits_allowed_updates_when_none() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 2048];
            let n = tokio::io::AsyncReadExt::read(&mut socket, &mut buf)
                .await
                .unwrap();
            let req_str = String::from_utf8_lossy(&buf[..n]);
            let json_start = req_str.find("\r\n\r\n").map(|i| i + 4).unwrap_or(0);
            let body: serde_json::Value = serde_json::from_str(&req_str[json_start..]).unwrap();
            assert!(body.get("allowed_updates").is_none());

            let resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\n\r\n{\"ok\":true}";
            tokio::io::AsyncWriteExt::write_all(&mut socket, resp.as_bytes())
                .await
                .unwrap();
        });

        let bot = BotConfig {
            id: "test-bot-none".to_owned(),
            bot_token: Some("dummy-token".to_owned()),
            downstream_url: "http://127.0.0.1:8081/webhook".to_owned(),
            webhook_secret: "secret123".to_owned(),
            rate_limit_per_minute: 30,
            allowed_updates: None,
            rate_limit_burst: None,
            global_rate_limit_per_minute: None,
            delivery_timeout_secs: None,
            delivery_concurrency: None,
            max_pending: None,
            downstream_secret: None,
        };

        let client = default_client();
        let res = register_bot(
            &client,
            &format!("http://{addr}"),
            &bot,
            "https://gw.example.com",
        )
        .await;
        assert!(res.is_ok());
    }

    #[tokio::test]
    async fn register_bot_sends_empty_array_when_empty_vec() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 2048];
            let n = tokio::io::AsyncReadExt::read(&mut socket, &mut buf)
                .await
                .unwrap();
            let req_str = String::from_utf8_lossy(&buf[..n]);
            let json_start = req_str.find("\r\n\r\n").map(|i| i + 4).unwrap_or(0);
            let body: serde_json::Value = serde_json::from_str(&req_str[json_start..]).unwrap();
            assert_eq!(body["allowed_updates"], serde_json::json!([]));

            let resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\n\r\n{\"ok\":true}";
            tokio::io::AsyncWriteExt::write_all(&mut socket, resp.as_bytes())
                .await
                .unwrap();
        });

        let bot = BotConfig {
            id: "test-bot-empty".to_owned(),
            bot_token: Some("dummy-token".to_owned()),
            downstream_url: "http://127.0.0.1:8081/webhook".to_owned(),
            webhook_secret: "secret123".to_owned(),
            rate_limit_per_minute: 30,
            allowed_updates: Some(vec![]),
            rate_limit_burst: None,
            global_rate_limit_per_minute: None,
            delivery_timeout_secs: None,
            delivery_concurrency: None,
            max_pending: None,
            downstream_secret: None,
        };

        let client = default_client();
        let res = register_bot(
            &client,
            &format!("http://{addr}"),
            &bot,
            "https://gw.example.com",
        )
        .await;
        assert!(res.is_ok());
    }

    #[tokio::test]
    async fn collect_registration_outcomes_records_panicked_task_as_failed() {
        let bots = vec![
            BotConfig {
                id: "ok-bot".to_owned(),
                bot_token: Some("t1".to_owned()),
                downstream_url: "http://127.0.0.1:8081/webhook".to_owned(),
                webhook_secret: "secret".to_owned(),
                rate_limit_per_minute: 30,
                allowed_updates: None,
                rate_limit_burst: None,
                global_rate_limit_per_minute: None,
                delivery_timeout_secs: None,
                delivery_concurrency: None,
                max_pending: None,
                downstream_secret: None,
            },
            BotConfig {
                id: "panic-bot".to_owned(),
                bot_token: Some("t2".to_owned()),
                downstream_url: "http://127.0.0.1:8082/webhook".to_owned(),
                webhook_secret: "secret".to_owned(),
                rate_limit_per_minute: 30,
                allowed_updates: None,
                rate_limit_burst: None,
                global_rate_limit_per_minute: None,
                delivery_timeout_secs: None,
                delivery_concurrency: None,
                max_pending: None,
                downstream_secret: None,
            },
            BotConfig {
                id: "missing-bot".to_owned(),
                bot_token: Some("t3".to_owned()),
                downstream_url: "http://127.0.0.1:8083/webhook".to_owned(),
                webhook_secret: "secret".to_owned(),
                rate_limit_per_minute: 30,
                allowed_updates: None,
                rate_limit_burst: None,
                global_rate_limit_per_minute: None,
                delivery_timeout_secs: None,
                delivery_concurrency: None,
                max_pending: None,
                downstream_secret: None,
            },
        ];

        let mut set: tokio::task::JoinSet<(usize, BotRegisterOutcome)> =
            tokio::task::JoinSet::new();
        let mut task_meta = std::collections::HashMap::new();

        let h0 = set.spawn(async move {
            (
                0usize,
                BotRegisterOutcome {
                    bot_id: "ok-bot".to_owned(),
                    status: BotRegisterStatus::Registered {
                        webhook_url: "https://gw.example.com/webhooks/ok-bot".to_owned(),
                    },
                },
            )
        });
        task_meta.insert(h0.id(), (0, "ok-bot".to_owned()));

        let h1 = set.spawn(async move {
            panic!("boom inside registration task");
        });
        task_meta.insert(h1.id(), (1, "panic-bot".to_owned()));

        // Intentionally omit spawning a task for index 2 to exercise the missing-slot invariant guard.
        let indexed = vec![None, None, None];
        let report = collect_registration_outcomes(set, &task_meta, &bots, indexed).await;

        assert_eq!(report.outcomes.len(), 3);
        assert_eq!(report.registered_count(), 1);
        assert_eq!(report.failed_count(), 2);
        assert!(report.has_failures());

        assert_eq!(report.outcomes[0].bot_id, "ok-bot");
        assert!(matches!(
            report.outcomes[0].status,
            BotRegisterStatus::Registered { .. }
        ));

        assert_eq!(report.outcomes[1].bot_id, "panic-bot");
        assert!(matches!(
            &report.outcomes[1].status,
            BotRegisterStatus::Failed(msg) if msg.contains("registration task panicked")
        ));

        assert_eq!(report.outcomes[2].bot_id, "missing-bot");
        assert!(matches!(
            &report.outcomes[2].status,
            BotRegisterStatus::Failed(msg) if msg.contains("did not produce an outcome")
        ));
    }
}
