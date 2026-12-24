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
}
