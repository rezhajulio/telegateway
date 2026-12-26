// telegateway — Copyright (C) 2026 Rezha Julio
// SPDX-License-Identifier: AGPL-3.0-or-later
//! TOML configuration: parsing, defaults, and validation.
use std::collections::HashSet;
use std::env::VarError;
use std::fmt;
use std::net::SocketAddr;
use std::path::Path;

use serde::Deserialize;
use thiserror::Error;

/// Root configuration, loaded from a TOML file.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Address the gateway listens on, e.g. "127.0.0.1:8080".
    #[serde(default = "default_listen")]
    pub listen: String,
    /// The bots served by this gateway.
    #[serde(default)]
    pub bots: Vec<BotConfig>,
    /// Public base URL Telegram uses to reach the gateway, e.g.
    /// <https://gateway.example.com>. Required when `auto_register` is true.
    #[serde(default)]
    pub public_url: Option<String>,
    /// Register every bot's webhook with Telegram on startup.
    #[serde(default)]
    pub auto_register: bool,
    /// TLS termination settings. When present, the gateway serves HTTPS
    /// on `listen` instead of plain HTTP.
    #[serde(default)]
    pub tls: Option<TlsConfig>,
    /// Durable outbox: accepted updates are persisted and delivered
    /// asynchronously with retries.
    #[serde(default)]
    pub outbox: OutboxConfig,
    /// Circuit breaker per downstream bot.
    #[serde(default)]
    pub circuit_breaker: CircuitBreakerConfig,
    /// Admin API guard. When absent, admin routes are not registered.
    #[serde(default)]
    pub admin: Option<AdminConfig>,
    /// OpenTelemetry export. When absent, no traces/metrics leave the
    /// process and every instrument is a no-op.
    #[serde(default)]
    pub otel: Option<OtelConfig>,
    /// Webhook ingress source-IP allowlist settings.
    #[serde(default)]
    pub ingress: IngressConfig,
}

/// Default downstream HTTP delivery timeout in seconds when
/// `BotConfig::delivery_timeout_secs` is unset.
pub const DEFAULT_DELIVERY_TIMEOUT_SECS: u64 = 25;

/// Configuration for a single downstream bot.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BotConfig {
    /// Public identifier used in the webhook route: `POST /webhooks/:id`.
    pub id: String,
    /// Bot token from BotFather. Only needed for webhook registration;
    /// bots without one are skipped by `auto_register`. In TOML configs
    /// loaded via [`load`] or [`load_from_str`], this may be set inline via
    /// `bot_token`, from an environment variable via `bot_token_env`, or from
    /// a file via `bot_token_file`.
    #[serde(default)]
    pub bot_token: Option<String>,
    /// Internal HTTP endpoint the update is forwarded to.
    pub downstream_url: String,
    /// Value of Telegram's `X-Telegram-Bot-Api-Secret-Token` header. In TOML
    /// configs loaded via [`load`] or [`load_from_str`], this may be set
    /// inline via `webhook_secret`, from an environment variable via
    /// `webhook_secret_env`, or from a file via `webhook_secret_file`.
    pub webhook_secret: String,
    /// Token-bucket quota, per chat, refilled every minute.
    #[serde(default = "default_rate_limit")]
    pub rate_limit_per_minute: u32,
    /// List of update types the bot should receive (forwarded to Telegram `setWebhook`).
    /// When None, Telegram retains the previous setting. To reset to Telegram defaults
    /// (all except chat_member, message_reaction, message_reaction_count), pass `[]`.
    #[serde(default)]
    pub allowed_updates: Option<Vec<String>>,
    /// Optional burst cap for the per-chat rate limiter
    /// (`1..=rate_limit_per_minute`). When unset, the burst defaults to
    /// `rate_limit_per_minute`.
    #[serde(default)]
    pub rate_limit_burst: Option<u32>,
    /// Optional aggregate rate limit across all chats for this bot, refilled
    /// every minute (`>= 1`). When unset, only per-chat rate limiting applies.
    #[serde(default)]
    pub global_rate_limit_per_minute: Option<u32>,
    /// Optional per-bot downstream HTTP delivery timeout in seconds
    /// (`1..=300`). Defaults to [`DEFAULT_DELIVERY_TIMEOUT_SECS`] (25s).
    #[serde(default)]
    pub delivery_timeout_secs: Option<u64>,
    /// Optional per-bot override for `outbox.delivery_concurrency` (`1..=64`).
    #[serde(default)]
    pub delivery_concurrency: Option<usize>,
    /// Optional per-bot override for `outbox.max_pending` (`>= 1`).
    #[serde(default)]
    pub max_pending: Option<u64>,
    /// Optional shared secret used to sign outbound downstream requests with
    /// `X-Telegateway-Timestamp` and `X-Telegateway-Signature: sha256=<hex>`
    /// HMAC-SHA256 headers (32-256 printable non-whitespace ASCII characters).
    /// In TOML configs loaded via [`load`] or [`load_from_str`], this may be
    /// set inline via `downstream_secret`, from an environment variable via
    /// `downstream_secret_env`, or from a file via `downstream_secret_file`.
    #[serde(default)]
    pub downstream_secret: Option<String>,
}

impl fmt::Debug for BotConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BotConfig")
            .field("id", &self.id)
            .field("bot_token", &self.bot_token.as_ref().map(|_| "[REDACTED]"))
            .field("downstream_url", &redact_url(&self.downstream_url))
            .field("webhook_secret", &"[REDACTED]")
            .field("rate_limit_per_minute", &self.rate_limit_per_minute)
            .field("allowed_updates", &self.allowed_updates)
            .field("rate_limit_burst", &self.rate_limit_burst)
            .field(
                "global_rate_limit_per_minute",
                &self.global_rate_limit_per_minute,
            )
            .field("delivery_timeout_secs", &self.delivery_timeout_secs)
            .field("delivery_concurrency", &self.delivery_concurrency)
            .field("max_pending", &self.max_pending)
            .field(
                "downstream_secret",
                &self.downstream_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// Redact userinfo, path, and query string from a URL for safe debug logging,
/// retaining only `scheme://host[:port]/[REDACTED]`.
fn redact_url(raw: &str) -> String {
    match reqwest::Url::parse(raw) {
        Ok(url) => {
            let host = url.host_str().unwrap_or("");
            match url.port() {
                Some(port) => format!("{}://{host}:{port}/[REDACTED]", url.scheme()),
                None => format!("{}://{host}/[REDACTED]", url.scheme()),
            }
        }
        Err(_) => "[REDACTED]".to_owned(),
    }
}

fn default_listen() -> String {
    "127.0.0.1:8080".to_owned()
}

fn default_rate_limit() -> u32 {
    30
}

/// TLS termination with certificates you provide. For setups with a reverse
/// proxy in front, leave this out and terminate TLS there instead.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsConfig {
    /// Path to the PEM-encoded certificate chain.
    pub cert_path: String,
    /// Path to the PEM-encoded private key.
    pub key_path: String,
}

/// Durable outbox settings.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutboxConfig {
    /// SQLite file holding the outbox. Created on first start.
    #[serde(default = "default_outbox_path")]
    pub path: String,
    /// Failed deliveries are retried this many times before the update is
    /// dead-lettered.
    #[serde(default = "default_max_attempts")]
    pub max_attempts: u32,
    /// Sweep interval for due retries, in milliseconds. Ingest also wakes
    /// the dispatcher directly, so this only bounds retry latency.
    #[serde(default = "default_poll_interval_ms")]
    pub poll_interval_ms: u64,
    /// Delivered rows are pruned after this many days; dead letters after
    /// 30 days (or beyond `max_dead_letters` per bot).
    #[serde(default = "default_delivered_retention_days")]
    pub delivered_retention_days: u64,
    /// Maximum pending and in-flight updates allowed per bot before new
    /// updates are shed with HTTP 503.
    #[serde(default = "default_max_pending")]
    pub max_pending: u64,
    /// Dead letters kept per bot; the oldest beyond this are pruned
    /// hourly, in addition to the 30-day age limit.
    #[serde(default = "default_max_dead_letters")]
    pub max_dead_letters: u64,
    /// Maximum concurrent row deliveries in flight per bot across different chats.
    #[serde(default = "default_delivery_concurrency")]
    pub delivery_concurrency: usize,
    /// How often the runtime sweeper looks for stale `in_flight` rows, in
    /// seconds. A row left `in_flight` by a failed state transition blocks
    /// later updates in its chat until it is requeued.
    #[serde(default = "default_in_flight_sweep_secs")]
    pub in_flight_sweep_secs: u64,
    /// An `in_flight` row claimed longer ago than this, in seconds, is
    /// requeued as `pending` by the sweeper. Keep it above the delivery
    /// timeout so a slow downstream is not duplicated.
    #[serde(default = "default_in_flight_max_age_secs")]
    pub in_flight_max_age_secs: u64,
}

impl Default for OutboxConfig {
    fn default() -> Self {
        Self {
            path: default_outbox_path(),
            max_attempts: default_max_attempts(),
            poll_interval_ms: default_poll_interval_ms(),
            delivered_retention_days: default_delivered_retention_days(),
            max_pending: default_max_pending(),
            max_dead_letters: default_max_dead_letters(),
            delivery_concurrency: default_delivery_concurrency(),
            in_flight_sweep_secs: default_in_flight_sweep_secs(),
            in_flight_max_age_secs: default_in_flight_max_age_secs(),
        }
    }
}

fn default_max_pending() -> u64 {
    10_000
}

fn default_max_dead_letters() -> u64 {
    10_000
}

fn default_delivery_concurrency() -> usize {
    1
}

fn default_in_flight_sweep_secs() -> u64 {
    60
}

fn default_in_flight_max_age_secs() -> u64 {
    600
}

fn default_outbox_path() -> String {
    "outbox.db".to_owned()
}

fn default_max_attempts() -> u32 {
    25
}

fn default_poll_interval_ms() -> u64 {
    1000
}

fn default_delivered_retention_days() -> u64 {
    7
}

/// Circuit breaker settings, applied per downstream bot.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CircuitBreakerConfig {
    /// Consecutive delivery failures that trip the breaker.
    #[serde(default = "default_failure_threshold")]
    pub failure_threshold: u32,
    /// Seconds before a half-open probe goes out.
    #[serde(default = "default_cooldown_secs")]
    pub cooldown_secs: u64,
    /// Cap for the doubling cooldown after failed probes.
    #[serde(default = "default_max_cooldown_secs")]
    pub max_cooldown_secs: u64,
}

impl Default for CircuitBreakerConfig {
    fn default() -> Self {
        Self {
            failure_threshold: default_failure_threshold(),
            cooldown_secs: default_cooldown_secs(),
            max_cooldown_secs: default_max_cooldown_secs(),
        }
    }
}

fn default_failure_threshold() -> u32 {
    5
}

fn default_cooldown_secs() -> u64 {
    60
}

fn default_max_cooldown_secs() -> u64 {
    600
}

/// TLS setting for a dedicated `admin.listen` listener.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdminTlsConfig {
    /// `false` forces plain HTTP on `admin.listen` even when top-level
    /// `[tls]` is enabled; `true` reuses top-level `[tls]` (which must be
    /// configured).
    Inherit(bool),
    /// Dedicated TLS certificate and private key for `admin.listen`.
    Custom(TlsConfig),
}

impl<'de> Deserialize<'de> for AdminTlsConfig {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct AdminTlsVisitor;

        impl<'de> serde::de::Visitor<'de> for AdminTlsVisitor {
            type Value = AdminTlsConfig;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a boolean or a TLS table with `cert_path` and `key_path`")
            }

            fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(AdminTlsConfig::Inherit(v))
            }

            fn visit_map<A>(self, map: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                let tls =
                    TlsConfig::deserialize(serde::de::value::MapAccessDeserializer::new(map))?;
                Ok(AdminTlsConfig::Custom(tls))
            }
        }

        deserializer.deserialize_any(AdminTlsVisitor)
    }
}

/// Admin API settings. The token guards `/outbox`, `/outbox/replay`,
/// `/outbox/requeue`, `/status`, and (when enabled) `/metrics`.
#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminConfig {
    /// Bearer token checked against the `Authorization` header. In TOML configs
    /// loaded via [`load`] or [`load_from_str`], this may be set inline via
    /// `token`, from an environment variable via `token_env`, or from a file
    /// via `token_file`.
    pub token: String,
    /// Separate listen address for the admin API. When unset, admin routes
    /// share the main `listen` address.
    #[serde(default)]
    pub listen: Option<String>,
    /// Optional TLS setting for the dedicated `admin.listen` listener.
    ///
    /// When omitted, `admin.listen` inherits top-level `[tls]`. Set
    /// `tls = false` for plain HTTP, `tls = true` to require inheriting
    /// top-level `[tls]`, or `[admin.tls]` for a dedicated certificate and key.
    #[serde(default)]
    pub tls: Option<AdminTlsConfig>,
    /// Expose a Prometheus `/metrics` scrape endpoint on the admin router.
    #[serde(default)]
    pub metrics: bool,
}

impl AdminConfig {
    /// Resolve the effective TLS configuration for a dedicated `admin.listen`
    /// listener given the top-level `[tls]` setting.
    ///
    /// Returns `None` when `admin.tls = false`, or when `admin.tls` is omitted
    /// and top-level `[tls]` is not configured.
    pub fn resolve_tls<'a>(&'a self, main_tls: Option<&'a TlsConfig>) -> Option<&'a TlsConfig> {
        match self.tls.as_ref() {
            None | Some(AdminTlsConfig::Inherit(true)) => main_tls,
            Some(AdminTlsConfig::Inherit(false)) => None,
            Some(AdminTlsConfig::Custom(tls)) => Some(tls),
        }
    }
}

impl fmt::Debug for AdminConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AdminConfig")
            .field("token", &"[REDACTED]")
            .field("listen", &self.listen)
            .field("tls", &self.tls)
            .field("metrics", &self.metrics)
            .finish()
    }
}

/// OpenTelemetry export settings.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OtelConfig {
    /// OTLP/HTTP collector base URL, e.g. "http://localhost:4318".
    /// Traces go to `{endpoint}/v1/traces`, metrics to `{endpoint}/v1/metrics`.
    pub endpoint: String,
    /// `service.name` resource attribute.
    #[serde(default = "default_otel_service_name")]
    pub service_name: String,
}

fn default_otel_service_name() -> String {
    "telegateway".to_owned()
}

/// Reverse-proxy forwarding header inspected when `ingress.trust_proxy_headers`
/// is enabled.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProxyHeader {
    /// Inspect only `X-Forwarded-For` (rightmost comma-separated entry).
    #[default]
    XForwardedFor,
    /// Inspect only `X-Real-IP`.
    XRealIp,
}

/// Webhook ingress source-IP filtering settings.
///
/// Applied only to `POST /webhooks/{bot_id}`; probes (`/healthz`, `/readyz`)
/// and admin routes are never filtered by this allowlist.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IngressConfig {
    /// Restrict webhook ingress to Telegram's official published webhook
    /// subnets (`149.154.160.0/20`, `91.108.4.0/22`).
    #[serde(default)]
    pub telegram_ip_allowlist: bool,
    /// Additional IPv4 or IPv6 CIDR blocks allowed to call webhook routes.
    #[serde(default)]
    pub allow_cidrs: Vec<String>,
    /// Trust the configured `proxy_header` when the TCP peer belongs to
    /// `trusted_proxy_cidrs`. Requires non-empty `trusted_proxy_cidrs`.
    #[serde(default)]
    pub trust_proxy_headers: bool,
    /// IPv4 or IPv6 CIDR blocks of reverse proxies whose forwarding headers are
    /// trusted when `trust_proxy_headers` is `true`. Must be non-empty when
    /// `trust_proxy_headers` is `true`.
    #[serde(default)]
    pub trusted_proxy_cidrs: Vec<String>,
    /// Which forwarding header to inspect when `trust_proxy_headers` is `true`
    /// (`"x-forwarded-for"` or `"x-real-ip"`). Defaults to `"x-forwarded-for"`.
    #[serde(default)]
    pub proxy_header: ProxyHeader,
}

/// Intermediate TOML representation allowing secrets to be specified inline,
/// via environment variables (`*_env`), or via files (`*_file`).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    #[serde(default = "default_listen")]
    listen: String,
    #[serde(default)]
    bots: Vec<RawBotConfig>,
    #[serde(default)]
    public_url: Option<String>,
    #[serde(default)]
    auto_register: bool,
    #[serde(default)]
    tls: Option<TlsConfig>,
    #[serde(default)]
    outbox: OutboxConfig,
    #[serde(default)]
    circuit_breaker: CircuitBreakerConfig,
    #[serde(default)]
    admin: Option<RawAdminConfig>,
    #[serde(default)]
    otel: Option<OtelConfig>,
    #[serde(default)]
    ingress: IngressConfig,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawBotConfig {
    id: String,
    #[serde(default)]
    bot_token: Option<String>,
    #[serde(default)]
    bot_token_env: Option<String>,
    #[serde(default)]
    bot_token_file: Option<String>,
    downstream_url: String,
    #[serde(default)]
    webhook_secret: Option<String>,
    #[serde(default)]
    webhook_secret_env: Option<String>,
    #[serde(default)]
    webhook_secret_file: Option<String>,
    #[serde(default = "default_rate_limit")]
    rate_limit_per_minute: u32,
    #[serde(default)]
    allowed_updates: Option<Vec<String>>,
    #[serde(default)]
    rate_limit_burst: Option<u32>,
    #[serde(default)]
    global_rate_limit_per_minute: Option<u32>,
    #[serde(default)]
    delivery_timeout_secs: Option<u64>,
    #[serde(default)]
    delivery_concurrency: Option<usize>,
    #[serde(default)]
    max_pending: Option<u64>,
    #[serde(default)]
    downstream_secret: Option<String>,
    #[serde(default)]
    downstream_secret_env: Option<String>,
    #[serde(default)]
    downstream_secret_file: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAdminConfig {
    #[serde(default)]
    token: Option<String>,
    #[serde(default)]
    token_env: Option<String>,
    #[serde(default)]
    token_file: Option<String>,
    #[serde(default)]
    listen: Option<String>,
    #[serde(default)]
    tls: Option<AdminTlsConfig>,
    #[serde(default)]
    metrics: bool,
}

/// Upper bound on secret files read via `*_file` options (16 KiB).
const MAX_SECRET_FILE_BYTES: u64 = 16 * 1024;

struct SecretSpec<'a> {
    prefix: &'a str,
    inline_key: &'static str,
    env_key: &'static str,
    file_key: &'static str,
}

struct BotSecretKeys {
    webhook_secret: &'static str,
    bot_token: &'static str,
    downstream_secret: &'static str,
}

struct SecretSources {
    bots: Vec<BotSecretKeys>,
    admin_token: &'static str,
}

impl Default for SecretSources {
    fn default() -> Self {
        Self {
            bots: Vec::new(),
            admin_token: "admin.token",
        }
    }
}

fn is_valid_env_var_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn read_secret_file(spec: &SecretSpec<'_>, path: &Path) -> Result<String, ConfigError> {
    use std::io::Read as _;

    // Verify the target is a regular file before opening (following symlinks
    // so Kubernetes Secret volume mounts continue to work). Opening a FIFO
    // without a writer would block indefinitely, and directories or device
    // nodes are not valid secret files.
    let meta = std::fs::metadata(path).map_err(|e| {
        ConfigError::Validation(format!(
            "{}`{}`: cannot read secret file `{}`: {e}",
            spec.prefix,
            spec.file_key,
            path.display()
        ))
    })?;
    if !meta.is_file() {
        return Err(ConfigError::Validation(format!(
            "{}`{}`: secret file `{}` must be a regular file",
            spec.prefix,
            spec.file_key,
            path.display()
        )));
    }

    let file = std::fs::File::open(path).map_err(|e| {
        ConfigError::Validation(format!(
            "{}`{}`: cannot read secret file `{}`: {e}",
            spec.prefix,
            spec.file_key,
            path.display()
        ))
    })?;

    // Cap the read with `Read::take` rather than `metadata().len()` as
    // defense-in-depth against concurrent replacement with a special or
    // growing file.
    let mut bytes = Vec::new();
    file.take(MAX_SECRET_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| {
            ConfigError::Validation(format!(
                "{}`{}`: cannot read secret file `{}`: {e}",
                spec.prefix,
                spec.file_key,
                path.display()
            ))
        })?;

    if bytes.len() as u64 > MAX_SECRET_FILE_BYTES {
        return Err(ConfigError::Validation(format!(
            "{}`{}`: secret file `{}` exceeds maximum size of {MAX_SECRET_FILE_BYTES} bytes",
            spec.prefix,
            spec.file_key,
            path.display()
        )));
    }

    String::from_utf8(bytes).map_err(|_| {
        ConfigError::Validation(format!(
            "{}`{}`: secret file `{}` is not valid UTF-8",
            spec.prefix,
            spec.file_key,
            path.display()
        ))
    })
}

fn resolve_optional_secret<F>(
    spec: &SecretSpec<'_>,
    inline: Option<String>,
    env_var: Option<String>,
    file_path: Option<String>,
    base_dir: Option<&Path>,
    env_lookup: &F,
) -> Result<Option<(String, &'static str)>, ConfigError>
where
    F: Fn(&str) -> Result<String, VarError>,
{
    let set_keys: Vec<&str> = [
        inline.as_ref().map(|_| spec.inline_key),
        env_var.as_ref().map(|_| spec.env_key),
        file_path.as_ref().map(|_| spec.file_key),
    ]
    .into_iter()
    .flatten()
    .collect();

    if set_keys.len() > 1 {
        let provided = set_keys
            .into_iter()
            .map(|k| format!("`{k}`"))
            .collect::<Vec<_>>()
            .join(", ");
        return Err(ConfigError::Validation(format!(
            "{}specify at most one of `{}`, `{}`, or `{}` (got {provided})",
            spec.prefix, spec.inline_key, spec.env_key, spec.file_key
        )));
    }

    if let Some(value) = inline {
        return Ok(Some((value, spec.inline_key)));
    }

    if let Some(var_name) = env_var {
        if var_name.trim().is_empty() {
            return Err(ConfigError::Validation(format!(
                "{}`{}` must not be empty",
                spec.prefix, spec.env_key
            )));
        }
        if !is_valid_env_var_name(&var_name) {
            return Err(ConfigError::Validation(format!(
                "{}`{}` must be a valid environment variable name matching [A-Za-z_][A-Za-z0-9_]*",
                spec.prefix, spec.env_key
            )));
        }
        return match env_lookup(&var_name) {
            Ok(value) => Ok(Some((value, spec.env_key))),
            Err(VarError::NotPresent) => Err(ConfigError::Validation(format!(
                "{}`{}`: environment variable `{var_name}` is not set",
                spec.prefix, spec.env_key
            ))),
            Err(VarError::NotUnicode(_)) => Err(ConfigError::Validation(format!(
                "{}`{}`: environment variable `{var_name}` is not valid UTF-8",
                spec.prefix, spec.env_key
            ))),
        };
    }

    if let Some(raw_path) = file_path {
        if raw_path.trim().is_empty() {
            return Err(ConfigError::Validation(format!(
                "{}`{}` must not be empty",
                spec.prefix, spec.file_key
            )));
        }
        if raw_path != raw_path.trim() {
            return Err(ConfigError::Validation(format!(
                "{}`{}` must not have leading or trailing whitespace",
                spec.prefix, spec.file_key
            )));
        }
        let path = Path::new(&raw_path);
        let resolved_path = if path.is_relative() {
            match base_dir {
                Some(dir) if !dir.as_os_str().is_empty() => dir.join(path),
                _ => path.to_path_buf(),
            }
        } else {
            path.to_path_buf()
        };
        let content = read_secret_file(spec, &resolved_path)?;
        return Ok(Some((
            content.trim_end_matches(['\r', '\n']).to_owned(),
            spec.file_key,
        )));
    }

    Ok(None)
}

fn resolve_required_secret<F>(
    spec: &SecretSpec<'_>,
    inline: Option<String>,
    env_var: Option<String>,
    file_path: Option<String>,
    base_dir: Option<&Path>,
    env_lookup: &F,
) -> Result<(String, &'static str), ConfigError>
where
    F: Fn(&str) -> Result<String, VarError>,
{
    resolve_optional_secret(spec, inline, env_var, file_path, base_dir, env_lookup)?.ok_or_else(
        || {
            ConfigError::Validation(format!(
                "{}one of `{}`, `{}`, or `{}` is required",
                spec.prefix, spec.inline_key, spec.env_key, spec.file_key
            ))
        },
    )
}

fn resolve_config<F>(
    raw: RawConfig,
    base_dir: Option<&Path>,
    env_lookup: &F,
) -> Result<(Config, SecretSources), ConfigError>
where
    F: Fn(&str) -> Result<String, VarError>,
{
    let mut bots = Vec::with_capacity(raw.bots.len());
    let mut bot_sources = Vec::with_capacity(raw.bots.len());
    for bot in raw.bots {
        let prefix = format!("bot `{}`: ", bot.id);
        let (webhook_secret, webhook_secret_key) = resolve_required_secret(
            &SecretSpec {
                prefix: &prefix,
                inline_key: "webhook_secret",
                env_key: "webhook_secret_env",
                file_key: "webhook_secret_file",
            },
            bot.webhook_secret,
            bot.webhook_secret_env,
            bot.webhook_secret_file,
            base_dir,
            env_lookup,
        )?;
        let (bot_token, bot_token_key) = match resolve_optional_secret(
            &SecretSpec {
                prefix: &prefix,
                inline_key: "bot_token",
                env_key: "bot_token_env",
                file_key: "bot_token_file",
            },
            bot.bot_token,
            bot.bot_token_env,
            bot.bot_token_file,
            base_dir,
            env_lookup,
        )? {
            Some((value, key)) => (Some(value), key),
            None => (None, "bot_token"),
        };
        let (downstream_secret, downstream_secret_key) = match resolve_optional_secret(
            &SecretSpec {
                prefix: &prefix,
                inline_key: "downstream_secret",
                env_key: "downstream_secret_env",
                file_key: "downstream_secret_file",
            },
            bot.downstream_secret,
            bot.downstream_secret_env,
            bot.downstream_secret_file,
            base_dir,
            env_lookup,
        )? {
            Some((value, key)) => (Some(value), key),
            None => (None, "downstream_secret"),
        };
        bots.push(BotConfig {
            id: bot.id,
            bot_token,
            downstream_url: bot.downstream_url,
            webhook_secret,
            rate_limit_per_minute: bot.rate_limit_per_minute,
            allowed_updates: bot.allowed_updates,
            rate_limit_burst: bot.rate_limit_burst,
            global_rate_limit_per_minute: bot.global_rate_limit_per_minute,
            delivery_timeout_secs: bot.delivery_timeout_secs,
            delivery_concurrency: bot.delivery_concurrency,
            max_pending: bot.max_pending,
            downstream_secret,
        });
        bot_sources.push(BotSecretKeys {
            webhook_secret: webhook_secret_key,
            bot_token: bot_token_key,
            downstream_secret: downstream_secret_key,
        });
    }

    let (admin, admin_token_key) = match raw.admin {
        Some(raw_admin) => {
            let (token, key) = resolve_required_secret(
                &SecretSpec {
                    prefix: "",
                    inline_key: "admin.token",
                    env_key: "admin.token_env",
                    file_key: "admin.token_file",
                },
                raw_admin.token,
                raw_admin.token_env,
                raw_admin.token_file,
                base_dir,
                env_lookup,
            )?;
            (
                Some(AdminConfig {
                    token,
                    listen: raw_admin.listen,
                    tls: raw_admin.tls,
                    metrics: raw_admin.metrics,
                }),
                key,
            )
        }
        None => (None, "admin.token"),
    };

    Ok((
        Config {
            listen: raw.listen,
            bots,
            public_url: raw.public_url,
            auto_register: raw.auto_register,
            tls: raw.tls,
            outbox: raw.outbox,
            circuit_breaker: raw.circuit_breaker,
            admin,
            otel: raw.otel,
            ingress: raw.ingress,
        },
        SecretSources {
            bots: bot_sources,
            admin_token: admin_token_key,
        },
    ))
}

/// Everything that can go wrong while loading configuration.
#[derive(Debug, Error)]
pub enum ConfigError {
    /// The file could not be read.
    #[error("cannot read config file: {0}")]
    Io(#[from] std::io::Error),
    /// The file is not valid TOML. Stores a pre-formatted, snippet-free
    /// diagnostic so neither `Display` nor `Debug` can leak inline secrets.
    #[error("cannot parse config file: {0}")]
    Parse(String),
    /// The TOML parsed but the values don't make sense.
    #[error("invalid configuration: {0}")]
    Validation(String),
}

impl From<toml::de::Error> for ConfigError {
    fn from(err: toml::de::Error) -> Self {
        Self::Parse(format_toml_parse_error(&err))
    }
}

/// Format a TOML parse error without rendering the offending source line or
/// literal values from type/value mismatch messages, so typos on lines
/// containing inline secrets cannot leak secret values through `Display` or
/// `Debug`.
fn format_toml_parse_error(err: &toml::de::Error) -> String {
    let msg = sanitize_toml_error_message(err.message());
    match err.span() {
        Some(span) => format!("{msg} (at byte offset {})", span.start),
        None => msg,
    }
}

/// Scrub literal values from serde `invalid type:` / `invalid value:`
/// diagnostics while preserving key names in `unknown field` and
/// `missing field` errors.
fn sanitize_toml_error_message(msg: &str) -> String {
    for prefix in ["invalid type: ", "invalid value: "] {
        if let Some(pos) = msg.find(prefix) {
            let before = &msg[..pos + prefix.len()];
            let after = &msg[pos + prefix.len()..];
            return match after.find(", expected ") {
                Some(exp_pos) => format!("{before}<redacted>{}", &after[exp_pos..]),
                None => format!("{before}<redacted>"),
            };
        }
    }
    msg.to_owned()
}

/// Load, resolve secrets in, and validate the configuration file.
///
/// Relative `*_file` secret paths are resolved relative to the configuration
/// file's parent directory (or the current working directory if the path has
/// no parent).
pub fn load(path: &Path) -> Result<Config, ConfigError> {
    let text = std::fs::read_to_string(path)?;
    let base_dir = path.parent().filter(|p| !p.as_os_str().is_empty());
    load_from_str_with(&text, base_dir, |key| std::env::var(key))
}

/// Parse, resolve secrets in, and validate configuration from a TOML string.
///
/// Relative `*_file` secret paths are resolved relative to the current working
/// directory.
pub fn load_from_str(text: &str) -> Result<Config, ConfigError> {
    load_from_str_with(text, None, |key| std::env::var(key))
}

fn load_from_str_with<F>(
    text: &str,
    base_dir: Option<&Path>,
    env_lookup: F,
) -> Result<Config, ConfigError>
where
    F: Fn(&str) -> Result<String, VarError>,
{
    let raw: RawConfig = toml::from_str(text)?;
    let (config, sources) = resolve_config(raw, base_dir, &env_lookup)?;
    validate_with_sources(&config, &sources)?;
    Ok(config)
}

/// Validate a parsed [`Config`].
pub fn validate(config: &Config) -> Result<(), ConfigError> {
    validate_with_sources(config, &SecretSources::default())
}

fn validate_with_sources(config: &Config, sources: &SecretSources) -> Result<(), ConfigError> {
    let top_addr = config.listen.parse::<SocketAddr>().map_err(|e| {
        ConfigError::Validation(format!("`listen` is not a valid socket address: {e}"))
    })?;

    if config.bots.is_empty() {
        return Err(ConfigError::Validation(
            "at least one `[[bots]]` entry is required".to_owned(),
        ));
    }

    let mut ids = HashSet::new();
    for (idx, bot) in config.bots.iter().enumerate() {
        let bot_keys = sources.bots.get(idx);
        let webhook_secret_key = bot_keys.map_or("webhook_secret", |k| k.webhook_secret);
        let bot_token_key = bot_keys.map_or("bot_token", |k| k.bot_token);
        let downstream_secret_key = bot_keys.map_or("downstream_secret", |k| k.downstream_secret);

        if !is_valid_bot_id(&bot.id) {
            return Err(ConfigError::Validation(format!(
                "bot `{}`: `id` must contain 1-64 characters matching [A-Za-z0-9_-]",
                bot.id
            )));
        }
        if !ids.insert(bot.id.clone()) {
            return Err(ConfigError::Validation(format!(
                "duplicate bot id `{}`",
                bot.id
            )));
        }
        let downstream = reqwest::Url::parse(&bot.downstream_url).map_err(|e| {
            ConfigError::Validation(format!(
                "bot `{}`: `downstream_url` is not a valid URL: {e}",
                bot.id
            ))
        })?;
        if !matches!(downstream.scheme(), "http" | "https") || !downstream.has_host() {
            return Err(ConfigError::Validation(format!(
                "bot `{}`: `downstream_url` scheme must be http or https and include a host",
                bot.id
            )));
        }
        if !is_valid_webhook_secret(&bot.webhook_secret) {
            return Err(ConfigError::Validation(format!(
                "bot `{}`: `{webhook_secret_key}` must contain 1-256 characters matching [A-Za-z0-9_-]",
                bot.id
            )));
        }
        if let Some(token) = &bot.bot_token {
            let trimmed = token.trim();
            if trimmed.is_empty()
                || token.contains('/')
                || token.contains(|c: char| c.is_whitespace() || c == '?' || c == '#')
            {
                return Err(ConfigError::Validation(format!(
                    "bot `{}`: `{bot_token_key}` must not be empty or contain whitespace, '/', '?', or '#'",
                    bot.id
                )));
            }
        }
        if bot.rate_limit_per_minute == 0 {
            return Err(ConfigError::Validation(format!(
                "bot `{}`: `rate_limit_per_minute` must be at least 1",
                bot.id
            )));
        }
        if let Some(updates) = &bot.allowed_updates {
            for update_type in updates {
                if !is_valid_update_type_syntax(update_type) {
                    return Err(ConfigError::Validation(format!(
                        "bot `{}`: invalid update type in `allowed_updates`: `{update_type}` \
                         (must contain 1-64 characters matching [a-z0-9_])",
                        bot.id
                    )));
                }
            }
        }
        if let Some(burst) = bot.rate_limit_burst
            && (burst == 0 || burst > bot.rate_limit_per_minute)
        {
            return Err(ConfigError::Validation(format!(
                "bot `{}`: `rate_limit_burst` must be between 1 and `rate_limit_per_minute` ({})",
                bot.id, bot.rate_limit_per_minute
            )));
        }
        if let Some(global_limit) = bot.global_rate_limit_per_minute
            && global_limit == 0
        {
            return Err(ConfigError::Validation(format!(
                "bot `{}`: `global_rate_limit_per_minute` must be at least 1",
                bot.id
            )));
        }
        if let Some(timeout) = bot.delivery_timeout_secs
            && !(1..=300).contains(&timeout)
        {
            return Err(ConfigError::Validation(format!(
                "bot `{}`: `delivery_timeout_secs` must be between 1 and 300",
                bot.id
            )));
        }
        if let Some(concurrency) = bot.delivery_concurrency
            && !(1..=64).contains(&concurrency)
        {
            return Err(ConfigError::Validation(format!(
                "bot `{}`: `delivery_concurrency` must be between 1 and 64",
                bot.id
            )));
        }
        if let Some(max_pending) = bot.max_pending
            && max_pending == 0
        {
            return Err(ConfigError::Validation(format!(
                "bot `{}`: `max_pending` must be at least 1",
                bot.id
            )));
        }
        if let Some(secret) = &bot.downstream_secret
            && !is_valid_downstream_secret(secret)
        {
            return Err(ConfigError::Validation(format!(
                "bot `{}`: `{downstream_secret_key}` must contain 32-256 printable non-whitespace ASCII characters",
                bot.id
            )));
        }
    }

    if config.auto_register
        && config
            .public_url
            .as_ref()
            .map(|u| u.trim().is_empty())
            .unwrap_or(true)
    {
        return Err(ConfigError::Validation(
            "`public_url` is required when `auto_register` is true".to_owned(),
        ));
    }

    if let Some(public_url) = &config.public_url {
        let parsed = reqwest::Url::parse(public_url).map_err(|e| {
            ConfigError::Validation(format!("`public_url` is not a valid URL: {e}"))
        })?;
        if parsed.scheme() != "https" || !parsed.has_host() {
            return Err(ConfigError::Validation(
                "`public_url` scheme must be https and include a host".to_owned(),
            ));
        }
    }

    if config.outbox.max_attempts == 0 {
        return Err(ConfigError::Validation(
            "`outbox.max_attempts` must be at least 1".to_owned(),
        ));
    }

    if config.outbox.poll_interval_ms == 0 {
        return Err(ConfigError::Validation(
            "`outbox.poll_interval_ms` must be at least 1".to_owned(),
        ));
    }

    if !(1..=36500).contains(&config.outbox.delivered_retention_days) {
        return Err(ConfigError::Validation(
            "`outbox.delivered_retention_days` must be between 1 and 36500".to_owned(),
        ));
    }

    if config.outbox.max_pending == 0 {
        return Err(ConfigError::Validation(
            "`outbox.max_pending` must be at least 1".to_owned(),
        ));
    }

    if config.outbox.max_dead_letters == 0 {
        return Err(ConfigError::Validation(
            "`outbox.max_dead_letters` must be at least 1".to_owned(),
        ));
    }

    if !(1..=64).contains(&config.outbox.delivery_concurrency) {
        return Err(ConfigError::Validation(
            "`outbox.delivery_concurrency` must be between 1 and 64".to_owned(),
        ));
    }

    if !(1..=3600).contains(&config.outbox.in_flight_sweep_secs) {
        return Err(ConfigError::Validation(
            "`outbox.in_flight_sweep_secs` must be between 1 and 3600".to_owned(),
        ));
    }

    if !(1..=86_400).contains(&config.outbox.in_flight_max_age_secs) {
        return Err(ConfigError::Validation(
            "`outbox.in_flight_max_age_secs` must be between 1 and 86400".to_owned(),
        ));
    }
    if config.circuit_breaker.failure_threshold == 0 {
        return Err(ConfigError::Validation(
            "`circuit_breaker.failure_threshold` must be at least 1".to_owned(),
        ));
    }

    if config.circuit_breaker.cooldown_secs == 0 {
        return Err(ConfigError::Validation(
            "`circuit_breaker.cooldown_secs` must be at least 1".to_owned(),
        ));
    }

    if config.circuit_breaker.max_cooldown_secs < config.circuit_breaker.cooldown_secs {
        return Err(ConfigError::Validation(
            "`circuit_breaker.max_cooldown_secs` must be greater than or equal to `cooldown_secs`"
                .to_owned(),
        ));
    }

    if let Some(admin) = &config.admin {
        let admin_token_key = sources.admin_token;
        if admin.token.len() < 32 || !admin.token.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(ConfigError::Validation(format!(
                "`{admin_token_key}` must be at least 32 printable non-whitespace ASCII characters"
            )));
        }
        if let Some(admin_listen) = &admin.listen {
            let admin_addr = admin_listen.parse::<SocketAddr>().map_err(|e| {
                ConfigError::Validation(format!(
                    "`admin.listen` is not a valid socket address: {e}"
                ))
            })?;
            if admin_listen == &config.listen || admin_addr == top_addr {
                return Err(ConfigError::Validation(
                    "`admin.listen` must differ from top-level `listen`".to_owned(),
                ));
            }
        }
        if admin.tls.is_some() && admin.listen.is_none() {
            return Err(ConfigError::Validation(
                "`admin.tls` requires `admin.listen` to be set".to_owned(),
            ));
        }
        match &admin.tls {
            None | Some(AdminTlsConfig::Inherit(false)) => {}
            Some(AdminTlsConfig::Inherit(true)) => {
                if config.tls.is_none() {
                    return Err(ConfigError::Validation(
                        "`admin.tls = true` requires top-level `[tls]` to be configured".to_owned(),
                    ));
                }
            }
            Some(AdminTlsConfig::Custom(admin_tls)) => {
                validate_tls_files("admin.tls", admin_tls)?;
            }
        }
    }

    if let Some(otel) = &config.otel {
        let parsed = reqwest::Url::parse(&otel.endpoint).map_err(|e| {
            ConfigError::Validation(format!("`otel.endpoint` is not a valid URL: {e}"))
        })?;
        if !matches!(parsed.scheme(), "http" | "https") || !parsed.has_host() {
            return Err(ConfigError::Validation(
                "`otel.endpoint` scheme must be http or https and include a host".to_owned(),
            ));
        }
    }

    if let Some(tls) = &config.tls {
        validate_tls_files("tls", tls)?;
    }

    crate::ingress::IngressPolicy::from_config(&config.ingress)?;

    Ok(())
}

fn validate_tls_files(prefix: &str, tls: &TlsConfig) -> Result<(), ConfigError> {
    for (field, path) in [
        ("cert_path", tls.cert_path.as_str()),
        ("key_path", tls.key_path.as_str()),
    ] {
        let name = format!("{prefix}.{field}");
        if path.trim().is_empty() {
            return Err(ConfigError::Validation(format!(
                "`{name}` must not be empty"
            )));
        }
        if !Path::new(path).is_file() {
            return Err(ConfigError::Validation(format!(
                "`{name}`: file not found: {path}"
            )));
        }
    }
    Ok(())
}

fn is_valid_bot_id(id: &str) -> bool {
    (1..=64).contains(&id.len())
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

fn is_valid_webhook_secret(secret: &str) -> bool {
    (1..=256).contains(&secret.len())
        && secret
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

fn is_valid_downstream_secret(secret: &str) -> bool {
    (32..=256).contains(&secret.len()) && secret.bytes().all(|b| b.is_ascii_graphic())
}

/// Known Telegram Update types per Bot API 10.3 specification.
const KNOWN_UPDATE_TYPES: &[&str] = &[
    "message",
    "edited_message",
    "channel_post",
    "edited_channel_post",
    "business_connection",
    "business_message",
    "edited_business_message",
    "deleted_business_messages",
    "message_reaction",
    "message_reaction_count",
    "inline_query",
    "chosen_inline_result",
    "callback_query",
    "shipping_query",
    "pre_checkout_query",
    "purchased_paid_media",
    "poll",
    "poll_answer",
    "my_chat_member",
    "chat_member",
    "chat_join_request",
    "chat_boost",
    "removed_chat_boost",
];

impl Config {
    /// Resolve the effective TLS configuration for a dedicated `admin.listen`
    /// listener.
    ///
    /// Returns `None` when `[admin]` or `admin.listen` is unset, when
    /// `admin.tls = false`, or when `admin.tls` is omitted and top-level
    /// `[tls]` is not configured.
    pub fn admin_tls(&self) -> Option<&TlsConfig> {
        let admin = self.admin.as_ref()?;
        admin.listen.as_ref()?;
        admin.resolve_tls(self.tls.as_ref())
    }

    /// Returns `(bot_id, update_type)` pairs for any `allowed_updates` entries
    /// not in [`KNOWN_UPDATE_TYPES`]. Intended to be logged once a `tracing`
    /// subscriber has been initialized.
    pub fn unknown_allowed_updates(&self) -> Vec<(&str, &str)> {
        let mut unknown = Vec::new();
        for bot in &self.bots {
            if let Some(updates) = &bot.allowed_updates {
                for update_type in updates {
                    if !KNOWN_UPDATE_TYPES.contains(&update_type.as_str()) {
                        unknown.push((bot.id.as_str(), update_type.as_str()));
                    }
                }
            }
        }
        unknown
    }
}

fn is_valid_update_type_syntax(update_type: &str) -> bool {
    (1..=64).contains(&update_type.len())
        && update_type
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_toml() -> &'static str {
        r#"
listen = "127.0.0.1:8080"

[[bots]]
id = "demo"
downstream_url = "http://127.0.0.1:8081/webhook"
webhook_secret = "s3cret"
rate_limit_per_minute = 30
"#
    }

    #[test]
    fn parses_valid_config() {
        let config: Config = toml::from_str(valid_toml()).unwrap();
        validate(&config).unwrap();
        assert_eq!(config.bots.len(), 1);
        assert_eq!(config.bots[0].id, "demo");
        assert_eq!(config.bots[0].allowed_updates, None);
        assert_eq!(config.outbox.max_pending, 10_000);
        assert_eq!(config.outbox.poll_interval_ms, 1000);
        assert_eq!(config.outbox.delivered_retention_days, 7);
        assert_eq!(config.outbox.delivery_concurrency, 1);
        assert_eq!(config.outbox.in_flight_sweep_secs, 60);
        assert_eq!(config.outbox.in_flight_max_age_secs, 600);
    }

    #[test]
    fn rejects_unknown_config_fields() {
        let cases = [
            (
                "listne",
                format!("listne = \"127.0.0.1:8080\"\n{}", valid_toml()),
            ),
            (
                "rate_limt_per_minute",
                format!("{}\nrate_limt_per_minute = 10\n", valid_toml()),
            ),
            (
                "max_atempts",
                format!("{}\n[outbox]\nmax_atempts = 5\n", valid_toml()),
            ),
            (
                "extra",
                format!(
                    "{}\n[tls]\ncert_path = \"a\"\nkey_path = \"b\"\nextra = 1\n",
                    valid_toml()
                ),
            ),
            (
                "cooldwn_secs",
                format!("{}\n[circuit_breaker]\ncooldwn_secs = 30\n", valid_toml()),
            ),
            (
                "listne",
                format!(
                    "{}\n[admin]\ntoken = \"12345678901234567890123456789012\"\nlistne = \"127.0.0.1:9090\"\n",
                    valid_toml()
                ),
            ),
            (
                "servic_name",
                format!(
                    "{}\n[otel]\nendpoint = \"http://localhost:4318\"\nservic_name = \"gw\"\n",
                    valid_toml()
                ),
            ),
            (
                "allow_cidr",
                format!(
                    "{}\n[ingress]\nallow_cidr = [\"127.0.0.1/32\"]\n",
                    valid_toml()
                ),
            ),
            (
                "trusted_proxy_cidr",
                format!(
                    "{}\n[ingress]\ntrusted_proxy_cidr = [\"127.0.0.1/32\"]\n",
                    valid_toml()
                ),
            ),
            (
                "proxy_headr",
                format!("{}\n[ingress]\nproxy_headr = \"x-real-ip\"\n", valid_toml()),
            ),
        ];

        for (field, toml_text) in cases {
            let err = load_from_str(&toml_text)
                .expect_err(&format!("expected unknown field `{field}` to fail"));
            assert!(
                matches!(&err, ConfigError::Parse(msg) if msg.contains(&format!("unknown field `{field}`"))),
                "unexpected error for `{field}`: {err}"
            );
        }
    }

    #[test]
    fn parses_allowed_updates_config() {
        let toml_str = r#"
listen = "127.0.0.1:8080"

[[bots]]
id = "demo"
downstream_url = "http://127.0.0.1:8081/webhook"
webhook_secret = "s3cret"
allowed_updates = ["message", "chat_member"]
"#;
        let config: Config = toml::from_str(toml_str).unwrap();
        validate(&config).unwrap();
        assert_eq!(
            config.bots[0].allowed_updates,
            Some(vec!["message".to_owned(), "chat_member".to_owned()])
        );
        assert!(config.unknown_allowed_updates().is_empty());
    }

    #[test]
    fn accepts_unknown_future_allowed_updates_with_valid_syntax() {
        let toml_str = r#"
listen = "127.0.0.1:8080"

[[bots]]
id = "demo"
downstream_url = "http://127.0.0.1:8081/webhook"
webhook_secret = "s3cret"
allowed_updates = ["message", "future_telegram_event_2"]
"#;
        let config: Config = toml::from_str(toml_str).unwrap();
        validate(&config).unwrap();
        assert_eq!(
            config.bots[0].allowed_updates,
            Some(vec![
                "message".to_owned(),
                "future_telegram_event_2".to_owned()
            ])
        );
        assert_eq!(
            config.unknown_allowed_updates(),
            vec![("demo", "future_telegram_event_2")]
        );
    }

    #[test]
    fn rejects_invalid_allowed_updates() {
        let toml_str = r#"
listen = "127.0.0.1:8080"

[[bots]]
id = "demo"
downstream_url = "http://127.0.0.1:8081/webhook"
webhook_secret = "s3cret"
allowed_updates = ["BadUpdateType"]
"#;
        let config: Config = toml::from_str(toml_str).unwrap();
        let err = validate(&config).unwrap_err();
        assert!(matches!(err, ConfigError::Validation(msg) if msg.contains("invalid update type")));

        let toml_whitespace = toml_str.replace("BadUpdateType", " chat_member");
        let config_ws: Config = toml::from_str(&toml_whitespace).unwrap();
        let err_ws = validate(&config_ws).unwrap_err();
        assert!(
            matches!(err_ws, ConfigError::Validation(msg) if msg.contains("invalid update type"))
        );

        let toml_empty = toml_str.replace("BadUpdateType", "");
        let config_empty: Config = toml::from_str(&toml_empty).unwrap();
        let err_empty = validate(&config_empty).unwrap_err();
        assert!(
            matches!(err_empty, ConfigError::Validation(msg) if msg.contains("invalid update type"))
        );
    }

    #[test]
    fn rejects_duplicate_bot_ids() {
        let text = valid_toml().to_owned()
            + r#"
[[bots]]
id = "demo"
downstream_url = "http://127.0.0.1:8082/webhook"
webhook_secret = "other"
"#;
        let config: Config = toml::from_str(&text).unwrap();
        assert!(validate(&config).is_err());
    }

    #[test]
    fn rejects_empty_bots() {
        let config: Config = toml::from_str(r#"listen = "127.0.0.1:8080""#).unwrap();
        assert!(validate(&config).is_err());
    }

    #[test]
    fn validates_bot_id() {
        // success case
        let text = valid_toml().replace(r#"id = "demo""#, r#"id = "bot_123-abc""#);
        let config: Config = toml::from_str(&text).unwrap();
        validate(&config).unwrap();

        // failure: empty
        let text = valid_toml().replace(r#"id = "demo""#, r#"id = """#);
        let config: Config = toml::from_str(&text).unwrap();
        assert!(validate(&config).is_err());

        // failure: invalid char
        let text = valid_toml().replace(r#"id = "demo""#, r#"id = "demo@bot""#);
        let config: Config = toml::from_str(&text).unwrap();
        assert!(validate(&config).is_err());

        // failure: too long (>64 chars)
        let long_id = "a".repeat(65);
        let text = valid_toml().replace(r#"id = "demo""#, &format!(r#"id = "{long_id}""#));
        let config: Config = toml::from_str(&text).unwrap();
        assert!(validate(&config).is_err());
    }

    #[test]
    fn validates_webhook_secret() {
        // success
        let valid_secret = "a".repeat(256);
        let text = valid_toml().replace(
            r#"webhook_secret = "s3cret""#,
            &format!(r#"webhook_secret = "{valid_secret}""#),
        );
        let config: Config = toml::from_str(&text).unwrap();
        validate(&config).unwrap();

        // failure: empty
        let text = valid_toml().replace(r#"webhook_secret = "s3cret""#, r#"webhook_secret = """#);
        let config: Config = toml::from_str(&text).unwrap();
        assert!(validate(&config).is_err());

        // failure: invalid char
        let text = valid_toml().replace(
            r#"webhook_secret = "s3cret""#,
            r#"webhook_secret = "bad secret!""#,
        );
        let config: Config = toml::from_str(&text).unwrap();
        assert!(validate(&config).is_err());

        // failure: >256 chars
        let too_long = "a".repeat(257);
        let text = valid_toml().replace(
            r#"webhook_secret = "s3cret""#,
            &format!(r#"webhook_secret = "{too_long}""#),
        );
        let config: Config = toml::from_str(&text).unwrap();
        assert!(validate(&config).is_err());
    }

    #[test]
    fn validates_downstream_url() {
        // success with https
        let text = valid_toml().replace(
            "http://127.0.0.1:8081/webhook",
            "https://internal.example.com:8443/webhook",
        );
        let config: Config = toml::from_str(&text).unwrap();
        validate(&config).unwrap();

        // failure: bad scheme (ftp)
        let text = valid_toml().replace(
            "http://127.0.0.1:8081/webhook",
            "ftp://127.0.0.1:8081/webhook",
        );
        let config: Config = toml::from_str(&text).unwrap();
        assert!(validate(&config).is_err());

        // failure: bad scheme (file)
        let text = valid_toml().replace("http://127.0.0.1:8081/webhook", "file:///tmp/socket");
        let config: Config = toml::from_str(&text).unwrap();
        assert!(validate(&config).is_err());

        // failure: no host
        let text = valid_toml().replace("http://127.0.0.1:8081/webhook", "http://");
        let config: Config = toml::from_str(&text).unwrap();
        assert!(validate(&config).is_err());
    }

    #[test]
    fn validates_public_url() {
        // success
        let text = format!("public_url = \"https://gw.example.com\"\n{}", valid_toml());
        let config: Config = toml::from_str(&text).unwrap();
        validate(&config).unwrap();

        // failure: http scheme
        let text = format!("public_url = \"http://gw.example.com\"\n{}", valid_toml());
        let config: Config = toml::from_str(&text).unwrap();
        assert!(validate(&config).is_err());

        // failure: not a url
        let text = format!("public_url = \"not-a-url\"\n{}", valid_toml());
        let config: Config = toml::from_str(&text).unwrap();
        assert!(validate(&config).is_err());
    }

    #[test]
    fn rejects_auto_register_without_public_url() {
        let text = "auto_register = true\n".to_owned() + valid_toml();
        let config: Config = toml::from_str(&text).unwrap();
        assert!(validate(&config).is_err());
    }

    #[test]
    fn accepts_auto_register_with_public_url() {
        let text = "auto_register = true\npublic_url = \"https://gw.example.com\"\n".to_owned()
            + valid_toml();
        let config: Config = toml::from_str(&text).unwrap();
        validate(&config).unwrap();
    }

    #[test]
    fn validates_bot_token() {
        // success
        let text = format!(
            "{}\nbot_token = \"123456:ABC-DEF1234ghIkl-zyx57W2v1u123ew11\"\n",
            valid_toml()
        );
        let config: Config = toml::from_str(&text).unwrap();
        validate(&config).unwrap();

        // failure: empty
        let text = format!("{}\nbot_token = \"\"\n", valid_toml());
        let config: Config = toml::from_str(&text).unwrap();
        assert!(validate(&config).is_err());

        // failure: contains slash
        let text = format!("{}\nbot_token = \"123/token\"\n", valid_toml());
        let config: Config = toml::from_str(&text).unwrap();
        assert!(validate(&config).is_err());

        // failure: contains whitespace
        let text = format!("{}\nbot_token = \"123 token\"\n", valid_toml());
        let config: Config = toml::from_str(&text).unwrap();
        assert!(validate(&config).is_err());

        // failure: contains query / fragment
        let text = format!("{}\nbot_token = \"123?token\"\n", valid_toml());
        let config: Config = toml::from_str(&text).unwrap();
        assert!(validate(&config).is_err());

        let text = format!("{}\nbot_token = \"123#token\"\n", valid_toml());
        let config: Config = toml::from_str(&text).unwrap();
        assert!(validate(&config).is_err());
    }

    #[test]
    fn validates_outbox_poll_interval_ms() {
        // success
        let text = format!("{}\n[outbox]\npoll_interval_ms = 500\n", valid_toml());
        let config: Config = toml::from_str(&text).unwrap();
        validate(&config).unwrap();

        // failure: 0
        let text = format!("{}\n[outbox]\npoll_interval_ms = 0\n", valid_toml());
        let config: Config = toml::from_str(&text).unwrap();
        assert!(validate(&config).is_err());
    }

    #[test]
    fn validates_outbox_delivered_retention_days() {
        // success
        let text = format!(
            "{}\n[outbox]\ndelivered_retention_days = 30\n",
            valid_toml()
        );
        let config: Config = toml::from_str(&text).unwrap();
        validate(&config).unwrap();

        // failure: 0
        let text = format!("{}\n[outbox]\ndelivered_retention_days = 0\n", valid_toml());
        let config: Config = toml::from_str(&text).unwrap();
        assert!(validate(&config).is_err());

        // failure: >36500
        let text = format!(
            "{}\n[outbox]\ndelivered_retention_days = 40000\n",
            valid_toml()
        );
        let config: Config = toml::from_str(&text).unwrap();
        assert!(validate(&config).is_err());
    }

    #[test]
    fn validates_outbox_max_dead_letters() {
        let text = format!("{}\n[outbox]\nmax_dead_letters = 50\n", valid_toml());
        let config: Config = toml::from_str(&text).unwrap();
        validate(&config).unwrap();
        assert_eq!(config.outbox.max_dead_letters, 50);

        let text = format!("{}\n[outbox]\nmax_dead_letters = 0\n", valid_toml());
        let config: Config = toml::from_str(&text).unwrap();
        assert!(validate(&config).is_err());
    }

    #[test]
    fn validates_outbox_delivery_concurrency() {
        let text = format!("{}\n[outbox]\ndelivery_concurrency = 8\n", valid_toml());
        let config: Config = toml::from_str(&text).unwrap();
        validate(&config).unwrap();
        assert_eq!(config.outbox.delivery_concurrency, 8);

        let text = format!("{}\n[outbox]\ndelivery_concurrency = 0\n", valid_toml());
        let config: Config = toml::from_str(&text).unwrap();
        assert!(validate(&config).is_err());

        let text = format!("{}\n[outbox]\ndelivery_concurrency = 65\n", valid_toml());
        let config: Config = toml::from_str(&text).unwrap();
        assert!(validate(&config).is_err());
    }

    #[test]
    fn validates_outbox_in_flight_sweep_secs() {
        let text = format!("{}\n[outbox]\nin_flight_sweep_secs = 300\n", valid_toml());
        let config: Config = toml::from_str(&text).unwrap();
        validate(&config).unwrap();
        assert_eq!(config.outbox.in_flight_sweep_secs, 300);

        let text = format!("{}\n[outbox]\nin_flight_sweep_secs = 0\n", valid_toml());
        let config: Config = toml::from_str(&text).unwrap();
        assert!(validate(&config).is_err());

        let text = format!("{}\n[outbox]\nin_flight_sweep_secs = 3601\n", valid_toml());
        let config: Config = toml::from_str(&text).unwrap();
        assert!(validate(&config).is_err());
    }

    #[test]
    fn validates_outbox_in_flight_max_age_secs() {
        let text = format!(
            "{}\n[outbox]\nin_flight_max_age_secs = 1200\n",
            valid_toml()
        );
        let config: Config = toml::from_str(&text).unwrap();
        validate(&config).unwrap();
        assert_eq!(config.outbox.in_flight_max_age_secs, 1200);

        let text = format!("{}\n[outbox]\nin_flight_max_age_secs = 0\n", valid_toml());
        let config: Config = toml::from_str(&text).unwrap();
        assert!(validate(&config).is_err());

        let text = format!(
            "{}\n[outbox]\nin_flight_max_age_secs = 86401\n",
            valid_toml()
        );
        let config: Config = toml::from_str(&text).unwrap();
        assert!(validate(&config).is_err());
    }

    #[test]
    fn validates_outbox_max_pending() {
        // success
        let text = format!("{}\n[outbox]\nmax_pending = 500\n", valid_toml());
        let config: Config = toml::from_str(&text).unwrap();
        validate(&config).unwrap();

        // failure: 0
        let text = format!("{}\n[outbox]\nmax_pending = 0\n", valid_toml());
        let config: Config = toml::from_str(&text).unwrap();
        assert!(validate(&config).is_err());
    }

    #[test]
    fn validates_circuit_breaker_cooldowns() {
        // success
        let text = format!(
            "{}\n[circuit_breaker]\ncooldown_secs = 10\nmax_cooldown_secs = 60\n",
            valid_toml()
        );
        let config: Config = toml::from_str(&text).unwrap();
        validate(&config).unwrap();

        // failure: max < cooldown
        let text = format!(
            "{}\n[circuit_breaker]\ncooldown_secs = 60\nmax_cooldown_secs = 10\n",
            valid_toml()
        );
        let config: Config = toml::from_str(&text).unwrap();
        assert!(validate(&config).is_err());
    }

    #[test]
    fn validates_admin_token_length() {
        // success: >= 32 chars
        let text = format!(
            "{}\n[admin]\ntoken = \"12345678901234567890123456789012\"\n",
            valid_toml()
        );
        let config: Config = toml::from_str(&text).unwrap();
        validate(&config).unwrap();

        // failure: < 32 chars
        let text = format!("{}\n[admin]\ntoken = \"short-token\"\n", valid_toml());
        let config: Config = toml::from_str(&text).unwrap();
        assert!(validate(&config).is_err());

        // failure: whitespace-only or contains whitespace
        let spaces = " ".repeat(32);
        let text = format!("{}\n[admin]\ntoken = \"{spaces}\"\n", valid_toml());
        let config: Config = toml::from_str(&text).unwrap();
        assert!(validate(&config).is_err());

        let text = format!(
            "{}\n[admin]\ntoken = \"1234567890123456 890123456789012\"\n",
            valid_toml()
        );
        let config: Config = toml::from_str(&text).unwrap();
        assert!(validate(&config).is_err());
    }

    #[test]
    fn validates_admin_listen() {
        // success: different from top-level listen
        let text = format!(
            "{}\n[admin]\ntoken = \"12345678901234567890123456789012\"\nlisten = \"127.0.0.1:9090\"\n",
            valid_toml()
        );
        let config: Config = toml::from_str(&text).unwrap();
        validate(&config).unwrap();

        // failure: same as top-level listen
        let text = format!(
            "{}\n[admin]\ntoken = \"12345678901234567890123456789012\"\nlisten = \"127.0.0.1:8080\"\n",
            valid_toml()
        );
        let config: Config = toml::from_str(&text).unwrap();
        assert!(validate(&config).is_err());

        // failure: invalid socket address
        let text = format!(
            "{}\n[admin]\ntoken = \"12345678901234567890123456789012\"\nlisten = \"not-a-socket-addr\"\n",
            valid_toml()
        );
        let config: Config = toml::from_str(&text).unwrap();
        assert!(validate(&config).is_err());
    }

    #[test]
    fn validates_otel_endpoint() {
        // success: http / https
        let text = format!(
            "{}\n[otel]\nendpoint = \"http://localhost:4318\"\n",
            valid_toml()
        );
        let config: Config = toml::from_str(&text).unwrap();
        validate(&config).unwrap();

        // failure: grpc or bad scheme
        let text = format!(
            "{}\n[otel]\nendpoint = \"grpc://localhost:4317\"\n",
            valid_toml()
        );
        let config: Config = toml::from_str(&text).unwrap();
        assert!(validate(&config).is_err());
    }

    #[test]
    fn rejects_tls_with_missing_files() {
        let text = valid_toml().to_owned()
            + r#"
[tls]
cert_path = "/nonexistent/cert.pem"
key_path = "/nonexistent/key.pem"
"#;
        let config: Config = toml::from_str(&text).unwrap();
        assert!(matches!(validate(&config), Err(ConfigError::Validation(_))));
    }

    #[test]
    fn accepts_tls_section_when_files_exist() {
        let dir = tempfile::tempdir().unwrap();
        let cert = dir.path().join("cert.pem");
        let key = dir.path().join("key.pem");
        std::fs::write(&cert, "pem").unwrap();
        std::fs::write(&key, "pem").unwrap();
        let text = format!(
            "{}\n[tls]\ncert_path = \"{}\"\nkey_path = \"{}\"\n",
            valid_toml(),
            cert.display(),
            key.display()
        );
        let config: Config = toml::from_str(&text).unwrap();
        validate(&config).unwrap();
        assert!(config.tls.is_some());
    }

    #[test]
    fn secrets_redacted_in_debug() {
        let text = r#"
listen = "127.0.0.1:8080"

[admin]
token = "admin-secret-token-value-must-be-32-chars-long"

[[bots]]
id = "demo"
bot_token = "bot-secret-token-value-12345"
downstream_url = "http://bot-user:bot-pass@127.0.0.1:8081/webhook?secret=query-secret"
webhook_secret = "webhook-secret-value-12345"
downstream_secret = "downstream-hmac-secret-value-98765"
"#;
        let config: Config = toml::from_str(text).unwrap();
        validate(&config).unwrap();
        let debug = format!("{config:?}");
        assert!(!debug.contains("admin-secret-token-value-must-be-32-chars-long"));
        assert!(!debug.contains("bot-secret-token-value-12345"));
        assert!(!debug.contains("webhook-secret-value-12345"));
        assert!(!debug.contains("downstream-hmac-secret-value-98765"));
        assert!(!debug.contains("bot-user"));
        assert!(!debug.contains("bot-pass"));
        assert!(!debug.contains("query-secret"));
        assert!(debug.contains("http://127.0.0.1:8081/[REDACTED]"));
        assert!(debug.contains("[REDACTED]"));
    }

    fn dummy_pem_pair(dir: &tempfile::TempDir, name: &str) -> (String, String) {
        let cert = dir.path().join(format!("{name}-cert.pem"));
        let key = dir.path().join(format!("{name}-key.pem"));
        std::fs::write(&cert, "pem").unwrap();
        std::fs::write(&key, "pem").unwrap();
        (cert.display().to_string(), key.display().to_string())
    }

    #[test]
    fn admin_tls_omitted_inherits_top_level_tls() {
        let dir = tempfile::tempdir().unwrap();
        let (cert, key) = dummy_pem_pair(&dir, "main");

        // Without top-level [tls]
        let no_tls = format!(
            "{}\n[admin]\ntoken = \"12345678901234567890123456789012\"\nlisten = \"127.0.0.1:9090\"\n",
            valid_toml()
        );
        let cfg = load_from_str(&no_tls).unwrap();
        assert_eq!(cfg.admin_tls(), None);

        // With top-level [tls]
        let with_tls = format!("{no_tls}\n[tls]\ncert_path = \"{cert}\"\nkey_path = \"{key}\"\n");
        let cfg = load_from_str(&with_tls).unwrap();
        assert_eq!(
            cfg.admin_tls(),
            Some(&TlsConfig {
                cert_path: cert,
                key_path: key,
            })
        );
    }

    #[test]
    fn admin_tls_false_disables_tls_even_with_top_level_tls() {
        let dir = tempfile::tempdir().unwrap();
        let (cert, key) = dummy_pem_pair(&dir, "main");
        let text = format!(
            "{}\n[tls]\ncert_path = \"{cert}\"\nkey_path = \"{key}\"\n\n[admin]\ntoken = \"12345678901234567890123456789012\"\nlisten = \"127.0.0.1:9090\"\ntls = false\n",
            valid_toml()
        );
        let cfg = load_from_str(&text).unwrap();
        assert_eq!(
            cfg.admin.as_ref().unwrap().tls,
            Some(AdminTlsConfig::Inherit(false))
        );
        assert!(cfg.tls.is_some());
        assert_eq!(cfg.admin_tls(), None);

        // Debug includes tls and still redacts token
        let debug = format!("{:?}", cfg.admin.as_ref().unwrap());
        assert!(debug.contains("Inherit(false)"));
        assert!(!debug.contains("12345678901234567890123456789012"));
        assert!(debug.contains("[REDACTED]"));
    }

    #[test]
    fn admin_tls_true_requires_top_level_tls() {
        // Without top-level [tls]: fails validation
        let without_tls = format!(
            "{}\n[admin]\ntoken = \"12345678901234567890123456789012\"\nlisten = \"127.0.0.1:9090\"\ntls = true\n",
            valid_toml()
        );
        let err = load_from_str(&without_tls).unwrap_err();
        assert!(
            matches!(&err, ConfigError::Validation(msg) if msg.contains("`admin.tls = true` requires top-level `[tls]` to be configured")),
            "unexpected error: {err}"
        );

        // With top-level [tls]: succeeds and resolves to top-level [tls]
        let dir = tempfile::tempdir().unwrap();
        let (cert, key) = dummy_pem_pair(&dir, "main");
        let with_tls =
            format!("{without_tls}\n[tls]\ncert_path = \"{cert}\"\nkey_path = \"{key}\"\n");
        let cfg = load_from_str(&with_tls).unwrap();
        assert_eq!(
            cfg.admin.as_ref().unwrap().tls,
            Some(AdminTlsConfig::Inherit(true))
        );
        assert_eq!(
            cfg.admin_tls(),
            Some(&TlsConfig {
                cert_path: cert,
                key_path: key,
            })
        );
    }

    #[test]
    fn admin_tls_custom_cert_works_with_and_without_top_level_tls() {
        let dir = tempfile::tempdir().unwrap();
        let (main_cert, main_key) = dummy_pem_pair(&dir, "main");
        let (admin_cert, admin_key) = dummy_pem_pair(&dir, "admin");

        // Without top-level [tls]
        let admin_only = format!(
            "{}\n[admin]\ntoken = \"12345678901234567890123456789012\"\nlisten = \"127.0.0.1:9090\"\n[admin.tls]\ncert_path = \"{admin_cert}\"\nkey_path = \"{admin_key}\"\n",
            valid_toml()
        );
        let cfg = load_from_str(&admin_only).unwrap();
        assert!(cfg.tls.is_none());
        assert_eq!(
            cfg.admin_tls(),
            Some(&TlsConfig {
                cert_path: admin_cert.clone(),
                key_path: admin_key.clone(),
            })
        );

        // With distinct top-level [tls]
        let both = format!(
            "{admin_only}\n[tls]\ncert_path = \"{main_cert}\"\nkey_path = \"{main_key}\"\n"
        );
        let cfg = load_from_str(&both).unwrap();
        assert_eq!(
            cfg.tls,
            Some(TlsConfig {
                cert_path: main_cert,
                key_path: main_key,
            })
        );
        assert_eq!(
            cfg.admin_tls(),
            Some(&TlsConfig {
                cert_path: admin_cert,
                key_path: admin_key,
            })
        );
    }

    #[test]
    fn admin_tls_custom_rejects_missing_or_empty_files_and_unknown_fields() {
        // Missing files
        let missing = format!(
            "{}\n[admin]\ntoken = \"12345678901234567890123456789012\"\nlisten = \"127.0.0.1:9090\"\n[admin.tls]\ncert_path = \"/nonexistent/admin-cert.pem\"\nkey_path = \"/nonexistent/admin-key.pem\"\n",
            valid_toml()
        );
        let err = load_from_str(&missing).unwrap_err();
        assert!(
            matches!(&err, ConfigError::Validation(msg) if msg.contains("admin.tls.cert_path")),
            "unexpected error: {err}"
        );

        // Empty cert_path
        let empty = format!(
            "{}\n[admin]\ntoken = \"12345678901234567890123456789012\"\nlisten = \"127.0.0.1:9090\"\n[admin.tls]\ncert_path = \"\"\nkey_path = \"/nonexistent/admin-key.pem\"\n",
            valid_toml()
        );
        let err = load_from_str(&empty).unwrap_err();
        assert!(
            matches!(&err, ConfigError::Validation(msg) if msg.contains("`admin.tls.cert_path` must not be empty")),
            "unexpected error: {err}"
        );

        // Unknown field under [admin.tls] preserves exact serde field-level error
        let unknown = format!(
            "{}\n[admin]\ntoken = \"12345678901234567890123456789012\"\nlisten = \"127.0.0.1:9090\"\n[admin.tls]\ncert_paht = \"a\"\nkey_path = \"b\"\n",
            valid_toml()
        );
        let err = load_from_str(&unknown).unwrap_err();
        assert!(
            matches!(&err, ConfigError::Parse(msg) if msg.contains("unknown field `cert_paht`")),
            "expected field-level unknown field error for [admin.tls], got: {err}"
        );

        // Missing required field under [admin.tls]
        let missing_key = format!(
            "{}\n[admin]\ntoken = \"12345678901234567890123456789012\"\nlisten = \"127.0.0.1:9090\"\n[admin.tls]\ncert_path = \"a\"\n",
            valid_toml()
        );
        let err = load_from_str(&missing_key).unwrap_err();
        assert!(
            matches!(&err, ConfigError::Parse(msg) if msg.contains("missing field `key_path`")),
            "expected missing field error for [admin.tls], got: {err}"
        );

        // Wrong type for admin.tls
        let wrong_type = format!(
            "{}\n[admin]\ntoken = \"12345678901234567890123456789012\"\nlisten = \"127.0.0.1:9090\"\ntls = \"yes\"\n",
            valid_toml()
        );
        let err = load_from_str(&wrong_type).unwrap_err();
        assert!(
            matches!(&err, ConfigError::Parse(msg) if msg.contains("a boolean or a TLS table")),
            "expected expecting-message error for admin.tls wrong type, got: {err}"
        );
    }

    #[test]
    fn admin_tls_requires_admin_listen() {
        let dir = tempfile::tempdir().unwrap();
        let (cert, key) = dummy_pem_pair(&dir, "admin");

        for (label, snippet) in [
            ("tls = false", "tls = false\n".to_owned()),
            (
                "tls = true",
                format!("tls = true\n[tls]\ncert_path = \"{cert}\"\nkey_path = \"{key}\"\n"),
            ),
            (
                "[admin.tls]",
                format!("[admin.tls]\ncert_path = \"{cert}\"\nkey_path = \"{key}\"\n"),
            ),
        ] {
            let text = format!(
                "{}\n[admin]\ntoken = \"12345678901234567890123456789012\"\n{snippet}",
                valid_toml()
            );
            let err = load_from_str(&text)
                .expect_err(&format!("expected {label} without admin.listen to fail"));
            assert!(
                matches!(&err, ConfigError::Validation(msg) if msg.contains("`admin.tls` requires `admin.listen` to be set")),
                "unexpected error for {label}: {err}"
            );
        }
    }

    #[test]
    fn parses_admin_metrics_default_and_explicit() {
        let default_text = format!(
            "{}\n[admin]\ntoken = \"12345678901234567890123456789012\"\n",
            valid_toml()
        );
        let cfg = load_from_str(&default_text).unwrap();
        assert!(
            !cfg.admin.unwrap().metrics,
            "admin.metrics defaults to false"
        );

        let enabled_text = format!(
            "{}\n[admin]\ntoken = \"12345678901234567890123456789012\"\nmetrics = true\n",
            valid_toml()
        );
        let cfg = load_from_str(&enabled_text).unwrap();
        assert!(cfg.admin.unwrap().metrics);

        let disabled_text = format!(
            "{}\n[admin]\ntoken = \"12345678901234567890123456789012\"\nmetrics = false\n",
            valid_toml()
        );
        let cfg = load_from_str(&disabled_text).unwrap();
        assert!(!cfg.admin.unwrap().metrics);

        let typo_text = format!(
            "{}\n[admin]\ntoken = \"12345678901234567890123456789012\"\nmetric = true\n",
            valid_toml()
        );
        let err = load_from_str(&typo_text).expect_err("unknown field in [admin] must fail");
        assert!(
            matches!(&err, ConfigError::Parse(msg) if msg.contains("unknown field `metric`")),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn parses_valid_per_bot_overrides() {
        let secret = "hmac-key!@#12345678901234567890123456";
        let text = format!(
            "{}\nrate_limit_burst = 5\nglobal_rate_limit_per_minute = 120\n\
             delivery_timeout_secs = 45\ndelivery_concurrency = 8\nmax_pending = 500\n\
             downstream_secret = \"{secret}\"\n",
            valid_toml()
        );
        let config = load_from_str(&text).unwrap();
        let bot = &config.bots[0];
        assert_eq!(bot.rate_limit_burst, Some(5));
        assert_eq!(bot.global_rate_limit_per_minute, Some(120));
        assert_eq!(bot.delivery_timeout_secs, Some(45));
        assert_eq!(bot.delivery_concurrency, Some(8));
        assert_eq!(bot.max_pending, Some(500));
        assert_eq!(bot.downstream_secret.as_deref(), Some(secret));
    }

    #[test]
    fn validates_bot_delivery_timeout_secs() {
        for ok in [1, 25, 300] {
            let text = format!("{}\ndelivery_timeout_secs = {ok}\n", valid_toml());
            load_from_str(&text).unwrap();
        }
        for bad in [0, 301] {
            let text = format!("{}\ndelivery_timeout_secs = {bad}\n", valid_toml());
            assert!(
                matches!(load_from_str(&text), Err(ConfigError::Validation(msg)) if msg.contains("delivery_timeout_secs")),
                "expected delivery_timeout_secs={bad} to fail"
            );
        }
    }

    #[test]
    fn validates_bot_delivery_concurrency() {
        for ok in [1, 64] {
            let text = format!("{}\ndelivery_concurrency = {ok}\n", valid_toml());
            load_from_str(&text).unwrap();
        }
        for bad in [0, 65] {
            let text = format!("{}\ndelivery_concurrency = {bad}\n", valid_toml());
            assert!(
                matches!(load_from_str(&text), Err(ConfigError::Validation(msg)) if msg.contains("delivery_concurrency")),
                "expected delivery_concurrency={bad} to fail"
            );
        }
    }

    #[test]
    fn validates_bot_max_pending() {
        let ok = format!("{}\nmax_pending = 1\n", valid_toml());
        load_from_str(&ok).unwrap();

        let bad = format!("{}\nmax_pending = 0\n", valid_toml());
        assert!(
            matches!(load_from_str(&bad), Err(ConfigError::Validation(msg)) if msg.contains("max_pending"))
        );
    }

    #[test]
    fn validates_bot_rate_limit_burst_and_global_limit() {
        // valid_toml() has rate_limit_per_minute = 30.
        // Lower bound (1) and upper bound (== rate_limit_per_minute) both pass.
        for ok_burst in [1, 30] {
            let ok = format!(
                "{}\nrate_limit_burst = {ok_burst}\nglobal_rate_limit_per_minute = 1\n",
                valid_toml()
            );
            load_from_str(&ok).unwrap();
        }

        // 0 and rate_limit_per_minute + 1 both fail.
        for bad_burst in [0, 31] {
            let text = format!("{}\nrate_limit_burst = {bad_burst}\n", valid_toml());
            assert!(
                matches!(load_from_str(&text), Err(ConfigError::Validation(msg)) if msg.contains("rate_limit_burst")),
                "expected rate_limit_burst={bad_burst} to fail"
            );
        }

        let bad_global = format!("{}\nglobal_rate_limit_per_minute = 0\n", valid_toml());
        assert!(
            matches!(load_from_str(&bad_global), Err(ConfigError::Validation(msg)) if msg.contains("global_rate_limit_per_minute"))
        );
    }

    #[test]
    fn validates_bot_downstream_secret() {
        // 32 and 256 printable non-whitespace ASCII chars succeed.
        let min = "k".repeat(32);
        let min_toml = format!("{}\ndownstream_secret = \"{min}\"\n", valid_toml());
        load_from_str(&min_toml).unwrap();
        let max = "k".repeat(256);
        let max_toml = format!("{}\ndownstream_secret = \"{max}\"\n", valid_toml());
        load_from_str(&max_toml).unwrap();

        // Empty, 31 chars, whitespace, non-ASCII, and >256 chars fail.
        let short_31 = "k".repeat(31);
        let with_space = format!("has space{}", "k".repeat(25));
        let with_tab = format!("tab\there{}", "k".repeat(25));
        let non_ascii = format!("non-ascii-é{}", "k".repeat(25));
        let too_long = "k".repeat(257);
        for bad in [
            "",
            short_31.as_str(),
            with_space.as_str(),
            with_tab.as_str(),
            non_ascii.as_str(),
            too_long.as_str(),
        ] {
            let text = format!(
                "{}\ndownstream_secret = {}\n",
                valid_toml(),
                serde_json::to_string(bad).unwrap()
            );
            assert!(
                matches!(load_from_str(&text), Err(ConfigError::Validation(msg)) if msg.contains("downstream_secret")),
                "expected downstream_secret={bad:?} to fail"
            );
        }
    }

    #[test]
    fn rejects_typos_in_new_per_bot_fields() {
        for (typo, line) in [
            ("deliver_timeout_secs", "deliver_timeout_secs = 10"),
            ("downstream_scret", "downstream_scret = \"abc\""),
            ("rate_limit_brust", "rate_limit_brust = 5"),
        ] {
            let text = format!("{}\n{line}\n", valid_toml());
            let err = load_from_str(&text).unwrap_err();
            assert!(
                matches!(&err, ConfigError::Parse(msg) if msg.contains(&format!("unknown field `{typo}`"))),
                "unexpected error for `{typo}`: {err}"
            );
        }
    }

    #[test]
    fn defaults_ingress_config_when_absent() {
        let config = load_from_str(valid_toml()).unwrap();
        assert_eq!(config.ingress, IngressConfig::default());
        assert!(!config.ingress.telegram_ip_allowlist);
        assert!(config.ingress.allow_cidrs.is_empty());
        assert!(!config.ingress.trust_proxy_headers);
        assert!(config.ingress.trusted_proxy_cidrs.is_empty());
        assert_eq!(config.ingress.proxy_header, ProxyHeader::XForwardedFor);
    }

    #[test]
    fn parses_valid_ingress_config() {
        let text = format!(
            "{}\n[ingress]\ntelegram_ip_allowlist = true\nallow_cidrs = [\"10.0.0.0/8\", \"2001:db8::/32\"]\ntrust_proxy_headers = true\ntrusted_proxy_cidrs = [\"127.0.0.1/32\", \"::1/128\"]\nproxy_header = \"x-real-ip\"\n",
            valid_toml()
        );
        let config = load_from_str(&text).unwrap();
        assert!(config.ingress.telegram_ip_allowlist);
        assert_eq!(
            config.ingress.allow_cidrs,
            vec!["10.0.0.0/8".to_owned(), "2001:db8::/32".to_owned()]
        );
        assert!(config.ingress.trust_proxy_headers);
        assert_eq!(
            config.ingress.trusted_proxy_cidrs,
            vec!["127.0.0.1/32".to_owned(), "::1/128".to_owned()]
        );
        assert_eq!(config.ingress.proxy_header, ProxyHeader::XRealIp);
    }

    #[test]
    fn rejects_invalid_ingress_cidr() {
        let text = format!(
            "{}\n[ingress]\nallow_cidrs = [\"149.154.160.0/99\"]\n",
            valid_toml()
        );
        let err = load_from_str(&text).unwrap_err();
        assert!(
            matches!(&err, ConfigError::Validation(msg) if msg.contains("149.154.160.0/99")),
            "expected validation error naming invalid CIDR, got: {err}"
        );
    }

    #[test]
    fn rejects_trust_proxy_headers_without_trusted_proxy_cidrs() {
        let text = format!(
            "{}\n[ingress]\ntelegram_ip_allowlist = true\ntrust_proxy_headers = true\n",
            valid_toml()
        );
        let err = load_from_str(&text).unwrap_err();
        assert!(
            matches!(&err, ConfigError::Validation(msg) if msg.contains("trusted_proxy_cidrs")),
            "expected validation error requiring trusted_proxy_cidrs, got: {err}"
        );
    }

    #[test]
    fn rejects_invalid_trusted_proxy_cidr_even_when_trust_proxy_headers_false() {
        let text = format!(
            "{}\n[ingress]\ntrusted_proxy_cidrs = [\"not-a-cidr\"]\n",
            valid_toml()
        );
        let err = load_from_str(&text).unwrap_err();
        assert!(
            matches!(&err, ConfigError::Validation(msg) if msg.contains("trusted_proxy_cidrs") && msg.contains("not-a-cidr")),
            "expected validation error naming invalid trusted_proxy_cidrs entry, got: {err}"
        );
    }

    #[test]
    fn rejects_unknown_proxy_header_variant() {
        let text = format!(
            "{}\n[ingress]\nproxy_header = \"forwarded\"\n",
            valid_toml()
        );
        let err = load_from_str(&text).unwrap_err();
        assert!(
            matches!(&err, ConfigError::Parse(_)),
            "expected parse error for invalid proxy_header variant, got: {err}"
        );
    }

    #[test]
    fn parse_error_display_and_debug_do_not_leak_inline_secrets() {
        let bad_toml = r#"
listen = "127.0.0.1:8080"

[[bots]]
id = "demo"
downstream_url = "http://127.0.0.1:8081/webhook"
webhook_secret = "never-leak-on-reload" bad_token
"#;
        let err = load_from_str(bad_toml).unwrap_err();
        assert!(
            matches!(&err, ConfigError::Parse(_)),
            "expected ConfigError::Parse, got: {err}"
        );
        let display = err.to_string();
        let debug = format!("{err:?}");
        assert!(
            !display.contains("never-leak-on-reload"),
            "parse error Display leaked secret: {display}"
        );
        assert!(
            !debug.contains("never-leak-on-reload"),
            "parse error Debug leaked secret: {debug}"
        );
        assert!(
            display.contains("cannot parse config file:"),
            "unexpected Display format: {display}"
        );
        assert!(
            std::error::Error::source(&err).is_none(),
            "ConfigError::Parse should not expose raw toml::de::Error as source()"
        );
        let anyhow_err = anyhow::Error::from(err);
        let anyhow_debug = format!("{anyhow_err:?}");
        let anyhow_alt = format!("{anyhow_err:#}");
        assert!(
            !anyhow_debug.contains("never-leak-on-reload"),
            "anyhow Debug leaked secret: {anyhow_debug}"
        );
        assert!(
            !anyhow_alt.contains("never-leak-on-reload"),
            "anyhow alternate Display leaked secret: {anyhow_alt}"
        );
    }

    #[test]
    fn parse_error_sanitizes_type_mismatch_literals_in_display_and_debug() {
        let numeric_secret_toml = r#"
listen = "127.0.0.1:8080"

[[bots]]
id = "demo"
downstream_url = "http://127.0.0.1:8081/webhook"
webhook_secret = 9876543210
"#;
        let err = load_from_str(numeric_secret_toml).unwrap_err();
        assert!(matches!(&err, ConfigError::Parse(_)));
        let display = err.to_string();
        let debug = format!("{err:?}");
        assert!(
            !display.contains("9876543210") && !debug.contains("9876543210"),
            "numeric literal leaked: display={display} debug={debug}"
        );
        assert!(
            display.contains("invalid type: <redacted>, expected"),
            "expected sanitized invalid type diagnostic, got: {display}"
        );

        let string_secret_toml = r#"
listen = "127.0.0.1:8080"

[outbox]
max_pending = "never-leak-string-secret"

[[bots]]
id = "demo"
downstream_url = "http://127.0.0.1:8081/webhook"
webhook_secret = "valid-secret"
"#;
        let err = load_from_str(string_secret_toml).unwrap_err();
        assert!(matches!(&err, ConfigError::Parse(_)));
        let display = err.to_string();
        let debug = format!("{err:?}");
        assert!(
            !display.contains("never-leak-string-secret")
                && !debug.contains("never-leak-string-secret"),
            "string literal leaked: display={display} debug={debug}"
        );
        assert!(
            !display.contains("valid-secret") && !debug.contains("valid-secret"),
            "sibling inline secret leaked: display={display} debug={debug}"
        );
        assert!(
            display.contains("invalid type: <redacted>, expected"),
            "expected sanitized invalid type diagnostic, got: {display}"
        );
    }

    fn env_map(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Result<String, VarError> + use<> {
        let map: std::collections::HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        move |key| map.get(key).cloned().ok_or(VarError::NotPresent)
    }

    #[test]
    fn resolves_secrets_from_env() {
        let text = r#"
listen = "127.0.0.1:8080"

[admin]
token_env = "TELEGATEWAY_TEST_F1_ADMIN_TOKEN"

[[bots]]
id = "demo"
downstream_url = "http://127.0.0.1:8081/webhook"
webhook_secret_env = "TELEGATEWAY_TEST_F1_WEBHOOK_SECRET"
bot_token_env = "TELEGATEWAY_TEST_F1_BOT_TOKEN"
"#;
        let lookup = env_map(&[
            (
                "TELEGATEWAY_TEST_F1_ADMIN_TOKEN",
                "admin-token-from-env-at-least-32-characters-long",
            ),
            ("TELEGATEWAY_TEST_F1_WEBHOOK_SECRET", "env_webhook_secret-1"),
            (
                "TELEGATEWAY_TEST_F1_BOT_TOKEN",
                "123456:ABC-DEF1234ghIkl-zyx57W2v1u123ew11",
            ),
        ]);
        let config = load_from_str_with(text, None, lookup).unwrap();
        assert_eq!(config.bots[0].webhook_secret, "env_webhook_secret-1");
        assert_eq!(
            config.bots[0].bot_token.as_deref(),
            Some("123456:ABC-DEF1234ghIkl-zyx57W2v1u123ew11")
        );
        assert_eq!(
            config.admin.as_ref().unwrap().token,
            "admin-token-from-env-at-least-32-characters-long"
        );

        let debug = format!("{config:?}");
        assert!(!debug.contains("admin-token-from-env-at-least-32-characters-long"));
        assert!(!debug.contains("env_webhook_secret-1"));
        assert!(!debug.contains("123456:ABC-DEF1234ghIkl-zyx57W2v1u123ew11"));
    }

    #[test]
    fn resolves_secrets_from_files_and_trims_trailing_newlines() {
        let dir = tempfile::tempdir().unwrap();
        let webhook_lf = dir.path().join("webhook_lf.secret");
        let webhook_crlf = dir.path().join("webhook_crlf.secret");
        let bot_token = dir.path().join("bot_token.secret");
        let admin_token = dir.path().join("admin_token.secret");

        std::fs::write(&webhook_lf, "file_webhook_lf\n").unwrap();
        std::fs::write(&webhook_crlf, "file_webhook_crlf\r\n").unwrap();
        std::fs::write(&bot_token, "987654:BOT-TOKEN_file\r\n\n").unwrap();
        std::fs::write(
            &admin_token,
            "admin-token-from-file-at-least-32-characters\r\n",
        )
        .unwrap();

        let text = format!(
            r#"
listen = "127.0.0.1:8080"

[admin]
token_file = "{}"

[[bots]]
id = "bot-lf"
downstream_url = "http://127.0.0.1:8081/webhook"
webhook_secret_file = "{}"
bot_token_file = "{}"

[[bots]]
id = "bot-crlf"
downstream_url = "http://127.0.0.1:8082/webhook"
webhook_secret_file = "{}"
"#,
            admin_token.display(),
            webhook_lf.display(),
            bot_token.display(),
            webhook_crlf.display(),
        );

        let config = load_from_str(&text).unwrap();
        assert_eq!(
            config.admin.as_ref().unwrap().token,
            "admin-token-from-file-at-least-32-characters"
        );
        assert_eq!(config.bots[0].webhook_secret, "file_webhook_lf");
        assert_eq!(
            config.bots[0].bot_token.as_deref(),
            Some("987654:BOT-TOKEN_file")
        );
        assert_eq!(config.bots[1].webhook_secret, "file_webhook_crlf");
        assert_eq!(config.bots[1].bot_token, None);

        let debug = format!("{config:?}");
        assert!(!debug.contains("admin-token-from-file-at-least-32-characters"));
        assert!(!debug.contains("file_webhook_lf"));
        assert!(!debug.contains("file_webhook_crlf"));
        assert!(!debug.contains("987654:BOT-TOKEN_file"));
    }

    #[test]
    fn load_resolves_relative_secret_files_from_config_parent_dir() {
        let dir = tempfile::tempdir().unwrap();
        let secrets_dir = dir.path().join("secrets");
        std::fs::create_dir(&secrets_dir).unwrap();

        std::fs::write(secrets_dir.join("webhook.txt"), "rel_webhook_secret\n").unwrap();
        std::fs::write(secrets_dir.join("bot_token.txt"), "111:rel-bot-token\n").unwrap();
        std::fs::write(
            secrets_dir.join("admin.txt"),
            "relative-admin-token-at-least-32-chars-long\n",
        )
        .unwrap();

        let config_path = dir.path().join("config.toml");
        std::fs::write(
            &config_path,
            r#"
listen = "127.0.0.1:8080"

[admin]
token_file = "secrets/admin.txt"

[[bots]]
id = "demo"
downstream_url = "http://127.0.0.1:8081/webhook"
webhook_secret_file = "secrets/webhook.txt"
bot_token_file = "secrets/bot_token.txt"
"#,
        )
        .unwrap();

        let config = load(&config_path).unwrap();
        assert_eq!(config.bots[0].webhook_secret, "rel_webhook_secret");
        assert_eq!(
            config.bots[0].bot_token.as_deref(),
            Some("111:rel-bot-token")
        );
        assert_eq!(
            config.admin.as_ref().unwrap().token,
            "relative-admin-token-at-least-32-chars-long"
        );
    }

    #[test]
    fn rejects_multiple_secret_sources() {
        let cases = [
            // webhook_secret combinations
            (
                "webhook_secret",
                r#"
listen = "127.0.0.1:8080"
[[bots]]
id = "demo"
downstream_url = "http://127.0.0.1:8081/webhook"
webhook_secret = "inline-secret"
webhook_secret_env = "TELEGATEWAY_TEST_F1_WS"
"#,
            ),
            (
                "webhook_secret",
                r#"
listen = "127.0.0.1:8080"
[[bots]]
id = "demo"
downstream_url = "http://127.0.0.1:8081/webhook"
webhook_secret = "inline-secret"
webhook_secret_file = "/tmp/secret"
"#,
            ),
            (
                "webhook_secret",
                r#"
listen = "127.0.0.1:8080"
[[bots]]
id = "demo"
downstream_url = "http://127.0.0.1:8081/webhook"
webhook_secret_env = "TELEGATEWAY_TEST_F1_WS"
webhook_secret_file = "/tmp/secret"
"#,
            ),
            (
                "webhook_secret",
                r#"
listen = "127.0.0.1:8080"
[[bots]]
id = "demo"
downstream_url = "http://127.0.0.1:8081/webhook"
webhook_secret = "inline-secret"
webhook_secret_env = "TELEGATEWAY_TEST_F1_WS"
webhook_secret_file = "/tmp/secret"
"#,
            ),
            // bot_token combinations
            (
                "bot_token",
                r#"
listen = "127.0.0.1:8080"
[[bots]]
id = "demo"
downstream_url = "http://127.0.0.1:8081/webhook"
webhook_secret = "s3cret"
bot_token = "123:inline"
bot_token_env = "TELEGATEWAY_TEST_F1_BT"
"#,
            ),
            (
                "bot_token",
                r#"
listen = "127.0.0.1:8080"
[[bots]]
id = "demo"
downstream_url = "http://127.0.0.1:8081/webhook"
webhook_secret = "s3cret"
bot_token = "123:inline"
bot_token_file = "/tmp/bt"
"#,
            ),
            (
                "bot_token",
                r#"
listen = "127.0.0.1:8080"
[[bots]]
id = "demo"
downstream_url = "http://127.0.0.1:8081/webhook"
webhook_secret = "s3cret"
bot_token_env = "TELEGATEWAY_TEST_F1_BT"
bot_token_file = "/tmp/bt"
"#,
            ),
            // admin.token combinations
            (
                "admin.token",
                r#"
listen = "127.0.0.1:8080"
[admin]
token = "12345678901234567890123456789012"
token_env = "TELEGATEWAY_TEST_F1_ADMIN"
[[bots]]
id = "demo"
downstream_url = "http://127.0.0.1:8081/webhook"
webhook_secret = "s3cret"
"#,
            ),
            (
                "admin.token",
                r#"
listen = "127.0.0.1:8080"
[admin]
token = "12345678901234567890123456789012"
token_file = "/tmp/admin"
[[bots]]
id = "demo"
downstream_url = "http://127.0.0.1:8081/webhook"
webhook_secret = "s3cret"
"#,
            ),
            (
                "admin.token",
                r#"
listen = "127.0.0.1:8080"
[admin]
token_env = "TELEGATEWAY_TEST_F1_ADMIN"
token_file = "/tmp/admin"
[[bots]]
id = "demo"
downstream_url = "http://127.0.0.1:8081/webhook"
webhook_secret = "s3cret"
"#,
            ),
        ];

        for (expected_field, toml_text) in cases {
            let err = load_from_str(toml_text).unwrap_err();
            let msg = err.to_string();
            assert!(
                matches!(err, ConfigError::Validation(_)),
                "expected validation error for `{expected_field}`, got: {msg}"
            );
            assert!(
                msg.contains("at most one") && msg.contains(expected_field),
                "unexpected message for `{expected_field}`: {msg}"
            );
            assert!(!msg.contains("inline-secret"));
            assert!(!msg.contains("123:inline"));
            assert!(!msg.contains("12345678901234567890123456789012"));
        }
    }

    #[test]
    fn rejects_missing_required_secrets() {
        let missing_webhook = r#"
listen = "127.0.0.1:8080"
[[bots]]
id = "demo"
downstream_url = "http://127.0.0.1:8081/webhook"
"#;
        let err = load_from_str(missing_webhook).unwrap_err();
        let msg = err.to_string();
        assert!(matches!(err, ConfigError::Validation(_)));
        assert!(msg.contains("webhook_secret") && msg.contains("required"));

        let missing_admin_token = r#"
listen = "127.0.0.1:8080"
[admin]
listen = "127.0.0.1:9090"
[[bots]]
id = "demo"
downstream_url = "http://127.0.0.1:8081/webhook"
webhook_secret = "s3cret"
"#;
        let err = load_from_str(missing_admin_token).unwrap_err();
        let msg = err.to_string();
        assert!(matches!(err, ConfigError::Validation(_)));
        assert!(msg.contains("admin.token") && msg.contains("required"));
    }

    #[test]
    fn rejects_unset_empty_or_non_utf8_env_vars_without_leaking_values() {
        // Real std::env::var path for a guaranteed-unset variable
        let unset_toml = r#"
listen = "127.0.0.1:8080"
[[bots]]
id = "demo"
downstream_url = "http://127.0.0.1:8081/webhook"
webhook_secret_env = "TELEGATEWAY_TEST_F1_UNSET_VAR_9F3A"
"#;
        let err = load_from_str(unset_toml).unwrap_err();
        let msg = err.to_string();
        assert!(matches!(err, ConfigError::Validation(_)));
        assert!(msg.contains("webhook_secret_env"));
        assert!(msg.contains("TELEGATEWAY_TEST_F1_UNSET_VAR_9F3A"));
        assert!(msg.contains("not set"));

        // Empty env var name
        let empty_env_toml = r#"
listen = "127.0.0.1:8080"
[[bots]]
id = "demo"
downstream_url = "http://127.0.0.1:8081/webhook"
webhook_secret_env = "   "
"#;
        let err = load_from_str(empty_env_toml).unwrap_err();
        let msg = err.to_string();
        assert!(matches!(err, ConfigError::Validation(_)));
        assert!(msg.contains("webhook_secret_env") && msg.contains("must not be empty"));

        // Non-UTF-8 env var must never leak the underlying OsString
        let err = load_from_str_with(unset_toml, None, |_| {
            Err(VarError::NotUnicode(std::ffi::OsString::from(
                "super-secret-non-utf8-marker",
            )))
        })
        .unwrap_err();
        let msg = err.to_string();
        assert!(matches!(err, ConfigError::Validation(_)));
        assert!(msg.contains("TELEGATEWAY_TEST_F1_UNSET_VAR_9F3A"));
        assert!(msg.contains("not valid UTF-8"));
        assert!(!msg.contains("super-secret-non-utf8-marker"));
    }

    #[test]
    fn rejects_unreadable_empty_or_non_utf8_secret_files() {
        let missing_path = "/nonexistent/telegateway-f1/secret.txt";
        let missing_toml = format!(
            r#"
listen = "127.0.0.1:8080"
[[bots]]
id = "demo"
downstream_url = "http://127.0.0.1:8081/webhook"
webhook_secret_file = "{missing_path}"
"#
        );
        let err = load_from_str(&missing_toml).unwrap_err();
        let msg = err.to_string();
        assert!(matches!(err, ConfigError::Validation(_)));
        assert!(msg.contains("webhook_secret_file"));
        assert!(msg.contains(missing_path));

        let empty_path_toml = r#"
listen = "127.0.0.1:8080"
[[bots]]
id = "demo"
downstream_url = "http://127.0.0.1:8081/webhook"
webhook_secret_file = "  "
"#;
        let err = load_from_str(empty_path_toml).unwrap_err();
        let msg = err.to_string();
        assert!(matches!(err, ConfigError::Validation(_)));
        assert!(msg.contains("webhook_secret_file") && msg.contains("must not be empty"));

        let dir = tempfile::tempdir().unwrap();
        let bad_utf8 = dir.path().join("bad.bin");
        std::fs::write(&bad_utf8, [0xff, 0xfe, b'm', b'a', b'r', b'k', b'e', b'r']).unwrap();
        let bad_utf8_toml = format!(
            r#"
listen = "127.0.0.1:8080"
[[bots]]
id = "demo"
downstream_url = "http://127.0.0.1:8081/webhook"
webhook_secret_file = "{}"
"#,
            bad_utf8.display()
        );
        let err = load_from_str(&bad_utf8_toml).unwrap_err();
        let msg = err.to_string();
        assert!(matches!(err, ConfigError::Validation(_)));
        assert!(msg.contains(&bad_utf8.display().to_string()));
        assert!(!msg.contains("marker"));
    }

    #[test]
    fn validates_resolved_secrets_and_preserves_internal_or_leading_whitespace() {
        let dir = tempfile::tempdir().unwrap();

        // Short admin token from file (< 32 chars)
        let short_admin = dir.path().join("short_admin.txt");
        std::fs::write(&short_admin, "too-short-secret-value\n").unwrap();
        let short_admin_toml = format!(
            "{}\n[admin]\ntoken_file = \"{}\"\n",
            valid_toml(),
            short_admin.display()
        );
        let err = load_from_str(&short_admin_toml).unwrap_err();
        let msg = err.to_string();
        assert!(matches!(err, ConfigError::Validation(_)));
        assert!(msg.contains("admin.token"));
        assert!(!msg.contains("too-short-secret-value"));

        // Leading whitespace in secret file is preserved and rejected by validation
        let leading_ws = dir.path().join("leading_ws.txt");
        std::fs::write(&leading_ws, " valid_looking_secret\n").unwrap();
        let leading_ws_toml = format!(
            r#"
listen = "127.0.0.1:8080"
[[bots]]
id = "demo"
downstream_url = "http://127.0.0.1:8081/webhook"
webhook_secret_file = "{}"
"#,
            leading_ws.display()
        );
        let err = load_from_str(&leading_ws_toml).unwrap_err();
        let msg = err.to_string();
        assert!(matches!(err, ConfigError::Validation(_)));
        assert!(msg.contains("webhook_secret"));
        assert!(!msg.contains("valid_looking_secret"));

        // Internal newline in secret file is preserved and rejected by validation
        let internal_nl = dir.path().join("internal_nl.txt");
        std::fs::write(&internal_nl, "line1\nline2\n").unwrap();
        let internal_nl_toml = format!(
            r#"
listen = "127.0.0.1:8080"
[[bots]]
id = "demo"
downstream_url = "http://127.0.0.1:8081/webhook"
webhook_secret_file = "{}"
"#,
            internal_nl.display()
        );
        let err = load_from_str(&internal_nl_toml).unwrap_err();
        assert!(matches!(err, ConfigError::Validation(_)));

        // Invalid characters in webhook_secret_env are rejected without leaking value
        let env_toml = r#"
listen = "127.0.0.1:8080"
[[bots]]
id = "demo"
downstream_url = "http://127.0.0.1:8081/webhook"
webhook_secret_env = "TELEGATEWAY_TEST_F1_BAD_WS"
"#;
        let err = load_from_str_with(
            env_toml,
            None,
            env_map(&[("TELEGATEWAY_TEST_F1_BAD_WS", "bad secret!value")]),
        )
        .unwrap_err();
        let msg = err.to_string();
        assert!(matches!(err, ConfigError::Validation(_)));
        assert!(msg.contains("webhook_secret"));
        assert!(!msg.contains("bad secret!value"));

        // Newline-only bot_token_file trims to empty and is rejected
        let empty_bt = dir.path().join("empty_bt.txt");
        std::fs::write(&empty_bt, "\r\n").unwrap();
        let empty_bt_toml = format!(
            "{}\nbot_token_file = \"{}\"\n",
            valid_toml(),
            empty_bt.display()
        );
        let err = load_from_str(&empty_bt_toml).unwrap_err();
        assert!(matches!(err, ConfigError::Validation(m) if m.contains("bot_token")));
    }

    #[test]
    fn rejects_typos_in_secret_source_fields() {
        let cases = [
            (
                "webhook_secret_en",
                r#"
listen = "127.0.0.1:8080"
[[bots]]
id = "demo"
downstream_url = "http://127.0.0.1:8081/webhook"
webhook_secret_en = "MY_VAR"
"#,
            ),
            (
                "bot_token_fil",
                r#"
listen = "127.0.0.1:8080"
[[bots]]
id = "demo"
downstream_url = "http://127.0.0.1:8081/webhook"
webhook_secret = "s3cret"
bot_token_fil = "/tmp/token"
"#,
            ),
            (
                "downstream_secret_fiel",
                r#"
listen = "127.0.0.1:8080"
[[bots]]
id = "demo"
downstream_url = "http://127.0.0.1:8081/webhook"
webhook_secret = "s3cret"
downstream_secret_fiel = "/tmp/downstream_secret"
"#,
            ),
            (
                "downstream_secret_en",
                r#"
listen = "127.0.0.1:8080"
[[bots]]
id = "demo"
downstream_url = "http://127.0.0.1:8081/webhook"
webhook_secret = "s3cret"
downstream_secret_en = "MY_DOWNSTREAM_SECRET"
"#,
            ),
            (
                "token_en",
                r#"
listen = "127.0.0.1:8080"
[admin]
token_en = "MY_ADMIN_TOKEN"
[[bots]]
id = "demo"
downstream_url = "http://127.0.0.1:8081/webhook"
webhook_secret = "s3cret"
"#,
            ),
        ];

        for (field, toml_text) in cases {
            let err = load_from_str(toml_text).unwrap_err();
            assert!(
                matches!(&err, ConfigError::Parse(msg) if msg.contains(&format!("unknown field `{field}`"))),
                "unexpected error for `{field}`: {err}"
            );
        }
    }

    #[test]
    fn raw_config_round_trip_preserves_every_field_through_load_from_str() {
        let dir = tempfile::tempdir().unwrap();
        let (cert_path, key_path) = dummy_pem_pair(&dir, "main");
        let (admin_cert_path, admin_key_path) = dummy_pem_pair(&dir, "admin");

        let text = format!(
            r#"
listen = "0.0.0.0:9999"
public_url = "https://gateway.example.com"
auto_register = true

[tls]
cert_path = "{cert_path}"
key_path = "{key_path}"

[outbox]
path = "/var/lib/telegateway/custom-outbox.db"
max_attempts = 12
poll_interval_ms = 250
delivered_retention_days = 14
max_pending = 500
max_dead_letters = 250
delivery_concurrency = 8
in_flight_sweep_secs = 120
in_flight_max_age_secs = 900

[circuit_breaker]
failure_threshold = 9
cooldown_secs = 30
max_cooldown_secs = 300

[admin]
token_env = "ADMIN_TOKEN_PARITY"
listen = "127.0.0.1:9099"
metrics = true

[admin.tls]
cert_path = "{admin_cert_path}"
key_path = "{admin_key_path}"

[otel]
endpoint = "https://otel.internal:4318"
service_name = "custom-gateway"

[ingress]
telegram_ip_allowlist = true
allow_cidrs = ["10.0.0.0/8", "2001:db8::/32"]
trust_proxy_headers = true
trusted_proxy_cidrs = ["127.0.0.1/32", "::1/128"]
proxy_header = "x-real-ip"

[[bots]]
id = "alpha"
bot_token_env = "BOT_TOKEN_PARITY"
downstream_url = "https://bot.internal:8443/hook"
webhook_secret_env = "WEBHOOK_SECRET_PARITY"
rate_limit_per_minute = 120
allowed_updates = ["message", "callback_query"]
rate_limit_burst = 15
global_rate_limit_per_minute = 600
delivery_timeout_secs = 45
delivery_concurrency = 4
max_pending = 250
downstream_secret_env = "DOWNSTREAM_SECRET_PARITY"
"#
        );

        let lookup = env_map(&[
            (
                "ADMIN_TOKEN_PARITY",
                "admin-token-0123456789abcdef0123456789abcdef",
            ),
            ("BOT_TOKEN_PARITY", "123456:ABC-DEF_bot-token"),
            ("WEBHOOK_SECRET_PARITY", "non-default-webhook_secret-42"),
            (
                "DOWNSTREAM_SECRET_PARITY",
                "downstream-hmac-secret-0123456789abcdef",
            ),
        ]);

        let config = load_from_str_with(&text, None, lookup).unwrap();

        // Exhaustive destructuring (no `..`) ensures adding any field to
        // Config / BotConfig / AdminConfig / IngressConfig / OutboxConfig /
        // CircuitBreakerConfig / TlsConfig / OtelConfig without updating Raw*
        // fails compilation.
        let Config {
            listen,
            bots,
            public_url,
            auto_register,
            tls,
            outbox:
                OutboxConfig {
                    path,
                    max_attempts,
                    poll_interval_ms,
                    delivered_retention_days,
                    max_pending,
                    max_dead_letters,
                    delivery_concurrency,
                    in_flight_sweep_secs,
                    in_flight_max_age_secs,
                },
            circuit_breaker:
                CircuitBreakerConfig {
                    failure_threshold,
                    cooldown_secs,
                    max_cooldown_secs,
                },
            admin,
            otel,
            ingress:
                IngressConfig {
                    telegram_ip_allowlist,
                    allow_cidrs,
                    trust_proxy_headers,
                    trusted_proxy_cidrs,
                    proxy_header,
                },
        } = config;

        assert_eq!(listen, "0.0.0.0:9999");
        assert_eq!(public_url.as_deref(), Some("https://gateway.example.com"));
        assert!(auto_register);

        let TlsConfig {
            cert_path: got_cert,
            key_path: got_key,
        } = tls.expect("tls should be present");
        assert_eq!(got_cert, cert_path);
        assert_eq!(got_key, key_path);

        assert_eq!(path, "/var/lib/telegateway/custom-outbox.db");
        assert_eq!(max_attempts, 12);
        assert_eq!(poll_interval_ms, 250);
        assert_eq!(delivered_retention_days, 14);
        assert_eq!(max_pending, 500);
        assert_eq!(max_dead_letters, 250);
        assert_eq!(delivery_concurrency, 8);
        assert_eq!(in_flight_sweep_secs, 120);
        assert_eq!(in_flight_max_age_secs, 900);

        assert_eq!(failure_threshold, 9);
        assert_eq!(cooldown_secs, 30);
        assert_eq!(max_cooldown_secs, 300);

        let AdminConfig {
            token: admin_token,
            listen: admin_listen,
            tls: admin_tls,
            metrics: admin_metrics,
        } = admin.expect("admin should be present");
        assert_eq!(admin_token, "admin-token-0123456789abcdef0123456789abcdef");
        assert_eq!(admin_listen.as_deref(), Some("127.0.0.1:9099"));
        assert!(admin_metrics);
        assert_eq!(
            admin_tls,
            Some(AdminTlsConfig::Custom(TlsConfig {
                cert_path: admin_cert_path,
                key_path: admin_key_path,
            }))
        );

        let OtelConfig {
            endpoint,
            service_name,
        } = otel.expect("otel should be present");
        assert_eq!(endpoint, "https://otel.internal:4318");
        assert_eq!(service_name, "custom-gateway");

        assert!(telegram_ip_allowlist);
        assert_eq!(
            allow_cidrs,
            vec!["10.0.0.0/8".to_owned(), "2001:db8::/32".to_owned()]
        );
        assert!(trust_proxy_headers);
        assert_eq!(
            trusted_proxy_cidrs,
            vec!["127.0.0.1/32".to_owned(), "::1/128".to_owned()]
        );
        assert_eq!(proxy_header, ProxyHeader::XRealIp);

        assert_eq!(bots.len(), 1);
        let BotConfig {
            id,
            bot_token,
            downstream_url,
            webhook_secret,
            rate_limit_per_minute,
            allowed_updates,
            rate_limit_burst,
            global_rate_limit_per_minute,
            delivery_timeout_secs,
            delivery_concurrency: bot_delivery_concurrency,
            max_pending: bot_max_pending,
            downstream_secret,
        } = bots.into_iter().next().unwrap();
        assert_eq!(id, "alpha");
        assert_eq!(bot_token.as_deref(), Some("123456:ABC-DEF_bot-token"));
        assert_eq!(downstream_url, "https://bot.internal:8443/hook");
        assert_eq!(webhook_secret, "non-default-webhook_secret-42");
        assert_eq!(rate_limit_per_minute, 120);
        assert_eq!(
            allowed_updates,
            Some(vec!["message".to_owned(), "callback_query".to_owned()])
        );
        assert_eq!(rate_limit_burst, Some(15));
        assert_eq!(global_rate_limit_per_minute, Some(600));
        assert_eq!(delivery_timeout_secs, Some(45));
        assert_eq!(bot_delivery_concurrency, Some(4));
        assert_eq!(bot_max_pending, Some(250));
        assert_eq!(
            downstream_secret.as_deref(),
            Some("downstream-hmac-secret-0123456789abcdef")
        );
    }

    #[test]
    fn resolves_downstream_secret_from_env_and_file() {
        let dir = tempfile::tempdir().unwrap();
        let secrets_dir = dir.path().join("secrets");
        std::fs::create_dir(&secrets_dir).unwrap();
        std::fs::write(
            secrets_dir.join("downstream.secret"),
            "file-downstream-hmac-secret-0123456789ab\r\n",
        )
        .unwrap();

        // Relative *_file resolution via `load`
        let cfg_path = dir.path().join("config.toml");
        std::fs::write(
            &cfg_path,
            r#"
listen = "127.0.0.1:8080"
[[bots]]
id = "file-bot"
downstream_url = "http://127.0.0.1:8081/webhook"
webhook_secret = "s3cret"
downstream_secret_file = "secrets/downstream.secret"
"#,
        )
        .unwrap();
        let cfg = load(&cfg_path).unwrap();
        assert_eq!(
            cfg.bots[0].downstream_secret.as_deref(),
            Some("file-downstream-hmac-secret-0123456789ab")
        );
        let debug = format!("{cfg:?}");
        assert!(!debug.contains("file-downstream-hmac-secret-0123456789ab"));

        // *_env resolution via `load_from_str_with`
        let env_toml = format!(
            "{}\ndownstream_secret_env = \"DEMO_DOWNSTREAM_SECRET\"\n",
            valid_toml()
        );
        let cfg = load_from_str_with(
            &env_toml,
            None,
            env_map(&[(
                "DEMO_DOWNSTREAM_SECRET",
                "env-downstream-hmac-secret-0123456789abc",
            )]),
        )
        .unwrap();
        assert_eq!(
            cfg.bots[0].downstream_secret.as_deref(),
            Some("env-downstream-hmac-secret-0123456789abc")
        );
        let debug = format!("{cfg:?}");
        assert!(!debug.contains("env-downstream-hmac-secret-0123456789abc"));
    }

    #[test]
    fn rejects_multiple_downstream_secret_sources_and_invalid_values() {
        let inline_val = "inline-downstream-secret-0123456789abcd";
        let mutual_exclusion_cases = [
            format!(
                "{}\ndownstream_secret = \"{inline_val}\"\ndownstream_secret_env = \"DS_ENV\"\n",
                valid_toml()
            ),
            format!(
                "{}\ndownstream_secret = \"{inline_val}\"\ndownstream_secret_file = \"/tmp/ds\"\n",
                valid_toml()
            ),
            format!(
                "{}\ndownstream_secret_env = \"DS_ENV\"\ndownstream_secret_file = \"/tmp/ds\"\n",
                valid_toml()
            ),
            format!(
                "{}\ndownstream_secret = \"{inline_val}\"\ndownstream_secret_env = \"DS_ENV\"\ndownstream_secret_file = \"/tmp/ds\"\n",
                valid_toml()
            ),
        ];

        for toml_text in &mutual_exclusion_cases {
            let err = load_from_str(toml_text).unwrap_err();
            let msg = err.to_string();
            assert!(matches!(err, ConfigError::Validation(_)));
            assert!(
                msg.contains("at most one") && msg.contains("downstream_secret"),
                "unexpected mutual exclusion error: {msg}"
            );
            assert!(
                !msg.contains(inline_val),
                "error leaked inline secret: {msg}"
            );
        }

        // Invalid env var name must not echo the pasted value
        let bad_env_name = "pasted-downstream-secret-with-dashes";
        let bad_env_toml = format!(
            "{}\ndownstream_secret_env = \"{bad_env_name}\"\n",
            valid_toml()
        );
        let err = load_from_str(&bad_env_toml).unwrap_err();
        let msg = err.to_string();
        assert!(matches!(err, ConfigError::Validation(_)));
        assert!(msg.contains("downstream_secret_env"), "{msg}");
        assert!(
            !msg.contains(bad_env_name),
            "invalid env var value echoed: {msg}"
        );

        // Provenance for downstream_secret_env failing 32-char / graphic ASCII check (including trailing newline)
        let ds_env_toml = format!(
            "{}\ndownstream_secret_env = \"DS_SHORT_ENV\"\n",
            valid_toml()
        );
        for bad_val in [
            "too-short-downstream-secret",
            "downstream-secret-long-enough-trailing-nl\n",
        ] {
            let err = load_from_str_with(&ds_env_toml, None, env_map(&[("DS_SHORT_ENV", bad_val)]))
                .unwrap_err();
            let msg = err.to_string();
            assert!(matches!(err, ConfigError::Validation(_)));
            assert!(
                msg.contains("bot `demo`: `downstream_secret_env`") && msg.contains("32-256"),
                "expected downstream_secret_env provenance in error: {msg}"
            );
            assert!(
                !msg.contains(bad_val.trim()),
                "error leaked downstream_secret_env value: {msg}"
            );
        }

        // Provenance for downstream_secret_file failing 32-char validation
        let dir = tempfile::tempdir().unwrap();
        let short_file = dir.path().join("short_ds.txt");
        std::fs::write(&short_file, "too-short-file-downstream-val\n").unwrap();
        let ds_file_toml = format!(
            "{}\ndownstream_secret_file = \"{}\"\n",
            valid_toml(),
            short_file.display()
        );
        let err = load_from_str(&ds_file_toml).unwrap_err();
        let msg = err.to_string();
        assert!(matches!(err, ConfigError::Validation(_)));
        assert!(
            msg.contains("bot `demo`: `downstream_secret_file`") && msg.contains("32-256"),
            "expected downstream_secret_file provenance in error: {msg}"
        );
        assert!(
            !msg.contains("too-short-file-downstream-val"),
            "error leaked downstream_secret_file value: {msg}"
        );
    }

    #[test]
    fn rejects_invalid_env_var_names_without_echoing_value() {
        let invalid_names = [
            " FOO ",
            "$FOO",
            "1INVALID_START",
            "pasted-secret-with-dashes",
            "123456:ABC-DEF_pasted_bot_token",
            "secret/with/slashes",
        ];

        for bad in invalid_names {
            let webhook_toml = format!(
                r#"
listen = "127.0.0.1:8080"
[[bots]]
id = "demo"
downstream_url = "http://127.0.0.1:8081/webhook"
webhook_secret_env = "{bad}"
"#
            );
            let err = load_from_str(&webhook_toml).unwrap_err();
            let msg = err.to_string();
            assert!(matches!(err, ConfigError::Validation(_)));
            assert!(
                msg.contains("webhook_secret_env"),
                "expected key name in error for `{bad}`: {msg}"
            );
            assert!(
                !msg.contains(bad) && !msg.contains(bad.trim()),
                "error must not echo invalid env var value `{bad}`: {msg}"
            );

            let admin_toml = format!("{}\n[admin]\ntoken_env = \"{bad}\"\n", valid_toml());
            let err = load_from_str(&admin_toml).unwrap_err();
            let msg = err.to_string();
            assert!(matches!(err, ConfigError::Validation(_)));
            assert!(
                msg.contains("admin.token_env"),
                "expected key name in error for `{bad}`: {msg}"
            );
            assert!(
                !msg.contains(bad) && !msg.contains(bad.trim()),
                "error must not echo invalid admin env var value `{bad}`: {msg}"
            );
        }

        // Leading/trailing whitespace on *_file paths is rejected cleanly
        for bad_path in [
            " /tmp/secret.txt",
            "/tmp/secret.txt ",
            "\t/tmp/secret.txt\n",
        ] {
            let file_toml = format!(
                r#"
listen = "127.0.0.1:8080"
[[bots]]
id = "demo"
downstream_url = "http://127.0.0.1:8081/webhook"
webhook_secret_file = {:?}
"#,
                bad_path
            );
            let err = load_from_str(&file_toml).unwrap_err();
            let msg = err.to_string();
            assert!(matches!(err, ConfigError::Validation(_)));
            assert!(
                msg.contains("webhook_secret_file") && msg.contains("whitespace"),
                "unexpected error for path {bad_path:?}: {msg}"
            );
            assert!(!msg.contains("/tmp/secret.txt"));
        }
    }

    #[test]
    fn validation_errors_report_exact_secret_source_key_without_leaking_value() {
        let dir = tempfile::tempdir().unwrap();

        // 1. webhook_secret_env with trailing CRLF (intentionally NOT trimmed)
        let ws_env_toml = r#"
listen = "127.0.0.1:8080"
[[bots]]
id = "alpha"
downstream_url = "http://127.0.0.1:8081/webhook"
webhook_secret_env = "ALPHA_WS_ENV"
"#;
        let err = load_from_str_with(
            ws_env_toml,
            None,
            env_map(&[("ALPHA_WS_ENV", "valid_looking_but_crlf\r\n")]),
        )
        .unwrap_err();
        let msg = err.to_string();
        assert!(matches!(err, ConfigError::Validation(_)));
        assert!(msg.contains("bot `alpha`: `webhook_secret_env`"), "{msg}");
        assert!(!msg.contains("valid_looking_but_crlf"));

        // 2. webhook_secret_file with invalid characters
        let ws_file = dir.path().join("ws_bad.txt");
        std::fs::write(&ws_file, "bad secret from file!\n").unwrap();
        let ws_file_toml = format!(
            r#"
listen = "127.0.0.1:8080"
[[bots]]
id = "alpha"
downstream_url = "http://127.0.0.1:8081/webhook"
webhook_secret_file = "{}"
"#,
            ws_file.display()
        );
        let err = load_from_str(&ws_file_toml).unwrap_err();
        let msg = err.to_string();
        assert!(matches!(err, ConfigError::Validation(_)));
        assert!(msg.contains("bot `alpha`: `webhook_secret_file`"), "{msg}");
        assert!(!msg.contains("bad secret from file!"));

        // 3. bot_token_env with trailing newline (intentionally NOT trimmed)
        let bt_env_toml = format!("{}\nbot_token_env = \"DEMO_BT_ENV\"\n", valid_toml());
        let err = load_from_str_with(
            &bt_env_toml,
            None,
            env_map(&[("DEMO_BT_ENV", "123456:token_with_newline\n")]),
        )
        .unwrap_err();
        let msg = err.to_string();
        assert!(matches!(err, ConfigError::Validation(_)));
        assert!(msg.contains("bot `demo`: `bot_token_env`"), "{msg}");
        assert!(!msg.contains("token_with_newline"));

        // 4. bot_token_file with slash
        let bt_file = dir.path().join("bt_bad.txt");
        std::fs::write(&bt_file, "123456/bad_slash_token\n").unwrap();
        let bt_file_toml = format!(
            "{}\nbot_token_file = \"{}\"\n",
            valid_toml(),
            bt_file.display()
        );
        let err = load_from_str(&bt_file_toml).unwrap_err();
        let msg = err.to_string();
        assert!(matches!(err, ConfigError::Validation(_)));
        assert!(msg.contains("bot `demo`: `bot_token_file`"), "{msg}");
        assert!(!msg.contains("bad_slash_token"));

        // 5. admin.token_env too short / trailing newline
        let admin_env_toml = format!("{}\n[admin]\ntoken_env = \"ADMIN_TOK_ENV\"\n", valid_toml());
        let err = load_from_str_with(
            &admin_env_toml,
            None,
            env_map(&[(
                "ADMIN_TOK_ENV",
                "admin-token-long-enough-but-trailing-newline\n",
            )]),
        )
        .unwrap_err();
        let msg = err.to_string();
        assert!(matches!(err, ConfigError::Validation(_)));
        assert!(msg.contains("`admin.token_env`"), "{msg}");
        assert!(!msg.contains("admin-token-long-enough-but-trailing-newline"));

        // 6. admin.token_file too short
        let admin_file = dir.path().join("admin_short.txt");
        std::fs::write(&admin_file, "too-short-admin-secret\n").unwrap();
        let admin_file_toml = format!(
            "{}\n[admin]\ntoken_file = \"{}\"\n",
            valid_toml(),
            admin_file.display()
        );
        let err = load_from_str(&admin_file_toml).unwrap_err();
        let msg = err.to_string();
        assert!(matches!(err, ConfigError::Validation(_)));
        assert!(msg.contains("`admin.token_file`"), "{msg}");
        assert!(!msg.contains("too-short-admin-secret"));
    }

    #[test]
    fn rejects_oversized_secret_file() {
        let dir = tempfile::tempdir().unwrap();
        let oversized = dir.path().join("huge.secret");
        let mut payload = b"secret-prefix-sentinel-".to_vec();
        payload.resize(MAX_SECRET_FILE_BYTES as usize + 1, b'a');
        std::fs::write(&oversized, &payload).unwrap();

        let toml_text = format!(
            r#"
listen = "127.0.0.1:8080"
[[bots]]
id = "demo"
downstream_url = "http://127.0.0.1:8081/webhook"
webhook_secret_file = "{}"
"#,
            oversized.display()
        );
        let err = load_from_str(&toml_text).unwrap_err();
        let msg = err.to_string();
        assert!(matches!(err, ConfigError::Validation(_)));
        assert!(msg.contains("webhook_secret_file"), "{msg}");
        assert!(msg.contains("exceeds maximum size of 16384 bytes"), "{msg}");
        assert!(!msg.contains("secret-prefix-sentinel"));

        // Exactly MAX_SECRET_FILE_BYTES is allowed through the size check
        let exact = dir.path().join("exact.secret");
        let mut exact_payload = b"valid-admin-token-of-at-least-32-chars".to_vec();
        exact_payload.resize(MAX_SECRET_FILE_BYTES as usize, b'\n');
        std::fs::write(&exact, &exact_payload).unwrap();

        let exact_toml = format!(
            "{}\n[admin]\ntoken_file = \"{}\"\n",
            valid_toml(),
            exact.display()
        );
        let config = load_from_str(&exact_toml).unwrap();
        assert_eq!(
            config.admin.as_ref().unwrap().token,
            "valid-admin-token-of-at-least-32-chars"
        );
    }

    #[test]
    fn toml_parse_error_strips_source_snippet_and_hides_inline_secrets() {
        let cases: &[(&str, &str, Option<&str>)] = &[
            (
                "super-secret-syntax-err-value",
                r#"
listen = "127.0.0.1:8080"
[[bots]]
id = "demo"
downstream_url = "http://127.0.0.1:8081/webhook"
webhook_secret = "super-secret-syntax-err-value" trailing_garbage
"#,
                None,
            ),
            (
                "super-secret-unknown-field-value",
                r#"
listen = "127.0.0.1:8080"
[[bots]]
id = "demo"
downstream_url = "http://127.0.0.1:8081/webhook"
webhook_secret_typo = "super-secret-unknown-field-value"
"#,
                Some("unknown field `webhook_secret_typo`"),
            ),
            (
                "9876543210",
                r#"
listen = "127.0.0.1:8080"
[[bots]]
id = "demo"
downstream_url = "http://127.0.0.1:8081/webhook"
webhook_secret = 9876543210
"#,
                Some("invalid type: <redacted>, expected"),
            ),
            (
                "never-leak-string-secret",
                r#"
listen = "127.0.0.1:8080"
[outbox]
max_pending = "never-leak-string-secret"
[[bots]]
id = "demo"
downstream_url = "http://127.0.0.1:8081/webhook"
webhook_secret = "another-inline-secret"
"#,
                Some("invalid type: <redacted>, expected"),
            ),
        ];

        for &(secret, toml_text, expected_fragment) in cases {
            let err = load_from_str(toml_text).unwrap_err();
            assert!(matches!(err, ConfigError::Parse(_)));
            assert!(
                std::error::Error::source(&err).is_none(),
                "ConfigError::Parse must not expose raw toml::de::Error via Error::source()"
            );

            let display = err.to_string();
            let debug = format!("{err:?}");
            let anyhow_err = anyhow::Error::from(err);
            let anyhow_debug = format!("{anyhow_err:?}");
            let anyhow_alt = format!("{anyhow_err:#}");

            assert!(
                !display.contains(secret),
                "Display leaked secret: {display}"
            );
            assert!(!debug.contains(secret), "Debug leaked secret: {debug}");
            assert!(
                !anyhow_debug.contains(secret),
                "anyhow Debug leaked secret: {anyhow_debug}"
            );
            assert!(
                !anyhow_alt.contains(secret),
                "anyhow alternate Display leaked secret: {anyhow_alt}"
            );
            assert!(
                !debug.contains("another-inline-secret"),
                "Debug leaked unrelated inline secret from config body: {debug}"
            );

            if let Some(fragment) = expected_fragment {
                assert!(
                    display.contains(fragment),
                    "expected `{fragment}` in Display: {display}"
                );
                assert!(
                    debug.contains(fragment),
                    "expected `{fragment}` in Debug: {debug}"
                );
            }
        }

        // Also verify `invalid value:` scrubbing with and without `, expected `.
        assert_eq!(
            sanitize_toml_error_message("invalid value: integer `-999`, expected u32"),
            "invalid value: <redacted>, expected u32"
        );
        assert_eq!(
            sanitize_toml_error_message("invalid value: string \"s3cr3t\""),
            "invalid value: <redacted>"
        );
        assert_eq!(
            sanitize_toml_error_message("missing field `downstream_url`"),
            "missing field `downstream_url`"
        );
    }

    #[test]
    fn rejects_non_regular_secret_files_and_allows_symlink_to_regular_file() {
        let dir = tempfile::tempdir().unwrap();
        let subdir = dir.path().join("secret-dir");
        std::fs::create_dir(&subdir).unwrap();

        // Directory is rejected as non-regular file.
        let dir_toml = format!(
            r#"
listen = "127.0.0.1:8080"
[[bots]]
id = "demo"
downstream_url = "http://127.0.0.1:8081/webhook"
webhook_secret_file = "{}"
"#,
            subdir.display()
        );
        let err = load_from_str(&dir_toml).unwrap_err();
        let msg = err.to_string();
        assert!(matches!(err, ConfigError::Validation(_)));
        assert!(msg.contains("must be a regular file"), "{msg}");

        #[cfg(unix)]
        {
            // Character device (/dev/null) is rejected without opening.
            let devnull_toml = r#"
listen = "127.0.0.1:8080"
[[bots]]
id = "demo"
downstream_url = "http://127.0.0.1:8081/webhook"
webhook_secret_file = "/dev/null"
"#;
            let err = load_from_str(devnull_toml).unwrap_err();
            let msg = err.to_string();
            assert!(matches!(err, ConfigError::Validation(_)));
            assert!(msg.contains("must be a regular file"), "{msg}");

            // FIFO (named pipe) is rejected immediately without blocking on open().
            let fifo_path = dir.path().join("secret.fifo");
            if let Ok(status) = std::process::Command::new("mkfifo")
                .arg(&fifo_path)
                .status()
                && status.success()
            {
                let fifo_toml = format!(
                    r#"
listen = "127.0.0.1:8080"
[[bots]]
id = "demo"
downstream_url = "http://127.0.0.1:8081/webhook"
webhook_secret_file = "{}"
"#,
                    fifo_path.display()
                );
                let err = load_from_str(&fifo_toml).unwrap_err();
                let msg = err.to_string();
                assert!(matches!(err, ConfigError::Validation(_)));
                assert!(msg.contains("must be a regular file"), "{msg}");
            }

            // Symlink pointing to a valid regular file (Kubernetes Secret mount) succeeds.
            let target = dir.path().join("real-secret.txt");
            std::fs::write(&target, "k8s-mounted-webhook-secret\n").unwrap();
            let link = dir.path().join("mounted-secret.txt");
            std::os::unix::fs::symlink(&target, &link).unwrap();
            let link_toml = format!(
                r#"
listen = "127.0.0.1:8080"
[[bots]]
id = "demo"
downstream_url = "http://127.0.0.1:8081/webhook"
webhook_secret_file = "{}"
"#,
                link.display()
            );
            let cfg = load_from_str(&link_toml).unwrap();
            assert_eq!(cfg.bots[0].webhook_secret, "k8s-mounted-webhook-secret");
        }
    }

    #[test]
    fn rejects_empty_inline_secret_combined_with_env_or_file_source() {
        let toml_text = r#"
listen = "127.0.0.1:8080"
[[bots]]
id = "demo"
downstream_url = "http://127.0.0.1:8081/webhook"
webhook_secret = ""
webhook_secret_env = "MY_WEBHOOK_SECRET"
"#;
        let err = load_from_str_with(
            toml_text,
            None,
            env_map(&[("MY_WEBHOOK_SECRET", "valid-secret")]),
        )
        .unwrap_err();
        let msg = err.to_string();
        assert!(matches!(err, ConfigError::Validation(_)));
        assert!(
            msg.contains("specify at most one of `webhook_secret`, `webhook_secret_env`, or `webhook_secret_file`"),
            "expected mutual-exclusion error, got: {msg}"
        );
    }
}
