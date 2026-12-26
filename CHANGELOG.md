# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.4.0] - 2026-12-27

### Added

- Flexible TLS configuration for dedicated `admin.listen` listeners via
  `admin.tls` (`AdminTlsConfig`): omit to inherit top-level `[tls]`, set
  `admin.tls = false` for plain HTTP even when `[tls]` is enabled, set
  `admin.tls = true` to require inheriting `[tls]`, or configure `[admin.tls]`
  with dedicated `cert_path` and `key_path` (also reloaded on `SIGHUP`).
- `Config::admin_tls` and `AdminConfig::resolve_tls` helpers, plus
  `PartialEq`/`Eq` derives on `TlsConfig` and `AdminConfig`.
- Cursor pagination on `GET /outbox` via the optional `before_id` query parameter
  (backed by `Store::list_before`), keeping `Store::list` backwards compatible.
- `POST /outbox/requeue` (backed by `Store::requeue_dead`, returning the
  requeued `Vec<i64>` via SQLite `RETURNING`) to bulk-requeue dead-lettered rows
  for a bot by `limit` (default `100`, `1..=500`) or by explicit `update_ids`
  (`1..=500`), resetting `attempts`, `next_attempt_at`, and `last_error`, waking
  the bot's dispatcher, and returning the requeued `update_ids` list as an audit
  trail.
- `GET /status` (backed by `Store::status_counts`, `OutboxCounts`,
  `BreakerState`, `BreakerHandle`, and `Dispatcher::breaker_handle` /
  `Dispatcher::breaker_state`) returning a sorted per-bot operational snapshot
  of live circuit-breaker state (`closed`, `open`, `half_open`, or `unknown` if
  a breaker handle is omitted) and per-status outbox row counts.
- Operational OpenTelemetry metrics in `otel::Metrics`:
  `telegateway.updates.rate_limited`, `telegateway.updates.duplicate`,
  `telegateway.updates.shed`, `telegateway.updates.rejected` (with
  cardinality-safe `reason` labels — never attaching untrusted `bot_id` on
  `unknown_bot` 404s), and `telegateway.outbox.dead`.
- `Store::gauge_counts` and `OutboxGaugeCounts` to fetch per-bot `pending` and
  `dead` outbox counts in a single SQLite query.
- Zero-dependency in-process `metrics::MetricsRegistry` and optional Prometheus
  scrape endpoint `GET /metrics` (`text/plain; version=0.0.4; charset=utf-8`),
  enabled via `admin.metrics = true` on the admin router (guarded by
  `require_admin_auth`, isolated on `admin.listen` when set, and functional
  even without `[otel]`).
- `Dispatcher::with_metrics_registry` builder method to attach a
  `MetricsRegistry` without breaking `Dispatcher::new` callers.
- Per-bot delivery and policy tuning fields on `[[bots]]`:
  `delivery_timeout_secs` (`1..=300`, default `25`),
  `delivery_concurrency` (`1..=64`, overrides `outbox.delivery_concurrency`),
  `max_pending` (`>= 1`, overrides `outbox.max_pending`),
  `rate_limit_burst` (`1..=rate_limit_per_minute`, caps per-chat burst below
  `rate_limit_per_minute`), and `global_rate_limit_per_minute` (`>= 1`,
  aggregate per-bot limit checked after per-chat admission so one spamming chat
  cannot burn global quota).
- Optional per-bot downstream HMAC-SHA256 signing (`bots[].downstream_secret`,
  `32..=256` printable non-whitespace ASCII characters, redacted in `Debug`):
  attaches `X-Telegateway-Timestamp` (per-attempt Unix epoch seconds) and
  `X-Telegateway-Signature: sha256=<hex>` over
  `"{bot_id}.{timestamp}.{update_id}.{raw_body}"` on every outbound delivery
  attempt and `/outbox/replay`, plus `outbox::sign_downstream_payload` and
  `config::DEFAULT_DELIVERY_TIMEOUT_SECS`.
- Optional `[ingress]` webhook source-IP CIDR allowlist (`ingress` module with
  pure-`std` `IpCidr`, `IpAllowlist`, `IngressPolicy`, and
  `TELEGRAM_WEBHOOK_CIDRS`), enforced only on `POST /webhooks/{bot_id}` before
  body reading, secret validation, rate limiting, or outbox persistence.
  Supports IPv4, IPv6, dual-stack IPv4-mapped IPv6 (`::ffff:a.b.c.d`), and
  reverse-proxy forwarding header extraction (`ingress.proxy_header` set to
  `"x-forwarded-for"` or `"x-real-ip"`, with no cross-header fallback) gated on
  authenticating the TCP peer against `ingress.trusted_proxy_cidrs` whenever
  `ingress.trust_proxy_headers = true`.
- Unified `SIGHUP` live configuration hot-reload on Unix (always active, with or
  without `[tls]`): swaps per-bot `webhook_secret`, `downstream_url`
  (immediately resetting the bot's circuit breaker, syncing OTel/Prometheus
  breaker gauges to `0`, and waking cooldown sleeps for fast failover),
  `downstream_secret`, `delivery_timeout_secs`, `max_pending`,
  `rate_limit_per_minute`, `rate_limit_burst`, `global_rate_limit_per_minute`,
  and `[ingress]` settings without dropping connections or in-flight deliveries,
  alongside reloading all configured TLS certificate/key targets (`[tls]` and
  any custom `[admin.tls]`). Invalid configs fail closed (with TOML source lines
  stripped and serde type/value mismatch literals scrubbed from both `Display`
  and `Debug` so inline secrets are never logged) and retain the active
  configuration; startup-only changes (including `admin.tls`, `admin.metrics`,
  and per-bot `bot_token`, `allowed_updates`, and `delivery_concurrency`) and
  added/removed bot IDs emit warnings and report in `ReloadReport`.
- `AppState::reload_from_config`, `AppState::reload_from_path`,
  `AppState::snapshot`, `AppState::ingress`, `state::RuntimeSnapshot`,
  `state::ReloadReport`, `state::StartupConfig`, `config::validate`,
  `config::IngressConfig`, `config::ProxyHeader`,
  `IpAllowlist::has_wildcard_cidr`,
  `IngressPolicy::has_wildcard_trusted_proxy`, `CircuitBreaker::reset`,
  `BreakerHandle::reset`, `AdmissionPolicy::update_bot_limits`,
  `Dispatcher::new_with_shared_runtime`, and
  `routes::webhook::require_allowed_ip`.
- Support resolving configuration secrets from environment variables (`*_env`) or
  secret files (`*_file`) in addition to inline strings for
  `bots[].webhook_secret`, `bots[].bot_token`, `bots[].downstream_secret`, and
  `admin.token` (trailing `\r`/`\n` trimmed for secret files; `*_env` values
  used verbatim; secret files bounded to 16 KiB; relative paths resolved against
  the config file's parent directory; inline/`*_env`/`*_file` sources are
  mutually exclusive; `SIGHUP` hot-reload re-resolves rotated
  `webhook_secret_*` and `downstream_secret_*` sources, while `admin.token_*`
  and `bot_token_*` require a restart).
- CLI utility subcommands on `telegateway` (preserving default server mode when
  invoked without a subcommand, with global `--config` accepted before or after
  any subcommand and falling back to the `TELEGATEWAY_CONFIG` environment
  variable before `./config.toml` for both the server and all subcommands):
  - `telegateway check`: validates configuration (including `*_env`/`*_file`
    secret resolution) and parses both `[tls]` and custom `[admin.tls]` PEM
    files, printing non-fatal config warnings (unrecognized `allowed_updates`,
    `outbox.in_flight_max_age_secs` vs maximum effective bot
    `delivery_timeout_secs`, public or non-loopback plaintext `admin.listen`,
    and `[ingress]` proxy/wildcard warnings) to `stderr` and a redacted summary
    to `stdout`.
  - `telegateway healthcheck`: probes `/healthz` (or `/readyz` with `--ready`)
    derived from config `listen` + `[tls]`, or an explicit `--url` (with
    optional `--timeout-secs` and `--insecure`).
  - `telegateway register`: one-shot Telegram `setWebhook` registration for
    bots with a `bot_token` (or `bot_token_env`/`bot_token_file`) without
    starting the HTTP server (supports `--api-base` override and exits non-zero
    if any registration fails).
- `register::register_all_with_report`, `register::RegisterReport`,
  `register::BotRegisterOutcome`, and `register::BotRegisterStatus` for
  structured, config-ordered per-bot registration reporting.
- Non-breaking companion APIs for metrics, outbox recovery, reload, and circuit
  breaker safety: `outbox::InFlightResetReport`,
  `Store::reset_in_flight_with_report`, `Store::open_with_report`,
  `MetricsRegistry::inc_dead_lettered_by`,
  `outbox::in_flight_sweeper_with_metrics`, `outbox::MarkFailedOutcome`,
  `Store::mark_failed_with_outcome`, `AppState::reload_from_path_with_config`,
  `CircuitBreaker::generation`, `BreakerHandle::generation`,
  `CircuitBreaker::on_success_if_generation`, and
  `CircuitBreaker::on_failure_if_generation`.

### Changed

- **Breaking:** `Config` added a public `ingress: IngressConfig` field;
  library callers constructing `Config` literally must supply it.
- **Breaking:** `ConfigError::Parse` now stores a pre-formatted, sanitized
  `String` instead of `toml::de::Error`, stripping TOML source snippets and
  scrubbing literal values from `invalid type:` / `invalid value:` diagnostics
  so neither `Display` nor `Debug` can leak inline secrets.
- **Breaking:** `AdminConfig` added public fields `tls: Option<AdminTlsConfig>`
  and `metrics: bool` (defaults to `false` in TOML); library callers
  constructing `AdminConfig` literally must supply them.
- **Breaking:** `AppState::bots` was replaced by an atomic
  `runtime: Arc<RwLock<Arc<RuntimeSnapshot>>>` holding both bot configs and
  `IngressPolicy`, `AppState::bot(&self, id)` now returns
  `Option<Arc<BotConfig>>`, and `AppState` added public fields `breakers` (plus
  `AppState::breaker(&self, id)` helper), `breaker_resets`, `metrics: Arc<MetricsRegistry>`,
  `bot_rejection_attrs: Arc<HashMap<String, BotRejectionAttrs>>`, and
  `startup_config`, plus a private reload lock.
- **Breaking:** `BuiltApp` added a public `state: AppState` field.
- **Breaking:** `routes::admin::ListQuery` added a public `before_id: Option<i64>`
  field and `#[serde(deny_unknown_fields)]` so unknown query parameters on
  `GET /outbox` return `400 Bad Request` instead of being silently ignored;
  library callers constructing `ListQuery` literally must supply `before_id`.
- **Breaking:** `otel::Metrics` added public fields `updates_rate_limited`,
  `updates_duplicate`, `updates_shed`, `updates_rejected`, and `outbox_dead`;
  library callers constructing `otel::Metrics` literally must supply them.
- **Breaking:** `BotConfig` added public optional fields (`rate_limit_burst`,
  `global_rate_limit_per_minute`, `delivery_timeout_secs`,
  `delivery_concurrency`, `max_pending`, `downstream_secret`); library callers
  constructing `BotConfig` literally must supply them (existing TOML configs
  continue to work unchanged via `#[serde(default)]`).
- `app::build_router` (and `AppState::reload_from_config`) checks
  `outbox.in_flight_max_age_secs` against the effective downstream delivery
  timeout across configured bots when emitting the warning.
- Main and admin HTTP/HTTPS listeners in the `telegateway` binary now serve
  with `into_make_service_with_connect_info::<SocketAddr>()` so peer addresses
  are available to the ingress IP allowlist.
- Missing `bots[].webhook_secret` now returns `ConfigError::Validation` instead
  of `ConfigError::Parse` (so the error reports all three valid source keys),
  and `config::load_from_str` now resolves `*_env` and `*_file` secret sources.
- Removed `curl` from the `Dockerfile` runtime stage, set
  `ENV TELEGATEWAY_CONFIG=/data/config.toml` as the single config path source of
  truth (dropping the hardcoded `--config /data/config.toml` `CMD`), and
  switched `HEALTHCHECK` to
  `--interval=30s --timeout=10s --start-period=10s --retries=3 CMD ["telegateway", "healthcheck"]`,
  supporting both HTTP and HTTPS on any configured `listen` address with a
  smaller image attack surface.

### Fixed

- Emit OpenTelemetry and Prometheus `updates_dead_lettered` counters when rows
  are dead-lettered by the in-flight sweeper or startup outbox recovery.
- Discriminate `MarkFailedOutcome::DeadLettered` vs `MarkFailedOutcome::NotInFlight`
  (and check `Store::mark_dead`'s boolean result) so stale in-flight delivery
  completions for rows already reclaimed by the sweeper do not falsely increment
  dead-letter counters.
- Gate `SIGHUP` TLS certificate reloads on successful config reload (avoiding
  split-brain between old config and new certs), reload from updated
  `tls.cert_path`/`tls.key_path` and custom `[admin.tls]` paths live on
  `SIGHUP`, and install the `SIGHUP` signal listener at the start of server
  startup before config load, DB opening, and listener binding.
- Guard circuit-breaker transitions with a monotonic reset generation counter so
  an in-flight delivery failing against an old `downstream_url` cannot re-trip a
  breaker reset by `SIGHUP` hot-reload, and tighten the reload swap window
  across `RuntimeSnapshot`, rate limiters, and breaker resets.
- Reject non-regular files (FIFOs, directories, device nodes) on `*_file` secret
  sources before opening while preserving symlink support (e.g. Kubernetes
  Secret volume mounts).
- Clamp negative `limit` values in `Store::list_before` to `0` (preventing
  SQLite unbounded `LIMIT -1`), accumulate `Store::status_counts` with `+=`, and
  reject query strings or fragments in `telegateway register --api-base`.

## [0.3.0] - 2026-12-24

### Added

- `Store::ingress_precheck` and `IngressPrecheck` to run duplicate detection
  and queue-depth pre-checking in a single index-only SQLite query on webhook
  ingress.
- `Config::unknown_allowed_updates` to inspect unrecognized `allowed_updates`
  entries for post-subscriber startup warning emission.
- `AppState::bot_attrs` precomputed OpenTelemetry attribute cache (and
  `AppState::bot_attrs(&self, id)` helper).

### Changed

- **Breaking:** All configuration structs (`Config`, `BotConfig`, `TlsConfig`,
  `OutboxConfig`, `CircuitBreakerConfig`, `AdminConfig`, `OtelConfig`) now use
  `#[serde(deny_unknown_fields)]`; configs with extra or misspelled keys fail
  fast at startup instead of silently falling back to defaults.
- **Breaking:** `AppState` added a public `bot_attrs` field; library callers
  constructing `AppState` literally must supply it.
- **Breaking:** `routes::admin::list_outbox` and `routes::admin::replay`
  removed their redundant `headers: HeaderMap` parameter and internal auth
  check, relying on the `routes::admin::require_admin_auth` middleware layer.
- `bots[].allowed_updates` now validates `[a-z0-9_]{1,64}` syntax and logs a
  `WARN` in `app::build_router` for unrecognized update types instead of
  rejecting newer Telegram Bot API update names.
- Batched per-bot `max_dead_letters` cap pruning in `Store::prune` using the
  `(bot_id, status, id)` index.
- Fast-pathed `delivery_concurrency == 1` in `Dispatcher` to run chat groups
  inline without `Semaphore`, `JoinSet`, or per-group task spawning while
  sharing the same per-chat delivery logic.
- Shared a single `reqwest::Client` via Axum `State` in `example/echo-rust`.
- Added declarative `[lints.rust]` (`unsafe_code = "forbid"`,
  `missing_docs = "warn"`) and `[lints.clippy]` rules in `Cargo.toml`, and
  documented `Dispatcher::probe`.
- Excluded `example/`, `Dockerfile`, `.dockerignore`, and `.github/` from the
  published crates.io package (`Cargo.toml` `exclude`).
- Disabled the unused OpenTelemetry `logs` signal feature (retaining
  `internal-logs` for export-failure diagnostics via `tracing`).
- Added `codegen-units = 1` to `[profile.release]` (keeping `panic = "unwind"`
  for per-task panic isolation).
- Hardened CI with an MSRV (`1.94`) check job, `--locked` flags,
  `cargo package --locked` verification, an amd64 Docker build check, and
  prebuilt `cargo-audit` installation; pinned `Dockerfile` to
  `rust:1.100-bookworm` with BuildKit cargo cache mounts.
- **Breaking:** Upgraded `reqwest` (`0.12` → `0.13`, `rustls-no-provider`),
  `opentelemetry` / `opentelemetry-otlp` / `opentelemetry_sdk` (`0.32` →
  `0.33`), `tracing-opentelemetry` (`0.33` → `0.34`), `axum-server` (`0.8` →
  `0.9`), `toml` (`0.8` → `1`, adding TOML 1.1 syntax support),
  `constant_time_eq` (`0.3` → `0.6`), and dev-dependency `rcgen` (`0.13` →
  `0.14` with `aws_lc_rs`, removing `ring` from compiled dependencies). Public
  library APIs exposing `reqwest` types (`AppState::http`,
  `outbox::deliver_payload`, `register::{default_client, register_bot,
  register_bot_with_backoff, RegisterError::Request}`) now use `reqwest 0.13`.
- **Breaking:** Outbound HTTPS (`api.telegram.org`, HTTPS downstreams, HTTPS
  OTLP) now verifies certificates against the OS/platform trust store
  (`rustls-platform-verifier`) instead of compiled-in `webpki-roots`. The
  published Docker image installs `ca-certificates`, but bare-binary,
  distroless, or scratch deployments must provide a system CA bundle. (The
  platform verifier chain increases `Cargo.lock` from 311 to 348 packages.)
- Removed the redundant direct `sqlx-sqlite` dependency (already enabled by
  `sqlx`'s `sqlite` feature) and added a CI check ensuring only a single
  `reqwest` version is present in the dependency graph.

### Fixed

- Enable explicit `reqwest-rustls` on `opentelemetry-otlp` and unify `reqwest`
  on `0.13`, fixing HTTPS OTLP export and eliminating duplicate `reqwest`
  `0.12` + `0.13` builds.
- Scale `Dispatcher` claim limit with `delivery_concurrency`
  (`(concurrency * 2).max(32)`) so configured concurrency above 32 (up to 64)
  is actually reachable.
- Stop requeueing subsequent same-chat rows when an update is immediately
  dead-lettered on a permanent 4xx downstream response.
- Eagerly bind main and optional admin TCP listeners before spawning
  `auto_register` so port conflicts fail fast without calling Telegram's
  `setWebhook`.
- Clear `next_attempt_at` when marking rows delivered in
  `Store::mark_delivered`.

## [0.2.0] - 2026-12-13

### Added

- `UpdateKind::EditedBusinessMessage` support in `telegram::envelope` and
  `poll_answer.voter_chat` fallback for channel/anonymous poll votes.
- Zero-DOM streaming parser `telegram::envelope_from_str`, used on webhook
  ingress to validate JSON and extract routing fields without allocating an
  intermediate `serde_json::Value`.
- `Store::exists` covering-index duplicate check on webhook ingress (avoids
  reading up to 1 MiB payloads just to test existence).
- `migrations/003_indexes.sql` adding status-leading SQLite indexes
  (`(status, id DESC)` and `(status, created_at)`) for in-flight sweeps,
  pending-count gauges, admin listings, and hourly pruning.
- `benches/gateway.rs` reproducible performance benchmark (`cargo bench`)
  covering JSON envelope parsing, SQLite outbox queries at 50k rows, and
  end-to-end webhook ingress.
- `telegateway::ensure_crypto_provider()` helper to install the `aws-lc-rs`
  crypto provider for library callers and tests.
- `Store::open_with_max_attempts`, `Store::reset_in_flight_with_max_attempts`,
  `Store::wake_oldest_pending_excluding`,
  `in_flight_sweeper_with_max_attempts`, `Dispatcher::bot_id`, and
  `routes::admin::require_admin_auth` middleware.

### Changed

- **Breaking:** `AppState::bots` changed from `Arc<Vec<BotConfig>>` to
  `Arc<HashMap<String, BotConfig>>` for O(1) lookups without per-request
  `BotConfig` cloning.
- **Breaking:** `UpdateKind` added `EditedBusinessMessage`; exhaustive
  `match` expressions on `UpdateKind` in library callers must handle it.
- **Breaking:** Switched `rustls` crypto provider from `ring` to `aws-lc-rs`
  (post-quantum TLS support) and `reqwest` to
  `rustls-tls-webpki-roots-no-provider`; library callers constructing their
  own `reqwest::Client` must install a `rustls` crypto provider (e.g., via
  `telegateway::ensure_crypto_provider()`).
- Stricter `admin.token` validation: requires at least 32 printable
  non-whitespace ASCII characters.
- Batched `Store::prune` deletes (1,000 rows per batch) and raised SQLite
  pool headroom (`max_connections = 16`, `acquire_timeout = 5s`).
- Concurrent webhook auto-registration across bots (bounded to 8 in flight).
- Trimmed unused `tokio` and `tower` Cargo features, expanded `.dockerignore`,
  and synced `ARCHITECTURE.md`, `README.md`, and `docs/API.md`.

### Fixed

- Spawn main and admin HTTP/HTTPS servers as tasks so `tokio::select!` no
  longer drops them before `shutdown_tx` triggers graceful drain; cancel
  `auto_register` and `SIGHUP` tasks on shutdown and run blocking OTel
  shutdown on `spawn_blocking`.
- Keep `/healthz` and `/readyz` outside `LoadShedLayer`,
  `ConcurrencyLimitLayer`, and `RequestBodyLimitLayer` so orchestrator probes
  stay responsive during webhook traffic bursts.
- Prevent concurrent in-flight failures (`delivery_concurrency > 1`) from
  doubling circuit-breaker cooldown while the breaker is already within its
  open window.
- Dead-letter stale `in_flight` rows that have already reached `max_attempts`
  during startup and sweeper recovery, and guard `Store::requeue` with
  `status = 'in_flight'`.
- Preserve jitter at the 1-hour backoff ceiling in
  `Store::mark_failed_with_min_delay`.
- Stop waking the dispatcher on incoming webhooks while the circuit breaker
  is open; record latency and delivery logs on successful probes; wake at
  most one other backed-off row when a 4xx probe closes the breaker (avoiding
  attempt-burning across the full backlog if normal requests still fail);
  defer the first janitor prune by 5 minutes and use
  `MissedTickBehavior::Delay` on periodic timers.
- Enforce admin bearer-token authentication in middleware before
  `Query<ListQuery>` runs so unauthenticated invalid query strings return
  `401` instead of `400`.
- Reject missing `bot_token` in `register::register_bot` and treat non-JSON
  3xx/4xx Telegram API responses as non-retryable `RegisterError::Refused`.
- Record `bot_id` on webhook tracing spans only after verifying the bot
  exists, include `bot_id` in dispatcher supervisor labels, warn if
  `outbox.in_flight_max_age_secs <= 25`, and warn if global OTel metrics were
  already initialized.

### Security

- Redact `downstream_url` userinfo, path, and query string in
  `BotConfig::Debug`.
- Update `serde_json` (1.0.157, resolving RUSTSEC-2026-0649,
  RUSTSEC-2026-0650, RUSTSEC-2026-0659), `sqlx` (0.9.1 / `libsqlite3-sys`
  0.40.0, resolving RUSTSEC-2026-0459 and removing `.cargo/audit.toml`),
  `tokio` (1.54.2, resolving RUSTSEC-2026-0386), `rustix` (1.1.6, resolving
  RUSTSEC-2026-0486), and remaining semver-compatible dependencies.

## [0.1.5] - 2026-11-24

### Changed

- **Breaking:** `AppState` (and `AppState::bot`) moved from `app` into a new
  `state` module, so `app` and `routes` no longer import each other. Library
  callers must replace `telegateway::app::AppState` with
  `telegateway::state::AppState`. There is no re-export at the old path.

## [0.1.4] - 2026-11-10

### Fixed

- Enforce `outbox.max_pending` in a single statement (`Store::insert_with_cap`),
  closing the check-then-insert window a concurrent burst could overshoot.
- Spend rate-limit quota only after the dedupe lookup and the queue-cap check,
  so duplicate redeliveries, shed updates, and insert errors no longer burn
  tokens against a governor bucket that cannot refund them.
- Requeue stale in-flight rows at runtime via a new periodic sweeper task
  (`outbox.in_flight_sweep_secs`, `outbox.in_flight_max_age_secs`), so a row
  left in flight by a failed `mark_delivered` no longer head-of-line blocks
  its chat's queue until the next restart.
- Treat a 4xx answer to a half-open breaker probe as reachability: the breaker
  closes and the probed row returns to the queue instead of being dead-lettered.
- Wake the oldest pending row when a half-open probe finds no row due, so
  recovery is tested at cooldown cadence instead of waiting out a row backoff.
- Accept HTTP-date `Retry-After` values (IMF-fixdate, RFC 850, asctime) in
  addition to delta-seconds, clamped to the store's one-hour ceiling.
- Log a startup warning when the `[admin]` token is set without `admin.listen`,
  since `/outbox` and `/outbox/replay` then mount on the public listener.

### Changed

- Document that the dedupe window matches delivered-row retention, and that
  `outbox.max_attempts` counts total attempts including the initial delivery.
- Document the outbox in-flight sweeper settings in `config.example.toml`,
  `README.md`, and `ARCHITECTURE.md`.

## [0.1.3] - 2026-11-09

### Changed

- Upgrade `sqlx` and `sqlx-sqlite` dependencies from 0.8 to 0.9.0.
- Bump MSRV (`rust-version`) to 1.94.
- Adapt `Store::list` dynamic SQL query construction to `sqlx::QueryBuilder` for `SqlSafeStr` compatibility.
- Remove obsolete `RUSTSEC-2023-0071` ignore from `.cargo/audit.toml` as `rsa` dependency was dropped.

### Fixed

- Collapse nested `if` statements in outbox dispatcher requeue logic.

## [0.1.2] - 2026-11-09

### Added

- `bots[].allowed_updates` config: the list of update types passed to
  Telegram `setWebhook` during auto-registration. When unset, Telegram
  keeps its previous setting; pass `[]` for Telegram defaults. Invalid
  update types are rejected at config validation.

### Fixed

- Ignore `RUSTSEC-2026-0459` (libsqlite3-sys SQLite WAL page size
  mismatch) in `.cargo/audit.toml`; the database files live on a trusted
  host volume and the fix requires the sqlx 0.9 upgrade.

## [0.1.1] - 2026-11-07

### Fixed

- Dependency updates resolving 7 of 8 flagged CVEs: rustls 0.23.45 ->
  0.23.46 (4 GHSAs), rustls-webpki 0.103.15 -> 0.103.16, webpki-roots
  1.0.9 -> 1.0.11 (CVE-2026-111943), OpenTelemetry family 0.28 -> 0.32
  (sdk 0.32.1 fixes CVE-2026-48504; tracing-opentelemetry 0.29 -> 0.33).
  Same rustls updates in `example/echo-rust`. The remaining advisory,
  RUSTSEC-2023-0071 (`rsa`), has no fixed release, is not compiled into
  any telegateway target, and is ignored in `.cargo/audit.toml`.

## [0.1.0] - 2026-10-14

First release.

### Added

- Bounded per-chat concurrent delivery: `outbox.delivery_concurrency`
  (default 1, 1..=64). Different chats are delivered in parallel; one chat
  is always delivered in order, and a failed row blocks that chat's later
  rows until it is retried. Rows carry a `chat_key` column.
- Webhook ingress per bot (`POST /webhooks/{bot_id}`) with constant-time
  webhook-secret validation.
- Per-chat token-bucket rate limiting; rejections answer `200` so abusive
  traffic is not amplified by Telegram retries.
- Forwarding to private downstream bots with gateway headers
  (`x-telegateway-bot`, `x-telegateway-update-id`) and W3C `traceparent`
  propagation.
- Optional TLS termination via `[tls]` (Rustls); plain HTTP otherwise.
- Telegram webhook auto-registration (`auto_register` + `public_url` +
  per-bot `bot_token`); failures are logged, never fatal.
- Durable outbox: accepted updates are persisted to SQLite (WAL) before
  the gateway answers `200`, then delivered asynchronously with
  exponential backoff, 25 max attempts, and dead-lettering. `503` on
  persistence failure so Telegram retries.
- Outbox listing (`GET /outbox`) and replay API (`POST /outbox/replay`),
  guarded by the `[admin]` bearer token. See `docs/API.md`.
- Per-bot circuit breaker: fast-fail while open, half-open probe after
  the cooldown, doubling cooldown capped at `max_cooldown_secs`.
- OpenTelemetry export via `[otel]`: traces and per-bot metrics over
  OTLP/HTTP. Absent `[otel]`, every instrument is a no-op.
- `example/` with echo bots in Python, Go, and Rust behind one gateway
  config.
- JSON structured logs; `/healthz` and `/readyz` probes
  (`/readyz` checks the database).
- Bounded queues: `outbox.max_pending` sheds with `503` per bot;
  `outbox.max_dead_letters` caps dead letters per bot (plus 30-day age limit).
- Separate admin listener (`[admin] listen`) to keep admin routes off the
  public socket; admin token must be at least 32 characters.
- Load shedding (`503`) when the concurrency limit is saturated; request
  timeouts answer `504`.
- Webhook authentication happens before the body is parsed; the original
  bytes Telegram sent are stored and forwarded unchanged. Rate limiting
  keys on chat id, falling back to the sending user; duplicates do not
  consume quota.
- Downstream handling: 4xx (except 408/425/429) dead-letter immediately
  without tripping the breaker; `Retry-After` honored on 429/503;
  redirects are not followed; 5s connect timeout.
- Secrets (`bot_token`, `webhook_secret`, admin token) are redacted in
  `Debug`, and URLs are stripped from delivery and registration errors.
- Strict config validation (id/secret charsets, http/https URLs, https
  `public_url`, positive intervals, retention bounds).
- Supervised workers and graceful shutdown: dispatchers finish the
  in-flight delivery; a dead worker exits the process non-zero.
- SIGHUP reloads the TLS certificate and key.
- Webhook auto-registration retries with backoff.
- Container image `HEALTHCHECK` on `/healthz`.
- Delivery is at-least-once, per-bot sequential, best-effort ordered;
  downstream bots must dedupe on `update_id`.
- Release automation: `cargo publish` to crates.io and release binaries
  (Linux x86_64 and aarch64, macOS x86_64 and ARM64) on `v*` tags. See `docs/RELEASING.md`.

### Fixed

- `.gitignore` only ignores the root `config.toml`, so
  `example/config.toml` is committed.

[Unreleased]: https://github.com/rezhajulio/telegateway/compare/v0.4.0...HEAD
[0.4.0]: https://github.com/rezhajulio/telegateway/releases/tag/v0.4.0
[0.3.0]: https://github.com/rezhajulio/telegateway/releases/tag/v0.3.0
[0.2.0]: https://github.com/rezhajulio/telegateway/releases/tag/v0.2.0
[0.1.5]: https://github.com/rezhajulio/telegateway/releases/tag/v0.1.5
[0.1.4]: https://github.com/rezhajulio/telegateway/releases/tag/v0.1.4
[0.1.3]: https://github.com/rezhajulio/telegateway/releases/tag/v0.1.3
[0.1.2]: https://github.com/rezhajulio/telegateway/releases/tag/v0.1.2
[0.1.1]: https://github.com/rezhajulio/telegateway/releases/tag/v0.1.1
[0.1.0]: https://github.com/rezhajulio/telegateway/releases/tag/v0.1.0
