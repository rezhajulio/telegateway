# telegateway — Architecture

## 1. Overview

telegateway is a reverse-proxy gateway for Telegram bots. It is the single
internet-facing ingress point: Telegram delivers webhook updates to it, and it
authenticates, admits, and forwards each update to the correct internal bot.

The gateway owns acceptance (is this update authentic, allowed, and
routable?). The bot owns meaning (what the update does). This separation
lets admission policy, rate limiting, and telemetry be managed once, instead
of reimplemented in every bot.

## 2. Goals and non-goals

Goals:

- Authenticate every inbound update via Telegram's webhook secret.
- Enforce per-bot and per-chat admission policy before expensive bot work.
- Route updates to the correct downstream bot over the private network.
- Emit structured, correlatable logs for every accepted update.
- Stay small: one static binary with an embedded SQLite outbox, no external database, no control plane.

Non-goals:

- Running bot business logic inside the gateway.
- Generic API management (OAuth, billing, plugin marketplaces).
- Exactly-once delivery — not realistic across HTTP boundaries; the gateway
  is at-least-once with Telegram-side retries.
- Certificate issuance and renewal. The gateway can terminate TLS with
  certificates you provide, but getting and renewing them stays your job
  (certbot, Caddy, your internal CA).

## 3. System context

```mermaid
flowchart TB
    subgraph public["Public"]
        internet("Public internet")
        edge["TLS edge (e.g. Caddy)<br/>TLS, coarse limits"]
    end
    subgraph private["Private network"]
        gateway["telegateway<br/>acceptance boundary"]
        bot_media["bot: media"]
        bot_pythonid["bot: pythonid"]
        bot_notes["bot: notes"]
    end

    internet -->|"POST /webhooks/:bot_id"| edge
    edge --> gateway
    gateway --> bot_media
    gateway --> bot_pythonid
    gateway --> bot_notes
```

Trust boundaries:

- **Public boundary** — only the TLS edge and the gateway are internet-facing.
  The gateway validates the webhook secret before parsing or acting on the
  update body. The route alias (`:bot_id`) identifies a bot; it is not a
  credential.
- **Internal boundary:** downstream bots are reachable only on the private
  network. A caller that can reach a bot directly bypasses admission policy,
  so bots must never be exposed publicly.

## 4. Request lifecycle

```
1. Allowlist      optional [ingress] source-IP CIDR check on webhook routes (403 before body/secret)
2. Authenticate   verify bot exists and X-Telegram-Bot-Api-Secret-Token in constant time before parsing body
3. Adapt & Dedupe extract (update_id, kind, chat_key/user_key); check duplicate before consuming quota
4. Admit          token bucket on chat (or sender user); rejections answer 200; memory pruned hourly
5. Persist        verify outbox.max_pending cap (shed 503 if reached); write original raw bytes to outbox
6. Observe        structured log: bot_id, update_id, kind, chat
```

Delivery to the downstream bot happens asynchronously (see section 6).
The ingress path answers 200 as soon as the update is durable.

Response contract with Telegram:

| Outcome                          | Status | Rationale                                  |
| -------------------------------- | ------ | ------------------------------------------ |
| Accepted into the outbox         | 200    | Normal path; delivery is async.            |
| Duplicate update_id              | 200    | Already queued; Telegram redelivered.      |
| Rejected by admission policy     | 200    | Telegram must not retry a policy decision. |
| Source IP blocked by `[ingress]` | 403    | Rejected before reading body or secret; probes/admin unaffected. |
| Malformed update / bad secret / unknown bot | 4xx | Client error; retrying won't help. Secret checked before parse. |
| Outbox unavailable / queue full  | 503    | Retryable (`max_pending` reached or DB busy); Telegram will redeliver. |
## 5. Components

| Module            | Responsibility                                                        |
| ----------------- | --------------------------------------------------------------------- |
| `config`          | TOML loading and validation. Fails fast on bad config.                |
| `ingress`         | Pure-`std` IPv4/IPv6 CIDR matcher, Telegram webhook subnets, and proxy-header IP extraction. |
| `app`             | Router assembly, per-bot dispatchers, middleware stack.               |
| `state`           | Shared `AppState` injected into every handler, plus atomic `SIGHUP` hot-reload. |
| `routes::health`  | `/healthz` (liveness) and `/readyz` (readiness, checks the outbox).   |
| `routes::webhook` | Ingress IP allowlist middleware and handler: allowlist → authenticate → adapt → admit → persist → log. |
| `routes::admin`   | `/outbox` listing (with cursor pagination), `/outbox/replay`, `/outbox/requeue`, `/status`, and optional `/metrics`, bearer-token guarded. |
| `metrics`         | Lock-free in-process atomic registry and Prometheus text exposition renderer. |
| `outbox::store`   | SQLite persistence: insert, atomic claim, retry bookkeeping, prune.    |
| `outbox::dispatch`| Per-bot delivery tasks reading live bot configs, with exponential-backoff retries, janitor, and stale-claim sweeper. |
| `outbox::breaker` | Per-bot circuit breaker: fast-fail while downstream is down.          |
| `telegram`        | Adapter: raw Telegram JSON → routing envelope.                        |
| `policy`          | Per-bot, per-chat token-bucket admission control with live quota reload. |

## 6. Durability: the outbox

An accepted update is a promise. The gateway keeps it in SQLite (WAL mode)
before answering Telegram, so a crashed or downed bot loses nothing.

- **Ingest** writes the original raw JSON bytes with `INSERT OR IGNORE` on
  `(bot_id, update_id)`; a Telegram redelivery is a no-op. If a bot's pending
  plus in-flight rows reach its effective cap (`bots[].max_pending`, falling
  back to `outbox.max_pending`), new updates are shed with 503.
- **Delivery** runs one task per bot. It claims due rows atomically
  (`UPDATE ... RETURNING`, bumping `attempts`), forwards each downstream
  with a 5s connect timeout, a 25s default total timeout (overridable per bot
  via `bots[].delivery_timeout_secs`, 1–300s), no redirect following, the
  gateway correlation headers, and (when `bots[].downstream_secret` is set)
  `X-Telegateway-Timestamp` and `X-Telegateway-Signature`. Inbound request
  timeout yields status 504 (note that synchronous `POST /outbox/replay` runs
  under this 30s inbound timeout); downstream delivery timeouts are retried in
  the outbox (or return 502 on admin replay). Delivery errors strip downstream
  and Telegram URLs to prevent credential leaks.
- **Downstream status**: 4xx responses (except 408, 425, 429) dead-letter
  immediately and do not trip the circuit breaker. `Retry-After` headers on
  429 and 503 are honored.
- **Retries** back off exponentially (5s doubling, ±20% jitter, capped at
  1h). After `outbox.max_attempts` failures the row is dead-lettered with
  its last error; `GET /outbox` lists the trail.
- **Crashes and stuck claims**: on open, rows left `in_flight` are requeued
  as `pending` (or dead-lettered if they already reached `outbox.max_attempts`).
  At runtime a sweeper checks `in_flight` rows whose claim is older than
  `outbox.in_flight_max_age_secs` (default 600) every
  `outbox.in_flight_sweep_secs` (default 60), dead-lettering rows that
  exhausted `max_attempts` and requeuing the rest so one stuck claim cannot
  head-of-line block later updates in its chat. On startup, the gateway warns
  if `in_flight_max_age_secs` is at or below the maximum effective delivery
  timeout across configured bots. Delivery is at-least-once;
  downstream bots dedupe on `update_id`.
- **Circuit breaker**: each bot has an in-memory breaker (closed → open →
  half-open). After `circuit_breaker.failure_threshold` consecutive
  failures the dispatcher stops attempting delivery entirely instead of
  burning retry attempts against a dead endpoint; requeuing rows while open
  no longer increments attempts. After `circuit_breaker.cooldown_secs` one
  probe goes out: success closes the breaker and wakes the bot's pending rows
  for immediate drain; failure reopens it with a doubled cooldown, capped at
  `max_cooldown_secs`. State is in-memory like the rate limiter.
- **Hygiene & Schema**: a janitor prunes delivered rows after
  `outbox.delivered_retention_days` (default 7) and dead letters after
  30 days or beyond `outbox.max_dead_letters` per bot (oldest first). The schema enforces a status CHECK constraint and has an
  index tuned for atomic claims.
- **Ordering**: per-chat order is preserved (a failed row stops its chat's later rows until retried or dead-lettered), with no ordering across chats. Delivery concurrency defaults to 1 (at most one delivery in flight at a time, draining claimed rows one chat group at a time — per-chat order is preserved, not global `update_id` order across chats); when configured higher via `outbox.delivery_concurrency` or per-bot `bots[].delivery_concurrency`, updates for different chats are delivered concurrently up to that bound, while updates for the same chat remain strictly sequential in outbox insertion (`id`) order. Downstream must deduplicate on `update_id`.
One crate, one binary.

## 7. Design patterns

The codebase uses a small set of patterns, each mapped to the problem it
solves:

- **Decorator** — cross-cutting concerns (request tracing, body-size limit,
  timeout, concurrency guard, admin auth) are Tower/Axum layers wrapping the
  core router. Each layer adds behavior without changing the handler.
- **Chain of Responsibility** — the webhook handler is a pipeline of stages
  (authenticate → adapt → dedupe → admit → persist). Each stage either passes
  the request on or terminates it with a response.
- **Strategy** — admission policy is selected per bot from configuration
  (per-bot quotas, optional burst caps, and optional aggregate bot limits over
  a shared token-bucket mechanism).
- **Adapter** — `telegram::envelope` / `telegram::envelope_from_str` convert
  Telegram's update JSON into the gateway's internal routing envelope. The
  gateway never interprets bot business logic; it only needs `update_id`,
  kind, and chat key.
- **Observer** — every forwarding decision emits a structured tracing event
  and optional OpenTelemetry spans/metrics without the handler knowing about
  sinks.
- **State** — the per-bot circuit breaker is a state machine: closed → open →
  half-open.

Not used: inheritance hierarchies, singletons, plugin frameworks. Shared
state is an explicit `Arc<AppState>`.

## 8. Configuration

TOML file, validated at startup; the process refuses to start on invalid
config rather than serving with a half-loaded one. Secrets (`bots[].webhook_secret`,
optional `bots[].bot_token`, optional `bots[].downstream_secret`, and `admin.token`)
can be supplied inline in the TOML file, read from environment variables (`*_env`),
or read from secret files (`*_file`, capped at 16 KiB, trimming trailing `\r`/`\n`,
and resolving relative paths against the config file's directory). Each secret's
inline, `*_env`, and `*_file` keys are mutually exclusive; resolved values pass
through the same validation rules and never appear in logs, debug formatting, or
error messages.

On Unix, a unified `SIGHUP` handler runs unconditionally (whether or not
`[tls]` is enabled) to hot-reload `--config` in place without dropping active
connections or in-flight deliveries:

- Per-bot `webhook_secret`, `downstream_url`, `downstream_secret`,
  `delivery_timeout_secs`, `max_pending`, `rate_limit_per_minute`,
  `rate_limit_burst`, `global_rate_limit_per_minute`, and `[ingress]` source-IP
  allowlist settings are updated live with concurrent reloads serialized by a
  reload mutex. Because `reload_from_path` reloads through `config::load`,
  rotated `*_file` and `*_env` secret sources (`webhook_secret_*` and
  `downstream_secret_*`) are re-resolved on every `SIGHUP`. `bots` and `ingress`
  are swapped together as a single
  `Arc<RuntimeSnapshot>` inside `Arc<RwLock<Arc<RuntimeSnapshot>>>` shared
  across handlers and `Dispatcher` tasks; an in-flight request that already
  passed `require_allowed_ip` middleware before the swap may read the post-swap
  `BotConfig` in the handler (which fails closed with `401` on secret mismatch).
  Rate-limiter updates (replacing only limiters whose per-chat quota, burst, or
  global limit changed) and circuit-breaker resets (syncing OTel/Prometheus
  breaker gauges to `0` and waking any open cooldown sleep when a bot's
  `downstream_url` changes so failover takes effect immediately) apply
  immediately after the snapshot swap.
- Rotating `webhook_secret` via `SIGHUP` switches expected verification
  immediately with no dual-secret grace window — Telegram will receive `401`
  until `setWebhook` is re-run with the new secret.
- The same `SIGHUP` also reloads all configured TLS certificate and private key
  files (`[tls]` and any custom `[admin.tls]`, including updated `cert_path` /
  `key_path` values when TLS was enabled at startup) — gated on the config
  reload succeeding so a bad config never rotates TLS certs out from under the
  retained config.
- Invalid configs fail closed: an error is logged (with TOML source lines
  stripped and serde type/value mismatch literals scrubbed from both `Display`
  and `Debug` so inline secrets cannot leak) and both the previous active
  configuration and previous TLS certificates remain untouched. Validation
  includes `[tls]` and `[admin.tls]` file existence checks, so non-atomic cert
  replacement that momentarily removes a cert file will reject the reload.
- Changes to startup-only settings (`listen`, `outbox.*`, `circuit_breaker.*`,
  `admin.*` including `admin.metrics` and `admin.tls` mode changes, `otel.*`,
  toggling `[tls]` on/off, `public_url`, `auto_register`, and per-bot
  `bot_token`, `allowed_updates`, and `delivery_concurrency`) or adding/removing
  bot IDs log a warning stating that a full restart (or manual `setWebhook`) is
  required, while still applying reloadable updates to all matching existing
  bots. Removed bots remain live until restart (revocation requires restart or
  rotating `webhook_secret`).

With `auto_register = true` and `public_url` set, the gateway calls
`setWebhook` for every bot that has a `bot_token` when it starts, in a
background task after the listener binds, retrying failures with backoff.
Bots without a token are skipped.

## 9. Security

- Optional `[ingress]` source-IP CIDR allowlist filters `POST /webhooks/{bot_id}`
  before body buffering, concurrency permits, or secret checks (returning 403),
  while never blocking `/healthz`, `/readyz`, or admin routes. An empty
  allowlist (`telegram_ip_allowlist = false` and `allow_cidrs = []`) allows all
  source IPs. Non-zero CIDR host bits are masked to the canonical network
  prefix; IPv4 CIDRs match IPv4 and dual-stack IPv4-mapped IPv6
  (`::ffff:a.b.c.d`), IPv6 CIDRs match native IPv6, and Telegram's published
  ranges (`149.154.160.0/20`, `91.108.4.0/22`) can be enabled via
  `telegram_ip_allowlist = true`.
- Behind a reverse proxy (`ingress.trust_proxy_headers = true`),
  `ingress.trusted_proxy_cidrs` must be non-empty; forwarding headers are
  honored **only** when the TCP peer matches `trusted_proxy_cidrs` (untrusted
  direct callers are always evaluated against their TCP peer IP, and a `/0`
  wildcard CIDR in `trusted_proxy_cidrs` logs a `WARN` because trusting all
  peers allows any direct caller to spoof forwarded headers). Only the
  configured `ingress.proxy_header` (`"x-forwarded-for"` rightmost entry, or
  `"x-real-ip"`) is inspected with no cross-header fallback, and present-but-blank
  or malformed header values fail closed (`403`). Single-hop proxies can use
  either `"x-forwarded-for"` or `"x-real-ip"`. In a multi-hop chain (e.g.
  CDN → proxy → gateway), either configure the trusted edge proxy to forward
  the original client IP via a single overwritable header
  (`proxy_header = "x-real-ip"` set by the trusted edge), or understand that
  placing CDN ranges in `allow_cidrs` delegates Telegram-IP verification to the
  CDN rather than enforcing Telegram CIDRs at `telegateway`.
- Webhook secrets are compared in constant time.
- Unknown bot ids return 404 without distinguishing "no such bot" from
  "wrong secret" beyond the status code — both are unauthenticated callers.
- Request bodies are capped at 1 MiB; Telegram updates are a few KiB.
- The gateway adds `X-Telegateway-Bot` and `X-Telegateway-Update-Id` headers
  downstream so bots can correlate and deduplicate (`update_id` is unique per
  bot).
- Optional downstream authentication: when `bots[].downstream_secret`
  (32–256 printable non-whitespace ASCII characters) is configured, every
  outbound delivery attempt (including retries and `/outbox/replay`) carries
  `X-Telegateway-Timestamp` (fresh Unix epoch seconds) and
  `X-Telegateway-Signature: sha256=<hex>`, an HMAC-SHA256 (`aws-lc-rs`) over
  `"{bot_id}.{timestamp}.{update_id}.{raw_body}"`. `downstream_secret` is
  redacted in `Debug` output alongside `bot_token` and `webhook_secret`.
- Outbound TLS uses Rustls (`aws-lc-rs`) with the platform certificate verifier; no OpenSSL dependency.

## 10. Observability

- JSON structured logs via `tracing`; verbosity controlled by `RUST_LOG`.
- Every forwarded update logs `bot_id`, `update_id`, update kind, chat key,
  downstream status, and latency in milliseconds.
- Rejections log the reason (`bad webhook secret`, `rate limited`, …) at
  `WARN`.
- `/healthz` and `/readyz` are scrape-friendly probes for orchestrators.
- OpenTelemetry (optional, via `[otel]`): traces and metrics exported over
  OTLP/HTTP to a collector. Spans cover ingress, delivery, breaker probes,
  replays, and webhook registration; metrics are per-bot counters (accepted,
  delivered, failed, dead-lettered, replayed, rate-limited, duplicate, shed,
  and webhook ingress validation rejections by `reason`), delivery latency,
  pending and dead-lettered outbox depth (refreshed together in a single SQLite
  query via `Store::gauge_counts`), and breaker state (0 closed / 1 open / 2
  half-open). To prevent cardinality explosions, HTTP 404 rejections for
  unconfigured bots record only `reason="unknown_bot"` and never attach the
  untrusted `bot_id` path parameter.
- Prometheus scrape endpoint (optional, via `[admin] metrics = true`): mounts
  `GET /metrics` on the admin router (guarded by `require_admin_auth` and
  isolated on `admin.listen` when configured), backed by a zero-dependency
  lock-free `MetricsRegistry` plus live SQLite `Store::gauge_counts()` reads
  (degrading gracefully to in-memory counters and breaker state if SQLite is
  unavailable). Works independently of `[otel]`.
- Downstream requests carry W3C `traceparent` headers. Export is batched and
  async — a dead collector only drops telemetry, never requests. Outbox gauges
  report 0 for idle bots. SIGTERM / SIGINT trigger graceful shutdown with
  provider flush; dispatchers finish any in-flight delivery before stopping.
  If a dispatcher task exits unexpectedly, the process terminates with non-zero
  status so the orchestrator can restart it. SIGHUP triggers live reloading of
  reloadable bot configs, `[ingress]` allowlist settings, and all configured
  TLS certificate and private key files (`[tls]` and any custom `[admin.tls]`).
## 11. Failure handling

- The outbox is the durability boundary: once Telegram gets a 200, the
  update survives gateway restarts and downstream outages.
- A 503 tells Telegram to retry; a policy rejection answers 200 so abusive
  traffic is not amplified by retries.
- Delivery is at-least-once; downstream bots dedupe on `update_id`.
- `ConcurrencyLimitLayer` (512) and `LoadShedLayer` bound in-flight webhook
  and admin work; excess requests are shed with 503 instead of queueing
  unboundedly. `/healthz` and `/readyz` bypass load shedding so orchestrator
  probes stay responsive under load.
- Panics in a handler cannot take down the process: each connection is an
  independent Tokio task.
## 12. Deployment

Single static binary. Recommended topology: TLS edge → telegateway →
bots, all on one private container network. Without an edge, the gateway
terminates TLS itself from the `[tls]` config section (and optionally
overrides TLS on a dedicated `admin.listen` via `admin.tls`). The gateway keeps
local state in the outbox SQLite file (bind-mounted or on a volume in
containers); rate-limiter state is in-memory and safe to lose. Single-node
by design: replicating the gateway would need shared outbox storage.
