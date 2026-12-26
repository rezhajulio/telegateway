# telegateway

[![CI](https://github.com/rezhajulio/telegateway/actions/workflows/ci.yml/badge.svg)](https://github.com/rezhajulio/telegateway/actions/workflows/ci.yml)
[![GitHub release](https://img.shields.io/github/v/release/rezhajulio/telegateway)](https://github.com/rezhajulio/telegateway/releases)
[![License: AGPL v3](https://img.shields.io/badge/License-AGPL_v3-blue.svg)](LICENSE)

🛰️ A reverse-proxy gateway for Telegram bots — webhook ingress, per-chat rate limiting, and structured observability in a single static binary.

`telegateway` sits between Telegram and your bots. Telegram delivers webhook updates to it; it validates the webhook secret, applies per-chat admission policy, forwards the update to the right internal bot, and emits structured logs for every decision. Your bots stay on the private network and never see the public internet.

## Why telegateway?

- **One ingress for every bot.** `POST /webhooks/:bot_id` routes to any number of downstream bots, each with its own secret and policy. A new bot is five lines of TOML.
- **Accepted means kept.** Updates are persisted to a local SQLite outbox before Telegram gets its `200`, then delivered asynchronously with retries. A downed bot loses nothing.
- **Abuse protection before the expensive work.** Per-chat token buckets reject flooding chats before a single download starts. Policy rejections answer `200` so Telegram doesn't retry them.
- **Bots stay private.** The gateway is the only internet-facing component. Downstream bots listen on the private network, so a forged update can't bypass admission.
- **Observable by default.** JSON structured logs carry `bot_id`, `update_id`, kind, chat, downstream status, and latency on every forwarded update. `RUST_LOG=debug` when you need the details.
- **Small and boring.** One static binary with an embedded SQLite outbox, no external database, no control plane. Around 6 MB RSS at idle.

## Quick start

1. Copy the example config and fill in your bots:

```sh
cp config.example.toml config.toml
$EDITOR config.toml
```

2. Run it:

```sh
./telegateway --config config.toml
# {"level":"INFO","fields":{"addr":"127.0.0.1:8080","server":"main","message":"listening (http)"}}
```

3. Let the gateway register the webhooks itself. Add to `config.toml`:

```toml
public_url = "https://gateway.example.com"
auto_register = true
```

and put each bot's token from [@BotFather](https://t.me/BotFather) in its
`[[bots]]` section as `bot_token` (or `bot_token_env` / `bot_token_file`). On startup the gateway calls `setWebhook`
for every bot that has a token and logs the result:

```sh
./telegateway --config config.toml
# {"level":"INFO","fields":{"bot_id":"mediadownloadbot","url":"https://gateway.example.com/webhooks/mediadownloadbot"},"message":"webhook registered"}
```

Telegram now delivers updates to the gateway, which forwards them to your
bot's internal endpoint. `config.toml` is gitignored, so tokens stay on your
machine. Bots without a token are skipped.

## Routes

| Method | Path                | Description                                 |
| ------ | ------------------- | ------------------------------------------- |
| `POST` | `/webhooks/:bot_id` | Telegram webhook ingress for bot `:bot_id`. |
| `GET`  | `/healthz`          | Liveness probe.                             |
| `GET`  | `/readyz`           | Readiness probe (checks the outbox database). |
| `GET`  | `/outbox`           | List outbox rows with optional `before_id` cursor pagination (admin token only; on admin listener if configured). |
| `POST` | `/outbox/replay`    | Replay an update synchronously (admin token only; on admin listener if configured). |
| `POST` | `/outbox/requeue`   | Bulk-requeue dead-lettered updates for a bot (admin token only; on admin listener if configured). |
| `GET`  | `/status`           | Per-bot circuit-breaker state and outbox counts summary (admin token only; on admin listener if configured). |
| `GET`  | `/metrics`          | Prometheus text scrape endpoint (when `admin.metrics = true`; admin token only; on admin listener if configured). |
### Webhook response contract

| Status | Meaning                                                        |
| ------ | -------------------------------------------------------------- |
| `200`  | Update accepted into the outbox, duplicate, or rejected by admission policy. |
| `400`  | Malformed update (missing `update_id`).                        |
| `401`  | Wrong or missing webhook secret (verified before body parse).   |
| `403`  | Source IP rejected by the optional `[ingress]` CIDR allowlist (checked before body parse and secret verification). |
| `404`  | Unknown bot id.                                                |
| `503`  | Outbox unavailable, bot queue cap (`max_pending`) reached, or excess concurrent requests shed (Telegram will retry). |

Accepted updates are delivered to the downstream bot asynchronously with
retries; a downed bot no longer produces a `502`. Ingress verifies the bot
and secret before parsing the body, storing and forwarding the exact raw
bytes Telegram sent without re-serialization. Rate limiting keys on the chat
or, when absent, the sending user; duplicate updates are checked before quota
is consumed, and limiter state is pruned hourly. When
`bots[].global_rate_limit_per_minute` rejects a request after the per-chat
limiter admitted it, that request still consumes a per-chat token (intentional
ordering so a single spamming chat cannot exhaust the bot's global bucket).
Forwarded requests carry `X-Telegateway-Bot` and `X-Telegateway-Update-Id`
headers; when `bots[].downstream_secret` is configured, every delivery attempt
(including retries and `/outbox/replay`) also carries `X-Telegateway-Timestamp`
(fresh Unix epoch seconds) and `X-Telegateway-Signature` (`sha256=<hex>`
HMAC-SHA256 over `"{bot_id}.{timestamp}.{update_id}.{raw_body}"`), and both are
omitted when unset. Downstream verifiers should require both headers, reject
timestamps outside an acceptable skew window (e.g., ±5 minutes), recompute the
HMAC over `"{X-Telegateway-Bot}.{X-Telegateway-Timestamp}.{update_id}.{raw_body}"`
and compare in constant time, use a unique `downstream_secret` per bot, and
deduplicate on `(bot_id, update_id)` (note that ad-hoc `POST /outbox/replay`
with a JSON `payload` signs the reserialized JSON body actually transmitted on
the wire). Delivery is at-least-once and preserves per-chat order (with
configurable `outbox.delivery_concurrency` across different chats, overridable
per bot). Dedupe window equals delivered-row retention: rows are pruned after
`outbox.delivered_retention_days` (default `7`), so redeliveries of older
updates are re-processed — at-least-once semantics.

### Dead letters

Updates that exhaust their retries land in the dead-letter trail, where they can
be listed via `GET /outbox` (with `before_id` cursor pagination), replayed
synchronously via `POST /outbox/replay`, or bulk-requeued via
`POST /outbox/requeue`. Bulk requeue intentionally bypasses `outbox.max_pending`
(which can cause webhook ingress to shed `503` until drained) and delivers
requeued rows out of order relative to newer already-delivered updates for the
same chat; `update_ids` mode is idempotent on retry, whereas `limit` mode is
**not** idempotent on retry (a timeout-then-retry requeues the next batch, and
the returned `update_ids` list serves as the audit trail). See
[docs/API.md](docs/API.md) for the full API reference: webhook ingress, probes,
outbox listing, replay, bulk requeue, `/status`, and `/metrics`.

## Configuration

`telegateway --config config.toml` (falls back to `TELEGATEWAY_CONFIG`, then `./config.toml`):

```toml
listen = "127.0.0.1:8080"

[outbox]
path = "outbox.db"          # SQLite file holding queued updates
max_attempts = 25           # total attempts (including the first) before dead-lettering
in_flight_sweep_secs = 60   # how often to requeue stale in-flight rows
in_flight_max_age_secs = 600 # an in-flight claim older than this is requeued

# [admin]
# token = "change-me-to-a-long-random-value-at-least-32-chars"
# listen = "127.0.0.1:9090"    # optional separate listener for admin routes
# tls = false                  # optional: false (plain HTTP), true (require [tls]), or [admin.tls] table
# metrics = true               # optional Prometheus /metrics scrape endpoint
[[bots]]
id = "mediadownloadbot"
downstream_url = "http://127.0.0.1:8081/webhook"
webhook_secret = "a-long-random-value"
rate_limit_per_minute = 30
```

| Key                          | Description                                                 |
| ---------------------------- | ----------------------------------------------------------- |
| `listen`                     | Socket address to bind (default `127.0.0.1:8080`).           |
| `outbox.path`                | SQLite file for the durable outbox (default `outbox.db`).   |
| `outbox.max_attempts`         | Total delivery attempts, including the initial one, before dead-lettering (default `25`). |
| `outbox.poll_interval_ms`    | Retry sweep interval (default `1000`).                      |
| `outbox.delivered_retention_days` | Prune delivered rows after N days (default `7`; dead letters after 30; 1–36500). |
| `outbox.max_pending`         | Max pending+in-flight rows per bot before 503 shedding (default `10000`, min `1`; overridable per bot). |
| `outbox.max_dead_letters`    | Dead letters kept per bot; oldest beyond this are pruned hourly (default `10000`, min `1`). |
| `outbox.delivery_concurrency` | Max concurrent deliveries per bot across different chats (default `1`, 1–64; downstream will see up to N concurrent requests; overridable per bot). |
| `outbox.in_flight_sweep_secs` | How often the runtime sweeper looks for stale in-flight rows (default `60`, 1–3600). |
| `outbox.in_flight_max_age_secs` | In-flight rows claimed longer ago than this are requeued as pending, keeping attempts and backoff (default `600`, 1–86400; keep above the maximum effective delivery timeout across bots so a slow downstream is not duplicated). |
| `circuit_breaker.failure_threshold` | Consecutive failures that trip the breaker (default `5`, min `1`). |
| `circuit_breaker.cooldown_secs` | Pause before a recovery probe (default `60`, min `1`). |
| `circuit_breaker.max_cooldown_secs` | Cap for doubling cooldown (default `600`, must be `>= cooldown_secs`). |
| `admin.token`                | Bearer token for the admin API (`/outbox`, `/outbox/replay`, `/outbox/requeue`, `/status`, and optional `/metrics`; min 32 printable non-whitespace ASCII chars). Mutually exclusive with `admin.token_env` and `admin.token_file`; exactly one is required when `[admin]` is present. Routes absent when `[admin]` is unset. |
| `admin.token_env`            | Environment variable name (`[A-Za-z_][A-Za-z0-9_]*`) holding the admin bearer token; value is used verbatim and intentionally **not** trimmed. Mutually exclusive with `admin.token` and `admin.token_file`. |
| `admin.token_file`           | Path to a file (max 16 KiB) holding the admin bearer token (trailing `\r`/`\n` trimmed; relative paths resolve from the config file's directory). Mutually exclusive with `admin.token` and `admin.token_env`. |
| `admin.listen`               | Optional separate address for admin API; absent from public listener when set. |
| `admin.tls`                  | Optional TLS override for `admin.listen` (requires `admin.listen`). Omitted: inherit top-level `[tls]`; `false`: plain HTTP; `true`: require inheriting `[tls]`; `[admin.tls]` table with `cert_path` and `key_path`: dedicated certificate and key. |
| `admin.metrics`              | Expose Prometheus `GET /metrics` on the admin router (default `false`). |
| `otel.endpoint`              | OTLP/HTTP collector base URL for traces and metrics. Export off when unset. |
| `otel.service_name`          | `service.name` resource attribute (default `telegateway`).  |
| `ingress.telegram_ip_allowlist` | Restrict `POST /webhooks/:bot_id` to Telegram's official webhook subnets (`149.154.160.0/20`, `91.108.4.0/22`, default `false`). When both this is `false` and `allow_cidrs` is empty, all source IPs are allowed. Hot-reloadable via `SIGHUP`. |
| `ingress.allow_cidrs`        | Additional IPv4/IPv6 CIDR blocks allowed to call `POST /webhooks/:bot_id` (default `[]`). Non-zero host bits are masked to the canonical network prefix; IPv4 CIDRs match both IPv4 and dual-stack IPv4-mapped IPv6 (`::ffff:a.b.c.d`), while IPv6 CIDRs match native IPv6. Hot-reloadable via `SIGHUP`. |
| `ingress.trust_proxy_headers` | Honor `ingress.proxy_header` when the TCP peer belongs to `ingress.trusted_proxy_cidrs` (default `false`). Requires non-empty `trusted_proxy_cidrs`; requests from untrusted peers always ignore proxy headers. Hot-reloadable via `SIGHUP`. |
| `ingress.trusted_proxy_cidrs` | IPv4/IPv6 CIDR blocks of reverse proxies whose forwarding headers are trusted when `trust_proxy_headers` is `true` (default `[]`; must be non-empty when `trust_proxy_headers = true`). Avoid `/0` wildcards (`0.0.0.0/0`, `::/0`), which trust all peers and allow any direct caller to spoof forwarding headers (logs a `WARN`). Hot-reloadable via `SIGHUP`. |
| `ingress.proxy_header`       | Forwarding header inspected when `trust_proxy_headers` is `true`: `"x-forwarded-for"` (default, rightmost comma-separated entry) or `"x-real-ip"`. Only the configured header is inspected (no cross-header fallback), and present-but-blank or malformed values fail closed (`403`). Single-hop reverse proxies can use either `"x-forwarded-for"` or `"x-real-ip"`. In a multi-hop chain (e.g. CDN → proxy → gateway), configure the trusted edge proxy to forward the original client IP via a single overwritable header (`proxy_header = "x-real-ip"`); placing CDN IP ranges in `allow_cidrs` instead delegates Telegram source-IP verification to the CDN rather than enforcing Telegram CIDRs at `telegateway`. Hot-reloadable via `SIGHUP`. |
| `bots[].id`                  | Public id used in the webhook route. Must be unique.         |
| `bots[].bot_token`           | Optional Telegram bot token used for `auto_register` on startup (restart required to take effect). Mutually exclusive with `bots[].bot_token_env` and `bots[].bot_token_file`. |
| `bots[].bot_token_env`       | Optional environment variable name (`[A-Za-z_][A-Za-z0-9_]*`) holding the Telegram bot token; value is used verbatim and intentionally **not** trimmed. Mutually exclusive with `bots[].bot_token` and `bots[].bot_token_file`. |
| `bots[].bot_token_file`      | Optional path to a file (max 16 KiB) holding the Telegram bot token (trailing `\r`/`\n` trimmed; relative paths resolve from the config file's directory). Mutually exclusive with `bots[].bot_token` and `bots[].bot_token_env`. |
| `bots[].downstream_url`      | Internal bot endpoint receiving the forwarded update. Hot-reloadable via `SIGHUP` (also resets the bot's circuit breaker immediately for failover). |
| `bots[].webhook_secret`      | Compared in constant time against Telegram's secret header. Mutually exclusive with `bots[].webhook_secret_env` and `bots[].webhook_secret_file`; exactly one is required. Hot-reloadable via `SIGHUP` (switches immediately with no dual-secret grace window). |
| `bots[].webhook_secret_env`  | Environment variable name (`[A-Za-z_][A-Za-z0-9_]*`) holding the webhook secret; value is used verbatim and intentionally **not** trimmed. Mutually exclusive with `bots[].webhook_secret` and `bots[].webhook_secret_file`. Hot-reloadable via `SIGHUP`. |
| `bots[].webhook_secret_file` | Path to a file (max 16 KiB) holding the webhook secret (trailing `\r`/`\n` trimmed; relative paths resolve from the config file's directory). Mutually exclusive with `bots[].webhook_secret` and `bots[].webhook_secret_env`. Re-read on `SIGHUP`. |
| `bots[].rate_limit_per_minute` | Per-chat token-bucket quota (default `30`). Hot-reloadable via `SIGHUP`. |
| `bots[].rate_limit_burst`    | Optional per-chat burst cap (`1`–`rate_limit_per_minute`). Defaults to `rate_limit_per_minute`. Hot-reloadable via `SIGHUP`. |
| `bots[].global_rate_limit_per_minute` | Optional aggregate rate limit across all chats for this bot (min `1`). Checked after the per-chat bucket (a global rejection still consumes a per-chat token so one spamming chat cannot exhaust the bot's global bucket). Hot-reloadable via `SIGHUP`. |
| `bots[].delivery_timeout_secs` | Optional per-bot downstream HTTP delivery timeout in seconds (`1`–`300`, default `25`). Async outbox delivery honors the full timeout; `POST /outbox/replay` runs synchronously under the 30s inbound request `TimeoutLayer`, so values `> 25` may return `504` on slow replays. Hot-reloadable via `SIGHUP`. |
| `bots[].delivery_concurrency` | Optional per-bot override for `outbox.delivery_concurrency` (`1`–`64`). Restart required to take effect. |
| `bots[].max_pending`         | Optional per-bot override for `outbox.max_pending` (min `1`). Hot-reloadable via `SIGHUP`. |
| `bots[].downstream_secret`   | Optional unique per-bot shared secret (`32`–`256` printable non-whitespace ASCII chars) to attach `X-Telegateway-Timestamp` and `X-Telegateway-Signature: sha256=<hex>` (HMAC-SHA256 over `"{bot_id}.{timestamp}.{update_id}.{raw_body}"`) on every outbound attempt. Mutually exclusive with `bots[].downstream_secret_env` and `bots[].downstream_secret_file`. Hot-reloadable via `SIGHUP`. |
| `bots[].downstream_secret_env` | Optional environment variable name (`[A-Za-z_][A-Za-z0-9_]*`) holding the downstream HMAC secret; value is used verbatim and intentionally **not** trimmed. Mutually exclusive with `bots[].downstream_secret` and `bots[].downstream_secret_file`. Hot-reloadable via `SIGHUP`. |
| `bots[].downstream_secret_file` | Optional path to a file (max 16 KiB) holding the downstream HMAC secret (trailing `\r`/`\n` trimmed; relative paths resolve from the config file's directory). Mutually exclusive with `bots[].downstream_secret` and `bots[].downstream_secret_env`. Re-read on `SIGHUP`. |
| `bots[].allowed_updates`     | List of update types forwarded to Telegram `setWebhook` on startup (restart or manual `setWebhook` required to take effect). When unset, Telegram keeps previous setting; pass `[]` for Telegram defaults. Validated for `[a-z0-9_]` syntax; unrecognized names log a `WARN` on startup and are still forwarded for Bot API forward-compatibility (check logs for typos). |

> **Secret whitespace note:** `*_file` sources strip trailing `\r` and `\n` characters (to accommodate editors and mounted secret files that end with a newline), whereas `*_env` values are intentionally **not** trimmed so accidental trailing whitespace or CRLF in an environment variable fails validation loudly.

Set `RUST_LOG` to control log verbosity, e.g. `RUST_LOG=telegateway=debug`.

### Live reload (`SIGHUP`)

On Unix, sending `SIGHUP` reloads `--config` in place without dropping active
connections or interrupting in-flight outbox deliveries:

- **Reloaded live:** per-bot `webhook_secret`, `downstream_url` (which also
  resets that bot's circuit breaker immediately and syncs OTel/Prometheus
  breaker gauges so failover to a healthy downstream does not wait for
  cooldown), `downstream_secret`, `delivery_timeout_secs`, `max_pending`,
  `rate_limit_per_minute`, `rate_limit_burst`, `global_rate_limit_per_minute`
  (unchanged bots preserve their active token buckets), `[ingress]` allowlist
  and proxy settings (swapped together with bot configs, rate-limiter updates,
  and circuit-breaker resets), and all configured TLS certificate/key files
  (both `[tls]` and any custom `[admin.tls]`, including updated `cert_path` /
  `key_path` values when TLS was enabled at startup). Secret sources
  (`webhook_secret_*` and `downstream_secret_*`) are re-resolved on every
  `SIGHUP`, so rotating `webhook_secret_file` or `downstream_secret_file` on
  disk takes effect without editing the TOML file or restarting (while
  `admin.token_*` and `bot_token_*` require a restart).
- **Secret rotation caveat:** rotating `webhook_secret` via `SIGHUP` switches
  verification immediately with **no dual-secret grace window** — Telegram will
  receive `401` until `setWebhook` is re-run with the new secret.
- **Fail-closed:** if the updated config file cannot be read, parsed, or
  validated, `telegateway` logs an error (with TOML source lines stripped and
  type/value mismatch literals redacted in both `Display` and `Debug` so inline
  secrets are never logged) and keeps both the previous active configuration
  and the previous TLS certificates untouched. Validation includes `[tls]` and
  `[admin.tls]` certificate/key file existence checks and `*_file` / `*_env`
  secret resolution, so use atomic file replacement (rename) when rotating TLS
  certs or secret files alongside `SIGHUP` to avoid a momentarily missing or
  partially written file rejecting the reload.
- **Restart required:** changes to startup-only settings (`listen`, `outbox.*`,
  `circuit_breaker.*`, `admin.*` including `admin.metrics` and `admin.tls` mode
  changes, `otel.*`, toggling `[tls]` on/off, `public_url`, `auto_register`,
  and per-bot `bot_token`, `allowed_updates`, and `delivery_concurrency`) or
  adding/removing `[[bots]]` IDs log a warning and require a full restart (or
  manual `setWebhook` for `bot_token`/`allowed_updates`) while still applying
  reloadable updates to matching existing bots. Removed bots remain live until
  restart; to revoke a bot immediately without restarting, rotate its
  `webhook_secret`.

### OpenTelemetry & Prometheus

Point the gateway at an OTLP/HTTP collector to export traces and metrics:

```toml
[otel]
endpoint = "http://localhost:4318"
# service_name = "telegateway"
```

Spans cover webhook ingress, outbox deliveries, breaker probes, replays,
and Telegram registrations, with `bot_id` and `update_id` as attributes.
Metrics include per-bot counters (accepted, delivered, failed,
dead-lettered, replayed, rate-limited, duplicate, shed, and webhook
ingress validation rejections by reason: unknown bot, bad secret, invalid
UTF-8, or malformed update), delivery latency, pending and dead-lettered
outbox depth, and breaker state. Outbound requests carry W3C `traceparent`
headers so your bots can continue the trace. Without `[otel]`, nothing
leaves the process and every OTel instrument is a no-op. A dead collector
only drops telemetry — it never breaks the gateway.

For pull-based scraping without running an OTel collector, set
`metrics = true` under `[admin]` to expose `GET /metrics` in Prometheus text
format (guarded by the admin bearer token and isolated on `admin.listen`
when set). Prometheus counters are tracked in memory and reset on process
restart, and delivery latency histograms are exported via `[otel]` rather
than `/metrics`. See [docs/API.md](docs/API.md#prometheus-metrics) for the
full metric list and sample output.

### TLS

If no reverse proxy sits in front, telegateway can terminate TLS itself:

```toml
[tls]
cert_path = "/etc/telegateway/fullchain.pem"
key_path = "/etc/telegateway/privkey.pem"
```

With `[tls]` present, `listen` serves HTTPS instead of plain HTTP. Without it,
the gateway speaks plain HTTP and expects TLS to be terminated upstream.

When `admin.listen` is configured, it inherits top-level `[tls]` by default.
To serve a local/private `admin.listen` over plain HTTP while `listen` uses
HTTPS, set `tls = false` under `[admin]`; to use a dedicated certificate and
key for `admin.listen` (with or without top-level `[tls]`), configure an
`[admin.tls]` table with `cert_path` and `key_path`:

```toml
[admin]
token = "change-me-to-a-long-random-value-at-least-32-chars"
listen = "127.0.0.1:9090"
tls = false # plain HTTP on admin.listen even when [tls] is enabled
```

Or with a dedicated certificate and key for `admin.listen`:

```toml
[admin]
token = "change-me-to-a-long-random-value-at-least-32-chars"
listen = "127.0.0.1:9090"

[admin.tls]
cert_path = "/etc/telegateway/admin-fullchain.pem"
key_path = "/etc/telegateway/admin-privkey.pem"
```

Certificate issuance and renewal stay your job (certbot, Caddy, your CA);
send `SIGHUP` to reload all configured TLS certificates (both `[tls]` and any
custom `[admin.tls]`) along with hot-reloadable config without dropping connections.

## CLI subcommands

Running `telegateway` without a subcommand starts the gateway server. The config path is resolved in order for both the server and all subcommands: `--config <path>` (accepted before or after any subcommand), the `TELEGATEWAY_CONFIG` environment variable (when non-empty), and finally `./config.toml`:

- **`telegateway check [--config <path>]`** — Perform static validation of the TOML configuration (including resolving any `*_env` / `*_file` secrets via `config::load`) and, if `[tls]` or a custom `[admin.tls]` table is configured, verify that the PEM certificates and private keys parse cleanly (does not bind listen ports). Prints non-fatal config warnings to `stderr` (unknown `allowed_updates`, low `in_flight_max_age_secs` relative to the maximum effective per-bot `delivery_timeout_secs`, public or non-loopback plaintext `admin.listen`, ineffective `ingress.trust_proxy_headers`, and `/0` wildcard CIDRs) and a concise summary (without secrets) to `stdout`; exits `0` when valid and non-zero otherwise.
- **`telegateway healthcheck [--config <path>] [--ready] [--url <URL>] [--timeout-secs <N>] [--insecure]`** — Probe the running gateway's `/healthz` (or `/readyz` with `--ready`) endpoint and exit `0` on HTTP `200` (`--timeout-secs` accepts `1`–`300`, default `5`). When `--url` is omitted, derives the probe URL from `listen` and `[tls]` in the config (mapping `0.0.0.0` → `127.0.0.1` and `::` → `[::1]`) and skips TLS certificate verification automatically for all config-derived TLS targets because the probe connects to a raw bind IP rather than a hostname SAN. Pass `--url` to probe an explicit URL without loading a config file (`--ready` cannot be combined with `--url`; `--url https://...` verifies TLS certificates strictly unless `--insecure` is passed).
- **`telegateway register [--config <path>] [--api-base <URL>]`** — One-shot Telegram `setWebhook` registration for every bot with a `bot_token` (resolving any `*_env` / `*_file` secrets via `config::load`) without starting the HTTP server. Requires `public_url` in config (even when `auto_register = false`), prints per-bot `ok`/`skipped`/`failed` status without secrets (and logs retry warnings to `stderr`), exits `0` when every bot succeeds or all bots are skipped (no `bot_token` configured), and exits non-zero if any bot with a token fails registration.

## Install from source

You need the [Rust toolchain](https://rustup.rs) (1.94+):

```sh
git clone https://github.com/rezhajulio/telegateway.git
cd telegateway
cargo build --release
./target/release/telegateway --config config.toml
```

Prebuilt binaries are attached to each [GitHub Release](https://github.com/rezhajulio/telegateway/releases);
tagged releases are also published to crates.io (`cargo install telegateway`).
See [docs/RELEASING.md](docs/RELEASING.md) for the release process,
[docs/TESTING.md](docs/TESTING.md) for the test setup, and
[CHANGELOG.md](CHANGELOG.md) for what changed between releases.

## Docker

Multi-stage build: Rust compiles the release binary, and the runtime image
is `debian:bookworm-slim` with only `ca-certificates` installed (`curl` is
not needed — SQLite is statically linked and the container `HEALTHCHECK` runs
`telegateway healthcheck`, reading `TELEGATEWAY_CONFIG` and working for both
HTTP and HTTPS on any configured `listen` port). It runs as a non-root user and
keeps the outbox database in `/data`.
```sh
docker build -t telegateway .
docker run -d --name telegateway \
  -p 8080:8080 \
  -v ./config.toml:/data/config.toml:ro \
  -v telegateway-data:/data \
  telegateway
```

The container defaults to `/data/config.toml` via `ENV TELEGATEWAY_CONFIG=/data/config.toml`.
To use a different config path for both the gateway server and the built-in
`HEALTHCHECK`, set `TELEGATEWAY_CONFIG`:

```sh
docker run -d --name telegateway \
  -p 8080:8080 \
  -e TELEGATEWAY_CONFIG=/etc/telegateway/config.toml \
  -v ./config.toml:/etc/telegateway/config.toml:ro \
  -v telegateway-data:/data \
  telegateway:latest
```

Because `ENTRYPOINT ["telegateway"]` is already set, pass flags or subcommands
directly after the image name (do not repeat `telegateway`). Passing
`--config <path>` after the image name still works and overrides
`TELEGATEWAY_CONFIG` for that command.

For deployments that rotate or remove secret files after startup, or prefer a
config-free healthcheck that never reads `config.toml`, override the health
command with `--url` (add `--insecure` when probing a local `https://` IP):

```sh
docker run -d --name telegateway \
  -p 8080:8080 \
  --health-cmd='telegateway healthcheck --url http://127.0.0.1:8080/healthz' \
  -v ./config.toml:/data/config.toml:ro \
  -v telegateway-data:/data \
  telegateway:latest
```

Set `listen = "0.0.0.0:8080"` in the config so the gateway is reachable outside
the container.

## How it works
```
Telegram ──POST /webhooks/:bot_id──▶ telegateway ──POST──▶ your bot (private net)
                                    │
                                    ├─ verify bot + webhook secret before parsing body
                                    ├─ check duplicates before consuming rate limit
                                    ├─ rate limit on chat (or sender user if no chat)
                                    ├─ check outbox.max_pending queue cap (shed 503 if full)
                                    ├─ persist raw bytes to SQLite outbox (WAL)
                                    └─ async sequential delivery: 5s connect timeout, no redirects,
                                       honor Retry-After on 429/503, 4xx (not 408/425/429) dead-lettered
```
See [ARCHITECTURE.md](ARCHITECTURE.md) for the design: component breakdown, design patterns, security model, and failure handling.

## Examples

The [`example/`](https://github.com/rezhajulio/telegateway/tree/main/example) directory in the GitHub repository has three echo bots (Python, Go, Rust) and one gateway config routing to all three. See [example/README.md](https://github.com/rezhajulio/telegateway/blob/main/example/README.md).

## Features

- Durable SQLite outbox: persist accepted updates and deliver asynchronously with retries, per-chat ordering, and a dead-letter trail.
- Admin & Replay API: inspect outbox rows and synchronously re-deliver past or ad-hoc updates for debugging.
- OpenTelemetry export for traces (W3C `traceparent`) and per-bot metrics.
- Per-bot circuit breaker with half-open recovery probing.

## License

AGPL-3.0-or-later — see [LICENSE](LICENSE).

If you need a commercial license without AGPL obligations: contact@rezhajulio.id.
