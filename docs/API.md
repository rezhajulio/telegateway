# telegateway API

How to talk to the gateway: webhook ingress, probes, and the admin API.
Base URL is wherever the gateway listens (default `http://127.0.0.1:8080`),
or `https://` when `[tls]` is configured. When `[admin] listen` is set,
admin routes are served on that address instead of the main listener.

## Webhook ingress

`POST /webhooks/{bot_id}`: Telegram calls this; you can call it too when
testing. Authenticate with the bot's webhook secret:

```sh
curl -X POST localhost:8080/webhooks/echo-python \
  -H 'content-type: application/json' \
  -H 'x-telegram-bot-api-secret-token: python-secret' \
  -d '{"update_id":1,"message":{"message_id":1,"chat":{"id":123},"text":"hello"}}'
```

| Status | Meaning |
| ------ | ------- |
| `200`  | Accepted into the outbox (or duplicate / rate-limited). |
| `400`  | Malformed update (missing `update_id`). |
| `401`  | Wrong or missing webhook secret (verified before body parse). |
| `403`  | Source IP rejected by the optional `[ingress]` CIDR allowlist (checked before body parse and secret verification; probes and admin routes are unaffected). |
| `404`  | Unknown bot id. |
| `503`  | Outbox unavailable, bot queue cap (`max_pending`) reached, or concurrency shed; Telegram retries. |

Ingress enforces the optional `[ingress]` source-IP CIDR allowlist first, then
validates the bot and secret before parsing the request body. Rotating a bot's
`webhook_secret` via `SIGHUP` switches verification immediately with no
dual-secret grace window — Telegram will receive `401` until `setWebhook` is
re-run with the new secret. The stored
and forwarded payload is the original bytes Telegram sent (no re-serialization).
Rate limiting keys on chat or, when absent, the sending user; duplicate updates
are checked before the limiter consumes quota, and the limiter's memory is pruned
hourly. When `bots[].global_rate_limit_per_minute` is set, the per-chat bucket is
checked before the aggregate per-bot bucket: if the global limiter rejects a
request after the per-chat limiter admitted it, that request still consumes a
per-chat token (intentional ordering so a single spamming chat cannot exhaust the
bot's global bucket).

Accepted updates are delivered to the downstream bot asynchronously with
retries. The `200` means "durable", not "delivered". Forwarded requests
carry `X-Telegateway-Bot` and `X-Telegateway-Update-Id` headers. When
`bots[].downstream_secret` (32–256 printable non-whitespace ASCII characters) is
configured for a bot, every outbound delivery attempt (including retries and
`/outbox/replay`) also carries:

```text
X-Telegateway-Timestamp: <unix epoch seconds>
X-Telegateway-Signature: sha256=<64 lowercase hex chars>
```

computed as `sha256=HMAC_SHA256(secret, "{bot_id}.{timestamp}.{update_id}.{raw_body}")`,
where `{bot_id}` is `X-Telegateway-Bot`, `{timestamp}` is the decimal Unix
epoch seconds in `X-Telegateway-Timestamp` (generated freshly on every delivery
attempt), `{update_id}` is the decimal `X-Telegateway-Update-Id` value, and
`{raw_body}` is the exact UTF-8 JSON body sent downstream. When
`downstream_secret` is unset, both headers are omitted.

To verify signed deliveries downstream:

1. Require both `X-Telegateway-Signature` and `X-Telegateway-Timestamp` headers
   to be present (reject requests missing either header).
2. Parse `X-Telegateway-Timestamp` as an integer Unix timestamp and reject
   requests outside an acceptable clock-skew window (e.g., ±5 minutes) to prevent
   replay attacks.
3. Recompute HMAC-SHA256 over
   `"{X-Telegateway-Bot}.{X-Telegateway-Timestamp}.{update_id}.{raw_body}"`
   using the raw request bytes on the wire and compare against
   `X-Telegateway-Signature` in constant time.
4. Use a unique `downstream_secret` per bot and deduplicate on
   `(bot_id, update_id)`. Note that ad-hoc `POST /outbox/replay` calls with a
   JSON `payload` sign the reserialized JSON body actually transmitted on the
   wire.

Delivery is at-least-once and preserves per-chat order (with configurable
`outbox.delivery_concurrency` across different chats, overridable per bot via
`bots[].delivery_concurrency`); downstream bots must deduplicate on
`(bot_id, update_id)`. The dedupe window equals delivered-row retention: rows
are pruned after `outbox.delivered_retention_days` (default 7), so redeliveries
of older updates are re-processed — at-least-once semantics. Outbound requests
do not follow redirects, enforce a 5s connect timeout and a 25s default delivery
timeout (overridable per bot via `bots[].delivery_timeout_secs`, 1–300s).
Inbound HTTP requests time out with `504` after 30s: because
`POST /outbox/replay` awaits delivery synchronously under this 30-second inbound
`TimeoutLayer`, bots configured with `delivery_timeout_secs > 25` may see HTTP
`504` on slow synchronous admin replays (while async outbox delivery honors the
full `delivery_timeout_secs` up to 300s; otherwise replay returns `502` on
downstream failure or timeout). Downstream 4xx responses (except 408/425/429)
dead-letter immediately and do not trip the circuit breaker. `Retry-After`
headers on 429/503 are honored. Delivery errors never leak downstream or
Telegram URLs.

## Probes

```sh
curl localhost:8080/healthz  # liveness: the process is running
curl localhost:8080/readyz   # readiness: also checks the outbox database
```

## Admin API

Guarded by the `[admin]` token as a bearer token (must be at least 32 printable
non-whitespace ASCII characters). The routes are not registered at all when
`[admin]` is absent. If `[admin] listen` is specified, these routes are served
exclusively on that socket address and are absent from the public listener.
By default, `admin.listen` inherits top-level `[tls]`; set `admin.tls = false`
to serve plain HTTP on `admin.listen` even when `[tls]` is enabled, set
`admin.tls = true` to explicitly require top-level `[tls]`, or add an
`[admin.tls]` table with `cert_path` and `key_path` for a dedicated TLS
certificate and key.

```toml
[admin]
token = "change-me-to-a-long-random-value-at-least-32-chars"
# listen = "127.0.0.1:9090"
# tls = false
# [admin.tls]
# cert_path = "/etc/telegateway/admin-fullchain.pem"
# key_path = "/etc/telegateway/admin-privkey.pem"
# metrics = true
```

### List outbox rows

`GET /outbox`: newest first, with optional cursor pagination via `before_id`.

```sh
curl -H "Authorization: Bearer <token>" \
  'localhost:8080/outbox?status=dead&bot_id=demo&limit=20'

# Next page using the last returned row's `id`:
curl -H "Authorization: Bearer <token>" \
  'localhost:8080/outbox?status=dead&bot_id=demo&limit=20&before_id=42'
```

| Param       | Values                                            | Default |
| ----------- | ------------------------------------------------- | ------- |
| `status`    | `pending`, `in_flight`, `delivered`, `dead`, `all` | `dead`  |
| `bot_id`    | bot id                                            | (all)   |
| `before_id` | positive integer row `id` (returns `id < before_id`) | (none) |
| `limit`     | integer, clamped to `1..=500` (`0`→`1`, `>500`→`500`) | `50`  |

Returns `400` if an unknown query parameter is supplied (e.g. `?before=123`
instead of `?before_id=123`), `status` is unrecognized, `before_id` is `<= 0`
or non-numeric, or `limit` is non-numeric. Unlike `POST /outbox/requeue` (which
strictly rejects `limit` outside `1..=500` with `400`), `GET /outbox` clamps
numeric `limit` values into `1..=500`.

```json
[
  {
    "id": 42,
    "bot_id": "demo",
    "update_id": 123,
    "status": "dead",
    "attempts": 25,
    "next_attempt_at": null,
    "last_error": "downstream answered 500 Internal Server Error",
    "created_at": 1791861980547
  }
]
```

### Replay an update

`POST /outbox/replay`: re-deliver a past update to a bot's downstream,
synchronously, for debugging. The downstream sees the original
`update_id`.

By stored update:

```sh
curl -X POST localhost:8080/outbox/replay \
  -H "Authorization: Bearer <token>" \
  -H 'content-type: application/json' \
  -d '{"bot_id":"demo","update_id":123}'
```

Or with an ad-hoc payload (validated as a Telegram update first):

```sh
curl -X POST localhost:8080/outbox/replay \
  -H "Authorization: Bearer <token>" \
  -H 'content-type: application/json' \
  -d '{"bot_id":"demo","payload":{"update_id":123,"message":{"message_id":1,"chat":{"id":7},"text":"hi"}}}'
```

Exactly one of `update_id` and `payload` is required.

| Status | Meaning |
| ------ | ------- |
| `200`  | Delivered: `{"ok":true,"bot_id":"demo","update_id":123,"downstream_status":200}` |
| `400`  | Bad request (identifier missing/duplicated, invalid envelope, unknown `status`). |
| `401`  | Bad admin token. |
| `404`  | Unknown bot, or no stored update for the id. |
| `502`  | Downstream failed: `{"ok":false,"bot_id":"demo","update_id":123,"error":"..."}` |
| `504`  | Inbound 30s request timeout elapsed before synchronous replay finished (can occur when `delivery_timeout_secs > 25`). |

Only stored updates within retention can be replayed by id: delivered
rows are pruned after `outbox.delivered_retention_days` (default 7),
dead letters after 30 days or beyond `outbox.max_dead_letters` per bot.

### Bulk requeue dead letters

`POST /outbox/requeue`: reset dead-lettered rows for a bot back to `pending`
(`attempts = 0`, `next_attempt_at = null`, `last_error = null`) and wake the
bot's dispatcher for asynchronous delivery. Non-dead rows are untouched.

Requeue up to N oldest dead letters (defaults to 100 when omitted):

```sh
curl -X POST localhost:8080/outbox/requeue \
  -H "Authorization: Bearer <token>" \
  -H 'content-type: application/json' \
  -d '{"bot_id":"demo","limit":50}'
```

Or requeue specific `update_id`s:

```sh
curl -X POST localhost:8080/outbox/requeue \
  -H "Authorization: Bearer <token>" \
  -H 'content-type: application/json' \
  -d '{"bot_id":"demo","update_ids":[123,124,125]}'
```

| Field        | Type      | Description |
| ------------ | --------- | ----------- |
| `bot_id`     | string    | Required. Configured bot id. |
| `update_ids` | integer[] | Optional list of 1–500 `update_id`s to requeue (duplicates are deduplicated). Mutually exclusive with `limit`. |
| `limit`      | integer   | Optional max oldest dead rows to requeue (strictly `1..=500`, unlike `GET /outbox` clamping; default `100` when `update_ids` is omitted). Mutually exclusive with `update_ids`. |

Unknown JSON fields are rejected (`400`). Validation runs in this order:
bearer auth (`401`) → JSON deserialization including unknown-field check (`400`)
→ bot lookup (`404` for unknown `bot_id`) → payload rules (`400` for mutually
exclusive `update_ids`/`limit`, empty or `>500` `update_ids`, or `limit` outside
`1..=500`).

| Status | Meaning |
| ------ | ------- |
| `200`  | Requeued: `{"ok":true,"bot_id":"demo","requeued":3,"update_ids":[123,124,125]}` (`update_ids` lists the actually requeued updates ordered by outbox row `id` ascending). |
| `400`  | Invalid JSON, unknown field, both `update_ids` and `limit` passed, empty/`>500` `update_ids`, or `limit` outside `1..=500`. |
| `401`  | Bad admin token. |
| `404`  | Unknown bot. |
| `500`  | Outbox unavailable. |

Operational notes:

- **Idempotency & audit trail:** `update_ids` mode is idempotent on retry
  (already-requeued rows are no longer `dead` and are skipped). `limit` mode is
  **not** idempotent on retry: if a request times out after committing and the
  caller retries, the next batch of dead rows will be requeued. The returned
  `update_ids` array (also logged at `INFO`) serves as the audit trail of which
  rows were requeued.
- **Queue cap (`outbox.max_pending`):** bulk requeue intentionally bypasses
  `outbox.max_pending` so operators can recover dead letters even when traffic
  is high. Requeuing a large batch can temporarily push pending rows above
  `max_pending`, causing webhook ingress to shed new updates with `503` until
  the dispatcher drains the queue back below the cap.
- **Per-chat ordering:** requeued rows are delivered out of order relative to
  newer updates for the same chat that were already delivered while the dead
  letter sat in the dead-letter trail.

### Operational status summary

`GET /status`: returns every **configured** bot (sorted by `bot_id`) with its
live circuit-breaker state (`closed`, `open`, `half_open`, or `unknown` as a
defensive fallback if a library caller omits breaker wiring in
`AppState.breakers`) and per-status outbox row counts (zero-filled for idle
bots). Orphan rows in SQLite belonging to bots removed from the config are not
included in `/status`, but remain inspectable via `GET /outbox`.

```sh
curl -H "Authorization: Bearer <token>" \
  localhost:8080/status
```

```json
{
  "bots": [
    {
      "bot_id": "demo",
      "breaker": "closed",
      "outbox": {
        "pending": 0,
        "in_flight": 0,
        "delivered": 12,
        "dead": 1
      }
    }
  ]
}
```

| Status | Meaning |
| ------ | ------- |
| `200`  | Per-bot status summary JSON. |
| `401`  | Bad admin token. |
| `500`  | Outbox unavailable. |

### Prometheus metrics

`GET /metrics`: scrape operational counters and gauges in Prometheus text
exposition format (`text/plain; version=0.0.4; charset=utf-8`). Mounted only
when `[admin]` is configured with `metrics = true`, guarded by the admin bearer
token, and isolated on `admin.listen` if configured. Works even when `[otel]` is
not configured.

```sh
curl -H "Authorization: Bearer <token>" localhost:9090/metrics
```

Sample output:

```prometheus
# HELP telegateway_updates_accepted_total Updates accepted into the outbox.
# TYPE telegateway_updates_accepted_total counter
telegateway_updates_accepted_total{bot_id="demo"} 42
# HELP telegateway_updates_delivered_total Updates delivered downstream.
# TYPE telegateway_updates_delivered_total counter
telegateway_updates_delivered_total{bot_id="demo"} 40
# HELP telegateway_updates_failed_total Delivery attempts that failed.
# TYPE telegateway_updates_failed_total counter
telegateway_updates_failed_total{bot_id="demo"} 2
# HELP telegateway_updates_dead_lettered_total Updates that exhausted retries or failed permanently.
# TYPE telegateway_updates_dead_lettered_total counter
telegateway_updates_dead_lettered_total{bot_id="demo"} 1
# HELP telegateway_updates_replayed_total Admin replay deliveries.
# TYPE telegateway_updates_replayed_total counter
telegateway_updates_replayed_total{bot_id="demo"} 1
# HELP telegateway_updates_rate_limited_total Updates rejected by per-chat rate limiting.
# TYPE telegateway_updates_rate_limited_total counter
telegateway_updates_rate_limited_total{bot_id="demo"} 3
# HELP telegateway_updates_duplicate_total Duplicate updates ignored on ingress.
# TYPE telegateway_updates_duplicate_total counter
telegateway_updates_duplicate_total{bot_id="demo"} 4
# HELP telegateway_updates_shed_total Updates shed with HTTP 503 due to queue cap or outbox error.
# TYPE telegateway_updates_shed_total counter
telegateway_updates_shed_total{bot_id="demo"} 0
# HELP telegateway_updates_rejected_total Inbound webhook requests rejected by ingress validation (unknown bot, bad secret, invalid UTF-8, or malformed update).
# TYPE telegateway_updates_rejected_total counter
telegateway_updates_rejected_total{bot_id="demo",reason="bad_secret"} 0
telegateway_updates_rejected_total{bot_id="demo",reason="invalid_utf8"} 0
telegateway_updates_rejected_total{bot_id="demo",reason="bad_envelope"} 0
telegateway_updates_rejected_total{reason="unknown_bot"} 1
# HELP telegateway_breaker_state Circuit breaker state per bot: 0 closed, 1 open, 2 half-open.
# TYPE telegateway_breaker_state gauge
telegateway_breaker_state{bot_id="demo"} 0
# HELP telegateway_outbox_pending Pending outbox rows per bot.
# TYPE telegateway_outbox_pending gauge
telegateway_outbox_pending{bot_id="demo"} 1
# HELP telegateway_outbox_dead Dead-lettered outbox rows per bot.
# TYPE telegateway_outbox_dead gauge
telegateway_outbox_dead{bot_id="demo"} 1
```

Notes:
- For `reason="unknown_bot"` (HTTP 404), the untrusted path parameter is never
  attached as a `bot_id` label so metric cardinality remains strictly bounded.
- `telegateway_updates_rejected_total` counts webhook requests rejected during
  ingress validation (`unknown_bot`, `bad_secret`, `invalid_utf8`,
  `bad_envelope`); middleware-level 4xx responses (such as `413 Payload Too
  Large`, `405 Method Not Allowed`, or non-webhook `404`s) are not counted.
- In-process Prometheus counters reset to `0` on process restart (use `rate()`
  or `increase()` in PromQL); `telegateway_outbox_pending` and
  `telegateway_outbox_dead` are queried live from SQLite on each scrape.
- Delivery latency histograms (`telegateway.delivery.latency`) are exported via
  OpenTelemetry (`[otel]`) rather than `/metrics`.
- If the outbox database is temporarily unavailable during a scrape, `/metrics`
  degrades gracefully: it logs a warning and still returns `200` with all
  in-memory counters and `telegateway_breaker_state`, omitting
  `telegateway_outbox_pending` and `telegateway_outbox_dead`.

| Status | Meaning |
| ------ | ------- |
| `200`  | Prometheus text exposition payload (omits SQLite outbox gauges if DB is unavailable). |
| `401`  | Bad or missing admin bearer token. |
| `404`  | `admin.metrics` is `false` (or `[admin]` is absent). |
