---
description: Engineering, security, config, and verification guardrails for telegateway.
---

# telegateway Agent Guidelines

## Rust, Lints & Dependencies
- **Edition 2024 / MSRV 1.94**: `unsafe_code = "forbid"` and `missing_docs = "warn"` are enforced crate-wide.
  - Every `pub` module, struct, field, enum, variant, const, and function must have doc comments (`///`).
  - Never use `std::env::set_var` in tests; use injectable env lookup closures (`load_from_str_with`) or subprocess `Command::env`.
- **Dependency invariants**:
  - Keep a single `reqwest` version (`cargo tree --locked -p reqwest --depth 0`) and zero `ring` (`cargo tree -i ring` must be empty); use `aws-lc-rs` with explicit features when cryptography is needed.
  - Keep `"internal-logs"` enabled on `opentelemetry*` crates so OTLP export failures remain diagnosable.
  - Prefer pure-`std` implementations over new crates when small and self-contained.

## Configuration, Validation & Secrets
- **No secret leaks in errors**: `ConfigError::Parse(String)` stores pre-formatted, snippet-free diagnostics (with serde `invalid type:` / `invalid value:` literals scrubbed). Never embed raw `toml::de::Error` in `ConfigError` — its derived `Debug` holds the entire config buffer (`input: Option<Arc<str>>`). Test `Display`, `Debug` (`{err:?}`), and `anyhow` (`{:?}` / `{:#}`) for secret redaction.
- **Secret file/env safety**: Validate `*_env` names against `[A-Za-z_][A-Za-z0-9_]*` without echoing invalid values; cap `*_file` reads with `File::open` + `Read::take(MAX + 1)` (not `metadata().len()`, which is `0` on `/dev/zero`).
- **Strict serde & diagnostics**: Put `#[serde(deny_unknown_fields)]` on every config struct and admin query/body struct. Prefer custom `Deserialize` over `#[serde(untagged)]` when wrapping table structs so field-level errors survive. Assert exact `"unknown field \`<name>\`"` text in tests.
- **Compile-time exhaustiveness**: Whenever touching `Raw*` config structs (`src/config.rs`), `StartupConfig`, or `AppState::reload_from_config` (`src/state.rs`), destructure structs exhaustively **without `..`** so adding a field forces explicit mirroring and live-reload vs. restart-required classification.
- **No `tracing::warn!` in `config::validate()`**: `main()` loads config before initializing the tracing subscriber. Emit startup config warnings in `app::build_router()` and mirror them in `telegateway check`.

## Security, Concurrency & Testing
- **Proxy headers**: Never honor `X-Forwarded-For` / `X-Real-IP` without authenticating the TCP peer against non-empty `trusted_proxy_cidrs`; use one explicit configured header (no cross-header fallback), fail closed on blank/malformed values, and warn on `/0` wildcard CIDRs.
- **Request signing**: Bind identity, fresh per-attempt timestamp, update id, and raw body (`"{bot_id}.{timestamp}.{update_id}.{raw_body}"`); enforce a 32-char minimum on secrets.
- **Concurrency & builders**: Avoid `Arc::get_mut().expect()` on public builders (use `OnceLock`). Track `JoinSet` panics via `AbortHandle::id()` so tasks cannot vanish silently. Use `tokio::sync::Barrier` instead of wall-clock sleeps or `Notify::notified()` poll races in tests.

## Breaking Changes & Verification
- Public structs (`Config`, `BotConfig`, `AdminConfig`, `AppState`, `otel::Metrics`, `ConfigError`) are not `#[non_exhaustive]`. Adding/changing public fields or variants requires Conventional Commits `!:` + `BREAKING CHANGE:` footer + a `**Breaking:**` entry under `## [Unreleased]` in `CHANGELOG.md`.
- Before pushing any PR, run:
  1. `cargo fmt --all -- --check`
  2. `cargo clippy --all-targets --locked -- -D warnings`
  3. `cargo tree --locked -p reqwest --depth 0` and `cargo tree -i ring`
  4. `cargo test --lib --locked`, `cargo test --bin telegateway --locked`, and `cargo test --tests --locked`
  5. `cargo package --locked --no-verify --list` (on a clean committed tree)
