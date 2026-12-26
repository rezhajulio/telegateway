// telegateway — Copyright (C) 2026 Rezha Julio
// SPDX-License-Identifier: AGPL-3.0-or-later
//! The `telegateway` binary: loads the config, wires up routing,
//! dispatchers, and telemetry, then serves until SIGTERM/SIGINT.
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::Context;
use axum_server::tls_rustls::RustlsConfig;
use clap::{Parser, Subcommand};
use telegateway::{app, config, ingress, otel, outbox, register};
use tokio::sync::watch;
use tokio::task::JoinSet;
use tracing_subscriber::{EnvFilter, layer::SubscriberExt, util::SubscriberInitExt};

/// Default configuration file path when neither `--config` nor
/// `TELEGATEWAY_CONFIG` is set.
const DEFAULT_CONFIG_PATH: &str = "config.toml";
/// Environment variable specifying the default configuration file path.
const CONFIG_ENV_VAR: &str = "TELEGATEWAY_CONFIG";

#[derive(Debug, Parser)]
#[command(
    name = "telegateway",
    version,
    about = "Reverse-proxy gateway for Telegram bots: webhook ingress, per-chat rate limiting, structured observability."
)]
struct Cli {
    /// Path to the TOML configuration file (falls back to TELEGATEWAY_CONFIG, then config.toml).
    #[arg(long, global = true)]
    config: Option<PathBuf>,

    /// Optional utility subcommand; omit to run the gateway server.
    #[command(subcommand)]
    command: Option<Command>,
}

/// Resolve the configuration file path from CLI `--config`, `TELEGATEWAY_CONFIG`
/// (when non-empty), or the default `config.toml`.
fn resolve_config_path_with(
    cli_config: Option<PathBuf>,
    env_config: Option<std::ffi::OsString>,
) -> PathBuf {
    cli_config.unwrap_or_else(|| {
        env_config
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(DEFAULT_CONFIG_PATH))
    })
}

fn resolve_config_path(cli_config: Option<PathBuf>) -> PathBuf {
    resolve_config_path_with(cli_config, std::env::var_os(CONFIG_ENV_VAR))
}

#[derive(Debug, Subcommand, PartialEq, Eq)]
enum Command {
    /// Validate configuration (and TLS PEM files if configured) and exit.
    Check,
    /// Probe a running gateway's /healthz or /readyz endpoint.
    Healthcheck {
        /// Explicit URL to probe directly (skips loading configuration).
        #[arg(long)]
        url: Option<String>,
        /// Probe /readyz instead of /healthz when deriving the URL from configuration.
        #[arg(long, conflicts_with = "url")]
        ready: bool,
        /// Request timeout in seconds (1-300).
        #[arg(long, default_value_t = 5, value_parser = clap::value_parser!(u64).range(1..=300))]
        timeout_secs: u64,
        /// Skip TLS certificate verification for an explicit https:// --url
        /// (config-derived TLS probes skip verification automatically because
        /// they connect to a raw bind IP).
        #[arg(long)]
        insecure: bool,
    },
    /// Register Telegram webhooks for configured bots once and exit.
    Register {
        /// Override the Telegram Bot API base URL (for local Bot API servers or tests).
        #[arg(long, default_value = register::TELEGRAM_API_BASE)]
        api_base: String,
    },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // Install rustls aws-lc-rs crypto provider early before any TLS use.
    telegateway::ensure_crypto_provider();

    let cli = Cli::parse();
    let config_path = resolve_config_path(cli.config);

    match cli.command {
        None => run_server(config_path).await,
        Some(Command::Check) => run_check(&config_path).await,
        Some(Command::Healthcheck {
            url,
            ready,
            timeout_secs,
            insecure,
        }) => run_healthcheck(&config_path, url, ready, timeout_secs, insecure).await,
        Some(Command::Register { api_base }) => run_register(&config_path, &api_base).await,
    }
}

async fn run_server(config_path: PathBuf) -> anyhow::Result<()> {
    // Install the SIGHUP listener before loading config, opening SQLite, or
    // binding sockets so an early SIGHUP during startup is queued instead of
    // terminating the process via Unix's default signal disposition.
    #[cfg(unix)]
    let sighup_signal = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup());

    let cfg = config::load(&config_path)
        .with_context(|| format!("failed to load config from {}", config_path.display()))?;

    let mut telemetry = otel::init(cfg.otel.as_ref()).context("failed to set up OpenTelemetry")?;
    // The OpenTelemetry layer only implements `Layer<Registry>`, so it
    // must be attached before the filter and fmt layers.
    let env_filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    match telemetry.take_tracing_layer() {
        Some(otel_layer) => tracing_subscriber::registry()
            .with(otel_layer)
            .with(env_filter)
            .with(tracing_subscriber::fmt::layer().json())
            .init(),
        None => tracing_subscriber::registry()
            .with(env_filter)
            .with(tracing_subscriber::fmt::layer().json())
            .init(),
    };

    #[cfg(unix)]
    let sighup_signal = match sighup_signal {
        Ok(s) => Some(s),
        Err(e) => {
            tracing::warn!(error = %e, "failed to install SIGHUP handler for live reload");
            None
        }
    };

    #[cfg(unix)]
    let run_res = run_gateway(cfg, config_path, sighup_signal).await;
    #[cfg(not(unix))]
    let run_res = run_gateway(cfg, config_path).await;

    // Flush pending telemetry before exit. Run on a blocking thread so the
    // synchronous OTLP flush does not stall a Tokio worker thread.
    let _ = tokio::task::spawn_blocking(move || telemetry.shutdown()).await;
    run_res
}

async fn run_check(config_path: &Path) -> anyhow::Result<()> {
    let cfg = config::load(config_path)
        .with_context(|| format!("failed to load config from {}", config_path.display()))?;

    if let Some(tls) = &cfg.tls {
        RustlsConfig::from_pem_file(&tls.cert_path, &tls.key_path)
            .await
            .with_context(|| {
                format!(
                    "failed to load TLS certificate/key from {} and {}",
                    tls.cert_path, tls.key_path
                )
            })?;
    }

    if let Some(config::AdminTlsConfig::Custom(admin_tls)) =
        cfg.admin.as_ref().and_then(|a| a.tls.as_ref())
    {
        RustlsConfig::from_pem_file(&admin_tls.cert_path, &admin_tls.key_path)
            .await
            .with_context(|| {
                format!(
                    "failed to load admin TLS certificate/key from {} and {}",
                    admin_tls.cert_path, admin_tls.key_path
                )
            })?;
    }

    for (bot_id, update_type) in cfg.unknown_allowed_updates() {
        eprintln!(
            "warning: bot `{bot_id}` has unrecognized update type `{update_type}` in `allowed_updates` \
             (will still be forwarded to Telegram; check for typos)"
        );
    }

    let max_delivery_timeout_secs = cfg
        .bots
        .iter()
        .map(|b| {
            b.delivery_timeout_secs
                .unwrap_or(config::DEFAULT_DELIVERY_TIMEOUT_SECS)
        })
        .max()
        .unwrap_or(config::DEFAULT_DELIVERY_TIMEOUT_SECS);
    if cfg.outbox.in_flight_max_age_secs <= max_delivery_timeout_secs {
        eprintln!(
            "warning: outbox.in_flight_max_age_secs ({}) is at or below the maximum effective \
             downstream delivery timeout ({max_delivery_timeout_secs}s); slow deliveries may be \
             requeued and duplicated while still in flight",
            cfg.outbox.in_flight_max_age_secs
        );
    }

    if let Some(admin) = &cfg.admin {
        match &admin.listen {
            None => {
                let paths = if admin.metrics {
                    "/outbox, /outbox/replay, /outbox/requeue, /status, /metrics"
                } else {
                    "/outbox, /outbox/replay, /outbox/requeue, /status"
                };
                eprintln!(
                    "warning: [admin] token is set without admin.listen; admin routes ({paths}) \
                     will mount on the public listener"
                );
            }
            Some(listen_addr) => {
                if cfg.admin_tls().is_none()
                    && listen_addr
                        .parse::<SocketAddr>()
                        .is_ok_and(|addr| !addr.ip().is_loopback())
                {
                    eprintln!(
                        "warning: admin.listen ({listen_addr}) is bound to a non-loopback address \
                         without TLS; the admin bearer token will travel in cleartext — bind to a \
                         loopback address, enable [tls]/[admin.tls], or terminate TLS in front of it"
                    );
                }
            }
        }
    }

    if cfg.ingress.trust_proxy_headers
        && !cfg.ingress.telegram_ip_allowlist
        && cfg.ingress.allow_cidrs.is_empty()
    {
        eprintln!(
            "warning: ingress.trust_proxy_headers is true, but no IP allowlist is enabled \
             (telegram_ip_allowlist is false and allow_cidrs is empty); setting has no effect"
        );
    }

    let ingress_policy = ingress::IngressPolicy::from_config(&cfg.ingress)
        .context("failed to build webhook ingress IP allowlist")?;
    if ingress_policy.has_wildcard_allow_cidr() {
        eprintln!(
            "warning: ingress.allow_cidrs contains a `/0` wildcard CIDR (e.g. `0.0.0.0/0` or `::/0`); \
             matching all addresses of that IP family effectively disables source-IP filtering"
        );
    }
    if ingress_policy.trust_proxy_headers && ingress_policy.has_wildcard_trusted_proxy() {
        eprintln!(
            "warning: ingress.trusted_proxy_cidrs contains a `/0` wildcard CIDR while \
             ingress.trust_proxy_headers is true; trusting all peers allows any direct \
             caller to spoof forwarded IP headers"
        );
    }

    let tls = if cfg.tls.is_some() { "on" } else { "off" };
    println!(
        "config ok: {} bot(s), listen={}, tls={tls}",
        cfg.bots.len(),
        cfg.listen
    );
    Ok(())
}

/// Resolved healthcheck probe destination and TLS verification setting.
#[derive(Debug, PartialEq, Eq)]
struct HealthcheckTarget {
    url: String,
    accept_invalid_certs: bool,
}

/// Derive a local probe target from `listen` and TLS settings. Unspecified
/// bind addresses (`0.0.0.0`, `::`) are mapped to loopback (`127.0.0.1`,
/// `[::1]`). All config-derived TLS probes skip certificate verification
/// because they connect to a raw bind IP rather than a hostname SAN.
fn resolve_config_healthcheck_target(
    listen: &str,
    tls_enabled: bool,
    ready: bool,
) -> anyhow::Result<HealthcheckTarget> {
    let addr: SocketAddr = listen
        .parse()
        .context("invalid `listen` address in config")?;
    let probe_ip = match addr.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(ip) if ip.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
        other => other,
    };
    let scheme = if tls_enabled { "https" } else { "http" };
    let path = if ready { "/readyz" } else { "/healthz" };
    let host = match probe_ip {
        IpAddr::V4(ip) => ip.to_string(),
        IpAddr::V6(ip) => format!("[{ip}]"),
    };
    Ok(HealthcheckTarget {
        url: format!("{scheme}://{host}:{}{path}", addr.port()),
        accept_invalid_certs: tls_enabled,
    })
}

/// Validate an explicit `--url` healthcheck target. Strict TLS verification is
/// preserved unless `insecure` is explicitly set.
fn resolve_explicit_healthcheck_target(
    raw_url: String,
    insecure: bool,
) -> anyhow::Result<HealthcheckTarget> {
    let parsed = reqwest::Url::parse(&raw_url).context("invalid `--url` value")?;
    if !matches!(parsed.scheme(), "http" | "https") || !parsed.has_host() {
        anyhow::bail!("`--url` scheme must be http or https and include a host");
    }
    Ok(HealthcheckTarget {
        url: raw_url,
        accept_invalid_certs: insecure,
    })
}

/// Format a URL for CLI output or error messages without leaking userinfo,
/// query strings, or fragments.
fn sanitize_display_url(raw: &str) -> String {
    match reqwest::Url::parse(raw) {
        Ok(url) => {
            let host = url.host_str().unwrap_or("");
            let path = url.path();
            match url.port() {
                Some(port) => format!("{}://{host}:{port}{path}", url.scheme()),
                None => format!("{}://{host}{path}", url.scheme()),
            }
        }
        Err(_) => "<invalid url>".to_owned(),
    }
}

async fn run_healthcheck(
    config_path: &Path,
    url: Option<String>,
    ready: bool,
    timeout_secs: u64,
    insecure: bool,
) -> anyhow::Result<()> {
    let target = match url {
        Some(raw_url) => resolve_explicit_healthcheck_target(raw_url, insecure)?,
        None => {
            let cfg = config::load(config_path)
                .with_context(|| format!("failed to load config from {}", config_path.display()))?;
            resolve_config_healthcheck_target(&cfg.listen, cfg.tls.is_some(), ready)?
        }
    };

    let timeout = Duration::from_secs(timeout_secs);
    let mut builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(timeout)
        .timeout(timeout);
    if target.accept_invalid_certs {
        builder = builder.danger_accept_invalid_certs(true);
    }
    let client = builder
        .build()
        .context("failed to build healthcheck HTTP client")?;

    let safe_url = sanitize_display_url(&target.url);
    let resp = client
        .get(&target.url)
        .send()
        .await
        .map_err(reqwest::Error::without_url)
        .with_context(|| format!("healthcheck request failed for {safe_url}"))?;

    let status = resp.status();
    if status == reqwest::StatusCode::OK {
        println!("ok");
        Ok(())
    } else {
        anyhow::bail!("healthcheck failed: {safe_url} returned HTTP {status}");
    }
}

async fn run_register(config_path: &Path, api_base: &str) -> anyhow::Result<()> {
    // Emit retry backoff warnings (and any RUST_LOG-enabled diagnostics) to
    // stderr so transient Telegram failures do not make the CLI appear hung.
    let env_filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn"));
    let _ = tracing_subscriber::registry()
        .with(env_filter)
        .with(tracing_subscriber::fmt::layer().with_writer(std::io::stderr))
        .try_init();

    let parsed_base = reqwest::Url::parse(api_base).context("invalid `--api-base` URL")?;
    if !matches!(parsed_base.scheme(), "http" | "https") || !parsed_base.has_host() {
        anyhow::bail!("`--api-base` scheme must be http or https and include a host");
    }
    if parsed_base.query().is_some() || parsed_base.fragment().is_some() {
        anyhow::bail!("`--api-base` must not include a query string or fragment");
    }

    let cfg = config::load(config_path)
        .with_context(|| format!("failed to load config from {}", config_path.display()))?;

    let public_url = cfg
        .public_url
        .as_deref()
        .map(str::trim)
        .filter(|u| !u.is_empty())
        .context("`public_url` must be set in configuration to register webhooks")?;

    let report = register::register_all_with_report(&cfg, public_url, api_base).await;
    for outcome in &report.outcomes {
        match &outcome.status {
            register::BotRegisterStatus::Registered { webhook_url } => {
                let safe_url = sanitize_display_url(webhook_url);
                println!("ok: {} -> {safe_url}", outcome.bot_id);
            }
            register::BotRegisterStatus::Skipped => {
                println!("skipped: {} (no bot_token)", outcome.bot_id);
            }
            register::BotRegisterStatus::Failed(err) => {
                eprintln!("failed: {}: {err}", outcome.bot_id);
            }
        }
    }

    let failed = report.failed_count();
    if failed > 0 {
        anyhow::bail!(
            "webhook registration failed for {failed} bot(s) ({} registered, {} skipped)",
            report.registered_count(),
            report.skipped_count()
        );
    }

    Ok(())
}

async fn run_gateway(
    cfg: config::Config,
    config_path: PathBuf,
    #[cfg(unix)] sighup_signal: Option<tokio::signal::unix::Signal>,
) -> anyhow::Result<()> {
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let built = app::build_router(cfg.clone())
        .await
        .context("failed to build gateway")?;

    let mut workers: JoinSet<anyhow::Result<String>> = JoinSet::new();

    // Spawn dispatchers (supervision: exiting before shutdown is an error)
    for dispatcher in built.dispatchers {
        let rx = shutdown_rx.clone();
        let name = format!("dispatcher:{}", dispatcher.bot_id());
        workers.spawn(async move {
            dispatcher.run(rx).await;
            Ok(name)
        });
    }

    // Spawn janitor
    let janitor_store = built.store.clone();
    let janitor_days = cfg.outbox.delivered_retention_days;
    let janitor_max_dead = cfg.outbox.max_dead_letters;
    let janitor_rx = shutdown_rx.clone();
    workers.spawn(async move {
        outbox::dispatch::janitor(janitor_store, janitor_days, janitor_max_dead, janitor_rx).await;
        Ok("janitor".to_owned())
    });

    // Spawn in-flight sweeper: a row stuck `in_flight` blocks later updates
    // in its chat, so requeue stale claims instead of waiting for a restart.
    let sweeper_store = built.store.clone();
    let sweeper_interval = Duration::from_secs(cfg.outbox.in_flight_sweep_secs);
    let sweeper_max_age = Duration::from_secs(cfg.outbox.in_flight_max_age_secs);
    let sweeper_max_attempts = cfg.outbox.max_attempts;
    let sweeper_metrics = std::sync::Arc::clone(&built.state.metrics);
    let sweeper_rx = shutdown_rx.clone();
    workers.spawn(async move {
        outbox::in_flight_sweeper_with_metrics(
            sweeper_store,
            sweeper_interval,
            sweeper_max_age,
            sweeper_max_attempts,
            Some(sweeper_metrics),
            sweeper_rx,
        )
        .await;
        Ok("in_flight_sweeper".to_owned())
    });

    // Gauge task: refresh telegateway.outbox.pending and telegateway.outbox.dead,
    // recording 0 for absent bots
    let gauge_store = built.store.clone();
    let gauge_bots: Vec<(String, [opentelemetry::KeyValue; 1])> = cfg
        .bots
        .iter()
        .map(|b| (b.id.clone(), otel::bot_attrs(&b.id)))
        .collect();
    let mut gauge_shutdown_rx = shutdown_rx.clone();
    workers.spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(60));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = tick.tick() => {
                    match gauge_store.gauge_counts().await {
                        Ok(counts) => {
                            let metrics = otel::metrics();
                            for (bot_id, attrs) in &gauge_bots {
                                let pending = counts.pending.get(bot_id).copied().unwrap_or(0);
                                let dead = counts.dead.get(bot_id).copied().unwrap_or(0);
                                metrics.outbox_pending.record(pending, attrs);
                                metrics.outbox_dead.record(dead, attrs);
                            }
                        }
                        Err(e) => {
                            tracing::warn!(error = %e, "failed to fetch outbox gauge counts");
                        }
                    }
                }
                _ = gauge_shutdown_rx.changed() => {
                    if *gauge_shutdown_rx.borrow() {
                        break;
                    }
                }
            }
        }
        Ok("gauge".to_owned())
    });

    // Policy prune task: hourly call to built.policy.prune()
    let policy = built.policy.clone();
    let mut policy_shutdown_rx = shutdown_rx.clone();
    workers.spawn(async move {
        let period = Duration::from_secs(3600);
        let mut tick = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = tick.tick() => {
                    policy.prune();
                }
                _ = policy_shutdown_rx.changed() => {
                    if *policy_shutdown_rx.borrow() {
                        break;
                    }
                }
            }
        }
        Ok("policy_prune".to_owned())
    });

    let router = built.router;
    let admin_router = built.admin_router;
    let store = built.store.clone();
    let state = built.state.clone();

    let addr: SocketAddr = cfg
        .listen
        .parse()
        .context("invalid `listen` address in config")?;

    // Load TLS configurations for main and dedicated admin listeners.
    #[cfg(unix)]
    let mut tls_reload_targets: Vec<TlsReloadTarget> = Vec::new();
    let main_rustls_config = if let Some(tls) = &cfg.tls {
        let r_cfg = RustlsConfig::from_pem_file(&tls.cert_path, &tls.key_path)
            .await
            .context("failed to load TLS certificate/key")?;
        #[cfg(unix)]
        tls_reload_targets.push(TlsReloadTarget {
            label: "main",
            rustls_config: r_cfg.clone(),
            cert_path: tls.cert_path.clone(),
            key_path: tls.key_path.clone(),
        });
        Some(r_cfg)
    } else {
        None
    };

    let admin_rustls_config = if admin_router.is_some() {
        match cfg.admin.as_ref().and_then(|a| a.tls.as_ref()) {
            None => main_rustls_config.clone(),
            Some(config::AdminTlsConfig::Inherit(false)) => None,
            Some(config::AdminTlsConfig::Inherit(true)) => Some(
                main_rustls_config
                    .clone()
                    .ok_or_else(|| anyhow::anyhow!("admin.tls = true requires top-level [tls]"))?,
            ),
            Some(config::AdminTlsConfig::Custom(tls)) => {
                let r_cfg = RustlsConfig::from_pem_file(&tls.cert_path, &tls.key_path)
                    .await
                    .context("failed to load admin TLS certificate/key")?;
                #[cfg(unix)]
                tls_reload_targets.push(TlsReloadTarget {
                    label: "admin",
                    rustls_config: r_cfg.clone(),
                    cert_path: tls.cert_path.clone(),
                    key_path: tls.key_path.clone(),
                });
                Some(r_cfg)
            }
        }
    } else {
        None
    };

    let main_shutdown_rx = shutdown_rx.clone();
    let admin_shutdown_rx = shutdown_rx.clone();

    // Bind listeners eagerly before spawning servers or auto_register so port
    // conflicts fail fast without calling Telegram's setWebhook.
    let main_listener = tokio::net::TcpListener::bind(addr)
        .await
        .with_context(|| format!("failed to bind main on {addr}"))?;

    let admin_target = if let Some(admin_r) = admin_router {
        let admin_listen = cfg
            .admin
            .as_ref()
            .and_then(|a| a.listen.as_deref())
            .context("admin_router present but cfg.admin.listen missing")?;
        let admin_addr: SocketAddr = admin_listen
            .parse()
            .context("invalid admin.listen address in config")?;
        let admin_listener = tokio::net::TcpListener::bind(admin_addr)
            .await
            .with_context(|| format!("failed to bind admin on {admin_addr}"))?;
        Some((admin_listener, admin_r))
    } else {
        None
    };

    // Spawn the SIGHUP reload loop using the listener registered at startup
    // (config hot-reload + optional TLS reload).
    #[cfg(unix)]
    spawn_sighup_reload(
        sighup_signal,
        state,
        config_path,
        tls_reload_targets,
        shutdown_rx.clone(),
    );
    #[cfg(not(unix))]
    let _ = (state, config_path);

    // Spawn servers as tasks so `tokio::select!` does not drop them before
    // `shutdown_tx` triggers graceful drain.
    let mut main_server = Some(tokio::spawn(serve_router(
        main_listener,
        router,
        main_rustls_config,
        main_shutdown_rx,
        "main",
    )));
    let mut admin_server = admin_target.map(|(admin_listener, admin_r)| {
        tokio::spawn(serve_router(
            admin_listener,
            admin_r,
            admin_rustls_config,
            admin_shutdown_rx,
            "admin",
        ))
    });

    if cfg.auto_register {
        let cfg = cfg.clone();
        let mut rx = shutdown_rx.clone();
        tokio::spawn(async move {
            tokio::select! {
                () = register::register_all(&cfg, register::TELEGRAM_API_BASE) => {}
                () = wait_for_shutdown(&mut rx) => {}
            }
        });
    }

    // Run server(s) and supervisor concurrently
    let mut unexpected_exit: Option<String> = None;

    tokio::select! {
        sig = shutdown_signal() => {
            tracing::info!(signal = sig, "shutdown requested; draining servers and workers");
        }
        res = async { main_server.as_mut().expect("main server task present").await } => {
            main_server = None;
            match res {
                Ok(Err(e)) => {
                    tracing::error!(error = %e, "main server exited with error");
                    unexpected_exit = Some(format!("main server error: {e}"));
                }
                Ok(Ok(())) => {
                    unexpected_exit = Some("main server exited prematurely".to_owned());
                }
                Err(e) => {
                    tracing::error!(error = %e, "main server task panicked");
                    unexpected_exit = Some(format!("main server panicked: {e}"));
                }
            }
        }
        res = async {
            if let Some(handle) = admin_server.as_mut() {
                handle.await
            } else {
                std::future::pending().await
            }
        } => {
            admin_server = None;
            match res {
                Ok(Err(e)) => {
                    tracing::error!(error = %e, "admin server exited with error");
                    unexpected_exit = Some(format!("admin server error: {e}"));
                }
                Ok(Ok(())) => {
                    unexpected_exit = Some("admin server exited prematurely".to_owned());
                }
                Err(e) => {
                    tracing::error!(error = %e, "admin server task panicked");
                    unexpected_exit = Some(format!("admin server panicked: {e}"));
                }
            }
        }
        Some(worker_res) = workers.join_next() => {
            match worker_res {
                Ok(Ok(name)) => {
                    tracing::error!(worker = %name, "worker exited unexpectedly before shutdown");
                    unexpected_exit = Some(format!("worker '{name}' exited prematurely"));
                }
                Ok(Err(e)) => {
                    tracing::error!(error = %e, "worker exited with error before shutdown");
                    unexpected_exit = Some(format!("worker error: {e}"));
                }
                Err(e) => {
                    tracing::error!(error = %e, "worker task panicked before shutdown");
                    unexpected_exit = Some(format!("worker panicked: {e}"));
                }
            }
        }
    }

    // Signal shutdown to all workers and servers
    let _ = shutdown_tx.send(true);

    // Gracefully drain servers and workers with a bounded 35s timeout
    let drain_timeout = Duration::from_secs(35);
    let drain = async {
        tokio::join!(
            async {
                if let Some(handle) = main_server.as_mut() {
                    match handle.await {
                        Ok(Ok(())) => {}
                        Ok(Err(e)) => {
                            tracing::warn!(error = %e, "main server error during shutdown")
                        }
                        Err(e) => {
                            tracing::warn!(error = %e, "main server join error during shutdown")
                        }
                    }
                }
            },
            async {
                if let Some(handle) = admin_server.as_mut() {
                    match handle.await {
                        Ok(Ok(())) => {}
                        Ok(Err(e)) => {
                            tracing::warn!(error = %e, "admin server error during shutdown")
                        }
                        Err(e) => {
                            tracing::warn!(error = %e, "admin server join error during shutdown")
                        }
                    }
                }
            },
            async {
                while let Some(res) = workers.join_next().await {
                    if let Err(e) = res {
                        tracing::warn!(error = %e, "worker join error during shutdown");
                    }
                }
            },
        );
    };

    if tokio::time::timeout(drain_timeout, drain).await.is_err() {
        tracing::warn!("timeout draining servers/workers on shutdown; aborting remaining");
        if let Some(handle) = main_server {
            handle.abort();
        }
        if let Some(handle) = admin_server {
            handle.abort();
        }
        workers.abort_all();
    }

    // Close outbox database pool
    store.close().await;

    if let Some(reason) = unexpected_exit {
        anyhow::bail!("{reason}");
    }

    Ok(())
}

async fn wait_for_shutdown(shutdown_rx: &mut watch::Receiver<bool>) {
    while !*shutdown_rx.borrow_and_update() {
        if shutdown_rx.changed().await.is_err() {
            break;
        }
    }
}

async fn serve_router(
    listener: tokio::net::TcpListener,
    router: axum::Router,
    rustls_config: Option<axum_server::tls_rustls::RustlsConfig>,
    mut shutdown_rx: watch::Receiver<bool>,
    name: &'static str,
) -> anyhow::Result<()> {
    let addr = listener
        .local_addr()
        .with_context(|| format!("failed to query local address for {name}"))?;
    let wait_shutdown = async move {
        wait_for_shutdown(&mut shutdown_rx).await;
    };

    match rustls_config {
        Some(rc) => {
            tracing::info!(%addr, server = name, "listening (https)");
            let std_listener = listener
                .into_std()
                .with_context(|| format!("failed to convert {name} listener for https"))?;
            let handle = axum_server::Handle::new();
            let shutdown_handle = handle.clone();
            tokio::spawn(async move {
                wait_shutdown.await;
                shutdown_handle.graceful_shutdown(Some(Duration::from_secs(30)));
            });
            axum_server::from_tcp_rustls(std_listener, rc)
                .with_context(|| format!("failed to create {name} https server"))?
                .handle(handle)
                .serve(router.into_make_service_with_connect_info::<SocketAddr>())
                .await
                .with_context(|| format!("{name} https server failed"))?;
        }
        None => {
            tracing::info!(%addr, server = name, "listening (http)");
            axum::serve(
                listener,
                router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .with_graceful_shutdown(wait_shutdown)
            .await
            .with_context(|| format!("{name} http server failed"))?;
        }
    }
    Ok(())
}

#[cfg(unix)]
struct TlsReloadTarget {
    label: &'static str,
    rustls_config: RustlsConfig,
    cert_path: String,
    key_path: String,
}

#[cfg(unix)]
fn spawn_sighup_reload(
    sighup: Option<tokio::signal::unix::Signal>,
    state: telegateway::state::AppState,
    config_path: PathBuf,
    mut tls_targets: Vec<TlsReloadTarget>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let Some(mut sighup) = sighup else {
        return;
    };
    tokio::spawn(async move {
        loop {
            tokio::select! {
                sig = sighup.recv() => {
                    if sig.is_none() {
                        break;
                    }
                    tracing::info!(
                        path = %config_path.display(),
                        "received SIGHUP; reloading configuration"
                    );
                    let state_for_reload = state.clone();
                    let path_for_reload = config_path.clone();
                    let new_cfg = match tokio::task::spawn_blocking(move || {
                        state_for_reload.reload_from_path_with_config(&path_for_reload)
                    })
                    .await
                    {
                        Ok(Ok((_report, new_cfg))) => new_cfg,
                        Ok(Err(e)) => {
                            tracing::error!(
                                path = %config_path.display(),
                                error = %e,
                                "failed to reload configuration; retaining existing config and TLS certificates"
                            );
                            continue;
                        }
                        Err(e) => {
                            tracing::error!(
                                path = %config_path.display(),
                                error = %e,
                                "config reload task failed; retaining existing config and TLS certificates"
                            );
                            continue;
                        }
                    };

                    for target in &mut tls_targets {
                        let next_paths = match target.label {
                            "main" => new_cfg
                                .tls
                                .as_ref()
                                .map(|t| (t.cert_path.as_str(), t.key_path.as_str())),
                            "admin" => new_cfg.admin.as_ref().and_then(|a| match a.tls.as_ref() {
                                Some(config::AdminTlsConfig::Custom(t)) => {
                                    Some((t.cert_path.as_str(), t.key_path.as_str()))
                                }
                                _ => None,
                            }),
                            _ => None,
                        };
                        let Some((new_cert_path, new_key_path)) = next_paths else {
                            tracing::warn!(
                                server = target.label,
                                "TLS configuration removed or mode changed in reloaded config; \
                                 skipping TLS certificate reload until full restart"
                            );
                            continue;
                        };
                        let paths_changed =
                            target.cert_path != new_cert_path || target.key_path != new_key_path;
                        tracing::info!(
                            server = target.label,
                            paths_changed,
                            "reloading TLS certificate and key"
                        );
                        match target
                            .rustls_config
                            .reload_from_pem_file(new_cert_path, new_key_path)
                            .await
                        {
                            Ok(()) => {
                                target.cert_path = new_cert_path.to_owned();
                                target.key_path = new_key_path.to_owned();
                                tracing::info!(
                                    server = target.label,
                                    paths_changed,
                                    "TLS certificate and key successfully reloaded"
                                );
                            }
                            Err(e) => {
                                tracing::error!(
                                    server = target.label,
                                    error = %e,
                                    "failed to reload TLS cert/key; retaining old cert"
                                );
                            }
                        }
                    }
                }
                () = wait_for_shutdown(&mut shutdown_rx) => {
                    break;
                }
            }
        }
    });
}

/// Resolve when the process should shut down: SIGTERM or SIGINT on Unix,
/// Ctrl-C elsewhere. Returns signal name.
async fn shutdown_signal() -> &'static str {
    #[cfg(unix)]
    {
        let mut terminate =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                .expect("failed to install SIGTERM handler");
        let mut interrupt =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
                .expect("failed to install SIGINT handler");
        tokio::select! {
            _ = terminate.recv() => "SIGTERM",
            _ = interrupt.recv() => "SIGINT",
        }
    }
    #[cfg(not(unix))]
    {
        tokio::signal::ctrl_c()
            .await
            .expect("failed to install Ctrl-C handler");
        "Ctrl-C"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_default_runs_server_with_default_config() {
        let cli = Cli::try_parse_from(["telegateway"]).unwrap();
        assert_eq!(cli.config, None);
        assert_eq!(cli.command, None);
        assert_eq!(
            resolve_config_path_with(cli.config, None),
            PathBuf::from("config.toml")
        );
    }

    #[test]
    fn resolve_config_path_respects_cli_env_and_default() {
        // Default when neither CLI nor env is set
        assert_eq!(
            resolve_config_path_with(None, None),
            PathBuf::from("config.toml")
        );
        // Empty TELEGATEWAY_CONFIG falls back to default
        assert_eq!(
            resolve_config_path_with(None, Some(std::ffi::OsString::new())),
            PathBuf::from("config.toml")
        );
        // Non-empty TELEGATEWAY_CONFIG is used when --config is omitted
        assert_eq!(
            resolve_config_path_with(None, Some(std::ffi::OsString::from("/data/config.toml"))),
            PathBuf::from("/data/config.toml")
        );
        // Explicit --config overrides TELEGATEWAY_CONFIG
        assert_eq!(
            resolve_config_path_with(
                Some(PathBuf::from("/etc/override.toml")),
                Some(std::ffi::OsString::from("/data/config.toml")),
            ),
            PathBuf::from("/etc/override.toml")
        );
    }

    #[test]
    fn cli_default_accepts_config_flag() {
        let cli = Cli::try_parse_from(["telegateway", "--config", "/etc/gw.toml"]).unwrap();
        assert_eq!(cli.config, Some(PathBuf::from("/etc/gw.toml")));
        assert_eq!(cli.command, None);
    }

    #[test]
    fn cli_config_flag_works_before_and_after_subcommand() {
        let before = Cli::try_parse_from(["telegateway", "--config", "foo.toml", "check"]).unwrap();
        let after = Cli::try_parse_from(["telegateway", "check", "--config", "foo.toml"]).unwrap();
        assert_eq!(before.config, Some(PathBuf::from("foo.toml")));
        assert_eq!(before.command, Some(Command::Check));
        assert_eq!(after.config, Some(PathBuf::from("foo.toml")));
        assert_eq!(after.command, Some(Command::Check));
    }

    #[test]
    fn cli_parses_healthcheck_flags() {
        let cli_url = Cli::try_parse_from([
            "telegateway",
            "healthcheck",
            "--url",
            "https://127.0.0.1:8443/readyz",
            "--timeout-secs",
            "10",
            "--insecure",
        ])
        .unwrap();
        assert_eq!(
            cli_url.command,
            Some(Command::Healthcheck {
                url: Some("https://127.0.0.1:8443/readyz".to_owned()),
                ready: false,
                timeout_secs: 10,
                insecure: true,
            })
        );

        let cli_ready = Cli::try_parse_from([
            "telegateway",
            "healthcheck",
            "--config",
            "custom.toml",
            "--ready",
            "--timeout-secs",
            "300",
        ])
        .unwrap();
        assert_eq!(cli_ready.config, Some(PathBuf::from("custom.toml")));
        assert_eq!(
            cli_ready.command,
            Some(Command::Healthcheck {
                url: None,
                ready: true,
                timeout_secs: 300,
                insecure: false,
            })
        );
    }

    #[test]
    fn cli_healthcheck_rejects_ready_with_url() {
        let err = Cli::try_parse_from([
            "telegateway",
            "healthcheck",
            "--url",
            "http://127.0.0.1:8080/healthz",
            "--ready",
        ]);
        assert!(err.is_err());
    }

    #[test]
    fn cli_healthcheck_validates_timeout_bounds() {
        assert!(
            Cli::try_parse_from(["telegateway", "healthcheck", "--timeout-secs", "0"]).is_err()
        );
        assert!(
            Cli::try_parse_from(["telegateway", "healthcheck", "--timeout-secs", "301"]).is_err()
        );
        assert!(Cli::try_parse_from(["telegateway", "healthcheck", "--timeout-secs", "1"]).is_ok());
        assert!(
            Cli::try_parse_from(["telegateway", "healthcheck", "--timeout-secs", "300"]).is_ok()
        );
    }

    #[test]
    fn cli_parses_register_with_default_and_custom_api_base() {
        let default_cli = Cli::try_parse_from(["telegateway", "register"]).unwrap();
        assert_eq!(
            default_cli.command,
            Some(Command::Register {
                api_base: register::TELEGRAM_API_BASE.to_owned(),
            })
        );

        let custom_cli = Cli::try_parse_from([
            "telegateway",
            "register",
            "--config",
            "custom.toml",
            "--api-base",
            "http://127.0.0.1:9000",
        ])
        .unwrap();
        assert_eq!(custom_cli.config, Some(PathBuf::from("custom.toml")));
        assert_eq!(
            custom_cli.command,
            Some(Command::Register {
                api_base: "http://127.0.0.1:9000".to_owned(),
            })
        );
    }

    #[test]
    fn resolves_config_and_explicit_healthcheck_targets() {
        assert_eq!(
            resolve_config_healthcheck_target("0.0.0.0:8080", false, false).unwrap(),
            HealthcheckTarget {
                url: "http://127.0.0.1:8080/healthz".to_owned(),
                accept_invalid_certs: false,
            }
        );
        assert_eq!(
            resolve_config_healthcheck_target("[::]:8443", true, false).unwrap(),
            HealthcheckTarget {
                url: "https://[::1]:8443/healthz".to_owned(),
                accept_invalid_certs: true,
            }
        );
        assert_eq!(
            resolve_config_healthcheck_target("127.0.0.1:9000", false, true).unwrap(),
            HealthcheckTarget {
                url: "http://127.0.0.1:9000/readyz".to_owned(),
                accept_invalid_certs: false,
            }
        );
        assert_eq!(
            resolve_config_healthcheck_target("[::1]:8080", true, true).unwrap(),
            HealthcheckTarget {
                url: "https://[::1]:8080/readyz".to_owned(),
                accept_invalid_certs: true,
            }
        );
        // Non-loopback config-derived TLS targets also skip cert verification
        // because they connect to a raw bind IP rather than a hostname SAN.
        assert_eq!(
            resolve_config_healthcheck_target("192.0.2.10:8443", true, false).unwrap(),
            HealthcheckTarget {
                url: "https://192.0.2.10:8443/healthz".to_owned(),
                accept_invalid_certs: true,
            }
        );
        assert_eq!(
            resolve_config_healthcheck_target("[2001:db8::1]:8443", true, true).unwrap(),
            HealthcheckTarget {
                url: "https://[2001:db8::1]:8443/readyz".to_owned(),
                accept_invalid_certs: true,
            }
        );
        assert_eq!(
            resolve_config_healthcheck_target("[2001:db8::1]:8080", false, false).unwrap(),
            HealthcheckTarget {
                url: "http://[2001:db8::1]:8080/healthz".to_owned(),
                accept_invalid_certs: false,
            }
        );
        assert!(resolve_config_healthcheck_target("not-an-addr", false, false).is_err());

        // Explicit --url enforces strict TLS verification unless --insecure is passed.
        assert_eq!(
            resolve_explicit_healthcheck_target(
                "https://gateway.example.com/healthz".to_owned(),
                false
            )
            .unwrap(),
            HealthcheckTarget {
                url: "https://gateway.example.com/healthz".to_owned(),
                accept_invalid_certs: false,
            }
        );
        assert_eq!(
            resolve_explicit_healthcheck_target(
                "https://gateway.example.com/healthz".to_owned(),
                true
            )
            .unwrap(),
            HealthcheckTarget {
                url: "https://gateway.example.com/healthz".to_owned(),
                accept_invalid_certs: true,
            }
        );
        assert!(
            resolve_explicit_healthcheck_target(
                "ftp://gateway.example.com/healthz".to_owned(),
                false
            )
            .is_err()
        );
    }

    #[test]
    fn sanitize_display_url_strips_userinfo_query_and_fragment() {
        assert_eq!(
            sanitize_display_url("https://user:secret@127.0.0.1:8443/healthz?token=abc#frag"),
            "https://127.0.0.1:8443/healthz"
        );
        assert_eq!(
            sanitize_display_url("https://user:pass@gateway.example.com/webhooks/bot?k=v#top"),
            "https://gateway.example.com/webhooks/bot"
        );
        assert_eq!(
            sanitize_display_url("https://[::1]:8443/readyz"),
            "https://[::1]:8443/readyz"
        );
    }
}
