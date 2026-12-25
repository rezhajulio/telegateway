// telegateway — Copyright (C) 2026 Rezha Julio
// SPDX-License-Identifier: AGPL-3.0-or-later
//! The `telegateway` binary: loads the config, wires up routing,
//! dispatchers, and telemetry, then serves until SIGTERM/SIGINT.
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::Context;
use axum_server::tls_rustls::RustlsConfig;
use clap::Parser;
use telegateway::{app, config, otel, outbox, register};
use tokio::sync::watch;
use tokio::task::JoinSet;
use tracing_subscriber::{EnvFilter, layer::SubscriberExt, util::SubscriberInitExt};
#[derive(Debug, Parser)]
#[command(
    name = "telegateway",
    version,
    about = "Reverse-proxy gateway for Telegram bots: webhook ingress, per-chat rate limiting, structured observability."
)]
struct Cli {
    /// Path to the TOML configuration file.
    #[arg(long, default_value = "config.toml")]
    config: PathBuf,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // Install rustls aws-lc-rs crypto provider early before any TLS use.
    telegateway::ensure_crypto_provider();

    let cli = Cli::parse();

    let cfg = config::load(&cli.config)
        .with_context(|| format!("failed to load config from {}", cli.config.display()))?;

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

    let run_res = run_gateway(cfg, cli.config).await;

    // Flush pending telemetry before exit. Run on a blocking thread so the
    // synchronous OTLP flush does not stall a Tokio worker thread.
    let _ = tokio::task::spawn_blocking(move || telemetry.shutdown()).await;
    run_res
}

async fn run_gateway(cfg: config::Config, config_path: PathBuf) -> anyhow::Result<()> {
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
    let sweeper_rx = shutdown_rx.clone();
    workers.spawn(async move {
        outbox::dispatch::in_flight_sweeper_with_max_attempts(
            sweeper_store,
            sweeper_interval,
            sweeper_max_age,
            sweeper_max_attempts,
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

    // Always install SIGHUP reload handler on Unix (config hot-reload + optional TLS reload).
    #[cfg(unix)]
    spawn_sighup_reload(state, config_path, tls_reload_targets, shutdown_rx.clone());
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
    state: telegateway::state::AppState,
    config_path: PathBuf,
    tls_targets: Vec<TlsReloadTarget>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    // Register the SIGHUP listener synchronously before serving starts so
    // an immediate SIGHUP right after startup is never missed.
    let mut sighup = match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()) {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!(error = %e, "failed to install SIGHUP handler for live reload");
            return;
        }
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
                    match tokio::task::spawn_blocking(move || {
                        state_for_reload.reload_from_path(&path_for_reload)
                    })
                    .await
                    {
                        Ok(Ok(_report)) => {}
                        Ok(Err(e)) => {
                            tracing::error!(
                                path = %config_path.display(),
                                error = %e,
                                "failed to reload configuration; retaining existing config"
                            );
                        }
                        Err(e) => {
                            tracing::error!(
                                path = %config_path.display(),
                                error = %e,
                                "config reload task failed; retaining existing config"
                            );
                        }
                    }

                    for target in &tls_targets {
                        tracing::info!(
                            server = target.label,
                            "reloading TLS certificate and key"
                        );
                        match target
                            .rustls_config
                            .reload_from_pem_file(&target.cert_path, &target.key_path)
                            .await
                        {
                            Ok(()) => {
                                tracing::info!(
                                    server = target.label,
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
