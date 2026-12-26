// telegateway — Copyright (C) 2026 Rezha Julio
// SPDX-License-Identifier: AGPL-3.0-or-later
//! Integration tests for CLI utility subcommands (`check`, `healthcheck`, `register`).
use std::path::Path;
use std::process::{Command, Output};

use axum::{
    Json, Router,
    extract::Path as AxumPath,
    http::StatusCode,
    routing::{get, post},
};
use serde_json::Value;
use tokio::sync::mpsc;

const BIN: &str = env!("CARGO_BIN_EXE_telegateway");

async fn run_cli(args: &[&str], cwd: &Path) -> Output {
    run_cli_with_env(args, cwd, None).await
}

async fn run_cli_with_env(args: &[&str], cwd: &Path, config_env: Option<&str>) -> Output {
    let owned_args: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
    let cwd = cwd.to_path_buf();
    let config_env = config_env.map(str::to_owned);
    tokio::task::spawn_blocking(move || {
        let mut cmd = Command::new(BIN);
        cmd.args(&owned_args).current_dir(&cwd);
        match config_env {
            Some(val) => {
                cmd.env("TELEGATEWAY_CONFIG", val);
            }
            None => {
                cmd.env_remove("TELEGATEWAY_CONFIG");
            }
        }
        cmd.output().expect("failed to spawn telegateway binary")
    })
    .await
    .expect("CLI task panicked")
}

fn write_config(dir: &Path, name: &str, content: &str) -> std::path::PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, content).unwrap();
    path
}

fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

fn self_signed_pems_for(san: &str) -> (tempfile::TempDir, std::path::PathBuf, std::path::PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let certified = rcgen::generate_simple_self_signed(vec![san.to_owned()]).unwrap();
    let cert_path = dir.path().join("cert.pem");
    let key_path = dir.path().join("key.pem");
    std::fs::write(&cert_path, certified.cert.pem()).unwrap();
    std::fs::write(&key_path, certified.signing_key.serialize_pem()).unwrap();
    (dir, cert_path, key_path)
}

#[tokio::test]
async fn check_valid_config_exits_zero_and_redacts_secrets() {
    let dir = tempfile::tempdir().unwrap();
    let bot_token = "123456:SUPER_SECRET_BOT_TOKEN_XYZ";
    let webhook_secret = "SUPER_SECRET_WEBHOOK_TOKEN_ABC";
    let admin_token = "SUPER_SECRET_ADMIN_TOKEN_0123456789_ABCDEF";

    let cfg_path = write_config(
        dir.path(),
        "valid.toml",
        &format!(
            r#"
listen = "127.0.0.1:8080"

[outbox]
in_flight_max_age_secs = 20

[admin]
token = "{admin_token}"
listen = "127.0.0.1:9090"

[[bots]]
id = "demo-bot"
bot_token = "{bot_token}"
downstream_url = "http://127.0.0.1:8081/webhook"
webhook_secret = "{webhook_secret}"
allowed_updates = ["message", "future_update_kind"]
"#
        ),
    );
    let cfg_arg = cfg_path.to_str().unwrap();

    // --config after subcommand
    let out = run_cli(&["check", "--config", cfg_arg], dir.path()).await;
    assert!(
        out.status.success(),
        "expected exit 0, stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stdout.contains("config ok: 1 bot(s), listen=127.0.0.1:8080, tls=off"),
        "unexpected stdout: {stdout}"
    );
    assert!(
        stderr.contains("future_update_kind"),
        "expected unknown allowed_updates warning on stderr: {stderr}"
    );
    assert!(
        stderr.contains("in_flight_max_age_secs"),
        "expected low in_flight_max_age_secs warning on stderr: {stderr}"
    );
    for secret in [bot_token, webhook_secret, admin_token] {
        assert!(!stdout.contains(secret), "secret leaked in stdout");
        assert!(!stderr.contains(secret), "secret leaked in stderr");
    }

    // --config before subcommand
    let out_before = run_cli(&["--config", cfg_arg, "check"], dir.path()).await;
    assert!(out_before.status.success());
}

#[tokio::test]
async fn check_invalid_config_exits_nonzero() {
    let dir = tempfile::tempdir().unwrap();
    let cfg_path = write_config(dir.path(), "invalid.toml", "listen = \"127.0.0.1:8080\"\n");

    let out = run_cli(
        &["check", "--config", cfg_path.to_str().unwrap()],
        dir.path(),
    )
    .await;
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("bots"),
        "expected validation error on stderr, got: {stderr}"
    );
}

#[tokio::test]
async fn check_validates_tls_pem_files() {
    let dir = tempfile::tempdir().unwrap();

    // Valid PEM succeeds
    let (_pem_dir, cert_path, key_path) = self_signed_pems_for("gateway.example.com");
    let valid_cfg = write_config(
        dir.path(),
        "tls-valid.toml",
        &format!(
            r#"
listen = "127.0.0.1:8443"

[tls]
cert_path = "{}"
key_path = "{}"

[[bots]]
id = "demo"
downstream_url = "http://127.0.0.1:8081/webhook"
webhook_secret = "s3cret"
"#,
            cert_path.display(),
            key_path.display()
        ),
    );
    let ok_out = run_cli(
        &["check", "--config", valid_cfg.to_str().unwrap()],
        dir.path(),
    )
    .await;
    assert!(
        ok_out.status.success(),
        "expected valid TLS check to succeed, stderr: {}",
        String::from_utf8_lossy(&ok_out.stderr)
    );
    assert!(String::from_utf8_lossy(&ok_out.stdout).contains("tls=on"));

    // Garbage PEM fails
    let bad_cert = dir.path().join("bad-cert.pem");
    let bad_key = dir.path().join("bad-key.pem");
    std::fs::write(&bad_cert, "not a pem cert").unwrap();
    std::fs::write(&bad_key, "not a pem key").unwrap();
    let bad_cfg = write_config(
        dir.path(),
        "tls-bad.toml",
        &format!(
            r#"
listen = "127.0.0.1:8443"

[tls]
cert_path = "{}"
key_path = "{}"

[[bots]]
id = "demo"
downstream_url = "http://127.0.0.1:8081/webhook"
webhook_secret = "s3cret"
"#,
            bad_cert.display(),
            bad_key.display()
        ),
    );
    let bad_out = run_cli(
        &["check", "--config", bad_cfg.to_str().unwrap()],
        dir.path(),
    )
    .await;
    assert!(
        !bad_out.status.success(),
        "expected bad TLS PEM check to fail"
    );
}

#[tokio::test]
async fn healthcheck_http_config_url_ready_and_closed_port() {
    let dir = tempfile::tempdir().unwrap();
    let router = Router::new()
        .route("/healthz", get(|| async { (StatusCode::OK, "ok") }))
        .route("/readyz", get(|| async { StatusCode::OK }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });

    // Config points at 0.0.0.0:<port> to exercise unspecified -> 127.0.0.1 mapping
    let cfg_path = write_config(
        dir.path(),
        "hc.toml",
        &format!(
            r#"
listen = "0.0.0.0:{}"

[[bots]]
id = "demo"
downstream_url = "http://127.0.0.1:8081/webhook"
webhook_secret = "s3cret"
"#,
            addr.port()
        ),
    );
    let cfg_arg = cfg_path.to_str().unwrap();

    // Derived /healthz succeeds
    let out = run_cli(&["healthcheck", "--config", cfg_arg], dir.path()).await;
    assert!(
        out.status.success(),
        "expected healthcheck to succeed, stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Derived --ready (/readyz) succeeds
    let out_ready = run_cli(&["healthcheck", "--config", cfg_arg, "--ready"], dir.path()).await;
    assert!(
        out_ready.status.success(),
        "expected readyz healthcheck to succeed, stderr: {}",
        String::from_utf8_lossy(&out_ready.stderr)
    );

    // Explicit --url works without any config file present in cwd
    let explicit_url = format!("http://{addr}/healthz");
    let out_url = run_cli(&["healthcheck", "--url", &explicit_url], dir.path()).await;
    assert!(
        out_url.status.success(),
        "expected explicit --url healthcheck to succeed, stderr: {}",
        String::from_utf8_lossy(&out_url.stderr)
    );

    // Failing /readyz (503) exits non-zero
    let unhealthy_router =
        Router::new().route("/readyz", get(|| async { StatusCode::SERVICE_UNAVAILABLE }));
    let unhealthy_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let unhealthy_addr = unhealthy_listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(unhealthy_listener, unhealthy_router)
            .await
            .unwrap()
    });
    let unhealthy_cfg = write_config(
        dir.path(),
        "unhealthy.toml",
        &format!(
            r#"
listen = "{unhealthy_addr}"

[[bots]]
id = "demo"
downstream_url = "http://127.0.0.1:8081/webhook"
webhook_secret = "s3cret"
"#
        ),
    );
    let out_unhealthy = run_cli(
        &[
            "healthcheck",
            "--config",
            unhealthy_cfg.to_str().unwrap(),
            "--ready",
        ],
        dir.path(),
    )
    .await;
    assert!(!out_unhealthy.status.success());

    // Closed port exits non-zero
    let closed_port = free_port();
    let closed_cfg = write_config(
        dir.path(),
        "closed.toml",
        &format!(
            r#"
listen = "127.0.0.1:{closed_port}"

[[bots]]
id = "demo"
downstream_url = "http://127.0.0.1:8081/webhook"
webhook_secret = "s3cret"
"#
        ),
    );
    let out_closed = run_cli(
        &[
            "healthcheck",
            "--config",
            closed_cfg.to_str().unwrap(),
            "--timeout-secs",
            "2",
        ],
        dir.path(),
    )
    .await;
    assert!(!out_closed.status.success());
}

#[tokio::test]
async fn healthcheck_https_loopback_from_config_allows_non_ip_san() {
    telegateway::ensure_crypto_provider();
    let dir = tempfile::tempdir().unwrap();
    let (_pem_dir, cert_path, key_path) = self_signed_pems_for("gateway.example.com");
    let rustls_config = axum_server::tls_rustls::RustlsConfig::from_pem_file(&cert_path, &key_path)
        .await
        .unwrap();
    let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = std_listener.local_addr().unwrap();
    let router = Router::new().route("/healthz", get(|| async { (StatusCode::OK, "ok") }));
    tokio::spawn(async move {
        axum_server::from_tcp_rustls(std_listener, rustls_config)
            .unwrap()
            .serve(router.into_make_service())
            .await
            .unwrap();
    });
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;

    let cfg_path = write_config(
        dir.path(),
        "tls-hc.toml",
        &format!(
            r#"
listen = "127.0.0.1:{}"

[tls]
cert_path = "{}"
key_path = "{}"

[[bots]]
id = "demo"
downstream_url = "http://127.0.0.1:8081/webhook"
webhook_secret = "s3cret"
"#,
            addr.port(),
            cert_path.display(),
            key_path.display()
        ),
    );
    let out = run_cli(
        &["healthcheck", "--config", cfg_path.to_str().unwrap()],
        dir.path(),
    )
    .await;
    assert!(
        out.status.success(),
        "expected HTTPS loopback healthcheck to succeed, stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Explicit --url https:// enforces strict TLS verification by default...
    let https_url = format!("https://{addr}/healthz");
    let out_strict = run_cli(&["healthcheck", "--url", &https_url], dir.path()).await;
    assert!(
        !out_strict.status.success(),
        "expected explicit https:// --url without --insecure to reject self-signed cert"
    );

    // ...and succeeds when --insecure is explicitly passed.
    let out_insecure = run_cli(
        &["healthcheck", "--url", &https_url, "--insecure"],
        dir.path(),
    )
    .await;
    assert!(
        out_insecure.status.success(),
        "expected explicit https:// --url --insecure to succeed, stderr: {}",
        String::from_utf8_lossy(&out_insecure.stderr)
    );
}

#[tokio::test]
async fn register_subcommand_succeeds_and_skips_tokenless_bots() {
    let dir = tempfile::tempdir().unwrap();
    let (tx, mut rx) = mpsc::unbounded_channel::<(String, Value)>();
    let router = Router::new().route(
        "/bot{token}/setWebhook",
        post(
            move |AxumPath(token): AxumPath<String>, Json(body): Json<Value>| async move {
                let _ = tx.send((token, body));
                Json(serde_json::json!({
                    "ok": true,
                    "result": true,
                    "description": "Webhook was set"
                }))
            },
        ),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });

    let bot_token = "999999:SECRET_REGISTER_TOKEN";
    let webhook_secret = "SECRET_REGISTER_WEBHOOK";
    // Note: auto_register is intentionally omitted (false) to verify `telegateway register` works regardless.
    let cfg_path = write_config(
        dir.path(),
        "reg.toml",
        &format!(
            r#"
listen = "127.0.0.1:8080"
public_url = "https://gateway.example.com"

[[bots]]
id = "bot-with-token"
bot_token = "{bot_token}"
downstream_url = "http://127.0.0.1:8081/webhook"
webhook_secret = "{webhook_secret}"

[[bots]]
id = "bot-without-token"
downstream_url = "http://127.0.0.1:8082/webhook"
webhook_secret = "another_secret"
"#
        ),
    );

    let out = run_cli(
        &[
            "register",
            "--config",
            cfg_path.to_str().unwrap(),
            "--api-base",
            &api_base,
        ],
        dir.path(),
    )
    .await;
    assert!(
        out.status.success(),
        "expected register to exit 0, stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stdout
            .contains("ok: bot-with-token -> https://gateway.example.com/webhooks/bot-with-token"),
        "unexpected stdout: {stdout}"
    );
    assert!(
        stdout.contains("skipped: bot-without-token"),
        "unexpected stdout: {stdout}"
    );
    for secret in [bot_token, webhook_secret] {
        assert!(!stdout.contains(secret), "secret leaked in stdout");
        assert!(!stderr.contains(secret), "secret leaked in stderr");
    }

    let (token, body) = rx.recv().await.unwrap();
    assert_eq!(token, bot_token);
    assert_eq!(
        body["url"],
        "https://gateway.example.com/webhooks/bot-with-token"
    );
    assert_eq!(body["secret_token"], webhook_secret);
    assert!(rx.try_recv().is_err());
}

#[tokio::test]
async fn register_subcommand_exits_nonzero_on_telegram_refusal_and_missing_public_url() {
    let dir = tempfile::tempdir().unwrap();
    let router = Router::new().route(
        "/bot{token}/setWebhook",
        post(|| async {
            Json(serde_json::json!({
                "ok": false,
                "description": "Unauthorized: invalid token"
            }))
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });

    let bot_token = "888888:SECRET_REFUSED_TOKEN";
    let webhook_secret = "SECRET_REFUSED_WEBHOOK";
    let cfg_path = write_config(
        dir.path(),
        "refused.toml",
        &format!(
            r#"
listen = "127.0.0.1:8080"
public_url = "https://gateway.example.com"

[[bots]]
id = "bot-fail"
bot_token = "{bot_token}"
downstream_url = "http://127.0.0.1:8081/webhook"
webhook_secret = "{webhook_secret}"
"#
        ),
    );

    let out = run_cli(
        &[
            "register",
            "--config",
            cfg_path.to_str().unwrap(),
            "--api-base",
            &api_base,
        ],
        dir.path(),
    )
    .await;
    assert!(!out.status.success(), "expected refusal to exit non-zero");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("bot-fail"),
        "expected failing bot id in stderr: {stderr}"
    );
    for secret in [bot_token, webhook_secret] {
        assert!(!stdout.contains(secret), "secret leaked in stdout");
        assert!(!stderr.contains(secret), "secret leaked in stderr");
    }

    // Missing public_url exits non-zero
    let no_public_url = write_config(
        dir.path(),
        "no-public-url.toml",
        r#"
listen = "127.0.0.1:8080"

[[bots]]
id = "demo"
bot_token = "123:ABC"
downstream_url = "http://127.0.0.1:8081/webhook"
webhook_secret = "s3cret"
"#,
    );
    let out_missing = run_cli(
        &[
            "register",
            "--config",
            no_public_url.to_str().unwrap(),
            "--api-base",
            &api_base,
        ],
        dir.path(),
    )
    .await;
    assert!(!out_missing.status.success());
    assert!(String::from_utf8_lossy(&out_missing.stderr).contains("public_url"));
}

#[tokio::test]
async fn check_parse_error_does_not_leak_inline_secret() {
    let dir = tempfile::tempdir().unwrap();
    let cfg_path = write_config(
        dir.path(),
        "syntax-error.toml",
        r#"
listen = "127.0.0.1:8080"

[[bots]]
id = "demo"
downstream_url = "http://127.0.0.1:8081/webhook"
webhook_secret = "super-secret-value-never-leak" bad_token
"#,
    );

    let out = run_cli(
        &["check", "--config", cfg_path.to_str().unwrap()],
        dir.path(),
    )
    .await;
    assert!(
        !out.status.success(),
        "expected syntax error to exit non-zero"
    );

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stdout.contains("super-secret-value-never-leak"),
        "secret leaked in stdout: {stdout}"
    );
    assert!(
        !stderr.contains("super-secret-value-never-leak"),
        "secret leaked in stderr: {stderr}"
    );
}

#[tokio::test]
async fn register_subcommand_redacts_userinfo_in_webhook_url_output() {
    let dir = tempfile::tempdir().unwrap();
    let router = Router::new().route(
        "/bot{token}/setWebhook",
        post(|| async {
            Json(serde_json::json!({
                "ok": true,
                "result": true,
                "description": "Webhook was set"
            }))
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });

    let cfg_path = write_config(
        dir.path(),
        "userinfo.toml",
        r#"
listen = "127.0.0.1:8080"
public_url = "https://alice:super-secret-pass@gateway.example.com"

[[bots]]
id = "bot-a"
bot_token = "12345:SECRET_TOK"
downstream_url = "http://127.0.0.1:8081/webhook"
webhook_secret = "s3cret"
"#,
    );

    let out = run_cli(
        &[
            "register",
            "--config",
            cfg_path.to_str().unwrap(),
            "--api-base",
            &api_base,
        ],
        dir.path(),
    )
    .await;
    assert!(
        out.status.success(),
        "expected register to succeed, stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stdout.contains("ok: bot-a -> https://gateway.example.com/webhooks/bot-a"),
        "unexpected stdout: {stdout}"
    );
    assert!(
        !stdout.contains("super-secret-pass"),
        "userinfo leaked in stdout"
    );
    assert!(
        !stderr.contains("super-secret-pass"),
        "userinfo leaked in stderr"
    );
    assert!(!stdout.contains("alice:"), "username leaked in stdout");
}

#[tokio::test]
async fn check_type_mismatch_error_does_not_leak_inline_secret() {
    let dir = tempfile::tempdir().unwrap();

    let numeric_cfg = write_config(
        dir.path(),
        "numeric-secret.toml",
        r#"
listen = "127.0.0.1:8080"

[[bots]]
id = "demo"
downstream_url = "http://127.0.0.1:8081/webhook"
webhook_secret = 9876543210
"#,
    );
    let out_num = run_cli(
        &["check", "--config", numeric_cfg.to_str().unwrap()],
        dir.path(),
    )
    .await;
    assert!(!out_num.status.success());
    let num_stdout = String::from_utf8_lossy(&out_num.stdout);
    let num_stderr = String::from_utf8_lossy(&out_num.stderr);
    assert!(
        !num_stdout.contains("9876543210") && !num_stderr.contains("9876543210"),
        "numeric secret leaked: stdout={num_stdout} stderr={num_stderr}"
    );
    assert!(
        num_stderr.contains("invalid type: <redacted>, expected"),
        "expected redacted diagnostic in stderr: {num_stderr}"
    );

    let string_cfg = write_config(
        dir.path(),
        "string-secret.toml",
        r#"
listen = "127.0.0.1:8080"

[outbox]
max_pending = "never-leak-string-secret"

[[bots]]
id = "demo"
downstream_url = "http://127.0.0.1:8081/webhook"
webhook_secret = "s3cret"
"#,
    );
    let out_str = run_cli(
        &["check", "--config", string_cfg.to_str().unwrap()],
        dir.path(),
    )
    .await;
    assert!(!out_str.status.success());
    let str_stdout = String::from_utf8_lossy(&out_str.stdout);
    let str_stderr = String::from_utf8_lossy(&out_str.stderr);
    assert!(
        !str_stdout.contains("never-leak-string-secret")
            && !str_stderr.contains("never-leak-string-secret"),
        "string secret leaked: stdout={str_stdout} stderr={str_stderr}"
    );
    assert!(
        str_stderr.contains("invalid type: <redacted>, expected"),
        "expected redacted diagnostic in stderr: {str_stderr}"
    );
}

#[tokio::test]
async fn telegateway_config_env_var_and_cli_override() {
    let dir = tempfile::tempdir().unwrap();
    let router = Router::new().route("/healthz", get(|| async { (StatusCode::OK, "ok") }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });

    let env_cfg = write_config(
        dir.path(),
        "from-env.toml",
        &format!(
            r#"
listen = "{addr}"

[[bots]]
id = "env-bot"
downstream_url = "http://127.0.0.1:8081/webhook"
webhook_secret = "s3cret"
"#
        ),
    );
    let env_cfg_str = env_cfg.to_str().unwrap();

    // `check` uses TELEGATEWAY_CONFIG when --config is omitted
    let out_check = run_cli_with_env(&["check"], dir.path(), Some(env_cfg_str)).await;
    assert!(
        out_check.status.success(),
        "expected check with TELEGATEWAY_CONFIG to succeed, stderr: {}",
        String::from_utf8_lossy(&out_check.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out_check.stdout)
            .contains(&format!("config ok: 1 bot(s), listen={addr}, tls=off"))
    );

    // `healthcheck` uses TELEGATEWAY_CONFIG when --config is omitted
    let out_hc = run_cli_with_env(&["healthcheck"], dir.path(), Some(env_cfg_str)).await;
    assert!(
        out_hc.status.success(),
        "expected healthcheck with TELEGATEWAY_CONFIG to succeed, stderr: {}",
        String::from_utf8_lossy(&out_hc.stderr)
    );

    // Explicit --config overrides TELEGATEWAY_CONFIG (even if TELEGATEWAY_CONFIG is invalid/missing)
    let override_cfg = write_config(
        dir.path(),
        "override.toml",
        r#"
listen = "127.0.0.1:18080"

[[bots]]
id = "override-bot"
downstream_url = "http://127.0.0.1:8081/webhook"
webhook_secret = "s3cret"
"#,
    );
    let out_override = run_cli_with_env(
        &["check", "--config", override_cfg.to_str().unwrap()],
        dir.path(),
        Some("/nonexistent/from-env.toml"),
    )
    .await;
    assert!(
        out_override.status.success(),
        "expected --config to override TELEGATEWAY_CONFIG, stderr: {}",
        String::from_utf8_lossy(&out_override.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out_override.stdout)
            .contains("config ok: 1 bot(s), listen=127.0.0.1:18080, tls=off")
    );

    // Empty TELEGATEWAY_CONFIG falls back to ./config.toml in cwd
    write_config(
        dir.path(),
        "config.toml",
        r#"
listen = "127.0.0.1:19090"

[[bots]]
id = "default-bot"
downstream_url = "http://127.0.0.1:8081/webhook"
webhook_secret = "s3cret"
"#,
    );
    let out_empty_env = run_cli_with_env(&["check"], dir.path(), Some("")).await;
    assert!(
        out_empty_env.status.success(),
        "expected empty TELEGATEWAY_CONFIG to fall back to config.toml, stderr: {}",
        String::from_utf8_lossy(&out_empty_env.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out_empty_env.stdout)
            .contains("config ok: 1 bot(s), listen=127.0.0.1:19090, tls=off")
    );
}

#[tokio::test]
async fn check_rejects_unparseable_custom_admin_tls_pem() {
    let dir = tempfile::tempdir().unwrap();
    let admin_token = "ADMIN_TOKEN_0123456789_ABCDEFGHIJKLMNOPQRSTUVWXYZ";

    // Valid custom [admin.tls] PEM without top-level [tls] succeeds
    let (_pem_dir, cert_path, key_path) = self_signed_pems_for("admin.example.com");
    let valid_cfg = write_config(
        dir.path(),
        "admin-tls-valid.toml",
        &format!(
            r#"
listen = "127.0.0.1:8080"

[admin]
token = "{admin_token}"
listen = "127.0.0.1:9090"

[admin.tls]
cert_path = "{}"
key_path = "{}"

[[bots]]
id = "demo"
downstream_url = "http://127.0.0.1:8081/webhook"
webhook_secret = "s3cret"
"#,
            cert_path.display(),
            key_path.display()
        ),
    );
    let ok_out = run_cli(
        &["check", "--config", valid_cfg.to_str().unwrap()],
        dir.path(),
    )
    .await;
    assert!(
        ok_out.status.success(),
        "expected valid custom [admin.tls] check to succeed, stderr: {}",
        String::from_utf8_lossy(&ok_out.stderr)
    );

    // Unparseable custom [admin.tls] PEM without top-level [tls] fails non-zero
    let bad_cert = dir.path().join("bad-admin-cert.pem");
    let bad_key = dir.path().join("bad-admin-key.pem");
    std::fs::write(&bad_cert, "not a pem cert").unwrap();
    std::fs::write(&bad_key, "not a pem key").unwrap();
    let bad_cfg = write_config(
        dir.path(),
        "admin-tls-bad.toml",
        &format!(
            r#"
listen = "127.0.0.1:8080"

[admin]
token = "{admin_token}"
listen = "127.0.0.1:9090"

[admin.tls]
cert_path = "{}"
key_path = "{}"

[[bots]]
id = "demo"
downstream_url = "http://127.0.0.1:8081/webhook"
webhook_secret = "s3cret"
"#,
            bad_cert.display(),
            bad_key.display()
        ),
    );
    let bad_out = run_cli(
        &["check", "--config", bad_cfg.to_str().unwrap()],
        dir.path(),
    )
    .await;
    assert!(
        !bad_out.status.success(),
        "expected unparseable [admin.tls] PEM check to fail"
    );
    let stderr = String::from_utf8_lossy(&bad_out.stderr);
    assert!(
        stderr.contains("admin TLS"),
        "expected admin TLS error in stderr, got: {stderr}"
    );
    assert!(
        !stderr.contains(admin_token),
        "admin token leaked in stderr"
    );
}

#[tokio::test]
async fn check_warns_on_per_bot_delivery_timeout_exceeding_in_flight_max_age() {
    let dir = tempfile::tempdir().unwrap();
    let cfg_path = write_config(
        dir.path(),
        "per-bot-timeout.toml",
        r#"
listen = "127.0.0.1:8080"

[outbox]
in_flight_max_age_secs = 60

[[bots]]
id = "slow-bot"
downstream_url = "http://127.0.0.1:8081/webhook"
webhook_secret = "s3cret"
delivery_timeout_secs = 60
"#,
    );

    let out = run_cli(
        &["check", "--config", cfg_path.to_str().unwrap()],
        dir.path(),
    )
    .await;
    assert!(
        out.status.success(),
        "expected check to succeed with warning, stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("in_flight_max_age_secs (60)") && stderr.contains("60s"),
        "expected per-bot delivery timeout warning in stderr, got: {stderr}"
    );
}

#[tokio::test]
async fn check_emits_admin_plaintext_and_ingress_warnings() {
    let dir = tempfile::tempdir().unwrap();

    // Non-loopback plaintext admin.listen + trust_proxy_headers with empty allowlist + wildcard trusted_proxy_cidrs
    let cfg1 = write_config(
        dir.path(),
        "warnings-1.toml",
        r#"
listen = "127.0.0.1:8080"

[admin]
token = "ADMIN_TOKEN_0123456789_ABCDEFGHIJKLMNOPQRSTUVWXYZ"
listen = "0.0.0.0:9090"

[ingress]
trust_proxy_headers = true
trusted_proxy_cidrs = ["0.0.0.0/0"]

[[bots]]
id = "demo"
downstream_url = "http://127.0.0.1:8081/webhook"
webhook_secret = "s3cret"
"#,
    );
    let out1 = run_cli(&["check", "--config", cfg1.to_str().unwrap()], dir.path()).await;
    assert!(
        out1.status.success(),
        "expected check to exit 0, stderr: {}",
        String::from_utf8_lossy(&out1.stderr)
    );
    let stderr1 = String::from_utf8_lossy(&out1.stderr);
    assert!(
        stderr1.contains("non-loopback address without TLS"),
        "expected non-loopback plaintext admin.listen warning, got: {stderr1}"
    );
    assert!(
        stderr1.contains("ingress.trust_proxy_headers is true, but no IP allowlist is enabled"),
        "expected trust_proxy_headers empty allowlist warning, got: {stderr1}"
    );
    assert!(
        stderr1.contains("ingress.trusted_proxy_cidrs contains a `/0` wildcard CIDR"),
        "expected wildcard trusted_proxy_cidrs warning, got: {stderr1}"
    );

    // Wildcard allow_cidrs warning
    let cfg2 = write_config(
        dir.path(),
        "warnings-2.toml",
        r#"
listen = "127.0.0.1:8080"

[ingress]
allow_cidrs = ["0.0.0.0/0"]

[[bots]]
id = "demo"
downstream_url = "http://127.0.0.1:8081/webhook"
webhook_secret = "s3cret"
"#,
    );
    let out2 = run_cli(&["check", "--config", cfg2.to_str().unwrap()], dir.path()).await;
    assert!(out2.status.success());
    let stderr2 = String::from_utf8_lossy(&out2.stderr);
    assert!(
        stderr2.contains("ingress.allow_cidrs contains a `/0` wildcard CIDR"),
        "expected wildcard allow_cidrs warning, got: {stderr2}"
    );
}

#[tokio::test]
async fn register_rejects_api_base_with_query_or_fragment() {
    let dir = tempfile::tempdir().unwrap();
    let cfg_path = write_config(
        dir.path(),
        "register-api-base.toml",
        r#"
listen = "127.0.0.1:8080"
public_url = "https://gateway.example.com"

[[bots]]
id = "demo"
bot_token = "123456:valid_token"
downstream_url = "http://127.0.0.1:8081/webhook"
webhook_secret = "s3cret"
"#,
    );

    for bad_base in [
        "https://api.telegram.org?foo=bar",
        "https://api.telegram.org/custom#frag",
    ] {
        let out = run_cli(
            &[
                "register",
                "--config",
                cfg_path.to_str().unwrap(),
                "--api-base",
                bad_base,
            ],
            dir.path(),
        )
        .await;
        assert!(
            !out.status.success(),
            "expected register to reject --api-base `{bad_base}`"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("must not include a query string or fragment"),
            "unexpected stderr for `{bad_base}`: {stderr}"
        );
    }
}
