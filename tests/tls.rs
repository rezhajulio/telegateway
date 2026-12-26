// telegateway — Copyright (C) 2026 Rezha Julio
// SPDX-License-Identifier: AGPL-3.0-or-later
//! HTTPS serving with a self-signed certificate.
use std::net::SocketAddr;

use telegateway::{app, config};

/// Generate a self-signed CA and a server leaf certificate for `127.0.0.1` and
/// `localhost` signed by that CA, writing the leaf PEM cert and key into `dir`
/// under `{prefix}-cert.pem` and `{prefix}-key.pem`.
/// Returns `(cert_path, key_path, ca_cert_pem)`.
fn self_signed_pems_in(
    dir: &std::path::Path,
    prefix: &str,
) -> (std::path::PathBuf, std::path::PathBuf, String) {
    let mut ca_params = rcgen::CertificateParams::default();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::CrlSign,
    ];
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();

    let mut leaf_params =
        rcgen::CertificateParams::new(vec!["127.0.0.1".to_owned(), "localhost".to_owned()])
            .unwrap();
    leaf_params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    let leaf_key = rcgen::KeyPair::generate().unwrap();
    let issuer = rcgen::Issuer::new(ca_params, ca_key);
    let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer).unwrap();

    let cert_path = dir.join(format!("{prefix}-cert.pem"));
    let key_path = dir.join(format!("{prefix}-key.pem"));
    std::fs::write(&cert_path, leaf_cert.pem()).unwrap();
    std::fs::write(&key_path, leaf_key.serialize_pem()).unwrap();
    (cert_path, key_path, ca_cert.pem())
}

/// Generate a self-signed certificate for localhost and return the paths
/// of the PEM files, holding the TempDir for cleanup.
fn self_signed_pems() -> (tempfile::TempDir, std::path::PathBuf, std::path::PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let (cert_path, key_path, _) = self_signed_pems_in(dir.path(), "server");
    (dir, cert_path, key_path)
}

/// Ask the OS for a free port.
fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

/// Ask the OS for two distinct free ports while holding both listeners open so
/// the kernel cannot hand out the same ephemeral port twice.
fn free_port_pair() -> (u16, u16) {
    let listener_a = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let listener_b = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port_a = listener_a.local_addr().unwrap().port();
    let port_b = listener_b.local_addr().unwrap().port();
    assert_ne!(port_a, port_b);
    (port_a, port_b)
}

struct ChildGuard {
    child: std::process::Child,
    log_path: std::path::PathBuf,
}

impl ChildGuard {
    fn read_logs(&self) -> String {
        std::fs::read_to_string(&self.log_path).unwrap_or_default()
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn spawn_gateway(config_path: &std::path::Path) -> ChildGuard {
    let log_path = config_path.with_extension("log");
    let log_file = std::fs::File::create(&log_path).expect("failed to create gateway log");
    let stderr_file = log_file
        .try_clone()
        .expect("failed to clone gateway log handle");
    let child = std::process::Command::new(env!("CARGO_BIN_EXE_telegateway"))
        .arg("--config")
        .arg(config_path)
        .stdout(std::process::Stdio::from(log_file))
        .stderr(std::process::Stdio::from(stderr_file))
        .spawn()
        .expect("failed to spawn telegateway binary");
    ChildGuard { child, log_path }
}

fn client_trusting_only(ca_cert_pem: &str) -> reqwest::Client {
    let cert = reqwest::Certificate::from_pem(ca_cert_pem.as_bytes()).unwrap();
    reqwest::Client::builder()
        .tls_certs_only([cert])
        .build()
        .unwrap()
}

async fn wait_until_ready(child: &mut ChildGuard, client: &reqwest::Client, url: &str) {
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        if let Some(status) = child.child.try_wait().unwrap() {
            panic!(
                "telegateway exited prematurely with status {status}\nlogs:\n{}",
                child.read_logs()
            );
        }
        let err = match client.get(url).send().await {
            Ok(resp) if resp.status().is_success() => return,
            Ok(resp) => format!("HTTP {}", resp.status()),
            Err(e) => format!("{e:?}"),
        };
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for {url}; last_err = {err}\nlogs:\n{}",
            child.read_logs()
        );
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
}

#[tokio::test]
async fn serves_https_when_tls_configured() {
    telegateway::ensure_crypto_provider();
    let (_dir, cert_path, key_path) = self_signed_pems();
    let cert_str = cert_path.to_str().unwrap();
    let key_str = key_path.to_str().unwrap();
    let port = free_port();
    let db_dir = tempfile::tempdir().unwrap();
    let db = db_dir.path().join("outbox.db");
    let db = db.to_str().unwrap();
    let toml = format!(
        r#"
listen = "127.0.0.1:{port}"

[outbox]
path = "{db}"

[tls]
cert_path = "{cert_str}"
key_path = "{key_str}"

[[bots]]
id = "demo"
downstream_url = "http://127.0.0.1:1/webhook"
webhook_secret = "s3cret"
"#
    );
    let cfg = config::load_from_str(&toml).unwrap();
    let router = app::build_router(cfg.clone()).await.unwrap().router;
    let tls = cfg.tls.clone().unwrap();

    let rustls_config =
        axum_server::tls_rustls::RustlsConfig::from_pem_file(&tls.cert_path, &tls.key_path)
            .await
            .unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    tokio::spawn(async move {
        axum_server::bind_rustls(addr, rustls_config)
            .serve(router.into_make_service())
            .await
            .unwrap();
    });
    // Give the server a moment to bind.
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;

    let client = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .build()
        .unwrap();
    let resp = client
        .get(format!("https://127.0.0.1:{port}/healthz"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
}

#[tokio::test]
async fn admin_tls_false_serves_plain_http_while_main_serves_https() {
    telegateway::ensure_crypto_provider();
    let dir = tempfile::tempdir().unwrap();
    let (main_cert, main_key, main_pem) = self_signed_pems_in(dir.path(), "main");
    let db = dir.path().join("outbox.db");
    let (main_port, admin_port) = free_port_pair();
    let token = "admin-token-for-plain-http-test-123456";

    let config_path = dir.path().join("config.toml");
    let toml = format!(
        r#"
listen = "127.0.0.1:{main_port}"

[outbox]
path = "{db}"

[tls]
cert_path = "{main_cert}"
key_path = "{main_key}"

[admin]
token = "{token}"
listen = "127.0.0.1:{admin_port}"
tls = false

[[bots]]
id = "demo"
downstream_url = "http://127.0.0.1:1/webhook"
webhook_secret = "s3cret"
"#,
        db = db.display(),
        main_cert = main_cert.display(),
        main_key = main_key.display(),
    );
    std::fs::write(&config_path, toml).unwrap();

    let mut gateway = spawn_gateway(&config_path);
    let main_client = client_trusting_only(&main_pem);
    let main_url = format!("https://127.0.0.1:{main_port}/healthz");
    wait_until_ready(&mut gateway, &main_client, &main_url).await;

    // Main serves HTTPS.
    let resp = main_client.get(&main_url).send().await.unwrap();
    assert_eq!(resp.status(), 200);

    // Admin serves plain HTTP.
    let plain_client = reqwest::Client::new();
    let resp = plain_client
        .get(format!("http://127.0.0.1:{admin_port}/outbox"))
        .bearer_auth(token)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);

    // Admin rejects HTTPS handshake since admin.tls = false.
    let https_admin = main_client
        .get(format!("https://127.0.0.1:{admin_port}/outbox"))
        .bearer_auth(token)
        .send()
        .await;
    assert!(https_admin.is_err());
}

#[tokio::test]
async fn admin_tls_custom_serves_distinct_cert_from_main() {
    telegateway::ensure_crypto_provider();
    let dir = tempfile::tempdir().unwrap();
    let (main_cert, main_key, main_pem) = self_signed_pems_in(dir.path(), "main");
    let (admin_cert, admin_key, admin_pem) = self_signed_pems_in(dir.path(), "admin");
    let db = dir.path().join("outbox.db");
    let (main_port, admin_port) = free_port_pair();
    let token = "admin-token-for-custom-tls-test-123456";

    let config_path = dir.path().join("config.toml");
    let toml = format!(
        r#"
listen = "127.0.0.1:{main_port}"

[outbox]
path = "{db}"

[tls]
cert_path = "{main_cert}"
key_path = "{main_key}"

[admin]
token = "{token}"
listen = "127.0.0.1:{admin_port}"

[admin.tls]
cert_path = "{admin_cert}"
key_path = "{admin_key}"

[[bots]]
id = "demo"
downstream_url = "http://127.0.0.1:1/webhook"
webhook_secret = "s3cret"
"#,
        db = db.display(),
        main_cert = main_cert.display(),
        main_key = main_key.display(),
        admin_cert = admin_cert.display(),
        admin_key = admin_key.display(),
    );
    std::fs::write(&config_path, toml).unwrap();

    let mut gateway = spawn_gateway(&config_path);
    let client_a = client_trusting_only(&main_pem);
    let client_b = client_trusting_only(&admin_pem);
    let main_url = format!("https://127.0.0.1:{main_port}/healthz");
    let admin_url = format!("https://127.0.0.1:{admin_port}/outbox");

    wait_until_ready(&mut gateway, &client_a, &main_url).await;

    // Client trusting only cert A succeeds on main, fails TLS verification on admin.
    assert_eq!(client_a.get(&main_url).send().await.unwrap().status(), 200);
    assert!(
        client_a
            .get(&admin_url)
            .bearer_auth(token)
            .send()
            .await
            .is_err(),
        "admin listener should not present main's certificate"
    );

    // Client trusting only cert B succeeds on admin, fails TLS verification on main.
    assert_eq!(
        client_b
            .get(&admin_url)
            .bearer_auth(token)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert!(
        client_b.get(&main_url).send().await.is_err(),
        "main listener should not present admin's certificate"
    );

    // On Unix, verify a single SIGHUP reloads the custom admin certificate too.
    #[cfg(unix)]
    {
        let (rotated_cert, rotated_key, rotated_pem) =
            self_signed_pems_in(dir.path(), "admin-rotated");
        std::fs::copy(&rotated_cert, &admin_cert).unwrap();
        std::fs::copy(&rotated_key, &admin_key).unwrap();

        let status = std::process::Command::new("kill")
            .args(["-HUP", &gateway.child.id().to_string()])
            .status()
            .expect("failed to send SIGHUP");
        assert!(status.success(), "kill -HUP failed");

        let client_c = client_trusting_only(&rotated_pem);
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            if let Ok(resp) = client_c.get(&admin_url).bearer_auth(token).send().await
                && resp.status() == 200
            {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for SIGHUP admin TLS reload\nlogs:\n{}",
                gateway.read_logs()
            );
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }

        // Main still serves cert A after reload.
        assert_eq!(client_a.get(&main_url).send().await.unwrap().status(), 200);
    }
}

#[tokio::test]
async fn admin_tls_custom_without_top_level_tls_serves_https_while_main_serves_http() {
    telegateway::ensure_crypto_provider();
    let dir = tempfile::tempdir().unwrap();
    let (admin_cert, admin_key, admin_pem) = self_signed_pems_in(dir.path(), "admin");
    let db = dir.path().join("outbox.db");
    let (main_port, admin_port) = free_port_pair();
    let token = "admin-token-for-admin-only-tls-123456";

    let config_path = dir.path().join("config.toml");
    let toml = format!(
        r#"
listen = "127.0.0.1:{main_port}"

[outbox]
path = "{db}"

[admin]
token = "{token}"
listen = "127.0.0.1:{admin_port}"

[admin.tls]
cert_path = "{admin_cert}"
key_path = "{admin_key}"

[[bots]]
id = "demo"
downstream_url = "http://127.0.0.1:1/webhook"
webhook_secret = "s3cret"
"#,
        db = db.display(),
        admin_cert = admin_cert.display(),
        admin_key = admin_key.display(),
    );
    std::fs::write(&config_path, toml).unwrap();

    let mut gateway = spawn_gateway(&config_path);
    let plain_client = reqwest::Client::new();
    let admin_client = client_trusting_only(&admin_pem);
    let main_http_url = format!("http://127.0.0.1:{main_port}/healthz");
    let admin_https_url = format!("https://127.0.0.1:{admin_port}/outbox");

    wait_until_ready(&mut gateway, &plain_client, &main_http_url).await;

    // Main serves plain HTTP and rejects HTTPS.
    assert_eq!(
        plain_client
            .get(&main_http_url)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert!(
        admin_client
            .get(format!("https://127.0.0.1:{main_port}/healthz"))
            .send()
            .await
            .is_err(),
        "main listener should not serve HTTPS without top-level [tls]"
    );

    // Admin serves HTTPS with its custom cert and rejects plain HTTP.
    assert_eq!(
        admin_client
            .get(&admin_https_url)
            .bearer_auth(token)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert!(
        plain_client
            .get(format!("http://127.0.0.1:{admin_port}/outbox"))
            .bearer_auth(token)
            .send()
            .await
            .is_err(),
        "admin listener with [admin.tls] should reject plain HTTP"
    );

    // On Unix, verify SIGHUP reloads [admin.tls] even when top-level [tls] is absent.
    #[cfg(unix)]
    {
        let (rotated_cert, rotated_key, rotated_pem) =
            self_signed_pems_in(dir.path(), "admin-rotated");
        std::fs::copy(&rotated_cert, &admin_cert).unwrap();
        std::fs::copy(&rotated_key, &admin_key).unwrap();

        let status = std::process::Command::new("kill")
            .args(["-HUP", &gateway.child.id().to_string()])
            .status()
            .expect("failed to send SIGHUP");
        assert!(status.success(), "kill -HUP failed");

        let rotated_client = client_trusting_only(&rotated_pem);
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            if let Ok(resp) = rotated_client
                .get(&admin_https_url)
                .bearer_auth(token)
                .send()
                .await
                && resp.status() == 200
            {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for SIGHUP admin-only TLS reload\nlogs:\n{}",
                gateway.read_logs()
            );
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    }
}

#[tokio::test]
async fn admin_tls_inherited_reloads_both_listeners_on_sighup() {
    telegateway::ensure_crypto_provider();
    let dir = tempfile::tempdir().unwrap();
    let (main_cert, main_key, main_pem) = self_signed_pems_in(dir.path(), "main");
    let db = dir.path().join("outbox.db");
    let (main_port, admin_port) = free_port_pair();
    let token = "admin-token-for-inherited-tls-123456";

    let config_path = dir.path().join("config.toml");
    let toml = format!(
        r#"
listen = "127.0.0.1:{main_port}"

[outbox]
path = "{db}"

[tls]
cert_path = "{main_cert}"
key_path = "{main_key}"

[admin]
token = "{token}"
listen = "127.0.0.1:{admin_port}"
tls = true

[[bots]]
id = "demo"
downstream_url = "http://127.0.0.1:1/webhook"
webhook_secret = "s3cret"
"#,
        db = db.display(),
        main_cert = main_cert.display(),
        main_key = main_key.display(),
    );
    std::fs::write(&config_path, toml).unwrap();

    let mut gateway = spawn_gateway(&config_path);
    let client_a = client_trusting_only(&main_pem);
    let main_url = format!("https://127.0.0.1:{main_port}/healthz");
    let admin_url = format!("https://127.0.0.1:{admin_port}/outbox");

    wait_until_ready(&mut gateway, &client_a, &main_url).await;

    // Both main and admin initially present cert A.
    assert_eq!(client_a.get(&main_url).send().await.unwrap().status(), 200);
    assert_eq!(
        client_a
            .get(&admin_url)
            .bearer_auth(token)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );

    // On Unix, rotating top-level [tls] and sending SIGHUP updates BOTH listeners.
    #[cfg(unix)]
    {
        let (rotated_cert, rotated_key, rotated_pem) =
            self_signed_pems_in(dir.path(), "main-rotated");
        std::fs::copy(&rotated_cert, &main_cert).unwrap();
        std::fs::copy(&rotated_key, &main_key).unwrap();

        let status = std::process::Command::new("kill")
            .args(["-HUP", &gateway.child.id().to_string()])
            .status()
            .expect("failed to send SIGHUP");
        assert!(status.success(), "kill -HUP failed");

        let client_b = client_trusting_only(&rotated_pem);
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            let main_ok = matches!(
                client_b.get(&main_url).send().await,
                Ok(resp) if resp.status() == 200
            );
            let admin_ok = matches!(
                client_b.get(&admin_url).bearer_auth(token).send().await,
                Ok(resp) if resp.status() == 200
            );
            if main_ok && admin_ok {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for SIGHUP reload on both main (ok={main_ok}) and admin (ok={admin_ok})\nlogs:\n{}",
                gateway.read_logs()
            );
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }

        // Fresh connections trusting only the old CA now fail on both listeners.
        let fresh_old_client = client_trusting_only(&main_pem);
        assert!(
            fresh_old_client.get(&main_url).send().await.is_err(),
            "main listener should no longer serve rotated-out certificate"
        );
        assert!(
            fresh_old_client
                .get(&admin_url)
                .bearer_auth(token)
                .send()
                .await
                .is_err(),
            "admin listener should no longer serve rotated-out certificate"
        );
    }
}

#[tokio::test]
async fn rejects_garbage_pem() {
    telegateway::ensure_crypto_provider();
    let dir = tempfile::tempdir().unwrap();
    let cert_path = dir.path().join("cert.pem");
    let key_path = dir.path().join("key.pem");
    std::fs::write(&cert_path, "not a certificate").unwrap();
    std::fs::write(&key_path, "not a key").unwrap();

    let result = axum_server::tls_rustls::RustlsConfig::from_pem_file(&cert_path, &key_path).await;
    assert!(result.is_err());
}

#[cfg(unix)]
#[tokio::test]
async fn sighup_gates_tls_reload_on_valid_config_and_reloads_updated_cert_paths() {
    telegateway::ensure_crypto_provider();
    let dir = tempfile::tempdir().unwrap();
    let (cert1, key1, ca1_pem) = self_signed_pems_in(dir.path(), "v1");
    let (cert2, key2, ca2_pem) = self_signed_pems_in(dir.path(), "v2");
    let (cert3, key3, ca3_pem) = self_signed_pems_in(dir.path(), "v3");
    let db = dir.path().join("outbox.db");
    let port = free_port();
    let config_path = dir.path().join("config.toml");

    let write_cfg = |cert: &std::path::Path, key: &std::path::Path| {
        let toml = format!(
            r#"
listen = "127.0.0.1:{port}"

[outbox]
path = "{}"

[tls]
cert_path = "{}"
key_path = "{}"

[[bots]]
id = "demo"
downstream_url = "http://127.0.0.1:1/webhook"
webhook_secret = "s3cret"
"#,
            db.display(),
            cert.display(),
            key.display()
        );
        std::fs::write(&config_path, toml).unwrap();
    };

    write_cfg(&cert1, &key1);

    let mut gateway = spawn_gateway(&config_path);
    let client1 = client_trusting_only(&ca1_pem);
    let url = format!("https://127.0.0.1:{port}/healthz");
    wait_until_ready(&mut gateway, &client1, &url).await;

    // 1. Overwrite cert1/key1 on disk with cert2/key2 AND corrupt config.toml.
    //    SIGHUP must fail config reload AND skip TLS reload so old cert1 stays active.
    std::fs::copy(&cert2, &cert1).unwrap();
    std::fs::copy(&key2, &key1).unwrap();
    std::fs::write(&config_path, "this is = [invalid toml").unwrap();

    let status = std::process::Command::new("kill")
        .args(["-HUP", &gateway.child.id().to_string()])
        .status()
        .expect("failed to send SIGHUP");
    assert!(status.success(), "kill -HUP failed");

    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        if gateway
            .read_logs()
            .contains("retaining existing config and TLS certificates")
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for failed SIGHUP log\nlogs:\n{}",
            gateway.read_logs()
        );
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }

    // Listener must still serve cert1 (NOT cert2).
    let fresh_client1 = client_trusting_only(&ca1_pem);
    let fresh_client2 = client_trusting_only(&ca2_pem);
    assert_eq!(
        fresh_client1.get(&url).send().await.unwrap().status(),
        200,
        "old cert1 must remain active when config reload fails"
    );
    assert!(
        fresh_client2.get(&url).send().await.is_err(),
        "new cert2 must NOT be loaded when config reload fails"
    );

    // 2. Write a valid config pointing tls.cert_path/key_path to BRAND NEW paths
    //    (cert3/key3) and send SIGHUP. The running HTTPS listener must switch to cert3.
    write_cfg(&cert3, &key3);

    let status = std::process::Command::new("kill")
        .args(["-HUP", &gateway.child.id().to_string()])
        .status()
        .expect("failed to send second SIGHUP");
    assert!(status.success(), "second kill -HUP failed");

    let client3 = client_trusting_only(&ca3_pem);
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        if let Ok(resp) = client3.get(&url).send().await
            && resp.status() == 200
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for SIGHUP reload to updated cert_path/key_path\nlogs:\n{}",
            gateway.read_logs()
        );
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }

    let post_reload_client1 = client_trusting_only(&ca1_pem);
    assert!(
        post_reload_client1.get(&url).send().await.is_err(),
        "old cert1 should no longer be served after reloading to cert3 paths"
    );
}
