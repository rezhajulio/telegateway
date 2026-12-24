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

struct ChildGuard(std::process::Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn spawn_gateway(config_path: &std::path::Path) -> ChildGuard {
    let child = std::process::Command::new(env!("CARGO_BIN_EXE_telegateway"))
        .arg("--config")
        .arg(config_path)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("failed to spawn telegateway binary");
    ChildGuard(child)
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
        if let Some(status) = child.0.try_wait().unwrap() {
            panic!("telegateway exited prematurely with status {status}");
        }
        let err = match client.get(url).send().await {
            Ok(resp) if resp.status().is_success() => return,
            Ok(resp) => format!("HTTP {}", resp.status()),
            Err(e) => format!("{e:?}"),
        };
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for {url}; last_err = {err}"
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
    let main_port = free_port();
    let admin_port = free_port();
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
    let main_port = free_port();
    let admin_port = free_port();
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
            .args(["-HUP", &gateway.0.id().to_string()])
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
                "timed out waiting for SIGHUP admin TLS reload"
            );
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }

        // Main still serves cert A after reload.
        assert_eq!(client_a.get(&main_url).send().await.unwrap().status(), 200);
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
