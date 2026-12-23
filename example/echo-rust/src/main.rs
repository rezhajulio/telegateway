// telegateway example bot (Rust).
// Listens on 127.0.0.1:8083 and echoes every message back via sendMessage.
// Without TELEGRAM_BOT_TOKEN it logs what it would send and answers 200.
use axum::{Json, Router, extract::State, routing::post};
use serde::Deserialize;
use std::env;
use std::time::Duration;

#[derive(Deserialize)]
struct Update {
    update_id: i64,
    message: Option<Message>,
}

#[derive(Deserialize)]
struct Message {
    text: Option<String>,
    chat: Chat,
}

#[derive(Deserialize)]
struct Chat {
    id: i64,
}

async fn webhook(State(client): State<reqwest::Client>, Json(update): Json<Update>) -> &'static str {
    if let Some(message) = update.message {
        if let Some(text) = message.text {
            println!(
                "echo-rust: update {} from chat {}",
                update.update_id, message.chat.id
            );
            if let Err(e) = send_message(&client, message.chat.id, &text).await {
                eprintln!("sendMessage failed: {e}");
            }
        }
    }
    "ok"
}

async fn send_message(
    client: &reqwest::Client,
    chat_id: i64,
    text: &str,
) -> Result<(), reqwest::Error> {
    let token = env::var("TELEGRAM_BOT_TOKEN").unwrap_or_default();
    if token.is_empty() {
        println!("[dry-run] would send to {chat_id}: {text}");
        return Ok(());
    }
    let resp = client
        .post(format!("https://api.telegram.org/bot{token}/sendMessage"))
        .json(&serde_json::json!({ "chat_id": chat_id, "text": text }))
        .send()
        .await?;
    resp.error_for_status()?;
    Ok(())
}

#[tokio::main]
async fn main() {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .expect("failed to build HTTP client");
    let router = Router::new().route("/webhook", post(webhook)).with_state(client);
    println!("echo-rust listening on 127.0.0.1:8083");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:8083")
        .await
        .unwrap();
    axum::serve(listener, router).await.unwrap();
}
