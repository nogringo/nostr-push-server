#[allow(dead_code)]
mod common;

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use common::{DeviceKeys, Server, config, wrap};
use nostr_push_server::config::{ApnsSettings, Config};
use serde_json::{Value, json};
use tokio::sync::mpsc;

/// A key made for these tests, in the format Apple gives.
const PEM: &str = "-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgOzBEUfXswUfANmsY
HyuTPr9IYGIPa0ZO7O2xWEcPH6+hRANCAAQQGLdWb83X8SQp4WmFM40s7lJfgF+G
PlqXzjZfc7OfZO954zugtsfFxMV64VAVmUu0sZSOCW660guGdw5d8g5o
-----END PRIVATE KEY-----
";

const TOPIC: &str = "com.example.app";
const TOKEN: &str = "ab01ab01ab01ab01ab01ab01ab01ab01ab01ab01ab01ab01ab01ab01ab01ab01";

struct Request {
    /// `production` or `sandbox`.
    service: String,
    token: String,
    headers: HeaderMap,
    body: Value,
}

/// What Apple answers next, as a status and a reason. It accepts once the list is empty.
type Answers = Arc<Mutex<VecDeque<(StatusCode, &'static str)>>>;

#[derive(Clone)]
struct Apple {
    answers: Answers,
    received: mpsc::UnboundedSender<Request>,
}

/// Apple, on loopback, for an app on one device.
struct Device {
    answers: Answers,
    received: mpsc::UnboundedReceiver<Request>,
    url: String,
}

impl Device {
    async fn start() -> Self {
        let (sender, received) = mpsc::unbounded_channel();
        let answers = Answers::default();
        let apple = Apple {
            answers: answers.clone(),
            received: sender,
        };
        let app = Router::new()
            .route("/{service}/3/device/{token}", post(accept))
            .with_state(apple);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        Self {
            answers,
            received,
            url,
        }
    }

    fn answer_next(&self, status: u16, reason: &'static str) {
        self.answers
            .lock()
            .unwrap()
            .push_back((StatusCode::from_u16(status).unwrap(), reason));
    }

    async fn next(&mut self) -> Request {
        let next = tokio::time::timeout(Duration::from_secs(5), self.received.recv()).await;
        next.expect("no push came").unwrap()
    }

    fn config(&self) -> Config {
        let key_file = std::env::temp_dir().join(format!(
            "nostr-push-server-test-{}-{}.p8",
            std::process::id(),
            self.url.rsplit(':').next().unwrap()
        ));
        std::fs::write(&key_file, PEM).unwrap();
        let mut config = config();
        config.apns = Some(ApnsSettings {
            team_id: "ABCDE12345".into(),
            key_id: "KEY1234567".into(),
            key_file,
            sandbox_key_id: None,
            sandbox_key_file: None,
            topics: vec![TOPIC.into()],
            production_url: format!("{}/production/", self.url),
            sandbox_url: format!("{}/sandbox/", self.url),
        });
        config
    }
}

async fn accept(
    State(apple): State<Apple>,
    Path((service, token)): Path<(String, String)>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let next = apple.answers.lock().unwrap().pop_front();
    let _ = apple.received.send(Request {
        service,
        token,
        headers,
        body: serde_json::from_slice(&body).unwrap(),
    });
    match next {
        Some((status, reason)) => (status, axum::Json(json!({ "reason": reason }))).into_response(),
        None => StatusCode::OK.into_response(),
    }
}

fn subscription(sandbox: bool) -> Value {
    json!({ "apns": TOKEN, "topic": TOPIC, "sandbox": sandbox })
}

async fn callback_of(server: &Server, sandbox: bool) -> String {
    callback_for(server, &subscription(sandbox)).await
}

/// The callback an Apple device gets in the answer, as the server reaches it here.
async fn callback_for(server: &Server, subscription: &Value) -> String {
    let answer = server
        .http
        .post(format!("{}/v1/subscriptions", server.url))
        .json(subscription)
        .send()
        .await
        .unwrap();
    assert_eq!(answer.status(), StatusCode::OK);
    let body: Value = answer.json().await.unwrap();
    let callback = body["callback"].as_str().unwrap();
    assert!(callback.starts_with("https://push.example.com/n/"));
    server.local(callback)
}

#[tokio::test]
async fn an_apple_device_gets_its_callback_in_the_answer() {
    let mut device = Device::start().await;
    let server = Server::start(device.config()).await;
    let callback = callback_of(&server, false).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(device.received.try_recv().is_err(), "nothing went to Apple");

    assert_eq!(server.notify(&callback, &wrap(1, 10)).await, StatusCode::OK);
    let request = device.next().await;
    assert_eq!(request.service, "production");
    assert_eq!(request.token, TOKEN);
    assert_eq!(request.headers["apns-topic"], TOPIC);
    assert!(
        request.headers["authorization"]
            .to_str()
            .unwrap()
            .starts_with("bearer ey")
    );

    let info = server
        .http
        .get(format!("{}/v1/info", server.url))
        .send()
        .await
        .unwrap();
    assert_eq!(info.json::<Value>().await.unwrap()["apns"], json!([TOPIC]));
}

/// The id of the key that signed the token of a request.
fn key_of(request: &Request) -> String {
    use base64::Engine;
    let token = request.headers["authorization"].to_str().unwrap();
    let header = token
        .strip_prefix("bearer ")
        .unwrap()
        .split('.')
        .next()
        .unwrap();
    let header = base64::prelude::BASE64_URL_SAFE_NO_PAD
        .decode(header)
        .unwrap();
    serde_json::from_slice::<Value>(&header).unwrap()["kid"]
        .as_str()
        .unwrap()
        .into()
}

#[tokio::test]
async fn development_builds_get_the_sandbox_key_when_there_is_one() {
    let mut device = Device::start().await;
    let mut config = device.config();
    let server = Server::start(config.clone()).await;
    let callback = callback_of(&server, true).await;
    server.notify(&callback, &wrap(1, 10)).await;
    assert_eq!(key_of(&device.next().await), "KEY1234567");
    drop(server);

    let apns = config.apns.as_mut().unwrap();
    apns.sandbox_key_id = Some("KEY7654321".into());
    apns.sandbox_key_file = Some(apns.key_file.clone());
    let server = Server::start(config).await;
    let callback = callback_of(&server, true).await;
    server.notify(&callback, &wrap(2, 10)).await;
    let sandbox = device.next().await;
    assert_eq!(
        (sandbox.service.as_str(), key_of(&sandbox).as_str()),
        ("sandbox", "KEY7654321")
    );
    let callback = callback_of(&server, false).await;
    server.notify(&callback, &wrap(3, 10)).await;
    let production = device.next().await;
    assert_eq!(
        (production.service.as_str(), key_of(&production).as_str()),
        ("production", "KEY1234567")
    );
}

#[tokio::test]
async fn an_event_comes_as_an_alert_the_app_replaces() {
    let mut device = Device::start().await;
    let server = Server::start(device.config()).await;
    let callback = callback_of(&server, true).await;

    let body = wrap(1, 1000);
    assert_eq!(server.notify(&callback, &body).await, StatusCode::OK);
    let request = device.next().await;
    assert_eq!(request.service, "sandbox", "a development build");
    assert_eq!(request.headers["apns-push-type"], "alert");
    assert_eq!(request.headers["apns-priority"], "10");
    assert!(request.headers.get("apns-collapse-id").is_none());
    assert_eq!(request.body["event"], body["event"]);
    assert_eq!(
        request.body["aps"],
        json!({
            "alert": { "loc-key": "NOSTR_EVENT" },
            "mutable-content": 1,
            "sound": "default",
        })
    );

    device.answer_next(413, "PayloadTooLarge");
    assert_eq!(
        server.notify(&callback, &wrap(2, 1000)).await,
        StatusCode::OK
    );
    assert!(device.next().await.body["event"].is_object());
    let named = device.next().await.body;
    assert_eq!(named["id"], wrap(2, 1000)["id"]);
    assert!(named.get("event").is_none());
}

/// What the notification service extension of the app opens. Apple sees the rest.
fn opened(request: &Request, keys: &DeviceKeys) -> Value {
    use base64::Engine;
    let body = request.body.as_object().unwrap();
    assert_eq!(body.keys().collect::<Vec<_>>(), ["aps", "encrypted"]);
    assert_eq!(body["aps"]["mutable-content"], 1);
    let encrypted = body["encrypted"].as_str().unwrap();
    let encrypted = base64::prelude::BASE64_URL_SAFE_NO_PAD
        .decode(encrypted)
        .unwrap();
    keys.open(&encrypted)
}

#[tokio::test]
async fn apple_does_not_read_what_is_for_a_device_with_keys() {
    let mut device = Device::start().await;
    let mut config = device.config();
    config.limits.burst = 3;
    let server = Server::start(config).await;
    let keys = DeviceKeys::generate();
    let callback = callback_for(&server, &keys.add_to(subscription(false))).await;

    let whole = wrap(1, 1000);
    assert_eq!(server.notify(&callback, &whole).await, StatusCode::OK);
    let request = device.next().await;
    assert_eq!(request.body["aps"]["alert"]["loc-key"], "NOSTR_EVENT");
    assert_eq!(opened(&request, &keys), json!({ "event": whole["event"] }));

    let named = |id| json!({ "id": wrap(id, 0)["id"], "relay": whole["relay"], "kind": 1059 });
    let too_large = wrap(2, 3000);
    assert_eq!(server.notify(&callback, &too_large).await, StatusCode::OK);
    assert_eq!(opened(&device.next().await, &keys), named(2));

    device.answer_next(413, "PayloadTooLarge");
    assert_eq!(
        server.notify(&callback, &wrap(3, 1000)).await,
        StatusCode::OK
    );
    assert!(opened(&device.next().await, &keys)["event"].is_object());
    assert_eq!(opened(&device.next().await, &keys), named(3));

    server.notify(&callback, &wrap(4, 10)).await;
    let sync = device.next().await;
    assert_eq!(sync.body["aps"]["alert"]["loc-key"], "NOSTR_SYNC");
    assert_eq!(opened(&sync, &keys), json!({ "sync": true }));
}

#[tokio::test]
async fn refuses_keys_it_could_not_encrypt_with() {
    let device = Device::start().await;
    let server = Server::start(device.config()).await;
    let whole = DeviceKeys::generate().add_to(subscription(false));
    assert_eq!(server.subscribe(&whole).await, StatusCode::OK);
    let with = |key: &str, value: Value| {
        let mut subscription = whole.clone();
        subscription[key] = value;
        subscription
    };
    for subscription in [
        with("p256dh", Value::Null),
        with("auth", Value::Null),
        with("p256dh", json!("A".repeat(87))),
        with("p256dh", json!(1)),
        with("auth", json!("AAAA")),
    ] {
        assert_eq!(
            server.subscribe(&subscription).await,
            StatusCode::BAD_REQUEST,
            "{subscription}"
        );
    }
}

#[tokio::test]
async fn a_sync_replaces_the_one_before() {
    let mut device = Device::start().await;
    let mut config = device.config();
    config.limits.burst = 1;
    let server = Server::start(config).await;
    let callback = callback_of(&server, false).await;
    server.notify(&callback, &wrap(1, 10)).await;
    server.notify(&callback, &wrap(2, 10)).await;
    device.next().await;
    let sync = device.next().await;
    assert_eq!(sync.headers["apns-collapse-id"], "sync");
    assert_eq!(sync.body["sync"], true);
}

#[tokio::test]
async fn an_app_that_left_answers_404() {
    for (status, reason) in [(410, "Unregistered"), (400, "BadDeviceToken")] {
        let device = Device::start().await;
        let server = Server::start(device.config()).await;
        let callback = callback_of(&server, false).await;
        device.answer_next(status, reason);
        assert_eq!(
            server.notify(&callback, &wrap(1, 10)).await,
            StatusCode::NOT_FOUND
        );
        let challenge = server
            .http
            .get(format!("{callback}?challenge=a"))
            .send()
            .await
            .unwrap();
        assert_eq!(challenge.status(), StatusCode::NOT_FOUND);
    }
}

#[tokio::test]
async fn tries_again_with_a_new_token_when_apple_says_it_expired() {
    let mut device = Device::start().await;
    let server = Server::start(device.config()).await;
    let callback = callback_of(&server, false).await;
    device.answer_next(403, "ExpiredProviderToken");
    assert_eq!(
        server.notify(&callback, &wrap(1, 10)).await,
        StatusCode::ACCEPTED
    );
    let first = device.next().await;
    let again = device.next().await;
    assert_eq!(again.body["event"], first.body["event"]);
}

#[tokio::test]
async fn refuses_an_app_it_has_no_key_for() {
    let device = Device::start().await;
    let server = Server::start(device.config()).await;
    let with = |key: &str, value: Value| {
        let mut subscription = subscription(false);
        subscription[key] = value;
        subscription
    };
    for subscription in [
        with("topic", json!("com.example.other")),
        with("apns", json!("xyz")),
        with("apns", json!("abc")),
        with("apns", json!("")),
        with("apns", json!("ab".repeat(101))),
        with("sandbox", json!("yes")),
    ] {
        assert_eq!(
            server.subscribe(&subscription).await,
            StatusCode::BAD_REQUEST,
            "{subscription}"
        );
    }

    let without = Server::start(config()).await;
    assert_eq!(
        without.subscribe(&subscription(false)).await,
        StatusCode::BAD_REQUEST
    );
    let info = without
        .http
        .get(format!("{}/v1/info", without.url))
        .send()
        .await
        .unwrap();
    assert_eq!(info.json::<Value>().await.unwrap()["apns"], json!([]));
}
