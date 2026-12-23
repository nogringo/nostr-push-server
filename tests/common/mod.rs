//! A push service and the device behind it, on loopback.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes128Gcm, Nonce};
use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use base64::Engine;
use base64::prelude::BASE64_URL_SAFE_NO_PAD;
use hkdf::Hkdf;
use nostr_push_server::config::{Config, KeysFile};
use nostr_push_server::delivery::Timings;
use p256::elliptic_curve::Generate;
use p256::{PublicKey, Sec1Point, SecretKey};
use serde_json::{Value, json};
use sha2::Sha256;
use tokio::sync::{mpsc, oneshot};

pub struct Received {
    pub headers: HeaderMap,
    pub message: Value,
}

/// What the push service answers next, after a delay. It accepts once the list is empty.
pub type Answers = Arc<Mutex<VecDeque<(StatusCode, Option<&'static str>, Duration)>>>;

/// What a device reads its messages with.
pub struct DeviceKeys {
    secret: SecretKey,
    auth: [u8; 16],
}

pub struct Device {
    keys: DeviceKeys,
    pub endpoint: String,
    pub answers: Answers,
    received: mpsc::UnboundedReceiver<(HeaderMap, Bytes)>,
}

#[derive(Clone)]
struct PushService {
    answers: Answers,
    received: mpsc::UnboundedSender<(HeaderMap, Bytes)>,
}

impl Device {
    pub async fn start() -> Self {
        let (sender, received) = mpsc::unbounded_channel();
        let answers = Answers::default();
        let service = PushService {
            answers: answers.clone(),
            received: sender,
        };
        let app = Router::new().route("/up", post(accept)).with_state(service);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}/up", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        Self {
            keys: DeviceKeys::generate(),
            endpoint,
            answers,
            received,
        }
    }

    pub fn subscription(&self) -> Value {
        self.keys.add_to(json!({ "endpoint": self.endpoint }))
    }

    pub fn answer_next(&self, status: u16) {
        self.answer_after(status, None, Duration::ZERO);
    }

    pub fn answer_after(&self, status: u16, retry_after: Option<&'static str>, delay: Duration) {
        self.answers.lock().unwrap().push_back((
            StatusCode::from_u16(status).unwrap(),
            retry_after,
            delay,
        ));
    }

    /// The next request the push service got, whatever it answered.
    pub async fn next(&mut self) -> Received {
        let next = tokio::time::timeout(Duration::from_secs(5), self.received.recv()).await;
        let (headers, body) = next.expect("no push came").unwrap();
        Received {
            headers,
            message: self.keys.open(&body),
        }
    }

    pub async fn gets_nothing_for(&mut self, time: Duration) {
        assert!(
            tokio::time::timeout(time, self.received.recv())
                .await
                .is_err(),
            "a push came"
        );
    }

    /// All that comes until nothing does for `quiet`.
    pub async fn drain(&mut self, quiet: Duration) -> Vec<Value> {
        let mut messages = Vec::new();
        while let Ok(Some((_, body))) = tokio::time::timeout(quiet, self.received.recv()).await {
            messages.push(self.keys.open(&body));
        }
        messages
    }
}

impl DeviceKeys {
    pub fn generate() -> Self {
        Self {
            secret: SecretKey::generate(),
            auth: [7; 16],
        }
    }

    pub fn add_to(&self, mut subscription: Value) -> Value {
        let public = Sec1Point::from(self.secret.public_key());
        subscription["p256dh"] = json!(BASE64_URL_SAFE_NO_PAD.encode(public.as_bytes()));
        subscription["auth"] = json!(BASE64_URL_SAFE_NO_PAD.encode(self.auth));
        subscription
    }

    pub fn open(&self, body: &[u8]) -> Value {
        serde_json::from_slice(&self.decrypt(body)).unwrap()
    }

    /// RFC 8291, from the side of the device.
    fn decrypt(&self, body: &[u8]) -> Vec<u8> {
        assert!(
            body.len() <= 4096,
            "a push service may refuse {} bytes",
            body.len()
        );
        let (salt, rest) = body.split_at(16);
        assert_eq!(rest[..5], [0, 0, 16, 0, 65]);
        let (server, ciphertext) = rest[5..].split_at(65);

        let shared = p256::ecdh::diffie_hellman(
            self.secret.to_nonzero_scalar(),
            PublicKey::from_sec1_bytes(server).unwrap().as_affine(),
        );
        let device = Sec1Point::from(self.secret.public_key());
        let info = [b"WebPush: info\0".as_slice(), device.as_bytes(), server].concat();
        let expand = |salt: &[u8], ikm: &[u8], info: &[u8], size: usize| {
            let mut out = vec![0; size];
            Hkdf::<Sha256>::new(Some(salt), ikm)
                .expand(info, &mut out)
                .unwrap();
            out
        };
        let ikm = expand(&self.auth, shared.raw_secret_bytes(), &info, 32);
        let key: [u8; 16] = expand(salt, &ikm, b"Content-Encoding: aes128gcm\0", 16)
            .try_into()
            .unwrap();
        let nonce: [u8; 12] = expand(salt, &ikm, b"Content-Encoding: nonce\0", 12)
            .try_into()
            .unwrap();
        let mut record = Aes128Gcm::new(&key.into())
            .decrypt(&Nonce::from(nonce), ciphertext)
            .unwrap();
        assert_eq!(record.pop(), Some(2));
        record
    }
}

async fn accept(State(service): State<PushService>, headers: HeaderMap, body: Bytes) -> Response {
    let next = service.answers.lock().unwrap().pop_front();
    let _ = service.received.send((headers, body));
    let (status, retry_after, delay) = next.unwrap_or((StatusCode::CREATED, None, Duration::ZERO));
    tokio::time::sleep(delay).await;
    match retry_after {
        Some(seconds) => (status, [("retry-after", seconds)]).into_response(),
        None => status.into_response(),
    }
}

pub struct Server {
    pub url: String,
    pub http: reqwest::Client,
    _stop: oneshot::Sender<()>,
}

/// The delays of the server, 100 times shorter or so.
pub fn short_timings() -> Timings {
    Timings {
        answer_within: Duration::from_millis(400),
        attempt_timeout: Duration::from_millis(1500),
        retry_after: [100, 200, 300].map(Duration::from_millis).to_vec(),
        sync_every: Duration::from_millis(600),
        ..Timings::default()
    }
}

pub fn config() -> Config {
    let mut config: Config = toml::from_str(include_str!("../../config.example.toml")).unwrap();
    config.listen = "127.0.0.1:0".parse().unwrap();
    config.allow_private_endpoints = true;
    config.limits.subscriptions_per_minute = 1000;
    config
}

impl Server {
    pub async fn start(config: Config) -> Self {
        Self::start_with(config, &KeysFile::generate().unwrap()).await
    }

    pub async fn start_with(config: Config, keys: &KeysFile) -> Self {
        let (stop, stopped) = oneshot::channel::<()>();
        let shutdown = async move {
            let _ = stopped.await;
        };
        let (addr, server): (SocketAddr, _) =
            nostr_push_server::serve(config, keys.clone(), short_timings(), shutdown)
                .await
                .unwrap();
        tokio::spawn(async move { server.await.unwrap() });
        Self {
            url: format!("http://{addr}"),
            http: reqwest::Client::new(),
            _stop: stop,
        }
    }

    pub async fn subscribe(&self, subscription: &Value) -> StatusCode {
        let request = self
            .http
            .post(format!("{}/v1/subscriptions", self.url))
            .json(subscription);
        request.send().await.unwrap().status()
    }

    /// Subscribes `device`, and gives the address of its callback on this server.
    pub async fn callback_of(&self, device: &mut Device) -> String {
        assert_eq!(
            self.subscribe(&device.subscription()).await,
            StatusCode::ACCEPTED
        );
        let message = device.next().await.message;
        self.local(message["callback"].as_str().unwrap())
    }

    /// The tests reach the public address on loopback.
    pub fn local(&self, callback: &str) -> String {
        callback.replace("https://push.example.com", &self.url)
    }

    pub async fn notify(&self, callback: &str, body: &Value) -> StatusCode {
        self.http
            .post(callback)
            .json(body)
            .send()
            .await
            .unwrap()
            .status()
    }
}

pub fn wrap(id: u64, content: usize) -> Value {
    let id = format!("{id:064x}");
    json!({
        "id": id,
        "relay": "wss://inbox.example.com/",
        "event": {
            "id": id,
            "pubkey": "b".repeat(64),
            "created_at": 1_800_000_000,
            "kind": 1059,
            "tags": [["p", "c".repeat(64)]],
            "content": "x".repeat(content),
            "sig": "d".repeat(128),
        },
    })
}
