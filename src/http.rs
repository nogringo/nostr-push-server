use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Instant;

use anyhow::{Context, bail, ensure};
use axum::Router;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, DefaultBodyLimit, Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::middleware::map_response;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use base64::Engine;
use base64::alphabet::URL_SAFE;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use p256::PublicKey;
use serde::Deserialize;
use serde_json::json;
use serde_json::value::RawValue;
use sha2::{Digest, Sha256};

use crate::config::Settings;
use crate::delivery::{Answer, Delivery};
use crate::endpoint;
use crate::limits::AddressLimiter;
use crate::message::Message;
use crate::token::{
    Apns, DeviceKeys, MAX_DEVICE_TOKEN, MAX_ENDPOINT, Sealer, Subscription, WebPush,
};

const MAX_SUBSCRIPTION: usize = 4 * 1024;
const MAX_NOTIFICATION: usize = 128 * 1024;
const MAX_CHALLENGE: usize = 256;
const MAX_RELAY_URL: usize = 512;

/// Browsers leave the padding out, other libraries may not.
const BASE64: GeneralPurpose = GeneralPurpose::new(
    &URL_SAFE,
    GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent),
);

pub(crate) struct AppState {
    pub settings: Settings,
    pub sealer: Sealer,
    pub delivery: Arc<Delivery>,
    pub subscribers: AddressLimiter,
}

impl AppState {
    /// The callback leads to a device.
    pub fn is_valid(&self, token: &str) -> bool {
        let to = self.sealer.open(token);
        to.is_some_and(|to| !self.delivery.is_gone(&to))
    }
}

pub(crate) fn router(state: Arc<AppState>) -> Router {
    let subscriptions = post(subscribe)
        .options(preflight)
        .layer(DefaultBodyLimit::max(MAX_SUBSCRIPTION));
    let notifications = get(challenge)
        .layer(map_response(allow_any_origin))
        .post(notify)
        .layer(DefaultBodyLimit::max(MAX_NOTIFICATION));
    Router::new()
        .route("/v1/info", get(info))
        .route("/v1/subscriptions", subscriptions)
        .route("/n/{token}", notifications)
        .route("/healthz", get(|| async { "ok" }))
        .route("/metrics", get(metrics))
        .with_state(state)
}

/// Web apps subscribe and check their callback too.
const CORS: [(header::HeaderName, &str); 3] = [
    (header::ACCESS_CONTROL_ALLOW_ORIGIN, "*"),
    (header::ACCESS_CONTROL_ALLOW_HEADERS, "content-type"),
    (header::ACCESS_CONTROL_ALLOW_METHODS, "POST, OPTIONS"),
];

async fn preflight() -> Response {
    (StatusCode::NO_CONTENT, CORS).into_response()
}

async fn allow_any_origin(answer: Response) -> Response {
    (CORS, answer).into_response()
}

async fn info(State(state): State<Arc<AppState>>) -> Response {
    (
        CORS,
        axum::Json(json!({
            "vapid": state.delivery.vapid_public_key(),
            "apns": state.settings.apns_topics(),
        })),
    )
        .into_response()
}

#[derive(Deserialize)]
#[serde(untagged)]
enum SubscriptionRequest {
    WebPush {
        endpoint: String,
        p256dh: String,
        auth: String,
    },
    Apns {
        /// The device token, in hex.
        apns: String,
        topic: String,
        #[serde(default)]
        sandbox: bool,
        p256dh: Option<String>,
        auth: Option<String>,
    },
}

impl SubscriptionRequest {
    fn check(self, settings: &Settings) -> anyhow::Result<Subscription> {
        match self {
            Self::WebPush {
                endpoint,
                p256dh,
                auth,
            } => check_web_push(endpoint, &p256dh, &auth, settings.allow_private_endpoints)
                .map(Subscription::WebPush),
            Self::Apns {
                apns,
                topic,
                sandbox,
                p256dh,
                auth,
            } => {
                ensure!(
                    settings.apns_topics().contains(&topic),
                    "this server does not send to {topic} through Apple"
                );
                let token = from_hex(&apns)
                    .filter(|token| (1..=MAX_DEVICE_TOKEN).contains(&token.len()))
                    .context("apns is not a device token in hex")?;
                let keys = match (p256dh, auth) {
                    (Some(p256dh), Some(auth)) => Some(check_keys(&p256dh, &auth)?),
                    (None, None) => None,
                    _ => bail!("p256dh and auth go together"),
                };
                Ok(Subscription::Apns(Apns {
                    token,
                    topic,
                    sandbox,
                    keys,
                }))
            }
        }
    }
}

fn from_hex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(text.get(at..at + 2)?, 16).ok())
        .collect()
}

fn check_web_push(
    endpoint: String,
    p256dh: &str,
    auth: &str,
    allow_private: bool,
) -> anyhow::Result<WebPush> {
    ensure!(
        endpoint.len() <= MAX_ENDPOINT,
        "the endpoint is over {MAX_ENDPOINT} bytes"
    );
    endpoint::parse(&endpoint, allow_private).context("the endpoint cannot be used")?;
    Ok(WebPush {
        endpoint,
        keys: check_keys(p256dh, auth)?,
    })
}

fn check_keys(p256dh: &str, auth: &str) -> anyhow::Result<DeviceKeys> {
    let p256dh = BASE64
        .decode(p256dh)
        .ok()
        .and_then(|key| <[u8; 65]>::try_from(key).ok());
    let p256dh = p256dh
        .filter(|key| PublicKey::from_sec1_bytes(key).is_ok())
        .context("p256dh is not an uncompressed P-256 public key in base64url")?;
    let auth = BASE64
        .decode(auth)
        .ok()
        .and_then(|auth| <[u8; 16]>::try_from(auth).ok());
    let auth = auth.context("auth is not 16 bytes in base64url")?;
    Ok(DeviceKeys { p256dh, auth })
}

/// For Web Push, the callback goes to the device and is not in the answer: only who reads the messages of an endpoint
/// gets one. An Apple device gets it in the answer: its pushes only ever go to Apple, and iOS may hold a background
/// notification for long, or drop it.
async fn subscribe(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let client = client_addr(&headers, peer.ip(), state.settings.trust_proxy_headers);
    if !state.subscribers.allow(client, Instant::now()) {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            CORS,
            "too many subscriptions from this address",
        )
            .into_response();
    }
    let subscription = serde_json::from_slice::<SubscriptionRequest>(&body)
        .map_err(|_| {
            anyhow::anyhow!("expected endpoint, p256dh and auth, or apns and topic, in JSON")
        })
        .and_then(|request| request.check(&state.settings));
    let subscription = match subscription {
        Ok(subscription) => subscription,
        Err(e) => return (StatusCode::BAD_REQUEST, CORS, format!("{e:#}")).into_response(),
    };
    match state.sealer.seal(&subscription) {
        Ok(token) if matches!(subscription, Subscription::Apns(_)) => {
            state.delivery.metrics.subscriptions.add();
            let callback = state.settings.callback(&token);
            (
                StatusCode::OK,
                CORS,
                axum::Json(json!({ "callback": callback })),
            )
                .into_response()
        }
        Ok(token)
            if state
                .delivery
                .confirm(subscription, state.settings.callback(&token)) =>
        {
            (StatusCode::ACCEPTED, CORS).into_response()
        }
        Ok(_) => (StatusCode::SERVICE_UNAVAILABLE, CORS).into_response(),
        Err(e) => {
            tracing::error!("cannot make a callback: {e:#}");
            (StatusCode::INTERNAL_SERVER_ERROR, CORS).into_response()
        }
    }
}

#[derive(Deserialize)]
struct ChallengeQuery {
    #[serde(default)]
    challenge: String,
}

/// NIP-9a: the relay makes sure that this server agreed to the callback.
async fn challenge(
    State(state): State<Arc<AppState>>,
    Path(token): Path<String>,
    Query(query): Query<ChallengeQuery>,
) -> Response {
    if !state.is_valid(&token) {
        return StatusCode::NOT_FOUND.into_response();
    }
    if query.challenge.is_empty() || query.challenge.len() > MAX_CHALLENGE {
        return (
            StatusCode::BAD_REQUEST,
            "expected a challenge of 1 to 256 characters",
        )
            .into_response();
    }
    let headers = [
        (header::CACHE_CONTROL, "no-store"),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
    ];
    (headers, query.challenge).into_response()
}

#[derive(Deserialize)]
struct Notification {
    id: String,
    relay: String,
    #[serde(default)]
    event: Option<Box<RawValue>>,
}

#[derive(Deserialize)]
struct EventId {
    id: String,
}

impl Notification {
    fn is_valid(&self) -> bool {
        let is_id = self.id.len() == 64
            && self
                .id
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        let is_relay = self.relay.starts_with("wss://") || self.relay.starts_with("ws://");
        let is_event = self.event.as_ref().is_none_or(|event| {
            serde_json::from_str::<EventId>(event.get()).is_ok_and(|event| event.id == self.id)
        });
        is_id && is_relay && self.relay.len() <= MAX_RELAY_URL && is_event
    }
}

async fn notify(
    State(state): State<Arc<AppState>>,
    Path(token): Path<String>,
    body: Bytes,
) -> StatusCode {
    let Some(to) = state.sealer.open(&token) else {
        return StatusCode::NOT_FOUND;
    };
    let notification = serde_json::from_slice::<Notification>(&body)
        .ok()
        .filter(Notification::is_valid);
    let Some(Notification { id, relay, event }) = notification else {
        return StatusCode::BAD_REQUEST;
    };
    match state
        .delivery
        .push(to, id.clone(), Message::Event { id, relay, event })
        .await
    {
        Answer::Sent => StatusCode::OK,
        Answer::Later => StatusCode::ACCEPTED,
        Answer::Gone => StatusCode::NOT_FOUND,
        Answer::Overloaded => StatusCode::SERVICE_UNAVAILABLE,
    }
}

async fn metrics(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let Some(token) = &state.settings.metrics_token else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let given = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or_default();
    // Compared through hashes, so the response time says nothing about the token.
    if Sha256::digest(given) != Sha256::digest(token) {
        return (
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, "Bearer")],
        )
            .into_response();
    }
    let text = state.delivery.metrics.render(state.delivery.pending());
    ([(header::CONTENT_TYPE, "text/plain; version=0.0.4")], text).into_response()
}

/// Behind a trusted proxy, the right-most `X-Forwarded-For` entry is the one the proxy added.
pub fn client_addr(headers: &HeaderMap, peer: IpAddr, trust_proxy_headers: bool) -> IpAddr {
    if !trust_proxy_headers {
        return peer;
    }
    headers
        .get_all("x-forwarded-for")
        .iter()
        .next_back()
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.rsplit(',').next())
        .and_then(|ip| ip.trim().parse().ok())
        .unwrap_or(peer)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trusts_the_address_of_the_proxy_only_when_told() {
        let peer = "127.0.0.1".parse().unwrap();
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", "10.0.0.1, 203.0.113.7".parse().unwrap());
        assert_eq!(client_addr(&headers, peer, false), peer);
        assert_eq!(
            client_addr(&headers, peer, true),
            "203.0.113.7".parse::<IpAddr>().unwrap()
        );
        assert_eq!(client_addr(&HeaderMap::new(), peer, true), peer);
    }
}
