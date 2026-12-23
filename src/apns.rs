//! Apple Push Notification service, for the apps whose key this server holds.

use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::Context;
use base64::Engine;
use base64::prelude::BASE64_URL_SAFE_NO_PAD;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use p256::pkcs8::DecodePrivateKey;
use reqwest::header::{self, HeaderMap};
use reqwest::{Client, StatusCode, Url, redirect};
use serde::Deserialize;

use crate::message::Message;
use crate::sender::Outcome;
use crate::token::{Apns, DeviceKeys};
use crate::webpush;

/// What Apple takes in one notification.
pub const MAX_PAYLOAD: usize = 4096;

/// Apple refuses a token older than an hour, and one made again within 20 minutes.
const TOKEN_LIFETIME: Duration = Duration::from_secs(40 * 60);

/// The key of a team, which reaches every app of that team.
pub struct ApnsKey {
    team_id: String,
    key_id: String,
    key: SigningKey,
}

impl ApnsKey {
    /// `pem` is the content of the `.p8` file Apple gives.
    pub fn from_pem(team_id: &str, key_id: &str, pem: &str) -> anyhow::Result<Self> {
        let key = SigningKey::from_pkcs8_pem(pem.trim())
            .map_err(|_| anyhow::anyhow!("not the .p8 key of APNs"))?;
        Ok(Self {
            team_id: team_id.into(),
            key_id: key_id.into(),
            key,
        })
    }

    /// The `authorization` header, and when it has to be made again.
    pub fn authorize(&self, now: SystemTime) -> (String, SystemTime) {
        let iat = now.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
        let header = serde_json::json!({ "alg": "ES256", "kid": self.key_id });
        let claims = serde_json::json!({ "iss": self.team_id, "iat": iat });
        let token = format!(
            "{}.{}",
            BASE64_URL_SAFE_NO_PAD.encode(header.to_string()),
            BASE64_URL_SAFE_NO_PAD.encode(claims.to_string()),
        );
        let signature: Signature = self.key.sign(token.as_bytes());
        let signature = BASE64_URL_SAFE_NO_PAD.encode(signature.to_bytes());
        (format!("bearer {token}.{signature}"), now + TOKEN_LIFETIME)
    }
}

/// How a message reaches the app.
struct Push {
    body: Vec<u8>,
    push_type: &'static str,
    priority: &'static str,
}

/// The `aps` dictionary of a message, before what the device reads.
fn aps_of(message: &Message) -> &'static str {
    match message {
        // only while the app runs: it asked for it a moment before
        Message::Callback(_) => r#"{"aps":{"content-available":1},"#,
        // its notification service extension reads the event and replaces the text
        Message::Event { .. } => {
            r#"{"aps":{"alert":{"loc-key":"NOSTR_EVENT"},"mutable-content":1,"sound":"default"},"#
        }
        Message::Sync => {
            r#"{"aps":{"alert":{"loc-key":"NOSTR_SYNC"},"mutable-content":1,"sound":"default"},"#
        }
    }
}

const ENCRYPTED: &str = r#""encrypted":""#;
const END: &str = r#""}"#;

/// The message of Web Push, with what Apple needs around it. Without the event when it would not fit, or
/// with `short`. Apple reads it when the device gave no keys.
fn push_of(message: &Message, keys: Option<&DeviceKeys>, short: bool) -> anyhow::Result<Push> {
    let aps = aps_of(message);
    let payload_up_to = |room| {
        if short {
            message.short_payload()
        } else {
            message.payload_up_to(room)
        }
    };
    let body = match keys {
        Some(keys) => {
            let characters = MAX_PAYLOAD - aps.len() - ENCRYPTED.len() - END.len();
            let payload = payload_up_to(characters * 3 / 4 - webpush::OVERHEAD);
            let encrypted = BASE64_URL_SAFE_NO_PAD.encode(webpush::encrypt(keys, &payload)?);
            [aps, ENCRYPTED, &encrypted, END].concat().into_bytes()
        }
        None => {
            // both are JSON objects: the message goes on after the opening brace of its own
            let payload = payload_up_to(MAX_PAYLOAD - aps.len() + 1);
            [aps.as_bytes(), &payload[1..]].concat()
        }
    };
    Ok(match message {
        Message::Callback(_) => Push {
            body,
            push_type: "background",
            // Apple refuses 10 for a background notification
            priority: "5",
        },
        _ => Push {
            body,
            push_type: "alert",
            priority: "10",
        },
    })
}

/// A key, and the token last made with it.
struct Environment {
    key: ApnsKey,
    authorization: Mutex<Option<(String, SystemTime)>>,
}

impl Environment {
    fn new(key: ApnsKey) -> Self {
        Self {
            key,
            authorization: Mutex::default(),
        }
    }

    fn authorization(&self) -> String {
        let now = SystemTime::now();
        let mut authorization = self.authorization.lock().unwrap();
        if let Some((header, expires)) = &*authorization
            && now < *expires
        {
            return header.clone();
        }
        let made = self.key.authorize(now);
        *authorization = Some(made.clone());
        made.0
    }

    fn forget(&self) {
        *self.authorization.lock().unwrap() = None;
    }
}

pub struct ApnsSender {
    client: Client,
    key: Environment,
    sandbox_key: Option<Environment>,
    production: Url,
    sandbox: Url,
}

impl ApnsSender {
    pub fn new(
        key: ApnsKey,
        production: &str,
        sandbox: &str,
        timeout: Duration,
    ) -> anyhow::Result<Self> {
        let client = Client::builder()
            .user_agent(concat!("nostr-push-server/", env!("CARGO_PKG_VERSION")))
            .redirect(redirect::Policy::none())
            .no_proxy()
            .timeout(timeout)
            .build()?;
        // what the requests add goes after the path, not in place of its last part
        let base = |url: &str| Url::parse(&format!("{}/", url.trim_end_matches('/')));
        Ok(Self {
            client,
            key: Environment::new(key),
            sandbox_key: None,
            production: base(production).context("invalid production_url of APNs")?,
            sandbox: base(sandbox).context("invalid sandbox_url of APNs")?,
        })
    }

    /// For development builds, in place of the key given to `new`: Apple lets a key serve only one environment.
    pub fn with_sandbox_key(mut self, key: ApnsKey) -> Self {
        self.sandbox_key = Some(Environment::new(key));
        self
    }

    fn signer_of(&self, to: &Apns) -> &Environment {
        match &self.sandbox_key {
            Some(key) if to.sandbox => key,
            _ => &self.key,
        }
    }

    /// The address requests for `to` go to, which names a push service in the lists of the operator.
    pub fn service_of(&self, to: &Apns) -> &Url {
        if to.sandbox {
            &self.sandbox
        } else {
            &self.production
        }
    }

    pub async fn send(&self, to: &Apns, message: &Message) -> Outcome {
        let outcome = self.request(to, message, false).await;
        let is_shorter = message.short_payload().len() < message.payload().len();
        if outcome == Outcome::Refused(StatusCode::PAYLOAD_TOO_LARGE) && is_shorter {
            return self.request(to, message, true).await;
        }
        outcome
    }

    async fn request(&self, to: &Apns, message: &Message, short: bool) -> Outcome {
        let Ok(Push {
            body,
            push_type,
            priority,
        }) = push_of(message, to.keys.as_ref(), short)
        else {
            return Outcome::Unusable;
        };
        let Ok(url) = self
            .service_of(to)
            .join(&format!("3/device/{}", hex(&to.token)))
        else {
            return Outcome::Unusable;
        };
        let expiration = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
            + message.lasts().as_secs();
        let mut request = self
            .client
            .post(url)
            .header(header::AUTHORIZATION, self.signer_of(to).authorization())
            .header(header::CONTENT_TYPE, "application/json")
            .header("apns-topic", &to.topic)
            .header("apns-push-type", push_type)
            .header("apns-priority", priority)
            .header("apns-expiration", expiration);
        if let Some(topic) = message.topic() {
            request = request.header("apns-collapse-id", topic);
        }
        let environment = if to.sandbox { "sandbox" } else { "production" };
        let response = match request.body(body).send().await {
            Ok(response) => response,
            Err(e) => {
                tracing::debug!("cannot reach APNs in {environment}: {e:#}");
                return Outcome::Retry {
                    status: None,
                    after: None,
                };
            }
        };
        let status = response.status();
        let headers = response.headers().clone();
        let body = response.bytes().await.unwrap_or_default();
        let reason = serde_json::from_slice::<Refusal>(&body)
            .map(|refusal| refusal.reason)
            .unwrap_or_default();
        tracing::debug!(
            "APNs answered {status} {reason} to the {push_type} push in {environment}, apns-id {}",
            headers
                .get("apns-id")
                .and_then(|id| id.to_str().ok())
                .unwrap_or("none"),
        );
        if status == StatusCode::FORBIDDEN {
            let signer = self.signer_of(to);
            signer.forget();
            match reason.as_str() {
                "ExpiredProviderToken" => {}
                "BadEnvironmentKeyInToken" => tracing::error!(
                    "APNs refused key {} in {environment}: it is made for the other environment",
                    signer.key.key_id
                ),
                _ => tracing::error!(
                    "APNs refused key {} in {environment}: {reason}",
                    signer.key.key_id
                ),
            }
        }
        outcome_of(status, &reason, &headers)
    }
}

#[derive(Deserialize)]
struct Refusal {
    #[serde(default)]
    reason: String,
}

fn outcome_of(status: StatusCode, reason: &str, headers: &HeaderMap) -> Outcome {
    match (status.as_u16(), reason) {
        (200..300, _) => Outcome::Sent,
        (410, _) | (400, "BadDeviceToken" | "DeviceTokenNotForTopic") => Outcome::Gone,
        (413, _) | (400, "PayloadTooLarge") => Outcome::Refused(StatusCode::PAYLOAD_TOO_LARGE),
        (403, "ExpiredProviderToken") | (429, _) | (500.., _) => {
            let seconds = headers
                .get(header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok()?.trim().parse().ok());
            Outcome::Retry {
                status: Some(status),
                after: seconds.map(Duration::from_secs),
            }
        }
        _ => Outcome::Refused(status),
    }
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use p256::ecdsa::VerifyingKey;
    use p256::ecdsa::signature::Verifier;
    use p256::elliptic_curve::Generate;
    use serde_json::value::RawValue;
    use serde_json::{Value, json};

    use super::*;

    /// A key made for these tests, in the format Apple gives.
    const PEM: &str = "-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgOzBEUfXswUfANmsY
HyuTPr9IYGIPa0ZO7O2xWEcPH6+hRANCAAQQGLdWb83X8SQp4WmFM40s7lJfgF+G
PlqXzjZfc7OfZO954zugtsfFxMV64VAVmUu0sZSOCW660guGdw5d8g5o
-----END PRIVATE KEY-----";

    fn decode(part: &str) -> Value {
        serde_json::from_slice(&BASE64_URL_SAFE_NO_PAD.decode(part).unwrap()).unwrap()
    }

    #[test]
    fn signs_as_the_team() {
        let key = ApnsKey::from_pem("ABCDE12345", "KEY1234567", PEM).unwrap();
        let now = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        let (header, renew_at) = key.authorize(now);
        assert_eq!(renew_at, now + TOKEN_LIFETIME);

        let token = header.strip_prefix("bearer ").unwrap();
        let (signed, signature) = token.rsplit_once('.').unwrap();
        let (head, claims) = signed.split_once('.').unwrap();
        assert_eq!(decode(head), json!({ "alg": "ES256", "kid": "KEY1234567" }));
        assert_eq!(
            decode(claims),
            json!({ "iss": "ABCDE12345", "iat": 1_800_000_000 })
        );
        let signature = BASE64_URL_SAFE_NO_PAD.decode(signature).unwrap();
        VerifyingKey::from(&key.key)
            .verify(
                signed.as_bytes(),
                &Signature::from_slice(&signature).unwrap(),
            )
            .unwrap();

        assert!(ApnsKey::from_pem("ABCDE12345", "KEY1234567", "not a key").is_err());
    }

    fn clear(message: &Message) -> Push {
        push_of(message, None, false).unwrap()
    }

    fn event(content: usize) -> Message {
        let event = format!(r#"{{"id":"ab","content":"{}"}}"#, "x".repeat(content));
        Message::Event {
            id: "ab".into(),
            relay: "wss://relay.example".into(),
            event: Some(RawValue::from_string(event).unwrap()),
        }
    }

    #[test]
    fn an_event_comes_with_an_alert_the_app_replaces() {
        let push = clear(&event(10));
        assert_eq!(push.push_type, "alert");
        assert_eq!(push.priority, "10");
        let body: Value = serde_json::from_slice(&push.body).unwrap();
        assert_eq!(
            body,
            json!({
                "aps": {
                    "alert": { "loc-key": "NOSTR_EVENT" },
                    "mutable-content": 1,
                    "sound": "default",
                },
                "event": { "id": "ab", "content": "xxxxxxxxxx" },
            })
        );
    }

    #[test]
    fn an_event_that_does_not_fit_is_only_named() {
        let overhead = clear(&event(0)).body.len();
        let fits = clear(&event(MAX_PAYLOAD - overhead)).body;
        assert_eq!(fits.len(), MAX_PAYLOAD);
        let named = clear(&event(MAX_PAYLOAD - overhead + 1)).body;
        let named: Value = serde_json::from_slice(&named).unwrap();
        assert_eq!(named["id"], "ab");
        assert_eq!(named["relay"], "wss://relay.example");
        assert!(named.get("event").is_none());
        assert_eq!(named["aps"]["mutable-content"], 1);
    }

    #[test]
    fn an_encrypted_event_takes_more_room() {
        let device = p256::Sec1Point::from(p256::SecretKey::generate().public_key());
        let keys = DeviceKeys {
            p256dh: device.as_bytes().try_into().unwrap(),
            auth: [7; 16],
        };
        let size_of = |payload: usize| {
            let message = event(payload - event(0).payload().len());
            push_of(&message, Some(&keys), false).unwrap().body.len()
        };
        assert_eq!(size_of(2897), MAX_PAYLOAD);
        assert!(size_of(2898) < 500, "only named");
    }

    #[test]
    fn the_callback_is_for_the_app_alone() {
        let push = clear(&Message::Callback("https://push.example/n/abc".into()));
        assert_eq!(push.push_type, "background");
        assert_eq!(push.priority, "5");
        let body: Value = serde_json::from_slice(&push.body).unwrap();
        assert_eq!(
            body,
            json!({
                "aps": { "content-available": 1 },
                "callback": "https://push.example/n/abc",
            })
        );
        let sync: Value = serde_json::from_slice(&clear(&Message::Sync).body).unwrap();
        assert_eq!(sync["sync"], true);
        assert_eq!(sync["aps"]["alert"]["loc-key"], "NOSTR_SYNC");
    }

    #[test]
    fn reads_the_answer_of_apple() {
        let outcome = |status: u16, reason: &str| {
            outcome_of(
                StatusCode::from_u16(status).unwrap(),
                reason,
                &HeaderMap::new(),
            )
        };
        assert_eq!(outcome(200, ""), Outcome::Sent);
        assert_eq!(outcome(410, "Unregistered"), Outcome::Gone);
        assert_eq!(outcome(400, "BadDeviceToken"), Outcome::Gone);
        assert_eq!(outcome(400, "DeviceTokenNotForTopic"), Outcome::Gone);
        assert_eq!(
            outcome(413, "PayloadTooLarge"),
            Outcome::Refused(StatusCode::PAYLOAD_TOO_LARGE)
        );
        let retry = |status| Outcome::Retry {
            status: StatusCode::from_u16(status).ok(),
            after: None,
        };
        assert_eq!(outcome(403, "ExpiredProviderToken"), retry(403));
        assert_eq!(outcome(429, "TooManyRequests"), retry(429));
        assert_eq!(outcome(503, "ServiceUnavailable"), retry(503));
        assert_eq!(
            outcome(403, "InvalidProviderToken"),
            Outcome::Refused(StatusCode::FORBIDDEN)
        );
        assert_eq!(
            outcome(400, "BadTopic"),
            Outcome::Refused(StatusCode::BAD_REQUEST)
        );
    }
}
