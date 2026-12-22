//! One request to a push service (RFC 8030).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use reqwest::header::{self, HeaderMap};
use reqwest::{Client, StatusCode, Url, redirect};
use tokio::sync::Semaphore;

use crate::apns::ApnsSender;
use crate::endpoint::{self, PublicResolver};
use crate::message::Message;
use crate::token::{Subscription, WebPush};
use crate::webpush::{self, Vapid};

const FOUR_WEEKS_SECS: u32 = 2_419_200;

/// A VAPID token is signed again when less than this is left of it.
const VAPID_MARGIN: Duration = Duration::from_secs(3600);

/// Endpoints are chosen by apps: past this many, the push services nobody waits for are forgotten.
const MAX_TRACKED: usize = 1000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Sent,
    /// The push service no longer knows the device.
    Gone,
    /// It may take the message later, at the soonest after the delay it gave. Without a status, it did not answer.
    Retry {
        status: Option<StatusCode>,
        after: Option<Duration>,
    },
    /// It will not take this message.
    Refused(StatusCode),
    /// No request can be made to this endpoint.
    Unusable,
}

pub struct Sender {
    client: Client,
    vapid: Vapid,
    allow_private: bool,
    per_service: usize,
    services: Mutex<HashMap<String, Arc<Semaphore>>>,
    authorizations: Mutex<HashMap<String, (String, SystemTime)>>,
    apns: Option<ApnsSender>,
}

impl Sender {
    pub fn new(
        vapid: Vapid,
        allow_private: bool,
        per_service: usize,
        timeout: Duration,
        apns: Option<ApnsSender>,
    ) -> anyhow::Result<Self> {
        let client = Client::builder()
            .user_agent(concat!("nostr-push-server/", env!("CARGO_PKG_VERSION")))
            .dns_resolver(Arc::new(PublicResolver { allow_private }))
            .redirect(redirect::Policy::none())
            .no_proxy()
            .timeout(timeout)
            .build()?;
        Ok(Self {
            client,
            vapid,
            allow_private,
            per_service,
            services: Mutex::default(),
            authorizations: Mutex::default(),
            apns,
        })
    }

    pub async fn send(&self, to: &Subscription, message: &Message) -> Outcome {
        match to {
            Subscription::WebPush(to) => self.send_web_push(to, message).await,
            Subscription::Apns(to) => {
                // a server that no longer has the key
                let Some(apns) = &self.apns else {
                    return Outcome::Unusable;
                };
                let service = self.service(apns.service_of(to));
                let _turn = service.acquire().await.expect("never closed");
                apns.send(to, message).await
            }
        }
    }

    async fn send_web_push(&self, to: &WebPush, message: &Message) -> Outcome {
        let Ok(url) = endpoint::parse(&to.endpoint, self.allow_private) else {
            return Outcome::Unusable;
        };
        let service = self.service(&url);
        let _turn = service.acquire().await.expect("never closed");

        let payload = message.payload();
        let outcome = self.request(&url, to, &payload, message.topic()).await;
        let short = message.short_payload();
        if outcome == Outcome::Refused(StatusCode::PAYLOAD_TOO_LARGE) && short.len() < payload.len()
        {
            return self.request(&url, to, &short, message.topic()).await;
        }
        outcome
    }

    async fn request(
        &self,
        url: &Url,
        to: &WebPush,
        payload: &[u8],
        topic: Option<&str>,
    ) -> Outcome {
        let Ok(body) = webpush::encrypt(&to.p256dh, &to.auth, payload) else {
            return Outcome::Unusable;
        };
        let mut request = self
            .client
            .post(url.clone())
            .header("TTL", FOUR_WEEKS_SECS)
            .header("Urgency", "high")
            .header(header::CONTENT_ENCODING, "aes128gcm")
            .header(header::CONTENT_TYPE, "application/octet-stream")
            .header(header::AUTHORIZATION, self.authorization(url));
        if let Some(topic) = topic {
            request = request.header("Topic", topic);
        }
        match request.body(body).send().await {
            Ok(response) => outcome_of(response.status(), response.headers()),
            Err(_) => Outcome::Retry {
                status: None,
                after: None,
            },
        }
    }

    /// Limits the requests at once to one push service, so a slow one does not hold up the others.
    fn service(&self, url: &Url) -> Arc<Semaphore> {
        let mut services = self.services.lock().unwrap();
        if services.len() >= MAX_TRACKED {
            services.retain(|_, service| Arc::strong_count(service) > 1);
        }
        let origin = url.origin().ascii_serialization();
        services
            .entry(origin)
            .or_insert_with(|| Arc::new(Semaphore::new(self.per_service)))
            .clone()
    }

    fn authorization(&self, url: &Url) -> String {
        let origin = url.origin().ascii_serialization();
        let now = SystemTime::now();
        let mut authorizations = self.authorizations.lock().unwrap();
        if let Some((header, expires)) = authorizations.get(&origin)
            && now + VAPID_MARGIN < *expires
        {
            return header.clone();
        }
        if authorizations.len() >= MAX_TRACKED {
            authorizations.clear();
        }
        let signed = self.vapid.authorize(&origin, now);
        authorizations.insert(origin, signed.clone());
        signed.0
    }

    pub fn vapid_public_key(&self) -> String {
        self.vapid.public_key()
    }
}

fn outcome_of(status: StatusCode, headers: &HeaderMap) -> Outcome {
    match status {
        s if s.is_success() => Outcome::Sent,
        StatusCode::NOT_FOUND | StatusCode::GONE => Outcome::Gone,
        s if s.is_server_error()
            || s == StatusCode::TOO_MANY_REQUESTS
            || s == StatusCode::REQUEST_TIMEOUT =>
        {
            let seconds = headers
                .get(header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok()?.trim().parse().ok());
            Outcome::Retry {
                status: Some(status),
                after: seconds.map(Duration::from_secs),
            }
        }
        s => Outcome::Refused(s),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_answer_of_a_push_service() {
        let outcome = |status: u16, retry_after: Option<&str>| {
            let mut headers = HeaderMap::new();
            if let Some(value) = retry_after {
                headers.insert(header::RETRY_AFTER, value.parse().unwrap());
            }
            outcome_of(StatusCode::from_u16(status).unwrap(), &headers)
        };
        assert_eq!(outcome(200, None), Outcome::Sent);
        assert_eq!(outcome(201, None), Outcome::Sent);
        assert_eq!(outcome(404, None), Outcome::Gone);
        assert_eq!(outcome(410, None), Outcome::Gone);
        let retry = |status, after: Option<u64>| Outcome::Retry {
            status: StatusCode::from_u16(status).ok(),
            after: after.map(Duration::from_secs),
        };
        assert_eq!(outcome(429, Some("30")), retry(429, Some(30)));
        let date = "Wed, 21 Oct 2026 07:28:00 GMT";
        assert_eq!(outcome(503, Some(date)), retry(503, None));
        assert_eq!(outcome(507, None), retry(507, None));
        assert_eq!(outcome(302, None), Outcome::Refused(StatusCode::FOUND));
        assert_eq!(outcome(403, None), Outcome::Refused(StatusCode::FORBIDDEN));
    }
}
