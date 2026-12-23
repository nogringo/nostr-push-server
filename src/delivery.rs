//! What happens between the POST of a relay and the device: duplicates, floods, retries, devices that left.
//! All of it is in memory, by device, and a restart forgets it.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, oneshot};

use crate::limits::{Bucket, Rate};
use crate::message::Message;
use crate::metrics::Metrics;
use crate::sender::{Outcome, Sender};
use crate::token::Subscription;

/// Event ids kept per device to spot duplicates. A device gets far fewer within [`Timings::seen_for`].
const MAX_SEEN: usize = 256;

/// A push service that asks to wait longer than this is not waited for.
const MAX_RETRY_AFTER: Duration = Duration::from_secs(3600);

#[derive(Debug, Clone)]
pub struct Timings {
    /// A relay takes a slower answer for a failure.
    pub answer_within: Duration,
    pub attempt_timeout: Duration,
    pub retry_after: Vec<Duration>,
    pub sync_every: Duration,
    pub seen_for: Duration,
    pub gone_for: Duration,
}

impl Default for Timings {
    fn default() -> Self {
        Self {
            answer_within: Duration::from_secs(4),
            attempt_timeout: Duration::from_secs(15),
            retry_after: [10, 60, 300].map(Duration::from_secs).to_vec(),
            sync_every: Duration::from_secs(60),
            seen_for: Duration::from_secs(300),
            gone_for: Duration::from_secs(24 * 3600),
        }
    }
}

/// What the relay is told.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    /// The device has it, or had it already.
    Sent,
    /// Not now: it is tried again, held back by the rate of the device, or was refused.
    Later,
    Gone,
    Overloaded,
}

/// A push service whose last requests all failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failing {
    pub host: String,
    /// In a row.
    pub failures: u64,
    /// Its answer, or none when it gave none.
    pub status: Option<u16>,
}

/// Endpoints are chosen by apps: past this many, other push services that fail are not listed.
const MAX_FAILING: usize = 1000;

/// The endpoint, hashed: several callbacks of a device count together.
type DeviceId = [u8; 32];

struct Device {
    bucket: Bucket,
    seen: VecDeque<(String, Instant)>,
    last_sync: Option<Instant>,
    sync_is_due: bool,
    gone_at: Option<Instant>,
}

impl Device {
    fn has_seen(&mut self, id: &str, now: Instant, seen_for: Duration) -> bool {
        while self
            .seen
            .front()
            .is_some_and(|(_, at)| now.duration_since(*at) >= seen_for)
        {
            self.seen.pop_front();
        }
        self.seen.iter().any(|(seen, _)| seen == id)
    }

    fn remember(&mut self, id: String, now: Instant) {
        if self.seen.len() == MAX_SEEN {
            self.seen.pop_front();
        }
        self.seen.push_back((id, now));
    }
}

pub struct Delivery {
    sender: Sender,
    rate: Rate,
    timings: Timings,
    max_pending: usize,
    pending: Arc<Semaphore>,
    devices: Mutex<HashMap<DeviceId, Device>>,
    failing: Mutex<HashMap<String, Failing>>,
    pub metrics: Metrics,
}

impl Delivery {
    pub fn new(sender: Sender, rate: Rate, max_pending: usize, timings: Timings) -> Arc<Self> {
        Arc::new(Self {
            sender,
            rate,
            timings,
            max_pending,
            pending: Arc::new(Semaphore::new(max_pending)),
            devices: Mutex::default(),
            failing: Mutex::default(),
            metrics: Metrics::default(),
        })
    }

    pub fn vapid_public_key(&self) -> String {
        self.sender.vapid_public_key()
    }

    pub fn pending(&self) -> usize {
        self.max_pending - self.pending.available_permits()
    }

    /// The push services that fail, those that failed the most first.
    pub fn failing(&self) -> Vec<Failing> {
        let mut failing: Vec<_> = self.failing.lock().unwrap().values().cloned().collect();
        failing.sort_by(|a, b| (b.failures, &a.host).cmp(&(a.failures, &b.host)));
        failing
    }

    fn record(&self, to: &Subscription, outcome: Outcome) {
        let host = host_of(to);
        let mut failing = self.failing.lock().unwrap();
        let status = match outcome {
            Outcome::Sent | Outcome::Gone => {
                failing.remove(&host);
                return;
            }
            Outcome::Unusable => return,
            Outcome::Refused(status) => Some(status),
            Outcome::Retry { status, .. } => status,
        };
        if failing.len() >= MAX_FAILING && !failing.contains_key(&host) {
            return;
        }
        let service = failing.entry(host.clone()).or_insert(Failing {
            host,
            failures: 0,
            status: None,
        });
        service.failures += 1;
        service.status = status.map(|status| status.as_u16());
    }

    pub fn is_gone(&self, to: &Subscription) -> bool {
        let devices = self.devices.lock().unwrap();
        devices
            .get(&id_of(to))
            .is_some_and(|device| device.gone_at.is_some())
    }

    /// Sends `callback` to the app that asked for it, which learns the result by getting it or not.
    /// False when too many messages wait already.
    pub fn confirm(self: &Arc<Self>, to: Subscription, callback: String) -> bool {
        self.metrics.subscriptions.add();
        let place = self.place();
        place
            .map(|place| self.start(to, Message::Callback(callback), None, place))
            .is_some()
    }

    pub async fn push(self: &Arc<Self>, to: Subscription, id: String, message: Message) -> Answer {
        enum Next {
            Send(OwnedSemaphorePermit),
            Hold { sync_in: Option<Duration> },
        }
        self.metrics.events.add();
        let now = Instant::now();
        let next = self.with_device(&to, now, |device| {
            if device.gone_at.is_some() {
                return Err(Answer::Gone);
            }
            if device.has_seen(&id, now, self.timings.seen_for) {
                self.metrics.duplicates.add();
                return Err(Answer::Sent);
            }
            // before the event is remembered, or the next attempt of the relay would pass for a duplicate
            let place = self.place().ok_or(Answer::Overloaded)?;
            device.remember(id, now);
            if device.bucket.take(self.rate, now) {
                return Ok(Next::Send(place));
            }
            self.metrics.held_back.add();
            let is_first = !std::mem::replace(&mut device.sync_is_due, true);
            let sync_in = is_first.then(|| match device.last_sync {
                Some(last) => (last + self.timings.sync_every).saturating_duration_since(now),
                None => Duration::ZERO,
            });
            Ok(Next::Hold { sync_in })
        });
        match next {
            Err(answer) => answer,
            Ok(Next::Hold { sync_in }) => {
                if let Some(delay) = sync_in {
                    self.sync_in(delay, to);
                }
                Answer::Later
            }
            Ok(Next::Send(place)) => {
                let (tell, first) = oneshot::channel();
                self.start(to, message, Some(tell), place);
                match tokio::time::timeout(self.timings.answer_within, first).await {
                    Ok(Ok(answer)) => answer,
                    _ => Answer::Later,
                }
            }
        }
    }

    /// Has the device read its relays, for the events that were held back until then.
    fn sync_in(self: &Arc<Self>, delay: Duration, to: Subscription) {
        let delivery = self.clone();
        tokio::spawn(async move {
            tokio::time::sleep(delay).await;
            let now = Instant::now();
            delivery.with_device(&to, now, |device| {
                // before it is sent: what comes from now on asks for another
                device.sync_is_due = false;
                device.last_sync = Some(now);
            });
            if let Some(place) = delivery.place() {
                delivery.start(to, Message::Sync, None, place);
            }
        });
    }

    /// Room for one more message, or none when too many wait already.
    fn place(&self) -> Option<OwnedSemaphorePermit> {
        let place = self.pending.clone().try_acquire_owned().ok();
        if place.is_none() {
            self.metrics.overloaded.add();
        }
        place
    }

    fn start(
        self: &Arc<Self>,
        to: Subscription,
        message: Message,
        tell: Option<oneshot::Sender<Answer>>,
        place: OwnedSemaphorePermit,
    ) {
        tokio::spawn(self.clone().deliver(to, message, tell, place));
    }

    async fn deliver(
        self: Arc<Self>,
        to: Subscription,
        message: Message,
        mut tell: Option<oneshot::Sender<Answer>>,
        _place: OwnedSemaphorePermit,
    ) {
        let mut tell = |answer| {
            // the relay may have had its answer already
            let _ = tell.take().map(|tell| tell.send(answer));
        };
        let mut delays = self.timings.retry_after.iter();
        loop {
            let outcome = self.sender.send(&to, &message).await;
            self.record(&to, outcome);
            let asked = match outcome {
                Outcome::Sent => {
                    self.metrics.sent.add();
                    if matches!(message, Message::Callback(_)) {
                        self.with_device(&to, Instant::now(), |device| device.gone_at = None);
                    }
                    return tell(Answer::Sent);
                }
                Outcome::Gone => {
                    self.metrics.gone.add();
                    let now = Instant::now();
                    self.with_device(&to, now, |device| device.gone_at = Some(now));
                    return tell(Answer::Gone);
                }
                Outcome::Refused(status) => {
                    self.metrics.refused.add();
                    tracing::warn!("{} refused a message with {status}", host_of(&to));
                    return tell(Answer::Later);
                }
                Outcome::Unusable => {
                    self.metrics.refused.add();
                    return tell(Answer::Later);
                }
                Outcome::Retry { after, .. } => after.unwrap_or_default(),
            };
            self.metrics.retried.add();
            tell(Answer::Later);
            match delays.next() {
                Some(delay) if asked <= MAX_RETRY_AFTER => {
                    tokio::time::sleep(asked.max(*delay)).await
                }
                _ => {
                    self.metrics.given_up.add();
                    tracing::info!("gave up on a message for {}", host_of(&to));
                    return;
                }
            }
        }
    }

    fn with_device<T>(
        &self,
        to: &Subscription,
        now: Instant,
        change: impl FnOnce(&mut Device) -> T,
    ) -> T {
        let mut devices = self.devices.lock().unwrap();
        change(devices.entry(id_of(to)).or_insert_with(|| Device {
            bucket: Bucket::full(self.rate, now),
            seen: VecDeque::new(),
            last_sync: None,
            sync_is_due: false,
            gone_at: None,
        }))
    }

    /// Forgets the devices with nothing left to remember.
    pub fn prune(&self, now: Instant) {
        let is_over =
            |at: Option<Instant>, after| at.is_none_or(|at| now.duration_since(at) >= after);
        self.devices.lock().unwrap().retain(|_, device| {
            if is_over(device.gone_at, self.timings.gone_for) {
                device.gone_at = None;
            }
            device.gone_at.is_some()
                || device.sync_is_due
                || !device.bucket.is_full(self.rate, now)
                || !is_over(device.last_sync, self.timings.sync_every)
                || !is_over(device.seen.back().map(|(_, at)| *at), self.timings.seen_for)
        });
    }

    #[cfg(test)]
    fn tracked(&self) -> usize {
        self.devices.lock().unwrap().len()
    }
}

fn id_of(to: &Subscription) -> DeviceId {
    match to {
        Subscription::WebPush(to) => Sha256::digest(to.endpoint.as_bytes()).into(),
        Subscription::Apns(to) => Sha256::digest([b"apns:".as_slice(), &to.token].concat()).into(),
    }
}

fn host_of(to: &Subscription) -> String {
    match to {
        Subscription::WebPush(to) => reqwest::Url::parse(&to.endpoint)
            .ok()
            .and_then(|url| url.host_str().map(String::from))
            .unwrap_or_default(),
        Subscription::Apns(to) if to.sandbox => "api.sandbox.push.apple.com".into(),
        Subscription::Apns(_) => "api.push.apple.com".into(),
    }
}

#[cfg(test)]
mod tests {
    use p256::SecretKey;
    use p256::elliptic_curve::Generate;

    use super::*;
    use crate::token::{DeviceKeys, WebPush};
    use crate::webpush::Vapid;

    const KEYS: DeviceKeys = DeviceKeys {
        p256dh: [4; 65],
        auth: [0; 16],
    };

    fn delivery() -> Arc<Delivery> {
        let vapid = Vapid::new(
            &SecretKey::generate().to_bytes(),
            "mailto:me@example.com".into(),
        )
        .unwrap();
        let sender = Sender::new(vapid, false, 100, Duration::from_secs(1), None).unwrap();
        let rate = Rate {
            capacity: 20,
            refill: Duration::from_secs(15),
        };
        Delivery::new(sender, rate, 10, Timings::default())
    }

    #[test]
    fn forgets_a_device_once_nothing_is_left_to_remember() {
        let delivery = delivery();
        let to = Subscription::WebPush(WebPush {
            endpoint: "https://push.example/a".into(),
            keys: KEYS,
        });
        let now = Instant::now();
        delivery.with_device(&to, now, |device| {
            device.bucket.take(delivery.rate, now);
            device.remember("a".into(), now);
        });
        delivery.prune(now + Duration::from_secs(299));
        assert_eq!(delivery.tracked(), 1);
        delivery.prune(now + Duration::from_secs(300));
        assert_eq!(delivery.tracked(), 0);

        delivery.with_device(&to, now, |device| device.gone_at = Some(now));
        delivery.prune(now + Duration::from_secs(3600));
        assert!(delivery.is_gone(&to));
        delivery.prune(now + Duration::from_secs(24 * 3600));
        assert!(!delivery.is_gone(&to));
        assert_eq!(delivery.tracked(), 0);
    }

    #[test]
    fn lists_the_push_services_that_fail() {
        let delivery = delivery();
        let to = |endpoint: &str| {
            Subscription::WebPush(WebPush {
                endpoint: endpoint.into(),
                keys: KEYS,
            })
        };
        let silent = Outcome::Retry {
            status: None,
            after: None,
        };
        delivery.record(&to("https://down.example/a"), silent);
        delivery.record(&to("https://picky.example/a"), silent);
        let refused = Outcome::Refused(reqwest::StatusCode::FORBIDDEN);
        delivery.record(&to("https://picky.example/b"), refused);
        let failing = |host: &str, failures, status| Failing {
            host: host.into(),
            failures,
            status,
        };
        assert_eq!(
            delivery.failing(),
            [
                failing("picky.example", 2, Some(403)),
                failing("down.example", 1, None)
            ]
        );
        delivery.record(&to("https://picky.example/c"), Outcome::Sent);
        assert_eq!(delivery.failing(), [failing("down.example", 1, None)]);
    }

    #[test]
    fn remembers_the_last_events_only() {
        let now = Instant::now();
        let mut device = Device {
            bucket: Bucket::full(Rate::per_minute(1), now),
            seen: VecDeque::new(),
            last_sync: None,
            sync_is_due: false,
            gone_at: None,
        };
        let seen_for = Duration::from_secs(300);
        assert!(!device.has_seen("a", now, seen_for));
        device.remember("a".into(), now);
        assert!(device.has_seen("a", now + Duration::from_secs(299), seen_for));
        assert!(!device.has_seen("a", now + Duration::from_secs(300), seen_for));
        for i in 0..1000 {
            device.remember(format!("{i}"), now);
        }
        assert_eq!(device.seen.len(), MAX_SEEN);
    }
}
