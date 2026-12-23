use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;

use crate::webpush::MAX_PLAINTEXT;

const FOUR_WEEKS: Duration = Duration::from_secs(4 * 7 * 24 * 3600);

/// An ephemeral event (NIP-01) means nothing to a device that was away, such as the call of someone who
/// hung up since.
const EPHEMERAL: Duration = Duration::from_secs(60);

/// What a device receives, as one JSON object.
#[derive(Debug, Clone)]
pub enum Message {
    /// Answers a subscription.
    Callback(String),
    /// `event` is passed as it came: the app checks its signature.
    Event {
        id: String,
        relay: String,
        event: Option<Box<RawValue>>,
    },
    /// Events were held back: the app reads its relays.
    Sync,
}

#[derive(Serialize)]
#[serde(untagged)]
enum Payload<'a> {
    Callback {
        callback: &'a str,
    },
    Event {
        event: &'a RawValue,
    },
    Id {
        id: &'a str,
        relay: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        kind: Option<u16>,
    },
    Sync {
        sync: bool,
    },
}

impl Message {
    /// Without the event when it would not fit in a Web Push message.
    pub fn payload(&self) -> Vec<u8> {
        self.payload_up_to(MAX_PLAINTEXT)
    }

    /// Without the event when it would make more than `max` bytes.
    pub fn payload_up_to(&self, max: usize) -> Vec<u8> {
        match self {
            Self::Event {
                event: Some(event), ..
            } => {
                let whole = encode(&Payload::Event { event });
                if whole.len() <= max {
                    whole
                } else {
                    self.short_payload()
                }
            }
            _ => self.short_payload(),
        }
    }

    /// Never has the event.
    pub fn short_payload(&self) -> Vec<u8> {
        encode(&match self {
            Self::Callback(callback) => Payload::Callback { callback },
            Self::Event { id, relay, .. } => Payload::Id {
                id,
                relay,
                kind: self.kind(),
            },
            Self::Sync => Payload::Sync { sync: true },
        })
    }

    /// The kind of the event, when the relay gave it.
    fn kind(&self) -> Option<u16> {
        #[derive(Deserialize)]
        struct Kind {
            kind: u16,
        }
        match self {
            Self::Event {
                event: Some(event), ..
            } => serde_json::from_str::<Kind>(event.get())
                .ok()
                .map(|event| event.kind),
            _ => None,
        }
    }

    /// How long a push service keeps it for a device that is away.
    pub fn lasts(&self) -> Duration {
        match self.kind() {
            Some(20_000..30_000) => EPHEMERAL,
            _ => FOUR_WEEKS,
        }
    }

    /// A push service keeps the last message of a topic only. On an event, it would erase the one before.
    pub fn topic(&self) -> Option<&'static str> {
        matches!(self, Self::Sync).then_some("sync")
    }
}

fn encode(payload: &Payload) -> Vec<u8> {
    serde_json::to_vec(payload).expect("strings always encode")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(content: usize) -> Message {
        let event = format!(r#"{{"id":"ab","content":"{}"}}"#, "x".repeat(content));
        Message::Event {
            id: "ab".into(),
            relay: "wss://relay.example".into(),
            event: Some(RawValue::from_string(event).unwrap()),
        }
    }

    #[test]
    fn leaves_out_an_event_that_does_not_fit() {
        let overhead = event(0).payload().len();
        let fits = event(MAX_PLAINTEXT - overhead).payload();
        assert_eq!(fits.len(), MAX_PLAINTEXT);
        assert!(fits.starts_with(br#"{"event":{"id":"ab","content":"xx"#));

        let too_large = event(MAX_PLAINTEXT - overhead + 1).payload();
        assert_eq!(too_large, br#"{"id":"ab","relay":"wss://relay.example"}"#);
    }

    #[test]
    fn an_ephemeral_event_does_not_wait_for_a_device_that_is_away() {
        let of_kind = |kind: u16, content: usize| {
            let content = "x".repeat(content);
            let event = format!(r#"{{"id":"ab","kind":{kind},"content":"{content}"}}"#);
            Message::Event {
                id: "ab".into(),
                relay: "wss://relay.example".into(),
                event: Some(RawValue::from_string(event).unwrap()),
            }
        };
        assert_eq!(of_kind(21059, 0).lasts(), EPHEMERAL);
        assert_eq!(of_kind(1059, 0).lasts(), FOUR_WEEKS);
        assert_eq!(event(0).lasts(), FOUR_WEEKS);
        assert_eq!(Message::Sync.lasts(), FOUR_WEEKS);
        // the device cannot always fetch it: it has to know what it missed
        assert_eq!(
            of_kind(21059, MAX_PLAINTEXT).payload(),
            br#"{"id":"ab","relay":"wss://relay.example","kind":21059}"#
        );
    }

    #[test]
    fn has_the_shapes_of_the_spec() {
        assert_eq!(Message::Sync.payload(), br#"{"sync":true}"#);
        let callback = Message::Callback("https://push.example/n/abc".into());
        assert_eq!(
            callback.payload(),
            br#"{"callback":"https://push.example/n/abc"}"#
        );
    }
}
