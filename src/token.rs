//! The address relays call holds the subscription itself, sealed, so that nothing is stored here.

use base64::Engine;
use base64::prelude::BASE64_URL_SAFE_NO_PAD;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};

/// Keeps the longest token at 847 characters: relays refuse a tag over 1024.
pub const MAX_ENDPOINT: usize = 512;
pub const MAX_TOKEN: usize = 847;

/// Apple gives tokens of 32 bytes, and says they may grow.
pub const MAX_DEVICE_TOKEN: usize = 100;
pub const MAX_TOPIC: usize = 255;

const VERSION: u8 = 1;
const WEB_PUSH: u8 = 1;
const APNS: u8 = 2;
const ENCRYPTED_APNS: u8 = 3;
const NONCE: usize = 24;

/// Where an app gets its push messages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Subscription {
    WebPush(WebPush),
    Apns(Apns),
}

/// What messages are encrypted with, for the app alone to read (RFC 8291).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceKeys {
    pub p256dh: [u8; 65],
    pub auth: [u8; 16],
}

impl DeviceKeys {
    fn split_from(bytes: &[u8]) -> Option<(Self, &[u8])> {
        let (p256dh, rest) = bytes.split_first_chunk()?;
        let (auth, rest) = rest.split_first_chunk()?;
        let keys = Self {
            p256dh: *p256dh,
            auth: *auth,
        };
        Some((keys, rest))
    }
}

/// An endpoint of a push service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebPush {
    pub endpoint: String,
    pub keys: DeviceKeys,
}

/// An app on an Apple device, which Apple reaches for whoever holds the key of the app.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Apns {
    pub token: Vec<u8>,
    /// The bundle id of the app.
    pub topic: String,
    /// A development build, which Apple reaches from its sandbox.
    pub sandbox: bool,
    /// Without them, Apple reads the messages.
    pub keys: Option<DeviceKeys>,
}

/// The first key seals, all of them open.
pub struct Sealer {
    keys: Vec<XChaCha20Poly1305>,
}

impl Sealer {
    /// Panics without a key.
    pub fn new(keys: &[[u8; 32]]) -> Self {
        assert!(!keys.is_empty(), "no sealing key");
        Self {
            keys: keys
                .iter()
                .map(|key| XChaCha20Poly1305::new(key.into()))
                .collect(),
        }
    }

    pub fn seal(&self, subscription: &Subscription) -> anyhow::Result<String> {
        let mut nonce = [0; NONCE];
        getrandom::fill(&mut nonce)?;
        let plaintext = match subscription {
            Subscription::WebPush(to) => [
                [WEB_PUSH].as_slice(),
                &to.keys.p256dh,
                &to.keys.auth,
                to.endpoint.as_bytes(),
            ]
            .concat(),
            Subscription::Apns(to) => {
                anyhow::ensure!(
                    to.token.len() <= MAX_DEVICE_TOKEN && to.topic.len() <= MAX_TOPIC,
                    "device token or topic too long"
                );
                let start = match &to.keys {
                    Some(keys) => [[ENCRYPTED_APNS].as_slice(), &keys.p256dh, &keys.auth].concat(),
                    None => vec![APNS],
                };
                [
                    start.as_slice(),
                    &[u8::from(to.sandbox), to.token.len() as u8],
                    &to.token,
                    to.topic.as_bytes(),
                ]
                .concat()
            }
        };
        let sealed = self.keys[0]
            .encrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: &plaintext,
                    aad: &[VERSION],
                },
            )
            .map_err(|_| anyhow::anyhow!("sealing failed"))?;
        Ok(BASE64_URL_SAFE_NO_PAD.encode([[VERSION].as_slice(), &nonce, &sealed].concat()))
    }

    /// None for a token this server did not make.
    pub fn open(&self, token: &str) -> Option<Subscription> {
        if token.len() > MAX_TOKEN {
            return None;
        }
        let bytes = BASE64_URL_SAFE_NO_PAD.decode(token).ok()?;
        let (version, rest) = bytes.split_first()?;
        let (nonce, sealed) = rest.split_first_chunk::<NONCE>()?;
        if *version != VERSION {
            return None;
        }
        let payload = || Payload {
            msg: sealed,
            aad: &[VERSION],
        };
        let plaintext = self
            .keys
            .iter()
            .find_map(|key| key.decrypt(&XNonce::from(*nonce), payload()).ok())?;

        match plaintext.split_first()? {
            (&WEB_PUSH, rest) => {
                let (keys, endpoint) = DeviceKeys::split_from(rest)?;
                Some(Subscription::WebPush(WebPush {
                    endpoint: str::from_utf8(endpoint).ok()?.into(),
                    keys,
                }))
            }
            (&APNS, rest) => open_apns(None, rest),
            (&ENCRYPTED_APNS, rest) => {
                let (keys, rest) = DeviceKeys::split_from(rest)?;
                open_apns(Some(keys), rest)
            }
            _ => None,
        }
    }
}

fn open_apns(keys: Option<DeviceKeys>, bytes: &[u8]) -> Option<Subscription> {
    let ([sandbox, size], rest) = bytes.split_first_chunk::<2>()?;
    let (token, topic) = rest.split_at_checked(usize::from(*size))?;
    Some(Subscription::Apns(Apns {
        token: token.to_vec(),
        topic: str::from_utf8(topic).ok()?.into(),
        sandbox: *sandbox == 1,
        keys,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEYS: DeviceKeys = DeviceKeys {
        p256dh: [4; 65],
        auth: [9; 16],
    };

    fn subscription(endpoint: String) -> Subscription {
        Subscription::WebPush(WebPush {
            endpoint,
            keys: KEYS,
        })
    }

    fn apple(topic: &str, keys: Option<DeviceKeys>) -> Subscription {
        Subscription::Apns(Apns {
            token: vec![0xab; 32],
            topic: topic.into(),
            sandbox: true,
            keys,
        })
    }

    #[test]
    fn opens_what_it_sealed() {
        let sealer = Sealer::new(&[[1; 32]]);
        let subscription = subscription("https://ntfy.sh/upAbCdEf?up=1".into());
        let token = sealer.seal(&subscription).unwrap();
        assert_eq!(sealer.open(&token), Some(subscription.clone()));
        assert_ne!(
            sealer.seal(&subscription).unwrap(),
            token,
            "two tokens of a device do not look alike"
        );
    }

    #[test]
    fn opens_what_it_sealed_for_an_apple_device() {
        let sealer = Sealer::new(&[[1; 32]]);
        for keys in [None, Some(KEYS)] {
            let subscription = apple("com.example.app", keys);
            let token = sealer.seal(&subscription).unwrap();
            assert_eq!(sealer.open(&token), Some(subscription));
        }

        let longest = Subscription::Apns(Apns {
            token: vec![1; MAX_DEVICE_TOKEN],
            topic: "a".repeat(MAX_TOPIC),
            sandbox: false,
            keys: Some(KEYS),
        });
        let token = sealer.seal(&longest).unwrap();
        assert!(token.len() <= MAX_TOKEN);
        assert_eq!(sealer.open(&token), Some(longest));
        let too_long = apple(&"a".repeat(MAX_TOPIC + 1), None);
        assert!(sealer.seal(&too_long).is_err());
    }

    #[test]
    fn opens_an_apple_token_made_before_there_were_keys() {
        let plaintext = [[2, 1, 32].as_slice(), &[0xab; 32], b"com.example.app"].concat();
        let sealed = XChaCha20Poly1305::new(&[1; 32].into())
            .encrypt(
                &XNonce::from([5; NONCE]),
                Payload {
                    msg: &plaintext,
                    aad: &[1],
                },
            )
            .unwrap();
        let token = BASE64_URL_SAFE_NO_PAD.encode([[1].as_slice(), &[5; NONCE], &sealed].concat());
        assert_eq!(
            Sealer::new(&[[1; 32]]).open(&token),
            Some(apple("com.example.app", None))
        );
    }

    #[test]
    fn the_longest_token_is_as_long_as_the_spec_says() {
        let token = Sealer::new(&[[1; 32]])
            .seal(&subscription("a".repeat(MAX_ENDPOINT)))
            .unwrap();
        assert_eq!(token.len(), MAX_TOKEN);
    }

    #[test]
    fn an_older_key_still_opens() {
        let token = Sealer::new(&[[1; 32]])
            .seal(&subscription("https://a.example".into()))
            .unwrap();
        assert!(Sealer::new(&[[2; 32], [1; 32]]).open(&token).is_some());
        assert!(Sealer::new(&[[2; 32]]).open(&token).is_none());
    }

    #[test]
    fn refuses_what_was_changed() {
        let sealer = Sealer::new(&[[1; 32]]);
        let token = sealer
            .seal(&subscription("https://a.example".into()))
            .unwrap();
        let mut bytes = BASE64_URL_SAFE_NO_PAD.decode(&token).unwrap();
        for at in [0, 1, NONCE + 1, bytes.len() - 1] {
            bytes[at] ^= 1;
            assert!(
                sealer
                    .open(&BASE64_URL_SAFE_NO_PAD.encode(&bytes))
                    .is_none()
            );
            bytes[at] ^= 1;
        }
        for token in ["", "AQ", "not base64!", &"A".repeat(2000)] {
            assert!(sealer.open(token).is_none());
        }
    }
}
