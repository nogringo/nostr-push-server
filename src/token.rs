//! The address relays call holds the subscription itself, sealed, so that nothing is stored here.

use base64::Engine;
use base64::prelude::BASE64_URL_SAFE_NO_PAD;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};

/// Keeps the longest token at 847 characters: relays refuse a tag over 1024.
pub const MAX_ENDPOINT: usize = 512;
pub const MAX_TOKEN: usize = 847;

const VERSION: u8 = 1;
const WEB_PUSH: u8 = 1;
const NONCE: usize = 24;

/// Where an app gets its push messages, and the keys it reads them with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Subscription {
    pub endpoint: String,
    pub p256dh: [u8; 65],
    pub auth: [u8; 16],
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
        let plaintext = [
            [WEB_PUSH].as_slice(),
            &subscription.p256dh,
            &subscription.auth,
            subscription.endpoint.as_bytes(),
        ]
        .concat();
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

        let (kind, rest) = plaintext.split_first()?;
        if *kind != WEB_PUSH {
            return None;
        }
        let (p256dh, rest) = rest.split_first_chunk::<65>()?;
        let (auth, endpoint) = rest.split_first_chunk::<16>()?;
        Some(Subscription {
            endpoint: str::from_utf8(endpoint).ok()?.into(),
            p256dh: *p256dh,
            auth: *auth,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn subscription(endpoint: String) -> Subscription {
        Subscription {
            endpoint,
            p256dh: [4; 65],
            auth: [9; 16],
        }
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
