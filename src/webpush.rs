//! Encryption (RFC 8291) and authorization (RFC 8292) of Web Push messages.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes128Gcm, Nonce};
use anyhow::{Context, anyhow};
use base64::Engine;
use base64::prelude::BASE64_URL_SAFE_NO_PAD;
use hkdf::Hkdf;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use p256::elliptic_curve::Generate;
use p256::{PublicKey, Sec1Point, SecretKey};
use sha2::Sha256;

use crate::token::DeviceKeys;

/// What the encryption adds to a message.
pub const OVERHEAD: usize = 103;
/// A push service has to take bodies of 4096 bytes.
pub const MAX_PLAINTEXT: usize = 4096 - OVERHEAD;
const RECORD_SIZE: u32 = 4096;
/// Ends the last record of RFC 8188.
const LAST_RECORD: u8 = 2;

/// RFC 8292 allows 24 hours at most.
const VAPID_LIFETIME: Duration = Duration::from_secs(12 * 3600);

/// The body of a push message only the device with these keys reads.
pub fn encrypt(keys: &DeviceKeys, plaintext: &[u8]) -> anyhow::Result<Vec<u8>> {
    let mut salt = [0; 16];
    getrandom::fill(&mut salt).context("no randomness")?;
    encrypt_with(&SecretKey::generate(), &salt, keys, plaintext)
}

fn encrypt_with(
    secret: &SecretKey,
    salt: &[u8; 16],
    DeviceKeys { p256dh, auth }: &DeviceKeys,
    plaintext: &[u8],
) -> anyhow::Result<Vec<u8>> {
    anyhow::ensure!(plaintext.len() <= MAX_PLAINTEXT, "message too large");
    let device = PublicKey::from_sec1_bytes(p256dh).context("invalid p256dh")?;
    let server = Sec1Point::from(secret.public_key());
    let shared = p256::ecdh::diffie_hellman(secret.to_nonzero_scalar(), device.as_affine());

    let info = [b"WebPush: info\0".as_slice(), p256dh, server.as_bytes()].concat();
    let ikm: [u8; 32] = derive(auth, shared.raw_secret_bytes(), &info)?;
    let key: [u8; 16] = derive(salt, &ikm, b"Content-Encoding: aes128gcm\0")?;
    let nonce: [u8; 12] = derive(salt, &ikm, b"Content-Encoding: nonce\0")?;

    let record = [plaintext, &[LAST_RECORD]].concat();
    let ciphertext = Aes128Gcm::new(&key.into())
        .encrypt(&Nonce::from(nonce), record.as_slice())
        .map_err(|_| anyhow!("encryption failed"))?;

    Ok([
        salt.as_slice(),
        &RECORD_SIZE.to_be_bytes(),
        &[65],
        server.as_bytes(),
        &ciphertext,
    ]
    .concat())
}

fn derive<const N: usize>(salt: &[u8], ikm: &[u8], info: &[u8]) -> anyhow::Result<[u8; N]> {
    let mut out = [0; N];
    Hkdf::<Sha256>::new(Some(salt), ikm)
        .expand(info, &mut out)
        .map_err(|_| anyhow!("key derivation failed"))?;
    Ok(out)
}

/// The key pair push services know this server by.
pub struct Vapid {
    key: SigningKey,
    contact: String,
}

impl Vapid {
    pub fn new(private_key: &[u8], contact: String) -> anyhow::Result<Self> {
        let key = SigningKey::from_slice(private_key).context("invalid VAPID private key")?;
        Ok(Self { key, contact })
    }

    /// What an app gives its distributor, in 87 characters.
    pub fn public_key(&self) -> String {
        BASE64_URL_SAFE_NO_PAD.encode(self.key.verifying_key().to_sec1_point(false).as_bytes())
    }

    /// The `Authorization` header for the push service at `origin`, and when it expires.
    pub fn authorize(&self, origin: &str, now: SystemTime) -> (String, SystemTime) {
        let expires = now + VAPID_LIFETIME;
        let exp = expires
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let claims = serde_json::json!({ "aud": origin, "exp": exp, "sub": self.contact });
        let token = format!(
            "{}.{}",
            BASE64_URL_SAFE_NO_PAD.encode(r#"{"typ":"JWT","alg":"ES256"}"#),
            BASE64_URL_SAFE_NO_PAD.encode(claims.to_string()),
        );
        let signature: Signature = self.key.sign(token.as_bytes());
        let signature = BASE64_URL_SAFE_NO_PAD.encode(signature.to_bytes());
        (
            format!("vapid t={token}.{signature}, k={}", self.public_key()),
            expires,
        )
    }
}

#[cfg(test)]
mod tests {
    use p256::ecdsa::VerifyingKey;
    use p256::ecdsa::signature::Verifier;

    use super::*;

    fn bytes<const N: usize>(text: &str) -> [u8; N] {
        BASE64_URL_SAFE_NO_PAD
            .decode(text)
            .unwrap()
            .try_into()
            .unwrap()
    }

    /// RFC 8291, appendix A.
    #[test]
    fn encrypts_the_example_of_the_rfc() {
        let secret =
            SecretKey::from_slice(&bytes::<32>("yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw"))
                .unwrap();
        let body = encrypt_with(
            &secret,
            &bytes("DGv6ra1nlYgDCS1FRnbzlw"),
            &DeviceKeys {
                p256dh: bytes("BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4"),
                auth: bytes("BTBZMqHH6r4Tts7J_aSIgg"),
            },
            b"When I grow up, I want to be a watermelon",
        )
        .unwrap();
        assert_eq!(
            BASE64_URL_SAFE_NO_PAD.encode(body),
            "DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A_yl95bQpu6cVPTpK4Mqgkf1CXztLVBSt2Ks3oZwbuwXPXLWyouBWLVWGNWQexSgSxsj_Qulcy4a-fN",
        );
    }

    #[test]
    fn the_largest_message_fills_the_body_of_a_push() {
        let device = Sec1Point::from(SecretKey::generate().public_key());
        let keys = DeviceKeys {
            p256dh: device.as_bytes().try_into().unwrap(),
            auth: [7; 16],
        };
        assert_eq!(encrypt(&keys, &[b'a'; MAX_PLAINTEXT]).unwrap().len(), 4096);
        assert!(encrypt(&keys, &[b'a'; MAX_PLAINTEXT + 1]).is_err());
    }

    #[test]
    fn signs_for_one_push_service() {
        let vapid = Vapid::new(
            &SecretKey::generate().to_bytes(),
            "mailto:me@example.com".into(),
        )
        .unwrap();
        assert_eq!(vapid.public_key().len(), 87);

        let now = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        let (header, expires) = vapid.authorize("https://push.example.com", now);
        assert_eq!(expires, now + VAPID_LIFETIME);

        let (token, key) = header
            .strip_prefix("vapid t=")
            .unwrap()
            .split_once(", k=")
            .unwrap();
        assert_eq!(key, vapid.public_key());
        let (signed, signature) = token.rsplit_once('.').unwrap();
        let claims = BASE64_URL_SAFE_NO_PAD
            .decode(signed.split_once('.').unwrap().1)
            .unwrap();
        let claims: serde_json::Value = serde_json::from_slice(&claims).unwrap();
        assert_eq!(claims["aud"], "https://push.example.com");
        assert_eq!(claims["exp"], 1_800_043_200);
        assert_eq!(claims["sub"], "mailto:me@example.com");

        let signature = Signature::from_slice(&bytes::<64>(signature)).unwrap();
        VerifyingKey::from_sec1_bytes(&bytes::<65>(key))
            .unwrap()
            .verify(signed.as_bytes(), &signature)
            .unwrap();
    }
}
