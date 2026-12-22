use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, ensure};
use base64::Engine;
use base64::prelude::BASE64_URL_SAFE_NO_PAD;
use reqwest::Url;
use serde::{Deserialize, Serialize};

use crate::apns::ApnsKey;
use crate::limits::Rate;
use crate::token::MAX_TOPIC;
use crate::webpush::Vapid;

/// With `/n/` and the longest token, a callback stays under the 1024 characters a relay accepts in a tag.
const MAX_PUBLIC_URL: usize = 150;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub listen: SocketAddr,
    /// What relays and apps call.
    pub public_url: String,
    /// `mailto:` or `https:`, for the operators of push services (RFC 8292).
    pub contact: String,
    #[serde(default)]
    pub keys_file: Option<PathBuf>,
    #[serde(default)]
    pub trust_proxy_headers: bool,
    /// Also takes endpoints in `http` and on private addresses.
    #[serde(default)]
    pub allow_private_endpoints: bool,
    /// Bearer token for `/metrics`. Without one, `/metrics` is not served.
    #[serde(default)]
    pub metrics_token: Option<String>,
    #[serde(default)]
    pub limits: Limits,
    /// Apple devices, for the apps whose key the operator holds.
    #[serde(default)]
    pub apns: Option<ApnsSettings>,
}

/// Apple delivers only what the holder of the key of an app sends to it.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApnsSettings {
    /// The 10 characters Apple names the team by.
    pub team_id: String,
    pub key_id: String,
    /// The `.p8` file Apple gives once, for the key `key_id`.
    pub key_file: PathBuf,
    /// For development builds, when the key above serves only production.
    #[serde(default)]
    pub sandbox_key_id: Option<String>,
    #[serde(default)]
    pub sandbox_key_file: Option<PathBuf>,
    /// The bundle ids of the apps this server sends to.
    pub topics: Vec<String>,
    #[serde(default = "apple_production")]
    pub production_url: String,
    /// Where development builds get their notifications.
    #[serde(default = "apple_sandbox")]
    pub sandbox_url: String,
}

fn apple_production() -> String {
    "https://api.push.apple.com".into()
}

fn apple_sandbox() -> String {
    "https://api.sandbox.push.apple.com".into()
}

impl ApnsSettings {
    pub fn key(&self) -> anyhow::Result<ApnsKey> {
        self.read_key(&self.key_id, &self.key_file)
    }

    pub fn sandbox_key(&self) -> anyhow::Result<Option<ApnsKey>> {
        match (&self.sandbox_key_id, &self.sandbox_key_file) {
            (Some(id), Some(file)) => self.read_key(id, file).map(Some),
            _ => Ok(None),
        }
    }

    fn read_key(&self, key_id: &str, file: &Path) -> anyhow::Result<ApnsKey> {
        warn_if_readable_by_others(file);
        let pem = std::fs::read_to_string(file)
            .with_context(|| format!("cannot read {}", file.display()))?;
        ApnsKey::from_pem(&self.team_id, key_id, &pem)
            .with_context(|| format!("invalid {}", file.display()))
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        let is_id = |id: &str| id.len() == 10 && id.bytes().all(|b| b.is_ascii_alphanumeric());
        ensure!(
            is_id(&self.team_id),
            "apns.team_id is not the 10 characters of a team"
        );
        ensure!(
            is_id(&self.key_id),
            "apns.key_id is not the 10 characters of a key"
        );
        ensure!(
            self.sandbox_key_id.is_some() == self.sandbox_key_file.is_some(),
            "apns.sandbox_key_id and apns.sandbox_key_file go together"
        );
        ensure!(
            self.sandbox_key_id.as_deref().is_none_or(is_id),
            "apns.sandbox_key_id is not the 10 characters of a key"
        );
        ensure!(!self.topics.is_empty(), "apns.topics names no app");
        ensure!(
            self.topics
                .iter()
                .all(|topic| !topic.is_empty() && topic.len() <= MAX_TOPIC),
            "a topic of apns.topics is empty or over {MAX_TOPIC} bytes"
        );
        for url in [&self.production_url, &self.sandbox_url] {
            Url::parse(url).with_context(|| format!("invalid APNs address: {url}"))?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Limits {
    /// Per address, or IPv6 /64 network.
    pub subscriptions_per_minute: u32,
    /// Messages a device gets at once, then one every `seconds_per_message`.
    pub burst: u32,
    pub seconds_per_message: u32,
    /// Messages being sent or waiting for another attempt.
    pub max_pending: usize,
    /// Requests at once to one push service.
    pub per_push_service: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            subscriptions_per_minute: 10,
            burst: 20,
            seconds_per_message: 15,
            max_pending: 10_000,
            per_push_service: 100,
        }
    }
}

impl Limits {
    pub fn message_rate(&self) -> Rate {
        Rate {
            capacity: self.burst,
            refill: Duration::from_secs(self.seconds_per_message.into()),
        }
    }
}

/// The file `keygen` writes. Losing it makes every app subscribe again.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeysFile {
    /// The first one seals the callbacks, all of them open.
    pub sealing_keys: Vec<String>,
    pub vapid_private_key: String,
}

impl KeysFile {
    pub fn generate() -> anyhow::Result<Self> {
        let random = || -> anyhow::Result<String> {
            let mut key = [0; 32];
            getrandom::fill(&mut key)?;
            Ok(BASE64_URL_SAFE_NO_PAD.encode(key))
        };
        loop {
            let keys = Self {
                sealing_keys: vec![random()?],
                vapid_private_key: random()?,
            };
            // nearly all 32 bytes are a P-256 key, not all
            if keys.vapid("mailto:nobody@example.com").is_ok() {
                return Ok(keys);
            }
        }
    }

    pub fn sealing_keys(&self) -> anyhow::Result<Vec<[u8; 32]>> {
        ensure!(!self.sealing_keys.is_empty(), "no sealing key");
        self.sealing_keys
            .iter()
            .map(|key| key_bytes(key).context("invalid sealing key"))
            .collect()
    }

    pub fn vapid(&self, contact: &str) -> anyhow::Result<Vapid> {
        Vapid::new(
            &key_bytes(&self.vapid_private_key).context("invalid VAPID private key")?,
            contact.into(),
        )
    }
}

fn key_bytes(text: &str) -> anyhow::Result<[u8; 32]> {
    let bytes = BASE64_URL_SAFE_NO_PAD.decode(text.trim().trim_end_matches('='))?;
    bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("a key has 32 bytes"))
}

/// What [`PushServer`](crate::PushServer) needs to know, wherever it runs.
#[derive(Debug, Clone)]
pub struct Settings {
    pub public_url: String,
    pub contact: String,
    pub trust_proxy_headers: bool,
    pub allow_private_endpoints: bool,
    pub metrics_token: Option<String>,
    pub limits: Limits,
    pub apns: Option<ApnsSettings>,
}

impl Settings {
    pub fn callback(&self, token: &str) -> String {
        format!("{}{token}", self.callback_prefix())
    }

    /// What every callback of this server starts with.
    pub fn callback_prefix(&self) -> String {
        format!("{}/n/", self.public_url.trim_end_matches('/'))
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        ensure!(
            !self.public_url.trim().is_empty(),
            "public_url is not set: put it in the config file or in PUSH_SERVER_PUBLIC_URL"
        );
        let url = Url::parse(&self.public_url)
            .with_context(|| format!("invalid public_url: {}", self.public_url))?;
        ensure!(
            url.scheme() == "https" || (url.scheme() == "http" && self.allow_private_endpoints),
            "public_url must be an https URL"
        );
        ensure!(
            url.query().is_none() && url.fragment().is_none(),
            "public_url has a query or a fragment"
        );
        ensure!(
            self.public_url.len() <= MAX_PUBLIC_URL,
            "public_url is over {MAX_PUBLIC_URL} characters"
        );
        ensure!(
            self.contact.starts_with("mailto:") || self.contact.starts_with("https://"),
            "contact must start with mailto: or https://. Set it in the config file or in PUSH_SERVER_CONTACT"
        );
        ensure!(
            self.metrics_token.as_ref().is_none_or(|t| t.len() >= 16),
            "metrics_token must have at least 16 characters"
        );
        let limits = &self.limits;
        ensure!(
            limits.subscriptions_per_minute > 0
                && limits.burst > 0
                && limits.seconds_per_message > 0
                && limits.max_pending > 0
                && limits.per_push_service > 0,
            "a limit cannot be 0"
        );
        if let Some(apns) = &self.apns {
            apns.validate()?;
        }
        Ok(())
    }

    /// The bundle ids of the apps this server reaches through Apple.
    pub fn apns_topics(&self) -> &[String] {
        self.apns.as_ref().map_or(&[], |apns| &apns.topics)
    }
}

impl Config {
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("cannot read {}", path.display()))?;
        let mut config: Config =
            toml::from_str(&text).with_context(|| format!("invalid {}", path.display()))?;
        config.apply_env()?;
        config.validate()?;
        Ok(config)
    }

    fn apply_env(&mut self) -> anyhow::Result<()> {
        if let Ok(listen) = std::env::var("PUSH_SERVER_LISTEN") {
            self.listen = listen.parse().context("invalid PUSH_SERVER_LISTEN")?;
        }
        if let Ok(url) = std::env::var("PUSH_SERVER_PUBLIC_URL") {
            self.public_url = url;
        }
        if let Ok(contact) = std::env::var("PUSH_SERVER_CONTACT") {
            self.contact = contact;
        }
        if let Ok(trust) = std::env::var("PUSH_SERVER_TRUST_PROXY_HEADERS") {
            self.trust_proxy_headers = trust
                .parse()
                .context("PUSH_SERVER_TRUST_PROXY_HEADERS must be true or false")?;
        }
        if let Ok(allow) = std::env::var("PUSH_SERVER_ALLOW_PRIVATE_ENDPOINTS") {
            self.allow_private_endpoints = allow
                .parse()
                .context("PUSH_SERVER_ALLOW_PRIVATE_ENDPOINTS must be true or false")?;
        }
        if let Ok(token) = std::env::var("PUSH_SERVER_METRICS_TOKEN") {
            self.metrics_token = Some(token).filter(|t| !t.is_empty());
        }
        Ok(())
    }

    pub fn settings(&self) -> Settings {
        Settings {
            public_url: self.public_url.clone(),
            contact: self.contact.clone(),
            trust_proxy_headers: self.trust_proxy_headers,
            allow_private_endpoints: self.allow_private_endpoints,
            metrics_token: self.metrics_token.clone(),
            limits: self.limits.clone(),
            apns: self.apns.clone(),
        }
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        self.settings().validate()
    }

    /// From the environment, or else from `keys_file`.
    pub fn keys(&self) -> anyhow::Result<KeysFile> {
        if let (Ok(sealing), Ok(vapid)) = (
            std::env::var("PUSH_SERVER_SEALING_KEYS"),
            std::env::var("PUSH_SERVER_VAPID_PRIVATE_KEY"),
        ) {
            let sealing_keys = sealing
                .split(',')
                .map(str::trim)
                .filter(|k| !k.is_empty())
                .map(String::from)
                .collect();
            return Ok(KeysFile {
                sealing_keys,
                vapid_private_key: vapid,
            });
        }
        let path = self.keys_file.as_ref().context(
            "no keys: set keys_file, or PUSH_SERVER_SEALING_KEYS and PUSH_SERVER_VAPID_PRIVATE_KEY",
        )?;
        warn_if_readable_by_others(path);
        let text = std::fs::read_to_string(path).with_context(|| {
            format!(
                "cannot read {}: create it with the keygen command",
                path.display()
            )
        })?;
        // the error of toml would show the line, and the key in it
        toml::from_str(&text).map_err(|_| anyhow::anyhow!("invalid {}", path.display()))
    }
}

#[cfg(unix)]
fn warn_if_readable_by_others(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    if let Ok(meta) = std::fs::metadata(path)
        && meta.permissions().mode() & 0o077 != 0
    {
        tracing::warn!(
            "{} is readable by other users, run chmod 600 on it",
            path.display()
        );
    }
}

#[cfg(not(unix))]
fn warn_if_readable_by_others(_path: &Path) {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::token::MAX_TOKEN;

    fn example() -> Config {
        toml::from_str(include_str!("../config.example.toml")).unwrap()
    }

    #[test]
    fn the_examples_are_valid() {
        example().validate().unwrap();
        let mut docker: Config = toml::from_str(include_str!("../deploy/docker.toml")).unwrap();
        assert!(
            docker.validate().is_err(),
            "the image must not run without a public url"
        );
        docker.public_url = "https://push.example.com".into();
        docker.contact = "mailto:me@example.com".into();
        docker.validate().unwrap();
        toml::from_str::<Config>(include_str!("../deploy/systemd.toml"))
            .unwrap()
            .validate()
            .unwrap();
    }

    #[test]
    fn refuses_what_would_not_work() {
        let refuses = |change: fn(&mut Config)| {
            let mut config = example();
            change(&mut config);
            config.validate().is_err()
        };
        assert!(refuses(|c| c.public_url = "http://push.example.com".into()));
        assert!(refuses(
            |c| c.public_url = "https://push.example.com/?a=1".into()
        ));
        assert!(refuses(
            |c| c.public_url = format!("https://{}.example", "a".repeat(150))
        ));
        assert!(refuses(|c| c.contact = "me@example.com".into()));
        assert!(refuses(|c| c.metrics_token = Some("short".into())));
        assert!(refuses(|c| c.limits.burst = 0));
        assert!(toml::from_str::<Config>("lisen = \"typo\"").is_err());
    }

    #[test]
    fn checks_what_apple_needs() {
        let apns = || ApnsSettings {
            team_id: "ABCDE12345".into(),
            key_id: "KEY1234567".into(),
            key_file: "apns.p8".into(),
            sandbox_key_id: None,
            sandbox_key_file: None,
            topics: vec!["com.example.app".into()],
            production_url: apple_production(),
            sandbox_url: apple_sandbox(),
        };
        apns().validate().unwrap();
        let refuses = |change: fn(&mut ApnsSettings)| {
            let mut apns = apns();
            change(&mut apns);
            apns.validate().is_err()
        };
        assert!(refuses(|a| a.team_id = "ABCDE".into()));
        assert!(refuses(|a| a.key_id = "KEY-234567".into()));
        assert!(refuses(|a| a.topics.clear()));
        assert!(refuses(|a| a.topics = vec![String::new()]));
        assert!(refuses(|a| a.sandbox_key_id = Some("KEY7654321".into())));
        assert!(refuses(|a| {
            a.sandbox_key_id = Some("KEY-654321".into());
            a.sandbox_key_file = Some("sandbox.p8".into());
        }));

        let config: Config = toml::from_str(&format!(
            "{}\n[apns]\nteam_id = \"ABCDE12345\"\nkey_id = \"KEY1234567\"\nkey_file = \"apns.p8\"\ntopics = [\"com.example.app\"]\n",
            include_str!("../config.example.toml")
        ))
        .unwrap();
        let settings = config.settings();
        assert_eq!(settings.apns_topics(), ["com.example.app"]);
        assert_eq!(
            settings.apns.unwrap().production_url,
            "https://api.push.apple.com"
        );
        assert!(example().settings().apns_topics().is_empty());
    }

    #[test]
    fn the_longest_callback_fits_in_a_tag() {
        let mut config = example();
        config.public_url = format!("https://{}/", "a".repeat(MAX_PUBLIC_URL - 9));
        config.validate().unwrap();
        assert!(config.settings().callback(&"t".repeat(MAX_TOKEN)).len() <= 1024);
        config.public_url = "https://push.example.com/".into();
        assert_eq!(
            config.settings().callback("t"),
            "https://push.example.com/n/t"
        );
    }

    #[test]
    fn generated_keys_are_read_back() {
        let text = toml::to_string(&KeysFile::generate().unwrap()).unwrap();
        let keys: KeysFile = toml::from_str(&text).unwrap();
        assert_eq!(keys.sealing_keys().unwrap().len(), 1);
        keys.vapid("mailto:me@example.com").unwrap();
    }
}
