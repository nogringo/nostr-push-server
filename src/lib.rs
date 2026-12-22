pub mod apns;
pub mod config;
pub mod delivery;
pub mod endpoint;
pub mod http;
pub mod limits;
pub mod message;
pub mod metrics;
pub mod sender;
pub mod token;
pub mod webpush;

use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Context;
use axum::Router;
use serde_json::value::RawValue;
use tokio::net::TcpListener;

use crate::apns::ApnsSender;
use crate::config::{Config, KeysFile, Settings};
use crate::delivery::{Answer, Delivery, Failing, Timings};
use crate::http::AppState;
use crate::limits::{AddressLimiter, Rate};
use crate::message::Message;
use crate::sender::Sender;
use crate::token::Sealer;

const PRUNE_EVERY: Duration = Duration::from_secs(60);

/// The server without a port, to run alone or inside another program.
#[derive(Clone)]
pub struct PushServer {
    state: Arc<AppState>,
}

impl PushServer {
    /// Runs inside a Tokio runtime, where it starts a task that ends with the last clone.
    pub fn new(settings: Settings, keys: &KeysFile, timings: Timings) -> anyhow::Result<Self> {
        settings.validate()?;
        let limits = &settings.limits;
        let apns = settings
            .apns
            .as_ref()
            .map(|apns| {
                let sender = ApnsSender::new(
                    apns.key()?,
                    &apns.production_url,
                    &apns.sandbox_url,
                    timings.attempt_timeout,
                )?;
                anyhow::Ok(match apns.sandbox_key()? {
                    Some(key) => sender.with_sandbox_key(key),
                    None => sender,
                })
            })
            .transpose()?;
        let sender = Sender::new(
            keys.vapid(&settings.contact)?,
            settings.allow_private_endpoints,
            limits.per_push_service,
            timings.attempt_timeout,
            apns,
        )?;
        let delivery = Delivery::new(sender, limits.message_rate(), limits.max_pending, timings);
        let pruned = Arc::downgrade(&delivery);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(PRUNE_EVERY).await;
                let Some(delivery) = pruned.upgrade() else {
                    return;
                };
                delivery.prune(Instant::now());
            }
        });
        let state = AppState {
            sealer: Sealer::new(&keys.sealing_keys()?),
            delivery,
            subscribers: AddressLimiter::new(Rate::per_minute(limits.subscriptions_per_minute)),
            settings,
        };
        Ok(Self {
            state: Arc::new(state),
        })
    }

    /// Serve it with `into_make_service_with_connect_info::<SocketAddr>()`, at `public_url`.
    pub fn router(&self) -> Router {
        http::router(self.state.clone())
    }

    /// The token of `callback`, when it is one of this server.
    pub fn token_of<'a>(&self, callback: &'a str) -> Option<&'a str> {
        callback.strip_prefix(&self.state.settings.callback_prefix())
    }

    /// What a challenge tells a relay: the callback leads to a device.
    pub fn is_valid(&self, token: &str) -> bool {
        self.state.is_valid(token)
    }

    /// The POST of a relay that runs in the same program, and so checked what it gives.
    pub async fn notify(
        &self,
        token: &str,
        id: String,
        relay: String,
        event: Option<Box<RawValue>>,
    ) -> Answer {
        let Some(to) = self.state.sealer.open(token) else {
            return Answer::Gone;
        };
        let message = Message::Event {
            id: id.clone(),
            relay,
            event,
        };
        self.state.delivery.push(to, id, message).await
    }

    /// The push services that fail now, for the operator.
    pub fn failing(&self) -> Vec<Failing> {
        self.state.delivery.failing()
    }

    /// Messages being sent or waiting for another attempt.
    pub fn pending(&self) -> usize {
        self.state.delivery.pending()
    }

    /// In the text format of Prometheus.
    pub fn metrics(&self) -> String {
        let delivery = &self.state.delivery;
        delivery.metrics.render(delivery.pending())
    }
}

/// Listens, then serves until `shutdown` is done. What waits for another attempt is lost then.
pub async fn serve(
    config: Config,
    keys: KeysFile,
    timings: Timings,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> anyhow::Result<(SocketAddr, impl Future<Output = std::io::Result<()>>)> {
    let server = PushServer::new(config.settings(), &keys, timings)?;
    let listener = TcpListener::bind(config.listen)
        .await
        .with_context(|| format!("cannot listen on {}", config.listen))?;
    let addr = listener.local_addr()?;
    let app = server
        .router()
        .into_make_service_with_connect_info::<SocketAddr>();
    Ok((addr, async move {
        axum::serve(listener, app)
            .with_graceful_shutdown(shutdown)
            .await
    }))
}
