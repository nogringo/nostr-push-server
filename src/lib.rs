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
use tokio::net::TcpListener;

use crate::config::{Config, KeysFile};
use crate::delivery::{Delivery, Timings};
use crate::http::AppState;
use crate::limits::{AddressLimiter, Rate};
use crate::sender::Sender;
use crate::token::Sealer;

const PRUNE_EVERY: Duration = Duration::from_secs(60);

/// Listens, then serves until `shutdown` is done. What waits for another attempt is lost then.
pub async fn serve(
    config: Config,
    keys: KeysFile,
    timings: Timings,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> anyhow::Result<(SocketAddr, impl Future<Output = std::io::Result<()>>)> {
    let limits = &config.limits;
    let sender = Sender::new(
        keys.vapid(&config.contact)?,
        config.allow_private_endpoints,
        limits.per_push_service,
        timings.attempt_timeout,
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

    let listener = TcpListener::bind(config.listen)
        .await
        .with_context(|| format!("cannot listen on {}", config.listen))?;
    let addr = listener.local_addr()?;
    let state = AppState {
        sealer: Sealer::new(&keys.sealing_keys()?),
        delivery,
        subscribers: AddressLimiter::new(Rate::per_minute(limits.subscriptions_per_minute)),
        config,
    };
    let app = http::router(Arc::new(state)).into_make_service_with_connect_info::<SocketAddr>();
    Ok((addr, async move {
        axum::serve(listener, app)
            .with_graceful_shutdown(shutdown)
            .await
    }))
}
