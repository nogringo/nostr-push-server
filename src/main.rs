use std::io::Write;
use std::path::PathBuf;

use anyhow::Context;
use clap::{Parser, Subcommand};
use nostr_push_server::config::{Config, KeysFile};
use nostr_push_server::delivery::Timings;
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(
    version,
    about = "Turns the NIP-9a webhooks of Nostr relays into Web Push and UnifiedPush messages"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run the server.
    Run {
        #[arg(short, long, default_value = "config.toml")]
        config: PathBuf,
    },
    /// Check the configuration and the keys, then exit.
    CheckConfig {
        #[arg(short, long, default_value = "config.toml")]
        config: PathBuf,
    },
    /// Write a new keys file (mode 600) and print the VAPID public key.
    Keygen {
        #[arg(long)]
        out: PathBuf,
    },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    match Cli::parse().command {
        Command::Run { config } => run(Config::load(&config)?).await,
        Command::CheckConfig { config } => {
            let config = Config::load(&config)?;
            let keys = config.keys()?;
            keys.sealing_keys()?;
            if let Some(apns) = &config.apns {
                apns.key()?;
                apns.sandbox_key()?;
            }
            println!(
                "configuration ok, VAPID public key {}",
                keys.vapid(&config.contact)?.public_key()
            );
            Ok(())
        }
        Command::Keygen { out } => keygen(out),
    }
}

async fn run(config: Config) -> anyhow::Result<()> {
    let keys = config.keys()?;
    let public_url = config.public_url.clone();
    let (addr, server) =
        nostr_push_server::serve(config, keys, Timings::default(), shutdown_signal()).await?;
    tracing::info!("listening on {addr} for {public_url}");
    server.await?;
    tracing::info!("stopped");
    Ok(())
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("cannot listen for SIGTERM");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
        }
    }
    #[cfg(not(unix))]
    let _ = tokio::signal::ctrl_c().await;
}

fn keygen(out: PathBuf) -> anyhow::Result<()> {
    let keys = KeysFile::generate()?;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options
        .open(&out)
        .with_context(|| format!("cannot create {}", out.display()))?;
    file.write_all(toml::to_string(&keys)?.as_bytes())?;
    println!("{}", keys.vapid("mailto:nobody@example.com")?.public_key());
    Ok(())
}
