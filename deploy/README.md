# Deploying the push server

Two ways to run it: Docker Compose (the server and Caddy), or the binary under systemd behind Caddy. In both cases Caddy handles TLS. The server needs a domain that the relays can reach, and a way out to the push services.

## Docker Compose

1. In `compose.yaml`, set your domain in `PUSH_SERVER_PUBLIC_URL` and `PUSH_DOMAIN`, and your address in `PUSH_SERVER_CONTACT`.
2. Create the keys: `docker compose run --rm nostr-push-server keygen --out /keys/keys.toml`. The command prints the VAPID public key, which apps also find at `/v1/info`.
3. Start everything: `docker compose up -d`.

To update, run `docker compose pull && docker compose up -d`.

The image is built for `linux/amd64` and `linux/arm64`. `latest` and `X.Y.Z` follow the `vX.Y.Z` release tags, `main` follows the `main` branch, and `sha-<commit>` pins a single build. To build from source instead, replace `image:` with `build: ..` in `compose.yaml`.

The image runs as a non-root user on a distroless base. The main settings come from `PUSH_SERVER_*` variables, listed at the top of `config.example.toml` in the repository root. For the others, mount your own file at `/etc/nostr-push-server/config.toml`.

## systemd

1. Build the binary (`cargo build --release`, which needs a C compiler) and copy `target/release/nostr-push-server` to `/usr/local/bin/`.
2. Copy `systemd.toml` to `/etc/nostr-push-server/config.toml` and edit it.
3. Create the keys: `sudo nostr-push-server keygen --out /etc/nostr-push-server/keys.toml`. They stay owned by root: systemd hands them to the service through `LoadCredential`.
4. Copy `nostr-push-server.service` to `/etc/systemd/system/`, then run `sudo systemctl enable --now nostr-push-server`.
5. Put Caddy in front with `Caddyfile` and your domain (`PUSH_DOMAIN`).

## Keys

The keys file is the only thing to back up. Every callback holds its subscription, sealed with the sealing key: without that key, the server answers `404` to the relays, which delete their subscriptions, and each app has to subscribe again. With that key, and a callback, one can read where a device gets its messages.

To replace the sealing key, put a new one (32 random bytes in base64url, as in `openssl rand 32 | basenc --base64url | tr -d =`) first in `sealing_keys` and leave the old one after it. New callbacks use the first, and the old ones still work. Remove the old one once the apps have renewed their subscriptions.

A new VAPID key breaks the devices whose push service ties an endpoint to the key it was made with. Do not replace it without a reason.

## Monitoring

- `GET /healthz` answers 200 while the server runs.
- `GET /metrics` serves Prometheus metrics once `metrics_token` (or `PUSH_SERVER_METRICS_TOKEN`) is set. Give Prometheus the token with `authorization: { credentials: <token> }`. The counts are for the whole server, never for a device.
- The log names a push service that refuses messages, by its host and the status only.
