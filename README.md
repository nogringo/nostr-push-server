# Nostr push server

Wakes a phone or a browser when something arrives for it on a Nostr relay. It stands between the two: relays call it through the webhooks of [NIP-9a](https://github.com/nostr-protocol/nips/pull/2194), and it sends what they give it as Web Push messages, which [UnifiedPush](https://unifiedpush.org) distributors and browsers understand. No Firebase account, no Google service. An operator who holds the key of an iOS or macOS app can also reach it through Apple.

It never connects to a relay and knows no Nostr account. The app subscribes on its relays itself, with a callback this server gave it.

## Highlights

- **Nothing to store.** No database and no accounts. A callback holds the subscription it serves, sealed with the key of the server. A restart loses the messages that wait for another attempt, and nothing else.
- **Works with any NIP-9a relay and any app.** The server is not told which app, account or kind of event a callback is for.
- **The event comes with the push.** When it fits (nearly 4 KB), the app shows the notification without opening a connection. When it does not, the push names the event and its relay.
- **Quiet.** An event announced by several relays wakes the device once. In a flood, the device gets 20 messages, then is told once a minute to read its relays.
- **Encrypted to the device.** Push services and distributors see sizes and times, not contents (RFC 8291). So does Apple when the app gives keys, which are optional there.
- **Easy to host.** One static binary or a small distroless image (amd64 and arm64), and one keys file.

## Using it from an app

1. **Get an endpoint.** Fetch `GET /v1/info`, which answers `{"vapid": "<public key>"}`, and give that key to the UnifiedPush distributor or to `pushManager.subscribe`. You get an endpoint, a `p256dh` key and an `auth` secret.
2. **Ask for a callback.** Send them:

   ```http
   POST /v1/subscriptions
   Content-Type: application/json

   {"endpoint": "https://...", "p256dh": "<base64url>", "auth": "<base64url>"}
   ```

   The answer is `202` with no body. The callback arrives as a push: `{"callback": "https://push.example.com/n/<token>"}`. Only who receives the messages of an endpoint can have a callback for it, and an app that gets it knows that its push service works.
3. **Subscribe on your relays.** Publish a kind 30390 (NIP-9a) with that callback on each relay whose events you want. Publish it nowhere else: those relays show it to its author only, and anyone who has the callback can send messages to the device.
4. **Read the pushes.** Each one is a JSON object with one of these shapes:

   | Message | Meaning |
   | --- | --- |
   | `{"callback": "<url>"}` | The answer to a subscription. |
   | `{"event": {...}}` | The event, as the relay gave it. |
   | `{"id": "<id>", "relay": "<url>", "kind": 1059}` | An event that did not fit, or that the relay did not give. Fetch it there. `kind` is only there when the relay gave the event. |
   | `{"sync": true}` | Events were held back. Read your relays. |

   A push waits up to four weeks for a device that is away, and one minute when it is about an ephemeral event (kinds 20000 to 29999).

   The server does not check events. Check the id and the signature, and ignore what you did not subscribe to.

When the endpoint changes, ask for a new callback and replace your subscriptions.

### On an Apple device

Apple delivers only what the holder of the key of an app sends, so this works for the apps whose key the operator put in the `[apns]` section of the configuration. `GET /v1/info` lists their bundle ids under `apns`. A key that Apple made for one environment only refuses the other one (`BadEnvironmentKeyInToken`): give then the key of development builds as `sandbox_key_id` and `sandbox_key_file`.

1. **Ask for a callback** with the device token of the app, in hex, its bundle id, and whether it is a development build, which Apple reaches from its sandbox:

   ```http
   POST /v1/subscriptions
   Content-Type: application/json

   {"apns": "<device token>", "topic": "<bundle id>", "sandbox": false, "p256dh": "<base64url>", "auth": "<base64url>"}
   ```

   `p256dh` and `auth` are those of Web Push, made by the app: the public half of a P-256 key pair, uncompressed, and 16 random bytes. They go together and are optional. Without them, Apple reads the messages, and with them only the app does. Keep the private key and `auth` in a keychain the notification service extension shares, readable while the device is locked.

2. **The callback comes in the answer**, `200` with `{"callback": "<url>"}`. Unlike Web Push, it does not go through the device: a device token only ever leads to Apple, and iOS may hold a background notification for long, or drop it.
3. **The other messages come as alerts.** For an app that gave keys, next to `aps` is only `encrypted`: in base64url without padding, the body a Web Push message would have (RFC 8291, `aes128gcm`), which opens to one of the objects of the table above. An event fits up to 2.8 KB then. For an app that gave none, the keys of that table are next to `aps`, in clear. The alert names a localization key, `NOSTR_EVENT` or `NOSTR_SYNC`, so the app gives the text the user sees in its `Localizable.strings`. It carries `mutable-content`: a notification service extension of the app opens and reads the event, and replaces the text, or shows that one when it cannot. A sync replaces the one before (`apns-collapse-id`).

An app that was removed, or a token Apple refuses, gets the relays the same `404` as a device gone from Web Push. The old ones go away on their own: the push service no longer knows the device, the server answers `404`, and NIP-9a relays delete the subscription.

## What relays get

| Answer | When |
| --- | --- |
| `200` | The push service has the message, or had it already from another relay. |
| `202` | Not delivered yet, or not at all: the push service is slow, fails or refuses the message, or the device got too many. The server tries again after 10 seconds, 1 minute and 5 minutes when that can help. |
| `400` | The body is not what NIP-9a says. |
| `404` | The callback is not valid, or the device is gone. Delete the subscription. |
| `503` | Too many messages wait on this server. |

The server answers within 5 seconds. `GET` with `?challenge=` echoes the challenge, as NIP-9a asks. Apps can use it too, from a web page included, to check that their callback is still valid.

## Running your own

### Docker Compose

[deploy/compose.yaml](deploy/compose.yaml) runs the server behind Caddy, which handles TLS:

1. Set your domain in `PUSH_SERVER_PUBLIC_URL` and `PUSH_DOMAIN`, and your address in `PUSH_SERVER_CONTACT`.
2. Create the keys: `docker compose run --rm nostr-push-server keygen --out /keys/keys.toml`.
3. Start it: `docker compose up -d`.

[deploy/README.md](deploy/README.md) also covers systemd, the keys and monitoring.

### From source

Requires Rust and a C compiler.

```sh
cargo build --release
cp config.example.toml config.toml   # set public_url and contact
./target/release/nostr-push-server keygen --out keys.toml
./target/release/nostr-push-server run
```

`check-config` checks the configuration and the keys without starting the server.

### Inside another program

The crate is also a library, for a relay or another server that wants to do push itself. `PushServer` is the server without a port:

```toml
[dependencies]
nostr-push-server = { git = "https://github.com/nogringo/nostr-push-server", tag = "v0.6.0" }
```

`PushServer::new` takes its settings and its keys. `router()` gives an axum router to nest where `public_url` says. A relay in the same program calls `token_of`, `is_valid` and `notify` in place of the HTTP requests of NIP-9a. [iolite-server](https://github.com/nogringo/iolite-server) uses it this way.

## Privacy

- **The server learns**, while it handles a message: the endpoint of the device, the address and URL of the relay, and the event when the relay gives it. It writes none of it to disk or to its log. In memory it keeps, per device, a hash of the endpoint and the ids of the events of the last 5 minutes, then forgets them. The addresses of the apps that subscribe are in memory too, for the limit of subscriptions.
- **The relay learns** that the subscription leads to this server, not the endpoint: the token is encrypted.
- **The push service learns** that this server sends messages to a device, their size, their time and how long to keep them, which is a minute for an ephemeral event. Apple also sees which app it is for, and whether it is about an event or a sync. It sees what the relay gave too when the app gave no keys: for a private message, a gift wrap, whose `p` tag names the account.

The server only calls endpoints on public addresses over https, checks the address it really connects to, and follows no redirect, so it cannot be used to reach the network it runs in. `allow_private_endpoints` lifts this for a push service of your own.

## Development

```sh
cargo test
```

The tests run the server against a push service on loopback and decrypt what the device gets.

## License

[MIT](LICENSE)
