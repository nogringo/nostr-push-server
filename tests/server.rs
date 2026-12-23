mod common;

use std::time::{Duration, Instant};

use axum::http::StatusCode;
use common::{Device, Server, config, wrap};
use nostr_push_server::config::KeysFile;
use serde_json::{Value, json};

#[tokio::test]
async fn the_callback_comes_by_push_and_answers_challenges() {
    let server = Server::start(config()).await;
    let mut device = Device::start().await;

    let request = server
        .http
        .post(format!("{}/v1/subscriptions", server.url))
        .json(&device.subscription());
    let answer = request.send().await.unwrap();
    assert_eq!(answer.status(), StatusCode::ACCEPTED);
    assert_eq!(answer.headers()["access-control-allow-origin"], "*");
    assert_eq!(
        answer.text().await.unwrap(),
        "",
        "the answer must not give the callback away"
    );

    let received = device.next().await;
    let callback = received.message["callback"].as_str().unwrap();
    assert!(
        callback.starts_with("https://push.example.com/n/"),
        "{callback}"
    );
    let callback = server.local(callback);

    let challenge = server
        .http
        .get(format!("{callback}?challenge=a1%2Bb2"))
        .send()
        .await
        .unwrap();
    assert_eq!(challenge.status(), StatusCode::OK);
    assert!(
        challenge.headers()["content-type"]
            .to_str()
            .unwrap()
            .starts_with("text/plain")
    );
    assert_eq!(challenge.headers()["cache-control"], "no-store");
    assert_eq!(challenge.headers()["access-control-allow-origin"], "*");
    assert_eq!(challenge.text().await.unwrap(), "a1+b2");

    let status = |url: String| async {
        let answer = server.http.get(url).send().await.unwrap();
        assert_eq!(answer.headers()["access-control-allow-origin"], "*");
        answer.status()
    };
    assert_eq!(status(callback.clone()).await, StatusCode::BAD_REQUEST);
    assert_eq!(
        status(format!("{callback}?challenge={}", "a".repeat(257))).await,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        status(format!("{callback}?challenge=a&challenge=b")).await,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        status(format!("{}/n/abc?challenge=a", server.url)).await,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn an_event_reaches_the_device_as_it_came() {
    let server = Server::start(config()).await;
    let mut device = Device::start().await;
    let callback = server.callback_of(&mut device).await;

    let body = wrap(1, 1000);
    assert_eq!(server.notify(&callback, &body).await, StatusCode::OK);
    let received = device.next().await;
    assert_eq!(received.message, json!({ "event": body["event"] }));
    assert_eq!(received.headers["ttl"], "2419200");
    assert_eq!(received.headers["urgency"], "high");
    assert_eq!(received.headers["content-encoding"], "aes128gcm");
    assert!(received.headers.get("topic").is_none());

    let info = server
        .http
        .get(format!("{}/v1/info", server.url))
        .send()
        .await
        .unwrap();
    let vapid = info.json::<Value>().await.unwrap()["vapid"]
        .as_str()
        .unwrap()
        .to_string();
    let authorization = received.headers["authorization"].to_str().unwrap();
    assert!(
        authorization.starts_with("vapid t=") && authorization.ends_with(&format!(", k={vapid}"))
    );
}

#[tokio::test]
async fn a_large_event_is_only_named() {
    let server = Server::start(config()).await;
    let mut device = Device::start().await;
    let callback = server.callback_of(&mut device).await;
    let named =
        |id: u64| json!({ "id": format!("{id:064x}"), "relay": "wss://inbox.example.com/" });
    let named_wrap = |id: u64| {
        let mut message = named(id);
        message["kind"] = 1059.into();
        message
    };

    server.notify(&callback, &wrap(1, 4000)).await;
    assert_eq!(device.next().await.message, named_wrap(1));

    server.notify(&callback, &named(2)).await;
    assert_eq!(
        device.next().await.message,
        named(2),
        "the relay did not give the event"
    );

    device.answer_next(413);
    assert_eq!(
        server.notify(&callback, &wrap(3, 1000)).await,
        StatusCode::OK
    );
    assert!(device.next().await.message["event"].is_object());
    assert_eq!(
        device.next().await.message,
        named_wrap(3),
        "the push service takes less than others"
    );
}

#[tokio::test]
async fn an_event_from_two_relays_is_sent_once() {
    let server = Server::start(config()).await;
    let mut device = Device::start().await;
    let callback = server.callback_of(&mut device).await;
    let other_callback = server.callback_of(&mut device).await;
    assert_ne!(callback, other_callback);

    assert_eq!(server.notify(&callback, &wrap(1, 10)).await, StatusCode::OK);
    assert_eq!(
        server.notify(&other_callback, &wrap(1, 10)).await,
        StatusCode::OK
    );
    assert_eq!(device.drain(Duration::from_millis(200)).await.len(), 1);
}

#[tokio::test]
async fn a_flood_wakes_the_device_a_few_times() {
    let server = Server::start(config()).await;
    let mut device = Device::start().await;
    let callback = server.callback_of(&mut device).await;

    let mut statuses = Vec::new();
    for id in 0..200 {
        statuses.push(server.notify(&callback, &wrap(id, 10)).await);
    }
    assert!(statuses[..20].iter().all(|s| *s == StatusCode::OK));
    assert!(statuses[20..].iter().all(|s| *s == StatusCode::ACCEPTED));

    let messages = device.drain(Duration::from_secs(1)).await;
    let syncs = messages
        .iter()
        .filter(|m| **m == json!({ "sync": true }))
        .count();
    assert_eq!(messages.len() - syncs, 20);
    assert!((1..=3).contains(&syncs), "{syncs} syncs");
    assert_eq!(
        *messages.last().unwrap(),
        json!({ "sync": true }),
        "nothing is left behind"
    );
}

#[tokio::test]
async fn a_sync_replaces_the_one_before() {
    let mut config = config();
    config.limits.burst = 1;
    let server = Server::start(config).await;
    let mut device = Device::start().await;
    let callback = server.callback_of(&mut device).await;
    server.notify(&callback, &wrap(1, 10)).await;
    server.notify(&callback, &wrap(2, 10)).await;
    device.next().await;
    assert_eq!(device.next().await.headers["topic"], "sync");
}

#[tokio::test]
async fn a_device_that_left_answers_404_until_it_comes_back() {
    let server = Server::start(config()).await;
    let mut device = Device::start().await;
    let callback = server.callback_of(&mut device).await;

    device.answer_next(410);
    assert_eq!(
        server.notify(&callback, &wrap(1, 10)).await,
        StatusCode::NOT_FOUND
    );
    device.next().await;

    assert_eq!(
        server.notify(&callback, &wrap(2, 10)).await,
        StatusCode::NOT_FOUND
    );
    let challenge = server
        .http
        .get(format!("{callback}?challenge=a"))
        .send()
        .await
        .unwrap();
    assert_eq!(challenge.status(), StatusCode::NOT_FOUND);
    device.gets_nothing_for(Duration::from_millis(100)).await;

    server.callback_of(&mut device).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(server.notify(&callback, &wrap(3, 10)).await, StatusCode::OK);
}

#[tokio::test]
async fn tries_again_what_a_push_service_could_not_take() {
    let server = Server::start(config()).await;
    let mut device = Device::start().await;
    let callback = server.callback_of(&mut device).await;

    device.answer_next(503);
    device.answer_next(429);
    assert_eq!(
        server.notify(&callback, &wrap(1, 10)).await,
        StatusCode::ACCEPTED
    );
    let messages = device.drain(Duration::from_millis(600)).await;
    assert_eq!(messages.len(), 3, "two refusals, then the one it took");

    (0..10).for_each(|_| device.answer_next(500));
    assert_eq!(
        server.notify(&callback, &wrap(2, 10)).await,
        StatusCode::ACCEPTED
    );
    assert_eq!(
        device.drain(Duration::from_millis(800)).await.len(),
        4,
        "then it gives up"
    );
}

#[tokio::test]
async fn waits_as_long_as_the_push_service_asks() {
    let server = Server::start(config()).await;
    let mut device = Device::start().await;
    let callback = server.callback_of(&mut device).await;

    device.answer_after(429, Some("1"), Duration::ZERO);
    server.notify(&callback, &wrap(1, 10)).await;
    device.next().await;
    let start = Instant::now();
    device.next().await;
    assert!(start.elapsed() >= Duration::from_millis(900));
}

#[tokio::test]
async fn a_relay_does_not_wait_for_a_slow_push_service() {
    let server = Server::start(config()).await;
    let mut device = Device::start().await;
    let callback = server.callback_of(&mut device).await;

    device.answer_after(410, None, Duration::from_millis(800));
    let start = Instant::now();
    assert_eq!(
        server.notify(&callback, &wrap(1, 10)).await,
        StatusCode::ACCEPTED
    );
    assert!(start.elapsed() < Duration::from_millis(700));

    tokio::time::sleep(Duration::from_millis(600)).await;
    assert_eq!(
        server.notify(&callback, &wrap(2, 10)).await,
        StatusCode::NOT_FOUND,
        "it remembers the late answer"
    );
}

#[tokio::test]
async fn refuses_a_message_for_good_without_a_retry() {
    let server = Server::start(config()).await;
    let mut device = Device::start().await;
    let callback = server.callback_of(&mut device).await;

    device.answer_next(403);
    assert_eq!(
        server.notify(&callback, &wrap(1, 10)).await,
        StatusCode::ACCEPTED
    );
    device.next().await;
    device.gets_nothing_for(Duration::from_millis(300)).await;
}

#[tokio::test]
async fn refuses_what_nip_9a_does_not_say() {
    let server = Server::start(config()).await;
    let mut device = Device::start().await;
    let callback = server.callback_of(&mut device).await;

    let with = |key: &str, value: Value| {
        let mut body = wrap(1, 10);
        body[key] = value;
        body
    };
    for body in [
        json!({}),
        json!([]),
        with("id", json!("abc")),
        with("id", json!("f".repeat(64))),
        with("relay", json!("https://inbox.example.com")),
        with("relay", json!(format!("wss://{}", "a".repeat(600)))),
        with("event", json!("text")),
    ] {
        assert_eq!(
            server.notify(&callback, &body).await,
            StatusCode::BAD_REQUEST,
            "{body}"
        );
    }
    assert_eq!(
        server.notify(&callback, &wrap(1, 200_000)).await,
        StatusCode::PAYLOAD_TOO_LARGE
    );
    assert_eq!(
        server
            .notify(&format!("{}/n/abc", server.url), &wrap(1, 10))
            .await,
        StatusCode::NOT_FOUND
    );
    device.gets_nothing_for(Duration::from_millis(100)).await;
}

#[tokio::test]
async fn refuses_a_subscription_it_could_not_use() {
    let mut config = config();
    config.allow_private_endpoints = false;
    let server = Server::start(config).await;
    let device = Device::start().await;

    let with = |key: &str, value: &str| {
        let mut subscription = device.subscription();
        subscription["endpoint"] = json!("https://push.example.org/up");
        subscription[key] = json!(value);
        subscription
    };
    for subscription in [
        json!({}),
        device.subscription(),
        with("endpoint", "http://push.example.org/up"),
        with("endpoint", "https://127.0.0.1/up"),
        with(
            "endpoint",
            &format!("https://push.example.org/{}", "a".repeat(512)),
        ),
        with("p256dh", &"A".repeat(87)),
        with("p256dh", "abc"),
        with("auth", "abc"),
    ] {
        assert_eq!(
            server.subscribe(&subscription).await,
            StatusCode::BAD_REQUEST,
            "{subscription}"
        );
    }
}

#[tokio::test]
async fn a_name_that_leads_to_a_private_address_gets_no_connection() {
    for allow_private in [true, false] {
        let mut config = config();
        config.allow_private_endpoints = allow_private;
        let server = Server::start(config).await;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut subscription = Device::start().await.subscription();
        let port = listener.local_addr().unwrap().port();
        subscription["endpoint"] = json!(format!("https://localhost:{port}/up"));
        assert_eq!(
            server.subscribe(&subscription).await,
            StatusCode::ACCEPTED,
            "only the resolver can tell"
        );
        let connection = tokio::time::timeout(Duration::from_secs(1), listener.accept()).await;
        assert_eq!(connection.is_ok(), allow_private);
    }
}

#[tokio::test]
async fn limits_the_subscriptions_of_an_address() {
    let mut config = config();
    config.limits.subscriptions_per_minute = 3;
    let server = Server::start(config).await;
    let device = Device::start().await;
    for _ in 0..3 {
        assert_eq!(
            server.subscribe(&device.subscription()).await,
            StatusCode::ACCEPTED
        );
    }
    assert_eq!(
        server.subscribe(&device.subscription()).await,
        StatusCode::TOO_MANY_REQUESTS
    );
}

#[tokio::test]
async fn a_callback_outlives_a_restart_and_a_new_key() {
    let mut keys = KeysFile::generate().unwrap();
    let mut device = Device::start().await;
    let callback = {
        let server = Server::start_with(config(), &keys).await;
        server
            .callback_of(&mut device)
            .await
            .replace(&server.url, "https://push.example.com")
    };
    keys.sealing_keys
        .insert(0, KeysFile::generate().unwrap().sealing_keys.remove(0));
    let server = Server::start_with(config(), &keys).await;
    assert_eq!(
        server.notify(&server.local(&callback), &wrap(1, 10)).await,
        StatusCode::OK
    );
}

#[tokio::test]
async fn refuses_more_when_too_many_wait() {
    let mut config = config();
    config.limits.max_pending = 1;
    let server = Server::start(config).await;
    let mut device = Device::start().await;
    let callback = server.callback_of(&mut device).await;
    tokio::time::sleep(Duration::from_millis(50)).await;

    device.answer_after(201, None, Duration::from_millis(1000));
    assert_eq!(
        server.notify(&callback, &wrap(1, 10)).await,
        StatusCode::ACCEPTED
    );
    assert_eq!(
        server.notify(&callback, &wrap(1, 10)).await,
        StatusCode::OK,
        "a duplicate needs no room"
    );
    assert_eq!(
        server.notify(&callback, &wrap(2, 10)).await,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(
        server.subscribe(&device.subscription()).await,
        StatusCode::SERVICE_UNAVAILABLE
    );

    device.drain(Duration::from_millis(1000)).await;
    assert_eq!(
        server.notify(&callback, &wrap(2, 10)).await,
        StatusCode::OK,
        "the relay tries again"
    );
    assert_eq!(
        device.next().await.message["event"]["id"],
        wrap(2, 10)["id"]
    );
}

#[tokio::test]
async fn serves_metrics_to_who_has_the_token() {
    let mut config = config();
    config.metrics_token = Some("0123456789abcdef".into());
    let server = Server::start(config).await;
    let mut device = Device::start().await;
    let callback = server.callback_of(&mut device).await;
    server.notify(&callback, &wrap(1, 10)).await;

    let url = format!("{}/metrics", server.url);
    assert_eq!(
        server.http.get(&url).send().await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );
    let text = server
        .http
        .get(&url)
        .bearer_auth("0123456789abcdef")
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(text.contains("push_server_events_total 1\n"), "{text}");
    assert!(text.contains("push_server_sent_total 2\n"), "{text}");
    assert!(!text.contains(&device.endpoint));
}
