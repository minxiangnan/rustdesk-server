use std::net::SocketAddr;
use std::process::Command;

use serde_json::{json, Value};

struct TestApi {
    base: String,
    dir: tempfile::TempDir,
    state: hbbs_api::AppState,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for TestApi {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn spawn(allow_register: bool) -> TestApi {
    spawn_with(allow_register, false).await
}

async fn spawn_with(allow_register: bool, trust_proxy: bool) -> TestApi {
    let dir = tempfile::tempdir().unwrap();
    let state = hbbs_api::AppState::open(dir.path(), allow_register, trust_proxy).unwrap();
    let app = hbbs_api::router(state.clone()).into_make_service_with_connect_info::<SocketAddr>();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    TestApi {
        base: format!("http://{addr}"),
        dir,
        state,
        task,
    }
}

fn client() -> reqwest::Client {
    reqwest::Client::new()
}

async fn register(api: &TestApi, username: &str, password: &str, id: &str, uuid: &str) -> reqwest::Response {
    client()
        .post(format!("{}/api/register", api.base))
        .json(&json!({
            "username": username,
            "password": password,
            "id": id,
            "uuid": uuid,
            "deviceInfo": {"os": "linux", "type": "client", "name": "box"}
        }))
        .send()
        .await
        .unwrap()
}

async fn login(
    api: &TestApi,
    username: &str,
    password: &str,
    id: &str,
    uuid: &str,
) -> reqwest::Response {
    client()
        .post(format!("{}/api/login", api.base))
        .json(&json!({
            "username": username,
            "password": password,
            "id": id,
            "uuid": uuid,
            "autoLogin": true,
            "type": "account",
            "deviceInfo": {"os": "windows", "type": "client", "name": "pc"}
        }))
        .send()
        .await
        .unwrap()
}

fn token_of(body: &Value) -> String {
    body["access_token"].as_str().unwrap().to_owned()
}

async fn authed(
    api: &TestApi,
    method: &str,
    path: &str,
    token: &str,
    body: Option<Value>,
) -> reqwest::Response {
    let request = match method {
        "GET" => client().get(format!("{}{path}", api.base)),
        "POST" => client().post(format!("{}{path}", api.base)),
        "PUT" => client().put(format!("{}{path}", api.base)),
        "DELETE" => client().delete(format!("{}{path}", api.base)),
        _ => panic!("method"),
    };
    let request = request.header("Authorization", format!("Bearer {token}"));
    let request = if let Some(body) = body {
        request.json(&body)
    } else {
        request
    };
    request.send().await.unwrap()
}

fn payload_of(token: &str) -> Value {
    let (payload, _) = token.split_once('.').unwrap();
    let bytes = base64::Engine::decode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        payload,
    )
    .unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

#[test]
fn argon2id_production_cost() {
    let params = hbbs_api::production_params().unwrap();
    assert_eq!(params.m_cost(), 19 * 1024);
    assert_eq!(params.t_cost(), 2);
    assert_eq!(params.p_cost(), 1);
}

#[tokio::test]
async fn first_user_is_admin_and_second_register_is_closed() {
    let api = spawn(false).await;
    let response = register(&api, "Alice", "password-1", "111", "uuid-alice").await;
    assert_eq!(response.status(), 200);
    let body: Value = response.json().await.unwrap();
    assert_eq!(body["type"], "access_token");
    assert!(body["access_token"].as_str().unwrap().len() > 20);
    assert_eq!(body["user"]["name"], "Alice");
    assert_eq!(body["user"]["is_admin"], true);
    assert!(!body["user"]["trust_pubkey"].as_str().unwrap().is_empty());

    let second = register(&api, "bob", "password-2", "222", "uuid-bob").await;
    assert_eq!(second.status(), 403);
    let body: Value = second.json().await.unwrap();
    assert_eq!(body["error"], "Registration is closed");
}

#[tokio::test]
async fn the_health_command_tells_a_running_api_from_a_dead_one() {
    let api = spawn(false).await;
    let listen = api.base.trim_start_matches("http://").to_owned();
    let healthy = tokio::task::spawn_blocking(move || hbbs_api::health_check(&listen))
        .await
        .unwrap();
    assert!(healthy.is_ok(), "{healthy:?}");
    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let dead = closed.local_addr().unwrap().to_string();
    drop(closed);
    let unhealthy = tokio::task::spawn_blocking(move || hbbs_api::health_check(&dead))
        .await
        .unwrap();
    assert!(unhealthy.is_err());
}

#[tokio::test]
async fn an_admin_frees_a_device_id_another_account_claimed() {
    let api = spawn(true).await;
    let admin: Value = register(&api, "alice", "password-1", "111", "uuid-alice")
        .await
        .json()
        .await
        .unwrap();
    let admin = token_of(&admin);
    // bob signs in first with the ID of a device he does not have.
    let bob: Value = register(&api, "bob", "password-1", "333", "uuid-fake")
        .await
        .json()
        .await
        .unwrap();
    let bob = token_of(&bob);
    let turned_away = login(&api, "alice", "password-1", "333", "uuid-real").await;
    assert_eq!(turned_away.status(), 409);

    let not_admin = authed(&api, "DELETE", "/api/console/devices/333", &bob, None).await;
    assert_eq!(not_admin.status(), 403);
    let deleted = authed(&api, "DELETE", "/api/console/devices/333", &admin, None).await;
    assert_eq!(deleted.status(), 200);
    let gone = authed(&api, "DELETE", "/api/console/devices/333", &admin, None).await;
    assert_eq!(gone.status(), 404);
    // bob's sign-in on that ID ended with it.
    let trust = authed(
        &api,
        "POST",
        "/api/account-trust/token",
        &bob,
        Some(json!({"peer_id": "111"})),
    )
    .await;
    assert_eq!(trust.status(), 401);
    let real = login(&api, "alice", "password-1", "333", "uuid-real").await;
    assert_eq!(real.status(), 200);
}

#[tokio::test]
async fn a_signed_in_device_is_given_the_servers_and_the_hbbs_key() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("id_ed25519.pub"), "hbbs-public-key=\n").unwrap();
    let state = hbbs_api::AppState::open(dir.path(), false, false)
        .unwrap()
        .with_rendezvous("rd.example.net", "rd.example.net:21117");
    let app = hbbs_api::router(state.clone()).into_make_service_with_connect_info::<SocketAddr>();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let api = TestApi {
        base: format!("http://{addr}"),
        dir,
        state,
        task,
    };

    let anonymous = client()
        .get(format!("{}/api/client-config", api.base))
        .send()
        .await
        .unwrap();
    assert_eq!(anonymous.status(), 401);

    register(&api, "alice", "password-1", "111", "uuid-alice").await;
    let signed_in: Value = login(&api, "alice", "password-1", "111", "uuid-alice")
        .await
        .json()
        .await
        .unwrap();
    let response = authed(&api, "GET", "/api/client-config", &token_of(&signed_in), None).await;
    assert_eq!(response.status(), 200);
    let config: Value = response.json().await.unwrap();
    assert_eq!(
        config,
        json!({
            "host": "rd.example.net",
            "relay": "rd.example.net:21117",
            "key": "hbbs-public-key="
        })
    );
}

#[tokio::test]
async fn wrong_password_matches_unknown_user_and_then_rate_limits() {
    let api = spawn(false).await;
    register(&api, "alice", "password-1", "111", "uuid-alice").await;
    let wrong = login(&api, "alice", "not-the-password", "111", "uuid-alice").await;
    let unknown = login(&api, "nobody", "not-the-password", "111", "uuid-other").await;
    assert_eq!(wrong.status(), 401);
    assert_eq!(unknown.status(), 401);
    let wrong: Value = wrong.json().await.unwrap();
    let unknown: Value = unknown.json().await.unwrap();
    assert_eq!(wrong["error"], unknown["error"]);

    for _ in 0..7 {
        let response = login(&api, "nobody", "not-the-password", "111", "uuid-other").await;
        assert_eq!(response.status(), 401);
    }
    let limited = login(&api, "nobody", "not-the-password", "111", "uuid-other").await;
    assert_eq!(limited.status(), 429);
    let body: Value = limited.json().await.unwrap();
    assert_eq!(body["error"], "Too many attempts");

    let ok = login(&api, "alice", "password-1", "111", "uuid-alice").await;
    assert_eq!(ok.status(), 200);
}

#[tokio::test]
async fn login_limit_follows_the_account_and_the_connecting_address() {
    let api = spawn(false).await;
    register(&api, "alice", "password-1", "111", "uuid-alice").await;
    for i in 0..8 {
        let name = if i % 2 == 0 { "Alice" } else { "ALICE" };
        let response = login(&api, name, "not-the-password", "111", "uuid-alice").await;
        assert_eq!(response.status(), 401);
    }
    let mixed = login(&api, "alice", "not-the-password", "111", "uuid-alice").await;
    assert_eq!(mixed.status(), 429);
    let spoofed = client()
        .post(format!("{}/api/login", api.base))
        .header("X-Forwarded-For", "203.0.113.9")
        .json(&json!({
            "username": "alice",
            "password": "not-the-password",
            "id": "111",
            "uuid": "uuid-alice"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(spoofed.status(), 429);

    let proxied = spawn_with(true, true).await;
    register(&proxied, "alice", "password-1", "111", "uuid-alice").await;
    let fail = |forwarded: &'static str| {
        let base = proxied.base.clone();
        async move {
            client()
                .post(format!("{base}/api/login"))
                .header("X-Forwarded-For", forwarded)
                .json(&json!({
                    "username": "alice",
                    "password": "not-the-password",
                    "id": "111",
                    "uuid": "uuid-alice"
                }))
                .send()
                .await
                .unwrap()
        }
    };
    for _ in 0..8 {
        let response = fail("198.51.100.9, 203.0.113.8").await;
        assert_eq!(response.status(), 401);
    }
    let same_hop = fail("198.51.100.1, 203.0.113.8").await;
    assert_eq!(same_hop.status(), 429);
    let other_hop = fail("203.0.113.8, 198.51.100.20").await;
    assert_eq!(other_hop.status(), 401);
}

#[tokio::test]
async fn current_user_peers_and_legacy_address_book() {
    let api = spawn(true).await;
    let alice = register(&api, "alice", "password-1", "111", "uuid-alice").await;
    let alice: Value = alice.json().await.unwrap();
    let token = token_of(&alice);
    let missing = authed(&api, "POST", "/api/currentUser", "", Some(json!({"id": "111", "uuid": "uuid-alice"}))).await;
    assert_eq!(missing.status(), 401);

    let current = authed(&api, "POST", "/api/currentUser", &token, Some(json!({"id": "111", "uuid": "uuid-alice"}))).await;
    assert_eq!(current.status(), 200);
    let current: Value = current.json().await.unwrap();
    assert_eq!(current["trust_pubkey"], alice["user"]["trust_pubkey"]);

    let bob = register(&api, "bob", "password-2", "222", "uuid-bob").await;
    assert_eq!(bob.status(), 200);

    let users = authed(&api, "GET", "/api/users?current=1&pageSize=100&accessible=&status=1", &token, None).await;
    assert_eq!(users.status(), 200);
    let users: Value = users.json().await.unwrap();
    assert_eq!(users["total"], 1);
    assert_eq!(users["data"][0]["name"], "alice");
    assert!(users["data"].as_array().unwrap().iter().all(|user| user["name"] != "bob"));

    let peers = authed(&api, "GET", "/api/peers?current=1&pageSize=100&accessible=&status=1", &token, None).await;
    let peers: Value = peers.json().await.unwrap();
    assert_eq!(peers["total"], 1);
    assert_eq!(peers["data"][0]["id"], "111");
    assert_eq!(peers["data"][0]["status"], 1);
    assert_eq!(peers["data"][0]["user"], "alice");
    assert_eq!(peers["data"][0]["info"]["device_name"], "box");
    assert_eq!(peers["data"][0]["info"]["os"], "linux");

    let heartbeat = client()
        .post(format!("{}/api/heartbeat", api.base))
        .json(&json!({"id": "999", "uuid": "nope", "ver": 1}))
        .send()
        .await
        .unwrap();
    assert_eq!(heartbeat.status(), 200);
    let peers = authed(&api, "GET", "/api/peers?current=1&pageSize=100", &token, None).await;
    let peers: Value = peers.json().await.unwrap();
    assert_eq!(peers["total"], 1);

    let missing = client()
        .post(format!("{}/api/sysinfo", api.base))
        .json(&json!({"id": "999", "uuid": "nope", "hostname": "ghost"}))
        .send()
        .await
        .unwrap();
    assert_eq!(missing.text().await.unwrap(), "NOT_BOUND");
    let wrong_uuid = client()
        .post(format!("{}/api/sysinfo", api.base))
        .json(&json!({"id": "111", "uuid": "other", "hostname": "no"}))
        .send()
        .await
        .unwrap();
    assert_eq!(wrong_uuid.text().await.unwrap(), "NOT_BOUND");
    let updated = client()
        .post(format!("{}/api/sysinfo", api.base))
        .json(&json!({"id": "111", "uuid": "uuid-alice", "hostname": "office", "os": "Ubuntu / 22.04"}))
        .send()
        .await
        .unwrap();
    assert_eq!(updated.text().await.unwrap(), "SYSINFO_UPDATED");
    let peers = authed(&api, "GET", "/api/peers?current=1&pageSize=100", &token, None).await;
    let peers: Value = peers.json().await.unwrap();
    assert_eq!(peers["data"][0]["info"]["device_name"], "office");
    assert_eq!(peers["data"][0]["info"]["os"], "linux");

    let personal = authed(&api, "POST", "/api/ab/personal", &token, Some(json!({}))).await;
    assert_eq!(personal.status(), 200);
    let personal: Value = personal.json().await.unwrap();
    assert!(personal["guid"].as_str().unwrap().len() > 8);
    let empty = authed(&api, "GET", "/api/ab", &token, None).await;
    assert_eq!(empty.text().await.unwrap(), "null");
    let book = r#"{"tags":[],"peers":[{"id":"222"}]}"#;
    let saved = authed(&api, "POST", "/api/ab", &token, Some(json!({"data": book}))).await;
    assert_eq!(saved.status(), 200);
    assert_eq!(saved.text().await.unwrap(), "null");
    let loaded = authed(&api, "GET", "/api/ab", &token, None).await;
    let loaded: Value = loaded.json().await.unwrap();
    assert_eq!(loaded["data"], book);

    let options = client()
        .get(format!("{}/api/login-options", api.base))
        .send()
        .await
        .unwrap();
    let options: Value = options.json().await.unwrap();
    assert_eq!(options, json!([]));
}

#[tokio::test]
async fn logout_unbinds_and_id_is_not_stolen_by_a_different_install() {
    let api = spawn(true).await;
    let alice = register(&api, "alice", "password-1", "111", "uuid-a").await;
    let alice: Value = alice.json().await.unwrap();
    let alice_token = token_of(&alice);
    let second = login(&api, "alice", "password-1", "333", "uuid-a2").await;
    assert_eq!(second.status(), 200);
    let second: Value = second.json().await.unwrap();
    let second_token = token_of(&second);

    let stolen = login(&api, "bob", "password-2", "111", "uuid-b").await;
    // bob does not exist yet; create him, then try to take alice's id.
    let bob = register(&api, "bob", "password-2", "222", "uuid-b").await;
    assert_eq!(bob.status(), 200);
    let taken = login(&api, "bob", "password-2", "111", "uuid-b").await;
    assert_eq!(taken.status(), 409);
    let _ = stolen;

    let moved = login(&api, "bob", "password-2", "333", "uuid-a2").await;
    assert_eq!(moved.status(), 200);
    let moved: Value = moved.json().await.unwrap();
    let bob_token = token_of(&moved);
    let alice_peers = authed(&api, "GET", "/api/peers", &alice_token, None).await;
    let alice_peers: Value = alice_peers.json().await.unwrap();
    let ids: Vec<&str> = alice_peers["data"]
        .as_array()
        .unwrap()
        .iter()
        .map(|peer| peer["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, vec!["111"]);
    let old = authed(&api, "POST", "/api/currentUser", &second_token, Some(json!({}))).await;
    assert_eq!(old.status(), 401);
    let bob_peers = authed(&api, "GET", "/api/peers", &bob_token, None).await;
    let bob_peers: Value = bob_peers.json().await.unwrap();
    assert!(bob_peers["data"]
        .as_array()
        .unwrap()
        .iter()
        .any(|peer| peer["id"] == "333"));

    let gone = authed(&api, "POST", "/api/logout", &alice_token, Some(json!({"id": "111", "uuid": "uuid-a"}))).await;
    assert_eq!(gone.status(), 200);
    let alice_again = login(&api, "alice", "password-1", "111", "uuid-a").await;
    let alice_again: Value = alice_again.json().await.unwrap();
    let alice_token = token_of(&alice_again);
    let logged_out = authed(&api, "POST", "/api/logout", &alice_token, Some(json!({}))).await;
    assert_eq!(logged_out.status(), 200);
    let peers = authed(&api, "GET", "/api/peers", &alice_token, None).await;
    assert_eq!(peers.status(), 401);
}

#[tokio::test]
async fn same_account_trust_token_is_single_use_and_not_a_username() {
    let api = spawn(false).await;
    let alice = register(&api, "alice-unique@example.com", "password-1", "111", "uuid-a").await;
    let alice: Value = alice.json().await.unwrap();
    let token_a = token_of(&alice);
    let second = login(&api, "Alice-Unique@example.com", "password-1", "222", "uuid-b").await;
    let second: Value = second.json().await.unwrap();
    let token_b = token_of(&second);

    hbbs_api::add_user(api.dir.path(), "bob", "password-2", false).unwrap();
    let bob = login(&api, "bob", "password-2", "333", "uuid-c").await;
    let bob: Value = bob.json().await.unwrap();
    let token_bob = token_of(&bob);

    let issued = authed(
        &api,
        "POST",
        "/api/account-trust/token",
        &token_a,
        Some(json!({"peer_id": "222", "from": "evil"})),
    )
    .await;
    assert_eq!(issued.status(), 200);
    let issued: Value = issued.json().await.unwrap();
    let trust = issued["token"].as_str().unwrap().to_owned();
    let claims = payload_of(&trust);
    assert_eq!(claims["from"], "111");
    assert_eq!(claims["to"], "222");
    assert!(claims.get("username").is_none());
    assert!(!trust.contains("alice-unique"));

    let ok = authed(
        &api,
        "POST",
        "/api/account-trust/verify",
        &token_b,
        Some(json!({"token": trust})),
    )
    .await;
    let ok: Value = ok.json().await.unwrap();
    assert_eq!(ok["ok"], true);
    assert_eq!(ok["from"], "111");
    let replay = authed(
        &api,
        "POST",
        "/api/account-trust/verify",
        &token_b,
        Some(json!({"token": trust})),
    )
    .await;
    let replay: Value = replay.json().await.unwrap();
    assert_eq!(replay["ok"], false);

    let again = authed(
        &api,
        "POST",
        "/api/account-trust/token",
        &token_a,
        Some(json!({"peer_id": "222"})),
    )
    .await;
    let again: Value = again.json().await.unwrap();
    let trust = again["token"].as_str().unwrap().to_owned();
    let wrong_target = authed(
        &api,
        "POST",
        "/api/account-trust/verify",
        &token_a,
        Some(json!({"token": trust})),
    )
    .await;
    let wrong_target: Value = wrong_target.json().await.unwrap();
    assert_eq!(wrong_target["ok"], false);

    let foreign = authed(
        &api,
        "POST",
        "/api/account-trust/token",
        &token_bob,
        Some(json!({"peer_id": "222"})),
    )
    .await;
    assert_eq!(foreign.status(), 404);

    let expired = hbbs_api::sign_for_test(
        &api.state,
        &hbbs_api::Claims {
            v: 1,
            from: "111".into(),
            to: "222".into(),
            exp: 10,
            jti: "expired-jti".into(),
        },
    )
    .unwrap();
    let expired = authed(
        &api,
        "POST",
        "/api/account-trust/verify",
        &token_b,
        Some(json!({"token": expired})),
    )
    .await;
    let expired: Value = expired.json().await.unwrap();
    assert_eq!(expired["ok"], false);

    let skew = hbbs_api::sign_for_test(
        &api.state,
        &hbbs_api::Claims {
            v: 1,
            from: "111".into(),
            to: "222".into(),
            exp: unix_now() - 10,
            jti: "skew-jti".into(),
        },
    )
    .unwrap();
    let first_skew = authed(
        &api,
        "POST",
        "/api/account-trust/verify",
        &token_b,
        Some(json!({"token": skew})),
    )
    .await;
    let first_skew: Value = first_skew.json().await.unwrap();
    assert_eq!(first_skew["ok"], true);
    let replayed = authed(
        &api,
        "POST",
        "/api/account-trust/verify",
        &token_b,
        Some(json!({"token": skew})),
    )
    .await;
    let replayed: Value = replayed.json().await.unwrap();
    assert_eq!(replayed["ok"], false);

    let off = authed(
        &api,
        "POST",
        "/api/account-trust/setting",
        &token_b,
        Some(json!({"enabled": false})),
    )
    .await;
    assert_eq!(off.status(), 200);
    let denied = authed(
        &api,
        "POST",
        "/api/account-trust/token",
        &token_a,
        Some(json!({"peer_id": "222"})),
    )
    .await;
    assert_eq!(denied.status(), 404);
}

#[tokio::test]
async fn shared_address_book_rules_and_legacy_migration() {
    let api = spawn(true).await;
    let alice = register(&api, "alice", "password-1", "111", "uuid-a").await;
    let alice: Value = alice.json().await.unwrap();
    let alice_token = token_of(&alice);
    let bob = register(&api, "bob", "password-2", "222", "uuid-b").await;
    let bob: Value = bob.json().await.unwrap();
    let bob_token = token_of(&bob);
    let cara = register(&api, "cara", "password-3", "333", "uuid-c").await;
    let cara: Value = cara.json().await.unwrap();
    let cara_token = token_of(&cara);

    let legacy = r#"{"tags":["home"],"peers":[{"id":"222","hash":"abc","password":"no","alias":"desk"}],"tag_colors":"{\"home\":255}"}"#;
    let saved = authed(&api, "POST", "/api/ab", &alice_token, Some(json!({"data": legacy}))).await;
    assert_eq!(saved.status(), 200);
    let personal = authed(&api, "POST", "/api/ab/personal", &alice_token, None).await;
    assert_eq!(personal.status(), 200);
    let personal: Value = personal.json().await.unwrap();
    let personal_guid = personal["guid"].as_str().unwrap().to_owned();
    let settings = authed(&api, "POST", "/api/ab/settings", &alice_token, None).await;
    let settings: Value = settings.json().await.unwrap();
    assert_eq!(settings["max_peer_one_ab"], 0);

    let peers = authed(
        &api,
        "POST",
        &format!("/api/ab/peers?ab={personal_guid}&current=1&pageSize=100"),
        &alice_token,
        None,
    )
    .await;
    let peers: Value = peers.json().await.unwrap();
    assert_eq!(peers["total"], 1);
    assert_eq!(peers["data"][0]["hash"], "abc");
    assert!(peers["data"][0].get("password").is_none());
    let tags = authed(&api, "POST", &format!("/api/ab/tags/{personal_guid}"), &alice_token, None).await;
    let tags: Value = tags.json().await.unwrap();
    assert_eq!(tags[0]["color"], 255);
    let hidden = authed(
        &api,
        "POST",
        &format!("/api/ab/peers?ab={personal_guid}"),
        &bob_token,
        None,
    )
    .await;
    assert_eq!(hidden.status(), 404);

    let reserved = authed(
        &api,
        "POST",
        "/api/ab/shared",
        &alice_token,
        Some(json!({"name": "My address book"})),
    )
    .await;
    assert_eq!(reserved.status(), 400);
    let created = authed(
        &api,
        "POST",
        "/api/ab/shared",
        &alice_token,
        Some(json!({"name": "Office", "password": "book-secret", "note": "lab"})),
    )
    .await;
    assert_eq!(created.status(), 200);
    let created: Value = created.json().await.unwrap();
    let guid = created["guid"].as_str().unwrap().to_owned();
    let profiles = authed(
        &api,
        "POST",
        "/api/ab/shared/profiles?current=1&pageSize=100",
        &alice_token,
        None,
    )
    .await;
    let profiles: Value = profiles.json().await.unwrap();
    assert_eq!(profiles["data"][0]["rule"], 3);
    assert_eq!(profiles["data"][0]["info"]["password"], "book-secret");
    let unseen = authed(
        &api,
        "POST",
        "/api/ab/shared/profiles?current=1&pageSize=100",
        &bob_token,
        None,
    )
    .await;
    let unseen: Value = unseen.json().await.unwrap();
    assert_eq!(unseen["total"], 0);

    let everyone = authed(
        &api,
        "POST",
        &format!("/api/ab/shared/{guid}/rules"),
        &alice_token,
        Some(json!({"type": "everyone", "permission": "ro"})),
    )
    .await;
    assert_eq!(everyone.status(), 200);
    let bob_profiles = authed(
        &api,
        "POST",
        "/api/ab/shared/profiles?current=1&pageSize=100",
        &bob_token,
        None,
    )
    .await;
    let bob_profiles: Value = bob_profiles.json().await.unwrap();
    assert_eq!(bob_profiles["data"][0]["rule"], 1);
    let denied = authed(
        &api,
        "POST",
        &format!("/api/ab/peer/add/{guid}"),
        &bob_token,
        Some(json!({"id": "444", "password": "x"})),
    )
    .await;
    assert_eq!(denied.status(), 403);

    let user_rule = authed(
        &api,
        "POST",
        &format!("/api/ab/shared/{guid}/rules"),
        &alice_token,
        Some(json!({"type": "user", "user": "bob", "permission": 2})),
    )
    .await;
    assert_eq!(user_rule.status(), 200);
    let bob_profiles = authed(
        &api,
        "POST",
        "/api/ab/shared/profiles?current=1&pageSize=100",
        &bob_token,
        None,
    )
    .await;
    let bob_profiles: Value = bob_profiles.json().await.unwrap();
    assert_eq!(bob_profiles["data"][0]["rule"], 2);
    let added = authed(
        &api,
        "POST",
        &format!("/api/ab/peer/add/{guid}"),
        &bob_token,
        Some(json!({"id": "444", "password": "device-secret", "hash": "no", "forceAlwaysRelay": true})),
    )
    .await;
    assert_eq!(added.status(), 200);
    assert_eq!(added.text().await.unwrap(), "");
    let peers = authed(
        &api,
        "POST",
        &format!("/api/ab/peers?ab={guid}&current=1&pageSize=100"),
        &bob_token,
        None,
    )
    .await;
    let peers: Value = peers.json().await.unwrap();
    assert_eq!(peers["data"][0]["password"], "device-secret");
    assert!(peers["data"][0].get("hash").is_none());
    assert_eq!(peers["data"][0]["forceAlwaysRelay"], "true");
    let rename = authed(
        &api,
        "PUT",
        &format!("/api/ab/shared/{guid}"),
        &bob_token,
        Some(json!({"name": "Other"})),
    )
    .await;
    assert_eq!(rename.status(), 403);

    let group = authed(&api, "POST", "/api/user-groups", &alice_token, Some(json!({"name": "ops"}))).await;
    assert_eq!(group.status(), 200);
    let member = authed(
        &api,
        "POST",
        "/api/user-groups/ops/members",
        &alice_token,
        Some(json!({"username": "cara"})),
    )
    .await;
    assert_eq!(member.status(), 200);
    let group_rule = authed(
        &api,
        "POST",
        &format!("/api/ab/shared/{guid}/rules"),
        &alice_token,
        Some(json!({"type": "group", "group": "ops", "permission": "full"})),
    )
    .await;
    assert_eq!(group_rule.status(), 200);
    let cara_profiles = authed(
        &api,
        "POST",
        "/api/ab/shared/profiles?current=1&pageSize=100",
        &cara_token,
        None,
    )
    .await;
    let cara_profiles: Value = cara_profiles.json().await.unwrap();
    assert_eq!(cara_profiles["data"][0]["rule"], 3);
    let weaker = authed(
        &api,
        "POST",
        &format!("/api/ab/shared/{guid}/rules"),
        &cara_token,
        Some(json!({"type": "user", "user": "cara", "permission": "ro"})),
    )
    .await;
    assert_eq!(weaker.status(), 200);
    let cara_profiles = authed(
        &api,
        "POST",
        "/api/ab/shared/profiles?current=1&pageSize=100",
        &cara_token,
        None,
    )
    .await;
    let cara_profiles: Value = cara_profiles.json().await.unwrap();
    assert_eq!(cara_profiles["data"][0]["rule"], 1);

    let tag = authed(
        &api,
        "POST",
        &format!("/api/ab/tag/add/{guid}"),
        &bob_token,
        Some(json!({"name": "lab", "color": 255})),
    )
    .await;
    assert_eq!(tag.status(), 200);
    let tagged = authed(
        &api,
        "PUT",
        &format!("/api/ab/peer/update/{guid}"),
        &bob_token,
        Some(json!({"id": "444", "tags": ["lab"]})),
    )
    .await;
    assert_eq!(tagged.status(), 200);
    let renamed = authed(
        &api,
        "PUT",
        &format!("/api/ab/tag/rename/{guid}"),
        &bob_token,
        Some(json!({"old": "lab", "new": "bench"})),
    )
    .await;
    assert_eq!(renamed.status(), 200);
    let peers = authed(
        &api,
        "POST",
        &format!("/api/ab/peers?ab={guid}&current=1&pageSize=100"),
        &alice_token,
        None,
    )
    .await;
    let peers: Value = peers.json().await.unwrap();
    assert_eq!(peers["data"][0]["tags"], json!(["bench"]));
    let removed = authed(
        &api,
        "DELETE",
        &format!("/api/ab/tag/{guid}"),
        &bob_token,
        Some(json!(["bench"])),
    )
    .await;
    assert_eq!(removed.status(), 200);
    let peers = authed(
        &api,
        "POST",
        &format!("/api/ab/peers?ab={guid}&current=1&pageSize=100"),
        &alice_token,
        None,
    )
    .await;
    let peers: Value = peers.json().await.unwrap();
    assert_eq!(peers["data"][0]["tags"], json!([]));

    let personal_add = authed(
        &api,
        "POST",
        &format!("/api/ab/peer/add/{personal_guid}"),
        &alice_token,
        Some(json!({"id": "333", "hash": "hhh", "password": "plain"})),
    )
    .await;
    assert_eq!(personal_add.status(), 200);
    let peers = authed(
        &api,
        "POST",
        &format!("/api/ab/peers?ab={personal_guid}&current=1&pageSize=100"),
        &alice_token,
        None,
    )
    .await;
    let peers: Value = peers.json().await.unwrap();
    let added_personal = peers["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|peer| peer["id"] == "333")
        .unwrap();
    assert_eq!(added_personal["hash"], "hhh");
    assert!(added_personal.get("password").is_none());
    let nope = authed(&api, "POST", "/api/user-groups", &bob_token, Some(json!({"name": "nope"}))).await;
    assert_eq!(nope.status(), 403);
    let nope: Value = nope.json().await.unwrap();
    assert_ne!(nope["error"], "Admin required!");
}

#[tokio::test]
async fn cli_shares_a_book_with_one_user() {
    let api = spawn(true).await;
    register(&api, "alice", "password-1", "111", "uuid-a").await;
    register(&api, "bob", "password-2", "222", "uuid-b").await;
    let dir = api.dir.path().to_str().unwrap();
    let created = Command::new(env!("CARGO_BIN_EXE_hbbs-api"))
        .args(["--data-dir", dir, "ab", "add", "--name", "Office", "--owner", "alice"])
        .output()
        .unwrap();
    assert!(created.status.success(), "{}", String::from_utf8_lossy(&created.stderr));
    let created: Value = serde_json::from_slice(&created.stdout).unwrap();
    let guid = created["guid"].as_str().unwrap();
    let rule = Command::new(env!("CARGO_BIN_EXE_hbbs-api"))
        .args([
            "--data-dir",
            dir,
            "ab",
            "rule",
            "add",
            "--guid",
            guid,
            "--type",
            "user",
            "--user",
            "bob",
            "--permission",
            "ro",
        ])
        .output()
        .unwrap();
    assert!(rule.status.success(), "{}", String::from_utf8_lossy(&rule.stderr));
    let bob = login(&api, "bob", "password-2", "222", "uuid-b").await;
    let bob: Value = bob.json().await.unwrap();
    let profiles = authed(
        &api,
        "POST",
        "/api/ab/shared/profiles?current=1&pageSize=100",
        token_of(&bob).as_str(),
        None,
    )
    .await;
    let profiles: Value = profiles.json().await.unwrap();
    assert_eq!(profiles["data"][0]["name"], "Office");
    assert_eq!(profiles["data"][0]["rule"], 1);
    assert!(profiles["data"][0]["info"].is_null());
}

#[tokio::test]
async fn password_is_hashed_and_cli_does_not_take_it_as_an_argument() {
    let api = spawn(false).await;
    register(&api, "alice", "password-1", "111", "uuid-a").await;
    let hash = api.state_password_hash("alice");
    assert!(hash.starts_with("$argon2id$"));
    assert!(!hash.contains("password-1"));

    let file = api.dir.path().join("pw");
    std::fs::write(&file, "cli-password-2\n").unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_hbbs-api"))
        .args([
            "--data-dir",
            api.dir.path().to_str().unwrap(),
            "user",
            "add",
            "--name",
            "carol",
            "--password-file",
            file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let logged = login(&api, "carol", "cli-password-2", "444", "uuid-carol").await;
    assert_eq!(logged.status(), 200);
    let logged: Value = logged.json().await.unwrap();
    assert_eq!(logged["user"]["is_admin"], false);

    let help = Command::new(env!("CARGO_BIN_EXE_hbbs-api"))
        .arg("--help")
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&help.stdout);
    assert!(text.contains("HBBS_API_PASSWORD"));
    assert!(!text.contains("--password "));
}

#[tokio::test]
async fn console_grants_one_device_and_hides_the_rest() {
    let api = spawn(true).await;
    let alice = register(&api, "alice", "password-1", "111", "uuid-alice").await;
    let alice: Value = alice.json().await.unwrap();
    let alice_token = token_of(&alice);
    let bob = register(&api, "bob", "password-2", "222", "uuid-bob").await;
    let bob: Value = bob.json().await.unwrap();
    let bob_token = token_of(&bob);

    let peers = authed(
        &api,
        "GET",
        "/api/peers?current=1&pageSize=100&accessible=&status=1",
        &alice_token,
        None,
    )
    .await;
    let peers: Value = peers.json().await.unwrap();
    assert_eq!(peers["total"], 1);
    assert_eq!(peers["data"][0]["id"], "111");

    let console_devices = authed(&api, "GET", "/api/console/devices", &alice_token, None).await;
    let console_devices: Value = console_devices.json().await.unwrap();
    let ids: Vec<&str> = console_devices["data"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|row| row["id"].as_str())
        .collect();
    assert!(ids.contains(&"111") && ids.contains(&"222"));

    let groups = authed(
        &api,
        "GET",
        "/api/device-group/accessible?current=1&pageSize=100",
        &alice_token,
        None,
    )
    .await;
    let groups: Value = groups.json().await.unwrap();
    assert_eq!(groups["total"], 0);

    let created = authed(
        &api,
        "POST",
        "/api/console/user-groups",
        &alice_token,
        Some(json!({"name": "Staff"})),
    )
    .await;
    assert_eq!(created.status(), 200);
    let added = authed(
        &api,
        "POST",
        "/api/console/user-groups/Staff/members",
        &alice_token,
        Some(json!({"username": "bob"})),
    )
    .await;
    assert_eq!(added.status(), 200);
    let rejected = authed(
        &api,
        "PUT",
        "/api/console/user-groups/Staff",
        &alice_token,
        Some(json!({
            "accessed_from": [{"type": 1, "name": "Servers"}],
            "access_to": []
        })),
    )
    .await;
    assert_eq!(rejected.status(), 400);
    let granted = authed(
        &api,
        "PUT",
        "/api/console/user-groups/Staff",
        &alice_token,
        Some(json!({
            "accessed_from": [{"type": 2, "name": "alice"}],
            "access_to": []
        })),
    )
    .await;
    assert_eq!(granted.status(), 200);

    let peers = authed(
        &api,
        "GET",
        "/api/peers?current=1&pageSize=100&accessible=&status=1",
        &alice_token,
        None,
    )
    .await;
    let peers: Value = peers.json().await.unwrap();
    assert_eq!(peers["total"], 2);
    assert!(peers["data"]
        .as_array()
        .unwrap()
        .iter()
        .any(|row| row["id"] == "222" && row["user"] == "bob"));
    let users = authed(
        &api,
        "GET",
        "/api/users?current=1&pageSize=100&accessible=&status=1",
        &alice_token,
        None,
    )
    .await;
    let users: Value = users.json().await.unwrap();
    assert_eq!(users["total"], 2);
    assert_eq!(users["data"][0]["name"], "alice");

    let device_group = authed(
        &api,
        "POST",
        "/api/console/device-groups",
        &alice_token,
        Some(json!({"name": "Dev Servers"})),
    )
    .await;
    assert_eq!(device_group.status(), 200);
    let device_grant = authed(
        &api,
        "PUT",
        "/api/console/device-groups/Dev%20Servers",
        &alice_token,
        Some(json!({
            "note": "lab",
            "accessed_from": [{"type": 2, "name": "bob"}]
        })),
    )
    .await;
    assert_eq!(device_grant.status(), 200);
    let assigned = authed(
        &api,
        "POST",
        "/api/console/devices/111/assign",
        &alice_token,
        Some(json!({"device_group": "Dev Servers"})),
    )
    .await;
    assert_eq!(assigned.status(), 200);

    let bob_groups = authed(
        &api,
        "GET",
        "/api/device-group/accessible?current=1&pageSize=100",
        &bob_token,
        None,
    )
    .await;
    let bob_groups: Value = bob_groups.json().await.unwrap();
    assert_eq!(bob_groups["total"], 1);
    assert_eq!(bob_groups["data"][0]["name"], "Dev Servers");
    let bob_peers = authed(
        &api,
        "GET",
        "/api/peers?current=1&pageSize=100&accessible=&status=1",
        &bob_token,
        None,
    )
    .await;
    let bob_peers: Value = bob_peers.json().await.unwrap();
    assert!(bob_peers["data"].as_array().unwrap().iter().any(|row| {
        row["id"] == "111" && row["device_group_name"] == "Dev Servers" && row["user"] == "alice"
    }));

    let second = login(&api, "alice", "password-1", "112", "uuid-alice-2").await;
    assert_eq!(second.status(), 200);
    let second: Value = second.json().await.unwrap();
    let disabled_device = authed(
        &api,
        "POST",
        "/api/console/devices/112/assign",
        &alice_token,
        Some(json!({"enabled": false})),
    )
    .await;
    assert_eq!(disabled_device.status(), 200);
    let denied_trust = authed(
        &api,
        "POST",
        "/api/account-trust/token",
        &token_of(&second),
        Some(json!({"peer_id": "111"})),
    )
    .await;
    assert_eq!(denied_trust.status(), 404);

    let cara = register(&api, "cara", "password-3", "333", "uuid-cara").await;
    let cara: Value = cara.json().await.unwrap();
    let cara_peers = authed(
        &api,
        "GET",
        "/api/peers?current=1&pageSize=100&accessible=&status=1",
        &token_of(&cara),
        None,
    )
    .await;
    let cara_peers: Value = cara_peers.json().await.unwrap();
    assert_eq!(cara_peers["total"], 1);
    assert_eq!(cara_peers["data"][0]["id"], "333");

    let forbidden = authed(
        &api,
        "POST",
        "/api/console/users",
        &bob_token,
        Some(json!({"username": "dana", "password": "password-4"})),
    )
    .await;
    assert_eq!(forbidden.status(), 403);
    let body: Value = forbidden.json().await.unwrap();
    assert_eq!(body["error"], "Admin only");

    let last = authed(
        &api,
        "POST",
        "/api/console/users/alice/status",
        &alice_token,
        Some(json!({"status": 0})),
    )
    .await;
    assert_eq!(last.status(), 400);
    let last: Value = last.json().await.unwrap();
    assert_eq!(last["error"], "Last admin");

    let disabled = authed(
        &api,
        "POST",
        "/api/console/users/bob/status",
        &alice_token,
        Some(json!({"status": 0})),
    )
    .await;
    assert_eq!(disabled.status(), 200);
    let peers = authed(
        &api,
        "GET",
        "/api/peers?current=1&pageSize=100&accessible=&status=1",
        &alice_token,
        None,
    )
    .await;
    let peers: Value = peers.json().await.unwrap();
    assert!(peers["data"]
        .as_array()
        .unwrap()
        .iter()
        .all(|row| row["id"] != "222"));
    let denied = login(&api, "bob", "password-2", "222", "uuid-bob").await;
    assert_eq!(denied.status(), 401);
    let denied: Value = denied.json().await.unwrap();
    assert_eq!(denied["error"], "Incorrect username or password");
    let bob_stopped = authed(&api, "GET", "/api/peers", &bob_token, None).await;
    assert_eq!(bob_stopped.status(), 401);
    let enabled = authed(
        &api,
        "POST",
        "/api/console/users/bob/status",
        &alice_token,
        Some(json!({"status": 1})),
    )
    .await;
    assert_eq!(enabled.status(), 200);
    let bob_old = authed(&api, "GET", "/api/peers", &bob_token, None).await;
    assert_eq!(bob_old.status(), 401);

    let page = client().get(format!("{}/console", api.base)).send().await.unwrap();
    assert_eq!(page.status(), 200);
    let html = page.text().await.unwrap();
    assert!(html.contains("Sign in"));
    assert!(html.contains("Address books"));
    assert!(html.contains("/api/ab/shared"));
}

#[tokio::test]
async fn device_strategy_replaces_user_and_group_and_is_sent_once() {
    let api = spawn(true).await;
    let alice = register(&api, "alice", "password-1", "111", "uuid-alice").await;
    let alice: Value = alice.json().await.unwrap();
    let token = token_of(&alice);

    let blocked = authed(
        &api,
        "POST",
        "/api/console/strategies",
        &token,
        Some(json!({"name": "Bad", "options": {"relay-server": "evil.example"}})),
    )
    .await;
    assert_eq!(blocked.status(), 400);
    let blocked: Value = blocked.json().await.unwrap();
    assert_eq!(blocked["error"], "That option cannot be set from a strategy");
    let trust = authed(
        &api,
        "POST",
        "/api/console/strategies",
        &token,
        Some(json!({"name": "Bad", "options": {"enable-account-trust": "N"}})),
    )
    .await;
    assert_eq!(trust.status(), 400);

    let created = authed(
        &api,
        "POST",
        "/api/console/strategies",
        &token,
        Some(json!({"name": "User policy", "options": {"approve-mode": "password"}})),
    )
    .await;
    assert_eq!(created.status(), 200);
    let assigned = authed(
        &api,
        "POST",
        "/api/console/users/alice/strategy",
        &token,
        Some(json!({"strategy": "User policy"})),
    )
    .await;
    assert_eq!(assigned.status(), 200);

    let first = client()
        .post(format!("{}/api/heartbeat", api.base))
        .json(&json!({"id": "111", "uuid": "uuid-alice", "modified_at": 0, "ver": 1}))
        .send()
        .await
        .unwrap();
    assert_eq!(first.status(), 200);
    let first: Value = first.json().await.unwrap();
    assert_eq!(first["strategy"]["config_options"]["approve-mode"], "password");
    assert!(first["strategy"]["config_options"].get("enable-audio").is_none());
    let stamp = first["modified_at"].as_i64().unwrap();
    assert!(stamp > 0);

    let again = client()
        .post(format!("{}/api/heartbeat", api.base))
        .json(&json!({"id": "111", "uuid": "uuid-alice", "modified_at": stamp}))
        .send()
        .await
        .unwrap();
    let again: Value = again.json().await.unwrap();
    assert!(again.get("strategy").is_none());

    let device_policy = authed(
        &api,
        "POST",
        "/api/console/strategies",
        &token,
        Some(json!({"name": "Device policy", "options": {"enable-audio": "N"}})),
    )
    .await;
    assert_eq!(device_policy.status(), 200);
    let on_device = authed(
        &api,
        "POST",
        "/api/console/devices/111/strategy",
        &token,
        Some(json!({"strategy": "Device policy"})),
    )
    .await;
    assert_eq!(on_device.status(), 200);
    let device = client()
        .post(format!("{}/api/heartbeat", api.base))
        .json(&json!({"id": "111", "uuid": "uuid-alice", "modified_at": stamp}))
        .send()
        .await
        .unwrap();
    let device: Value = device.json().await.unwrap();
    assert_eq!(device["strategy"]["config_options"]["enable-audio"], "N");
    assert!(device["strategy"]["config_options"].get("approve-mode").is_none());

    let cleared = authed(
        &api,
        "POST",
        "/api/console/devices/111/strategy",
        &token,
        Some(json!({"strategy": ""})),
    )
    .await;
    assert_eq!(cleared.status(), 200);
    authed(
        &api,
        "POST",
        "/api/console/users/alice/strategy",
        &token,
        Some(json!({"strategy": ""})),
    )
    .await;
    let group = authed(
        &api,
        "POST",
        "/api/console/device-groups",
        &token,
        Some(json!({"name": "Servers"})),
    )
    .await;
    assert_eq!(group.status(), 200);
    let grouped = authed(
        &api,
        "POST",
        "/api/console/devices/111/assign",
        &token,
        Some(json!({"device_group": "Servers"})),
    )
    .await;
    assert_eq!(grouped.status(), 200);
    let lab = authed(
        &api,
        "POST",
        "/api/console/strategies",
        &token,
        Some(json!({"name": "Lab", "options": {"enable-clipboard": "N"}})),
    )
    .await;
    assert_eq!(lab.status(), 200);
    let on_group = authed(
        &api,
        "POST",
        "/api/console/device-groups/Servers/strategy",
        &token,
        Some(json!({"strategy": "Lab"})),
    )
    .await;
    assert_eq!(on_group.status(), 200);
    let from_group = client()
        .post(format!("{}/api/heartbeat", api.base))
        .json(&json!({"id": "111", "uuid": "uuid-alice", "modified_at": stamp}))
        .send()
        .await
        .unwrap();
    let from_group: Value = from_group.json().await.unwrap();
    assert_eq!(
        from_group["strategy"]["config_options"]["enable-clipboard"],
        "N"
    );
    assert!(from_group["strategy"]["config_options"].get("enable-audio").is_none());
}

#[tokio::test]
async fn peer_add_accepts_what_the_client_sends() {
    let api = spawn(true).await;
    let alice = register(&api, "alice", "password-1", "111", "uuid-a").await;
    let alice: Value = alice.json().await.unwrap();
    let token = token_of(&alice);
    let personal = authed(&api, "POST", "/api/ab/personal", &token, None).await;
    let personal: Value = personal.json().await.unwrap();
    let guid = personal["guid"].as_str().unwrap().to_owned();
    // The shape of Peer.toJson() in the Flutter client for a device taken from
    // Recent sessions: every key is present and same_server is null.
    let added = authed(
        &api,
        "POST",
        &format!("/api/ab/peer/add/{guid}"),
        &token,
        Some(json!({
            "id": "222",
            "hash": "",
            "password": "",
            "username": "user",
            "hostname": "desk",
            "platform": "Windows",
            "alias": "",
            "tags": [],
            "forceAlwaysRelay": "false",
            "rdpPort": "",
            "rdpUsername": "",
            "loginName": "",
            "device_group_name": "",
            "note": "",
            "same_server": null
        })),
    )
    .await;
    assert_eq!(added.status(), 200);
    let wrong = authed(
        &api,
        "POST",
        &format!("/api/ab/peer/add/{guid}"),
        &token,
        Some(json!({"id": "333", "same_server": "yes"})),
    )
    .await;
    assert_eq!(wrong.status(), 400);
}

#[tokio::test]
async fn emptied_personal_book_stays_empty() {
    let api = spawn(true).await;
    let alice = register(&api, "alice", "password-1", "111", "uuid-a").await;
    let alice: Value = alice.json().await.unwrap();
    let token = token_of(&alice);
    let legacy = r#"{"tags":["home"],"peers":[{"id":"222","hash":"abc","alias":"desk"}]}"#;
    let saved = authed(&api, "POST", "/api/ab", &token, Some(json!({"data": legacy}))).await;
    assert_eq!(saved.status(), 200);
    let personal = authed(&api, "POST", "/api/ab/personal", &token, None).await;
    let personal: Value = personal.json().await.unwrap();
    let guid = personal["guid"].as_str().unwrap().to_owned();

    let gone = authed(&api, "DELETE", &format!("/api/ab/peer/{guid}"), &token, Some(json!(["222"]))).await;
    assert_eq!(gone.status(), 200);
    let untagged = authed(&api, "DELETE", &format!("/api/ab/tag/{guid}"), &token, Some(json!(["home", "never-there"]))).await;
    assert_eq!(untagged.status(), 200);

    // The client posts this on every address book refresh.
    let again = authed(&api, "POST", "/api/ab/personal", &token, None).await;
    let again: Value = again.json().await.unwrap();
    assert_eq!(again["guid"], guid.as_str());
    let peers = authed(
        &api,
        "POST",
        &format!("/api/ab/peers?ab={guid}&current=1&pageSize=100"),
        &token,
        None,
    )
    .await;
    let peers: Value = peers.json().await.unwrap();
    assert_eq!(peers["total"], 0);
    let tags = authed(&api, "POST", &format!("/api/ab/tags/{guid}"), &token, None).await;
    let tags: Value = tags.json().await.unwrap();
    assert_eq!(tags.as_array().unwrap().len(), 0);
}

#[tokio::test]
async fn disabled_device_stays_disabled_across_logout() {
    let api = spawn(true).await;
    let alice = register(&api, "alice", "password-1", "111", "uuid-a").await;
    let alice: Value = alice.json().await.unwrap();
    let admin_token = token_of(&alice);
    let second = login(&api, "alice", "password-1", "222", "uuid-b").await;
    let second: Value = second.json().await.unwrap();
    let second_token = token_of(&second);

    let allowed = authed(&api, "POST", "/api/account-trust/token", &admin_token, Some(json!({"peer_id": "222"}))).await;
    assert_eq!(allowed.status(), 200);
    let disabled = authed(
        &api,
        "POST",
        "/api/console/devices/222/assign",
        &admin_token,
        Some(json!({"enabled": false, "note": "lost laptop"})),
    )
    .await;
    assert_eq!(disabled.status(), 200);
    let denied = authed(&api, "POST", "/api/account-trust/token", &admin_token, Some(json!({"peer_id": "222"}))).await;
    assert_eq!(denied.status(), 404);

    // Signing out and in again used to give the device a fresh, enabled row.
    let out = authed(&api, "POST", "/api/logout", &second_token, Some(json!({}))).await;
    assert_eq!(out.status(), 200);
    let heartbeat = client()
        .post(format!("{}/api/sysinfo", api.base))
        .body(json!({"id": "222", "uuid": "uuid-b", "hostname": "pc"}).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(heartbeat.text().await.unwrap(), "NOT_BOUND");
    let empty_uuid = client()
        .post(format!("{}/api/sysinfo", api.base))
        .body(json!({"id": "222", "uuid": "", "hostname": "pc"}).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(empty_uuid.text().await.unwrap(), "NOT_BOUND");
    let listed = authed(&api, "GET", "/api/console/devices", &admin_token, None).await;
    let listed: Value = listed.json().await.unwrap();
    assert!(!listed["data"].as_array().unwrap().iter().any(|device| device["id"] == "222"));

    let back = login(&api, "alice", "password-1", "222", "uuid-b").await;
    assert_eq!(back.status(), 200);
    let still_denied = authed(&api, "POST", "/api/account-trust/token", &admin_token, Some(json!({"peer_id": "222"}))).await;
    assert_eq!(still_denied.status(), 404);
    let listed = authed(&api, "GET", "/api/console/devices", &admin_token, None).await;
    let listed: Value = listed.json().await.unwrap();
    let device = listed["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|device| device["id"] == "222")
        .unwrap();
    assert_eq!(device["enabled"], false);
    assert_eq!(device["note"], "lost laptop");
}

#[tokio::test]
async fn toolbar_note_and_multi_line_note_are_stored() {
    let api = spawn(true).await;
    let alice = register(&api, "alice", "password-1", "111", "uuid-alice").await;
    let alice: Value = alice.json().await.unwrap();
    let token = token_of(&alice);
    let posted = client()
        .post(format!("{}/api/audit/conn", api.base))
        .json(&json!({"id": "111", "uuid": "uuid-alice", "nonce": "nonce-1", "session_id": 77, "action": "new"}))
        .send()
        .await
        .unwrap();
    assert_eq!(posted.status(), 200);

    // What the session toolbar's Note sends: no nonce, uuid, or token.
    let note = client()
        .post(format!("{}/api/audit/conn", api.base))
        .json(&json!({"id": "111", "session_id": 77, "note": "fixed the printer\nsecond line"}))
        .send()
        .await
        .unwrap();
    assert_eq!(note.status(), 200);
    let other_session = client()
        .post(format!("{}/api/audit/conn", api.base))
        .json(&json!({"id": "111", "session_id": 78, "note": "x"}))
        .send()
        .await
        .unwrap();
    assert_eq!(other_session.status(), 404);
    let no_session = client()
        .post(format!("{}/api/audit/conn", api.base))
        .json(&json!({"id": "111", "session_id": 0, "note": "x"}))
        .send()
        .await
        .unwrap();
    assert_eq!(no_session.status(), 400);

    let listed = authed(&api, "GET", "/api/console/audit", &token, None).await;
    let listed: Value = listed.json().await.unwrap();
    assert!(listed["data"]
        .as_array()
        .unwrap()
        .iter()
        .any(|row| row["note"] == "fixed the printer\nsecond line"));
}

#[tokio::test]
async fn junk_usernames_are_refused_before_the_rate_limit_table() {
    let api = spawn(true).await;
    let long = "a".repeat(70_000);
    let refused = login(&api, &long, "password-1", "111", "uuid-a").await;
    assert_eq!(refused.status(), 400);
    let odd = login(&api, "no such user!", "password-1", "111", "uuid-a").await;
    assert_eq!(odd.status(), 400);
    let unknown = login(&api, "nobody", "password-1", "111", "uuid-a").await;
    assert_eq!(unknown.status(), 401);
    let missing = client().get(format!("{}/api/devices/cli", api.base)).send().await.unwrap();
    assert_eq!(missing.status(), 404);
    let missing: Value = missing.json().await.unwrap();
    assert_eq!(missing["error"], "Not found");
}

#[tokio::test]
async fn audit_post_is_stored_once_and_a_note_can_be_added() {
    let api = spawn(true).await;
    let alice = register(&api, "alice", "password-1", "111", "uuid-alice").await;
    let alice: Value = alice.json().await.unwrap();
    let token = token_of(&alice);
    let unknown = client()
        .post(format!("{}/api/audit/conn", api.base))
        .json(&json!({
            "id": "999",
            "uuid": "missing",
            "nonce": "nonce-missing",
            "session_id": 7,
            "action": "new"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(unknown.status(), 404);

    let record = json!({
        "id": "111",
        "uuid": "uuid-alice",
        "nonce": "nonce-open",
        "session_id": 7,
        "action": "new",
        "ip": "127.0.0.1"
    });
    let posted = client()
        .post(format!("{}/api/audit/conn", api.base))
        .json(&record)
        .send()
        .await
        .unwrap();
    assert_eq!(posted.status(), 200);
    assert!(posted.text().await.unwrap().trim().is_empty());
    let again = client()
        .post(format!("{}/api/audit/conn", api.base))
        .json(&record)
        .send()
        .await
        .unwrap();
    assert_eq!(again.status(), 200);
    assert!(again.text().await.unwrap().trim().is_empty());
    let closed = client()
        .post(format!("{}/api/audit/conn", api.base))
        .json(&json!({
            "id": "111",
            "uuid": "uuid-alice",
            "nonce": "nonce-close",
            "session_id": 7,
            "action": "close"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(closed.status(), 200);
    let file = client()
        .post(format!("{}/api/audit/file", api.base))
        .json(&json!({
            "id": "111",
            "uuid": "uuid-alice",
            "nonce": "nonce-file",
            "peer_id": "222",
            "type": 1
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(file.status(), 200);
    let bad = client()
        .post(format!("{}/api/audit/other", api.base))
        .json(&json!({"id": "111", "uuid": "uuid-alice", "nonce": "nonce-other"}))
        .send()
        .await
        .unwrap();
    assert_eq!(bad.status(), 400);

    let guid = client()
        .get(format!("{}/api/audit/conn/active?id=111&session_id=7&conn_type=0", api.base))
        .send()
        .await
        .unwrap();
    assert_eq!(guid.status(), 200);
    let guid: String = guid.json().await.unwrap();
    assert!(!guid.is_empty());
    let noted = authed(
        &api,
        "PUT",
        "/api/audit",
        &token,
        Some(json!({"guid": guid, "note": "left the note"})),
    )
    .await;
    assert_eq!(noted.status(), 200);
    let anon = client()
        .put(format!("{}/api/audit", api.base))
        .json(&json!({"guid": guid, "note": "no"}))
        .send()
        .await
        .unwrap();
    assert_eq!(anon.status(), 401);

    let list = authed(&api, "GET", "/api/console/audit", &token, None).await;
    let list: Value = list.json().await.unwrap();
    assert_eq!(list["retention_days"], 180);
    assert_eq!(list["data"].as_array().unwrap().len(), 3);
    assert!(list["data"]
        .as_array()
        .unwrap()
        .iter()
        .any(|row| row["note"] == "left the note" && row["guid"] == guid));
    let kept = authed(
        &api,
        "POST",
        "/api/console/audit/retention",
        &token,
        Some(json!({"days": 0})),
    )
    .await;
    assert_eq!(kept.status(), 200);
}

#[tokio::test]
async fn authenticator_is_required_after_the_password() {
    let api = spawn(true).await;
    let alice = register(&api, "alice", "password-1", "111", "uuid-alice").await;
    let alice: Value = alice.json().await.unwrap();
    let token = token_of(&alice);
    let started = authed(
        &api,
        "POST",
        "/api/console/users/alice/totp",
        &token,
        Some(json!({})),
    )
    .await;
    assert_eq!(started.status(), 200);
    let started: Value = started.json().await.unwrap();
    let secret = started["secret"].as_str().unwrap();
    let code = hbbs_api::totp::at(secret, unix_now()).unwrap();
    let confirmed = authed(
        &api,
        "POST",
        "/api/console/users/alice/totp",
        &token,
        Some(json!({"code": code})),
    )
    .await;
    assert_eq!(confirmed.status(), 200);

    let challenged = login(&api, "alice", "password-1", "111", "uuid-alice").await;
    assert_eq!(challenged.status(), 200);
    let challenged: Value = challenged.json().await.unwrap();
    assert_eq!(challenged["type"], "email_check");
    assert_eq!(challenged["tfa_type"], "tfa_check");
    assert!(challenged.get("access_token").is_none());
    let challenge = challenged["secret"].as_str().unwrap().to_owned();

    let wrong = client()
        .post(format!("{}/api/login", api.base))
        .json(&json!({
            "username": "alice",
            "secret": challenge,
            "tfaCode": "000000",
            "id": "111",
            "uuid": "uuid-alice"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(wrong.status(), 401);
    let right_code = hbbs_api::totp::at(secret, unix_now()).unwrap();
    let signed = client()
        .post(format!("{}/api/login", api.base))
        .json(&json!({
            "username": "alice",
            "secret": challenge,
            "tfaCode": right_code,
            "id": "111",
            "uuid": "uuid-alice"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(signed.status(), 200);
    let signed: Value = signed.json().await.unwrap();
    assert_eq!(signed["type"], "access_token");
    assert!(signed["access_token"].as_str().unwrap().len() > 10);
    let again = client()
        .post(format!("{}/api/login", api.base))
        .json(&json!({
            "username": "alice",
            "secret": challenge,
            "tfaCode": right_code
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(again.status(), 401);
    assert!(hbbs_api::totp::matches(secret, &right_code, unix_now()));
    let second_login = login(&api, "alice", "password-1", "111", "uuid-alice").await;
    let second_login: Value = second_login.json().await.unwrap();
    assert_eq!(second_login["tfa_type"], "tfa_check");
    let reused = client()
        .post(format!("{}/api/login", api.base))
        .json(&json!({
            "username": "alice",
            "secret": second_login["secret"].as_str().unwrap(),
            "tfaCode": right_code,
            "id": "111",
            "uuid": "uuid-alice"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(reused.status(), 401);
}

#[tokio::test]
async fn password_change_revokes_existing_sessions() {
    let api = spawn(true).await;
    let alice = register(&api, "alice", "password-1", "111", "uuid-alice").await;
    let alice: Value = alice.json().await.unwrap();
    let alice_token = token_of(&alice);
    let bob = register(&api, "bob", "password-2", "222", "uuid-bob").await;
    let bob: Value = bob.json().await.unwrap();
    let bob_token = token_of(&bob);
    let changed = authed(
        &api,
        "POST",
        "/api/console/users/bob/password",
        &alice_token,
        Some(json!({"password": "password-3"})),
    )
    .await;
    assert_eq!(changed.status(), 200);
    let bob_old = authed(&api, "GET", "/api/peers", &bob_token, None).await;
    assert_eq!(bob_old.status(), 401);
    let alice_still = authed(&api, "GET", "/api/peers", &alice_token, None).await;
    assert_eq!(alice_still.status(), 200);
    let bob_new = login(&api, "bob", "password-3", "222", "uuid-bob").await;
    assert_eq!(bob_new.status(), 200);
}

#[tokio::test]
async fn email_code_is_sent_and_accepted_once() {
    let api = spawn(true).await;
    let alice = register(&api, "alice", "password-1", "111", "uuid-alice").await;
    let alice: Value = alice.json().await.unwrap();
    let token = token_of(&alice);
    let (port_tx, port_rx) = tokio::sync::oneshot::channel();
    let (mail_tx, mut mail_rx) = tokio::sync::mpsc::channel(1);
    tokio::spawn(accept_one_mail(port_tx, mail_tx));
    let port = port_rx.await.unwrap();
    let saved = authed(
        &api,
        "POST",
        "/api/console/sign-in",
        &token,
        Some(json!({
            "host": "127.0.0.1",
            "port": port,
            "from": "hbbs@example.com",
            "tls": "none",
            "username": "",
            "password": ""
        })),
    )
    .await;
    assert_eq!(saved.status(), 200);
    let email = authed(
        &api,
        "POST",
        "/api/console/users/alice/email",
        &token,
        Some(json!({"email": "alice@example.com", "require": true})),
    )
    .await;
    assert_eq!(email.status(), 200);
    let challenged = login(&api, "alice", "password-1", "111", "uuid-alice").await;
    let challenged: Value = challenged.json().await.unwrap();
    assert_eq!(challenged["type"], "email_check");
    assert_eq!(challenged["tfa_type"], "email_check");
    let message = tokio::time::timeout(std::time::Duration::from_secs(5), mail_rx.recv())
        .await
        .unwrap()
        .unwrap();
    let code = message
        .split("code is ")
        .nth(1)
        .unwrap()
        .split('.')
        .next()
        .unwrap()
        .trim();
    let signed = client()
        .post(format!("{}/api/login", api.base))
        .json(&json!({
            "username": "alice",
            "secret": challenged["secret"],
            "verificationCode": code,
            "id": "111",
            "uuid": "uuid-alice"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(signed.status(), 200);
    let signed: Value = signed.json().await.unwrap();
    assert!(signed["access_token"].as_str().unwrap().len() > 10);
}

#[tokio::test]
async fn relay_list_is_the_hbbs_argument() {
    let api = spawn(true).await;
    let alice = register(&api, "alice", "password-1", "111", "uuid-alice").await;
    let alice: Value = alice.json().await.unwrap();
    let token = token_of(&alice);
    let missing_port = authed(
        &api,
        "POST",
        "/api/console/relays",
        &token,
        Some(json!({"address": "relay.example"})),
    )
    .await;
    assert_eq!(missing_port.status(), 400);
    let with_scheme = authed(
        &api,
        "POST",
        "/api/console/relays",
        &token,
        Some(json!({"address": "https://relay.example:21117"})),
    )
    .await;
    assert_eq!(with_scheme.status(), 400);
    let added = authed(
        &api,
        "POST",
        "/api/console/relays",
        &token,
        Some(json!({"address": "relay.example:21117"})),
    )
    .await;
    assert_eq!(added.status(), 200);
    let second = authed(
        &api,
        "POST",
        "/api/console/relays",
        &token,
        Some(json!({"address": "10.1.2.3:21117"})),
    )
    .await;
    assert_eq!(second.status(), 200);
    let duplicate = authed(
        &api,
        "POST",
        "/api/console/relays",
        &token,
        Some(json!({"address": "relay.example:21117"})),
    )
    .await;
    assert_eq!(duplicate.status(), 409);
    let listed = authed(&api, "GET", "/api/console/relays", &token, None).await;
    let listed: Value = listed.json().await.unwrap();
    assert_eq!(
        listed["argument"],
        "10.1.2.3:21117,relay.example:21117"
    );
    let removed = authed(
        &api,
        "DELETE",
        "/api/console/relays",
        &token,
        Some(json!({"address": "10.1.2.3:21117"})),
    )
    .await;
    assert_eq!(removed.status(), 200);
    let listed = authed(&api, "GET", "/api/console/relays", &token, None).await;
    let listed: Value = listed.json().await.unwrap();
    assert_eq!(listed["argument"], "relay.example:21117");
    let bob = register(&api, "bob", "password-1", "222", "uuid-bob").await;
    let bob: Value = bob.json().await.unwrap();
    let denied = authed(&api, "GET", "/api/console/relays", &token_of(&bob), None).await;
    assert_eq!(denied.status(), 403);
}

#[tokio::test]
async fn oidc_sign_in_creates_its_own_account() {
    let api = spawn(true).await;
    let alice = register(&api, "alice", "password-1", "111", "uuid-alice").await;
    let alice: Value = alice.json().await.unwrap();
    let token = token_of(&alice);
    let (port_tx, port_rx) = tokio::sync::oneshot::channel();
    tokio::spawn(oidc_idp(port_tx));
    let port = port_rx.await.unwrap();
    let issuer = format!("http://127.0.0.1:{port}");
    let saved = authed(
        &api,
        "POST",
        "/api/console/oidc",
        &token,
        Some(json!({
            "name": "Local",
            "issuer": issuer,
            "client_id": "client",
            "client_secret": "secret",
            "redirect_url": format!("{}/api/oidc/callback", api.base)
        })),
    )
    .await;
    assert_eq!(saved.status(), 200);
    let options = client()
        .get(format!("{}/api/login-options", api.base))
        .send()
        .await
        .unwrap();
    let options: Value = options.json().await.unwrap();
    assert_eq!(options, json!(["oidc/Local"]));

    let started = client()
        .post(format!("{}/api/oidc/auth", api.base))
        .json(&json!({
            "op": "Local",
            "id": "444",
            "uuid": "uuid-oidc",
            "deviceInfo": {"os": "linux", "name": "<i>web</i>"}
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(started.status(), 200);
    let started: Value = started.json().await.unwrap();
    let code = started["code"].as_str().unwrap();
    let waiting = client()
        .get(format!(
            "{}/api/oidc/auth-query?code={code}&id=444&uuid=uuid-oidc",
            api.base
        ))
        .send()
        .await
        .unwrap();
    let waiting: Value = waiting.json().await.unwrap();
    assert!(waiting["error"].as_str().unwrap().contains("No authed oidc is found"));
    // The login service sends the browser back to a page that names the device
    // and waits to be allowed. Until then the device gets nothing.
    let page = client()
        .get(started["url"].as_str().unwrap())
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(page.contains("&lt;i&gt;web&lt;/i&gt; (linux) ID 444"));
    assert!(!page.contains("<i>web</i>"));
    let still_waiting: Value = client()
        .get(format!(
            "{}/api/oidc/auth-query?code={code}&id=444&uuid=uuid-oidc",
            api.base
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(still_waiting["error"].as_str().unwrap().contains("No authed oidc is found"));
    let forged = client()
        .post(format!("{}/api/oidc/confirm", api.base))
        .form(&[("state", code), ("nonce", "guessed"), ("allow", "1")])
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(forged.contains("no longer valid"));
    let allowed = allow_oidc(&api, &page).await;
    assert!(allowed.contains("Signed in"));

    for (id, uuid) in [("555", "uuid-other"), ("", "")] {
        let other: Value = client()
            .get(format!(
                "{}/api/oidc/auth-query?code={code}&id={id}&uuid={uuid}",
                api.base
            ))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(other["error"].as_str().unwrap().contains("Device does not match"));
    }
    let done: Value = client()
        .get(format!(
            "{}/api/oidc/auth-query?code={code}&id=444&uuid=uuid-oidc",
            api.base
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(done["type"], "access_token");
    let name = done["user"]["name"].as_str().unwrap().to_owned();
    assert_ne!(name, "alice");
    // Collected once. The token is not kept for anyone polling later.
    let collected: Value = client()
        .get(format!(
            "{}/api/oidc/auth-query?code={code}&id=444&uuid=uuid-oidc",
            api.base
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(collected["access_token"].is_null());

    let again = client()
        .post(format!("{}/api/oidc/auth", api.base))
        .json(&json!({"op": "Local", "id": "444", "uuid": "uuid-oidc"}))
        .send()
        .await
        .unwrap();
    let again: Value = again.json().await.unwrap();
    let page = client()
        .get(again["url"].as_str().unwrap())
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(allow_oidc(&api, &page).await.contains("Signed in"));
    let second: Value = client()
        .get(format!(
            "{}/api/oidc/auth-query?code={}&id=444&uuid=uuid-oidc",
            api.base,
            again["code"].as_str().unwrap()
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(second["user"]["name"], name);
}

/// Presses Allow on an OIDC confirmation page.
async fn allow_oidc(api: &TestApi, page: &str) -> String {
    let hidden = |name: &str| {
        let marker = format!("name=\"{name}\" value=\"");
        let start = page.find(&marker).unwrap() + marker.len();
        page[start..start + page[start..].find('"').unwrap()].to_owned()
    };
    client()
        .post(format!("{}/api/oidc/confirm", api.base))
        .form(&[
            ("state", hidden("state")),
            ("nonce", hidden("nonce")),
            ("allow", "1".to_owned()),
        ])
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap()
}

#[tokio::test]
async fn an_anonymous_sign_in_start_is_bounded() {
    let api = spawn(false).await;
    let start = |body: String| {
        let url = format!("{}/api/oidc/auth", api.base);
        async move {
            client()
                .post(url)
                .header("Content-Type", "application/json")
                .body(body)
                .send()
                .await
                .unwrap()
        }
    };
    let big = json!({"op": "Local", "id": "444", "uuid": "u", "deviceInfo": {"name": "x".repeat(5000)}});
    let refused: Value = start(big.to_string()).await.json().await.unwrap();
    assert_eq!(refused["error"], "Invalid request");
    // As many starts as password sign-in attempts, the oversized one not counted.
    for _ in 0..8 {
        let unknown: Value = start(json!({"op": "Local"}).to_string()).await.json().await.unwrap();
        assert_eq!(unknown["error"], "Unknown login option");
    }
    let limited = start(json!({"op": "Local"}).to_string()).await;
    assert_eq!(limited.status(), 429);
}

async fn oidc_idp(port_tx: tokio::sync::oneshot::Sender<u16>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let base = format!("http://127.0.0.1:{port}");
    port_tx.send(port).unwrap();
    loop {
        let Ok((mut socket, _)) = listener.accept().await else {
            break;
        };
        let base = base.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 8192];
            let mut got = 0usize;
            let header_end = loop {
                if got == buf.len() {
                    return;
                }
                let n = match socket.read(&mut buf[got..]).await {
                    Ok(0) | Err(_) => return,
                    Ok(n) => n,
                };
                got += n;
                if let Some(pos) = buf[..got].windows(4).position(|item| item == b"\r\n\r\n") {
                    break pos + 4;
                }
            };
            let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
            let length = head
                .lines()
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    if name.eq_ignore_ascii_case("content-length") {
                        value.trim().parse::<usize>().ok()
                    } else {
                        None
                    }
                })
                .unwrap_or(0);
            while got < header_end + length {
                let n = match socket.read(&mut buf[got..]).await {
                    Ok(0) | Err(_) => return,
                    Ok(n) => n,
                };
                got += n;
            }
            let first = head.lines().next().unwrap_or("");
            let target = first.split_whitespace().nth(1).unwrap_or("");
            let (path, query) = target.split_once('?').unwrap_or((target, ""));
            let response = if path.ends_with("/.well-known/openid-configuration") {
                http_body(
                    200,
                    "application/json",
                    &format!(
                        "{{\"authorization_endpoint\":\"{base}/authorize\",\"token_endpoint\":\"{base}/token\",\"userinfo_endpoint\":\"{base}/userinfo\"}}"
                    ),
                )
            } else if path == "/authorize" {
                let state = query_value(query, "state");
                let redirect = query_value(query, "redirect_uri");
                let loc = format!("{redirect}?code=idp-code&state={state}");
                format!("HTTP/1.1 302 Found\r\nLocation: {loc}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            } else if path == "/token" {
                let form = String::from_utf8_lossy(&buf[header_end..header_end + length]);
                if query_value(&form, "code_verifier").is_empty() {
                    http_body(400, "application/json", "{\"error\":\"missing verifier\"}")
                } else {
                    http_body(200, "application/json", "{\"access_token\":\"idp-access\",\"token_type\":\"Bearer\"}")
                }
            } else if path == "/userinfo" {
                http_body(
                    200,
                    "application/json",
                    "{\"sub\":\"user-1\",\"preferred_username\":\"alice\"}",
                )
            } else {
                http_body(404, "text/plain", "missing")
            };
            let _ = socket.write_all(response.as_bytes()).await;
        });
    }
}

fn http_body(status: u16, content: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 {status} OK\r\nContent-Type: {content}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

fn query_value(query: &str, key: &str) -> String {
    for pair in query.split('&') {
        let Some((name, value)) = pair.split_once('=') else {
            continue;
        };
        if name == key {
            return percent_decode(value);
        }
    }
    String::new()
}

fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::new();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            if let Ok(byte) = u8::from_str_radix(
                std::str::from_utf8(&bytes[index + 1..index + 3]).unwrap_or(""),
                16,
            ) {
                out.push(byte);
                index += 3;
                continue;
            }
        }
        out.push(if bytes[index] == b'+' { b' ' } else { bytes[index] });
        index += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

async fn accept_one_mail(
    port_tx: tokio::sync::oneshot::Sender<u16>,
    mail_tx: tokio::sync::mpsc::Sender<String>,
) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    port_tx.send(listener.local_addr().unwrap().port()).unwrap();
    let (mut socket, _) = listener.accept().await.unwrap();
    socket.write_all(b"220 test\r\n").await.unwrap();
    let mut buf = Vec::new();
    let mut tmp = [0u8; 1024];
    let mut collecting = false;
    let mut body = String::new();
    loop {
        let n = socket.read(&mut tmp).await.unwrap();
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
        while let Some(pos) = buf.windows(2).position(|pair| pair == b"\r\n") {
            let line = String::from_utf8_lossy(&buf[..pos]).to_string();
            buf.drain(..pos + 2);
            if collecting {
                if line == "." {
                    mail_tx.send(body.clone()).await.unwrap();
                    let _ = socket.write_all(b"250 ok\r\n").await;
                    collecting = false;
                } else {
                    body.push_str(line.trim_start_matches('.'));
                    body.push('\n');
                }
            } else if line.eq_ignore_ascii_case("DATA") {
                collecting = true;
                socket.write_all(b"354 go\r\n").await.unwrap();
            } else if line.to_ascii_uppercase().starts_with("QUIT") {
                let _ = socket.write_all(b"221 bye\r\n").await;
                return;
            } else if !line.is_empty() {
                socket.write_all(b"250 ok\r\n").await.unwrap();
            }
        }
    }
}

impl TestApi {
    fn state_password_hash(&self, username: &str) -> String {
        let path = self.dir.path().join("hbbs-api.sqlite3");
        let conn = rusqlite::Connection::open(path).unwrap();
        conn.query_row(
            "SELECT password_hash FROM users WHERE username = ?",
            [username],
            |row| row.get(0),
        )
        .unwrap()
    }
}
