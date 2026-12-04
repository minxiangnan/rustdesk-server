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
    let dir = tempfile::tempdir().unwrap();
    let state = hbbs_api::AppState::open(dir.path(), allow_register, false).unwrap();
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
    assert_eq!(missing.text().await.unwrap(), "ID_NOT_FOUND");
    let wrong_uuid = client()
        .post(format!("{}/api/sysinfo", api.base))
        .json(&json!({"id": "111", "uuid": "other", "hostname": "no"}))
        .send()
        .await
        .unwrap();
    assert_eq!(wrong_uuid.text().await.unwrap(), "ID_NOT_FOUND");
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
    assert_eq!(personal.status(), 404);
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
    let alice = register(&api, "alice-unique", "password-1", "111", "uuid-a").await;
    let alice: Value = alice.json().await.unwrap();
    let token_a = token_of(&alice);
    let second = login(&api, "alice-unique", "password-1", "222", "uuid-b").await;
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
