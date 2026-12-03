//! Account API for this fork.
//!
//! The HTTP shapes follow the open-source RustDesk client's calls
//! (`/api/login`, `/api/currentUser`, `/api/peers`, `/api/ab`, heartbeat,
//! sysinfo). Nothing here is taken from RustDesk Server Pro.

mod db;
mod http;
mod password;
mod trust;

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::extract::DefaultBodyLimit;
use axum::routing::{get, post};
use axum::Router;

use crate::password::PasswordChecker;
use crate::trust::TrustKeys;

#[derive(Clone)]
pub struct AppState {
    inner: Arc<Inner>,
}

pub(crate) struct Inner {
    pub(crate) db: db::Db,
    pub(crate) keys: TrustKeys,
    pub(crate) passwords: PasswordChecker,
    pub(crate) allow_register: bool,
    pub(crate) trust_proxy: bool,
}

impl AppState {
    pub(crate) fn inner(&self) -> &Inner {
        &self.inner
    }
}

pub struct ServeConfig {
    pub data_dir: PathBuf,
    pub listen: String,
    pub allow_register: bool,
    pub trust_proxy: bool,
}

impl AppState {
    pub fn open(data_dir: &Path, allow_register: bool, trust_proxy: bool) -> Result<Self, String> {
        std::fs::create_dir_all(data_dir).map_err(|err| err.to_string())?;
        let db = db::Db::open(&data_dir.join("hbbs-api.sqlite3"))?;
        let keys = TrustKeys::load_or_create(data_dir)?;
        let passwords = PasswordChecker::new()?;
        Ok(Self {
            inner: Arc::new(Inner {
                db,
                keys,
                passwords,
                allow_register,
                trust_proxy,
            }),
        })
    }
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/api/health", get(http::health))
        .route("/api/login-options", get(http::login_options))
        .route("/api/register", post(http::register))
        .route("/api/login", post(http::login))
        .route("/api/logout", post(http::logout))
        .route("/api/currentUser", post(http::current_user))
        .route("/api/users", get(http::users))
        .route("/api/peers", get(http::peers))
        .route("/api/heartbeat", post(http::heartbeat))
        .route("/api/sysinfo", post(http::sysinfo))
        .route("/api/ab", get(http::ab_get).post(http::ab_post))
        .route("/api/account-trust/token", post(http::trust_token))
        .route("/api/account-trust/verify", post(http::trust_verify))
        .route("/api/account-trust/setting", post(http::trust_setting))
        .layer(DefaultBodyLimit::max(1_100_000))
        .with_state(state)
}

pub async fn serve(config: ServeConfig) -> Result<(), String> {
    let state = AppState::open(&config.data_dir, config.allow_register, config.trust_proxy)?;
    let app = router(state);
    let listener = tokio::net::TcpListener::bind(&config.listen)
        .await
        .map_err(|err| format!("listen on {}: {err}", config.listen))?;
    let addr = listener
        .local_addr()
        .map_err(|err| err.to_string())?;
    log::info!(
        "hbbs-api listening on {addr}; registration {}",
        if config.allow_register { "open" } else { "closed" }
    );
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await
    .map_err(|err| err.to_string())
}

pub fn add_user(data_dir: &Path, username: &str, password: &str, admin: bool) -> Result<(), String> {
    if !http::valid_username(username) {
        return Err("Invalid username".to_owned());
    }
    if !http::valid_password(password) {
        return Err("Password must be at least 8 characters".to_owned());
    }
    let state = AppState::open(data_dir, false, false)?;
    if state.inner.db.user_by_username(username)?.is_some() {
        return Err("Username is taken".to_owned());
    }
    let first = state.inner.db.user_count()? == 0;
    let hash = state.inner.passwords.hash(password)?;
    state
        .inner
        .db
        .insert_user(username, &hash, admin || first, http::now())?;
    println!(
        "added user {username} admin={}",
        if admin || first { "true" } else { "false" }
    );
    Ok(())
}

pub use http::sign_for_test;
pub use password::production_params;
pub use trust::{issue as issue_trust_token, open as open_trust_token, Claims};
