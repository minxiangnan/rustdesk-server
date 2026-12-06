//! Account API for this fork.
//!
//! The HTTP shapes follow the open-source RustDesk client's calls
//! (`/api/login`, `/api/currentUser`, `/api/peers`, `/api/ab`, heartbeat,
//! sysinfo). Nothing here is taken from RustDesk Server Pro.

mod ab;
mod audit;
mod client_config;
mod ab_cmd;
mod ab_db;
mod ab_http;
mod access;
mod console;
mod db;
mod http;
mod oidc;
mod org;
mod password;
mod relays;
mod second_factor;
pub mod totp;
mod strategy;
mod trust;

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::extract::DefaultBodyLimit;
use axum::routing::{delete, get, post, put};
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
    pub(crate) data_dir: PathBuf,
    /// Handed to signed-in devices by `/api/client-config`.
    pub(crate) id_server: String,
    pub(crate) relay_server: String,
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
    pub id_server: String,
    pub relay_server: String,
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
                data_dir: data_dir.to_path_buf(),
                id_server: String::new(),
                relay_server: String::new(),
            }),
        })
    }

    /// The ID and relay servers signed-in devices are told to use. Called once,
    /// before the state is shared.
    pub fn with_rendezvous(mut self, id_server: &str, relay_server: &str) -> Self {
        if let Some(inner) = Arc::get_mut(&mut self.inner) {
            inner.id_server = id_server.trim().to_owned();
            inner.relay_server = relay_server.trim().to_owned();
        }
        self
    }
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/api/health", get(http::health))
        .route("/api/login-options", get(http::login_options))
        .route("/api/register", post(http::register))
        .route("/api/login", post(http::login))
        .route("/api/client-config", get(client_config::get))
        .route("/api/oidc/auth", post(oidc::auth))
        .route("/api/oidc/auth-query", get(oidc::query))
        .route("/api/oidc/callback", get(oidc::callback))
        .route("/api/oidc/confirm", post(oidc::confirm))
        .route("/api/console/oidc", get(oidc::list).post(oidc::save))
        .route(
            "/api/console/relays",
            get(relays::list).post(relays::add).delete(relays::delete),
        )
        .route("/api/console/oidc/:name", delete(oidc::delete))
        .route("/api/logout", post(http::logout))
        .route("/api/currentUser", post(http::current_user))
        .route("/api/users", get(http::users))
        .route("/api/peers", get(http::peers))
        .route("/api/device-group/accessible", get(http::accessible_device_groups))
        .route("/console", get(console::page))
        .route("/api/console/users", get(console::users).post(console::user_add))
        .route("/api/console/users/:name/status", post(console::user_status))
        .route("/api/console/users/:name/password", post(console::user_password))
        .route("/api/console/users/:name/admin", post(console::user_admin))
        .route("/api/console/user-groups", get(console::user_groups).post(console::user_group_add))
        .route(
            "/api/console/user-groups/:name/members/:username",
            delete(console::member_remove),
        )
        .route(
            "/api/console/user-groups/:name/members",
            post(console::member_add),
        )
        .route(
            "/api/console/user-groups/:name",
            put(console::user_group_update).delete(console::user_group_delete),
        )
        .route(
            "/api/console/device-groups",
            get(console::device_groups).post(console::device_group_add),
        )
        .route(
            "/api/console/device-groups/:name",
            put(console::device_group_update).delete(console::device_group_delete),
        )
        .route("/api/console/devices", get(console::devices))
        .route("/api/console/devices/:id/assign", post(console::device_assign))
        .route("/api/console/devices/:id", delete(console::device_delete))
        .route("/api/console/strategies", get(strategy::list).post(strategy::add))
        .route(
            "/api/console/strategies/:name",
            put(strategy::update).delete(strategy::delete),
        )
        .route("/api/console/users/:name/strategy", post(strategy::assign_user))
        .route("/api/console/devices/:id/strategy", post(strategy::assign_device))
        .route(
            "/api/console/device-groups/:name/strategy",
            post(strategy::assign_device_group),
        )
        .route("/api/heartbeat", post(http::heartbeat))
        .route("/api/sysinfo", post(http::sysinfo))
        .route("/api/ab", get(http::ab_get).post(http::ab_post))
        .route("/api/ab/personal", post(ab_http::personal))
        .route("/api/ab/settings", post(ab_http::settings))
        .route("/api/ab/shared/profiles", post(ab_http::shared_profiles))
        .route("/api/ab/peers", post(ab_http::peers))
        .route("/api/ab/tags/:guid", post(ab_http::tags))
        .route("/api/ab/peer/add/:guid", post(ab_http::peer_add))
        .route("/api/ab/peer/update/:guid", put(ab_http::peer_update))
        .route("/api/ab/peer/:guid", delete(ab_http::peer_delete))
        .route("/api/ab/tag/add/:guid", post(ab_http::tag_add))
        .route("/api/ab/tag/rename/:guid", put(ab_http::tag_rename))
        .route("/api/ab/tag/update/:guid", put(ab_http::tag_update))
        .route("/api/ab/tag/:guid", delete(ab_http::tag_delete))
        .route("/api/ab/shared", post(ab_http::shared_add))
        .route("/api/ab/shared/:guid/rules", get(ab_http::rules_list).post(ab_http::rule_add))
        .route("/api/ab/shared/:guid", put(ab_http::shared_update).delete(ab_http::shared_delete))
        .route("/api/ab/rules/:guid", put(ab_http::rule_update).delete(ab_http::rule_delete))
        .route("/api/user-groups", post(ab_http::group_add))
        .route("/api/user-groups/:name/members", post(ab_http::group_member))
        .route("/api/audit", put(audit::note))
        .route("/api/audit/*path", get(audit::query).post(audit::post))
        .route("/api/console/sign-in", get(second_factor::page).post(second_factor::save_smtp))
        .route("/api/console/users/:name/totp", post(second_factor::enroll))
        .route("/api/console/users/:name/totp/disable", post(second_factor::disable))
        .route("/api/console/users/:name/email", post(second_factor::save_email))
        .route("/api/console/audit", get(audit::list))
        .route("/api/console/audit/retention", post(audit::retention))
        .route("/api/account-trust/token", post(http::trust_token))
        .route("/api/account-trust/verify", post(http::trust_verify))
        .route("/api/account-trust/setting", post(http::trust_setting))
        .fallback(http::not_found)
        .layer(DefaultBodyLimit::max(1_100_000))
        .with_state(state)
}

pub enum AdminBootstrap {
    Created,
    Exists,
    Skipped,
}

/// Creates `username` as an admin when both values are non-empty and the user
/// is missing. An existing user is left as it is, including the password.
pub fn bootstrap_admin(
    data_dir: &Path,
    username: &str,
    password: &str,
) -> Result<AdminBootstrap, String> {
    let username = username.trim();
    if username.is_empty() || password.is_empty() {
        return Ok(AdminBootstrap::Skipped);
    }
    if !http::valid_username(username) {
        return Err("Invalid username".to_owned());
    }
    if !http::valid_password(password) {
        return Err("Password must be at least 8 characters".to_owned());
    }
    let state = AppState::open(data_dir, false, false)?;
    if state.inner.db.user_by_username(username)?.is_some() {
        log::info!("admin user {username} already exists");
        return Ok(AdminBootstrap::Exists);
    }
    let hash = state.inner.passwords.hash(password)?;
    state
        .inner
        .db
        .insert_user(username, &hash, true, http::now())?;
    log::info!("created admin user {username}");
    Ok(AdminBootstrap::Created)
}

/// Asks the API listening on `listen` for `/api/health`, with no HTTP client
/// library, which the container image does not have.
pub fn health_check(listen: &str) -> Result<(), String> {
    use std::io::{Read, Write};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, TcpStream, ToSocketAddrs};
    use std::time::Duration;

    let mut addr = listen
        .to_socket_addrs()
        .map_err(|err| format!("{listen}: {err}"))?
        .next()
        .ok_or_else(|| format!("{listen}: no address"))?;
    if addr.ip().is_unspecified() {
        addr.set_ip(if addr.is_ipv4() {
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        } else {
            IpAddr::V6(Ipv6Addr::LOCALHOST)
        });
    }
    let timeout = Duration::from_secs(3);
    let mut stream =
        TcpStream::connect_timeout(&addr, timeout).map_err(|err| format!("{addr}: {err}"))?;
    stream.set_read_timeout(Some(timeout)).map_err(|err| err.to_string())?;
    stream.set_write_timeout(Some(timeout)).map_err(|err| err.to_string())?;
    stream
        .write_all(b"GET /api/health HTTP/1.0\r\nHost: localhost\r\n\r\n")
        .map_err(|err| err.to_string())?;
    let mut response = String::new();
    stream
        .take(4096)
        .read_to_string(&mut response)
        .map_err(|err| err.to_string())?;
    let status = response.split_whitespace().nth(1).unwrap_or("");
    if status == "200" && response.contains("\"ok\":true") {
        Ok(())
    } else {
        Err(format!("unhealthy: {}", response.lines().next().unwrap_or("")))
    }
}

pub async fn serve(config: ServeConfig) -> Result<(), String> {
    let state = AppState::open(&config.data_dir, config.allow_register, config.trust_proxy)?
        .with_rendezvous(&config.id_server, &config.relay_server);
    if state.inner.db.user_count()? == 0 {
        log::warn!(
            "there is no account yet: the first caller of /api/register becomes the admin. \
             Set HBBS_API_ADMIN_USER and HBBS_API_ADMIN_PASSWORD, or run `hbbs-api user add --admin`, \
             before this port is reachable from outside"
        );
    }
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
    .with_graceful_shutdown(shutdown_signal())
    .await
    .map_err(|err| err.to_string())
}

/// In the image this process is PID 1, and the kernel does not apply the
/// default action of SIGTERM to PID 1. Without a handler `docker stop` waited
/// out its timeout and killed the process with requests in flight.
async fn shutdown_signal() {
    let interrupt = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut stream) => {
                stream.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        _ = interrupt => {}
        _ = terminate => {}
    }
    log::info!("hbbs-api shutting down");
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

pub use ab_cmd::{ab_command, group_command};
pub use http::sign_for_test;
pub use password::production_params;
pub use trust::{issue as issue_trust_token, open as open_trust_token, Claims};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn admin_bootstrap_creates_once_and_does_not_overwrite() {
        let dir = tempfile::tempdir().unwrap();
        assert!(matches!(
            bootstrap_admin(dir.path(), "", "").unwrap(),
            AdminBootstrap::Skipped
        ));
        assert!(matches!(
            bootstrap_admin(dir.path(), "minxiangnan", "password-1").unwrap(),
            AdminBootstrap::Created
        ));
        let state = AppState::open(dir.path(), false, false).unwrap();
        let user = state
            .inner
            .db
            .user_by_username("minxiangnan")
            .unwrap()
            .unwrap();
        assert!(user.is_admin);
        assert!(user.password_hash.starts_with("$argon2id$"));
        assert!(!user.password_hash.contains("password-1"));
        assert!(state
            .inner
            .passwords
            .verify("password-1", &user.password_hash));
        let hash = user.password_hash.clone();

        assert!(matches!(
            bootstrap_admin(dir.path(), "minxiangnan", "other-password-2").unwrap(),
            AdminBootstrap::Exists
        ));
        let again = state
            .inner
            .db
            .user_by_username("minxiangnan")
            .unwrap()
            .unwrap();
        assert_eq!(again.password_hash, hash);
        assert!(state
            .inner
            .passwords
            .verify("password-1", &again.password_hash));
        assert!(!state
            .inner
            .passwords
            .verify("other-password-2", &again.password_hash));
    }
}
