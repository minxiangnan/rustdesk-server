use std::env;
use std::io::{IsTerminal, Read};
use std::path::PathBuf;
use std::process::ExitCode;

fn main() -> ExitCode {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("hbbs-api: {err}");
            ExitCode::from(1)
        }
    }
}

fn run() -> Result<(), String> {
    let mut args: Vec<String> = env::args().skip(1).collect();
    if args.iter().any(|arg| arg == "--help" || arg == "-h") {
        print_help();
        return Ok(());
    }
    let data_dir = take_value(&mut args, "--data-dir")?
        .map(PathBuf::from)
        .or_else(|| env::var("HBBS_API_DATA").ok().map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("."));
    if args.first().map(String::as_str) == Some("user") {
        args.remove(0);
        return user_command(&data_dir, &mut args);
    }
    if args.first().map(String::as_str) == Some("ab") {
        args.remove(0);
        return hbbs_api::ab_command(&data_dir, &mut args);
    }
    if args.first().map(String::as_str) == Some("group") {
        args.remove(0);
        return hbbs_api::group_command(&data_dir, &mut args);
    }
    if args.first().map(String::as_str) == Some("health") {
        args.remove(0);
        let listen =
            take_value(&mut args, "--listen")?.unwrap_or_else(|| "127.0.0.1:21114".to_owned());
        return hbbs_api::health_check(&listen);
    }
    let listen = take_value(&mut args, "--listen")?.unwrap_or_else(|| "0.0.0.0:21114".to_owned());
    if !args.is_empty() {
        return Err(format!("unknown arguments: {}", args.join(" ")));
    }
    hbbs_api::bootstrap_admin(
        &data_dir,
        &env::var("HBBS_API_ADMIN_USER").unwrap_or_default(),
        &env::var("HBBS_API_ADMIN_PASSWORD").unwrap_or_default(),
    )?;
    let config = hbbs_api::ServeConfig {
        data_dir,
        listen,
        allow_register: env_flag("HBBS_API_ALLOW_REGISTER"),
        trust_proxy: env_flag("HBBS_API_TRUST_PROXY"),
        id_server: env::var("HBBS_API_ID_SERVER").unwrap_or_default(),
        relay_server: env::var("HBBS_API_RELAY_SERVER").unwrap_or_default(),
    };
    let runtime = tokio::runtime::Runtime::new().map_err(|err| err.to_string())?;
    runtime.block_on(hbbs_api::serve(config))
}

fn user_command(data_dir: &std::path::Path, args: &mut Vec<String>) -> Result<(), String> {
    if args.first().map(String::as_str) != Some("add") {
        return Err("usage: hbbs-api user add --name NAME [--admin] [--password-file PATH]".to_owned());
    }
    args.remove(0);
    let name = take_value(args, "--name")?.ok_or_else(|| "missing --name".to_owned())?;
    let admin = take_flag(args, "--admin");
    let password_file = take_value(args, "--password-file")?;
    if !args.is_empty() {
        return Err(format!("unknown arguments: {}", args.join(" ")));
    }
    let password = read_password(password_file.as_deref())?;
    hbbs_api::add_user(data_dir, &name, &password, admin)
}

fn read_password(password_file: Option<&str>) -> Result<String, String> {
    if let Some(path) = password_file {
        let text = std::fs::read_to_string(path).map_err(|err| format!("{path}: {err}"))?;
        return Ok(trim_one_newline(&text).to_owned());
    }
    if let Ok(password) = env::var("HBBS_API_PASSWORD") {
        if !password.is_empty() {
            return Ok(password);
        }
    }
    if std::io::stdin().is_terminal() {
        return Err(
            "pass the password via HBBS_API_PASSWORD, --password-file, or a pipe. It is never a command argument"
                .to_owned(),
        );
    }
    let mut text = String::new();
    std::io::stdin()
        .read_to_string(&mut text)
        .map_err(|err| err.to_string())?;
    Ok(trim_one_newline(&text).to_owned())
}

fn trim_one_newline(value: &str) -> &str {
    value
        .strip_suffix("\r\n")
        .or_else(|| value.strip_suffix('\n'))
        .unwrap_or(value)
}

fn env_flag(name: &str) -> bool {
    matches!(
        env::var(name).ok().as_deref().map(str::to_ascii_lowercase).as_deref(),
        Some("1") | Some("true") | Some("yes")
    )
}

fn take_flag(args: &mut Vec<String>, flag: &str) -> bool {
    if let Some(index) = args.iter().position(|arg| arg == flag) {
        args.remove(index);
        true
    } else {
        false
    }
}

fn take_value(args: &mut Vec<String>, flag: &str) -> Result<Option<String>, String> {
    let Some(index) = args.iter().position(|arg| arg == flag) else {
        return Ok(None);
    };
    if index + 1 >= args.len() {
        return Err(format!("missing value for {flag}"));
    }
    let value = args.remove(index + 1);
    args.remove(index);
    if value.starts_with("--") {
        return Err(format!("missing value for {flag}"));
    }
    Ok(Some(value))
}

fn print_help() {
    println!(
        "\
hbbs-api [--data-dir DIR] [--listen ADDR]

  Account API on port 21114. The password database, session hashes, and the
  account-trust key live in DIR (default: the working directory, or HBBS_API_DATA).

  HBBS_API_ALLOW_REGISTER=1   allow /api/register after the first user
  HBBS_API_TRUST_PROXY=1      rate-limit using X-Forwarded-For
  HBBS_API_ADMIN_USER         create this admin on startup if the user is missing
  HBBS_API_ADMIN_PASSWORD     password for that new admin; an existing user is kept
  HBBS_API_ID_SERVER          ID server signed-in devices are set to, e.g. rd.example.net
  HBBS_API_RELAY_SERVER       relay server they are set to, e.g. rd.example.net:21117
                              (with the key hbbs keeps in DIR/id_ed25519.pub)

hbbs-api health [--listen ADDR]

  Exits 0 when the API at ADDR (default 127.0.0.1:21114) answers its health
  check. For the container health check: the image has no HTTP client.

hbbs-api user add --name NAME [--admin] [--data-dir DIR] [--password-file PATH]

  The password comes from --password-file, HBBS_API_PASSWORD, or a pipe.
  It is never a command argument. The first user is an admin.

hbbs-api ab personal --user NAME [--data-dir DIR]
hbbs-api ab add --name NAME --owner NAME [--note TEXT] [--password-file PATH]
hbbs-api ab rule add --guid GUID --type user|group|everyone [--user NAME] [--group NAME] --permission ro|rw|full
hbbs-api group add --name NAME
hbbs-api group member add --group NAME --user NAME

  These talk to the database in DIR. A shared-book password comes from
  --password-file only. User, group, then everyone: a more specific rule wins.
"
    );
}
