//! Command-line options, environment variables and the resulting connection parameters.

use crate::render::{OutputMode, parse_output_mode};
use sqlicon_rs::{ConnectParams, ProfileStore, SslMode};
use std::env;

pub(crate) fn print_help() {
    println!(
        r#"sqlicon-rs - interactive shell for Informix (Rust)

Usage:
  sqlicon-rs [options]

Mode options:
  -c, --command <sql>      Execute inline SQL and exit
  -f, --file <path>        Execute script file and exit
      --finderr <code>     Look up Informix error code description and exit
  -h, --help               Show this help and exit
  -V, --version            Show the version and exit

Connection/profile options:
  -p, --profile <name>     Use named connection profile
      --profile-list       List available profiles
      --profile-show <n>   Show profile (masked password)
      --profile-test <n>   Test profile connection and exit
      --profile-create <n> Create profile from given connection flags
      --profile-update <n> Update profile fields from given flags
      --profile-delete <n> Delete profile (requires --yes)
      --profile-default <n> Set default profile name
      --show-secret        Show cleartext password in --profile-show
      --yes                Confirm destructive action (--profile-delete)
      --connect-uri <uri>  Connection URI (onsoctcp/onsocssl/onipcstr)
      --host <name>        Informix host name or IP
      --port <value>       Informix service/port
      --server <name>      Informix server name
      --database, --db <n> Database name
      --user <name>        User name
      --password <value>   Password
      --client-locale <v>  Client locale
      --db-locale <v>      Database locale
      --ssl                Enable TLS (onsocssl)
      --ssl-verify         Verify TLS server certificate and hostname
      --ssl-ca-file <path> Path to PEM CA bundle for TLS verification
      --mode <fmt>         Initial output mode (aligned|csv|line|json|markdown)
      --bail / --no-bail   Stop at the first failing statement or dot command
                           (default: on for -c, -f and stdin; off in the REPL,
                           which never stops but applies it to .read files)
      --log-level <lvl>    Diagnostic log level (none|error|warn|info|debug)

Environment (connection operations):
  SQLI_HOST, SQLI_PORT, SQLI_SERVER, SQLI_DATABASE (or SQLI_DB),
  SQLI_USER, SQLI_PASSWORD, SQLI_CLIENT_LOCALE, SQLI_DB_LOCALE,
  SQLI_LOG_LEVEL, SQLI_LOG_FILE, SQLI_SSL, SQLI_SSL_VERIFY, SQLI_SSL_CA_FILE,
  SQLI_MODE, SQLI_BAIL (empty values count as unset; options override them)
  Fallbacks: INFORMIXSERVER, CLIENT_LOCALE, DB_LOCALE

Ctrl+C:
  stops a running query after the current row and cancels any other running
  statement on the server: DML, DDL, UPDATE STATISTICS, ... (the REPL then
  reconnects; session state is lost). Over onipcstr, which cannot cancel,
  such statements finish. Scripts stop with exit code 130.
  Pressing Ctrl+C again while a statement runs exits at once.
"#
    );
}

#[derive(Default, Debug)]
pub(crate) struct CliArgs {
    pub(crate) help: bool,
    pub(crate) version: bool,
    pub(crate) command: Option<String>,
    pub(crate) file: Option<String>,
    pub(crate) finderr: Option<i32>,
    pub(crate) connect_uri: Option<String>,
    pub(crate) profile: Option<String>,
    pub(crate) profile_list: bool,
    pub(crate) profile_show: Option<String>,
    pub(crate) profile_test: Option<String>,
    pub(crate) profile_create: Option<String>,
    pub(crate) profile_update: Option<String>,
    pub(crate) profile_delete: Option<String>,
    pub(crate) profile_default: Option<String>,
    pub(crate) show_secret: bool,
    pub(crate) yes: bool,

    pub(crate) host: Option<String>,
    pub(crate) port: Option<String>,
    pub(crate) server: Option<String>,
    pub(crate) database: Option<String>,
    pub(crate) user: Option<String>,
    pub(crate) password: Option<String>,
    pub(crate) client_locale: Option<String>,
    pub(crate) db_locale: Option<String>,
    pub(crate) ssl_enable: Option<bool>,
    pub(crate) ssl_verify_peer: Option<bool>,
    pub(crate) ssl_ca_file: Option<String>,
    pub(crate) mode: Option<OutputMode>,
    /// `--bail` / `--no-bail`; unset means on for scripts, stdin and `-c`, off in the REPL.
    pub(crate) bail: Option<bool>,
    pub(crate) log_level: Option<String>,
}

/// Whether a command-line option takes a value.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum OptKind {
    Flag,
    Value,
}

/// Every option with its short form and kind, as libsqli's `parse_args` table. Aliases map
/// to the first name, so `--db` and `--database` count as the same option.
pub(crate) const CLI_OPTIONS: &[(&str, Option<&str>, OptKind)] = &[
    ("--help", Some("-h"), OptKind::Flag),
    ("--version", Some("-V"), OptKind::Flag),
    ("--command", Some("-c"), OptKind::Value),
    ("--file", Some("-f"), OptKind::Value),
    ("--finderr", None, OptKind::Value),
    ("--connect-uri", None, OptKind::Value),
    ("--profile", Some("-p"), OptKind::Value),
    ("--profile-list", None, OptKind::Flag),
    ("--profile-show", None, OptKind::Value),
    ("--profile-test", None, OptKind::Value),
    ("--profile-create", None, OptKind::Value),
    ("--profile-update", None, OptKind::Value),
    ("--profile-delete", None, OptKind::Value),
    ("--profile-default", None, OptKind::Value),
    ("--show-secret", None, OptKind::Flag),
    ("--yes", None, OptKind::Flag),
    ("--host", None, OptKind::Value),
    ("--port", None, OptKind::Value),
    ("--server", None, OptKind::Value),
    ("--database", None, OptKind::Value),
    ("--user", None, OptKind::Value),
    ("--password", None, OptKind::Value),
    ("--client-locale", None, OptKind::Value),
    ("--db-locale", None, OptKind::Value),
    ("--ssl", None, OptKind::Flag),
    ("--ssl-verify", None, OptKind::Flag),
    ("--ssl-ca-file", None, OptKind::Value),
    ("--mode", None, OptKind::Value),
    ("--bail", None, OptKind::Flag),
    ("--no-bail", None, OptKind::Flag),
    ("--log-level", None, OptKind::Value),
];

pub(crate) fn parse_cli_args() -> Result<CliArgs, String> {
    parse_cli_args_from(env::args().skip(1))
}

/// Parses the command line with libsqli's rules: an option may be given once; a value is
/// the next argument unless that starts with `-` (use `--opt=-value`; `--finderr -201`
/// is allowed); values may not be empty except `--password`; flags take no `=value`.
/// Then checks the option combinations libsqli rejects.
pub(crate) fn parse_cli_args_from<I: IntoIterator<Item = String>>(
    argv: I,
) -> Result<CliArgs, String> {
    let mut args = CliArgs::default();
    let mut seen: Vec<&'static str> = Vec::new();
    let mut count = 0usize;
    let mut iter = argv.into_iter().peekable();
    while let Some(arg) = iter.next() {
        let (name, inline) = match arg.split_once('=') {
            Some((name, value)) if arg.starts_with("--") => (name, Some(value.to_string())),
            _ => (arg.as_str(), None),
        };
        let name = if name == "--db" { "--database" } else { name };
        let &(canonical, _, kind) = CLI_OPTIONS
            .iter()
            .find(|(long, short, _)| {
                *long == name || (inline.is_none() && short.is_some_and(|s| s == name))
            })
            .ok_or_else(|| format!("unknown option or positional argument '{arg}'; see --help"))?;
        count += 1;
        if seen.contains(&canonical) {
            return Err(format!("{canonical} may only be specified once"));
        }
        seen.push(canonical);

        let value = match kind {
            OptKind::Flag if inline.is_some() => {
                return Err(format!("{canonical} does not accept a value"));
            }
            OptKind::Flag => None,
            OptKind::Value => {
                let value = match inline {
                    Some(v) => Some(v),
                    None => {
                        let negative_code = |next: &str| {
                            canonical == "--finderr"
                                && next
                                    .strip_prefix('-')
                                    .is_some_and(|d| d.starts_with(|c: char| c.is_ascii_digit()))
                        };
                        match iter.peek() {
                            Some(next) if !next.starts_with('-') || negative_code(next) => {
                                iter.next()
                            }
                            _ => None,
                        }
                    }
                };
                match value {
                    Some(v) if !v.is_empty() || canonical == "--password" => Some(v),
                    _ => {
                        return Err(format!(
                            "{canonical} requires a value (use {canonical}=value for values starting with '-')"
                        ));
                    }
                }
            }
        };
        apply_cli_option(&mut args, canonical, value)?;
    }
    validate_cli_args(&args, count)?;
    Ok(args)
}

/// Stores one parsed option in `args`.
pub(crate) fn apply_cli_option(
    args: &mut CliArgs,
    name: &str,
    value: Option<String>,
) -> Result<(), String> {
    let value = || value.clone().unwrap_or_default();
    match name {
        "--help" => args.help = true,
        "--version" => args.version = true,
        "--command" => args.command = Some(value()),
        "--file" => args.file = Some(value()),
        "--finderr" => {
            let text = value();
            args.finderr = Some(text.parse().map_err(|_| {
                format!("--finderr requires a signed decimal integer, got '{text}'")
            })?);
        }
        "--connect-uri" => args.connect_uri = Some(value()),
        "--profile" => args.profile = Some(value()),
        "--profile-list" => args.profile_list = true,
        "--profile-show" => args.profile_show = Some(value()),
        "--profile-test" => args.profile_test = Some(value()),
        "--profile-create" => args.profile_create = Some(value()),
        "--profile-update" => args.profile_update = Some(value()),
        "--profile-delete" => args.profile_delete = Some(value()),
        "--profile-default" => args.profile_default = Some(value()),
        "--show-secret" => args.show_secret = true,
        "--yes" => args.yes = true,
        "--host" => args.host = Some(value()),
        "--port" => args.port = Some(value()),
        "--server" => args.server = Some(value()),
        "--database" => args.database = Some(value()),
        "--user" => args.user = Some(value()),
        "--password" => args.password = Some(value()),
        "--client-locale" => args.client_locale = Some(value()),
        "--db-locale" => args.db_locale = Some(value()),
        "--ssl" => args.ssl_enable = Some(true),
        "--ssl-verify" => {
            args.ssl_enable = Some(true);
            args.ssl_verify_peer = Some(true);
        }
        "--ssl-ca-file" => args.ssl_ca_file = Some(value()),
        "--mode" => args.mode = Some(parse_output_mode(&value())?),
        "--bail" | "--no-bail" if args.bail.is_some() => {
            return Err("--bail and --no-bail are mutually exclusive".into());
        }
        "--bail" => args.bail = Some(true),
        "--no-bail" => args.bail = Some(false),
        "--log-level" => args.log_level = Some(value()),
        other => return Err(format!("unhandled option {other}")),
    }
    Ok(())
}

/// The option combinations libsqli's `parse_args` rejects.
pub(crate) fn validate_cli_args(args: &CliArgs, count: usize) -> Result<(), String> {
    if (args.help || args.version) && count != 1 {
        return Err("--help and --version must be used alone".into());
    }
    if args.finderr.is_some() && count != 1 {
        return Err("--finderr must be used alone".into());
    }
    if args.command.is_some() && args.file.is_some() {
        return Err("--command and --file are mutually exclusive".into());
    }
    let actions = [
        args.profile_create.is_some(),
        args.profile_show.is_some(),
        args.profile_list,
        args.profile_update.is_some(),
        args.profile_delete.is_some(),
        args.profile_default.is_some(),
        args.profile_test.is_some(),
    ]
    .into_iter()
    .filter(|&a| a)
    .count();
    if actions > 1 {
        return Err("profile actions are mutually exclusive".into());
    }
    let action = actions == 1;
    if action && (args.command.is_some() || args.file.is_some() || args.profile.is_some()) {
        return Err(
            "profile actions cannot be combined with --profile, --command or --file".into(),
        );
    }
    if args.show_secret && args.profile_show.is_none() {
        return Err("--show-secret is only valid with --profile-show".into());
    }
    if args.yes && args.profile_delete.is_none() {
        return Err("--yes is only valid with --profile-delete".into());
    }
    if args.profile_delete.is_some() && !args.yes {
        return Err("--profile-delete requires --yes".into());
    }
    let fields = [
        &args.host,
        &args.port,
        &args.server,
        &args.database,
        &args.user,
        &args.password,
        &args.client_locale,
        &args.db_locale,
        &args.ssl_ca_file,
    ]
    .iter()
    .any(|f| f.is_some())
        || args.ssl_enable.is_some();
    if args.connect_uri.is_some() && (fields || args.profile.is_some() || action) {
        return Err("--connect-uri cannot be combined with profiles or connection fields".into());
    }
    let edits = args.profile_create.is_some() || args.profile_update.is_some();
    if action && !edits && fields {
        return Err(
            "connection fields are only valid with profile create/update or SQL execution".into(),
        );
    }
    if action && args.profile_test.is_none() && args.log_level.is_some() {
        return Err("--log-level is only valid for connection operations".into());
    }
    if args.profile_update.is_some() && !fields {
        return Err("--profile-update requires at least one connection field".into());
    }
    if let Some(port) = &args.port {
        validate_service(port)?;
    }
    Ok(())
}

/// Checks a port the way libsqli's `sqlicon_valid_service` does: 1..=65535, a service
/// name (letters, digits, `-`, `_`, not starting with `-`), or a Unix socket path.
pub(crate) fn validate_service(service: &str) -> Result<(), String> {
    let valid = if let Some(rest) = service.strip_prefix('/') {
        !rest.is_empty()
    } else if service.starts_with(|c: char| c.is_ascii_digit()) {
        service.parse::<u16>().is_ok_and(|p| p != 0)
    } else {
        !service.is_empty()
            && !service.starts_with('-')
            && service
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    };
    if valid {
        Ok(())
    } else {
        Err(format!(
            "--port must be 1..65535, a service name or a Unix socket path, got '{service}'"
        ))
    }
}

/// Reads an environment variable, treating an empty value as unset (libsqli's
/// `first_nonempty`).
pub(crate) fn env_nonempty(name: &str) -> Option<String> {
    env::var(name).ok().filter(|v| !v.is_empty())
}

/// Reads a boolean environment variable (`1/true/yes/on`, `0/false/no/off`, any case).
pub(crate) fn env_flag(name: &str) -> Result<Option<bool>, String> {
    let Some(value) = env_nonempty(name) else {
        return Ok(None);
    };
    match value.to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(Some(true)),
        "0" | "false" | "no" | "off" => Ok(Some(false)),
        _ => Err(format!(
            "{name} must be 1/true/yes/on or 0/false/no/off, got '{value}'"
        )),
    }
}

/// Fills options the command line left unset from `SQLI_SSL`, `SQLI_SSL_VERIFY`,
/// `SQLI_SSL_CA_FILE`, `SQLI_MODE` and `SQLI_BAIL` (precedence: profile < env < CLI).
pub(crate) fn apply_cli_env(args: &mut CliArgs) -> Result<(), String> {
    if args.connect_uri.is_some() {
        return Ok(());
    }
    if args.ssl_enable.is_none() {
        args.ssl_enable = env_flag("SQLI_SSL")?;
    }
    if args.ssl_verify_peer.is_none() {
        args.ssl_verify_peer = env_flag("SQLI_SSL_VERIFY")?;
        if args.ssl_verify_peer == Some(true) && args.ssl_enable.is_none() {
            args.ssl_enable = Some(true);
        }
    }
    if args.ssl_ca_file.is_none() {
        args.ssl_ca_file = env_nonempty("SQLI_SSL_CA_FILE");
    }
    if args.mode.is_none() {
        args.mode = env_nonempty("SQLI_MODE")
            .map(|m| parse_output_mode(&m).map_err(|e| format!("SQLI_MODE: {e}")))
            .transpose()?;
    }
    if args.bail.is_none() {
        args.bail = env_flag("SQLI_BAIL")?;
    }
    Ok(())
}

pub(crate) fn build_connect_params(
    args: &CliArgs,
    store: &ProfileStore,
) -> Result<ConnectParams, String> {
    if let Some(ref uri) = args.connect_uri {
        return ConnectParams::from_uri(uri).map_err(|e| e.to_string());
    }

    let profile_target = args
        .profile_test
        .as_deref()
        .or(args.profile.as_deref())
        .or(store.default_name.as_deref());
    let prof = profile_target.and_then(|name| store.get(name));

    let host = args
        .host
        .clone()
        .or_else(|| env_nonempty("SQLI_HOST"))
        .or_else(|| prof.and_then(|p| p.host.clone()))
        .unwrap_or_else(|| "127.0.0.1".into());

    let port = args
        .port
        .clone()
        .or_else(|| env_nonempty("SQLI_PORT"))
        .or_else(|| prof.and_then(|p| p.port.clone()))
        .unwrap_or_else(|| "9088".into());
    validate_service(&port)?;

    let server = args
        .server
        .clone()
        .or_else(|| env_nonempty("SQLI_SERVER"))
        .or_else(|| env_nonempty("INFORMIXSERVER"))
        .or_else(|| prof.and_then(|p| p.server.clone()))
        .ok_or("Informix server name not specified (use --server, SQLI_SERVER, or a profile)")?;

    let database = args
        .database
        .clone()
        .or_else(|| env_nonempty("SQLI_DATABASE"))
        .or_else(|| env_nonempty("SQLI_DB"))
        .or_else(|| prof.and_then(|p| p.database.clone()));

    let user = args
        .user
        .clone()
        .or_else(|| env_nonempty("SQLI_USER"))
        .or_else(|| prof.and_then(|p| p.user.clone()));

    let password = args
        .password
        .clone()
        .or_else(|| env::var("SQLI_PASSWORD").ok())
        .or_else(|| prof.and_then(|p| p.password.clone()));

    if password.is_none()
        && let Some(err) = prof.and_then(|p| p.password_decrypt_error.as_ref())
    {
        return Err(format!(
            "Stored profile password could not be decrypted: {err} \
             (pass --password or SQLI_PASSWORD to override)"
        ));
    }

    let client_locale = args
        .client_locale
        .clone()
        .or_else(|| env_nonempty("SQLI_CLIENT_LOCALE"))
        .or_else(|| env_nonempty("CLIENT_LOCALE"))
        .or_else(|| prof.and_then(|p| p.client_locale.clone()))
        .unwrap_or_else(|| "en_US.utf8".into());

    let db_locale = args
        .db_locale
        .clone()
        .or_else(|| env_nonempty("SQLI_DB_LOCALE"))
        .or_else(|| env_nonempty("DB_LOCALE"))
        .or_else(|| prof.and_then(|p| p.db_locale.clone()))
        .unwrap_or_else(|| "en_US.8859-1".into());

    let mut params = ConnectParams::new(host, port, server);
    if let Some(db) = database {
        params = params.database(db);
    }
    if let Some(u) = user {
        let p = password.unwrap_or_default();
        params = params.credentials(u, p);
    }
    params = params.locales(client_locale, db_locale);

    let ssl_enable = args
        .ssl_enable
        .or_else(|| prof.and_then(|p| p.ssl_enable))
        .unwrap_or(false);
    let ssl_verify_peer = args
        .ssl_verify_peer
        .or_else(|| prof.and_then(|p| p.ssl_verify_peer))
        .unwrap_or(false);
    let ssl_ca_file = args
        .ssl_ca_file
        .clone()
        .or_else(|| prof.and_then(|p| p.ssl_ca_file.clone()));

    if ssl_enable {
        params = params.ssl(if ssl_verify_peer {
            SslMode::EnabledVerifyPeer
        } else {
            SslMode::Enabled
        });
    }
    if let Some(ca) = ssl_ca_file {
        params = params.ssl_ca_file(ca);
    }

    Ok(params)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<CliArgs, String> {
        parse_cli_args_from(args.iter().map(|a| a.to_string()))
    }

    #[test]
    fn options_parse_like_libsqli() {
        let args = parse(&["--host", "h", "--port=9089", "--db", "d", "-c", "SELECT 1"]).unwrap();
        assert_eq!(args.host.as_deref(), Some("h"));
        assert_eq!(args.port.as_deref(), Some("9089"));
        assert_eq!(args.database.as_deref(), Some("d"));
        assert_eq!(args.command.as_deref(), Some("SELECT 1"));
        // A value starting with '-' needs `=`; --finderr takes a negative code as is.
        assert_eq!(
            parse(&["--password=-secret"]).unwrap().password.as_deref(),
            Some("-secret")
        );
        assert_eq!(
            parse(&["--password="]).unwrap().password.as_deref(),
            Some("")
        );
        assert_eq!(parse(&["--finderr", "-201"]).unwrap().finderr, Some(-201));
        assert!(parse(&["--help"]).unwrap().help);
    }

    #[test]
    fn invalid_option_lines_are_rejected() {
        let cases: &[&[&str]] = &[
            &["--host", "a", "--host", "b"],
            &["--db", "a", "--database", "b"],
            &["--user", "-x"],
            &["--user"],
            &["--host="],
            &["--yes=1"],
            &["positional"],
            &["--bail", "--no-bail"],
            &["-c", "SELECT 1", "-f", "x.sql"],
            &["--help", "--host", "h"],
            &["--finderr", "201", "--host", "h"],
            &["--finderr", "abc"],
            &["--profile-list", "--profile-show", "p"],
            &["--profile-list", "-p", "p"],
            &["--show-secret"],
            &["--profile-delete", "p"],
            &["--profile-show", "p", "--host", "h"],
            &["--profile-update", "p"],
            &["--connect-uri", "informix+onsoctcp://h:1/d", "--user", "u"],
            &["--port", "0"],
            &["--port", "70000"],
            &["--port", "9a"],
            &["--mode", "xml"],
        ];
        for case in cases {
            assert!(parse(case).is_err(), "{case:?} must be rejected");
        }
    }

    #[test]
    fn service_validation_matches_libsqli() {
        for ok in [
            "1",
            "9089",
            "65535",
            "sqlexec",
            "ol_iep-tcp",
            "/tmp/ifx.sock",
        ] {
            assert!(validate_service(ok).is_ok(), "{ok}");
        }
        for bad in ["", "0", "65536", "90a", "-x", "/", "a b"] {
            assert!(validate_service(bad).is_err(), "{bad}");
        }
    }
}
