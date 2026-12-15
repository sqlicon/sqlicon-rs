//! sqlicon-rs - command-line interface and interactive shell for Informix.

mod args;
mod dotcmd;
mod exec;
mod interrupt;
mod render;
mod runtime;

use crate::args::{apply_cli_env, build_connect_params, parse_cli_args, print_help};
use crate::exec::{StatementBuffer, reconnect, run_item, run_script};
use crate::interrupt::EXIT_INTERRUPTED;
use crate::render::{OutputMode, render_result};
use crate::runtime::ShellRuntime;
use sqlicon_rs::{ConnectParams, Connection, Profile, ProfileStore};
use std::env;
use std::fs::{self, OpenOptions};
use std::io::{self, IsTerminal, Read};
use std::process;

// Structured exit codes mirroring `libsqli/tools/sqlicon_cli.c`.
pub(crate) const EXIT_SQL_ERROR: i32 = 1;
pub(crate) const EXIT_CONN_ERROR: i32 = 2;
pub(crate) const EXIT_MISUSE: i32 = 3;
pub(crate) const EXIT_PROFILE_EXISTS: i32 = 4;
pub(crate) const EXIT_PROFILE_NOT_FOUND: i32 = 5;
pub(crate) const EXIT_PROFILE_DECRYPT_FAIL: i32 = 6;
fn init_logging(cli_level: Option<&str>) {
    let level_str = cli_level
        .map(str::to_string)
        .or_else(|| env::var("SQLI_LOG_LEVEL").ok())
        .unwrap_or_else(|| "none".to_string());
    let lower = level_str.to_ascii_lowercase();
    let directive = match lower.as_str() {
        "none" | "off" | "" => return,
        "error" => "error",
        "warn" | "warning" => "warn",
        "info" => "info",
        "debug" => "debug",
        "trace" => "trace",
        other => other,
    };

    let filter = tracing_subscriber::EnvFilter::new(directive);
    if let Ok(log_path) = env::var("SQLI_LOG_FILE") {
        if !log_path.is_empty() {
            if let Ok(file) = OpenOptions::new().create(true).append(true).open(&log_path) {
                let _ = tracing_subscriber::fmt()
                    .with_env_filter(filter)
                    .with_ansi(false)
                    .with_writer(std::sync::Mutex::new(file))
                    .try_init();
                return;
            }
        }
    }
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(io::stderr)
        .try_init();
}

fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    // Windows default main thread stack is 1MB. In unoptimized debug builds,
    // large async state machines can exceed 1MB. Spawn a thread with 4MB stack.
    std::thread::Builder::new()
        .stack_size(4 * 1024 * 1024)
        .spawn(|| {
            // Building the runtime can legitimately fail at runtime (resource exhaustion),
            // so propagate it like any other startup error instead of panicking.
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .thread_stack_size(4 * 1024 * 1024)
                .build()?;
            rt.block_on(async_main())
        })?
        .join()
        .map_err(|_| io::Error::new(io::ErrorKind::Other, "main worker thread panicked"))?
}

async fn async_main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let args = match parse_cli_args().and_then(|mut a| apply_cli_env(&mut a).map(|()| a)) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("error: {e}");
            process::exit(EXIT_MISUSE);
        }
    };
    if args.help {
        print_help();
        return Ok(());
    }
    if args.version {
        println!("sqlicon-rs {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }

    init_logging(args.log_level.as_deref());

    if let Some(code) = args.finderr {
        if let Some(desc) = sqlicon_rs::lookup_error_message(code) {
            println!("[{code}] {desc}");
        } else {
            println!("[{code}] Unknown error code.");
        }
        return Ok(());
    }

    // An unreadable store must not be treated as empty: a later save would overwrite it.
    let mut store = match ProfileStore::load() {
        Ok(store) => store,
        Err(e) => {
            eprintln!("error: cannot read profile store: {e}");
            process::exit(EXIT_MISUSE);
        }
    };

    if args.profile_list {
        for name in store.profiles.keys() {
            println!("{name}");
        }
        return Ok(());
    }

    if let Some(ref name) = args.profile_show {
        match store.get(name) {
            Some(p) => {
                println!("name={}", p.name);
                if let Some(ref v) = p.host {
                    println!("host={v}");
                }
                if let Some(ref v) = p.port {
                    println!("port={v}");
                }
                if let Some(ref v) = p.server {
                    println!("server={v}");
                }
                if let Some(ref v) = p.database {
                    println!("database={v}");
                }
                if let Some(ref v) = p.user {
                    println!("user={v}");
                }
                if let Some(ref v) = p.password {
                    if args.show_secret {
                        println!("password={v}");
                    } else {
                        println!("password=***");
                    }
                }
                if let Some(ref v) = p.client_locale {
                    println!("client_locale={v}");
                }
                if let Some(ref v) = p.db_locale {
                    println!("db_locale={v}");
                }
                if let Some(v) = p.ssl_enable {
                    println!("ssl_enable={v}");
                }
                if let Some(v) = p.ssl_verify_peer {
                    println!("ssl_verify_peer={v}");
                }
                if let Some(ref v) = p.ssl_ca_file {
                    println!("ssl_ca_file={v}");
                }
                return Ok(());
            }
            None => {
                eprintln!("error: profile '{name}' not found");
                process::exit(EXIT_PROFILE_NOT_FOUND);
            }
        }
    }

    if let Some(ref name) = args.profile_default {
        if !store.profiles.contains_key(name) {
            eprintln!("error: profile '{name}' not found");
            process::exit(EXIT_PROFILE_NOT_FOUND);
        }
        store.default_name = Some(name.clone());
        store.save()?;
        println!("Default profile set to: {name}");
        return Ok(());
    }

    if let Some(ref name) = args.profile_delete {
        if !args.yes {
            eprintln!("error: deleting profile requires --yes");
            process::exit(EXIT_MISUSE);
        }
        if store.profiles.remove(name).is_some() {
            if store.default_name.as_deref() == Some(name) {
                store.default_name = None;
            }
            store.save()?;
            println!("Profile '{name}' deleted.");
            return Ok(());
        } else {
            eprintln!("error: profile '{name}' not found");
            process::exit(EXIT_PROFILE_NOT_FOUND);
        }
    }

    if let Some(ref name) = args.profile_create {
        if store.profiles.contains_key(name) {
            eprintln!("error: profile '{name}' already exists");
            process::exit(EXIT_PROFILE_EXISTS);
        }
        let mut p = if let Some(ref uri) = args.connect_uri {
            // ConnectParams implements Drop (password wipe), so fields are taken, not moved.
            let mut cp = ConnectParams::from_uri(uri)?;
            let mut prof = Profile::new(name);
            prof.host = Some(std::mem::take(&mut cp.hostname));
            prof.port = Some(std::mem::take(&mut cp.service));
            prof.server = Some(std::mem::take(&mut cp.server));
            prof.database = cp.database.take();
            prof.user = Some(std::mem::take(&mut cp.username));
            prof.password = Some(std::mem::take(&mut cp.password));
            prof.client_locale = Some(std::mem::take(&mut cp.client_locale));
            prof.db_locale = Some(std::mem::take(&mut cp.db_locale));
            prof.ssl_enable = Some(cp.ssl_enable);
            prof.ssl_verify_peer = Some(cp.ssl_verify_peer);
            prof.ssl_ca_file = cp.ssl_ca_file.take();
            prof
        } else {
            let mut prof = Profile::new(name);
            prof.host = args.host.clone();
            prof.port = args.port.clone();
            prof.server = args.server.clone();
            prof.database = args.database.clone();
            prof.user = args.user.clone();
            prof.password = args.password.clone();
            prof.client_locale = args.client_locale.clone();
            prof.db_locale = args.db_locale.clone();
            prof.ssl_enable = args.ssl_enable;
            prof.ssl_verify_peer = args.ssl_verify_peer;
            prof.ssl_ca_file = args.ssl_ca_file.clone();
            prof
        };

        if let Some(ref v) = args.host {
            p.host = Some(v.clone());
        }
        if let Some(ref v) = args.port {
            p.port = Some(v.clone());
        }
        if let Some(ref v) = args.server {
            p.server = Some(v.clone());
        }
        if let Some(ref v) = args.database {
            p.database = Some(v.clone());
        }
        if let Some(ref v) = args.user {
            p.user = Some(v.clone());
        }
        if let Some(ref v) = args.password {
            p.password = Some(v.clone());
        }
        if let Some(ref v) = args.client_locale {
            p.client_locale = Some(v.clone());
        }
        if let Some(ref v) = args.db_locale {
            p.db_locale = Some(v.clone());
        }
        if let Some(v) = args.ssl_enable {
            p.ssl_enable = Some(v);
        }
        if let Some(v) = args.ssl_verify_peer {
            p.ssl_verify_peer = Some(v);
        }
        if let Some(ref v) = args.ssl_ca_file {
            p.ssl_ca_file = Some(v.clone());
        }

        store.profiles.insert(name.clone(), p);
        store.save()?;
        println!("Profile '{name}' created.");
        return Ok(());
    }

    if let Some(ref name) = args.profile_update {
        let p = match store.profiles.get_mut(name) {
            Some(p) => p,
            None => {
                eprintln!("error: profile '{name}' not found");
                process::exit(EXIT_PROFILE_NOT_FOUND);
            }
        };
        if let Some(ref v) = args.host {
            p.host = Some(v.clone());
        }
        if let Some(ref v) = args.port {
            p.port = Some(v.clone());
        }
        if let Some(ref v) = args.server {
            p.server = Some(v.clone());
        }
        if let Some(ref v) = args.database {
            p.database = Some(v.clone());
        }
        if let Some(ref v) = args.user {
            p.user = Some(v.clone());
        }
        if let Some(ref v) = args.password {
            p.password = Some(v.clone());
        }
        if let Some(ref v) = args.client_locale {
            p.client_locale = Some(v.clone());
        }
        if let Some(ref v) = args.db_locale {
            p.db_locale = Some(v.clone());
        }
        if let Some(v) = args.ssl_enable {
            p.ssl_enable = Some(v);
        }
        if let Some(v) = args.ssl_verify_peer {
            p.ssl_verify_peer = Some(v);
        }
        if let Some(ref v) = args.ssl_ca_file {
            p.ssl_ca_file = Some(v.clone());
        }

        store.save()?;
        println!("Profile '{name}' updated.");
        return Ok(());
    }

    if let Some(ref test_name) = args.profile_test
        && store.get(test_name).is_none()
    {
        eprintln!("error: profile '{test_name}' not found");
        process::exit(EXIT_PROFILE_NOT_FOUND);
    }

    let connect_params = match build_connect_params(&args, &store) {
        Ok(cp) => cp,
        Err(e) => {
            eprintln!("error: {e}");
            if e.contains("could not be decrypted") {
                process::exit(EXIT_PROFILE_DECRYPT_FAIL);
            }
            process::exit(EXIT_MISUSE);
        }
    };

    let mut conn = match Connection::connect(connect_params.clone()).await {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: connection failed: {e}");
            process::exit(EXIT_CONN_ERROR);
        }
    };

    let mut rt = ShellRuntime {
        mode: args.mode.unwrap_or(OutputMode::Aligned),
        bail_on_error: args.bail.unwrap_or(true),
        conn_profile: args.profile.clone().or_else(|| store.default_name.clone()),
        ..ShellRuntime::default()
    };
    rt.interrupts.listen();

    if args.profile_test.is_some() {
        match conn.query("SELECT FIRST 1 tabid FROM systables").await {
            Ok(res) => {
                let mut stdout = io::stdout();
                let _ = render_result(&mut stdout, &rt, &res);
                return Ok(());
            }
            Err(e) => {
                eprintln!("error: profile test query failed: {e}");
                process::exit(EXIT_SQL_ERROR);
            }
        }
    }

    // Non-interactive modes: inline command (-c), script file (-f), or piped stdin. Any
    // failure, also one that did not stop the script, gives exit code EXIT_SQL_ERROR.
    let script = if let Some(ref sql) = args.command {
        Some(sql.clone())
    } else if let Some(ref path) = args.file {
        match fs::read_to_string(path) {
            Ok(content) => Some(content),
            Err(e) => {
                eprintln!("error: cannot open script file '{path}': {e}");
                process::exit(EXIT_MISUSE);
            }
        }
    } else if !io::stdin().is_terminal() {
        let mut content = String::new();
        io::stdin().read_to_string(&mut content)?;
        Some(content)
    } else {
        None
    };
    if let Some(script) = script {
        let outcome = run_script(&mut conn, &mut rt, &script).await;
        if outcome.interrupted {
            eprintln!("interrupted");
            process::exit(EXIT_INTERRUPTED);
        }
        if outcome.failed {
            process::exit(EXIT_SQL_ERROR);
        }
        return Ok(());
    }

    // The REPL reports errors and goes on, as in libsqli; bail applies to `.read` files.
    rt.bail_on_error = args.bail.unwrap_or(false);
    // An interrupted INSERT/UPDATE/DELETE discards the connection; the REPL reconnects.
    rt.reconnect = Some(connect_params);

    // Mode: Interactive REPL (rustyline with persistent history and multiline SQL prompts)
    println!(
        "sqlicon-rs {} - interactive shell for Informix",
        env!("CARGO_PKG_VERSION")
    );
    println!("Type '.help' for dot commands or 'exit' / 'quit' to quit.\n");

    let mut rl = rustyline::DefaultEditor::new()?;
    let history_path = ProfileStore::config_dir()
        .ok()
        .map(|d| d.join("history.txt"));
    if let Some(ref hp) = history_path {
        let _ = rl.load_history(hp);
    }

    let mut buffer = StatementBuffer::default();
    loop {
        let prompt = if buffer.is_empty() {
            "sqlicon> "
        } else {
            "...> "
        };
        let line = match rl.readline(prompt) {
            Ok(l) => l,
            Err(rustyline::error::ReadlineError::Interrupted) => {
                if !buffer.is_empty() {
                    eprintln!("^C (cleared pending statement)");
                } else {
                    eprintln!("^C");
                }
                buffer.clear();
                continue;
            }
            Err(rustyline::error::ReadlineError::Eof) => {
                println!();
                if !buffer.is_empty() {
                    eprintln!("warning: discarding incomplete statement");
                }
                break;
            }
            Err(err) => {
                eprintln!("error: readline failed: {err}");
                break;
            }
        };

        let trimmed = line.trim();
        if trimmed.is_empty() && buffer.is_empty() {
            continue;
        }
        let _ = rl.add_history_entry(trimmed);
        if buffer.is_empty()
            && (trimmed.eq_ignore_ascii_case("exit") || trimmed.eq_ignore_ascii_case("quit"))
        {
            break;
        }

        let mut quit = false;
        for item in buffer.push_line(&line) {
            let outcome = run_item(&mut conn, &mut rt, item).await;
            if conn.is_discarded() {
                match reconnect(&rt).await {
                    Ok(fresh) => conn = fresh,
                    Err(e) => {
                        eprintln!("error: reconnect failed: {e}");
                        process::exit(EXIT_CONN_ERROR);
                    }
                }
            }
            if outcome.quit {
                quit = true;
            }
            if outcome.quit || outcome.interrupted {
                break;
            }
        }
        if quit {
            break;
        }
    }

    if let Some(ref hp) = history_path {
        if let Some(parent) = hp.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let _ = rl.save_history(hp);
    }

    Ok(())
}
