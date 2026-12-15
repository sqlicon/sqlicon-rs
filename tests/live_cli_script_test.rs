//! Live checks of the `sqlicon-rs` binary's script execution: line-by-line order, bail,
//! `.quit`, and exit codes (skipped when the server is unreachable).

#![expect(
    clippy::expect_used,
    reason = "test helpers; doc/coding_rust.md allows unwrap/expect in tests"
)]

use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

const EXIT_SQL_ERROR: i32 = 1;

fn reachable() -> bool {
    let host = std::env::var("INFORMIX_HOST").unwrap_or_else(|_| "127.0.0.1".to_string());
    std::net::TcpStream::connect((host.as_str(), 9089)).is_ok()
}

/// Runs the binary against `stores_demo` with `script` on stdin or in a file.
fn run(script: &str, via_file: bool, extra: &[&str]) -> Output {
    run_env(script, via_file, extra, &[])
}

/// As [`run`], with extra environment variables.
fn run_env(script: &str, via_file: bool, extra: &[&str], envs: &[(&str, &str)]) -> Output {
    let host = std::env::var("INFORMIX_HOST").unwrap_or_else(|_| "127.0.0.1".to_string());
    // An empty HOME keeps the user's profiles and history out of the test.
    let home = std::env::temp_dir().join(format!("sqlicon_cli_test_{}", std::process::id()));
    std::fs::create_dir_all(&home).expect("temp home");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_sqlicon-rs"));
    cmd.env("HOME", &home)
        .args(["--host", &host, "--port", "9089", "--server", "ol_iep"])
        .args([
            "--database",
            "stores_demo",
            "--user",
            "admin",
            "--password",
            "admin",
        ])
        .args(extra)
        .envs(envs.iter().copied())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut script_file: Option<PathBuf> = None;
    if via_file {
        // Tests run in parallel and may share a script; each run gets its own file.
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = home.join(format!(
            "script_{}.sql",
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::write(&path, script).expect("write script");
        cmd.arg("-f").arg(&path);
        script_file = Some(path);
    }
    let mut child = cmd.spawn().expect("spawn sqlicon-rs");
    let mut stdin = child.stdin.take().expect("stdin");
    if !via_file {
        stdin.write_all(script.as_bytes()).expect("write stdin");
    }
    drop(stdin);
    let output = child.wait_with_output().expect("wait");
    if let Some(path) = script_file {
        let _ = std::fs::remove_file(path);
    }
    output
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

const FAILING: &str = "\
SELECT 'first' AS a FROM sysmaster:sysdual;
.mode csv
SELECT 'second' AS b FROM sysmaster:sysdual; -- trailing comment
SELECT * FROM no_such_table_xyz;
SELECT 'third' AS c FROM sysmaster:sysdual;
";

#[test]
fn script_runs_in_order_and_bails_by_default() {
    if !reachable() {
        eprintln!("Skipping live CLI script test: server unreachable");
        return;
    }
    for via_file in [true, false] {
        let out = run(FAILING, via_file, &[]);
        let text = stdout(&out);
        assert_eq!(out.status.code(), Some(EXIT_SQL_ERROR), "{text}");
        assert!(text.contains("first"), "{text}");
        // `.mode csv` ran between the statements, not before all of them.
        assert!(text.contains("b\nsecond\n"), "{text}");
        assert!(!text.contains("third"), "bail must stop the script: {text}");
    }
}

#[test]
fn no_bail_continues_but_still_fails() {
    if !reachable() {
        eprintln!("Skipping live CLI script test: server unreachable");
        return;
    }
    let out = run(FAILING, true, &["--no-bail"]);
    let text = stdout(&out);
    assert_eq!(out.status.code(), Some(EXIT_SQL_ERROR), "{text}");
    assert!(text.contains("c\nthird\n"), "{text}");
}

#[test]
fn quit_and_dot_command_errors() {
    if !reachable() {
        eprintln!("Skipping live CLI script test: server unreachable");
        return;
    }
    let quit = run(
        "SELECT 'one' AS a FROM sysmaster:sysdual;\n.quit\nSELECT * FROM no_such_table_xyz;\n",
        true,
        &[],
    );
    assert_eq!(quit.status.code(), Some(0), "{}", stdout(&quit));
    assert!(stdout(&quit).contains("one"));

    let bad_dot = run(
        ".mode nonsense\nSELECT 'after' AS a FROM sysmaster:sysdual;\n",
        true,
        &[],
    );
    assert_eq!(bad_dot.status.code(), Some(EXIT_SQL_ERROR));
    assert!(!stdout(&bad_dot).contains("after"), "{}", stdout(&bad_dot));

    // Unterminated SQL at the end of the input still runs.
    let tail = run("SELECT 'tail' AS a FROM sysmaster:sysdual", false, &[]);
    assert_eq!(tail.status.code(), Some(0));
    assert!(stdout(&tail).contains("tail"));
}

#[test]
fn output_routing_once_and_clean_csv() {
    if !reachable() {
        eprintln!("Skipping live CLI script test: server unreachable");
        return;
    }
    let dir = std::env::temp_dir().join(format!("sqlicon_cli_out_{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let out_file = dir.join("out.txt");
    let once_file = dir.join("once.txt");
    let func = format!("zz_cli_f{}", std::process::id());
    let script = format!(
        "CREATE FUNCTION {func}() RETURNING INT; RETURN 42; END FUNCTION;\n\
         EXECUTE FUNCTION {func}();\n\
         DROP FUNCTION {func};\n\
         /* leading comment */ SELECT 'commented' AS c FROM sysmaster:sysdual;\n\
         .mode csv\n\
         .output {out}\n\
         SELECT 'one' AS a FROM sysmaster:sysdual;\n\
         SELECT 'two' AS a FROM sysmaster:sysdual;\n\
         .output stdout\n\
         .once {once}\n\
         SELECT * FROM no_such_table_xyz;\n\
         SELECT 'oncevalue' AS o FROM sysmaster:sysdual;\n\
         SELECT 'last' AS z FROM sysmaster:sysdual;\n",
        out = out_file.display(),
        once = once_file.display(),
    );
    let out = run(&script, true, &["--no-bail"]);
    let text = stdout(&out);
    let read = |p: &std::path::Path| std::fs::read_to_string(p).unwrap_or_default();
    let (output_file, once_output) = (read(&out_file), read(&once_file));
    let _ = std::fs::remove_dir_all(&dir);
    // Routed by the server's statement type, not the first keyword.
    assert!(text.contains("42"), "EXECUTE FUNCTION lost its row: {text}");
    assert!(text.contains("commented"), "{text}");
    // `.output` keeps one file for both statements instead of truncating per statement.
    assert_eq!(output_file, "a\none\na\ntwo\n");
    // The failing statement left `.once` for the next one.
    assert_eq!(once_output, "o\noncevalue\n");
    // Stdout carries only data: no row counts between the CSV rows.
    assert!(text.ends_with("z\nlast\n"), "{text}");
    assert!(!text.contains("row(s)"), "{text}");
    assert!(String::from_utf8_lossy(&out.stderr).contains("1 row(s)"));
    assert_eq!(out.status.code(), Some(EXIT_SQL_ERROR));
}

#[test]
fn environment_sets_mode_and_bail_and_options_override_it() {
    if !reachable() {
        eprintln!("Skipping live CLI script test: server unreachable");
        return;
    }
    let env = [("SQLI_MODE", "csv"), ("SQLI_BAIL", "off")];
    let out = run_env(FAILING, true, &[], &env);
    let text = stdout(&out);
    assert!(
        text.contains("a\nfirst\n"),
        "SQLI_MODE=csv not applied: {text}"
    );
    assert!(text.contains("third"), "SQLI_BAIL=off not applied: {text}");

    let out = run_env(FAILING, true, &["--mode", "json", "--bail"], &env);
    let text = stdout(&out);
    assert!(text.contains("\"a\": \"first\""), "--mode must win: {text}");
    assert!(!text.contains("third"), "--bail must win: {text}");

    let bad = run_env(
        "SELECT 1 FROM sysmaster:sysdual;",
        true,
        &[],
        &[("SQLI_BAIL", "maybe")],
    );
    assert_eq!(
        bad.status.code(),
        Some(3),
        "invalid SQLI_BAIL is a usage error"
    );
}
