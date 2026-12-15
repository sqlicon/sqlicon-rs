//! Live checks of the `sqlicon-rs` binary's script execution: line-by-line order, bail,
//! `.quit`, and exit codes (skipped when the server is unreachable).

use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

const EXIT_SQL_ERROR: i32 = 1;

fn reachable() -> bool {
    let host = std::env::var("INFORMIX_HOST").unwrap_or_else(|_| "127.0.0.1".to_string());
    std::net::TcpStream::connect((host.as_str(), 9089)).is_ok()
}

/// Runs the binary against `stores_demo` with `script` on stdin or in a file.
fn run(script: &str, via_file: bool, extra: &[&str]) -> Output {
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
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut script_file: Option<PathBuf> = None;
    if via_file {
        let path = home.join(format!("script_{}.sql", script.len()));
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
