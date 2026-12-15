//! Live checks of Ctrl+C (SIGINT) in the `sqlicon-rs` binary: a running INSERT is canceled
//! on the server, a running SELECT stops, and the script ends with exit code 130 (skipped
//! when the server is unreachable).

#![expect(
    clippy::expect_used,
    reason = "test helpers; doc/coding_rust.md allows unwrap/expect in tests"
)]
#![cfg(unix)]

use std::io::{BufRead, BufReader, Read};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

const EXIT_INTERRUPTED: i32 = 130;

/// About 39 million rows: runs for many seconds.
const CARTESIAN: &str = "systables a, systables b, systables c, systables d";

fn reachable() -> bool {
    let host = std::env::var("INFORMIX_HOST").unwrap_or_else(|_| "127.0.0.1".to_string());
    std::net::TcpStream::connect((host.as_str(), 9089)).is_ok()
}

/// Runs `script` with `-c`, sends SIGINT once stderr shows `ready_marker` (plus a moment
/// for the slow statement to start), and returns (exit code, stdout, stderr).
fn interrupt(script: &str, ready_marker: &str, tag: &str) -> (Option<i32>, String, String) {
    let host = std::env::var("INFORMIX_HOST").unwrap_or_else(|_| "127.0.0.1".to_string());
    let home = std::env::temp_dir().join(format!("sqlicon_int_{tag}_{}", std::process::id()));
    std::fs::create_dir_all(&home).expect("temp home");
    let mut child = Command::new(env!("CARGO_BIN_EXE_sqlicon-rs"))
        .env("HOME", &home)
        .args(["--host", &host, "--port", "9089", "--server", "ol_iep"])
        .args(["--database", "stores_demo", "--user", "admin"])
        .args(["--password", "admin", "--mode", "csv", "-c", script])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn sqlicon-rs");

    let stderr = child.stderr.take().expect("stderr");
    let (tx, rx) = mpsc::channel();
    let marker = ready_marker.to_string();
    let reader = std::thread::spawn(move || {
        let mut text = String::new();
        let mut sent = false;
        for line in BufReader::new(stderr).lines().map_while(Result::ok) {
            if !sent && line.contains(&marker) {
                let _ = tx.send(());
                sent = true;
            }
            text.push_str(&line);
            text.push('\n');
        }
        text
    });
    let mut stdout = child.stdout.take().expect("stdout");
    let out_reader = std::thread::spawn(move || {
        let mut text = String::new();
        let _ = stdout.read_to_string(&mut text);
        text
    });

    rx.recv_timeout(Duration::from_secs(30))
        .expect("the script did not reach the slow statement");
    std::thread::sleep(Duration::from_millis(700));
    // SAFETY: plain kill(2) on our own child's pid.
    let rc = unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGINT) };
    assert_eq!(rc, 0, "kill failed");
    let status = child.wait().expect("wait");
    let err = reader.join().expect("stderr reader");
    let out = out_reader.join().expect("stdout reader");
    let _ = std::fs::remove_dir_all(&home);
    (status.code(), out, err)
}

#[test]
fn sigint_cancels_a_running_insert_and_stops_the_script() {
    if !reachable() {
        eprintln!("Skipping live CLI interrupt test: server unreachable");
        return;
    }
    let script = format!(
        "CREATE TEMP TABLE t_int (a INT) WITH NO LOG;\n\
         INSERT INTO t_int SELECT a.tabid FROM {CARTESIAN};\n\
         SELECT 'after' FROM sysmaster:sysdual;"
    );
    let (code, out, err) = interrupt(&script, "0 row(s) affected", "insert");
    assert_eq!(code, Some(EXIT_INTERRUPTED), "stderr: {err}");
    assert!(
        err.contains("error: statement interrupted"),
        "stderr: {err}"
    );
    assert!(!out.contains("after"), "the script must stop: {out}");
}

#[test]
fn sigint_stops_a_running_select() {
    if !reachable() {
        eprintln!("Skipping live CLI interrupt test: server unreachable");
        return;
    }
    let script = format!(
        "SELECT 'ready' FROM sysmaster:sysdual;\n\
         SELECT a.tabid FROM {CARTESIAN};\n\
         SELECT 'after' FROM sysmaster:sysdual;"
    );
    let (code, out, err) = interrupt(&script, "1 row(s)", "select");
    assert_eq!(code, Some(EXIT_INTERRUPTED), "stderr: {err}");
    assert!(
        err.contains("error: statement interrupted"),
        "stderr: {err}"
    );
    assert!(
        out.contains("tabid\n"),
        "the started result keeps its header: {out}"
    );
    assert!(!out.contains("after"), "the script must stop: {out}");
}
