//! A scriptable SQLI server for offline scenario tests, after libsqli's mock server in
//! `test/test_integration.c`.
//!
//! [`ScriptedServer`] listens on a loopback TCP port. A test accepts the client's connection
//! as a [`Peer`], optionally replays the handshake ([`Peer::handshake`]: CONREQ, CONACC
//! captured from Informix 14.10, SQ_PROTOCOLS, SQ_INFO, SQ_DBOPEN), and then reads request
//! groups and writes scripted replies built with the helpers at the end of this module.
//!
//! Request framing: a client group ends with an `SQ_EOT` word. A payload word can also be
//! 12, so [`Peer::read_group`] only ends a group at an `SQ_EOT` word after which the client
//! sends nothing more for [`GROUP_QUIET`]; the client writes each group in one go and then
//! waits for the reply.
#![allow(dead_code)]

use sqlicon_rs::ConnectParams;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// SQLI opcodes used in scripts.
pub mod op {
    pub const COMMAND: u16 = 1;
    pub const PREPARE: u16 = 2;
    pub const CURNAME: u16 = 3;
    pub const ID: u16 = 4;
    pub const BIND: u16 = 5;
    pub const OPEN: u16 = 6;
    pub const EXECUTE: u16 = 7;
    pub const DESCRIBE: u16 = 8;
    pub const NFETCH: u16 = 9;
    pub const CLOSE: u16 = 10;
    pub const RELEASE: u16 = 11;
    pub const EOT: u16 = 12;
    pub const ERR: u16 = 13;
    pub const TUPLE: u16 = 14;
    pub const DONE: u16 = 15;
    pub const COMMIT: u16 = 19;
    pub const SFETCH: u16 = 23;
    pub const SCROLL: u16 = 24;
    pub const DBOPEN: u16 = 36;
    pub const BLOB: u16 = 39;
    pub const FETCHBLOB: u16 = 38;
    pub const EXIT: u16 = 56;
    pub const INSERTDONE: u16 = 94;
    pub const PROTOCOLS: u16 = 126;
    pub const CHALLENGE: u16 = 129;
    pub const RESPONSE: u16 = 130;
    pub const ACK: u16 = 128;
}

/// How long the client must stay silent after an `SQ_EOT` word for the group to end.
pub const GROUP_QUIET: Duration = Duration::from_millis(30);

/// Upper bound for any single wait, so a broken script fails instead of hanging.
pub const STEP_TIMEOUT: Duration = Duration::from_secs(10);

/// CONACC body captured from Informix 14.10 (`ol_iep`), as in `handshake.rs`'s tests.
pub const CAPTURED_CONACC: &str = "006400650000003d0006494545454900006c737276696e66780000000000002d496e666f726d69782044796e616d6963205365727665722056657273696f6e20392e35392e4643313357313000000773657269616c0000066f6c5f6965000000013c00000000000000000000000000006f6e0000000000000000003d736f6374637000000000000000660000000000000000000000140000006b000000000000001900000000000d66353536336631663331373200000000022f00006e0004000000000074002f000003e8000003e800252f6f70742f696e666f726d69782f31342e31302e31332e31302f62696e2f6f6e696e697400007f";

pub fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex fixture"))
        .collect()
}

/// SL packet types.
pub const SL_CONACC: u8 = 2;
pub const SL_CONREJ: u8 = 3;
pub const SL_REDIRECT: u8 = 13;

/// Wraps an SL body in its 6-byte header (`pdu_size`, type, SQLI attribute).
pub fn sl_packet(sl_type: u8, body: &[u8]) -> Vec<u8> {
    let size = u16::try_from(body.len() + 6).expect("SL packet fits");
    let mut out = size.to_be_bytes().to_vec();
    out.extend_from_slice(&[sl_type, 60, 0, 0]);
    out.extend_from_slice(body);
    out
}

/// The captured CONACC body with `svc_error` in its tag 102 (body offset 136, svcError at
/// tag + 6), which is what a CONREJ carries.
pub fn conrej_body(svc_error: i16) -> Vec<u8> {
    const TAG_102: usize = 136;
    let mut body = hex(CAPTURED_CONACC);
    assert_eq!(
        &body[TAG_102..TAG_102 + 2],
        &[0, 102],
        "tag 102 in the capture"
    );
    body[TAG_102 + 6..TAG_102 + 8].copy_from_slice(&svc_error.to_be_bytes());
    body
}

/// SQ_PROTOCOLS reply options (the bits `ServerCapabilities::parse_protocols` reads).
#[derive(Clone, Copy, Debug)]
pub struct Protocols {
    pub wide_tuples: bool,
    pub pam: bool,
    pub remove_64k_limit: bool,
    pub extended_describe: bool,
}

impl Default for Protocols {
    /// What libsqli's mock negotiates: wide tuples only, so 16-bit lengths.
    fn default() -> Self {
        Self {
            wide_tuples: true,
            pam: false,
            remove_64k_limit: false,
            extended_describe: false,
        }
    }
}

impl Protocols {
    pub fn reply(self) -> Vec<u8> {
        let mut bits = [0u8; 9];
        if self.wide_tuples {
            bits[3] |= 0x04;
        }
        if self.pam {
            bits[5] |= 0x08;
        }
        if self.remove_64k_limit {
            bits[7] |= 0x02;
        }
        if self.extended_describe {
            bits[7] |= 0x01;
        }
        let mut out = vec![0, 126, 0, 9];
        out.extend_from_slice(&bits);
        out.extend_from_slice(&[0, 0, 12]); // pad, SQ_EOT
        out
    }
}

pub struct ScriptedServer {
    listener: TcpListener,
    pub port: u16,
}

impl ScriptedServer {
    pub async fn bind() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("local addr").port();
        Self { listener, port }
    }

    /// Parameters for this server: database `testdb`, user/password `test`.
    pub fn params(&self) -> ConnectParams {
        let mut params = ConnectParams::new("127.0.0.1", self.port.to_string(), "ol_test")
            .database("testdb")
            .credentials("test", "test");
        params.io_timeout = Some(STEP_TIMEOUT);
        params
    }

    pub async fn accept(&self) -> Peer {
        let (stream, _) = tokio::time::timeout(STEP_TIMEOUT, self.listener.accept())
            .await
            .expect("client did not connect")
            .expect("accept");
        Peer { stream }
    }

    /// Whether a client connects within `wait`.
    pub async fn connects_within(&self, wait: Duration) -> bool {
        tokio::time::timeout(wait, self.listener.accept())
            .await
            .is_ok()
    }
}

pub struct Peer {
    pub stream: TcpStream,
}

impl Peer {
    pub async fn send(&mut self, bytes: &[u8]) {
        self.stream.write_all(bytes).await.expect("send");
        self.stream.flush().await.expect("flush");
    }

    /// Sends `bytes` in two writes, `split` bytes first, with a pause between them.
    pub async fn send_fragmented(&mut self, bytes: &[u8], split: usize) {
        self.send(&bytes[..split]).await;
        tokio::time::sleep(Duration::from_millis(20)).await;
        self.send(&bytes[split..]).await;
    }

    pub async fn read_exact(&mut self, n: usize) -> Vec<u8> {
        let mut buf = vec![0u8; n];
        tokio::time::timeout(STEP_TIMEOUT, self.stream.read_exact(&mut buf))
            .await
            .expect("client did not send")
            .expect("read");
        buf
    }

    /// Reads an SL-framed packet (the CONREQ) and returns it whole.
    pub async fn read_sl_packet(&mut self) -> Vec<u8> {
        let mut packet = self.read_exact(6).await;
        let size = usize::from(u16::from_be_bytes([packet[0], packet[1]]));
        packet.extend(self.read_exact(size - 6).await);
        packet
    }

    /// Reads one request group (see the module docs for the framing rule).
    pub async fn read_group(&mut self) -> Vec<u8> {
        let mut group = Vec::new();
        loop {
            let word = self.read_exact(2).await;
            group.extend_from_slice(&word);
            if word == [0, 12] {
                let mut probe = [0u8; 1];
                match tokio::time::timeout(GROUP_QUIET, self.stream.peek(&mut probe)).await {
                    Err(_) | Ok(Ok(0)) => return group,
                    Ok(_) => {}
                }
            }
        }
    }

    /// Reads everything until the client closes the socket.
    pub async fn read_to_end(&mut self) -> Vec<u8> {
        let mut rest = Vec::new();
        tokio::time::timeout(STEP_TIMEOUT, self.stream.read_to_end(&mut rest))
            .await
            .expect("client did not close")
            .expect("read");
        rest
    }

    /// Replays a successful handshake: CONREQ, CONACC, SQ_PROTOCOLS with `protocols`,
    /// SQ_INFO and, if the client opens a database, SQ_DBOPEN.
    pub async fn handshake(&mut self, protocols: Protocols, opens_database: bool) {
        self.read_sl_packet().await;
        self.send(&sl_packet(SL_CONACC, &hex(CAPTURED_CONACC)))
            .await;
        let request = self.read_group().await;
        assert_eq!(
            &request[..2],
            &op::PROTOCOLS.to_be_bytes(),
            "SQ_PROTOCOLS expected"
        );
        self.send(&protocols.reply()).await;
        self.accept_info().await;
        if opens_database {
            let request = self.read_group().await;
            assert_eq!(
                &request[..2],
                &op::DBOPEN.to_be_bytes(),
                "SQ_DBOPEN expected"
            );
            self.send(&[done(0), eot()].concat()).await;
        }
    }

    /// Reads SQ_INFO and answers with SQ_EOT.
    pub async fn accept_info(&mut self) {
        let request = self.read_group().await;
        assert_eq!(&request[..2], &81u16.to_be_bytes(), "SQ_INFO expected");
        self.send(&eot()).await;
    }
}

/// The command of a request group: the first opcode, or the one after `SQ_ID <stmt>`.
pub fn command(request: &[u8]) -> u16 {
    let word = |i: usize| u16::from_be_bytes([request[i], request[i + 1]]);
    if word(0) == op::ID { word(4) } else { word(0) }
}

/// The opcodes of a request at word positions, for loose "contains" checks.
pub fn words(request: &[u8]) -> Vec<u16> {
    request
        .chunks_exact(2)
        .map(|w| u16::from_be_bytes([w[0], w[1]]))
        .collect()
}

// ---------------------------------------------------------------------------------------
// Reply builders
// ---------------------------------------------------------------------------------------

pub fn eot() -> Vec<u8> {
    op::EOT.to_be_bytes().to_vec()
}

/// SQ_DONE with `rows` (narrow row-id layout, errd1 0).
pub fn done(rows: i32) -> Vec<u8> {
    done_with_serial(rows, 0)
}

pub fn done_with_serial(rows: i32, errd1: u32) -> Vec<u8> {
    let mut out = op::DONE.to_be_bytes().to_vec();
    out.extend_from_slice(&0u16.to_be_bytes()); // warnings
    out.extend_from_slice(&rows.to_be_bytes());
    out.extend_from_slice(&0i32.to_be_bytes()); // row id
    out.extend_from_slice(&errd1.to_be_bytes());
    out
}

/// A column for [`describe`]: name, type code, encoded length.
pub struct Col<'a>(pub &'a str, pub u16, pub u16);

pub const INT: u16 = 2;
pub const VARCHAR: u16 = 13;
pub const BYTE: u16 = 11;
pub const TEXT: u16 = 12;

/// SQ_DESCRIBE (non-extended layout) for `columns`, packed one after another.
pub fn describe(statement_type: u16, statement_id: u16, columns: &[Col<'_>]) -> Vec<u8> {
    let mut names = Vec::new();
    for c in columns {
        names.extend_from_slice(c.0.as_bytes());
        names.push(0);
    }
    let tuple_size: u16 = columns.iter().map(|c| c.2).sum();
    let mut out = op::DESCRIBE.to_be_bytes().to_vec();
    out.extend_from_slice(&statement_type.to_be_bytes());
    out.extend_from_slice(&statement_id.to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes()); // cost
    out.extend_from_slice(&tuple_size.to_be_bytes());
    out.extend_from_slice(&u16::try_from(columns.len()).unwrap().to_be_bytes());
    out.extend_from_slice(&u16::try_from(names.len()).unwrap().to_be_bytes());
    let mut offset = 0u32;
    let mut name_index = 0u32;
    for c in columns {
        out.extend_from_slice(&name_index.to_be_bytes()); // field index
        out.extend_from_slice(&offset.to_be_bytes()); // tuple offset
        out.extend_from_slice(&c.1.to_be_bytes());
        out.extend_from_slice(&c.2.to_be_bytes());
        offset += u32::from(c.2);
        name_index += u32::try_from(c.0.len()).unwrap() + 1;
    }
    out.extend_from_slice(&names);
    if names.len() % 2 != 0 {
        out.push(0);
    }
    out
}

/// SQ_TUPLE carrying `payload`.
pub fn tuple(payload: &[u8]) -> Vec<u8> {
    let mut out = op::TUPLE.to_be_bytes().to_vec();
    out.extend_from_slice(&0u16.to_be_bytes()); // warnings
    out.extend_from_slice(&u32::try_from(payload.len()).unwrap().to_be_bytes());
    out.extend_from_slice(payload);
    if payload.len() % 2 != 0 {
        out.push(0);
    }
    out
}

/// A tuple of big-endian INTs.
pub fn int_tuple(values: &[i32]) -> Vec<u8> {
    tuple(
        &values
            .iter()
            .flat_map(|v| v.to_be_bytes())
            .collect::<Vec<_>>(),
    )
}

/// SQ_ERR with a 2-byte statement offset (no `remove_64k_limit`) and `message`.
pub fn err(sqlcode: i16, isamcode: i16, message: &str) -> Vec<u8> {
    let mut out = op::ERR.to_be_bytes().to_vec();
    out.extend_from_slice(&sqlcode.to_be_bytes());
    out.extend_from_slice(&isamcode.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes()); // statement offset
    out.extend_from_slice(&u16::try_from(message.len()).unwrap().to_be_bytes());
    out.extend_from_slice(message.as_bytes());
    if message.len() % 2 != 0 {
        out.push(0);
    }
    out
}
