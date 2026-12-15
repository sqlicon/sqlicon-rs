//! Handshake message generation and parsing (CONREQ, CONACC, SQ_PROTOCOLS, SQ_INFO, SQ_DBOPEN).

use crate::connection::capabilities::ServerCapabilities;
use crate::connection::params::ConnectParams;
use crate::error::{Error, Result};
use crate::protocol::constants::*;
use crate::protocol::opcodes::Opcode;
use crate::protocol::sl_header::SlHeader;
use bytes::{BufMut, BytesMut};
use tracing::debug;

/// `len` as a 2-byte wire length, or [`Error::OutOfRange`] naming `what`.
fn wire_len(len: usize, what: &str) -> Result<u16> {
    u16::try_from(len)
        .map_err(|_| Error::OutOfRange(format!("{what} exceeds the 65535-byte wire limit")))
}

/// Writes `[u16 length][bytes]`.
fn put_counted(buf: &mut BytesMut, bytes: &[u8], what: &str) -> Result<()> {
    buf.put_u16(wire_len(bytes.len(), what)?);
    buf.put_slice(bytes);
    Ok(())
}

/// Writes `[u16 length counting the NUL][bytes][NUL]`.
fn put_nul_terminated(buf: &mut BytesMut, bytes: &[u8], what: &str) -> Result<()> {
    buf.put_u16(wire_len(bytes.len() + 1, what)?);
    buf.put_slice(bytes);
    buf.put_u8(0);
    Ok(())
}

/// Builds the complete `CONREQ` frame (SL Header + ASC-BINARY body).
///
/// # Errors
/// Returns [`Error::OutOfRange`] if a field or the frame exceeds its 16-bit wire length.
pub fn build_conreq_packet(params: &ConnectParams, transport: &str) -> Result<BytesMut> {
    // The body is built with zeros in place of the password, so its growth never frees a
    // buffer holding the password. The password goes straight into the frame, which is
    // allocated at its exact final size and never reallocates.
    let mut body = BytesMut::with_capacity(512);
    let password_at = write_conreq_body(&mut body, params, transport)?;
    let password = params.password.as_bytes();
    let pdu_size = wire_len(SL_HEADER_SIZE + body.len(), "CONREQ frame")?;
    let sl_header = SlHeader::new(pdu_size, SL_TYPE_CONREQ, SL_PROT_SQLI, 0);
    let mut frame = BytesMut::with_capacity(usize::from(pdu_size));
    sl_header.encode(&mut frame);
    frame.put_slice(&body);
    let start = SL_HEADER_SIZE + password_at;
    frame
        .get_mut(start..start + password.len())
        .ok_or_else(|| Error::OutOfRange("CONREQ password field outside the frame".into()))?
        .copy_from_slice(password);
    Ok(frame)
}

/// Writes the ASC-BINARY body of `CONREQ` into `body`, with zeros in place of the password
/// bytes, and returns the offset in `body` where the password belongs.
fn write_conreq_body(
    body: &mut BytesMut,
    params: &ConnectParams,
    transport: &str,
) -> Result<usize> {
    // Tag 100: ASC-BINARY wrapper
    body.put_u16(TAG_ASC_BINARY);

    // Tag 101: Version/Capability block
    body.put_u16(TAG_VERSION_CAPS);

    // Protocol version = 61
    body.put_u32(SQLI_PROTO_VERSION);

    // Float type: length(2) + "IEEEM\0" = 8 bytes
    put_counted(body, b"IEEEM\0", "float type")?;

    // Tag 108: Product type (12 bytes: "sqlexec\0\0\0\0\0")
    body.put_u16(TAG_PRODUCT_TYPE);
    let mut prod = [0u8; 12];
    prod[..7].copy_from_slice(b"sqlexec");
    body.put_slice(&prod);

    // Product version: "9.280\0"
    put_counted(body, b"9.280\0", "product version")?;

    // RDS number: "RDS#R000000\0"
    put_counted(body, b"RDS#R000000\0", "RDS number")?;

    // App ID: "sqli\0"
    put_counted(body, b"sqli\0", "app id")?;

    // Capabilities
    body.put_i32(SQLI_CLIENT_CAP_1); // Cap_1
    body.put_i32(0);                 // Cap_2
    body.put_i32(0);                 // Cap_3
    body.put_u16(1);                 // flags = 1

    // Username (len + user + NUL)
    put_nul_terminated(body, params.username.as_bytes(), "username")?;

    // Password (len + pass + NUL); the caller fills in the bytes.
    let password_at = body.len() + 2;
    put_nul_terminated(body, &vec![0; params.password.len()], "password")?;

    // Protocol name: 8 bytes, "ol\0\0\0\0\0\0"
    let mut proto_name = [0u8; 8];
    proto_name[..2].copy_from_slice(b"ol");
    body.put_slice(&proto_name);

    // Protocol version: 4-byte BE integer = 61
    body.put_u32(SQLI_PROTO_VERSION);

    // Transport: 8 bytes fixed
    let mut transport_name = [0u8; 8];
    for (dst, src) in transport_name.iter_mut().zip(transport.bytes().take(7)) {
        *dst = src;
    }
    body.put_slice(&transport_name);

    // Network level: 4-byte int = 1
    body.put_u32(1);

    // Tag 104: Statement options (type=11, stmtoptions=3)
    body.put_u16(TAG_STMT_OPTIONS);
    body.put_u16(11);
    body.put_u32(3);

    // Server name (len + srv + NUL)
    put_nul_terminated(body, params.server.as_bytes(), "server name")?;

    // Database name: empty (len=0)
    body.put_u16(0);

    // Reserved four shorts = 0
    body.put_u16(0);
    body.put_u16(0);
    body.put_u16(0);
    body.put_u16(0);

    // Tag 106: Environment variables
    body.put_u16(TAG_ENV_VARS);
    let env_pairs: &[(&str, &str)] = &[
        ("DBPATH", "."),
        ("CLIENT_LOCALE", &params.client_locale),
        ("CLNT_PAM_CAPABLE", "1"),
        ("IFX_UPDDESC", "1"),
        ("DB_LOCALE", &params.db_locale),
        ("NODEFDAC", "no"),
    ];

    body.put_u16(wire_len(env_pairs.len(), "environment")?);
    for (k, v) in env_pairs {
        put_nul_terminated(body, k.as_bytes(), "environment name")?;
        put_nul_terminated(body, v.as_bytes(), k)?;
    }

    // Tag 107: Environment info
    body.put_u16(TAG_ENV_INFO);
    body.put_u32(0); // reserved
    body.put_u32(std::process::id()); // PID
    body.put_u32(0); // Thread ID placeholder

    // Hostname
    put_nul_terminated(body, params.hostname.as_bytes(), "hostname")?;

    // 2-byte reserved
    body.put_u16(0);

    // CWD
    let cwd = std::env::current_dir()
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_else(|_| ".".into());
    put_nul_terminated(body, cwd.as_bytes(), "working directory")?;

    // Tag 116: App name block
    let app_name = b"sqlicon\0";
    body.put_u16(TAG_APP_NAME);
    body.put_u16(wire_len(10 + app_name.len(), "app name block")?);
    body.put_u32(0);
    body.put_u32(0);
    put_counted(body, app_name, "app name")?;

    // Tag 127: End
    body.put_u16(TAG_END);
    Ok(password_at)
}

/// Helper to get application path for IPC preamble (Tag 0x0074).
fn get_ipc_app_path() -> String {
    if let Ok(p) = std::env::var("SQLI_IPC_APP_PATH")
        && !p.is_empty()
    {
        return p;
    }

    #[cfg(windows)]
    {
        "sqlicon.exe".to_string()
    }
    #[cfg(not(windows))]
    {
        let dbaccess = std::path::Path::new("/usr/lib/informix/current/bin/dbaccess");
        if dbaccess.exists() {
            if let Ok(canon) = dbaccess.canonicalize() {
                return canon.to_string_lossy().to_string();
            }
            return "/usr/lib/informix/current/bin/dbaccess".to_string();
        }
        if let Ok(exe) = std::env::current_exe() {
            return exe.to_string_lossy().to_string();
        }
        "sqlicon".to_string()
    }
}

/// Builds the `onipcstr` IPC connection preamble ("sqAZ..." + Base64 payload + NUL).
pub fn build_ipc_preamble(params: &ConnectParams) -> Result<Vec<u8>> {
    let dl = if !params.db_locale.is_empty() {
        &params.db_locale
    } else {
        "en_US.utf8"
    };

    let legacy_style = params.username != "informix";
    let user = &params.username;
    let version = "9.240";

    // Text header
    let prod_str = if legacy_style {
        format!("sqlexec {user:<6} {version} serial -p -fIEEEI ")
    } else {
        format!("sqlexec {user:<9} {version} serial -p -fIEEEI ")
    };

    let client_locale_out = if !params.client_locale.is_empty() {
        &params.client_locale
    } else {
        dl
    };

    let env_str = format!(
        "DBPATH=//{} CLIENT_LOCALE={} NODEFDAC=no CLNT_PAM_CAPABLE=1 DB_LOCALE={} ",
        params.server, client_locale_out, dl
    );

    let text_header = format!("{prod_str}{env_str}:");

    // Binary body (before Base64)
    let mut body = BytesMut::with_capacity(512);

    // Fixed prefix (66 bytes)
    body.put_u16(0x006D);
    body.put_u16(0x0000);
    body.put_u16(0x003D);
    body.put_slice(b"on");
    body.put_bytes(0, 8);

    body.put_u16(0x003D);
    body.put_slice(b"ipcstr");
    body.put_bytes(0, 4);
    body.put_u16(0x0001);
    body.put_u16(0x0000);

    body.put_u16(0x013C);
    body.put_u16(0x0000);
    body.put_u16(0x0000);

    body.put_bytes(0, 4);
    body.put_slice(b"sqlexec");
    body.put_bytes(0, 5);

    body.put_u16(0x0005);
    body.put_slice(b"sqli\0");

    body.put_u16(0x0006);
    body.put_u16(0x0000);
    body.put_u16(0x0003);

    // Variable fields
    // Server name: len(2) + name + NUL
    put_nul_terminated(&mut body, params.server.as_bytes(), "server name")?;

    // Tag 0x006B: tag + zero(4) + PID(4) + zero(4)
    body.put_u16(0x006B);
    body.put_bytes(0, 4);
    body.put_u32(std::process::id());
    body.put_bytes(0, 4);

    // Hostname: len(2) + name + NUL + two trailing NULs
    let hostname = match std::env::var("HOSTNAME") {
        Ok(h) if !h.is_empty() => h,
        _ => {
            #[cfg(unix)]
            {
                let mut buf = [0u8; 256];
                // SAFETY: `buf` is a live, writable array and `gethostname` writes at most
                // `buf.len()` bytes into it.
                let rc = unsafe { libc::gethostname(buf.as_mut_ptr().cast(), buf.len()) };
                // POSIX leaves a truncated name without NUL; read up to the first NUL inside
                // `buf` instead of trusting one to be there.
                match std::ffi::CStr::from_bytes_until_nul(&buf) {
                    Ok(c_str) if rc == 0 => c_str.to_string_lossy().to_string(),
                    _ => "localhost".to_string(),
                }
            }
            #[cfg(not(unix))]
            {
                "localhost".to_string()
            }
        }
    };
    put_nul_terminated(&mut body, hostname.as_bytes(), "hostname")?;
    body.put_slice(&[0, 0]);

    // CWD: len(2) + path + NUL
    let cwd = std::env::current_dir()
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_else(|_| ".".into());
    put_nul_terminated(&mut body, cwd.as_bytes(), "working directory")?;

    // Tag 0x006E: value = 2
    body.put_u16(0x006E);
    body.put_u16(0x0004);
    body.put_u32(2);

    // Tag 0x0074: container tag wrapping TID/tag info and client app path
    let app_path = get_ipc_app_path();
    let app_bytes = app_path.as_bytes();
    let tag74_len = 4 + 4 + 2 + app_bytes.len() + 1;

    body.put_u16(0x0074);
    body.put_u16(wire_len(tag74_len, "IPC tag 0x0074")?);
    body.put_u16(0x0000);
    body.put_u16(if legacy_style { 0x03E8 } else { 0x03E7 });
    body.put_slice(&[0, 0]);
    if legacy_style {
        body.put_slice(&[0x03, 0xE8]);
    } else {
        body.put_slice(&[0x03, 0xDD]);
    }
    put_nul_terminated(&mut body, app_bytes, "application path")?;

    // End marker
    body.put_u16(0x007F);

    // Base64 encode the binary body
    let b64_body = crate::protocol::asc::encode_ipc_b64(&body);

    // Compute total preamble length to construct the dynamic magic header
    // magic header = "sq" + 8 chars Base64 = 10 bytes
    // rest_len = length of text_header + b64_body + 1 (NUL) + 6 (magic chars 4..9)
    // In libsqli: rest_len = p - 4, where p = 10 + text_header.len() + b64_body.len() + 1
    let full_len = 10 + text_header.len() + b64_body.len() + 1;
    let rest_len = full_len - 4;

    let [len_hi, len_lo] = wire_len(rest_len, "IPC preamble")?.to_be_bytes();
    let magic_header_bin = [len_hi, len_lo, 0x01, 0x3D, 0x00, 0x00];

    let magic_b64 = crate::protocol::asc::encode_ipc_b64(&magic_header_bin);
    if magic_b64.len() != 8 {
        return Err(Error::Protocol("Failed to encode IPC magic header".into()));
    }

    let mut preamble = Vec::with_capacity(full_len);
    preamble.extend_from_slice(b"sq");
    preamble.extend_from_slice(magic_b64.as_bytes());
    preamble.extend_from_slice(text_header.as_bytes());
    preamble.extend_from_slice(b64_body.as_bytes());
    preamble.push(0); // NUL terminator

    Ok(preamble)
}

/// Parses the ASC-BINARY body of `CONACC` or `CONREJ`, as libsqli's `parse_conacc_body`:
/// walks the fixed header fields up to `Cap_1`, then scans for tag 102 and its `svcError`.
/// A field that overruns the body ends the walk early; the scan for tag 102 still runs
/// from there, so a rejection is never mistaken for an acceptance.
///
/// # Errors
/// Returns [`Error::Protocol`] for a body shorter than 4 bytes and [`Error::Server`] with
/// the `svcError` as SQLCODE when the server reports one; see [`read_svc_error`].
pub fn parse_conacc_body(body: &[u8]) -> Result<ServerCapabilities> {
    if body.len() < 4 {
        return Err(Error::Protocol("CONACC body too short".into()));
    }

    let mut caps = ServerCapabilities::default();
    let mut pos = 0;
    // Tags 100/101 (4), protocol version (4), float type, tag 108 + 12 bytes, product
    // version, RDS, App ID, Cap_1, then Cap_2, Cap_3 and flags (10).
    let header_walked = (|| {
        skip(body, &mut pos, 8)?;
        skip_counted(body, &mut pos)?;
        skip(body, &mut pos, 14)?;
        for _ in 0..3 {
            skip_counted(body, &mut pos)?;
        }
        let cap = body.get(pos..)?.first_chunk::<4>()?;
        caps.cap_1 = i32::from_be_bytes(*cap);
        pos += 4;
        skip(body, &mut pos, 10)
    })();
    if header_walked.is_none() {
        debug!("CONACC header ends early at offset {pos}; scanning for tag 102 from there");
    }

    // Scan forward for tag 102 to check svcError.
    while let Some(field) = body.get(pos..).filter(|rest| rest.len() >= SVC_ERROR_END) {
        let tag = field
            .first_chunk::<2>()
            .map_or(0, |t| u16::from_be_bytes(*t));
        if tag == 102 {
            return match read_svc_error(field) {
                Some(err) => Err(err),
                None => Ok(caps),
            };
        }
        if tag == TAG_END {
            break;
        }
        pos += 1;
    }

    Ok(caps)
}

/// Offset of `svcError` (i16) from the start of tag 102. Before it sit a 4-byte and a
/// 2-byte field that every captured rejection leaves zero.
const SVC_ERROR_AT: usize = 8;
/// End of `svcError`, the shortest tag 102 field the scan looks at.
const SVC_ERROR_END: usize = SVC_ERROR_AT + 2;
/// Offset of the length (u16) of the reason text, which follows the text directly
/// without padding. Between `svcError` and the length sit four 2-byte fields whose
/// meaning is unknown.
const SVC_TEXT_LEN_AT: usize = 18;

/// Reads the tag 102 field that starts `field`, as captured from rejections by Informix
/// 14.10 (all big endian):
///
/// ```text
/// +0  00 66           tag 102
/// +2  i32, +6 i16     zero in every capture
/// +8  i16             svcError, e.g. -761, -951, -27010
/// +10 4 x u16         unknown
/// +18 u16 len, text   reason: the right server name for -761, user@host for -951
/// ```
///
/// Returns `None` for `svcError` 0, else the error as [`Error::Server`] with the reason
/// text as its message, which fills in the catalog text.
fn read_svc_error(field: &[u8]) -> Option<Error> {
    let code = field
        .get(SVC_ERROR_AT..SVC_ERROR_END)?
        .first_chunk::<2>()
        .map(|c| i16::from_be_bytes(*c))
        .filter(|&code| code != 0)?;
    let reason = field
        .get(SVC_TEXT_LEN_AT..)
        .and_then(<[u8]>::first_chunk::<2>)
        .map(|len| usize::from(u16::from_be_bytes(*len)))
        .and_then(|len| field.get(SVC_TEXT_LEN_AT + 2..)?.get(..len))
        .map(|text| String::from_utf8_lossy(text).into_owned())
        .unwrap_or_default();
    Some(Error::Server {
        sqlcode: i32::from(code),
        isamcode: 0,
        sqlstate: String::new(),
        message: reason,
    })
}

/// Advances `pos` by `n` if the body holds that many more bytes.
fn skip(body: &[u8], pos: &mut usize, n: usize) -> Option<()> {
    let end = pos.checked_add(n).filter(|&end| end <= body.len())?;
    *pos = end;
    Some(())
}

/// Skips a `[u16 length][data]` field. As in libsqli, the length is consumed even when its
/// data overruns the body.
fn skip_counted(body: &[u8], pos: &mut usize) -> Option<()> {
    let len = body.get(*pos..)?.first_chunk::<2>()?;
    let len = usize::from(u16::from_be_bytes(*len));
    *pos += 2;
    skip(body, pos, len)
}

/// Builds the `SQ_PROTOCOLS` exchange request packet.
pub fn build_sq_protocols_packet() -> BytesMut {
    let mut buf = BytesMut::with_capacity(16);
    buf.put_u16(Opcode::Protocols as u16); // 126
    buf.put_u16(9); // length = 9
    buf.put_slice(&[
        0xFF, 0xFC, 0x7F, 0xFC, 0x3C, 0x8C, 0xAA, 0x97, 0x06, 0x00, // 9 bytes + 1 pad
    ]);
    buf.put_u16(Opcode::Eot as u16); // chained SQ_EOT (12)
    buf
}

/// Builds the `SQ_INFO` environment variables packet.
#[expect(
    clippy::expect_used,
    reason = "the entries are the two short literals in write_sq_info; every length fits in u16"
)]
pub fn build_sq_info_packet() -> BytesMut {
    write_sq_info().expect("SQ_INFO literals fit the 16-bit wire lengths")
}

fn write_sq_info() -> Result<BytesMut> {
    let envs: &[(&str, &str)] = &[
        ("DBTEMP", "/tmp"),
        ("SUBQCACHE SZ", "10"),
    ];

    let mut max_name: usize = 0;
    let mut max_val: usize = 0;
    let mut tot_len: usize = 4; // 4 = max_name(2) + max_val(2)

    for (k, v) in envs {
        let nlp = (k.len() + 1) & !1;
        let vlp = (v.len() + 1) & !1;
        tot_len += 2 + nlp + 2 + vlp;
        if nlp > max_name { max_name = nlp; }
        if vlp > max_val { max_val = vlp; }
    }
    tot_len += 4; // end_name(2) + end_val(2)

    let mut buf = BytesMut::with_capacity(64);
    buf.put_u16(Opcode::Info as u16); // 81
    buf.put_u16(6); // item_type = 6
    buf.put_u16(wire_len(tot_len, "SQ_INFO")?);
    buf.put_u16(wire_len(max_name, "SQ_INFO name")?);
    buf.put_u16(wire_len(max_val, "SQ_INFO value")?);

    for (k, v) in envs {
        put_counted(&mut buf, k.as_bytes(), "SQ_INFO name")?;
        if !k.len().is_multiple_of(2) { buf.put_u8(0); }

        put_counted(&mut buf, v.as_bytes(), "SQ_INFO value")?;
        if !v.len().is_multiple_of(2) { buf.put_u8(0); }
    }

    buf.put_u16(0); // end_name
    buf.put_u16(0); // end_val
    buf.put_u16(Opcode::Eot as u16); // chained SQ_EOT

    Ok(buf)
}

/// Builds the `SQ_DBOPEN` packet.
///
/// # Errors
/// Returns [`Error::OutOfRange`] if the database name exceeds the 65535-byte wire field.
pub fn build_sq_dbopen_packet(db_name: &str) -> Result<BytesMut> {
    let db = if db_name.is_empty() { "informix" } else { db_name };
    let db_bytes = db.as_bytes();

    let mut buf = BytesMut::with_capacity(32);
    buf.put_u16(Opcode::Dbopen as u16); // 36
    put_counted(&mut buf, db_bytes, "database name")?;
    if !db_bytes.len().is_multiple_of(2) {
        buf.put_u8(0); // pad to even
    }
    buf.put_u16(0); // flags = 0
    buf.put_u16(Opcode::Eot as u16); // chained SQ_EOT

    Ok(buf)
}

#[cfg(test)]
mod tests {

    /// CONACC body captured from Informix 14.10 (ol_iep), SL header stripped.
    const CAPTURED_CONACC: &str = "006400650000003d0006494545454900006c737276696e66780000000000002d496e666f726d69782044796e616d6963205365727665722056657273696f6e20392e35392e4643313357313000000773657269616c0000066f6c5f6965000000013c00000000000000000000000000006f6e0000000000000000003d736f6374637000000000000000660000000000000000000000140000006b000000000000001900000000000d66353536336631663331373200000000022f00006e0004000000000074002f000003e8000003e800252f6f70742f696e666f726d69782f31342e31302e31332e31302f62696e2f6f6e696e697400007f";

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// A CONREJ-like body: header up to the float type, whose length overruns the body
    /// once the rest is cut short, followed by tag 102 with `svc_error`.
    fn body_with_overrun_then_svc_error(svc_error: i16) -> Vec<u8> {
        let mut b = vec![0, 100, 0, 101, 0, 0, 0, 0x3d];
        b.extend_from_slice(&[0xff, 0xf0]); // float-type length far beyond the body
        b.extend_from_slice(&[0, 102, 0, 0, 0, 0, 0, 0]);
        b.extend_from_slice(&svc_error.to_be_bytes());
        b.extend_from_slice(&[0, 127]);
        b
    }

    #[test]
    fn captured_conacc_is_accepted_with_cap_1() {
        let caps = parse_conacc_body(&hex(CAPTURED_CONACC)).unwrap();
        assert_ne!(caps.cap_1, 0, "Cap_1 must be read from the captured body");
    }

    #[test]
    fn svc_error_after_an_overrunning_length_is_a_rejection() {
        let err = parse_conacc_body(&body_with_overrun_then_svc_error(-951)).unwrap_err();
        assert!(
            matches!(&err, Error::Server { sqlcode: -951, .. }),
            "got {err:?}"
        );
        assert!(parse_conacc_body(&body_with_overrun_then_svc_error(0)).is_ok());
    }

    #[test]
    fn tag_102_pattern_inside_cap_2_is_not_mistaken_for_svc_error() {
        let mut body = hex(CAPTURED_CONACC);
        let caps = parse_conacc_body(&body).unwrap();
        let cap_1 = caps.cap_1.to_be_bytes();
        let cap_2 = body
            .windows(4)
            .position(|w| w == cap_1)
            .expect("Cap_1 in captured body")
            + 4;
        // Cap_2..flags hold bytes that look like tag 102 with a non-zero svcError.
        body[cap_2..cap_2 + 10].copy_from_slice(&[0, 102, 0, 0, 0, 0, 0, 0, 0xff, 0xff]);
        assert!(parse_conacc_body(&body).is_ok());
    }

    /// Tag 102 onwards of CONREJ bodies captured from Informix 14.10 (A: wrong
    /// `INFORMIXSERVER`, B: unknown user, D: administrative mode), up to the next tag 107.
    const CONREJ_WRONG_SERVER: &str = "0066000000000000fd0700000004000100000006\
                                       6f6c5f696570006b";
    const CONREJ_UNKNOWN_USER: &str = "0066000000000000fc4900000000000100000031\
                                       636174756e6f4066772d736966692e7261732e736966695b73762d\
                                       766d2d756e6f6462736572762e7261732e736966695d006b";
    const CONREJ_ADMIN_MODE: &str = "0066000000000000967e0000000000010000000000006b";

    /// Wraps a captured tag 102 field in a body whose header overruns, as a real CONREJ
    /// body does once its fields run out.
    fn conrej_body(tag_102: &str) -> Vec<u8> {
        let mut b = vec![0, 100, 0, 101, 0, 0, 0, 0x3d, 0xff, 0xf0];
        b.extend(hex(tag_102));
        b.extend_from_slice(&[0, 127]);
        b
    }

    fn rejection(tag_102: &str) -> (i32, String) {
        match parse_conacc_body(&conrej_body(tag_102)) {
            Err(Error::Server {
                sqlcode, message, ..
            }) => (sqlcode, message),
            other => panic!("expected a server error, got {other:?}"),
        }
    }

    #[test]
    fn captured_rejections_report_the_servers_reason() {
        assert_eq!(rejection(CONREJ_WRONG_SERVER), (-761, "ol_iep".into()));
        let user = "catuno@fw-sifi.ras.sifi[sv-vm-unodbserv.ras.sifi]";
        assert_eq!(rejection(CONREJ_UNKNOWN_USER), (-951, user.into()));
        assert_eq!(rejection(CONREJ_ADMIN_MODE), (-27010, String::new()));
    }

    #[test]
    fn a_rejection_reads_as_the_catalog_text_with_the_reason() {
        let err = parse_conacc_body(&conrej_body(CONREJ_UNKNOWN_USER)).unwrap_err();
        let shown = err.to_string();
        assert!(shown.contains("-951"), "{shown}");
        assert!(shown.contains("catuno@fw-sifi.ras.sifi"), "{shown}");
    }

    #[test]
    fn a_reason_text_cut_short_still_reports_the_code() {
        let mut body = hex(CONREJ_WRONG_SERVER);
        body.truncate(22); // the length says 6 bytes of text, only 2 remain
        let mut wrapped = vec![0, 100, 0, 101, 0, 0, 0, 0x3d, 0xff, 0xf0];
        wrapped.extend(body);
        let err = parse_conacc_body(&wrapped).unwrap_err();
        assert!(
            matches!(&err, Error::Server { sqlcode: -761, message, .. } if message.is_empty()),
            "got {err:?}"
        );
    }
    use super::*;

    #[test]
    fn test_build_conreq_packet() {
        let params = ConnectParams::new("127.0.0.1", "9088", "ol_informix1210")
            .credentials("informix", "password");
        let packet = build_conreq_packet(&params, "tlitcp").unwrap();
        assert!(packet.len() > SL_HEADER_SIZE);

        let header = SlHeader::decode_from_slice(&packet).unwrap();
        assert_eq!(header.pdu_size as usize, packet.len());
        assert_eq!(header.sl_type, SL_TYPE_CONREQ);
        assert_eq!(header.sl_attr, SL_PROT_SQLI);
    }

    /// The password lands right after the username, as `len + bytes + NUL`, in a frame
    /// allocated at its exact size; a long working directory that grows the body changes
    /// nothing about that.
    #[test]
    fn conreq_carries_the_password_after_the_username() {
        let params = ConnectParams::new("127.0.0.1", "9088", "ol_informix1210")
            .credentials("informix", "secret!");
        let packet = build_conreq_packet(&params, "tlitcp").unwrap();
        let mut fields = vec![0, 9];
        fields.extend_from_slice(b"informix\0");
        fields.extend_from_slice(&[0, 8]);
        fields.extend_from_slice(b"secret!\0");
        let matches = packet.windows(fields.len()).filter(|w| *w == fields);
        assert_eq!(matches.count(), 1);
        assert_eq!(packet.capacity(), packet.len());
    }

    #[test]
    fn test_build_sq_protocols() {
        let packet = build_sq_protocols_packet();
        assert_eq!(packet.len(), 16);
        assert_eq!(u16::from_be_bytes([packet[0], packet[1]]), Opcode::Protocols as u16);
        assert_eq!(u16::from_be_bytes([packet[14], packet[15]]), Opcode::Eot as u16);
    }

    #[test]
    fn sq_info_packet_bytes() {
        let mut expected = vec![0, 81, 0, 6, 0, 40, 0, 12, 0, 4];
        expected.extend_from_slice(b"\x00\x06DBTEMP\x00\x04/tmp");
        expected.extend_from_slice(b"\x00\x0cSUBQCACHE SZ\x00\x0210");
        expected.extend_from_slice(&[0, 0, 0, 0, 0, 12]);
        assert_eq!(build_sq_info_packet(), expected);
    }

    #[test]
    fn test_build_sq_dbopen() {
        let packet = build_sq_dbopen_packet("stores7").unwrap();
        assert_eq!(u16::from_be_bytes([packet[0], packet[1]]), Opcode::Dbopen as u16);
        assert_eq!(u16::from_be_bytes([packet[2], packet[3]]), 7); // "stores7" len
        assert_eq!(&packet[4..11], b"stores7");
        assert_eq!(packet[11], 0); // padding
        assert_eq!(u16::from_be_bytes([packet[12], packet[13]]), 0); // flags
        assert_eq!(u16::from_be_bytes([packet[14], packet[15]]), Opcode::Eot as u16);
    }

    #[test]
    fn sq_dbopen_refuses_a_name_beyond_the_wire_field() {
        let longest = build_sq_dbopen_packet(&"d".repeat(65535)).unwrap();
        assert_eq!(longest.len(), 65535 + 9);
        assert!(matches!(
            build_sq_dbopen_packet(&"d".repeat(65536)),
            Err(Error::OutOfRange(_))
        ));
    }

    #[test]
    fn test_build_ipc_preamble() {
        let params = ConnectParams::new("", "/tmp/test.sock", "ol_test")
            .credentials("informix", "")
            .locales("de_DE.1252", "de_DE.1252");
        let pre = build_ipc_preamble(&params).expect("Should build IPC preamble");
        assert!(pre.len() > 100);
        assert_eq!(pre[0], b's');
        assert_eq!(pre[1], b'q');
        assert_eq!(pre[pre.len() - 1], 0); // NUL terminated

        let s = String::from_utf8_lossy(&pre);
        assert!(s.contains("sqlexec"));
        assert!(s.contains("CLIENT_LOCALE=de_DE.1252"));
        assert!(s.contains("DB_LOCALE=de_DE.1252"));
        assert!(s.contains(':'));
    }
}
