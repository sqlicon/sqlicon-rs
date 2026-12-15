//! Smart Large Object (SBLOB) handle types and the `ifx_lo_create` fastpath request layout.
//!
//! The wire protocol itself (`SQ_GETROUTINE`/`SQ_EXFPROUTINE`/`SQ_FPROUTINE`) is executed by
//! [`Connection::sblob_create`](crate::Connection::sblob_create); this module holds the
//! caller-facing option/handle types and the byte-exact 596-byte `ifx_lo_spec` descriptor,
//! mirroring `libsqli`'s `sqli_sblob.c`.

use crate::connection::client::Connection;
use crate::error::{Error, Result};
use std::fmt;

/// Maximum locator length accepted from an `SQ_FPROUTINE` output parameter
/// (`SQLI_SBLOB_LOCATOR_MAX` in `sqli_sblob_internal.h`).
pub const SBLOB_LOCATOR_MAX: usize = 72;

/// Size of the `ifx_lo_spec` UDT transmitted as fastpath parameter 1.
pub const IFX_LO_SPEC_SIZE: usize = 596;

/// Smart large object type (`sqli_sblob_type`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SblobType {
    Blob,
    Clob,
}

/// Seek origin for [`Connection::sblob_read_seek_whence`] and [`SblobReadCursor::read_seek`],
/// matching Informix `LO_SEEK_SET`, `LO_SEEK_CUR`, and `LO_SEEK_END`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum SblobSeekWhence {
    /// Seek relative to the beginning of the smart large object (`LO_SEEK_SET = 0`).
    Set = 0,
    /// Seek relative to the current cursor position (`LO_SEEK_CUR = 1`).
    Cur = 1,
    /// Seek relative to the end of the smart large object (`LO_SEEK_END = 2`).
    End = 2,
}

/// Error returned by [`Connection::sblob_write_stream`] that preserves the confirmed
/// `bytes_written` progress even when the reader or wire transfer fails mid-upload
/// (mirrors `libsqli`'s `sqli_sblob_write_stream`).
#[derive(Debug)]
pub struct SblobWriteStreamError {
    /// Number of bytes confirmed written by the server before the error occurred.
    pub bytes_written: u64,
    /// Underlying reader, I/O, protocol, or server error.
    pub source: Error,
}

impl fmt::Display for SblobWriteStreamError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "smart large object stream write failed after {} bytes: {}",
            self.bytes_written, self.source
        )
    }
}

impl std::error::Error for SblobWriteStreamError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.source)
    }
}

/// Independent read-only cursor over an existing Smart Large Object, mirroring `libsqli`'s
/// `sqli_sblob_read_cursor_t`.
pub struct SblobReadCursor<'a> {
    conn: &'a mut Connection,
    lofd: i32,
    closed: bool,
}

impl<'a> SblobReadCursor<'a> {
    pub(crate) fn new(conn: &'a mut Connection, lofd: i32) -> Self {
        Self {
            conn,
            lofd,
            closed: false,
        }
    }

    /// Returns the underlying server smart-large-object file descriptor (`lofd`).
    pub fn lofd(&self) -> i32 {
        self.lofd
    }

    /// Reads up to `max_bytes` from the current position.
    ///
    /// # Errors
    /// Returns [`Error::InvalidState`] if the cursor was already closed, or any server/I/O error.
    pub async fn read(&mut self, max_bytes: usize) -> Result<Vec<u8>> {
        if self.closed {
            return Err(Error::InvalidState(
                "smart large object read cursor is already closed".into(),
            ));
        }
        self.conn.sblob_read(self.lofd, max_bytes).await
    }

    /// Seeks to `offset` relative to `whence` and reads up to `max_bytes`.
    ///
    /// # Errors
    /// Returns [`Error::InvalidState`] if the cursor was already closed, or any server/I/O error.
    pub async fn read_seek(
        &mut self,
        offset: i64,
        whence: SblobSeekWhence,
        max_bytes: usize,
    ) -> Result<Vec<u8>> {
        if self.closed {
            return Err(Error::InvalidState(
                "smart large object read cursor is already closed".into(),
            ));
        }
        self.conn
            .sblob_read_seek_whence(self.lofd, offset, whence, max_bytes)
            .await
    }

    /// Closes the underlying server descriptor (`ifx_lo_close`).
    ///
    /// # Errors
    /// Returns any server or I/O error encountered while closing `lofd`.
    pub async fn close(mut self) -> Result<()> {
        if !self.closed {
            self.closed = true;
            self.conn.sblob_close(self.lofd).await?;
        }
        Ok(())
    }
}

/// Open modes for a smart large object descriptor. Mode `0` in [`SblobOptions`] means the
/// default (`WriteOnly`), matching `libsqli`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SblobOpenMode {
    Append = 1,
    WriteOnly = 2,
    ReadOnly = 4,
    ReadWrite = 8,
}

/// Creation options for [`Connection::sblob_create`](crate::Connection::sblob_create)
/// (`sqli_sblob_options` in `libsqli`). All size fields use `-1` for "unset"; `open_mode`
/// `None` selects the default write-only mode.
#[derive(Debug, Clone)]
pub struct SblobOptions {
    /// Open mode; `None` selects the default (`WriteOnly`), matching `libsqli`'s `0`.
    pub open_mode: Option<SblobOpenMode>,
    /// Storage space name; at most 127 characters.
    pub sbspace: Option<String>,
    /// Estimated size in bytes (`-1` = unset).
    pub estimated_bytes: i64,
    /// Maximum size in bytes (`-1` = unset).
    pub maximum_bytes: i64,
    /// Extent size in KiB (`-1` = unset).
    pub extent_kib: i32,
    /// Opaque create flags transmitted verbatim into the spec header.
    pub create_flags: u32,
}

impl Default for SblobOptions {
    fn default() -> Self {
        Self {
            open_mode: None,
            sbspace: None,
            estimated_bytes: -1,
            maximum_bytes: -1,
            extent_kib: -1,
            create_flags: 0,
        }
    }
}

impl SblobOptions {
    /// Validates the option values exactly as `sqli_sblob_create` does, returning
    /// [`Error::InvalidArgument`] for each rejected field. `open_mode` needs no range
    /// check here: as an `Option<SblobOpenMode>` it cannot hold an invalid value.
    pub fn validate(&self) -> Result<()> {
        if let Some(sbspace) = &self.sbspace
            && sbspace.len() >= 128
        {
            return Err(Error::InvalidArgument(
                "sbspace name exceeds maximum length (127)".into(),
            ));
        }
        if self.estimated_bytes < -1 || self.maximum_bytes < -1 || self.extent_kib < -1 {
            return Err(Error::InvalidArgument(
                "smart large object size options must be >= -1".into(),
            ));
        }
        Ok(())
    }

    /// Effective open mode: `None` maps to the default `WriteOnly`, as in `libsqli`.
    pub fn effective_mode(&self) -> SblobOpenMode {
        self.open_mode.unwrap_or(SblobOpenMode::WriteOnly)
    }
}

/// A created smart large object (`sqli_sblob_t`): the open descriptor (`lofd`) plus the
/// locator, usable for binding (`ParameterValue::from(&handle)`) or as hex text. Close the
/// descriptor with [`Connection::sblob_close_created`](crate::Connection::sblob_close_created)
/// once written, or discard an unstored object with
/// [`Connection::sblob_release`](crate::Connection::sblob_release). The handle owns the
/// descriptor, so it cannot be cloned.
#[derive(Debug)]
pub struct SblobHandle {
    lofd: Option<i32>,
    sblob_type: SblobType,
    locator: Vec<u8>,
}

impl SblobHandle {
    pub(crate) fn new(lofd: i32, sblob_type: SblobType, locator: Vec<u8>) -> Self {
        Self {
            lofd: Some(lofd),
            sblob_type,
            locator,
        }
    }

    /// The open descriptor, or `None` once closed.
    pub fn lofd(&self) -> Option<i32> {
        self.lofd
    }

    /// Whether the descriptor is still open (`sqli_sblob_is_open`).
    pub fn is_open(&self) -> bool {
        self.lofd.is_some()
    }

    /// BLOB or CLOB.
    pub fn sblob_type(&self) -> SblobType {
        self.sblob_type
    }

    /// The raw locator bytes.
    pub fn locator(&self) -> &[u8] {
        &self.locator
    }

    pub(crate) fn take_lofd(&mut self) -> Option<i32> {
        self.lofd.take()
    }

    /// Locator rendered as the hex string the SQL `ifx_lo_*` functions accept.
    pub fn locator_hex(&self) -> String {
        let mut hex = String::with_capacity(self.locator.len() * 2);
        for &b in &self.locator {
            use std::fmt::Write;
            let _ = write!(hex, "{b:02x}");
        }
        hex
    }
}

/// Builds the byte-exact 596-byte `ifx_lo_spec` UDT payload (`sqli_sblob.c`):
/// magic `0xdadafeed`, BE create flags, sign-magnitude estimated/maximum sizes, BE extent,
/// sbspace name, and the raw column descriptor region with offsets 404..411 set to `0xFF`.
pub(crate) fn build_ifx_lo_spec(options: &SblobOptions) -> [u8; IFX_LO_SPEC_SIZE] {
    let mut spec = [0u8; IFX_LO_SPEC_SIZE];
    spec[0] = 0xda;
    spec[1] = 0xda;
    spec[2] = 0xfe;
    spec[3] = 0xed;

    let flags = options.create_flags;
    spec[4] = ((flags >> 24) & 0xFF) as u8;
    spec[5] = ((flags >> 16) & 0xFF) as u8;
    spec[6] = ((flags >> 8) & 0xFF) as u8;
    spec[7] = (flags & 0xFF) as u8;

    spec[12..24].copy_from_slice(&long_sign_mag(options.estimated_bytes.max(-1)));
    spec[24..36].copy_from_slice(&long_sign_mag(options.maximum_bytes.max(-1)));

    // -1 (server default) goes out as 0xFFFFFFFF, as in libsqli's unsigned cast.
    spec[36..40].copy_from_slice(&options.extent_kib.max(-1).cast_unsigned().to_be_bytes());

    if let Some(sbspace) = &self_sbspace(options) {
        // At most 127 name bytes from offset 40; the NUL after them is already in place.
        for (dst, src) in spec.iter_mut().skip(40).zip(sbspace.bytes().take(127)) {
            *dst = src;
        }
    }

    // rawColDescriptor (428 bytes starting at offset 168): offsets 404..411 are -1.
    spec[168 + 404..=168 + 411].fill(0xFF);

    spec
}

fn self_sbspace(options: &SblobOptions) -> Option<&String> {
    options.sbspace.as_ref().filter(|s| !s.is_empty())
}

/// Informix sign-magnitude 8-byte integer encoding (`write_long_sign_mag` in `sqli_sblob.c`):
/// low 32 bits big-endian, high 32 bits big-endian, then a 2-byte sign (`0x0001`/`0xFFFF`)
/// and two zero bytes.
fn long_sign_mag(val: i64) -> [u8; 12] {
    let sign: u16 = if val < 0 { 0xFFFF } else { 0x0001 };
    let [h0, h1, h2, h3, l0, l1, l2, l3] = val.unsigned_abs().to_be_bytes();
    let [s0, s1] = sign.to_be_bytes();
    [l0, l1, l2, l3, h0, h1, h2, h3, s0, s1, 0, 0]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ifx_lo_spec_default_layout() {
        let spec = build_ifx_lo_spec(&SblobOptions::default());
        assert_eq!(&spec[0..4], &[0xda, 0xda, 0xfe, 0xed]);
        assert_eq!(&spec[4..8], &[0, 0, 0, 0]);
        // Unset sizes encode as sign-magnitude -1: magnitude 1, sign 0xFFFF.
        assert_eq!(&spec[12..24], &[0, 0, 0, 1, 0, 0, 0, 0, 0xFF, 0xFF, 0, 0]);
        assert_eq!(&spec[24..36], &[0, 0, 0, 1, 0, 0, 0, 0, 0xFF, 0xFF, 0, 0]);
        assert_eq!(&spec[36..40], &[0xFF, 0xFF, 0xFF, 0xFF]);
        assert!(spec[40..168].iter().all(|&b| b == 0));
        assert!(spec[168..596].iter().enumerate().all(|(i, &b)| {
            if (404..=411).contains(&i) { b == 0xFF } else { b == 0 }
        }));
    }

    #[test]
    fn ifx_lo_spec_option_values() {
        let opts = SblobOptions {
            open_mode: Some(SblobOpenMode::ReadOnly),
            sbspace: Some("bspace1".to_string()),
            estimated_bytes: 1000,
            maximum_bytes: 0x1_0000_0000,
            extent_kib: 64,
            create_flags: 0x1234_5678,
        };
        opts.validate().unwrap();
        assert_eq!(opts.effective_mode(), SblobOpenMode::ReadOnly);

        let spec = build_ifx_lo_spec(&opts);
        assert_eq!(&spec[4..8], &[0x12, 0x34, 0x56, 0x78]);
        // 1000: low32 BE, high32 0, positive sign.
        assert_eq!(&spec[12..24], &[0, 0, 0x03, 0xE8, 0, 0, 0, 0, 0x00, 0x01, 0, 0]);
        // 0x1_0000_0000: low32 0, high32 1.
        assert_eq!(&spec[24..36], &[0, 0, 0, 0, 0, 0, 0, 1, 0x00, 0x01, 0, 0]);
        assert_eq!(&spec[36..40], &[0, 0, 0, 64]);
        assert_eq!(&spec[40..47], b"bspace1");
        assert_eq!(spec[47], 0);
    }

    #[test]
    fn ifx_lo_spec_negative_sizes_and_long_names() {
        let spec = build_ifx_lo_spec(&SblobOptions {
            estimated_bytes: -1,
            maximum_bytes: 0x1_2345_6789,
            extent_kib: -1,
            sbspace: Some("s".repeat(200)),
            ..SblobOptions::default()
        });
        assert_eq!(&spec[12..24], &[0, 0, 0, 1, 0, 0, 0, 0, 0xFF, 0xFF, 0, 0]);
        assert_eq!(
            &spec[24..36],
            &[0x23, 0x45, 0x67, 0x89, 0, 0, 0, 1, 0x00, 0x01, 0, 0]
        );
        assert_eq!(&spec[36..40], &[0xFF; 4]);
        assert!(spec[40..167].iter().all(|&b| b == b's'));
        assert_eq!(spec[167], 0, "the name is cut at 127 bytes");
        assert!(spec[168..572].iter().all(|&b| b == 0));
        assert_eq!(&spec[572..580], &[0xFF; 8]);
        assert!(spec[580..].iter().all(|&b| b == 0));
    }

    #[test]
    fn option_validation_rejects_out_of_range_values() {
        // open_mode has no out-of-range case anymore: Option<SblobOpenMode> cannot
        // represent an invalid value, so there's nothing left to reject here.
        let opts = SblobOptions {
            sbspace: Some("x".repeat(128)),
            ..SblobOptions::default()
        };
        assert!(matches!(opts.validate(), Err(Error::InvalidArgument(_))));

        let opts = SblobOptions {
            extent_kib: -2,
            ..SblobOptions::default()
        };
        assert!(matches!(opts.validate(), Err(Error::InvalidArgument(_))));

        assert!(SblobOptions::default().validate().is_ok());
        assert_eq!(SblobOptions::default().effective_mode(), SblobOpenMode::WriteOnly);
    }
}
