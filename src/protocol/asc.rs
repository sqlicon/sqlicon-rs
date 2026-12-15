//! ASC-BINARY string and buffer encoding utilities.

use crate::error::{Error, Result};
use bytes::BufMut;

/// Pads `n` up to the next even integer.
/// E.g. 0 -> 0, 1 -> 2, 2 -> 2, 3 -> 4, etc.
#[inline]
pub const fn pad_even(n: usize) -> usize {
    (n + 1) & !1
}

/// The 2-byte length prefix of an ASC string, or OutOfRange above 65535 bytes.
fn asc_len(s: &str) -> Result<u16> {
    u16::try_from(s.len()).map_err(|_| Error::OutOfRange("String length exceeds 65535".into()))
}

/// Writes `[2-byte BE length][content bytes]` and `pad` zero bytes to the start of `buf`.
/// Returns the bytes written, or BufferTooSmall (and writes nothing) if `buf` is short.
fn write_asc_to_slice(buf: &mut [u8], s: &str, len: u16, pad: usize) -> Result<usize> {
    let needed = 2 + s.len() + pad;
    let available = buf.len();
    let Some(out) = buf.get_mut(..needed) else {
        return Err(Error::BufferTooSmall { needed, available });
    };
    let (prefix, rest) = out.split_at_mut(2);
    let (content, padding) = rest.split_at_mut(s.len());
    prefix.copy_from_slice(&len.to_be_bytes());
    content.copy_from_slice(s.as_bytes());
    padding.fill(0);
    Ok(needed)
}

/// Encodes a string as `[2-byte BE length][content bytes]`.
pub fn encode_asc_str_to_slice(buf: &mut [u8], s: &str) -> Result<usize> {
    let len = asc_len(s)?;
    write_asc_to_slice(buf, s, len, 0)
}

/// Encodes a string into `BufMut` as `[2-byte BE length][content bytes]`.
pub fn encode_asc_str<B: BufMut>(buf: &mut B, s: &str) -> Result<usize> {
    let len = asc_len(s)?;
    buf.put_u16(len);
    buf.put_slice(s.as_bytes());
    Ok(2 + s.len())
}

/// Encodes a string as `[2-byte BE length][content bytes][pad byte if odd]`.
/// The total length is always even.
pub fn encode_asc_str_padded_to_slice(buf: &mut [u8], s: &str) -> Result<usize> {
    let len = asc_len(s)?;
    write_asc_to_slice(buf, s, len, usize::from(!s.len().is_multiple_of(2)))
}

/// Encodes a string into `BufMut` as `[2-byte BE length][content bytes][pad byte if odd]`.
pub fn encode_asc_str_padded<B: BufMut>(buf: &mut B, s: &str) -> Result<usize> {
    let len = asc_len(s)?;
    buf.put_u16(len);
    buf.put_slice(s.as_bytes());
    if s.len().is_multiple_of(2) {
        Ok(2 + s.len())
    } else {
        buf.put_u8(0);
        Ok(2 + s.len() + 1)
    }
}

/// Decodes an ASC string from a slice `[2-byte BE length][content bytes]`.
pub fn decode_asc_str_from_slice(buf: &[u8]) -> Result<(&str, usize)> {
    let Some((&[hi, lo], rest)) = buf.split_first_chunk::<2>() else {
        return Err(Error::BufferTooSmall {
            needed: 2,
            available: buf.len(),
        });
    };
    let len = usize::from(u16::from_be_bytes([hi, lo]));
    let total = 2 + len;
    let Some(content) = rest.get(..len) else {
        return Err(Error::BufferTooSmall {
            needed: total,
            available: buf.len(),
        });
    };
    let s = std::str::from_utf8(content)
        .map_err(|e| Error::Protocol(format!("Invalid UTF-8 in ASC string: {e}")))?;
    Ok((s, total))
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::BytesMut;

    #[test]
    fn test_pad_even() {
        assert_eq!(pad_even(0), 0);
        assert_eq!(pad_even(1), 2);
        assert_eq!(pad_even(2), 2);
        assert_eq!(pad_even(3), 4);
        assert_eq!(pad_even(4), 4);
        assert_eq!(pad_even(5), 6);
    }

    #[test]
    fn test_asc_string_encode_hello() {
        let mut buf = [0u8; 64];
        let n = encode_asc_str_to_slice(&mut buf, "hello").unwrap();
        assert_eq!(n, 7); // 2 length + 5 chars
        assert_eq!(buf[0], 0);
        assert_eq!(buf[1], 5);
        assert_eq!(&buf[2..7], b"hello");
    }

    #[test]
    fn test_asc_string_encode_empty() {
        let mut buf = [0u8; 64];
        let n = encode_asc_str_to_slice(&mut buf, "").unwrap();
        assert_eq!(n, 2);
        assert_eq!(buf[0], 0);
        assert_eq!(buf[1], 0);
    }

    /// libsqli's string length boundaries: up to 65535 bytes encode with the exact length
    /// prefix; 65536 is OutOfRange and nothing is written.
    #[test]
    fn asc_string_length_boundaries() {
        for len in [0usize, 1, 4096, 4097, 65535] {
            let s = "a".repeat(len);
            let mut prefix = [0u8; 2];
            prefix.copy_from_slice(&u16::try_from(len).unwrap().to_be_bytes());

            let mut out = BytesMut::new();
            assert_eq!(encode_asc_str(&mut out, &s).unwrap(), 2 + len);
            assert_eq!(out[..2], prefix);
            let mut slice = vec![0u8; 2 + len];
            assert_eq!(encode_asc_str_to_slice(&mut slice, &s).unwrap(), 2 + len);
            assert_eq!(slice, out);

            let mut out = BytesMut::new();
            assert_eq!(
                encode_asc_str_padded(&mut out, &s).unwrap(),
                pad_even(2 + len)
            );
            assert_eq!(out.len(), pad_even(2 + len));
            let mut slice = vec![0u8; pad_even(2 + len)];
            let written = encode_asc_str_padded_to_slice(&mut slice, &s).unwrap();
            assert_eq!(written, out.len());
            assert_eq!(slice, out);
        }

        let s = "a".repeat(65536);
        let mut out = BytesMut::new();
        assert!(matches!(
            encode_asc_str(&mut out, &s),
            Err(Error::OutOfRange(_))
        ));
        assert!(matches!(
            encode_asc_str_padded(&mut out, &s),
            Err(Error::OutOfRange(_))
        ));
        assert!(out.is_empty());
        let mut slice = vec![0xEEu8; 65540];
        assert!(matches!(
            encode_asc_str_to_slice(&mut slice, &s),
            Err(Error::OutOfRange(_))
        ));
        assert!(matches!(
            encode_asc_str_padded_to_slice(&mut slice, &s),
            Err(Error::OutOfRange(_))
        ));
        assert!(slice.iter().all(|&b| b == 0xEE));
    }

    #[test]
    fn test_asc_string_encode_overflow() {
        let mut buf = [0u8; 3];
        assert!(encode_asc_str_to_slice(&mut buf, "hello").is_err());
    }

    #[test]
    fn test_asc_encode_padded_even_len_str() {
        let mut buf = [0u8; 64];
        // "hi" = 2 bytes -> 2 header + 2 chars = 4 (already even)
        let n = encode_asc_str_padded_to_slice(&mut buf, "hi").unwrap();
        assert_eq!(n, 4);
        assert_eq!(buf[0], 0);
        assert_eq!(buf[1], 2);
        assert_eq!(&buf[2..4], b"hi");
    }

    #[test]
    fn test_asc_encode_padded_odd_len_str() {
        let mut buf = [0u8; 64];
        // "hi!" = 3 bytes -> 2 header + 3 chars + 1 pad = 6
        let n = encode_asc_str_padded_to_slice(&mut buf, "hi!").unwrap();
        assert_eq!(n, 6);
        assert_eq!(buf[0], 0);
        assert_eq!(buf[1], 3);
        assert_eq!(&buf[2..5], b"hi!");
        assert_eq!(buf[5], 0);
    }

    #[test]
    fn test_asc_decode() {
        let mut buf = BytesMut::new();
        encode_asc_str(&mut buf, "test_string").unwrap();
        let (s, read_len) = decode_asc_str_from_slice(&buf).unwrap();
        assert_eq!(s, "test_string");
        assert_eq!(read_len, buf.len());
    }
}

/// Informix's `onipcstr` preamble uses a non-standard Base64 alphabet:
/// `.` in place of `+` and `_` in place of `/`.
/// Verified against dbaccess network packet traces.
fn ipc_b64_char(sextet: u8) -> char {
    char::from(match sextet & 0x3F {
        v @ 0..=25 => b'A' + v,
        v @ 26..=51 => b'a' + (v - 26),
        v @ 52..=61 => b'0' + (v - 52),
        62 => b'.',
        _ => b'_',
    })
}

/// Encodes binary data using Informix's custom Base64 alphabet (`.` and `_`), without `=`
/// padding.
pub fn encode_ipc_b64(src: &[u8]) -> String {
    let mut out = String::with_capacity((src.len() * 4) / 3 + 4);
    for chunk in src.chunks(3) {
        match *chunk {
            [a, b, c] => {
                out.push(ipc_b64_char(a >> 2));
                out.push(ipc_b64_char(((a & 0x03) << 4) | (b >> 4)));
                out.push(ipc_b64_char(((b & 0x0F) << 2) | (c >> 6)));
                out.push(ipc_b64_char(c));
            }
            [a, b] => {
                out.push(ipc_b64_char(a >> 2));
                out.push(ipc_b64_char(((a & 0x03) << 4) | (b >> 4)));
                out.push(ipc_b64_char((b & 0x0F) << 2));
            }
            [a] => {
                out.push(ipc_b64_char(a >> 2));
                out.push(ipc_b64_char((a & 0x03) << 4));
            }
            _ => {}
        }
    }
    out
}

#[cfg(test)]
mod ipc_b64_tests {
    use super::*;

    #[test]
    fn test_ipc_b64_encoding_custom_chars() {
        // Test that values map to '.' (62) and '_' (63)
        let data = [0b11111000, 0b00111111]; // 62, 63 in 6-bit parts
        let encoded = encode_ipc_b64(&data);
        assert!(encoded.contains('.') || encoded.contains('_'));
    }

    /// Every sextet maps to its alphabet character, and a 1- or 2-byte tail is encoded
    /// without `=` padding.
    #[test]
    fn ipc_b64_alphabet_and_tails() {
        let all_sextets = [
            0x00, 0x10, 0x83, 0x10, 0x51, 0x87, 0x20, 0x92, 0x8b, 0x30, 0xd3, 0x8f, 0x41, 0x14,
            0x93, 0x51, 0x55, 0x97, 0x61, 0x96, 0x9b, 0x71, 0xd7, 0x9f, 0x82, 0x18, 0xa3, 0x92,
            0x59, 0xa7, 0xa2, 0x9a, 0xab, 0xb2, 0xdb, 0xaf, 0xc3, 0x1c, 0xb3, 0xd3, 0x5d, 0xb7,
            0xe3, 0x9e, 0xbb, 0xf3, 0xdf, 0xbf,
        ];
        assert_eq!(
            encode_ipc_b64(&all_sextets),
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._"
        );
        assert_eq!(encode_ipc_b64(b""), "");
        assert_eq!(encode_ipc_b64(b"M"), "TQ");
        assert_eq!(encode_ipc_b64(b"Ma"), "TWE");
        assert_eq!(encode_ipc_b64(b"Man"), "TWFu");
    }
}
