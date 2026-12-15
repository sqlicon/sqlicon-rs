//! Informix character set resolution and encoding/decoding.
//!
//! Provides bidirectional conversion between database charsets (e.g. CP1252, ISO-8859-1..15,
//! Windows codepages, Shift_JIS, GB2312, Big5) and Rust UTF-8 strings.
//!
//! Mirrors the C `libsqli` charset catalog (`g_sqli_charset_entries` in `sqli_charset.c`).

use crate::error::{Error, Result};
use oem_cp::code_table_type::TableType;
use oem_cp::OEMCPHashMap;
use std::borrow::Cow;

/// A single-byte DOS code page codec, for the handful of code pages
/// (CP852/857/864) that `encoding_rs` has no built-in table for. Mirrors
/// libsqli's iconv-backed `sqli_charset.c` catalog entries for these.
#[derive(Clone)]
pub struct OemCodec {
    decode: TableType,
    encode: &'static OEMCPHashMap<char, u8>,
}

/// Resolved charset specification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CharsetSpec {
    pub canonical_name: &'static str,
    pub windows_codepage: u32,
    pub gls_csid: i32,
    pub encoding: Option<&'static encoding_rs::Encoding>,
    pub oem_codec: Option<OemCodec>,
}

impl std::fmt::Debug for OemCodec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OemCodec(..)")
    }
}

impl PartialEq for OemCodec {
    fn eq(&self, other: &Self) -> bool {
        // Table identity is enough: entries are static singletons.
        std::ptr::eq(self.encode, other.encode)
    }
}
impl Eq for OemCodec {}

struct CharsetEntry {
    canonical_name: &'static str,
    windows_codepage: u32,
    gls_csid: i32,
    encoding: Option<&'static encoding_rs::Encoding>,
    oem_codec: Option<OemCodec>,
    aliases: &'static [&'static str],
}

static CHARSET_TABLE: &[CharsetEntry] = &[
    CharsetEntry {
        canonical_name: "ASCII",
        windows_codepage: 20127,
        gls_csid: 364,
        encoding: Some(encoding_rs::WINDOWS_1252), // only bytes 0x00-0x7F, see `byte_mapping`
        oem_codec: None,
        aliases: &["ASCII", "US-ASCII"],
    },
    CharsetEntry {
        canonical_name: "UTF-8",
        windows_codepage: 65001,
        gls_csid: 57372,
        encoding: Some(encoding_rs::UTF_8),
        oem_codec: None,
        aliases: &["UTF-8", "UTF8"],
    },
    CharsetEntry {
        canonical_name: "ISO-8859-1",
        windows_codepage: 28591,
        gls_csid: 819,
        encoding: Some(encoding_rs::WINDOWS_1252), // 0x80-0x9F are C1 controls, see `byte_mapping`
        oem_codec: None,
        aliases: &["ISO-8859-1", "ISO8859-1", "8859-1", "LATIN1"],
    },
    CharsetEntry {
        canonical_name: "ISO-8859-2",
        windows_codepage: 28592,
        gls_csid: 912,
        encoding: Some(encoding_rs::ISO_8859_2),
        oem_codec: None,
        aliases: &["ISO-8859-2", "ISO8859-2", "8859-2"],
    },
    CharsetEntry {
        canonical_name: "ISO-8859-5",
        windows_codepage: 28595,
        gls_csid: 915,
        encoding: Some(encoding_rs::ISO_8859_5),
        oem_codec: None,
        aliases: &["ISO-8859-5", "ISO8859-5", "8859-5"],
    },
    CharsetEntry {
        canonical_name: "ISO-8859-6",
        windows_codepage: 28596,
        gls_csid: 1089,
        encoding: Some(encoding_rs::ISO_8859_6),
        oem_codec: None,
        aliases: &["ISO-8859-6", "ISO8859-6", "8859-6"],
    },
    CharsetEntry {
        canonical_name: "ISO-8859-7",
        windows_codepage: 28597,
        gls_csid: 813,
        encoding: Some(encoding_rs::ISO_8859_7),
        oem_codec: None,
        aliases: &["ISO-8859-7", "ISO8859-7", "8859-7"],
    },
    CharsetEntry {
        canonical_name: "ISO-8859-8",
        windows_codepage: 28598,
        gls_csid: 916,
        encoding: Some(encoding_rs::ISO_8859_8),
        oem_codec: None,
        aliases: &["ISO-8859-8", "ISO8859-8", "8859-8"],
    },
    CharsetEntry {
        canonical_name: "ISO-8859-9",
        windows_codepage: 28599,
        gls_csid: 920,
        encoding: Some(encoding_rs::WINDOWS_1254), // 0x80-0x9F are C1 controls, see `byte_mapping`
        oem_codec: None,
        aliases: &["ISO-8859-9", "ISO8859-9", "8859-9"],
    },
    CharsetEntry {
        canonical_name: "ISO-8859-13",
        windows_codepage: 28603,
        gls_csid: 57390,
        encoding: Some(encoding_rs::ISO_8859_13),
        oem_codec: None,
        aliases: &["ISO-8859-13", "ISO8859-13", "8859-13"],
    },
    CharsetEntry {
        canonical_name: "ISO-8859-15",
        windows_codepage: 28605,
        gls_csid: 57391,
        encoding: Some(encoding_rs::ISO_8859_15),
        oem_codec: None,
        aliases: &["ISO-8859-15", "ISO8859-15", "8859-15"],
    },
    CharsetEntry {
        canonical_name: "CP850",
        windows_codepage: 850,
        gls_csid: 850,
        encoding: None,
        oem_codec: Some(OemCodec {
            decode: TableType::Complete(&oem_cp::code_table::DECODING_TABLE_CP850),
            encode: &oem_cp::code_table::ENCODING_TABLE_CP850,
        }),
        aliases: &["CP850", "IBM850"],
    },
    CharsetEntry {
        canonical_name: "CP852",
        windows_codepage: 852,
        gls_csid: 852,
        encoding: None,
        oem_codec: Some(OemCodec {
            decode: TableType::Complete(&oem_cp::code_table::DECODING_TABLE_CP852),
            encode: &oem_cp::code_table::ENCODING_TABLE_CP852,
        }),
        aliases: &["CP852", "IBM852"],
    },
    CharsetEntry {
        canonical_name: "CP857",
        windows_codepage: 857,
        gls_csid: 857,
        encoding: None,
        oem_codec: Some(OemCodec {
            decode: TableType::Incomplete(&oem_cp::code_table::DECODING_TABLE_CP857),
            encode: &oem_cp::code_table::ENCODING_TABLE_CP857,
        }),
        aliases: &["CP857", "IBM857"],
    },
    CharsetEntry {
        canonical_name: "CP864",
        windows_codepage: 864,
        gls_csid: 864,
        encoding: None,
        oem_codec: Some(OemCodec {
            decode: TableType::Incomplete(&oem_cp::code_table::DECODING_TABLE_CP864),
            encode: &oem_cp::code_table::ENCODING_TABLE_CP864,
        }),
        aliases: &["CP864", "IBM864"],
    },
    CharsetEntry {
        canonical_name: "CP866",
        windows_codepage: 866,
        gls_csid: 866,
        encoding: Some(encoding_rs::IBM866),
        oem_codec: None,
        aliases: &["CP866", "IBM866"],
    },
    CharsetEntry {
        canonical_name: "CP874",
        windows_codepage: 874,
        gls_csid: 57373,
        encoding: Some(encoding_rs::WINDOWS_874),
        oem_codec: None,
        aliases: &["CP874", "WINDOWS-874"],
    },
    CharsetEntry {
        canonical_name: "CP932",
        windows_codepage: 932,
        gls_csid: 932,
        encoding: Some(encoding_rs::SHIFT_JIS),
        oem_codec: None,
        aliases: &["CP932", "SHIFT_JIS", "SJIS"],
    },
    CharsetEntry {
        canonical_name: "CP936",
        windows_codepage: 936,
        gls_csid: 57357,
        encoding: Some(encoding_rs::GBK),
        oem_codec: None,
        aliases: &["CP936", "GB2312", "GBK"],
    },
    CharsetEntry {
        canonical_name: "CP949",
        windows_codepage: 949,
        gls_csid: 57356,
        encoding: Some(encoding_rs::EUC_KR),
        oem_codec: None,
        aliases: &["CP949", "EUC-KR"],
    },
    CharsetEntry {
        canonical_name: "CP950",
        windows_codepage: 950,
        gls_csid: 950,
        encoding: Some(encoding_rs::BIG5),
        oem_codec: None,
        aliases: &["CP950", "BIG5"],
    },
    CharsetEntry {
        canonical_name: "CP1250",
        windows_codepage: 1250,
        gls_csid: 1250,
        encoding: Some(encoding_rs::WINDOWS_1250),
        oem_codec: None,
        aliases: &["CP1250", "WINDOWS-1250", "1250"],
    },
    CharsetEntry {
        canonical_name: "CP1251",
        windows_codepage: 1251,
        gls_csid: 1251,
        encoding: Some(encoding_rs::WINDOWS_1251),
        oem_codec: None,
        aliases: &["CP1251", "WINDOWS-1251", "1251"],
    },
    CharsetEntry {
        canonical_name: "CP1252",
        windows_codepage: 1252,
        gls_csid: 1252,
        encoding: Some(encoding_rs::WINDOWS_1252),
        oem_codec: None,
        aliases: &["CP1252", "WINDOWS-1252", "1252"],
    },
    CharsetEntry {
        canonical_name: "CP1253",
        windows_codepage: 1253,
        gls_csid: 1253,
        encoding: Some(encoding_rs::WINDOWS_1253),
        oem_codec: None,
        aliases: &["CP1253", "WINDOWS-1253", "1253"],
    },
    CharsetEntry {
        canonical_name: "CP1254",
        windows_codepage: 1254,
        gls_csid: 1254,
        encoding: Some(encoding_rs::WINDOWS_1254),
        oem_codec: None,
        aliases: &["CP1254", "WINDOWS-1254", "1254"],
    },
    CharsetEntry {
        canonical_name: "CP1255",
        windows_codepage: 1255,
        gls_csid: 1255,
        encoding: Some(encoding_rs::WINDOWS_1255),
        oem_codec: None,
        aliases: &["CP1255", "WINDOWS-1255", "1255"],
    },
    CharsetEntry {
        canonical_name: "CP1256",
        windows_codepage: 1256,
        gls_csid: 1256,
        encoding: Some(encoding_rs::WINDOWS_1256),
        oem_codec: None,
        aliases: &["CP1256", "WINDOWS-1256", "1256"],
    },
    CharsetEntry {
        canonical_name: "CP1257",
        windows_codepage: 1257,
        gls_csid: 1257,
        encoding: Some(encoding_rs::WINDOWS_1257),
        oem_codec: None,
        aliases: &["CP1257", "WINDOWS-1257", "1257"],
    },
    CharsetEntry {
        canonical_name: "CP1258",
        windows_codepage: 1258,
        gls_csid: 1258,
        encoding: Some(encoding_rs::WINDOWS_1258),
        oem_codec: None,
        aliases: &["CP1258", "WINDOWS-1258", "1258"],
    },
];

fn token_equals(lhs: &str, rhs: &str) -> bool {
    let filter = |c: char| !(c == '-' || c == '_' || c == ' ');
    lhs.chars()
        .filter(|&c| filter(c))
        .zip(rhs.chars().filter(|&c| filter(c)))
        .all(|(a, b)| a.to_ascii_lowercase() == b.to_ascii_lowercase())
        && lhs.chars().filter(|&c| filter(c)).count()
            == rhs.chars().filter(|&c| filter(c)).count()
}

/// Resolves an Informix codeset name or numeric identifier (e.g. `"1252"`, `"8859-1"`, `"UTF-8"`).
pub fn resolve_codeset(codeset: &str) -> Option<CharsetSpec> {
    let numeric = codeset.parse::<i32>().ok();

    for entry in CHARSET_TABLE {
        for alias in entry.aliases {
            if token_equals(alias, codeset) {
                return Some(CharsetSpec {
                    canonical_name: entry.canonical_name,
                    windows_codepage: entry.windows_codepage,
                    gls_csid: entry.gls_csid,
                    encoding: entry.encoding,
                    oem_codec: entry.oem_codec.clone(),
                });
            }
        }

        if let Some(num) = numeric {
            if num == entry.gls_csid || num == entry.windows_codepage as i32 {
                return Some(CharsetSpec {
                    canonical_name: entry.canonical_name,
                    windows_codepage: entry.windows_codepage,
                    gls_csid: entry.gls_csid,
                    encoding: entry.encoding,
                    oem_codec: entry.oem_codec.clone(),
                });
            }
        }
    }

    None
}

/// Extracts the codeset portion from an Informix locale string (e.g. `"de_DE.1252"` -> `"1252"`)
/// and resolves its charset specification.
pub fn resolve_locale(locale: &str) -> Option<CharsetSpec> {
    let token = if let Some(dot_pos) = locale.find('.') {
        &locale[dot_pos + 1..]
    } else {
        locale
    };

    let token = token.split(|c| c == '@' || c == '/').next()?;
    if token.is_empty() {
        return None;
    }

    resolve_codeset(token)
}

/// Locale assumed when none is given: the Informix default `en_US.8859-1`.
const DEFAULT_CODESET: &str = "8859-1";

/// How a single-byte codeset relates to the `encoding_rs` table its entry names.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ByteMapping {
    /// The table is exact.
    Table,
    /// Only bytes 0x00-0x7F exist (ASCII).
    SevenBit,
    /// Like the table, except that bytes 0x80-0x9F are the C1 controls U+0080-U+009F:
    /// `encoding_rs` serves ISO-8859-1 and ISO-8859-9 by windows-1252/1254, which put
    /// printable characters such as `€` there.
    C1Controls,
}

fn byte_mapping(spec: &CharsetSpec) -> ByteMapping {
    match spec.canonical_name {
        "ASCII" => ByteMapping::SevenBit,
        "ISO-8859-1" | "ISO-8859-9" => ByteMapping::C1Controls,
        _ => ByteMapping::Table,
    }
}

/// Resolves `db_locale`, defaulting to the Informix default codeset when it is `None`.
fn spec_for(db_locale: Option<&str>) -> Result<CharsetSpec> {
    let resolved = match db_locale {
        Some(locale) => resolve_locale(locale),
        None => resolve_codeset(DEFAULT_CODESET),
    };
    resolved.ok_or_else(|| {
        Error::InvalidArgument(format!(
            "Unknown DB_LOCALE codeset in '{}'",
            db_locale.unwrap_or(DEFAULT_CODESET)
        ))
    })
}

/// Decodes database wire bytes into a UTF-8 string according to `db_locale` (the Informix
/// default `en_US.8859-1` when `None`). Pure-ASCII input is borrowed without conversion.
///
/// # Errors
/// [`Error::Protocol`] if the bytes are not valid in the database codeset (libsqli's checked
/// getters fail the same way instead of substituting U+FFFD), [`Error::InvalidArgument`] if
/// `db_locale` names an unknown codeset, and [`Error::Protocol`] for a known codeset without
/// a codec in this build.
pub fn decode_wire_string<'a>(bytes: &'a [u8], db_locale: Option<&str>) -> Result<Cow<'a, str>> {
    if bytes.is_ascii() {
        if let Ok(s) = std::str::from_utf8(bytes) {
            return Ok(Cow::Borrowed(s));
        }
    }
    decode_with_spec(bytes, &spec_for(db_locale)?)
}

fn decode_with_spec<'a>(bytes: &'a [u8], spec: &CharsetSpec) -> Result<Cow<'a, str>> {
    let invalid = || Error::Protocol(format!("Bytes are not valid {} text", spec.canonical_name));
    if spec.canonical_name == "UTF-8" {
        return std::str::from_utf8(bytes)
            .map(Cow::Borrowed)
            .map_err(|_| invalid());
    }
    if let Some(enc) = spec.encoding {
        return match byte_mapping(spec) {
            ByteMapping::Table => {
                let (cow, had_errors) = enc.decode_without_bom_handling(bytes);
                if had_errors { Err(invalid()) } else { Ok(cow) }
            }
            ByteMapping::SevenBit => Err(invalid()), // non-ASCII input
            ByteMapping::C1Controls => bytes
                .iter()
                .map(|&b| {
                    if b < 0xA0 {
                        Some(char::from(b))
                    } else {
                        let byte = [b];
                        let (cow, had_errors) = enc.decode_without_bom_handling(&byte);
                        if had_errors { None } else { cow.chars().next() }
                    }
                })
                .collect::<Option<String>>()
                .map(Cow::Owned)
                .ok_or_else(invalid),
        };
    }
    if let Some(codec) = &spec.oem_codec {
        return match codec.decode.decode_string_checked(bytes) {
            Some(decoded) => Ok(Cow::Owned(decoded)),
            None => Err(Error::Protocol(format!(
                "Bytes are not valid {} (undefined code point)",
                spec.canonical_name
            ))),
        };
    }
    Err(Error::Protocol(format!(
        "No decoder available for DB_LOCALE codeset '{}'",
        spec.canonical_name
    )))
}

/// Encodes a string into the database codeset of `db_locale` (the Informix default
/// `en_US.8859-1` when `None`). Pure-ASCII input is passed through.
///
/// # Errors
/// [`Error::InvalidArgument`] if `s` contains a character the database codeset cannot
/// represent (libsqli sends the raw UTF-8 bytes instead; `encoding_rs` would substitute an
/// HTML numeric reference such as `&#8364;`) or if `db_locale` names an unknown codeset,
/// and [`Error::Protocol`] for a known codeset without a codec in this build.
pub fn encode_string_to_db(s: &str, db_locale: Option<&str>) -> Result<Vec<u8>> {
    if s.is_ascii() {
        return Ok(s.as_bytes().to_vec());
    }
    encode_with_spec(s, &spec_for(db_locale)?)
}

fn encode_with_spec(s: &str, spec: &CharsetSpec) -> Result<Vec<u8>> {
    let unrepresentable = || {
        Error::InvalidArgument(format!(
            "Character not representable in DB_LOCALE codeset '{}'",
            spec.canonical_name
        ))
    };
    if spec.canonical_name == "UTF-8" {
        return Ok(s.as_bytes().to_vec());
    }
    if let Some(enc) = spec.encoding {
        return match byte_mapping(spec) {
            ByteMapping::Table => {
                let (cow, _, had_errors) = enc.encode(s);
                if had_errors {
                    Err(unrepresentable())
                } else {
                    Ok(cow.into_owned())
                }
            }
            ByteMapping::SevenBit => Err(unrepresentable()), // non-ASCII input
            ByteMapping::C1Controls => s
                .chars()
                .map(|c| {
                    if let Ok(b) = u8::try_from(c)
                        && b < 0xA0
                    {
                        return Some(b);
                    }
                    let mut utf8 = [0u8; 4];
                    let (cow, _, had_errors) = enc.encode(c.encode_utf8(&mut utf8));
                    match *cow {
                        [b] if !had_errors && b >= 0xA0 => Some(b),
                        _ => None,
                    }
                })
                .collect::<Option<Vec<u8>>>()
                .ok_or_else(unrepresentable),
        };
    }
    if let Some(codec) = &spec.oem_codec {
        return oem_cp::encode_string_checked(s, codec.encode).ok_or_else(unrepresentable);
    }
    Err(Error::Protocol(format!(
        "No encoder available for DB_LOCALE codeset '{}'",
        spec.canonical_name
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unrepresentable_characters_are_rejected_not_rewritten() {
        // encoding_rs alone would send "&#8364;" for the euro sign.
        for locale in ["en_US.8859-2", "en_US.8859-1", "en_US.646", "cs_CZ.852"] {
            assert!(
                matches!(
                    encode_string_to_db("5 €", Some(locale)),
                    Err(Error::InvalidArgument(_))
                ),
                "{locale}"
            );
        }
        assert_eq!(
            encode_string_to_db("5 €", Some("de_DE.1252")).unwrap(),
            b"5 \x80"
        );
    }

    #[test]
    fn invalid_wire_bytes_are_an_error_not_u_fffd() {
        assert!(decode_wire_string(b"a\xff", Some("en_US.utf8")).is_err());
        assert!(decode_wire_string(b"a\x82", Some("ja_JP.932")).is_err()); // cut-off lead byte
        assert!(decode_wire_string(b"a\x80", Some("en_US.646")).is_err());
        // A UTF-8 BOM is data, not an encoding switch.
        assert_eq!(
            decode_wire_string(b"\xef\xbb\xbfx", Some("en_US.utf8")).unwrap(),
            "\u{feff}x"
        );
    }

    #[test]
    fn iso_8859_1_and_9_keep_c1_controls() {
        let all: Vec<u8> = (0x80..=0xFF).collect();
        let latin1 = decode_wire_string(&all, Some("en_US.8859-1")).unwrap();
        assert!(
            latin1.chars().map(u32::from).eq(0x80..=0xFF),
            "Latin-1 is identity"
        );
        assert_eq!(
            encode_string_to_db(&latin1, Some("en_US.8859-1")).unwrap(),
            all
        );

        let turkish = decode_wire_string(&all, Some("tr_TR.8859-9")).unwrap();
        assert!(turkish.starts_with('\u{80}'));
        assert!(turkish.contains('ğ') && turkish.contains('ş'));
        assert_eq!(
            encode_string_to_db(&turkish, Some("tr_TR.8859-9")).unwrap(),
            all
        );
    }

    #[test]
    fn no_locale_means_the_informix_default_in_both_directions() {
        assert_eq!(decode_wire_string(b"\xe9", None).unwrap(), "é");
        assert_eq!(encode_string_to_db("é", None).unwrap(), b"\xe9");
        assert!(matches!(
            encode_string_to_db("é", Some("en_US.nonsense")),
            Err(Error::InvalidArgument(_))
        ));
        assert!(decode_wire_string(b"\xe9", Some("en_US.nonsense")).is_err());
    }

    #[test]
    fn test_resolve_locale_cp1252_variations() {
        let spec1 = resolve_locale("de_DE.1252").expect("1252");
        assert_eq!(spec1.canonical_name, "CP1252");

        let spec2 = resolve_locale("de_DE.CP1252").expect("CP1252");
        assert_eq!(spec2.canonical_name, "CP1252");

        let spec3 = resolve_locale("en_US.8859-1").expect("8859-1");
        assert_eq!(spec3.canonical_name, "ISO-8859-1");

        let spec4 = resolve_locale("de_DE.utf8").expect("utf8");
        assert_eq!(spec4.canonical_name, "UTF-8");
    }

    #[test]
    fn test_decode_cp1252_umlauts() {
        // "Zähllisten updaten": 0xE4 is ä in CP1252
        let wire_bytes = b"Z\xE4hllisten updaten";
        let decoded = decode_wire_string(wire_bytes, Some("de_DE.1252")).unwrap();
        assert_eq!(decoded, "Zähllisten updaten");
    }

    #[test]
    fn test_encode_cp1252_umlauts() {
        let input = "Zähllisten updaten";
        let encoded = encode_string_to_db(input, Some("de_DE.1252")).unwrap();
        assert_eq!(encoded, b"Z\xE4hllisten updaten");
    }

    #[test]
    fn test_decode_cp1250_central_european() {
        // Polish 'ą' in CP1250 is 0xB9
        let wire_bytes = b"Test \xB9";
        let decoded = decode_wire_string(wire_bytes, Some("pl_PL.1250")).unwrap();
        assert_eq!(decoded, "Test ą");
    }

    #[test]
    fn test_cp852_857_864_roundtrip() {
        // CP852 (Polish): 'ą' (U+0105) = 0xA5
        let wire = decode_wire_string(&[b'a', 0xA5], Some("pl_PL.852")).unwrap();
        assert_eq!(wire, "a\u{105}");
        let back = encode_string_to_db("a\u{105}", Some("pl_PL.852")).unwrap();
        assert_eq!(back, vec![b'a', 0xA5]);

        // CP857 (Turkish, Incomplete table): resolves and decodes 'ş' (U+015F) = 0x9F.
        let wire = decode_wire_string(&[b's', 0x9F], Some("tr_TR.857")).unwrap();
        assert_eq!(wire, "s\u{15f}");

        // CP864 (Arabic) resolves at all (previously entirely missing from the catalog).
        assert!(resolve_locale("ar_SA.864").is_some());
    }

    #[test]
    fn test_unsupported_codeset_errors_instead_of_silently_mislabeling() {
        // A codeset with neither an encoding_rs nor an oem_cp codec must
        // error, not silently reinterpret the bytes as lossy UTF-8 (every
        // entry in the real catalog has a codec, so this exercises the
        // fallback branch directly with a synthetic spec).
        let spec = CharsetSpec {
            canonical_name: "FAKE-CODESET",
            windows_codepage: 0,
            gls_csid: 0,
            encoding: None,
            oem_codec: None,
        };
        assert!(decode_with_spec(b"\xFF", &spec).is_err());
        assert!(encode_with_spec("x", &spec).is_err());
    }

    #[test]
    fn test_incomplete_oem_table_errors_on_undefined_byte() {
        // CP857's decoding table is Incomplete: byte 0xD5 is undefined in
        // CP857 and must error rather than silently drop/replace it.
        let cp857 = resolve_locale("tr_TR.857").expect("857");
        assert!(decode_with_spec(&[0xD5], &cp857).is_err());
    }
}
