//! DECIMAL codec matrix, ported from libsqli's `test/test_decimal_codec.c`: every fixed
//! precision/scale, every exponent with every single base-100 group, target failures that
//! must leave the output untouched, malformed payloads, and every single-byte mutation of
//! valid payloads (each must decode to a value that re-encodes to the same bytes, or fail).

#![expect(
    clippy::panic,
    clippy::indexing_slicing,
    reason = "test helpers; doc/coding_rust.md allows unwrap/expect in tests"
)]

use sqlicon_rs::Error;
use sqlicon_rs::types::decimal::{
    DECIMAL_WIRE_CAPACITY, Decimal, decimal_decode_wire, decimal_encode_wire,
};
use std::cmp::Ordering;

const FLOATING32: u16 = 0x20ff;
const FIXED8_4: u16 = 0x0804;

fn parse(text: &str) -> Decimal {
    text.parse()
        .unwrap_or_else(|e| panic!("parse '{text}': {e}"))
}

fn encode(value: &Decimal, descriptor: u16) -> Result<Vec<u8>, Error> {
    let mut buf = [0u8; DECIMAL_WIRE_CAPACITY];
    let n = decimal_encode_wire(value, descriptor, &mut buf)?;
    Ok(buf[..n].to_vec())
}

fn padded(bytes: &[u8]) -> [u8; DECIMAL_WIRE_CAPACITY] {
    let mut out = [0u8; DECIMAL_WIRE_CAPACITY];
    out[..bytes.len()].copy_from_slice(bytes);
    out
}

#[test]
fn floating_fixtures_round_trip() {
    let cases: [(&[u8], &str); 5] = [
        (&[0x80, 1], "1E-130"),
        (&[0x7f, 99], "-1E-130"),
        (&[0xff, 10], "1E+125"),
        (&[0, 90], "-1E+125"),
        (&[0xc2, 10], "1E+3"),
    ];
    for (bytes, text) in cases {
        let bytes = padded(bytes);
        let decoded = decimal_decode_wire(&bytes, FLOATING32).unwrap();
        assert_eq!(decoded.to_string(), text);
        assert_eq!(encode(&parse(text), FLOATING32).unwrap(), bytes, "{text}");
    }
}

#[test]
fn every_fixed_precision_and_scale_round_trips() {
    for precision in 1u16..=32 {
        for scale in 0..=precision {
            // Maximum, alternating digits, minimum magnitude, and zero.
            for variant in 0..4 {
                let mut coefficient: String = (0..precision)
                    .map(|d| match variant {
                        0 => '9',
                        1 if d % 2 == 0 => '1',
                        _ => '0',
                    })
                    .collect();
                if variant == 2 {
                    coefficient.pop();
                    coefficient.push('1');
                }
                let text = format!("-{coefficient}e-{scale}");
                let source = parse(&text);
                let descriptor = (precision << 8) | scale;
                let context = format!("{text} as {descriptor:#06x}");
                if precision == 32 && scale % 2 == 1 && variant == 0 {
                    // 32 nines at an odd scale need a 33rd digit on the wire.
                    let mut buf = [0xa5u8; DECIMAL_WIRE_CAPACITY];
                    let err = decimal_encode_wire(&source, descriptor, &mut buf).unwrap_err();
                    assert!(matches!(err, Error::OutOfRange(_)), "{context}: {err}");
                    assert!(buf.iter().all(|&b| b == 0xa5), "{context}: output changed");
                    let err = encode(&source, FLOATING32).unwrap_err();
                    assert!(matches!(err, Error::OutOfRange(_)), "{context}: {err}");
                    continue;
                }
                let bytes =
                    encode(&source, descriptor).unwrap_or_else(|e| panic!("{context}: {e}"));
                let decoded = decimal_decode_wire(&bytes, descriptor).unwrap();
                assert_eq!(
                    source.compare(&decoded).unwrap(),
                    Ordering::Equal,
                    "{context}"
                );
                assert_eq!(decoded.scale, i32::from(scale), "{context}");

                let floating = (precision << 8) | 0xff;
                let bytes = encode(&source, floating).unwrap_or_else(|e| panic!("{context}: {e}"));
                let decoded = decimal_decode_wire(&bytes, floating).unwrap();
                assert_eq!(
                    source.compare(&decoded).unwrap(),
                    Ordering::Equal,
                    "{context}"
                );
            }
        }
    }
}

#[test]
fn every_exponent_with_every_single_group() {
    // Independent oracle: group * 100^(exponent-1). A one-group negative coefficient is
    // 100-group, then zero padding.
    for exponent in -64i32..=63 {
        for group in 1u8..100 {
            for negative in [false, true] {
                let mut bytes = [0u8; DECIMAL_WIRE_CAPACITY];
                let biased = u8::try_from(exponent + 64).unwrap();
                bytes[0] = if negative { 127 - biased } else { 128 + biased };
                bytes[1] = if negative { 100 - group } else { group };
                let decoded = decimal_decode_wire(&bytes, FLOATING32).unwrap();
                let value = if negative {
                    -i64::from(group)
                } else {
                    i64::from(group)
                };
                let expected = Decimal::from_i64(value, 2 * (1 - exponent));
                let context = format!("exponent {exponent} group {group} negative {negative}");
                assert_eq!(
                    expected.compare(&decoded).unwrap(),
                    Ordering::Equal,
                    "{context}"
                );
                assert_eq!(encode(&expected, FLOATING32).unwrap(), bytes, "{context}");
            }
        }
    }
}

/// Input text, target qualifier, expected error class.
type FailureCase = (&'static str, u16, fn(&Error) -> bool);

#[test]
fn target_failures_leave_the_output_untouched() {
    let cases: [FailureCase; 11] = [
        ("123.45001", FIXED8_4, |e| matches!(e, Error::Inexact(_))),
        ("10000", FIXED8_4, |e| matches!(e, Error::OutOfRange(_))),
        ("1e-131", FLOATING32, |e| matches!(e, Error::OutOfRange(_))),
        ("1e126", FLOATING32, |e| matches!(e, Error::OutOfRange(_))),
        ("1e2147483648", FLOATING32, |e| {
            matches!(e, Error::OutOfRange(_))
        }),
        ("1e-2147483647", FLOATING32, |e| {
            matches!(e, Error::OutOfRange(_))
        }),
        ("1.23", 0x02ff, |e| matches!(e, Error::OutOfRange(_))),
        ("1", 0x0101, |e| matches!(e, Error::OutOfRange(_))),
        ("0.1", 0x0100, |e| matches!(e, Error::Inexact(_))),
        ("9999999999999999999999999999999.9", 0x2001, |e| {
            matches!(e, Error::OutOfRange(_))
        }),
        ("-9999999999999999999999999999999.9", FLOATING32, |e| {
            matches!(e, Error::OutOfRange(_))
        }),
    ];
    for (text, target, expected) in cases {
        let source = parse(text);
        let before = source.clone();
        let mut buf = [0xa5u8; DECIMAL_WIRE_CAPACITY];
        let err = decimal_encode_wire(&source, target, &mut buf).unwrap_err();
        assert!(expected(&err), "{text} as {target:#06x}: {err}");
        assert!(buf.iter().all(|&b| b == 0xa5), "{text}: output changed");
        assert_eq!(source, before);
    }

    // Trailing zeros beyond the target scale are exact.
    let source = parse("123.450000");
    let bytes = encode(&source, FIXED8_4).unwrap();
    assert_eq!(source.scale, 6);
    assert_eq!(
        decimal_decode_wire(&bytes, FIXED8_4).unwrap().to_string(),
        "123.4500"
    );

    // A huge coefficient with harmless trailing zeros fits a one-digit target.
    let mut large = parse(&format!("1{}", "0".repeat(1000)));
    large.scale = 1000;
    let bytes = encode(&large, 0x0100).unwrap();
    assert_eq!(
        decimal_decode_wire(&bytes, 0x0100).unwrap().to_string(),
        "1"
    );
}

#[test]
fn malformed_payloads_are_protocol_errors() {
    let bad: [[u8; 5]; 8] = [
        [0xc2, 100, 0, 0, 0],
        [0xc2, 0, 1, 23, 45],
        [0xc2, 0, 0, 0, 0],
        [0x3d, 0, 0, 0, 0],
        [0x80, 1, 0, 0, 0],
        [0xff, 1, 0, 0, 0],
        [0xc1, 1, 23, 45, 1],
        [0xc3, 1, 0, 0, 0],
    ];
    for bytes in bad {
        let err = decimal_decode_wire(&bytes, FIXED8_4).unwrap_err();
        assert!(matches!(err, Error::Protocol(_)), "{bytes:02x?}: {err}");
    }
    let mut too_many_groups = [99u8; DECIMAL_WIRE_CAPACITY];
    too_many_groups[0] = 0xd0;
    too_many_groups[1] = 9;
    too_many_groups[DECIMAL_WIRE_CAPACITY - 1] = 90;
    assert!(matches!(
        decimal_decode_wire(&too_many_groups, 0x2001),
        Err(Error::Protocol(_))
    ));
    let zeros = [0u8; DECIMAL_WIRE_CAPACITY];
    assert!(matches!(
        decimal_decode_wire(&zeros[..4], FIXED8_4),
        Err(Error::Protocol(_))
    ));
    assert!(decimal_decode_wire(&zeros[..5], 0).is_err());

    // All zero bytes are NULL, and NULL encodes back to zeros.
    let null = decimal_decode_wire(&zeros[..5], FIXED8_4).unwrap();
    assert!(null.is_null);
    assert_eq!(encode(&null, FIXED8_4).unwrap(), zeros[..5]);

    // A too small output buffer is reported and left untouched.
    let mut small = [0xa5u8; 4];
    let err = decimal_encode_wire(&parse("1"), FIXED8_4, &mut small).unwrap_err();
    assert!(matches!(err, Error::BufferTooSmall { .. }), "{err}");
    assert!(small.iter().all(|&b| b == 0xa5));
}

#[test]
fn every_single_byte_mutation_is_canonical_or_rejected() {
    let cases: [(u16, Vec<u8>); 3] = [
        (FIXED8_4, vec![0xc2, 1, 23, 45, 0]),
        (FLOATING32, padded(&[0x80, 1]).to_vec()),
        (FLOATING32, padded(&[0, 90]).to_vec()),
    ];
    for (descriptor, bytes) in cases {
        for position in 0..bytes.len() {
            for byte in 0..=u8::MAX {
                let mut changed = bytes.clone();
                changed[position] = byte;
                match decimal_decode_wire(&changed, descriptor) {
                    Ok(value) => assert_eq!(
                        encode(&value, descriptor).unwrap(),
                        changed,
                        "{changed:02x?} decodes to {value} but does not re-encode"
                    ),
                    Err(e) => assert!(matches!(e, Error::Protocol(_)), "{changed:02x?}: {e}"),
                }
            }
        }
    }
}
