use sqlicon_rs::types::date::{date_decode_wire, date_encode_wire, Date};
use sqlicon_rs::types::datetime::{
    datetime_decode_wire, datetime_encode_wire, interval_decode_wire,
    interval_encode_wire, temporal_wire_size, DateTime, Interval, TemporalField, TemporalRange,
};

#[test]
fn test_date_fixtures_from_c() {
    struct Case {
        bytes: [u8; 4],
        year: i32,
        month: u8,
        day: u8,
        is_null: bool,
    }

    let cases = [
        Case {
            bytes: [0, 0, 0, 0],
            year: 1899,
            month: 12,
            day: 31,
            is_null: false,
        },
        Case {
            bytes: [255, 255, 255, 255],
            year: 1899,
            month: 12,
            day: 30,
            is_null: false,
        },
        Case {
            bytes: [0, 0, 0x63, 0xe0],
            year: 1970,
            month: 1,
            day: 1,
            is_null: false,
        },
        Case {
            bytes: [0x80, 0, 0, 0],
            year: 0,
            month: 0,
            day: 0,
            is_null: true,
        },
        Case {
            bytes: [0xff, 0xf5, 0x6a, 0xa6],
            year: 1,
            month: 1,
            day: 1,
            is_null: false,
        },
        Case {
            bytes: [0, 0x2d, 0x24, 0x80],
            year: 9999,
            month: 12,
            day: 31,
            is_null: false,
        },
        Case {
            bytes: [0, 0, 0x8e, 0xe8],
            year: 2000,
            month: 2,
            day: 29,
            is_null: false,
        },
        Case {
            bytes: [0, 0, 0, 60],
            year: 1900,
            month: 3,
            day: 1,
            is_null: false,
        },
    ];

    for case in &cases {
        let date = date_decode_wire(&case.bytes).expect("failed decode date");
        assert_eq!(date.is_null, case.is_null);
        if !case.is_null {
            assert_eq!(date.year, case.year);
            assert_eq!(date.month, case.month);
            assert_eq!(date.day, case.day);
        }

        let mut out = [0u8; 4];
        let len = date_encode_wire(&date, &mut out).expect("failed encode date");
        assert_eq!(len, 4);
        assert_eq!(out, case.bytes);
    }
}

#[test]
fn test_date_invalid_payloads() {
    let outside = [0x7f, 0xff, 0xff, 0xff];
    assert!(date_decode_wire(&outside).is_err());
    assert!(date_decode_wire(&outside[..3]).is_err());

    let mut buf = [0u8; 2];
    let d = Date::new(2024, 2, 29).unwrap();
    assert!(date_encode_wire(&d, &mut buf).is_err());

    // Invalid calendar dates
    assert!(Date::new(2023, 2, 29).is_err()); // Not leap
    assert!(Date::new(2024, 13, 1).is_err()); // Month 13
    assert!(Date::new(2024, 4, 31).is_err()); // April has 30 days
}

#[test]
fn test_date_gregorian_cycle_sampling() {
    // Leap year checks across multiple centuries
    let leap_years = [1904, 1996, 2000, 2004, 2024, 2400];
    let common_centuries = [1900, 2100, 2200, 2300];

    for &year in &leap_years {
        let feb29 = Date::new(year, 2, 29).expect("Feb 29 should exist");
        let mut buf = [0u8; 4];
        date_encode_wire(&feb29, &mut buf).unwrap();
        let decoded = date_decode_wire(&buf).unwrap();
        assert_eq!(decoded, feb29);
    }

    for &year in &common_centuries {
        assert!(
            Date::new(year, 2, 29).is_err(),
            "Year {} is not a leap year",
            year
        );
    }
}

#[test]
fn test_all_temporal_qualifiers() {
    let mut datetime_count = 0;
    let mut interval_count = 0;

    for start in 0..=6 {
        for end in start..=6 {
            let max_fraction = if end == 6 { 5 } else { 0 };
            let min_fraction = if end == 6 { 1 } else { 0 };
            for fraction in min_fraction..=max_fraction {
                let last = if end == 6 { 10 + fraction } else { end * 2 };
                let digits = if start == 6 {
                    fraction
                } else {
                    (if start == 0 { 4 } else { 2 }) + last - start * 2
                };
                let qualifier = u16::try_from((digits << 8) | ((start * 2) << 4) | last).unwrap();

                if temporal_wire_size(qualifier, false).is_ok() {
                    datetime_count += 1;
                }

                if start < 2 && end > 1 {
                    continue;
                }

                let max_precision = if start == 6 { 1 } else { 9 };
                for precision in 1..=max_precision {
                    let int_digits = if start == 6 {
                        fraction
                    } else {
                        precision + last - start * 2
                    };
                    let int_qualifier =
                        u16::try_from((int_digits << 8) | ((start * 2) << 4) | last).unwrap();
                    if temporal_wire_size(int_qualifier, true).is_ok() {
                        interval_count += 1;
                    }
                }
            }
        }
    }

    assert_eq!(datetime_count, 56, "Expected 56 valid datetime qualifiers");
    assert_eq!(interval_count, 302, "Expected 302 valid interval qualifiers");
}

#[test]
fn test_datetime_and_interval_fixtures() {
    // Full datetime (YEAR TO SECOND): libsqli's complete_timestamp() formats
    // this with a 'T' separator, not a space -- see test_native_temporal_linux.c:94.
    let full_qual = 0x0e0a;
    let full_bytes = [0xc7, 20, 26, 6, 20, 12, 34, 56];
    let dt = datetime_decode_wire(&full_bytes, full_qual).expect("decode datetime");
    assert_eq!(dt.to_string(), "2026-06-20T12:34:56");

    let mut out = [0u8; 8];
    let len = datetime_encode_wire(&dt, full_qual, &mut out).expect("encode datetime");
    assert_eq!(len, 8);
    assert_eq!(out, full_bytes);

    // Negative interval: -INTERVAL(999.99) SECOND(3) TO FRACTION(2)
    let int_qual = 0x05ac;
    let int_bytes = [0x3d, 90, 0, 1];
    let it = interval_decode_wire(&int_bytes, int_qual).expect("decode interval");
    assert_eq!(it.to_string(), "-999.99");

    let mut int_out = [0u8; 4];
    let len = interval_encode_wire(&it, int_qual, &mut int_out).expect("encode interval");
    assert_eq!(len, 4);
    assert_eq!(int_out, int_bytes);
}

#[test]
fn test_datetime_display_is_range_aware() {
    // HOUR TO SECOND: a partial range must not print a bogus date prefix,
    // and the first field (Hour) carries no separator.
    let hour_to_second_qual = 0x066a;
    let value = DateTime {
        range: TemporalRange {
            first: TemporalField::Hour,
            last: TemporalField::Second,
            fractional_digits: 0,
        },
        year: 0,
        month: 0,
        day: 0,
        hour: 12,
        minute: 34,
        second: 56,
        nanosecond: 0,
        is_null: false,
    };
    let mut buf = [0u8; 4];
    let len = datetime_encode_wire(&value, hour_to_second_qual, &mut buf).expect("encode");
    let decoded = datetime_decode_wire(&buf[..len], hour_to_second_qual).expect("decode");
    assert_eq!(decoded.to_string(), "12:34:56");

    // YEAR TO FRACTION(3): a complete timestamp uses 'T' between date and time.
    let full_fraction_qual = 0x110d;
    let value = DateTime {
        range: TemporalRange {
            first: TemporalField::Year,
            last: TemporalField::Fraction,
            fractional_digits: 3,
        },
        year: 2026,
        month: 6,
        day: 20,
        hour: 12,
        minute: 34,
        second: 56,
        nanosecond: 120_000_000,
        is_null: false,
    };
    let mut buf = [0u8; 10];
    let len = datetime_encode_wire(&value, full_fraction_qual, &mut buf).expect("encode");
    let decoded = datetime_decode_wire(&buf[..len], full_fraction_qual).expect("decode");
    assert_eq!(decoded.to_string(), "2026-06-20T12:34:56.120");
}

/// Regression tests for libsqli's validate_fields() semantic checks (sqli_temporal.c),
/// which previously had no Rust equivalent: a malformed wire payload or a caller-built
/// value with an impossible calendar/clock field used to be accepted silently.
#[test]
fn test_datetime_rejects_out_of_range_fields() {
    let full_datetime: u16 = 0x0E0A; // YEAR TO SECOND

    // Valid fixture from test_datetime_fixtures, for reference: month byte is raw[3].
    let mut raw = [0xc7, 20, 26, 6, 20, 12, 34, 56];
    assert!(datetime_decode_wire(&raw, full_datetime).is_ok());

    // Corrupt the month field to 99 (still a structurally valid base-100 digit, <100,
    // so it passes unpack() -- only the new semantic validation catches it).
    raw[3] = 99;
    let err = datetime_decode_wire(&raw, full_datetime).unwrap_err();
    assert!(matches!(err, sqlicon_rs::Error::OutOfRange(_)), "got {err:?}");

    // Same check on the encode path: a caller-built DateTime with an invalid month must
    // be rejected before it is ever sent to the server.
    let bad = DateTime {
        range: TemporalRange {
            first: TemporalField::Year,
            last: TemporalField::Second,
            fractional_digits: 0,
        },
        year: 2026,
        month: 99,
        day: 20,
        hour: 12,
        minute: 34,
        second: 56,
        nanosecond: 0,
        is_null: false,
    };
    let mut buf = [0u8; 8];
    let err = datetime_encode_wire(&bad, full_datetime, &mut buf).unwrap_err();
    assert!(matches!(err, sqlicon_rs::Error::OutOfRange(_)), "got {err:?}");
}

#[test]
fn test_datetime_rejects_invalid_day_of_month() {
    let full_datetime: u16 = 0x0E0A; // YEAR TO SECOND
    let bad = DateTime {
        range: TemporalRange {
            first: TemporalField::Year,
            last: TemporalField::Second,
            fractional_digits: 0,
        },
        year: 2025, // not a leap year
        month: 2,
        day: 29,
        hour: 0,
        minute: 0,
        second: 0,
        nanosecond: 0,
        is_null: false,
    };
    let mut buf = [0u8; 8];
    let err = datetime_encode_wire(&bad, full_datetime, &mut buf).unwrap_err();
    assert!(matches!(err, sqlicon_rs::Error::OutOfRange(_)), "got {err:?}");

    // 2024 is a leap year: Feb 29 is valid.
    let good = DateTime { year: 2024, ..bad };
    assert!(datetime_encode_wire(&good, full_datetime, &mut buf).is_ok());
}

#[test]
fn test_datetime_rejects_out_of_range_hour_minute_second() {
    let full_datetime: u16 = 0x0E0A; // YEAR TO SECOND
    let base = DateTime {
        range: TemporalRange {
            first: TemporalField::Year,
            last: TemporalField::Second,
            fractional_digits: 0,
        },
        year: 2026,
        month: 6,
        day: 20,
        hour: 0,
        minute: 0,
        second: 0,
        nanosecond: 0,
        is_null: false,
    };
    let mut buf = [0u8; 8];
    for bad in [
        DateTime { hour: 24, ..base.clone() },
        DateTime { minute: 60, ..base.clone() },
        DateTime { second: 60, ..base.clone() },
    ] {
        let err = datetime_encode_wire(&bad, full_datetime, &mut buf).unwrap_err();
        assert!(matches!(err, sqlicon_rs::Error::OutOfRange(_)), "got {err:?}");
    }
}

#[test]
fn test_interval_rejects_out_of_range_fields() {
    // HOUR TO SECOND interval (2 leading digits on HOUR): hour is the leading field
    // (unrestricted), minute/second are bound to 0..=59.
    let hour_to_second: u16 = 0x066A;
    let base = Interval {
        range: TemporalRange {
            first: TemporalField::Hour,
            last: TemporalField::Second,
            fractional_digits: 0,
        },
        years: 0,
        months: 0,
        days: 0,
        hours: 5,
        minutes: 0,
        seconds: 0,
        nanosecond: 0,
        negative: false,
        is_null: false,
    };
    let mut buf = [0u8; 4];
    assert!(interval_encode_wire(&base, hour_to_second, &mut buf).is_ok());

    let bad_minute = Interval { minutes: 60, ..base.clone() };
    let err = interval_encode_wire(&bad_minute, hour_to_second, &mut buf).unwrap_err();
    assert!(matches!(err, sqlicon_rs::Error::OutOfRange(_)), "got {err:?}");

    // The leading HOUR field isn't bound to DATETIME's 0..=23 cap (it's an interval
    // magnitude, here limited only by the qualifier's 2 leading digits, i.e. <= 99).
    let big_hour = Interval { hours: 50, ..base };
    assert!(interval_encode_wire(&big_hour, hour_to_second, &mut buf).is_ok());
}

#[test]
fn ranges_with_more_than_nine_fraction_digits_are_rejected_not_a_panic() {
    use sqlicon_rs::types::datetime::{DateTime, Interval, TemporalField, TemporalRange};
    let range = TemporalRange {
        first: TemporalField::Hour,
        last: TemporalField::Fraction,
        fractional_digits: 12,
    };
    assert!(DateTime::parse("10:30:05.1", range).is_err());
    assert!(Interval::parse("10:30:05.1", range).is_err());
    // A value whose range is changed afterwards still displays, capped at nanoseconds.
    let mut value = DateTime::parse(
        "10:30:05.1",
        TemporalRange {
            fractional_digits: 1,
            ..range
        },
    )
    .unwrap();
    value.range = range;
    assert_eq!(value.to_string(), "10:30:05.100000000");
}

#[test]
fn temporal_ranges_are_validated_like_libsqli() {
    use sqlicon_rs::types::datetime::{TemporalField, TemporalRange};
    let range = |first, last, fractional_digits| TemporalRange {
        first,
        last,
        fractional_digits,
    };
    assert!(
        range(TemporalField::Year, TemporalField::Fraction, 5)
            .validate(false)
            .is_ok()
    );
    assert!(
        range(TemporalField::Year, TemporalField::Fraction, 0)
            .validate(false)
            .is_err()
    );
    assert!(
        range(TemporalField::Year, TemporalField::Second, 3)
            .validate(false)
            .is_err()
    );
    assert!(
        range(TemporalField::Day, TemporalField::Year, 0)
            .validate(false)
            .is_err()
    );
    assert!(
        range(TemporalField::Year, TemporalField::Day, 0)
            .validate(false)
            .is_ok()
    );
    assert!(
        range(TemporalField::Year, TemporalField::Day, 0)
            .validate(true)
            .is_err()
    );
}

#[test]
fn interval_fractions_of_six_to_nine_digits_display_scaled() {
    use sqlicon_rs::types::datetime::{Interval, TemporalField, TemporalRange};
    for (digits, text) in [(6u8, "5 04:03:02.123456"), (9, "5 04:03:02.123456789")] {
        let range = TemporalRange {
            first: TemporalField::Day,
            last: TemporalField::Fraction,
            fractional_digits: digits,
        };
        let iv = Interval::parse(text, range).expect("parse");
        assert!(iv.to_string().ends_with(text), "{digits}: {iv}");
    }
}
