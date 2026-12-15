//! Text and range cases ported from libsqli's `test/test_sqli_temporal.c`: DATE calendar
//! and text errors, ISO timestamps with 1..9 fraction digits and their errors, INTERVAL
//! limits and signs, FRACTION-only values, and invalid ranges.
//!
//! Error classes are not compared: where Rust and libsqli report a different class for the
//! same rejection, that difference is accepted (see the delta review).

use sqlicon_rs::types::datetime::{TemporalField, TemporalRange};
use sqlicon_rs::{Date, DateTime, Interval};

fn range(first: TemporalField, last: TemporalField, fractional_digits: u8) -> TemporalRange {
    TemporalRange {
        first,
        last,
        fractional_digits,
    }
}

use TemporalField::{Day, Fraction, Hour, Minute, Month, Second, Unknown, Year};

#[test]
fn date_calendar() {
    let cases = [
        (1, 1, 1, true),
        (9999, 12, 31, true),
        (0, 1, 1, false),
        (10000, 1, 1, false),
        (1900, 2, 29, false),
        (2000, 2, 29, true),
        (2024, 2, 29, true),
        (2023, 2, 29, false),
        (2024, 4, 31, false),
        (2024, 0, 1, false),
        (2024, 13, 1, false),
        (2024, 1, 0, false),
        (i32::MIN, 1, 1, false),
    ];
    for (year, month, day, valid) in cases {
        assert_eq!(
            Date::new(year, month, day).is_ok(),
            valid,
            "{year}-{month}-{day}"
        );
    }
    assert_eq!(
        "0001-01-01".parse::<Date>().unwrap().to_string(),
        "0001-01-01"
    );
}

#[test]
fn date_text_errors() {
    for text in [
        "2024-2-29",
        " 2024-02-29",
        "2024-02-29 ",
        "2024/02/29",
        "2024-02-29T00:00:00",
        "+2024-02-29",
        "2024-00-01",
        "2024-04-31",
        "2024-\u{0}2-29",
    ] {
        assert!(text.parse::<Date>().is_err(), "{text:?} must be rejected");
    }
    assert!("2024-02-29".parse::<Date>().is_ok());
}

#[test]
fn datetime_partial_ranges() {
    let v = DateTime::parse("02-29", range(Month, Day, 0)).unwrap();
    assert_eq!(v.to_string(), "02-29");
    assert!(DateTime::parse("02-30", range(Month, Day, 0)).is_err());
    assert!(DateTime::parse("1900-02-29", range(Year, Day, 0)).is_err());
    assert_eq!(
        DateTime::parse("2000-02-29", range(Year, Day, 0))
            .unwrap()
            .to_string(),
        "2000-02-29"
    );
    let v = DateTime::parse("31 23:59", range(Day, Minute, 0)).unwrap();
    assert_eq!(v.to_string(), "31 23:59");
    // ISO needs a complete timestamp.
    assert!(v.format_iso().is_err());
}

#[test]
fn iso_fraction_precision() {
    let timestamp = "2024-02-29T23:59:58.123456789";
    let nanoseconds = [
        100_000_000,
        120_000_000,
        123_000_000,
        123_400_000,
        123_450_000,
        123_456_000,
        123_456_700,
        123_456_780,
        123_456_789,
    ];
    for (digits, nanosecond) in (1..=9u8).zip(nanoseconds) {
        let text = &timestamp[..20 + usize::from(digits)];
        let v = DateTime::parse_iso(text).unwrap_or_else(|e| panic!("{text}: {e}"));
        assert_eq!(v.range.fractional_digits, digits, "{text}");
        assert_eq!(v.nanosecond, nanosecond, "{text}");
        assert_eq!(v.format_iso().unwrap(), text);
    }
    let trailing = "2024-02-29T00:00:00.1200";
    let v = DateTime::parse_iso(trailing).unwrap();
    assert_eq!(v.to_string(), trailing);
}

#[test]
fn iso_errors() {
    for text in [
        "2024-02-29T23:59:58Z",
        "2024-02-29T23:59:58+02:00",
        "2024-02-29T23:59",
        "2024-02-29T23:59:58.",
        "2024-02-29T23:59:58.1234567890",
        "2024-02-29T24:00:00",
        "2024-02-29T23:60:00",
        "2024-02-29T23:59:60",
        "0000-01-01T00:00:00",
        "2023-02-29T00:00:00",
        "2024-02-29t00:00:00",
        "2024-02-29T23:59:58\n",
        "2024-02-29T23:59:58.12x",
    ] {
        assert!(
            DateTime::parse_iso(text).is_err(),
            "{text:?} must be rejected"
        );
    }
    // Deliberate deviation: libsqli's ISO parser requires the `T`; this one (also behind
    // `FromStr`) accepts a space too.
    assert!(DateTime::parse_iso("2024-02-29 23:59:58").is_ok());
    let valid = "9999-12-31T23:59:59";
    assert_eq!(
        DateTime::parse_iso(valid).unwrap().format_iso().unwrap(),
        valid
    );
    let v = DateTime::parse("9999-12-31 23:59:59", range(Year, Second, 0)).unwrap();
    assert_eq!(v.to_string(), valid);
}

#[test]
fn interval_limits_and_sign() {
    let full = range(Day, Fraction, 9);
    let maximum = "-18446744073709551615 23:59:59.999999999";
    let v = Interval::parse(maximum, full).unwrap();
    assert_eq!(v.to_string(), maximum);
    assert_eq!(v.days, u64::MAX);
    assert!(v.negative);

    let days = range(Day, Day, 0);
    assert!(Interval::parse("18446744073709551616", days).is_err());
    assert_eq!(Interval::parse("-000", days).unwrap().to_string(), "0");
    assert_eq!(Interval::parse("+025", days).unwrap().to_string(), "25");

    let months = range(Year, Month, 0);
    assert_eq!(
        Interval::parse("-2-11", months).unwrap().to_string(),
        "-2-11"
    );
    assert!(Interval::parse("2-12", months).is_err());
    assert!(Interval::parse("2--1", months).is_err());
}

#[test]
fn fraction_only_values() {
    let r = range(Fraction, Fraction, 4);
    assert_eq!(DateTime::parse("0.1200", r).unwrap().to_string(), ".1200");
    assert_eq!(Interval::parse("-0.1200", r).unwrap().to_string(), "-.1200");
    assert_eq!(Interval::parse("-.0000", r).unwrap().to_string(), ".0000");
    for text in [".12", ".12000", "1.1200", "00.1200", "1200", " .1200"] {
        assert!(
            Interval::parse(text, r).is_err(),
            "{text:?} must be rejected"
        );
    }
}

#[test]
fn invalid_ranges() {
    let invalid = [
        range(Unknown, Day, 0),
        range(Day, Year, 0),
        range(Second, Second, 1),
        range(Fraction, Fraction, 0),
        range(Fraction, Fraction, 10),
    ];
    for r in invalid {
        assert!(r.validate(false).is_err(), "{r:?}");
        assert!(r.validate(true).is_err(), "{r:?}");
        assert!(DateTime::parse("00", r).is_err(), "{r:?}");
        assert!(Interval::parse("0", r).is_err(), "{r:?}");
    }
    // An INTERVAL cannot span from YEAR/MONTH into DAY or below; a DATETIME can.
    let month_to_day = range(Month, Day, 0);
    assert!(month_to_day.validate(true).is_err());
    assert!(month_to_day.validate(false).is_ok());
}
