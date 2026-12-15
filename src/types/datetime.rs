//! Qualified Informix DATETIME and INTERVAL wire formats and codecs.

use crate::error::{Error, Result};
use crate::types::base100::radix_complement;

pub const TEMPORAL_WIRE_CAPACITY: usize = 12;

const LAST_YEAR: i32 = 9999;
const PAIR_BASE: u8 = 100;
const PAIR_DIGITS: u32 = 2;
const EXPONENT_BIAS: i32 = 64;
const POSITIVE_FLAG: u8 = 128;
const ZERO_MARKER: u8 = 128;
const WIRE_SECOND: u32 = 10;
const WIRE_FRACTION_START: u32 = 12;
const MAX_LEADING_DIGITS: u32 = 9;
/// Most fractional digits a wire qualifier carries (FRACTION(5)).
const MAX_WIRE_FRACTION_DIGITS: u32 = 5;
const YEAR_DIGITS: u32 = 4;
const ORDINARY_DIGITS: u32 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum TemporalField {
    Unknown = 0,
    Year = 1,
    Month = 2,
    Day = 3,
    Hour = 4,
    Minute = 5,
    Second = 6,
    Fraction = 7,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TemporalRange {
    pub first: TemporalField,
    pub last: TemporalField,
    pub fractional_digits: u8,
}

/// Most fractional-second digits a range may declare (nanoseconds), as in libsqli.
const MAX_FRACTIONAL_DIGITS: u8 = 9;

impl TemporalRange {
    /// Checks the range as libsqli's `validate_range`: `first..=last` within YEAR..FRACTION,
    /// 1..=9 fractional digits exactly when it ends in FRACTION, and for an INTERVAL no span
    /// from YEAR/MONTH into DAY or below.
    ///
    /// # Errors
    /// Returns [`Error::InvalidArgument`] describing the first violated rule.
    pub fn validate(&self, interval: bool) -> Result<()> {
        let invalid = |why: &str| {
            Err(Error::InvalidArgument(format!(
                "Invalid temporal range {self:?}: {why}"
            )))
        };
        if self.first == TemporalField::Unknown || self.first > self.last {
            return invalid("fields out of order");
        }
        if interval && self.first <= TemporalField::Month && self.last > TemporalField::Month {
            return invalid("an INTERVAL cannot span YEAR/MONTH and DAY/time");
        }
        let fraction = self.last == TemporalField::Fraction;
        if fraction && !(1..=MAX_FRACTIONAL_DIGITS).contains(&self.fractional_digits) {
            return invalid("FRACTION needs 1..=9 digits");
        }
        if !fraction && self.fractional_digits != 0 {
            return invalid("fractional digits without FRACTION");
        }
        Ok(())
    }

    /// Builds the wire qualifier of a `DATETIME` with this range, as libsqli's
    /// `sqli_bind_datetime` does: YEAR has 4 digits, the other fields 2.
    ///
    /// # Errors
    /// - [`Error::InvalidArgument`] if the range is invalid (see [`validate`](Self::validate)).
    /// - [`Error::OutOfRange`] for more than 5 fractional digits, the wire maximum.
    pub fn datetime_qualifier(&self) -> Result<u16> {
        self.qualifier(false, 0)
    }

    /// Builds the wire qualifier of an `INTERVAL` with this range and `leading_digits`
    /// digits in its first field, e.g. 5 for `INTERVAL DAY(5) TO SECOND`, as libsqli's
    /// `sqli_bind_interval` does.
    ///
    /// # Errors
    /// - [`Error::InvalidArgument`] if the range is invalid (see [`validate`](Self::validate)).
    /// - [`Error::OutOfRange`] for more than 5 fractional digits, or `leading_digits`
    ///   outside 1..=9 (it must be 0 for a FRACTION-only range).
    pub fn interval_qualifier(&self, leading_digits: u8) -> Result<u16> {
        self.qualifier(true, leading_digits)
    }

    fn qualifier(&self, interval: bool, leading_digits: u8) -> Result<u16> {
        self.validate(interval)?;
        let fraction_digits = u32::from(self.fractional_digits);
        if fraction_digits > MAX_WIRE_FRACTION_DIGITS {
            return Err(Error::OutOfRange(format!(
                "{fraction_digits} fractional digits exceed the wire maximum of {MAX_WIRE_FRACTION_DIGITS}"
            )));
        }
        let fraction_first = self.first == TemporalField::Fraction;
        let leading = u32::from(leading_digits);
        if interval && (fraction_first != (leading == 0) || leading > MAX_LEADING_DIGITS) {
            return Err(Error::OutOfRange(format!(
                "INTERVAL leading precision {leading} must be 1..={MAX_LEADING_DIGITS} (0 for FRACTION only)"
            )));
        }
        let wire_start = |field: TemporalField| (u32::from(field as u8) - 1) * 2;
        let start = wire_start(self.first);
        let end = if self.last == TemporalField::Fraction {
            WIRE_SECOND + fraction_digits
        } else {
            wire_start(self.last)
        };
        let leading = match (interval, self.first) {
            (true, _) => leading,
            (false, TemporalField::Year) => YEAR_DIGITS,
            (false, _) => ORDINARY_DIGITS,
        };
        let digits = if fraction_first {
            fraction_digits
        } else {
            leading + end - start
        };
        let qualifier = u16::try_from((digits << 8) | (start << 4) | end)
            .map_err(|_| Error::OutOfRange("temporal qualifier exceeds u16".into()))?;
        decode_range(qualifier, interval)?;
        Ok(qualifier)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WireRange {
    pub range: TemporalRange,
    pub leading_digits: u32,
    pub integral_pairs: usize,
    pub fraction_pairs: usize,
    pub width: usize,
    pub exponent: i32,
}

pub fn power10(mut digits: u32) -> u32 {
    let mut val = 1;
    while digits > 0 {
        val *= 10;
        digits -= 1;
    }
    val
}

pub fn decode_range(qualifier: u16, interval: bool) -> Result<WireRange> {
    let digits = u32::from(qualifier >> 8);
    let start = u32::from((qualifier >> 4) & 0xF);
    let end = u32::from(qualifier & 0xF);

    if start > WIRE_FRACTION_START
        || (start & 1) != 0
        || (end <= WIRE_SECOND && ((end & 1) != 0 || end < start))
        || (start == WIRE_FRACTION_START && end <= WIRE_SECOND)
    {
        return Err(Error::Protocol(format!("Invalid temporal qualifier: 0x{qualifier:04x}")));
    }

    let first_field = match (start / 2) + 1 {
        1 => TemporalField::Year,
        2 => TemporalField::Month,
        3 => TemporalField::Day,
        4 => TemporalField::Hour,
        5 => TemporalField::Minute,
        6 => TemporalField::Second,
        7 => TemporalField::Fraction,
        _ => return Err(Error::Protocol("Invalid start field".into())),
    };

    let last_field = if end > WIRE_SECOND {
        TemporalField::Fraction
    } else {
        match (end / 2) + 1 {
            1 => TemporalField::Year,
            2 => TemporalField::Month,
            3 => TemporalField::Day,
            4 => TemporalField::Hour,
            5 => TemporalField::Minute,
            6 => TemporalField::Second,
            7 => TemporalField::Fraction,
            _ => return Err(Error::Protocol("Invalid end field".into())),
        }
    };

    let fractional_digits = if end > WIRE_SECOND {
        u8::try_from(end - WIRE_SECOND).map_err(|_| {
            Error::Protocol(format!("Invalid temporal qualifier: 0x{qualifier:04x}"))
        })?
    } else {
        0
    };

    if interval && first_field <= TemporalField::Month && last_field > TemporalField::Month {
        return Err(Error::Protocol("Interval cannot span YEAR/MONTH and DAY/time".into()));
    }

    let mut leading_digits = 0;
    let mut integral_pairs = 0;
    let mut exponent = 0;

    if start == WIRE_FRACTION_START {
        if digits != u32::from(fractional_digits) {
            return Err(Error::Protocol("Fractional digits mismatch".into()));
        }
    } else {
        let remaining = end - start;
        if digits <= remaining {
            return Err(Error::Protocol("Qualifier digits too small".into()));
        }
        leading_digits = digits - remaining;
        if interval {
            if leading_digits > MAX_LEADING_DIGITS {
                return Err(Error::Protocol("Interval leading digits exceed max".into()));
            }
        } else {
            let expected_lead = if start == 0 {
                YEAR_DIGITS
            } else {
                ORDINARY_DIGITS
            };
            if leading_digits != expected_lead {
                return Err(Error::Protocol("Datetime leading digits mismatch".into()));
            }
        }
        let integral_end = if end > WIRE_SECOND { WIRE_SECOND } else { end };
        let pairs = leading_digits.div_ceil(PAIR_DIGITS) + (integral_end - start) / PAIR_DIGITS;
        integral_pairs = small_count(pairs)?;
        exponent =
            i32::try_from(pairs + (WIRE_SECOND - integral_end) / PAIR_DIGITS).map_err(|_| {
                Error::Protocol(format!("Invalid temporal qualifier: 0x{qualifier:04x}"))
            })?;
    }

    let fraction_pairs = small_count(u32::from(fractional_digits).div_ceil(PAIR_DIGITS))?;
    let width = 1 + integral_pairs + fraction_pairs;

    if width > TEMPORAL_WIRE_CAPACITY {
        return Err(Error::Protocol("Temporal wire size exceeds capacity".into()));
    }

    Ok(WireRange {
        range: TemporalRange {
            first: first_field,
            last: last_field,
            fractional_digits,
        },
        leading_digits,
        integral_pairs,
        fraction_pairs,
        width,
        exponent,
    })
}

/// Converts a count derived from a qualifier (at most a few dozen) to `usize`.
fn small_count(count: u32) -> Result<usize> {
    usize::try_from(count)
        .map_err(|_| Error::Protocol(format!("Temporal count {count} exceeds usize")))
}

/// The error for a payload wider than [`TEMPORAL_WIRE_CAPACITY`] (a hand-built [`WireRange`]).
fn capacity_error() -> Error {
    Error::Protocol("Temporal wire size exceeds capacity".into())
}

/// The lowest base-100 digit of `value`.
fn low_pair(value: u64) -> Result<u8> {
    u8::try_from(value % u64::from(PAIR_BASE))
        .map_err(|_| Error::Protocol("Base-100 digit out of range".into()))
}

/// Base-100 pairs in the first (leading) field of `range`.
fn leading_pairs(range: &WireRange) -> Result<usize> {
    small_count(range.leading_digits.div_ceil(PAIR_DIGITS))
}

pub fn temporal_wire_size(qualifier: u16, interval: bool) -> Result<usize> {
    decode_range(qualifier, interval).map(|r| r.width)
}

#[derive(Default, Debug, Clone, PartialEq, Eq)]
struct WireFields {
    fields: [u64; 8],
    nanosecond: u32,
    negative: bool,
    is_null: bool,
}

fn unpack(bytes: &[u8], range: &WireRange) -> Result<WireFields> {
    if bytes.len() != range.width {
        return Err(Error::Protocol(format!(
            "Payload length mismatch: expected {}, got {}",
            range.width,
            bytes.len()
        )));
    }

    if bytes.iter().all(|&b| b == 0) {
        return Ok(WireFields {
            is_null: true,
            ..Default::default()
        });
    }

    let Some((&head, digits)) = bytes.split_first() else {
        return Err(Error::Protocol("Empty temporal payload".into()));
    };
    let count = digits.len();
    let mut coefficient = [0u8; TEMPORAL_WIRE_CAPACITY];
    let coefficient = coefficient.get_mut(..count).ok_or_else(capacity_error)?;
    for (slot, &digit) in coefficient.iter_mut().zip(digits) {
        if digit >= PAIR_BASE {
            return Err(Error::Protocol("Invalid base-100 digit".into()));
        }
        *slot = digit;
    }

    let negative = (head & POSITIVE_FLAG) == 0;
    if negative {
        radix_complement(coefficient)?;
    }

    if coefficient.iter().all(|&b| b == 0) {
        if head == ZERO_MARKER {
            return Ok(WireFields {
                is_null: false,
                negative: false,
                ..Default::default()
            });
        } else {
            return Err(Error::Protocol("Invalid zero marker in temporal".into()));
        }
    }

    if coefficient.first() == Some(&0) {
        return Err(Error::Protocol("Unnormalized temporal coefficient".into()));
    }

    let exponent = if negative {
        i32::from(head ^ 0x7F) - EXPONENT_BIAS
    } else {
        i32::from(head & 0x7F) - EXPONENT_BIAS
    };

    let offset = range.exponent - exponent;
    let mut aligned = [0u8; TEMPORAL_WIRE_CAPACITY];
    for (i, &digit) in coefficient.iter().enumerate() {
        let slot = i32::try_from(i)
            .ok()
            .and_then(|i| offset.checked_add(i))
            .and_then(|slot| usize::try_from(slot).ok())
            .filter(|&slot| slot < count);
        if let Some(cell) = slot.and_then(|slot| aligned.get_mut(slot)) {
            *cell = digit;
        } else if digit != 0 {
            return Err(Error::Protocol("Misaligned temporal coefficient".into()));
        }
    }

    let mut pairs = aligned.iter().copied();
    let mut next_pair = || {
        pairs
            .next()
            .map(u32::from)
            .ok_or_else(|| Error::Protocol("Temporal fields exceed the payload".into()))
    };

    let first = range.range.first as usize;
    let last = (range.range.last as usize).min(TemporalField::Second as usize);
    let mut fields = [0u64; 8];
    for (field_num, field) in fields.iter_mut().enumerate().take(last + 1).skip(first) {
        let width = if field_num == first {
            leading_pairs(range)?
        } else {
            1
        };
        let mut magnitude: u64 = 0;
        for _ in 0..width {
            magnitude = magnitude * u64::from(PAIR_BASE) + u64::from(next_pair()?);
        }
        *field = magnitude;
    }

    let mut fraction: u32 = 0;
    for _ in 0..range.fraction_pairs {
        fraction = fraction * u32::from(PAIR_BASE) + next_pair()?;
    }

    if !range.range.fractional_digits.is_multiple_of(2) {
        if !fraction.is_multiple_of(10) {
            return Err(Error::Protocol("Nonzero discarded sub-digit in fraction".into()));
        }
        fraction /= 10;
    }

    let nanosecond = fraction * power10(9 - u32::from(range.range.fractional_digits));
    if range.leading_digits != 0
        && fields
            .get(first)
            .is_some_and(|&lead| lead >= u64::from(power10(range.leading_digits)))
    {
        return Err(Error::Protocol("Leading digits magnitude overflow".into()));
    }

    Ok(WireFields {
        fields,
        nanosecond,
        negative,
        is_null: false,
    })
}

fn pack(fields: &WireFields, range: &WireRange, bytes: &mut [u8]) -> Result<usize> {
    let available = bytes.len();
    let Some(out) = bytes.get_mut(..range.width) else {
        return Err(Error::BufferTooSmall {
            needed: range.width,
            available,
        });
    };

    let mut temporary = [0u8; TEMPORAL_WIRE_CAPACITY];
    if !fields.is_null {
        let first_field = range.range.first as usize;
        if range.leading_digits != 0
            && fields
                .fields
                .get(first_field)
                .is_some_and(|&lead| lead >= u64::from(power10(range.leading_digits)))
        {
            return Err(Error::OutOfRange("Leading digits magnitude overflow".into()));
        }

        let factor = power10(9 - u32::from(range.range.fractional_digits));
        if !fields.nanosecond.is_multiple_of(factor) {
            return Err(Error::Inexact("Conversion would lose fractional precision".into()));
        }

        let mut groups = [0u8; TEMPORAL_WIRE_CAPACITY];
        let mut count = 0;

        let last_field = (range.range.last as usize).min(TemporalField::Second as usize);
        let integral = fields
            .fields
            .iter()
            .enumerate()
            .take(last_field + 1)
            .skip(first_field);
        for (field_num, &field) in integral {
            let width = if field_num == first_field {
                leading_pairs(range)?
            } else {
                1
            };
            let slots = groups
                .get_mut(count..count + width)
                .ok_or_else(capacity_error)?;
            let mut magnitude = field;
            for slot in slots.iter_mut().rev() {
                *slot = low_pair(magnitude)?;
                magnitude /= u64::from(PAIR_BASE);
            }
            count += width;
        }

        let mut fraction = fields.nanosecond / factor;
        if !range.range.fractional_digits.is_multiple_of(2) {
            fraction *= 10;
        }
        let slots = groups
            .get_mut(count..count + range.fraction_pairs)
            .ok_or_else(capacity_error)?;
        for slot in slots.iter_mut().rev() {
            *slot = low_pair(u64::from(fraction))?;
            fraction /= u32::from(PAIR_BASE);
        }
        count += range.fraction_pairs;

        let groups = groups.get(..count).ok_or_else(capacity_error)?;
        match groups.iter().position(|&group| group != 0) {
            None => temporary[0] = ZERO_MARKER,
            Some(first) => {
                let exponent =
                    range.exponent - i32::try_from(first).map_err(|_| capacity_error())?;
                let biased = u8::try_from((exponent + EXPONENT_BIAS) & 0x7F)
                    .map_err(|_| Error::Protocol("Temporal exponent out of range".into()))?;
                temporary[0] = POSITIVE_FLAG | biased;
                let significant = groups.get(first..).ok_or_else(capacity_error)?;
                temporary
                    .get_mut(1..=significant.len())
                    .ok_or_else(capacity_error)?
                    .copy_from_slice(significant);
                if fields.negative {
                    temporary[0] ^= 0xFF;
                    radix_complement(
                        temporary
                            .get_mut(1..range.width)
                            .ok_or_else(capacity_error)?,
                    )?;
                }
            }
        }
    }

    out.copy_from_slice(temporary.get(..range.width).ok_or_else(capacity_error)?);
    Ok(range.width)
}

fn leap_year(year: i32) -> bool {
    year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)
}

/// Matches `libsqli`'s `month_days()` (`sqli_temporal.c`): year 0 means "absent" (the
/// qualifier range doesn't include YEAR), so February is treated as possibly a leap day.
fn month_days(month: u32, year: i32) -> u32 {
    const DAYS: [u32; 12] = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    if month == 2 && (year == 0 || leap_year(year)) {
        29
    } else {
        // An impossible month has no days, so any day is rejected.
        usize::try_from(month)
            .ok()
            .and_then(|month| month.checked_sub(1))
            .and_then(|index| DAYS.get(index))
            .copied()
            .unwrap_or(0)
    }
}

/// Matches `libsqli`'s `validate_fields()` (`sqli_temporal.c`): rejects field magnitudes the
/// qualifier range doesn't cover, out-of-bounds calendar/clock fields, an impossible
/// day-of-month, and a fractional value that doesn't fit the qualifier's declared precision.
/// Applied on both decode (reject a malformed wire payload) and encode (reject a caller-built
/// value before it is ever sent to the server).
fn validate_temporal_fields(fields: &WireFields, range: &TemporalRange, interval: bool) -> Result<()> {
    if fields.is_null {
        return Ok(());
    }
    range.validate(interval)?;

    let first = range.first as u8;
    let last = range.last as u8;

    let year_to_second = (TemporalField::Year as u8)..=(TemporalField::Second as u8);
    let magnitudes = fields.fields.iter().skip(TemporalField::Year as usize);
    for (field_num, &magnitude) in year_to_second.zip(magnitudes) {
        if field_num < first || field_num > last {
            if magnitude != 0 {
                return Err(Error::Protocol(format!(
                    "Temporal field {field_num} set but outside qualifier range"
                )));
            }
            continue;
        }
        if interval && field_num == first {
            // The leading field of an INTERVAL carries the "leading digits" magnitude,
            // which has no fixed range (e.g. up to 9 digits of days).
            continue;
        }

        let minimum: u64 = if !interval && field_num <= TemporalField::Day as u8 { 1 } else { 0 };
        let maximum: u64 = if field_num == TemporalField::Year as u8 {
            9999
        } else if field_num == TemporalField::Month as u8 {
            if interval { 11 } else { 12 }
        } else if field_num == TemporalField::Day as u8 {
            31
        } else if field_num == TemporalField::Hour as u8 {
            23
        } else {
            59 // Minute, Second
        };

        if magnitude < minimum || magnitude > maximum {
            return Err(Error::OutOfRange(format!(
                "Temporal field {field_num} value {magnitude} outside [{minimum}, {maximum}]"
            )));
        }
    }

    if !interval {
        let [_, year, month, day, ..] = fields.fields;
        if month != 0 && day != 0 {
            let year = i32::try_from(year)
                .map_err(|_| Error::OutOfRange(format!("Year {year} out of range")))?;
            let month_number = u32::try_from(month)
                .map_err(|_| Error::OutOfRange(format!("Month {month} out of range")))?;
            if day > u64::from(month_days(month_number, year)) {
                return Err(Error::OutOfRange(format!(
                    "Day {day} exceeds days in month {month} for year {year}"
                )));
            }
        }
    }

    if range.last != TemporalField::Fraction {
        if fields.nanosecond != 0 {
            return Err(Error::Protocol(
                "Fractional seconds set but outside qualifier range".into(),
            ));
        }
    } else {
        if fields.nanosecond >= 1_000_000_000 {
            return Err(Error::OutOfRange("Fractional nanoseconds out of range".into()));
        }
        let factor = power10(9 - u32::from(range.fractional_digits));
        if !fields.nanosecond.is_multiple_of(factor) {
            return Err(Error::Inexact(
                "Fractional value exceeds qualifier's declared precision".into(),
            ));
        }
    }

    Ok(())
}

/// Qualified calendar datetime representation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DateTime {
    pub range: TemporalRange,
    pub year: i32,
    pub month: u8,
    pub day: u8,
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
    pub nanosecond: u32,
    pub is_null: bool,
}

impl DateTime {
    pub fn null(range: TemporalRange) -> Self {
        Self {
            range,
            year: 0,
            month: 0,
            day: 0,
            hour: 0,
            minute: 0,
            second: 0,
            nanosecond: 0,
            is_null: true,
        }
    }

    /// Parses a `DateTime` matching the exact [`TemporalRange`] (accepts `'T'` or `' '`
    /// between day and hour).
    ///
    /// # Errors
    /// Returns [`Error::InvalidArgument`] or [`Error::OutOfRange`] if the input does not match
    /// `range` or contains out-of-range calendar fields.
    pub fn parse(text: &str, range: TemporalRange) -> Result<Self> {
        let bytes = text.as_bytes();
        let mut pos: usize = 0;
        range.validate(false)?;
        let first = range.first as u8;
        let last = range.last as u8;

        let mut fields = [0u64; 8];
        let mut nanosecond: u32 = 0;

        for field_idx in first..=last {
            // Optional zero before a fraction-only point (`0.1200`), as in libsqli.
            if field_idx == first
                && field_idx == TemporalField::Fraction as u8
                && bytes.get(pos) == Some(&b'0')
            {
                pos += 1;
            }
            if field_idx != first || field_idx == TemporalField::Fraction as u8 {
                let got = bytes.get(pos).copied();
                let valid_sep = match field_idx {
                    2 | 3 => got == Some(b'-'),
                    4 => got == Some(b' ') || got == Some(b'T'),
                    5 | 6 => got == Some(b':'),
                    7 => got == Some(b'.'),
                    _ => false,
                };
                if !valid_sep {
                    return Err(Error::InvalidArgument(format!(
                        "Unexpected separator at byte {pos} in datetime '{text}'"
                    )));
                }
                pos += 1;
            }

            if field_idx == TemporalField::Fraction as u8 {
                let frac_digits = usize::from(range.fractional_digits);
                let (val, next_pos) = parse_exact_digits(text, pos, frac_digits)?;
                let scale = power10(9u32.saturating_sub(u32::from(range.fractional_digits)));
                let scaled = val
                    .checked_mul(u64::from(scale))
                    .and_then(|v| u32::try_from(v).ok())
                    .ok_or_else(|| Error::OutOfRange("fractional seconds overflow".into()))?;
                nanosecond = scaled;
                pos = next_pos;
            } else {
                let width = if field_idx == 1 { 4 } else { 2 };
                let (val, next_pos) = parse_exact_digits(text, pos, width)?;
                if let Some(slot) = fields.get_mut(usize::from(field_idx)) {
                    *slot = val;
                }
                pos = next_pos;
            }
        }

        if pos != bytes.len() {
            return Err(Error::InvalidArgument(format!(
                "Trailing characters in datetime '{text}'"
            )));
        }

        let wf = WireFields {
            fields,
            nanosecond,
            negative: false,
            is_null: false,
        };
        validate_temporal_fields(&wf, &range, false)?;

        let [_, year, month, day, hour, minute, second, _] = fields;
        Ok(Self {
            range,
            year: i32::try_from(year).map_err(|_| Error::OutOfRange("year overflow".into()))?,
            month: u8::try_from(month).map_err(|_| Error::OutOfRange("month overflow".into()))?,
            day: u8::try_from(day).map_err(|_| Error::OutOfRange("day overflow".into()))?,
            hour: u8::try_from(hour).map_err(|_| Error::OutOfRange("hour overflow".into()))?,
            minute: u8::try_from(minute)
                .map_err(|_| Error::OutOfRange("minute overflow".into()))?,
            second: u8::try_from(second)
                .map_err(|_| Error::OutOfRange("second overflow".into()))?,
            nanosecond,
            is_null: false,
        })
    }

    /// Parses an ISO-8601 timestamp (`YYYY-MM-DD[T| ]HH:MM:SS[.f{1..9}]`), inferring the
    /// [`TemporalRange`] automatically. Unlike libsqli, a space is accepted for the `T`.
    ///
    /// # Errors
    /// Returns [`Error::InvalidArgument`] or [`Error::OutOfRange`] on malformed input.
    pub fn parse_iso(text: &str) -> Result<Self> {
        let range = if let Some(dot_pos) = text.find('.') {
            let frac_len = text.len().saturating_sub(dot_pos + 1);
            if !(1..=usize::from(MAX_FRACTIONAL_DIGITS)).contains(&frac_len) {
                return Err(Error::InvalidArgument(format!(
                    "ISO datetime fractional precision must be 1..=9 digits in '{text}'"
                )));
            }
            let frac_u8 = u8::try_from(frac_len)
                .map_err(|_| Error::InvalidArgument("invalid fractional precision".into()))?;
            TemporalRange {
                first: TemporalField::Year,
                last: TemporalField::Fraction,
                fractional_digits: frac_u8,
            }
        } else {
            TemporalRange {
                first: TemporalField::Year,
                last: TemporalField::Second,
                fractional_digits: 0,
            }
        };
        Self::parse(text, range)
    }

    /// Formats a complete calendar timestamp (`YEAR` through at least `SECOND`) as ISO-8601
    /// (`YYYY-MM-DDTHH:MM:SS[.f...]`).
    ///
    /// # Errors
    /// - [`Error::NullValue`] if `self.is_null`.
    /// - [`Error::InvalidArgument`] if the range does not cover `Year..=Second`.
    pub fn format_iso(&self) -> Result<String> {
        if self.is_null {
            return Err(Error::NullValue);
        }
        if self.range.first != TemporalField::Year || self.range.last < TemporalField::Second {
            return Err(Error::InvalidArgument(
                "format_iso requires a YEAR..SECOND or YEAR..FRACTION range".into(),
            ));
        }
        Ok(self.to_string())
    }

    /// Returns whole days since the Unix epoch (`1970-01-01`).
    ///
    /// # Errors
    /// - [`Error::NullValue`] if `self.is_null`.
    /// - [`Error::InvalidArgument`] if the range does not include `Year..=Day`.
    pub fn to_epoch_days(&self) -> Result<i64> {
        if self.is_null {
            return Err(Error::NullValue);
        }
        if self.range.first > TemporalField::Year || self.range.last < TemporalField::Day {
            return Err(Error::InvalidArgument(
                "to_epoch_days requires a range covering YEAR..DAY".into(),
            ));
        }
        crate::types::date::Date::new(self.year, self.month, self.day)?.to_epoch_days()
    }

    /// Returns whole seconds since the Unix epoch (`1970-01-01T00:00:00`).
    ///
    /// # Errors
    /// - [`Error::NullValue`] if `self.is_null`.
    /// - [`Error::InvalidArgument`] if the range does not cover `Year..=Second`.
    pub fn to_epoch_sec(&self) -> Result<i64> {
        if self.is_null {
            return Err(Error::NullValue);
        }
        if self.range.first != TemporalField::Year || self.range.last < TemporalField::Second {
            return Err(Error::InvalidArgument(
                "to_epoch_sec requires a range covering YEAR..SECOND".into(),
            ));
        }
        let days = self.to_epoch_days()?;
        let day_secs = days
            .checked_mul(86_400)
            .ok_or_else(|| Error::OutOfRange("epoch seconds overflow".into()))?;
        let tod_secs = i64::from(self.hour) * 3_600 + i64::from(self.minute) * 60 + i64::from(self.second);
        day_secs
            .checked_add(tod_secs)
            .ok_or_else(|| Error::OutOfRange("epoch seconds overflow".into()))
    }

    /// Returns milliseconds since the Unix epoch (`1970-01-01T00:00:00.000`).
    ///
    /// # Errors
    /// - [`Error::NullValue`] if `self.is_null`.
    /// - [`Error::InvalidArgument`] if the range does not cover `Year..=Second`.
    pub fn to_epoch_ms(&self) -> Result<i64> {
        let secs = self.to_epoch_sec()?;
        let base_ms = secs
            .checked_mul(1_000)
            .ok_or_else(|| Error::OutOfRange("epoch milliseconds overflow".into()))?;
        let sub_ms = i64::from(self.nanosecond / 1_000_000);
        base_ms
            .checked_add(sub_ms)
            .ok_or_else(|| Error::OutOfRange("epoch milliseconds overflow".into()))
    }

    /// Constructs a `YEAR TO SECOND` [`DateTime`] from Unix epoch seconds.
    ///
    /// # Errors
    /// Returns [`Error::OutOfRange`] if outside `0001-01-01..=9999-12-31`.
    pub fn from_epoch_sec(sec: i64) -> Result<Self> {
        let days = sec.div_euclid(86_400);
        let rem = sec.rem_euclid(86_400);
        let date = crate::types::date::Date::from_epoch_days(days)?;
        let hour = u8::try_from(rem / 3_600)
            .map_err(|_| Error::OutOfRange("hour conversion failed".into()))?;
        let minute = u8::try_from((rem % 3_600) / 60)
            .map_err(|_| Error::OutOfRange("minute conversion failed".into()))?;
        let second = u8::try_from(rem % 60)
            .map_err(|_| Error::OutOfRange("second conversion failed".into()))?;
        Ok(Self {
            range: TemporalRange {
                first: TemporalField::Year,
                last: TemporalField::Second,
                fractional_digits: 0,
            },
            year: date.year,
            month: date.month,
            day: date.day,
            hour,
            minute,
            second,
            nanosecond: 0,
            is_null: false,
        })
    }

    /// Constructs a `YEAR TO FRACTION(3)` [`DateTime`] from Unix epoch milliseconds.
    ///
    /// # Errors
    /// Returns [`Error::OutOfRange`] if outside `0001-01-01..=9999-12-31`.
    pub fn from_epoch_ms(ms: i64) -> Result<Self> {
        let secs = ms.div_euclid(1_000);
        let rem_ms = u32::try_from(ms.rem_euclid(1_000))
            .map_err(|_| Error::OutOfRange("millisecond remainder overflow".into()))?;
        let mut dt = Self::from_epoch_sec(secs)?;
        dt.range = TemporalRange {
            first: TemporalField::Year,
            last: TemporalField::Fraction,
            fractional_digits: 3,
        };
        dt.nanosecond = rem_ms * 1_000_000;
        Ok(dt)
    }
}

impl std::str::FromStr for DateTime {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse_iso(s)
    }
}

fn parse_exact_digits(text: &str, start: usize, width: usize) -> Result<(u64, usize)> {
    let end = start
        .checked_add(width)
        .ok_or_else(|| Error::InvalidArgument("temporal field length overflow".into()))?;
    let slice = text.get(start..end).ok_or_else(|| {
        Error::InvalidArgument(format!("Truncated temporal field in '{text}'"))
    })?;
    if !slice.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Error::InvalidArgument(format!(
            "Non-digit character in temporal field '{slice}'"
        )));
    }
    let val = slice.parse::<u64>().map_err(|_| {
        Error::InvalidArgument(format!("Invalid numeric temporal field '{slice}'"))
    })?;
    Ok((val, end))
}

fn parse_leading_digits(text: &str, start: usize) -> Result<(u64, usize)> {
    let bytes = text.as_bytes();
    let mut end = start;
    while let Some(&b) = bytes.get(end) {
        if b.is_ascii_digit() {
            end += 1;
        } else {
            break;
        }
    }
    if end == start {
        return Err(Error::InvalidArgument(format!(
            "Expected digits at byte {start} in '{text}'"
        )));
    }
    let slice = text.get(start..end).ok_or_else(|| {
        Error::InvalidArgument(format!("Invalid slice in temporal '{text}'"))
    })?;
    let val = slice
        .parse::<u64>()
        .map_err(|_| Error::OutOfRange(format!("Interval field '{slice}' overflows u64")))?;
    Ok((val, end))
}

pub fn datetime_decode_wire(bytes: &[u8], qualifier: u16) -> Result<DateTime> {
    let range = decode_range(qualifier, false)?;
    let fields = unpack(bytes, &range)?;
    if fields.negative {
        return Err(Error::Protocol("Negative calendar datetime is not supported".into()));
    }
    let [_, year, month, day, hour, minute, second, _] = fields.fields;
    let year = i32::try_from(year)
        .ok()
        .filter(|&year| year <= LAST_YEAR)
        .ok_or_else(|| Error::Protocol("Year exceeds 9999".into()))?;
    validate_temporal_fields(&fields, &range.range, false)?;

    // validate_temporal_fields bounds every field below to at most 59.
    let small = |value: u64| {
        u8::try_from(value).map_err(|_| Error::Protocol(format!("Field value {value} exceeds u8")))
    };
    Ok(DateTime {
        range: range.range,
        year,
        month: small(month)?,
        day: small(day)?,
        hour: small(hour)?,
        minute: small(minute)?,
        second: small(second)?,
        nanosecond: fields.nanosecond,
        is_null: fields.is_null,
    })
}

pub fn datetime_encode_wire(value: &DateTime, qualifier: u16, bytes: &mut [u8]) -> Result<usize> {
    let range = decode_range(qualifier, false)?;
    let year = u64::try_from(value.year)
        .map_err(|_| Error::OutOfRange(format!("Year {} is negative", value.year)))?;
    let fields = [
        0,
        year,
        u64::from(value.month),
        u64::from(value.day),
        u64::from(value.hour),
        u64::from(value.minute),
        u64::from(value.second),
        0,
    ];

    let wf = WireFields {
        fields,
        nanosecond: value.nanosecond,
        negative: false,
        is_null: value.is_null,
    };
    validate_temporal_fields(&wf, &range.range, false)?;
    pack(&wf, &range, bytes)
}

/// Qualified INTERVAL representation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Interval {
    pub range: TemporalRange,
    pub years: u64,
    pub months: u64,
    pub days: u64,
    pub hours: u64,
    pub minutes: u64,
    pub seconds: u64,
    pub nanosecond: u32,
    pub negative: bool,
    pub is_null: bool,
}

impl Interval {
    /// Creates a SQL `NULL` [`Interval`] with the given [`TemporalRange`].
    pub fn null(range: TemporalRange) -> Self {
        Self {
            range,
            years: 0,
            months: 0,
            days: 0,
            hours: 0,
            minutes: 0,
            seconds: 0,
            nanosecond: 0,
            negative: false,
            is_null: true,
        }
    }

    /// Parses an [`Interval`] formatted for `range` (with optional leading `+`/`-`).
    ///
    /// # Errors
    /// Returns [`Error::InvalidArgument`] or [`Error::OutOfRange`] on malformed input.
    pub fn parse(text: &str, range: TemporalRange) -> Result<Self> {
        let bytes = text.as_bytes();
        let mut pos: usize = 0;
        let mut negative = false;
        if let Some(&sign) = bytes.get(pos) {
            if sign == b'-' {
                negative = true;
                pos += 1;
            } else if sign == b'+' {
                pos += 1;
            }
        }

        range.validate(true)?;
        let first = range.first as u8;
        let last = range.last as u8;

        let mut fields = [0u64; 8];
        let mut nanosecond: u32 = 0;

        for field_idx in first..=last {
            // Optional zero before a fraction-only point (`0.1200`), as in libsqli.
            if field_idx == first
                && field_idx == TemporalField::Fraction as u8
                && bytes.get(pos) == Some(&b'0')
            {
                pos += 1;
            }
            if field_idx != first || field_idx == TemporalField::Fraction as u8 {
                let got = bytes.get(pos).copied();
                let valid_sep = match field_idx {
                    2 => got == Some(b'-'),
                    4 => got == Some(b' '),
                    5 | 6 => got == Some(b':'),
                    7 => got == Some(b'.'),
                    _ => false,
                };
                if !valid_sep {
                    return Err(Error::InvalidArgument(format!(
                        "Unexpected separator at byte {pos} in interval '{text}'"
                    )));
                }
                pos += 1;
            }

            if field_idx == TemporalField::Fraction as u8 {
                let frac_digits = usize::from(range.fractional_digits);
                let (val, next_pos) = parse_exact_digits(text, pos, frac_digits)?;
                let scale = power10(9u32.saturating_sub(u32::from(range.fractional_digits)));
                let scaled = val
                    .checked_mul(u64::from(scale))
                    .and_then(|v| u32::try_from(v).ok())
                    .ok_or_else(|| Error::OutOfRange("interval fraction overflow".into()))?;
                nanosecond = scaled;
                pos = next_pos;
            } else if field_idx == first {
                let (val, next_pos) = parse_leading_digits(text, pos)?;
                if let Some(slot) = fields.get_mut(usize::from(field_idx)) {
                    *slot = val;
                }
                pos = next_pos;
            } else {
                let (val, next_pos) = parse_exact_digits(text, pos, 2)?;
                if let Some(slot) = fields.get_mut(usize::from(field_idx)) {
                    *slot = val;
                }
                pos = next_pos;
            }
        }

        if pos != bytes.len() {
            return Err(Error::InvalidArgument(format!(
                "Trailing characters in interval '{text}'"
            )));
        }

        let is_zero = fields.iter().all(|&v| v == 0) && nanosecond == 0;
        let wf = WireFields {
            fields,
            nanosecond,
            negative: negative && !is_zero,
            is_null: false,
        };
        validate_temporal_fields(&wf, &range, true)?;

        let [_, years, months, days, hours, minutes, seconds, _] = fields;
        Ok(Self {
            range,
            years,
            months,
            days,
            hours,
            minutes,
            seconds,
            nanosecond,
            negative: wf.negative,
            is_null: false,
        })
    }
}

pub fn interval_decode_wire(bytes: &[u8], qualifier: u16) -> Result<Interval> {
    let range = decode_range(qualifier, true)?;
    let fields = unpack(bytes, &range)?;
    validate_temporal_fields(&fields, &range.range, true)?;

    let [_, years, months, days, hours, minutes, seconds, _] = fields.fields;
    Ok(Interval {
        range: range.range,
        years,
        months,
        days,
        hours,
        minutes,
        seconds,
        nanosecond: fields.nanosecond,
        negative: fields.negative,
        is_null: fields.is_null,
    })
}

impl std::fmt::Display for DateTime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.is_null {
            return write!(f, "NULL");
        }

        let first = self.range.first as u8;
        let last = self.range.last as u8;
        // Matches libsqli's complete_timestamp(): a full YEAR..SECOND-or-finer
        // range separates date and time with 'T' instead of a space.
        let complete = self.range.first == TemporalField::Year && self.range.last >= TemporalField::Second;

        for field_idx in first..=last {
            if field_idx != first || field_idx == TemporalField::Fraction as u8 {
                let sep = match field_idx {
                    2 | 3 => '-',                          // Month, Day
                    4 => {
                        if complete {
                            'T'
                        } else {
                            ' '
                        }
                    } // Hour
                    5 | 6 => ':', // Minute, Second
                    _ => '.',     // Fraction
                };
                write!(f, "{sep}")?;
            }

            match field_idx {
                1 => write!(f, "{:04}", self.year)?,
                2 => write!(f, "{:02}", self.month)?,
                3 => write!(f, "{:02}", self.day)?,
                4 => write!(f, "{:02}", self.hour)?,
                5 => write!(f, "{:02}", self.minute)?,
                6 => write!(f, "{:02}", self.second)?,
                7 => {
                    // `validate` caps the digits at 9; saturate for a hand-built range.
                    let digits = self.range.fractional_digits.min(MAX_FRACTIONAL_DIGITS);
                    let width = usize::from(digits);
                    let frac = self.nanosecond / power10(u32::from(9 - digits));
                    write!(f, "{:0width$}", frac, width = width)?;
                }
                _ => {}
            }
        }
        Ok(())
    }
}

impl std::fmt::Display for Interval {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.is_null {
            return write!(f, "NULL");
        }
        if self.negative {
            write!(f, "-")?;
        }

        let first = self.range.first as u8;
        let last = self.range.last as u8;

        for field_idx in first..=last {
            if field_idx != first || field_idx == TemporalField::Fraction as u8 {
                let sep = match field_idx {
                    2 | 3 => '-', // Month, Day
                    4 => ' ',     // Hour
                    5 | 6 => ':', // Minute, Second
                    _ => '.',     // Fraction
                };
                write!(f, "{}", sep)?;
            }

            match field_idx {
                1 => {
                    // Year
                    let w = if field_idx == first { 1 } else { 2 };
                    write!(f, "{:0width$}", self.years, width = w)?;
                }
                2 => {
                    // Month
                    let w = if field_idx == first { 1 } else { 2 };
                    write!(f, "{:0width$}", self.months, width = w)?;
                }
                3 => {
                    // Day
                    let w = if field_idx == first { 1 } else { 2 };
                    write!(f, "{:0width$}", self.days, width = w)?;
                }
                4 => {
                    // Hour
                    let w = if field_idx == first { 1 } else { 2 };
                    write!(f, "{:0width$}", self.hours, width = w)?;
                }
                5 => {
                    // Minute
                    let w = if field_idx == first { 1 } else { 2 };
                    write!(f, "{:0width$}", self.minutes, width = w)?;
                }
                6 => {
                    // Second
                    let w = if field_idx == first { 1 } else { 2 };
                    write!(f, "{:0width$}", self.seconds, width = w)?;
                }
                7 => {
                    // Fraction
                    let digits = self.range.fractional_digits.min(MAX_FRACTIONAL_DIGITS);
                    let width = usize::from(digits);
                    let frac = self.nanosecond / power10(u32::from(9 - digits));
                    write!(f, "{:0width$}", frac, width = width)?;
                }
                _ => {}
            }
        }
        Ok(())
    }
}

pub fn interval_encode_wire(value: &Interval, qualifier: u16, bytes: &mut [u8]) -> Result<usize> {
    let range = decode_range(qualifier, true)?;
    let fields = [
        0,
        value.years,
        value.months,
        value.days,
        value.hours,
        value.minutes,
        value.seconds,
        0,
    ];

    let wf = WireFields {
        fields,
        nanosecond: value.nanosecond,
        negative: value.negative,
        is_null: value.is_null,
    };
    validate_temporal_fields(&wf, &range.range, true)?;
    pack(&wf, &range, bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qualifier_builders_match_the_server_encoding() {
        use TemporalField::{Day, Fraction, Hour, Minute, Second, Year};
        let r = |first, last, fractional_digits| TemporalRange {
            first,
            last,
            fractional_digits,
        };
        assert_eq!(r(Year, Second, 0).datetime_qualifier().unwrap(), 0x0E0A);
        assert_eq!(r(Year, Fraction, 3).datetime_qualifier().unwrap(), 0x110D);
        assert_eq!(r(Hour, Minute, 0).datetime_qualifier().unwrap(), 0x0468);
        assert_eq!(r(Day, Second, 0).interval_qualifier(3).unwrap(), 0x094A);
        assert_eq!(r(Day, Second, 0).interval_qualifier(5).unwrap(), 0x0B4A);
        assert_eq!(
            r(Fraction, Fraction, 3).interval_qualifier(0).unwrap(),
            0x03CD
        );

        let out_of_range = |res: Result<u16>| matches!(res, Err(Error::OutOfRange(_)));
        assert!(out_of_range(r(Year, Fraction, 6).datetime_qualifier()));
        assert!(out_of_range(r(Day, Second, 0).interval_qualifier(0)));
        assert!(out_of_range(r(Day, Second, 0).interval_qualifier(10)));
        assert!(out_of_range(r(Fraction, Fraction, 3).interval_qualifier(2)));
        assert!(matches!(
            r(Year, Day, 0).interval_qualifier(4),
            Err(Error::InvalidArgument(_))
        ));
        assert!(matches!(
            r(Second, Year, 0).datetime_qualifier(),
            Err(Error::InvalidArgument(_))
        ));
    }

    const FULL_DATETIME: u16 = 0x0E0A; // YEAR TO SECOND
    const YEAR_DATETIME: u16 = 0x0400; // YEAR TO YEAR
    const FRACTION_DATETIME: u16 = 0x05CF; // FRACTION(5) TO FRACTION(5)
    const DAY_INTERVAL: u16 = 0x0E4F;

    #[test]
    fn test_fraction_datetime_fixture() {
        let raw = [0xbe, 10, 0, 0];
        let dt = datetime_decode_wire(&raw, FRACTION_DATETIME).unwrap();
        assert_eq!(dt.nanosecond, 10_000);
        assert!(!dt.is_null);

        let mut encoded = [0u8; 4];
        let len = datetime_encode_wire(&dt, FRACTION_DATETIME, &mut encoded).unwrap();
        assert_eq!(len, 4);
        assert_eq!(encoded, raw);
    }

    #[test]
    fn test_datetime_fixtures() {
        // Test case 1: 0x0e0a
        let raw = [0xc7, 20, 26, 6, 20, 12, 34, 56];
        let dt = datetime_decode_wire(&raw, FULL_DATETIME).unwrap();
        assert_eq!(dt.year, 2026);
        assert_eq!(dt.month, 6);
        assert_eq!(dt.day, 20);
        assert_eq!(dt.hour, 12);
        assert_eq!(dt.minute, 34);
        assert_eq!(dt.second, 56);
        assert!(!dt.is_null);

        let mut encoded = [0u8; 8];
        let len = datetime_encode_wire(&dt, FULL_DATETIME, &mut encoded).unwrap();
        assert_eq!(len, 8);
        assert_eq!(encoded, raw);
    }

    #[test]
    fn test_year_datetime_fixture() {
        let raw = [0xc6, 1, 0];
        let dt = datetime_decode_wire(&raw, YEAR_DATETIME).unwrap();
        assert_eq!(dt.year, 1);
        assert!(!dt.is_null);

        let mut encoded = [0u8; 3];
        let len = datetime_encode_wire(&dt, YEAR_DATETIME, &mut encoded).unwrap();
        assert_eq!(len, 3);
        assert_eq!(encoded, raw);
    }

    #[test]
    fn test_interval_fixture() {
        let raw = [0xc4, 3, 3, 27, 1, 12, 34, 50, 0];
        let itv = interval_decode_wire(&raw, DAY_INTERVAL).unwrap();
        assert_eq!(itv.days, 3);
        assert_eq!(itv.hours, 3);
        assert_eq!(itv.minutes, 27);
        assert_eq!(itv.seconds, 1);
        assert_eq!(itv.nanosecond, 123450000);
        assert!(!itv.is_null);

        let mut encoded = [0u8; 9];
        let len = interval_encode_wire(&itv, DAY_INTERVAL, &mut encoded).unwrap();
        assert_eq!(len, 9);
        assert_eq!(encoded, raw);
    }

    #[test]
    fn test_datetime_parse_iso_and_epoch_roundtrip() {
        let dt: DateTime = "2026-12-14T23:15:30.125".parse().unwrap();
        assert_eq!(dt.format_iso().unwrap(), "2026-12-14T23:15:30.125");
        let ms = dt.to_epoch_ms().unwrap();
        assert_eq!(DateTime::from_epoch_ms(ms).unwrap(), dt);

        let dt_space = DateTime::parse_iso("1970-01-01 00:00:00").unwrap();
        assert_eq!(dt_space.to_epoch_sec().unwrap(), 0);
        assert_eq!(DateTime::from_epoch_sec(0).unwrap(), dt_space);

        let pre_epoch = DateTime::from_epoch_sec(-1).unwrap();
        assert_eq!(pre_epoch.format_iso().unwrap(), "1969-12-31T23:59:59");
        assert_eq!(pre_epoch.to_epoch_sec().unwrap(), -1);

        assert!("2026-13-01T00:00:00".parse::<DateTime>().is_err());
        // Up to nine fraction digits parse, as in libsqli; the wire carries at most five.
        let fine: DateTime = "2026-01-01T00:00:00.123456789".parse().unwrap();
        assert_eq!(fine.nanosecond, 123_456_789);
        assert!(matches!(
            fine.range.datetime_qualifier(),
            Err(Error::OutOfRange(_))
        ));
        assert!(
            "2026-01-01T00:00:00.1234567890"
                .parse::<DateTime>()
                .is_err()
        );
    }

    #[test]
    fn test_interval_parse_and_null() {
        let range = TemporalRange {
            first: TemporalField::Day,
            last: TemporalField::Fraction,
            fractional_digits: 3,
        };
        let iv = Interval::parse("-3 04:05:06.789", range).unwrap();
        assert!(iv.negative);
        assert_eq!(iv.days, 3);
        assert_eq!(iv.hours, 4);
        assert_eq!(iv.minutes, 5);
        assert_eq!(iv.seconds, 6);
        assert_eq!(iv.nanosecond, 789_000_000);
        assert!(!iv.is_null);

        let null_iv = Interval::null(range);
        assert!(null_iv.is_null);
    }
}
