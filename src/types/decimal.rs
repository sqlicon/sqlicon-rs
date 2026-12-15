//! Exact Informix DECIMAL, NUMERIC, and MONEY wire codecs and arithmetic.

use crate::error::{Error, Result};
use crate::types::base100::radix_complement;
use std::cmp::Ordering;
use std::fmt;
use std::str::FromStr;

pub const DECIMAL_LIMB_BASE: u32 = 1_000_000_000;
pub const DECIMAL_LIMB_DIGITS: usize = 9;
pub const DECIMAL_MAX_DIGITS: usize = 1_000_000;
/// Mirrors libsqli's `SQLI_DECIMAL_MAX_TEXT` (`SQLI_DECIMAL_MAX_DIGITS + 32`).
pub const DECIMAL_MAX_TEXT: usize = DECIMAL_MAX_DIGITS + 32;
pub const DECIMAL_WIRE_CAPACITY: usize = 18;

const MAX_PRECISION: u8 = 32;
/// Scale byte of a floating-point `DECIMAL(p)` qualifier.
pub(crate) const FLOATING_SCALE: u8 = 255;
const EXPONENT_BIAS: i32 = 64;
const POSITIVE_FLAG: u8 = 128;
const EXPONENT_MIN: i64 = -64;
const EXPONENT_MAX: i64 = 63;
const PAIR_DIGITS: usize = 2;
const PAIR_BASE: u8 = 100;
const MAX_COEFFICIENT_GROUPS: usize = 16;
const COEFFICIENT_LIMBS: usize = 4;

const POWERS_OF_TEN: [u32; 9] = [
    1, 10, 100, 1_000, 10_000, 100_000, 1_000_000, 10_000_000, 100_000_000,
];

/// `10^exp` for a digit position inside one limb (`exp` up to [`DECIMAL_LIMB_DIGITS`]).
fn power_of_ten(exp: usize) -> u32 {
    POWERS_OF_TEN.get(exp).copied().unwrap_or(DECIMAL_LIMB_BASE)
}

/// Splits a value below `DECIMAL_LIMB_BASE * 2^32` into its low limb and the carry.
fn split_limb(value: u64) -> (u32, u64) {
    let base = u64::from(DECIMAL_LIMB_BASE);
    // The remainder is below DECIMAL_LIMB_BASE, so it always fits.
    (u32::try_from(value % base).unwrap_or(0), value / base)
}

/// A digit count as `i64`, for the exponent and scale arithmetic.
fn digit_count(count: usize) -> Result<i64> {
    i64::try_from(count).map_err(|_| Error::OutOfRange("decimal has too many digits".into()))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecimalType {
    pub precision: u8,
    pub scale: u8,
    pub width: usize,
}

pub fn decode_type(descriptor: u16) -> Result<DecimalType> {
    let precision = (descriptor >> 8) as u8;
    let scale = (descriptor & 0xFF) as u8;
    if precision == 0 || precision > MAX_PRECISION || (scale != FLOATING_SCALE && scale > precision) {
        return Err(Error::Protocol(format!("Invalid decimal descriptor: 0x{descriptor:04x}")));
    }
    let width = ((precision as usize) + ((scale as usize) & 1) + 3) / 2;
    Ok(DecimalType {
        precision,
        scale,
        width,
    })
}

/// Builds the wire qualifier of a `DECIMAL(precision, scale)`, or of a floating-point
/// `DECIMAL(precision)` for `scale` `None`, as libsqli's `sqli_bind_decimal` does.
///
/// # Errors
/// [`Error::OutOfRange`] if `precision` is outside 1..=32 or `scale` exceeds it.
pub(crate) fn qualifier(precision: u8, scale: Option<u8>) -> Result<u16> {
    if precision == 0 || precision > MAX_PRECISION || scale.is_some_and(|s| s > precision) {
        return Err(Error::OutOfRange(format!(
            "DECIMAL({precision}, {scale:?}) needs precision 1..=32 and scale <= precision"
        )));
    }
    Ok(u16::from(precision) << 8 | u16::from(scale.unwrap_or(FLOATING_SCALE)))
}

pub fn decimal_wire_size(descriptor: u16) -> Result<usize> {
    decode_type(descriptor).map(|t| t.width)
}

/// Exact Informix decimal value representation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decimal {
    /// Base-10^9 coefficient limbs, least significant first.
    pub limbs: Vec<u32>,
    /// Scale (number of fractional digits).
    pub scale: i32,
    pub negative: bool,
    pub is_null: bool,
}

impl Decimal {
    pub const fn null() -> Self {
        Self {
            limbs: Vec::new(),
            scale: 0,
            negative: false,
            is_null: true,
        }
    }

    pub fn zero(scale: i32) -> Self {
        Self {
            limbs: Vec::new(),
            scale,
            negative: false,
            is_null: false,
        }
    }

    pub fn from_i64(val: i64, scale: i32) -> Self {
        let negative = val < 0;
        let mut unsigned_val = val.unsigned_abs();

        let mut limbs = Vec::new();
        while unsigned_val > 0 {
            let (limb, rest) = split_limb(unsigned_val);
            limbs.push(limb);
            unsigned_val = rest;
        }

        let is_zero = Self::is_limbs_zero(&limbs);
        Self {
            limbs,
            scale,
            negative: negative && !is_zero,
            is_null: false,
        }
    }

    fn is_limbs_zero(limbs: &[u32]) -> bool {
        limbs.iter().all(|&l| l == 0)
    }

    pub fn trim(&mut self) {
        while let Some(&last) = self.limbs.last() {
            if last == 0 {
                self.limbs.pop();
            } else {
                break;
            }
        }
        if self.limbs.is_empty() {
            self.negative = false;
        }
    }

    /// Number of coefficient digits (at least 1). Zero limbs above the most significant
    /// non-zero one do not count, so an untrimmed value such as `limbs: [5, 0]` has 1 digit.
    pub fn digits(&self) -> usize {
        let Some((top_index, &top)) = self.limbs.iter().enumerate().rfind(|(_, l)| **l != 0) else {
            return 1;
        };
        let mut digits = top_index * DECIMAL_LIMB_DIGITS;
        let mut top = top;
        while top > 0 {
            digits += 1;
            top /= 10;
        }
        digits
    }

    /// Number of trailing zero digits of the coefficient; `0` for a zero value.
    pub fn trailing_zeros(&self) -> usize {
        if Self::is_limbs_zero(&self.limbs) {
            return 0;
        }
        let mut zeros = 0;
        for &limb in &self.limbs {
            if limb == 0 {
                zeros += DECIMAL_LIMB_DIGITS;
                continue;
            }
            let mut l = limb;
            while l % 10 == 0 {
                zeros += 1;
                l /= 10;
            }
            break;
        }
        zeros
    }

    pub fn digit_at(&self, position: usize) -> u8 {
        let Some(&limb) = self.limbs.get(position / DECIMAL_LIMB_DIGITS) else {
            return 0;
        };
        let digit = (limb / power_of_ten(position % DECIMAL_LIMB_DIGITS)) % 10;
        // A single decimal digit always fits.
        u8::try_from(digit).unwrap_or(0)
    }

    /// Returns `true` if this value is non-null and numerically equal to zero.
    pub fn is_zero(&self) -> bool {
        !self.is_null && Self::is_limbs_zero(&self.limbs)
    }

    /// Compares two non-null [`Decimal`] values by exact numerical value, regardless of scale.
    ///
    /// # Errors
    /// Returns [`Error::NullValue`] if either operand is SQL `NULL`.
    pub fn compare(&self, other: &Self) -> Result<Ordering> {
        if self.is_null || other.is_null {
            return Err(Error::NullValue);
        }

        let self_zero = Self::is_limbs_zero(&self.limbs);
        let other_zero = Self::is_limbs_zero(&other.limbs);
        if self_zero && other_zero {
            return Ok(Ordering::Equal);
        }
        if self_zero {
            return Ok(if other.negative {
                Ordering::Greater
            } else {
                Ordering::Less
            });
        }
        if other_zero {
            return Ok(if self.negative {
                Ordering::Less
            } else {
                Ordering::Greater
            });
        }
        if self.negative != other.negative {
            return Ok(if self.negative {
                Ordering::Less
            } else {
                Ordering::Greater
            });
        }

        let mag_ord = Self::compare_magnitude(self, other);
        Ok(if self.negative {
            mag_ord.reverse()
        } else {
            mag_ord
        })
    }

    fn compare_magnitude(a: &Self, b: &Self) -> Ordering {
        // Most-significant digit's power of ten: (digits - 1) - scale.
        let a_digits = i128::try_from(a.digits()).unwrap_or(i128::MAX);
        let b_digits = i128::try_from(b.digits()).unwrap_or(i128::MAX);
        let a_top = a_digits - 1 - i128::from(a.scale);
        let b_top = b_digits - 1 - i128::from(b.scale);
        if a_top != b_top {
            return a_top.cmp(&b_top);
        }

        // Compare from the shared top decimal place down to the lowest non-zero place.
        let a_low = -i128::from(a.scale);
        let b_low = -i128::from(b.scale);
        let lowest = a_low.min(b_low);
        let mut place = a_top;
        while place >= lowest {
            let da = Self::digit_at_place(a, place);
            let db = Self::digit_at_place(b, place);
            if da != db {
                return da.cmp(&db);
            }
            if place == lowest {
                break;
            }
            place -= 1;
        }
        Ordering::Equal
    }

    fn digit_at_place(dec: &Self, place: i128) -> u8 {
        let pos = place + i128::from(dec.scale);
        if pos < 0 {
            return 0;
        }
        match usize::try_from(pos) {
            Ok(idx) => dec.digit_at(idx),
            Err(_) => 0,
        }
    }

    /// Returns a copy of this [`Decimal`] rescaled to `target_scale` without rounding.
    ///
    /// # Errors
    /// - [`Error::Inexact`] if reducing the scale would discard non-zero fractional digits.
    /// - [`Error::OutOfRange`] if increasing the scale would exceed [`DECIMAL_MAX_DIGITS`].
    pub fn rescale_exact(&self, target_scale: i32) -> Result<Self> {
        if self.is_null {
            return Ok(Self::null());
        }
        if Self::is_limbs_zero(&self.limbs) {
            return Ok(Self::zero(target_scale));
        }

        let delta = i64::from(target_scale) - i64::from(self.scale);
        if delta == 0 {
            return Ok(self.clone());
        }

        if delta > 0 {
            let shift = usize::try_from(delta).map_err(|_| {
                Error::OutOfRange("target decimal scale shift exceeds platform range".into())
            })?;
            let new_digits = self.digits().checked_add(shift).ok_or_else(|| {
                Error::OutOfRange("rescaled decimal digit count overflow".into())
            })?;
            if new_digits > DECIMAL_MAX_DIGITS {
                return Err(Error::OutOfRange(format!(
                    "rescaled decimal has {new_digits} digits, exceeds maximum of {DECIMAL_MAX_DIGITS}"
                )));
            }
            let limbs = Self::shift_limbs_left(&self.limbs, shift);
            let mut out = Self {
                limbs,
                scale: target_scale,
                negative: self.negative,
                is_null: false,
            };
            out.trim();
            Ok(out)
        } else {
            let drop_digits = usize::try_from(delta.unsigned_abs()).map_err(|_| {
                Error::OutOfRange("target decimal scale shift exceeds platform range".into())
            })?;
            if self.trailing_zeros() < drop_digits {
                return Err(Error::Inexact(
                    "rescaling decimal would discard non-zero fractional digits".into(),
                ));
            }
            let limbs = Self::shift_limbs_right(&self.limbs, drop_digits);
            let mut out = Self {
                limbs,
                scale: target_scale,
                negative: self.negative,
                is_null: false,
            };
            out.trim();
            Ok(out)
        }
    }

    fn shift_limbs_left(limbs: &[u32], shift: usize) -> Vec<u32> {
        let whole_limbs = shift / DECIMAL_LIMB_DIGITS;
        let rem_digits = shift % DECIMAL_LIMB_DIGITS;
        let mut out = vec![0u32; whole_limbs];
        if rem_digits == 0 {
            out.extend_from_slice(limbs);
            return out;
        }

        let mul = u64::from(power_of_ten(rem_digits));
        let base = u64::from(DECIMAL_LIMB_BASE);
        let mut carry: u64 = 0;
        for &limb in limbs {
            let prod = u64::from(limb) * mul + carry;
            let low = u32::try_from(prod % base).unwrap_or(0);
            carry = prod / base;
            out.push(low);
        }
        if carry > 0
            && let Ok(top) = u32::try_from(carry)
        {
            out.push(top);
        }
        out
    }

    fn shift_limbs_right(limbs: &[u32], shift: usize) -> Vec<u32> {
        let whole_limbs = shift / DECIMAL_LIMB_DIGITS;
        let rem_digits = shift % DECIMAL_LIMB_DIGITS;
        let Some(slice) = limbs.get(whole_limbs..).filter(|s| !s.is_empty()) else {
            return Vec::new();
        };
        if rem_digits == 0 {
            return slice.to_vec();
        }

        let div = u64::from(power_of_ten(rem_digits));
        let mul_carry = u64::from(power_of_ten(DECIMAL_LIMB_DIGITS - rem_digits));
        let mut out = vec![0u32; slice.len()];
        let mut carry: u64 = 0;
        for (slot, &limb) in out.iter_mut().zip(slice).rev() {
            let val = u64::from(limb);
            let q = val / div + carry * mul_carry;
            carry = val % div;
            *slot = u32::try_from(q).unwrap_or(0);
        }
        out
    }

    /// Converts this [`Decimal`] to an exact `i64`.
    ///
    /// # Errors
    /// - [`Error::NullValue`] if the value is SQL `NULL`.
    /// - [`Error::Inexact`] if the value has a non-zero fractional part.
    /// - [`Error::OutOfRange`] if the value does not fit in `i64::MIN..=i64::MAX`.
    pub fn to_i64(&self) -> Result<i64> {
        if self.is_null {
            return Err(Error::NullValue);
        }
        let integral = self.rescale_exact(0)?;
        if Self::is_limbs_zero(&integral.limbs) {
            return Ok(0);
        }
        if integral.limbs.len() > 3 {
            return Err(Error::OutOfRange(
                "decimal value exceeds i64 range".into(),
            ));
        }

        let mut mag: u128 = 0;
        let base = u128::from(DECIMAL_LIMB_BASE);
        for &limb in integral.limbs.iter().rev() {
            mag = mag
                .checked_mul(base)
                .and_then(|v| v.checked_add(u128::from(limb)))
                .ok_or_else(|| Error::OutOfRange("decimal value exceeds i64 range".into()))?;
        }

        if integral.negative {
            let min_mag = u128::from(i64::MAX.unsigned_abs()) + 1;
            if mag > min_mag {
                return Err(Error::OutOfRange(
                    "decimal value is below i64::MIN".into(),
                ));
            }
            if mag == min_mag {
                return Ok(i64::MIN);
            }
            let pos = i64::try_from(mag)
                .map_err(|_| Error::OutOfRange("decimal value is below i64::MIN".into()))?;
            Ok(-pos)
        } else {
            i64::try_from(mag)
                .map_err(|_| Error::OutOfRange("decimal value exceeds i64::MAX".into()))
        }
    }
}

impl Default for Decimal {
    fn default() -> Self {
        Self::null()
    }
}

impl FromStr for Decimal {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self> {
        if text.is_empty() {
            return Err(Error::InvalidArgument("Empty decimal string".into()));
        }
        if text.len() > DECIMAL_MAX_TEXT {
            return Err(Error::OutOfRange(format!(
                "Decimal text length {} exceeds maximum of {DECIMAL_MAX_TEXT}",
                text.len()
            )));
        }
        let (negative, body) = match text.as_bytes() {
            [b'-', rest @ ..] => (true, rest),
            [b'+', rest @ ..] => (false, rest),
            bytes => (false, bytes),
        };
        let (mantissa, exponent_text) = match body.iter().position(|&b| b == b'e' || b == b'E') {
            Some(at) => (body.get(..at).unwrap_or_default(), body.get(at + 1..)),
            None => (body, None),
        };

        let mut digits = 0;
        let mut fractional = 0;
        let mut significant_digits = 0;
        let mut point = false;

        for &ch in mantissa {
            if ch == b'.' && !point {
                point = true;
            } else if ch.is_ascii_digit() {
                digits += 1;
                if ch != b'0' || significant_digits != 0 {
                    significant_digits += 1;
                }
                if point {
                    fractional += 1;
                }
            } else {
                return Err(Error::InvalidArgument(format!(
                    "Unexpected character: {}",
                    char::from(ch)
                )));
            }
        }

        if digits == 0 {
            return Err(Error::InvalidArgument("No digits in decimal string".into()));
        }
        if significant_digits > DECIMAL_MAX_DIGITS {
            return Err(Error::OutOfRange(format!(
                "Decimal has {significant_digits} significant digits, exceeds maximum of {DECIMAL_MAX_DIGITS}"
            )));
        }

        let mut exponent: i64 = 0;
        if let Some(exponent_text) = exponent_text {
            // Parse exponent after 'e' or 'E'
            let (exp_negative, exp_digits) = match exponent_text {
                [b'-', rest @ ..] => (true, rest),
                [b'+', rest @ ..] => (false, rest),
                rest => (false, rest),
            };
            if exp_digits.is_empty() {
                return Err(Error::InvalidArgument("Missing exponent digits".into()));
            }
            for &ch in exp_digits {
                if !ch.is_ascii_digit() {
                    return Err(Error::InvalidArgument("Non-digit in exponent".into()));
                }
                exponent = exponent
                    .checked_mul(10)
                    .and_then(|e| e.checked_add(i64::from(ch - b'0')))
                    .ok_or_else(|| Error::OutOfRange("Exponent overflow".into()))?;
            }
            if exp_negative {
                exponent = -exponent;
            }
        }

        let scale = digit_count(fractional)?
            .checked_sub(exponent)
            .and_then(|scale| i32::try_from(scale).ok())
            .ok_or_else(|| Error::OutOfRange("Decimal scale exceeds i32 range".into()))?;
        let count = significant_digits.div_ceil(DECIMAL_LIMB_DIGITS);
        let mut limbs = vec![0u32; count];

        let mut offset = 0;
        for &ch in mantissa.iter().rev() {
            if ch != b'.' && offset < significant_digits {
                if let Some(limb) = limbs.get_mut(offset / DECIMAL_LIMB_DIGITS) {
                    *limb += u32::from(ch - b'0') * power_of_ten(offset % DECIMAL_LIMB_DIGITS);
                }
                offset += 1;
            }
        }

        let mut dec = Decimal {
            limbs,
            scale,
            negative,
            is_null: false,
        };
        dec.trim();
        Ok(dec)
    }
}

impl fmt::Display for Decimal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_null {
            return write!(f, "NULL");
        }
        let digits = self.digits();
        let exponent = i64::try_from(digits).map_err(|_| fmt::Error)? - 1 - i64::from(self.scale);
        let scientific = self.scale < 0 || exponent < -6;
        // Digits after the decimal point when the value is written without exponent.
        let point_digits = usize::try_from(self.scale).unwrap_or(0);

        if self.negative && !self.is_zero() {
            write!(f, "-")?;
        }

        let digit_at = |i: usize| -> u8 {
            if i >= digits {
                0
            } else {
                let offset = digits - i - 1;
                self.digit_at(offset)
            }
        };

        if scientific {
            write!(f, "{}", digit_at(0))?;
            if digits > 1 {
                write!(f, ".")?;
                for i in 1..digits {
                    write!(f, "{}", digit_at(i))?;
                }
            }
            write!(f, "E{:+}", exponent)?;
        } else if point_digits > 0 && point_digits >= digits {
            write!(f, "0.")?;
            let zeros = point_digits - digits;
            for _ in 0..zeros {
                write!(f, "0")?;
            }
            for i in 0..digits {
                write!(f, "{}", digit_at(i))?;
            }
        } else {
            for i in 0..digits {
                if point_digits != 0 && i == digits - point_digits {
                    write!(f, ".")?;
                }
                write!(f, "{}", digit_at(i))?;
            }
        }

        Ok(())
    }
}

/// Encodes a `Decimal` into Informix wire format bytes.
pub fn decimal_encode_wire(
    value: &Decimal,
    descriptor: u16,
    bytes: &mut [u8],
) -> Result<usize> {
    let dtype = decode_type(descriptor)?;
    if bytes.len() < dtype.width {
        return Err(Error::BufferTooSmall {
            needed: dtype.width,
            available: bytes.len(),
        });
    }

    let mut encoded = [0u8; DECIMAL_WIRE_CAPACITY];
    if !value.is_null {
        if Decimal::is_limbs_zero(&value.limbs) {
            encoded[0] = POSITIVE_FLAG; // also for an untrimmed or negative zero
        } else {
            encode_coefficient(value, &dtype, &mut encoded)?;
        }
    }

    let available = bytes.len();
    let target = bytes.get_mut(..dtype.width).ok_or(Error::BufferTooSmall {
        needed: dtype.width,
        available,
    })?;
    let source = encoded
        .get(..dtype.width)
        .ok_or_else(|| Error::OutOfRange("decimal width exceeds the wire capacity".into()))?;
    target.copy_from_slice(source);
    Ok(dtype.width)
}

fn encode_coefficient(
    value: &Decimal,
    dtype: &DecimalType,
    encoded: &mut [u8; DECIMAL_WIRE_CAPACITY],
) -> Result<()> {
    let digits = value.digits();
    let zeros = value.trailing_zeros();
    let significant = digits.saturating_sub(zeros);
    let digits_i64 = digit_count(digits)?;

    if dtype.scale == FLOATING_SCALE {
        if significant > usize::from(dtype.precision) {
            return Err(Error::OutOfRange("Significant digits exceed precision".into()));
        }
    } else {
        let reduction = i64::from(value.scale) - i64::from(dtype.scale);
        if reduction > digit_count(zeros)? {
            return Err(Error::Inexact("Conversion would discard nonzero fractional digits".into()));
        }
        if digits_i64 - reduction > i64::from(dtype.precision) {
            return Err(Error::OutOfRange("Integral digits exceed precision".into()));
        }
    }

    let pair_digits = digit_count(PAIR_DIGITS)?;
    let integral_digits = digits_i64 - i64::from(value.scale);
    let exponent = if integral_digits >= 0 {
        (integral_digits + 1) / pair_digits
    } else {
        integral_digits / pair_digits
    };

    if !(EXPONENT_MIN..=EXPONENT_MAX).contains(&exponent) {
        return Err(Error::OutOfRange(format!("Exponent {exponent} outside [-64, 63]")));
    }

    // Never negative: the exponent rounds the integral digit count up to whole pairs.
    let padding = usize::try_from(exponent * pair_digits - integral_digits)
        .map_err(|_| Error::OutOfRange("Coefficient padding out of range".into()))?;
    let groups = (padding + significant + 1) / PAIR_DIGITS;
    if groups > MAX_COEFFICIENT_GROUPS || groups > dtype.width - 1 {
        return Err(Error::OutOfRange("Coefficient groups exceed capacity".into()));
    }
    let capacity = || Error::OutOfRange("Coefficient groups exceed capacity".into());

    for i in 0..significant {
        let position = i + padding;
        let digit = value.digit_at(digits - 1 - i);
        let add_val = if position.is_multiple_of(PAIR_DIGITS) {
            digit * 10
        } else {
            digit
        };
        *encoded
            .get_mut(1 + position / PAIR_DIGITS)
            .ok_or_else(capacity)? += add_val;
    }

    // In range: the exponent was checked against [-64, 63] above.
    let biased = u8::try_from(exponent + i64::from(EXPONENT_BIAS))
        .map_err(|_| Error::OutOfRange(format!("Exponent {exponent} outside [-64, 63]")))?;
    encoded[0] = POSITIVE_FLAG | biased;
    if value.negative {
        encoded[0] ^= 0xFF;
        radix_complement(encoded.get_mut(1..dtype.width).ok_or_else(capacity)?)?;
    }

    Ok(())
}

fn append_digit(limbs: &mut [u32; COEFFICIENT_LIMBS], digit: u32) {
    let mut carry = u64::from(digit);
    for limb in limbs.iter_mut() {
        let (low, next_carry) = split_limb(u64::from(*limb) * 10 + carry);
        *limb = low;
        carry = next_carry;
    }
}

/// Decodes an Informix wire format byte slice into a `Decimal`.
pub fn decimal_decode_wire(bytes: &[u8], descriptor: u16) -> Result<Decimal> {
    let dtype = decode_type(descriptor)?;
    if bytes.len() != dtype.width {
        return Err(Error::Protocol(format!(
            "Decimal payload width mismatch: expected {}, got {}",
            dtype.width,
            bytes.len()
        )));
    }

    if bytes.iter().all(|&b| b == 0) {
        return Ok(Decimal::null());
    }

    let Some((&head, payload)) = bytes.split_first() else {
        return Err(Error::Protocol("Empty decimal payload".into()));
    };
    let count = payload.len();
    let mut groups = [0u8; DECIMAL_WIRE_CAPACITY];
    for (slot, &group) in groups.iter_mut().zip(payload) {
        if group >= PAIR_BASE {
            return Err(Error::Protocol("Invalid base-100 digit in decimal".into()));
        }
        *slot = group;
    }
    let groups = groups
        .get_mut(..count)
        .ok_or_else(|| Error::Protocol("Decimal payload exceeds the wire capacity".into()))?;

    let negative = (head & POSITIVE_FLAG) == 0;
    if negative {
        radix_complement(groups)?;
    }

    let effective_count = groups
        .iter()
        .rposition(|&g| g != 0)
        .map_or(0, |last| last + 1);
    let coefficient = groups.get(..effective_count).unwrap_or_default();

    let (Some(&first_group), Some(&last_group)) = (coefficient.first(), coefficient.last()) else {
        if head != POSITIVE_FLAG {
            return Err(Error::Protocol("Invalid zero marker in decimal".into()));
        }
        let scale = if dtype.scale == FLOATING_SCALE {
            0
        } else {
            i32::from(dtype.scale)
        };
        return Ok(Decimal::zero(scale));
    };

    if effective_count > MAX_COEFFICIENT_GROUPS || first_group == 0 {
        return Err(Error::Protocol("Unnormalized decimal coefficient".into()));
    }

    let exponent = if negative {
        i32::from(head ^ 0x7F) - EXPONENT_BIAS
    } else {
        i32::from(head & 0x7F) - EXPONENT_BIAS
    };

    let drop_last_zero = last_group % 10 == 0;
    let first_digit = if first_group < 10 { 1 } else { 0 };
    let end_digit = effective_count * PAIR_DIGITS - if drop_last_zero { 1 } else { 0 };
    let digits = end_digit - first_digit;
    // At most MAX_COEFFICIENT_GROUPS pairs, checked above.
    let pair_digits = i32::try_from(effective_count * PAIR_DIGITS)
        .map_err(|_| Error::Protocol("Unnormalized decimal coefficient".into()))?;
    let mut scale = pair_digits - exponent * 2 - if drop_last_zero { 1 } else { 0 };

    if digits > usize::from(dtype.precision) {
        return Err(Error::Protocol("Decoded digits exceed precision".into()));
    }

    let mut extra_zeros = 0;
    if dtype.scale != FLOATING_SCALE {
        extra_zeros = usize::try_from(i32::from(dtype.scale) - scale)
            .ok()
            .filter(|&zeros| zeros <= usize::from(dtype.precision) - digits)
            .ok_or_else(|| Error::Protocol("Scale mismatch in fixed decimal".into()))?;
        scale = i32::from(dtype.scale);
    }

    let mut limbs = [0u32; COEFFICIENT_LIMBS];
    for i in first_digit..end_digit {
        // `i / PAIR_DIGITS` stays below `effective_count`, the coefficient length.
        let group = coefficient.get(i / PAIR_DIGITS).copied().unwrap_or(0);
        let digit = if i.is_multiple_of(PAIR_DIGITS) {
            group / 10
        } else {
            group % 10
        };
        append_digit(&mut limbs, u32::from(digit));
    }
    for _ in 0..extra_zeros {
        append_digit(&mut limbs, 0);
    }

    let mut dec_limbs = limbs.to_vec();
    while let Some(&last) = dec_limbs.last() {
        if last == 0 {
            dec_limbs.pop();
        } else {
            break;
        }
    }

    Ok(Decimal {
        limbs: dec_limbs,
        scale,
        negative,
        is_null: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qualifier_builder_checks_precision_and_scale() {
        assert_eq!(qualifier(10, Some(2)).unwrap(), 0x0A02);
        assert_eq!(qualifier(32, Some(32)).unwrap(), 0x2020);
        assert_eq!(qualifier(16, None).unwrap(), 0x10FF);
        for (precision, scale) in [(0, Some(0)), (33, Some(0)), (5, Some(6)), (0, None)] {
            assert!(
                matches!(qualifier(precision, scale), Err(Error::OutOfRange(_))),
                "{precision} {scale:?}"
            );
        }
    }

    #[test]
    fn untrimmed_values_encode_like_trimmed_ones() {
        for (limbs, negative) in [
            (vec![0, 0], false),
            (vec![0], true),
            (vec![5, 0], false),
            (vec![0, 7, 0, 0], true),
        ] {
            let raw = Decimal {
                limbs: limbs.clone(),
                scale: 2,
                negative,
                is_null: false,
            };
            let mut trimmed = raw.clone();
            trimmed.trim();
            assert_eq!(raw.digits(), trimmed.digits(), "{limbs:?}");
            let (mut a, mut b) = ([0u8; 32], [0u8; 32]);
            let n = decimal_encode_wire(&raw, 0x1002, &mut a).expect("encode untrimmed");
            let m = decimal_encode_wire(&trimmed, 0x1002, &mut b).expect("encode trimmed");
            assert_eq!(a[..n], b[..m], "{limbs:?}");
            assert_eq!(raw.to_string(), trimmed.to_string(), "{limbs:?}");
        }
    }

    const FLOATING32: u16 = 0x20FF;
    const FIXED8_4: u16 = 0x0804;

    #[test]
    fn test_fixed_fixtures() {
        struct TestCase {
            descriptor: u16,
            bytes: &'static [u8],
            text: &'static str,
        }

        let cases = [
            TestCase {
                descriptor: FIXED8_4,
                bytes: &[0xc2, 1, 23, 45, 0],
                text: "123.4500",
            },
            TestCase {
                descriptor: FIXED8_4,
                bytes: &[0x3d, 98, 76, 55, 0],
                text: "-123.4500",
            },
            TestCase {
                descriptor: FIXED8_4,
                bytes: &[0x80, 0, 0, 0, 0],
                text: "0.0000",
            },
            TestCase {
                descriptor: 0x0302,
                bytes: &[0xc1, 1, 23],
                text: "1.23",
            },
            TestCase {
                descriptor: 0x0303,
                bytes: &[0x40, 90, 0],
                text: "-0.001",
            },
            TestCase {
                descriptor: FLOATING32,
                bytes: &[
                    0xc2, 1, 23, 45, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                ],
                text: "123.45",
            },
        ];

        for case in cases {
            // Decode test
            let dec = decimal_decode_wire(case.bytes, case.descriptor).unwrap();
            assert_eq!(dec.to_string(), case.text);

            // Encode roundtrip
            let parsed: Decimal = case.text.parse().unwrap();
            let mut buf = [0u8; 18];
            let len = decimal_encode_wire(&parsed, case.descriptor, &mut buf).unwrap();
            assert_eq!(len, case.bytes.len());
            assert_eq!(&buf[..len], case.bytes);
        }
    }

    #[test]
    fn test_all_descriptors_validity() {
        let mut accepted = 0;
        for descriptor in 0..=u16::MAX {
            let precision = (descriptor >> 8) as u8;
            let scale = (descriptor & 0xFF) as u8;
            let valid = (1..=32).contains(&precision) && (scale <= precision || scale == 255);
            match decimal_wire_size(descriptor) {
                Ok(width) => {
                    assert!(valid);
                    assert_eq!(width, ((precision as usize) + ((scale as usize) & 1) + 3) / 2);
                    accepted += 1;
                }
                Err(_) => {
                    assert!(!valid);
                }
            }
        }
        assert_eq!(accepted, 592);
    }

    #[test]
    fn test_decimal_compare_rescale_and_to_i64() {
        let a: Decimal = "12.50".parse().unwrap();
        let b: Decimal = "12.5000".parse().unwrap();
        let c: Decimal = "-12.5".parse().unwrap();
        assert_eq!(a.compare(&b).unwrap(), Ordering::Equal);
        assert_eq!(c.compare(&a).unwrap(), Ordering::Less);
        assert_eq!(a.compare(&c).unwrap(), Ordering::Greater);
        assert!(matches!(a.compare(&Decimal::null()), Err(Error::NullValue)));

        // Exact rescaling
        let up = a.rescale_exact(4).unwrap();
        assert_eq!(up.to_string(), "12.5000");
        let down = up.rescale_exact(1).unwrap();
        assert_eq!(down.to_string(), "12.5");
        assert!(matches!(down.rescale_exact(0), Err(Error::Inexact(_))));

        // Multi-limb shift (> 9 digits)
        let big = Decimal::from_i64(123_456_789_012, 0);
        let shifted_up = big.rescale_exact(11).unwrap();
        let shifted_back = shifted_up.rescale_exact(0).unwrap();
        assert_eq!(shifted_back.to_i64().unwrap(), 123_456_789_012);

        // Exact i64 conversions and boundaries
        let int_dec: Decimal = "42.000".parse().unwrap();
        assert_eq!(int_dec.to_i64().unwrap(), 42);
        assert!(matches!(
            "42.001".parse::<Decimal>().unwrap().to_i64(),
            Err(Error::Inexact(_))
        ));
        assert_eq!(
            i64::MAX.to_string().parse::<Decimal>().unwrap().to_i64().unwrap(),
            i64::MAX
        );
        assert_eq!(
            i64::MIN.to_string().parse::<Decimal>().unwrap().to_i64().unwrap(),
            i64::MIN
        );
        assert!(matches!(
            "9223372036854775808".parse::<Decimal>().unwrap().to_i64(),
            Err(Error::OutOfRange(_))
        ));
        assert!(matches!(
            "-9223372036854775809".parse::<Decimal>().unwrap().to_i64(),
            Err(Error::OutOfRange(_))
        ));
        assert!(matches!(Decimal::null().to_i64(), Err(Error::NullValue)));
    }
}
