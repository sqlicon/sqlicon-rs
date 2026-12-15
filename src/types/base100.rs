//! Base-100 radix complement arithmetic for Informix wire format.

use crate::error::{Error, Result};

/// Performs an in-place base-100 radix complement over digits in range 0..=99.
/// Used for 10's-complement encoding of negative decimals, datetimes, and intervals.
///
/// # Errors
/// Returns [`Error::InvalidArgument`] if a digit is 100 or above; `groups` is left
/// unchanged in that case.
pub fn radix_complement(groups: &mut [u8]) -> Result<()> {
    const RADIX: u8 = 100;
    if let Some(&digit) = groups.iter().find(|&&digit| digit >= RADIX) {
        return Err(Error::InvalidArgument(format!(
            "base-100 digit {digit} is out of range 0..=99"
        )));
    }
    let mut carry = true;
    for slot in groups.iter_mut().rev() {
        // (99 - d) + carry is at most 100, so it fits in a u8.
        let digit = RADIX - 1 - *slot + u8::from(carry);
        carry = digit == RADIX;
        *slot = if carry { 0 } else { digit };
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_radix_complement_identity() {
        let original = vec![1, 23, 45, 0];
        let mut complement = original.clone();
        radix_complement(&mut complement).unwrap();
        // Radix complement twice returns to original
        radix_complement(&mut complement).unwrap();
        assert_eq!(original, complement);
    }

    #[test]
    fn radix_complement_matches_the_reference_arithmetic() {
        // 100^n - x over three groups, including carries through zero groups.
        for x in [0u32, 1, 99, 100, 4500, 10_000, 999_999] {
            let mut groups = [
                u8::try_from(x / 10_000).unwrap(),
                u8::try_from(x / 100 % 100).unwrap(),
                u8::try_from(x % 100).unwrap(),
            ];
            radix_complement(&mut groups).unwrap();
            let expected = (1_000_000 - x) % 1_000_000;
            let got = groups.iter().fold(0u32, |acc, &g| acc * 100 + u32::from(g));
            assert_eq!(got, expected, "x = {x}");
        }
    }

    #[test]
    fn digits_beyond_99_are_rejected_without_change() {
        for bad in [100u8, 0xFF] {
            let mut groups = [1, bad, 3];
            assert!(matches!(
                radix_complement(&mut groups),
                Err(Error::InvalidArgument(_))
            ));
            assert_eq!(groups, [1, bad, 3]);
        }
    }
}
