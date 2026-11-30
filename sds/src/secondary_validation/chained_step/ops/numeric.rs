//! Positional encodings of an int's numeric value, used by tokens that store a checksum as digits
//! rather than as bytes: base62 (as used by GitHub tokens) and base58 (Bitcoin alphabet). Leading
//! zero digits don't change the value, so decoding accepts them and encoding pads with them.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum NumericBase {
    Base62,
    Base58,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum NumericDecodeError {
    EmptyInput,
    InvalidCharacter,
    Overflow,
}

/// Enough digits for any `u64` in base 58 or above.
pub(super) const MAX_NUMERIC_DIGITS: usize = 11;

const BASE62_ALPHABET: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
const BASE58_ALPHABET: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

const NOT_A_DIGIT: u8 = u8::MAX;
const BASE62_DIGITS: [u8; 256] = digit_table(BASE62_ALPHABET);
const BASE58_DIGITS: [u8; 256] = digit_table(BASE58_ALPHABET);

#[allow(clippy::indexing_slicing)]
const fn digit_table(alphabet: &[u8]) -> [u8; 256] {
    let mut table = [NOT_A_DIGIT; 256];
    let mut index = 0;
    while index < alphabet.len() {
        table[alphabet[index] as usize] = index as u8;
        index += 1;
    }
    table
}

impl NumericBase {
    pub fn name(self) -> &'static str {
        match self {
            NumericBase::Base62 => "base62",
            NumericBase::Base58 => "base58",
        }
    }

    fn alphabet(self) -> &'static [u8] {
        match self {
            NumericBase::Base62 => BASE62_ALPHABET,
            NumericBase::Base58 => BASE58_ALPHABET,
        }
    }

    fn radix(self) -> u64 {
        self.alphabet().len() as u64
    }

    pub fn zero_digit(self) -> u8 {
        self.alphabet().first().copied().unwrap_or(b'0')
    }

    fn digit(self, byte: u8) -> Option<u64> {
        let table = match self {
            NumericBase::Base62 => &BASE62_DIGITS,
            NumericBase::Base58 => &BASE58_DIGITS,
        };
        table
            .get(usize::from(byte))
            .copied()
            .filter(|&digit| digit != NOT_A_DIGIT)
            .map(u64::from)
    }

    pub fn decode(self, text: &[u8]) -> Result<u64, NumericDecodeError> {
        if text.is_empty() {
            return Err(NumericDecodeError::EmptyInput);
        }
        text.iter().try_fold(0u64, |value, &byte| {
            let digit = self
                .digit(byte)
                .ok_or(NumericDecodeError::InvalidCharacter)?;
            value
                .checked_mul(self.radix())
                .and_then(|value| value.checked_add(digit))
                .ok_or(NumericDecodeError::Overflow)
        })
    }

    /// The digits of `value`, most significant first, without padding.
    pub fn encode(self, value: u64, buffer: &mut [u8; MAX_NUMERIC_DIGITS]) -> &[u8] {
        let alphabet = self.alphabet();
        let mut remaining = value;
        let mut start = MAX_NUMERIC_DIGITS;
        loop {
            start -= 1;
            let digit = (remaining % self.radix()) as usize;
            if let Some(slot) = buffer.get_mut(start) {
                *slot = alphabet.get(digit).copied().unwrap_or(b'0');
            }
            remaining /= self.radix();
            if remaining == 0 || start == 0 {
                break;
            }
        }
        buffer.get(start..).unwrap_or_default()
    }

    /// The number of digits needed for the largest `bits`-bit value.
    pub fn max_digits(self, bits: u8) -> usize {
        let mut remaining = if bits >= 64 {
            u64::MAX
        } else {
            (1u64 << bits) - 1
        };
        let mut digits = 1;
        while remaining >= self.radix() {
            remaining /= self.radix();
            digits += 1;
        }
        digits
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn base62_matches_the_base62_crate() {
        for value in [0, 1, 61, 62, 3_843, u64::from(u32::MAX), u64::MAX] {
            let mut buffer = [0; MAX_NUMERIC_DIGITS];
            let encoded = NumericBase::Base62.encode(value, &mut buffer);
            assert_eq!(encoded, base62::encode(value).as_bytes(), "{value}");
            assert_eq!(NumericBase::Base62.decode(encoded), Ok(value));
        }
    }

    #[test]
    fn base58_uses_the_bitcoin_alphabet() {
        // 57 is the last digit, `z`; 58 is `21`. `0`, `O`, `I` and `l` are not digits.
        assert_eq!(NumericBase::Base58.decode(b"z"), Ok(57));
        assert_eq!(NumericBase::Base58.decode(b"21"), Ok(58));
        assert_eq!(NumericBase::Base58.decode(b"111z"), Ok(57));
        for invalid in [b"0", b"O", b"I", b"l"] {
            assert_eq!(
                NumericBase::Base58.decode(invalid),
                Err(NumericDecodeError::InvalidCharacter)
            );
        }
    }

    #[test]
    fn base58_round_trips_and_sizes_32_bit_values() {
        let mut buffer = [0; MAX_NUMERIC_DIGITS];
        let encoded = NumericBase::Base58.encode(u64::from(u32::MAX), &mut buffer);
        assert_eq!(encoded.len(), NumericBase::Base58.max_digits(32));
        assert_eq!(NumericBase::Base58.decode(encoded), Ok(u64::from(u32::MAX)));
        assert_eq!(NumericBase::Base58.max_digits(32), 6);
        assert_eq!(NumericBase::Base58.max_digits(64), 11);
    }

    #[test]
    fn decoding_fails_on_empty_input_and_overflow() {
        assert_eq!(
            NumericBase::Base58.decode(b""),
            Err(NumericDecodeError::EmptyInput)
        );
        assert_eq!(
            NumericBase::Base58.decode(b"zzzzzzzzzzzz"),
            Err(NumericDecodeError::Overflow)
        );
    }
}
