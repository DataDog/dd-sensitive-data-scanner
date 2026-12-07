//! Positional encodings of an int's numeric value, used by tokens that store a checksum as digits
//! rather than as bytes: base62 (as used by GitHub tokens), base58 (Bitcoin alphabet), bech32
//! (the 6 checksum characters of a bech32 string are the 30-bit checksum in base 32), and custom
//! alphabets given by the rule. Leading zero digits don't change the value, so decoding accepts
//! them and encoding pads with them. bech32 decodes in either case, since bech32 strings may be
//! all uppercase, and encodes in lowercase.
//!
//! The byte form encodes up to 8 bytes as their big-endian number, each leading zero byte written
//! as one zero digit (the base-x convention, also used by Bitcoin's base58 and Base62.Net).

use super::algorithm::BECH32_ALPHABET;

/// The named numeric schemes. Custom alphabets are built with [`NumericAlphabet::custom`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum NumericBase {
    Base62,
    Base58,
    Bech32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum NumericDecodeError {
    EmptyInput,
    InvalidCharacter,
    Overflow,
}

/// Custom alphabets need at least this many symbols, which bounds the digits of a `u64`.
pub(super) const MIN_CUSTOM_RADIX: usize = 16;
/// Enough digits for any `u64` in base 16 or above.
pub(super) const MAX_NUMERIC_DIGITS: usize = 16;
/// The byte form converts through a `u64`.
pub(super) const MAX_NUMERIC_BYTES: usize = 8;
/// Enough for the byte form of 8 bytes: one digit per leading zero byte plus a `u64`'s digits.
pub(super) const MAX_NUMERIC_BYTES_DIGITS: usize = MAX_NUMERIC_BYTES + MAX_NUMERIC_DIGITS;

const BASE62_ALPHABET: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
const BASE58_ALPHABET: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

const NOT_A_DIGIT: u8 = u8::MAX;

/// An alphabet resolved at compile time: its symbols, most significant value last, and a digit
/// table for decoding.
#[derive(Clone, PartialEq, Eq)]
pub(super) struct NumericAlphabet {
    name: &'static str,
    symbols: Box<[u8]>,
    digits: Box<[u8; 256]>,
}

impl std::fmt::Debug for NumericAlphabet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NumericAlphabet")
            .field("name", &self.name)
            .field("radix", &self.symbols.len())
            .finish_non_exhaustive()
    }
}

fn digit_table(symbols: &[u8]) -> Box<[u8; 256]> {
    let mut table = Box::new([NOT_A_DIGIT; 256]);
    for (value, &symbol) in symbols.iter().enumerate() {
        if let (Some(slot), Ok(value)) = (table.get_mut(usize::from(symbol)), u8::try_from(value)) {
            *slot = value;
        }
    }
    table
}

impl NumericAlphabet {
    pub fn named(base: NumericBase) -> Self {
        let (name, symbols): (&'static str, &[u8]) = match base {
            NumericBase::Base62 => ("base62", BASE62_ALPHABET),
            NumericBase::Base58 => ("base58", BASE58_ALPHABET),
            NumericBase::Bech32 => ("bech32", BECH32_ALPHABET),
        };
        let mut digits = digit_table(symbols);
        if base == NumericBase::Bech32 {
            for &symbol in symbols {
                let value = digits
                    .get(usize::from(symbol))
                    .copied()
                    .unwrap_or(NOT_A_DIGIT);
                if let Some(slot) = digits.get_mut(usize::from(symbol.to_ascii_uppercase())) {
                    *slot = value;
                }
            }
        }
        Self {
            name,
            symbols: symbols.into(),
            digits,
        }
    }

    /// An alphabet given by the rule, e.g. for a vendor's own digit set. Its symbols are the
    /// digit values in order, so the first one is the zero digit.
    pub fn custom(symbols: &str) -> Result<Self, String> {
        let bytes = symbols.as_bytes();
        if !bytes.iter().all(|byte| (33..=126).contains(byte)) {
            return Err("`alphabet` must be printable ASCII without spaces".to_string());
        }
        if bytes.len() < MIN_CUSTOM_RADIX {
            return Err(format!(
                "`alphabet` needs at least {MIN_CUSTOM_RADIX} symbols"
            ));
        }
        let digits = digit_table(bytes);
        let distinct = digits.iter().filter(|&&digit| digit != NOT_A_DIGIT).count();
        if distinct != bytes.len() {
            return Err("`alphabet` must not repeat a symbol".to_string());
        }
        Ok(Self {
            name: "numeric",
            symbols: bytes.into(),
            digits,
        })
    }

    pub fn name(&self) -> &'static str {
        self.name
    }

    fn radix(&self) -> u64 {
        self.symbols.len() as u64
    }

    pub fn zero_digit(&self) -> u8 {
        self.symbols.first().copied().unwrap_or(b'0')
    }

    fn digit(&self, byte: u8) -> Option<u64> {
        self.digits
            .get(usize::from(byte))
            .copied()
            .filter(|&digit| digit != NOT_A_DIGIT)
            .map(u64::from)
    }

    pub fn decode(&self, text: &[u8]) -> Result<u64, NumericDecodeError> {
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
    pub fn encode<'a>(&self, value: u64, buffer: &'a mut [u8; MAX_NUMERIC_DIGITS]) -> &'a [u8] {
        let mut remaining = value;
        let mut start = MAX_NUMERIC_DIGITS;
        loop {
            start -= 1;
            let digit = (remaining % self.radix()) as usize;
            if let Some(slot) = buffer.get_mut(start) {
                *slot = self.symbols.get(digit).copied().unwrap_or(b'0');
            }
            remaining /= self.radix();
            if remaining == 0 || start == 0 {
                break;
            }
        }
        buffer.get(start..).unwrap_or_default()
    }

    /// The byte form of `bytes` (at most [`MAX_NUMERIC_BYTES`]), written into `out`; returns
    /// `None` if `bytes` is too long or `out` too short.
    pub fn encode_bytes(&self, bytes: &[u8], out: &mut [u8]) -> Option<usize> {
        if bytes.len() > MAX_NUMERIC_BYTES {
            return None;
        }
        let leading_zeros = bytes.iter().take_while(|&&byte| byte == 0).count();
        let rest = bytes.get(leading_zeros..)?;
        let mut buffer = [0u8; MAX_NUMERIC_DIGITS];
        let digits: &[u8] = if rest.is_empty() {
            &[]
        } else {
            let value = rest
                .iter()
                .fold(0u64, |value, &byte| value << 8 | u64::from(byte));
            self.encode(value, &mut buffer)
        };
        let written = leading_zeros + digits.len();
        let (zeros, tail) = out
            .get_mut(..written)?
            .split_at_mut_checked(leading_zeros)?;
        zeros.fill(self.zero_digit());
        tail.copy_from_slice(digits);
        Some(written)
    }

    /// The number of digits needed for the largest `bits`-bit value.
    pub fn max_digits(&self, bits: u8) -> usize {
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

    fn named(base: NumericBase) -> NumericAlphabet {
        NumericAlphabet::named(base)
    }

    #[test]
    fn bech32_decodes_either_case_and_sizes_30_bit_values() {
        let bech32 = named(NumericBase::Bech32);
        // `qpzry9` are the digits 0 to 5, so `pz` is 1 * 32 + 2.
        assert_eq!(bech32.decode(b"pz"), Ok(34));
        assert_eq!(bech32.decode(b"PZ"), Ok(34));
        assert_eq!(
            bech32.decode(b"b"),
            Err(NumericDecodeError::InvalidCharacter)
        );
        assert_eq!(bech32.max_digits(30), 6);
        let mut buffer = [0; MAX_NUMERIC_DIGITS];
        assert_eq!(bech32.encode(34, &mut buffer), b"pz");
    }

    #[test]
    fn base62_matches_the_base62_crate() {
        let base62 = named(NumericBase::Base62);
        for value in [0, 1, 61, 62, 3_843, u64::from(u32::MAX), u64::MAX] {
            let mut buffer = [0; MAX_NUMERIC_DIGITS];
            let encoded = base62.encode(value, &mut buffer);
            assert_eq!(encoded, base62::encode(value).as_bytes(), "{value}");
            assert_eq!(base62.decode(encoded), Ok(value));
        }
    }

    #[test]
    fn base58_uses_the_bitcoin_alphabet() {
        let base58 = named(NumericBase::Base58);
        // 57 is the last digit, `z`; 58 is `21`. `0`, `O`, `I` and `l` are not digits.
        assert_eq!(base58.decode(b"z"), Ok(57));
        assert_eq!(base58.decode(b"21"), Ok(58));
        assert_eq!(base58.decode(b"111z"), Ok(57));
        for invalid in [b"0", b"O", b"I", b"l"] {
            assert_eq!(
                base58.decode(invalid),
                Err(NumericDecodeError::InvalidCharacter)
            );
        }
    }

    #[test]
    fn base58_round_trips_and_sizes_32_bit_values() {
        let base58 = named(NumericBase::Base58);
        let mut buffer = [0; MAX_NUMERIC_DIGITS];
        let encoded = base58.encode(u64::from(u32::MAX), &mut buffer);
        assert_eq!(encoded.len(), base58.max_digits(32));
        assert_eq!(base58.decode(encoded), Ok(u64::from(u32::MAX)));
        assert_eq!(base58.max_digits(32), 6);
        assert_eq!(base58.max_digits(64), 11);
    }

    #[test]
    fn decoding_fails_on_empty_input_and_overflow() {
        let base58 = named(NumericBase::Base58);
        assert_eq!(base58.decode(b""), Err(NumericDecodeError::EmptyInput));
        assert_eq!(
            base58.decode(b"zzzzzzzzzzzz"),
            Err(NumericDecodeError::Overflow)
        );
    }

    #[test]
    fn byte_form_writes_leading_zero_bytes_as_zero_digits() {
        // The same convention as Bitcoin's base58 encoder.
        let base58 = named(NumericBase::Base58);
        for bytes in [&[0u8, 0, 1, 2][..], &[0, 0, 0, 0], &[255, 0, 7], &[9]] {
            let mut out = [0u8; MAX_NUMERIC_BYTES_DIGITS];
            let written = base58.encode_bytes(bytes, &mut out);
            let expected = bitcoin::base58::encode(bytes);
            assert_eq!(
                written.and_then(|n| out.get(..n)),
                Some(expected.as_bytes())
            );
        }
        assert_eq!(base58.encode_bytes(&[1; 9], &mut [0u8; 64]), None);
    }

    #[test]
    fn custom_alphabets_are_validated_and_used_in_order() {
        let alphabet = NumericAlphabet::custom("abcdefghijklmnopqrstuvwxyz");
        let Ok(alphabet) = alphabet else {
            panic!("a 26-symbol alphabet is valid");
        };
        let mut buffer = [0; MAX_NUMERIC_DIGITS];
        assert_eq!(alphabet.encode(27, &mut buffer), b"bb");
        assert_eq!(alphabet.decode(b"bb"), Ok(27));
        assert_eq!(alphabet.zero_digit(), b'a');
        for invalid in ["abc", "aabcdefghijklmnop", "abcdefghijklmno p"] {
            assert!(NumericAlphabet::custom(invalid).is_err(), "{invalid}");
        }
    }
}
