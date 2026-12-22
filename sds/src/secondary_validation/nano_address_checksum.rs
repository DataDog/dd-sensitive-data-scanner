use crate::secondary_validation::Validator;
use blake2::Blake2bVar;
use blake2::digest::{Update, VariableOutput};

// Nano (XNO) uses its own base32 alphabet, which leaves out 0, 2, l and v.
const NANO_ALPHABET: &[u8; 32] = b"13456789abcdefghijkmnopqrstuwxyz";
const ENCODED_LENGTH: usize = 60;
const PUBLIC_KEY_LENGTH: usize = 32;
const CHECKSUM_LENGTH: usize = 5;

pub struct NanoAddressChecksum;

impl Validator for NanoAddressChecksum {
    fn is_valid_match(&self, regex_match: &str) -> bool {
        let candidate = regex_match.trim();
        // `xrb_` is the legacy prefix: wallets still accept it for the same account.
        let Some(encoded) = candidate
            .strip_prefix("nano_")
            .or_else(|| candidate.strip_prefix("xrb_"))
        else {
            return false;
        };
        let Some(decoded) = decode_nano_base32(encoded) else {
            return false;
        };
        let (public_key, checksum) = decoded.split_at(PUBLIC_KEY_LENGTH);

        let mut hasher =
            Blake2bVar::new(CHECKSUM_LENGTH).expect("5 bytes is a valid Blake2b output size");
        hasher.update(public_key);
        let mut expected = [0u8; CHECKSUM_LENGTH];
        hasher
            .finalize_variable(&mut expected)
            .expect("the output buffer has the size the hasher was created with");
        // The checksum is written to the address in reverse byte order.
        expected.reverse();
        expected == checksum
    }
}

/// 60 characters carry 300 bits: 4 bits of zero padding, then the 32-byte public key and the
/// 5-byte checksum.
fn decode_nano_base32(encoded: &str) -> Option<[u8; PUBLIC_KEY_LENGTH + CHECKSUM_LENGTH]> {
    if encoded.len() != ENCODED_LENGTH {
        return None;
    }
    let mut decoded = [0u8; PUBLIC_KEY_LENGTH + CHECKSUM_LENGTH];
    let mut written = 0;
    let mut buffer: u32 = 0;
    let mut buffered_bits = 0;
    for (index, byte) in encoded.bytes().enumerate() {
        let value = NANO_ALPHABET.iter().position(|&c| c == byte)? as u32;
        if index == 0 {
            if value > 1 {
                return None;
            }
            buffer = value;
            buffered_bits = 1;
            continue;
        }
        buffer = (buffer << 5) | value;
        buffered_bits += 5;
        if buffered_bits >= 8 {
            buffered_bits -= 8;
            decoded[written] = (buffer >> buffered_bits) as u8;
            written += 1;
            buffer &= (1 << buffered_bits) - 1;
        }
    }
    Some(decoded)
}

#[cfg(test)]
mod test {
    use crate::secondary_validation::*;

    const GENESIS: &str = "nano_3t6k35gi95xu6tergt6p69ck76ogmitsa8mnijtpxm9fkcm736xtoncuohr3";

    #[test]
    fn test_valid_nano_addresses() {
        let valid_addresses = vec![
            GENESIS,
            // Burn address: an all-zero public key
            "nano_1111111111111111111111111111111111111111111111111111hifc8npp",
            // Legacy prefix of the same genesis account
            "xrb_3t6k35gi95xu6tergt6p69ck76ogmitsa8mnijtpxm9fkcm736xtoncuohr3",
            // Surrounding whitespace is ignored
            " nano_3t6k35gi95xu6tergt6p69ck76ogmitsa8mnijtpxm9fkcm736xtoncuohr3 ",
        ];
        for address in valid_addresses {
            assert!(
                NanoAddressChecksum.is_valid_match(address),
                "Failed for address: {address}"
            );
        }
    }

    #[test]
    fn test_invalid_nano_addresses() {
        let invalid_addresses = vec![
            // Last checksum character changed
            "nano_3t6k35gi95xu6tergt6p69ck76ogmitsa8mnijtpxm9fkcm736xtoncuohr4",
            // One public key character changed
            "nano_3t6k35gi96xu6tergt6p69ck76ogmitsa8mnijtpxm9fkcm736xtoncuohr3",
            // Unknown prefix
            "xno_3t6k35gi95xu6tergt6p69ck76ogmitsa8mnijtpxm9fkcm736xtoncuohr3",
            // No prefix
            "3t6k35gi95xu6tergt6p69ck76ogmitsa8mnijtpxm9fkcm736xtoncuohr3",
            // Too short
            "nano_3t6k35gi95xu6tergt6p69ck76ogmitsa8mnijtpxm9fkcm736xtoncuohr",
            // Too long
            "nano_3t6k35gi95xu6tergt6p69ck76ogmitsa8mnijtpxm9fkcm736xtoncuohr33",
            // '0', '2', 'l' and 'v' are not in the Nano alphabet
            "nano_3t6k35gi95xu6tergt6p69ck76ogmitsa8mnijtpxm9fkcm736xtoncuohr0",
            "nano_3t6k35gi95xu6tergt6p69ck76ogmitsa8mnijtpxm9fkcm736xtoncuohl3",
            // Upper case is not a Nano address
            "NANO_3T6K35GI95XU6TERGT6P69CK76OGMITSA8MNIJTPXM9FKCM736XTONCUOHR3",
            // The first character can only carry one bit, so it must be '1' or '3'
            "nano_5t6k35gi95xu6tergt6p69ck76ogmitsa8mnijtpxm9fkcm736xtoncuohr3",
            "",
            "   ",
        ];
        for address in invalid_addresses {
            assert!(
                !NanoAddressChecksum.is_valid_match(address),
                "Should be invalid: {address}"
            );
        }
    }

    #[test]
    fn test_nano_address_checksum_is_compiled_from_config() {
        let validator = SecondaryValidator::NanoAddressChecksum
            .compile(None)
            .expect("the Nano validator always compiles");
        assert!(validator.is_valid_match(GENESIS));
    }
}
