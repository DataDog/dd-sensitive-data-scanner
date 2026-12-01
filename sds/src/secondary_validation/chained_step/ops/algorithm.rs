//! Checksum algorithms shared by `Checksum` and `VerifyChecksum`, selected with `alg`:
//! - `crc32`: CRC-32/ISO-HDLC, the IEEE polynomial used by `crc32fast`;
//! - `crc32c`: CRC-32C (Castagnoli);
//! - `marvin32`: Microsoft's Marvin32, with the 8-character ASCII literal `seed` read big-endian
//!   (`"Default0"` is `0x44656661756c7430`), as in Microsoft's identifiable keys.
//!
//! `seed` is required for `marvin32` (`malformed` without it) and rejected for the other
//! algorithms; a seed that isn't 8 ASCII characters is `invalid_value`. `VerifyChecksum` also
//! accepts a list of up to 8 seeds, for key types whose service uses several: the checksum
//! matches if it matches under any of them.

use crate::secondary_validation::chained_step::compile::{
    ChainBuilder, CompileResult, FallbackReason, StepInputs, fail,
};
use crate::secondary_validation::chained_step::since::SinceTable;
use smallvec::SmallVec;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AlgorithmName {
    Crc32,
    Crc32c,
    Marvin32,
}

const ALGORITHMS: SinceTable<AlgorithmName> = &[
    ("crc32", AlgorithmName::Crc32, 1),
    ("crc32c", AlgorithmName::Crc32c, 1),
    ("marvin32", AlgorithmName::Marvin32, 1),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Algorithm {
    Crc32,
    Crc32c,
    Marvin32 { seed: u64 },
}

/// Reads `alg` and, for `marvin32`, `seed`.
pub(super) fn compile_algorithm(
    inputs: &StepInputs<'_>,
    builder: &mut ChainBuilder,
) -> CompileResult<Algorithm> {
    let name = inputs.required_choice("alg", ALGORITHMS, builder)?;
    let seed = inputs.literal("seed")?;
    match (name, seed) {
        (AlgorithmName::Marvin32, Some(seed)) => Ok(Algorithm::Marvin32 {
            seed: parse_seed(seed)?,
        }),
        (AlgorithmName::Marvin32, None) => {
            fail(FallbackReason::Malformed, "`marvin32` needs a `seed`")
        }
        (_, Some(_)) => fail(
            FallbackReason::InvalidValue,
            "`seed` only applies to `marvin32`",
        ),
        (AlgorithmName::Crc32, None) => Ok(Algorithm::Crc32),
        (AlgorithmName::Crc32c, None) => Ok(Algorithm::Crc32c),
    }
}

pub(super) const MAX_SEEDS: usize = 8;

/// Like [`compile_algorithm`], but `marvin32` may take a list of seeds: one algorithm per seed.
pub(super) fn compile_algorithms(
    inputs: &StepInputs<'_>,
    builder: &mut ChainBuilder,
) -> CompileResult<SmallVec<[Algorithm; 1]>> {
    let name = inputs.required_choice("alg", ALGORITHMS, builder)?;
    let seeds = inputs.literal_list("seed")?;
    match (name, seeds) {
        (AlgorithmName::Marvin32, Some(seeds)) => {
            if seeds.is_empty() {
                return fail(FallbackReason::InvalidValue, "`seed` must not be empty");
            }
            if seeds.len() > MAX_SEEDS {
                return fail(
                    FallbackReason::LimitExceeded,
                    format!("`seed` lists at most {MAX_SEEDS} seeds"),
                );
            }
            seeds
                .into_iter()
                .map(|seed| {
                    Ok(Algorithm::Marvin32 {
                        seed: parse_seed(seed)?,
                    })
                })
                .collect()
        }
        _ => Ok(SmallVec::from_elem(compile_algorithm(inputs, builder)?, 1)),
    }
}

fn parse_seed(seed: &str) -> CompileResult<u64> {
    match <[u8; 8]>::try_from(seed.as_bytes()) {
        Ok(bytes) if bytes.is_ascii() => Ok(u64::from_be_bytes(bytes)),
        _ => fail(
            FallbackReason::InvalidValue,
            format!("`seed` must be 8 ASCII characters, got `{seed}`"),
        ),
    }
}

impl Algorithm {
    pub(super) fn bits(self) -> u8 {
        match self {
            Algorithm::Crc32 | Algorithm::Crc32c | Algorithm::Marvin32 { .. } => 32,
        }
    }

    pub(super) fn compute(self, bytes: &[u8]) -> u64 {
        match self {
            Algorithm::Crc32 => u64::from(crc32fast::hash(bytes)),
            Algorithm::Crc32c => u64::from(crc32c(bytes)),
            Algorithm::Marvin32 { seed } => u64::from(marvin32(bytes, seed)),
        }
    }
}

/// Table-driven instead of a new dependency: tokens are short, so one byte per step is fast
/// enough.
const CRC32C_TABLE: [u32; 256] = crc32c_table();

const fn crc32c_table() -> [u32; 256] {
    const REFLECTED_POLYNOMIAL: u32 = 0x82F6_3B78;
    let mut table = [0u32; 256];
    let mut index = 0;
    while index < 256 {
        let mut crc = index as u32;
        let mut bit = 0;
        while bit < 8 {
            crc = if crc & 1 == 1 {
                (crc >> 1) ^ REFLECTED_POLYNOMIAL
            } else {
                crc >> 1
            };
            bit += 1;
        }
        #[allow(clippy::indexing_slicing)]
        {
            table[index] = crc;
        }
        index += 1;
    }
    table
}

fn crc32c(bytes: &[u8]) -> u32 {
    !bytes.iter().fold(!0u32, |crc, &byte| {
        let index = usize::from((crc as u8) ^ byte);
        (crc >> 8) ^ CRC32C_TABLE.get(index).copied().unwrap_or(0)
    })
}

/// Ported from Microsoft's reference (`Marvin.NetFramework.cs` in microsoft/security-utilities,
/// MIT): the 64-bit state folded to 32 bits.
fn marvin32(bytes: &[u8], seed: u64) -> u32 {
    let hash = marvin64(bytes, seed);
    ((hash >> 32) as u32) ^ (hash as u32)
}

fn marvin64(bytes: &[u8], seed: u64) -> u64 {
    fn block(p0: &mut u32, p1: &mut u32) {
        *p1 ^= *p0;
        *p0 = p0.rotate_left(20).wrapping_add(*p1);
        *p1 = p1.rotate_left(9) ^ *p0;
        *p0 = p0.rotate_left(27).wrapping_add(*p1);
        *p1 = p1.rotate_left(19);
    }
    let mut p0 = seed as u32;
    let mut p1 = (seed >> 32) as u32;
    let (words, tail) = bytes.as_chunks::<4>();
    for &word in words {
        p0 = p0.wrapping_add(u32::from_le_bytes(word));
        block(&mut p0, &mut p1);
    }
    let tail_value = tail
        .iter()
        .rev()
        .fold(0u32, |value, &byte| value << 8 | u32::from(byte));
    p0 = p0.wrapping_add(tail_value | 0x80u32 << (8 * tail.len()));
    block(&mut p0, &mut p1);
    block(&mut p0, &mut p1);
    u64::from(p1) << 32 | u64::from(p0)
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn marvin32_matches_microsofts_vectors() {
        // `MarvinShared.cs` in microsoft/security-utilities gives the 64-bit hashes; these are
        // their 32-bit folds.
        for (seed, input, expected) in [
            (0x004f_b61a_001b_dbcc, "", 0x3020_09bc),
            (0x004f_b61a_001b_dbcc, "af", 0x3592_e206),
            (0x004f_b61a_001b_dbcc, "ab427ea8d10fc7", 0x117f_cba5),
            (0x804f_b61a_801b_dbcc, "00ff00ff00ff", 0xfbc9_06cf),
        ] {
            let bytes: Vec<u8> = (0..input.len())
                .step_by(2)
                .filter_map(|index| u8::from_str_radix(input.get(index..index + 2)?, 16).ok())
                .collect();
            assert_eq!(marvin32(&bytes, seed), expected, "{input}");
        }
    }

    #[test]
    fn marvin32_seed_is_the_literal_read_big_endian() {
        assert_eq!(parse_seed("Default0"), Ok(0x4465_6661_756c_7430));
    }
}
