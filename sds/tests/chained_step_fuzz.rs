//! A short, deterministic run of the `ChainedStepValidator` fuzz target, so its invariants are
//! checked in CI without AFL. Set `CHAINED_STEP_FUZZ_RUNS` for a longer local run.

#[path = "../tools/fuzz/src/chained_step_fuzz.rs"]
mod chained_step_fuzz;
#[path = "../benches/support/chained_step.rs"]
mod chained_step_support;

const DEFAULT_RUNS: u64 = 3_000;
const INPUT_LEN: usize = 256;

/// SplitMix64, so every run replays the same inputs and a failure names a reproducible seed.
fn input_for_seed(seed: u64) -> Vec<u8> {
    let mut state = seed;
    (0..INPUT_LEN / 8)
        .flat_map(|_| {
            state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            (z ^ (z >> 31)).to_le_bytes()
        })
        .collect()
}

#[test]
fn generated_chains_and_tokens_hold_the_fuzz_invariants() {
    let runs = std::env::var("CHAINED_STEP_FUZZ_RUNS")
        .ok()
        .and_then(|runs| runs.parse().ok())
        .unwrap_or(DEFAULT_RUNS);
    for seed in 0..runs {
        let input = input_for_seed(seed);
        let outcome = std::panic::catch_unwind(|| chained_step_fuzz::fuzz_one(&input));
        assert!(outcome.is_ok(), "fuzz invariant broken for seed {seed}");
    }
}
