//! AFL entry point for the `ChainedStepValidator` fuzz target; see `chained_step_fuzz.rs`.

mod chained_step_fuzz;
#[path = "../../../benches/support/chained_step.rs"]
mod chained_step_support;

#[cfg(not(feature = "manual_test"))]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        chained_step_fuzz::fuzz_one(data);
    });
}

#[cfg(feature = "manual_test")]
fn main() {
    use std::io::{Read, stdin};

    let mut input = vec![];
    stdin().read_to_end(&mut input).expect("stdin is readable");
    chained_step_fuzz::fuzz_one(&input);
}
