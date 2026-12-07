//! `Checksum`: computes a checksum over the bytes of `param`.
//!
//! Inputs: `param` (bytes), `alg` and `seed`, as described in [`super::algorithm`]. The output
//! is an int with the algorithm's width: `bits = 30` for bech32, 32 otherwise.
//!
//! Runtime failures (see [`Failure::class`]):
//! - `param` isn't a valid input for the algorithm (only bech32 has such inputs): **negative**;
//! - value-model failures: **errors**.

use super::Operand;
use super::algorithm::{Algorithm, InvalidInput, compile_algorithm};
use crate::secondary_validation::chained_step::FailureClass;
use crate::secondary_validation::chained_step::compile::{
    ChainBuilder, CompileResult, StepInputs, StepOutputs,
};
use crate::secondary_validation::chained_step::since::SinceTable;
use crate::secondary_validation::chained_step::value::{Frame, FrameFailure, SlotType, Value};

pub(crate) const INPUT_KEYS: SinceTable<()> = &[("param", (), 1), ("alg", (), 1), ("seed", (), 1)];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Failure {
    InvalidInput,
    Frame(FrameFailure),
}

impl Failure {
    pub fn class(self) -> FailureClass {
        match self {
            Failure::InvalidInput => FailureClass::Negative,
            Failure::Frame(_) => FailureClass::Error,
        }
    }
}

impl From<InvalidInput> for Failure {
    fn from(_: InvalidInput) -> Self {
        Failure::InvalidInput
    }
}

impl From<FrameFailure> for Failure {
    fn from(failure: FrameFailure) -> Self {
        Failure::Frame(failure)
    }
}

#[derive(Debug)]
pub(crate) struct Checksum {
    param: Operand,
    algorithm: Algorithm,
    output: Option<usize>,
}

impl Checksum {
    pub fn compile(
        inputs: &StepInputs<'_>,
        outputs: StepOutputs<'_>,
        builder: &mut ChainBuilder,
    ) -> CompileResult<Self> {
        let param = inputs.required_bytes_operand("param", builder)?;
        let algorithm = compile_algorithm(inputs, builder)?;
        let output = outputs.single(
            "Checksum",
            SlotType::Int {
                bits: algorithm.bits(),
            },
            builder,
        )?;
        Ok(Self {
            param,
            algorithm,
            output,
        })
    }

    pub fn run(&self, frame: &mut Frame<'_>) -> Result<(), Failure> {
        let bytes = frame.bytes(self.param.load_span(frame)?)?;
        let checksum = self.algorithm.compute(bytes)?;
        frame.store(self.output, Value::Int(checksum))?;
        Ok(())
    }
}

#[cfg(test)]
mod test {
    use crate::secondary_validation::chained_step::ChainOutcome;
    use crate::secondary_validation::chained_step::compile::FallbackReason;
    use crate::secondary_validation::chained_step::test::{
        assert_fallback, chain, check, evaluates_to, step,
    };
    use serde_json::json;

    #[test]
    fn crc32_is_the_ieee_variant() {
        // CRC-32/ISO-HDLC check value for "123456789"; other CRC-32 variants differ.
        let config = chain(vec![
            step(
                "Checksum",
                json!({"param": "123456789", "alg": "crc32"}),
                json!("crc"),
            ),
            step(
                "Encode",
                json!({"param": "$crc", "scheme": "hex", "case": "upper"}),
                json!("crc_hex"),
            ),
            check(
                "Compare",
                json!({"a": "$crc_hex", "b": "$GLOBAL_MATCH", "operator": "="}),
            ),
        ]);
        evaluates_to(&config, "CBF43926", ChainOutcome::Valid);
    }

    #[test]
    fn crc32c_is_the_castagnoli_variant() {
        // CRC-32C check value for "123456789".
        let config = chain(vec![
            step(
                "Checksum",
                json!({"param": "123456789", "alg": "crc32c"}),
                json!("crc"),
            ),
            step(
                "Encode",
                json!({"param": "$crc", "scheme": "hex", "case": "upper"}),
                json!("crc_hex"),
            ),
            check(
                "Compare",
                json!({"a": "$crc_hex", "b": "$GLOBAL_MATCH", "operator": "="}),
            ),
        ]);
        evaluates_to(&config, "E3069283", ChainOutcome::Valid);
    }

    #[test]
    fn seed_is_required_by_marvin32_and_rejected_elsewhere() {
        let checksum =
            |inputs: serde_json::Value| chain(vec![step("Checksum", inputs, json!("value"))]);
        assert_fallback(
            &checksum(json!({"param": "$GLOBAL_MATCH", "alg": "marvin32"})),
            FallbackReason::Malformed,
        );
        assert_fallback(
            &checksum(json!({"param": "$GLOBAL_MATCH", "alg": "crc32", "seed": "Default0"})),
            FallbackReason::InvalidValue,
        );
        assert_fallback(
            &checksum(json!({"param": "$GLOBAL_MATCH", "alg": "marvin32", "seed": "short"})),
            FallbackReason::InvalidValue,
        );
    }

    #[test]
    fn input_that_is_not_bech32_is_negative() {
        let config = chain(vec![step(
            "Checksum",
            json!({"param": "$GLOBAL_MATCH", "alg": "bech32"}),
            json!("value"),
        )]);
        evaluates_to(&config, "abc1qpz", ChainOutcome::Valid);
        evaluates_to(&config, "abc1qpb", ChainOutcome::Invalid);
    }
}
