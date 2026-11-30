//! `RegexMatch`: full match of `param` against an SDS regex, optionally capturing named groups.
//!
//! Inputs: `param` (bytes), `pattern` (SDS regex syntax), `mode` (`match`, the default, or
//! `not_match`). The step-level `captures` maps new variables to named groups:
//! `"captures": {"body": "body_group"}`. RegexMatch takes no `output` (`malformed`).
//!
//! The pattern is validated and built at compile time through `validate_and_create_regex`, so SDS
//! complexity limits apply, the syntax is converted, and patterns that can match the empty string
//! are rejected (`invalid_value`). It is compiled as `(?:pattern)\z` and searched with
//! `Anchored::Yes`, so a match exists iff some way of matching covers the whole value; this is a
//! true full match even for alternations such as `a|ab`, which a plain anchored leftmost-first
//! search would stop short on. Only named groups can be captured; a capture naming a group the
//! pattern lacks is `malformed`, and `not_match` cannot have captures (`malformed`).
//!
//! Performance: RegexMatch is by far the most expensive op. Captures with a pattern whose groups
//! can trade characters (`[A-Za-z0-9]+[A-Za-z0-9]{6}`) leave the regex engine on its slowest path:
//! about 1.6 µs on a 184-byte Atlassian token, against about 180 ns for the whole hand-written
//! validator. When a token has a fixed layout, `Extract` with negative bounds plus `Charset`
//! expresses the same check without a regex; the parity chains do this and run within 2x of the
//! hand-written validators (see `benches/chained_step_validator.rs`). Keep RegexMatch for
//! structures that offsets can't describe, such as a decoded JSON-like payload.
//!
//! Runtime failures (see [`Failure::class`]):
//! - `match` and the value does not fully match: **negative**;
//! - `not_match` and the value fully matches: **negative**;
//! - a captured group did not participate in the match: **negative**. The value took a branch of
//!   the pattern that lacks the part the chain needs, so it does not have the token's structure;
//! - the thread-local regex cache could not be acquired: **error**.

use super::Operand;
use crate::scanner::regex_rule::{SharedRegex, get_memoized_regex};
use crate::secondary_validation::chained_step::FailureClass;
use crate::secondary_validation::chained_step::compile::{
    ChainBuilder, CompileResult, FallbackReason, MAX_SLOTS, StepInputs, StepOutputs, fail,
};
use crate::secondary_validation::chained_step::since::SinceTable;
use crate::secondary_validation::chained_step::value::{
    Frame, FrameFailure, RegexCacheEntry, SlotType, Span, Value,
};
use crate::validation::validate_and_create_regex;
use regex_automata::{Anchored, Input, PatternID};
use smallvec::SmallVec;

pub(crate) const INPUT_KEYS: SinceTable<()> =
    &[("param", (), 1), ("pattern", (), 1), ("mode", (), 1)];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Match,
    NotMatch,
}

const MODES: SinceTable<Mode> = &[("match", Mode::Match, 1), ("not_match", Mode::NotMatch, 1)];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Failure {
    NoMatch,
    UnexpectedMatch,
    GroupDidNotParticipate,
    CacheUnavailable,
    Frame(FrameFailure),
}

impl Failure {
    pub fn class(self) -> FailureClass {
        match self {
            Failure::NoMatch => FailureClass::Negative,
            Failure::UnexpectedMatch => FailureClass::Negative,
            Failure::GroupDidNotParticipate => FailureClass::Negative,
            Failure::CacheUnavailable => FailureClass::Error,
            Failure::Frame(_) => FailureClass::Error,
        }
    }
}

impl From<FrameFailure> for Failure {
    fn from(failure: FrameFailure) -> Self {
        Failure::Frame(failure)
    }
}

pub(crate) struct RegexMatch {
    param: Operand,
    regex: SharedRegex,
    mode: Mode,
    /// (capture group index, output slot)
    captures: SmallVec<[(usize, usize); 2]>,
}

impl std::fmt::Debug for RegexMatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RegexMatch")
            .field("param", &self.param)
            .field("mode", &self.mode)
            .field("captures", &self.captures)
            .finish_non_exhaustive()
    }
}

impl RegexMatch {
    pub fn compile(
        inputs: &StepInputs<'_>,
        outputs: StepOutputs<'_>,
        builder: &mut ChainBuilder,
    ) -> CompileResult<Self> {
        let param = inputs.required_bytes_operand("param", builder)?;
        let pattern = inputs.required_literal("pattern")?;
        let mode = inputs
            .choice("mode", MODES, builder)?
            .unwrap_or(Mode::Match);
        let regex = compile_full_match(pattern, "pattern", builder)?;
        let group_info = regex.group_info();
        let requested = outputs.captures("RegexMatch")?;
        if mode == Mode::NotMatch && !requested.is_empty() {
            return fail(
                FallbackReason::Malformed,
                "`not_match` produces no captures, so it cannot declare `captures`",
            );
        }
        let mut captures = SmallVec::new();
        for (name, group) in requested {
            let Some(group_index) = group_info.to_index(PatternID::ZERO, group) else {
                return fail(
                    FallbackReason::Malformed,
                    format!("capture `{name}`: the pattern has no capture group named `{group}`"),
                );
            };
            captures.push((group_index, builder.define(name, SlotType::Bytes)?));
        }
        Ok(Self {
            param,
            regex,
            mode,
            captures,
        })
    }

    pub fn run(&self, frame: &mut Frame<'_>) -> Result<(), Failure> {
        let span = self.param.load_span(frame)?;
        if self.captures.is_empty() {
            return match (self.mode, is_full_match(&self.regex, frame, span)?) {
                (Mode::Match, true) | (Mode::NotMatch, false) => Ok(()),
                (Mode::Match, false) => Err(Failure::NoMatch),
                (Mode::NotMatch, true) => Err(Failure::UnexpectedMatch),
            };
        }
        let (haystack, regex_caches) = frame.bytes_and_regex_caches(span)?;
        let entry = cache_entry(&self.regex, regex_caches)?;
        let input = Input::new(haystack).anchored(Anchored::Yes);
        let haystack_len = haystack.len();

        self.regex
            .search_captures_with(&mut entry.cache, &input, &mut entry.captures);
        let is_full_match = entry
            .captures
            .get_match()
            .is_some_and(|found| found.end() == haystack_len);
        if !is_full_match {
            return Err(Failure::NoMatch);
        }
        // Each capture defines a slot, so this capacity keeps every supported chain on the stack.
        let mut group_spans: SmallVec<[(usize, regex_automata::Span); MAX_SLOTS]> = SmallVec::new();
        for &(group_index, slot) in &self.captures {
            let group_span = entry
                .captures
                .get_group(group_index)
                .ok_or(Failure::GroupDidNotParticipate)?;
            group_spans.push((slot, group_span));
        }
        for (slot, group_span) in group_spans {
            let captured = span
                .narrow(group_span.start, group_span.end)
                .ok_or(Failure::Frame(FrameFailure::DanglingReference))?;
            frame.set(slot, Value::Bytes(captured))?;
        }
        Ok(())
    }
}

/// Compiles `pattern` (input `key`) so that a match must cover the whole value, and counts it
/// against the chain's regex limit. Shared by RegexMatch and JSONParse's `RegexMatch` requirement.
pub(super) fn compile_full_match(
    pattern: &str,
    key: &str,
    builder: &mut ChainBuilder,
) -> CompileResult<SharedRegex> {
    // Validating the bare pattern first guarantees that wrapping it cannot change how it
    // parses (an unbalanced `)` would otherwise escape the wrapper group).
    if let Err(error) = validate_and_create_regex(pattern) {
        return fail(
            FallbackReason::InvalidValue,
            format!("invalid `{key}`: {error}"),
        );
    }
    let full_match_pattern = format!("(?:{pattern})\\z");
    let regex = match get_memoized_regex(&full_match_pattern, validate_and_create_regex) {
        Ok(regex) => regex,
        Err(error) => {
            return fail(
                FallbackReason::InvalidValue,
                format!("invalid `{key}`: {error}"),
            );
        }
    };
    builder.register_regex()?;
    Ok(regex)
}

fn cache_entry<'a>(
    regex: &SharedRegex,
    regex_caches: &'a mut slotmap::SecondaryMap<
        crate::scanner::regex_rule::RegexCacheKey,
        RegexCacheEntry,
    >,
) -> Result<&'a mut RegexCacheEntry, Failure> {
    Ok(regex_caches
        .entry(regex.cache_key)
        .ok_or(Failure::CacheUnavailable)?
        .or_insert_with(|| RegexCacheEntry {
            cache: regex.create_cache(),
            captures: regex.create_captures(),
        }))
}

/// Whether `regex` (from [`compile_full_match`]) matches the whole of `span`.
pub(super) fn is_full_match(
    regex: &SharedRegex,
    frame: &mut Frame<'_>,
    span: Span,
) -> Result<bool, Failure> {
    let (haystack, regex_caches) = frame.bytes_and_regex_caches(span)?;
    let entry = cache_entry(regex, regex_caches)?;
    let input = Input::new(haystack).anchored(Anchored::Yes);
    Ok(regex
        .search_half_with(&mut entry.cache, &input)
        .is_some_and(|half_match| half_match.offset() == haystack.len()))
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::secondary_validation::chained_step::ChainOutcome;
    use crate::secondary_validation::chained_step::test::{
        assert_fallback, chain, check, evaluates_to, regex_step, step,
    };
    use serde_json::json;

    fn regex_check(pattern: &str, mode: &str) -> serde_json::Value {
        chain(vec![check(
            "RegexMatch",
            json!({"param": "$GLOBAL_MATCH", "pattern": pattern, "mode": mode}),
        )])
    }

    fn capture_then_compare(pattern: &str, group: &str, expected: &str) -> serde_json::Value {
        chain(vec![
            regex_step(
                json!({"param": "$GLOBAL_MATCH", "pattern": pattern}),
                json!({"captured": group}),
            ),
            check(
                "Compare",
                json!({"a": "$captured", "b": expected, "operator": "="}),
            ),
        ])
    }

    #[test]
    fn mode_outcomes() {
        for (pattern, mode, input, outcome) in [
            ("tkn_[a-z0-9]+", "match", "tkn_abc1", ChainOutcome::Valid),
            ("tkn_[a-z]+", "match", "tkn_abc1", ChainOutcome::Invalid),
            ("tkn_[a-z]+", "match", "xtkn_abc", ChainOutcome::Invalid),
            ("foo", "not_match", "bar", ChainOutcome::Valid),
            ("foo", "not_match", "foo", ChainOutcome::Invalid),
        ] {
            evaluates_to(&regex_check(pattern, mode), input, outcome);
        }
    }

    #[test]
    fn alternation_full_match_is_not_cut_short_by_leftmost_first() {
        evaluates_to(&regex_check("a|ab", "match"), "ab", ChainOutcome::Valid);
    }

    #[test]
    fn named_group_is_captured() {
        evaluates_to(
            &capture_then_compare("tkn_(?<body>[a-z]+)_[0-9]+", "body", "abc"),
            "tkn_abc_42",
            ChainOutcome::Valid,
        );
    }

    #[test]
    fn every_capture_is_stored_up_to_the_slot_limit() {
        for count in [3, 8, MAX_SLOTS - 1] {
            let mut pattern = String::new();
            let mut input = String::new();
            let mut captures = serde_json::Map::new();
            let mut comparisons = Vec::new();
            for index in 0..count {
                let letter = char::from(b'a' + (index % 26) as u8);
                let group = format!("g{index}");
                let variable = format!("v{index}");
                pattern.push_str(&format!("(?<{group}>{letter})"));
                input.push(letter);
                captures.insert(variable.clone(), json!(group));
                comparisons.push(check(
                    "Compare",
                    json!({"a": format!("${variable}"), "b": letter.to_string(), "operator": "="}),
                ));
            }
            let mut steps = vec![regex_step(
                json!({"param": "$GLOBAL_MATCH", "pattern": pattern}),
                json!(captures),
            )];
            steps.extend(comparisons);
            evaluates_to(&chain(steps), &input, ChainOutcome::Valid);
        }
    }

    #[test]
    fn non_participating_group_is_negative() {
        evaluates_to(
            &capture_then_compare("(?<letters>[a-z]+)|[0-9]+", "letters", "abc"),
            "123",
            ChainOutcome::Invalid,
        );
    }

    #[test]
    fn matches_non_utf8_bytes_from_scratch() {
        // Decoding "/w==" yields 0xFF, which is not UTF-8; the regex must still run on it.
        let config = chain(vec![
            step(
                "Decode",
                json!({"param": "$GLOBAL_MATCH", "scheme": "base64"}),
                json!("raw"),
            ),
            check("RegexMatch", json!({"param": "$raw", "pattern": "foo"})),
        ]);
        evaluates_to(&config, "/w==", ChainOutcome::Invalid);
    }

    #[test]
    fn invalid_configs_fall_back() {
        let five_regexes = chain(
            (0..5)
                .map(|index| {
                    check(
                        "RegexMatch",
                        json!({"param": "$GLOBAL_MATCH", "pattern": format!("x{index}")}),
                    )
                })
                .collect(),
        );
        let not_match_with_captures = chain(vec![regex_step(
            json!({"param": "$GLOBAL_MATCH", "pattern": "(?<body>foo)", "mode": "not_match"}),
            json!({"body": "body"}),
        )]);
        for (config, reason) in [
            (
                regex_check("(unclosed", "match"),
                FallbackReason::InvalidValue,
            ),
            (regex_check("a*", "match"), FallbackReason::InvalidValue),
            // Must not escape the `(?:pattern)\z` wrapper.
            (regex_check("a)|(b", "match"), FallbackReason::InvalidValue),
            (five_regexes, FallbackReason::LimitExceeded),
            (
                capture_then_compare("tkn_(?<body>[a-z]+)", "missing", "abc"),
                FallbackReason::Malformed,
            ),
            (not_match_with_captures, FallbackReason::Malformed),
        ] {
            assert_fallback(&config, reason);
        }
    }

    #[test]
    fn same_pattern_in_two_chains_uses_independent_captures() {
        let first = capture_then_compare("(?<body>[a-z]+)_[0-9]+", "body", "abc");
        let second = capture_then_compare("(?<body>[a-z]+)_[0-9]+", "body", "xyz");
        evaluates_to(&first, "abc_1", ChainOutcome::Valid);
        evaluates_to(&second, "xyz_2", ChainOutcome::Valid);
        evaluates_to(&first, "xyz_2", ChainOutcome::Invalid);
    }
}
