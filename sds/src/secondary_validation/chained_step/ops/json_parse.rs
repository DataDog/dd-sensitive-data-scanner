//! `JSONParse`: checks that `param` is a JSON object holding the fields a token's payload must
//! have, and extracts fields into variables, so chains can validate tokens whose payload is
//! encoded JSON and, e.g., recompute a checksum over one of its fields.
//!
//! Inputs: `param` (bytes) and `require` (optional), an object mapping a field path to a
//! requirement, in the same shape as `JwtClaimsValidator`'s claims:
//! - `{"type": "Present"}`: the field exists;
//! - `{"type": "ExactValue", "config": "prod"}`: the field's value is exactly `config`;
//! - `{"type": "RegexMatch", "config": "[a-z]+"}`: the value fully matches the SDS regex
//!   `config`, with the same rules as the RegexMatch op.
//!
//! The step-level `captures` maps new variables to field paths, as RegexMatch maps them to
//! groups: `"captures": {"org": "/org"}`. Without `require` or `captures`, the step only checks
//! that `param` is a JSON object.
//!
//! A path is a top-level key (`"org"`) or a JSON pointer (`"/m/r"`, with the RFC 6901 escapes
//! `~0` and `~1`). Pointers only descend through objects. A field's value is its text for a string
//! (unescaped) and its raw JSON otherwise, so `{"id": 7}` gives `7` and `ExactValue` compares it
//! with `"7"`. When a key appears twice, the first occurrence counts.
//!
//! Parsing goes through serde_json without building a tree: fields no path names are skipped,
//! and the others are borrowed from `param`. Nothing is allocated, except for a key or a string
//! value written with escapes (`"k"`), which serde_json and the unescaping copy out. Token
//! payloads are not written that way, so real tokens are checked without allocating.
//!
//! Compile-time: more than 16 distinct paths or 32 segments in a path is `limit_exceeded`; an
//! unknown requirement type, an invalid pointer escape, or a `config` that is missing, present on
//! `Present`, or not a string is `invalid_value` or `malformed`; any other requirement key is
//! `unknown_field`.
//!
//! Runtime failures (see [`Failure::class`]):
//! - `param` is not a JSON object (invalid JSON, another type, trailing data): **negative**;
//! - a required or captured field is missing: **negative**;
//! - a requirement is not met: **negative**;
//! - the thread-local regex cache or the scratch budget is unavailable: **error**.

use super::Operand;
use super::regex_match::{self, compile_full_match, is_full_match};
use crate::scanner::regex_rule::SharedRegex;
use crate::secondary_validation::chained_step::FailureClass;
use crate::secondary_validation::chained_step::compile::{
    ChainBuilder, CompileResult, FallbackReason, StepInputs, StepOutputs, fail, json_kind,
};
use crate::secondary_validation::chained_step::since::{self, SinceTable};
use crate::secondary_validation::chained_step::value::{
    Frame, FrameFailure, SlotType, Span, Value,
};
use serde::de::{DeserializeSeed, Deserializer, IgnoredAny, MapAccess, Visitor};
use serde_json::Value as JsonValue;
use serde_json::value::RawValue;
use smallvec::SmallVec;
use std::fmt;

pub(crate) const INPUT_KEYS: SinceTable<()> = &[("param", (), 1), ("require", (), 1)];

const REQUIREMENT_KEYS: SinceTable<()> = &[("type", (), 1), ("config", (), 1)];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RequirementType {
    Present,
    ExactValue,
    RegexMatch,
}

const REQUIREMENT_TYPES: SinceTable<RequirementType> = &[
    ("Present", RequirementType::Present, 1),
    ("ExactValue", RequirementType::ExactValue, 1),
    ("RegexMatch", RequirementType::RegexMatch, 1),
];

pub(crate) const MAX_FIELDS: usize = 16;
const MAX_PATH_SEGMENTS: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Failure {
    NotAnObject,
    MissingField,
    RequirementNotMet,
    CacheUnavailable,
    Frame(FrameFailure),
}

impl Failure {
    pub fn class(self) -> FailureClass {
        match self {
            Failure::NotAnObject => FailureClass::Negative,
            Failure::MissingField => FailureClass::Negative,
            Failure::RequirementNotMet => FailureClass::Negative,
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

impl From<regex_match::Failure> for Failure {
    fn from(failure: regex_match::Failure) -> Self {
        match failure {
            regex_match::Failure::CacheUnavailable => Failure::CacheUnavailable,
            regex_match::Failure::Frame(failure) => Failure::Frame(failure),
            regex_match::Failure::NoMatch
            | regex_match::Failure::UnexpectedMatch
            | regex_match::Failure::GroupDidNotParticipate => Failure::RequirementNotMet,
        }
    }
}

enum Requirement {
    Present,
    ExactValue(Span),
    RegexMatch(SharedRegex),
}

/// One distinct path, with everything the step asks of it.
#[derive(Default)]
struct Field {
    requirements: SmallVec<[Requirement; 1]>,
    capture_slots: SmallVec<[usize; 1]>,
}

impl Field {
    fn needs_value(&self) -> bool {
        !self.capture_slots.is_empty()
            || self
                .requirements
                .iter()
                .any(|requirement| !matches!(requirement, Requirement::Present))
    }
}

/// The paths as a tree of keys, so one pass over each object finds every field below it.
#[derive(Debug, Default)]
struct PathNode {
    children: Vec<(String, PathNode)>,
    field: Option<usize>,
}

impl PathNode {
    fn child(&self, key: &str) -> Option<&PathNode> {
        self.children
            .iter()
            .find(|(child_key, _)| child_key == key)
            .map(|(_, child)| child)
    }

    /// The field index of `segments`, which is `next_field` if the path is new.
    fn field_index(&mut self, segments: &[String], next_field: usize) -> usize {
        let Some((first, rest)) = segments.split_first() else {
            return *self.field.get_or_insert(next_field);
        };
        let position = match self.children.iter().position(|(key, _)| key == first) {
            Some(position) => position,
            None => {
                self.children.push((first.clone(), PathNode::default()));
                self.children.len() - 1
            }
        };
        match self.children.get_mut(position) {
            Some((_, child)) => child.field_index(rest, next_field),
            None => next_field,
        }
    }
}

pub(crate) struct JsonParse {
    param: Operand,
    root: PathNode,
    fields: Vec<Field>,
}

impl fmt::Debug for JsonParse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JsonParse")
            .field("param", &self.param)
            .field("root", &self.root)
            .finish_non_exhaustive()
    }
}

impl JsonParse {
    pub fn compile(
        inputs: &StepInputs<'_>,
        outputs: StepOutputs<'_>,
        builder: &mut ChainBuilder,
    ) -> CompileResult<Self> {
        let param = inputs.required_bytes_operand("param", builder)?;
        let mut root = PathNode::default();
        let mut fields: Vec<Field> = Vec::new();
        if let Some(require) = inputs.object("require")? {
            for (path, requirement) in require {
                let requirement = compile_requirement(path, requirement, builder)?;
                field_for(&mut root, &mut fields, path)?
                    .requirements
                    .push(requirement);
            }
        }
        for (name, path) in outputs.captures("JSONParse")? {
            let slot = builder.define(name, SlotType::Bytes)?;
            field_for(&mut root, &mut fields, path)?
                .capture_slots
                .push(slot);
        }
        Ok(Self {
            param,
            root,
            fields,
        })
    }

    pub fn run(&self, frame: &mut Frame<'_>) -> Result<(), Failure> {
        let span = self.param.load_span(frame)?;
        let mut found: Found = [None; MAX_FIELDS];
        collect(frame.bytes(span)?, 0, &self.root, &mut found).map_err(|_| Failure::NotAnObject)?;
        for (field, raw) in self.fields.iter().zip(found) {
            let raw = raw.ok_or(Failure::MissingField)?;
            if !field.needs_value() {
                continue;
            }
            let value = resolve(frame, span, raw)?;
            for requirement in &field.requirements {
                let met = match requirement {
                    Requirement::Present => true,
                    Requirement::ExactValue(expected) => {
                        frame.bytes(value)? == frame.bytes(*expected)?
                    }
                    Requirement::RegexMatch(regex) => is_full_match(regex, frame, value)?,
                };
                if !met {
                    return Err(Failure::RequirementNotMet);
                }
            }
            for &slot in &field.capture_slots {
                frame.set(slot, Value::Bytes(value))?;
            }
        }
        Ok(())
    }
}

fn field_for<'a>(
    root: &mut PathNode,
    fields: &'a mut Vec<Field>,
    path: &str,
) -> CompileResult<&'a mut Field> {
    let index = root.field_index(&parse_path(path)?, fields.len());
    if index == fields.len() {
        if fields.len() >= MAX_FIELDS {
            return fail(
                FallbackReason::LimitExceeded,
                format!("JSONParse names at most {MAX_FIELDS} distinct paths"),
            );
        }
        fields.push(Field::default());
    }
    match fields.get_mut(index) {
        Some(field) => Ok(field),
        None => fail(FallbackReason::Malformed, "path has no field"),
    }
}

fn parse_path(path: &str) -> CompileResult<Vec<String>> {
    let segments = match path.strip_prefix('/') {
        None => vec![path.to_string()],
        Some(pointer) => {
            let segments: Option<Vec<String>> =
                pointer.split('/').map(unescape_pointer_segment).collect();
            match segments {
                Some(segments) => segments,
                None => {
                    return fail(
                        FallbackReason::InvalidValue,
                        format!("path `{path}`: `~` must be followed by `0` or `1`"),
                    );
                }
            }
        }
    };
    if segments.len() > MAX_PATH_SEGMENTS {
        return fail(
            FallbackReason::LimitExceeded,
            format!("path `{path}` has more than {MAX_PATH_SEGMENTS} segments"),
        );
    }
    Ok(segments)
}

fn unescape_pointer_segment(segment: &str) -> Option<String> {
    let mut unescaped = String::with_capacity(segment.len());
    let mut chars = segment.chars();
    while let Some(c) = chars.next() {
        match c {
            '~' => match chars.next()? {
                '0' => unescaped.push('~'),
                '1' => unescaped.push('/'),
                _ => return None,
            },
            c => unescaped.push(c),
        }
    }
    Some(unescaped)
}

fn compile_requirement(
    path: &str,
    requirement: &JsonValue,
    builder: &mut ChainBuilder,
) -> CompileResult<Requirement> {
    let JsonValue::Object(requirement) = requirement else {
        return fail(
            FallbackReason::InvalidValue,
            format!(
                "requirement for `{path}` must be an object, got {}",
                json_kind(requirement)
            ),
        );
    };
    for key in requirement.keys() {
        let Some(((), key_since)) = since::lookup(REQUIREMENT_KEYS, key) else {
            return fail(
                FallbackReason::UnknownField,
                format!("unknown requirement field `{key}` for `{path}`"),
            );
        };
        builder.require(key_since, || format!("requirement field `{key}`"));
    }
    let type_name = match requirement.get("type") {
        Some(JsonValue::String(type_name)) => type_name,
        Some(other) => {
            return fail(
                FallbackReason::InvalidValue,
                format!(
                    "requirement `type` for `{path}` must be a string, got {}",
                    json_kind(other)
                ),
            );
        }
        None => {
            return fail(
                FallbackReason::Malformed,
                format!("requirement for `{path}` needs a `type`"),
            );
        }
    };
    let Some((requirement_type, type_since)) = since::lookup(REQUIREMENT_TYPES, type_name) else {
        let expected: Vec<&str> = REQUIREMENT_TYPES.iter().map(|(name, _, _)| *name).collect();
        return fail(
            FallbackReason::InvalidValue,
            format!(
                "requirement for `{path}`: unknown type `{type_name}` (expected one of {})",
                expected.join(", ")
            ),
        );
    };
    builder.require(type_since, || format!("requirement type `{type_name}`"));
    let config = match requirement.get("config") {
        None => None,
        Some(JsonValue::String(config)) => Some(config.as_str()),
        Some(other) => {
            return fail(
                FallbackReason::InvalidValue,
                format!(
                    "requirement `config` for `{path}` must be a string, got {}",
                    json_kind(other)
                ),
            );
        }
    };
    match (requirement_type, config) {
        (RequirementType::Present, None) => Ok(Requirement::Present),
        (RequirementType::Present, Some(_)) => fail(
            FallbackReason::InvalidValue,
            format!("requirement for `{path}`: `Present` takes no `config`"),
        ),
        (RequirementType::ExactValue, Some(expected)) => Ok(Requirement::ExactValue(
            builder.add_literal(expected.as_bytes())?,
        )),
        (RequirementType::RegexMatch, Some(pattern)) => Ok(Requirement::RegexMatch(
            compile_full_match(pattern, "config", builder)?,
        )),
        (_, None) => fail(
            FallbackReason::Malformed,
            format!("requirement for `{path}`: `{type_name}` needs a `config`"),
        ),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RawKind {
    String,
    EscapedString,
    Other,
}

/// Where a field's raw JSON sits in `param`.
#[derive(Debug, Clone, Copy)]
struct RawField {
    start: usize,
    end: usize,
    kind: RawKind,
}

type Found = [Option<RawField>; MAX_FIELDS];

/// Records the fields `node` names in the JSON object `text`, which starts at `base` in `param`.
fn collect(
    text: &[u8],
    base: usize,
    node: &PathNode,
    found: &mut Found,
) -> Result<(), serde_json::Error> {
    let mut deserializer = serde_json::Deserializer::from_slice(text);
    deserializer.deserialize_map(ObjectVisitor {
        text,
        base,
        node,
        found,
    })?;
    deserializer.end()
}

struct ObjectVisitor<'de, 'a> {
    text: &'de [u8],
    base: usize,
    node: &'a PathNode,
    found: &'a mut Found,
}

impl<'de> Visitor<'de> for ObjectVisitor<'de, '_> {
    type Value = ();

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str("a JSON object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        while let Some(child) = map.next_key_seed(KeySeed(self.node))? {
            let Some(child) = child else {
                map.next_value::<IgnoredAny>()?;
                continue;
            };
            let raw: &'de RawValue = map.next_value()?;
            let raw = raw.get().as_bytes();
            let start = self.base + offset_in(self.text, raw);
            if let Some(slot) = child.field.and_then(|field| self.found.get_mut(field))
                && slot.is_none()
            {
                *slot = Some(RawField {
                    start,
                    end: start + raw.len(),
                    kind: raw_kind(raw),
                });
            }
            if !child.children.is_empty() {
                // A value that isn't an object only leaves the fields below it missing.
                let _ = collect(raw, start, child, self.found);
            }
        }
        Ok(())
    }
}

/// Resolves a key to the child node it leads to, if any path goes through it.
struct KeySeed<'a>(&'a PathNode);

impl<'de, 'a> DeserializeSeed<'de> for KeySeed<'a> {
    type Value = Option<&'a PathNode>;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_str(self)
    }
}

impl<'de, 'a> Visitor<'de> for KeySeed<'a> {
    type Value = Option<&'a PathNode>;

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str("an object key")
    }

    fn visit_str<E>(self, key: &str) -> Result<Self::Value, E> {
        Ok(self.0.child(key))
    }
}

/// `inner` is a sub-slice of `outer`, as serde_json borrows raw values from its input.
fn offset_in(outer: &[u8], inner: &[u8]) -> usize {
    (inner.as_ptr() as usize).saturating_sub(outer.as_ptr() as usize)
}

fn raw_kind(raw: &[u8]) -> RawKind {
    match raw.first() {
        Some(b'"') if raw.contains(&b'\\') => RawKind::EscapedString,
        Some(b'"') => RawKind::String,
        _ => RawKind::Other,
    }
}

/// A field's value: a string's text, or the raw JSON of anything else.
fn resolve(frame: &mut Frame<'_>, param: Span, raw: RawField) -> Result<Span, Failure> {
    let narrow = |start: usize, end: usize| {
        param
            .narrow(start, end)
            .ok_or(Failure::Frame(FrameFailure::DanglingReference))
    };
    match raw.kind {
        RawKind::Other => narrow(raw.start, raw.end),
        RawKind::String => narrow(raw.start + 1, raw.end.saturating_sub(1)),
        RawKind::EscapedString => {
            let raw_span = narrow(raw.start, raw.end)?;
            let text: String =
                serde_json::from_slice(frame.bytes(raw_span)?).map_err(|_| Failure::NotAnObject)?;
            Ok(frame.write_scratch(None, text.len(), |_, out| {
                out.get_mut(..text.len())
                    .ok_or(FrameFailure::DanglingReference)?
                    .copy_from_slice(text.as_bytes());
                Ok::<usize, Failure>(text.len())
            })?)
        }
    }
}

#[cfg(test)]
mod test {
    use crate::secondary_validation::chained_step::ChainOutcome;
    use crate::secondary_validation::chained_step::compile::FallbackReason;
    use crate::secondary_validation::chained_step::test::{
        assert_fallback, chain, check, evaluates_to, step,
    };
    use serde_json::{Value as JsonValue, json};

    fn require(requirements: JsonValue) -> JsonValue {
        chain(vec![check(
            "JSONParse",
            json!({"param": "$GLOBAL_MATCH", "require": requirements}),
        )])
    }

    fn present() -> JsonValue {
        json!({"type": "Present"})
    }

    /// Captures `path` and compares it with `expected`, so one chain checks the extracted value.
    fn captured_equals(path: &str, expected: &str) -> JsonValue {
        chain(vec![
            json!({"name": "parse", "op": "JSONParse", "input": {"param": "$GLOBAL_MATCH"},
                   "captures": {"field": path}}),
            check(
                "Compare",
                json!({"a": "$field", "b": expected, "operator": "="}),
            ),
        ])
    }

    #[test]
    fn present_requires_the_field() {
        let config = require(json!({"k": present(), "n": present()}));
        evaluates_to(&config, r#"{"k":"x","n":1}"#, ChainOutcome::Valid);
        evaluates_to(&config, r#"{"k":"x"}"#, ChainOutcome::Invalid);
    }

    #[test]
    fn param_must_be_a_json_object() {
        let config = chain(vec![check("JSONParse", json!({"param": "$GLOBAL_MATCH"}))]);
        evaluates_to(&config, r#"{"a":[1,{"b":null}]}"#, ChainOutcome::Valid);
        for invalid in [
            r#"["a"]"#,
            r#""a""#,
            r#"{"a":1"#,
            r#"{"a":1} x"#,
            "",
            "{'a':1}",
        ] {
            evaluates_to(&config, invalid, ChainOutcome::Invalid);
        }
    }

    #[test]
    fn exact_value_compares_string_text_and_raw_json() {
        let config = require(json!({
            "s": {"type": "ExactValue", "config": "xy"},
            "n": {"type": "ExactValue", "config": "7"},
        }));
        evaluates_to(&config, r#"{"s":"xy","n":7}"#, ChainOutcome::Valid);
        evaluates_to(&config, r#"{"s":"xy","n":7}"#, ChainOutcome::Valid);
        evaluates_to(&config, r#"{"s":"xz","n":7}"#, ChainOutcome::Invalid);
        evaluates_to(&config, r#"{"s":"xy","n":8}"#, ChainOutcome::Invalid);
    }

    #[test]
    fn regex_match_requirement_is_a_full_match() {
        let config = require(json!({"org": {"type": "RegexMatch", "config": "[a-z]+"}}));
        evaluates_to(&config, r#"{"org":"foo"}"#, ChainOutcome::Valid);
        evaluates_to(&config, r#"{"org":"foo1"}"#, ChainOutcome::Invalid);
    }

    #[test]
    fn pointers_descend_through_objects() {
        let config = require(json!({"/m/r": present(), "/a~1b/c~0": present()}));
        evaluates_to(
            &config,
            r#"{"m":{"r":1},"a/b":{"c~":2}}"#,
            ChainOutcome::Valid,
        );
        evaluates_to(
            &config,
            r#"{"m":[{"r":1}],"a/b":{"c~":2}}"#,
            ChainOutcome::Invalid,
        );
    }

    #[test]
    fn captures_give_string_text_or_raw_json() {
        evaluates_to(
            &captured_equals("org", "foo"),
            r#"{"org":"foo"}"#,
            ChainOutcome::Valid,
        );
        evaluates_to(
            &captured_equals("/m", r#"{"r":1}"#),
            r#"{"m":{"r":1}}"#,
            ChainOutcome::Valid,
        );
        evaluates_to(
            &captured_equals("org", "foo"),
            r#"{"other":"foo"}"#,
            ChainOutcome::Invalid,
        );
    }

    #[test]
    fn captured_fields_feed_a_checksum() {
        // crc32("foo") = 8c736521: the payload carries its own checksum in another field.
        let config = chain(vec![
            json!({"name": "parse", "op": "JSONParse", "input": {"param": "$GLOBAL_MATCH"},
                   "captures": {"body": "body", "crc": "crc"}}),
            check(
                "VerifyChecksum",
                json!({"payload": "$body", "embedded": "$crc", "alg": "crc32", "scheme": "hex"}),
            ),
        ]);
        evaluates_to(
            &config,
            r#"{"body":"foo","crc":"8c736521"}"#,
            ChainOutcome::Valid,
        );
        evaluates_to(
            &config,
            r#"{"body":"fop","crc":"8c736521"}"#,
            ChainOutcome::Invalid,
        );
    }

    #[test]
    fn the_first_of_duplicate_keys_counts() {
        evaluates_to(
            &captured_equals("k", "a"),
            r#"{"k":"a","k":"b"}"#,
            ChainOutcome::Valid,
        );
    }

    #[test]
    fn invalid_configs_fall_back() {
        let too_many: serde_json::Map<String, JsonValue> = (0..17)
            .map(|index| (format!("k{index}"), present()))
            .collect();
        for (requirements, reason) in [
            (
                json!({"k": {"type": "NotExpired"}}),
                FallbackReason::InvalidValue,
            ),
            (
                json!({"k": {"type": "Present", "config": "x"}}),
                FallbackReason::InvalidValue,
            ),
            (
                json!({"k": {"type": "ExactValue"}}),
                FallbackReason::Malformed,
            ),
            (
                json!({"k": {"type": "Present", "x": 1}}),
                FallbackReason::UnknownField,
            ),
            (json!({"k": "Present"}), FallbackReason::InvalidValue),
            (json!({"/a~2": present()}), FallbackReason::InvalidValue),
            (
                json!({"k": {"type": "RegexMatch", "config": "("}}),
                FallbackReason::InvalidValue,
            ),
            (JsonValue::Object(too_many), FallbackReason::LimitExceeded),
            (json!(["k"]), FallbackReason::InvalidValue),
        ] {
            assert_fallback(&require(requirements), reason);
        }
    }

    #[test]
    fn json_parse_has_no_output() {
        assert_fallback(
            &chain(vec![step(
                "JSONParse",
                json!({"param": "$GLOBAL_MATCH"}),
                json!("x"),
            )]),
            FallbackReason::Malformed,
        );
    }
}
