//! Fuzz target for `ChainedStepValidator`, shared by the AFL binary (`fuzz_chained_step`) and the
//! seeded run in `tests/chained_step_fuzz.rs`. The including crate root must also declare the
//! `chained_step_support` module (`benches/support/chained_step.rs`).
//!
//! The fuzz bytes are read as a stream of decisions rather than parsed as JSON, so AFL's byte
//! mutations change one choice at a time and most generated chains compile. That lets the
//! fuzzer reach the interpreter instead of stopping at config validation.
//!
//! Invariants:
//! - no config or input panics, whether strict validation, loading or evaluation;
//! - a rule whose `default_response` is valid always loads and its scanner always builds;
//! - a chain accepted by strict validation always loads as a validator;
//! - evaluating the same input twice gives the same answer, even with other inputs evaluated and
//!   the caches cleared in between, since scratch and regex caches are reused across calls;
//! - the parity chains agree with the hand-written GitHub and Atlassian validators.

use crate::chained_step_support::{ChecksumScheme, atlassian, chain_validator, github};
use dd_sds::{
    RegexRuleConfig, RootRuleConfig, Scanner, Validator, ValidatorConfig, clear_all_caches,
    validate_chain_strict,
};
use serde_json::{Map, Value as JsonValue, json};
use std::sync::{Arc, OnceLock};

pub fn fuzz_one(data: &[u8]) {
    let mut choices = Choices::new(data);
    match choices.below(4) {
        0 => differential(&mut choices, Reference::GitHub),
        1 => differential(&mut choices, Reference::Atlassian),
        _ => random_chain(&mut choices),
    }
}

/// Decisions read from the fuzz input. Once the input is exhausted every decision takes its
/// first option, so short inputs still produce small, valid chains.
pub struct Choices<'a> {
    bytes: &'a [u8],
}

impl<'a> Choices<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Self { bytes }
    }

    fn byte(&mut self) -> u8 {
        match self.bytes.split_first() {
            Some((&first, rest)) => {
                self.bytes = rest;
                first
            }
            None => 0,
        }
    }

    fn below(&mut self, bound: usize) -> usize {
        match bound {
            0 | 1 => 0,
            2..=256 => usize::from(self.byte()) % bound,
            _ => usize::from(u16::from_le_bytes([self.byte(), self.byte()])) % bound,
        }
    }

    fn one_in(&mut self, odds: usize) -> bool {
        self.below(odds) == odds - 1
    }

    fn pick<T: Copy>(&mut self, items: &[T]) -> T {
        items[self.below(items.len())]
    }

    fn int(&mut self, low: i64, high: i64) -> i64 {
        low + self.below((high - low + 1) as usize) as i64
    }

    fn text(&mut self, alphabet: &[char], max_len: usize) -> String {
        let len = self.below(max_len + 1);
        (0..len).map(|_| self.pick(alphabet)).collect()
    }
}

/// Mostly token characters, with a few non-ASCII ones so byte-level ops meet char boundaries.
const TOKEN_CHARS: &[char] = &[
    'a', 'b', 'f', 'x', 'z', 'A', 'F', 'Z', '0', '1', '9', '_', '=', '-', '+', '/', 'é', '日',
];

fn token(choices: &mut Choices) -> String {
    match choices.one_in(4) {
        true => json_token(choices),
        false => choices.text(TOKEN_CHARS, 48),
    }
}

const JSON_KEYS: &[&str] = &["k", "org", "m", "r", "a~b", "a/b"];
const JSON_SCALARS: &[&str] = &[
    "\"x\"",
    "\"x\\u0079\"",
    "7",
    "null",
    "true",
    "\"\"",
    "[1,2]",
];

/// Mostly well-formed JSON objects over a few keys, nested and with escapes, so JSONParse paths
/// and requirements meet both matching and non-matching documents. Some are cut short.
fn json_token(choices: &mut Choices) -> String {
    fn object(choices: &mut Choices, depth: usize) -> String {
        let members: Vec<String> = (0..choices.below(4))
            .map(|_| {
                let key = choices.pick(JSON_KEYS);
                let value = match depth < 3 && choices.one_in(3) {
                    true => object(choices, depth + 1),
                    false => choices.pick(JSON_SCALARS).to_string(),
                };
                format!("\"{key}\":{value}")
            })
            .collect();
        format!("{{{}}}", members.join(","))
    }
    let mut json = object(choices, 0);
    if choices.one_in(8) {
        json.truncate(choices.below(json.len() + 1));
    }
    json
}

const JSON_PATHS: &[&str] = &["k", "org", "/m/r", "/m", "/a~0b", "/a~1b", "missing"];

// ---- Random chains ----

const SEPARATORS: &[&str] = &["_", "-", "=", "aa", "ab", "__"];
const CHARSETS: &[&str] = &["a-z", "A-Za-z0-9", "0-9a-fA-F", "_=-", "A-Za-z0-9_=-"];
const SCHEMES: &[&str] = &[
    "hex",
    "base62",
    "base58",
    "bech32",
    "numeric",
    "raw",
    "base64",
    "base64url",
    "base64_nopad",
    "base64url_nopad",
];
/// `marvin32` needs a `seed` and the others reject one; sloppy steps get them mismatched.
fn insert_algorithm(choices: &mut Choices, input: &mut Map<String, JsonValue>, sloppy: bool) {
    let algorithm = choices.pick(&["crc32", "crc32c", "bech32", "bech32m", "marvin32"]);
    input.insert("alg".into(), json!(algorithm));
    if (algorithm == "marvin32") != (sloppy && choices.one_in(2)) {
        let seed = match choices.one_in(4) {
            true => json!(["SdsTest0", choices.pick(&["Default0", "Manage00", "short"])]),
            false => json!(choices.pick(&["Default0", "SdsTest0", "short"])),
        };
        input.insert("seed".into(), seed);
    }
}

const ALPHABETS: &[&str] = &[
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890.-_~",
    "0123456789abcdef",
    "abc",
];

/// `numeric` needs an `alphabet` and the others reject one; sloppy steps get them mismatched.
fn insert_scheme(
    choices: &mut Choices,
    input: &mut Map<String, JsonValue>,
    scheme: &str,
    sloppy: bool,
) {
    input.insert("scheme".into(), json!(scheme));
    if (scheme == "numeric") != (sloppy && choices.one_in(2)) {
        input.insert("alphabet".into(), json!(choices.pick(ALPHABETS)));
    }
}

fn is_numeric(scheme: &str) -> bool {
    matches!(scheme, "base62" | "base58" | "bech32" | "numeric")
}

const BYTE_SCHEMES: &[&str] = &[
    "hex",
    "base62",
    "base58",
    "base64",
    "base64url",
    "base64_nopad",
    "base64url_nopad",
];
/// Patterns paired with their named groups. None can match the empty string, which compile
/// rejects.
const PATTERNS: &[(&str, &[&str])] = &[
    ("(?<a>[a-z]+)(?<b>[0-9]+)", &["a", "b"]),
    ("[A-Za-z0-9_]+", &[]),
    ("(?<a>x)|(?<b>y)", &["a", "b"]),
    ("(?<a>[A-Za-z0-9_=-]+)(?<b>[0-9A-Fa-f]{8})", &["a", "b"]),
    ("(?<a>[a-z]*)_(?<b>.*)", &["a", "b"]),
];
/// Literals that are easy to confuse with references, plus plain data.
const LITERALS: &[&str] = &[
    "abc",
    "GLOBAL_MATCH",
    "$$x",
    "$",
    "",
    "deadbeef",
    "$undefined",
];

#[derive(Default)]
struct Scope {
    bytes: Vec<String>,
    ints: Vec<String>,
    defined: usize,
}

impl Scope {
    fn new() -> Self {
        Self {
            bytes: vec!["GLOBAL_MATCH".to_string()],
            ..Self::default()
        }
    }

    /// Names are defined even if the step later fails to compile: that only makes later
    /// references dangling, which is a case worth generating too.
    fn define(&mut self, int: bool) -> String {
        self.defined += 1;
        let name = format!("v{}", self.defined);
        match int {
            true => self.ints.push(name.clone()),
            false => self.bytes.push(name.clone()),
        }
        name
    }

    fn reference(&self, choices: &mut Choices, int: bool) -> JsonValue {
        let names = match int {
            true if !self.ints.is_empty() => &self.ints,
            _ => &self.bytes,
        };
        json!(format!("${}", names[choices.below(names.len())]))
    }
}

fn data_input(choices: &mut Choices, scope: &Scope, int: bool) -> JsonValue {
    match choices.one_in(8) {
        true => json!(choices.pick(LITERALS)),
        false => scope.reference(choices, int),
    }
}

fn slice_bound(choices: &mut Choices) -> String {
    match choices.one_in(4) {
        true => String::new(),
        false => choices.int(-12, 12).to_string(),
    }
}

/// Steps are valid by construction unless `sloppy`, which adds options whether or not they apply,
/// so both the interpreter and compile-time rejections get exercised.
fn random_step(choices: &mut Choices, scope: &mut Scope) -> JsonValue {
    let sloppy = choices.one_in(16);
    let mut input = Map::new();
    let mut step = Map::new();
    let op = match choices.below(11) {
        0 => {
            input.insert("param".into(), data_input(choices, scope, false));
            let slice = match sloppy && choices.one_in(2) {
                true => "[1]".to_string(),
                false => format!("[{}:{}]", slice_bound(choices), slice_bound(choices)),
            };
            input.insert("slice".into(), json!(slice));
            if choices.one_in(2) {
                step.insert("output".into(), json!(scope.define(false)));
            }
            "Extract"
        }
        1 => {
            input.insert("param".into(), data_input(choices, scope, false));
            input.insert("separator".into(), json!(choices.pick(SEPARATORS)));
            input.insert("occurrence".into(), json!(choices.int(-4, 4)));
            let parts: &[&str] = match choices.below(3) {
                _ if sloppy => &[],
                0 => &["before"],
                1 => &["after"],
                _ => &["before", "after"],
            };
            let output: Map<String, JsonValue> = parts
                .iter()
                .map(|&part| (part.to_string(), json!(scope.define(false))))
                .collect();
            step.insert("output".into(), JsonValue::Object(output));
            "Split"
        }
        2 => {
            input.insert("param".into(), data_input(choices, scope, false));
            input.insert("allowed".into(), json!(choices.pick(CHARSETS)));
            if choices.one_in(2) {
                input.insert("mode".into(), json!(choices.pick(&["all", "any_outside"])));
            }
            "Charset"
        }
        3 => {
            input.insert("param".into(), data_input(choices, scope, false));
            let (pattern, groups) = choices.pick(PATTERNS);
            input.insert("pattern".into(), json!(pattern));
            let not_match = choices.one_in(4);
            if not_match || choices.one_in(2) {
                let mode = if not_match { "not_match" } else { "match" };
                input.insert("mode".into(), json!(mode));
            }
            let mut captures = Map::new();
            for &group in groups {
                if (sloppy || !not_match) && choices.one_in(2) {
                    captures.insert(scope.define(false), json!(group));
                }
            }
            if !captures.is_empty() {
                step.insert("captures".into(), JsonValue::Object(captures));
            }
            "RegexMatch"
        }
        4 => {
            let mut template = String::new();
            for _ in 0..1 + choices.below(4) {
                match choices.below(3) {
                    0 => template.push_str(choices.pick(&["x", "_", "{{", "}}"])),
                    _ => {
                        let int = choices.one_in(4);
                        let reference = scope.reference(choices, int);
                        let name = reference.as_str().unwrap_or("$x").trim_start_matches('$');
                        template.push_str(&format!("{{{name}}}"));
                    }
                }
            }
            input.insert("template".into(), json!(template));
            step.insert("output".into(), json!(scope.define(false)));
            "Format"
        }
        5 => {
            input.insert("param".into(), data_input(choices, scope, false));
            insert_algorithm(choices, &mut input, sloppy);
            step.insert("output".into(), json!(scope.define(true)));
            "Checksum"
        }
        6 => {
            input.insert("payload".into(), data_input(choices, scope, false));
            input.insert("embedded".into(), data_input(choices, scope, false));
            insert_algorithm(choices, &mut input, sloppy);
            let scheme = choices.pick(SCHEMES);
            insert_scheme(choices, &mut input, scheme, sloppy);
            if (sloppy || !is_numeric(scheme)) && choices.one_in(2) {
                input.insert("endian".into(), json!(choices.pick(&["big", "little"])));
            }
            "VerifyChecksum"
        }
        7 => {
            let int = !scope.ints.is_empty() && choices.one_in(2);
            input.insert("param".into(), data_input(choices, scope, int));
            // `raw` and `bech32` have no byte form worth generating.
            let scheme = match int || sloppy {
                true => choices.pick(SCHEMES),
                false => choices.pick(BYTE_SCHEMES),
            };
            insert_scheme(choices, &mut input, scheme, sloppy);
            if (sloppy || scheme == "hex") && choices.one_in(2) {
                input.insert("case".into(), json!(choices.pick(&["lower", "upper"])));
            }
            if (sloppy || (int && (scheme == "hex" || is_numeric(scheme)))) && choices.one_in(2) {
                input.insert("width".into(), json!(choices.int(8, 12)));
            }
            if (sloppy || (int && !is_numeric(scheme))) && choices.one_in(2) {
                input.insert("endian".into(), json!(choices.pick(&["big", "little"])));
            }
            step.insert("output".into(), json!(scope.define(false)));
            "Encode"
        }
        8 => {
            input.insert("param".into(), data_input(choices, scope, false));
            let scheme = choices.pick(SCHEMES);
            insert_scheme(choices, &mut input, scheme, sloppy);
            let as_int = is_numeric(scheme) || scheme == "raw" || choices.one_in(2);
            if as_int || choices.one_in(2) {
                input.insert("as".into(), json!(if as_int { "int" } else { "bytes" }));
            }
            if (sloppy || (as_int && !is_numeric(scheme))) && choices.one_in(2) {
                input.insert("endian".into(), json!(choices.pick(&["big", "little"])));
            }
            if choices.one_in(4) {
                input.insert("on_failure".into(), json!(choices.pick(&["pass", "fail"])));
            }
            step.insert("output".into(), json!(scope.define(as_int)));
            "Decode"
        }
        9 => {
            input.insert("param".into(), data_input(choices, scope, false));
            let mut require = Map::new();
            for _ in 0..choices.below(3) {
                let requirement = match choices.below(3) {
                    0 => json!({"type": "Present"}),
                    1 => json!({"type": "ExactValue", "config": choices.pick(&["x", "xy", "7"])}),
                    _ => json!({"type": "RegexMatch", "config": choices.pick(&["[a-z]+", "x.*"])}),
                };
                require.insert(choices.pick(JSON_PATHS).to_string(), requirement);
            }
            if sloppy {
                require.insert("k".into(), json!({"type": "NotExpired"}));
            }
            if !require.is_empty() {
                input.insert("require".into(), JsonValue::Object(require));
            }
            let mut captures = Map::new();
            for _ in 0..choices.below(3) {
                captures.insert(scope.define(false), json!(choices.pick(JSON_PATHS)));
            }
            if !captures.is_empty() {
                step.insert("captures".into(), JsonValue::Object(captures));
            }
            "JSONParse"
        }
        _ => {
            let int = !scope.ints.is_empty() && choices.one_in(3);
            input.insert("a".into(), data_input(choices, scope, int));
            input.insert("b".into(), data_input(choices, scope, int));
            let operator = match int && !sloppy {
                true => choices.pick(&["=", "!="]),
                false => choices.pick(&["=", "!=", "=i"]),
            };
            input.insert("operator".into(), json!(operator));
            "Compare"
        }
    };
    step.insert("op".into(), json!(op));
    step.insert("input".into(), JsonValue::Object(input));
    if choices.one_in(8) {
        let on_failure = choices.pick(&["pass", "fail", "skip"]);
        if on_failure != "skip" || sloppy {
            step.insert("on_failure".into(), json!(on_failure));
        }
    }
    if sloppy && choices.one_in(2) {
        corrupt_step(choices, &mut step);
    }
    JsonValue::Object(step)
}

/// Config mistakes a rule author could make, so every fallback path is reached too.
fn corrupt_step(choices: &mut Choices, step: &mut Map<String, JsonValue>) {
    match choices.below(5) {
        0 => {
            step.insert("op".into(), json!("Teleport"));
        }
        1 => {
            step.insert("unknown".into(), json!(1));
        }
        2 => {
            step.insert("output".into(), json!("GLOBAL_MATCH"));
        }
        3 => {
            step.insert("input".into(), json!("x"));
        }
        _ => {
            step.remove("input");
        }
    }
}

fn random_chain(choices: &mut Choices) {
    let mut scope = Scope::new();
    let step_count = match choices.one_in(32) {
        true => choices.pick(&[0, 40]),
        false => 1 + choices.below(8),
    };
    let steps: Vec<JsonValue> = (0..step_count)
        .map(|_| random_step(choices, &mut scope))
        .collect();
    let version = match choices.one_in(8) {
        true => [json!(0), json!(2), json!("1")][choices.below(3)].clone(),
        false => json!(1),
    };
    let config = json!({"version": version, "steps": steps});
    let default_response = match choices.one_in(8) {
        true => choices.pick(&[None, Some("maybe")]),
        false => choices.pick(&[Some("pass"), Some("fail")]),
    };
    let mut validator = json!({"type": "ChainedStepValidator", "config": config});
    if let Some(default_response) = default_response {
        validator["default_response"] = json!(default_response);
    }

    let strictly_valid = validate_chain_strict(&config).is_ok();
    let loaded = serde_json::from_value::<ValidatorConfig>(validator.clone())
        .ok()
        .and_then(|validator| validator.compile());
    let has_valid_default = default_response != Some("maybe");
    if strictly_valid && default_response.is_some() && has_valid_default {
        assert!(
            loaded.is_some(),
            "strictly valid chain did not load: {config}"
        );
    }

    let tokens: Vec<String> = (0..1 + choices.below(6)).map(|_| token(choices)).collect();
    if let Some(validator) = &loaded {
        assert_deterministic(validator.as_ref(), &tokens, choices.one_in(4), &config);
    }
    if has_valid_default {
        scan_with_rule(validator, &tokens);
    }
}

fn assert_deterministic(
    validator: &dyn Validator,
    tokens: &[String],
    clear_caches: bool,
    config: &JsonValue,
) {
    let first: Vec<bool> = tokens.iter().map(|t| validator.is_valid_match(t)).collect();
    if clear_caches {
        clear_all_caches();
    }
    let second: Vec<bool> = tokens
        .iter()
        .rev()
        .map(|t| validator.is_valid_match(t))
        .collect();
    let second: Vec<bool> = second.into_iter().rev().collect();
    assert_eq!(
        first, second,
        "results changed between calls for {tokens:?}: {config}"
    );
}

/// Loads the chain the way production does: as part of a rule, inside a scanner.
fn scan_with_rule(validator: JsonValue, tokens: &[String]) {
    let rule: RootRuleConfig<RegexRuleConfig> = serde_json::from_value(json!({
        "pattern": "[A-Za-z0-9_=+/-]+",
        "match_action": {"type": "Redact", "replacement": "[REDACTED]"},
        "validator": validator,
    }))
    .unwrap_or_else(|error| panic!("rule with a valid default_response must parse: {error}"));
    let scanner = Scanner::builder(&[rule.into_dyn()])
        .build()
        .unwrap_or_else(|error| panic!("scanner must build whatever the chain: {error:?}"));
    let mut content = tokens.join(" ");
    scanner.scan(&mut content).expect("scan succeeds");
}

// ---- Differential ----

#[derive(Clone, Copy)]
enum Reference {
    GitHub,
    Atlassian,
}

struct DifferentialTarget {
    hand_written: Arc<dyn Validator>,
    chains: Vec<(&'static str, Arc<dyn Validator>)>,
}

/// Built once: loading the fixtures and compiling chains would otherwise dominate each run.
fn target(reference: Reference) -> &'static DifferentialTarget {
    static GITHUB: OnceLock<DifferentialTarget> = OnceLock::new();
    static ATLASSIAN: OnceLock<DifferentialTarget> = OnceLock::new();
    let build = |scheme: ChecksumScheme, regex_chain: JsonValue| DifferentialTarget {
        chains: vec![
            ("fixture chain", chain_validator(&scheme.chain_config)),
            ("RegexMatch chain", chain_validator(&regex_chain)),
        ],
        hand_written: scheme.hand_written,
    };
    match reference {
        Reference::GitHub => GITHUB.get_or_init(|| build(github(), github_regex_chain())),
        Reference::Atlassian => {
            ATLASSIAN.get_or_init(|| build(atlassian(), atlassian_regex_chain()))
        }
    }
}

/// The same schemes written with RegexMatch, the other way the parity chains can be expressed,
/// so captures and VerifyChecksum are compared too.
fn github_regex_chain() -> JsonValue {
    json!({"version": 1, "steps": [
        {"op": "Split", "input": {"param": "$GLOBAL_MATCH", "separator": "_", "occurrence": -1},
         "output": {"after": "last"}},
        {"op": "RegexMatch", "input": {"param": "$last",
         "pattern": "(?<body>[A-Za-z0-9]+)(?<checksum>[A-Za-z0-9]{6})"},
         "captures": {"body": "body", "checksum": "checksum"}},
        {"op": "VerifyChecksum", "input": {"payload": "$body", "embedded": "$checksum",
         "alg": "crc32", "scheme": "base62"}},
    ]})
}

fn atlassian_regex_chain() -> JsonValue {
    json!({"version": 1, "steps": [
        {"op": "RegexMatch", "input": {"param": "$GLOBAL_MATCH",
         "pattern": "(?<prefix>[A-Za-z0-9_=-]+)(?<suffix>[0-9A-Fa-f]{8})"},
         "captures": {"prefix": "prefix", "suffix": "suffix"}},
        {"op": "VerifyChecksum", "input": {"payload": "$prefix", "embedded": "$suffix",
         "alg": "crc32", "scheme": "hex"}},
    ]})
}

/// Random text rarely has a valid checksum, so half the inputs are well-formed tokens, some of
/// them then damaged by one edit.
fn differential_token(choices: &mut Choices, reference: Reference) -> String {
    let mut token = match (choices.one_in(2), reference) {
        (false, _) => return token(choices),
        (true, Reference::GitHub) => {
            let prefix = choices.pick(&["ghp", "gho", "x", "a_b", ""]);
            let body = choices.text(TOKEN_CHARS, 40);
            let checksum = base62::encode(crc32fast::hash(body.as_bytes()));
            format!("{prefix}_{body}{checksum:0>6}")
        }
        (true, Reference::Atlassian) => {
            let prefix = choices.text(TOKEN_CHARS, 40);
            let crc = crc32fast::hash(prefix.as_bytes());
            match choices.one_in(2) {
                true => format!("{prefix}{crc:08X}"),
                false => format!("{prefix}{crc:08x}"),
            }
        }
    };
    if choices.one_in(2) && !token.is_empty() {
        let position = choices.below(token.len());
        if token.is_char_boundary(position) {
            match choices.below(3) {
                0 => token.insert(position, choices.pick(TOKEN_CHARS)),
                1 => token.truncate(position),
                _ => token.push(choices.pick(TOKEN_CHARS)),
            }
        }
    }
    token
}

/// `AtlassianTokenChecksum` panics when its 8-byte suffix starts inside a multi-byte character
/// (a known bug, to be fixed separately), so those inputs are not compared.
fn reference_can_evaluate(reference: Reference, token: &str) -> bool {
    match reference {
        Reference::GitHub => true,
        Reference::Atlassian => token.len() < 9 || token.is_char_boundary(token.len() - 8),
    }
}

fn differential(choices: &mut Choices, reference: Reference) {
    let target = target(reference);
    for _ in 0..1 + choices.below(4) {
        let token = differential_token(choices, reference);
        if !reference_can_evaluate(reference, &token) {
            continue;
        }
        let expected = target.hand_written.is_valid_match(&token);
        for (name, chain) in &target.chains {
            assert_eq!(
                chain.is_valid_match(&token),
                expected,
                "{name} disagrees with the hand-written validator on {token:?}"
            );
        }
    }
}
