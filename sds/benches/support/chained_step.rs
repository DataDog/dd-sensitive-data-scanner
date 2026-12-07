//! Shared by the chained-step benchmarks and the allocation test, so both measure the same chains
//! on the same inputs. The parity chains are read from the full-rule fixtures instead of being
//! copied, so a change to a shipped chain is benchmarked as soon as it lands.

#![allow(dead_code)]

use dd_sds::{DefaultResponse, Validator, ValidatorConfig};
use serde_json::{Value as JsonValue, json};
use std::sync::Arc;

const ATLASSIAN_FIXTURES: &str =
    include_str!("../../src/scanner/test/chained_rules/atlassian_token_checksum.json");
const GITHUB_FIXTURES: &str =
    include_str!("../../src/scanner/test/chained_rules/github_token_checksum.json");

pub const TOKENS_PER_SET: usize = 64;

pub struct ChecksumScheme {
    pub chain_config: JsonValue,
    pub hand_written: Arc<dyn Validator>,
    pub valid_tokens: Vec<String>,
    pub invalid_tokens: Vec<String>,
}

pub fn atlassian() -> ChecksumScheme {
    scheme_from_fixtures(ATLASSIAN_FIXTURES, atlassian_token)
}

pub fn github() -> ChecksumScheme {
    scheme_from_fixtures(GITHUB_FIXTURES, github_token)
}

fn scheme_from_fixtures(fixtures: &str, token: fn(&mut Lcg) -> String) -> ChecksumScheme {
    let fixtures: Vec<JsonValue> = serde_json::from_str(fixtures).expect("fixtures are JSON");
    let fixture = fixtures.first().expect("at least one fixture");
    let mut rng = Lcg(0x5EED);
    let valid_tokens: Vec<String> = (0..TOKENS_PER_SET).map(|_| token(&mut rng)).collect();
    let invalid_tokens = valid_tokens
        .iter()
        .map(|token| break_checksum(token))
        .collect();
    ChecksumScheme {
        chain_config: fixture["validator"]["config"].clone(),
        hand_written: compile(fixture["hand_written_validator"].clone()),
        valid_tokens,
        invalid_tokens,
    }
}

/// `default_response: fail` makes a chain that silently fell back to a constant reject every
/// valid token, which the callers assert against.
pub fn chain_validator(chain_config: &JsonValue) -> Arc<dyn Validator> {
    chain_validator_with_default(chain_config, DefaultResponse::Fail)
}

pub fn chain_validator_with_default(
    chain_config: &JsonValue,
    default_response: DefaultResponse,
) -> Arc<dyn Validator> {
    compile(json!({
        "type": "ChainedStepValidator",
        "default_response": default_response,
        "config": chain_config,
    }))
}

fn compile(validator: JsonValue) -> Arc<dyn Validator> {
    let config: ValidatorConfig = serde_json::from_value(validator).expect("validator config");
    config.compile().expect("validator compiles")
}

/// The Atlassian chain without its `VerifyChecksum`, to separate the regex cost from the rest.
pub fn atlassian_regex_only_chain() -> JsonValue {
    json!({"version": 1, "steps": [{
        "op": "RegexMatch",
        "input": {"param": "$GLOBAL_MATCH", "pattern": "(?<prefix>[A-Za-z0-9_=-]+)(?<suffix>[0-9A-Fa-f]{8})"},
        "captures": {"prefix": "prefix", "suffix": "suffix"},
    }]})
}

/// Uses every op, including the ones that write to scratch (Format, Encode, Decode), so the
/// allocation test covers each of them. It also defines more variables than a small inline
/// buffer would hold, which once made every call allocate. Tokens look like `tok_<payload>_<crc32 of payload, hex>`.
pub fn every_op_chain() -> JsonValue {
    json!({"version": 1, "steps": [
        {"op": "Split", "input": {"param": "$GLOBAL_MATCH", "separator": "_", "occurrence": -1},
         "output": {"before": "head", "after": "crc_hex"}},
        {"op": "Split", "input": {"param": "$head", "separator": "_", "occurrence": 0},
         "output": {"before": "prefix", "after": "payload"}},
        {"op": "Compare", "input": {"a": "$prefix", "b": "tok", "operator": "="}},
        {"op": "Charset", "input": {"param": "$payload", "allowed": "a-z"}},
        {"op": "Extract", "input": {"param": "$payload", "slice": "[0:4]"}, "output": "first"},
        {"op": "RegexMatch", "input": {"param": "$first", "pattern": "(?<letter>[a-z])[a-z]*"},
         "captures": {"letter": "letter"}},
        {"op": "Format", "input": {"template": "{prefix}{letter}{payload}"}, "output": "joined"},
        {"op": "Checksum", "input": {"param": "$payload", "alg": "crc32"}, "output": "crc"},
        {"op": "Checksum", "input": {"param": "$payload", "alg": "marvin32", "seed": "SdsTest0"},
         "output": "marvin"},
        {"op": "Encode", "input": {"param": "$crc", "scheme": "hex"}, "output": "crc_text"},
        {"op": "Compare", "input": {"a": "$crc_text", "b": "$crc_hex", "operator": "=i"}},
        {"op": "Decode", "input": {"param": "$crc_hex", "scheme": "hex", "as": "int"},
         "output": "decoded"},
        {"op": "Compare", "input": {"a": "$decoded", "b": "$crc", "operator": "="}},
        {"op": "VerifyChecksum", "input": {"payload": "$payload", "embedded": "$crc_hex",
         "alg": "crc32", "scheme": "hex"}},
        {"op": "Encode", "input": {"param": "$joined", "scheme": "base64"}, "output": "joined_b64"},
        {"op": "Decode", "input": {"param": "$joined_b64", "scheme": "base64"},
         "output": "joined_again"},
        {"op": "Compare", "input": {"a": "$joined_again", "b": "$joined", "operator": "="}},
    ]})
}

pub fn every_op_tokens() -> (Vec<String>, Vec<String>) {
    let mut rng = Lcg(0xA11C);
    let valid: Vec<String> = (0..TOKENS_PER_SET)
        .map(|_| {
            let payload_len = 4 + rng.below(40);
            let payload = rng.string(LOWERCASE, payload_len);
            format!("tok_{payload}_{:08x}", crc32fast::hash(payload.as_bytes()))
        })
        .collect();
    let invalid = valid.iter().map(|token| break_checksum(token)).collect();
    (valid, invalid)
}

/// A token whose payload is base64url JSON carrying its own checksum, as JSON-payload rules do:
/// `pre_<base64url of {"v":"1","org":<payload>,"crc":<crc32 of payload, hex>}>`.
pub fn json_payload_chain() -> JsonValue {
    json!({"version": 1, "steps": [
        {"op": "Split", "input": {"param": "$GLOBAL_MATCH", "separator": "_", "occurrence": -1},
         "output": {"after": "encoded"}},
        {"op": "Decode", "input": {"param": "$encoded", "scheme": "base64url_nopad"},
         "output": "payload"},
        {"op": "JSONParse", "input": {"param": "$payload", "require": {
            "v": {"type": "ExactValue", "config": "1"},
            "org": {"type": "RegexMatch", "config": "[a-z]+"},
            "crc": {"type": "Present"}}},
         "captures": {"org": "org", "crc": "crc"}},
        {"op": "VerifyChecksum", "input": {"payload": "$org", "embedded": "$crc",
         "alg": "crc32", "scheme": "hex"}},
    ]})
}

pub fn json_payload_tokens() -> (Vec<String>, Vec<String>) {
    use base64::Engine;
    let mut rng = Lcg(0x1500);
    let token = |org: &str, crc: u32| {
        let payload = format!(r#"{{"v":"1","org":"{org}","crc":"{crc:08x}"}}"#);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(payload);
        format!("pre_{encoded}")
    };
    let orgs: Vec<String> = (0..TOKENS_PER_SET)
        .map(|_| {
            let len = 3 + rng.below(20);
            rng.string(LOWERCASE, len)
        })
        .collect();
    let valid = orgs
        .iter()
        .map(|org| token(org, crc32fast::hash(org.as_bytes())))
        .collect();
    let invalid = orgs
        .iter()
        .map(|org| token(org, !crc32fast::hash(org.as_bytes())))
        .collect();
    (valid, invalid)
}

const LOWERCASE: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
const ALPHANUMERIC: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
const ATLASSIAN_BODY: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz-_";

/// Same shape as a real Atlassian API token: fixed prefix, 171-character body, `=`, CRC32 hex.
fn atlassian_token(rng: &mut Lcg) -> String {
    let prefix = format!("ATATT3xFfGF0{}=", rng.string(ATLASSIAN_BODY, 171));
    format!("{prefix}{:08X}", crc32fast::hash(prefix.as_bytes()))
}

/// Same shape as a real GitHub token: `ghp_`, 30-character body, 6-digit base62 CRC32.
fn github_token(rng: &mut Lcg) -> String {
    let body = rng.string(ALPHANUMERIC, 30);
    let checksum = base62::encode(crc32fast::hash(body.as_bytes()));
    format!("ghp_{body}{checksum:0>6}")
}

/// Changes one payload character, like a token the regex matches but whose checksum is wrong:
/// the common case in production, since most regex matches are not genuine tokens.
fn break_checksum(token: &str) -> String {
    let mut bytes = token.as_bytes().to_vec();
    let position = bytes.len() - 12;
    bytes[position] = if bytes[position] == b'a' { b'b' } else { b'a' };
    String::from_utf8(bytes).expect("ASCII token")
}

/// Deterministic, so every run measures the same inputs, without a new dependency.
struct Lcg(u64);

impl Lcg {
    fn below(&mut self, bound: usize) -> usize {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        ((self.0 >> 33) % bound as u64) as usize
    }

    fn string(&mut self, alphabet: &[u8], len: usize) -> String {
        (0..len)
            .map(|_| alphabet[self.below(alphabet.len())] as char)
            .collect()
    }
}
