//! Target-rule formats from the credential-rules survey, exercised with fake tokens that have the
//! same structure as the real ones. Each checksum is computed in the test with `crc32fast`, a
//! bitwise CRC-32C and the reference encoders (`base62`, `bitcoin`'s base58, `base64`, `format!`),
//! independently of the chain under test.

use super::{check, compiled, step};
use crate::secondary_validation::chained_step::ChainOutcome;
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use serde_json::{Value as JsonValue, json};

const FAKE_BODIES: [&str; 4] = [
    "abcdefghijklmnopqrstuvwxyz0123456789ABCD",
    "0000000000000000000000000000000000000000",
    "ZYXWVUTSRQPONMLKJIHGFEDCBAzyxwvutsrqponm",
    "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0",
];

fn crc(bytes: &str) -> u32 {
    crc32fast::hash(bytes.as_bytes())
}

/// Replaces the byte at `index` with a different alphanumeric byte.
fn flip(token: &str, index: usize) -> String {
    token
        .char_indices()
        .map(|(position, c)| match (position == index, c) {
            (true, 'a') => 'b',
            (true, _) => 'a',
            (false, c) => c,
        })
        .collect()
}

fn verify(payload: &str, embedded: &str, scheme: &str, endian: Option<&str>) -> JsonValue {
    let mut inputs =
        json!({"payload": payload, "embedded": embedded, "alg": "crc32", "scheme": scheme});
    if let (Some(endian), Some(inputs)) = (endian, inputs.as_object_mut()) {
        inputs.insert("endian".into(), json!(endian));
    }
    check("VerifyChecksum", inputs)
}

/// Each genuine token is valid; corrupting the payload at `corrupt_at`, corrupting the last
/// checksum character, or matching a value without the token's structure is negative.
fn assert_target(
    chain: &JsonValue,
    make_token: impl Fn(&str) -> String,
    corrupt_at: usize,
    unstructured: &str,
) {
    let chain = compiled(chain);
    for body in FAKE_BODIES {
        let token = make_token(body);
        assert_eq!(chain.evaluate(&token), ChainOutcome::Valid, "{token}");
        let corrupted = flip(&token, corrupt_at);
        assert_eq!(
            chain.evaluate(&corrupted),
            ChainOutcome::Invalid,
            "{corrupted}"
        );
        let bad_checksum = flip(&token, token.len() - 1);
        assert_eq!(
            chain.evaluate(&bad_checksum),
            ChainOutcome::Invalid,
            "{bad_checksum}"
        );
    }
    assert_eq!(
        chain.evaluate(unstructured),
        ChainOutcome::Invalid,
        "{unstructured}"
    );
}

/// bitrise-style: `bitpat_<body>_<6 base62>`, with the CRC32 over `bitpat_<body>` (the final `_`
/// excluded).
fn bitrise_style_chain() -> JsonValue {
    json!({"version": 1, "steps": [
        step("Split",
            json!({"param": "$GLOBAL_MATCH", "separator": "_", "occurrence": -1}),
            json!({"before": "payload", "after": "embedded"})),
        verify("$payload", "$embedded", "base62", None),
    ]})
}

fn bitrise_style_token(payload: &str, crc_input: &str) -> String {
    format!("{payload}_{:0>6}", base62::encode(crc(crc_input)))
}

#[test]
fn bitrise_style_token_is_verified() {
    assert_target(
        &bitrise_style_chain(),
        |body| {
            let payload = format!("bitpat_{body}");
            bitrise_style_token(&payload, &payload)
        },
        7,
        "nounderscore",
    );
}

#[test]
fn bitrise_style_crc_over_the_final_underscore_is_rejected() {
    let chain = compiled(&bitrise_style_chain());
    for body in FAKE_BODIES {
        let payload = format!("bitpat_{body}");
        let token = bitrise_style_token(&payload, &format!("{payload}_"));
        assert_eq!(chain.evaluate(&token), ChainOutcome::Invalid, "{token}");
    }
}

/// zuplo-style: `<prefix>_<hex body>_<hex CRC32 of the body>`, in either case.
fn zuplo_style_chain() -> JsonValue {
    json!({"version": 1, "steps": [
        step("Split",
            json!({"param": "$GLOBAL_MATCH", "separator": "_", "occurrence": -1}),
            json!({"before": "head", "after": "embedded"})),
        step("Split",
            json!({"param": "$head", "separator": "_", "occurrence": 0}),
            json!({"after": "body"})),
        verify("$body", "$embedded", "hex", None),
    ]})
}

#[test]
fn zuplo_style_token() {
    assert_target(
        &zuplo_style_chain(),
        |body| format!("fkzp_{body}_{:08x}", crc(body)),
        7,
        "nounderscore",
    );
}

#[test]
fn zuplo_style_upper_case_checksum_is_accepted() {
    let chain = compiled(&zuplo_style_chain());
    for body in FAKE_BODIES {
        let token = format!("fkzp_{body}_{:08X}", crc(body));
        assert_eq!(chain.evaluate(&token), ChainOutcome::Valid, "{token}");
    }
}

/// grafana-style: CRC32 over prefix + body, appended as little-endian hex.
fn grafana_style_chain() -> JsonValue {
    json!({"version": 1, "steps": [
        step("Split",
            json!({"param": "$GLOBAL_MATCH", "separator": "_", "occurrence": -1}),
            json!({"before": "payload", "after": "embedded"})),
        verify("$payload", "$embedded", "hex", Some("little")),
    ]})
}

#[test]
fn grafana_style_token() {
    let make_token = |body: &str| {
        let payload = format!("fkgs_{body}");
        format!("{payload}_{:08x}", crc(&payload).swap_bytes())
    };
    assert_target(&grafana_style_chain(), make_token, 7, "nounderscore");
}

/// confluent-style: CRC32 over bytes [4:58], appended as base64 (no padding) of its little-endian
/// bytes.
fn confluent_style_chain() -> JsonValue {
    json!({"version": 1, "steps": [
        step("Extract", json!({"param": "$GLOBAL_MATCH", "slice": "[4:58]"}), json!("payload")),
        step("Extract", json!({"param": "$GLOBAL_MATCH", "slice": "[58:]"}), json!("embedded")),
        verify("$payload", "$embedded", "base64_nopad", Some("little")),
    ]})
}

fn make_confluent_style_token(body: &str) -> String {
    // 4-byte header + 54-byte payload + 6 base64 characters.
    let payload: String = body.chars().chain(body.chars().take(14)).collect();
    format!(
        "FKCF{payload}{}",
        STANDARD_NO_PAD.encode(crc(&payload).to_le_bytes())
    )
}

#[test]
fn confluent_style_token() {
    assert_target(
        &confluent_style_chain(),
        make_confluent_style_token,
        10,
        "FKCF",
    );
}

/// Bitwise, so it is independent of the engine's table-driven CRC-32C.
fn crc32c_reference(bytes: &[u8]) -> u32 {
    !bytes.iter().fold(!0u32, |mut crc, &byte| {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = if crc & 1 == 1 {
                (crc >> 1) ^ 0x82F6_3B78
            } else {
                crc >> 1
            };
        }
        crc
    })
}

/// The 6-digit base58 value of a 32-bit checksum. The Bitcoin encoder writes leading zero bytes as
/// `1`, the zero digit, so the value is unchanged; padding with `1` keeps it unchanged too.
fn base58_digits(value: u32) -> String {
    format!("{:1>6}", bitcoin::base58::encode(&value.to_be_bytes()))
}

/// A token ending in the CRC-32C of everything before it, written as 6 base58 digits.
fn crc32c_base58_trailer_chain() -> JsonValue {
    json!({"version": 1, "steps": [
        step("Extract", json!({"param": "$GLOBAL_MATCH", "slice": "[:-6]"}), json!("payload")),
        step("Extract", json!({"param": "$GLOBAL_MATCH", "slice": "[-6:]"}), json!("embedded")),
        check("VerifyChecksum", json!({
            "payload": "$payload", "embedded": "$embedded", "alg": "crc32c", "scheme": "base58"})),
    ]})
}

#[test]
fn crc32c_base58_trailer_token() {
    assert_target(
        &crc32c_base58_trailer_chain(),
        |body| {
            let payload = format!("fk_{body}");
            let checksum = base58_digits(crc32c_reference(payload.as_bytes()));
            format!("{payload}{checksum}")
        },
        5,
        "abc",
    );
}

fn assert_json_token(
    chain: &JsonValue,
    make_token: impl Fn(&str) -> String,
    cases: &[(&str, ChainOutcome)],
) {
    let chain = compiled(chain);
    for &(json, expected) in cases {
        let token = make_token(json);
        assert_eq!(chain.evaluate(&token), expected, "{json} as {token}");
    }
}

/// `fk_<base64 JSON object>`, which must hold `a`, `b` and the nested `/c/d`.
fn prefixed_json_chain() -> JsonValue {
    json!({"version": 1, "steps": [
        step("Extract", json!({"param": "$GLOBAL_MATCH", "slice": "[3:]"}), json!("encoded")),
        step("Decode", json!({"param": "$encoded", "scheme": "base64"}), json!("payload")),
        check("JSONParse", json!({"param": "$payload", "require": {
            "a": {"type": "Present"}, "b": {"type": "Present"}, "/c/d": {"type": "Present"}}})),
    ]})
}

#[test]
fn prefixed_json_token() {
    assert_json_token(
        &prefixed_json_chain(),
        |json| format!("fk_{}", STANDARD.encode(json)),
        &[
            (r#"{"a":"x","b":1,"c":{"d":true}}"#, ChainOutcome::Valid),
            (
                r#"{"c":{"d":null},"b":1,"e":[],"a":"x"}"#,
                ChainOutcome::Valid,
            ),
            (r#"{"a":"x","b":1}"#, ChainOutcome::Invalid),
            (r#"{"a":"x","b":1,"c":"d"}"#, ChainOutcome::Invalid),
            ("a=x;b=1", ChainOutcome::Invalid),
        ],
    );
    assert_eq!(
        compiled(&prefixed_json_chain()).evaluate("fk_not*base64"),
        ChainOutcome::Invalid
    );
}

/// `fk.<base64url JSON, no padding>.<signature>`, whose `a` must be lowercase letters.
fn dotted_json_segment_chain() -> JsonValue {
    json!({"version": 1, "steps": [
        step("Split", json!({"param": "$GLOBAL_MATCH", "separator": ".", "occurrence": 0}),
            json!({"after": "rest"})),
        step("Split", json!({"param": "$rest", "separator": ".", "occurrence": 0}),
            json!({"before": "encoded"})),
        step("Decode", json!({"param": "$encoded", "scheme": "base64url_nopad"}), json!("payload")),
        check("JSONParse", json!({"param": "$payload", "require": {
            "a": {"type": "RegexMatch", "config": "[a-z]+"}}})),
    ]})
}

#[test]
fn dotted_json_segment_token() {
    assert_json_token(
        &dotted_json_segment_chain(),
        |json| format!("fk.{}.sig", URL_SAFE_NO_PAD.encode(json)),
        &[
            (r#"{"a":"xyz"}"#, ChainOutcome::Valid),
            (r#"{"b":1,"a":"x"}"#, ChainOutcome::Valid),
            (r#"{"a":"xy1"}"#, ChainOutcome::Invalid),
            (r#"{"b":"xyz"}"#, ChainOutcome::Invalid),
        ],
    );
}

/// A whole token checked against a few corruptions, made with `corrupt`: a changed checksum
/// character, a changed payload character, and an unstructured value.
fn assert_fixed_token(
    chain: &JsonValue,
    token: &str,
    corrupt: impl Fn(&str, usize) -> String,
    corrupt_at: usize,
    unstructured: &str,
) {
    let chain = compiled(chain);
    assert_eq!(chain.evaluate(token), ChainOutcome::Valid, "{token}");
    for index in [token.len() - 1, corrupt_at] {
        let corrupted = corrupt(token, index);
        assert_eq!(
            chain.evaluate(&corrupted),
            ChainOutcome::Invalid,
            "{corrupted}"
        );
    }
    assert_eq!(
        chain.evaluate(unstructured),
        ChainOutcome::Invalid,
        "{unstructured}"
    );
}

/// An uppercase bech32 key, its checksum computed and decoded in separate steps. Generated with
/// a Python bech32 encoder for a fake human-readable part.
const FAKE_BECH32_KEY: &str =
    "FAKE-SECRET-KEY-15FERYXHRDZ9M6Y09MR8WRERWZGJ6F8NTXVHXYRDLM5AAHN0T09NL9XGUET";

#[test]
fn bech32_key_checked_with_separate_steps() {
    let chain = json!({"version": 1, "steps": [
        step("Extract", json!({"param": "$GLOBAL_MATCH", "slice": "[:-6]"}), json!("payload")),
        step("Extract", json!({"param": "$GLOBAL_MATCH", "slice": "[-6:]"}), json!("embedded")),
        step("Checksum", json!({"param": "$payload", "alg": "bech32"}), json!("computed")),
        step("Decode", json!({"param": "$embedded", "scheme": "bech32", "as": "int"}),
            json!("embedded_value")),
        check("Compare", json!({"a": "$computed", "b": "$embedded_value", "operator": "="})),
    ]});
    // Stays uppercase and in the bech32 alphabet, so only the checksum can reject it.
    let corrupt = |token: &str, index: usize| -> String {
        token
            .char_indices()
            .map(|(position, c)| match (position == index, c) {
                (true, 'Q') => 'P',
                (true, _) => 'Q',
                (false, c) => c,
            })
            .collect()
    };
    assert_fixed_token(&chain, FAKE_BECH32_KEY, corrupt, 20, "NOSEPARATOR");
}

/// Marvin32 vectors generated with a Python port of Microsoft's reference (checked against its
/// published vectors) and the fake seed `SdsTest0`. This one is the base64 of 29 random bytes
/// followed by the little-endian Marvin32 of those bytes.
const FAKE_MARVIN_TRAILER_KEY: &str = "Rx2qspkuVp8AaTJ4r8GHJQ0lZsqnZ18hbmawL4ROaVGD";

#[test]
fn marvin32_trailer_in_decoded_bytes() {
    let chain = json!({"version": 1, "steps": [
        step("Decode", json!({"param": "$GLOBAL_MATCH", "scheme": "base64"}), json!("decoded")),
        step("Extract", json!({"param": "$decoded", "slice": "[:-4]"}), json!("payload")),
        step("Extract", json!({"param": "$decoded", "slice": "[-4:]"}), json!("embedded")),
        step("Checksum", json!({"param": "$payload", "alg": "marvin32", "seed": "SdsTest0"}),
            json!("computed")),
        step("Encode", json!({"param": "$computed", "scheme": "hex", "endian": "little"}),
            json!("computed_hex")),
        step("Encode", json!({"param": "$embedded", "scheme": "hex"}), json!("embedded_hex")),
        check("Compare", json!({"a": "$computed_hex", "b": "$embedded_hex", "operator": "="})),
    ]});
    assert_fixed_token(&chain, FAKE_MARVIN_TRAILER_KEY, flip, 5, "not*base64");
}

/// The base64 of 60 random bytes, then the base64 of the first 3 bytes of their little-endian
/// Marvin32 (seed `SdsTest0`).
const FAKE_MARVIN_SEGMENT_KEY: &str =
    "n4xCIozlpUCRFbsb7WfUXUw01XYnAiDN9EuGbOyrZCGTZl0beUS7fLkK3YsNjnv73efd6f+79s8p+p3ZIHu5";

#[test]
fn marvin32_of_a_leading_segment() {
    let chain = json!({"version": 1, "steps": [
        step("Extract", json!({"param": "$GLOBAL_MATCH", "slice": "[:80]"}), json!("encoded")),
        step("Extract", json!({"param": "$GLOBAL_MATCH", "slice": "[80:]"}), json!("embedded")),
        step("Decode", json!({"param": "$encoded", "scheme": "base64"}), json!("payload")),
        step("Checksum", json!({"param": "$payload", "alg": "marvin32", "seed": "SdsTest0"}),
            json!("computed")),
        step("Encode", json!({"param": "$computed", "scheme": "base64_nopad", "endian": "little"}),
            json!("computed_base64")),
        step("Extract", json!({"param": "$computed_base64", "slice": "[:4]"}),
            json!("computed_prefix")),
        check("Compare", json!({"a": "$computed_prefix", "b": "$embedded", "operator": "="})),
    ]});
    assert_fixed_token(&chain, FAKE_MARVIN_SEGMENT_KEY, flip, 10, "short");
}
