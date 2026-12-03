//! `ChainedStepValidator` against the hand-written validators it can replace. The release target
//! is at most 2x `AtlassianTokenChecksum` for the parity chains.

#[path = "support/chained_step.rs"]
mod chained_step;

use chained_step::{
    ChecksumScheme, atlassian, atlassian_regex_only_chain, chain_validator, github,
};
use criterion::{BenchmarkId, Criterion, Throughput};
use dd_sds::{
    MatchAction, RegexRuleConfig, RootRuleConfig, Scanner, SecondaryValidator, Validator,
    ValidatorConfig,
};
use std::hint::black_box;

fn run_all(validator: &dyn Validator, tokens: &[String]) -> usize {
    tokens
        .iter()
        .filter(|token| validator.is_valid_match(black_box(token)))
        .count()
}

fn bench_against_hand_written(c: &mut Criterion, name: &str, scheme: ChecksumScheme) {
    let chain = chain_validator(&scheme.chain_config);
    let mut group = c.benchmark_group(format!("chained_step/{name}"));
    group.throughput(Throughput::Elements(scheme.valid_tokens.len() as u64));
    for (validator_name, validator) in [("hand_written", &scheme.hand_written), ("chain", &chain)] {
        for (input_name, tokens, expected) in [
            ("valid", &scheme.valid_tokens, scheme.valid_tokens.len()),
            ("invalid", &scheme.invalid_tokens, 0),
        ] {
            assert_eq!(
                run_all(validator.as_ref(), tokens),
                expected,
                "{validator_name}"
            );
            group.bench_with_input(
                BenchmarkId::new(validator_name, input_name),
                tokens,
                |b, tokens| b.iter(|| run_all(validator.as_ref(), tokens)),
            );
        }
    }
    group.finish();
}

pub fn atlassian_parity(c: &mut Criterion) {
    bench_against_hand_written(c, "atlassian", atlassian());
}

pub fn github_parity(c: &mut Criterion) {
    bench_against_hand_written(c, "github", github());
}

/// RegexMatch is the most expensive op, so it gets its own baseline: the full Atlassian chain
/// minus this is the cost of everything else.
pub fn regex_match_baseline(c: &mut Criterion) {
    let scheme = atlassian();
    let regex_only = chain_validator(&atlassian_regex_only_chain());
    assert_eq!(
        run_all(regex_only.as_ref(), &scheme.valid_tokens),
        scheme.valid_tokens.len()
    );
    let mut group = c.benchmark_group("chained_step/regex_match");
    group.throughput(Throughput::Elements(scheme.valid_tokens.len() as u64));
    group.bench_function("atlassian_regex_only", |b| {
        b.iter(|| run_all(regex_only.as_ref(), &scheme.valid_tokens))
    });
    group.finish();
}

/// A whole scan where most matches fail the checksum, which is what production traffic looks
/// like: the validator runs on every regex match, so its cost is paid mostly on invalid tokens.
pub fn mostly_invalid_scan(c: &mut Criterion) {
    let scheme = atlassian();
    let content: String = scheme
        .invalid_tokens
        .iter()
        .enumerate()
        .map(|(index, invalid)| match index % 10 {
            0 => &scheme.valid_tokens[index],
            _ => invalid,
        })
        .fold(String::new(), |content, token| {
            content + "key=" + token + " "
        })
        .repeat(4);
    let expected_matches = 4 * scheme.valid_tokens.len().div_ceil(10);

    let validators = [
        ("no_validator", None),
        (
            "hand_written",
            Some(ValidatorConfig::from(
                SecondaryValidator::AtlassianTokenChecksum,
            )),
        ),
        (
            "chain",
            Some(
                serde_json::from_value(serde_json::json!({
                    "type": "ChainedStepValidator",
                    "default_response": "fail",
                    "config": scheme.chain_config,
                }))
                .expect("validator config"),
            ),
        ),
    ];
    let mut group = c.benchmark_group("chained_step/scan_mostly_invalid");
    for (name, validator) in validators {
        let has_validator = validator.is_some();
        let rule = RootRuleConfig::new(
            RegexRuleConfig::new("ATATT[A-Za-z0-9_=-]+")
                .with_validator_config(validator)
                .build(),
        )
        .match_action(MatchAction::None);
        let scanner = Scanner::builder(&[rule]).build().expect("scanner builds");
        let matches = scanner.scan(&mut content.clone()).expect("scan").len();
        if has_validator {
            assert_eq!(matches, expected_matches, "{name}");
        }
        group.bench_function(name, |b| {
            b.iter_batched_ref(
                || content.clone(),
                |event| scanner.scan(event).expect("scan"),
                criterion::BatchSize::SmallInput,
            )
        });
    }
    group.finish();
}

criterion::criterion_group!(
    benches,
    atlassian_parity,
    github_parity,
    regex_match_baseline,
    mostly_invalid_scan
);

criterion::criterion_main!(benches);
