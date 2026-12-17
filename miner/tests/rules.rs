//! Rules: every pattern kind matches what it should, impossible rules are refused before any
//! search, and the estimated probability agrees with the frequency on random addresses.
//! Random payloads come from the OS; they are hash-like values, not keys.
// Sample counts and hit ratios are statistics for a test: float/integer casts are the point;
// the refusal table is one long list on purpose.
#![allow(
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    clippy::cast_precision_loss,
    clippy::cast_sign_loss,
    clippy::too_many_lines,
    clippy::needless_pass_by_value
)]

use k256::elliptic_curve::Field;
use k256::elliptic_curve::ops::MulByGenerator;
use k256::{FieldElement, ProjectivePoint, Scalar};
use proptest::prelude::*;
use vanity_miner::format::{self, Format};
use vanity_miner::pattern::{PatternSpec, Rule, RuleSpec};
use vanity_miner::walk::{self, Point};

fn rule(format: Format, case_sensitive: bool, patterns: Vec<PatternSpec>) -> Result<Rule, String> {
    Rule::new(format, case_sensitive, &patterns).map_err(|error| error.to_string())
}

fn payload_len(format: Format) -> usize {
    match format {
        Format::BtcP2tr | Format::Sol | Format::Tor => 32,
        Format::Xmr => 64,
        _ => 20,
    }
}

fn random_address(format: Format) -> (Vec<u8>, String) {
    let mut payload = vec![0u8; payload_len(format)];
    getrandom::fill(&mut payload).unwrap();
    let address = format::encode(format, &payload).unwrap();
    (payload, address)
}

#[test]
fn endomorphism_constants() {
    // λ³ = 1 and β³ = 1, λ ≠ 1, β ≠ 1: a damaged constant would otherwise fall back to zero.
    let lambda = walk::lambda();
    assert_ne!(lambda, Scalar::ONE);
    assert_eq!(lambda * lambda * lambda, Scalar::ONE);
    let beta = walk::beta();
    assert_ne!(beta.normalize(), FieldElement::ONE);
    assert_eq!((beta * beta * beta).normalize(), FieldElement::ONE);
    // And they belong together: λ·G = (β·x(G), y(G)).
    let g = Point::from_projective(&ProjectivePoint::GENERATOR).unwrap();
    let lambda_g = Point::from_projective(&ProjectivePoint::mul_by_generator(&lambda)).unwrap();
    assert_eq!((g.x * beta).normalize(), lambda_g.x.normalize());
    assert_eq!(g.y.normalize(), lambda_g.y.normalize());
    assert!(!bool::from(Scalar::random(&mut rand_core::OsRng).is_zero()));
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(300))]

    /// Patterns cut from a real address match it, and the payload filter lets it through.
    #[test]
    fn cut_patterns_match_their_address(
        format in prop::sample::select(Format::ALL.to_vec()),
        start in 0usize..20,
        length in 1usize..5,
        case_sensitive in any::<bool>(),
    ) {
        let (payload, address) = random_address(format);
        let fixed = format.fixed_prefix().len();
        let body = &address[fixed..];
        let start = start.min(body.len() - length);
        let suffix = &address[address.len() - length..];
        let middle = &body[start..start + length];
        let prefix = &address[..fixed + length];
        let specs = [
            PatternSpec::Prefix { text: prefix.into() },
            PatternSpec::Suffix { text: suffix.into() },
            PatternSpec::Contains { text: middle.into() },
            PatternSpec::PrefixSuffix { prefix: prefix.into(), suffix: suffix.into() },
            PatternSpec::Regex { pattern: format!("{}$", regex::escape(suffix)) },
        ];
        for spec in specs {
            if format == Format::Xmr && !matches!(spec, PatternSpec::Prefix { .. }) {
                // Monero is searched by its start only.
                prop_assert!(rule(format, case_sensitive, vec![spec.clone()]).is_err());
                continue;
            }
            let parsed = rule(format, case_sensitive, vec![spec.clone()]).unwrap();
            prop_assert!(parsed.matches(&address), "{spec:?} {address}");
            prop_assert!(parsed.quick(&payload), "filter dropped {spec:?} {address}");
            let other = if case_sensitive { address.clone() } else { address.to_ascii_uppercase() };
            if !case_sensitive && format != Format::Eth {
                // Base58 and bech32 texts in another case match only when case is ignored.
                prop_assert!(parsed.matches(&other) || other == address);
            }
        }
    }
}

#[test]
fn repeat_and_hex_classes() {
    let repeat = rule(
        Format::Eth,
        false,
        vec![PatternSpec::Repeat {
            count: 4,
            character: None,
        }],
    )
    .unwrap();
    assert!(repeat.matches("0x12aaaa00000000000000000000000000000000ff"));
    assert!(!repeat.matches("0x12aaa0b1c2d3e4f5061728394a5b6c7d8e9f0a1b"));
    let sevens = rule(
        Format::Tron,
        true,
        vec![PatternSpec::Repeat {
            count: 3,
            character: Some('7'),
        }],
    )
    .unwrap();
    assert!(sevens.matches("TX777abc"));
    assert!(!sevens.matches("TX888abc"));
    let digits = rule(Format::Eth, false, vec![PatternSpec::DigitsOnly]).unwrap();
    assert!(digits.matches(&format!("0x{}", "1".repeat(40))));
    assert!(!digits.matches(&format!("0x{}a", "1".repeat(39))));
    let letters = rule(Format::Eth, true, vec![PatternSpec::LettersOnly]).unwrap();
    assert!(letters.matches(&format!("0x{}", "aBcD".repeat(10))));
    assert!(!letters.matches(&format!("0x{}1", "a".repeat(39))));
}

#[test]
fn any_pattern_of_a_rule_matches() {
    let both = rule(
        Format::Eth,
        false,
        vec![
            PatternSpec::Prefix {
                text: "0xdead".into(),
            },
            PatternSpec::Suffix {
                text: "beef".into(),
            },
        ],
    )
    .unwrap();
    assert!(both.matches("0xdEAd000000000000000000000000000000000000"));
    assert!(both.matches("0x000000000000000000000000000000000000BeEf"));
    assert!(!both.matches("0x0000000000000000000000000000000000000000"));
}

#[test]
fn impossible_rules_are_refused_before_search() {
    let refused: Vec<(Format, bool, PatternSpec)> = vec![
        (
            Format::BtcP2pkh,
            true,
            PatternSpec::Suffix { text: "0".into() },
        ),
        (
            Format::BtcP2pkh,
            true,
            PatternSpec::Contains { text: "Il".into() },
        ),
        (
            Format::BtcP2pkh,
            true,
            PatternSpec::Suffix {
                text: "a".repeat(40),
            },
        ),
        (
            Format::Tron,
            true,
            PatternSpec::Prefix {
                text: "Tzzz".into(),
            },
        ),
        (
            Format::BtcP2shP2wpkh,
            true,
            PatternSpec::PrefixSuffix {
                prefix: "3zz".into(),
                suffix: "a".into(),
            },
        ),
        (
            Format::BtcP2wpkh,
            true,
            PatternSpec::Suffix { text: "b".into() },
        ),
        (Format::BtcP2pkh, true, PatternSpec::DigitsOnly),
        (Format::Tron, true, PatternSpec::LettersOnly),
        (
            Format::Eth,
            true,
            PatternSpec::Repeat {
                count: 1,
                character: None,
            },
        ),
        (
            Format::Eth,
            true,
            PatternSpec::Repeat {
                count: 30,
                character: None,
            },
        ),
        (
            Format::Eth,
            true,
            PatternSpec::Repeat {
                count: 3,
                character: Some('g'),
            },
        ),
        (
            Format::Eth,
            true,
            PatternSpec::Regex {
                pattern: "(".into(),
            },
        ),
        (
            Format::Eth,
            true,
            PatternSpec::Regex {
                pattern: "a".repeat(65),
            },
        ),
        // Syntactically fine, but no address of the format can match.
        (
            Format::BtcP2pkh,
            true,
            PatternSpec::Regex {
                pattern: "^2".into(),
            },
        ),
        (
            Format::Eth,
            true,
            PatternSpec::Regex {
                pattern: "g".into(),
            },
        ),
        (
            Format::BtcP2wpkh,
            true,
            PatternSpec::Regex {
                pattern: "^.{43}".into(),
            },
        ),
    ];
    for (format, case_sensitive, spec) in refused {
        assert!(
            rule(format, case_sensitive, vec![spec.clone()]).is_err(),
            "{} {spec:?}",
            format.name()
        );
    }
    assert!(rule(Format::Eth, true, vec![]).is_err());
    let nine = vec![PatternSpec::Suffix { text: "a".into() }; 9];
    assert!(rule(Format::Eth, true, nine).is_err());
}

#[test]
fn rule_json_is_strict() {
    let good =
        r#"{"format":"eth","case_sensitive":false,"patterns":[{"kind":"suffix","text":"dead"}]}"#;
    assert!(Rule::parse(&serde_json::from_str::<RuleSpec>(good).unwrap()).is_ok());
    for bad in [
        r#"{"format":"eth","case_sensitive":false,"patterns":[],"extra":1}"#,
        r#"{"format":"eth","case_sensitive":false,"patterns":[{"kind":"suffix","text":"a","x":1}]}"#,
        r#"{"format":"eth","case_sensitive":false,"patterns":[{"kind":"nope"}]}"#,
    ] {
        assert!(serde_json::from_str::<RuleSpec>(bad).is_err(), "{bad}");
    }
}

/// Estimated probability against the frequency over random addresses: within 25 % for
/// patterns of about 1/1000, with enough samples for ~400 hits.
#[test]
fn estimates_agree_with_frequency() {
    let cases: Vec<(Format, bool, PatternSpec)> = vec![
        (
            Format::BtcP2pkh,
            true,
            PatternSpec::Prefix { text: "1Ab".into() },
        ),
        (
            Format::BtcP2pkh,
            false,
            PatternSpec::Prefix { text: "1ab".into() },
        ),
        (
            Format::Tron,
            true,
            PatternSpec::Prefix { text: "TXy".into() },
        ),
        (
            Format::BtcP2shP2wpkh,
            true,
            PatternSpec::Prefix { text: "3Lo".into() },
        ),
        (
            Format::BtcP2pkh,
            true,
            PatternSpec::Suffix { text: "zz".into() },
        ),
        (
            Format::Tron,
            false,
            PatternSpec::Contains { text: "abc".into() },
        ),
        (
            Format::BtcP2wpkh,
            true,
            PatternSpec::Suffix { text: "qq".into() },
        ),
        (
            Format::BtcP2wpkh,
            true,
            PatternSpec::Contains { text: "xyz".into() },
        ),
        (
            Format::Eth,
            true,
            PatternSpec::Prefix {
                text: "0xAb".into(),
            },
        ),
        (
            Format::Eth,
            false,
            PatternSpec::Suffix { text: "bee".into() },
        ),
        (
            Format::Eth,
            true,
            PatternSpec::Repeat {
                count: 4,
                character: None,
            },
        ),
        (
            Format::Eth,
            false,
            PatternSpec::Regex {
                pattern: "^0x[0-9]{3}".into(),
            },
        ),
        (
            Format::BtcP2pkh,
            true,
            PatternSpec::PrefixSuffix {
                prefix: "1A".into(),
                suffix: "z".into(),
            },
        ),
        (Format::Sol, true, PatternSpec::Prefix { text: "Ab".into() }),
        (
            Format::Sol,
            false,
            PatternSpec::Prefix { text: "ab".into() },
        ),
        (Format::Sol, true, PatternSpec::Suffix { text: "zz".into() }),
        (
            Format::Tor,
            false,
            PatternSpec::Prefix { text: "ab".into() },
        ),
        (
            Format::Tor,
            false,
            PatternSpec::Suffix { text: "qd".into() },
        ),
        (
            Format::Tor,
            false,
            PatternSpec::Suffix { text: "7id".into() },
        ),
        (
            Format::Tor,
            false,
            PatternSpec::Contains { text: "vv".into() },
        ),
        (
            Format::Xmr,
            true,
            PatternSpec::Prefix { text: "48a".into() },
        ),
        (
            Format::Xmr,
            false,
            PatternSpec::Prefix { text: "4Aa".into() },
        ),
    ];
    for (format, case_sensitive, spec) in cases {
        let parsed = rule(format, case_sensitive, vec![spec.clone()]).unwrap();
        let expected = parsed.probability();
        let samples = (400.0 / expected).ceil() as usize;
        let hits = (0..samples)
            .filter(|_| parsed.matches(&random_address(format).1))
            .count();
        let ratio = hits as f64 / (expected * samples as f64);
        assert!(
            (0.75..=1.25).contains(&ratio),
            "{} {spec:?}: estimate {expected:.3e}, observed {hits}/{samples} (ratio {ratio:.2})",
            format.name()
        );
    }
}

#[test]
fn long_patterns_keep_a_tiny_probability() {
    let spec = |patterns: &str| -> RuleSpec {
        serde_json::from_str(&format!(
            r#"{{"format":"eth","case_sensitive":false,"patterns":[{patterns}]}}"#
        ))
        .unwrap()
    };
    let one = Rule::parse(&spec(
        r#"{"kind":"prefix","text":"0x0123456789abcdef0123"}"#,
    ))
    .unwrap();
    let expected = 16f64.powi(-20);
    assert!(
        (one.probability() / expected - 1.0).abs() < 1e-9,
        "{}",
        one.probability()
    );
    let two = Rule::parse(&spec(
        r#"{"kind":"prefix","text":"0x0123456789abcdef0123"},{"kind":"suffix","text":"0123456789abcdef0123"}"#,
    ))
    .unwrap();
    assert!((two.probability() / (2.0 * expected) - 1.0).abs() < 1e-9);
}
