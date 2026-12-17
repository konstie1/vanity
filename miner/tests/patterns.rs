//! The cheap payload filter never drops a real match, and parsing refuses impossible patterns.

use proptest::prelude::*;
use vanity_miner::format::{self, Format};
use vanity_miner::pattern::Rule;

fn payload_len(format: Format) -> usize {
    match format {
        Format::BtcP2tr | Format::Sol | Format::Tor => 32,
        Format::Xmr => 64,
        _ => 20,
    }
}

fn any_format() -> impl Strategy<Value = Format> {
    prop::sample::select(Format::ALL.to_vec())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(4000))]

    /// A prefix cut from a real address: the filter passes its payload and the text matches.
    #[test]
    fn own_prefix_always_passes(
        format in any_format(),
        bytes in prop::collection::vec(any::<u8>(), 64),
        extra in 1usize..8,
    ) {
        let payload = &bytes[..payload_len(format)];
        let address = format::encode(format, payload).unwrap();
        let cut = (format.fixed_prefix().len() + extra).min(address.len());
        let text = &address[..cut];
        let pattern = Rule::prefix(format, text, true).unwrap();
        prop_assert!(pattern.quick(payload), "{} {text} filtered out its own address", format.name());
        prop_assert!(pattern.matches(&address));
    }

    /// For any payload and any prefix taken from another address: a match implies the filter passed.
    #[test]
    fn filter_never_drops_a_match(
        format in any_format(),
        a in prop::collection::vec(any::<u8>(), 64),
        mut b in prop::collection::vec(any::<u8>(), 64),
        keep in 0usize..4,
        extra in 1usize..4,
        case_sensitive in any::<bool>(),
    ) {
        // b shares its first bytes with a, so near-misses and matches both occur often.
        b[..keep].copy_from_slice(&a[..keep]);
        let len = payload_len(format);
        let source = format::encode(format, &a[..len]).unwrap();
        let cut = (format.fixed_prefix().len() + extra).min(source.len());
        let pattern = Rule::prefix(format, &source[..cut], case_sensitive).unwrap();
        let address = format::encode(format, &b[..len]).unwrap();
        if pattern.matches(&address) {
            prop_assert!(pattern.quick(&b[..len]), "{} {} dropped {address}", format.name(), &source[..cut]);
        }
    }
}

#[test]
fn impossible_patterns_are_refused() {
    let refused = [
        (Format::BtcP2pkh, "1"),
        (Format::BtcP2pkh, "10"),
        (Format::BtcP2pkh, "1l"),
        (Format::BtcP2pkh, "2abc"),
        (Format::BtcP2shP2wpkh, "3zzzz"),
        (Format::Tron, "Tzzzz"),
        (Format::BtcP2wpkh, "bc1qb"),
        (Format::Eth, "0xg"),
        (Format::Eth, "0x00000000000000000000000000000000000000000"),
    ];
    for (format, text) in refused {
        assert!(
            Rule::prefix(format, text, true).is_err(),
            "{} {text}",
            format.name()
        );
    }
}

#[test]
fn ethereum_case() {
    let payload = [0xabu8; 20];
    let address = format::encode(Format::Eth, &payload).unwrap();
    let lower = address.to_ascii_lowercase();
    let insensitive = Rule::prefix(Format::Eth, &lower[..6], false).unwrap();
    assert!(insensitive.quick(&payload) && insensitive.matches(&address));
    let upper = format!("0x{}", address[2..6].to_ascii_uppercase());
    let sensitive = Rule::prefix(Format::Eth, &upper, true).unwrap();
    assert!(sensitive.quick(&payload));
    assert_eq!(sensitive.matches(&address), address.starts_with(&upper));
}

#[test]
fn bech32_ignores_case() {
    // BIP-173: bech32 has no case of its own; "bc1qQ" is the same text as "bc1qq".
    let rule = Rule::prefix(Format::BtcP2wpkh, "bc1qQ", true).unwrap();
    assert!(rule.matches("bc1qqxyz"));
}
