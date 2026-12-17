//! Search → independent check → seal, then open the sealed box the way the browser will and
//! check what is inside. The account key pair is generated here, for this test only.

use crypto_box::SecretKey;
use rand_core::OsRng;
use vanity_miner::check::{derive_address, derive_key_address};
use vanity_miner::format::{Format, hex_lower};
use vanity_miner::pattern::Rule;
use vanity_miner::seal::{AccountKey, FINDING_VERSION};
use vanity_miner::secret::{Key, Secret64, SecretBytes};
use vanity_miner::{Threads, find};

/// Short prefixes so that every format is found within a second or so.
const CASES: [(Format, &str); 9] = [
    (Format::BtcP2pkh, "1A"),
    (Format::BtcP2shP2wpkh, "3A"),
    (Format::BtcP2wpkh, "bc1qa"),
    (Format::BtcP2tr, "bc1pa"),
    (Format::Eth, "0xAb"),
    (Format::Tron, "TA"),
    (Format::Sol, "A"),
    (Format::Tor, "ab"),
    (Format::Xmr, "44"),
];

/// The `kind` byte and key length each format's findings carry (docs/design.md).
fn kind_of(format: Format) -> (u8, usize) {
    match format {
        Format::Sol => (2, 32),
        Format::Tor => (3, 64),
        Format::Xmr => (4, 64),
        _ => (1, 32),
    }
}

fn key_of(format: Format, bytes: &[u8]) -> Key {
    match format {
        Format::Sol => Key::Ed25519Seed(SecretBytes::from_array(bytes.try_into().unwrap())),
        Format::Tor => Key::TorExpanded(Secret64::from_array(bytes.try_into().unwrap())),
        Format::Xmr => Key::MoneroKeys(Secret64::from_array(bytes.try_into().unwrap())),
        _ => Key::Secp256k1(SecretBytes::from_array(bytes.try_into().unwrap())),
    }
}

fn account() -> (SecretKey, AccountKey) {
    let secret = SecretKey::generate(&mut OsRng);
    let public = AccountKey::from_hex(&hex_lower(secret.public_key().as_bytes())).unwrap();
    (secret, public)
}

#[test]
fn findings_open_to_a_key_of_their_address() {
    let (secret, public) = account();
    for (format, text) in CASES {
        let pattern = Rule::prefix(format, text, true).unwrap();
        let findings = find(&pattern, &public, 2, Threads::new(2).unwrap()).unwrap();
        assert_eq!(findings.len(), 2, "{}", format.name());
        for finding in findings {
            assert!(finding.address.starts_with(text));
            let plain = secret.unseal(&finding.sealed).unwrap();
            let (header, rest) = plain.split_at(2);
            let (kind, length) = kind_of(format);
            assert_eq!(header, [FINDING_VERSION, kind], "{}", format.name());
            let (key, address) = rest.split_at(length);
            assert_eq!(address, finding.address.as_bytes());
            let key = key_of(format, key);
            assert_eq!(derive_key_address(format, &key).unwrap(), finding.address);
        }
    }
}

#[test]
fn ethereum_case_insensitive() {
    let (_, public) = account();
    let pattern = Rule::prefix(Format::Eth, "0xabc", false).unwrap();
    let findings = find(&pattern, &public, 1, Threads::new(1).unwrap()).unwrap();
    assert!(
        findings[0]
            .address
            .to_ascii_lowercase()
            .starts_with("0xabc")
    );
}

#[test]
fn another_account_cannot_open_a_finding() {
    let (_, public) = account();
    let (stranger, _) = account();
    let pattern = Rule::prefix(Format::Eth, "0x0", false).unwrap();
    let findings = find(&pattern, &public, 1, Threads::new(1).unwrap()).unwrap();
    assert!(stranger.unseal(&findings[0].sealed).is_err());
}

#[test]
fn check_rejects_a_forged_candidate() {
    use vanity_miner::check::confirm;
    use vanity_miner::search::Candidate;
    use vanity_miner::secret::random_scalar;
    assert!(
        Rule::prefix(Format::Eth, "0x", false).is_err(),
        "an empty search is refused"
    );
    let pattern = Rule::prefix(Format::Eth, "0xa", false).unwrap();
    // A key whose address does not start with 0xa: claiming it does must fail.
    let key = loop {
        let key = SecretBytes::from_scalar(&random_scalar().unwrap());
        if !derive_address(Format::Eth, &key)
            .unwrap()
            .to_ascii_lowercase()
            .starts_with("0xa")
        {
            break key;
        }
    };
    let real = derive_address(Format::Eth, &key).unwrap();
    let forged = format!("0xa{}", &real[3..]);
    let copy = SecretBytes::from_array(*key.expose());
    assert!(
        confirm(
            &pattern,
            Candidate {
                key: Key::Secp256k1(copy),
                address: forged
            }
        )
        .is_err()
    );
    // The true address, but it does not match the pattern: refused as well.
    assert!(
        confirm(
            &pattern,
            Candidate {
                key: Key::Secp256k1(key),
                address: real
            }
        )
        .is_err()
    );
}

#[test]
fn check_refuses_a_key_of_the_wrong_kind() {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).unwrap();
    // A Solana seed is not a Monero spend key, nor a Bitcoin key, even when the bytes are valid.
    for format in [Format::Xmr, Format::Tor, Format::BtcP2pkh] {
        let seed = Key::Ed25519Seed(SecretBytes::from_array(bytes));
        assert!(
            derive_key_address(format, &seed).is_err(),
            "{}",
            format.name()
        );
    }
    // A Tor key whose scalar is not clamped is refused.
    let mut expanded = [0u8; 64];
    getrandom::fill(&mut expanded).unwrap();
    expanded[0] |= 1;
    let tor = Key::TorExpanded(Secret64::from_array(expanded));
    assert!(derive_key_address(Format::Tor, &tor).is_err());
    // A Monero spend key that is not reduced (ℓ ≤ value) is refused, and so is a view key that
    // is not the one derived from the spend key.
    let unreduced = Key::MoneroKeys(Secret64::from_array([0x0f; 64]));
    assert!(derive_key_address(Format::Xmr, &unreduced).is_err());
    let mut keys = [0u8; 64];
    keys[0] = 7;
    keys[32] = 9;
    let wrong_view = Key::MoneroKeys(Secret64::from_array(keys));
    assert!(derive_key_address(Format::Xmr, &wrong_view).is_err());
}

#[test]
fn limits_are_enforced() {
    assert!(Threads::new(0).is_err());
    assert!(Threads::new(5).is_err());
    for bad in ["", "00", "zz".repeat(32).as_str(), "0".repeat(63).as_str()] {
        assert!(AccountKey::from_hex(bad).is_err(), "{bad:?}");
    }
}
