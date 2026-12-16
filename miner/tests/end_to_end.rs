//! Search → independent check → seal, then open the sealed box the way the browser will and
//! check what is inside. The account key pair is generated here, for this test only.

use crypto_box::SecretKey;
use rand_core::OsRng;
use vanity_miner::check::derive_address;
use vanity_miner::format::{Format, hex_lower};
use vanity_miner::pattern::Pattern;
use vanity_miner::seal::{AccountKey, FINDING_VERSION, KIND_SECP256K1};
use vanity_miner::secret::SecretBytes;
use vanity_miner::{Threads, find};

/// Short prefixes so that every format is found within a second or so.
const CASES: [(Format, &str); 6] = [
    (Format::BtcP2pkh, "1A"),
    (Format::BtcP2shP2wpkh, "3A"),
    (Format::BtcP2wpkh, "bc1qa"),
    (Format::BtcP2tr, "bc1pa"),
    (Format::Eth, "0xAb"),
    (Format::Tron, "TA"),
];

fn account() -> (SecretKey, AccountKey) {
    let secret = SecretKey::generate(&mut OsRng);
    let public = AccountKey::from_hex(&hex_lower(secret.public_key().as_bytes())).unwrap();
    (secret, public)
}

#[test]
fn findings_open_to_a_key_of_their_address() {
    let (secret, public) = account();
    for (format, text) in CASES {
        let pattern = Pattern::prefix(format, text, true).unwrap();
        let findings = find(&pattern, &public, 2, Threads::new(2).unwrap()).unwrap();
        assert_eq!(findings.len(), 2, "{}", format.name());
        for finding in findings {
            assert!(finding.address.starts_with(text));
            let plain = secret.unseal(&finding.sealed).unwrap();
            let (header, rest) = plain.split_at(2);
            assert_eq!(header, [FINDING_VERSION, KIND_SECP256K1]);
            let (key, address) = rest.split_at(32);
            assert_eq!(address, finding.address.as_bytes());
            let key = SecretBytes::from_array(key.try_into().unwrap());
            assert_eq!(derive_address(format, &key).unwrap(), finding.address);
        }
    }
}

#[test]
fn ethereum_case_insensitive() {
    let (_, public) = account();
    let pattern = Pattern::prefix(Format::Eth, "0xabc", false).unwrap();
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
    let pattern = Pattern::prefix(Format::Eth, "0x0", false).unwrap();
    let findings = find(&pattern, &public, 1, Threads::new(1).unwrap()).unwrap();
    assert!(stranger.unseal(&findings[0].sealed).is_err());
}

#[test]
fn check_rejects_a_forged_candidate() {
    use vanity_miner::check::confirm;
    use vanity_miner::search::Candidate;
    use vanity_miner::secret::random_scalar;
    assert!(
        Pattern::prefix(Format::Eth, "0x", false).is_err(),
        "an empty search is refused"
    );
    let pattern = Pattern::prefix(Format::Eth, "0xa", false).unwrap();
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
                key: copy,
                address: forged
            }
        )
        .is_err()
    );
    // The true address, but it does not match the pattern: refused as well.
    assert!(confirm(&pattern, Candidate { key, address: real }).is_err());
}

#[test]
fn limits_are_enforced() {
    assert!(Threads::new(0).is_err());
    assert!(Threads::new(5).is_err());
    for bad in ["", "00", "zz".repeat(32).as_str(), "0".repeat(63).as_str()] {
        assert!(AccountKey::from_hex(bad).is_err(), "{bad:?}");
    }
}
