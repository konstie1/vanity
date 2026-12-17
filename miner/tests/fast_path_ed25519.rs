//! The ed25519 search's fast path (point addition, batch compression, key arithmetic) against
//! the independent check (crrl): a rule that every key matches sends every key of the first
//! batches through `check::confirm`, which fails the search on any disagreement.

use crypto_box::SecretKey;
use rand_core::OsRng;
use vanity_miner::format::{Format, hex_lower};
use vanity_miner::pattern::{PatternSpec, Rule};
use vanity_miner::seal::AccountKey;
use vanity_miner::{Threads, find};

fn account() -> AccountKey {
    let secret = SecretKey::generate(&mut OsRng);
    AccountKey::from_hex(&hex_lower(secret.public_key().as_bytes())).unwrap()
}

fn every_key(format: Format) -> Rule {
    let spec = PatternSpec::Regex {
        pattern: ".".into(),
    };
    Rule::new(format, false, &[spec]).unwrap()
}

#[test]
fn every_key_of_four_batches_is_confirmed() {
    let account = account();
    // 1100 keys: offsets across four batch boundaries of one walk (one thread).
    for format in [Format::Tor, Format::Sol] {
        let findings = find(&every_key(format), &account, 1100, Threads::new(1).unwrap()).unwrap();
        assert_eq!(findings.len(), 1100, "{}", format.name());
    }
}

#[test]
fn monero_walk_is_confirmed() {
    // Monero takes prefixes only; "4" plus one character keeps about a tenth of the keys,
    // spread over several batches.
    let account = account();
    let rule = Rule::prefix(Format::Xmr, "44", false).unwrap();
    let findings = find(&rule, &account, 120, Threads::new(1).unwrap()).unwrap();
    assert_eq!(findings.len(), 120);
    assert!(
        findings
            .iter()
            .all(|f| f.address.starts_with("44") && f.address.len() == 95)
    );
}
