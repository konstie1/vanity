//! The best partial match: how closeness is counted, and that a real search reports one.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::thread;
use std::time::Duration;

use crypto_box::SecretKey;
use rand_core::OsRng;
use vanity_miner::format::{Format, hex_lower};
use vanity_miner::pattern::{BestMatch, Closeness, PatternSpec, Rule};
use vanity_miner::seal::AccountKey;
use vanity_miner::search::Progress;
use vanity_miner::{Threads, search_until};

fn score(rule: &Rule, address: &str) -> Option<Closeness> {
    let best = BestMatch::default();
    rule.near().observe(rule, address, &best);
    best.get().map(|(closeness, _)| closeness)
}

#[allow(clippy::unnecessary_wraps)] // compared with `score`, which is an Option
fn closeness(matched: u32, total: u32) -> Option<Closeness> {
    Some(Closeness { matched, total })
}

#[test]
fn closeness_by_pattern_kind() {
    let prefix = Rule::prefix(Format::BtcP2pkh, "1Abcd", true).unwrap();
    assert_eq!(
        score(&prefix, "1AbxxXXXXXXXXXXXXXXXXXXXXXXXXXXXXX"),
        closeness(2, 4)
    );
    // The fixed start does not count, and nothing matched is nothing to report.
    assert_eq!(score(&prefix, "1xxxxXXXXXXXXXXXXXXXXXXXXXXXXXXXXX"), None);
    let ignore_case = Rule::prefix(Format::Eth, "0xbeef", false).unwrap();
    assert_eq!(
        score(&ignore_case, "0xBEe0000000000000000000000000000000000000"),
        closeness(3, 4)
    );
    let suffix = Rule::new(
        Format::Tron,
        true,
        &[PatternSpec::Suffix { text: "xyz".into() }],
    )
    .unwrap();
    assert_eq!(
        score(&suffix, "TAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAyz"),
        closeness(2, 3)
    );
    let contains = Rule::new(
        Format::Tron,
        true,
        &[PatternSpec::Contains {
            text: "abcd".into(),
        }],
    )
    .unwrap();
    assert_eq!(
        score(&contains, "TAAAAAAAAAAAabcAAAAAAAAAAAAAAAAAAA"),
        closeness(3, 4)
    );
    let repeat = Rule::new(
        Format::Eth,
        false,
        &[PatternSpec::Repeat {
            count: 6,
            character: Some('7'),
        }],
    )
    .unwrap();
    assert_eq!(
        score(&repeat, "0x1777000000000000000000000000000000000000"),
        closeness(3, 6)
    );
    let both = Rule::new(
        Format::Tron,
        true,
        &[PatternSpec::PrefixSuffix {
            prefix: "TAB".into(),
            suffix: "yz".into(),
        }],
    )
    .unwrap();
    assert_eq!(
        score(&both, "TAxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxz"),
        closeness(2, 4)
    );
    // A regular expression has no measure of "almost".
    let regex = Rule::new(
        Format::Eth,
        false,
        &[PatternSpec::Regex {
            pattern: "^0xab".into(),
        }],
    )
    .unwrap();
    assert_eq!(
        score(&regex, "0xa0000000000000000000000000000000000000000"),
        None
    );
}

#[test]
fn the_best_share_wins_and_is_kept() {
    let best = BestMatch::default();
    best.offer(
        Closeness {
            matched: 2,
            total: 6,
        },
        "first",
    );
    best.offer(
        Closeness {
            matched: 1,
            total: 2,
        },
        "second",
    );
    best.offer(
        Closeness {
            matched: 2,
            total: 5,
        },
        "worse than a half",
    );
    assert_eq!(best.get().unwrap().1, "second");
}

#[test]
fn a_search_reports_its_closest_address() {
    let secret = SecretKey::generate(&mut OsRng);
    let account = AccountKey::from_hex(&hex_lower(secret.public_key().as_bytes())).unwrap();
    for (format, text) in [
        (Format::BtcP2pkh, "1Vanity1"),
        (Format::Eth, "0xbeefbeefbe"),
        (Format::Tor, "vanityvanity"),
        (Format::Xmr, "49abcdef"),
        (Format::Sol, "Vanity1"),
    ] {
        let rule = Rule::prefix(format, text, false).unwrap();
        let progress = Arc::new(Progress::default());
        let stopper = {
            let progress = Arc::clone(&progress);
            thread::spawn(move || {
                thread::sleep(Duration::from_millis(1500));
                progress.stop.store(true, Ordering::Relaxed);
            })
        };
        search_until(
            &rule,
            &account,
            1,
            Threads::new(1).unwrap(),
            &progress,
            &|_| {},
        )
        .unwrap();
        stopper.join().unwrap();
        let (closeness, address) = progress
            .best
            .get()
            .unwrap_or_else(|| panic!("{}", format.name()));
        assert!(
            closeness.matched >= 1 && closeness.matched < closeness.total,
            "{closeness:?}"
        );
        let folded = address.to_ascii_lowercase();
        let wanted = text.to_ascii_lowercase();
        let fixed = format.fixed_prefix().len();
        let common = folded
            .bytes()
            .zip(wanted.bytes())
            .take_while(|(a, b)| a == b)
            .count();
        assert_eq!(
            common - fixed,
            usize::try_from(closeness.matched).unwrap(),
            "{} {address}",
            format.name()
        );
    }
}
