//! The probability that one random key's address matches a regular expression.
//!
//! The address is modelled character by character: its fixed start is known, every other
//! position is uniform over the format's alphabet (for Ethereum, each hex letter is upper or lower
//! case with equal chance, as EIP-55 makes it). A deterministic automaton of the expression is
//! walked over all positions at once, carrying the probability of being in each state.
//! Base58 is not quite uniform near its start; prefixes there are computed exactly elsewhere
//! (`pattern.rs`), so this model is used for the other kinds only.

use std::collections::HashMap;

use regex_automata::dfa::{Automaton, StartKind, dense};
use regex_automata::util::{start, syntax};
use regex_automata::{Anchored, MatchKind};

use crate::error::MinerError;
use crate::format::Format;

/// Upper bound on the automaton's memory: a pattern that needs more is refused as too complex.
const DFA_SIZE_LIMIT: usize = 8 << 20;

/// One position of the address: each possible byte with its probability.
pub type Distribution = Vec<(u8, f64)>;

/// Typical address length in characters (base58 lengths vary by one; the common one is used).
pub fn address_length(format: Format) -> usize {
    match format {
        Format::BtcP2pkh | Format::BtcP2shP2wpkh | Format::Tron => 34,
        Format::BtcP2wpkh | Format::Eth => 42,
        Format::BtcP2tr => 62,
        Format::Sol => 44,
        Format::Tor => 56,
        Format::Xmr => 95,
    }
}

/// The distribution of every position of an address of `format`.
pub fn positions(format: Format) -> Vec<Distribution> {
    let fixed = format.fixed_prefix().as_bytes();
    let free = free_distribution(format);
    let mut positions: Vec<Distribution> = (0..address_length(format))
        .map(|index| match fixed.get(index) {
            Some(&byte) => vec![(byte, 1.0)],
            None => free.clone(),
        })
        .collect();
    if format == Format::Tor {
        // The last 5 bits are the version (3): always `d`. The 5 before are 2 checksum bits
        // and 3 zero bits of the version byte: `a`, `i`, `q` or `y`.
        if let Some(last) = positions.last_mut() {
            *last = vec![(b'd', 1.0)];
        }
        let before = positions.len().checked_sub(2);
        if let Some(slot) = before.and_then(|index| positions.get_mut(index)) {
            *slot = b"aiqy".iter().map(|&byte| (byte, 0.25)).collect();
        }
    }
    positions
}

fn free_distribution(format: Format) -> Distribution {
    let alphabet = format.alphabet().as_bytes();
    if format == Format::Eth {
        // Digits: 1/16 each. Letters: 1/16 split evenly between the two cases.
        return b"0123456789abcdef"
            .iter()
            .flat_map(|&byte| {
                if byte.is_ascii_digit() {
                    vec![(byte, 1.0 / 16.0)]
                } else {
                    vec![(byte, 1.0 / 32.0), (byte.to_ascii_uppercase(), 1.0 / 32.0)]
                }
            })
            .collect();
    }
    let share = 1.0 / f64::from(u32::try_from(alphabet.len()).unwrap_or(u32::MAX));
    alphabet.iter().map(|&byte| (byte, share)).collect()
}

/// Probability that `pattern` matches somewhere in an address drawn from `positions`.
pub fn probability(
    pattern: &str,
    case_insensitive: bool,
    positions: &[Distribution],
) -> Result<f64, MinerError> {
    let dfa = dense::Builder::new()
        .configure(
            dense::Config::new()
                .match_kind(MatchKind::All)
                .start_kind(StartKind::Unanchored)
                .dfa_size_limit(Some(DFA_SIZE_LIMIT))
                .determinize_size_limit(Some(DFA_SIZE_LIMIT)),
        )
        .syntax(
            syntax::Config::new()
                .case_insensitive(case_insensitive)
                .unicode(false)
                .utf8(false),
        )
        .build(pattern)
        .map_err(|_| MinerError::Pattern("the pattern is too complex".into()))?;
    let start = dfa
        .start_state(&start::Config::new().anchored(Anchored::No))
        .map_err(|_| MinerError::Pattern("the pattern is not supported".into()))?;
    let mut states: HashMap<_, f64> = HashMap::from([(start, 1.0)]);
    let mut matched = 0.0;
    for distribution in positions {
        let mut next: HashMap<_, f64> = HashMap::with_capacity(states.len());
        for (&state, &mass) in &states {
            for &(byte, chance) in distribution {
                let to = dfa.next_state(state, byte);
                if dfa.is_match_state(to) {
                    matched += mass * chance;
                } else if !dfa.is_dead_state(to) && !dfa.is_quit_state(to) {
                    *next.entry(to).or_default() += mass * chance;
                }
            }
        }
        states = next;
    }
    for (&state, &mass) in &states {
        if dfa.is_match_state(dfa.next_eoi_state(state)) {
            matched += mass;
        }
    }
    Ok(matched.clamp(0.0, 1.0))
}
