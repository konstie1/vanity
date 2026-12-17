//! Patterns and rules. A rule is a format, a case mode and one or more patterns; an address
//! matches the rule when it matches any of them. Rules are parsed once: impossible ones are
//! refused before any search, and each pattern gets a cheap filter on the raw payload where one
//! exists, so that the address text is built only for candidates. A filter may let through more
//! than the pattern; the exact check on the text decides.

use std::borrow::Cow;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};

use num_bigint::BigUint;
use num_traits::ToPrimitive;
use regex::bytes::{Regex, RegexBuilder};
use serde::Deserialize;

use crate::error::MinerError;
use crate::estimate;
use crate::format::{self, Format};

const BASE58: &str = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const BECH32: &str = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
/// Longest base58 text of a 32-byte value (Solana: 44), with margin; lengths beyond are simply
/// empty ranges.
const MAX_BASE58_DIGITS: usize = 46;
/// Characters of one full Monero base58 block. A Monero prefix may not be longer: the next
/// characters depend on more of the key, and such a search would take far beyond a year anyway.
const MONERO_BLOCK: usize = 11;
/// At most this many patterns in one rule.
pub const MAX_PATTERNS: usize = 8;
/// Longest regular expression, in characters.
pub const MAX_REGEX: usize = 64;
/// Longest run of one character a rule may ask for.
pub const MAX_REPEAT: usize = 24;
/// Case-insensitive base58 prefixes are searched as all their case variants up to this many.
const MAX_CASE_VARIANTS: usize = 1 << 12;
/// Memory bound of a compiled regular expression.
const REGEX_SIZE_LIMIT: usize = 1 << 20;

/// A rule as the web application sends it (JSON). Unknown fields are refused.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleSpec {
    pub format: String,
    pub case_sensitive: bool,
    pub patterns: Vec<PatternSpec>,
}

/// One pattern of a rule. Texts are whole address texts (a prefix includes the format's fixed
/// start, such as `1` or `0x`).
#[derive(Clone, Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum PatternSpec {
    Prefix {
        text: String,
    },
    Suffix {
        text: String,
    },
    Contains {
        text: String,
    },
    PrefixSuffix {
        prefix: String,
        suffix: String,
    },
    /// `count` equal characters in a row; any character, or the given one.
    Repeat {
        count: usize,
        character: Option<char>,
    },
    /// Ethereum: the 40 hex digits after `0x` are all decimal digits.
    DigitsOnly,
    /// Ethereum: the 40 hex digits after `0x` are all letters.
    LettersOnly,
    Regex {
        pattern: String,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Filter {
    /// The first `bits` bits of the payload must equal those of `value`.
    Bits { value: Vec<u8>, bits: usize },
    /// The payload's first bytes (as many as a bound has) must lie in one of the inclusive
    /// ranges, big-endian order. All bounds of one filter have the same length.
    Ranges(Vec<(Vec<u8>, Vec<u8>)>),
    /// The last hex digits of the payload (Ethereum suffixes), lower case.
    Tail(Vec<u8>),
    /// No cheap filter; every candidate goes to the exact check.
    All,
}

#[derive(Clone, Debug)]
enum Kind {
    Prefix(String),
    Suffix(String),
    Contains(String),
    PrefixSuffix(String, String),
    Repeat { count: usize, character: Option<u8> },
    DigitsOnly,
    LettersOnly,
    Regex(Regex),
}

/// One parsed pattern. Texts are stored lower-cased when the rule ignores case.
#[derive(Clone, Debug)]
struct Pattern {
    kind: Kind,
    filter: Filter,
    probability: f64,
}

/// A parsed rule: what the search tests every address against.
#[derive(Clone, Debug)]
pub struct Rule {
    format: Format,
    case_sensitive: bool,
    patterns: Vec<Pattern>,
}

/// How close an address came to a pattern: characters of the wanted text it already has.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Closeness {
    pub matched: u32,
    pub total: u32,
}

impl Closeness {
    /// Ordered by the share matched, then by the count: fits in a `u64` for `fetch_max`.
    fn rank(self) -> u64 {
        // Nothing matched is nothing to report.
        if self.total == 0 || self.matched == 0 {
            return 0;
        }
        let share = u64::from(self.matched) * (1 << 20) / u64::from(self.total);
        (share << 32)
            | (u64::from(self.matched.min(0xffff)) << 16)
            | u64::from(self.total.min(0xffff))
    }
}

/// The best partial match of a job so far, shared by its threads. The address is public data:
/// a key that did not match is never kept.
#[derive(Debug, Default)]
pub struct BestMatch {
    rank: AtomicU64,
    value: Mutex<Option<(Closeness, String)>>,
}

impl BestMatch {
    pub fn offer(&self, closeness: Closeness, address: &str) {
        let rank = closeness.rank();
        if rank == 0 || rank <= self.rank.load(Ordering::Relaxed) {
            return;
        }
        let mut value = self.value.lock().unwrap_or_else(PoisonError::into_inner);
        if rank > self.rank.load(Ordering::Relaxed) {
            self.rank.store(rank, Ordering::Relaxed);
            *value = Some((closeness, address.to_owned()));
        }
    }

    pub fn get(&self) -> Option<(Closeness, String)> {
        self.value
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

/// One thread's cheap filters for "closer than before": for each start pattern, its text one
/// character longer than the thread's best so far. Keys that pass are encoded and scored; the
/// others cannot improve the best start.
#[derive(Debug)]
pub struct Near {
    /// Per pattern: characters of its start matched so far by this thread, and the filter for
    /// one more (None when there is no start or the next length is the whole pattern).
    starts: Vec<(usize, Option<Filter>)>,
}

impl Near {
    pub fn quick(&self, payload: &[u8]) -> bool {
        self.starts
            .iter()
            .any(|(_, filter)| filter.as_ref().is_some_and(|f| f.passes(payload)))
    }

    /// Scores an address that did not match: offers it to `best` and tightens this thread's
    /// filters where one of its starts got longer.
    pub fn observe(&mut self, rule: &Rule, address: &str, best: &BestMatch) {
        let folded = rule.fold(address);
        let mut overall: Option<Closeness> = None;
        for (index, pattern) in rule.patterns.iter().enumerate() {
            let Some(closeness) = pattern.closeness(address, &folded, rule.format) else {
                continue;
            };
            if overall.is_none_or(|o| closeness.rank() > o.rank()) {
                overall = Some(closeness);
            }
            let start = pattern.start_matched(&folded, rule.format);
            if let (Some(start), Some(slot)) = (start, self.starts.get_mut(index))
                && start > slot.0
            {
                *slot = (start, rule.start_filter(index, start + 1));
            }
        }
        if let Some(closeness) = overall {
            best.offer(closeness, address);
        }
    }
}

impl Rule {
    pub fn parse(spec: &RuleSpec) -> Result<Self, MinerError> {
        Self::new(
            Format::parse(&spec.format)?,
            spec.case_sensitive,
            &spec.patterns,
        )
    }

    /// Shorthand for a rule of one prefix.
    pub fn prefix(format: Format, text: &str, case_sensitive: bool) -> Result<Self, MinerError> {
        Self::new(
            format,
            case_sensitive,
            &[PatternSpec::Prefix {
                text: text.to_owned(),
            }],
        )
    }

    pub fn new(
        format: Format,
        case_sensitive: bool,
        specs: &[PatternSpec],
    ) -> Result<Self, MinerError> {
        if specs.is_empty() {
            return Err(refuse("add at least one pattern"));
        }
        if specs.len() > MAX_PATTERNS {
            return Err(refuse(format!("at most {MAX_PATTERNS} patterns")));
        }
        // Bech32 and onion names are lower case only: there is no case to respect.
        let case_sensitive = case_sensitive && format.has_case();
        let context = Context {
            format,
            case_sensitive,
        };
        let patterns = specs
            .iter()
            .map(|spec| context.pattern(spec))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Rule {
            format,
            case_sensitive,
            patterns,
        })
    }

    pub fn format(&self) -> Format {
        self.format
    }

    fn fold<'a>(&self, address: &'a str) -> Cow<'a, str> {
        if self.case_sensitive {
            Cow::Borrowed(address)
        } else {
            Cow::Owned(address.to_ascii_lowercase())
        }
    }

    /// A thread's filters for partial matches, starting from nothing matched.
    pub fn near(&self) -> Near {
        Near {
            starts: (0..self.patterns.len())
                .map(|index| (0, self.start_filter(index, 1)))
                .collect(),
        }
    }

    /// The payload filter for the first `length` characters (after the fixed start) of the
    /// start of pattern `index`; None when the pattern has no start, or that is all of it.
    fn start_filter(&self, index: usize, length: usize) -> Option<Filter> {
        let pattern = self.patterns.get(index)?;
        let text = match &pattern.kind {
            Kind::Prefix(text) | Kind::PrefixSuffix(text, _) => text,
            // An Ethereum end is filtered on the raw hash: its near filter is a shorter end.
            Kind::Suffix(text) if self.format == Format::Eth => {
                if length >= text.len() {
                    return None;
                }
                let tail = text.get(text.len() - length..)?;
                let context = Context {
                    format: self.format,
                    case_sensitive: self.case_sensitive,
                };
                return match context.tail_filter(tail) {
                    Filter::All => None,
                    filter => Some(filter),
                };
            }
            _ => return None,
        };
        let fixed = self.format.fixed_prefix().len();
        let rest = text.get(fixed..)?;
        if length >= rest.len() {
            return None;
        }
        let context = Context {
            format: self.format,
            case_sensitive: self.case_sensitive,
        };
        context
            .prefix_filter(rest.get(..length)?)
            .ok()
            .map(|(filter, _)| filter)
    }

    /// Cheap test on the raw payload. False means "certainly no match".
    pub fn quick(&self, payload: &[u8]) -> bool {
        self.patterns
            .iter()
            .any(|pattern| pattern.filter.passes(payload))
    }

    /// The exact test on the address text.
    pub fn matches(&self, address: &str) -> bool {
        let folded = if self.case_sensitive {
            Cow::Borrowed(address)
        } else {
            Cow::Owned(address.to_ascii_lowercase())
        };
        self.patterns
            .iter()
            .any(|pattern| pattern.matches(address, &folded, self.format))
    }

    /// Probability that one key matches (patterns treated as independent).
    ///
    /// `1 − ∏(1 − p)` written as `−expm1(Σ ln(1 − p))`: the plain form rounds `1 − p` to 1 for
    /// long patterns and returns 0.
    pub fn probability(&self) -> f64 {
        -self
            .patterns
            .iter()
            .map(|pattern| (-pattern.probability).ln_1p())
            .sum::<f64>()
            .exp_m1()
    }

    /// Whether some pattern has no payload filter, so that every key's address is encoded:
    /// such rules search more slowly.
    pub fn encodes_every_key(&self) -> bool {
        self.patterns
            .iter()
            .any(|pattern| pattern.filter == Filter::All)
    }
}

fn refuse(message: impl Into<String>) -> MinerError {
    MinerError::Pattern(message.into())
}

impl Filter {
    fn passes(&self, payload: &[u8]) -> bool {
        match self {
            Filter::All => true,
            Filter::Bits { value, bits } => bits_equal(payload, value, *bits),
            Filter::Ranges(ranges) => ranges.iter().any(|(low, high)| {
                payload
                    .get(..low.len())
                    .is_some_and(|head| low.as_slice() <= head && head <= high.as_slice())
            }),
            Filter::Tail(nibbles) => tail_equal(payload, nibbles),
        }
    }
}

impl Pattern {
    /// Characters of the edge this pattern has a near filter for (its start after the fixed
    /// start; an Ethereum end) that `folded` has.
    fn start_matched(&self, folded: &str, format: Format) -> Option<usize> {
        match &self.kind {
            Kind::Prefix(text) | Kind::PrefixSuffix(text, _) => {
                Some(common_prefix(folded, text).saturating_sub(format.fixed_prefix().len()))
            }
            Kind::Suffix(text) if format == Format::Eth => Some(common_suffix(
                &folded.to_ascii_lowercase(),
                &text.to_ascii_lowercase(),
            )),
            _ => None,
        }
    }

    /// How much of this pattern `address` has; None for regular expressions (no measure).
    fn closeness(&self, address: &str, folded: &str, format: Format) -> Option<Closeness> {
        let fixed = format.fixed_prefix().len();
        let (matched, total) = match &self.kind {
            Kind::Prefix(text) => (
                common_prefix(folded, text).saturating_sub(fixed),
                text.len().saturating_sub(fixed),
            ),
            Kind::Suffix(text) => (common_suffix(folded, text), text.len()),
            Kind::PrefixSuffix(prefix, suffix) => (
                common_prefix(folded, prefix).saturating_sub(fixed) + common_suffix(folded, suffix),
                prefix.len().saturating_sub(fixed) + suffix.len(),
            ),
            Kind::Contains(text) => (
                (0..=text.len())
                    .rev()
                    .find(|&k| text.get(..k).is_some_and(|head| folded.contains(head)))
                    .unwrap_or(0),
                text.len(),
            ),
            Kind::Repeat { count, character } => (
                longest_run(folded.as_bytes(), *character).min(*count),
                *count,
            ),
            Kind::DigitsOnly => {
                let digits = body(address, format)
                    .bytes()
                    .filter(u8::is_ascii_digit)
                    .count();
                (digits, body(address, format).len())
            }
            Kind::LettersOnly => {
                let letters = body(address, format)
                    .bytes()
                    .filter(|b| matches!(b.to_ascii_lowercase(), b'a'..=b'f'))
                    .count();
                (letters, body(address, format).len())
            }
            Kind::Regex(_) => return None,
        };
        Some(Closeness {
            matched: u32::try_from(matched).ok()?,
            total: u32::try_from(total).ok()?,
        })
    }

    /// `address` as built; `folded` the same, lower-cased when the rule ignores case.
    fn matches(&self, address: &str, folded: &str, format: Format) -> bool {
        match &self.kind {
            Kind::Prefix(text) => folded.starts_with(text.as_str()),
            Kind::Suffix(text) => folded.ends_with(text.as_str()),
            Kind::Contains(text) => folded.contains(text.as_str()),
            Kind::PrefixSuffix(prefix, suffix) => {
                folded.len() >= prefix.len() + suffix.len()
                    && folded.starts_with(prefix.as_str())
                    && folded.ends_with(suffix.as_str())
            }
            Kind::Repeat { count, character } => has_run(folded.as_bytes(), *count, *character),
            Kind::DigitsOnly => body(address, format).bytes().all(|b| b.is_ascii_digit()),
            Kind::LettersOnly => body(address, format)
                .bytes()
                .all(|b| matches!(b.to_ascii_lowercase(), b'a'..=b'f')),
            Kind::Regex(regex) => regex.is_match(address.as_bytes()),
        }
    }
}

fn body(address: &str, format: Format) -> &str {
    address
        .get(format.fixed_prefix().len()..)
        .unwrap_or_default()
}

/// Characters two texts share at their start (ASCII: bytes are characters).
fn common_prefix(a: &str, b: &str) -> usize {
    a.bytes().zip(b.bytes()).take_while(|(x, y)| x == y).count()
}

fn common_suffix(a: &str, b: &str) -> usize {
    a.bytes()
        .rev()
        .zip(b.bytes().rev())
        .take_while(|(x, y)| x == y)
        .count()
}

/// The longest run of one byte (of `character` when given).
fn longest_run(text: &[u8], character: Option<u8>) -> usize {
    let mut best = 0usize;
    let mut run = 0usize;
    let mut previous = None;
    for &byte in text {
        run = if Some(byte) == previous { run + 1 } else { 1 };
        previous = Some(byte);
        if character.is_none_or(|wanted| wanted == byte) {
            best = best.max(run);
        }
    }
    best
}

/// A run of `count` equal bytes (equal to `character` when given).
fn has_run(text: &[u8], count: usize, character: Option<u8>) -> bool {
    let mut run = 0usize;
    let mut previous = None;
    for &byte in text {
        run = if Some(byte) == previous { run + 1 } else { 1 };
        previous = Some(byte);
        if run >= count && character.is_none_or(|wanted| wanted == byte) {
            return true;
        }
    }
    false
}

/// Everything a pattern needs from its rule while it is parsed.
struct Context {
    format: Format,
    case_sensitive: bool,
}

impl Context {
    fn pattern(&self, spec: &PatternSpec) -> Result<Pattern, MinerError> {
        if self.format == Format::Xmr && !matches!(spec, PatternSpec::Prefix { .. }) {
            // The search tests the spend key alone; everything after the first characters
            // depends on the view key, which is derived only for hits.
            return Err(refuse(
                "Monero addresses can be searched by their start only",
            ));
        }
        let pattern = match spec {
            PatternSpec::Prefix { text } => self.prefix(text)?,
            PatternSpec::Suffix { text } => {
                let text = self.free_text(text, "the end")?;
                let filter = self.tail_filter(&text);
                let regex = format!("{}$", regex::escape(&text));
                self.with_estimate(Kind::Suffix(text), filter, &regex)?
            }
            PatternSpec::Contains { text } => {
                let text = self.free_text(text, "the text to find")?;
                let regex = regex::escape(&text);
                self.with_estimate(Kind::Contains(text), Filter::All, &regex)?
            }
            PatternSpec::PrefixSuffix { prefix, suffix } => self.prefix_suffix(prefix, suffix)?,
            PatternSpec::Repeat { count, character } => self.repeat(*count, *character)?,
            PatternSpec::DigitsOnly => {
                self.only_eth("only digits")?;
                self.with_estimate(Kind::DigitsOnly, Filter::All, "^0x[0-9]{40}$")?
            }
            PatternSpec::LettersOnly => {
                self.only_eth("only letters")?;
                self.with_estimate(Kind::LettersOnly, Filter::All, "^0x(?i:[a-f]){40}$")?
            }
            PatternSpec::Regex { pattern } => self.regex(pattern)?,
        };
        if pattern.probability <= 0.0 {
            return Err(refuse("no address of this format can match this pattern"));
        }
        Ok(pattern)
    }

    fn fold(&self, text: &str) -> String {
        if self.case_sensitive {
            text.to_owned()
        } else {
            text.to_ascii_lowercase()
        }
    }

    fn allowed(&self, ch: char) -> bool {
        let alphabet = self.format.alphabet();
        alphabet.contains(ch)
            || (!self.case_sensitive
                && alphabet
                    .chars()
                    .any(|known| known.eq_ignore_ascii_case(&ch)))
    }

    fn check_characters(&self, text: &str) -> Result<(), MinerError> {
        match text.chars().find(|ch| !self.allowed(*ch)) {
            Some(bad) => Err(refuse(format!(
                "{bad:?} never appears in {} addresses{}",
                self.format.name(),
                if self.case_sensitive && self.allowed_folded(bad) {
                    " in this case; try ignoring case"
                } else {
                    ""
                }
            ))),
            None => Ok(()),
        }
    }

    fn allowed_folded(&self, ch: char) -> bool {
        self.format
            .alphabet()
            .chars()
            .any(|known| known.eq_ignore_ascii_case(&ch))
    }

    fn body_length(&self) -> usize {
        estimate::address_length(self.format) - self.format.fixed_prefix().len()
    }

    /// Text for a suffix or a "contains": alphabet characters, not longer than the address.
    fn free_text(&self, text: &str, what: &str) -> Result<String, MinerError> {
        if text.is_empty() {
            return Err(refuse(format!("{what} is empty")));
        }
        if text.chars().count() > self.body_length() {
            return Err(refuse(format!("{what} is longer than the address")));
        }
        self.check_characters(text)?;
        Ok(self.fold(text))
    }

    /// The part of a prefix after the format's fixed start, checked.
    fn prefix_rest<'a>(&self, text: &'a str) -> Result<&'a str, MinerError> {
        let fixed = self.format.fixed_prefix();
        let starts = text.get(..fixed.len()).is_some_and(|head| {
            head == fixed || (!self.case_sensitive && head.eq_ignore_ascii_case(fixed))
        });
        if !starts {
            return Err(refuse(format!(
                "{} addresses start with {fixed}",
                self.format.name()
            )));
        }
        let rest = text.get(fixed.len()..).unwrap_or_default();
        if rest.is_empty() {
            return Err(refuse("nothing to search for after the fixed start"));
        }
        if rest.chars().count() > self.body_length() {
            return Err(refuse("longer than the address"));
        }
        if self.format == Format::Xmr && fixed.len() + rest.chars().count() > MONERO_BLOCK {
            return Err(refuse(format!(
                "a Monero start is at most {MONERO_BLOCK} characters"
            )));
        }
        self.check_characters(rest)?;
        Ok(rest)
    }

    fn prefix(&self, text: &str) -> Result<Pattern, MinerError> {
        let rest = self.prefix_rest(text)?;
        let whole = format!("{}{}", self.format.fixed_prefix(), rest);
        let (filter, exact) = self.prefix_filter(rest)?;
        let kind = Kind::Prefix(self.fold(&whole));
        if let Some(probability) = exact {
            return Ok(Pattern {
                kind,
                filter,
                probability,
            });
        }
        self.with_estimate(kind, filter, &format!("^{}", regex::escape(&whole)))
    }

    fn prefix_suffix(&self, prefix: &str, suffix: &str) -> Result<Pattern, MinerError> {
        let rest = self.prefix_rest(prefix)?;
        let whole = format!("{}{}", self.format.fixed_prefix(), rest);
        let suffix = self.free_text(suffix, "the end")?;
        if rest.chars().count() + suffix.chars().count() > self.body_length() {
            return Err(refuse(
                "the start and the end together are longer than the address",
            ));
        }
        let (filter, exact) = self.prefix_filter(rest)?;
        let positions = estimate::positions(self.format);
        let probability = if let Some(start) = exact {
            let end = format!("{}$", regex::escape(&suffix));
            start * estimate::probability(&end, !self.case_sensitive, &positions)?
        } else {
            let both = format!("^{}.*{}$", regex::escape(&whole), regex::escape(&suffix));
            estimate::probability(&both, !self.case_sensitive, &positions)?
        };
        Ok(Pattern {
            kind: Kind::PrefixSuffix(self.fold(&whole), suffix),
            filter,
            probability,
        })
    }

    /// The payload filter of a prefix and, for base58, its exact probability.
    fn prefix_filter(&self, rest: &str) -> Result<(Filter, Option<f64>), MinerError> {
        let shape = match self.format {
            Format::BtcP2pkh => Base58::Check(0x00),
            Format::BtcP2shP2wpkh => Base58::Check(0x05),
            Format::Tron => Base58::Check(0x41),
            Format::Sol => Base58::Plain,
            Format::Xmr => Base58::MoneroBlock,
            Format::BtcP2wpkh | Format::BtcP2tr => {
                return Ok((bits_filter(&rest.to_ascii_lowercase(), BECH32, 5), None));
            }
            Format::Tor => {
                // The first 51 characters are the public key's bits, 5 per character.
                return Ok((
                    bits_filter(&rest.to_ascii_lowercase(), format::BASE32, 5),
                    None,
                ));
            }
            Format::Eth => {
                return Ok((
                    bits_filter(&rest.to_ascii_lowercase(), "0123456789abcdef", 4),
                    None,
                ));
            }
        };
        // The base58 digits the ranges are computed from: for a zero version byte the leading
        // `1` stands for that byte and is not part of the number.
        let digits = |variant: &str| match shape {
            Base58::Check(0) | Base58::Plain => variant.to_owned(),
            Base58::Check(_) | Base58::MoneroBlock => {
                format!("{}{variant}", self.format.fixed_prefix())
            }
        };
        let variants = if self.case_sensitive {
            Some(vec![rest.to_owned()])
        } else {
            case_variants(rest)
        };
        let Some(variants) = variants else {
            return Ok((Filter::All, None));
        };
        let mut ranges = Vec::new();
        for variant in &variants {
            match shape.filter(&digits(variant)) {
                Ok(Filter::Ranges(found)) => ranges.extend(found),
                Ok(_) => return Ok((Filter::All, None)),
                // This spelling cannot occur; another case variant may.
                Err(_) => {}
            }
        }
        if ranges.is_empty() {
            return Err(refuse("no address of this format can start like that"));
        }
        let probability = ranges_share(&ranges);
        Ok((Filter::Ranges(ranges), Some(probability)))
    }

    fn tail_filter(&self, text: &str) -> Filter {
        if self.format != Format::Eth {
            return Filter::All;
        }
        let nibbles: Option<Vec<u8>> = text
            .chars()
            .map(|ch| ch.to_digit(16).and_then(|digit| u8::try_from(digit).ok()))
            .collect();
        nibbles.map_or(Filter::All, Filter::Tail)
    }

    fn repeat(&self, count: usize, character: Option<char>) -> Result<Pattern, MinerError> {
        if !(2..=MAX_REPEAT).contains(&count) {
            return Err(refuse(format!("a repeat is 2 to {MAX_REPEAT} characters")));
        }
        if count > self.body_length() {
            return Err(refuse("longer than the address"));
        }
        let character = match character {
            Some(ch) => {
                self.check_characters(&ch.to_string())?;
                let folded = if self.case_sensitive {
                    ch
                } else {
                    ch.to_ascii_lowercase()
                };
                Some(
                    u8::try_from(u32::from(folded))
                        .map_err(|_| refuse("not an address character"))?,
                )
            }
            None => None,
        };
        let candidates: Vec<char> = if let Some(byte) = character {
            vec![char::from(byte)]
        } else {
            let mut all: Vec<char> = self.fold(self.format.alphabet()).chars().collect();
            all.sort_unstable();
            all.dedup();
            all
        };
        let regex = candidates
            .iter()
            .map(|ch| format!("{}{{{count}}}", regex::escape(&ch.to_string())))
            .collect::<Vec<_>>()
            .join("|");
        self.with_estimate(Kind::Repeat { count, character }, Filter::All, &regex)
    }

    fn only_eth(&self, what: &str) -> Result<(), MinerError> {
        if self.format == Format::Eth {
            Ok(())
        } else {
            Err(refuse(format!("{what} applies to Ethereum addresses only")))
        }
    }

    fn regex(&self, pattern: &str) -> Result<Pattern, MinerError> {
        if pattern.is_empty() {
            return Err(refuse("the expression is empty"));
        }
        if pattern.chars().count() > MAX_REGEX {
            return Err(refuse(format!(
                "the expression is longer than {MAX_REGEX} characters"
            )));
        }
        let regex = RegexBuilder::new(pattern)
            .case_insensitive(!self.case_sensitive)
            .unicode(false)
            .size_limit(REGEX_SIZE_LIMIT)
            .dfa_size_limit(REGEX_SIZE_LIMIT)
            .build()
            .map_err(|_| refuse("not a valid expression (or too complex)"))?;
        self.with_estimate(Kind::Regex(regex), Filter::All, pattern)
    }

    fn with_estimate(
        &self,
        kind: Kind,
        filter: Filter,
        regex: &str,
    ) -> Result<Pattern, MinerError> {
        let probability = estimate::probability(
            regex,
            !self.case_sensitive,
            &estimate::positions(self.format),
        )?;
        Ok(Pattern {
            kind,
            filter,
            probability,
        })
    }
}

/// Every upper/lower-case spelling of `text` that base58 can write, or None if there are too many.
fn case_variants(text: &str) -> Option<Vec<String>> {
    let mut variants = vec![String::new()];
    for ch in text.chars() {
        let options: Vec<char> = [ch.to_ascii_lowercase(), ch.to_ascii_uppercase()]
            .into_iter()
            .filter(|option| BASE58.contains(*option))
            .fold(Vec::new(), |mut list, option| {
                if !list.contains(&option) {
                    list.push(option);
                }
                list
            });
        if variants.len() * options.len().max(1) > MAX_CASE_VARIANTS {
            return None;
        }
        variants = variants
            .iter()
            .flat_map(|start| options.iter().map(move |option| format!("{start}{option}")))
            .collect();
    }
    Some(variants)
}

/// The share of all payloads that the ranges cover (bounds of one length, as `Filter::Ranges`).
fn ranges_share(ranges: &[(Vec<u8>, Vec<u8>)]) -> f64 {
    let covered: BigUint = ranges
        .iter()
        .map(|(low, high)| BigUint::from_bytes_be(high) - BigUint::from_bytes_be(low) + 1u32)
        .sum();
    let width = ranges.first().map_or(0, |(low, _)| low.len());
    let total = BigUint::from(1u8) << (8 * u32::try_from(width).unwrap_or(u32::MAX));
    match (covered.to_f64(), total.to_f64()) {
        (Some(covered), Some(total)) => (covered / total).clamp(0.0, 1.0),
        _ => 0.0,
    }
}

/// The last `nibbles.len()` hex digits of the payload equal `nibbles`.
fn tail_equal(payload: &[u8], nibbles: &[u8]) -> bool {
    let total = payload.len() * 2;
    if nibbles.len() > total {
        return false;
    }
    nibbles.iter().enumerate().all(|(index, &want)| {
        let position = total - nibbles.len() + index;
        payload.get(position / 2).map(|byte| {
            if position.is_multiple_of(2) {
                byte >> 4
            } else {
                byte & 0x0f
            }
        }) == Some(want)
    })
}

fn bits_equal(payload: &[u8], value: &[u8], bits: usize) -> bool {
    let full = bits / 8;
    let (Some(head), Some(want)) = (payload.get(..full), value.get(..full)) else {
        return false;
    };
    if head != want {
        return false;
    }
    let partial = bits % 8;
    if partial == 0 {
        return true;
    }
    let mask = 0xffu8 << (8 - partial);
    match (payload.get(full), value.get(full)) {
        (Some(have), Some(want)) => have & mask == want & mask,
        _ => false,
    }
}

/// Each character is `width` bits of the payload, most significant first.
fn bits_filter(rest: &str, alphabet: &str, width: usize) -> Filter {
    let mut value = vec![0u8; (rest.len() * width).div_ceil(8)];
    let mut bit = 0usize;
    for ch in rest.chars() {
        let digit = alphabet.find(ch).unwrap_or_default();
        for shift in (0..width).rev() {
            if (digit >> shift) & 1 == 1
                && let Some(byte) = value.get_mut(bit / 8)
            {
                *byte |= 0x80 >> (bit % 8);
            }
            bit += 1;
        }
    }
    Filter::Bits { value, bits: bit }
}

fn base58_value(digits: &str) -> BigUint {
    digits.chars().fold(BigUint::ZERO, |acc, ch| {
        acc * 58u32 + u32::try_from(BASE58.find(ch).unwrap_or_default()).unwrap_or_default()
    })
}

fn to_payload(value: &BigUint, width: usize) -> Option<Vec<u8>> {
    let bytes = value.to_bytes_be();
    if bytes.len() > width {
        return None;
    }
    let mut out = vec![0u8; width];
    out.get_mut(width - bytes.len()..)?.copy_from_slice(&bytes);
    Some(out)
}

/// How a format writes its payload in base58.
#[derive(Clone, Copy)]
enum Base58 {
    /// Bitcoin/TRON base58check of `version ‖ 20-byte payload ‖ 4-byte checksum`.
    Check(u8),
    /// Solana: the 32-byte key as one number; each leading zero byte is a `1`.
    Plain,
    /// Monero's first block: `0x12 ‖ the first 7 bytes of the spend key`, 11 characters.
    MoneroBlock,
}

impl Base58 {
    /// Ranges of payloads whose text starts with `digits`: for a zero version byte, the text
    /// after its leading `1`; otherwise the whole text. Empty means the pattern never matches.
    fn filter(self, digits: &str) -> Result<Filter, MinerError> {
        match self {
            Base58::Check(version) => {
                if version == 0 && digits.starts_with('1') {
                    // More leading zero bytes: rare and narrow; the exact check handles it alone.
                    return Ok(Filter::All);
                }
                let base = BigUint::from(version) << 192u32;
                let end = &base + (BigUint::from(1u8) << 192u32);
                base58_ranges(digits, &base, &base, &end, 32, 20)
            }
            Base58::Plain => {
                if digits.starts_with('1') {
                    // A leading zero byte: rare; the exact check handles it alone.
                    return Ok(Filter::All);
                }
                // Without a leading zero byte the number is at least 2²⁴⁸.
                let floor = BigUint::from(1u8) << 248u32;
                let end = BigUint::from(1u8) << 256u32;
                base58_ranges(digits, &BigUint::ZERO, &floor, &end, 0, 32)
            }
            Base58::MoneroBlock => monero_block_ranges(digits),
        }
    }
}

/// Ranges of the first 7 bytes of a Monero spend key whose address starts with `digits` (at most
/// one block: the block is a fixed-width number, padded with `1`).
fn monero_block_ranges(digits: &str) -> Result<Filter, MinerError> {
    let length = digits.chars().count();
    if length > MONERO_BLOCK {
        return Err(refuse("longer than one block"));
    }
    let scale = BigUint::from(58u32).pow(u32::try_from(MONERO_BLOCK - length).unwrap_or(u32::MAX));
    let base = BigUint::from(format::MONERO_PREFIX) << 56u32;
    let end = &base + (BigUint::from(1u8) << 56u32);
    let prefix = base58_value(digits);
    let low = (&prefix * &scale).max(base.clone());
    let high = ((&prefix + 1u32) * &scale).min(end);
    if low >= high {
        return Err(refuse("no address of this format can start like that"));
    }
    match (
        to_payload(&(&low - &base), 7),
        to_payload(&(&high - 1u32 - &base), 7),
    ) {
        (Some(first), Some(last)) => Ok(Filter::Ranges(vec![(first, last)])),
        _ => Err(refuse("no address of this format can start like that")),
    }
}

/// Ranges of `width`-byte payloads whose base58 text starts with `digits`. The encoded number
/// lies in `[floor, end)`; the payload is `(number − offset) >> shift`.
fn base58_ranges(
    digits: &str,
    offset: &BigUint,
    floor: &BigUint,
    end: &BigUint,
    shift: u32,
    width: usize,
) -> Result<Filter, MinerError> {
    let prefix = base58_value(digits);
    let fixed = digits.chars().count();
    let mut ranges = Vec::new();
    for length in fixed..=MAX_BASE58_DIGITS {
        let scale = BigUint::from(58u32).pow(u32::try_from(length - fixed).unwrap_or(u32::MAX));
        let low_digits = if length == 1 {
            BigUint::ZERO
        } else {
            BigUint::from(58u32).pow(u32::try_from(length - 1).unwrap_or(u32::MAX))
        };
        let high_digits = BigUint::from(58u32).pow(u32::try_from(length).unwrap_or(u32::MAX));
        let low = (&prefix * &scale).max(low_digits).max(floor.clone());
        let high = ((&prefix + 1u32) * &scale)
            .min(high_digits)
            .min(end.clone());
        if low >= high {
            continue;
        }
        let first = (&low - offset) >> shift;
        let last = (&high - 1u32 - offset) >> shift;
        if let (Some(first), Some(last)) = (to_payload(&first, width), to_payload(&last, width)) {
            ranges.push((first, last));
        }
    }
    if ranges.is_empty() {
        return Err(MinerError::Pattern(
            "no address of this format can start like that".into(),
        ));
    }
    Ok(Filter::Ranges(ranges))
}
