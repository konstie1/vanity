//! Patterns. A pattern is parsed once: impossible ones are refused before any search, and each
//! gets a cheap filter on the raw payload, so that the address text is built only for candidates.
//! The filter may let through more than the pattern; the exact check on the text decides.

use num_bigint::BigUint;

use crate::error::MinerError;
use crate::format::Format;

const BASE58: &str = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const BECH32: &str = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
/// Longest base58 text of a 25-byte value, with margin; lengths beyond are simply empty ranges.
const MAX_BASE58_DIGITS: usize = 40;

#[derive(Clone, Debug, PartialEq, Eq)]
enum Filter {
    /// The first `bits` bits of the payload must equal those of `value`.
    Bits { value: Vec<u8>, bits: usize },
    /// The 20-byte payload must lie in one of the inclusive ranges (big-endian order).
    Ranges(Vec<([u8; 20], [u8; 20])>),
    /// No cheap filter; every candidate goes to the exact check.
    All,
}

/// "The address starts with `text`". Suffixes, regular expressions and the rest come with V2.
#[derive(Clone, Debug)]
pub struct Pattern {
    format: Format,
    text: String,
    case_sensitive: bool,
    filter: Filter,
}

impl Pattern {
    pub fn prefix(format: Format, text: &str, case_sensitive: bool) -> Result<Self, MinerError> {
        let fixed = format.fixed_prefix();
        let rest = text.strip_prefix(fixed).ok_or_else(|| {
            MinerError::Pattern(format!("{} addresses start with {fixed}", format.name()))
        })?;
        if rest.is_empty() {
            return Err(MinerError::Pattern(
                "nothing to search for after the fixed start".into(),
            ));
        }
        if let Some(bad) = rest.chars().find(|ch| !format.alphabet().contains(*ch)) {
            return Err(MinerError::Pattern(format!(
                "{bad:?} never appears in these addresses"
            )));
        }
        let case_sensitive = match format {
            Format::Eth => case_sensitive,
            // Base58 is always case-sensitive here; bech32 is lower case by definition.
            _ => true,
        };
        let filter = match format {
            Format::BtcP2pkh => base58_filter(0x00, rest)?,
            Format::BtcP2shP2wpkh => base58_filter(0x05, text)?,
            Format::Tron => base58_filter(0x41, text)?,
            Format::BtcP2wpkh | Format::BtcP2tr => {
                let limit = if format == Format::BtcP2wpkh { 32 } else { 52 };
                if rest.chars().count() > limit {
                    return Err(MinerError::Pattern("longer than the address".into()));
                }
                bits_filter(rest, BECH32, 5)
            }
            Format::Eth => {
                if rest.len() > 40 {
                    return Err(MinerError::Pattern("longer than the address".into()));
                }
                bits_filter(&rest.to_ascii_lowercase(), "0123456789abcdef", 4)
            }
        };
        Ok(Pattern {
            format,
            text: text.to_owned(),
            case_sensitive,
            filter,
        })
    }

    pub fn format(&self) -> Format {
        self.format
    }

    /// Cheap test on the raw payload. False means "certainly no match".
    pub fn quick(&self, payload: &[u8]) -> bool {
        match &self.filter {
            Filter::All => true,
            Filter::Bits { value, bits } => bits_equal(payload, value, *bits),
            Filter::Ranges(ranges) => match <&[u8; 20]>::try_from(payload) {
                Ok(fixed) => ranges
                    .iter()
                    .any(|(low, high)| low <= fixed && fixed <= high),
                Err(_) => false,
            },
        }
    }

    /// The exact test on the address text.
    pub fn matches(&self, address: &str) -> bool {
        if self.case_sensitive {
            address.starts_with(&self.text)
        } else {
            address
                .to_ascii_lowercase()
                .starts_with(&self.text.to_ascii_lowercase())
        }
    }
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

fn to_payload(value: &BigUint) -> Option<[u8; 20]> {
    let bytes = value.to_bytes_be();
    if bytes.len() > 20 {
        return None;
    }
    let mut out = [0u8; 20];
    out.get_mut(20 - bytes.len()..)?.copy_from_slice(&bytes);
    Some(out)
}

/// Ranges of 20-byte payloads whose base58check text (`version ‖ payload ‖ checksum`) starts
/// with `digits`. `digits` is the text after the leading `1` of a zero version byte, or the whole
/// text otherwise. An empty result means the pattern can never match.
fn base58_filter(version: u8, digits: &str) -> Result<Filter, MinerError> {
    if version == 0 && digits.starts_with('1') {
        // More leading zero bytes: rare and narrow; the exact check handles it alone.
        return Ok(Filter::All);
    }
    let base = BigUint::from(version) << 192u32;
    let end = &base + (BigUint::from(1u8) << 192u32);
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
        let low = (&prefix * &scale).max(low_digits).max(base.clone());
        let high = ((&prefix + 1u32) * &scale)
            .min(high_digits)
            .min(end.clone());
        if low >= high {
            continue;
        }
        let first = (&low - &base) >> 32u32;
        let last = (&high - 1u32 - &base) >> 32u32;
        if let (Some(first), Some(last)) = (to_payload(&first), to_payload(&last)) {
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
