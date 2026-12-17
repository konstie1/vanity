//! Address formats: from public keys to the raw payload, and from the payload to the address
//! text. Pure functions, no randomness, no secrets.

use bech32::hrp;
use ripemd::Ripemd160;
use sha2::{Digest, Sha256};
use sha3::{Keccak256, Sha3_256};

use crate::error::MinerError;

/// One address format. The payload is what the address encodes (a hash or an x coordinate).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Format {
    /// Bitcoin `1…`: base58check(0x00 ‖ hash160(compressed key)).
    BtcP2pkh,
    /// Bitcoin `3…`: base58check(0x05 ‖ hash160(0x00 0x14 ‖ hash160(compressed key))).
    BtcP2shP2wpkh,
    /// Bitcoin `bc1q…`: bech32, witness v0, hash160(compressed key).
    BtcP2wpkh,
    /// Bitcoin `bc1p…`: bech32m, witness v1, x of the BIP-86 output key.
    BtcP2tr,
    /// Ethereum `0x…`: the last 20 bytes of keccak256(x ‖ y), EIP-55 case.
    Eth,
    /// TRON `T…`: base58check(0x41 ‖ the Ethereum payload).
    Tron,
    /// Solana: base58 of the ed25519 public key; the payload is that key.
    Sol,
    /// Tor v3 onion service name (without `.onion`): base32(key ‖ checksum ‖ 0x03); the
    /// payload is the ed25519 public key.
    Tor,
    /// Monero standard address `4…`: Monero base58 of 0x12 ‖ spend key ‖ view key ‖ checksum;
    /// the payload is the public spend key ‖ public view key (64 bytes).
    Xmr,
}

/// The curve a format's keys live on: it decides which search runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Curve {
    Secp256k1,
    Ed25519,
}

impl Format {
    pub const ALL: [Format; 9] = [
        Format::BtcP2pkh,
        Format::BtcP2shP2wpkh,
        Format::BtcP2wpkh,
        Format::BtcP2tr,
        Format::Eth,
        Format::Tron,
        Format::Sol,
        Format::Tor,
        Format::Xmr,
    ];

    pub const SECP256K1: [Format; 6] = [
        Format::BtcP2pkh,
        Format::BtcP2shP2wpkh,
        Format::BtcP2wpkh,
        Format::BtcP2tr,
        Format::Eth,
        Format::Tron,
    ];

    pub const ED25519: [Format; 3] = [Format::Sol, Format::Tor, Format::Xmr];

    pub fn curve(self) -> Curve {
        match self {
            Format::BtcP2pkh
            | Format::BtcP2shP2wpkh
            | Format::BtcP2wpkh
            | Format::BtcP2tr
            | Format::Eth
            | Format::Tron => Curve::Secp256k1,
            Format::Sol | Format::Tor | Format::Xmr => Curve::Ed25519,
        }
    }

    /// Whether the address text has letter case (bech32 and onion names are lower case only).
    pub fn has_case(self) -> bool {
        !matches!(self, Format::BtcP2wpkh | Format::BtcP2tr | Format::Tor)
    }

    pub fn parse(name: &str) -> Result<Self, MinerError> {
        match name {
            "btc-p2pkh" => Ok(Format::BtcP2pkh),
            "btc-p2sh-p2wpkh" => Ok(Format::BtcP2shP2wpkh),
            "btc-p2wpkh" => Ok(Format::BtcP2wpkh),
            "btc-p2tr" => Ok(Format::BtcP2tr),
            "eth" => Ok(Format::Eth),
            "tron" => Ok(Format::Tron),
            "sol" => Ok(Format::Sol),
            "tor" => Ok(Format::Tor),
            "xmr" => Ok(Format::Xmr),
            _ => Err(MinerError::UnknownFormat),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Format::BtcP2pkh => "btc-p2pkh",
            Format::BtcP2shP2wpkh => "btc-p2sh-p2wpkh",
            Format::BtcP2wpkh => "btc-p2wpkh",
            Format::BtcP2tr => "btc-p2tr",
            Format::Eth => "eth",
            Format::Tron => "tron",
            Format::Sol => "sol",
            Format::Tor => "tor",
            Format::Xmr => "xmr",
        }
    }

    /// The text every address of this format starts with.
    pub fn fixed_prefix(self) -> &'static str {
        match self {
            Format::BtcP2pkh => "1",
            Format::BtcP2shP2wpkh => "3",
            Format::BtcP2wpkh => "bc1q",
            Format::BtcP2tr => "bc1p",
            Format::Eth => "0x",
            Format::Tron => "T",
            Format::Sol | Format::Tor => "",
            Format::Xmr => "4",
        }
    }

    /// Characters an address may contain after the fixed prefix.
    pub fn alphabet(self) -> &'static str {
        match self {
            Format::BtcP2pkh | Format::BtcP2shP2wpkh | Format::Tron | Format::Sol | Format::Xmr => {
                "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
            }
            Format::BtcP2wpkh | Format::BtcP2tr => "qpzry9x8gf2tvdw0s3jn54khce6mua7l",
            Format::Eth => "0123456789abcdefABCDEF",
            Format::Tor => BASE32,
        }
    }

    /// Whether the payload depends on y (and not only on x and the parity of y).
    pub fn needs_full_y(self) -> bool {
        matches!(self, Format::Eth | Format::Tron)
    }
}

/// RFC 4648 base32, lower case, as onion names write it.
pub const BASE32: &str = "abcdefghijklmnopqrstuvwxyz234567";
const BASE58: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
/// Monero's network byte of a standard main-net address.
pub const MONERO_PREFIX: u8 = 0x12;

pub fn hash160(data: &[u8]) -> [u8; 20] {
    Ripemd160::digest(Sha256::digest(data)).into()
}

pub fn keccak256(data: &[u8]) -> [u8; 32] {
    Keccak256::digest(data).into()
}

/// The 33-byte SEC1 compressed encoding of (x, parity of y).
pub fn compressed(x: &[u8; 32], y_is_odd: bool) -> [u8; 33] {
    let mut out = [0u8; 33];
    let (head, tail) = out.split_at_mut(1);
    head.copy_from_slice(&[if y_is_odd { 0x03 } else { 0x02 }]);
    tail.copy_from_slice(x);
    out
}

/// Payload of the hash-based formats; Taproot is handled apart (it needs curve arithmetic).
pub fn hash_payload(format: Format, x: &[u8; 32], y: &[u8; 32], y_is_odd: bool) -> [u8; 20] {
    match format {
        Format::BtcP2pkh | Format::BtcP2wpkh | Format::BtcP2tr => hash160(&compressed(x, y_is_odd)),
        Format::BtcP2shP2wpkh => {
            let mut script = [0u8; 22];
            let (head, tail) = script.split_at_mut(2);
            head.copy_from_slice(&[0x00, 0x14]);
            tail.copy_from_slice(&hash160(&compressed(x, y_is_odd)));
            hash160(&script)
        }
        Format::Eth | Format::Tron => {
            let mut xy = [0u8; 64];
            let (left, right) = xy.split_at_mut(32);
            left.copy_from_slice(x);
            right.copy_from_slice(y);
            let digest = keccak256(&xy);
            let (_, tail) = digest.split_last_chunk::<20>().unwrap_or((&[], &[0u8; 20]));
            *tail
        }
        // Not hash-based: their payload is the public key itself (`ed25519.rs`).
        Format::Sol | Format::Tor | Format::Xmr => [0u8; 20],
    }
}

fn base58check(version: u8, payload: &[u8]) -> String {
    let mut data = Vec::with_capacity(1 + payload.len());
    data.push(version);
    data.extend_from_slice(payload);
    bs58::encode(data).with_check().into_string()
}

/// Lower-case hex of bytes.
#[must_use]
pub fn hex_lower(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        for nibble in [byte >> 4, byte & 0x0f] {
            out.push(char::from(
                DIGITS.get(usize::from(nibble)).copied().unwrap_or(b'0'),
            ));
        }
    }
    out
}

/// EIP-55: a hex letter is upper case where the matching nibble of keccak(lower hex) is ≥ 8.
pub fn eip55(payload: &[u8; 20]) -> String {
    let lower = hex_lower(payload);
    let digest = keccak256(lower.as_bytes());
    let mut out = String::with_capacity(42);
    out.push_str("0x");
    for (index, ch) in lower.chars().enumerate() {
        let byte = digest.get(index / 2).copied().unwrap_or_default();
        let nibble = if index % 2 == 0 {
            byte >> 4
        } else {
            byte & 0x0f
        };
        out.push(if nibble >= 8 {
            ch.to_ascii_uppercase()
        } else {
            ch
        });
    }
    out
}

/// The address text of a payload: 20 bytes, or 32 (an x coordinate) for Taproot.
pub fn encode(format: Format, payload: &[u8]) -> Result<String, MinerError> {
    match format {
        Format::BtcP2pkh => Ok(base58check(0x00, payload)),
        Format::BtcP2shP2wpkh => Ok(base58check(0x05, payload)),
        Format::Tron => Ok(base58check(0x41, payload)),
        Format::BtcP2wpkh => {
            bech32::segwit::encode_v0(hrp::BC, payload).map_err(|_| MinerError::Encoding)
        }
        Format::BtcP2tr => {
            bech32::segwit::encode_v1(hrp::BC, payload).map_err(|_| MinerError::Encoding)
        }
        Format::Eth => {
            let fixed: [u8; 20] = payload.try_into().map_err(|_| MinerError::Encoding)?;
            Ok(eip55(&fixed))
        }
        Format::Sol => {
            let fixed: [u8; 32] = payload.try_into().map_err(|_| MinerError::Encoding)?;
            Ok(bs58::encode(fixed).into_string())
        }
        Format::Tor => {
            let fixed: [u8; 32] = payload.try_into().map_err(|_| MinerError::Encoding)?;
            Ok(onion(&fixed))
        }
        Format::Xmr => {
            let fixed: [u8; 64] = payload.try_into().map_err(|_| MinerError::Encoding)?;
            Ok(monero_address(&fixed))
        }
    }
}

/// Tor v3 (rend-spec-v3, "Encoding onion addresses"): base32(key ‖ checksum ‖ version), where
/// checksum = SHA3-256(".onion checksum" ‖ key ‖ version)[..2] and version = 3.
pub fn onion(key: &[u8; 32]) -> String {
    let mut hasher = Sha3_256::new();
    hasher.update(b".onion checksum");
    hasher.update(key);
    hasher.update([3u8]);
    let checksum = hasher.finalize();
    let mut data = [0u8; 35];
    let (head, tail) = data.split_at_mut(32);
    head.copy_from_slice(key);
    tail.copy_from_slice(&[
        checksum.first().copied().unwrap_or_default(),
        checksum.get(1).copied().unwrap_or_default(),
        3,
    ]);
    base32(&data)
}

/// RFC 4648 base32 without padding, lower case. 35 bytes give exactly 56 characters.
fn base32(data: &[u8]) -> String {
    let alphabet = BASE32.as_bytes();
    let mut out = String::with_capacity(data.len() * 8 / 5 + 1);
    let mut buffer = 0u16;
    let mut bits = 0u32;
    for &byte in data {
        buffer = (buffer << 8) | u16::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            let digit = usize::from((buffer >> bits) & 0x1f);
            out.push(char::from(alphabet.get(digit).copied().unwrap_or(b'a')));
        }
        buffer &= (1u16 << bits) - 1;
    }
    if bits > 0 {
        let digit = usize::from((buffer << (5 - bits)) & 0x1f);
        out.push(char::from(alphabet.get(digit).copied().unwrap_or(b'a')));
    }
    out
}

/// Monero standard address of a public spend key ‖ public view key.
pub fn monero_address(keys: &[u8; 64]) -> String {
    let mut data = Vec::with_capacity(69);
    data.push(MONERO_PREFIX);
    data.extend_from_slice(keys);
    let digest = keccak256(&data);
    data.extend_from_slice(digest.get(..4).unwrap_or_default());
    monero_base58(&data)
}

/// Monero's base58: 8-byte blocks, each written as a fixed-width big-endian base58 number
/// (11 characters for a full block; fewer for the last, shorter block), left-padded with `1`.
pub fn monero_base58(data: &[u8]) -> String {
    const WIDTH: [usize; 9] = [0, 2, 3, 5, 6, 7, 9, 10, 11];
    let mut out = String::with_capacity(data.len().div_ceil(8) * 11);
    for block in data.chunks(8) {
        let width = WIDTH.get(block.len()).copied().unwrap_or_default();
        out.push_str(&monero_block(block, width));
    }
    out
}

/// One Monero base58 block of at most 8 bytes, `width` characters.
pub fn monero_block(block: &[u8], width: usize) -> String {
    let mut value = block
        .iter()
        .fold(0u64, |acc, &byte| (acc << 8) | u64::from(byte));
    let mut digits = vec![b'1'; width];
    for slot in digits.iter_mut().rev() {
        *slot = BASE58
            .get(usize::try_from(value % 58).unwrap_or_default())
            .copied()
            .unwrap_or(b'1');
        value /= 58;
    }
    String::from_utf8(digits).unwrap_or_default()
}

/// BIP-340 tagged hash: sha256(sha256(tag) ‖ sha256(tag) ‖ data).
pub fn tagged_hash(tag: &str, data: &[u8]) -> [u8; 32] {
    let tag_hash = Sha256::digest(tag.as_bytes());
    let mut hasher = Sha256::new();
    hasher.update(tag_hash);
    hasher.update(tag_hash);
    hasher.update(data);
    hasher.finalize().into()
}
