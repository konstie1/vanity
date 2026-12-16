//! Address formats of the secp256k1 networks: from public-key coordinates to the raw payload,
//! and from the payload to the address text. Pure functions, no randomness, no secrets.

use bech32::hrp;
use ripemd::Ripemd160;
use sha2::{Digest, Sha256};
use sha3::Keccak256;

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
}

impl Format {
    pub const ALL: [Format; 6] = [
        Format::BtcP2pkh,
        Format::BtcP2shP2wpkh,
        Format::BtcP2wpkh,
        Format::BtcP2tr,
        Format::Eth,
        Format::Tron,
    ];

    pub fn parse(name: &str) -> Result<Self, MinerError> {
        match name {
            "btc-p2pkh" => Ok(Format::BtcP2pkh),
            "btc-p2sh-p2wpkh" => Ok(Format::BtcP2shP2wpkh),
            "btc-p2wpkh" => Ok(Format::BtcP2wpkh),
            "btc-p2tr" => Ok(Format::BtcP2tr),
            "eth" => Ok(Format::Eth),
            "tron" => Ok(Format::Tron),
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
        }
    }

    /// Characters an address may contain after the fixed prefix.
    pub fn alphabet(self) -> &'static str {
        match self {
            Format::BtcP2pkh | Format::BtcP2shP2wpkh | Format::Tron => {
                "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
            }
            Format::BtcP2wpkh | Format::BtcP2tr => "qpzry9x8gf2tvdw0s3jn54khce6mua7l",
            Format::Eth => "0123456789abcdefABCDEF",
        }
    }

    /// Whether the payload depends on y (and not only on x and the parity of y).
    pub fn needs_full_y(self) -> bool {
        matches!(self, Format::Eth | Format::Tron)
    }
}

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
    }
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
