//! The independent check. From the private key alone, with a different elliptic-curve library
//! than the search's and without any state of the search, derive the address again: secp256k1
//! keys with libsecp256k1 (the `secp256k1` crate; the search uses `k256`), ed25519 keys with
//! `crrl` (the search uses `curve25519-dalek`). A candidate is kept only if both agree and the
//! pattern matches the result.

use crrl::ed25519;
use secp256k1::{PublicKey, Scalar, SecretKey};

use crate::error::MinerError;
use crate::format::{self, Curve, Format};
use crate::pattern::Rule;
use crate::search::Candidate;
use crate::secret::{Key, SecretBytes};

/// A candidate that passed the check.
#[derive(Debug)]
pub struct Confirmed {
    pub key: Key,
    pub address: String,
}

pub fn derive_address(format: Format, key: &SecretBytes) -> Result<String, MinerError> {
    let mut secret = SecretKey::from_secret_bytes(*key.expose())
        .map_err(|_| MinerError::CheckFailed(format.name()))?;
    let public = PublicKey::from_secret_key(&secret);
    secret.non_secure_erase();
    let compressed = public.serialize();
    match format {
        Format::BtcP2pkh | Format::BtcP2wpkh => {
            format::encode(format, &format::hash160(&compressed))
        }
        Format::BtcP2shP2wpkh => {
            let mut script = vec![0x00, 0x14];
            script.extend_from_slice(&format::hash160(&compressed));
            format::encode(format, &format::hash160(&script))
        }
        Format::BtcP2tr => {
            let (internal, _) = public.x_only_public_key();
            let tweak = format::tagged_hash("TapTweak", &internal.to_byte_array());
            let tweak =
                Scalar::from_be_bytes(tweak).map_err(|_| MinerError::CheckFailed("tweak"))?;
            let (output, _) = internal
                .add_tweak(&tweak)
                .map_err(|_| MinerError::CheckFailed(format.name()))?;
            format::encode(format, &output.to_byte_array())
        }
        Format::Eth | Format::Tron => {
            let uncompressed = public.serialize_uncompressed();
            let (_, xy) = uncompressed.split_first().ok_or(MinerError::Encoding)?;
            let digest = format::keccak256(xy);
            let payload: &[u8; 20] = digest.last_chunk().ok_or(MinerError::Encoding)?;
            format::encode(format, payload)
        }
        Format::Sol | Format::Tor | Format::Xmr => Err(MinerError::CheckFailed(format.name())),
    }
}

/// The address of a key in `format`, or `CheckFailed` when the key is not the kind the format
/// uses or is malformed.
pub fn derive_key_address(format: Format, key: &Key) -> Result<String, MinerError> {
    let refuse = || MinerError::CheckFailed(format.name());
    match (format.curve(), key) {
        (Curve::Secp256k1, Key::Secp256k1(secret)) => derive_address(format, secret),
        (Curve::Ed25519, Key::Ed25519Seed(seed)) if format == Format::Sol => {
            let private = ed25519::PrivateKey::from_seed(seed.expose());
            format::encode(format, &private.public_key.encoded)
        }
        (Curve::Ed25519, Key::TorExpanded(expanded)) if format == Format::Tor => {
            let scalar_bytes = expanded.expose().get(..32).ok_or_else(refuse)?;
            // Clamped as Tor and RFC 8032 expect: bits 0–2 and 255 clear, bit 254 set.
            let first = scalar_bytes.first().copied().ok_or_else(refuse)?;
            let last = scalar_bytes.last().copied().ok_or_else(refuse)?;
            if first & 0x07 != 0 || last & 0xc0 != 0x40 {
                return Err(refuse());
            }
            let scalar = ed25519::Scalar::decode_reduce(scalar_bytes);
            format::encode(format, &ed25519::Point::mulgen(&scalar).encode())
        }
        (Curve::Ed25519, Key::MoneroKeys(keys)) if format == Format::Xmr => {
            let (spend, given_view) = keys.expose().split_at(32);
            // A spend key must be canonical (reduced) and not zero, or wallets refuse it.
            let scalar = ed25519::Scalar::decode(spend).ok_or_else(refuse)?;
            if scalar.iszero() != 0 {
                return Err(refuse());
            }
            // The view key is the one wallets derive from the spend key, and no other.
            let view = ed25519::Scalar::decode_reduce(&format::keccak256(spend));
            if view.encode32().as_slice() != given_view {
                return Err(refuse());
            }
            let mut keys = [0u8; 64];
            let (left, right) = keys.split_at_mut(32);
            left.copy_from_slice(&ed25519::Point::mulgen(&scalar).encode());
            right.copy_from_slice(&ed25519::Point::mulgen(&view).encode());
            format::encode(format, &keys)
        }
        _ => Err(refuse()),
    }
}

pub fn confirm(pattern: &Rule, candidate: Candidate) -> Result<Confirmed, MinerError> {
    let address = derive_key_address(pattern.format(), &candidate.key)?;
    if address != candidate.address || !pattern.matches(&address) {
        return Err(MinerError::CheckFailed(pattern.format().name()));
    }
    Ok(Confirmed {
        key: candidate.key,
        address,
    })
}
