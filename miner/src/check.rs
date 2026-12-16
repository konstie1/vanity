//! The independent check. From the private key alone, with a different elliptic-curve library
//! (libsecp256k1 through the `secp256k1` crate) and without any state of the search, derive the
//! address again. A candidate is kept only if both agree and the pattern matches the result.

use secp256k1::{PublicKey, Scalar, SecretKey};

use crate::error::MinerError;
use crate::format::{self, Format};
use crate::pattern::Pattern;
use crate::search::Candidate;
use crate::secret::SecretBytes;

/// A candidate that passed the check.
#[derive(Debug)]
pub struct Confirmed {
    pub key: SecretBytes,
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
    }
}

pub fn confirm(pattern: &Pattern, candidate: Candidate) -> Result<Confirmed, MinerError> {
    let address = derive_address(pattern.format(), &candidate.key)?;
    if address != candidate.address || !pattern.matches(&address) {
        return Err(MinerError::CheckFailed(pattern.format().name()));
    }
    Ok(Confirmed {
        key: candidate.key,
        address,
    })
}
