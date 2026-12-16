//! Sealing a confirmed key to the account's public key (libsodium-compatible sealed box):
//! `crypto_box_seal(pk, version ‖ kind ‖ key ‖ address)`. Only the result leaves the miner.

use crypto_box::PublicKey;
use rand_core::OsRng;
use zeroize::Zeroizing;

use crate::check::Confirmed;
use crate::error::MinerError;

pub const FINDING_VERSION: u8 = 1;
/// `kind` of a secp256k1 private key (docs/design.md, "Sealed finding").
pub const KIND_SECP256K1: u8 = 1;

/// The account's X25519 public key. Parsing refuses anything but 32 bytes of hex.
#[derive(Clone, Debug)]
pub struct AccountKey(PublicKey);

impl AccountKey {
    pub fn from_hex(text: &str) -> Result<Self, MinerError> {
        let text = text.trim();
        if text.len() != 64 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(MinerError::AccountKey);
        }
        let mut bytes = [0u8; 32];
        for (index, byte) in bytes.iter_mut().enumerate() {
            let pair = text
                .get(index * 2..index * 2 + 2)
                .ok_or(MinerError::AccountKey)?;
            *byte = u8::from_str_radix(pair, 16).map_err(|_| MinerError::AccountKey)?;
        }
        Ok(AccountKey(PublicKey::from(bytes)))
    }
}

pub fn seal(account: &AccountKey, confirmed: &Confirmed) -> Result<Vec<u8>, MinerError> {
    let mut plaintext = Zeroizing::new(Vec::with_capacity(2 + 32 + confirmed.address.len()));
    plaintext.push(FINDING_VERSION);
    plaintext.push(KIND_SECP256K1);
    plaintext.extend_from_slice(confirmed.key.expose());
    plaintext.extend_from_slice(confirmed.address.as_bytes());
    account
        .0
        .seal(&mut OsRng, &plaintext)
        .map_err(|_| MinerError::Seal)
}
