//! Private scalars. They zero their memory on drop and cannot be printed.

use k256::Scalar;
use k256::elliptic_curve::ff::PrimeField;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::MinerError;

/// A secp256k1 private key as 32 big-endian bytes. No `Debug`, no `Display`, no `Clone`.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SecretBytes([u8; 32]);

impl SecretBytes {
    pub fn expose(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn from_scalar(scalar: &Scalar) -> Self {
        let mut bytes = scalar.to_bytes();
        let out = SecretBytes(bytes.into());
        bytes.zeroize();
        out
    }

    /// Only for tests and the checks that receive a key from a caller.
    pub fn from_array(bytes: [u8; 32]) -> Self {
        SecretBytes(bytes)
    }

    pub fn to_scalar(&self) -> Option<Scalar> {
        Option::from(Scalar::from_repr(self.0.into()))
    }
}

/// Never prints the key: `Debug` exists only so that types holding one can derive it.
impl std::fmt::Debug for SecretBytes {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("SecretBytes(redacted)")
    }
}

/// A uniformly random non-zero scalar from the operating system (`getrandom`), by rejection.
pub fn random_scalar() -> Result<Scalar, MinerError> {
    loop {
        let mut bytes = [0u8; 32];
        getrandom::fill(&mut bytes).map_err(|_| MinerError::Randomness)?;
        let candidate: Option<Scalar> = Option::from(Scalar::from_repr(bytes.into()));
        bytes.zeroize();
        if let Some(scalar) = candidate
            && !bool::from(scalar.is_zero())
        {
            return Ok(scalar);
        }
    }
}

/// A 64-byte secret (Tor's expanded ed25519 key: scalar ‖ signing prefix). Same rules as
/// `SecretBytes`: wiped on drop, never printed, never cloned.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Secret64([u8; 64]);

impl Secret64 {
    pub fn expose(&self) -> &[u8; 64] {
        &self.0
    }

    pub fn from_array(bytes: [u8; 64]) -> Self {
        Secret64(bytes)
    }
}

impl std::fmt::Debug for Secret64 {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Secret64(redacted)")
    }
}

/// The private key of a finding, as its network stores it. The variant is the `kind` byte of
/// the sealed finding (docs/design.md, "Sealed finding").
#[derive(Debug)]
pub enum Key {
    /// secp256k1 scalar, 32 bytes big-endian (Bitcoin, Ethereum, TRON).
    Secp256k1(SecretBytes),
    /// ed25519 seed, 32 bytes (Solana: the first half of a `solana-keygen` key file).
    Ed25519Seed(SecretBytes),
    /// Expanded ed25519 secret, 64 bytes: clamped scalar (little-endian) ‖ prefix (Tor v3).
    TorExpanded(Secret64),
    /// Monero private spend key ‖ private view key, 32 + 32 bytes little-endian; the view key is
    /// keccak256(spend) mod ℓ, as wallets restored from the spend key (or its mnemonic) derive it.
    /// The browser cannot compute Keccak, so the miner hands it over.
    MoneroKeys(Secret64),
}

impl Key {
    pub fn kind(&self) -> u8 {
        match self {
            Key::Secp256k1(_) => 1,
            Key::Ed25519Seed(_) => 2,
            Key::TorExpanded(_) => 3,
            Key::MoneroKeys(_) => 4,
        }
    }

    pub fn expose(&self) -> &[u8] {
        match self {
            Key::Secp256k1(bytes) | Key::Ed25519Seed(bytes) => bytes.expose(),
            Key::TorExpanded(bytes) | Key::MoneroKeys(bytes) => bytes.expose(),
        }
    }
}
