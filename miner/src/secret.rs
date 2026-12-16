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
