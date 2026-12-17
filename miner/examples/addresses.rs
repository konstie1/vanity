//! Test helper for `reference/cross_check.py`: reads 32-byte secrets (hex, one per line) that the
//! test generated, prints the addresses of each in every format, tab-separated, in the order of
//! `Format::ALL`. Never prints a key. Two paths per key, which must agree:
//! - secp256k1 (the bytes as a big-endian scalar): the independent check (libsecp256k1) and the
//!   search's fast path (k256, endomorphism variant 0 at offset 0 of a group);
//! - ed25519 (the bytes as a Solana seed; clamped, as Tor's scalar; reduced mod ℓ, little-endian,
//!   as Monero's spend key): the independent check (crrl) and the fast path (curve25519-dalek).
#![forbid(unsafe_code)]

use std::io::{self, BufRead, Write};

use anyhow::{Context, Result, bail};
use curve25519_dalek::scalar::Scalar as EdScalar;
use k256::ProjectivePoint;
use k256::elliptic_curve::ops::MulByGenerator;
use vanity_miner::check::{derive_address, derive_key_address};
use vanity_miner::ed25519::{address_of, monero_view};
use vanity_miner::format::{self, Format};
use vanity_miner::search::payload;
use vanity_miner::secret::{Key, Secret64, SecretBytes};
use vanity_miner::walk::{self, Point, Variant};

fn parse_key(line: &str) -> Result<SecretBytes> {
    let line = line.trim();
    if line.len() != 64 {
        bail!("a key is 64 hex digits");
    }
    let mut bytes = [0u8; 32];
    for (index, byte) in bytes.iter_mut().enumerate() {
        let pair = line.get(index * 2..index * 2 + 2).context("hex")?;
        *byte = u8::from_str_radix(pair, 16).context("hex")?;
    }
    Ok(SecretBytes::from_array(bytes))
}

fn fast(format: Format, key: &SecretBytes) -> Result<String> {
    let scalar = key.to_scalar().context("key out of range")?;
    let point =
        Point::from_projective(&ProjectivePoint::mul_by_generator(&scalar)).context("identity")?;
    let expanded = walk::expand(&point, &walk::beta());
    let variant = Variant {
        lambda_power: 0,
        negated: false,
    };
    let raw = payload(format, &expanded, variant).context("payload")?;
    Ok(format::encode(format, &raw)?)
}

/// Both ed25519 paths for one format; `bytes` as described in the file header.
fn ed25519(format: Format, bytes: [u8; 32]) -> Result<String> {
    let (secret, key) = match format {
        Format::Sol => (bytes, Key::Ed25519Seed(SecretBytes::from_array(bytes))),
        Format::Tor => {
            let mut scalar = bytes;
            scalar[0] &= 0xf8;
            scalar[31] = (scalar[31] & 0x7f) | 0x40;
            let mut expanded = [0u8; 64];
            expanded[..32].copy_from_slice(&scalar);
            (scalar, Key::TorExpanded(Secret64::from_array(expanded)))
        }
        Format::Xmr => {
            let spend = EdScalar::from_bytes_mod_order(bytes);
            let mut both = [0u8; 64];
            both[..32].copy_from_slice(spend.as_bytes());
            both[32..].copy_from_slice(monero_view(&spend).as_bytes());
            (
                spend.to_bytes(),
                Key::MoneroKeys(Secret64::from_array(both)),
            )
        }
        _ => bail!("not an ed25519 format"),
    };
    let fast = address_of(format, &secret)?;
    let slow = derive_key_address(format, &key)?;
    if fast != slow {
        bail!("fast path and check disagree for {}", format.name());
    }
    Ok(slow)
}

fn main() -> Result<()> {
    let stdin = io::stdin();
    let mut out = io::BufWriter::new(io::stdout().lock());
    for line in stdin.lock().lines() {
        let key = parse_key(&line?)?;
        let mut fields = Vec::with_capacity(Format::ALL.len());
        for format in Format::SECP256K1 {
            let slow = derive_address(format, &key)?;
            if fast(format, &key)? != slow {
                bail!("fast path and check disagree for {}", format.name());
            }
            fields.push(slow);
        }
        for format in Format::ED25519 {
            fields.push(ed25519(format, *key.expose())?);
        }
        writeln!(out, "{}", fields.join("\t"))?;
    }
    out.flush()?;
    Ok(())
}
