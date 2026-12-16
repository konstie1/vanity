//! Test helper for `reference/cross_check.py`: reads private keys (hex, one per line) that the
//! test generated, prints the addresses of each key in every format, tab-separated, in the order
//! of `Format::ALL`. Two paths per key: the independent check (libsecp256k1) and the search's
//! fast path (k256, endomorphism variant 0 at offset 0 of a group). Never prints a key.
#![forbid(unsafe_code)]

use std::io::{self, BufRead, Write};

use anyhow::{Context, Result, bail};
use k256::ProjectivePoint;
use k256::elliptic_curve::ops::MulByGenerator;
use vanity_miner::check::derive_address;
use vanity_miner::format::{self, Format};
use vanity_miner::search::payload;
use vanity_miner::secret::SecretBytes;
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

fn main() -> Result<()> {
    let stdin = io::stdin();
    let mut out = io::BufWriter::new(io::stdout().lock());
    for line in stdin.lock().lines() {
        let key = parse_key(&line?)?;
        let mut fields = Vec::with_capacity(Format::ALL.len());
        for format in Format::ALL {
            let slow = derive_address(format, &key)?;
            if fast(format, &key)? != slow {
                bail!("fast path and check disagree for {}", format.name());
            }
            fields.push(slow);
        }
        writeln!(out, "{}", fields.join("\t"))?;
    }
    out.flush()?;
    Ok(())
}
