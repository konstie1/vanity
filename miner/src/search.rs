//! The search loop of one thread. It starts at a random private key `k` from the operating
//! system, walks the curve group by group (`walk`), and tests six keys per point.
//!
//! The only secret held here is the centre's key `k`. The private key of a hit is computed only
//! for that hit and handed to the independent check (`check::confirm`) before anything else.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use k256::elliptic_curve::ff::PrimeField;
use k256::elliptic_curve::ops::MulByGenerator;
use k256::{AffinePoint, ProjectivePoint, Scalar};
use zeroize::Zeroize;

use crate::error::MinerError;
use crate::format::{self, Format};
use crate::pattern::{BestMatch, Rule};
use crate::secret::{Key, SecretBytes, random_scalar};
use crate::walk::{self, Expanded, GROUP, Table, Variant};

/// A thread draws a new random start after this many groups (about 2³² keys).
pub const RESEED_AFTER_GROUPS: u64 = (1 << 32) / (GROUP * 6);

/// A candidate from the fast path: its private key and the address the fast path computed.
/// Not trusted yet: `check::confirm` decides.
#[derive(Debug)]
pub struct Candidate {
    pub key: Key,
    pub address: String,
}

/// Shared between the threads of one job.
#[derive(Debug, Default)]
pub struct Progress {
    pub keys: AtomicU64,
    pub stop: AtomicBool,
    /// The closest address so far that did not match (public data only).
    pub best: BestMatch,
}

/// Variants worth testing: for Taproot `±y` give the same x-only key, so three are enough.
pub fn variants(format: Format) -> &'static [Variant] {
    match format {
        Format::BtcP2tr => &TAPROOT_VARIANTS,
        _ => &Variant::ALL,
    }
}

const TAPROOT_VARIANTS: [Variant; 3] = [
    Variant {
        lambda_power: 0,
        negated: false,
    },
    Variant {
        lambda_power: 1,
        negated: false,
    },
    Variant {
        lambda_power: 2,
        negated: false,
    },
];

/// The payload the pattern filter sees for one variant of a point.
pub fn payload(format: Format, point: &Expanded, variant: Variant) -> Option<Vec<u8>> {
    let x = point.x(variant);
    match format {
        Format::BtcP2tr => taproot_output_x(x).map(Vec::from),
        Format::Eth | Format::Tron => Some(Vec::from(format::hash_payload(
            format,
            x,
            &point.y_bytes(variant),
            false,
        ))),
        _ => Some(Vec::from(format::hash_payload(
            format,
            x,
            &[0u8; 32],
            point.y_is_odd(variant),
        ))),
    }
}

/// x of the BIP-86 output key `Q = P' + H_TapTweak(x(P))·G`, where `P'` has even y.
fn taproot_output_x(x: &[u8; 32]) -> Option<[u8; 32]> {
    use k256::elliptic_curve::point::{AffineCoordinates, DecompressPoint};
    let tweak: Scalar = Option::from(Scalar::from_repr(format::tagged_hash("TapTweak", x).into()))?;
    let even: AffinePoint = Option::from(AffinePoint::decompress(&(*x).into(), 0u8.into()))?;
    let output =
        (ProjectivePoint::from(even) + ProjectivePoint::mul_by_generator(&tweak)).to_affine();
    Some(output.x().into())
}

fn signed_scalar(offset: i64) -> Scalar {
    let magnitude = Scalar::from(offset.unsigned_abs());
    if offset < 0 { -magnitude } else { magnitude }
}

/// Runs one thread until the stop flag is set or `on_candidate` returns false.
pub fn run_thread(
    pattern: &Rule,
    table: &Table,
    progress: &Arc<Progress>,
    mut on_candidate: impl FnMut(Candidate) -> Result<bool, MinerError>,
) -> Result<(), MinerError> {
    let format = pattern.format();
    let tested = variants(format);
    let keys_per_point = u64::try_from(tested.len()).map_err(|_| MinerError::Encoding)?;
    let beta = walk::beta();
    let mut scratch = Vec::new();
    let mut near = pattern.near();
    loop {
        let mut key = random_scalar()?;
        let Some(mut centre) =
            walk::Point::from_projective(&ProjectivePoint::mul_by_generator(&key))
        else {
            key.zeroize();
            continue;
        };
        for _ in 0..RESEED_AFTER_GROUPS {
            if progress.stop.load(Ordering::Relaxed) {
                key.zeroize();
                return Ok(());
            }
            let mut failure = None;
            let mut keep_going = true;
            let mut pending = 0u64;
            let next = walk::group(table, &centre, &mut scratch, |offset, point| {
                // Every 32 points: report progress and honour a stop (a Taproot group takes
                // seconds; a cancel must not wait for it).
                pending += keys_per_point;
                if offset % 32 == 0 {
                    progress.keys.fetch_add(pending, Ordering::Relaxed);
                    pending = 0;
                    if progress.stop.load(Ordering::Relaxed) {
                        keep_going = false;
                        return false;
                    }
                }
                let expanded = walk::expand(point, &beta);
                for (index, &variant) in tested.iter().enumerate() {
                    let Some(raw) = payload(format, &expanded, variant) else {
                        continue;
                    };
                    let hit = pattern.quick(&raw);
                    // The best partial match is shown for information: one key per point is
                    // enough, and the near filter on base58 ranges is not free.
                    if !hit && (index != 0 || !near.quick(&raw)) {
                        continue;
                    }
                    let address = match format::encode(format, &raw) {
                        Ok(address) => address,
                        Err(error) => {
                            failure = Some(error);
                            return false;
                        }
                    };
                    if !hit || !pattern.matches(&address) {
                        near.observe(pattern, &address, &progress.best);
                        continue;
                    }
                    let mut private = variant.apply(&(key + signed_scalar(offset)));
                    let candidate = Candidate {
                        key: Key::Secp256k1(SecretBytes::from_scalar(&private)),
                        address,
                    };
                    private.zeroize();
                    match on_candidate(candidate) {
                        Ok(true) => {}
                        Ok(false) => {
                            keep_going = false;
                            return false;
                        }
                        Err(error) => {
                            failure = Some(error);
                            return false;
                        }
                    }
                }
                true
            });
            if let Some(error) = failure {
                key.zeroize();
                return Err(error);
            }
            if !keep_going {
                key.zeroize();
                return Ok(());
            }
            progress.keys.fetch_add(pending, Ordering::Relaxed);
            match next {
                Some(Some(point)) => {
                    centre = point;
                    key += Scalar::from(GROUP);
                }
                // A zero denominator: start again from a fresh random key.
                _ => break,
            }
        }
        key.zeroize();
    }
}
