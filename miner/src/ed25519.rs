//! The search loop of one thread for the ed25519 formats (Solana, Tor v3, Monero), on
//! `curve25519-dalek`. Batches of `BATCH` public keys are compressed with one shared field
//! inversion; the pattern filter sees the compressed keys.
//!
//! - Tor and Monero walk the curve by point addition, as mkp224o does: from a random secret `a`
//!   with `A = a·B`, the next keys are `A + 8·B` (Tor: the expanded key's scalar stays clamped)
//!   or `A + B` (Monero: the spend key stays a reduced scalar). One addition per key.
//! - Solana keys are seeds (the key file of `solana-keygen` holds the seed), and a seed goes
//!   through SHA-512 before it becomes a scalar: no walk is possible, every key is a full
//!   key generation.
//!
//! Secrets held here: the walk's start (`a` or `s`) and a batch of Solana seeds. A hit's key is
//! computed only for that hit and handed to the independent check first.

use std::sync::Arc;
use std::sync::atomic::Ordering;

use curve25519_dalek::constants::ED25519_BASEPOINT_POINT;
use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::scalar::Scalar;
use sha2::{Digest, Sha512};
use zeroize::{Zeroize, Zeroizing};

use crate::error::MinerError;
use crate::format::{self, Format};
use crate::pattern::{BestMatch, Near, Rule};
use crate::search::{Candidate, Progress};
use crate::secret::{Key, Secret64, SecretBytes};

/// Keys per batch: one field inversion for all of them.
pub const BATCH: usize = 256;
/// A walk draws a new random start after this many batches (2³² keys).
pub const RESEED_AFTER_BATCHES: u64 = (1 << 32) / 256;
const BATCH_U64: u64 = 256;

/// Runs one thread until the stop flag is set or `on_candidate` returns false.
pub fn run_thread(
    rule: &Rule,
    progress: &Arc<Progress>,
    on_candidate: impl FnMut(Candidate) -> Result<bool, MinerError>,
) -> Result<(), MinerError> {
    match rule.format() {
        Format::Tor => walk(rule, progress, &Walk::Tor, on_candidate),
        Format::Xmr => walk(rule, progress, &Walk::Monero, on_candidate),
        Format::Sol => solana(rule, progress, on_candidate),
        Format::BtcP2pkh
        | Format::BtcP2shP2wpkh
        | Format::BtcP2wpkh
        | Format::BtcP2tr
        | Format::Eth
        | Format::Tron => Err(MinerError::UnknownFormat),
    }
}

/// What one tested key leads to: go on, or stop this thread.
enum Step {
    Continue,
    Stop,
}

/// Adds the keys of a batch to the shared counter and reports whether the job was stopped.
fn account(progress: &Progress, keys: u64) -> Step {
    progress.keys.fetch_add(keys, Ordering::Relaxed);
    if progress.stop.load(Ordering::Relaxed) {
        Step::Stop
    } else {
        Step::Continue
    }
}

fn deliver(
    on_candidate: &mut impl FnMut(Candidate) -> Result<bool, MinerError>,
    candidate: Candidate,
) -> Result<Step, MinerError> {
    Ok(if on_candidate(candidate)? {
        Step::Continue
    } else {
        Step::Stop
    })
}

/// The two walks by point addition.
enum Walk {
    Tor,
    Monero,
}

impl Walk {
    /// The secret scalar's step per key.
    fn step(&self) -> u64 {
        match self {
            Walk::Tor => 8,
            Walk::Monero => 1,
        }
    }
}

/// A batch of points on the heap (40 KiB: too much for a thread's stack).
fn point_buffer() -> Result<Box<[EdwardsPoint; BATCH]>, MinerError> {
    vec![EdwardsPoint::default(); BATCH]
        .into_boxed_slice()
        .try_into()
        .map_err(|_| MinerError::Encoding)
}

/// `points[i] = start + i·step` and the point after the last one.
fn fill(
    points: &mut [EdwardsPoint; BATCH],
    start: EdwardsPoint,
    step: &EdwardsPoint,
) -> EdwardsPoint {
    let mut current = start;
    for slot in points.iter_mut() {
        *slot = current;
        current += step;
    }
    current
}

fn walk(
    rule: &Rule,
    progress: &Arc<Progress>,
    kind: &Walk,
    mut on_candidate: impl FnMut(Candidate) -> Result<bool, MinerError>,
) -> Result<(), MinerError> {
    let step = ED25519_BASEPOINT_POINT * Scalar::from(kind.step());
    let mut points = point_buffer()?;
    let mut near = rule.near();
    loop {
        let start = match kind {
            Walk::Tor => WalkStart::tor()?,
            Walk::Monero => WalkStart::monero()?,
        };
        let mut next = start.point;
        for batch in 0..RESEED_AFTER_BATCHES {
            next = fill(&mut points, next, &step);
            let compressed = EdwardsPoint::compress_batch(&points);
            for (index, key) in compressed.iter().enumerate() {
                let public = key.to_bytes();
                if !rule.quick(&public) {
                    if near.quick(&public) {
                        observe_public(rule, kind, &public, &mut near, &progress.best)?;
                    }
                    continue;
                }
                let offset =
                    batch * BATCH_U64 + u64::try_from(index).map_err(|_| MinerError::Encoding)?;
                let candidate = match kind {
                    Walk::Tor => tor_candidate(rule, &start, offset, &public)?,
                    Walk::Monero => monero_candidate(rule, &start, offset, &public)?,
                };
                let Some(candidate) = candidate else {
                    observe_public(rule, kind, &public, &mut near, &progress.best)?;
                    continue;
                };
                if matches!(deliver(&mut on_candidate, candidate)?, Step::Stop) {
                    return Ok(());
                }
            }
            if matches!(account(progress, BATCH_U64), Step::Stop) {
                return Ok(());
            }
        }
    }
}

/// Scores a key that did not match. For Monero only the first block of the address is known
/// without the view key; it carries everything a Monero rule looks at (a start of ≤ 11
/// characters).
fn observe_public(
    rule: &Rule,
    kind: &Walk,
    public: &[u8; 32],
    near: &mut Near,
    best: &BestMatch,
) -> Result<(), MinerError> {
    let address = match kind {
        Walk::Tor => format::encode(Format::Tor, public)?,
        Walk::Monero => {
            let mut block = [0u8; 8];
            block[0] = format::MONERO_PREFIX;
            block[1..].copy_from_slice(public.get(..7).ok_or(MinerError::Encoding)?);
            format!("{}…", format::monero_block(&block, 11))
        }
    };
    near.observe(rule, &address, best);
    Ok(())
}

/// The secret start of a walk: Tor's expanded key (scalar ‖ prefix) or Monero's spend scalar
/// (in the first 32 bytes), and its point. Wiped on drop.
struct WalkStart {
    secret: Zeroizing<[u8; 64]>,
    point: EdwardsPoint,
}

impl WalkStart {
    /// A random expanded key: the scalar half is clamped as RFC 8032 clamps (bit 254 set, bits
    /// 0–2 and 255 clear); the prefix half is random. Adding multiples of 8 keeps bits 0–2
    /// clear; a walk adds less than 2³⁶, so bit 255 is reached only from a start within 2³⁶ of
    /// 2²⁵⁵ (chance 2⁻²¹⁸), and the independent check refuses such a key.
    fn tor() -> Result<Self, MinerError> {
        let mut secret = Zeroizing::new([0u8; 64]);
        getrandom::fill(secret.as_mut_slice()).map_err(|_| MinerError::Randomness)?;
        let scalar_bytes = clamp(&secret)?;
        let point = EdwardsPoint::mul_base_clamped(scalar_bytes);
        let (head, _) = secret.split_at_mut(32);
        head.copy_from_slice(&scalar_bytes);
        let mut wipe = scalar_bytes;
        wipe.zeroize();
        Ok(WalkStart { secret, point })
    }

    /// A random non-zero reduced scalar, from 64 random bytes reduced mod ℓ.
    fn monero() -> Result<Self, MinerError> {
        loop {
            let mut wide = Zeroizing::new([0u8; 64]);
            getrandom::fill(wide.as_mut_slice()).map_err(|_| MinerError::Randomness)?;
            let mut scalar = Scalar::from_bytes_mod_order_wide(&wide);
            if scalar == Scalar::ZERO {
                continue;
            }
            let point = EdwardsPoint::mul_base(&scalar);
            let mut secret = Zeroizing::new([0u8; 64]);
            if let Some(head) = secret.get_mut(..32) {
                head.copy_from_slice(scalar.as_bytes());
            }
            scalar.zeroize();
            return Ok(WalkStart { secret, point });
        }
    }

    fn scalar_bytes(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        if let Some(head) = self.secret.get(..32) {
            out.copy_from_slice(head);
        }
        out
    }
}

/// RFC 8032 clamping of the first half of `bytes`.
fn clamp(bytes: &[u8; 64]) -> Result<[u8; 32], MinerError> {
    let mut out = [0u8; 32];
    out.copy_from_slice(bytes.get(..32).ok_or(MinerError::Encoding)?);
    if let Some(first) = out.first_mut() {
        *first &= 0xf8;
    }
    if let Some(last) = out.last_mut() {
        *last = (*last & 0x7f) | 0x40;
    }
    Ok(out)
}

/// `bytes + value` as a little-endian 256-bit integer; None on overflow.
fn add_le(bytes: &[u8; 32], value: u128) -> Option<[u8; 32]> {
    let mut out = *bytes;
    let mut carry = value;
    for byte in &mut out {
        if carry == 0 {
            break;
        }
        let sum = u128::from(*byte) + (carry & 0xff);
        *byte = u8::try_from(sum & 0xff).ok()?;
        carry = (carry >> 8) + (sum >> 8);
    }
    (carry == 0).then_some(out)
}

fn tor_candidate(
    rule: &Rule,
    start: &WalkStart,
    offset: u64,
    public: &[u8; 32],
) -> Result<Option<Candidate>, MinerError> {
    let address = format::encode(Format::Tor, public)?;
    if !rule.matches(&address) {
        return Ok(None);
    }
    let mut base = start.scalar_bytes();
    let scalar = add_le(&base, u128::from(offset) * 8);
    base.zeroize();
    let mut scalar = scalar.ok_or(MinerError::CheckFailed("tor"))?;
    let mut expanded = [0u8; 64];
    let (head, tail) = expanded.split_at_mut(32);
    head.copy_from_slice(&scalar);
    tail.copy_from_slice(start.secret.get(32..).ok_or(MinerError::Encoding)?);
    scalar.zeroize();
    let key = Key::TorExpanded(Secret64::from_array(expanded));
    expanded.zeroize();
    Ok(Some(Candidate { key, address }))
}

/// Monero's private view key of a spend key, as wallets derive it: keccak256(spend) mod ℓ.
pub fn monero_view(spend: &Scalar) -> Scalar {
    let mut digest = format::keccak256(spend.as_bytes());
    let view = Scalar::from_bytes_mod_order(digest);
    digest.zeroize();
    view
}

fn monero_candidate(
    rule: &Rule,
    start: &WalkStart,
    offset: u64,
    public_spend: &[u8; 32],
) -> Result<Option<Candidate>, MinerError> {
    let mut base_bytes = start.scalar_bytes();
    let mut spend = Scalar::from_bytes_mod_order(base_bytes) + Scalar::from(offset);
    base_bytes.zeroize();
    let mut view = monero_view(&spend);
    let public_view = EdwardsPoint::mul_base(&view).compress();
    let mut keys = [0u8; 64];
    let (left, right) = keys.split_at_mut(32);
    left.copy_from_slice(public_spend);
    right.copy_from_slice(public_view.as_bytes());
    let address = format::encode(Format::Xmr, &keys)?;
    if !rule.matches(&address) {
        spend.zeroize();
        view.zeroize();
        return Ok(None);
    }
    let mut both = [0u8; 64];
    let (left, right) = both.split_at_mut(32);
    left.copy_from_slice(spend.as_bytes());
    right.copy_from_slice(view.as_bytes());
    spend.zeroize();
    view.zeroize();
    let key = Key::MoneroKeys(Secret64::from_array(both));
    both.zeroize();
    Ok(Some(Candidate { key, address }))
}

/// The ed25519 public key of a seed (RFC 8032 5.1.5): clamp(SHA-512(seed)[..32])·B.
pub fn seed_public(seed: &[u8; 32]) -> EdwardsPoint {
    let mut digest = Sha512::digest(seed);
    let mut scalar = [0u8; 32];
    scalar.copy_from_slice(digest.get(..32).unwrap_or(&[0u8; 32]));
    let point = EdwardsPoint::mul_base_clamped(scalar);
    scalar.zeroize();
    digest.as_mut_slice().zeroize();
    point
}

fn solana(
    rule: &Rule,
    progress: &Arc<Progress>,
    mut on_candidate: impl FnMut(Candidate) -> Result<bool, MinerError>,
) -> Result<(), MinerError> {
    let mut seeds = Zeroizing::new([[0u8; 32]; BATCH]);
    let mut points = point_buffer()?;
    let mut near = rule.near();
    loop {
        for seed in seeds.iter_mut() {
            getrandom::fill(seed).map_err(|_| MinerError::Randomness)?;
        }
        for (point, seed) in points.iter_mut().zip(seeds.iter()) {
            *point = seed_public(seed);
        }
        let compressed: [CompressedEdwardsY; BATCH] = EdwardsPoint::compress_batch(&points);
        for (key, seed) in compressed.iter().zip(seeds.iter()) {
            let public = key.to_bytes();
            let hit = rule.quick(&public);
            if !hit && !near.quick(&public) {
                continue;
            }
            let address = format::encode(Format::Sol, &public)?;
            if !hit || !rule.matches(&address) {
                near.observe(rule, &address, &progress.best);
                continue;
            }
            let candidate = Candidate {
                key: Key::Ed25519Seed(SecretBytes::from_array(*seed)),
                address,
            };
            if matches!(deliver(&mut on_candidate, candidate)?, Step::Stop) {
                return Ok(());
            }
        }
        if matches!(account(progress, BATCH_U64), Step::Stop) {
            return Ok(());
        }
    }
}

/// The address of one key by the fast path's own functions, for the cross-check example: the
/// seed, the expanded key's scalar, or the spend key (all little-endian).
pub fn address_of(format: Format, secret: &[u8; 32]) -> Result<String, MinerError> {
    match format {
        Format::Sol => format::encode(format, seed_public(secret).compress().as_bytes()),
        Format::Tor => format::encode(
            format,
            EdwardsPoint::mul_base_clamped(*secret)
                .compress()
                .as_bytes(),
        ),
        Format::Xmr => {
            let spend = Option::<Scalar>::from(Scalar::from_canonical_bytes(*secret))
                .ok_or(MinerError::CheckFailed("xmr"))?;
            let view = monero_view(&spend);
            let mut keys = [0u8; 64];
            let (left, right) = keys.split_at_mut(32);
            left.copy_from_slice(EdwardsPoint::mul_base(&spend).compress().as_bytes());
            right.copy_from_slice(EdwardsPoint::mul_base(&view).compress().as_bytes());
            format::encode(format, &keys)
        }
        Format::BtcP2pkh
        | Format::BtcP2shP2wpkh
        | Format::BtcP2wpkh
        | Format::BtcP2tr
        | Format::Eth
        | Format::Tron => Err(MinerError::UnknownFormat),
    }
}
