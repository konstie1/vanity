//! vanity miner: searches vanity addresses (Bitcoin, Ethereum, TRON on secp256k1; Solana, Tor,
//! Monero on ed25519), checks every hit with an independent implementation and seals its key to
//! an account. See docs/design.md.
#![forbid(unsafe_code)]

pub mod check;
pub mod ed25519;
pub mod error;
pub mod estimate;
pub mod format;
pub mod harden;
pub mod pattern;
pub mod seal;
pub mod search;
pub mod secret;
pub mod walk;

use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use crate::error::MinerError;
use crate::format::Curve;
use crate::pattern::Rule;
use crate::seal::AccountKey;
use crate::search::Progress;

/// 1 to 4 search threads: the miner shares the server with other services.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Threads(usize);

impl Threads {
    pub const MAX: usize = 4;

    pub fn new(count: usize) -> Result<Self, MinerError> {
        if (1..=Self::MAX).contains(&count) {
            Ok(Threads(count))
        } else {
            Err(MinerError::Threads)
        }
    }

    pub fn get(self) -> usize {
        self.0
    }
}

/// What leaves the miner for one hit: the address and the sealed key, nothing else.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    pub address: String,
    pub sealed: Vec<u8>,
}

/// The secp256k1 walk's table (shared by the threads), or None for the ed25519 formats.
fn table_for(rule: &Rule) -> Result<Option<walk::Table>, MinerError> {
    match rule.format().curve() {
        Curve::Secp256k1 => walk::Table::new().map(Some).ok_or(MinerError::Encoding),
        Curve::Ed25519 => Ok(None),
    }
}

/// One search thread of the rule's curve.
fn run_thread(
    rule: &Rule,
    table: Option<&walk::Table>,
    progress: &Arc<Progress>,
    on_candidate: impl FnMut(search::Candidate) -> Result<bool, MinerError>,
) -> Result<(), MinerError> {
    match (rule.format().curve(), table) {
        (Curve::Secp256k1, Some(table)) => search::run_thread(rule, table, progress, on_candidate),
        (Curve::Ed25519, _) => ed25519::run_thread(rule, progress, on_candidate),
        (Curve::Secp256k1, None) => Err(MinerError::Encoding),
    }
}

/// Searches until `count` findings are sealed or `progress.stop` is set. Every finding goes to
/// `sink` as soon as it is sealed. Stops every thread on the first error, which for a failed
/// independent check means a bug: nothing from that thread is kept.
pub fn search_until(
    rule: &Rule,
    account: &AccountKey,
    count: usize,
    threads: Threads,
    progress: &Arc<Progress>,
    sink: &(dyn Fn(Finding) + Sync),
) -> Result<(), MinerError> {
    let table = table_for(rule)?;
    let found = Mutex::new(0usize);
    let failure: Mutex<Option<MinerError>> = Mutex::new(None);
    thread::scope(|scope| {
        for _ in 0..threads.get() {
            scope.spawn(|| {
                let result = run_thread(rule, table.as_ref(), progress, |candidate| {
                    let confirmed = check::confirm(rule, candidate)?;
                    let sealed = seal::seal(account, &confirmed)?;
                    let mut total = found.lock().unwrap_or_else(PoisonError::into_inner);
                    if *total < count {
                        *total += 1;
                        sink(Finding {
                            address: confirmed.address.clone(),
                            sealed,
                        });
                    }
                    let enough = *total >= count;
                    if enough {
                        progress.stop.store(true, Ordering::Relaxed);
                    }
                    Ok(!enough)
                });
                if let Err(error) = result {
                    progress.stop.store(true, Ordering::Relaxed);
                    failure
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .get_or_insert(error);
                }
            });
        }
    });
    match failure.into_inner().unwrap_or_else(PoisonError::into_inner) {
        Some(error) => Err(error),
        None => Ok(()),
    }
}

/// Searches until `count` findings are sealed and returns them.
pub fn find(
    rule: &Rule,
    account: &AccountKey,
    count: usize,
    threads: Threads,
) -> Result<Vec<Finding>, MinerError> {
    let found = Mutex::new(Vec::new());
    let sink = |finding| {
        found
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(finding);
    };
    search_until(
        rule,
        account,
        count,
        threads,
        &Arc::new(Progress::default()),
        &sink,
    )?;
    Ok(found.into_inner().unwrap_or_else(PoisonError::into_inner))
}

/// Keys per second over `duration`, all threads together, for a pattern that will not match.
pub fn bench(rule: &Rule, threads: Threads, duration: Duration) -> Result<f64, MinerError> {
    let progress = Arc::new(Progress::default());
    let table = table_for(rule)?;
    let failure: Mutex<Option<MinerError>> = Mutex::new(None);
    let started = Instant::now();
    thread::scope(|scope| {
        for _ in 0..threads.get() {
            scope.spawn(|| {
                // A hit during a benchmark is still checked, then dropped unsealed.
                let result = run_thread(rule, table.as_ref(), &progress, |candidate| {
                    check::confirm(rule, candidate).map(|_| true)
                });
                if let Err(error) = result {
                    failure
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .get_or_insert(error);
                }
            });
        }
        thread::sleep(duration);
        progress.stop.store(true, Ordering::Relaxed);
    });
    if let Some(error) = failure.into_inner().unwrap_or_else(PoisonError::into_inner) {
        return Err(error);
    }
    let keys = progress.keys.load(Ordering::Relaxed);
    let seconds = started.elapsed().as_secs_f64();
    #[allow(clippy::cast_precision_loss, clippy::as_conversions)] // a rate for people to read
    Ok(keys as f64 / seconds)
}
