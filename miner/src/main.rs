//! vanity-miner command line. Output is JSON, one object per line; it never contains a key.
//!
//! ```text
//! vanity-miner rules
//!     stdin: a rule (JSON, pattern::RuleSpec). stdout: {"ok": true, "probability": p,
//!     "attempts": 1/p, "encodes_every_key": bool} or {"ok": false, "error": text}.
//! vanity-miner run
//!     stdin, first line: {"rule": RuleSpec, "account_key": hex, "count": n, "threads": t}.
//!     stdout: {"event": "progress", "keys": total} about once a second, {"event": "finding",
//!     "address": text, "sealed": hex} per sealed hit, then {"event": "done"} when count are
//!     found, or {"event": "stopped"} after stdin sent a line "stop" or closed.
//! vanity-miner search --format F --prefix TEXT --account-key HEX [--count N] [--threads N]
//!     [--case-insensitive]: a one-off search; one {"address", "sealed"} line per finding.
//! vanity-miner bench --format F [--threads N] [--seconds N] [--prefix TEXT | --rule JSON]
//!     keys per second.
//! ```
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::io::{self, BufRead, Read, Write};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use serde::Deserialize;
use serde_json::json;
use vanity_miner::error::MinerError;
use vanity_miner::format::{Format, hex_lower};
use vanity_miner::harden::harden;
use vanity_miner::pattern::{Rule, RuleSpec};
use vanity_miner::seal::AccountKey;
use vanity_miner::search::Progress;
use vanity_miner::{Finding, Threads, bench, find, search_until};

const FLAGS: [&str; 1] = ["--case-insensitive"];
/// Largest accepted JSON input; a rule is a few hundred bytes.
const MAX_INPUT: u64 = 16 * 1024;
/// At most this many findings per job.
const MAX_COUNT: usize = 100;
const PROGRESS_EVERY: Duration = Duration::from_secs(1);

fn options(args: &[String]) -> Result<BTreeMap<String, String>> {
    let mut out = BTreeMap::new();
    let mut iter = args.iter();
    while let Some(name) = iter.next() {
        if !name.starts_with("--") {
            bail!("unexpected argument {name:?}");
        }
        if FLAGS.contains(&name.as_str()) {
            out.insert(name.clone(), String::new());
            continue;
        }
        let value = iter
            .next()
            .with_context(|| format!("{name} needs a value"))?;
        if out.insert(name.clone(), value.clone()).is_some() {
            bail!("{name} given twice");
        }
    }
    Ok(out)
}

fn take(options: &mut BTreeMap<String, String>, name: &str) -> Option<String> {
    options.remove(name)
}

fn number(options: &mut BTreeMap<String, String>, name: &str, default: usize) -> Result<usize> {
    take(options, name).map_or(Ok(default), |text| {
        text.parse()
            .with_context(|| format!("{name} must be a number"))
    })
}

fn no_more(options: &BTreeMap<String, String>) -> Result<()> {
    match options.keys().next() {
        Some(extra) => bail!("unknown option {extra}"),
        None => Ok(()),
    }
}

/// A prefix that will practically never match, so the benchmark measures the search alone.
fn bench_prefix(format: Format) -> &'static str {
    match format {
        Format::BtcP2pkh => "1zzzzzzzz",
        Format::BtcP2shP2wpkh => "3QQQQQQQQ",
        Format::BtcP2wpkh => "bc1qqqqqqqqqqq",
        Format::BtcP2tr => "bc1pqqqqqqqqqq",
        Format::Eth => "0x0000000000",
        Format::Tron => "TQQQQQQQQ",
        Format::Sol => "zzzzzzzzzz",
        Format::Tor => "aaaaaaaaaaaa",
        Format::Xmr => "49zzzzzzzzz",
    }
}

/// One JSON line on stdout. The lock keeps lines from different threads whole.
fn emit(out: &Mutex<()>, value: &serde_json::Value) {
    let _guard = out.lock().unwrap_or_else(PoisonError::into_inner);
    let mut stdout = io::stdout().lock();
    // A closed stdout means the supervisor is gone; it also closes stdin, which stops the search.
    let _ = writeln!(stdout, "{value}").and_then(|()| stdout.flush());
}

fn read_limited(reader: impl Read) -> Result<String> {
    let mut text = String::new();
    reader
        .take(MAX_INPUT + 1)
        .read_to_string(&mut text)
        .context("input is not text")?;
    if u64::try_from(text.len())? > MAX_INPUT {
        bail!("input is too large");
    }
    Ok(text)
}

fn rules() -> Result<()> {
    let text = read_limited(io::stdin().lock())?;
    let answer = serde_json::from_str::<RuleSpec>(&text)
        .map_err(|_| MinerError::Pattern("the rule is malformed".into()))
        .and_then(|spec| Rule::parse(&spec));
    let value = match answer {
        Ok(rule) => {
            let probability = rule.probability();
            json!({
                "ok": true,
                "probability": probability,
                "attempts": 1.0 / probability,
                "encodes_every_key": rule.encodes_every_key(),
            })
        }
        Err(error) => json!({ "ok": false, "error": error.to_string() }),
    };
    emit(&Mutex::new(()), &value);
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Job {
    rule: RuleSpec,
    account_key: String,
    count: usize,
    threads: usize,
}

fn read_job() -> Result<Job> {
    let mut first = String::new();
    io::stdin()
        .lock()
        .take(MAX_INPUT + 1)
        .read_line(&mut first)
        .context("no job on stdin")?;
    serde_json::from_str(&first).context("the job is malformed")
}

/// Sets the stop flag when stdin sends "stop" or closes: how the supervisor stops a job.
fn watch_stdin(progress: Arc<Progress>) {
    thread::spawn(move || {
        for line in io::stdin().lock().lines() {
            match line {
                Ok(text) if text.trim() == "stop" => break,
                Ok(_) => {}
                Err(_) => break,
            }
        }
        progress.stop.store(true, Ordering::Relaxed);
    });
}

/// Keys tested so far and the closest address that did not match (public data only).
fn progress_event(progress: &Progress) -> serde_json::Value {
    let keys = progress.keys.load(Ordering::Relaxed);
    match progress.best.get() {
        Some((closeness, address)) => json!({
            "event": "progress",
            "keys": keys,
            "best": { "matched": closeness.matched, "total": closeness.total, "address": address },
        }),
        None => json!({ "event": "progress", "keys": keys }),
    }
}

fn run_job() -> Result<()> {
    let job = read_job()?;
    let rule = Rule::parse(&job.rule)?;
    let account = AccountKey::from_hex(&job.account_key)?;
    if !(1..=MAX_COUNT).contains(&job.count) {
        bail!("count must be 1 to {MAX_COUNT}");
    }
    let threads = Threads::new(job.threads)?;
    let out = Mutex::new(());
    let progress = Arc::new(Progress::default());
    watch_stdin(Arc::clone(&progress));

    let found = AtomicUsize::new(0);
    let sink = |finding: Finding| {
        found.fetch_add(1, Ordering::Relaxed);
        emit(
            &out,
            &json!({
                "event": "finding",
                "address": finding.address,
                "sealed": hex_lower(&finding.sealed),
            }),
        );
    };
    let finished = AtomicBool::new(false);
    let result = thread::scope(|scope| {
        let reporter = scope.spawn(|| {
            while !finished.load(Ordering::Relaxed) {
                thread::park_timeout(PROGRESS_EVERY);
                emit(&out, &progress_event(&progress));
            }
        });
        let result = search_until(&rule, &account, job.count, threads, &progress, &sink);
        finished.store(true, Ordering::Relaxed);
        // Wake the reporter now rather than after its timeout: a stop must be quick.
        reporter.thread().unpark();
        result
    });
    result?;
    emit(&out, &progress_event(&progress));
    let event = if found.load(Ordering::Relaxed) >= job.count {
        "done"
    } else {
        "stopped"
    };
    emit(&out, &json!({ "event": event }));
    Ok(())
}

#[allow(clippy::print_stdout)] // the command's output
fn search(rest: &[String]) -> Result<()> {
    let mut options = options(rest)?;
    let format = Format::parse(&take(&mut options, "--format").context("--format is required")?)?;
    let threads = Threads::new(number(&mut options, "--threads", Threads::MAX)?)?;
    let text = take(&mut options, "--prefix").context("--prefix is required")?;
    let account = AccountKey::from_hex(
        &take(&mut options, "--account-key").context("--account-key is required")?,
    )?;
    let count = number(&mut options, "--count", 1)?;
    if !(1..=MAX_COUNT).contains(&count) {
        bail!("--count must be 1 to {MAX_COUNT}");
    }
    let case_sensitive = take(&mut options, "--case-insensitive").is_none();
    no_more(&options)?;
    let rule = Rule::prefix(format, &text, case_sensitive)?;
    for finding in find(&rule, &account, count, threads)? {
        println!(
            "{}",
            json!({ "address": finding.address, "sealed": hex_lower(&finding.sealed) })
        );
    }
    Ok(())
}

#[allow(clippy::print_stdout)] // the command's output
fn benchmark(rest: &[String]) -> Result<()> {
    let mut options = options(rest)?;
    let format = Format::parse(&take(&mut options, "--format").context("--format is required")?)?;
    let threads = Threads::new(number(&mut options, "--threads", Threads::MAX)?)?;
    let seconds = number(&mut options, "--seconds", 20)?;
    let rule = if let Some(spec) = take(&mut options, "--rule") {
        Rule::parse(&serde_json::from_str(&spec).context("--rule")?)?
    } else {
        let text = take(&mut options, "--prefix").unwrap_or_else(|| bench_prefix(format).into());
        Rule::prefix(format, &text, true)?
    };
    no_more(&options)?;
    if rule.format() != format {
        bail!("--rule is for another format");
    }
    let rate = bench(&rule, threads, Duration::from_secs(u64::try_from(seconds)?))?;
    println!(
        "{}",
        json!({
            "format": format.name(),
            "threads": threads.get(),
            "seconds": seconds,
            "encodes_every_key": rule.encodes_every_key(),
            "keys_per_second": rate.round(),
        })
    );
    Ok(())
}

fn run(args: &[String]) -> Result<()> {
    let (command, rest) = args
        .split_first()
        .context("command: rules, run, search or bench")?;
    harden()?;
    match command.as_str() {
        "rules" => {
            no_more(&options(rest)?)?;
            rules()
        }
        "run" => {
            no_more(&options(rest)?)?;
            run_job()
        }
        "search" => search(rest),
        "bench" => benchmark(rest),
        other => bail!("unknown command {other:?}"),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            // Errors name kinds and options only; none of them can contain key material.
            eprintln!("vanity-miner: {error:#}");
            ExitCode::FAILURE
        }
    }
}
