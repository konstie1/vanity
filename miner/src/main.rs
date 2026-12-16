//! vanity-miner command line.
//!
//!   vanity-miner search --format FORMAT --prefix TEXT --account-key HEX [--count N]
//!                       [--threads N] [--case-insensitive]
//!       prints one JSON line per finding: {"address": …, "sealed": hex}. Never a key.
//!   vanity-miner bench --format FORMAT [--threads N] [--seconds N] [--prefix TEXT]
//!       prints keys per second.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::process::ExitCode;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use vanity_miner::format::{Format, hex_lower};
use vanity_miner::harden::harden;
use vanity_miner::pattern::Pattern;
use vanity_miner::seal::AccountKey;
use vanity_miner::{Threads, bench, find};

const FLAGS: [&str; 1] = ["--case-insensitive"];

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

/// A prefix that will practically never match, so the benchmark measures the search alone.
fn bench_prefix(format: Format) -> &'static str {
    match format {
        Format::BtcP2pkh => "1zzzzzzzz",
        Format::BtcP2shP2wpkh => "3QQQQQQQQ",
        Format::BtcP2wpkh => "bc1qqqqqqqqqqq",
        Format::BtcP2tr => "bc1pqqqqqqqqqq",
        Format::Eth => "0x0000000000",
        Format::Tron => "TQQQQQQQQ",
    }
}

fn json_string(text: &str) -> String {
    let mut out = String::from("\"");
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if c.is_control() => {
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[allow(clippy::print_stdout)] // the command's output
fn run(args: &[String]) -> Result<()> {
    let (command, rest) = args.split_first().context("command: search or bench")?;
    let mut options = options(rest)?;
    let format = Format::parse(&take(&mut options, "--format").context("--format is required")?)?;
    let threads = Threads::new(number(&mut options, "--threads", Threads::MAX)?)?;
    harden()?;
    match command.as_str() {
        "search" => {
            let text = take(&mut options, "--prefix").context("--prefix is required")?;
            let account = AccountKey::from_hex(
                &take(&mut options, "--account-key").context("--account-key is required")?,
            )?;
            let count = number(&mut options, "--count", 1)?;
            if !(1..=100).contains(&count) {
                bail!("--count must be 1 to 100");
            }
            let case_sensitive = take(&mut options, "--case-insensitive").is_none();
            if let Some(extra) = options.keys().next() {
                bail!("unknown option {extra}");
            }
            let pattern = Pattern::prefix(format, &text, case_sensitive)?;
            for finding in find(&pattern, &account, count, threads)? {
                let sealed = hex_lower(&finding.sealed);
                println!(
                    "{{\"address\":{},\"sealed\":\"{sealed}\"}}",
                    json_string(&finding.address)
                );
            }
        }
        "bench" => {
            let seconds = number(&mut options, "--seconds", 20)?;
            let text =
                take(&mut options, "--prefix").unwrap_or_else(|| bench_prefix(format).into());
            if let Some(extra) = options.keys().next() {
                bail!("unknown option {extra}");
            }
            let pattern = Pattern::prefix(format, &text, true)?;
            let duration = Duration::from_secs(u64::try_from(seconds)?);
            let rate = bench(&pattern, threads, duration)?;
            println!(
                "{{\"format\":\"{}\",\"threads\":{},\"seconds\":{seconds},\"keys_per_second\":{rate:.0}}}",
                format.name(),
                threads.get()
            );
        }
        other => bail!("unknown command {other:?}"),
    }
    Ok(())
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
