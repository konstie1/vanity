# Miner speed

Keys tested per second, all threads together, for a pattern that does not match (the search
alone). Every run at `nice 19`, with at most 4 threads, while the server's other services ran
as usual: figures are a floor, not a peak.

Machine: virtual server, 6 vCPU Intel Xeon E3-12xx v2 (Ivy Bridge): no AVX2, no SHA extensions.

Reproduce: `scripts/bench-miner.sh [seconds per run]`.

## vanity-miner

Measured on 2026-12-16 with `scripts/bench-miner.sh 12` (12 s per run).

| Format | 1 thread | 4 threads |
|---|---:|---:|
| Bitcoin `1…` (P2PKH) | 448 000 | 1 890 000 |
| Bitcoin `3…` (P2SH-P2WPKH) | 325 000 | 1 483 000 |
| Bitcoin `bc1q…` (P2WPKH) | 534 000 | 2 370 000 |
| Bitcoin `bc1p…` (P2TR) | 3 600 | 18 200 |
| Ethereum `0x…` | 472 000 | 1 931 000 |
| TRON `T…` | 454 000 | 1 973 000 |

Patterns that need the whole address text (suffix, contains, repeat, regex; an Ethereum suffix
is the exception, it is checked on the raw hash) encode every key in full. Measured on
2026-12-16 with `vanity-miner bench --threads 4 --seconds 8 --rule …`:

| Format | 4 threads, full encoding |
|---|---:|
| Bitcoin `1…` (P2PKH) | 754 000 |
| Bitcoin `3…` (P2SH-P2WPKH) | 599 000 |
| Bitcoin `bc1q…` (P2WPKH) | 1 472 000 |
| Bitcoin `bc1p…` (P2TR) | 19 500 |
| Ethereum `0x…` | 1 157 000 |
| TRON `T…` | 848 000 |

### ed25519 formats

Measured on 2026-12-17 with `vanity-miner bench --threads 4 --seconds 10` (start patterns; Tor
full encoding with a "contains" pattern):

| Format | 1 thread | 4 threads | 4 threads, full encoding |
|---|---:|---:|---:|
| Solana | 19 800 | 71 000 | 80 000 |
| Tor v3 | 575 000 | 3 079 000 | 1 213 000 |
| Monero `4…` | 521 000 | 2 797 000 | — (start only) |

Solana does a full key generation per key (its key files hold the seed): one SHA-512 and one
fixed-base multiplication, about 48 µs here. Tor and Monero add one point per key and share one
inversion per 256 keys; `curve25519-dalek`'s batch compression is constant-time (it tests every
denominator for zero and normalises both coordinates), which costs more than the addition itself
on this processor (about 870 ns against 540 ns per key).

The time estimate starts from these figures (per thread) and moves to the speed the worker
measures on real jobs.

Runs of the same build half an hour apart differed by up to 12 % (an earlier run: `1…`
497 000 / 2 130 000, `bc1q…` 2 462 000 with 4 threads): the server is shared.

`3…` hashes twice per key, so it is slower. `bc1p…` needs a scalar
multiplication per key (the BIP-86 tweak) and is two orders of magnitude slower: the time
estimate shown to the user must say so.

## Reference: VanitySearch

VanitySearch 1.19 (Jean-Luc Pons, GPL-3.0), commit `ed514b5460b0b5090d7f11d2af3f1de2b96e84c7`,
source tarball sha256 `c9ad028fe738878662a2f065da73937743c81d1e50f8d21be4dab697c96a2cd6`. Built
and run for this measurement only, never part of the project: in
`gcc:14@sha256:ae5dd864170e7b0829922d8f25a9bf69443d304ef2b86aef6f86b858a4899779` with
`--network none --cap-drop ALL --cpus 4`, `make all` with
`CXXFLAGS="-m64 -mssse3 -Wno-write-strings -O2 -I. -include cstdint"` (the include fixes a build
error with GCC 14), CPU only, case-sensitive prefix.

| Format | 1 thread | 4 threads |
|---|---:|---:|
| Bitcoin `1…` | 720 000 | 3 400 000 |
| Bitcoin `bc1q…` | — | 3 450 000 |

VanitySearch does not search Ethereum, TRON or `bc1p…`.

## Against the 50 % target

Both runs of vanity-miner against VanitySearch:

| | vanity-miner | VanitySearch | Ratio |
|---|---:|---:|---:|
| `1…`, 1 thread | 448 000 – 497 000 | 720 000 | 62–69 % |
| `1…`, 4 threads | 1 890 000 – 2 130 000 | 3 400 000 | 56–63 % |
| `bc1q…`, 4 threads | 2 370 000 – 2 462 000 | 3 450 000 | 69–71 % |

How: one field inversion per group of 1 025 keys and six keys per point through the
secp256k1 endomorphism and negation (docs/design.md, "secp256k1 search"), with `k256` field
arithmetic. VanitySearch adds hand-written SSE hashing and its own 256-bit arithmetic; we use only
established libraries and no code of our own for the arithmetic, which is most of the remaining gap.

Before the endomorphism (plain point addition with `k256` batch normalisation): 268 000 keys/s
for `1…` on 1 thread, 37 % of VanitySearch.

## Time estimate against real searches

`scripts/accept_estimate.py` runs 20 jobs with 4–5 character patterns (Ethereum start and end,
`1…`, `bc1q…` end, `T…`, `3…`, `bc1p…`), each until one address, with 4 threads at nice 19, and
compares the time with the estimate the web shows (nominal speed). Run on 2026-12-16:

| | Seconds |
|---|---:|
| Sum of expected times | 492 |
| Sum of actual times | 270 |
| Actual / expected | 0.55 |

The series is within 3× of the estimate, on the safe side: nominal speeds are a floor. Single jobs:
13 of 20 within 3× of their expected time, as expected for exponential waits (about 67 %); one
search is luck, a series is not. Jobs under a second include the miner's start-up.

## Reference: mkp224o (Tor v3)

`scripts/bench-tor.sh [seconds]` builds mkp224o v1.7.0 (commit
`3e7aaf8a3a9cbbed56872afeef88c7a9d538d51a`, `--enable-amd64-51-30k`) in the pinned GCC image with
Debian's libsodium, runs it without network at nice 19 with 1 and 4 threads next to
`vanity-miner bench --format tor`, and writes both to `out/bench-tor.txt`. Not measured yet: the
operator runs it (third-party code is built and run by the operator only).
