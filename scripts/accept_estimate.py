"""V2 acceptance: the time estimate against real searches.

Runs a series of jobs with 4–5 character patterns through `vanity-miner run` (4 threads, the
caller runs this at nice 19), each until one address is found, and compares the time with the
estimate the web shows (nominal speed × 4 threads). Prints only timings: the found keys stay
sealed to a key pair made here and thrown away.

    nice -n 19 uv run python scripts/accept_estimate.py --miner miner/target/release/vanity-miner
"""

import argparse
import json
import math
import secrets
import subprocess
import sys
import time
from pathlib import Path

from nacl.public import PrivateKey

from vanity.domain.jobs import MAX_THREADS, NOMINAL_SPEED, parse_format
from vanity.domain.result import Err, Ok

HEX = "0123456789abcdef"
BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
BECH32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
# (format, kind, fixed start, alphabet, characters, case sensitive, how many jobs)
SERIES = (
    ("eth", "prefix", "0x", HEX, 5, False, 5),
    ("eth", "suffix", "", HEX, 5, False, 3),
    ("btc-p2pkh", "prefix", "1", BASE58, 4, True, 3),
    ("btc-p2wpkh", "suffix", "", BECH32, 4, False, 3),
    ("tron", "prefix", "T", BASE58, 4, True, 3),
    ("btc-p2sh-p2wpkh", "prefix", "3", BASE58, 4, True, 2),
    ("btc-p2tr", "prefix", "bc1p", BECH32, 4, False, 1),
)


def miner_json(miner: Path, args: list[str], line: str) -> dict[str, object]:
    done = subprocess.run(  # noqa: S603 - our binary, JSON on stdin
        [str(miner), *args], input=line, capture_output=True, text=True, timeout=10, check=True
    )
    return json.loads(done.stdout)


def make_rule(
    miner: Path, spec: tuple[str, str, str, str, int, bool, int]
) -> tuple[dict, float, bool]:
    fmt, kind, start, alphabet, length, case_sensitive, _ = spec
    while True:
        text = start + "".join(secrets.choice(alphabet) for _ in range(length))
        rule = {
            "format": fmt,
            "case_sensitive": case_sensitive,
            "patterns": [{"kind": kind, "text": text}],
        }
        answer = miner_json(miner, ["rules"], json.dumps(rule))
        if answer["ok"]:
            return rule, float(answer["probability"]), bool(answer["encodes_every_key"])  # type: ignore[arg-type]


def search(miner: Path, rule: dict, public_key: bytes, timeout: float) -> float | None:
    job = {"rule": rule, "account_key": public_key.hex(), "count": 1, "threads": MAX_THREADS}
    started = time.monotonic()
    process = subprocess.Popen(  # noqa: S603 - our binary
        [str(miner), "run"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True
    )
    if process.stdin is None or process.stdout is None:  # PIPE always sets both
        msg = "miner pipes missing"
        raise SystemExit(msg)
    process.stdin.write(json.dumps(job) + "\n")
    process.stdin.flush()
    elapsed: float | None = None
    for line in process.stdout:
        event = json.loads(line)["event"]
        if event == "finding" and elapsed is None:
            elapsed = time.monotonic() - started
        if event in {"done", "stopped"}:
            break
        if time.monotonic() - started > timeout:
            break
    process.stdin.close()
    process.wait(timeout=10)
    return elapsed


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--miner", type=Path, required=True)
    parser.add_argument("--timeout", type=float, default=900.0)
    args = parser.parse_args()
    public_key = bytes(PrivateKey.generate().public_key)
    rows: list[tuple[str, float, float, float | None]] = []
    for spec in SERIES:
        for _ in range(spec[6]):
            rule, probability, every_key = make_rule(args.miner, spec)
            match parse_format(rule["format"]):
                case Ok(address_format):
                    pass
                case Err(error):
                    raise SystemExit(error)
            speed = NOMINAL_SPEED[address_format, every_key] * MAX_THREADS
            mean = 1 / probability / speed
            actual = search(args.miner, rule, public_key, args.timeout)
            pattern = rule["patterns"][0]
            label = f"{rule['format']} {pattern['kind']} {len(pattern['text'])}"
            rows.append((label, mean, mean * math.log(2), actual))
            shown = "timeout" if actual is None else f"{actual:8.1f}"
            median = mean * math.log(2)
            print(f"{label:28} mean {mean:8.1f} s  median {median:8.1f} s  actual {shown}")
            sys.stdout.flush()
    found = [(mean, actual) for _, mean, _, actual in rows if actual is not None]
    total_mean = sum(mean for mean, _ in found)
    total_actual = sum(actual for _, actual in found)
    within = sum(1 for mean, actual in found if mean / 3 <= actual <= mean * 3)
    print(f"jobs {len(rows)}, found {len(found)}")
    print(
        f"sum of expected {total_mean:.0f} s, sum of actual {total_actual:.0f} s, "
        f"actual/expected {total_actual / total_mean:.2f}"
    )
    print(
        f"single jobs within 3x of the expected time: {within} of {len(found)} "
        f"(for exponential waits about {math.exp(-1 / 3) - math.exp(-3):.0%} is normal)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
