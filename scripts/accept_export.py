"""V3 acceptance: an export imports into reference wallets and gives back the same addresses.

End to end, with keys made for this run only:
1. the miner finds one address of every secp256k1 format, sealed to an X25519 pair made here;
2. Node opens them with static/vault.js and writes the CSV of static/export.js, as the page does;
3. reference software derives the address from each exported key, without network:
   Bitcoin Core (descriptors from the Electrum import strings: pkh, sh(wpkh), wpkh, tr),
   Foundry `cast` for Ethereum, and `cast` plus Base58Check with version 0x41 for TRON.
Prints and writes to out/accept-export.txt only formats and addresses (ours and the reference's),
never keys; the work directory with the keys is removed at the end.

    uv run python scripts/accept_export.py --miner miner/target/release/vanity-miner
"""

import argparse
import csv
import hashlib
import json
import shutil
import subprocess
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Final

from nacl.public import PrivateKey

NODE: Final = (
    "node:22.12.0-alpine@sha256:51eff88af6dff26f59316b6e356188ffa2c422bd3c3b76f2556a2e7e89d080bd"
)
FOUNDRY: Final = (
    "ghcr.io/foundry-rs/foundry:stable"
    "@sha256:043752653d5be351c71709091b3db97c4421c907eb40ea294195e7f532aadf46"
)
BITCOIN: Final = (
    "bitcoin/bitcoin:29.1@sha256:de62c536feb629bed65395f63afd02e3a7a777a3ec82fbed773d50336a739319"
)
REPO: Final = Path(__file__).resolve().parent.parent
# Addresses and formats only, never keys: read later by whoever did not run the script.
RESULT: Final = REPO / "out" / "accept-export.txt"
B58: Final = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
RULES: Final = {
    "btc-p2pkh": {"kind": "suffix", "text": "a"},
    "btc-p2sh-p2wpkh": {"kind": "suffix", "text": "a"},
    "btc-p2wpkh": {"kind": "suffix", "text": "q"},
    "btc-p2tr": {"kind": "suffix", "text": "q"},
    "eth": {"kind": "suffix", "text": "a"},
    "tron": {"kind": "suffix", "text": "a"},
}
NETWORK: Final = {"eth": "eth", "tron": "tron"}
DESCRIPTOR: Final = {"p2pkh": "pkh({})", "p2wpkh-p2sh": "sh(wpkh({}))", "p2wpkh": "wpkh({})"}
ISOLATED: Final = ["--network", "none", "--cap-drop", "ALL", "--security-opt", "no-new-privileges"]


def run(args: list[str], stdin: str = "") -> str:
    done = subprocess.run(  # noqa: S603 - fixed tools, our own arguments
        args, input=stdin, capture_output=True, text=True, timeout=120, check=True
    )
    return done.stdout.strip()


def find(miner: Path, public_key: bytes) -> list[dict[str, str]]:
    found = []
    for fmt, pattern in RULES.items():
        rule = {"format": fmt, "case_sensitive": False, "patterns": [pattern]}
        job = {"rule": rule, "account_key": public_key.hex(), "count": 1, "threads": 2}
        lines = run(["nice", "-n", "19", str(miner), "run"], json.dumps(job) + "\n").splitlines()
        hit = next(json.loads(line) for line in lines if '"finding"' in line)
        network = NETWORK.get(fmt, "btc")
        found.append(
            {"network": network, "format": fmt, "address": hit["address"], "sealed": hit["sealed"]}
        )
    return found


def base58check(payload: bytes) -> str:
    full = payload + hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    number, text = int.from_bytes(full, "big"), ""
    while number:
        number, digit = divmod(number, 58)
        text = B58[digit] + text
    return "1" * (len(full) - len(full.lstrip(b"\0"))) + text


def ethereum_address(hex_key: str) -> str:
    # Test keys of this run only; cast takes the key as an argument.
    return run(
        [
            "docker",
            "run",
            "--rm",
            *ISOLATED,
            "--entrypoint",
            "cast",
            FOUNDRY,
            "wallet",
            "address",
            "--private-key",
            "0x" + hex_key,
        ]
    )


class BitcoinCore:
    """A mainnet bitcoind without network or wallet, for its descriptor RPCs only."""

    def __init__(self) -> None:
        self.name = f"vanity-accept-bitcoind-{time.monotonic_ns()}"
        run(
            [
                "docker",
                "run",
                "-d",
                "--rm",
                "--name",
                self.name,
                *ISOLATED[:2],
                "--tmpfs",
                "/home/bitcoin/.bitcoin:uid=101,gid=101",
                BITCOIN,
                "bitcoind",
                "-connect=0",
                "-listen=0",
                "-dnsseed=0",
                "-disablewallet",
                "-server",
            ]
        )
        for _ in range(60):
            try:
                self.cli("getblockcount")
            except subprocess.CalledProcessError:
                time.sleep(1)
            else:
                return
        msg = "bitcoind did not start"
        raise SystemExit(msg)

    def cli(self, *args: str, stdin: str = "") -> str:
        flags = ["-stdin"] if stdin else []
        return run(
            ["docker", "exec", "-i", "-u", "bitcoin", self.name, "bitcoin-cli", *flags, *args],
            stdin,
        )

    def address(self, descriptor: str) -> str:
        checksum = json.loads(self.cli("getdescriptorinfo", stdin=descriptor))["checksum"]
        return json.loads(self.cli("deriveaddresses", stdin=f"{descriptor}#{checksum}"))[0]

    def stop(self) -> None:
        subprocess.run(  # noqa: S603 - fixed tool, our container name
            ["docker", "rm", "-f", self.name],  # noqa: S607
            capture_output=True,
            check=False,
        )


def derive(row: dict[str, str], core: BitcoinCore) -> str:
    match row["format"]:
        case "eth":
            return ethereum_address(row["private_key"])
        case "tron":
            raw = bytes.fromhex(ethereum_address(row["private_key"])[2:])
            return base58check(b"\x41" + raw)
        case _ if row["import"].startswith("tr("):
            return core.address(row["import"])
        case _:
            kind, wif = row["import"].split(":", 1)
            return core.address(DESCRIPTOR[kind].format(wif))


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--miner", type=Path, required=True)
    args = parser.parse_args()
    secret = PrivateKey.generate()
    work = Path(tempfile.mkdtemp(prefix="vanity-accept-"))
    core = BitcoinCore()
    try:
        findings = find(args.miner, bytes(secret.public_key))
        data = {
            "public_key": bytes(secret.public_key).hex(),
            "secret_key": bytes(secret).hex(),
            "findings": findings,
        }
        (work / "in.json").write_text(json.dumps(data), encoding="utf-8")
        run(
            [
                "docker",
                "run",
                "--rm",
                *ISOLATED,
                "--read-only",
                "--user",
                f"{_uid()}",
                "-v",
                f"{REPO / 'src/vanity/web/static'}:/static:ro",
                "-v",
                f"{REPO / 'tests/js'}:/checks:ro",
                "-v",
                f"{work}:/work",
                NODE,
                "node",
                "/checks/export_findings.js",
                "/static",
                "/work/in.json",
                "/work/out.csv",
            ]
        )
        with (work / "out.csv").open(encoding="utf-8", newline="") as handle:
            rows = list(csv.DictReader(handle))
        lines = [
            f"V3 export acceptance, {datetime.now(UTC):%Y-%m-%d %H:%M} UTC, keys of this run only",
            "",
            "| format | key | reference | our address | reference address | match |",
            "|---|---|---|---|---|---|",
        ]
        failed = 0
        for row in rows:
            reference = derive(row, core)
            ok = reference == row["address"]
            failed += not ok
            tool = "cast" if row["network"] != "btc" else "Bitcoin Core"
            lines.append(
                f"| {row['format']} | {row['key_format']} | {tool} | {row['address']} "
                f"| {reference} | {'yes' if ok else 'NO'} |"
            )
        lines += ["", f"{len(rows)} formats, {failed} mismatches", ""]
        RESULT.parent.mkdir(exist_ok=True)
        RESULT.write_text("\n".join(lines), encoding="utf-8")
        print("\n".join(lines))
        print(f"written to {RESULT}")
        return 1 if failed or len(rows) != len(RULES) else 0
    finally:
        core.stop()
        shutil.rmtree(work, ignore_errors=True)


def _uid() -> int:
    import os  # noqa: PLC0415 - only here

    return os.getuid()


if __name__ == "__main__":
    raise SystemExit(main())
