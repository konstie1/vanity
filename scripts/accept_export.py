"""V3/V4 acceptance: an export imports into reference software and gives back the same addresses.

End to end, with keys made for this run only:
1. the miner finds one address of every format, sealed to an X25519 pair made here;
2. Node opens them with static/vault.js and writes the CSV of static/export.js, as the page does;
3. reference software derives the address from each exported key, without network:
   Bitcoin Core (descriptors from the Electrum import strings: pkh, sh(wpkh), wpkh, tr),
   Foundry `cast` for Ethereum, and `cast` plus Base58Check with version 0x41 for TRON;
   `solana-keygen pubkey` on the exported keypair file, Tor's own hostname file from the
   exported hs_ed25519_secret_key, and monero-wallet-rpc restoring a wallet from the exported
   spend and view keys (scripts/accept/references.Dockerfile, built here on the first run).
Prints and writes to out/accept-export.txt only formats and addresses (ours and the reference's),
never keys; the work directory with the keys is removed at the end.

    uv run python scripts/accept_export.py --miner miner/target/release/vanity-miner
"""

import argparse
import base64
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
REFERENCES: Final = "vanity-accept-references:v4"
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
    "sol": {"kind": "prefix", "text": "a"},
    "tor": {"kind": "prefix", "text": "a"},
    "xmr": {"kind": "prefix", "text": "44"},
}
NETWORK: Final = {"eth": "eth", "tron": "tron", "sol": "sol", "tor": "tor", "xmr": "xmr"}
TOOL: Final = {
    "eth": "cast",
    "tron": "cast",
    "sol": "solana-keygen",
    "tor": "tor",
    "xmr": "monero-wallet-rpc",
}
TOR_SCRIPT: Final = """
tor --defaults-torrc /dev/null -f /dev/null --DataDirectory /work/tor-data \\
    --HiddenServiceDir /work/tor-hs --HiddenServicePort '80 127.0.0.1:9' \\
    --DisableNetwork 1 --SocksPort 0 --Log 'warn stderr' &
service=$!
for _ in $(seq 60); do [ -s /work/tor-hs/hostname ] && break; sleep 1; done
kill "$service" 2>/dev/null
cat /work/tor-hs/hostname
"""
MONERO_SCRIPT: Final = """
monero-wallet-rpc --offline --disable-rpc-login --non-interactive --rpc-bind-ip 127.0.0.1 \\
    --rpc-bind-port 18083 --wallet-dir /work/xmr --log-file /work/xmr/rpc.log >/dev/null &
wallet=$!
for _ in $(seq 60); do
    curl -s -o /dev/null http://127.0.0.1:18083/json_rpc && break; sleep 1
done
curl -s http://127.0.0.1:18083/json_rpc -H 'Content-Type: application/json' \\
    --data @/work/xmr-request.json >/work/xmr/generated.json
curl -s http://127.0.0.1:18083/json_rpc -H 'Content-Type: application/json' \\
    --data '{"jsonrpc":"2.0","id":"0","method":"get_address","params":{"account_index":0}}'
kill "$wallet" 2>/dev/null
"""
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


def references(work: Path, script: str) -> str:
    """Runs a shell script in the reference image, without network, on the work directory."""
    return run(
        [
            "docker",
            "run",
            "--rm",
            *ISOLATED,
            "--read-only",
            "--tmpfs",
            "/tmp",  # noqa: S108 - the container's own tmpfs
            "--user",
            f"{_uid()}",
            "-v",
            f"{work}:/work",
            REFERENCES,
            "sh",
            "-c",
            script,
        ]
    )


def build_references() -> None:
    dockerfile = REPO / "scripts/accept/references.Dockerfile"
    print("building the reference image (solana-keygen, tor, monero); the first time is slow")
    subprocess.run(  # noqa: S603 - fixed tool, our own Dockerfile
        [  # noqa: S607 - docker from PATH, as everywhere in this script
            "docker",
            "build",
            "--quiet",
            "--tag",
            REFERENCES,
            "-f",
            str(dockerfile),
            str(dockerfile.parent),
        ],
        check=True,
        timeout=3600,
    )


def solana_address(work: Path, row: dict[str, str]) -> str:
    # The import column is the solana-keygen keypair file.
    keypair = work / "sol.json"
    keypair.write_text(row["import"], encoding="utf-8")
    keypair.chmod(0o600)
    return references(work, "solana-keygen pubkey /work/sol.json")


def onion_name(work: Path, row: dict[str, str]) -> str:
    service = work / "tor-hs"
    service.mkdir(mode=0o700)
    (work / "tor-data").mkdir(mode=0o700)
    secret = service / "hs_ed25519_secret_key"
    secret.write_bytes(base64.b64decode(row["private_key"], validate=True))
    secret.chmod(0o600)
    # Tor may print notices before it reads its options: the hostname is the last line.
    return references(work, TOR_SCRIPT).splitlines()[-1].strip().removesuffix(".onion")


def monero_address(work: Path, row: dict[str, str]) -> str:
    (work / "xmr").mkdir(mode=0o700)
    request = {
        "jsonrpc": "2.0",
        "id": "0",
        "method": "generate_from_keys",
        "params": {
            "filename": "accept",
            "address": row["address"],
            "spendkey": row["private_key"],
            "viewkey": row["import"].removeprefix("view_key:"),
            "password": "",
            "restore_height": 0,
        },
    }
    path = work / "xmr-request.json"
    path.write_text(json.dumps(request), encoding="utf-8")
    path.chmod(0o600)
    answer = json.loads(references(work, MONERO_SCRIPT))
    generated = json.loads((work / "xmr" / "generated.json").read_text(encoding="utf-8"))
    if "error" in generated:
        # The wallet refuses keys that do not give this address: a mismatch, not a crash.
        return f"refused: {generated['error'].get('message', '')}"
    return str(answer["result"]["address"])


def derive(row: dict[str, str], core: BitcoinCore, work: Path) -> str:
    match row["format"]:
        case "sol":
            return solana_address(work, row)
        case "tor":
            return onion_name(work, row)
        case "xmr":
            return monero_address(work, row)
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
    build_references()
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
            f"Export acceptance, {datetime.now(UTC):%Y-%m-%d %H:%M} UTC, keys of this run only",
            "",
            "| format | key | reference | our address | reference address | match |",
            "|---|---|---|---|---|---|",
        ]
        failed = 0
        for row in rows:
            reference = derive(row, core, work)
            ok = reference == row["address"]
            failed += not ok
            tool = TOOL.get(row["format"], "Bitcoin Core")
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
