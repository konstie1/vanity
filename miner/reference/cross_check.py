# /// script
# requires-python = ">=3.13"
# dependencies = [
#     "base58==2.1.1",
#     "ecdsa==0.19.1",
#     "eth-utils==5.3.0",
#     "eth-hash[pycryptodome]==0.7.1",
#     "pycryptodome==3.23.0",
# ]
# ///
"""Cross-check the miner against reference implementations on random keys.

Keys are drawn here with `secrets`, piped to the miner's `addresses` example and never stored.
The references are independent of the miner: pure-Python secp256k1 and Ed25519 (python-ecdsa),
the reference bech32/bech32m code (BIP-350, vendored), base58, pycryptodome Keccak/RIPEMD-160,
eth-utils' EIP-55, hashlib SHA3-256 and base64 (Tor), and Monero's base58 written here from its
description and checked against Monero's published vectors.

    uv run --script miner/reference/cross_check.py --miner miner/target/release/examples/addresses
"""

import argparse
import base64
import hashlib
import secrets
import subprocess
import sys
import time

import base58
import segwit_addr  # BIP-350 reference code, vendored: see the file header
from Crypto.Hash import RIPEMD160, keccak
from ecdsa import SECP256k1
from ecdsa.eddsa import PrivateKey as EdPrivateKey
from ecdsa.eddsa import generator_ed25519
from ecdsa.ellipticcurve import PointJacobi
from eth_utils import to_checksum_address

CURVE = SECP256k1.curve
G = SECP256k1.generator
N = SECP256k1.order
P = CURVE.p()
FORMATS = (
    "btc-p2pkh",
    "btc-p2sh-p2wpkh",
    "btc-p2wpkh",
    "btc-p2tr",
    "eth",
    "tron",
    "sol",
    "tor",
    "xmr",
)
ED_ORDER = generator_ed25519.order()
B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

# BIP-86, first receiving address of the test mnemonic: internal key → address.
BIP86_INTERNAL = "cc8a4bc64d897bddc5fbc2f670f7a8ba0b386779106cf1223c6fc5d7cd6fc115"
BIP86_ADDRESS = "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr"


def hash160(data: bytes) -> bytes:
    return RIPEMD160.new(hashlib.sha256(data).digest()).digest()


def keccak256(data: bytes) -> bytes:
    return keccak.new(digest_bits=256, data=data).digest()


def tagged(tag: str, data: bytes) -> bytes:
    t = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(t + t + data).digest()


def lift_x(x: int) -> PointJacobi:
    """BIP-340 lift_x: the point with this x and an even y."""
    y_sq = (pow(x, 3, P) + 7) % P
    y = pow(y_sq, (P + 1) // 4, P)
    if y * y % P != y_sq:
        msg = "not on the curve"
        raise ValueError(msg)
    return PointJacobi(CURVE, x, y if y % 2 == 0 else P - y, 1, N)


def taproot_address(internal_x: int) -> str:
    even = lift_x(internal_x)
    tweak = int.from_bytes(tagged("TapTweak", internal_x.to_bytes(32, "big")), "big")
    if tweak >= N:
        msg = "tweak out of range"
        raise ValueError(msg)
    output = even + G * tweak
    return segwit_addr.encode("bc", 1, output.x().to_bytes(32, "big"))


def ed_public(scalar: int) -> bytes:
    return (generator_ed25519 * scalar).to_bytes()


def onion(public: bytes) -> str:
    checksum = hashlib.sha3_256(b".onion checksum" + public + b"\x03").digest()[:2]
    return base64.b32encode(public + checksum + b"\x03").decode().lower()


def monero_base58(data: bytes) -> str:
    """Monero base58: 8-byte blocks, each a fixed-width base58 number padded with '1'."""
    widths = {1: 2, 2: 3, 3: 5, 4: 6, 5: 7, 6: 9, 7: 10, 8: 11}
    out = []
    for start in range(0, len(data), 8):
        block = data[start : start + 8]
        value = int.from_bytes(block, "big")
        digits = []
        for _ in range(widths[len(block)]):
            value, rest = divmod(value, 58)
            digits.append(B58[rest])
        out.append("".join(reversed(digits)))
    return "".join(out)


def monero_address(spend: int) -> str:
    view = int.from_bytes(keccak256(spend.to_bytes(32, "little")), "little") % ED_ORDER
    data = b"\x12" + ed_public(spend) + ed_public(view)
    return monero_base58(data + keccak256(data)[:4])


def ed_addresses(secret: bytes) -> list[str]:
    """Solana from the seed, Tor from the clamped scalar, Monero from the reduced spend key."""
    sol = base58.b58encode(EdPrivateKey(generator_ed25519, secret).public_key().public_key())
    clamped = bytearray(secret)
    clamped[0] &= 0xF8
    clamped[31] = (clamped[31] & 0x7F) | 0x40
    tor = onion(ed_public(int.from_bytes(clamped, "little")))
    return [sol.decode(), tor, monero_address(int.from_bytes(secret, "little") % ED_ORDER)]


def addresses(key: int) -> list[str]:
    point = G * key
    x, y = point.x(), point.y()
    compressed = bytes([2 + (y & 1)]) + x.to_bytes(32, "big")
    xy = x.to_bytes(32, "big") + y.to_bytes(32, "big")
    eth_payload = keccak256(xy)[12:]
    return [
        base58.b58encode_check(b"\x00" + hash160(compressed)).decode(),
        base58.b58encode_check(b"\x05" + hash160(b"\x00\x14" + hash160(compressed))).decode(),
        segwit_addr.encode("bc", 0, hash160(compressed)),
        taproot_address(x),
        to_checksum_address("0x" + eth_payload.hex()),
        base58.b58encode_check(b"\x41" + eth_payload).decode(),
        *ed_addresses(key.to_bytes(32, "big")),
    ]


def self_test() -> None:
    """The references themselves against published vectors before trusting them."""
    if taproot_address(int(BIP86_INTERNAL, 16)) != BIP86_ADDRESS:
        sys.exit("reference: BIP-86 vector failed")
    one = addresses(1)
    expected_one = {
        0: "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH",
        2: "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
        4: "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf",
    }
    for index, address in expected_one.items():
        if one[index] != address:
            sys.exit(f"reference: key 1 vector failed for {FORMATS[index]}")
    # RFC 8032 7.1 test 1: seed → public key.
    seed = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    public = EdPrivateKey(generator_ed25519, seed).public_key().public_key()
    if public.hex() != "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a":
        sys.exit("reference: RFC 8032 vector failed")
    # Monero documentation, "Standard Address": public keys → address; base58.cpp blocks.
    keys = bytes.fromhex(
        "eda9fe8dfcdd25d5430ea64229d04f6b41b2e5a1587c29cd499a63eb79d11711"
        "3076a02b73d130fb904c9e91075fcd16f735c6850dfadb125eb826d96a113f09"
    )
    data = b"\x12" + keys
    if monero_base58(data + keccak256(data)[:4]) != (
        "4AdUndXHHZ6cfufTMvppY6JwXNouMBzSkbLYfpAV5Usx3skxNgYeYTRj5UzqtReoS44qo9mtmXCqY45DJ852K5Jv2684Rge"
    ):
        sys.exit("reference: Monero address vector failed")
    blocks = {b"\x00": "11", b"\x39": "1z", b"\xff": "5Q", b"\x01\x00": "15R", b"\x00" * 3: "11111"}
    if any(monero_base58(block) != text for block, text in blocks.items()):
        sys.exit("reference: Monero base58 vector failed")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--miner", required=True)
    parser.add_argument("--count", type=int, default=100_000)
    args = parser.parse_args()
    self_test()
    # Edge keys plus random ones; all of them generated here and kept in memory only.
    keys = [1, 2, 3, N - 1, N - 2, (N - 1) // 2] + [
        secrets.randbelow(N - 1) + 1 for _ in range(args.count)
    ]
    started = time.monotonic()
    feed = "".join(f"{key:064x}\n" for key in keys)
    result = subprocess.run(  # noqa: S603 - a path given by the operator, no shell
        [args.miner], input=feed, capture_output=True, text=True, check=False
    )
    feed = ""
    if result.returncode != 0:
        # The miner's errors name formats, never keys.
        sys.exit(f"miner failed: {result.stderr.strip()}")
    lines = result.stdout.splitlines()
    if len(lines) != len(keys):
        sys.exit(f"miner returned {len(lines)} lines for {len(keys)} keys")
    mismatches = dict.fromkeys(FORMATS, 0)
    for key, line in zip(keys, lines, strict=True):
        for name, mine, reference in zip(FORMATS, line.split("\t"), addresses(key), strict=True):
            if mine != reference:
                mismatches[name] += 1
    keys.clear()
    elapsed = time.monotonic() - started
    total = sum(mismatches.values())
    print(
        f"keys {args.count} + 6 edge, formats {len(FORMATS)}, mismatches {total}, {elapsed:.0f} s"
    )
    for name, count in mismatches.items():
        print(f"  {name}: {count}")
    return 1 if total else 0


if __name__ == "__main__":
    sys.exit(main())
