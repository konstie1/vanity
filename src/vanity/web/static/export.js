// Keys in the native formats of their networks, and the CSV / JSON of an export.
// Pure functions over a libsodium instance (SHA-256 for Base58Check, ed25519 for the public keys
// of Solana, Tor and Monero keys); no DOM, no network.
// Also loaded by Node in the tests.
"use strict";

(function (root, factory) {
  if (typeof module === "object" && module.exports) {
    module.exports = factory();
  } else {
    root.vanityExport = factory();
  }
})(typeof self !== "undefined" ? self : this, function () {
  const BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
  const WIF_MAINNET = 0x80;
  const WIF_COMPRESSED = 0x01;
  // How a wallet takes the key back. Electrum: a script-type prefix before the WIF; Taproot
  // (which Electrum does not import) as a Bitcoin Core descriptor.
  const BITCOIN_IMPORT = Object.freeze({
    "btc-p2pkh": (wif) => `p2pkh:${wif}`,
    "btc-p2sh-p2wpkh": (wif) => `p2wpkh-p2sh:${wif}`,
    "btc-p2wpkh": (wif) => `p2wpkh:${wif}`,
    "btc-p2tr": (wif) => `tr(${wif})`,
  });
  const HEX_FORMATS = Object.freeze(new Set(["eth", "tron"]));
  const BASE32 = "abcdefghijklmnopqrstuvwxyz234567";
  // Tor's key file: a 32-byte header, then the expanded secret key (scalar ‖ prefix).
  const TOR_SECRET_HEADER = "== ed25519v1-secret: type0 ==\0\0\0";
  const MONERO_MAINNET = 0x12;

  class ExportError extends Error {
    constructor(code) {
      super(code);
      this.name = "ExportError";
      this.code = code;
    }
  }

  function toHex(bytes) {
    return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  }

  function base58(bytes) {
    // Big-number division by 58 over the byte string; leading zero bytes become "1".
    const digits = [];
    for (const byte of bytes) {
      let carry = byte;
      for (let i = 0; i < digits.length; i += 1) {
        carry += digits[i] << 8;
        digits[i] = carry % 58;
        carry = Math.floor(carry / 58);
      }
      while (carry > 0) {
        digits.push(carry % 58);
        carry = Math.floor(carry / 58);
      }
    }
    let zeros = 0;
    while (zeros < bytes.length && bytes[zeros] === 0) zeros += 1;
    return "1".repeat(zeros) + digits.reverse().map((d) => BASE58[d]).join("");
  }

  function base58check(sodium, payload) {
    const checksum = sodium.crypto_hash_sha256(sodium.crypto_hash_sha256(payload)).subarray(0, 4);
    const full = new Uint8Array(payload.length + 4);
    full.set(payload);
    full.set(checksum, payload.length);
    try {
      return base58(full);
    } finally {
      sodium.memzero(full);
    }
  }

  // Compressed-key mainnet WIF: the miner's addresses all use compressed public keys.
  function wif(sodium, key) {
    if (!(key instanceof Uint8Array) || key.length !== 32) throw new ExportError("bad_key");
    const payload = new Uint8Array(34);
    payload[0] = WIF_MAINNET;
    payload.set(key, 1);
    payload[33] = WIF_COMPRESSED;
    try {
      return base58check(sodium, payload);
    } finally {
      sodium.memzero(payload);
    }
  }

  // RFC 4648 base32, lower case, no padding (the first 51 characters of an onion name are the
  // public key's bits).
  function base32(bytes) {
    let out = "";
    let buffer = 0;
    let bits = 0;
    for (const byte of bytes) {
      buffer = ((buffer << 8) | byte) & 0xffff;
      bits += 8;
      while (bits >= 5) {
        bits -= 5;
        out += BASE32[(buffer >> bits) & 31];
      }
    }
    if (bits > 0) out += BASE32[(buffer << (5 - bits)) & 31];
    return out;
  }

  // Monero's base58 of whole 8-byte blocks: each an 11-character number padded with "1".
  function moneroBlocks(bytes) {
    let out = "";
    for (let start = 0; start + 8 <= bytes.length; start += 8) {
      let value = 0n;
      for (const byte of bytes.subarray(start, start + 8)) value = (value << 8n) | BigInt(byte);
      let block = "";
      for (let i = 0; i < 11; i += 1) {
        block = BASE58[Number(value % 58n)] + block;
        value /= 58n;
      }
      out += block;
    }
    return out;
  }

  function concat(...parts) {
    const out = new Uint8Array(parts.reduce((sum, part) => sum + part.length, 0));
    let offset = 0;
    for (const part of parts) {
      out.set(part, offset);
      offset += part.length;
    }
    return out;
  }

  // Solana: the 64-byte key of solana-keygen files and wallets (seed ‖ public key), in base58 as
  // Phantom and Solflare import it; the import column is the solana-keygen JSON file.
  function solanaKey(sodium, opened) {
    const pair = sodium.crypto_sign_seed_keypair(opened.key);
    try {
      if (base58(pair.publicKey) !== opened.address) throw new ExportError("address_mismatch");
      return {
        keyFormat: "solana-keypair-base58",
        key: base58(pair.privateKey),
        import: JSON.stringify(Array.from(pair.privateKey)),
      };
    } finally {
      sodium.memzero(pair.privateKey);
    }
  }

  // Tor: the hs_ed25519_secret_key file, base64. Tor derives the public key and hostname files
  // from it.
  function torKey(sodium, opened) {
    const publicKey = sodium.crypto_scalarmult_ed25519_base_noclamp(opened.key.subarray(0, 32));
    if (base32(publicKey).slice(0, 51) !== opened.address.slice(0, 51)) {
      throw new ExportError("address_mismatch");
    }
    const file = concat(new TextEncoder().encode(TOR_SECRET_HEADER), opened.key);
    try {
      return {
        keyFormat: "tor-secret-key-file-base64",
        key: sodium.to_base64(file, sodium.base64_variants.ORIGINAL),
        import: "",
      };
    } finally {
      sodium.memzero(file);
    }
  }

  // Monero: private spend key and private view key, hex, as monero-wallet-cli and Feather take
  // them. The miner derived the view key from the spend key (keccak256 mod ℓ, checked
  // independently); here both public keys are checked against the address's first 64 bytes.
  function moneroKey(sodium, opened) {
    const spend = opened.key.subarray(0, 32);
    const view = opened.key.subarray(32, 64);
    const data = concat(
      new Uint8Array([MONERO_MAINNET]),
      sodium.crypto_scalarmult_ed25519_base_noclamp(spend),
      sodium.crypto_scalarmult_ed25519_base_noclamp(view),
    );
    if (moneroBlocks(data.subarray(0, 64)) !== opened.address.slice(0, 88)) {
      throw new ExportError("address_mismatch");
    }
    return { keyFormat: "monero-spend-hex", key: toHex(spend), import: `view_key:${toHex(view)}` };
  }

  // An opened finding ({kind, key, address} from vanityVault.openFinding) as text for a wallet.
  function formatKey(sodium, addressFormat, opened) {
    if (opened.kind === "ed25519-seed" && addressFormat === "sol") return solanaKey(sodium, opened);
    if (opened.kind === "ed25519-expanded" && addressFormat === "tor") return torKey(sodium, opened);
    if (opened.kind === "monero-keys" && addressFormat === "xmr") return moneroKey(sodium, opened);
    if (opened.kind !== "secp256k1") throw new ExportError("unsupported");
    const toImport = BITCOIN_IMPORT[addressFormat];
    if (toImport) {
      const text = wif(sodium, opened.key);
      return { keyFormat: "wif", key: text, import: toImport(text) };
    }
    if (HEX_FORMATS.has(addressFormat)) {
      return { keyFormat: "hex", key: toHex(opened.key), import: "" };
    }
    throw new ExportError("unsupported");
  }

  const COLUMNS = Object.freeze([
    "network", "format", "address", "key_format", "private_key", "import", "note", "found_at",
  ]);

  function csvField(value) {
    let text = String(value);
    // A spreadsheet runs cells that start with these as formulas.
    if (/^[=+\-@\t\r]/.test(text)) text = `'${text}`;
    return /[",\r\n]/.test(text) ? `"${text.replace(/"/g, '""')}"` : text;
  }

  function row(entry) {
    return {
      network: entry.network,
      format: entry.format,
      address: entry.address,
      key_format: entry.keyFormat,
      private_key: entry.key,
      import: entry.import,
      note: entry.note,
      found_at: entry.createdAt,
    };
  }

  function toCsv(entries) {
    const lines = [COLUMNS.join(",")];
    for (const entry of entries) {
      const values = row(entry);
      lines.push(COLUMNS.map((name) => csvField(values[name])).join(","));
    }
    return `${lines.join("\r\n")}\r\n`;
  }

  function toJson(entries) {
    return `${JSON.stringify({ version: 1, keys: entries.map(row) }, null, 2)}\n`;
  }

  return Object.freeze({
    ExportError, base58, base32, moneroBlocks, wif, formatKey, toCsv, toJson,
  });
});
