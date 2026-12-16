// Keys in the native formats of their networks, and the CSV / JSON of an export.
// Pure functions over a libsodium instance (SHA-256 for Base58Check); no DOM, no network.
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

  // An opened finding ({kind, key, address} from vanityVault.openFinding) as text for a wallet.
  function formatKey(sodium, addressFormat, opened) {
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

  return Object.freeze({ ExportError, base58, wif, formatKey, toCsv, toJson });
});
