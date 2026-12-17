// Checks static/vault.js with the vendored libsodium against vectors made by PyNaCl.
//   node check_vault.js /static /vectors/vectors.json
"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const Module = require("node:module");

const staticDir = process.argv[2];
const vectors = JSON.parse(fs.readFileSync(process.argv[3], "utf8"));

// Load the vendored files exactly as shipped: libsodium-wrappers-sumo requires "libsodium-sumo".
const originalResolve = Module._resolveFilename;
Module._resolveFilename = function (request, ...rest) {
  if (request === "libsodium-sumo") return path.join(staticDir, "vendor/libsodium/libsodium-sumo.js");
  return originalResolve.call(this, request, ...rest);
};
const sodium = require(path.join(staticDir, "vendor/libsodium/libsodium-wrappers-sumo.js"));
const vault = require(path.join(staticDir, "vault.js"));
const exporter = require(path.join(staticDir, "export.js"));

const hex = (text) => Uint8Array.from(Buffer.from(text, "hex"));
const toHex = (bytes) => Buffer.from(bytes).toString("hex");

async function main() {
  await sodium.ready;
  const checks = [];
  const check = (name, fn) => checks.push([name, fn]);

  check("derivation matches PyNaCl (Argon2id + keyed BLAKE2b)", () => {
    const started = Date.now();
    const keys = vault.deriveKeys(
      sodium, vectors.password, hex(vectors.salt), vectors.opslimit, vectors.memlimit);
    console.log(`  argon2id 256 MiB in node: ${Date.now() - started} ms`);
    assert.equal(toHex(keys.authKey), vectors.auth_key);
    assert.equal(toHex(keys.wrapKey), vectors.wrap_key);
    assert.notEqual(toHex(keys.authKey), toHex(keys.wrapKey));
  });

  check("weak parameters refused", () => {
    for (const [ops, mem] of [[2, vectors.memlimit], [3, 64 * 1024 * 1024], [3.5, vectors.memlimit]]) {
      assert.throws(() => vault.deriveKeys(sodium, "x", hex(vectors.salt), ops, mem),
        vault.VaultError);
    }
    assert.throws(() => vault.deriveKeys(sodium, "x", new Uint8Array(8), 3, vectors.memlimit),
      { code: "bad_salt" });
  });

  check("wrapped key from PyNaCl opens; wrong login or key does not", () => {
    const sk = vault.unwrapSecretKey(
      sodium, hex(vectors.wrap_key), vectors.login, hex(vectors.public_key), hex(vectors.wrapped));
    assert.equal(toHex(sk), vectors.secret_key);
    assert.throws(() => vault.unwrapSecretKey(
      sodium, hex(vectors.wrap_key), "mallory", hex(vectors.public_key), hex(vectors.wrapped)),
    { code: "wrong_password" });
    assert.throws(() => vault.unwrapSecretKey(
      sodium, hex(vectors.auth_key), vectors.login, hex(vectors.public_key), hex(vectors.wrapped)),
    { code: "wrong_password" });
  });

  check("sealed finding from PyNaCl opens and the address is checked", () => {
    const pk = hex(vectors.public_key);
    const sk = hex(vectors.secret_key);
    const found = vault.openFinding(sodium, pk, sk, hex(vectors.sealed), vectors.address);
    assert.equal(found.kind, "secp256k1");
    assert.equal(toHex(found.key), vectors.finding_key);
    assert.throws(() => vault.openFinding(sodium, pk, sk, hex(vectors.sealed), "1Other"),
      { code: "address_mismatch" });
    const other = sodium.crypto_box_keypair();
    assert.throws(() => vault.openFinding(
      sodium, other.publicKey, other.privateKey, hex(vectors.sealed), vectors.address),
    { code: "unreadable" });
  });

  check("new account key round-trips and a password change keeps the pair", () => {
    const account = vault.newAccountKey(
      sodium, "bob", "first password ok", vectors.opslimit, vectors.memlimit);
    const again = vault.deriveKeys(
      sodium, "first password ok", account.salt, account.opslimit, account.memlimit);
    assert.equal(toHex(again.authKey), toHex(account.authKey));
    const sk = vault.unwrapSecretKey(sodium, again.wrapKey, "bob", account.publicKey, account.wrapped);
    assert.deepEqual(sodium.crypto_scalarmult_base(sk), account.publicKey);
    const changed = vault.rewrap(sodium, "bob", account, "first password ok", "second password ok");
    assert.equal(toHex(changed.oldAuthKey), toHex(account.authKey));
    const fresh = vault.deriveKeys(
      sodium, "second password ok", changed.salt, account.opslimit, account.memlimit);
    assert.equal(toHex(fresh.authKey), toHex(changed.authKey));
    const sk2 = vault.unwrapSecretKey(sodium, fresh.wrapKey, "bob", account.publicKey, changed.wrapped);
    assert.equal(toHex(sk2), toHex(sk));
    assert.throws(() => vault.rewrap(sodium, "bob", account, "wrong password!!", "x".repeat(12)),
      { code: "wrong_password" });
  });

  check("password rules", () => {
    const common = new Set(["passwordpassword"]);
    assert.equal(vault.passwordProblem("short", common), "too_short");
    assert.equal(vault.passwordProblem("PasswordPassword", common), "common");
    assert.equal(vault.passwordProblem("aaaaaaaaaaaaaaa", common), "repetitive");
    assert.equal(vault.passwordProblem("ёжик в тумане 42", common), null);
    assert.equal(vault.passwordProblem("☕".repeat(11), common), "too_short");
  });

  check("WIF and Base58Check match an independent Python implementation", () => {
    for (const vector of vectors.wif) {
      assert.equal(exporter.wif(sodium, hex(vector.key)), vector.wif);
    }
    // Leading zero bytes become "1"s (same checksum rule, no 0x80 prefix).
    const payload = new Uint8Array([0, 0, 0, 1]);
    const sum = sodium.crypto_hash_sha256(sodium.crypto_hash_sha256(payload)).subarray(0, 4);
    assert.equal(exporter.base58(new Uint8Array([...payload, ...sum])), vectors.zeros);
  });

  check("keys in their networks' formats", () => {
    const opened = { kind: "secp256k1", key: hex(vectors.wif[0].key), address: "x" };
    const wif = vectors.wif[0].wif;
    assert.deepEqual(exporter.formatKey(sodium, "btc-p2pkh", opened),
      { keyFormat: "wif", key: wif, import: `p2pkh:${wif}` });
    assert.equal(exporter.formatKey(sodium, "btc-p2sh-p2wpkh", opened).import, `p2wpkh-p2sh:${wif}`);
    assert.equal(exporter.formatKey(sodium, "btc-p2wpkh", opened).import, `p2wpkh:${wif}`);
    assert.equal(exporter.formatKey(sodium, "btc-p2tr", opened).import, `tr(${wif})`);
    assert.deepEqual(exporter.formatKey(sodium, "eth", opened),
      { keyFormat: "hex", key: vectors.wif[0].key, import: "" });
    assert.equal(exporter.formatKey(sodium, "tron", opened).key, vectors.wif[0].key);
    assert.throws(() => exporter.formatKey(sodium, "sol", opened), { code: "unsupported" });
    const ed = vectors.ed25519;
    const sol = exporter.formatKey(sodium, "sol",
      { kind: "ed25519-seed", key: hex(ed.sol.key), address: ed.sol.address });
    assert.equal(sol.keyFormat, "solana-keypair-base58");
    assert.equal(sol.key, ed.sol.export);
    const file = JSON.parse(sol.import);
    assert.equal(file.length, 64);
    assert.equal(exporter.base58(Uint8Array.from(file)), ed.sol.export);
    const tor = exporter.formatKey(sodium, "tor",
      { kind: "ed25519-expanded", key: hex(ed.tor.key), address: ed.tor.address });
    assert.deepEqual(tor, { keyFormat: "tor-secret-key-file-base64", key: ed.tor.export, import: "" });
    const xmr = exporter.formatKey(sodium, "xmr",
      { kind: "monero-keys", key: hex(ed.xmr.key), address: ed.xmr.address });
    assert.deepEqual(xmr,
      { keyFormat: "monero-spend-hex", key: ed.xmr.spend, import: `view_key:${ed.xmr.view}` });
    // A key that does not belong to the row's address is not exported, and kinds do not mix.
    const otherSol = ed.sol.address.startsWith("A") ? `B${ed.sol.address.slice(1)}` : `A${ed.sol.address.slice(1)}`;
    assert.throws(() => exporter.formatKey(sodium, "sol",
      { kind: "ed25519-seed", key: hex(ed.sol.key), address: otherSol }), { code: "address_mismatch" });
    assert.throws(() => exporter.formatKey(sodium, "tor",
      { kind: "ed25519-expanded", key: hex(ed.tor.key), address: `a${ed.tor.address.slice(1)}` === ed.tor.address ? `b${ed.tor.address.slice(1)}` : `a${ed.tor.address.slice(1)}` }),
      { code: "address_mismatch" });
    assert.throws(() => exporter.formatKey(sodium, "xmr",
      { kind: "monero-keys", key: hex(ed.xmr.key), address: `4${"1".repeat(94)}` }), { code: "address_mismatch" });
    assert.throws(() => exporter.formatKey(sodium, "tor",
      { kind: "ed25519-seed", key: hex(ed.sol.key), address: ed.tor.address }), { code: "unsupported" });
    assert.throws(() => exporter.formatKey(sodium, "eth", { ...opened, kind: "ed25519-seed" }),
      { code: "unsupported" });
  });

  check("CSV quotes, escapes and defuses formulas; JSON is complete", () => {
    const entry = {
      network: "eth", format: "eth", address: "0xabc", keyFormat: "hex", key: "00ff",
      import: "", note: '=HYPERLINK("x"), "quoted"\nnext', createdAt: "2026-12-16T00:00:00+00:00",
    };
    const csv = exporter.toCsv([entry]);
    const [header, line] = csv.split("\r\n");
    assert.equal(header, "network,format,address,key_format,private_key,import,note,found_at");
    assert.ok(line.startsWith("eth,eth,0xabc,hex,00ff,,\"'=HYPERLINK(\"\"x\"\"), \"\"quoted\"\""));
    const json = JSON.parse(exporter.toJson([entry]));
    assert.equal(json.version, 1);
    assert.equal(json.keys[0].private_key, "00ff");
    assert.equal(json.keys[0].note, entry.note);
  });

  let failed = 0;
  for (const [name, fn] of checks) {
    try {
      fn();
      console.log(`ok   ${name}`);
    } catch (error) {
      failed += 1;
      console.log(`FAIL ${name}\n${error.stack}`);
    }
  }
  process.exit(failed === 0 ? 0 : 1);
}

main();
