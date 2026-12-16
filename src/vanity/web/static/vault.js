// Account key cryptography, in the browser only (docs/design.md, "Security model").
// The password, wrap_key, the account's secret key and found keys never leave this file's callers.
// Pure functions over a libsodium instance; no DOM, no network. Also loaded by Node in the tests.
"use strict";

(function (root, factory) {
  if (typeof module === "object" && module.exports) {
    module.exports = factory();
  } else {
    root.vanityVault = factory();
  }
})(typeof self !== "undefined" ? self : this, function () {
  const MIN_OPSLIMIT = 3;
  const MIN_MEMLIMIT = 256 * 1024 * 1024;
  const SALT_BYTES = 16;
  const KEY_BYTES = 32;
  const WRAP_VERSION = 1;
  const FINDING_VERSION = 1;
  const MIN_PASSWORD_LENGTH = 12;
  const MAX_PASSWORD_LENGTH = 1024;
  // Lengths of the key in a sealed finding, by kind (docs/design.md, "Sealed finding").
  const KEY_LENGTH_BY_KIND = Object.freeze({ 1: 32, 2: 32, 3: 64, 4: 32 });
  const KIND_NAMES = Object.freeze({
    1: "secp256k1",
    2: "ed25519-seed",
    3: "ed25519-expanded",
    4: "monero-spend",
  });

  class VaultError extends Error {
    constructor(code) {
      super(code);
      this.name = "VaultError";
      this.code = code;
    }
  }

  function utf8(text) {
    return new TextEncoder().encode(text);
  }

  function concat(...parts) {
    const total = parts.reduce((sum, part) => sum + part.length, 0);
    const out = new Uint8Array(total);
    let offset = 0;
    for (const part of parts) {
      out.set(part, offset);
      offset += part.length;
    }
    return out;
  }

  function checkParams(opslimit, memlimit) {
    if (!Number.isSafeInteger(opslimit) || !Number.isSafeInteger(memlimit)) {
      throw new VaultError("bad_params");
    }
    if (opslimit < MIN_OPSLIMIT || memlimit < MIN_MEMLIMIT) {
      throw new VaultError("weak_params");
    }
  }

  // Number of Unicode code points, as the person counts characters.
  function passwordLength(password) {
    return Array.from(password).length;
  }

  // Why a new password is refused, or null. `common` is a Set of lower-cased common passwords.
  function passwordProblem(password, common) {
    const length = passwordLength(password);
    if (length < MIN_PASSWORD_LENGTH) return "too_short";
    if (length > MAX_PASSWORD_LENGTH) return "too_long";
    if (common.has(password.toLowerCase())) return "common";
    if (new Set(Array.from(password)).size < 4) return "repetitive";
    return null;
  }

  // Argon2id, then two independent keys from BLAKE2b-KDF. Throws VaultError("no_memory") when the
  // browser cannot give Argon2id its memory (phones), instead of hanging.
  function deriveKeys(sodium, password, salt, opslimit, memlimit) {
    checkParams(opslimit, memlimit);
    if (!(salt instanceof Uint8Array) || salt.length !== SALT_BYTES) {
      throw new VaultError("bad_salt");
    }
    const secret = utf8(password.normalize("NFC"));
    let master;
    try {
      master = sodium.crypto_pwhash(
        KEY_BYTES,
        secret,
        salt,
        opslimit,
        memlimit,
        sodium.crypto_pwhash_ALG_ARGON2ID13,
      );
    } catch (error) {
      throw new VaultError(isMemoryError(error) ? "no_memory" : "kdf_failed");
    } finally {
      sodium.memzero(secret);
    }
    try {
      return {
        authKey: sodium.crypto_kdf_derive_from_key(KEY_BYTES, 1, "vnauth01", master),
        wrapKey: sodium.crypto_kdf_derive_from_key(KEY_BYTES, 2, "vnwrap01", master),
      };
    } finally {
      sodium.memzero(master);
    }
  }

  function isMemoryError(error) {
    const text = String((error && error.message) || error);
    return error instanceof RangeError || /memory|alloc|OOM/i.test(text);
  }

  function wrapAad(login, publicKey) {
    return concat(utf8("vanity/account-key/v1"), utf8(login), new Uint8Array([0]), publicKey);
  }

  function wrapSecretKey(sodium, wrapKey, login, publicKey, secretKey) {
    const nonce = sodium.randombytes_buf(sodium.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES);
    const body = sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(
      secretKey,
      wrapAad(login, publicKey),
      null,
      nonce,
      wrapKey,
    );
    return concat(new Uint8Array([WRAP_VERSION]), nonce, body);
  }

  function unwrapSecretKey(sodium, wrapKey, login, publicKey, wrapped) {
    const nonceBytes = sodium.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES;
    if (!(wrapped instanceof Uint8Array) || wrapped.length < 1 + nonceBytes + 16) {
      throw new VaultError("bad_wrapped");
    }
    if (wrapped[0] !== WRAP_VERSION) throw new VaultError("bad_wrapped");
    const nonce = wrapped.subarray(1, 1 + nonceBytes);
    const body = wrapped.subarray(1 + nonceBytes);
    try {
      return sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(
        null,
        body,
        wrapAad(login, publicKey),
        nonce,
        wrapKey,
      );
    } catch (_) {
      throw new VaultError("wrong_password");
    }
  }

  // Everything the first sign-in sends: a new salt, the auth key, and a new, wrapped key pair.
  function newAccountKey(sodium, login, password, opslimit, memlimit) {
    const salt = sodium.randombytes_buf(SALT_BYTES);
    const keys = deriveKeys(sodium, password, salt, opslimit, memlimit);
    const pair = sodium.crypto_box_keypair();
    try {
      return {
        salt,
        opslimit,
        memlimit,
        authKey: keys.authKey,
        publicKey: pair.publicKey,
        wrapped: wrapSecretKey(sodium, keys.wrapKey, login, pair.publicKey, pair.privateKey),
      };
    } finally {
      sodium.memzero(keys.wrapKey);
      sodium.memzero(pair.privateKey);
    }
  }

  // A password change: the same key pair, wrapped under a new password and salt.
  function rewrap(sodium, login, account, oldPassword, newPassword) {
    const old = deriveKeys(sodium, oldPassword, account.salt, account.opslimit, account.memlimit);
    let secretKey;
    try {
      secretKey = unwrapSecretKey(sodium, old.wrapKey, login, account.publicKey, account.wrapped);
    } finally {
      sodium.memzero(old.wrapKey);
    }
    try {
      const salt = sodium.randombytes_buf(SALT_BYTES);
      const fresh = deriveKeys(sodium, newPassword, salt, account.opslimit, account.memlimit);
      try {
        return {
          oldAuthKey: old.authKey,
          salt,
          authKey: fresh.authKey,
          wrapped: wrapSecretKey(sodium, fresh.wrapKey, login, account.publicKey, secretKey),
        };
      } finally {
        sodium.memzero(fresh.wrapKey);
      }
    } finally {
      sodium.memzero(secretKey);
    }
  }

  // Opens one sealed finding. The caller must sodium.memzero(result.key) when done.
  function openFinding(sodium, publicKey, secretKey, sealed, expectedAddress) {
    let plain;
    try {
      plain = sodium.crypto_box_seal_open(sealed, publicKey, secretKey);
    } catch (_) {
      throw new VaultError("unreadable");
    }
    const keyLength = KEY_LENGTH_BY_KIND[plain[1]];
    if (plain[0] !== FINDING_VERSION || keyLength === undefined || plain.length <= 2 + keyLength) {
      sodium.memzero(plain);
      throw new VaultError("bad_finding");
    }
    const key = plain.slice(2, 2 + keyLength);
    const address = new TextDecoder("utf-8", { fatal: true }).decode(plain.subarray(2 + keyLength));
    const kind = KIND_NAMES[plain[1]];
    sodium.memzero(plain);
    if (address !== expectedAddress) {
      sodium.memzero(key);
      throw new VaultError("address_mismatch");
    }
    return { kind, key, address };
  }

  return Object.freeze({
    MIN_OPSLIMIT,
    MIN_MEMLIMIT,
    MIN_PASSWORD_LENGTH,
    VaultError,
    passwordProblem,
    deriveKeys,
    newAccountKey,
    unwrapSecretKey,
    rewrap,
    openFinding,
  });
});
