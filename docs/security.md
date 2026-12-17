# Security review

How vanity protects what it handles, threat by threat. The key formats and protocols are in
`design.md` (Security model); this page is the review of the whole: what is protected, from whom,
and which mechanism does it, with the test or check that holds each mechanism in place.

## What is protected

1. **Found private keys.** Readable only by the owning account, and only with its password.
2. **The account key pair** that found keys are sealed to; its secret half is wrapped by a key
   derived from the password.
3. **Sign-in:** password (never sent), TOTP seed, sessions.
4. **Account data:** which addresses an account looks for and has found, its notes and labels.
5. **Integrity of a finding:** an address shown is the address of the key stored for it.

## Who it is protected from

| Who | Can | Cannot, because |
|---|---|---|
| Someone with a copy of the database or a dump | read addresses, labels, the audit log | read any key: found keys are sealed to account keys, account secret keys are wrapped under Argon2id (256 MiB) of the password, TOTP seeds are encrypted under a server key that is a secret file, never in the database |
| Someone reading logs | see paths, statuses, request ids, audit events | see a key, a password, a code or a cookie: logs carry paths only (no query strings), no request bodies; a test searches every log of a real search for the found keys in every encoding (`tests/test_worker.py`) |
| Another account | use the application | see another account's jobs, findings or sealed keys: every query is scoped to the session's account (tests ask for other accounts' jobs, findings and sealed keys and get nothing); the miner overview shows other accounts' jobs only as counts in the total load |
| A password guesser | try sign-ins | learn whether a login exists or is locked: an unknown login gets a stable stand-in salt and every refusal has one answer; 10 failures lock an account for 15 minutes; sign-ins are rate-limited per client address; the TOTP code is needed besides the password, and a used code is refused |
| A web page on another site | send requests with the person's cookie | make them count: cookies are `HttpOnly`, `SameSite=Strict`; state-changing requests need a CSRF token bound to the session and a matching `Origin`; the page cannot be framed |
| Injected content (a label, a note, an address) | be stored | run as script: templates autoescape, scripts insert text with `textContent` only, the Content Security Policy allows scripts from the application only, with no inline script |
| The miner process | compute keys | keep or leak them: it seals each key to the account key before it leaves memory, wipes it (`zeroize`), has no network but the database, a read-only file system, no capabilities, no core dumps; its database role may write only progress columns and insert findings |
| A flaw in the fast search code | find a wrong key for an address | store it: every hit is derived again by independent code (libsecp256k1, or crrl for ed25519) before sealing; 100 000 random keys per format are compared with separate Python references |
| Weak randomness | — | exist: every starting point comes from the OS (`getrandom`); no seeds, no user-space generators |
| A tampered or stale dependency | — | go unnoticed for long: all versions are pinned with lock files and hashes, container images by digest, browser libraries vendored with checksums; `scripts/audit.sh` checks every lock for known vulnerabilities |

## Mechanisms and where they are checked

- **The server never holds a key in clear.** Keys are sealed in the miner and opened only in the
  browser; the web application has no code path that decrypts a finding. Checked by: the sealed
  box tests (the miner's boxes open with libsodium), the browser vault tests, and the log search
  above.
- **The password never leaves the browser.** Argon2id and the KDF run in the browser; the server
  stores `SHA-256(auth_key)`. Checked by: the sign-in tests send only `auth_key`; the browser
  tests derive the same keys as PyNaCl.
- **Append-only audit log** of sign-ins, failures, locks, sign-outs, password changes, shows,
  exports, deletions and every operator command (including listing accounts and refused
  commands). Database triggers refuse `UPDATE`, `DELETE` and `TRUNCATE`; the application role has
  no right to try. Checked by: `tests/test_accounts_admin.py`.
- **Least privilege in the database.** Separate roles for the schema owner (migrations only), the
  web application and the miner worker, with column-level rights for the worker; neither runtime
  role can create objects or switch triggers off, and the application refuses to start if it
  could.
- **Dependency checks** (`scripts/audit.sh`): `pip-audit` on both Python locks; `cargo audit`
  and `cargo deny` (`miner/deny.toml`: advisories, yanked crates, crates.io only) on the miner;
  `shellcheck` on the scripts.
- **Live pages** re-check the session on every poll, end with it, and are limited per account.
- **Backups** are dumps of the database, which holds only ciphertext of keys; sessions are left
  out. A dump is checked (`pg_restore --list`, sha256) before older ones are rotated away.

## How the review was done

1. Walked every place a key exists in clear (`design.md`, table "Keys and where they live") and
   checked that each is in the miner's memory or the browser only.
2. Walked every request handler for account scoping, input limits and CSRF.
3. Walked the database rights of each role and the triggers.
4. Ran the automatic checks: `scripts/audit.sh` (`pip-audit` on every Python lock), the cross-check against the
   independent references, the log search, the full test suites. Rust dependency audits
   (`cargo audit`, `cargo deny`) and `shellcheck` run where those tools are installed.
