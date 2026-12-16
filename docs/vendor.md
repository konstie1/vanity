# Vendored files

Files the application serves to the browser that were not written here. Each is pinned; its
SHA-256 is in `src/vanity/web/static/vendor/SHA256SUMS`, and `scripts/test-js.sh` refuses a file
that differs.

| File | Source | License |
|---|---|---|
| `libsodium/libsodium-sumo.js` | npm `libsodium-sumo@0.8.4`, `dist/modules-sumo/libsodium-sumo.js`; tarball integrity `sha512-TMtHShQfVVsaxDygyapvUC3o7YsPgXa/hRWeIgzyFz6w5k/1hirGptCxp1U7XwW3rCskaTTYKgV10v86UiGgNw==` (checked against the registry) | ISC, `libsodium/LICENSE` |
| `libsodium/libsodium-wrappers-sumo.js` | npm `libsodium-wrappers-sumo@0.8.4`, `dist/modules-sumo/libsodium-wrappers.js`; tarball integrity `sha512-ql7hcgulKZ3ekfa2DGAogcCKsWU0diA/0nArz1CFzh93WQdb46/Kj18ka/Hifq6uA3Ush34Pc6vU/6HXeRwUkg==` | ISC, `libsodium/LICENSE` |
| `seclists/common-passwords.txt` | SecLists, commit `fb7510824dd6a711b52efc1c92de145e4796731c`, `Passwords/Common-Credentials/xato-net-10-million-passwords-1000000.txt`: entries of 12 or more printable ASCII characters, lower-cased, unique, sorted | MIT, `seclists/LICENSE` |

The "sumo" build of libsodium.js is needed: since 0.8 the standard build leaves out
`crypto_pwhash` (Argon2id).

Updating one: download the new release, check the registry's integrity value, replace the
file, update the table and `SHA256SUMS` in the same commit.
