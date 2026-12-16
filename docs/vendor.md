# Vendored files

Files the application serves to the browser that were not written here. Each is pinned; its
SHA-256 is in `src/vanity/web/static/vendor/SHA256SUMS`, and `scripts/test-js.sh` refuses a file
that differs.

| File | Source | License |
|---|---|---|
| `libsodium/libsodium-sumo.js` | npm `libsodium-sumo@0.8.4`, `dist/modules-sumo/libsodium-sumo.js`; tarball integrity `sha512-TMtHShQfVVsaxDygyapvUC3o7YsPgXa/hRWeIgzyFz6w5k/1hirGptCxp1U7XwW3rCskaTTYKgV10v86UiGgNw==` (checked against the registry) | ISC, `libsodium/LICENSE` |
| `libsodium/libsodium-wrappers-sumo.js` | npm `libsodium-wrappers-sumo@0.8.4`, `dist/modules-sumo/libsodium-wrappers.js`; tarball integrity `sha512-ql7hcgulKZ3ekfa2DGAogcCKsWU0diA/0nArz1CFzh93WQdb46/Kj18ka/Hifq6uA3Ush34Pc6vU/6HXeRwUkg==` | ISC, `libsodium/LICENSE` |
| `seclists/common-passwords.txt` | SecLists, commit `fb7510824dd6a711b52efc1c92de145e4796731c`, `Passwords/Common-Credentials/xato-net-10-million-passwords-1000000.txt`: entries of 12 or more printable ASCII characters, lower-cased, unique, sorted | MIT, `seclists/LICENSE` |

Outside the web app, test-only:

| File | Source | License |
|---|---|---|
| `miner/reference/segwit_addr.py` | BIP-350 reference code, `github.com/sipa/bech32`, commit `ef0181a25c644e0404180d977da19f7c5d441f89`, `ref/python/segwit_addr.py`, sha256 `2884ce04a36c8374c4249177cd90e91e545ac73b5c9260307bbeb74ae2e9de0f`, unmodified | MIT, in the file header |

It is used only by `miner/reference/cross_check.py` (the PyPI `bech32` package has no bech32m).

The "sumo" build of libsodium.js is needed: since 0.8 the standard build leaves out
`crypto_pwhash` (Argon2id).

Updating one: download the new release, check the registry's integrity value, replace the
file, update the table and `SHA256SUMS` in the same commit.
