# Contributing to otpforge

Thanks for helping! Bug reports, docs fixes and pull requests are welcome.

## Development setup

You need a recent stable Rust (the MSRV is 1.88; see `rust-version` in `Cargo.toml`).

```sh
git clone https://github.com/cumulus13/otpforge && cd otpforge
cargo build
cargo test                                  # unit + integration tests, no external services needed
cargo clippy --all-targets -- -D warnings
cargo fmt --all
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps
```

Also check the slim build: `cargo clippy --all-targets --no-default-features -- -D warnings && cargo test --no-default-features`.

## Layout

| Path | What |
|------|------|
| `src/{otp,secret,uri,backup,qr,clipboard}.rs` | TOTP/HOTP, secrets, `otpauth://`, backup codes, QR, clipboard |
| `src/passphrase.rs` | Non-interactive passphrase sources (env, file, command) and the remembered key file |
| `src/vault.rs` | Vault format v2 (v1 readable), encryption, tombstones, merge |
| `src/remote/` | Remote trait, config, file backend, PostgreSQL backend (`postgres` feature) |
| `src/sync.rs` | Two-way sync, optimistic-lock retry, passphrase rotation, deadline helper |
| `src/main.rs`, `src/sync_cmds.rs`, `src/bin/otp.rs` | CLI (`otp` re-uses `main.rs`) |
| `tests/` | CLI integration tests (`cli`, `vault_cli`, `sync_cli`, `passphrase_cli`) and PostgreSQL tests (`postgres`) |
| `docs/` | `USAGE.md`, `SYNC.md` |

## Testing PostgreSQL sync

The `postgres` integration test is skipped unless `OTPFORGE_TEST_PG_HOST` is set. To run it against a throw-away
cluster with TLS (needs `initdb`, `pg_ctl`, `psql`, `openssl`; not as root):

```sh
scripts/test-postgres-tls.sh
```

It creates certificates, starts PostgreSQL with `hostssl` + SCRAM, and runs the test with `sslmode=verify-full`
against a private CA, including four devices syncing concurrently. To use an existing server:

```sh
OTPFORGE_TEST_PG_HOST=localhost OTPFORGE_TEST_PG_USER=otp OTPFORGE_TEST_PG_DB=otpforge \
OTPFORGE_REMOTE_PASSWORD=... OTPFORGE_TEST_PG_SSLMODE=disable cargo test --test postgres -- --nocapture
```

CI runs the same test against a plain PostgreSQL service container.

## Guidelines

- Keep secrets out of logs, error messages, `Debug` output and config files. New secret-holding types should
  zeroize on drop.
- Anything that changes the vault format must stay able to read existing files; add a compatibility test (see
  `loads_version_1_files`).
- Network code must be bounded (timeouts) and must never make a *local* operation fail.
- Add tests with the change; update `docs/` and `CHANGELOG.md` (Keep a Changelog format).
- Every public item needs rustdoc (`#![warn(missing_docs)]`); CI builds docs with `-D warnings`.

## Releases

Maintainers: update `CHANGELOG.md` with a `## [x.y.z] - date` section, make the version in `Cargo.toml` match,
and push a tag `vx.y.z`. The release workflow verifies tag/version/changelog, builds all platforms (Linux, macOS,
Windows, Android), uploads archives with SHA-256 files, and publishes to crates.io.

## 👤 Author
        
[Hadi Cahyadi](mailto:cumulus13@gmail.com)
    

[![Buy Me a Coffee](https://www.buymeacoffee.com/assets/img/custom_images/orange_img.png)](https://www.buymeacoffee.com/cumulus13)

[![Donate via Ko-fi](https://ko-fi.com/img/githubbutton_sm.svg)](https://ko-fi.com/cumulus13)
 
[Support me on Patreon](https://www.patreon.com/cumulus13)
