# Changelog

All notable changes to this project are documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.6] - 2026-12-30

## [0.2.5] - 2026-12-27

## [0.2.4] - 2026-12-20

## [0.2.3] - 2026-12-20

## [0.2.1] - 2026-12-20

### Added
- **Sync between devices**: `otpforge sync` (`--dry-run`, `--status`) merges the local vault with a remote, both
  ways. Backends: **PostgreSQL** (default feature `postgres`; TLS via rustls with `disable`, `require`, `verify-ca`,
  `verify-full`, custom CA, mutual TLS) and a **shared file** (NAS, Syncthing, Dropbox).
- `otpforge remote set|show|test|init|unset|path` to configure and check the remote; `remote init --print-sql`
  for least-privilege setups; `--url postgres://…` (passwords in URLs are rejected), `--password-cmd` for password
  managers and cloud IAM tokens, `OTPFORGE_REMOTE_PASSWORD` / `PGPASSWORD`.
- Auto-sync (`--auto-sync off|write|always`), offline-first with bounded timeouts; `--no-sync` / `OTPFORGE_NO_SYNC`.
- Optimistic locking with jittered retries: concurrent devices never overwrite each other (tested with 8 devices).
- `remote set --password` keeps the database password **in the encrypted vault** (this device only, never uploaded,
  works on every platform); `--clear-password`; after a `sync` that needed a typed password you are offered to remember it.
- **No more constant passphrase prompts**: `vault remember` / `vault forget` / `vault key`, `vault status`,
  `vault encrypt --generate-key` and `vault passwd --generate-key` (random 160-bit key, remembered on the device),
  `OTPFORGE_PASSPHRASE_FILE` and `OTPFORGE_PASSPHRASE_COMMAND`; offers to remember after `vault encrypt` and after the
  first `sync` on a new device. A stale remembered passphrase falls back to a prompt on a terminal and explains itself
  otherwise. Password files may have a BOM/CRLF; UTF-16 is rejected clearly.
- `remote show` lists the four password sources in order and which are set.
- `--host` accepts `host:port` and `[ipv6]:port`; obviously wrong values (URLs, spaces) are rejected with a reason.
- Clearer errors: unresolvable host names, missing password, and a `--password-cmd` that is not a program.
- `otpforge vault passwd` to change the passphrase, re-encrypting the remote copy and guiding other devices.
- `otpforge import FILE|-` and `otpforge export --all` for migration and backups.
- `scripts/test-postgres-tls.sh` (throw-away TLS cluster) and PostgreSQL integration tests; CI jobs for the
  PostgreSQL integration test and for the build without the `postgres` feature.
- Documentation: `docs/USAGE.md`, `docs/SYNC.md`, expanded `SECURITY.md`, `CONTRIBUTING.md`, diagrams.

### Fixed
- `--password-cmd` is validated: it must name an installed program (a password typed there is rejected with an
  explanation instead of failing later at connect time); `.cmd`/`.bat` programs work on Windows; Windows paths with
  backslashes are no longer mangled when splitting the command line.
- `--host host:port` was passed to DNS as one name (`host:port:port`).

### Changed
- **Vault format version 2** adds per-account modification times and deletion markers (tombstones) so deletions
  propagate. Version 1 vaults are read transparently and upgraded on the next write; **older program versions
  cannot read version 2 vaults**: update every device.
- Minimum supported Rust version is now 1.88 (PostgreSQL/TLS dependencies). Build with `--no-default-features`
  for a smaller binary without PostgreSQL support.
- `import` detects duplicates by secret (labels may differ between exports).

### Security
- Sync refuses to upload plaintext vaults and refuses plaintext remote data; remote credentials are never stored.

## [0.1.14] - 2026-10-29

### Fixed
- Clipboard: a tool that exits before reading its input no longer causes a spurious "Broken pipe" error (flaky test on ARM runners).
- CI: MSRV job pins Rust 1.85.0 through the `toolchain` input so Dependabot cannot rewrite it into a non-existent toolchain.

## [0.1.9] - 2026-10-28

### Added
- Android / Termux support: prebuilt release archives for `aarch64-linux-android` (arm64-v8a), `armv7-linux-androideabi` (armeabi-v7a, Termux `armv7l`/`armv8l`), `x86_64-linux-android` and `i686-linux-android`, built against Android API 24+.
- CI job that cross-builds and test-compiles all four Android targets with the NDK.
- `-c` / `--copy` uses `termux-clipboard-set` on Android (`pkg install termux-api`).

## [0.1.8] - 2026-10-28

### Added
- `-c` / `--copy` copies the code to the clipboard (`otpforge NAME -c`, `code -c`, `add -c`); piping the plain code to `xclip`, `clip` or `pbcopy` also works.
- `otp` binary as a short alias for `otpforge`.

- Mermaid diagrams in the README (overview, enrolment flow, vault encryption, modules, release pipeline).

### Changed
- `list --codes` no longer has the `-c` short flag (now used for `--copy`).

## [0.1.6] - 2026-10-28

### Added
- Authenticator mode: `add` (Base32 secret or `otpauth://` URI), `list`, `remove`, `export`, and the `otpforge NAME` shorthand for the current code.
- Local vault with optional passphrase encryption (`vault encrypt` / `vault decrypt` / `vault path`), `--vault` / `OTPFORGE_VAULT`.
- `generate --save NAME` stores the new account in the vault.
- `generate`: CSPRNG-backed 2FA secret, `otpauth://` URI, terminal/SVG QR code, backup codes, text or JSON output.
- `code`: print the current TOTP code for a secret.
- `verify`: verify a TOTP code with configurable drift window (exit status 0/1/2).
- `completions`: shell completion scripts (bash, zsh, fish, elvish, PowerShell).
- SHA-1, SHA-256 and SHA-512 support, 6–8 digits, configurable period.
- Library API (`secret`, `otp`, `uri`, `backup`, `qr`) with RFC 4226 / RFC 6238 test vectors.

[Unreleased]: https://github.com/cumulus13/otpforge/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/cumulus13/otpforge/releases/tag/v0.1.0
