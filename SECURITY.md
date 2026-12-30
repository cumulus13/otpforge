# Security policy

## Reporting a vulnerability

Please do **not** open a public issue. Report vulnerabilities privately via
GitHub Security Advisories (`Security` → `Report a vulnerability`) or by e-mail to
<cumulus13@gmail.com>. You will receive a response within 7 days.

## Supported versions

Security fixes are released for the latest minor version only.

## Design and threat model

### What is protected

| Asset | Protection |
|-------|-----------|
| Secrets at rest (local) | Optional vault encryption: Argon2id (64 MiB, 3 passes, random 16-byte salt) derives a 256-bit key; ChaCha20-Poly1305 with a random 12-byte nonce authenticates and encrypts the account list. Salt and nonce change on every save. The format version is bound as associated data. |
| Secrets at rest (remote) | The remote stores exactly the encrypted vault file. Plaintext vaults are never uploaded and a plaintext remote copy is refused. |
| Secrets in transit | End-to-end encryption above, plus TLS 1.2/1.3 (rustls) to PostgreSQL with `verify-full`/`verify-ca` server authentication and optional client certificates. |
| Secrets in memory | Zeroized on drop (`zeroize`); `Debug` output is redacted; no `unsafe` code in the library. |
| Remote credentials | Never written to a config file. Read from the environment, a user-supplied program (no shell), the device's own encrypted vault (`remote set --password`: stored in the Argon2id/ChaCha20-Poly1305 protected data, excluded from every upload, removed by `vault decrypt`) or a hidden prompt. URLs containing passwords are rejected; `--password-cmd` must name an installed program. |
| Passphrase handling | The passphrase can come from the environment, a file, a program or a prompt. `vault remember` writes it in plain text to `<vault>.key` (mode `0600`, directory `0700`, never synced, removed by `vault decrypt`); this is an explicit opt-in that trades protection against local file readers for convenience, and keeps the synced copy and any vault file leaving the device encrypted. `--generate-key` creates a random 160-bit key instead of a human-chosen passphrase. Syncing an unencrypted vault is deliberately not possible. |
| Files | Vault, remote config, SVG output: mode `0600`, directories `0700` (Unix); written atomically via temp file + rename. A warning is printed if the vault is group/world accessible. |
| Codes | Constant-time comparison when verifying. |
| Backup codes | OS CSPRNG, unbiased alphabet without look-alike characters. |
| Tampering | Any change to an encrypted vault (local or remote) fails authentication. KDF parameters read from a file are bounded to prevent resource-exhaustion attacks. |

### What is not protected

- A device that has the *unlocked* vault (or a plaintext vault) can read its secrets, like any authenticator.
- Someone who can write to the remote database can delete the row or roll it back to an older valid copy
  (denial of service, not disclosure). Local copies are unaffected and merging never removes accounts you still hold.
- Weak passphrases can be attacked offline by anyone who obtains the ciphertext (stolen file, database dump).
  Argon2id slows this down; it cannot make a short passphrase strong. There is no passphrase recovery.
- `sslmode=require` and `disable` do not authenticate the server; they exist for tunnels and tests.
- The database stores timestamps, the blob size (≈ number of accounts) and the writer's host name (`updated_by`).
- Secrets passed as command-line arguments or environment variables are visible to other processes of the same
  user; prefer the prompt, stdin or a password manager.
- Clipboard contents (`-c`) are readable by other applications until overwritten.

### Hardening checklist for sync

1. Encrypt the vault with a long, unique passphrase (`otpforge vault encrypt`).
2. Use `--sslmode verify-full` (or `verify-ca` with a private CA); keep PostgreSQL reachable only through a
   private network (Tailscale/VPN) and `hostssl` rules.
3. Give the CLI a dedicated role with only `SELECT, INSERT, UPDATE` on its table.
4. Fetch the database password from a password manager (`--password-cmd`) or use certificate/IAM authentication.
5. Rotate the passphrase (`otpforge vault passwd`) and database credential when a device is lost.

## Dependency hygiene

CI runs `cargo audit` (RustSec) on every dependency change and weekly, `clippy -D warnings`, and the test
suite on Linux, macOS, Windows and Android targets. TLS uses rustls with the `ring` provider (no OpenSSL).

## 👤 Author
        
[Hadi Cahyadi](mailto:cumulus13@gmail.com)
    

[![Buy Me a Coffee](https://www.buymeacoffee.com/assets/img/custom_images/orange_img.png)](https://www.buymeacoffee.com/cumulus13)

[![Donate via Ko-fi](https://ko-fi.com/img/githubbutton_sm.svg)](https://ko-fi.com/cumulus13)
 
[Support me on Patreon](https://www.patreon.com/cumulus13)
