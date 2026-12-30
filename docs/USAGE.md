# otpforge usage guide

Complete reference for the `otpforge` command (also installed as the short alias `otp`).
For syncing between devices see [SYNC.md](SYNC.md); for the security design see [../SECURITY.md](../SECURITY.md).

Contents: [Concepts](#concepts) · [Global options](#global-options) · [Environment](#environment-variables) ·
[Commands](#commands) · [Files](#files) · [Exit codes](#exit-codes) · [Recipes](#recipes) · [FAQ](#faq)

---

## Concepts

- **Vault**: one JSON file holding your accounts (secret, issuer, account name, algorithm, digits, period).
  It can be protected with a passphrase (`vault encrypt`); otherwise only file permissions protect it.
- **Account name**: the short handle you type, e.g. `pypi`. 1–64 characters from `A-Z a-z 0-9 . _ @ -`,
  not starting with `-`, and not the name of a command (`add`, `list`, `ls`, `rm`, `sync`, `help`, …).
- **Name matching**: exact (case-insensitive) first, otherwise a **unique prefix**: `otpforge py` finds
  `pypi`. Ambiguous prefixes list the candidates and fail.
- **Shorthand**: `otpforge NAME` prints the current code of that account.
- **Remote**: optional sync target, see [SYNC.md](SYNC.md).

## Global options

Valid on every command.

| Option | Env | Meaning |
|--------|-----|---------|
| `--vault PATH` | `OTPFORGE_VAULT` | Vault file. Default `<config dir>/otpforge/vault.json`. |
| `--no-sync` | `OTPFORGE_NO_SYNC` | Do not talk to the sync remote in this run. |
| `-c`, `--copy` | – | Only before `NAME` (`otpforge -c pypi`): copy the code to the clipboard. |
| `-h`, `--help` / `-V`, `--version` | – | Help / version. |

Default vault locations: Linux/BSD/Termux `~/.config/otpforge/vault.json`, macOS
`~/Library/Application Support/otpforge/vault.json`, Windows `%APPDATA%\otpforge\vault.json`.

## Environment variables

| Variable | Used by | Meaning |
|----------|---------|---------|
| `OTPFORGE_VAULT` | all | Vault path (same as `--vault`). |
| `OTPFORGE_PASSPHRASE` | all, when the vault is encrypted | Vault passphrase, for scripts. |
| `OTPFORGE_PASSPHRASE_FILE` | same | Path of a file that contains the passphrase. |
| `OTPFORGE_PASSPHRASE_COMMAND` | same | A program that prints the passphrase (no shell). |
| `OTPFORGE_NEW_PASSPHRASE` | `vault passwd` | The new passphrase, for scripts. |
| `OTPFORGE_SECRET` | `code`, `verify` without a name | Base32 secret. |
| `OTPFORGE_REMOTE_PASSWORD`, `PGPASSWORD` | sync | Database password or token. Overrides a stored password and `--password-cmd`. |
| `OTPFORGE_NO_SYNC` | all | Disable sync for the run. |

Environment variables are visible to other processes of the same user; for long-lived secrets prefer the
interactive prompt or a password manager (`--password-cmd`).

## Commands

### `otpforge NAME` — current code

```sh
otpforge pypi              # prints 123456 (stdout); "valid for 17s" goes to stderr on a terminal
otpforge pypi -c           # also copy to the clipboard
otpforge pypi -v           # print "123456 (valid for 17s)"
otpforge pypi | xclip -selection clipboard     # stdout is just the code (| clip on Windows, | pbcopy on macOS)
```

After `NAME`, `-c`, `-v` and `--no-sync` are accepted. Equivalent long form: `otpforge code NAME`.

### `add` — save an account

```
otpforge add NAME [SECRET-OR-URI] [--issuer I] [--account A] [--algorithm sha1|sha256|sha512]
                  [--digits 6..8] [--period SECS] [--force] [-c]
```

- Input is a Base32 secret (spaces, dashes and case are ignored) **or** a full `otpauth://totp/…` URI, as
  encoded in the QR code. A URI supplies issuer, account, algorithm, digits and period; flags override it.
- Omit the argument to be asked (hidden) on a terminal, or pipe it: `echo SECRET | otpforge add NAME`.
  Arguments end up in shell history and process listings.
- Prints the first code immediately: that is what the service asks for to finish enrolment. `-c` copies it.
- Refuses to overwrite an existing name unless `--force`.
- HOTP (counter-based) URIs are not supported.

### `list` (`ls`) — accounts

```sh
otpforge list            # NAME  ISSUER  ACCOUNT
otpforge list --codes    # adds CODE and TTL columns
```

### `remove` (`rm`) — delete

```sh
otpforge remove pypi         # asks for confirmation on a terminal
otpforge remove pypi --yes   # required when stdin is not a terminal
```

The name must match exactly (no prefix matching for deletes). With sync, the deletion reaches your other
devices. **Remove an account only after you have disabled 2FA at the service or have its recovery codes.**

### `export` — secrets out

```sh
otpforge export pypi              # the otpauth:// URI
otpforge export pypi --qr         # + QR in the terminal (--qr-light for light terminals)
otpforge export --all > uris.txt  # every account, one URI per line
```

URIs contain the secrets. Treat the output like a password.

### `import` — URIs in

```sh
otpforge import uris.txt          # or `-` for stdin; blank lines and # comments are skipped
otpforge import uris.txt --force  # replace accounts that already exist
```

Names are derived from the issuer (or account), lower-cased; collisions get `-2`, `-3`, …. Entries whose
**secret** is already in the vault are skipped as duplicates. Not supported: Google Authenticator's
`otpauth-migration://` export format (export the accounts as plain `otpauth://` URIs from the source app instead).

### `generate` — create a new secret

For when *you* are the service, or you need a fresh key.

```
otpforge generate ACCOUNT [--issuer I] [--save NAME] [--bytes 10..64] [--algorithm …] [--digits …] [--period …]
                  [--backup-codes N] [--backup-length 6..32] [--qr] [--qr-light] [--qr-svg FILE] [--force]
                  [--format text|json]
```

- Secret from the OS CSPRNG (default 20 bytes = 160 bits), the `otpauth://` URI, the current code, and
  `--backup-codes` single-use recovery codes (default 10; alphabet without `0 O 1 I`).
- `--qr` prints a QR in the terminal; `--qr-svg FILE` writes an SVG (mode `0600`, never overwrites without `--force`).
- `--save NAME` stores the account in the vault so `otpforge NAME` works at once.
- `--format json` prints `account, issuer, secret, uri, algorithm, digits, period, current_code, backup_codes,
  qr_svg, saved_as` for automation (cannot be combined with `--qr`).
- `sha1`, 6 digits, 30 s is the only combination every authenticator app supports.

### `code` — a code without (or with) the vault

```sh
otpforge code pypi                      # same as `otpforge pypi`
echo "JBSWY3DPEHPK3PXP" | otpforge code --secret-stdin -v       # one-off, nothing saved
OTPFORGE_SECRET=JBSWY3DPEHPK3PXP otpforge code --digits 8
otpforge code pypi --time 1234567890    # code at a given Unix time (testing)
```

### `verify` — check a code

```sh
otpforge verify pypi --code 123456            # exit 0 valid, 1 invalid, 2 error
otpforge verify pypi --code 123456 --window 2 # accept ±2 time steps of clock drift (0..10, default 1)
OTPFORGE_SECRET=… otpforge verify --code 123456
```

Comparison is constant-time. Prints `valid (step offset: N)` or `invalid`.

### `vault` — the vault file

```sh
otpforge vault path                  # print the location
otpforge vault status                # encrypted? where does the passphrase come from? sync configured?
otpforge vault encrypt               # protect with a passphrase (min. 8 characters; asked twice)
otpforge vault encrypt --generate-key  # no passphrase to invent or type: a random key, remembered here
otpforge vault decrypt               # remove the passphrase (disables sync, forgets the remembered one)
otpforge vault passwd                # change the passphrase (also re-encrypts the remote copy)
otpforge vault passwd --generate-key # replace it by a freshly generated random key
otpforge vault remember              # keep the passphrase on this device: no more prompts here
otpforge vault forget                # undo `remember`
otpforge vault key                   # print the remembered passphrase (to enter it on another device)
```

Encryption is Argon2id (64 MiB, 3 passes) → ChaCha20-Poly1305 with a fresh salt and nonce on every save.
**There is no passphrase recovery.** Keep the passphrase (or the generated key) and the services' recovery codes safe.

**Not typing the passphrase every time.** Where the passphrase comes from, first match wins:

| # | Source | Set with | Typical use |
|---|--------|----------|-------------|
| 1 | `OTPFORGE_PASSPHRASE` | environment | CI, quick scripts |
| 2 | `OTPFORGE_PASSPHRASE_FILE` | environment: path of a file containing it | Docker/Kubernetes secrets, `sops`, Windows scheduled tasks |
| 3 | `OTPFORGE_PASSPHRASE_COMMAND` | environment: a **program** that prints it (no shell) | password managers: `pass show otpforge-vault`, `op read …`, `bw get password …` |
| 4 | remembered on this device | `otpforge vault remember` | everyday use: laptop, phone/Termux |
| 5 | hidden prompt | – | when nothing above applies and a terminal is attached |

- `vault remember` writes the passphrase to `<vault>.key` next to the vault (`otpforge vault status` shows the path).
  It is **plain text, readable only by you** (mode `0600`, directory `0700`; on Windows your profile's normal
  permissions) and is never synced. It protects the copies that leave the device (database, backups, a vault
  file copied elsewhere); it does **not** protect against someone who can read your files on this device.
- After `vault encrypt` and after the first `sync` on a new device you are *offered* to remember the passphrase
  (terminal only, default no).
- `vault passwd` keeps the remembered passphrase up to date; `vault decrypt` removes it.
- If the remembered passphrase stops working (changed on another device) a terminal run asks you for the current one;
  scripts get an error telling you to run `otpforge vault forget`.
- Password files may be UTF-8 with or without BOM and may end with a newline (Windows editors); UTF-16 is rejected
  with an explanation.
- There is deliberately **no option to sync an unencrypted vault**: the database would then hold every 2FA secret
  in readable form. `vault encrypt --generate-key` gives the same "nothing to type" experience while the stored and
  synced copies stay encrypted.

### `remote` and `sync`

```sh
otpforge remote set …      # configure PostgreSQL or a shared file     (see SYNC.md for every option)
#   otpforge remote set --host db.example.com:5432 --user otp --db otpforge --password
#       --host takes a name or IP, optionally with :port; --password stores the database password
#       in the encrypted vault (this device only); --password-cmd PROGRAM runs a program that prints it
otpforge remote show       # configuration (never prints secrets)
otpforge remote test       # connectivity, TLS, server version, stored row
otpforge remote init       # create the table  (--print-sql prints SQL for a DBA)
otpforge remote unset      # forget the remote
otpforge remote path       # where the config file is

otpforge sync              # merge with the remote, both ways
otpforge sync --dry-run    # show what would change
otpforge sync --status     # is the remote ahead of me?
```

### `completions`

```sh
otpforge completions bash > ~/.local/share/bash-completion/completions/otpforge
otpforge completions zsh  > "${fpath[1]}/_otpforge"
otpforge completions fish > ~/.config/fish/completions/otpforge.fish
otpforge completions powershell | Out-String | Invoke-Expression
```

Shells: bash, zsh, fish, elvish, powershell. Every command has `--help`.

## Files

| File | Purpose | Notes |
|------|---------|-------|
| `<vault>` (`vault.json`) | Accounts (and deletion markers) | Mode `0600`, directory `0700` on Unix; written atomically (temp file + rename). |
| `<vault stem>.remote.json` | Sync configuration | No passwords. Mode `0600`. |
| `<vault stem>.sync.json` | Last synced remote version | A cache; safe to delete. |

Vault format: `{"version": 2, "encrypted": false|true, …}`. Version 1 vaults (releases before 0.2) are read
transparently and upgraded to version 2 on the next write; **older program versions cannot read version 2.**

## Exit codes

| Code | Meaning |
|------|---------|
| 0 | Success (for `verify`: the code is valid) |
| 1 | `verify`: the code is not valid |
| 2 | Usage error or runtime failure (message on stderr, prefixed `error:`) |

A failed *automatic* sync after a successful local change is only a warning (exit 0).

## Recipes

**Enrol on PyPI (or any site).** The site shows a QR code and a "can't scan?" text secret:

```sh
otpforge add pypi                 # paste the secret or the otpauth:// URI at the hidden prompt
# type the printed 6-digit code into the site to finish; save the site's recovery codes elsewhere
otpforge pypi -c                  # later, at login: code copied to the clipboard
```

**Move from another authenticator.** Export plain `otpauth://` URIs from it (many apps and password
managers can), then `otpforge import uris.txt`. Delete `uris.txt` securely afterwards.

**Phone + laptop + server.** Encrypt the vault, set up one PostgreSQL remote, `otpforge sync` everywhere
([SYNC.md](SYNC.md)).

**Scripts and CI.** Use environment variables and `--no-sync`, never command-line secrets:

```sh
export OTPFORGE_VAULT=/secure/vault.json OTPFORGE_PASSPHRASE="$(pass show otpforge)"
code="$(otpforge --no-sync deploy-bot)"
```

**Back up.** Copy the vault file (it is already encrypted if you ran `vault encrypt`), or `otpforge export --all`
into an encrypted archive.

**Termux.** See the Android section of the [README](../README.md#android--termux); install `termux-api`
for `-c`.

## FAQ

**It keeps asking for my vault passphrase.** Run `otpforge vault remember` once: the passphrase is kept on this
device and nothing is asked again. Or encrypt with a random key you never type: `otpforge vault encrypt --generate-key`
(or `vault passwd --generate-key`). Or use `OTPFORGE_PASSPHRASE_FILE` / `OTPFORGE_PASSPHRASE_COMMAND`. Details above and
in [SYNC.md](SYNC.md#not-typing-the-vault-passphrase-every-time).

**Can I sync without any vault passphrase?** Not with a plaintext vault: the database would hold your 2FA secrets in
clear. Use a generated key instead: the vault is still encrypted, but you never type or invent anything.

**Which password is which?** The *vault passphrase* opens your vault (same on every device). The *database
password* only logs in to PostgreSQL for sync. Your 2FA secrets are the data inside. See
[SYNC.md](SYNC.md#three-different-secrets-do-not-mix-them-up).

**How do I change the vault passphrase when several devices sync?** Run `otpforge vault passwd` on one device,
then on every other device enter the same new passphrase. Step by step with the messages you will see:
[SYNC.md](SYNC.md#changing-the-vault-passphrase-on-several-devices).

**What goes into `--password-cmd`?** A *program* that prints the password, such as `pass show name`
(`pass` is a Unix tool you may not have). To give the password itself, use `otpforge remote set --password`
(stored in the encrypted vault, works on every platform) or the `OTPFORGE_REMOTE_PASSWORD` variable.

**`No such host is known` / `failed to lookup address information`.** The host name does not resolve. Use
`otpforge remote show` to see what was saved; `--host` is a name or IP, optionally `host:port`.

**The code is rejected by the site.** Check the device clock (TOTP depends on it; `verify --window` can
tell drift apart). Make sure digits/period/algorithm match what the service uses (the URI carries them).

**I forgot the vault passphrase.** It cannot be recovered. Use your services' recovery codes and re-enrol.
If another synced device is still unlocked, run `otpforge export --all` there and import the URIs into a new vault.

**`permission denied` when running a downloaded binary in Termux.** Do not run it from shared storage
(`/sdcard`, `/storage/emulated/0`), which is mounted `noexec`; copy it to `$PREFIX/bin` first.

**Is it safe to keep passwords and 2FA codes on one device?** It weakens the second factor. For high-value
accounts keep the vault on a separate device and encrypt it.

**Does it phone home?** No. The only network access is the sync remote you configure yourself.

## 👤 Author
        
[Hadi Cahyadi](mailto:cumulus13@gmail.com)
    

[![Buy Me a Coffee](https://www.buymeacoffee.com/assets/img/custom_images/orange_img.png)](https://www.buymeacoffee.com/cumulus13)

[![Donate via Ko-fi](https://ko-fi.com/img/githubbutton_sm.svg)](https://ko-fi.com/cumulus13)
 
[Support me on Patreon](https://www.patreon.com/cumulus13)
