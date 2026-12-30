# Syncing your vault across devices

`otpforge` can keep your accounts identical on every device (laptop, phone/Termux, servers) without
re-registering anything: configure a **remote** once, then `otpforge sync` (or let auto-sync do it).

Two backends are built in:

| Backend | Use it for | Needs |
|---------|-----------|-------|
| **PostgreSQL** (default) | Your own server, a tailnet (Tailscale), AWS RDS, GCP Cloud SQL, Azure, any managed Postgres | A database + role, TLS recommended |
| **File** | NAS, Syncthing, Dropbox, USB stick, quick tests | A path every device can reach |

> **QUIC?** PostgreSQL does not speak QUIC, so there is no QUIC transport. Sync runs over the PostgreSQL
> protocol with TLS 1.2/1.3 (rustls), optionally mutual TLS, and typically inside a WireGuard tunnel
> (Tailscale). On top of that the vault is **end-to-end encrypted before it leaves the device**, so the
> transport is a second layer, not the only one. A custom QUIC sync server would be a separate component;
> it is not implemented.

Contents: [How it works](#how-it-works) · [Security model](#security-model) · [Quick start](#quick-start) ·
[PostgreSQL setup](#postgresql-setup) · [TLS modes](#tls-modes) · [Tailscale](#tailscale-walkthrough) ·
[Cloud providers](#cloud-providers) · [File backend](#file-backend) · [Auto-sync](#auto-sync-modes) ·
[Merge rules](#how-conflicts-are-resolved) · [Operations](#operations) · [Troubleshooting](#troubleshooting)

---

## How it works

```mermaid
flowchart LR
    subgraph d1["Laptop"]
        v1[("vault.json<br/>encrypted")]
    end
    subgraph d2["Phone (Termux)"]
        v2[("vault.json<br/>encrypted")]
    end
    subgraph d3["Server"]
        v3[("vault.json<br/>encrypted")]
    end

    v1 <-->|"otpforge sync<br/>TLS (+ WireGuard)"| pg
    v2 <-->|"otpforge sync<br/>TLS (+ WireGuard)"| pg
    v3 <-->|"otpforge sync<br/>TLS (+ WireGuard)"| pg

    pg[("PostgreSQL<br/>one row: revision, ciphertext")]
```

Every device keeps a complete local copy, so codes keep working offline. The remote stores one opaque
encrypted blob plus a revision counter. A sync does:

```mermaid
sequenceDiagram
    autonumber
    participant L as Local vault
    participant O as otpforge
    participant R as Remote (PostgreSQL row)

    O->>R: SELECT revision, data
    R-->>O: revision N + ciphertext
    O->>O: Decrypt with the local passphrase
    O->>O: Merge account by account (see merge rules)
    alt remote needs the changes
        O->>R: UPDATE ... WHERE revision = N
        alt someone else wrote first (0 rows)
            O->>O: Short random pause, start again at 1 (up to 10 times)
        else ok
            R-->>O: revision N+1
        end
    end
    opt local changed
        O->>L: Save atomically (temp file + rename)
    end
```

The `WHERE revision = N` check is an optimistic lock: two devices syncing at the same moment never overwrite
each other; the loser merges the winner's data and retries. (Tested with 8 simultaneous devices against a real
PostgreSQL: no update is lost.)

## Security model

| Question | Answer |
|----------|--------|
| What does the database see? | An encrypted blob (Argon2id + ChaCha20-Poly1305, same format as the local vault), its size, a revision counter, timestamps, a SHA-256 of the blob and `updated_by` (`otpforge/<version> <hostname>`). **Never** secrets, account names, issuers or your passphrase. |
| Can the server operator read my codes? | No. They would need your vault passphrase. |
| Can they tamper with the data? | Any modification fails authentication and is rejected. They can delete the row or roll it back to an older valid copy (a denial-of-service); your local copies are unaffected and merging never removes an account you still have. |
| What if someone steals the DB password? | They get the ciphertext, not the secrets: offline guessing of the passphrase is slowed by Argon2id (64 MiB, 3 passes). Use a strong passphrase, rotate the DB credential, and run `otpforge vault passwd`. |
| Is a plaintext vault synced? | **Never.** `sync` refuses until the vault is encrypted (`otpforge vault encrypt`), and a plaintext remote blob is refused too. |
| Where are credentials stored? | Never in the config file. The password/token comes from `OTPFORGE_REMOTE_PASSWORD`/`PGPASSWORD`, a `password_cmd` (password manager, cloud CLI), the **encrypted vault of this device** (`remote set --password`, never uploaded) or a prompt. `remote set --url` rejects URLs that contain a password. |
| What does TLS add? | Server authentication (`verify-full`/`verify-ca`) and protection of the database credentials in transit, plus optional client-certificate authentication. |

Things to keep in mind: the passphrase protects *every* device, so choose a long one and keep it out of the
database host; a compromised device that has the unlocked vault can read its own codes (as with any
authenticator); and `updated_by` contains the host name of the last writer.

## Three different secrets: do not mix them up

| Name | What it is | Where it is used | Same on every device? |
|------|-----------|------------------|-----------------------|
| **Vault passphrase** | Decrypts your vault file (`otpforge vault encrypt`). You type it whenever a command needs the vault. | Local file **and** the synced copy | **Yes** (that is how devices read the same data) |
| **Database password** (or token) | Logs `otpforge` in to PostgreSQL. | Network connection only | No: each device may use its own role/password/certificate |
| **2FA secrets** | The accounts you protect (PyPI, GitHub, ...). | Inside the vault | They are the data being synced |

Changing the vault passphrase: see [Changing the vault passphrase](#changing-the-vault-passphrase-on-several-devices).
Avoiding passphrase prompts: see [Not typing the vault passphrase every time](#not-typing-the-vault-passphrase-every-time).
Providing the database password: see [Database password](#database-password-how-to-provide-it).

## Not typing the vault passphrase every time

Sync needs an **encrypted** vault, and an encrypted vault needs its passphrase whenever it is opened. That does
not mean typing it all day. Pick what fits (details and exact files in [USAGE.md](USAGE.md#vault--the-vault-file)):

| Option | Command | Prompts afterwards | What it protects |
|--------|---------|--------------------|------------------|
| **Remember on this device** | `otpforge vault remember` | none on this device | the synced copy and every vault file or backup that leaves the device (the key file stays here, never synced) |
| **Generated key** | `otpforge vault encrypt --generate-key` | none on this device | same, and the key is random (160 bits) instead of a human-chosen passphrase |
| Environment / file / command | `OTPFORGE_PASSPHRASE`, `OTPFORGE_PASSPHRASE_FILE`, `OTPFORGE_PASSPHRASE_COMMAND` | none | what your secret store protects: Docker/K8s secrets, a password manager, CI secrets |
| Type it | (default) | every command | strongest against someone using this device while you are away |

*Remembered* means a plain-text file `<vault>.key` next to the vault, readable only by your account. Anyone who
can read your files on that device can open the vault there; that is the trade-off for convenience, so do it on
devices you trust and keep full-disk encryption on. `otpforge vault forget` undoes it.

**Why there is no "sync without a vault password" switch.** An unencrypted vault would put every 2FA secret in
the database in readable form: anyone with read access to it, a cloud snapshot, a backup or the leaked database
password could take over all your accounts. The generated key gives the same experience (nothing to type, ever, on
your devices) while the database only holds ciphertext.

**Generated key walk-through** (laptop A, phone B):

```sh
# A
otpforge vault encrypt --generate-key
#   Key (keep a copy somewhere safe ...):
#     N4SV-IPIK-73OJ-MH32-OT4H-QXHH-UPHX-AUAP        <- shown once; `otpforge vault key` shows it again on A
otpforge remote set --host db.example.com --user otp --password      # no prompts for the vault from here on
otpforge remote init && otpforge sync

# B (new device)
otpforge remote set --host db.example.com --user otp
otpforge sync
#   Vault passphrase (the one your other devices use): N4SV-IPIK-...   <- paste the key
#   Database password or token for otp@db.example.com: ********
#   Remember this passphrase on this device ...? [y/N] y
#   Remember this password in the encrypted vault ...? [y/N] y
otpforge pypi                                                       # no prompts ever again on B
```

Store the key in your password manager: it is the only way to add a device or recover if every device is lost.

## Quick start

**1. First device** — encrypt the vault, point it at the database, store the database password, create the table, sync:

```sh
otpforge vault encrypt                         # choose a long passphrase; you need it on every device

otpforge remote set --host db.example.com --port 5432 --user otp --db otpforge --sslmode verify-full --password
#   Database password or token (input hidden): ********
#   Password stored in the encrypted vault (this device only; it is never synced).

otpforge remote test                           # connectivity, TLS, server version
otpforge remote init                           # creates the table (needs CREATE; or see --print-sql)
otpforge sync
```

**2. Every other device** — no vault needed; same remote, same vault passphrase:

```sh
otpforge remote set --host db.example.com --port 5432 --user otp --db otpforge --sslmode verify-full
otpforge sync
#   Vault passphrase (the one your other devices use): ********
#   Database password or token for otp@db.example.com: ********
#   Synced with postgres://otp@db.example.com:5432/otpforge ...
#     this device: 3 added (github, pypi, bank)
#   Remember this password in the encrypted vault, so automatic sync works without typing it? [y/N] y
otpforge pypi                                  # works immediately
```

From now on changes are pushed automatically after `add`, `remove`, `import`, `generate --save` and passphrase
changes (see [auto-sync](#auto-sync-modes)); run `otpforge sync` to pull what other devices added.

```sh
otpforge sync --status      # is the remote ahead of me?
otpforge sync --dry-run     # show what would change, write nothing
```

## PostgreSQL setup

### Database and role

Run as a PostgreSQL administrator:

```sql
CREATE ROLE otp LOGIN PASSWORD '<strong password>';       -- or use IAM / certificate auth
CREATE DATABASE otpforge OWNER otp;
```

### Table

`otpforge remote init` creates it. To let a DBA do it (and give the CLI a least-privilege role), print the SQL:

```sh
otpforge remote init --print-sql
```

```sql
CREATE TABLE IF NOT EXISTS "otpforge_vaults" (
    id         text        PRIMARY KEY,
    revision   bigint      NOT NULL,
    data       bytea       NOT NULL,
    sha256     text        NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now(),
    updated_by text        NOT NULL DEFAULT ''
);

-- Least privilege: the CLI never needs more than this.
GRANT SELECT, INSERT, UPDATE ON "otpforge_vaults" TO otpforge_user;
```

One table can serve many vaults (e.g. one per person or environment): give each a different `--vault-id`.
Use `--table schema.name` to place it elsewhere.

### Connection options

All of these are options of `otpforge remote set`; only the ones you pass change.

| Option | Default | Meaning |
|--------|---------|---------|
| `--url postgres://user@host:port/db?sslmode=…&sslrootcert=…` | – | Fill several fields at once. Passwords in URLs are rejected. |
| `--host`, `--port`, `--db`, `--user` | –, 5432, `otpforge`, – | Server and role. `--host` may be a name, IPv4/IPv6 address or Tailscale MagicDNS name, optionally with the port: `db.example.com`, `10.0.0.5:5433`, `[fd7a::1]:5433`. A URL (`postgres://…`) belongs in `--url`. |
| `--sslmode` | `verify-full` | `disable`, `require`, `verify-ca`, `verify-full` ([details](#tls-modes)). |
| `--sslrootcert FILE` | bundled web roots | PEM file with the CA(s) to trust. `""` goes back to the bundled roots. |
| `--sslcert FILE`, `--sslkey FILE` | – | Client certificate and key for mutual TLS (set both). |
| `--table` | `otpforge_vaults` | Table, optionally `schema.table`. |
| `--vault-id` | `default` | Row id of this vault. |
| `--password` | – | Ask for the database password (hidden; piped input also works) and keep it **in the encrypted vault**, this device only. |
| `--clear-password` | – | Forget the stored password. |
| `--password-cmd "PROGRAM ARGS"` | – | A **program** that prints the password or token (no shell). `""` clears it. [Details](#database-password-how-to-provide-it). |
| `--force` | – | Save even if a check fails (e.g. the `--password-cmd` program is not installed yet). |
| `--connect-timeout SECS` | 8 | TCP/TLS connect timeout. |
| `--auto-sync off\|write\|always` | `write` | [When to sync on its own](#auto-sync-modes). |
| `--sync-timeout SECS` | 20 | Hard limit for one sync run. |

Settings are stored in `<vault>.remote.json` next to the vault (`otpforge remote path`) with mode `0600`.
It contains no password. Inspect it with `otpforge remote show`.

### Database password: how to provide it

`otpforge` never writes the database password to its config file. It looks for it in this order and uses the
first one it finds:

| # | Method | Works on | Best for |
|---|--------|----------|----------|
| 1 | **Environment variable** `OTPFORGE_REMOTE_PASSWORD` (or `PGPASSWORD`) | every platform | CI, containers, quick tests |
| 2 | **Password command** `--password-cmd` | every platform, **if a program that prints the password exists** | password managers, cloud IAM tokens |
| 3 | **Stored in the encrypted vault** `remote set --password` | **every platform, nothing to install** | everyday use on laptops and phones |
| 4 | **Prompt** (hidden) | when you run `sync`, `remote test`, `remote init` in a terminal | the first sync on a new device |
| – | nothing | – | client-certificate authentication |

Automatic sync never prompts, so for hands-off sync use method 1, 2 or 3. **If you are unsure, use method 3.**
`otpforge remote show` lists all four and which are set.

> **Heads-up:** an environment variable wins over everything else. If `remote show` says
> `OTPFORGE_REMOTE_PASSWORD is set`, that value is used no matter what else you configured. Unset it to use the
> others (`Remove-Item Env:OTPFORGE_REMOTE_PASSWORD` in PowerShell, `unset OTPFORGE_REMOTE_PASSWORD` in bash).

#### Method 3: store it in the encrypted vault (recommended)

```sh
otpforge vault encrypt                         # once; the password can only be stored in an encrypted vault
otpforge remote set --password                 # asks for the password, input hidden
```

```
Database password or token (input hidden):
Password stored in the encrypted vault (this device only; it is never synced).
```

- It lives inside the same Argon2id + ChaCha20-Poly1305 protected data as your 2FA secrets, so it is exactly as
  safe as your vault passphrase. It is **never uploaded** by sync and never appears in the config file.
- Each device stores its own; use a different database role or password per device if you like.
- Scripted: `echo "$PASSWORD" | otpforge remote set --password` (reads one line from stdin).
- Change it: run `otpforge remote set --password` again. Remove it: `otpforge remote set --clear-password`.
- On a brand-new device there is no vault yet: run `remote set …` *without* `--password`, then `otpforge sync`; it
  asks for the passphrase and the password and then offers to remember the password.
- `vault decrypt` removes a stored password (a plaintext vault never holds credentials); `vault passwd` keeps it.

#### Method 2: `--password-cmd` (a program that prints the password)

> **`--password-cmd` takes a *program*, not the password.** `--password-cmd "MyS3cret"` is wrong: there is no
> program called `MyS3cret`. `otpforge remote set` checks that the program exists and refuses otherwise.
> To give the password directly use method 3 (`--password`) or method 1 (environment variable).

The command must print the password (nothing else) on standard output and exit with status 0. It is run
**without a shell** (so no pipes or `$VARIABLES`), on every sync, which suits short-lived tokens. Try it in your
terminal first: whatever it prints is the password.

The examples are illustrations of *other* tools; use one only if you have it. `pass` is the Unix password manager
from passwordstore.org and does not exist on Windows or in a stock Termux.

| Tool | Platform | `--password-cmd` |
|------|----------|------------------|
| pass | Linux, macOS, Termux (`pkg install pass`) | `"pass show otpforge-db"` |
| macOS Keychain | macOS | `"security find-generic-password -w -s otpforge-db"` (create with `security add-generic-password -a "$USER" -s otpforge-db -w`) |
| libsecret | Linux desktop | `"secret-tool lookup service otpforge-db"` |
| 1Password CLI | all | `"op read op://Private/otpforge-db/password"` |
| Bitwarden CLI | all | `"bw get password otpforge-db"` |
| PowerShell SecretManagement | Windows, macOS, Linux | `"powershell -NoProfile -Command Get-Secret -Name otpforge-db -AsPlainText"` |
| AWS RDS IAM token | all | `"aws rds generate-db-auth-token --hostname DB --port 5432 --username otp --region eu-west-1"` |
| Google Cloud SQL IAM token | all | `"gcloud sql generate-login-token"` |
| Your own script | all | `"/home/me/bin/otp-dbpass"` or `"C:\Users\me\bin\otp-dbpass.cmd"` |

Windows notes: backslashes in paths are kept literally, and `.cmd`/`.bat` programs such as `gcloud.cmd` are
started through `cmd /C` automatically. Quoting of paths with spaces differs between cmd.exe, Windows PowerShell 5.1
and PowerShell 7, so the easiest way is a program path without spaces (for example a small wrapper script in
`C:\Users\you\bin`). Check the result with `otpforge remote show` and `otpforge remote test`.

Common mistakes and the message you get:

| You typed | Problem | Fix |
|-----------|---------|-----|
| `--password-cmd "MyS3cret"` | the password instead of a program | `--password` (method 3) |
| `--password-cmd "pass show x"` on a machine without `pass` | `password_cmd program 'pass' was not found on this computer` | install it, or use method 3 |
| a command that prints extra lines (banners, warnings on stdout) | the whole output becomes the password | make it print only the password |
| a command that needs a terminal/PIN | automatic sync has no terminal | use a non-interactive source |

#### Method 1: environment variable

```sh
# Linux / macOS / Termux (bash, zsh); add to ~/.bashrc or ~/.zshrc for every session
export OTPFORGE_REMOTE_PASSWORD='the-password'
```

```powershell
# Windows PowerShell: this session only
$env:OTPFORGE_REMOTE_PASSWORD = 'the-password'
# for your Windows account permanently (applies to new terminals)
[Environment]::SetEnvironmentVariable('OTPFORGE_REMOTE_PASSWORD', 'the-password', 'User')
```

```bat
:: Windows cmd.exe
set OTPFORGE_REMOTE_PASSWORD=the-password
setx OTPFORGE_REMOTE_PASSWORD "the-password"
```

An environment variable is readable by other processes of the same user and a permanent one sits in plain text
in your profile or the registry. Prefer method 3 for personal devices; use this one in CI and containers.

#### Method 4: prompt

`otpforge sync`, `otpforge remote test` and `otpforge remote init` ask for the password when none of the above is
configured and a terminal is attached. After a successful `sync` you are offered to store it (method 3).

### Server side: TLS and access rules

Enable TLS in `postgresql.conf` and require it for remote clients in `pg_hba.conf`:

```conf
# postgresql.conf
ssl = on
ssl_cert_file = '/etc/postgresql/server.pem'
ssl_key_file  = '/etc/postgresql/server.key'      # mode 0600, owned by postgres
ssl_min_protocol_version = 'TLSv1.2'

# pg_hba.conf — TLS only, SCRAM passwords, limited source range
hostssl otpforge otp 100.64.0.0/10 scram-sha-256
hostnossl all    all 0.0.0.0/0     reject
```

## TLS modes

`--sslmode` uses libpq's names:

| Mode | Encrypted | Server certificate | Host name | Use when |
|------|:--:|:--:|:--:|----------|
| `verify-full` (default) | yes | verified | verified | Always, if you can. Public CA or your own CA via `--sslrootcert`. |
| `verify-ca` | yes | verified | **not** checked | Private CA where the certificate name does not match how you connect (connecting by IP, Cloud SQL, tailnet IPs). |
| `require` | yes | **not** verified | not checked | Last resort: stops passive eavesdropping only, **not** an impersonating server. |
| `disable` | no | – | – | Only inside a trusted tunnel, e.g. `ssh -L` or a local test. `remote set` warns. |

Even in the weakest modes the vault itself stays end-to-end encrypted, but your database *credentials*
would be exposed to an impersonator. Prefer `verify-full`.

Trust roots: without `--sslrootcert` the Mozilla web roots bundled in the binary are used (works for
certificates from public CAs such as Let's Encrypt). Pass `--sslrootcert ca.pem` for a private CA or a
cloud provider's bundle.

### Mutual TLS (client certificates)

```sh
# CA signs a client certificate whose CN is the database role
openssl req -newkey rsa:2048 -nodes -keyout client.key -out client.csr -subj "/CN=otp"
openssl x509 -req -in client.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out client.pem -days 365
```

```conf
# postgresql.conf
ssl_ca_file = '/etc/postgresql/ca.pem'
# pg_hba.conf  (cert = authenticate by certificate, no password)
hostssl otpforge otp 100.64.0.0/10 cert
```

```sh
otpforge remote set --host db.example.com --user otp --sslrootcert ca.pem \
    --sslcert client.pem --sslkey client.key
```

You can also combine a client certificate with a password (`scram-sha-256 clientcert=verify-full`).

## Tailscale walkthrough

A good setup for testing before you move to a cloud provider: the database is reachable only on your tailnet.

1. **Install PostgreSQL on a tailnet machine** and make it listen on the Tailscale address:

   ```conf
   listen_addresses = '100.x.y.z'            # `tailscale ip -4`
   ```

2. **Get a real certificate for the MagicDNS name** (Let's Encrypt, no CA to distribute):

   ```sh
   tailscale cert db.your-tailnet.ts.net
   sudo install -o postgres -m 600 db.your-tailnet.ts.net.key /etc/postgresql/server.key
   sudo install -o postgres -m 644 db.your-tailnet.ts.net.crt /etc/postgresql/server.pem
   ```

   Then set `ssl = on`, `ssl_cert_file`, `ssl_key_file` as above and allow the tailnet range in `pg_hba.conf`
   (`hostssl otpforge otp 100.64.0.0/10 scram-sha-256`). Optionally restrict who may reach port 5432 with a
   [Tailscale ACL](https://tailscale.com/kb/1018/acls).

3. **Configure every device** (public CA, so no `--sslrootcert` is needed):

   ```sh
   otpforge remote set --host db.your-tailnet.ts.net --user otp --db otpforge --sslmode verify-full --password
   otpforge remote test
   ```

   Renew the certificate with `tailscale cert` before it expires (about every 90 days) and reload PostgreSQL.

If you use a private CA or connect by tailnet IP instead, use `--sslrootcert ca.pem --sslmode verify-ca`.

## Cloud providers

The same settings work for managed PostgreSQL. Check your provider's current documentation for the exact
endpoints and CA bundles; the pattern is:

| Provider | Typical settings |
|----------|------------------|
| **AWS RDS / Aurora** | Download the RDS CA bundle (`global-bundle.pem`), `--sslrootcert global-bundle.pem --sslmode verify-full`, host = the instance endpoint. For IAM authentication use `--password-cmd "aws rds generate-db-auth-token …"`; the 15-minute token is requested fresh on every sync. |
| **Google Cloud SQL** | Either connect through the Cloud SQL Auth Proxy (`--host 127.0.0.1`, the proxy secures the link; `--sslmode disable` or `require`), or download the instance's `server-ca.pem` and use `--sslrootcert server-ca.pem --sslmode verify-ca` (the certificate name is not the host name). IAM tokens: `--password-cmd "gcloud sql generate-login-token"`. |
| **Azure Database for PostgreSQL** | Use the provider's published root CA with `--sslrootcert` and `verify-full`. |
| **Supabase, Neon, others** | Use the **direct** or **session-pooled** connection string. Transaction-mode poolers (PgBouncer before 1.21) do not support the prepared statements this client uses. |

Give the CLI its own role with only `SELECT, INSERT, UPDATE` on the table, as shown above.

## File backend

For a NAS, Syncthing, Dropbox or a USB stick:

```sh
otpforge remote set --path /mnt/nas/otpforge/vault.json
otpforge sync
```

The shared file is the same encrypted vault format, replaced atomically on write. Caveats: network file systems
without proper locking can lose a race (the next sync repairs it by merging), and file-sync tools may create
"conflicted copy" files next to it, which are ignored. For several devices that write often, PostgreSQL gives
stronger guarantees (an atomic compare-and-set).

## Auto-sync modes

Set with `otpforge remote set --auto-sync MODE`:

| Mode | Behaviour |
|------|-----------|
| `off` | Only `otpforge sync` talks to the remote. |
| `write` *(default)* | After every change (`add`, `remove`, `import`, `generate --save`, `vault encrypt`, `vault passwd`) the vault is merged with the remote and uploaded. (`vault decrypt` makes the vault plaintext, which cannot be synced: you get a warning.) |
| `always` | Additionally, before reading codes/listing, a cheap revision check runs; if the remote changed it is pulled first. Adds one short round trip to reads. |

Rules that keep it safe:

- **Local first.** A change is always saved locally before any network access. If the remote is unreachable
  you get `warning: saved locally, but syncing failed …` and exit status 0; run `otpforge sync` later.
- **Bounded.** A whole run is limited by `--sync-timeout` (default 20 s) so a dead connection never hangs
  your shell. In `always` mode a failed pre-read check is silent unless stderr is a terminal.
- **Non-interactive.** Automatic sync never prompts for a password; use `OTPFORGE_REMOTE_PASSWORD` or a
  `password_cmd`.
- **Opt out.** `--no-sync` or `OTPFORGE_NO_SYNC=1` disables it for one run.

## How conflicts are resolved

Accounts are merged individually, so two devices that added different accounts offline never conflict.

```mermaid
flowchart TB
    start["For each account name<br/>(case-insensitive)"] --> both{"Present on<br/>both sides?"}
    both -->|only one side| keep1["Keep it"]
    both -->|both| newest["Keep the copy with the newer<br/>last-modified time"]
    newest --> tie{"Same timestamp?"}
    tie -->|yes| det["Pick deterministically by content,<br/>so every device agrees"]
    tie -->|no| done1["Done"]
    keep1 --> tomb
    det --> tomb
    done1 --> tomb
    tomb{"Deletion marker<br/>(tombstone) newer than<br/>the kept copy?"} -->|yes| drop["Account is deleted"]
    tomb -->|no, or same second| stay["Account stays"]
```

- **Deletions propagate** through tombstones. Deleting then re-adding an account later works: the newer
  account wins over the older tombstone. Tombstones older than 365 days are dropped.
- **Ties favour keeping an account.** For a 2FA vault, resurrecting a deleted account is harmless but losing one
  can lock you out.
- Merging is *commutative and idempotent*: the order in which devices sync does not matter and repeating a sync
  changes nothing.
- It relies on device clocks being roughly right. If a device's clock is far in the past, its edits can lose
  against newer ones; fix the clock and edit again.
- Vault format version 2 (used from 0.2.0) adds the timestamps and tombstones. Older vaults load fine and are upgraded
  on the next write; older **program versions cannot read version 2 vaults**, so update every device.

## Operations

**Add a device.** `otpforge remote set …` then `otpforge sync` (it asks for the vault passphrase). That is all.

**Change the vault passphrase.** See [the full walkthrough](#changing-the-vault-passphrase-on-several-devices) below.

**Lock out a lost device.** Rotate the passphrase *and* the database credential (change the role's password or
revoke its certificate). A device that already holds a decrypted copy keeps those old secrets, so also re-enrol
the accounts at the services if the device could have been compromised.

**Back up.** Your local vault files are complete backups. On the server, `pg_dump -t otpforge_vaults` is
enough; the data is already encrypted.

**Several people / environments in one database.** Use a different `--vault-id` for each; they are independent
rows (and use different passphrases).

**Stop syncing.** `otpforge remote unset` removes the configuration and sync state; the local vault and the
remote row are untouched. Delete the row yourself if you want it gone.

**Check health.**

```sh
otpforge remote test      # server version, TLS in use, stored revision/size/last writer
otpforge sync --status
```

**Limits.** The stored vault may be at most 4 MiB (thousands of accounts). One vault per row.

## Changing the vault passphrase on several devices

The passphrase is the same on every device, so changing it means changing it everywhere. Example with three
devices: a laptop **A**, a phone **B** (Termux) and a server **C**, all synced.

**Step 1 — on one device (say A):**

```sh
otpforge vault passwd
```

```
Vault passphrase:            <the current passphrase, to open the vault>
New vault passphrase:        <the new one, at least 8 characters>
Repeat new passphrase:
re-encrypted postgres://otp@db.example.com:5432/otpforge (table otpforge_vaults, id default, sslmode verify-full) and this device (remote version 7)
Passphrase changed: /home/me/.config/otpforge/vault.json
```

What happened: A merged the remote copy with its own, then re-encrypted **both the local file and the remote copy**
with the new passphrase. The stored database password (if any) was kept. If the remote cannot be reached, nothing
at all is changed and you can simply try again.

**Step 2 — on every other device (B, then C), run the same command and enter the same new passphrase:**

```sh
otpforge vault passwd
```

```
Vault passphrase:            <this device's OLD passphrase: it opens the local file>
New vault passphrase:        <the SAME new passphrase you chose on A>
Repeat new passphrase:
re-encrypted postgres://otp@db.example.com:5432/otpforge ... and this device (remote version 8)
Passphrase changed: ...
```

Accounts you added on B before this step and had not synced yet are merged in, not lost. Until a device has
done step 2 its codes keep working (its local vault still opens with the old passphrase), but syncing says:

```
the remote vault cannot be decrypted with this vault's passphrase (another device uses a different one, or the
data is corrupted); if you changed the passphrase elsewhere, run `otpforge vault passwd` and enter the new one
(if you no longer know the old one, delete this device's vault, see `otpforge vault path`, and run `otpforge sync`
to join again)
```

and automatic sync after a change prints `saved locally, but syncing failed: …`. That is expected, nothing is lost.

**Step 3 — check:** `otpforge sync --status` on each device.

**You do not remember the old passphrase on B?** Join again as a new device. You only lose changes made on B that
were never synced.

```sh
otpforge vault path                  # shows the vault file; delete it, and vault.sync.json next to it
otpforge sync                        # asks for the NEW passphrase (and the database password), pulls everything
```

**Remembered passphrases** are updated automatically by `vault passwd`. With `--generate-key` the new passphrase is a
random key (printed once, remembered here) that you then enter on the other devices.

**Scripts:** `OTPFORGE_PASSPHRASE` (current) and `OTPFORGE_NEW_PASSPHRASE` (new) replace the prompts. With
`--no-sync` only the local file changes; you must then run `vault passwd` on the other devices as well.

**If a device may be compromised**, also change the database password/certificate and re-enrol the 2FA accounts
the device could read: a device that has the unlocked vault has already seen those secrets.

## Troubleshooting

| Message | Cause and fix |
|---------|---------------|
| `passphrase required: set OTPFORGE_PASSPHRASE, OTPFORGE_PASSPHRASE_FILE or OTPFORGE_PASSPHRASE_COMMAND, run `otpforge vault remember` …` | The vault is encrypted, no source was found and there is no terminal (cron, CI, background sync). Use one of the options in [Not typing the vault passphrase every time](#not-typing-the-vault-passphrase-every-time). |
| `wrong passphrase or corrupted vault: the passphrase used came from the passphrase remembered on this device` | The passphrase was changed elsewhere. `otpforge vault forget`, then use the current passphrase and `otpforge vault remember` again. On a terminal you are simply asked. |
| `… is UTF-16 encoded; save it as UTF-8` | A passphrase file written by Windows PowerShell 5 (`Out-File`). Re-save it as UTF-8 (`[IO.File]::WriteAllText(path, text)`), no BOM needed. |
| `OTPFORGE_PASSPHRASE_COMMAND program 'X' was not found` | That variable must name a **program that prints the passphrase**, not the passphrase. Use `OTPFORGE_PASSPHRASE` for the value itself. |
| `no sync remote configured` | Run `otpforge remote set …` (see [Quick start](#quick-start)). |
| `password_cmd program 'X' was not found on this computer` | `--password-cmd` needs an installed **program** that prints the password; `X` is not one. To give the password itself use `otpforge remote set --password`. |
| `cannot connect to HOST:PORT: … No such host is known` (Windows) / `failed to lookup address information` / `Name or service not known` | The host name does not resolve. Check spelling and VPN/DNS; `--host` accepts a name or IP, optionally `host:port` (not a URL). Look at `otpforge remote show`. |
| `invalid --host '…'` | The value contains a scheme, path, user or spaces. Use `--host NAME`, `--port N`, `--user U`, or `--url postgres://U@NAME:N/DB`. |
| `no password was supplied` | The server wants a password and none of the four sources has one. Use `otpforge remote set --password`, or set `OTPFORGE_REMOTE_PASSWORD`. |
| `the config says the password is stored in the vault, but this vault has none` | The vault was replaced or decrypted. Run `otpforge remote set --password` again. |
| `Password … 1. environment … is set` in `remote show`, but you want a different one | An environment variable overrides everything; unset it. |
| `the vault must be encrypted before it can be synced` | Run `otpforge vault encrypt` first. |
| `cannot connect to HOST:PORT … Connection refused / timed out` | Wrong host/port, firewall, or the tailnet is down. Check `listen_addresses` and `pg_hba.conf`. |
| `invalid peer certificate: certificate not valid for name "…"` | The certificate does not contain the host you connect to (the message lists the names it does contain). Connect using one of those names, or use `--sslmode verify-ca` with the right `--sslrootcert`. |
| `invalid peer certificate: UnknownIssuer` | The CA is not trusted. Pass `--sslrootcert ca.pem` (the CA that signed the server certificate). |
| `password authentication failed` / `check the user, password or token` | Wrong credential. Verify `OTPFORGE_REMOTE_PASSWORD`, `PGPASSWORD`, or run your `password_cmd` by hand. Expired IAM tokens are re-generated on every run. |
| `pg_hba.conf rejects connection … no encryption` | The server only accepts TLS clients; do not use `--sslmode disable` there. |
| `no pg_hba.conf entry for host …, user …, database …, SSL encryption` | The role/database/address is not allowed in `pg_hba.conf`; add a `hostssl` line. |
| `no password was supplied: set OTPFORGE_REMOTE_PASSWORD or password_cmd` | The server asked for a password and none is configured (non-interactive run). |
| `relation "…" does not exist` | The table is missing. Run `otpforge remote init` as a role that may create tables, or have a DBA run `remote init --print-sql`. |
| `permission denied for table` | Grant `SELECT, INSERT, UPDATE` on the table to the role. |
| `the remote vault cannot be decrypted with this vault's passphrase` | Another device uses a different passphrase, or it was changed. Run `otpforge vault passwd` and enter the new one. |
| `timed out after Ns` | Slow or dead network. Raise `--sync-timeout`, or sync later. |
| `gave up after 10 attempts: the remote vault keeps changing` | Extreme contention; run `otpforge sync` again. |
| `unsupported vault version 2 … upgrade otpforge` | An older `otpforge` met a newer vault; update that device. |
| `saved locally, but syncing failed` | Not an error: your change is safe locally. Fix the cause above and run `otpforge sync`. |

Still stuck? Run `otpforge remote show`, `otpforge remote test`, and open an issue with the output (it never
contains secrets).

## 👤 Author
        
[Hadi Cahyadi](mailto:cumulus13@gmail.com)
    

[![Buy Me a Coffee](https://www.buymeacoffee.com/assets/img/custom_images/orange_img.png)](https://www.buymeacoffee.com/cumulus13)

[![Donate via Ko-fi](https://ko-fi.com/img/githubbutton_sm.svg)](https://ko-fi.com/cumulus13)
 
[Support me on Patreon](https://www.patreon.com/cumulus13)
