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
| Where are credentials stored? | Not in the config file. The password/token comes from `OTPFORGE_REMOTE_PASSWORD`, `PGPASSWORD`, a `password_cmd` (password manager, cloud CLI) or a prompt. `remote set --url` rejects URLs that contain a password. |
| What does TLS add? | Server authentication (`verify-full`/`verify-ca`) and protection of the database credentials in transit, plus optional client-certificate authentication. |

Things to keep in mind: the passphrase protects *every* device, so choose a long one and keep it out of the
database host; a compromised device that has the unlocked vault can read its own codes (as with any
authenticator); and `updated_by` contains the host name of the last writer.

## Quick start

**1. First device** — encrypt the vault, point it at the database, create the table, sync:

```sh
otpforge vault encrypt                         # choose a long passphrase (you need it on every device)

otpforge remote set --host db.example.com --user otp --db otpforge \
    --sslmode verify-full --password-cmd "pass show otpforge-db"
otpforge remote test                           # connectivity, TLS, server version
otpforge remote init                           # creates the table (needs CREATE; or see --print-sql)
otpforge sync
```

**2. Every other device** — no vault needed, just the same remote and passphrase:

```sh
otpforge remote set --host db.example.com --user otp --db otpforge \
    --sslmode verify-full --password-cmd "pass show otpforge-db"
otpforge sync                                  # asks for the vault passphrase and pulls everything
otpforge pypi                                  # works immediately
```

From now on changes are pushed automatically after `add`, `remove`, `import`, `generate --save`
and passphrase changes (see [auto-sync](#auto-sync-modes)); run `otpforge sync` to pull what others added.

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
| `--host`, `--port`, `--db`, `--user` | –, 5432, `otpforge`, – | Server and role. `--host` may be a name, IPv4/IPv6 address or Tailscale MagicDNS name. |
| `--sslmode` | `verify-full` | `disable`, `require`, `verify-ca`, `verify-full` ([details](#tls-modes)). |
| `--sslrootcert FILE` | bundled web roots | PEM file with the CA(s) to trust. `""` goes back to the bundled roots. |
| `--sslcert FILE`, `--sslkey FILE` | – | Client certificate and key for mutual TLS (set both). |
| `--table` | `otpforge_vaults` | Table, optionally `schema.table`. |
| `--vault-id` | `default` | Row id of this vault. |
| `--password-cmd "CMD ARGS"` | – | Command (no shell) that prints the password or token. `""` clears it. |
| `--connect-timeout SECS` | 8 | TCP/TLS connect timeout. |
| `--auto-sync off\|write\|always` | `write` | [When to sync on its own](#auto-sync-modes). |
| `--sync-timeout SECS` | 20 | Hard limit for one sync run. |

Settings are stored in `<vault>.remote.json` next to the vault (`otpforge remote path`) with mode `0600`.
It contains no password. Inspect it with `otpforge remote show`.

### Where the password comes from

In this order:

1. `OTPFORGE_REMOTE_PASSWORD`
2. `PGPASSWORD`
3. `password_cmd` — runs the command (arguments are split shell-style but **no shell is involved**) and uses
   what it prints, minus the trailing newline. It runs on every sync, which suits short-lived tokens.
4. A hidden prompt, only when you run `sync`, `remote test` or `remote init` in a terminal. Automatic sync
   never prompts.
5. Nothing: fine for client-certificate authentication.

Examples for `--password-cmd`:

```sh
"pass show otpforge-db"                                   # pass(1)
"op read op://Private/otpforge-db/password"               # 1Password CLI
"bw get password otpforge-db"                             # Bitwarden CLI
"security find-generic-password -w -s otpforge-db"        # macOS Keychain
"secret-tool lookup service otpforge-db"                  # libsecret (GNOME/KDE)
"aws rds generate-db-auth-token --hostname DB --port 5432 --username otp --region eu-west-1"   # RDS IAM token
```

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
   otpforge remote set --host db.your-tailnet.ts.net --user otp --db otpforge --sslmode verify-full \
       --password-cmd "pass show otpforge-db"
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

**Change the passphrase.**

```sh
otpforge vault passwd        # on one device: merges, then re-encrypts local file and remote with the new passphrase
otpforge vault passwd        # on each other device: enter the *same new* passphrase
```

Other devices see `cannot be decrypted with this vault's passphrase … run vault passwd` until they have done this.
Their unsynced local changes are preserved. For scripts: `OTPFORGE_PASSPHRASE` (current) and
`OTPFORGE_NEW_PASSPHRASE` (new).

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

## Troubleshooting

| Message | Cause and fix |
|---------|---------------|
| `no sync remote configured` | Run `otpforge remote set …` (see [Quick start](#quick-start)). |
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