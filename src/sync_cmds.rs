//! `sync` and `remote` subcommands plus the automatic sync hooks.

use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use clap::{Args, Subcommand};
use zeroize::Zeroizing;

use otpforge::remote::{
    self, apply_changes, config_path, resolve_password, schema_sql, state_path, AutoSync,
    BackendConfig, PasswordSource, RemoteChanges, RemoteConfig, SslMode,
};
use otpforge::sync::{self, SyncOptions, SyncReport, SyncState};
use otpforge::vault::{now_secs, Vault, VaultDiff};
use otpforge::{Error, Result};

use super::{load_vault, offer_to_remember, prompt_passphrase, read_line_secret};
use otpforge::passphrase;

static NO_SYNC: AtomicBool = AtomicBool::new(false);

/// Disables all automatic sync for this process (`--no-sync`).
pub(crate) fn disable_auto_sync() {
    NO_SYNC.store(true, Ordering::Relaxed);
}

#[derive(Args, Debug)]
pub(crate) struct SyncArgs {
    /// Show what would change without writing anything
    #[arg(long, conflicts_with = "status")]
    dry_run: bool,
    /// Only report whether the remote has changes since the last sync
    #[arg(long)]
    status: bool,
}

#[derive(Subcommand, Debug)]
#[allow(clippy::large_enum_variant)] // parsed once per process
pub(crate) enum RemoteCommand {
    /// Configure the sync remote (PostgreSQL or a shared file); only given options change
    Set(RemoteSetArgs),
    /// Show the current remote configuration (never prints secrets)
    Show,
    /// Check connectivity, TLS and the stored vault row
    Test,
    /// Create the table (or directory); `--print-sql` only prints the SQL for a DBA
    Init {
        /// Print the CREATE TABLE and GRANT statements instead of running them
        #[arg(long)]
        print_sql: bool,
    },
    /// Remove the remote configuration (the local vault and the remote data stay)
    Unset,
    /// Print where the remote configuration is stored
    Path,
}

#[derive(Args, Debug, Default)]
pub(crate) struct RemoteSetArgs {
    /// Backend: postgres or file (inferred from the other options when omitted)
    #[arg(long, value_name = "BACKEND")]
    backend: Option<String>,
    /// postgres://user@host:port/db?sslmode=...&sslrootcert=... (no password!)
    #[arg(long, value_name = "URL")]
    url: Option<String>,
    /// PostgreSQL host or IP (a Tailscale MagicDNS name works)
    #[arg(long)]
    host: Option<String>,
    /// PostgreSQL port
    #[arg(long)]
    port: Option<u16>,
    /// Database name [default: otpforge]
    #[arg(long = "db", visible_alias = "dbname")]
    dbname: Option<String>,
    /// Database role
    #[arg(long)]
    user: Option<String>,
    /// TLS mode: disable, require, verify-ca or verify-full [default: verify-full]
    #[arg(long, value_name = "MODE")]
    sslmode: Option<SslMode>,
    /// CA certificate(s) in PEM format to trust (use "" to go back to the bundled web roots)
    #[arg(long, value_name = "FILE")]
    sslrootcert: Option<String>,
    /// Client certificate in PEM format (mutual TLS)
    #[arg(long, value_name = "FILE")]
    sslcert: Option<String>,
    /// Client private key in PEM format
    #[arg(long, value_name = "FILE")]
    sslkey: Option<String>,
    /// Table, optionally schema-qualified [default: otpforge_vaults]
    #[arg(long)]
    table: Option<String>,
    /// Row id for this vault, so one database can hold several vaults [default: default]
    #[arg(long)]
    vault_id: Option<String>,
    /// Ask for the database password now and keep it in the encrypted vault (this device only;
    /// works on every platform). With piped input the first line is used.
    #[arg(long, conflicts_with = "clear_password")]
    password: bool,
    /// Forget the database password stored in the vault
    #[arg(long)]
    clear_password: bool,
    /// A PROGRAM that prints the password or token (not the password itself), e.g.
    /// "pass show otpforge-db" or "aws rds generate-db-auth-token ..." (use "" to clear)
    #[arg(long, value_name = "COMMAND")]
    password_cmd: Option<String>,
    /// Save even if checks fail (e.g. the --password-cmd program is not installed yet)
    #[arg(long)]
    force: bool,
    /// Connection timeout in seconds [default: 8]
    #[arg(long, value_name = "SECS")]
    connect_timeout: Option<u64>,
    /// Shared vault file for the file backend (NAS, Syncthing, Dropbox, USB stick)
    #[arg(long, value_name = "FILE")]
    path: Option<PathBuf>,
    /// When to sync automatically: off, write (after changes) or always (also before reads)
    #[arg(long, value_name = "MODE")]
    auto_sync: Option<AutoSync>,
    /// Upper bound for one sync run in seconds [default: 20]
    #[arg(long, value_name = "SECS")]
    sync_timeout: Option<u64>,
}

impl RemoteSetArgs {
    fn to_changes(&self) -> RemoteChanges {
        RemoteChanges {
            backend: self.backend.clone(),
            url: self.url.clone(),
            host: self.host.clone(),
            port: self.port,
            dbname: self.dbname.clone(),
            user: self.user.clone(),
            sslmode: self.sslmode,
            sslrootcert: self.sslrootcert.clone(),
            sslcert: self.sslcert.clone(),
            sslkey: self.sslkey.clone(),
            table: self.table.clone(),
            vault_id: self.vault_id.clone(),
            password_cmd: self.password_cmd.clone(),
            connect_timeout_secs: self.connect_timeout,
            password_in_vault: if self.password {
                Some(true)
            } else if self.clear_password {
                Some(false)
            } else {
                None
            },
            path: self.path.clone(),
            auto_sync: self.auto_sync,
            sync_timeout_secs: self.sync_timeout,
        }
    }
}

fn warn(msg: &str) {
    eprintln!("warning: {msg}");
}

fn load_config(vault_file: &Path) -> Result<Option<RemoteConfig>> {
    RemoteConfig::load(&config_path(vault_file))
}

fn require_config(vault_file: &Path) -> Result<RemoteConfig> {
    load_config(vault_file)?.ok_or_else(|| {
        Error::Remote(
            "no sync remote configured: run `otpforge remote set --help` (see docs/SYNC.md)".into(),
        )
    })
}

/// Finds the database password: environment, `password_cmd`, the password stored in `vault`,
/// then (only if `interactive` and on a terminal) a hidden prompt.
fn password_for(
    cfg: &RemoteConfig,
    vault: Option<&Vault>,
    interactive: bool,
) -> Result<Option<(Zeroizing<String>, PasswordSource)>> {
    let BackendConfig::Postgres(pg) = &cfg.backend else {
        return Ok(None);
    };
    let label = format!("Database password or token for {}@{}: ", pg.user, pg.host);
    let prompt = move || read_line_secret(&label).map(|p| Zeroizing::new(p.trim_end().to_owned()));
    let can_prompt = interactive && io::stdin().is_terminal();
    resolve_password(
        pg,
        vault.and_then(Vault::remote_password),
        can_prompt.then_some(&prompt as &dyn Fn() -> Result<Zeroizing<String>>),
    )
}

/// Like [`password_for`] for commands that have not opened the vault: the vault is only
/// unlocked (asking for its passphrase) when the password is kept there.
fn password_without_vault(
    cfg: &RemoteConfig,
    vault_file: &Path,
    interactive: bool,
) -> Result<Option<(Zeroizing<String>, PasswordSource)>> {
    if let Some(found) = password_for(cfg, None, false)? {
        return Ok(Some(found));
    }
    let in_vault = matches!(&cfg.backend, BackendConfig::Postgres(pg) if pg.password_in_vault);
    if in_vault && vault_file.exists() {
        let vault = load_vault(vault_file)?;
        if let Some(found) = password_for(cfg, Some(&vault), false)? {
            return Ok(Some(found));
        }
        return Err(Error::Remote(
            "the config says the password is stored in the vault, but this vault has none: run `otpforge remote set --password` again".into(),
        ));
    }
    password_for(cfg, None, interactive)
}

/// Runs one sync in a worker thread with the configured deadline. With
/// `only_if_stale`, nothing happens (`Ok(None)`) when the remote is unchanged.
fn run_sync(
    vault: &Vault,
    vault_file: &Path,
    cfg: &RemoteConfig,
    dry_run: bool,
    only_if_stale: bool,
    password: Option<Zeroizing<String>>,
    rekey_to: Option<Zeroizing<String>>,
) -> Result<Option<(Vault, SyncReport)>> {
    let mut local = vault.clone();
    let (cfg2, path, state) = (
        cfg.clone(),
        vault_file.to_path_buf(),
        state_path(vault_file),
    );
    sync::with_deadline(
        cfg.sync_timeout_secs,
        move || -> Result<Option<(Vault, SyncReport)>> {
            let mut remote = remote::open(&cfg2, password)?;
            if only_if_stale && !sync::is_stale(remote.as_mut(), &state)? {
                return Ok(None);
            }
            let report = sync::sync(
                &mut local,
                &path,
                remote.as_mut(),
                &SyncOptions {
                    dry_run,
                    state_path: Some(state),
                    now: None,
                    rekey_to,
                },
            )?;
            Ok(Some((local, report)))
        },
    )?
}

fn list_names(names: &[String]) -> String {
    const MAX: usize = 4;
    if names.len() <= MAX {
        names.join(", ")
    } else {
        format!("{}, +{} more", names[..MAX].join(", "), names.len() - MAX)
    }
}

fn describe_diff(diff: &VaultDiff) -> String {
    let mut parts = Vec::new();
    if !diff.added.is_empty() {
        parts.push(format!(
            "{} added ({})",
            diff.added.len(),
            list_names(&diff.added)
        ));
    }
    if !diff.updated.is_empty() {
        parts.push(format!(
            "{} updated ({})",
            diff.updated.len(),
            list_names(&diff.updated)
        ));
    }
    if !diff.removed.is_empty() {
        parts.push(format!(
            "{} removed ({})",
            diff.removed.len(),
            list_names(&diff.removed)
        ));
    }
    if parts.is_empty() {
        "no changes".into()
    } else {
        parts.join(", ")
    }
}

fn print_report(report: &SyncReport, cfg: &RemoteConfig) {
    let mut out = io::stdout().lock();
    let verb = if report.dry_run {
        "Would sync"
    } else {
        "Synced"
    };
    let _ = writeln!(out, "{verb} with {}", cfg.describe());
    if report.is_noop() {
        let _ = writeln!(out, "Already up to date.");
        return;
    }
    let _ = writeln!(out, "  this device: {}", describe_diff(&report.local));
    let _ = writeln!(out, "  remote:      {}", describe_diff(&report.remote));
    if report.initialized_remote {
        let _ = writeln!(
            out,
            "  The remote vault was created. Other devices need this vault's passphrase to join."
        );
    }
    if let Some(v) = &report.remote_version {
        if !report.dry_run {
            let _ = writeln!(out, "  remote version: {v}");
        }
    }
}

/// Changes the vault passphrase. With a remote configured, the remote is merged and
/// re-encrypted first; `Ok(None)` means there is no remote and the caller re-encrypts
/// the local vault itself.
pub(crate) fn rotate(
    vault: &Vault,
    vault_file: &Path,
    new_passphrase: &Zeroizing<String>,
) -> Result<Option<Vault>> {
    let Some(cfg) = load_config(vault_file)? else {
        return Ok(None);
    };
    if NO_SYNC.load(Ordering::Relaxed) {
        warn("a remote is configured but --no-sync was given: only this device changes passphrase; run `otpforge vault passwd` on the other devices and sync afterwards");
        return Ok(None);
    }
    let password = password_for(&cfg, Some(vault), true)?.map(|(p, _)| p);
    let (merged, report) = run_sync(
        vault,
        vault_file,
        &cfg,
        false,
        false,
        password,
        Some(new_passphrase.clone()),
    )?
    .expect("a forced sync always yields a report");
    eprintln!(
        "re-encrypted {} and this device (remote version {})",
        cfg.describe(),
        report.remote_version.as_deref().unwrap_or("?")
    );
    Ok(Some(merged))
}

/// `otpforge sync`
pub(crate) fn sync_cmd(args: &SyncArgs, vault_file: &Path) -> Result<()> {
    let cfg = require_config(vault_file)?;
    if args.status {
        return status(vault_file, &cfg);
    }
    let mut vault = load_vault(vault_file)?;
    let mut typed_passphrase: Option<Zeroizing<String>> = None;
    if !vault.is_encrypted() {
        if !vault.is_empty() {
            return Err(Error::NeedsEncryption);
        }
        // Fresh device: adopt the passphrase used by the remote vault.
        let pass = match passphrase::resolve(vault_file)? {
            Some((pass, _)) => pass,
            None => {
                let typed =
                    prompt_passphrase("Vault passphrase (the one your other devices use): ")?;
                typed_passphrase = Some(typed.clone());
                typed
            }
        };
        vault.set_passphrase(Some(pass))?;
    }
    let found = password_for(&cfg, Some(&vault), true)?;
    let source = found.as_ref().map(|(_, s)| *s);
    let password = found.map(|(p, _)| p);
    let (merged, report) = run_sync(
        &vault,
        vault_file,
        &cfg,
        args.dry_run,
        false,
        password.clone(),
        None,
    )?
    .expect("a forced sync always yields a report");
    print_report(&report, &cfg);
    if !args.dry_run {
        if let Some(typed) = &typed_passphrase {
            offer_to_remember(vault_file, typed);
        }
        if source == Some(PasswordSource::Prompt) {
            offer_to_store_password(merged, password, vault_file, &cfg)?;
        }
    }
    Ok(())
}

/// After a sync that needed a typed password: offer to keep it in the encrypted vault.
fn offer_to_store_password(
    mut vault: Vault,
    password: Option<Zeroizing<String>>,
    vault_file: &Path,
    cfg: &RemoteConfig,
) -> Result<()> {
    let (Some(password), true, true) = (password, vault.is_encrypted(), io::stdin().is_terminal())
    else {
        return Ok(());
    };
    eprint!(
        "Remember this password in the encrypted vault, so automatic sync works without typing it? [y/N] "
    );
    io::stderr().flush()?;
    let mut answer = String::new();
    io::stdin().read_line(&mut answer)?;
    if !matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
        return Ok(());
    }
    vault.set_remote_password(Some(password))?;
    vault.save(vault_file)?;
    if let BackendConfig::Postgres(pg) = &cfg.backend {
        let mut updated = cfg.clone();
        updated.backend = BackendConfig::Postgres(otpforge::remote::PgConfig {
            password_in_vault: true,
            ..pg.clone()
        });
        updated.save(&config_path(vault_file))?;
    }
    println!("Password stored in the encrypted vault (this device only; it is never synced).");
    Ok(())
}

fn status(vault_file: &Path, cfg: &RemoteConfig) -> Result<()> {
    let password = password_without_vault(cfg, vault_file, true)?.map(|(p, _)| p);
    let (cfg2, state_file) = (cfg.clone(), state_path(vault_file));
    let (remote_version, desc) = sync::with_deadline(cfg.sync_timeout_secs, move || {
        let mut r = remote::open(&cfg2, password)?;
        Ok::<_, Error>((r.version()?, r.describe()))
    })??;
    let state = SyncState::load(&state_file);
    let mut out = io::stdout().lock();
    writeln!(out, "Remote:       {desc}")?;
    match (&remote_version, &state) {
        (None, _) => writeln!(out, "Status:       the remote is empty (run `otpforge sync` to create it)")?,
        (Some(v), Some(s)) if &s.version == v && s.remote == desc => {
            writeln!(out, "Status:       in sync as of the last sync (remote version {v})")?
        }
        (Some(v), _) => writeln!(
            out,
            "Status:       the remote has changed or was never synced here (remote version {v}); run `otpforge sync`"
        )?,
    }
    if let Some(s) = state {
        writeln!(
            out,
            "Last sync:    {}s ago",
            now_secs().saturating_sub(s.synced_at)
        )?;
    } else {
        writeln!(out, "Last sync:    never")?;
    }
    Ok(())
}

/// After a local change: merge with the remote and upload. Never fails the command.
pub(crate) fn auto_push(vault: &Vault, vault_file: &Path) {
    if NO_SYNC.load(Ordering::Relaxed) {
        return;
    }
    let cfg = match load_config(vault_file) {
        Ok(Some(cfg)) => cfg,
        Ok(None) => return,
        Err(e) => return warn(&format!("sync skipped: {e}")),
    };
    if cfg.auto_sync == AutoSync::Off {
        return;
    }
    if !vault.is_encrypted() {
        return warn("a sync remote is configured but the vault is not encrypted; run `otpforge vault encrypt` to enable sync");
    }
    let password = match password_for(&cfg, Some(vault), false) {
        Ok(found) => found.map(|(p, _)| p),
        Err(e) => return warn(&format!("saved locally, but syncing failed: {e}")),
    };
    match run_sync(vault, vault_file, &cfg, false, false, password, None) {
        Ok(Some((_, report))) if !report.is_noop() => {
            eprintln!(
                "synced with {} (this device: {}; remote: {})",
                cfg.describe(),
                describe_diff(&report.local),
                describe_diff(&report.remote)
            );
        }
        Ok(_) => {}
        Err(e) => warn(&format!(
            "saved locally, but syncing failed: {e} (retry with `otpforge sync`)"
        )),
    }
}

/// Before reading codes, when `auto_sync` is `always`: pull remote changes if there are any.
pub(crate) fn auto_pull(vault: &mut Vault, vault_file: &Path) {
    if NO_SYNC.load(Ordering::Relaxed) || !vault.is_encrypted() {
        return;
    }
    let cfg = match load_config(vault_file) {
        Ok(Some(cfg)) if cfg.auto_sync == AutoSync::Always => cfg,
        _ => return,
    };
    let password = match password_for(&cfg, Some(vault), false) {
        Ok(found) => found.map(|(p, _)| p),
        Err(_) => return,
    };
    match run_sync(vault, vault_file, &cfg, false, true, password, None) {
        Ok(Some((merged, report))) => {
            if !report.local.is_empty() {
                eprintln!("synced: {}", describe_diff(&report.local));
            }
            *vault = merged;
        }
        Ok(None) => {}
        Err(e) => {
            if io::stderr().is_terminal() {
                eprintln!("note: sync skipped ({e}); using the local vault");
            }
        }
    }
}

fn show_config(vault_file: &Path) -> Result<()> {
    let cfg_file = config_path(vault_file);
    let Some(cfg) = RemoteConfig::load(&cfg_file)? else {
        println!(
            "No sync remote configured ({} does not exist).",
            cfg_file.display()
        );
        return Ok(());
    };
    let mut out = io::stdout().lock();
    writeln!(out, "Config file:   {}", cfg_file.display())?;
    match &cfg.backend {
        BackendConfig::Postgres(pg) => {
            writeln!(out, "Backend:       postgres")?;
            writeln!(out, "Server:        {}:{}", pg.host, pg.port)?;
            writeln!(out, "Database:      {} (user {})", pg.dbname, pg.user)?;
            writeln!(out, "Table / id:    {} / {}", pg.table, pg.vault_id)?;
            writeln!(out, "TLS mode:      {}", pg.sslmode)?;
            if pg.sslmode == SslMode::Disable {
                writeln!(
                    out,
                    "               (no TLS: only safe on a trusted private network)"
                )?;
            }
            if pg.sslmode == SslMode::Require {
                writeln!(
                    out,
                    "               (encrypted but the server is not authenticated)"
                )?;
            }
            let show = |label: &str, v: &Option<PathBuf>, out: &mut dyn Write| -> io::Result<()> {
                match v {
                    Some(p) => writeln!(out, "{label} {}", p.display()),
                    None => Ok(()),
                }
            };
            show("CA file:       ", &pg.sslrootcert, &mut out)?;
            show("Client cert:   ", &pg.sslcert, &mut out)?;
            show("Client key:    ", &pg.sslkey, &mut out)?;
            let env_var = ["OTPFORGE_REMOTE_PASSWORD", "PGPASSWORD"]
                .into_iter()
                .find(|v| std::env::var_os(v).is_some_and(|x| !x.is_empty()));
            writeln!(out, "Password (first available is used):")?;
            writeln!(
                out,
                "  1. environment   {}",
                match env_var {
                    Some(v) => format!("{v} is set"),
                    None => "OTPFORGE_REMOTE_PASSWORD / PGPASSWORD not set".to_owned(),
                }
            )?;
            writeln!(
                out,
                "  2. command       {}",
                match &pg.password_cmd {
                    Some(cmd) => cmd.join(" "),
                    None => "not configured (--password-cmd)".to_owned(),
                }
            )?;
            writeln!(
                out,
                "  3. encrypted vault  {}",
                if pg.password_in_vault {
                    "password stored (--password)"
                } else {
                    "nothing stored (remote set --password)"
                }
            )?;
            writeln!(out, "  4. prompt        asked on a terminal for `sync`, `remote test` and `remote init`")?;
            writeln!(out, "Connect timeout: {}s", pg.connect_timeout_secs)?;
        }
        BackendConfig::File(f) => {
            writeln!(out, "Backend:       file")?;
            writeln!(out, "Shared file:   {}", f.path.display())?;
        }
    }
    writeln!(out, "Auto sync:     {}", cfg.auto_sync)?;
    writeln!(out, "Sync timeout:  {}s", cfg.sync_timeout_secs)?;
    match SyncState::load(&state_path(vault_file)) {
        Some(s) => writeln!(
            out,
            "Last sync:     {}s ago (remote version {})",
            now_secs().saturating_sub(s.synced_at),
            s.version
        )?,
        None => writeln!(out, "Last sync:     never")?,
    }
    Ok(())
}

fn print_sql(table: &str) -> Result<()> {
    let ddl = schema_sql(table)?;
    let (schema, name) = remote::split_table(table)?;
    let qualified = match schema {
        Some(s) => format!("\"{s}\".\"{name}\""),
        None => format!("\"{name}\""),
    };
    println!("{ddl}\n");
    println!("-- Least-privilege role for the CLI (run as an administrator):");
    println!("-- CREATE ROLE otpforge_user LOGIN PASSWORD '<choose a strong password>';");
    println!("-- GRANT SELECT, INSERT, UPDATE ON {qualified} TO otpforge_user;");
    Ok(())
}

/// `remote set --password` / `--clear-password`: keep the database password in the encrypted vault.
fn store_password(vault_file: &Path, store: bool) -> Result<()> {
    if !vault_file.exists() {
        if !store {
            return Ok(());
        }
        return Err(Error::Vault(format!(
            "there is no vault on this device yet ({}). On a new device run `otpforge remote set ...` without --password, then `otpforge sync`: it asks for the password and the vault passphrase and offers to remember the password",
            vault_file.display()
        )));
    }
    let mut vault = load_vault(vault_file)?;
    if !vault.is_encrypted() {
        return if store {
            Err(Error::Vault(
                "encrypt the vault first (`otpforge vault encrypt`): the password is stored inside it. Alternatively set OTPFORGE_REMOTE_PASSWORD".into(),
            ))
        } else {
            Ok(())
        };
    }
    if store {
        let password = read_line_secret("Database password or token (input hidden): ")?;
        let password = Zeroizing::new(password.trim_end_matches(['\r', '\n']).to_owned());
        vault.set_remote_password(Some(password))?;
        vault.save(vault_file)?;
        println!("Password stored in the encrypted vault (this device only; it is never synced).");
    } else {
        vault.set_remote_password(None)?;
        vault.save(vault_file)?;
        println!("Stored password removed from the vault.");
    }
    Ok(())
}

/// `otpforge remote ...`
pub(crate) fn remote_cmd(cmd: &RemoteCommand, vault_file: &Path) -> Result<()> {
    let cfg_file = config_path(vault_file);
    match cmd {
        RemoteCommand::Set(args) => {
            let current = RemoteConfig::load(&cfg_file)?;
            let cfg = apply_changes(current, args.to_changes())?;
            if let BackendConfig::Postgres(pg) = &cfg.backend {
                if !args.force {
                    pg.check_password_cmd()?;
                }
            }
            // Store or forget the password first, so a failure leaves the config untouched.
            if args.password || args.clear_password {
                store_password(vault_file, args.password)?;
            }
            cfg.save(&cfg_file)?;
            println!("Saved {}", cfg_file.display());
            show_config(vault_file)?;
            if let BackendConfig::Postgres(pg) = &cfg.backend {
                if pg.sslmode == SslMode::Disable {
                    warn("TLS is disabled: use only on a trusted private network (the vault itself stays end-to-end encrypted)");
                }
            }
            println!("\nNext: `otpforge remote test`, then `otpforge sync`.");
            Ok(())
        }
        RemoteCommand::Show => show_config(vault_file),
        RemoteCommand::Path => {
            println!("{}", cfg_file.display());
            Ok(())
        }
        RemoteCommand::Unset => {
            match std::fs::remove_file(&cfg_file) {
                Ok(()) => println!("Removed {}", cfg_file.display()),
                Err(e) if e.kind() == io::ErrorKind::NotFound => println!("Nothing to remove."),
                Err(e) => return Err(e.into()),
            }
            let _ = std::fs::remove_file(state_path(vault_file));
            Ok(())
        }
        RemoteCommand::Init { print_sql: true } => {
            let table = match require_config(vault_file) {
                Ok(RemoteConfig {
                    backend: BackendConfig::Postgres(pg),
                    ..
                }) => pg.table,
                _ => remote::DEFAULT_TABLE.to_owned(),
            };
            print_sql(&table)
        }
        RemoteCommand::Init { print_sql: false } => {
            let cfg = require_config(vault_file)?;
            let password = password_without_vault(&cfg, vault_file, true)?.map(|(p, _)| p);
            let cfg2 = cfg.clone();
            let desc = sync::with_deadline(cfg.sync_timeout_secs, move || {
                let mut r = remote::open(&cfg2, password)?;
                r.init()?;
                Ok::<_, Error>(r.describe())
            })??;
            println!("Initialised {desc}");
            Ok(())
        }
        RemoteCommand::Test => {
            let cfg = require_config(vault_file)?;
            let password = password_without_vault(&cfg, vault_file, true)?.map(|(p, _)| p);
            let cfg2 = cfg.clone();
            let start = std::time::Instant::now();
            let lines = sync::with_deadline(cfg.sync_timeout_secs, move || {
                let mut r = remote::open(&cfg2, password)?;
                let mut lines = vec![format!("remote: {}", r.describe())];
                lines.extend(r.diagnose()?);
                Ok::<_, Error>(lines)
            })??;
            for l in lines {
                println!("{l}");
            }
            println!("ok ({} ms)", start.elapsed().as_millis());
            Ok(())
        }
    }
}
