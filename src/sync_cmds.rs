//! `sync` and `remote` subcommands plus the automatic sync hooks.

use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use clap::{Args, Subcommand};
use zeroize::Zeroizing;

use otpforge::remote::{
    self, apply_changes, config_path, resolve_password, schema_sql, state_path, AutoSync,
    BackendConfig, RemoteChanges, RemoteConfig, SslMode,
};
use otpforge::sync::{self, SyncOptions, SyncReport, SyncState};
use otpforge::vault::{now_secs, Vault, VaultDiff};
use otpforge::{Error, Result};

use super::{ask_passphrase, load_vault, read_line_secret};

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
    /// Command that prints the password or token, e.g. "pass show otpforge-db" (use "" to clear)
    #[arg(long, value_name = "COMMAND")]
    password_cmd: Option<String>,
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

impl From<RemoteSetArgs> for RemoteChanges {
    fn from(a: RemoteSetArgs) -> Self {
        RemoteChanges {
            backend: a.backend,
            url: a.url,
            host: a.host,
            port: a.port,
            dbname: a.dbname,
            user: a.user,
            sslmode: a.sslmode,
            sslrootcert: a.sslrootcert,
            sslcert: a.sslcert,
            sslkey: a.sslkey,
            table: a.table,
            vault_id: a.vault_id,
            password_cmd: a.password_cmd,
            connect_timeout_secs: a.connect_timeout,
            path: a.path,
            auto_sync: a.auto_sync,
            sync_timeout_secs: a.sync_timeout,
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

fn db_password(cfg: &RemoteConfig, interactive: bool) -> Result<Option<Zeroizing<String>>> {
    let BackendConfig::Postgres(pg) = &cfg.backend else {
        return Ok(None);
    };
    let label = format!("Password or token for {}@{}: ", pg.user, pg.host);
    let prompt = move || read_line_secret(&label).map(|p| Zeroizing::new(p.trim_end().to_owned()));
    let can_prompt = interactive && io::stdin().is_terminal();
    resolve_password(
        pg,
        can_prompt.then_some(&prompt as &dyn Fn() -> Result<Zeroizing<String>>),
    )
}

/// Runs one sync in a worker thread with the configured deadline. With
/// `only_if_stale`, nothing happens (`Ok(None)`) when the remote is unchanged.
fn run_sync(
    vault: &Vault,
    vault_file: &Path,
    cfg: &RemoteConfig,
    dry_run: bool,
    only_if_stale: bool,
    interactive: bool,
    rekey_to: Option<Zeroizing<String>>,
) -> Result<Option<(Vault, SyncReport)>> {
    let password = db_password(cfg, interactive)?;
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
    let (merged, report) = run_sync(
        vault,
        vault_file,
        &cfg,
        false,
        false,
        true,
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
    if !vault.is_encrypted() {
        if !vault.is_empty() {
            return Err(Error::NeedsEncryption);
        }
        // Fresh device: adopt the passphrase used by the remote vault.
        let pass = ask_passphrase("Vault passphrase (the one your other devices use): ")?;
        vault.set_passphrase(Some(pass))?;
    }
    let (_, report) = run_sync(&vault, vault_file, &cfg, args.dry_run, false, true, None)?
        .expect("a forced sync always yields a report");
    print_report(&report, &cfg);
    Ok(())
}

fn status(vault_file: &Path, cfg: &RemoteConfig) -> Result<()> {
    let password = db_password(cfg, true)?;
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
    match run_sync(vault, vault_file, &cfg, false, false, false, None) {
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
    match run_sync(vault, vault_file, &cfg, false, true, false, None) {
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
            let source = if std::env::var_os("OTPFORGE_REMOTE_PASSWORD").is_some() {
                "OTPFORGE_REMOTE_PASSWORD".to_owned()
            } else if std::env::var_os("PGPASSWORD").is_some() {
                "PGPASSWORD".to_owned()
            } else if let Some(cmd) = &pg.password_cmd {
                format!("command: {}", cmd.join(" "))
            } else {
                "none configured (prompted on a terminal, or certificate auth)".to_owned()
            };
            writeln!(out, "Password from: {source}")?;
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

/// `otpforge remote ...`
pub(crate) fn remote_cmd(cmd: &RemoteCommand, vault_file: &Path) -> Result<()> {
    let cfg_file = config_path(vault_file);
    match cmd {
        RemoteCommand::Set(args) => {
            let current = RemoteConfig::load(&cfg_file)?;
            let changes = RemoteChanges::from(RemoteSetArgs {
                backend: args.backend.clone(),
                url: args.url.clone(),
                host: args.host.clone(),
                port: args.port,
                dbname: args.dbname.clone(),
                user: args.user.clone(),
                sslmode: args.sslmode,
                sslrootcert: args.sslrootcert.clone(),
                sslcert: args.sslcert.clone(),
                sslkey: args.sslkey.clone(),
                table: args.table.clone(),
                vault_id: args.vault_id.clone(),
                password_cmd: args.password_cmd.clone(),
                connect_timeout: args.connect_timeout,
                path: args.path.clone(),
                auto_sync: args.auto_sync,
                sync_timeout: args.sync_timeout,
            });
            let cfg = apply_changes(current, changes)?;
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
            let password = db_password(&cfg, true)?;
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
            let password = db_password(&cfg, true)?;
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
