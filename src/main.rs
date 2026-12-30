// File: src\main.rs
// Author: Hadi Cahyadi <cumulus13@gmail.com>
// Date: 2026-10-28
// Description: `otpforge` command-line interface.
// License: MIT

//! `otpforge` command-line interface.

use std::fs::OpenOptions;
use std::io::{self, BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use clap::{Args, CommandFactory, Parser, Subcommand, ValueEnum};
use clap_color_help::default_styles;
use clap_complete::Shell;
use clap_version_flag::colorful_version;
use serde::Serialize;
use zeroize::Zeroizing;

use otpforge::otp::{self, Algorithm, TotpParams};
use otpforge::passphrase::{self, PassphraseSource};
use otpforge::secret::{Secret, DEFAULT_SECRET_BYTES, MAX_SECRET_BYTES, MIN_SECRET_BYTES};
use otpforge::vault::{self, Entry, Vault};
use otpforge::{backup, clipboard, qr, uri, Error, Result};

mod sync_cmds;

/// Secure 2FA (TOTP) authenticator and secret key generator.
///
/// Save an account once with `otpforge add NAME`, then run `otpforge NAME`
/// whenever you need a login code.
#[derive(Parser, Debug)]
#[command(
    name = "otpforge",
    version,
    author,
    about,
    propagate_version = true,
    styles=default_styles(),
    after_help = "Examples:\n  otpforge add pypi 'otpauth://totp/PyPI:me?secret=...'   save an account (secret or URI)\n  otpforge pypi                                           print the current login code\n  otpforge list --codes                                   show all accounts with codes"
)]
struct Cli {
    /// Vault file holding saved accounts [default: CONFIG_DIR/otpforge/vault.json]
    #[arg(long, global = true, env = "OTPFORGE_VAULT", value_name = "PATH")]
    vault: Option<PathBuf>,
    /// Copy the code to the clipboard (only for `NAME`; subcommands take their own -c)
    #[arg(short = 'c', long)]
    copy: bool,
    /// Do not sync with the remote for this run (same as OTPFORGE_NO_SYNC=1)
    #[arg(long, global = true, env = "OTPFORGE_NO_SYNC")]
    no_sync: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
#[allow(clippy::large_enum_variant)] // parsed once per process
enum Command {
    /// Save an account (Base32 secret or otpauth:// URI from the QR code)
    Add(AddArgs),
    /// List saved accounts
    #[command(visible_alias = "ls")]
    List(ListArgs),
    /// Remove a saved account
    #[command(visible_alias = "rm")]
    Remove(RemoveArgs),
    /// Print the otpauth:// URI (and optionally the QR code) of a saved account
    Export(ExportArgs),
    /// Generate a new 2FA secret with provisioning URI, QR code and backup codes
    Generate(GenerateArgs),
    /// Print the current one-time code for a saved account or a secret
    Code(CodeArgs),
    /// Verify a one-time code (exit status 0 = valid, 1 = invalid)
    Verify(VerifyArgs),
    /// Import accounts from a file of otpauth:// URIs (one per line, `-` for stdin)
    Import(ImportArgs),
    /// Sync the vault with the configured remote (PostgreSQL or shared file)
    Sync(sync_cmds::SyncArgs),
    /// Configure and test the sync remote
    #[command(subcommand)]
    Remote(sync_cmds::RemoteCommand),
    /// Manage the vault file (location, encryption)
    #[command(subcommand)]
    Vault(VaultCommand),
    /// Print a shell completion script
    Completions {
        /// Target shell
        #[arg(value_enum)]
        shell: Shell,
    },
    /// `otpforge NAME` prints the current code of the saved account NAME
    #[command(external_subcommand)]
    External(Vec<String>),
}

#[derive(Subcommand, Debug)]
enum VaultCommand {
    /// Print the vault file location
    Path,
    /// Show whether the vault is encrypted, where its passphrase comes from, and the sync setup
    Status,
    /// Encrypt the vault with a passphrase (Argon2id + ChaCha20-Poly1305)
    Encrypt {
        /// Do not invent a passphrase: generate a random key, remember it on this device and
        /// print it once (you will never be asked to type it here)
        #[arg(long)]
        generate_key: bool,
    },
    /// Remove encryption from the vault
    Decrypt,
    /// Change the passphrase (also re-encrypts the remote copy when sync is configured)
    Passwd {
        /// Use a freshly generated random key instead of typing a new passphrase
        #[arg(long)]
        generate_key: bool,
    },
    /// Remember the passphrase on this device so it is not asked for again
    Remember,
    /// Forget the remembered passphrase
    Forget,
    /// Print the remembered passphrase (to enter it on another device)
    Key,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum AlgorithmArg {
    Sha1,
    Sha256,
    Sha512,
}

impl From<AlgorithmArg> for Algorithm {
    fn from(a: AlgorithmArg) -> Self {
        match a {
            AlgorithmArg::Sha1 => Algorithm::Sha1,
            AlgorithmArg::Sha256 => Algorithm::Sha256,
            AlgorithmArg::Sha512 => Algorithm::Sha512,
        }
    }
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum Format {
    Text,
    Json,
}

#[derive(Args, Debug)]
struct OtpArgs {
    /// HMAC algorithm (sha1 is the only one every authenticator app supports)
    #[arg(long, value_enum, default_value_t = AlgorithmArg::Sha1)]
    algorithm: AlgorithmArg,
    /// Number of digits per code
    #[arg(long, default_value_t = 6, value_parser = clap::value_parser!(u32).range(6..=8))]
    digits: u32,
    /// Time step in seconds
    #[arg(long, default_value_t = 30, value_parser = clap::value_parser!(u64).range(1..=3600))]
    period: u64,
}

impl OtpArgs {
    fn params(&self) -> Result<TotpParams> {
        TotpParams::new(self.algorithm.into(), self.digits, self.period)
    }
}

#[derive(Args, Debug)]
struct SecretSource {
    /// Base32 secret (prefer --secret-stdin or the environment variable: arguments
    /// are visible in process listings and shell history)
    #[arg(long, env = "OTPFORGE_SECRET", hide_env_values = true)]
    secret: Option<String>,
    /// Read the Base32 secret from the first line of standard input
    #[arg(long, conflicts_with = "name")]
    secret_stdin: bool,
}

#[derive(Args, Debug)]
struct AddArgs {
    /// Name to save the account under, e.g. `pypi`
    name: String,
    /// Base32 secret or otpauth:// URI (omit to be prompted without echo, or to read stdin)
    input: Option<String>,
    /// Service name (default: taken from the URI)
    #[arg(short, long)]
    issuer: Option<String>,
    /// Account / user name at the service (default: taken from the URI)
    #[arg(long)]
    account: Option<String>,
    /// HMAC algorithm (default: from the URI, else sha1)
    #[arg(long, value_enum)]
    algorithm: Option<AlgorithmArg>,
    /// Number of digits (default: from the URI, else 6)
    #[arg(long, value_parser = clap::value_parser!(u32).range(6..=8))]
    digits: Option<u32>,
    /// Time step in seconds (default: from the URI, else 30)
    #[arg(long, value_parser = clap::value_parser!(u64).range(1..=3600))]
    period: Option<u64>,
    /// Replace an existing account of the same name
    #[arg(long)]
    force: bool,
    /// Copy the first code to the clipboard
    #[arg(short = 'c', long)]
    copy: bool,
}

#[derive(Args, Debug)]
struct ListArgs {
    /// Also show the current code and its remaining validity
    #[arg(long)]
    codes: bool,
}

#[derive(Args, Debug)]
struct RemoveArgs {
    /// Exact name of the account
    name: String,
    /// Do not ask for confirmation
    #[arg(short, long)]
    yes: bool,
}

#[derive(Args, Debug)]
struct ExportArgs {
    /// Saved account name
    #[arg(required_unless_present = "all", conflicts_with = "all")]
    name: Option<String>,
    /// Print the URIs of all accounts, one per line (they contain the secrets!)
    #[arg(long, conflicts_with_all = ["qr", "qr_light"])]
    all: bool,
    /// Also print the URI as a QR code in the terminal
    #[arg(long)]
    qr: bool,
    /// Terminal has a light background (inverts QR colours)
    #[arg(long, requires = "qr")]
    qr_light: bool,
}

#[derive(Args, Debug)]
struct GenerateArgs {
    /// Account name (usually an e-mail address or username)
    account: String,
    /// Service name shown in the authenticator app
    #[arg(short, long)]
    issuer: Option<String>,
    /// Also save the new account in the vault under this name
    #[arg(long, value_name = "NAME")]
    save: Option<String>,
    /// Secret size in bytes
    #[arg(
        long,
        default_value_t = DEFAULT_SECRET_BYTES as u32,
        value_parser = clap::value_parser!(u32).range((MIN_SECRET_BYTES as i64)..=(MAX_SECRET_BYTES as i64))
    )]
    bytes: u32,
    /// Number of backup codes to generate (0 disables)
    #[arg(long, default_value_t = backup::DEFAULT_COUNT as u32, value_parser = clap::value_parser!(u32).range(0..=100))]
    backup_codes: u32,
    /// Characters per backup code
    #[arg(long, default_value_t = backup::DEFAULT_LENGTH as u32, value_parser = clap::value_parser!(u32).range(6..=32))]
    backup_length: u32,
    /// Print the QR code to the terminal
    #[arg(long)]
    qr: bool,
    /// Terminal has a light background (inverts QR colours)
    #[arg(long, requires = "qr")]
    qr_light: bool,
    /// Also write the QR code as an SVG file (created with mode 0600 on Unix)
    #[arg(long, value_name = "PATH")]
    qr_svg: Option<PathBuf>,
    /// Overwrite an existing SVG file or saved account
    #[arg(long)]
    force: bool,
    /// Output format
    #[arg(long, value_enum, default_value_t = Format::Text)]
    format: Format,
    #[command(flatten)]
    otp: OtpArgs,
}

#[derive(Args, Debug)]
struct CodeArgs {
    /// Saved account name (omit to use --secret / --secret-stdin)
    name: Option<String>,
    #[command(flatten)]
    source: SecretSource,
    #[command(flatten)]
    otp: OtpArgs,
    /// Also print the remaining validity of the code
    #[arg(short, long)]
    verbose: bool,
    /// Copy the code to the clipboard
    #[arg(short = 'c', long)]
    copy: bool,
    /// Unix timestamp to use instead of the current time
    #[arg(long)]
    time: Option<u64>,
}

#[derive(Args, Debug)]
struct VerifyArgs {
    /// Saved account name (omit to use --secret / --secret-stdin)
    name: Option<String>,
    /// One-time code to verify
    #[arg(long)]
    code: String,
    /// Accepted clock drift in time steps (each direction)
    #[arg(long, default_value_t = 1, value_parser = clap::value_parser!(u32).range(0..=10))]
    window: u32,
    #[command(flatten)]
    source: SecretSource,
    #[command(flatten)]
    otp: OtpArgs,
    /// Unix timestamp to use instead of the current time
    #[arg(long)]
    time: Option<u64>,
}

#[derive(Serialize)]
struct GenerateOutput<'a> {
    account: &'a str,
    issuer: Option<&'a str>,
    secret: String,
    uri: String,
    algorithm: &'static str,
    digits: u32,
    period: u64,
    current_code: String,
    backup_codes: Vec<String>,
    qr_svg: Option<String>,
    saved_as: Option<&'a str>,
}

// ---------------------------------------------------------------- helpers

fn unix_now() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| Error::Clock)
}

fn read_line_secret(prompt: &str) -> Result<Zeroizing<String>> {
    if io::stdin().is_terminal() {
        eprint!("{prompt}");
        io::stderr().flush()?;
        let value = rpassword::read_password()?;
        return Ok(Zeroizing::new(value));
    }
    let mut line = Zeroizing::new(String::new());
    io::stdin().lock().read_line(&mut line)?;
    Ok(line)
}

/// Asks for a passphrase on the terminal (hidden). Fails with advice when there is no terminal.
fn prompt_passphrase(prompt: &str) -> Result<Zeroizing<String>> {
    if !io::stdin().is_terminal() {
        return Err(Error::Vault(
            "passphrase required: set OTPFORGE_PASSPHRASE, OTPFORGE_PASSPHRASE_FILE or OTPFORGE_PASSPHRASE_COMMAND, run `otpforge vault remember` once on this device, or use an interactive terminal".into(),
        ));
    }
    eprint!("{prompt}");
    io::stderr().flush()?;
    let value = rpassword::read_password()?;
    Ok(Zeroizing::new(value))
}

/// A passphrase for a new vault: `OTPFORGE_PASSPHRASE` or a prompt.
fn ask_passphrase(prompt: &str) -> Result<Zeroizing<String>> {
    if let Ok(p) = std::env::var("OTPFORGE_PASSPHRASE") {
        if !p.is_empty() {
            return Ok(Zeroizing::new(p));
        }
    }
    prompt_passphrase(prompt)
}

/// After a typed passphrase: offer to keep it on this device (terminal only, default no).
fn offer_to_remember(vault_file: &Path, passphrase: &str) {
    if !io::stdin().is_terminal() || !io::stderr().is_terminal() {
        return;
    }
    eprint!(
        "Remember this passphrase on this device so you are not asked for it again? It would be kept in plain text in {} (readable only by you; never synced). [y/N] ",
        passphrase::key_file_path(vault_file).display()
    );
    let _ = io::stderr().flush();
    let mut answer = String::new();
    if io::stdin().read_line(&mut answer).is_err()
        || !matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes")
    {
        return;
    }
    match passphrase::remember(vault_file, passphrase) {
        Ok(file) => eprintln!(
            "Remembered in {}. Undo with `otpforge vault forget`.",
            file.display()
        ),
        Err(e) => eprintln!("warning: could not remember the passphrase: {e}"),
    }
}

fn new_passphrase() -> Result<Zeroizing<String>> {
    let first = ask_passphrase("New vault passphrase: ")?;
    if std::env::var("OTPFORGE_PASSPHRASE").map_or(true, |p| p.is_empty()) {
        let again = ask_passphrase("Repeat passphrase: ")?;
        if *first != *again {
            return Err(Error::Vault("passphrases do not match".into()));
        }
    }
    Ok(first)
}

/// New passphrase for `vault passwd`: `OTPFORGE_NEW_PASSPHRASE`, else asked twice.
fn new_passphrase_for_change() -> Result<Zeroizing<String>> {
    if let Ok(p) = std::env::var("OTPFORGE_NEW_PASSPHRASE") {
        if !p.is_empty() {
            return Ok(Zeroizing::new(p));
        }
    }
    if !io::stdin().is_terminal() {
        return Err(Error::Vault(
            "new passphrase required: set OTPFORGE_NEW_PASSPHRASE or run in an interactive terminal"
                .into(),
        ));
    }
    eprint!("New vault passphrase: ");
    io::stderr().flush()?;
    let first = Zeroizing::new(rpassword::read_password()?);
    eprint!("Repeat new passphrase: ");
    io::stderr().flush()?;
    let again = Zeroizing::new(rpassword::read_password()?);
    if *first != *again {
        return Err(Error::Vault("passphrases do not match".into()));
    }
    Ok(first)
}

fn vault_path(cli: &Cli) -> Result<PathBuf> {
    match &cli.vault {
        Some(p) => Ok(p.clone()),
        None => Vault::default_path(),
    }
}

fn load_vault(path: &Path) -> Result<Vault> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = std::fs::metadata(path) {
            if meta.permissions().mode() & 0o077 != 0 {
                eprintln!(
                    "warning: {} is accessible by other users; run `chmod 600` on it",
                    path.display()
                );
            }
        }
    }
    if passphrase::key_file_exposed(path) {
        eprintln!(
            "warning: {} can be read by other users; run `chmod 600` on it",
            passphrase::key_file_path(path).display()
        );
    }
    let source = std::cell::Cell::new(None::<PassphraseSource>);
    let loaded = Vault::load(path, || match passphrase::resolve(path)? {
        Some((pass, from)) => {
            source.set(Some(from));
            Ok(pass)
        }
        None => prompt_passphrase("Vault passphrase: "),
    });
    match (loaded, source.get()) {
        (Err(Error::Vault(m)), Some(PassphraseSource::Remembered))
            if m.contains("wrong passphrase") && io::stdin().is_terminal() =>
        {
            eprintln!("note: the remembered passphrase no longer opens this vault (was it changed on another device?). Enter the current one; `otpforge vault remember` updates the remembered copy.");
            Vault::load(path, || prompt_passphrase("Vault passphrase: "))
        }
        (Err(Error::Vault(m)), Some(from)) if m.contains("wrong passphrase") => {
            let fix = match from {
                PassphraseSource::Remembered => "run `otpforge vault forget`, then use the current passphrase (and `otpforge vault remember` again)",
                _ => "check that value",
            };
            Err(Error::Vault(format!(
                "{m}: the passphrase used came from {}; {fix}",
                from.describe()
            )))
        }
        (other, _) => other,
    }
}

/// Loads the vault for reading and, with `auto_sync = always`, pulls remote changes first.
fn load_vault_synced(path: &Path) -> Result<Vault> {
    let mut vault = load_vault(path)?;
    sync_cmds::auto_pull(&mut vault, path);
    Ok(vault)
}

fn check_reserved(name: &str) -> Result<()> {
    vault::validate_name(name)?;
    let cmd = Cli::command();
    let reserved = cmd.get_subcommands().any(|c| {
        c.get_name().eq_ignore_ascii_case(name)
            || c.get_all_aliases().any(|a| a.eq_ignore_ascii_case(name))
    }) || name.eq_ignore_ascii_case("help");
    if reserved {
        Err(Error::InvalidName(name.to_owned()))
    } else {
        Ok(())
    }
}

fn read_secret(source: &SecretSource) -> Result<Secret> {
    if source.secret_stdin {
        let line = read_line_secret("Secret: ")?;
        return Secret::from_base32(line.trim());
    }
    match &source.secret {
        Some(s) => Secret::from_base32(s),
        None => Err(Error::MissingSecret),
    }
}

/// Secret and parameters from a saved account or from --secret.
fn resolve(
    name: Option<&str>,
    source: &SecretSource,
    otp_args: &OtpArgs,
    vault_file: &Path,
) -> Result<(Secret, TotpParams)> {
    match name {
        Some(name) => {
            let vault = load_vault_synced(vault_file)?;
            let entry = vault.find(name)?;
            Ok((entry.secret()?, entry.params()?))
        }
        None => Ok((read_secret(source)?, otp_args.params()?)),
    }
}

fn write_private(path: &Path, contents: &str, force: bool) -> Result<()> {
    let mut opts = OpenOptions::new();
    opts.write(true);
    if force {
        opts.create(true).truncate(true);
    } else {
        opts.create_new(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path).map_err(|e| {
        if e.kind() == io::ErrorKind::AlreadyExists {
            Error::OutputExists(path.display().to_string())
        } else {
            Error::Io(e)
        }
    })?;
    file.write_all(contents.as_bytes())?;
    file.flush()?;
    Ok(())
}

fn copy_to_clipboard(code: &str) -> Result<()> {
    clipboard::copy(code)?;
    eprintln!("copied to clipboard");
    Ok(())
}

fn bin_name() -> String {
    std::env::args_os()
        .next()
        .and_then(|a| {
            Path::new(&a)
                .file_stem()
                .map(|s| s.to_string_lossy().into_owned())
        })
        .filter(|n| n.eq_ignore_ascii_case("otp"))
        .map(|_| "otp".to_owned())
        .unwrap_or_else(|| "otpforge".to_owned())
}

fn print_code(entry: &Entry, now: u64, verbose: bool, copy: bool) -> Result<()> {
    let code = entry.code(now)?;
    let remaining = otp::seconds_remaining(now, entry.period);
    let mut out = io::stdout().lock();
    if verbose {
        writeln!(out, "{code} (valid for {remaining}s)")?;
    } else {
        writeln!(out, "{code}")?;
        if io::stderr().is_terminal() {
            eprintln!("valid for {remaining}s");
        }
    }
    drop(out);
    if copy {
        copy_to_clipboard(&code)?;
    }
    Ok(())
}

// --------------------------------------------------------------- commands

fn add(args: &AddArgs, path: &Path) -> Result<()> {
    check_reserved(&args.name)?;
    let input = match &args.input {
        Some(s) => Zeroizing::new(s.clone()),
        None => read_line_secret("Secret or otpauth:// URI: ")?,
    };
    let input = input.trim();
    if input.is_empty() {
        return Err(Error::MissingSecret);
    }
    let (secret, issuer, account, mut params) = if input
        .get(..10)
        .is_some_and(|p| p.eq_ignore_ascii_case("otpauth://"))
    {
        let parsed = uri::parse_totp_uri(input)?;
        (parsed.secret, parsed.issuer, parsed.account, parsed.params)
    } else {
        (
            Secret::from_base32(input)?,
            None,
            None,
            TotpParams::default(),
        )
    };
    if let Some(a) = args.algorithm {
        params.algorithm = a.into();
    }
    if let Some(d) = args.digits {
        params.digits = d;
    }
    if let Some(p) = args.period {
        params.period = p;
    }
    let now = unix_now()?;
    let entry = Entry::new(
        &args.name,
        &secret,
        args.issuer.as_deref().or(issuer.as_deref()),
        args.account.as_deref().or(account.as_deref()),
        params,
        now,
    )?;
    let mut vault = load_vault(path)?;
    vault.add(entry.clone(), args.force)?;
    vault.save(path)?;
    sync_cmds::auto_push(&vault, path);

    let mut out = io::stdout().lock();
    writeln!(
        out,
        "Added '{}'{}.",
        entry.name,
        if vault.is_encrypted() {
            " (vault is encrypted)"
        } else {
            ""
        }
    )?;
    writeln!(
        out,
        "Current code: {} (valid for {}s)",
        entry.code(now)?,
        otp::seconds_remaining(now, entry.period)
    )?;
    drop(out);
    if args.copy {
        copy_to_clipboard(&entry.code(now)?)?;
    }
    Ok(())
}

fn list(args: &ListArgs, path: &Path) -> Result<()> {
    let vault = load_vault_synced(path)?;
    if vault.entries().is_empty() {
        eprintln!("No accounts saved. Add one with `otpforge add NAME`.");
        return Ok(());
    }
    let now = unix_now()?;
    let rows: Vec<[String; 5]> = vault
        .entries()
        .iter()
        .map(|e| {
            let (code, ttl) = if args.codes {
                (
                    e.code(now).unwrap_or_else(|_| "error".into()),
                    format!("{}s", otp::seconds_remaining(now, e.period)),
                )
            } else {
                (String::new(), String::new())
            };
            [
                e.name.clone(),
                e.issuer.clone().unwrap_or_default(),
                e.account.clone().unwrap_or_default(),
                code,
                ttl,
            ]
        })
        .collect();
    let headers = ["NAME", "ISSUER", "ACCOUNT", "CODE", "TTL"];
    let cols = if args.codes { 5 } else { 3 };
    let widths: Vec<usize> = (0..cols)
        .map(|i| {
            rows.iter()
                .map(|r| r[i].chars().count())
                .chain(std::iter::once(headers[i].len()))
                .max()
                .unwrap_or(0)
        })
        .collect();
    let mut out = io::stdout().lock();
    let line = |cells: Vec<&str>| -> String {
        cells
            .iter()
            .enumerate()
            .map(|(i, c)| format!("{c:<w$}", w = widths[i]))
            .collect::<Vec<_>>()
            .join("  ")
            .trim_end()
            .to_owned()
    };
    writeln!(out, "{}", line(headers[..cols].to_vec()))?;
    for r in &rows {
        writeln!(
            out,
            "{}",
            line(r[..cols].iter().map(String::as_str).collect())
        )?;
    }
    Ok(())
}

fn remove(args: &RemoveArgs, path: &Path) -> Result<()> {
    let mut vault = load_vault(path)?;
    let name = vault
        .entries()
        .iter()
        .find(|e| e.name.eq_ignore_ascii_case(&args.name))
        .map(|e| e.name.clone())
        .ok_or_else(|| Error::EntryNotFound(args.name.clone()))?;
    if !args.yes {
        if !io::stdin().is_terminal() {
            return Err(Error::Usage(
                "refusing to remove without confirmation: pass --yes".into(),
            ));
        }
        eprint!("Remove '{name}'? You may lose access to the service. [y/N] ");
        io::stderr().flush()?;
        let mut answer = String::new();
        io::stdin().lock().read_line(&mut answer)?;
        if !matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
            eprintln!("Aborted.");
            return Ok(());
        }
    }
    vault.remove(&name)?;
    vault.save(path)?;
    sync_cmds::auto_push(&vault, path);
    println!("Removed '{name}'.");
    Ok(())
}

fn export(args: &ExportArgs, path: &Path) -> Result<()> {
    let vault = load_vault_synced(path)?;
    let mut out = io::stdout().lock();
    if args.all {
        if io::stdout().is_terminal() {
            eprintln!(
                "warning: these URIs contain your secrets; do not paste them anywhere untrusted"
            );
        }
        for entry in vault.entries() {
            writeln!(out, "{}", entry.uri()?)?;
        }
        return Ok(());
    }
    let name = args
        .name
        .as_deref()
        .ok_or_else(|| Error::Usage("give an account name or --all".into()))?;
    let provisioning = vault.find(name)?.uri()?;
    writeln!(out, "{provisioning}")?;
    if args.qr {
        writeln!(
            out,
            "\n{}",
            qr::render_terminal(&provisioning, args.qr_light)?
        )?;
    }
    Ok(())
}

#[derive(Args, Debug)]
struct ImportArgs {
    /// File with one otpauth:// URI per line (`-` reads standard input)
    file: PathBuf,
    /// Replace accounts that already exist instead of skipping them
    #[arg(long)]
    force: bool,
}

/// Account name derived from a URI: issuer (or account), lower-cased, only allowed characters.
fn name_from_uri(parsed: &uri::ParsedUri) -> String {
    let base = parsed
        .issuer
        .as_deref()
        .or(parsed.account.as_deref())
        .unwrap_or("imported");
    let mut name: String = base
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '@') {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    name = name.trim_matches('-').to_owned();
    name.truncate(48);
    if name.is_empty() || check_reserved(&name).is_err() {
        name = format!("acct-{name}").trim_end_matches('-').to_owned();
    }
    name
}

fn import(args: &ImportArgs, path: &Path) -> Result<()> {
    let text = if args.file.as_os_str() == "-" {
        let mut buf = String::new();
        io::Read::read_to_string(&mut io::stdin().lock(), &mut buf)?;
        Zeroizing::new(buf)
    } else {
        Zeroizing::new(std::fs::read_to_string(&args.file)?)
    };
    let mut vault = load_vault(path)?;
    let now = unix_now()?;
    let (mut added, mut skipped) = (Vec::new(), 0usize);
    for (n, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let parsed =
            uri::parse_totp_uri(line).map_err(|e| Error::Usage(format!("line {}: {e}", n + 1)))?;
        let base = name_from_uri(&parsed);
        let mut name = base.clone();
        let mut suffix = 1;
        while vault
            .find(&name)
            .is_ok_and(|e| e.name.eq_ignore_ascii_case(&name))
            && !args.force
        {
            suffix += 1;
            if suffix > 99 {
                break;
            }
            name = format!("{base}-{suffix}");
        }
        // The secret is the identity of a credential; labels may differ between exports.
        let same_secret = vault
            .entries()
            .iter()
            .any(|e| e.secret().map(|s| s == parsed.secret).unwrap_or(false));
        if same_secret && !args.force {
            skipped += 1;
            continue;
        }
        let entry = Entry::new(
            &name,
            &parsed.secret,
            parsed.issuer.as_deref(),
            parsed.account.as_deref(),
            parsed.params,
            now,
        )?;
        vault.add(entry, args.force)?;
        added.push(name);
    }
    if added.is_empty() {
        println!("Nothing imported ({skipped} duplicate(s) skipped).");
        return Ok(());
    }
    vault.save(path)?;
    sync_cmds::auto_push(&vault, path);
    println!(
        "Imported {} account(s): {}{}",
        added.len(),
        added.join(", "),
        if skipped > 0 {
            format!(" ({skipped} duplicate(s) skipped)")
        } else {
            String::new()
        }
    );
    Ok(())
}

fn show(name: &str, path: &Path, copy: bool, verbose: bool) -> Result<()> {
    let vault = load_vault_synced(path)?;
    let entry = vault.find(name)?;
    print_code(entry, unix_now()?, verbose, copy)
}

fn code(args: &CodeArgs, path: &Path) -> Result<()> {
    let now = match args.time {
        Some(t) => t,
        None => unix_now()?,
    };
    if let Some(name) = &args.name {
        let vault = load_vault_synced(path)?;
        return print_code(vault.find(name)?, now, args.verbose, args.copy);
    }
    let secret = read_secret(&args.source)?;
    let params = args.otp.params()?;
    let value = otp::totp(&secret, now, &params)?;
    let mut out = io::stdout().lock();
    if args.verbose {
        writeln!(
            out,
            "{value} (valid for {}s)",
            otp::seconds_remaining(now, params.period)
        )?;
    } else {
        writeln!(out, "{value}")?;
    }
    drop(out);
    if args.copy {
        copy_to_clipboard(&value)?;
    }
    Ok(())
}

fn verify(args: &VerifyArgs, path: &Path) -> Result<ExitCode> {
    let (secret, params) = resolve(args.name.as_deref(), &args.source, &args.otp, path)?;
    let now = match args.time {
        Some(t) => t,
        None => unix_now()?,
    };
    let mut out = io::stdout().lock();
    match otp::verify(&secret, &args.code, now, &params, args.window)? {
        Some(offset) => {
            writeln!(out, "valid (step offset: {offset})")?;
            Ok(ExitCode::SUCCESS)
        }
        None => {
            writeln!(out, "invalid")?;
            Ok(ExitCode::from(1))
        }
    }
}

fn generate(args: &GenerateArgs, vault_file: &Path) -> Result<()> {
    if args.qr && matches!(args.format, Format::Json) {
        return Err(Error::Usage(
            "--qr cannot be combined with --format json (use --qr-svg instead)".into(),
        ));
    }
    if let Some(name) = &args.save {
        check_reserved(name)?;
    }
    let params = args.otp.params()?;
    let secret = Secret::generate(args.bytes as usize)?;
    let issuer = args.issuer.as_deref().map(str::trim);
    let account = args.account.trim();
    let provisioning = uri::totp_uri(&secret, account, issuer, &params)?;
    let now = unix_now()?;
    let code = otp::totp(&secret, now, &params)?;
    let backup_codes = if args.backup_codes > 0 {
        backup::generate(args.backup_codes as usize, args.backup_length as usize)?
    } else {
        Vec::new()
    };

    if let Some(name) = &args.save {
        let entry = Entry::new(name, &secret, issuer, Some(account), params, now)?;
        let mut vault = load_vault(vault_file)?;
        vault.add(entry, args.force)?;
        vault.save(vault_file)?;
        sync_cmds::auto_push(&vault, vault_file);
    }
    if let Some(path) = &args.qr_svg {
        write_private(path, &qr::render_svg(&provisioning)?, args.force)?;
    }

    let mut out = io::stdout().lock();
    match args.format {
        Format::Json => {
            let payload = GenerateOutput {
                account,
                issuer,
                secret: secret.to_base32(),
                uri: provisioning,
                algorithm: params.algorithm.as_str(),
                digits: params.digits,
                period: params.period,
                current_code: code,
                backup_codes,
                qr_svg: args.qr_svg.as_ref().map(|p| p.display().to_string()),
                saved_as: args.save.as_deref(),
            };
            serde_json::to_writer_pretty(&mut out, &payload).map_err(io::Error::other)?;
            writeln!(out)?;
        }
        Format::Text => {
            writeln!(out, "Account:    {account}")?;
            if let Some(issuer) = issuer {
                writeln!(out, "Issuer:     {issuer}")?;
            }
            writeln!(out, "Secret:     {}", secret.to_base32())?;
            writeln!(out, "URI:        {provisioning}")?;
            writeln!(
                out,
                "Parameters: {}, {} digits, {}s period",
                params.algorithm, params.digits, params.period
            )?;
            writeln!(
                out,
                "Current:    {code} (valid for {}s)",
                otp::seconds_remaining(now, params.period)
            )?;
            if let Some(name) = &args.save {
                writeln!(out, "Saved as:   {name}  (run `otpforge {name}` for codes)")?;
            }
            if let Some(path) = &args.qr_svg {
                writeln!(out, "QR (SVG):   {}", path.display())?;
            }
            if !backup_codes.is_empty() {
                writeln!(out, "\nBackup codes (store offline, each works once):")?;
                for (i, c) in backup_codes.iter().enumerate() {
                    writeln!(out, "  {:>3}. {c}", i + 1)?;
                }
            }
            if args.qr {
                writeln!(
                    out,
                    "\n{}",
                    qr::render_terminal(&provisioning, args.qr_light)?
                )?;
            }
        }
    }
    out.flush()?;
    Ok(())
}

fn vault_status(path: &Path) -> Result<()> {
    let mut out = io::stdout().lock();
    writeln!(out, "Vault file:   {}", path.display())?;
    match Vault::peek(path)? {
        None => writeln!(
            out,
            "State:        not created yet (the first `otpforge add` creates it)"
        )?,
        Some(info) => writeln!(
            out,
            "State:        format version {}, {}",
            info.version,
            if info.encrypted {
                "encrypted"
            } else {
                "NOT encrypted (file permissions only; sync needs `otpforge vault encrypt`)"
            }
        )?,
    }
    let set = |v: &str| std::env::var_os(v).is_some_and(|x| !x.is_empty());
    writeln!(out, "Passphrase sources, in the order they are tried:")?;
    for var in [
        "OTPFORGE_PASSPHRASE",
        "OTPFORGE_PASSPHRASE_FILE",
        "OTPFORGE_PASSPHRASE_COMMAND",
    ] {
        writeln!(
            out,
            "  {var:<28} {}",
            if set(var) { "set" } else { "not set" }
        )?;
    }
    let key_file = passphrase::key_file_path(path);
    writeln!(
        out,
        "  remembered on this device    {}",
        if key_file.exists() {
            format!("yes ({})", key_file.display())
        } else {
            "no (`otpforge vault remember`)".to_owned()
        }
    )?;
    writeln!(
        out,
        "  prompt                       otherwise, on a terminal"
    )?;
    match otpforge::remote::RemoteConfig::load(&otpforge::remote::config_path(path))? {
        Some(cfg) => writeln!(
            out,
            "Sync remote:  {} (auto-sync: {})",
            cfg.describe(),
            cfg.auto_sync
        )?,
        None => writeln!(out, "Sync remote:  not configured (`otpforge remote set`)")?,
    }
    Ok(())
}

fn vault_cmd(cmd: &VaultCommand, path: &Path) -> Result<()> {
    match cmd {
        VaultCommand::Path => {
            println!("{}", path.display());
            Ok(())
        }
        VaultCommand::Status => vault_status(path),
        VaultCommand::Encrypt { generate_key } => {
            let mut vault = load_vault(path)?;
            if vault.is_encrypted() {
                return Err(Error::Vault("vault is already encrypted".into()));
            }
            if *generate_key {
                let key = passphrase::generate_key()?;
                vault.set_passphrase(Some(key.clone()))?;
                vault.save(path)?;
                let key_file = passphrase::remember(path, &key)?;
                sync_cmds::auto_push(&vault, path);
                println!("Vault encrypted with a generated key: {}", path.display());
                println!("\nKey (keep a copy somewhere safe: it is needed to add other devices and to recover):");
                println!("  {}\n", key.as_str());
                println!(
                    "It is remembered on this device in {} (plain text, readable only by you),\nso you will not be asked for it here. On another device run `otpforge sync` and enter the key.",
                    key_file.display()
                );
                return Ok(());
            }
            let typed = new_passphrase()?;
            vault.set_passphrase(Some(typed.clone()))?;
            vault.save(path)?;
            sync_cmds::auto_push(&vault, path);
            println!("Vault encrypted: {}", path.display());
            if std::env::var_os("OTPFORGE_PASSPHRASE").is_none() {
                offer_to_remember(path, &typed);
            }
            Ok(())
        }
        VaultCommand::Passwd { generate_key } => {
            let vault = load_vault(path)?;
            if !vault.is_encrypted() {
                return Err(Error::Vault(
                    "the vault is not encrypted; use `otpforge vault encrypt` first".into(),
                ));
            }
            let was_remembered = passphrase::key_file_path(path).exists();
            let new = if *generate_key {
                passphrase::generate_key()?
            } else {
                new_passphrase_for_change()?
            };
            // Validate the new passphrase before anything is touched.
            let mut probe = vault.clone();
            probe.set_passphrase(Some(new.clone()))?;
            match sync_cmds::rotate(&vault, path, &new)? {
                Some(_) => {}
                None => probe.save(path)?,
            }
            println!("Passphrase changed: {}", path.display());
            if *generate_key || was_remembered {
                passphrase::remember(path, &new)?;
                if *generate_key {
                    println!("\nNew key (keep a copy somewhere safe; enter it on your other devices):\n  {}", new.as_str());
                } else {
                    println!("Updated the passphrase remembered on this device.");
                }
            }
            Ok(())
        }
        VaultCommand::Remember => {
            let vault = load_vault(path)?;
            let Some(pass) = vault.passphrase() else {
                return Err(Error::Vault(
                    "the vault is not encrypted, so there is no passphrase to remember".into(),
                ));
            };
            let file = passphrase::remember(path, pass)?;
            println!("Passphrase remembered in {}", file.display());
            println!("It is stored in plain text, readable only by you, and never synced: anyone who can read that file can open this vault. Undo with `otpforge vault forget`.");
            Ok(())
        }
        VaultCommand::Forget => {
            if passphrase::forget(path)? {
                println!("The remembered passphrase was removed; you will be asked for it again.");
            } else {
                println!("No passphrase was remembered on this device.");
            }
            Ok(())
        }
        VaultCommand::Key => match passphrase::remembered(path)? {
            Some(pass) => {
                println!("{}", pass.as_str());
                Ok(())
            }
            None => Err(Error::Vault(
                "no passphrase is remembered on this device; run `otpforge vault remember` first"
                    .into(),
            )),
        },
        VaultCommand::Decrypt => {
            let mut vault = load_vault(path)?;
            if !vault.is_encrypted() {
                return Err(Error::Vault("vault is not encrypted".into()));
            }
            vault.set_passphrase(None)?;
            vault.save(path)?;
            sync_cmds::auto_push(&vault, path);
            if passphrase::forget(path)? {
                println!("The remembered passphrase was removed (it no longer applies).");
            }
            println!(
                "Vault decrypted (now protected by file permissions only): {}",
                path.display()
            );
            Ok(())
        }
    }
}

fn run(cli: Cli) -> Result<ExitCode> {
    if let Command::Completions { shell } = &cli.command {
        let mut cmd = Cli::command();
        clap_complete::generate(*shell, &mut cmd, bin_name(), &mut io::stdout());
        return Ok(ExitCode::SUCCESS);
    }
    if cli.copy && !matches!(cli.command, Command::External(_)) {
        return Err(Error::Usage(
            "-c before a subcommand only applies to `NAME`; put it after the subcommand".into(),
        ));
    }
    let path = vault_path(&cli)?;
    if cli.no_sync {
        sync_cmds::disable_auto_sync();
    }
    match &cli.command {
        Command::Add(a) => add(a, &path)?,
        Command::List(a) => list(a, &path)?,
        Command::Remove(a) => remove(a, &path)?,
        Command::Export(a) => export(a, &path)?,
        Command::Generate(a) => generate(a, &path)?,
        Command::Import(a) => import(a, &path)?,
        Command::Sync(a) => sync_cmds::sync_cmd(a, &path)?,
        Command::Remote(c) => sync_cmds::remote_cmd(c, &path)?,
        Command::Code(a) => code(a, &path)?,
        Command::Verify(a) => return verify(a, &path),
        Command::Vault(c) => vault_cmd(c, &path)?,
        Command::External(args) => {
            let mut copy = cli.copy;
            let mut verbose = false;
            let mut name: Option<&str> = None;
            for arg in args {
                match arg.as_str() {
                    "-c" | "--copy" => copy = true,
                    "-v" | "--verbose" => verbose = true,
                    "--no-sync" => sync_cmds::disable_auto_sync(),
                    opt if opt.starts_with('-') => {
                        return Err(Error::Usage(format!(
                            "unknown option '{opt}'; run `otpforge --help`"
                        )))
                    }
                    n if name.is_none() => name = Some(n),
                    _ => {
                        return Err(Error::Usage(
                            "unknown command; run `otpforge --help` (or `otpforge NAME` for a saved account)"
                                .into(),
                        ))
                    }
                }
            }
            let name = name.ok_or_else(|| Error::Usage("missing account name".into()))?;
            show(name, &path, copy, verbose)?
        }
        Command::Completions { .. } => unreachable!("handled above"),
    }
    Ok(ExitCode::SUCCESS)
}

pub(crate) fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    if args.len() == 2 && (args[1] == "-V" || args[1] == "--version") {
        let version = colorful_version!();
        version.print_and_exit();
    }
    match run(Cli::parse()) {
        Ok(code) => code,
        Err(Error::Io(e)) if e.kind() == io::ErrorKind::BrokenPipe => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(2)
        }
    }
}
