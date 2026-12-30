//! Remote storage for syncing the (always encrypted) vault between devices.
//!
//! A remote only ever stores the opaque, passphrase-encrypted vault file plus a
//! version tag used for optimistic concurrency. Credentials for the remote are
//! never written to the config file: they come from the environment, a
//! `password_cmd`, or an interactive prompt.

mod file;
#[cfg(feature = "postgres")]
mod postgres;

use std::fmt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::vault::atomic_write;

/// Default table used by the PostgreSQL backend.
pub const DEFAULT_TABLE: &str = "otpforge_vaults";
/// Default row id: one row per vault, so one database can serve many vaults.
pub const DEFAULT_VAULT_ID: &str = "default";
/// Remote blobs larger than this are rejected as corrupt.
pub const MAX_BLOB_BYTES: usize = 4 * 1024 * 1024;

/// A vault file as stored remotely.
#[derive(Debug, Clone)]
pub struct RemoteBlob {
    /// Opaque version tag (PostgreSQL: revision counter, file: SHA-256).
    pub version: String,
    /// The vault file bytes.
    pub data: Vec<u8>,
}

/// A place the encrypted vault can be synced to.
pub trait Remote {
    /// Human-readable description without secrets.
    fn describe(&self) -> String;
    /// Cheap check of the current remote version; `None` if nothing is stored yet.
    fn version(&mut self) -> Result<Option<String>>;
    /// Downloads the stored vault, if any.
    fn load(&mut self) -> Result<Option<RemoteBlob>>;
    /// Stores `data` if the remote is still at `expected` (`None` = must not exist yet).
    /// Returns the new version, or [`Error::Conflict`] if the remote changed meanwhile.
    fn store(&mut self, data: &[u8], expected: Option<&str>) -> Result<String>;
    /// Creates the table / directory if needed.
    fn init(&mut self) -> Result<()>;
    /// Connectivity report for `otpforge remote test` (one line per fact, no secrets).
    fn diagnose(&mut self) -> Result<Vec<String>> {
        Ok(vec![format!(
            "version: {}",
            self.version()?
                .unwrap_or_else(|| "(nothing stored yet)".into())
        )])
    }
}

/// TLS behaviour for the PostgreSQL backend (same names as libpq's `sslmode`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SslMode {
    /// No TLS. Only acceptable on a trusted private network.
    Disable,
    /// TLS without verifying the server certificate (encrypts, does not authenticate).
    Require,
    /// TLS, certificate chain verified against the CA, host name not checked.
    VerifyCa,
    /// TLS, certificate chain and host name verified.
    #[default]
    VerifyFull,
}

impl SslMode {
    /// The libpq-style name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Disable => "disable",
            Self::Require => "require",
            Self::VerifyCa => "verify-ca",
            Self::VerifyFull => "verify-full",
        }
    }
}

impl fmt::Display for SslMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for SslMode {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "disable" => Ok(Self::Disable),
            "require" => Ok(Self::Require),
            "verify-ca" => Ok(Self::VerifyCa),
            "verify-full" => Ok(Self::VerifyFull),
            other => Err(Error::Remote(format!(
                "unknown sslmode '{other}' (expected disable, require, verify-ca or verify-full)"
            ))),
        }
    }
}

/// When the CLI syncs on its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AutoSync {
    /// Only `otpforge sync` syncs.
    Off,
    /// Sync after every change (add, remove, import, ...). Default.
    #[default]
    Write,
    /// Also check the remote before reading codes.
    Always,
}

impl fmt::Display for AutoSync {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Off => "off",
            Self::Write => "write",
            Self::Always => "always",
        })
    }
}

impl FromStr for AutoSync {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "off" => Ok(Self::Off),
            "write" => Ok(Self::Write),
            "always" => Ok(Self::Always),
            other => Err(Error::Remote(format!(
                "unknown auto-sync mode '{other}' (expected off, write or always)"
            ))),
        }
    }
}

fn default_port() -> u16 {
    5432
}
fn default_table() -> String {
    DEFAULT_TABLE.to_owned()
}
fn default_vault_id() -> String {
    DEFAULT_VAULT_ID.to_owned()
}
fn default_connect_timeout() -> u64 {
    8
}
fn default_sync_timeout() -> u64 {
    20
}

/// PostgreSQL connection settings. Contains no password.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PgConfig {
    /// Host name or IP address (a Tailscale MagicDNS name works).
    pub host: String,
    /// TCP port.
    #[serde(default = "default_port")]
    pub port: u16,
    /// Database name.
    pub dbname: String,
    /// Role name.
    pub user: String,
    /// TLS mode.
    #[serde(default)]
    pub sslmode: SslMode,
    /// PEM file with the CA certificate(s) to trust instead of the bundled web roots.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sslrootcert: Option<PathBuf>,
    /// PEM client certificate for mutual TLS.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sslcert: Option<PathBuf>,
    /// PEM private key for `sslcert`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sslkey: Option<PathBuf>,
    /// Table name, optionally schema-qualified.
    #[serde(default = "default_table")]
    pub table: String,
    /// Row id of this vault inside the table.
    #[serde(default = "default_vault_id")]
    pub vault_id: String,
    /// Command (argv, no shell) printing the password or token on stdout.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_cmd: Option<Vec<String>>,
    /// Connection timeout in seconds.
    #[serde(default = "default_connect_timeout")]
    pub connect_timeout_secs: u64,
    /// The password is stored in the encrypted vault (`otpforge remote set --password`).
    #[serde(default, skip_serializing_if = "is_false")]
    pub password_in_vault: bool,
}

fn is_false(v: &bool) -> bool {
    !*v
}

/// Directory/file backend settings (NAS, Syncthing, Dropbox, USB stick, tests).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileConfig {
    /// Path of the shared vault file.
    pub path: PathBuf,
}

/// Which backend to use.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "backend", rename_all = "lowercase")]
#[allow(clippy::large_enum_variant)] // one value per process; boxing would only complicate the API
pub enum BackendConfig {
    /// PostgreSQL.
    Postgres(PgConfig),
    /// A shared file.
    File(FileConfig),
}

/// Contents of `<vault>.remote.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteConfig {
    /// Backend settings.
    #[serde(flatten)]
    pub backend: BackendConfig,
    /// Automatic sync behaviour.
    #[serde(default)]
    pub auto_sync: AutoSync,
    /// Upper bound for one sync run in seconds.
    #[serde(default = "default_sync_timeout")]
    pub sync_timeout_secs: u64,
}

/// `<vault stem>.<suffix>.json` next to the vault file.
pub fn sibling_path(vault: &Path, suffix: &str) -> PathBuf {
    let stem = vault
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "vault".into());
    vault.with_file_name(format!("{stem}.{suffix}.json"))
}

/// Location of the remote configuration for a vault file.
pub fn config_path(vault: &Path) -> PathBuf {
    sibling_path(vault, "remote")
}

/// Location of the sync bookkeeping file for a vault file.
pub fn state_path(vault: &Path) -> PathBuf {
    sibling_path(vault, "sync")
}

fn valid_ident(part: &str) -> bool {
    let mut chars = part.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_alphabetic() || c == '_')
        && part.len() <= 63
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Splits `schema.table` / `table` after validating each identifier.
pub fn split_table(table: &str) -> Result<(Option<&str>, &str)> {
    let bad = || {
        Error::Remote(format!(
            "invalid table name '{table}': use letters, digits and underscores, optionally as schema.table"
        ))
    };
    match table.split_once('.') {
        Some((schema, name)) if valid_ident(schema) && valid_ident(name) => {
            Ok((Some(schema), name))
        }
        None if valid_ident(table) => Ok((None, table)),
        _ => Err(bad()),
    }
}

impl PgConfig {
    /// Verifies that the configured `password_cmd` program exists on this computer.
    pub fn check_password_cmd(&self) -> Result<()> {
        match &self.password_cmd {
            Some(cmd) if resolve_program(&cmd[0]).is_none() => {
                Err(Error::Remote(not_found_message(&cmd[0])))
            }
            _ => Ok(()),
        }
    }

    /// Checks all fields for sanity.
    pub fn validate(&self) -> Result<()> {
        let bad = |m: &str| Err(Error::Remote(m.to_owned()));
        if self.host.trim().is_empty() {
            return bad("host must not be empty");
        }
        if self.dbname.trim().is_empty() {
            return bad("database name must not be empty");
        }
        if self.user.trim().is_empty() {
            return bad("user must not be empty");
        }
        split_table(&self.table)?;
        if self.vault_id.is_empty()
            || self.vault_id.len() > 128
            || !self
                .vault_id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '@' | ':' | '-'))
        {
            return bad("vault id must be 1-128 characters from A-Z a-z 0-9 . _ @ : -");
        }
        if self.sslcert.is_some() != self.sslkey.is_some() {
            return bad("sslcert and sslkey must be set together");
        }
        if !(1..=120).contains(&self.connect_timeout_secs) {
            return bad("connect timeout must be between 1 and 120 seconds");
        }
        if let Some(cmd) = &self.password_cmd {
            if cmd.is_empty() || cmd[0].trim().is_empty() {
                return bad("password_cmd must not be empty");
            }
        }
        Ok(())
    }
}

impl RemoteConfig {
    /// Checks the whole configuration.
    pub fn validate(&self) -> Result<()> {
        if !(1..=600).contains(&self.sync_timeout_secs) {
            return Err(Error::Remote(
                "sync timeout must be between 1 and 600 seconds".into(),
            ));
        }
        match &self.backend {
            BackendConfig::Postgres(pg) => pg.validate(),
            BackendConfig::File(f) if f.path.as_os_str().is_empty() => {
                Err(Error::Remote("file path must not be empty".into()))
            }
            BackendConfig::File(_) => Ok(()),
        }
    }

    /// Reads the configuration; `None` if the file does not exist.
    pub fn load(path: &Path) -> Result<Option<Self>> {
        match std::fs::read(path) {
            Ok(raw) => {
                let cfg: Self = serde_json::from_slice(&raw).map_err(|e| {
                    Error::Remote(format!(
                        "{} is not a valid remote config: {e}",
                        path.display()
                    ))
                })?;
                cfg.validate()?;
                Ok(Some(cfg))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// Writes the configuration atomically with mode `0600`.
    pub fn save(&self, path: &Path) -> Result<()> {
        self.validate()?;
        atomic_write(path, &serde_json::to_vec_pretty(self)?)
    }

    /// One-line description without secrets.
    pub fn describe(&self) -> String {
        match &self.backend {
            BackendConfig::Postgres(pg) => format!(
                "postgres://{}@{}:{}/{} (table {}, id {}, sslmode {})",
                pg.user, pg.host, pg.port, pg.dbname, pg.table, pg.vault_id, pg.sslmode
            ),
            BackendConfig::File(f) => format!("file://{}", f.path.display()),
        }
    }
}

/// Where a database password came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasswordSource {
    /// An environment variable (`OTPFORGE_REMOTE_PASSWORD` or `PGPASSWORD`).
    Environment(&'static str),
    /// The configured `password_cmd`.
    Command,
    /// Stored in the encrypted vault (`otpforge remote set --password`).
    Vault,
    /// Typed at a prompt.
    Prompt,
}

const PASSWORD_CMD_HINT: &str = "--password-cmd must be a PROGRAM that prints the password (for example \
    `pass show otpforge-db` or `op read op://Private/otpforge-db/password`), not the password itself. \
    To keep the password in the encrypted vault use `otpforge remote set --password`; \
    or set the OTPFORGE_REMOTE_PASSWORD environment variable";

/// Finds the password/token for the PostgreSQL backend.
///
/// Order: `OTPFORGE_REMOTE_PASSWORD`, `PGPASSWORD`, the configured `password_cmd`, the password
/// `stored` in the encrypted vault, then `prompt` (if given). `None` means "connect without a
/// password" (e.g. client-certificate authentication).
pub fn resolve_password(
    cfg: &PgConfig,
    stored: Option<&Zeroizing<String>>,
    prompt: Option<&dyn Fn() -> Result<Zeroizing<String>>>,
) -> Result<Option<(Zeroizing<String>, PasswordSource)>> {
    for var in ["OTPFORGE_REMOTE_PASSWORD", "PGPASSWORD"] {
        if let Ok(v) = std::env::var(var) {
            if !v.is_empty() {
                return Ok(Some((Zeroizing::new(v), PasswordSource::Environment(var))));
            }
        }
    }
    if let Some(cmd) = &cfg.password_cmd {
        return run_password_cmd(cmd).map(|p| Some((p, PasswordSource::Command)));
    }
    if let Some(p) = stored {
        return Ok(Some((p.clone(), PasswordSource::Vault)));
    }
    match prompt {
        Some(ask) => ask().map(|p| Some((p, PasswordSource::Prompt))),
        None => Ok(None),
    }
}

fn not_found_message(program: &str) -> String {
    format!("password_cmd program '{program}' was not found on this computer. {PASSWORD_CMD_HINT}")
}

const PASSPHRASE_CMD_HINT: &str =
    "OTPFORGE_PASSPHRASE_COMMAND must be a PROGRAM that prints the vault passphrase \
    (for example `pass show otpforge-vault`), not the passphrase itself";

#[cfg(unix)]
fn is_executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    path.metadata()
        .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

#[cfg(not(unix))]
fn is_executable(path: &Path) -> bool {
    path.is_file()
}

/// Finds an executable by name the way a shell would (`PATH`, and `PATHEXT` on Windows).
pub fn resolve_program(name: &str) -> Option<PathBuf> {
    let extensions: Vec<String> = if cfg!(windows) {
        std::env::var("PATHEXT")
            .unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".into())
            .split(';')
            .filter(|e| !e.is_empty())
            .map(str::to_ascii_lowercase)
            .collect()
    } else {
        Vec::new()
    };
    let probe = |base: PathBuf| -> Option<PathBuf> {
        if is_executable(&base) {
            return Some(base);
        }
        extensions.iter().find_map(|ext| {
            let mut with_ext = base.clone().into_os_string();
            with_ext.push(ext);
            let candidate = PathBuf::from(with_ext);
            candidate.is_file().then_some(candidate)
        })
    };
    let path = Path::new(name);
    if path.is_absolute() || name.contains('/') || (cfg!(windows) && name.contains('\\')) {
        return probe(path.to_path_buf());
    }
    std::env::split_paths(&std::env::var_os("PATH")?).find_map(|dir| probe(dir.join(name)))
}

fn build_command(program: &Path, args: &[String]) -> Command {
    #[cfg(windows)]
    {
        let is_script = program
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("cmd") || e.eq_ignore_ascii_case("bat"));
        if is_script {
            // .cmd/.bat files (e.g. gcloud.cmd) cannot be spawned directly.
            let mut c = Command::new("cmd");
            c.arg("/C").arg(program).args(args);
            return c;
        }
    }
    let mut c = Command::new(program);
    c.args(args);
    c
}

fn run_password_cmd(cmd: &[String]) -> Result<Zeroizing<String>> {
    run_secret_command(cmd, "password_cmd", PASSWORD_CMD_HINT)
}

/// Runs a program that prints a secret (a password, a passphrase) on standard output and
/// returns it without the trailing newline. No shell is involved.
pub fn run_secret_command(cmd: &[String], label: &str, hint: &str) -> Result<Zeroizing<String>> {
    let program = resolve_program(&cmd[0]).ok_or_else(|| {
        Error::Remote(format!(
            "{label} program '{}' was not found on this computer. {hint}",
            cmd[0]
        ))
    })?;
    let output = build_command(&program, &cmd[1..])
        .stdin(Stdio::null())
        .stderr(Stdio::inherit())
        .output()
        .map_err(|e| Error::Remote(format!("cannot run {label} '{}': {e}. {hint}", cmd[0])))?;
    let stdout = Zeroizing::new(output.stdout);
    if !output.status.success() {
        return Err(Error::Remote(format!(
            "{label} '{}' failed with {}; run it by hand to see why",
            cmd[0], output.status
        )));
    }
    let text = Zeroizing::new(
        String::from_utf8(stdout.to_vec())
            .map_err(|_| Error::Remote(format!("{label} printed invalid UTF-8")))?,
    );
    let trimmed = text.trim_end_matches(['\r', '\n']);
    if trimmed.is_empty() {
        return Err(Error::Remote(format!(
            "{label} '{}' printed nothing. {hint}",
            cmd[0]
        )));
    }
    Ok(Zeroizing::new(trimmed.to_owned()))
}

/// Hint text for `OTPFORGE_PASSPHRASE_COMMAND` errors.
pub(crate) fn passphrase_command_hint() -> &'static str {
    PASSPHRASE_CMD_HINT
}

/// Splits a command line into argv using the rules of the current platform
/// (POSIX shell quoting, or Windows rules where backslashes in paths stay literal).
pub fn split_command(line: &str) -> Result<Vec<String>> {
    split_command_for(line, cfg!(windows))
}

/// Like [`split_command`] for an explicit platform (exposed for tests).
pub fn split_command_for(line: &str, windows: bool) -> Result<Vec<String>> {
    let parts = if windows {
        split_windows(line)
    } else {
        shlex::split(line)
    };
    parts
        .filter(|v| !v.is_empty() && !v[0].is_empty())
        .ok_or_else(|| Error::Remote(format!("cannot parse command line: {line}")))
}

/// Windows command-line rules: whitespace separates, double quotes group, a backslash is
/// literal unless it precedes a double quote.
fn split_windows(line: &str) -> Option<Vec<String>> {
    let chars: Vec<char> = line.chars().collect();
    let (mut out, mut cur) = (Vec::new(), String::new());
    let (mut in_quotes, mut started) = (false, false);
    let mut i = 0;
    while i < chars.len() {
        match chars[i] {
            '\\' => {
                let mut n = 0;
                while i < chars.len() && chars[i] == '\\' {
                    n += 1;
                    i += 1;
                }
                started = true;
                if i < chars.len() && chars[i] == '"' {
                    cur.extend(std::iter::repeat_n('\\', n / 2));
                    if n % 2 == 1 {
                        cur.push('"');
                        i += 1;
                    }
                } else {
                    cur.extend(std::iter::repeat_n('\\', n));
                }
                continue;
            }
            '"' => {
                in_quotes = !in_quotes;
                started = true;
            }
            c if c.is_whitespace() && !in_quotes => {
                if started {
                    out.push(std::mem::take(&mut cur));
                    started = false;
                }
            }
            c => {
                cur.push(c);
                started = true;
            }
        }
        i += 1;
    }
    if in_quotes {
        return None;
    }
    if started {
        out.push(cur);
    }
    Some(out)
}

/// Splits what users type for `--host`: `host`, `host:port`, `[v6]`, `[v6]:port`, bare IPv6.
pub fn split_host_port(input: &str) -> Result<(String, Option<u16>)> {
    let s = input.trim();
    let bad = |m: &str| Err(Error::Remote(format!("invalid --host '{input}': {m}")));
    if s.is_empty() {
        return bad("it is empty");
    }
    if s.contains("://") {
        return bad("give only a host name or IP address here; use --url for a postgres:// URL");
    }
    if s.contains('/') || s.contains('@') || s.chars().any(char::is_whitespace) {
        return bad("only a host name or IP address (optionally :port) is allowed; set the user with --user");
    }
    let port_of = |p: &str| -> Result<u16> {
        p.parse::<u16>()
            .ok()
            .filter(|p| *p != 0)
            .ok_or_else(|| Error::Remote(format!("invalid port '{p}' in --host '{input}'")))
    };
    if let Some(rest) = s.strip_prefix('[') {
        let Some((host, after)) = rest.split_once(']') else {
            return bad("missing ']' after the IPv6 address");
        };
        let port = match after.strip_prefix(':') {
            Some(p) => Some(port_of(p)?),
            None if after.is_empty() => None,
            None => return bad("unexpected text after ']'"),
        };
        return Ok((host.to_owned(), port));
    }
    match s.matches(':').count() {
        0 => Ok((s.to_owned(), None)),
        1 => {
            let (host, port) = s.split_once(':').expect("one colon");
            if host.is_empty() {
                return bad("the host name is missing before ':'");
            }
            Ok((host.to_owned(), Some(port_of(port)?)))
        }
        _ => Ok((s.to_owned(), None)), // bare IPv6 address
    }
}

/// Fields extracted from a `postgres://` URL (never a password).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct PgUrl {
    /// Host.
    pub host: Option<String>,
    /// Port.
    pub port: Option<u16>,
    /// User.
    pub user: Option<String>,
    /// Database.
    pub dbname: Option<String>,
    /// `sslmode` parameter.
    pub sslmode: Option<SslMode>,
    /// `sslrootcert` parameter.
    pub sslrootcert: Option<PathBuf>,
    /// `sslcert` parameter.
    pub sslcert: Option<PathBuf>,
    /// `sslkey` parameter.
    pub sslkey: Option<PathBuf>,
    /// `connect_timeout` parameter.
    pub connect_timeout: Option<u64>,
}

fn pct(value: &str) -> Result<String> {
    percent_encoding::percent_decode_str(value)
        .decode_utf8()
        .map(|c| c.into_owned())
        .map_err(|_| Error::Remote("URL contains invalid UTF-8".into()))
}

/// Parses `postgres://user@host:port/db?sslmode=...&sslrootcert=...`.
///
/// Passwords in URLs are rejected on purpose: they would end up in shell history
/// and process listings. Unknown parameters are ignored.
pub fn parse_postgres_url(url: &str) -> Result<PgUrl> {
    let url = url.trim();
    let rest = url
        .strip_prefix("postgresql://")
        .or_else(|| url.strip_prefix("postgres://"))
        .ok_or_else(|| Error::Remote("URL must start with postgres:// or postgresql://".into()))?;
    let (head, query) = rest.split_once('?').unwrap_or((rest, ""));
    let (authority, path) = head.split_once('/').unwrap_or((head, ""));
    let (userinfo, hostport) = match authority.rsplit_once('@') {
        Some((u, h)) => (Some(u), h),
        None => (None, authority),
    };
    let mut out = PgUrl::default();
    if let Some(u) = userinfo {
        if u.contains(':') {
            return Err(Error::Remote(
                "do not put the password in the URL; use OTPFORGE_REMOTE_PASSWORD, PGPASSWORD or --password-cmd".into(),
            ));
        }
        out.user = Some(pct(u)?).filter(|s| !s.is_empty());
    }
    let (host, port) = if let Some(inner) = hostport.strip_prefix('[') {
        let (h, after) = inner
            .split_once(']')
            .ok_or_else(|| Error::Remote("unterminated [ in URL host".into()))?;
        (h.to_owned(), after.strip_prefix(':'))
    } else {
        match hostport.rsplit_once(':') {
            Some((h, p)) => (h.to_owned(), Some(p)),
            None => (hostport.to_owned(), None),
        }
    };
    out.host = Some(pct(&host)?).filter(|s| !s.is_empty());
    if let Some(p) = port.filter(|p| !p.is_empty()) {
        out.port = Some(
            p.parse()
                .map_err(|_| Error::Remote(format!("invalid port '{p}' in URL")))?,
        );
    }
    out.dbname = Some(pct(path)?).filter(|s| !s.is_empty());
    for pair in query.split('&').filter(|p| !p.is_empty()) {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let v = pct(v)?;
        match k {
            "sslmode" => out.sslmode = Some(v.parse()?),
            "sslrootcert" => out.sslrootcert = Some(PathBuf::from(v)),
            "sslcert" => out.sslcert = Some(PathBuf::from(v)),
            "sslkey" => out.sslkey = Some(PathBuf::from(v)),
            "connect_timeout" => {
                out.connect_timeout = Some(
                    v.parse()
                        .map_err(|_| Error::Remote("invalid connect_timeout in URL".into()))?,
                );
            }
            "password" => {
                return Err(Error::Remote(
                    "do not put the password in the URL; use OTPFORGE_REMOTE_PASSWORD, PGPASSWORD or --password-cmd".into(),
                ))
            }
            _ => {}
        }
    }
    Ok(out)
}

/// Requested changes for `otpforge remote set`; `None` keeps the current value and an
/// empty string clears an optional one.
#[derive(Debug, Default, Clone)]
pub struct RemoteChanges {
    /// `postgres` or `file`.
    pub backend: Option<String>,
    /// A `postgres://` URL whose parts act as defaults for the explicit fields.
    pub url: Option<String>,
    /// Host.
    pub host: Option<String>,
    /// Port.
    pub port: Option<u16>,
    /// Database.
    pub dbname: Option<String>,
    /// User.
    pub user: Option<String>,
    /// TLS mode.
    pub sslmode: Option<SslMode>,
    /// CA file ("" clears).
    pub sslrootcert: Option<String>,
    /// Client certificate ("" clears).
    pub sslcert: Option<String>,
    /// Client key ("" clears).
    pub sslkey: Option<String>,
    /// Table.
    pub table: Option<String>,
    /// Vault row id.
    pub vault_id: Option<String>,
    /// Password command line ("" clears).
    pub password_cmd: Option<String>,
    /// Connection timeout.
    pub connect_timeout_secs: Option<u64>,
    /// Whether the password lives in the encrypted vault.
    pub password_in_vault: Option<bool>,
    /// Shared file (file backend).
    pub path: Option<PathBuf>,
    /// Auto-sync mode.
    pub auto_sync: Option<AutoSync>,
    /// Sync timeout.
    pub sync_timeout_secs: Option<u64>,
}

fn opt_path(value: &str) -> Option<PathBuf> {
    if value.is_empty() {
        None
    } else {
        Some(PathBuf::from(value))
    }
}

/// Applies `changes` to `current` (or builds a new configuration) and validates it.
pub fn apply_changes(
    current: Option<RemoteConfig>,
    changes: RemoteChanges,
) -> Result<RemoteConfig> {
    let url = match &changes.url {
        Some(u) => parse_postgres_url(u)?,
        None => PgUrl::default(),
    };
    let wants_pg = changes.url.is_some()
        || changes.host.is_some()
        || changes.port.is_some()
        || changes.dbname.is_some()
        || changes.user.is_some()
        || changes.sslmode.is_some()
        || changes.sslrootcert.is_some()
        || changes.sslcert.is_some()
        || changes.sslkey.is_some()
        || changes.table.is_some()
        || changes.vault_id.is_some()
        || changes.password_cmd.is_some()
        || changes.password_in_vault.is_some()
        || changes.connect_timeout_secs.is_some();
    let target = match changes.backend.as_deref() {
        Some("postgres" | "postgresql" | "pg") => "postgres",
        Some("file") => "file",
        Some(other) => {
            return Err(Error::Remote(format!(
                "unknown backend '{other}' (expected postgres or file)"
            )))
        }
        None if changes.path.is_some() && !wants_pg => "file",
        None if wants_pg => "postgres",
        None => match current.as_ref().map(|c| &c.backend) {
            Some(BackendConfig::Postgres(_)) => "postgres",
            Some(BackendConfig::File(_)) => "file",
            None => {
                return Err(Error::Remote(
                    "nothing to configure: give --url or --host/--user/--db for PostgreSQL, or --path for a shared file".into(),
                ))
            }
        },
    };
    let (auto_sync, sync_timeout_secs) = current
        .as_ref()
        .map(|c| (c.auto_sync, c.sync_timeout_secs))
        .unwrap_or((AutoSync::default(), default_sync_timeout()));

    let backend = if target == "file" {
        let path = changes
            .path
            .or_else(|| match current.map(|c| c.backend) {
                Some(BackendConfig::File(f)) => Some(f.path),
                _ => None,
            })
            .ok_or_else(|| Error::Remote("the file backend needs --path".into()))?;
        BackendConfig::File(FileConfig { path })
    } else {
        let existing = match current.map(|c| c.backend) {
            Some(BackendConfig::Postgres(pg)) => Some(pg),
            _ => None,
        };
        let mut pg = match existing {
            Some(pg) => pg,
            None => PgConfig {
                host: String::new(),
                port: default_port(),
                dbname: "otpforge".into(),
                user: String::new(),
                sslmode: SslMode::default(),
                sslrootcert: None,
                sslcert: None,
                sslkey: None,
                table: default_table(),
                vault_id: default_vault_id(),
                password_cmd: None,
                connect_timeout_secs: default_connect_timeout(),
                password_in_vault: false,
            },
        };
        // URL values first, explicit flags override them.
        if let Some(v) = url.host {
            pg.host = v;
        }
        if let Some(v) = url.port {
            pg.port = v;
        }
        if let Some(v) = url.dbname {
            pg.dbname = v;
        }
        if let Some(v) = url.user {
            pg.user = v;
        }
        if let Some(v) = url.sslmode {
            pg.sslmode = v;
        }
        if url.sslrootcert.is_some() {
            pg.sslrootcert = url.sslrootcert;
        }
        if url.sslcert.is_some() {
            pg.sslcert = url.sslcert;
        }
        if url.sslkey.is_some() {
            pg.sslkey = url.sslkey;
        }
        if let Some(v) = url.connect_timeout {
            pg.connect_timeout_secs = v;
        }
        if let Some(v) = changes.host {
            let (host, port) = split_host_port(&v)?;
            pg.host = host;
            if let Some(port) = port {
                if changes.port.is_some_and(|p| p != port) {
                    return Err(Error::Remote(format!(
                        "--host '{v}' contains port {port} but --port is {}",
                        changes.port.unwrap_or_default()
                    )));
                }
                pg.port = port;
            }
        }
        if let Some(v) = changes.port {
            pg.port = v;
        }
        if let Some(v) = changes.dbname {
            pg.dbname = v;
        }
        if let Some(v) = changes.user {
            pg.user = v;
        }
        if let Some(v) = changes.sslmode {
            pg.sslmode = v;
        }
        if let Some(v) = changes.sslrootcert {
            pg.sslrootcert = opt_path(&v);
        }
        if let Some(v) = changes.sslcert {
            pg.sslcert = opt_path(&v);
        }
        if let Some(v) = changes.sslkey {
            pg.sslkey = opt_path(&v);
        }
        if let Some(v) = changes.table {
            pg.table = v;
        }
        if let Some(v) = changes.vault_id {
            pg.vault_id = v;
        }
        if let Some(v) = changes.password_cmd {
            pg.password_cmd = if v.trim().is_empty() {
                None
            } else {
                Some(split_command(&v)?)
            };
        }
        if let Some(v) = changes.connect_timeout_secs {
            pg.connect_timeout_secs = v;
        }
        if let Some(v) = changes.password_in_vault {
            pg.password_in_vault = v;
        }
        BackendConfig::Postgres(pg)
    };
    let cfg = RemoteConfig {
        backend,
        auto_sync: changes.auto_sync.unwrap_or(auto_sync),
        sync_timeout_secs: changes.sync_timeout_secs.unwrap_or(sync_timeout_secs),
    };
    cfg.validate()?;
    Ok(cfg)
}

/// Opens the configured backend. Nothing is contacted until the first operation.
pub fn open(cfg: &RemoteConfig, password: Option<Zeroizing<String>>) -> Result<Box<dyn Remote>> {
    cfg.validate()?;
    match &cfg.backend {
        BackendConfig::File(f) => {
            let _ = password;
            Ok(Box::new(file::FileRemote::new(f.path.clone())))
        }
        #[cfg(feature = "postgres")]
        BackendConfig::Postgres(pg) => Ok(Box::new(postgres::PgRemote::new(pg.clone(), password))),
        #[cfg(not(feature = "postgres"))]
        BackendConfig::Postgres(_) => {
            let _ = password;
            Err(Error::Remote(
                "this build of otpforge has no PostgreSQL support (rebuild with the `postgres` feature)".into(),
            ))
        }
    }
}

/// SQL that creates the table used by the PostgreSQL backend.
pub fn schema_sql(table: &str) -> Result<String> {
    let (schema, name) = split_table(table)?;
    let qualified = match schema {
        Some(s) => format!("\"{s}\".\"{name}\""),
        None => format!("\"{name}\""),
    };
    Ok(format!(
        "CREATE TABLE IF NOT EXISTS {qualified} (\n    id         text        PRIMARY KEY,\n    revision   bigint      NOT NULL,\n    data       bytea       NOT NULL,\n    sha256     text        NOT NULL,\n    updated_at timestamptz NOT NULL DEFAULT now(),\n    updated_by text        NOT NULL DEFAULT ''\n);"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pg() -> PgConfig {
        PgConfig {
            host: "db.example.com".into(),
            port: 5432,
            dbname: "otpforge".into(),
            user: "otp".into(),
            sslmode: SslMode::VerifyFull,
            sslrootcert: None,
            sslcert: None,
            sslkey: None,
            table: DEFAULT_TABLE.into(),
            vault_id: DEFAULT_VAULT_ID.into(),
            password_cmd: None,
            connect_timeout_secs: 8,
            password_in_vault: false,
        }
    }

    #[test]
    fn config_roundtrips_through_json() {
        let cfg = RemoteConfig {
            backend: BackendConfig::Postgres(pg()),
            auto_sync: AutoSync::Always,
            sync_timeout_secs: 30,
        };
        let json = serde_json::to_string(&cfg).unwrap();
        assert!(json.contains("\"backend\":\"postgres\""));
        assert!(!json.contains("password\""));
        let back: RemoteConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(back, cfg);
    }

    #[test]
    fn config_defaults_apply() {
        let cfg: RemoteConfig =
            serde_json::from_str(r#"{"backend":"postgres","host":"h","dbname":"d","user":"u"}"#)
                .unwrap();
        let BackendConfig::Postgres(pg) = &cfg.backend else {
            panic!("expected postgres")
        };
        assert_eq!(pg.port, 5432);
        assert_eq!(pg.sslmode, SslMode::VerifyFull);
        assert_eq!(pg.table, DEFAULT_TABLE);
        assert_eq!(cfg.auto_sync, AutoSync::Write);
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn validation_catches_bad_values() {
        let mut p = pg();
        p.table = "users; drop table x".into();
        assert!(p.validate().is_err());
        let mut p = pg();
        p.table = "app.otp_vaults".into();
        assert!(p.validate().is_ok());
        let mut p = pg();
        p.sslcert = Some("c.pem".into());
        assert!(p.validate().is_err());
        let mut p = pg();
        p.vault_id = "bad id".into();
        assert!(p.validate().is_err());
        let mut p = pg();
        p.host = " ".into();
        assert!(p.validate().is_err());
        let mut p = pg();
        p.password_cmd = Some(vec![]);
        assert!(p.validate().is_err());
    }

    #[test]
    fn modes_parse() {
        assert_eq!("VERIFY-CA".parse::<SslMode>().unwrap(), SslMode::VerifyCa);
        assert!("verify".parse::<SslMode>().is_err());
        assert_eq!("always".parse::<AutoSync>().unwrap(), AutoSync::Always);
        assert!("sometimes".parse::<AutoSync>().is_err());
    }

    #[test]
    fn sibling_paths() {
        assert_eq!(
            config_path(Path::new("/x/vault.json")),
            Path::new("/x/vault.remote.json")
        );
        assert_eq!(
            state_path(Path::new("/x/my.vault.json")),
            Path::new("/x/my.vault.sync.json")
        );
        assert_eq!(config_path(Path::new("v")), Path::new("v.remote.json"));
    }

    #[test]
    fn schema_sql_quotes_identifiers() {
        let sql = schema_sql("app.otp_vaults").unwrap();
        assert!(sql.contains("\"app\".\"otp_vaults\""));
        assert!(schema_sql("a b").is_err());
    }

    #[test]
    fn password_resolution_order() {
        // Tests run in one process: serialise the ones touching the environment.
        static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let _guard = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::remove_var("OTPFORGE_REMOTE_PASSWORD");
        std::env::remove_var("PGPASSWORD");
        let stored = Zeroizing::new("from-vault".to_owned());
        let prompt = || Ok(Zeroizing::new("from-prompt".to_owned()));
        let mut p = pg();

        let (pw, src) = resolve_password(&p, Some(&stored), Some(&prompt))
            .unwrap()
            .unwrap();
        assert_eq!((pw.as_str(), src), ("from-vault", PasswordSource::Vault));
        let (pw, src) = resolve_password(&p, None, Some(&prompt)).unwrap().unwrap();
        assert_eq!((pw.as_str(), src), ("from-prompt", PasswordSource::Prompt));
        assert!(resolve_password(&p, None, None).unwrap().is_none());

        std::env::set_var("PGPASSWORD", "from-pg-env");
        let (pw, src) = resolve_password(&p, Some(&stored), Some(&prompt))
            .unwrap()
            .unwrap();
        assert_eq!(
            (pw.as_str(), src),
            ("from-pg-env", PasswordSource::Environment("PGPASSWORD"))
        );
        std::env::set_var("OTPFORGE_REMOTE_PASSWORD", "from-env");
        let (pw, src) = resolve_password(&p, Some(&stored), None).unwrap().unwrap();
        assert_eq!(
            (pw.as_str(), src),
            (
                "from-env",
                PasswordSource::Environment("OTPFORGE_REMOTE_PASSWORD")
            )
        );
        std::env::remove_var("OTPFORGE_REMOTE_PASSWORD");
        std::env::remove_var("PGPASSWORD");

        // a configured command beats the stored password; a missing program explains itself
        p.password_cmd = Some(vec!["definitely-not-installed-xyz".into()]);
        let err = resolve_password(&p, Some(&stored), None)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("not found") && err.contains("PROGRAM that prints the password"),
            "{err}"
        );
        assert!(p.check_password_cmd().is_err());
    }

    #[test]
    fn host_and_port_are_split() {
        assert_eq!(
            split_host_port("db.example.com").unwrap(),
            ("db.example.com".into(), None)
        );
        assert_eq!(
            split_host_port(" 222.222.222.5:5433 ").unwrap(),
            ("222.222.222.5".into(), Some(5433))
        );
        assert_eq!(
            split_host_port("[fd7a::1]:5433").unwrap(),
            ("fd7a::1".into(), Some(5433))
        );
        assert_eq!(
            split_host_port("[fd7a::1]").unwrap(),
            ("fd7a::1".into(), None)
        );
        assert_eq!(
            split_host_port("fd7a:115c::1").unwrap(),
            ("fd7a:115c::1".into(), None)
        );
        for bad in [
            "",
            "host:",
            ":5432",
            "host:abc",
            "host:0",
            "host:99999",
            "postgres://h",
            "u@h",
            "h/db",
            "a b",
            "[::1",
        ] {
            assert!(split_host_port(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn host_with_port_updates_the_config() {
        let cfg = apply_changes(
            None,
            RemoteChanges {
                host: Some("222.222.222.5:5433".into()),
                user: Some("otp_admin".into()),
                ..Default::default()
            },
        )
        .unwrap();
        let BackendConfig::Postgres(pg) = &cfg.backend else {
            panic!()
        };
        assert_eq!((pg.host.as_str(), pg.port), ("222.222.222.5", 5433));
        let conflict = apply_changes(
            None,
            RemoteChanges {
                host: Some("h:5433".into()),
                port: Some(5434),
                user: Some("u".into()),
                ..Default::default()
            },
        );
        assert!(conflict.is_err());
    }

    #[test]
    fn windows_command_lines_keep_backslashes() {
        let w = |s| split_command_for(s, true).unwrap();
        assert_eq!(
            w(r#"C:\Tools\getpass.exe --name db"#),
            [r"C:\Tools\getpass.exe", "--name", "db"]
        );
        assert_eq!(
            w(r#""C:\Program Files\op\op.exe" read "op://Private/otp db/password""#),
            [
                r"C:\Program Files\op\op.exe",
                "read",
                "op://Private/otp db/password"
            ]
        );
        assert_eq!(
            w(r#"powershell -Command "Get-Content \"C:\a b\x.txt\"""#),
            ["powershell", "-Command", r#"Get-Content "C:\a b\x.txt""#]
        );
        assert!(split_command_for(r#"a "unterminated"#, true).is_err());
        // POSIX rules treat backslashes as escapes
        assert_eq!(split_command_for(r"a\ b c", false).unwrap(), ["a b", "c"]);
    }

    #[test]
    fn programs_are_resolved_like_a_shell_does() {
        let program = if cfg!(windows) { "cmd" } else { "sh" };
        assert!(resolve_program(program).is_some());
        assert!(resolve_program("definitely-not-installed-xyz").is_none());
        assert!(resolve_program("/definitely/not/here").is_none());
    }

    #[test]
    fn command_splitting() {
        assert_eq!(
            split_command("pass show 'otp forge'").unwrap(),
            ["pass", "show", "otp forge"]
        );
        assert!(split_command("").is_err());
        assert!(split_command("echo 'unterminated").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn password_from_command() {
        let mut p = pg();
        p.password_cmd = Some(vec!["sh".into(), "-c".into(), "printf 's3cret\\n'".into()]);
        std::env::remove_var("OTPFORGE_REMOTE_PASSWORD");
        std::env::remove_var("PGPASSWORD");
        let (pw, source) = resolve_password(&p, None, None).unwrap().unwrap();
        assert_eq!(pw.as_str(), "s3cret");
        assert_eq!(source, PasswordSource::Command);
        p.password_cmd = Some(vec!["sh".into(), "-c".into(), "exit 1".into()]);
        assert!(resolve_password(&p, None, None).is_err());
    }

    #[test]
    fn url_parsing() {
        let u = parse_postgres_url(
            "postgres://otp@db.tailnet.ts.net:6432/vaults?sslmode=verify-ca&sslrootcert=%2Fetc%2Fca.pem&connect_timeout=5&application_name=x",
        )
        .unwrap();
        assert_eq!(u.host.as_deref(), Some("db.tailnet.ts.net"));
        assert_eq!(u.port, Some(6432));
        assert_eq!(u.user.as_deref(), Some("otp"));
        assert_eq!(u.dbname.as_deref(), Some("vaults"));
        assert_eq!(u.sslmode, Some(SslMode::VerifyCa));
        assert_eq!(u.sslrootcert.as_deref(), Some(Path::new("/etc/ca.pem")));
        assert_eq!(u.connect_timeout, Some(5));

        let v6 = parse_postgres_url("postgresql://u@[fd7a::1]:5433/d").unwrap();
        assert_eq!(v6.host.as_deref(), Some("fd7a::1"));
        assert_eq!(v6.port, Some(5433));

        assert!(parse_postgres_url("postgres://u:secret@h/d").is_err());
        assert!(parse_postgres_url("postgres://u@h/d?password=x").is_err());
        assert!(parse_postgres_url("mysql://u@h/d").is_err());
        assert!(parse_postgres_url("postgres://u@h:abc/d").is_err());
        assert!(parse_postgres_url("postgres://u@h/d?sslmode=maybe").is_err());
    }

    #[test]
    fn changes_build_and_update_configs() {
        let cfg = apply_changes(
            None,
            RemoteChanges {
                url: Some("postgres://otp@100.64.0.5/otpforge?sslmode=verify-ca".into()),
                sslrootcert: Some("/ca.pem".into()),
                password_cmd: Some("pass show otp".into()),
                ..Default::default()
            },
        )
        .unwrap();
        let BackendConfig::Postgres(pg) = &cfg.backend else {
            panic!()
        };
        assert_eq!(pg.host, "100.64.0.5");
        assert_eq!(pg.sslmode, SslMode::VerifyCa);
        assert_eq!(pg.password_cmd.as_deref().unwrap(), ["pass", "show", "otp"]);

        // partial update keeps everything else; empty string clears
        let cfg2 = apply_changes(
            Some(cfg.clone()),
            RemoteChanges {
                sslmode: Some(SslMode::VerifyFull),
                sslrootcert: Some(String::new()),
                auto_sync: Some(AutoSync::Always),
                ..Default::default()
            },
        )
        .unwrap();
        let BackendConfig::Postgres(pg2) = &cfg2.backend else {
            panic!()
        };
        assert_eq!(pg2.host, "100.64.0.5");
        assert_eq!(pg2.sslmode, SslMode::VerifyFull);
        assert!(pg2.sslrootcert.is_none());
        assert_eq!(cfg2.auto_sync, AutoSync::Always);

        // switch to the file backend
        let cfg3 = apply_changes(
            Some(cfg2),
            RemoteChanges {
                path: Some("/tmp/v.json".into()),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(matches!(cfg3.backend, BackendConfig::File(_)));
    }

    #[test]
    fn changes_reject_incomplete_or_unknown() {
        assert!(apply_changes(None, RemoteChanges::default()).is_err());
        assert!(apply_changes(
            None,
            RemoteChanges {
                host: Some("h".into()),
                ..Default::default()
            }
        )
        .is_err()); // no user
        assert!(apply_changes(
            None,
            RemoteChanges {
                backend: Some("redis".into()),
                ..Default::default()
            }
        )
        .is_err());
        assert!(apply_changes(
            None,
            RemoteChanges {
                backend: Some("file".into()),
                ..Default::default()
            }
        )
        .is_err());
    }
}
