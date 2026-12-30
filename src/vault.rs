//! Persistent account vault with optional passphrase encryption.
//!
//! The vault is a single JSON file. In *plaintext* mode it is protected only by
//! file permissions (`0600` on Unix). In *encrypted* mode the account list is
//! sealed with ChaCha20-Poly1305 under a key derived from the passphrase with
//! Argon2id; salt and nonce are regenerated on every save.

use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use argon2::{Algorithm as KdfAlgorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload as Payload_};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use data_encoding::BASE64;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::{Error, Result};
use crate::otp::{self, Algorithm, TotpParams};
use crate::secret::Secret;
use crate::uri;

const FORMAT_VERSION: u32 = 2;
const AAD_V1: &[u8] = b"otpforge-vault-v1";
const AAD_V2: &[u8] = b"otpforge-vault-v2";
/// Deletion markers older than this are dropped during merges.
const TOMBSTONE_TTL_SECS: u64 = 365 * 24 * 3600;

fn aad(version: u32) -> &'static [u8] {
    if version >= 2 {
        AAD_V2
    } else {
        AAD_V1
    }
}

/// Current Unix time in seconds (0 if the clock is before the epoch).
pub fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;

#[cfg(not(test))]
const KDF_M_COST: u32 = 65_536; // 64 MiB
#[cfg(test)]
const KDF_M_COST: u32 = 64;
#[cfg(not(test))]
const KDF_T_COST: u32 = 3;
#[cfg(test)]
const KDF_T_COST: u32 = 1;
const KDF_P_COST: u32 = 1;

// Upper bounds protect against a tampered file forcing huge allocations.
const MAX_M_COST: u32 = 1_048_576;
const MAX_T_COST: u32 = 16;
const MAX_P_COST: u32 = 16;

/// Minimum accepted passphrase length.
pub const MIN_PASSPHRASE_LEN: usize = 8;

/// Validates an account name: 1–64 characters of `A-Z a-z 0-9 . _ @ -`,
/// not starting with `-`.
pub fn validate_name(name: &str) -> Result<()> {
    let ok = (1..=64).contains(&name.len())
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'@' | b'-'));
    if ok {
        Ok(())
    } else {
        Err(Error::InvalidName(name.to_owned()))
    }
}

/// A saved account.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct Entry {
    /// Short unique name used on the command line.
    #[zeroize(skip)]
    pub name: String,
    /// Service name (e.g. `PyPI`).
    #[zeroize(skip)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    /// Account / user name at the service.
    #[zeroize(skip)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
    secret: String,
    /// HMAC algorithm.
    #[zeroize(skip)]
    pub algorithm: Algorithm,
    /// Digits per code.
    #[zeroize(skip)]
    pub digits: u32,
    /// Time step in seconds.
    #[zeroize(skip)]
    pub period: u64,
    /// Creation time (Unix seconds).
    #[zeroize(skip)]
    pub created: u64,
    /// Last modification time (Unix seconds); `0` in vaults written before sync existed.
    #[zeroize(skip)]
    #[serde(default)]
    pub updated: u64,
}

impl fmt::Debug for Entry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Entry")
            .field("name", &self.name)
            .field("issuer", &self.issuer)
            .field("account", &self.account)
            .field("secret", &"<redacted>")
            .finish_non_exhaustive()
    }
}

impl Entry {
    /// Creates and validates an entry.
    pub fn new(
        name: &str,
        secret: &Secret,
        issuer: Option<&str>,
        account: Option<&str>,
        params: TotpParams,
        created: u64,
    ) -> Result<Self> {
        validate_name(name)?;
        params.validate()?;
        let clean = |v: Option<&str>| {
            v.map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
        };
        let entry = Self {
            name: name.to_owned(),
            issuer: clean(issuer),
            account: clean(account),
            secret: secret.to_base32(),
            algorithm: params.algorithm,
            digits: params.digits,
            period: params.period,
            created,
            updated: created,
        };
        entry.uri()?; // validates issuer/account labels
        Ok(entry)
    }

    /// Last modification time, falling back to the creation time for old vaults.
    pub fn updated(&self) -> u64 {
        if self.updated == 0 {
            self.created
        } else {
            self.updated
        }
    }

    /// Field-by-field equality, including the secret.
    pub fn same_as(&self, other: &Entry) -> bool {
        self.name == other.name
            && self.issuer == other.issuer
            && self.account == other.account
            && self.secret == other.secret
            && self.algorithm == other.algorithm
            && self.digits == other.digits
            && self.period == other.period
            && self.created == other.created
            && self.updated() == other.updated()
    }

    /// Total order used to pick a winner when two devices changed the same account:
    /// newest first, then deterministic content comparison so every device agrees.
    fn merge_key(&self) -> (u64, &str, &str, &str, &str, u32, u64) {
        (
            self.updated(),
            self.name.as_str(),
            self.secret.as_str(),
            self.issuer.as_deref().unwrap_or(""),
            self.account.as_deref().unwrap_or(""),
            self.digits,
            self.period,
        )
    }

    /// The entry's secret.
    pub fn secret(&self) -> Result<Secret> {
        Secret::from_base32(&self.secret)
    }

    /// The entry's TOTP parameters.
    pub fn params(&self) -> Result<TotpParams> {
        TotpParams::new(self.algorithm, self.digits, self.period)
    }

    /// Provisioning URI (contains the secret).
    pub fn uri(&self) -> Result<String> {
        uri::totp_uri(
            &self.secret()?,
            self.account.as_deref().unwrap_or(&self.name),
            self.issuer.as_deref(),
            &self.params()?,
        )
    }

    /// One-time code valid at `unix_time`.
    pub fn code(&self, unix_time: u64) -> Result<String> {
        otp::totp(&self.secret()?, unix_time, &self.params()?)
    }
}

/// Marker recording that an account was deleted, so deletions propagate through sync.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tombstone {
    /// Name of the deleted account.
    pub name: String,
    /// Deletion time (Unix seconds).
    pub deleted_at: u64,
}

/// Data that belongs to this device only. It is stored inside the encrypted local vault but
/// is never part of what sync uploads.
#[derive(Default, Deserialize)]
struct LocalData {
    #[serde(default)]
    remote_password: Option<Zeroizing<String>>,
}

#[derive(Serialize)]
struct LocalDataRef<'a> {
    remote_password: Option<&'a str>,
}

#[derive(Default, Deserialize)]
struct Payload {
    #[serde(default)]
    entries: Vec<Entry>,
    #[serde(default)]
    tombstones: Vec<Tombstone>,
    #[serde(default)]
    local: LocalData,
}

#[derive(Serialize)]
struct PayloadRef<'a> {
    entries: &'a [Entry],
    tombstones: &'a [Tombstone],
    #[serde(skip_serializing_if = "Option::is_none")]
    local: Option<LocalDataRef<'a>>,
}

#[derive(Serialize, Deserialize, Clone)]
struct Kdf {
    algorithm: String,
    m_cost: u32,
    t_cost: u32,
    p_cost: u32,
    salt: String,
}

#[derive(Serialize, Deserialize)]
struct FileFormat {
    version: u32,
    encrypted: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    entries: Vec<Entry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    tombstones: Vec<Tombstone>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    kdf: Option<Kdf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    nonce: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ciphertext: Option<String>,
}

fn vault_err<E: fmt::Display>(context: &str) -> impl FnOnce(E) -> Error + '_ {
    move |e| Error::Vault(format!("{context}: {e}"))
}

fn derive_key(
    passphrase: &[u8],
    salt: &[u8],
    m: u32,
    t: u32,
    p: u32,
) -> Result<Zeroizing<[u8; 32]>> {
    let params = Params::new(m, t, p, Some(32)).map_err(vault_err("invalid KDF parameters"))?;
    let argon = Argon2::new(KdfAlgorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; 32]);
    argon
        .hash_password_into(passphrase, salt, &mut *key)
        .map_err(vault_err("key derivation failed"))?;
    Ok(key)
}

fn decode_field(value: Option<&String>, what: &str) -> Result<Vec<u8>> {
    let value = value.ok_or_else(|| Error::Vault(format!("missing {what}")))?;
    BASE64
        .decode(value.as_bytes())
        .map_err(|e| Error::Vault(format!("invalid {what}: {e}")))
}

fn decrypt(file: &FileFormat, passphrase: &str) -> Result<Payload> {
    let kdf = file
        .kdf
        .as_ref()
        .ok_or_else(|| Error::Vault("missing kdf header".into()))?;
    if kdf.algorithm != "argon2id" {
        return Err(Error::Vault(format!("unsupported KDF '{}'", kdf.algorithm)));
    }
    if kdf.m_cost > MAX_M_COST || kdf.t_cost > MAX_T_COST || kdf.p_cost > MAX_P_COST {
        return Err(Error::Vault("KDF parameters exceed safe limits".into()));
    }
    let salt = BASE64
        .decode(kdf.salt.as_bytes())
        .map_err(vault_err("invalid salt"))?;
    let nonce: [u8; NONCE_LEN] = decode_field(file.nonce.as_ref(), "nonce")?
        .try_into()
        .map_err(|_| Error::Vault("invalid nonce length".into()))?;
    let ciphertext = decode_field(file.ciphertext.as_ref(), "ciphertext")?;

    let key = derive_key(
        passphrase.as_bytes(),
        &salt,
        kdf.m_cost,
        kdf.t_cost,
        kdf.p_cost,
    )?;
    let cipher = ChaCha20Poly1305::new_from_slice(&*key).map_err(vault_err("cipher setup"))?;
    let plain = Zeroizing::new(
        cipher
            .decrypt(
                &Nonce::from(nonce),
                Payload_ {
                    msg: &ciphertext,
                    aad: aad(file.version),
                },
            )
            .map_err(|_| Error::Vault("wrong passphrase or corrupted vault".into()))?,
    );
    if file.version >= 2 {
        Ok(serde_json::from_slice(&plain)?)
    } else {
        // Version 1 stored a bare list of entries.
        Ok(Payload {
            entries: serde_json::from_slice(&plain)?,
            tombstones: Vec::new(),
            local: LocalData::default(),
        })
    }
}

fn encrypt(
    entries: &[Entry],
    tombstones: &[Tombstone],
    local: Option<LocalDataRef<'_>>,
    passphrase: &str,
) -> Result<FileFormat> {
    let mut salt = [0u8; SALT_LEN];
    let mut nonce = [0u8; NONCE_LEN];
    getrandom::fill(&mut salt).map_err(|e| Error::Rng(e.to_string()))?;
    getrandom::fill(&mut nonce).map_err(|e| Error::Rng(e.to_string()))?;
    let key = derive_key(
        passphrase.as_bytes(),
        &salt,
        KDF_M_COST,
        KDF_T_COST,
        KDF_P_COST,
    )?;
    let cipher = ChaCha20Poly1305::new_from_slice(&*key).map_err(vault_err("cipher setup"))?;
    let plain = Zeroizing::new(serde_json::to_vec(&PayloadRef {
        entries,
        tombstones,
        local,
    })?);
    let ciphertext = cipher
        .encrypt(
            &Nonce::from(nonce),
            Payload_ {
                msg: &plain,
                aad: aad(FORMAT_VERSION),
            },
        )
        .map_err(|_| Error::Vault("encryption failed".into()))?;
    Ok(FileFormat {
        version: FORMAT_VERSION,
        encrypted: true,
        entries: Vec::new(),
        tombstones: Vec::new(),
        kdf: Some(Kdf {
            algorithm: "argon2id".into(),
            m_cost: KDF_M_COST,
            t_cost: KDF_T_COST,
            p_cost: KDF_P_COST,
            salt: BASE64.encode(&salt),
        }),
        nonce: Some(BASE64.encode(&nonce)),
        ciphertext: Some(BASE64.encode(&ciphertext)),
    })
}

pub(crate) fn atomic_write(path: &Path, data: &[u8]) -> Result<()> {
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if !dir.exists() {
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(dir)?;
    }
    let file_name = path
        .file_name()
        .ok_or_else(|| Error::Vault("vault path has no file name".into()))?
        .to_string_lossy();
    let tmp = dir.join(format!(".{file_name}.tmp-{}", std::process::id()));
    let _ = fs::remove_file(&tmp);

    let result = (|| -> io::Result<()> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp)?;
        file.write_all(data)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    Ok(result?)
}

/// The account vault.
#[derive(Clone, Default)]
pub struct Vault {
    entries: Vec<Entry>,
    tombstones: Vec<Tombstone>,
    passphrase: Option<Zeroizing<String>>,
    /// Database password kept for this device only (never synced).
    remote_password: Option<Zeroizing<String>>,
}

impl fmt::Debug for Vault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Vault")
            .field("entries", &self.entries.len())
            .field("encrypted", &self.is_encrypted())
            .finish()
    }
}

/// What can be known about a vault file without opening it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VaultInfo {
    /// File format version.
    pub version: u32,
    /// Whether a passphrase is needed to open it.
    pub encrypted: bool,
}

/// Differences between two vault states, by account name.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct VaultDiff {
    /// Accounts present only in the newer state.
    pub added: Vec<String>,
    /// Accounts present in both but changed.
    pub updated: Vec<String>,
    /// Accounts present only in the older state.
    pub removed: Vec<String>,
}

impl VaultDiff {
    /// True when nothing differs.
    pub fn is_empty(&self) -> bool {
        self.added.is_empty() && self.updated.is_empty() && self.removed.is_empty()
    }
}

impl Vault {
    /// Default vault location inside the user's configuration directory.
    pub fn default_path() -> Result<PathBuf> {
        dirs::config_dir()
            .map(|d| d.join("otpforge").join("vault.json"))
            .ok_or_else(|| {
                Error::Vault("cannot determine the configuration directory; use --vault".into())
            })
    }

    /// Creates an empty plaintext vault.
    pub fn new() -> Self {
        Self::default()
    }

    /// Parses vault file contents. `label` names the source in error messages.
    /// `ask_passphrase` is only called when the data is encrypted.
    pub fn from_bytes<F>(raw: &[u8], label: &str, ask_passphrase: F) -> Result<Self>
    where
        F: FnOnce() -> Result<Zeroizing<String>>,
    {
        let file: FileFormat = serde_json::from_slice(raw)
            .map_err(|e| Error::Vault(format!("{label} is not a valid vault: {e}")))?;
        if file.version == 0 || file.version > FORMAT_VERSION {
            return Err(Error::Vault(format!(
                "unsupported vault version {} in {label} (this build supports up to {FORMAT_VERSION}; upgrade otpforge)",
                file.version
            )));
        }
        if file.encrypted {
            let passphrase = ask_passphrase()?;
            let payload = decrypt(&file, &passphrase)?;
            Ok(Self {
                entries: payload.entries,
                tombstones: payload.tombstones,
                passphrase: Some(passphrase),
                remote_password: payload.local.remote_password,
            })
        } else {
            Ok(Self {
                entries: file.entries,
                tombstones: file.tombstones,
                passphrase: None,
                remote_password: None,
            })
        }
    }

    /// Serialises the vault exactly as it is written to the local disk (encrypted when a
    /// passphrase is set, including this device's stored remote password). Salt and nonce
    /// are regenerated on every call.
    pub fn to_bytes(&self) -> Result<Zeroizing<Vec<u8>>> {
        self.serialize(true)
    }

    /// Serialises the vault for upload to a sync remote: like [`Vault::to_bytes`] but without
    /// anything that belongs to this device only.
    pub fn to_remote_bytes(&self) -> Result<Zeroizing<Vec<u8>>> {
        self.serialize(false)
    }

    fn serialize(&self, with_local: bool) -> Result<Zeroizing<Vec<u8>>> {
        let file = match &self.passphrase {
            Some(p) => {
                let local = if with_local {
                    self.remote_password.as_ref().map(|pw| LocalDataRef {
                        remote_password: Some(pw.as_str()),
                    })
                } else {
                    None
                };
                encrypt(&self.entries, &self.tombstones, local, p)?
            }
            None => FileFormat {
                version: FORMAT_VERSION,
                encrypted: false,
                entries: self.entries.clone(),
                tombstones: self.tombstones.clone(),
                kdf: None,
                nonce: None,
                ciphertext: None,
            },
        };
        Ok(Zeroizing::new(serde_json::to_vec_pretty(&file)?))
    }

    /// Reads only the header of the vault file (no passphrase needed): `None` if it does not
    /// exist, otherwise the format version and whether it is encrypted.
    pub fn peek(path: &Path) -> Result<Option<VaultInfo>> {
        #[derive(Deserialize)]
        struct Header {
            version: u32,
            encrypted: bool,
        }
        let raw = match fs::read(path) {
            Ok(raw) => Zeroizing::new(raw),
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let header: Header = serde_json::from_slice(&raw)
            .map_err(|e| Error::Vault(format!("{} is not a valid vault: {e}", path.display())))?;
        Ok(Some(VaultInfo {
            version: header.version,
            encrypted: header.encrypted,
        }))
    }

    /// Loads the vault at `path`. A missing file yields an empty vault.
    /// `ask_passphrase` is only called when the file is encrypted.
    pub fn load<F>(path: &Path, ask_passphrase: F) -> Result<Self>
    where
        F: FnOnce() -> Result<Zeroizing<String>>,
    {
        let raw = match fs::read(path) {
            Ok(raw) => Zeroizing::new(raw),
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Self::new()),
            Err(e) => return Err(e.into()),
        };
        Self::from_bytes(&raw, &path.display().to_string(), ask_passphrase)
    }

    /// Writes the vault atomically (temp file + rename, mode `0600`).
    pub fn save(&self, path: &Path) -> Result<()> {
        atomic_write(path, &self.to_bytes()?)
    }

    /// Whether saving will encrypt the vault.
    pub fn is_encrypted(&self) -> bool {
        self.passphrase.is_some()
    }

    /// The passphrase currently protecting the vault, if any.
    pub fn passphrase(&self) -> Option<&Zeroizing<String>> {
        self.passphrase.as_ref()
    }

    /// True when there are no accounts and no deletion markers.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty() && self.tombstones.is_empty()
    }

    /// Enables encryption with `passphrase`, or disables it with `None`.
    pub fn set_passphrase(&mut self, passphrase: Option<Zeroizing<String>>) -> Result<()> {
        if let Some(p) = &passphrase {
            if p.chars().count() < MIN_PASSPHRASE_LEN {
                return Err(Error::Vault(format!(
                    "passphrase must be at least {MIN_PASSPHRASE_LEN} characters"
                )));
            }
        }
        if passphrase.is_none() {
            // A plaintext vault must never hold credentials.
            self.remote_password = None;
        }
        self.passphrase = passphrase;
        Ok(())
    }

    /// The database password stored for this device, if any.
    pub fn remote_password(&self) -> Option<&Zeroizing<String>> {
        self.remote_password.as_ref()
    }

    /// Stores (or clears) the database password inside the encrypted vault. It stays on
    /// this device: sync never uploads it.
    pub fn set_remote_password(&mut self, password: Option<Zeroizing<String>>) -> Result<()> {
        if password.is_some() && self.passphrase.is_none() {
            return Err(Error::Vault(
                "the vault must be encrypted before a password can be stored in it: run `otpforge vault encrypt`"
                    .into(),
            ));
        }
        if password.as_ref().is_some_and(|p| p.is_empty()) {
            return Err(Error::Vault("the password must not be empty".into()));
        }
        self.remote_password = password;
        Ok(())
    }

    /// All entries, sorted by name.
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// Deletion markers (used by sync).
    pub fn tombstones(&self) -> &[Tombstone] {
        &self.tombstones
    }

    /// Adds an entry; with `replace` an existing entry of the same name is overwritten.
    pub fn add(&mut self, mut entry: Entry, replace: bool) -> Result<()> {
        // A re-added account must win over any older deletion marker, even with clock skew.
        if let Some(t) = self
            .tombstones
            .iter()
            .find(|t| t.name.eq_ignore_ascii_case(&entry.name))
        {
            entry.updated = entry.updated().max(t.deleted_at + 1);
        }
        match self
            .entries
            .iter()
            .position(|e| e.name.eq_ignore_ascii_case(&entry.name))
        {
            Some(i) if replace => {
                entry.updated = entry.updated().max(self.entries[i].updated() + 1);
                self.entries[i] = entry.clone();
            }
            Some(_) => return Err(Error::EntryExists(entry.name.clone())),
            None => self.entries.push(entry.clone()),
        }
        self.tombstones
            .retain(|t| !t.name.eq_ignore_ascii_case(&entry.name));
        self.entries.sort_by_key(|e| e.name.to_ascii_lowercase());
        Ok(())
    }

    /// Removes the entry named exactly `name` (case-insensitive) and records a
    /// deletion marker so the removal propagates through sync.
    pub fn remove(&mut self, name: &str) -> Result<Entry> {
        self.remove_at(name, now_secs())
    }

    /// Like [`Vault::remove`] with an explicit timestamp.
    pub fn remove_at(&mut self, name: &str, now: u64) -> Result<Entry> {
        let i = self
            .entries
            .iter()
            .position(|e| e.name.eq_ignore_ascii_case(name))
            .ok_or_else(|| Error::EntryNotFound(name.to_owned()))?;
        let entry = self.entries.remove(i);
        let deleted_at = now.max(entry.updated() + 1);
        self.tombstones
            .retain(|t| !t.name.eq_ignore_ascii_case(&entry.name));
        self.tombstones.push(Tombstone {
            name: entry.name.clone(),
            deleted_at,
        });
        self.tombstones.sort_by_key(|t| t.name.to_ascii_lowercase());
        Ok(entry)
    }

    /// Finds an entry by exact name, or by unique case-insensitive prefix.
    pub fn find(&self, query: &str) -> Result<&Entry> {
        if let Some(e) = self
            .entries
            .iter()
            .find(|e| e.name.eq_ignore_ascii_case(query))
        {
            return Ok(e);
        }
        let q = query.to_ascii_lowercase();
        let matches: Vec<&Entry> = self
            .entries
            .iter()
            .filter(|e| !q.is_empty() && e.name.to_ascii_lowercase().starts_with(&q))
            .collect();
        match matches.as_slice() {
            [] => Err(Error::EntryNotFound(query.to_owned())),
            [one] => Ok(one),
            many => Err(Error::AmbiguousEntry {
                query: query.to_owned(),
                matches: many
                    .iter()
                    .map(|e| e.name.as_str())
                    .collect::<Vec<_>>()
                    .join(", "),
            }),
        }
    }
}

impl Vault {
    /// True when both vaults hold exactly the same accounts and deletion markers
    /// (the passphrase and on-disk encoding are ignored).
    pub fn same_content(&self, other: &Vault) -> bool {
        self.entries.len() == other.entries.len()
            && self.tombstones == other.tombstones
            && self
                .entries
                .iter()
                .zip(&other.entries)
                .all(|(a, b)| a.same_as(b))
    }

    /// Differences from `self` (older) to `newer`, by account name.
    pub fn diff_to(&self, newer: &Vault) -> VaultDiff {
        let mut diff = VaultDiff::default();
        for e in &newer.entries {
            match self
                .entries
                .iter()
                .find(|o| o.name.eq_ignore_ascii_case(&e.name))
            {
                None => diff.added.push(e.name.clone()),
                Some(o) if !o.same_as(e) => diff.updated.push(e.name.clone()),
                Some(_) => {}
            }
        }
        for o in &self.entries {
            if !newer
                .entries
                .iter()
                .any(|e| e.name.eq_ignore_ascii_case(&o.name))
            {
                diff.removed.push(o.name.clone());
            }
        }
        diff
    }

    /// Merges two vault states account by account (last writer wins, deletions
    /// propagate through tombstones; on a tie the account is kept). The result keeps
    /// `self`'s passphrase. Merging is commutative and idempotent.
    pub fn merged_with(&self, other: &Vault, now: u64) -> Vault {
        use std::collections::BTreeMap;

        let mut best: BTreeMap<String, &Entry> = BTreeMap::new();
        for e in self.entries.iter().chain(&other.entries) {
            let key = e.name.to_ascii_lowercase();
            match best.get(&key) {
                Some(cur) if cur.merge_key() >= e.merge_key() => {}
                _ => {
                    best.insert(key, e);
                }
            }
        }
        let mut deleted: BTreeMap<String, &Tombstone> = BTreeMap::new();
        for t in self.tombstones.iter().chain(&other.tombstones) {
            let key = t.name.to_ascii_lowercase();
            match deleted.get(&key) {
                Some(cur) if (cur.deleted_at, &cur.name) >= (t.deleted_at, &t.name) => {}
                _ => {
                    deleted.insert(key, t);
                }
            }
        }

        let mut entries = Vec::new();
        for (key, e) in &best {
            let removed = deleted.get(key).is_some_and(|t| t.deleted_at > e.updated());
            if !removed {
                entries.push((*e).clone());
            }
        }
        let mut tombstones = Vec::new();
        for (key, t) in &deleted {
            let superseded = best.get(key).is_some_and(|e| e.updated() >= t.deleted_at);
            let expired = now.saturating_sub(t.deleted_at) > TOMBSTONE_TTL_SECS;
            if !superseded && !expired {
                tombstones.push((*t).clone());
            }
        }
        Vault {
            entries,
            tombstones,
            passphrase: self.passphrase.clone(),
            remote_password: self.remote_password.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static COUNTER: AtomicUsize = AtomicUsize::new(0);

    fn tmp_path() -> PathBuf {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        std::env::temp_dir()
            .join(format!("otpforge-vault-test-{}-{n}", std::process::id()))
            .join("vault.json")
    }

    fn cleanup(path: &Path) {
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    fn entry(name: &str) -> Entry {
        let secret = Secret::from_base32("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ").unwrap();
        Entry::new(
            name,
            &secret,
            Some("PyPI"),
            Some("user"),
            TotpParams::default(),
            1,
        )
        .unwrap()
    }

    fn no_prompt() -> Result<Zeroizing<String>> {
        panic!("passphrase must not be requested");
    }

    fn pass(p: &str) -> impl FnOnce() -> Result<Zeroizing<String>> + '_ {
        move || Ok(Zeroizing::new(p.to_owned()))
    }

    #[test]
    fn missing_file_is_empty_vault() {
        let path = tmp_path();
        let v = Vault::load(&path, no_prompt).unwrap();
        assert!(v.entries().is_empty() && !v.is_encrypted());
    }

    #[test]
    fn plaintext_roundtrip() {
        let path = tmp_path();
        let mut v = Vault::new();
        v.add(entry("pypi"), false).unwrap();
        v.add(entry("github"), false).unwrap();
        v.save(&path).unwrap();
        let loaded = Vault::load(&path, no_prompt).unwrap();
        let names: Vec<_> = loaded.entries().iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, ["github", "pypi"]);
        assert_eq!(
            loaded.find("pypi").unwrap().code(59).unwrap(),
            entry("x").code(59).unwrap()
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        cleanup(&path);
    }

    #[test]
    fn encrypted_roundtrip_hides_secret() {
        let path = tmp_path();
        let mut v = Vault::new();
        v.add(entry("pypi"), false).unwrap();
        v.set_passphrase(Some(Zeroizing::new("correct horse".into())))
            .unwrap();
        v.save(&path).unwrap();
        let raw = fs::read_to_string(&path).unwrap();
        assert!(raw.contains("ciphertext") && !raw.contains("GEZDGNBVGY3TQOJQ"));
        assert!(!raw.contains("pypi"));
        let loaded = Vault::load(&path, pass("correct horse")).unwrap();
        assert!(loaded.is_encrypted());
        assert_eq!(loaded.entries().len(), 1);
        cleanup(&path);
    }

    #[test]
    fn wrong_passphrase_and_tampering_fail() {
        let path = tmp_path();
        let mut v = Vault::new();
        v.add(entry("pypi"), false).unwrap();
        v.set_passphrase(Some(Zeroizing::new("correct horse".into())))
            .unwrap();
        v.save(&path).unwrap();
        assert!(Vault::load(&path, pass("wrong passphrase")).is_err());

        let mut file: FileFormat = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        let mut ct = BASE64
            .decode(file.ciphertext.as_ref().unwrap().as_bytes())
            .unwrap();
        ct[0] ^= 1;
        file.ciphertext = Some(BASE64.encode(&ct));
        fs::write(&path, serde_json::to_vec(&file).unwrap()).unwrap();
        assert!(Vault::load(&path, pass("correct horse")).is_err());
        cleanup(&path);
    }

    #[test]
    fn rejects_excessive_kdf_parameters() {
        let path = tmp_path();
        let mut v = Vault::new();
        v.add(entry("pypi"), false).unwrap();
        v.set_passphrase(Some(Zeroizing::new("correct horse".into())))
            .unwrap();
        v.save(&path).unwrap();
        let mut file: FileFormat = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        file.kdf.as_mut().unwrap().m_cost = u32::MAX;
        fs::write(&path, serde_json::to_vec(&file).unwrap()).unwrap();
        assert!(Vault::load(&path, pass("correct horse")).is_err());
        cleanup(&path);
    }

    #[test]
    fn short_passphrase_rejected() {
        let mut v = Vault::new();
        assert!(v
            .set_passphrase(Some(Zeroizing::new("short".into())))
            .is_err());
    }

    #[test]
    fn add_remove_find() {
        let mut v = Vault::new();
        v.add(entry("pypi"), false).unwrap();
        assert!(v.add(entry("PyPI"), false).is_err());
        v.add(entry("PyPI"), true).unwrap();
        assert_eq!(v.entries().len(), 1);
        v.add(entry("pypi-test"), false).unwrap();
        v.add(entry("github"), false).unwrap();
        assert_eq!(v.find("GITHUB").unwrap().name, "github");
        assert_eq!(v.find("gi").unwrap().name, "github");
        assert!(matches!(v.find("py"), Err(Error::AmbiguousEntry { .. })));
        assert_eq!(v.find("pypi").unwrap().name, "PyPI");
        assert!(matches!(v.find("nope"), Err(Error::EntryNotFound(_))));
        assert!(v.remove("pypi-test").is_ok());
        assert!(v.remove("pyp").is_err());
    }

    #[test]
    fn name_validation() {
        for ok in ["pypi", "my.bank_2", "a@b", "x-y"] {
            assert!(validate_name(ok).is_ok(), "{ok}");
        }
        for bad in ["", "-x", "a b", "a/b", &"a".repeat(65), "naïve"] {
            assert!(validate_name(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn debug_never_leaks_secret() {
        assert!(!format!("{:?}", entry("pypi")).contains("GEZDG"));
    }

    fn entry_at(name: &str, secret: &str, ts: u64) -> Entry {
        let secret = Secret::from_base32(secret).unwrap();
        Entry::new(name, &secret, None, None, TotpParams::default(), ts).unwrap()
    }

    const S1: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    const S2: &str = "MFRGGZDFMZTWQ2LKNNWG23TPOBYXE43UOV3HO6DZPI";

    fn vault_with(entries: Vec<Entry>) -> Vault {
        let mut v = Vault::new();
        for e in entries {
            v.add(e, false).unwrap();
        }
        v
    }

    #[test]
    fn loads_version_1_files() {
        // Exactly what releases before sync support wrote.
        let v1 = format!(
            r#"{{"version":1,"encrypted":false,"entries":[{{"name":"pypi","issuer":"PyPI","secret":"{S1}","algorithm":"sha1","digits":6,"period":30,"created":5}}]}}"#
        );
        let v = Vault::from_bytes(v1.as_bytes(), "t", no_prompt).unwrap();
        assert_eq!(v.entries().len(), 1);
        assert_eq!(v.entries()[0].updated(), 5);
        assert!(v.tombstones().is_empty());
        // and re-saves as version 2
        let out = String::from_utf8(v.to_bytes().unwrap().to_vec()).unwrap();
        assert!(out.contains("\"version\": 2"));
    }

    #[test]
    fn loads_encrypted_version_1_files() {
        // Build a v1 encrypted payload by hand: bare entry list, v1 AAD.
        let entries = vec![entry("pypi")];
        let mut salt = [0u8; SALT_LEN];
        let mut nonce = [0u8; NONCE_LEN];
        getrandom::fill(&mut salt).unwrap();
        getrandom::fill(&mut nonce).unwrap();
        let key = derive_key(b"correct horse", &salt, KDF_M_COST, KDF_T_COST, KDF_P_COST).unwrap();
        let cipher = ChaCha20Poly1305::new_from_slice(&*key).unwrap();
        let plain = serde_json::to_vec(&entries).unwrap();
        let ct = cipher
            .encrypt(
                &Nonce::from(nonce),
                Payload_ {
                    msg: &plain,
                    aad: AAD_V1,
                },
            )
            .unwrap();
        let file = FileFormat {
            version: 1,
            encrypted: true,
            entries: vec![],
            tombstones: vec![],
            kdf: Some(Kdf {
                algorithm: "argon2id".into(),
                m_cost: KDF_M_COST,
                t_cost: KDF_T_COST,
                p_cost: KDF_P_COST,
                salt: BASE64.encode(&salt),
            }),
            nonce: Some(BASE64.encode(&nonce)),
            ciphertext: Some(BASE64.encode(&ct)),
        };
        let raw = serde_json::to_vec(&file).unwrap();
        let v = Vault::from_bytes(&raw, "t", pass("correct horse")).unwrap();
        assert_eq!(v.entries().len(), 1);
        assert!(v.is_encrypted());
    }

    #[test]
    fn rejects_future_versions() {
        let raw = br#"{"version":99,"encrypted":false}"#;
        assert!(Vault::from_bytes(raw, "t", no_prompt).is_err());
    }

    #[test]
    fn remove_records_tombstone_and_add_clears_it() {
        let mut v = vault_with(vec![entry_at("a", S1, 100)]);
        v.remove_at("a", 200).unwrap();
        assert!(v.entries().is_empty());
        assert_eq!(v.tombstones()[0].deleted_at, 200);
        v.add(entry_at("a", S1, 150), false).unwrap(); // clock behind: must still win
        assert!(v.tombstones().is_empty());
        assert!(v.find("a").unwrap().updated() > 200);
    }

    #[test]
    fn merge_unions_additions_from_both_sides() {
        let a = vault_with(vec![entry_at("a", S1, 10)]);
        let b = vault_with(vec![entry_at("b", S2, 20)]);
        let m = a.merged_with(&b, 1000);
        let names: Vec<_> = m.entries().iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, ["a", "b"]);
        assert!(
            m.same_content(&b.merged_with(&a, 1000)),
            "merge must commute"
        );
        assert!(
            m.same_content(&m.merged_with(&a, 1000)),
            "merge must be idempotent"
        );
    }

    #[test]
    fn merge_propagates_deletion_and_respects_readd() {
        let base = vault_with(vec![entry_at("a", S1, 10), entry_at("b", S2, 10)]);
        let mut phone = base.clone();
        phone.remove_at("a", 50).unwrap();
        let laptop = base.clone();
        let m = laptop.merged_with(&phone, 100);
        assert_eq!(m.entries().len(), 1);
        assert_eq!(m.entries()[0].name, "b");
        assert_eq!(m.tombstones().len(), 1);

        // re-adding later beats the old deletion
        let mut readded = phone.clone();
        readded.add(entry_at("a", S2, 80), false).unwrap();
        let m2 = m.merged_with(&readded, 100);
        assert_eq!(m2.entries().len(), 2);
        assert!(m2.tombstones().is_empty());
    }

    #[test]
    fn merge_prefers_newest_edit_and_ties_keep_the_account() {
        let old = vault_with(vec![entry_at("a", S1, 10)]);
        let newer = vault_with(vec![entry_at("a", S2, 20)]);
        let m = old.merged_with(&newer, 100);
        assert_eq!(m.find("a").unwrap().secret().unwrap().to_base32(), S2);
        assert!(m.same_content(&newer.merged_with(&old, 100)));

        // deletion at exactly the same second as the last edit: keep the account
        let mut deleted = vault_with(vec![entry_at("a", S1, 10)]);
        deleted.tombstones.push(Tombstone {
            name: "a".into(),
            deleted_at: 10,
        });
        deleted.entries.clear();
        let m = old.merged_with(&deleted, 100);
        assert_eq!(m.entries().len(), 1);
    }

    #[test]
    fn expired_tombstones_are_pruned() {
        let mut v = Vault::new();
        v.tombstones.push(Tombstone {
            name: "old".into(),
            deleted_at: 1,
        });
        v.tombstones.push(Tombstone {
            name: "new".into(),
            deleted_at: TOMBSTONE_TTL_SECS,
        });
        let m = v.merged_with(&Vault::new(), TOMBSTONE_TTL_SECS + 10);
        let names: Vec<_> = m.tombstones().iter().map(|t| t.name.as_str()).collect();
        assert_eq!(names, ["new"]);
    }

    #[test]
    fn diff_reports_changes() {
        let a = vault_with(vec![entry_at("a", S1, 10), entry_at("b", S1, 10)]);
        let mut b = a.clone();
        b.remove_at("a", 20).unwrap();
        b.add(entry_at("b", S2, 30), true).unwrap();
        b.add(entry_at("c", S2, 30), false).unwrap();
        let d = a.diff_to(&b);
        assert_eq!(d.added, ["c"]);
        assert_eq!(d.updated, ["b"]);
        assert_eq!(d.removed, ["a"]);
        assert!(a.diff_to(&a).is_empty());
    }

    #[test]
    fn encrypted_roundtrip_preserves_tombstones() {
        let mut v = vault_with(vec![entry_at("a", S1, 10)]);
        v.remove_at("a", 20).unwrap();
        v.set_passphrase(Some(Zeroizing::new("correct horse".into())))
            .unwrap();
        let bytes = v.to_bytes().unwrap();
        let back = Vault::from_bytes(&bytes, "t", pass("correct horse")).unwrap();
        assert!(back.same_content(&v));
        assert_eq!(back.tombstones().len(), 1);
    }

    #[test]
    fn stored_remote_password_stays_local() {
        let mut v = vault_with(vec![entry_at("a", S1, 10)]);
        // plaintext vaults cannot hold credentials
        assert!(v
            .set_remote_password(Some(Zeroizing::new("db-secret".into())))
            .is_err());
        v.set_passphrase(Some(Zeroizing::new("correct horse".into())))
            .unwrap();
        assert!(v
            .set_remote_password(Some(Zeroizing::new(String::new())))
            .is_err());
        v.set_remote_password(Some(Zeroizing::new("db-secret".into())))
            .unwrap();

        // local save keeps it, remote upload never contains it
        let local = v.to_bytes().unwrap();
        let back = Vault::from_bytes(&local, "t", pass("correct horse")).unwrap();
        assert_eq!(back.remote_password().unwrap().as_str(), "db-secret");
        let remote = v.to_remote_bytes().unwrap();
        let back = Vault::from_bytes(&remote, "t", pass("correct horse")).unwrap();
        assert!(back.remote_password().is_none());
        assert!(back.same_content(&v));
        assert!(
            !String::from_utf8_lossy(&local).contains("db-secret"),
            "must be encrypted"
        );

        // merging keeps this device's password; decrypting the vault drops it
        let other = vault_with(vec![entry_at("b", S2, 20)]);
        assert_eq!(
            v.merged_with(&other, 100)
                .remote_password()
                .unwrap()
                .as_str(),
            "db-secret"
        );
        v.set_passphrase(None).unwrap();
        assert!(v.remote_password().is_none());
    }
}
