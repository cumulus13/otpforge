//! Ways to supply the vault passphrase without typing it every time.
//!
//! Sources, in the order they are tried by [`resolve`]:
//!
//! 1. `OTPFORGE_PASSPHRASE`: the passphrase itself.
//! 2. `OTPFORGE_PASSPHRASE_FILE`: path of a file that contains it (Docker/Kubernetes secrets, `restic`-style).
//! 3. `OTPFORGE_PASSPHRASE_COMMAND`: a program that prints it (password manager); no shell is involved.
//! 4. The *remembered* passphrase: a key file next to the vault written by `otpforge vault remember`.
//!
//! The key file holds the passphrase in plain text (mode `0600`, directory `0700`) and is never synced:
//! it protects the vault copies that leave the device (database, backups, other computers), not a file
//! read on this device by someone who can read your files.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use data_encoding::BASE32_NOPAD;
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::remote::{passphrase_command_hint, run_secret_command, split_command};
use crate::vault::{atomic_write, MIN_PASSPHRASE_LEN};

/// Where a passphrase came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PassphraseSource {
    /// `OTPFORGE_PASSPHRASE`.
    Environment,
    /// `OTPFORGE_PASSPHRASE_FILE`.
    EnvironmentFile,
    /// `OTPFORGE_PASSPHRASE_COMMAND`.
    Command,
    /// The key file written by `vault remember`.
    Remembered,
}

impl PassphraseSource {
    /// Short description for messages.
    pub fn describe(self) -> &'static str {
        match self {
            Self::Environment => "OTPFORGE_PASSPHRASE",
            Self::EnvironmentFile => "the file named by OTPFORGE_PASSPHRASE_FILE",
            Self::Command => "OTPFORGE_PASSPHRASE_COMMAND",
            Self::Remembered => "the passphrase remembered on this device",
        }
    }
}

/// Location of the remembered-passphrase file for a vault (`<vault stem>.key`).
pub fn key_file_path(vault: &Path) -> PathBuf {
    let stem = vault
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "vault".into());
    vault.with_file_name(format!("{stem}.key"))
}

/// Reads a passphrase file: UTF-8 (an optional BOM is ignored), trailing newlines removed.
fn read_passphrase_file(path: &Path) -> Result<Zeroizing<String>> {
    let raw = Zeroizing::new(fs::read(path).map_err(|e| {
        Error::Vault(format!(
            "cannot read passphrase file {}: {e}",
            path.display()
        ))
    })?);
    if raw.starts_with(&[0xFF, 0xFE]) || raw.starts_with(&[0xFE, 0xFF]) {
        return Err(Error::Vault(format!(
            "{} is UTF-16 encoded; save it as UTF-8 (in PowerShell: `Set-Content -Encoding utf8NoBOM`)",
            path.display()
        )));
    }
    let bytes = raw.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(&raw);
    let text = Zeroizing::new(
        std::str::from_utf8(bytes)
            .map_err(|_| Error::Vault(format!("{} is not valid UTF-8", path.display())))?
            .to_owned(),
    );
    let trimmed = text.trim_end_matches(['\r', '\n']);
    if trimmed.is_empty() {
        return Err(Error::Vault(format!("{} is empty", path.display())));
    }
    Ok(Zeroizing::new(trimmed.to_owned()))
}

/// The remembered passphrase, if `vault remember` was used for this vault.
pub fn remembered(vault: &Path) -> Result<Option<Zeroizing<String>>> {
    let path = key_file_path(vault);
    if !path.exists() {
        return Ok(None);
    }
    read_passphrase_file(&path).map(Some)
}

/// Finds a passphrase without asking: environment, file, command, remembered (in that order).
pub fn resolve(vault: &Path) -> Result<Option<(Zeroizing<String>, PassphraseSource)>> {
    if let Ok(p) = std::env::var("OTPFORGE_PASSPHRASE") {
        if !p.is_empty() {
            return Ok(Some((Zeroizing::new(p), PassphraseSource::Environment)));
        }
    }
    if let Ok(path) = std::env::var("OTPFORGE_PASSPHRASE_FILE") {
        if !path.is_empty() {
            return read_passphrase_file(Path::new(&path))
                .map(|p| Some((p, PassphraseSource::EnvironmentFile)));
        }
    }
    if let Ok(line) = std::env::var("OTPFORGE_PASSPHRASE_COMMAND") {
        if !line.trim().is_empty() {
            let cmd = split_command(&line)?;
            return run_secret_command(
                &cmd,
                "OTPFORGE_PASSPHRASE_COMMAND",
                passphrase_command_hint(),
            )
            .map(|p| Some((p, PassphraseSource::Command)));
        }
    }
    Ok(remembered(vault)?.map(|p| (p, PassphraseSource::Remembered)))
}

/// Remembers `passphrase` for this vault on this device. Returns the key file path.
pub fn remember(vault: &Path, passphrase: &str) -> Result<PathBuf> {
    if passphrase.chars().count() < MIN_PASSPHRASE_LEN {
        return Err(Error::Vault(format!(
            "passphrase must be at least {MIN_PASSPHRASE_LEN} characters"
        )));
    }
    let path = key_file_path(vault);
    atomic_write(&path, passphrase.as_bytes())?;
    Ok(path)
}

/// Forgets the remembered passphrase. Returns whether there was one.
pub fn forget(vault: &Path) -> Result<bool> {
    match fs::remove_file(key_file_path(vault)) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}

/// True if the key file can be read by other users (Unix); always false elsewhere.
#[cfg(unix)]
pub fn key_file_exposed(vault: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    key_file_path(vault)
        .metadata()
        .is_ok_and(|m| m.permissions().mode() & 0o077 != 0)
}

/// True if the key file can be read by other users (Unix); always false elsewhere.
#[cfg(not(unix))]
pub fn key_file_exposed(_vault: &Path) -> bool {
    false
}

/// A random 160-bit key formatted for humans: `ABCD-EFGH-IJKL-MNOP-QRST-UVWX-YZ23-4567`.
/// Use it as a vault passphrase when you do not want to invent or type one.
pub fn generate_key() -> Result<Zeroizing<String>> {
    let mut bytes = Zeroizing::new([0u8; 20]);
    getrandom::fill(&mut *bytes).map_err(|e| Error::Rng(e.to_string()))?;
    let encoded = Zeroizing::new(BASE32_NOPAD.encode(&*bytes));
    let grouped: Vec<&str> = encoded
        .as_bytes()
        .chunks(4)
        .map(|c| std::str::from_utf8(c).expect("base32 is ASCII"))
        .collect();
    Ok(Zeroizing::new(grouped.join("-")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    fn clear_env() {
        for v in [
            "OTPFORGE_PASSPHRASE",
            "OTPFORGE_PASSPHRASE_FILE",
            "OTPFORGE_PASSPHRASE_COMMAND",
        ] {
            std::env::remove_var(v);
        }
    }

    fn tmp(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("otpforge-pp-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn key_file_lifecycle() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        clear_env();
        let dir = tmp("life");
        let vault = dir.join("vault.json");
        assert_eq!(key_file_path(&vault), dir.join("vault.key"));
        assert!(remembered(&vault).unwrap().is_none());
        assert!(resolve(&vault).unwrap().is_none());
        assert!(remember(&vault, "short").is_err());

        let path = remember(&vault, "correct horse battery").unwrap();
        assert_eq!(path, dir.join("vault.key"));
        let (pw, src) = resolve(&vault).unwrap().unwrap();
        assert_eq!(
            (pw.as_str(), src),
            ("correct horse battery", PassphraseSource::Remembered)
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(path.metadata().unwrap().permissions().mode() & 0o777, 0o600);
            assert!(!key_file_exposed(&vault));
            fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
            assert!(key_file_exposed(&vault));
        }
        assert!(forget(&vault).unwrap());
        assert!(!forget(&vault).unwrap());
        assert!(resolve(&vault).unwrap().is_none());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn sources_are_tried_in_order() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        clear_env();
        let dir = tmp("order");
        let vault = dir.join("vault.json");
        remember(&vault, "from-key-file-1").unwrap();
        let file = dir.join("pass.txt");
        fs::write(&file, "from-env-file-1\r\n").unwrap();

        std::env::set_var("OTPFORGE_PASSPHRASE_FILE", &file);
        let (pw, src) = resolve(&vault).unwrap().unwrap();
        assert_eq!(
            (pw.as_str(), src),
            ("from-env-file-1", PassphraseSource::EnvironmentFile)
        );

        std::env::set_var("OTPFORGE_PASSPHRASE", "from-env-var-1");
        let (pw, src) = resolve(&vault).unwrap().unwrap();
        assert_eq!(
            (pw.as_str(), src),
            ("from-env-var-1", PassphraseSource::Environment)
        );
        std::env::remove_var("OTPFORGE_PASSPHRASE");

        // a broken explicit source is an error, never a silent fallback
        std::env::set_var("OTPFORGE_PASSPHRASE_FILE", dir.join("missing.txt"));
        assert!(resolve(&vault).is_err());
        clear_env();

        std::env::set_var(
            "OTPFORGE_PASSPHRASE_COMMAND",
            "definitely-not-installed-xyz --x",
        );
        let err = resolve(&vault).unwrap_err().to_string();
        assert!(
            err.contains("not found") && err.contains("PROGRAM that prints the vault passphrase"),
            "{err}"
        );
        #[cfg(unix)]
        {
            std::env::set_var(
                "OTPFORGE_PASSPHRASE_COMMAND",
                "sh -c 'printf from-command-1'",
            );
            let (pw, src) = resolve(&vault).unwrap().unwrap();
            assert_eq!(
                (pw.as_str(), src),
                ("from-command-1", PassphraseSource::Command)
            );
        }
        clear_env();
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn passphrase_files_tolerate_windows_editors() {
        let dir = tmp("enc");
        let f = dir.join("p.txt");
        fs::write(&f, b"\xEF\xBB\xBFwith-bom-1234\r\n").unwrap();
        assert_eq!(read_passphrase_file(&f).unwrap().as_str(), "with-bom-1234");
        fs::write(&f, b"\xFF\xFEp\0a\0").unwrap();
        assert!(read_passphrase_file(&f)
            .unwrap_err()
            .to_string()
            .contains("UTF-16"));
        fs::write(&f, b"\xC3\x28").unwrap();
        assert!(read_passphrase_file(&f).is_err());
        fs::write(&f, b"\r\n").unwrap();
        assert!(read_passphrase_file(&f)
            .unwrap_err()
            .to_string()
            .contains("empty"));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn generated_keys_are_strong_and_well_formed() {
        let a = generate_key().unwrap();
        let b = generate_key().unwrap();
        assert_ne!(*a, *b);
        assert_eq!(a.len(), 39);
        let groups: Vec<&str> = a.split('-').collect();
        assert_eq!(groups.len(), 8);
        assert!(groups.iter().all(|g| g.len() == 4
            && g.bytes()
                .all(|c| c.is_ascii_uppercase() || (b'2'..=b'7').contains(&c))));
        assert!(a.len() >= MIN_PASSPHRASE_LEN);
    }
}
