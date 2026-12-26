//! Two-way sync of the local vault with a [`Remote`].
//!
//! The remote only ever sees the passphrase-encrypted vault file. Sync downloads
//! it, decrypts it with the local passphrase, merges account by account
//! (see [`Vault::merged_with`]), and uploads the result with an optimistic-lock
//! check; if another device wins the race the whole step is retried.

use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::remote::Remote;
use crate::vault::{atomic_write, now_secs, Vault, VaultDiff};

const MAX_ATTEMPTS: u32 = 10;

/// Short randomised pause so devices that collided do not collide again.
fn backoff(attempt: u32) {
    let mut jitter = [0u8; 1];
    let _ = getrandom::fill(&mut jitter);
    let ms = 25 * u64::from(attempt) + u64::from(jitter[0]) % 100;
    std::thread::sleep(Duration::from_millis(ms));
}

/// Options for [`sync`].
#[derive(Clone, Default)]
pub struct SyncOptions {
    /// Compute and report the result without writing anything.
    pub dry_run: bool,
    /// Where to record the remote version after a successful sync.
    pub state_path: Option<PathBuf>,
    /// Override the clock (tests); `None` = now.
    pub now: Option<u64>,
    /// Passphrase rotation: re-encrypt the merged vault (locally and remotely) with this
    /// passphrase. The remote may still be under the old passphrase or, if another device
    /// already rotated it, under this one; both are accepted.
    pub rekey_to: Option<Zeroizing<String>>,
}

/// What a sync did (or would do, for a dry run).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SyncReport {
    /// Accounts the local vault gained, changed or lost.
    pub local: VaultDiff,
    /// Accounts the remote gained, changed or lost.
    pub remote: VaultDiff,
    /// The remote did not exist and was created.
    pub initialized_remote: bool,
    /// Remote version after the sync.
    pub remote_version: Option<String>,
    /// Nothing was written because of `dry_run`.
    pub dry_run: bool,
}

impl SyncReport {
    /// True when both sides were already identical.
    pub fn is_noop(&self) -> bool {
        self.local.is_empty() && self.remote.is_empty() && !self.initialized_remote
    }
}

/// Bookkeeping about the last successful sync.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncState {
    /// Description of the remote that was synced with.
    pub remote: String,
    /// Remote version after that sync.
    pub version: String,
    /// When it happened (Unix seconds).
    pub synced_at: u64,
}

impl SyncState {
    /// Reads the state file; any problem yields `None` (it is only a cache).
    pub fn load(path: &Path) -> Option<Self> {
        serde_json::from_slice(&std::fs::read(path).ok()?).ok()
    }

    /// Writes the state file.
    pub fn save(&self, path: &Path) -> Result<()> {
        atomic_write(path, &serde_json::to_vec_pretty(self)?)
    }
}

/// Cheap staleness check: does the remote differ from what we last synced?
pub fn is_stale(remote: &mut dyn Remote, state_path: &Path) -> Result<bool> {
    let current = remote.version()?;
    let known = SyncState::load(state_path);
    Ok(match (current, known) {
        (None, _) => true,
        (Some(v), Some(s)) => s.version != v || s.remote != remote.describe(),
        (Some(_), None) => true,
    })
}

/// Merges `local` with the remote and writes the result to both sides.
///
/// `local` must be encrypted. On success `local` holds the merged state and has
/// been saved to `local_path` (unless it did not change).
pub fn sync(
    local: &mut Vault,
    local_path: &Path,
    remote: &mut dyn Remote,
    opts: &SyncOptions,
) -> Result<SyncReport> {
    let passphrase = local.passphrase().cloned().ok_or(Error::NeedsEncryption)?;
    let now = opts.now.unwrap_or_else(now_secs);
    let mut candidates = vec![passphrase.clone()];
    if let Some(new) = &opts.rekey_to {
        if **new != *passphrase {
            candidates.push(new.clone());
        }
    }

    for attempt in 0..MAX_ATTEMPTS {
        if attempt > 0 {
            backoff(attempt);
        }
        let blob = remote.load()?;
        let (remote_vault, expected) = match &blob {
            None => (None, None),
            Some(b) => {
                let mut found = None;
                for pw in &candidates {
                    let pw = pw.clone();
                    match Vault::from_bytes(&b.data, &remote.describe(), move || Ok(pw)) {
                        Ok(v) => {
                            found = Some(v);
                            break;
                        }
                        Err(Error::Vault(m)) if m.contains("wrong passphrase") => {}
                        Err(e) => return Err(e),
                    }
                }
                let rv = found.ok_or_else(|| {
                    Error::Remote(
                        "the remote vault cannot be decrypted with this vault's passphrase \
                         (another device uses a different one, or the data is corrupted); \
                         if you changed the passphrase elsewhere, run `otpforge vault passwd` \
                         and enter the new one (if you no longer know the old one, delete this \
                         device's vault, see `otpforge vault path`, and run `otpforge sync` to join again)"
                            .into(),
                    )
                })?;
                if !rv.is_encrypted() {
                    return Err(Error::Remote(
                        "the remote vault is not encrypted; refusing to use it".into(),
                    ));
                }
                (Some(rv), Some(b.version.as_str()))
            }
        };

        let mut merged = match &remote_vault {
            Some(rv) => local.merged_with(rv, now),
            None => local.merged_with(&Vault::new(), now),
        };
        let rekeyed = opts.rekey_to.is_some();
        if let Some(new) = &opts.rekey_to {
            merged.set_passphrase(Some(new.clone()))?;
        }
        let local_changed = rekeyed || !merged.same_content(local);
        let remote_changed = rekeyed
            || match &remote_vault {
                Some(rv) => !merged.same_content(rv),
                None => true,
            };
        let mut report = SyncReport {
            local: local.diff_to(&merged),
            remote: match &remote_vault {
                Some(rv) => rv.diff_to(&merged),
                None => Vault::new().diff_to(&merged),
            },
            initialized_remote: remote_vault.is_none(),
            remote_version: expected.map(str::to_owned),
            dry_run: opts.dry_run,
        };
        if opts.dry_run {
            return Ok(report);
        }

        if remote_changed {
            // Never upload anything that belongs to this device only (e.g. the stored DB password).
            let bytes = merged.to_remote_bytes()?;
            match remote.store(&bytes, expected) {
                Ok(version) => report.remote_version = Some(version),
                Err(Error::Conflict) => continue,
                Err(e) => return Err(e),
            }
        }
        if local_changed {
            merged.save(local_path)?;
            *local = merged;
        }
        if let (Some(path), Some(version)) = (&opts.state_path, &report.remote_version) {
            // Only a cache: failing to write it must not fail the sync.
            let _ = SyncState {
                remote: remote.describe(),
                version: version.clone(),
                synced_at: now,
            }
            .save(path);
        }
        return Ok(report);
    }
    Err(Error::Remote(format!(
        "gave up after {MAX_ATTEMPTS} attempts: the remote vault keeps changing"
    )))
}

/// Runs `f` on a worker thread and gives up after `secs` seconds.
///
/// Network calls here are blocking; this bounds the time a CLI command can be
/// held up by a dead connection. On timeout the worker is abandoned and ends
/// with the process.
pub fn with_deadline<T, F>(secs: u64, f: F) -> Result<T>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    let (tx, rx) = mpsc::channel();
    std::thread::Builder::new()
        .name("otpforge-sync".into())
        .spawn(move || {
            let _ = tx.send(f());
        })
        .map_err(|e| Error::Remote(format!("cannot start sync thread: {e}")))?;
    rx.recv_timeout(Duration::from_secs(secs)).map_err(|_| {
        Error::Remote(format!(
            "timed out after {secs}s (raise sync_timeout_secs if your network is slow)"
        ))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::otp::TotpParams;
    use crate::remote::{self, BackendConfig, FileConfig, RemoteConfig};
    use crate::secret::Secret;
    use crate::vault::Entry;
    use zeroize::Zeroizing;

    const S1: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    const S2: &str = "MFRGGZDFMZTWQ2LKNNWG23TPOBYXE43UOV3HO6DZPI";

    struct Dir(PathBuf);
    impl Dir {
        fn new(tag: &str) -> Self {
            let p =
                std::env::temp_dir().join(format!("otpforge-sync-{}-{tag}", std::process::id()));
            let _ = std::fs::remove_dir_all(&p);
            std::fs::create_dir_all(&p).unwrap();
            Dir(p)
        }
        fn file(&self, n: &str) -> PathBuf {
            self.0.join(n)
        }
    }
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn entry(name: &str, secret: &str, ts: u64) -> Entry {
        let s = Secret::from_base32(secret).unwrap();
        Entry::new(name, &s, None, None, TotpParams::default(), ts).unwrap()
    }

    fn device(pass: &str) -> Vault {
        let mut v = Vault::new();
        v.set_passphrase(Some(Zeroizing::new(pass.to_owned())))
            .unwrap();
        v
    }

    fn remote_at(path: PathBuf) -> Box<dyn Remote> {
        let cfg = RemoteConfig {
            backend: BackendConfig::File(FileConfig { path }),
            auto_sync: Default::default(),
            sync_timeout_secs: 20,
        };
        remote::open(&cfg, None).unwrap()
    }

    fn opts(now: u64) -> SyncOptions {
        SyncOptions {
            now: Some(now),
            ..Default::default()
        }
    }

    #[test]
    fn requires_encryption() {
        let dir = Dir::new("enc");
        let mut plain = Vault::new();
        let mut r = remote_at(dir.file("remote.json"));
        let err = sync(&mut plain, &dir.file("l.json"), r.as_mut(), &opts(10)).unwrap_err();
        assert!(matches!(err, Error::NeedsEncryption));
    }

    #[test]
    fn first_device_initialises_remote_second_device_adopts_it() {
        let dir = Dir::new("two");
        let remote_path = dir.file("remote.json");

        let mut a = device("correct horse");
        a.add(entry("pypi", S1, 10), false).unwrap();
        let mut ra = remote_at(remote_path.clone());
        let rep = sync(&mut a, &dir.file("a.json"), ra.as_mut(), &opts(20)).unwrap();
        assert!(rep.initialized_remote);
        assert_eq!(rep.remote.added, ["pypi"]);
        assert!(remote_path.exists());
        // the remote file is encrypted
        let raw = std::fs::read_to_string(&remote_path).unwrap();
        assert!(raw.contains("ciphertext") && !raw.contains(S1));

        // brand-new device: empty vault, same passphrase
        let mut b = device("correct horse");
        let mut rb = remote_at(remote_path.clone());
        let rep = sync(&mut b, &dir.file("b.json"), rb.as_mut(), &opts(30)).unwrap();
        assert_eq!(rep.local.added, ["pypi"]);
        assert!(rep.remote.is_empty());
        assert_eq!(b.entries().len(), 1);
        // local file was written and is readable
        let reload = Vault::load(&dir.file("b.json"), || {
            Ok(Zeroizing::new("correct horse".into()))
        })
        .unwrap();
        assert!(reload.same_content(&b));
    }

    #[test]
    fn changes_flow_both_ways_and_deletions_propagate() {
        let dir = Dir::new("flow");
        let rp = dir.file("remote.json");
        let (pa, pb) = (dir.file("a.json"), dir.file("b.json"));

        let mut a = device("correct horse");
        a.add(entry("one", S1, 10), false).unwrap();
        sync(&mut a, &pa, remote_at(rp.clone()).as_mut(), &opts(11)).unwrap();

        let mut b = device("correct horse");
        sync(&mut b, &pb, remote_at(rp.clone()).as_mut(), &opts(12)).unwrap();
        assert_eq!(b.entries().len(), 1);

        // A adds, B adds (concurrently), both sync
        a.add(entry("two", S2, 20), false).unwrap();
        b.add(entry("three", S2, 21), false).unwrap();
        sync(&mut a, &pa, remote_at(rp.clone()).as_mut(), &opts(22)).unwrap();
        sync(&mut b, &pb, remote_at(rp.clone()).as_mut(), &opts(23)).unwrap();
        sync(&mut a, &pa, remote_at(rp.clone()).as_mut(), &opts(24)).unwrap();
        let names = |v: &Vault| {
            v.entries()
                .iter()
                .map(|e| e.name.clone())
                .collect::<Vec<_>>()
        };
        assert_eq!(names(&a), ["one", "three", "two"]);
        assert_eq!(names(&b), names(&a));

        // B deletes "one"; the deletion reaches A
        b.remove_at("one", 30).unwrap();
        sync(&mut b, &pb, remote_at(rp.clone()).as_mut(), &opts(31)).unwrap();
        let rep = sync(&mut a, &pa, remote_at(rp.clone()).as_mut(), &opts(32)).unwrap();
        assert_eq!(rep.local.removed, ["one"]);
        assert_eq!(names(&a), ["three", "two"]);

        // a second sync is a no-op
        let rep = sync(&mut a, &pa, remote_at(rp.clone()).as_mut(), &opts(33)).unwrap();
        assert!(rep.is_noop(), "{rep:?}");
    }

    #[test]
    fn dry_run_writes_nothing() {
        let dir = Dir::new("dry");
        let mut a = device("correct horse");
        a.add(entry("one", S1, 10), false).unwrap();
        let mut r = remote_at(dir.file("remote.json"));
        let o = SyncOptions {
            dry_run: true,
            now: Some(11),
            ..Default::default()
        };
        let rep = sync(&mut a, &dir.file("a.json"), r.as_mut(), &o).unwrap();
        assert!(rep.dry_run && rep.initialized_remote);
        assert!(!dir.file("remote.json").exists());
        assert!(!dir.file("a.json").exists());
    }

    #[test]
    fn wrong_passphrase_is_reported_clearly() {
        let dir = Dir::new("pw");
        let rp = dir.file("remote.json");
        let mut a = device("correct horse");
        a.add(entry("one", S1, 10), false).unwrap();
        sync(
            &mut a,
            &dir.file("a.json"),
            remote_at(rp.clone()).as_mut(),
            &opts(11),
        )
        .unwrap();

        let mut b = device("another passphrase");
        let err = sync(
            &mut b,
            &dir.file("b.json"),
            remote_at(rp).as_mut(),
            &opts(12),
        )
        .unwrap_err();
        assert!(err.to_string().contains("different one"), "{err}");
        assert!(!dir.file("b.json").exists());
    }

    #[test]
    fn plaintext_remote_is_refused() {
        let dir = Dir::new("plain");
        let rp = dir.file("remote.json");
        let mut plain = Vault::new();
        plain.add(entry("one", S1, 10), false).unwrap();
        plain.save(&rp).unwrap();
        let mut a = device("correct horse");
        let err = sync(
            &mut a,
            &dir.file("a.json"),
            remote_at(rp).as_mut(),
            &opts(12),
        )
        .unwrap_err();
        assert!(err.to_string().contains("not encrypted"), "{err}");
    }

    #[test]
    fn conflict_is_retried() {
        // A remote that loses the first store() race.
        struct Flaky {
            inner: Box<dyn Remote>,
            fail_once: bool,
            other: Vault,
            path: PathBuf,
        }
        impl Remote for Flaky {
            fn describe(&self) -> String {
                self.inner.describe()
            }
            fn version(&mut self) -> Result<Option<String>> {
                self.inner.version()
            }
            fn load(&mut self) -> Result<Option<crate::remote::RemoteBlob>> {
                self.inner.load()
            }
            fn store(&mut self, data: &[u8], expected: Option<&str>) -> Result<String> {
                if self.fail_once {
                    self.fail_once = false;
                    // someone else uploads first
                    let bytes = self.other.to_bytes().unwrap();
                    let cur = self.inner.version().unwrap();
                    self.inner.store(&bytes, cur.as_deref()).unwrap();
                    let _ = &self.path;
                    return Err(Error::Conflict);
                }
                self.inner.store(data, expected)
            }
            fn init(&mut self) -> Result<()> {
                self.inner.init()
            }
        }

        let dir = Dir::new("retry");
        let rp = dir.file("remote.json");
        let mut other = device("correct horse");
        other.add(entry("theirs", S2, 15), false).unwrap();
        let mut me = device("correct horse");
        me.add(entry("mine", S1, 10), false).unwrap();

        let mut flaky = Flaky {
            inner: remote_at(rp.clone()),
            fail_once: true,
            other,
            path: rp.clone(),
        };
        let rep = sync(&mut me, &dir.file("me.json"), &mut flaky, &opts(20)).unwrap();
        assert_eq!(rep.local.added, ["theirs"]);
        let names: Vec<_> = me.entries().iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, ["mine", "theirs"]);
        // remote holds both
        let blob = remote_at(rp).load().unwrap().unwrap();
        let rv = Vault::from_bytes(&blob.data, "r", || {
            Ok(Zeroizing::new("correct horse".into()))
        })
        .unwrap();
        assert_eq!(rv.entries().len(), 2);
    }

    #[test]
    fn staleness_and_state_file() {
        let dir = Dir::new("state");
        let rp = dir.file("remote.json");
        let sp = dir.file("v.sync.json");
        let mut a = device("correct horse");
        a.add(entry("one", S1, 10), false).unwrap();
        let o = SyncOptions {
            state_path: Some(sp.clone()),
            now: Some(11),
            ..Default::default()
        };
        let mut r = remote_at(rp.clone());
        assert!(
            is_stale(r.as_mut(), &sp).unwrap(),
            "empty remote counts as stale"
        );
        sync(&mut a, &dir.file("a.json"), r.as_mut(), &o).unwrap();
        assert!(!is_stale(r.as_mut(), &sp).unwrap());
        // another device pushes
        let mut b = device("correct horse");
        b.add(entry("two", S2, 12), false).unwrap();
        sync(
            &mut b,
            &dir.file("b.json"),
            remote_at(rp).as_mut(),
            &opts(13),
        )
        .unwrap();
        assert!(is_stale(r.as_mut(), &sp).unwrap());
    }

    #[test]
    fn deadline_helper() {
        assert_eq!(with_deadline(5, || 7).unwrap(), 7);
        let err = with_deadline(1, || std::thread::sleep(Duration::from_secs(3))).unwrap_err();
        assert!(err.to_string().contains("timed out"));
    }

    #[test]
    fn passphrase_rotation_reaches_other_devices() {
        let dir = Dir::new("rekey");
        let rp = dir.file("remote.json");
        let (pa, pb) = (dir.file("a.json"), dir.file("b.json"));

        let mut a = device("old passphrase");
        a.add(entry("one", S1, 10), false).unwrap();
        sync(&mut a, &pa, remote_at(rp.clone()).as_mut(), &opts(11)).unwrap();
        let mut b = device("old passphrase");
        sync(&mut b, &pb, remote_at(rp.clone()).as_mut(), &opts(12)).unwrap();
        // B has an unsynced account when A rotates
        b.add(entry("from-b", S2, 13), false).unwrap();
        b.save(&pb).unwrap();

        let rotate = |to: &str| SyncOptions {
            now: Some(20),
            rekey_to: Some(Zeroizing::new(to.to_owned())),
            ..Default::default()
        };
        sync(
            &mut a,
            &pa,
            remote_at(rp.clone()).as_mut(),
            &rotate("new passphrase"),
        )
        .unwrap();
        assert_eq!(a.passphrase().unwrap().as_str(), "new passphrase");
        let raw = std::fs::read(&rp).unwrap();
        assert!(
            Vault::from_bytes(&raw, "r", || Ok(Zeroizing::new("old passphrase".into()))).is_err()
        );
        assert!(
            Vault::from_bytes(&raw, "r", || Ok(Zeroizing::new("new passphrase".into()))).is_ok()
        );

        // B's normal sync explains what happened and writes nothing
        let err = sync(&mut b, &pb, remote_at(rp.clone()).as_mut(), &opts(21)).unwrap_err();
        assert!(err.to_string().contains("vault passwd"), "{err}");

        // B rotates to the same new passphrase: nothing is lost on either side
        sync(
            &mut b,
            &pb,
            remote_at(rp.clone()).as_mut(),
            &rotate("new passphrase"),
        )
        .unwrap();
        sync(&mut a, &pa, remote_at(rp.clone()).as_mut(), &opts(22)).unwrap();
        let names = |v: &Vault| {
            v.entries()
                .iter()
                .map(|e| e.name.clone())
                .collect::<Vec<_>>()
        };
        assert_eq!(names(&a), ["from-b", "one"]);
        assert_eq!(names(&a), names(&b));
        assert!(Vault::load(&pb, || Ok(Zeroizing::new("new passphrase".into()))).is_ok());
    }

    #[test]
    fn rotation_rejects_short_passphrases_without_side_effects() {
        let dir = Dir::new("rekey-short");
        let rp = dir.file("remote.json");
        let mut a = device("old passphrase");
        a.add(entry("one", S1, 10), false).unwrap();
        sync(
            &mut a,
            &dir.file("a.json"),
            remote_at(rp.clone()).as_mut(),
            &opts(11),
        )
        .unwrap();
        let before = std::fs::read(&rp).unwrap();
        let bad = SyncOptions {
            rekey_to: Some(Zeroizing::new("short".into())),
            now: Some(12),
            ..Default::default()
        };
        assert!(sync(
            &mut a,
            &dir.file("a.json"),
            remote_at(rp.clone()).as_mut(),
            &bad
        )
        .is_err());
        assert_eq!(std::fs::read(&rp).unwrap(), before);
    }

    #[test]
    fn device_local_data_is_never_uploaded_but_survives_sync() {
        let dir = Dir::new("local-data");
        let rp = dir.file("remote.json");
        let pa = dir.file("a.json");
        let mut a = device("correct horse");
        a.add(entry("one", S1, 10), false).unwrap();
        a.set_remote_password(Some(Zeroizing::new("db-secret".into())))
            .unwrap();
        sync(&mut a, &pa, remote_at(rp.clone()).as_mut(), &opts(11)).unwrap();

        // the uploaded copy has no password, even after decryption
        let raw = std::fs::read(&rp).unwrap();
        assert!(!String::from_utf8_lossy(&raw).contains("db-secret"));
        let uploaded =
            Vault::from_bytes(&raw, "r", || Ok(Zeroizing::new("correct horse".into()))).unwrap();
        assert!(uploaded.remote_password().is_none());

        // another device pushes a change; after merging, A still has its own password
        let mut b = device("correct horse");
        b.add(entry("two", S2, 12), false).unwrap();
        sync(
            &mut b,
            &dir.file("b.json"),
            remote_at(rp.clone()).as_mut(),
            &opts(13),
        )
        .unwrap();
        assert!(b.remote_password().is_none());
        sync(&mut a, &pa, remote_at(rp).as_mut(), &opts(14)).unwrap();
        assert_eq!(a.entries().len(), 2);
        let reloaded = Vault::load(&pa, || Ok(Zeroizing::new("correct horse".into()))).unwrap();
        assert_eq!(reloaded.remote_password().unwrap().as_str(), "db-secret");
    }
}
