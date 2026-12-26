//! End-to-end tests for vault sync using the shared-file backend.

use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

const SECRET: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
const PASS: &str = "correct-horse-9";

struct World {
    dir: PathBuf,
}

impl World {
    fn new(tag: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("otpforge-sync-it-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self { dir }
    }

    fn shared(&self) -> PathBuf {
        self.dir.join("shared").join("vault.json")
    }

    fn device(&self, name: &str) -> Device {
        Device {
            vault: self.dir.join(name).join("vault.json"),
        }
    }
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

struct Device {
    vault: PathBuf,
}

impl Device {
    fn cmd(&self) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_otpforge"));
        c.env_remove("OTPFORGE_SECRET")
            .env_remove("OTPFORGE_NO_SYNC")
            .env_remove("OTPFORGE_REMOTE_PASSWORD")
            .env("OTPFORGE_PASSPHRASE", PASS)
            .env("OTPFORGE_VAULT", &self.vault)
            .stdin(Stdio::null());
        c
    }

    fn run(&self, args: &[&str]) -> Output {
        self.cmd().args(args).output().unwrap()
    }

    fn ok(&self, args: &[&str]) -> String {
        let o = self.run(args);
        assert!(
            o.status.success(),
            "{args:?} failed: {}",
            String::from_utf8_lossy(&o.stderr)
        );
        String::from_utf8_lossy(&o.stdout).into_owned()
    }

    fn names(&self) -> Vec<String> {
        self.ok(&["list"])
            .lines()
            .skip(1)
            .filter_map(|l| l.split_whitespace().next().map(str::to_owned))
            .collect()
    }
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn join(device: &Device, world: &World, extra: &[&str]) {
    let shared = world.shared();
    let mut args = vec!["remote", "set", "--path", shared.to_str().unwrap()];
    args.extend_from_slice(extra);
    device.ok(&args);
}

#[test]
fn two_devices_converge_through_a_shared_file() {
    let w = World::new("two");
    let (a, b) = (w.device("a"), w.device("b"));

    a.ok(&["add", "pypi", SECRET]);
    a.ok(&["vault", "encrypt"]);
    join(&a, &w, &[]);
    let first = a.ok(&["sync"]);
    assert!(first.contains("remote vault was created"), "{first}");

    // the shared file is encrypted
    let raw = std::fs::read_to_string(w.shared()).unwrap();
    assert!(raw.contains("ciphertext") && !raw.contains(SECRET) && !raw.contains("pypi"));

    // a new device joins with the same passphrase
    join(&b, &w, &[]);
    b.ok(&["sync"]);
    assert_eq!(b.names(), ["pypi"]);

    // auto-sync pushes changes made on A without an explicit `sync`
    a.ok(&["add", "github", SECRET]);
    b.ok(&["sync"]);
    assert_eq!(b.names(), ["github", "pypi"]);

    // deletions propagate
    b.ok(&["remove", "pypi", "--yes"]);
    a.ok(&["sync"]);
    assert_eq!(a.names(), ["github"]);

    // codes are identical on both devices
    let ca = a.ok(&["code", "github", "--time", "59"]);
    let cb = b.ok(&["code", "github", "--time", "59"]);
    assert_eq!(ca, cb);
}

#[test]
fn always_mode_pulls_before_reading() {
    let w = World::new("always");
    let (a, b) = (w.device("a"), w.device("b"));
    a.ok(&["add", "one", SECRET]);
    a.ok(&["vault", "encrypt"]);
    join(&a, &w, &[]);
    a.ok(&["sync"]);
    join(&b, &w, &["--auto-sync", "always"]);
    b.ok(&["sync"]);

    a.ok(&["add", "two", SECRET]);
    assert_eq!(
        b.names(),
        ["one", "two"],
        "list must pull first in `always` mode"
    );

    // with --no-sync the stale local copy is used
    a.ok(&["add", "three", SECRET]);
    let out = b.ok(&["list", "--no-sync"]);
    assert!(!out.contains("three"));
}

#[test]
fn sync_requires_an_encrypted_vault() {
    let w = World::new("plain");
    let a = w.device("a");
    a.ok(&["add", "pypi", SECRET]);
    join(&a, &w, &[]);
    let o = a.run(&["sync"]);
    assert_eq!(o.status.code(), Some(2));
    assert!(stderr(&o).contains("must be encrypted"), "{}", stderr(&o));
    assert!(!w.shared().exists());

    // auto-sync only warns and never fails the command
    let o = a.run(&["add", "github", SECRET]);
    assert!(o.status.success());
    assert!(stderr(&o).contains("not encrypted"));
}

#[test]
fn wrong_passphrase_cannot_join() {
    let w = World::new("pw");
    let (a, b) = (w.device("a"), w.device("b"));
    a.ok(&["add", "pypi", SECRET]);
    a.ok(&["vault", "encrypt"]);
    join(&a, &w, &[]);
    a.ok(&["sync"]);

    join(&b, &w, &[]);
    let o = b
        .cmd()
        .env("OTPFORGE_PASSPHRASE", "a-different-passphrase")
        .arg("sync")
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(2));
    assert!(stderr(&o).contains("different one"), "{}", stderr(&o));
    assert!(!b.vault.exists(), "nothing may be written locally");
}

#[test]
fn failing_remote_never_fails_a_local_change() {
    let w = World::new("offline");
    let a = w.device("a");
    a.ok(&["add", "pypi", SECRET]);
    a.ok(&["vault", "encrypt"]);
    // the shared file lives in a path that cannot be created (a file is in the way)
    std::fs::write(w.dir.join("blocker"), "x").unwrap();
    let bad = w.dir.join("blocker").join("vault.json");
    a.ok(&["remote", "set", "--path", bad.to_str().unwrap()]);
    let o = a.run(&["add", "github", SECRET]);
    assert!(o.status.success(), "{}", stderr(&o));
    assert!(
        stderr(&o).contains("saved locally, but syncing failed"),
        "{}",
        stderr(&o)
    );
    assert_eq!(a.names(), ["github", "pypi"]);
    // explicit sync does report the failure
    assert_eq!(a.run(&["sync"]).status.code(), Some(2));
}

#[test]
fn dry_run_and_status_do_not_write() {
    let w = World::new("dry");
    let a = w.device("a");
    a.ok(&["add", "pypi", SECRET]);
    a.ok(&["vault", "encrypt"]);
    join(&a, &w, &["--auto-sync", "off"]);
    let out = a.ok(&["sync", "--dry-run"]);
    assert!(out.contains("Would sync"), "{out}");
    assert!(!w.shared().exists());
    let status = a.ok(&["sync", "--status"]);
    assert!(status.contains("remote is empty"), "{status}");
    a.ok(&["sync"]);
    assert!(a.ok(&["sync", "--status"]).contains("in sync"));
}

#[test]
fn remote_config_commands() {
    let w = World::new("cfg");
    let a = w.device("a");
    assert!(a
        .ok(&["remote", "show"])
        .contains("No sync remote configured"));
    assert_eq!(a.run(&["sync"]).status.code(), Some(2));

    let tool = if cfg!(windows) { "cmd" } else { "sh" };
    let password_cmd = format!("{tool} show otpforge");
    a.ok(&[
        "remote",
        "set",
        "--url",
        "postgres://otp@db.example.com:6432/vaults?sslmode=verify-ca",
        "--password-cmd",
        &password_cmd,
        "--sslrootcert",
        "/etc/ca.pem",
    ]);
    let show = a.ok(&["remote", "show"]);
    for needle in [
        "db.example.com",
        "6432",
        "verify-ca",
        "/etc/ca.pem",
        &format!("{tool} show otpforge"),
    ] {
        assert!(show.contains(needle), "missing {needle} in:\n{show}");
    }
    // the config file never contains a password
    let cfg = std::fs::read_to_string(a.ok(&["remote", "path"]).trim()).unwrap();
    assert!(!cfg.to_lowercase().contains("secret") && cfg.contains("\"backend\": \"postgres\""));

    // passwords in URLs are refused
    assert_eq!(
        a.run(&["remote", "set", "--url", "postgres://otp:pw@h/d"])
            .status
            .code(),
        Some(2)
    );
    // partial update keeps the rest
    a.ok(&["remote", "set", "--sslmode", "verify-full"]);
    let show = a.ok(&["remote", "show"]);
    assert!(show.contains("verify-full") && show.contains("db.example.com"));

    let init_sql = a.ok(&["remote", "init", "--print-sql"]);
    assert!(
        init_sql.contains("CREATE TABLE IF NOT EXISTS")
            && init_sql.contains("GRANT SELECT, INSERT, UPDATE")
    );

    a.ok(&["remote", "unset"]);
    assert!(a
        .ok(&["remote", "show"])
        .contains("No sync remote configured"));
}

#[test]
fn old_version_1_vaults_still_work_and_upgrade_on_write() {
    let w = World::new("v1");
    let a = w.device("a");
    std::fs::create_dir_all(a.vault.parent().unwrap()).unwrap();
    let v1 = format!(
        r#"{{"version":1,"encrypted":false,"entries":[{{"name":"pypi","issuer":"PyPI","secret":"{SECRET}","algorithm":"sha1","digits":8,"period":30,"created":5}}]}}"#
    );
    std::fs::write(&a.vault, v1).unwrap();
    assert_eq!(a.ok(&["code", "pypi", "--time", "59"]).trim(), "94287082");
    a.ok(&["add", "github", SECRET]);
    let raw = std::fs::read_to_string(&a.vault).unwrap();
    assert!(raw.contains("\"version\": 2"));
    assert_eq!(a.names(), ["github", "pypi"]);
}

#[test]
fn import_and_export_all_roundtrip() {
    let w = World::new("import");
    let (a, b) = (w.device("a"), w.device("b"));
    a.ok(&[
        "add",
        "pypi",
        "otpauth://totp/PyPI:me?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=PyPI",
    ]);
    a.ok(&[
        "add",
        "bank",
        "MFRGGZDFMZTWQ2LKNNWG23TPOBYXE43UOV3HO6DZPI",
        "--issuer",
        "My Bank",
    ]);
    let uris = a.ok(&["export", "--all"]);
    assert_eq!(uris.lines().count(), 2);
    let file = w.dir.join("uris.txt");
    std::fs::write(&file, format!("# comment\n{uris}\n")).unwrap();

    let out = b.ok(&["import", file.to_str().unwrap()]);
    assert!(out.contains("Imported 2"), "{out}");
    assert_eq!(b.names().len(), 2);
    // importing again skips duplicates (same secrets)
    let again = b.ok(&["import", file.to_str().unwrap()]);
    assert!(again.contains("Nothing imported"), "{again}");
    // codes match
    let ca = a.ok(&["code", "pypi", "--time", "1234567890"]);
    let cb = b.ok(&["code", "pypi", "--time", "1234567890"]);
    assert_eq!(ca, cb);
    // garbage reports the line
    std::fs::write(&file, "not a uri\n").unwrap();
    let o = b.run(&["import", file.to_str().unwrap()]);
    assert_eq!(o.status.code(), Some(2));
    assert!(stderr(&o).contains("line 1"));
}

fn with_pass(d: &Device, pass: &str, args: &[&str]) -> Output {
    d.cmd()
        .env("OTPFORGE_PASSPHRASE", pass)
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn changing_the_passphrase_rotates_every_copy() {
    const NEW: &str = "brand-new-passphrase-1";
    let w = World::new("passwd");
    let (a, b) = (w.device("a"), w.device("b"));
    a.ok(&["add", "pypi", SECRET]);
    a.ok(&["vault", "encrypt"]);
    join(&a, &w, &[]);
    a.ok(&["sync"]);
    join(&b, &w, &[]);
    b.ok(&["sync"]);
    b.ok(&["add", "from-b", SECRET, "--no-sync"]); // unsynced when A rotates

    let o = a
        .cmd()
        .env("OTPFORGE_NEW_PASSPHRASE", NEW)
        .args(["vault", "passwd"])
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", stderr(&o));

    // the old passphrase no longer opens A's vault or the remote
    assert!(!a.run(&["list"]).status.success());
    assert!(with_pass(&a, NEW, &["list"]).status.success());
    let raw = std::fs::read_to_string(w.shared()).unwrap();
    assert!(raw.contains("ciphertext"));

    // B still has the old passphrase: sync explains what to do
    let o = b.run(&["sync"]);
    assert_eq!(o.status.code(), Some(2));
    assert!(stderr(&o).contains("vault passwd"), "{}", stderr(&o));

    // B adopts the new passphrase; its unsynced account is preserved
    let o = b
        .cmd()
        .env("OTPFORGE_NEW_PASSPHRASE", NEW)
        .args(["vault", "passwd"])
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", stderr(&o));
    let o = with_pass(&a, NEW, &["sync"]);
    assert!(o.status.success(), "{}", stderr(&o));
    let list = with_pass(&a, NEW, &["list"]);
    let text = String::from_utf8_lossy(&list.stdout);
    assert!(text.contains("pypi") && text.contains("from-b"), "{text}");
}

#[test]
fn passwd_without_remote_and_validation() {
    let w = World::new("passwd-local");
    let a = w.device("a");
    a.ok(&["add", "pypi", SECRET]);
    // not encrypted yet
    assert_eq!(a.run(&["vault", "passwd"]).status.code(), Some(2));
    a.ok(&["vault", "encrypt"]);
    // too short
    let o = a
        .cmd()
        .env("OTPFORGE_NEW_PASSPHRASE", "short")
        .args(["vault", "passwd"])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(2));
    assert!(
        a.run(&["list"]).status.success(),
        "failed change must not touch the vault"
    );
    // works
    let o = a
        .cmd()
        .env("OTPFORGE_NEW_PASSPHRASE", "another-good-passphrase")
        .args(["vault", "passwd"])
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", stderr(&o));
    assert!(!a.run(&["list"]).status.success());
    assert!(with_pass(&a, "another-good-passphrase", &["list"])
        .status
        .success());
}

fn with_stdin(d: &Device, input: &str, args: &[&str]) -> Output {
    use std::io::Write;
    let mut child = d
        .cmd()
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

#[test]
fn host_may_include_the_port() {
    let w = World::new("hostport");
    let a = w.device("a");
    a.ok(&[
        "remote",
        "set",
        "--host",
        "222.222.222.5:5433",
        "--user",
        "otp_admin",
        "--sslmode",
        "disable",
    ]);
    let show = a.ok(&["remote", "show"]);
    assert!(show.contains("222.222.222.5:5433\n"), "{show}");
    assert!(!show.contains("5433:5433"), "{show}");
    // IPv6 with brackets
    a.ok(&["remote", "set", "--host", "[fd7a::1]:6432"]);
    assert!(a.ok(&["remote", "show"]).contains("fd7a::1:6432"));
    // a conflicting --port, a URL or junk are refused with a reason
    for args in [
        vec!["--host", "h:5433", "--port", "5434"],
        vec!["--host", "postgres://u@h/db"],
        vec!["--host", "h:abc"],
        vec!["--host", "a b"],
    ] {
        let mut full = vec!["remote", "set", "--user", "u"];
        full.extend(args.iter());
        let o = a.run(&full);
        assert_eq!(o.status.code(), Some(2), "{args:?}");
    }
}

#[test]
fn password_cmd_must_be_a_program_not_the_password() {
    let w = World::new("pwcmd");
    let a = w.device("a");
    let o = a.run(&[
        "remote",
        "set",
        "--host",
        "db.example.com",
        "--user",
        "u",
        "--password-cmd",
        "Xxxnuxer13",
    ]);
    assert_eq!(o.status.code(), Some(2));
    let err = stderr(&o);
    assert!(err.contains("PROGRAM that prints the password"), "{err}");
    assert!(err.contains("remote set --password"), "{err}");
    assert!(
        !a.vault.with_file_name("vault.remote.json").exists(),
        "nothing may be saved"
    );

    // an installed program is accepted, --force skips the check
    let program = if cfg!(windows) { "cmd" } else { "sh" };
    a.ok(&[
        "remote",
        "set",
        "--host",
        "db.example.com",
        "--user",
        "u",
        "--password-cmd",
        program,
    ]);
    a.ok(&[
        "remote",
        "set",
        "--password-cmd",
        "not-installed-yet --flag",
        "--force",
    ]);
    assert!(a
        .ok(&["remote", "show"])
        .contains("not-installed-yet --flag"));
}

#[test]
fn password_can_be_kept_in_the_encrypted_vault() {
    const DB_PASSWORD: &str = "db-pass-123";
    let w = World::new("pwvault");
    let a = w.device("a");
    a.ok(&["add", "pypi", SECRET]);
    a.ok(&["remote", "set", "--host", "db.example.com", "--user", "u"]);

    // refused while the vault is plaintext, and when there is no vault yet
    let o = with_stdin(
        &a,
        &format!("{DB_PASSWORD}\n"),
        &["remote", "set", "--password"],
    );
    assert_eq!(o.status.code(), Some(2));
    assert!(stderr(&o).contains("vault encrypt"), "{}", stderr(&o));
    let fresh = w.device("fresh");
    fresh.ok(&["remote", "set", "--host", "db.example.com", "--user", "u"]);
    let o = with_stdin(&fresh, "x\n", &["remote", "set", "--password"]);
    assert_eq!(o.status.code(), Some(2));
    assert!(
        stderr(&o).contains("no vault on this device yet"),
        "{}",
        stderr(&o)
    );

    a.ok(&["vault", "encrypt"]);
    let o = with_stdin(
        &a,
        &format!("{DB_PASSWORD}\n"),
        &["remote", "set", "--password"],
    );
    assert!(o.status.success(), "{}", stderr(&o));

    // not in clear text in any file; the config only records that one is stored
    let vault_text = std::fs::read_to_string(&a.vault).unwrap();
    assert!(!vault_text.contains(DB_PASSWORD));
    let config = std::fs::read_to_string(a.ok(&["remote", "path"]).trim()).unwrap();
    assert!(!config.contains(DB_PASSWORD) && config.contains("password_in_vault"));
    let show = a.ok(&["remote", "show"]);
    assert!(show.contains("password stored"), "{show}");

    // ordinary commands keep working and the account list is intact
    assert_eq!(a.names(), ["pypi"]);
    // the password survives a passphrase change
    let o = a
        .cmd()
        .env("OTPFORGE_NEW_PASSPHRASE", "another-good-passphrase")
        .args(["vault", "passwd", "--no-sync"])
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", stderr(&o));

    // forgetting it
    let o = with_pass(
        &a,
        "another-good-passphrase",
        &["remote", "set", "--clear-password"],
    );
    assert!(o.status.success(), "{}", stderr(&o));
    assert!(a.ok(&["remote", "show"]).contains("nothing stored"));
}
