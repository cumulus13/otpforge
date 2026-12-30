//! Remembered passphrases, generated keys and the other ways to avoid typing the passphrase.

use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

const SECRET: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

struct World(PathBuf);

impl World {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("otpforge-pp-it-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        World(dir)
    }

    fn device(&self, name: &str) -> Device {
        Device {
            vault: self.0.join(name).join("vault.json"),
        }
    }

    fn shared(&self) -> PathBuf {
        self.0.join("shared").join("vault.json")
    }
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct Device {
    vault: PathBuf,
}

impl Device {
    /// A command with **no** passphrase source configured.
    fn bare(&self) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_otpforge"));
        for v in [
            "OTPFORGE_PASSPHRASE",
            "OTPFORGE_PASSPHRASE_FILE",
            "OTPFORGE_PASSPHRASE_COMMAND",
            "OTPFORGE_NEW_PASSPHRASE",
            "OTPFORGE_REMOTE_PASSWORD",
            "OTPFORGE_NO_SYNC",
            "OTPFORGE_SECRET",
        ] {
            c.env_remove(v);
        }
        c.env("OTPFORGE_VAULT", &self.vault).stdin(Stdio::null());
        c
    }

    fn run(&self, args: &[&str]) -> Output {
        self.bare().args(args).output().unwrap()
    }

    fn ok(&self, args: &[&str]) -> String {
        let o = self.run(args);
        assert!(o.status.success(), "{args:?}: {}", err(&o));
        String::from_utf8_lossy(&o.stdout).into_owned()
    }

    fn with_env(&self, key: &str, value: &str, args: &[&str]) -> Output {
        self.bare().env(key, value).args(args).output().unwrap()
    }

    fn key_file(&self) -> PathBuf {
        self.vault.with_file_name("vault.key")
    }

    fn names(&self) -> Vec<String> {
        self.ok(&["list"])
            .lines()
            .skip(1)
            .filter_map(|l| l.split_whitespace().next().map(str::to_owned))
            .collect()
    }
}

fn err(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn out(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn encrypted_with(d: &Device, pass: &str) {
    d.ok(&["add", "pypi", SECRET]);
    let o = d.with_env("OTPFORGE_PASSPHRASE", pass, &["vault", "encrypt"]);
    assert!(o.status.success(), "{}", err(&o));
}

#[test]
fn remembering_the_passphrase_stops_the_prompts() {
    let w = World::new("remember");
    let d = w.device("a");
    encrypted_with(&d, "correct-horse-9");

    // without any source a non-interactive run explains the options
    let o = d.run(&["list"]);
    assert_eq!(o.status.code(), Some(2));
    for needle in [
        "OTPFORGE_PASSPHRASE_FILE",
        "OTPFORGE_PASSPHRASE_COMMAND",
        "vault remember",
    ] {
        assert!(err(&o).contains(needle), "{needle} missing in {}", err(&o));
    }

    let o = d.with_env(
        "OTPFORGE_PASSPHRASE",
        "correct-horse-9",
        &["vault", "remember"],
    );
    assert!(o.status.success(), "{}", err(&o));
    assert!(out(&o).contains("never synced"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = d.key_file().metadata().unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    // no env, no terminal, no prompt: it just works
    assert_eq!(d.names(), ["pypi"]);
    assert_eq!(d.ok(&["vault", "key"]).trim(), "correct-horse-9");

    // forgetting brings the requirement back
    assert!(out(&d.run(&["vault", "forget"])).contains("removed"));
    assert!(!d.key_file().exists());
    assert_eq!(d.run(&["list"]).status.code(), Some(2));
    assert!(out(&d.run(&["vault", "forget"])).contains("No passphrase was remembered"));
    assert_eq!(d.run(&["vault", "key"]).status.code(), Some(2));
}

#[test]
fn a_plaintext_vault_has_nothing_to_remember() {
    let w = World::new("plain");
    let d = w.device("a");
    d.ok(&["add", "pypi", SECRET]);
    let o = d.run(&["vault", "remember"]);
    assert_eq!(o.status.code(), Some(2));
    assert!(err(&o).contains("not encrypted"));
}

#[test]
fn stale_or_wrong_passphrases_are_explained() {
    let w = World::new("stale");
    let d = w.device("a");
    encrypted_with(&d, "correct-horse-9");
    std::fs::write(d.key_file(), "an-outdated-passphrase\n").unwrap();
    let o = d.run(&["list"]);
    assert_eq!(o.status.code(), Some(2));
    assert!(err(&o).contains("vault forget"), "{}", err(&o));

    let o = d.with_env("OTPFORGE_PASSPHRASE", "not-the-passphrase", &["list"]);
    assert_eq!(o.status.code(), Some(2));
    assert!(err(&o).contains("OTPFORGE_PASSPHRASE"), "{}", err(&o));
}

#[test]
fn passphrase_file_and_command_sources() {
    let w = World::new("sources");
    let d = w.device("a");
    encrypted_with(&d, "correct-horse-9");

    let file = w.0.join("pass.txt");
    std::fs::write(&file, b"\xEF\xBB\xBFcorrect-horse-9\r\n").unwrap(); // BOM + CRLF, like Windows editors
    let o = d.with_env(
        "OTPFORGE_PASSPHRASE_FILE",
        file.to_str().unwrap(),
        &["list"],
    );
    assert!(o.status.success(), "{}", err(&o));
    // an unreadable file is an error, not a silent fallback to a prompt
    let o = d.with_env(
        "OTPFORGE_PASSPHRASE_FILE",
        w.0.join("nope").to_str().unwrap(),
        &["list"],
    );
    assert_eq!(o.status.code(), Some(2));

    let tool = if cfg!(windows) { "cmd" } else { "sh" };
    let o = d.with_env(
        "OTPFORGE_PASSPHRASE_COMMAND",
        &format!("{tool} -c x"),
        &["list"],
    );
    assert_eq!(o.status.code(), Some(2)); // fails because the command prints nothing useful
    let o = d.with_env(
        "OTPFORGE_PASSPHRASE_COMMAND",
        "definitely-not-installed-xyz",
        &["list"],
    );
    assert!(
        err(&o).contains("PROGRAM that prints the vault passphrase"),
        "{}",
        err(&o)
    );
    #[cfg(unix)]
    {
        let o = d.with_env(
            "OTPFORGE_PASSPHRASE_COMMAND",
            "sh -c 'printf correct-horse-9'",
            &["list"],
        );
        assert!(o.status.success(), "{}", err(&o));
    }
}

#[test]
fn generated_key_means_no_typing_and_still_encrypted_sync() {
    let w = World::new("genkey");
    let (a, b) = (w.device("a"), w.device("b"));
    a.ok(&["add", "pypi", SECRET]);

    let o = a.run(&["vault", "encrypt", "--generate-key"]);
    assert!(o.status.success(), "{}", err(&o));
    let text = out(&o);
    let key = a.ok(&["vault", "key"]).trim().to_owned();
    assert!(text.contains(&key), "the key is shown once: {text}");
    assert_eq!(key.split('-').count(), 8);
    assert!(std::fs::read_to_string(&a.vault)
        .unwrap()
        .contains("ciphertext"));

    // everything works without a single prompt or environment variable
    assert_eq!(a.names(), ["pypi"]);
    let shared = w.shared();
    a.ok(&["remote", "set", "--path", shared.to_str().unwrap()]);
    a.ok(&["sync"]);
    a.ok(&["add", "github", SECRET]); // auto-sync, still no prompt
    let raw = std::fs::read_to_string(&shared).unwrap();
    assert!(
        raw.contains("ciphertext") && !raw.contains(SECRET),
        "remote must stay encrypted"
    );

    // a second device joins with the key (here through a file, like a Docker secret)
    b.ok(&["remote", "set", "--path", shared.to_str().unwrap()]);
    let keyfile = w.0.join("key.txt");
    std::fs::write(&keyfile, format!("{key}\n")).unwrap();
    let o = b.with_env(
        "OTPFORGE_PASSPHRASE_FILE",
        keyfile.to_str().unwrap(),
        &["sync"],
    );
    assert!(o.status.success(), "{}", err(&o));
    let o = b.with_env("OTPFORGE_PASSPHRASE", &key, &["vault", "remember"]);
    assert!(o.status.success(), "{}", err(&o));
    assert_eq!(b.names(), ["github", "pypi"]);
    b.ok(&["remove", "github", "--yes"]); // no prompt, auto-sync pushes the deletion
    assert_eq!(a.names(), ["github", "pypi"]);
    a.ok(&["sync"]);
    assert_eq!(a.names(), ["pypi"]);
}

#[test]
fn changing_the_passphrase_updates_what_is_remembered() {
    let w = World::new("passwd");
    let d = w.device("a");
    encrypted_with(&d, "correct-horse-9");
    d.with_env(
        "OTPFORGE_PASSPHRASE",
        "correct-horse-9",
        &["vault", "remember"],
    );

    let o = d.with_env(
        "OTPFORGE_NEW_PASSPHRASE",
        "brand-new-passphrase",
        &["vault", "passwd"],
    );
    assert!(o.status.success(), "{}", err(&o));
    assert!(out(&o).contains("Updated the passphrase remembered"));
    assert_eq!(d.ok(&["vault", "key"]).trim(), "brand-new-passphrase");
    assert_eq!(d.names(), ["pypi"]);

    // a generated key replaces the typed passphrase and is remembered
    let o = d.run(&["vault", "passwd", "--generate-key"]);
    assert!(o.status.success(), "{}", err(&o));
    let key = d.ok(&["vault", "key"]).trim().to_owned();
    assert!(out(&o).contains(&key));
    assert_eq!(d.names(), ["pypi"]);
    assert_ne!(key, "brand-new-passphrase");
}

#[test]
fn decrypting_forgets_the_passphrase_and_status_reports_the_setup() {
    let w = World::new("status");
    let d = w.device("a");
    let status = d.ok(&["vault", "status"]);
    assert!(status.contains("not created yet"), "{status}");

    encrypted_with(&d, "correct-horse-9");
    d.with_env(
        "OTPFORGE_PASSPHRASE",
        "correct-horse-9",
        &["vault", "remember"],
    );
    let status = d.ok(&["vault", "status"]);
    assert!(
        status.contains("encrypted") && status.contains("yes ("),
        "{status}"
    );
    assert!(status.contains("Sync remote:  not configured"), "{status}");
    let o = d.with_env("OTPFORGE_PASSPHRASE_FILE", "x", &["vault", "status"]);
    let line = out(&o)
        .lines()
        .find(|l| l.contains("OTPFORGE_PASSPHRASE_FILE"))
        .unwrap()
        .to_owned();
    assert!(
        line.trim_end().ends_with("set") && !line.contains("not set"),
        "{line}"
    );

    let o = d.run(&["vault", "decrypt"]);
    assert!(o.status.success(), "{}", err(&o));
    assert!(out(&o).contains("remembered passphrase was removed"));
    assert!(!d.key_file().exists());
    assert!(d.ok(&["vault", "status"]).contains("NOT encrypted"));
}
