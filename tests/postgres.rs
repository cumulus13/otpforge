//! PostgreSQL integration tests. They only run when `OTPFORGE_TEST_PG_HOST` is set, e.g.
//!
//! ```text
//! OTPFORGE_TEST_PG_HOST=localhost OTPFORGE_TEST_PG_USER=otp OTPFORGE_TEST_PG_DB=otpforge \
//! OTPFORGE_REMOTE_PASSWORD=... cargo test --test postgres
//! ```
//!
//! Optional: `OTPFORGE_TEST_PG_PORT` (5432), `OTPFORGE_TEST_PG_SSLMODE` (disable),
//! `OTPFORGE_TEST_PG_CA` (path to a CA file).

use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

const SECRET: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

struct Device {
    vault: PathBuf,
}

impl Device {
    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_otpforge"))
            .env("OTPFORGE_PASSPHRASE", "correct-horse-9")
            .env("OTPFORGE_VAULT", &self.vault)
            .env_remove("OTPFORGE_NO_SYNC")
            .stdin(Stdio::null())
            .args(args)
            .output()
            .unwrap()
    }

    fn ok(&self, args: &[&str]) -> String {
        let o = self.run(args);
        assert!(
            o.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
        String::from_utf8_lossy(&o.stdout).into_owned()
    }
}

#[test]
fn postgres_sync_roundtrip() {
    let Some(host) = env("OTPFORGE_TEST_PG_HOST") else {
        eprintln!("skipped: OTPFORGE_TEST_PG_HOST is not set");
        return;
    };
    let user = env("OTPFORGE_TEST_PG_USER").unwrap_or_else(|| "postgres".into());
    let db = env("OTPFORGE_TEST_PG_DB").unwrap_or_else(|| "postgres".into());
    let port = env("OTPFORGE_TEST_PG_PORT").unwrap_or_else(|| "5432".into());
    let sslmode = env("OTPFORGE_TEST_PG_SSLMODE").unwrap_or_else(|| "disable".into());
    let ca = env("OTPFORGE_TEST_PG_CA");
    let id = format!(
        "test-{}-{}",
        std::process::id(),
        std::time::UNIX_EPOCH.elapsed().unwrap().as_nanos()
    );

    let root = std::env::temp_dir().join(format!("otpforge-pg-it-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let devices: Vec<Device> = (0..4)
        .map(|i| Device {
            vault: root.join(format!("d{i}")).join("vault.json"),
        })
        .collect();

    for d in &devices {
        let mut args = vec![
            "remote",
            "set",
            "--host",
            &host,
            "--port",
            &port,
            "--user",
            &user,
            "--db",
            &db,
            "--sslmode",
            &sslmode,
            "--vault-id",
            &id,
            "--auto-sync",
            "off",
        ];
        if let Some(ca) = &ca {
            args.extend(["--sslrootcert", ca]);
        }
        d.ok(&args);
    }

    devices[0].ok(&["remote", "init"]);
    let report = devices[0].ok(&["remote", "test"]);
    assert!(report.contains("ok ("), "{report}");

    devices[0].ok(&["add", "seed", SECRET]);
    devices[0].ok(&["vault", "encrypt"]);
    devices[0].ok(&["sync"]);
    for d in &devices[1..] {
        d.ok(&["sync"]);
    }

    // everyone adds an account at the same time
    std::thread::scope(|s| {
        for (i, d) in devices.iter().enumerate() {
            s.spawn(move || {
                d.ok(&["add", &format!("dev{i}"), SECRET, "--no-sync"]);
                d.ok(&["sync"]);
            });
        }
    });
    for d in &devices {
        d.ok(&["sync"]);
    }
    for d in &devices {
        let list = d.ok(&["list"]);
        for name in ["seed", "dev0", "dev1", "dev2", "dev3"] {
            assert!(list.contains(name), "{name} missing in:\n{list}");
        }
    }
    let _ = std::fs::remove_dir_all(root);
}
