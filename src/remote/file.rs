//! File backend: the encrypted vault in a shared file (NAS, Syncthing, USB stick, tests).

use std::fs;
use std::io;
use std::path::PathBuf;

use sha2::{Digest, Sha256};

use super::{Remote, RemoteBlob, MAX_BLOB_BYTES};
use crate::error::{Error, Result};
use crate::vault::atomic_write;

pub(crate) struct FileRemote {
    path: PathBuf,
}

impl FileRemote {
    pub(crate) fn new(path: PathBuf) -> Self {
        Self { path }
    }

    fn read(&self) -> Result<Option<Vec<u8>>> {
        match fs::read(&self.path) {
            Ok(data) if data.len() > MAX_BLOB_BYTES => Err(Error::Remote(format!(
                "{} is unreasonably large; refusing to use it",
                self.path.display()
            ))),
            Ok(data) => Ok(Some(data)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }
}

fn tag(data: &[u8]) -> String {
    data_encoding::HEXLOWER.encode(&Sha256::digest(data))
}

impl Remote for FileRemote {
    fn describe(&self) -> String {
        format!("file://{}", self.path.display())
    }

    fn version(&mut self) -> Result<Option<String>> {
        Ok(self.read()?.map(|d| tag(&d)))
    }

    fn load(&mut self) -> Result<Option<RemoteBlob>> {
        Ok(self.read()?.map(|data| RemoteBlob {
            version: tag(&data),
            data,
        }))
    }

    fn store(&mut self, data: &[u8], expected: Option<&str>) -> Result<String> {
        let current = self.read()?.map(|d| tag(&d));
        if current.as_deref() != expected {
            return Err(Error::Conflict);
        }
        atomic_write(&self.path, data)?;
        Ok(tag(data))
    }

    fn init(&mut self) -> Result<()> {
        if let Some(dir) = self.path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(dir)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("otpforge-fr-{}-{name}", std::process::id()))
    }

    #[test]
    fn store_load_and_conflicts() {
        let dir = tmp("a");
        let mut r = FileRemote::new(dir.join("sub").join("v.json"));
        assert!(r.load().unwrap().is_none());
        assert!(r.version().unwrap().is_none());
        r.init().unwrap();

        let v1 = r.store(b"one", None).unwrap();
        assert_eq!(r.load().unwrap().unwrap().data, b"one");
        assert_eq!(r.version().unwrap().unwrap(), v1);

        // creating again while it exists is a conflict
        assert!(matches!(r.store(b"x", None), Err(Error::Conflict)));
        // stale version is a conflict
        assert!(matches!(
            r.store(b"x", Some("deadbeef")),
            Err(Error::Conflict)
        ));
        let v2 = r.store(b"two", Some(&v1)).unwrap();
        assert_ne!(v1, v2);
        let _ = fs::remove_dir_all(dir);
    }
}
