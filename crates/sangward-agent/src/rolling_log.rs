use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

const MAX_BYTES: u64 = 1024 * 1024;

#[derive(Clone)]
pub struct RollingLog {
    inner: Arc<Mutex<LogFile>>,
}

struct LogFile {
    path: PathBuf,
    file: File,
    size: u64,
}

fn open_file(path: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    file.set_permissions(fs::Permissions::from_mode(0o600))?;
    Ok(file)
}

impl RollingLog {
    pub fn open(path: PathBuf) -> io::Result<Self> {
        let dir = path
            .parent()
            .ok_or_else(|| io::Error::other("log path has no parent"))?;
        fs::create_dir_all(dir)?;
        let file = open_file(&path)?;
        let mut size = file.metadata()?.len();
        if size > MAX_BYTES {
            file.set_len(0)?;
            size = 0;
        }
        Ok(Self {
            inner: Arc::new(Mutex::new(LogFile { path, file, size })),
        })
    }
}

impl Write for RollingLog {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let mut log = self
            .inner
            .lock()
            .map_err(|_| io::Error::other("log lock poisoned"))?;
        // A single unusually large event must not defeat the size limit.
        let kept = &bytes[..bytes.len().min(MAX_BYTES as usize)];
        if log.size.saturating_add(kept.len() as u64) > MAX_BYTES {
            let backup = log.path.with_extension("log.1");
            fs::rename(&log.path, backup)?;
            log.file = open_file(&log.path)?;
            log.size = 0;
        }
        log.file.write_all(kept)?;
        log.size += kept.len() as u64;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner
            .lock()
            .map_err(|_| io::Error::other("log lock poisoned"))?
            .file
            .flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_is_private_bounded_and_rotates() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("logs/agent.log");
        let mut log = RollingLog::open(path.clone()).unwrap();
        log.write_all(&vec![b'a'; MAX_BYTES as usize]).unwrap();
        log.write_all(b"next\n").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"next\n");
        assert_eq!(
            fs::metadata(path.with_extension("log.1")).unwrap().len(),
            MAX_BYTES
        );
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        log.write_all(&vec![b'b'; MAX_BYTES as usize + 1]).unwrap();
        assert_eq!(fs::metadata(path).unwrap().len(), MAX_BYTES);
    }

    #[test]
    fn log_refuses_symlink() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("agent.log");
        std::os::unix::fs::symlink(tmp.path().join("elsewhere"), &path).unwrap();
        assert!(RollingLog::open(path).is_err());
    }
}
