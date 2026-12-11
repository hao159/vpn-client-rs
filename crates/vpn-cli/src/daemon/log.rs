//! The daemon's log file: `daemon.log` in the runtime directory, owner-only, rotated
//! once to `daemon.log.1` at [`MAX_LOG`] bytes.
//!
//! Only `tracing` events reach it; the daemon never logs keys, the daemon secret or
//! profile contents.

use std::fs::File;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use tracing_subscriber::EnvFilter;
use tracing_subscriber::filter::LevelFilter;
use tracing_subscriber::fmt::MakeWriter;

/// Name of the log file in the runtime directory.
pub const LOG_FILE: &str = "daemon.log";
/// Size at which the log rotates.
const MAX_LOG: u64 = 1024 * 1024;

/// Sends `tracing` output at the level `verbose` selects (-v info, -vv debug, else
/// warnings) to the log file. Without a usable file, logging is off.
pub(super) fn init(dir: &Path, verbose: u8) {
    let level = match verbose {
        0 => LevelFilter::WARN,
        1 => LevelFilter::INFO,
        _ => LevelFilter::DEBUG,
    };
    let Ok(log) = RotatingLog::open(dir.join(LOG_FILE)) else {
        return;
    };
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::builder()
                .with_default_directive(level.into())
                .from_env_lossy(),
        )
        .with_ansi(false)
        .with_writer(LogMaker(Arc::new(log)))
        .try_init();
}

/// A subscriber that writes every event, at every level, to `path` the way the daemon's
/// log does; for tests of what reaches the log.
#[cfg(test)]
pub(super) fn test_subscriber(path: &Path) -> impl tracing::Subscriber + Send + Sync {
    let log = RotatingLog::open(path.to_owned()).expect("open the test log");
    tracing_subscriber::fmt()
        .with_max_level(LevelFilter::TRACE)
        .with_ansi(false)
        .with_writer(LogMaker(Arc::new(log)))
        .finish()
}

/// A log file and its current size.
struct RotatingLog {
    path: PathBuf,
    state: Mutex<(File, u64)>,
}

impl RotatingLog {
    fn open(path: PathBuf) -> io::Result<Self> {
        let file = open_private(&path)?;
        let len = file.metadata()?.len();
        Ok(RotatingLog {
            path,
            state: Mutex::new((file, len)),
        })
    }

    fn write(&self, buf: &[u8]) -> io::Result<()> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if state.1 + buf.len() as u64 > MAX_LOG {
            let mut rotated = self.path.clone().into_os_string();
            rotated.push(".1");
            std::fs::rename(&self.path, rotated)?;
            *state = (open_private(&self.path)?, 0);
        }
        state.0.write_all(buf)?;
        state.1 += buf.len() as u64;
        Ok(())
    }
}

/// Opens `path` for appending, creating it owner-only; an existing file with group or
/// other bits is tightened first.
fn open_private(path: &Path) -> io::Result<File> {
    let mut options = std::fs::OpenOptions::new();
    options.append(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if file.metadata()?.permissions().mode() & 0o077 != 0 {
            file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
    }
    Ok(file)
}

/// One write of one event.
pub(super) struct LogWriter(Arc<RotatingLog>);

impl Write for LogWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.write(buf)?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Hands `tracing` a writer per event.
struct LogMaker(Arc<RotatingLog>);

impl<'a> MakeWriter<'a> for LogMaker {
    type Writer = LogWriter;

    fn make_writer(&'a self) -> Self::Writer {
        LogWriter(Arc::clone(&self.0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_log_rotates_once_at_its_limit() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join(LOG_FILE);
        let log = RotatingLog::open(path.clone()).expect("open");
        let line = vec![b'x'; 4096];
        for _ in 0..(MAX_LOG / 4096 + 2) {
            log.write(&line).expect("write");
        }
        let rotated = dir.path().join(format!("{LOG_FILE}.1"));
        assert!(std::fs::metadata(&rotated).expect("rotated").len() <= MAX_LOG);
        assert!(std::fs::metadata(&path).expect("current").len() <= MAX_LOG);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for p in [&path, &rotated] {
                let mode = std::fs::metadata(p).expect("stat").permissions().mode();
                assert_eq!(mode & 0o077, 0, "{}", p.display());
            }
        }
    }
}
