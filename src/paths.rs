use anyhow::{Context, Result, bail};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};

pub fn home() -> PathBuf {
    PathBuf::from(std::env::var("HOME").unwrap_or_else(|_| "/".into()))
}

pub fn ion_home() -> PathBuf {
    std::env::var("ION_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|_| home().join(".local/share/ion"))
}

pub fn store_dir() -> PathBuf {
    ion_home().join("store")
}

pub fn objects_dir() -> PathBuf {
    ion_home().join("objects")
}

pub fn state_file() -> PathBuf {
    ion_home().join("state.json")
}

pub fn cache_dir() -> PathBuf {
    std::env::var("ION_CACHE")
        .map(PathBuf::from)
        .unwrap_or_else(|_| home().join(".cache/ion"))
}

pub fn bin_dir() -> PathBuf {
    std::env::var("ION_BIN")
        .map(PathBuf::from)
        .unwrap_or_else(|_| home().join(".local/bin"))
}

pub fn apps_dir() -> PathBuf {
    std::env::var("ION_APPS")
        .map(PathBuf::from)
        .unwrap_or_else(|_| home().join(".local/share/applications"))
}

pub fn config_home() -> PathBuf {
    std::env::var("XDG_CONFIG_HOME")
        .ok()
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| home().join(".config"))
}

pub fn data_home() -> PathBuf {
    std::env::var("XDG_DATA_HOME")
        .ok()
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| home().join(".local/share"))
}

pub fn ensure_dirs() -> Result<()> {
    for d in [
        ion_home(),
        store_dir(),
        objects_dir(),
        cache_dir(),
        bin_dir(),
    ] {
        std::fs::create_dir_all(&d).with_context(|| format!("creating {}", d.display()))?;
    }
    Ok(())
}

fn env_path(var: &str, default: &str) -> PathBuf {
    std::env::var(var)
        .ok()
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(default))
}

pub fn pacman_local_dir() -> PathBuf {
    env_path("ION_PACMAN_LOCAL", "/var/lib/pacman/local")
}

pub fn pacman_sync_dir() -> PathBuf {
    env_path("ION_PACMAN_SYNC", "/var/lib/pacman/sync")
}

pub fn pacman_conf() -> PathBuf {
    env_path("ION_PACMAN_CONF", "/etc/pacman.conf")
}

/// Filesystem root used when reading files of installed pacman packages.
/// Production uses `/`; tests point this at a temporary fake root.
pub fn root_dir() -> PathBuf {
    env_path("ION_ROOT", "/")
}

pub fn sync_cache_dir() -> PathBuf {
    cache_dir().join("sync")
}

pub fn pacman_cache_dir() -> PathBuf {
    env_path("ION_PACMAN_CACHE", "/var/cache/pacman/pkg")
}

/// Exclusive advisory lock held for the lifetime of the returned guard.
/// Released automatically on drop or process exit (including SIGKILL).
#[derive(Debug)]
pub struct StoreLock {
    _file: File,
}

fn lock_holder_stopped(pid: &str) -> bool {
    let Ok(stat) = fs::read_to_string(format!("/proc/{}/stat", pid)) else {
        return false;
    };
    let Some(after) = stat.rfind(')').map(|i| &stat[i + 1..]) else {
        return false;
    };
    matches!(after.split_whitespace().next(), Some("T") | Some("t"))
}

/// Take the store-wide exclusive lock, or fail fast if another ion process
/// holds it. Non-blocking on purpose: a stopped process can hold a lock for
/// hours, and hanging a second invocation forever is worse than an error.
pub fn acquire_lock() -> Result<StoreLock> {
    acquire_lock_at(&ion_home().join(".lock"))
}

pub fn acquire_lock_at(path: &Path) -> Result<StoreLock> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
    }
    let mut file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(path)
        .with_context(|| format!("opening lock file {}", path.display()))?;
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        let busy = err.raw_os_error() == Some(libc::EWOULDBLOCK)
            || err.kind() == std::io::ErrorKind::WouldBlock;
        if busy {
            let mut holder = String::new();
            let _ = file.read_to_string(&mut holder);
            let holder = holder.trim();
            if holder.is_empty() {
                bail!(
                    "another ion process is using the store; wait for it to finish or terminate it, then retry"
                );
            }
            if lock_holder_stopped(holder) {
                bail!(
                    "another ion process is using the store (pid {}), but it is suspended (Ctrl+Z); resume it with `fg` and press Ctrl+C, or terminate it with `kill {}`, then retry",
                    holder,
                    holder
                );
            }
            bail!(
                "another ion process is using the store (pid {}); wait for it to finish, or terminate it with `kill {}`, then retry",
                holder,
                holder
            );
        }
        return Err(err).with_context(|| format!("locking {}", path.display()));
    }
    file.set_len(0)?;
    file.seek(SeekFrom::Start(0))?;
    writeln!(file, "{}", std::process::id())?;
    file.flush()?;
    Ok(StoreLock { _file: file })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exclusive_lock_blocks_second_holder_until_released() {
        let base = std::env::temp_dir().join(format!("ion-lock-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let path = base.join("ion.lock");

        let first = acquire_lock_at(&path).unwrap();
        let err = acquire_lock_at(&path).unwrap_err();
        assert!(
            format!("{:#}", err).contains("another ion process is using the store"),
            "unexpected error: {:#}",
            err
        );
        drop(first);

        let second = acquire_lock_at(&path).expect("lock should be reusable after release");
        drop(second);
        let _ = fs::remove_dir_all(&base);
    }
}
