//! Descriptor-relative sandbox storage — ported from the AUDIT_2 hardened build and
//! adapted to this wire. The path the broker CHECKED is the path the host WRITES:
//! every operation walks the broker's normalized components from a held directory
//! descriptor with O_NOFOLLOW, so a symlink planted mid-run cannot redirect a write
//! outside the sandbox. Files land through exclusive staging + rename (a crash never
//! leaves a torn artifact), parent directories are fsynced, and the run holds an
//! exclusive flock on the root — a second Guardwire run on the same root is refused.
//! `receipts.json` / `job.json` and staging names are reserved: work paths can never
//! address the audit namespace.
use rustix::fs::{flock, mkdirat, open, openat, renameat, unlinkat, AtFlags, FlockOperation, Mode, OFlags};
use rustix::io::{dup, Errno};
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::OwnedFd;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

const DIRECTORY: OFlags = OFlags::RDONLY.union(OFlags::DIRECTORY).union(OFlags::NOFOLLOW).union(OFlags::CLOEXEC);
const STAGING_PREFIX: &str = ".guardwire-stage-";
static NEXT_STAGE: AtomicU64 = AtomicU64::new(0);

pub(crate) struct Sandbox(OwnedFd);

impl Sandbox {
    pub(crate) fn open(root: &Path) -> io::Result<Self> {
        std::fs::create_dir_all(root)?;
        let name = root.file_name().ok_or(io::ErrorKind::InvalidInput)?;
        let parent = root.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
        let parent_fd = open(parent, OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC, Mode::empty())?;
        let fd = openat(&parent_fd, name, DIRECTORY, Mode::empty())?;
        flock(&fd, FlockOperation::NonBlockingLockExclusive)?;
        Ok(Self(fd))
    }

    /// Normalized components for a WORK path, or None when it addresses the reserved
    /// audit namespace (receipts/job/staging) or escapes normalization.
    pub(crate) fn target(path: &str) -> Option<Vec<String>> {
        let parts = ref_guards::resource::normalize(path)?;
        let first = parts.first()?;
        if matches!(first.as_str(), "job.json" | "receipts.json")
            || parts.iter().any(|p| p.starts_with(STAGING_PREFIX)) {
            return None;
        }
        Some(parts)
    }

    fn directory(&self, parts: &[String], create: bool) -> io::Result<OwnedFd> {
        let mut dir = dup(&self.0)?;
        for part in parts {
            if create {
                match mkdirat(&dir, part.as_str(), Mode::RWXU) {
                    Ok(()) => File::from(dup(&dir)?).sync_all()?,
                    Err(Errno::EXIST) => {}
                    Err(e) => return Err(e.into()),
                }
            }
            dir = openat(&dir, part.as_str(), DIRECTORY, Mode::empty())?;
        }
        Ok(dir)
    }

    pub(crate) fn write(&self, parts: &[String], data: &[u8]) -> io::Result<()> {
        let (name, parents) = parts.split_last().ok_or(io::ErrorKind::InvalidInput)?;
        let dir = self.directory(parents, true)?;
        let stage = format!("{STAGING_PREFIX}{}-{}", std::process::id(), NEXT_STAGE.fetch_add(1, Ordering::Relaxed));
        let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let fd = openat(&dir, stage.as_str(), flags, Mode::RUSR | Mode::WUSR)?;
        let result = (|| {
            let mut file = File::from(fd);
            file.write_all(data)?;
            file.sync_all()?;
            renameat(&dir, stage.as_str(), &dir, name.as_str())?;
            File::from(dup(&dir)?).sync_all()
        })();
        if result.is_err() {
            let _ = unlinkat(&dir, stage.as_str(), AtFlags::empty());
        }
        result
    }

    /// Remove a file if present (pre-run artifact cleanup). Missing is not an error.
    pub(crate) fn remove(&self, parts: &[String]) -> io::Result<()> {
        let (name, parents) = parts.split_last().ok_or(io::ErrorKind::InvalidInput)?;
        let dir = self.directory(parents, false)?;
        match unlinkat(&dir, name.as_str(), AtFlags::empty()) {
            Ok(()) => Ok(()),
            Err(Errno::NOENT) => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    pub(crate) fn read(&self, parts: &[String], max_bytes: usize) -> io::Result<Vec<u8>> {
        let (name, parents) = parts.split_last().ok_or(io::ErrorKind::InvalidInput)?;
        let dir = self.directory(parents, false)?;
        let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
        let file = File::from(openat(&dir, name.as_str(), flags, Mode::empty())?);
        if !file.metadata()?.is_file() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut contents = Vec::new();
        file.take((max_bytes as u64).saturating_add(1)).read_to_end(&mut contents)?;
        if contents.len() > max_bytes {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(contents)
    }
}
