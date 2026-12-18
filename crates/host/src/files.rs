//! Both runners pass only policy-resolved paths here. Pin each parent
//! directory and refuse new symlinks introduced after authorization.
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;

#[cfg(unix)]
mod platform {
    use super::*;
    use rustix::fs::{mkdirat, open, openat, unlinkat, AtFlags, Mode, OFlags};
    use rustix::io::Errno;
    use std::{ffi::OsStr, os::fd::OwnedFd, path::Component};

    fn parent(path: &Path, create: bool) -> io::Result<(OwnedFd, &OsStr)> {
        let invalid = || io::Error::new(io::ErrorKind::InvalidInput, "expected resolved file path");
        let name = path.file_name().ok_or_else(invalid)?;
        let mut parts = path.parent().ok_or_else(invalid)?.components();
        if parts.next() != Some(Component::RootDir) {
            return Err(invalid());
        }
        #[cfg(target_os = "linux")]
        let access = OFlags::PATH;
        #[cfg(not(target_os = "linux"))]
        let access = OFlags::RDONLY;
        let flags = access | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let mut dir = open("/", flags, Mode::empty())?;
        for component in parts {
            let Component::Normal(part) = component else {
                return Err(invalid());
            };
            dir = match openat(&dir, part, flags, Mode::empty()) {
                Err(Errno::NOENT) if create => {
                    match mkdirat(&dir, part, Mode::from_raw_mode(0o777)) {
                        Ok(()) | Err(Errno::EXIST) => (),
                        Err(e) => return Err(e.into()),
                    }
                    openat(&dir, part, flags, Mode::empty())?
                }
                result => result?,
            };
        }
        Ok((dir, name))
    }
    pub(super) fn file(path: &Path, write: bool) -> io::Result<File> {
        let (dir, name) = parent(path, write)?;
        let mode = if write {
            OFlags::WRONLY | OFlags::CREATE | OFlags::TRUNC
        } else {
            OFlags::RDONLY
        };
        Ok(openat(
            dir,
            name,
            mode | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            if write {
                Mode::from_raw_mode(0o666)
            } else {
                Mode::empty()
            },
        )?
        .into())
    }
    pub(crate) fn delete(path: &Path) -> io::Result<()> {
        let (dir, name) = parent(path, false)?;
        // unlinkat never follows a symlink in the last component.
        Ok(unlinkat(dir, name, AtFlags::empty())?)
    }
}

#[cfg(not(unix))]
mod platform {
    use super::*;
    pub(super) fn file(path: &Path, write: bool) -> io::Result<File> {
        if write {
            if let Some(dir) = path.parent() {
                std::fs::create_dir_all(dir)?;
            }
            File::create(path)
        } else {
            File::open(path)
        }
    }
    pub(crate) fn delete(path: &Path) -> io::Result<()> {
        std::fs::remove_file(path)
    }
}

pub(crate) use platform::delete;

pub(crate) fn read(path: &Path, range: Option<(u64, u64)>) -> io::Result<String> {
    let mut file = platform::file(path, false)?;
    let mut body = String::new();
    if let Some((offset, limit)) = range {
        file.seek(SeekFrom::Start(offset))?;
        file.take(limit).read_to_string(&mut body)?;
    } else {
        file.read_to_string(&mut body)?;
    }
    Ok(body)
}
pub(crate) fn write(path: &Path, bytes: &[u8]) -> io::Result<()> {
    platform::file(path, true)?.write_all(bytes)
}
