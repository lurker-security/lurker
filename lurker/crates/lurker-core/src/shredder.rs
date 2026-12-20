//! One logical overwrite of a selected regular file. Snapshots, backups and
//! previously mapped storage blocks are outside the file interface.
use crate::{AppError, AppResult};
use rustix::fs::{renameat, statat, unlinkat, AtFlags, CWD};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, Metadata},
    io::{self, Read, Seek, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

pub const WARNING: &str = "This cannot be undone. Earlier copies may still be recoverable on SSDs, in snapshots or in backups.";

/// Keep the same open file across selection, confirmation and execution.
pub struct Target {
    path: PathBuf,
    file: File,
    selected: Metadata,
}

impl Target {
    pub fn open(path: &Path) -> AppResult<Self> {
        let path = std::path::absolute(path).map_err(|e| AppError::io("Resolve file", e))?;
        let selected = path
            .symlink_metadata()
            .map_err(|e| AppError::io("Inspect file", e))?;
        if !selected.is_file() || selected.nlink() != 1 {
            return Err(AppError::new(
                "Choose one regular file without symbolic or additional hard links.",
            ));
        }
        let file = File::options()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY)
            .open(&path)
            .map_err(|e| AppError::io("Open file", e))?;
        let target = Self {
            path,
            selected,
            file,
        };
        target.check()?;
        Ok(target)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn size(&self) -> u64 {
        self.selected.len()
    }

    fn check(&self) -> AppResult<()> {
        let same = |m: Metadata| {
            m.is_file()
                && m.nlink() == 1
                && m.len() == self.size()
                && (m.dev(), m.ino()) == (self.selected.dev(), self.selected.ino())
        };
        if self.file.metadata().is_ok_and(same) && self.path.symlink_metadata().is_ok_and(same) {
            Ok(())
        } else {
            Err(AppError::new("The selected file changed. Select it again."))
        }
    }

    pub fn execute(self, action: crate::actions::Action) -> AppResult<String> {
        use crate::actions::Action;
        match action {
            Action::Scramble => self
                .scramble()
                .map(|_| "File overwritten and verified.".into()),
            Action::Shred => self
                .shred()
                .map(|_| "File overwritten, verified and deleted.".into()),
            _ => Err(AppError::new("Choose Scramble or Shred.")),
        }
    }

    fn scramble(self) -> AppResult<()> {
        self.run(false, &mut system_random()?)
    }

    fn shred(self) -> AppResult<()> {
        self.run(true, &mut system_random()?)
    }

    fn run(mut self, delete: bool, random: &mut impl Read) -> AppResult<()> {
        self.check()?;
        let size = self.size();
        overwrite(&mut self.file, size, random).map_err(|e| {
            AppError::io(
                "Overwrite incomplete. The file may have changed and was not deleted",
                e,
            )
        })?;
        self.check()
            .map_err(|_| AppError::new("File changed during overwrite. Deletion skipped."))?;
        if delete {
            self.remove_verified()?;
        }
        Ok(())
    }

    fn remove_verified(&self) -> AppResult<()> {
        // Unix unlink cannot condition on an inode. Move the entry into a
        // private directory first so a last-moment swap cannot delete a
        // replacement. Never recursively clean up an unverified entry.
        let parent = self.path.parent().unwrap();
        let failure = |e| AppError::io("File overwritten but deletion failed", e);
        let dir = tempfile::Builder::new()
            .prefix(".lurker-")
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in(parent)
            .map_err(failure)?
            .keep();
        let result = (|| {
            let handle = File::options()
                .read(true)
                .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
                .open(&dir)
                .map_err(failure)?;
            let meta = handle.metadata().map_err(failure)?;
            if meta.uid() != crate::effective_uid() || meta.mode() & 0o077 != 0 {
                return Err(AppError::new(
                    "File overwritten. Could not secure the deletion directory.",
                ));
            }
            self.check()?;
            renameat(CWD, &self.path, &handle, "file").map_err(|e| failure(e.into()))?;
            let matches = statat(&handle, "file", AtFlags::SYMLINK_NOFOLLOW).is_ok_and(|m| {
                m.st_dev as u64 == self.selected.dev()
                    && m.st_ino as u64 == self.selected.ino()
                    && m.st_nlink == 1
                    && m.st_size as u64 == self.size()
            });
            if !matches || unlinkat(&handle, "file", AtFlags::empty()).is_err() {
                return Err(AppError::new(format!(
                    "Deletion stopped. Check {:?}.",
                    dir.join("file")
                )));
            }
            Ok(())
        })();
        let _ = fs::remove_dir(dir);
        result
    }
}

fn system_random() -> AppResult<File> {
    File::open("/dev/urandom").map_err(|e| AppError::io("Open system randomness", e))
}

fn overwrite(file: &mut File, mut remaining: u64, random: &mut impl Read) -> io::Result<()> {
    let mut buffer = vec![0; 128 * 1024];
    let mut expected = Sha256::new();
    while remaining != 0 {
        let count = remaining.min(buffer.len() as u64) as usize;
        let chunk = &mut buffer[..count];
        random.read_exact(chunk)?;
        file.write_all(chunk)?;
        expected.update(chunk);
        remaining -= count as u64;
    }
    file.sync_all()?;
    file.rewind()?;
    let mut actual = Sha256::new();
    loop {
        let n = file.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        actual.update(&buffer[..n]);
    }
    if actual.finalize() != expected.finalize() {
        return Err(io::Error::other("Read-back verification failed"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::{fs::symlink, net::UnixListener};

    #[test]
    fn scramble_keeps_length_and_shred_removes_only_the_selected_entry() {
        let dir = crate::temporary_fixture().unwrap();
        let path = dir.path().join("file");
        for n in [0, 256 * 1024 + 3] {
            let contents = vec![0; n];
            fs::write(&path, &contents).unwrap();
            let before = path.metadata().unwrap();
            Target::open(&path).unwrap().scramble().unwrap();
            let after = fs::read(&path).unwrap();
            assert_eq!(after.len(), n);
            assert_eq!(before.ino(), path.metadata().unwrap().ino());
            if n != 0 {
                assert!(after != contents);
            }
            let mut witness = File::open(&path).unwrap();
            Target::open(&path).unwrap().shred().unwrap();
            assert_eq!(dir.path().read_dir().unwrap().count(), 0);
            let mut final_bytes = Vec::new();
            witness.read_to_end(&mut final_bytes).unwrap();
            assert_eq!(final_bytes.len(), n);
            if n != 0 {
                assert!(after != final_bytes);
            }
        }
    }

    #[test]
    fn refuses_non_regular_files_and_links() {
        let dir = crate::temporary_fixture().unwrap();
        let path = dir.path().join("file");
        let link = dir.path().join("link");
        fs::write(&path, b"keep").unwrap();
        symlink(&path, &link).unwrap();
        assert!(Target::open(&link).is_err());
        assert!(Target::open(dir.path()).is_err());
        assert!(Target::open(Path::new("/dev/null")).is_err());
        let socket = dir.path().join("socket");
        let _socket = UnixListener::bind(&socket).unwrap();
        assert!(Target::open(&socket).is_err());
        let target = Target::open(&path).unwrap();
        fs::hard_link(&path, dir.path().join("other")).unwrap();
        assert!(Target::open(&path).is_err());
        assert!(target.shred().is_err());
        assert_eq!(fs::read(&path).unwrap(), b"keep");
    }

    #[test]
    fn replacement_before_write_or_delete_is_untouched() {
        let dir = crate::temporary_fixture().unwrap();
        let path = dir.path().join("file");
        let moved = dir.path().join("moved");
        fs::write(&path, b"first").unwrap();
        let target = Target::open(&path).unwrap();
        fs::rename(&path, &moved).unwrap();
        fs::write(&path, b"other").unwrap();
        assert!(target.remove_verified().is_err());
        assert!(target.shred().is_err());
        assert_eq!(fs::read(&path).unwrap(), b"other");
        assert_eq!(fs::read(&moved).unwrap(), b"first");
    }

    #[test]
    fn incomplete_overwrite_never_deletes() {
        let dir = crate::temporary_fixture().unwrap();
        let path = dir.path().join("file");
        fs::write(&path, vec![1; 256 * 1024]).unwrap();
        let mut short = io::repeat(2).take(128 * 1024);
        let error = Target::open(&path)
            .unwrap()
            .run(true, &mut short)
            .unwrap_err();
        assert!(error.message.contains("not deleted"));
        let bytes = fs::read(path).unwrap();
        assert_eq!(bytes[0], 2);
        assert_eq!(bytes.last(), Some(&1));
    }
}
