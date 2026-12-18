//! The only persisted desktop setting is the user's explicit appearance choice.
use crate::{Appearance, MainWindow};
use std::{
    env,
    fs::{self, File},
    io::{self, Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

fn preference_path() -> Option<PathBuf> {
    let home = || {
        env::var_os("HOME")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
    };
    let directory = if cfg!(target_os = "macos") {
        home()?.join("Library/Application Support/Lurker")
    } else {
        env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .or_else(|| home().map(|p| p.join(".config")))?
            .join("lurker")
    };
    Some(directory.join("appearance"))
}

fn load(path: &Path) -> io::Result<Appearance> {
    let file = File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Ok(Appearance::Dark);
    }
    let mut text = String::new();
    file.take(8).read_to_string(&mut text)?;
    Ok(match text.as_str() {
        "light" | "light\n" => Appearance::Light,
        "system" | "system\n" => Appearance::System,
        _ => Appearance::Dark,
    })
}

fn save(path: &Path, choice: Appearance) -> io::Result<()> {
    let dir = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
    fs::DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(dir)?;
    let meta = fs::symlink_metadata(dir)?;
    if !meta.is_dir() || meta.uid() != lurker_core::effective_uid() || meta.mode() & 0o022 != 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let value = match choice {
        Appearance::Dark => "dark",
        Appearance::Light => "light",
        Appearance::System => "system",
    };
    let mut staged = tempfile::NamedTempFile::new_in(dir)?;
    writeln!(staged, "{value}")?;
    staged.persist(path)?;
    Ok(())
}

pub fn install(window: &MainWindow) {
    let Some(path) = preference_path() else {
        return;
    };
    window.set_appearance(load(&path).unwrap_or(Appearance::Dark));
    window.on_save_appearance(move |choice| {
        if let Err(error) = save(&path, choice) {
            eprintln!("Could not save Lurker appearance ({error})");
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn choice_round_trips_and_startup_does_not_write() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("lurker/appearance");
        assert!(load(&path).is_err());
        assert!(!path.parent().unwrap().exists());
        for choice in [Appearance::Light, Appearance::System, Appearance::Dark] {
            save(&path, choice).unwrap();
            assert_eq!(load(&path).unwrap(), choice);
            assert_eq!(path.metadata().unwrap().mode() & 0o777, 0o600);
        }
        fs::write(&path, "system\nunexpected").unwrap();
        assert_eq!(load(&path).unwrap(), Appearance::Dark);
    }

    #[test]
    fn a_link_cannot_redirect_the_preference_write() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("appearance");
        let other = temp.path().join("other");
        fs::write(&other, "system\n").unwrap();
        std::os::unix::fs::symlink(&other, &path).unwrap();
        assert!(load(&path).is_err());
        save(&path, Appearance::Light).unwrap();
        assert_eq!(fs::read_to_string(other).unwrap(), "system\n");
        assert_eq!(load(&path).unwrap(), Appearance::Light);
    }
}
