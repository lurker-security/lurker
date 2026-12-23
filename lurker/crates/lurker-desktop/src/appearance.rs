//! The only persisted desktop setting is the user's explicit appearance choice.
use crate::{Appearance, MainWindow};
use std::{
    env,
    fs::File,
    io::{self, Read, Write},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};

fn load(home: &Path) -> io::Result<Appearance> {
    let path = lurker_core::preferences_directory(home, false)?.join("appearance");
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

fn save(home: &Path, choice: Appearance) -> io::Result<()> {
    let dir = lurker_core::preferences_directory(home, true)?;
    let path = dir.join("appearance");
    let value = match choice {
        Appearance::Dark => "dark",
        Appearance::Light => "light",
        Appearance::System => "system",
    };
    let mut staged = tempfile::NamedTempFile::new_in(&dir)?;
    writeln!(staged, "{value}")?;
    staged.persist(path)?;
    Ok(())
}

pub fn install(window: &MainWindow) {
    let Some(home) = env::var_os("HOME").map(PathBuf::from) else {
        return;
    };
    window.set_appearance(load(&home).unwrap_or(Appearance::Dark));
    window.on_save_appearance(move |choice| {
        if let Err(error) = save(&home, choice) {
            eprintln!("Could not save Lurker appearance ({error})");
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::MetadataExt;

    #[test]
    fn choice_round_trips_and_startup_does_not_write() {
        let temp = tempfile::tempdir_in(crate::test_directory()).unwrap();
        let home = temp.path();
        let path = home.join(".config/lurker/appearance");
        assert!(load(home).is_err());
        assert!(!path.parent().unwrap().exists());
        for choice in [Appearance::Light, Appearance::System, Appearance::Dark] {
            save(home, choice).unwrap();
            assert_eq!(load(home).unwrap(), choice);
            assert_eq!(path.metadata().unwrap().mode() & 0o777, 0o600);
        }
        fs::write(&path, "system\nunexpected").unwrap();
        assert_eq!(load(home).unwrap(), Appearance::Dark);
    }

    #[test]
    fn a_link_cannot_redirect_the_preference_write() {
        let temp = tempfile::tempdir_in(crate::test_directory()).unwrap();
        let home = temp.path();
        let path = lurker_core::preferences_directory(home, true)
            .unwrap()
            .join("appearance");
        let other = temp.path().join("other");
        fs::write(&other, "system\n").unwrap();
        std::os::unix::fs::symlink(&other, &path).unwrap();
        assert!(load(home).is_err());
        save(home, Appearance::Light).unwrap();
        assert_eq!(fs::read_to_string(other).unwrap(), "system\n");
        assert_eq!(load(home).unwrap(), Appearance::Light);
    }
}
