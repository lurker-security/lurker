//! NetBSD reports the whole CGD size to mkexfatfs even on a disklabel slice.
use super::{args, exec};
use crate::{AppError, AppResult};
use std::fs::File;
use std::io::{Read, Seek};

fn slice_bytes(mapped: &str, device: &str) -> AppResult<u64> {
    let label = exec(
        "/sbin/disklabel",
        &args(&[&super::filesystems::raw(mapped)]),
        None,
    )?;
    let part = device.chars().last().unwrap();
    let mut sectors = None;
    let mut unit = None;
    for line in label.lines() {
        let mut fields = line.split_whitespace();
        match fields.next() {
            Some("bytes/sector:") => unit = fields.next(),
            Some(name) if name == format!("{part}:") => {
                sectors = fields.next().and_then(|v| v.parse::<u32>().ok());
            }
            _ => {}
        }
    }
    match (unit, sectors) {
        (Some("512"), Some(count)) if count >= 2048 => Ok(u64::from(count) * 512),
        _ => Err(AppError::new("Cannot verify the CGD exFAT slice size.")),
    }
}

// The pkgsrc formatter lays out the bitmap and upcase table first, followed
// by the single empty root cluster. Copy only that initialized prefix.
fn layout(boot: &[u8; 512], capacity: u64) -> AppResult<(u64, u64)> {
    let word = |i: usize| u64::from(u32::from_le_bytes(boot[i..i + 4].try_into().unwrap()));
    let sectors = u64::from_le_bytes(boot[72..80].try_into().unwrap());
    let (fat, length, heap, clusters, root) = (word(80), word(84), word(88), word(92), word(96));
    let shift = boot[109];
    if &boot[3..11] != b"EXFAT   "
        || boot[510..] != [0x55, 0xaa]
        || boot[108] != 9
        || shift > 16
        || boot[110] != 1
        || sectors > capacity / 512
        || fat < 24
        || fat + length > heap
        || length * 512 < (clusters + 2) * 4
        || !(2..=clusters + 1).contains(&root)
        || heap + (clusters << shift) > sectors
    {
        return Err(AppError::new(
            "Invalid exFAT layout or volume exceeds the CGD data slice.",
        ));
    }
    Ok((sectors * 512, (heap + ((root - 1) << shift)) * 512))
}

fn read_layout(file: &mut File, capacity: u64) -> AppResult<(u64, u64)> {
    let mut boot = [0; 512];
    file.read_exact(&mut boot)
        .map_err(|e| AppError::io("Read exFAT boot sector", e))?;
    layout(&boot, capacity)
}

pub(super) fn format(mapped: &str, device: &str) -> AppResult<()> {
    let bytes = slice_bytes(mapped, device)?;
    let mut image = tempfile::NamedTempFile::new_in("/var/tmp")
        .map_err(|e| AppError::io("Reserve private exFAT template", e))?;
    image
        .as_file()
        .set_len(bytes)
        .map_err(|e| AppError::io("Size sparse exFAT template", e))?;
    exec(
        "/usr/pkg/sbin/mkexfatfs",
        &[image.path().as_os_str().into()],
        None,
    )?;
    let (volume, initialized) = read_layout(image.as_file_mut(), bytes)?;
    if volume != bytes {
        return Err(AppError::new(
            "exFAT formatter did not use the CGD data slice size.",
        ));
    }
    let mut target = File::options()
        .write(true)
        .open(device)
        .map_err(|e| AppError::io("Open new CGD exFAT slice", e))?;
    image
        .rewind()
        .map_err(|e| AppError::io("Rewind exFAT template", e))?;
    let copied = std::io::copy(&mut image.take(initialized), &mut target)
        .map_err(|e| AppError::io("Initialize CGD exFAT metadata", e))?;
    if copied != initialized {
        return Err(AppError::new("Incomplete exFAT metadata."));
    }
    target
        .sync_all()
        .map_err(|e| AppError::io("Flush exFAT metadata", e))?;
    drop(target);
    exec("/usr/pkg/sbin/exfatfsck", &args(&["-n", device]), None)?;
    Ok(())
}

pub(super) fn verify(mapped: &str, device: &str) -> AppResult<()> {
    let mut file = File::open(super::filesystems::raw(device))
        .map_err(|e| AppError::io("Open CGD exFAT slice", e))?;
    read_layout(&mut file, slice_bytes(mapped, device)?)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::layout;
    #[test]
    fn exfat_rejects_whole_disk_and_invalid_cluster_extents() {
        let mut boot = [0; 512];
        boot[3..11].copy_from_slice(b"EXFAT   ");
        boot[510..].copy_from_slice(&[0x55, 0xaa]);
        boot[108..111].copy_from_slice(&[9, 3, 1]);
        for (i, n) in [
            (72, 262144u32),
            (80, 128),
            (84, 256),
            (88, 384),
            (92, 32464),
            (96, 5),
        ] {
            boot[i..i + 4].copy_from_slice(&n.to_le_bytes());
        }
        let capacity = 260096 * 512;
        assert!(layout(&boot, capacity).is_err());
        boot[72..76].copy_from_slice(&260096u32.to_le_bytes());
        assert_eq!(layout(&boot, capacity).unwrap(), (capacity, 416 * 512));
        for (offset, value) in [(109, 64), (109, 4), (96, 1), (110, 0), (108, 12)] {
            let mut bad = boot;
            bad[offset] = value;
            assert!(layout(&bad, capacity).is_err());
        }
    }
}
