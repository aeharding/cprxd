// SPDX-License-Identifier: GPL-3.0-or-later
//! Deterministic USTAR + single-threaded zstd (.tar.zst) layer packager.

use crate::sha256_file;
use anyhow::{Result, bail};
use std::fs::{self, File};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use tar::{Builder, EntryType, Header};
use zstd::stream::Encoder;

const PRIMARY: &str = "usr/bin/cprxd";

pub fn package(bin: &Path, out: &Path) -> Result<String> {
    if !fs::symlink_metadata(bin)?.file_type().is_file() {
        bail!("binary path must be a regular file: {}", bin.display());
    }
    let bin_bytes = fs::read(bin)?;

    if let Some(parent) = out.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    let mut tmp_os = out.as_os_str().to_os_string();
    tmp_os.push(format!(".tmp.{}", std::process::id()));
    let tmp = PathBuf::from(tmp_os);
    let write_res = (|| -> Result<()> {
        let mut tar = Builder::new(Encoder::new(File::create(&tmp)?, 19)?);
        let entries: [(&str, EntryType, u32, &[u8]); 3] = [
            ("usr/", EntryType::Directory, 0o755, &[]),
            ("usr/bin/", EntryType::Directory, 0o755, &[]),
            (PRIMARY, EntryType::Regular, 0o755, &bin_bytes),
        ];
        for (path, etype, mode, bytes) in entries {
            let mut hdr = Header::new_ustar();
            hdr.set_mode(mode);
            hdr.set_uid(0);
            hdr.set_gid(0);
            hdr.set_username("")?;
            hdr.set_groupname("")?;
            hdr.set_mtime(0);
            hdr.set_device_major(0)?;
            hdr.set_device_minor(0)?;
            hdr.set_entry_type(etype);
            hdr.set_size(bytes.len() as u64);
            hdr.set_cksum();
            tar.append_data(&mut hdr, path, bytes)?;
        }
        tar.into_inner()?.finish()?;
        Ok(())
    })();
    if write_res.is_err() {
        let _ = fs::remove_file(&tmp);
        write_res?;
    }
    #[cfg(unix)]
    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o644))?;
    fs::rename(&tmp, out)?;

    let digest = sha256_file(out)?;
    println!("{digest}  {}", out.display());
    Ok(digest)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_layer_archive_is_bit_exact() -> Result<()> {
        let dir = std::env::temp_dir().join(format!("cprxd-xtask-layer-{}", std::process::id()));
        fs::create_dir_all(&dir)?;
        let bin = dir.join("cprxd");
        fs::write(&bin, b"payload")?;

        let (a, b) = (dir.join("a.tar.zst"), dir.join("b.tar.zst"));
        assert_eq!(package(&bin, &a)?, package(&bin, &b)?);
        assert_eq!(fs::read(&a)?, fs::read(&b)?);

        fs::remove_dir_all(&dir)?;
        Ok(())
    }
}
