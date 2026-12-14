// SPDX-License-Identifier: GPL-3.0-or-later
//! Fail-closed OEM return icon PNG loader and IEEE CRC-32 validator
//! (`docs/IPC_V1.md` §3.3).

use std::fs::{self, OpenOptions};
use std::io::Read;
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Component, Path, PathBuf};

pub const MAX_OEM_ICON_BYTES: usize = 512 * 1024;
pub const OEM_ICON_SIZES_PX: [u16; 3] = [120, 180, 256];
const PNG_SIG: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];

#[derive(Debug, Clone)]
pub struct ValidatedOemIcon {
    pub width_px: u16,
    pub height_px: u16,
    pub prerendered: bool,
    pub png_bytes: Vec<u8>,
}

pub fn png_crc32(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

pub fn validate_path(path: &str) -> Result<(), &'static str> {
    if path.is_empty() || path.len() > 256 {
        return Err("icon path empty or > 256 bytes");
    }
    if path.chars().any(char::is_control) {
        return Err("icon path contains control characters");
    }
    for comp in Path::new(path).components() {
        if matches!(comp, Component::ParentDir) {
            return Err("icon path contains parent traversal");
        }
    }
    Ok(())
}

/// Validates PNG signature, IHDR, every chunk CRC-32, >= 1 non-empty IDAT, zero-length IEND,
/// square 120/180/256 px 8-bit non-interlaced RGB/RGBA, and <= 512 KiB size.
pub fn validate_oem_png(bytes: &[u8]) -> Result<u16, &'static str> {
    if bytes.len() > MAX_OEM_ICON_BYTES {
        return Err("PNG exceeds 512 KiB");
    }
    if bytes.len() < 45 || bytes[0..8] != PNG_SIG {
        return Err("invalid PNG signature");
    }
    if u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]) != 13
        || &bytes[12..16] != b"IHDR"
    {
        return Err("invalid IHDR header");
    }
    let ihdr_crc = u32::from_be_bytes([bytes[29], bytes[30], bytes[31], bytes[32]]);
    if png_crc32(&bytes[12..29]) != ihdr_crc {
        return Err("IHDR CRC-32 mismatch");
    }
    let w = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
    let h = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
    let bit_depth = bytes[24];
    let color_type = bytes[25];
    let compression = bytes[26];
    let filter = bytes[27];
    let interlace = bytes[28];

    if w == 0 || w != h || !OEM_ICON_SIZES_PX.iter().any(|&s| u32::from(s) == w) {
        return Err("PNG dimensions must be square 120/180/256 px");
    }
    if bit_depth != 8
        || !matches!(color_type, 2 | 6)
        || compression != 0
        || filter != 0
        || interlace != 0
    {
        return Err("PNG must be 8-bit non-interlaced RGB/RGBA");
    }

    let mut off = 33usize;
    let mut saw_idat = false;
    let mut saw_iend = false;
    while off + 12 <= bytes.len() {
        let clen = u32::from_be_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]])
            as usize;
        let ctype = &bytes[off + 4..off + 8];
        let crc_start = off
            .checked_add(8)
            .and_then(|v| v.checked_add(clen))
            .ok_or("chunk overflow")?;
        let next = crc_start.checked_add(4).ok_or("chunk overflow")?;
        if next > bytes.len() {
            return Err("truncated PNG chunk");
        }
        let stored_crc = u32::from_be_bytes([
            bytes[crc_start],
            bytes[crc_start + 1],
            bytes[crc_start + 2],
            bytes[crc_start + 3],
        ]);
        if png_crc32(&bytes[off + 4..crc_start]) != stored_crc {
            return Err("PNG chunk CRC-32 mismatch");
        }
        if ctype == b"IDAT" && clen > 0 {
            saw_idat = true;
        }
        if ctype == b"IEND" {
            if clen != 0 || next != bytes.len() {
                return Err("invalid IEND chunk");
            }
            saw_iend = true;
            break;
        }
        off = next;
    }
    if !saw_idat || !saw_iend {
        return Err("PNG missing IDAT or IEND");
    }
    Ok(w as u16)
}

/// Loads one validated regular-file OEM icon (rejecting symlinks and `..` traversal).
pub fn load_oem_icon_file(
    path: &Path,
    prerendered: bool,
) -> Result<ValidatedOemIcon, &'static str> {
    let path_str = path.to_str().ok_or("non-utf8 icon path")?;
    validate_path(path_str)?;
    let link_meta = fs::symlink_metadata(path).map_err(|_| "stat icon failed")?;
    if !link_meta.file_type().is_file() {
        return Err("icon path is not a regular file (symlinks rejected)");
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW);
    let file = opts.open(path).map_err(|_| "open icon failed")?;
    let meta = file.metadata().map_err(|_| "fstat icon failed")?;
    if !meta.file_type().is_file() {
        return Err("icon path is not a regular file");
    }
    if meta.len() > MAX_OEM_ICON_BYTES as u64 {
        return Err("icon exceeds 512 KiB");
    }
    let mut bytes = Vec::with_capacity((meta.len() as usize).min(MAX_OEM_ICON_BYTES));
    file.take((MAX_OEM_ICON_BYTES as u64) + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "read icon failed")?;
    if bytes.len() > MAX_OEM_ICON_BYTES {
        return Err("icon exceeds 512 KiB");
    }
    let px = validate_oem_png(&bytes)?;
    Ok(ValidatedOemIcon {
        width_px: px,
        height_px: px,
        prerendered,
        png_bytes: bytes,
    })
}

/// Scans `dir` for standard `carplay-oem-{120,180,256}.png` or `oem-{120,180,256}.png`,
/// returning both valid icons and per-file errors for any candidate file that exists on disk
/// yet fails validation/read/dimension checks.
pub fn load_oem_icons_from_dir_with_errors(
    dir: &Path,
) -> (Vec<ValidatedOemIcon>, Vec<(PathBuf, &'static str)>) {
    let mut out = Vec::new();
    let mut errs = Vec::new();
    for size in OEM_ICON_SIZES_PX {
        let candidates = [
            dir.join(format!("carplay-oem-{size}.png")),
            dir.join(format!("oem-{size}.png")),
        ];
        for cand in candidates {
            if fs::symlink_metadata(&cand).is_err() {
                continue;
            }
            match load_oem_icon_file(&cand, true) {
                Ok(icon) if icon.width_px == size => {
                    out.push(icon);
                    break;
                }
                Ok(_) => {
                    errs.push((cand, "icon dimensions do not match expected filename size"));
                }
                Err(e) => {
                    errs.push((cand, e));
                }
            }
        }
    }
    (out, errs)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_valid_png(px: u32) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&PNG_SIG);
        let mut ihdr = Vec::new();
        ihdr.extend_from_slice(b"IHDR");
        ihdr.extend_from_slice(&px.to_be_bytes());
        ihdr.extend_from_slice(&px.to_be_bytes());
        ihdr.extend_from_slice(&[8, 6, 0, 0, 0]); // 8-bit RGBA non-interlaced
        out.extend_from_slice(&13u32.to_be_bytes());
        out.extend_from_slice(&ihdr);
        out.extend_from_slice(&png_crc32(&ihdr).to_be_bytes());

        let idat = b"IDAT\x78\x9c\x63\x00\x00\x00\x02\x00\x01";
        out.extend_from_slice(&((idat.len() - 4) as u32).to_be_bytes());
        out.extend_from_slice(idat);
        out.extend_from_slice(&png_crc32(idat).to_be_bytes());

        out.extend_from_slice(&0u32.to_be_bytes());
        out.extend_from_slice(b"IEND");
        out.extend_from_slice(&png_crc32(b"IEND").to_be_bytes());
        out
    }

    #[test]
    fn validates_good_png_and_rejects_bad_crc_or_traversal() {
        let png = make_valid_png(120);
        assert_eq!(validate_oem_png(&png), Ok(120));

        let mut bad = png.clone();
        bad[20] ^= 0x01;
        assert!(validate_oem_png(&bad).is_err());

        assert!(validate_path("/usr/share/cprxd/../etc/passwd").is_err());
        assert!(validate_path("/usr/share/cprxd/assets/icon.png").is_ok());
    }

    #[test]
    fn load_oem_icons_from_dir_reports_corrupt_and_mismatched_files_loudly() {
        let dir = std::env::temp_dir().join(format!("cprxd-oem-dir-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        // Valid 120x120 icon
        fs::write(dir.join("carplay-oem-120.png"), make_valid_png(120)).unwrap();
        // Mismatched dimension (120 px inside 180 px filename)
        fs::write(dir.join("carplay-oem-180.png"), make_valid_png(120)).unwrap();
        // Corrupt PNG bytes in 256 px filename
        fs::write(dir.join("oem-256.png"), b"not-a-valid-png").unwrap();

        let (icons, errs) = load_oem_icons_from_dir_with_errors(&dir);
        assert_eq!(icons.len(), 1);
        assert_eq!(icons[0].width_px, 120);
        assert_eq!(errs.len(), 2, "expected 2 errors, got: {errs:?}");
        assert!(errs.iter().any(|(_, e)| e.contains("dimensions")));
        assert!(errs.iter().any(|(_, e)| e.contains("PNG signature")));

        let _ = fs::remove_dir_all(&dir);
    }
}
