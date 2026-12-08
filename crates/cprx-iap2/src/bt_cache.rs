// SPDX-License-Identifier: GPL-3.0-or-later
//! Atomic `bt-last.txt` cache and Bluetooth MAC validation (`docs/GREENLIGHT_IPC_ABI.md` §7.3).

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;

/// Parses `"AA:BB:CC:DD:EE:FF"` (case-insensitive) into 6 raw bytes.
pub fn parse_mac(s: &str) -> Option<[u8; 6]> {
    let trimmed = s.trim();
    let parts: Vec<&str> = trimmed.split(':').collect();
    if parts.len() != 6 {
        return None;
    }
    let mut out = [0u8; 6];
    for (i, part) in parts.iter().enumerate() {
        if part.len() != 2 {
            return None;
        }
        out[i] = u8::from_str_radix(part, 16).ok()?;
    }
    Some(out)
}

pub fn format_mac(bytes: &[u8; 6]) -> String {
    format!(
        "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]
    )
}

/// Reads and validates the cached uppercase Bluetooth MAC from `bt-last.txt`.
pub fn read_bt_last(path: &Path) -> Option<String> {
    let raw = fs::read_to_string(path).ok()?;
    let bytes = parse_mac(&raw)?;
    Some(format_mac(&bytes))
}

/// Atomically writes `AA:BB:CC:DD:EE:FF\n` with mode `0600`.
pub fn write_bt_last(path: &Path, mac: &str) -> io::Result<()> {
    let bytes = parse_mac(mac)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid BT MAC"))?;
    let line = format!("{}\n", format_mac(&bytes));
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let mut tmp = path.as_os_str().to_os_string();
    tmp.push(".tmp");
    let tmp_path = PathBuf::from(tmp);

    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    opts.mode(0o600);
    let mut f = opts.open(&tmp_path)?;
    f.write_all(line.as_bytes())?;
    f.sync_all()?;
    drop(f);
    fs::rename(&tmp_path, path)?;
    Ok(())
}

pub fn clear_bt_last(path: &Path) {
    let _ = fs::remove_file(path);
}

/// Checks whether BlueZ holds a `[LinkKey]` for `peer_mac` under `/var/lib/bluetooth/<adapter>/<peer>/info`.
pub fn is_bluez_bonded(bluez_dir: &Path, adapter_mac: &str, peer_mac: &str) -> bool {
    let info_path = bluez_dir
        .join(adapter_mac.to_ascii_uppercase())
        .join(peer_mac.to_ascii_uppercase())
        .join("info");
    fs::read_to_string(info_path)
        .map(|s| s.contains("[LinkKey]"))
        .unwrap_or(false)
}

/// Discovers any bonded peer MACs under `/var/lib/bluetooth/<adapter>/*/info`.
pub fn list_bonded_peers(bluez_dir: &Path, adapter_mac: &str) -> Vec<String> {
    let mut peers = Vec::new();
    let ad_dir = bluez_dir.join(adapter_mac.to_ascii_uppercase());
    let Ok(entries) = fs::read_dir(ad_dir) else {
        return peers;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if let Some(mac) = parse_mac(name_str) {
            let info_path = entry.path().join("info");
            if fs::read_to_string(info_path)
                .map(|s| s.contains("[LinkKey]"))
                .unwrap_or(false)
            {
                peers.push(format_mac(&mac));
            }
        }
    }
    peers.sort();
    peers
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bt_last_atomic_roundtrip_and_validation() {
        let dir = std::env::temp_dir().join(format!("cprx-bt-cache-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let p = dir.join("bt-last.txt");

        write_bt_last(&p, "aa:bb:cc:dd:ee:ff").unwrap();
        assert_eq!(read_bt_last(&p).as_deref(), Some("AA:BB:CC:DD:EE:FF"));
        assert!(write_bt_last(&p, "not-a-mac").is_err());

        clear_bt_last(&p);
        assert!(read_bt_last(&p).is_none());
        let _ = fs::remove_dir_all(&dir);
    }
}
