// SPDX-License-Identifier: GPL-3.0-or-later
//! Bluetooth MAC parsing/formatting and read-only BlueZ `[LinkKey]` discovery
//! (`docs/IPC_V1.md` §7.3).

use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;

pub const MIN_RFCOMM_CHANNEL: u8 = 1;
pub const MAX_RFCOMM_CHANNEL: u8 = 30;
const MAX_INFO_FILE_BYTES: u64 = 16 * 1024;

/// Parsed BlueZ classic BR/EDR `[LinkKey]` entry from `/var/lib/bluetooth/<adapter>/<peer>/info`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BluezLinkKey {
    pub peer_mac: [u8; 6],
    pub key_type: u8,
    pub val: [u8; 16],
    pub pin_len: u8,
}

/// Parses `"AA:BB:CC:DD:EE:FF"` (case-insensitive) into 6 raw bytes.
pub fn parse_mac(s: &str) -> Option<[u8; 6]> {
    let trimmed = s.trim();
    let mut out = [0u8; 6];
    let mut count = 0usize;
    for part in trimmed.split(':') {
        if count >= 6 || part.len() != 2 {
            return None;
        }
        out[count] = u8::from_str_radix(part, 16).ok()?;
        count += 1;
    }
    (count == 6).then_some(out)
}

pub fn format_mac(bytes: &[u8; 6]) -> String {
    format!(
        "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]
    )
}

/// Validates and normalizes `"aa:bb:cc:dd:ee:ff"` into canonical uppercase `"AA:BB:CC:DD:EE:FF"`.
pub fn normalize_mac(s: &str) -> Option<String> {
    parse_mac(s).map(|b| format_mac(&b))
}

fn read_regular_text_bounded(path: &Path) -> io::Result<String> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "path is not a regular file",
        ));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW);
    let f = opts.open(path)?;
    let mut s = String::new();
    f.take(MAX_INFO_FILE_BYTES).read_to_string(&mut s)?;
    Ok(s)
}

fn parse_hex_16(s: &str) -> Option<[u8; 16]> {
    let trimmed = s.trim();
    if !trimmed.is_ascii() || trimmed.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&trimmed[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

/// Parses the `[LinkKey]` section from a standard BlueZ `info` INI file.
///
/// BlueZ stores `Key=` as 32 uppercase hex characters in forward byte order (`0..16`),
/// directly matching `struct mgmt_link_key_info.val[16]` (unlike `bdaddr`, which is reversed).
pub fn parse_bluez_info_link_key(info_text: &str, peer_mac: [u8; 6]) -> Option<BluezLinkKey> {
    let mut in_link_key = false;
    let mut key_val: Option<[u8; 16]> = None;
    let mut key_type: Option<u8> = None;
    let mut pin_len: u8 = 0;

    for raw_line in info_text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_link_key = line == "[LinkKey]";
            continue;
        }
        if !in_link_key {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        match k.trim() {
            "Key" => key_val = parse_hex_16(v),
            "Type" => key_type = v.trim().parse::<u8>().ok(),
            "PINLength" => {
                if let Ok(pl) = v.trim().parse::<u8>() {
                    pin_len = pl;
                }
            }
            _ => {}
        }
    }

    Some(BluezLinkKey {
        peer_mac,
        key_type: key_type?,
        val: key_val?,
        pin_len,
    })
}

/// Loads all valid BR/EDR `[LinkKey]` entries under `<bluez_dir>/<ADAPTER_MAC>/*/info`.
/// Strictly read-only (safe on read-only persistent storage before `bluetoothd` starts).
pub fn load_bluez_link_keys(bluez_dir: &Path, adapter_mac: &str) -> Vec<BluezLinkKey> {
    let mut out = Vec::new();
    let Some(ad_bytes) = parse_mac(adapter_mac) else {
        return out;
    };
    let ad_dir = bluez_dir.join(format_mac(&ad_bytes));
    let Ok(entries) = fs::read_dir(ad_dir) else {
        return out;
    };
    let mut peers: Vec<(String, [u8; 6], PathBuf)> = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if let Some(mac_bytes) = parse_mac(name_str) {
            peers.push((format_mac(&mac_bytes), mac_bytes, entry.path().join("info")));
        }
    }
    peers.sort_by(|a, b| a.0.cmp(&b.0));
    for (_, mac_bytes, info_path) in peers {
        if let Ok(text) = read_regular_text_bounded(&info_path)
            && let Some(lk) = parse_bluez_info_link_key(&text, mac_bytes)
        {
            out.push(lk);
        }
    }
    out
}

/// Discovers bonded peer MACs under `<bluez_dir>/<adapter>/*/info` (bounded, symlink-safe).
pub fn list_bonded_peers(bluez_dir: &Path, adapter_mac: &str) -> Vec<String> {
    load_bluez_link_keys(bluez_dir, adapter_mac)
        .into_iter()
        .map(|lk| format_mac(&lk.peer_mac))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_and_load_bluez_info_link_keys() {
        let sample = "\
[General]
Name=iPhone
Trusted=true

[LinkKey]
Key=9C7D4C786F930ED974EB112233445566
Type=4
PINLength=0

[DeviceID]
Source=1
";
        let peer = parse_mac("58:E2:8F:45:90:A9").unwrap();
        let lk = parse_bluez_info_link_key(sample, peer).expect("valid LinkKey");
        assert_eq!(lk.peer_mac, peer);
        assert_eq!(lk.key_type, 4);
        assert_eq!(lk.pin_len, 0);
        assert_eq!(
            lk.val,
            [
                0x9c, 0x7d, 0x4c, 0x78, 0x6f, 0x93, 0x0e, 0xd9, 0x74, 0xeb, 0x11, 0x22, 0x33, 0x44,
                0x55, 0x66
            ]
        );

        // Missing [LinkKey], truncated Key, or 32-byte non-ASCII UTF-8 Key returns None (zero panic!)
        assert!(parse_bluez_info_link_key("[General]\nName=x\n", peer).is_none());
        assert!(parse_bluez_info_link_key("[LinkKey]\nKey=AABB\nType=4\n", peer).is_none());
        let non_ascii_32b = "é".repeat(16);
        assert_eq!(non_ascii_32b.len(), 32);
        assert!(
            parse_bluez_info_link_key(&format!("[LinkKey]\nKey={non_ascii_32b}\nType=4\n"), peer)
                .is_none()
        );
        let boundary_split_32b = format!("A{}{}", "€".repeat(10), "B");
        assert_eq!(boundary_split_32b.len(), 32);
        assert!(
            parse_bluez_info_link_key(
                &format!("[LinkKey]\nKey={boundary_split_32b}\nType=4\n"),
                peer
            )
            .is_none()
        );

        // Directory loader reads multiple paired peers sorted & skips corrupt entries
        let dir = std::env::temp_dir().join(format!("cprx-bt-lk-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let ad = dir.join("0E:D9:C1:8D:89:37");
        fs::create_dir_all(ad.join("58:E2:8F:45:90:A9")).unwrap();
        fs::create_dir_all(ad.join("E4:53:41:B8:C2:05")).unwrap();
        fs::create_dir_all(ad.join("cache")).unwrap();
        fs::write(ad.join("58:E2:8F:45:90:A9/info"), sample).unwrap();
        fs::write(
            ad.join("E4:53:41:B8:C2:05/info"),
            "[General]\nName=Unpaired\n",
        )
        .unwrap();

        let keys = load_bluez_link_keys(&dir, "0e:d9:c1:8d:89:37");
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].peer_mac, peer);
        assert_eq!(
            list_bonded_peers(&dir, "0e:d9:c1:8d:89:37"),
            vec!["58:E2:8F:45:90:A9".to_string()]
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
