// SPDX-License-Identifier: GPL-3.0-or-later
//! Atomic `bt-last.txt` / `bt-rfcomm-channels.txt` caches, BlueZ `[LinkKey]` parsing,
//! and Bluetooth MAC validation (`docs/IPC_V1.md` §7.3).

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;

pub const MAX_CACHED_RFCOMM_CHANNELS: usize = 32;
pub const MIN_RFCOMM_CHANNEL: u8 = 1;
pub const MAX_RFCOMM_CHANNEL: u8 = 30;
const MAX_CACHE_FILE_BYTES: u64 = 16 * 1024;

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

/// Returns `true` if `err` is `EROFS` (read-only filesystem during early boot).
pub fn is_read_only_fs_err(err: &io::Error) -> bool {
    #[cfg(unix)]
    {
        err.raw_os_error() == Some(libc::EROFS)
    }
    #[cfg(not(unix))]
    {
        let _ = err;
        false
    }
}

fn read_regular_text_bounded(path: &Path) -> io::Result<String> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "cache path is not a regular file",
        ));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW);
    let f = opts.open(path)?;
    let mut s = String::new();
    f.take(MAX_CACHE_FILE_BYTES).read_to_string(&mut s)?;
    Ok(s)
}

fn reject_symlink_if_present(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if !meta.file_type().is_file() => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "refusing to write non-regular file or symlink",
        )),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

fn atomic_write_0600(path: &Path, content: &[u8]) -> io::Result<()> {
    reject_symlink_if_present(path)?;
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let mut tmp = path.as_os_str().to_os_string();
    tmp.push(".tmp");
    let tmp_path = PathBuf::from(tmp);
    reject_symlink_if_present(&tmp_path)?;

    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        opts.mode(0o600);
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let mut f = opts.open(&tmp_path)?;
    f.write_all(content)?;
    f.sync_all()?;
    drop(f);
    fs::rename(&tmp_path, path)?;

    // Best-effort parent directory fsync for power-cut durability
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
        && let Ok(dir_fd) = File::open(parent)
    {
        let _ = dir_fd.sync_all();
    }
    Ok(())
}

/// Reads and validates the cached uppercase Bluetooth MAC from `bt-last.txt`.
pub fn read_bt_last(path: &Path) -> Option<String> {
    let raw = read_regular_text_bounded(path).ok()?;
    let bytes = parse_mac(&raw)?;
    Some(format_mac(&bytes))
}

/// Atomically writes `AA:BB:CC:DD:EE:FF\n` with mode `0600`.
/// Skips writing completely when the on-disk file already holds the identical MAC
/// (zero steady-state writes on read-only boot filesystems).
pub fn write_bt_last(path: &Path, mac: &str) -> io::Result<()> {
    let bytes = parse_mac(mac)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid BT MAC"))?;
    let formatted = format_mac(&bytes);
    if read_bt_last(path).as_deref() == Some(formatted.as_str()) {
        return Ok(());
    }
    let line = format!("{formatted}\n");
    atomic_write_0600(path, line.as_bytes())
}

pub fn clear_bt_last(path: &Path) {
    let _ = fs::remove_file(path);
}

/// Returns the sibling `bt-rfcomm-channels.txt` path alongside `bt-last.txt`.
pub fn bt_rfcomm_channels_path(bt_cache_path: &Path) -> PathBuf {
    match bt_cache_path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join("bt-rfcomm-channels.txt"),
        _ => PathBuf::from("bt-rfcomm-channels.txt"),
    }
}

fn parse_rfcomm_channels_text(raw: &str) -> BTreeMap<String, u8> {
    let mut map = BTreeMap::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((mac_raw, ch_raw)) = trimmed.split_once('=') else {
            continue;
        };
        let Some(mac_bytes) = parse_mac(mac_raw) else {
            continue;
        };
        let Ok(ch) = ch_raw.trim().parse::<u8>() else {
            continue;
        };
        if (MIN_RFCOMM_CHANNEL..=MAX_RFCOMM_CHANNEL).contains(&ch) {
            if map.len() >= MAX_CACHED_RFCOMM_CHANNELS && !map.contains_key(&format_mac(&mac_bytes))
            {
                continue;
            }
            map.insert(format_mac(&mac_bytes), ch);
        }
    }
    map
}

fn serialize_rfcomm_channels(map: &BTreeMap<String, u8>) -> String {
    let mut out = String::new();
    for (mac, ch) in map {
        out.push_str(mac);
        out.push('=');
        out.push_str(&ch.to_string());
        out.push('\n');
    }
    out
}

/// Reads all cached outbound iAP2 RFCOMM server channels (`AA:BB:CC:DD:EE:FF=<1..=30>`).
pub fn read_bt_rfcomm_channels(path: &Path) -> BTreeMap<String, u8> {
    match read_regular_text_bounded(path) {
        Ok(raw) => parse_rfcomm_channels_text(&raw),
        Err(_) => BTreeMap::new(),
    }
}

/// Looks up the cached outbound iAP2 RFCOMM server channel (`1..=30`) for `peer_mac`.
pub fn read_bt_rfcomm_channel(path: &Path, peer_mac: &str) -> Option<u8> {
    let mac = format_mac(&parse_mac(peer_mac)?);
    read_bt_rfcomm_channels(path).get(&mac).copied()
}

/// Atomically persists `(peer_mac -> channel)` in `bt-rfcomm-channels.txt` (`0600`).
/// Returns `Ok(false)` without touching the filesystem when the entry is already identical.
pub fn write_bt_rfcomm_channel(path: &Path, peer_mac: &str, channel: u8) -> io::Result<bool> {
    let bytes = parse_mac(peer_mac)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid BT MAC"))?;
    if !(MIN_RFCOMM_CHANNEL..=MAX_RFCOMM_CHANNEL).contains(&channel) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "RFCOMM channel out of range (1..=30)",
        ));
    }
    let key = format_mac(&bytes);
    let mut map = read_bt_rfcomm_channels(path);
    if map.get(&key).copied() == Some(channel) {
        return Ok(false);
    }
    while map.len() >= MAX_CACHED_RFCOMM_CHANNELS && !map.contains_key(&key) {
        if let Some(first_key) = map.keys().next().cloned() {
            map.remove(&first_key);
        } else {
            break;
        }
    }
    map.insert(key, channel);
    let serialized = serialize_rfcomm_channels(&map);
    atomic_write_0600(path, serialized.as_bytes())?;
    Ok(true)
}

/// Removes `peer_mac` from `bt-rfcomm-channels.txt` (skipping writes when absent).
/// Returns `Ok(true)` iff an entry was removed and persisted.
pub fn remove_bt_rfcomm_channel(path: &Path, peer_mac: &str) -> io::Result<bool> {
    let bytes = parse_mac(peer_mac)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid BT MAC"))?;
    let key = format_mac(&bytes);
    let mut map = read_bt_rfcomm_channels(path);
    if map.remove(&key).is_none() {
        return Ok(false);
    }
    if map.is_empty() {
        match fs::remove_file(path) {
            Ok(()) => return Ok(true),
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(true),
            Err(e) => return Err(e),
        }
    }
    let serialized = serialize_rfcomm_channels(&map);
    atomic_write_0600(path, serialized.as_bytes())?;
    Ok(true)
}

/// Removes `bt-rfcomm-channels.txt` completely (`ClearPairings`).
pub fn clear_bt_rfcomm_channels(path: &Path) {
    let _ = fs::remove_file(path);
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
/// Strictly read-only (safe on RO persistent storage before `bluetoothd` starts).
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

/// Checks whether BlueZ holds a `[LinkKey]` for `peer_mac` under `<bluez_dir>/<adapter>/<peer>/info`.
pub fn is_bluez_bonded(bluez_dir: &Path, adapter_mac: &str, peer_mac: &str) -> bool {
    let info_path = bluez_dir
        .join(adapter_mac.to_ascii_uppercase())
        .join(peer_mac.to_ascii_uppercase())
        .join("info");
    fs::read_to_string(info_path)
        .map(|s| s.contains("[LinkKey]"))
        .unwrap_or(false)
}

/// Discovers any bonded peer MACs under `<bluez_dir>/<adapter>/*/info`.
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
    fn bt_last_atomic_roundtrip_skip_unchanged_and_reject_symlink() {
        let dir = std::env::temp_dir().join(format!("cprx-bt-cache-w13-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let p = dir.join("bt-last.txt");

        write_bt_last(&p, "aa:bb:cc:dd:ee:ff").unwrap();
        assert_eq!(read_bt_last(&p).as_deref(), Some("AA:BB:CC:DD:EE:FF"));
        let meta1 = fs::metadata(&p).unwrap();

        // Writing the identical MAC (even lowercase) MUST skip touching disk (RO-p4 safe!)
        write_bt_last(&p, "AA:BB:CC:DD:EE:FF").unwrap();
        let meta2 = fs::metadata(&p).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            assert_eq!(meta1.ino(), meta2.ino());
        }
        assert!(write_bt_last(&p, "not-a-mac").is_err());

        #[cfg(unix)]
        {
            let target = dir.join("target.txt");
            fs::write(&target, "keep\n").unwrap();
            let link = dir.join("bt-last-link.txt");
            std::os::unix::fs::symlink(&target, &link).unwrap();
            assert!(write_bt_last(&link, "11:22:33:44:55:66").is_err());
            assert!(read_bt_last(&link).is_none());
            assert_eq!(fs::read_to_string(&target).unwrap(), "keep\n");
        }

        clear_bt_last(&p);
        assert!(read_bt_last(&p).is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rfcomm_channels_atomic_upsert_skip_unchanged_and_remove() {
        let dir = std::env::temp_dir().join(format!("cprx-bt-rfcomm-ch-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let bt_last = dir.join("bt-last.txt");
        let ch_path = bt_rfcomm_channels_path(&bt_last);
        assert_eq!(ch_path, dir.join("bt-rfcomm-channels.txt"));

        assert_eq!(read_bt_rfcomm_channel(&ch_path, "58:e2:8f:45:90:a9"), None);
        assert!(write_bt_rfcomm_channel(&ch_path, "58:e2:8f:45:90:a9", 0).is_err());
        assert!(write_bt_rfcomm_channel(&ch_path, "58:e2:8f:45:90:a9", 31).is_err());
        assert!(write_bt_rfcomm_channel(&ch_path, "bad", 1).is_err());

        assert!(write_bt_rfcomm_channel(&ch_path, "58:e2:8f:45:90:a9", 1).unwrap());
        // Same value -> returns false and preserves inode (zero writes on steady-state RO FS!)
        let meta1 = fs::metadata(&ch_path).unwrap();
        assert!(!write_bt_rfcomm_channel(&ch_path, "58:E2:8F:45:90:A9", 1).unwrap());
        let meta2 = fs::metadata(&ch_path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            assert_eq!(meta1.ino(), meta2.ino());
        }

        assert!(write_bt_rfcomm_channel(&ch_path, "e4:53:41:b8:c2:05", 7).unwrap());
        assert_eq!(
            read_bt_rfcomm_channel(&ch_path, "58:E2:8F:45:90:A9"),
            Some(1)
        );
        assert_eq!(
            read_bt_rfcomm_channel(&ch_path, "E4:53:41:B8:C2:05"),
            Some(7)
        );

        // Update existing peer channel (iOS channel rotation)
        assert!(write_bt_rfcomm_channel(&ch_path, "58:E2:8F:45:90:A9", 3).unwrap());
        assert_eq!(
            read_bt_rfcomm_channel(&ch_path, "58:E2:8F:45:90:A9"),
            Some(3)
        );

        // Remove absent -> false (no write); remove present -> true
        assert!(!remove_bt_rfcomm_channel(&ch_path, "AA:BB:CC:DD:EE:FF").unwrap());
        assert!(remove_bt_rfcomm_channel(&ch_path, "58:e2:8f:45:90:a9").unwrap());
        assert_eq!(read_bt_rfcomm_channel(&ch_path, "58:E2:8F:45:90:A9"), None);
        assert_eq!(
            read_bt_rfcomm_channel(&ch_path, "E4:53:41:B8:C2:05"),
            Some(7)
        );

        // Removing last entry unlinks the file cleanly
        assert!(remove_bt_rfcomm_channel(&ch_path, "e4:53:41:b8:c2:05").unwrap());
        assert!(!ch_path.exists());

        #[cfg(unix)]
        {
            let target = dir.join("sym-target.txt");
            fs::write(&target, "keep\n").unwrap();
            let sym = dir.join("sym-ch.txt");
            std::os::unix::fs::symlink(&target, &sym).unwrap();
            assert!(write_bt_rfcomm_channel(&sym, "58:E2:8F:45:90:A9", 1).is_err());
            assert_eq!(read_bt_rfcomm_channel(&sym, "58:E2:8F:45:90:A9"), None);
        }

        let _ = fs::remove_dir_all(&dir);
    }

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
        let non_ascii_32b = "é".repeat(16); // 32 UTF-8 bytes, 2 bytes per char
        assert_eq!(non_ascii_32b.len(), 32);
        assert!(
            parse_bluez_info_link_key(&format!("[LinkKey]\nKey={non_ascii_32b}\nType=4\n"), peer)
                .is_none()
        );
        // 32-byte UTF-8 where index 2 lands strictly INSIDE a 3-byte char ('€')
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

        let _ = fs::remove_dir_all(&dir);
    }
}
