// SPDX-License-Identifier: GPL-3.0-or-later
//! Atomic `bt-controller-map.txt` sidecar mapping Bluetooth MACs to HAP controller IDs.
//!
//! Stored alongside `homekit.bin` (`0600`, `O_NOFOLLOW`, atomic `.tmp` + `fsync` + `rename` +
//! dir `fsync`) so `homekit.bin`'s binary layout (`102 + 49 * N` bytes) stays 100% untouched
//! while `ForgetDevice { bt_mac: Some(_), controller_id: None }` can deterministically prune the
//! forgotten phone's HAP pairing key.

use cprx_iap2::bt_cache::{format_mac, parse_mac};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;

const MAX_MAP_ENTRIES: usize = 16;

/// Derives `bt-controller-map.txt` in the same directory as `homekit_path`.
pub fn map_path_for_homekit(homekit_path: &Path) -> PathBuf {
    homekit_path.with_file_name("bt-controller-map.txt")
}

fn is_valid_controller_id(cid: &str) -> bool {
    !cid.is_empty() && cid.len() <= 128 && cid.bytes().all(|b| b.is_ascii_graphic())
}

fn normalize_mac(mac: &str) -> Option<String> {
    parse_mac(mac).map(|b| format_mac(&b))
}

fn fsync_parent_dir(path: &Path) {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
        && let Ok(dir) = File::open(parent)
    {
        let _ = dir.sync_all();
    }
}

fn refuse_symlink(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("refusing to follow symlink {}", path.display()),
        )),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BtControllerMap {
    /// Sorted `(UPPERCASE_BT_MAC, controller_id)` 1:1 entries.
    entries: Vec<(String, String)>,
}

impl BtControllerMap {
    /// Loads `bt-controller-map.txt` from disk (returns empty if not found; refuses symlinks).
    pub fn load(path: &Path) -> io::Result<Self> {
        refuse_symlink(path)?;
        let raw = match fs::read_to_string(path) {
            Ok(s) => s,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => return Err(e),
        };
        let mut map = Self::default();
        for line in raw.lines() {
            let mut parts = line.split_whitespace();
            let (Some(mac), Some(cid), None) = (parts.next(), parts.next(), parts.next()) else {
                continue;
            };
            let _ = map.upsert(mac, cid);
        }
        Ok(map)
    }

    pub fn lookup_by_mac(&self, bt_mac: &str) -> Option<String> {
        let norm = normalize_mac(bt_mac)?;
        self.entries
            .iter()
            .find(|(m, _)| *m == norm)
            .map(|(_, cid)| cid.clone())
    }

    pub fn lookup_mac_for_controller(&self, controller_id: &str) -> Option<String> {
        self.entries
            .iter()
            .find(|(_, cid)| cid.eq_ignore_ascii_case(controller_id))
            .map(|(m, _)| m.clone())
    }

    /// Inserts or updates a 1:1 `(bt_mac, controller_id)` mapping. Returns `true` iff changed.
    pub fn upsert(&mut self, bt_mac: &str, controller_id: &str) -> bool {
        let Some(norm_mac) = normalize_mac(bt_mac) else {
            return false;
        };
        let cid = controller_id.trim();
        if !is_valid_controller_id(cid) {
            return false;
        }
        if self
            .entries
            .iter()
            .any(|(m, c)| *m == norm_mac && c.eq_ignore_ascii_case(cid))
        {
            return false;
        }
        self.entries
            .retain(|(m, c)| *m != norm_mac && !c.eq_ignore_ascii_case(cid));
        if self.entries.len() >= MAX_MAP_ENTRIES {
            self.entries.remove(0);
        }
        self.entries.push((norm_mac, cid.to_string()));
        self.entries.sort_by(|a, b| a.0.cmp(&b.0));
        true
    }

    /// Removes any entry matching `bt_mac` and/or `controller_id`. Returns `true` iff changed.
    pub fn remove_by_mac_or_controller(
        &mut self,
        bt_mac: Option<&str>,
        controller_id: Option<&str>,
    ) -> bool {
        let norm_mac = bt_mac.and_then(normalize_mac);
        let before = self.entries.len();
        self.entries.retain(|(m, c)| {
            let mac_match = norm_mac.as_deref() == Some(m.as_str());
            let cid_match = controller_id.is_some_and(|id| c.eq_ignore_ascii_case(id));
            !(mac_match || cid_match)
        });
        self.entries.len() != before
    }

    /// Atomically persists the map with mode `0600` (or removes the file when empty).
    pub fn save_atomic(&self, path: &Path) -> io::Result<()> {
        refuse_symlink(path)?;
        if self.entries.is_empty() {
            return Self::clear(path);
        }
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let mut tmp = path.as_os_str().to_os_string();
        tmp.push(".tmp");
        let tmp_path = PathBuf::from(tmp);
        refuse_symlink(&tmp_path)?;

        let mut body = String::new();
        for (mac, cid) in &self.entries {
            body.push_str(mac);
            body.push(' ');
            body.push_str(cid);
            body.push('\n');
        }

        let mut opts = OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            opts.mode(0o600);
            opts.custom_flags(libc::O_NOFOLLOW);
        }
        let mut f = opts.open(&tmp_path)?;
        f.write_all(body.as_bytes())?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp_path, path)?;
        fsync_parent_dir(path);
        Ok(())
    }

    /// Removes `bt-controller-map.txt` (ignoring `NotFound`, refusing symlinks).
    pub fn clear(path: &Path) -> io::Result<()> {
        refuse_symlink(path)?;
        match fs::remove_file(path) {
            Ok(()) => {
                fsync_parent_dir(path);
                Ok(())
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn bt_controller_map_roundtrip_1to1_upsert_remove_and_symlink_refusal() {
        let dir = std::env::temp_dir().join(format!(
            "cprxd-bt-map-test-{}-{}",
            std::process::id(),
            crate::log::mono_us()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = map_path_for_homekit(&dir.join("homekit.bin"));
        assert_eq!(path, dir.join("bt-controller-map.txt"));

        // Missing file loads cleanly as empty
        let mut map = BtControllerMap::load(&path).unwrap();
        assert_eq!(map.lookup_by_mac("aa:bb:cc:dd:ee:01"), None);

        // Upsert normalizes MAC and enforces 1:1 mapping
        assert!(map.upsert("aa:bb:cc:dd:ee:01", "11111111-1111-4111-8111-111111111111"));
        assert!(!map.upsert("AA:BB:CC:DD:EE:01", "11111111-1111-4111-8111-111111111111"));
        assert!(map.upsert("aa:bb:cc:dd:ee:02", "22222222-2222-4222-8222-222222222222"));
        assert!(!map.upsert("not-a-mac", "33333333-3333-4333-8333-333333333333"));
        assert!(!map.upsert("aa:bb:cc:dd:ee:03", "bad id with space"));
        map.save_atomic(&path).unwrap();

        let mode = fs::symlink_metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        let mut reloaded = BtControllerMap::load(&path).unwrap();
        assert_eq!(
            reloaded.lookup_by_mac("AA:BB:CC:DD:EE:01").as_deref(),
            Some("11111111-1111-4111-8111-111111111111")
        );
        assert_eq!(
            reloaded
                .lookup_mac_for_controller("22222222-2222-4222-8222-222222222222")
                .as_deref(),
            Some("AA:BB:CC:DD:EE:02")
        );

        // Removing all entries unlinks the file cleanly
        assert!(reloaded.remove_by_mac_or_controller(Some("aa:bb:cc:dd:ee:01"), None));
        assert!(
            reloaded
                .remove_by_mac_or_controller(None, Some("22222222-2222-4222-8222-222222222222"))
        );
        reloaded.save_atomic(&path).unwrap();
        assert!(!path.exists());

        // Symlink refusal
        let target = dir.join("decoy.txt");
        fs::write(&target, b"untouched").unwrap();
        std::os::unix::fs::symlink(&target, &path).unwrap();
        assert!(BtControllerMap::load(&path).is_err());
        assert!(reloaded.save_atomic(&path).is_err());
        assert_eq!(fs::read(&target).unwrap(), b"untouched");

        let _ = fs::remove_dir_all(&dir);
    }
}
