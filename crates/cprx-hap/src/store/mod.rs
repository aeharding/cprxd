// SPDX-License-Identifier: GPL-3.0-or-later
//! Atomic persistent JSON v1 HAP identity, paired-controllers, and Bluetooth peer metadata store.

mod forget;
mod format;
#[cfg(test)]
mod identity_tests;
mod peers;
#[cfg(test)]
mod tests;

pub use forget::{ForgetMatchSource, ForgetPeerOutcome};
pub use format::{is_valid_controller_id, normalize_bt_mac, to_hex};
pub use peers::{
    AuthoritativeBtProof, BindControllerMacOutcome, BtPeerRecord, ReconcileControllerMacOutcome,
};

use crate::HapError;
use ed25519_dalek::{SigningKey, VerifyingKey};
use format::{ParsedStoreData, generate_uuid_v4, parse_json, serialize_json, sha256_bytes};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use zeroize::{Zeroize, ZeroizeOnDrop};

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;

pub const KEY_FILE_VERSION: u32 = 1;
pub const MAX_KEY_FILE_BYTES: usize = 64 * 1024;
pub const MAX_PAIRED_CONTROLLERS: usize = 32;
pub const MIN_RFCOMM_CHANNEL: u8 = 1;
pub const MAX_RFCOMM_CHANNEL: u8 = 30;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairedController {
    pub id: String,
    pub ltpk_hex: String,
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub(super) struct SecretSeed(pub(super) [u8; 32]);

/// Persistent unified JSON v1 HAP identity, paired iOS controllers, and Bluetooth peer metadata
/// with automatic secret zeroization and single-file atomic persistence.
pub struct PairingStore {
    path: PathBuf,
    device_id: String,
    pub(super) seed: SecretSeed,
    public_key: [u8; 32],
    controllers: Vec<(String, [u8; 32])>,
    last_bt_mac: Option<String>,
    bt_peers: Vec<BtPeerRecord>,
    dirty: bool,
    last_disk_sha256: Option<[u8; 32]>,
}

impl fmt::Debug for PairingStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PairingStore")
            .field("path", &self.path)
            .field("device_id", &self.device_id)
            .field("ed25519_seed", &"[REDACTED]")
            .field("ed25519_public_hex", &to_hex(&self.public_key))
            .field("paired_count", &self.controllers.len())
            .field("bt_peer_count", &self.bt_peers.len())
            .field("has_last_bt_mac", &self.last_bt_mac.is_some())
            .finish()
    }
}

fn refuse_non_regular_if_present(path: &Path) -> io::Result<()> {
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

fn read_store_bytes(path: &Path) -> Result<Vec<u8>, HapError> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW);
    let file = opts.open(path)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(HapError::InvalidFormat(
            "key file is not a regular file".into(),
        ));
    }
    if meta.len() > MAX_KEY_FILE_BYTES as u64 {
        return Err(HapError::InvalidFormat("key file exceeds 64 KiB".into()));
    }
    let mut raw = Vec::with_capacity((meta.len() as usize).min(MAX_KEY_FILE_BYTES));
    file.take((MAX_KEY_FILE_BYTES as u64) + 1)
        .read_to_end(&mut raw)?;
    if raw.len() > MAX_KEY_FILE_BYTES {
        raw.zeroize();
        return Err(HapError::InvalidFormat("key file exceeds 64 KiB".into()));
    }
    Ok(raw)
}

/// Returns `true` iff `err` is an `EROFS` read-only filesystem error.
pub fn is_read_only_fs_error(err: &HapError) -> bool {
    #[cfg(unix)]
    {
        matches!(err, HapError::Io(e) if e.raw_os_error() == Some(libc::EROFS))
    }
    #[cfg(not(unix))]
    {
        let _ = err;
        false
    }
}

impl PairingStore {
    fn from_parsed(path: &Path, parsed: ParsedStoreData, disk_sha256: [u8; 32]) -> Self {
        Self {
            path: path.to_path_buf(),
            device_id: parsed.device_id,
            seed: parsed.seed,
            public_key: parsed.public_key,
            controllers: parsed.controllers,
            last_bt_mac: parsed.last_bt_mac,
            bt_peers: parsed.bt_peers,
            dirty: false,
            last_disk_sha256: Some(disk_sha256),
        }
    }

    pub fn load_or_init(path: &Path) -> Result<Self, HapError> {
        match fs::symlink_metadata(path) {
            Ok(meta) if meta.file_type().is_symlink() => Err(HapError::InvalidFormat(
                "refusing to follow symlink key file".into(),
            )),
            Ok(_) => match Self::load_existing(path) {
                Ok(store) => Ok(store),
                Err(_) => {
                    let mut backup = path.as_os_str().to_os_string();
                    backup.push(".corrupt");
                    let _ = fs::rename(path, PathBuf::from(backup));
                    let mut store = Self::generate_fresh(path.to_path_buf())?;
                    store.last_disk_sha256 = Some(store.save_returning_sha256()?);
                    Ok(store)
                }
            },
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let mut store = Self::generate_fresh(path.to_path_buf())?;
                store.last_disk_sha256 = Some(store.save_returning_sha256()?);
                Ok(store)
            }
            Err(e) => Err(HapError::Io(e)),
        }
    }

    /// Loads an existing unified JSON v1 pairing store (regardless of filename extension).
    pub fn load_existing(path: &Path) -> Result<Self, HapError> {
        let mut raw = read_store_bytes(path)?;
        let disk_sha256 = sha256_bytes(&raw);
        let parsed = parse_json(&raw);
        raw.zeroize();
        parsed.map(|data| Self::from_parsed(path, data, disk_sha256))
    }

    pub fn generate_fresh(path: PathBuf) -> Result<Self, HapError> {
        let mut seed = [0u8; 32];
        getrandom::getrandom(&mut seed).map_err(|_| HapError::Crypto("CSPRNG seed failed"))?;
        let signing = SigningKey::from_bytes(&seed);
        let public_key = signing.verifying_key().to_bytes();
        let device_id = generate_uuid_v4()?;
        let secret = SecretSeed(seed);
        seed.zeroize();
        Ok(Self {
            path,
            device_id,
            seed: secret,
            public_key,
            controllers: Vec::new(),
            last_bt_mac: None,
            bt_peers: Vec::new(),
            dirty: false,
            last_disk_sha256: None,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn device_id(&self) -> &str {
        &self.device_id
    }

    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.public_key
    }

    pub fn public_key_hex(&self) -> String {
        to_hex(&self.public_key)
    }

    pub fn signing_key(&self) -> SigningKey {
        SigningKey::from_bytes(&self.seed.0)
    }

    pub fn paired_count(&self) -> usize {
        self.controllers.len()
    }

    pub fn has_pending_flush(&self) -> bool {
        self.dirty
    }

    /// Returns all paired controller IDs currently in the store.
    pub fn controller_ids(&self) -> Vec<String> {
        self.controllers
            .iter()
            .map(|(cid, _)| cid.clone())
            .collect()
    }

    /// Returns the sole paired controller ID when exactly one controller is stored.
    pub fn single_controller_id(&self) -> Option<&str> {
        if self.controllers.len() == 1 {
            Some(self.controllers[0].0.as_str())
        } else {
            None
        }
    }

    /// Case-insensitive controller ID lookup (iOS may send uppercase or lowercase RFC 4122 UUIDs).
    pub fn find_controller(&self, id: &str) -> Option<VerifyingKey> {
        let (_, pk) = self
            .controllers
            .iter()
            .find(|(cid, _)| cid.eq_ignore_ascii_case(id))?;
        VerifyingKey::from_bytes(pk).ok()
    }

    pub fn upsert_controller(&mut self, id: String, ltpk: [u8; 32]) -> Result<(), HapError> {
        VerifyingKey::from_bytes(&ltpk).map_err(|_| HapError::Crypto("invalid Ed25519 LTPK"))?;
        if let Some((_, existing)) = self
            .controllers
            .iter_mut()
            .find(|(cid, _)| cid.eq_ignore_ascii_case(&id))
        {
            *existing = ltpk;
        } else {
            if self.controllers.len() >= MAX_PAIRED_CONTROLLERS {
                self.controllers.remove(0);
            }
            self.controllers.push((id, ltpk));
        }
        self.save_and_finalize()
    }

    pub fn remove_controller(&mut self, id: &str) -> Result<bool, HapError> {
        let before = self.controllers.len();
        self.controllers
            .retain(|(cid, _)| !cid.eq_ignore_ascii_case(id));
        if self.controllers.len() != before {
            self.clear_peer_controller_binding(id);
            self.save_and_finalize()?;
            return Ok(true);
        }
        Ok(false)
    }

    #[cfg(test)]
    pub(crate) fn clear_controllers(&mut self) -> Result<(), HapError> {
        self.controllers.clear();
        self.clear_all_peer_controller_bindings();
        self.save_and_finalize()
    }

    /// Re-synchronizes in-memory pairing state with disk so an external `ClearAllPairings`
    /// (removing the store file on disk) or external file edit takes effect immediately without
    /// restarting `cprxd` and never resurrects externally deleted controllers.
    ///
    /// Skips reloading whenever on-disk raw bytes still match our last loaded/saved SHA-256
    /// fingerprint, preserving unflushed early-boot `EROFS` mutations (`dirty`).
    pub fn sync_from_disk(&mut self) {
        let mut raw = match read_store_bytes(&self.path) {
            Ok(bytes) => bytes,
            Err(HapError::Io(e)) if e.kind() == io::ErrorKind::NotFound => {
                if self.last_disk_sha256.is_some() || !self.dirty {
                    self.controllers.clear();
                    self.bt_peers.clear();
                    self.last_bt_mac = None;
                    self.dirty = false;
                    self.last_disk_sha256 = None;
                }
                return;
            }
            Err(_) => return,
        };
        let disk_sha256 = sha256_bytes(&raw);
        if self.last_disk_sha256 == Some(disk_sha256) {
            raw.zeroize();
            return;
        }
        let parsed = parse_json(&raw);
        raw.zeroize();
        if let Ok(disk) = parsed {
            self.device_id = disk.device_id;
            self.seed = disk.seed;
            self.public_key = disk.public_key;
            self.controllers = disk.controllers;
            self.last_bt_mac = disk.last_bt_mac;
            self.bt_peers = disk.bt_peers;
            self.dirty = false;
            self.last_disk_sha256 = Some(disk_sha256);
        }
    }

    /// Flushes deferred read-only early-boot mutations once storage becomes writable.
    /// Returns `Ok(false)` with zero disk I/O when nothing is pending.
    pub fn try_flush_pending(&mut self) -> Result<bool, HapError> {
        if !self.dirty {
            return Ok(false);
        }
        self.save_and_finalize()?;
        Ok(true)
    }

    pub(super) fn save_and_finalize(&mut self) -> Result<(), HapError> {
        let saved_sha256 = match self.save_returning_sha256() {
            Ok(hash) => hash,
            Err(e) => {
                self.dirty = true;
                return Err(e);
            }
        };
        self.last_disk_sha256 = Some(saved_sha256);
        self.dirty = false;
        Ok(())
    }

    fn save_returning_sha256(&self) -> Result<[u8; 32], HapError> {
        refuse_non_regular_if_present(&self.path)?;
        if let Some(parent) = self.path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }

        let mut payload = serialize_json(
            &self.device_id,
            &self.seed.0,
            &self.public_key,
            &self.controllers,
            self.last_bt_mac.as_deref(),
            &self.bt_peers,
        )?;
        let payload_sha256 = sha256_bytes(&payload);

        let mut tmp_os = self.path.as_os_str().to_os_string();
        tmp_os.push(".tmp");
        let tmp_path = PathBuf::from(tmp_os);
        refuse_non_regular_if_present(&tmp_path)?;
        let _ = fs::remove_file(&tmp_path);

        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        let write_res = (|| -> io::Result<()> {
            let mut f = opts.open(&tmp_path)?;
            f.write_all(&payload)?;
            f.sync_all()?;
            Ok(())
        })();
        payload.zeroize();
        if let Err(e) = write_res {
            let _ = fs::remove_file(&tmp_path);
            return Err(HapError::Io(e));
        }

        fs::rename(&tmp_path, &self.path)?;
        if let Some(parent) = self.path.parent()
            && !parent.as_os_str().is_empty()
            && let Ok(dir) = fs::File::open(parent)
        {
            let _ = dir.sync_all();
        }
        Ok(payload_sha256)
    }
}
