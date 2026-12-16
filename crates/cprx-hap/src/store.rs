// SPDX-License-Identifier: GPL-3.0-or-later
//! Atomic persistent HAP identity and paired-controllers store supporting BOTH:
//! - Drop-in 151-byte binary `homekit.bin` (`docs/IPC_V1.md` §7.3)
//! - UTF-8 JSON `homekit.json` / `/tmp/cprxd-bench-keys.json` (`docs/WIRE_SPEC.md` §7.5)

use crate::HapError;
use ed25519_dalek::{SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use zeroize::{Zeroize, ZeroizeOnDrop};

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;

pub const KEY_FILE_VERSION: u32 = 1;
pub const DEFAULT_BENCH_KEYS_PATH: &str = "/tmp/cprxd-bench-keys.json";
pub const MAX_KEY_FILE_BYTES: usize = 64 * 1024;
pub const MAX_PAIRED_CONTROLLERS: usize = 32;

const PKCS8_V2_ED25519_LEN: u8 = 0x53; // 83 bytes
const PKCS8_V2_DER_PREFIX: [u8; 16] = [
    0x30, 0x51, 0x02, 0x01, 0x01, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];
const PKCS8_V2_DER_PUB_TAG: [u8; 3] = [0x81, 0x21, 0x00];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreFormat {
    Json,
    BinaryHomekitBin,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairedController {
    pub id: String,
    pub ltpk_hex: String,
}

#[derive(Serialize, Deserialize)]
struct KeyFileDisk {
    version: u32,
    device_id: String,
    ed25519_seed_hex: String,
    ed25519_public_hex: String,
    #[serde(default)]
    paired_controllers: Vec<PairedController>,
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
struct SecretSeed([u8; 32]);

/// Persistent HAP identity and paired iOS controllers with automatic secret zeroization.
pub struct PairingStore {
    path: PathBuf,
    format: StoreFormat,
    device_id: String,
    seed: SecretSeed,
    public_key: [u8; 32],
    controllers: Vec<(String, [u8; 32])>,
}

impl fmt::Debug for PairingStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PairingStore")
            .field("path", &self.path)
            .field("format", &self.format)
            .field("device_id", &self.device_id)
            .field("ed25519_seed", &"[REDACTED]")
            .field("ed25519_public_hex", &to_hex(&self.public_key))
            .field("paired_count", &self.controllers.len())
            .finish()
    }
}

fn default_format_for_path(path: &Path) -> StoreFormat {
    match path.extension().and_then(|e| e.to_str()) {
        Some("bin") => StoreFormat::BinaryHomekitBin,
        _ => StoreFormat::Json,
    }
}

impl PairingStore {
    /// Loads bench override (`/tmp/cprxd-bench-keys.json`) ONLY when fail-closed opt-in
    /// `CPRX_BENCH_KEYS=1` is set and the file exists; otherwise loads or initializes
    /// `primary_path` (auto-detecting JSON `'{'` vs binary `0x53`).
    pub fn load_with_bench_override(primary_path: &Path) -> Result<Self, HapError> {
        if std::env::var("CPRX_BENCH_KEYS").ok().as_deref() == Some("1") {
            let bench = Path::new(DEFAULT_BENCH_KEYS_PATH);
            if bench.is_file() {
                return Self::load_existing(bench);
            }
        }
        Self::load_or_init(primary_path)
    }

    pub fn load_or_init(path: &Path) -> Result<Self, HapError> {
        match fs::metadata(path) {
            Ok(_) => match Self::load_existing(path) {
                Ok(store) => Ok(store),
                Err(_) => {
                    let mut backup = path.as_os_str().to_os_string();
                    backup.push(".corrupt");
                    let _ = fs::rename(path, PathBuf::from(backup));
                    let store = Self::generate_fresh(path.to_path_buf())?;
                    store.save()?;
                    Ok(store)
                }
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let store = Self::generate_fresh(path.to_path_buf())?;
                store.save()?;
                Ok(store)
            }
            Err(e) => Err(HapError::Io(e)),
        }
    }

    /// Auto-detects format by peeking first byte: `'{'` -> JSON, `0x53` -> binary `homekit.bin`.
    pub fn load_existing(path: &Path) -> Result<Self, HapError> {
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
        let first_non_ws = raw.iter().copied().find(|b| !b.is_ascii_whitespace());
        let res = match first_non_ws {
            Some(b'{') => Self::parse_json(path, &raw),
            _ if raw.first() == Some(&PKCS8_V2_ED25519_LEN) => Self::parse_homekit_bin(path, &raw),
            _ => Err(HapError::InvalidFormat(
                "unrecognized pairing store header (expected '{' JSON or 0x53 homekit.bin)".into(),
            )),
        };
        raw.zeroize();
        res
    }

    fn parse_json(path: &Path, raw: &[u8]) -> Result<Self, HapError> {
        let text = std::str::from_utf8(raw)
            .map_err(|_| HapError::InvalidFormat("non-utf8 JSON key file".into()))?;
        let disk: KeyFileDisk = serde_json::from_str(text)
            .map_err(|e| HapError::InvalidFormat(format!("invalid key JSON: {e}")))?;
        if disk.version != KEY_FILE_VERSION {
            return Err(HapError::InvalidFormat(format!(
                "unsupported key file version {}",
                disk.version
            )));
        }
        if disk.device_id.trim().is_empty() || disk.device_id.len() > 64 {
            return Err(HapError::InvalidFormat("invalid device_id".into()));
        }
        let mut seed_bytes = from_hex_32(&disk.ed25519_seed_hex)?;
        let expected_pub = from_hex_32(&disk.ed25519_public_hex)?;
        let signing = SigningKey::from_bytes(&seed_bytes);
        let derived_pub = signing.verifying_key().to_bytes();
        if derived_pub != expected_pub {
            seed_bytes.zeroize();
            return Err(HapError::InvalidFormat(
                "ed25519_public_hex does not match ed25519_seed_hex".into(),
            ));
        }

        let mut controllers = Vec::new();
        for c in disk
            .paired_controllers
            .into_iter()
            .take(MAX_PAIRED_CONTROLLERS)
        {
            if c.id.is_empty() || c.id.len() > 128 {
                continue;
            }
            let pk = from_hex_32(&c.ltpk_hex)?;
            controllers.push((c.id, pk));
        }

        let secret = SecretSeed(seed_bytes);
        seed_bytes.zeroize();

        Ok(Self {
            path: path.to_path_buf(),
            format: StoreFormat::Json,
            device_id: disk.device_id,
            seed: secret,
            public_key: derived_pub,
            controllers,
        })
    }

    /// Parses exact `102 + 49 * N`-byte binary `homekit.bin` (`docs/IPC_V1.md` §7.3).
    fn parse_homekit_bin(path: &Path, raw: &[u8]) -> Result<Self, HapError> {
        if raw.len() < 102 {
            return Err(HapError::InvalidFormat(format!(
                "homekit.bin too short ({} < 102)",
                raw.len()
            )));
        }
        if raw[0] != PKCS8_V2_ED25519_LEN {
            return Err(HapError::InvalidFormat("bad pkcs8_len byte".into()));
        }
        if raw[1..17] != PKCS8_V2_DER_PREFIX || raw[49..52] != PKCS8_V2_DER_PUB_TAG {
            return Err(HapError::InvalidFormat(
                "invalid PKCS#8v2 Ed25519 DER structure".into(),
            ));
        }
        let mut seed_bytes: [u8; 32] = raw[17..49].try_into().unwrap();
        let stored_pub: [u8; 32] = raw[52..84].try_into().unwrap();
        let signing = SigningKey::from_bytes(&seed_bytes);
        let derived_pub = signing.verifying_key().to_bytes();
        if derived_pub != stored_pub {
            seed_bytes.zeroize();
            return Err(HapError::InvalidFormat(
                "homekit.bin Ed25519 public key mismatch".into(),
            ));
        }
        if raw[84] != 0x10 {
            seed_bytes.zeroize();
            return Err(HapError::InvalidFormat("bad acc_uuid_len byte".into()));
        }
        let acc_uuid: [u8; 16] = raw[85..101].try_into().unwrap();
        let device_id = format_uuid_bytes(&acc_uuid);

        let count = usize::from(raw[101]);
        if count > 127 {
            seed_bytes.zeroize();
            return Err(HapError::InvalidFormat(
                "unsupported multi-byte controller count".into(),
            ));
        }
        let expected_len = 102 + 49 * count;
        if raw.len() != expected_len {
            seed_bytes.zeroize();
            return Err(HapError::InvalidFormat(format!(
                "homekit.bin length mismatch: got {}, expected {expected_len} for {count} controllers",
                raw.len()
            )));
        }

        let mut controllers = Vec::with_capacity(count.min(MAX_PAIRED_CONTROLLERS));
        for i in 0..count {
            let off = 102 + 49 * i;
            if raw[off] != 0x10 {
                seed_bytes.zeroize();
                return Err(HapError::InvalidFormat("bad ctrl uuid_len byte".into()));
            }
            let cid_bytes: [u8; 16] = raw[off + 1..off + 17].try_into().unwrap();
            let ltpk: [u8; 32] = raw[off + 17..off + 49].try_into().unwrap();
            if controllers.len() < MAX_PAIRED_CONTROLLERS {
                controllers.push((format_uuid_bytes(&cid_bytes), ltpk));
            }
        }

        let secret = SecretSeed(seed_bytes);
        seed_bytes.zeroize();

        Ok(Self {
            path: path.to_path_buf(),
            format: StoreFormat::BinaryHomekitBin,
            device_id,
            seed: secret,
            public_key: derived_pub,
            controllers,
        })
    }

    pub fn generate_fresh(path: PathBuf) -> Result<Self, HapError> {
        let mut seed = [0u8; 32];
        getrandom::getrandom(&mut seed).map_err(|_| HapError::Crypto("CSPRNG seed failed"))?;
        let signing = SigningKey::from_bytes(&seed);
        let public_key = signing.verifying_key().to_bytes();
        let device_id = generate_uuid_v4()?;
        let format = default_format_for_path(&path);
        let secret = SecretSeed(seed);
        seed.zeroize();
        Ok(Self {
            path,
            format,
            device_id,
            seed: secret,
            public_key,
            controllers: Vec::new(),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn format(&self) -> StoreFormat {
        self.format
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
        self.save()
    }

    pub fn remove_controller(&mut self, id: &str) -> Result<bool, HapError> {
        let before = self.controllers.len();
        self.controllers
            .retain(|(cid, _)| !cid.eq_ignore_ascii_case(id));
        if self.controllers.len() != before {
            self.save()?;
            return Ok(true);
        }
        Ok(false)
    }

    pub fn clear_controllers(&mut self) -> Result<(), HapError> {
        self.controllers.clear();
        self.save()
    }

    /// Re-synchronizes in-memory pairing state with disk so an external `ClearAllPairings`
    /// (removing `homekit.bin` on disk) takes effect immediately without restarting `cprxd`
    /// and never resurrects deleted controllers on the next `upsert_controller`.
    pub fn sync_from_disk(&mut self) {
        if !self.path.exists() {
            self.controllers.clear();
            return;
        }
        if let Ok(disk) = Self::load_existing(&self.path) {
            self.format = disk.format;
            self.device_id = disk.device_id;
            self.seed = disk.seed;
            self.public_key = disk.public_key;
            self.controllers = disk.controllers;
        }
    }

    fn serialize_homekit_bin(&self) -> Result<Vec<u8>, HapError> {
        let acc_uuid = parse_uuid_bytes(&self.device_id)?;
        let mut valid_ctrls: Vec<([u8; 16], [u8; 32])> = Vec::with_capacity(self.controllers.len());
        for (id, pk) in &self.controllers {
            if let Ok(u) = parse_uuid_bytes(id) {
                valid_ctrls.push((u, *pk));
            }
        }
        let n = valid_ctrls.len().min(127);
        let mut out = Vec::with_capacity(102 + 49 * n);
        out.push(PKCS8_V2_ED25519_LEN);
        out.extend_from_slice(&PKCS8_V2_DER_PREFIX);
        out.extend_from_slice(&self.seed.0);
        out.extend_from_slice(&PKCS8_V2_DER_PUB_TAG);
        out.extend_from_slice(&self.public_key);
        out.push(0x10);
        out.extend_from_slice(&acc_uuid);
        out.push(n as u8);
        for (u, pk) in valid_ctrls.into_iter().take(n) {
            out.push(0x10);
            out.extend_from_slice(&u);
            out.extend_from_slice(&pk);
        }
        Ok(out)
    }

    /// Atomic durable persistence preserving format: serialize -> `.tmp` (`0600`) -> `fsync` -> `rename` -> dir `fsync`.
    pub fn save(&self) -> Result<(), HapError> {
        if let Some(parent) = self.path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }

        let mut payload: Vec<u8> = match self.format {
            StoreFormat::BinaryHomekitBin => self.serialize_homekit_bin()?,
            StoreFormat::Json => {
                let mut disk = KeyFileDisk {
                    version: KEY_FILE_VERSION,
                    device_id: self.device_id.clone(),
                    ed25519_seed_hex: to_hex(&self.seed.0),
                    ed25519_public_hex: to_hex(&self.public_key),
                    paired_controllers: self
                        .controllers
                        .iter()
                        .map(|(id, pk)| PairedController {
                            id: id.clone(),
                            ltpk_hex: to_hex(pk),
                        })
                        .collect(),
                };
                let encoded = serde_json::to_string_pretty(&disk)
                    .map_err(|e| HapError::InvalidFormat(format!("serialize key JSON: {e}")));
                disk.ed25519_seed_hex.zeroize();
                let mut s = encoded?;
                s.push('\n');
                s.into_bytes()
            }
        };

        let mut tmp_os = self.path.as_os_str().to_os_string();
        tmp_os.push(".tmp");
        let tmp_path = PathBuf::from(tmp_os);
        let _ = fs::remove_file(&tmp_path);

        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        let write_res = (|| -> std::io::Result<()> {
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
        Ok(())
    }
}

pub fn format_uuid_bytes(b: &[u8; 16]) -> String {
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0],
        b[1],
        b[2],
        b[3],
        b[4],
        b[5],
        b[6],
        b[7],
        b[8],
        b[9],
        b[10],
        b[11],
        b[12],
        b[13],
        b[14],
        b[15]
    )
}

pub fn parse_uuid_bytes(s: &str) -> Result<[u8; 16], HapError> {
    let hex: Vec<u8> = s.bytes().filter(|&b| b != b'-').collect();
    if hex.len() != 32 {
        return Err(HapError::InvalidFormat(format!("invalid UUID '{s}'")));
    }
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = (hex_nibble(hex[2 * i])? << 4) | hex_nibble(hex[2 * i + 1])?;
    }
    Ok(out)
}

pub fn generate_uuid_v4() -> Result<String, HapError> {
    let mut b = [0u8; 16];
    getrandom::getrandom(&mut b).map_err(|_| HapError::Crypto("CSPRNG uuid failed"))?;
    b[6] = (b[6] & 0x0F) | 0x40;
    b[8] = (b[8] & 0x3F) | 0x80;
    Ok(format_uuid_bytes(&b))
}

pub fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[usize::from(b >> 4)] as char);
        s.push(HEX[usize::from(b & 0x0F)] as char);
    }
    s
}

pub fn from_hex_32(hex: &str) -> Result<[u8; 32], HapError> {
    let b = hex.trim().as_bytes();
    if b.len() != 64 {
        return Err(HapError::InvalidFormat(format!(
            "expected 64 hex chars, got {}",
            b.len()
        )));
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = hex_nibble(b[2 * i])?;
        let lo = hex_nibble(b[2 * i + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(c: u8) -> Result<u8, HapError> {
    match c {
        b'0'..=b'9' => Ok(c - b'0'),
        b'a'..=b'f' => Ok(c - b'a' + 10),
        b'A'..=b'F' => Ok(c - b'A' + 10),
        _ => Err(HapError::InvalidFormat("non-hex character".into())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atomic_save_reload_corrupt_backup_and_debug_redaction() {
        let dir = std::env::temp_dir().join(format!("cprx-hap-store-json-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("homekit.json");

        let mut store = PairingStore::load_or_init(&path).unwrap();
        assert_eq!(store.format(), StoreFormat::Json);
        let id = store.device_id().to_string();
        let pk = store.public_key_bytes();

        let peer_sk = SigningKey::from_bytes(&[0x55; 32]);
        let peer_pk = peer_sk.verifying_key().to_bytes();
        store
            .upsert_controller("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee".into(), peer_pk)
            .unwrap();

        let dbg = format!("{store:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains(&to_hex(&store.seed.0)));

        let reloaded = PairingStore::load_or_init(&path).unwrap();
        assert_eq!(reloaded.device_id(), id);
        assert_eq!(reloaded.public_key_bytes(), pk);
        // Case-insensitive lookup works for uppercase iOS UUIDs too!
        assert!(
            reloaded
                .find_controller("AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE")
                .is_some()
        );

        // Corrupt file is backed up rather than silently clobbered.
        fs::write(&path, b"not-json").unwrap();
        let recovered = PairingStore::load_or_init(&path).unwrap();
        assert_ne!(recovered.device_id(), id);
        assert!(dir.join("homekit.json.corrupt").exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn exact_151_byte_binary_homekit_bin_roundtrip() {
        let dir = std::env::temp_dir().join(format!("cprx-hap-store-bin-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("homekit.bin");

        let mut store = PairingStore::load_or_init(&path).unwrap();
        assert_eq!(store.format(), StoreFormat::BinaryHomekitBin);
        assert_eq!(fs::read(&path).unwrap().len(), 102);

        let peer_sk = SigningKey::from_bytes(&[0x66; 32]);
        let peer_pk = peer_sk.verifying_key().to_bytes();
        store
            .upsert_controller("11223344-5566-4777-8888-99aabbccddee".into(), peer_pk)
            .unwrap();

        let raw = fs::read(&path).unwrap();
        assert_eq!(
            raw.len(),
            151,
            "1 controller homekit.bin MUST be exact 151 bytes"
        );
        assert_eq!(raw[0], 0x53);
        assert_eq!(&raw[1..17], &PKCS8_V2_DER_PREFIX);
        assert_eq!(&raw[49..52], &PKCS8_V2_DER_PUB_TAG);
        assert_eq!(raw[84], 0x10);
        assert_eq!(raw[101], 1);
        assert_eq!(raw[102], 0x10);
        assert_eq!(&raw[119..151], &peer_pk);

        let reloaded = PairingStore::load_existing(&path).unwrap();
        assert_eq!(reloaded.format(), StoreFormat::BinaryHomekitBin);
        assert_eq!(reloaded.device_id(), store.device_id());
        assert_eq!(reloaded.public_key_bytes(), store.public_key_bytes());
        assert!(
            reloaded
                .find_controller("11223344-5566-4777-8888-99AABBCCDDEE")
                .is_some()
        );

        // External ClearAllPairings removing homekit.bin on disk clears in-memory controllers
        fs::remove_file(&path).unwrap();
        store.sync_from_disk();
        assert_eq!(store.paired_count(), 0);
        assert!(
            store
                .find_controller("11223344-5566-4777-8888-99aabbccddee")
                .is_none()
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
