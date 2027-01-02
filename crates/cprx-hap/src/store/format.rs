// SPDX-License-Identifier: GPL-3.0-or-later
//! Serialization, parsing, UUID, Bluetooth MAC, and hex helpers for unified JSON v1 `PairingStore`.

use super::{
    BtPeerRecord, KEY_FILE_VERSION, MAX_PAIRED_CONTROLLERS, MAX_RFCOMM_CHANNEL, MIN_RFCOMM_CHANNEL,
    PairedController, SecretSeed,
};
use crate::HapError;
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

#[derive(Serialize, Deserialize)]
struct KeyFileDisk {
    version: u32,
    device_id: String,
    ed25519_seed_hex: String,
    ed25519_public_hex: String,
    #[serde(default)]
    paired_controllers: Vec<PairedController>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_bt_mac: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    bt_peers: Vec<BtPeerRecord>,
}

pub(super) struct ParsedStoreData {
    pub device_id: String,
    pub seed: SecretSeed,
    pub public_key: [u8; 32],
    pub controllers: Vec<(String, [u8; 32])>,
    pub last_bt_mac: Option<String>,
    pub bt_peers: Vec<BtPeerRecord>,
}

pub fn is_valid_controller_id(cid: &str) -> bool {
    !cid.is_empty() && cid.len() <= 128 && cid.bytes().all(|b| b.is_ascii_graphic())
}

/// Validates and normalizes `"aa:bb:cc:dd:ee:ff"` into canonical uppercase `"AA:BB:CC:DD:EE:FF"`.
pub fn normalize_bt_mac(s: &str) -> Option<String> {
    let trimmed = s.trim();
    let mut bytes = [0u8; 6];
    let mut count = 0usize;
    for part in trimmed.split(':') {
        if count >= 6 || part.len() != 2 {
            return None;
        }
        bytes[count] = u8::from_str_radix(part, 16).ok()?;
        count += 1;
    }
    if count != 6 {
        return None;
    }
    Some(format!(
        "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]
    ))
}

fn sanitize_bt_peers(
    raw_peers: Vec<BtPeerRecord>,
    controllers: &[(String, [u8; 32])],
) -> Vec<BtPeerRecord> {
    let mut peers: Vec<BtPeerRecord> = Vec::new();
    for raw in raw_peers {
        let Some(bt_mac) = normalize_bt_mac(&raw.bt_mac) else {
            continue;
        };
        let controller_id = raw
            .controller_id
            .as_deref()
            .map(str::trim)
            .filter(|cid| {
                is_valid_controller_id(cid)
                    && controllers
                        .iter()
                        .any(|(paired, _)| paired.eq_ignore_ascii_case(cid))
            })
            .map(ToOwned::to_owned);
        let mut bt_mac_verified = controller_id.is_some() && raw.bt_mac_verified;
        let rfcomm_channel = raw
            .rfcomm_channel
            .filter(|ch| (MIN_RFCOMM_CHANNEL..=MAX_RFCOMM_CHANNEL).contains(ch));
        let last_used_seq = raw.last_used_seq;
        if controller_id.is_none() && rfcomm_channel.is_none() && last_used_seq.is_none() {
            continue;
        }
        let mut effective_cid = controller_id;
        if let Some(ref cid) = effective_cid {
            let target_mac_already_verified = peers
                .iter()
                .any(|existing| existing.bt_mac == bt_mac && existing.bt_mac_verified);
            let cid_already_verified_elsewhere = peers.iter().any(|existing| {
                existing.bt_mac != bt_mac
                    && existing.bt_mac_verified
                    && existing
                        .controller_id
                        .as_deref()
                        .is_some_and(|c| c.eq_ignore_ascii_case(cid))
            });
            if !bt_mac_verified && (target_mac_already_verified || cid_already_verified_elsewhere) {
                effective_cid = None;
                bt_mac_verified = false;
            } else {
                for existing in &mut peers {
                    if existing
                        .controller_id
                        .as_deref()
                        .is_some_and(|c| c.eq_ignore_ascii_case(cid))
                    {
                        existing.controller_id = None;
                        existing.bt_mac_verified = false;
                    }
                }
            }
        }
        if let Some(existing) = peers.iter_mut().find(|p| p.bt_mac == bt_mac) {
            if effective_cid.is_some() && !(existing.bt_mac_verified && !bt_mac_verified) {
                existing.controller_id = effective_cid;
                existing.bt_mac_verified = bt_mac_verified;
            }
            if rfcomm_channel.is_some() {
                existing.rfcomm_channel = rfcomm_channel;
            }
            if let Some(seq) = last_used_seq {
                existing.last_used_seq = Some(existing.last_used_seq.map_or(seq, |v| v.max(seq)));
            }
        } else if peers.len() < MAX_PAIRED_CONTROLLERS {
            peers.push(BtPeerRecord {
                bt_mac,
                controller_id: effective_cid,
                bt_mac_verified,
                rfcomm_channel,
                last_used_seq,
            });
        }
    }
    peers.retain(|p| {
        p.controller_id.is_some() || p.rfcomm_channel.is_some() || p.last_used_seq.is_some()
    });
    peers.sort_by(|a, b| a.bt_mac.cmp(&b.bt_mac));
    peers
}

pub(super) fn parse_json(raw: &[u8]) -> Result<ParsedStoreData, HapError> {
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

    let last_bt_mac = disk.last_bt_mac.as_deref().and_then(normalize_bt_mac);
    let bt_peers = sanitize_bt_peers(disk.bt_peers, &controllers);

    let secret = SecretSeed(seed_bytes);
    seed_bytes.zeroize();

    Ok(ParsedStoreData {
        device_id: disk.device_id,
        seed: secret,
        public_key: derived_pub,
        controllers,
        last_bt_mac,
        bt_peers,
    })
}

pub(super) fn serialize_json(
    device_id: &str,
    seed: &[u8; 32],
    public_key: &[u8; 32],
    controllers: &[(String, [u8; 32])],
    last_bt_mac: Option<&str>,
    bt_peers: &[BtPeerRecord],
) -> Result<Vec<u8>, HapError> {
    let mut disk = KeyFileDisk {
        version: KEY_FILE_VERSION,
        device_id: device_id.to_string(),
        ed25519_seed_hex: to_hex(seed),
        ed25519_public_hex: to_hex(public_key),
        paired_controllers: controllers
            .iter()
            .map(|(id, pk)| PairedController {
                id: id.clone(),
                ltpk_hex: to_hex(pk),
            })
            .collect(),
        last_bt_mac: last_bt_mac.map(ToOwned::to_owned),
        bt_peers: bt_peers.to_vec(),
    };
    let encoded = serde_json::to_string_pretty(&disk)
        .map_err(|e| HapError::InvalidFormat(format!("serialize key JSON: {e}")));
    disk.ed25519_seed_hex.zeroize();
    let mut s = encoded?;
    s.push('\n');
    Ok(s.into_bytes())
}

fn format_uuid_bytes(b: &[u8; 16]) -> String {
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

pub(super) fn generate_uuid_v4() -> Result<String, HapError> {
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

fn from_hex_32(hex: &str) -> Result<[u8; 32], HapError> {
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

pub(super) fn sha256_bytes(raw: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(raw);
    hasher.finalize().into()
}
