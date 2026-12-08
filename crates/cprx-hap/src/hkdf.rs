// SPDX-License-Identifier: GPL-3.0-or-later
//! HKDF-SHA-512 session and media stream key derivations (`docs/WIRE_SPEC.md` §6.4 & Vector 5).

use hkdf::Hkdf;
use sha2::Sha512;
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct ChannelKeys {
    /// Key used by the accessory (server) to decrypt incoming packets from iPhone.
    pub server_read_key: [u8; 32],
    /// Key used by the accessory (server) to encrypt outgoing packets to iPhone.
    pub server_write_key: [u8; 32],
}

pub fn hkdf_sha512_32(ikm: &[u8], salt: &[u8], info: &[u8]) -> [u8; 32] {
    let hk = Hkdf::<Sha512>::new(Some(salt), ikm);
    let mut okm = [0u8; 32];
    hk.expand(info, &mut okm)
        .expect("32 bytes is always valid for HKDF-SHA-512");
    okm
}

/// Derives RTSP Control TCP keys from Pair-Verify `shared_secret` (Controller perspective swap).
pub fn derive_control_keys(shared_secret: &[u8; 32]) -> ChannelKeys {
    ChannelKeys {
        server_read_key: hkdf_sha512_32(
            shared_secret,
            b"Control-Salt",
            b"Control-Write-Encryption-Key",
        ),
        server_write_key: hkdf_sha512_32(
            shared_secret,
            b"Control-Salt",
            b"Control-Read-Encryption-Key",
        ),
    }
}

/// Derives Reverse Event TCP keys from Pair-Verify `shared_secret`.
///
/// On the Reverse Event TCP channel the iPhone is the HTTP server and the accessory is the HTTP
/// client, so Apple names `Events-*` from the accessory's perspective:
/// - `server_write_key` (Accessory → iPhone `POST /command`): `"Events-Write-Encryption-Key"`
/// - `server_read_key`  (iPhone → Accessory `200 OK`):        `"Events-Read-Encryption-Key"`
pub fn derive_event_keys(shared_secret: &[u8; 32]) -> ChannelKeys {
    ChannelKeys {
        server_read_key: hkdf_sha512_32(
            shared_secret,
            b"Events-Salt",
            b"Events-Read-Encryption-Key",
        ),
        server_write_key: hkdf_sha512_32(
            shared_secret,
            b"Events-Salt",
            b"Events-Write-Encryption-Key",
        ),
    }
}

/// Derives Screen / RTP Audio `DataStream` keys for a given `stream_connection_id`.
///
/// - `server_read_key` = `DataStream-Output-Encryption-Key` (iPhone -> Accessory)
/// - `server_write_key` = `DataStream-Input-Encryption-Key` (Accessory -> iPhone mic)
pub fn derive_data_stream_keys(
    shared_secret: &[u8; 32],
    stream_connection_id: u64,
) -> ChannelKeys {
    let salt = format!("DataStream-Salt{stream_connection_id}");
    ChannelKeys {
        server_read_key: hkdf_sha512_32(
            shared_secret,
            salt.as_bytes(),
            b"DataStream-Output-Encryption-Key",
        ),
        server_write_key: hkdf_sha512_32(
            shared_secret,
            salt.as_bytes(),
            b"DataStream-Input-Encryption-Key",
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::to_hex;

    #[test]
    fn vector_5_exact_hkdf_sha512_derivations() {
        let shared = [0x42u8; 32];
        let ctrl = derive_control_keys(&shared);
        assert_eq!(
            to_hex(&ctrl.server_read_key),
            "f8ecb70d25a656211a68a7988f2681b819d4e0577ce9963c6639a1bb33184354"
        );
        assert_eq!(
            to_hex(&ctrl.server_write_key),
            "6e179f6289903e7e8cfa9e2361e10c69995fa26aae217d9427c916a6b3a1d216"
        );

        let ds = derive_data_stream_keys(&shared, 12345);
        assert_eq!(
            to_hex(&ds.server_read_key),
            "3cf81908b0f131f9e19254d99db0599dff2d77dd6b4b2e492d96b4041a48083c"
        );
        assert_eq!(
            to_hex(&ds.server_write_key),
            "c814abe62e02d92adf4719ea7d61cdfa1f0a13f3d41f37ad894c7c0ef983db70"
        );
    }
}
