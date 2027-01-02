// SPDX-License-Identifier: GPL-3.0-or-later
//! Optional legacy `POST /auth-setup` (MFi-SAP v1) handler (`docs/WIRE_SPEC.md` §6.3).

use crate::HapError;
use aes::Aes128;
use cprx_mfi::MfiProvider;
use ctr::cipher::{KeyIvInit, StreamCipher};
use sha1::{Digest as Sha1Digest, Sha1};
use sha2::Sha256;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroize;

type Aes128Ctr = ctr::Ctr128BE<Aes128>;

/// Handles a 33-byte `POST /auth-setup` body `[version: u8][client_x25519_pub: 32 B]`.
pub fn handle_auth_setup(body: &[u8], mfi: &dyn MfiProvider) -> Result<Vec<u8>, HapError> {
    if body.len() != 33 {
        return Err(HapError::InvalidFormat(format!(
            "auth-setup expected 33 bytes, got {}",
            body.len()
        )));
    }
    let client_pub_bytes: [u8; 32] = body[1..33]
        .try_into()
        .map_err(|_| HapError::InvalidFormat("auth-setup client key slice mismatch".into()))?;
    let mut priv_bytes = [0u8; 32];
    getrandom::getrandom(&mut priv_bytes).map_err(|_| HapError::Crypto("CSPRNG failed"))?;
    let server_priv = StaticSecret::from(priv_bytes);
    priv_bytes.zeroize();

    let server_pub = PublicKey::from(&server_priv).to_bytes();
    let shared = server_priv.diffie_hellman(&PublicKey::from(client_pub_bytes));
    let mut shared_bytes = *shared.as_bytes();
    if shared_bytes.iter().all(|&b| b == 0) {
        return Err(HapError::Authentication);
    }

    let mut key_h = Sha1::new();
    key_h.update(b"AES-KEY");
    key_h.update(shared_bytes);
    let key_d = key_h.finalize();

    let mut iv_h = Sha1::new();
    iv_h.update(b"AES-IV");
    iv_h.update(shared_bytes);
    let iv_d = iv_h.finalize();
    shared_bytes.zeroize();

    let info = mfi.chip_info()?;
    let challenge: Vec<u8> = if info.proto_major >= 3 {
        let mut h = Sha256::new();
        h.update(server_pub);
        h.update(client_pub_bytes);
        h.finalize().to_vec()
    } else {
        let mut h = Sha1::new();
        h.update(server_pub);
        h.update(client_pub_bytes);
        h.finalize().to_vec()
    };

    let mut sig = mfi.sign_challenge(&challenge)?;
    let mut cipher = Aes128Ctr::new_from_slices(&key_d[..16], &iv_d[..16])
        .map_err(|_| HapError::Crypto("AES-128-CTR init failed"))?;
    cipher.apply_keystream(&mut sig);

    let cert = mfi.certificate_der()?;
    let mut out = Vec::with_capacity(32 + 4 + cert.len() + 4 + sig.len());
    out.extend_from_slice(&server_pub);
    out.extend_from_slice(&(cert.len() as u32).to_be_bytes());
    out.extend_from_slice(cert);
    out.extend_from_slice(&(sig.len() as u32).to_be_bytes());
    out.extend_from_slice(&sig);
    Ok(out)
}
