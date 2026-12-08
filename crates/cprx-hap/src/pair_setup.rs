// SPDX-License-Identifier: GPL-3.0-or-later
//! HAP `POST /pair-setup` (M1..M6) server state machine (`docs/WIRE_SPEC.md` §6.2).

use crate::HapError;
use crate::aead::{self, hap_label_nonce};
use crate::hkdf::hkdf_sha512_32;
use crate::srp::{CARPLAY_SETUP_PIN, SrpServerState};
use crate::store::PairingStore;
use crate::tlv8::{
    self, ERR_AUTHENTICATION, ERR_UNAVAILABLE, ERR_UNKNOWN, TAG_ENCRYPTED_DATA, TAG_IDENTIFIER,
    TAG_METHOD, TAG_PROOF, TAG_PUBLIC_KEY, TAG_SALT, TAG_SIGNATURE, TAG_STATE,
};
use ed25519_dalek::{Signature, Signer, Verifier, VerifyingKey};
use zeroize::Zeroize;

#[derive(Default)]
pub struct PairSetupSession {
    srp: Option<SrpServerState>,
    session_key: Option<[u8; 64]>,
    expected_state: u8,
}

impl Drop for PairSetupSession {
    fn drop(&mut self) {
        if let Some(ref mut k) = self.session_key {
            k.zeroize();
        }
    }
}

impl PairSetupSession {
    pub fn new() -> Self {
        Self {
            srp: None,
            session_key: None,
            expected_state: 1,
        }
    }

    /// Precomputes the SRP-6a `(salt, v, b, B)` state ahead of M1.
    pub fn with_precomputed(srp: SrpServerState) -> Self {
        Self {
            srp: Some(srp),
            session_key: None,
            expected_state: 1,
        }
    }

    /// Processes an incoming Pair-Setup TLV8 request (M1, M3, or M5) and returns
    /// `(response_tlv8, completed)`.
    pub fn handle(
        &mut self,
        req_tlv: &[u8],
        store: &mut PairingStore,
    ) -> Result<(Vec<u8>, bool), HapError> {
        let items = tlv8::decode(req_tlv)?;
        let state =
            tlv8::find_u8(&items, TAG_STATE).ok_or(HapError::Tlv("missing kTLVType_State"))?;
        match state {
            1 => self.handle_m1(&items),
            3 => self.handle_m3(&items),
            5 => self.handle_m5(&items, store),
            other => Ok((
                tlv8::encode_error(other.saturating_add(1), ERR_UNKNOWN),
                false,
            )),
        }
    }

    fn handle_m1(&mut self, items: &[tlv8::TlvItem]) -> Result<(Vec<u8>, bool), HapError> {
        if let Some(method) = tlv8::find_u8(items, TAG_METHOD) {
            if method == tlv8::METHOD_PAIR_SETUP_AUTH {
                // Reject Method=1 (MFi-in-M4) with ERR_UNAVAILABLE so iOS cleanly falls back to
                // Method=0 (PIN "3939") followed by encrypted POST /auth-setup!
                return Ok((tlv8::encode_error(2, ERR_UNAVAILABLE), false));
            }
            if method != tlv8::METHOD_PAIR_SETUP {
                return Ok((tlv8::encode_error(2, ERR_UNKNOWN), false));
            }
        }

        let srp = match self.srp.take() {
            Some(pre) if self.expected_state == 1 => pre,
            _ => SrpServerState::new(CARPLAY_SETUP_PIN)?,
        };
        let salt = *srp.salt();
        let pub_b = srp.public_b_bytes();
        self.srp = Some(srp);
        self.session_key = None;
        self.expected_state = 3;

        let resp = tlv8::encode(&[
            (TAG_STATE, &[2]),
            (TAG_PUBLIC_KEY, &pub_b),
            (TAG_SALT, &salt),
        ]);
        Ok((resp, false))
    }

    fn handle_m3(&mut self, items: &[tlv8::TlvItem]) -> Result<(Vec<u8>, bool), HapError> {
        if self.expected_state != 3 {
            return Ok((tlv8::encode_error(4, ERR_UNKNOWN), false));
        }
        let Some(srp) = self.srp.take() else {
            return Ok((tlv8::encode_error(4, ERR_UNKNOWN), false));
        };
        let Some(client_a) = tlv8::find(items, TAG_PUBLIC_KEY) else {
            return Ok((tlv8::encode_error(4, ERR_AUTHENTICATION), false));
        };
        let Some(client_m1) = tlv8::find(items, TAG_PROOF) else {
            return Ok((tlv8::encode_error(4, ERR_AUTHENTICATION), false));
        };

        let (k, m2) = match srp.verify_client(client_a, client_m1) {
            Ok(v) => v,
            Err(_) => {
                self.expected_state = 1;
                return Ok((tlv8::encode_error(4, ERR_AUTHENTICATION), false));
            }
        };
        self.session_key = Some(k);
        self.expected_state = 5;

        let resp = tlv8::encode(&[(TAG_STATE, &[4]), (TAG_PROOF, &m2)]);
        Ok((resp, false))
    }

    fn handle_m5(
        &mut self,
        items: &[tlv8::TlvItem],
        store: &mut PairingStore,
    ) -> Result<(Vec<u8>, bool), HapError> {
        if self.expected_state != 5 {
            return Ok((tlv8::encode_error(6, ERR_UNKNOWN), false));
        }
        let Some(mut k) = self.session_key.take() else {
            return Ok((tlv8::encode_error(6, ERR_UNKNOWN), false));
        };
        let Some(enc_data) = tlv8::find(items, TAG_ENCRYPTED_DATA) else {
            k.zeroize();
            return Ok((tlv8::encode_error(6, ERR_AUTHENTICATION), false));
        };

        let mut enc_key =
            hkdf_sha512_32(&k, b"Pair-Setup-Encrypt-Salt", b"Pair-Setup-Encrypt-Info");
        let plaintext = match aead::open_vec(&enc_key, &hap_label_nonce(b"PS-Msg05"), &[], enc_data)
        {
            Ok(p) => p,
            Err(_) => {
                enc_key.zeroize();
                k.zeroize();
                self.expected_state = 1;
                return Ok((tlv8::encode_error(6, ERR_AUTHENTICATION), false));
            }
        };

        let sub = match tlv8::decode(&plaintext) {
            Ok(s) => s,
            Err(_) => {
                enc_key.zeroize();
                k.zeroize();
                return Ok((tlv8::encode_error(6, ERR_AUTHENTICATION), false));
            }
        };

        let Some(ios_id_bytes) = tlv8::find(&sub, TAG_IDENTIFIER) else {
            enc_key.zeroize();
            k.zeroize();
            return Ok((tlv8::encode_error(6, ERR_AUTHENTICATION), false));
        };
        let Some(ios_ltpk_bytes) = tlv8::find(&sub, TAG_PUBLIC_KEY) else {
            enc_key.zeroize();
            k.zeroize();
            return Ok((tlv8::encode_error(6, ERR_AUTHENTICATION), false));
        };
        let Some(ios_sig_bytes) = tlv8::find(&sub, TAG_SIGNATURE) else {
            enc_key.zeroize();
            k.zeroize();
            return Ok((tlv8::encode_error(6, ERR_AUTHENTICATION), false));
        };

        let Ok(ios_id) = std::str::from_utf8(ios_id_bytes) else {
            enc_key.zeroize();
            k.zeroize();
            return Ok((tlv8::encode_error(6, ERR_AUTHENTICATION), false));
        };
        let Ok(ios_ltpk): Result<[u8; 32], _> = ios_ltpk_bytes.try_into() else {
            enc_key.zeroize();
            k.zeroize();
            return Ok((tlv8::encode_error(6, ERR_AUTHENTICATION), false));
        };
        let Ok(ios_sig): Result<[u8; 64], _> = ios_sig_bytes.try_into() else {
            enc_key.zeroize();
            k.zeroize();
            return Ok((tlv8::encode_error(6, ERR_AUTHENTICATION), false));
        };

        let Ok(vk) = VerifyingKey::from_bytes(&ios_ltpk) else {
            enc_key.zeroize();
            k.zeroize();
            return Ok((tlv8::encode_error(6, ERR_AUTHENTICATION), false));
        };

        let mut ios_x = hkdf_sha512_32(
            &k,
            b"Pair-Setup-Controller-Sign-Salt",
            b"Pair-Setup-Controller-Sign-Info",
        );
        let mut ios_info = Vec::with_capacity(32 + ios_id_bytes.len() + 32);
        ios_info.extend_from_slice(&ios_x);
        ios_info.extend_from_slice(ios_id_bytes);
        ios_info.extend_from_slice(&ios_ltpk);
        ios_x.zeroize();

        let sig = Signature::from_bytes(&ios_sig);
        if vk.verify(&ios_info, &sig).is_err() {
            enc_key.zeroize();
            k.zeroize();
            self.expected_state = 1;
            return Ok((tlv8::encode_error(6, ERR_AUTHENTICATION), false));
        }

        // Persist paired controller atomically before sending M6!
        store.upsert_controller(ios_id.to_string(), ios_ltpk)?;

        let mut acc_x = hkdf_sha512_32(
            &k,
            b"Pair-Setup-Accessory-Sign-Salt",
            b"Pair-Setup-Accessory-Sign-Info",
        );
        let acc_id = store.device_id().as_bytes();
        let acc_pk = store.public_key_bytes();
        let mut acc_info = Vec::with_capacity(32 + acc_id.len() + 32);
        acc_info.extend_from_slice(&acc_x);
        acc_info.extend_from_slice(acc_id);
        acc_info.extend_from_slice(&acc_pk);
        acc_x.zeroize();

        let signing_key = store.signing_key();
        let acc_sig = signing_key.sign(&acc_info).to_bytes();

        let sub_m6 = tlv8::encode(&[
            (TAG_IDENTIFIER, acc_id),
            (TAG_PUBLIC_KEY, &acc_pk),
            (TAG_SIGNATURE, &acc_sig),
        ]);
        let enc_m6 = aead::seal_vec(&enc_key, &hap_label_nonce(b"PS-Msg06"), &[], &sub_m6);

        enc_key.zeroize();
        k.zeroize();
        self.expected_state = 1;

        let resp = tlv8::encode(&[(TAG_STATE, &[6]), (TAG_ENCRYPTED_DATA, &enc_m6)]);
        Ok((resp, true))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::srp::test_client;
    use ed25519_dalek::SigningKey;

    #[test]
    fn full_pair_setup_m1_through_m6_persists_controller() {
        let dir = std::env::temp_dir().join(format!("cprx-ps-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("homekit.json");
        let mut store = PairingStore::load_or_init(&path).unwrap();

        let mut sess = PairSetupSession::new();
        let m1 = tlv8::encode(&[(TAG_STATE, &[1]), (TAG_METHOD, &[0])]);
        let (m2_wire, done) = sess.handle(&m1, &mut store).unwrap();
        assert!(!done);
        let m2 = tlv8::decode(&m2_wire).unwrap();
        assert_eq!(tlv8::find_u8(&m2, TAG_STATE), Some(2));
        let salt: [u8; 16] = tlv8::find(&m2, TAG_SALT).unwrap().try_into().unwrap();
        let b_pub = tlv8::find(&m2, TAG_PUBLIC_KEY).unwrap();
        assert_eq!(b_pub.len(), 384);

        let (a_pub, proof_m1, expected_m2, cli_k) =
            test_client::client_exchange(&salt, b_pub, CARPLAY_SETUP_PIN, &[0x77; 64]);
        let m3 = tlv8::encode(&[
            (TAG_STATE, &[3]),
            (TAG_PUBLIC_KEY, &a_pub),
            (TAG_PROOF, &proof_m1),
        ]);
        let (m4_wire, done) = sess.handle(&m3, &mut store).unwrap();
        assert!(!done);
        let m4 = tlv8::decode(&m4_wire).unwrap();
        assert_eq!(tlv8::find_u8(&m4, TAG_STATE), Some(4));
        assert_eq!(tlv8::find(&m4, TAG_PROOF), Some(expected_m2.as_slice()));

        // Client M5
        let ios_sk = SigningKey::from_bytes(&[0x99; 32]);
        let ios_pk = ios_sk.verifying_key().to_bytes();
        let ios_id = b"12345678-1234-4123-8123-1234567890ab";
        let ios_x = hkdf_sha512_32(
            &cli_k,
            b"Pair-Setup-Controller-Sign-Salt",
            b"Pair-Setup-Controller-Sign-Info",
        );
        let mut ios_info = Vec::new();
        ios_info.extend_from_slice(&ios_x);
        ios_info.extend_from_slice(ios_id);
        ios_info.extend_from_slice(&ios_pk);
        let ios_sig = ios_sk.sign(&ios_info).to_bytes();

        let sub_m5 = tlv8::encode(&[
            (TAG_IDENTIFIER, ios_id),
            (TAG_PUBLIC_KEY, &ios_pk),
            (TAG_SIGNATURE, &ios_sig),
        ]);
        let enc_key = hkdf_sha512_32(
            &cli_k,
            b"Pair-Setup-Encrypt-Salt",
            b"Pair-Setup-Encrypt-Info",
        );
        let enc_m5 = aead::seal_vec(&enc_key, &hap_label_nonce(b"PS-Msg05"), &[], &sub_m5);
        let m5 = tlv8::encode(&[(TAG_STATE, &[5]), (TAG_ENCRYPTED_DATA, &enc_m5)]);

        let (m6_wire, done) = sess.handle(&m5, &mut store).unwrap();
        assert!(done);
        let m6 = tlv8::decode(&m6_wire).unwrap();
        assert_eq!(tlv8::find_u8(&m6, TAG_STATE), Some(6));
        let enc_m6 = tlv8::find(&m6, TAG_ENCRYPTED_DATA).unwrap();
        let dec_m6 = aead::open_vec(&enc_key, &hap_label_nonce(b"PS-Msg06"), &[], enc_m6).unwrap();
        let sub_m6 = tlv8::decode(&dec_m6).unwrap();
        assert_eq!(
            tlv8::find(&sub_m6, TAG_IDENTIFIER),
            Some(store.device_id().as_bytes())
        );
        assert_eq!(
            tlv8::find(&sub_m6, TAG_PUBLIC_KEY),
            Some(store.public_key_bytes().as_slice())
        );

        // Verify persisted on disk
        let reloaded = PairingStore::load_or_init(&path).unwrap();
        assert!(
            reloaded
                .find_controller("12345678-1234-4123-8123-1234567890ab")
                .is_some()
        );

        // Method=1 (Pair-Setup with MFi in M4) must return State=2, Error=ERR_UNAVAILABLE (0x06)
        let mut sess_m1 = PairSetupSession::new();
        let m1_auth = tlv8::encode(&[
            (TAG_STATE, &[1]),
            (TAG_METHOD, &[tlv8::METHOD_PAIR_SETUP_AUTH]),
        ]);
        let (m2_err_wire, done_err) = sess_m1.handle(&m1_auth, &mut store).unwrap();
        assert!(!done_err);
        let m2_err = tlv8::decode(&m2_err_wire).unwrap();
        assert_eq!(tlv8::find_u8(&m2_err, TAG_STATE), Some(2));
        assert_eq!(
            tlv8::find_u8(&m2_err, tlv8::TAG_ERROR),
            Some(ERR_UNAVAILABLE)
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
