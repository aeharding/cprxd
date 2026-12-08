// SPDX-License-Identifier: GPL-3.0-or-later
//! HAP `POST /pair-verify` (M1..M4) session key establishment (`docs/WIRE_SPEC.md` §6.3).

use crate::HapError;
use crate::aead::{self, hap_label_nonce};
use crate::hkdf::hkdf_sha512_32;
use crate::store::PairingStore;
use crate::tlv8::{
    self, ERR_AUTHENTICATION, ERR_UNKNOWN, TAG_ENCRYPTED_DATA, TAG_IDENTIFIER, TAG_PUBLIC_KEY,
    TAG_SIGNATURE, TAG_STATE,
};
use ed25519_dalek::{Signature, Signer, Verifier};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct PairVerifyResult {
    pub shared_secret: [u8; 32],
    #[zeroize(skip)]
    pub controller_id: String,
}

#[derive(Default)]
pub struct PairVerifySession {
    client_pub: Option<[u8; 32]>,
    server_pub: Option<[u8; 32]>,
    shared_secret: Option<[u8; 32]>,
    session_key: Option<[u8; 32]>,
    expected_state: u8,
}

impl Drop for PairVerifySession {
    fn drop(&mut self) {
        if let Some(ref mut s) = self.shared_secret {
            s.zeroize();
        }
        if let Some(ref mut k) = self.session_key {
            k.zeroize();
        }
    }
}

impl PairVerifySession {
    pub fn new() -> Self {
        Self {
            client_pub: None,
            server_pub: None,
            shared_secret: None,
            session_key: None,
            expected_state: 1,
        }
    }

    /// Processes M1 or M3 TLV8 bytes. Returns `(response_tlv8, Some(PairVerifyResult))` on M4 success.
    pub fn handle(
        &mut self,
        req_tlv: &[u8],
        store: &PairingStore,
    ) -> Result<(Vec<u8>, Option<PairVerifyResult>), HapError> {
        let items = tlv8::decode(req_tlv)?;
        let state =
            tlv8::find_u8(&items, TAG_STATE).ok_or(HapError::Tlv("missing kTLVType_State"))?;
        match state {
            1 => self.handle_m1(&items, store),
            3 => self.handle_m3(&items, store),
            other => Ok((
                tlv8::encode_error(other.saturating_add(1), ERR_UNKNOWN),
                None,
            )),
        }
    }

    fn handle_m1(
        &mut self,
        items: &[tlv8::TlvItem],
        store: &PairingStore,
    ) -> Result<(Vec<u8>, Option<PairVerifyResult>), HapError> {
        let Some(a_pub_slice) = tlv8::find(items, TAG_PUBLIC_KEY) else {
            return Ok((tlv8::encode_error(2, ERR_AUTHENTICATION), None));
        };
        let Ok(a_pub_bytes): Result<[u8; 32], _> = a_pub_slice.try_into() else {
            return Ok((tlv8::encode_error(2, ERR_AUTHENTICATION), None));
        };

        let mut b_priv_bytes = [0u8; 32];
        getrandom::getrandom(&mut b_priv_bytes)
            .map_err(|_| HapError::Crypto("CSPRNG X25519 failed"))?;
        let b_secret = StaticSecret::from(b_priv_bytes);
        b_priv_bytes.zeroize();

        let b_pub = PublicKey::from(&b_secret).to_bytes();
        let shared = b_secret.diffie_hellman(&PublicKey::from(a_pub_bytes));
        let shared_bytes = *shared.as_bytes();
        if shared_bytes.iter().all(|&b| b == 0) {
            return Ok((tlv8::encode_error(2, ERR_AUTHENTICATION), None));
        }

        let acc_id = store.device_id().as_bytes();
        let mut acc_info = Vec::with_capacity(32 + acc_id.len() + 32);
        acc_info.extend_from_slice(&b_pub);
        acc_info.extend_from_slice(acc_id);
        acc_info.extend_from_slice(&a_pub_bytes);

        let acc_sig = store.signing_key().sign(&acc_info).to_bytes();
        let sub_m2 = tlv8::encode(&[(TAG_IDENTIFIER, acc_id), (TAG_SIGNATURE, &acc_sig)]);

        let session_key = hkdf_sha512_32(
            &shared_bytes,
            b"Pair-Verify-Encrypt-Salt",
            b"Pair-Verify-Encrypt-Info",
        );
        let enc_m2 = aead::seal_vec(&session_key, &hap_label_nonce(b"PV-Msg02"), &[], &sub_m2);

        self.client_pub = Some(a_pub_bytes);
        self.server_pub = Some(b_pub);
        self.shared_secret = Some(shared_bytes);
        self.session_key = Some(session_key);
        self.expected_state = 3;

        let resp = tlv8::encode(&[
            (TAG_STATE, &[2]),
            (TAG_PUBLIC_KEY, &b_pub),
            (TAG_ENCRYPTED_DATA, &enc_m2),
        ]);
        Ok((resp, None))
    }

    fn handle_m3(
        &mut self,
        items: &[tlv8::TlvItem],
        store: &PairingStore,
    ) -> Result<(Vec<u8>, Option<PairVerifyResult>), HapError> {
        if self.expected_state != 3 {
            return Ok((tlv8::encode_error(4, ERR_UNKNOWN), None));
        }
        let (Some(a_pub), Some(b_pub), Some(mut shared), Some(mut session_key)) = (
            self.client_pub.take(),
            self.server_pub.take(),
            self.shared_secret.take(),
            self.session_key.take(),
        ) else {
            return Ok((tlv8::encode_error(4, ERR_UNKNOWN), None));
        };
        self.expected_state = 1;

        let Some(enc_m3) = tlv8::find(items, TAG_ENCRYPTED_DATA) else {
            shared.zeroize();
            session_key.zeroize();
            return Ok((tlv8::encode_error(4, ERR_AUTHENTICATION), None));
        };

        let dec = match aead::open_vec(&session_key, &hap_label_nonce(b"PV-Msg03"), &[], enc_m3) {
            Ok(d) => d,
            Err(_) => {
                shared.zeroize();
                session_key.zeroize();
                return Ok((tlv8::encode_error(4, ERR_AUTHENTICATION), None));
            }
        };
        session_key.zeroize();

        let Ok(sub) = tlv8::decode(&dec) else {
            shared.zeroize();
            return Ok((tlv8::encode_error(4, ERR_AUTHENTICATION), None));
        };
        let Some(ios_id_bytes) = tlv8::find(&sub, TAG_IDENTIFIER) else {
            shared.zeroize();
            return Ok((tlv8::encode_error(4, ERR_AUTHENTICATION), None));
        };
        let Some(ios_sig_bytes) = tlv8::find(&sub, TAG_SIGNATURE) else {
            shared.zeroize();
            return Ok((tlv8::encode_error(4, ERR_AUTHENTICATION), None));
        };
        let Ok(ios_id) = std::str::from_utf8(ios_id_bytes) else {
            shared.zeroize();
            return Ok((tlv8::encode_error(4, ERR_AUTHENTICATION), None));
        };
        let Ok(ios_sig_arr): Result<[u8; 64], _> = ios_sig_bytes.try_into() else {
            shared.zeroize();
            return Ok((tlv8::encode_error(4, ERR_AUTHENTICATION), None));
        };

        let Some(vk) = store.find_controller(ios_id) else {
            shared.zeroize();
            return Ok((tlv8::encode_error(4, ERR_AUTHENTICATION), None));
        };

        let mut ios_info = Vec::with_capacity(32 + ios_id_bytes.len() + 32);
        ios_info.extend_from_slice(&a_pub);
        ios_info.extend_from_slice(ios_id_bytes);
        ios_info.extend_from_slice(&b_pub);

        if vk
            .verify(&ios_info, &Signature::from_bytes(&ios_sig_arr))
            .is_err()
        {
            shared.zeroize();
            return Ok((tlv8::encode_error(4, ERR_AUTHENTICATION), None));
        }

        let resp = tlv8::encode(&[(TAG_STATE, &[4])]);
        let res = PairVerifyResult {
            shared_secret: shared,
            controller_id: ios_id.to_string(),
        };
        shared.zeroize();
        Ok((resp, Some(res)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{SigningKey, VerifyingKey};

    #[test]
    fn pair_verify_m1_to_m4_succeeds_and_rejects_unknown_controller() {
        let dir = std::env::temp_dir().join(format!("cprx-pv-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("homekit.json");
        let mut store = PairingStore::load_or_init(&path).unwrap();

        let ios_sk = SigningKey::from_bytes(&[0x44; 32]);
        let ios_pk = ios_sk.verifying_key().to_bytes();
        let ios_id = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
        store.upsert_controller(ios_id.into(), ios_pk).unwrap();

        let mut sess = PairVerifySession::new();
        let a_sec = StaticSecret::from([0x21; 32]);
        let a_pub = PublicKey::from(&a_sec).to_bytes();

        let m1 = tlv8::encode(&[(TAG_STATE, &[1]), (TAG_PUBLIC_KEY, &a_pub)]);
        let (m2_wire, res) = sess.handle(&m1, &store).unwrap();
        assert!(res.is_none());
        let m2 = tlv8::decode(&m2_wire).unwrap();
        assert_eq!(tlv8::find_u8(&m2, TAG_STATE), Some(2));
        let b_pub: [u8; 32] = tlv8::find(&m2, TAG_PUBLIC_KEY).unwrap().try_into().unwrap();
        let enc_m2 = tlv8::find(&m2, TAG_ENCRYPTED_DATA).unwrap();

        let cli_shared = *a_sec.diffie_hellman(&PublicKey::from(b_pub)).as_bytes();
        let sess_key = hkdf_sha512_32(
            &cli_shared,
            b"Pair-Verify-Encrypt-Salt",
            b"Pair-Verify-Encrypt-Info",
        );
        let dec_m2 = aead::open_vec(&sess_key, &hap_label_nonce(b"PV-Msg02"), &[], enc_m2).unwrap();
        let sub_m2 = tlv8::decode(&dec_m2).unwrap();
        assert_eq!(
            tlv8::find(&sub_m2, TAG_IDENTIFIER),
            Some(store.device_id().as_bytes())
        );
        let acc_sig: [u8; 64] = tlv8::find(&sub_m2, TAG_SIGNATURE)
            .unwrap()
            .try_into()
            .unwrap();
        let mut acc_info = Vec::new();
        acc_info.extend_from_slice(&b_pub);
        acc_info.extend_from_slice(store.device_id().as_bytes());
        acc_info.extend_from_slice(&a_pub);
        let acc_vk = VerifyingKey::from_bytes(&store.public_key_bytes()).unwrap();
        acc_vk
            .verify(&acc_info, &Signature::from_bytes(&acc_sig))
            .expect("verify accessory M2 signature");

        // Build valid M3
        let mut ios_info = Vec::new();
        ios_info.extend_from_slice(&a_pub);
        ios_info.extend_from_slice(ios_id.as_bytes());
        ios_info.extend_from_slice(&b_pub);
        let ios_sig = ios_sk.sign(&ios_info).to_bytes();
        let sub_m3 = tlv8::encode(&[
            (TAG_IDENTIFIER, ios_id.as_bytes()),
            (TAG_SIGNATURE, &ios_sig),
        ]);
        let enc_m3 = aead::seal_vec(&sess_key, &hap_label_nonce(b"PV-Msg03"), &[], &sub_m3);
        let m3 = tlv8::encode(&[(TAG_STATE, &[3]), (TAG_ENCRYPTED_DATA, &enc_m3)]);

        let (m4_wire, res) = sess.handle(&m3, &store).unwrap();
        let res = res.expect("Pair-Verify M4 result");
        assert_eq!(res.shared_secret, cli_shared);
        assert_eq!(res.controller_id, ios_id);
        let m4 = tlv8::decode(&m4_wire).unwrap();
        assert_eq!(tlv8::find_u8(&m4, TAG_STATE), Some(4));
        assert!(tlv8::find(&m4, tlv8::TAG_ERROR).is_none());

        // Unknown controller returns State=4, Error=0x02 Authentication
        store.clear_controllers().unwrap();
        let mut sess2 = PairVerifySession::new();
        let (m2b_wire, _) = sess2.handle(&m1, &store).unwrap();
        let m2b = tlv8::decode(&m2b_wire).unwrap();
        let b_pub2: [u8; 32] = tlv8::find(&m2b, TAG_PUBLIC_KEY)
            .unwrap()
            .try_into()
            .unwrap();
        let sh2 = *a_sec.diffie_hellman(&PublicKey::from(b_pub2)).as_bytes();
        let sk2 = hkdf_sha512_32(
            &sh2,
            b"Pair-Verify-Encrypt-Salt",
            b"Pair-Verify-Encrypt-Info",
        );
        let mut info2 = Vec::new();
        info2.extend_from_slice(&a_pub);
        info2.extend_from_slice(ios_id.as_bytes());
        info2.extend_from_slice(&b_pub2);
        let sig2 = ios_sk.sign(&info2).to_bytes();
        let sub2 = tlv8::encode(&[(TAG_IDENTIFIER, ios_id.as_bytes()), (TAG_SIGNATURE, &sig2)]);
        let enc2 = aead::seal_vec(&sk2, &hap_label_nonce(b"PV-Msg03"), &[], &sub2);
        let m3b = tlv8::encode(&[(TAG_STATE, &[3]), (TAG_ENCRYPTED_DATA, &enc2)]);
        let (m4b_wire, res2) = sess2.handle(&m3b, &store).unwrap();
        assert!(res2.is_none());
        let m4b = tlv8::decode(&m4b_wire).unwrap();
        assert_eq!(
            tlv8::find_u8(&m4b, tlv8::TAG_ERROR),
            Some(ERR_AUTHENTICATION)
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
