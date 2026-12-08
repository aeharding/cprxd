// SPDX-License-Identifier: GPL-3.0-or-later
//! Clean-room SRP-6a (3072-bit safe prime group, generator g=5, SHA-512) for HAP Pair-Setup.

use crate::HapError;
use num_bigint::BigUint;
use sha2::{Digest, Sha512};
use std::sync::OnceLock;
use subtle::ConstantTimeEq;

pub const SRP_GROUP_BYTES: usize = 384;
pub const SRP_USERNAME: &str = "Pair-Setup";
pub const CARPLAY_SETUP_PIN: &str = "3939";

static MODULUS_N: OnceLock<BigUint> = OnceLock::new();
static MULTIPLIER_K: OnceLock<BigUint> = OnceLock::new();

/// Computes integer `floor(scale * atan(1 / inv))` via Taylor series for Machin's formula.
fn scaled_atan_inv(scale: &BigUint, inv: u32) -> BigUint {
    let inv_u = BigUint::from(inv);
    let inv_sq = BigUint::from(u64::from(inv) * u64::from(inv));
    let mut power = scale / &inv_u;
    let mut sum = power.clone();
    let mut denom: u32 = 3;
    let mut subtract = true;
    while power > BigUint::ZERO {
        power /= &inv_sq;
        let term = &power / BigUint::from(denom);
        if term == BigUint::ZERO {
            break;
        }
        if subtract {
            sum -= term;
        } else {
            sum += term;
        }
        subtract = !subtract;
        denom += 2;
    }
    sum
}

/// Returns the standard 3072-bit safe prime modulus `N`:
/// `N = 2^3072 - 2^3008 - 1 + 2^64 * (floor(2^2942 * pi) + 1690314)`.
pub fn srp_modulus_n() -> &'static BigUint {
    MODULUS_N.get_or_init(|| {
        // Compute with 64 guard bits to avoid rounding error on the floor.
        let guard: usize = 64;
        let scale = BigUint::from(1u8) << (2942 + guard);
        let pi_scaled = (scaled_atan_inv(&scale, 5) << 4) - (scaled_atan_inv(&scale, 239) << 2);
        let pi_part = pi_scaled >> guard;
        let one = BigUint::from(1u8);
        let two_3072 = &one << 3072;
        let two_3008 = &one << 3008;
        let mid = (pi_part + BigUint::from(1_690_314u32)) << 64;
        two_3072 - two_3008 - one + mid
    })
}

pub fn srp_generator_g() -> BigUint {
    BigUint::from(5u8)
}

/// Big-endian representation padded with leading zeros to `SRP_GROUP_BYTES` (384 bytes).
pub fn pad_384(val: &BigUint) -> [u8; SRP_GROUP_BYTES] {
    let raw = val.to_bytes_be();
    let mut out = [0u8; SRP_GROUP_BYTES];
    let copy_len = raw.len().min(SRP_GROUP_BYTES);
    out[SRP_GROUP_BYTES - copy_len..].copy_from_slice(&raw[raw.len() - copy_len..]);
    out
}

fn multiplier_k() -> &'static BigUint {
    MULTIPLIER_K.get_or_init(|| {
        let n_bytes = pad_384(srp_modulus_n());
        let g_bytes = pad_384(&srp_generator_g());
        let mut h = Sha512::new();
        h.update(n_bytes);
        h.update(g_bytes);
        BigUint::from_bytes_be(&h.finalize())
    })
}

fn compute_x(salt: &[u8; 16], username: &str, password: &str) -> BigUint {
    let mut inner = Sha512::new();
    inner.update(username.as_bytes());
    inner.update(b":");
    inner.update(password.as_bytes());
    let inner_digest = inner.finalize();

    let mut outer = Sha512::new();
    outer.update(salt);
    outer.update(inner_digest);
    BigUint::from_bytes_be(&outer.finalize())
}

/// Computes SRP-6a client proof `M1` hashing the **exact wire bytes** of `A` (M3) and `B` (M2)
/// so leading `0x00` bytes (~1 in 128 pairings) match Apple CoreUtils byte-for-byte.
fn compute_m1(
    salt: &[u8; 16],
    username: &str,
    a_wire: &[u8],
    b_wire: &[u8],
    session_key: &[u8; 64],
) -> [u8; 64] {
    let hn = Sha512::digest(srp_modulus_n().to_bytes_be());
    let hg = Sha512::digest([5u8]);
    let mut h_xor = [0u8; 64];
    for i in 0..64 {
        h_xor[i] = hn[i] ^ hg[i];
    }
    let hi = Sha512::digest(username.as_bytes());

    let mut h = Sha512::new();
    h.update(h_xor);
    h.update(hi);
    h.update(salt);
    h.update(a_wire);
    h.update(b_wire);
    h.update(session_key);
    let mut out = [0u8; 64];
    out.copy_from_slice(&h.finalize());
    out
}

/// Computes SRP-6a server proof `M2` hashing the **exact wire bytes** of `A` (M3).
fn compute_m2(a_wire: &[u8], m1: &[u8; 64], session_key: &[u8; 64]) -> [u8; 64] {
    let mut h = Sha512::new();
    h.update(a_wire);
    h.update(m1);
    h.update(session_key);
    let mut out = [0u8; 64];
    out.copy_from_slice(&h.finalize());
    out
}

/// Precomputed server-side SRP-6a handshake state for one Pair-Setup exchange.
pub struct SrpServerState {
    salt: [u8; 16],
    verifier: BigUint,
    priv_b: BigUint,
    pub_b: BigUint,
    username: &'static str,
}

impl SrpServerState {
    pub fn new(password: &str) -> Result<Self, HapError> {
        let mut salt = [0u8; 16];
        let mut b_bytes = [0u8; 64];
        getrandom::getrandom(&mut salt).map_err(|_| HapError::Crypto("CSPRNG salt failed"))?;
        getrandom::getrandom(&mut b_bytes).map_err(|_| HapError::Crypto("CSPRNG b failed"))?;
        Ok(Self::from_entropy(salt, &b_bytes, SRP_USERNAME, password))
    }

    pub fn from_entropy(
        salt: [u8; 16],
        b_bytes: &[u8],
        username: &'static str,
        password: &str,
    ) -> Self {
        let n = srp_modulus_n();
        let g = srp_generator_g();
        let x = compute_x(&salt, username, password);
        let verifier = g.modpow(&x, n);
        let priv_b = BigUint::from_bytes_be(b_bytes);
        let gb = g.modpow(&priv_b, n);
        let kv = (multiplier_k() * &verifier) % n;
        let pub_b = (kv + gb) % n;
        Self {
            salt,
            verifier,
            priv_b,
            pub_b,
            username,
        }
    }

    pub fn salt(&self) -> &[u8; 16] {
        &self.salt
    }

    pub fn public_b_bytes(&self) -> [u8; SRP_GROUP_BYTES] {
        pad_384(&self.pub_b)
    }

    /// Processes client M3 (`A`, `M1`), verifies `M1` in constant time, and returns
    /// `(session_key_64, proof_m2_64)`.
    pub fn verify_client(
        &self,
        client_a_bytes: &[u8],
        client_m1: &[u8],
    ) -> Result<([u8; 64], [u8; 64]), HapError> {
        if client_a_bytes.is_empty() || client_a_bytes.len() > SRP_GROUP_BYTES {
            return Err(HapError::Authentication);
        }
        if client_m1.len() != 64 {
            return Err(HapError::Authentication);
        }
        let n = srp_modulus_n();
        let a_pub = BigUint::from_bytes_be(client_a_bytes);
        if (&a_pub % n) == BigUint::ZERO {
            return Err(HapError::Authentication);
        }

        let mut u_hash = Sha512::new();
        u_hash.update(pad_384(&a_pub));
        u_hash.update(pad_384(&self.pub_b));
        let u = BigUint::from_bytes_be(&u_hash.finalize());
        if u == BigUint::ZERO {
            return Err(HapError::Authentication);
        }

        let vu = self.verifier.modpow(&u, n);
        let base = (&a_pub * vu) % n;
        let shared_s = base.modpow(&self.priv_b, n);
        let k_digest = Sha512::digest(shared_s.to_bytes_be());
        let mut session_key = [0u8; 64];
        session_key.copy_from_slice(&k_digest);

        let b_wire = self.public_b_bytes();
        let expected_m1 = compute_m1(
            &self.salt,
            self.username,
            client_a_bytes,
            &b_wire,
            &session_key,
        );
        if expected_m1.ct_eq(client_m1).unwrap_u8() != 1 {
            return Err(HapError::Authentication);
        }

        let m2 = compute_m2(client_a_bytes, &expected_m1, &session_key);
        Ok((session_key, m2))
    }
}

#[cfg(test)]
pub(crate) mod test_client {
    use super::*;

    pub fn client_exchange(
        salt: &[u8; 16],
        server_b_bytes: &[u8],
        password: &str,
        a_secret: &[u8; 64],
    ) -> ([u8; SRP_GROUP_BYTES], [u8; 64], [u8; 64], [u8; 64]) {
        let n = srp_modulus_n();
        let g = srp_generator_g();
        let a_priv = BigUint::from_bytes_be(a_secret);
        let a_pub = g.modpow(&a_priv, n);
        let b_pub = BigUint::from_bytes_be(server_b_bytes);

        let mut u_hash = Sha512::new();
        u_hash.update(pad_384(&a_pub));
        u_hash.update(pad_384(&b_pub));
        let u = BigUint::from_bytes_be(&u_hash.finalize());

        let x = compute_x(salt, SRP_USERNAME, password);
        let gx = g.modpow(&x, n);
        let kgx = (multiplier_k() * gx) % n;
        let diff = if b_pub >= kgx {
            &b_pub - &kgx
        } else {
            &b_pub + n - &kgx
        };
        let exp = a_priv + u * x;
        let shared_s = diff.modpow(&exp, n);
        let mut session_key = [0u8; 64];
        session_key.copy_from_slice(&Sha512::digest(shared_s.to_bytes_be()));

        let a_wire = pad_384(&a_pub);
        let m1 = compute_m1(salt, SRP_USERNAME, &a_wire, server_b_bytes, &session_key);
        let m2 = compute_m2(&a_wire, &m1, &session_key);
        (a_wire, m1, m2, session_key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computed_3072_bit_prime_matches_group_15_properties() {
        let n = srp_modulus_n();
        let bytes = n.to_bytes_be();
        assert_eq!(bytes.len(), 384);
        assert_eq!(&bytes[..8], &[0xFF; 8]);
        assert_eq!(&bytes[376..], &[0xFF; 8]);
        assert_eq!(&bytes[8..12], &[0xC9, 0x0F, 0xDA, 0xA2]);
        let g = srp_generator_g();
        let q = (n - BigUint::from(1u8)) >> 1;
        assert_eq!(g.modpow(&q, n), n - BigUint::from(1u8));
    }

    #[test]
    fn srp6a_roundtrip_and_rejections() {
        let srv =
            SrpServerState::from_entropy([0x11; 16], &[0x22; 64], SRP_USERNAME, CARPLAY_SETUP_PIN);
        let (a_pub, m1, exp_m2, cli_k) = test_client::client_exchange(
            srv.salt(),
            &srv.public_b_bytes(),
            CARPLAY_SETUP_PIN,
            &[0x33; 64],
        );
        let (srv_k, srv_m2) = srv.verify_client(&a_pub, &m1).expect("valid SRP proof");
        assert_eq!(srv_k, cli_k);
        assert_eq!(srv_m2, exp_m2);

        // Wrong PIN fails
        let (a_bad, m1_bad, _, _) =
            test_client::client_exchange(srv.salt(), &srv.public_b_bytes(), "0000", &[0x44; 64]);
        assert!(srv.verify_client(&a_bad, &m1_bad).is_err());

        // A == 0 mod N fails
        let zero_a = [0u8; 384];
        assert!(srv.verify_client(&zero_a, &m1).is_err());
        let n_bytes = pad_384(srp_modulus_n());
        assert!(srv.verify_client(&n_bytes, &m1).is_err());

        // Leading-0x00 wire bytes in A or B MUST be preserved in M1/M2 (1-in-128 CoreUtils fix)
        let mut padded_a = [0x12u8; 384];
        padded_a[0] = 0x00;
        let mut padded_b = [0x34u8; 384];
        padded_b[0] = 0x00;
        let key = [0x56u8; 64];
        let m1_padded = compute_m1(&[0x11; 16], SRP_USERNAME, &padded_a, &padded_b, &key);
        let m1_stripped = compute_m1(
            &[0x11; 16],
            SRP_USERNAME,
            &padded_a[1..],
            &padded_b[1..],
            &key,
        );
        assert_ne!(m1_padded, m1_stripped);
        let m2_padded = compute_m2(&padded_a, &m1_padded, &key);
        let m2_stripped = compute_m2(&padded_a[1..], &m1_padded, &key);
        assert_ne!(m2_padded, m2_stripped);

        // Full exchange with an explicit leading-0x00 384B wire A (5^7 = 78125 -> 381 leading 0x00 bytes!)
        let mut a_sec_zero = [0u8; 64];
        a_sec_zero[63] = 7;
        let (a_cli, m1_cli, m2_exp, k_cli) = test_client::client_exchange(
            srv.salt(),
            &srv.public_b_bytes(),
            CARPLAY_SETUP_PIN,
            &a_sec_zero,
        );
        assert_eq!(a_cli[0], 0x00);
        let (k_srv, m2_srv) = srv
            .verify_client(&a_cli, &m1_cli)
            .expect("leading-zero wire A must verify");
        assert_eq!(k_srv, k_cli);
        assert_eq!(m2_srv, m2_exp);
    }
}
