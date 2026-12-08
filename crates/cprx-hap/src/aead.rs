// SPDX-License-Identifier: GPL-3.0-or-later
//! Zero-allocation RFC 8439 ChaCha20-Poly1305 AEAD with dedicated 2-block-interleaved
//! ARMv7 NEON ChaCha20 acceleration (`-C target-cpu=cortex-a9 -C target-feature=+neon`).

use crate::HapError;
use poly1305::Poly1305;
use poly1305::universal_hash::{KeyInit, UniversalHash};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

pub const KEY_LEN: usize = 32;
pub const NONCE_LEN: usize = 12;
pub const TAG_LEN: usize = 16;

const CHACHA_CONSTANTS: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];

/// Builds a 12-byte RFC 8439 nonce from an 8-byte HAP ASCII label (e.g. `b"PV-Msg02"`).
#[inline]
pub fn hap_label_nonce(label: &[u8; 8]) -> [u8; NONCE_LEN] {
    let mut n = [0u8; NONCE_LEN];
    n[4..12].copy_from_slice(label);
    n
}

/// Builds a 12-byte RFC 8439 nonce from a 64-bit little-endian HAP stream counter.
#[inline]
pub fn hap_counter_nonce(counter: u64) -> [u8; NONCE_LEN] {
    let mut n = [0u8; NONCE_LEN];
    n[4..12].copy_from_slice(&counter.to_le_bytes());
    n
}

/// Encrypts `buf` in place and returns the 16-byte Poly1305 authentication tag.
/// Zero heap allocations.
pub fn seal_in_place(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    buf: &mut [u8],
) -> [u8; TAG_LEN] {
    let mut poly_key = [0u8; 64];
    chacha20_block_bytes(key, 0, nonce, &mut poly_key);

    chacha20_xor(key, 1, nonce, buf);
    let tag = compute_poly1305_tag(&poly_key[..32], aad, buf);
    poly_key.zeroize();
    tag
}

/// Verifies `tag` in constant time and decrypts `buf` in place.
/// Zero heap allocations. Never modifies `buf` on authentication failure.
pub fn open_in_place(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    buf: &mut [u8],
    tag: &[u8; TAG_LEN],
) -> Result<(), HapError> {
    let mut poly_key = [0u8; 64];
    chacha20_block_bytes(key, 0, nonce, &mut poly_key);

    let expected = compute_poly1305_tag(&poly_key[..32], aad, buf);
    poly_key.zeroize();

    if expected.ct_eq(tag).unwrap_u8() != 1 {
        return Err(HapError::Authentication);
    }

    chacha20_xor(key, 1, nonce, buf);
    Ok(())
}

/// Convenience helper allocating `ciphertext || tag`.
pub fn seal_vec(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(plaintext.len() + TAG_LEN);
    out.extend_from_slice(plaintext);
    let tag = seal_in_place(key, nonce, aad, &mut out);
    out.extend_from_slice(&tag);
    out
}

/// Convenience helper verifying and decrypting `ciphertext || tag`.
pub fn open_vec(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    ct_and_tag: &[u8],
) -> Result<Vec<u8>, HapError> {
    if ct_and_tag.len() < TAG_LEN {
        return Err(HapError::Authentication);
    }
    let split = ct_and_tag.len() - TAG_LEN;
    let mut buf = ct_and_tag[..split].to_vec();
    let tag: [u8; TAG_LEN] = ct_and_tag[split..].try_into().unwrap();
    open_in_place(key, nonce, aad, &mut buf, &tag)?;
    Ok(buf)
}

#[inline]
fn compute_poly1305_tag(otk: &[u8], aad: &[u8], ciphertext: &[u8]) -> [u8; TAG_LEN] {
    let key = poly1305::Key::from_slice(otk);
    let mut mac = Poly1305::new(key);
    mac.update_padded(aad);
    mac.update_padded(ciphertext);
    let mut len_block = [0u8; 16];
    len_block[0..8].copy_from_slice(&(aad.len() as u64).to_le_bytes());
    len_block[8..16].copy_from_slice(&(ciphertext.len() as u64).to_le_bytes());
    mac.update(&[len_block.into()]);
    let tag = mac.finalize();
    let mut out = [0u8; TAG_LEN];
    out.copy_from_slice(tag.as_slice());
    out
}

#[inline]
fn load_state(key: &[u8; KEY_LEN], counter: u32, nonce: &[u8; NONCE_LEN]) -> [u32; 16] {
    [
        CHACHA_CONSTANTS[0],
        CHACHA_CONSTANTS[1],
        CHACHA_CONSTANTS[2],
        CHACHA_CONSTANTS[3],
        u32::from_le_bytes([key[0], key[1], key[2], key[3]]),
        u32::from_le_bytes([key[4], key[5], key[6], key[7]]),
        u32::from_le_bytes([key[8], key[9], key[10], key[11]]),
        u32::from_le_bytes([key[12], key[13], key[14], key[15]]),
        u32::from_le_bytes([key[16], key[17], key[18], key[19]]),
        u32::from_le_bytes([key[20], key[21], key[22], key[23]]),
        u32::from_le_bytes([key[24], key[25], key[26], key[27]]),
        u32::from_le_bytes([key[28], key[29], key[30], key[31]]),
        counter,
        u32::from_le_bytes([nonce[0], nonce[1], nonce[2], nonce[3]]),
        u32::from_le_bytes([nonce[4], nonce[5], nonce[6], nonce[7]]),
        u32::from_le_bytes([nonce[8], nonce[9], nonce[10], nonce[11]]),
    ]
}

#[inline]
fn quarter_round(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] ^= s[a];
    s[d] = s[d].rotate_left(16);

    s[c] = s[c].wrapping_add(s[d]);
    s[b] ^= s[c];
    s[b] = s[b].rotate_left(12);

    s[a] = s[a].wrapping_add(s[b]);
    s[d] ^= s[a];
    s[d] = s[d].rotate_left(8);

    s[c] = s[c].wrapping_add(s[d]);
    s[b] ^= s[c];
    s[b] = s[b].rotate_left(7);
}

/// Portable scalar RFC 8439 ChaCha20 block function (always available for cross-checking).
pub fn chacha20_block_scalar(
    key: &[u8; KEY_LEN],
    counter: u32,
    nonce: &[u8; NONCE_LEN],
    out: &mut [u8; 64],
) {
    let init = load_state(key, counter, nonce);
    let mut w = init;
    for _ in 0..10 {
        quarter_round(&mut w, 0, 4, 8, 12);
        quarter_round(&mut w, 1, 5, 9, 13);
        quarter_round(&mut w, 2, 6, 10, 14);
        quarter_round(&mut w, 3, 7, 11, 15);
        quarter_round(&mut w, 0, 5, 10, 15);
        quarter_round(&mut w, 1, 6, 11, 12);
        quarter_round(&mut w, 2, 7, 8, 13);
        quarter_round(&mut w, 3, 4, 9, 14);
    }
    for i in 0..16 {
        let v = w[i].wrapping_add(init[i]).to_le_bytes();
        out[i * 4..i * 4 + 4].copy_from_slice(&v);
    }
}

pub fn chacha20_xor_scalar(
    key: &[u8; KEY_LEN],
    mut counter: u32,
    nonce: &[u8; NONCE_LEN],
    data: &mut [u8],
) {
    let mut block = [0u8; 64];
    for chunk in data.chunks_mut(64) {
        chacha20_block_scalar(key, counter, nonce, &mut block);
        counter = counter.wrapping_add(1);
        for (b, &k) in chunk.iter_mut().zip(block.iter()) {
            *b ^= k;
        }
    }
    block.zeroize();
}

#[cfg(all(target_arch = "arm", target_feature = "neon"))]
mod neon {
    use super::*;
    use core::arch::arm::*;

    #[inline(always)]
    unsafe fn rotl16(x: uint32x4_t) -> uint32x4_t {
        unsafe { vreinterpretq_u32_u16(vrev32q_u16(vreinterpretq_u16_u32(x))) }
    }

    #[inline(always)]
    unsafe fn rotl12(x: uint32x4_t) -> uint32x4_t {
        unsafe { vsriq_n_u32::<20>(vshlq_n_u32::<12>(x), x) }
    }

    #[inline(always)]
    unsafe fn rotl8(x: uint32x4_t) -> uint32x4_t {
        unsafe { vsriq_n_u32::<24>(vshlq_n_u32::<8>(x), x) }
    }

    #[inline(always)]
    unsafe fn rotl7(x: uint32x4_t) -> uint32x4_t {
        unsafe { vsriq_n_u32::<25>(vshlq_n_u32::<7>(x), x) }
    }

    #[inline(always)]
    unsafe fn half_round(
        r0: &mut uint32x4_t,
        r1: &mut uint32x4_t,
        r2: &mut uint32x4_t,
        r3: &mut uint32x4_t,
    ) {
        unsafe {
            *r0 = vaddq_u32(*r0, *r1);
            *r3 = rotl16(veorq_u32(*r3, *r0));
            *r2 = vaddq_u32(*r2, *r3);
            *r1 = rotl12(veorq_u32(*r1, *r2));
            *r0 = vaddq_u32(*r0, *r1);
            *r3 = rotl8(veorq_u32(*r3, *r0));
            *r2 = vaddq_u32(*r2, *r3);
            *r1 = rotl7(veorq_u32(*r1, *r2));
        }
    }

    #[inline(always)]
    unsafe fn diag_shift(r1: &mut uint32x4_t, r2: &mut uint32x4_t, r3: &mut uint32x4_t) {
        unsafe {
            *r1 = vextq_u32::<1>(*r1, *r1);
            *r2 = vextq_u32::<2>(*r2, *r2);
            *r3 = vextq_u32::<3>(*r3, *r3);
        }
    }

    #[inline(always)]
    unsafe fn undiag_shift(r1: &mut uint32x4_t, r2: &mut uint32x4_t, r3: &mut uint32x4_t) {
        unsafe {
            *r1 = vextq_u32::<3>(*r1, *r1);
            *r2 = vextq_u32::<2>(*r2, *r2);
            *r3 = vextq_u32::<1>(*r3, *r3);
        }
    }

    #[inline(always)]
    unsafe fn xor_store_64(
        ptr: *mut u8,
        r0: uint32x4_t,
        r1: uint32x4_t,
        r2: uint32x4_t,
        r3: uint32x4_t,
    ) {
        unsafe {
            let p0 = vld1q_u8(ptr);
            let p1 = vld1q_u8(ptr.add(16));
            let p2 = vld1q_u8(ptr.add(32));
            let p3 = vld1q_u8(ptr.add(48));
            vst1q_u8(ptr, veorq_u8(p0, vreinterpretq_u8_u32(r0)));
            vst1q_u8(ptr.add(16), veorq_u8(p1, vreinterpretq_u8_u32(r1)));
            vst1q_u8(ptr.add(32), veorq_u8(p2, vreinterpretq_u8_u32(r2)));
            vst1q_u8(ptr.add(48), veorq_u8(p3, vreinterpretq_u8_u32(r3)));
        }
    }

    pub fn chacha20_block_neon(
        key: &[u8; KEY_LEN],
        counter: u32,
        nonce: &[u8; NONCE_LEN],
        out: &mut [u8; 64],
    ) {
        let init = load_state(key, counter, nonce);
        unsafe {
            let s0 = vld1q_u32(init.as_ptr());
            let s1 = vld1q_u32(init.as_ptr().add(4));
            let s2 = vld1q_u32(init.as_ptr().add(8));
            let s3 = vld1q_u32(init.as_ptr().add(12));

            let (mut r0, mut r1, mut r2, mut r3) = (s0, s1, s2, s3);
            for _ in 0..10 {
                half_round(&mut r0, &mut r1, &mut r2, &mut r3);
                diag_shift(&mut r1, &mut r2, &mut r3);
                half_round(&mut r0, &mut r1, &mut r2, &mut r3);
                undiag_shift(&mut r1, &mut r2, &mut r3);
            }
            r0 = vaddq_u32(r0, s0);
            r1 = vaddq_u32(r1, s1);
            r2 = vaddq_u32(r2, s2);
            r3 = vaddq_u32(r3, s3);

            vst1q_u8(out.as_mut_ptr(), vreinterpretq_u8_u32(r0));
            vst1q_u8(out.as_mut_ptr().add(16), vreinterpretq_u8_u32(r1));
            vst1q_u8(out.as_mut_ptr().add(32), vreinterpretq_u8_u32(r2));
            vst1q_u8(out.as_mut_ptr().add(48), vreinterpretq_u8_u32(r3));
        }
    }

    /// 2-block-interleaved ARMv7 NEON ChaCha20 XOR (hides Cortex-A9 NEON latency with 0 spills).
    pub fn chacha20_xor_neon(
        key: &[u8; KEY_LEN],
        mut counter: u32,
        nonce: &[u8; NONCE_LEN],
        data: &mut [u8],
    ) {
        let init = load_state(key, counter, nonce);
        unsafe {
            let s0 = vld1q_u32(init.as_ptr());
            let s1 = vld1q_u32(init.as_ptr().add(4));
            let s2 = vld1q_u32(init.as_ptr().add(8));
            let mut s3_a = vld1q_u32(init.as_ptr().add(12));
            let one_arr: [u32; 4] = [1, 0, 0, 0];
            let two_arr: [u32; 4] = [2, 0, 0, 0];
            let one = vld1q_u32(one_arr.as_ptr());
            let two = vld1q_u32(two_arr.as_ptr());

            let mut off = 0usize;
            while off + 128 <= data.len() {
                let s3_b = vaddq_u32(s3_a, one);

                let (mut a0, mut a1, mut a2, mut a3) = (s0, s1, s2, s3_a);
                let (mut b0, mut b1, mut b2, mut b3) = (s0, s1, s2, s3_b);

                for _ in 0..10 {
                    // Column round interleaved across block A and block B
                    a0 = vaddq_u32(a0, a1);
                    b0 = vaddq_u32(b0, b1);
                    a3 = rotl16(veorq_u32(a3, a0));
                    b3 = rotl16(veorq_u32(b3, b0));

                    a2 = vaddq_u32(a2, a3);
                    b2 = vaddq_u32(b2, b3);
                    a1 = rotl12(veorq_u32(a1, a2));
                    b1 = rotl12(veorq_u32(b1, b2));

                    a0 = vaddq_u32(a0, a1);
                    b0 = vaddq_u32(b0, b1);
                    a3 = rotl8(veorq_u32(a3, a0));
                    b3 = rotl8(veorq_u32(b3, b0));

                    a2 = vaddq_u32(a2, a3);
                    b2 = vaddq_u32(b2, b3);
                    a1 = rotl7(veorq_u32(a1, a2));
                    b1 = rotl7(veorq_u32(b1, b2));

                    diag_shift(&mut a1, &mut a2, &mut a3);
                    diag_shift(&mut b1, &mut b2, &mut b3);

                    // Diagonal round interleaved across block A and block B
                    a0 = vaddq_u32(a0, a1);
                    b0 = vaddq_u32(b0, b1);
                    a3 = rotl16(veorq_u32(a3, a0));
                    b3 = rotl16(veorq_u32(b3, b0));

                    a2 = vaddq_u32(a2, a3);
                    b2 = vaddq_u32(b2, b3);
                    a1 = rotl12(veorq_u32(a1, a2));
                    b1 = rotl12(veorq_u32(b1, b2));

                    a0 = vaddq_u32(a0, a1);
                    b0 = vaddq_u32(b0, b1);
                    a3 = rotl8(veorq_u32(a3, a0));
                    b3 = rotl8(veorq_u32(b3, b0));

                    a2 = vaddq_u32(a2, a3);
                    b2 = vaddq_u32(b2, b3);
                    a1 = rotl7(veorq_u32(a1, a2));
                    b1 = rotl7(veorq_u32(b1, b2));

                    undiag_shift(&mut a1, &mut a2, &mut a3);
                    undiag_shift(&mut b1, &mut b2, &mut b3);
                }

                a0 = vaddq_u32(a0, s0);
                a1 = vaddq_u32(a1, s1);
                a2 = vaddq_u32(a2, s2);
                a3 = vaddq_u32(a3, s3_a);

                b0 = vaddq_u32(b0, s0);
                b1 = vaddq_u32(b1, s1);
                b2 = vaddq_u32(b2, s2);
                b3 = vaddq_u32(b3, s3_b);

                let ptr = data.as_mut_ptr().add(off);
                xor_store_64(ptr, a0, a1, a2, a3);
                xor_store_64(ptr.add(64), b0, b1, b2, b3);

                s3_a = vaddq_u32(s3_a, two);
                counter = counter.wrapping_add(2);
                off += 128;
            }

            if off + 64 <= data.len() {
                let (mut r0, mut r1, mut r2, mut r3) = (s0, s1, s2, s3_a);
                for _ in 0..10 {
                    half_round(&mut r0, &mut r1, &mut r2, &mut r3);
                    diag_shift(&mut r1, &mut r2, &mut r3);
                    half_round(&mut r0, &mut r1, &mut r2, &mut r3);
                    undiag_shift(&mut r1, &mut r2, &mut r3);
                }
                r0 = vaddq_u32(r0, s0);
                r1 = vaddq_u32(r1, s1);
                r2 = vaddq_u32(r2, s2);
                r3 = vaddq_u32(r3, s3_a);

                xor_store_64(data.as_mut_ptr().add(off), r0, r1, r2, r3);
                counter = counter.wrapping_add(1);
                off += 64;
            }

            if off < data.len() {
                let mut tail_block = [0u8; 64];
                chacha20_block_neon(key, counter, nonce, &mut tail_block);
                for (b, &k) in data[off..].iter_mut().zip(tail_block.iter()) {
                    *b ^= k;
                }
                tail_block.zeroize();
            }
        }
    }
}

#[inline]
pub fn chacha20_block_bytes(
    key: &[u8; KEY_LEN],
    counter: u32,
    nonce: &[u8; NONCE_LEN],
    out: &mut [u8; 64],
) {
    #[cfg(all(target_arch = "arm", target_feature = "neon"))]
    {
        neon::chacha20_block_neon(key, counter, nonce, out);
    }
    #[cfg(not(all(target_arch = "arm", target_feature = "neon")))]
    {
        chacha20_block_scalar(key, counter, nonce, out);
    }
}

#[inline]
pub fn chacha20_xor(key: &[u8; KEY_LEN], counter: u32, nonce: &[u8; NONCE_LEN], data: &mut [u8]) {
    #[cfg(all(target_arch = "arm", target_feature = "neon"))]
    {
        neon::chacha20_xor_neon(key, counter, nonce, data);
    }
    #[cfg(not(all(target_arch = "arm", target_feature = "neon")))]
    {
        chacha20_xor_scalar(key, counter, nonce, data);
    }
}

/// Returns `true` when compiled with the ARMv7 NEON ChaCha20 backend active.
pub const fn neon_enabled() -> bool {
    cfg!(all(target_arch = "arm", target_feature = "neon"))
}

/// Runs runtime self-tests verifying RFC 8439 ChaCha20-Poly1305 vectors and exact
/// equivalence between the active backend (NEON on ARMv7) and scalar across lengths `0..=520`.
pub fn self_test() -> Result<(), &'static str> {
    // RFC 8439 Section 2.8.2 AEAD test vector
    let key: [u8; 32] = [
        0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e,
        0x8f, 0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d,
        0x9e, 0x9f,
    ];
    let nonce: [u8; 12] = [
        0x07, 0x00, 0x00, 0x00, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
    ];
    let aad: [u8; 12] = [
        0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7,
    ];
    let pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    let expected_ct: [u8; 114] = [
        0xd3, 0x1a, 0x8d, 0x34, 0x64, 0x8e, 0x60, 0xdb, 0x7b, 0x86, 0xaf, 0xbc, 0x53, 0xef, 0x7e,
        0xc2, 0xa4, 0xad, 0xed, 0x51, 0x29, 0x6e, 0x08, 0xfe, 0xa9, 0xe2, 0xb5, 0xa7, 0x36, 0xee,
        0x62, 0xd6, 0x3d, 0xbe, 0xa4, 0x5e, 0x8c, 0xa9, 0x67, 0x12, 0x82, 0xfa, 0xfb, 0x69, 0xda,
        0x92, 0x72, 0x8b, 0x1a, 0x71, 0xde, 0x0a, 0x9e, 0x06, 0x0b, 0x29, 0x05, 0xd6, 0xa5, 0xb6,
        0x7e, 0xcd, 0x3b, 0x36, 0x92, 0xdd, 0xbd, 0x7f, 0x2d, 0x77, 0x8b, 0x8c, 0x98, 0x03, 0xae,
        0xe3, 0x28, 0x09, 0x1b, 0x58, 0xfa, 0xb3, 0x24, 0xe4, 0xfa, 0xd6, 0x75, 0x94, 0x55, 0x85,
        0x80, 0x8b, 0x48, 0x31, 0xd7, 0xbc, 0x3f, 0xf4, 0xde, 0xf0, 0x8e, 0x4b, 0x7a, 0x9d, 0xe5,
        0x76, 0xd2, 0x65, 0x86, 0xce, 0xc6, 0x4b, 0x61, 0x16,
    ];
    let expected_tag: [u8; 16] = [
        0x1a, 0xe1, 0x0b, 0x59, 0x4f, 0x09, 0xe2, 0x6a, 0x7e, 0x90, 0x2e, 0xcb, 0xd0, 0x60, 0x06,
        0x91,
    ];

    let mut buf = *pt;
    let tag = seal_in_place(&key, &nonce, &aad, &mut buf);
    if buf != expected_ct || tag != expected_tag {
        return Err("RFC 8439 AEAD seal mismatch");
    }
    open_in_place(&key, &nonce, &aad, &mut buf, &tag).map_err(|_| "RFC 8439 AEAD open failed")?;
    if &buf != pt {
        return Err("RFC 8439 AEAD plaintext mismatch");
    }

    // Cross-check active backend against scalar across all edge lengths (0..=520 bytes)
    let mut a = [0u8; 520];
    let mut b = [0u8; 520];
    for len in [0usize, 1, 15, 16, 63, 64, 65, 127, 128, 129, 191, 192, 255, 256, 383, 520] {
        for i in 0..len {
            let v = (i.wrapping_mul(73).wrapping_add(19)) as u8;
            a[i] = v;
            b[i] = v;
        }
        chacha20_xor(&key, 7, &nonce, &mut a[..len]);
        chacha20_xor_scalar(&key, 7, &nonce, &mut b[..len]);
        if a[..len] != b[..len] {
            return Err("NEON vs scalar ChaCha20 mismatch");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc_8439_section_2_3_2_block_and_2_8_2_aead() {
        let key: [u8; 32] = core::array::from_fn(|i| i as u8);
        let nonce: [u8; 12] = [0, 0, 0, 0x09, 0, 0, 0, 0x4a, 0, 0, 0, 0];
        let mut block = [0u8; 64];
        chacha20_block_bytes(&key, 1, &nonce, &mut block);
        assert_eq!(&block[0..8], &[0x10, 0xf1, 0xe7, 0xe4, 0xd1, 0x3b, 0x59, 0x15]);
        assert_eq!(&block[56..64], &[0xcb, 0xd0, 0x83, 0xe8, 0xa2, 0x50, 0x3c, 0x4e]);

        self_test().expect("RFC 8439 self_test");
    }

    #[test]
    fn rejects_tampered_tag_without_modifying_buffer() {
        let key = [0x33u8; 32];
        let nonce = hap_counter_nonce(42);
        let aad = b"hdr";
        let mut ct = *b"secret video frame payload";
        let mut tag = seal_in_place(&key, &nonce, aad, &mut ct);
        let ct_snapshot = ct;
        tag[0] ^= 0x01;
        assert!(open_in_place(&key, &nonce, aad, &mut ct, &tag).is_err());
        assert_eq!(ct, ct_snapshot);
    }
}
