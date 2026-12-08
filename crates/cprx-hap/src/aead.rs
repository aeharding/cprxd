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

#[cfg(all(target_arch = "arm", feature = "arm-neon"))]
mod neon {
    use super::*;
    use core::arch::asm;
    use std::sync::atomic::{AtomicU8, Ordering};

    const HWCAP_NEON: libc::c_ulong = 1 << 12;
    static NEON_HWCAP_CACHE: AtomicU8 = AtomicU8::new(0);

    #[inline]
    pub fn runtime_neon_available() -> bool {
        match NEON_HWCAP_CACHE.load(Ordering::Relaxed) {
            2 => true,
            1 => false,
            _ => {
                let hwcap = unsafe { libc::getauxval(libc::AT_HWCAP) };
                let ok = (hwcap & HWCAP_NEON) != 0;
                NEON_HWCAP_CACHE.store(if ok { 2 } else { 1 }, Ordering::Relaxed);
                ok
            }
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
            asm!(
                ".fpu neon",
                "vld1.32 {{q4, q5}}, [{init}]!",
                "vld1.32 {{q6, q7}}, [{init}]",
                "vmov q0, q4",
                "vmov q1, q5",
                "vmov q2, q6",
                "vmov q3, q7",
                "2:",
                // Column round
                "vadd.i32 q0, q0, q1",
                "veor q3, q3, q0",
                "vrev32.16 q3, q3",
                "vadd.i32 q2, q2, q3",
                "veor q1, q1, q2",
                "vshl.u32 q12, q1, #12",
                "vshr.u32 q1, q1, #20",
                "vorr q1, q1, q12",
                "vadd.i32 q0, q0, q1",
                "veor q3, q3, q0",
                "vshl.u32 q12, q3, #8",
                "vshr.u32 q3, q3, #24",
                "vorr q3, q3, q12",
                "vadd.i32 q2, q2, q3",
                "veor q1, q1, q2",
                "vshl.u32 q12, q1, #7",
                "vshr.u32 q1, q1, #25",
                "vorr q1, q1, q12",
                // Diagonal shift
                "vext.8 q1, q1, q1, #4",
                "vext.8 q2, q2, q2, #8",
                "vext.8 q3, q3, q3, #12",
                // Diagonal round
                "vadd.i32 q0, q0, q1",
                "veor q3, q3, q0",
                "vrev32.16 q3, q3",
                "vadd.i32 q2, q2, q3",
                "veor q1, q1, q2",
                "vshl.u32 q12, q1, #12",
                "vshr.u32 q1, q1, #20",
                "vorr q1, q1, q12",
                "vadd.i32 q0, q0, q1",
                "veor q3, q3, q0",
                "vshl.u32 q12, q3, #8",
                "vshr.u32 q3, q3, #24",
                "vorr q3, q3, q12",
                "vadd.i32 q2, q2, q3",
                "veor q1, q1, q2",
                "vshl.u32 q12, q1, #7",
                "vshr.u32 q1, q1, #25",
                "vorr q1, q1, q12",
                // Undiagonal shift
                "vext.8 q1, q1, q1, #12",
                "vext.8 q2, q2, q2, #8",
                "vext.8 q3, q3, q3, #4",
                "subs {cnt}, {cnt}, #1",
                "bne 2b",
                // Feed-forward add & store
                "vadd.i32 q0, q0, q4",
                "vadd.i32 q1, q1, q5",
                "vadd.i32 q2, q2, q6",
                "vadd.i32 q3, q3, q7",
                "vst1.8 {{q0, q1}}, [{out}]!",
                "vst1.8 {{q2, q3}}, [{out}]",
                init = inout(reg) init.as_ptr() => _,
                out = inout(reg) out.as_mut_ptr() => _,
                cnt = inout(reg) 10u32 => _,
                out("q0") _, out("q1") _, out("q2") _, out("q3") _,
                out("q4") _, out("q5") _, out("q6") _, out("q7") _,
                out("q12") _,
                options(nostack),
            );
        }
    }

    /// 2-block-interleaved ARMv7 NEON ChaCha20 XOR (all 16 Q-registers, 0 stack spills).
    #[inline(never)]
    unsafe fn chacha20_xor_128_loop(init: &[u32; 16], data_ptr: *mut u8, n128: usize) {
        let one: [u32; 4] = [1, 0, 0, 0];
        unsafe {
            asm!(
                ".fpu neon",
                "vld1.32 {{q4, q5}}, [{init}]!",
                "vld1.32 {{q6, q7}}, [{init}]",
                "vld1.32 {{q14}}, [{one}]",
                "3:",
                "vadd.i32 q15, q7, q14",
                "vmov q0, q4",
                "vmov q8, q4",
                "vmov q1, q5",
                "vmov q9, q5",
                "vmov q2, q6",
                "vmov q10, q6",
                "vmov q3, q7",
                "vmov q11, q15",
                "mov {rcnt}, #10",
                "4:",
                // Interleaved column round (Block A: q0..q3, Block B: q8..q11)
                "vadd.i32 q0, q0, q1",
                "vadd.i32 q8, q8, q9",
                "veor q3, q3, q0",
                "veor q11, q11, q8",
                "vrev32.16 q3, q3",
                "vrev32.16 q11, q11",
                "vadd.i32 q2, q2, q3",
                "vadd.i32 q10, q10, q11",
                "veor q1, q1, q2",
                "veor q9, q9, q10",
                "vshl.u32 q12, q1, #12",
                "vshl.u32 q13, q9, #12",
                "vshr.u32 q1, q1, #20",
                "vshr.u32 q9, q9, #20",
                "vorr q1, q1, q12",
                "vorr q9, q9, q13",
                "vadd.i32 q0, q0, q1",
                "vadd.i32 q8, q8, q9",
                "veor q3, q3, q0",
                "veor q11, q11, q8",
                "vshl.u32 q12, q3, #8",
                "vshl.u32 q13, q11, #8",
                "vshr.u32 q3, q3, #24",
                "vshr.u32 q11, q11, #24",
                "vorr q3, q3, q12",
                "vorr q11, q11, q13",
                "vadd.i32 q2, q2, q3",
                "vadd.i32 q10, q10, q11",
                "veor q1, q1, q2",
                "veor q9, q9, q10",
                "vshl.u32 q12, q1, #7",
                "vshl.u32 q13, q9, #7",
                "vshr.u32 q1, q1, #25",
                "vshr.u32 q9, q9, #25",
                "vorr q1, q1, q12",
                "vorr q9, q9, q13",
                // Diagonal shift
                "vext.8 q1, q1, q1, #4",
                "vext.8 q9, q9, q9, #4",
                "vext.8 q2, q2, q2, #8",
                "vext.8 q10, q10, q10, #8",
                "vext.8 q3, q3, q3, #12",
                "vext.8 q11, q11, q11, #12",
                // Interleaved diagonal round
                "vadd.i32 q0, q0, q1",
                "vadd.i32 q8, q8, q9",
                "veor q3, q3, q0",
                "veor q11, q11, q8",
                "vrev32.16 q3, q3",
                "vrev32.16 q11, q11",
                "vadd.i32 q2, q2, q3",
                "vadd.i32 q10, q10, q11",
                "veor q1, q1, q2",
                "veor q9, q9, q10",
                "vshl.u32 q12, q1, #12",
                "vshl.u32 q13, q9, #12",
                "vshr.u32 q1, q1, #20",
                "vshr.u32 q9, q9, #20",
                "vorr q1, q1, q12",
                "vorr q9, q9, q13",
                "vadd.i32 q0, q0, q1",
                "vadd.i32 q8, q8, q9",
                "veor q3, q3, q0",
                "veor q11, q11, q8",
                "vshl.u32 q12, q3, #8",
                "vshl.u32 q13, q11, #8",
                "vshr.u32 q3, q3, #24",
                "vshr.u32 q11, q11, #24",
                "vorr q3, q3, q12",
                "vorr q11, q11, q13",
                "vadd.i32 q2, q2, q3",
                "vadd.i32 q10, q10, q11",
                "veor q1, q1, q2",
                "veor q9, q9, q10",
                "vshl.u32 q12, q1, #7",
                "vshl.u32 q13, q9, #7",
                "vshr.u32 q1, q1, #25",
                "vshr.u32 q9, q9, #25",
                "vorr q1, q1, q12",
                "vorr q9, q9, q13",
                // Undiagonal shift
                "vext.8 q1, q1, q1, #12",
                "vext.8 q9, q9, q9, #12",
                "vext.8 q2, q2, q2, #8",
                "vext.8 q10, q10, q10, #8",
                "vext.8 q3, q3, q3, #4",
                "vext.8 q11, q11, q11, #4",
                "subs {rcnt}, {rcnt}, #1",
                "bne 4b",
                // Feed-forward add
                "vadd.i32 q0, q0, q4",
                "vadd.i32 q8, q8, q4",
                "vadd.i32 q1, q1, q5",
                "vadd.i32 q9, q9, q5",
                "vadd.i32 q2, q2, q6",
                "vadd.i32 q10, q10, q6",
                "vadd.i32 q3, q3, q7",
                "vadd.i32 q11, q11, q15",
                // XOR and store 128 bytes
                "vld1.8 {{q12, q13}}, [{ptr}]",
                "veor q0, q0, q12",
                "veor q1, q1, q13",
                "vst1.8 {{q0, q1}}, [{ptr}]!",
                "vld1.8 {{q12, q13}}, [{ptr}]",
                "veor q2, q2, q12",
                "veor q3, q3, q13",
                "vst1.8 {{q2, q3}}, [{ptr}]!",
                "vld1.8 {{q12, q13}}, [{ptr}]",
                "veor q8, q8, q12",
                "veor q9, q9, q13",
                "vst1.8 {{q8, q9}}, [{ptr}]!",
                "vld1.8 {{q12, q13}}, [{ptr}]",
                "veor q10, q10, q12",
                "veor q11, q11, q13",
                "vst1.8 {{q10, q11}}, [{ptr}]!",
                // Advance block counter by 2 (s3_a = s3_b + 1)
                "vadd.i32 q7, q15, q14",
                "subs {n128}, {n128}, #1",
                "bne 3b",
                init = inout(reg) init.as_ptr() => _,
                one = in(reg) one.as_ptr(),
                ptr = inout(reg) data_ptr => _,
                n128 = inout(reg) n128 => _,
                rcnt = out(reg) _,
                out("q0") _, out("q1") _, out("q2") _, out("q3") _,
                out("q4") _, out("q5") _, out("q6") _, out("q7") _,
                out("q8") _, out("q9") _, out("q10") _, out("q11") _,
                out("q12") _, out("q13") _, out("q14") _, out("q15") _,
                options(nostack),
            );
        }
    }

    pub fn chacha20_xor_neon(
        key: &[u8; KEY_LEN],
        mut counter: u32,
        nonce: &[u8; NONCE_LEN],
        data: &mut [u8],
    ) {
        let mut off = 0usize;
        let n128 = data.len() / 128;
        if n128 > 0 {
            let init = load_state(key, counter, nonce);
            unsafe {
                chacha20_xor_128_loop(&init, data.as_mut_ptr(), n128);
            }
            off = n128 * 128;
            counter = counter.wrapping_add((n128 * 2) as u32);
        }
        while off < data.len() {
            let mut tail_block = [0u8; 64];
            chacha20_block_neon(key, counter, nonce, &mut tail_block);
            counter = counter.wrapping_add(1);
            let take = (data.len() - off).min(64);
            for (b, &k) in data[off..off + take].iter_mut().zip(tail_block.iter()) {
                *b ^= k;
            }
            tail_block.zeroize();
            off += take;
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
    #[cfg(all(target_arch = "arm", feature = "arm-neon"))]
    {
        if neon::runtime_neon_available() {
            neon::chacha20_block_neon(key, counter, nonce, out);
            return;
        }
    }
    chacha20_block_scalar(key, counter, nonce, out);
}

#[inline]
pub fn chacha20_xor(key: &[u8; KEY_LEN], counter: u32, nonce: &[u8; NONCE_LEN], data: &mut [u8]) {
    #[cfg(all(target_arch = "arm", feature = "arm-neon"))]
    {
        if neon::runtime_neon_available() {
            neon::chacha20_xor_neon(key, counter, nonce, data);
            return;
        }
    }
    chacha20_xor_scalar(key, counter, nonce, data);
}

/// Returns `true` when compiled with `arm-neon` and the CPU advertises `HWCAP_NEON`.
pub fn neon_enabled() -> bool {
    #[cfg(all(target_arch = "arm", feature = "arm-neon"))]
    {
        neon::runtime_neon_available()
    }
    #[cfg(not(all(target_arch = "arm", feature = "arm-neon")))]
    {
        false
    }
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
    for len in [
        0usize, 1, 15, 16, 63, 64, 65, 127, 128, 129, 191, 192, 255, 256, 383, 520,
    ] {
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
        assert_eq!(
            &block[0..8],
            &[0x10, 0xf1, 0xe7, 0xe4, 0xd1, 0x3b, 0x59, 0x15]
        );
        assert_eq!(
            &block[56..64],
            &[0xcb, 0xd0, 0x83, 0xe8, 0xa2, 0x50, 0x3c, 0x4e]
        );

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
