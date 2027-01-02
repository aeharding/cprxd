// SPDX-License-Identifier: GPL-3.0-or-later
//! Standalone `--self-test-neon` and `--self-test-mfi` hardware/crypto diagnostics.

use crate::config::EnvConfig;
use crate::{cprx_err, cprx_life, log};
use cprx_hap::aead;
use std::process::ExitCode;

pub(crate) fn run_self_test_neon() -> ExitCode {
    let t0 = log::mono_us();
    match aead::self_test() {
        Ok(()) => {
            let key = [0x42u8; 32];
            let nonce = aead::hap_counter_nonce(0);
            let mut buf = vec![0x5Au8; 256 * 1024];
            let bench_t0 = log::mono_us();
            let mut tag = [0u8; 16];
            for _ in 0..4 {
                tag = aead::seal_in_place(&key, &nonce, b"aad", &mut buf);
            }
            let elapsed_us = log::mono_us().saturating_sub(bench_t0).max(1);
            let mb_s = (1_048_576.0 / (elapsed_us as f64)) * 1_000_000.0 / (1024.0 * 1024.0);
            cprx_life!(
                "SELF_TEST_NEON_PASS",
                "neon={} vectors=ok 1MiB_us={} throughput_MiB_s={:.1} tag0={:02x} total_us={}",
                aead::neon_enabled(),
                elapsed_us,
                mb_s,
                tag[0],
                log::mono_us().saturating_sub(t0)
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            cprx_err!("SELF_TEST_NEON_FAIL: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn run_self_test_mfi(cfg: &EnvConfig) -> ExitCode {
    use cprx_mfi::MfiProvider;

    let t0 = log::mono_us();
    let mfi = match cprx_mfi::linux::LinuxMfiI2c::open_cached(
        &cfg.mfi_bus,
        cprx_mfi::MFI_I2C_ADDR,
        cfg.mfi_reset_gpio,
    ) {
        Ok(m) => m,
        Err(e) => {
            cprx_life!(
                "CARPLAY_MFI_ERROR",
                "stage=init bus={} err={e}",
                cfg.mfi_bus
            );
            return ExitCode::FAILURE;
        }
    };
    let (info, cert_len) = match (mfi.chip_info(), mfi.certificate_der()) {
        (Ok(info), Ok(cert)) => (info, cert.len()),
        (Err(e), _) | (_, Err(e)) => {
            cprx_life!(
                "CARPLAY_MFI_ERROR",
                "stage=read bus={} err={e}",
                cfg.mfi_bus
            );
            return ExitCode::FAILURE;
        }
    };
    let t_cert = log::mono_us().saturating_sub(t0);

    let challenge = [0x42u8; 20];
    let t_sign0 = log::mono_us();
    match mfi.sign_challenge(&challenge) {
        Ok(sig) => {
            let t_sign = log::mono_us().saturating_sub(t_sign0);
            cprx_life!(
                "SELF_TEST_MFI_PASS",
                "bus={} dev_ver=0x{:02x} fw=0x{:02x} proto={}.{} dev_id=0x{:08x} cert_len={} sig_len={} init_ms={} sign_ms={}",
                cfg.mfi_bus,
                info.device_version,
                info.firmware_version,
                info.proto_major,
                info.proto_minor,
                info.device_id,
                cert_len,
                sig.len(),
                t_cert / 1000,
                t_sign / 1000
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            cprx_life!(
                "CARPLAY_MFI_ERROR",
                "stage=sign bus={} err={e}",
                cfg.mfi_bus
            );
            ExitCode::FAILURE
        }
    }
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn run_self_test_mfi(_cfg: &EnvConfig) -> ExitCode {
    cprx_err!("--self-test-mfi requires Linux I2C");
    ExitCode::FAILURE
}
