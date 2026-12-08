// SPDX-License-Identifier: GPL-3.0-or-later
//! `cprxd` — Clean-room Wireless CarPlay Receiver Daemon (GPL-3.0-or-later).

mod config;
mod ipc;
mod log;
mod oem_icons;

use config::EnvConfig;
use cprx_hap::aead;
use cprx_hap::store::PairingStore;
use cprx_mfi::MfiProvider;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};

static SHUTDOWN: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_signal(_sig: libc::c_int) {
    SHUTDOWN.store(true, Ordering::SeqCst);
}

fn install_signal_handlers() {
    unsafe {
        libc::signal(libc::SIGTERM, handle_signal as *const () as libc::sighandler_t);
        libc::signal(libc::SIGINT, handle_signal as *const () as libc::sighandler_t);
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }
}

fn run_self_test_neon() -> ExitCode {
    let t0 = log::mono_us();
    match aead::self_test() {
        Ok(()) => {
            // Quick throughput sanity check on 1 MiB in-place encrypt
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
fn run_self_test_mfi(cfg: &EnvConfig) -> ExitCode {
    let t0 = log::mono_us();
    let mfi = match cprx_mfi::linux::LinuxMfiI2c::open_cached(
        &cfg.mfi_bus,
        Some(cprx_mfi::MFI_RESET_GPIO),
    ) {
        Ok(m) => m,
        Err(e) => {
            cprx_life!("CARPLAY_MFI_ERROR", "stage=init bus={} err={e}", cfg.mfi_bus);
            return ExitCode::FAILURE;
        }
    };
    let info = mfi.chip_info();
    let cert_len = mfi.certificate_der().len();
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
            cprx_life!("CARPLAY_MFI_ERROR", "stage=sign bus={} err={e}", cfg.mfi_bus);
            ExitCode::FAILURE
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn run_self_test_mfi(_cfg: &EnvConfig) -> ExitCode {
    cprx_err!("--self-test-mfi requires Linux I2C");
    ExitCode::FAILURE
}

fn main() -> ExitCode {
    install_signal_handlers();
    let cfg = EnvConfig::from_env();
    log::set_verbose(cfg.verbose);

    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--version" || a == "-V") {
        println!("cprxd {} (GPL-3.0-or-later, neon={})", env!("CARGO_PKG_VERSION"), aead::neon_enabled());
        return ExitCode::SUCCESS;
    }
    if args.iter().any(|a| a == "--self-test-neon") {
        return run_self_test_neon();
    }
    if args.iter().any(|a| a == "--self-test-mfi") {
        return run_self_test_mfi(&cfg);
    }
    if args.iter().any(|a| a == "--self-test") {
        if run_self_test_neon() != ExitCode::SUCCESS {
            return ExitCode::FAILURE;
        }
        return run_self_test_mfi(&cfg);
    }

    cprx_life!(
        "DAEMON_START",
        "version={} neon={} iface={} primary_input={:?}",
        env!("CARGO_PKG_VERSION"),
        aead::neon_enabled(),
        cfg.iface,
        cfg.primary_input
    );

    if let Err(e) = aead::self_test() {
        cprx_err!("AEAD self-test failed: {e}");
        return ExitCode::FAILURE;
    }

    let store = match PairingStore::load_with_bench_override(&cfg.homekit_path) {
        Ok(s) => {
            cprx_life!(
                "PAIRING_STORE_READY",
                "device_id={} paired_controllers={}",
                s.device_id(),
                s.paired_count()
            );
            s
        }
        Err(e) => {
            cprx_err!("PairingStore failed: {e}");
            return ExitCode::FAILURE;
        }
    };

    let _icons = oem_icons::load_oem_icons_from_dir(&cfg.oem_icon_dir);
    let _ = store;
    cprx_info!("M1 foundation initialized; waiting for shutdown signal");
    while !SHUTDOWN.load(Ordering::Relaxed) {
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    cprx_life!("DAEMON_EXIT", "reason=signal");
    ExitCode::SUCCESS
}
