// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use crate::protocol::{SIGN_INITIAL_WAIT, SIGN_MAX_POLLS};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::thread;
use std::time::Duration;

struct FakeMfiBus {
    device_version: u8,
    cert: Vec<u8>,
    challenge: Vec<u8>,
    sig: Vec<u8>,
    status_polls_before_ready: usize,
    status_io_errors_before_ok: usize,
    inject_error: Option<u8>,
    cert_page_reads: usize,
    read_log: Vec<(u8, usize)>,
    sign_waits: Mutex<Vec<Duration>>,
}

impl FakeMfiBus {
    fn new(cert_len: usize) -> Self {
        let cert: Vec<u8> = (0..cert_len).map(|i| (i * 31 + 7) as u8).collect();
        let sig: Vec<u8> = (0..128).map(|i| (0xA0u8).wrapping_add(i as u8)).collect();
        Self {
            device_version: 0x05,
            cert,
            challenge: Vec::new(),
            sig,
            status_polls_before_ready: 1,
            status_io_errors_before_ok: 0,
            inject_error: None,
            cert_page_reads: 0,
            read_log: Vec::new(),
            sign_waits: Mutex::new(Vec::new()),
        }
    }
}

impl MfiBus for FakeMfiBus {
    fn write_reg(&mut self, reg: u8, data: &[u8]) -> Result<(), MfiError> {
        match reg {
            REG_CHALLENGE_LEN => assert_eq!(data.len(), 2),
            REG_CHALLENGE_DATA => self.challenge = data.to_vec(),
            REG_AUTH_CTRL_STATUS => assert_eq!(data, &[0x01]),
            _ => return Err(MfiError::Io(format!("unexpected write reg 0x{reg:02x}"))),
        }
        Ok(())
    }

    fn read_reg(&mut self, reg: u8, buf: &mut [u8]) -> Result<(), MfiError> {
        self.read_log.push((reg, buf.len()));
        match reg {
            REG_DEVICE_VERSION => {
                assert_eq!(buf.len(), 2, "must read 0x00 as 2-byte block");
                buf.copy_from_slice(&[self.device_version, 0x01]);
            }
            REG_FIRMWARE_VERSION => {
                return Err(MfiError::Io(
                    "standalone read of reg 0x01 wedges ver=0x03 SDA".into(),
                ));
            }
            REG_AUTH_PROTO_MAJOR => {
                assert_eq!(buf.len(), 2, "must read 0x02 as 2-byte block");
                buf.copy_from_slice(&[0x02, 0x00]);
            }
            REG_AUTH_PROTO_MINOR => {
                return Err(MfiError::Io(
                    "standalone read of reg 0x03 must not be issued".into(),
                ));
            }
            REG_DEVICE_ID => buf.copy_from_slice(&0x0000_0200u32.to_be_bytes()),
            REG_CERT_DATA_LEN => buf.copy_from_slice(&(self.cert.len() as u16).to_be_bytes()),
            REG_ERROR_CODE => buf[0] = self.inject_error.unwrap_or(0),
            REG_AUTH_CTRL_STATUS => {
                if self.status_io_errors_before_ok > 0 {
                    self.status_io_errors_before_ok -= 1;
                    return Err(MfiError::Io("transient busy NACK on 0x10".into()));
                }
                if self.inject_error.is_some() {
                    buf[0] = 0x80;
                } else if self.status_polls_before_ready > 0 {
                    self.status_polls_before_ready -= 1;
                    buf[0] = 0x00;
                } else {
                    buf[0] = 0x10;
                }
            }
            REG_CHALLENGE_RESP_LEN => {
                buf.copy_from_slice(&(self.sig.len() as u16).to_be_bytes());
            }
            REG_CHALLENGE_RESP_DATA => buf.copy_from_slice(&self.sig[..buf.len()]),
            r if (REG_CERT_DATA_PAGE0..=0x3A).contains(&r) => {
                self.cert_page_reads += 1;
                let page = usize::from(r - REG_CERT_DATA_PAGE0);
                let start = page * MFI_CERT_PAGE_BYTES;
                buf.copy_from_slice(&self.cert[start..start + buf.len()]);
            }
            _ => return Err(MfiError::Io(format!("unexpected read reg 0x{reg:02x}"))),
        }
        Ok(())
    }

    fn sign_wait(&self, dur: Duration) {
        self.sign_waits.lock().unwrap().push(dur);
    }
}

#[test]
fn caches_multipage_certificate_once_and_signs_challenge() {
    let bus = FakeMfiBus::new(932);
    let expected_cert = bus.cert.clone();
    let expected_sig = bus.sig.clone();

    let mfi = CachedMfi::init(bus).expect("init MFi");
    let info = mfi.chip_info().expect("chip_info");
    assert_eq!(info.device_version, 0x05);
    assert_eq!(info.proto_major, 0x02);
    assert_eq!(info.device_id, 0x0000_0200);
    assert_eq!(
        mfi.certificate_der().expect("cert"),
        expected_cert.as_slice()
    );

    // 932 bytes = ceil(932/128) = 8 page reads, cached forever in RAM.
    assert_eq!(mfi.bus.lock().unwrap().cert_page_reads, 8);
    let _ = mfi.certificate_der().expect("cert cached");
    assert_eq!(mfi.bus.lock().unwrap().cert_page_reads, 8);

    let challenge = [0x42u8; 20];
    let sig = mfi.sign_challenge(&challenge).expect("sign challenge");
    assert_eq!(sig, expected_sig);
    assert_eq!(mfi.bus.lock().unwrap().challenge, challenge);
}

#[test]
fn rejects_invalid_cert_and_challenge_lengths_and_coprocessor_error() {
    let bad_cert = FakeMfiBus::new(32);
    assert!(matches!(
        CachedMfi::init(bad_cert),
        Err(MfiError::InvalidCertificateLength(32))
    ));

    let mut err_bus = FakeMfiBus::new(256);
    err_bus.inject_error = Some(0x04);
    let mfi = CachedMfi::init(err_bus).unwrap();
    assert!(matches!(
        mfi.sign_challenge(&[]),
        Err(MfiError::InvalidChallengeLength(0))
    ));
    assert!(matches!(
        mfi.sign_challenge(&[0x11; 20]),
        Err(MfiError::CoprocessorError {
            status: 0x80,
            error_code: 0x04
        })
    ));
}

#[test]
fn probe_chip_info_uses_2byte_block_reads_and_never_reads_reg_0x01_directly() {
    let mut bus = FakeMfiBus::new(908);
    bus.device_version = 0x03;
    let expected_cert = bus.cert.clone();

    let mfi = CachedMfi::init(bus).expect("2-byte block probe must succeed on ver=0x03");
    let info = mfi.chip_info().expect("chip_info");
    assert_eq!(info.device_version, 0x03);
    assert_eq!(info.firmware_version, 0x01);
    assert_eq!(info.proto_major, 0x02);
    assert_eq!(info.proto_minor, 0x00);
    assert_eq!(info.device_id, 0x0000_0200);
    assert_eq!(info.cert_len, 908);
    assert_eq!(
        mfi.certificate_der().expect("cert"),
        expected_cert.as_slice()
    );

    let inner = mfi.bus.lock().unwrap();
    assert_eq!(
        &inner.read_log[..4],
        &[
            (REG_DEVICE_VERSION, 2),
            (REG_AUTH_PROTO_MAJOR, 2),
            (REG_DEVICE_ID, 4),
            (REG_CERT_DATA_LEN, 2),
        ]
    );
    assert!(
        !inner
            .read_log
            .iter()
            .any(|&(r, _)| r == REG_FIRMWARE_VERSION || r == REG_AUTH_PROTO_MINOR),
        "probe_chip_info must NEVER issue direct reads of 0x01 or 0x03: {:?}",
        inner.read_log
    );
}

#[test]
fn sign_challenge_poll_budget_exceeds_one_second_and_tolerates_slow_rsa() {
    let mut slow_bus = FakeMfiBus::new(908);
    slow_bus.device_version = 0x03;
    slow_bus.status_polls_before_ready = 30;
    slow_bus.status_io_errors_before_ok = 1;
    let expected_sig = slow_bus.sig.clone();

    let mfi = CachedMfi::init(slow_bus).unwrap();
    let sig = mfi
        .sign_challenge(&[0x5A; 20])
        .expect("slow ~265 ms ver=0x03 RSA sign must succeed cleanly");
    assert_eq!(sig, expected_sig);

    let mut timeout_bus = FakeMfiBus::new(256);
    timeout_bus.status_polls_before_ready = usize::MAX;
    let mfi_to = CachedMfi::init(timeout_bus).unwrap();
    assert!(matches!(
        mfi_to.sign_challenge(&[0x5B; 20]),
        Err(MfiError::SignTimeout { last_status: 0x00 })
    ));
    let waits = mfi_to
        .bus
        .lock()
        .unwrap()
        .sign_waits
        .lock()
        .unwrap()
        .clone();
    assert_eq!(waits[0], SIGN_INITIAL_WAIT);
    assert_eq!(waits.len(), SIGN_MAX_POLLS);
    let total_wait: Duration = waits.into_iter().sum();
    assert!(
        total_wait >= Duration::from_millis(1_000),
        "sign poll budget must cover >= 1,000 ms, got {total_wait:?}"
    );
}

#[test]
fn lazy_mfi_provider_resolves_background_init_without_blocking_spawn() {
    let cert = vec![0x30u8; 256];
    let sig = vec![0x99u8; 128];
    let cert_c = cert.clone();
    let sig_c = sig.clone();
    let lazy = LazyMfiProvider::spawn(
        move || {
            thread::sleep(Duration::from_millis(10));
            Ok(
                Arc::new(MockMfiProvider::new(cert_c.clone(), sig_c.clone()))
                    as Arc<dyn MfiProvider>,
            )
        },
        |_| {},
    );
    assert_eq!(lazy.certificate_der().expect("cert"), cert.as_slice());
    assert_eq!(lazy.sign_challenge(&[0xAA; 20]).unwrap(), sig);
}

#[test]
fn lazy_mfi_provider_fails_loud_on_init_error_and_recovers_after_cooldown() {
    let cert = vec![0x30u8; 256];
    let sig = vec![0x77u8; 128];
    let cert_c = cert.clone();
    let sig_c = sig.clone();
    let init_calls = Arc::new(AtomicUsize::new(0));
    let init_calls_c = Arc::clone(&init_calls);
    let (done_tx, done_rx) = std::sync::mpsc::channel();

    let lazy = LazyMfiProvider::spawn_with_cooldown(
        move || {
            let n = init_calls_c.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                Err("transient EAGAIN on reg 0x02".to_string())
            } else {
                Ok(
                    Arc::new(MockMfiProvider::new(cert_c.clone(), sig_c.clone()))
                        as Arc<dyn MfiProvider>,
                )
            }
        },
        move |res| {
            let _ = done_tx.send(res.is_ok());
        },
        Duration::from_millis(40),
    );

    assert!(
        !done_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("first init callback")
    );
    assert_eq!(init_calls.load(Ordering::SeqCst), 1);

    // Every method MUST fail loudly during cooldown (never return empty cert or zeroed chip info).
    assert!(matches!(lazy.certificate_der(), Err(MfiError::Io(ref m)) if m.contains("EAGAIN")));
    assert!(matches!(lazy.chip_info(), Err(MfiError::Io(ref m)) if m.contains("EAGAIN")));
    assert!(matches!(
        lazy.sign_challenge(&[0x11; 20]),
        Err(MfiError::Io(ref m)) if m.contains("EAGAIN")
    ));
    assert_eq!(init_calls.load(Ordering::SeqCst), 1);

    // After cooldown expires, recovery succeeds once and caches permanently in OnceLock.
    thread::sleep(Duration::from_millis(55));
    assert_eq!(
        lazy.certificate_der().expect("recovered cert"),
        cert.as_slice()
    );
    assert_eq!(
        lazy.chip_info().expect("recovered info").device_version,
        0x05
    );
    assert_eq!(lazy.sign_challenge(&[0x22; 20]).unwrap(), sig);
    assert_eq!(init_calls.load(Ordering::SeqCst), 2);
    assert!(
        done_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("second init callback")
    );

    thread::sleep(Duration::from_millis(55));
    assert_eq!(
        lazy.certificate_der().expect("cached cert"),
        cert.as_slice()
    );
    assert_eq!(lazy.sign_challenge(&[0x33; 20]).unwrap(), sig);
    assert_eq!(init_calls.load(Ordering::SeqCst), 2);
}

#[test]
fn lazy_mfi_provider_deduplicates_concurrent_recovery_attempts() {
    let cert = vec![0x30u8; 192];
    let sig = vec![0x55u8; 128];
    let cert_c = cert.clone();
    let sig_c = sig.clone();
    let init_calls = Arc::new(AtomicUsize::new(0));
    let init_calls_c = Arc::clone(&init_calls);
    let (done_tx, done_rx) = std::sync::mpsc::channel();

    let lazy = LazyMfiProvider::spawn_with_cooldown(
        move || {
            let n = init_calls_c.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                Err("startup EAGAIN".to_string())
            } else {
                thread::sleep(Duration::from_millis(25));
                Ok(
                    Arc::new(MockMfiProvider::new(cert_c.clone(), sig_c.clone()))
                        as Arc<dyn MfiProvider>,
                )
            }
        },
        move |res| {
            let _ = done_tx.send(res.is_ok());
        },
        Duration::from_millis(10),
    );

    assert!(
        !done_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("startup failure callback")
    );
    thread::sleep(Duration::from_millis(20));

    let barrier = Arc::new(Barrier::new(4));
    let mut handles = Vec::new();
    for _ in 0..4 {
        let l = Arc::clone(&lazy);
        let b = Arc::clone(&barrier);
        let exp_cert = cert.clone();
        let exp_sig = sig.clone();
        handles.push(thread::spawn(move || {
            b.wait();
            assert_eq!(l.certificate_der().expect("cert"), exp_cert.as_slice());
            assert_eq!(l.sign_challenge(&[0xAB; 20]).unwrap(), exp_sig);
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    assert_eq!(init_calls.load(Ordering::SeqCst), 2);
}
