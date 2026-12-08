// SPDX-License-Identifier: GPL-3.0-or-later
//! Hardware Apple MFi 2.0C Authentication Coprocessor driver (`/dev/i2c-2 @ 0x10`).
//!
//! Implements the exact wire protocol specified in `docs/WIRE_SPEC.md` §2:
//! - Wake/reset pulse on `GPIO1_IO16` (`0` for 30 ms, then `1` for 35 ms).
//! - Separate STOP-START single-message `I2C_RDWR` transactions with retry-on-NACK
//!   (up to 80 attempts × 5 ms) for i.MX6 `i2c-imx` compatibility.
//! - Boot-once cached DER X.509 certificate read (128-byte page reads `0x31..=0x3A`).
//! - Mutex-serialized hardware RSA challenge signing (`0x20`/`0x21`/`0x10`/`0x11`/`0x12`).

use std::fmt;
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::thread;
use std::time::Duration;

pub const DEFAULT_MFI_I2C_DEV: &str = "/dev/i2c-2";
pub const MFI_I2C_ADDR: u16 = 0x10;
pub const MFI_RESET_GPIO: u32 = 16;

pub const REG_DEVICE_VERSION: u8 = 0x00;
pub const REG_FIRMWARE_VERSION: u8 = 0x01;
pub const REG_AUTH_PROTO_MAJOR: u8 = 0x02;
pub const REG_AUTH_PROTO_MINOR: u8 = 0x03;
pub const REG_DEVICE_ID: u8 = 0x04;
pub const REG_ERROR_CODE: u8 = 0x05;
pub const REG_AUTH_CTRL_STATUS: u8 = 0x10;
pub const REG_CHALLENGE_RESP_LEN: u8 = 0x11;
pub const REG_CHALLENGE_RESP_DATA: u8 = 0x12;
pub const REG_CHALLENGE_LEN: u8 = 0x20;
pub const REG_CHALLENGE_DATA: u8 = 0x21;
pub const REG_CERT_DATA_LEN: u8 = 0x30;
pub const REG_CERT_DATA_PAGE0: u8 = 0x31;

pub const MFI_CERT_PAGE_BYTES: usize = 128;
pub const MFI_CERT_MIN_BYTES: usize = 64;
pub const MFI_CERT_MAX_BYTES: usize = 1280;
pub const MFI_SIG_MAX_BYTES: usize = 256;
pub const MFI_CHALLENGE_MAX_BYTES: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MfiChipInfo {
    pub device_version: u8,
    pub firmware_version: u8,
    pub proto_major: u8,
    pub proto_minor: u8,
    pub device_id: u32,
    pub cert_len: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MfiError {
    Io(String),
    InvalidCertificateLength(usize),
    InvalidChallengeLength(usize),
    InvalidSignatureLength(usize),
    CoprocessorError { status: u8, error_code: u8 },
    SignTimeout { last_status: u8 },
}

impl fmt::Display for MfiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(msg) => write!(f, "MFi I/O error: {msg}"),
            Self::InvalidCertificateLength(n) => {
                write!(f, "invalid MFi certificate length {n} (expected 64..=1280)")
            }
            Self::InvalidChallengeLength(n) => {
                write!(f, "invalid MFi challenge length {n} (expected 1..=128)")
            }
            Self::InvalidSignatureLength(n) => {
                write!(f, "invalid MFi signature length {n} (expected 1..=256)")
            }
            Self::CoprocessorError { status, error_code } => {
                write!(
                    f,
                    "MFi coprocessor error: status=0x{status:02x} error_code=0x{error_code:02x}"
                )
            }
            Self::SignTimeout { last_status } => {
                write!(
                    f,
                    "MFi signature timed out (last_status=0x{last_status:02x})"
                )
            }
        }
    }
}

impl std::error::Error for MfiError {}

/// Low-level register bus abstraction for MFi 2.0C (real Linux I2C or deterministic mock).
pub trait MfiBus: Send {
    fn write_reg(&mut self, reg: u8, data: &[u8]) -> Result<(), MfiError>;
    fn read_reg(&mut self, reg: u8, buf: &mut [u8]) -> Result<(), MfiError>;
    /// Wait between initiating RSA signing (`0x10 = 0x01`) and polling status.
    fn sign_wait(&self, dur: Duration) {
        thread::sleep(dur);
    }
}

/// High-level MFi authentication provider consumed by `cprx-iap2` and `cprx-hap`.
pub trait MfiProvider: Send + Sync {
    fn chip_info(&self) -> MfiChipInfo;
    fn certificate_der(&self) -> &[u8];
    fn sign_challenge(&self, challenge: &[u8]) -> Result<Vec<u8>, MfiError>;
}

/// Boot-once cached, mutex-serialized MFi 2.0C driver.
pub struct CachedMfi<B: MfiBus> {
    bus: Mutex<B>,
    info: MfiChipInfo,
    cert_der: Vec<u8>,
}

impl<B: MfiBus> CachedMfi<B> {
    /// Probes chip metadata and reads + caches the factory DER X.509 certificate once.
    pub fn init(mut bus: B) -> Result<Self, MfiError> {
        let info = probe_chip_info(&mut bus)?;
        let cert_der = read_certificate_pages(&mut bus, info.cert_len)?;
        Ok(Self {
            bus: Mutex::new(bus),
            info,
            cert_der,
        })
    }

    pub fn into_shared(self) -> Arc<dyn MfiProvider>
    where
        B: 'static,
    {
        Arc::new(self)
    }
}

impl<B: MfiBus> MfiProvider for CachedMfi<B> {
    fn chip_info(&self) -> MfiChipInfo {
        self.info.clone()
    }

    fn certificate_der(&self) -> &[u8] {
        &self.cert_der
    }

    fn sign_challenge(&self, challenge: &[u8]) -> Result<Vec<u8>, MfiError> {
        if challenge.is_empty() || challenge.len() > MFI_CHALLENGE_MAX_BYTES {
            return Err(MfiError::InvalidChallengeLength(challenge.len()));
        }
        let mut bus = self
            .bus
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        sign_challenge_on_bus(&mut *bus, challenge)
    }
}

/// Background-initialized MFi provider that hides the ~325 ms GPIO wake + I2C cert read
/// off the cold-boot critical path while transparently blocking callers only if MFi is
/// actually needed before initialization completes.
pub struct LazyMfiProvider {
    ready: Arc<OnceLock<Result<Arc<dyn MfiProvider>, String>>>,
    wait: Arc<(Mutex<bool>, Condvar)>,
}

impl LazyMfiProvider {
    pub fn spawn<FInit, FDone>(init_fn: FInit, on_done: FDone) -> Arc<Self>
    where
        FInit: FnOnce() -> Result<Arc<dyn MfiProvider>, String> + Send + 'static,
        FDone: FnOnce(&Result<Arc<dyn MfiProvider>, String>) + Send + 'static,
    {
        let ready = Arc::new(OnceLock::new());
        let wait = Arc::new((Mutex::new(false), Condvar::new()));
        let ready_t = Arc::clone(&ready);
        let wait_t = Arc::clone(&wait);

        if let Err(e) = thread::Builder::new()
            .name("cprx-mfi-init".into())
            .spawn(move || {
                let res = init_fn();
                on_done(&res);
                let _ = ready_t.set(res);
                let (lock, cv) = &*wait_t;
                let mut done = lock.lock().unwrap_or_else(|p| p.into_inner());
                *done = true;
                cv.notify_all();
            })
        {
            let _ = ready.set(Err(format!("spawn cprx-mfi-init failed: {e}")));
            let (lock, cv) = &*wait;
            let mut done = lock.lock().unwrap_or_else(|p| p.into_inner());
            *done = true;
            cv.notify_all();
        }

        Arc::new(Self { ready, wait })
    }

    fn wait_ready(&self) -> &Result<Arc<dyn MfiProvider>, String> {
        if let Some(res) = self.ready.get() {
            return res;
        }
        let (lock, cv) = &*self.wait;
        let mut done = lock.lock().unwrap_or_else(|p| p.into_inner());
        while !*done {
            done = cv.wait(done).unwrap_or_else(|p| p.into_inner());
        }
        // Guaranteed set before `*done = true`
        self.ready
            .get()
            .expect("LazyMfiProvider signaled without value")
    }
}

impl MfiProvider for LazyMfiProvider {
    fn chip_info(&self) -> MfiChipInfo {
        match self.wait_ready() {
            Ok(p) => p.chip_info(),
            Err(_) => MfiChipInfo {
                device_version: 0,
                firmware_version: 0,
                proto_major: 0,
                proto_minor: 0,
                device_id: 0,
                cert_len: 0,
            },
        }
    }

    fn certificate_der(&self) -> &[u8] {
        match self.wait_ready() {
            Ok(p) => p.certificate_der(),
            Err(_) => &[],
        }
    }

    fn sign_challenge(&self, challenge: &[u8]) -> Result<Vec<u8>, MfiError> {
        match self.wait_ready() {
            Ok(p) => p.sign_challenge(challenge),
            Err(msg) => Err(MfiError::Io(msg.clone())),
        }
    }
}

fn probe_chip_info<B: MfiBus>(bus: &mut B) -> Result<MfiChipInfo, MfiError> {
    let mut b = [0u8; 1];
    bus.read_reg(REG_DEVICE_VERSION, &mut b)?;
    let device_version = b[0];
    bus.read_reg(REG_FIRMWARE_VERSION, &mut b)?;
    let firmware_version = b[0];
    bus.read_reg(REG_AUTH_PROTO_MAJOR, &mut b)?;
    let proto_major = b[0];
    bus.read_reg(REG_AUTH_PROTO_MINOR, &mut b)?;
    let proto_minor = b[0];
    let mut dev_id = [0u8; 4];
    bus.read_reg(REG_DEVICE_ID, &mut dev_id)?;
    let device_id = u32::from_be_bytes(dev_id);
    let mut clen = [0u8; 2];
    bus.read_reg(REG_CERT_DATA_LEN, &mut clen)?;
    let cert_len = u16::from_be_bytes(clen);
    Ok(MfiChipInfo {
        device_version,
        firmware_version,
        proto_major,
        proto_minor,
        device_id,
        cert_len,
    })
}

fn read_certificate_pages<B: MfiBus>(bus: &mut B, cert_len: u16) -> Result<Vec<u8>, MfiError> {
    let total = usize::from(cert_len);
    if !(MFI_CERT_MIN_BYTES..=MFI_CERT_MAX_BYTES).contains(&total) {
        return Err(MfiError::InvalidCertificateLength(total));
    }
    let mut cert = vec![0u8; total];
    let mut offset = 0usize;
    let mut page: u8 = 0;
    while offset < total {
        let chunk = (total - offset).min(MFI_CERT_PAGE_BYTES);
        let reg = REG_CERT_DATA_PAGE0 + page;
        bus.read_reg(reg, &mut cert[offset..offset + chunk])?;
        offset += chunk;
        page += 1;
    }
    Ok(cert)
}

fn sign_challenge_on_bus<B: MfiBus>(bus: &mut B, challenge: &[u8]) -> Result<Vec<u8>, MfiError> {
    let clen = (challenge.len() as u16).to_be_bytes();
    bus.write_reg(REG_CHALLENGE_LEN, &clen)?;
    bus.write_reg(REG_CHALLENGE_DATA, challenge)?;
    bus.write_reg(REG_AUTH_CTRL_STATUS, &[0x01])?;

    // CP 2.0C typically computes RSA-1024 PKCS#1 v1.5 in 15-35 ms.
    bus.sign_wait(Duration::from_millis(15));

    let mut last_status = 0u8;
    for _ in 0..100 {
        let mut status = [0u8; 1];
        bus.read_reg(REG_AUTH_CTRL_STATUS, &mut status)?;
        last_status = status[0];
        if (last_status & 0x80) != 0 {
            let mut err = [0u8; 1];
            let _ = bus.read_reg(REG_ERROR_CODE, &mut err);
            return Err(MfiError::CoprocessorError {
                status: last_status,
                error_code: err[0],
            });
        }
        let proc_result = (last_status >> 4) & 0x07;
        if proc_result == 0x01 {
            let mut rlen_b = [0u8; 2];
            bus.read_reg(REG_CHALLENGE_RESP_LEN, &mut rlen_b)?;
            let rlen = usize::from(u16::from_be_bytes(rlen_b));
            if rlen == 0 || rlen > MFI_SIG_MAX_BYTES {
                return Err(MfiError::InvalidSignatureLength(rlen));
            }
            let mut sig = vec![0u8; rlen];
            bus.read_reg(REG_CHALLENGE_RESP_DATA, &mut sig)?;
            return Ok(sig);
        }
        bus.sign_wait(Duration::from_millis(2));
    }

    Err(MfiError::SignTimeout { last_status })
}

#[cfg(target_os = "linux")]
pub mod linux {
    use super::*;
    use std::fs::OpenOptions;
    use std::os::unix::io::AsRawFd;

    const I2C_RDWR: libc::c_ulong = 0x0707;
    const I2C_M_RD: u16 = 0x0001;
    const MAX_NACK_RETRIES: usize = 150;
    const NACK_RETRY_SLEEP: Duration = Duration::from_millis(1);
    const SELECT_TO_READ_DELAY: Duration = Duration::from_micros(500);

    #[repr(C)]
    struct I2cMsg {
        addr: u16,
        flags: u16,
        len: u16,
        buf: *mut u8,
    }

    #[repr(C)]
    struct I2cRdwr {
        msgs: *mut I2cMsg,
        nmsgs: u32,
    }

    pub struct LinuxMfiI2c {
        file: std::fs::File,
        addr: u16,
    }

    impl LinuxMfiI2c {
        /// Exact `GPIO1_IO16` wake pulse: LOW 30 ms -> HIGH 35 ms.
        pub fn wake_gpio_pulse(gpio: u32) {
            let _ = std::fs::write("/sys/class/gpio/export", format!("{gpio}\n"));
            let base = format!("/sys/class/gpio/gpio{gpio}");
            let _ = std::fs::write(format!("{base}/direction"), "out\n");
            let _ = std::fs::write(format!("{base}/value"), "0\n");
            thread::sleep(Duration::from_millis(30));
            let _ = std::fs::write(format!("{base}/value"), "1\n");
            thread::sleep(Duration::from_millis(35));
        }

        pub fn open(dev: &str, addr: u16) -> Result<Self, MfiError> {
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .open(dev)
                .map_err(|e| MfiError::Io(format!("open {dev}: {e}")))?;
            Ok(Self { file, addr })
        }

        /// Opens MFi 2.0C, pulsing `GPIO1_IO16` first if wake is enabled, and returns a
        /// boot-once cached provider.
        pub fn open_cached(dev: &str, wake_gpio: Option<u32>) -> Result<CachedMfi<Self>, MfiError> {
            if let Some(gpio) = wake_gpio {
                Self::wake_gpio_pulse(gpio);
            }
            let bus = Self::open(dev, MFI_I2C_ADDR)?;
            CachedMfi::init(bus)
        }

        fn xfer_one(&self, flags: u16, buf: &mut [u8]) -> std::io::Result<()> {
            let mut msg = I2cMsg {
                addr: self.addr,
                flags,
                len: buf.len() as u16,
                buf: buf.as_mut_ptr(),
            };
            let mut rdwr = I2cRdwr {
                msgs: &mut msg,
                nmsgs: 1,
            };
            let rc = unsafe { libc::ioctl(self.file.as_raw_fd(), I2C_RDWR as _, &mut rdwr) };
            if rc < 0 {
                Err(std::io::Error::last_os_error())
            } else {
                Ok(())
            }
        }
    }

    impl MfiBus for LinuxMfiI2c {
        fn write_reg(&mut self, reg: u8, data: &[u8]) -> Result<(), MfiError> {
            let mut payload = Vec::with_capacity(1 + data.len());
            payload.push(reg);
            payload.extend_from_slice(data);
            let mut last_err = std::io::Error::other("I2C NACK");
            for _ in 0..MAX_NACK_RETRIES {
                match self.xfer_one(0, &mut payload) {
                    Ok(()) => return Ok(()),
                    Err(e) => last_err = e,
                }
                thread::sleep(NACK_RETRY_SLEEP);
            }
            Err(MfiError::Io(format!(
                "write reg 0x{reg:02x} failed after {MAX_NACK_RETRIES} attempts: {last_err}"
            )))
        }

        fn read_reg(&mut self, reg: u8, buf: &mut [u8]) -> Result<(), MfiError> {
            let mut reg_b = [reg];
            let mut selected = false;
            let mut last_err = std::io::Error::other("I2C NACK");
            for _ in 0..MAX_NACK_RETRIES {
                match self.xfer_one(0, &mut reg_b) {
                    Ok(()) => {
                        selected = true;
                        break;
                    }
                    Err(e) => last_err = e,
                }
                thread::sleep(NACK_RETRY_SLEEP);
            }
            if !selected {
                return Err(MfiError::Io(format!(
                    "select reg 0x{reg:02x} failed after {MAX_NACK_RETRIES} attempts: {last_err}"
                )));
            }
            // MFi 2.0C needs ~500 us turnaround after register select to ACK on try #1
            thread::sleep(SELECT_TO_READ_DELAY);
            for _ in 0..MAX_NACK_RETRIES {
                match self.xfer_one(I2C_M_RD, buf) {
                    Ok(()) => return Ok(()),
                    Err(e) => last_err = e,
                }
                thread::sleep(NACK_RETRY_SLEEP);
            }
            Err(MfiError::Io(format!(
                "read reg 0x{reg:02x} failed after {MAX_NACK_RETRIES} attempts: {last_err}"
            )))
        }
    }
}

/// Deterministic in-memory MFi coprocessor mock for host unit tests.
#[derive(Debug, Clone)]
pub struct MockMfiProvider {
    pub info: MfiChipInfo,
    pub cert_der: Vec<u8>,
    pub fixed_sig: Vec<u8>,
    pub sign_calls: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl MockMfiProvider {
    pub fn new(cert_der: Vec<u8>, fixed_sig: Vec<u8>) -> Self {
        Self {
            info: MfiChipInfo {
                device_version: 0x05,
                firmware_version: 0x01,
                proto_major: 0x02,
                proto_minor: 0x00,
                device_id: 0x0000_0200,
                cert_len: cert_der.len() as u16,
            },
            cert_der,
            fixed_sig,
            sign_calls: Arc::new(Mutex::new(Vec::new())),
        }
    }
}

impl MfiProvider for MockMfiProvider {
    fn chip_info(&self) -> MfiChipInfo {
        self.info.clone()
    }

    fn certificate_der(&self) -> &[u8] {
        &self.cert_der
    }

    fn sign_challenge(&self, challenge: &[u8]) -> Result<Vec<u8>, MfiError> {
        if challenge.is_empty() || challenge.len() > MFI_CHALLENGE_MAX_BYTES {
            return Err(MfiError::InvalidChallengeLength(challenge.len()));
        }
        self.sign_calls
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(challenge.to_vec());
        Ok(self.fixed_sig.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FakeMfiBus {
        cert: Vec<u8>,
        challenge: Vec<u8>,
        sig: Vec<u8>,
        status_polls_before_ready: usize,
        inject_error: Option<u8>,
        cert_page_reads: usize,
    }

    impl FakeMfiBus {
        fn new(cert_len: usize) -> Self {
            let cert: Vec<u8> = (0..cert_len).map(|i| (i * 31 + 7) as u8).collect();
            let sig: Vec<u8> = (0..128).map(|i| (0xA0u8).wrapping_add(i as u8)).collect();
            Self {
                cert,
                challenge: Vec::new(),
                sig,
                status_polls_before_ready: 1,
                inject_error: None,
                cert_page_reads: 0,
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
            match reg {
                REG_DEVICE_VERSION => buf[0] = 0x05,
                REG_FIRMWARE_VERSION => buf[0] = 0x01,
                REG_AUTH_PROTO_MAJOR => buf[0] = 0x02,
                REG_AUTH_PROTO_MINOR => buf[0] = 0x00,
                REG_DEVICE_ID => buf.copy_from_slice(&0x0000_0200u32.to_be_bytes()),
                REG_CERT_DATA_LEN => buf.copy_from_slice(&(self.cert.len() as u16).to_be_bytes()),
                REG_ERROR_CODE => buf[0] = self.inject_error.unwrap_or(0),
                REG_AUTH_CTRL_STATUS => {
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

        fn sign_wait(&self, _dur: Duration) {}
    }

    #[test]
    fn caches_multipage_certificate_once_and_signs_challenge() {
        let bus = FakeMfiBus::new(932);
        let expected_cert = bus.cert.clone();
        let expected_sig = bus.sig.clone();

        let mfi = CachedMfi::init(bus).expect("init MFi");
        assert_eq!(mfi.chip_info().device_version, 0x05);
        assert_eq!(mfi.chip_info().proto_major, 0x02);
        assert_eq!(mfi.chip_info().device_id, 0x0000_0200);
        assert_eq!(mfi.certificate_der(), expected_cert.as_slice());

        // 932 bytes = ceil(932/128) = 8 page reads, cached forever.
        assert_eq!(mfi.bus.lock().unwrap().cert_page_reads, 8);
        let _ = mfi.certificate_der();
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
    fn lazy_mfi_provider_resolves_background_init_without_blocking_spawn() {
        let cert = vec![0x30u8; 256];
        let sig = vec![0x99u8; 128];
        let cert_c = cert.clone();
        let sig_c = sig.clone();
        let lazy = LazyMfiProvider::spawn(
            move || {
                thread::sleep(Duration::from_millis(10));
                Ok(Arc::new(MockMfiProvider::new(cert_c, sig_c)) as Arc<dyn MfiProvider>)
            },
            |_| {},
        );
        assert_eq!(lazy.certificate_der(), cert.as_slice());
        assert_eq!(lazy.sign_challenge(&[0xAA; 20]).unwrap(), sig);
    }
}
