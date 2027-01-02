// SPDX-License-Identifier: GPL-3.0-or-later
//! Hardware Apple MFi 2.0C Authentication Coprocessor driver (Linux `/dev/i2c-*`).
//!
//! Implements the wire protocol specified in `docs/WIRE_SPEC.md` §3:
//! - Optional board-configured sysfs GPIO wake/reset pulse (`0` for 30 ms, then `1` for 35 ms).
//! - Separate STOP-START single-message `I2C_RDWR` transactions with fast retry-on-NACK
//!   (`1 ms`), stepped bus-busy backoff (`2 -> 5 -> 10 ms` on `EAGAIN`/`EBUSY`/`ETIMEDOUT`
//!   up to `600 ms`), and automatic register re-select on bus-busy errors or persistent read
//!   NACKs for embedded I2C controller compatibility.
//! - Bounded multi-attempt `open_cached` initialization (up to 3 attempts with fresh wake
//!   pulses on failure; zero extra overhead when attempt #1 succeeds).
//! - Boot-once in-RAM cached DER X.509 certificate read (128-byte page reads `0x31..=0x3A`)
//!   behind a non-poisoning, fail-loud `LazyMfiProvider` that recovers lazily after transient
//!   boot failures.
//! - Mutex-serialized hardware RSA challenge signing (`0x20`/`0x21`/`0x10`/`0x11`/`0x12`).

mod lazy;
#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(any(test, feature = "test-support"))]
mod mock;
mod protocol;
#[cfg(test)]
mod tests;

pub use lazy::LazyMfiProvider;
#[cfg(any(test, feature = "test-support"))]
pub use mock::MockMfiProvider;
pub use protocol::CachedMfi;

use std::thread;
use std::time::Duration;

pub const MFI_I2C_ADDR: u16 = 0x10;

pub(crate) const REG_DEVICE_VERSION: u8 = 0x00;
#[cfg(test)]
pub(crate) const REG_FIRMWARE_VERSION: u8 = 0x01;
pub(crate) const REG_AUTH_PROTO_MAJOR: u8 = 0x02;
#[cfg(test)]
pub(crate) const REG_AUTH_PROTO_MINOR: u8 = 0x03;
pub(crate) const REG_DEVICE_ID: u8 = 0x04;
pub(crate) const REG_ERROR_CODE: u8 = 0x05;
pub(crate) const REG_AUTH_CTRL_STATUS: u8 = 0x10;
pub(crate) const REG_CHALLENGE_RESP_LEN: u8 = 0x11;
pub(crate) const REG_CHALLENGE_RESP_DATA: u8 = 0x12;
pub(crate) const REG_CHALLENGE_LEN: u8 = 0x20;
pub(crate) const REG_CHALLENGE_DATA: u8 = 0x21;
pub(crate) const REG_CERT_DATA_LEN: u8 = 0x30;
pub(crate) const REG_CERT_DATA_PAGE0: u8 = 0x31;

pub(crate) const MFI_CERT_PAGE_BYTES: usize = 128;
pub(crate) const MFI_CERT_MIN_BYTES: usize = 64;
pub(crate) const MFI_CERT_MAX_BYTES: usize = 1280;
pub(crate) const MFI_SIG_MAX_BYTES: usize = 256;
pub(crate) const MFI_CHALLENGE_MAX_BYTES: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MfiChipInfo {
    pub device_version: u8,
    pub firmware_version: u8,
    pub proto_major: u8,
    pub proto_minor: u8,
    pub device_id: u32,
    pub cert_len: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MfiError {
    #[error("MFi I/O error: {0}")]
    Io(String),
    #[error("invalid MFi certificate length {0} (expected 64..=1280)")]
    InvalidCertificateLength(usize),
    #[error("invalid MFi challenge length {0} (expected 1..=128)")]
    InvalidChallengeLength(usize),
    #[error("invalid MFi signature length {0} (expected 1..=256)")]
    InvalidSignatureLength(usize),
    #[error("MFi coprocessor error: status=0x{status:02x} error_code=0x{error_code:02x}")]
    CoprocessorError { status: u8, error_code: u8 },
    #[error("MFi signature timed out (last_status=0x{last_status:02x})")]
    SignTimeout { last_status: u8 },
}

/// Low-level register bus abstraction for MFi 2.0C (Linux I2C or deterministic protocol tests).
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
    fn chip_info(&self) -> Result<MfiChipInfo, MfiError>;
    fn certificate_der(&self) -> Result<&[u8], MfiError>;
    fn sign_challenge(&self, challenge: &[u8]) -> Result<Vec<u8>, MfiError>;
}
