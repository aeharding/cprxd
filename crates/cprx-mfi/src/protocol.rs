// SPDX-License-Identifier: GPL-3.0-or-later
//! MFi 2.0C register protocol: metadata probing, certificate page reads, and RSA signing.

use crate::{
    MFI_CERT_MAX_BYTES, MFI_CERT_MIN_BYTES, MFI_CERT_PAGE_BYTES, MFI_CHALLENGE_MAX_BYTES,
    MFI_SIG_MAX_BYTES, MfiBus, MfiChipInfo, MfiError, MfiProvider, REG_AUTH_CTRL_STATUS,
    REG_AUTH_PROTO_MAJOR, REG_CERT_DATA_LEN, REG_CERT_DATA_PAGE0, REG_CHALLENGE_DATA,
    REG_CHALLENGE_LEN, REG_CHALLENGE_RESP_DATA, REG_CHALLENGE_RESP_LEN, REG_DEVICE_ID,
    REG_DEVICE_VERSION, REG_ERROR_CODE,
};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub(crate) const SIGN_INITIAL_WAIT: Duration = Duration::from_millis(15);
const SIGN_FAST_POLLS: usize = 10;
const SIGN_FAST_POLL_INTERVAL: Duration = Duration::from_millis(5);
const SIGN_STEADY_POLL_INTERVAL: Duration = Duration::from_millis(10);
/// 15 ms initial + 10 × 5 ms fast (`15..65 ms`) + 100 × 10 ms steady (`65..1,065 ms`)
/// = 1,065 ms poll budget (>= 1,000 ms for slow `ver=0x03` ~220 ms RSA completion).
pub(crate) const SIGN_MAX_POLLS: usize = 111;
const SIGN_MAX_CONSECUTIVE_IO_ERRORS: usize = 3;

/// Boot-once cached, mutex-serialized MFi 2.0C driver.
pub struct CachedMfi<B: MfiBus> {
    pub(crate) bus: Mutex<B>,
    info: MfiChipInfo,
    cert_der: Vec<u8>,
}

impl<B: MfiBus> CachedMfi<B> {
    /// Probes chip metadata and reads + caches the factory DER X.509 certificate once in RAM.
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
    fn chip_info(&self) -> Result<MfiChipInfo, MfiError> {
        Ok(self.info.clone())
    }

    fn certificate_der(&self) -> Result<&[u8], MfiError> {
        Ok(&self.cert_der)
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

/// Reads MFi 2.0C metadata registers (`0x00..=0x04` and `0x30`).
///
/// Silicon quirk (`ver=0x03` Apple MFi 2.0C): issuing a standalone 1-byte `I2C_M_RD` on
/// `REG_FIRMWARE_VERSION` (`0x01`) deterministically drives `SDA` LOW and wedges the I2C bus in
/// `-EAGAIN` until the next reset pulse. Reading `(0x00, 2 B)` (`[device_version, firmware_version]`)
/// and `(0x02, 2 B)` (`[proto_major, proto_minor]`) avoids standalone `0x01`/`0x03` 1-byte reads
/// completely and succeeds on attempt #1.
fn probe_chip_info<B: MfiBus>(bus: &mut B) -> Result<MfiChipInfo, MfiError> {
    let mut ver = [0u8; 2];
    bus.read_reg(REG_DEVICE_VERSION, &mut ver)?;
    let device_version = ver[0];
    let firmware_version = ver[1];
    let mut proto = [0u8; 2];
    bus.read_reg(REG_AUTH_PROTO_MAJOR, &mut proto)?;
    let proto_major = proto[0];
    let proto_minor = proto[1];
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

#[inline]
fn sign_poll_wait(poll_idx: usize) -> Duration {
    if poll_idx < SIGN_FAST_POLLS {
        SIGN_FAST_POLL_INTERVAL
    } else {
        SIGN_STEADY_POLL_INTERVAL
    }
}

fn sign_challenge_on_bus<B: MfiBus>(bus: &mut B, challenge: &[u8]) -> Result<Vec<u8>, MfiError> {
    let clen = (challenge.len() as u16).to_be_bytes();
    bus.write_reg(REG_CHALLENGE_LEN, &clen)?;
    bus.write_reg(REG_CHALLENGE_DATA, challenge)?;
    bus.write_reg(REG_AUTH_CTRL_STATUS, &[0x01])?;

    // Fast CP 2.0C/3.0 revisions finish in 15-35 ms; `ver=0x03` CP 2.0C completes around ~220 ms.
    bus.sign_wait(SIGN_INITIAL_WAIT);

    let mut last_status = 0u8;
    let mut consecutive_io_errs: usize = 0;
    for poll_idx in 0..SIGN_MAX_POLLS {
        let mut status = [0u8; 1];
        match bus.read_reg(REG_AUTH_CTRL_STATUS, &mut status) {
            Ok(()) => {
                consecutive_io_errs = 0;
            }
            Err(MfiError::Io(msg)) => {
                consecutive_io_errs += 1;
                if consecutive_io_errs >= SIGN_MAX_CONSECUTIVE_IO_ERRORS {
                    return Err(MfiError::Io(msg));
                }
                if poll_idx + 1 < SIGN_MAX_POLLS {
                    bus.sign_wait(sign_poll_wait(poll_idx));
                }
                continue;
            }
            Err(other) => return Err(other),
        }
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
        if poll_idx + 1 < SIGN_MAX_POLLS {
            bus.sign_wait(sign_poll_wait(poll_idx));
        }
    }

    Err(MfiError::SignTimeout { last_status })
}
