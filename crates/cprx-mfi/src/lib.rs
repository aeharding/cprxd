// SPDX-License-Identifier: GPL-3.0-or-later
//! Hardware Apple MFi 2.0C Authentication Coprocessor driver (`/dev/i2c-2 @ 0x10`).
//!
//! Implements the exact wire protocol specified in `docs/WIRE_SPEC.md` §3:
//! - Wake/reset pulse on `GPIO1_IO16` (`0` for 30 ms, then `1` for 35 ms).
//! - Separate STOP-START single-message `I2C_RDWR` transactions with fast retry-on-NACK
//!   (`1 ms`), stepped bus-busy backoff (`2 -> 5 -> 10 ms` on `EAGAIN`/`EBUSY`/`ETIMEDOUT`
//!   up to `600 ms`), and automatic register re-select on bus-busy errors or persistent read
//!   NACKs for i.MX6 `i2c-imx` compatibility.
//! - Bounded multi-attempt `open_cached` initialization (up to 3 attempts with fresh wake
//!   pulses on failure; zero extra overhead when attempt #1 succeeds).
//! - Boot-once cached DER X.509 certificate read (128-byte page reads `0x31..=0x3A`) behind
//!   a non-poisoning `LazyMfiProvider` that recovers lazily after transient boot failures.
//! - Mutex-serialized hardware RSA challenge signing (`0x20`/`0x21`/`0x10`/`0x11`/`0x12`).

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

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
    /// Lock-free fast-path retry to persist the hardware-verified DER cert cache (`mfi-cert.bin`)
    /// once persistent storage transitions from early-boot read-only (`EROFS`) to read-write.
    /// Returns `true` iff the cache file was newly persisted on this call; no-op once persisted.
    fn try_persist_cert_cache(&self) -> bool {
        false
    }
}

/// Boot-once cached, mutex-serialized MFi 2.0C driver.
pub struct CachedMfi<B: MfiBus> {
    bus: Mutex<B>,
    info: MfiChipInfo,
    cert_der: Vec<u8>,
    cert_from_disk_cache: bool,
    cert_cache_path: Option<PathBuf>,
    cert_cache_persisted: std::sync::atomic::AtomicBool,
}

const MFI_CERT_CACHE_MAGIC: &[u8; 4] = b"MFI1";
const MFI_CERT_CACHE_HDR_LEN: usize = 4 + 4 + 4 + 2 + 4; // 18 bytes
const MFI_CERT_CACHE_MAX_FILE_BYTES: u64 = 4096;

fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

fn encode_mfi_cert_cache(info: &MfiChipInfo, cert_der: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(MFI_CERT_CACHE_HDR_LEN + cert_der.len());
    out.extend_from_slice(MFI_CERT_CACHE_MAGIC);
    out.push(info.device_version);
    out.push(info.firmware_version);
    out.push(info.proto_major);
    out.push(info.proto_minor);
    out.extend_from_slice(&info.device_id.to_be_bytes());
    out.extend_from_slice(&info.cert_len.to_be_bytes());
    let mut crc_input = Vec::with_capacity(10 + cert_der.len());
    crc_input.extend_from_slice(&out[4..14]);
    crc_input.extend_from_slice(cert_der);
    let crc = crc32_ieee(&crc_input);
    out.extend_from_slice(&crc.to_be_bytes());
    out.extend_from_slice(cert_der);
    out
}

/// Validates and loads a disk-cached factory MFi DER certificate iff its chip identity
/// (`device_version`, `firmware_version`, `proto_major`, `proto_minor`, `device_id`, `cert_len`),
/// ASN.1 DER leading byte (`0x30`), and IEEE CRC-32 all match `info`.
pub fn load_cached_mfi_cert(path: &Path, info: &MfiChipInfo) -> Option<Vec<u8>> {
    let meta = fs::symlink_metadata(path).ok()?;
    if !meta.file_type().is_file() {
        return None;
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(target_os = "linux")]
    opts.custom_flags(libc::O_NOFOLLOW);
    let f = opts.open(path).ok()?;
    let mut raw = Vec::new();
    f.take(MFI_CERT_CACHE_MAX_FILE_BYTES)
        .read_to_end(&mut raw)
        .ok()?;
    if raw.len() < MFI_CERT_CACHE_HDR_LEN || &raw[0..4] != MFI_CERT_CACHE_MAGIC {
        return None;
    }
    let dev_ver = raw[4];
    let fw_ver = raw[5];
    let proto_maj = raw[6];
    let proto_min = raw[7];
    let dev_id = u32::from_be_bytes([raw[8], raw[9], raw[10], raw[11]]);
    let cert_len = u16::from_be_bytes([raw[12], raw[13]]);
    let stored_crc = u32::from_be_bytes([raw[14], raw[15], raw[16], raw[17]]);
    let cert = &raw[MFI_CERT_CACHE_HDR_LEN..];

    if dev_ver != info.device_version
        || fw_ver != info.firmware_version
        || proto_maj != info.proto_major
        || proto_min != info.proto_minor
        || dev_id != info.device_id
        || cert_len != info.cert_len
        || cert.len() != usize::from(info.cert_len)
        || !(MFI_CERT_MIN_BYTES..=MFI_CERT_MAX_BYTES).contains(&cert.len())
        || cert.first() != Some(&0x30)
    {
        return None;
    }

    let mut crc_input = Vec::with_capacity(10 + cert.len());
    crc_input.extend_from_slice(&raw[4..14]);
    crc_input.extend_from_slice(cert);
    if crc32_ieee(&crc_input) != stored_crc {
        return None;
    }
    Some(cert.to_vec())
}

/// Atomically persists the immutable factory MFi DER certificate (`0600`, symlink-rejecting).
/// Returns `Ok(false)` without touching disk if the identical verified cache already exists.
pub fn save_cached_mfi_cert(path: &Path, info: &MfiChipInfo, cert_der: &[u8]) -> io::Result<bool> {
    if cert_der.len() != usize::from(info.cert_len)
        || !(MFI_CERT_MIN_BYTES..=MFI_CERT_MAX_BYTES).contains(&cert_der.len())
        || cert_der.first() != Some(&0x30)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid MFi DER certificate",
        ));
    }
    if load_cached_mfi_cert(path, info).as_deref() == Some(cert_der) {
        return Ok(false);
    }
    match fs::symlink_metadata(path) {
        Ok(meta) if !meta.file_type().is_file() => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "refusing to write non-regular MFi cert cache",
            ));
        }
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let mut tmp = path.as_os_str().to_os_string();
    tmp.push(".tmp");
    let tmp_path = PathBuf::from(tmp);
    if let Ok(meta) = fs::symlink_metadata(&tmp_path)
        && !meta.file_type().is_file()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "refusing to write non-regular MFi cert cache tmp",
        ));
    }
    let encoded = encode_mfi_cert_cache(info, cert_der);
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    opts.mode(0o600);
    #[cfg(target_os = "linux")]
    opts.custom_flags(libc::O_NOFOLLOW);
    let mut f = opts.open(&tmp_path)?;
    f.write_all(&encoded)?;
    f.sync_all()?;
    drop(f);
    fs::rename(&tmp_path, path)?;
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
        && let Ok(dir_fd) = File::open(parent)
    {
        let _ = dir_fd.sync_all();
    }
    Ok(true)
}

impl<B: MfiBus> CachedMfi<B> {
    /// Probes chip metadata and reads + caches the factory DER X.509 certificate once.
    pub fn init(bus: B) -> Result<Self, MfiError> {
        Self::init_with_cert_cache(bus, None)
    }

    /// Probes chip metadata (~10 ms) and either reuses the verified disk-cached factory DER cert
    /// (skipping the ~236 ms 8-page I2C read on steady-state cold boots!) or reads all pages over
    /// I2C and persists them best-effort (tolerating read-only boot filesystems cleanly, and
    /// arming lock-free lazy retry via [`MfiProvider::try_persist_cert_cache`] once storage is RW).
    pub fn init_with_cert_cache(
        mut bus: B,
        cert_cache_path: Option<&Path>,
    ) -> Result<Self, MfiError> {
        let info = probe_chip_info(&mut bus)?;
        if let Some(cache_path) = cert_cache_path
            && let Some(cert_der) = load_cached_mfi_cert(cache_path, &info)
        {
            return Ok(Self {
                bus: Mutex::new(bus),
                info,
                cert_der,
                cert_from_disk_cache: true,
                cert_cache_path: Some(cache_path.to_path_buf()),
                cert_cache_persisted: std::sync::atomic::AtomicBool::new(true),
            });
        }
        let cert_der = read_certificate_pages(&mut bus, info.cert_len)?;
        let persisted = match cert_cache_path {
            Some(cache_path) => save_cached_mfi_cert(cache_path, &info, &cert_der).is_ok(),
            None => true,
        };
        Ok(Self {
            bus: Mutex::new(bus),
            info,
            cert_der,
            cert_from_disk_cache: false,
            cert_cache_path: cert_cache_path.map(Path::to_path_buf),
            cert_cache_persisted: std::sync::atomic::AtomicBool::new(persisted),
        })
    }

    pub fn cert_from_disk_cache(&self) -> bool {
        self.cert_from_disk_cache
    }

    pub fn cert_cache_persisted(&self) -> bool {
        self.cert_cache_persisted
            .load(std::sync::atomic::Ordering::Acquire)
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
        let sig = {
            let mut bus = self
                .bus
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            sign_challenge_on_bus(&mut *bus, challenge)?
        };
        // Opportunistically persist deferred cert cache if startup hit early-boot EROFS.
        let _ = self.try_persist_cert_cache();
        Ok(sig)
    }

    fn try_persist_cert_cache(&self) -> bool {
        if self
            .cert_cache_persisted
            .load(std::sync::atomic::Ordering::Acquire)
        {
            return false;
        }
        let Some(ref cache_path) = self.cert_cache_path else {
            self.cert_cache_persisted
                .store(true, std::sync::atomic::Ordering::Release);
            return false;
        };
        match save_cached_mfi_cert(cache_path, &self.info, &self.cert_der) {
            Ok(wrote) => {
                self.cert_cache_persisted
                    .store(true, std::sync::atomic::Ordering::Release);
                wrote
            }
            Err(_) => false,
        }
    }
}

/// Default minimum interval between lazy recovery attempts after a startup/recovery failure.
/// Long enough that back-to-back calls within one failed handshake (`chip_info` + `sign_challenge`
/// or `certificate_der`) share the cached error without hammering the bus, yet short enough that a
/// CarPlay session connecting shortly after early-boot I2C recovery succeeds on the first try.
pub const DEFAULT_LAZY_RETRY_COOLDOWN: Duration = Duration::from_millis(500);

type LazyInitFn = dyn Fn() -> Result<Arc<dyn MfiProvider>, String> + Send + Sync;
type LazyDoneFn = dyn Fn(&Result<Arc<dyn MfiProvider>, String>) + Send + Sync;

struct LazyInitState {
    in_flight: bool,
    attempt_gen: u32,
    last_error: Option<String>,
    last_attempt_at: Option<Instant>,
}

struct InFlightGuard<'a> {
    state: &'a (Mutex<LazyInitState>, Condvar),
    disarmed: bool,
}

impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        if !self.disarmed {
            let (lock, cv) = self.state;
            let mut st = lock.lock().unwrap_or_else(|p| p.into_inner());
            st.in_flight = false;
            st.attempt_gen = st.attempt_gen.wrapping_add(1);
            st.last_attempt_at = Some(Instant::now());
            if st.last_error.is_none() {
                st.last_error = Some("MFi initialization aborted".to_string());
            }
            cv.notify_all();
        }
    }
}

/// Background-initialized MFi provider that hides the ~325 ms GPIO wake + I2C cert read
/// off the cold-boot critical path while transparently blocking callers only if MFi is
/// actually needed before initialization completes.
///
/// Once initialization succeeds, the provider is stored permanently in a lock-free `OnceLock`.
/// If background startup fails transiently (e.g. early-boot `EAGAIN` on `/dev/i2c-2`), the
/// provider is **not** permanently poisoned: subsequent session calls perform single-flight,
/// cooldown-bounded lazy re-initialization until MFi succeeds.
pub struct LazyMfiProvider {
    ready: Arc<OnceLock<Arc<dyn MfiProvider>>>,
    state: Arc<(Mutex<LazyInitState>, Condvar)>,
    init_fn: Arc<LazyInitFn>,
    on_done: Arc<LazyDoneFn>,
    retry_cooldown: Duration,
}

impl LazyMfiProvider {
    pub fn spawn<FInit, FDone>(init_fn: FInit, on_done: FDone) -> Arc<Self>
    where
        FInit: Fn() -> Result<Arc<dyn MfiProvider>, String> + Send + Sync + 'static,
        FDone: Fn(&Result<Arc<dyn MfiProvider>, String>) + Send + Sync + 'static,
    {
        Self::spawn_with_cooldown(init_fn, on_done, DEFAULT_LAZY_RETRY_COOLDOWN)
    }

    pub fn spawn_with_cooldown<FInit, FDone>(
        init_fn: FInit,
        on_done: FDone,
        retry_cooldown: Duration,
    ) -> Arc<Self>
    where
        FInit: Fn() -> Result<Arc<dyn MfiProvider>, String> + Send + Sync + 'static,
        FDone: Fn(&Result<Arc<dyn MfiProvider>, String>) + Send + Sync + 'static,
    {
        let provider = Arc::new(Self {
            ready: Arc::new(OnceLock::new()),
            state: Arc::new((
                Mutex::new(LazyInitState {
                    in_flight: true,
                    attempt_gen: 0,
                    last_error: None,
                    last_attempt_at: None,
                }),
                Condvar::new(),
            )),
            init_fn: Arc::new(init_fn),
            on_done: Arc::new(on_done),
            retry_cooldown,
        });

        let bg = Arc::clone(&provider);
        if let Err(e) = thread::Builder::new()
            .name("cprx-mfi-init".into())
            .spawn(move || bg.run_attempt())
        {
            let err_msg = format!("spawn cprx-mfi-init failed: {e}");
            let res: Result<Arc<dyn MfiProvider>, String> = Err(err_msg.clone());
            (provider.on_done)(&res);
            let (lock, cv) = &*provider.state;
            let mut st = lock.lock().unwrap_or_else(|p| p.into_inner());
            st.in_flight = false;
            st.last_error = Some(err_msg);
            // Leave `last_attempt_at = None` so the first caller can immediately initialize inline.
            st.last_attempt_at = None;
            cv.notify_all();
        }

        provider
    }

    fn run_attempt(&self) {
        let mut guard = InFlightGuard {
            state: &self.state,
            disarmed: false,
        };
        let res = (self.init_fn)();
        if let Ok(ref p) = res {
            let _ = self.ready.set(Arc::clone(p));
        }
        (self.on_done)(&res);

        let (lock, cv) = &*self.state;
        let mut st = lock.lock().unwrap_or_else(|p| p.into_inner());
        st.in_flight = false;
        st.attempt_gen = st.attempt_gen.wrapping_add(1);
        st.last_attempt_at = Some(Instant::now());
        st.last_error = res.err();
        guard.disarmed = true;
        cv.notify_all();
    }

    fn ensure_ready(&self) -> Result<&Arc<dyn MfiProvider>, String> {
        if let Some(p) = self.ready.get() {
            return Ok(p);
        }

        let (lock, cv) = &*self.state;
        let should_run = {
            let mut st = lock.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(p) = self.ready.get() {
                return Ok(p);
            }
            if st.in_flight {
                let observed_gen = st.attempt_gen;
                while st.in_flight {
                    st = cv.wait(st).unwrap_or_else(|p| p.into_inner());
                }
                if let Some(p) = self.ready.get() {
                    return Ok(p);
                }
                if st.attempt_gen != observed_gen {
                    return Err(st
                        .last_error
                        .clone()
                        .unwrap_or_else(|| "MFi initialization failed".to_string()));
                }
            }
            if let Some(last) = st.last_attempt_at
                && last.elapsed() < self.retry_cooldown
            {
                return Err(st
                    .last_error
                    .clone()
                    .unwrap_or_else(|| "MFi initialization failed".to_string()));
            }
            st.in_flight = true;
            true
        };

        if should_run {
            self.run_attempt();
        }

        if let Some(p) = self.ready.get() {
            Ok(p)
        } else {
            let st = lock.lock().unwrap_or_else(|p| p.into_inner());
            Err(st
                .last_error
                .clone()
                .unwrap_or_else(|| "MFi initialization failed".to_string()))
        }
    }
}

impl MfiProvider for LazyMfiProvider {
    fn chip_info(&self) -> MfiChipInfo {
        match self.ensure_ready() {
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
        match self.ensure_ready() {
            Ok(p) => p.certificate_der(),
            Err(_) => &[],
        }
    }

    fn sign_challenge(&self, challenge: &[u8]) -> Result<Vec<u8>, MfiError> {
        match self.ensure_ready() {
            Ok(p) => p.sign_challenge(challenge),
            Err(msg) => Err(MfiError::Io(msg)),
        }
    }

    fn try_persist_cert_cache(&self) -> bool {
        // Non-blocking: only persist if MFi startup has already finished cleanly.
        self.ready.get().is_some_and(|p| p.try_persist_cert_cache())
    }
}

/// Reads MFi 2.0C metadata registers (`0x00..=0x04` and `0x30`).
///
/// Silicon quirk (`ver=0x03` Apple MFi 2.0C on i.MX6 `i2c-imx`): issuing a standalone 1-byte
/// `I2C_M_RD` on `REG_FIRMWARE_VERSION` (`0x01`) deterministically drives `SDA` LOW and wedges
/// the I2C bus in `-EAGAIN` until the next `GPIO1_IO16` hardware reset. Reading `(0x00, 2 B)`
/// (`[device_version, firmware_version]`) and `(0x02, 2 B)` (`[proto_major, proto_minor]`)
/// avoids standalone `0x01`/`0x03` 1-byte reads completely and succeeds on attempt #1.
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

const SIGN_INITIAL_WAIT: Duration = Duration::from_millis(15);
const SIGN_FAST_POLLS: usize = 10;
const SIGN_MID_POLLS_END: usize = 22;
const SIGN_HOT_POLLS_END: usize = 42;
const SIGN_FAST_POLL_INTERVAL: Duration = Duration::from_millis(5);
const SIGN_HOT_POLL_INTERVAL: Duration = Duration::from_millis(4);
const SIGN_STEADY_POLL_INTERVAL: Duration = Duration::from_millis(10);
/// 15 ms initial + 10 × 5 ms fast (`15..65 ms`) + 12 × 10 ms mid (`65..185 ms`)
/// + 20 × 4 ms hot (`185..265 ms`, right across `ver=0x03` ~220 ms RSA completion)
/// + 89 × 10 ms steady (`265..1,155 ms`) = 1,155 ms poll budget (>= 1,000 ms).
const SIGN_MAX_POLLS: usize = 132;
const SIGN_MAX_CONSECUTIVE_IO_ERRORS: usize = 3;

#[inline]
fn sign_poll_wait(poll_idx: usize) -> Duration {
    if poll_idx < SIGN_FAST_POLLS {
        SIGN_FAST_POLL_INTERVAL
    } else if poll_idx < SIGN_MID_POLLS_END {
        SIGN_STEADY_POLL_INTERVAL
    } else if poll_idx < SIGN_HOT_POLLS_END {
        SIGN_HOT_POLL_INTERVAL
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

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const MAX_NACK_RETRIES: usize = 150;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const NACK_RETRY_SLEEP: Duration = Duration::from_millis(1);
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const SELECT_TO_READ_DELAY: Duration = Duration::from_micros(500);
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const READ_RESELECT_AFTER_NACKS: usize = 4;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const MAX_REG_SLEEP_BUDGET: Duration = Duration::from_millis(600);
pub const MAX_OPEN_INIT_ATTEMPTS: usize = 3;
const OPEN_RETRY_BACKOFFS: [Duration; 2] = [Duration::from_millis(50), Duration::from_millis(150)];

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn is_bus_busy_err(err: &io::Error) -> bool {
    if matches!(
        err.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::ResourceBusy
    ) {
        return true;
    }
    #[cfg(target_os = "linux")]
    if matches!(
        err.raw_os_error(),
        Some(code) if code == libc::EAGAIN || code == libc::EBUSY || code == libc::ETIMEDOUT
    ) {
        return true;
    }
    #[cfg(not(target_os = "linux"))]
    if matches!(err.raw_os_error(), Some(11 | 16 | 110)) {
        return true;
    }
    false
}

/// Computes the next retry delay for a failed I2C transaction:
/// - Normal CP 2.0C sleep NACK (`ENXIO`/`EREMOTEIO`/`EIO`): fast `1 ms` sleep.
/// - Bus-busy / arbitration loss (`EAGAIN`/`EBUSY`/`ETIMEDOUT` on i.MX6 `i2c-imx`):
///   stepped backoff `2 ms -> 5 ms -> 10 ms` so we do not saturate a recovering bus.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn retry_delay_for_err(err: &io::Error, busy_streak: &mut usize) -> Duration {
    if is_bus_busy_err(err) {
        *busy_streak = busy_streak.saturating_add(1);
        match *busy_streak {
            1..=2 => Duration::from_millis(2),
            3..=6 => Duration::from_millis(5),
            _ => Duration::from_millis(10),
        }
    } else {
        *busy_streak = 0;
        NACK_RETRY_SLEEP
    }
}

/// Low-level single-message STOP-START I2C transport (real Linux `I2C_RDWR` or deterministic mock).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
trait RawI2cTransport: Send {
    fn xfer_write(&mut self, buf: &mut [u8]) -> io::Result<()>;
    fn xfer_read(&mut self, buf: &mut [u8]) -> io::Result<()>;
    fn sleep(&mut self, dur: Duration) {
        thread::sleep(dur);
    }
    fn sign_wait(&self, dur: Duration) {
        thread::sleep(dur);
    }
}

/// Shared STOP-START retry, bus-busy backoff, and register re-select state machine over any
/// [`RawI2cTransport`]. Used directly by [`linux::LinuxMfiI2c`] and unit-tested deterministically.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
struct RetryingI2cBus<T: RawI2cTransport> {
    raw: T,
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
impl<T: RawI2cTransport> RetryingI2cBus<T> {
    fn new(raw: T) -> Self {
        Self { raw }
    }
}

impl<T: RawI2cTransport> MfiBus for RetryingI2cBus<T> {
    fn write_reg(&mut self, reg: u8, data: &[u8]) -> Result<(), MfiError> {
        let mut payload = Vec::with_capacity(1 + data.len());
        payload.push(reg);
        payload.extend_from_slice(data);

        let mut busy_streak: usize = 0;
        let mut slept = Duration::ZERO;
        let mut attempts: usize = 0;
        let mut last_err;

        loop {
            attempts += 1;
            match self.raw.xfer_write(&mut payload) {
                Ok(()) => return Ok(()),
                Err(e) => {
                    let delay = retry_delay_for_err(&e, &mut busy_streak);
                    last_err = e;
                    let remaining = MAX_REG_SLEEP_BUDGET.saturating_sub(slept);
                    if attempts >= MAX_NACK_RETRIES || remaining.is_zero() {
                        break;
                    }
                    let sleep_for = delay.min(remaining);
                    self.raw.sleep(sleep_for);
                    slept = slept.saturating_add(sleep_for);
                }
            }
        }

        Err(MfiError::Io(format!(
            "write reg 0x{reg:02x} failed after {attempts} attempts ({} ms): {last_err}",
            slept.as_millis()
        )))
    }

    fn read_reg(&mut self, reg: u8, buf: &mut [u8]) -> Result<(), MfiError> {
        let mut need_select = true;
        let mut read_nacks_since_select: usize = 0;
        let mut busy_streak: usize = 0;
        let mut slept = Duration::ZERO;
        let mut attempts: usize = 0;
        let mut last_stage;
        let mut last_err;

        loop {
            attempts += 1;
            if need_select {
                last_stage = "select";
                let mut reg_b = [reg];
                match self.raw.xfer_write(&mut reg_b) {
                    Ok(()) => {
                        need_select = false;
                        read_nacks_since_select = 0;
                        // MFi 2.0C needs ~500 us turnaround after register select to ACK on try #1
                        self.raw.sleep(SELECT_TO_READ_DELAY);
                    }
                    Err(e) => {
                        let delay = retry_delay_for_err(&e, &mut busy_streak);
                        last_err = e;
                        let remaining = MAX_REG_SLEEP_BUDGET.saturating_sub(slept);
                        if attempts >= MAX_NACK_RETRIES || remaining.is_zero() {
                            break;
                        }
                        let sleep_for = delay.min(remaining);
                        self.raw.sleep(sleep_for);
                        slept = slept.saturating_add(sleep_for);
                        continue;
                    }
                }
            }

            last_stage = "read";
            match self.raw.xfer_read(buf) {
                Ok(()) => return Ok(()),
                Err(e) => {
                    let busy = is_bus_busy_err(&e);
                    let delay = retry_delay_for_err(&e, &mut busy_streak);
                    last_err = e;
                    if busy {
                        // On EAGAIN/EBUSY/ETIMEDOUT (i.MX6 i2c-imx bus busy or arbitration loss),
                        // re-select `reg` before retrying I2C_M_RD so CP 2.0C's register pointer
                        // is never stale after a bus recovery or sleep transition.
                        need_select = true;
                    } else {
                        read_nacks_since_select += 1;
                        if read_nacks_since_select >= READ_RESELECT_AFTER_NACKS {
                            need_select = true;
                        }
                    }
                    let remaining = MAX_REG_SLEEP_BUDGET.saturating_sub(slept);
                    if attempts >= MAX_NACK_RETRIES || remaining.is_zero() {
                        break;
                    }
                    let sleep_for = delay.min(remaining);
                    self.raw.sleep(sleep_for);
                    slept = slept.saturating_add(sleep_for);
                }
            }
        }

        Err(MfiError::Io(format!(
            "{last_stage} reg 0x{reg:02x} failed after {attempts} attempts ({} ms): {last_err}",
            slept.as_millis()
        )))
    }

    fn sign_wait(&self, dur: Duration) {
        self.raw.sign_wait(dur);
    }
}

/// Runs bounded full MFi initialization retries (re-pulsing wake GPIO between attempts on
/// failure), adding zero extra delay when attempt #1 succeeds.
pub fn open_cached_with_retries<B, FWake, FOpen, FSleep>(
    max_attempts: usize,
    wake_fn: FWake,
    open_fn: FOpen,
    sleep_fn: FSleep,
) -> Result<CachedMfi<B>, MfiError>
where
    B: MfiBus,
    FWake: FnMut(usize),
    FOpen: FnMut(usize) -> Result<B, MfiError>,
    FSleep: FnMut(Duration),
{
    open_cached_with_retries_and_cert_cache(max_attempts, None, wake_fn, open_fn, sleep_fn)
}

/// Variant of [`open_cached_with_retries`] that optionally reuses/persists a verified
/// disk-cached factory DER certificate keyed by `(device_version, firmware_version, proto,
/// device_id, cert_len)`.
pub fn open_cached_with_retries_and_cert_cache<B, FWake, FOpen, FSleep>(
    max_attempts: usize,
    cert_cache_path: Option<&Path>,
    mut wake_fn: FWake,
    mut open_fn: FOpen,
    mut sleep_fn: FSleep,
) -> Result<CachedMfi<B>, MfiError>
where
    B: MfiBus,
    FWake: FnMut(usize),
    FOpen: FnMut(usize) -> Result<B, MfiError>,
    FSleep: FnMut(Duration),
{
    let attempts = max_attempts.max(1);
    let mut last_err = MfiError::Io("MFi initialization failed".to_string());
    for attempt in 0..attempts {
        if attempt > 0 {
            let backoff = OPEN_RETRY_BACKOFFS
                .get(attempt - 1)
                .copied()
                .unwrap_or(Duration::from_millis(150));
            sleep_fn(backoff);
        }
        wake_fn(attempt);
        match open_fn(attempt).and_then(|bus| CachedMfi::init_with_cert_cache(bus, cert_cache_path))
        {
            Ok(mfi) => return Ok(mfi),
            Err(e) => last_err = e,
        }
    }
    Err(last_err)
}

#[cfg(target_os = "linux")]
pub mod linux {
    use super::*;
    use std::fs::OpenOptions;
    use std::os::unix::io::AsRawFd;

    const I2C_RDWR: libc::c_ulong = 0x0707;
    const I2C_M_RD: u16 = 0x0001;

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

    struct LinuxRawI2c {
        file: std::fs::File,
        addr: u16,
    }

    impl LinuxRawI2c {
        fn xfer_one(&self, flags: u16, buf: &mut [u8]) -> io::Result<()> {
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
                Err(io::Error::last_os_error())
            } else {
                Ok(())
            }
        }
    }

    impl RawI2cTransport for LinuxRawI2c {
        fn xfer_write(&mut self, buf: &mut [u8]) -> io::Result<()> {
            self.xfer_one(0, buf)
        }

        fn xfer_read(&mut self, buf: &mut [u8]) -> io::Result<()> {
            self.xfer_one(I2C_M_RD, buf)
        }
    }

    pub struct LinuxMfiI2c {
        inner: RetryingI2cBus<LinuxRawI2c>,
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
            Ok(Self {
                inner: RetryingI2cBus::new(LinuxRawI2c { file, addr }),
            })
        }

        /// Opens MFi 2.0C, pulsing `GPIO1_IO16` first if wake is enabled, and returns a
        /// boot-once cached provider. Retries up to [`MAX_OPEN_INIT_ATTEMPTS`] times with a
        /// fresh wake pulse on transient boot/bus failures (zero extra delay when try #1 wins).
        pub fn open_cached(dev: &str, wake_gpio: Option<u32>) -> Result<CachedMfi<Self>, MfiError> {
            Self::open_cached_with_cert_cache(dev, wake_gpio, None)
        }

        /// Variant of [`Self::open_cached`] with optional verified disk-cached factory DER cert
        /// (cuts steady-state cold-boot `mfi_ready` from ~348 ms down to ~75–85 ms).
        pub fn open_cached_with_cert_cache(
            dev: &str,
            wake_gpio: Option<u32>,
            cert_cache_path: Option<&Path>,
        ) -> Result<CachedMfi<Self>, MfiError> {
            open_cached_with_retries_and_cert_cache(
                MAX_OPEN_INIT_ATTEMPTS,
                cert_cache_path,
                |_| {
                    if let Some(gpio) = wake_gpio {
                        Self::wake_gpio_pulse(gpio);
                    }
                },
                |_| Self::open(dev, MFI_I2C_ADDR),
                thread::sleep,
            )
        }
    }

    impl MfiBus for LinuxMfiI2c {
        fn write_reg(&mut self, reg: u8, data: &[u8]) -> Result<(), MfiError> {
            self.inner.write_reg(reg, data)
        }

        fn read_reg(&mut self, reg: u8, buf: &mut [u8]) -> Result<(), MfiError> {
            self.inner.read_reg(reg, buf)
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
                Ok(
                    Arc::new(MockMfiProvider::new(cert_c.clone(), sig_c.clone()))
                        as Arc<dyn MfiProvider>,
                )
            },
            |_| {},
        );
        assert_eq!(lazy.certificate_der(), cert.as_slice());
        assert_eq!(lazy.sign_challenge(&[0xAA; 20]).unwrap(), sig);
    }

    struct MockRawI2c {
        cert: Vec<u8>,
        selected_reg: Option<u8>,
        select_counts: [usize; 64],
        sleeps: Vec<Duration>,
        /// When set, `xfer_read` for `eagain_reg` returns `EAGAIN` this many times and clears
        /// `selected_reg` to model CP 2.0C sleep / i.MX6 `i2c-imx` bus-recovery pointer loss.
        eagain_reg: Option<u8>,
        eagain_remaining: usize,
        /// When set, `xfer_read` for `nack_reg` returns a standard NACK (`ErrorKind::Other`)
        /// this many times.
        nack_reg: Option<u8>,
        nack_remaining: usize,
        /// If true, every read/write returns `EAGAIN` forever (tests bounded sleep budget).
        always_eagain: bool,
    }

    impl MockRawI2c {
        fn new(cert_len: usize) -> Self {
            let cert: Vec<u8> = (0..cert_len).map(|i| (i * 19 + 3) as u8).collect();
            Self {
                cert,
                selected_reg: None,
                select_counts: [0; 64],
                sleeps: Vec::new(),
                eagain_reg: None,
                eagain_remaining: 0,
                nack_reg: None,
                nack_remaining: 0,
                always_eagain: false,
            }
        }
    }

    impl RawI2cTransport for MockRawI2c {
        fn xfer_write(&mut self, buf: &mut [u8]) -> io::Result<()> {
            if self.always_eagain {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "Resource temporarily unavailable",
                ));
            }
            if buf.len() == 1 {
                let reg = buf[0];
                self.selected_reg = Some(reg);
                if usize::from(reg) < self.select_counts.len() {
                    self.select_counts[usize::from(reg)] += 1;
                }
            }
            Ok(())
        }

        fn xfer_read(&mut self, buf: &mut [u8]) -> io::Result<()> {
            if self.always_eagain {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "Resource temporarily unavailable",
                ));
            }
            let Some(reg) = self.selected_reg else {
                // Simulates reading without a valid register select after a bus glitch!
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "missing register select after bus glitch",
                ));
            };
            if self.eagain_reg == Some(reg) && self.eagain_remaining > 0 {
                self.eagain_remaining -= 1;
                // Bus glitch / CP 2.0C sleep drops the latched register pointer until re-selected!
                self.selected_reg = None;
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "Resource temporarily unavailable",
                ));
            }
            if self.nack_reg == Some(reg) && self.nack_remaining > 0 {
                self.nack_remaining -= 1;
                return Err(io::Error::other("I2C NACK"));
            }
            match reg {
                REG_DEVICE_VERSION => {
                    if buf.len() == 2 {
                        buf.copy_from_slice(&[0x03, 0x01]);
                    } else {
                        buf[0] = 0x03;
                    }
                }
                REG_FIRMWARE_VERSION => {
                    // Models the real ver=0x03 CP 2.0C silicon quirk: standalone 1-byte read of
                    // 0x01 wedges SDA LOW until a GPIO reset!
                    self.always_eagain = true;
                    return Err(io::Error::new(
                        io::ErrorKind::WouldBlock,
                        "Resource temporarily unavailable (reg 0x01 SDA wedge)",
                    ));
                }
                REG_AUTH_PROTO_MAJOR => {
                    if buf.len() == 2 {
                        buf.copy_from_slice(&[0x02, 0x00]);
                    } else {
                        buf[0] = 0x02;
                    }
                }
                REG_DEVICE_ID => buf.copy_from_slice(&0x0000_0200u32.to_be_bytes()),
                REG_CERT_DATA_LEN => buf.copy_from_slice(&(self.cert.len() as u16).to_be_bytes()),
                r if (REG_CERT_DATA_PAGE0..=0x3A).contains(&r) => {
                    let page = usize::from(r - REG_CERT_DATA_PAGE0);
                    let start = page * MFI_CERT_PAGE_BYTES;
                    buf.copy_from_slice(&self.cert[start..start + buf.len()]);
                }
                _ => return Err(io::Error::other(format!("unexpected reg 0x{reg:02x}"))),
            }
            Ok(())
        }

        fn sleep(&mut self, dur: Duration) {
            self.sleeps.push(dur);
        }

        fn sign_wait(&self, _dur: Duration) {}
    }

    #[test]
    fn probe_chip_info_uses_2byte_block_reads_and_never_reads_reg_0x01_directly() {
        let mut bus = FakeMfiBus::new(908);
        bus.device_version = 0x03;
        let expected_cert = bus.cert.clone();

        let mfi = CachedMfi::init(bus).expect("2-byte block probe must succeed on ver=0x03");
        let info = mfi.chip_info();
        assert_eq!(info.device_version, 0x03);
        assert_eq!(info.firmware_version, 0x01);
        assert_eq!(info.proto_major, 0x02);
        assert_eq!(info.proto_minor, 0x00);
        assert_eq!(info.device_id, 0x0000_0200);
        assert_eq!(info.cert_len, 908);
        assert_eq!(mfi.certificate_der(), expected_cert.as_slice());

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
        // Real ver=0x03 CP 2.0C takes ~221 ms for RSA-1024; simulate 30 busy polls (~265 ms)
        // plus 1 transient I/O NACK error before status=0x10 ready.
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

        // Verify total poll wait budget comfortably exceeds 1,000 ms before SignTimeout.
        let mut timeout_bus = FakeMfiBus::new(256);
        timeout_bus.status_polls_before_ready = usize::MAX;
        let mfi_to = CachedMfi::init(timeout_bus).unwrap();
        assert!(matches!(
            mfi_to.sign_challenge(&[0x5B; 20]),
            Err(MfiError::SignTimeout { last_status: 0x00 })
        ));
        let total_wait: Duration = mfi_to
            .bus
            .lock()
            .unwrap()
            .sign_waits
            .lock()
            .unwrap()
            .iter()
            .copied()
            .sum();
        assert!(
            total_wait >= Duration::from_millis(1_000),
            "sign poll budget must cover >= 1,000 ms, got {total_wait:?}"
        );
    }

    #[test]
    fn read_reg_reselects_and_recovers_after_transient_eagain_with_wider_backoff() {
        // Simulates transient i.MX6 i2c-imx EAGAIN mid-probe on 2-byte read of reg 0x02:
        // reg 0x00 (2 B) succeeds, select reg 0x02 succeeds, then I2C_M_RD hits EAGAIN 8 times
        // and requires re-select before reading succeeds.
        let mut raw = MockRawI2c::new(256);
        let expected_cert = raw.cert.clone();
        raw.eagain_reg = Some(REG_AUTH_PROTO_MAJOR);
        raw.eagain_remaining = 8;

        let mfi = CachedMfi::init(RetryingI2cBus::new(raw))
            .expect("transient EAGAIN on reg 0x02 must recover via re-select + backoff");
        assert_eq!(mfi.chip_info().device_version, 0x03);
        assert_eq!(mfi.chip_info().firmware_version, 0x01);
        assert_eq!(mfi.chip_info().proto_major, 0x02);
        assert_eq!(mfi.chip_info().proto_minor, 0x00);
        assert_eq!(mfi.certificate_der(), expected_cert.as_slice());

        let bus = mfi.bus.lock().unwrap();
        // Healthy reg 0x00 selected once; reg 0x01 NEVER selected; reg 0x02 re-selected after every EAGAIN!
        assert_eq!(bus.raw.select_counts[usize::from(REG_DEVICE_VERSION)], 1);
        assert_eq!(bus.raw.select_counts[usize::from(REG_FIRMWARE_VERSION)], 0);
        assert_eq!(
            bus.raw.select_counts[usize::from(REG_AUTH_PROTO_MAJOR)],
            1 + 8
        );
        // Verify stepped bus-busy backoff widened beyond 1 ms (2 -> 5 -> 10 ms).
        let retry_sleeps: Vec<Duration> = bus
            .raw
            .sleeps
            .iter()
            .copied()
            .filter(|&d| d != SELECT_TO_READ_DELAY)
            .collect();
        assert_eq!(
            retry_sleeps,
            vec![
                Duration::from_millis(2),
                Duration::from_millis(2),
                Duration::from_millis(5),
                Duration::from_millis(5),
                Duration::from_millis(5),
                Duration::from_millis(5),
                Duration::from_millis(10),
                Duration::from_millis(10),
            ]
        );
    }

    #[test]
    fn read_reg_reselects_after_persistent_nacks_and_bounds_sleep_budget() {
        // Subcase A: 5 normal NACKs on reg 0x02 -> first 3 retries stay bare I2C_M_RD at 1 ms,
        // 4th NACK triggers a register re-select, and read succeeds cleanly.
        let mut raw = MockRawI2c::new(128);
        raw.nack_reg = Some(REG_AUTH_PROTO_MAJOR);
        raw.nack_remaining = 5;
        let mut bus = RetryingI2cBus::new(raw);
        let mut proto = [0u8; 2];
        bus.read_reg(REG_AUTH_PROTO_MAJOR, &mut proto)
            .expect("persistent NACK should recover after re-select");
        assert_eq!(proto, [0x02, 0x00]);
        assert_eq!(bus.raw.select_counts[usize::from(REG_AUTH_PROTO_MAJOR)], 2);
        let retry_sleeps: Vec<Duration> = bus
            .raw
            .sleeps
            .iter()
            .copied()
            .filter(|&d| d != SELECT_TO_READ_DELAY)
            .collect();
        assert_eq!(retry_sleeps, vec![Duration::from_millis(1); 5]);

        // Subcase B: permanent EAGAIN storm terminates cleanly at exact MAX_REG_SLEEP_BUDGET.
        let mut wedged = MockRawI2c::new(128);
        wedged.always_eagain = true;
        let mut wedged_bus = RetryingI2cBus::new(wedged);
        let err = wedged_bus
            .read_reg(REG_AUTH_PROTO_MAJOR, &mut proto)
            .expect_err("wedged bus must fail cleanly");
        assert!(err.to_string().contains("select reg 0x02 failed"));
        let total_slept: Duration = wedged_bus.raw.sleeps.iter().copied().sum();
        assert_eq!(total_slept, MAX_REG_SLEEP_BUDGET);
    }

    #[test]
    fn open_cached_retries_with_fresh_wake_pulse_on_transient_init_failure() {
        // Healthy attempt #0 succeeds with 1 wake pulse and 0 retry sleeps.
        let mut healthy_wakes = Vec::new();
        let mut healthy_sleeps = Vec::new();
        let ok = open_cached_with_retries(
            MAX_OPEN_INIT_ATTEMPTS,
            |attempt| healthy_wakes.push(attempt),
            |_| Ok(FakeMfiBus::new(128)),
            |d| healthy_sleeps.push(d),
        )
        .expect("healthy open_cached should succeed immediately");
        assert_eq!(ok.chip_info().device_version, 0x05);
        assert_eq!(healthy_wakes, vec![0]);
        assert!(healthy_sleeps.is_empty());

        // Attempt #0 hits persistent EAGAIN -> fresh wake pulse on attempt #1 recovers cleanly!
        let mut retry_wakes = Vec::new();
        let mut retry_sleeps = Vec::new();
        let recovered = open_cached_with_retries(
            MAX_OPEN_INIT_ATTEMPTS,
            |attempt| retry_wakes.push(attempt),
            |attempt| {
                let mut raw = MockRawI2c::new(256);
                if attempt == 0 {
                    raw.always_eagain = true;
                }
                Ok(RetryingI2cBus::new(raw))
            },
            |d| retry_sleeps.push(d),
        )
        .expect("open_cached should recover on attempt #1 after fresh wake pulse");
        assert_eq!(recovered.chip_info().firmware_version, 0x01);
        assert_eq!(recovered.certificate_der().len(), 256);
        assert_eq!(retry_wakes, vec![0, 1]);
        assert_eq!(retry_sleeps, vec![Duration::from_millis(50)]);
    }

    #[test]
    fn lazy_mfi_provider_recovers_after_transient_startup_failure_and_respects_cooldown() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let cert = vec![0x30u8; 256];
        let sig = vec![0x77u8; 128];
        let cert_c = cert.clone();
        let sig_c = sig.clone();
        let init_calls = Arc::new(AtomicUsize::new(0));
        let init_calls_c = Arc::clone(&init_calls);
        let done_outcomes: Arc<Mutex<Vec<bool>>> = Arc::new(Mutex::new(Vec::new()));
        let done_outcomes_c = Arc::clone(&done_outcomes);

        let lazy = LazyMfiProvider::spawn_with_cooldown(
            move || {
                let n = init_calls_c.fetch_add(1, Ordering::SeqCst);
                if n == 0 {
                    Err("transient EAGAIN on reg 0x01".to_string())
                } else {
                    Ok(
                        Arc::new(MockMfiProvider::new(cert_c.clone(), sig_c.clone()))
                            as Arc<dyn MfiProvider>,
                    )
                }
            },
            move |res| {
                done_outcomes_c.lock().unwrap().push(res.is_ok());
            },
            Duration::from_millis(40),
        );

        // Wait for background startup failure to complete.
        for _ in 0..50 {
            if !done_outcomes.lock().unwrap().is_empty() {
                break;
            }
            thread::sleep(Duration::from_millis(2));
        }
        assert_eq!(*done_outcomes.lock().unwrap(), vec![false]);
        assert_eq!(init_calls.load(Ordering::SeqCst), 1);

        // Within cooldown: calls return cached failure without hammering init_fn again.
        assert!(lazy.certificate_der().is_empty());
        assert!(lazy.sign_challenge(&[0x11; 20]).is_err());
        assert_eq!(init_calls.load(Ordering::SeqCst), 1);

        // Once cooldown elapses, the next CarPlay session call lazily recovers MFi permanently!
        thread::sleep(Duration::from_millis(55));
        assert_eq!(lazy.certificate_der(), cert.as_slice());
        assert_eq!(lazy.chip_info().device_version, 0x05);
        assert_eq!(lazy.sign_challenge(&[0x22; 20]).unwrap(), sig);
        assert_eq!(init_calls.load(Ordering::SeqCst), 2);
        assert_eq!(*done_outcomes.lock().unwrap(), vec![false, true]);

        // Subsequent calls stay on lock-free OnceLock and never invoke init_fn again.
        thread::sleep(Duration::from_millis(55));
        assert_eq!(lazy.certificate_der(), cert.as_slice());
        assert_eq!(lazy.sign_challenge(&[0x33; 20]).unwrap(), sig);
        assert_eq!(init_calls.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn lazy_mfi_provider_deduplicates_concurrent_recovery_attempts() {
        use std::sync::Barrier;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let cert = vec![0x30u8; 192];
        let sig = vec![0x55u8; 128];
        let cert_c = cert.clone();
        let sig_c = sig.clone();
        let init_calls = Arc::new(AtomicUsize::new(0));
        let init_calls_c = Arc::clone(&init_calls);
        let done_count = Arc::new(AtomicUsize::new(0));
        let done_count_c = Arc::clone(&done_count);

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
            move |_| {
                done_count_c.fetch_add(1, Ordering::SeqCst);
            },
            Duration::from_millis(10),
        );

        for _ in 0..50 {
            if done_count.load(Ordering::SeqCst) >= 1 {
                break;
            }
            thread::sleep(Duration::from_millis(2));
        }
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
                assert_eq!(l.certificate_der(), exp_cert.as_slice());
                assert_eq!(l.sign_challenge(&[0xAB; 20]).unwrap(), exp_sig);
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        // 1 failed startup + exactly 1 shared single-flight recovery across all 4 callers!
        assert_eq!(init_calls.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn cert_disk_cache_skips_i2c_pages_on_hit_and_rejects_mismatch_or_corrupt() {
        let dir = std::env::temp_dir().join(format!("cprx-mfi-cert-cache-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let cache_path = dir.join("mfi-cert.bin");

        let mut cert = vec![0x30u8; 908];
        cert[1] = 0x82;
        cert[2] = 0x03;
        cert[3] = 0x88;

        let make_bus = || {
            let mut bus = FakeMfiBus::new(cert.len());
            bus.cert = cert.clone();
            bus
        };

        // 1) Cold boot (cache miss): reads all 8 I2C cert pages and saves verified cache atomically
        let bus1 = make_bus();
        let mfi1 = CachedMfi::init_with_cert_cache(bus1, Some(&cache_path)).unwrap();
        assert!(!mfi1.cert_from_disk_cache());
        assert_eq!(mfi1.certificate_der(), cert.as_slice());
        assert!(cache_path.exists());
        let meta1 = fs::metadata(&cache_path).unwrap();

        // 2) Second boot (cache hit): MUST NOT read any cert page register (0x31..=0x38) and MUST
        //    skip rewriting the unchanged cache file (inode preserved, RO-p4 safe!)
        let bus2 = make_bus();
        let mfi2 = CachedMfi::init_with_cert_cache(bus2, Some(&cache_path)).unwrap();
        assert!(mfi2.cert_from_disk_cache());
        assert_eq!(mfi2.certificate_der(), cert.as_slice());
        let bus2_reads = mfi2.bus.lock().unwrap().read_log.clone();
        assert!(
            bus2_reads.iter().all(|(reg, _)| *reg < REG_CERT_DATA_PAGE0),
            "cache hit must skip all 0x31..=0x38 I2C cert page reads, got: {bus2_reads:?}"
        );
        let meta2 = fs::metadata(&cache_path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            assert_eq!(meta1.ino(), meta2.ino());
        }

        // 3) Corrupt CRC -> falls back to I2C page reads and refreshes cache cleanly
        let mut raw = fs::read(&cache_path).unwrap();
        let last = raw.len() - 1;
        raw[last] ^= 0xFF;
        fs::write(&cache_path, &raw).unwrap();
        let bus3 = make_bus();
        let mfi3 = CachedMfi::init_with_cert_cache(bus3, Some(&cache_path)).unwrap();
        assert!(!mfi3.cert_from_disk_cache());
        assert_eq!(mfi3.certificate_der(), cert.as_slice());

        // 4) Chip metadata mismatch -> load_cached_mfi_cert rejects cleanly
        let mut wrong_info = mfi3.chip_info();
        wrong_info.device_id ^= 1;
        assert!(load_cached_mfi_cert(&cache_path, &wrong_info).is_none());

        // 5) Symlink cache path rejected on both read & save
        #[cfg(unix)]
        {
            let target = dir.join("symlink-target.bin");
            fs::write(&target, b"keep").unwrap();
            let sym = dir.join("mfi-cert-sym.bin");
            std::os::unix::fs::symlink(&target, &sym).unwrap();
            assert!(load_cached_mfi_cert(&sym, &mfi3.chip_info()).is_none());
            assert!(save_cached_mfi_cert(&sym, &mfi3.chip_info(), &cert).is_err());
            assert_eq!(fs::read(&target).unwrap(), b"keep");
        }

        // 6) Verify stepped sign_poll_wait uses 4 ms hot window across 185..265 ms and >= 1000 ms budget
        assert_eq!(sign_poll_wait(0), Duration::from_millis(5));
        assert_eq!(sign_poll_wait(10), Duration::from_millis(10));
        assert_eq!(sign_poll_wait(22), Duration::from_millis(4));
        assert_eq!(sign_poll_wait(41), Duration::from_millis(4));
        assert_eq!(sign_poll_wait(42), Duration::from_millis(10));
        let total_budget: Duration = SIGN_INITIAL_WAIT
            + (0..SIGN_MAX_POLLS - 1)
                .map(sign_poll_wait)
                .sum::<Duration>();
        assert!(total_budget >= Duration::from_millis(1_000));

        // 7) Deferred retry after early-RO / failed startup save: place a regular file blocking
        //    parent creation (fails even as root inside Docker!), verify init succeeds with
        //    cert_cache_persisted=false, then unblock directory and verify try_persist_cert_cache()
        //    persists atomically ONCE and becomes a zero-I/O no-op thereafter.
        let ro_slot = dir.join("deferred-parent");
        fs::write(&ro_slot, b"blocker").unwrap();
        let deferred_cache = ro_slot.join("mfi-cert.bin");
        let mfi_def = CachedMfi::init_with_cert_cache(make_bus(), Some(&deferred_cache)).unwrap();
        assert!(!mfi_def.cert_from_disk_cache());
        assert!(!mfi_def.cert_cache_persisted());
        assert!(!mfi_def.try_persist_cert_cache());
        assert!(!mfi_def.cert_cache_persisted());

        fs::remove_file(&ro_slot).unwrap();
        fs::create_dir_all(&ro_slot).unwrap();
        assert!(mfi_def.try_persist_cert_cache());
        assert!(mfi_def.cert_cache_persisted());
        assert!(deferred_cache.exists());
        let def_meta1 = fs::metadata(&deferred_cache).unwrap();

        // Repeat call is a lock-free no-op returning false and preserving inode
        assert!(!mfi_def.try_persist_cert_cache());
        let def_meta2 = fs::metadata(&deferred_cache).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            assert_eq!(def_meta1.ino(), def_meta2.ino());
        }
        assert_eq!(
            load_cached_mfi_cert(&deferred_cache, &mfi_def.chip_info()).as_deref(),
            Some(cert.as_slice())
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
