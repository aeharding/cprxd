// SPDX-License-Identifier: GPL-3.0-or-later
//! Clean-room Linux Kernel Bluetooth Management API (`HCI_CHANNEL_CONTROL`) &
//! Direct `AF_BLUETOOTH` / `BTPROTO_RFCOMM` fast-connect / immediate ACL disconnect.
//!
//! Eliminates two major BlueZ D-Bus cold-connect bottlenecks while staying 100%
//! head-unit-agnostic and falling back transparently to BlueZ D-Bus on miss or error:
//! 1. **Zero-D-Bus Direct RFCOMM (`BTPROTO_RFCOMM` + `BT_SECURITY_MEDIUM`):**
//!    Brings up `hci0` (`SET_BREDR`, `SET_SSP`, `SET_SECURE_CONN`, `SET_CONNECTABLE`,
//!    `SET_FAST_CONNECTABLE`, `LOAD_LINK_KEYS`, `SET_POWERED`) if not already powered, then
//!    dials the cached `(peer_mac, rc_channel)` directly — skipping BlueZ's `psm=1` SDP query
//!    and `L2CAP Config Timeout` (`-800 to -1,300 ms`), and allowing `dbus-daemon` +
//!    `bluetoothd` to boot cleanly after early splash/guest init.
//! 2. **Immediate `MGMT_OP_DISCONNECT (0x0014)`:**
//!    Tears down BR/EDR ACL immediately after `BT_RFCOMM_CLOSED` (`~50–155 ms` on
//!    hardware vs `1,800–2,700 ms` via BlueZ `Device1.Disconnect()`).

use crate::bt_cache::BluezLinkKey;

// Standard Linux kernel Bluetooth Management UAPI constants (`include/net/bluetooth/mgmt.h`)
pub const MGMT_HDR_SIZE: usize = 6;
pub const MGMT_OP_READ_INFO: u16 = 0x0004;
pub const MGMT_OP_SET_POWERED: u16 = 0x0005;
pub const MGMT_OP_SET_CONNECTABLE: u16 = 0x0007;
pub const MGMT_OP_SET_FAST_CONNECTABLE: u16 = 0x0008;
pub const MGMT_OP_SET_SSP: u16 = 0x000B;
pub const MGMT_OP_LOAD_LINK_KEYS: u16 = 0x0012;
pub const MGMT_OP_DISCONNECT: u16 = 0x0014;
pub const MGMT_OP_SET_BREDR: u16 = 0x002A;
pub const MGMT_OP_SET_SECURE_CONN: u16 = 0x002D;

pub const MGMT_EV_CMD_COMPLETE: u16 = 0x0001;
pub const MGMT_EV_CMD_STATUS: u16 = 0x0002;

pub const MGMT_STATUS_SUCCESS: u8 = 0x00;
pub const MGMT_STATUS_NOT_CONNECTED: u8 = 0x02;
/// Returned by Linux 6.x/7.x `net/bluetooth/mgmt.c` `disconnect_sync()` via
/// `mgmt_status(-ENOTCONN)` when the target peer ACL is already disconnected.
pub const MGMT_STATUS_DISCONNECTED: u8 = 0x0E;
pub const MGMT_STATUS_NOT_POWERED: u8 = 0x0F;
pub const MGMT_STATUS_INVALID_INDEX: u8 = 0x11;

/// Returns `true` when a Linux `MGMT_OP_DISCONNECT (0x0014)` completion status confirms
/// the target peer has no active BR/EDR ACL link (`SUCCESS`, `NOT_CONNECTED`, `DISCONNECTED`,
/// or `NOT_POWERED`). Real failures (e.g. `FAILED 0x03`, `TIMEOUT 0x08`, `INVALID_PARAMS 0x0D`)
/// return `false`.
#[inline]
pub const fn is_mgmt_disconnect_confirmed(status: u8) -> bool {
    matches!(
        status,
        MGMT_STATUS_SUCCESS
            | MGMT_STATUS_NOT_CONNECTED
            | MGMT_STATUS_DISCONNECTED
            | MGMT_STATUS_NOT_POWERED
    )
}

pub const MGMT_SETTING_POWERED: u32 = 1 << 0;
pub const MGMT_SETTING_CONNECTABLE: u32 = 1 << 1;
pub const MGMT_SETTING_FAST_CONNECTABLE: u32 = 1 << 2;
pub const MGMT_SETTING_SSP: u32 = 1 << 6;
pub const MGMT_SETTING_BREDR: u32 = 1 << 7;
pub const MGMT_SETTING_SECURE_CONN: u32 = 1 << 11;

pub const BDADDR_BREDR: u8 = 0x00;

/// Parses `"hci0"` -> `Some(0)`, `"hci1"` -> `Some(1)`.
pub fn parse_hci_index(hci: &str) -> Option<u16> {
    hci.trim().strip_prefix("hci")?.parse::<u16>().ok()
}

/// Converts standard display-order MAC `[AA, BB, CC, DD, EE, FF]` to Linux `bdaddr_t` little-endian byte order.
#[inline]
pub fn mac_to_bdaddr_le(mac: [u8; 6]) -> [u8; 6] {
    [mac[5], mac[4], mac[3], mac[2], mac[1], mac[0]]
}

/// Converts Linux `bdaddr_t` little-endian bytes back to display-order MAC `[AA, BB, CC, DD, EE, FF]`.
#[inline]
pub fn bdaddr_le_to_mac(le: [u8; 6]) -> [u8; 6] {
    [le[5], le[4], le[3], le[2], le[1], le[0]]
}

/// Encodes one Linux Bluetooth MGMT command frame (`struct mgmt_hdr` + payload).
pub fn encode_mgmt_cmd(opcode: u16, index: u16, params: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(MGMT_HDR_SIZE + params.len());
    out.extend_from_slice(&opcode.to_le_bytes());
    out.extend_from_slice(&index.to_le_bytes());
    out.extend_from_slice(&(params.len() as u16).to_le_bytes());
    out.extend_from_slice(params);
    out
}

/// Encodes `MGMT_OP_LOAD_LINK_KEYS` (`0x0012`) payload (`debug_keys = 0`).
pub fn encode_load_link_keys_params(keys: &[BluezLinkKey]) -> Vec<u8> {
    let mut out = Vec::with_capacity(3 + keys.len() * 25);
    out.push(0u8); // debug_keys = false
    let count = keys.len().min(u16::MAX as usize) as u16;
    out.extend_from_slice(&count.to_le_bytes());
    for k in keys.iter().take(usize::from(count)) {
        out.extend_from_slice(&mac_to_bdaddr_le(k.peer_mac));
        out.push(BDADDR_BREDR);
        out.push(k.key_type);
        out.extend_from_slice(&k.val);
        out.push(k.pin_len);
    }
    out
}

/// Encodes `MGMT_OP_DISCONNECT` (`0x0014`) payload (`struct mgmt_cp_disconnect`, 7 bytes).
pub fn encode_disconnect_params(peer_mac: [u8; 6]) -> [u8; 7] {
    let le = mac_to_bdaddr_le(peer_mac);
    [le[0], le[1], le[2], le[3], le[4], le[5], BDADDR_BREDR]
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MgmtReply {
    CmdComplete {
        cmd_opcode: u16,
        status: u8,
        params: Vec<u8>,
    },
    CmdStatus {
        cmd_opcode: u16,
        status: u8,
    },
    OtherEvent {
        evt_code: u16,
    },
}

/// Decodes one MGMT frame for `expected_index`. Returns `None` if malformed or for another index.
pub fn decode_mgmt_frame(buf: &[u8], expected_index: u16) -> Option<MgmtReply> {
    if buf.len() < MGMT_HDR_SIZE {
        return None;
    }
    let evt_code = u16::from_le_bytes([buf[0], buf[1]]);
    let index = u16::from_le_bytes([buf[2], buf[3]]);
    let plen = usize::from(u16::from_le_bytes([buf[4], buf[5]]));
    if index != expected_index || buf.len() < MGMT_HDR_SIZE + plen {
        return None;
    }
    let payload = &buf[MGMT_HDR_SIZE..MGMT_HDR_SIZE + plen];
    match evt_code {
        MGMT_EV_CMD_COMPLETE if payload.len() >= 3 => {
            let cmd_opcode = u16::from_le_bytes([payload[0], payload[1]]);
            let status = payload[2];
            Some(MgmtReply::CmdComplete {
                cmd_opcode,
                status,
                params: payload[3..].to_vec(),
            })
        }
        MGMT_EV_CMD_STATUS if payload.len() >= 3 => {
            let cmd_opcode = u16::from_le_bytes([payload[0], payload[1]]);
            let status = payload[2];
            Some(MgmtReply::CmdStatus { cmd_opcode, status })
        }
        _ => Some(MgmtReply::OtherEvent { evt_code }),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MgmtControllerInfo {
    pub adapter_mac: [u8; 6],
    pub supported_settings: u32,
    pub current_settings: u32,
}

impl MgmtControllerInfo {
    pub fn is_powered(&self) -> bool {
        (self.current_settings & MGMT_SETTING_POWERED) != 0
    }
}

/// Parses `MGMT_OP_READ_INFO` (`0x0004`) reply parameters (`bdaddr[6]`, `version`, `manufacturer`,
/// `supported_settings`, `current_settings`, ...).
pub fn parse_read_info_reply(params: &[u8]) -> Option<MgmtControllerInfo> {
    if params.len() < 17 {
        return None;
    }
    let le: [u8; 6] = params[0..6].try_into().ok()?;
    let supported_settings = u32::from_le_bytes([params[9], params[10], params[11], params[12]]);
    let current_settings = u32::from_le_bytes([params[13], params[14], params[15], params[16]]);
    Some(MgmtControllerInfo {
        adapter_mac: bdaddr_le_to_mac(le),
        supported_settings,
        current_settings,
    })
}

/// Computes the ordered MGMT settings actions needed to power on a cold `hci` controller
/// (strictly BEFORE `bluetoothd` starts) while never touching an already-powered adapter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ColdPowerPlan {
    pub set_bredr: bool,
    pub set_ssp: bool,
    pub set_secure_conn: bool,
    pub set_connectable: bool,
    pub load_link_keys: bool,
    pub set_powered: bool,
    pub set_fast_connectable: bool,
}

pub fn plan_cold_power_on(info: &MgmtControllerInfo) -> ColdPowerPlan {
    if info.is_powered() {
        return ColdPowerPlan {
            set_bredr: false,
            set_ssp: false,
            set_secure_conn: false,
            set_connectable: false,
            load_link_keys: false,
            set_powered: false,
            set_fast_connectable: false,
        };
    }
    let sup = info.supported_settings;
    let cur = info.current_settings;
    ColdPowerPlan {
        set_bredr: (sup & MGMT_SETTING_BREDR) != 0 && (cur & MGMT_SETTING_BREDR) == 0,
        set_ssp: (sup & MGMT_SETTING_SSP) != 0 && (cur & MGMT_SETTING_SSP) == 0,
        set_secure_conn: (sup & MGMT_SETTING_SECURE_CONN) != 0
            && (cur & MGMT_SETTING_SECURE_CONN) == 0,
        set_connectable: (sup & MGMT_SETTING_CONNECTABLE) != 0
            && (cur & MGMT_SETTING_CONNECTABLE) == 0,
        load_link_keys: true,
        set_powered: true,
        set_fast_connectable: (sup & MGMT_SETTING_FAST_CONNECTABLE) != 0
            && (cur & MGMT_SETTING_FAST_CONNECTABLE) == 0,
    }
}

/// Outcome of a direct `AF_BLUETOOTH` `BTPROTO_RFCOMM` connection attempt.
#[derive(Debug)]
pub enum DirectRfcommOutcome {
    Connected(std::os::unix::io::RawFd),
    /// Remote peer refused the cached RFCOMM server channel (`ECONNREFUSED` — e.g. iOS rotated it).
    ChannelRefused,
    /// Timed out waiting for peer ACL/RFCOMM (phone not yet in range or radio busy).
    TimedOut,
    /// Aborted because CarPlay went active, disconnect hold armed, or daemon stopped.
    Aborted,
    /// Kernel socket / transport unavailable (fall back cleanly to BlueZ D-Bus).
    Unavailable(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MgmtDisconnectOutcome {
    pub confirmed: bool,
    pub elapsed_ms: u64,
    pub status: u8,
}

#[cfg(target_os = "linux")]
pub mod linux {
    use super::*;
    use crate::bt_cache::{
        MAX_RFCOMM_CHANNEL, MIN_RFCOMM_CHANNEL, format_mac, load_bluez_link_keys, parse_mac,
    };
    use std::io;
    use std::os::unix::io::RawFd;
    use std::path::Path;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;
    use std::time::{Duration, Instant};

    const AF_BLUETOOTH: libc::c_int = 31;
    const BTPROTO_HCI: libc::c_int = 1;
    const BTPROTO_RFCOMM: libc::c_int = 3;
    const SOL_BLUETOOTH: libc::c_int = 274;
    const BT_SECURITY: libc::c_int = 4;
    const BT_SECURITY_MEDIUM: u8 = 2;
    const HCI_DEV_NONE: u16 = 0xFFFF;
    const HCI_CHANNEL_CONTROL: u16 = 3;

    #[repr(C)]
    struct SockAddrHci {
        hci_family: libc::sa_family_t,
        hci_dev: u16,
        hci_channel: u16,
    }

    #[repr(C)]
    struct SockAddrRc {
        rc_family: libc::sa_family_t,
        rc_bdaddr: [u8; 6],
        rc_channel: u8,
    }

    #[repr(C)]
    struct BtSecurity {
        level: u8,
        key_size: u8,
    }

    struct OwnedFdGuard(RawFd);
    impl Drop for OwnedFdGuard {
        fn drop(&mut self) {
            if self.0 >= 0 {
                unsafe {
                    libc::close(self.0);
                }
            }
        }
    }

    fn open_mgmt_socket() -> io::Result<OwnedFdGuard> {
        let fd = unsafe {
            libc::socket(
                AF_BLUETOOTH,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
                BTPROTO_HCI,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let guard = OwnedFdGuard(fd);
        let addr = SockAddrHci {
            hci_family: AF_BLUETOOTH as libc::sa_family_t,
            hci_dev: HCI_DEV_NONE,
            hci_channel: HCI_CHANNEL_CONTROL,
        };
        let rc = unsafe {
            libc::bind(
                fd,
                &addr as *const SockAddrHci as *const libc::sockaddr,
                std::mem::size_of::<SockAddrHci>() as libc::socklen_t,
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(guard)
    }

    fn mgmt_transact(
        fd: RawFd,
        hci_index: u16,
        opcode: u16,
        params: &[u8],
        timeout: Duration,
    ) -> io::Result<(u8, Vec<u8>)> {
        let frame = encode_mgmt_cmd(opcode, hci_index, params);
        let mut off = 0usize;
        let deadline = Instant::now() + timeout;
        while off < frame.len() {
            let n = unsafe {
                libc::write(
                    fd,
                    frame[off..].as_ptr() as *const libc::c_void,
                    frame.len() - off,
                )
            };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                if err.kind() == io::ErrorKind::WouldBlock {
                    let rem = deadline.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "MGMT write timed out",
                        ));
                    }
                    let mut pfd = libc::pollfd {
                        fd,
                        events: libc::POLLOUT,
                        revents: 0,
                    };
                    let _ = unsafe { libc::poll(&mut pfd, 1, rem.as_millis().min(200) as i32) };
                    continue;
                }
                return Err(err);
            }
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "MGMT write returned 0",
                ));
            }
            off += n as usize;
        }

        let mut buf = [0u8; 1024];
        loop {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("MGMT op 0x{opcode:04x} timed out"),
                ));
            }
            let mut pfd = libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            };
            let prc = unsafe { libc::poll(&mut pfd, 1, rem.as_millis().min(100) as i32) };
            if prc < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            if prc == 0 {
                continue;
            }
            let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted
                    || err.kind() == io::ErrorKind::WouldBlock
                {
                    continue;
                }
                return Err(err);
            }
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "MGMT socket EOF",
                ));
            }
            if let Some(reply) = decode_mgmt_frame(&buf[..n as usize], hci_index) {
                match reply {
                    MgmtReply::CmdComplete {
                        cmd_opcode,
                        status,
                        params,
                    } if cmd_opcode == opcode => return Ok((status, params)),
                    MgmtReply::CmdStatus { cmd_opcode, status } if cmd_opcode == opcode => {
                        return Ok((status, Vec::new()));
                    }
                    _ => {}
                }
            }
        }
    }

    /// Queries the remote RFCOMM server channel (`1..=30`) on a connected `AF_BLUETOOTH` socket
    /// (used inside BlueZ `Profile1.NewConnection` on `IAP2_CLIENT_PROFILE_PATH` to learn iPhone's
    /// dynamically assigned `IAP2_PHONE_UUID` RFCOMM channel).
    pub fn get_rfcomm_peer_channel(fd: RawFd) -> Option<u8> {
        let mut sa = SockAddrRc {
            rc_family: 0,
            rc_bdaddr: [0u8; 6],
            rc_channel: 0,
        };
        let mut len = std::mem::size_of::<SockAddrRc>() as libc::socklen_t;
        let rc = unsafe {
            libc::getpeername(
                fd,
                &mut sa as *mut SockAddrRc as *mut libc::sockaddr,
                &mut len,
            )
        };
        if rc != 0 {
            return None;
        }
        if libc::c_int::from(sa.rc_family) == AF_BLUETOOTH
            && (MIN_RFCOMM_CHANNEL..=MAX_RFCOMM_CHANNEL).contains(&sa.rc_channel)
        {
            Some(sa.rc_channel)
        } else {
            None
        }
    }

    /// Ensures `hci` is powered with BR/EDR + SSP + persisted `[LinkKey]`s loaded so direct
    /// `AF_BLUETOOTH` `BTPROTO_RFCOMM` works immediately even before `dbus-daemon`/`bluetoothd`
    /// start. If `hci` is already powered, returns immediately without touching kernel link keys.
    /// Non-fatal best-effort MGMT warnings (`SET_SECURE_CONN`, `SET_CONNECTABLE`,
    /// `SET_FAST_CONNECTABLE`) are returned alongside [`MgmtControllerInfo`] so callers can log
    /// them loudly instead of swallowing.
    pub fn ensure_hci_ready_for_direct_rfcomm(
        hci: &str,
        bt_lib_dir: &Path,
        stop: &AtomicBool,
        wait_budget: Duration,
    ) -> Result<(MgmtControllerInfo, Vec<String>), String> {
        let hci_index = parse_hci_index(hci).ok_or_else(|| format!("invalid hci name '{hci}'"))?;
        let sock = open_mgmt_socket().map_err(|e| format!("open MGMT socket failed: {e}"))?;

        let deadline = Instant::now() + wait_budget;
        let info = loop {
            if stop.load(Ordering::Relaxed) {
                return Err("stopped".into());
            }
            match mgmt_transact(
                sock.0,
                hci_index,
                MGMT_OP_READ_INFO,
                &[],
                Duration::from_millis(500),
            ) {
                Ok((MGMT_STATUS_SUCCESS, params)) => {
                    if let Some(parsed) = parse_read_info_reply(&params) {
                        break parsed;
                    }
                    return Err("malformed MGMT READ_INFO reply".into());
                }
                Ok((MGMT_STATUS_INVALID_INDEX, _)) => {
                    if Instant::now() >= deadline {
                        return Err(format!("{hci} not registered yet (INVALID_INDEX)"));
                    }
                    thread::sleep(Duration::from_millis(25));
                }
                Ok((status, _)) => {
                    return Err(format!("MGMT READ_INFO status=0x{status:02x}"));
                }
                Err(e) => return Err(format!("MGMT READ_INFO io error: {e}")),
            }
        };

        let plan = plan_cold_power_on(&info);
        if !plan.set_powered {
            return Ok((info, Vec::new()));
        }

        let adapter_mac_str = format_mac(&info.adapter_mac);
        let keys = load_bluez_link_keys(bt_lib_dir, &adapter_mac_str);
        if keys.is_empty() {
            return Err(format!(
                "no persisted [LinkKey] under {}/{adapter_mac_str}",
                bt_lib_dir.display()
            ));
        }

        let cmd_timeout = Duration::from_millis(1_000);
        let mut warnings = Vec::new();
        if plan.set_bredr {
            let (st, _) = mgmt_transact(sock.0, hci_index, MGMT_OP_SET_BREDR, &[1u8], cmd_timeout)
                .map_err(|e| format!("MGMT SET_BREDR failed: {e}"))?;
            if st != MGMT_STATUS_SUCCESS {
                return Err(format!("MGMT SET_BREDR status=0x{st:02x}"));
            }
        }
        if plan.set_ssp {
            let (st, _) = mgmt_transact(sock.0, hci_index, MGMT_OP_SET_SSP, &[1u8], cmd_timeout)
                .map_err(|e| format!("MGMT SET_SSP failed: {e}"))?;
            if st != MGMT_STATUS_SUCCESS {
                return Err(format!("MGMT SET_SSP status=0x{st:02x}"));
            }
        }
        if plan.set_secure_conn {
            match mgmt_transact(
                sock.0,
                hci_index,
                MGMT_OP_SET_SECURE_CONN,
                &[1u8],
                cmd_timeout,
            ) {
                Ok((MGMT_STATUS_SUCCESS, _)) => {}
                Ok((st, _)) => warnings.push(format!("MGMT SET_SECURE_CONN status=0x{st:02x}")),
                Err(e) => warnings.push(format!("MGMT SET_SECURE_CONN failed: {e}")),
            }
        }
        // Per Linux `net/bluetooth/mgmt.c`, enable `MGMT_OP_SET_CONNECTABLE (0x0007)` strictly
        // BEFORE `MGMT_OP_SET_FAST_CONNECTABLE (0x0008)` and `MGMT_OP_SET_POWERED (0x0005)` so
        // fast page-scan is immediately active on cold power-on even before `bluetoothd` boots.
        if plan.set_connectable {
            match mgmt_transact(
                sock.0,
                hci_index,
                MGMT_OP_SET_CONNECTABLE,
                &[1u8],
                cmd_timeout,
            ) {
                Ok((MGMT_STATUS_SUCCESS, _)) => {}
                Ok((st, _)) => {
                    warnings.push(format!("MGMT SET_CONNECTABLE status=0x{st:02x}"));
                }
                Err(e) => warnings.push(format!("MGMT SET_CONNECTABLE failed: {e}")),
            }
        }
        if plan.set_fast_connectable {
            match mgmt_transact(
                sock.0,
                hci_index,
                MGMT_OP_SET_FAST_CONNECTABLE,
                &[1u8],
                cmd_timeout,
            ) {
                Ok((MGMT_STATUS_SUCCESS, _)) => {}
                Ok((st, _)) => {
                    warnings.push(format!("MGMT SET_FAST_CONNECTABLE status=0x{st:02x}"));
                }
                Err(e) => warnings.push(format!("MGMT SET_FAST_CONNECTABLE failed: {e}")),
            }
        }
        if plan.load_link_keys {
            let payload = encode_load_link_keys_params(&keys);
            let (st, _) = mgmt_transact(
                sock.0,
                hci_index,
                MGMT_OP_LOAD_LINK_KEYS,
                &payload,
                cmd_timeout,
            )
            .map_err(|e| format!("MGMT LOAD_LINK_KEYS failed: {e}"))?;
            if st != MGMT_STATUS_SUCCESS {
                return Err(format!("MGMT LOAD_LINK_KEYS status=0x{st:02x}"));
            }
        }
        let (st, _) = mgmt_transact(
            sock.0,
            hci_index,
            MGMT_OP_SET_POWERED,
            &[1u8],
            Duration::from_millis(2_000),
        )
        .map_err(|e| format!("MGMT SET_POWERED failed: {e}"))?;
        if st != MGMT_STATUS_SUCCESS {
            return Err(format!("MGMT SET_POWERED status=0x{st:02x}"));
        }
        Ok((info, warnings))
    }

    /// Immediately disconnects a BR/EDR peer ACL via kernel `MGMT_OP_DISCONNECT` (`0x0014`).
    /// Bypasses BlueZ's 2 s `DISCONNECT_TIMER`, completing baseband `HCI_Disconnect` in ~50–155 ms
    /// and working even before `dbus-daemon`/`bluetoothd` have started.
    pub fn mgmt_disconnect_acl(
        hci: &str,
        peer_mac: &str,
        timeout: Duration,
    ) -> Result<MgmtDisconnectOutcome, String> {
        let start = Instant::now();
        let hci_index = parse_hci_index(hci).ok_or_else(|| format!("invalid hci name '{hci}'"))?;
        let mac = parse_mac(peer_mac).ok_or_else(|| format!("invalid peer MAC '{peer_mac}'"))?;
        let sock = open_mgmt_socket().map_err(|e| format!("open MGMT socket failed: {e}"))?;
        let params = encode_disconnect_params(mac);
        let (status, _) = mgmt_transact(sock.0, hci_index, MGMT_OP_DISCONNECT, &params, timeout)
            .map_err(|e| format!("MGMT DISCONNECT failed: {e}"))?;
        let confirmed = is_mgmt_disconnect_confirmed(status);
        Ok(MgmtDisconnectOutcome {
            confirmed,
            elapsed_ms: start.elapsed().as_millis() as u64,
            status,
        })
    }

    /// Opens a direct `AF_BLUETOOTH` `BTPROTO_RFCOMM` connection with `BT_SECURITY_MEDIUM`
    /// straight to `(peer_mac, channel)`, completely skipping BlueZ `psm=1` SDP lookup.
    pub fn connect_direct_rfcomm<F>(
        local_adapter_mac: Option<[u8; 6]>,
        peer_mac: [u8; 6],
        channel: u8,
        timeout: Duration,
        should_abort: F,
    ) -> DirectRfcommOutcome
    where
        F: Fn() -> bool,
    {
        if !(MIN_RFCOMM_CHANNEL..=MAX_RFCOMM_CHANNEL).contains(&channel) {
            return DirectRfcommOutcome::Unavailable(format!("invalid RFCOMM channel {channel}"));
        }
        let fd = unsafe {
            libc::socket(
                AF_BLUETOOTH,
                libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
                BTPROTO_RFCOMM,
            )
        };
        if fd < 0 {
            return DirectRfcommOutcome::Unavailable(format!(
                "RFCOMM socket failed: {}",
                io::Error::last_os_error()
            ));
        }
        let mut guard = OwnedFdGuard(fd);

        if let Some(src_mac) = local_adapter_mac
            && src_mac != [0u8; 6]
        {
            let local_addr = SockAddrRc {
                rc_family: AF_BLUETOOTH as libc::sa_family_t,
                rc_bdaddr: mac_to_bdaddr_le(src_mac),
                rc_channel: 0,
            };
            let brc = unsafe {
                libc::bind(
                    fd,
                    &local_addr as *const SockAddrRc as *const libc::sockaddr,
                    std::mem::size_of::<SockAddrRc>() as libc::socklen_t,
                )
            };
            if brc < 0 {
                return DirectRfcommOutcome::Unavailable(format!(
                    "RFCOMM bind local adapter failed: {}",
                    io::Error::last_os_error()
                ));
            }
        }

        let sec = BtSecurity {
            level: BT_SECURITY_MEDIUM,
            key_size: 0,
        };
        let sec_rc = unsafe {
            libc::setsockopt(
                fd,
                SOL_BLUETOOTH,
                BT_SECURITY,
                &sec as *const BtSecurity as *const libc::c_void,
                std::mem::size_of::<BtSecurity>() as libc::socklen_t,
            )
        };
        if sec_rc < 0 {
            return DirectRfcommOutcome::Unavailable(format!(
                "BT_SECURITY_MEDIUM failed: {}",
                io::Error::last_os_error()
            ));
        }

        let addr = SockAddrRc {
            rc_family: AF_BLUETOOTH as libc::sa_family_t,
            rc_bdaddr: mac_to_bdaddr_le(peer_mac),
            rc_channel: channel,
        };
        let crc = unsafe {
            libc::connect(
                fd,
                &addr as *const SockAddrRc as *const libc::sockaddr,
                std::mem::size_of::<SockAddrRc>() as libc::socklen_t,
            )
        };
        if crc == 0 {
            let out_fd = guard.0;
            guard.0 = -1;
            return DirectRfcommOutcome::Connected(out_fd);
        }
        let err = io::Error::last_os_error();
        match err.raw_os_error() {
            Some(libc::EINPROGRESS) | Some(libc::EAGAIN) => {}
            Some(libc::ECONNREFUSED) => return DirectRfcommOutcome::ChannelRefused,
            _ => return DirectRfcommOutcome::Unavailable(format!("RFCOMM connect failed: {err}")),
        }

        let deadline = Instant::now() + timeout;
        loop {
            if should_abort() {
                return DirectRfcommOutcome::Aborted;
            }
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return DirectRfcommOutcome::TimedOut;
            }
            let mut pfd = libc::pollfd {
                fd,
                events: libc::POLLOUT,
                revents: 0,
            };
            let prc = unsafe { libc::poll(&mut pfd, 1, rem.as_millis().min(50) as i32) };
            if prc < 0 {
                let perr = io::Error::last_os_error();
                if perr.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return DirectRfcommOutcome::Unavailable(format!("RFCOMM poll failed: {perr}"));
            }
            if prc == 0 {
                continue;
            }
            let mut so_err: libc::c_int = 0;
            let mut opt_len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
            let grc = unsafe {
                libc::getsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_ERROR,
                    &mut so_err as *mut libc::c_int as *mut libc::c_void,
                    &mut opt_len,
                )
            };
            if grc < 0 {
                return DirectRfcommOutcome::Unavailable(format!(
                    "RFCOMM SO_ERROR failed: {}",
                    io::Error::last_os_error()
                ));
            }
            if so_err == 0 {
                let out_fd = guard.0;
                guard.0 = -1;
                return DirectRfcommOutcome::Connected(out_fd);
            }
            if so_err == libc::ECONNREFUSED {
                return DirectRfcommOutcome::ChannelRefused;
            }
            if matches!(
                so_err,
                libc::ETIMEDOUT | libc::EHOSTDOWN | libc::EHOSTUNREACH
            ) {
                return DirectRfcommOutcome::TimedOut;
            }
            return DirectRfcommOutcome::Unavailable(format!(
                "RFCOMM connect SO_ERROR={so_err} ({})",
                io::Error::from_raw_os_error(so_err)
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bt_cache::parse_mac;

    #[test]
    fn hci_index_and_bdaddr_endianness() {
        assert_eq!(parse_hci_index("hci0"), Some(0));
        assert_eq!(parse_hci_index("hci12"), Some(12));
        assert_eq!(parse_hci_index("eth0"), None);
        assert_eq!(parse_hci_index("hci"), None);

        let mac = parse_mac("58:E2:8F:45:90:A9").unwrap();
        let le = mac_to_bdaddr_le(mac);
        assert_eq!(le, [0xA9, 0x90, 0x45, 0x8F, 0xE2, 0x58]);
        assert_eq!(bdaddr_le_to_mac(le), mac);
    }

    #[test]
    fn mgmt_disconnect_and_load_link_keys_wire_vectors() {
        // Exact wire vectors locking EVERY Linux `include/net/bluetooth/mgmt.h` opcode we send.
        assert_eq!(
            encode_mgmt_cmd(MGMT_OP_READ_INFO, 0, &[]),
            vec![0x04, 0x00, 0x00, 0x00, 0x00, 0x00]
        );
        assert_eq!(
            encode_mgmt_cmd(MGMT_OP_SET_POWERED, 0, &[1]),
            vec![0x05, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01]
        );
        assert_eq!(
            encode_mgmt_cmd(MGMT_OP_SET_CONNECTABLE, 0, &[1]),
            vec![0x07, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01]
        );
        assert_eq!(
            encode_mgmt_cmd(MGMT_OP_SET_FAST_CONNECTABLE, 0, &[1]),
            vec![0x08, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01]
        );
        assert_eq!(
            encode_mgmt_cmd(MGMT_OP_SET_SSP, 0, &[1]),
            vec![0x0B, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01]
        );
        assert_eq!(
            encode_mgmt_cmd(MGMT_OP_SET_BREDR, 0, &[1]),
            vec![0x2A, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01]
        );
        assert_eq!(
            encode_mgmt_cmd(MGMT_OP_SET_SECURE_CONN, 0, &[1]),
            vec![0x2D, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01]
        );

        // Exact wire bytes matching live silicon capture (`w12_hci_mon.log` MGMT_OP_DISCONNECT 0x0014)
        let peer = parse_mac("58:E2:8F:45:90:A9").unwrap();
        let disc = encode_mgmt_cmd(MGMT_OP_DISCONNECT, 0, &encode_disconnect_params(peer));
        assert_eq!(
            disc,
            vec![
                0x14, 0x00, // opcode LE
                0x00, 0x00, // hci0 LE
                0x07, 0x00, // len=7 LE
                0xA9, 0x90, 0x45, 0x8F, 0xE2, 0x58, // bdaddr LE
                0x00, // BDADDR_BREDR
            ]
        );

        let key = BluezLinkKey {
            peer_mac: peer,
            key_type: 4,
            val: [
                0x9c, 0x7d, 0x4c, 0x78, 0x6f, 0x93, 0x0e, 0xd9, 0x74, 0xeb, 0x01, 0x02, 0x03, 0x04,
                0x05, 0x06,
            ],
            pin_len: 0,
        };
        let params = encode_load_link_keys_params(&[key]);
        assert_eq!(params.len(), 3 + 25);
        assert_eq!(params[0], 0); // debug_keys = false
        assert_eq!(&params[1..3], &[0x01, 0x00]); // key_count = 1 LE
        assert_eq!(&params[3..9], &[0xA9, 0x90, 0x45, 0x8F, 0xE2, 0x58]); // bdaddr LE
        assert_eq!(params[9], BDADDR_BREDR);
        assert_eq!(params[10], 4); // key_type
        assert_eq!(params[11], 0x9c); // key val preserved forward
        assert_eq!(params[26], 0x06);
        assert_eq!(params[27], 0); // pin_len
    }

    #[test]
    fn decode_mgmt_reply_and_read_info_and_cold_power_plan() {
        // MGMT_EV_CMD_COMPLETE for MGMT_OP_DISCONNECT (status=0)
        let cc = [
            0x01, 0x00, // MGMT_EV_CMD_COMPLETE
            0x00, 0x00, // hci0
            0x0A, 0x00, // len=10
            0x14, 0x00, // cmd_opcode=0x0014
            0x00, // status=SUCCESS
            0xA9, 0x90, 0x45, 0x8F, 0xE2, 0x58, 0x00,
        ];
        assert_eq!(
            decode_mgmt_frame(&cc, 0),
            Some(MgmtReply::CmdComplete {
                cmd_opcode: MGMT_OP_DISCONNECT,
                status: MGMT_STATUS_SUCCESS,
                params: vec![0xA9, 0x90, 0x45, 0x8F, 0xE2, 0x58, 0x00],
            })
        );
        // Wrong hci index ignored
        assert_eq!(decode_mgmt_frame(&cc, 1), None);

        // MGMT_EV_CMD_STATUS (NOT_CONNECTED)
        let cs = [0x02, 0x00, 0x00, 0x00, 0x03, 0x00, 0x14, 0x00, 0x02];
        assert_eq!(
            decode_mgmt_frame(&cs, 0),
            Some(MgmtReply::CmdStatus {
                cmd_opcode: MGMT_OP_DISCONNECT,
                status: MGMT_STATUS_NOT_CONNECTED,
            })
        );

        // Linux 6.x/7.x `disconnect_sync()` returns MGMT_STATUS_DISCONNECTED (0x0E) via
        // `mgmt_status(-ENOTCONN)` when the peer is already disconnected!
        let cc_disc = [
            0x01, 0x00, 0x00, 0x00, 0x0A, 0x00, 0x14, 0x00, 0x0E, 0xA9, 0x90, 0x45, 0x8F, 0xE2,
            0x58, 0x00,
        ];
        assert_eq!(
            decode_mgmt_frame(&cc_disc, 0),
            Some(MgmtReply::CmdComplete {
                cmd_opcode: MGMT_OP_DISCONNECT,
                status: MGMT_STATUS_DISCONNECTED,
                params: vec![0xA9, 0x90, 0x45, 0x8F, 0xE2, 0x58, 0x00],
            })
        );
        assert!(is_mgmt_disconnect_confirmed(MGMT_STATUS_SUCCESS));
        assert!(is_mgmt_disconnect_confirmed(MGMT_STATUS_NOT_CONNECTED));
        assert!(is_mgmt_disconnect_confirmed(MGMT_STATUS_DISCONNECTED));
        assert!(is_mgmt_disconnect_confirmed(MGMT_STATUS_NOT_POWERED));
        assert!(!is_mgmt_disconnect_confirmed(0x03)); // MGMT_STATUS_FAILED
        assert!(!is_mgmt_disconnect_confirmed(0x08)); // MGMT_STATUS_TIMEOUT
        assert!(!is_mgmt_disconnect_confirmed(0x0B)); // MGMT_STATUS_REJECTED
        assert!(!is_mgmt_disconnect_confirmed(0x0D)); // MGMT_STATUS_INVALID_PARAMS
        assert!(!is_mgmt_disconnect_confirmed(MGMT_STATUS_INVALID_INDEX));

        // Parse READ_INFO & verify cold-power plan vs already-powered no-op plan
        let mut info_bytes = vec![0u8; 280];
        let ad = parse_mac("0E:D9:C1:8D:89:37").unwrap();
        info_bytes[0..6].copy_from_slice(&mac_to_bdaddr_le(ad));
        let sup = MGMT_SETTING_POWERED
            | MGMT_SETTING_CONNECTABLE
            | MGMT_SETTING_BREDR
            | MGMT_SETTING_SSP
            | MGMT_SETTING_SECURE_CONN
            | MGMT_SETTING_FAST_CONNECTABLE;
        info_bytes[9..13].copy_from_slice(&sup.to_le_bytes());
        info_bytes[13..17].copy_from_slice(&MGMT_SETTING_BREDR.to_le_bytes()); // cold: powered=0, connectable=0, ssp=0
        let info = parse_read_info_reply(&info_bytes).unwrap();
        assert_eq!(info.adapter_mac, ad);
        assert!(!info.is_powered());
        let plan = plan_cold_power_on(&info);
        assert_eq!(
            plan,
            ColdPowerPlan {
                set_bredr: false,
                set_ssp: true,
                set_secure_conn: true,
                set_connectable: true,
                load_link_keys: true,
                set_powered: true,
                set_fast_connectable: true,
            }
        );

        // Cold controller with CONNECTABLE already enabled in current_settings -> skips redundant SET_CONNECTABLE
        let already_conn = MgmtControllerInfo {
            current_settings: MGMT_SETTING_BREDR | MGMT_SETTING_CONNECTABLE,
            ..info.clone()
        };
        assert!(!plan_cold_power_on(&already_conn).set_connectable);
        assert!(plan_cold_power_on(&already_conn).set_powered);

        // Already powered -> plan is a complete no-op (never overwrites kernel link keys or settings!)
        let powered_info = MgmtControllerInfo {
            current_settings: sup,
            ..info
        };
        assert!(powered_info.is_powered());
        assert_eq!(
            plan_cold_power_on(&powered_info),
            ColdPowerPlan {
                set_bredr: false,
                set_ssp: false,
                set_secure_conn: false,
                set_connectable: false,
                load_link_keys: false,
                set_powered: false,
                set_fast_connectable: false,
            }
        );
    }
}
