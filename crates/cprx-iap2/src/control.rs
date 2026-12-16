// SPDX-License-Identifier: GPL-3.0-or-later
//! Clean-room Apple iAP2 Control Session (`0x40 0x40`) codec & state machine
//! (`docs/WIRE_SPEC.md` §5.3).

use cprx_mfi::MfiProvider;
use std::time::{Duration, Instant};

pub const CSM_START: [u8; 2] = [0x40, 0x40];

// Authentication
pub const MSG_REQUEST_AUTH_CERT: u16 = 0xAA00;
pub const MSG_AUTH_CERT: u16 = 0xAA01;
pub const MSG_REQUEST_AUTH_CHALLENGE: u16 = 0xAA02;
pub const MSG_AUTH_RESPONSE: u16 = 0xAA03;
pub const MSG_AUTH_FAILED: u16 = 0xAA04;
pub const MSG_AUTH_SUCCEEDED: u16 = 0xAA05;

// Identification
pub const MSG_START_IDENTIFICATION: u16 = 0x1D00;
pub const MSG_IDENTIFICATION_INFO: u16 = 0x1D01;
pub const MSG_IDENTIFICATION_ACCEPTED: u16 = 0x1D02;
pub const MSG_IDENTIFICATION_REJECTED: u16 = 0x1D03;

// Wireless CarPlay Wi-Fi credential handoff
pub const MSG_REQUEST_WIFI_CONFIG: u16 = 0x5702;
pub const MSG_WIFI_CONFIG_INFO: u16 = 0x5703;

// Bluetooth connection updates
pub const MSG_START_BT_UPDATES: u16 = 0x4E03;
pub const MSG_BT_CONNECTION_UPDATE: u16 = 0x4E04;

// Location
pub const MSG_START_LOCATION: u16 = 0xFFFA;
pub const MSG_LOCATION_INFO: u16 = 0xFFFB;
pub const MSG_STOP_LOCATION: u16 = 0xFFFC;

// Route Guidance (HUD)
pub const MSG_START_ROUTE_GUIDANCE: u16 = 0x5200;
pub const MSG_ROUTE_GUIDANCE_UPDATE: u16 = 0x5201;
pub const MSG_ROUTE_GUIDANCE_MANEUVER: u16 = 0x5202;
pub const MSG_STOP_ROUTE_GUIDANCE: u16 = 0x5203;

// Telephony Call State
pub const MSG_START_CALL_STATE: u16 = 0x4154;
pub const MSG_CALL_STATE_UPDATE: u16 = 0x4155;
pub const MSG_STOP_CALL_STATE: u16 = 0x4156;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CsmMessage {
    pub msg_id: u16,
    pub params: Vec<(u16, Vec<u8>)>,
}

impl CsmMessage {
    pub fn new(msg_id: u16) -> Self {
        Self {
            msg_id,
            params: Vec::new(),
        }
    }

    pub fn push_raw(&mut self, param_id: u16, data: &[u8]) {
        self.params.push((param_id, data.to_vec()));
    }

    pub fn push_flag(&mut self, param_id: u16) {
        self.params.push((param_id, Vec::new()));
    }

    pub fn push_u8(&mut self, param_id: u16, v: u8) {
        self.params.push((param_id, vec![v]));
    }

    pub fn push_u16(&mut self, param_id: u16, v: u16) {
        self.params.push((param_id, v.to_be_bytes().to_vec()));
    }

    pub fn push_u16_list(&mut self, param_id: u16, ids: &[u16]) {
        let mut buf = Vec::with_capacity(ids.len() * 2);
        for &id in ids {
            buf.extend_from_slice(&id.to_be_bytes());
        }
        self.params.push((param_id, buf));
    }

    pub fn push_cstr(&mut self, param_id: u16, s: &str) {
        let raw = s.as_bytes();
        let trimmed = raw.strip_suffix(&[0]).unwrap_or(raw);
        let mut buf = Vec::with_capacity(trimmed.len() + 1);
        buf.extend_from_slice(trimmed);
        buf.push(0);
        self.params.push((param_id, buf));
    }

    pub fn push_group(&mut self, param_id: u16, sub_params: &[(u16, Vec<u8>)]) {
        let mut buf = Vec::new();
        for (pid, val) in sub_params {
            let plen = (4 + val.len()) as u16;
            buf.extend_from_slice(&plen.to_be_bytes());
            buf.extend_from_slice(&pid.to_be_bytes());
            buf.extend_from_slice(val);
        }
        self.params.push((param_id, buf));
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut body = Vec::new();
        for (pid, val) in &self.params {
            let plen = (4 + val.len()) as u16;
            body.extend_from_slice(&plen.to_be_bytes());
            body.extend_from_slice(&pid.to_be_bytes());
            body.extend_from_slice(val);
        }
        let total = (6 + body.len()) as u16;
        let mut out = Vec::with_capacity(usize::from(total));
        out.extend_from_slice(&CSM_START);
        out.extend_from_slice(&total.to_be_bytes());
        out.extend_from_slice(&self.msg_id.to_be_bytes());
        out.extend_from_slice(&body);
        out
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < 6 || raw[0..2] != CSM_START {
            return None;
        }
        let total = usize::from(u16::from_be_bytes([raw[2], raw[3]]));
        if total < 6 || total > raw.len() {
            return None;
        }
        let msg_id = u16::from_be_bytes([raw[4], raw[5]]);
        let mut params = Vec::new();
        let mut off = 6usize;
        while off < total {
            if off + 4 > total {
                return None;
            }
            let plen = usize::from(u16::from_be_bytes([raw[off], raw[off + 1]]));
            if plen < 4 || off + plen > total {
                return None;
            }
            let pid = u16::from_be_bytes([raw[off + 2], raw[off + 3]]);
            params.push((pid, raw[off + 4..off + plen].to_vec()));
            off += plen;
        }
        Some(Self { msg_id, params })
    }

    pub fn find(&self, param_id: u16) -> Option<&[u8]> {
        self.params
            .iter()
            .find(|(id, _)| *id == param_id)
            .map(|(_, v)| v.as_slice())
    }

    pub fn find_str(&self, param_id: u16) -> Option<String> {
        let b = self.find(param_id)?;
        let trimmed = b.strip_suffix(&[0]).unwrap_or(b);
        std::str::from_utf8(trimmed).ok().map(String::from)
    }

    pub fn find_u8(&self, param_id: u16) -> Option<u8> {
        let b = self.find(param_id)?;
        if b.len() == 1 { Some(b[0]) } else { None }
    }

    pub fn find_u16(&self, param_id: u16) -> Option<u16> {
        let b = self.find(param_id)?;
        if b.len() == 2 {
            Some(u16::from_be_bytes([b[0], b[1]]))
        } else {
            None
        }
    }

    pub fn find_u32(&self, param_id: u16) -> Option<u32> {
        let b = self.find(param_id)?;
        if b.len() == 4 {
            Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
        } else {
            None
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Iap2TransportMode {
    BluetoothBootstrap,
    WifiInSession,
}

#[derive(Debug, Clone)]
pub struct Iap2SessionConfig {
    pub mode: Iap2TransportMode,
    pub name: String,
    pub model: String,
    pub manufacturer: String,
    pub serial: String,
    pub firmware_version: String,
    pub hardware_version: String,
    pub bt_mac: [u8; 6],
    pub wifi_bssid: [u8; 6],
    pub wifi_ssid: String,
    pub wifi_passphrase: String,
    pub wifi_channel: u8,
    pub enable_location: bool,
    pub enable_route_guidance: bool,
    pub enable_call_state: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LocationMask {
    pub gpgga: bool,
    pub gprmc: bool,
    pub gphdt: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteGuidanceUpdateData {
    pub route_state: u8,
    pub current_road: Option<String>,
    pub destination: Option<String>,
    pub distance_m: Option<u32>,
    pub distance_units: Option<u8>,
    pub eta_seconds: Option<u32>,
    pub maneuver_type: Option<u16>,
    pub exit_number: Option<u8>,
    pub road_name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallStateUpdateData {
    pub remote_id: Option<String>,
    pub display_name: Option<String>,
    pub status: u8,
    pub direction: Option<u8>,
    pub call_uuid: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Iap2Event {
    Authenticated,
    AuthFailed,
    Identified,
    IdentificationRejected,
    WifiCredentialsSent,
    LocationControl {
        active: bool,
        mask: LocationMask,
        raw_param_ids: Vec<u16>,
    },
    RouteGuidance(RouteGuidanceUpdateData),
    CallState(CallStateUpdateData),
}

/// Stateful iAP2 Control Session handler for both BT bootstrap and Wi-Fi CarPlay sessions.
pub struct Iap2ControlSession {
    cfg: Iap2SessionConfig,
    last_guidance: RouteGuidanceUpdateData,
    last_wifi_creds_sent: Option<Instant>,
}

impl Iap2ControlSession {
    pub fn new(cfg: Iap2SessionConfig) -> Self {
        Self {
            cfg,
            last_guidance: RouteGuidanceUpdateData {
                route_state: 0,
                current_road: None,
                destination: None,
                distance_m: None,
                distance_units: None,
                eta_seconds: None,
                maneuver_type: None,
                exit_number: None,
                road_name: None,
            },
            last_wifi_creds_sent: None,
        }
    }

    /// Processes an incoming Control Session payload and returns `(outbound_csm_frames, events)`.
    pub fn handle_message(
        &mut self,
        csm_bytes: &[u8],
        mfi: &dyn MfiProvider,
    ) -> Result<(Vec<Vec<u8>>, Vec<Iap2Event>), String> {
        let msg = CsmMessage::decode(csm_bytes).ok_or_else(|| "malformed iAP2 CSM".to_string())?;
        let mut out = Vec::new();
        let mut events = Vec::new();

        match msg.msg_id {
            MSG_REQUEST_AUTH_CERT => {
                let mut reply = CsmMessage::new(MSG_AUTH_CERT);
                reply.push_raw(0x0000, mfi.certificate_der());
                out.push(reply.encode());
            }
            MSG_REQUEST_AUTH_CHALLENGE => {
                let challenge = msg
                    .find(0x0000)
                    .ok_or_else(|| "missing challenge param 0x0000".to_string())?;
                let sig = mfi
                    .sign_challenge(challenge)
                    .map_err(|e| format!("MFi sign failed: {e}"))?;
                let mut reply = CsmMessage::new(MSG_AUTH_RESPONSE);
                reply.push_raw(0x0000, &sig);
                out.push(reply.encode());
            }
            MSG_AUTH_SUCCEEDED => {
                events.push(Iap2Event::Authenticated);
            }
            MSG_AUTH_FAILED => {
                events.push(Iap2Event::AuthFailed);
            }
            MSG_START_IDENTIFICATION => {
                out.push(self.build_identification_info().encode());
            }
            MSG_IDENTIFICATION_ACCEPTED => {
                events.push(Iap2Event::Identified);
                if self.cfg.mode == Iap2TransportMode::WifiInSession {
                    if self.cfg.enable_route_guidance {
                        out.push(CsmMessage::new(MSG_START_ROUTE_GUIDANCE).encode());
                    }
                    if self.cfg.enable_call_state {
                        out.push(CsmMessage::new(MSG_START_CALL_STATE).encode());
                    }
                }
            }
            MSG_IDENTIFICATION_REJECTED => {
                events.push(Iap2Event::IdentificationRejected);
            }
            MSG_REQUEST_WIFI_CONFIG => {
                // Debounce duplicate 0x5702 requests within 5 s so we NEVER send a second 0x5703
                // mid-scan (which triggers iOS WiFiDeviceAbortScan / -3925 AssociationFailure).
                let recently_sent = self
                    .last_wifi_creds_sent
                    .is_some_and(|t| t.elapsed() < Duration::from_secs(5));
                if !recently_sent {
                    self.last_wifi_creds_sent = Some(Instant::now());
                    out.push(self.build_wifi_config_info().encode());
                    events.push(Iap2Event::WifiCredentialsSent);
                }
            }
            MSG_START_LOCATION => {
                let raw_param_ids: Vec<u16> =
                    msg.params.iter().take(16).map(|&(pid, _)| pid).collect();
                let mut mask = LocationMask::default();
                for &(pid, _) in &msg.params {
                    match pid {
                        // Bare NMEA flags (0x0001..0x0007) AND min-interval filter params
                        // (0x8001=32769 GGA, 0x8002=32770 RMC, 0x8007=32775 HDT).
                        0x0001 | 0x8001 => mask.gpgga = true,
                        0x0002 | 0x8002 => mask.gprmc = true,
                        0x0007 | 0x8007 => mask.gphdt = true,
                        _ => {}
                    }
                }
                // If iOS sent no recognized NMEA selector params (e.g. empty params or only
                // ComponentID 0x0000), enable all advertised sentence types rather than silently
                // dropping 100% of vehicle GNSS updates!
                if !(mask.gpgga || mask.gprmc || mask.gphdt) {
                    mask = LocationMask {
                        gpgga: true,
                        gprmc: true,
                        gphdt: true,
                    };
                }
                events.push(Iap2Event::LocationControl {
                    active: true,
                    mask,
                    raw_param_ids,
                });
            }
            MSG_STOP_LOCATION => {
                events.push(Iap2Event::LocationControl {
                    active: false,
                    mask: LocationMask::default(),
                    raw_param_ids: Vec::new(),
                });
            }
            MSG_ROUTE_GUIDANCE_UPDATE => {
                if let Some(st) = msg.find_u8(0x0001) {
                    self.last_guidance.route_state = st;
                }
                if let Some(road) = msg.find_str(0x0002) {
                    self.last_guidance.current_road = Some(road);
                }
                if let Some(dest) = msg.find_str(0x0003) {
                    self.last_guidance.destination = Some(dest);
                }
                if let Some(eta) = msg.find_u32(0x0004) {
                    self.last_guidance.eta_seconds = Some(eta);
                }
                if let Some(dist) = msg.find_u32(0x0006) {
                    self.last_guidance.distance_m = Some(dist);
                }
                if let Some(units) = msg.find_u8(0x0008) {
                    self.last_guidance.distance_units = Some(units);
                }
                events.push(Iap2Event::RouteGuidance(self.last_guidance.clone()));
            }
            MSG_ROUTE_GUIDANCE_MANEUVER => {
                if let Some(mt) = msg.find_u8(0x0003) {
                    self.last_guidance.maneuver_type = Some(u16::from(mt));
                } else if let Some(mt) = msg.find_u16(0x0003) {
                    self.last_guidance.maneuver_type = Some(mt);
                }
                if let Some(road) = msg.find_str(0x0004) {
                    self.last_guidance.road_name = Some(road);
                }
                if let Some(exit) = msg.find_u8(0x0007) {
                    self.last_guidance.exit_number = Some(exit);
                }
                events.push(Iap2Event::RouteGuidance(self.last_guidance.clone()));
            }
            MSG_CALL_STATE_UPDATE => {
                let status = msg.find_u8(0x0002).unwrap_or(0);
                let data = CallStateUpdateData {
                    remote_id: msg.find_str(0x0000),
                    display_name: msg.find_str(0x0001),
                    status,
                    direction: msg.find_u8(0x0003),
                    call_uuid: msg.find_str(0x0004),
                };
                events.push(Iap2Event::CallState(data));
            }
            _ => {}
        }

        Ok((out, events))
    }

    /// Encodes one or more NMEA 0183 sentences into iAP2 `LocationInformation` (`0xFFFB`).
    pub fn encode_location_information(sentences: &[String]) -> Vec<u8> {
        let mut msg = CsmMessage::new(MSG_LOCATION_INFO);
        for s in sentences {
            msg.push_cstr(0x0000, s);
        }
        msg.encode()
    }

    fn build_identification_info(&self) -> CsmMessage {
        let mut msg = CsmMessage::new(MSG_IDENTIFICATION_INFO);
        msg.push_cstr(0x0000, &self.cfg.name);
        msg.push_cstr(0x0001, &self.cfg.model);
        msg.push_cstr(0x0002, &self.cfg.manufacturer);
        msg.push_cstr(0x0003, &self.cfg.serial);
        msg.push_cstr(0x0004, &self.cfg.firmware_version);
        msg.push_cstr(0x0005, &self.cfg.hardware_version);

        match self.cfg.mode {
            Iap2TransportMode::BluetoothBootstrap => {
                msg.push_u16_list(0x0006, &[MSG_WIFI_CONFIG_INFO]);
                msg.push_u16_list(0x0007, &[MSG_REQUEST_WIFI_CONFIG]);
            }
            Iap2TransportMode::WifiInSession => {
                // Omit 0x5702/0x5703 on Wi-Fi iAP2 so iOS accessoryd doesn't auto-send
                // spurious Wi-Fi credential requests over the already-active Wi-Fi link!
                let mut sent = Vec::new();
                let mut recv = Vec::new();
                if self.cfg.enable_location {
                    sent.push(MSG_LOCATION_INFO);
                    recv.push(MSG_START_LOCATION);
                    recv.push(MSG_STOP_LOCATION);
                }
                if self.cfg.enable_route_guidance {
                    sent.push(MSG_START_ROUTE_GUIDANCE);
                    sent.push(MSG_STOP_ROUTE_GUIDANCE);
                    recv.push(MSG_ROUTE_GUIDANCE_UPDATE);
                    recv.push(MSG_ROUTE_GUIDANCE_MANEUVER);
                }
                if self.cfg.enable_call_state {
                    sent.push(MSG_START_CALL_STATE);
                    sent.push(MSG_STOP_CALL_STATE);
                    recv.push(MSG_CALL_STATE_UPDATE);
                }
                msg.push_u16_list(0x0006, &sent);
                msg.push_u16_list(0x0007, &recv);
            }
        }

        msg.push_u8(0x0008, 0x02); // PowerProvidingCapability = Advanced
        msg.push_u16(0x0009, 0x0000); // MaxCurrent = 0 mA
        msg.push_cstr(0x000C, "en");
        msg.push_cstr(0x000D, "en");

        // 0x0011 (17) BluetoothTransportComponent
        let bt_group = vec![
            (0x0000, 1u16.to_be_bytes().to_vec()),
            (0x0001, b"IAP2-Bluetooth\0".to_vec()),
            (0x0002, Vec::new()), // TransportSupportsiAP2Connection
            (0x0003, self.cfg.bt_mac.to_vec()),
        ];
        msg.push_group(0x0011, &bt_group);

        // 0x0014 (20) VehicleInformationComponent
        let mut display_cstr = self.cfg.name.as_bytes().to_vec();
        if !display_cstr.ends_with(&[0]) {
            display_cstr.push(0);
        }
        let veh_group = vec![
            (0x0000, 1u16.to_be_bytes().to_vec()),
            (0x0001, b"VEH_INFO_USE\0".to_vec()),
            (0x0002, vec![0x00]), // EngineType = Gasoline
            (0x0006, display_cstr),
        ];
        msg.push_group(0x0014, &veh_group);

        // 0x0018 (24) WirelessCarPlayTransportComponent (sub-param 0x0004 = SupportsCarPlay!)
        let cp_group = vec![
            (0x0000, 2u16.to_be_bytes().to_vec()),
            (0x0001, b"IAP2-Wireless\0".to_vec()),
            (0x0002, Vec::new()), // TransportSupportsiAP2Connection
            (0x0004, Vec::new()), // TransportSupportsCarPlay
        ];
        msg.push_group(0x0018, &cp_group);

        if self.cfg.mode == Iap2TransportMode::WifiInSession {
            if self.cfg.enable_location {
                // 0x0016 (22) LocationInformationComponent (sub-params 17..23!)
                let loc_group = vec![
                    (0x0000, 4001u16.to_be_bytes().to_vec()),
                    (0x0001, b"LOC_USE\0".to_vec()),
                    (0x0011, Vec::new()), // $GPGGA (17)
                    (0x0012, Vec::new()), // $GPRMC (18)
                    (0x0017, Vec::new()), // $GPHDT (23)
                ];
                msg.push_group(0x0016, &loc_group);
            }
            if self.cfg.enable_route_guidance {
                // 0x001E (30) RouteGuidanceDisplayComponent
                let rg_group = vec![
                    (0x0000, 5001u16.to_be_bytes().to_vec()),
                    (0x0001, b"HUD\0".to_vec()),
                    (0x0002, 48u16.to_be_bytes().to_vec()),
                    (0x0003, 48u16.to_be_bytes().to_vec()),
                    (0x0004, 48u16.to_be_bytes().to_vec()),
                    (0x0005, 64u16.to_be_bytes().to_vec()),
                    (0x0006, 32u16.to_be_bytes().to_vec()),
                    (0x0007, 64u16.to_be_bytes().to_vec()),
                    (0x0008, 16u16.to_be_bytes().to_vec()),
                ];
                msg.push_group(0x001E, &rg_group);
            }
        }

        msg
    }

    fn build_wifi_config_info(&self) -> CsmMessage {
        let mut msg = CsmMessage::new(MSG_WIFI_CONFIG_INFO);
        msg.push_raw(0x0000, &self.cfg.wifi_bssid);
        msg.push_cstr(0x0001, &self.cfg.wifi_ssid);
        msg.push_cstr(0x0002, &self.cfg.wifi_passphrase);
        msg.push_u8(0x0003, 0x02); // WPA/WPA2 Personal
        msg.push_u8(0x0004, self.cfg.wifi_channel);
        msg
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cprx_mfi::MockMfiProvider;

    #[test]
    fn vector_3_location_information_exact_bytes() {
        let frame =
            Iap2ControlSession::encode_location_information(&["$GPHDT,180.5,T*39\r\n".to_string()]);
        assert_eq!(frame.len(), 30);
        assert_eq!(
            &frame[0..10],
            &[0x40, 0x40, 0x00, 0x1E, 0xFF, 0xFB, 0x00, 0x18, 0x00, 0x00]
        );
        assert_eq!(&frame[10..29], b"$GPHDT,180.5,T*39\r\n");
        assert_eq!(frame[29], 0x00);
    }

    #[test]
    fn full_bt_bootstrap_auth_identify_and_wifi_handoff() {
        let mfi = MockMfiProvider::new(vec![0x30; 128], vec![0xAA; 128]);
        let cfg = Iap2SessionConfig {
            mode: Iap2TransportMode::BluetoothBootstrap,
            name: "CarPlay".into(),
            model: "cprxd-1".into(),
            manufacturer: "cprxd".into(),
            serial: "GL00112233".into(),
            firmware_version: "0.1.0".into(),
            hardware_version: "1.0".into(),
            bt_mac: [0x02, 0x11, 0x22, 0x33, 0x44, 0x55],
            wifi_bssid: [0x02, 0x11, 0x22, 0x33, 0x44, 0x56],
            wifi_ssid: "CarPlay-AP".into(),
            wifi_passphrase: "test-passphrase-123".into(),
            wifi_channel: 6,
            enable_location: true,
            enable_route_guidance: true,
            enable_call_state: true,
        };
        let mut sess = Iap2ControlSession::new(cfg);

        // 1. Cert request
        let (out, _) = sess
            .handle_message(&CsmMessage::new(MSG_REQUEST_AUTH_CERT).encode(), &mfi)
            .unwrap();
        let cert_msg = CsmMessage::decode(&out[0]).unwrap();
        assert_eq!(cert_msg.msg_id, MSG_AUTH_CERT);
        assert_eq!(cert_msg.find(0x0000).unwrap().len(), 128);

        // 2. Challenge sign
        let mut ch_req = CsmMessage::new(MSG_REQUEST_AUTH_CHALLENGE);
        ch_req.push_raw(0x0000, &[0x55; 20]);
        let (out, _) = sess.handle_message(&ch_req.encode(), &mfi).unwrap();
        let resp = CsmMessage::decode(&out[0]).unwrap();
        assert_eq!(resp.msg_id, MSG_AUTH_RESPONSE);
        assert_eq!(resp.find(0x0000).unwrap(), &[0xAA; 128]);

        // 3. StartIdentification -> IdentificationInformation with 0x0018 WirelessCarPlay + 0x0014 VehicleInfo
        let (out, _) = sess
            .handle_message(&CsmMessage::new(MSG_START_IDENTIFICATION).encode(), &mfi)
            .unwrap();
        let id_msg = CsmMessage::decode(&out[0]).unwrap();
        assert_eq!(id_msg.msg_id, MSG_IDENTIFICATION_INFO);
        assert!(id_msg.find(0x0011).is_some());
        assert!(id_msg.find(0x0014).is_some());
        assert!(id_msg.find(0x0018).is_some());
        assert!(id_msg.find(0x001B).is_none());
        assert!(
            id_msg.find(0x0016).is_none(),
            "BT bootstrap must not declare Wi-Fi Location"
        );

        // 4. RequestAccessoryWiFiConfigurationInformation -> 0x5703
        let (out, evs) = sess
            .handle_message(&CsmMessage::new(MSG_REQUEST_WIFI_CONFIG).encode(), &mfi)
            .unwrap();
        assert_eq!(evs, vec![Iap2Event::WifiCredentialsSent]);
        let wifi = CsmMessage::decode(&out[0]).unwrap();
        assert_eq!(wifi.msg_id, MSG_WIFI_CONFIG_INFO);
        assert_eq!(
            wifi.find(0x0000).unwrap(),
            &[0x02, 0x11, 0x22, 0x33, 0x44, 0x56]
        );
        assert_eq!(wifi.find_str(0x0001).as_deref(), Some("CarPlay-AP"));
        assert_eq!(wifi.find_u8(0x0003), Some(0x02));
        assert_eq!(wifi.find_u8(0x0004), Some(6));

        // 5. Duplicate 0x5702 within 5 s must be debounced (zero 2nd 0x5703 -> zero iOS scan abort!)
        let (out2, evs2) = sess
            .handle_message(&CsmMessage::new(MSG_REQUEST_WIFI_CONFIG).encode(), &mfi)
            .unwrap();
        assert!(out2.is_empty());
        assert!(evs2.is_empty());
    }

    #[test]
    fn start_location_information_handles_min_interval_filter_params_and_component_id_fallback() {
        let mfi = MockMfiProvider::new(vec![0x30; 128], vec![0xAA; 128]);
        let cfg = Iap2SessionConfig {
            mode: Iap2TransportMode::WifiInSession,
            name: "CarPlay".into(),
            model: "cprxd-1".into(),
            manufacturer: "cprxd".into(),
            serial: "GL00112233".into(),
            firmware_version: "0.1.0".into(),
            hardware_version: "1.0".into(),
            bt_mac: [0x02, 0x11, 0x22, 0x33, 0x44, 0x55],
            wifi_bssid: [0x02, 0x11, 0x22, 0x33, 0x44, 0x56],
            wifi_ssid: "CarPlay-AP".into(),
            wifi_passphrase: "test-passphrase-123".into(),
            wifi_channel: 11,
            enable_location: true,
            enable_route_guidance: true,
            enable_call_state: true,
        };
        let mut sess = Iap2ControlSession::new(cfg);

        // 1) iOS sends 0xFFFA with ComponentID (0x0000) + min-interval filter params (0x8001/0x8002/0x8007)
        let mut req1 = CsmMessage::new(MSG_START_LOCATION);
        req1.push_u16(0x0000, 4001);
        req1.push_u16(0x8001, 1000); // GPGGA min interval ms
        req1.push_u16(0x8002, 1000); // GPRMC min interval ms
        req1.push_u16(0x8007, 1000); // GPHDT min interval ms
        let (_, evs1) = sess.handle_message(&req1.encode(), &mfi).unwrap();
        assert_eq!(
            evs1,
            vec![Iap2Event::LocationControl {
                active: true,
                mask: LocationMask {
                    gpgga: true,
                    gprmc: true,
                    gphdt: true,
                },
                raw_param_ids: vec![0x0000, 0x8001, 0x8002, 0x8007],
            }]
        );

        // 2) Selective filter params (0x8001 + 0x8002 only) keeps gphdt=false
        let mut req2 = CsmMessage::new(MSG_START_LOCATION);
        req2.push_u16(0x0000, 4001);
        req2.push_u16(0x8001, 1000);
        req2.push_u16(0x8002, 1000);
        let (_, evs2) = sess.handle_message(&req2.encode(), &mfi).unwrap();
        assert_eq!(
            evs2,
            vec![Iap2Event::LocationControl {
                active: true,
                mask: LocationMask {
                    gpgga: true,
                    gprmc: true,
                    gphdt: false,
                },
                raw_param_ids: vec![0x0000, 0x8001, 0x8002],
            }]
        );

        // 3) ComponentID-only 0xFFFA falls back to all advertised sentences (never all-false!)
        let mut req3 = CsmMessage::new(MSG_START_LOCATION);
        req3.push_u16(0x0000, 4001);
        let (_, evs3) = sess.handle_message(&req3.encode(), &mfi).unwrap();
        assert_eq!(
            evs3,
            vec![Iap2Event::LocationControl {
                active: true,
                mask: LocationMask {
                    gpgga: true,
                    gprmc: true,
                    gphdt: true,
                },
                raw_param_ids: vec![0x0000],
            }]
        );

        // 4) StopLocationInformation (0xFFFC) clears mask and deactivates
        let (_, evs4) = sess
            .handle_message(&CsmMessage::new(MSG_STOP_LOCATION).encode(), &mfi)
            .unwrap();
        assert_eq!(
            evs4,
            vec![Iap2Event::LocationControl {
                active: false,
                mask: LocationMask::default(),
                raw_param_ids: Vec::new(),
            }]
        );
    }
}
