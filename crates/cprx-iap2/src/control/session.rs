// SPDX-License-Identifier: GPL-3.0-or-later
//! Stateful iAP2 Control Session dispatcher and identification/Wi-Fi credential message builders.

use super::csm::CsmMessage;
use super::handoff::{BtHandoffPhase, CallUpdateAction, WifiRequestAction};
use super::route_guidance::{
    RouteGuidanceTracker, build_start_route_guidance, build_stop_route_guidance,
};
use super::{
    CallStateUpdateData, Iap2Event, Iap2SessionConfig, Iap2TransportMode, LocationMask,
    MSG_AUTH_CERT, MSG_AUTH_FAILED, MSG_AUTH_RESPONSE, MSG_AUTH_SUCCEEDED, MSG_CALL_STATE_UPDATE,
    MSG_IDENTIFICATION_ACCEPTED, MSG_IDENTIFICATION_INFO, MSG_IDENTIFICATION_REJECTED,
    MSG_LOCATION_INFO, MSG_REQUEST_AUTH_CERT, MSG_REQUEST_AUTH_CHALLENGE, MSG_REQUEST_WIFI_CONFIG,
    MSG_ROUTE_GUIDANCE_MANEUVER, MSG_ROUTE_GUIDANCE_UPDATE, MSG_START_CALL_STATE,
    MSG_START_IDENTIFICATION, MSG_START_LOCATION, MSG_START_ROUTE_GUIDANCE, MSG_STOP_CALL_STATE,
    MSG_STOP_LOCATION, MSG_STOP_ROUTE_GUIDANCE, MSG_WIFI_CONFIG_INFO, ROUTE_GUIDANCE_COMPONENT_ID,
};
use cprx_mfi::MfiProvider;
use std::time::Instant;

/// Stateful iAP2 Control Session handler for both BT bootstrap and Wi-Fi CarPlay sessions.
pub struct Iap2ControlSession {
    cfg: Iap2SessionConfig,
    route_guidance: RouteGuidanceTracker,
    last_wifi_creds_sent: Option<Instant>,
    bt_handoff: BtHandoffPhase,
}

impl Iap2ControlSession {
    pub fn new(cfg: Iap2SessionConfig) -> Self {
        Self {
            cfg,
            route_guidance: RouteGuidanceTracker::default(),
            last_wifi_creds_sent: None,
            bt_handoff: BtHandoffPhase::Inactive,
        }
    }

    pub fn has_deferred_wifi_handoff(&self) -> bool {
        self.bt_handoff.is_deferred()
    }

    pub fn bt_handoff_phase(&self) -> &BtHandoffPhase {
        &self.bt_handoff
    }

    pub fn is_bt_call_active(&self) -> bool {
        self.bt_handoff.is_call_active()
    }

    /// Builds `StartRouteGuidanceUpdates` (`0x5200`) with required `0x0000 ComponentID`.
    pub fn build_start_route_guidance() -> CsmMessage {
        build_start_route_guidance()
    }

    /// Builds `StopRouteGuidanceUpdates` (`0x5203`) with required `0x0000 ComponentID`.
    pub fn build_stop_route_guidance() -> CsmMessage {
        build_stop_route_guidance()
    }

    /// Encodes one or more NMEA 0183 sentences into iAP2 `LocationInformation` (`0xFFFB`).
    pub fn encode_location_information(sentences: &[String]) -> Vec<u8> {
        let mut msg = CsmMessage::new(MSG_LOCATION_INFO);
        for s in sentences {
            msg.push_cstr(0x0000, s);
        }
        msg.encode()
    }

    fn emit_wifi_handoff(
        &mut self,
        out: &mut Vec<Vec<u8>>,
        events: &mut Vec<Iap2Event>,
        now: Instant,
    ) {
        self.last_wifi_creds_sent = Some(now);
        out.push(self.build_wifi_config_info().encode());
        if self.cfg.mode == Iap2TransportMode::BluetoothBootstrap
            && self.bt_handoff.finish_handoff()
        {
            out.push(CsmMessage::new(MSG_STOP_CALL_STATE).encode());
        }
        events.push(Iap2Event::WifiCredentialsSent);
    }

    /// Checks whether a deferred Bluetooth Wi-Fi handoff (`0x5703`) should now be flushed because
    /// `audio_output_ready` transitioned to `true` or the bounded initial `0x4155` probe window
    /// (`BT_CALL_PROBE_TIMEOUT = 250 ms`) elapsed with no active call reported.
    pub fn poll_deferred_handoff(
        &mut self,
        audio_output_ready: bool,
        now: Instant,
    ) -> (Vec<Vec<u8>>, Vec<Iap2Event>) {
        if !self
            .bt_handoff
            .should_release_deferred(audio_output_ready, now)
        {
            return (Vec::new(), Vec::new());
        }
        let mut out = Vec::new();
        let mut events = Vec::new();
        self.emit_wifi_handoff(&mut out, &mut events, now);
        (out, events)
    }

    /// Processes an incoming Control Session payload assuming audio output is ready (`0 ms` fast path)
    /// and no previous `0x5703` frame is unacknowledged in flight at the iAP2 link layer.
    pub fn handle_message(
        &mut self,
        csm_bytes: &[u8],
        mfi: &dyn MfiProvider,
    ) -> Result<(Vec<Vec<u8>>, Vec<Iap2Event>), String> {
        self.handle_message_with_link_state(csm_bytes, mfi, true, false, 0, Instant::now())
    }

    /// Processes an incoming Control Session payload with explicit host `audio_output_ready`
    /// state and monotonic clock `now`, assuming no prior `0x5703` frame is unacknowledged.
    pub fn handle_message_with_readiness(
        &mut self,
        csm_bytes: &[u8],
        mfi: &dyn MfiProvider,
        audio_output_ready: bool,
        now: Instant,
    ) -> Result<(Vec<Vec<u8>>, Vec<Iap2Event>), String> {
        self.handle_message_with_link_state(csm_bytes, mfi, audio_output_ready, false, 0, now)
    }

    /// Processes an incoming Control Session payload with explicit host `audio_output_ready`
    /// state, causal iAP2 link-layer ACK state (`wifi_creds_in_flight`, `link_unacked_count`),
    /// and monotonic clock `now`, returning `(outbound_csm_frames, events)`.
    pub fn handle_message_with_link_state(
        &mut self,
        csm_bytes: &[u8],
        mfi: &dyn MfiProvider,
        audio_output_ready: bool,
        wifi_creds_in_flight: bool,
        link_unacked_count: usize,
        now: Instant,
    ) -> Result<(Vec<Vec<u8>>, Vec<Iap2Event>), String> {
        let msg = CsmMessage::decode(csm_bytes).ok_or_else(|| "malformed iAP2 CSM".to_string())?;
        let mut out = Vec::new();
        let mut events = Vec::new();

        match msg.msg_id {
            MSG_REQUEST_AUTH_CERT => {
                let cert = mfi
                    .certificate_der()
                    .map_err(|e| format!("MFi cert unavailable: {e}"))?;
                let mut reply = CsmMessage::new(MSG_AUTH_CERT);
                reply.push_raw(0x0000, cert);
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
            MSG_AUTH_SUCCEEDED => events.push(Iap2Event::Authenticated),
            MSG_AUTH_FAILED => events.push(Iap2Event::AuthFailed),
            MSG_START_IDENTIFICATION => out.push(self.build_identification_info().encode()),
            MSG_IDENTIFICATION_ACCEPTED => {
                self.handle_identification_accepted(audio_output_ready, &mut out, &mut events);
            }
            MSG_IDENTIFICATION_REJECTED => events.push(Iap2Event::IdentificationRejected),
            MSG_REQUEST_WIFI_CONFIG => {
                self.handle_request_wifi_config(
                    audio_output_ready,
                    wifi_creds_in_flight,
                    link_unacked_count,
                    now,
                    &mut out,
                    &mut events,
                );
            }
            MSG_START_LOCATION => events.push(parse_start_location(&msg)),
            MSG_STOP_LOCATION => events.push(Iap2Event::LocationControl {
                active: false,
                mask: LocationMask::default(),
                raw_param_ids: Vec::new(),
            }),
            MSG_ROUTE_GUIDANCE_UPDATE => events.push(self.route_guidance.handle_update(&msg)),
            MSG_ROUTE_GUIDANCE_MANEUVER => events.push(self.route_guidance.handle_maneuver(&msg)),
            MSG_CALL_STATE_UPDATE => {
                self.handle_call_state_update(&msg, audio_output_ready, now, &mut out, &mut events);
            }
            other_id => events.push(Iap2Event::UnhandledMessage {
                msg_id: other_id,
                param_summary: msg.param_summary(),
            }),
        }

        Ok((out, events))
    }

    fn handle_identification_accepted(
        &mut self,
        audio_output_ready: bool,
        out: &mut Vec<Vec<u8>>,
        events: &mut Vec<Iap2Event>,
    ) {
        events.push(Iap2Event::Identified);
        match self.cfg.mode {
            Iap2TransportMode::WifiInSession => {
                if self.cfg.enable_route_guidance {
                    out.push(build_start_route_guidance().encode());
                }
                if self.cfg.enable_call_state {
                    out.push(CsmMessage::new(MSG_START_CALL_STATE).encode());
                }
            }
            Iap2TransportMode::BluetoothBootstrap => {
                if self.cfg.enable_call_state && !audio_output_ready {
                    out.push(CsmMessage::new(MSG_START_CALL_STATE).encode());
                    self.bt_handoff.start_monitoring();
                }
            }
        }
    }

    fn handle_request_wifi_config(
        &mut self,
        audio_output_ready: bool,
        wifi_creds_in_flight: bool,
        link_unacked_count: usize,
        now: Instant,
        out: &mut Vec<Vec<u8>>,
        events: &mut Vec<Iap2Event>,
    ) {
        // Suppress back-to-back duplicate 0x5702 bursts strictly while our previous 0x5703 link
        // frame is still unacknowledged in flight (`ack < wifi_creds_tx_seq`). Once the peer
        // explicitly link-ACKs 0x5703, any subsequent 0x5702 (for example after user consent on
        // first-time setup) is causally post-delivery and answered immediately with zero debounce.
        if wifi_creds_in_flight {
            let elapsed_ms = self.last_wifi_creds_sent.map_or(0, |last| {
                now.saturating_duration_since(last)
                    .as_millis()
                    .min(u128::from(u64::MAX)) as u64
            });
            events.push(Iap2Event::WifiConfigRequestSuppressedInFlight {
                elapsed_ms,
                unacked_count: link_unacked_count,
            });
            return;
        }
        if audio_output_ready
            || self.cfg.mode != Iap2TransportMode::BluetoothBootstrap
            || !self.cfg.enable_call_state
        {
            self.emit_wifi_handoff(out, events, now);
            return;
        }
        match self.bt_handoff.on_wifi_config_request(now) {
            WifiRequestAction::EmitHandoff => self.emit_wifi_handoff(out, events, now),
            WifiRequestAction::Deferred { call_active } => {
                events.push(Iap2Event::WifiCredentialsDeferred { call_active });
            }
            WifiRequestAction::AlreadyDeferred => {}
        }
    }

    fn handle_call_state_update(
        &mut self,
        msg: &CsmMessage,
        audio_output_ready: bool,
        now: Instant,
        out: &mut Vec<Vec<u8>>,
        events: &mut Vec<Iap2Event>,
    ) {
        if self.cfg.mode == Iap2TransportMode::BluetoothBootstrap
            && !self.bt_handoff.is_monitoring()
        {
            // Ignore late in-flight 0x4155 frames arriving after 0x5703 + 0x4156 were already
            // sent (or unsolicited frames when 0x4154 was never started).
            return;
        }
        let status = msg.find_u8(0x0002).unwrap_or(0);
        let data = CallStateUpdateData {
            remote_id: msg.find_str(0x0000),
            display_name: msg.find_str(0x0001),
            status,
            direction: msg.find_u8(0x0003),
            call_uuid: msg.find_str(0x0004),
        };
        if self.cfg.mode != Iap2TransportMode::BluetoothBootstrap {
            events.push(Iap2Event::CallState(data));
            return;
        }

        let action = self.bt_handoff.on_call_state_update(
            data.call_uuid.as_deref(),
            status,
            audio_output_ready,
        );
        match action {
            CallUpdateAction::Ignored => {}
            CallUpdateAction::ReleaseDeferredHandoff => {
                events.push(Iap2Event::CallState(data));
                events.push(Iap2Event::BtCallActivity { active: false });
                self.emit_wifi_handoff(out, events, now);
            }
            CallUpdateAction::ReportActivity {
                active,
                upgraded_to_active_call_deferral,
            } => {
                events.push(Iap2Event::CallState(data));
                events.push(Iap2Event::BtCallActivity { active });
                if upgraded_to_active_call_deferral {
                    events.push(Iap2Event::WifiCredentialsDeferred { call_active: true });
                }
            }
        }
    }

    fn build_identification_message_lists(&self) -> (Vec<u16>, Vec<u16>) {
        match self.cfg.mode {
            Iap2TransportMode::BluetoothBootstrap => {
                if self.cfg.enable_call_state {
                    (
                        vec![
                            MSG_WIFI_CONFIG_INFO,
                            MSG_START_CALL_STATE,
                            MSG_STOP_CALL_STATE,
                        ],
                        vec![MSG_REQUEST_WIFI_CONFIG, MSG_CALL_STATE_UPDATE],
                    )
                } else {
                    (vec![MSG_WIFI_CONFIG_INFO], vec![MSG_REQUEST_WIFI_CONFIG])
                }
            }
            Iap2TransportMode::WifiInSession => {
                // Omit 0x5702/0x5703 on Wi-Fi iAP2 so iOS accessoryd doesn't auto-send
                // spurious Wi-Fi credential requests over the already-active Wi-Fi link.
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
                (sent, recv)
            }
        }
    }

    fn build_identification_info(&self) -> CsmMessage {
        let mut msg = CsmMessage::new(MSG_IDENTIFICATION_INFO);
        msg.push_cstr(0x0000, &self.cfg.name);
        msg.push_cstr(0x0001, &self.cfg.model);
        msg.push_cstr(0x0002, &self.cfg.manufacturer);
        msg.push_cstr(0x0003, &self.cfg.serial);
        msg.push_cstr(0x0004, &self.cfg.firmware_version);
        msg.push_cstr(0x0005, &self.cfg.hardware_version);

        let (sent, recv) = self.build_identification_message_lists();
        msg.push_u16_list(0x0006, &sent);
        msg.push_u16_list(0x0007, &recv);

        msg.push_u8(0x0008, 0x02); // PowerProvidingCapability = Advanced
        msg.push_u16(0x0009, 0x0000); // MaxCurrent = 0 mA
        msg.push_cstr(0x000C, "en");
        msg.push_cstr(0x000D, "en");

        // 0x0011 (17) BluetoothTransportComponent
        msg.push_group(
            0x0011,
            &[
                (0x0000, 1u16.to_be_bytes().to_vec()),
                (0x0001, b"IAP2-Bluetooth\0".to_vec()),
                (0x0002, Vec::new()), // TransportSupportsiAP2Connection
                (0x0003, self.cfg.bt_mac.to_vec()),
            ],
        );

        // 0x0014 (20) VehicleInformationComponent
        let mut display_cstr = self.cfg.name.as_bytes().to_vec();
        if !display_cstr.ends_with(&[0]) {
            display_cstr.push(0);
        }
        msg.push_group(
            0x0014,
            &[
                (0x0000, 1u16.to_be_bytes().to_vec()),
                (0x0001, b"VEH_INFO_USE\0".to_vec()),
                (0x0002, vec![0x00]), // EngineType = Gasoline
                (0x0006, display_cstr),
            ],
        );

        // 0x0018 (24) WirelessCarPlayTransportComponent (sub-param 0x0004 = SupportsCarPlay)
        msg.push_group(
            0x0018,
            &[
                (0x0000, 2u16.to_be_bytes().to_vec()),
                (0x0001, b"IAP2-Wireless\0".to_vec()),
                (0x0002, Vec::new()), // TransportSupportsiAP2Connection
                (0x0004, Vec::new()), // TransportSupportsCarPlay
            ],
        );

        if self.cfg.mode == Iap2TransportMode::WifiInSession {
            if self.cfg.enable_location {
                // 0x0016 (22) LocationInformationComponent (sub-params 17..23)
                msg.push_group(
                    0x0016,
                    &[
                        (0x0000, 4001u16.to_be_bytes().to_vec()),
                        (0x0001, b"LOC_USE\0".to_vec()),
                        (0x0011, Vec::new()), // $GPGGA (17)
                        (0x0012, Vec::new()), // $GPRMC (18)
                        (0x0017, Vec::new()), // $GPHDT (23)
                    ],
                );
            }
            if self.cfg.enable_route_guidance {
                // 0x001E (30) RouteGuidanceDisplayComponent
                msg.push_group(
                    0x001E,
                    &[
                        (0x0000, ROUTE_GUIDANCE_COMPONENT_ID.to_be_bytes().to_vec()),
                        (0x0001, b"HUD\0".to_vec()),
                        (0x0002, 48u16.to_be_bytes().to_vec()),
                        (0x0003, 48u16.to_be_bytes().to_vec()),
                        (0x0004, 48u16.to_be_bytes().to_vec()),
                        (0x0005, 64u16.to_be_bytes().to_vec()),
                        (0x0006, 32u16.to_be_bytes().to_vec()),
                        (0x0007, 64u16.to_be_bytes().to_vec()),
                        (0x0008, 16u16.to_be_bytes().to_vec()),
                    ],
                );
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

fn parse_start_location(msg: &CsmMessage) -> Iap2Event {
    let raw_param_ids: Vec<u16> = msg.params.iter().take(16).map(|&(pid, _)| pid).collect();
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
    // If iOS sent no recognized NMEA selector params (e.g. empty params or only ComponentID
    // 0x0000), enable all advertised sentence types rather than silently dropping vehicle GNSS.
    if !(mask.gpgga || mask.gprmc || mask.gphdt) {
        mask = LocationMask {
            gpgga: true,
            gprmc: true,
            gphdt: true,
        };
    }
    Iap2Event::LocationControl {
        active: true,
        mask,
        raw_param_ids,
    }
}
