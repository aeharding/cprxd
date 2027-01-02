// SPDX-License-Identifier: GPL-3.0-or-later
//! Shared mock callbacks, HAP Pair-Verify helpers, and test server utilities for `session_e2e`.

use cprx_hap::aead::{self, hap_label_nonce};
use cprx_hap::hkdf::{ChannelKeys, derive_control_keys, hkdf_sha512_32};
use cprx_hap::store::PairingStore;
use cprx_hap::stream::HapStreamCipher;
use cprx_hap::tlv8;
use cprx_iap2::control::{Iap2Event, Iap2SessionConfig};
use cprx_rtsp::bplist::{self, Plist};
use cprx_rtsp::events::ReverseEventSender;
use cprx_rtsp::info::{AccessoryInfoConfig, DISPLAY_FEATURES_DEFAULT, InitialMainAudioPolicy};
use cprx_rtsp::rtsp_wire::{RtspConn, RtspResponse, encode_rtsp_request};
use cprx_rtsp::server::{
    AudioStreamPorts, AudioStreamSetup, DisableBluetoothAction, RtspCallbacks, ScreenStreamSetup,
    WireModesState,
};
use ed25519_dalek::{Signer, SigningKey};
use std::io;
use std::net::{IpAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use x25519_dalek::{PublicKey, StaticSecret};

pub(crate) struct MockCallbacks {
    pub(crate) pi_uuid: String,
    pub(crate) pk_bytes: [u8; 32],
    pub(crate) session_live: AtomicBool,
    pub(crate) session_ended: AtomicBool,
    pub(crate) screen_teardowns: AtomicU32,
    pub(crate) audio_teardowns: AtomicU32,
    pub(crate) oem_return_taps: AtomicU32,
    pub(crate) duck_events: AtomicU32,
    pub(crate) unduck_events: AtomicU32,
    pub(crate) flush_events: AtomicU32,
    pub(crate) last_duck_db: Mutex<Option<f64>>,
    pub(crate) last_unduck_db: Mutex<Option<f64>>,
    pub(crate) last_oem_modes: Mutex<Option<WireModesState>>,
    pub(crate) event_tx: Mutex<Option<ReverseEventSender>>,
    pub(crate) last_modes: Mutex<Option<WireModesState>>,
    pub(crate) last_end_reason: Mutex<Option<String>>,
}

impl MockCallbacks {
    pub(crate) fn new(pi_uuid: String, pk_bytes: [u8; 32]) -> Self {
        Self {
            pi_uuid,
            pk_bytes,
            session_live: AtomicBool::new(false),
            session_ended: AtomicBool::new(false),
            screen_teardowns: AtomicU32::new(0),
            audio_teardowns: AtomicU32::new(0),
            oem_return_taps: AtomicU32::new(0),
            duck_events: AtomicU32::new(0),
            unduck_events: AtomicU32::new(0),
            flush_events: AtomicU32::new(0),
            last_duck_db: Mutex::new(None),
            last_unduck_db: Mutex::new(None),
            last_oem_modes: Mutex::new(None),
            event_tx: Mutex::new(None),
            last_modes: Mutex::new(None),
            last_end_reason: Mutex::new(None),
        }
    }
}

impl RtspCallbacks for MockCallbacks {
    fn info_config(&self) -> AccessoryInfoConfig {
        AccessoryInfoConfig {
            device_id_mac: "02:11:22:33:44:56".into(),
            bt_mac: "02:11:22:33:44:55".into(),
            features: (0x61u64 << 32) | 0x4454_0380u64,
            status_flags: 0x04,
            model: "CarPlay".into(),
            name: "CarPlay".into(),
            source_version: "320.20".into(),
            protocol_version: "1.0".into(),
            pi_uuid: self.pi_uuid.clone(),
            pk_bytes: self.pk_bytes,
            night_mode: false,
            initial_main_audio: InitialMainAudioPolicy::ControllerAnytime,
            right_hand_drive: false,
            display_width: 800,
            display_height: 480,
            display_width_mm: None,
            display_height_mm: None,
            display_features: DISPLAY_FEATURES_DEFAULT,
            max_fps: 60,
            primary_input_device: 3,
            hid_multitouch: true,
            oem_icon_label: "Car".into(),
            oem_icons: Vec::new(),
        }
    }

    fn wifi_iap2_config(&self) -> Option<Iap2SessionConfig> {
        None
    }

    fn ev_ac_vo(&self) -> bool {
        true
    }

    fn oem_return_take_screen(&self) -> bool {
        false
    }

    fn on_pair_verify_failed(&self, _reason: &str) {}
    fn on_rtsp_setup_start(&self, _device_name: Option<&str>) {}

    fn on_session_live(
        &self,
        _session_id: u64,
        _device_name: Option<String>,
        event_tx: ReverseEventSender,
    ) {
        *self.event_tx.lock().unwrap_or_else(|p| p.into_inner()) = Some(event_tx);
        self.session_live.store(true, Ordering::SeqCst);
    }

    fn on_session_ended(&self, _session_id: u64, reason: &str) {
        *self
            .last_end_reason
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = Some(reason.to_string());
        self.session_ended.store(true, Ordering::SeqCst);
    }

    fn on_setup_screen(&self, _setup: ScreenStreamSetup) -> io::Result<u16> {
        Ok(51001)
    }

    fn on_teardown_screen(&self) {
        self.screen_teardowns.fetch_add(1, Ordering::SeqCst);
    }

    fn on_setup_audio(&self, setup: AudioStreamSetup) -> io::Result<AudioStreamPorts> {
        let want_ctrl = setup.stream_type == 102 || setup.peer_control_port.is_some();
        Ok(AudioStreamPorts {
            data_port: 51002,
            control_port: want_ctrl.then_some(51003),
        })
    }

    fn on_teardown_audio(&self, _stream_type: u8) {
        self.audio_teardowns.fetch_add(1, Ordering::SeqCst);
    }

    fn on_flush_audio(&self) {
        self.flush_events.fetch_add(1, Ordering::SeqCst);
    }

    fn on_duck_audio(&self, volume_db: f64, _duration_ms: f64) {
        *self.last_duck_db.lock().unwrap_or_else(|p| p.into_inner()) = Some(volume_db);
        self.duck_events.fetch_add(1, Ordering::SeqCst);
    }

    fn on_unduck_audio(&self, volume_db: f64, _duration_ms: f64) {
        *self
            .last_unduck_db
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = Some(volume_db);
        self.unduck_events.fetch_add(1, Ordering::SeqCst);
    }

    fn on_modes_changed(&self, modes: &WireModesState) {
        *self.last_modes.lock().unwrap_or_else(|p| p.into_inner()) = Some(modes.clone());
    }

    fn on_oem_return_icon(&self, modes: &WireModesState) {
        *self
            .last_oem_modes
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = Some(modes.clone());
        self.oem_return_taps.fetch_add(1, Ordering::SeqCst);
    }

    fn on_hid_set_input_mode(&self, _uuid: &str, _mode: u8) {}
    fn on_disable_bluetooth(
        &self,
        _session_id: u64,
        _controller_id: Option<&str>,
        _peer_ip: IpAddr,
        _device_id: &str,
    ) -> DisableBluetoothAction {
        DisableBluetoothAction::Continue
    }
    fn on_wifi_iap2_event(&self, _event: Iap2Event) {}
    fn on_log_info(&self, _msg: &str) {}
}

pub(crate) struct SuppressibleCallbacks {
    pub(crate) inner: Arc<MockCallbacks>,
    pub(crate) suppress: Arc<AtomicBool>,
    pub(crate) accepted: AtomicU32,
    pub(crate) suppressed: AtomicU32,
}

impl RtspCallbacks for SuppressibleCallbacks {
    fn info_config(&self) -> AccessoryInfoConfig {
        self.inner.info_config()
    }
    fn wifi_iap2_config(&self) -> Option<Iap2SessionConfig> {
        self.inner.wifi_iap2_config()
    }
    fn ev_ac_vo(&self) -> bool {
        self.inner.ev_ac_vo()
    }
    fn oem_return_take_screen(&self) -> bool {
        self.inner.oem_return_take_screen()
    }
    fn should_suppress_incoming_session(&self) -> bool {
        self.suppress.load(Ordering::SeqCst)
    }
    fn on_rtsp_suppressed(&self, _peer: &str) {
        self.suppressed.fetch_add(1, Ordering::SeqCst);
    }
    fn on_rtsp_accepted(&self, _peer: &str) {
        self.accepted.fetch_add(1, Ordering::SeqCst);
    }
    fn on_pair_verify_failed(&self, reason: &str) {
        self.inner.on_pair_verify_failed(reason);
    }
    fn on_rtsp_setup_start(&self, device_name: Option<&str>) {
        self.inner.on_rtsp_setup_start(device_name);
    }
    fn on_session_live(
        &self,
        session_id: u64,
        device_name: Option<String>,
        event_tx: ReverseEventSender,
    ) {
        self.inner
            .on_session_live(session_id, device_name, event_tx);
    }
    fn on_session_ended(&self, session_id: u64, reason: &str) {
        self.inner.on_session_ended(session_id, reason);
    }
    fn on_setup_screen(&self, setup: ScreenStreamSetup) -> io::Result<u16> {
        self.inner.on_setup_screen(setup)
    }
    fn on_teardown_screen(&self) {
        self.inner.on_teardown_screen();
    }
    fn on_setup_audio(&self, setup: AudioStreamSetup) -> io::Result<AudioStreamPorts> {
        self.inner.on_setup_audio(setup)
    }
    fn on_teardown_audio(&self, stream_type: u8) {
        self.inner.on_teardown_audio(stream_type);
    }
    fn on_flush_audio(&self) {
        self.inner.on_flush_audio();
    }
    fn on_duck_audio(&self, volume_db: f64, duration_ms: f64) {
        self.inner.on_duck_audio(volume_db, duration_ms);
    }
    fn on_unduck_audio(&self, volume_db: f64, duration_ms: f64) {
        self.inner.on_unduck_audio(volume_db, duration_ms);
    }
    fn on_modes_changed(&self, modes: &WireModesState) {
        self.inner.on_modes_changed(modes);
    }
    fn on_oem_return_icon(&self, modes: &WireModesState) {
        self.inner.on_oem_return_icon(modes);
    }
    fn on_hid_set_input_mode(&self, uuid: &str, mode: u8) {
        self.inner.on_hid_set_input_mode(uuid, mode);
    }
    fn on_disable_bluetooth(
        &self,
        session_id: u64,
        controller_id: Option<&str>,
        peer_ip: IpAddr,
        device_id: &str,
    ) -> DisableBluetoothAction {
        self.inner
            .on_disable_bluetooth(session_id, controller_id, peer_ip, device_id)
    }
    fn on_wifi_iap2_event(&self, event: Iap2Event) {
        self.inner.on_wifi_iap2_event(event);
    }
    fn on_log_info(&self, msg: &str) {
        self.inner.on_log_info(msg);
    }
}

pub(crate) struct WarnRecorderCallbacks {
    pub(crate) inner: Arc<MockCallbacks>,
    pub(crate) warns: Arc<Mutex<Vec<String>>>,
}

impl RtspCallbacks for WarnRecorderCallbacks {
    fn info_config(&self) -> AccessoryInfoConfig {
        self.inner.info_config()
    }
    fn wifi_iap2_config(&self) -> Option<Iap2SessionConfig> {
        self.inner.wifi_iap2_config()
    }
    fn ev_ac_vo(&self) -> bool {
        self.inner.ev_ac_vo()
    }
    fn oem_return_take_screen(&self) -> bool {
        self.inner.oem_return_take_screen()
    }
    fn on_pair_verify_failed(&self, reason: &str) {
        self.inner.on_pair_verify_failed(reason);
    }
    fn on_rtsp_setup_start(&self, device_name: Option<&str>) {
        self.inner.on_rtsp_setup_start(device_name);
    }
    fn on_session_live(
        &self,
        session_id: u64,
        device_name: Option<String>,
        event_tx: ReverseEventSender,
    ) {
        self.inner
            .on_session_live(session_id, device_name, event_tx);
    }
    fn on_session_ended(&self, session_id: u64, reason: &str) {
        self.inner.on_session_ended(session_id, reason);
    }
    fn on_setup_screen(&self, setup: ScreenStreamSetup) -> io::Result<u16> {
        self.inner.on_setup_screen(setup)
    }
    fn on_teardown_screen(&self) {
        self.inner.on_teardown_screen();
    }
    fn on_setup_audio(&self, setup: AudioStreamSetup) -> io::Result<AudioStreamPorts> {
        self.inner.on_setup_audio(setup)
    }
    fn on_teardown_audio(&self, stream_type: u8) {
        self.inner.on_teardown_audio(stream_type);
    }
    fn on_flush_audio(&self) {
        self.inner.on_flush_audio();
    }
    fn on_duck_audio(&self, volume_db: f64, duration_ms: f64) {
        self.inner.on_duck_audio(volume_db, duration_ms);
    }
    fn on_unduck_audio(&self, volume_db: f64, duration_ms: f64) {
        self.inner.on_unduck_audio(volume_db, duration_ms);
    }
    fn on_modes_changed(&self, modes: &WireModesState) {
        self.inner.on_modes_changed(modes);
    }
    fn on_oem_return_icon(&self, modes: &WireModesState) {
        self.inner.on_oem_return_icon(modes);
    }
    fn on_hid_set_input_mode(&self, uuid: &str, mode: u8) {
        self.inner.on_hid_set_input_mode(uuid, mode);
    }
    fn on_disable_bluetooth(
        &self,
        session_id: u64,
        controller_id: Option<&str>,
        peer_ip: IpAddr,
        device_id: &str,
    ) -> DisableBluetoothAction {
        self.inner
            .on_disable_bluetooth(session_id, controller_id, peer_ip, device_id)
    }
    fn on_wifi_iap2_event(&self, event: Iap2Event) {
        self.inner.on_wifi_iap2_event(event);
    }
    fn on_log_info(&self, msg: &str) {
        self.inner.on_log_info(msg);
    }
    fn on_log_warn(&self, msg: &str) {
        self.warns
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(msg.to_string());
    }
}

pub(crate) fn free_tcp_port() -> io::Result<u16> {
    let l = TcpListener::bind("127.0.0.1:0")?;
    Ok(l.local_addr()?.port())
}

pub(crate) fn invert_keys(k: ChannelKeys) -> ChannelKeys {
    ChannelKeys {
        server_read_key: k.server_write_key,
        server_write_key: k.server_read_key,
    }
}

pub(crate) fn init_paired_store(
    tag: &str,
    ctrl_id: &str,
    ctrl_seed: u8,
) -> io::Result<(PathBuf, PairingStore, SigningKey)> {
    let tmp = std::env::temp_dir().join(format!("cprxd-e2e-{tag}-{}.json", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    let mut store =
        PairingStore::load_or_init(&tmp).map_err(|e| io::Error::other(format!("{e}")))?;
    let ctrl_sk = SigningKey::from_bytes(&[ctrl_seed; 32]);
    store
        .upsert_controller(ctrl_id.to_string(), ctrl_sk.verifying_key().to_bytes())
        .map_err(|e| io::Error::other(format!("{e}")))?;
    Ok((tmp, store, ctrl_sk))
}

pub(crate) fn send_rtsp_and_read(
    conn: &mut RtspConn,
    method: &str,
    uri: &str,
    cseq: u32,
    content_type: Option<&str>,
    body: &[u8],
) -> io::Result<RtspResponse> {
    conn.write_all_rtsp(&encode_rtsp_request(method, uri, cseq, content_type, body))
        .map_err(|e| io::Error::other(format!("{e}")))?;
    conn.read_response()
        .map_err(|e| io::Error::other(format!("{e}")))?
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!("EOF on {method} {uri}"),
            )
        })
}

pub(crate) fn encode_bplist(pl: &Plist) -> io::Result<Vec<u8>> {
    bplist::encode(pl).map_err(|e| io::Error::other(format!("{e}")))
}

pub(crate) fn decode_bplist(bytes: &[u8]) -> io::Result<Plist> {
    bplist::decode(bytes).map_err(|e| io::Error::other(format!("{e}")))
}

/// Connects to `port`, performs HAP Pair-Verify M1..M4, upgrades `RtspConn` to HAP Control
/// encryption, and returns `(conn, shared_secret)`.
pub(crate) fn complete_pair_verify(
    port: u16,
    ctrl_id: &str,
    ctrl_sk: &SigningKey,
    seed: u8,
) -> io::Result<(RtspConn, [u8; 32])> {
    let stream = TcpStream::connect(("127.0.0.1", port))?;
    stream.set_read_timeout(Some(Duration::from_secs(3)))?;
    let mut conn = RtspConn::new(stream);

    let a_sec = StaticSecret::from([seed; 32]);
    let a_pub = PublicKey::from(&a_sec).to_bytes();
    let m1 = tlv8::encode(&[(tlv8::TAG_STATE, &[1]), (tlv8::TAG_PUBLIC_KEY, &a_pub)]);
    let r_m2 = send_rtsp_and_read(
        &mut conn,
        "POST",
        "/pair-verify",
        1,
        Some("application/octet-stream"),
        &m1,
    )?;
    if r_m2.status_code != 200 {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("unexpected M2 status {}", r_m2.status_code),
        ));
    }
    let m2_items = tlv8::decode(&r_m2.body).map_err(|e| io::Error::other(format!("{e}")))?;
    let b_pub_slice = tlv8::find(&m2_items, tlv8::TAG_PUBLIC_KEY)
        .ok_or_else(|| io::Error::other("missing M2 TAG_PUBLIC_KEY"))?;
    let b_pub: [u8; 32] = b_pub_slice
        .try_into()
        .map_err(|_| io::Error::other("invalid M2 public key length"))?;
    let shared = *a_sec.diffie_hellman(&PublicKey::from(b_pub)).as_bytes();
    let sess_key = hkdf_sha512_32(
        &shared,
        b"Pair-Verify-Encrypt-Salt",
        b"Pair-Verify-Encrypt-Info",
    );

    let mut ctrl_info = Vec::new();
    ctrl_info.extend_from_slice(&a_pub);
    ctrl_info.extend_from_slice(ctrl_id.as_bytes());
    ctrl_info.extend_from_slice(&b_pub);
    let sig = ctrl_sk.sign(&ctrl_info).to_bytes();
    let sub_m3 = tlv8::encode(&[
        (tlv8::TAG_IDENTIFIER, ctrl_id.as_bytes()),
        (tlv8::TAG_SIGNATURE, &sig),
    ]);
    let enc_m3 = aead::seal_vec(&sess_key, &hap_label_nonce(b"PV-Msg03"), &[], &sub_m3);
    let m3 = tlv8::encode(&[(tlv8::TAG_STATE, &[3]), (tlv8::TAG_ENCRYPTED_DATA, &enc_m3)]);
    let r_m4 = send_rtsp_and_read(
        &mut conn,
        "POST",
        "/pair-verify",
        2,
        Some("application/octet-stream"),
        &m3,
    )?;
    if r_m4.status_code != 200 {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("unexpected M4 status {}", r_m4.status_code),
        ));
    }
    conn.upgrade_hap(HapStreamCipher::new(invert_keys(derive_control_keys(
        &shared,
    ))));
    Ok((conn, shared))
}

pub(crate) fn pair_verify_and_record(
    port: u16,
    ctrl_id: &str,
    ctrl_sk: &SigningKey,
    seed: u8,
) -> io::Result<RtspConn> {
    let (mut conn, _) = complete_pair_verify(port, ctrl_id, ctrl_sk, seed)?;
    let r_rec = send_rtsp_and_read(&mut conn, "RECORD", "rtsp://127.0.0.1/1", 3, None, &[])?;
    if r_rec.status_code != 200 {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("unexpected RECORD status {}", r_rec.status_code),
        ));
    }
    Ok(conn)
}

pub(crate) fn wait_for_flag(flag: &AtomicBool, iterations: usize, step: Duration) -> bool {
    for _ in 0..iterations {
        if flag.load(Ordering::SeqCst) {
            return true;
        }
        std::thread::sleep(step);
    }
    flag.load(Ordering::SeqCst)
}
