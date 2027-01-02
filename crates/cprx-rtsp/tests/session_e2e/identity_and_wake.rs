// SPDX-License-Identifier: GPL-3.0-or-later
//! Loopback E2E tests for Pillar 1B (`disableBluetooth` imposter disconnect) and Pillar 3
//! (`SessionStopSignal` wake pipe sub-50ms disconnect + strictly monotonic `session_id`).

use crate::harness::{
    MockCallbacks, decode_bplist, encode_bplist, free_tcp_port, init_paired_store,
    pair_verify_and_record, send_rtsp_and_read, wait_for_flag,
};
use cprx_iap2::control::{Iap2Event, Iap2SessionConfig};
use cprx_rtsp::bplist::Plist;
use cprx_rtsp::events::ReverseEventSender;
use cprx_rtsp::info::AccessoryInfoConfig;
use cprx_rtsp::server::{
    ActiveSessionControl, AudioStreamPorts, AudioStreamSetup, DisableBluetoothAction,
    RtspCallbacks, ScreenStreamSetup, WireModesState, spawn_rtsp_server,
};
use std::io;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Clone, Debug, PartialEq, Eq)]
struct DisableBtCall {
    session_id: u64,
    controller_id: Option<String>,
    peer_ip: IpAddr,
    device_id: String,
}

struct IdentityProbeCallbacks {
    inner: Arc<MockCallbacks>,
    reject_imposter: AtomicBool,
    live_session_ids: Mutex<Vec<u64>>,
    ended_session_ids: Mutex<Vec<(u64, String)>>,
    disable_bt_seen: Mutex<Vec<DisableBtCall>>,
}

impl IdentityProbeCallbacks {
    fn new(inner: Arc<MockCallbacks>, reject_imposter: bool) -> Self {
        Self {
            inner,
            reject_imposter: AtomicBool::new(reject_imposter),
            live_session_ids: Mutex::new(Vec::new()),
            ended_session_ids: Mutex::new(Vec::new()),
            disable_bt_seen: Mutex::new(Vec::new()),
        }
    }
}

impl RtspCallbacks for IdentityProbeCallbacks {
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
        self.live_session_ids
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(session_id);
        self.inner
            .on_session_live(session_id, device_name, event_tx);
    }
    fn on_session_ended(&self, session_id: u64, reason: &str) {
        self.ended_session_ids
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push((session_id, reason.to_string()));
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
        self.disable_bt_seen
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(DisableBtCall {
                session_id,
                controller_id: controller_id.map(ToOwned::to_owned),
                peer_ip,
                device_id: device_id.to_string(),
            });
        if self.reject_imposter.load(Ordering::SeqCst) {
            DisableBluetoothAction::RejectImposter
        } else {
            DisableBluetoothAction::Continue
        }
    }
    fn on_wifi_iap2_event(&self, event: Iap2Event) {
        self.inner.on_wifi_iap2_event(event);
    }
    fn on_log_info(&self, msg: &str) {
        self.inner.on_log_info(msg);
    }
}

#[test]
fn disconnect_active_wakes_idle_rtsp_via_stop_pipe_and_increments_session_ids() -> io::Result<()> {
    let ctrl_id = "11111111-1111-4111-8111-111111111111";
    let (tmp, store, ctrl_sk) = init_paired_store("wake-pipe", ctrl_id, 0x61)?;
    let mock = Arc::new(MockCallbacks::new(
        store.device_id().to_string(),
        store.public_key_bytes(),
    ));
    let cb = Arc::new(IdentityProbeCallbacks::new(Arc::clone(&mock), false));
    let session_ctl = ActiveSessionControl::new();
    let stop = Arc::new(AtomicBool::new(false));
    let port = free_tcp_port()?;
    spawn_rtsp_server(
        port,
        0,
        Arc::new(Mutex::new(store)),
        None,
        Arc::clone(&cb) as Arc<dyn RtspCallbacks>,
        session_ctl.clone(),
        Arc::clone(&stop),
    )?;

    // 1) Bring Session 1 live, let RtspConnection enter poll_until_readable(250 ms), then
    //    call disconnect_active() and prove the wake pipe breaks it out well under 250 ms!
    let _conn1 = pair_verify_and_record(port, ctrl_id, &ctrl_sk, 0x21)?;
    assert!(wait_for_flag(
        &mock.session_live,
        100,
        Duration::from_millis(5)
    ));
    std::thread::sleep(Duration::from_millis(25));

    let t0 = Instant::now();
    session_ctl.disconnect_active();
    assert!(
        wait_for_flag(&mock.session_ended, 200, Duration::from_millis(1)),
        "Session 1 must terminate on disconnect_active"
    );
    let elapsed = t0.elapsed();
    assert!(
        elapsed < Duration::from_millis(150),
        "WakeNotifier must wake RtspConnection far faster than 250 ms poll timeout (took {elapsed:?})"
    );

    // 2) Second session allocates strictly greater monotonic session_id.
    mock.session_live.store(false, Ordering::SeqCst);
    mock.session_ended.store(false, Ordering::SeqCst);
    let conn2 = pair_verify_and_record(port, ctrl_id, &ctrl_sk, 0x22)?;
    assert!(wait_for_flag(
        &mock.session_live,
        100,
        Duration::from_millis(5)
    ));
    drop(conn2);
    assert!(wait_for_flag(
        &mock.session_ended,
        100,
        Duration::from_millis(5)
    ));

    let live_ids = cb
        .live_session_ids
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clone();
    assert_eq!(live_ids.len(), 2);
    assert!(live_ids[0] >= 1 && live_ids[1] > live_ids[0]);

    let ended = cb
        .ended_session_ids
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clone();
    assert_eq!(ended.len(), 2);
    assert_eq!(ended[0], (live_ids[0], "ipc_disconnect".to_string()));
    assert_eq!(ended[1].0, live_ids[1]);

    stop.store(true, Ordering::SeqCst);
    let _ = std::fs::remove_file(&tmp);
    Ok(())
}

#[test]
fn disable_bluetooth_imposter_rejection_returns_error_status_and_closes_rtsp_immediately()
-> io::Result<()> {
    let ctrl_id = "22222222-2222-4222-8222-222222222222";
    let (tmp, store, ctrl_sk) = init_paired_store("imposter-db", ctrl_id, 0x62)?;
    let mock = Arc::new(MockCallbacks::new(
        store.device_id().to_string(),
        store.public_key_bytes(),
    ));
    let cb = Arc::new(IdentityProbeCallbacks::new(Arc::clone(&mock), true));
    let session_ctl = ActiveSessionControl::new();
    let stop = Arc::new(AtomicBool::new(false));
    let port = free_tcp_port()?;
    spawn_rtsp_server(
        port,
        0,
        Arc::new(Mutex::new(store)),
        None,
        Arc::clone(&cb) as Arc<dyn RtspCallbacks>,
        session_ctl.clone(),
        Arc::clone(&stop),
    )?;

    let mut conn = pair_verify_and_record(port, ctrl_id, &ctrl_sk, 0x31)?;
    assert!(wait_for_flag(
        &mock.session_live,
        100,
        Duration::from_millis(5)
    ));

    let body = encode_bplist(&Plist::dict(vec![
        ("type", Plist::String("disableBluetooth".into())),
        (
            "params",
            Plist::dict(vec![(
                "deviceID",
                Plist::String("E4:53:41:B8:C2:05".into()),
            )]),
        ),
    ]))?;
    let resp = send_rtsp_and_read(
        &mut conn,
        "POST",
        "/command",
        4,
        Some("application/x-apple-binary-plist"),
        &body,
    )?;
    assert_eq!(resp.status_code, 200);
    let resp_pl = decode_bplist(&resp.body)?;
    assert_eq!(resp_pl.get("status").and_then(Plist::as_i64), Some(-6700));

    // Server immediately closes the RTSP TCP connection with reason "imposter_bt_mismatch".
    assert!(wait_for_flag(
        &mock.session_ended,
        100,
        Duration::from_millis(5)
    ));
    assert!(
        conn.read_response().ok().flatten().is_none(),
        "imposter RTSP TCP stream must be closed immediately"
    );

    let seen = cb
        .disable_bt_seen
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clone();
    assert_eq!(seen.len(), 1);
    assert!(seen[0].session_id >= 1);
    assert_eq!(seen[0].controller_id.as_deref(), Some(ctrl_id));
    assert_eq!(seen[0].device_id, "E4:53:41:B8:C2:05");

    let ended = cb
        .ended_session_ids
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clone();
    assert_eq!(
        ended,
        vec![(seen[0].session_id, "imposter_bt_mismatch".to_string())]
    );

    stop.store(true, Ordering::SeqCst);
    let _ = std::fs::remove_file(&tmp);
    Ok(())
}
