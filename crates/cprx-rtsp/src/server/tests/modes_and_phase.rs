// SPDX-License-Identifier: GPL-3.0-or-later
//! Unit tests for `WireModesState`, `RtspSessionPhase` transitions/timeouts, and `ActiveSessionControl`.

use super::super::phase::{RtspSessionPhase, extract_uri_path, resolve_peer_ip_scope};
use super::super::{
    ActiveSessionControl, RTSP_HANDSHAKE_IDLE_LIMIT, RTSP_LIVE_IDLE_LIMIT, RTSP_PREAUTH_IDLE_LIMIT,
    WireModesState,
};
use crate::bplist::Plist;
use crate::events::ReverseEventSender;
use crate::rtsp_wire::{SessionLiveness, SessionStopSignal, StopReason};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[test]
fn controller_change_modes_updates_screen_and_audio_ownership() {
    let mut m = WireModesState::initial();
    assert_eq!(m.main_audio_entity, 2); // Accessory initially

    // Controller requests Take MainAudio (transferType=1)
    let req = Plist::dict(vec![(
        "resources",
        Plist::Array(vec![Plist::dict(vec![
            ("resourceID", Plist::UInt(2)),
            ("transferType", Plist::UInt(1)),
        ])]),
    )]);
    m.update_from_plist(&req);
    assert_eq!(m.main_audio_entity, 1);
    assert_eq!(m.main_audio_permanent, 1);

    // Controller requests Untake MainAudio (transferType=2)
    let untake = Plist::dict(vec![(
        "resources",
        Plist::Array(vec![Plist::dict(vec![
            ("resourceID", Plist::UInt(2)),
            ("transferType", Plist::UInt(2)),
        ])]),
    )]);
    m.update_from_plist(&untake);
    assert_eq!(m.main_audio_entity, 2);
    assert_eq!(m.main_audio_permanent, 2);

    // Controller borrows MainAudio (transferType=3), then unborrows (transferType=4)
    let borrow = Plist::dict(vec![(
        "resources",
        Plist::Array(vec![Plist::dict(vec![
            ("resourceID", Plist::UInt(2)),
            ("transferType", Plist::UInt(3)),
        ])]),
    )]);
    m.update_from_plist(&borrow);
    assert_eq!(m.main_audio_entity, 1);
    assert_eq!(m.main_audio_permanent, 2);

    let unborrow = Plist::dict(vec![(
        "resources",
        Plist::Array(vec![Plist::dict(vec![
            ("resourceID", Plist::UInt(2)),
            ("transferType", Plist::UInt(4)),
        ])]),
    )]);
    m.update_from_plist(&unborrow);
    assert_eq!(m.main_audio_entity, 2);
    assert_eq!(m.main_audio_permanent, 2);
}

#[test]
fn send_wifi_iap2_csm_enforces_unacked_window_without_tx_seq_gaps() {
    use cprx_iap2::control::Iap2ControlSession;
    use cprx_iap2::link::{
        CTRL_ACK, CTRL_SYN, Iap2Link, LinkPacket, LinkSyncPayload, ParsedLinkItem,
    };

    let mut link = Iap2Link::new(0x10);
    let _ = link.start_detect();
    let _ = link.on_item(ParsedLinkItem::Detect);
    // Negotiate max_outstanding = 2 via peer SYN|ACK
    let peer_lsp = LinkSyncPayload {
        max_outstanding: 2,
        ..LinkSyncPayload::default()
    };
    let peer_syn_ack = LinkPacket {
        control: CTRL_SYN | CTRL_ACK,
        seq: 0x40,
        ack: 0x10,
        session_id: 0,
        payload: peer_lsp.encode(),
    };
    let _ = link.on_item(ParsedLinkItem::Packet(peer_syn_ack));
    assert_eq!(link.max_outstanding(), 2);
    assert!(link.can_send_more());

    let link_arc = Arc::new(Mutex::new(Some(link)));
    let ctl = ActiveSessionControl::new();
    let stop = Arc::new(SessionStopSignal::new());
    let liveness = Arc::new(SessionLiveness::new(Instant::now()));
    let tx = ReverseEventSender::new();
    let modes = Arc::new(Mutex::new(WireModesState::initial()));
    let _ = ctl.install_new_session(Arc::clone(&stop), liveness, Arc::clone(&link_arc), modes);
    assert!(ctl.set_event_tx(&stop, tx));

    let csm =
        Iap2ControlSession::encode_location_information(&["$GPHDT,180.5,T*39\r\n".to_string()]);
    // Window = 2 -> first 2 packets succeed (seq 0x11, 0x12)
    assert_eq!(ctl.send_wifi_iap2_csm(&csm), Ok(()));
    assert_eq!(ctl.send_wifi_iap2_csm(&csm), Ok(()));
    assert_eq!(
        link_arc.lock().unwrap().as_ref().unwrap().unacked_count(),
        2
    );

    // 3rd packet MUST fail closed with iap2_window_full WITHOUT advancing tx_seq
    assert_eq!(ctl.send_wifi_iap2_csm(&csm), Err("iap2_window_full"));
    assert_eq!(
        link_arc.lock().unwrap().as_ref().unwrap().unacked_count(),
        2
    );

    // Peer cumulative ACK for 0x12 drains window -> next packet succeeds cleanly
    let ack_pkt = LinkPacket {
        control: CTRL_ACK,
        seq: 0x40,
        ack: 0x12,
        session_id: 0,
        payload: Vec::new(),
    };
    let _ = link_arc
        .lock()
        .unwrap()
        .as_mut()
        .unwrap()
        .on_item(ParsedLinkItem::Packet(ack_pkt));
    assert_eq!(
        link_arc.lock().unwrap().as_ref().unwrap().unacked_count(),
        0
    );
    assert_eq!(ctl.send_wifi_iap2_csm(&csm), Ok(()));
}

#[test]
fn rtsp_session_phase_transitions_auth_gate_and_redacted_debug() {
    let mut phase = RtspSessionPhase::PreAuth;
    assert!(!phase.is_installed());
    assert!(!phase.is_live());
    assert_eq!(phase.shared_secret(), None);
    assert_eq!(phase.authorized_secret(false), None);
    assert_eq!(phase.authorized_secret(true), None);
    // RECORD cannot promote PreAuth -> Live directly.
    assert!(!phase.on_record_ok());
    assert_eq!(phase, RtspSessionPhase::PreAuth);

    let secret1 = [0xAB; 32];
    phase.on_pair_verified(secret1);
    assert!(phase.is_installed());
    assert!(!phase.is_live());
    assert_eq!(phase.shared_secret(), Some(secret1));
    assert_eq!(phase.authorized_secret(false), None);
    assert_eq!(phase.authorized_secret(true), Some(secret1));
    let dbg_verified = format!("{phase:?}");
    assert!(dbg_verified.contains("<redacted>"));
    assert!(!dbg_verified.contains("171"));

    // First RECORD promotes Verified -> Live; duplicate RECORD is idempotent (returns false).
    assert!(phase.on_record_ok());
    assert!(phase.is_live());
    assert!(!phase.on_record_ok());

    // Re-verifying while Live updates secret without downgrading Live back to Verified.
    let secret2 = [0xCD; 32];
    phase.on_pair_verified(secret2);
    assert!(phase.is_live());
    assert_eq!(phase.authorized_secret(true), Some(secret2));
    let dbg_live = format!("{phase:?}");
    assert!(dbg_live.contains("Live") && dbg_live.contains("<redacted>"));
}

#[test]
fn rtsp_session_phase_idle_timeouts_and_multichannel_liveness() {
    let t0 = Instant::now();
    let liveness = SessionLiveness::new(t0);

    // PreAuth: 30 s RTSP idle limit.
    let pre = RtspSessionPhase::PreAuth;
    assert_eq!(
        pre.check_idle_timeout(
            &liveness,
            t0 + RTSP_PREAUTH_IDLE_LIMIT - Duration::from_millis(1)
        ),
        None
    );
    assert_eq!(
        pre.check_idle_timeout(&liveness, t0 + RTSP_PREAUTH_IDLE_LIMIT),
        Some("preauth_idle_timeout")
    );

    // Verified: 20 s handshake idle limit strictly checks RTSP channel (ignores screen activity).
    let verified = RtspSessionPhase::Verified {
        shared_secret: [0x11; 32],
    };
    liveness.record_screen(t0 + Duration::from_secs(19));
    assert_eq!(
        verified.check_idle_timeout(&liveness, t0 + RTSP_HANDSHAKE_IDLE_LIMIT),
        Some("handshake_idle_timeout")
    );

    // Live: 30 s multi-channel liveness watchdog stays alive while screen traffic is flowing.
    let live = RtspSessionPhase::Live {
        shared_secret: [0x11; 32],
    };
    assert_eq!(
        live.check_idle_timeout(&liveness, t0 + RTSP_LIVE_IDLE_LIMIT),
        None
    );
    assert_eq!(
        live.check_idle_timeout(
            &liveness,
            t0 + Duration::from_secs(19) + RTSP_LIVE_IDLE_LIMIT
        ),
        Some("keepalive_timeout")
    );
}

#[test]
fn rtsp_disconnect_reason_uri_path_and_peer_scope_resolution() {
    assert_eq!(
        RtspSessionPhase::resolve_disconnect_reason(
            Some("read_error"),
            StopReason::EventEof,
            false
        ),
        StopReason::EventEof.as_str()
    );
    assert_eq!(
        RtspSessionPhase::resolve_disconnect_reason(
            Some("teardown"),
            StopReason::IpcDisconnect,
            false
        ),
        "teardown"
    );
    assert_eq!(
        RtspSessionPhase::resolve_disconnect_reason(None, StopReason::None, true),
        StopReason::DaemonShutdown.as_str()
    );
    assert_eq!(
        RtspSessionPhase::resolve_disconnect_reason(None, StopReason::None, false),
        "eof"
    );

    assert_eq!(extract_uri_path("*"), "*");
    assert_eq!(extract_uri_path("rtsp://192.168.100.1/12345"), "/12345");
    assert_eq!(extract_uri_path("rtsp://192.168.100.1"), "/");
    assert_eq!(extract_uri_path("/info"), "/info");

    let mapped = SocketAddr::V6(SocketAddrV6::new(
        Ipv4Addr::new(192, 168, 100, 10).to_ipv6_mapped(),
        7000,
        0,
        0,
    ));
    assert_eq!(
        resolve_peer_ip_scope(mapped, 7),
        (IpAddr::V4(Ipv4Addr::new(192, 168, 100, 10)), 0)
    );
    let ll = SocketAddr::V6(SocketAddrV6::new(
        Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1),
        7000,
        0,
        0,
    ));
    assert_eq!(
        resolve_peer_ip_scope(ll, 7),
        (IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)), 7)
    );
}

#[cfg(target_os = "linux")]
#[test]
fn accepted_rtsp_control_socket_preserves_ac_vo_qos_and_so_priority_when_ev_ac_vo_is_false() {
    use super::super::callbacks::RtspCallbacks;
    use super::super::connection::RtspConnection;
    use super::super::listener::RtspAcceptContext;
    use super::MockRtspCallbacks;
    use crate::rtsp_wire::bind_dual_stack_tcp_qos;
    use cprx_hap::store::PairingStore;
    use std::net::TcpStream;
    use std::sync::atomic::AtomicBool;

    fn getsockopt_i32(fd: std::os::unix::io::RawFd, level: libc::c_int, opt: libc::c_int) -> i32 {
        let mut val: libc::c_int = -1;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: `fd` is a valid open test socket fd and `&mut val` points to a valid `c_int`.
        let rc = unsafe {
            libc::getsockopt(
                fd,
                level,
                opt,
                (&raw mut val).cast::<libc::c_void>(),
                &mut len,
            )
        };
        assert_eq!(rc, 0, "getsockopt(level={level}, opt={opt}) failed");
        val
    }

    let listener = bind_dual_stack_tcp_qos(0, Some(0xC0)).expect("bind RTSP listener");
    let port = listener.local_addr().unwrap().port();
    let client = TcpStream::connect(("127.0.0.1", port)).expect("connect loopback");
    let (stream, peer_addr) = listener.accept().expect("accept loopback");

    let cb = Arc::new(MockRtspCallbacks::new(false));
    assert!(!cb.ev_ac_vo(), "test requires ev_ac_vo() == false");
    let store = PairingStore::generate_fresh(std::env::temp_dir().join("cprx-rtsp-qos-test.json"))
        .expect("generate in-memory pairing store");
    let ctx = RtspAcceptContext {
        iface_index: 0,
        store: Arc::new(Mutex::new(store)),
        mfi: None,
        cb: cb as Arc<dyn RtspCallbacks>,
        session_ctl: ActiveSessionControl::new(),
        daemon_stop: Arc::new(AtomicBool::new(false)),
    };
    let conn = RtspConnection::new(stream, peer_addr, &ctx);
    let fd = conn.raw_fd();

    assert_eq!(
        getsockopt_i32(fd, libc::IPPROTO_IP, libc::IP_TOS),
        0xC0,
        "RTSP Control must preserve IP_TOS=0xC0 when ev_ac_vo=false"
    );
    assert_eq!(
        getsockopt_i32(fd, libc::IPPROTO_IPV6, libc::IPV6_TCLASS),
        0xC0,
        "RTSP Control must preserve IPV6_TCLASS=0xC0 when ev_ac_vo=false"
    );
    assert_eq!(
        getsockopt_i32(fd, libc::SOL_SOCKET, libc::SO_PRIORITY),
        6,
        "RTSP Control must set SO_PRIORITY=6 on accepted child sockets when ev_ac_vo=false"
    );
    drop(conn);
    drop(client);
}
