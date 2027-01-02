// SPDX-License-Identifier: GPL-3.0-or-later
//! Unit tests for RTCP TimeSync packet codec, adaptive cadence, watchdog, and UDP worker.

use super::*;
use crate::rtsp_wire::{SessionLiveness, SessionStopSignal, StopReason, bind_dual_stack_udp_qos};
use std::net::{IpAddr, UdpSocket};
use std::os::unix::io::AsRawFd;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

#[test]
fn vector_8_rtcp_timesync_request_exact_32_bytes() {
    let t1 = 0x0000_000A_8000_0000u64; // 10.5 s
    assert_eq!(mono_ns_to_ntp(10_500_000_000), t1);
    let pkt = encode_timesync_request(t1);
    let expected: [u8; 32] = [
        0x80, 0xD2, 0x00, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0A, 0x80, 0x00,
        0x00, 0x00,
    ];
    assert_eq!(pkt, expected);
}

#[test]
fn timesync_rejects_zero_origin_and_roundtrips_bidirectional_0xd2_0xd3() {
    // 1) Zeroed echoed t1 MUST be rejected so clock lock & telemetry are never poisoned by uptime!
    let bad = encode_timesync_response(
        0,
        mono_ns_to_ntp(10_000_000_000),
        mono_ns_to_ntp(10_000_500_000),
    );
    assert!(parse_timesync_response(&bad, mono_ns_to_ntp(10_002_000_000)).is_none());

    // 2) Live bidirectional UDP proof:
    //    - cprxd sends 0xD2 with t1 in [24..32] & zeroed [8..24]; echoing [24..32] into 0xD3
    //      [8..16] produces a real sub-100ms RTT sample in SessionLiveness.
    //    - Sending a peer 0xD2 with t1 in [24..32] to cprxd's local timingPort echoes exact
    //      t1 into 0xD3 [8..16] with non-zero t2/t3!
    let peer_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let peer_port = peer_sock.local_addr().unwrap().port();
    peer_sock
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();

    let stop = Arc::new(SessionStopSignal::new());
    let liveness = Arc::new(SessionLiveness::new(Instant::now()));
    let local_port = spawn_timesync(
        IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        0,
        peer_port,
        Arc::clone(&stop),
        Arc::clone(&liveness),
        |_| {},
    )
    .unwrap();

    // Receive cprxd's outbound 0xD2 request and verify bytes [8..24]==0, [24..32]!=0
    let mut buf = [0u8; 64];
    let (n, src) = peer_sock.recv_from(&mut buf).unwrap();
    assert_eq!(n, TIMESYNC_PKT_LEN);
    assert_eq!(buf[1], PT_TIMESYNC_REQ);
    assert_eq!(&buf[8..24], &[0u8; 16]);
    let req_t1 = u64::from_be_bytes(buf[24..32].try_into().unwrap());
    assert_ne!(req_t1, 0);

    let peer_now = mono_ns_to_ntp(now_mono_ns());
    let resp = encode_timesync_response(req_t1, peer_now, peer_now);
    peer_sock.send_to(&resp, src).unwrap();

    // Wait briefly for cprxd to record the real RTT sample
    let mut rtt_window = None;
    for _ in 0..40 {
        if let Some(w) = liveness.take_timesync_rtt_window() {
            rtt_window = Some(w);
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    let (avg_us, max_us) = rtt_window.expect("expected valid TimeSync RTT sample");
    assert!(
        max_us < 200_000 && avg_us <= max_us,
        "RTT must reflect real roundtrip, not monotonic uptime: avg_us={avg_us} max_us={max_us}"
    );

    // Now send a peer-originated 0xD2 request to cprxd and verify cprxd echoes [24..32] -> [8..16]!
    let peer_t1 = 0x0000_002A_4000_0000u64; // 42.25 s
    let peer_req = encode_timesync_request(peer_t1);
    peer_sock
        .send_to(&peer_req, ("127.0.0.1", local_port))
        .unwrap();
    let mut echoed = false;
    for _ in 0..10 {
        let (rn, _) = peer_sock.recv_from(&mut buf).unwrap();
        if rn == TIMESYNC_PKT_LEN && buf[1] == PT_TIMESYNC_RESP {
            let got_t1 = u64::from_be_bytes(buf[8..16].try_into().unwrap());
            let got_t2 = u64::from_be_bytes(buf[16..24].try_into().unwrap());
            let got_t3 = u64::from_be_bytes(buf[24..32].try_into().unwrap());
            assert_eq!(
                got_t1, peer_t1,
                "0xD3 must echo peer's [24..32] t1 into [8..16]"
            );
            assert_ne!(got_t2, 0);
            assert_ne!(got_t3, 0);
            echoed = true;
            break;
        }
    }
    assert!(echoed, "cprxd must reply to incoming 0xD2 TimeSync probe");
    stop.trigger(StopReason::IpcDisconnect);
}

#[test]
fn timesync_extreme_untrusted_timestamps_do_not_overflow() {
    let pkt = encode_timesync_response(0, u64::MAX, 0);
    // Must cleanly return Some or None without panicking on i64 overflow
    let _ = parse_timesync_response(&pkt, u64::MAX);
    let pkt2 = encode_timesync_response(u64::MAX, 0, u64::MAX);
    let _ = parse_timesync_response(&pkt2, 0);
}

#[test]
fn timesync_watchdog_survives_udp_stall_while_other_channels_active_and_times_out_on_total_silence()
{
    let t0 = Instant::now();
    let mut wd = TimeSyncWatchdog::new(t0);
    assert!(!wd.is_stalled());
    assert_eq!(wd.probe_interval(), Duration::from_millis(1_000));

    // 11 s without TimeSync -> still healthy
    assert_eq!(
        wd.poll(t0 + Duration::from_secs(11), true),
        TimeSyncAction::Healthy
    );

    // 13 s without TimeSync while RTSP/keepalive/Screen active -> StalledNow once, NO timeout!
    assert_eq!(
        wd.poll(t0 + Duration::from_secs(13), true),
        TimeSyncAction::StalledNow
    );
    assert!(wd.is_stalled());
    assert_eq!(wd.probe_interval(), Duration::from_millis(2_000));

    // Even after 45 s of UDP TimeSync silence, active RTSP/keepalive prevents session teardown!
    assert_eq!(
        wd.poll(t0 + Duration::from_secs(45), true),
        TimeSyncAction::Healthy
    );

    // Recovery packet restores healthy state & 1 s probe cadence
    assert_eq!(
        wd.on_rx(t0 + Duration::from_secs(46)),
        TimeSyncAction::RecoveredNow
    );
    assert!(!wd.is_stalled());
    assert_eq!(wd.probe_interval(), Duration::from_millis(1_000));

    // True walk-away: ALL channels silent >= 30 s -> clean Timeout!
    assert_eq!(
        wd.poll(t0 + Duration::from_secs(46 + 31), false),
        TimeSyncAction::Timeout
    );
}

#[test]
fn keepalive_sink_refreshes_liveness_for_matching_peer_only() {
    let t0 = Instant::now();
    let stop = Arc::new(SessionStopSignal::new());
    let liveness = Arc::new(SessionLiveness::new(t0));
    let peer_ip = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
    let port = spawn_keepalive_sink(peer_ip, Arc::clone(&stop), Arc::clone(&liveness)).unwrap();

    let tx = UdpSocket::bind("127.0.0.1:0").unwrap();
    tx.send_to(&[0x01, 0x02, 0x03, 0x04], ("127.0.0.1", port))
        .unwrap();

    for _ in 0..40 {
        if liveness.snapshot(Instant::now()).keepalive_rx >= 1 {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    assert!(liveness.snapshot(Instant::now()).keepalive_rx >= 1);
    stop.trigger(StopReason::IpcDisconnect);
}

#[test]
fn timesync_udp_socket_sets_ac_vo_qos() {
    let sock = bind_dual_stack_udp_qos(Some(0xC0)).expect("bind dual-stack UDP");
    let fd = sock.as_raw_fd();
    let mut tclass: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: `fd` is an open UDP socket owned by `sock` and `&mut tclass` matches `len`.
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::IPPROTO_IPV6,
            libc::IPV6_TCLASS,
            (&mut tclass as *mut libc::c_int).cast::<libc::c_void>(),
            &mut len,
        )
    };
    assert_eq!(rc, 0, "getsockopt(IPV6_TCLASS) should succeed");
    assert_eq!(tclass, 0xC0, "TimeSync UDP socket must use AC_VO (0xC0)");
    #[cfg(target_os = "linux")]
    {
        let mut prio: libc::c_int = 0;
        let mut plen = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: `fd` is an open UDP socket owned by `sock` and `&mut prio` matches `plen`.
        let prc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_PRIORITY,
                (&mut prio as *mut libc::c_int).cast::<libc::c_void>(),
                &mut plen,
            )
        };
        assert_eq!(prc, 0, "getsockopt(SO_PRIORITY) should succeed on Linux");
        assert_eq!(
            prio, 6,
            "AC_VO sockets must set SO_PRIORITY=6 alongside DSCP CS6"
        );
    }
}

#[test]
fn timesync_cadence_covers_burst_startup_boost_steady_and_stalled() {
    let t0 = Instant::now();
    let cfg = TimeSyncConfig::default();
    let mut cad = TimeSyncCadence::new(cfg, t0);
    let boost = TimeSyncBoostHandle::new_at(t0);

    // 1) Initial 5-probe lock burst at 40 ms intervals (0..200 ms) with healthy peer replies
    for i in 0..5u64 {
        let ti = t0 + Duration::from_millis(i * 40);
        assert!(cad.is_probe_due(ti, TimeSyncKeepAwake::Idle, false));
        assert_eq!(
            cad.current_interval(ti, TimeSyncKeepAwake::Idle, false),
            Duration::from_millis(40)
        );
        assert_eq!(
            cad.recv_timeout(ti, TimeSyncKeepAwake::Idle, false),
            Duration::from_millis(25)
        );
        cad.on_probe_sent(ti);
        cad.on_reply_received();
    }

    // 2) Startup keep-awake window (0..4000 ms) holds 80 ms cadence across SCREEN_SETUP
    let t_startup_early = t0 + Duration::from_millis(230);
    assert!(!cad.is_probe_due(t_startup_early, TimeSyncKeepAwake::Idle, false));
    let t_startup_due = t0 + Duration::from_millis(240);
    assert_eq!(
        cad.current_interval(t_startup_due, TimeSyncKeepAwake::Idle, false),
        Duration::from_millis(80)
    );
    assert!(cad.is_probe_due(t_startup_due, TimeSyncKeepAwake::Idle, false));
    assert_eq!(
        cad.recv_timeout(t_startup_due, TimeSyncKeepAwake::Idle, false),
        Duration::from_millis(25)
    );
    cad.on_probe_sent(t_startup_due);
    cad.on_reply_received();

    // 3) After 4 s startup window, idle relaxes to 500 ms steady cadence & 50 ms recv timeout
    let t5 = t0 + Duration::from_secs(5);
    assert_eq!(
        cad.current_interval(t5, boost.keep_awake(t5), false),
        Duration::from_millis(500)
    );
    assert_eq!(
        cad.recv_timeout(t5, boost.keep_awake(t5), false),
        Duration::from_millis(50)
    );
    cad.on_probe_sent(t5);
    cad.on_reply_received();
    assert!(!cad.is_probe_due(
        t5 + Duration::from_millis(100),
        TimeSyncKeepAwake::Idle,
        false
    ));

    // 4) Triggering a 3 s boost mid-steady-wait immediately wakes probe at 80 ms & 25 ms timeout!
    boost.boost_for_at(t5 + Duration::from_millis(50), Duration::from_secs(3));
    let t_b = t5 + Duration::from_millis(80);
    assert_eq!(boost.keep_awake(t_b), TimeSyncKeepAwake::Boosted);
    assert!(cad.is_probe_due(t_b, TimeSyncKeepAwake::Boosted, false));
    assert_eq!(
        cad.current_interval(t_b, TimeSyncKeepAwake::Boosted, false),
        Duration::from_millis(80)
    );
    assert_eq!(
        cad.recv_timeout(t_b, TimeSyncKeepAwake::Boosted, false),
        Duration::from_millis(25)
    );
    // Shorter boost never shortens an active longer boost (monotonic fetch_max)
    boost.boost_for_at(t5 + Duration::from_millis(100), Duration::from_millis(500));
    assert!(boost.is_boosted(t5 + Duration::from_millis(3_000)));
    assert!(!boost.is_boosted(t5 + Duration::from_millis(3_050)));

    // 5) Watchdog stalled backs off cleanly to 2000 ms & 50 ms timeout even if boosted/screen/speech
    let t9 = t0 + Duration::from_secs(9);
    assert_eq!(
        cad.current_interval(t9, TimeSyncKeepAwake::Boosted, true),
        Duration::from_millis(2_000)
    );
    assert_eq!(
        cad.recv_timeout(t9, TimeSyncKeepAwake::ActiveScreenAndSpeech, true),
        Duration::from_millis(50)
    );
    boost.clear();
    assert!(!boost.is_boosted(t5 + Duration::from_millis(500)));
}

#[test]
fn timesync_active_screen_cadence_and_unacked_backoff() {
    let t0 = Instant::now();
    let cfg = TimeSyncConfig {
        active_screen_interval_ms: 120,
        speech_interval_ms: 90,
        ..Default::default()
    };
    let mut cad = TimeSyncCadence::new(cfg, t0);
    let boost = TimeSyncBoostHandle::new_at(t0);
    for i in 0..5u64 {
        cad.on_probe_sent(t0 + Duration::from_millis(i * 40));
        cad.on_reply_received();
    }

    let t9 = t0 + Duration::from_secs(9);
    assert_eq!(boost.keep_awake(t9), TimeSyncKeepAwake::Idle);
    assert_eq!(
        cad.current_interval(t9, boost.keep_awake(t9), false),
        Duration::from_millis(500)
    );
    assert_eq!(
        cad.recv_timeout(t9, boost.keep_awake(t9), false),
        Duration::from_millis(50)
    );

    // Active screen ownership holds 120 ms cadence & 25 ms recv_timeout.
    boost.set_screen_active(true);
    assert!(boost.is_screen_active());
    assert_eq!(boost.keep_awake(t9), TimeSyncKeepAwake::ActiveScreen);
    assert_eq!(
        cad.current_interval(t9, boost.keep_awake(t9), false),
        Duration::from_millis(120)
    );
    assert_eq!(
        cad.recv_timeout(t9, boost.keep_awake(t9), false),
        Duration::from_millis(25)
    );

    // Unacked backoff still applies during ActiveScreen (250 ms -> 500 ms) and clears on reply.
    cad.on_probe_sent(t9);
    assert_eq!(
        cad.current_interval(t9, TimeSyncKeepAwake::ActiveScreen, false),
        Duration::from_millis(u64::from(TIMESYNC_UNACKED_BACKOFF_1_MS))
    );
    cad.on_probe_sent(t9 + Duration::from_millis(250));
    assert_eq!(
        cad.current_interval(
            t9 + Duration::from_millis(250),
            TimeSyncKeepAwake::ActiveScreen,
            false
        ),
        Duration::from_millis(u64::from(TIMESYNC_UNACKED_BACKOFF_MAX_MS))
    );
    assert_eq!(
        cad.recv_timeout(
            t9 + Duration::from_millis(250),
            TimeSyncKeepAwake::ActiveScreen,
            false
        ),
        Duration::from_millis(50)
    );
    cad.on_reply_received();

    // ActiveScreen + Speech uses the faster of the two; clearing screen returns cleanly to Idle.
    boost.set_speech_active(true);
    assert_eq!(
        boost.keep_awake(t9),
        TimeSyncKeepAwake::ActiveScreenAndSpeech
    );
    assert_eq!(
        cad.current_interval(t9, boost.keep_awake(t9), false),
        Duration::from_millis(90)
    );
    boost.set_screen_active(false);
    assert_eq!(boost.keep_awake(t9), TimeSyncKeepAwake::Speech);
    assert_eq!(
        cad.current_interval(t9, boost.keep_awake(t9), false),
        Duration::from_millis(90)
    );
    boost.clear();
    assert!(!boost.is_screen_active());
    assert!(!boost.is_speech_active());
    assert_eq!(boost.keep_awake(t9), TimeSyncKeepAwake::Idle);
    assert_eq!(
        cad.current_interval(t9, boost.keep_awake(t9), false),
        Duration::from_millis(500)
    );
}

#[test]
fn timesync_config_clamps_out_of_range_values() {
    let clamped = TimeSyncConfig {
        startup_interval_ms: 5,
        boost_interval_ms: 9_999,
        active_screen_interval_ms: 12,
        steady_interval_ms: 10,
        ..Default::default()
    }
    .sanitized();
    assert_eq!(clamped.startup_interval_ms, 40);
    assert_eq!(clamped.boost_interval_ms, 1_000);
    assert_eq!(clamped.active_screen_interval_ms, 40);
    assert_eq!(clamped.steady_interval_ms, 100);
    let summary = clamped.format_summary();
    assert!(summary.contains("startup=40ms/4000ms"));
    assert!(summary.contains("boost=1000ms/3000ms"));
    assert!(summary.contains("screen=40ms"));
    assert!(summary.contains("steady=100ms"));
}

fn assert_healthy_burst_and_startup(cad: &mut TimeSyncCadence, t0: Instant) -> Instant {
    // Healthy low-RTT peer (replies within < 25 ms) holds exact 40 ms lock burst + 80 ms
    // startup with a steady 25 ms recv_timeout both while a probe is in flight (< 25 ms)
    // and after RX (zero setsockopt(SO_RCVTIMEO) flip-flop on the healthy hot path).
    for i in 0..5u64 {
        let ti = t0 + Duration::from_millis(i * 40);
        assert!(cad.is_probe_due(ti, TimeSyncKeepAwake::Idle, false));
        assert_eq!(
            cad.current_interval(ti, TimeSyncKeepAwake::Idle, false),
            Duration::from_millis(40)
        );
        cad.on_probe_sent(ti);
        assert_eq!(cad.unacked_probes(), 1);
        assert_eq!(
            cad.recv_timeout(ti, TimeSyncKeepAwake::Idle, false),
            Duration::from_millis(25),
            "in-flight healthy probe (elapsed=0 ms) must keep 25 ms recv_timeout"
        );
        assert_eq!(
            cad.recv_timeout(
                ti + Duration::from_millis(24),
                TimeSyncKeepAwake::Idle,
                false
            ),
            Duration::from_millis(25),
            "in-flight healthy probe (< 25 ms RTT) must keep 25 ms recv_timeout"
        );
        cad.on_reply_received();
        assert_eq!(cad.unacked_probes(), 0);
        assert_eq!(
            cad.recv_timeout(
                ti + Duration::from_millis(5),
                TimeSyncKeepAwake::Idle,
                false
            ),
            Duration::from_millis(25)
        );
    }
    let t_ok = t0 + Duration::from_millis(240);
    assert!(cad.is_probe_due(t_ok, TimeSyncKeepAwake::Idle, false));
    assert_eq!(
        cad.current_interval(t_ok, TimeSyncKeepAwake::Idle, false),
        Duration::from_millis(80)
    );
    cad.on_probe_sent(t_ok);
    assert_eq!(
        cad.recv_timeout(t_ok, TimeSyncKeepAwake::Idle, false),
        Duration::from_millis(25),
        "in-flight startup probe must keep 25 ms recv_timeout without setsockopt churn"
    );
    cad.on_reply_received();
    t_ok
}

fn assert_unacked_pause_backoff(
    cad: &mut TimeSyncCadence,
    t0: Instant,
    t_pause_start: Instant,
) -> Instant {
    // Peer enters 3.5 s wireless power-save / off-channel scan during startup + boost:
    // probe #1 keeps 25 ms recv_timeout on send (elapsed < 25 ms), relaxes once to 50 ms
    // as soon as the first 25 ms recv_from window elapses without reply, backs off to
    // 250 ms then 500 ms for >= 2 unacked probes (emitting exactly 8 probes across 3,500 ms).
    let mut pause_probes = 0u32;
    for step_ms in (0u64..=3_500).step_by(10) {
        let now = t_pause_start + Duration::from_millis(step_ms);
        let ka = if step_ms >= 500 {
            TimeSyncKeepAwake::Boosted
        } else {
            TimeSyncKeepAwake::Idle
        };
        if cad.is_probe_due(now, ka, false) {
            cad.on_probe_sent(now);
            pause_probes += 1;
            if pause_probes == 1 {
                assert_eq!(cad.unacked_probes(), 1);
                assert_eq!(
                    cad.current_interval(now, ka, false),
                    Duration::from_millis(u64::from(TIMESYNC_UNACKED_BACKOFF_1_MS))
                );
                assert_eq!(
                    cad.recv_timeout(now, ka, false),
                    Duration::from_millis(25),
                    "right after probe #1 send (elapsed=0 ms), recv_timeout stays 25 ms"
                );
                assert_eq!(
                    cad.recv_timeout(now + Duration::from_millis(25), ka, false),
                    Duration::from_millis(50),
                    "after first 25 ms recv_from miss, recv_timeout relaxes cleanly to 50 ms"
                );
            } else {
                assert!(cad.unacked_probes() >= 2);
                assert_eq!(
                    cad.current_interval(now, ka, false),
                    Duration::from_millis(u64::from(TIMESYNC_UNACKED_BACKOFF_MAX_MS))
                );
                assert_eq!(
                    cad.recv_timeout(now, ka, false),
                    Duration::from_millis(50),
                    "probe #2+ (unacked >= 2) stays at 50 ms recv_timeout even at elapsed=0 ms"
                );
            }
        } else if pause_probes == 1 && step_ms >= 30 {
            assert_eq!(cad.recv_timeout(now, ka, false), Duration::from_millis(50));
        }
    }
    assert_eq!(
        pause_probes, 8,
        "3.5 s unacked pause should emit exactly 8 backed-off probes (0,250,750..3250 ms), not ~44"
    );
    let t_pause_end = t_pause_start + Duration::from_millis(3_500);
    // Watchdog stalled still takes precedence at 2,000 ms even when unacked
    assert_eq!(
        cad.current_interval(t_pause_end, TimeSyncKeepAwake::Boosted, true),
        Duration::from_millis(2_000)
    );
    // Steady interval longer than 500 ms is never shortened by unacked backoff
    let slow_cfg = TimeSyncConfig {
        steady_interval_ms: 1_500,
        ..Default::default()
    };
    let mut slow_cad = TimeSyncCadence::new(slow_cfg, t0);
    for _ in 0..5 {
        slow_cad.on_probe_sent(t0);
    }
    assert_eq!(
        slow_cad.current_interval(t0 + Duration::from_secs(10), TimeSyncKeepAwake::Idle, false),
        Duration::from_millis(1_500)
    );
    t_pause_end
}

#[test]
fn timesync_cadence_backs_off_while_unacked_and_resumes_immediately_on_reply() {
    let t0 = Instant::now();
    let mut cad = TimeSyncCadence::new(TimeSyncConfig::default(), t0);

    let t_ok = assert_healthy_burst_and_startup(&mut cad, t0);
    let t_pause_end = assert_unacked_pause_backoff(&mut cad, t0, t_ok + Duration::from_millis(80));

    // Peer wakes and sends a valid 0xD3 reply -> unacked resets to 0 and immediately
    // restores 80 ms boost cadence (even mid-wait since 250 ms elapsed since last probe!)
    cad.on_reply_received();
    assert_eq!(cad.unacked_probes(), 0);
    assert_eq!(
        cad.current_interval(t_pause_end, TimeSyncKeepAwake::Boosted, false),
        Duration::from_millis(80)
    );
    assert_eq!(
        cad.recv_timeout(t_pause_end, TimeSyncKeepAwake::Boosted, false),
        Duration::from_millis(25)
    );
    assert!(cad.is_probe_due(t_pause_end, TimeSyncKeepAwake::Boosted, false));
    cad.on_probe_sent(t_pause_end);
    assert_eq!(
        cad.recv_timeout(t_pause_end, TimeSyncKeepAwake::Boosted, false),
        Duration::from_millis(25)
    );
    cad.on_reply_received();
    assert!(!cad.is_probe_due(
        t_pause_end + Duration::from_millis(79),
        TimeSyncKeepAwake::Boosted,
        false
    ));
    assert!(cad.is_probe_due(
        t_pause_end + Duration::from_millis(80),
        TimeSyncKeepAwake::Boosted,
        false
    ));
}
