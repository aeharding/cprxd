// SPDX-License-Identifier: GPL-3.0-or-later

use super::super::*;

fn stereo_tone(frames: usize, l: i16, r: i16) -> Vec<i16> {
    let mut buf = Vec::with_capacity(frames * 2);
    for _ in 0..frames {
        buf.push(l);
        buf.push(r);
    }
    buf
}

#[test]
fn alt_audio_classifier_covers_all_three_patterns_watchdogs_and_siri_preemption() {
    // Pattern 1: AltAudio 101
    assert!(classify_is_alt_prompt(101, false, "default"));
    // Pattern 2: MainAudio 100 alert
    assert!(classify_is_alt_prompt(100, false, "alert"));
    // Pattern 3: MainAudio 100 output-only default (Apple Maps when music paused!)
    assert!(classify_is_alt_prompt(100, false, "default"));
    // Must NOT match media, Siri duplex, or PhoneCall duplex
    assert!(!classify_is_alt_prompt(102, false, "media"));
    assert!(!classify_is_alt_prompt(100, false, "media"));
    assert!(!classify_is_alt_prompt(100, true, "speechRecognition"));
    assert!(!classify_is_alt_prompt(100, true, "telephony"));
    assert!(!classify_is_alt_prompt(100, true, "default"));

    let mut m = MixerCore::new(true);
    // Open AltPrompt and push packet at t=1000
    let _ = m.on_stream_opened(MixerLane::AltPrompt, 1_000);
    let e1 = m.push_pcm(MixerLane::AltPrompt, &[1000, 1000, 1000, 1000], 1_000);
    assert_eq!(e1.alt_audio_state, Some(true));

    // 2.5 s stall watchdog clears live_alt_stream at t=3600
    let e2 = m.recompute_edges(3_600);
    assert_eq!(e2.alt_audio_state, Some(false));

    // duckAudio (-14.0 dB = ~0.20 linear) triggers AltAudioState=true even without alt stream,
    // and 25 s watchdog clears it
    let e3 = m.on_duck_audio(-14.0, 200.0, 4_000);
    assert_eq!(e3.alt_audio_state, Some(true));
    // Still true at +20 s
    assert_eq!(m.recompute_edges(24_000).alt_audio_state, None);
    assert!(m.effective_alt());
    // Siri preemption suppresses AltAudioState to false immediately!
    let e4 = m.set_modes_preemption(true, 25_000);
    assert_eq!(e4.alt_audio_state, Some(false));
    let e5 = m.set_modes_preemption(false, 25_500);
    assert_eq!(e5.alt_audio_state, Some(true));
    // 25 s watchdog expires at 4_000 + 25_001 = 29_001
    let e6 = m.recompute_edges(29_001);
    assert_eq!(e6.alt_audio_state, Some(false));
    assert_eq!(e6.auto_unduck, Some(AutoUnduckReason::Watchdog));
}

#[test]
fn nav_split_non_split_and_idle_media_emit_alt_audio_state_immediately() {
    let mut out = [0i16; PERIOD_FRAMES * 2];

    // 1) Non-split vehicle (`nav_split = false`): duck-only keeps pure stereo AND emits
    //    AltAudioState(true) immediately (100% unchanged legacy behavior).
    let mut m_plain = MixerCore::new(false);
    let stereo_media = stereo_tone(PREFILL_FRAMES * 2, 10_000, -10_000);
    m_plain.push_pcm(MixerLane::Media, &stereo_media, 100);
    let e_plain = m_plain.on_duck_audio(-6.0206, 10.0, 100);
    assert_eq!(e_plain.alt_audio_state, Some(true));
    let (had, _) = m_plain.mix_period(&mut out, 110);
    assert!(had);
    assert!(!m_plain.nav_split_active());
    let last_l = out[(PERIOD_FRAMES - 1) * 2];
    let last_r = out[(PERIOD_FRAMES - 1) * 2 + 1];
    assert!((last_l - 5000).abs() <= 10, "expected +5000, got {last_l}");
    assert!((last_r + 5000).abs() <= 10, "expected -5000, got {last_r}");

    // 2) Idle/paused Media with `nav_split = true`: Ch 0 is already silent, so
    //    `AltAudioState(true)` fires immediately (0 ms delay, zero pre-split wait!).
    let mut m_idle = MixerCore::new(true);
    let e_idle = m_idle.on_duck_audio(-14.0, 200.0, 500);
    assert_eq!(
        e_idle.alt_audio_state,
        Some(true),
        "idle Media must emit AltAudioState(true) immediately"
    );
    assert!((m_idle.split_alpha() - 1.0).abs() < 0.001);
}

fn setup_pre_split_media_mixer(out: &mut [i16; PERIOD_FRAMES * 2]) -> MixerCore {
    let mut m = MixerCore::new(false);
    let _ = m.set_nav_split(true, false, 100);
    assert_eq!(m.nav_split_config(), (true, false));
    let media2 = stereo_tone(PREFILL_FRAMES + PERIOD_FRAMES * 25, 10_000, 2_000);
    m.push_pcm(MixerLane::Media, &media2, 100);
    let e_duck = m.on_duck_audio(-6.0206, 10.0, 100);
    assert_eq!(
        e_duck.alt_audio_state, None,
        "AltAudioState(true) must wait for 20 ms pre-split while Media is draining"
    );
    assert!(!m.effective_alt());
    assert!(m.nav_split_active());

    // Period 1 (+10 ms): split_alpha reaches 0.5 -> AltAudioState still held false!
    let (_, e_p1) = m.mix_period(out, 110);
    assert_eq!(e_p1.alt_audio_state, None);
    assert!(!m.effective_alt());
    assert!((m.split_alpha() - 0.5).abs() < 0.02);

    // Period 2 (+20 ms): split_alpha reaches 1.0 -> Ch 0 Left now has 0 Media in mixed output,
    // and NavSplitController enters DrainingDma for NAV_PRE_SPLIT_DMA_DRAIN_MS (60 ms) while
    // pre-split Media drains out of ALSA DMA.
    let (_, e_p2) = m.mix_period(out, 120);
    assert_eq!(
        e_p2.alt_audio_state, None,
        "AltAudioState(true) must wait for pre-split ALSA DMA drain after alpha reaches 1.0"
    );
    assert!(!m.effective_alt());
    assert!((m.split_alpha() - 1.0).abs() < 0.001);
    assert_eq!(
        m.pre_split_phase(),
        PreSplitPhase::DrainingDma {
            ready_at_ms: 120 + NAV_PRE_SPLIT_DMA_DRAIN_MS,
        }
    );
    assert_eq!(
        out[(PERIOD_FRAMES - 1) * 2],
        0,
        "Ch 0 Left must have exact 0.000 Media signal once split completes"
    );
    let r_mono = out[(PERIOD_FRAMES - 1) * 2 + 1];
    assert!(
        (r_mono - 6000).abs() <= 10,
        "expected unity mono R=6000 under hardware split, got {r_mono}"
    );

    // Periods 3..7 (+30..+70 ms): Ch 0 Left carries exact 0.000 Media while DMA drains.
    for step in 1..6u64 {
        let (_, ed) = m.mix_period(out, 120 + step * 10);
        assert_eq!(ed.alt_audio_state, None);
        assert!(!m.effective_alt());
        assert!(out.as_chunks::<2>().0.iter().all(|lr| lr[0] == 0));
    }

    // Period 8 (+80 ms = 20 ms ramp + 60 ms DMA drain): pre-split Media has exited DAC -> fire!
    let (_, e_done) = m.mix_period(out, 120 + NAV_PRE_SPLIT_DMA_DRAIN_MS);
    assert_eq!(
        e_done.alt_audio_state,
        Some(true),
        "AltAudioState(true) must emit once pre-split ALSA DMA drain finishes"
    );
    assert_eq!(e_done.alt_audio_wait_ms, 20 + NAV_PRE_SPLIT_DMA_DRAIN_MS);
    assert!(m.effective_alt());
    assert_eq!(m.pre_split_phase(), PreSplitPhase::Idle);
    m
}

#[test]
fn nav_split_pre_splits_media_before_alt_audio_state_and_supports_dynamic_hold() {
    let mut out = [0i16; PERIOD_FRAMES * 2];
    let mut m = setup_pre_split_media_mixer(&mut out);

    // Spoken AltPrompt arrives while pre-split is already at 1.0 -> pure Nav on Ch 0 Left
    // and unity mono Media on Ch 1 Right!
    m.on_stream_opened(MixerLane::AltPrompt, 185);
    let alt_pcm = vec![8_000i16; ALT_PREFILL_FRAMES * 2];
    m.push_pcm(MixerLane::AltPrompt, &alt_pcm, 185);
    let _ = m.mix_period(&mut out, 190);
    assert!(
        (out[0] - 8_000).abs() <= 10,
        "Ch 0 Left = pure Nav (8000), got {}",
        out[0]
    );
    assert!(
        (out[1] - 6_000).abs() <= 10,
        "Ch 1 Right = unity Media mono (6000), got {}",
        out[1]
    );

    // Host sets `hold=true` for post-prompt Volume HUD hold before prompt/duck ends
    let _ = m.set_nav_split(true, true, 195);
    let _ = m.on_stream_closed(MixerLane::AltPrompt, 195);
    let _ = m.on_unduck_audio(0.0, 10.0, 195);
    // Remaining 7 AltPrompt periods drain at t=200..260, plus 60 ms ALSA DMA tail (260..320).
    let mut alt_false_at = None;
    for step in 0..14u64 {
        let t = 200 + step * 10;
        let (_, ed) = m.mix_period(&mut out, t);
        if ed.alt_audio_state == Some(false) {
            alt_false_at = Some(t);
        }
    }
    assert_eq!(
        alt_false_at,
        Some(260 + NAV_PRE_SPLIT_DMA_DRAIN_MS),
        "AltAudioState must stay active until final AltPrompt syllable exits ALSA DMA"
    );
    assert!(!m.effective_alt());
    assert_eq!(m.alt_underrun_count(), 0);
    assert!(
        m.nav_split_active(),
        "hold=true must keep nav_split_active=true post-prompt"
    );
    assert_eq!(out[(PERIOD_FRAMES - 1) * 2], 0);
    assert!((out[(PERIOD_FRAMES - 1) * 2 + 1] - 6000).abs() <= 10);

    // Host releases `hold=false` -> split_alpha smoothly ramps 1.0 -> 0.0 over 20 ms!
    let e_rel = m.set_nav_split(true, false, 350);
    assert_eq!(e_rel.nav_split_state, Some(false));
    let _ = m.mix_period(&mut out, 360);
    assert!((m.split_alpha() - 0.5).abs() < 0.02);
    let _ = m.mix_period(&mut out, 370);
    assert!(m.split_alpha() <= 0.001);
    assert!((out[(PERIOD_FRAMES - 1) * 2] - 10_000).abs() <= 10);
    assert!((out[(PERIOD_FRAMES - 1) * 2 + 1] - 2_000).abs() <= 10);
}

fn assert_partial_unduck_gates_then_clears(m: &mut MixerCore, out: &mut [i16; PERIOD_FRAMES * 2]) {
    let e_part = m.on_unduck_audio(-6.0206, 10.0, 800);
    assert_eq!(e_part.alt_audio_state, None);
    let mut part_fired = false;
    for step in 1..=8u64 {
        let (_, ed) = m.mix_period(out, 800 + step * 10);
        if step < 8 {
            assert_eq!(ed.alt_audio_state, None);
        } else {
            assert_eq!(ed.alt_audio_state, Some(true));
            part_fired = true;
        }
    }
    assert!(part_fired);
    let e_full = m.on_unduck_audio(0.0, 10.0, 890);
    assert_eq!(e_full.alt_audio_state, Some(false));
}

#[test]
fn duck_audio_decibels_alt_tail_teardown_and_auto_unduck() {
    assert_eq!(db_to_linear(-144.0), 0.0);
    assert_eq!(db_to_linear(-200.0), 0.0);
    assert!((db_to_linear(-14.0) - 0.1995).abs() < 0.002);
    assert!((db_to_linear(-6.0206) - 0.5).abs() < 0.002);
    assert_eq!(db_to_linear(0.0), 1.0);

    let mut m = MixerCore::new(true);
    let mut out = [0i16; PERIOD_FRAMES * 2];
    let media = vec![10_000i16; (PREFILL_FRAMES + PERIOD_FRAMES * 30) * 2];
    m.push_pcm(MixerLane::Media, &media, 100);
    m.on_duck_audio(-14.0, 10.0, 100);
    for step in 1..=8u64 {
        let _ = m.mix_period(&mut out, 100 + step * 10);
    }
    let split_r = out[(PERIOD_FRAMES - 1) * 2 + 1];
    assert!(
        (split_r - 10_000).abs() <= 30,
        "hardware-split polite -14 dB duck must hold unity ~10000 on Ch 1 Right, got {split_r}"
    );
    assert_eq!(out[(PERIOD_FRAMES - 1) * 2], 0);
    assert!(m.effective_alt());

    // Open AltPrompt, buffer 2 periods (20 ms < 80 ms prefill), then immediately close stream:
    m.on_stream_opened(MixerLane::AltPrompt, 200);
    let alt_tail = vec![6_000i16; PERIOD_FRAMES * 4]; // 2 periods
    m.push_pcm(MixerLane::AltPrompt, &alt_tail, 200);
    assert!(
        !m.alt.primed,
        "20 ms AltPrompt must remain unprimed before close"
    );
    let e_close = m.on_stream_closed(MixerLane::AltPrompt, 205);
    assert!(
        m.alt.primed,
        "on_stream_closed must force-prime short AltPrompt tail"
    );
    assert_eq!(e_close.alt_audio_state, None);
    assert!(m.effective_alt());

    let _ = m.mix_period(&mut out, 210);
    assert!(m.nav_split_active());
    assert_eq!(out[0], 6_000);
    let _ = m.mix_period(&mut out, 220);
    assert_eq!(m.alt_underrun_count(), 0);

    // Simulate missing `unduckAudio`: 400 ms later still ducked; at +500 ms (720 ms) auto-unducks!
    assert!(m.effective_alt());
    let e_auto = m.recompute_edges(720);
    assert_eq!(e_auto.alt_audio_state, Some(false));
    assert_eq!(e_auto.auto_unduck, Some(AutoUnduckReason::AltGrace));
    assert!(!m.effective_alt());
    let _ = m.mix_period(&mut out, 730);
    let _ = m.mix_period(&mut out, 740);
    assert!(m.split_alpha() <= 0.001);

    assert_partial_unduck_gates_then_clears(&mut m, &mut out);
}

#[test]
fn alt_prompt_short_chime_80ms_auto_flush_has_zero_underruns() {
    let mut out = [0i16; PERIOD_FRAMES * 2];
    let mut m = MixerCore::new(false);
    m.on_stream_opened(MixerLane::AltPrompt, 1_000);
    let chime_20ms = vec![5_500i16; PERIOD_FRAMES * 4]; // 960 stereo frames = 20 ms
    m.push_pcm(MixerLane::AltPrompt, &chime_20ms, 1_000);
    assert!(!m.has_drainable_audio());
    assert_eq!(
        m.next_idle_wait(1_000),
        Some(Duration::from_millis(ALT_SHORT_CHIME_FLUSH_MS)),
        "unprimed < 80 ms AltPrompt must schedule exact 80 ms Condvar wakeup"
    );
    let (had_early, _) = m.mix_period(&mut out, 1_070);
    assert!(
        !had_early,
        "chime must wait full 80 ms before auto-flushing"
    );

    // At t = 1_080 (+80 ms), short chime auto-primes and drains both 10 ms periods cleanly!
    let (had_p1, _) = m.mix_period(&mut out, 1_080);
    assert!(had_p1);
    assert_eq!(out[0], 5_500);
    let (had_p2, _) = m.mix_period(&mut out, 1_090);
    assert!(had_p2);
    assert_eq!(out[0], 5_500);
    let (had_p3, _) = m.mix_period(&mut out, 1_100);
    assert!(!had_p3);
    assert_eq!(
        m.alt_underrun_count(),
        0,
        "80 ms short-chime flush must NOT count as a mid-stream alt_underrun"
    );
}

#[test]
fn alt_prompt_80ms_prefill_absorbs_60ms_jitter_and_tracks_starvation_and_close() {
    let mut out = [0i16; PERIOD_FRAMES * 2];
    let mut m = MixerCore::new(false);
    m.on_stream_opened(MixerLane::AltPrompt, 2_000);
    let pkt_20ms = vec![7_000i16; PERIOD_FRAMES * 4]; // 960 frames = 20 ms
    for i in 0..3u64 {
        m.push_pcm(MixerLane::AltPrompt, &pkt_20ms, 2_000 + i * 20);
        assert!(
            !m.has_drainable_audio(),
            "packet #{} (< 80 ms) stays unprimed",
            i + 1
        );
    }
    m.push_pcm(MixerLane::AltPrompt, &pkt_20ms, 2_060);
    assert!(
        m.has_drainable_audio(),
        "4th 20 ms packet hits 80 ms prefill"
    );

    // Simulate a 60 ms Wi-Fi jitter burst (6 periods drain, 20 ms still buffered -> 0 underruns!)
    for step in 0..6u64 {
        let (had, _) = m.mix_period(&mut out, 2_060 + step * 10);
        assert!(had);
        assert_eq!(out[0], 7_000);
    }
    assert_eq!(m.alt_underrun_count(), 0);
    // Drain final 2 periods (total 80 ms) + 1 starved period while stream stays open
    for step in 6..8u64 {
        let (had, _) = m.mix_period(&mut out, 2_060 + step * 10);
        assert!(had);
    }
    let (had_starved, _) = m.mix_period(&mut out, 2_140);
    assert!(!had_starved);
    assert_eq!(m.alt_underrun_count(), 1);
    let win1 = m.take_ring_stats_window();
    assert_eq!(win1.alt_underruns, 1);
    assert!(win1.alt_open);
    assert_eq!(win1.alt_max_ms, 80);
    assert_eq!(m.ring_stats_snapshot().alt_max_ms, 0);

    // Clean close after short tail drains completely with ZERO extra underruns!
    m.push_pcm(MixerLane::AltPrompt, &pkt_20ms, 2_200);
    assert_eq!(m.ring_stats_snapshot().alt_max_ms, 20);
    assert!(!m.has_drainable_audio());
    m.on_stream_closed(MixerLane::AltPrompt, 2_210);
    assert!(m.has_drainable_audio(), "close must force-prime short tail");
    for step in 0..4u64 {
        let _ = m.mix_period(&mut out, 2_210 + step * 10);
    }
    assert_eq!(m.alt_underrun_count(), 1);
    assert_eq!(m.take_ring_stats_window().alt_max_ms, 20);
    assert!(!m.ring_stats_snapshot().alt_open);
}

fn assert_preemption_disables_hw_split_bypass_and_clears_media(m_hw: &mut MixerCore) {
    m_hw.on_duck_audio(-14.0, 500.0, 400);
    assert!(m_hw.hw_split_bypass_active(400));
    assert!(m_hw.media_ring_frames() > 0);
    let _ = m_hw.set_modes_preemption(true, 405);
    assert!(!m_hw.hw_split_bypass_active(405));
    assert_eq!(m_hw.media_ring_frames(), 0);
    let _ = m_hw.set_modes_preemption(false, 406);
    assert!(m_hw.hw_split_bypass_active(406));
}

#[test]
fn hardware_split_bypasses_polite_software_duck_honors_deep_mute_and_preserves_non_split() {
    let mut out = [0i16; PERIOD_FRAMES * 2];
    let media = stereo_tone(PREFILL_FRAMES + PERIOD_FRAMES * 40, 10_000, 2_000);

    // 1) Hardware split enabled + polite `-14.0 dB` duck:
    let mut m_hw = MixerCore::new(true);
    m_hw.push_pcm(MixerLane::Media, &media, 100);
    m_hw.on_duck_audio(-14.0, 500.0, 100);
    assert!(m_hw.hw_split_bypass_active(100));
    let _ = m_hw.mix_period(&mut out, 110);
    let (_, e_ramp_done) = m_hw.mix_period(&mut out, 120);
    assert_eq!(e_ramp_done.alt_audio_state, None);
    assert_eq!(out[(PERIOD_FRAMES - 1) * 2], 0);
    assert!((out[(PERIOD_FRAMES - 1) * 2 + 1] - 6_000).abs() <= 10);
    let mut fired_at = None;
    for step in 0..10u64 {
        let t = 130 + step * 10;
        let (_, ed) = m_hw.mix_period(&mut out, t);
        if ed.alt_audio_state == Some(true) {
            fired_at = Some(t);
        }
        assert_eq!(out[(PERIOD_FRAMES - 1) * 2], 0);
        assert!((out[(PERIOD_FRAMES - 1) * 2 + 1] - 6_000).abs() <= 10);
    }
    assert_eq!(fired_at, Some(120 + NAV_PRE_SPLIT_DMA_DRAIN_MS));
    let e_unduck = m_hw.on_unduck_audio(0.0, 500.0, 230);
    assert_eq!(e_unduck.alt_audio_state, Some(false));
    assert!(!m_hw.hw_split_bypass_active(230));
    let _ = m_hw.mix_period(&mut out, 240);
    assert!((out[(PERIOD_FRAMES - 1) * 2] - 5_000).abs() <= 20);
    assert!((out[(PERIOD_FRAMES - 1) * 2 + 1] - 4_000).abs() <= 20);
    let _ = m_hw.mix_period(&mut out, 250);
    assert!((out[(PERIOD_FRAMES - 1) * 2] - 10_000).abs() <= 10);
    assert!((out[(PERIOD_FRAMES - 1) * 2 + 1] - 2_000).abs() <= 10);

    // 2) Hardware split enabled + deep/full-mute duck (`-144 dB`):
    m_hw.on_duck_audio(-144.0, 10.0, 300);
    assert!(!m_hw.hw_split_bypass_active(300));
    let _ = m_hw.mix_period(&mut out, 310);
    let _ = m_hw.mix_period(&mut out, 320);
    assert_eq!(out[(PERIOD_FRAMES - 1) * 2], 0);
    assert_eq!(out[(PERIOD_FRAMES - 1) * 2 + 1], 0);
    m_hw.on_unduck_audio(0.0, 10.0, 330);
    let _ = m_hw.mix_period(&mut out, 340);
    let _ = m_hw.mix_period(&mut out, 350);
    assert!((out[(PERIOD_FRAMES - 1) * 2] - 10_000).abs() <= 10);
    assert!((out[(PERIOD_FRAMES - 1) * 2 + 1] - 2_000).abs() <= 10);

    // 2b) Speech/call preemption disables hardware-split bypass AND purges buffered Media:
    assert_preemption_disables_hw_split_bypass_and_clears_media(&mut m_hw);

    // 3) Non-split vehicle + `-14.0 dB` duck:
    let mut m_sw = MixerCore::new(false);
    m_sw.push_pcm(MixerLane::Media, &media, 100);
    m_sw.on_duck_audio(-14.0, 10.0, 100);
    assert!(!m_sw.hw_split_bypass_active(100));
    let _ = m_sw.mix_period(&mut out, 110);
    assert!((out[(PERIOD_FRAMES - 1) * 2] - 1_995).abs() <= 30);
    assert!((out[(PERIOD_FRAMES - 1) * 2 + 1] - 399).abs() <= 20);
}

fn assert_stalled_presplit_transitions_to_draining_dma(m: &mut MixerCore) {
    let _ = m.on_unduck_audio(0.0, 10.0, 1_100);
    let mut out = [0i16; PERIOD_FRAMES * 2];
    let _ = m.mix_period(&mut out, 1_110);
    let _ = m.mix_period(&mut out, 1_120);
    assert!(m.split_alpha() <= 0.001);
    let _ = m.mix_period(&mut out, 1_130); // wrote unsplit Media at t=1130 -> clear at 1190
    let _ = m.on_duck_audio(-14.0, 200.0, 1_130);
    assert_eq!(
        m.pre_split_phase(),
        PreSplitPhase::Ramping { started_ms: 1_130 }
    );
    let e_stall = m.recompute_edges(1_130 + NAV_PRE_SPLIT_TIMEOUT_MS);
    assert_eq!(e_stall.alt_audio_state, None);
    assert_eq!(
        m.pre_split_phase(),
        PreSplitPhase::DrainingDma {
            ready_at_ms: 1_130 + NAV_PRE_SPLIT_DMA_DRAIN_MS,
        }
    );
    assert_eq!(
        m.next_idle_wait(1_160),
        Some(Duration::from_millis(NAV_PRE_SPLIT_DMA_DRAIN_MS - 30))
    );
    let e_drained = m.recompute_edges(1_130 + NAV_PRE_SPLIT_DMA_DRAIN_MS);
    assert_eq!(e_drained.alt_audio_state, Some(true));
    assert_eq!(e_drained.alt_audio_wait_ms, NAV_PRE_SPLIT_DMA_DRAIN_MS);
    assert_eq!(m.pre_split_phase(), PreSplitPhase::Idle);
}

#[test]
fn typed_duck_presplit_and_declick_fade_state_transitions() {
    // 1) MediaDeclickFade transitions cleanly Idle -> Fading -> Idle across exact 96 frames
    let mut fade = MediaDeclickFade::default();
    assert!(!fade.is_active());
    assert_eq!(fade.next_sample(), None);
    fade.arm((0, 0));
    assert_eq!(fade, MediaDeclickFade::Idle);
    fade.arm((9_600, -4_800));
    assert_eq!(
        fade,
        MediaDeclickFade::Fading {
            start: (9_600, -4_800),
            remaining: MEDIA_DECLICK_FADE_FRAMES,
        }
    );
    let first = fade.next_sample().expect("frame 0");
    assert_eq!(first, (9_500, -4_750));
    let mut last = first;
    for _ in 1..MEDIA_DECLICK_FADE_FRAMES {
        last = fade.next_sample().expect("remaining fade frame");
    }
    assert_eq!(last, (0, 0));
    assert_eq!(fade, MediaDeclickFade::Idle);
    assert_eq!(fade.next_sample(), None);

    // 2) DuckActivity & PreSplitPhase transitions on MixerCore (including 30 ms safety timeout)
    let mut m = MixerCore::new(true);
    assert_eq!(m.duck_activity(), DuckActivity::Inactive);
    assert_eq!(m.pre_split_phase(), PreSplitPhase::Idle);

    let media = stereo_tone(PREFILL_FRAMES + PERIOD_FRAMES * 4, 8_000, 8_000);
    m.push_pcm(MixerLane::Media, &media, 1_000);
    let e_duck = m.on_duck_audio(-14.0, 200.0, 1_000);
    assert_eq!(e_duck.alt_audio_state, None);
    assert_eq!(
        m.duck_activity(),
        DuckActivity::Active { started_ms: 1_000 }
    );
    assert_eq!(
        m.pre_split_phase(),
        PreSplitPhase::Ramping { started_ms: 1_000 }
    );
    assert_eq!(
        m.next_idle_wait(1_010),
        Some(Duration::from_millis(NAV_PRE_SPLIT_TIMEOUT_MS - 10))
    );

    // If Media stops mixing mid-ramp with zero prior DMA writes, the 30 ms safety cap snaps
    // alpha=1.0 and clears Ramping immediately!
    let e_cap = m.recompute_edges(1_000 + NAV_PRE_SPLIT_TIMEOUT_MS);
    assert_eq!(e_cap.alt_audio_state, Some(true));
    assert_eq!(m.pre_split_phase(), PreSplitPhase::Idle);
    assert!((m.split_alpha() - 1.0).abs() < 0.001);

    assert_stalled_presplit_transitions_to_draining_dma(&mut m);

    // Disabling nav split clears PreSplitPhase; unducking clears DuckActivity back to Inactive
    let _ = m.on_unduck_audio(0.0, 50.0, 1_250);
    assert_eq!(m.duck_activity(), DuckActivity::Inactive);
    let _ = m.set_nav_split(false, false, 1_260);
    assert_eq!(m.pre_split_phase(), PreSplitPhase::Idle);
}
