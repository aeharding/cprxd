// SPDX-License-Identifier: GPL-3.0-or-later

use super::super::*;

#[test]
fn flush_media_isolates_alt_and_voice_lanes_and_odd_slices() {
    let mut m = MixerCore::new(true);
    let media = vec![4000i16; PREFILL_FRAMES * 4];
    let alt = vec![6000i16; PERIOD_FRAMES * 4];
    let voice = vec![5000i16; PERIOD_FRAMES * 4];
    m.on_stream_opened(MixerLane::AltPrompt, 100);
    m.push_pcm(MixerLane::Media, &media, 100);
    m.push_pcm(MixerLane::AltPrompt, &alt, 100);
    m.push_pcm(MixerLane::Voice, &voice, 100);

    // FLUSH with active Alt + Voice clears Media ONLY and refuses ALSA DROP (returns false)
    assert!(!m.flush_media());
    assert!(m.media.is_empty());
    assert!(!m.alt.is_empty());
    assert!(!m.voice.is_empty());

    // When Alt & Voice are empty, flush_media clears Media and allows ALSA DROP (returns true)
    m.flush();
    m.on_stream_closed(MixerLane::AltPrompt, 110);
    m.push_pcm(MixerLane::Media, &media, 120);
    assert!(m.flush_media());
    assert!(m.media.is_empty());

    // Odd-length stereo slice must never desync L/R channel alignment
    let mut odd = vec![1000i16, -1000];
    odd.push(9999); // stray odd sample
    m.push_pcm(MixerLane::AltPrompt, &odd, 130);
    assert_eq!(m.alt.samples.len(), 2);
}

#[test]
fn non_finite_duck_and_nav_gain_inputs_are_ignored() {
    let mut m = MixerCore::new(true);
    m.set_nav_gain_db(f32::NAN);
    m.set_nav_gain_db(f32::INFINITY);
    assert!(m.nav_gain_linear.is_finite());

    m.on_duck_audio(f64::NAN, f64::NAN, 100);
    m.on_unduck_audio(f64::NAN, f64::INFINITY, 200);
    let mut out = [0i16; PERIOD_FRAMES * 2];
    let media = vec![4000i16; PREFILL_FRAMES * 4];
    m.push_pcm(MixerLane::Media, &media, 200);
    let (had, _) = m.mix_period(&mut out, 210);
    assert!(had);
    assert_eq!(out[0], 4000);
}

#[test]
fn next_idle_wait_tracks_watchdog_deadlines() {
    let mut core = MixerCore::new(false);
    assert_eq!(core.next_idle_wait(1_000), None);
    core.on_duck_audio(-14.0, 100.0, 1_000);
    assert!(core.next_idle_wait(1_050).is_some());
}

fn drain_periods_expecting_sample(
    m: &mut MixerCore,
    out: &mut [i16; PERIOD_FRAMES * 2],
    start_ms: u64,
    count: u64,
    expected_l: i16,
) {
    for step in 0..count {
        let (had, _) = m.mix_period(out, start_ms + step * 10);
        assert!(had, "expected active audio on period {step}");
        assert_eq!(out[0], expected_l);
    }
}

#[test]
fn track_switch_close_then_50ms_reopen_rearms_prefill_click_free_with_zero_underruns() {
    let mut m = MixerCore::new(false);
    let mut out = [0i16; PERIOD_FRAMES * 2];

    // 1) Track 1 active on MainHighAudio (102): prime 550 ms and drain 430 ms -> ~120 ms left
    m.on_stream_opened_with_profile(
        MixerLane::Media,
        Some(MediaLaneProfile::MainHighBurst),
        1_000,
    );
    let track1_tone = vec![12_000i16; MAIN_HIGH_PREFILL_FRAMES * 2];
    m.push_pcm(MixerLane::Media, &track1_tone, 1_000);
    drain_periods_expecting_sample(&mut m, &mut out, 1_010, 43, 12_000);
    assert_eq!(m.media_underrun_count(), 0);
    assert_eq!(
        m.media_ring_frames(),
        MAIN_HIGH_PREFILL_FRAMES - 43 * PERIOD_FRAMES
    );

    // 2) Track 1 closes, 50 ms gap drains 5 periods naturally (~70 ms stale tail left)
    m.on_stream_closed(MixerLane::Media, 1_440);
    drain_periods_expecting_sample(&mut m, &mut out, 1_450, 5, 12_000);
    assert!(m.media_ring_frames() > 0);
    assert_eq!(m.media_underrun_count(), 0);

    // 3) Track 2 opens 50 ms later (`0 -> 1`): clears stale tail, arms 2 ms de-click fade-out
    m.on_stream_opened_with_profile(
        MixerLane::Media,
        Some(MediaLaneProfile::MainHighBurst),
        1_500,
    );
    assert_eq!(m.media_ring_frames(), 0);
    assert!(m.media_declick_fade().is_active());
    assert!(m.has_drainable_audio());

    let (had_fade, _) = m.mix_period(&mut out, 1_510);
    assert!(had_fade);
    assert!(out[0] > 11_000 && out[0] < 12_000);
    assert_eq!(out[(usize::from(MEDIA_DECLICK_FADE_FRAMES) - 1) * 2], 0);
    assert!(
        out[usize::from(MEDIA_DECLICK_FADE_FRAMES) * 2..]
            .iter()
            .all(|&s| s == 0)
    );
    assert_eq!(m.media_declick_fade(), MediaDeclickFade::Idle);
    assert_eq!(m.media_underrun_count(), 0);

    // 4) Feed Track 2 in 20 ms chunks up to 540 ms (< 550 ms prefill): holds back silently
    let chunk_20ms = vec![-9_000i16; PERIOD_FRAMES * 2 * 2];
    let mut now = 1_520u64;
    for _ in 0..27 {
        m.push_pcm(MixerLane::Media, &chunk_20ms, now);
        let (had, _) = m.mix_period(&mut out, now);
        assert!(!had && out.iter().all(|&s| s == 0));
        now += 10;
    }
    assert_eq!(m.media_ring_frames(), 27 * 960);

    // 5) 28th chunk crosses 550 ms -> Track 2 primes and survives 5x 420 ms burst cycles!
    m.push_pcm(MixerLane::Media, &chunk_20ms, now);
    let (had_t2, _) = m.mix_period(&mut out, now);
    assert!(had_t2 && out[0] == -9_000);
    let burst_420ms = vec![-9_000i16; 42 * PERIOD_FRAMES * 2];
    for _ in 0..5 {
        drain_periods_expecting_sample(&mut m, &mut out, now + 10, 42, -9_000);
        now += 420;
        m.push_pcm(MixerLane::Media, &burst_420ms, now);
    }
    assert_eq!(m.media_underrun_count(), 0);
    assert!(m.media_ring_frames() >= 100 * 48);
}

#[test]
fn normal_media_close_without_reopen_plays_out_buffered_tail_cleanly() {
    let mut m = MixerCore::new(false);
    let mut out = [0i16; PERIOD_FRAMES * 2];

    m.on_stream_opened_with_profile(
        MixerLane::Media,
        Some(MediaLaneProfile::MainLowLatency),
        100,
    );
    let tail = vec![7_000i16; PREFILL_FRAMES * 2]; // 70 ms = 7 periods
    m.push_pcm(MixerLane::Media, &tail, 100);
    let (had0, _) = m.mix_period(&mut out, 110);
    assert!(had0);
    assert_eq!(out[0], 7_000);

    // User pauses/stops: stream closes with 60 ms still buffered -> MUST play out all 6 periods
    m.on_stream_closed(MixerLane::Media, 120);
    drain_periods_expecting_sample(&mut m, &mut out, 130, 6, 7_000);
    let (had_done, _) = m.mix_period(&mut out, 200);
    assert!(!had_done);
    assert!(out.iter().all(|&s| s == 0));
    assert_eq!(m.media_underrun_count(), 0);
}
