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

fn assert_monotonic_declick_fade(out: &[i16], start_l: i16, start_r: i16) {
    let fade_n = usize::from(MEDIA_DECLICK_FADE_FRAMES);
    let mut prev_l = start_l;
    let mut prev_r = start_r;
    for i in 0..fade_n {
        let l = out[i * 2];
        let r = out[i * 2 + 1];
        assert!(
            l.abs() <= prev_l.abs(),
            "left fade sample {i} ({l}) must not exceed prior ({prev_l})"
        );
        assert!(
            r.abs() <= prev_r.abs(),
            "right fade sample {i} ({r}) must not exceed prior ({prev_r})"
        );
        prev_l = l;
        prev_r = r;
    }
    assert_eq!(out[(fade_n - 1) * 2], 0);
    assert_eq!(out[(fade_n - 1) * 2 + 1], 0);
    assert!(
        out[fade_n * 2..].iter().all(|&s| s == 0),
        "samples after 2 ms de-click fade must be exact silence"
    );
}

fn assert_media_resumes_with_main_high_prefill(
    m: &mut MixerCore,
    out: &mut [i16; PERIOD_FRAMES * 2],
) {
    m.on_stream_opened_with_profile(
        MixerLane::Media,
        Some(MediaLaneProfile::MainHighBurst),
        5_050,
    );
    let resume_below = stereo_tone(MAIN_HIGH_PREFILL_FRAMES - PERIOD_FRAMES, 6_000, 6_000);
    m.push_pcm(MixerLane::Media, &resume_below, 5_060);
    let (had_pre, _) = m.mix_period(out, 5_070);
    assert!(
        !had_pre,
        "resumed MainHighAudio must re-arm full 550 ms prefill"
    );
    let resume_finish = stereo_tone(PERIOD_FRAMES * 2, 6_000, 6_000);
    m.push_pcm(MixerLane::Media, &resume_finish, 5_080);
    let (had_resumed, _) = m.mix_period(out, 5_090);
    assert!(had_resumed);
    assert_eq!((out[0], out[1]), (6_000, 6_000));
    assert_eq!(m.media_underrun_count(), 0);
}

#[test]
fn siri_preemption_exact_ios_timeline_silences_main_high_media_and_trailing_rtp_before_voice_chime()
{
    let mut m = MixerCore::new(false);
    let mut out = [0i16; PERIOD_FRAMES * 2];

    // 1) MainHighAudio (102, MainHighBurst) actively playing with ~600 ms buffered in self.media.
    m.on_stream_opened_with_profile(
        MixerLane::Media,
        Some(MediaLaneProfile::MainHighBurst),
        1_000,
    );
    let music_610ms = stereo_tone(MAIN_HIGH_TARGET_FRAMES + PERIOD_FRAMES, 12_000, -8_000);
    m.push_pcm(MixerLane::Media, &music_610ms, 1_000);
    let (had_music, _) = m.mix_period(&mut out, 1_010);
    assert!(had_music);
    assert_eq!((out[0], out[1]), (12_000, -8_000));
    assert_eq!(m.media_ring_frames(), MAIN_HIGH_TARGET_FRAMES);

    // 2) T+0 ms: iOS sends MODES_CHANGED speech=ctrl(1) -> set_modes_preemption(true).
    //    Buffered 600 ms Media ring must be purged immediately, arming only a 2 ms click-free
    //    fade-out in pure MixerCore mode (when ALSA drop is not executed).
    let _ = m.set_modes_preemption(true, 1_020);
    assert!(m.is_siri_or_call());
    assert_eq!(m.media_ring_frames(), 0);
    assert!(m.media_declick_fade().is_active());

    let (had_fade, _) = m.mix_period(&mut out, 1_030);
    assert!(had_fade);
    assert!(out[0] > 11_000 && out[0] < 12_000);
    assert!(out[1] < -7_000 && out[1] > -8_000);
    assert_monotonic_declick_fade(&out, 12_000, -8_000);
    assert_eq!(m.media_declick_fade(), MediaDeclickFade::Idle);
    assert_eq!(m.media_underrun_count(), 0);

    // 3) T+10..110 ms: trailing MainHighAudio RTP packets still arrive BEFORE TEARDOWN 102
    //    (even exceeding the 550 ms prefill threshold in aggregate!). Every packet must be
    //    dropped while speech/call preemption is active.
    let trailing_burst = stereo_tone(10 * PERIOD_FRAMES, 15_000, -15_000);
    for step in 0..10u64 {
        let now = 1_040 + step * 10;
        m.push_pcm(MixerLane::Media, &trailing_burst, now);
        assert_eq!(m.media_ring_frames(), 0);
        let (had, _) = m.mix_period(&mut out, now);
        assert!(
            !had,
            "step {step}: trailing Media must not play during Siri"
        );
        assert!(out.iter().all(|&s| s == 0));
    }

    // 4) T+120 ms: iOS sends TEARDOWN 102 WITHOUT RTSP FLUSH -> Media closes cleanly with 0 underruns.
    m.on_stream_closed(MixerLane::Media, 1_140);
    assert_eq!(m.media_ring_frames(), 0);
    assert_eq!(m.media_underrun_count(), 0);

    // 5) T+250 ms: Voice stream opens (stream_type=100 speechRecognition) + T+300 ms Siri chime PCM.
    //    Repeated idempotent MODES_CHANGED updates (speech=ctrl(2) recognizing -> speech=ctrl(1)
    //    speaking) must NOT re-arm ALSA drop or disturb Voice playback (even when self.voice is empty).
    m.on_stream_opened(MixerLane::Voice, 1_270);
    let _ = m.set_modes_preemption(true, 1_275);
    assert!(
        !m.take_preempt_alsa_drop(true),
        "idempotent set_modes_preemption(true) must not re-arm ALSA drop"
    );

    let chime = stereo_tone(PERIOD_FRAMES * 4, 5_000, 5_000);
    m.push_pcm(MixerLane::Voice, &chime, 1_320);
    let _ = m.set_modes_preemption(true, 1_325);
    assert!(!m.take_preempt_alsa_drop(true));

    for step in 0..4u64 {
        let (had, _) = m.mix_period(&mut out, 1_330 + step * 10);
        assert!(had);
        assert!(
            out.iter().all(|&s| s == 5_000),
            "Voice chime period {step} must contain pure Voice PCM with zero Media bleed"
        );
    }

    // 6) End of Siri: Voice closes + MODES_CHANGED speech=none -> Media reopens cleanly with full 550 ms prefill.
    m.on_stream_closed(MixerLane::Voice, 5_000);
    assert!(
        m.is_siri_or_call(),
        "preemption stays active until modes_siri_or_call also clears"
    );
    let _ = m.set_modes_preemption(false, 5_020);
    assert!(!m.is_siri_or_call());
    assert_media_resumes_with_main_high_prefill(&mut m, &mut out);
}

#[test]
fn voice_stream_open_without_prior_modes_preemption_flushes_media_and_blocks_trailing_packets() {
    let mut m = MixerCore::new(false);
    let mut out = [0i16; PERIOD_FRAMES * 2];

    // Low-latency MainAudio (100, 70 ms prefill) actively playing.
    m.on_stream_opened_with_profile(
        MixerLane::Media,
        Some(MediaLaneProfile::MainLowLatency),
        100,
    );
    let music = stereo_tone(PREFILL_FRAMES + PERIOD_FRAMES * 10, 9_000, -9_000);
    m.push_pcm(MixerLane::Media, &music, 100);
    let (had0, _) = m.mix_period(&mut out, 110);
    assert!(had0 && out[0] == 9_000);

    // Voice opens directly without prior set_modes_preemption(true):
    m.on_stream_opened(MixerLane::Voice, 120);
    assert!(m.is_siri_or_call());
    assert_eq!(m.media_ring_frames(), 0);
    assert!(m.media_declick_fade().is_active());

    // Push 100 ms of trailing MainAudio (100) packets (> 70 ms prefill!): must be dropped!
    let trailing_100ms = stereo_tone(PERIOD_FRAMES * 10, 14_000, 14_000);
    m.push_pcm(MixerLane::Media, &trailing_100ms, 125);
    assert_eq!(m.media_ring_frames(), 0);

    // Drain 2 ms fade-out, then confirm subsequent periods stay silent until Voice PCM arrives.
    let (had_fade, _) = m.mix_period(&mut out, 130);
    assert!(had_fade);
    assert_monotonic_declick_fade(&out, 9_000, -9_000);
    let (had_silence, _) = m.mix_period(&mut out, 140);
    assert!(!had_silence && out.iter().all(|&s| s == 0));

    // Voice audio plays cleanly, then Voice closes -> Media acceptance restores.
    let voice = stereo_tone(PERIOD_FRAMES, 3_300, 3_300);
    m.push_pcm(MixerLane::Voice, &voice, 150);
    let (had_v, _) = m.mix_period(&mut out, 150);
    assert!(had_v && out.iter().all(|&s| s == 3_300));

    m.on_stream_closed(MixerLane::Voice, 200);
    assert!(!m.is_siri_or_call());
    m.push_pcm(MixerLane::Media, &trailing_100ms, 210);
    assert_eq!(m.media_ring_frames(), PERIOD_FRAMES * 10);
    let (had_m, _) = m.mix_period(&mut out, 220);
    assert!(had_m && out[0] == 14_000);
}

#[test]
fn preemption_with_open_idle_alt_prompt_allows_alsa_drop_while_active_alt_fades_click_free() {
    let mut out = [0i16; PERIOD_FRAMES * 2];

    // Subcase A: AltPrompt (101) stays open IDLE (empty ring, as seen in multi-second iOS logs)
    // when speech=ctrl arrives while MainHighAudio is playing -> ALSA drop MUST still be allowed!
    let mut m_idle_alt = MixerCore::new(true);
    m_idle_alt.on_stream_opened(MixerLane::AltPrompt, 100);
    m_idle_alt.on_stream_opened_with_profile(
        MixerLane::Media,
        Some(MediaLaneProfile::MainHighBurst),
        100,
    );
    let music = stereo_tone(MAIN_HIGH_TARGET_FRAMES, 10_000, 2_000);
    m_idle_alt.push_pcm(MixerLane::Media, &music, 100);
    let (had_m, _) = m_idle_alt.mix_period(&mut out, 110);
    assert!(had_m);
    assert!(m_idle_alt.alt.is_empty());

    let _ = m_idle_alt.set_modes_preemption(true, 120);
    assert_eq!(m_idle_alt.media_ring_frames(), 0);
    assert!(
        m_idle_alt.take_preempt_alsa_drop(true),
        "open-but-idle AltPrompt must NOT block purging stale Media from ALSA DMA"
    );
    assert_eq!(
        m_idle_alt.media_declick_fade(),
        MediaDeclickFade::Idle,
        "ALSA drop must cancel de-click fade to avoid post-drop 0->last_sample spike"
    );
    assert!(!m_idle_alt.effective_alt());

    // Subcase B: AltPrompt is actively speaking under hardware L/R split (alpha=1.0, polite -14 dB
    // duck) when speech=ctrl arrives -> ALSA drop MUST be refused to protect AltPrompt, and Media
    // must fade click-free from post-split (0, 6000) -> (0, 0) with ZERO Ch 0 Left Media spike!
    let mut m_active_alt = MixerCore::new(true);
    m_active_alt.on_stream_opened(MixerLane::Media, 100);
    let stereo_media = stereo_tone(PREFILL_FRAMES + PERIOD_FRAMES * 30, 10_000, 2_000);
    m_active_alt.push_pcm(MixerLane::Media, &stereo_media, 100);
    let _ = m_active_alt.on_duck_audio(-14.0, 500.0, 100);
    let mut fired_split = false;
    for step in 1..=8u64 {
        let (_, ed) = m_active_alt.mix_period(&mut out, 100 + step * 10);
        if ed.alt_audio_state == Some(true) {
            fired_split = true;
        }
    }
    assert!(fired_split);
    assert!((m_active_alt.split_alpha() - 1.0).abs() < 0.001);

    m_active_alt.on_stream_opened(MixerLane::AltPrompt, 185);
    let nav_prompt = stereo_tone(ALT_PREFILL_FRAMES, 4_000, 4_000);
    m_active_alt.push_pcm(MixerLane::AltPrompt, &nav_prompt, 185);
    let _ = m_active_alt.mix_period(&mut out, 190);
    assert_eq!(out[0], 4_000);
    assert!((out[1] - 6_000).abs() <= 10);

    let e_preempt = m_active_alt.set_modes_preemption(true, 195);
    assert_eq!(e_preempt.alt_audio_state, Some(false));
    assert_eq!(e_preempt.nav_split_state, Some(false));
    assert_eq!(m_active_alt.media_ring_frames(), 0);
    assert!(
        !m_active_alt.take_preempt_alsa_drop(true),
        "non-empty AltPrompt must refuse ALSA drop"
    );
    assert!(m_active_alt.media_declick_fade().is_active());

    let (had_mix, _) = m_active_alt.mix_period(&mut out, 200);
    assert!(had_mix);
    // Ch 0 Left had 0 Media under L/R split -> must stay pure AltPrompt (4000), ZERO Media spike!
    for i in 0..PERIOD_FRAMES {
        assert_eq!(
            out[i * 2],
            4_000,
            "Ch 0 Left frame {i} must stay pure AltPrompt with zero Media jump"
        );
    }
    // Ch 1 Right smoothly fades Media mono (6000 -> 0) over 2 ms on top of AltPrompt (4000):
    assert!(
        out[1] > 9_500 && out[1] < 10_000,
        "Ch 1 Right frame 0 must fade smoothly from 4000+6000, got {}",
        out[1]
    );
    let fade_n = usize::from(MEDIA_DECLICK_FADE_FRAMES);
    assert_eq!(out[(fade_n - 1) * 2 + 1], 4_000);
    assert_eq!(out[(PERIOD_FRAMES - 1) * 2 + 1], 4_000);
}

#[test]
fn speech_preemption_alsa_drop_purges_recent_dma_tail_and_respects_alt_prompt() {
    // 1) Even when Media ring just finished draining into ALSA DMA within MEDIA_ALSA_DMA_WINDOW_MS,
    //    speech preemption still requests ALSA DMA drop so the 60 ms hardware buffer is purged.
    let mut m = MixerCore::new(false);
    let mut out = [0i16; PERIOD_FRAMES * 2];
    m.on_stream_opened_with_profile(
        MixerLane::Media,
        Some(MediaLaneProfile::MainLowLatency),
        1_000,
    );
    let exact_prefill = stereo_tone(PREFILL_FRAMES, 8_000, 8_000);
    m.push_pcm(MixerLane::Media, &exact_prefill, 1_000);
    // Drain all 7 periods (70 ms) -> ring is now empty, but last_mixed_ms = 1_070.
    for step in 0..7u64 {
        let (had, _) = m.mix_period(&mut out, 1_010 + step * 10);
        assert!(had);
    }
    assert_eq!(m.media_ring_frames(), 0);
    // Preemption arrives 30 ms later (within MEDIA_ALSA_DMA_WINDOW_MS = 150 ms) while ALSA DMA
    // still holds the tail -> must still request ALSA drop!
    let _ = m.set_modes_preemption(true, 1_100);
    assert!(m.take_preempt_alsa_drop(true));
    assert!(!m.take_preempt_alsa_drop(true));

    // Past the DMA window with no recent Media output -> must NOT trigger a pointless ALSA drop.
    let _ = m.set_modes_preemption(false, 1_500);
    let _ = m.set_modes_preemption(true, 1_500);
    assert!(!m.take_preempt_alsa_drop(true));

    // 2) Active AltPrompt audio must refuse preemption ALSA drop so spoken nav / chime audio
    //    already in the AltPrompt lane is preserved.
    let mut m_alt = MixerCore::new(false);
    m_alt.on_stream_opened_with_profile(
        MixerLane::Media,
        Some(MediaLaneProfile::MainLowLatency),
        2_000,
    );
    m_alt.on_stream_opened(MixerLane::AltPrompt, 2_000);
    let media = stereo_tone(PREFILL_FRAMES + PERIOD_FRAMES * 4, 10_000, 10_000);
    let alt = stereo_tone(ALT_PREFILL_FRAMES + PERIOD_FRAMES * 4, 4_000, 4_000);
    m_alt.push_pcm(MixerLane::Media, &media, 2_000);
    m_alt.push_pcm(MixerLane::AltPrompt, &alt, 2_000);
    let (had_mix, _) = m_alt.mix_period(&mut out, 2_010);
    assert!(had_mix);
    let _ = m_alt.set_modes_preemption(true, 2_015);
    assert!(
        !m_alt.take_preempt_alsa_drop(true),
        "active AltPrompt must prevent preemption ALSA drop"
    );
}

#[test]
fn voice_arrival_during_write_frames_window_still_drops_media_alsa_dma_without_touching_voice_ring()
{
    let mut out = [0i16; PERIOD_FRAMES * 2];

    // 1) Active MainHighAudio music draining into ALSA; Voice opens + pushes first chime packet
    //    inside the 10 ms `write_frames()` window BEFORE MixerWorker calls `take_preempt_alsa_drop`.
    let mut m = MixerCore::new(false);
    m.on_stream_opened_with_profile(
        MixerLane::Media,
        Some(MediaLaneProfile::MainHighBurst),
        1_000,
    );
    let music = stereo_tone(MAIN_HIGH_TARGET_FRAMES + PERIOD_FRAMES, 12_000, -12_000);
    m.push_pcm(MixerLane::Media, &music, 1_000);
    let (had_music, _) = m.mix_period(&mut out, 1_010);
    assert!(had_music && out[0] == 12_000);

    // Preemption engages via direct Voice open (without prior MODES_CHANGED) and first chime packet
    // arrives before the worker finishes its current ALSA `write_frames()` period.
    m.on_stream_opened(MixerLane::Voice, 1_015);
    let chime = stereo_tone(PERIOD_FRAMES * 2, 5_000, 5_000);
    m.push_pcm(MixerLane::Voice, &chime, 1_016);
    assert!(!m.voice.is_empty());

    // ALSA DMA drop MUST still execute (purging stale Media DMA and canceling Media de-click fade)
    // while leaving the unmixed `self.voice` software ring completely intact.
    assert!(
        m.take_preempt_alsa_drop(true),
        "post-preemption Voice arrival before mix_period must not defeat Media ALSA DMA purge"
    );
    assert_eq!(m.media_declick_fade(), MediaDeclickFade::Idle);
    assert!(!m.voice.is_empty());

    // Immediate next mix_period emits 100% pure Voice chime PCM from frame 0 with zero Media fade!
    for step in 0..2u64 {
        let (had, _) = m.mix_period(&mut out, 1_020 + step * 10);
        assert!(had);
        assert!(
            out.iter().all(|&s| s == 5_000),
            "Voice period {step} must contain pure Voice PCM with zero Media fade bleed"
        );
    }

    // 2) Pre-existing Voice tail already present in `self.voice` BEFORE preemption engages must
    //    NOT arm ALSA DMA drop.
    let mut m_pre = MixerCore::new(false);
    let pre_media = stereo_tone(PREFILL_FRAMES + PERIOD_FRAMES * 2, 10_000, 10_000);
    m_pre.push_pcm(MixerLane::Media, &pre_media, 2_000);
    let (had_pre, _) = m_pre.mix_period(&mut out, 2_010);
    assert!(had_pre);
    m_pre.push_pcm(MixerLane::Voice, &chime, 2_012);
    let _ = m_pre.set_modes_preemption(true, 2_015);
    assert!(
        !m_pre.take_preempt_alsa_drop(true),
        "pre-existing Voice audio before preemption entry must refuse ALSA DMA drop"
    );
}
