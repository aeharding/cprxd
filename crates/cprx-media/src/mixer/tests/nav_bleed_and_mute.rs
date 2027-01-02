// SPDX-License-Identifier: GPL-3.0-or-later
//! Regression tests for OpenMZD/cprxd#14: head-unit `SetMediaMuted` smooth 20 ms ramp,
//! split and stereo muted/unmuted Nav pre-split + ALSA DMA drain gating, and zero Nav clipping.

use super::super::*;

fn stereo_tone(frames: usize, l: i16, r: i16) -> Vec<i16> {
    let mut buf = Vec::with_capacity(frames * 2);
    for _ in 0..frames {
        buf.push(l);
        buf.push(r);
    }
    buf
}

fn assert_alt_and_voice_untouched_while_muted(
    m: &mut MixerCore,
    out: &mut [i16; PERIOD_FRAMES * 2],
) {
    // AltPrompt plays at 100% full gain while Media is muted (drain all 8 periods cleanly).
    m.on_stream_opened(MixerLane::AltPrompt, 220);
    let nav = stereo_tone(ALT_PREFILL_FRAMES, 7_500, 7_500);
    m.push_pcm(MixerLane::AltPrompt, &nav, 220);
    m.on_stream_closed(MixerLane::AltPrompt, 225);
    for step in 0..8u64 {
        let (had_alt, _) = m.mix_period(out, 230 + step * 10);
        assert!(had_alt);
        assert!(out.iter().all(|&s| s == 7_500));
    }

    // Voice plays at 100% full gain while Media is muted.
    m.on_stream_opened(MixerLane::Voice, 320);
    let voice = stereo_tone(PERIOD_FRAMES, -5_000, 5_000);
    m.push_pcm(MixerLane::Voice, &voice, 320);
    let (had_v, _) = m.mix_period(out, 330);
    assert!(had_v);
    assert!(
        out.as_chunks::<2>()
            .0
            .iter()
            .all(|lr| *lr == [-5_000, 5_000])
    );
    m.on_stream_closed(MixerLane::Voice, 340);
}

#[test]
fn set_media_muted_20ms_ramp_leaves_alt_and_voice_untouched_and_persists_across_reset() {
    let mut m = MixerCore::new(false);
    let mut out = [0i16; PERIOD_FRAMES * 2];

    // 1) Idle mute settles immediately to 0.0 -> starting playback while muted leaks 0 frames!
    let _ = m.set_media_muted(true, 100);
    assert!(m.is_media_muted());
    assert_eq!(m.media_mute_gain(), 0.0);
    m.on_stream_opened(MixerLane::Media, 110);
    let media = stereo_tone(PREFILL_FRAMES + PERIOD_FRAMES * 30, 12_000, -8_000);
    m.push_pcm(MixerLane::Media, &media, 110);
    let before_frames = m.media_ring_frames();
    let (had_muted, _) = m.mix_period(&mut out, 120);
    assert!(had_muted, "muted Media must continue pacing in real time");
    assert!(
        out.iter().all(|&s| s == 0),
        "idle-settled mute must output exact silence from frame 0"
    );
    assert_eq!(m.media_ring_frames(), before_frames - PERIOD_FRAMES);

    // 2) Clean unmute recovery ramps 0.0 -> 0.5 -> 1.0 over exact 20 ms (960 frames).
    let _ = m.set_media_muted(false, 130);
    assert!(!m.is_media_muted());
    assert_eq!(m.media_mute_gain(), 0.0);
    let _ = m.mix_period(&mut out, 140);
    assert!((m.media_mute_gain() - 0.5).abs() < 0.002);
    assert!((out[(PERIOD_FRAMES - 1) * 2] - 6_000).abs() <= 15);
    assert!((out[(PERIOD_FRAMES - 1) * 2 + 1] + 4_000).abs() <= 15);
    let _ = m.mix_period(&mut out, 150);
    assert!((m.media_mute_gain() - 1.0).abs() < 0.001);
    assert_eq!(out[(PERIOD_FRAMES - 1) * 2], 12_000);
    assert_eq!(out[(PERIOD_FRAMES - 1) * 2 + 1], -8_000);

    // 3) Mid-playback mute ramps smoothly 1.0 -> 0.5 -> 0.0 over 20 ms, with monotonic decay.
    let _ = m.set_media_muted(true, 160);
    let _ = m.mix_period(&mut out, 170);
    let mut prev_l = 12_000i16;
    for lr in out.as_chunks::<2>().0 {
        assert!(lr[0] <= prev_l && lr[0] >= 0);
        prev_l = lr[0];
    }
    assert!((m.media_mute_gain() - 0.5).abs() < 0.002);

    // Mid-ramp reversal (unmute at 0.5) smoothly reverses 0.5 -> 1.0 without clicking!
    let _ = m.set_media_muted(false, 175);
    let _ = m.mix_period(&mut out, 180);
    assert!(out[0] > 6_000 && out[0] < 6_100);
    assert_eq!(out[(PERIOD_FRAMES - 1) * 2], 12_000);

    // Ramp all the way down to 0.0 again.
    let _ = m.set_media_muted(true, 190);
    let _ = m.mix_period(&mut out, 200);
    let _ = m.mix_period(&mut out, 210);
    assert_eq!(m.media_mute_gain(), 0.0);
    assert_eq!(out[(PERIOD_FRAMES - 1) * 2], 0);
    assert_eq!(out[(PERIOD_FRAMES - 1) * 2 + 1], 0);

    assert_alt_and_voice_untouched_while_muted(&mut m, &mut out);

    // 6) Session disconnect/reset preserves head-unit entertainment mute state!
    let _ = m.reset_session(300);
    assert!(m.is_media_muted());
    assert_eq!(m.media_mute_gain(), 0.0);
    assert_eq!(m.media_underrun_count(), 0);
}

#[test]
fn split_and_stereo_muted_nav_zero_bleed_and_clean_mid_prompt_unmute() {
    let mut out = [0i16; PERIOD_FRAMES * 2];
    let media = stereo_tone(PREFILL_FRAMES + PERIOD_FRAMES * 40, 10_000, 2_000);

    // 1) External-amp split (`nav_split=true`), muted for > 60 ms: AltAudioState(true) fires in 0 ms,
    //    alpha snaps to 1.0 click-free, and mid-prompt unmute enters strictly on Ch 1 Right!
    let mut split = MixerCore::new(true);
    split.on_stream_opened(MixerLane::Media, 100);
    split.push_pcm(MixerLane::Media, &media, 100);
    let _ = split.mix_period(&mut out, 110); // unmuted stereo enters DMA (clear at 170)
    let _ = split.set_media_muted(true, 115);
    let _ = split.mix_period(&mut out, 120); // mute ramp 1.0 -> 0.5 (clear at 180)
    let _ = split.mix_period(&mut out, 130); // mute ramp 0.5 -> 0.0 (clear at 190)
    assert_eq!(split.media_mute_gain(), 0.0);

    // 100 ms later (t = 230 > 190): DMA is clean -> Nav duck emits AltAudioState(true) in 0 ms!
    let _ = split.mix_period(&mut out, 220);
    assert!(out.iter().all(|&s| s == 0));
    let e_duck = split.on_duck_audio(-14.0, 500.0, 230);
    assert_eq!(e_duck.alt_audio_state, Some(true));
    assert_eq!(e_duck.alt_audio_wait_ms, 0);
    assert!((split.split_alpha() - 1.0).abs() < 0.001);

    // User unmutes mid-Nav-prompt on external-amp split: music smoothly enters Ch 1 Right at unity (6000),
    // while Ch 0 Left remains exact 0.000!
    let _ = split.set_media_muted(false, 240);
    let _ = split.mix_period(&mut out, 250);
    assert!(out.as_chunks::<2>().0.iter().all(|lr| lr[0] == 0));
    assert!((out[(PERIOD_FRAMES - 1) * 2 + 1] - 3_000).abs() <= 15);
    let _ = split.mix_period(&mut out, 260);
    assert!(out.as_chunks::<2>().0.iter().all(|lr| lr[0] == 0));
    assert!((out[(PERIOD_FRAMES - 1) * 2 + 1] - 6_000).abs() <= 15);

    // 2) External-amp split (`nav_split=true`), muted ONLY 10 ms before Nav duck: pre-mute DMA drain still
    //    gates AltAudioState(true) until the pre-mute frames finish draining at t=190!
    let mut split_race = MixerCore::new(true);
    split_race.on_stream_opened(MixerLane::Media, 100);
    split_race.push_pcm(MixerLane::Media, &media, 100);
    let _ = split_race.mix_period(&mut out, 110);
    let _ = split_race.set_media_muted(true, 115);
    let _ = split_race.mix_period(&mut out, 120);
    let _ = split_race.mix_period(&mut out, 130); // final fading Media at t=130 -> clear at 190
    let e_early = split_race.on_duck_audio(-14.0, 500.0, 140);
    assert_eq!(e_early.alt_audio_state, None);
    assert!((split_race.split_alpha() - 1.0).abs() < 0.001);
    assert_eq!(
        split_race.pre_split_phase(),
        PreSplitPhase::DrainingDma {
            ready_at_ms: 130 + NAV_PRE_SPLIT_DMA_DRAIN_MS,
        }
    );
    let (_, e_mid) = split_race.mix_period(&mut out, 180);
    assert_eq!(e_mid.alt_audio_state, None);
    let (_, e_ready) = split_race.mix_period(&mut out, 190);
    assert_eq!(e_ready.alt_audio_state, Some(true));
    assert_eq!(e_ready.alt_audio_wait_ms, 50);

    // 3) Standard stereo (`nav_split=false`), muted > 60 ms: zero muted-music bleed during entire Nav
    //    prompt, and mid-prompt unmute enters at the software-ducked -14 dB level!
    let mut stereo = MixerCore::new(false);
    stereo.on_stream_opened(MixerLane::Media, 100);
    stereo.push_pcm(MixerLane::Media, &media, 100);
    let _ = stereo.set_media_muted(true, 100);
    let _ = stereo.mix_period(&mut out, 110);
    let _ = stereo.mix_period(&mut out, 120); // final fading Media at t=120 -> clear at 180
    let e_nb = stereo.on_duck_audio(-14.0, 10.0, 200);
    assert_eq!(e_nb.alt_audio_state, Some(true));
    assert_eq!(e_nb.alt_audio_wait_ms, 0);
    stereo.on_stream_opened(MixerLane::AltPrompt, 200);
    let nav = stereo_tone(ALT_PREFILL_FRAMES, 4_000, 4_000);
    stereo.push_pcm(MixerLane::AltPrompt, &nav, 200);
    let _ = stereo.mix_period(&mut out, 210);
    assert!(
        out.iter().all(|&s| s == 4_000),
        "stereo muted Nav must output pure Nav with zero muted-music bleed"
    );
    // Mid-prompt unmute on stereo ramps Media smoothly to -14 dB (~1995 L, ~399 R) + 4000 Nav:
    let _ = stereo.set_media_muted(false, 220);
    let _ = stereo.mix_period(&mut out, 230);
    let _ = stereo.mix_period(&mut out, 240);
    assert!((out[(PERIOD_FRAMES - 1) * 2] - (4_000 + 1_995)).abs() <= 35);
    assert!((out[(PERIOD_FRAMES - 1) * 2 + 1] - (4_000 + 399)).abs() <= 25);

    // 4) Standard stereo (`nav_split=false`), muted ONLY 10 ms before Nav: gates during pre-mute DMA
    //    drain, and immediately releases AltAudioState(true) if user unmutes mid-wait!
    let mut nb_race = MixerCore::new(false);
    nb_race.on_stream_opened(MixerLane::Media, 100);
    nb_race.push_pcm(MixerLane::Media, &media, 100);
    let _ = nb_race.set_media_muted(true, 100);
    let _ = nb_race.mix_period(&mut out, 110);
    let _ = nb_race.mix_period(&mut out, 120); // clear at 180
    let e_nb_early = nb_race.on_duck_audio(-14.0, 10.0, 130);
    assert_eq!(e_nb_early.alt_audio_state, None);
    assert_eq!(
        nb_race.pre_split_phase(),
        PreSplitPhase::DrainingDma {
            ready_at_ms: 120 + NAV_PRE_SPLIT_DMA_DRAIN_MS,
        }
    );
    let e_nb_unmute = nb_race.set_media_muted(false, 140);
    assert_eq!(e_nb_unmute.alt_audio_state, Some(true));
    assert_eq!(
        e_nb_unmute.alt_audio_wait_ms, 10,
        "mid-drain unmute must preserve elapsed gating wait_ms"
    );
}

fn assert_alt_dma_tail_drains_then_returns_to_stereo(
    m: &mut MixerCore,
    out: &mut [i16; PERIOD_FRAMES * 2],
    tail_start_ms: u64,
) {
    for step in 1..=6u64 {
        let t = tail_start_ms + step * 10;
        let (_, ed) = m.mix_period(out, t);
        if step < 6 {
            assert_eq!(ed.alt_audio_state, None);
            assert!(m.effective_alt());
            assert!(out.as_chunks::<2>().0.iter().all(|lr| lr[0] == 0));
        } else {
            assert_eq!(ed.alt_audio_state, Some(false));
            assert!(!m.effective_alt());
        }
    }
    let _ = m.mix_period(out, tail_start_ms + 70);
    let _ = m.mix_period(out, tail_start_ms + 80);
    assert!(m.split_alpha() <= 0.001);
    assert!((out[(PERIOD_FRAMES - 1) * 2] - 10_000).abs() <= 10);
    assert!((out[(PERIOD_FRAMES - 1) * 2 + 1] - 2_000).abs() <= 10);
}

#[test]
fn presplit_holds_simultaneous_alt_prompt_behind_ramp_with_zero_voice_clipping() {
    let mut m = MixerCore::new(true);
    let mut out = [0i16; PERIOD_FRAMES * 2];

    // Unmuted Media actively draining into DMA.
    m.on_stream_opened(MixerLane::Media, 100);
    let media = stereo_tone(PREFILL_FRAMES + PERIOD_FRAMES * 30, 10_000, 2_000);
    m.push_pcm(MixerLane::Media, &media, 100);
    let _ = m.mix_period(&mut out, 110);

    // Worst-case simultaneous burst: AltPrompt hits full 80 ms prefill at t=115 with NO prior duck!
    m.on_stream_opened(MixerLane::AltPrompt, 115);
    let nav_frames = ALT_PREFILL_FRAMES;
    let nav: Vec<i16> = (0..nav_frames)
        .flat_map(|i| {
            let s = 3_000 + (i as i16);
            [s, s]
        })
        .collect();
    let e_push = m.push_pcm(MixerLane::AltPrompt, &nav, 115);
    assert_eq!(e_push.alt_audio_state, None);
    assert!(m.nav_split_active());

    // Periods 1 & 2 (t=120, 130): alpha ramps 0 -> 1 while AltPrompt stays buffered (0 mixed!).
    let _ = m.mix_period(&mut out, 120);
    assert_eq!(m.alt.len_frames(), nav_frames);
    let (_, e_ramp) = m.mix_period(&mut out, 130);
    assert_eq!(e_ramp.alt_audio_state, None);
    assert_eq!(m.alt.len_frames(), nav_frames);
    assert!((m.split_alpha() - 1.0).abs() < 0.001);

    // Periods 3..10 (t=140..210, spanning DrainingDma + post-edge): all 8 AltPrompt periods pop
    // cleanly on pure Ch 0 Left with unity mono Media (6000) on Ch 1 Right!
    let mut emitted_nav_l = Vec::new();
    let mut alt_fired_at = None;
    let mut alt_cleared_at = None;
    m.on_stream_closed(MixerLane::AltPrompt, 135);
    for step in 1..=8u64 {
        let t = 130 + step * 10;
        let (_, ed) = m.mix_period(&mut out, t);
        if ed.alt_audio_state == Some(true) {
            alt_fired_at = Some(t);
        }
        if ed.alt_audio_state == Some(false) {
            alt_cleared_at = Some(t);
        }
        for lr in out.as_chunks::<2>().0 {
            emitted_nav_l.push(lr[0]);
            assert!((lr[1] - 6_000).abs() <= 10);
        }
    }
    assert_eq!(alt_fired_at, Some(130 + NAV_PRE_SPLIT_DMA_DRAIN_MS));
    assert_eq!(
        alt_cleared_at, None,
        "AltAudioState must stay active while final AltPrompt frames drain out of ALSA DMA"
    );
    assert_eq!(
        emitted_nav_l.len(),
        nav_frames,
        "every single AltPrompt frame must emit with 0 ms clipping"
    );
    assert_eq!(emitted_nav_l[0], 3_000);
    assert_eq!(
        *emitted_nav_l.last().unwrap(),
        3_000 + (nav_frames as i16) - 1
    );
    assert_eq!(m.alt_underrun_count(), 0);
    assert_alt_dma_tail_drains_then_returns_to_stereo(&mut m, &mut out, 210);
}

fn verify_short_chime_without_duck_survives_dma_drain(chime_ms: u64, dma_drain_ms: u64) {
    let mut m = MixerCore::new(true);
    m.set_dma_drain_ms(dma_drain_ms);
    let mut out = [0i16; PERIOD_FRAMES * 2];

    // Active unmuted stereo Media draining into ALSA DMA.
    m.on_stream_opened(MixerLane::Media, 100);
    let media = stereo_tone(PREFILL_FRAMES + PERIOD_FRAMES * 40, 10_000, 2_000);
    m.push_pcm(MixerLane::Media, &media, 100);
    let _ = m.mix_period(&mut out, 110);

    // Short AltPrompt chime opens, pushes `chime_ms`, and closes immediately (NO duckAudio!).
    let chime_periods = (chime_ms / 10) as usize;
    let chime = stereo_tone(chime_periods * PERIOD_FRAMES, 6_500, 6_500);
    m.on_stream_opened(MixerLane::AltPrompt, 115);
    let e_push = m.push_pcm(MixerLane::AltPrompt, &chime, 115);
    let e_close = m.on_stream_closed(MixerLane::AltPrompt, 115);
    assert_eq!(e_push.alt_audio_state, None);
    assert_eq!(e_close.alt_audio_state, None);
    assert!(m.nav_split_active());

    // Periods 1 & 2 (t=120, 130): 20 ms pre-split ramp holds chime safely in self.alt.
    let _ = m.mix_period(&mut out, 120);
    let (_, e_ramp) = m.mix_period(&mut out, 130);
    assert_eq!(e_ramp.alt_audio_state, None);
    assert_eq!(m.alt.len_frames(), chime_periods * PERIOD_FRAMES);
    assert_eq!(
        m.pre_split_phase(),
        PreSplitPhase::DrainingDma {
            ready_at_ms: 130 + dma_drain_ms,
        }
    );

    // Advance until chime pops into DMA, pre-split Media finishes draining (t = 130 + dma_drain_ms),
    // and chime finishes draining out of DMA (t = 130 + chime_ms + dma_drain_ms).
    let expected_on = 130 + dma_drain_ms;
    let expected_off = 130 + chime_ms + dma_drain_ms;
    let mut alt_on_at = None;
    let mut alt_off_at = None;
    let mut emitted_chime_frames = 0usize;
    let total_steps = ((chime_ms + dma_drain_ms) / 10) + 2;
    for step in 1..=total_steps {
        let t = 130 + step * 10;
        let (_, ed) = m.mix_period(&mut out, t);
        if ed.alt_audio_state == Some(true) {
            assert_eq!(alt_on_at, None, "duplicate AltAudioState(true)");
            alt_on_at = Some(t);
        }
        if ed.alt_audio_state == Some(false) {
            assert_eq!(alt_off_at, None, "duplicate AltAudioState(false)");
            alt_off_at = Some(t);
        }
        if t <= 130 + chime_ms {
            emitted_chime_frames += out
                .as_chunks::<2>()
                .0
                .iter()
                .filter(|lr| lr[0] == 6_500)
                .count();
        } else if t < expected_off {
            assert!(
                out.as_chunks::<2>().0.iter().all(|lr| lr[0] == 0),
                "Ch 0 Left must stay silent while chime drains out of DMA at t={t}"
            );
        }
        if t < expected_off {
            assert!(
                (m.split_alpha() - 1.0).abs() < 0.001,
                "split_alpha dropped prematurely at t={t} before chime exited DMA at {expected_off}"
            );
        }
    }

    assert_eq!(
        alt_on_at,
        Some(expected_on),
        "chime_ms={chime_ms} dma={dma_drain_ms}: AltAudioState(true) must fire right when pre-split Media exits DMA"
    );
    assert_eq!(
        alt_off_at,
        Some(expected_off),
        "chime_ms={chime_ms} dma={dma_drain_ms}: AltAudioState(false) must wait until final chime frame exits DMA"
    );
    assert_eq!(
        expected_off - expected_on,
        chime_ms,
        "AltAudioState(true) window must match exact chime duration"
    );
    assert_eq!(emitted_chime_frames, chime_periods * PERIOD_FRAMES);
    assert_eq!(m.alt_underrun_count(), 0);
}

#[test]
fn short_alt_prompt_chimes_without_duck_audio_never_abort_draining_dma() {
    // 20 ms and 60 ms chimes on nominal 60 ms DMA (chime <= dma_drain_ms),
    // plus 80 ms full-prefill prompt on oversized 100 ms fallback DMA!
    verify_short_chime_without_duck_survives_dma_drain(20, NAV_PRE_SPLIT_DMA_DRAIN_MS);
    verify_short_chime_without_duck_survives_dma_drain(60, NAV_PRE_SPLIT_DMA_DRAIN_MS);
    verify_short_chime_without_duck_survives_dma_drain(80, MAX_NAV_PRE_SPLIT_DMA_DRAIN_MS);

    // Preemption and explicit DMA clear drop an active AltPrompt DMA tail immediately.
    let mut m = MixerCore::new(true);
    let mut out = [0i16; PERIOD_FRAMES * 2];
    m.on_stream_opened(MixerLane::AltPrompt, 100);
    m.push_pcm(
        MixerLane::AltPrompt,
        &stereo_tone(PERIOD_FRAMES * 2, 5_000, 5_000),
        100,
    );
    m.on_stream_closed(MixerLane::AltPrompt, 105);
    let _ = m.mix_period(&mut out, 110);
    let _ = m.mix_period(&mut out, 120); // software ring now empty, DMA tail active until 180
    assert!(m.effective_alt());
    assert_eq!(
        m.next_idle_wait(130),
        Some(Duration::from_millis(NAV_PRE_SPLIT_DMA_DRAIN_MS - 10))
    );
    let e_preempt = m.set_modes_preemption(true, 130);
    assert_eq!(e_preempt.alt_audio_state, Some(false));
    // Clearing preemption 10 ms later must NOT resurrect the preempted empty-ring chime tail!
    let e_unpreempt = m.set_modes_preemption(false, 140);
    assert_eq!(e_unpreempt.alt_audio_state, None);
    assert!(!m.effective_alt());
}
