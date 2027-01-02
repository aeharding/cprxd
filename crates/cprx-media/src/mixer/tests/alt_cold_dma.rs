// SPDX-License-Identifier: GPL-3.0-or-later
//! Deterministic `MixerCore` regression tests for cold ALSA DMA silence priming on `AltPrompt`
//! (OpenMZD/cprxd#8), `Voice` 0 ms instant-attack bypass, and `AltFlushGuard`.

use super::super::*;

fn push_n(m: &mut MixerCore, pkt: &[i16], t0: u64, n: u64) {
    for i in 0..n {
        m.push_pcm(MixerLane::AltPrompt, pkt, t0 + i * 20);
    }
}

fn mix_n(
    m: &mut MixerCore,
    out: &mut [i16; PERIOD_FRAMES * 2],
    t0: u64,
    step: u64,
    n: u64,
) -> usize {
    (0..n)
        .filter(|&i| m.mix_period(out, t0 + i * step).0)
        .count()
}

fn steady_alt(m: &mut MixerCore, out: &mut [i16; PERIOD_FRAMES * 2], pkt: &[i16], t0: u64, n: u64) {
    for i in 0..n {
        let t = t0 + i * 20;
        m.push_pcm(MixerLane::AltPrompt, pkt, t);
        assert!(m.alt.len_frames() < ALT_PREFILL_FRAMES);
        assert_eq!(mix_n(m, out, t, 10, 2), 2);
    }
}

#[test]
fn cold_dma_suction_prime_gate_and_voice_instant_attack_bypass() {
    // 1) Without cold-DMA prime: 7 instant pops drain 70/80 ms -> 25 ms jitter hits alt_underruns = 1,
    //    then stays 1 once re-primed on a warm 10 ms-paced sink.
    let mut m = MixerCore::new(false);
    let mut out = [0i16; PERIOD_FRAMES * 2];
    let pkt = vec![6_000i16; PERIOD_FRAMES * 4];
    m.on_stream_opened(MixerLane::AltPrompt, 1_000);
    push_n(&mut m, &pkt, 1_000, 4);
    assert!(m.has_drainable_audio());
    assert!(m.should_prime_cold_dma(1_060));
    assert_eq!(mix_n(&mut m, &mut out, 1_060, 0, 7), 7);
    assert_eq!(m.alt.len_frames(), PERIOD_FRAMES);
    assert!(m.mix_period(&mut out, 1_070).0 && !m.mix_period(&mut out, 1_080).0);
    assert_eq!(m.alt_underrun_count(), 1);
    push_n(&mut m, &pkt, 1_105, 4);
    assert!(m.has_drainable_audio());
    assert_eq!(mix_n(&mut m, &mut out, 1_165, 10, 6), 6);
    assert_eq!(m.alt_underrun_count(), 1);

    // 2) Voice bypasses cold-DMA silence priming for 0 ms instant attack.
    let mut vm = MixerCore::new(false);
    vm.on_stream_opened(MixerLane::Voice, 1_000);
    vm.push_pcm(MixerLane::Voice, &vec![5_000i16; PERIOD_FRAMES * 4], 1_000);
    assert!(vm.has_drainable_audio());
    assert!(!vm.should_prime_cold_dma(1_000));
}

#[test]
fn alt_flush_guard_late_packet_concurrent_open_reopen_and_steady_rearm() {
    let mut m = MixerCore::new(false);
    let mut out = [0i16; PERIOD_FRAMES * 2];
    let pkt = vec![4_500i16; PERIOD_FRAMES * 4];

    // 1) Late packet (< 80 ms) during short-chime auto-flush: 0 underruns.
    m.on_stream_opened(MixerLane::AltPrompt, 1_000);
    m.push_pcm(MixerLane::AltPrompt, &pkt, 1_000);
    assert!(m.mix_period(&mut out, 1_080).0);
    m.push_pcm(MixerLane::AltPrompt, &pkt, 1_085);
    mix_n(&mut m, &mut out, 1_090, 10, 4);
    assert_eq!(m.alt_underrun_count(), 0);
    m.on_stream_closed(MixerLane::AltPrompt, 1_150);

    // 2) Concurrent 1 -> 2 AltPrompt open preserves active short-chime flush guard.
    m.on_stream_opened(MixerLane::AltPrompt, 1_500);
    m.push_pcm(MixerLane::AltPrompt, &pkt, 1_500);
    assert!(m.mix_period(&mut out, 1_580).0);
    m.on_stream_opened(MixerLane::AltPrompt, 1_585);
    mix_n(&mut m, &mut out, 1_590, 10, 3);
    assert_eq!(m.alt_underrun_count(), 0);
    m.on_stream_closed(MixerLane::AltPrompt, 1_630);
    m.on_stream_closed(MixerLane::AltPrompt, 1_630);

    // 3) Back-to-back 0 -> 1 reopen over draining tail: 0 spurious underruns, then real starvation = 1.
    m.on_stream_opened(MixerLane::AltPrompt, 2_000);
    push_n(&mut m, &pkt, 2_000, 4);
    assert_eq!(mix_n(&mut m, &mut out, 2_060, 10, 4), 4);
    m.on_stream_closed(MixerLane::AltPrompt, 2_100);
    assert!(m.mix_period(&mut out, 2_110).0);
    m.on_stream_opened(MixerLane::AltPrompt, 2_115);
    mix_n(&mut m, &mut out, 2_120, 10, 4);
    assert_eq!(m.alt_underrun_count(), 0);
    push_n(&mut m, &pkt, 2_200, 4);
    mix_n(&mut m, &mut out, 2_260, 10, 9);
    assert_eq!(m.alt_underrun_count(), 1);
    m.on_stream_closed(MixerLane::AltPrompt, 2_360);

    // 4) Steady 1:1 streams after short-chime flush AND after 0 -> 1 reopen both stay below
    //    80 ms yet clear AltFlushGuard via cumulative pushed frames.
    m.on_stream_opened(MixerLane::AltPrompt, 3_000);
    m.push_pcm(MixerLane::AltPrompt, &pkt, 3_000);
    assert!(m.mix_period(&mut out, 3_080).0);
    steady_alt(&mut m, &mut out, &pkt, 3_090, 3);
    mix_n(&mut m, &mut out, 3_160, 10, 3);
    assert_eq!(m.alt_underrun_count(), 2);
    m.on_stream_closed(MixerLane::AltPrompt, 3_200);

    m.on_stream_opened(MixerLane::AltPrompt, 4_000);
    push_n(&mut m, &pkt, 4_000, 4);
    mix_n(&mut m, &mut out, 4_060, 10, 5);
    m.on_stream_closed(MixerLane::AltPrompt, 4_110);
    m.on_stream_opened(MixerLane::AltPrompt, 4_115);
    steady_alt(&mut m, &mut out, &pkt, 4_120, 4);
    mix_n(&mut m, &mut out, 4_210, 10, 5);
    assert_eq!(m.alt_underrun_count(), 3);
}
