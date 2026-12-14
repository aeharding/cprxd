// SPDX-License-Identifier: GPL-3.0-or-later
//! Per-source normalized phone-time observation cache (signals, not decisions).

use crate::ipc::{ContinuityEvent, PhoneTimeSample, TimeObservationSource};
use std::collections::BTreeMap;

/// Tracks each protocol transport independently, replays active observations to newly accepted
/// `control.sock` clients in deterministic order, and emits `valid: false` on teardown.
#[derive(Default)]
pub(super) struct PhoneTimeTracker {
    latest: BTreeMap<TimeObservationSource, PhoneTimeSample>,
}

impl PhoneTimeTracker {
    #[allow(dead_code)]
    pub(super) fn record(&mut self, sample: PhoneTimeSample) -> ContinuityEvent {
        self.latest.insert(sample.source, sample);
        sample.to_event()
    }

    pub(super) fn replay_events(&self) -> Vec<ContinuityEvent> {
        self.latest
            .values()
            .copied()
            .map(PhoneTimeSample::to_event)
            .collect()
    }

    #[allow(dead_code)]
    pub(super) fn invalidate_source(
        &mut self,
        source: TimeObservationSource,
        observed_mono_ms: u64,
    ) -> Option<ContinuityEvent> {
        self.latest
            .remove(&source)
            .map(|_| ContinuityEvent::time_observation_invalid(source, observed_mono_ms))
    }

    pub(super) fn invalidate_all(&mut self, observed_mono_ms: u64) -> Vec<ContinuityEvent> {
        let active_sources: Vec<TimeObservationSource> = self.latest.keys().copied().collect();
        self.latest.clear();
        active_sources
            .into_iter()
            .map(|source| ContinuityEvent::time_observation_invalid(source, observed_mono_ms))
            .collect()
    }
}
