// SPDX-License-Identifier: GPL-3.0-or-later
//! Thread-safe outbound Continuity event queue backed by a pollable wakeup notifier.

use crate::ipc::ContinuityEvent;
use cprx_os::wake::WakeNotifier;
use std::collections::VecDeque;
use std::io;
use std::sync::{Arc, Mutex};

/// Thread-safe outbound Continuity event queue flushed by the event-driven Control IPC thread.
#[derive(Clone)]
pub struct ContinuityOutbox {
    queue: Arc<Mutex<VecDeque<ContinuityEvent>>>,
    wake: Arc<WakeNotifier>,
}

impl ContinuityOutbox {
    pub fn new() -> io::Result<Self> {
        Ok(Self {
            queue: Arc::new(Mutex::new(VecDeque::new())),
            wake: Arc::new(WakeNotifier::new()?),
        })
    }

    pub fn push(&self, evt: ContinuityEvent) {
        if let Ok(mut q) = self.queue.lock() {
            if q.len() >= 128 {
                q.pop_front();
            }
            q.push_back(evt);
        }
        self.wake.signal();
    }

    pub fn drain_all(&self) -> Vec<ContinuityEvent> {
        self.queue
            .lock()
            .map(|mut q| q.drain(..).collect())
            .unwrap_or_default()
    }

    pub fn is_empty(&self) -> bool {
        self.queue.lock().map(|q| q.is_empty()).unwrap_or(true)
    }

    pub fn wake_notifier(&self) -> Arc<WakeNotifier> {
        Arc::clone(&self.wake)
    }

    pub fn signal_wake(&self) {
        self.wake.signal();
    }
}
