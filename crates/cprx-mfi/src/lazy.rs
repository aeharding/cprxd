// SPDX-License-Identifier: GPL-3.0-or-later
//! Background-initialized, non-poisoning single-flight lazy recovery [`MfiProvider`].

use crate::{MfiChipInfo, MfiError, MfiProvider};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

/// Minimum interval between lazy recovery attempts after a startup/recovery failure.
/// Long enough that back-to-back calls within one failed handshake (`chip_info` + `sign_challenge`
/// or `certificate_der`) share the cached error without hammering the bus, yet short enough that a
/// CarPlay session connecting shortly after early-boot I2C recovery succeeds on the first try.
const DEFAULT_LAZY_RETRY_COOLDOWN: Duration = Duration::from_millis(500);

type LazyInitFn = dyn Fn() -> Result<Arc<dyn MfiProvider>, String> + Send + Sync;
type LazyDoneFn = dyn Fn(&Result<Arc<dyn MfiProvider>, String>) + Send + Sync;

/// Background-initialized MFi provider that hides the GPIO wake + I2C cert read off the
/// cold-boot critical path while transparently blocking callers only if MFi is needed before
/// initialization completes.
///
/// Once initialization succeeds, the provider is stored permanently in a lock-free `OnceLock`.
/// If startup fails transiently (e.g. early-boot `EAGAIN`), the provider fails loudly with
/// `Err(MfiError::Io(_))` on every method (`chip_info`, `certificate_der`, `sign_challenge`)
/// rather than returning empty/zeroed data, and performs single-flight cooldown-bounded lazy
/// re-initialization on subsequent calls until MFi succeeds.
pub struct LazyMfiProvider {
    ready: OnceLock<Arc<dyn MfiProvider>>,
    /// Serializes initialization attempts and caches `(failed_at, error_message)` for cooldown
    /// deduplication while `ready` is unset.
    last_failure: Mutex<Option<(Instant, String)>>,
    init_fn: Box<LazyInitFn>,
    on_done: Box<LazyDoneFn>,
    retry_cooldown: Duration,
}

impl LazyMfiProvider {
    pub fn spawn<FInit, FDone>(init_fn: FInit, on_done: FDone) -> Arc<Self>
    where
        FInit: Fn() -> Result<Arc<dyn MfiProvider>, String> + Send + Sync + 'static,
        FDone: Fn(&Result<Arc<dyn MfiProvider>, String>) + Send + Sync + 'static,
    {
        Self::spawn_with_cooldown(init_fn, on_done, DEFAULT_LAZY_RETRY_COOLDOWN)
    }

    pub(crate) fn spawn_with_cooldown<FInit, FDone>(
        init_fn: FInit,
        on_done: FDone,
        retry_cooldown: Duration,
    ) -> Arc<Self>
    where
        FInit: Fn() -> Result<Arc<dyn MfiProvider>, String> + Send + Sync + 'static,
        FDone: Fn(&Result<Arc<dyn MfiProvider>, String>) + Send + Sync + 'static,
    {
        let provider = Arc::new(Self {
            ready: OnceLock::new(),
            last_failure: Mutex::new(None),
            init_fn: Box::new(init_fn),
            on_done: Box::new(on_done),
            retry_cooldown,
        });

        let bg = Arc::clone(&provider);
        if let Err(e) = thread::Builder::new()
            .name("cprx-mfi-init".into())
            .spawn(move || {
                let _ = bg.ensure_ready();
            })
        {
            let err_msg = format!("spawn cprx-mfi-init failed: {e}");
            let res: Result<Arc<dyn MfiProvider>, String> = Err(err_msg);
            (provider.on_done)(&res);
        }

        provider
    }

    fn ensure_ready(&self) -> Result<&Arc<dyn MfiProvider>, MfiError> {
        if let Some(p) = self.ready.get() {
            return Ok(p);
        }

        let res = {
            let mut last_failure = self.last_failure.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(p) = self.ready.get() {
                return Ok(p);
            }
            if let Some((failed_at, ref msg)) = *last_failure
                && failed_at.elapsed() < self.retry_cooldown
            {
                return Err(MfiError::Io(msg.clone()));
            }
            let res = (self.init_fn)();
            match &res {
                Ok(p) => {
                    let _ = self.ready.set(Arc::clone(p));
                    *last_failure = None;
                }
                Err(msg) => {
                    *last_failure = Some((Instant::now(), msg.clone()));
                }
            }
            res
        };

        (self.on_done)(&res);

        match res {
            Ok(_) => self
                .ready
                .get()
                .ok_or_else(|| MfiError::Io("MFi provider unavailable after init".into())),
            Err(msg) => Err(MfiError::Io(msg)),
        }
    }
}

impl MfiProvider for LazyMfiProvider {
    fn chip_info(&self) -> Result<MfiChipInfo, MfiError> {
        self.ensure_ready()?.chip_info()
    }

    fn certificate_der(&self) -> Result<&[u8], MfiError> {
        self.ensure_ready()?.certificate_der()
    }

    fn sign_challenge(&self, challenge: &[u8]) -> Result<Vec<u8>, MfiError> {
        self.ensure_ready()?.sign_challenge(challenge)
    }
}
