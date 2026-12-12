//! Revision-scoped connection tracking and dial cancellation.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use tokio::sync::{watch, Notify};

/// Synchronous cancellation/close hook registered with [`ConnectionRegistry`] or
/// `ServiceConnections`.
pub trait FlowCloser: Send + Sync {
    /// Closes or cancels the tracked flow handle.
    fn close(&self);
}

struct WatchCloser(watch::Sender<bool>);

impl FlowCloser for WatchCloser {
    fn close(&self) {
        let _ = self.0.send(true);
    }
}

/// Barrier signaled once an in-progress `revoke`, `expire`, or `close` finishes closing
/// all retired flow handles.
struct RetireBarrier {
    done: Mutex<bool>,
    cv: Condvar,
    notify: Notify,
}

impl RetireBarrier {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            done: Mutex::new(false),
            cv: Condvar::new(),
            notify: Notify::new(),
        })
    }

    fn signal(&self) {
        let mut guard = self
            .done
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = true;
        self.cv.notify_all();
        self.notify.notify_waiters();
    }

    fn wait(&self) {
        let mut guard = self
            .done
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while !*guard {
            guard = self
                .cv
                .wait(guard)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
    }

    async fn wait_async(&self) {
        loop {
            let notified = self.notify.notified();
            {
                let guard = self
                    .done
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if *guard {
                    return;
                }
            }
            notified.await;
        }
    }
}

struct BarrierGuard(Arc<RetireBarrier>);

impl Drop for BarrierGuard {
    fn drop(&mut self) {
        self.0.signal();
    }
}

struct RegistryState {
    items: HashMap<u64, Arc<dyn FlowCloser>>,
    revision: u64,
    revoked_tx: watch::Sender<bool>,
    retiring: Option<Arc<RetireBarrier>>,
    blocked: bool,
    closed: bool,
}

/// Tracks live flows so a policy revision change, lease expiry, or shutdown cancels
/// in-flight dials and closes active streams immediately.
pub struct ConnectionRegistry {
    next_id: AtomicU64,
    state: Arc<Mutex<RegistryState>>,
}

impl Default for ConnectionRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for ConnectionRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        f.debug_struct("ConnectionRegistry")
            .field("revision", &guard.revision)
            .field("active_count", &guard.items.len())
            .field("blocked", &guard.blocked)
            .field("closed", &guard.closed)
            .finish_non_exhaustive()
    }
}

impl ConnectionRegistry {
    /// Creates an empty [`ConnectionRegistry`] at revision `0`.
    #[must_use]
    pub fn new() -> Self {
        let (revoked_tx, _) = watch::channel(false);
        Self {
            next_id: AtomicU64::new(0),
            state: Arc::new(Mutex::new(RegistryState {
                items: HashMap::new(),
                revision: 0,
                revoked_tx,
                retiring: None,
                blocked: false,
                closed: false,
            })),
        }
    }

    /// Advances the tracked revision, cancels dials started under older revisions, and
    /// closes every registered flow handle.
    ///
    /// When another caller already advanced to `>= revision` (or the registry is closed),
    /// waits for any in-progress retirement to finish closing prior streams before returning.
    pub fn revoke(&self, revision: u64) {
        let (items, prev, guard_barrier) = {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if state.closed || revision <= state.revision {
                let wait = state.retiring.clone();
                drop(state);
                if let Some(barrier) = wait {
                    barrier.wait();
                }
                return;
            }
            let _ = state.revoked_tx.send(true);
            let (new_tx, _) = watch::channel(false);
            state.revoked_tx = new_tx;
            let items = std::mem::take(&mut state.items);
            state.revision = revision;
            state.blocked = false;
            let barrier = RetireBarrier::new();
            let prev = state.retiring.replace(barrier.clone());
            (items, prev, BarrierGuard(barrier))
        };

        if let Some(prev_barrier) = prev {
            prev_barrier.wait();
        }
        for closer in items.into_values() {
            closer.close();
        }
        drop(guard_barrier);
    }

    /// Async variant of [`Self::revoke`] that awaits any in-progress retirement barrier
    /// using [`tokio::sync::Notify`] instead of blocking a Tokio worker thread on a
    /// [`std::sync::Condvar`].
    pub async fn revoke_async(&self, revision: u64) {
        enum RevokeAction {
            WaitExisting(Option<Arc<RetireBarrier>>),
            Retire {
                items: HashMap<u64, Arc<dyn FlowCloser>>,
                prev: Option<Arc<RetireBarrier>>,
                guard_barrier: BarrierGuard,
            },
        }

        let action = {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if state.closed || revision <= state.revision {
                RevokeAction::WaitExisting(state.retiring.clone())
            } else {
                let _ = state.revoked_tx.send(true);
                let (new_tx, _) = watch::channel(false);
                state.revoked_tx = new_tx;
                let items = std::mem::take(&mut state.items);
                state.revision = revision;
                state.blocked = false;
                let barrier = RetireBarrier::new();
                let prev = state.retiring.replace(barrier.clone());
                RevokeAction::Retire {
                    items,
                    prev,
                    guard_barrier: BarrierGuard(barrier),
                }
            }
        };

        match action {
            RevokeAction::WaitExisting(wait) => {
                if let Some(barrier) = wait {
                    barrier.wait_async().await;
                }
            }
            RevokeAction::Retire {
                items,
                prev,
                guard_barrier,
            } => {
                // Run retirement in a detached task so cancelling the caller's future while
                // awaiting `prev_barrier` never drops `items` unclosed or signals `guard_barrier`
                // prematurely before all flows are closed.
                let retire_task = tokio::spawn(async move {
                    if let Some(prev_barrier) = prev {
                        prev_barrier.wait_async().await;
                    }
                    for closer in items.into_values() {
                        closer.close();
                    }
                    drop(guard_barrier);
                });
                let _ = retire_task.await;
            }
        }
    }

    /// Retires `revision` without allowing late dials to register. Only a strictly newer
    /// policy revision (`revoke(rev > revision)`) can reopen admission.
    pub fn expire(&self, revision: u64) {
        let (items, prev, guard_barrier) = {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if revision != state.revision {
                return;
            }
            state.blocked = true;
            let _ = state.revoked_tx.send(true);
            let items = std::mem::take(&mut state.items);
            let barrier = RetireBarrier::new();
            let prev = state.retiring.replace(barrier.clone());
            (items, prev, BarrierGuard(barrier))
        };

        if let Some(prev_barrier) = prev {
            prev_barrier.wait();
        }
        for closer in items.into_values() {
            closer.close();
        }
        drop(guard_barrier);
    }

    /// Permanently retires all tracked flows and dial contexts so no later policy revision
    /// can reopen admission.
    pub fn close(&self) {
        let (items, prev, guard_barrier) = {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state.closed = true;
            state.blocked = true;
            let _ = state.revoked_tx.send(true);
            let items = std::mem::take(&mut state.items);
            let barrier = RetireBarrier::new();
            let prev = state.retiring.replace(barrier.clone());
            (items, prev, BarrierGuard(barrier))
        };

        if let Some(prev_barrier) = prev {
            prev_barrier.wait();
        }
        for closer in items.into_values() {
            closer.close();
        }
        drop(guard_barrier);
    }

    /// Retires all currently registered flows without changing the active policy revision
    /// or blocking subsequent admissions (used when SCB state activates under `AllowAll`).
    pub fn retire_all(&self) {
        let items = {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let _ = state.revoked_tx.send(true);
            let (new_tx, _) = watch::channel(false);
            state.revoked_tx = new_tx;
            std::mem::take(&mut state.items)
        };
        for closer in items.into_values() {
            closer.close();
        }
    }

    /// Derives a [`DialContext`] for `revision` that cancels as soon as a newer revision
    /// is revoked, the current revision expires, or the registry closes.
    #[must_use]
    pub fn dial_context(&self, revision: u64) -> DialContext {
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.closed || state.blocked || revision != state.revision {
            let (_tx, rx) = watch::channel(true);
            return DialContext { rx };
        }
        DialContext {
            rx: state.revoked_tx.subscribe(),
        }
    }

    /// Registers a [`FlowCloser`] only while `revision` is still current and unblocked.
    ///
    /// Returns `None` if the revision was already revoked, expired, or closed.
    #[must_use]
    pub fn add_for_revision(
        &self,
        revision: u64,
        closer: Arc<dyn FlowCloser>,
    ) -> Option<ConnRegistration> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.closed || state.blocked || revision != state.revision {
            return None;
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed) + 1;
        state.items.insert(id, closer);
        Some(ConnRegistration {
            id,
            state: Arc::clone(&self.state),
        })
    }

    /// Registers an async cancellation watch channel for `revision`.
    ///
    /// Returns `None` if the revision was already revoked, expired, or closed.
    #[must_use]
    pub fn add_cancel_for_revision(
        &self,
        revision: u64,
    ) -> Option<(watch::Receiver<bool>, ConnRegistration)> {
        let (tx, rx) = watch::channel(false);
        let reg = self.add_for_revision(revision, Arc::new(WatchCloser(tx)))?;
        Some((rx, reg))
    }
}

/// Cancellation token bound to a specific policy revision in [`ConnectionRegistry`].
#[derive(Clone, Debug)]
pub struct DialContext {
    rx: watch::Receiver<bool>,
}

impl DialContext {
    /// Reports whether this dial context has already been cancelled.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        *self.rx.borrow()
    }

    /// Resolves when this dial context is cancelled (or immediately if already cancelled).
    pub async fn cancelled(&mut self) {
        if *self.rx.borrow_and_update() {
            return;
        }
        while self.rx.changed().await.is_ok() {
            if *self.rx.borrow_and_update() {
                return;
            }
        }
    }
}

/// RAII handle that unregisters a flow from [`ConnectionRegistry`] on drop.
pub struct ConnRegistration {
    id: u64,
    state: Arc<Mutex<RegistryState>>,
}

impl Drop for ConnRegistration {
    fn drop(&mut self) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.items.remove(&self.id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct BlockingCloser {
        started: Arc<(Mutex<bool>, Condvar)>,
        release: Arc<(Mutex<bool>, Condvar)>,
    }

    impl FlowCloser for BlockingCloser {
        fn close(&self) {
            {
                let mut g = self.started.0.lock().unwrap();
                *g = true;
                self.started.1.notify_all();
            }
            let mut g = self.release.0.lock().unwrap();
            while !*g {
                g = self.release.1.wait(g).unwrap();
            }
        }
    }

    #[test]
    fn same_revision_revoke_waits_for_in_progress_close() {
        let reg = Arc::new(ConnectionRegistry::new());
        reg.revoke(1);

        let started = Arc::new((Mutex::new(false), Condvar::new()));
        let release = Arc::new((Mutex::new(false), Condvar::new()));
        let closer = Arc::new(BlockingCloser {
            started: Arc::clone(&started),
            release: Arc::clone(&release),
        });
        let _guard = reg.add_for_revision(1, closer).unwrap();

        let reg1 = Arc::clone(&reg);
        let t1 = std::thread::spawn(move || reg1.revoke(2));

        {
            let mut g = started.0.lock().unwrap();
            while !*g {
                g = started.1.wait(g).unwrap();
            }
        }

        let reg2 = Arc::clone(&reg);
        let done2 = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let done2_flag = Arc::clone(&done2);
        let t2 = std::thread::spawn(move || {
            reg2.revoke(2);
            done2_flag.store(true, Ordering::SeqCst);
        });

        std::thread::sleep(std::time::Duration::from_millis(40));
        assert!(!done2.load(Ordering::SeqCst));

        {
            let mut g = release.0.lock().unwrap();
            *g = true;
            release.1.notify_all();
        }
        t1.join().unwrap();
        t2.join().unwrap();
        assert!(done2.load(Ordering::SeqCst));
        assert!(reg.add_cancel_for_revision(1).is_none());
    }

    #[tokio::test]
    async fn revoke_async_waits_for_in_progress_close_without_blocking() {
        let reg = Arc::new(ConnectionRegistry::new());
        reg.revoke(1);

        let started = Arc::new((Mutex::new(false), Condvar::new()));
        let release = Arc::new((Mutex::new(false), Condvar::new()));
        let closer = Arc::new(BlockingCloser {
            started: Arc::clone(&started),
            release: Arc::clone(&release),
        });
        let _guard = reg.add_for_revision(1, closer).unwrap();

        let reg1 = Arc::clone(&reg);
        let t1 = std::thread::spawn(move || reg1.revoke(2));

        {
            let mut g = started.0.lock().unwrap();
            while !*g {
                g = started.1.wait(g).unwrap();
            }
        }

        let reg2 = Arc::clone(&reg);
        let done2 = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let done2_flag = Arc::clone(&done2);
        let task2 = tokio::spawn(async move {
            reg2.revoke_async(2).await;
            done2_flag.store(true, Ordering::SeqCst);
        });

        tokio::time::sleep(std::time::Duration::from_millis(40)).await;
        assert!(!done2.load(Ordering::SeqCst));

        {
            let mut g = release.0.lock().unwrap();
            *g = true;
            release.1.notify_all();
        }
        t1.join().unwrap();
        task2.await.unwrap();
        assert!(done2.load(Ordering::SeqCst));
        assert!(reg.add_cancel_for_revision(1).is_none());
    }
}
