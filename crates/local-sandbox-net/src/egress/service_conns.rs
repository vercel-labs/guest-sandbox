//! Per-service connection tracking and hybrid SCB grant connection retirement.

use crate::egress::connections::FlowCloser;
use std::collections::{BTreeSet, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::watch;

/// Identifies one active registered local `.internal` service destination instance.
///
/// `generation` distinguishes a removed-and-re-added service even when it reuses the same
/// hostname and loopback port.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct ServiceKey {
    /// Normalized `.internal` hostname.
    pub host: String,
    /// Host loopback TCP port.
    pub loopback_port: u16,
    /// Monotonic registration generation.
    pub generation: u64,
}

struct ServiceWatchCloser(watch::Sender<bool>);

impl FlowCloser for ServiceWatchCloser {
    fn close(&self) {
        let _ = self.0.send(true);
    }
}

struct ServiceEntry {
    cancel_tx: watch::Sender<bool>,
    items: HashMap<u64, Arc<dyn FlowCloser>>,
}

struct ServiceConnsState {
    entries: HashMap<ServiceKey, ServiceEntry>,
    closed: bool,
}

/// Tracks live flows and contexts bound to a specific registered local service destination
/// so removing or retargeting that service closes only its flows without disturbing
/// unrelated external streams.
///
/// Lock ordering invariant: callers acquire `ServiceConnections` state lock BEFORE any read
/// of `policy::ServiceStore` (via the `active` predicate).
pub struct ServiceConnections {
    next_id: AtomicU64,
    state: Arc<Mutex<ServiceConnsState>>,
}

impl Default for ServiceConnections {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for ServiceConnections {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        f.debug_struct("ServiceConnections")
            .field("entry_count", &state.entries.len())
            .field("closed", &state.closed)
            .finish_non_exhaustive()
    }
}

impl ServiceConnections {
    /// Creates an empty [`ServiceConnections`] tracker.
    #[must_use]
    pub fn new() -> Self {
        Self {
            next_id: AtomicU64::new(0),
            state: Arc::new(Mutex::new(ServiceConnsState {
                entries: HashMap::new(),
                closed: false,
            })),
        }
    }

    /// Registers `closer` under `key` only while `active()` reports `true` and the tracker
    /// is not closed.
    pub fn add_if_active(
        &self,
        key: ServiceKey,
        active: impl FnOnce() -> bool,
        closer: Arc<dyn FlowCloser>,
    ) -> Option<ServiceConnRegistration> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.closed || !active() {
            return None;
        }
        let entry = state.entries.entry(key.clone()).or_insert_with(|| {
            let (cancel_tx, _) = watch::channel(false);
            ServiceEntry {
                cancel_tx,
                items: HashMap::new(),
            }
        });
        let id = self.next_id.fetch_add(1, Ordering::Relaxed) + 1;
        entry.items.insert(id, closer);
        Some(ServiceConnRegistration {
            key,
            id,
            state: Arc::clone(&self.state),
        })
    }

    /// Registers an async cancellation channel under `key` only while `active()` reports `true`.
    pub fn add_cancel_if_active(
        &self,
        key: ServiceKey,
        active: impl FnOnce() -> bool,
    ) -> Option<(watch::Receiver<bool>, ServiceConnRegistration)> {
        let (tx, rx) = watch::channel(false);
        let reg = self.add_if_active(key, active, Arc::new(ServiceWatchCloser(tx)))?;
        Some((rx, reg))
    }

    /// Derives a [`ServiceContext`] cancelled immediately when `key` is retired or `active()`
    /// already returns `false`.
    #[must_use]
    pub fn context(&self, key: ServiceKey, active: impl FnOnce() -> bool) -> ServiceContext {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.closed || !active() {
            let (_tx, rx) = watch::channel(true);
            return ServiceContext { rx };
        }
        let entry = state.entries.entry(key).or_insert_with(|| {
            let (cancel_tx, _) = watch::channel(false);
            ServiceEntry {
                cancel_tx,
                items: HashMap::new(),
            }
        });
        ServiceContext {
            rx: entry.cancel_tx.subscribe(),
        }
    }

    /// Cancels contexts and closes every connection registered for `key`.
    pub fn retire(&self, key: &ServiceKey) {
        let entry = {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state.entries.remove(key)
        };
        if let Some(entry) = entry {
            let _ = entry.cancel_tx.send(true);
            for closer in entry.items.into_values() {
                closer.close();
            }
        }
    }

    /// Permanently cancels contexts and closes every connection registered for any service,
    /// preventing any subsequent service flow from being admitted.
    pub fn retire_all(&self) {
        let entries = {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state.closed = true;
            std::mem::take(&mut state.entries)
        };
        for entry in entries.into_values() {
            let _ = entry.cancel_tx.send(true);
            for closer in entry.items.into_values() {
                closer.close();
            }
        }
    }
}

/// Cancellation context bound to one active [`ServiceKey`] generation.
#[derive(Clone, Debug)]
pub struct ServiceContext {
    rx: watch::Receiver<bool>,
}

impl ServiceContext {
    /// Reports whether this service context has been retired.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        *self.rx.borrow()
    }

    /// Resolves when the service instance is retired (or immediately if already retired).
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

/// RAII registration guard removing a flow from [`ServiceConnections`] on drop.
pub struct ServiceConnRegistration {
    key: ServiceKey,
    id: u64,
    state: Arc<Mutex<ServiceConnsState>>,
}

impl Drop for ServiceConnRegistration {
    fn drop(&mut self) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let should_remove = if let Some(entry) = state.entries.get_mut(&self.key) {
            entry.items.remove(&self.id);
            entry.items.is_empty() && *entry.cancel_tx.borrow()
        } else {
            false
        };
        if should_remove {
            state.entries.remove(&self.key);
        }
    }
}

struct HybridConnSlot {
    grant_ids: BTreeSet<String>,
    cancel_tx: watch::Sender<bool>,
    closed_tx: watch::Sender<bool>,
}

/// Tracks active hybrid MITM keep-alive sockets bound to SCB `grant_id`s so
/// `set_grants_json` / `revoke_grant` immediately cancel hybrid flows for retired or revoked
/// grants (mirroring `local_sandbox_scb::GrantConnections`).
#[derive(Clone, Default)]
pub struct ScbHybridConnections {
    next_id: Arc<AtomicU64>,
    slots: Arc<Mutex<HashMap<u64, HybridConnSlot>>>,
}

impl std::fmt::Debug for ScbHybridConnections {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let slots = self
            .slots
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        f.debug_struct("ScbHybridConnections")
            .field("active_count", &slots.len())
            .finish_non_exhaustive()
    }
}

/// RAII guard removing a hybrid MITM socket from [`ScbHybridConnections`] on drop.
pub struct HybridConnGuard {
    id: u64,
    conns: ScbHybridConnections,
    closed_tx: watch::Sender<bool>,
}

impl Drop for HybridConnGuard {
    fn drop(&mut self) {
        let _ = self.closed_tx.send(true);
        let mut slots = self
            .conns
            .slots
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        slots.remove(&self.id);
    }
}

impl ScbHybridConnections {
    /// Creates an empty [`ScbHybridConnections`] tracker.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a hybrid MITM connection and returns `(conn_id, cancel_rx, guard)`.
    #[must_use]
    pub fn register(&self) -> (u64, watch::Receiver<bool>, HybridConnGuard) {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed) + 1;
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let (closed_tx, _) = watch::channel(false);
        {
            let mut slots = self
                .slots
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            slots.insert(
                id,
                HybridConnSlot {
                    grant_ids: BTreeSet::new(),
                    cancel_tx,
                    closed_tx: closed_tx.clone(),
                },
            );
        }
        let guard = HybridConnGuard {
            id,
            conns: self.clone(),
            closed_tx,
        };
        (id, cancel_rx, guard)
    }

    /// Associates `grant_ids` with the active hybrid connection `conn_id`.
    pub fn bind_grants(&self, conn_id: u64, grant_ids: &[String]) {
        if grant_ids.is_empty() {
            return;
        }
        let mut slots = self
            .slots
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(slot) = slots.get_mut(&conn_id) {
            for gid in grant_ids {
                slot.grant_ids.insert(gid.clone());
            }
        }
    }

    /// Triggers cancellation on every hybrid connection bound to any ID in `retire_ids`.
    #[must_use]
    pub fn retire(&self, retire_ids: &[String]) -> Vec<watch::Receiver<bool>> {
        if retire_ids.is_empty() {
            return Vec::new();
        }
        let mut to_cancel = Vec::new();
        let mut closed_watchers = Vec::new();
        {
            let slots = self
                .slots
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for slot in slots.values() {
                if retire_ids.iter().any(|gid| slot.grant_ids.contains(gid)) {
                    to_cancel.push(slot.cancel_tx.clone());
                    closed_watchers.push(slot.closed_tx.subscribe());
                }
            }
        }
        for tx in to_cancel {
            let _ = tx.send(true);
        }
        closed_watchers
    }

    /// Retires hybrid connections bound to `retire_ids` and waits briefly for them to exit.
    pub async fn retire_and_wait(&self, retire_ids: &[String]) {
        let mut watchers = self.retire(retire_ids);
        for rx in &mut watchers {
            let _ = tokio::time::timeout(Duration::from_millis(250), rx.wait_for(|closed| *closed))
                .await;
        }
    }
}
