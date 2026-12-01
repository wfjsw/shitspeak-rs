//! Process-wide registry of in-memory structure sizes, for observability.
//!
//! Owners of long-lived or unbounded structures register a probe once. The
//! metrics exporter polls every probe on each scrape, so a probe must be cheap:
//! read a length or a counter, or loop over a small collection whose size is
//! capped, and never wait on a lock the hot path holds. Probes hold only weak
//! references to their owner, so registering never keeps an owner alive.

use std::sync::{Arc, Mutex, OnceLock, Weak};

/// One measured structure: what it is, how many entries it holds and, when the
/// owner can tell cheaply, roughly how many bytes those entries pin.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ComponentMemory {
    component: &'static str,
    scope: Option<String>,
    items: u64,
    bytes: Option<u64>,
}

impl ComponentMemory {
    /// `component` is a stable snake_case name that becomes a metric label.
    pub fn new(component: &'static str, items: usize) -> Self {
        Self {
            component,
            scope: None,
            items: items as u64,
            bytes: None,
        }
    }

    /// Estimated bytes retained by the entries. Omit when it cannot be known
    /// without walking the structure.
    pub fn with_bytes(mut self, bytes: usize) -> Self {
        self.bytes = Some(bytes as u64);
        self
    }

    /// Distinguishes several instances of one component, for example a topic.
    /// Keep the value set small and bounded: it becomes a metric label.
    pub fn with_scope(mut self, scope: impl Into<String>) -> Self {
        self.scope = Some(scope.into());
        self
    }

    pub fn component(&self) -> &'static str {
        self.component
    }

    pub fn scope(&self) -> Option<&str> {
        self.scope.as_deref()
    }

    pub fn items(&self) -> u64 {
        self.items
    }

    pub fn bytes(&self) -> Option<u64> {
        self.bytes
    }
}

/// Whether a registered probe should keep being polled.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbeState {
    Alive,
    /// The owner is gone; the registry drops the probe.
    Gone,
}

type Probe = Box<dyn Fn(&mut Vec<ComponentMemory>) -> ProbeState + Send + Sync>;

fn probes() -> &'static Mutex<Vec<Probe>> {
    static PROBES: OnceLock<Mutex<Vec<Probe>>> = OnceLock::new();
    PROBES.get_or_init(|| Mutex::new(Vec::new()))
}

/// Register a probe. It runs under the registry lock, so it must not register
/// or collect.
pub fn register_probe<F>(probe: F)
where
    F: Fn(&mut Vec<ComponentMemory>) -> ProbeState + Send + Sync + 'static,
{
    probes()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .push(Box::new(probe));
}

/// Register `report` against `owner` without extending its lifetime. The probe
/// is dropped once the last strong reference to `owner` goes away.
pub fn register_owner<T, F>(owner: &Arc<T>, report: F)
where
    T: Send + Sync + 'static,
    F: Fn(&T, &mut Vec<ComponentMemory>) + Send + Sync + 'static,
{
    let weak: Weak<T> = Arc::downgrade(owner);
    register_probe(move |out| match weak.upgrade() {
        Some(owner) => {
            report(&owner, out);
            ProbeState::Alive
        }
        None => ProbeState::Gone,
    });
}

/// Poll every live probe and return what they report. Dead probes are removed.
pub fn collect() -> Vec<ComponentMemory> {
    let mut out = Vec::new();
    probes()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .retain(|probe| probe(&mut out) == ProbeState::Alive);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    // The registry is process-global, so each test uses component names no
    // other test (or crate) reports and filters the collected set by them.
    fn only(prefix: &str, all: Vec<ComponentMemory>) -> Vec<ComponentMemory> {
        all.into_iter()
            .filter(|entry| entry.component().starts_with(prefix))
            .collect()
    }

    #[test]
    fn owner_probe_reports_while_the_owner_lives() {
        struct Owner(usize);
        let owner = Arc::new(Owner(7));
        register_owner(&owner, |owner, out| {
            out.push(ComponentMemory::new("core_test_live", owner.0).with_bytes(70));
        });

        let seen = only("core_test_live", collect());
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].items(), 7);
        assert_eq!(seen[0].bytes(), Some(70));
        assert_eq!(seen[0].scope(), None);
    }

    #[test]
    fn owner_probe_is_removed_after_the_owner_is_dropped() {
        struct Owner;
        {
            let owner = Arc::new(Owner);
            register_owner(&owner, |_, out| {
                out.push(ComponentMemory::new("core_test_dropped", 1));
            });
            assert_eq!(only("core_test_dropped", collect()).len(), 1);
        }

        assert!(only("core_test_dropped", collect()).is_empty());
    }

    #[test]
    fn a_gone_probe_is_polled_once_and_then_removed() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let calls = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&calls);
        register_probe(move |_| {
            seen.fetch_add(1, Ordering::Relaxed);
            ProbeState::Gone
        });

        let _ = collect();
        let _ = collect();
        assert_eq!(calls.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn scope_and_missing_bytes_are_preserved() {
        register_probe(|out| {
            out.push(ComponentMemory::new("core_test_scoped", 3).with_scope("topic-a"));
            ProbeState::Alive
        });

        let seen = only("core_test_scoped", collect());
        assert_eq!(seen[0].scope(), Some("topic-a"));
        assert_eq!(seen[0].bytes(), None);
    }

    #[test]
    fn one_probe_may_report_several_components() {
        register_probe(|out| {
            out.push(ComponentMemory::new("core_test_multi_a", 1));
            out.push(ComponentMemory::new("core_test_multi_b", 2));
            ProbeState::Alive
        });

        assert_eq!(only("core_test_multi_", collect()).len(), 2);
    }
}
