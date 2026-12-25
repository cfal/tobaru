//! Counted permits and shared connection counters.

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Weak};

#[derive(Default)]
pub(crate) struct Counter {
    used: AtomicUsize,
}

impl Counter {
    pub fn count(&self) -> usize {
        self.used.load(Ordering::Relaxed)
    }

    /// Returns `None` while `limit` permits are held. `usize::MAX` leaves the count unlimited.
    #[allow(deprecated)] // fetch_update supports the Rust 1.88 MSRV.
    pub fn acquire(self: &Arc<Self>, limit: usize) -> Option<Permit> {
        self.used
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                (n < limit).then_some(n + 1)
            })
            .ok()?;
        Some(Permit(self.clone()))
    }
}

pub(crate) struct Permit(Arc<Counter>);

impl Drop for Permit {
    fn drop(&mut self) {
        self.0.used.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Counters that outlive the listener or tunnel limit that took them, keyed by it.
pub(crate) struct Counters<K>(HashMap<K, Weak<Counter>>);

impl<K> Default for Counters<K> {
    fn default() -> Self {
        Self(HashMap::new())
    }
}

impl<K: std::hash::Hash + Eq> Counters<K> {
    pub fn get(&mut self, key: K) -> Arc<Counter> {
        self.0.retain(|_, counter| counter.strong_count() != 0);
        if let Some(counter) = self.0.get(&key).and_then(Weak::upgrade) {
            return counter;
        }
        let counter = Arc::new(Counter::default());
        self.0.insert(key, Arc::downgrade(&counter));
        counter
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counters_survive_removal_readdition_and_lower_limits() {
        let mut counters = Counters::default();
        let old = counters.get(String::from("peer/home"));
        let first = old.acquire(usize::MAX).unwrap();
        let second = old.acquire(usize::MAX).unwrap();
        assert_eq!(old.count(), 2);
        drop(old);
        let new = counters.get(String::from("peer/home"));
        assert!(new.acquire(1).is_none());
        drop(first);
        assert!(new.acquire(1).is_none());
        drop(second);
        let permit = new.acquire(1).unwrap();
        assert!(new.acquire(1).is_none());
        drop(permit);
        drop(new);
        let fresh = counters.get(String::from("client/home"));
        assert_eq!(counters.0.len(), 1);
        assert_eq!(fresh.count(), 0);
    }

    #[tokio::test]
    async fn cancellation_releases_the_connection_permit() {
        let counter = Arc::new(Counter::default());
        let permit = counter.acquire(1).unwrap();
        let task = tokio::spawn(async move {
            let _permit = permit;
            std::future::pending::<()>().await;
        });
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert!(counter.acquire(1).is_some());
    }
}
