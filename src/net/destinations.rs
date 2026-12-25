//! Round-robin choice over a non-empty list of destinations.

use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};

/// The destinations of a target, which has at least one.
pub(crate) struct Destinations<T> {
    entries: Vec<T>,
    next: AtomicUsize,
}

impl<T> Destinations<T> {
    /// Returns an error for an empty list.
    pub(crate) fn new(entries: Vec<T>) -> io::Result<Self> {
        if entries.is_empty() {
            return Err(io::Error::other("A target needs at least one destination"));
        }
        Ok(Self {
            entries,
            next: AtomicUsize::new(0),
        })
    }

    /// Returns the next destination in turn, starting with the first. Every call moves on,
    /// so callers choose only when they connect.
    pub(crate) fn next(&self) -> &T {
        // fetch_add wraps around on overflow.
        &self.entries[self.next.fetch_add(1, Ordering::Relaxed) % self.entries.len()]
    }
}

impl<'a, T> IntoIterator for &'a mut Destinations<T> {
    type Item = &'a mut T;
    type IntoIter = std::slice::IterMut<'a, T>;

    fn into_iter(self) -> Self::IntoIter {
        self.entries.iter_mut()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Returns the positions that eight calls of `next` give for a counter that starts at `start`.
    fn order(len: usize, start: usize) -> Vec<usize> {
        let list = Destinations {
            entries: (0..len).collect(),
            next: AtomicUsize::new(start),
        };
        (0..8).map(|_| *list.next()).collect()
    }

    #[test]
    fn next_starts_with_the_first_and_takes_turns() {
        assert!(Destinations::<u8>::new(vec![]).is_err());
        assert_eq!(order(1, 0), [0; 8]);
        assert_eq!(order(2, 0), [0, 1, 0, 1, 0, 1, 0, 1]);
        assert_eq!(order(3, 0), [0, 1, 2, 0, 1, 2, 0, 1]);
        assert_eq!(order(4, 0), [0, 1, 2, 3, 0, 1, 2, 3]);
    }

    #[test]
    fn next_wraps_like_the_counter_it_replaces() {
        // Two to the sixty-fourth is no multiple of three, so one destination repeats at the wrap.
        assert_eq!(order(1, usize::MAX - 1), [0; 8]);
        assert_eq!(order(2, usize::MAX - 1), [0, 1, 0, 1, 0, 1, 0, 1]);
        assert_eq!(order(3, usize::MAX - 1), [2, 0, 0, 1, 2, 0, 1, 2]);
        assert_eq!(order(4, usize::MAX - 1), [2, 3, 0, 1, 2, 3, 0, 1]);
        assert_eq!(order(2, usize::MAX), [1, 0, 1, 0, 1, 0, 1, 0]);
        assert_eq!(order(3, usize::MAX), [0, 0, 1, 2, 0, 1, 2, 0]);
        assert_eq!(order(4, usize::MAX), [3, 0, 1, 2, 3, 0, 1, 2]);
    }
}
