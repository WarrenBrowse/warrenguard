//! The set of local UDP source ports already reported to the mapper.
//!
//! One bit per port, 8 KiB in all: a lookup is one `fetch_or` on one word,
//! whatever the number of sockets, with no lock and no allocation, so it can
//! sit on the uplink of every queue of a multi-queue device.

use std::sync::atomic::{AtomicU64, Ordering};

const WORDS: usize = (u16::MAX as usize + 1) / 64;

pub(crate) struct SeenPorts {
    words: Box<[AtomicU64]>,
}

impl SeenPorts {
    pub(crate) fn new() -> Self {
        Self {
            words: (0..WORDS).map(|_| AtomicU64::new(0)).collect(),
        }
    }

    fn locate(port: u16) -> (usize, u64) {
        (usize::from(port >> 6), 1u64 << (port & 63))
    }

    /// Marks `port` seen and reports whether it was not already.
    pub(crate) fn first_sight(&self, port: u16) -> bool {
        let (word, bit) = Self::locate(port);
        self.words[word].fetch_or(bit, Ordering::Relaxed) & bit == 0
    }

    /// Lets the next packet from `port` be reported again.
    pub(crate) fn forget(&self, port: u16) {
        let (word, bit) = Self::locate(port);
        self.words[word].fetch_and(!bit, Ordering::Relaxed);
    }

    pub(crate) fn clear(&self) {
        for word in &*self.words {
            word.store(0, Ordering::Relaxed);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_port_is_first_seen_once_until_forgotten() {
        let seen = SeenPorts::new();
        assert!(seen.first_sight(47_001));
        assert!(!seen.first_sight(47_001), "a second sight is not new");
        assert!(seen.first_sight(47_002), "ports are independent");
        seen.forget(47_001);
        assert!(seen.first_sight(47_001), "a forgotten port is new again");
    }

    #[test]
    fn clear_forgets_every_port_including_the_extremes() {
        let seen = SeenPorts::new();
        for port in [1, 63, 64, u16::MAX] {
            assert!(seen.first_sight(port));
        }
        seen.clear();
        for port in [1, 63, 64, u16::MAX] {
            assert!(
                seen.first_sight(port),
                "port {port} must be new after clear"
            );
        }
    }
}
