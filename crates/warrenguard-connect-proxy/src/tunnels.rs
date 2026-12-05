//! The live tunnels of each credential, counted across every connection an
//! ingress serves.
//!
//! A credential admits a connection, and a connection holds a bounded number
//! of tunnels; nothing bounds how many connections one credential admits. A
//! holder of one credential could otherwise open connection after connection
//! and keep an upstream socket per tunnel on the node. The count is in memory
//! and per process: it needs no round trip to whoever issued the credential.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

/// Live tunnels one credential may hold when the deployer sets no cap. A
/// browser multiplexes every origin of every tab onto its proxy, and opens
/// a connection per UDP flow on some dialects.
pub const DEFAULT_MAX_TUNNELS_PER_CREDENTIAL: u32 = 512;

/// A credential serial, as the admitter reports it.
type Serial = [u8; 32];

/// The ledger of live tunnels per credential serial. Cloning shares the
/// ledger, so two ingresses built with clones of one value count together.
#[derive(Clone)]
pub struct CredentialTunnels {
    ledger: Arc<Ledger>,
}

struct Ledger {
    max_per_credential: u32,
    live: Mutex<HashMap<Serial, u32>>,
}

impl CredentialTunnels {
    /// A ledger that lets each credential hold `max_per_credential` live
    /// tunnels.
    #[must_use]
    pub fn new(max_per_credential: u32) -> Self {
        Self {
            ledger: Arc::new(Ledger {
                max_per_credential,
                live: Mutex::new(HashMap::new()),
            }),
        }
    }

    /// Counts one more live tunnel for `serial`, or `None` when the credential
    /// already holds its cap. The tunnel is counted until the returned guard
    /// is dropped.
    #[must_use]
    pub fn try_open(&self, serial: [u8; 32]) -> Option<CredentialTunnel> {
        let mut live = self
            .ledger
            .live
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let count = live.entry(serial).or_insert(0);
        if *count >= self.ledger.max_per_credential {
            if *count == 0 {
                live.remove(&serial);
            }
            return None;
        }
        *count += 1;
        Some(CredentialTunnel {
            ledger: self.ledger.clone(),
            serial,
        })
    }

    /// How many tunnels `serial` holds now.
    #[must_use]
    pub fn live(&self, serial: &[u8; 32]) -> u32 {
        self.ledger
            .live
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(serial)
            .copied()
            .unwrap_or(0)
    }
}

impl Default for CredentialTunnels {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_TUNNELS_PER_CREDENTIAL)
    }
}

/// Renders the cap and how many credentials hold a tunnel, never a serial.
impl std::fmt::Debug for CredentialTunnels {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let credentials = self
            .ledger
            .live
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len();
        f.debug_struct("CredentialTunnels")
            .field("max_per_credential", &self.ledger.max_per_credential)
            .field("credentials", &credentials)
            .finish()
    }
}

/// One live tunnel counted against its credential, released on drop.
pub struct CredentialTunnel {
    ledger: Arc<Ledger>,
    serial: Serial,
}

impl Drop for CredentialTunnel {
    fn drop(&mut self) {
        let mut live = self
            .ledger
            .live
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(count) = live.get_mut(&self.serial) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                live.remove(&self.serial);
            }
        }
    }
}

impl std::fmt::Debug for CredentialTunnel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CredentialTunnel(..)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: [u8; 32] = [0xA1; 32];
    const B: [u8; 32] = [0xB2; 32];

    #[test]
    fn a_credential_holds_no_more_than_its_cap() {
        let tunnels = CredentialTunnels::new(2);
        let first = tunnels.try_open(A);
        let second = tunnels.try_open(A);
        assert!(first.is_some() && second.is_some());
        assert!(
            tunnels.try_open(A).is_none(),
            "a third tunnel is past the cap"
        );
        assert_eq!(tunnels.live(&A), 2);
    }

    #[test]
    fn a_closed_tunnel_gives_its_slot_back() {
        let tunnels = CredentialTunnels::new(1);
        let held = tunnels.try_open(A).expect("first tunnel");
        drop(held);
        assert_eq!(tunnels.live(&A), 0);
        assert!(tunnels.try_open(A).is_some(), "the slot is free again");
    }

    #[test]
    fn credentials_are_counted_apart() {
        let tunnels = CredentialTunnels::new(1);
        let _a = tunnels.try_open(A).expect("A");
        assert!(
            tunnels.try_open(B).is_some(),
            "another credential has its own cap"
        );
    }

    #[test]
    fn clones_count_together() {
        let tunnels = CredentialTunnels::new(1);
        let other_tier = tunnels.clone();
        let _a = tunnels.try_open(A).expect("A");
        assert!(other_tier.try_open(A).is_none());
    }

    #[test]
    fn a_cap_of_zero_admits_nothing_and_keeps_no_entry() {
        let tunnels = CredentialTunnels::new(0);
        assert!(tunnels.try_open(A).is_none());
        assert!(format!("{tunnels:?}").contains("credentials: 0"));
    }

    #[test]
    fn debug_shows_no_serial() {
        let tunnels = CredentialTunnels::new(4);
        let held = tunnels.try_open(A).expect("A");
        let rendered = format!("{tunnels:?} {held:?}");
        assert!(!rendered.contains("161"), "{rendered}");
        assert!(rendered.contains("credentials: 1"), "{rendered}");
    }
}
