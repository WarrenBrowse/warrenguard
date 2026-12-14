//! A generation per tunnel address, carried in the conntrack mark.
//!
//! Every new flow of a tunnel address takes that address's current
//! generation in its conntrack mark, and every packet of a tunnel flow whose
//! generation is not the address's current one is dropped in the forward
//! hook, both directions. Handing an address to another key after a bump
//! ([`AddressGenerations::bump`]) therefore ends every flow of its previous
//! holder at once, whatever the size of the conntrack table and however
//! briefly the address rested, and deletes none of them: their entries keep
//! their public ports for as long as their remotes send.
//!
//! The mark is written on a flow's first packet in `prerouting` at
//! `dstnat + 5`, after a forward's DNAT gave it its tunnel address and before
//! the NAT-PMP backend ORs its flags in at `dstnat + 10` and `srcnat + 10`.
//! It is written only on a flow whose mark is still zero: an unreplied UDP
//! flow is `new` at every packet, and a later write would erase the flags
//! and the dead mark set since. A hairpin flow takes its caller's
//! generation (the source is matched first); its owner's end is checked by
//! the NAT-PMP mapping guard, which drops it once the forward is gone.
//!
//! The table tracks an address from its first bump on: a flow of a tracked
//! address that carries no live generation is dropped, which covers a flow
//! opened before the address was tracked. An address never bumped is left
//! alone; its only earlier flows are the previous process's, which the
//! deployer's start-up marking ends.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use crate::nftables::NftExecutor;

/// The engine's table for the generations.
pub const GENERATION_TABLE: &str = "warren_addr_gen";

/// The 28 bits of the conntrack mark the generation takes, around the
/// NAT-PMP flags (`0x07000000`) and the dead mark (`0x08000000`).
pub const GENERATION_MASK: u32 = 0xf0ff_ffff;

/// How often a deployer should call [`AddressGenerations::reassert`].
pub const GENERATION_REASSERT: Duration = Duration::from_secs(30);

/// The widest pool the table takes: a /16 holds 65 534 hosts.
pub const WIDEST_POOL_PREFIX: u8 = 16;

/// Why [`AddressGenerations::install`] wrote no table. Carries no address.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum GenerationError {
    /// The pool is wider than /16 or narrower than /30.
    #[error("a /{prefix_len} pool is outside /16 to /30")]
    PoolPrefix {
        /// The prefix length asked for.
        prefix_len: u8,
    },
    /// The pool's address has host bits set.
    #[error("the pool is not a network address")]
    NotNetworkAddress,
    /// `nft` refused the transaction (a kernel or `nft` without element
    /// destruction refuses it too).
    #[error("the generation table was refused")]
    Refused,
}

/// Counts only, never an address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct GenerationStats {
    /// Bumps the kernel applied since the start.
    pub bumps_total: u64,
    /// Bumps that failed since the start.
    pub bump_failures_total: u64,
    /// Times the table was found missing and written again.
    pub reinstalls_total: u64,
}

/// One address as the engine knows it.
#[derive(Debug, Clone, Default)]
struct Entry {
    /// The generation the kernel holds, as last confirmed.
    current: u32,
    /// Generations a failed bump may have left live: a transaction that
    /// timed out can still have applied. The next bump removes them too.
    uncertain: Vec<u32>,
}

/// The engine's record of every pool address's generation, kept in step
/// with the kernel's table.
pub struct AddressGenerations<E> {
    runner: Arc<E>,
    network: Ipv4Addr,
    prefix_len: u8,
    entries: tokio::sync::Mutex<HashMap<Ipv4Addr, Entry>>,
    bumps: AtomicU64,
    bump_failures: AtomicU64,
    reinstalls: AtomicU64,
}

impl<E> std::fmt::Debug for AddressGenerations<E> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AddressGenerations")
            .field("prefix_len", &self.prefix_len)
            .finish_non_exhaustive()
    }
}

impl<E: NftExecutor> AddressGenerations<E> {
    /// Writes the table for `network/prefix_len`, tracking no address yet,
    /// in one transaction that replaces any table of the same name. Call it
    /// before the pool hands out its first address, and before the start-up
    /// marking of the pool's flows.
    ///
    /// # Errors
    ///
    /// [`GenerationError::PoolPrefix`] and
    /// [`GenerationError::NotNetworkAddress`] write nothing;
    /// [`GenerationError::Refused`] when `nft` refused the table.
    pub async fn install(
        runner: Arc<E>,
        network: Ipv4Addr,
        prefix_len: u8,
    ) -> Result<Arc<Self>, GenerationError> {
        if !(WIDEST_POOL_PREFIX..=30).contains(&prefix_len) {
            return Err(GenerationError::PoolPrefix { prefix_len });
        }
        if u32::from(network) & !prefix_mask(prefix_len) != 0 {
            return Err(GenerationError::NotNetworkAddress);
        }
        let entries = HashMap::new();
        let script = render_generation_table(network, prefix_len, std::iter::empty());
        runner
            .run_script(&script)
            .await
            .map_err(|_| GenerationError::Refused)?;
        Ok(Arc::new(Self {
            runner,
            network,
            prefix_len,
            entries: tokio::sync::Mutex::new(entries),
            bumps: AtomicU64::new(0),
            bump_failures: AtomicU64::new(0),
            reinstalls: AtomicU64::new(0),
        }))
    }

    /// Gives `addr` a new generation: every flow its holders opened so far
    /// stops at its next packet, in both directions. A failed transaction
    /// (a reload that removed the table, most likely) is made good by
    /// writing the whole table again. False when `addr` is not a host of
    /// the pool or both failed; the caller then treats the address as
    /// carrying its previous holder's flows.
    ///
    /// Run it to completion once started (spawn it when the caller may be
    /// cancelled): a transaction dropped midway leaves its outcome unknown.
    pub async fn bump(&self, addr: Ipv4Addr) -> bool {
        let mut entries = self.entries.lock().await;
        let entry = match entries.entry(addr) {
            std::collections::hash_map::Entry::Occupied(held) => held.into_mut(),
            std::collections::hash_map::Entry::Vacant(untracked) => {
                if !is_host(self.network, self.prefix_len, addr) {
                    return false;
                }
                untracked.insert(Entry::default())
            }
        };
        let mut stale = Vec::with_capacity(1 + entry.uncertain.len());
        stale.push(entry.current);
        stale.extend_from_slice(&entry.uncertain);
        stale.retain(|generation| *generation != 0);
        let new = fresh_generation(&stale);
        if self
            .runner
            .run_script(&render_bump(addr, &stale, new))
            .await
            .is_ok()
        {
            entry.current = new;
            entry.uncertain.clear();
            self.bumps.fetch_add(1, Ordering::Relaxed);
            return true;
        }
        entry.uncertain.push(new);
        self.bump_failures.fetch_add(1, Ordering::Relaxed);
        self.write_table(&mut entries).await
    }

    /// Writes the table again when a ruleset reload removed it, so a live
    /// holder's flows keep matching. True when the table is in place
    /// afterwards.
    pub async fn reassert(&self) -> bool {
        let mut entries = self.entries.lock().await;
        let probe = format!(
            "destroy element inet {GENERATION_TABLE} live {{ 0x00000000 . {} }}\n",
            self.network
        );
        if self.runner.run_script(&probe).await.is_ok() {
            return true;
        }
        self.write_table(&mut entries).await
    }

    /// The whole table, with the generations the kernel holds; an address
    /// whose last bump failed takes a fresh one, since the kernel may hold
    /// either its previous holder's generation or the attempted one.
    async fn write_table(&self, entries: &mut HashMap<Ipv4Addr, Entry>) -> bool {
        let mut renewed = Vec::new();
        for (addr, entry) in entries.iter() {
            if !entry.uncertain.is_empty() {
                let mut stale = entry.uncertain.clone();
                stale.push(entry.current);
                renewed.push((*addr, fresh_generation(&stale)));
            }
        }
        let current = |addr: &Ipv4Addr, entry: &Entry| {
            renewed
                .iter()
                .find(|(a, _)| a == addr)
                .map_or(entry.current, |(_, g)| *g)
        };
        let script = render_generation_table(
            self.network,
            self.prefix_len,
            entries.iter().map(|(a, e)| (*a, current(a, e))),
        );
        if self.runner.run_script(&script).await.is_err() {
            return false;
        }
        for (addr, generation) in renewed {
            if let Some(entry) = entries.get_mut(&addr) {
                entry.current = generation;
                entry.uncertain.clear();
            }
        }
        self.reinstalls.fetch_add(1, Ordering::Relaxed);
        true
    }

    /// The generation the kernel holds for `addr`, as last confirmed.
    pub async fn generation_of(&self, addr: Ipv4Addr) -> Option<u32> {
        self.entries
            .lock()
            .await
            .get(&addr)
            .map(|e| e.current)
            .filter(|generation| *generation != 0)
    }

    /// The counters.
    #[must_use]
    pub fn stats(&self) -> GenerationStats {
        GenerationStats {
            bumps_total: self.bumps.load(Ordering::Relaxed),
            bump_failures_total: self.bump_failures.load(Ordering::Relaxed),
            reinstalls_total: self.reinstalls.load(Ordering::Relaxed),
        }
    }
}

/// The whole table: the map, the live set, the tracked set, the marking
/// chain and the guard, in one transaction that replaces a table of the same
/// name. Its last line destroys an element that does not exist, so a kernel
/// or `nft` that cannot run [`render_bump`] refuses the table itself.
///
/// Only the addresses in `generations` are tracked: the guard checks no
/// other, and the marking leaves their flows' mark at zero (a map miss ends
/// the rule). An address enters the table at its first
/// [`AddressGenerations::bump`], which is the first time a holder's flows
/// have to end: an address no holder had in this process carries only the
/// previous process's flows, which the deployer's start-up marking ends.
/// Writing every host of a /16 instead took 2.3 s of `nft` on a 2-vCPU exit,
/// on the path from its restart to its first admitted client.
#[must_use]
pub fn render_generation_table(
    network: Ipv4Addr,
    prefix_len: u8,
    generations: impl Iterator<Item = (Ipv4Addr, u32)>,
) -> String {
    let t = GENERATION_TABLE;
    let pool = format!("{network}/{prefix_len}");
    let mask = GENERATION_MASK;
    let mut map = String::new();
    let mut live = String::new();
    let mut tracked = String::new();
    for (addr, generation) in generations {
        let _ = writeln!(map, "      {addr} : {generation:#010x},");
        let _ = writeln!(live, "      {generation:#010x} . {addr},");
        let _ = writeln!(tracked, "      {addr},");
    }
    let elements = |list: &str| {
        if list.is_empty() {
            String::new()
        } else {
            format!("    elements = {{\n{list}    }}\n")
        }
    };
    let (map, live, tracked) = (elements(&map), elements(&live), elements(&tracked));
    format!(
        "table inet {t} {{}}\n\
         delete table inet {t}\n\
         table inet {t} {{\n\
         \x20 map gen_of {{\n\
         \x20   type ipv4_addr : mark\n\
         {map}\
         \x20 }}\n\
         \x20 set live {{\n\
         \x20   type mark . ipv4_addr\n\
         {live}\
         \x20 }}\n\
         \x20 set tracked {{\n\
         \x20   type ipv4_addr\n\
         {tracked}\
         \x20 }}\n\
         \x20 chain mark_new {{\n\
         \x20   type filter hook prerouting priority dstnat + 5; policy accept;\n\
         \x20   ct state new ct mark 0x00000000 ip saddr {pool} ct mark set ip saddr map @gen_of\n\
         \x20   ct state new ct mark 0x00000000 ip daddr {pool} ct mark set ip daddr map @gen_of\n\
         \x20 }}\n\
         \x20 chain guard {{\n\
         \x20   type filter hook forward priority filter - 30; policy accept;\n\
         \x20   ct original ip saddr @tracked ct mark and {mask:#010x} . ct original ip saddr != @live drop\n\
         \x20   ct original ip saddr != {pool} ct reply ip saddr @tracked ct mark and {mask:#010x} . ct reply ip saddr != @live drop\n\
         \x20 }}\n\
         }}\n\
         destroy element inet {t} live {{ 0x00000000 . {network} }}\n"
    )
}

/// One address's move to `new`, every generation in `stale` withdrawn, in
/// one transaction that a missing element does not fail.
#[must_use]
pub fn render_bump(addr: Ipv4Addr, stale: &[u32], new: u32) -> String {
    let t = GENERATION_TABLE;
    let mut script = String::new();
    for old in stale {
        let _ = writeln!(
            script,
            "destroy element inet {t} live {{ {old:#010x} . {addr} }}"
        );
    }
    let _ = write!(
        script,
        "destroy element inet {t} gen_of {{ {addr} }}\n\
         add element inet {t} gen_of {{ {addr} : {new:#010x} }}\n\
         add element inet {t} live {{ {new:#010x} . {addr} }}\n\
         add element inet {t} tracked {{ {addr} }}\n"
    );
    script
}

fn prefix_mask(prefix_len: u8) -> u32 {
    u32::MAX
        .checked_shl(32 - u32::from(prefix_len))
        .unwrap_or(0)
}

/// `addr` is a host of the network: inside it, neither its network nor its
/// broadcast address.
fn is_host(network: Ipv4Addr, prefix_len: u8, addr: Ipv4Addr) -> bool {
    let first = u32::from(network);
    let last = first | !prefix_mask(prefix_len);
    (first + 1..last).contains(&u32::from(addr))
}

/// A random nonzero generation within [`GENERATION_MASK`], none of `taken`.
fn fresh_generation(taken: &[u32]) -> u32 {
    loop {
        let g = rand::random::<u32>() & GENERATION_MASK;
        if g != 0 && !taken.contains(&g) {
            return g;
        }
    }
}
