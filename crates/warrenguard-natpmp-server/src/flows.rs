//! Ending the kernel's translations when a mapping's translation changes.
//!
//! Conntrack fixes a flow's NAT at its first packet and keeps it for the life
//! of the flow, and every packet of the flow refreshes it. When a mapping
//! changes (created with consent, consent removed, public port changed,
//! deleted, expired, reaped), a socket that keeps talking to the same peers
//! keeps the OLD translation for as long as it talks.
//!
//! Delivery never depends on what this module does. The ruleset drops every
//! packet of a flow a mapping translated once no live mapping backs that exact
//! translation (`natpmp_mapping_guard`, in both modes). Ending the entries only
//! frees kernel state and lets a sender whose flow the guard black-holes open
//! a new flow, which the current rules evaluate.
//!
//! An operation commits its `nft` change, then queues the filters naming what
//! that change removed or rewrote, and returns: no NAT-PMP request waits on a
//! table walk. One worker per backend ([`crate::nftables::NftablesBackend`]
//! starts it, in both modes) is the only caller of the `conntrack` tool. It
//! serves the waiting addresses in turn, one call at a time, so a client that
//! changes its mappings in a loop delays another client's deletion by at most
//! one call per address waiting ahead of it.
//!
//! Every filter names the requester's own tunnel address, which the engine's
//! inner-source check has already proven, and no filter is wider than the
//! change it comes from. An address stays named ([`FlowEndQueue::names_address`])
//! from the moment a filter naming it is queued until that filter succeeded or
//! was abandoned, in flight included, so a deployer that reuses tunnel
//! addresses keeps it meanwhile. Abandoning is bounded
//! ([`MAX_ATTEMPTS`], [`MAX_AGE`], [`MAX_PENDING_PER_ADDRESS`]) and safe because
//! of the guard.

use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::{Duration, Instant};

use crate::{NatPmpError, Proto};

/// The kernel flows one deletion ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlowFilter {
    /// Flows a tunnel socket opened: original source `addr` and `port`. With
    /// `via`, only those whose reply tuple shows they left from that public
    /// endpoint, the flows a source rewrite translated.
    From {
        /// Transport protocol.
        proto: Proto,
        /// The socket's tunnel address.
        addr: Ipv4Addr,
        /// The socket's port.
        port: u16,
        /// The public endpoint the flows left from, when only those end.
        via: Option<SocketAddrV4>,
    },
    /// Flows forwarded to a tunnel socket: reply source `addr` and `port`,
    /// that arrived on forwarded port `ext` (of address `public`, when the
    /// forward is scoped to one).
    To {
        /// Transport protocol.
        proto: Proto,
        /// The socket's tunnel address.
        addr: Ipv4Addr,
        /// The socket's port.
        port: u16,
        /// The public address the forward answers on, when scoped.
        public: Option<Ipv4Addr>,
        /// The forwarded port.
        ext: u16,
    },
    /// Every flow `addr` opened, any protocol and port: a departed client's.
    AllFrom(Ipv4Addr),
    /// Every flow whose replies go to `addr`, any protocol and port: what
    /// reached a departed client, forwarded or hairpinned.
    AllTo(Ipv4Addr),
    /// Every flow carrying the conntrack mark bit `mark`.
    Marked(u32),
}

impl FlowFilter {
    /// The tunnel address the filter is confined to, if any: the address a
    /// deployer keeps claimed while the deletion has not run.
    #[must_use]
    pub fn addr(&self) -> Option<Ipv4Addr> {
        match self {
            Self::From { addr, .. }
            | Self::To { addr, .. }
            | Self::AllFrom(addr)
            | Self::AllTo(addr) => Some(*addr),
            Self::Marked(_) => None,
        }
    }

    /// `true` when every flow `other` names is also named by `self`. Only an
    /// unscoped `From` covers a scoped one of the same socket; nothing else
    /// covers anything but itself, so coalescing never widens a deletion.
    pub(crate) fn covers(&self, other: &Self) -> bool {
        match (self, other) {
            (
                Self::From {
                    proto: p1,
                    addr: a1,
                    port: s1,
                    via: v1,
                },
                Self::From {
                    proto: p2,
                    addr: a2,
                    port: s2,
                    via: v2,
                },
            ) => (p1, a1, s1) == (p2, a2, s2) && (v1.is_none() || v1 == v2),
            (Self::AllFrom(a1), Self::From { addr: a2, .. } | Self::AllFrom(a2))
            | (Self::AllTo(a1), Self::To { addr: a2, .. } | Self::AllTo(a2)) => a1 == a2,
            _ => self == other,
        }
    }
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))] // the shell executor is Linux-only
fn proto_name(proto: Proto) -> &'static str {
    match proto {
        Proto::Tcp => "tcp",
        Proto::Udp => "udp",
    }
}

/// The `conntrack` arguments that delete what `filter` names. Every option
/// is a filter the kernel applies during one walk of its table.
#[must_use]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))] // the shell executor is Linux-only
pub(crate) fn conntrack_args(filter: &FlowFilter) -> Vec<String> {
    let mut args = vec!["-D".to_owned()];
    match *filter {
        FlowFilter::From {
            proto,
            addr,
            port,
            via,
        } => {
            args.extend(["-p".into(), proto_name(proto).into()]);
            args.extend(["--orig-src".into(), addr.to_string()]);
            args.extend(["--orig-port-src".into(), port.to_string()]);
            if let Some(via) = via {
                args.extend(["--reply-dst".into(), via.ip().to_string()]);
                args.extend(["--reply-port-dst".into(), via.port().to_string()]);
            }
        }
        FlowFilter::To {
            proto,
            addr,
            port,
            public,
            ext,
        } => {
            args.extend(["-p".into(), proto_name(proto).into()]);
            args.extend(["--reply-src".into(), addr.to_string()]);
            args.extend(["--reply-port-src".into(), port.to_string()]);
            if let Some(public) = public {
                args.extend(["--orig-dst".into(), public.to_string()]);
            }
            args.extend(["--orig-port-dst".into(), ext.to_string()]);
        }
        FlowFilter::AllFrom(addr) => {
            args.extend(["--orig-src".into(), addr.to_string()]);
        }
        FlowFilter::AllTo(addr) => {
            args.extend(["--reply-src".into(), addr.to_string()]);
        }
        FlowFilter::Marked(mark) => {
            args.extend(["--mark".into(), format!("{mark:#010x}/{mark:#010x}")]);
        }
    }
    args
}

/// Reads a `conntrack -D` outcome from its stderr: conntrack-tools prints
/// "N flow entries have been deleted." whether or not anything matched (and
/// exits 1 when nothing did, so the status alone cannot tell success). The
/// netns suite pins this wording against the real binary.
///
/// # Errors
///
/// No count line: the reason, redacted (no address, no port).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))] // the shell executor is Linux-only
pub(crate) fn conntrack_outcome(stderr: &str) -> Result<usize, NatPmpError> {
    for line in stderr.lines() {
        if let Some(head) = line.strip_suffix(" flow entries have been deleted.")
            && let Some(count) = head.rsplit(' ').next()
            && let Ok(count) = count.parse::<usize>()
        {
            return Ok(count);
        }
    }
    Err(NatPmpError::Backend(crate::nftables::redact(stderr)))
}

/// The deletion the backend runs once at start to learn whether deletions
/// work here: a loopback source no tunnel flow can carry, so it matches
/// nothing and answers "0 flow entries have been deleted".
pub const PROBE: FlowFilter = FlowFilter::From {
    proto: Proto::Udp,
    addr: Ipv4Addr::new(127, 255, 255, 254),
    port: 9,
    via: None,
};

/// How long the address of a departed client stays named once the deletion
/// of its flows was abandoned, or could not be queued (the tool missing).
/// Its flows then end only by timing out, and until then their packets
/// follow the address: a TCP peer retransmits for about 15 min (Linux,
/// `tcp_retries2` 15), and an idle connection's peer may send keepalive
/// probes from 2 h of idleness for 9 x 75 s more, each refreshing an entry
/// whose established timeout the image sets to 7440 s. 2 h 15 min covers
/// both; a UDP peer that never stops sending is covered by no finite hold.
pub const DEPARTED_HOLD: Duration = Duration::from_secs(8_100);

/// How many times one filter runs before it is abandoned.
pub const MAX_ATTEMPTS: u32 = 5;
/// How long a filter may wait, retries included, before it is abandoned.
pub const MAX_AGE: Duration = Duration::from_secs(120);
/// How many filters may wait for one address. A client changes a mapping at
/// most at its request rate limit, and each change queues at most two
/// filters, so a client within its limit never reaches this; a filter beyond
/// it is abandoned at once.
pub const MAX_PENDING_PER_ADDRESS: usize = 32;
/// The pause the worker takes after each call: at most this many table walks
/// per second, exit-wide.
pub const FLOW_END_SPACING: Duration = Duration::from_millis(250);
/// Bound on one `conntrack` process.
pub const CONNTRACK_COMMAND_TIMEOUT: Duration = Duration::from_secs(10);

/// The pause before the `attempt`-th retry: 1, 2, 4, 8 s.
fn backoff(attempts: u32) -> Duration {
    Duration::from_secs(1 << attempts.saturating_sub(1).min(4))
}

#[derive(Debug, Clone, Copy)]
struct Entry {
    id: u64,
    filter: FlowFilter,
    attempts: u32,
    queued_at: Instant,
    not_before: Instant,
    in_flight: bool,
}

/// What [`FlowEndQueue::push`] did with a filter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pushed {
    /// It waits for the worker.
    Queued,
    /// A waiting filter already names every flow it names.
    Coalesced,
    /// Its address already has [`MAX_PENDING_PER_ADDRESS`] filters waiting.
    Abandoned,
}

/// What [`FlowEndQueue::finish`] did with a filter that ran.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Finished {
    /// It succeeded and left the queue.
    Ended,
    /// It failed and waits for a retry.
    Retry,
    /// It failed for the last time and left the queue.
    Abandoned,
}

/// The deletions waiting for the worker. Pure state, time injected.
#[derive(Debug, Default)]
pub struct FlowEndQueue {
    entries: Vec<Entry>,
    next_id: u64,
    /// The address served last (`None` for an address-less filter), the
    /// pivot of the round.
    last_served: Option<Option<Ipv4Addr>>,
    ended: u64,
    abandoned: u64,
    /// Addresses of departed clients whose flows could not be deleted, kept
    /// named until the instant given (see [`DEPARTED_HOLD`]).
    held: std::collections::HashMap<Ipv4Addr, Instant>,
}

impl FlowEndQueue {
    /// An empty queue.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Queues `filter`, unless a waiting filter already covers it; a waiting
    /// filter it covers leaves the queue in its favour. A filter in flight is
    /// never merged with: it may have walked past the entries this change
    /// left.
    pub fn push(&mut self, filter: FlowFilter, now: Instant) -> Pushed {
        if let Some(entry) = self
            .entries
            .iter_mut()
            .find(|e| !e.in_flight && e.filter.covers(&filter))
        {
            // The new change deserves the whole budget: the waiting entry
            // that now carries it starts over, attempts and age.
            entry.attempts = 0;
            entry.queued_at = now;
            entry.not_before = entry.not_before.min(now);
            return Pushed::Coalesced;
        }
        if let Some(addr) = filter.addr()
            && self
                .entries
                .iter()
                .filter(|e| e.filter.addr() == Some(addr))
                .count()
                >= MAX_PENDING_PER_ADDRESS
        {
            self.abandoned += 1;
            self.hold_if_departure(&filter, now);
            return Pushed::Abandoned;
        }
        self.entries
            .retain(|e| e.in_flight || !filter.covers(&e.filter));
        self.next_id += 1;
        self.entries.push(Entry {
            id: self.next_id,
            filter,
            attempts: 0,
            queued_at: now,
            not_before: now,
            in_flight: false,
        });
        Pushed::Queued
    }

    /// The next filter to run at `now`, marked in flight: the oldest ready
    /// one of the next address in turn after the one served last.
    pub fn take(&mut self, now: Instant) -> Option<(u64, FlowFilter)> {
        let ready = |e: &&Entry| !e.in_flight && e.not_before <= now;
        let mut keys: Vec<Option<Ipv4Addr>> = self
            .entries
            .iter()
            .filter(ready)
            .map(|e| e.filter.addr())
            .collect();
        keys.sort_unstable();
        keys.dedup();
        let key = match self.last_served {
            Some(last) => keys
                .iter()
                .copied()
                .find(|k| *k > last)
                .or_else(|| keys.first().copied()),
            None => keys.first().copied(),
        }?;
        let entry = self
            .entries
            .iter_mut()
            .filter(|e| !e.in_flight && e.not_before <= now && e.filter.addr() == key)
            .min_by_key(|e| e.id)?;
        entry.in_flight = true;
        self.last_served = Some(key);
        Some((entry.id, entry.filter))
    }

    /// Records the outcome of the run of `id` at `now`.
    pub fn finish(&mut self, id: u64, ok: bool, now: Instant) -> Finished {
        let Some(at) = self.entries.iter().position(|e| e.id == id) else {
            return Finished::Ended;
        };
        if ok {
            self.entries.remove(at);
            self.ended += 1;
            return Finished::Ended;
        }
        let entry = &mut self.entries[at];
        entry.attempts += 1;
        entry.in_flight = false;
        if entry.attempts >= MAX_ATTEMPTS
            || now.saturating_duration_since(entry.queued_at) >= MAX_AGE
        {
            let gone = self.entries.remove(at);
            self.abandoned += 1;
            self.hold_if_departure(&gone.filter, now);
            return Finished::Abandoned;
        }
        entry.not_before = now + backoff(entry.attempts);
        Finished::Retry
    }

    /// Abandons every waiting filter older than [`MAX_AGE`] at `now`, and
    /// returns how many: a filter that never gets a turn still ends.
    pub fn expire(&mut self, now: Instant) -> usize {
        let (kept, gone): (Vec<Entry>, Vec<Entry>) = self
            .entries
            .drain(..)
            .partition(|e| e.in_flight || now.saturating_duration_since(e.queued_at) < MAX_AGE);
        self.entries = kept;
        self.abandoned += gone.len() as u64;
        for e in &gone {
            self.hold_if_departure(&e.filter, now);
        }
        self.held.retain(|_, until| *until > now);
        gone.len()
    }

    /// Keeps the address of a departure filter that could not run named for
    /// [`DEPARTED_HOLD`] from `now`: its flows may still deliver to whoever
    /// holds the address next, until they time out.
    pub fn hold_if_departure(&mut self, filter: &FlowFilter, now: Instant) {
        if let FlowFilter::AllFrom(addr) | FlowFilter::AllTo(addr) = *filter {
            let until = now + DEPARTED_HOLD;
            let held = self.held.entry(addr).or_insert(until);
            *held = (*held).max(until);
        }
    }

    /// Puts the filters marked in flight back to waiting, each counted as
    /// one failed attempt: their worker ended before it reported.
    pub fn requeue_in_flight(&mut self, now: Instant) {
        let ids: Vec<u64> = self
            .entries
            .iter()
            .filter(|e| e.in_flight)
            .map(|e| e.id)
            .collect();
        for id in ids {
            self.finish(id, false, now);
        }
    }

    /// When the earliest waiting filter becomes ready, if any waits.
    #[must_use]
    pub fn next_ready_at(&self) -> Option<Instant> {
        self.entries
            .iter()
            .filter(|e| !e.in_flight)
            .map(|e| e.not_before.min(e.queued_at + MAX_AGE))
            .min()
    }

    /// Whether a filter naming `addr` waits or runs at `now`, or a departure
    /// deletion of it was abandoned less than [`DEPARTED_HOLD`] ago.
    #[must_use]
    pub fn names_address(&self, addr: Ipv4Addr, now: Instant) -> bool {
        self.entries.iter().any(|e| e.filter.addr() == Some(addr))
            || self.held.get(&addr).is_some_and(|until| *until > now)
    }

    /// How many filters wait or run.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether nothing waits nor runs.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Filters that succeeded since the start.
    #[must_use]
    pub fn ended_total(&self) -> u64 {
        self.ended
    }

    /// Filters abandoned since the start.
    #[must_use]
    pub fn abandoned_total(&self) -> u64 {
        self.abandoned
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: Ipv4Addr = Ipv4Addr::new(10, 66, 0, 42);
    const B: Ipv4Addr = Ipv4Addr::new(10, 66, 0, 99);
    const PUBLIC: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 1);

    fn to(addr: Ipv4Addr, ext: u16) -> FlowFilter {
        FlowFilter::To {
            proto: Proto::Udp,
            addr,
            port: 40_001,
            public: Some(PUBLIC),
            ext,
        }
    }

    #[test]
    fn a_rewritten_socket_s_flows_are_named_by_source_and_public_endpoint() {
        let f = FlowFilter::From {
            proto: Proto::Udp,
            addr: A,
            port: 40_001,
            via: Some(SocketAddrV4::new(PUBLIC, 60_001)),
        };
        assert_eq!(
            conntrack_args(&f),
            [
                "-D",
                "-p",
                "udp",
                "--orig-src",
                "10.66.0.42",
                "--orig-port-src",
                "40001",
                "--reply-dst",
                "203.0.113.1",
                "--reply-port-dst",
                "60001"
            ]
        );
    }

    #[test]
    fn a_socket_s_flows_are_named_by_its_source_alone() {
        let f = FlowFilter::From {
            proto: Proto::Tcp,
            addr: A,
            port: 40_001,
            via: None,
        };
        assert_eq!(
            conntrack_args(&f),
            [
                "-D",
                "-p",
                "tcp",
                "--orig-src",
                "10.66.0.42",
                "--orig-port-src",
                "40001"
            ]
        );
    }

    #[test]
    fn a_forward_s_flows_are_named_by_reply_source_and_forwarded_port() {
        assert_eq!(
            conntrack_args(&to(A, 60_001)),
            [
                "-D",
                "-p",
                "udp",
                "--reply-src",
                "10.66.0.42",
                "--reply-port-src",
                "40001",
                "--orig-dst",
                "203.0.113.1",
                "--orig-port-dst",
                "60001"
            ]
        );
    }

    #[test]
    fn a_mark_bit_is_matched_alone() {
        assert_eq!(
            conntrack_args(&FlowFilter::Marked(0x0400_0000)),
            ["-D", "--mark", "0x04000000/0x04000000"]
        );
    }

    #[test]
    fn nothing_to_end_is_a_success_and_a_count_is_read() {
        assert_eq!(
            conntrack_outcome(
                "conntrack v1.4.8 (conntrack-tools): 0 flow entries have been deleted.\n"
            )
            .ok(),
            Some(0)
        );
        assert_eq!(
            conntrack_outcome(
                "conntrack v1.4.8 (conntrack-tools): 3 flow entries have been deleted.\n"
            )
            .ok(),
            Some(3)
        );
    }

    #[test]
    fn a_failure_reports_its_reason_and_no_address_nor_port() {
        let err = conntrack_outcome(
            "conntrack v1.4.8 (conntrack-tools): Operation failed: invalid parameters 10.66.0.42 40001\n",
        )
        .expect_err("failure")
        .to_string();
        assert!(err.contains("Operation failed"), "{err}");
        assert!(!err.contains("10.66") && !err.contains("40001"), "{err}");
        assert!(conntrack_outcome("").is_err(), "silence is not a success");
    }

    #[test]
    fn identical_filters_wait_once_and_none_is_ever_widened() {
        let now = Instant::now();
        let mut q = FlowEndQueue::new();
        for ext in 60_000..60_000 + 20 {
            assert_eq!(q.push(to(A, ext), now), Pushed::Queued);
            assert_eq!(q.push(to(A, ext), now), Pushed::Coalesced);
        }
        let mut seen = Vec::new();
        while let Some((id, f)) = q.take(now) {
            seen.push(f);
            q.finish(id, true, now);
        }
        assert_eq!(seen.len(), 20, "one deletion per change, {seen:?}");
        assert!(
            seen.iter().all(|f| matches!(f, FlowFilter::To { port: 40_001, ext, .. } if (60_000..60_020).contains(ext))),
            "every deletion is exactly one the changes asked for: {seen:?}"
        );
    }

    #[test]
    fn a_socket_wide_deletion_absorbs_a_scoped_one_of_the_same_socket_only() {
        let now = Instant::now();
        let mut q = FlowEndQueue::new();
        let scoped = FlowFilter::From {
            proto: Proto::Udp,
            addr: A,
            port: 40_001,
            via: Some(SocketAddrV4::new(PUBLIC, 60_001)),
        };
        let wide = FlowFilter::From {
            proto: Proto::Udp,
            addr: A,
            port: 40_001,
            via: None,
        };
        let other_socket = FlowFilter::From {
            proto: Proto::Udp,
            addr: A,
            port: 40_002,
            via: Some(SocketAddrV4::new(PUBLIC, 60_002)),
        };
        q.push(scoped, now);
        q.push(other_socket, now);
        q.push(wide, now);
        assert_eq!(q.push(scoped, now), Pushed::Coalesced);
        assert_eq!(q.len(), 2, "{q:?}");
    }

    #[test]
    fn a_filter_in_flight_keeps_its_address_named_until_it_succeeds() {
        let now = Instant::now();
        let mut q = FlowEndQueue::new();
        q.push(to(A, 60_001), now);
        let (id, _) = q.take(now).expect("ready");
        assert!(
            q.names_address(A, now),
            "while the deletion runs the stale flow may still exist: the address stays claimed"
        );
        assert_eq!(q.finish(id, true, now), Finished::Ended);
        assert!(!q.names_address(A, now));
        assert_eq!(q.ended_total(), 1);
    }

    #[test]
    fn a_failing_filter_backs_off_then_is_abandoned_and_frees_its_address() {
        let t0 = Instant::now();
        let mut q = FlowEndQueue::new();
        q.push(to(A, 60_001), t0);
        let mut now = t0;
        for attempt in 1..MAX_ATTEMPTS {
            let (id, _) = q.take(now).expect("ready");
            assert_eq!(q.finish(id, false, now), Finished::Retry);
            assert!(q.take(now).is_none(), "attempt {attempt} backs off");
            assert!(q.names_address(A, now));
            now = q.next_ready_at().expect("waits");
        }
        let (id, _) = q.take(now).expect("last attempt");
        assert_eq!(q.finish(id, false, now), Finished::Abandoned);
        assert!(!q.names_address(A, now));
        assert_eq!(q.abandoned_total(), 1);
    }

    #[test]
    fn a_filter_older_than_the_bound_is_abandoned_even_without_a_turn() {
        let t0 = Instant::now();
        let mut q = FlowEndQueue::new();
        q.push(to(A, 60_001), t0);
        assert_eq!(q.expire(t0 + MAX_AGE - Duration::from_secs(1)), 0);
        assert_eq!(q.expire(t0 + MAX_AGE), 1);
        assert!(!q.names_address(A, t0 + MAX_AGE));
        assert_eq!(q.abandoned_total(), 1);
    }

    #[test]
    fn a_departed_client_s_address_stays_held_when_its_deletion_is_abandoned() {
        // A mapping change's filter frees its address when abandoned (the
        // forward guard covers what it leaves); a departure's does not, its
        // flows reach whoever holds the address next until they time out.
        let t0 = Instant::now();
        let mut q = FlowEndQueue::new();
        q.push(FlowFilter::AllFrom(A), t0);
        let gone = t0 + MAX_AGE;
        assert_eq!(q.expire(gone), 1);
        assert!(q.names_address(A, gone));
        assert!(q.names_address(A, gone + DEPARTED_HOLD - Duration::from_secs(1)));
        assert!(!q.names_address(A, gone + DEPARTED_HOLD));
    }

    #[test]
    fn an_address_s_backlog_is_capped_and_the_rest_abandoned_at_once() {
        let now = Instant::now();
        let mut q = FlowEndQueue::new();
        for i in 0..MAX_PENDING_PER_ADDRESS {
            assert_eq!(q.push(to(A, 60_000 + i as u16), now), Pushed::Queued);
        }
        assert_eq!(q.push(to(A, 61_000), now), Pushed::Abandoned);
        assert_eq!(q.abandoned_total(), 1);
        assert_eq!(
            q.push(to(B, 61_000), now),
            Pushed::Queued,
            "another address is not affected"
        );
    }

    #[test]
    fn addresses_are_served_in_turn_so_a_busy_client_cannot_delay_another() {
        let now = Instant::now();
        let mut q = FlowEndQueue::new();
        for i in 0..20 {
            q.push(to(A, 60_000 + i), now);
        }
        q.push(to(B, 61_000), now);
        let mut order = Vec::new();
        for _ in 0..3 {
            let (id, f) = q.take(now).expect("ready");
            order.push(f.addr());
            q.finish(id, true, now);
        }
        assert!(
            order[..2].contains(&Some(B)),
            "B's single deletion runs within one turn of A's twenty: {order:?}"
        );
    }

    #[test]
    fn a_change_merged_into_a_failing_entry_restarts_its_budget() {
        let t0 = Instant::now();
        let mut q = FlowEndQueue::new();
        q.push(to(A, 60_001), t0);
        for _ in 1..MAX_ATTEMPTS {
            let (id, _) = q.take(q.next_ready_at().expect("waits")).expect("ready");
            q.finish(id, false, t0);
        }
        let later = t0 + Duration::from_secs(100);
        assert_eq!(q.push(to(A, 60_001), later), Pushed::Coalesced);
        let (id, _) = q.take(later).expect("ready at once");
        assert_eq!(
            q.finish(id, false, later),
            Finished::Retry,
            "the new change is not abandoned on the old one's spent attempts"
        );
        assert_eq!(
            q.expire(later + Duration::from_secs(60)),
            0,
            "nor on its age"
        );
    }

    #[test]
    fn a_filter_whose_worker_died_waits_again() {
        let now = Instant::now();
        let mut q = FlowEndQueue::new();
        q.push(to(A, 60_001), now);
        q.take(now).expect("in flight");
        q.requeue_in_flight(now);
        assert!(q.names_address(A, now));
        let ready = q.next_ready_at().expect("waits again");
        assert!(q.take(ready).is_some(), "and runs at its next turn");
    }

    #[test]
    fn a_departed_client_s_flows_are_named_by_its_address_alone() {
        assert_eq!(
            conntrack_args(&FlowFilter::AllFrom(A)),
            ["-D", "--orig-src", "10.66.0.42"]
        );
        assert_eq!(
            conntrack_args(&FlowFilter::AllTo(A)),
            ["-D", "--reply-src", "10.66.0.42"]
        );
        assert!(FlowFilter::AllFrom(A).covers(&FlowFilter::From {
            proto: Proto::Udp,
            addr: A,
            port: 1,
            via: None
        }));
        assert!(FlowFilter::AllTo(A).covers(&to(A, 60_001)));
        assert!(!FlowFilter::AllTo(A).covers(&to(B, 60_001)));
    }
}
