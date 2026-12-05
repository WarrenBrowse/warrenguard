//! Ending the kernel's translations: deleting a live socket's flows when its
//! mapping's translation changes, and marking a departed holder's flows dead.
//!
//! Conntrack fixes a flow's NAT at its first packet and keeps it for the life
//! of the flow, and every packet of the flow refreshes it. When a client
//! changes a mapping (consent given or withdrawn, public port moved, mapping
//! deleted), a socket that keeps talking to the same peers keeps the OLD
//! translation for as long as it talks: those flows are deleted, so the
//! socket's next packet takes the current one.
//!
//! An entry also holds its public port toward its remote: the kernel never
//! gives another flow a port whose reply tuple an entry holds. Deleting the
//! entry of a flow whose remote keeps sending frees that port, and another
//! session's new flow toward the same remote can draw it and receive what the
//! remote sends. So a departed holder's flows (the cleaning of a released
//! tunnel address, the start of a new process) are never deleted: they are
//! marked dead ([`crate::nftables::CT_MARK_DEAD`]) and the dead-flow guard
//! ([`crate::nftables::render_dead_flow_guard`]) drops every packet of them,
//! while their entries keep their ports for as long as their remotes send.
//! The flows forwarded through a mapping that left are neither deleted nor
//! marked: the forward guard (`natpmp_mapping_guard`, in both modes) already
//! drops them, and the identical mapping granted again brings them back.
//!
//! An operation commits its `nft` change, then queues the filters naming what
//! that change rewrote, and returns: no NAT-PMP request waits on a table walk.
//! One worker per backend ([`crate::nftables::NftablesBackend`] starts it, in
//! both modes) is the only caller of the `conntrack` tool. It serves the
//! waiting filters by [`Lane`], the highest first: what a resync gave consent
//! to, then what a client deleted, then what a client's change rewrote, then
//! the cleaning of a tunnel address before it serves another key. Within a lane it serves the waiting addresses in turn, one call at a
//! time, so a client that changes its mappings in a loop delays another
//! client's deletion in the same lane by at most one call per address waiting
//! ahead of it, and never delays a reap.
//!
//! Every filter names the requester's own tunnel address, which the engine's
//! inner-source check has already proven, and no filter is wider than the
//! change it comes from. An address stays named ([`FlowEndQueue::names_address`])
//! from the moment a filter naming it is queued until that filter succeeded or
//! was abandoned, in flight included, so a deployer that reuses tunnel
//! addresses keeps it meanwhile. Abandoning is bounded
//! ([`MAX_ATTEMPTS`], [`MAX_AGE`], [`MAX_PENDING_PER_ADDRESS`]) and safe because
//! of the guards.

use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::{Duration, Instant};

use crate::{NatPmpError, Proto};

/// The kernel flows one call ends: deleted for a live socket's own flows
/// ([`FlowFilter::From`]), marked dead for every other filter
/// ([`FlowFilter::marks_dead`]).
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
    /// Every flow originated by the tunnel addresses in `addr / len`. Run
    /// once at start, before the pool hands out its first address.
    Prefix {
        /// The prefix's network address, IPv4 or IPv6.
        addr: std::net::IpAddr,
        /// Its length.
        len: u8,
    },
    /// Every flow the exit translated with a DNAT, in one family: on an exit
    /// the only DNAT is the forwards', so this is every flow that reached a
    /// tunnel address from outside. Run once at start with
    /// [`FlowFilter::Prefix`]: the tool takes a prefix only for the original
    /// source, which these flows do not have in the pool. It matches the
    /// live flows of every session too, so it runs only before the first
    /// session.
    DnatIn {
        /// IPv6 rather than IPv4.
        v6: bool,
    },
    /// Every flow a tunnel address originated: its masqueraded flows, and the
    /// hairpins it opened. With [`FlowFilter::ReplyHost`], what cleans a
    /// released address before it serves another key.
    OrigHost(Ipv4Addr),
    /// Every flow whose replies come from a tunnel address: what reached it
    /// through a forward, and the hairpins into its forwards.
    ReplyHost(Ipv4Addr),
}

/// The priority of a queued filter, the highest first. A filter waits behind
/// every ready filter of a higher lane.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Lane {
    /// What the exit changed on its own: a resync or a rebuild that gave a
    /// socket its consent. Never abandoned for its age, only after
    /// [`MAX_ATTEMPTS`] failed calls.
    Reap,
    /// What a client deleted.
    Release,
    /// What a client's change rewrote: consent given or withdrawn, a new
    /// public port, a refresh. A client controls how many it makes, within
    /// its request budget.
    Change,
    /// The cleaning of a released tunnel address before another key gets it
    /// ([`FlowFilter::OrigHost`], [`FlowFilter::ReplyHost`]). Run when nothing
    /// else is ready, and also once [`CLEAN_SHARE`] calls of any higher lane
    /// ran past it; like a reap, never abandoned for its age.
    Clean,
}

impl Lane {
    /// Whether a filter of this lane is abandoned once it waited
    /// [`MAX_AGE`].
    fn ages_out(self) -> bool {
        matches!(self, Self::Release | Self::Change)
    }
}

impl FlowFilter {
    /// The tunnel address the filter is confined to, if any: the address a
    /// deployer keeps claimed while the deletion has not run.
    #[must_use]
    pub fn addr(&self) -> Option<Ipv4Addr> {
        match self {
            Self::From { addr, .. } | Self::OrigHost(addr) | Self::ReplyHost(addr) => Some(*addr),
            Self::Prefix { .. } | Self::DnatIn { .. } => None,
        }
    }

    /// Whether the filter's flows are marked dead rather than deleted. Only
    /// a live socket's own flows are deleted, because that socket needs its
    /// 5-tuple back; every other filter names departed flows, whose entries
    /// must keep holding their public ports.
    #[must_use]
    pub fn marks_dead(&self) -> bool {
        !matches!(self, Self::From { .. })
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

/// The `conntrack` arguments that end what `filter` names: `-D` for a live
/// socket's flows, `-U` setting [`crate::nftables::CT_MARK_DEAD`] (and no
/// other bit) with a [`DEAD_FLOW_TIMEOUT`] for every other filter. Every
/// option is a filter the tool applies during one dump of the table.
#[must_use]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))] // the shell executor is Linux-only
pub(crate) fn conntrack_args(filter: &FlowFilter) -> Vec<String> {
    let verb = if filter.marks_dead() { "-U" } else { "-D" };
    let mut args = vec![verb.to_owned()];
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
        FlowFilter::Prefix { addr, len } => {
            if addr.is_ipv6() {
                args.extend(["-f".into(), "ipv6".into()]);
            }
            args.extend(["--orig-src".into(), format!("{addr}/{len}")]);
        }
        FlowFilter::DnatIn { v6 } => {
            if v6 {
                args.extend(["-f".into(), "ipv6".into()]);
            }
            args.push("--dst-nat".into());
        }
        FlowFilter::OrigHost(addr) => {
            args.extend(["--orig-src".into(), addr.to_string()]);
        }
        FlowFilter::ReplyHost(addr) => {
            args.extend(["--reply-src".into(), addr.to_string()]);
        }
    }
    if filter.marks_dead() {
        let dead = crate::nftables::CT_MARK_DEAD;
        args.extend(["--mark".into(), format!("{dead:#010x}/{dead:#010x}")]);
        args.extend(["--timeout".into(), DEAD_FLOW_TIMEOUT.as_secs().to_string()]);
    }
    args
}

/// Reads a `conntrack -D` or `-U` outcome from its stderr: conntrack-tools
/// prints "N flow entries have been deleted." (or "updated.") whether or not
/// anything matched, and exits 1 when nothing did, so the status alone cannot
/// tell success. The netns suite pins this wording against the real binary.
///
/// # Errors
///
/// No count line: the reason, redacted (no address, no port).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))] // the shell executor is Linux-only
pub(crate) fn conntrack_outcome(stderr: &str) -> Result<usize, NatPmpError> {
    for line in stderr.lines() {
        if let Some(head) = line
            .strip_suffix(" flow entries have been deleted.")
            .or_else(|| line.strip_suffix(" flow entries have been updated."))
            && let Some(count) = head.rsplit(' ').next()
            && let Ok(count) = count.parse::<usize>()
        {
            return Ok(count);
        }
    }
    Err(NatPmpError::Backend(crate::nftables::redact(stderr)))
}

/// The marking the backend runs at start to learn whether the tool works
/// here: a loopback source no tunnel flow can carry, so it matches nothing
/// and answers "0 flow entries have been updated". A marking needs the same
/// netlink access a deletion does.
pub const PROBE: FlowFilter = FlowFilter::OrigHost(Ipv4Addr::new(127, 255, 255, 254));

/// The timeout a dead entry is given when it is marked: the UDP stream
/// timeout of the exit image. A remote that keeps sending refreshes the entry
/// to its state's timeout at each packet, so the entry, and the public port it
/// holds, last for as long as the remote sends; one whose remote went silent
/// dies within this, a TCP one included, instead of holding its slot for the
/// established timeout.
pub const DEAD_FLOW_TIMEOUT: Duration = Duration::from_secs(120);

/// How many times one filter runs before it is abandoned.
pub const MAX_ATTEMPTS: u32 = 5;
/// How long a filter of a [`Lane`] that ages out may wait, retries included,
/// before it is abandoned.
pub const MAX_AGE: Duration = Duration::from_secs(120);
/// How many filters may wait for one address; a filter beyond it is
/// abandoned at once. A client within its request budget (12 changes a
/// minute) queues at most two filters per change, so up to 24 a minute, and
/// a filter of its own waits up to [`MAX_AGE`]: a client that keeps changing
/// its mappings while the worker is busy reaches this and loses its own
/// excess, which the guard covers. No other client's filters count.
pub const MAX_PENDING_PER_ADDRESS: usize = 32;
/// The pause the worker takes after each call: at most this many table walks
/// per second, exit-wide.
pub const FLOW_END_SPACING: Duration = Duration::from_millis(250);
/// Bound on one `conntrack` process.
pub const CONNTRACK_COMMAND_TIMEOUT: Duration = Duration::from_secs(10);
/// The reason a `conntrack` call cut short by its bound reports: the one
/// failure the start-up deletion runs again.
pub const CONNTRACK_TIMED_OUT: &str = "conntrack timed out";
/// How many calls of a higher lane, whichever, may run while a cleaning waits
/// before the worker gives it one. A walk of a full table takes about 1.25 s
/// and the worker pauses 0.25 s after it, so under lanes kept full, reaps
/// included (a client feeds them by leaving its mappings behind), a cleaning
/// still gets one call in three: one address cleaned every 9 s (two calls
/// each). A reap or a client's change then waits at most one call, about
/// 1.5 s, which costs nothing: every filter of a higher lane follows an `nft`
/// change that already took the mapping's elements out, and the forward
/// guard drops every packet of a flow whose live, rewrite or liveness element
/// is gone (forwarded, rewritten and hairpin flows alike), so the flows those
/// filters end deliver nothing while they wait.
pub const CLEAN_SHARE: u32 = 2;
/// How many calls in a row may fail before the worker holds the tool
/// unavailable, drops what waits, and tries it again every
/// [`REPROBE_INTERVAL`]: two filters' worth of attempts, so one filter the
/// kernel refuses does not take the tool out.
pub const FAILURES_BEFORE_UNAVAILABLE: u32 = 2 * MAX_ATTEMPTS;
/// While the tool cannot run, how often the worker tries it again.
pub const REPROBE_INTERVAL: Duration = Duration::from_secs(60);

/// The pause before the `attempt`-th retry: 1, 2, 4, 8 s.
fn backoff(attempts: u32) -> Duration {
    Duration::from_secs(1 << attempts.saturating_sub(1).min(4))
}

#[derive(Debug, Clone, Copy)]
struct Entry {
    id: u64,
    filter: FlowFilter,
    lane: Lane,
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
    /// Calls of higher lanes run while a cleaning was ready, since the last
    /// cleaning call ([`CLEAN_SHARE`]).
    passed_clean: u32,
}

impl FlowEndQueue {
    /// An empty queue.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Queues `filter` in `lane`, unless a waiting filter already covers it;
    /// a waiting filter it covers leaves the queue in its favour. Either way
    /// the filter that stays takes the higher of the two lanes. A filter in
    /// flight is never merged with: it may have walked past the entries this
    /// change left.
    pub fn push(&mut self, filter: FlowFilter, lane: Lane, now: Instant) -> Pushed {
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
            entry.lane = entry.lane.min(lane);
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
            return Pushed::Abandoned;
        }
        let lane = self
            .entries
            .iter()
            .filter(|e| !e.in_flight && filter.covers(&e.filter))
            .map(|e| e.lane)
            .fold(lane, Lane::min);
        self.entries
            .retain(|e| e.in_flight || !filter.covers(&e.filter));
        self.next_id += 1;
        self.entries.push(Entry {
            id: self.next_id,
            filter,
            lane,
            attempts: 0,
            queued_at: now,
            not_before: now,
            in_flight: false,
        });
        Pushed::Queued
    }

    /// The next filter to run at `now`, marked in flight: in the highest lane
    /// with a ready filter, the oldest ready one of the next address in turn
    /// after the one served last; except that a ready cleaning gets its turn
    /// once [`CLEAN_SHARE`] calls of higher lanes, whichever, ran past it.
    pub fn take(&mut self, now: Instant) -> Option<(u64, FlowFilter, Lane)> {
        let clean_waits = self
            .entries
            .iter()
            .any(|e| !e.in_flight && e.not_before <= now && e.lane == Lane::Clean);
        let highest = self
            .entries
            .iter()
            .filter(|e| !e.in_flight && e.not_before <= now)
            .map(|e| e.lane)
            .min()?;
        let lane = if clean_waits && self.passed_clean >= CLEAN_SHARE {
            Lane::Clean
        } else {
            highest
        };
        if lane == Lane::Clean {
            self.passed_clean = 0;
        } else if clean_waits {
            self.passed_clean += 1;
        }
        let ready = |e: &&Entry| !e.in_flight && e.not_before <= now && e.lane == lane;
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
            .filter(|e| {
                !e.in_flight && e.not_before <= now && e.lane == lane && e.filter.addr() == key
            })
            .min_by_key(|e| e.id)?;
        entry.in_flight = true;
        self.last_served = Some(key);
        Some((entry.id, entry.filter, entry.lane))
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
            || (entry.lane.ages_out() && now.saturating_duration_since(entry.queued_at) >= MAX_AGE)
        {
            self.entries.remove(at);
            self.abandoned += 1;
            return Finished::Abandoned;
        }
        entry.not_before = now + backoff(entry.attempts);
        Finished::Retry
    }

    /// Abandons every waiting filter of a lane that ages out older than
    /// [`MAX_AGE`] at `now`, and returns how many: a filter that never gets a
    /// turn still ends. A reap or a cleaning waits for its turn.
    pub fn expire(&mut self, now: Instant) -> usize {
        let (kept, gone): (Vec<Entry>, Vec<Entry>) = self.entries.drain(..).partition(|e| {
            e.in_flight
                || !e.lane.ages_out()
                || now.saturating_duration_since(e.queued_at) < MAX_AGE
        });
        self.entries = kept;
        self.abandoned += gone.len() as u64;
        gone.len()
    }

    /// Abandons every filter, in flight included, and returns them: the tool
    /// stopped working, and nothing waits for a deletion that cannot run.
    pub fn abandon_all(&mut self) -> Vec<FlowFilter> {
        let gone: Vec<FlowFilter> = self.entries.drain(..).map(|e| e.filter).collect();
        self.abandoned += gone.len() as u64;
        gone
    }

    /// Drops the waiting filters equal to `filter`: the change they follow
    /// was undone (the identical mapping granted again) before they ran, and
    /// running them now would end the new mapping's flows. One in flight
    /// cannot be stopped.
    pub fn cancel(&mut self, filter: &FlowFilter) {
        self.entries.retain(|e| e.in_flight || e.filter != *filter);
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
            .map(|e| {
                if e.lane.ages_out() {
                    e.not_before.min(e.queued_at + MAX_AGE)
                } else {
                    e.not_before
                }
            })
            .min()
    }

    /// Whether a filter naming `addr` waits or runs.
    #[must_use]
    pub fn names_address(&self, addr: Ipv4Addr) -> bool {
        self.entries.iter().any(|e| e.filter.addr() == Some(addr))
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

    /// The rewritten flows of socket `addr:40001` that left from public
    /// port `ext`: a client change's deletion.
    fn rewritten(addr: Ipv4Addr, ext: u16) -> FlowFilter {
        FlowFilter::From {
            proto: Proto::Udp,
            addr,
            port: 40_001,
            via: Some(SocketAddrV4::new(PUBLIC, ext)),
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
            assert_eq!(q.push(rewritten(A, ext), Lane::Change, now), Pushed::Queued);
            assert_eq!(
                q.push(rewritten(A, ext), Lane::Change, now),
                Pushed::Coalesced
            );
        }
        let mut seen = Vec::new();
        while let Some((id, f, _)) = q.take(now) {
            seen.push(f);
            q.finish(id, true, now);
        }
        assert_eq!(seen.len(), 20, "one deletion per change, {seen:?}");
        assert!(
            seen.iter().all(|f| matches!(f, FlowFilter::From { port: 40_001, via: Some(via), .. } if (60_000..60_020).contains(&via.port()))),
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
        q.push(scoped, Lane::Change, now);
        q.push(other_socket, Lane::Change, now);
        q.push(wide, Lane::Change, now);
        assert_eq!(q.push(scoped, Lane::Change, now), Pushed::Coalesced);
        assert_eq!(q.len(), 2, "{q:?}");
    }

    #[test]
    fn a_filter_in_flight_keeps_its_address_named_until_it_succeeds() {
        let now = Instant::now();
        let mut q = FlowEndQueue::new();
        q.push(rewritten(A, 60_001), Lane::Change, now);
        let (id, _, _) = q.take(now).expect("ready");
        assert!(
            q.names_address(A),
            "while the deletion runs the stale flow may still exist: the address stays claimed"
        );
        assert_eq!(q.finish(id, true, now), Finished::Ended);
        assert!(!q.names_address(A));
        assert_eq!(q.ended_total(), 1);
    }

    #[test]
    fn a_failing_filter_backs_off_then_is_abandoned_and_frees_its_address() {
        let t0 = Instant::now();
        let mut q = FlowEndQueue::new();
        q.push(rewritten(A, 60_001), Lane::Change, t0);
        let mut now = t0;
        for attempt in 1..MAX_ATTEMPTS {
            let (id, _, _) = q.take(now).expect("ready");
            assert_eq!(q.finish(id, false, now), Finished::Retry);
            assert!(q.take(now).is_none(), "attempt {attempt} backs off");
            assert!(q.names_address(A));
            now = q.next_ready_at().expect("waits");
        }
        let (id, _, _) = q.take(now).expect("last attempt");
        assert_eq!(q.finish(id, false, now), Finished::Abandoned);
        assert!(!q.names_address(A));
        assert_eq!(q.abandoned_total(), 1);
    }

    #[test]
    fn a_filter_older_than_the_bound_is_abandoned_even_without_a_turn() {
        let t0 = Instant::now();
        let mut q = FlowEndQueue::new();
        q.push(rewritten(A, 60_001), Lane::Change, t0);
        assert_eq!(q.expire(t0 + MAX_AGE - Duration::from_secs(1)), 0);
        assert_eq!(q.expire(t0 + MAX_AGE), 1);
        assert!(!q.names_address(A));
        assert_eq!(q.abandoned_total(), 1);
    }

    #[test]
    fn an_address_s_backlog_is_capped_and_the_rest_abandoned_at_once() {
        let now = Instant::now();
        let mut q = FlowEndQueue::new();
        for i in 0..MAX_PENDING_PER_ADDRESS {
            assert_eq!(
                q.push(rewritten(A, 60_000 + i as u16), Lane::Change, now),
                Pushed::Queued
            );
        }
        assert_eq!(
            q.push(rewritten(A, 61_000), Lane::Change, now),
            Pushed::Abandoned
        );
        assert_eq!(q.abandoned_total(), 1);
        assert_eq!(
            q.push(rewritten(B, 61_000), Lane::Change, now),
            Pushed::Queued,
            "another address is not affected"
        );
    }

    #[test]
    fn addresses_are_served_in_turn_so_a_busy_client_cannot_delay_another() {
        let now = Instant::now();
        let mut q = FlowEndQueue::new();
        for i in 0..20 {
            q.push(rewritten(A, 60_000 + i), Lane::Change, now);
        }
        q.push(rewritten(B, 61_000), Lane::Change, now);
        let mut order = Vec::new();
        for _ in 0..3 {
            let (id, f, _) = q.take(now).expect("ready");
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
        q.push(rewritten(A, 60_001), Lane::Change, t0);
        for _ in 1..MAX_ATTEMPTS {
            let (id, _, _) = q.take(q.next_ready_at().expect("waits")).expect("ready");
            q.finish(id, false, t0);
        }
        let later = t0 + Duration::from_secs(100);
        assert_eq!(
            q.push(rewritten(A, 60_001), Lane::Change, later),
            Pushed::Coalesced
        );
        let (id, _, _) = q.take(later).expect("ready at once");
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
        q.push(rewritten(A, 60_001), Lane::Change, now);
        q.take(now).expect("in flight");
        q.requeue_in_flight(now);
        assert!(q.names_address(A));
        let ready = q.next_ready_at().expect("waits again");
        assert!(q.take(ready).is_some(), "and runs at its next turn");
    }

    #[test]
    fn a_pool_prefix_is_marked_dead_both_ways_in_its_family() {
        let v4 = FlowFilter::Prefix {
            addr: std::net::IpAddr::V4(Ipv4Addr::new(10, 66, 0, 0)),
            len: 16,
        };
        assert_eq!(
            conntrack_args(&v4),
            [
                "-U",
                "--orig-src",
                "10.66.0.0/16",
                "--mark",
                "0x08000000/0x08000000",
                "--timeout",
                "120"
            ]
        );
        let v6 = FlowFilter::Prefix {
            addr: "fdcc:f:1::".parse().expect("v6"),
            len: 64,
        };
        assert_eq!(
            conntrack_args(&v6),
            [
                "-U",
                "-f",
                "ipv6",
                "--orig-src",
                "fdcc:f:1::/64",
                "--mark",
                "0x08000000/0x08000000",
                "--timeout",
                "120"
            ]
        );
        assert_eq!(
            conntrack_args(&FlowFilter::DnatIn { v6: true }),
            [
                "-U",
                "-f",
                "ipv6",
                "--dst-nat",
                "--mark",
                "0x08000000/0x08000000",
                "--timeout",
                "120"
            ]
        );
        assert_eq!(v4.addr(), None, "it claims no address");
    }

    #[test]
    fn a_released_address_is_marked_dead_by_its_source_and_by_its_replies() {
        assert_eq!(
            conntrack_args(&FlowFilter::OrigHost(A)),
            [
                "-U",
                "--orig-src",
                "10.66.0.42",
                "--mark",
                "0x08000000/0x08000000",
                "--timeout",
                "120"
            ]
        );
        assert_eq!(
            conntrack_args(&FlowFilter::ReplyHost(A)),
            [
                "-U",
                "--reply-src",
                "10.66.0.42",
                "--mark",
                "0x08000000/0x08000000",
                "--timeout",
                "120"
            ]
        );
        assert_eq!(
            FlowFilter::OrigHost(A).addr(),
            Some(A),
            "it claims the address"
        );
    }

    #[test]
    fn only_a_live_socket_s_own_flows_are_deleted() {
        let socket = FlowFilter::From {
            proto: Proto::Udp,
            addr: A,
            port: 40_001,
            via: None,
        };
        assert!(!socket.marks_dead(), "the socket needs its 5-tuple back");
        for departed in [
            FlowFilter::OrigHost(A),
            FlowFilter::ReplyHost(A),
            FlowFilter::DnatIn { v6: false },
            FlowFilter::Prefix {
                addr: std::net::IpAddr::V4(Ipv4Addr::new(10, 66, 0, 0)),
                len: 16,
            },
        ] {
            assert!(
                departed.marks_dead(),
                "{departed:?}: deleting it would free its public port to another key"
            );
        }
    }

    #[test]
    fn an_update_count_is_read_like_a_deletion_count() {
        assert_eq!(
            conntrack_outcome(
                "conntrack v1.4.9 (conntrack-tools): 0 flow entries have been updated.\n"
            )
            .ok(),
            Some(0)
        );
        assert_eq!(
            conntrack_outcome(
                "conntrack v1.4.9 (conntrack-tools): 7 flow entries have been updated.\n"
            )
            .ok(),
            Some(7)
        );
    }

    #[test]
    fn the_probe_marks_a_loopback_address_no_tunnel_flow_carries() {
        assert!(PROBE.marks_dead(), "it proves the marking path");
        assert_eq!(
            conntrack_args(&PROBE),
            [
                "-U",
                "--orig-src",
                "127.255.255.254",
                "--mark",
                "0x08000000/0x08000000",
                "--timeout",
                "120"
            ]
        );
    }

    #[test]
    fn the_lanes_run_reap_then_release_then_change_and_a_cleaning_gets_its_share() {
        let now = Instant::now();
        let mut q = FlowEndQueue::new();
        for i in 0..30u8 {
            let attacker = Ipv4Addr::new(10, 66, 1, i);
            q.push(rewritten(attacker, 60_000), Lane::Change, now);
        }
        q.push(FlowFilter::OrigHost(B), Lane::Clean, now);
        q.push(FlowFilter::ReplyHost(B), Lane::Clean, now);
        q.push(rewritten(A, 61_000), Lane::Release, now);
        let mut order = Vec::new();
        for call in 0..12 {
            // Pushed when the cleaning's share is due: the cleaning runs, the
            // reap at the next call.
            if call == 5 {
                q.push(rewritten(B, 62_000), Lane::Reap, now);
            }
            let (id, f, lane) = q.take(now).expect("ready");
            order.push((f, lane));
            q.finish(id, true, now);
        }
        assert_eq!(
            order[0],
            (rewritten(A, 61_000), Lane::Release),
            "the release first"
        );
        assert_eq!(order[5].1, Lane::Clean, "the cleaning's share: {order:?}");
        assert_eq!(
            order[6],
            (rewritten(B, 62_000), Lane::Reap),
            "a reap waits at most one call: {order:?}"
        );
        let cleans: Vec<usize> = order
            .iter()
            .enumerate()
            .filter(|(_, (_, lane))| *lane == Lane::Clean)
            .map(|(i, _)| i)
            .collect();
        let share = CLEAN_SHARE as usize;
        assert_eq!(cleans.len(), 2, "the cleaning completed: {order:?}");
        assert!(
            cleans[1] <= 2 * (share + 1) + 1,
            "the cleaning took {} calls under a full change lane",
            cleans[1] + 1
        );
    }

    #[test]
    fn a_reap_lane_kept_full_cannot_starve_a_cleaning_and_no_reap_waits_more_than_one_call() {
        // A client leaves mappings behind as fast as its budget allows, and
        // their reaps keep the highest lane ready for the whole run.
        let now = Instant::now();
        let mut q = FlowEndQueue::new();
        for i in 0..40u8 {
            q.push(
                rewritten(Ipv4Addr::new(10, 66, 4, i), 60_000),
                Lane::Reap,
                now,
            );
        }
        q.push(FlowFilter::OrigHost(B), Lane::Clean, now);
        q.push(FlowFilter::ReplyHost(B), Lane::Clean, now);
        let share = CLEAN_SHARE as usize;
        let mut lanes = Vec::new();
        for _ in 0..20 {
            let (id, _, lane) = q.take(now).expect("ready");
            lanes.push(lane);
            q.finish(id, true, now);
        }
        let cleans: Vec<usize> = lanes
            .iter()
            .enumerate()
            .filter(|(_, l)| **l == Lane::Clean)
            .map(|(i, _)| i)
            .collect();
        assert_eq!(cleans.len(), 2, "the cleaning completed: {lanes:?}");
        assert!(cleans[1] < 2 * (share + 1), "{lanes:?}");
        assert!(
            lanes.windows(2).all(|w| w != [Lane::Clean, Lane::Clean]),
            "a reap never waits more than one call: {lanes:?}"
        );
    }

    #[test]
    fn a_reap_and_a_cleaning_wait_for_their_turn_however_long_while_changes_age_out() {
        let t0 = Instant::now();
        let mut q = FlowEndQueue::new();
        q.push(rewritten(A, 60_001), Lane::Reap, t0);
        q.push(FlowFilter::OrigHost(B), Lane::Clean, t0);
        q.push(rewritten(B, 60_002), Lane::Change, t0);
        q.push(rewritten(B, 60_003), Lane::Release, t0);
        let late = t0 + MAX_AGE * 10;
        assert_eq!(q.expire(late), 2, "the change and the release aged out");
        let (id, f, _) = q.take(late).expect("the reap still waits");
        assert_eq!(f, rewritten(A, 60_001));
        q.finish(id, true, late);
        let (_, f, _) = q.take(late).expect("the cleaning still waits");
        assert_eq!(f, FlowFilter::OrigHost(B));
    }

    #[test]
    fn a_reap_that_keeps_failing_is_abandoned_after_its_attempts() {
        let t0 = Instant::now();
        let mut q = FlowEndQueue::new();
        q.push(rewritten(A, 60_001), Lane::Reap, t0);
        let mut now = t0 + MAX_AGE * 2;
        for attempt in 1..MAX_ATTEMPTS {
            let (id, _, _) = q.take(now).expect("ready");
            assert_eq!(
                q.finish(id, false, now),
                Finished::Retry,
                "attempt {attempt}"
            );
            now = q.next_ready_at().expect("waits");
        }
        let (id, _, _) = q.take(now).expect("last attempt");
        assert_eq!(q.finish(id, false, now), Finished::Abandoned);
    }

    #[test]
    fn a_change_covered_by_a_reap_takes_the_reap_s_lane() {
        let now = Instant::now();
        let mut q = FlowEndQueue::new();
        let wide = FlowFilter::From {
            proto: Proto::Udp,
            addr: A,
            port: 40_001,
            via: None,
        };
        let scoped = FlowFilter::From {
            proto: Proto::Udp,
            addr: A,
            port: 40_001,
            via: Some(SocketAddrV4::new(PUBLIC, 60_001)),
        };
        q.push(scoped, Lane::Reap, now);
        q.push(wide, Lane::Change, now);
        let (_, f, lane) = q.take(now).expect("ready");
        assert_eq!((f, lane), (wide, Lane::Reap));
    }
}
