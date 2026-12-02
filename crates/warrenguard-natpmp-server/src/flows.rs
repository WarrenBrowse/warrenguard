//! Ending the kernel's translations when a mapping's translation changes.
//!
//! Conntrack fixes a flow's NAT at its first packet and keeps it for the life
//! of the flow, and every packet of the flow refreshes it. So when a mapping
//! changes (created with consent, consent removed, public port changed,
//! deleted, expired, reaped, the option turned off), a socket that keeps
//! talking to the same peers keeps the OLD translation for as long as it
//! talks: a consent the client withdrew is not withdrawn, and a mapping
//! re-created on a new public port is not used. Ending the socket's entries
//! makes the next packet a new flow, evaluated by the current rules.
//!
//! The backend ends them through [`crate::nftables::NftExecutor::end_flows`]
//! (the `conntrack` tool in production), right AFTER the `nft` transaction
//! that changed the rules: a packet that arrives in between still finds its
//! old entry, which the deletion then removes; a new entry created in between
//! is evaluated by the new rules. Deleting first would let a packet re-create
//! the old translation from the old rules.
//!
//! Every filter names the requester's own tunnel address, which the engine's
//! inner-source check has already proven, so no request ends another
//! client's flows. Each deletion walks the kernel's conntrack table once (the
//! tool filters in the kernel), so the calls are paced by [`FlowEndQueue`]: a
//! client that changes its mappings in a loop costs a bounded amount of work,
//! and what cannot run now runs later, coalesced per address.

use std::collections::VecDeque;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::{Duration, Instant};

use crate::Proto;

/// The kernel flows one deletion ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlowFilter {
    /// Flows a tunnel socket opened: original source `addr` (and `port`, when
    /// given). With `via`, only those whose reply tuple shows they left from
    /// that public endpoint, the flows a source rewrite translated.
    From {
        /// Transport protocol.
        proto: Proto,
        /// The socket's tunnel address.
        addr: Ipv4Addr,
        /// The socket's port; `None` for every socket of the address.
        port: Option<u16>,
        /// The public endpoint the flows left from, when only those end.
        via: Option<SocketAddrV4>,
    },
    /// Flows forwarded to a tunnel socket: reply source `addr` (and `port`),
    /// that arrived on forwarded port `ext` (of address `public`, when the
    /// forward is scoped to one).
    To {
        /// Transport protocol.
        proto: Proto,
        /// The socket's tunnel address.
        addr: Ipv4Addr,
        /// The socket's port; `None` for every socket of the address.
        port: Option<u16>,
        /// The public address the forward answers on, when scoped.
        public: Option<Ipv4Addr>,
        /// The forwarded port; `None` for every forwarded port.
        ext: Option<u16>,
    },
    /// Every flow carrying the conntrack mark bit `mark`.
    Marked(u32),
}

impl FlowFilter {
    /// The tunnel address the filter is confined to, if any: the address a
    /// deployer keeps claimed while the deletion has not run.
    #[must_use]
    pub fn addr(&self) -> Option<Ipv4Addr> {
        match self {
            Self::From { addr, .. } | Self::To { addr, .. } => Some(*addr),
            Self::Marked(_) => None,
        }
    }

    /// The same flows of the whole address, both directions: what a backlog
    /// of filters for one address collapses into.
    fn address_wide(self) -> [Self; 2] {
        let (proto, addr) = match self {
            Self::From { proto, addr, .. } | Self::To { proto, addr, .. } => (proto, addr),
            Self::Marked(_) => return [self, self],
        };
        [
            Self::From {
                proto,
                addr,
                port: None,
                via: None,
            },
            Self::To {
                proto,
                addr,
                port: None,
                public: None,
                ext: None,
            },
        ]
    }

    /// `true` when every flow `other` names is also named by `self`.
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
            ) => p1 == p2 && a1 == a2 && (s1.is_none() || s1 == s2) && (v1.is_none() || v1 == v2),
            (
                Self::To {
                    proto: p1,
                    addr: a1,
                    port: s1,
                    public: u1,
                    ext: e1,
                },
                Self::To {
                    proto: p2,
                    addr: a2,
                    port: s2,
                    public: u2,
                    ext: e2,
                },
            ) => {
                p1 == p2
                    && a1 == a2
                    && (s1.is_none() || s1 == s2)
                    && (u1.is_none() || u1 == u2)
                    && (e1.is_none() || e1 == e2)
            }
            (Self::Marked(m1), Self::Marked(m2)) => m1 == m2,
            _ => false,
        }
    }
}

/// `filters` in order, without those another one already covers.
#[must_use]
pub fn coalesce(filters: &[FlowFilter]) -> Vec<FlowFilter> {
    let mut out: Vec<FlowFilter> = Vec::with_capacity(filters.len());
    for (i, f) in filters.iter().enumerate() {
        let covered = filters
            .iter()
            .enumerate()
            .any(|(j, other)| j != i && other.covers(f) && (!f.covers(other) || j < i));
        if !covered {
            out.push(*f);
        }
    }
    out
}

fn proto_name(proto: Proto) -> &'static str {
    match proto {
        Proto::Tcp => "tcp",
        Proto::Udp => "udp",
    }
}

/// The `conntrack` arguments that delete exactly the flows `filter` names.
/// Every option is a conjunct, evaluated by the kernel's filtered dump.
#[must_use]
pub fn conntrack_args(filter: &FlowFilter) -> Vec<String> {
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
            if let Some(port) = port {
                args.extend(["--orig-port-src".into(), port.to_string()]);
            }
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
            if let Some(port) = port {
                args.extend(["--reply-port-src".into(), port.to_string()]);
            }
            if let Some(public) = public {
                args.extend(["--orig-dst".into(), public.to_string()]);
            }
            if let Some(ext) = ext {
                args.extend(["--orig-port-dst".into(), ext.to_string()]);
            }
        }
        FlowFilter::Marked(mark) => {
            args.extend(["--mark".into(), format!("{mark:#010x}/{mark:#010x}")]);
        }
    }
    args
}

/// Reads what `conntrack -D` reported. The tool exits 1 when nothing matched,
/// so its status cannot tell "no flow to end" from a failure: success is its
/// "N flow entries have been deleted" line. Returns how many flows ended.
///
/// # Errors
///
/// The tool's reason, redacted like an `nft` failure (every number masked):
/// its deleted entries go to stdout, which is never read, and nothing it
/// writes may carry an address or a port into a log.
pub fn conntrack_outcome(stderr: &str) -> Result<usize, String> {
    for line in stderr.lines() {
        if let Some(head) = line.strip_suffix(" flow entries have been deleted.")
            && let Some(count) = head.rsplit(' ').next()
            && let Ok(count) = count.parse::<usize>()
        {
            return Ok(count);
        }
    }
    Err(crate::nftables::redact(stderr))
}

/// How many deletions may run at once, before the queue starts pacing them.
pub const FLOW_END_BURST: u32 = 32;
/// How many deletions per second the queue lets through once the burst is
/// spent. Each walks the conntrack table once in the kernel.
pub const FLOW_END_RATE_PER_SEC: u32 = 4;
/// How many filters one address may have waiting before they collapse into
/// the address-wide pair.
const MAX_PENDING_PER_ADDRESS: usize = 4;

/// The deletions still to run, and the budget they run under.
///
/// A token bucket ([`FLOW_END_BURST`], [`FLOW_END_RATE_PER_SEC`]) paces every
/// deletion, whoever asked for it. A filter that finds no token, or whose
/// deletion failed, waits here; a waiting filter already covered by another
/// is dropped, and an address with more than a few waiting filters has them
/// replaced by its address-wide pair, so the queue holds a handful of
/// entries per address whatever a client does.
#[derive(Debug)]
pub struct FlowEndQueue {
    pending: VecDeque<FlowFilter>,
    tokens: f64,
    refilled_at: Instant,
}

impl FlowEndQueue {
    /// An empty queue with a full budget at `now`.
    #[must_use]
    pub fn new(now: Instant) -> Self {
        Self {
            pending: VecDeque::new(),
            tokens: f64::from(FLOW_END_BURST),
            refilled_at: now,
        }
    }

    fn refill(&mut self, now: Instant) {
        let elapsed = now.saturating_duration_since(self.refilled_at);
        self.tokens = (self.tokens + elapsed.as_secs_f64() * f64::from(FLOW_END_RATE_PER_SEC))
            .min(f64::from(FLOW_END_BURST));
        self.refilled_at = now;
    }

    /// Takes one token at `now`, if the budget has one.
    pub fn take_token(&mut self, now: Instant) -> bool {
        self.refill(now);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }

    /// Queues `filter` to run later, coalesced.
    pub fn defer(&mut self, filter: FlowFilter) {
        if self.pending.iter().any(|p| p.covers(&filter)) {
            return;
        }
        self.pending.retain(|p| !filter.covers(p));
        self.pending.push_back(filter);
        let Some(addr) = filter.addr() else {
            return;
        };
        let waiting = self
            .pending
            .iter()
            .filter(|p| p.addr() == Some(addr))
            .count();
        if waiting > MAX_PENDING_PER_ADDRESS {
            let protos: Vec<Proto> = self
                .pending
                .iter()
                .filter(|p| p.addr() == Some(addr))
                .filter_map(|p| match p {
                    FlowFilter::From { proto, .. } | FlowFilter::To { proto, .. } => Some(*proto),
                    FlowFilter::Marked(_) => None,
                })
                .collect();
            self.pending.retain(|p| p.addr() != Some(addr));
            for proto in [Proto::Udp, Proto::Tcp] {
                if protos.contains(&proto) {
                    let wide = FlowFilter::From {
                        proto,
                        addr,
                        port: None,
                        via: None,
                    };
                    self.pending.extend(wide.address_wide());
                }
            }
        }
    }

    /// The next waiting filter that may run now, taking its token.
    pub fn next_ready(&mut self, now: Instant) -> Option<FlowFilter> {
        if self.pending.is_empty() || !self.take_token(now) {
            return None;
        }
        self.pending.pop_front()
    }

    /// Whether a waiting filter names `addr`.
    #[must_use]
    pub fn names_address(&self, addr: Ipv4Addr) -> bool {
        self.pending.iter().any(|p| p.addr() == Some(addr))
    }

    /// How many filters wait.
    #[must_use]
    pub fn len(&self) -> usize {
        self.pending.len()
    }

    /// Whether nothing waits.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }
}

/// How long `conntrack` may run before it is killed and the deletion counted
/// as failed (it is then retried).
pub const CONNTRACK_COMMAND_TIMEOUT: Duration = Duration::from_secs(10);

#[cfg(test)]
mod tests {
    use super::*;

    const A: Ipv4Addr = Ipv4Addr::new(10, 66, 0, 42);
    const PUBLIC: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 1);

    #[test]
    fn a_rewritten_socket_s_flows_are_named_by_source_and_public_endpoint() {
        let f = FlowFilter::From {
            proto: Proto::Udp,
            addr: A,
            port: Some(40_001),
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
            port: Some(40_001),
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
        let f = FlowFilter::To {
            proto: Proto::Udp,
            addr: A,
            port: Some(40_001),
            public: Some(PUBLIC),
            ext: Some(60_001),
        };
        assert_eq!(
            conntrack_args(&f),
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
            ),
            Ok(0)
        );
        assert_eq!(
            conntrack_outcome(
                "conntrack v1.4.8 (conntrack-tools): 3 flow entries have been deleted.\n"
            ),
            Ok(3)
        );
    }

    #[test]
    fn a_failure_reports_its_reason_and_no_address_nor_port() {
        let err = conntrack_outcome(
            "conntrack v1.4.8 (conntrack-tools): Operation failed: invalid parameters 10.66.0.42 40001\n",
        )
        .expect_err("failure");
        assert!(err.contains("Operation failed"), "{err}");
        assert!(!err.contains("10.66") && !err.contains("40001"), "{err}");
        assert!(conntrack_outcome("").is_err(), "silence is not a success");
    }

    #[test]
    fn the_budget_lets_a_burst_through_then_paces() {
        let t0 = Instant::now();
        let mut q = FlowEndQueue::new(t0);
        for _ in 0..FLOW_END_BURST {
            assert!(q.take_token(t0));
        }
        assert!(!q.take_token(t0), "the burst is spent");
        assert!(q.take_token(t0 + Duration::from_millis(260)), "refilled");
        assert!(!q.take_token(t0 + Duration::from_millis(260)));
    }

    #[test]
    fn a_waiting_filter_covered_by_another_is_dropped() {
        let t0 = Instant::now();
        let mut q = FlowEndQueue::new(t0);
        let narrow = FlowFilter::From {
            proto: Proto::Udp,
            addr: A,
            port: Some(40_001),
            via: Some(SocketAddrV4::new(PUBLIC, 60_001)),
        };
        let socket = FlowFilter::From {
            proto: Proto::Udp,
            addr: A,
            port: Some(40_001),
            via: None,
        };
        q.defer(narrow);
        q.defer(socket);
        assert_eq!(q.len(), 1, "the socket-wide filter covers the narrow one");
        q.defer(narrow);
        assert_eq!(q.len(), 1);
        assert!(q.names_address(A));
    }

    #[test]
    fn a_client_changing_its_mappings_in_a_loop_occupies_a_bounded_queue() {
        let t0 = Instant::now();
        let mut q = FlowEndQueue::new(t0);
        for ext in 49_152..49_152 + 500u16 {
            q.defer(FlowFilter::To {
                proto: Proto::Udp,
                addr: A,
                port: Some(40_001),
                public: Some(PUBLIC),
                ext: Some(ext),
            });
            q.defer(FlowFilter::From {
                proto: Proto::Udp,
                addr: A,
                port: Some(40_001),
                via: Some(SocketAddrV4::new(PUBLIC, ext)),
            });
        }
        assert!(
            q.len() <= MAX_PENDING_PER_ADDRESS + 1,
            "collapsed into the address-wide pair: {}",
            q.len()
        );
        let wide = FlowFilter::From {
            proto: Proto::Udp,
            addr: A,
            port: None,
            via: None,
        };
        assert!(
            q.pending.contains(&wide),
            "the collapse still ends the address's flows"
        );
    }

    #[test]
    fn coalescing_keeps_the_order_and_drops_what_another_filter_covers() {
        let narrow = FlowFilter::From {
            proto: Proto::Udp,
            addr: A,
            port: Some(40_001),
            via: Some(SocketAddrV4::new(PUBLIC, 60_001)),
        };
        let wide = FlowFilter::From {
            proto: Proto::Udp,
            addr: A,
            port: Some(40_001),
            via: None,
        };
        let to = FlowFilter::To {
            proto: Proto::Udp,
            addr: A,
            port: Some(40_001),
            public: Some(PUBLIC),
            ext: Some(60_001),
        };
        assert_eq!(coalesce(&[to, narrow, wide, wide]), vec![to, wide]);
    }

    #[test]
    fn waiting_filters_run_in_order_as_tokens_come_back() {
        let t0 = Instant::now();
        let mut q = FlowEndQueue::new(t0);
        for _ in 0..FLOW_END_BURST {
            q.take_token(t0);
        }
        let f = FlowFilter::Marked(0x0100_0000);
        q.defer(f);
        assert_eq!(q.next_ready(t0), None, "no token yet");
        assert_eq!(q.next_ready(t0 + Duration::from_secs(1)), Some(f));
        assert!(q.is_empty());
    }
}
