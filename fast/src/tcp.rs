//! The userspace half of TCP ownership.
//!
//! The eBPF programs record owners for connections created in the target's own
//! context. Sockets that already existed when collection started have no such
//! event, so this module seeds their records from procfs and reconciles them
//! while collection runs:
//!
//! - a connection whose descriptor is still held is (re)seeded, which covers
//!   listeners inherited across `exec` and connections opened before attach;
//! - a descriptor the target no longer holds is removed, so a socket passed to
//!   another process stops being attributed instead of keeping a stale owner;
//! - a listener address bound twice is poisoned, because an accepted
//!   connection on it belongs to neither process provably.
//!
//! The bookkeeping that decides those writes lives in [`Ownership`], which
//! holds no eBPF maps and is therefore testable against an [`Inventory`] built
//! by hand. [`TcpCollector`] owns the maps and applies what it is told.
//!
//! Removing a record resets measurement for that connection: the kernel stops
//! emitting its events, and the report shows what was measured while the
//! target held it.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::Context;
use aya::{
    Ebpf,
    maps::{Array as AyaArray, HashMap as AyaHashMap, MapData, PerCpuArray},
};
use fast_common::{
    ListenKey, ListenOwner, TCP_LISTENER_AMBIGUOUS, TCP_ORIGIN_SEEDED, TCP_ROLE_CLIENT,
    TCP_ROLE_SERVER, TCP_STAT_COUNT, TcpKey, TcpOwner,
};

use crate::tcp_ownership::{Inventory, read_inventory};

/// Ownership counters, summed over per-CPU slots.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TcpCounters {
    /// Owner records written by the kernel.
    pub inserted: u64,
    /// Owner records the kernel could not write because the map was full.
    pub drops: u64,
    /// Owner records removed when a socket closed.
    pub removed: u64,
    /// RTT samples attributed to a verified owner.
    pub matched_rtt: u64,
    /// RTT samples dropped because no owner was known.
    pub unmatched_rtt: u64,
    /// Retransmissions attributed to a verified owner.
    pub matched_retrans: u64,
    /// Retransmissions dropped because no owner was known.
    pub unmatched_retrans: u64,
    /// RTT samples suppressed by the per-connection sampling interval.
    pub rate_limited: u64,
    /// Listener addresses seen with more than one owner.
    pub ambiguous_listeners: u64,
    /// Client handshakes the kernel started tracking.
    pub pending_inserted: u64,
    /// Handshakes that reached `TCP_ESTABLISHED`.
    pub pending_established: u64,
    /// Handshakes that closed before establishing.
    pub pending_failed: u64,
}

/// How long a connection stays in the verified set after the target stops
/// holding it.
///
/// The single-shot reports (`net`, `diagnose`) publish a connection they saw
/// the target hold even after it closes: that is what makes the measurements
/// taken while it was held readable. The flight recorder publishes per-interval
/// counts and reads nothing from this set, so it drops a released connection
/// instead — a recorder runs for weeks on a server that churns connections,
/// and its memory must not grow with every connection it has ever seen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClosedConnections {
    /// Kept until the run ends. Used by `net` and `diagnose`.
    KeepForReport,
    /// Dropped as soon as the target stops holding the socket. Used by
    /// `daemon`.
    DropWhenReleased,
}

/// What the ownership records must be changed to after one inventory read.
///
/// Returned by [`Ownership::reconcile`] so the rules can be stated and tested
/// without loading a BPF object; [`TcpCollector`] performs the writes.
#[derive(Debug, Default, PartialEq, Eq)]
struct MapPlan {
    /// Owner records to write, with the record to write.
    put_owners: Vec<(TcpKey, TcpOwner)>,
    /// Owner records to remove: the target stopped holding the socket.
    drop_owners: Vec<TcpKey>,
    /// Listener records to write, owning or poisoning the address.
    put_listeners: Vec<(ListenKey, ListenOwner)>,
    /// Listener records to remove: the target stopped listening there.
    drop_listeners: Vec<ListenKey>,
}

/// The listener record that marks an address as unattributable.
fn ambiguous_owner() -> ListenOwner {
    ListenOwner {
        tgid: 0,
        ambiguous: TCP_LISTENER_AMBIGUOUS,
        _pad: [0; 3],
    }
}

/// The listener record that attributes an accepted connection to the target.
fn target_listener_owner(tgid: u32) -> ListenOwner {
    ListenOwner {
        tgid,
        ambiguous: 0,
        _pad: [0; 3],
    }
}

/// The bookkeeping behind socket ownership: what was seeded, what the target
/// holds, and what its listener addresses mean.
///
/// Every set here is a function of the inventory it was last reconciled with,
/// apart from the two that are deliberately cumulative for the report
/// (`verified` and `excluded`). That is what keeps a long-running recorder
/// from remembering a listener that closed an hour ago: an address the target
/// no longer listens on must not label a later outgoing connection a server,
/// and a conflict that resolved must be attributed again.
#[derive(Debug)]
struct Ownership {
    /// What happens to a released connection's verified entry.
    closed: ClosedConnections,
    /// Records this module seeded, mapped to the socket inode it saw, so they
    /// can be removed again. Records the kernel created are removed by the
    /// kernel on `TCP_CLOSE`.
    seeded: BTreeMap<TcpKey, u64>,
    /// Listeners this module wrote a target owner record for.
    seeded_listeners: BTreeSet<ListenKey>,
    /// Listener addresses bound by more than one socket, poisoned in the
    /// kernel map because an accepted connection on them belongs to neither
    /// process provably. Rebuilt from every inventory.
    ambiguous_listeners: BTreeSet<ListenKey>,
    /// Connection keys a procfs read confirmed during this run. A known
    /// connection stays verified after the target closes it unless
    /// `closed` is [`ClosedConnections::DropWhenReleased`].
    verified: BTreeSet<TcpKey>,
    /// Connections the target held at the previous reconcile.
    previously_held: BTreeSet<TcpKey>,
    /// Connections released at the latest reconcile, kept for one more tick
    /// so in-flight events can still be attributed to them.
    just_released: BTreeSet<TcpKey>,
    /// Listener ports the target owns, used to label a connection's role.
    /// Rebuilt from every inventory.
    listener_ports: BTreeSet<u16>,
    /// Connections removed because the target stopped holding them.
    excluded: u64,
}

impl Ownership {
    fn new(closed: ClosedConnections) -> Self {
        Self {
            closed,
            seeded: BTreeMap::new(),
            seeded_listeners: BTreeSet::new(),
            ambiguous_listeners: BTreeSet::new(),
            verified: BTreeSet::new(),
            previously_held: BTreeSet::new(),
            just_released: BTreeSet::new(),
            listener_ports: BTreeSet::new(),
            excluded: 0,
        }
    }

    /// Folds one inventory into the bookkeeping and says what the kernel
    /// ownership maps must contain afterwards.
    ///
    /// `kernel_owner` reports whether the kernel already has an owner record
    /// for a key. A record the kernel created carries stronger evidence than a
    /// descriptor observation, so it is never overwritten by a seeded one. It
    /// is a callback because the map lives in the collector.
    fn reconcile(
        &mut self,
        tgid: u32,
        inventory: &Inventory,
        mut kernel_owner: impl FnMut(&TcpKey) -> bool,
    ) -> MapPlan {
        let mut plan = MapPlan::default();
        self.reconcile_listeners(tgid, inventory, &mut plan);
        self.reconcile_connections(tgid, inventory, &mut kernel_owner, &mut plan);
        plan
    }

    fn reconcile_listeners(&mut self, tgid: u32, inventory: &Inventory, plan: &mut MapPlan) {
        let held: BTreeSet<ListenKey> = inventory.listeners.iter().copied().collect();
        // A listener record this module wrote for an address the target no
        // longer listens on is removed. A record the kernel wrote for the
        // target's own `listen` is removed by the kernel on close.
        let gone: Vec<ListenKey> = self
            .seeded_listeners
            .iter()
            .copied()
            .filter(|listener| !held.contains(listener))
            .collect();
        for listener in gone {
            self.seeded_listeners.remove(&listener);
            plan.drop_listeners.push(listener);
        }

        // Both sets describe the current inventory, not the history of every
        // inventory ever read. A stale port labels an outgoing connection
        // `server`; a stale conflict leaves the address unattributed forever.
        self.ambiguous_listeners = inventory.conflicting_listeners.iter().copied().collect();
        self.listener_ports = held.iter().map(|listener| listener.port).collect();

        for listener in &self.ambiguous_listeners {
            // The address must carry the poison record, never the target's
            // own: an accepted connection on it belongs to neither process
            // provably. Dropping the seeded entry is what lets the listener be
            // written again once the conflict clears.
            self.seeded_listeners.remove(listener);
            plan.put_listeners.push((*listener, ambiguous_owner()));
        }
        for listener in &inventory.listeners {
            if self.ambiguous_listeners.contains(listener) {
                continue;
            }
            if self.seeded_listeners.insert(*listener) {
                plan.put_listeners
                    .push((*listener, target_listener_owner(tgid)));
            }
        }
    }

    fn reconcile_connections(
        &mut self,
        tgid: u32,
        inventory: &Inventory,
        kernel_owner: &mut impl FnMut(&TcpKey) -> bool,
        plan: &mut MapPlan,
    ) {
        let held: BTreeSet<TcpKey> = inventory
            .held
            .iter()
            .filter(|socket| !socket.is_listener())
            .map(|socket| socket.key)
            .collect();
        let gone: Vec<TcpKey> = self
            .previously_held
            .iter()
            .copied()
            .filter(|key| !held.contains(key))
            .collect();
        if self.closed == ClosedConnections::DropWhenReleased {
            // Bounded by the sockets the target holds right now, not by how
            // many it has opened since the recorder started.
            self.verified.retain(|key| held.contains(key));
            self.just_released.clear();
        } else {
            // Remember what left for one tick: a perf event emitted just
            // before the close may still be waiting in the buffer.
            self.just_released = gone.iter().copied().collect();
        }
        for key in gone {
            self.seeded.remove(&key);
            // A key that is still in the namespace's socket table but no
            // longer in the target's descriptor table left the process: it was
            // passed to another process or shared with it. A key that is gone
            // from both simply closed, which is not an exclusion.
            if kernel_owner(&key) && inventory.netns_keys.contains(&key) {
                self.excluded = self.excluded.saturating_add(1);
            }
            plan.drop_owners.push(key);
        }
        self.previously_held = held;

        for socket in &inventory.held {
            if socket.is_listener() {
                // A listener has no endpoint row to publish; its addresses are
                // tracked in `listener_ports` and the listener map instead.
                continue;
            }
            self.verified.insert(socket.key);
            if self.seeded.contains_key(&socket.key) {
                continue;
            }
            // A record created by the kernel carries stronger evidence than a
            // descriptor observation, so it is never overwritten.
            if kernel_owner(&socket.key) {
                continue;
            }
            let role = if self.listener_ports.contains(&socket.key.sport) {
                TCP_ROLE_SERVER
            } else {
                TCP_ROLE_CLIENT
            };
            let owner = TcpOwner {
                tgid,
                role,
                origin: TCP_ORIGIN_SEEDED,
                awaiting: 0,
                _pad: 0,
                start_ns: 0,
                last_sample_ns: 0,
                listener_port: if role == TCP_ROLE_SERVER {
                    socket.key.sport
                } else {
                    0
                },
                _pad2: [0; 6],
            };
            self.seeded.insert(socket.key, socket.inode);
            plan.put_owners.push((socket.key, owner));
        }
    }

    /// Forgets a seed the kernel map refused, so the next reconcile retries
    /// it rather than treating the record as written.
    fn forget_seed(&mut self, key: &TcpKey) {
        self.seeded.remove(key);
    }

    /// Drops released connections that no longer need to be remembered.
    ///
    /// `KeepForReport` keeps a released connection so the report can publish
    /// what was measured while the target held it. That history is bounded to
    /// the keys the report still tracks (`keep`), the sockets held now, and the
    /// ones released at this reconcile, so a long run does not remember every
    /// connection it has ever seen. `DropWhenReleased` already keeps only the
    /// sockets held now.
    fn prune_verified(&mut self, keep: &BTreeSet<TcpKey>) {
        if self.closed == ClosedConnections::DropWhenReleased {
            return;
        }
        let previously_held = &self.previously_held;
        let just_released = &self.just_released;
        self.verified.retain(|key| {
            previously_held.contains(key) || just_released.contains(key) || keep.contains(key)
        });
    }

    /// Whether the target held this connection now or released it at the
    /// latest reconcile.
    fn is_held_or_just_released(&self, key: &TcpKey) -> bool {
        self.previously_held.contains(key) || self.just_released.contains(key)
    }
}

/// Owns the eBPF maps that describe socket ownership.
pub struct TcpCollector {
    tgid: u32,
    owners: AyaHashMap<MapData, TcpKey, TcpOwner>,
    listeners: AyaHashMap<MapData, ListenKey, ListenOwner>,
    stats: PerCpuArray<MapData, u64>,
    state: Ownership,
    /// Why ownership cannot be established, when procfs cannot be read.
    unavailable: Option<String>,
    /// Reads that failed after the first successful one. A transient failure
    /// does not switch attribution off; the last inventory stays in force.
    pub reconcile_failures: u64,
    inventory: Inventory,
}

impl TcpCollector {
    /// Takes the ownership maps out of a loaded eBPF object and points the
    /// kernel at `pid` as the owning thread group.
    ///
    /// `closed` decides whether a connection the target releases stays in the
    /// verified set; see [`ClosedConnections`].
    pub fn new(bpf: &mut Ebpf, pid: u32, closed: ClosedConnections) -> anyhow::Result<Self> {
        let owners = bpf
            .take_map("TCP_OWNERS")
            .context("eBPF map TCP_OWNERS is missing")?;
        let owners: AyaHashMap<MapData, TcpKey, TcpOwner> = owners
            .try_into()
            .context("TCP_OWNERS has an unexpected map type or layout")?;
        let listeners = bpf
            .take_map("TCP_LISTENERS")
            .context("eBPF map TCP_LISTENERS is missing")?;
        let listeners: AyaHashMap<MapData, ListenKey, ListenOwner> = listeners
            .try_into()
            .context("TCP_LISTENERS has an unexpected map type or layout")?;
        let stats = bpf
            .take_map("TCP_OWNER_STATS")
            .context("eBPF map TCP_OWNER_STATS is missing")?;
        let stats: PerCpuArray<MapData, u64> = stats
            .try_into()
            .context("TCP_OWNER_STATS has an unexpected map type or layout")?;
        let target = bpf
            .take_map("TARGET_TGID")
            .context("eBPF map TARGET_TGID is missing")?;
        let mut target: AyaArray<MapData, u32> = target
            .try_into()
            .context("TARGET_TGID has an unexpected map type or layout")?;
        target
            .set(0, pid, 0)
            .context("failed to record the target thread group")?;
        Ok(Self {
            tgid: pid,
            owners,
            listeners,
            stats,
            state: Ownership::new(closed),
            unavailable: None,
            reconcile_failures: 0,
            inventory: Inventory::default(),
        })
    }

    /// Re-reads the target's sockets and brings the kernel records in line.
    pub fn reconcile(&mut self) {
        let inventory = read_inventory(self.tgid);
        if let Some(reason) = inventory.unavailable.clone() {
            if self.unavailable.is_none() {
                self.unavailable = Some(reason);
            } else {
                self.reconcile_failures = self.reconcile_failures.saturating_add(1);
            }
            return;
        }
        self.unavailable = None;
        let plan = {
            let owners = &self.owners;
            self.state
                .reconcile(self.tgid, &inventory, |key| owners.get(key, 0).is_ok())
        };
        for listener in plan.drop_listeners {
            let _ = self.listeners.remove(&listener);
        }
        for (listener, owner) in plan.put_listeners {
            let _ = self.listeners.insert(listener, owner, 0);
        }
        for key in plan.drop_owners {
            let _ = self.owners.remove(&key);
        }
        for (key, owner) in plan.put_owners {
            // A refused insert is retried on the next reconcile rather than
            // treated as a record the kernel holds.
            if self.owners.insert(key, owner, 0).is_err() {
                self.state.forget_seed(&key);
            }
        }
        self.inventory = inventory;
    }

    /// Reads and sums the per-CPU counters.
    pub fn counters(&mut self) -> TcpCounters {
        let mut total = TcpCounters::default();
        for index in 0..TCP_STAT_COUNT {
            let Ok(values) = self.stats.get(&index, 0) else {
                continue;
            };
            let sum: u64 = values.iter().copied().sum();
            match index {
                0 => total.inserted = sum,
                1 => total.drops = sum,
                2 => total.removed = sum,
                3 => total.matched_rtt = sum,
                4 => total.unmatched_rtt = sum,
                5 => total.matched_retrans = sum,
                6 => total.unmatched_retrans = sum,
                7 => total.rate_limited = sum,
                8 => total.ambiguous_listeners = sum,
                9 => total.pending_inserted = sum,
                10 => total.pending_established = sum,
                11 => total.pending_failed = sum,
                _ => {}
            }
        }
        total
    }

    /// Why ownership cannot be established at all, when it cannot.
    pub fn unavailable_reason(&self) -> Option<&str> {
        self.unavailable.as_deref()
    }

    /// Connections whose record was removed because the target stopped
    /// holding the descriptor.
    pub fn excluded(&self) -> u64 {
        self.state.excluded
    }

    /// Listener addresses that could not be attributed.
    pub fn ambiguous_listeners(&self) -> usize {
        self.state.ambiguous_listeners.len()
    }

    /// Whether the target listens on `port`, which is how an accepted
    /// connection is told apart from an outgoing one in the report.
    pub fn is_listener_port(&self, port: u16) -> bool {
        self.state.listener_ports.contains(&port)
    }

    /// Whether the target's own socket table corroborates this connection.
    pub fn is_verified(&self, key: &TcpKey) -> bool {
        self.state.verified.contains(key)
    }

    /// Whether the target holds this connection now or released it at the
    /// latest reconcile.
    pub fn is_held_or_just_released(&self, key: &TcpKey) -> bool {
        self.state.is_held_or_just_released(key)
    }

    /// Drops released connections the report no longer tracks.
    pub fn prune_verified(&mut self, keep: &BTreeSet<TcpKey>) {
        self.state.prune_verified(keep);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tcp_ownership::{HeldSocket, Inventory, TCP_STATE_LISTEN};
    use fast_common::AF_INET;

    const TGID: u32 = 4242;

    fn key(sport: u16, dport: u16) -> TcpKey {
        let mut saddr = [0u8; 16];
        let mut daddr = [0u8; 16];
        saddr[..4].copy_from_slice(&[127, 0, 0, 1]);
        daddr[..4].copy_from_slice(&[10, 0, 0, 2]);
        TcpKey::new(AF_INET, saddr, sport, daddr, dport)
    }

    fn listener(port: u16) -> ListenKey {
        ListenKey {
            family: AF_INET,
            port,
            addr: [0u8; 16],
        }
    }

    fn connection(sport: u16, dport: u16, inode: u64) -> HeldSocket {
        HeldSocket {
            key: key(sport, dport),
            state: 0x01,
            retrans: 0,
            inode,
        }
    }

    fn listening(key: ListenKey, inode: u64) -> HeldSocket {
        HeldSocket {
            key: TcpKey::new(key.family, key.addr, key.port, [0u8; 16], 0),
            state: TCP_STATE_LISTEN,
            retrans: 0,
            inode,
        }
    }

    fn inventory(held: Vec<HeldSocket>, listeners: Vec<ListenKey>) -> Inventory {
        Inventory {
            held,
            listeners,
            netns_keys: BTreeSet::new(),
            conflicting_listeners: Vec::new(),
            unavailable: None,
        }
    }

    /// Reconciles against a kernel that holds no record yet, returning the
    /// plan the collector would apply.
    fn step(state: &mut Ownership, inventory: &Inventory) -> MapPlan {
        state.reconcile(TGID, inventory, |_| false)
    }

    fn reporting() -> Ownership {
        Ownership::new(ClosedConnections::KeepForReport)
    }

    fn recording() -> Ownership {
        Ownership::new(ClosedConnections::DropWhenReleased)
    }

    #[test]
    fn a_conflicting_listener_is_poisoned_and_reseeding_stops() {
        let mut state = reporting();
        let first = step(&mut state, &inventory(Vec::new(), vec![listener(8443)]));
        assert_eq!(
            first.put_listeners,
            vec![(listener(8443), target_listener_owner(TGID))]
        );
        assert_eq!(state.ambiguous_listeners.len(), 0);
        assert!(state.listener_ports.contains(&8443));

        let mut conflicting = inventory(vec![listening(listener(8443), 7)], vec![listener(8443)]);
        conflicting.conflicting_listeners = vec![listener(8443)];
        let plan = step(&mut state, &conflicting);
        assert_eq!(
            plan.put_listeners,
            vec![(listener(8443), ambiguous_owner())]
        );
        assert_eq!(state.ambiguous_listeners.len(), 1);
        assert!(!state.seeded_listeners.contains(&listener(8443)));
        // The port is still the target's: it does hold a listener on it.
        assert!(state.listener_ports.contains(&8443));
    }

    #[test]
    fn a_resolved_conflict_attributes_the_listener_again() {
        let mut state = reporting();
        let mut conflicting = inventory(vec![listening(listener(8443), 7)], vec![listener(8443)]);
        conflicting.conflicting_listeners = vec![listener(8443)];
        let poisoned = step(&mut state, &conflicting);
        assert_eq!(
            poisoned.put_listeners,
            vec![(listener(8443), ambiguous_owner())]
        );

        let resolved = inventory(vec![listening(listener(8443), 7)], vec![listener(8443)]);
        let plan = step(&mut state, &resolved);
        assert_eq!(
            plan.put_listeners,
            vec![(listener(8443), target_listener_owner(TGID))],
            "the kernel keeps the poison record unless it is written again"
        );
        assert_eq!(state.ambiguous_listeners.len(), 0);
    }

    #[test]
    fn a_listener_seeded_before_the_conflict_is_poisoned_then_restored() {
        let mut state = reporting();
        let seeded = step(&mut state, &inventory(Vec::new(), vec![listener(8443)]));
        assert_eq!(
            seeded.put_listeners,
            vec![(listener(8443), target_listener_owner(TGID))]
        );
        assert!(state.seeded_listeners.contains(&listener(8443)));

        // A second process starts listening on the same address. The record
        // the collector already wrote must be replaced, not kept.
        let mut conflicting = inventory(Vec::new(), vec![listener(8443)]);
        conflicting.conflicting_listeners = vec![listener(8443)];
        let plan = step(&mut state, &conflicting);
        assert_eq!(
            plan.put_listeners,
            vec![(listener(8443), ambiguous_owner())]
        );

        // The other process closes its listener. The target's own listener is
        // written again: the seeded entry was dropped when the poison went in.
        let resolved = inventory(Vec::new(), vec![listener(8443)]);
        let plan = step(&mut state, &resolved);
        assert_eq!(
            plan.put_listeners,
            vec![(listener(8443), target_listener_owner(TGID))]
        );
    }

    #[test]
    fn a_closed_listener_stops_making_later_connections_look_accepted() {
        let mut state = reporting();
        // The target's own outbound connection to a server on port 5432,
        // while it also has no listener of its own.
        let outbound = inventory(vec![connection(40000, 5432, 11)], Vec::new());
        let plan = step(&mut state, &outbound);
        assert_eq!(plan.put_owners.len(), 1);
        assert_eq!(
            plan.put_owners[0].1.role, TCP_ROLE_CLIENT,
            "a remote port the target never listened on is a client connection"
        );
        assert!(!state.listener_ports.contains(&5432));

        // Now the target listens on 5432 and then closes the listener again.
        let listening_on_5432 =
            inventory(vec![listening(listener(5432), 12)], vec![listener(5432)]);
        step(&mut state, &listening_on_5432);
        assert!(state.listener_ports.contains(&5432));

        let closed = inventory(Vec::new(), Vec::new());
        let plan = step(&mut state, &closed);
        assert_eq!(plan.drop_listeners, vec![listener(5432)]);
        assert!(
            !state.listener_ports.contains(&5432),
            "a listener that closed must not label a later connection server"
        );

        // A new outbound connection to a remote port 5432 is a client again.
        let later = inventory(vec![connection(40001, 5432, 13)], Vec::new());
        let plan = step(&mut state, &later);
        assert_eq!(plan.put_owners.len(), 1);
        assert_eq!(plan.put_owners[0].1.role, TCP_ROLE_CLIENT);
        assert_eq!(plan.put_owners[0].1.listener_port, 0);
    }

    #[test]
    fn an_accepted_connection_is_a_server_while_the_listener_is_held() {
        let mut state = reporting();
        // An accepted socket has the listening port as its local port and
        // the peer's ephemeral port as its remote port.
        let accepted = inventory(
            vec![connection(5432, 50000, 21), listening(listener(5432), 20)],
            vec![listener(5432)],
        );
        let plan = step(&mut state, &accepted);
        let owner = plan
            .put_owners
            .iter()
            .find(|(key, _)| key.sport == 5432)
            .expect("the accepted connection is seeded")
            .1;
        assert_eq!(owner.role, TCP_ROLE_SERVER);
        assert_eq!(owner.listener_port, 5432);
    }

    #[test]
    fn audit_an_accepted_connection_is_recognised_by_its_local_port() {
        let mut state = reporting();
        let accepted = inventory(
            vec![connection(5432, 50000, 51), listening(listener(5432), 52)],
            vec![listener(5432)],
        );
        let plan = step(&mut state, &accepted);
        let owner = plan
            .put_owners
            .iter()
            .find(|(key, _)| key.sport == 5432 && key.dport == 50000)
            .expect("the accepted connection is seeded")
            .1;
        assert_eq!(owner.role, TCP_ROLE_SERVER);
        assert_eq!(owner.listener_port, 5432);
    }

    #[test]
    fn audit_an_outbound_connection_to_a_port_the_target_listens_on_is_a_client() {
        let mut state = reporting();
        let outbound = inventory(
            vec![connection(40000, 5432, 53), listening(listener(5432), 54)],
            vec![listener(5432)],
        );
        let plan = step(&mut state, &outbound);
        let owner = plan
            .put_owners
            .iter()
            .find(|(key, _)| key.sport == 40000 && key.dport == 5432)
            .expect("the outbound connection is seeded")
            .1;
        assert_eq!(owner.role, TCP_ROLE_CLIENT);
        assert_eq!(owner.listener_port, 0);
    }

    #[test]
    fn a_kernel_created_owner_record_is_not_overwritten_by_a_seed() {
        let mut state = reporting();
        let inventory = inventory(vec![connection(40000, 443, 31)], Vec::new());
        let mut kernel_owner = |_key: &TcpKey| true;
        let plan = state.reconcile(TGID, &inventory, &mut kernel_owner);
        assert!(plan.put_owners.is_empty());
        assert!(state.seeded.is_empty());
        // Still verified: the descriptor corroborates what the kernel saw.
        assert!(state.verified.contains(&key(40000, 443)));
    }

    #[test]
    fn retiring_a_connection_counts_only_exclusions_still_in_the_namespace() {
        let mut state = reporting();
        let held = inventory(
            vec![connection(40000, 443, 41), connection(40001, 443, 42)],
            Vec::new(),
        );
        let mut kernel_owner = |_key: &TcpKey| true;
        let plan = state.reconcile(TGID, &held, &mut kernel_owner);
        assert_eq!(plan.put_owners.len(), 0);
        assert!(state.verified.contains(&key(40000, 443)));

        // 40000 left the process but is still in the namespace (handed to
        // another process); 40001 closed outright.
        let mut after = inventory(Vec::new(), Vec::new());
        after.netns_keys.insert(key(40000, 443));
        let plan = state.reconcile(TGID, &after, &mut kernel_owner);
        let dropped: BTreeSet<TcpKey> = plan.drop_owners.iter().copied().collect();
        assert_eq!(dropped, BTreeSet::from([key(40000, 443), key(40001, 443)]));
        assert_eq!(state.excluded, 1);
        // The report keeps a connection the target was seen holding, even
        // after it closes: that is what the single-shot report is built on.
        assert!(state.verified.contains(&key(40000, 443)));
    }

    #[test]
    fn a_seed_the_map_refused_is_retried_on_the_next_reconcile() {
        let mut state = reporting();
        let held = inventory(vec![connection(40000, 443, 51)], Vec::new());
        let plan = step(&mut state, &held);
        assert_eq!(plan.put_owners.len(), 1);
        assert!(state.seeded.contains_key(&key(40000, 443)));

        // The collector reports that the write failed.
        state.forget_seed(&key(40000, 443));
        let plan = step(&mut state, &held);
        assert_eq!(
            plan.put_owners.len(),
            1,
            "a refused write is attempted again rather than assumed done"
        );
    }

    #[test]
    fn a_recorder_forgets_a_connection_the_target_released() {
        let mut state = recording();
        let held = inventory(
            vec![connection(40000, 443, 61), connection(40001, 443, 62)],
            Vec::new(),
        );
        step(&mut state, &held);
        assert!(state.verified.contains(&key(40000, 443)));
        assert!(state.verified.contains(&key(40001, 443)));

        // 40000 closes; 40001 is still held.
        let after = inventory(vec![connection(40001, 443, 62)], Vec::new());
        step(&mut state, &after);
        assert!(
            !state.verified.contains(&key(40000, 443)),
            "a released connection is not remembered by a long-running recorder"
        );
        assert!(state.verified.contains(&key(40001, 443)));
    }

    #[test]
    fn a_single_shot_report_keeps_a_released_connection_verified() {
        let mut state = reporting();
        let held = inventory(vec![connection(40000, 443, 71)], Vec::new());
        step(&mut state, &held);

        let after = inventory(Vec::new(), Vec::new());
        step(&mut state, &after);
        assert!(
            state.verified.contains(&key(40000, 443)),
            "the report publishes what was measured while the target held it"
        );
    }

    #[test]
    fn a_listener_is_never_counted_as_a_verified_connection() {
        let mut state = reporting();
        let listening = inventory(vec![listening(listener(5432), 81)], vec![listener(5432)]);
        step(&mut state, &listening);
        assert!(state.verified.is_empty());
    }

    #[test]
    fn pruning_keeps_only_held_tracked_and_just_released_connections() {
        let mut state = reporting();
        let held = inventory(
            vec![connection(40000, 443, 91), connection(40001, 443, 92)],
            Vec::new(),
        );
        step(&mut state, &held);
        let tracked = BTreeSet::from([key(40000, 443)]);

        // Both were held at this reconcile, so both stay.
        state.prune_verified(&tracked);
        assert!(state.verified.contains(&key(40000, 443)));
        assert!(state.verified.contains(&key(40001, 443)));

        // 40001 is released; it survives the release tick for in-flight events.
        let after = inventory(vec![connection(40000, 443, 91)], Vec::new());
        step(&mut state, &after);
        state.prune_verified(&tracked);
        assert!(state.verified.contains(&key(40001, 443)));

        // One tick later the released, untracked connection is forgotten while
        // the tracked one is kept for the report.
        let empty = inventory(Vec::new(), Vec::new());
        step(&mut state, &empty);
        state.prune_verified(&tracked);
        assert!(state.verified.contains(&key(40000, 443)));
        assert!(!state.verified.contains(&key(40001, 443)));
    }
}
