// Copyright 2026 ggrt Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! What the server gets from krib: next hop states and interface changes.
//! Paths whose next hop is unreachable are kept out of the Loc-RIB (RFC 4271
//! Section 9.1.2).

use super::BgpServer;
use crate::bgp::log::{info, warn};
use crate::bgp::peer::PendingRoute;
use crate::bgp::table::{Path, RouteDelta, RouteKey, RouteSource};
use crate::bgp::wire::msg_update::NextHopAddr;
use crate::krib::{
    InterfaceIndex, KribClient, KribEvent, NextHop, NextHopState, NextHopUpdate, RouteLookup,
};
use crate::net::IpNetwork;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::IpAddr;
use std::ops::Deref;
use tokio::sync::mpsc;

/// The client, and what krib sent us.
pub(super) struct Krib {
    pub client: KribClient,
    /// The next hops of received paths and what krib said about them.
    pub nhs: HashMap<NextHop, NextHopState>,
    pub events_rx: mpsc::UnboundedReceiver<KribEvent>,
}

impl Krib {
    /// With no krib behind it.
    pub fn disconnected() -> Self {
        Krib {
            client: KribClient::disconnected(),
            nhs: HashMap::new(),
            // Closed until next hops are tracked.
            events_rx: mpsc::unbounded_channel().1,
        }
    }

    /// Saves and logs what krib said about a next hop.
    fn set_nh_state(&mut self, nh: NextHop, state: NextHopState) {
        log_state(&nh, &state);
        self.nhs.insert(nh, state);
    }

    /// IGP metric of the path's next hop. None if the path can't be used: its
    /// next hop is unreachable or in a loop, or installing the route makes a
    /// loop. `iface` is the interface of the peer's session.
    pub fn igp_metric(
        &self,
        iface: Option<InterfaceIndex>,
        key: &RouteKey,
        path: &Path,
    ) -> Option<u32> {
        let RouteKey::Prefix(prefix) = key else {
            return Some(0);
        };
        if !self.installs_routes() {
            return Some(0);
        }
        let nh = forwarding_nh(path.source(), *path.next_hop(), iface)?;
        let NextHopState::Reachable { metric, lookups } = self.nhs.get(&nh)? else {
            return None;
        };
        if makes_loop(prefix, self.metric(), lookups) {
            warn!(%prefix, next_hop = ?nh, "route not used: installing it makes a loop");
            return None;
        }
        Some(*metric)
    }
}

impl Deref for Krib {
    type Target = KribClient;

    fn deref(&self) -> &KribClient {
        &self.client
    }
}

/// Whether installing a route for `prefix` makes a loop: its next hop is then
/// reached through the route itself. `lookups` are how its next hop is reached
/// now.
///
/// Example:
/// 1. 10.0.0.1 is reached through 10.0.0.0/16.
/// 2. A peer sends 10.0.0.0/24 via 10.0.0.1.
/// 3. If we install it, 10.0.0.1 is reached through 10.0.0.0/24, because it is
///    more specific. That route goes via 10.0.0.1: a loop.
fn makes_loop(prefix: &IpNetwork, metric: u32, lookups: &[RouteLookup]) -> bool {
    lookups.iter().any(|lookup| {
        let covers_nh = prefix.contains(&IpNetwork::host(lookup.addr));
        let more_specific = prefix.prefix_len() > lookup.prefix.prefix_len();
        let same_prefix = *prefix == lookup.prefix;
        covers_nh && (more_specific || (same_prefix && metric <= lookup.metric))
    })
}

/// The next hop we forward packets to, for a route from `source` with
/// `next_hop`. It can have a global and a link-local address:
/// - From a multihop peer, we prefer the global one.
/// - From a direct peer, we prefer the link-local one.
///
/// A link-local address needs `iface`, the interface of the peer's session.
/// None if no address is usable, or the route is local.
pub(super) fn forwarding_nh(
    source: RouteSource,
    next_hop: NextHopAddr,
    iface: Option<InterfaceIndex>,
) -> Option<NextHop> {
    if source.is_local() {
        return None;
    }
    let (global, link_local) = match next_hop {
        NextHopAddr::Ipv4(addr) => (Some(IpAddr::V4(addr)), None),
        NextHopAddr::Ipv6(addr) if addr.is_unicast_link_local() => (None, Some(addr)),
        NextHopAddr::Ipv6(addr) => (Some(IpAddr::V6(addr)), None),
        NextHopAddr::Ipv6WithLinkLocal(global, link_local) => {
            let global = Some(IpAddr::V6(global)).filter(|addr| !addr.is_unspecified());
            (global, Some(link_local))
        }
    };
    let link_local = link_local
        .zip(iface)
        .map(|(addr, iface)| NextHop::LinkLocal(addr, iface));
    if source.is_multihop() {
        global.map(NextHop::Recursive).or(link_local)
    } else {
        link_local.or(global.map(NextHop::Direct))
    }
}

fn log_state(nh: &NextHop, state: &NextHopState) {
    match state {
        NextHopState::Unreachable => {
            warn!(next_hop = ?nh, "next hop is unreachable, not using its routes");
        }
        NextHopState::Loop => {
            warn!(
                next_hop = ?nh,
                "routes to the next hop need each other, not using its routes"
            );
        }
        NextHopState::Reachable { metric, .. } => {
            info!(next_hop = ?nh, metric, "next hop is reachable")
        }
    }
}

impl BgpServer {
    /// Tracks the next hops of received paths if krib installs routes.
    pub(super) fn start_nh_tracking(&mut self) {
        if !self.krib.installs_routes() {
            return;
        }
        self.krib.events_rx = self.krib.watch();
        self.rib.set_track_nhs(true);
    }

    /// Tracks the next hops of the peer's announcements.
    pub(super) async fn track_announced(&mut self, peer_ip: IpAddr, routes: &[PendingRoute]) {
        if !self.krib.installs_routes() {
            return;
        }
        let iface = self.session_iface(peer_ip);
        let mut nhs = HashSet::new();
        for route in routes {
            let PendingRoute::Announce(route_path) = route else {
                continue;
            };
            if !matches!(route_path.key, RouteKey::Prefix(_)) {
                continue;
            }
            let path = &route_path.path;
            match forwarding_nh(path.source(), *path.next_hop(), iface) {
                Some(nh) => {
                    nhs.insert(nh);
                }
                None => {
                    warn!(%peer_ip, route = ?route_path.key,
                        "route not used: link-local next hop without an interface");
                }
            }
        }
        self.track_nhs(nhs).await;
    }

    /// Asks krib to track the next hops that aren't yet, and to stop tracking
    /// those that no received path has anymore.
    async fn track_nhs(&mut self, nhs: impl IntoIterator<Item = NextHop>) {
        // First, as one of `nhs` may be tracked but unused.
        self.untrack_unused_nhs();
        let new: Vec<NextHop> = nhs
            .into_iter()
            .filter(|nh| !self.krib.nhs.contains_key(nh))
            .collect();
        if new.is_empty() {
            return;
        }
        let states = self.krib.track_nhs(new.clone()).await;
        for (nh, state) in new.into_iter().zip(states) {
            self.krib.set_nh_state(nh, state);
        }
    }

    /// Untracks the next hops that no received path has anymore.
    fn untrack_unused_nhs(&mut self) {
        if !self.krib.installs_routes() {
            return;
        }
        // Each entry has at most one next hop, so more tracked ones than
        // entries means that some are unused.
        let routes = self.rib.routes_by_nh();
        if self.krib.nhs.len() <= routes.len() {
            return;
        }
        let used: HashSet<NextHop> = routes
            .keys()
            .filter_map(|(source, next_hop)| {
                let iface = self.session_iface(source.peer_ip()?);
                forwarding_nh(*source, *next_hop, iface)
            })
            .collect();
        let unused: Vec<NextHop> = self
            .krib
            .nhs
            .keys()
            .filter(|nh| !used.contains(nh))
            .copied()
            .collect();
        for nh in &unused {
            self.krib.nhs.remove(nh);
        }
        self.krib.untrack_nhs(unused);
    }

    /// Handles the event and all others that are waiting, so that a burst
    /// costs one pass. Interfaces first: a session may have moved off the one
    /// its next hops went down with.
    pub(super) async fn handle_krib_event(&mut self, event: KribEvent) {
        let mut updates = Vec::new();
        let mut ifaces_changed = false;
        let mut next = Some(event);
        while let Some(event) = next {
            match event {
                KribEvent::NextHopUpdates(changed) => updates.extend(changed),
                KribEvent::InterfacesChanged => ifaces_changed = true,
            }
            next = self.krib.events_rx.try_recv().ok();
        }
        if ifaces_changed {
            self.handle_iface_changes().await;
        }
        if !updates.is_empty() {
            self.handle_nh_changes(updates).await;
        }
    }

    /// Selects again for the prefixes through next hops whose state changed.
    async fn handle_nh_changes(&mut self, updates: Vec<NextHopUpdate>) {
        let mut looping_nhs = BTreeSet::new();
        let mut changed = HashSet::new();
        for NextHopUpdate { nh, state } in updates {
            if self.krib.nhs.get(&nh).is_none_or(|known| *known == state) {
                continue;
            }
            if state == NextHopState::Loop {
                looping_nhs.insert(nh);
                continue;
            }
            self.krib.set_nh_state(nh, state);
            changed.insert(nh);
        }
        let delta = self.reimport_routes(&changed);
        self.apply_delta(delta).await;
        self.break_loops(looping_nhs).await;
    }

    /// Drops routes that need each other, until there is no loop.
    ///
    /// Say 10.1.0.0/16 has next hop 10.2.0.1, and 10.2.0.0/16 has next hop
    /// 10.1.0.1. We drop the route with the lowest next hop, 10.2.0.0/16. Now
    /// 10.1.0.0/16 isn't in a loop anymore, so we keep it.
    ///
    /// If we dropped both, both would look usable again. We would add them
    /// back, and the loop with them.
    async fn break_loops(&mut self, looping_nhs: BTreeSet<NextHop>) {
        // Lowest first: a BTreeSet is sorted.
        for nh in looping_nhs {
            // Ask again: the routes we just dropped may have ended its loop.
            // Any other state comes as an event too.
            let state = self.krib.track_nhs(vec![nh]).await.pop();
            if state == Some(NextHopState::Loop) {
                self.drop_looping_routes(nh).await;
            }
        }
    }

    /// Takes the routes with this next hop out of the Loc-RIB, krib and our
    /// peers. Import rejects them for as long as its state is Loop.
    async fn drop_looping_routes(&mut self, nh: NextHop) {
        self.krib.set_nh_state(nh, NextHopState::Loop);
        let delta = self.reimport_routes(&HashSet::from([nh]));
        self.apply_delta(delta).await;
    }

    /// Runs import again for the routes with these next hops. Those that pass
    /// go into the Loc-RIB, the others are taken out.
    fn reimport_routes(&mut self, nhs: &HashSet<NextHop>) -> RouteDelta {
        let mut delta = RouteDelta::new();
        if nhs.is_empty() {
            return delta;
        }
        let mut routes: HashMap<IpAddr, HashSet<RouteKey>> = HashMap::new();
        for ((source, next_hop), keys) in self.rib.routes_by_nh() {
            let Some(peer_ip) = source.peer_ip() else {
                continue;
            };
            let nh = forwarding_nh(*source, *next_hop, self.session_iface(peer_ip));
            if nh.is_some_and(|nh| nhs.contains(&nh)) {
                routes
                    .entry(peer_ip)
                    .or_default()
                    .extend(keys.iter().cloned());
            }
        }
        for (peer_ip, keys) in routes {
            let keys: Vec<RouteKey> = keys.into_iter().collect();
            delta.extend(self.reapply_import_policy(peer_ip, Some(&keys)));
        }
        delta
    }

    /// Finds the interface of each session again: its address may have moved,
    /// or the interface was created again with a new index.
    async fn handle_iface_changes(&mut self) {
        let sessions: Vec<(IpAddr, IpAddr)> = self
            .peers
            .iter()
            .filter_map(|(peer_ip, peer)| {
                Some((*peer_ip, peer.conn.conn_info.as_ref()?.local_addr))
            })
            .collect();
        for (peer_ip, local_addr) in sessions {
            // While there is none, keep the last one.
            if let Some(iface) = self.find_session_iface(peer_ip, local_addr).await {
                self.set_session_iface(peer_ip, iface.index).await;
            }
        }
    }

    /// Saves the interface that the peer's session runs on. If it changed,
    /// moves the peer's routes with a link-local next hop to the new one.
    ///
    /// Say the session moves from eth0 to eth1. A route with next hop fe80::2
    /// was installed through fe80::2 on eth0. We install it again through
    /// fe80::2 on eth1.
    pub(super) async fn set_session_iface(&mut self, peer_ip: IpAddr, iface: InterfaceIndex) {
        let Some(peer) = self.peers.get_mut(&peer_ip) else {
            return;
        };
        let before = peer.last_iface.replace(iface);
        if before == Some(iface) || !self.krib.installs_routes() {
            return;
        }
        let mut nhs = HashSet::new();
        let mut keys = HashSet::new();
        for ((source, next_hop), nh_keys) in self.rib.routes_by_nh() {
            if source.peer_ip() != Some(peer_ip) {
                continue;
            }
            let nh = forwarding_nh(*source, *next_hop, Some(iface));
            if nh != forwarding_nh(*source, *next_hop, before) {
                nhs.extend(nh);
                keys.extend(nh_keys.iter().cloned());
            }
        }
        if keys.is_empty() {
            return;
        }
        let keys: Vec<RouteKey> = keys.into_iter().collect();
        info!(%peer_ip, ?iface, "session moved to another interface");
        self.track_nhs(nhs).await;
        let delta = self.reapply_import_policy(peer_ip, Some(&keys));
        self.apply_delta(delta).await;
        // The paths are the same, but krib has them on the old interface.
        self.install_best_routes(&keys);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bgp::table::RoutePath;
    use crate::bgp::test_helpers::create_test_path_with;
    use crate::conf::bgp::BgpConfig;
    use crate::krib::{start as start_krib, MemoryKernel, RouteInstall};
    use std::net::Ipv4Addr;
    use std::sync::Arc;

    const PEER_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9));

    fn key(prefix: &str) -> RouteKey {
        RouteKey::Prefix(prefix.parse().unwrap())
    }

    fn nh(addr: &str) -> NextHop {
        NextHop::Recursive(addr.parse().unwrap())
    }

    /// A path from a multihop peer.
    fn path_via(next_hop: &str) -> Arc<Path> {
        let bgp_id = Ipv4Addr::new(192, 0, 2, 9);
        create_test_path_with(PEER_IP, bgp_id, |path| {
            path.update_attrs(|attrs| {
                attrs.next_hop = NextHopAddr::Ipv4(next_hop.parse().unwrap());
                attrs.source = RouteSource::Ebgp {
                    peer_ip: PEER_IP,
                    bgp_id,
                    multihop: true,
                };
            })
        })
    }

    async fn krib_client(route_install: RouteInstall) -> KribClient {
        start_krib(MemoryKernel::new(), route_install)
            .await
            .unwrap()
    }

    #[test]
    fn test_makes_loop() {
        // (name, route the next hop 10.1.0.1 is reached through, its metric,
        // new route with metric 20, loop)
        let cases = [
            ("more specific", "10.0.0.0/8", 10, "10.1.0.0/16", true),
            ("host route", "10.0.0.0/8", 10, "10.1.0.1/32", true),
            ("doesn't cover it", "10.0.0.0/8", 50, "10.2.0.0/16", false),
            ("less specific", "10.1.0.0/16", 50, "10.0.0.0/8", false),
            (
                "same, higher metric",
                "10.1.0.0/16",
                10,
                "10.1.0.0/16",
                false,
            ),
            ("same, equal metric", "10.1.0.0/16", 20, "10.1.0.0/16", true),
            ("same, lower metric", "10.1.0.0/16", 50, "10.1.0.0/16", true),
        ];
        for (name, prefix, metric, new, expected) in cases {
            let lookups = [RouteLookup {
                addr: "10.1.0.1".parse().unwrap(),
                prefix: prefix.parse().unwrap(),
                metric,
            }];
            let new: IpNetwork = new.parse().unwrap();
            assert_eq!(makes_loop(&new, 20, &lookups), expected, "{}", name);
        }
    }

    #[tokio::test]
    async fn test_igp_metric() {
        let reachable = |prefix: &str| {
            Some(NextHopState::Reachable {
                metric: 15,
                lookups: vec![RouteLookup {
                    addr: "10.255.0.1".parse().unwrap(),
                    prefix: prefix.parse().unwrap(),
                    metric: 15,
                }],
            })
        };
        let on = RouteInstall::On { metric: 20 };
        // (name, installs, state of the next hop 10.255.0.1, route, IGP metric,
        // None if it can't be used)
        let cases = [
            (
                "reachable",
                on,
                reachable("10.255.0.0/16"),
                "10.0.0.0/24",
                Some(15),
            ),
            (
                "unreachable",
                on,
                Some(NextHopState::Unreachable),
                "10.0.0.0/24",
                None,
            ),
            (
                "in a loop",
                on,
                Some(NextHopState::Loop),
                "10.0.0.0/24",
                None,
            ),
            ("not tracked", on, None, "10.0.0.0/24", None),
            (
                "installing it makes a loop",
                on,
                reachable("10.255.0.0/16"),
                "10.255.0.1/32",
                None,
            ),
            (
                "the kernel has the same route with a lower metric",
                on,
                reachable("10.255.0.1/32"),
                "10.255.0.1/32",
                Some(15),
            ),
            (
                "no installs: not checked",
                RouteInstall::Off,
                None,
                "10.0.0.0/24",
                Some(0),
            ),
        ];
        for (name, route_install, state, prefix, expected) in cases {
            let mut krib = Krib::disconnected();
            krib.client = krib_client(route_install).await;
            if let Some(state) = state {
                krib.set_nh_state(nh("10.255.0.1"), state);
            }
            let igp_metric = krib.igp_metric(None, &key(prefix), &path_via("10.255.0.1"));
            assert_eq!(igp_metric, expected, "{}", name);
        }
    }

    #[tokio::test]
    async fn test_track_nhs() {
        let config = BgpConfig::new(65000, Ipv4Addr::new(1, 1, 1, 1))
            .with_listen_addr("127.0.0.1:0".parse().unwrap());
        let mut server = BgpServer::from_config(config).unwrap();
        server.set_krib(krib_client(RouteInstall::On { metric: 20 }).await);
        server.start_nh_tracking();

        let announce = |prefix, next_hop| {
            PendingRoute::Announce(RoutePath {
                key: key(prefix),
                path: path_via(next_hop),
            })
        };
        let withdraw = |prefix| PendingRoute::Withdraw((key(prefix), None));
        // An unused next hop stays tracked until the next UPDATE.
        // (name, routes, tracked next hops)
        let steps = [
            (
                "two next hops",
                vec![
                    announce("10.0.1.0/24", "10.255.0.1"),
                    announce("10.0.2.0/24", "10.255.0.1"),
                    announce("10.0.3.0/24", "10.255.0.2"),
                ],
                vec![nh("10.255.0.1"), nh("10.255.0.2")],
            ),
            (
                "no route has the first one anymore",
                vec![withdraw("10.0.1.0/24"), withdraw("10.0.2.0/24")],
                vec![nh("10.255.0.1"), nh("10.255.0.2")],
            ),
            (
                "it comes back",
                vec![announce("10.0.1.0/24", "10.255.0.1")],
                vec![nh("10.255.0.1"), nh("10.255.0.2")],
            ),
            (
                "the second one is replaced",
                vec![announce("10.0.3.0/24", "10.255.0.3")],
                vec![nh("10.255.0.1"), nh("10.255.0.2"), nh("10.255.0.3")],
            ),
            (
                "next UPDATE",
                vec![withdraw("10.0.9.0/24")],
                vec![nh("10.255.0.1"), nh("10.255.0.3")],
            ),
        ];
        for (name, mut routes, expected) in steps {
            server.track_announced(PEER_IP, &routes).await;
            server.rib.apply_update(
                PEER_IP,
                &mut routes,
                &HashMap::new(),
                |_| {},
                |_, _| Some(0),
            );
            let mut tracked: Vec<NextHop> = server.krib.nhs.keys().copied().collect();
            tracked.sort();
            assert_eq!(tracked, expected, "{}", name);
        }
    }
}
