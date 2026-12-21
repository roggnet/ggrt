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

//! Routes from every source, per prefix, and selection between them.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Weak};

use super::kernel::KernelError;
use super::{KernelRoute, ProtocolNextHop, ProtocolRoute, RouteProtocol, WeightedNextHop};
use crate::net::prefix::PrefixMap;
use crate::net::{IpNetwork, Ipv4Net, Ipv6Net};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KribChange {
    /// A protocol's best route for a prefix.
    Set(ProtocolRoute),
    /// Removes a protocol's route for a prefix.
    Remove(RouteProtocol, IpNetwork),
}

/// Next hops shared by every route through them.
#[derive(Debug, PartialEq, Eq)]
pub struct NextHopGroup {
    /// Sorted, one per next hop. Several for ECMP.
    pub next_hops: Vec<WeightedNextHop>,
}

impl NextHopGroup {
    /// Kernel indexes of the interfaces of link-local next hops.
    fn link_local_ifindexes(&self) -> impl Iterator<Item = u32> + '_ {
        self.next_hops
            .iter()
            .filter_map(|weighted| match weighted.next_hop {
                ProtocolNextHop::Global(_) => None,
                ProtocolNextHop::LinkLocal(_, ifindex) => Some(ifindex),
            })
    }
}

/// A protocol's route as the rib keeps it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RibRoute {
    pub protocol: RouteProtocol,
    pub prefix: IpNetwork,
    pub next_hop_group: Arc<NextHopGroup>,
}

/// What the kernel has for a prefix.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum FibState {
    #[default]
    NotInstalled,
    Installed(KernelRoute),
    Failed(KernelRoute, KernelError),
}

/// A prefix: every protocol's route for it, and what the kernel has.
#[derive(Default)]
struct Destination {
    /// Best first, at most one per protocol.
    routes: Vec<RibRoute>,
    fib_state: FibState,
}

impl Destination {
    fn is_empty(&self) -> bool {
        self.routes.is_empty() && self.fib_state == FibState::NotInstalled
    }
}

#[derive(Default)]
pub struct Rib {
    ipv4: PrefixMap<Ipv4Net, Destination>,
    ipv6: PrefixMap<Ipv6Net, Destination>,
    /// Prefixes whose kernel route may not match the selected one.
    pending: HashSet<IpNetwork>,
    /// Every next hop group in use. Routes hold the groups.
    next_hop_groups: HashMap<Vec<WeightedNextHop>, Weak<NextHopGroup>>,
    /// The groups with a link-local next hop, per interface.
    groups_by_interface: HashMap<u32, Vec<Weak<NextHopGroup>>>,
}

impl Rib {
    pub fn new() -> Self {
        Self::default()
    }

    /// Applies changes. Prefixes whose selected route changed become pending.
    pub fn apply(&mut self, changes: Vec<KribChange>) {
        for change in changes {
            match change {
                KribChange::Set(route) if route.next_hops.is_empty() => {
                    if self.remove(route.protocol, route.prefix) {
                        self.pending.insert(route.prefix);
                    }
                }
                KribChange::Set(route) => {
                    let prefix = route.prefix;
                    let protocol = route.protocol;
                    let route = RibRoute {
                        protocol,
                        prefix,
                        next_hop_group: self.next_hop_group(route.next_hops),
                    };
                    let dest = self.dest_or_insert(prefix);
                    let before = dest.routes.first().cloned();
                    dest.routes.retain(|route| route.protocol != protocol);
                    dest.routes.push(route);
                    dest.routes.sort_by_key(|route| route.protocol);
                    if dest.routes.first() != before.as_ref() {
                        self.pending.insert(prefix);
                    }
                }
                KribChange::Remove(protocol, prefix) => {
                    if self.remove(protocol, prefix) {
                        self.pending.insert(prefix);
                    }
                }
            }
        }
        self.next_hop_groups
            .retain(|_, group| group.strong_count() > 0);
        self.groups_by_interface.retain(|_, groups| {
            groups.retain(|group| group.strong_count() > 0);
            !groups.is_empty()
        });
    }

    /// Removes all routes of a protocol.
    pub fn remove_protocol(&mut self, protocol: RouteProtocol) {
        let has_route =
            |dest: &Destination| dest.routes.iter().any(|route| route.protocol == protocol);
        let prefixes: Vec<IpNetwork> = self
            .ipv4
            .iter()
            .filter(|(_, dest)| has_route(dest))
            .map(|(net, _)| IpNetwork::V4(*net))
            .chain(
                self.ipv6
                    .iter()
                    .filter(|(_, dest)| has_route(dest))
                    .map(|(net, _)| IpNetwork::V6(*net)),
            )
            .collect();
        let changes = prefixes
            .into_iter()
            .map(|prefix| KribChange::Remove(protocol, prefix))
            .collect();
        self.apply(changes);
    }

    /// Makes a prefix pending, so it is written again.
    pub fn mark_pending(&mut self, prefix: IpNetwork) {
        self.pending.insert(prefix);
    }

    pub fn has_pending(&self) -> bool {
        !self.pending.is_empty()
    }

    /// Takes up to `max` pending prefixes.
    pub fn take_pending(&mut self, max: usize) -> Vec<IpNetwork> {
        let prefixes: Vec<IpNetwork> = self.pending.iter().take(max).copied().collect();
        for prefix in &prefixes {
            self.pending.remove(prefix);
        }
        prefixes
    }

    /// The route chosen for the kernel among protocols' routes.
    pub fn selected_route(&self, prefix: &IpNetwork) -> Option<&RibRoute> {
        self.dest(prefix)?.routes.first()
    }

    pub fn fib_state(&self, prefix: &IpNetwork) -> &FibState {
        match self.dest(prefix) {
            Some(dest) => &dest.fib_state,
            None => &FibState::NotInstalled,
        }
    }

    pub fn set_fib_state(&mut self, prefix: &IpNetwork, state: FibState) {
        let Some(dest) = self.dest_mut(prefix) else {
            return;
        };
        dest.fib_state = state;
        self.remove_prefix_if_empty(prefix);
    }

    /// Prefixes whose selected route has a link-local next hop on one of
    /// these interfaces.
    pub fn prefixes_via_link_local(&self, ifindexes: &HashSet<u32>) -> Vec<IpNetwork> {
        // Most interface changes touch no group: skip the walk.
        let any_group = ifindexes
            .iter()
            .any(|ifindex| self.groups_by_interface.contains_key(ifindex));
        if !any_group {
            return Vec::new();
        }
        self.ipv4
            .values()
            .chain(self.ipv6.values())
            .filter_map(|dest| dest.routes.first())
            .filter(|route| {
                route
                    .next_hop_group
                    .link_local_ifindexes()
                    .any(|ifindex| ifindexes.contains(&ifindex))
            })
            .map(|route| route.prefix)
            .collect()
    }

    /// How many routes the kernel has from us.
    pub fn installed_count(&self) -> usize {
        self.ipv4
            .values()
            .chain(self.ipv6.values())
            .filter(|dest| matches!(dest.fib_state, FibState::Installed(_)))
            .count()
    }

    /// Prefixes of the routes the kernel has from us.
    pub fn installed_prefixes(&self) -> Vec<IpNetwork> {
        self.ipv4
            .values()
            .chain(self.ipv6.values())
            .filter_map(|dest| match &dest.fib_state {
                FibState::Installed(route) => Some(route.prefix),
                _ => None,
            })
            .collect()
    }

    /// Prefixes we installed, or tried to install and failed.
    pub fn written_prefixes(&self) -> Vec<IpNetwork> {
        let written = |dest: &Destination| dest.fib_state != FibState::NotInstalled;
        self.ipv4
            .iter()
            .filter(|(_, dest)| written(dest))
            .map(|(net, _)| IpNetwork::V4(*net))
            .chain(
                self.ipv6
                    .iter()
                    .filter(|(_, dest)| written(dest))
                    .map(|(net, _)| IpNetwork::V6(*net)),
            )
            .collect()
    }

    /// The group for these next hops: the one in use, or a new one. A next
    /// hop given twice keeps its lowest weight.
    fn next_hop_group(&mut self, mut next_hops: Vec<WeightedNextHop>) -> Arc<NextHopGroup> {
        next_hops.sort();
        next_hops.dedup_by(|later, earlier| later.next_hop == earlier.next_hop);
        if let Some(group) = self.next_hop_groups.get(&next_hops).and_then(Weak::upgrade) {
            return group;
        }
        let group = Arc::new(NextHopGroup {
            next_hops: next_hops.clone(),
        });
        self.next_hop_groups
            .insert(next_hops, Arc::downgrade(&group));
        let ifindexes: HashSet<u32> = group.link_local_ifindexes().collect();
        for ifindex in ifindexes {
            self.groups_by_interface
                .entry(ifindex)
                .or_default()
                .push(Arc::downgrade(&group));
        }
        group
    }

    /// Removes a protocol's route. Returns true if the selected route changed.
    fn remove(&mut self, protocol: RouteProtocol, prefix: IpNetwork) -> bool {
        let Some(dest) = self.dest_mut(&prefix) else {
            return false;
        };
        let was_selected = dest.routes.first().map(|route| route.protocol) == Some(protocol);
        dest.routes.retain(|route| route.protocol != protocol);
        self.remove_prefix_if_empty(&prefix);
        was_selected
    }

    fn remove_prefix_if_empty(&mut self, prefix: &IpNetwork) {
        match prefix {
            IpNetwork::V4(net) => {
                if self.ipv4.get(net).is_some_and(Destination::is_empty) {
                    self.ipv4.remove(net);
                }
            }
            IpNetwork::V6(net) => {
                if self.ipv6.get(net).is_some_and(Destination::is_empty) {
                    self.ipv6.remove(net);
                }
            }
        }
    }

    fn dest(&self, prefix: &IpNetwork) -> Option<&Destination> {
        match prefix {
            IpNetwork::V4(net) => self.ipv4.get(net),
            IpNetwork::V6(net) => self.ipv6.get(net),
        }
    }

    fn dest_mut(&mut self, prefix: &IpNetwork) -> Option<&mut Destination> {
        match prefix {
            IpNetwork::V4(net) => self.ipv4.get_mut(net),
            IpNetwork::V6(net) => self.ipv6.get_mut(net),
        }
    }

    fn dest_or_insert(&mut self, prefix: IpNetwork) -> &mut Destination {
        match prefix {
            IpNetwork::V4(net) => self.ipv4.get_or_insert_with(net, Destination::default),
            IpNetwork::V6(net) => self.ipv6.get_or_insert_with(net, Destination::default),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::krib::KernelNextHop;
    use RouteProtocol::Bgp;

    fn net(s: &str) -> IpNetwork {
        s.parse().unwrap()
    }

    fn route(protocol: RouteProtocol, prefix: &str, gateway: &str) -> ProtocolRoute {
        ecmp_route(protocol, prefix, &[gateway])
    }

    /// A route through each of `gateways`.
    fn ecmp_route(protocol: RouteProtocol, prefix: &str, gateways: &[&str]) -> ProtocolRoute {
        ProtocolRoute {
            protocol,
            prefix: net(prefix),
            next_hops: gateways
                .iter()
                .map(|gateway| {
                    WeightedNextHop::new(ProtocolNextHop::Global(gateway.parse().unwrap()))
                })
                .collect(),
        }
    }

    fn set(protocol: RouteProtocol, prefix: &str, gateway: &str) -> KribChange {
        KribChange::Set(route(protocol, prefix, gateway))
    }

    fn remove(protocol: RouteProtocol, prefix: &str) -> KribChange {
        KribChange::Remove(protocol, net(prefix))
    }

    /// A route through `gateway` with `weight`, and through 192.0.2.9.
    fn weighted_route(prefix: &str, gateway: &str, weight: u16) -> ProtocolRoute {
        let mut route = ecmp_route(Bgp, prefix, &["192.0.2.9"]);
        route.next_hops.push(WeightedNextHop {
            next_hop: ProtocolNextHop::Global(gateway.parse().unwrap()),
            weight,
        });
        route
    }

    /// The selected route, as its protocol gave it.
    fn selected(rib: &Rib, prefix: &str) -> Option<ProtocolRoute> {
        rib.selected_route(&net(prefix)).map(|route| ProtocolRoute {
            protocol: route.protocol,
            prefix: route.prefix,
            next_hops: route.next_hop_group.next_hops.clone(),
        })
    }

    fn set_link_local(prefix: &str, ifindex: u32) -> KribChange {
        KribChange::Set(ProtocolRoute {
            protocol: Bgp,
            prefix: net(prefix),
            next_hops: vec![WeightedNextHop::new(ProtocolNextHop::LinkLocal(
                "fe80::2".parse().unwrap(),
                ifindex,
            ))],
        })
    }

    #[test]
    fn test_selection() {
        struct Case {
            name: &'static str,
            /// Changes, and the prefixes they make pending.
            steps: Vec<(Vec<KribChange>, Vec<&'static str>)>,
            /// Selected route per prefix after the last step.
            selected: Vec<(&'static str, Option<ProtocolRoute>)>,
        }

        let cases = vec![
            Case {
                name: "single route",
                steps: vec![(
                    vec![set(Bgp, "10.0.0.0/24", "192.0.2.1")],
                    vec!["10.0.0.0/24"],
                )],
                selected: vec![("10.0.0.0/24", Some(route(Bgp, "10.0.0.0/24", "192.0.2.1")))],
            },
            Case {
                name: "same route again changes nothing",
                steps: vec![
                    (
                        vec![set(Bgp, "10.0.0.0/24", "192.0.2.1")],
                        vec!["10.0.0.0/24"],
                    ),
                    (vec![set(Bgp, "10.0.0.0/24", "192.0.2.1")], vec![]),
                ],
                selected: vec![("10.0.0.0/24", Some(route(Bgp, "10.0.0.0/24", "192.0.2.1")))],
            },
            Case {
                name: "replace next hop",
                steps: vec![
                    (
                        vec![set(Bgp, "10.0.0.0/24", "192.0.2.1")],
                        vec!["10.0.0.0/24"],
                    ),
                    (
                        vec![set(Bgp, "10.0.0.0/24", "192.0.2.2")],
                        vec!["10.0.0.0/24"],
                    ),
                ],
                selected: vec![("10.0.0.0/24", Some(route(Bgp, "10.0.0.0/24", "192.0.2.2")))],
            },
            Case {
                name: "remove last route",
                steps: vec![
                    (
                        vec![set(Bgp, "2001:db8::/32", "2001:db8:1::1")],
                        vec!["2001:db8::/32"],
                    ),
                    (vec![remove(Bgp, "2001:db8::/32")], vec!["2001:db8::/32"]),
                ],
                selected: vec![("2001:db8::/32", None)],
            },
            Case {
                name: "no next hops removes the route",
                steps: vec![
                    (
                        vec![set(Bgp, "10.0.0.0/24", "192.0.2.1")],
                        vec!["10.0.0.0/24"],
                    ),
                    (
                        vec![KribChange::Set(ecmp_route(Bgp, "10.0.0.0/24", &[]))],
                        vec!["10.0.0.0/24"],
                    ),
                ],
                selected: vec![("10.0.0.0/24", None)],
            },
            Case {
                name: "ECMP next hops are sorted and deduplicated",
                steps: vec![(
                    vec![KribChange::Set(ecmp_route(
                        Bgp,
                        "10.0.0.0/24",
                        &["192.0.2.2", "192.0.2.1", "192.0.2.2"],
                    ))],
                    vec!["10.0.0.0/24"],
                )],
                selected: vec![(
                    "10.0.0.0/24",
                    Some(ecmp_route(Bgp, "10.0.0.0/24", &["192.0.2.1", "192.0.2.2"])),
                )],
            },
            Case {
                name: "a next hop given twice keeps its lowest weight",
                steps: vec![(
                    vec![KribChange::Set({
                        let mut route = weighted_route("10.0.0.0/24", "192.0.2.1", 3);
                        route
                            .next_hops
                            .extend(weighted_route("10.0.0.0/24", "192.0.2.1", 2).next_hops);
                        route
                    })],
                    vec!["10.0.0.0/24"],
                )],
                selected: vec![(
                    "10.0.0.0/24",
                    Some({
                        let mut route = weighted_route("10.0.0.0/24", "192.0.2.1", 2);
                        route.next_hops.sort();
                        route
                    }),
                )],
            },
            Case {
                name: "another weight changes the route",
                steps: vec![
                    (
                        vec![KribChange::Set(weighted_route(
                            "10.0.0.0/24",
                            "192.0.2.1",
                            1,
                        ))],
                        vec!["10.0.0.0/24"],
                    ),
                    (
                        vec![KribChange::Set(weighted_route(
                            "10.0.0.0/24",
                            "192.0.2.1",
                            3,
                        ))],
                        vec!["10.0.0.0/24"],
                    ),
                ],
                selected: vec![(
                    "10.0.0.0/24",
                    Some({
                        let mut route = weighted_route("10.0.0.0/24", "192.0.2.1", 3);
                        route.next_hops.sort();
                        route
                    }),
                )],
            },
            Case {
                name: "remove unknown prefix",
                steps: vec![(vec![remove(Bgp, "10.0.0.0/24")], vec![])],
                selected: vec![("10.0.0.0/24", None)],
            },
            Case {
                name: "flap in one batch makes prefix pending once",
                steps: vec![(
                    vec![
                        set(Bgp, "10.0.0.0/24", "192.0.2.1"),
                        remove(Bgp, "10.0.0.0/24"),
                        set(Bgp, "10.0.0.0/24", "192.0.2.2"),
                    ],
                    vec!["10.0.0.0/24"],
                )],
                selected: vec![("10.0.0.0/24", Some(route(Bgp, "10.0.0.0/24", "192.0.2.2")))],
            },
        ];

        for case in cases {
            let mut rib = Rib::new();
            for (step, (changes, expected)) in case.steps.into_iter().enumerate() {
                rib.apply(changes);
                let expected: Vec<IpNetwork> = expected.into_iter().map(net).collect();
                assert_eq!(
                    rib.take_pending(usize::MAX),
                    expected,
                    "{} step {}",
                    case.name,
                    step
                );
            }
            for (prefix, expected) in case.selected {
                assert_eq!(selected(&rib, prefix), expected, "{} {}", case.name, prefix);
            }
        }
    }

    #[test]
    fn test_remove_protocol() {
        let mut rib = Rib::new();
        rib.apply(vec![
            set(Bgp, "10.0.0.0/24", "192.0.2.1"),
            set(Bgp, "10.0.1.0/24", "192.0.2.1"),
            set(Bgp, "2001:db8::/32", "2001:db8:1::1"),
        ]);
        rib.take_pending(usize::MAX);

        rib.remove_protocol(Bgp);
        let mut pending = rib.take_pending(usize::MAX);
        pending.sort_by_key(|prefix| prefix.to_string());
        assert_eq!(
            pending,
            vec![net("10.0.0.0/24"), net("10.0.1.0/24"), net("2001:db8::/32")]
        );
        for prefix in ["10.0.0.0/24", "10.0.1.0/24", "2001:db8::/32"] {
            assert_eq!(selected(&rib, prefix), None, "{}", prefix);
        }
        rib.remove_protocol(Bgp);
        assert!(!rib.has_pending());
    }

    #[test]
    fn test_fib_state() {
        let prefix = net("10.0.0.0/24");
        let installed = KernelRoute {
            prefix,
            next_hops: vec![KernelNextHop {
                gateway: "192.0.2.1".parse().unwrap(),
                ifindex: None,
                weight: 1,
            }],
        };
        let mut rib = Rib::new();
        rib.apply(vec![set(Bgp, "10.0.0.0/24", "192.0.2.1")]);
        rib.set_fib_state(&prefix, FibState::Installed(installed.clone()));
        assert_eq!(rib.installed_prefixes(), vec![prefix]);

        // The destination stays while the kernel still has the route.
        rib.apply(vec![remove(Bgp, "10.0.0.0/24")]);
        assert_eq!(selected(&rib, "10.0.0.0/24"), None);
        assert_eq!(rib.fib_state(&prefix), &FibState::Installed(installed));

        rib.set_fib_state(&prefix, FibState::NotInstalled);
        assert!(rib.ipv4.is_empty());
        assert!(rib.installed_prefixes().is_empty());
    }

    #[test]
    fn test_next_hop_groups() {
        let mut rib = Rib::new();
        rib.apply(vec![
            set(Bgp, "10.0.0.0/24", "192.0.2.1"),
            set(Bgp, "10.0.1.0/24", "192.0.2.1"),
            set(Bgp, "10.0.2.0/24", "192.0.2.2"),
        ]);
        let group = |prefix: &str| {
            rib.selected_route(&net(prefix))
                .unwrap()
                .next_hop_group
                .clone()
        };
        assert!(Arc::ptr_eq(&group("10.0.0.0/24"), &group("10.0.1.0/24")));
        assert!(!Arc::ptr_eq(&group("10.0.0.0/24"), &group("10.0.2.0/24")));
        assert_eq!(rib.next_hop_groups.len(), 2);

        // The same ECMP next hops in any order share a group.
        rib.apply(vec![
            KribChange::Set(ecmp_route(Bgp, "10.0.3.0/24", &["192.0.2.1", "192.0.2.2"])),
            KribChange::Set(ecmp_route(Bgp, "10.0.4.0/24", &["192.0.2.2", "192.0.2.1"])),
        ]);
        let group = |prefix: &str| {
            rib.selected_route(&net(prefix))
                .unwrap()
                .next_hop_group
                .clone()
        };
        assert!(Arc::ptr_eq(&group("10.0.3.0/24"), &group("10.0.4.0/24")));
        assert_eq!(rib.next_hop_groups.len(), 3);

        // Another weight makes another group.
        rib.apply(vec![KribChange::Set(weighted_route(
            "10.0.5.0/24",
            "192.0.2.1",
            2,
        ))]);
        assert_eq!(rib.next_hop_groups.len(), 4);
        rib.apply(vec![
            remove(Bgp, "10.0.3.0/24"),
            remove(Bgp, "10.0.4.0/24"),
            remove(Bgp, "10.0.5.0/24"),
        ]);
        assert_eq!(rib.next_hop_groups.len(), 2);

        // (changes, next hop groups left)
        let steps = [
            (vec![set(Bgp, "10.0.2.0/24", "192.0.2.1")], 1),
            (vec![set(Bgp, "10.0.0.0/24", "192.0.2.3")], 2),
            (vec![remove(Bgp, "10.0.0.0/24")], 1),
            (
                vec![
                    remove(Bgp, "10.0.1.0/24"),
                    set(Bgp, "10.0.1.0/24", "192.0.2.1"),
                ],
                1,
            ),
        ];
        for (step, (changes, expected)) in steps.into_iter().enumerate() {
            rib.apply(changes);
            assert_eq!(rib.next_hop_groups.len(), expected, "step {}", step);
        }
        rib.remove_protocol(Bgp);
        assert!(rib.next_hop_groups.is_empty());
    }

    #[test]
    fn test_prefixes_via_link_local() {
        let mut rib = Rib::new();
        rib.apply(vec![
            set(Bgp, "10.0.0.0/24", "192.0.2.1"),
            set_link_local("2001:db8:1::/48", 3),
            set_link_local("2001:db8:2::/48", 3),
            set_link_local("2001:db8:3::/48", 4),
        ]);
        let cases = [
            (vec![], vec![]),
            (vec![9], vec![]),
            (vec![3], vec!["2001:db8:1::/48", "2001:db8:2::/48"]),
            (
                vec![3, 4],
                vec!["2001:db8:1::/48", "2001:db8:2::/48", "2001:db8:3::/48"],
            ),
        ];
        for (ifindexes, expected) in cases {
            let ifindexes: HashSet<u32> = ifindexes.into_iter().collect();
            let mut prefixes = rib.prefixes_via_link_local(&ifindexes);
            prefixes.sort_by_key(|prefix| prefix.to_string());
            let expected: Vec<IpNetwork> = expected.into_iter().map(net).collect();
            assert_eq!(prefixes, expected, "{:?}", ifindexes);
        }

        // A group leaves the index with its last route.
        let indexed = |rib: &Rib| {
            let mut ifindexes: Vec<u32> = rib.groups_by_interface.keys().copied().collect();
            ifindexes.sort();
            ifindexes
        };
        assert_eq!(indexed(&rib), vec![3, 4]);
        rib.apply(vec![remove(Bgp, "2001:db8:3::/48")]);
        assert_eq!(indexed(&rib), vec![3]);
        rib.apply(vec![set(Bgp, "2001:db8:1::/48", "2001:db8::1")]);
        assert_eq!(indexed(&rib), vec![3]);
        rib.apply(vec![set(Bgp, "2001:db8:2::/48", "2001:db8::1")]);
        assert!(indexed(&rib).is_empty());
        let all: HashSet<u32> = HashSet::from([3, 4]);
        assert!(rib.prefixes_via_link_local(&all).is_empty());
    }
}
