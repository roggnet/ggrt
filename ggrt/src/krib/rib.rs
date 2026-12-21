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

use std::collections::HashSet;

use super::kernel::KernelError;
use super::{KernelRoute, ProtocolNextHop, ProtocolRoute, RouteProtocol};
use crate::net::prefix::PrefixMap;
use crate::net::{IpNetwork, Ipv4Net, Ipv6Net};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KribChange {
    /// A protocol's best route for a prefix.
    Set(ProtocolRoute),
    /// Removes a protocol's route for a prefix.
    Remove(RouteProtocol, IpNetwork),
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
    routes: Vec<ProtocolRoute>,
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
}

impl Rib {
    pub fn new() -> Self {
        Self::default()
    }

    /// Applies changes. Prefixes whose selected route changed become pending.
    pub fn apply(&mut self, changes: Vec<KribChange>) {
        for change in changes {
            match change {
                KribChange::Set(route) => {
                    let prefix = route.prefix;
                    let protocol = route.protocol;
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
    pub fn selected_route(&self, prefix: &IpNetwork) -> Option<&ProtocolRoute> {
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

    /// Prefixes whose selected route has a link-local next hop.
    pub fn prefixes_via_interface(&self) -> Vec<IpNetwork> {
        self.ipv4
            .values()
            .chain(self.ipv6.values())
            .filter_map(|dest| dest.routes.first())
            .filter(|route| matches!(route.next_hop, ProtocolNextHop::LinkLocal(..)))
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
    use RouteProtocol::Bgp;

    fn net(s: &str) -> IpNetwork {
        s.parse().unwrap()
    }

    fn route(protocol: RouteProtocol, prefix: &str, gateway: &str) -> ProtocolRoute {
        ProtocolRoute {
            protocol,
            prefix: net(prefix),
            next_hop: ProtocolNextHop::Global(gateway.parse().unwrap()),
        }
    }

    fn set(protocol: RouteProtocol, prefix: &str, gateway: &str) -> KribChange {
        KribChange::Set(route(protocol, prefix, gateway))
    }

    fn remove(protocol: RouteProtocol, prefix: &str) -> KribChange {
        KribChange::Remove(protocol, net(prefix))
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
                assert_eq!(
                    rib.selected_route(&net(prefix)),
                    expected.as_ref(),
                    "{} {}",
                    case.name,
                    prefix
                );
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
            assert_eq!(rib.selected_route(&net(prefix)), None, "{}", prefix);
        }
        rib.remove_protocol(Bgp);
        assert!(!rib.has_pending());
    }

    #[test]
    fn test_fib_state() {
        let prefix = net("10.0.0.0/24");
        let installed = KernelRoute {
            prefix,
            gateway: "192.0.2.1".parse().unwrap(),
            ifindex: None,
        };
        let mut rib = Rib::new();
        rib.apply(vec![set(Bgp, "10.0.0.0/24", "192.0.2.1")]);
        rib.set_fib_state(&prefix, FibState::Installed(installed.clone()));
        assert_eq!(rib.installed_prefixes(), vec![prefix]);

        // The destination stays while the kernel still has the route.
        rib.apply(vec![remove(Bgp, "10.0.0.0/24")]);
        assert_eq!(rib.selected_route(&prefix), None);
        assert_eq!(rib.fib_state(&prefix), &FibState::Installed(installed));

        rib.set_fib_state(&prefix, FibState::NotInstalled);
        assert!(rib.ipv4.is_empty());
        assert!(rib.installed_prefixes().is_empty());
    }
}
