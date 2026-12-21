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

//! The next hops in use, and what each one resolves to.

use std::collections::{HashMap, HashSet};
use std::mem;
use std::net::IpAddr;
use std::sync::Arc;

use tracing::debug;

use super::resolve::Resolved;
use super::rib::unlink;
use super::table_route::NextHopGroup;
use super::{InterfaceIndex, NextHop};
use crate::net::prefix::PrefixTrie;
use crate::net::{IpNetwork, Ipv4Net, Ipv6Net};

/// A next hop in use.
#[derive(Default)]
struct ResolvedNextHop {
    /// None until it is resolved.
    result: Option<Resolved>,
    /// Groups that have it.
    groups: HashSet<Arc<NextHopGroup>>,
}

/// The next hops of every group in use.
#[derive(Default)]
pub struct NextHopTable {
    nhs: HashMap<NextHop, ResolvedNextHop>,
    /// Addresses of direct and recursive next hops, to find those inside a
    /// prefix.
    ipv4: PrefixTrie<Ipv4Net, ()>,
    ipv6: PrefixTrie<Ipv6Net, ()>,
    /// By interface index, link-local next hops on it.
    link_local: HashMap<InterfaceIndex, HashSet<NextHop>>,
    /// Next hops to resolve that are new, or whose interface went up or
    /// down.
    to_resolve: HashSet<NextHop>,
}

impl NextHopTable {
    /// Adds a next hop of `group`. A new one has to be resolved.
    pub fn add(&mut self, nh: NextHop, group: &Arc<NextHopGroup>) {
        if !self.nhs.contains_key(&nh) {
            self.to_resolve.insert(nh);
            match nh {
                NextHop::Direct(addr) | NextHop::Recursive(addr) => {
                    match IpNetwork::host(addr) {
                        IpNetwork::V4(host) => self.ipv4.insert(host, ()),
                        IpNetwork::V6(host) => self.ipv6.insert(host, ()),
                    };
                }
                NextHop::LinkLocal(_, ifindex) => {
                    self.link_local.entry(ifindex).or_default().insert(nh);
                }
            }
        }
        let resolved = self.nhs.entry(nh).or_default();
        resolved.groups.insert(Arc::clone(group));
    }

    /// `group` no longer has `nh`. Removes it if no other group does.
    pub fn remove(&mut self, nh: &NextHop, group: &Arc<NextHopGroup>) {
        let Some(resolved) = self.nhs.get_mut(nh) else {
            return;
        };
        resolved.groups.remove(group);
        if !resolved.groups.is_empty() {
            return;
        }
        self.nhs.remove(nh);
        self.to_resolve.remove(nh);
        match nh {
            NextHop::Direct(addr) | NextHop::Recursive(addr) => {
                let in_use = [NextHop::Direct(*addr), NextHop::Recursive(*addr)]
                    .iter()
                    .any(|same_addr| self.nhs.contains_key(same_addr));
                if in_use {
                    return;
                }
                match IpNetwork::host(*addr) {
                    IpNetwork::V4(host) => self.ipv4.remove(&host),
                    IpNetwork::V6(host) => self.ipv6.remove(&host),
                };
            }
            NextHop::LinkLocal(_, ifindex) => unlink(&mut self.link_local, ifindex, nh),
        }
    }

    /// Direct and recursive next hops with an address inside `prefix`.
    pub fn inside(&self, prefix: &IpNetwork) -> Vec<NextHop> {
        let addrs: Vec<IpAddr> = match prefix {
            IpNetwork::V4(net) => {
                let hosts = self.ipv4.subtree(net).into_iter();
                hosts.map(|(host, _)| IpAddr::V4(host.addr)).collect()
            }
            IpNetwork::V6(net) => {
                let hosts = self.ipv6.subtree(net).into_iter();
                hosts.map(|(host, _)| IpAddr::V6(host.addr)).collect()
            }
        };
        addrs
            .into_iter()
            .flat_map(|addr| [NextHop::Direct(addr), NextHop::Recursive(addr)])
            .filter(|nh| self.nhs.contains_key(nh))
            .collect()
    }

    /// An interface went up or down: link-local next hops on it have to be
    /// resolved again.
    pub fn interface_changed(&mut self, ifindex: &InterfaceIndex) {
        if let Some(nhs) = self.link_local.get(ifindex) {
            self.to_resolve.extend(nhs);
        }
    }

    pub fn needs_resolving(&self) -> bool {
        !self.to_resolve.is_empty()
    }

    pub fn take_to_resolve(&mut self) -> HashSet<NextHop> {
        mem::take(&mut self.to_resolve)
    }

    /// What `nh` resolves to. None until it is resolved.
    pub fn result(&self, nh: &NextHop) -> Option<&Resolved> {
        self.nhs.get(nh)?.result.as_ref()
    }

    /// Saves what `nh` resolves to. Returns the groups that have it if it
    /// resolved differently before.
    pub fn set_result(
        &mut self,
        nh: &NextHop,
        result: &Resolved,
    ) -> Option<&HashSet<Arc<NextHopGroup>>> {
        let resolved = self.nhs.get_mut(nh)?;
        if resolved.result.as_ref() == Some(result) {
            return None;
        }
        let before = resolved.result.replace(result.clone())?;
        debug!(?nh, ?before, after = ?result, "next hop resolves differently");
        Some(&resolved.groups)
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.nhs.len()
    }

    /// Asserts that it has exactly the next hops of `groups`.
    #[cfg(test)]
    pub fn assert_consistent<'a>(
        &self,
        groups: impl Iterator<Item = &'a Arc<NextHopGroup>>,
        context: &str,
    ) {
        let mut expected: HashMap<NextHop, HashSet<Arc<NextHopGroup>>> = HashMap::new();
        let mut link_local: HashMap<InterfaceIndex, HashSet<NextHop>> = HashMap::new();
        let mut hosts = HashSet::new();
        for group in groups {
            for nh in group.nhs.keys() {
                expected.entry(*nh).or_default().insert(Arc::clone(group));
                match nh {
                    NextHop::Direct(addr) | NextHop::Recursive(addr) => {
                        hosts.insert(IpNetwork::host(*addr));
                    }
                    NextHop::LinkLocal(_, ifindex) => {
                        link_local.entry(*ifindex).or_default().insert(*nh);
                    }
                }
            }
        }
        assert_eq!(self.link_local, link_local, "{}", context);
        let ipv4 = self.ipv4.iter().map(|(host, _)| IpNetwork::V4(*host));
        let ipv6 = self.ipv6.iter().map(|(host, _)| IpNetwork::V6(*host));
        let indexed: HashSet<IpNetwork> = ipv4.chain(ipv6).collect();
        assert_eq!(indexed, hosts, "{}", context);
        assert_eq!(self.nhs.len(), expected.len(), "{}", context);
        for (nh, resolved) in &self.nhs {
            assert_eq!(resolved.groups, expected[nh], "{}", context);
        }
    }
}
