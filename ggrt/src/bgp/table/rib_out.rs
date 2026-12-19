// Copyright 2026 bgpgg Authors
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

use crate::bgp::rpki::vrp::RpkiValidation;
use crate::bgp::table::{Path, PathAttrs, PerFamily, Route, RouteKey, RoutePath};
use crate::bgp::wire::multiprotocol::AfiSafi;
use smallvec::SmallVec;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

/// A path we sent: its local path ID and the attributes we sent with it.
#[derive(Debug, Clone)]
struct SentPath {
    path_id: Option<u32>,
    attrs: Arc<PathAttrs>,
}

#[derive(Default)]
pub struct AdjRibOut {
    paths: HashMap<RouteKey, SmallVec<[SentPath; 1]>>,
}

impl AdjRibOut {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record a sent path, in place of a sent path with the same local
    /// path ID.
    pub fn insert_path(&mut self, key: RouteKey, path: &Path) {
        let sent = SentPath {
            path_id: path.local_path_id,
            attrs: Arc::clone(&path.attrs),
        };
        let paths = self.paths.entry(key).or_default();
        match paths
            .iter_mut()
            .find(|existing| existing.path_id == sent.path_id)
        {
            Some(existing) => *existing = sent,
            None => paths.push(sent),
        }
    }

    pub fn remove_path(&mut self, key: &RouteKey, path_id: Option<u32>) {
        let Some(paths) = self.paths.get_mut(key) else {
            return;
        };
        paths.retain(|path| path.path_id != path_id);
        if paths.is_empty() {
            self.paths.remove(key);
        }
    }

    /// Local path IDs of the paths sent at `key` that are not in `active`.
    pub fn withdrawn_path_ids(&self, key: &RouteKey, active: &[RoutePath]) -> Vec<u32> {
        let Some(paths) = self.paths.get(key) else {
            return vec![];
        };
        let active_ids: HashSet<u32> = active
            .iter()
            .filter_map(|route_path| route_path.path.local_path_id)
            .collect();
        paths
            .iter()
            .filter_map(|path| path.path_id)
            .filter(|path_id| !active_ids.contains(path_id))
            .collect()
    }

    /// Routes of one family, or all.
    pub fn get_routes(&self, afi_safi: Option<AfiSafi>) -> Vec<Route> {
        let matching = PerFamily::matching(afi_safi);
        self.paths
            .iter()
            .filter(|(key, _)| *matching.of_key(key))
            .map(|(key, paths)| Route {
                key: key.clone(),
                paths: paths
                    .iter()
                    .map(|sent| {
                        Arc::new(Path {
                            local_path_id: sent.path_id,
                            remote_path_id: None,
                            attrs: Arc::clone(&sent.attrs),
                            stale: false,
                            rpki_state: RpkiValidation::NotFound,
                        })
                    })
                    .collect(),
            })
            .collect()
    }

    pub fn len(&self) -> usize {
        self.paths.len()
    }

    pub fn is_empty(&self) -> bool {
        self.paths.is_empty()
    }

    /// Route count per family.
    pub fn family_counts(&self) -> PerFamily<usize> {
        let mut counts = PerFamily::default();
        for key in self.paths.keys() {
            *counts.of_key_mut(key) += 1;
        }
        counts
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bgp::test_helpers::create_test_path_with;
    use crate::net::IpNetwork;
    use std::net::{IpAddr, Ipv4Addr};

    fn make_path(path_id: u32) -> Arc<Path> {
        let peer_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let bgp_id = Ipv4Addr::new(1, 1, 1, 1);
        create_test_path_with(peer_ip, bgp_id, |path| {
            path.local_path_id = Some(path_id);
        })
    }

    fn route_key_v4(s: &str) -> RouteKey {
        let prefix: IpNetwork = s.parse().unwrap();
        RouteKey::Prefix(prefix)
    }

    #[test]
    fn test_insert_and_get_routes() {
        let mut rib = AdjRibOut::new();
        let key = route_key_v4("10.0.0.0/24");
        let path = make_path(1);

        rib.insert_path(key.clone(), &path);

        let routes = rib.get_routes(None);
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].key, key);
        assert_eq!(routes[0].paths.len(), 1);
    }

    #[test]
    fn test_remove_path() {
        let mut rib = AdjRibOut::new();
        let key = route_key_v4("10.0.0.0/24");
        rib.insert_path(key.clone(), &make_path(1));
        rib.insert_path(key.clone(), &make_path(2));

        rib.remove_path(&key, Some(1));
        let routes = rib.get_routes(None);
        let ids: Vec<_> = routes[0]
            .paths
            .iter()
            .map(|path| path.local_path_id)
            .collect();
        assert_eq!(ids, vec![Some(2)]);
    }

    #[test]
    fn test_withdrawn_paths() {
        let key = route_key_v4("10.0.0.0/24");

        struct Case {
            name: &'static str,
            in_rib: Vec<u32>,
            active: Vec<u32>,
            expected: Vec<u32>,
        }

        let cases = vec![
            Case {
                name: "key not in rib",
                in_rib: vec![],
                active: vec![],
                expected: vec![],
            },
            Case {
                name: "all paths active",
                in_rib: vec![1, 2],
                active: vec![1, 2],
                expected: vec![],
            },
            Case {
                name: "some paths withdrawn",
                in_rib: vec![1, 2, 3],
                active: vec![2],
                expected: vec![1, 3],
            },
            Case {
                name: "all paths withdrawn",
                in_rib: vec![1, 2],
                active: vec![],
                expected: vec![1, 2],
            },
            Case {
                name: "active has ids not in rib",
                in_rib: vec![1],
                active: vec![1, 99],
                expected: vec![],
            },
        ];

        for tc in cases {
            let mut rib = AdjRibOut::new();
            for id in &tc.in_rib {
                rib.insert_path(key.clone(), &make_path(*id));
            }
            let active: Vec<RoutePath> = tc
                .active
                .iter()
                .map(|id| RoutePath {
                    key: key.clone(),
                    path: make_path(*id),
                })
                .collect();

            let mut withdrawn_ids = rib.withdrawn_path_ids(&key, &active);
            withdrawn_ids.sort_unstable();

            let mut expected = tc.expected.clone();
            expected.sort_unstable();

            assert_eq!(withdrawn_ids, expected, "case: {}", tc.name);
        }
    }
}
