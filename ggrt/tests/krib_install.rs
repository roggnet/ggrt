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

//! Tests for BGP best routes installed in the kernel through krib.

mod utils;
pub use utils::*;

use ggrt::bgp::grpc::proto::{ListRoutesRequest, SessionConfig};
use ggrt::krib::{
    self, FibNextHop, FibRoute, FibRouteKind, InterfaceIndex, InterfaceInfo, KernelNextHop,
    KernelRoute, KribChange, MemoryKernel, Neighbor, NextHop, ProtocolRoute, RouteProtocol,
    RunMode, Via, Weight,
};
use ggrt::net::IpNetwork;
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

fn lo_index() -> InterfaceIndex {
    InterfaceIndex::new(1).unwrap()
}

/// A kernel with lo up, on 127.0.0.0/8.
fn kernel_with_lo() -> MemoryKernel {
    let kernel = MemoryKernel::new();
    kernel.set_interfaces(vec![InterfaceInfo {
        index: lo_index(),
        name: "lo".to_string(),
        addrs: vec!["127.0.0.1".parse().unwrap()],
        up: true,
    }]);
    kernel.add_other_route(other_route("127.0.0.0/8", None), false);
    kernel
}

async fn setup() -> (TestServer, FakePeer, MemoryKernel) {
    let kernel = kernel_with_lo();
    let mut config = bgp_config(65001, "127.0.0.1:0", Ipv4Addr::new(1, 1, 1, 1), 300);
    add_passive_peer(&mut config, "127.0.0.2");
    let server = start_test_server_with_krib(config, kernel.clone()).await;
    let peer = FakePeer::connect_and_handshake(
        Some("127.0.0.2"),
        &server,
        65002,
        Ipv4Addr::new(2, 2, 2, 2),
        None,
    )
    .await;
    poll_peer_established(&server, "127.0.0.2").await;
    apply_import_accept_all(&server, "127.0.0.2").await;
    (server, peer, kernel)
}

fn installed(prefixes: &[&str], gateway: &str) -> HashMap<IpNetwork, KernelRoute> {
    prefixes
        .iter()
        .map(|prefix| {
            let prefix: IpNetwork = prefix.parse().unwrap();
            let route = KernelRoute {
                prefix,
                nhs: vec![KernelNextHop {
                    neighbor: Neighbor {
                        addr: gateway.parse().unwrap(),
                        ifindex: lo_index(),
                        onlink: false,
                    },
                    weight: Weight::ONE,
                }],
            };
            (prefix, route)
        })
        .collect()
}

async fn poll_kernel(kernel: &MemoryKernel, expected: HashMap<IpNetwork, KernelRoute>) {
    poll_until(
        || async { kernel.routes() == expected },
        &format!("kernel routes {:?}, want {:?}", kernel.routes(), expected),
    )
    .await;
}

#[tokio::test]
async fn test_best_routes_installed_and_removed() {
    let (server, mut peer, kernel) = setup().await;
    let next_hop = peer.addr.clone();

    fake_announce_prefix(&server, &mut peer, &[24, 10, 0, 0], "10.0.0.0/24").await;
    fake_announce_prefix(&server, &mut peer, &[24, 10, 0, 1], "10.0.1.0/24").await;
    poll_kernel(
        &kernel,
        installed(&["10.0.0.0/24", "10.0.1.0/24"], &next_hop),
    )
    .await;

    peer.send_raw(&build_raw_update(&[24, 10, 0, 0], &[], &[], None))
        .await;
    poll_kernel(&kernel, installed(&["10.0.1.0/24"], &next_hop)).await;

    // Peer down withdraws its routes.
    drop(peer);
    poll_kernel(&kernel, HashMap::new()).await;
}

#[tokio::test]
async fn test_bgp_shutdown_removes_routes() {
    let (server, mut peer, kernel) = setup().await;
    let next_hop = peer.addr.clone();

    fake_announce_prefix(&server, &mut peer, &[24, 10, 0, 0], "10.0.0.0/24").await;
    poll_kernel(&kernel, installed(&["10.0.0.0/24"], &next_hop)).await;

    server.bgp.shutdown().await.unwrap();
    poll_kernel(&kernel, HashMap::new()).await;
}

#[tokio::test]
async fn test_routes_deleted_once_every_client_is_gone() {
    let kernel = kernel_with_lo();
    let krib = krib::start(kernel.clone(), RunMode::InstallRoutes { metric: 20 })
        .await
        .unwrap();
    krib.update(vec![KribChange::Set(ProtocolRoute {
        protocol: RouteProtocol::Bgp,
        prefix: "10.0.0.0/24".parse().unwrap(),
        nhs: BTreeMap::from([(NextHop::Direct("127.0.0.2".parse().unwrap()), Weight::ONE)]),
    })]);
    poll_kernel(&kernel, installed(&["10.0.0.0/24"], "127.0.0.2")).await;

    // The kernel still has its event sender.
    drop(krib);
    poll_kernel(&kernel, HashMap::new()).await;
}

#[tokio::test]
async fn test_link_local_next_hop_goes_through_session_interface() {
    let kernel = kernel_with_lo();
    let config = bgp_config(65001, "127.0.0.1:0", Ipv4Addr::new(1, 1, 1, 1), 300);
    let server = start_test_server_with_krib(config, kernel.clone()).await;
    server
        .client
        .add_peer(
            "127.0.0.2".to_string(),
            Some(SessionConfig {
                afi_safis: vec![afi_safi_ipv4_unicast(), afi_safi_ipv6_unicast()],
                ..Default::default()
            }),
        )
        .await
        .unwrap();
    apply_permit_all(&server, "127.0.0.2").await;
    let mut peer = FakePeer::connect_and_handshake(
        Some("127.0.0.2"),
        &server,
        65002,
        Ipv4Addr::new(2, 2, 2, 2),
        Some(vec![
            build_multiprotocol_capability_ipv6_unicast(),
            build_capability_4byte_asn(65002),
        ]),
    )
    .await;
    poll_peer_established(&server, "127.0.0.2").await;

    // Only a link-local next hop: the session's local address 127.0.0.1 is on lo.
    let link_local: Ipv6Addr = "fe80::2".parse().unwrap();
    let mp_reach = attr_mp_reach_ipv6(link_local, &[32, 0x20, 0x01, 0x0d, 0xb9]);
    peer.send_raw(&build_raw_update(
        &[],
        &[
            &attr_origin_igp(),
            &attr_as_path_4byte(vec![65002]),
            &mp_reach,
        ],
        &[],
        None,
    ))
    .await;

    let prefix: IpNetwork = "2001:db9::/32".parse().unwrap();
    let route = KernelRoute {
        prefix,
        nhs: vec![KernelNextHop {
            neighbor: Neighbor {
                addr: IpAddr::V6(link_local),
                ifindex: lo_index(),
                onlink: false,
            },
            weight: Weight::ONE,
        }],
    };
    poll_kernel(&kernel, HashMap::from([(prefix, route)])).await;
}

/// Another program's route out of interface 1, through `gateway` if any.
fn other_route(prefix: &str, gateway: Option<&str>) -> FibRoute {
    FibRoute {
        prefix: prefix.parse().unwrap(),
        metric: 0,
        ours: false,
        kind: FibRouteKind::Unicast,
        nhs: vec![FibNextHop {
            via: gateway.map_or(Via::Interface(lo_index()), |gateway| {
                Via::Gateway(Neighbor {
                    addr: gateway.parse().unwrap(),
                    ifindex: lo_index(),
                    onlink: false,
                })
            }),
            weight: Weight::ONE,
        }],
    }
}

#[tokio::test]
async fn test_ibgp_next_hop_resolves_through_kernel_routes() {
    let kernel = kernel_with_lo();
    kernel.add_other_route(other_route("0.0.0.0/0", Some("127.0.0.9")), false);
    let mut config = bgp_config(65001, "127.0.0.1:0", Ipv4Addr::new(1, 1, 1, 1), 300);
    add_passive_peer(&mut config, "127.0.0.2");
    let server = start_test_server_with_krib(config, kernel.clone()).await;
    let mut peer = FakePeer::connect_and_handshake(
        Some("127.0.0.2"),
        &server,
        65001,
        Ipv4Addr::new(2, 2, 2, 2),
        None,
    )
    .await;
    poll_peer_established(&server, "127.0.0.2").await;
    apply_import_accept_all(&server, "127.0.0.2").await;

    // Next hop 10.255.0.1, a loopback reached through the IGP.
    peer.send_raw(&build_raw_update(
        &[],
        &[
            &attr_origin_igp(),
            &attr_as_path_empty(),
            &attr_next_hop(Ipv4Addr::new(10, 255, 0, 1)),
            &attr_local_pref(100),
        ],
        &[24, 10, 0, 0],
        None,
    ))
    .await;
    poll_until(
        || async {
            server
                .client
                .list_routes(ListRoutesRequest::default())
                .await
                .is_ok_and(|routes| {
                    routes
                        .iter()
                        .any(|route| route_has_prefix(route, "10.0.0.0/24"))
                })
        },
        "route 10.0.0.0/24 in the Loc-RIB",
    )
    .await;
    poll_while(
        || async { kernel.routes().is_empty() },
        Duration::from_secs(1),
        "installed through the default route",
    )
    .await;

    let installed_via = |gateway: &str| {
        let prefix: IpNetwork = "10.0.0.0/24".parse().unwrap();
        let route = KernelRoute {
            prefix,
            nhs: vec![KernelNextHop {
                neighbor: Neighbor {
                    addr: gateway.parse().unwrap(),
                    ifindex: lo_index(),
                    onlink: false,
                },
                weight: Weight::ONE,
            }],
        };
        HashMap::from([(prefix, route)])
    };
    kernel.add_other_route(other_route("10.255.0.0/16", Some("127.0.0.3")), true);
    poll_kernel(&kernel, installed_via("127.0.0.3")).await;

    // The IGP moves the next hop: our route follows.
    kernel.add_other_route(other_route("10.255.0.1/32", Some("127.0.0.4")), true);
    poll_kernel(&kernel, installed_via("127.0.0.4")).await;

    kernel.delete_other_route("10.255.0.1/32".parse().unwrap(), 0, true);
    kernel.delete_other_route("10.255.0.0/16".parse().unwrap(), 0, true);
    poll_kernel(&kernel, HashMap::new()).await;
}
