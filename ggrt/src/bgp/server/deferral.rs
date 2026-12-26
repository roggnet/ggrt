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

//! Restarting Speaker (RFC 4724 Section 4.1). After a restart, our routes can
//! still be in the kernel. We wait for our peers' routes before we select any.
//!
//! Each address family waits on its own. Until it is done, its routes aren't
//! installed or advertised, and we don't send End-of-RIB.

use super::{AdminState, BgpServer, PeerInfo};
use crate::bgp::log::info;
use crate::bgp::peer::PeerOp;
use crate::bgp::table::RouteKey;
use crate::bgp::wire::msg::AfiSafiMask;
use crate::bgp::wire::multiprotocol::{Afi, AfiSafi, Safi};
use crate::conf::bgp::PeerConfig;
use crate::krib::RouteFamilies;
use std::collections::HashSet;
use std::net::IpAddr;
use std::time::Duration;
use tokio::time::Instant;

pub(super) struct SelectionDeferral {
    started: Instant,
    /// Address families that still wait.
    families: HashSet<AfiSafi>,
    /// End-of-RIBs received since the start.
    eors: HashSet<(IpAddr, AfiSafi)>,
}

/// The unicast AFI/SAFIs of krib's address families.
fn unicast_afi_safis(families: RouteFamilies) -> AfiSafiMask {
    let mut afi_safis = AfiSafiMask::NONE;
    if families.ipv4 {
        afi_safis = afi_safis.with(&AfiSafi::new(Afi::Ipv4, Safi::Unicast));
    }
    if families.ipv6 {
        afi_safis = afi_safis.with(&AfiSafi::new(Afi::Ipv6, Safi::Unicast));
    }
    afi_safis
}

impl BgpServer {
    /// Defers route selection if the kernel kept our routes over the restart.
    pub(super) async fn start_deferral(&mut self) {
        let stale_families = self.krib.stale_families().await.unwrap_or_default();
        self.preserved_afi_safis = unicast_afi_safis(stale_families);
        if self.preserved_afi_safis.is_empty() {
            self.krib.converged();
            return;
        }
        info!("routes left in the kernel, waiting for the peers' routes");
        let peers = self.config.peers.iter();
        self.deferral = Some(SelectionDeferral {
            started: Instant::now(),
            families: peers.flat_map(PeerConfig::advertised_afi_safis).collect(),
            eors: HashSet::new(),
        });
    }

    /// When to stop waiting: the Selection_Deferral_Timer.
    pub(super) fn deferral_deadline(&self) -> Option<Instant> {
        let deferral = self.deferral.as_ref()?;
        let secs = self.config.selection_deferral_secs;
        Some(deferral.started + Duration::from_secs(secs.into()))
    }

    /// Whether the family's routes aren't selected yet.
    pub(super) fn is_deferred(&self, afi_safi: &AfiSafi) -> bool {
        let deferral = self.deferral.as_ref();
        deferral.is_some_and(|deferral| deferral.families.contains(afi_safi))
    }

    pub(super) fn handle_end_of_rib(&mut self, peer_ip: IpAddr, afi_safi: AfiSafi) {
        if let Some(deferral) = &mut self.deferral {
            deferral.eors.insert((peer_ip, afi_safi));
        }
    }

    /// Selects the routes of each family that has nothing left to wait for.
    /// After the last one, krib can delete what is still stale.
    pub(super) fn check_deferral(&mut self) {
        let (Some(deferral), Some(deadline)) = (&self.deferral, self.deferral_deadline()) else {
            return;
        };
        let expired = Instant::now() >= deadline;
        let mut done = deferral.families.clone();
        if !expired {
            for (peer_ip, peer) in &self.peers {
                done.retain(|afi_safi| !self.awaits_eor(deferral, *peer_ip, peer, afi_safi));
            }
            let waiting = done.is_empty() && !deferral.families.is_empty();
            // Paths with a pending next hop can't be selected yet.
            if waiting || self.krib.has_pending_nhs() {
                return;
            }
        }

        let Some(deferral) = &mut self.deferral else {
            return;
        };
        deferral
            .families
            .retain(|afi_safi| !done.contains(afi_safi));
        let finished = deferral.families.is_empty();
        if finished {
            self.deferral = None;
        }
        for afi_safi in done {
            info!(%afi_safi, expired, "selecting routes after the restart");
            self.select_deferred(afi_safi);
        }
        if finished {
            self.krib.converged();
        }
    }

    /// Whether the peer still has to send End-of-RIB for the family. We don't
    /// wait for a peer without graceful restart, or one that restarted too
    /// (RFC 4724 Section 4.1).
    fn awaits_eor(
        &self,
        deferral: &SelectionDeferral,
        peer_ip: IpAddr,
        peer: &PeerInfo,
        afi_safi: &AfiSafi,
    ) -> bool {
        if peer.admin_state != AdminState::Up || deferral.eors.contains(&(peer_ip, *afi_safi)) {
            return false;
        }
        let conn = peer.established_conn();
        match conn.and_then(|conn| conn.capabilities.as_ref()) {
            Some(capabilities) => {
                let graceful_restart = capabilities.graceful_restart.as_ref();
                graceful_restart.is_some_and(|capability| !capability.restart_state)
                    && capabilities.supports_afi_safi(afi_safi)
            }
            None => {
                let config = self.config.find_peer(peer_ip);
                config.is_some_and(|config| config.advertised_afi_safis().contains(afi_safi))
            }
        }
    }

    /// Installs and advertises the family's best routes, then sends End-of-RIB.
    fn select_deferred(&mut self, afi_safi: AfiSafi) {
        let routes = self.rib.loc().routes(Some(afi_safi));
        let keys: Vec<RouteKey> = routes.map(|dest| dest.key.clone()).collect();
        self.install_best_routes(&keys);

        let peer_ips: Vec<IpAddr> = self.peers.keys().copied().collect();
        for peer_ip in peer_ips {
            let conn = self
                .peers
                .get(&peer_ip)
                .and_then(PeerInfo::established_conn);
            let capabilities = conn.and_then(|conn| conn.capabilities.as_ref());
            if !capabilities.is_some_and(|caps| caps.supports_afi_safi(&afi_safi)) {
                continue;
            }
            self.resend_routes_to_peer(peer_ip, afi_safi.afi, afi_safi.safi);
            if let Some(peer) = self.peers.get(&peer_ip) {
                let _ = peer.peer_tx.send(PeerOp::LocalRibSent {
                    session_num: peer.conn.session_num,
                    afi_safi,
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bgp::peer::{BgpState, PeerCapabilities};
    use crate::bgp::server::ops::ServerOp;
    use crate::bgp::table::PathAttrs;
    use crate::bgp::wire::msg_open_types::GracefulRestartCapability;
    use crate::bgp::wire::msg_update::NextHopAddr;
    use crate::bgp::wire::multiprotocol::{Afi, Safi};
    use crate::conf::bgp::BgpConfig;
    use crate::krib::{
        self, Gateway, InterfaceIndex, Kernel, KernelNextHop, KernelNextHops, KernelRoute,
        MemoryKernel, RouteInstall, Weight,
    };
    use std::net::Ipv4Addr;
    use tokio::sync::mpsc;

    /// A krib that found a route of ours in the kernel.
    async fn restarted_krib() -> krib::KribClient {
        let mut kernel = MemoryKernel::new();
        let leftover = KernelRoute {
            prefix: "10.9.0.0/24".parse().unwrap(),
            nhs: KernelNextHops::Inline(vec![KernelNextHop {
                gateway: Gateway {
                    addr: "192.0.2.9".parse().unwrap(),
                    ifindex: InterfaceIndex::new(1).unwrap(),
                    onlink: false,
                },
                weight: Weight::ONE,
            }]),
        };
        assert_eq!(kernel.add_routes(20, &[leftover]).await, vec![Ok(())]);
        krib::start(
            kernel,
            RouteInstall::On {
                metric: 20,
                retain_fib: false,
            },
        )
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn test_selection_is_deferred() {
        let graceful_restart = |restart_state| {
            Some(GracefulRestartCapability {
                restart_time: 120,
                restart_state,
                families: vec![],
            })
        };
        // (name, the peer's capability, End-of-RIB received, timer in seconds,
        // routes selected)
        let cases = [
            ("no End-of-RIB", graceful_restart(false), false, 120, false),
            ("End-of-RIB", graceful_restart(false), true, 120, true),
            (
                "peer restarted too",
                graceful_restart(true),
                false,
                120,
                true,
            ),
            ("no graceful restart", None, false, 120, true),
            ("timer expired", graceful_restart(false), false, 0, true),
        ];
        let peer_ip: IpAddr = "10.0.0.1".parse().unwrap();
        let ipv4 = AfiSafi::new(Afi::Ipv4, Safi::Unicast);
        for (name, graceful_restart, eor, timer, selected) in cases {
            let mut config = BgpConfig::new(65000, Ipv4Addr::new(1, 1, 1, 1));
            config.selection_deferral_secs = timer;
            config.peers.push(PeerConfig {
                addr: Some("10.0.0.1".parse().unwrap()),
                ..Default::default()
            });
            let mut server = BgpServer::from_config(config).unwrap();
            server.set_krib(restarted_krib().await);
            server.start_deferral().await;
            assert!(server.deferral.is_some(), "{}", name);

            let (peer_tx, mut peer_rx) = mpsc::unbounded_channel();
            let mut peer = PeerInfo::new(false, peer_tx);
            peer.conn.asn = Some(65000);
            peer.conn.capabilities = Some(PeerCapabilities {
                graceful_restart,
                ..Default::default()
            });
            server.peers.insert(peer_ip, peer);
            server.refresh_peer_policies(peer_ip);
            let prefix = RouteKey::Prefix("10.1.0.0/24".parse().unwrap());
            let next_hop = NextHopAddr::Ipv4(Ipv4Addr::new(1, 1, 1, 1));
            let delta = server
                .rib
                .add_local_route(prefix, PathAttrs::local(next_hop))
                .unwrap();
            server.apply_delta(delta).await;
            if timer > 0 {
                // The session isn't up yet.
                server.check_deferral();
                assert!(server.is_deferred(&ipv4), "{}", name);
            }
            server
                .handle_server_op(ServerOp::PeerStateChanged {
                    peer_ip,
                    state: BgpState::Established,
                    session_num: 1,
                })
                .await;
            assert!(peer_rx.try_recv().is_err(), "{}: sent too early", name);

            if eor {
                let eor = ServerOp::EndOfRib {
                    peer_ip,
                    afi_safi: ipv4,
                };
                server.handle_server_op(eor).await;
            }
            server.check_deferral();
            assert_eq!(server.deferral.is_none(), selected, "{}", name);
            let sent_route = matches!(peer_rx.try_recv(), Ok(PeerOp::SendUpdate { .. }));
            let sent_eor = matches!(peer_rx.try_recv(), Ok(PeerOp::LocalRibSent { .. }));
            assert_eq!((sent_route, sent_eor), (selected, selected), "{}", name);
        }
    }
}
