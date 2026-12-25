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

//! krib with a full table: load it, then change the kernel's route to its
//! next hops.

use ggrt::krib::{
    self, FibNextHop, FibRoute, FibRouteKind, InterfaceIndex, InterfaceInfo, Kernel, KernelError,
    KernelEvent, KernelEventSender, KernelRoute, KribChange, Neighbor, NextHop, ProtocolRoute,
    RouteProtocol, RunMode, Via, Weight,
};
use ggrt::net::{IpNetwork, Ipv4Net};
use std::collections::BTreeMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc::{self, UnboundedReceiver, UnboundedSender};
use tokio::time::{sleep, timeout};

const PREFIXES: usize = 1_000_000;
/// Changes given to krib at once.
const BATCH: usize = 1000;
/// Most changes not written yet while loading.
const MAX_BACKLOG: usize = 10 * BATCH;

/// Accepts every route and keeps none, so memory is krib's own.
struct CountingKernel {
    writes: Arc<AtomicUsize>,
    subscribers: UnboundedSender<KernelEventSender>,
}

impl Kernel for CountingKernel {
    async fn add_routes(
        &mut self,
        _metric: u32,
        routes: &[KernelRoute],
    ) -> Vec<Result<(), KernelError>> {
        self.writes.fetch_add(routes.len(), Ordering::Relaxed);
        vec![Ok(()); routes.len()]
    }

    async fn delete_routes(
        &mut self,
        _metric: u32,
        prefixes: &[IpNetwork],
    ) -> Vec<Result<(), KernelError>> {
        vec![Ok(()); prefixes.len()]
    }

    async fn delete_all_routes(&mut self) -> Result<(), KernelError> {
        Ok(())
    }

    async fn routes(&mut self) -> Result<Vec<FibRoute>, KernelError> {
        Ok(vec![
            kernel_route("192.0.2.0/24", None),
            kernel_route("10.255.0.0/16", Some("192.0.2.1")),
        ])
    }

    async fn interfaces(&mut self) -> Result<Vec<InterfaceInfo>, KernelError> {
        Ok(vec![InterfaceInfo {
            index: eth0_index(),
            name: "eth0".to_string(),
            addrs: vec!["192.0.2.10".parse().unwrap()],
            up: true,
        }])
    }

    fn subscribe(&mut self, events_tx: KernelEventSender) -> Result<(), KernelError> {
        let _ = self.subscribers.send(events_tx);
        Ok(())
    }
}

fn eth0_index() -> InterfaceIndex {
    InterfaceIndex::new(1).unwrap()
}

fn kernel_route(prefix: &str, gateway: Option<&str>) -> FibRoute {
    FibRoute {
        prefix: prefix.parse().unwrap(),
        metric: 0,
        ours: false,
        kind: FibRouteKind::Unicast,
        nhs: vec![FibNextHop {
            via: gateway.map_or(Via::Interface(eth0_index()), |gateway| {
                Via::Gateway(Neighbor {
                    addr: gateway.parse().unwrap(),
                    ifindex: eth0_index(),
                    onlink: false,
                })
            }),
            weight: Weight::ONE,
        }],
    }
}

/// The `index`th /24, through one of `next_hops` next hops in 10.255.0.0/16.
fn route(index: usize, next_hops: usize) -> KribChange {
    let next_hop = Ipv4Addr::from(0x0aff_0000 + (index % next_hops) as u32);
    KribChange::Set(ProtocolRoute {
        protocol: RouteProtocol::Bgp,
        prefix: IpNetwork::V4(Ipv4Net {
            addr: Ipv4Addr::from(0x1400_0000 + ((index as u32) << 8)),
            prefix_length: 24,
        }),
        nhs: BTreeMap::from([(NextHop::Recursive(IpAddr::V4(next_hop)), Weight::ONE)]),
    })
}

/// VmRSS of this process, in MB.
fn rss_mb() -> u64 {
    let status = fs::read_to_string("/proc/self/status").unwrap();
    let line = status.lines().find(|line| line.starts_with("VmRSS:"));
    let kb = line.and_then(|line| line.split_whitespace().nth(1));
    kb.unwrap().parse::<u64>().unwrap() / 1024
}

async fn wait_for_writes(writes: &AtomicUsize, expected: usize) {
    let done = async {
        while writes.load(Ordering::Relaxed) < expected {
            sleep(Duration::from_micros(200)).await;
        }
    };
    timeout(Duration::from_secs(120), done)
        .await
        .unwrap_or_else(|_| panic!("{} of {} writes", writes.load(Ordering::Relaxed), expected));
}

async fn run(next_hops: usize) {
    let writes = Arc::new(AtomicUsize::new(0));
    let (subscribers, mut subscribed): (_, UnboundedReceiver<_>) = mpsc::unbounded_channel();
    let kernel = CountingKernel {
        writes: Arc::clone(&writes),
        subscribers,
    };
    let krib = krib::start(kernel, RunMode::InstallRoutes { metric: 20 })
        .await
        .unwrap();
    let events: KernelEventSender = subscribed.recv().await.unwrap();

    let rss_before = rss_mb();
    let started = Instant::now();
    for first in (0..PREFIXES).step_by(BATCH) {
        krib.update(
            (first..first + BATCH)
                .map(|index| route(index, next_hops))
                .collect(),
        );
        wait_for_writes(&writes, first.saturating_sub(MAX_BACKLOG)).await;
    }
    wait_for_writes(&writes, PREFIXES).await;
    println!(
        "RESULT krib next_hops={} phase=load ms={} rss_mb={}",
        next_hops,
        started.elapsed().as_millis(),
        rss_mb() - rss_before
    );

    // (name, another's route that changes, how many of ours go through it)
    let flaps = [
        ("all", "10.255.0.0/16", PREFIXES),
        ("one", "10.255.0.1/32", PREFIXES / next_hops),
    ];
    for (name, prefix, affected) in flaps {
        let mut times = Vec::new();
        for round in 0..6 {
            let before = writes.load(Ordering::Relaxed);
            let gateway = format!("192.0.2.{}", 100 + round);
            let started = Instant::now();
            let changed = KernelEvent::RouteReplaced(kernel_route(prefix, Some(&gateway)));
            assert!(events.send(changed));
            wait_for_writes(&writes, before + affected).await;
            times.push(started.elapsed().as_micros());
            // Answered between writes: any extra ones are counted by now.
            krib.stats().await;
            assert_eq!(
                writes.load(Ordering::Relaxed),
                before + affected,
                "{}",
                name
            );
        }
        times.sort();
        println!(
            "RESULT krib next_hops={} phase=flap_{} routes={} min_us={} median_us={} max_us={} rss_mb={}",
            next_hops,
            name,
            affected,
            times[0],
            times[times.len() / 2],
            times[times.len() - 1],
            rss_mb() - rss_before
        );
    }
    krib.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_krib_1k_next_hops() {
    run(1000).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_krib_10k_next_hops() {
    run(10_000).await;
}
