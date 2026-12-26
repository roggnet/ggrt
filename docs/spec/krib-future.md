---
title: krib future work
weight: 2
---

Nothing here is built yet. In order:

1. [FreeBSD route writes](#freebsd-route-writes)
2. [Fast external fallover](#fast-external-fallover)
3. [Kernel next hop objects](#kernel-next-hop-objects)
4. [Restarts](#restarts), then BGP graceful restart as restarting speaker
5. `ggsh show krib` and `show interfaces`

Later, when needed: a second protocol with admin distance, BGP
multipath, VRFs, redistribution and the [other items](#later).

## FreeBSD route writes

- `PF_ROUTE` socket: `RTM_ADD`, `RTM_CHANGE`, `RTM_DELETE`. Our routes
  are marked with `RTF_PROTO1` (to check). Main table is FIB 0.
- No route metric, so a prefix holds one route. Someone else's route
  there gives `EEXIST`: we report `Exists` and never replace it.
- Reading routes: a `sysctl NET_RT_DUMP`, and route events on the socket
  we already watch, skipping our own (`rtm_pid`).
- Tests: `systests/linux.sh` run in `make test-freebsd`. Needs root in
  the FreeBSD CI VM.

## Fast external fallover

When a link goes down or loses carrier, BGP stops using routes whose next
hop is on it, but the session stays up until the hold timer expires, up to
180 seconds. Until then, routes from that peer with a next hop on another
link stay in use, and the peer still shows as established.

- krib already tells BGP when an interface changes.
- When a single-hop eBGP session's interface goes down, BGP drops the
  session at once.
- On by default, with a per-peer switch to turn it off.

## Kernel next hop objects

Each next hop group becomes a kernel object, and routes point to it.

```
ip nexthop add id 1 via 192.0.2.1 dev eth0 protocol 210
ip nexthop add id 10 group 1/2 protocol 210
ip route add 10.0.0.0/24 nhid 10 proto 210 metric 20
ip nexthop replace id 1 via 192.0.2.9 dev eth0 protocol 210
```

**The gain**: when a next hop resolves differently, one `replace` moves
every route through it, instead of one write per route. IPv6 also saves
memory; IPv4 routes already share next hops in the kernel.

**What we must do ourselves**:

- Pick ids. They are host-wide and unowned, so we keep to a range.
- Write the object before its first route, delete it after its last.
- Create groups with protocol 210, never with `replace`: a group replace
  keeps the old protocol.
- On link down the kernel deletes its next hops. We create them again
  when it comes back.
- Delete our objects at startup, by protocol 210.

Linux 5.3+. Without support (a next hop dump fails), FreeBSD and the
memory kernel keep writing plain routes.

**Reading others' objects**: with `nexthop_compat_mode=0` the kernel
lists a route through an object by id only. To resolve through it, the
krib reads next hop objects too (`ip nexthop show`, and next hop
events), and an object that changes marks its routes changed.

## Restarts

- A panic in a protocol's task restarts that task. krib keeps its routes
  as stale until it converges.
- If the process dies, our routes stay in the kernel. At startup we mark
  them stale instead of deleting them.
- Each protocol tells krib when it has converged. Then, or after a
  timeout, krib deletes what is still stale.
- With that we set the F bit for BGP graceful restart, and become a
  restarting speaker: selection waits for End-of-RIB (RFC 4724
  Section 4.1).

## Later

- **Route model**: table, admin distance, metric and tag on a route.
  Next hops with MPLS labels, encapsulation, source address and MTU.
  Each comes with the feature that needs it.
- **Admin distance**: with the second protocol. BGP sets 20 for eBGP and
  200 for iBGP; krib compares numbers.
- **Blackhole routes**: for aggregates, RFC 7999 and static discards.
  Linux `ip route add blackhole`, FreeBSD `RTF_BLACKHOLE`.
- **Tunnels and EVPN**: encapsulation on a next hop
  (`encap ip dst ... dev ipip0`), VRFs, and bridge and neighbor entries
  for EVPN MAC routes.
- **Resolving through encapsulated routes**: if the IGP's route to a next
  hop is `10.255.0.1/32 encap mpls 100 via 192.0.2.1`, write our route with
  `encap mpls 100` too. Today we skip that route, so BGP doesn't use iBGP
  routes over an LDP or segment routing core, unless another route covers
  the next hop.
- **krib in its own process**, behind the same `KribClient`, if crashes
  ever call for it: snapshots then events, and a resync on restart.
- **Route protocol name**: `ip route` shows `proto ggrt` instead of
  `proto 210` in the Docker image, with an entry in
  `/etc/iproute2/rt_protos`.
- **Permission check at startup**: with `service krib` and no
  `CAP_NET_ADMIN`, the daemon exits instead of logging an error for every
  failed write.
- **Small items**: a pending prefixes metric, a metric change without a
  restart, timed retries of failed routes.
