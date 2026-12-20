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

//! Linux kernel: routes and interface events over rtnetlink.

use std::io;
use std::mem::{self, size_of};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use libc::{
    nlmsghdr, rtattr, sockaddr_nl, AF_INET, AF_INET6, AF_NETLINK, AF_UNSPEC, NETLINK_ROUTE,
    NLMSG_DONE, NLMSG_ERROR, NLM_F_ACK, NLM_F_CREATE, NLM_F_DUMP, NLM_F_REPLACE, NLM_F_REQUEST,
    RTA_DST, RTA_GATEWAY, RTA_OIF, RTA_PRIORITY, RTA_TABLE, RTMGRP_IPV4_IFADDR, RTMGRP_IPV6_IFADDR,
    RTMGRP_LINK, RTM_DELROUTE, RTM_GETROUTE, RTM_NEWROUTE, RTN_UNICAST, RT_SCOPE_NOWHERE,
    RT_SCOPE_UNIVERSE, RT_TABLE_MAIN, SOCK_CLOEXEC, SOCK_NONBLOCK, SOCK_RAW,
};
use tokio::io::unix::AsyncFd;
use tokio::sync::mpsc::UnboundedSender;
use tokio::time::sleep;
use tracing::warn;

use super::interface::{read_interfaces, InterfaceInfo};
use super::kernel::{Kernel, KernelError, KernelEvent, WATCH_RETRY};
use super::KernelRoute;
use crate::net::{IpNetwork, Ipv4Net, Ipv6Net};

/// Kernel protocol ID of our routes (`proto ggrt`).
pub const RTPROT_GGRT: u8 = 210;

const NLMSG_HDRLEN: usize = size_of::<nlmsghdr>();
const RTA_HDRLEN: usize = size_of::<rtattr>();
/// Size of `struct rtmsg`.
const RTMSG_LEN: usize = 12;

const RECV_BUF_LEN: usize = 64 * 1024;

/// Netlink groups of link and address changes.
const INTERFACE_GROUPS: u32 = (RTMGRP_LINK | RTMGRP_IPV4_IFADDR | RTMGRP_IPV6_IFADDR) as u32;

/// A `NETLINK_ROUTE` socket.
struct NetlinkSocket {
    fd: AsyncFd<OwnedFd>,
}

impl NetlinkSocket {
    /// Opens a socket that joins the multicast `groups`.
    fn open(groups: u32) -> Result<Self, KernelError> {
        // SAFETY: plain socket(2) call; the fd is owned below.
        let raw = unsafe {
            libc::socket(
                AF_NETLINK,
                SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK,
                NETLINK_ROUTE,
            )
        };
        if raw < 0 {
            return Err(io_error(io::Error::last_os_error()));
        }
        // SAFETY: `raw` is a fresh fd that nothing else owns.
        let owned = unsafe { OwnedFd::from_raw_fd(raw) };
        if groups != 0 {
            // SAFETY: all-zero is a valid sockaddr_nl.
            let mut addr: sockaddr_nl = unsafe { mem::zeroed() };
            addr.nl_family = AF_NETLINK as u16;
            addr.nl_groups = groups;
            // SAFETY: `addr` is a sockaddr_nl of the given size.
            let result = unsafe {
                libc::bind(
                    owned.as_raw_fd(),
                    (&addr as *const sockaddr_nl).cast(),
                    size_of::<sockaddr_nl>() as libc::socklen_t,
                )
            };
            if result < 0 {
                return Err(io_error(io::Error::last_os_error()));
            }
        }
        let fd = AsyncFd::new(owned).map_err(io_error)?;
        Ok(NetlinkSocket { fd })
    }

    async fn send(&self, buf: &[u8]) -> Result<(), KernelError> {
        loop {
            let mut guard = self.fd.writable().await.map_err(io_error)?;
            let result = guard.try_io(|inner| {
                // SAFETY: `buf` is valid for `buf.len()` bytes.
                let sent =
                    unsafe { libc::send(inner.as_raw_fd(), buf.as_ptr().cast(), buf.len(), 0) };
                if sent < 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(())
                }
            });
            match result {
                Ok(result) => return result.map_err(io_error),
                Err(_would_block) => continue,
            }
        }
    }

    async fn recv(&self, buf: &mut [u8]) -> Result<usize, KernelError> {
        loop {
            let mut guard = self.fd.readable().await.map_err(io_error)?;
            let result = guard.try_io(|inner| {
                // SAFETY: `buf` is valid for `buf.len()` bytes.
                let len =
                    unsafe { libc::recv(inner.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
                if len < 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(len as usize)
                }
            });
            match result {
                Ok(result) => return result.map_err(io_error),
                Err(_would_block) => continue,
            }
        }
    }
}

/// Routes in the main table over netlink, and interfaces. One request at
/// a time: we read a request's replies before sending the next.
pub struct LinuxKernel {
    socket: NetlinkSocket,
    recv_buf: Vec<u8>,
}

impl LinuxKernel {
    pub fn new() -> Result<Self, KernelError> {
        Ok(LinuxKernel {
            socket: NetlinkSocket::open(0)?,
            recv_buf: vec![0u8; RECV_BUF_LEN],
        })
    }

    /// Sends a request and reads its ACK.
    async fn request(&mut self, message: &[u8]) -> Result<(), KernelError> {
        self.send(message).await?;
        loop {
            let len = self.recv().await?;
            for reply in parse_nlmsgs(&self.recv_buf[..len]) {
                if reply.msg_type == NLMSG_ERROR as u16 {
                    return nlmsgerr_result(reply.payload);
                }
            }
        }
    }

    /// Sends a message. After a socket error we open a new socket, so no
    /// reply is left to be read as the next request's.
    async fn send(&mut self, message: &[u8]) -> Result<(), KernelError> {
        let result = self.socket.send(message).await;
        if result.is_err() {
            self.reopen();
        }
        result
    }

    /// Reads replies into `recv_buf`. After a socket error we open a new
    /// socket, as in `send`.
    async fn recv(&mut self) -> Result<usize, KernelError> {
        let result = self.socket.recv(&mut self.recv_buf).await;
        if result.is_err() {
            self.reopen();
        }
        result
    }

    fn reopen(&mut self) {
        match NetlinkSocket::open(0) {
            Ok(socket) => self.socket = socket,
            Err(err) => warn!(%err, "failed to reopen netlink socket"),
        }
    }

    /// Routes in the main table that we installed, by our protocol ID,
    /// each with its metric. Dumps every route, IPv4 and IPv6.
    async fn dump_installed(&mut self) -> Result<Vec<(IpNetwork, u32)>, KernelError> {
        let mut message = vec![0u8; NLMSG_HDRLEN + RTMSG_LEN];
        // Family: AF_UNSPEC dumps every family.
        message[NLMSG_HDRLEN] = AF_UNSPEC as u8;
        write_header(
            &mut message,
            RTM_GETROUTE,
            (NLM_F_REQUEST | NLM_F_DUMP) as u16,
        );
        self.send(&message).await?;

        let mut routes = Vec::new();
        loop {
            let len = self.recv().await?;
            for reply in parse_nlmsgs(&self.recv_buf[..len]) {
                match reply.msg_type {
                    t if t == NLMSG_DONE as u16 => return Ok(routes),
                    t if t == NLMSG_ERROR as u16 => nlmsgerr_result(reply.payload)?,
                    RTM_NEWROUTE => routes.extend(decode_route(reply.payload)),
                    _ => {}
                }
            }
        }
    }
}

impl Kernel for LinuxKernel {
    async fn add_routes(
        &mut self,
        metric: u32,
        routes: &[KernelRoute],
    ) -> Vec<Result<(), KernelError>> {
        let mut results = Vec::with_capacity(routes.len());
        for route in routes {
            results.push(self.request(&encode_add(metric, route)).await);
        }
        results
    }

    async fn delete_routes(
        &mut self,
        metric: u32,
        prefixes: &[IpNetwork],
    ) -> Vec<Result<(), KernelError>> {
        let mut results = Vec::with_capacity(prefixes.len());
        for prefix in prefixes {
            results.push(self.request(&encode_delete(metric, prefix)).await);
        }
        results
    }

    async fn delete_all_routes(&mut self) -> Result<(), KernelError> {
        for (prefix, metric) in self.dump_installed().await? {
            match self.request(&encode_delete(metric, &prefix)).await {
                Ok(()) | Err(KernelError::NotFound) => {}
                Err(KernelError::Permission) => return Err(KernelError::Permission),
                Err(err) => warn!(%prefix, %err, "failed to delete leftover route"),
            }
        }
        Ok(())
    }

    async fn routes(&mut self, metric: u32) -> Result<Vec<IpNetwork>, KernelError> {
        let routes = self.dump_installed().await?;
        Ok(routes
            .into_iter()
            .filter(|(_, installed)| *installed == metric)
            .map(|(prefix, _)| prefix)
            .collect())
    }

    async fn interfaces(&mut self) -> Result<Vec<InterfaceInfo>, KernelError> {
        read_interfaces().map_err(io_error)
    }

    fn watch(&mut self, events: UnboundedSender<KernelEvent>) -> Result<(), KernelError> {
        let socket = NetlinkSocket::open(INTERFACE_GROUPS)?;
        tokio::spawn(watch_interfaces(socket, events));
        Ok(())
    }
}

/// Tells krib about each interface change, until krib is gone. After a
/// socket error we open a new socket, and krib reads everything again since
/// events may be lost.
async fn watch_interfaces(mut socket: NetlinkSocket, events: UnboundedSender<KernelEvent>) {
    let mut buf = vec![0u8; RECV_BUF_LEN];
    loop {
        match socket.recv(&mut buf).await {
            // ENOBUFS: events were dropped, so read everything again.
            Ok(_) | Err(KernelError::Io(libc::ENOBUFS)) => {}
            Err(err) => {
                warn!(%err, "failed to watch interfaces, opening a new socket");
                loop {
                    sleep(WATCH_RETRY).await;
                    if events.is_closed() {
                        return;
                    }
                    match NetlinkSocket::open(INTERFACE_GROUPS) {
                        Ok(new) => break socket = new,
                        Err(err) => warn!(%err, "failed to open interface watch socket"),
                    }
                }
            }
        }
        if events.send(KernelEvent::InterfacesChanged).is_err() {
            return;
        }
    }
}

/// An add or replace of our route with kernel metric `metric`.
fn encode_add(metric: u32, route: &KernelRoute) -> Vec<u8> {
    let mut buf = encode_rtmsg(metric, &route.prefix, RT_SCOPE_UNIVERSE, RTN_UNICAST);
    match route.gateway {
        IpAddr::V4(addr) => push_attr(&mut buf, RTA_GATEWAY, &addr.octets()),
        IpAddr::V6(addr) => push_attr(&mut buf, RTA_GATEWAY, &addr.octets()),
    }
    if let Some(ifindex) = route.ifindex {
        push_attr(&mut buf, RTA_OIF, &ifindex.to_ne_bytes());
    }
    let flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE;
    write_header(&mut buf, RTM_NEWROUTE, flags as u16);
    buf
}

/// A delete of our route with kernel metric `metric`. It names only
/// prefix, protocol, metric and table, so it matches whatever the next hop.
fn encode_delete(metric: u32, prefix: &IpNetwork) -> Vec<u8> {
    // Matches any scope and type.
    let mut buf = encode_rtmsg(metric, prefix, RT_SCOPE_NOWHERE, 0);
    write_header(&mut buf, RTM_DELROUTE, (NLM_F_REQUEST | NLM_F_ACK) as u16);
    buf
}

/// The header space, `rtmsg` and attributes for our route in the main table.
fn encode_rtmsg(metric: u32, prefix: &IpNetwork, scope: u8, route_type: u8) -> Vec<u8> {
    let (family, dst) = match prefix {
        IpNetwork::V4(net) => (AF_INET as u8, net.addr.octets().to_vec()),
        IpNetwork::V6(net) => (AF_INET6 as u8, net.addr.octets().to_vec()),
    };

    let mut buf = vec![0u8; NLMSG_HDRLEN];
    buf.extend_from_slice(&[
        family,
        prefix.prefix_len(),
        0,
        0,
        RT_TABLE_MAIN,
        RTPROT_GGRT,
        scope,
        route_type,
    ]);
    buf.extend_from_slice(&0u32.to_ne_bytes());
    push_attr(&mut buf, RTA_TABLE, &u32::from(RT_TABLE_MAIN).to_ne_bytes());
    push_attr(&mut buf, RTA_DST, &dst);
    push_attr(&mut buf, RTA_PRIORITY, &metric.to_ne_bytes());
    buf
}

/// Fills in the netlink header at the start of `buf`.
fn write_header(buf: &mut [u8], msg_type: u16, flags: u16) {
    let len = buf.len() as u32;
    buf[0..4].copy_from_slice(&len.to_ne_bytes());
    buf[4..6].copy_from_slice(&msg_type.to_ne_bytes());
    buf[6..8].copy_from_slice(&flags.to_ne_bytes());
    // Sequence number and port ID: unused, we have one request at a time.
    buf[8..16].fill(0);
}

fn push_attr(buf: &mut Vec<u8>, attr_type: u16, data: &[u8]) {
    let len = (RTA_HDRLEN + data.len()) as u16;
    buf.extend_from_slice(&len.to_ne_bytes());
    buf.extend_from_slice(&attr_type.to_ne_bytes());
    buf.extend_from_slice(data);
    buf.resize(align(buf.len()), 0);
}

fn align(len: usize) -> usize {
    (len + 3) & !3
}

struct NetlinkMessage<'a> {
    msg_type: u16,
    payload: &'a [u8],
}

/// The netlink messages in a datagram.
fn parse_nlmsgs(buf: &[u8]) -> Vec<NetlinkMessage<'_>> {
    let mut messages = Vec::new();
    let mut offset = 0;
    while offset + NLMSG_HDRLEN <= buf.len() {
        let len = read_u32(&buf[offset..]) as usize;
        if len < NLMSG_HDRLEN || offset + len > buf.len() {
            break;
        }
        messages.push(NetlinkMessage {
            msg_type: read_u16(&buf[offset + 4..]),
            payload: &buf[offset + NLMSG_HDRLEN..offset + len],
        });
        offset += align(len);
    }
    messages
}

/// Attributes as (type, data).
fn parse_rtattrs(mut buf: &[u8]) -> Vec<(u16, &[u8])> {
    let mut attrs = Vec::new();
    while buf.len() >= RTA_HDRLEN {
        let len = read_u16(buf) as usize;
        if len < RTA_HDRLEN || len > buf.len() {
            break;
        }
        attrs.push((read_u16(&buf[2..]), &buf[RTA_HDRLEN..len]));
        buf = &buf[align(len).min(buf.len())..];
    }
    attrs
}

/// The result an `NLMSG_ERROR` payload reports.
fn nlmsgerr_result(payload: &[u8]) -> Result<(), KernelError> {
    if payload.len() < 4 {
        return Err(KernelError::Io(libc::EIO));
    }
    match -(read_u32(payload) as i32) {
        0 => Ok(()),
        errno => Err(kernel_error(errno)),
    }
}

/// The prefix and metric of one of our routes in the main table, from an
/// `RTM_NEWROUTE` payload.
fn decode_route(payload: &[u8]) -> Option<(IpNetwork, u32)> {
    if payload.len() < RTMSG_LEN {
        return None;
    }
    let family = i32::from(payload[0]);
    let prefix_len = payload[1];
    let mut table = u32::from(payload[4]);
    if payload[5] != RTPROT_GGRT {
        return None;
    }

    let mut dst = None;
    let mut metric = 0;
    for (attr_type, data) in parse_rtattrs(&payload[RTMSG_LEN..]) {
        match attr_type {
            RTA_DST => dst = Some(data),
            RTA_PRIORITY if data.len() >= 4 => metric = read_u32(data),
            RTA_TABLE if data.len() >= 4 => table = read_u32(data),
            _ => {}
        }
    }
    if table != u32::from(RT_TABLE_MAIN) {
        return None;
    }

    let prefix = match family {
        AF_INET => IpNetwork::V4(Ipv4Net {
            addr: dst.map_or(Some(Ipv4Addr::UNSPECIFIED), ipv4)?,
            prefix_length: prefix_len,
        }),
        AF_INET6 => IpNetwork::V6(Ipv6Net {
            addr: dst.map_or(Some(Ipv6Addr::UNSPECIFIED), ipv6)?,
            prefix_length: prefix_len,
        }),
        _ => return None,
    };
    Some((prefix, metric))
}

fn kernel_error(errno: i32) -> KernelError {
    match errno {
        libc::ENETUNREACH | libc::EHOSTUNREACH => KernelError::Unreachable,
        libc::EEXIST => KernelError::Exists,
        libc::ESRCH | libc::ENOENT => KernelError::NotFound,
        libc::EPERM | libc::EACCES => KernelError::Permission,
        errno => KernelError::Io(errno),
    }
}

fn io_error(err: io::Error) -> KernelError {
    kernel_error(err.raw_os_error().unwrap_or(libc::EIO))
}

fn ipv4(data: &[u8]) -> Option<Ipv4Addr> {
    let octets: [u8; 4] = data.try_into().ok()?;
    Some(Ipv4Addr::from(octets))
}

fn ipv6(data: &[u8]) -> Option<Ipv6Addr> {
    let octets: [u8; 16] = data.try_into().ok()?;
    Some(Ipv6Addr::from(octets))
}

fn read_u16(buf: &[u8]) -> u16 {
    u16::from_ne_bytes([buf[0], buf[1]])
}

fn read_u32(buf: &[u8]) -> u32 {
    u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]])
}

#[cfg(test)]
mod tests {
    use super::*;
    use libc::RTPROT_STATIC;

    fn net(s: &str) -> IpNetwork {
        s.parse().unwrap()
    }

    fn route(prefix: &str, gateway: &str, ifindex: Option<u32>) -> KernelRoute {
        KernelRoute {
            prefix: net(prefix),
            gateway: gateway.parse().unwrap(),
            ifindex,
        }
    }

    #[test]
    fn test_encode_add_ipv4() {
        let flags = (NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE) as u16;
        let buf = encode_add(20, &route("10.0.0.0/24", "192.0.2.1", None));

        let mut expected = Vec::new();
        expected.extend_from_slice(&60u32.to_ne_bytes());
        expected.extend_from_slice(&RTM_NEWROUTE.to_ne_bytes());
        expected.extend_from_slice(&flags.to_ne_bytes());
        expected.extend_from_slice(&0u32.to_ne_bytes());
        expected.extend_from_slice(&0u32.to_ne_bytes());
        expected.extend_from_slice(&[
            AF_INET as u8,
            24,
            0,
            0,
            RT_TABLE_MAIN,
            RTPROT_GGRT,
            RT_SCOPE_UNIVERSE,
            RTN_UNICAST,
            0,
            0,
            0,
            0,
        ]);
        for (attr_type, data) in [
            (RTA_TABLE, u32::from(RT_TABLE_MAIN).to_ne_bytes().to_vec()),
            (RTA_DST, vec![10, 0, 0, 0]),
            (RTA_PRIORITY, 20u32.to_ne_bytes().to_vec()),
            (RTA_GATEWAY, vec![192, 0, 2, 1]),
        ] {
            expected.extend_from_slice(&8u16.to_ne_bytes());
            expected.extend_from_slice(&attr_type.to_ne_bytes());
            expected.extend_from_slice(&data);
        }
        assert_eq!(buf, expected);
    }

    #[test]
    fn test_encode_delete_has_no_next_hop() {
        let buf = encode_delete(30, &net("2001:db8::/32"));
        assert_eq!(
            &buf[NLMSG_HDRLEN..NLMSG_HDRLEN + 8],
            &[
                AF_INET6 as u8,
                32,
                0,
                0,
                RT_TABLE_MAIN,
                RTPROT_GGRT,
                RT_SCOPE_NOWHERE,
                0
            ]
        );
        let attrs = parse_rtattrs(&buf[NLMSG_HDRLEN + RTMSG_LEN..]);
        let types: Vec<u16> = attrs.iter().map(|(attr_type, _)| *attr_type).collect();
        assert_eq!(types, vec![RTA_TABLE, RTA_DST, RTA_PRIORITY]);
    }

    #[test]
    fn test_decode_route() {
        let cases = [
            (route("10.0.0.0/24", "192.0.2.1", None), 20),
            (route("0.0.0.0/0", "192.0.2.1", None), 30),
            (route("2001:db8::/32", "2001:db8::1", None), 20),
            (route("2001:db8::/32", "fe80::1", Some(3)), 20),
        ];
        for (route, metric) in cases {
            let buf = encode_add(metric, &route);
            let messages = parse_nlmsgs(&buf);
            assert_eq!(messages.len(), 1);
            assert_eq!(
                decode_route(messages[0].payload),
                Some((route.prefix, metric)),
                "{:?}",
                route
            );
        }
    }

    #[test]
    fn test_decode_skips_other_routes() {
        let mut buf = encode_add(20, &route("10.0.0.0/24", "192.0.2.1", None));
        // Another protocol's route.
        buf[NLMSG_HDRLEN + 5] = RTPROT_STATIC;
        assert_eq!(decode_route(&buf[NLMSG_HDRLEN..]), None);
    }

    #[test]
    fn test_parse_nlmsgs() {
        let message = |msg_type: u16, payload: &[u8]| {
            let mut msg = vec![0u8; NLMSG_HDRLEN];
            msg.extend_from_slice(payload);
            write_header(&mut msg, msg_type, 0);
            msg.resize(align(msg.len()), 0);
            msg
        };
        let two = [message(1, &[7]), message(2, &[])].concat();
        let mut bad_len = message(1, &[]);
        bad_len[0..4].copy_from_slice(&4u32.to_ne_bytes());
        let mut past_end = message(1, &[]);
        past_end[0..4].copy_from_slice(&100u32.to_ne_bytes());
        let cases = [
            ("two messages", two.clone(), vec![(1, vec![7]), (2, vec![])]),
            ("empty", vec![], vec![]),
            ("short header", two[..NLMSG_HDRLEN - 1].to_vec(), vec![]),
            ("length below header", bad_len, vec![]),
            ("length past the end", past_end, vec![]),
        ];
        for (name, buf, expected) in cases {
            let parsed: Vec<(u16, Vec<u8>)> = parse_nlmsgs(&buf)
                .iter()
                .map(|msg| (msg.msg_type, msg.payload.to_vec()))
                .collect();
            assert_eq!(parsed, expected, "{}", name);
        }
    }

    #[test]
    fn test_parse_rtattrs() {
        let mut two = Vec::new();
        push_attr(&mut two, 1, &[1, 2, 3]);
        push_attr(&mut two, 2, &[4, 5, 6, 7]);
        let mut short_len = Vec::new();
        push_attr(&mut short_len, 1, &[1]);
        short_len[0..2].copy_from_slice(&2u16.to_ne_bytes());
        let mut past_end = Vec::new();
        push_attr(&mut past_end, 1, &[1]);
        past_end[0..2].copy_from_slice(&100u16.to_ne_bytes());
        let mut no_padding = Vec::new();
        push_attr(&mut no_padding, 1, &[1, 2, 3]);
        no_padding.truncate(RTA_HDRLEN + 3);
        let cases = [
            (
                "two attributes",
                two,
                vec![(1, vec![1, 2, 3]), (2, vec![4, 5, 6, 7])],
            ),
            ("empty", vec![], vec![]),
            ("short header", vec![4, 0, 1], vec![]),
            ("length below header", short_len, vec![]),
            ("length past the end", past_end, vec![]),
            ("last one unpadded", no_padding, vec![(1, vec![1, 2, 3])]),
        ];
        for (name, buf, expected) in cases {
            let parsed: Vec<(u16, Vec<u8>)> = parse_rtattrs(&buf)
                .into_iter()
                .map(|(attr_type, data)| (attr_type, data.to_vec()))
                .collect();
            assert_eq!(parsed, expected, "{}", name);
        }
    }

    #[test]
    fn test_nlmsgerr_result() {
        let ack = |errno: i32| (-errno).to_ne_bytes().to_vec();
        let cases = [
            ("ok", ack(0), Ok(())),
            (
                "unreachable",
                ack(libc::ENETUNREACH),
                Err(KernelError::Unreachable),
            ),
            (
                "host unreachable",
                ack(libc::EHOSTUNREACH),
                Err(KernelError::Unreachable),
            ),
            ("exists", ack(libc::EEXIST), Err(KernelError::Exists)),
            (
                "no such process",
                ack(libc::ESRCH),
                Err(KernelError::NotFound),
            ),
            ("no entry", ack(libc::ENOENT), Err(KernelError::NotFound)),
            (
                "not permitted",
                ack(libc::EPERM),
                Err(KernelError::Permission),
            ),
            (
                "access denied",
                ack(libc::EACCES),
                Err(KernelError::Permission),
            ),
            (
                "other",
                ack(libc::EINVAL),
                Err(KernelError::Io(libc::EINVAL)),
            ),
            ("short payload", vec![0, 0], Err(KernelError::Io(libc::EIO))),
        ];
        for (name, payload, expected) in cases {
            assert_eq!(nlmsgerr_result(&payload), expected, "{}", name);
        }
    }

    #[test]
    fn test_ip_from_bytes() {
        assert_eq!(ipv4(&[192, 0, 2, 1]), Some(Ipv4Addr::new(192, 0, 2, 1)));
        assert_eq!(ipv4(&[192, 0, 2]), None);
        assert_eq!(ipv4(&[0; 16]), None);
        let addr: Ipv6Addr = "2001:db8::1".parse().unwrap();
        assert_eq!(ipv6(&addr.octets()), Some(addr));
        assert_eq!(ipv6(&[0; 4]), None);
    }
}
