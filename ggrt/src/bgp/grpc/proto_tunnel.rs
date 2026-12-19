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

//! Tunnels of the Tunnel Encapsulation attribute (RFC 9012) to proto.

use super::proto;
use super::proto::tunnel_encap_sub_tlv::{SubTlv as ProtoSubTlv, Unknown};
use crate::bgp::wire::tunnel_encap::{Encapsulation, SubTlv, SubTlvValue, Tunnel, TunnelEndpoint};

pub fn tunnel_to_proto(tunnel: &Tunnel) -> proto::TunnelEncapTlv {
    proto::TunnelEncapTlv {
        tunnel_type: tunnel.tunnel_type.into(),
        sub_tlvs: tunnel.sub_tlvs().iter().map(sub_tlv_to_proto).collect(),
    }
}

fn sub_tlv_to_proto(sub_tlv: &SubTlv) -> proto::TunnelEncapSubTlv {
    let decoded = match sub_tlv.value() {
        SubTlvValue::EgressEndpoint(endpoint @ TunnelEndpoint::NextHop) => {
            ProtoSubTlv::TunnelEgressEndpoint(proto::TunnelEgressEndpointSubTlv {
                address_family: endpoint.afi().into(),
                address: String::new(),
            })
        }
        SubTlvValue::EgressEndpoint(endpoint @ TunnelEndpoint::Addr(addr)) => {
            ProtoSubTlv::TunnelEgressEndpoint(proto::TunnelEgressEndpointSubTlv {
                address_family: endpoint.afi().into(),
                address: addr.to_string(),
            })
        }
        SubTlvValue::ProtocolType(ethertype) => {
            ProtoSubTlv::ProtocolType(proto::ProtocolTypeSubTlv {
                ethertype: (*ethertype).into(),
            })
        }
        SubTlvValue::Color(color) => ProtoSubTlv::Color(proto::ColorSubTlv {
            color_value: *color,
        }),
        SubTlvValue::Ds(ds) => ProtoSubTlv::DsField(proto::DsFieldSubTlv {
            ds_value: (*ds).into(),
        }),
        SubTlvValue::Encapsulation(Encapsulation::VirtualNetwork { vn_id, mac }) => {
            ProtoSubTlv::VirtualNetworkEncap(proto::VirtualNetworkEncapSubTlv {
                vn_id: *vn_id,
                mac_address: mac.map(|mac| mac.to_vec()),
            })
        }
        SubTlvValue::Encapsulation(Encapsulation::L2tpv3 { session_id, cookie }) => {
            ProtoSubTlv::L2tpv3Encap(proto::L2tpv3EncapSubTlv {
                session_id: *session_id,
                cookie: cookie.clone(),
            })
        }
        SubTlvValue::Encapsulation(Encapsulation::GreKey(key)) => {
            ProtoSubTlv::GreKey(proto::GreKeySubTlv { gre_key: *key })
        }
        SubTlvValue::UdpDestPort(port) => {
            ProtoSubTlv::UdpDestinationPort(proto::UdpDestinationPortSubTlv {
                port: (*port).into(),
            })
        }
        SubTlvValue::EmbeddedLabelHandling(handling) => {
            ProtoSubTlv::EmbeddedLabelHandling(proto::EmbeddedLabelHandlingSubTlv {
                handling: handling.code().into(),
            })
        }
        SubTlvValue::MplsLabelStack(stack) => {
            ProtoSubTlv::MplsLabelStack(proto::MplsLabelStackSubTlv {
                entries: stack
                    .iter()
                    .map(|entry| proto::mpls_label_stack_sub_tlv::Entry {
                        label: entry.label,
                        traffic_class: entry.tc.into(),
                        ttl: entry.ttl.into(),
                    })
                    .collect(),
            })
        }
        SubTlvValue::PrefixSid(prefix_sid) => ProtoSubTlv::PrefixSid(proto::PrefixSidSubTlv {
            label_index: prefix_sid.label_index,
            srgb: prefix_sid
                .srgb
                .iter()
                .map(
                    |(first_label, count)| proto::prefix_sid_sub_tlv::SrgbRange {
                        first_label: *first_label,
                        count: *count,
                    },
                )
                .collect(),
        }),
        SubTlvValue::EgressEndpoint(TunnelEndpoint::Other { .. })
        | SubTlvValue::Malformed
        | SubTlvValue::Raw => ProtoSubTlv::Unknown(Unknown {
            sub_tlv_type: sub_tlv.code().into(),
            sub_tlv_value: sub_tlv.raw().to_vec(),
        }),
    };
    proto::TunnelEncapSubTlv {
        sub_tlv: Some(decoded),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bgp::wire::tunnel_encap::TunnelEncap;

    #[test]
    fn test_tunnel_to_proto_shows_sub_tlvs_as_received() {
        // IP-in-IP: endpoint, color, DS twice, protocol MPLS, bad color,
        // unknown 99; next-hop IP-in-IP; VXLAN with the sub-TLVs it uses;
        // L2TPv3 and GRE encapsulations; type 19 with one sub-TLV.
        let bytes = [
            &[0, 7, 0, 38][..],
            &[6, 10, 0, 0, 0, 0, 0, 1, 10, 0, 0, 10],
            &[4, 8, 0x03, 0x0b, 0, 0, 0, 0, 0, 10],
            &[7, 1, 46],
            &[7, 1, 10],
            &[2, 2, 0x88, 0x47],
            &[4, 2, 0, 0],
            &[99, 0],
            &[0, 7, 0, 8, 6, 6, 0, 0, 0, 0, 0, 0],
            &[0, 8, 0, 50],
            &[1, 12, 0xc0, 0, 0, 100, 0xaa, 0xbb, 0xcc, 0, 0, 1, 0, 0],
            &[8, 2, 0x12, 0xb6],
            &[9, 1, 2],
            &[10, 4, 0, 1, 0x03, 0x40],
            &[11, 21, 1, 0, 7, 0, 0, 0, 0, 0, 0, 5],
            &[3, 0, 8, 0, 0, 0, 0x3e, 0x80, 0, 0x1f, 0x40],
            &[0, 1, 0, 8, 1, 6, 0, 0, 0, 9, 0xde, 0xad],
            &[0, 2, 0, 6, 1, 4, 0, 0, 0, 42],
            &[0, 19, 0, 3, 50, 1, 0xff],
        ]
        .concat();
        let encap = TunnelEncap::from_bytes(&bytes).unwrap();
        let tunnels: Vec<_> = encap.tunnels.iter().map(tunnel_to_proto).collect();
        let sub_tlv = |decoded| proto::TunnelEncapSubTlv {
            sub_tlv: Some(decoded),
        };
        let endpoint = |address_family, address: &str| {
            sub_tlv(ProtoSubTlv::TunnelEgressEndpoint(
                proto::TunnelEgressEndpointSubTlv {
                    address_family,
                    address: address.to_string(),
                },
            ))
        };
        let unknown = |code, value: &[u8]| {
            sub_tlv(ProtoSubTlv::Unknown(Unknown {
                sub_tlv_type: code,
                sub_tlv_value: value.to_vec(),
            }))
        };
        assert_eq!(
            tunnels,
            vec![
                proto::TunnelEncapTlv {
                    tunnel_type: 7,
                    sub_tlvs: vec![
                        endpoint(1, "10.0.0.10"),
                        sub_tlv(ProtoSubTlv::Color(proto::ColorSubTlv { color_value: 10 })),
                        sub_tlv(ProtoSubTlv::DsField(proto::DsFieldSubTlv { ds_value: 46 })),
                        sub_tlv(ProtoSubTlv::DsField(proto::DsFieldSubTlv { ds_value: 10 })),
                        sub_tlv(ProtoSubTlv::ProtocolType(proto::ProtocolTypeSubTlv {
                            ethertype: 0x8847
                        })),
                        unknown(4, &[0, 0]),
                        unknown(99, &[]),
                    ],
                },
                proto::TunnelEncapTlv {
                    tunnel_type: 7,
                    sub_tlvs: vec![endpoint(0, "")],
                },
                proto::TunnelEncapTlv {
                    tunnel_type: 8,
                    sub_tlvs: vec![
                        sub_tlv(ProtoSubTlv::VirtualNetworkEncap(
                            proto::VirtualNetworkEncapSubTlv {
                                vn_id: Some(100),
                                mac_address: Some(vec![0xaa, 0xbb, 0xcc, 0, 0, 1]),
                            }
                        )),
                        sub_tlv(ProtoSubTlv::UdpDestinationPort(
                            proto::UdpDestinationPortSubTlv { port: 4790 }
                        )),
                        sub_tlv(ProtoSubTlv::EmbeddedLabelHandling(
                            proto::EmbeddedLabelHandlingSubTlv { handling: 2 }
                        )),
                        sub_tlv(ProtoSubTlv::MplsLabelStack(proto::MplsLabelStackSubTlv {
                            entries: vec![proto::mpls_label_stack_sub_tlv::Entry {
                                label: 16,
                                traffic_class: 1,
                                ttl: 64,
                            }],
                        })),
                        sub_tlv(ProtoSubTlv::PrefixSid(proto::PrefixSidSubTlv {
                            label_index: Some(5),
                            srgb: vec![proto::prefix_sid_sub_tlv::SrgbRange {
                                first_label: 16000,
                                count: 8000,
                            }],
                        })),
                    ],
                },
                proto::TunnelEncapTlv {
                    tunnel_type: 1,
                    sub_tlvs: vec![sub_tlv(ProtoSubTlv::L2tpv3Encap(
                        proto::L2tpv3EncapSubTlv {
                            session_id: 9,
                            cookie: vec![0xde, 0xad],
                        }
                    ))],
                },
                proto::TunnelEncapTlv {
                    tunnel_type: 2,
                    sub_tlvs: vec![sub_tlv(ProtoSubTlv::GreKey(proto::GreKeySubTlv {
                        gre_key: 42
                    }))],
                },
                proto::TunnelEncapTlv {
                    tunnel_type: 19,
                    sub_tlvs: vec![unknown(50, &[0xff])],
                },
            ]
        );
    }
}
