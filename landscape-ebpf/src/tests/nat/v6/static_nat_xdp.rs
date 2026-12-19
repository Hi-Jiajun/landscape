use std::{mem::MaybeUninit, net::Ipv6Addr, str::FromStr};

use etherparse::{IcmpEchoHeader, Icmpv6Type, PacketBuilder, PacketHeaders};
use libbpf_rs::{
    ProgramInput,
    skel::{OpenSkel, SkelBuilder as _},
};

use crate::maps::nat::StaticNatMappingV6Item;
use crate::skel::xdp_nat6::XdpNat6SkelBuilder;

const IFINDEX: u32 = 6;
const XDP_PASS: u32 = 2;
const INGRESS_STATIC_MARK: u32 = 1;
const INGRESS_CACHE_MASK: u32 = 0x0000_00ff;

fn wan_ip() -> Ipv6Addr {
    Ipv6Addr::from_str("2409:8888:6666:4f21::").unwrap()
}

fn lan_host() -> Ipv6Addr {
    Ipv6Addr::from_str("fd00:1234:5678:abc5::100").unwrap()
}

fn wan_npt_addr() -> Ipv6Addr {
    Ipv6Addr::from_str("2409:8888:6666:4f25::100").unwrap()
}

fn local_target() -> Ipv6Addr {
    Ipv6Addr::from_str("::cafe").unwrap()
}

fn local_wan_ip() -> Ipv6Addr {
    Ipv6Addr::from_str("2409:8888:6666:4f21::cafe").unwrap()
}

fn remote() -> Ipv6Addr {
    Ipv6Addr::from_str("2001:db8:2::1").unwrap()
}

fn build_ipv6_udp(src: Ipv6Addr, dst: Ipv6Addr, src_port: u16, dst_port: u16) -> Vec<u8> {
    let builder = PacketBuilder::ethernet2(
        [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF],
        [0x11, 0x22, 0x33, 0x44, 0x55, 0x66],
    )
    .ipv6(src.octets(), dst.octets(), 64)
    .udp(src_port, dst_port);
    let mut packet = Vec::with_capacity(builder.size(8));
    builder.write(&mut packet, &[0; 8]).unwrap();
    packet
}

fn build_ipv6_icmpv6_echo(src: Ipv6Addr, dst: Ipv6Addr, id: u16, request: bool) -> Vec<u8> {
    let echo = IcmpEchoHeader { id, seq: 1 };
    let ty = if request { Icmpv6Type::EchoRequest(echo) } else { Icmpv6Type::EchoReply(echo) };
    let builder = PacketBuilder::ethernet2(
        [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF],
        [0x11, 0x22, 0x33, 0x44, 0x55, 0x66],
    )
    .ipv6(src.octets(), dst.octets(), 64)
    .icmpv6(ty);
    let mut packet = Vec::with_capacity(builder.size(0));
    builder.write(&mut packet, &[]).unwrap();
    packet
}

fn packet_source(packet: &[u8]) -> Ipv6Addr {
    let parsed = PacketHeaders::from_ethernet_slice(packet_data(packet)).expect("parse output");
    let Some(etherparse::NetHeaders::Ipv6(ipv6, _)) = parsed.net else {
        panic!("expected IPv6 output");
    };
    ipv6.source.into()
}

fn packet_destination(packet: &[u8]) -> Ipv6Addr {
    let parsed = PacketHeaders::from_ethernet_slice(packet_data(packet)).expect("parse output");
    let Some(etherparse::NetHeaders::Ipv6(ipv6, _)) = parsed.net else {
        panic!("expected IPv6 output");
    };
    ipv6.destination.into()
}

/// sizeof(struct xdp_pipe_meta): BPF_PROG_TEST_RUN copies the XDP
/// metadata area into data_out as a prefix of the returned packet
/// (test_run.c: size = data_end - data_meta), and the ingress static
/// path allocates it via bpf_xdp_adjust_meta.
const XDP_PIPE_META_LEN: usize = 12;

fn packet_data(output: &[u8]) -> &[u8] {
    if output.get(12..14) == Some(&[0x86, 0xdd]) { output } else { &output[XDP_PIPE_META_LEN..] }
}

fn ingress_meta_mark(output: &[u8], frame_len: usize) -> Option<u32> {
    if output.len() == frame_len + XDP_PIPE_META_LEN {
        Some(u32::from_ne_bytes(output[..4].try_into().unwrap()))
    } else {
        assert_eq!(output.len(), frame_len, "unexpected XDP output length");
        None
    }
}

fn assert_xdp_round_trip(
    name: &str,
    static_target: Option<Ipv6Addr>,
    client_address: Ipv6Addr,
    external_address: Ipv6Addr,
    client_port: u16,
) {
    let mut builder = XdpNat6SkelBuilder::default();
    let pin_root = crate::tests::isolated_pin_root(name);
    builder.object_builder_mut().pin_root_path(&pin_root).unwrap();
    let mut open_object = MaybeUninit::uninit();
    let mut open_skel = builder.open(&mut open_object).unwrap();
    {
        let rodata = open_skel.maps.rodata_data.as_deref_mut().unwrap();
        rodata.wan_ro_prefix6.b = crate::stages::nat6::wan_ro_prefix6(Some(wan_ip()));
        rodata.wan_ro_npt_mask = crate::maps::wan::compute_npt_mask(60);
    }
    open_skel.maps.rodata_data.as_deref_mut().unwrap().current_ifindex = IFINDEX;
    let skel = open_skel.load().unwrap();
    if let Some(target) = static_target {
        crate::maps::nat::add_static_nat6_mapping(
            &skel.maps.nat6_static_map,
            vec![StaticNatMappingV6Item { port: client_port, lan_ip: target, l4_protocol: 17 }],
        );
    }

    let egress = build_ipv6_udp(client_address, remote(), client_port, 9999);
    let mut egress_out = vec![0; egress.len() + 8];
    let result = skel
        .progs
        .egress_nat_v6
        .test_run(ProgramInput {
            data_in: Some(&egress),
            data_out: Some(&mut egress_out),
            ..Default::default()
        })
        .expect("egress test_run failed");
    assert_eq!(result.return_value, XDP_PASS);
    assert_eq!(packet_source(result.data.as_deref().unwrap()), external_address);

    let ingress = build_ipv6_udp(remote(), external_address, 9999, client_port);
    // room for the 12-byte meta prefix the static-ingress path appends
    let mut ingress_out = vec![0; ingress.len() + XDP_PIPE_META_LEN];
    let result = skel
        .progs
        .ingress_nat_v6
        .test_run(ProgramInput {
            data_in: Some(&ingress),
            data_out: Some(&mut ingress_out),
            ..Default::default()
        })
        .expect("ingress test_run failed");
    assert_eq!(result.return_value, XDP_PASS);
    let out_data = result.data.as_deref().unwrap();
    assert_eq!(packet_destination(out_data), client_address);
    let meta_mark = ingress_meta_mark(out_data, ingress.len());
    if static_target.is_some() {
        assert_eq!(
            meta_mark.map(|m| m & INGRESS_CACHE_MASK),
            Some(INGRESS_STATIC_MARK),
            "static ingress must set INGRESS_STATIC_MARK in xdp_pipe_meta",
        );
    } else {
        assert_eq!(meta_mark, None, "dynamic ingress must not set INGRESS_STATIC_MARK");
    }
}

#[test]
fn xdp_icmpv6_echo_round_trip() {
    let mut builder = XdpNat6SkelBuilder::default();
    let pin_root = crate::tests::isolated_pin_root("nat-v6-xdp-echo");
    builder.object_builder_mut().pin_root_path(&pin_root).unwrap();
    let mut open_object = MaybeUninit::uninit();
    let mut open_skel = builder.open(&mut open_object).unwrap();
    {
        let rodata = open_skel.maps.rodata_data.as_deref_mut().unwrap();
        rodata.wan_ro_prefix6.b = crate::stages::nat6::wan_ro_prefix6(Some(wan_ip()));
        rodata.wan_ro_npt_mask = crate::maps::wan::compute_npt_mask(60);
    }
    open_skel.maps.rodata_data.as_deref_mut().unwrap().current_ifindex = IFINDEX;
    let skel = open_skel.load().unwrap();

    let id = 0x1234;
    let request = build_ipv6_icmpv6_echo(lan_host(), remote(), id, true);
    let mut out = vec![0; request.len()];
    let result = skel
        .progs
        .egress_nat_v6
        .test_run(ProgramInput {
            data_in: Some(&request),
            data_out: Some(&mut out),
            ..Default::default()
        })
        .expect("egress test_run failed");
    assert_eq!(result.return_value, XDP_PASS);
    assert_eq!(packet_source(result.data.as_deref().unwrap()), wan_npt_addr());

    let reply = build_ipv6_icmpv6_echo(remote(), wan_npt_addr(), id, false);
    let mut out = vec![0; reply.len() + XDP_PIPE_META_LEN];
    let result = skel
        .progs
        .ingress_nat_v6
        .test_run(ProgramInput {
            data_in: Some(&reply),
            data_out: Some(&mut out),
            ..Default::default()
        })
        .expect("ingress test_run failed");
    assert_eq!(result.return_value, XDP_PASS);
    let out_data = result.data.as_deref().unwrap();
    assert_eq!(packet_destination(out_data), lan_host());
    assert_eq!(
        ingress_meta_mark(out_data, reply.len()),
        None,
        "dynamic ICMPv6 echo reply must not set INGRESS_STATIC_MARK",
    );
}

#[test]
fn xdp_dynamic_flow_without_ethernet() {
    let mut builder = XdpNat6SkelBuilder::default();
    let pin_root = crate::tests::isolated_pin_root("nat-v6-xdp-noeth");
    builder.object_builder_mut().pin_root_path(&pin_root).unwrap();
    let mut open_object = MaybeUninit::uninit();
    let mut open_skel = builder.open(&mut open_object).unwrap();
    {
        let rodata = open_skel.maps.rodata_data.as_deref_mut().unwrap();
        rodata.wan_ro_prefix6.b = crate::stages::nat6::wan_ro_prefix6(Some(wan_ip()));
        rodata.wan_ro_npt_mask = crate::maps::wan::compute_npt_mask(60);
        rodata.current_l3_offset = 0;
    }
    open_skel.maps.rodata_data.as_deref_mut().unwrap().current_ifindex = IFINDEX;
    let skel = open_skel.load().unwrap();

    let egress = build_ipv6_udp(lan_host(), remote(), 12345, 9999);
    let egress = &egress[14..];
    let mut egress_out = vec![0; egress.len()];
    let result = skel
        .progs
        .egress_nat_v6
        .test_run(ProgramInput {
            data_in: Some(egress),
            data_out: Some(&mut egress_out),
            ..Default::default()
        })
        .expect("egress test_run failed");
    assert_eq!(result.return_value, XDP_PASS);

    let parsed = PacketHeaders::from_ip_slice(result.data.as_deref().unwrap()).unwrap();
    let Some(etherparse::NetHeaders::Ipv6(ipv6, _)) = parsed.net else {
        panic!("expected raw IPv6 egress output");
    };
    assert_eq!(Ipv6Addr::from(ipv6.source), wan_npt_addr());

    let ingress = build_ipv6_udp(remote(), wan_npt_addr(), 9999, 12345);
    let ingress = &ingress[14..];
    let mut ingress_out = vec![0; ingress.len()];
    let result = skel
        .progs
        .ingress_nat_v6
        .test_run(ProgramInput {
            data_in: Some(ingress),
            data_out: Some(&mut ingress_out),
            ..Default::default()
        })
        .expect("ingress test_run failed");
    assert_eq!(result.return_value, XDP_PASS);

    let parsed = PacketHeaders::from_ip_slice(result.data.as_deref().unwrap()).unwrap();
    let Some(etherparse::NetHeaders::Ipv6(ipv6, _)) = parsed.net else {
        panic!("expected raw IPv6 ingress output");
    };
    assert_eq!(Ipv6Addr::from(ipv6.destination), lan_host());
}

#[test]
fn xdp_zero_prefix_static_passes_both_directions() {
    assert_xdp_round_trip(
        "nat-v6-xdp-static-pass",
        Some(local_target()),
        local_wan_ip(),
        local_wan_ip(),
        53,
    );
}

#[test]
fn xdp_nonzero_prefix_static_replaces_both_directions() {
    assert_xdp_round_trip(
        "nat-v6-xdp-static-replace",
        Some(lan_host()),
        lan_host(),
        wan_npt_addr(),
        80,
    );
}

#[test]
fn xdp_nonzero_prefix_static_ingress_first_packet_and_ct_hit_sets_static_mark() {
    let mut builder = XdpNat6SkelBuilder::default();
    let pin_root = crate::tests::isolated_pin_root("nat-v6-xdp-static-replace-first-pkt");
    builder.object_builder_mut().pin_root_path(&pin_root).unwrap();
    let mut open_object = MaybeUninit::uninit();
    let mut open_skel = builder.open(&mut open_object).unwrap();
    {
        let rodata = open_skel.maps.rodata_data.as_deref_mut().unwrap();
        rodata.wan_ro_prefix6.b = crate::stages::nat6::wan_ro_prefix6(Some(wan_ip()));
        rodata.wan_ro_npt_mask = crate::maps::wan::compute_npt_mask(60);
    }
    open_skel.maps.rodata_data.as_deref_mut().unwrap().current_ifindex = IFINDEX;
    let skel = open_skel.load().unwrap();

    crate::maps::nat::add_static_nat6_mapping(
        &skel.maps.nat6_static_map,
        vec![StaticNatMappingV6Item { port: 80, lan_ip: lan_host(), l4_protocol: 17 }],
    );

    let ingress = build_ipv6_udp(remote(), wan_npt_addr(), 9999, 80);
    for pkt_idx in 0..2 {
        let mut ingress_out = vec![0; ingress.len() + XDP_PIPE_META_LEN];
        let result = skel
            .progs
            .ingress_nat_v6
            .test_run(ProgramInput {
                data_in: Some(&ingress),
                data_out: Some(&mut ingress_out),
                ..Default::default()
            })
            .expect("ingress test_run failed");
        assert_eq!(result.return_value, XDP_PASS);
        let out_data = result.data.as_deref().unwrap();
        assert_eq!(packet_destination(out_data), lan_host());
        assert_eq!(
            ingress_meta_mark(out_data, ingress.len()).map(|m| m & INGRESS_CACHE_MASK),
            Some(INGRESS_STATIC_MARK),
            "NAT6_STATIC_REPLACE XDP ingress packet #{pkt_idx} must set INGRESS_STATIC_MARK",
        );
    }
}

#[test]
fn xdp_dynamic_flow_replaces_both_directions() {
    assert_xdp_round_trip("nat-v6-xdp-dynamic", None, lan_host(), wan_npt_addr(), 12345);
}

#[test]
fn xdp_nat6_non_initial_fragments_skip_l4_csum_and_preserve_mac_and_flow_label() {
    let mut builder = XdpNat6SkelBuilder::default();
    let pin_root = crate::tests::isolated_pin_root("nat-v6-xdp-frag-noninit");
    builder.object_builder_mut().pin_root_path(&pin_root).unwrap();
    let mut open_object = MaybeUninit::uninit();
    let mut open_skel = builder.open(&mut open_object).unwrap();
    {
        let rodata = open_skel.maps.rodata_data.as_deref_mut().unwrap();
        rodata.wan_ro_prefix6.b = crate::stages::nat6::wan_ro_prefix6(Some(wan_ip()));
        rodata.wan_ro_npt_mask = crate::maps::wan::compute_npt_mask(60);
        rodata.current_ifindex = IFINDEX;
    }
    let skel = open_skel.load().unwrap();

    let build_frag = |src: Ipv6Addr,
                      dst: Ipv6Addr,
                      next_hdr: u8,
                      frag_id: u32,
                      frag_offset_units: u16,
                      more_fragments: bool,
                      with_hbh: bool,
                      payload: &[u8]| {
        let ext_len = if with_hbh { 16 } else { 8 };
        let mut pkt = Vec::with_capacity(14 + 40 + ext_len + payload.len());
        pkt.extend_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]);
        pkt.extend_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66]);
        pkt.extend_from_slice(&[0x86, 0xDD]);
        pkt.extend_from_slice(&[0x62, 0x8A, 0xBC, 0xDE]); // TC + non-zero Flow Label
        pkt.extend_from_slice(&((ext_len + payload.len()) as u16).to_be_bytes());
        pkt.push(if with_hbh { 0 } else { 44 });
        pkt.push(64);
        pkt.extend_from_slice(&src.octets());
        pkt.extend_from_slice(&dst.octets());
        if with_hbh {
            pkt.extend_from_slice(&[44, 0, 1, 4, 0, 0, 0, 0]); // Hop-by-Hop -> Fragment
        }
        pkt.push(next_hdr);
        pkt.push(0);
        pkt.extend_from_slice(
            &((frag_offset_units << 3) | u16::from(more_fragments)).to_be_bytes(),
        );
        pkt.extend_from_slice(&frag_id.to_be_bytes());
        pkt.extend_from_slice(payload);
        pkt
    };

    let rfc1624_prefix_swap_csum = |old_csum: u16, old_p: [u8; 8], new_p: [u8; 8]| -> u16 {
        let mut sum: u32 = u32::from(!old_csum);
        for i in (0..8).step_by(2) {
            let old_w = u16::from_be_bytes([old_p[i], old_p[i + 1]]);
            let new_w = u16::from_be_bytes([new_p[i], new_p[i + 1]]);
            sum += u32::from(!old_w) + u32::from(new_w);
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }
        !(sum as u16)
    };

    let build_first_l4 = |proto: u8, sport: u16, dport: u16| -> (Vec<u8>, usize) {
        match proto {
            17 => {
                let mut l4 = Vec::with_capacity(24);
                l4.extend_from_slice(&sport.to_be_bytes());
                l4.extend_from_slice(&dport.to_be_bytes());
                l4.extend_from_slice(&(8u16 + 64u16).to_be_bytes());
                l4.extend_from_slice(&0x1234u16.to_be_bytes());
                l4.extend_from_slice(&[0x5Au8; 16]);
                (l4, 6)
            }
            6 => {
                let mut l4 = vec![0u8; 28];
                l4[0..2].copy_from_slice(&sport.to_be_bytes());
                l4[2..4].copy_from_slice(&dport.to_be_bytes());
                l4[12] = 0x50;
                l4[13] = 0x02; // SYN
                l4[14..16].copy_from_slice(&65535u16.to_be_bytes());
                l4[16..18].copy_from_slice(&0x5678u16.to_be_bytes());
                l4[20..28].fill(0xA5);
                (l4, 16)
            }
            58 => {
                let mut l4 = vec![0u8; 24];
                l4[0] = if dport == 0 { 128 } else { 129 };
                l4[2..4].copy_from_slice(&0x3456u16.to_be_bytes());
                l4[4..6].copy_from_slice(&sport.to_be_bytes());
                l4[6..8].copy_from_slice(&1u16.to_be_bytes());
                l4[8..24].fill(0x5C);
                (l4, 2)
            }
            _ => unreachable!(),
        }
    };

    let lan_prefix: [u8; 8] = lan_host().octets()[..8].try_into().unwrap();
    let wan_prefix: [u8; 8] = wan_npt_addr().octets()[..8].try_into().unwrap();
    let non_init_payload = [0xCA, 0xFE, 0xBA, 0xBE, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];

    // Cover UDP (17), TCP (6), and ICMPv6 Echo (58) + Hop-by-Hop extension header +
    // exact RFC 1624 L4 checksum math on first fragment for both XDP egress & ingress.
    for (idx, (proto, with_hbh)) in
        [(17u8, false), (6u8, false), (58u8, false), (6u8, true), (58u8, true)]
            .into_iter()
            .enumerate()
    {
        let eg_fid = 0x1111_2220 + idx as u32;
        let in_fid = 0x3333_4440 + idx as u32;
        let sport = 12345 + idx as u16;
        let (eg_l4, csum_rel) = build_first_l4(proto, sport, if proto == 58 { 0 } else { 9999 });
        let l4_off = 14 + 40 + (if with_hbh { 16 } else { 8 });
        let csum_off = l4_off + csum_rel;

        let eg1 = build_frag(lan_host(), remote(), proto, eg_fid, 0, true, with_hbh, &eg_l4);
        let old_eg_csum = u16::from_be_bytes([eg1[csum_off], eg1[csum_off + 1]]);
        let exp_eg_csum = rfc1624_prefix_swap_csum(old_eg_csum, lan_prefix, wan_prefix);
        let mut out = vec![0u8; eg1.len() + 8];
        let r = skel
            .progs
            .egress_nat_v6
            .test_run(ProgramInput {
                data_in: Some(&eg1),
                data_out: Some(&mut out),
                ..Default::default()
            })
            .expect("xdp egress first frag failed");
        assert_eq!(r.return_value, XDP_PASS);
        let d1 = packet_data(r.data.as_deref().unwrap());
        assert_eq!(
            u16::from_be_bytes([d1[csum_off], d1[csum_off + 1]]),
            exp_eg_csum,
            "XDP egress first frag (proto={proto}, hbh={with_hbh}) L4 checksum mismatch"
        );

        let eg2 =
            build_frag(lan_host(), remote(), proto, eg_fid, 8, false, false, &non_init_payload);
        let mut out2 = vec![0u8; eg2.len() + 8];
        let r2 = skel
            .progs
            .egress_nat_v6
            .test_run(ProgramInput {
                data_in: Some(&eg2),
                data_out: Some(&mut out2),
                ..Default::default()
            })
            .expect("xdp egress non-initial frag failed");
        assert_eq!(r2.return_value, XDP_PASS);
        let d2 = packet_data(r2.data.as_deref().unwrap());
        assert_eq!(&d2[0..14], &eg2[0..14], "XDP egress must not corrupt Ethernet MACs");
        assert_eq!(&d2[14..22], &eg2[14..22], "XDP egress must not corrupt IPv6 Flow Label");
        assert_eq!(&d2[22..30], &wan_prefix);
        assert_eq!(&d2[30..], &eg2[30..]);

        let (in_sport, in_dport) = if proto == 58 { (sport, 1) } else { (9999, sport) };
        let (in_l4, _) = build_first_l4(proto, in_sport, in_dport);
        let in1 = build_frag(remote(), wan_npt_addr(), proto, in_fid, 0, true, with_hbh, &in_l4);
        let old_in_csum = u16::from_be_bytes([in1[csum_off], in1[csum_off + 1]]);
        let exp_in_csum = rfc1624_prefix_swap_csum(old_in_csum, wan_prefix, lan_prefix);
        let mut in_out1 = vec![0u8; in1.len() + XDP_PIPE_META_LEN];
        let ri1 = skel
            .progs
            .ingress_nat_v6
            .test_run(ProgramInput {
                data_in: Some(&in1),
                data_out: Some(&mut in_out1),
                ..Default::default()
            })
            .expect("xdp ingress first frag failed");
        assert_eq!(ri1.return_value, XDP_PASS);
        let di1 = packet_data(ri1.data.as_deref().unwrap());
        assert_eq!(
            u16::from_be_bytes([di1[csum_off], di1[csum_off + 1]]),
            exp_in_csum,
            "XDP ingress first frag (proto={proto}, hbh={with_hbh}) L4 checksum mismatch"
        );

        let in2 =
            build_frag(remote(), wan_npt_addr(), proto, in_fid, 8, false, false, &non_init_payload);
        let mut in_out2 = vec![0u8; in2.len() + XDP_PIPE_META_LEN];
        let ri2 = skel
            .progs
            .ingress_nat_v6
            .test_run(ProgramInput {
                data_in: Some(&in2),
                data_out: Some(&mut in_out2),
                ..Default::default()
            })
            .expect("xdp ingress non-initial frag failed");
        assert_eq!(ri2.return_value, XDP_PASS);
        let di2 = packet_data(ri2.data.as_deref().unwrap());
        assert_eq!(&di2[0..14], &in2[0..14], "XDP ingress must not corrupt Ethernet MACs");
        assert_eq!(&di2[14..38], &in2[14..38], "XDP ingress must not corrupt Flow Label / src IP");
        assert_eq!(&di2[38..46], &lan_prefix);
        assert_eq!(&di2[46..], &in2[46..]);
    }
}

#[test]
fn xdp_static_nat6_blocks_cross_subnet_nibble_collision_and_prefix_mismatch() {
    const XDP_DROP: u32 = 1;

    let mut builder = XdpNat6SkelBuilder::default();
    let pin_root = crate::tests::isolated_pin_root("nat-v6-xdp-static-prefix-isolation");
    builder.object_builder_mut().pin_root_path(&pin_root).unwrap();
    let mut open_object = MaybeUninit::uninit();
    let mut open_skel = builder.open(&mut open_object).unwrap();
    {
        let rodata = open_skel.maps.rodata_data.as_deref_mut().unwrap();
        rodata.wan_ro_prefix6.b = crate::stages::nat6::wan_ro_prefix6(Some(wan_ip()));
        rodata.wan_ro_npt_mask = crate::maps::wan::compute_npt_mask(60);
        rodata.current_ifindex = IFINDEX;
    }
    let skel = open_skel.load().unwrap();

    crate::maps::nat::add_static_nat6_mapping(
        &skel.maps.nat6_static_map,
        vec![StaticNatMappingV6Item { port: 80, lan_ip: lan_host(), l4_protocol: 17 }],
    );

    let colliding_attacker = Ipv6Addr::from_str("fd00:dead:beef:1115::100").unwrap();
    let benign_other_vlan = Ipv6Addr::from_str("fd00:dead:beef:1112::100").unwrap();
    let benign_wan_npt = Ipv6Addr::from_str("2409:8888:6666:4f22::100").unwrap();

    // 1) Pre-CT squatting blocked.
    let squat = build_ipv6_udp(colliding_attacker, remote(), 80, 9999);
    let mut out = vec![0u8; squat.len() + 8];
    let r = skel
        .progs
        .egress_nat_v6
        .test_run(ProgramInput {
            data_in: Some(&squat),
            data_out: Some(&mut out),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(r.return_value, XDP_DROP);

    // 2) Legitimate ingress establishes static CT.
    let legit_in = build_ipv6_udp(remote(), wan_npt_addr(), 9999, 80);
    let mut in_out = vec![0u8; legit_in.len() + XDP_PIPE_META_LEN];
    let r = skel
        .progs
        .ingress_nat_v6
        .test_run(ProgramInput {
            data_in: Some(&legit_in),
            data_out: Some(&mut in_out),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(r.return_value, XDP_PASS);
    assert_eq!(packet_destination(r.data.as_deref().unwrap()), lan_host());

    // 3) Post-CT hijack attempt dropped and static CT client_prefix preserved.
    let r = skel
        .progs
        .egress_nat_v6
        .test_run(ProgramInput {
            data_in: Some(&squat),
            data_out: Some(&mut out),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(r.return_value, XDP_DROP);

    let r = skel
        .progs
        .ingress_nat_v6
        .test_run(ProgramInput {
            data_in: Some(&legit_in),
            data_out: Some(&mut in_out),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(r.return_value, XDP_PASS);
    assert_eq!(packet_destination(r.data.as_deref().unwrap()), lan_host());

    // 4) Wrong ingress prefix dropped.
    for bad_dst in [
        Ipv6Addr::from_str("2409:8888:6666:4f20::100").unwrap(),
        Ipv6Addr::from_str("2409:9999:0000:0005::100").unwrap(),
    ] {
        let bad = build_ipv6_udp(remote(), bad_dst, 9999, 80);
        let mut bad_out = vec![0u8; bad.len() + XDP_PIPE_META_LEN];
        let r = skel
            .progs
            .ingress_nat_v6
            .test_run(ProgramInput {
                data_in: Some(&bad),
                data_out: Some(&mut bad_out),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(r.return_value, XDP_DROP);
    }

    // 5) Non-colliding VLAN host continues dynamic NAT6 unimpeded.
    let benign = build_ipv6_udp(benign_other_vlan, remote(), 80, 9999);
    let mut benign_out = vec![0u8; benign.len() + 8];
    let r = skel
        .progs
        .egress_nat_v6
        .test_run(ProgramInput {
            data_in: Some(&benign),
            data_out: Some(&mut benign_out),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(r.return_value, XDP_PASS);
    assert_eq!(packet_source(r.data.as_deref().unwrap()), benign_wan_npt);
}

#[test]
fn xdp_static_nat6_zero_prefix_blocks_cross_id_byte_squatting_and_slash48_mismatch() {
    const XDP_DROP: u32 = 1;

    let mut builder = XdpNat6SkelBuilder::default();
    let pin_root = crate::tests::isolated_pin_root("nat-v6-xdp-zero-prefix-anti-squat");
    builder.object_builder_mut().pin_root_path(&pin_root).unwrap();
    let mut open_object = MaybeUninit::uninit();
    let mut open_skel = builder.open(&mut open_object).unwrap();
    let pd_base = Ipv6Addr::from_str("2409:8888:6666:4f20::").unwrap();
    {
        let rodata = open_skel.maps.rodata_data.as_deref_mut().unwrap();
        rodata.wan_ro_prefix6.b = crate::stages::nat6::wan_ro_prefix6(Some(pd_base));
        rodata.wan_ro_npt_mask = crate::maps::wan::compute_npt_mask(60);
        rodata.current_ifindex = IFINDEX;
    }
    let skel = open_skel.load().unwrap();

    crate::maps::nat::add_static_nat6_mapping(
        &skel.maps.nat6_static_map,
        vec![StaticNatMappingV6Item { port: 53, lan_ip: local_target(), l4_protocol: 17 }],
    );

    for attacker in [
        Ipv6Addr::from_str("fd00:dead:beef:1110::cafe").unwrap(),
        Ipv6Addr::from_str("fd00:dead:beef:1111::cafe").unwrap(),
    ] {
        let squat = build_ipv6_udp(attacker, remote(), 53, 9999);
        let mut out = vec![0u8; squat.len() + 8];
        let r = skel
            .progs
            .egress_nat_v6
            .test_run(ProgramInput {
                data_in: Some(&squat),
                data_out: Some(&mut out),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(r.return_value, XDP_DROP);
    }

    // /48 pass-through CT must reject byte-6 mismatch sharing byte-7 id_byte.
    let mut b48 = XdpNat6SkelBuilder::default();
    let pin48 = crate::tests::isolated_pin_root("nat-v6-xdp-slash48-ct");
    b48.object_builder_mut().pin_root_path(&pin48).unwrap();
    let mut oo48 = MaybeUninit::uninit();
    let mut os48 = b48.open(&mut oo48).unwrap();
    let wan48 = Ipv6Addr::from_str("2409:8888:6666::").unwrap();
    {
        let rodata = os48.maps.rodata_data.as_deref_mut().unwrap();
        rodata.wan_ro_prefix6.b = crate::stages::nat6::wan_ro_prefix6(Some(wan48));
        rodata.wan_ro_npt_mask = crate::maps::wan::compute_npt_mask(48);
        rodata.current_ifindex = IFINDEX;
    }
    let skel48 = os48.load().unwrap();
    crate::maps::nat::add_static_nat6_mapping(
        &skel48.maps.nat6_static_map,
        vec![StaticNatMappingV6Item { port: 53, lan_ip: local_target(), l4_protocol: 17 }],
    );

    let host_0105 = Ipv6Addr::from_str("2409:8888:6666:0105::cafe").unwrap();
    let host_0205 = Ipv6Addr::from_str("2409:8888:6666:0205::cafe").unwrap();
    let eg_0105 = build_ipv6_udp(host_0105, remote(), 53, 9999);
    let mut eg_out = vec![0u8; eg_0105.len() + 8];
    let r = skel48
        .progs
        .egress_nat_v6
        .test_run(ProgramInput {
            data_in: Some(&eg_0105),
            data_out: Some(&mut eg_out),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(r.return_value, XDP_PASS);

    let in_0205 = build_ipv6_udp(remote(), host_0205, 9999, 53);
    let mut in_out = vec![0u8; in_0205.len() + XDP_PIPE_META_LEN];
    let r = skel48
        .progs
        .ingress_nat_v6
        .test_run(ProgramInput {
            data_in: Some(&in_0205),
            data_out: Some(&mut in_out),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(r.return_value, XDP_DROP);
}

#[test]
fn xdp_static_nat6_all_port_zero_rule_passes_bidirectional_and_blocks_nibble_collision() {
    const XDP_DROP: u32 = 1;

    let mut builder = XdpNat6SkelBuilder::default();
    let pin_root = crate::tests::isolated_pin_root("nat-v6-xdp-static-port-zero");
    builder.object_builder_mut().pin_root_path(&pin_root).unwrap();
    let mut open_object = MaybeUninit::uninit();
    let mut open_skel = builder.open(&mut open_object).unwrap();
    {
        let rodata = open_skel.maps.rodata_data.as_deref_mut().unwrap();
        rodata.wan_ro_prefix6.b = crate::stages::nat6::wan_ro_prefix6(Some(wan_ip()));
        rodata.wan_ro_npt_mask = crate::maps::wan::compute_npt_mask(60);
        rodata.current_ifindex = IFINDEX;
    }
    let skel = open_skel.load().unwrap();

    // port == 0 wildcard static NATv6 rule for lan_host (nibble 0x5).
    crate::maps::nat::add_static_nat6_mapping(
        &skel.maps.nat6_static_map,
        vec![StaticNatMappingV6Item { port: 0, lan_ip: lan_host(), l4_protocol: 17 }],
    );

    let colliding_attacker = Ipv6Addr::from_str("fd00:dead:beef:1115::100").unwrap();
    let benign_other_vlan = Ipv6Addr::from_str("fd00:dead:beef:1112::100").unwrap();
    let benign_wan_npt = Ipv6Addr::from_str("2409:8888:6666:4f22::100").unwrap();

    // 1) Cross-subnet colliding nibble attacker is blocked on arbitrary port even before CT.
    let squat = build_ipv6_udp(colliding_attacker, remote(), 51820, 9999);
    let mut out = vec![0u8; squat.len() + 8];
    let r = skel
        .progs
        .egress_nat_v6
        .test_run(ProgramInput {
            data_in: Some(&squat),
            data_out: Some(&mut out),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(r.return_value, XDP_DROP, "port==0 rule must block colliding nibble squatting");

    // 2) Legitimate lan_host bidirectional pass across arbitrary ports (51820 and 8443).
    for port in [51820u16, 8443u16] {
        let in_pkt = build_ipv6_udp(remote(), wan_npt_addr(), 9999, port);
        let mut in_out = vec![0u8; in_pkt.len() + XDP_PIPE_META_LEN];
        let ri = skel
            .progs
            .ingress_nat_v6
            .test_run(ProgramInput {
                data_in: Some(&in_pkt),
                data_out: Some(&mut in_out),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(ri.return_value, XDP_PASS, "port==0 ingress on port {port} must pass");
        assert_eq!(packet_destination(ri.data.as_deref().unwrap()), lan_host());

        let eg_pkt = build_ipv6_udp(lan_host(), remote(), port, 9999);
        let mut eg_out = vec![0u8; eg_pkt.len() + 8];
        let re = skel
            .progs
            .egress_nat_v6
            .test_run(ProgramInput {
                data_in: Some(&eg_pkt),
                data_out: Some(&mut eg_out),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(re.return_value, XDP_PASS, "port==0 egress on port {port} must pass");
        assert_eq!(packet_source(re.data.as_deref().unwrap()), wan_npt_addr());
    }

    // 3) Post-CT hijack by colliding attacker on port 51820 still drops and preserves static CT.
    let r = skel
        .progs
        .egress_nat_v6
        .test_run(ProgramInput {
            data_in: Some(&squat),
            data_out: Some(&mut out),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(r.return_value, XDP_DROP);

    // 4) Non-colliding VLAN host (nibble 0x2) still works normally.
    let benign = build_ipv6_udp(benign_other_vlan, remote(), 51820, 9999);
    let mut benign_out = vec![0u8; benign.len() + 8];
    let r = skel
        .progs
        .egress_nat_v6
        .test_run(ProgramInput {
            data_in: Some(&benign),
            data_out: Some(&mut benign_out),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(r.return_value, XDP_PASS);
    assert_eq!(packet_source(r.data.as_deref().unwrap()), benign_wan_npt);
}
