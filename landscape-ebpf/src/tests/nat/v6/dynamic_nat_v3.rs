use std::{mem::MaybeUninit, net::Ipv6Addr, str::FromStr};

use etherparse::{IcmpEchoHeader, Icmpv6Type, PacketBuilder, PacketHeaders, icmpv6};
use libbpf_rs::{
    MapCore, MapFlags, ProgramInput,
    skel::{OpenSkel, SkelBuilder as _},
};
use zerocopy::{FromBytes, IntoBytes};

use crate::{
    maps::{Nat6TimerKey, Nat6TimerValue},
    skel::tc_nat6::TcNat6SkelBuilder,
    tests::TestSkb,
};

const IFINDEX: u32 = 6;
const L4PROTO_TCP: u8 = 6;
const CLIENT_PORT: u16 = 12345;
const TIMER_ACTIVE: u64 = 20;
const TIMER_RELEASE: u64 = 40;
const TIMER_CLEAN_START: u64 = 50;
const PREFIX60_WAN_NPT_PREFIX: [u8; 8] = [0x24, 0x09, 0x88, 0x88, 0x66, 0x66, 0x4f, 0x25];

fn wan_ip() -> Ipv6Addr {
    Ipv6Addr::from_str("2409:8888:6666:4f21::").unwrap()
}

fn lan_host() -> Ipv6Addr {
    Ipv6Addr::from_str("fd00:1234:5678:abc5::200").unwrap()
}

fn remote() -> Ipv6Addr {
    Ipv6Addr::from_str("2001:db8:2::1").unwrap()
}

fn build_ipv6_tcp(src: Ipv6Addr, dst: Ipv6Addr, src_port: u16, dst_port: u16) -> Vec<u8> {
    let builder = PacketBuilder::ethernet2(
        [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF],
        [0x11, 0x22, 0x33, 0x44, 0x55, 0x66],
    )
    .ipv6(src.octets(), dst.octets(), 64)
    .tcp(src_port, dst_port, 0x12345678, 65535);

    let payload = [0u8; 0];
    let mut buf = Vec::with_capacity(builder.size(payload.len()));
    builder.write(&mut buf, &payload).unwrap();
    buf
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

    let mut buf = Vec::with_capacity(builder.size(0));
    builder.write(&mut buf, &[]).unwrap();
    buf
}

fn npt_id_mask(prefix_len: u8) -> u8 {
    if prefix_len >= 64 { 0 } else { ((1u16 << (64 - prefix_len)) - 1) as u8 }
}

fn timer_key_for(src: Ipv6Addr, client_port: u16, prefix_len: u8) -> Nat6TimerKey {
    let bytes = src.octets();
    let mut client_suffix = [0u8; 8];
    client_suffix.copy_from_slice(&bytes[8..]);

    Nat6TimerKey {
        client_suffix,
        client_port: client_port.to_be(),
        id_byte: bytes[7] & npt_id_mask(prefix_len),
        l4_protocol: L4PROTO_TCP,
    }
}

fn add_ct6_entry<T: MapCore>(
    timer_map: &T,
    key: &Nat6TimerKey,
    src: Ipv6Addr,
    trigger_addr: Ipv6Addr,
    trigger_port: u16,
) {
    let mut value = Nat6TimerValue {
        server_status: 1,
        client_status: 1,
        is_allow_reuse: 1,
        need_prefix_replace: 1,
        ..Default::default()
    };
    value.trigger_addr = trigger_addr.octets();
    value.trigger_port = trigger_port.to_be();
    value.client_prefix.copy_from_slice(&src.octets()[..8]);

    timer_map
        .update(key.as_bytes(), value.as_bytes(), MapFlags::ANY)
        .expect("failed to insert v3 v6 ct entry");
}

fn lookup_ct6_entry<T: MapCore>(timer_map: &T, key: &Nat6TimerKey) -> Nat6TimerValue {
    let bytes = timer_map
        .lookup(key.as_bytes(), MapFlags::ANY)
        .expect("lookup ct entry")
        .expect("missing ct entry");
    Nat6TimerValue::read_from_bytes(&bytes).unwrap()
}

fn set_ct6_status<T: MapCore>(timer_map: &T, key: &Nat6TimerKey, status: u64) {
    let mut value = lookup_ct6_entry(timer_map, key);
    value.status = status;
    timer_map
        .update(key.as_bytes(), value.as_bytes(), MapFlags::ANY)
        .expect("failed to update v6 ct status");
}

fn assert_egress_ct_status_transition(initial_status: u64, expected_status: u64) {
    let src = lan_host();
    let dst = remote();
    let prefix_len = 60;
    let key = timer_key_for(src, CLIENT_PORT, prefix_len);

    let mut builder = TcNat6SkelBuilder::default();
    let pin_root = crate::tests::isolated_pin_root("nat-v6-dynamic-v3");
    builder.object_builder_mut().pin_root_path(&pin_root).unwrap();
    let mut open_object = MaybeUninit::uninit();
    let mut open_skel = builder.open(&mut open_object).unwrap();
    {
        let rodata = open_skel.maps.rodata_data.as_deref_mut().unwrap();
        rodata.wan_ro_prefix6.b = crate::stages::nat6::wan_ro_prefix6(Some(wan_ip()));
        rodata.wan_ro_npt_mask = crate::maps::wan::compute_npt_mask(prefix_len);
    }
    let skel = open_skel.load().unwrap();
    add_ct6_entry(&skel.maps.nat6_timer_map, &key, src, dst, 443);
    set_ct6_status(&skel.maps.nat6_timer_map, &key, initial_status);

    let pkt = build_ipv6_tcp(src, dst, CLIENT_PORT, 443);
    let mut ctx = TestSkb { ifindex: IFINDEX, ..Default::default() };
    let mut packet_out = vec![0u8; pkt.len()];
    let input = ProgramInput {
        data_in: Some(&pkt),
        context_in: Some(ctx.as_mut_bytes()),
        data_out: Some(&mut packet_out),
        ..Default::default()
    };

    let result = skel.progs.tc_nat_wan_egress_v6.test_run(input).expect("test_run failed");
    assert_eq!(
        result.return_value as i32, -1,
        "timer status contention must not fail the current packet"
    );
    assert_eq!(lookup_ct6_entry(&skel.maps.nat6_timer_map, &key).status, expected_status);
}

fn assert_dynamic_translation(src: Ipv6Addr, dst: Ipv6Addr, prefix_len: u8) {
    let key = timer_key_for(src, CLIENT_PORT, prefix_len);

    let mut builder = TcNat6SkelBuilder::default();
    let pin_root = crate::tests::isolated_pin_root("nat-v6-dynamic-v3");
    builder.object_builder_mut().pin_root_path(&pin_root).unwrap();
    let mut open_object = MaybeUninit::uninit();
    let mut open_skel = builder.open(&mut open_object).unwrap();
    {
        let rodata = open_skel.maps.rodata_data.as_deref_mut().unwrap();
        rodata.wan_ro_prefix6.b = crate::stages::nat6::wan_ro_prefix6(Some(wan_ip()));
        rodata.wan_ro_npt_mask = crate::maps::wan::compute_npt_mask(prefix_len);
    }
    let skel = open_skel.load().unwrap();
    add_ct6_entry(&skel.maps.nat6_timer_map, &key, src, dst, 443);

    let pkt = build_ipv6_tcp(src, dst, CLIENT_PORT, 443);
    let mut ctx = TestSkb { ifindex: IFINDEX, ..Default::default() };
    let mut packet_out = vec![0u8; pkt.len()];
    let input = ProgramInput {
        data_in: Some(&pkt),
        context_in: Some(ctx.as_mut_bytes()),
        data_out: Some(&mut packet_out),
        ..Default::default()
    };

    let result = skel.progs.tc_nat_wan_egress_v6.test_run(input).expect("test_run failed");
    assert_eq!(result.return_value as i32, -1, "egress should return TC_ACT_UNSPEC(-1)");

    let pkt_out = PacketHeaders::from_ethernet_slice(&packet_out).expect("parse output");
    if let Some(etherparse::NetHeaders::Ipv6(ipv6, _)) = pkt_out.net {
        let translated_src: Ipv6Addr = ipv6.source.into();
        assert_eq!(
            &translated_src.octets()[..8],
            &PREFIX60_WAN_NPT_PREFIX,
            "src prefix should be NPT-translated to WAN prefix",
        );
        assert_eq!(
            &translated_src.octets()[8..],
            &src.octets()[8..],
            "src suffix should be preserved",
        );
    } else {
        panic!("expected IPv6 header in output");
    }
    if let Some(etherparse::TransportHeader::Tcp(tcp)) = pkt_out.transport {
        assert_eq!(tcp.source_port, CLIENT_PORT, "src_port should be unchanged");
    } else {
        panic!("expected TCP transport header in output");
    }
}

fn assert_prefix_refresh(old_src: Ipv6Addr, new_src: Ipv6Addr, prefix_len: u8) {
    let old_remote = Ipv6Addr::from_str("2001:db8:2::1").unwrap();
    let new_remote = Ipv6Addr::from_str("2001:db8:2::2").unwrap();

    let old_key = timer_key_for(old_src, CLIENT_PORT, prefix_len);
    let new_key = timer_key_for(new_src, CLIENT_PORT, prefix_len);
    assert_eq!(old_key, new_key, "test setup must keep the same dynamic NAT key",);

    let mut builder = TcNat6SkelBuilder::default();
    let pin_root = crate::tests::isolated_pin_root("nat-v6-dynamic-v3");
    builder.object_builder_mut().pin_root_path(&pin_root).unwrap();
    let mut open_object = MaybeUninit::uninit();
    let mut open_skel = builder.open(&mut open_object).unwrap();
    {
        let rodata = open_skel.maps.rodata_data.as_deref_mut().unwrap();
        rodata.wan_ro_prefix6.b = crate::stages::nat6::wan_ro_prefix6(Some(wan_ip()));
        rodata.wan_ro_npt_mask = crate::maps::wan::compute_npt_mask(prefix_len);
    }
    let skel = open_skel.load().unwrap();
    add_ct6_entry(&skel.maps.nat6_timer_map, &old_key, old_src, old_remote, 443);

    let pkt = build_ipv6_tcp(new_src, new_remote, CLIENT_PORT, 8443);
    let mut ctx = TestSkb { ifindex: IFINDEX, ..Default::default() };
    let mut packet_out = vec![0u8; pkt.len()];
    let input = ProgramInput {
        data_in: Some(&pkt),
        context_in: Some(ctx.as_mut_bytes()),
        data_out: Some(&mut packet_out),
        ..Default::default()
    };

    let result = skel.progs.tc_nat_wan_egress_v6.test_run(input).expect("test_run failed");
    assert_eq!(result.return_value as i32, -1, "egress should return TC_ACT_UNSPEC(-1)");

    let value = lookup_ct6_entry(&skel.maps.nat6_timer_map, &new_key);
    assert_eq!(
        &value.client_prefix,
        &new_src.octets()[..8],
        "existing CT should refresh stored client prefix when delegated prefix changes",
    );
    assert_eq!(
        value.trigger_addr,
        old_remote.octets(),
        "trigger_addr should NOT be overwritten on cache update — set at CT creation only",
    );
    assert_eq!(
        value.trigger_port,
        443u16.to_be(),
        "trigger_port should NOT be overwritten on cache update — set at CT creation only",
    );
}

fn build_quoted_ipv6_tcp(src: Ipv6Addr, dst: Ipv6Addr, src_port: u16, dst_port: u16) -> Vec<u8> {
    build_ipv6_tcp(src, dst, src_port, dst_port)[14..].to_vec()
}

fn build_ipv6_icmp_time_exceeded(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    quoted_ipv6_packet: &[u8],
) -> Vec<u8> {
    let icmp6_type = Icmpv6Type::TimeExceeded(icmpv6::TimeExceededCode::HopLimitExceeded);
    let builder = PacketBuilder::ethernet2(
        [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF],
        [0x11, 0x22, 0x33, 0x44, 0x55, 0x66],
    )
    .ipv6(src.octets(), dst.octets(), 64)
    .icmpv6(icmp6_type);

    let mut buf = Vec::with_capacity(builder.size(quoted_ipv6_packet.len()));
    builder.write(&mut buf, quoted_ipv6_packet).unwrap();
    buf
}

fn parse_inner_ipv6_from_icmpv6(packet: &[u8]) -> PacketHeaders<'_> {
    let outer = PacketHeaders::from_ethernet_slice(packet).expect("parse outer packet");
    if let Some(etherparse::NetHeaders::Ipv6(..)) = outer.net {
    } else {
        panic!("expected outer IPv6 header");
    }
    let inner_offset = 14 + 40 + 8;
    PacketHeaders::from_ip_slice(&packet[inner_offset..]).expect("parse quoted packet")
}

fn npt_wan_ip_for(lan_ip: Ipv6Addr) -> Ipv6Addr {
    let mut octets = lan_ip.octets();
    octets[..8].copy_from_slice(&PREFIX60_WAN_NPT_PREFIX);
    Ipv6Addr::from(octets)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tcp_egress_dynamic_v3_rewrites_src_prefix() {
        assert_dynamic_translation(lan_host(), remote(), 60);
    }

    #[test]
    fn tcp_egress_reactivates_release_with_single_cas() {
        assert_egress_ct_status_transition(TIMER_RELEASE, TIMER_ACTIVE);
    }

    #[test]
    fn tcp_egress_does_not_reactivate_cleanup_state() {
        assert_egress_ct_status_transition(TIMER_CLEAN_START, TIMER_CLEAN_START);
    }

    #[test]
    fn tcp_egress_dynamic_v3_refreshes_ct_when_prefix56_changes() {
        let old_src = Ipv6Addr::from_str("fd00:1234:5678:abc5::200").unwrap();
        let new_src = Ipv6Addr::from_str("fd00:1234:5678:acc5::200").unwrap();
        assert_prefix_refresh(old_src, new_src, 56);
    }

    #[test]
    fn tcp_egress_dynamic_v3_refreshes_ct_when_prefix60_changes() {
        let old_src = Ipv6Addr::from_str("fd00:1234:5678:abc5::200").unwrap();
        let new_src = Ipv6Addr::from_str("fd00:1234:5678:abd5::200").unwrap();
        assert_prefix_refresh(old_src, new_src, 60);
    }

    #[test]
    fn icmpv6_echo_round_trip_dynamic_v3() {
        let src = lan_host();
        let dst = remote();
        let id = 0x1234;
        let prefix_len = 60;

        let mut builder = TcNat6SkelBuilder::default();
        let pin_root = crate::tests::isolated_pin_root("nat-v6-dynamic-echo");
        builder.object_builder_mut().pin_root_path(&pin_root).unwrap();
        let mut open_object = MaybeUninit::uninit();
        let mut open_skel = builder.open(&mut open_object).unwrap();
        {
            let rodata = open_skel.maps.rodata_data.as_deref_mut().unwrap();
            rodata.wan_ro_prefix6.b = crate::stages::nat6::wan_ro_prefix6(Some(wan_ip()));
            rodata.wan_ro_npt_mask = crate::maps::wan::compute_npt_mask(prefix_len);
        }
        let skel = open_skel.load().unwrap();

        let request = build_ipv6_icmpv6_echo(src, dst, id, true);
        let mut out = vec![0u8; request.len()];
        let mut ctx = TestSkb { ifindex: IFINDEX, ..Default::default() };
        let result = skel
            .progs
            .tc_nat_wan_egress_v6
            .test_run(ProgramInput {
                data_in: Some(&request),
                context_in: Some(ctx.as_mut_bytes()),
                data_out: Some(&mut out),
                ..Default::default()
            })
            .expect("egress test_run failed");
        assert_eq!(result.return_value as i32, -1);

        let translated = npt_wan_ip_for(src);
        let parsed = PacketHeaders::from_ethernet_slice(&out).expect("parse egress output");
        let Some(etherparse::NetHeaders::Ipv6(ipv6, _)) = parsed.net else {
            panic!("expected IPv6 egress output");
        };
        assert_eq!(Ipv6Addr::from(ipv6.source), translated);

        let reply = build_ipv6_icmpv6_echo(dst, translated, id, false);
        let mut out = vec![0u8; reply.len()];
        let mut ctx = TestSkb { ifindex: IFINDEX, ..Default::default() };
        let result = skel
            .progs
            .tc_nat_wan_ingress_v6
            .test_run(ProgramInput {
                data_in: Some(&reply),
                context_in: Some(ctx.as_mut_bytes()),
                data_out: Some(&mut out),
                ..Default::default()
            })
            .expect("ingress test_run failed");
        assert_eq!(result.return_value as i32, 0);

        let parsed = PacketHeaders::from_ethernet_slice(&out).expect("parse ingress output");
        let Some(etherparse::NetHeaders::Ipv6(ipv6, _)) = parsed.net else {
            panic!("expected IPv6 ingress output");
        };
        assert_eq!(Ipv6Addr::from(ipv6.destination), src);
    }

    #[test]
    fn tcp_egress_dynamic_v3_icmp_error_ipv6() {
        let src = lan_host();
        let dst = remote();
        let prefix_len = 60;

        // Real TCP connections live in nat6_timer_map under inner l4_protocol = TCP (6),
        // not NEXTHDR_ICMP (58).
        let key = timer_key_for(src, CLIENT_PORT, prefix_len);

        let mut builder = TcNat6SkelBuilder::default();
        let pin_root = crate::tests::isolated_pin_root("nat-v6-dynamic-v3");
        builder.object_builder_mut().pin_root_path(&pin_root).unwrap();
        let mut open_object = MaybeUninit::uninit();
        let mut open_skel = builder.open(&mut open_object).unwrap();
        {
            let rodata = open_skel.maps.rodata_data.as_deref_mut().unwrap();
            rodata.wan_ro_prefix6.b = crate::stages::nat6::wan_ro_prefix6(Some(wan_ip()));
            rodata.wan_ro_npt_mask = crate::maps::wan::compute_npt_mask(prefix_len);
        }
        let skel = open_skel.load().unwrap();
        add_ct6_entry(&skel.maps.nat6_timer_map, &key, src, dst, 443);

        let quoted = build_quoted_ipv6_tcp(dst, src, 443, CLIENT_PORT);
        let pkt = build_ipv6_icmp_time_exceeded(src, dst, &quoted);

        let mut ctx = TestSkb { ifindex: IFINDEX, ..Default::default() };
        let mut packet_out = vec![0u8; pkt.len()];
        let input = ProgramInput {
            data_in: Some(&pkt),
            context_in: Some(ctx.as_mut_bytes()),
            data_out: Some(&mut packet_out),
            ..Default::default()
        };

        let result = skel.progs.tc_nat_wan_egress_v6.test_run(input).expect("test_run failed");
        assert_eq!(
            result.return_value as i32, -1,
            "egress ICMP error should return TC_ACT_UNSPEC(-1)"
        );

        let ct_after = lookup_ct6_entry(&skel.maps.nat6_timer_map, &key);
        assert_eq!(ct_after.client_status, 1, "ICMPv6 error must not clobber TCP client_status");
        assert_eq!(ct_after.server_status, 1, "ICMPv6 error must not clobber TCP server_status");

        let pkt_out = PacketHeaders::from_ethernet_slice(&packet_out).expect("parse output");
        if let Some(etherparse::NetHeaders::Ipv6(ipv6, _)) = pkt_out.net {
            let translated_src: Ipv6Addr = ipv6.source.into();
            assert_eq!(
                &translated_src.octets()[..8],
                &PREFIX60_WAN_NPT_PREFIX,
                "outer src prefix should be NPT-translated to WAN prefix",
            );
            assert_eq!(
                &translated_src.octets()[8..],
                &src.octets()[8..],
                "outer src suffix should be preserved",
            );
        } else {
            panic!("expected IPv6 header in output");
        }

        let quoted_out = parse_inner_ipv6_from_icmpv6(&packet_out);
        if let Some(etherparse::NetHeaders::Ipv6(ipv6, _)) = quoted_out.net {
            let translated_dst: Ipv6Addr = ipv6.destination.into();
            assert_eq!(
                &translated_dst.octets()[..8],
                &PREFIX60_WAN_NPT_PREFIX,
                "inner dst prefix should be NPT-translated to WAN prefix",
            );
        } else {
            panic!("expected quoted IPv6 header in output");
        }
        if let Some(etherparse::TransportHeader::Tcp(tcp)) = quoted_out.transport {
            assert_eq!(tcp.destination_port, CLIENT_PORT, "inner dst port should be unchanged");
        }
    }

    #[test]
    fn tcp_ingress_dynamic_v3_icmp_error_ipv6() {
        let src = lan_host();
        let dst = remote();
        let wan_src = npt_wan_ip_for(src);
        let prefix_len = 60;

        // Real TCP connections live in nat6_timer_map under inner l4_protocol = TCP (6),
        // not NEXTHDR_ICMP (58).
        let key = timer_key_for(src, CLIENT_PORT, prefix_len);

        let mut builder = TcNat6SkelBuilder::default();
        let pin_root = crate::tests::isolated_pin_root("nat-v6-dynamic-v3");
        builder.object_builder_mut().pin_root_path(&pin_root).unwrap();
        let mut open_object = MaybeUninit::uninit();
        let mut open_skel = builder.open(&mut open_object).unwrap();
        {
            let rodata = open_skel.maps.rodata_data.as_deref_mut().unwrap();
            rodata.wan_ro_prefix6.b = crate::stages::nat6::wan_ro_prefix6(Some(wan_ip()));
            rodata.wan_ro_npt_mask = crate::maps::wan::compute_npt_mask(prefix_len);
        }
        let skel = open_skel.load().unwrap();
        add_ct6_entry(&skel.maps.nat6_timer_map, &key, src, dst, 443);

        let quoted = build_quoted_ipv6_tcp(wan_src, dst, CLIENT_PORT, 443);
        let pkt = build_ipv6_icmp_time_exceeded(dst, wan_src, &quoted);

        let mut ctx = TestSkb { ifindex: IFINDEX, ..Default::default() };
        let mut packet_out = vec![0u8; pkt.len()];
        let input = ProgramInput {
            data_in: Some(&pkt),
            context_in: Some(ctx.as_mut_bytes()),
            data_out: Some(&mut packet_out),
            ..Default::default()
        };

        let result = skel.progs.tc_nat_wan_ingress_v6.test_run(input).expect("test_run failed");
        assert_eq!(result.return_value as i32, 0, "ingress ICMP error should return TC_ACT_OK(0)");

        let ct_after = lookup_ct6_entry(&skel.maps.nat6_timer_map, &key);
        assert_eq!(ct_after.client_status, 1, "ICMPv6 error must not clobber TCP client_status");
        assert_eq!(ct_after.server_status, 1, "ICMPv6 error must not clobber TCP server_status");

        let pkt_out = PacketHeaders::from_ethernet_slice(&packet_out).expect("parse output");
        if let Some(etherparse::NetHeaders::Ipv6(ipv6, _)) = pkt_out.net {
            let translated_dst: Ipv6Addr = ipv6.destination.into();
            assert_eq!(
                &translated_dst.octets()[..8],
                &src.octets()[..8],
                "outer dst prefix should be reverse-translated to LAN prefix",
            );
            assert_eq!(
                &translated_dst.octets()[8..],
                &src.octets()[8..],
                "outer dst suffix should be preserved",
            );
        } else {
            panic!("expected IPv6 header in output");
        }

        let quoted_out = parse_inner_ipv6_from_icmpv6(&packet_out);
        if let Some(etherparse::NetHeaders::Ipv6(ipv6, _)) = quoted_out.net {
            let translated_src: Ipv6Addr = ipv6.source.into();
            assert_eq!(
                &translated_src.octets()[..8],
                &src.octets()[..8],
                "inner src prefix should be reverse-translated to LAN prefix",
            );
        } else {
            panic!("expected quoted IPv6 header in output");
        }
        if let Some(etherparse::TransportHeader::Tcp(tcp)) = quoted_out.transport {
            assert_eq!(tcp.source_port, CLIENT_PORT, "inner src port should be unchanged");
        }
    }

    /// Dynamic CT: cache update with ancestor packet updates is_allow_reuse from skb->mark.
    /// Ancestor = packet dst matches creation-time trigger_addr AND dst_port == trigger_port.
    #[test]
    fn egress_cache_update_ancestor_updates_allow_reuse() {
        let old_src = Ipv6Addr::from_str("fd00:1234:5678:abc5::200").unwrap();
        let new_src = Ipv6Addr::from_str("fd00:1234:5678:abd5::200").unwrap();
        let remote = Ipv6Addr::from_str("2001:db8:2::1").unwrap();
        let prefix_len: u8 = 60;

        let key = timer_key_for(old_src, CLIENT_PORT, prefix_len);
        let new_key = timer_key_for(new_src, CLIENT_PORT, prefix_len);
        assert_eq!(key, new_key, "test setup must keep the same dynamic NAT key",);

        let mut builder = TcNat6SkelBuilder::default();
        let pin_root = crate::tests::isolated_pin_root("nat-v6-dynamic-v3");
        builder.object_builder_mut().pin_root_path(&pin_root).unwrap();
        let mut open_object = MaybeUninit::uninit();
        let mut open_skel = builder.open(&mut open_object).unwrap();
        {
            let rodata = open_skel.maps.rodata_data.as_deref_mut().unwrap();
            rodata.wan_ro_prefix6.b = crate::stages::nat6::wan_ro_prefix6(Some(wan_ip()));
            rodata.wan_ro_npt_mask = crate::maps::wan::compute_npt_mask(prefix_len);
        }
        let skel = open_skel.load().unwrap();

        let mut value = Nat6TimerValue {
            server_status: 1,
            client_status: 1,
            is_allow_reuse: 0,
            need_prefix_replace: 1,
            ..Default::default()
        };
        value.trigger_addr = remote.octets();
        value.trigger_port = 80u16.to_be();
        value.client_prefix.copy_from_slice(&old_src.octets()[..8]);
        skel.maps
            .nat6_timer_map
            .update(key.as_bytes(), value.as_bytes(), MapFlags::ANY)
            .expect("failed to insert v3 v6 ct entry");

        let pkt = build_ipv6_tcp(new_src, remote, CLIENT_PORT, 80);
        let mut ctx = TestSkb { ifindex: IFINDEX, ..Default::default() };
        ctx.mark = 0x8000;
        let mut packet_out = vec![0u8; pkt.len()];
        let input = ProgramInput {
            data_in: Some(&pkt),
            context_in: Some(ctx.as_mut_bytes()),
            data_out: Some(&mut packet_out),
            ..Default::default()
        };

        let result = skel.progs.tc_nat_wan_egress_v6.test_run(input).expect("test_run failed");
        assert_eq!(result.return_value as i32, -1, "egress should return TC_ACT_UNSPEC(-1)");

        let ct_value = lookup_ct6_entry(&skel.maps.nat6_timer_map, &new_key);
        assert_eq!(
            ct_value.is_allow_reuse, 1,
            "is_allow_reuse should update from skb->mark when ancestor matches"
        );
        assert_eq!(
            ct_value.trigger_addr,
            remote.octets(),
            "trigger_addr should NOT be overwritten on cache update"
        );
        assert_eq!(
            ct_value.trigger_port,
            80u16.to_be(),
            "trigger_port should NOT be overwritten on cache update"
        );
    }

    /// Dynamic CT: cache update with non-ancestor packet preserves is_allow_reuse unchanged.
    #[test]
    fn egress_cache_update_non_ancestor_preserves_allow_reuse() {
        let old_src = Ipv6Addr::from_str("fd00:1234:5678:abc5::200").unwrap();
        let new_src = Ipv6Addr::from_str("fd00:1234:5678:abd5::200").unwrap();
        let old_remote = Ipv6Addr::from_str("2001:db8:2::1").unwrap();
        let new_remote = Ipv6Addr::from_str("2001:db8:2::2").unwrap();
        let prefix_len: u8 = 60;

        let key = timer_key_for(old_src, CLIENT_PORT, prefix_len);
        let new_key = timer_key_for(new_src, CLIENT_PORT, prefix_len);
        assert_eq!(key, new_key, "test setup must keep the same dynamic NAT key",);

        let mut builder = TcNat6SkelBuilder::default();
        let pin_root = crate::tests::isolated_pin_root("nat-v6-dynamic-v3");
        builder.object_builder_mut().pin_root_path(&pin_root).unwrap();
        let mut open_object = MaybeUninit::uninit();
        let mut open_skel = builder.open(&mut open_object).unwrap();
        {
            let rodata = open_skel.maps.rodata_data.as_deref_mut().unwrap();
            rodata.wan_ro_prefix6.b = crate::stages::nat6::wan_ro_prefix6(Some(wan_ip()));
            rodata.wan_ro_npt_mask = crate::maps::wan::compute_npt_mask(prefix_len);
        }
        let skel = open_skel.load().unwrap();

        add_ct6_entry(&skel.maps.nat6_timer_map, &key, old_src, old_remote, 443);

        let pkt = build_ipv6_tcp(new_src, new_remote, CLIENT_PORT, 8443);
        let mut ctx = TestSkb { ifindex: IFINDEX, ..Default::default() };
        ctx.mark = 0;
        let mut packet_out = vec![0u8; pkt.len()];
        let input = ProgramInput {
            data_in: Some(&pkt),
            context_in: Some(ctx.as_mut_bytes()),
            data_out: Some(&mut packet_out),
            ..Default::default()
        };

        let result = skel.progs.tc_nat_wan_egress_v6.test_run(input).expect("test_run failed");
        assert_eq!(result.return_value as i32, -1, "egress should return TC_ACT_UNSPEC(-1)");

        let ct_value = lookup_ct6_entry(&skel.maps.nat6_timer_map, &new_key);
        assert_eq!(
            ct_value.is_allow_reuse, 1,
            "is_allow_reuse should stay 1 when non-ancestor triggers cache update"
        );
        assert_eq!(
            ct_value.trigger_addr,
            old_remote.octets(),
            "trigger_addr should NOT be overwritten on cache update"
        );
        assert_eq!(
            ct_value.trigger_port,
            443u16.to_be(),
            "trigger_port should NOT be overwritten on cache update"
        );
    }

    /// Cache update never overwrites trigger_addr / trigger_port regardless of new packet dst.
    #[test]
    fn egress_cache_update_preserves_trigger_stability() {
        let old_src = Ipv6Addr::from_str("fd00:1234:5678:abc5::200").unwrap();
        let new_src = Ipv6Addr::from_str("fd00:1234:5678:abd5::200").unwrap();
        let old_remote = Ipv6Addr::from_str("2001:db8:2::1").unwrap();
        let new_remote = Ipv6Addr::from_str("2001:db8:2::2").unwrap();
        let prefix_len: u8 = 60;

        let key = timer_key_for(old_src, CLIENT_PORT, prefix_len);
        let new_key = timer_key_for(new_src, CLIENT_PORT, prefix_len);
        assert_eq!(key, new_key, "test setup must keep the same dynamic NAT key",);

        let mut builder = TcNat6SkelBuilder::default();
        let pin_root = crate::tests::isolated_pin_root("nat-v6-dynamic-v3");
        builder.object_builder_mut().pin_root_path(&pin_root).unwrap();
        let mut open_object = MaybeUninit::uninit();
        let mut open_skel = builder.open(&mut open_object).unwrap();
        {
            let rodata = open_skel.maps.rodata_data.as_deref_mut().unwrap();
            rodata.wan_ro_prefix6.b = crate::stages::nat6::wan_ro_prefix6(Some(wan_ip()));
            rodata.wan_ro_npt_mask = crate::maps::wan::compute_npt_mask(prefix_len);
        }
        let skel = open_skel.load().unwrap();

        add_ct6_entry(&skel.maps.nat6_timer_map, &key, old_src, old_remote, 443);

        let pkt = build_ipv6_tcp(new_src, new_remote, CLIENT_PORT, 8443);
        let mut ctx = TestSkb { ifindex: IFINDEX, ..Default::default() };
        let mut packet_out = vec![0u8; pkt.len()];
        let input = ProgramInput {
            data_in: Some(&pkt),
            context_in: Some(ctx.as_mut_bytes()),
            data_out: Some(&mut packet_out),
            ..Default::default()
        };

        let result = skel.progs.tc_nat_wan_egress_v6.test_run(input).expect("test_run failed");
        assert_eq!(result.return_value as i32, -1, "egress should return TC_ACT_UNSPEC(-1)");

        let ct_value = lookup_ct6_entry(&skel.maps.nat6_timer_map, &new_key);
        assert_eq!(
            &ct_value.client_prefix,
            &new_src.octets()[..8],
            "client_prefix should still refresh"
        );
        assert_eq!(
            ct_value.trigger_addr,
            old_remote.octets(),
            "trigger_addr should NOT be overwritten — creation-time value preserved"
        );
        assert_eq!(
            ct_value.trigger_port,
            443u16.to_be(),
            "trigger_port should NOT be overwritten — creation-time value preserved"
        );
    }

    fn build_ipv6_fragment(
        src: Ipv6Addr,
        dst: Ipv6Addr,
        next_hdr: u8,
        frag_id: u32,
        frag_offset_units: u16,
        more_fragments: bool,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut pkt = Vec::with_capacity(14 + 40 + 8 + payload.len());
        // Ethernet header: distinct dst/src MACs so any corrupt write at offset 2 or 6 is caught.
        pkt.extend_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]);
        pkt.extend_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66]);
        pkt.extend_from_slice(&[0x86, 0xDD]);
        // IPv6 header with non-zero TC (0x28) and Flow Label (0xabcde) at offsets 14..18.
        pkt.extend_from_slice(&[0x62, 0x8A, 0xBC, 0xDE]);
        let payload_len = (8 + payload.len()) as u16;
        pkt.extend_from_slice(&payload_len.to_be_bytes());
        pkt.push(44); // Next Header: Fragment
        pkt.push(64); // Hop Limit
        pkt.extend_from_slice(&src.octets());
        pkt.extend_from_slice(&dst.octets());
        // Fragment extension header (8 bytes).
        pkt.push(next_hdr);
        pkt.push(0);
        let off_flags = (frag_offset_units << 3) | u16::from(more_fragments);
        pkt.extend_from_slice(&off_flags.to_be_bytes());
        pkt.extend_from_slice(&frag_id.to_be_bytes());
        pkt.extend_from_slice(payload);
        pkt
    }

    fn build_ipv6_fragment_with_hbh(
        src: Ipv6Addr,
        dst: Ipv6Addr,
        next_hdr: u8,
        frag_id: u32,
        frag_offset_units: u16,
        more_fragments: bool,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut pkt = Vec::with_capacity(14 + 40 + 8 + 8 + payload.len());
        pkt.extend_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]);
        pkt.extend_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66]);
        pkt.extend_from_slice(&[0x86, 0xDD]);
        pkt.extend_from_slice(&[0x62, 0x8A, 0xBC, 0xDE]);
        let payload_len = (8 + 8 + payload.len()) as u16;
        pkt.extend_from_slice(&payload_len.to_be_bytes());
        pkt.push(0); // Next Header: Hop-by-Hop Options
        pkt.push(64);
        pkt.extend_from_slice(&src.octets());
        pkt.extend_from_slice(&dst.octets());
        // Hop-by-Hop Options extension header (8 bytes): next=44 (Fragment), hdr_ext_len=0, PadN
        pkt.extend_from_slice(&[44, 0, 1, 4, 0, 0, 0, 0]);
        // Fragment extension header (8 bytes).
        pkt.push(next_hdr);
        pkt.push(0);
        let off_flags = (frag_offset_units << 3) | u16::from(more_fragments);
        pkt.extend_from_slice(&off_flags.to_be_bytes());
        pkt.extend_from_slice(&frag_id.to_be_bytes());
        pkt.extend_from_slice(payload);
        pkt
    }

    fn rfc1624_prefix_swap_csum(old_csum: u16, old_prefix: [u8; 8], new_prefix: [u8; 8]) -> u16 {
        let mut sum: u32 = u32::from(!old_csum);
        for i in (0..8).step_by(2) {
            let old_w = u16::from_be_bytes([old_prefix[i], old_prefix[i + 1]]);
            let new_w = u16::from_be_bytes([new_prefix[i], new_prefix[i + 1]]);
            sum += u32::from(!old_w) + u32::from(new_w);
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }
        !(sum as u16)
    }

    fn build_first_frag_l4_payload(l4_proto: u8, sport: u16, dport: u16) -> Vec<u8> {
        match l4_proto {
            17 => {
                // UDP header with total len larger than this fragment (first fragment).
                let mut l4 = Vec::with_capacity(24);
                l4.extend_from_slice(&sport.to_be_bytes());
                l4.extend_from_slice(&dport.to_be_bytes());
                l4.extend_from_slice(&(8u16 + 64u16).to_be_bytes());
                l4.extend_from_slice(&0x1234u16.to_be_bytes());
                l4.extend_from_slice(&[0x5Au8; 16]);
                l4
            }
            6 => {
                // Minimal 20-byte TCP SYN header + 8 bytes payload.
                let mut l4 = vec![0u8; 28];
                l4[0..2].copy_from_slice(&sport.to_be_bytes());
                l4[2..4].copy_from_slice(&dport.to_be_bytes());
                l4[12] = 0x50; // data offset = 5 (20 bytes)
                l4[13] = 0x02; // SYN
                l4[14..16].copy_from_slice(&65535u16.to_be_bytes());
                l4[16..18].copy_from_slice(&0x5678u16.to_be_bytes());
                l4[20..28].fill(0xA5);
                l4
            }
            58 => {
                // ICMPv6 Echo Request (type=128) or Reply (type=129) + 16B payload.
                // Note: sport carries the Echo identifier; dport==0 => Request, else Reply.
                let mut l4 = vec![0u8; 24];
                l4[0] = if dport == 0 { 128 } else { 129 };
                l4[1] = 0; // code
                l4[2..4].copy_from_slice(&0x3456u16.to_be_bytes()); // initial checksum
                l4[4..6].copy_from_slice(&sport.to_be_bytes()); // identifier
                l4[6..8].copy_from_slice(&1u16.to_be_bytes()); // sequence
                l4[8..24].fill(0x5C);
                l4
            }
            _ => panic!("unsupported proto {l4_proto}"),
        }
    }

    fn l4_csum_rel_offset(l4_proto: u8) -> usize {
        match l4_proto {
            17 => 6,
            6 => 16,
            58 => 2,
            _ => panic!("unsupported proto {l4_proto}"),
        }
    }

    #[test]
    fn tc_nat6_non_initial_fragments_skip_l4_csum_and_preserve_mac_and_flow_label() {
        let src = lan_host();
        let dst = remote();
        let wan_npt_src = Ipv6Addr::from_str("2409:8888:6666:4f25::200").unwrap();
        let prefix_len: u8 = 60;
        let src_prefix: [u8; 8] = src.octets()[..8].try_into().unwrap();

        // Cover UDP (17), TCP (6), and ICMPv6 Echo (58), both plain and with
        // Hop-by-Hop extension header before Fragment header, plus mathematical
        // RFC 1624 L4 checksum verification on the initial fragment.
        for (idx, (l4_proto, with_hbh)) in
            [(17u8, false), (6u8, false), (58u8, false), (17u8, true), (58u8, true)]
                .into_iter()
                .enumerate()
        {
            let mut builder = TcNat6SkelBuilder::default();
            let pin_root = crate::tests::isolated_pin_root(&format!(
                "nat-v6-tc-frag-noninit-{l4_proto}-{with_hbh}"
            ));
            builder.object_builder_mut().pin_root_path(&pin_root).unwrap();
            let mut open_object = MaybeUninit::uninit();
            let mut open_skel = builder.open(&mut open_object).unwrap();
            {
                let rodata = open_skel.maps.rodata_data.as_deref_mut().unwrap();
                rodata.wan_ro_prefix6.b = crate::stages::nat6::wan_ro_prefix6(Some(wan_ip()));
                rodata.wan_ro_npt_mask = crate::maps::wan::compute_npt_mask(prefix_len);
            }
            let skel = open_skel.load().unwrap();

            let frag_id = 0x1020_3040 + idx as u32;
            let eg_dport = if l4_proto == 58 { 0 } else { 443 };
            let first_payload = build_first_frag_l4_payload(l4_proto, CLIENT_PORT, eg_dport);
            let first_eg = if with_hbh {
                build_ipv6_fragment_with_hbh(src, dst, l4_proto, frag_id, 0, true, &first_payload)
            } else {
                build_ipv6_fragment(src, dst, l4_proto, frag_id, 0, true, &first_payload)
            };
            let l4_off = 14 + 40 + (if with_hbh { 8 } else { 0 }) + 8;
            let csum_off = l4_off + l4_csum_rel_offset(l4_proto);
            let old_eg_csum = u16::from_be_bytes([first_eg[csum_off], first_eg[csum_off + 1]]);
            let expected_eg_csum =
                rfc1624_prefix_swap_csum(old_eg_csum, src_prefix, PREFIX60_WAN_NPT_PREFIX);

            let mut ctx = TestSkb { ifindex: IFINDEX, ..Default::default() };
            let mut out1 = vec![0u8; first_eg.len()];
            let r1 = skel
                .progs
                .tc_nat_wan_egress_v6
                .test_run(ProgramInput {
                    data_in: Some(&first_eg),
                    context_in: Some(ctx.as_mut_bytes()),
                    data_out: Some(&mut out1),
                    ..Default::default()
                })
                .expect("egress first frag failed");
            assert_eq!(r1.return_value as i32, -1);
            assert_eq!(&out1[22..30], &PREFIX60_WAN_NPT_PREFIX);
            let got_eg_csum = u16::from_be_bytes([out1[csum_off], out1[csum_off + 1]]);
            assert_eq!(
                got_eg_csum, expected_eg_csum,
                "TC egress first fragment (proto={l4_proto}, hbh={with_hbh}) L4 checksum mismatch"
            );

            // Second (non-initial) egress fragment: must rewrite only src prefix bytes 22..30,
            // leaving Ethernet MACs (0..14), IPv6 Flow Label (14..18), and payload untouched.
            let non_init_payload = [0xDE, 0xAD, 0xBE, 0xEF, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
            let second_eg =
                build_ipv6_fragment(src, dst, l4_proto, frag_id, 8, false, &non_init_payload);
            let mut out2 = vec![0u8; second_eg.len()];
            let r2 = skel
                .progs
                .tc_nat_wan_egress_v6
                .test_run(ProgramInput {
                    data_in: Some(&second_eg),
                    context_in: Some(ctx.as_mut_bytes()),
                    data_out: Some(&mut out2),
                    ..Default::default()
                })
                .expect("egress non-initial frag failed");
            assert_eq!(r2.return_value as i32, -1, "egress non-initial frag must pass");
            assert_eq!(&out2[0..14], &second_eg[0..14], "Ethernet MACs must not be corrupted");
            assert_eq!(&out2[14..22], &second_eg[14..22], "IPv6 Flow Label must not be corrupted");
            assert_eq!(&out2[22..30], &PREFIX60_WAN_NPT_PREFIX, "src prefix must be translated");
            assert_eq!(&out2[30..], &second_eg[30..], "src suffix, dst, frag hdr, payload intact");

            // Now test ingress fragmented reply matching the established CT.
            let in_frag_id = 0x5060_7080 + idx as u32;
            let (in_sport, in_dport) =
                if l4_proto == 58 { (CLIENT_PORT, 1) } else { (443, CLIENT_PORT) };
            let in_first_payload = build_first_frag_l4_payload(l4_proto, in_sport, in_dport);
            let first_in = if with_hbh {
                build_ipv6_fragment_with_hbh(
                    dst,
                    wan_npt_src,
                    l4_proto,
                    in_frag_id,
                    0,
                    true,
                    &in_first_payload,
                )
            } else {
                build_ipv6_fragment(
                    dst,
                    wan_npt_src,
                    l4_proto,
                    in_frag_id,
                    0,
                    true,
                    &in_first_payload,
                )
            };
            let old_in_csum = u16::from_be_bytes([first_in[csum_off], first_in[csum_off + 1]]);
            let expected_in_csum =
                rfc1624_prefix_swap_csum(old_in_csum, PREFIX60_WAN_NPT_PREFIX, src_prefix);

            let mut out_in1 = vec![0u8; first_in.len()];
            let ri1 = skel
                .progs
                .tc_nat_wan_ingress_v6
                .test_run(ProgramInput {
                    data_in: Some(&first_in),
                    context_in: Some(ctx.as_mut_bytes()),
                    data_out: Some(&mut out_in1),
                    ..Default::default()
                })
                .expect("ingress first frag failed");
            assert_eq!(ri1.return_value as i32, 0);
            assert_eq!(&out_in1[38..46], &src.octets()[..8]);
            let got_in_csum = u16::from_be_bytes([out_in1[csum_off], out_in1[csum_off + 1]]);
            assert_eq!(
                got_in_csum, expected_in_csum,
                "TC ingress first fragment (proto={l4_proto}, hbh={with_hbh}) L4 checksum mismatch"
            );

            let second_in = build_ipv6_fragment(
                dst,
                wan_npt_src,
                l4_proto,
                in_frag_id,
                8,
                false,
                &non_init_payload,
            );
            let mut out_in2 = vec![0u8; second_in.len()];
            let ri2 = skel
                .progs
                .tc_nat_wan_ingress_v6
                .test_run(ProgramInput {
                    data_in: Some(&second_in),
                    context_in: Some(ctx.as_mut_bytes()),
                    data_out: Some(&mut out_in2),
                    ..Default::default()
                })
                .expect("ingress non-initial frag failed");
            assert_eq!(ri2.return_value as i32, 0, "ingress non-initial frag must pass");
            assert_eq!(&out_in2[0..14], &second_in[0..14], "Ethernet MACs must not be corrupted");
            assert_eq!(
                &out_in2[14..38],
                &second_in[14..38],
                "Flow Label and src IP must stay intact"
            );
            assert_eq!(&out_in2[38..46], &src.octets()[..8], "dst prefix must be restored");
            assert_eq!(&out_in2[46..], &second_in[46..], "dst suffix, frag hdr, payload intact");
        }
    }
}
