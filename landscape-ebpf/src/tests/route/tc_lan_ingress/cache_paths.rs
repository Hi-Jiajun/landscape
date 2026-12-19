//! Cache fast-path matrix of the v4 LAN-ingress worker
//! (`route4_search_cache_in_lan`): LAN-cache hits (including the
//! zero-ifindex legacy pick_wan handoff) and reply-learned WAN-cache hits.

use super::*;

// ---------------------------------------------------------------------------
// LAN-cache hit (the "second request" fast path)
// ---------------------------------------------------------------------------

#[test]
fn lan_ingress_lan_cache_hit_short_circuits_without_learning() {
    load_skel!("tc-lan-flow-cache-hit", skel);
    create_route4_cache_inner_map(&skel.maps.rt4_cache_map, LAN_CACHE);
    put_rt4_cache_value(
        &skel.maps.rt4_cache_map,
        LAN_CACHE,
        client_addr(),
        remote_wan_addr(),
        TARGET_IFINDEX,
        false,
        0x0305,
    );

    let pkt = simple_ipv4_tcp(client_addr(), remote_wan_addr());
    let (ret, _out, mark, forwarded) = run_lan_ingress(&skel, &pkt, &mut lan_ctx());

    assert_eq!(ret, RET_REDIRECT, "cache hit must redirect straight away");
    assert_eq!(
        mark,
        normal_mark(FlowMarkAction::Redirect, 5, false),
        "mark must come from the cache mark value"
    );
    assert_eq!(forwarded, 1, "route4_redirect_by_cached_target stamps the cb forwarded flag");
    assert!(
        lookup_ip_mac_v4(&skel.maps.ip_mac_v4, client_addr()).is_none(),
        "learning must not run on the cache fast path"
    );
}

#[test]
fn lan_ingress_lan_cache_hit_with_zero_ifindex_falls_back_to_pick_wan() {
    load_skel!("tc-lan-flow-cache-zero-if", skel);
    create_route4_cache_inner_map(&skel.maps.rt4_cache_map, LAN_CACHE);
    put_rt4_cache_value(
        &skel.maps.rt4_cache_map,
        LAN_CACHE,
        client_addr(),
        remote_wan_addr(),
        0,
        false,
        0x0305,
    );
    seed_wan_slots(&skel, 5, TARGET_IFINDEX, false, None);

    let pkt = simple_ipv4_tcp(client_addr(), remote_wan_addr());
    let (ret, _out, mark, forwarded) = run_lan_ingress(&skel, &pkt, &mut lan_ctx());

    assert_eq!(ret, RET_REDIRECT);
    assert_eq!(mark, normal_mark(FlowMarkAction::Redirect, 5, false));
    assert_eq!(forwarded, 1, "the legacy pick_wan stamps the cb forwarded flag itself");

    let cache = lookup_rt4_cache_value(
        &skel.maps.rt4_cache_map,
        LAN_CACHE,
        client_addr(),
        remote_wan_addr(),
    )
    .expect("cache entry must survive");
    assert_eq!(cache.ifindex, 0, "cache-hit fast path must not touch the ifindex");
    assert_eq!(
        cache.mark_value, 0x0305,
        "set_cache_in_lan only runs after a fresh pick_wan, so the entry is untouched"
    );
}

#[test]
fn lan_ingress_lan_cache_same_ifindex_entry_hands_to_stack() {
    // route4_redirect_by_cached_target: ifindex == skb->ifindex → UNSPEC, but
    // the early-return wrapper still stamps the mark.
    load_skel!("tc-lan-flow-cache-sameif", skel);
    create_route4_cache_inner_map(&skel.maps.rt4_cache_map, LAN_CACHE);
    put_rt4_cache_value(
        &skel.maps.rt4_cache_map,
        LAN_CACHE,
        client_addr(),
        remote_wan_addr(),
        LOOPBACK_IFINDEX,
        false,
        0x0305,
    );

    let pkt = simple_ipv4_tcp(client_addr(), remote_wan_addr());
    let (ret, out, mark, _forwarded) = run_lan_ingress(&skel, &pkt, &mut lan_ctx());

    assert_eq!(ret, RET_UNSPEC, "cached target on the incoming device must pass");
    assert_eq!(out, pkt);
    assert_eq!(mark, normal_mark(FlowMarkAction::Redirect, 5, false));
}

#[test]
fn lan_ingress_lan_cache_has_mac_entry_rewrites_from_gate_ip_mac() {
    // route4_redirect_by_cached_target has_mac branch: dst mac comes from
    // ip_mac_v4[gate_addr], src mac from the cached entry.
    load_skel!("tc-lan-flow-cache-gwmac", skel);
    create_route4_cache_inner_map(&skel.maps.rt4_cache_map, LAN_CACHE);
    let entry_mac = [0x02, 0x44, 0x55, 0x66, 0x77, 0x88];
    put_rt4_cache_full(
        &skel.maps.rt4_cache_map,
        LAN_CACHE,
        client_addr(),
        remote_wan_addr(),
        TARGET_IFINDEX,
        true,
        0x0305,
        false,
        wan_gateway(),
        entry_mac,
    );
    let gw_mac = MacAddr::from_str("02:55:66:77:88:99").unwrap();
    let gw_dev = MacAddr::from_str("02:aa:bb:cc:dd:f0").unwrap();
    insert_ip_mac_v4(&skel.maps.ip_mac_v4, wan_gateway(), gw_mac, gw_dev, TARGET_IFINDEX);

    let pkt = simple_ipv4_tcp(client_addr(), remote_wan_addr());
    let (ret, out, mark, _forwarded) = run_lan_ingress(&skel, &pkt, &mut lan_ctx());

    assert_eq!(ret, RET_REDIRECT);
    assert_eq!(&out[0..6], &gw_mac.octets(), "dst = ip_mac[gate_addr].mac");
    assert_eq!(&out[6..12], &entry_mac, "src = cached entry mac");
    assert_eq!(&out[12..14], &[0x08, 0x00]);
    assert_eq!(mark, normal_mark(FlowMarkAction::Redirect, 5, false));
}

#[test]
fn lan_ingress_lan_cache_has_mac_entry_without_ip_mac_falls_to_neigh() {
    load_skel!("tc-lan-flow-cache-gwmiss", skel);
    create_route4_cache_inner_map(&skel.maps.rt4_cache_map, LAN_CACHE);
    put_rt4_cache_full(
        &skel.maps.rt4_cache_map,
        LAN_CACHE,
        client_addr(),
        remote_wan_addr(),
        TARGET_IFINDEX,
        true,
        0x0305,
        false,
        wan_gateway(),
        [0x02, 0x44, 0x55, 0x66, 0x77, 0x88],
    );
    // no ip_mac_v4 entries at all → bpf_redirect_neigh(gate_addr) fallback

    let pkt = simple_ipv4_tcp(client_addr(), remote_wan_addr());
    let (ret, out, _mark, _forwarded) = run_lan_ingress(&skel, &pkt, &mut lan_ctx());

    assert_eq!(ret, RET_REDIRECT, "neigh fallback still redirects");
    assert_eq!(out, pkt, "no rewrite happened: the neigh lookup resolves later");
}

#[test]
fn lan_ingress_lan_cache_docker_entry_pushes_vlan_and_redirects() {
    load_skel!("tc-lan-flow-cache-docker", skel);
    create_route4_cache_inner_map(&skel.maps.rt4_cache_map, LAN_CACHE);
    put_rt4_cache_full(
        &skel.maps.rt4_cache_map,
        LAN_CACHE,
        client_addr(),
        remote_wan_addr(),
        TARGET_IFINDEX,
        false,
        0x0305,
        true,
        Ipv4Addr::UNSPECIFIED,
        [0; 6],
    );

    let pkt = simple_ipv4_tcp(client_addr(), remote_wan_addr());
    let (ret, out, mark, _forwarded) = run_lan_ingress(&skel, &pkt, &mut lan_ctx());

    assert_eq!(ret, RET_REDIRECT);
    // bpf_skb_vlan_push only sets the hwaccel tag under PROG_TEST_RUN.
    assert_eq!(out, pkt);
    assert_eq!(mark, normal_mark(FlowMarkAction::Redirect, 5, false));
}

#[test]
fn lan_ingress_lan_cache_zero_ifindex_same_device_slot_passes() {
    // pick_wan resolved through the cached flow id, but the slot target is the
    // incoming device itself: no redirect needed → UNSPEC.
    load_skel!("tc-lan-flow-cache-sameslot", skel);
    create_route4_cache_inner_map(&skel.maps.rt4_cache_map, LAN_CACHE);
    put_rt4_cache_value(
        &skel.maps.rt4_cache_map,
        LAN_CACHE,
        client_addr(),
        remote_wan_addr(),
        0,
        false,
        0x0305,
    );
    seed_wan_slots(&skel, 5, LOOPBACK_IFINDEX, false, None);

    let pkt = simple_ipv4_tcp(client_addr(), remote_wan_addr());
    let (ret, out, mark, _forwarded) = run_lan_ingress(&skel, &pkt, &mut lan_ctx());

    assert_eq!(ret, RET_UNSPEC, "slot on the incoming device must pass");
    assert_eq!(out, pkt);
    assert_eq!(mark, normal_mark(FlowMarkAction::Redirect, 5, false));
}

#[test]
fn lan_ingress_lan_cache_zero_ifindex_without_slot_drops() {
    // pick_wan slot-miss with flow_id != 0 → SHOT (the cached flow's slots
    // were never provisioned).
    load_skel!("tc-lan-flow-cache-noslot", skel);
    create_route4_cache_inner_map(&skel.maps.rt4_cache_map, LAN_CACHE);
    put_rt4_cache_value(
        &skel.maps.rt4_cache_map,
        LAN_CACHE,
        client_addr(),
        remote_wan_addr(),
        0,
        false,
        0x0305,
    );
    // rt4_slot_map intentionally left empty for flow 5

    let pkt = simple_ipv4_tcp(client_addr(), remote_wan_addr());
    let (ret, _out, mark, _forwarded) = run_lan_ingress(&skel, &pkt, &mut lan_ctx());

    assert_eq!(ret, RET_SHOT, "non-zero cached flow without slots must drop");
    assert_eq!(mark, normal_mark(FlowMarkAction::Redirect, 5, false));
}

#[test]
fn lan_ingress_lan_cache_zero_ifindex_default_flow_passes() {
    // Legacy pick_wan twin (route4_pick_wan_and_send_by_flow_id) reached via
    // a cache entry with ifindex == 0 and a DEFAULT-flow mark: a flow id 0
    // slot-miss passes (TC_ACT_UNSPEC) — unlike the TC first-packet wrapper
    // which drops the default flow.
    load_skel!("tc-lan-flow-cache-default-pass", skel);
    create_route4_cache_inner_map(&skel.maps.rt4_cache_map, LAN_CACHE);
    put_rt4_cache_value(
        &skel.maps.rt4_cache_map,
        LAN_CACHE,
        client_addr(),
        remote_wan_addr(),
        0,
        false,
        0, // mark_value 0 → resolved flow id 0 (default flow)
    );
    // rt4_slot_map intentionally left empty for flow 0

    let pkt = simple_ipv4_tcp(client_addr(), remote_wan_addr());
    let (ret, out, mark, _forwarded) = run_lan_ingress(&skel, &pkt, &mut lan_ctx());

    assert_eq!(ret, RET_UNSPEC, "legacy pick_wan passes default-flow traffic");
    assert_eq!(out, pkt);
    assert_eq!(
        mark,
        normal_mark(FlowMarkAction::KeepGoing, 0, false),
        "wrapper keeps the zero mark on the search-cache return"
    );
}

#[test]
fn lan_ingress_set_cache_skipped_when_wan_cache_has_entry() {
    // route4_set_cache_in_lan checks the WAN cache first: a stale entry there
    // (inert during the search, no binding) suppresses the LAN cache write
    // even after a fresh redirect.
    load_skel!("tc-lan-flow-setcache-wanexist", skel);
    create_route4_cache_inner_map(&skel.maps.rt4_cache_map, WAN_CACHE);
    create_route4_cache_inner_map(&skel.maps.rt4_cache_map, LAN_CACHE);
    put_rt4_cache_ifindex(
        &skel.maps.rt4_cache_map,
        WAN_CACHE,
        client_addr(),
        remote_wan_addr(),
        TARGET_IFINDEX,
        true,
    );
    // no wan binding → the WAN-cache entry is inert during the search
    seed_flow_rule(&skel, remote_wan_addr(), FLOW_REDIRECT_MARK);
    seed_wan_slots(&skel, 5, TARGET_IFINDEX, false, None);

    let pkt = simple_ipv4_tcp(client_addr(), remote_wan_addr());
    let (ret, _out, _mark, _forwarded) = run_lan_ingress(&skel, &pkt, &mut lan_ctx());

    assert_eq!(ret, RET_REDIRECT);
    assert!(
        lookup_rt4_cache_value(
            &skel.maps.rt4_cache_map,
            LAN_CACHE,
            client_addr(),
            remote_wan_addr()
        )
        .is_none(),
        "a WAN-cache entry must suppress the LAN cache write"
    );
}

// ---------------------------------------------------------------------------
// WAN-cache hit (reply-learned reverse fast path)
// ---------------------------------------------------------------------------

fn seed_wan_cache(skel: &TcLanIngressRouteSkel<'_>) {
    create_route4_cache_inner_map(&skel.maps.rt4_cache_map, WAN_CACHE);
    put_rt4_cache_ifindex(
        &skel.maps.rt4_cache_map,
        WAN_CACHE,
        client_addr(),
        remote_wan_addr(),
        TARGET_IFINDEX,
        true,
    );
    seed_wan_binding(skel);
}

#[test]
fn lan_ingress_wan_cache_hit_rewrites_header_from_remote_ip_mac() {
    load_skel!("tc-lan-flow-wan-cache", skel);
    seed_wan_cache(&skel);

    let next_hop = MacAddr::from_str("02:11:22:33:44:55").unwrap();
    let dev_mac = MacAddr::from_str("02:aa:bb:cc:dd:ee").unwrap();
    insert_ip_mac_v4(&skel.maps.ip_mac_v4, remote_wan_addr(), next_hop, dev_mac, TARGET_IFINDEX);

    let pkt = simple_ipv4_tcp(client_addr(), remote_wan_addr());
    let (ret, out, mark, forwarded) = run_lan_ingress(&skel, &pkt, &mut lan_ctx());

    assert_eq!(ret, RET_REDIRECT);
    // The WAN-cache path stores the full 14-byte ip_mac value: dst mac, dev
    // mac, then the proto field as ethertype.
    assert_eq!(&out[0..6], &next_hop.octets());
    assert_eq!(&out[6..12], &dev_mac.octets());
    assert_eq!(&out[12..14], &[0x08, 0x00]);
    assert_eq!(
        mark,
        normal_mark(FlowMarkAction::KeepGoing, 0, false),
        "WAN-cache hit keeps the original mark value (0)"
    );
    assert_eq!(forwarded, 1, "the WAN-cache branch stamps the cb forwarded flag");
}

#[test]
fn lan_ingress_wan_cache_hit_falls_back_to_gateway_mac() {
    load_skel!("tc-lan-flow-wan-cache-gw", skel);
    seed_wan_cache(&skel);

    let gateway_mac = MacAddr::from_str("02:66:77:88:99:aa").unwrap();
    let dev_mac = MacAddr::from_str("02:aa:bb:cc:dd:ef").unwrap();
    insert_ip_mac_v4(&skel.maps.ip_mac_v4, wan_gateway(), gateway_mac, dev_mac, TARGET_IFINDEX);

    let pkt = simple_ipv4_tcp(client_addr(), remote_wan_addr());
    let (ret, out, _mark, _forwarded) = run_lan_ingress(&skel, &pkt, &mut lan_ctx());

    assert_eq!(ret, RET_REDIRECT);
    assert_eq!(&out[0..6], &gateway_mac.octets(), "must fall back to the wan gateway mac");
    assert_eq!(&out[6..12], &dev_mac.octets());
    assert_eq!(&out[12..14], &[0x08, 0x00]);
}

#[test]
fn lan_ingress_wan_cache_hit_without_any_ip_mac_falls_to_neigh() {
    // has_mac WAN-cache entry with neither the remote nor the gateway in
    // ip_mac_v4 → bpf_redirect_neigh(gateway) fallback, no rewrite.
    load_skel!("tc-lan-flow-wan-cache-neigh", skel);
    seed_wan_cache(&skel);

    let pkt = simple_ipv4_tcp(client_addr(), remote_wan_addr());
    let (ret, out, _mark, _forwarded) = run_lan_ingress(&skel, &pkt, &mut lan_ctx());

    assert_eq!(ret, RET_REDIRECT, "neigh fallback still redirects");
    assert_eq!(out, pkt, "no rewrite happened: the neigh lookup resolves later");
}

#[test]
fn lan_ingress_wan_cache_no_mac_entry_redirects_directly() {
    // route4_search_cache_in_lan !target_has_mac row: a mac-less WAN-cache
    // entry redirects immediately, without touching ip_mac_v4 or the packet.
    load_skel!("tc-lan-flow-wan-cache-nomac", skel);
    create_route4_cache_inner_map(&skel.maps.rt4_cache_map, WAN_CACHE);
    put_rt4_cache_ifindex(
        &skel.maps.rt4_cache_map,
        WAN_CACHE,
        client_addr(),
        remote_wan_addr(),
        TARGET_IFINDEX,
        false, // !has_mac
    );
    seed_wan_binding(&skel);

    let pkt = simple_ipv4_tcp(client_addr(), remote_wan_addr());
    let (ret, out, mark, forwarded) = run_lan_ingress(&skel, &pkt, &mut lan_ctx());

    assert_eq!(ret, RET_REDIRECT, "mac-less WAN-cache entry redirects directly");
    assert_eq!(out, pkt);
    assert_eq!(
        mark,
        normal_mark(FlowMarkAction::KeepGoing, 0, false),
        "WAN-cache hit keeps the original mark value (0)"
    );
    assert_eq!(forwarded, 1, "the WAN-cache branch stamps the cb forwarded flag");
}

#[test]
fn lan_ingress_wan_cache_hit_without_wan_binding_is_inert() {
    // The WAN-cache fast path requires wan_ip_binding[target->ifindex]; a
    // stale cache entry without a binding must not redirect.
    load_skel!("tc-lan-flow-wan-cache-nobind", skel);
    create_route4_cache_inner_map(&skel.maps.rt4_cache_map, WAN_CACHE);
    create_route4_cache_inner_map(&skel.maps.rt4_cache_map, LAN_CACHE);
    put_rt4_cache_ifindex(
        &skel.maps.rt4_cache_map,
        WAN_CACHE,
        client_addr(),
        remote_wan_addr(),
        TARGET_IFINDEX,
        true,
    );

    let pkt = simple_ipv4_tcp(client_addr(), remote_wan_addr());
    let (ret, _out, mark, _forwarded) = run_lan_ingress(&skel, &pkt, &mut lan_ctx());

    assert_eq!(ret, RET_SHOT, "no binding → WAN-cache entry is inert → default drop");
    assert_eq!(mark, normal_mark(FlowMarkAction::KeepGoing, 0, false));
    assert!(
        lookup_rt4_cache_value(
            &skel.maps.rt4_cache_map,
            LAN_CACHE,
            client_addr(),
            remote_wan_addr()
        )
        .is_none()
    );
}

#[test]
fn lan_ingress_wan_cache_wan_pin_and_five_tuple_oversized_packet_falls_back_to_kernel_stack() {
    // Regression test for P1-3 (F-81): verify TC PMTU fallback on WAN_CACHE,
    // 5-tuple WAN_PIN_CACHE, and FiveTuple ECMP (CONN_PIN_CACHE / route4_send_to_target_info).
    use crate::maps::{Route4ConnKey, RouteConnValue, route::cache::WAN_PIN_CACHE};
    use crate::tests::helper::{
        map::{create_route4_conn_inner_map, lookup_inner_map},
        net::{NetNsGuard, VethPair},
    };
    use etherparse::PacketBuilder;

    let ns = NetNsGuard::create("pmtu4c");
    let _enter = ns.enter();

    let veth = VethPair::create("pmtuc4");
    let mtu_set = std::process::Command::new("ip")
        .args(["link", "set", "dev", veth.host(), "mtu", "1492"])
        .output()
        .expect("set veth mtu");
    assert!(mtu_set.status.success());
    let wan_ifindex = veth.host_ifindex();
    let ingress_ifindex = wan_ifindex + 100;
    assert_ne!(ingress_ifindex, wan_ifindex);
    let make_ctx = || TestSkb {
        ifindex: LOOPBACK_IFINDEX,
        ingress_ifindex,
        ..Default::default()
    };

    let build_udp_l3 = |l3_len: usize, sport: u16, dport: u16| {
        let payload = vec![0x5Au8; l3_len - 20 - 8];
        let builder = PacketBuilder::ethernet2([0x02, 0, 0, 0, 0, 2], CLIENT_MAC)
            .ipv4(client_addr().octets(), remote_wan_addr().octets(), 64)
            .udp(sport, dport);
        let mut buf = Vec::with_capacity(builder.size(payload.len()));
        builder.write(&mut buf, &payload).unwrap();
        assert_eq!(buf.len(), 14 + l3_len);
        buf
    };

    // 1) 2-tuple WAN_CACHE hit PMTU fallback.
    load_skel!("tc-lan-pmtu-wancache-v4", skel_wc);
    create_route4_cache_inner_map(&skel_wc.maps.rt4_cache_map, WAN_CACHE);
    put_rt4_cache_ifindex(
        &skel_wc.maps.rt4_cache_map,
        WAN_CACHE,
        client_addr(),
        remote_wan_addr(),
        wan_ifindex,
        false,
    );
    crate::maps::wan::add_wan_ip(
        &skel_wc.maps.wan_ip_binding,
        wan_ifindex,
        IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)),
        Some(IpAddr::V4(wan_gateway())),
        24,
        None,
    );
    let pkt_1500 = build_udp_l3(1500, 50000, 443);
    let (ret, out, _mark, forwarded) = run_lan_ingress(&skel_wc, &pkt_1500, &mut make_ctx());
    assert_eq!(ret, RET_UNSPEC, "WAN_CACHE hit must fall back 1500B IPv4 packet");
    assert_eq!(out, pkt_1500);
    assert_eq!(forwarded, 0);
    let pkt_1492 = build_udp_l3(1492, 50000, 443);
    let (ret, _out, _mark, forwarded) = run_lan_ingress(&skel_wc, &pkt_1492, &mut make_ctx());
    assert_eq!(ret, RET_REDIRECT, "WAN_CACHE hit must redirect 1492B IPv4 packet");
    assert_eq!(forwarded, 1);

    // 2) 5-tuple WAN_PIN_CACHE hit PMTU fallback.
    load_skel!("tc-lan-pmtu-wanpin-v4", skel_wp);
    create_route4_conn_inner_map(&skel_wp.maps.rt4_conn_map);
    crate::maps::wan::add_wan_ip(
        &skel_wp.maps.wan_ip_binding,
        wan_ifindex,
        IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)),
        Some(IpAddr::V4(wan_gateway())),
        24,
        None,
    );
    let pin_key = Route4ConnKey {
        saddr: client_addr().to_bits().to_be(),
        daddr: remote_wan_addr().to_bits().to_be(),
        sport: 51820u16.to_be(),
        dport: 40000u16.to_be(),
        l4_proto: 17,
        _pad: [0; 3],
    };
    let pin_val = RouteConnValue { mark_value: 0, ifindex: wan_ifindex };
    lookup_inner_map(&skel_wp.maps.rt4_conn_map, WAN_PIN_CACHE)
        .update(as_bytes(&pin_key), as_bytes(&pin_val), MapFlags::ANY)
        .unwrap();
    let pin_1500 = build_udp_l3(1500, 51820, 40000);
    let (ret, out, _mark, forwarded) = run_lan_ingress(&skel_wp, &pin_1500, &mut make_ctx());
    assert_eq!(ret, RET_UNSPEC, "WAN_PIN_CACHE hit must fall back 1500B IPv4 packet");
    assert_eq!(out, pin_1500);
    assert_eq!(forwarded, 0);
    let pin_1492 = build_udp_l3(1492, 51820, 40000);
    let (ret, _out, _mark, forwarded) = run_lan_ingress(&skel_wp, &pin_1492, &mut make_ctx());
    assert_eq!(ret, RET_REDIRECT, "WAN_PIN_CACHE hit must redirect 1492B IPv4 packet");
    assert_eq!(forwarded, 1);

    // 3) FiveTuple ECMP (LAN_CACHE with ifindex == 0 -> route4_pick_wan_and_send_by_flow_id).
    load_skel!("tc-lan-pmtu-5tuple-v4", skel_5t);
    create_route4_cache_inner_map(&skel_5t.maps.rt4_cache_map, LAN_CACHE);
    create_route4_conn_inner_map(&skel_5t.maps.rt4_conn_map);
    let flow_id: u32 = 5;
    let five_tuple_mode: u8 = 1;
    skel_5t
        .maps
        .rt_flow_mode_map
        .update(as_bytes(&flow_id), &[five_tuple_mode], MapFlags::ANY)
        .unwrap();
    seed_wan_slots(&skel_5t, flow_id, wan_ifindex, false, None);
    put_rt4_cache_value(
        &skel_5t.maps.rt4_cache_map,
        LAN_CACHE,
        client_addr(),
        remote_wan_addr(),
        0, // FiveTuple flow leaves ifindex=0 in 2-tuple LAN_CACHE
        false,
        FLOW_REDIRECT_MARK,
    );
    let (ret, out, _mark, forwarded) = run_lan_ingress(&skel_5t, &pkt_1500, &mut make_ctx());
    assert_eq!(ret, RET_UNSPEC, "FiveTuple ECMP path must fall back 1500B IPv4 packet");
    assert_eq!(out, pkt_1500);
    assert_eq!(forwarded, 0);
    let (ret, _out, _mark, forwarded) = run_lan_ingress(&skel_5t, &pkt_1492, &mut make_ctx());
    assert_eq!(ret, RET_REDIRECT, "FiveTuple ECMP path must redirect 1492B IPv4 packet");
    assert_eq!(forwarded, 1);
}
