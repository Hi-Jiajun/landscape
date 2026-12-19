//! First-packet (slow-path) matrix of the v6 LAN-ingress worker: scan →
//! neighbour learn → lan_redirect_check (rt6_lan_map rows) → flow verdict /
//! classification → pick_wan → set_cache_in_lan.

use super::*;

// ---------------------------------------------------------------------------
// passthrough / early exits
// ---------------------------------------------------------------------------

#[test]
fn lan6_ingress_arp_frame_passes_untouched() {
    load_skel!("tc-lan6-arp", skel);
    let mut ctx = lan_ctx();

    let pkt = arp_frame();
    let (ret, out, mark, _forwarded) = run_lan6_ingress(&skel, &pkt, &mut ctx);

    assert_eq!(ret, RET_OK, "non-IP frames must pass to the stack");
    assert_eq!(out, pkt);
    assert_eq!(mark, 0);
    assert!(
        lookup_ip_mac_v6(&skel.maps.ip_mac_v6, local_addr()).is_none(),
        "nothing may be learned from a non-IP frame"
    );
}

#[test]
fn lan6_ingress_ipv4_frame_hands_to_stack() {
    // route6_read_context_from_scan non-v6 row: an IPv4 frame passes the scan
    // and is rejected by the l3_protocol check.
    load_skel!("tc-lan6-v4frame", skel);
    let pkt = simple_ipv4_tcp(
        Ipv4Addr::from_str("192.168.1.10").unwrap(),
        Ipv4Addr::from_str("10.0.0.20").unwrap(),
    );
    let (ret, out, mark, _forwarded) = run_lan6_ingress(&skel, &pkt, &mut lan_ctx());

    assert_eq!(ret, RET_OK, "v4 frame must pass the v6 worker");
    assert_eq!(out, pkt);
    assert_eq!(mark, 0);
}

#[test]
fn lan6_ingress_multicast_dst_hands_to_stack() {
    // is_broadcast_ip6 row 1: ff00::/8 multicast.
    load_skel!("tc-lan6-mcast", skel);
    create_route6_cache_inner_map(&skel.maps.rt6_cache_map, LAN_CACHE);
    let pkt = simple_ipv6_tcp_syn(local_addr(), Ipv6Addr::from_str("ff02::1").unwrap());
    let (ret, out, mark, _forwarded) = run_lan6_ingress(&skel, &pkt, &mut lan_ctx());

    assert_eq!(ret, RET_UNSPEC, "multicast must hand to the stack (UNSPEC)");
    assert_eq!(out, pkt);
    assert_eq!(mark, 0);
    assert!(lookup_ip_mac_v6(&skel.maps.ip_mac_v6, local_addr()).is_none());
}

#[test]
fn lan6_ingress_link_local_dst_hands_to_stack() {
    // is_broadcast_ip6 row 2 (v6-specific): fe80::/10 link-local targets are
    // never routed by the worker.
    load_skel!("tc-lan6-linklocal", skel);
    create_route6_cache_inner_map(&skel.maps.rt6_cache_map, LAN_CACHE);
    let pkt = simple_ipv6_tcp_syn(local_addr(), Ipv6Addr::from_str("fe80::1").unwrap());
    let (ret, out, mark, _forwarded) = run_lan6_ingress(&skel, &pkt, &mut lan_ctx());

    assert_eq!(ret, RET_UNSPEC, "link-local must hand to the stack (UNSPEC)");
    assert_eq!(out, pkt);
    assert_eq!(mark, 0);
    assert!(lookup_ip_mac_v6(&skel.maps.ip_mac_v6, local_addr()).is_none());
}

#[test]
fn lan6_ingress_fe_non_link_local_dst_routes_normally() {
    // is_broadcast_ip6 mask boundary (v6-specific): the link-local check is
    // `(second_byte & 0xc0) == 0x80`, so fec0::/10 ("site-local", fe but not
    // fe80..febf) is NOT intercepted and routes normally.
    load_skel!("tc-lan6-fe-site", skel);
    create_route6_cache_inner_map(&skel.maps.rt6_cache_map, LAN_CACHE);
    let pkt = simple_ipv6_tcp_syn(local_addr(), Ipv6Addr::from_str("fec0::1").unwrap());
    let (ret, _out, mark, _forwarded) = run_lan6_ingress(&skel, &pkt, &mut lan_ctx());

    assert_eq!(ret, RET_SHOT, "fec0:: is not link-local → falls into routing (default drop)");
    assert_eq!(mark, normal_mark(FlowMarkAction::KeepGoing, 0, false));
}

#[test]
fn lan6_ingress_runt_ipv6_frame_passes_to_stack() {
    // read_context truncation row (v6): the rodata l3 offset overruns the L3
    // header read → SHOT, mapped to "pass" (PROG_TEST_RUN rejects short
    // frames).
    load_skel!("tc-lan6-runt", skel, 15);
    let mut pkt = vec![0xff_u8; 14 + 40]; // eth + full-size "ip6" payload
    pkt[12] = 0x86;
    pkt[13] = 0xdd;

    let (ret, out, mark, _forwarded) = run_lan6_ingress(&skel, &pkt, &mut lan_ctx());

    assert_eq!(ret, RET_OK, "truncated ip6 header must pass, not drop");
    assert_eq!(out, pkt);
    assert_eq!(mark, 0);
}

#[test]
fn lan6_ingress_ext_header_packet_routes_normally() {
    // The route path reads saddr/daddr at fixed offsets in the ip6 header and
    // never walks extension headers: a hop-by-hop header between the ip6 and
    // TCP headers must not change the routing decision.
    load_skel!("tc-lan6-exthdr", skel);
    create_route6_cache_inner_map(&skel.maps.rt6_cache_map, LAN_CACHE);
    seed_flow_rule_under(&skel, 0, remote_addr(), FLOW_REDIRECT_MARK);
    seed_wan_slots(&skel, 5, TARGET_IFINDEX, false, None);

    let pkt = ipv6_tcp_with_hop_by_hop(local_addr(), remote_addr());
    assert_eq!(pkt[20], 0, "builder sanity: ip6 next_header == hop-by-hop");
    let (ret, _out, mark, _forwarded) = run_lan6_ingress(&skel, &pkt, &mut lan_ctx());

    assert_eq!(ret, RET_REDIRECT, "extension headers must not affect routing");
    assert_eq!(mark, normal_mark(FlowMarkAction::Redirect, 5, false));
}

/// Hand-built IPv6 + hop-by-hop + TCP frame (the etherparse builder cannot
/// emit extension headers). next_header 0 (hop-by-hop, 8 bytes), then TCP.
fn ipv6_tcp_with_hop_by_hop(src: Ipv6Addr, dst: Ipv6Addr) -> Vec<u8> {
    let mut pkt = Vec::new();
    pkt.extend_from_slice(&CLIENT_MAC); // eth dst
    pkt.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x02]); // eth src
    pkt.extend_from_slice(&[0x86, 0xdd]);
    pkt.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]); // ver/tc/flow
    pkt.extend_from_slice(&32_u16.to_be_bytes()); // payload_len = 8 hbh + 20 tcp + 4 payload
    pkt.push(0); // next_header = hop-by-hop
    pkt.push(64); // hop limit
    pkt.extend_from_slice(&src.octets());
    pkt.extend_from_slice(&dst.octets());
    pkt.extend_from_slice(&[6, 0, 0, 0, 0, 0, 0, 0]); // hbh: next=TCP, hdr_ext_len=0
    // TCP header (20 bytes) + 4-byte payload
    pkt.extend_from_slice(&12345_u16.to_be_bytes());
    pkt.extend_from_slice(&443_u16.to_be_bytes());
    pkt.extend_from_slice(&[0, 0, 0, 1]); // seq
    pkt.extend_from_slice(&[0, 0, 0, 1]); // ack
    pkt.extend_from_slice(&[0x50, 0x18]); // data offset 5, PSH|ACK
    pkt.extend_from_slice(&4096_u16.to_be_bytes());
    pkt.extend_from_slice(&[0, 0, 0, 0]); // csum + urg
    pkt.extend_from_slice(&[0x11, 0x22, 0x33, 0x44]);
    pkt
}

// ---------------------------------------------------------------------------
// flow verdict + pick_wan + cache write (the "first request" path)
// ---------------------------------------------------------------------------

#[test]
fn lan6_ingress_default_flow_without_slot_target_drops() {
    load_skel!("tc-lan6-default-drop", skel);
    create_route6_cache_inner_map(&skel.maps.rt6_cache_map, LAN_CACHE);

    let pkt = simple_ipv6_tcp_syn(local_addr(), remote_addr());
    let (ret, _out, mark, _forwarded) = run_lan6_ingress(&skel, &pkt, &mut lan_ctx());

    assert_eq!(ret, RET_SHOT, "default flow without slot target must drop");
    assert_eq!(
        mark,
        normal_mark(FlowMarkAction::KeepGoing, 0, false),
        "mark stays a Normal-layout zero mark"
    );
    assert!(
        lookup_ip_mac_v6(&skel.maps.ip_mac_v6, local_addr()).is_some(),
        "neighbour learning happens before the verdict/lookup"
    );
    assert!(
        lookup_rt6_cache_value(&skel.maps.rt6_cache_map, LAN_CACHE, local_addr(), remote_addr())
            .is_none()
    );
}

#[test]
fn lan6_ingress_flow_redirect_populates_lan_cache() {
    load_skel!("tc-lan6-flow-redirect", skel);
    create_route6_cache_inner_map(&skel.maps.rt6_cache_map, LAN_CACHE);
    seed_flow_rule_under(&skel, 0, remote_addr(), FLOW_REDIRECT_MARK);
    seed_wan_slots(&skel, 5, TARGET_IFINDEX, false, None);

    let pkt = simple_ipv6_tcp_syn(local_addr(), remote_addr());
    let (ret, out, mark, forwarded) = run_lan6_ingress(&skel, &pkt, &mut lan_ctx());

    assert_eq!(ret, RET_REDIRECT);
    assert_eq!(out, pkt, "no mac rewrite expected for a mac-less slot target");
    assert_eq!(mark, normal_mark(FlowMarkAction::Redirect, 5, false), "mark = rule flow mark");
    assert_eq!(forwarded, 1, "pick_wan must set the forwarded cb flag");

    let cache =
        lookup_rt6_cache_value(&skel.maps.rt6_cache_map, LAN_CACHE, local_addr(), remote_addr())
            .expect("LAN cache entry must be written after redirect");
    assert_eq!(cache.mark_value, FLOW_REDIRECT_MARK);
    assert_eq!(cache.ifindex, TARGET_IFINDEX);

    let (mac, _dev, ifindex) =
        lookup_ip_mac_v6(&skel.maps.ip_mac_v6, local_addr()).expect("sender must be learned");
    assert_eq!(mac, CLIENT_MAC);
    assert_eq!(ifindex, WAN_IFINDEX, "learned ifindex must be the ingress ifindex");
}

#[test]
fn lan6_ingress_flow_drop_shots_with_untouched_mark() {
    load_skel!("tc-lan6-flow-drop", skel);
    create_route6_cache_inner_map(&skel.maps.rt6_cache_map, LAN_CACHE);
    seed_flow_rule_under(&skel, 0, remote_addr(), FLOW_DROP_MARK);

    let pkt = simple_ipv6_tcp_syn(local_addr(), remote_addr());
    let (ret, _out, mark, _forwarded) = run_lan6_ingress(&skel, &pkt, &mut lan_ctx());

    assert_eq!(ret, RET_SHOT, "FLOW_DROP rule must drop");
    assert_eq!(mark, 0, "drop returns before the mark-source write");
    assert!(lookup_ip_mac_v6(&skel.maps.ip_mac_v6, local_addr()).is_some());
    assert!(
        lookup_rt6_cache_value(&skel.maps.rt6_cache_map, LAN_CACHE, local_addr(), remote_addr())
            .is_none()
    );
}

#[test]
fn lan6_ingress_flow_direct_resets_flow_id_to_default() {
    // Rule matched under the *incoming* flow id (5 via ctx.mark); FLOW_DIRECT
    // resets the id so pick_wan resolves through flow 0's slots.
    load_skel!("tc-lan6-flow-direct", skel);
    create_route6_cache_inner_map(&skel.maps.rt6_cache_map, LAN_CACHE);
    let rules = vec![IpMarkInfo {
        mark: FlowMark::from(FLOW_DIRECT_MARK as u16),
        cidr: IpConfig { ip: IpAddr::V6(remote_addr()), prefix: 128 },
        priority: 100,
    }];
    create_inner_flow_match_map_v6(&skel.maps.flow6_ip_map, 5, &rules).unwrap();
    seed_wan_slots(&skel, 0, TARGET_IFINDEX, false, None);

    let pkt = simple_ipv6_tcp_syn(local_addr(), remote_addr());
    let mut ctx = TestSkb {
        ifindex: LOOPBACK_IFINDEX,
        ingress_ifindex: WAN_IFINDEX,
        mark: 5,
        ..Default::default()
    };
    let (ret, _out, mark, _forwarded) = run_lan6_ingress(&skel, &pkt, &mut ctx);

    assert_eq!(ret, RET_REDIRECT);
    assert_eq!(mark, normal_mark(FlowMarkAction::Direct, 0, false), "DIRECT mark with reset id");

    let cache =
        lookup_rt6_cache_value(&skel.maps.rt6_cache_map, LAN_CACHE, local_addr(), remote_addr())
            .expect("LAN cache entry must be written");
    assert_eq!(cache.mark_value, FLOW_DIRECT_MARK, "cached mark must carry the reset id 0");
    assert_eq!(cache.ifindex, TARGET_IFINDEX);
}

#[test]
fn lan6_ingress_docker_slot_pushes_vlan_and_redirects() {
    load_skel!("tc-lan6-flow-docker", skel);
    create_route6_cache_inner_map(&skel.maps.rt6_cache_map, LAN_CACHE);
    seed_flow_rule_under(&skel, 0, remote_addr(), FLOW_REDIRECT_MARK);
    seed_wan_slots(&skel, 5, TARGET_IFINDEX, true, None);

    let pkt = simple_ipv6_tcp_syn(local_addr(), remote_addr());
    let (ret, out, _mark, forwarded) = run_lan6_ingress(&skel, &pkt, &mut lan_ctx());

    assert_eq!(ret, RET_REDIRECT);
    assert_eq!(out, pkt, "vlan push only sets the hwaccel tag under test_run");
    assert_eq!(forwarded, 0, "docker branch returns before the forwarded cb flag");

    let cache =
        lookup_rt6_cache_value(&skel.maps.rt6_cache_map, LAN_CACHE, local_addr(), remote_addr())
            .expect("LAN cache entry must be written after the docker redirect");
    assert_eq!(cache.mark_value, FLOW_REDIRECT_MARK);
    assert_eq!(cache.ifindex, TARGET_IFINDEX);
}

#[test]
fn lan6_ingress_flow_slot_with_mac_rewrites_header() {
    // Shared pick_wan has_mac branch: store_mac_v6 writes the 86dd ethertype.
    load_skel!("tc-lan6-flow-slot-mac", skel);
    create_route6_cache_inner_map(&skel.maps.rt6_cache_map, LAN_CACHE);
    seed_flow_rule_under(&skel, 0, remote_addr(), FLOW_REDIRECT_MARK);
    let target_mac = MacAddr::from_str("02:22:33:44:55:66").unwrap();
    seed_wan_slots(&skel, 5, TARGET_IFINDEX, false, Some(target_mac));
    let gw_mac = MacAddr::from_str("02:55:66:77:88:99").unwrap();
    let gw_dev = MacAddr::from_str("02:aa:bb:cc:dd:f0").unwrap();
    insert_ip_mac_v6(&skel.maps.ip_mac_v6, gateway_addr(), gw_mac, gw_dev, TARGET_IFINDEX);

    let pkt = simple_ipv6_tcp_syn(local_addr(), remote_addr());
    let (ret, out, mark, forwarded) = run_lan6_ingress(&skel, &pkt, &mut lan_ctx());

    assert_eq!(ret, RET_REDIRECT);
    assert_eq!(&out[0..6], &gw_mac.octets());
    assert_eq!(&out[6..12], &target_mac.octets());
    assert_eq!(&out[12..14], &[0x86, 0xdd], "store_mac_v6 stamps the v6 ethertype");
    assert_eq!(mark, normal_mark(FlowMarkAction::Redirect, 5, false));
    assert_eq!(forwarded, 1);
}

#[test]
fn lan6_ingress_flow_slot_on_ingress_iface_sets_cb_and_redirects() {
    // First-packet pick_wan row: a slot target on the ingress device itself
    // skips the rewrite block but the forwarded cb flag and the plain
    // redirect still happen.
    load_skel!("tc-lan6-sameif-slot", skel);
    create_route6_cache_inner_map(&skel.maps.rt6_cache_map, LAN_CACHE);
    seed_flow_rule_under(&skel, 0, remote_addr(), FLOW_REDIRECT_MARK);
    seed_wan_slots(&skel, 5, WAN_IFINDEX, false, None); // == ingress_ifindex

    let pkt = simple_ipv6_tcp_syn(local_addr(), remote_addr());
    let (ret, out, mark, forwarded) = run_lan6_ingress(&skel, &pkt, &mut lan_ctx());

    assert_eq!(ret, RET_REDIRECT, "same-ingress slot must still redirect");
    assert_eq!(out, pkt, "no rewrite expected for a mac-less slot target");
    assert_eq!(mark, normal_mark(FlowMarkAction::Redirect, 5, false));
    assert_eq!(forwarded, 1, "the cb flag is stamped outside the rewrite block");

    let cache =
        lookup_rt6_cache_value(&skel.maps.rt6_cache_map, LAN_CACHE, local_addr(), remote_addr())
            .expect("LAN cache entry must be written");
    assert_eq!(cache.ifindex, WAN_IFINDEX);
}

#[test]
fn lan6_ingress_flow_slot_with_mac_gateway_miss_falls_to_neigh() {
    // First-packet pick_wan row: has_mac slot whose gate address has no
    // ip_mac_v6 entry → cb flag stamped, packet leaves via
    // bpf_redirect_neigh(gate) without a rewrite.
    load_skel!("tc-lan6-flow-gwmiss", skel);
    create_route6_cache_inner_map(&skel.maps.rt6_cache_map, LAN_CACHE);
    seed_flow_rule_under(&skel, 0, remote_addr(), FLOW_REDIRECT_MARK);
    let target_mac = MacAddr::from_str("02:22:33:44:55:66").unwrap();
    seed_wan_slots(&skel, 5, TARGET_IFINDEX, false, Some(target_mac));
    // no ip_mac_v6 entry for the slot gate address

    let pkt = simple_ipv6_tcp_syn(local_addr(), remote_addr());
    let (ret, out, mark, forwarded) = run_lan6_ingress(&skel, &pkt, &mut lan_ctx());

    assert_eq!(ret, RET_REDIRECT, "neigh fallback still redirects");
    assert_eq!(out, pkt, "no rewrite happened");
    assert_eq!(mark, normal_mark(FlowMarkAction::Redirect, 5, false));
    assert_eq!(forwarded, 1, "the cb flag is stamped before the neigh fallback");

    let cache =
        lookup_rt6_cache_value(&skel.maps.rt6_cache_map, LAN_CACHE, local_addr(), remote_addr())
            .expect("LAN cache entry must be written after the redirect");
    assert_eq!(cache.ifindex, TARGET_IFINDEX);
    assert_eq!(cache.has_mac, 1, "cache mirrors the slot's has_mac even on the neigh path");
}

// ---------------------------------------------------------------------------
// flow classification (match_flow_id_v6) + DNS rules
// ---------------------------------------------------------------------------

// The MAC-mode seeder is shared with the v4 tests (crate::tests::helper::map::
// seed_flow_match_mac); the v6 IP-mode key below has no v4-style union-tail
// leak (COPY_ADDR_FROM overwrites the full 16 address bytes).

/// v6 IP-mode key: unlike the v4 twin, `match_flow_id_v6` overwrites the full
/// 16 address bytes (COPY_ADDR_FROM), so there is no mac[4..6] union leak —
/// plain ipv6 entries match.
#[allow(clippy::field_reassign_with_default)]
fn seed_flow_match_ip(skel: &TcLanIngressRouteSkel<'_>, addr: Ipv6Addr, flow_id: u32) {
    let mut key = FlowMatchKey::default();
    key.prefixlen = 160; // FLOW_IP_IPV6_MATCH_LEN
    key.l3_protocol = 1; // LANDSCAPE_IPV6_TYPE
    key.is_match_ip = 1; // FLOW_ENTRY_MODE_IP
    key.set_src_ipv6(addr);
    skel.maps
        .flow_match_map
        .update(as_bytes(&key), as_bytes(&flow_id), MapFlags::ANY)
        .expect("insert flow_match ip entry");
}

#[test]
fn lan6_ingress_flow_match_by_src_mac_selects_flow() {
    load_skel!("tc-lan6-class-mac", skel);
    create_route6_cache_inner_map(&skel.maps.rt6_cache_map, LAN_CACHE);
    seed_flow_match_mac(&skel.maps.flow_match_map, CLIENT_MAC, 5);
    seed_flow_rule_under(&skel, 5, remote_addr(), FLOW_REDIRECT_MARK);
    seed_wan_slots(&skel, 5, TARGET_IFINDEX, false, None);

    let pkt = simple_ipv6_tcp_syn(local_addr(), remote_addr());
    let (ret, _out, mark, _forwarded) = run_lan6_ingress(&skel, &pkt, &mut lan_ctx());

    assert_eq!(ret, RET_REDIRECT, "mac-classified flow 5 must drive the redirect");
    assert_eq!(mark, normal_mark(FlowMarkAction::Redirect, 5, false));
}

#[test]
fn lan6_ingress_flow_match_by_src_ip_selects_flow() {
    load_skel!("tc-lan6-class-ip", skel);
    create_route6_cache_inner_map(&skel.maps.rt6_cache_map, LAN_CACHE);
    seed_flow_match_ip(&skel, local_addr(), 5);
    seed_flow_rule_under(&skel, 5, remote_addr(), FLOW_REDIRECT_MARK);
    seed_wan_slots(&skel, 5, TARGET_IFINDEX, false, None);

    let pkt = simple_ipv6_tcp_syn(local_addr(), remote_addr());
    let (ret, _out, mark, _forwarded) = run_lan6_ingress(&skel, &pkt, &mut lan_ctx());

    assert_eq!(ret, RET_REDIRECT, "ip-classified flow 5 must drive the redirect");
    assert_eq!(mark, normal_mark(FlowMarkAction::Redirect, 5, false));
}

#[test]
fn lan6_ingress_flow_match_ip_entry_overrides_mac_entry() {
    load_skel!("tc-lan6-class-override", skel);
    create_route6_cache_inner_map(&skel.maps.rt6_cache_map, LAN_CACHE);
    seed_flow_match_mac(&skel.maps.flow_match_map, CLIENT_MAC, 5);
    seed_flow_match_ip(&skel, local_addr(), 7);
    seed_flow_rule_under(&skel, 5, remote_addr(), FLOW_REDIRECT_MARK);
    seed_wan_slots(&skel, 5, TARGET_IFINDEX, false, None);

    let pkt = simple_ipv6_tcp_syn(local_addr(), remote_addr());
    let (ret, _out, mark, _forwarded) = run_lan6_ingress(&skel, &pkt, &mut lan_ctx());

    assert_eq!(ret, RET_SHOT, "resolved flow 7 has no slots → drop");
    // verdict rewrites the flow id into the mark for KEEP_GOING (C-side
    // replace_flow_id); the config FlowMark encoder deliberately does not
    // express this (normalization), so the runtime value is asserted directly.
    assert_eq!(mark, 7, "mark must carry the ip-resolved flow id 7");
}

#[test]
fn lan6_ingress_dns_rule_redirects_when_no_ip_rule() {
    load_skel!("tc-lan6-dns-only", skel);
    create_route6_cache_inner_map(&skel.maps.rt6_cache_map, LAN_CACHE);
    create_flow_dns_inner_map_v6(
        &skel.maps.flow6_dns_map,
        0,
        &[FlowMarkInfo {
            ip: IpAddr::V6(remote_addr()),
            mark: FLOW_REDIRECT_MARK,
            priority: 100,
        }],
    );
    seed_wan_slots(&skel, 5, TARGET_IFINDEX, false, None);

    let pkt = simple_ipv6_tcp_syn(local_addr(), remote_addr());
    let (ret, _out, mark, _forwarded) = run_lan6_ingress(&skel, &pkt, &mut lan_ctx());

    assert_eq!(ret, RET_REDIRECT, "dns-only rule must drive the redirect");
    assert_eq!(mark, normal_mark(FlowMarkAction::Redirect, 5, false));
    let cache =
        lookup_rt6_cache_value(&skel.maps.rt6_cache_map, LAN_CACHE, local_addr(), remote_addr())
            .expect("dns redirect must populate the lan cache");
    assert_eq!(cache.mark_value, FLOW_REDIRECT_MARK);
}

#[test]
fn lan6_ingress_dns_rule_lower_or_equal_priority_wins() {
    load_skel!("tc-lan6-dns-wins", skel);
    create_route6_cache_inner_map(&skel.maps.rt6_cache_map, LAN_CACHE);
    seed_flow_rule_under(&skel, 0, remote_addr(), FLOW_REDIRECT_MARK);
    create_flow_dns_inner_map_v6(
        &skel.maps.flow6_dns_map,
        0,
        &[FlowMarkInfo {
            ip: IpAddr::V6(remote_addr()),
            mark: FLOW_DROP_MARK,
            priority: 100, // equal → dns wins (`dns.priority <= priority`)
        }],
    );

    let pkt = simple_ipv6_tcp_syn(local_addr(), remote_addr());
    let (ret, _out, mark, _forwarded) = run_lan6_ingress(&skel, &pkt, &mut lan_ctx());

    assert_eq!(ret, RET_SHOT, "dns rule with equal priority must win");
    assert_eq!(mark, 0, "drop returns before the mark-source write");
}

#[test]
fn lan6_ingress_dns_rule_higher_priority_loses_to_ip_rule() {
    load_skel!("tc-lan6-dns-loses", skel);
    create_route6_cache_inner_map(&skel.maps.rt6_cache_map, LAN_CACHE);
    seed_flow_rule_under(&skel, 0, remote_addr(), FLOW_REDIRECT_MARK);
    create_flow_dns_inner_map_v6(
        &skel.maps.flow6_dns_map,
        0,
        &[FlowMarkInfo {
            ip: IpAddr::V6(remote_addr()),
            mark: FLOW_DROP_MARK,
            priority: 200, // higher → ip rule wins
        }],
    );
    seed_wan_slots(&skel, 5, TARGET_IFINDEX, false, None);

    let pkt = simple_ipv6_tcp_syn(local_addr(), remote_addr());
    let (ret, _out, mark, _forwarded) = run_lan6_ingress(&skel, &pkt, &mut lan_ctx());

    assert_eq!(ret, RET_REDIRECT, "lower-priority dns rule must not override");
    assert_eq!(mark, normal_mark(FlowMarkAction::Redirect, 5, false));
}

#[test]
fn lan6_ingress_flow_redirect_marks_xdp_redirect_able() {
    // route6_set_cache_in_lan insert row (TRUE row of the xdp flag).
    load_skel!("tc-lan6-xdp-able", skel);
    create_route6_cache_inner_map(&skel.maps.rt6_cache_map, LAN_CACHE);
    seed_flow_rule_under(&skel, 0, remote_addr(), FLOW_REDIRECT_MARK);
    seed_wan_slots(&skel, 5, TARGET_IFINDEX, false, None);
    let able: u32 = 1;
    skel.maps
        .xdp_redirect_able
        .update(as_bytes(&TARGET_IFINDEX), as_bytes(&able), MapFlags::ANY)
        .expect("seed xdp_redirect_able[target]");

    let pkt = simple_ipv6_tcp_syn(local_addr(), remote_addr());
    let (ret, _out, _mark, _forwarded) = run_lan6_ingress(&skel, &pkt, &mut lan_ctx());

    assert_eq!(ret, RET_REDIRECT);
    let cache =
        lookup_rt6_cache_value(&skel.maps.rt6_cache_map, LAN_CACHE, local_addr(), remote_addr())
            .expect("LAN cache entry must be written");
    assert_eq!(cache.xdp_redirect_able, 1, "xdp-able target must flag the cache entry");
}

#[test]
fn lan6_ingress_flow_redirect_zero_flag_stays_disabled() {
    // FALSE sub-row of route6_set_cache_in_lan: a present-but-zero
    // xdp_redirect_able entry must not enable the flag
    // (predicate: `able != NULL && *able != 0`).
    load_skel!("tc-lan6-xdp-disable", skel);
    create_route6_cache_inner_map(&skel.maps.rt6_cache_map, LAN_CACHE);
    seed_flow_rule_under(&skel, 0, remote_addr(), FLOW_REDIRECT_MARK);
    seed_wan_slots(&skel, 5, TARGET_IFINDEX, false, None);
    let disabled: u32 = 0;
    skel.maps
        .xdp_redirect_able
        .update(as_bytes(&TARGET_IFINDEX), as_bytes(&disabled), MapFlags::ANY)
        .expect("seed xdp_redirect_able[target] = 0");

    let pkt = simple_ipv6_tcp_syn(local_addr(), remote_addr());
    let (ret, _out, _mark, _forwarded) = run_lan6_ingress(&skel, &pkt, &mut lan_ctx());

    assert_eq!(ret, RET_REDIRECT);
    let cache =
        lookup_rt6_cache_value(&skel.maps.rt6_cache_map, LAN_CACHE, local_addr(), remote_addr())
            .expect("LAN cache entry must be written");
    assert_eq!(cache.xdp_redirect_able, 0, "present-but-zero entry must stay disabled");
}

// ---------------------------------------------------------------------------
// rt6_lan_map (lan_redirect_check_in_lan) rows
// ---------------------------------------------------------------------------

#[test]
fn lan6_ingress_lan_map_own_addr_hands_to_stack() {
    load_skel!("tc-lan6-own-addr", skel);
    create_route6_cache_inner_map(&skel.maps.rt6_cache_map, LAN_CACHE);
    insert_route6_lan_entry(
        &skel.maps.rt6_lan_map,
        128,
        remote_addr(),
        remote_addr(),
        LAN_ROUTE_TYPE,
        TARGET_IFINDEX,
        false,
        [0; 6],
    );

    let pkt = simple_ipv6_tcp_syn(local_addr(), remote_addr());
    let (ret, _out, mark, _forwarded) = run_lan6_ingress(&skel, &pkt, &mut lan_ctx());

    assert_eq!(ret, RET_UNSPEC, "LAN-typed entry for the target address itself");
    assert_eq!(mark, 0, "lan_redirect short return leaves the mark untouched");
    assert!(
        lookup_rt6_cache_value(&skel.maps.rt6_cache_map, LAN_CACHE, local_addr(), remote_addr())
            .is_none(),
        "no cache write before pick_wan"
    );
}

#[test]
fn lan6_ingress_lan_map_wan_typed_own_addr_hands_to_stack() {
    // F2 WAN row: addr == daddr → UNSPEC straight away.
    load_skel!("tc-lan6-wan-own", skel);
    create_route6_cache_inner_map(&skel.maps.rt6_cache_map, LAN_CACHE);
    insert_route6_lan_entry(
        &skel.maps.rt6_lan_map,
        128,
        remote_addr(),
        remote_addr(),
        WAN_ROUTE_TYPE,
        TARGET_IFINDEX,
        false,
        [0; 6],
    );

    let pkt = simple_ipv6_tcp_syn(local_addr(), remote_addr());
    let (ret, out, mark, _forwarded) = run_lan6_ingress(&skel, &pkt, &mut lan_ctx());

    assert_eq!(ret, RET_UNSPEC);
    assert_eq!(out, pkt);
    assert_eq!(mark, 0);
}

#[test]
fn lan6_ingress_lan_map_wan_typed_other_falls_to_verdict_drop() {
    load_skel!("tc-lan6-wan-other", skel);
    create_route6_cache_inner_map(&skel.maps.rt6_cache_map, LAN_CACHE);
    insert_route6_lan_entry(
        &skel.maps.rt6_lan_map,
        128,
        remote_addr(),
        Ipv6Addr::from_str("fd00::99").unwrap(), // addr != daddr
        WAN_ROUTE_TYPE,
        TARGET_IFINDEX,
        false,
        [0; 6],
    );

    let pkt = simple_ipv6_tcp_syn(local_addr(), remote_addr());
    let (ret, _out, mark, _forwarded) = run_lan6_ingress(&skel, &pkt, &mut lan_ctx());

    assert_eq!(ret, RET_SHOT, "fall-through reaches the default-flow drop");
    assert_eq!(
        mark,
        normal_mark(FlowMarkAction::KeepGoing, 0, false),
        "verdict path keeps the zero mark"
    );
}

#[test]
fn lan6_ingress_lan_map_other_iface_without_mac_redirects_before_verdict() {
    load_skel!("tc-lan6-lan-nomac", skel);
    create_route6_cache_inner_map(&skel.maps.rt6_cache_map, LAN_CACHE);
    insert_route6_lan_entry(
        &skel.maps.rt6_lan_map,
        128,
        remote_addr(),
        Ipv6Addr::from_str("fd00::99").unwrap(),
        LAN_ROUTE_TYPE,
        TARGET_IFINDEX,
        false,
        [0; 6],
    );

    let pkt = simple_ipv6_tcp_syn(local_addr(), remote_addr());
    let (ret, _out, mark, forwarded) = run_lan6_ingress(&skel, &pkt, &mut lan_ctx());

    assert_eq!(ret, RET_REDIRECT, "mac-less LAN entry on another iface plain-redirects");
    assert_eq!(mark, 0, "lan_redirect return path must not touch the mark");
    assert_eq!(forwarded, 0);
}

#[test]
fn lan6_ingress_lan_map_has_mac_without_ip_mac_falls_to_neigh() {
    load_skel!("tc-lan6-lan-macmiss", skel);
    insert_route6_lan_entry(
        &skel.maps.rt6_lan_map,
        128,
        remote_addr(),
        Ipv6Addr::from_str("fd00::99").unwrap(),
        LAN_ROUTE_TYPE,
        TARGET_IFINDEX,
        true,
        [0x02, 0xee, 0xdd, 0xcc, 0xbb, 0xaa],
    );

    let pkt = simple_ipv6_tcp_syn(local_addr(), remote_addr());
    let (ret, out, _mark, _forwarded) = run_lan6_ingress(&skel, &pkt, &mut lan_ctx());

    assert_eq!(ret, RET_REDIRECT, "neigh fallback still redirects");
    assert_eq!(out, pkt, "no rewrite happened");
}

#[test]
fn lan6_ingress_lan_map_hairpin_rewrites_with_ip_mac() {
    // F2 same-iface branch compares skb->ingress_ifindex (6 here).
    load_skel!("tc-lan6-hairpin", skel);
    insert_route6_lan_entry(
        &skel.maps.rt6_lan_map,
        128,
        remote_addr(),
        Ipv6Addr::from_str("fd00::99").unwrap(),
        LAN_ROUTE_TYPE,
        WAN_IFINDEX, // == ingress_ifindex under test_run
        true,
        [0x02, 0xee, 0xdd, 0xcc, 0xbb, 0xaa],
    );
    let host_mac = MacAddr::from_str("02:11:22:33:44:55").unwrap();
    let dev_mac = MacAddr::from_str("02:aa:bb:cc:dd:ee").unwrap();
    insert_ip_mac_v6(&skel.maps.ip_mac_v6, remote_addr(), host_mac, dev_mac, WAN_IFINDEX);

    let pkt = simple_ipv6_tcp_syn(local_addr(), remote_addr());
    let (ret, out, _mark, _forwarded) = run_lan6_ingress(&skel, &pkt, &mut lan_ctx());

    assert_eq!(ret, RET_REDIRECT, "same-ingress-iface entry with a known host mac");
    assert_eq!(&out[0..6], &host_mac.octets());
    assert_eq!(&out[6..12], &dev_mac.octets());
    assert_eq!(&out[12..14], &[0x86, 0xdd]);
}

#[test]
fn lan6_ingress_lan_map_hairpin_without_ip_mac_is_unspec() {
    load_skel!("tc-lan6-hairpin-miss", skel);
    insert_route6_lan_entry(
        &skel.maps.rt6_lan_map,
        128,
        remote_addr(),
        Ipv6Addr::from_str("fd00::99").unwrap(),
        LAN_ROUTE_TYPE,
        WAN_IFINDEX,
        true,
        [0x02, 0xee, 0xdd, 0xcc, 0xbb, 0xaa],
    );

    let pkt = simple_ipv6_tcp_syn(local_addr(), remote_addr());
    let (ret, out, _mark, _forwarded) = run_lan6_ingress(&skel, &pkt, &mut lan_ctx());

    assert_eq!(ret, RET_UNSPEC, "no ip_mac entry → no rewrite → hand to stack");
    assert_eq!(out, pkt, "packet must stay untouched");
}

#[test]
fn lan6_ingress_lan_map_hairpin_zero_addr_is_unspec() {
    // F2 same-iface condition row (v6): `ip_addr_is_zero_in6(addr)` skips the
    // mac-rewrite attempt for entries with addr = :: even when has_mac.
    load_skel!("tc-lan6-hairpin-zero", skel);
    insert_route6_lan_entry(
        &skel.maps.rt6_lan_map,
        128,
        remote_addr(),
        Ipv6Addr::UNSPECIFIED, // addr == ::
        LAN_ROUTE_TYPE,
        WAN_IFINDEX, // == ingress_ifindex under test_run
        true,
        [0x02, 0xee, 0xdd, 0xcc, 0xbb, 0xaa],
    );

    let pkt = simple_ipv6_tcp_syn(local_addr(), remote_addr());
    let (ret, out, _mark, _forwarded) = run_lan6_ingress(&skel, &pkt, &mut lan_ctx());

    assert_eq!(ret, RET_UNSPEC, "zero-addr entry must hand to the stack");
    assert_eq!(out, pkt, "no rewrite attempted");
}

#[test]
fn lan6_ingress_lan_map_nexthop_resolves_gateway_mac() {
    load_skel!("tc-lan6-nexthop", skel);
    let entry_mac = [0x02, 0xee, 0xdd, 0xcc, 0xbb, 0xaa];
    insert_route6_lan_entry(
        &skel.maps.rt6_lan_map,
        128,
        remote_addr(),
        Ipv6Addr::from_str("fd00::1").unwrap(), // nexthop address
        ROUTE_TYPE_NEXTHOP,
        TARGET_IFINDEX,
        true,
        entry_mac,
    );
    let gw_mac = MacAddr::from_str("02:55:66:77:88:99").unwrap();
    let gw_dev = MacAddr::from_str("02:aa:bb:cc:dd:f0").unwrap();
    insert_ip_mac_v6(
        &skel.maps.ip_mac_v6,
        Ipv6Addr::from_str("fd00::1").unwrap(),
        gw_mac,
        gw_dev,
        TARGET_IFINDEX,
    );

    let pkt = simple_ipv6_tcp_syn(local_addr(), remote_addr());
    let (ret, out, _mark, _forwarded) = run_lan6_ingress(&skel, &pkt, &mut lan_ctx());

    assert_eq!(ret, RET_REDIRECT);
    // store_mac_v6(dst = ip_mac[nexthop].mac, src = lan entry mac_addr)
    assert_eq!(&out[0..6], &gw_mac.octets());
    assert_eq!(&out[6..12], &entry_mac);
    assert_eq!(&out[12..14], &[0x86, 0xdd]);
}

#[test]
fn lan6_ingress_oversized_packet_for_vlan_pppoe_mtu_falls_back_to_kernel_stack() {
    // Regression test for F-81 (P0-2 + P1-1, IPv6 + 802.1Q VLAN WAN MTU 1492):
    // isolated NetNsGuard with explicit distinct ingress_ifindex. Verifies
    // 1493B..1500B non-GSO, oversized UDP GSO, and custom-MTU TCP GSO fallback.
    use crate::tests::helper::net::{NetNsGuard, VethPair};
    use etherparse::PacketBuilder;

    let ns = NetNsGuard::create("pmtu6");
    let _enter = ns.enter();

    let veth = VethPair::create("pmtu6");
    let wan_ifindex = veth.host_ifindex();
    let vlan_name = format!("{}.105", veth.host());
    let vlan_add = std::process::Command::new("ip")
        .args(["link", "add", "link", veth.host(), "name", &vlan_name, "type", "vlan", "id", "105"])
        .output()
        .expect("create v6 vlan subinterface");
    assert!(
        vlan_add.status.success(),
        "failed to add VLAN subinterface: {}",
        String::from_utf8_lossy(&vlan_add.stderr)
    );
    let vlan_mtu = std::process::Command::new("ip")
        .args(["link", "set", "dev", &vlan_name, "mtu", "1492"])
        .output()
        .expect("set v6 vlan mtu");
    assert!(
        vlan_mtu.status.success(),
        "failed to set VLAN MTU 1492: {}",
        String::from_utf8_lossy(&vlan_mtu.stderr)
    );
    let vlan_ifindex = nix::net::if_::if_nametoindex(vlan_name.as_str()).expect("vlan ifindex");

    let custom_veth = VethPair::create("pmtu6c");
    let custom_mtu = std::process::Command::new("ip")
        .args(["link", "set", "dev", custom_veth.host(), "mtu", "1400"])
        .output()
        .expect("set custom v6 veth mtu");
    assert!(custom_mtu.status.success());
    let custom_wan_ifindex = custom_veth.host_ifindex();

    let ingress_ifindex = wan_ifindex.max(vlan_ifindex).max(custom_wan_ifindex) + 100;
    assert_ne!(ingress_ifindex, wan_ifindex);
    assert_ne!(ingress_ifindex, vlan_ifindex);
    assert_ne!(ingress_ifindex, custom_wan_ifindex);
    let make_ctx = || TestSkb {
        ifindex: LOOPBACK_IFINDEX,
        ingress_ifindex,
        ..Default::default()
    };

    load_skel!("tc-lan6-pmtu-vlan-1492", skel);
    create_route6_cache_inner_map(&skel.maps.rt6_cache_map, LAN_CACHE);
    seed_flow_rule_under(&skel, 0, remote_addr(), FLOW_REDIRECT_MARK);
    let target_mac = MacAddr::from_str("02:22:33:44:55:66").unwrap();
    seed_wan_slots(&skel, 5, vlan_ifindex, false, Some(target_mac));
    let gw_mac = MacAddr::from_str("02:55:66:77:88:99").unwrap();
    let gw_dev = MacAddr::from_str("02:aa:bb:cc:dd:f0").unwrap();
    insert_ip_mac_v6(&skel.maps.ip_mac_v6, gateway_addr(), gw_mac, gw_dev, vlan_ifindex);

    let build_v6_udp_l3 = |l3_len: usize| {
        let payload = vec![0x5Au8; l3_len - 40 - 8];
        let builder = PacketBuilder::ethernet2([0x02, 0, 0, 0, 0, 2], CLIENT_MAC)
            .ipv6(local_addr().octets(), remote_addr().octets(), 64)
            .udp(50000, 443);
        let mut buf = Vec::with_capacity(builder.size(payload.len()));
        builder.write(&mut buf, &payload).unwrap();
        assert_eq!(buf.len(), 14 + l3_len);
        buf
    };
    let build_v6_tcp_l3 = |l3_len: usize| {
        let payload = vec![0x3Cu8; l3_len - 40 - 20];
        let builder = PacketBuilder::ethernet2([0x02, 0, 0, 0, 0, 2], CLIENT_MAC)
            .ipv6(local_addr().octets(), remote_addr().octets(), 64)
            .tcp(50001, 443, 1, 65535);
        let mut buf = Vec::with_capacity(builder.size(payload.len()));
        builder.write(&mut buf, &payload).unwrap();
        assert_eq!(buf.len(), 14 + l3_len);
        buf
    };

    for l3_len in [1493usize, 1496, 1500] {
        let pkt = build_v6_udp_l3(l3_len);
        let (ret, out, _mark, forwarded) = run_lan6_ingress(&skel, &pkt, &mut make_ctx());
        assert_eq!(
            ret, RET_UNSPEC,
            "VLAN WAN (hard_header_len=18, MTU=1492) must fall back {l3_len}B IPv6 packet"
        );
        assert_eq!(out, pkt);
        assert_eq!(forwarded, 0);
    }

    let pkt_1492 = build_v6_udp_l3(1492);
    let (ret, out, _mark, forwarded) = run_lan6_ingress(&skel, &pkt_1492, &mut make_ctx());
    assert_eq!(ret, RET_REDIRECT, "1492B IPv6 packet must fast-path redirect on VLAN WAN");
    assert_eq!(&out[0..6], &gw_mac.octets());
    assert_eq!(&out[6..12], &target_mac.octets());
    assert_eq!(forwarded, 1);

    // Subsequent oversized IPv6 packet hitting LAN_CACHE must STILL fall back.
    let pkt_1496 = build_v6_udp_l3(1496);
    let (ret, out, _mark, forwarded) = run_lan6_ingress(&skel, &pkt_1496, &mut make_ctx());
    assert_eq!(ret, RET_UNSPEC);
    assert_eq!(out, pkt_1496);
    assert_eq!(forwarded, 0);

    // IPv6 UDP GSO (40+8+1452=1500 > 1492 -> fallback; 40+8+1444=1492 -> fast-path).
    let udp_gso = build_v6_udp_l3(200);
    let mut udp_over = TestSkb {
        ifindex: LOOPBACK_IFINDEX,
        ingress_ifindex,
        gso_segs: 2,
        gso_size: 1452,
        ..Default::default()
    };
    let (ret, out, _mark, forwarded) = run_lan6_ingress(&skel, &udp_gso, &mut udp_over);
    assert_eq!(ret, RET_UNSPEC, "oversized IPv6 UDP GSO must fall back to kernel stack");
    assert_eq!(out, udp_gso);
    assert_eq!(forwarded, 0);

    let mut udp_ok = TestSkb {
        ifindex: LOOPBACK_IFINDEX,
        ingress_ifindex,
        gso_segs: 2,
        gso_size: 1444,
        ..Default::default()
    };
    let (ret, _out, _mark, forwarded) = run_lan6_ingress(&skel, &udp_gso, &mut udp_ok);
    assert_eq!(ret, RET_REDIRECT, "1492B-segment IPv6 UDP GSO fits PPPoE MTU");
    assert_eq!(forwarded, 1);

    // IPv6 TCP GSO on 1492B WAN vs custom 1400B WAN (exact segment length, no blind 8B shrink).
    let tcp_gso = build_v6_tcp_l3(200);
    let mut tcp_1492 = TestSkb {
        ifindex: LOOPBACK_IFINDEX,
        ingress_ifindex,
        gso_segs: 2,
        gso_size: 1432,
        ..Default::default()
    };
    let (ret, _out, _mark, forwarded) = run_lan6_ingress(&skel, &tcp_gso, &mut tcp_1492);
    assert_eq!(ret, RET_REDIRECT, "MSS-clamped 1492B IPv6 TCP GSO fits 1492B WAN fast-path");
    assert_eq!(forwarded, 1);

    let mut tcp_1500 = TestSkb {
        ifindex: LOOPBACK_IFINDEX,
        ingress_ifindex,
        gso_segs: 2,
        gso_size: 1440,
        ..Default::default()
    };
    let (ret, out, _mark, forwarded) = run_lan6_ingress(&skel, &tcp_gso, &mut tcp_1500);
    assert_eq!(ret, RET_UNSPEC, "1500B IPv6 TCP GSO exceeds 1492B dev->mtu and falls back to PMTU");
    assert_eq!(out, tcp_gso);
    assert_eq!(forwarded, 0);

    // Linux GSO with gso_segs == 0 && gso_size > 0 on a 1500B superpacket.
    let tcp6_super_1500 = build_v6_tcp_l3(1500);
    let mut tcp6_gso0_ok = TestSkb {
        ifindex: LOOPBACK_IFINDEX,
        ingress_ifindex,
        gso_segs: 0,
        gso_size: 1432,
        ..Default::default()
    };
    let (ret, _out, _mark, forwarded) =
        run_lan6_ingress(&skel, &tcp6_super_1500, &mut tcp6_gso0_ok);
    assert_eq!(ret, RET_REDIRECT, "IPv6 gso_segs==0 with fitting gso_size=1432 stays fast-path");
    assert_eq!(forwarded, 1);

    load_skel!("tc-lan6-pmtu-custom-1400", skel_custom);
    create_route6_cache_inner_map(&skel_custom.maps.rt6_cache_map, LAN_CACHE);
    seed_flow_rule_under(&skel_custom, 0, remote_addr(), FLOW_REDIRECT_MARK);
    seed_wan_slots(&skel_custom, 5, custom_wan_ifindex, false, Some(target_mac));
    insert_ip_mac_v6(
        &skel_custom.maps.ip_mac_v6,
        gateway_addr(),
        gw_mac,
        gw_dev,
        custom_wan_ifindex,
    );

    let mut tcp_custom_over = TestSkb {
        ifindex: LOOPBACK_IFINDEX,
        ingress_ifindex,
        gso_segs: 2,
        gso_size: 1348,
        ..Default::default()
    };
    let (ret, out, _mark, forwarded) =
        run_lan6_ingress(&skel_custom, &tcp_gso, &mut tcp_custom_over);
    assert_eq!(ret, RET_UNSPEC, "MTU 1400 WAN must fall back 1408B IPv6 TCP GSO");
    assert_eq!(out, tcp_gso);
    assert_eq!(forwarded, 0);

    let mut tcp_custom_ok = TestSkb {
        ifindex: LOOPBACK_IFINDEX,
        ingress_ifindex,
        gso_segs: 2,
        gso_size: 1340,
        ..Default::default()
    };
    let (ret, _out, _mark, forwarded) =
        run_lan6_ingress(&skel_custom, &tcp_gso, &mut tcp_custom_ok);
    assert_eq!(ret, RET_REDIRECT, "exact 1400B IPv6 TCP GSO fits custom MTU 1400");
    assert_eq!(forwarded, 1);
}
