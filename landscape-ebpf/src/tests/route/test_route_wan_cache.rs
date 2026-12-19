use std::mem::MaybeUninit;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use etherparse::PacketBuilder;
use landscape_common::config_service::static_nat::config6::{
    RuntimeStaticNatMappingV6Config, StaticNatV6PortConfig,
};
use libbpf_rs::{
    MapCore, MapFlags, ProgramInput,
    skel::{OpenSkel, SkelBuilder as _},
};
use zerocopy::IntoBytes;

use crate::maps::{
    LandscapeMapPath, Route4ConnKey, Route6ConnKey, RouteConnValue,
    route::cache::{
        CONN_PIN_CACHE, L4_VERDICT_CACHE, WAN_PIN_CACHE, recreate_route_all_caches,
        recreate_route_lan_cache_inner_map, recreate_route_wan_cache_inner_map,
        recreate_route_wan_cache_inner_map_with_outer_maps,
    },
};
use crate::tests::{
    TestSkb,
    helper::map::{
        LAN_CACHE, TARGET_IFINDEX, WAN_CACHE, WAN_IFINDEX, as_bytes, create_route4_cache_inner_map,
        create_route4_wan_pin_inner_map, create_route6_cache_inner_map,
        create_route6_wan_pin_inner_map, init_shared_maps_for_test, local_addr, lookup_inner_map,
        lookup_inner_map_id, lookup_rt4_cache_value, lookup_rt4_wan_pin, lookup_rt6_cache_value,
        lookup_rt6_wan_pin, put_rt4_cache_full, put_rt4_cache_value, put_rt6_cache_full,
        put_rt6_cache_value, remote_addr,
    },
    isolated_pin_root,
    pkt::{simple_ipv4_tcp, simple_ipv6_tcp_syn},
    route::test_route::TestRouteSkelBuilder,
};

#[test]
fn v6_set_cache_in_wan_writes_reverse_key() {
    let mut builder = TestRouteSkelBuilder::default();
    let pin_root = isolated_pin_root("route-helper-v6-wan-cache");
    builder.object_builder_mut().pin_root_path(&pin_root).unwrap();

    let mut open_object = MaybeUninit::uninit();
    let open = builder.open(&mut open_object).unwrap();
    let skel = open.load().unwrap();

    create_route6_cache_inner_map(&skel.maps.rt6_cache_map, WAN_CACHE);

    let packet = simple_ipv6_tcp_syn(remote_addr(), local_addr());
    let mut ctx = TestSkb { ifindex: WAN_IFINDEX, ..Default::default() };

    let result = skel
        .progs
        .test_route_v6_set_cache_in_wan
        .test_run(ProgramInput {
            data_in: Some(&packet),
            context_in: Some(ctx.as_mut_bytes()),
            ..Default::default()
        })
        .expect("run test_route_v6_set_cache_in_wan");

    assert_eq!(result.return_value as i32, 0);

    let reverse =
        lookup_rt6_cache_value(&skel.maps.rt6_cache_map, WAN_CACHE, local_addr(), remote_addr())
            .expect("reverse WAN cache entry missing");
    assert_eq!(reverse.ifindex, WAN_IFINDEX);
    assert_eq!(reverse.has_mac, 1);

    assert!(
        lookup_rt6_cache_value(&skel.maps.rt6_cache_map, WAN_CACHE, remote_addr(), local_addr(),)
            .is_none(),
        "forward-direction WAN cache entry should not exist"
    );
}

#[test]
fn recreate_route_wan_cache_clears_wan_slot_without_touching_lan_slot() {
    let mut builder = TestRouteSkelBuilder::default();
    let pin_root = isolated_pin_root("route-helper-wan-cache-reset");
    builder.object_builder_mut().pin_root_path(&pin_root).unwrap();

    let mut open_object = MaybeUninit::uninit();
    let open = builder.open(&mut open_object).unwrap();
    let skel = open.load().unwrap();

    create_route4_cache_inner_map(&skel.maps.rt4_cache_map, WAN_CACHE);
    create_route4_cache_inner_map(&skel.maps.rt4_cache_map, LAN_CACHE);
    create_route6_cache_inner_map(&skel.maps.rt6_cache_map, WAN_CACHE);
    create_route6_cache_inner_map(&skel.maps.rt6_cache_map, LAN_CACHE);

    let v4_local = Ipv4Addr::new(192, 168, 1, 20);
    let v4_remote = Ipv4Addr::new(203, 0, 113, 7);
    put_rt4_cache_value(
        &skel.maps.rt4_cache_map,
        WAN_CACHE,
        v4_local,
        v4_remote,
        WAN_IFINDEX,
        true,
        0,
    );
    put_rt4_cache_value(
        &skel.maps.rt4_cache_map,
        LAN_CACHE,
        v4_local,
        v4_remote,
        WAN_IFINDEX + 1,
        true,
        0,
    );
    put_rt6_cache_value(
        &skel.maps.rt6_cache_map,
        WAN_CACHE,
        local_addr(),
        remote_addr(),
        WAN_IFINDEX,
        true,
        0,
    );
    put_rt6_cache_value(
        &skel.maps.rt6_cache_map,
        LAN_CACHE,
        local_addr(),
        remote_addr(),
        WAN_IFINDEX + 1,
        true,
        0,
    );

    recreate_route_wan_cache_inner_map_with_outer_maps(
        &skel.maps.rt4_cache_map,
        &skel.maps.rt6_cache_map,
    );

    assert!(
        lookup_rt4_cache_value(&skel.maps.rt4_cache_map, WAN_CACHE, v4_local, v4_remote).is_none(),
        "IPv4 WAN_CACHE must be empty after inner-map recreation"
    );
    let preserved_v4_lan =
        lookup_rt4_cache_value(&skel.maps.rt4_cache_map, LAN_CACHE, v4_local, v4_remote)
            .expect("IPv4 LAN_CACHE must remain intact when recreating WAN_CACHE");
    assert_eq!(preserved_v4_lan.ifindex, WAN_IFINDEX + 1);

    assert!(
        lookup_rt6_cache_value(&skel.maps.rt6_cache_map, WAN_CACHE, local_addr(), remote_addr())
            .is_none(),
        "IPv6 WAN_CACHE must be empty after inner-map recreation"
    );
    let preserved_lan =
        lookup_rt6_cache_value(&skel.maps.rt6_cache_map, LAN_CACHE, local_addr(), remote_addr())
            .expect("IPv6 LAN_CACHE must remain intact when recreating WAN_CACHE");
    assert_eq!(preserved_lan.ifindex, WAN_IFINDEX + 1);
}

#[test]
fn wan_pin_5tuple_isolates_static_nat_return_from_docker_proxy_and_other_ports() {
    // Regression test for F-76 (5B-1 P1-2): static-NAT WAN ingress writes a
    // 5-tuple WAN_PIN_CACHE entry (never polluting 2-tuple WAN_CACHE), so:
    //   1) Exact 5-tuple replies to the static-NAT inbound port return via WAN2;
    //   2) Outbound flows to the SAME remote IP on a different port keep hitting
    //      LAN_CACHE (including is_docker == 1 proxy & custom flow_mark) with zero hijacking!
    let pin_root = isolated_pin_root("route-wan-pin-5tuple-docker-iso");
    let mut builder = TestRouteSkelBuilder::default();
    builder.object_builder_mut().pin_root_path(&pin_root).unwrap();
    let mut open_object = MaybeUninit::uninit();
    let skel = builder.open(&mut open_object).unwrap().load().unwrap();

    create_route4_cache_inner_map(&skel.maps.rt4_cache_map, WAN_CACHE);
    create_route4_cache_inner_map(&skel.maps.rt4_cache_map, LAN_CACHE);
    create_route4_wan_pin_inner_map(&skel.maps.rt4_conn_map);
    create_route6_cache_inner_map(&skel.maps.rt6_cache_map, WAN_CACHE);
    create_route6_cache_inner_map(&skel.maps.rt6_cache_map, LAN_CACHE);
    create_route6_wan_pin_inner_map(&skel.maps.rt6_conn_map);

    let v4_local = Ipv4Addr::new(192, 168, 1, 20);
    let v4_remote = Ipv4Addr::new(203, 0, 113, 7);
    let docker_mark: u32 = 0x0301; // Redirect -> flow 1 (sing-box Docker proxy)

    // Pre-populate LAN_CACHE with is_docker=true & non-zero flow_mark.
    put_rt4_cache_full(
        &skel.maps.rt4_cache_map,
        LAN_CACHE,
        v4_local,
        v4_remote,
        TARGET_IFINDEX,
        false,
        docker_mark,
        true,
        Ipv4Addr::UNSPECIFIED,
        [0; 6],
    );
    put_rt6_cache_full(
        &skel.maps.rt6_cache_map,
        LAN_CACHE,
        local_addr(),
        remote_addr(),
        TARGET_IFINDEX,
        false,
        docker_mark,
        true,
        Ipv6Addr::UNSPECIFIED,
        [0; 6],
    );

    // Static-NAT inbound TCP packet: remote:40000 -> local:51820 on WAN_IFINDEX (chain 3).
    let build_v4_tcp = |src: Ipv4Addr, dst: Ipv4Addr, sport: u16, dport: u16| {
        let builder = PacketBuilder::ethernet2([0x02, 0, 0, 0, 0, 1], [0x02, 0, 0, 0, 0, 2])
            .ipv4(src.octets(), dst.octets(), 64)
            .tcp(sport, dport, 1, 4096);
        let mut buf = Vec::with_capacity(builder.size(4));
        builder.write(&mut buf, &[1, 2, 3, 4]).unwrap();
        buf
    };
    let build_v6_tcp = |src: Ipv6Addr, dst: Ipv6Addr, sport: u16, dport: u16| {
        let builder = PacketBuilder::ethernet2([0x02, 0, 0, 0, 0, 1], [0x02, 0, 0, 0, 0, 2])
            .ipv6(src.octets(), dst.octets(), 64)
            .tcp(sport, dport, 1, 4096);
        let mut buf = Vec::with_capacity(builder.size(4));
        builder.write(&mut buf, &[1, 2, 3, 4]).unwrap();
        buf
    };

    let mut wan_ctx = TestSkb {
        ifindex: WAN_IFINDEX,
        cb: [0x10003, 14, 0, 0, 0], // chain 3
        ..Default::default()
    };
    let in_v4 = build_v4_tcp(v4_remote, v4_local, 40000, 51820);
    let r4 = skel
        .progs
        .test_route_v4_set_cache_in_wan
        .test_run(ProgramInput {
            data_in: Some(&in_v4),
            context_in: Some(wan_ctx.as_mut_bytes()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(r4.return_value as i32, 0);

    let pin4 = lookup_rt4_wan_pin(&skel.maps.rt4_conn_map, v4_local, v4_remote, 51820, 40000, 6)
        .expect("5-tuple IPv4 WAN_PIN_CACHE entry must be populated");
    assert_eq!(pin4.ifindex, WAN_IFINDEX);
    assert!(
        lookup_rt4_cache_value(&skel.maps.rt4_cache_map, WAN_CACHE, v4_local, v4_remote).is_none(),
        "TCP static-NAT ingress must NOT pollute 2-tuple WAN_CACHE"
    );

    let in_v6 = build_v6_tcp(remote_addr(), local_addr(), 40000, 51820);
    let r6 = skel
        .progs
        .test_route_v6_set_cache_in_wan
        .test_run(ProgramInput {
            data_in: Some(&in_v6),
            context_in: Some(wan_ctx.as_mut_bytes()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(r6.return_value as i32, 0);

    let pin6 =
        lookup_rt6_wan_pin(&skel.maps.rt6_conn_map, local_addr(), remote_addr(), 51820, 40000, 6)
            .expect("5-tuple IPv6 WAN_PIN_CACHE entry must be populated");
    assert_eq!(pin6.ifindex, WAN_IFINDEX);
    assert!(
        lookup_rt6_cache_value(&skel.maps.rt6_cache_map, WAN_CACHE, local_addr(), remote_addr())
            .is_none(),
        "TCP static-NATv6 ingress must NOT pollute 2-tuple WAN_CACHE"
    );

    // Register wan_ip_binding on WAN_IFINDEX so WAN_PIN_CACHE is active in search_cache_in_lan.
    crate::maps::wan::add_wan_ip(
        &skel.maps.wan_ip_binding,
        WAN_IFINDEX,
        IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0xffff, 0, 0, 0, 0, 10)),
        Some(IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0xffff, 0, 0, 0, 0, 1))),
        64,
        None,
    );

    // Outbound LAN->WAN reply matching exact 5-tuple (51820 -> 40000) hits WAN_PIN_CACHE.
    let reply_v6 = build_v6_tcp(local_addr(), remote_addr(), 51820, 40000);
    let mut lan_ctx = TestSkb { ifindex: 1, ..Default::default() };
    let r_reply = skel
        .progs
        .test_route_v6_search_cache_in_lan
        .test_run(ProgramInput {
            data_in: Some(&reply_v6),
            context_in: Some(lan_ctx.as_mut_bytes()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(r_reply.return_value as i32, 7, "matching 5-tuple reply must redirect via WAN_PIN");

    // Outbound LAN->WAN on a DIFFERENT port (54321 -> 443) to the SAME remote IP must
    // MISS WAN_PIN_CACHE and hit LAN_CACHE (is_docker=true, VLAN pushed for flow 1)!
    let other_port_v6 = build_v6_tcp(local_addr(), remote_addr(), 54321, 443);
    let mut ctx_out = TestSkb::default();
    let r_other = skel
        .progs
        .test_route_v6_search_cache_in_lan
        .test_run(ProgramInput {
            data_in: Some(&other_port_v6),
            context_in: Some(lan_ctx.as_mut_bytes()),
            context_out: Some(ctx_out.as_mut_bytes()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(r_other.return_value as i32, 7, "different-port flow must still redirect to Docker");
    assert_eq!(
        ctx_out.cb[0] & 0x10000,
        0,
        "Docker proxy target from LAN_CACHE returns before stamping non-docker forwarded cb flag; must NOT be hijacked by WAN_PIN"
    );
}

#[test]
fn wan_cache_2tuple_fallback_never_hijacks_docker_or_policy_lan_cache() {
    // Even without WAN_PIN_CACHE (e.g. portless ICMP/GRE/ESP), 2-tuple WAN_CACHE
    // must refuse to write when LAN_CACHE holds an is_docker==1 or non-zero mark entry.
    let pin_root = isolated_pin_root("route-wan-cache-2tuple-guard");
    let mut builder = TestRouteSkelBuilder::default();
    builder.object_builder_mut().pin_root_path(&pin_root).unwrap();
    let mut open_object = MaybeUninit::uninit();
    let skel = builder.open(&mut open_object).unwrap().load().unwrap();

    create_route4_cache_inner_map(&skel.maps.rt4_cache_map, WAN_CACHE);
    create_route4_cache_inner_map(&skel.maps.rt4_cache_map, LAN_CACHE);
    create_route6_cache_inner_map(&skel.maps.rt6_cache_map, WAN_CACHE);
    create_route6_cache_inner_map(&skel.maps.rt6_cache_map, LAN_CACHE);

    let v4_local = Ipv4Addr::new(192, 168, 1, 20);
    let v4_remote = Ipv4Addr::new(203, 0, 113, 7);

    put_rt4_cache_full(
        &skel.maps.rt4_cache_map,
        LAN_CACHE,
        v4_local,
        v4_remote,
        TARGET_IFINDEX,
        false,
        0x0301,
        true,
        Ipv4Addr::UNSPECIFIED,
        [0; 6],
    );
    put_rt6_cache_full(
        &skel.maps.rt6_cache_map,
        LAN_CACHE,
        local_addr(),
        remote_addr(),
        TARGET_IFINDEX,
        false,
        0x0301,
        true,
        Ipv6Addr::UNSPECIFIED,
        [0; 6],
    );

    let mut ctx = TestSkb { ifindex: WAN_IFINDEX, ..Default::default() };
    let p4 = simple_ipv4_tcp(v4_remote, v4_local);
    let r4 = skel
        .progs
        .test_route_v4_set_cache_in_wan
        .test_run(ProgramInput {
            data_in: Some(&p4),
            context_in: Some(ctx.as_mut_bytes()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(r4.return_value as i32, 0);
    assert!(
        lookup_rt4_cache_value(&skel.maps.rt4_cache_map, WAN_CACHE, v4_local, v4_remote).is_none(),
        "2-tuple fallback must refuse to overwrite Docker/policy LAN_CACHE (v4)"
    );

    let p6 = simple_ipv6_tcp_syn(remote_addr(), local_addr());
    let r6 = skel
        .progs
        .test_route_v6_set_cache_in_wan
        .test_run(ProgramInput {
            data_in: Some(&p6),
            context_in: Some(ctx.as_mut_bytes()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(r6.return_value as i32, 0);
    assert!(
        lookup_rt6_cache_value(&skel.maps.rt6_cache_map, WAN_CACHE, local_addr(), remote_addr())
            .is_none(),
        "2-tuple fallback must refuse to overwrite Docker/policy LAN_CACHE (v6)"
    );
}

#[test]
fn recreate_route_all_caches_and_wan_cache_concurrent_rebuild_real_outer_maps() {
    // Regression test for P2-1 (5B-2 P2-7) & F-76: exercise real pinned bpffs
    // outer maps under concurrent thread contention and verify single-pass
    // reset_cache (`recreate_route_all_caches`) clears all slots cleanly.
    let pin_root = isolated_pin_root("route-real-outer-concurrent-reset");
    let maps = init_shared_maps_for_test(&pin_root);
    let paths = LandscapeMapPath::from_root(&pin_root);

    let v4_local = Ipv4Addr::new(192, 168, 1, 20);
    let v4_remote = Ipv4Addr::new(203, 0, 113, 7);

    // Seed entries in WAN_CACHE, LAN_CACHE, CONN_PIN_CACHE, L4_VERDICT_CACHE, WAN_PIN_CACHE.
    put_rt4_cache_value(&maps.rt4_cache_map, WAN_CACHE, v4_local, v4_remote, WAN_IFINDEX, true, 0);
    put_rt4_cache_value(
        &maps.rt4_cache_map,
        LAN_CACHE,
        v4_local,
        v4_remote,
        TARGET_IFINDEX,
        true,
        0,
    );
    put_rt6_cache_value(
        &maps.rt6_cache_map,
        WAN_CACHE,
        local_addr(),
        remote_addr(),
        WAN_IFINDEX,
        true,
        0,
    );
    put_rt6_cache_value(
        &maps.rt6_cache_map,
        LAN_CACHE,
        local_addr(),
        remote_addr(),
        TARGET_IFINDEX,
        true,
        0,
    );

    let conn_k4 = Route4ConnKey {
        saddr: v4_local.to_bits().to_be(),
        daddr: v4_remote.to_bits().to_be(),
        sport: 51820u16.to_be(),
        dport: 40000u16.to_be(),
        l4_proto: 17,
        _pad: [0; 3],
    };
    let conn_k6 = Route6ConnKey {
        saddr: local_addr().octets(),
        daddr: remote_addr().octets(),
        sport: 51820u16.to_be(),
        dport: 40000u16.to_be(),
        l4_proto: 17,
        _pad: [0; 3],
    };
    let conn_v = RouteConnValue { mark_value: 1, ifindex: WAN_IFINDEX };
    for slot in [CONN_PIN_CACHE, L4_VERDICT_CACHE, WAN_PIN_CACHE] {
        lookup_inner_map(&maps.rt4_conn_map, slot)
            .update(as_bytes(&conn_k4), as_bytes(&conn_v), MapFlags::ANY)
            .unwrap();
        lookup_inner_map(&maps.rt6_conn_map, slot)
            .update(as_bytes(&conn_k6), as_bytes(&conn_v), MapFlags::ANY)
            .unwrap();
    }

    // 1) recreate_route_wan_cache_inner_map clears WAN_CACHE + WAN_PIN_CACHE
    //    while preserving LAN_CACHE + CONN_PIN_CACHE + L4_VERDICT_CACHE.
    let old_l4_v4 = lookup_inner_map_id(&maps.rt4_conn_map, L4_VERDICT_CACHE);
    recreate_route_wan_cache_inner_map(&paths);

    assert!(lookup_rt4_cache_value(&maps.rt4_cache_map, WAN_CACHE, v4_local, v4_remote).is_none());
    assert!(
        lookup_rt6_cache_value(&maps.rt6_cache_map, WAN_CACHE, local_addr(), remote_addr())
            .is_none()
    );
    assert!(
        lookup_rt4_wan_pin(&maps.rt4_conn_map, v4_local, v4_remote, 51820, 40000, 17).is_none()
    );
    assert!(
        lookup_rt6_wan_pin(&maps.rt6_conn_map, local_addr(), remote_addr(), 51820, 40000, 17)
            .is_none()
    );
    assert!(lookup_rt4_cache_value(&maps.rt4_cache_map, LAN_CACHE, v4_local, v4_remote).is_some());
    assert_eq!(lookup_inner_map_id(&maps.rt4_conn_map, L4_VERDICT_CACHE), old_l4_v4);

    // 2) Concurrent rebuild across 4 threads on real outer maps must not deadlock or lose any slot.
    std::thread::scope(|s| {
        for i in 0..4 {
            let p = paths.clone();
            s.spawn(move || {
                if i % 2 == 0 {
                    recreate_route_all_caches(&p);
                } else {
                    recreate_route_wan_cache_inner_map(&p);
                    recreate_route_lan_cache_inner_map(&p);
                }
            });
        }
    });

    // All outer map slots remain valid and empty after recreate_route_all_caches.
    recreate_route_all_caches(&paths);
    for slot in [WAN_CACHE, LAN_CACHE] {
        assert!(lookup_inner_map_id(&maps.rt4_cache_map, slot) > 0);
        assert!(lookup_inner_map_id(&maps.rt6_cache_map, slot) > 0);
    }
    for slot in [CONN_PIN_CACHE, L4_VERDICT_CACHE, WAN_PIN_CACHE] {
        assert!(lookup_inner_map_id(&maps.rt4_conn_map, slot) > 0);
        assert!(lookup_inner_map_id(&maps.rt6_conn_map, slot) > 0);
        assert!(
            lookup_inner_map(&maps.rt4_conn_map, slot)
                .lookup(as_bytes(&conn_k4), MapFlags::ANY)
                .unwrap()
                .is_none()
        );
        assert!(
            lookup_inner_map(&maps.rt6_conn_map, slot)
                .lookup(as_bytes(&conn_k6), MapFlags::ANY)
                .unwrap()
                .is_none()
        );
    }
}

#[test]
fn reconcile_static_nat6_map_returns_changed_flag_for_wan_cache_invalidation() {
    // Regression test for P0-1 (F-76): real pinned nat6_static_map reconciliation
    // returns Ok(true) on actual mutation and Ok(false) on identical re-sync so
    // WAN_CACHE rebuild count stays 0 on repeated identical refreshes.
    let pin_root = isolated_pin_root("nat6-reconcile-changed-flag");
    let paths = LandscapeMapPath::from_root(&pin_root);
    crate::maps::nat::init_nat6_static_map(&paths.nat6_static_map).unwrap();

    let cfg1 = vec![RuntimeStaticNatMappingV6Config {
        port_config: StaticNatV6PortConfig::Ports { ports: vec![51820] },
        lan_ipv6: "fd00:1234:5678:abc5::100".parse().unwrap(),
        l4_protocols: vec![17],
    }];

    // First sync inserts entry -> changed == true (1 rebuild).
    assert!(crate::maps::nat::reconcile_static_nat6_map(&paths, &cfg1).unwrap());
    // Repeated identical sync -> changed == false (0 rebuilds).
    assert!(!crate::maps::nat::reconcile_static_nat6_map(&paths, &cfg1).unwrap());
    assert!(!crate::maps::nat::reconcile_static_nat6_map(&paths, &cfg1).unwrap());

    // Actual config change -> changed == true (+1 rebuild).
    let cfg2 = vec![RuntimeStaticNatMappingV6Config {
        port_config: StaticNatV6PortConfig::Ports { ports: vec![51820, 443] },
        lan_ipv6: "fd00:1234:5678:abc5::100".parse().unwrap(),
        l4_protocols: vec![17],
    }];
    assert!(crate::maps::nat::reconcile_static_nat6_map(&paths, &cfg2).unwrap());
    // Repeat cfg2 -> changed == false (0 rebuilds).
    assert!(!crate::maps::nat::reconcile_static_nat6_map(&paths, &cfg2).unwrap());
}
