use std::mem::MaybeUninit;

use libbpf_rs::{
    ProgramInput,
    skel::{OpenSkel, SkelBuilder as _},
};
use zerocopy::IntoBytes;

use crate::maps::route::cache::recreate_route_wan_cache_inner_map_with_outer_maps;
use crate::tests::{
    TestSkb,
    helper::map::{
        LAN_CACHE, WAN_CACHE, WAN_IFINDEX, create_route4_cache_inner_map,
        create_route6_cache_inner_map, local_addr, lookup_rt6_cache_value, put_rt6_cache_value,
        remote_addr,
    },
    isolated_pin_root,
    pkt::simple_ipv6_tcp_syn,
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
    create_route6_cache_inner_map(&skel.maps.rt6_cache_map, WAN_CACHE);
    create_route6_cache_inner_map(&skel.maps.rt6_cache_map, LAN_CACHE);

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
        lookup_rt6_cache_value(&skel.maps.rt6_cache_map, WAN_CACHE, local_addr(), remote_addr())
            .is_none(),
        "WAN_CACHE must be empty after inner-map recreation"
    );
    let preserved_lan =
        lookup_rt6_cache_value(&skel.maps.rt6_cache_map, LAN_CACHE, local_addr(), remote_addr())
            .expect("LAN_CACHE must remain intact when recreating WAN_CACHE");
    assert_eq!(preserved_lan.ifindex, WAN_IFINDEX + 1);
}
