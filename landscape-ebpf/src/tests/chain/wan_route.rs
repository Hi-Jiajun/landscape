use std::mem::MaybeUninit;

use libbpf_rs::{
    MapCore, MapFlags,
    skel::{OpenSkel, SkelBuilder as _},
};

use crate::skel::xdp_wan_route::XdpWanRouteSkelBuilder;
use crate::tests::helper::net::{
    NetNsGuard, VethPair, build_tcp_pkt, dummy_recv_count, dummy_reset, send_raw_packet, wait_for,
};
use crate::tests::test_xdp_dummy::TestXdpDummySkelBuilder;

#[test]
fn xdp_wan_route_verifier_smoke() {
    let mut builder = XdpWanRouteSkelBuilder::default();
    let pin_root = crate::tests::isolated_pin_root("wr");
    {
        let obj_builder = builder.object_builder_mut();
        obj_builder.debug(true);
        obj_builder.pin_root_path(&pin_root).unwrap();
    }

    let mut obj = MaybeUninit::uninit();
    let open = builder.open(&mut obj).expect("open skel");
    let _skel = open.load().expect("verifier rejected the program");
}

#[test]
#[ignore = "requires root and veth pairs; run with --include-ignored"]
fn xdp_wan_route_ingress_redirect() {
    let test_ns = NetNsGuard::create("wr1");
    let peer_ns = NetNsGuard::create("wr1p");
    let pair;
    let out_pair;
    {
        let _e = test_ns.enter();
        pair = VethPair::create_with_netns("wr1", &peer_ns);
        // redirect target must be a device other than the ingress (the program
        // passes when lan_info->ifindex == ingress), so use a second pair kept
        // in the test netns.
        out_pair = VethPair::create("wr1out");
    }
    let peer = pair.peer();
    let h_i;
    let out_h_i;
    {
        let _e = test_ns.enter();
        h_i = pair.host_ifindex();
        out_h_i = out_pair.host_ifindex();
    }

    let pin_root = crate::tests::isolated_pin_root("xdp-wr-redir");
    let mut b = XdpWanRouteSkelBuilder::default();
    b.object_builder_mut().pin_root_path(&pin_root).unwrap();
    let mut obj = MaybeUninit::uninit();
    let skel = b.open(&mut obj).unwrap().load().unwrap();

    // lan route → out-pair host veth (same netns as the program), no MAC required
    let mut lan_key = [0u8; 8];
    lan_key[0..4].copy_from_slice(&32u32.to_ne_bytes());
    lan_key[4..8].copy_from_slice(&0x0A000005u32.to_be_bytes());
    let mut lan_val = [0u8; 16];
    lan_val[8..12].copy_from_slice(&out_h_i.to_ne_bytes());
    skel.maps.rt4_lan_map.update(&lan_key, &lan_val, MapFlags::ANY).unwrap();

    // allow XDP redirect to the out-pair host veth
    skel.maps
        .xdp_redirect_able
        .update(&out_h_i.to_ne_bytes(), &1u32.to_ne_bytes(), MapFlags::ANY)
        .unwrap();

    // counting dummy on the out-pair peer (where redirected packets land)
    let mut db = TestXdpDummySkelBuilder::default();
    db.object_builder_mut().pin_root_path(&pin_root).unwrap();
    let mut dobj = MaybeUninit::uninit();
    let dummy = db.open(&mut dobj).unwrap().load().unwrap();

    let _link;
    let _dl;
    {
        let _e = test_ns.enter();
        _link = skel.progs.xdp_wan_route_ingress.attach_xdp(h_i as i32).unwrap();
        _dl = dummy.progs.xdp_test_dummy.attach_xdp(out_pair.peer_ifindex() as i32).unwrap();
    }

    let pkt = build_tcp_pkt([10, 0, 0, 1], [10, 0, 0, 5]);
    dummy_reset(&dummy.maps.dummy_recv_map);
    {
        let _e = peer_ns.enter();
        send_raw_packet(peer, &pkt);
    }
    wait_for("wan_route redirected packet to LAN peer", std::time::Duration::from_secs(5), || {
        dummy_recv_count(&dummy.maps.dummy_recv_map, false) == 1
    });

    drop(dummy);
    drop(skel);
}

#[test]
fn xdp_wan_route_static_nat_writes_5tuple_wan_pin_and_protects_docker_lan_cache() {
    use etherparse::PacketBuilder;
    use libbpf_rs::ProgramInput;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use zerocopy::{FromBytes, Immutable, IntoBytes};

    use crate::tests::helper::map::{
        LAN_CACHE, LAN_ROUTE_TYPE, TARGET_IFINDEX, WAN_CACHE, create_route4_cache_inner_map,
        create_route4_wan_pin_inner_map, create_route6_cache_inner_map,
        create_route6_wan_pin_inner_map, insert_route4_lan_entry, insert_route6_lan_entry,
        lookup_rt4_cache_value, lookup_rt4_wan_pin, lookup_rt6_cache_value, lookup_rt6_wan_pin,
        put_rt4_cache_full, put_rt6_cache_full,
    };

    #[repr(C)]
    #[derive(IntoBytes, FromBytes, Immutable)]
    struct TestXdpMd {
        data: u32,
        data_end: u32,
        data_meta: u32,
        ingress_ifindex: u32,
        rx_queue_index: u32,
        egress_ifindex: u32,
    }

    const XDP_PASS: u32 = 2;
    const XDP_REDIRECT: u32 = 4;
    const INGRESS_STATIC_MARK: u32 = 1;
    const XDP_PIPE_META_LEN: usize = 12;

    let pin_root = crate::tests::isolated_pin_root("xdp-wr-5tuple-docker");
    let mut b = XdpWanRouteSkelBuilder::default();
    b.object_builder_mut().pin_root_path(&pin_root).unwrap();
    let mut obj = MaybeUninit::uninit();
    let skel = b.open(&mut obj).unwrap().load().unwrap();

    create_route4_cache_inner_map(&skel.maps.rt4_cache_map, WAN_CACHE);
    create_route4_cache_inner_map(&skel.maps.rt4_cache_map, LAN_CACHE);
    create_route4_wan_pin_inner_map(&skel.maps.rt4_conn_map);
    create_route6_cache_inner_map(&skel.maps.rt6_cache_map, WAN_CACHE);
    create_route6_cache_inner_map(&skel.maps.rt6_cache_map, LAN_CACHE);
    create_route6_wan_pin_inner_map(&skel.maps.rt6_conn_map);

    let v4_local = Ipv4Addr::new(192, 168, 1, 20);
    let v4_remote = Ipv4Addr::new(203, 0, 113, 7);
    let v6_local: Ipv6Addr = "fd00::20".parse().unwrap();
    let v6_remote: Ipv6Addr = "2001:db8:1::7".parse().unwrap();

    // Seed LAN routes targeting TARGET_IFINDEX (non-XDP-able -> TC redirect handoff XDP_PASS + magic,
    // verifying BOTH XDP TC-handoff cache write fix AND 5-tuple WAN_PIN_CACHE isolation!).
    insert_route4_lan_entry(
        &skel.maps.rt4_lan_map,
        32,
        v4_local,
        Ipv4Addr::new(192, 168, 1, 99),
        LAN_ROUTE_TYPE,
        TARGET_IFINDEX,
        false,
        [0; 6],
    );
    insert_route6_lan_entry(
        &skel.maps.rt6_lan_map,
        128,
        v6_local,
        "fd00::99".parse().unwrap(),
        LAN_ROUTE_TYPE,
        TARGET_IFINDEX,
        false,
        [0; 6],
    );

    // Seed Docker proxy LAN_CACHE entries (is_docker=true, mark=0x0301).
    put_rt4_cache_full(
        &skel.maps.rt4_cache_map,
        LAN_CACHE,
        v4_local,
        v4_remote,
        TARGET_IFINDEX + 1,
        false,
        0x0301,
        true,
        Ipv4Addr::UNSPECIFIED,
        [0; 6],
    );
    put_rt6_cache_full(
        &skel.maps.rt6_cache_map,
        LAN_CACHE,
        v6_local,
        v6_remote,
        TARGET_IFINDEX + 1,
        false,
        0x0301,
        true,
        Ipv6Addr::UNSPECIFIED,
        [0; 6],
    );

    let wrap_with_meta = |pkt: &[u8], mark: u32, chain_id: u32| {
        let mut buf = Vec::with_capacity(XDP_PIPE_META_LEN + pkt.len());
        buf.extend_from_slice(&mark.to_ne_bytes());
        buf.extend_from_slice(&0u32.to_ne_bytes()); // target_ifindex
        buf.extend_from_slice(&chain_id.to_ne_bytes());
        buf.extend_from_slice(pkt);
        buf
    };

    // IPv4 static-NAT UDP inbound (remote:40000 -> local:51820) via XDP TC handoff.
    let mut pkt4 = Vec::new();
    PacketBuilder::ethernet2([0x02, 0, 0, 0, 0, 1], [0x02, 0, 0, 0, 0, 2])
        .ipv4(v4_remote.octets(), v4_local.octets(), 64)
        .udp(40000, 51820)
        .write(&mut pkt4, &[0xAB; 8])
        .unwrap();
    let in4 = wrap_with_meta(&pkt4, INGRESS_STATIC_MARK, 3);
    let mut ctx4 = TestXdpMd {
        data: XDP_PIPE_META_LEN as u32,
        data_end: in4.len() as u32,
        data_meta: 0,
        ingress_ifindex: 0, // kernel defaults to loopback (ifindex 1)
        rx_queue_index: 0,
        egress_ifindex: 0,
    };
    let mut out4 = vec![0u8; in4.len() + 32];
    let r4 = skel
        .progs
        .xdp_wan_route_ingress
        .test_run(ProgramInput {
            data_in: Some(&in4),
            data_out: Some(&mut out4),
            context_in: Some(ctx4.as_mut_bytes()),
            ..Default::default()
        })
        .expect("run xdp_wan_route_ingress v4");
    assert!(
        r4.return_value == XDP_PASS || r4.return_value == XDP_REDIRECT,
        "unexpected xdp v4 return {}",
        r4.return_value
    );
    let pin4 = lookup_rt4_wan_pin(&skel.maps.rt4_conn_map, v4_local, v4_remote, 51820, 40000, 17)
        .expect("xdp_wan_route must populate 5-tuple IPv4 WAN_PIN_CACHE");
    assert_eq!(pin4.ifindex, 1);
    assert_eq!(pin4.mark_value & 0xFFFF, 3, "link_chain_id must be packed in WAN_PIN_CACHE");
    assert!(
        lookup_rt4_cache_value(&skel.maps.rt4_cache_map, WAN_CACHE, v4_local, v4_remote).is_none(),
        "xdp_wan_route must NOT pollute 2-tuple WAN_CACHE when WAN_PIN_CACHE exists"
    );

    // IPv6 static-NAT UDP inbound (remote:40000 -> local:51820).
    let mut pkt6 = Vec::new();
    PacketBuilder::ethernet2([0x02, 0, 0, 0, 0, 1], [0x02, 0, 0, 0, 0, 2])
        .ipv6(v6_remote.octets(), v6_local.octets(), 64)
        .udp(40000, 51820)
        .write(&mut pkt6, &[0xCD; 8])
        .unwrap();
    let in6 = wrap_with_meta(&pkt6, INGRESS_STATIC_MARK, 4);
    let mut ctx6 = TestXdpMd {
        data: XDP_PIPE_META_LEN as u32,
        data_end: in6.len() as u32,
        data_meta: 0,
        ingress_ifindex: 0,
        rx_queue_index: 0,
        egress_ifindex: 0,
    };
    let mut out6 = vec![0u8; in6.len() + 32];
    let r6 = skel
        .progs
        .xdp_wan_route_ingress
        .test_run(ProgramInput {
            data_in: Some(&in6),
            data_out: Some(&mut out6),
            context_in: Some(ctx6.as_mut_bytes()),
            ..Default::default()
        })
        .expect("run xdp_wan_route_ingress v6");
    assert!(
        r6.return_value == XDP_PASS || r6.return_value == XDP_REDIRECT,
        "unexpected xdp v6 return {}",
        r6.return_value
    );
    let pin6 = lookup_rt6_wan_pin(&skel.maps.rt6_conn_map, v6_local, v6_remote, 51820, 40000, 17)
        .expect("xdp_wan_route must populate 5-tuple IPv6 WAN_PIN_CACHE");
    assert_eq!(pin6.ifindex, 1);
    assert_eq!(pin6.mark_value & 0xFFFF, 4);
    assert!(
        lookup_rt6_cache_value(&skel.maps.rt6_cache_map, WAN_CACHE, v6_local, v6_remote).is_none(),
        "xdp_wan_route must NOT pollute 2-tuple IPv6 WAN_CACHE when WAN_PIN_CACHE exists"
    );

    // Verify Docker proxy LAN_CACHE entries remain untouched.
    let lan4 = lookup_rt4_cache_value(&skel.maps.rt4_cache_map, LAN_CACHE, v4_local, v4_remote)
        .expect("v4 Docker LAN_CACHE preserved");
    assert_eq!(lan4.is_docker, 1);
    assert_eq!(lan4.mark_value, 0x0301);
    let lan6 = lookup_rt6_cache_value(&skel.maps.rt6_cache_map, LAN_CACHE, v6_local, v6_remote)
        .expect("v6 Docker LAN_CACHE preserved");
    assert_eq!(lan6.is_docker, 1);
    assert_eq!(lan6.mark_value, 0x0301);
}
