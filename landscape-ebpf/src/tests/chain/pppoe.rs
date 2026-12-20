use std::mem::MaybeUninit;
use std::os::fd::{AsFd, AsRawFd};

use etherparse::PacketBuilder;
use libbpf_rs::{
    MapCore, MapFlags, ProgramInput,
    skel::{OpenSkel, SkelBuilder as _},
};

use crate::skel::tc_pppoe::types::pppoe_egress_tmpl;

const SESSION_ID: u16 = 0x2233;

fn default_tmpl(session_id: u16) -> pppoe_egress_tmpl {
    pppoe_egress_tmpl {
        dmac: [0x02, 0x11, 0x22, 0x33, 0x44, 0x55],
        smac: [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF],
        eth_proto: 0x8864u16.to_be(),
        ver_type: 0x11,
        code: 0x00,
        session_id: session_id.to_be(),
        ..Default::default()
    }
}

fn build_ipv4_packet() -> Vec<u8> {
    let builder = PacketBuilder::ethernet2(
        [0x02, 0x11, 0x22, 0x33, 0x44, 0x55],
        [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF],
    )
    .ipv4([10, 0, 0, 1], [10, 0, 0, 2], 64)
    .tcp(12345, 443, 0x1000_0000, 8192)
    .syn();
    let payload = [0x11, 0x22, 0x33];
    let mut packet = Vec::with_capacity(builder.size(payload.len()));
    builder.write(&mut packet, &payload).unwrap();
    packet
}

fn build_ipv6_packet() -> Vec<u8> {
    let builder = PacketBuilder::ethernet2(
        [0x02, 0x11, 0x22, 0x33, 0x44, 0x55],
        [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF],
    )
    .ipv6(
        [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
        64,
    )
    .tcp(12345, 443, 0x1000_0000, 8192)
    .syn();
    let payload = [0x11, 0x22, 0x33];
    let mut packet = Vec::with_capacity(builder.size(payload.len()));
    builder.write(&mut packet, &payload).unwrap();
    packet
}

#[test]
fn pppoe_egress_ipv4_adds_pppoe_header() {
    let builder = crate::skel::tc_pppoe::TcPppoeSkelBuilder::default();
    let mut open_object = MaybeUninit::uninit();
    let mut open = builder.open(&mut open_object).unwrap();
    open.maps.rodata_data.as_deref_mut().unwrap().pppoe_tmpl = default_tmpl(SESSION_ID);
    let skel = open.load().unwrap();

    let plain_pkt = build_ipv4_packet();
    let mut output = vec![0u8; plain_pkt.len() + 8];

    skel.progs
        .tc_pppoe_wan_egress_v4
        .test_run(ProgramInput {
            data_in: Some(&plain_pkt),
            data_out: Some(&mut output),
            ..Default::default()
        })
        .expect("test_run tc_pppoe_wan_egress_v4 ipv4");

    assert_eq!(output[12], 0x88);
    assert_eq!(output[13], 0x64);
    assert_eq!(output[14], 0x11);
    assert_eq!(output[15], 0x00);
    assert_eq!(output[16], (SESSION_ID >> 8) as u8);
    assert_eq!(output[17], SESSION_ID as u8);
    assert_eq!(output[20], 0x00);
    assert_eq!(output[21], 0x21);
    assert_eq!(&output[22..plain_pkt.len() + 8], &plain_pkt[14..]);
}

#[test]
fn pppoe_egress_ipv6_adds_pppoe_header() {
    let builder = crate::skel::tc_pppoe::TcPppoeSkelBuilder::default();
    let mut open_object = MaybeUninit::uninit();
    let mut open = builder.open(&mut open_object).unwrap();
    open.maps.rodata_data.as_deref_mut().unwrap().pppoe_tmpl = default_tmpl(SESSION_ID);
    let skel = open.load().unwrap();

    let plain_pkt = build_ipv6_packet();
    let mut output = vec![0u8; plain_pkt.len() + 8];

    skel.progs
        .tc_pppoe_wan_egress_v6
        .test_run(ProgramInput {
            data_in: Some(&plain_pkt),
            data_out: Some(&mut output),
            ..Default::default()
        })
        .expect("test_run tc_pppoe_wan_egress_v6 ipv6");

    assert_eq!(output[12], 0x88);
    assert_eq!(output[13], 0x64);
    assert_eq!(output[14], 0x11);
    assert_eq!(output[15], 0x00);
    assert_eq!(output[16], (SESSION_ID >> 8) as u8);
    assert_eq!(output[17], SESSION_ID as u8);
    assert_eq!(output[20], 0x00);
    assert_eq!(output[21], 0x57);
    assert_eq!(&output[22..plain_pkt.len() + 8], &plain_pkt[14..]);
}

// The non-IP guard moved from the stage up to the chain root: the root
// forks once on the L3 protocol and non-IP packets take no tail call,
// so stage entries only ever see their own family and trust their slot
// (see tc_wan_egress_root.bpf.c / tc_stage.h).
#[test]
fn pppoe_stage_non_ip_is_filtered_by_chain_root() {
    let stage_builder = crate::skel::tc_pppoe::TcPppoeSkelBuilder::default();
    let mut stage_object = MaybeUninit::uninit();
    let mut stage_open = stage_builder.open(&mut stage_object).unwrap();
    stage_open.maps.rodata_data.as_deref_mut().unwrap().pppoe_tmpl = default_tmpl(SESSION_ID);
    let stage = stage_open.load().unwrap();

    let root_builder = crate::skel::tc_wan_egress_root::TcWanEgressRootSkelBuilder::default();
    let mut root_object = MaybeUninit::uninit();
    let root = root_builder.open(&mut root_object).unwrap().load().unwrap();

    // Wire the root's v4 fork slot to the stage, like the chain's tc relink.
    let stage_v4_fd = stage.progs.tc_pppoe_wan_egress_v4.as_fd().as_raw_fd();
    root.maps
        .wan_egress_root_next_stage
        .update(&0u32.to_ne_bytes(), &stage_v4_fd.to_ne_bytes(), MapFlags::ANY)
        .unwrap();

    // Non-IP (ARP): the root must not enter the chain, packet unchanged.
    let arp_pkt = [
        0xFFu8, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x02, 0x11, 0x22, 0x33, 0x44, 0x55, 0x08, 0x06, 0x00,
        0x01, 0x08, 0x00, 0x06, 0x04, 0x00, 0x01, 0x02, 0x11, 0x22, 0x33, 0x44, 0x55, 0xC0, 0xA8,
        0x01, 0x01, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xC0, 0xA8, 0x01, 0x02,
    ]
    .to_vec();
    let original = arp_pkt.clone();
    let mut output = vec![0u8; arp_pkt.len() + 8];

    root.progs
        .tc_wan_egress_root
        .test_run(ProgramInput {
            data_in: Some(&arp_pkt),
            data_out: Some(&mut output),
            ..Default::default()
        })
        .expect("test_run tc_wan_egress_root non-ip");

    assert_eq!(&output[..original.len()], &original[..], "non-IP must bypass the chain");

    // IPv4: the root forks into slot 0 and the stage encapsulates.
    let ip_pkt = build_ipv4_packet();
    let mut enc_out = vec![0u8; ip_pkt.len() + 8];

    root.progs
        .tc_wan_egress_root
        .test_run(ProgramInput {
            data_in: Some(&ip_pkt),
            data_out: Some(&mut enc_out),
            ..Default::default()
        })
        .expect("test_run tc_wan_egress_root ipv4");

    assert_eq!(enc_out[12], 0x88, "encapsulated ethertype 0x8864");
    assert_eq!(enc_out[13], 0x64);
    assert_eq!(&enc_out[22..ip_pkt.len() + 8], &ip_pkt[14..], "payload preserved");
}

#[test]
fn pppoe_session_id_is_set_in_rodata() {
    let builder = crate::skel::tc_pppoe::TcPppoeSkelBuilder::default();
    let mut open_object = MaybeUninit::uninit();
    let mut open = builder.open(&mut open_object).unwrap();
    let rodata = open.maps.rodata_data.as_deref_mut().unwrap();
    rodata.pppoe_tmpl = default_tmpl(SESSION_ID);
    assert_eq!(rodata.pppoe_tmpl.session_id, SESSION_ID.to_be());
    let skel = open.load().unwrap();

    // Verify program loaded: simple test_run on empty data should work.
    // The v4 entry trusts its family slot and encapsulates unconditionally,
    // so leave room for the 8-byte PPPoE header.
    let empty = vec![0u8; 64];
    let mut out = vec![0u8; 64 + 8];
    skel.progs
        .tc_pppoe_wan_egress_v4
        .test_run(ProgramInput {
            data_in: Some(&empty),
            data_out: Some(&mut out),
            ..Default::default()
        })
        .expect("tc_pppoe_wan_egress_v4 test_run");
}

fn build_ipv4_udp_l3_len(l3_len: usize) -> Vec<u8> {
    let payload_len = l3_len - 20 - 8;
    let payload = vec![0x42u8; payload_len];
    let builder = PacketBuilder::ethernet2(
        [0x02, 0x11, 0x22, 0x33, 0x44, 0x55],
        [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF],
    )
    .ipv4([10, 0, 0, 1], [10, 0, 0, 2], 64)
    .udp(12345, 443);
    let mut pkt = Vec::with_capacity(builder.size(payload.len()));
    builder.write(&mut pkt, &payload).unwrap();
    assert_eq!(pkt.len(), 14 + l3_len);
    pkt
}

fn build_ipv6_udp_l3_len(l3_len: usize) -> Vec<u8> {
    let payload_len = l3_len - 40 - 8;
    let payload = vec![0x42u8; payload_len];
    let builder = PacketBuilder::ethernet2(
        [0x02, 0x11, 0x22, 0x33, 0x44, 0x55],
        [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF],
    )
    .ipv6(
        [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
        64,
    )
    .udp(12345, 443);
    let mut pkt = Vec::with_capacity(builder.size(payload.len()));
    builder.write(&mut pkt, &payload).unwrap();
    assert_eq!(pkt.len(), 14 + l3_len);
    pkt
}

#[test]
fn pppoe_egress_enforces_default_1492_mtu_fail_closed() {
    const TC_ACT_UNSPEC: i32 = -1;
    const TC_ACT_SHOT: i32 = 2;

    let builder = crate::skel::tc_pppoe::TcPppoeSkelBuilder::default();
    let mut open_object = MaybeUninit::uninit();
    let mut open = builder.open(&mut open_object).unwrap();
    open.maps.rodata_data.as_deref_mut().unwrap().pppoe_tmpl = default_tmpl(SESSION_ID);
    let skel = open.load().unwrap();

    // IPv4: 1492B L3 encapsulates cleanly; 1493B and 1500B fail-closed with TC_ACT_SHOT.
    let v4_ok = build_ipv4_udp_l3_len(1492);
    let mut out_ok = vec![0u8; v4_ok.len() + 8];
    let r = skel
        .progs
        .tc_pppoe_wan_egress_v4
        .test_run(ProgramInput {
            data_in: Some(&v4_ok),
            data_out: Some(&mut out_ok),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(r.return_value as i32, TC_ACT_UNSPEC);
    assert_eq!(&out_ok[12..14], &[0x88, 0x64]);

    for oversized in [1493usize, 1500] {
        let pkt = build_ipv4_udp_l3_len(oversized);
        let mut out = vec![0u8; pkt.len() + 8];
        let r = skel
            .progs
            .tc_pppoe_wan_egress_v4
            .test_run(ProgramInput {
                data_in: Some(&pkt),
                data_out: Some(&mut out),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(
            r.return_value as i32, TC_ACT_SHOT,
            "oversized IPv4 {oversized}B single packet must fail-closed at PPPoE stage"
        );
    }

    // IPv6: 1492B L3 encapsulates cleanly; 1493B fails closed.
    let v6_ok = build_ipv6_udp_l3_len(1492);
    let mut out6_ok = vec![0u8; v6_ok.len() + 8];
    let r = skel
        .progs
        .tc_pppoe_wan_egress_v6
        .test_run(ProgramInput {
            data_in: Some(&v6_ok),
            data_out: Some(&mut out6_ok),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(r.return_value as i32, TC_ACT_UNSPEC);
    assert_eq!(&out6_ok[12..14], &[0x88, 0x64]);

    let v6_over = build_ipv6_udp_l3_len(1493);
    let mut out6_over = vec![0u8; v6_over.len() + 8];
    let r = skel
        .progs
        .tc_pppoe_wan_egress_v6
        .test_run(ProgramInput {
            data_in: Some(&v6_over),
            data_out: Some(&mut out6_over),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(r.return_value as i32, TC_ACT_SHOT);
}

#[test]
fn pppoe_egress_honors_custom_rodata_pppoe_mtu() {
    const TC_ACT_UNSPEC: i32 = -1;
    const TC_ACT_SHOT: i32 = 2;

    let builder = crate::skel::tc_pppoe::TcPppoeSkelBuilder::default();
    let mut open_object = MaybeUninit::uninit();
    let mut open = builder.open(&mut open_object).unwrap();
    {
        let rodata = open.maps.rodata_data.as_deref_mut().unwrap();
        rodata.pppoe_tmpl = default_tmpl(SESSION_ID);
        rodata.pppoe_mtu = 1480;
    }
    let skel = open.load().unwrap();

    let ok_pkt = build_ipv4_udp_l3_len(1480);
    let mut ok_out = vec![0u8; ok_pkt.len() + 8];
    let r = skel
        .progs
        .tc_pppoe_wan_egress_v4
        .test_run(ProgramInput {
            data_in: Some(&ok_pkt),
            data_out: Some(&mut ok_out),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(r.return_value as i32, TC_ACT_UNSPEC);

    let over_pkt = build_ipv4_udp_l3_len(1481);
    let mut over_out = vec![0u8; over_pkt.len() + 8];
    let r = skel
        .progs
        .tc_pppoe_wan_egress_v4
        .test_run(ProgramInput {
            data_in: Some(&over_pkt),
            data_out: Some(&mut over_out),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(r.return_value as i32, TC_ACT_SHOT);
}

/// `BPF_PROG_TEST_RUN` cannot set `skb_shinfo(skb)->gso_type` because
/// `struct __sk_buff` has no `gso_type` field. Whenever `gso_size > 0`, the
/// synthetic skb fails `bpf_skb_net_grow()`'s `SKB_GSO_UDP_L4` / TCP check
/// with `-ENOTSUPP` (`-524`), so `tc_pppoe_encap()` must fail-closed with
/// `TC_ACT_SHOT` (`2`). Positive and anti-false-positive MTU assertions for
/// real UDP/TCP GSO skbs live in the live-veth integration tests below.
#[test]
fn pppoe_egress_rejects_oversized_udp_gso_and_custom_mtu_tcp_gso() {
    use crate::tests::TestSkb;
    use zerocopy::IntoBytes;

    const TC_ACT_SHOT: i32 = 2;

    let builder = crate::skel::tc_pppoe::TcPppoeSkelBuilder::default();
    let mut open_object = MaybeUninit::uninit();
    let mut open = builder.open(&mut open_object).unwrap();
    {
        let rodata = open.maps.rodata_data.as_deref_mut().unwrap();
        rodata.pppoe_tmpl = default_tmpl(SESSION_ID);
        rodata.pppoe_mtu = 1480;
    }
    let skel = open.load().unwrap();

    // Oversized UDP GSO (20+8+1460=1488 > 1480) fails closed.
    let udp_pkt = build_ipv4_udp_l3_len(200);
    let mut udp_ctx = TestSkb { gso_segs: 2, gso_size: 1460, ..Default::default() };
    let mut out = vec![0u8; udp_pkt.len() + 8];
    let r = skel
        .progs
        .tc_pppoe_wan_egress_v4
        .test_run(ProgramInput {
            data_in: Some(&udp_pkt),
            data_out: Some(&mut out),
            context_in: Some(udp_ctx.as_mut_bytes()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(r.return_value as i32, TC_ACT_SHOT, "oversized UDP GSO must fail-closed");

    // Custom eff_mtu < 1492 TCP GSO (post-8B-shrink 1492B > 1480B) fails closed.
    let tcp_pkt = build_ipv4_packet();
    let mut tcp_ctx = TestSkb { gso_segs: 2, gso_size: 1460, ..Default::default() };
    let mut tcp_out = vec![0u8; tcp_pkt.len() + 8];
    let r = skel
        .progs
        .tc_pppoe_wan_egress_v4
        .test_run(ProgramInput {
            data_in: Some(&tcp_pkt),
            data_out: Some(&mut tcp_out),
            context_in: Some(tcp_ctx.as_mut_bytes()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(
        r.return_value as i32, TC_ACT_SHOT,
        "custom eff_mtu=1480 must fail-closed for oversized IPv4 TCP GSO"
    );

    // Same fail-closed check for IPv6 TCP GSO (40+20+1440-8=1492 > 1480).
    let tcp6_pkt = build_ipv6_packet();
    let mut tcp6_ctx = TestSkb { gso_segs: 2, gso_size: 1440, ..Default::default() };
    let mut tcp6_out = vec![0u8; tcp6_pkt.len() + 8];
    let r6 = skel
        .progs
        .tc_pppoe_wan_egress_v6
        .test_run(ProgramInput {
            data_in: Some(&tcp6_pkt),
            data_out: Some(&mut tcp6_out),
            context_in: Some(tcp6_ctx.as_mut_bytes()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(
        r6.return_value as i32, TC_ACT_SHOT,
        "custom eff_mtu=1480 must fail-closed for oversized IPv6 TCP GSO"
    );

    // In BPF_PROG_TEST_RUN, gso_segs == 0 && gso_size > 0 yields a synthetic skb
    // with gso_type == 0, so both oversized (1460) and fitting (1452) UDP GSO
    // inputs hit -ENOTSUPP inside bpf_skb_net_grow() and must fail closed as
    // TC_ACT_SHOT rather than passing through or corrupting the frame.
    let super_udp_pkt = build_ipv4_udp_l3_len(1500);
    let mut gso0_out = vec![0u8; super_udp_pkt.len() + 8];
    for gso_size in [1460u32, 1452u32] {
        let mut gso0_ctx = TestSkb { gso_segs: 0, gso_size, ..Default::default() };
        let r_gso0 = skel
            .progs
            .tc_pppoe_wan_egress_v4
            .test_run(ProgramInput {
                data_in: Some(&super_udp_pkt),
                data_out: Some(&mut gso0_out),
                context_in: Some(gso0_ctx.as_mut_bytes()),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(
            r_gso0.return_value as i32, TC_ACT_SHOT,
            "BPF_PROG_TEST_RUN gso_segs==0 gso_size={gso_size} (synthetic gso_type=0) must fail-closed"
        );
    }
}

struct PppoeVethEnv {
    // Keep ns-dependent handles strictly before netns guards so Rust drops the
    // veth pair before deleting client_ns/server_ns.
    pair: crate::tests::helper::net::VethPair,
    client_ns: crate::tests::helper::net::NetNsGuard,
    server_ns: crate::tests::helper::net::NetNsGuard,
    host_ifindex: i32,
    peer_ifindex: i32,
}

impl PppoeVethEnv {
    fn new(prefix: &str) -> Self {
        use std::process::Command;

        let run_ok = |cmd: &mut Command, what: &str| {
            let out = cmd.output().expect(what);
            assert!(
                out.status.success(),
                "{what} failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        };

        let client_ns = crate::tests::helper::net::NetNsGuard::create(&format!("{prefix}c"));
        let server_ns = crate::tests::helper::net::NetNsGuard::create(&format!("{prefix}s"));
        let pair = {
            let _e = client_ns.enter();
            crate::tests::helper::net::VethPair::create_with_netns(prefix, &server_ns)
        };
        let host_ifindex = {
            let _e = client_ns.enter();
            let host = pair.host();
            let _ = Command::new("ip").args(["link", "set", "dev", host, "down"]).output();
            run_ok(
                Command::new("ip").args([
                    "link",
                    "set",
                    "dev",
                    host,
                    "address",
                    "02:00:00:00:00:01",
                ]),
                "set client mac",
            );
            run_ok(Command::new("ip").args(["link", "set", "dev", host, "up"]), "client link up");
            run_ok(
                Command::new("ip").args(["addr", "add", "10.77.0.1/24", "dev", host]),
                "assign client ipv4",
            );
            run_ok(
                Command::new("ip").args([
                    "neigh",
                    "replace",
                    "10.77.0.2",
                    "lladdr",
                    "02:00:00:00:00:02",
                    "dev",
                    host,
                ]),
                "add client ipv4 neigh",
            );
            run_ok(
                Command::new("ip").args(["-6", "addr", "add", "fd77::1/64", "dev", host, "nodad"]),
                "assign client ipv6",
            );
            run_ok(
                Command::new("ip").args([
                    "-6",
                    "neigh",
                    "replace",
                    "fd77::2",
                    "lladdr",
                    "02:00:00:00:00:02",
                    "dev",
                    host,
                ]),
                "add client ipv6 neigh",
            );
            let _ = Command::new("sysctl").args(["-w", "net.ipv4.tcp_timestamps=0"]).output();
            pair.host_ifindex() as i32
        };
        let peer_ifindex = {
            let _e = server_ns.enter();
            let peer = pair.peer();
            let _ = Command::new("ip").args(["link", "set", "dev", peer, "down"]).output();
            run_ok(
                Command::new("ip").args([
                    "link",
                    "set",
                    "dev",
                    peer,
                    "address",
                    "02:00:00:00:00:02",
                ]),
                "set server mac",
            );
            run_ok(Command::new("ip").args(["link", "set", "dev", peer, "up"]), "server link up");
            run_ok(
                Command::new("ip").args(["addr", "add", "10.77.0.2/24", "dev", peer]),
                "assign server ipv4",
            );
            run_ok(
                Command::new("ip").args([
                    "neigh",
                    "replace",
                    "10.77.0.1",
                    "lladdr",
                    "02:00:00:00:00:01",
                    "dev",
                    peer,
                ]),
                "add server ipv4 neigh",
            );
            run_ok(
                Command::new("ip").args(["-6", "addr", "add", "fd77::2/64", "dev", peer, "nodad"]),
                "assign server ipv6",
            );
            run_ok(
                Command::new("ip").args([
                    "-6",
                    "neigh",
                    "replace",
                    "fd77::1",
                    "lladdr",
                    "02:00:00:00:00:01",
                    "dev",
                    peer,
                ]),
                "add server ipv6 neigh",
            );
            let _ = Command::new("sysctl").args(["-w", "net.ipv4.tcp_timestamps=0"]).output();
            pair.peer_ifindex() as i32
        };

        Self {
            pair,
            client_ns,
            server_ns,
            host_ifindex,
            peer_ifindex,
        }
    }
}

/// Binds a `TCAttach` handle to its owning `NetNsGuard` so normal returns and
/// panic unwinding always enter the owning namespace before destroying `clsact`.
struct ScopedTcAttach<'a> {
    ns: &'a crate::tests::helper::net::NetNsGuard,
    attach: Option<crate::tests::helper::net::TCAttach>,
}

impl<'a> ScopedTcAttach<'a> {
    fn attach_egress(
        ns: &'a crate::tests::helper::net::NetNsGuard,
        prog: &libbpf_rs::Program,
        ifindex: i32,
    ) -> Self {
        let _e = ns.enter();
        let attach = crate::tests::helper::net::TCAttach::attach_egress(prog, ifindex);
        Self { ns, attach: Some(attach) }
    }

    fn detach(&mut self) {
        let Some(attach) = self.attach.take() else {
            return;
        };
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.ns.enter())) {
            Ok(_e) => drop(attach),
            Err(_) => {
                // Never run TCAttach::drop() outside its owning netns, and never
                // double-panic while unwinding.
                eprintln!(
                    "WARNING: ScopedTcAttach failed to enter owning netns; skipping TCAttach::drop"
                );
                std::mem::forget(attach);
            }
        }
    }
}

impl Drop for ScopedTcAttach<'_> {
    fn drop(&mut self) {
        self.detach();
    }
}

fn load_tc_pppoe_with_mtu(pin_tag: &str, mtu: u16) -> crate::skel::tc_pppoe::TcPppoeSkel<'static> {
    let pin_root = crate::tests::isolated_pin_root(pin_tag);
    let open_obj = Box::leak(Box::new(MaybeUninit::uninit()));
    let mut builder = crate::skel::tc_pppoe::TcPppoeSkelBuilder::default();
    builder.object_builder_mut().pin_root_path(&pin_root).unwrap();
    let mut open = builder.open(open_obj).unwrap();
    {
        let rodata = open.maps.rodata_data.as_deref_mut().unwrap();
        rodata.pppoe_tmpl = default_tmpl(SESSION_ID);
        rodata.pppoe_mtu = mtu;
    }
    open.load().unwrap()
}

fn open_packet_rx(env: &PppoeVethEnv) -> std::os::fd::OwnedFd {
    use std::os::fd::FromRawFd;

    let _e = env.server_ns.enter();
    let raw = unsafe {
        libc::socket(libc::AF_PACKET, libc::SOCK_RAW, (libc::ETH_P_ALL as u16).to_be() as i32)
    };
    assert!(raw >= 0, "create AF_PACKET socket failed: {}", std::io::Error::last_os_error());
    let fd = unsafe { std::os::fd::OwnedFd::from_raw_fd(raw) };
    let sll = libc::sockaddr_ll {
        sll_family: libc::AF_PACKET as u16,
        sll_protocol: (libc::ETH_P_ALL as u16).to_be(),
        sll_ifindex: env.peer_ifindex,
        sll_hatype: 0,
        sll_pkttype: 0,
        sll_halen: 0,
        sll_addr: [0u8; 8],
    };
    let rc = unsafe {
        libc::bind(
            fd.as_raw_fd(),
            &sll as *const _ as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
        )
    };
    assert_eq!(rc, 0, "bind AF_PACKET failed: {}", std::io::Error::last_os_error());
    let tv = libc::timeval { tv_sec: 0, tv_usec: 300_000 };
    let rc = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            &tv as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        )
    };
    assert_eq!(rc, 0, "set SO_RCVTIMEO failed: {}", std::io::Error::last_os_error());
    let _ = env.pair.peer();
    fd
}

struct CapturedPppoeFrame {
    wire_len: usize,
    pppoe_len: u16,
}

fn capture_pppoe_frames(
    rx: &std::os::fd::OwnedFd,
    is_v6: bool,
    expected_proto: u8,
    expected_dport: u16,
    max_wait: std::time::Duration,
) -> (Vec<CapturedPppoeFrame>, usize) {
    let expected_ppp_proto = if is_v6 { 0x0057u16 } else { 0x0021u16 };
    let expected_plain_eth = if is_v6 { 0x86ddu16 } else { 0x0800u16 };
    let min_l3_len = if is_v6 { 40usize } else { 20usize };
    let match_dport = |ip: &[u8]| -> Option<u16> {
        if is_v6 {
            if ip.len() >= 40 + 4 && ip[6] == expected_proto {
                return Some(u16::from_be_bytes([ip[42], ip[43]]));
            }
        } else {
            let ihl = ((ip[0] & 0x0f) as usize) * 4;
            if ip.len() >= ihl + 4 && ip[9] == expected_proto {
                return Some(u16::from_be_bytes([ip[ihl + 2], ip[ihl + 3]]));
            }
        }
        None
    };

    let start = std::time::Instant::now();
    let mut buf = [0u8; 65536];
    let mut matched = Vec::new();
    let mut plain_matching = 0usize;

    while start.elapsed() < max_wait {
        let n = unsafe {
            libc::recv(rx.as_raw_fd(), buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0)
        };
        if n <= 0 {
            continue;
        }
        let n = n as usize;
        if n < 14 {
            continue;
        }
        let eth_type = u16::from_be_bytes([buf[12], buf[13]]);
        if eth_type == 0x8864 && n >= 22 + min_l3_len {
            let sid = u16::from_be_bytes([buf[16], buf[17]]);
            let pppoe_len = u16::from_be_bytes([buf[18], buf[19]]);
            let ppp_proto = u16::from_be_bytes([buf[20], buf[21]]);
            if buf[14] != 0x11
                || buf[15] != 0x00
                || sid != SESSION_ID
                || ppp_proto != expected_ppp_proto
            {
                continue;
            }
            if match_dport(&buf[22..n]) == Some(expected_dport) {
                matched.push(CapturedPppoeFrame { wire_len: n, pppoe_len });
            }
        } else if eth_type == expected_plain_eth
            && n >= 14 + min_l3_len
            && match_dport(&buf[14..n]) == Some(expected_dport)
            && n > 100
        {
            plain_matching += 1;
        }
    }

    (matched, plain_matching)
}

fn send_udp_gso_3000b(env: &PppoeVethEnv, is_v6: bool, dport: u16, segment_size: i32) {
    use std::net::{IpAddr, SocketAddr, UdpSocket};
    use std::os::fd::AsRawFd;

    const SOL_UDP: libc::c_int = 17;
    const UDP_SEGMENT: libc::c_int = 103;

    let bind_ip: IpAddr = if is_v6 { "fd77::1".parse().unwrap() } else { [10, 77, 0, 1].into() };
    let dst_ip: IpAddr = if is_v6 { "fd77::2".parse().unwrap() } else { [10, 77, 0, 2].into() };

    let _e = env.client_ns.enter();
    let sock = UdpSocket::bind(SocketAddr::new(bind_ip, 0)).expect("bind udp client");
    let rc = unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            SOL_UDP,
            UDP_SEGMENT,
            &segment_size as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    assert_eq!(rc, 0, "setsockopt UDP_SEGMENT={segment_size} failed");
    let payload = vec![0x5au8; 3000];
    let sent = sock.send_to(&payload, SocketAddr::new(dst_ip, dport)).expect("sendto udp gso");
    assert_eq!(sent, payload.len());
}

fn capture_udp_gso_case(
    env: &PppoeVethEnv,
    tag: &str,
    is_v6: bool,
    pppoe_mtu: u16,
    dport: u16,
    segment_size: i32,
) -> (Vec<CapturedPppoeFrame>, usize) {
    let skel = load_tc_pppoe_with_mtu(tag, pppoe_mtu);
    let rx = open_packet_rx(env);
    let prog =
        if is_v6 { &skel.progs.tc_pppoe_wan_egress_v6 } else { &skel.progs.tc_pppoe_wan_egress_v4 };
    let mut attach = ScopedTcAttach::attach_egress(&env.client_ns, prog, env.host_ifindex);
    send_udp_gso_3000b(env, is_v6, dport, segment_size);
    let res = capture_pppoe_frames(&rx, is_v6, 17, dport, std::time::Duration::from_millis(600));
    attach.detach();
    drop(skel);
    res
}

fn capture_tcp_gso_case(
    env: &PppoeVethEnv,
    tag: &str,
    is_v6: bool,
    pppoe_mtu: u16,
    port: u16,
    mss: i32,
) -> (Vec<CapturedPppoeFrame>, usize) {
    use std::io::Write;
    use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
    use std::os::fd::AsRawFd;

    let set_mss = |fd: i32, mss_val: i32| {
        let rc = unsafe {
            libc::setsockopt(
                fd,
                libc::IPPROTO_TCP,
                libc::TCP_MAXSEG,
                &mss_val as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        assert_eq!(rc, 0, "setsockopt TCP_MAXSEG={mss_val} failed");
    };

    let server_ip: IpAddr = if is_v6 { "fd77::2".parse().unwrap() } else { [10, 77, 0, 2].into() };
    let server_addr = SocketAddr::new(server_ip, port);
    let domain = if is_v6 { socket2::Domain::IPV6 } else { socket2::Domain::IPV4 };

    // Complete the 3-way handshake before attaching tc_pppoe so SYN/ACK stay plain IP.
    let listener = {
        let _e = env.server_ns.enter();
        let l = TcpListener::bind(server_addr).expect("bind tcp listener");
        set_mss(l.as_raw_fd(), mss);
        l
    };
    let mut client = {
        let _e = env.client_ns.enter();
        let sock =
            socket2::Socket::new(domain, socket2::Type::STREAM, None).expect("create tcp client");
        set_mss(sock.as_raw_fd(), mss);
        sock.connect_timeout(&server_addr.into(), std::time::Duration::from_secs(3))
            .expect("connect tcp server");
        let s: TcpStream = sock.into();
        s.set_nodelay(true).expect("set TCP_NODELAY");
        s
    };
    let (_accepted, _) = listener.accept().expect("accept tcp client");

    let skel = load_tc_pppoe_with_mtu(tag, pppoe_mtu);
    let rx = open_packet_rx(env);
    let prog =
        if is_v6 { &skel.progs.tc_pppoe_wan_egress_v6 } else { &skel.progs.tc_pppoe_wan_egress_v4 };
    let mut attach = ScopedTcAttach::attach_egress(&env.client_ns, prog, env.host_ifindex);
    let payload = vec![0x42u8; 32 * 1024];
    let _ = client.write(&payload).expect("write tcp gso payload");
    let res = capture_pppoe_frames(&rx, is_v6, 6, port, std::time::Duration::from_millis(600));
    attach.detach();
    drop(client);
    drop(_accepted);
    drop(listener);
    drop(skel);
    res
}

#[test]
#[ignore = "requires root, veth pairs, and bpf_skb_pppoe_encap kfunc; run with --include-ignored"]
fn pppoe_scoped_tc_attach_unwind_preserves_caller_clsact() {
    use std::process::Command;

    let env = PppoeVethEnv::new("pgra");
    // Simulate a host/caller netns holding a veth with the exact same ifindex and
    // an active clsact qdisc.
    let caller_ns = crate::tests::helper::net::NetNsGuard::create("pgro");
    let caller_pair = {
        let _e = caller_ns.enter();
        crate::tests::helper::net::VethPair::create("pgov")
    };
    let (caller_dev, caller_ifindex) = {
        let _e = caller_ns.enter();
        if caller_pair.host_ifindex() as i32 == env.host_ifindex {
            (caller_pair.host(), caller_pair.host_ifindex() as i32)
        } else {
            (caller_pair.peer(), caller_pair.peer_ifindex() as i32)
        }
    };
    assert_eq!(
        caller_ifindex, env.host_ifindex,
        "simulated caller veth must share ifindex with client_ns to test cross-netns safety"
    );

    let show_qdisc = |ns: &crate::tests::helper::net::NetNsGuard, dev: &str| {
        let _e = ns.enter();
        let out =
            Command::new("tc").args(["qdisc", "show", "dev", dev]).output().expect("tc qdisc show");
        assert!(
            out.status.success(),
            "tc qdisc show {dev} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    let show_filter = |ns: &crate::tests::helper::net::NetNsGuard, dev: &str| {
        let _e = ns.enter();
        let out = Command::new("tc")
            .args(["filter", "show", "dev", dev, "egress"])
            .output()
            .expect("tc filter show egress");
        assert!(
            out.status.success(),
            "tc filter show {dev} egress failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    };

    let skel = load_tc_pppoe_with_mtu("pppoe-scoped-unwind", 1480);
    let mut caller_attach = ScopedTcAttach::attach_egress(
        &caller_ns,
        &skel.progs.tc_pppoe_wan_egress_v6,
        caller_ifindex,
    );
    let caller_filter_before = show_filter(&caller_ns, caller_dev);
    assert!(
        show_qdisc(&caller_ns, caller_dev).contains("clsact"),
        "caller clsact precondition missing"
    );
    assert!(caller_filter_before.contains("bpf"), "caller egress bpf filter precondition missing");

    // 1) Panic unwind while current thread is inside caller_ns must only detach
    //    the egress filter in client_ns, never the filter or clsact in caller_ns.
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _e = caller_ns.enter();
        let _attach = ScopedTcAttach::attach_egress(
            &env.client_ns,
            &skel.progs.tc_pppoe_wan_egress_v4,
            env.host_ifindex,
        );
        assert!(
            show_qdisc(&env.client_ns, env.pair.host()).contains("clsact"),
            "client clsact should exist while attached"
        );
        assert!(
            show_filter(&env.client_ns, env.pair.host()).contains("bpf"),
            "client egress bpf filter should exist while attached"
        );
        panic!("simulated panic while holding ScopedTcAttach");
    }));
    assert!(res.is_err(), "expected simulated panic");
    assert!(
        show_qdisc(&caller_ns, caller_dev).contains("clsact"),
        "ScopedTcAttach unwind must NOT destroy clsact in caller netns with identical ifindex"
    );
    assert_eq!(
        show_filter(&caller_ns, caller_dev),
        caller_filter_before,
        "ScopedTcAttach unwind must NOT detach egress filter in caller netns"
    );
    assert!(
        !show_filter(&env.client_ns, env.pair.host()).contains("bpf"),
        "ScopedTcAttach unwind must detach egress bpf filter in client_ns"
    );

    // 2) Repeated detach() followed by Drop must be safely idempotent and preserve caller state.
    {
        let _e = caller_ns.enter();
        let mut attach = ScopedTcAttach::attach_egress(
            &env.client_ns,
            &skel.progs.tc_pppoe_wan_egress_v4,
            env.host_ifindex,
        );
        assert!(
            show_filter(&env.client_ns, env.pair.host()).contains("bpf"),
            "client egress bpf filter should re-attach cleanly"
        );
        attach.detach();
        attach.detach();
    }
    assert!(
        show_qdisc(&caller_ns, caller_dev).contains("clsact"),
        "repeated detach()/drop must preserve caller clsact"
    );
    assert_eq!(
        show_filter(&caller_ns, caller_dev),
        caller_filter_before,
        "repeated detach()/drop must preserve caller egress bpf filter"
    );
    assert!(
        !show_filter(&env.client_ns, env.pair.host()).contains("bpf"),
        "client egress bpf filter must be removed after detach()"
    );

    caller_attach.detach();
    drop(caller_attach);
    drop(skel);
    drop(caller_pair);
    drop(caller_ns);
}

#[test]
#[ignore = "requires root, veth pairs, and bpf_skb_pppoe_encap kfunc; run with --include-ignored"]
fn pppoe_egress_veth_udp_gso_enforces_mtu_positively_and_negatively() {
    let env = PppoeVethEnv::new("pgud");

    // 1) UDP_SEGMENT=1452 -> L3 segment 20+8+1452=1480B:
    //    - pppoe_mtu=1480 MUST pass and deliver 3 PPPoE frames (1482/1482/126).
    let (ok_1480, plain_ok) =
        capture_udp_gso_case(&env, "pppoe-udp-ok-1480", false, 1480, 9443, 1452);
    assert_eq!(plain_ok, 0, "encapsulated UDP GSO must not leak plain IPv4");
    let lens_ok: Vec<u16> = ok_1480.iter().map(|f| f.pppoe_len).collect();
    let wires_ok: Vec<usize> = ok_1480.iter().map(|f| f.wire_len).collect();
    assert_eq!(lens_ok, vec![1482, 1482, 126], "expected 3 PPPoE UDP segments for 1452B GSO");
    assert_eq!(wires_ok, vec![1502, 1502, 146], "expected wire lengths for 1452B GSO");

    //    - Same UDP_SEGMENT=1452 under pppoe_mtu=1479 MUST be dropped (TC_ACT_SHOT).
    let (drop_1479, plain_1479) =
        capture_udp_gso_case(&env, "pppoe-udp-drop-1479", false, 1479, 9444, 1452);
    assert_eq!(plain_1479, 0, "dropped UDP GSO must not leak plain IPv4");
    assert!(drop_1479.is_empty(), "1480B UDP GSO segment must be dropped when pppoe_mtu=1479");

    // 2) Anti-false-positive pair: UDP_SEGMENT=1460 -> L3 segment 20+8+1460=1488B:
    //    - pppoe_mtu=1480 MUST drop (0 frames).
    let (drop_1488, plain_1488) =
        capture_udp_gso_case(&env, "pppoe-udp-drop-1488", false, 1480, 9445, 1460);
    assert_eq!(plain_1488, 0, "dropped 1488B UDP GSO must not leak plain IPv4");
    assert!(drop_1488.is_empty(), "1488B UDP GSO segment must be dropped when pppoe_mtu=1480");

    //    - Relaxing pppoe_mtu to 1488 with the exact same UDP_SEGMENT=1460 MUST pass (3 frames).
    let (pass_1488, plain_pass_1488) =
        capture_udp_gso_case(&env, "pppoe-udp-pass-1488", false, 1488, 9446, 1460);
    assert_eq!(plain_pass_1488, 0, "encapsulated 1488B UDP GSO must not leak plain IPv4");
    let lens_1488: Vec<u16> = pass_1488.iter().map(|f| f.pppoe_len).collect();
    assert_eq!(
        lens_1488,
        vec![1490, 1490, 110],
        "same 1460B UDP_SEGMENT must pass once pppoe_mtu is relaxed to 1488"
    );
}

#[test]
#[ignore = "requires root, veth pairs, and bpf_skb_pppoe_encap kfunc; run with --include-ignored"]
fn pppoe_egress_veth_tcp_gso_enforces_custom_mtu_positively_and_negatively() {
    let env = PppoeVethEnv::new("pgtc");

    // 1) MSS=1460 (no TCP timestamps -> L3 segment 20+20+1460=1500B, post-8B-shrink 1492B):
    //    - pppoe_mtu=1480 MUST drop (1492 > 1480).
    let (drop_1480, plain_drop) =
        capture_tcp_gso_case(&env, "pppoe-tcp-drop-1480", false, 1480, 19443, 1460);
    assert_eq!(plain_drop, 0, "dropped TCP GSO must not leak plain IPv4");
    assert!(
        drop_1480.is_empty(),
        "MSS=1460 TCP GSO (post-shrink 1492B) must be dropped when pppoe_mtu=1480"
    );

    //    - Same MSS=1460 under pppoe_mtu=1492 MUST pass (proves kernel emitted real GSO superpacket,
    //      since a non-GSO 1500B frame would be rejected against 1492).
    let (pass_1492, plain_pass) =
        capture_tcp_gso_case(&env, "pppoe-tcp-pass-1492", false, 1492, 19444, 1460);
    assert_eq!(plain_pass, 0, "encapsulated TCP GSO must not leak plain IPv4");
    assert!(pass_1492.len() >= 2, "expected multiple PPPoE TCP segments for MSS=1460 @ mtu=1492");
    assert!(
        pass_1492.iter().all(|f| f.pppoe_len <= 1494),
        "all PPPoE TCP segments must fit within pppoe_mtu=1492 (+2B PPP proto): {:?}",
        pass_1492.iter().map(|f| f.pppoe_len).collect::<Vec<_>>()
    );
    assert!(
        pass_1492.iter().any(|f| f.pppoe_len == 1494),
        "expected at least one full-size 1492B L3 PPPoE TCP segment (pppoe_len=1494)"
    );

    // 2) Custom pppoe_mtu=1480 with MSS=1448 (L3 segment 1488B, post-8B-shrink 1480B <= 1480B):
    //    MUST pass (non-GSO 1488B would be rejected, proving real custom-MTU TCP GSO handling).
    let (pass_1480, plain_custom) =
        capture_tcp_gso_case(&env, "pppoe-tcp-pass-1480", false, 1480, 19445, 1448);
    assert_eq!(plain_custom, 0, "encapsulated custom-MTU TCP GSO must not leak plain IPv4");
    assert!(
        pass_1480.len() >= 2,
        "expected multiple PPPoE TCP segments for MSS=1448 @ pppoe_mtu=1480"
    );
    assert!(
        pass_1480.iter().all(|f| f.pppoe_len <= 1482),
        "all custom-MTU PPPoE TCP segments must fit within pppoe_mtu=1480 (+2B PPP proto): {:?}",
        pass_1480.iter().map(|f| f.pppoe_len).collect::<Vec<_>>()
    );
    assert!(
        pass_1480.iter().any(|f| f.pppoe_len == 1482),
        "expected at least one full-size 1480B L3 PPPoE TCP segment (pppoe_len=1482)"
    );
}

#[test]
#[ignore = "requires root, veth pairs, and bpf_skb_pppoe_encap kfunc; run with --include-ignored"]
fn pppoe_egress_veth_udp_gso_v6_enforces_mtu_positively_and_negatively() {
    let env = PppoeVethEnv::new("pgu6");

    // 1) UDP_SEGMENT=1432 -> IPv6 L3 segment 40+8+1432=1480B:
    //    - pppoe_mtu=1480 MUST pass and deliver 3 PPPoE IPv6 frames (1482/1482/186).
    let (ok_1480, plain_ok) =
        capture_udp_gso_case(&env, "pppoe-udp6-ok-1480", true, 1480, 9543, 1432);
    assert_eq!(plain_ok, 0, "encapsulated IPv6 UDP GSO must not leak plain IPv6");
    let lens_ok: Vec<u16> = ok_1480.iter().map(|f| f.pppoe_len).collect();
    let wires_ok: Vec<usize> = ok_1480.iter().map(|f| f.wire_len).collect();
    assert_eq!(lens_ok, vec![1482, 1482, 186], "expected 3 PPPoE IPv6 UDP segments for 1432B GSO");
    assert_eq!(wires_ok, vec![1502, 1502, 206], "expected wire lengths for IPv6 1432B GSO");

    //    - Same UDP_SEGMENT=1432 under pppoe_mtu=1479 MUST be dropped (TC_ACT_SHOT).
    let (drop_1479, plain_1479) =
        capture_udp_gso_case(&env, "pppoe-udp6-drop-1479", true, 1479, 9544, 1432);
    assert_eq!(plain_1479, 0, "dropped IPv6 UDP GSO must not leak plain IPv6");
    assert!(drop_1479.is_empty(), "1480B IPv6 UDP GSO segment must be dropped when pppoe_mtu=1479");

    // 2) Anti-false-positive pair: UDP_SEGMENT=1440 -> IPv6 L3 segment 40+8+1440=1488B:
    //    - pppoe_mtu=1480 MUST drop (0 frames).
    let (drop_1488, plain_1488) =
        capture_udp_gso_case(&env, "pppoe-udp6-drop-1488", true, 1480, 9545, 1440);
    assert_eq!(plain_1488, 0, "dropped 1488B IPv6 UDP GSO must not leak plain IPv6");
    assert!(drop_1488.is_empty(), "1488B IPv6 UDP GSO segment must be dropped when pppoe_mtu=1480");

    //    - Relaxing pppoe_mtu to 1488 with the exact same UDP_SEGMENT=1440 MUST pass (3 frames).
    let (pass_1488, plain_pass_1488) =
        capture_udp_gso_case(&env, "pppoe-udp6-pass-1488", true, 1488, 9546, 1440);
    assert_eq!(plain_pass_1488, 0, "encapsulated 1488B IPv6 UDP GSO must not leak plain IPv6");
    let lens_1488: Vec<u16> = pass_1488.iter().map(|f| f.pppoe_len).collect();
    let wires_1488: Vec<usize> = pass_1488.iter().map(|f| f.wire_len).collect();
    assert_eq!(
        lens_1488,
        vec![1490, 1490, 170],
        "same 1440B IPv6 UDP_SEGMENT must pass once pppoe_mtu is relaxed to 1488"
    );
    assert_eq!(
        wires_1488,
        vec![1510, 1510, 190],
        "expected wire lengths for relaxed IPv6 1440B GSO"
    );
}

#[test]
#[ignore = "requires root, veth pairs, and bpf_skb_pppoe_encap kfunc; run with --include-ignored"]
fn pppoe_egress_veth_tcp_gso_v6_enforces_custom_mtu_positively_and_negatively() {
    let env = PppoeVethEnv::new("pgt6");

    // 1) MSS=1440 (no TCP timestamps -> IPv6 L3 segment 40+20+1440=1500B, post-8B-shrink 1492B):
    //    - pppoe_mtu=1480 MUST drop (1492 > 1480).
    let (drop_1480, plain_drop) =
        capture_tcp_gso_case(&env, "pppoe-tcp6-drop-1480", true, 1480, 19543, 1440);
    assert_eq!(plain_drop, 0, "dropped IPv6 TCP GSO must not leak plain IPv6");
    assert!(
        drop_1480.is_empty(),
        "MSS=1440 IPv6 TCP GSO (post-shrink 1492B) must be dropped when pppoe_mtu=1480"
    );

    //    - Same MSS=1440 under pppoe_mtu=1492 MUST pass (proves kernel emitted real GSO superpacket,
    //      since a non-GSO 1500B frame would be rejected against 1492).
    let (pass_1492, plain_pass) =
        capture_tcp_gso_case(&env, "pppoe-tcp6-pass-1492", true, 1492, 19544, 1440);
    assert_eq!(plain_pass, 0, "encapsulated IPv6 TCP GSO must not leak plain IPv6");
    assert!(
        pass_1492.len() >= 2,
        "expected multiple PPPoE IPv6 TCP segments for MSS=1440 @ mtu=1492"
    );
    assert!(
        pass_1492.iter().all(|f| f.pppoe_len <= 1494),
        "all PPPoE IPv6 TCP segments must fit within pppoe_mtu=1492 (+2B PPP proto): {:?}",
        pass_1492.iter().map(|f| f.pppoe_len).collect::<Vec<_>>()
    );
    assert!(
        pass_1492.iter().any(|f| f.pppoe_len == 1494),
        "expected at least one full-size 1492B L3 PPPoE IPv6 TCP segment (pppoe_len=1494)"
    );

    // 2) Custom pppoe_mtu=1480 with MSS=1428 (L3 segment 1488B, post-8B-shrink 1480B <= 1480B):
    //    MUST pass (non-GSO 1488B would be rejected, proving real custom-MTU IPv6 TCP GSO handling).
    let (pass_1480, plain_custom) =
        capture_tcp_gso_case(&env, "pppoe-tcp6-pass-1480", true, 1480, 19545, 1428);
    assert_eq!(plain_custom, 0, "encapsulated custom-MTU IPv6 TCP GSO must not leak plain IPv6");
    assert!(
        pass_1480.len() >= 2,
        "expected multiple PPPoE IPv6 TCP segments for MSS=1428 @ pppoe_mtu=1480"
    );
    assert!(
        pass_1480.iter().all(|f| f.pppoe_len <= 1482),
        "all custom-MTU PPPoE IPv6 TCP segments must fit within pppoe_mtu=1480 (+2B PPP proto): {:?}",
        pass_1480.iter().map(|f| f.pppoe_len).collect::<Vec<_>>()
    );
    assert!(
        pass_1480.iter().any(|f| f.pppoe_len == 1482),
        "expected at least one full-size 1480B L3 PPPoE IPv6 TCP segment (pppoe_len=1482)"
    );
}
