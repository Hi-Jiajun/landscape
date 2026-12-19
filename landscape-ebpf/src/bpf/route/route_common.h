#ifndef __LD_ROUTE_COMMON_H__
#define __LD_ROUTE_COMMON_H__

#include <vmlinux.h>
#include <bpf/bpf_endian.h>

#include "base/landscape.h"

#define WAN_CACHE 0
#define LAN_CACHE 1

#define ROUTE_TYPE_LAN 0
#define ROUTE_TYPE_NEXTHOP 1
#define ROUTE_TYPE_WAN 2

struct route_view {
    u32 l3_offset;
    u8 l3_protocol;
};

static __always_inline int scan_route_packet(struct __sk_buff *skb, u32 l3_offset,
                                             struct route_view *view) {
    if (!view) return TC_ACT_UNSPEC;

    int ret = current_l3_protocol(skb, l3_offset, &view->l3_protocol);
    if (ret != TC_ACT_OK) return ret;

    view->l3_offset = l3_offset;
    return TC_ACT_OK;
}

static __always_inline u16 route_flow_mark_vlan_id(u32 mark_value) {
    return get_flow_vlan_id(get_flow_id(mark_value));
}

/*
 * Check whether a packet (non-GSO or GSO) exceeds the egress interface's
 * configured L3 MTU (`dev->mtu`, returned in `mtu_len` by `bpf_check_mtu`).
 *
 * Non-GSO: comparing `(skb->len - current_l3_offset) > mtu_len` instead of
 * relying on `BPF_MTU_CHK_RET_FRAG_NEEDED` avoids two false-negative gaps:
 *   1. 802.1Q / QinQ VLAN WAN subinterfaces report `dev->hard_header_len` of
 *      18 / 22 bytes, so `bpf_check_mtu`'s `dev->mtu + dev->hard_header_len`
 *      check would let 1493..1496B (or 1493..1500B on QinQ) untagged LAN
 *      packets slip through and get silently dropped at `tc_pppoe`.
 *   2. Raw L3 ingress devices (`current_l3_offset == 0`, e.g. WireGuard/TUN)
 *      carry `skb->len == l3_len`, which would compare against `dev->mtu + 14`
 *      and miss 1493..1500B packets completely.
 *
 * GSO (`skb->gso_segs > 1 || skb->gso_size > 0`):
 *   - Run `bpf_check_mtu(..., BPF_MTU_CHK_SEGS)` for kernel-level GSO segment
 *     validation (`skb_gso_validate_network_len`) plus exact per-segment L3
 *     length check (`l3_hdr_len + l4_hdr_len + skb->gso_size > mtu_len`) across
 *     both TCP and non-TCP (e.g. `SKB_GSO_UDP_L4`) without assuming a PPPoE
 *     8-byte shrink on arbitrary WAN interfaces (preventing an 8-byte MTU
 *     over-allowance on non-PPPoE reduced-MTU WANs while still fast-pathing
 *     MSS-clamped 1492B PPPoE TCP GSO and cleanly triggering kernel PMTU for
 *     oversized segments).
 *
 * Non-existent synthetic test ifindexes return `ret < 0` (`-ENODEV`) and keep
 * redirecting normally. When true, the caller returns `TC_ACT_UNSPEC` BEFORE
 * rewriting MACs or marking forwarded cb so Linux `ip_forward()` /
 * `ip6_forward()` fragments DF=0 IPv4 packets or sends RFC-compliant ICMPv4
 * Frag Needed / ICMPv6 Packet Too Big.
 */
static __always_inline bool tc_exceeds_target_mtu(struct __sk_buff *skb, u32 current_l3_offset,
                                                  u32 target_ifindex, bool is_v6) {
    if (target_ifindex == 0) return false;
    u32 mtu_len = 0;
    long ret = bpf_check_mtu(skb, target_ifindex, &mtu_len, 0, 0);
    if (ret < 0 || mtu_len == 0) return false;

    bool is_gso = skb->gso_segs > 1 || skb->gso_size > 0;
    if (likely(!is_gso)) {
        if (skb->len <= current_l3_offset) return false;
        return (skb->len - current_l3_offset) > mtu_len;
    }

    u32 seg_mtu = 0;
    long seg_ret = bpf_check_mtu(skb, target_ifindex, &seg_mtu, 0, BPF_MTU_CHK_SEGS);
    if (seg_ret == BPF_MTU_CHK_RET_SEGS_TOOBIG || seg_ret == BPF_MTU_CHK_RET_FRAG_NEEDED) {
        return true;
    }

    if (skb->gso_size == 0) return true;

    u8 l4_proto = 0;
    u32 l3_hdr_len = 0;
    if (!is_v6) {
        struct iphdr iph;
        if (bpf_skb_load_bytes(skb, current_l3_offset, &iph, sizeof(iph)) < 0) return true;
        if (iph.ihl < 5) return true;
        l3_hdr_len = ((u32)iph.ihl) * 4U;
        l4_proto = iph.protocol;
    } else {
        struct ipv6hdr ip6h;
        if (bpf_skb_load_bytes(skb, current_l3_offset, &ip6h, sizeof(ip6h)) < 0) return true;
        l4_proto = ip6h.nexthdr;
        l3_hdr_len = sizeof(struct ipv6hdr);
        for (int i = 0; i < 4; i++) {
            if (l3_hdr_len > 256U) return true;
            if (l4_proto == 0 || l4_proto == 43 || l4_proto == 60) {
                u8 hdr[2];
                if (bpf_skb_load_bytes(skb, current_l3_offset + l3_hdr_len, hdr, sizeof(hdr)) < 0)
                    return true;
                l4_proto = hdr[0];
                l3_hdr_len += ((u32)hdr[1] + 1U) * 8U;
            } else if (l4_proto == 44) {
                if (bpf_skb_load_bytes(skb, current_l3_offset + l3_hdr_len, &l4_proto, 1) < 0)
                    return true;
                l3_hdr_len += 8U;
            } else {
                break;
            }
        }
    }

    u32 l4_hdr_len = 0;
    if (l4_proto == IPPROTO_TCP) {
        u8 tcp_doff_byte = 0;
        if (bpf_skb_load_bytes(skb, current_l3_offset + l3_hdr_len + 12U, &tcp_doff_byte, 1) < 0)
            return true;
        l4_hdr_len = ((u32)(tcp_doff_byte >> 4)) * 4U;
        if (l4_hdr_len < sizeof(struct tcphdr)) return true;
    } else if (l4_proto == IPPROTO_UDP) {
        l4_hdr_len = (u32)sizeof(struct udphdr);
    }

    return (l3_hdr_len + l4_hdr_len + skb->gso_size) > mtu_len;
}

#endif /* __LD_ROUTE_COMMON_H__ */
