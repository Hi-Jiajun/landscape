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
 * GSO (`skb->gso_segs > 1`):
 *   - Non-TCP GSO (e.g. `SKB_GSO_UDP_L4`) keeps `gso_size` fixed across PPPoE
 *     encap (`BPF_F_ADJ_ROOM_FIXED_GSO`); check both `BPF_MTU_CHK_SEGS` and
 *     per-segment L3 length so oversized UDP GSO falls back to the kernel
 *     stack instead of hitting silent `TC_ACT_SHOT` at `tc_pppoe`.
 *   - TCP GSO shrinks `gso_size` by 8B in `bpf_skb_pppoe_encap(..., flags=0)`,
 *     so standard 1500B TCP GSO fits a 1492B PPPoE WAN; check post-shrink
 *     segment L3 length so custom `dev->mtu < 1492` also falls back cleanly.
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

    if (likely(skb->gso_segs <= 1)) {
        if (skb->len <= current_l3_offset) return false;
        return (skb->len - current_l3_offset) > mtu_len;
    }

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

    if (l4_proto == IPPROTO_TCP) {
        u8 tcp_doff_byte = 0;
        if (bpf_skb_load_bytes(skb, current_l3_offset + l3_hdr_len + 12U, &tcp_doff_byte, 1) < 0)
            return true;
        u32 tcp_hdr_len = ((u32)(tcp_doff_byte >> 4)) * 4U;
        if (tcp_hdr_len < sizeof(struct tcphdr)) return true;
        if (skb->gso_size <= 8U) return true;
        u32 post_shrink_gso = skb->gso_size - 8U;
        return (l3_hdr_len + tcp_hdr_len + post_shrink_gso) > mtu_len;
    }

    u32 seg_mtu = 0;
    long seg_ret = bpf_check_mtu(skb, target_ifindex, &seg_mtu, 0, BPF_MTU_CHK_SEGS);
    if (seg_ret == BPF_MTU_CHK_RET_SEGS_TOOBIG || seg_ret == BPF_MTU_CHK_RET_FRAG_NEEDED) {
        return true;
    }
    u32 l4_hdr_len = (l4_proto == IPPROTO_UDP) ? (u32)sizeof(struct udphdr) : 0U;
    if (skb->gso_size == 0) return true;
    return (l3_hdr_len + l4_hdr_len + skb->gso_size) > mtu_len;
}

#endif /* __LD_ROUTE_COMMON_H__ */
