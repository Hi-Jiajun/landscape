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
 * Check whether a non-GSO packet's L3 length exceeds the egress interface's
 * configured L3 MTU (`dev->mtu`, returned in `mtu_len` by `bpf_check_mtu`).
 *
 * Comparing `(skb->len - current_l3_offset) > mtu_len` instead of relying on
 * `BPF_MTU_CHK_RET_FRAG_NEEDED` avoids two false-negative gaps:
 *   1. 802.1Q / QinQ VLAN WAN subinterfaces report `dev->hard_header_len` of
 *      18 / 22 bytes, so `bpf_check_mtu`'s `dev->mtu + dev->hard_header_len`
 *      check would let 1493..1496B (or 1493..1500B on QinQ) untagged LAN
 *      packets slip through and get silently dropped at `tc_pppoe`.
 *   2. Raw L3 ingress devices (`current_l3_offset == 0`, e.g. WireGuard/TUN)
 *      carry `skb->len == l3_len`, which would compare against `dev->mtu + 14`
 *      and miss 1493..1500B packets completely.
 *
 * Non-existent synthetic test ifindexes return `ret < 0` (`-ENODEV`) and keep
 * redirecting normally. When true, the caller returns `TC_ACT_UNSPEC` BEFORE
 * rewriting MACs or marking forwarded cb so Linux `ip_forward()` /
 * `ip6_forward()` fragments DF=0 IPv4 packets or sends RFC-compliant ICMPv4
 * Frag Needed / ICMPv6 Packet Too Big.
 */
static __always_inline bool tc_exceeds_target_mtu(struct __sk_buff *skb, u32 current_l3_offset,
                                                  u32 target_ifindex) {
    if (target_ifindex == 0 || skb->gso_segs > 1) return false;
    u32 mtu_len = 0;
    long ret = bpf_check_mtu(skb, target_ifindex, &mtu_len, 0, 0);
    if (ret < 0 || mtu_len == 0) return false;
    if (skb->len <= current_l3_offset) return false;
    return (skb->len - current_l3_offset) > mtu_len;
}

#endif /* __LD_ROUTE_COMMON_H__ */
