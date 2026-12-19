#include <vmlinux.h>

#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#include "base/landscape.h"
#include "route/wan_ip.h"
#include "base/dummy.h"

#include "chain/xdp_meta.h"
#include "chain/redirect_able.h"
#include "chain/xdp_wan_maps.h"
#include "chain/xdp_lan_maps.h"

#include "route/flow4_maps.h"
#include "route/flow6_maps.h"
#include "route/route4_cache.h"
#include "route/route4_context.h"
#include "route/route4_lan.h"
#include "route/route4_slot.h"
#include "route/route6_cache.h"
#include "route/route6_context.h"
#include "route/route6_lan.h"
#include "route/route6_slot.h"
#include "route/xdp_route_read.h"

#include "route/flow_match.h"
#include "neigh/neigh_ip4.h"
#include "neigh/neigh_ip6.h"

char LICENSE[] SEC("license") = "GPL";

// ── is_current_wan_packet: skb->ingress_ifindex → ctx->ingress_ifindex ──

static __always_inline int xdp_route4_is_current_wan_packet(struct xdp_md *ctx,
                                                            struct route4_context *context) {
    struct wan_ip_info_key key = {};
    key.ifindex = ctx->ingress_ifindex;
    key.l3_protocol = LANDSCAPE_IPV4_TYPE;

    struct wan_ip_info_value *wan_info = bpf_map_lookup_elem(&wan_ip_binding, &key);
    if (wan_info != NULL && wan_info->addr.in6_u.u6_addr32[0] == context->daddr) return XDP_PASS;
    return 0;
}

static __always_inline int xdp_route6_is_current_wan_packet(struct xdp_md *ctx,
                                                            struct route6_context *context) {
    struct wan_ip_info_key key = {};
    key.ifindex = ctx->ingress_ifindex;
    key.l3_protocol = LANDSCAPE_IPV6_TYPE;

    struct wan_ip_info_value *wan_info = bpf_map_lookup_elem(&wan_ip_binding, &key);
    if (wan_info != NULL && ip_addr_equal_x(&wan_info->addr, &context->daddr)) return XDP_PASS;
    return 0;
}

// ── lan_redirect_check_in_wan: lan_map lookup with MAC resolution via cache or FIB ──

static __always_inline int xdp_route4_lan_redirect_check_in_wan(struct xdp_md *ctx,
                                                                struct route4_context *context,
                                                                struct xdp_pipe_meta *meta) {
    struct route4_lan_key lan_key = {.prefixlen = 32, .addr = context->daddr};
    struct mac_key_v4 mac_key = {.addr = context->daddr};
    struct mac_value_v4 *mac_val;

    // ① lan_map lookup (existing user-configured routes)
    struct route4_lan_info *lan_info = bpf_map_lookup_elem(&rt4_lan_map, &lan_key);
    if (lan_info == NULL) {
        return XDP_ABORTED;
    }

    if (lan_info->route_type == ROUTE_TYPE_WAN) {
        return XDP_PASS;
    }

    if (lan_info->ifindex == ctx->ingress_ifindex) {
        return XDP_PASS;
    }
    if (lan_info->route_type == ROUTE_TYPE_LAN && lan_info->addr == context->daddr) {
        return XDP_PASS;
    }

    if (!lan_info->has_mac) {
        return xdp_redirect_or_tc_handoff(ctx, lan_info->ifindex, meta->mark, 0);
    }

    mac_key.addr = lan_info->route_type == ROUTE_TYPE_NEXTHOP ? lan_info->addr : context->daddr;
    mac_val = bpf_map_lookup_elem(&ip_mac_v4, &mac_key);
    if (mac_val) {
        void *data = (void *)(long)ctx->data;
        void *data_end = (void *)(long)ctx->data_end;
        struct ethhdr *eth = data;
        if ((void *)(eth + 1) > data_end) return XDP_PASS;
        __builtin_memcpy(eth->h_dest, mac_val->mac, 6);
        __builtin_memcpy(eth->h_source, lan_info->mac_addr, 6);
        return xdp_redirect_or_tc_handoff(ctx, lan_info->ifindex, meta->mark, 0);
    }

    // fib_lookup to fill MAC when neighbor cache missed
    struct bpf_fib_lookup fib = {};
    fib.family = AF_INET;
    fib.tot_len = sizeof(struct iphdr);
    fib.ipv4_src = context->saddr;
    fib.ipv4_dst = context->daddr;
    fib.ifindex = ctx->ingress_ifindex;

    int rc = bpf_fib_lookup(ctx, &fib, sizeof(fib), 0);
    if (rc == BPF_FIB_LKUP_RET_SUCCESS) {
        if (fib.ifindex == ctx->ingress_ifindex) return XDP_PASS;

        struct mac_value_v4 new_val = {};
        new_val.ifindex = fib.ifindex;
        new_val.proto = ETH_IPV4;
        __builtin_memcpy(new_val.mac, fib.dmac, 6);
        __builtin_memcpy(new_val.dev_mac, fib.smac, 6);
        bpf_map_update_elem(&ip_mac_v4, &mac_key, &new_val, BPF_ANY);

        void *data = (void *)(long)ctx->data;
        void *data_end = (void *)(long)ctx->data_end;
        struct ethhdr *eth = data;
        if ((void *)(eth + 1) > data_end) return XDP_PASS;
        __builtin_memcpy(eth->h_dest, fib.dmac, 6);
        __builtin_memcpy(eth->h_source, fib.smac, 6);
        return xdp_redirect_or_tc_handoff(ctx, fib.ifindex, meta->mark, 0);
    }

    return xdp_redirect_or_tc_handoff(ctx, lan_info->ifindex, meta->mark, 0);
}

static __always_inline int xdp_route6_lan_redirect_check_in_wan(struct xdp_md *ctx,
                                                                struct route6_context *context,
                                                                struct xdp_pipe_meta *meta) {
    struct route6_lan_key lan_key = {.prefixlen = 128};
    struct mac_key_v6 mac_key = {};
    struct mac_value_v6 *mac_val;
    COPY_ADDR_FROM(lan_key.addr.in6_u.u6_addr8, context->daddr.in6_u.u6_addr8);
    COPY_ADDR_FROM(mac_key.addr.in6_u.u6_addr8, context->daddr.in6_u.u6_addr8);

    // ① lan_map lookup
    struct route6_lan_info *lan_info = bpf_map_lookup_elem(&rt6_lan_map, &lan_key);
    if (lan_info == NULL) {
        return XDP_ABORTED;
    }

    if (lan_info->route_type == ROUTE_TYPE_WAN) {
        return XDP_PASS;
    }

    if (lan_info->ifindex == ctx->ingress_ifindex) {
        return XDP_PASS;
    }
    if (lan_info->route_type == ROUTE_TYPE_LAN &&
        ip_addr_equal_in6(&lan_info->addr, &context->daddr)) {
        return XDP_PASS;
    }

    if (!lan_info->has_mac) {
        return xdp_redirect_or_tc_handoff(ctx, lan_info->ifindex, meta->mark, 0);
    }

    struct mac_key_v6 hop_key = {};
    COPY_ADDR_FROM(hop_key.addr.in6_u.u6_addr32, lan_info->route_type == ROUTE_TYPE_NEXTHOP
                                                     ? lan_info->addr.in6_u.u6_addr32
                                                     : context->daddr.in6_u.u6_addr32);
    mac_val = bpf_map_lookup_elem(&ip_mac_v6, &hop_key);
    if (mac_val) {
        void *data = (void *)(long)ctx->data;
        void *data_end = (void *)(long)ctx->data_end;
        struct ethhdr *eth = data;
        if ((void *)(eth + 1) > data_end) return XDP_PASS;
        __builtin_memcpy(eth->h_dest, mac_val->mac, 6);
        __builtin_memcpy(eth->h_source, lan_info->mac_addr, 6);
        return xdp_redirect_or_tc_handoff(ctx, lan_info->ifindex, meta->mark, 0);
    }

    // fib_lookup to fill MAC when neighbor cache missed
    struct bpf_fib_lookup fib = {};
    fib.family = AF_INET6;
    COPY_ADDR_FROM(fib.ipv6_src, context->saddr.in6_u.u6_addr32);
    COPY_ADDR_FROM(fib.ipv6_dst, context->daddr.in6_u.u6_addr32);
    fib.ifindex = ctx->ingress_ifindex;

    int rc = bpf_fib_lookup(ctx, &fib, sizeof(fib), 0);
    if (rc == BPF_FIB_LKUP_RET_SUCCESS) {
        if (fib.ifindex == ctx->ingress_ifindex) return XDP_PASS;

        struct mac_value_v6 new_val = {};
        new_val.ifindex = fib.ifindex;
        new_val.proto = ETH_IPV6;
        __builtin_memcpy(new_val.mac, fib.dmac, 6);
        __builtin_memcpy(new_val.dev_mac, fib.smac, 6);
        bpf_map_update_elem(&ip_mac_v6, &mac_key, &new_val, BPF_ANY);

        void *data = (void *)(long)ctx->data;
        void *data_end = (void *)(long)ctx->data_end;
        struct ethhdr *eth = data;
        if ((void *)(eth + 1) > data_end) return XDP_PASS;
        __builtin_memcpy(eth->h_dest, fib.dmac, 6);
        __builtin_memcpy(eth->h_source, fib.smac, 6);
        return xdp_redirect_or_tc_handoff(ctx, fib.ifindex, meta->mark, 0);
    }

    return xdp_redirect_or_tc_handoff(ctx, lan_info->ifindex, meta->mark, 0);
}

// ── main XDP wan_route ingress ──

static __always_inline void xdp_route4_set_cache_in_wan(struct xdp_md *ctx,
                                                        const struct route4_context *context,
                                                        u32 link_chain_id) {
    u8 xdp_able = xdp_redirect_target_able(ctx->ingress_ifindex) ? 1 : 0;

    if (context->has_ports) {
        u32 pin_slot = WAN_PIN_CACHE;
        void *wan_pin = bpf_map_lookup_elem(&rt4_conn_map, &pin_slot);
        if (wan_pin) {
            struct route4_conn_key pin_key = {
                .saddr = context->daddr,
                .daddr = context->saddr,
                .sport = context->dport,
                .dport = context->sport,
                .l4_proto = context->l4_protocol,
            };
            struct route_conn_value pin_val = {
                .mark_value = wan_pin_pack_meta((u16)link_chain_id, 1, xdp_able),
                .ifindex = ctx->ingress_ifindex,
            };
            bpf_map_update_elem(wan_pin, &pin_key, &pin_val, BPF_ANY);
            return;
        }
    }

    struct route4_cache_key cache_key = {
        .local_addr = context->daddr,
        .remote_addr = context->saddr,
    };

    u32 lan_key = LAN_CACHE;
    void *lan_cache = bpf_map_lookup_elem(&rt4_cache_map, &lan_key);
    if (lan_cache) {
        struct route4_cache_value *lan_target = bpf_map_lookup_elem(lan_cache, &cache_key);
        if (lan_target && (lan_target->is_docker || lan_target->mark_value != 0)) {
            return;
        }
    }

    u32 key = WAN_CACHE;
    void *wan_cache = bpf_map_lookup_elem(&rt4_cache_map, &key);
    if (wan_cache) {
        struct route4_cache_value *target = bpf_map_lookup_elem(wan_cache, &cache_key);
        if (target) {
            target->ifindex = ctx->ingress_ifindex;
            target->has_mac = 1;
            target->xdp_redirect_able = xdp_able;
            target->link_chain_id = link_chain_id;
        } else {
            struct route4_cache_value new_target = {};
            new_target.has_mac = 1;
            new_target.ifindex = ctx->ingress_ifindex;
            new_target.xdp_redirect_able = xdp_able;
            new_target.link_chain_id = link_chain_id;
            bpf_map_update_elem(wan_cache, &cache_key, &new_target, BPF_ANY);
        }
    }
}

static __always_inline void xdp_route6_set_cache_in_wan(struct xdp_md *ctx,
                                                        const struct route6_context *context,
                                                        u32 link_chain_id) {
    u8 xdp_able = xdp_redirect_target_able(ctx->ingress_ifindex) ? 1 : 0;

    if (context->has_ports) {
        u32 pin_slot = WAN_PIN_CACHE;
        void *wan_pin = bpf_map_lookup_elem(&rt6_conn_map, &pin_slot);
        if (wan_pin) {
            struct route6_conn_key pin_key = {
                .saddr = context->daddr,
                .daddr = context->saddr,
                .sport = context->dport,
                .dport = context->sport,
                .l4_proto = context->l4_protocol,
            };
            struct route_conn_value pin_val = {
                .mark_value = wan_pin_pack_meta((u16)link_chain_id, 1, xdp_able),
                .ifindex = ctx->ingress_ifindex,
            };
            bpf_map_update_elem(wan_pin, &pin_key, &pin_val, BPF_ANY);
            return;
        }
    }

    struct route6_cache_key cache_key = {};
    __builtin_memcpy(cache_key.local_addr.in6_u.u6_addr8, context->daddr.in6_u.u6_addr8, 16);
    __builtin_memcpy(cache_key.remote_addr.in6_u.u6_addr8, context->saddr.in6_u.u6_addr8, 16);

    u32 lan_key = LAN_CACHE;
    void *lan_cache = bpf_map_lookup_elem(&rt6_cache_map, &lan_key);
    if (lan_cache) {
        struct route6_cache_value *lan_target = bpf_map_lookup_elem(lan_cache, &cache_key);
        if (lan_target && (lan_target->is_docker || lan_target->mark_value != 0)) {
            return;
        }
    }

    u32 key = WAN_CACHE;
    void *wan_cache = bpf_map_lookup_elem(&rt6_cache_map, &key);
    if (wan_cache) {
        struct route6_cache_value *target = bpf_map_lookup_elem(wan_cache, &cache_key);
        if (target) {
            target->ifindex = ctx->ingress_ifindex;
            target->has_mac = 1;
            target->xdp_redirect_able = xdp_able;
            target->link_chain_id = link_chain_id;
        } else {
            struct route6_cache_value new_target = {};
            new_target.has_mac = 1;
            new_target.ifindex = ctx->ingress_ifindex;
            new_target.xdp_redirect_able = xdp_able;
            new_target.link_chain_id = link_chain_id;
            bpf_map_update_elem(wan_cache, &cache_key, &new_target, BPF_ANY);
        }
    }
}

SEC("xdp")
int xdp_wan_route_ingress(struct xdp_md *ctx) {
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    struct ethhdr *eth = data;
    int ret;

    if ((void *)(eth + 1) > data_end) return XDP_PASS;

    if (unlikely(is_broadcast_or_mcast_mac(eth->h_dest))) return XDP_PASS;

    if (eth->h_proto == ETH_IPV4) {
        struct route4_context context = {};
        struct xdp_pipe_meta meta = {};
        ret = xdp_read_ipv4(ctx, &context);
        if (ret) return ret;
        if (unlikely(is_broadcast_ip4(context.daddr))) {
            return XDP_PASS;
        }

        ret = xdp_route4_is_current_wan_packet(ctx, &context);
        if (ret) return ret;
        xdp_get_meta(ctx, &meta);
        if (get_cache_mask(meta.mark) == INGRESS_STATIC_MARK) {
            route4_ensure_l4_ports_xdp(ctx, sizeof(struct ethhdr), &context);
        }

        ret = xdp_route4_lan_redirect_check_in_wan(ctx, &context, &meta);
        if (ret == XDP_REDIRECT || (ret == XDP_PASS && xdp_has_tc_redirect_meta(ctx))) {
            if (get_cache_mask(meta.mark) == INGRESS_STATIC_MARK) {
                xdp_route4_set_cache_in_wan(ctx, &context, meta.target_chain_id);
            }
        }
        return ret;
    } else if (eth->h_proto == ETH_IPV6) {
        struct route6_context context = {};
        struct xdp_pipe_meta meta = {};
        ret = xdp_read_ipv6(ctx, &context);
        if (ret) return ret;
        if (unlikely(is_broadcast_ip6(context.daddr.in6_u.u6_addr8))) {
            return XDP_PASS;
        }
        ret = xdp_route6_is_current_wan_packet(ctx, &context);
        if (ret) return ret;
        xdp_get_meta(ctx, &meta);
        if (get_cache_mask(meta.mark) == INGRESS_STATIC_MARK) {
            route6_ensure_l4_ports_xdp(ctx, sizeof(struct ethhdr), &context);
        }
        ret = xdp_route6_lan_redirect_check_in_wan(ctx, &context, &meta);
        if (ret == XDP_REDIRECT || (ret == XDP_PASS && xdp_has_tc_redirect_meta(ctx))) {
            if (get_cache_mask(meta.mark) == INGRESS_STATIC_MARK) {
                xdp_route6_set_cache_in_wan(ctx, &context, meta.target_chain_id);
            }
        }
        return ret;
    }

    return XDP_PASS;
}
