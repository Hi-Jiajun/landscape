#ifndef __LD_ROUTE6_PATH_H__
#define __LD_ROUTE6_PATH_H__
#include <vmlinux.h>

#include <bpf/bpf_helpers.h>

#include "base/landscape.h"
#include "route/wan_ip.h"

#include "route/flow6_maps.h"
#include "route/route6_cache.h"
#include "route/route6_context.h"
#include "route/route6_lan.h"
#include "route/route6_slot.h"
#include "route/route_common.h"

#include "chain/redirect_able.h"
#include "chain/tc_cb.h"
#include "route/flow_match.h"
#include "neigh/neigh_ip6.h"

// TODO: split two function
static __always_inline int tc_route6_lan_redirect_check_in_wan(struct __sk_buff *skb,
                                                               u32 current_l3_offset,
                                                               struct route6_context *context,
                                                               bool is_lan) {
    // NOTE: `is_lan` gates the same-iface MAC rewrite hairpin below; its only
    // production caller passes false (dead branch), see v4 twin comment.

    int ret;
    struct route6_lan_key lan_search_key = {0};
    struct mac_key_v6 mac_key_search = {0};
    struct mac_value_v6 *mac_value = NULL;

    lan_search_key.prefixlen = 128;
    COPY_ADDR_FROM(lan_search_key.addr.in6_u.u6_addr8, context->daddr.in6_u.u6_addr8);

    struct route6_lan_info *lan_info = bpf_map_lookup_elem(&rt6_lan_map, &lan_search_key);

    if (lan_info == NULL) {
        // ld_from_wan_log("lan_info is null, address is: %pI6", context->daddr.in6_u.u6_addr8);
        return TC_ACT_OK;
    }

    if (lan_info->route_type == ROUTE_TYPE_WAN) {
        if (ip_addr_equal_in6(&lan_info->addr, &context->daddr)) return TC_ACT_UNSPEC;
        // NOTE (suspected bug): same fall-through as the v4 twin
        // (tc_route4_lan_redirect_check_in_wan) — WAN-typed entry with
        // addr != daddr continues into the LAN redirect tail. F2/F3 skip
        // instead. Locked by test_route4/6_lan_redirect_check_in_wan
        // (WAN-other row). Revisit before any dedup refactor.
    }

    // is LAN Packet, redirect to lan
    if (unlikely(lan_info->ifindex == skb->ifindex)) {
        if (is_lan && lan_info->has_mac && !ip_addr_is_zero_in6(&lan_info->addr) &&
            !ip_addr_equal_in6(&lan_info->addr, &context->daddr)) {
            COPY_ADDR_FROM(mac_key_search.addr.in6_u.u6_addr32, context->daddr.in6_u.u6_addr32);
            mac_value = bpf_map_lookup_elem(&ip_mac_v6, &mac_key_search);
            if (mac_value) {
                if (!bpf_skb_store_bytes(skb, 0, &mac_value->mac, 14, 0)) {
                    return bpf_redirect(lan_info->ifindex, 0);
                }
            }
        }
        // current iface
        return TC_ACT_UNSPEC;
    }

    if (lan_info->route_type == ROUTE_TYPE_LAN &&
        ip_addr_equal_in6(&lan_info->addr, &context->daddr)) {
        return TC_ACT_UNSPEC;
    }

    if (current_l3_offset == 0 && lan_info->has_mac) {
        unsigned char ethhdr[14];
        ethhdr[12] = 0x86;
        ethhdr[13] = 0xdd;

        if (bpf_skb_change_head(skb, 14, 0)) return TC_ACT_SHOT;

        if (bpf_skb_store_bytes(skb, 0, ethhdr, sizeof(ethhdr), 0)) return TC_ACT_SHOT;
    }

    bool target_has_mac = lan_info->has_mac;
    if (unlikely(lan_info->route_type == ROUTE_TYPE_NEXTHOP)) {
        COPY_ADDR_FROM(mac_key_search.addr.in6_u.u6_addr32, lan_info->addr.in6_u.u6_addr32);
    } else {
        COPY_ADDR_FROM(mac_key_search.addr.in6_u.u6_addr32, context->daddr.in6_u.u6_addr32);
    }

    if (target_has_mac) {
        mac_value = bpf_map_lookup_elem(&ip_mac_v6, &mac_key_search);
        if (mac_value) {
            ret = store_mac_v6(skb, mac_value->mac, lan_info->mac_addr);
            if (!ret) {
                return bpf_redirect(lan_info->ifindex, 0);
            }
            ld_from_wan_log("store_mac_v6 err: %d", ret);
        } else {
            ld_from_wan_log("can't find mac, IP: %pI6", &mac_key_search.addr);
        }
    } else {
        return bpf_redirect(lan_info->ifindex, 0);
    }

    struct bpf_redir_neigh param;
    param.nh_family = AF_INET6;

    if (unlikely(lan_info->route_type == ROUTE_TYPE_NEXTHOP)) {
        COPY_ADDR_FROM(param.ipv6_nh, lan_info->addr.in6_u.u6_addr32);
    } else {
        COPY_ADDR_FROM(param.ipv6_nh, lan_search_key.addr.in6_u.u6_addr32);
    }

    ret = bpf_redirect_neigh(lan_info->ifindex, &param, sizeof(param), 0);
    // ld_from_wan_log("lan_info->ifindex:  %d", lan_info->ifindex);
    // ld_from_wan_log("is_ipv4:  %d", is_ipv4);
    // ld_from_wan_log("bpf_redirect_neigh ip:  %pI6", lan_search_key.addr.in6_u.u6_addr8);
    if (unlikely(ret != 7)) {
        ld_from_wan_log("bpf_redirect_neigh error: %d", ret);
    }
    // ld_from_wan_log("bpf_redirect_neigh result: %d", ret);

    return ret;

    // ld_from_wan_log("lan_info pad: %d", lan_search_key._pad[0]);
    // ld_from_wan_log("lan_info pad: %d", lan_search_key._pad[1]);
    // ld_from_wan_log("lan_info pad: %d", lan_search_key._pad[2]);
    // ld_from_wan_log("lan_info prefixlen: %d", lan_search_key.prefixlen);
    // ld_from_wan_log("lan_info l3_protocol: %d", lan_search_key.l3_protocol);
    // ld_from_wan_log("lan_info ip: %pI4", lan_search_key.addr.in6_u.u6_addr8);

    return TC_ACT_OK;
}

static __always_inline int tc_route6_lan_redirect_check_in_lan(struct __sk_buff *skb,
                                                               u32 current_l3_offset,
                                                               struct route6_context *context) {
    int ret;
    struct route6_lan_key lan_search_key = {0};
    struct mac_key_v6 mac_key_search = {0};
    struct mac_value_v6 *mac_value = NULL;

    lan_search_key.prefixlen = 128;
    COPY_ADDR_FROM(lan_search_key.addr.in6_u.u6_addr8, context->daddr.in6_u.u6_addr8);

    struct route6_lan_info *lan_info = bpf_map_lookup_elem(&rt6_lan_map, &lan_search_key);

    if (lan_info == NULL) return TC_ACT_OK;

    if (lan_info->route_type == ROUTE_TYPE_WAN) {
        if (ip_addr_equal_in6(&lan_info->addr, &context->daddr)) return TC_ACT_UNSPEC;
        return TC_ACT_OK;
    }

    if (unlikely(lan_info->ifindex == skb->ingress_ifindex)) {
        if (lan_info->has_mac && !ip_addr_is_zero_in6(&lan_info->addr) &&
            !ip_addr_equal_in6(&lan_info->addr, &context->daddr)) {
            COPY_ADDR_FROM(mac_key_search.addr.in6_u.u6_addr32, context->daddr.in6_u.u6_addr32);
            mac_value = bpf_map_lookup_elem(&ip_mac_v6, &mac_key_search);
            if (mac_value) {
                if (!bpf_skb_store_bytes(skb, 0, &mac_value->mac, 14, 0)) {
                    return bpf_redirect(lan_info->ifindex, 0);
                }
            }
        }
        return TC_ACT_UNSPEC;
    }

    if (lan_info->route_type == ROUTE_TYPE_LAN &&
        ip_addr_equal_in6(&lan_info->addr, &context->daddr))
        return TC_ACT_UNSPEC;

    if (current_l3_offset == 0 && lan_info->has_mac) {
        unsigned char ethhdr[14];
        ethhdr[12] = 0x86;
        ethhdr[13] = 0xdd;

        if (bpf_skb_change_head(skb, 14, 0)) return TC_ACT_SHOT;
        if (bpf_skb_store_bytes(skb, 0, ethhdr, sizeof(ethhdr), 0)) return TC_ACT_SHOT;
    }

    bool target_has_mac = lan_info->has_mac;
    if (unlikely(lan_info->route_type == ROUTE_TYPE_NEXTHOP)) {
        COPY_ADDR_FROM(mac_key_search.addr.in6_u.u6_addr32, lan_info->addr.in6_u.u6_addr32);
    } else {
        COPY_ADDR_FROM(mac_key_search.addr.in6_u.u6_addr32, context->daddr.in6_u.u6_addr32);
    }

    if (target_has_mac) {
        mac_value = bpf_map_lookup_elem(&ip_mac_v6, &mac_key_search);
        if (mac_value) {
            ret = store_mac_v6(skb, mac_value->mac, lan_info->mac_addr);
            if (!ret) return bpf_redirect(lan_info->ifindex, 0);
            ld_from_lan_log("store_mac_v6 err: %d", ret);
        } else {
            ld_from_lan_log("can't find mac, IP: %pI6", &mac_key_search.addr);
        }
    } else {
        return bpf_redirect(lan_info->ifindex, 0);
    }

    struct bpf_redir_neigh param;
    param.nh_family = AF_INET6;

    if (unlikely(lan_info->route_type == ROUTE_TYPE_NEXTHOP)) {
        COPY_ADDR_FROM(param.ipv6_nh, lan_info->addr.in6_u.u6_addr32);
    } else {
        COPY_ADDR_FROM(param.ipv6_nh, lan_search_key.addr.in6_u.u6_addr32);
    }

    ret = bpf_redirect_neigh(lan_info->ifindex, &param, sizeof(param), 0);
    if (unlikely(ret != 7)) {
        ld_from_lan_log("bpf_redirect_neigh error: %d", ret);
    }

    return ret;
}

static __always_inline int
tc_route6_lan_redirect_check_in_wan_egress(struct __sk_buff *skb, u32 current_l3_offset,
                                           struct route6_context *context) {
    int ret;
    struct route6_lan_key lan_search_key = {0};
    struct mac_key_v6 mac_key_search = {0};
    struct mac_value_v6 *mac_value = NULL;

    lan_search_key.prefixlen = 128;
    COPY_ADDR_FROM(lan_search_key.addr.in6_u.u6_addr8, context->daddr.in6_u.u6_addr8);

    struct route6_lan_info *lan_info = bpf_map_lookup_elem(&rt6_lan_map, &lan_search_key);

    if (lan_info == NULL) return TC_ACT_OK;

    if (lan_info->route_type == ROUTE_TYPE_WAN) return TC_ACT_OK;

    if (unlikely(lan_info->ifindex == skb->ifindex)) return TC_ACT_UNSPEC;

    if (lan_info->route_type == ROUTE_TYPE_LAN &&
        ip_addr_equal_in6(&lan_info->addr, &context->daddr))
        return TC_ACT_UNSPEC;

    if (current_l3_offset == 0 && lan_info->has_mac) {
        unsigned char ethhdr[14];
        ethhdr[12] = 0x86;
        ethhdr[13] = 0xdd;

        if (bpf_skb_change_head(skb, 14, 0)) return TC_ACT_SHOT;
        if (bpf_skb_store_bytes(skb, 0, ethhdr, sizeof(ethhdr), 0)) return TC_ACT_SHOT;
    }

    bool target_has_mac = lan_info->has_mac;
    if (unlikely(lan_info->route_type == ROUTE_TYPE_NEXTHOP)) {
        COPY_ADDR_FROM(mac_key_search.addr.in6_u.u6_addr32, lan_info->addr.in6_u.u6_addr32);
    } else {
        COPY_ADDR_FROM(mac_key_search.addr.in6_u.u6_addr32, context->daddr.in6_u.u6_addr32);
    }

    if (target_has_mac) {
        mac_value = bpf_map_lookup_elem(&ip_mac_v6, &mac_key_search);
        if (mac_value) {
            ret = store_mac_v6(skb, mac_value->mac, lan_info->mac_addr);
            if (!ret) return bpf_redirect(lan_info->ifindex, 0);
            ld_from_wan_log("store_mac_v6 err: %d", ret);
        } else {
            ld_from_wan_log("can't find mac, IP: %pI6", &mac_key_search.addr);
        }
    } else {
        return bpf_redirect(lan_info->ifindex, 0);
    }

    struct bpf_redir_neigh param;
    param.nh_family = AF_INET6;

    if (unlikely(lan_info->route_type == ROUTE_TYPE_NEXTHOP)) {
        COPY_ADDR_FROM(param.ipv6_nh, lan_info->addr.in6_u.u6_addr32);
    } else {
        COPY_ADDR_FROM(param.ipv6_nh, lan_search_key.addr.in6_u.u6_addr32);
    }

    ret = bpf_redirect_neigh(lan_info->ifindex, &param, sizeof(param), 0);
    if (unlikely(ret != 7)) {
        ld_from_wan_log("bpf_redirect_neigh error: %d", ret);
    }

    return ret;
}

static __always_inline int route6_flow_verdict(struct __sk_buff *skb, u32 current_l3_offset,
                                               struct route6_context *context, u32 *init_flow_id_) {
    volatile u32 flow_id = *init_flow_id_ & 0xff;
    u8 flow_action;

    if (match_flow_id_v6(skb, current_l3_offset, &context->saddr, (u32 *)&flow_id)) {
        return TC_ACT_SHOT;
    }
    const u32 src_flow_id = flow_id;

    volatile u32 flow_mark_action = *init_flow_id_;
    volatile u16 priority = 0xFFFF;

    struct flow_ip_trie_key_v6 ip_trie_key = {0};
    ip_trie_key.prefixlen = 128;
    COPY_ADDR_FROM(ip_trie_key.addr.in6_u.u6_addr8, context->daddr.in6_u.u6_addr8);

    struct flow_ip_trie_value_v6 *ip_flow_mark_value = NULL;
    void *ip_rules_map = bpf_map_lookup_elem(&flow6_ip_map, &flow_id);
    if (ip_rules_map != NULL) {
        ip_flow_mark_value = bpf_map_lookup_elem(ip_rules_map, &ip_trie_key);
        if (ip_flow_mark_value != NULL) {
            flow_mark_action = ip_flow_mark_value->mark;
            priority = ip_flow_mark_value->priority;
            //     ld_log("find ip map mark: %d", flow_mark_action);
            //     ld_log("get_flow_allow_reuse_port: %d",
            //                  get_flow_allow_reuse_port(flow_mark_action));
            // } else {
            //     ld_log("map id: %d", ip_rules_map);
            //     ld_log("flow_id: %d,inner ip map is empty", flow_id);
            //     ld_log("222 ip: %pI4", ip_trie_key.addr);
            //     ld_log("prefixlen: %d", ip_trie_key.prefixlen);
        }
        // } else {
        // ld_log("flow_id: %d, ip map is empty", flow_id);
    }

    struct flow_dns_match_key_v6 key = {0};
    struct flow_dns_match_value_v6 *dns_rule_value = NULL;
    key.addr = context->daddr;

    // 查询 DNS 配置信息，查看是否有转发流的配置
    void *dns_rules_map = bpf_map_lookup_elem(&flow6_dns_map, &flow_id);

    if (dns_rules_map != NULL) {
        dns_rule_value = bpf_map_lookup_elem(dns_rules_map, &key);
        if (dns_rule_value != NULL) {
            if (dns_rule_value->priority <= priority) {
                flow_mark_action = dns_rule_value->mark;
                priority = dns_rule_value->priority;
            }
            // ld_log("dns_flow_mark is:%d for: %pI4", flow_mark_action,
            // &cache_key.dst_addr.in6_u.u6_addr32[0]);
            // } else {
            // ld_log("dns_flow_mark is none for: %pI4",
            // &cache_key.dst_addr.in6_u.u6_addr32[0]);
        }
    } else {
        // ld_log("flow_id: %d, dns map is empty", *flow_id_ptr);
    }

    if (unlikely(flow_has_l4_rules(src_flow_id))) {
        const struct flow_l4_rule_set *l4_set =
            bpf_map_lookup_elem(&flow_l4_rule_map, &src_flow_id);
        u16 best_prio = priority;
        if (l4_set != NULL && l4_set->count > 0 && best_prio >= l4_set->entries[0].priority) {
            context->skip_2tuple_cache = 1;
            route6_ensure_l4_ports_tc(skb, current_l3_offset, context);
            if (context->has_ports) {
                u16 host_dport = bpf_ntohs(context->dport);
                u32 cnt = l4_set->count;
                if (cnt > FLOW_L4_MAX_RULES_PER_FLOW) cnt = FLOW_L4_MAX_RULES_PER_FLOW;
                for (u32 i = 0; i < FLOW_L4_MAX_RULES_PER_FLOW; i++) {
                    if (i >= cnt) break;
                    const struct flow_l4_rule_entry *e = &l4_set->entries[i];
                    if (e->priority > best_prio) break;
                    if ((e->l4_proto == 0 || e->l4_proto == context->l4_protocol) &&
                        host_dport >= e->start_port && host_dport <= e->end_port) {
                        flow_mark_action = e->mark;
                        priority = e->priority;
                        break;
                    }
                }
            }
        }
    }

    // ld_log("flow_id %d, flow_mark_action: %u", flow_id, flow_mark_action);
    flow_action = get_flow_action(flow_mark_action);
    // dns_flow_id = get_flow_id(flow_mark_action);
    // ld_log("flow_id %d, flow_action: %d ", flow_id, flow_action);
    if (flow_action == FLOW_KEEP_GOING) {
        // 无动作
        // ld_log("FLOW_KEEP_GOING ip: %pI4", context->daddr.in6_u.u6_addr32);
        flow_mark_action = replace_flow_id(flow_mark_action, flow_id & 0xFF);
    } else if (flow_action == FLOW_DIRECT) {
        // ld_log("FLOW_DIRECT ip: %pI4", context->daddr.in6_u.u6_addr32);
        // RESET Flow ID
        // flow_id = 0;
        flow_mark_action = replace_flow_id(flow_mark_action, 0);
        goto keep_going;
    } else if (flow_action == FLOW_DROP) {
        // ld_log("FLOW_DROP ip: %pI4", context->daddr.in6_u.u6_addr32);
        return TC_ACT_SHOT;
    } else if (flow_action == FLOW_REDIRECT) {
        // ld_log("FLOW_REDIRECT ip: %pI4, flow_id: %d", context->daddr.in6_u.u6_addr32,
        //              dns_flow_id);
        // flow_id = dns_flow_id;
    }

keep_going:
    // if (flow_mark_action != 0) {
    //     ld_log("flow_mark_action value is : %u", flow_mark_action);
    //     ld_log("get_flow_id value is : %u", get_flow_id(flow_mark_action));
    //     ld_log("dst ip: %pI4", context->daddr.in6_u.u6_addr32);
    // }
    *init_flow_id_ = flow_mark_action;
    return TC_ACT_OK;
}

static __always_inline struct route6_target_info *
route6_pick_wan_target_tc(struct __sk_buff *skb, u32 current_l3_offset,
                          struct route6_context *context, u32 flow_mark) {
    const u32 resolved_flow_id = get_flow_id(flow_mark);

    if (likely(!route_flow_is_five_tuple(resolved_flow_id))) {
        struct route6_slot_key slot_key = {
            .flow_id = resolved_flow_id,
            .slot = route6_target_slot(&context->daddr),
        };
        return bpf_map_lookup_elem(&rt6_slot_map, &slot_key);
    }

    route6_ensure_l4_ports_tc(skb, current_l3_offset, context);
    if (context->has_ports) {
        struct route6_conn_key conn_key = {
            .saddr = context->saddr,
            .daddr = context->daddr,
            .sport = context->sport,
            .dport = context->dport,
            .l4_proto = context->l4_protocol,
        };
        u32 conn_slot = CONN_PIN_CACHE;
        void *conn_inner = bpf_map_lookup_elem(&rt6_conn_map, &conn_slot);
        if (conn_inner != NULL) {
            struct route_conn_value *conn_val = bpf_map_lookup_elem(conn_inner, &conn_key);
            if (conn_val != NULL) {
                struct route_flow_target_key ft_key = {
                    .flow_id = resolved_flow_id,
                    .ifindex = conn_val->ifindex,
                };
                struct route6_target_info *pinned = bpf_map_lookup_elem(&rt6_flow_targets, &ft_key);
                if (pinned != NULL) {
                    return pinned;
                }
            }
        }

        struct route6_slot_key slot_key = {
            .flow_id = resolved_flow_id,
            .slot = route6_five_tuple_slot(&context->saddr, &context->daddr, context->sport,
                                           context->dport, context->l4_protocol),
        };
        struct route6_target_info *target_info = bpf_map_lookup_elem(&rt6_slot_map, &slot_key);
        if (target_info != NULL && conn_inner != NULL) {
            struct route_conn_value new_conn = {
                .mark_value = flow_mark,
                .ifindex = target_info->ifindex,
            };
            bpf_map_update_elem(conn_inner, &conn_key, &new_conn, BPF_ANY);
        }
        return target_info;
    }

    struct route6_slot_key slot_key = {
        .flow_id = resolved_flow_id,
        .slot = route6_target_slot(&context->daddr),
    };
    return bpf_map_lookup_elem(&rt6_slot_map, &slot_key);
}

static __always_inline int route6_send_to_target_info(struct __sk_buff *skb, u32 current_l3_offset,
                                                      const struct route6_target_info *target_info,
                                                      const u32 flow_mark) {
    int ret;
    const u32 resolved_flow_id = get_flow_id(flow_mark);

    if (target_info->ifindex == skb->ifindex) {
        // Belongs to the current ifindex No redirection required
        return TC_ACT_UNSPEC;
    }

    if (!target_info->is_docker &&
        tc_exceeds_target_mtu(skb, current_l3_offset, target_info->ifindex, true)) {
        return TC_ACT_UNSPEC;
    }

    // stamp cb like pick_wan: tc_wan_egress_route enters the target link's
    // chain through these flags; without them the skb carries stale cb from
    // recycled sk_buffs and dies at the WAN egress root tail call.
    tc_cb_mark_forwarded(skb, target_info->link_chain_id);

    if (current_l3_offset == 0 && target_info->has_mac) {
        if (prepend_dummy_mac_v6(skb) != 0) {
            ld_from_lan_log("add dummy_mac fail");
            return TC_ACT_SHOT;
        }
    }

    if (target_info->is_docker) {
        ret = bpf_skb_vlan_push(skb, ETH_P_8021Q, get_flow_vlan_id(resolved_flow_id));
        if (ret) {
            ld_from_lan_log("bpf_skb_vlan_push error");
        }
        ret = bpf_redirect(target_info->ifindex, 0);
        if (ret != 7) {
            ld_from_lan_log("bpf_redirect docker error: %d", ret);
        }
        return ret;
    }

    bool target_has_mac = target_info->has_mac;

    if (!target_has_mac) {
        return bpf_redirect(target_info->ifindex, 0);
    } else {
        struct mac_value_v6 *mac_value = bpf_map_lookup_elem(&ip_mac_v6, &target_info->gate_addr);
        if (mac_value) {
            ret = store_mac_v6(skb, mac_value->mac, (u8 *)target_info->mac);
            if (!ret) {
                return bpf_redirect(target_info->ifindex, 0);
            }
        } else {
            ld_from_lan_log("can't find mac by: %pI6", &target_info->gate_addr);
        }
    }

    struct bpf_redir_neigh param;
    param.nh_family = AF_INET6;

    COPY_ADDR_FROM(param.ipv6_nh, target_info->gate_addr.in6_u.u6_addr8);
    ret = bpf_redirect_neigh(target_info->ifindex, &param, sizeof(param), 0);
    if (ret != 7) {
        ld_from_lan_log("bpf_redirect_neigh error: %d", ret);
    }
    return ret;
}

static __always_inline int route6_pick_wan_and_send_by_flow_id(struct __sk_buff *skb,
                                                               u32 current_l3_offset,
                                                               struct route6_context *context,
                                                               const u32 flow_id) {
    const u32 resolved_flow_id = get_flow_id(flow_id);
    struct route6_target_info *target_info =
        route6_pick_wan_target_tc(skb, current_l3_offset, context, flow_id);

    // 找不到转发的 target 按照原有计划进行处理
    if (target_info == NULL) {
        if (resolved_flow_id == 0) {
            // Default flow PASS
            return TC_ACT_UNSPEC;
        } else {
            ld_from_lan_log("DROP flow_id v6: %d", resolved_flow_id);
            // Other DROP
            return TC_ACT_SHOT;
        }
    }

    return route6_send_to_target_info(skb, current_l3_offset, target_info, flow_id);
}

static __always_inline int route6_is_current_wan_packet(struct __sk_buff *skb,
                                                        u32 current_l3_offset,
                                                        struct route6_context *context) {
    struct wan_ip_info_key wan_search_key = {0};
    wan_search_key.ifindex = skb->ingress_ifindex;
    wan_search_key.l3_protocol = LANDSCAPE_IPV6_TYPE;

    struct wan_ip_info_value *wan_ip_info = bpf_map_lookup_elem(&wan_ip_binding, &wan_search_key);
    if (wan_ip_info != NULL) {
        // Check if the current DST IP is the IP that enters the WAN network card
        // ld_from_wan_log("wan_ip_info ip: %pI6", &wan_ip_info->addr);
        if (ip_addr_equal_x(&wan_ip_info->addr, &context->daddr)) {
            return TC_ACT_UNSPEC;
        }
    }

    return TC_ACT_OK;
}

static __always_inline int route6_redirect_by_cached_target(struct __sk_buff *skb,
                                                            u32 current_l3_offset,
                                                            struct route6_cache_value *target) {
    if (target->ifindex == skb->ifindex) {
        return TC_ACT_UNSPEC;
    }

    if (!target->is_docker &&
        tc_exceeds_target_mtu(skb, current_l3_offset, target->ifindex, true)) {
        return TC_ACT_UNSPEC;
    }

    // stamp cb like pick_wan: tc_wan_egress_route enters the target link's
    // chain through these flags; without them the skb carries stale cb from
    // recycled sk_buffs and dies at the WAN egress root tail call.
    tc_cb_mark_forwarded(skb, target->link_chain_id);

    if (current_l3_offset == 0 && target->has_mac) {
        if (prepend_dummy_mac_v6(skb) != 0) {
            return TC_ACT_SHOT;
        }
    }

    if (target->is_docker) {
        int ret = bpf_skb_vlan_push(skb, ETH_P_8021Q, route_flow_mark_vlan_id(target->mark_value));
        if (ret) {
            return ret;
        }
        ret = bpf_redirect(target->ifindex, 0);
        return ret;
    }

    if (!target->has_mac) {
        return bpf_redirect(target->ifindex, 0);
    } else {
        struct mac_value_v6 *mac_value = bpf_map_lookup_elem(&ip_mac_v6, &target->gate_addr);
        if (mac_value) {
            int ret = store_mac_v6(skb, mac_value->mac, target->mac);
            if (!ret) {
                return bpf_redirect(target->ifindex, 0);
            }
        }
    }

    struct bpf_redir_neigh param;
    param.nh_family = AF_INET6;
    COPY_ADDR_FROM(param.ipv6_nh, target->gate_addr.in6_u.u6_addr8);
    return bpf_redirect_neigh(target->ifindex, &param, sizeof(param), 0);
}

static __always_inline int route6_redirect_wan_hit(struct __sk_buff *skb,
                                                   const u32 current_l3_offset,
                                                   const struct route6_cache_key *search_key,
                                                   u32 target_ifindex, bool target_has_mac,
                                                   u16 link_chain_id) {
    struct wan_ip_info_key wan_search_key = {0};
    wan_search_key.ifindex = target_ifindex;
    wan_search_key.l3_protocol = LANDSCAPE_IPV6_TYPE;

    struct wan_ip_info_value *wan_ip_info = bpf_map_lookup_elem(&wan_ip_binding, &wan_search_key);
    if (wan_ip_info == NULL) {
        return TC_ACT_OK;
    }

    if (tc_exceeds_target_mtu(skb, current_l3_offset, target_ifindex, true)) {
        return TC_ACT_UNSPEC;
    }
    tc_cb_mark_forwarded(skb, link_chain_id);

    if (current_l3_offset == 0 && target_has_mac) {
        if (prepend_dummy_mac_v6(skb) != 0) {
            return TC_ACT_SHOT;
        }
    }

    if (!target_has_mac) {
        return bpf_redirect(target_ifindex, 0);
    }

    struct mac_key_v6 mac_key = {0};
    COPY_ADDR_FROM(mac_key.addr.in6_u.u6_addr8, search_key->remote_addr.in6_u.u6_addr8);
    struct mac_value_v6 *mac_value = bpf_map_lookup_elem(&ip_mac_v6, &mac_key);
    if (mac_value) {
        if (!bpf_skb_store_bytes(skb, 0, &mac_value->mac, 14, 0)) {
            return bpf_redirect(target_ifindex, 0);
        }
    } else {
        COPY_ADDR_FROM(mac_key.addr.in6_u.u6_addr8, wan_ip_info->gateway.in6_u.u6_addr8);
        mac_value = bpf_map_lookup_elem(&ip_mac_v6, &mac_key);
        if (mac_value) {
            if (!bpf_skb_store_bytes(skb, 0, &mac_value->mac, 14, 0)) {
                return bpf_redirect(target_ifindex, 0);
            }
        }
    }

    struct bpf_redir_neigh param;
    param.nh_family = AF_INET6;
    COPY_ADDR_FROM(param.ipv6_nh, wan_ip_info->gateway.in6_u.u6_addr8);
    return bpf_redirect_neigh(target_ifindex, &param, sizeof(param), 0);
}

static __always_inline int route6_search_cache_in_lan(struct __sk_buff *skb,
                                                      const u32 current_l3_offset,
                                                      struct route6_context *context,
                                                      u32 *flow_mark) {
    struct route6_cache_key search_key = {0};
    struct route6_cache_value *target = NULL;

    __builtin_memcpy(search_key.local_addr.in6_u.u6_addr8, context->saddr.in6_u.u6_addr8, 16);
    __builtin_memcpy(search_key.remote_addr.in6_u.u6_addr8, context->daddr.in6_u.u6_addr8, 16);

    // 1) 5-tuple static-NAT WAN return-path pin (orthogonal to 2-tuple LAN_CACHE).
    u32 pin_slot = WAN_PIN_CACHE;
    void *wan_pin = bpf_map_lookup_elem(&rt6_conn_map, &pin_slot);
    if (wan_pin) {
        route6_ensure_l4_ports_tc(skb, current_l3_offset, context);
        if (context->has_ports) {
            struct route6_conn_key pin_key = {
                .saddr = context->saddr,
                .daddr = context->daddr,
                .sport = context->sport,
                .dport = context->dport,
                .l4_proto = context->l4_protocol,
            };
            struct route_conn_value *pin = bpf_map_lookup_elem(wan_pin, &pin_key);
            if (pin) {
                int pin_ret = route6_redirect_wan_hit(
                    skb, current_l3_offset, &search_key, pin->ifindex,
                    wan_pin_has_mac(pin->mark_value) != 0, wan_pin_link_chain_id(pin->mark_value));
                if (pin_ret != TC_ACT_OK) return pin_ret;
            }
        }
    }

    // 2) 2-tuple WAN_CACHE fallback (portless protocols such as ICMPv6/ESP/GRE,
    //    or legacy callers without WAN_PIN_CACHE initialized). When WAN_PIN_CACHE
    //    is active, ported TCP/UDP flows skip 2-tuple WAN_CACHE so an inbound
    //    ICMPv6 packet while LAN_CACHE is cold can never hijack outbound Docker/policy
    //    TCP/UDP flows to the same remote IP.
    u32 key = WAN_CACHE;
    if (!wan_pin || !context->has_ports) {
        void *wan_cache = bpf_map_lookup_elem(&rt6_cache_map, &key);
        if (wan_cache) {
            target = bpf_map_lookup_elem(wan_cache, &search_key);
            if (target) {
                int wan_ret =
                    route6_redirect_wan_hit(skb, current_l3_offset, &search_key, target->ifindex,
                                            target->has_mac != 0, target->link_chain_id);
                if (wan_ret != TC_ACT_OK) return wan_ret;
            }
        }
    }

    key = LAN_CACHE;
    void *lan_cache = bpf_map_lookup_elem(&rt6_cache_map, &key);
    if (lan_cache) {
        target = bpf_map_lookup_elem(lan_cache, &search_key);
        if (target) {
            *flow_mark = target->mark_value;
            if (target->ifindex != 0) {
                return route6_redirect_by_cached_target(skb, current_l3_offset, target);
            }
            return route6_pick_wan_and_send_by_flow_id(skb, current_l3_offset, context,
                                                       target->mark_value);
        }
    }

    if (unlikely(any_flow_has_l4_rules())) {
        route6_ensure_l4_ports_tc(skb, current_l3_offset, context);
        if (context->has_ports) {
            struct route6_conn_key conn_key = {
                .saddr = context->saddr,
                .daddr = context->daddr,
                .sport = context->sport,
                .dport = context->dport,
                .l4_proto = context->l4_protocol,
            };
            struct route_conn_value *conn_val = NULL;
            u32 conn_slot = CONN_PIN_CACHE;
            void *conn_inner = bpf_map_lookup_elem(&rt6_conn_map, &conn_slot);
            if (conn_inner != NULL) {
                conn_val = bpf_map_lookup_elem(conn_inner, &conn_key);
            }
            if (conn_val == NULL) {
                conn_slot = L4_VERDICT_CACHE;
                conn_inner = bpf_map_lookup_elem(&rt6_conn_map, &conn_slot);
                if (conn_inner != NULL) {
                    conn_val = bpf_map_lookup_elem(conn_inner, &conn_key);
                }
            }
            if (conn_val != NULL) {
                struct route_flow_target_key ft_key = {
                    .flow_id = get_flow_id(conn_val->mark_value),
                    .ifindex = conn_val->ifindex,
                };
                struct route6_target_info *pinned = bpf_map_lookup_elem(&rt6_flow_targets, &ft_key);
                if (pinned != NULL) {
                    *flow_mark = conn_val->mark_value;
                    return route6_send_to_target_info(skb, current_l3_offset, pinned,
                                                      conn_val->mark_value);
                }
            }
        }
    }

    return TC_ACT_OK;
}

static __always_inline int route6_set_cache_in_wan(const struct route6_context *context,
                                                   u32 current_l3_offset, u32 ifindex,
                                                   u32 link_chain_id) {
    u8 xdp_able = xdp_redirect_target_able(ifindex) ? 1 : 0;
    u8 has_mac = current_l3_offset > 0 ? 1 : 0;

    // Prefer 5-tuple WAN_PIN_CACHE for TCP/UDP so static-NATv6 inbound traffic is
    // strictly isolated by 5-tuple and can never hijack outbound LAN_CACHE flows.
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
                .mark_value = wan_pin_pack_meta((u16)link_chain_id, has_mac, xdp_able),
                .ifindex = ifindex,
            };
            bpf_map_update_elem(wan_pin, &pin_key, &pin_val, BPF_ANY);
            return TC_ACT_OK;
        }
    }

    struct route6_cache_key search_key = {0};
    struct route6_cache_value *target = NULL;

    __builtin_memcpy(search_key.local_addr.in6_u.u6_addr8, context->daddr.in6_u.u6_addr8, 16);
    __builtin_memcpy(search_key.remote_addr.in6_u.u6_addr8, context->saddr.in6_u.u6_addr8, 16);

    // Guard 2-tuple fallback: never hijack a LAN_CACHE entry belonging to a
    // Docker proxy or non-default flow policy (mark_value != 0).
    u32 lan_key = LAN_CACHE;
    void *lan_cache = bpf_map_lookup_elem(&rt6_cache_map, &lan_key);
    if (lan_cache) {
        struct route6_cache_value *lan_target = bpf_map_lookup_elem(lan_cache, &search_key);
        if (lan_target && (lan_target->is_docker || lan_target->mark_value != 0)) {
            return TC_ACT_OK;
        }
    }

    u32 key = WAN_CACHE;
    void *wan_cache = bpf_map_lookup_elem(&rt6_cache_map, &key);
    if (wan_cache) {
        target = bpf_map_lookup_elem(wan_cache, &search_key);
        if (target) {
            target->ifindex = ifindex;
            target->has_mac = has_mac;
            target->xdp_redirect_able = xdp_able;
            target->link_chain_id = link_chain_id;
        } else {
            struct route6_cache_value new_target_cache = {0};
            new_target_cache.ifindex = ifindex;
            new_target_cache.has_mac = has_mac;
            new_target_cache.xdp_redirect_able = xdp_able;
            new_target_cache.link_chain_id = link_chain_id;
            bpf_map_update_elem(wan_cache, &search_key, &new_target_cache, BPF_ANY);
        }
    } else {
        ld_from_wan_log("could not find wan_cache: %d", key);
    }

    return TC_ACT_OK;
}

static __always_inline int route6_set_cache_in_lan(const struct route6_context *context,
                                                   u32 flow_mark) {
    struct route6_cache_key search_key = {0};
    struct route6_cache_value *target = NULL;
    u32 key = WAN_CACHE;

    __builtin_memcpy(search_key.local_addr.in6_u.u6_addr8, context->saddr.in6_u.u6_addr8, 16);
    __builtin_memcpy(search_key.remote_addr.in6_u.u6_addr8, context->daddr.in6_u.u6_addr8, 16);

    u32 pin_slot = WAN_PIN_CACHE;
    void *wan_pin = bpf_map_lookup_elem(&rt6_conn_map, &pin_slot);
    if (!wan_pin || !context->has_ports) {
        void *wan_cache = bpf_map_lookup_elem(&rt6_cache_map, &key);
        if (wan_cache) {
            target = bpf_map_lookup_elem(wan_cache, &search_key);
            if (target) {
                return TC_ACT_OK;
            }
        }
    }

    if (unlikely(context->skip_2tuple_cache)) {
        const u32 resolved_flow_id = get_flow_id(flow_mark);
        if (!route_flow_is_five_tuple(resolved_flow_id) && context->has_ports) {
            struct route6_slot_key slot_key = {
                .flow_id = resolved_flow_id,
                .slot = route6_target_slot(&context->daddr),
            };
            struct route6_target_info *slot_target = bpf_map_lookup_elem(&rt6_slot_map, &slot_key);
            if (slot_target != NULL) {
                u32 l4_slot = L4_VERDICT_CACHE;
                void *conn_inner = bpf_map_lookup_elem(&rt6_conn_map, &l4_slot);
                if (conn_inner != NULL) {
                    struct route6_conn_key conn_key = {
                        .saddr = context->saddr,
                        .daddr = context->daddr,
                        .sport = context->sport,
                        .dport = context->dport,
                        .l4_proto = context->l4_protocol,
                    };
                    struct route_conn_value new_conn = {
                        .mark_value = flow_mark,
                        .ifindex = slot_target->ifindex,
                    };
                    bpf_map_update_elem(conn_inner, &conn_key, &new_conn, BPF_ANY);
                }
            }
        }
        return TC_ACT_OK;
    }

    key = LAN_CACHE;
    void *lan_cache = bpf_map_lookup_elem(&rt6_cache_map, &key);
    if (lan_cache) {
        const u32 resolved_flow_id = get_flow_id(flow_mark);
        const bool is_five_tuple = route_flow_is_five_tuple(resolved_flow_id);

        struct route6_cache_value new_target_cache = {0};
        new_target_cache.mark_value = flow_mark;
        if (!is_five_tuple) {
            struct route6_slot_key slot_key = {
                .flow_id = resolved_flow_id,
                .slot = route6_target_slot(&context->daddr),
            };
            struct route6_target_info *slot_target = bpf_map_lookup_elem(&rt6_slot_map, &slot_key);
            if (slot_target != NULL) {
                new_target_cache.ifindex = slot_target->ifindex;
                new_target_cache.has_mac = slot_target->has_mac;
                new_target_cache.is_docker = slot_target->is_docker;
                __builtin_memcpy(new_target_cache.gate_addr.in6_u.u6_addr8,
                                 slot_target->gate_addr.in6_u.u6_addr8, 16);
                __builtin_memcpy(new_target_cache.mac, slot_target->mac, 6);
                new_target_cache.link_chain_id = slot_target->link_chain_id;
            }
            new_target_cache.xdp_redirect_able =
                xdp_redirect_target_able(new_target_cache.ifindex) ? 1 : 0;
        }
        bpf_map_update_elem(lan_cache, &search_key, &new_target_cache, BPF_ANY);
    }

    return TC_ACT_OK;
}

#endif /* __LD_ROUTE6_PATH_H__ */
