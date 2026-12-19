#ifndef __LD_NAT6_MAP_OPS_H__
#define __LD_NAT6_MAP_OPS_H__

#include "nat/nat_common.h"
#include "nat/nat6_static.h"

static __always_inline int nat6_l4_checksum(u32 l4_offset, u8 l4_protocol,
                                            u32 *l4_checksum_offset) {
    if (l4_offset == 0) {
        return NAT_OP_ERR;
    }
    if (l4_protocol == IPPROTO_TCP) {
        *l4_checksum_offset = l4_offset + offsetof(struct tcphdr, check);
    } else if (l4_protocol == IPPROTO_UDP) {
        *l4_checksum_offset = l4_offset + offsetof(struct udphdr, check);
    } else if (l4_protocol == IPPROTO_ICMPV6) {
        *l4_checksum_offset = l4_offset + offsetof(struct icmp6hdr, icmp6_cksum);
    } else {
        return NAT_OP_ERR;
    }
    return NAT_OP_OK;
}

static __always_inline bool nat6_is_same_prefix(const u8 prefix[8], const struct in6_addr *a,
                                                u8 npt_id_mask) {
    const u8 *b = a->in6_u.u6_addr8;
    u8 prefix_mask = (u8)~npt_id_mask;
    return prefix[0] == b[0] && prefix[1] == b[1] && prefix[2] == b[2] && prefix[3] == b[3] &&
           prefix[4] == b[4] && prefix[5] == b[5] && prefix[6] == b[6] &&
           ((prefix[7] & prefix_mask) == (b[7] & prefix_mask));
}

static __always_inline bool nat6_prefix_exact_equal(const u8 prefix[8], const struct in6_addr *a) {
    __be64 p, b;
    COPY_ADDR_FROM(&p, prefix);
    COPY_ADDR_FROM(&b, a->in6_u.u6_addr8);
    return p == b;
}

static __always_inline bool
nat6_static_needs_prefix_replace(const struct static_nat6_mapping_value *value) {
    return value->lan_prefix[0] != 0 || value->lan_prefix[1] != 0 || value->lan_prefix[2] != 0 ||
           value->lan_prefix[3] != 0 || value->lan_prefix[4] != 0 || value->lan_prefix[5] != 0 ||
           value->lan_prefix[6] != 0 || value->lan_prefix[7] != 0;
}

enum nat6_egress_static_result {
    NAT6_EGRESS_STATIC_MISS = 0,
    NAT6_EGRESS_STATIC_MATCH = 1,
    NAT6_EGRESS_STATIC_CONFLICT = 2,
};

static __always_inline enum nat6_egress_static_result
nat6_eval_egress_static_entry(const struct static_nat6_mapping_value *value,
                              const struct in6_addr *src_addr, __be64 wan_prefix, u64 npt_mask) {
    __be64 src_prefix;
    COPY_ADDR_FROM(&src_prefix, src_addr->in6_u.u6_addr8);
    u8 npt_id_mask = (u8)(npt_mask >> 56);
    u8 src_id_byte = src_addr->in6_u.u6_addr8[7] & npt_id_mask;

    if (!nat6_static_needs_prefix_replace(value)) {
        if ((src_prefix & ~npt_mask) == (wan_prefix & ~npt_mask)) {
            return NAT6_EGRESS_STATIC_MATCH;
        }
        /*
         * A zero-prefix static rule matches every subnet under
         * `wan_prefix & ~npt_mask` on ingress (router-local and delegated PD
         * GUAs). Any non-WAN-prefix host with the same (proto, port, suffix)
         * would NPTv6-translate into `wan_prefix & ~npt_mask` regardless of
         * its low subnet nibble and could squat the static slot before a CT is
         * created; reject all non-matching prefixes unconditionally.
         */
        return NAT6_EGRESS_STATIC_CONFLICT;
    }

    if (nat6_prefix_exact_equal(value->lan_prefix, src_addr)) {
        return NAT6_EGRESS_STATIC_MATCH;
    }
    /*
     * A different LAN subnet whose low subnet bits produce the same
     * nat6_timer_key.id_byte would collide with this static rule's CT slot
     * and hijack inbound WAN traffic if allowed to fall through to dynamic NAT6.
     */
    if (src_id_byte == (value->lan_prefix[7] & npt_id_mask)) {
        return NAT6_EGRESS_STATIC_CONFLICT;
    }
    return NAT6_EGRESS_STATIC_MISS;
}

static __always_inline enum nat6_egress_static_result
nat6_check_egress_static(u8 ip_protocol, const struct in6_addr *src_addr, __be16 src_port,
                         __be64 wan_prefix, u64 npt_mask,
                         struct static_nat6_mapping_value **value_out) {
    struct static_nat6_mapping_key egress_key = {0};
    struct static_nat6_mapping_value *value;

    *value_out = NULL;
    egress_key.l4_protocol = ip_protocol;

    egress_key.port = src_port;
    __builtin_memcpy(egress_key.ip_suffix, src_addr->in6_u.u6_addr8 + 8, 8);
    value = bpf_map_lookup_elem(&nat6_static_map, &egress_key);
    if (value) {
        enum nat6_egress_static_result res =
            nat6_eval_egress_static_entry(value, src_addr, wan_prefix, npt_mask);
        if (res == NAT6_EGRESS_STATIC_MATCH) {
            *value_out = value;
            return res;
        }
        if (res == NAT6_EGRESS_STATIC_CONFLICT) {
            return res;
        }
    }

    egress_key.port = 0;
    value = bpf_map_lookup_elem(&nat6_static_map, &egress_key);
    if (!value) {
        return NAT6_EGRESS_STATIC_MISS;
    }

    enum nat6_egress_static_result res =
        nat6_eval_egress_static_entry(value, src_addr, wan_prefix, npt_mask);
    if (res == NAT6_EGRESS_STATIC_MATCH) {
        *value_out = value;
    }
    return res;
}

static __always_inline bool
nat6_ingress_static_matches_dst(const struct static_nat6_mapping_value *value,
                                const struct in6_addr *dst_addr, __be64 wan_prefix, u64 npt_mask) {
    __be64 dst_prefix;
    COPY_ADDR_FROM(&dst_prefix, dst_addr->in6_u.u6_addr8);

    if (!nat6_static_needs_prefix_replace(value)) {
        return (dst_prefix & ~npt_mask) == (wan_prefix & ~npt_mask);
    }

    __be64 lan_prefix;
    COPY_ADDR_FROM(&lan_prefix, value->lan_prefix);
    __be64 expected_wan_prefix = (lan_prefix & npt_mask) | (wan_prefix & ~npt_mask);
    return dst_prefix == expected_wan_prefix;
}

static __always_inline int nat6_check_ingress_static(u8 ip_protocol,
                                                     const struct in6_addr *dst_addr,
                                                     __be16 dst_port, __be64 wan_prefix,
                                                     u64 npt_mask, __be64 *local_client_prefix) {
    struct static_nat6_mapping_key ingress_key = {0};
    struct static_nat6_mapping_value *value = NULL;

    ingress_key.l4_protocol = ip_protocol;
    ingress_key.port = dst_port;
    __builtin_memcpy(ingress_key.ip_suffix, dst_addr->in6_u.u6_addr8 + 8, 8);

    value = bpf_map_lookup_elem(&nat6_static_map, &ingress_key);
    if (value && nat6_ingress_static_matches_dst(value, dst_addr, wan_prefix, npt_mask)) {
        goto process_mapping_value;
    }

    ingress_key.port = 0;
    value = bpf_map_lookup_elem(&nat6_static_map, &ingress_key);
    if (!value || !nat6_ingress_static_matches_dst(value, dst_addr, wan_prefix, npt_mask)) {
        return NAT6_STATIC_MISS;
    }

process_mapping_value:
    if (!nat6_static_needs_prefix_replace(value)) {
        return NAT6_STATIC_PASS;
    }

    COPY_ADDR_FROM(local_client_prefix, value->lan_prefix);
    return NAT6_STATIC_REPLACE;
}

#endif /* __LD_NAT6_MAP_OPS_H__ */
