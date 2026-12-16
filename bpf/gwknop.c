//go:build ignore

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/pkt_cls.h>
#include <linux/udp.h>

#include "common.h"

/* Minimal self-contained BPF helper declarations (no libbpf-dev required). */
#define SEC(NAME) __attribute__((section(NAME), used))
#define __uint(name, val) int (*name)[val]
#define __type(name, val) typeof(val) *name

#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
#define bpf_htons(x) __builtin_bswap16(x)
#define bpf_ntohs(x) __builtin_bswap16(x)
#else
#define bpf_htons(x) (x)
#define bpf_ntohs(x) (x)
#endif

static void *(*bpf_map_lookup_elem)(void *map, const void *key) = (void *)BPF_FUNC_map_lookup_elem;
static long (*bpf_map_update_elem)(void *map, const void *key, const void *value, __u64 flags) = (void *)BPF_FUNC_map_update_elem;
static __u64 (*bpf_ktime_get_ns)(void) = (void *)BPF_FUNC_ktime_get_ns;
static long (*bpf_skb_load_bytes)(const void *skb, __u32 offset, void *to, __u32 len) = (void *)BPF_FUNC_skb_load_bytes;
static void *(*bpf_ringbuf_reserve)(void *ringbuf, __u64 size, __u64 flags) = (void *)BPF_FUNC_ringbuf_reserve;
static void (*bpf_ringbuf_submit)(void *data, __u64 flags) = (void *)BPF_FUNC_ringbuf_submit;
static void (*bpf_ringbuf_discard)(void *data, __u64 flags) = (void *)BPF_FUNC_ringbuf_discard;

struct vlan_hdr {
	__be16 h_vlan_TCI;
	__be16 h_vlan_encapsulated_proto;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct gwknop_config);
} config_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, struct rate_key);
	__type(value, struct rate_state);
} rate_limit_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct rate_state);
} global_rate_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, STAT_MAX);
	__type(key, __u32);
	__type(value, __u64);
} stats_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 256 * 1024);
} spa_events SEC(".maps");

/* Emit BTF for spa_event so bpf2go generates a Go struct for it. */
const struct spa_event *unused_spa_event __attribute__((unused));

static __always_inline void inc_stat(__u32 idx)
{
	__u64 *cnt = bpf_map_lookup_elem(&stats_map, &idx);
	if (cnt) {
		(*cnt)++;
	}
}

static __always_inline int consume_token(struct rate_state *st, __u64 now, __u64 cost_ns, __u64 burst_ns)
{
	if (cost_ns == 0) {
		return 1;
	}
	__u64 elapsed = (now > st->last_ns) ? (now - st->last_ns) : 0;
	__u64 tokens = st->tokens_ns + elapsed;
	if (tokens > burst_ns) {
		tokens = burst_ns;
	}
	if (tokens < cost_ns) {
		st->tokens_ns = tokens;
		st->last_ns = now;
		return 0;
	}
	st->tokens_ns = tokens - cost_ns;
	st->last_ns = now;
	return 1;
}

static __always_inline int check_src_rate(const struct rate_key *key, __u64 now, __u64 cost_ns, __u64 burst_ns)
{
	if (cost_ns == 0) {
		return 1;
	}
	struct rate_state *st = bpf_map_lookup_elem(&rate_limit_map, key);
	if (!st) {
		struct rate_state init = {
			.tokens_ns = (burst_ns >= cost_ns) ? (burst_ns - cost_ns) : 0,
			.last_ns = now,
		};
		bpf_map_update_elem(&rate_limit_map, key, &init, BPF_ANY);
		return 1;
	}
	return consume_token(st, now, cost_ns, burst_ns);
}

static __always_inline int check_global_rate(__u64 now, __u64 cost_ns, __u64 burst_ns)
{
	if (cost_ns == 0) {
		return 1;
	}
	__u32 zero = 0;
	struct rate_state *st = bpf_map_lookup_elem(&global_rate_map, &zero);
	if (!st) {
		return 1;
	}
	if (st->last_ns == 0) {
		st->tokens_ns = (burst_ns >= cost_ns) ? (burst_ns - cost_ns) : 0;
		st->last_ns = now;
		return 1;
	}
	return consume_token(st, now, cost_ns, burst_ns);
}

static __always_inline int handle_l3(struct __sk_buff *skb, __u32 l3_off, __be16 proto)
{
	__u32 zero = 0;
	struct gwknop_config *cfg = bpf_map_lookup_elem(&config_map, &zero);
	if (!cfg || cfg->knock_port_be == 0) {
		return TC_ACT_OK;
	}

	struct rate_key rkey = {};
	__u32 l4_off = 0;

	if (proto == bpf_htons(ETH_P_IP)) {
		struct iphdr iph;
		if (bpf_skb_load_bytes(skb, l3_off, &iph, sizeof(iph)) < 0) {
			return TC_ACT_OK;
		}
		if (iph.version != 4 || iph.ihl < 5) {
			return TC_ACT_OK;
		}
		/* Do not reassemble IPv4 fragments; pass to kernel stack. */
		if (iph.frag_off & bpf_htons(0x3fff)) {
			return TC_ACT_OK;
		}
		if (iph.protocol != IPPROTO_UDP) {
			return TC_ACT_OK;
		}
		l4_off = l3_off + ((__u32)iph.ihl * 4);
		rkey.family = GWKNOP_FAMILY_IPV4;
		__builtin_memcpy(rkey.ip, &iph.saddr, 4);
	} else if (proto == bpf_htons(ETH_P_IPV6)) {
		struct ipv6hdr ip6h;
		if (bpf_skb_load_bytes(skb, l3_off, &ip6h, sizeof(ip6h)) < 0) {
			return TC_ACT_OK;
		}
		if (ip6h.version != 6) {
			return TC_ACT_OK;
		}
		/* V1 does not walk IPv6 extension headers. */
		if (ip6h.nexthdr != IPPROTO_UDP) {
			return TC_ACT_OK;
		}
		l4_off = l3_off + sizeof(ip6h);
		rkey.family = GWKNOP_FAMILY_IPV6;
		__builtin_memcpy(rkey.ip, &ip6h.saddr, 16);
	} else {
		return TC_ACT_OK;
	}

	struct udphdr udph;
	if (bpf_skb_load_bytes(skb, l4_off, &udph, sizeof(udph)) < 0) {
		return TC_ACT_OK;
	}

	if (udph.dest != cfg->knock_port_be) {
		return TC_ACT_OK;
	}

	/* From here on, packet explicitly targets knock_port -> always TC_ACT_SHOT for stealth. */
	inc_stat(STAT_RX_KNOCK);

	__u16 udp_len = bpf_ntohs(udph.len);
	if (udp_len < sizeof(udph)) {
		inc_stat(STAT_DROP_BAD_LEN);
		return TC_ACT_SHOT;
	}
	__u16 payload_len = udp_len - sizeof(udph);
	if (payload_len != cfg->len_v1_src && payload_len != cfg->len_v1_ip) {
		inc_stat(STAT_DROP_BAD_LEN);
		return TC_ACT_SHOT;
	}

	__u32 payload_off = l4_off + sizeof(udph);
	if (payload_off + payload_len > skb->len) {
		inc_stat(STAT_DROP_BAD_LEN);
		return TC_ACT_SHOT;
	}

	__u64 now = bpf_ktime_get_ns();
	if (!check_src_rate(&rkey, now, cfg->src_cost_ns, cfg->src_burst_ns)) {
		inc_stat(STAT_DROP_SRC_RATELIMIT);
		return TC_ACT_SHOT;
	}
	if (!check_global_rate(now, cfg->global_cost_ns, cfg->global_burst_ns)) {
		inc_stat(STAT_DROP_GLOBAL_RATELIMIT);
		return TC_ACT_SHOT;
	}

	struct spa_event *ev = bpf_ringbuf_reserve(&spa_events, sizeof(struct spa_event), 0);
	if (!ev) {
		inc_stat(STAT_DROP_RINGBUF_FULL);
		return TC_ACT_SHOT;
	}

	ev->family = rkey.family;
	ev->pad = 0;
	ev->payload_len = payload_len;
	__builtin_memcpy(ev->src_ip, rkey.ip, 16);

	long load_err = -1;
	if (payload_len == GWKNOP_LEN_V1_SRC) {
		load_err = bpf_skb_load_bytes(skb, payload_off, ev->payload, GWKNOP_LEN_V1_SRC);
	} else if (payload_len == GWKNOP_LEN_V1_IP) {
		load_err = bpf_skb_load_bytes(skb, payload_off, ev->payload, GWKNOP_LEN_V1_IP);
	}

	if (load_err < 0) {
		bpf_ringbuf_discard(ev, 0);
		inc_stat(STAT_DROP_BAD_LEN);
		return TC_ACT_SHOT;
	}

	bpf_ringbuf_submit(ev, 0);
	return TC_ACT_SHOT;
}

SEC("tc")
int gwknop_tc_eth(struct __sk_buff *skb)
{
	struct ethhdr eth;
	if (bpf_skb_load_bytes(skb, 0, &eth, sizeof(eth)) < 0) {
		return TC_ACT_OK;
	}

	__be16 proto = eth.h_proto;
	__u32 l3_off = sizeof(eth);

	/* Strip up to 2 inline 802.1Q / 802.1AD VLAN tags (hardware-offloaded VLAN already has L3 proto in eth.h_proto). */
	#pragma unroll
	for (int i = 0; i < 2; i++) {
		if (proto == bpf_htons(ETH_P_8021Q) || proto == bpf_htons(ETH_P_8021AD)) {
			struct vlan_hdr vh;
			if (bpf_skb_load_bytes(skb, l3_off, &vh, sizeof(vh)) < 0) {
				return TC_ACT_OK;
			}
			proto = vh.h_vlan_encapsulated_proto;
			l3_off += sizeof(vh);
		}
	}

	return handle_l3(skb, l3_off, proto);
}

SEC("tc")
int gwknop_tc_l3(struct __sk_buff *skb)
{
	return handle_l3(skb, 0, (__be16)skb->protocol);
}

char _license[] SEC("license") = "Dual BSD/GPL";
