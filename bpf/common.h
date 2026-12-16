#ifndef GWKNOP_COMMON_H
#define GWKNOP_COMMON_H

#include <linux/types.h>

#define GWKNOP_FAMILY_IPV4 4
#define GWKNOP_FAMILY_IPV6 6

#define GWKNOP_LEN_V1_SRC 58
#define GWKNOP_LEN_V1_IP  75
#define GWKNOP_MAX_PAYLOAD 80

#define STAT_RX_KNOCK            0
#define STAT_DROP_BAD_LEN        1
#define STAT_DROP_SRC_RATELIMIT  2
#define STAT_DROP_GLOBAL_RATELIMIT 3
#define STAT_DROP_RINGBUF_FULL   4
#define STAT_MAX                 5

struct gwknop_config {
	__be16 knock_port_be;
	__u16  len_v1_src;
	__u16  len_v1_ip;
	__u16  pad;
	__u64  src_cost_ns;
	__u64  src_burst_ns;
	__u64  global_cost_ns;
	__u64  global_burst_ns;
};

struct rate_key {
	__u8 family;
	__u8 pad[3];
	__u8 ip[16];
};

struct rate_state {
	__u64 tokens_ns;
	__u64 last_ns;
};

struct spa_event {
	__u8  family;
	__u8  pad;
	__u16 payload_len;
	__u8  src_ip[16];
	__u8  payload[GWKNOP_MAX_PAYLOAD];
};

#endif /* GWKNOP_COMMON_H */
