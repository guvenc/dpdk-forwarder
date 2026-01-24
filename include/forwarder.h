#ifndef FORWARDER_H
#define FORWARDER_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>
#include <time.h>
#include <arpa/inet.h>

#include <rte_eal.h>
#include <rte_ethdev.h>
#include <rte_mbuf.h>
#include <rte_hash.h>
#include <rte_jhash.h>
#include <rte_ring.h>
#include <rte_lcore.h>
#include <rte_cycles.h>
#include <rte_prefetch.h>
#include <rte_malloc.h>
#include <rte_mempool.h>
#include <rte_ether.h>
#include <rte_ip.h>
#include <rte_udp.h>
#include <rte_tcp.h>
#include <rte_log.h>

extern int fwd_logtype;

#define FWD_LOG(level, fmt, ...) \
	rte_log(RTE_LOG_ ## level, fwd_logtype, "FWD: " fmt, ##__VA_ARGS__)

#define RX_RING_SIZE        1024
#define TX_RING_SIZE        1024
#define NUM_MBUFS           8191
#define MBUF_CACHE_SIZE     250
#define BURST_SIZE          128
#define STATS_RING_SIZE     65536

#define NUM_WORKER_CORES    4

#define DEFAULT_FLOW_TABLE_ENTRIES  (1 << 16)  /* 65536 entries */
#define DEFAULT_FLOW_TIMEOUT_SEC    10
#define DEFAULT_STATS_INTERVAL_SEC  1
#define AGING_BUDGET        64         /* Entries scanned per timer tick */
#define TIMER_RESOLUTION_US 1000       /* 1ms between housekeeping runs */

#define STATS_MSG_UPDATE    0

/* --------------------------------------------------------------------------
 * Data Structures
 * -------------------------------------------------------------------------- */

/* 5-Tuple Flow Key - union-based for IPv4/IPv6 support */
struct flow_key {
	union {
		struct {
			uint32_t src_ip;
			uint32_t dst_ip;
		} ipv4;
		struct {
			uint8_t src_ip[16];
			uint8_t dst_ip[16];
		} ipv6;
	} addr;
	uint16_t src_port;
	uint16_t dst_port;
	uint8_t  proto;
	uint8_t  pad[3];
} __attribute__((__packed__));

struct flow_data {
	uint64_t byte_count;        /* RX bytes */
	uint64_t packet_count;      /* RX packets */
	uint64_t tx_byte_count;     /* TX bytes */
	uint64_t tx_packet_count;   /* TX packets */
	uint64_t last_seen_tsc;
	uint64_t last_stats_export;
	uint32_t rss_hash;
	struct flow_key key;
} __attribute__((aligned(RTE_CACHE_LINE_SIZE)));

struct stats_msg {
	uint64_t timestamp;
	struct flow_key key;
	uint64_t rx_bytes;
	uint64_t tx_bytes;
	uint64_t rx_packets;
	uint64_t tx_packets;
	uint8_t  ip_version;
	uint8_t  worker_id;
};

struct worker_conf {
	struct rte_hash    *flow_table;
	struct rte_ring    *stats_ring;
	struct rte_mempool *flow_pool;
	struct rte_mempool *msg_pool;
	uint16_t           rx_port_id;
	uint16_t           tx_port_id;
	uint16_t           rx_queue_id;
	uint16_t           tx_queue_id;
	uint8_t            worker_id;
};

struct scribe_conf {
	struct rte_ring    *stats_ring;
	struct rte_mempool *msg_pool;
	const char         *csv_path_prefix;
	unsigned int       num_workers;
};

struct app_config {
	uint16_t rx_port_id;
	uint16_t tx_port_id;
	unsigned int worker_lcores[NUM_WORKER_CORES];
	unsigned int num_workers;
	unsigned int scribe_lcore;
	unsigned int socket_id;
	struct rte_mempool *mbuf_pool;
	struct rte_mempool *flow_pool;
	struct rte_mempool *msg_pool;
	struct rte_hash *flow_tables[NUM_WORKER_CORES];
	struct rte_ring *stats_ring;
};

extern volatile bool g_running;
extern bool g_rss_enabled;
extern bool g_rx_cksum_offload;
extern bool g_ipv6_enabled;
extern bool g_multicore_enabled;
extern uint32_t g_flow_table_entries;
extern uint64_t g_flow_timeout_sec;
extern uint64_t g_stats_interval_sec;
extern uint64_t g_tsc_hz;
extern struct timespec g_base_time;
extern uint64_t g_base_tsc;
extern uint64_t g_flow_timeout_tsc;
extern uint64_t g_stats_interval_tsc;
extern uint64_t g_timer_resolution_tsc;

#endif /* FORWARDER_H */
