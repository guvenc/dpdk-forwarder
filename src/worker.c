#include "worker.h"

struct last_flow_cache {
	hash_sig_t rss_hash;
	struct flow_key key;
	struct flow_data *flow;
};

#define PREFETCH_OFFSET 4

#define FLOW_KEY_CMP_IPV4(a, b)					\
	((a)->addr.ipv4.src_ip == (b)->addr.ipv4.src_ip &&	\
	 (a)->addr.ipv4.dst_ip == (b)->addr.ipv4.dst_ip &&	\
	 (a)->src_port == (b)->src_port &&			\
	 (a)->dst_port == (b)->dst_port &&			\
	 (a)->proto == (b)->proto)

static __rte_always_inline int
ipv6_addr_equal(const uint8_t *a, const uint8_t *b)
{
	uint64_t a_hi, b_hi, a_lo, b_lo;

	memcpy(&a_hi, a + 8, 8);
	memcpy(&b_hi, b + 8, 8);
	memcpy(&a_lo, a, 8);
	memcpy(&b_lo, b, 8);
	return a_hi == b_hi && a_lo == b_lo;
}

#define FLOW_KEY_CMP_IPV6(a, b)						\
	(ipv6_addr_equal((a)->addr.ipv6.src_ip, (b)->addr.ipv6.src_ip) &&	\
	 ipv6_addr_equal((a)->addr.ipv6.dst_ip, (b)->addr.ipv6.dst_ip) &&	\
	 (a)->src_port == (b)->src_port &&				\
	 (a)->dst_port == (b)->dst_port &&				\
	 (a)->proto == (b)->proto)

#define FLOW_KEY_EQUAL(a, b, ipv6)				\
	((ipv6) ? FLOW_KEY_CMP_IPV6(a, b) : FLOW_KEY_CMP_IPV4(a, b))

static __rte_always_inline void
flow_key_clear_unused(struct flow_key *key, int ipv6_mode)
{
	memset(key->pad, 0, sizeof(key->pad));
	if (!ipv6_mode)
		memset(((uint8_t *)&key->addr) + sizeof(key->addr.ipv4), 0,
		       sizeof(key->addr) - sizeof(key->addr.ipv4));
}

static inline void format_ipv6_addr(const uint8_t *addr, char *buf, size_t buflen)
{
	snprintf(buf, buflen,
		 "%02x%02x:%02x%02x:%02x%02x:%02x%02x:"
		 "%02x%02x:%02x%02x:%02x%02x:%02x%02x",
		 addr[0], addr[1], addr[2], addr[3],
		 addr[4], addr[5], addr[6], addr[7],
		 addr[8], addr[9], addr[10], addr[11],
		 addr[12], addr[13], addr[14], addr[15]);
}

static __rte_always_inline void swap_mac_addrs(struct rte_ether_hdr *eth)
{
	uint8_t tmp[RTE_ETHER_ADDR_LEN];
	
	memcpy(tmp, &eth->dst_addr, RTE_ETHER_ADDR_LEN);
	memcpy(&eth->dst_addr, &eth->src_addr, RTE_ETHER_ADDR_LEN);
	memcpy(&eth->src_addr, tmp, RTE_ETHER_ADDR_LEN);
}

static __rte_always_inline void swap_ipv6_addrs(struct rte_ipv6_hdr *ip6)
{
	struct rte_ipv6_addr tmp = ip6->src_addr;
	ip6->src_addr = ip6->dst_addr;
	ip6->dst_addr = tmp;
}

static __rte_always_inline int
validate_ipv4_header(struct rte_mbuf *m, struct rte_ipv4_hdr *ip, uint8_t *ihl, uint16_t *total_len)
{
	if (unlikely((ip->version_ihl >> 4) != 4))
		return -1;

	*ihl = (ip->version_ihl & 0x0F) * 4;
	if (unlikely(*ihl < sizeof(struct rte_ipv4_hdr)))
		return -1;

	*total_len = rte_be_to_cpu_16(ip->total_length);
	if (unlikely(*total_len < *ihl || 
		     *total_len > m->pkt_len - sizeof(struct rte_ether_hdr)))
		return -1;

	uint16_t frag_off = rte_be_to_cpu_16(ip->fragment_offset);
	if (unlikely((frag_off & 0x1FFF) != 0 || (frag_off & 0x2000) != 0))
		return -1;

	return 0;
}

static __rte_always_inline int
validate_ipv6_header(struct rte_mbuf *m, struct rte_ipv6_hdr *ip6, uint16_t *payload_len)
{
	if (unlikely((rte_be_to_cpu_32(ip6->vtc_flow) >> 28) != 6))
		return -1;

	*payload_len = rte_be_to_cpu_16(ip6->payload_len);
	uint32_t total_len = sizeof(struct rte_ether_hdr) + sizeof(struct rte_ipv6_hdr) + *payload_len;
	if (unlikely(total_len > m->pkt_len))
		return -1;

	return 0;
}

static __rte_always_inline int
validate_udp_header(struct rte_udp_hdr *udp, uint16_t max_len)
{
	uint16_t udp_len = rte_be_to_cpu_16(udp->dgram_len);
	if (unlikely(udp_len < sizeof(struct rte_udp_hdr) || udp_len > max_len))
		return -1;
	return 0;
}

static __rte_always_inline int
validate_tcp_header(struct rte_tcp_hdr *tcp, uint16_t max_len)
{
	uint8_t tcp_hdr_len = (tcp->data_off >> 4) * 4;
	if (unlikely(tcp_hdr_len < sizeof(struct rte_tcp_hdr) || tcp_hdr_len > max_len))
		return -1;
	return 0;
}

static __rte_always_inline int
check_rx_checksum(struct rte_mbuf *m, int ipv6_mode)
{
	uint64_t ol_flags = m->ol_flags;

	if ((ol_flags & RTE_MBUF_F_RX_L4_CKSUM_MASK) == RTE_MBUF_F_RX_L4_CKSUM_BAD)
		return -1;

	if (!ipv6_mode) {
		if ((ol_flags & RTE_MBUF_F_RX_IP_CKSUM_MASK) == RTE_MBUF_F_RX_IP_CKSUM_BAD)
			return -1;
	}

	return 0;
}

static __rte_always_inline int
parse_ipv6_packet(struct rte_mbuf *m,
		  struct rte_ether_hdr *eth,
		  struct flow_key *key)
{
	if (unlikely(eth->ether_type != rte_cpu_to_be_16(RTE_ETHER_TYPE_IPV6)))
		return -1;

	if (unlikely(rte_pktmbuf_data_len(m) < sizeof(struct rte_ether_hdr) + sizeof(struct rte_ipv6_hdr)))
		return -1;

	struct rte_ipv6_hdr *ip6 = (struct rte_ipv6_hdr *)(eth + 1);

	uint16_t payload_len;
	if (unlikely(validate_ipv6_header(m, ip6, &payload_len) < 0))
		return -1;

	key->proto = ip6->proto;

	if (ip6->proto == IPPROTO_UDP) {
		if (unlikely(m->pkt_len < sizeof(struct rte_ether_hdr) + sizeof(struct rte_ipv6_hdr) + sizeof(struct rte_udp_hdr)))
			return -1;
		
		struct rte_udp_hdr *udp = (struct rte_udp_hdr *)(ip6 + 1);
		if (unlikely(validate_udp_header(udp, payload_len) < 0))
			return -1;
		
		key->src_port = udp->src_port;
		key->dst_port = udp->dst_port;
	} else if (ip6->proto == IPPROTO_TCP) {
		if (unlikely(m->pkt_len < sizeof(struct rte_ether_hdr) + sizeof(struct rte_ipv6_hdr) + sizeof(struct rte_tcp_hdr)))
			return -1;
		
		struct rte_tcp_hdr *tcp = (struct rte_tcp_hdr *)(ip6 + 1);
		if (unlikely(validate_tcp_header(tcp, payload_len) < 0))
			return -1;
		
		key->src_port = tcp->src_port;
		key->dst_port = tcp->dst_port;
	} else {
		return -1;
	}

	memcpy(key->addr.ipv6.src_ip, ip6->src_addr.a, 16);
	memcpy(key->addr.ipv6.dst_ip, ip6->dst_addr.a, 16);

	if (unlikely(rte_log_get_level(fwd_logtype) >= (int)RTE_LOG_DEBUG)) {
		char src_str[40], dst_str[40];
		format_ipv6_addr(key->addr.ipv6.src_ip, src_str, sizeof(src_str));
		format_ipv6_addr(key->addr.ipv6.dst_ip, dst_str, sizeof(dst_str));
		FWD_LOG(DEBUG,
			"RX pkt: [%s]:%u -> [%s]:%u proto=%u len=%u rss=0x%x\n",
			src_str, rte_be_to_cpu_16(key->src_port),
			dst_str, rte_be_to_cpu_16(key->dst_port),
			key->proto, m->pkt_len, m->hash.rss);
	}

	int cmp = memcmp(key->addr.ipv6.src_ip, key->addr.ipv6.dst_ip, 16);
	if (cmp > 0 || (cmp == 0 && key->src_port > key->dst_port)) {
		uint8_t tmp_ip[16];
		memcpy(tmp_ip, key->addr.ipv6.src_ip, 16);
		memcpy(key->addr.ipv6.src_ip, key->addr.ipv6.dst_ip, 16);
		memcpy(key->addr.ipv6.dst_ip, tmp_ip, 16);
		uint16_t tmp_port = key->src_port;
		key->src_port = key->dst_port;
		key->dst_port = tmp_port;
	}

	return 0;
}

static __rte_always_inline int
parse_ipv4_packet(struct rte_mbuf *m,
		  struct rte_ether_hdr *eth,
		  struct flow_key *key)
{
	if (unlikely(eth->ether_type != rte_cpu_to_be_16(RTE_ETHER_TYPE_IPV4)))
		return -1;

	if (unlikely(rte_pktmbuf_data_len(m) < sizeof(struct rte_ether_hdr) + sizeof(struct rte_ipv4_hdr)))
		return -1;

	struct rte_ipv4_hdr *ip = (struct rte_ipv4_hdr *)(eth + 1);

	uint8_t ihl;
	uint16_t total_len;
	if (unlikely(validate_ipv4_header(m, ip, &ihl, &total_len) < 0))
		return -1;

	key->addr.ipv4.src_ip = ip->src_addr;
	key->addr.ipv4.dst_ip = ip->dst_addr;
	key->proto = ip->next_proto_id;

	if (ip->next_proto_id == IPPROTO_UDP) {
		if (unlikely(m->pkt_len < sizeof(struct rte_ether_hdr) + ihl + sizeof(struct rte_udp_hdr)))
			return -1;
		
		struct rte_udp_hdr *udp = (struct rte_udp_hdr *)((uint8_t *)ip + ihl);
		if (unlikely(validate_udp_header(udp, total_len - ihl) < 0))
			return -1;
		
		key->src_port = udp->src_port;
		key->dst_port = udp->dst_port;
	} else if (ip->next_proto_id == IPPROTO_TCP) {
		if (unlikely(m->pkt_len < sizeof(struct rte_ether_hdr) + ihl + sizeof(struct rte_tcp_hdr)))
			return -1;
		
		struct rte_tcp_hdr *tcp = (struct rte_tcp_hdr *)((uint8_t *)ip + ihl);
		if (unlikely(validate_tcp_header(tcp, total_len - ihl) < 0))
			return -1;
		
		key->src_port = tcp->src_port;
		key->dst_port = tcp->dst_port;
	} else {
		return -1;
	}

	FWD_LOG(DEBUG,
		"RX pkt: %u.%u.%u.%u:%u -> %u.%u.%u.%u:%u "
		"proto=%u len=%u rss=0x%x\n",
		(ip->src_addr) & 0xFF,
		(ip->src_addr >> 8) & 0xFF,
		(ip->src_addr >> 16) & 0xFF,
		(ip->src_addr >> 24) & 0xFF,
		rte_be_to_cpu_16(key->src_port),
		(ip->dst_addr) & 0xFF,
		(ip->dst_addr >> 8) & 0xFF,
		(ip->dst_addr >> 16) & 0xFF,
		(ip->dst_addr >> 24) & 0xFF,
		rte_be_to_cpu_16(key->dst_port),
		ip->next_proto_id, m->pkt_len, m->hash.rss);

	if (rte_be_to_cpu_32(key->addr.ipv4.src_ip) > rte_be_to_cpu_32(key->addr.ipv4.dst_ip) ||
	    (key->addr.ipv4.src_ip == key->addr.ipv4.dst_ip &&
	     rte_be_to_cpu_16(key->src_port) > rte_be_to_cpu_16(key->dst_port))) {
		uint32_t tmp_ip = key->addr.ipv4.src_ip;
		key->addr.ipv4.src_ip = key->addr.ipv4.dst_ip;
		key->addr.ipv4.dst_ip = tmp_ip;
		uint16_t tmp_port = key->src_port;
		key->src_port = key->dst_port;
		key->dst_port = tmp_port;
	}

	return 0;
}

static __rte_always_inline void
enqueue_stats(struct rte_ring *ring,
	      struct rte_mempool *pool,
	      const struct flow_data *flow,
	      uint8_t worker_id)
{
	struct stats_msg *msg;

	if (unlikely(rte_mempool_get(pool, (void **)&msg) < 0))
		return;

	msg->timestamp = rte_rdtsc();
	memcpy(&msg->key, &flow->key, sizeof(struct flow_key));
	msg->rx_bytes = flow->byte_count;
	msg->tx_bytes = flow->tx_byte_count;
	msg->rx_packets = flow->packet_count;
	msg->tx_packets = flow->tx_packet_count;
	msg->ip_version = g_ipv6_enabled ? 6 : 4;
	msg->worker_id = worker_id;

	if (unlikely(rte_ring_enqueue(ring, msg) != 0))
		rte_mempool_put(pool, msg);
}

static __rte_always_inline void
housekeep_flows(uint64_t now,
		struct rte_hash *flow_table,
		struct rte_mempool *flow_pool,
		struct rte_ring *ring,
		struct rte_mempool *msg_pool,
		uint32_t *iterator_state,
		struct last_flow_cache *cache,
		uint8_t worker_id)
{
	const void *key;
	void *data;
	int32_t pos;

	for (int i = 0; i < AGING_BUDGET; i++) {
		pos = rte_hash_iterate(flow_table, &key, &data, iterator_state);

		if (pos == -ENOENT) {
			*iterator_state = 0;
			break;
		}
		if (pos < 0)
			break;

		struct flow_data *flow = (struct flow_data *)data;

		if (now - flow->last_seen_tsc > g_flow_timeout_tsc) {
			FWD_LOG(DEBUG,
				"Flow AGED: rss_hash=0x%x pkts=%lu bytes=%lu\n",
				flow->rss_hash, flow->packet_count, flow->byte_count);

			rte_hash_del_key_with_hash(flow_table, key, flow->rss_hash);

			if (unlikely(cache->flow == flow)) {
				cache->flow = NULL;
				cache->rss_hash = 0;
			}

			rte_mempool_put(flow_pool, flow);
		} else if (now - flow->last_stats_export > g_stats_interval_tsc) {
			enqueue_stats(ring, msg_pool, flow, worker_id);
			flow->last_stats_export = now;
		}
	}
}

static __rte_always_inline void
evict_flows(struct rte_hash *flow_table,
	    struct rte_mempool *flow_pool,
	    struct last_flow_cache *cache,
	    struct flow_data **evict_buf,
	    uint32_t evict_count)
{
	uint32_t collected = 0;
	const void *key;
	void *data;
	uint32_t iter = 0;

	while (collected < evict_count &&
	       rte_hash_iterate(flow_table, &key, &data, &iter) >= 0)
		evict_buf[collected++] = (struct flow_data *)data;

	for (uint32_t i = 0; i < collected; i++) {
		rte_hash_del_key_with_hash(flow_table, &evict_buf[i]->key,
					   evict_buf[i]->rss_hash);

		if (unlikely(cache->flow == evict_buf[i])) {
			cache->flow = NULL;
			cache->rss_hash = 0;
		}

		FWD_LOG(DEBUG,
			"Flow EVICTED: rss_hash=0x%x pkts=%lu bytes=%lu\n",
			evict_buf[i]->rss_hash, evict_buf[i]->packet_count,
			evict_buf[i]->byte_count);

		rte_mempool_put(flow_pool, evict_buf[i]);
	}

	if (collected > 0)
		FWD_LOG(WARNING, "Eviction: evicted %u flows\n", collected);
}

static __rte_always_inline struct flow_data *
lookup_or_create_flow(struct rte_hash *flow_table,
		      struct rte_mempool *flow_pool,
		      struct flow_key *key,
		      hash_sig_t rss_hash,
		      uint16_t pkt_len,
		      uint64_t now,
		      struct last_flow_cache *cache,
		      struct flow_data **evict_buf,
		      uint32_t evict_count,
		      int ipv6_mode)
{
	struct flow_data *flow;

	if (likely(cache->flow != NULL && cache->rss_hash == rss_hash &&
		   FLOW_KEY_EQUAL(&cache->key, key, ipv6_mode))) {
		flow = cache->flow;
		flow->packet_count++;
		flow->byte_count += pkt_len;
		flow->last_seen_tsc = now;
		return flow;
	}

	flow_key_clear_unused(key, ipv6_mode);

	int ret = rte_hash_lookup_with_hash_data(flow_table, key, rss_hash,
						 (void **)&flow);

	if (likely(ret >= 0)) {
		flow->packet_count++;
		flow->byte_count += pkt_len;
		flow->last_seen_tsc = now;

		cache->rss_hash = rss_hash;
		memcpy(&cache->key, key, sizeof(struct flow_key));
		cache->flow = flow;

		FWD_LOG(DEBUG, "Flow HIT: rss_hash=0x%x pkts=%lu bytes=%lu\n",
			flow->rss_hash, flow->packet_count, flow->byte_count);
		return flow;
	}

	if (unlikely(rte_mempool_get(flow_pool, (void **)&flow) != 0)) {
		FWD_LOG(ERR, "Flow pool empty, dropping packet\n");
		return NULL;
	}

	flow->packet_count = 1;
	flow->byte_count = pkt_len;
	flow->tx_packet_count = 0;
	flow->tx_byte_count = 0;
	flow->last_seen_tsc = now;
	flow->last_stats_export = now;
	flow->rss_hash = rss_hash;
	memcpy(&flow->key, key, sizeof(struct flow_key));

	if (unlikely(rte_hash_count(flow_table) >= (int32_t)(g_flow_table_entries * 9 / 10)))
		evict_flows(flow_table, flow_pool, cache, evict_buf, evict_count);

	ret = rte_hash_add_key_with_hash_data(flow_table, key, rss_hash, flow);

	if (unlikely(ret < 0)) {
		rte_mempool_put(flow_pool, flow);
		FWD_LOG(ERR, "Failed to insert flow after eviction: %d\n", ret);
		return NULL;
	}

	cache->rss_hash = rss_hash;
	memcpy(&cache->key, key, sizeof(struct flow_key));
	cache->flow = flow;

	FWD_LOG(DEBUG, "Flow NEW: rss_hash=0x%x\n", flow->rss_hash);
	return flow;
}

int worker_main(void *arg)
{
	struct worker_conf *conf = (struct worker_conf *)arg;
	struct rte_hash *flow_table = conf->flow_table;
	struct rte_ring *ring = conf->stats_ring;
	struct rte_mempool *flow_pool = conf->flow_pool;
	struct rte_mempool *msg_pool = conf->msg_pool;
	const uint16_t rx_port = conf->rx_port_id;
	const uint16_t tx_port = conf->tx_port_id;
	const uint16_t rx_queue = conf->rx_queue_id;
	const uint16_t tx_queue = conf->tx_queue_id;
	const uint8_t worker_id = conf->worker_id;
	const int ipv6_mode = g_ipv6_enabled;
	const int rss_enabled = g_rss_enabled;
	const int rx_cksum = g_rx_cksum_offload;
	struct rte_mbuf *pkts[BURST_SIZE];
	struct rte_mbuf *tx_pkts[BURST_SIZE];
	struct flow_data *tx_flows[BURST_SIZE];
	uint16_t tx_lens[BURST_SIZE];
	uint32_t iterator_state = 0;
	uint64_t last_housekeep_tsc = rte_rdtsc();
	struct last_flow_cache cache;
	memset(&cache, 0, sizeof(cache));
	uint32_t evict_count = (g_flow_table_entries + 99) / 100;
	struct flow_data **evict_buf = rte_zmalloc(NULL, evict_count * sizeof(*evict_buf), 0);
	if (!evict_buf) {
		FWD_LOG(ERR, "Worker %u: failed to allocate eviction buffer\n", worker_id);
		return -1;
	}

	FWD_LOG(INFO, "Worker %u on lcore %u started (rx_port %u, tx_port %u, queue %u)\n",
		worker_id, rte_lcore_id(), rx_port, tx_port, rx_queue);

	while (likely(g_running)) {
		uint64_t now = rte_rdtsc();
		uint16_t tx_count = 0;
		uint16_t nb_rx;

		if (unlikely(now - last_housekeep_tsc > g_timer_resolution_tsc)) {
			housekeep_flows(now, flow_table, flow_pool, ring,
					msg_pool, &iterator_state, &cache,
					worker_id);
			last_housekeep_tsc = now;
		}

		nb_rx = rte_eth_rx_burst(rx_port, rx_queue, pkts, BURST_SIZE);
		if (unlikely(nb_rx == 0))
			continue;

		FWD_LOG(DEBUG, "RX burst: %u packets from port %u queue %u\n",
			nb_rx, rx_port, rx_queue);

		for (uint16_t i = 0; i < nb_rx; i++) {
			struct rte_mbuf *m = pkts[i];
			struct rte_ether_hdr *eth = rte_pktmbuf_mtod(m, struct rte_ether_hdr *);
			struct flow_key key;
			hash_sig_t rss_hash;
			uint16_t pkt_len;
			int parse_ret;

			if (i + PREFETCH_OFFSET < nb_rx)
				rte_prefetch0(rte_pktmbuf_mtod(pkts[i + PREFETCH_OFFSET], void *));

			if (unlikely(rx_cksum && check_rx_checksum(m, ipv6_mode) < 0)) {
				rte_pktmbuf_free(m);
				continue;
			}

			if (ipv6_mode)
				parse_ret = parse_ipv6_packet(m, eth, &key);
			else
				parse_ret = parse_ipv4_packet(m, eth, &key);

			// Drop packets which are not ipv6 in ipv4 mode or not ipv4 in ipv6 mode
			// and also which are not TCP/UDP and which are invalid
			if (unlikely(parse_ret < 0)) {
				rte_pktmbuf_free(m);
				continue;
			}

			if (likely(rss_enabled))
				rss_hash = m->hash.rss;
			else {
				flow_key_clear_unused(&key, ipv6_mode);
				rss_hash = rte_jhash(&key, sizeof(struct flow_key), 0);
			}

			pkt_len = m->pkt_len;

			struct flow_data *flow = lookup_or_create_flow(
				flow_table, flow_pool, &key, rss_hash, pkt_len, now, &cache,
				evict_buf, evict_count, ipv6_mode);

			swap_mac_addrs(eth);

			if (ipv6_mode) {
				struct rte_ipv6_hdr *ip6 = (struct rte_ipv6_hdr *)(eth + 1);
				swap_ipv6_addrs(ip6);
			}

			tx_pkts[tx_count] = m;
			tx_flows[tx_count] = flow;
			tx_lens[tx_count] = pkt_len;
			tx_count++;
		}

		if (likely(tx_count > 0)) {
			uint16_t nb_tx = rte_eth_tx_burst(tx_port, tx_queue, tx_pkts, tx_count);

			FWD_LOG(DEBUG, "TX burst: %u/%u packets to port %u queue %u\n",
				nb_tx, tx_count, tx_port, tx_queue);

			for (uint16_t i = 0; i < nb_tx; i++) {
				if (likely(tx_flows[i] != NULL)) {
					tx_flows[i]->tx_packet_count++;
					tx_flows[i]->tx_byte_count += tx_lens[i];
				}
			}

			if (unlikely(nb_tx < tx_count)) {
				for (uint16_t i = nb_tx; i < tx_count; i++) {
					rte_pktmbuf_free(tx_pkts[i]);
				}
			}
		}
	}

	rte_free(evict_buf);
	FWD_LOG(INFO, "Worker lcore %u exiting\n", rte_lcore_id());
	return 0;
}