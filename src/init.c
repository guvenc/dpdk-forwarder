#define _GNU_SOURCE
#include <signal.h>
#include <net/if.h>

#include "init.h"
#include "worker.h"
#include "scribe.h"

bool g_rss_enabled = true;
bool g_rx_cksum_offload = false;

static uint8_t rss_symmetric_key[52] = {
	0x6D, 0x5A, 0x6D, 0x5A, 0x6D, 0x5A, 0x6D, 0x5A,
	0x6D, 0x5A, 0x6D, 0x5A, 0x6D, 0x5A, 0x6D, 0x5A,
	0x6D, 0x5A, 0x6D, 0x5A, 0x6D, 0x5A, 0x6D, 0x5A,
	0x6D, 0x5A, 0x6D, 0x5A, 0x6D, 0x5A, 0x6D, 0x5A,
	0x6D, 0x5A, 0x6D, 0x5A, 0x6D, 0x5A, 0x6D, 0x5A,
	0x6D, 0x5A, 0x6D, 0x5A, 0x6D, 0x5A, 0x6D, 0x5A,
	0x6D, 0x5A, 0x6D, 0x5A,
};

static int find_port_by_ifname(const char *ifname, uint16_t *port_id)
{
	unsigned int target_ifindex = if_nametoindex(ifname);
	if (target_ifindex == 0) {
		FWD_LOG(ERR, "Interface '%s' not found in kernel\n",
			ifname);
		return -1;
	}

	uint16_t pid;
	RTE_ETH_FOREACH_DEV(pid) {
		struct rte_eth_dev_info dev_info;
		if (rte_eth_dev_info_get(pid, &dev_info) != 0)
			continue;
		if (dev_info.if_index == target_ifindex) {
			*port_id = pid;
			return 0;
		}
	}

	FWD_LOG(ERR,
		"No DPDK port found for interface '%s' (ifindex %u)\n",
		ifname, target_ifindex);
	return -1;
}

static int port_init(uint16_t port, struct rte_mempool *mbuf_pool)
{
	uint64_t rss_hf;
	if (g_ipv6_enabled) {
		rss_hf = RTE_ETH_RSS_IPV6 |
		         RTE_ETH_RSS_NONFRAG_IPV6_TCP |
		         RTE_ETH_RSS_NONFRAG_IPV6_UDP;
	} else {
		rss_hf = RTE_ETH_RSS_IP |
		         RTE_ETH_RSS_TCP |
		         RTE_ETH_RSS_UDP;
	}

	struct rte_eth_conf port_conf = {
		.rxmode = {
			.mq_mode = RTE_ETH_MQ_RX_RSS,
		},
		.rx_adv_conf = {
			.rss_conf = {
				.rss_key = rss_symmetric_key,
				.rss_key_len = sizeof(rss_symmetric_key),
				.rss_hf = rss_hf,
			},
		},
	};

	struct rte_eth_dev_info dev_info;
	int ret;

	if (!rte_eth_dev_is_valid_port(port))
		return -1;

	ret = rte_eth_dev_info_get(port, &dev_info);
	if (ret != 0) {
		FWD_LOG(ERR, "Error getting dev info for port %u: %s\n",
			port, strerror(-ret));
		return ret;
	}

	port_conf.rx_adv_conf.rss_conf.rss_hf &= dev_info.flow_type_rss_offloads;

	if (dev_info.hash_key_size > 0 &&
	    dev_info.hash_key_size <= sizeof(rss_symmetric_key))
		port_conf.rx_adv_conf.rss_conf.rss_key_len = dev_info.hash_key_size;

	if (dev_info.rx_offload_capa & RTE_ETH_RX_OFFLOAD_CHECKSUM) {
		port_conf.rxmode.offloads |= RTE_ETH_RX_OFFLOAD_CHECKSUM;
		g_rx_cksum_offload = true;
		FWD_LOG(INFO, "Port %u: RX checksum offload enabled\n", port);
	} else {
		FWD_LOG(WARNING, "Port %u: RX checksum offload not supported\n", port);
	} 

	uint16_t num_queues = g_multicore_enabled ? NUM_WORKER_CORES : 1;

	if (num_queues > dev_info.max_rx_queues ||
	    num_queues > dev_info.max_tx_queues) {
		FWD_LOG(ERR,
			"Port %u: device supports max %u RX / %u TX queues, "
			"requested %u\n",
			port, dev_info.max_rx_queues, dev_info.max_tx_queues,
			num_queues);
		return -ENOTSUP;
	}

	ret = rte_eth_dev_configure(port, num_queues, num_queues, &port_conf);
	if (ret != 0)
		return ret;

	uint16_t nb_rxd = RX_RING_SIZE;
	uint16_t nb_txd = TX_RING_SIZE;
	ret = rte_eth_dev_adjust_nb_rx_tx_desc(port, &nb_rxd, &nb_txd);
	if (ret != 0)
		return ret;

	for (uint16_t q = 0; q < num_queues; q++) {
		ret = rte_eth_rx_queue_setup(port, q, nb_rxd,
					     rte_eth_dev_socket_id(port), NULL,
					     mbuf_pool);
		if (ret < 0) {
			FWD_LOG(ERR, "Port %u: RX queue %u setup failed: %d\n",
				port, q, ret);
			return ret;
		}
	}

	struct rte_eth_txconf txconf = dev_info.default_txconf;
	for (uint16_t q = 0; q < num_queues; q++) {
		ret = rte_eth_tx_queue_setup(port, q, nb_txd,
					     rte_eth_dev_socket_id(port), &txconf);
		if (ret < 0) {
			FWD_LOG(ERR, "Port %u: TX queue %u setup failed: %d\n",
				port, q, ret);
			return ret;
		}
	}

	ret = rte_eth_dev_start(port);
	if (ret < 0)
		return ret;

	ret = rte_eth_promiscuous_enable(port);
	if (ret != 0) {
		FWD_LOG(WARNING,
			"Failed to enable promiscuous mode on port %u: %s\n",
			port, strerror(-ret));
	}

	FWD_LOG(INFO, "Port %u: configured %u RX queues, %u TX queues\n",
		port, num_queues, num_queues);

	return 0;
}

static int verify_rss_config(uint16_t port)
{
	uint8_t current_key[52] = {0};
	struct rte_eth_rss_conf rss_conf = {
		.rss_key = current_key,
		.rss_key_len = sizeof(current_key),
	};

	int ret = rte_eth_dev_rss_hash_conf_get(port, &rss_conf);
	if (ret != 0) {
		FWD_LOG(WARNING,
			"Port %u: cannot read RSS config (ret=%d), "
			"skipping verification.\n", port, ret);
		return -1;
	}

	uint64_t required_hf;
	if (g_ipv6_enabled) {
		required_hf = RTE_ETH_RSS_IPV6 |
		              RTE_ETH_RSS_NONFRAG_IPV6_TCP |
		              RTE_ETH_RSS_NONFRAG_IPV6_UDP;
	} else {
		required_hf = RTE_ETH_RSS_IP |
		              RTE_ETH_RSS_TCP |
		              RTE_ETH_RSS_UDP;
	}
	uint64_t active_hf = rss_conf.rss_hf;

	if (g_ipv6_enabled) {
		if ((active_hf & RTE_ETH_RSS_IPV6) == 0)
			FWD_LOG(WARNING, "Port %u: RSS_IPV6 not active\n", port);
		if ((active_hf & RTE_ETH_RSS_NONFRAG_IPV6_TCP) == 0)
			FWD_LOG(WARNING, "Port %u: RSS_NONFRAG_IPV6_TCP not active\n", port);
		if ((active_hf & RTE_ETH_RSS_NONFRAG_IPV6_UDP) == 0)
			FWD_LOG(WARNING, "Port %u: RSS_NONFRAG_IPV6_UDP not active\n", port);
	} else {
		if ((active_hf & RTE_ETH_RSS_IP) == 0)
			FWD_LOG(WARNING, "Port %u: RSS_IP not active\n", port);
		if ((active_hf & RTE_ETH_RSS_TCP) == 0)
			FWD_LOG(WARNING, "Port %u: RSS_TCP not active\n", port);
		if ((active_hf & RTE_ETH_RSS_UDP) == 0)
			FWD_LOG(WARNING, "Port %u: RSS_UDP not active\n", port);
	}

	if ((active_hf & required_hf) == 0) {
		FWD_LOG(WARNING,
			"Port %u: no RSS hash functions active (hf=0x%lx), "
			"flow distribution will not work.\n",
			port, (unsigned long)active_hf);
		return -1;
	} else {
		FWD_LOG(INFO, "Port %u: RSS hash functions active: 0x%lx\n",
			port, (unsigned long)active_hf);
	}

	if (rss_conf.rss_key_len == 0) {
		FWD_LOG(WARNING,
			"Port %u: driver did not return RSS key, "
			"cannot verify symmetric key.\n", port);
		return -1;
	}

	uint8_t key_len = rss_conf.rss_key_len;
	if (key_len > sizeof(rss_symmetric_key))
		key_len = sizeof(rss_symmetric_key);

	if (memcmp(rss_symmetric_key, current_key, key_len) != 0) {
		FWD_LOG(WARNING,
			"Port %u: NIC did not accept symmetric RSS key! "
			"Bidirectional flow matching may fail.\n", port);
		return -1;
	} else {
		FWD_LOG(INFO,
			"Port %u: symmetric RSS key verified (%u bytes)\n",
			port, rss_conf.rss_key_len);
	}

	return 0;
}

static struct rte_hash *create_flow_table(unsigned int socket_id,
					  unsigned int table_id)
{
	char name[32];
	snprintf(name, sizeof(name), "flow_table_%u", table_id);

	struct rte_hash_parameters params = {
		.name = name,
		.entries = g_flow_table_entries,
		.key_len = sizeof(struct flow_key),
		.hash_func = NULL,
		.hash_func_init_val = 0,
		.socket_id = socket_id,
		.extra_flag = RTE_HASH_EXTRA_FLAGS_EXT_TABLE,
	};

	struct rte_hash *ht = rte_hash_create(&params);
	if (ht == NULL)
		rte_exit(EXIT_FAILURE, "Failed to create flow hash table %u\n",
			 table_id);

	return ht;
}

void init_eal_and_parse_args(int *argc, char ***argv,
			     const char **rx_ifname,
			     const char **tx_ifname)
{
	int ret = rte_eal_init(*argc, *argv);
	if (ret < 0)
		rte_exit(EXIT_FAILURE, "EAL init failed\n");
	*argc -= ret;
	*argv += ret;

	if (*argc < 3) {
		fprintf(stderr, "Usage: %s [EAL options] -- <rx_iface> <tx_iface> "
			"[--enable-ipv6] [--enable-multi-core] "
			"[--stats-interval <sec>] [--age-timeout <sec>] "
			"[--flow-table-size <entries>]\n",
			(*argv)[0]);
		rte_exit(EXIT_FAILURE,
			 "Expected 2 interface names: <rx_iface> <tx_iface>\n");
	}
	*rx_ifname = (*argv)[1];
	*tx_ifname = (*argv)[2];

	for (int i = 3; i < *argc; i++) {
		if (strcmp((*argv)[i], "--enable-ipv6") == 0) {
			g_ipv6_enabled = true;
		} else if (strcmp((*argv)[i], "--enable-multi-core") == 0) {
			g_multicore_enabled = true;
		} else if (strcmp((*argv)[i], "--stats-interval") == 0) {
			if (i + 1 < *argc) {
				g_stats_interval_sec = strtoul((*argv)[i+1], NULL, 10);
				i++;
			} else {
				FWD_LOG(ERR, "Missing value for --stats-interval\n");
			}
		} else if (strcmp((*argv)[i], "--age-timeout") == 0) {
			if (i + 1 < *argc) {
				g_flow_timeout_sec = strtoul((*argv)[i+1], NULL, 10);
				i++;
			} else {
				FWD_LOG(ERR, "Missing value for --age-timeout\n");
			}
		} else if (strcmp((*argv)[i], "--flow-table-size") == 0) {
			if (i + 1 < *argc) {
				g_flow_table_entries = strtoul((*argv)[i+1], NULL, 10);
				if (g_flow_table_entries == 0 || (g_flow_table_entries & (g_flow_table_entries - 1)) != 0) {
					rte_exit(EXIT_FAILURE, "Flow table size must be a power of 2\n");
				}
				i++;
			} else {
				FWD_LOG(ERR, "Missing value for --flow-table-size\n");
			}
		}
	}

	if (g_ipv6_enabled) {
		FWD_LOG(INFO, "IPv6 mode enabled\n");
	} else {
		FWD_LOG(INFO, "IPv4 mode enabled (default)\n");
	}

	if (g_multicore_enabled) {
		FWD_LOG(INFO, "Multi-core mode enabled (%d worker cores)\n",
			NUM_WORKER_CORES);
	} else {
		FWD_LOG(INFO, "Single-core mode (default)\n");
	}

	FWD_LOG(INFO, "Configuration: Stats Interval=%lu s, Age Timeout=%lu s, Flow Table Entries=%u\n",
		g_stats_interval_sec, g_flow_timeout_sec, g_flow_table_entries);

	signal(SIGINT, signal_handler);
	signal(SIGTERM, signal_handler);
}

void resolve_ports(const char *rx_ifname, const char *tx_ifname,
		   uint16_t *rx_port_id, uint16_t *tx_port_id)
{
	if (find_port_by_ifname(rx_ifname, rx_port_id) != 0)
		rte_exit(EXIT_FAILURE,
			 "Cannot find DPDK port for RX interface '%s'\n",
			 rx_ifname);
	if (find_port_by_ifname(tx_ifname, tx_port_id) != 0)
		rte_exit(EXIT_FAILURE,
			 "Cannot find DPDK port for TX interface '%s'\n",
			 tx_ifname);

	FWD_LOG(INFO,
		"RX interface '%s' -> port %u, TX interface '%s' -> port %u\n",
		rx_ifname, *rx_port_id, tx_ifname, *tx_port_id);
}

void init_timing_constants(void)
{
	g_tsc_hz = rte_get_tsc_hz();
	clock_gettime(CLOCK_REALTIME, &g_base_time);
	g_base_tsc = rte_rdtsc();
	g_flow_timeout_tsc = g_tsc_hz * g_flow_timeout_sec;
	g_stats_interval_tsc = g_tsc_hz * g_stats_interval_sec;
	g_timer_resolution_tsc = (g_tsc_hz * TIMER_RESOLUTION_US) / 1000000ULL;
}

void assign_worker_lcores(unsigned int *worker_lcores,
			  unsigned int *num_workers,
			  unsigned int *scribe_lcore)
{
	unsigned int required_workers = g_multicore_enabled ? NUM_WORKER_CORES : 1;
	unsigned int min_lcores = 2 + required_workers; /* main + workers + scribe */

	if (rte_lcore_count() < min_lcores)
		rte_exit(EXIT_FAILURE,
			 "Need at least %u lcores (main + %u workers + scribe), "
			 "have %u\n",
			 min_lcores, required_workers, rte_lcore_count());

	*num_workers = 0;
	*scribe_lcore = RTE_MAX_LCORE;
	unsigned int lcore_id;

	RTE_LCORE_FOREACH_WORKER(lcore_id) {
		if (*num_workers < required_workers) {
			worker_lcores[*num_workers] = lcore_id;
			(*num_workers)++;
		} else if (*scribe_lcore == RTE_MAX_LCORE) {
			*scribe_lcore = lcore_id;
			break;
		}
	}

	if (*num_workers < required_workers || *scribe_lcore == RTE_MAX_LCORE)
		rte_exit(EXIT_FAILURE,
			 "Could not assign %u worker lcores + scribe lcore\n",
			 required_workers);

	FWD_LOG(INFO, "Assigned %u worker lcores, scribe on lcore %u\n",
		*num_workers, *scribe_lcore);
}

void create_memory_pools(unsigned int socket_id,
			 struct rte_mempool **mbuf_pool,
			 struct rte_mempool **flow_pool,
			 struct rte_mempool **msg_pool)
{
	unsigned int num_workers = g_multicore_enabled ? NUM_WORKER_CORES : 1;

	unsigned int num_mbufs = NUM_MBUFS * num_workers;
	*mbuf_pool = rte_pktmbuf_pool_create("MBUF_POOL", num_mbufs,
					     MBUF_CACHE_SIZE, 0,
					     RTE_MBUF_DEFAULT_BUF_SIZE,
					     socket_id);
	if (*mbuf_pool == NULL)
		rte_exit(EXIT_FAILURE, "Cannot create mbuf pool\n");

	unsigned int total_entries = g_flow_table_entries * num_workers;
	unsigned int flow_pool_size = total_entries + (total_entries / 20) + 1;
	unsigned int cache_size = 512;
	if (flow_pool_size < 1024)
		cache_size = 0;

	*flow_pool = rte_mempool_create("FLOW_POOL", flow_pool_size,
					sizeof(struct flow_data), cache_size, 0,
					NULL, NULL, NULL, NULL, socket_id, 0);
	if (*flow_pool == NULL)
		rte_exit(EXIT_FAILURE, "Cannot create flow mempool\n");

	unsigned int msg_pool_size = STATS_RING_SIZE * 4 * num_workers;
	*msg_pool = rte_mempool_create("MSG_POOL", msg_pool_size,
				       sizeof(struct stats_msg), 512, 0,
				       NULL, NULL, NULL, NULL, socket_id, 0);
	if (*msg_pool == NULL)
		rte_exit(EXIT_FAILURE, "Cannot create msg mempool\n");

	FWD_LOG(INFO, "Memory pools: mbufs=%u, flows=%u, msgs=%u\n",
		num_mbufs, flow_pool_size, msg_pool_size);
}

void init_ports_and_verify_rss(uint16_t rx_port_id, uint16_t tx_port_id,
			       const char *rx_ifname,
			       const char *tx_ifname,
			       struct rte_mempool *mbuf_pool)
{
	int ret;

	ret = port_init(rx_port_id, mbuf_pool);
	if (ret != 0)
		rte_exit(EXIT_FAILURE, "RX port %u (%s) init failed: %d\n",
			 rx_port_id, rx_ifname, ret);
	
	/* Only fallback to software hashing if RX port RSS fails */
	if (verify_rss_config(rx_port_id) != 0) {
		FWD_LOG(WARNING,
			"RX port %u (%s) RSS verification failed. "
			"Falling back to software hashing.\n",
			rx_port_id, rx_ifname);
		g_rss_enabled = false;
		
		if (g_multicore_enabled) {
			rte_exit(EXIT_FAILURE,
				"Multicore mode requires RSS but RSS verification failed on RX port %u.\n",
				rx_port_id);
		}
	}

	if (tx_port_id != rx_port_id) {
		ret = port_init(tx_port_id, mbuf_pool);
		if (ret != 0)
			rte_exit(EXIT_FAILURE,
				 "TX port %u (%s) init failed: %d\n",
				 tx_port_id, tx_ifname, ret);
		
		/* TX port RSS errors are logged but don't trigger fallback */
		if (verify_rss_config(tx_port_id) != 0) {
			FWD_LOG(WARNING,
				"TX port %u (%s) RSS verification failed, "
				"but this does not affect RX flow distribution.\n",
				tx_port_id, tx_ifname);
		}
	}
}

void create_flow_infrastructure(unsigned int socket_id,
				struct rte_hash **flow_tables,
				unsigned int num_tables,
				 struct rte_ring **stats_ring)
{
	for (unsigned int i = 0; i < num_tables; i++) {
		flow_tables[i] = create_flow_table(socket_id, i);
		FWD_LOG(INFO, "Created flow table %u\n", i);
	}

	unsigned int ring_flags = RING_F_SC_DEQ;
	if (!g_multicore_enabled) {
		ring_flags |= RING_F_SP_ENQ;
	}
	/* In multicore mode, no RING_F_SP_ENQ = multi-producer */

	*stats_ring = rte_ring_create("stats_ring", STATS_RING_SIZE, socket_id,
				      ring_flags);
	if (*stats_ring == NULL)
		rte_exit(EXIT_FAILURE, "Cannot create stats ring\n");

	FWD_LOG(INFO, "Stats ring: %s producer, single consumer\n",
		g_multicore_enabled ? "multi" : "single");
}

void launch_worker_threads(unsigned int *worker_lcores,
			   unsigned int num_workers,
			   unsigned int scribe_lcore,
			   struct worker_conf *w_confs,
			   struct scribe_conf *s_conf)
{
	int ret;

	FWD_LOG(INFO, "Starting: %u workers, scribe on lcore %u\n",
		num_workers, scribe_lcore);

	ret = rte_eal_remote_launch(scribe_main, s_conf, scribe_lcore);
	if (ret != 0)
		rte_exit(EXIT_FAILURE, "Failed to launch scribe on lcore %u\n",
			 scribe_lcore);

	for (unsigned int i = 0; i < num_workers; i++) {
		FWD_LOG(INFO, "Launching worker %u on lcore %u (queue %u)\n",
			i, worker_lcores[i], w_confs[i].rx_queue_id);
		ret = rte_eal_remote_launch(worker_main, &w_confs[i],
					    worker_lcores[i]);
		if (ret != 0)
			rte_exit(EXIT_FAILURE,
				 "Failed to launch worker %u on lcore %u\n",
				 i, worker_lcores[i]);
	}

	FWD_LOG(INFO, "Main lcore %u waiting... (Ctrl+C to stop)\n",
		rte_lcore_id());
}

void cleanup_resources(uint16_t rx_port_id, uint16_t tx_port_id,
		       struct rte_hash **flow_tables,
		       unsigned int num_tables,
		       struct rte_ring *stats_ring,
		       struct rte_mempool *flow_pool,
		       struct rte_mempool *msg_pool)
{
	rte_eth_dev_stop(rx_port_id);
	rte_eth_dev_close(rx_port_id);
	if (tx_port_id != rx_port_id) {
		rte_eth_dev_stop(tx_port_id);
		rte_eth_dev_close(tx_port_id);
	}

	for (unsigned int i = 0; i < num_tables; i++) {
		if (flow_tables[i] != NULL)
			rte_hash_free(flow_tables[i]);
	}

	rte_ring_free(stats_ring);
	rte_mempool_free(flow_pool);
	rte_mempool_free(msg_pool);
	rte_eal_cleanup();

	FWD_LOG(INFO, "Shutdown complete\n");
}
