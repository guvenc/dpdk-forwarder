#ifndef INIT_H
#define INIT_H

#include "forwarder.h"

void signal_handler(int signum);

void init_eal_and_parse_args(int *argc, char ***argv,
			     const char **rx_ifname,
			     const char **tx_ifname);

void resolve_ports(const char *rx_ifname, const char *tx_ifname,
		   uint16_t *rx_port_id, uint16_t *tx_port_id);

void init_timing_constants(void);

void assign_worker_lcores(unsigned int *worker_lcores,
			  unsigned int *num_workers,
			  unsigned int *scribe_lcore);

void create_memory_pools(unsigned int socket_id,
			 struct rte_mempool **mbuf_pool,
			 struct rte_mempool **flow_pool,
			 struct rte_mempool **msg_pool);

void init_ports_and_verify_rss(uint16_t rx_port_id, uint16_t tx_port_id,
			       const char *rx_ifname,
			       const char *tx_ifname,
			       struct rte_mempool *mbuf_pool);

void create_flow_infrastructure(unsigned int socket_id,
				struct rte_hash **flow_tables,
				unsigned int num_tables,
				struct rte_ring **stats_ring);

void launch_worker_threads(unsigned int *worker_lcores,
			   unsigned int num_workers,
			   unsigned int scribe_lcore,
			   struct worker_conf *w_confs,
			   struct scribe_conf *s_conf);

void cleanup_resources(uint16_t rx_port_id, uint16_t tx_port_id,
		       struct rte_hash **flow_tables,
		       unsigned int num_tables,
		       struct rte_ring *stats_ring,
		       struct rte_mempool *flow_pool,
		       struct rte_mempool *msg_pool);

#endif /* INIT_H */
