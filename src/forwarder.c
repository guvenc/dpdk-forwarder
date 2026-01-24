#include "forwarder.h"
#include "init.h"

RTE_LOG_REGISTER(fwd_logtype, forwarder, INFO);

volatile bool g_running = true;
bool g_ipv6_enabled = false;
bool g_multicore_enabled = false;
uint32_t g_flow_table_entries = DEFAULT_FLOW_TABLE_ENTRIES;
uint64_t g_flow_timeout_sec = DEFAULT_FLOW_TIMEOUT_SEC;
uint64_t g_stats_interval_sec = DEFAULT_STATS_INTERVAL_SEC;
uint64_t g_tsc_hz;
struct timespec g_base_time;
uint64_t g_base_tsc;
uint64_t g_flow_timeout_tsc;
uint64_t g_stats_interval_tsc;
uint64_t g_timer_resolution_tsc;

void signal_handler(int signum)
{
	(void)signum;
	g_running = false;
}

int main(int argc, char *argv[])
{
	const char *rx_ifname, *tx_ifname;
	struct app_config config = {0};
	config.socket_id = rte_socket_id();

	init_eal_and_parse_args(&argc, &argv, &rx_ifname, &tx_ifname);

	resolve_ports(rx_ifname, tx_ifname,
		      &config.rx_port_id, &config.tx_port_id);

	init_timing_constants();

	assign_worker_lcores(config.worker_lcores, &config.num_workers,
			     &config.scribe_lcore);

	create_memory_pools(config.socket_id, &config.mbuf_pool,
			    &config.flow_pool, &config.msg_pool);

	init_ports_and_verify_rss(config.rx_port_id, config.tx_port_id,
				  rx_ifname, tx_ifname, config.mbuf_pool);

	create_flow_infrastructure(config.socket_id, config.flow_tables,
				   config.num_workers, &config.stats_ring);

	struct worker_conf w_confs[NUM_WORKER_CORES];
	for (unsigned int i = 0; i < config.num_workers; i++) {
		w_confs[i].flow_table = config.flow_tables[i];
		w_confs[i].stats_ring = config.stats_ring;
		w_confs[i].flow_pool = config.flow_pool;
		w_confs[i].msg_pool = config.msg_pool;
		w_confs[i].rx_port_id = config.rx_port_id;
		w_confs[i].tx_port_id = config.tx_port_id;
		w_confs[i].rx_queue_id = i;
		w_confs[i].tx_queue_id = i;
		w_confs[i].worker_id = i;
	}

	struct scribe_conf s_conf = {
		.stats_ring = config.stats_ring,
		.msg_pool = config.msg_pool,
		.csv_path_prefix = "flow_stats",
		.num_workers = config.num_workers,
	};

	launch_worker_threads(config.worker_lcores, config.num_workers,
			      config.scribe_lcore, w_confs, &s_conf);

	rte_eal_mp_wait_lcore();

	cleanup_resources(config.rx_port_id, config.tx_port_id,
			  config.flow_tables, config.num_workers,
			  config.stats_ring, config.flow_pool, config.msg_pool);

	return 0;
}