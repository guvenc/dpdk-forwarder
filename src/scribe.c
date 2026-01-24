#include "scribe.h"

static void write_stats_to_csv(FILE *fp, struct stats_msg *msg)
{
	char time_buf[32];
	char src_ip_str[INET6_ADDRSTRLEN];
	char dst_ip_str[INET6_ADDRSTRLEN];

	uint64_t cycles = msg->timestamp;
	double elapsed_secs = (double)(cycles - g_base_tsc) / g_tsc_hz;
	time_t sec = g_base_time.tv_sec + (time_t)elapsed_secs;
	long msec = (g_base_time.tv_nsec / 1000000L) +
		    (long)((elapsed_secs - (long)elapsed_secs) * 1000.0);
	if (msec >= 1000) {
		sec += msec / 1000;
		msec %= 1000;
	}
	struct tm tm_info;
	localtime_r(&sec, &tm_info);
	strftime(time_buf, sizeof(time_buf), "%Y-%m-%d %H:%M:%S", &tm_info);

	if (msg->ip_version == 6) {
		inet_ntop(AF_INET6, msg->key.addr.ipv6.src_ip,
			  src_ip_str, sizeof(src_ip_str));
		inet_ntop(AF_INET6, msg->key.addr.ipv6.dst_ip,
			  dst_ip_str, sizeof(dst_ip_str));
	} else {
		inet_ntop(AF_INET, &msg->key.addr.ipv4.src_ip,
			  src_ip_str, sizeof(src_ip_str));
		inet_ntop(AF_INET, &msg->key.addr.ipv4.dst_ip,
			  dst_ip_str, sizeof(dst_ip_str));
	}

	fprintf(fp, "%s.%03ld,%s,%s,%u,%u,%u,%lu,%lu,%lu,%lu\n",
		time_buf, msec,
		src_ip_str,
		dst_ip_str,
		rte_be_to_cpu_16(msg->key.src_port),
		rte_be_to_cpu_16(msg->key.dst_port),
		msg->key.proto,
		msg->rx_bytes,
		msg->tx_bytes,
		msg->rx_packets,
		msg->tx_packets);
}

int scribe_main(void *arg)
{
	struct scribe_conf *conf = (struct scribe_conf *)arg;
	struct rte_ring *ring = conf->stats_ring;
	struct rte_mempool *msg_pool = conf->msg_pool;
	unsigned int num_workers = conf->num_workers;
	void *msgs[128];
	uint64_t flush_tsc = rte_rdtsc();
	uint64_t flush_interval = g_tsc_hz;

	FILE *fps[NUM_WORKER_CORES] = {NULL};
	char csv_path[256];

	for (unsigned int i = 0; i < num_workers; i++) {
		snprintf(csv_path, sizeof(csv_path), "%s_core_%u.csv",
			 conf->csv_path_prefix, i);
		fps[i] = fopen(csv_path, "w");
		if (fps[i] == NULL)
			rte_exit(EXIT_FAILURE, "Cannot open %s for writing\n",
				 csv_path);

		fprintf(fps[i], "timestamp,src_ip,dst_ip,src_port,dst_port,"
			"protocol,rx_bytes,tx_bytes,rx_packets,tx_packets\n");

		FWD_LOG(INFO, "Scribe: opened %s for worker %u\n", csv_path, i);
	}

	FWD_LOG(INFO, "Scribe lcore %u started, writing to %u per-core CSV files\n",
		rte_lcore_id(), num_workers);

	while (g_running) {
		unsigned int n = rte_ring_sc_dequeue_burst(ring, msgs, 128, NULL);

		if (n == 0) {
			rte_delay_us_block(100);
			continue;
		}

		for (unsigned int i = 0; i < n; i++) {
			struct stats_msg *msg = (struct stats_msg *)msgs[i];
			uint8_t wid = msg->worker_id;

			if (likely(wid < num_workers && fps[wid] != NULL))
				write_stats_to_csv(fps[wid], msg);

			rte_mempool_put(msg_pool, msg);
		}

		uint64_t now = rte_rdtsc();
		if (now - flush_tsc > flush_interval) {
			for (unsigned int i = 0; i < num_workers; i++) {
				if (fps[i] != NULL)
					fflush(fps[i]);
			}
			flush_tsc = now;
		}
	}

	for (unsigned int i = 0; i < num_workers; i++) {
		if (fps[i] != NULL) {
			fflush(fps[i]);
			fclose(fps[i]);
		}
	}

	unsigned int n;
	do {
		n = rte_ring_sc_dequeue_burst(ring, msgs, 64, NULL);
		for (unsigned int i = 0; i < n; i++)
			rte_mempool_put(msg_pool, msgs[i]);
	} while (n > 0);

	FWD_LOG(INFO, "Scribe lcore %u exiting\n", rte_lcore_id());
	return 0;
}
