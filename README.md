# DPDK Forwarder

A high-performance DPDK-based Layer 3 packet forwarder with per-flow tracking, bidirectional flow aggregation, and CSV-based flow statistics export. The application receives packets on one NIC port, performs MAC swapping (and IP address swapping for IPv6), tracks flow-level statistics, and forwards packets out a second NIC port.

---

## Table of Contents

- [Architecture Overview](#architecture-overview)
- [Dependencies](#dependencies)
- [Building](#building)
- [Running](#running)
- [Command-Line Parameters](#command-line-parameters)
- [Flow Tracking Mechanism](#flow-tracking-mechanism)
- [Export Format](#export-format)
- [Verifying Correct Operation](#verifying-correct-operation)
- [Automated Testing](#automated-testing)
- [Performance Report](#performance-report)

---

## Architecture Overview

```
                        +-----------+     +-----------+
   RX NIC Port ------->| Worker(s) |---->| TX NIC Port|----->
   (RSS distributes     +-----------+     +-----------+
    across queues)            |
                              | stats_msg (lockfree ring)
                              v
                        +-----------+
                        |  Scribe   |---> flow_stats_core_N.csv
                        +-----------+
```

### Design Highlights

- **Share-nothing architecture** -- each worker core owns its own flow hash table, flow pool, and RX/TX queue pair. No locks are required, even when multiple cores are active.

- **Minimal-impact housekeeping** -- each worker ages out its own flows using a budgeted scan (64 entries per millisecond tick). The packet processing hot path is only briefly interrupted for incremental housekeeping rather than a full table scan.

- **Graceful capacity handling** -- when the flow table reaches 90% utilization, approximately 1% of flows are evicted to make room for new entries. This prevents hard failures under flow-table pressure.

- **Cache-optimized hot path** -- burst RX/TX (128 packets), a single-entry flow cache to skip repeated hash lookups for the same flow, packet prefetching (4 packets ahead), and cache-line-aligned flow data structures (64 bytes).

- **Symmetric RSS** -- a symmetric RSS key ensures that both directions of the same flow hash to the same worker, enabling bidirectional flow aggregation without cross-core communication.

- **Hardware-independent testing** -- pytest and scapy based automated tests use DPDK TAP virtual devices, so the full data pipeline, forwarding logic, and flow tracking can be validated on any standard CI runner (GitHub Actions, GitLab CI) without DPDK-capable NICs.

---

## Dependencies

| Dependency | Details |
|---|---|
| **DPDK** | Version **25.11 LTS**. Must be compiled with optimization flags: `-Dplatform=native -Dcpu_instruction_set=native` and `buildtype=release`. |
| **Meson** | Build system (used by both DPDK and this project). |
| **C Compiler** | GCC or Clang with C11 support (`gnu11`). |
| **Architecture** | Compiles and runs on both **x86-64** and **ARM (AArch64)**. Tested on both architectures. |
| **NIC** | A network card supporting RSS and RX checksum offloading with PMD Driver. |
| **NUMA Topology** | Worker cores passed via `-l` should reside on the **same NUMA node** as the NIC for optimal performance. |
| **Python 3** | Required for automated tests. |
| **pytest** | Python test framework (`pip install pytest`). |
| **Scapy** | Packet crafting library for tests (`pip install scapy`). |
| **Root privileges** | The application and automated tests must run as **root** (`sudo`). DPDK requires root access for hugepage allocation, NIC binding, and the tests need it to create TAP interfaces. |

> **Note:** Automated tests expect the build directory to be named `build` in the project root.

---

## Building

```bash
# Configure (release build with LTO and native CPU tuning)
meson setup build

# Compile
meson compile -C build
```

The resulting binary is `build/dpdk-forwarder`.

To install system-wide:

```bash
meson install -C build
```

---

## Running

### Basic usage

```
dpdk-forwarder [EAL options] -- <rx_iface> <tx_iface> [application options]
```

The application requires a minimum of **3 logical cores**: 1 main core + 1 worker core + 1 scribe (statistics writer) core.

### Example: physical NICs, single-core IPv4

```bash
sudo ./build/dpdk-forwarder -l 0,1,2 -n 4 -- eth0 eth1
```

### Example: physical NICs, multi-core IPv6

Multi-core mode uses 4 worker cores and requires a minimum of **6 logical cores** (1 main + 4 workers + 1 scribe):

```bash
sudo ./build/dpdk-forwarder -l 0-5 -n 4 -- eth0 eth1 \
    --enable-ipv6 --enable-multi-core
```

### Example: TAP devices for development and testing

TAP virtual interfaces allow running the forwarder without physical NICs. This is how the automated test suite operates:

```bash
sudo ./build/dpdk-forwarder \
    -l 0,1,2 -n 4 \
    --vdev=net_tap0,iface=dtap0,mac=22:22:22:22:22:00 \
    --vdev=net_tap1,iface=dtap1,mac=22:22:22:22:22:01 \
    -- dtap0 dtap1
```

Once running, the kernel-visible `dtap0` and `dtap1` interfaces can be brought up and used with standard tools (e.g., `tcpdump`, scapy):

```bash
sudo ip link set dev dtap0 up
sudo ip link set dev dtap1 up
```

---

## Command-Line Parameters

### EAL options (before `--`)

Standard DPDK EAL options. The most commonly used:

| Option | Description |
|---|---|
| `-l <cores>` | Logical core list (e.g., `-l 0,1,2` or `-l 0-5`) |
| `-n <channels>` | Number of memory channels |
| `--vdev=net_tapN,...` | Create virtual TAP device |
| `--log-level=forwarder:debug` | Enable debug logging for the application (see below) |

### Debug logging

The application uses DPDK's built-in logging framework with the log type `forwarder`. The default log level is `INFO`. To enable debug-level output, pass the `--log-level` EAL option **before** the `--` separator:

```bash
sudo ./build/dpdk-forwarder -l 0,1,2 -n 4 --log-level=forwarder:debug -- eth0 eth1
```

Available levels: `emergency`, `alert`, `critical`, `error`, `warning`, `notice`, `info`, `debug`.

### Application options (after `--`)

| Option | Default | Description |
|---|---|---|
| `<rx_iface>` | *(required)* | RX interface name (e.g., `eth0`, `dtap0`) |
| `<tx_iface>` | *(required)* | TX interface name (e.g., `eth1`, `dtap1`) |
| `--enable-ipv6` | off | Enable IPv6 mode. When enabled, packets are parsed as IPv6 and source/destination IPv6 addresses are swapped on forwarding. |
| `--enable-multi-core` | off | Enable multi-core mode with 4 worker cores. Requires 6 lcores total. RSS distributes flows across workers. |
| `--stats-interval <sec>` | `1` | How often (in seconds) each worker exports cumulative flow statistics to the scribe. |
| `--age-timeout <sec>` | `10` | Idle timeout (in seconds) before a flow is aged out and removed from the table. |
| `--flow-table-size <N>` | `65536` | Number of entries in each worker's flow hash table. Must be a power of 2. |

---

## Flow Tracking Mechanism

### Flow identification

Each packet is classified into a flow by its **5-tuple**: source IP, destination IP, source port, destination port, and protocol (TCP or UDP). Non-TCP/UDP packets and malformed packets are dropped.

### Packet validation

Before any flow processing, every received packet goes through software sanity checks:

- **IPv4:** IP version, IHL field, total length consistency, and fragment detection (fragmented packets are dropped).
- **IPv6:** IP version, payload length consistency.
- **TCP/UDP:** Header length and offset validation.

These checks are performed entirely in software and are always active regardless of NIC capabilities. **Checksum verification**, on the other hand, relies on hardware RX checksum offloading and is only enabled when the NIC reports support for it. Packets with offloaded checksum failures are dropped before flow lookup.

### Bidirectional aggregation

Flow keys are **normalized** so that both directions of a conversation map to the same flow entry:

- **IPv4:** If `src_ip > dst_ip` (or IPs are equal and `src_port > dst_port`), the addresses and ports are swapped in the key.
- **IPv6:** A byte-order comparison of the 16-byte addresses determines canonical ordering.

This normalization, combined with a symmetric RSS key, ensures that both directions of a flow are handled by the same worker and tracked in a single flow entry.

### Flow lifecycle

```
Packet arrives
    |
    v
Parse 5-tuple, normalize key
    |
    v
Check single-entry flow cache -----> HIT: update counters
    |
    | MISS
    v
Hash table lookup -----------------> HIT: update counters, update cache
    |
    | MISS
    v
Allocate flow entry from pool
    |
    v
Table >= 90% full? --YES--> Evict ~1% of entries
    |
    v
Insert into hash table, update cache
```

### Counters per flow

| Counter | Description |
|---|---|
| `rx_bytes` | Total bytes received (RX direction) |
| `rx_packets` | Total packets received (RX direction) |
| `tx_bytes` | Total bytes successfully transmitted (TX direction) |
| `tx_packets` | Total packets successfully transmitted (TX direction) |

Counters are **cumulative** -- they are not reset between periodic statistics exports.

### Aging

Every 1 ms, each worker scans up to **64 flow entries** (the aging budget). Flows whose `last_seen` timestamp exceeds the configured `--age-timeout` are removed from the table and their memory is returned to the pool. The scan position is preserved across ticks so the entire table is covered incrementally without a full traversal each time.

### Eviction under pressure

When a worker's flow table reaches **90% capacity**, approximately **1% of entries** are evicted to prevent insertion failures. This is a safety mechanism -- under normal traffic patterns, aging keeps the table from reaching capacity.

---

## Export Format

Flow statistics are written to **per-worker CSV files** named `flow_stats_core_<N>.csv` (e.g., `flow_stats_core_0.csv`). The scribe thread dequeues statistics messages from a shared lockfree ring and writes them to disk, flushing every second.

### CSV columns

```
timestamp,src_ip,dst_ip,src_port,dst_port,protocol,rx_bytes,tx_bytes,rx_packets,tx_packets
```

| Column | Type | Description |
|---|---|---|
| `timestamp` | `YYYY-MM-DD HH:MM:SS.mmm` | Wall-clock time of the export |
| `src_ip` | string | Normalized source IP address |
| `dst_ip` | string | Normalized destination IP address |
| `src_port` | integer | Normalized source port |
| `dst_port` | integer | Normalized destination port |
| `protocol` | integer | IP protocol number (6 = TCP, 17 = UDP) |
| `rx_bytes` | integer | Cumulative received bytes |
| `tx_bytes` | integer | Cumulative transmitted bytes |
| `rx_packets` | integer | Cumulative received packets |
| `tx_packets` | integer | Cumulative transmitted packets |

### Example CSV output

```csv
timestamp,src_ip,dst_ip,src_port,dst_port,protocol,rx_bytes,tx_bytes,rx_packets,tx_packets
2025-01-29 10:30:45.123,192.168.1.1,192.168.1.2,1234,5678,6,4200,4200,10,10
2025-01-29 10:30:46.124,192.168.1.1,192.168.1.2,1234,5678,6,8400,8400,20,20
```

Since counters are cumulative, the second row shows the total since flow creation, not a delta from the previous export.

---

## Verifying Correct Operation

### 1. Check log output

When the application starts, it logs port initialization, RSS verification, worker and scribe launch messages. Look for:

```
FWD: Port 0: symmetric RSS key verified (52 bytes)
FWD: Worker 0 started on lcore X (queue 0)
FWD: Scribe lcore Y started, writing to 1 per-core CSV files
```

### 2. Inspect CSV files

While the application is running, flow statistics are written to `flow_stats_core_*.csv` in the working directory:

```bash
# Watch for new flow entries
tail -f flow_stats_core_0.csv
```

Verify that:
- Flows appear with the correct 5-tuple.
- `rx_packets` and `tx_packets` increment over time.
- Bidirectional traffic (A->B and B->A) appears as a single aggregated flow.

### 3. Verify forwarding with TAP devices

Start the forwarder with TAP devices, then use scapy to send a packet and capture the forwarded result:

```python
from scapy.all import *

# Send a TCP packet into dtap0
sendp(
    Ether(dst="22:22:22:22:22:00", src="aa:bb:cc:dd:ee:ff") /
    IP(src="10.0.0.1", dst="10.0.0.2") /
    TCP(sport=1234, dport=80) /
    Raw(b"hello"),
    iface="dtap0"
)

# Capture on dtap1 -- MACs should be swapped
sniff(iface="dtap1", count=1, timeout=5)
```

The forwarded packet on `dtap1` should have swapped MAC addresses. In IPv6 mode, IPv6 source and destination addresses are also swapped.

### 4. Verify flow aging

Send a single packet, wait longer than `--age-timeout`, then send the same packet again. The CSV should show two separate flow entries (the first flow was aged out and a new one was created).

---

## Automated Testing

The test suite uses **pytest** and **scapy** with DPDK TAP virtual devices, requiring no physical NIC hardware. Tests run as root (or with sudo) to create TAP interfaces.

### Running all tests

```bash
# Via meson (expects build directory named "build")
meson test -C build -v

# Or directly with pytest
sudo python3 -m pytest test/test_forwarder.py -v
```

### Test cases

| Test | IPv4 | IPv6 | Description |
|---|---|---|---|
| **MAC swap** | Yes | Yes | Verifies source/destination MAC (and IPv6 address) swapping on forwarded packets. |
| **TCP statistics** | Yes | Yes | Sends multiple TCP packets with varying payloads and verifies packet/byte counts in the CSV. |
| **Bidirectional flow** | Yes | Yes | Sends packets in both directions (A->B and B->A) and verifies they appear as a single aggregated flow. |
| **Flow aging** | Yes | Yes | Validates that idle flows are removed after the configured timeout and re-created on new traffic. |
| **Flow eviction** | Yes | Yes | Fills a small flow table (8 entries) and verifies that the 9th flow triggers eviction and is tracked correctly. |
| **Sanity checks** | Yes | Yes | Sends malformed packets (bad IP version, bad lengths, fragments) and verifies they are silently dropped with no flow entry created. |

---

## Project Structure

```
dpdk-forwarder/
├── include/
│   ├── forwarder.h          # Data structures, constants, global declarations
│   ├── init.h               # Initialization function declarations
│   ├── worker.h             # Worker thread entry point
│   └── scribe.h             # Statistics writer entry point
├── src/
│   ├── forwarder.c          # Main entry point, signal handling, lcore orchestration
│   ├── init.c               # EAL init, port setup, RSS config, memory pools
│   ├── worker.c             # Packet RX/TX loop, flow lookup, aging, eviction
│   └── scribe.c             # CSV statistics writer
├── test/
│   └── test_forwarder.py    # Automated test suite (pytest + scapy)
├── meson.build              # Build configuration
└── README.md
```

---

