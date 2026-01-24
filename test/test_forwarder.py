import subprocess
import time
import os
import pytest
from dataclasses import dataclass
from scapy.all import Ether, IP, IPv6, UDP, TCP, sendp, sniff, conf, Raw, AsyncSniffer
import csv
import glob

# Configuration
DPDK_BUILD_DIR = os.path.join(os.path.dirname(__file__), '../build')
DPDK_APP = os.path.join(DPDK_BUILD_DIR, 'dpdk-forwarder')
DTAP0 = "dtap0"
DTAP1 = "dtap1"
MAC0 = "22:22:22:22:22:00"
MAC1 = "22:22:22:22:22:01"

@dataclass
class IPVersionConfig:
    """IP version-specific test parameters."""
    ipv6: bool
    layer: type       # IP or IPv6
    header_len: int   # 20 for IPv4, 40 for IPv6
    bpf_prefix: str   # "" for IPv4, "ip6 and " for IPv6

IPV4 = IPVersionConfig(ipv6=False, layer=IP, header_len=20, bpf_prefix="")
IPV6 = IPVersionConfig(ipv6=True, layer=IPv6, header_len=40, bpf_prefix="ip6 and ")

def _run_forwarder(ipv6=False, extra_args=None):
    """
    Helper generator to start and stop the DPDK forwarder application.
    """
    # Clean up any existing CSV files from previous runs
    old_csv_files = glob.glob("flow_stats_core_*.csv")
    for f in old_csv_files:
        try:
            os.remove(f)
            print(f"Removed old CSV file: {f}")
        except OSError:
            pass

    # Build command - skip sudo if already running as root
    cmd = [
        DPDK_APP,
        "-l", "0,1,2",
        "-n", "4",
        f"--vdev=net_tap0,iface={DTAP0},mac={MAC0}",
        f"--vdev=net_tap1,iface={DTAP1},mac={MAC1}",
        "--",
        DTAP0, DTAP1
    ]

    if ipv6:
        cmd.append("--enable-ipv6")

    if extra_args:
        cmd.extend(extra_args)

    if os.geteuid() != 0:
        cmd = ["sudo"] + cmd

    print(f"Starting DPDK forwarder: {' '.join(cmd)}")
    process = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)

    # Wait for interfaces to be created
    timeout = 10
    start_time = time.time()
    interfaces_ready = False

    while time.time() - start_time < timeout:
        if os.path.exists(f"/sys/class/net/{DTAP0}") and os.path.exists(f"/sys/class/net/{DTAP1}"):
            interfaces_ready = True
            break
        time.sleep(0.5)

    if not interfaces_ready:
        process.kill()
        stdout, stderr = process.communicate(timeout=5)
        print(f"Forwarder stdout: {stdout.decode('utf-8', errors='replace')}")
        print(f"Forwarder stderr: {stderr.decode('utf-8', errors='replace')}")
        raise RuntimeError(f"Interfaces {DTAP0} and {DTAP1} failed to appear")

    # Bring interfaces up
    link_up_cmd0 = ["ip", "link", "set", "dev", DTAP0, "up"]
    link_up_cmd1 = ["ip", "link", "set", "dev", DTAP1, "up"]
    if os.geteuid() != 0:
        link_up_cmd0 = ["sudo"] + link_up_cmd0
        link_up_cmd1 = ["sudo"] + link_up_cmd1
    subprocess.run(link_up_cmd0, check=True)
    subprocess.run(link_up_cmd1, check=True)

    # Allow some time for DPDK to initialize ports
    time.sleep(2)

    yield process

    # Teardown
    print("Stopping DPDK forwarder...")
    kill_cmd = ["kill", str(process.pid)]
    if os.geteuid() != 0:
        kill_cmd = ["sudo"] + kill_cmd
    subprocess.run(kill_cmd, check=False)
    process.wait()

@pytest.fixture(scope="function")
def dpdk_fwd(request):
    """
    Parametrizable fixture for starting the DPDK forwarder.
    Pass a dict via request.param with keys: ipv6 (bool), extra_args (list, optional).
    """
    params = request.param
    yield from _run_forwarder(
        ipv6=params.get("ipv6", False),
        extra_args=params.get("extra_args")
    )

def get_flow_entries(src_ip, dst_ip, src_port, dst_port, protocol):
    """
    Returns a list of CSV rows matching the specific flow 5-tuple.
    """
    entries = []
    csv_files = glob.glob("flow_stats_core_*.csv")
    for csv_file in csv_files:
        try:
            with open(csv_file, 'r') as f:
                reader = csv.DictReader(f)
                for row in reader:
                    try:
                        if (row['src_ip'] == src_ip and
                            row['dst_ip'] == dst_ip and
                            int(row['src_port']) == src_port and
                            int(row['dst_port']) == dst_port and
                            int(row['protocol']) == protocol):
                            entries.append(row)
                    except (ValueError, KeyError):
                        pass
        except (IOError, OSError):
            pass
    return entries

def wait_for_flow_entries(src_ip, dst_ip, src_port, dst_port, protocol, expected_count, timeout=10):
    """
    Polls CSV files until the number of entries for the SPECIFIC flow >= expected_count.
    Returns the list of matching entries.
    """
    start_time = time.time()
    while time.time() - start_time < timeout:
        entries = get_flow_entries(src_ip, dst_ip, src_port, dst_port, protocol)
        if len(entries) >= expected_count:
            return entries
        time.sleep(0.5)

    return entries

def get_flow_max_stats(src_ip, dst_ip, src_port, dst_port, protocol):
    """
    Scans all CSV stats files for entries matching the given flow 5-tuple.
    Returns a dict with the maximum (cumulative) counter values across all entries.
    Stats values are cumulative (not deltas), so the latest export has the final totals.
    """
    csv_files = glob.glob("flow_stats_core_*.csv")
    assert len(csv_files) > 0, "No CSV statistics files found"

    print(f"Found CSV files: {csv_files}")

    found = False
    rx_packets = 0
    tx_packets = 0
    rx_bytes = 0
    tx_bytes = 0

    for csv_file in csv_files:
        print(f"Checking {csv_file}...")
        with open(csv_file, 'r') as f:
            reader = csv.DictReader(f)
            for row in reader:
                if (row['src_ip'] == src_ip and
                    row['dst_ip'] == dst_ip and
                    int(row['src_port']) == src_port and
                    int(row['dst_port']) == dst_port and
                    int(row['protocol']) == protocol):

                    found = True
                    rx_packets = max(rx_packets, int(row['rx_packets']))
                    tx_packets = max(tx_packets, int(row['tx_packets']))
                    rx_bytes = max(rx_bytes, int(row['rx_bytes']))
                    tx_bytes = max(tx_bytes, int(row['tx_bytes']))
                    print(f"  Found flow entry: rx_packets={row['rx_packets']}, tx_packets={row['tx_packets']}, "
                          f"rx_bytes={row['rx_bytes']}, tx_bytes={row['tx_bytes']}")

    return {
        "found": found,
        "rx_packets": rx_packets,
        "tx_packets": tx_packets,
        "rx_bytes": rx_bytes,
        "tx_bytes": tx_bytes,
    }

def send_and_capture(packets, bpf_filter, expected_count,
                     send_iface=DTAP0, recv_iface=DTAP1, timeout=10):
    """
    Start an AsyncSniffer on recv_iface, send packets on send_iface, return captured packets.
    Accepts a single packet or a list of packets.
    """
    sniffer = AsyncSniffer(iface=recv_iface, count=expected_count,
                           timeout=timeout, filter=bpf_filter)
    sniffer.start()
    time.sleep(1)  # Wait for sniffer to start
    if not isinstance(packets, list):
        packets = [packets]
    for i, pkt in enumerate(packets):
        if i > 0:
            time.sleep(0.1)
        sendp(pkt, iface=send_iface, verbose=False)
    sniffer.join()
    return sniffer.results


@pytest.mark.parametrize("dpdk_fwd, ip_cfg, src_ip, dst_ip", [
    pytest.param({"ipv6": False, "extra_args": ["--age-timeout", "2"]}, IPV4,
                 "192.168.1.100", "192.168.1.200", id="ipv4"),
    pytest.param({"ipv6": True, "extra_args": ["--age-timeout", "2"]}, IPV6,
                 "2001:db8::100", "2001:db8::200", id="ipv6"),
], indirect=["dpdk_fwd"])
def test_age_out(dpdk_fwd, ip_cfg, src_ip, dst_ip):
    """
    Test that flows age out correctly and subsequent packets create new flows with reset statistics.
    1. Send UDP packet.
    2. Wait for flow to age out (timeout=2s).
    3. Send same packet again.
    4. Verify stats show reset counters (1 packet) instead of accumulated (2 packets) in the last entry.
    """
    src_mac = "aa:aa:aa:aa:aa:aa"
    dst_mac = "bb:bb:bb:bb:bb:bb"
    src_port = 5000
    dst_port = 6000
    protocol = 17  # UDP
    payload = b"Aging Test Payload"

    packet = (Ether(src=src_mac, dst=dst_mac) /
              ip_cfg.layer(src=src_ip, dst=dst_ip) /
              UDP(sport=src_port, dport=dst_port) /
              Raw(load=payload))

    print(f"Sending first packet to {DTAP0}...")
    sendp(packet, iface=DTAP0, verbose=False)

    # Wait for stats export (default interval ~1s)
    time.sleep(1.5)

    print("Waiting for flow to age out (timeout=2s)...")
    time.sleep(5.5)  # Wait > 2s + margin

    print(f"Sending second packet (same flow key) to {DTAP0}...")
    sendp(packet, iface=DTAP0, verbose=False)

    print("Waiting for second stats export...")
    entries = wait_for_flow_entries(src_ip, dst_ip, src_port, dst_port, protocol, expected_count=2, timeout=10)

    flow_entries_count = len(entries)
    last_rx_packets = int(entries[-1]['rx_packets']) if entries else 0

    print(f"Found {flow_entries_count} flow entries. Last rx_packets={last_rx_packets}")

    assert flow_entries_count >= 2, f"Expected at least 2 flow entries (one before aging, one after), got {flow_entries_count}"
    assert last_rx_packets == 1, f"Expected last stats entry to have 1 packet (reset), got {last_rx_packets}. Flow did not age out correctly."

    print("\nTest Passed: Flow aged out and statistics reset correctly.")


@pytest.mark.parametrize("dpdk_fwd, ip_cfg, src_ip, dst_ip", [
    pytest.param({"ipv6": False}, IPV4, "192.168.1.1", "192.168.1.2", id="ipv4"),
    pytest.param({"ipv6": True}, IPV6, "2001:db8::1", "2001:db8::2", id="ipv6"),
], indirect=["dpdk_fwd"])
def test_mac_swap(dpdk_fwd, ip_cfg, src_ip, dst_ip):
    """
    Test that packets sent to DTAP0 appear on DTAP1 with swapped MAC addresses.
    For IPv6, also verifies IP address swap.
    """
    src_mac = "aa:aa:aa:aa:aa:aa"
    dst_mac = "bb:bb:bb:bb:bb:bb"
    payload = "TestPayload"

    packet = (Ether(src=src_mac, dst=dst_mac) /
              ip_cfg.layer(src=src_ip, dst=dst_ip) /
              UDP(sport=1234, dport=5678) /
              payload)

    print(f"Sending packet to {DTAP0}...")

    captured = send_and_capture(packet, f"{ip_cfg.bpf_prefix}udp and dst port 5678",
                                expected_count=1, timeout=5)

    assert len(captured) > 0, f"No packets received on {DTAP1}"

    received_pkt = captured[0]

    print(f"Received packet on {DTAP1}: {received_pkt.summary()}")
    received_pkt.show()

    # Check MAC Swap
    assert received_pkt[Ether].src == dst_mac, f"Expected SRC MAC {dst_mac}, got {received_pkt[Ether].src}"
    assert received_pkt[Ether].dst == src_mac, f"Expected DST MAC {src_mac}, got {received_pkt[Ether].dst}"

    # Check IPv6 Address Swap
    if ip_cfg.ipv6:
        assert received_pkt[IPv6].src == dst_ip, f"Expected SRC IPv6 {dst_ip}, got {received_pkt[IPv6].src}"
        assert received_pkt[IPv6].dst == src_ip, f"Expected DST IPv6 {src_ip}, got {received_pkt[IPv6].dst}"

    print("Test Passed: MAC addresses were swapped correctly.")


@pytest.mark.parametrize("dpdk_fwd, ip_cfg, src_ip, dst_ip", [
    pytest.param({"ipv6": False}, IPV4, "192.168.1.1", "192.168.1.2", id="ipv4"),
    pytest.param({"ipv6": True}, IPV6, "2001:db8::1", "2001:db8::2", id="ipv6"),
], indirect=["dpdk_fwd"])
def test_tcp_statistics(dpdk_fwd, ip_cfg, src_ip, dst_ip):
    """
    Test that TCP packets are forwarded correctly and statistics are recorded in CSV.
    Sends multiple TCP packets with payload and verifies:
    1. All packets are received on the other tap device
    2. CSV statistics match the expected byte and packet counts
    In IPv6 mode, also verifies that non-IP packets are dropped and do not affect statistics.
    """

    src_mac = "aa:aa:aa:aa:aa:aa"
    dst_mac = "bb:bb:bb:bb:bb:bb"
    src_port = 12345
    dst_port = 80

    # Define test payloads
    payloads = [
        b"Hello, TCP packet 1!",
        b"This is message number 2",
        b"Third TCP payload here",
        b"Fourth message with data",
        b"Final fifth packet payload!"
    ]

    num_packets = len(payloads)

    # Calculate expected total bytes
    # Ethernet header = 14 bytes, IP/IPv6 header from config, TCP header = 20 bytes (no options)
    ether_header_len = 14
    tcp_header_len = 20
    headers_len = ether_header_len + ip_cfg.header_len + tcp_header_len

    # Build packets
    packets = []
    for i, payload in enumerate(payloads):
        pkt = (Ether(src=src_mac, dst=dst_mac) /
               ip_cfg.layer(src=src_ip, dst=dst_ip) /
               TCP(sport=src_port, dport=dst_port, seq=1000 + i * 100, flags='PA') /
               Raw(load=payload))
        packets.append(pkt)

    # In IPv6 mode, also test that non-IP packets are dropped
    if ip_cfg.ipv6:
        bad_packet = Ether(src=src_mac, dst=dst_mac, type=0x1234) / Raw(load=b"BadPacketData")

    print(f"Sending {num_packets} TCP packets to {DTAP0}...")

    # Prepend bad packet in IPv6 mode (should be dropped, not counted by sniffer)
    send_list = packets[:]
    if ip_cfg.ipv6:
        print("Sending non-IP packet (should be dropped)...")
        send_list = [bad_packet] + send_list

    captured = send_and_capture(send_list, f"{ip_cfg.bpf_prefix}tcp and dst port {dst_port}",
                                expected_count=num_packets)

    print(f"Captured {len(captured)} packets on {DTAP1}")

    # Verify all packets were received
    assert len(captured) == num_packets, f"Expected {num_packets} packets, got {len(captured)}"

    # Verify MAC swap (and IPv6 address swap) on received packets
    for i, received_pkt in enumerate(captured):
        assert received_pkt[Ether].src == dst_mac, f"Packet {i}: Expected SRC MAC {dst_mac}, got {received_pkt[Ether].src}"
        assert received_pkt[Ether].dst == src_mac, f"Packet {i}: Expected DST MAC {src_mac}, got {received_pkt[Ether].dst}"
        if ip_cfg.ipv6:
            assert received_pkt[IPv6].src == dst_ip, f"Packet {i}: Expected SRC IPv6 {dst_ip}, got {received_pkt[IPv6].src}"
            assert received_pkt[IPv6].dst == src_ip, f"Packet {i}: Expected DST IPv6 {src_ip}, got {received_pkt[IPv6].dst}"

    print("All packets received with correct MAC swap.")

    # Wait for stats to be flushed to CSV
    print("Waiting for statistics to be exported and flushed to CSV...")
    time.sleep(4)

    stats = get_flow_max_stats(src_ip, dst_ip, src_port, dst_port, protocol=6)
    assert stats["found"], f"Flow {src_ip}:{src_port} -> {dst_ip}:{dst_port} not found in CSV"

    # Verify packet counts
    print(f"\nStatistics Summary:")
    print(f"  Expected packets: {num_packets}")
    print(f"  CSV rx_packets: {stats['rx_packets']}")
    print(f"  CSV tx_packets: {stats['tx_packets']}")

    assert stats["rx_packets"] == num_packets, f"Expected {num_packets} rx_packets, got {stats['rx_packets']}"
    assert stats["tx_packets"] == num_packets, f"Expected {num_packets} tx_packets, got {stats['tx_packets']}"

    # Verify byte counts
    expected_rx_bytes = sum(headers_len + len(p) for p in payloads)

    print(f"  Expected rx_bytes: {expected_rx_bytes}")
    print(f"  CSV rx_bytes: {stats['rx_bytes']}")
    print(f"  CSV tx_bytes: {stats['tx_bytes']}")

    assert stats["rx_bytes"] == expected_rx_bytes, f"Expected {expected_rx_bytes} rx_bytes, got {stats['rx_bytes']}"
    assert stats["tx_bytes"] == expected_rx_bytes, f"Expected {expected_rx_bytes} tx_bytes, got {stats['tx_bytes']}"

    print("\nTest Passed: TCP packets forwarded and statistics correctly recorded in CSV.")


@pytest.mark.parametrize("dpdk_fwd, ip_cfg, ip_a, ip_b", [
    pytest.param({"ipv6": False}, IPV4, "192.168.1.10", "192.168.1.20", id="ipv4"),
    pytest.param({"ipv6": True}, IPV6, "2001:db8::1", "2001:db8::2", id="ipv6"),
], indirect=["dpdk_fwd"])
def test_bidirectional_flow(dpdk_fwd, ip_cfg, ip_a, ip_b):
    """
    Test that bidirectional flows are aggregated into a single flow entry.
    Sends two UDP packets:
    1. A -> B
    2. B -> A (simulating a reply arriving at the same interface)

    Verifies:
    1. Both packets are forwarded.
    2. CSV statistics show a SINGLE flow entry with 2 packets.
    """

    src_mac = "aa:aa:aa:aa:aa:aa"
    dst_mac = "bb:bb:bb:bb:bb:bb"

    port_a = 2000
    port_b = 3000

    payload1 = b"Request"
    payload2 = b"Response"

    # Packet 1: A -> B
    pkt1 = (Ether(src=src_mac, dst=dst_mac) /
            ip_cfg.layer(src=ip_a, dst=ip_b) /
            UDP(sport=port_a, dport=port_b) /
            Raw(load=payload1))

    # Packet 2: B -> A (swapped IPs and Ports)
    pkt2 = (Ether(src=src_mac, dst=dst_mac) /
            ip_cfg.layer(src=ip_b, dst=ip_a) /
            UDP(sport=port_b, dport=port_a) /
            Raw(load=payload2))

    print(f"Sending bidirectional packets to {DTAP0}...")

    captured = send_and_capture([pkt1, pkt2],
                                f"{ip_cfg.bpf_prefix}udp and (port {port_a} or port {port_b})",
                                expected_count=2, timeout=5)

    assert len(captured) == 2, f"Expected 2 forwarded packets, got {len(captured)}"
    print("Both packets forwarded successfully.")

    # Wait for stats export
    print("Waiting for statistics to be exported...")
    time.sleep(4)

    # Expected key normalization: smaller IP is src
    stats = get_flow_max_stats(ip_a, ip_b, port_a, port_b, protocol=17)
    assert stats["found"], f"Bidirectional flow not found in CSV (Expected {ip_a}:{port_a} <-> {ip_b}:{port_b})"
    assert stats["rx_packets"] == 2, f"Expected 2 packets in flow, got {stats['rx_packets']}"

    print("\nTest Passed: Bidirectional flows aggregated correctly.")

@pytest.mark.parametrize("dpdk_fwd, ip_cfg", [
    pytest.param({"ipv6": False, "extra_args": ["--flow-table-size", "8"]}, IPV4, id="ipv4"),
    pytest.param({"ipv6": True, "extra_args": ["--flow-table-size", "8"]}, IPV6, id="ipv6"),
], indirect=["dpdk_fwd"])
def test_eviction(dpdk_fwd, ip_cfg):
    """
    Test eviction when flow table is full.
    1. Set table size to 8 (minimum allowed by rte_hash).
    2. Send 8 distinct flows (filling the table).
    3. Send 9th flow (triggers eviction).
    4. Send 9th flow again (verify it's tracked).
    5. Verify stats for the 9th flow show 2 packets.
    """
    src_mac = "aa:aa:aa:aa:aa:aa"
    dst_mac = "bb:bb:bb:bb:bb:bb"
    
    # Define 9 distinct flows
    flows = []
    for i in range(9):
        if ip_cfg.ipv6:
             src = f"2001:db8::{i+1}"
             dst = f"2001:db8::{(i+1)*2}"
        else:
             src = f"192.168.1.{10+i}"
             dst = f"192.168.1.{20+i}"
        
        flows.append({
            "src_ip": src,
            "dst_ip": dst,
            "src_port": 1000 + i,
            "dst_port": 2000 + i,
            "protocol": 17 # UDP
        })

    print(f"Sending 8 flows to fill the table (Size=8)...")
    
    # Send first 8 flows
    for i in range(8):
        f = flows[i]
        pkt = (Ether(src=src_mac, dst=dst_mac) /
               ip_cfg.layer(src=f["src_ip"], dst=f["dst_ip"]) /
               UDP(sport=f["src_port"], dport=f["dst_port"]) /
               Raw(load=f"Flow {i}"))
        sendp(pkt, iface=DTAP0, verbose=False)
        time.sleep(0.5)

    print("Sending 9th flow (should trigger eviction)...")
    f9 = flows[8]
    pkt9 = (Ether(src=src_mac, dst=dst_mac) /
            ip_cfg.layer(src=f9["src_ip"], dst=f9["dst_ip"]) /
            UDP(sport=f9["src_port"], dport=f9["dst_port"]) /
            Raw(load="Flow 8 (9th)"))
    
    sendp(pkt9, iface=DTAP0, verbose=False)
    time.sleep(0.5)

    print("Sending 9th flow again to verify it is established...")
    sendp(pkt9, iface=DTAP0, verbose=False)

    print("Waiting for stats export...")
    time.sleep(2) # Wait for stats interval (1s) + buffer

    # Verify Flow 9 statistics
    stats = get_flow_max_stats(f9["src_ip"], f9["dst_ip"], f9["src_port"], f9["dst_port"], f9["protocol"])
    
    assert stats["found"], "Flow 9 not found in statistics (Eviction failed or Flow 9 not inserted)"
    assert stats["rx_packets"] == 2, f"Expected 2 packets for Flow 9, got {stats['rx_packets']}"
    
    print("\nTest Passed: Eviction worked, Flow 9 inserted and tracked correctly.")


@pytest.mark.parametrize("dpdk_fwd, ip_cfg", [
    pytest.param({"ipv6": False}, IPV4, id="ipv4"),
    pytest.param({"ipv6": True}, IPV6, id="ipv6"),
], indirect=["dpdk_fwd"])
def test_sanity_checks(dpdk_fwd, ip_cfg):
    """
    Test that packets triggering sanity checks are dropped and do not create flow entries.
    Sanity checks include:
    - IPv4: Version != 4, IHL < 5, Total Len > Packet Len, Fragmented packets
    - IPv6: Version != 6, Payload Len > Packet Len
    """
    src_mac = "aa:aa:aa:aa:aa:aa"
    dst_mac = "bb:bb:bb:bb:bb:bb"
    # Use unique IPs/Ports to ensure we don't match random noise
    src_ip = "10.99.99.1" if not ip_cfg.ipv6 else "2001:db8::99:1"
    dst_ip = "10.99.99.2" if not ip_cfg.ipv6 else "2001:db8::99:2"
    src_port = 9999
    dst_port = 8888
    
    malformed_packets = []

    # Helper to create a base Raw packet with correct Ether type
    def create_malformed(name, mod_func):
        if ip_cfg.ipv6:
            base = IPv6(src=src_ip, dst=dst_ip) / UDP(sport=src_port, dport=dst_port) / Raw(load=b"Payload")
            eth_type = 0x86dd
        else:
            base = IP(src=src_ip, dst=dst_ip) / UDP(sport=src_port, dport=dst_port) / Raw(load=b"Payload")
            eth_type = 0x0800
        
        data = bytearray(bytes(base))
        mod_func(data)
        
        pkt = Ether(src=src_mac, dst=dst_mac, type=eth_type) / Raw(load=data)
        malformed_packets.append((name, pkt))

    # 1. IP Version Check
    def mod_version(data):
        if ip_cfg.ipv6:
            # IPv6: Version is top 4 bits of first byte. Set to 5.
            # Keep Traffic Class bits (lower 4 bits)
            data[0] = (0x50 | (data[0] & 0x0F))
        else:
            # IPv4: Version is top 4 bits. Set to 5. Keep IHL (lower 4 bits).
            data[0] = (0x50 | (data[0] & 0x0F))
    create_malformed("Bad Version", mod_version)

    # 2. Length Checks
    def mod_length(data):
        if ip_cfg.ipv6:
            # IPv6 Payload Length (Bytes 4-5). Set to 2000 (0x07D0).
            data[4] = 0x07
            data[5] = 0xD0
        else:
            # IPv4 Total Length (Bytes 2-3). Set to 2000.
            data[2] = 0x07
            data[3] = 0xD0
    create_malformed("Bad Length", mod_length)

    # 3. Protocol Specific Checks
    if not ip_cfg.ipv6:
        # IPv4 IHL < 5
        def mod_ihl(data):
            # Byte 0: Version(4) | IHL(4). Set IHL to 4.
            # Preserve Version (which should be 4)
            data[0] = (data[0] & 0xF0) | 0x04
        create_malformed("Bad IHL", mod_ihl)

        # IPv4 Fragmented (MF flag)
        def mod_frag(data):
            # Bytes 6-7: Flags(3) | Frag Offset(13)
            # MF is bit 0x2000 (network order).
            # Byte 6 has the top 8 bits (Flags + top 5 bits of Offset)
            # MF is the 3rd bit from top: 0010 0000 = 0x20
            # So set 0x20 in byte 6.
            data[6] |= 0x20
        create_malformed("Fragmented", mod_frag)

    print(f"Sending {len(malformed_packets)} malformed packets to {DTAP0}...")

    for name, pkt in malformed_packets:
        print(f"  Sending {name}...")
        sendp(pkt, iface=DTAP0, verbose=False)
        time.sleep(0.2)

    print("Waiting for stats export (buffer time)...")
    time.sleep(3)

    stats = get_flow_max_stats(src_ip, dst_ip, src_port, dst_port, protocol=17)
    
    assert not stats["found"], f"Found flow entry for malformed packets! Stats: {stats}"

    print("\nTest Passed: Malformed packets were dropped and no flow was created.")
