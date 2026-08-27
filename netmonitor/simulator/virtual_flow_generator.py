"""
NetMonitor Virtual Flow Traffic Generator
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Generates realistic binary NetFlow v5/v9 and sFlow packets simulating
multi-tier enterprise traffic: HTTPS web browsing, database SQL queries,
DNS lookups, and cloud API traffic.
"""

from __future__ import annotations
import time
import socket
import random
import threading
import logging
from typing import List, Optional

from netmonitor.protocols.netflow_v5 import NetFlowV5Packet, NetFlowV5Record

logger = logging.getLogger("netmonitor.simulator.flows")

ENTERPRISE_IPS = [
    "10.0.0.1", "10.0.0.2", "10.1.0.1", "10.1.0.2",
    "10.50.1.10", "10.50.1.20", "10.50.1.30",
    "192.168.10.15", "192.168.10.45", "192.168.10.88",
    "172.16.100.5", "172.16.100.22", "8.8.8.8", "1.1.1.1",
]

COMMON_SERVICES = [
    (443, "TCP", 6, 15000, 15),     # HTTPS
    (80, "TCP", 6, 8000, 8),        # HTTP
    (53, "UDP", 17, 128, 1),        # DNS
    (5432, "TCP", 6, 65000, 40),    # PostgreSQL
    (3306, "TCP", 6, 45000, 30),    # MySQL
    (22, "TCP", 6, 2048, 5),        # SSH
    (8080, "TCP", 6, 12000, 12),    # App Server
    (123, "UDP", 17, 96, 1),        # NTP
]


class VirtualFlowGenerator:
    def __init__(self, target_host: str = "127.0.0.1", target_port: int = 2055, interval: float = 2.0):
        self.target_host = target_host
        self.target_port = target_port
        self.interval = interval
        self._running = False
        self._thread: Optional[threading.Thread] = None
        self._sock: Optional[socket.socket] = None
        self._seq = 0

    def start(self) -> None:
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._running = True
        self._thread = threading.Thread(target=self._run, name="VirtualFlowGenerator", daemon=True)
        self._thread.start()
        logger.info(f"Virtual Flow Generator sending to {self.target_host}:{self.target_port}/udp")

    def stop(self) -> None:
        self._running = False
        if self._sock:
            self._sock.close()

    def generate_flow_batch(self, count: int = 8) -> bytes:
        records: List[NetFlowV5Record] = []
        now = int(time.time())
        now_ms = int(now * 1000) & 0xFFFFFFFF

        for _ in range(count):
            src_ip = random.choice(ENTERPRISE_IPS)
            dst_ip = random.choice(ENTERPRISE_IPS)
            while dst_ip == src_ip:
                dst_ip = random.choice(ENTERPRISE_IPS)

            port, proto_name, proto_num, avg_bytes, avg_pkts = random.choice(COMMON_SERVICES)
            src_port = random.randint(32768, 65530)
            byte_count = int(random.gauss(avg_bytes, avg_bytes * 0.2))
            pkt_count = max(1, int(random.gauss(avg_pkts, avg_pkts * 0.2)))

            records.append(
                NetFlowV5Record(
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    nexthop_ip="10.0.0.1",
                    input_if=random.randint(1, 4),
                    output_if=random.randint(1, 4),
                    packets=pkt_count,
                    bytes=byte_count,
                    first_uptime_ms=now_ms - 5000,
                    last_uptime_ms=now_ms,
                    src_port=src_port,
                    dst_port=port,
                    tcp_flags=24 if proto_name == "TCP" else 0,
                    protocol=proto_num,
                    protocol_name=proto_name,
                    tos=0,
                    src_as=65001,
                    dst_as=65002,
                    src_mask=24,
                    dst_mask=24,
                )
            )

        self._seq += len(records)
        packet = NetFlowV5Packet(
            version=5,
            count=len(records),
            sys_uptime_ms=now_ms,
            unix_secs=now,
            unix_nsecs=0,
            flow_sequence=self._seq,
            engine_type=0,
            engine_id=0,
            sampling_interval=1,
            records=records,
        )
        return packet.encode()

    def _run(self) -> None:
        while self._running:
            try:
                data = self.generate_flow_batch(count=random.randint(5, 12))
                if self._sock:
                    self._sock.sendto(data, (self.target_host, self.target_port))
            except Exception as e:
                logger.debug(f"Flow generator send failed: {e}")
            time.sleep(self.interval)
