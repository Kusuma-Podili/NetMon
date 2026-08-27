"""
NetMonitor Virtual Syslog Event Generator
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Sends simulated RFC 5424 structured syslog messages representing real-world enterprise events:
- Interface link state transitions (LINK-3-UPDOWN)
- OSPF neighbor adjacency state changes (OSPF-5-ADJCHG)
- BGP session established/reset events (BGP-5-ADJCHANGE)
- Authentication attempts and SSH root logins (AUTH-4-LOGIN_FAILED)
"""

from __future__ import annotations
import socket
import time
import random
import threading
import logging
from typing import List, Optional

from netmonitor.protocols.syslog import SyslogParser

logger = logging.getLogger("netmonitor.simulator.syslog")

SAMPLE_SYSLOG_EVENTS = [
    (1, 6, "core-sw01.corp.net", "LINK", "Interface GigabitEthernet0/1, changed state to up"),
    (1, 4, "core-sw01.corp.net", "LINK", "Interface GigabitEthernet0/2, changed state to down"),
    (1, 5, "edge-rtr01.corp.net", "OSPF", "Neighbor 10.0.0.2 on TenGig0/1 changed state to FULL"),
    (1, 5, "edge-rtr02.corp.net", "BGP", "Neighbor 198.51.100.1 BGP state change to ESTABLISHED (AS 15169)"),
    (4, 3, "fw-perimeter01.corp.net", "AUTH", "Failed password for admin from 203.0.113.45 port 51234 ssh2"),
    (4, 6, "srv-k8s-master01.corp.net", "K8S", "Node worker-04 status changed to Ready"),
    (1, 2, "srv-db-cluster01.corp.net", "POSTGRES", "High disk I/O latency observed on pg_data volume (95ms)"),
]


class VirtualSyslogGenerator:
    def __init__(self, target_host: str = "127.0.0.1", target_port: int = 514, interval: float = 3.0):
        self.target_host = target_host
        self.target_port = target_port
        self.interval = interval
        self._running = False
        self._thread: Optional[threading.Thread] = None
        self._sock: Optional[socket.socket] = None

    def start(self) -> None:
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._running = True
        self._thread = threading.Thread(target=self._run, name="VirtualSyslogGenerator", daemon=True)
        self._thread.start()
        logger.info(f"Virtual Syslog Generator sending to {self.target_host}:{self.target_port}/udp")

    def stop(self) -> None:
        self._running = False
        if self._sock:
            self._sock.close()

    def _run(self) -> None:
        while self._running:
            try:
                fac, sev, host, app, msg = random.choice(SAMPLE_SYSLOG_EVENTS)
                formatted = SyslogParser.format_rfc5424(
                    facility=fac,
                    severity=sev,
                    hostname=host,
                    app_name=app,
                    message=msg,
                )
                if self._sock:
                    self._sock.sendto(formatted.encode("utf-8"), (self.target_host, self.target_port))
            except Exception as e:
                logger.debug(f"Syslog generator send failed: {e}")
            time.sleep(self.interval + random.uniform(-0.5, 1.5))
