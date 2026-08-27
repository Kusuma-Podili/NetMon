"""
NetMonitor Virtual Device Emulation
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Simulates live operational state of an enterprise network switch or router:
- Dynamic fluctuating CPU & memory loads
- Incrementing interface byte & packet counters with realistic traffic bursts
- ARP cache and MAC address learning tables
"""

from __future__ import annotations
import time
import math
import random
from typing import Dict, Any, List
from netmonitor.storage.models import DeviceModel, InterfaceModel


class VirtualDevice:
    def __init__(self, device: DeviceModel, interfaces: List[InterfaceModel]):
        self.device = device
        self.interfaces = interfaces
        self.boot_time = time.time() - random.randint(3600, 864000)
        self.base_cpu = random.uniform(12.0, 35.0)
        self.base_mem = random.uniform(30.0, 55.0)
        self.anomaly_multiplier = 1.0

    def step(self, delta_seconds: float = 1.0) -> None:
        """Advances device state and updates interface throughput counters."""
        now = time.time()
        # Sine wave CPU variation with random jitter
        oscillation = math.sin((now - self.boot_time) / 60.0) * 8.0
        jitter = random.uniform(-3.0, 3.0)
        self.device.cpu_utilization = min(99.0, max(2.0, (self.base_cpu + oscillation + jitter) * self.anomaly_multiplier))
        self.device.memory_utilization = min(98.0, max(10.0, self.base_mem + (math.sin(now / 300.0) * 4.0)))
        self.device.uptime_seconds = int(now - self.boot_time)

        # Update interface octets
        for iface in self.interfaces:
            # Baseline traffic ~10Mbps to 500Mbps
            bytes_per_sec = int(random.uniform(500_000, 25_000_000) * self.anomaly_multiplier)
            packets_per_sec = bytes_per_sec // random.randint(500, 1400)

            iface.in_octets += int(bytes_per_sec * delta_seconds)
            iface.out_octets += int(bytes_per_sec * 0.9 * delta_seconds)
            iface.in_packets += int(packets_per_sec * delta_seconds)
            iface.out_packets += int(packets_per_sec * 0.9 * delta_seconds)

            if iface.if_speed > 0:
                bps_in = bytes_per_sec * 8
                iface.utilization_in_pct = round(min(100.0, (bps_in / iface.if_speed) * 100.0), 2)
                iface.utilization_out_pct = round(min(100.0, ((bps_in * 0.9) / iface.if_speed) * 100.0), 2)
