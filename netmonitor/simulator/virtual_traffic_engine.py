"""
NetMonitor Traffic Simulation & Anomaly Injector
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Injects controlled traffic anomalies and network events into the simulated lab:
- DDoS volumetric UDP flood attacks
- Sudden bandwidth spikes & port saturation
- Interface flapping loops
- Latency injection & packet loss degradation
"""

from __future__ import annotations
import time
import logging
from typing import Dict, Any, Optional

from netmonitor.simulator.virtual_device import VirtualDevice

logger = logging.getLogger("netmonitor.simulator.traffic")


class VirtualTrafficEngine:
    def __init__(self, devices: Dict[str, VirtualDevice]):
        self.devices = devices
        self.active_anomalies: Dict[str, Dict[str, Any]] = {}

    def inject_ddos_attack(self, target_device_id: str, duration_seconds: float = 30.0) -> bool:
        if target_device_id not in self.devices:
            return False
        vdev = self.devices[target_device_id]
        vdev.anomaly_multiplier = 4.5
        self.active_anomalies[f"ddos_{target_device_id}"] = {
            "type": "DDOS_FLOOD",
            "target": target_device_id,
            "end_time": time.time() + duration_seconds,
        }
        logger.warning(f"Injected DDoS attack on {target_device_id} for {duration_seconds}s")
        return True

    def inject_bandwidth_spike(self, target_device_id: str, duration_seconds: float = 20.0) -> bool:
        if target_device_id not in self.devices:
            return False
        vdev = self.devices[target_device_id]
        vdev.anomaly_multiplier = 3.0
        self.active_anomalies[f"spike_{target_device_id}"] = {
            "type": "BANDWIDTH_SPIKE",
            "target": target_device_id,
            "end_time": time.time() + duration_seconds,
        }
        logger.warning(f"Injected Bandwidth Spike on {target_device_id} for {duration_seconds}s")
        return True

    def step(self) -> None:
        now = time.time()
        # Clean expired anomalies
        expired = [k for k, v in self.active_anomalies.items() if now >= v["end_time"]]
        for k in expired:
            anom = self.active_anomalies.pop(k)
            dev_id = anom["target"]
            if dev_id in self.devices:
                self.devices[dev_id].anomaly_multiplier = 1.0
                logger.info(f"Anomaly {k} on {dev_id} ended, reset to normal baseline")
