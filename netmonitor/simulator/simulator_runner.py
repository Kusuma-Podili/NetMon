"""
NetMonitor Network Lab Simulator Orchestrator
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Orchestrates the entire virtual enterprise network:
- Initializes virtual devices, interfaces, links, and IPAM blocks in the database
- Runs the background simulation loop updating traffic counters
- Manages virtual SNMP, NetFlow, and Syslog generators
"""

from __future__ import annotations
import time
import threading
import logging
from typing import Dict, Optional

from netmonitor.storage.repository import StorageRepository, get_db_manager
from netmonitor.simulator.topology_generator import EnterpriseTopologyGenerator
from netmonitor.simulator.virtual_device import VirtualDevice
from netmonitor.simulator.virtual_snmp_agent import VirtualSNMPAgent
from netmonitor.simulator.virtual_flow_generator import VirtualFlowGenerator
from netmonitor.simulator.virtual_syslog_generator import VirtualSyslogGenerator
from netmonitor.simulator.virtual_traffic_engine import VirtualTrafficEngine

logger = logging.getLogger("netmonitor.simulator.runner")


class NetworkLabSimulator:
    def __init__(
        self,
        repo: Optional[StorageRepository] = None,
        target_host: str = "127.0.0.1",
        netflow_port: int = 2055,
        syslog_port: int = 514,
        snmp_port: int = 1161,
    ):
        self.repo = repo or StorageRepository(get_db_manager())
        self.target_host = target_host
        self.netflow_port = netflow_port
        self.syslog_port = syslog_port
        self.snmp_port = snmp_port

        self.virtual_devices: Dict[str, VirtualDevice] = {}
        self.snmp_agent: Optional[VirtualSNMPAgent] = None
        self.flow_gen: Optional[VirtualFlowGenerator] = None
        self.syslog_gen: Optional[VirtualSyslogGenerator] = None
        self.traffic_engine: Optional[VirtualTrafficEngine] = None

        self._running = False
        self._thread: Optional[threading.Thread] = None

    def initialize_lab(self) -> None:
        """Populates the database with realistic enterprise network infrastructure."""
        devices, interfaces, links = EnterpriseTopologyGenerator.generate_devices_and_links()
        blocks, addresses = EnterpriseTopologyGenerator.generate_ipam_blocks()

        logger.info(f"Initializing simulator lab: {len(devices)} devices, {len(links)} links, {len(blocks)} IPAM blocks")

        # Add devices and create VirtualDevice wrappers
        if_by_dev: Dict[str, list] = {}
        for iface in interfaces:
            if_by_dev.setdefault(iface.device_id, []).append(iface)

        for dev in devices:
            self.repo.add_device(dev)
            dev_ifaces = if_by_dev.get(dev.id, [])
            for iface in dev_ifaces:
                self.repo.upsert_interface(iface)
            self.virtual_devices[dev.id] = VirtualDevice(dev, dev_ifaces)

        for link in links:
            self.repo.upsert_topology_link(link)

        for b in blocks:
            self.repo.add_ip_block(b)

        for a in addresses:
            self.repo.add_ip_address(a)

        self.snmp_agent = VirtualSNMPAgent(self.virtual_devices, port=self.snmp_port)
        self.flow_gen = VirtualFlowGenerator(target_host=self.target_host, target_port=self.netflow_port)
        self.syslog_gen = VirtualSyslogGenerator(target_host=self.target_host, target_port=self.syslog_port)
        self.traffic_engine = VirtualTrafficEngine(self.virtual_devices)

    def start(self) -> None:
        if self._running:
            return
        if not self.virtual_devices:
            self.initialize_lab()

        self._running = True
        if self.snmp_agent:
            self.snmp_agent.start()
        if self.flow_gen:
            self.flow_gen.start()
        if self.syslog_gen:
            self.syslog_gen.start()

        self._thread = threading.Thread(target=self._sim_loop, name="LabSimulatorLoop", daemon=True)
        self._thread.start()
        logger.info("Virtual Enterprise Network Simulator started successfully")

    def stop(self) -> None:
        self._running = False
        if self.snmp_agent:
            self.snmp_agent.stop()
        if self.flow_gen:
            self.flow_gen.stop()
        if self.syslog_gen:
            self.syslog_gen.stop()
        logger.info("Virtual Network Simulator stopped")

    def _sim_loop(self) -> None:
        last_t = time.time()
        while self._running:
            now = time.time()
            dt = now - last_t
            last_t = now

            # Step all virtual devices
            for vdev in self.virtual_devices.values():
                vdev.step(delta_seconds=dt)
                # Persist updated metrics
                self.repo.update_device_metrics(
                    device_id=vdev.device.id,
                    cpu=vdev.device.cpu_utilization,
                    memory=vdev.device.memory_utilization,
                    status=vdev.device.status,
                    uptime=vdev.device.uptime_seconds,
                )

            if self.traffic_engine:
                self.traffic_engine.step()

            time.sleep(1.0)


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")
    sim = NetworkLabSimulator()
    sim.start()
    try:
        while True:
            time.sleep(1.0)
    except KeyboardInterrupt:
        sim.stop()
