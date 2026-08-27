"""
NetMonitor Flow Ingestion Collector Daemon
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Listens on UDP ports for NetFlow v5, NetFlow v9, sFlow v5, and IPFIX packets.
Decodes binary flow records, calculates bandwidth and packet rates, and writes
aggregated flow metrics to the repository.
"""

from __future__ import annotations
import socket
import select
import logging
import threading
from typing import List, Optional

from netmonitor.collectors.base_collector import BaseCollector
from netmonitor.storage.repository import StorageRepository
from netmonitor.storage.models import FlowRecordModel
from netmonitor.protocols.netflow_v5 import NetFlowV5Packet
from netmonitor.protocols.netflow_v9 import NetFlowV9Packet
from netmonitor.protocols.sflow_v5 import sFlowDatagram
from netmonitor.protocols.ipfix import IPFIXMessage

logger = logging.getLogger("netmonitor.collectors.flows")


class FlowCollector(BaseCollector):
    def __init__(
        self,
        repo: StorageRepository,
        netflow_port: int = 2055,
        sflow_port: int = 6343,
        ipfix_port: int = 4739,
        bind_host: str = "0.0.0.0",
        poll_interval: float = 1.0,
    ):
        super().__init__(name="FlowCollector", poll_interval=poll_interval)
        self.repo = repo
        self.netflow_port = netflow_port
        self.sflow_port = sflow_port
        self.ipfix_port = ipfix_port
        self.bind_host = bind_host
        self._sockets: List[socket.socket] = []
        self._pending_flows: List[FlowRecordModel] = []
        self._lock = threading.Lock()

    def _init_sockets(self) -> None:
        self._sockets.clear()
        port_configs = [
            (self.netflow_port, "NetFlow"),
            (self.sflow_port, "sFlow"),
            (self.ipfix_port, "IPFIX"),
        ]
        for port, name in port_configs:
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                s.bind((self.bind_host, port))
                s.setblocking(False)
                self._sockets.append(s)
                logger.info(f"FlowCollector listening on {self.bind_host}:{port} ({name})")
            except OSError as e:
                logger.warning(f"Could not bind {name} port {port}: {e}")

    def start(self) -> None:
        self._init_sockets()
        super().start()

    def stop(self) -> None:
        super().stop()
        for s in self._sockets:
            try:
                s.close()
            except Exception:
                pass
        self._sockets.clear()

    def process_incoming_datagram(self, data: bytes, addr: tuple) -> None:
        sender_ip, sender_port = addr
        if len(data) < 4:
            return

        version = int.from_bytes(data[:2], "big")

        try:
            # 1. NetFlow v5
            if version == 5 and len(data) >= 24:
                pkt_v5 = NetFlowV5Packet.decode(data)
                for r in pkt_v5.records:
                    self._pending_flows.append(
                        FlowRecordModel(
                            flow_type="netflow_v5",
                            exporter_ip=sender_ip,
                            src_ip=r.src_ip,
                            dst_ip=r.dst_ip,
                            src_port=r.src_port,
                            dst_port=r.dst_port,
                            protocol=r.protocol,
                            protocol_name=r.protocol_name,
                            tcp_flags=r.tcp_flags,
                            tos=r.tos,
                            bytes=r.bytes,
                            packets=r.packets,
                            duration_ms=max(0, r.last_uptime_ms - r.first_uptime_ms),
                            src_as=r.src_as,
                            dst_as=r.dst_as,
                            input_interface=r.input_if,
                            output_interface=r.output_if,
                        )
                    )

            # 2. NetFlow v9
            elif version == 9 and len(data) >= 20:
                pkt_v9 = NetFlowV9Packet.decode(data, exporter_ip=sender_ip)
                for r in pkt_v9.records:
                    self._pending_flows.append(
                        FlowRecordModel(
                            flow_type="netflow_v9",
                            exporter_ip=sender_ip,
                            src_ip=r.src_ip,
                            dst_ip=r.dst_ip,
                            src_port=r.src_port,
                            dst_port=r.dst_port,
                            protocol=r.protocol,
                            protocol_name=r.protocol_name,
                            tcp_flags=r.tcp_flags,
                            tos=r.tos,
                            bytes=r.bytes,
                            packets=r.packets,
                            src_as=r.src_as,
                            dst_as=r.dst_as,
                            input_interface=r.input_if,
                            output_interface=r.output_if,
                        )
                    )

            # 3. IPFIX (Version 10)
            elif version == 10 and len(data) >= 16:
                ipfix_msg = IPFIXMessage.decode(data, exporter_ip=sender_ip)
                for r in ipfix_msg.records:
                    self._pending_flows.append(
                        FlowRecordModel(
                            flow_type="ipfix",
                            exporter_ip=sender_ip,
                            src_ip=r.src_ip,
                            dst_ip=r.dst_ip,
                            src_port=r.src_port,
                            dst_port=r.dst_port,
                            protocol=r.protocol,
                            protocol_name=r.protocol_name,
                            tcp_flags=r.tcp_flags,
                            tos=r.tos,
                            bytes=r.bytes,
                            packets=r.packets,
                            input_interface=r.input_if,
                            output_interface=r.output_if,
                        )
                    )

            # 4. sFlow v5
            elif int.from_bytes(data[:4], "big") == 5:
                sflow_datagram = sFlowDatagram.decode(data)
                for r in sflow_datagram.flow_records:
                    self._pending_flows.append(
                        FlowRecordModel(
                            flow_type="sflow_v5",
                            exporter_ip=sflow_datagram.agent_ip or sender_ip,
                            src_ip=r.src_ip,
                            dst_ip=r.dst_ip,
                            src_port=r.src_port,
                            dst_port=r.dst_port,
                            protocol=r.protocol,
                            protocol_name=r.protocol_name,
                            tcp_flags=r.tcp_flags,
                            tos=r.tos,
                            bytes=r.bytes,
                            packets=r.packets,
                            input_interface=r.input_if,
                            output_interface=r.output_if,
                        )
                    )

        except Exception as e:
            logger.debug(f"Error parsing flow datagram from {sender_ip}: {e}")

    def collect_cycle(self) -> None:
        if self._sockets:
            readable, _, _ = select.select(self._sockets, [], [], 0.5)
            for s in readable:
                try:
                    data, addr = s.recvfrom(65535)
                    self.process_incoming_datagram(data, addr)
                except (socket.error, BlockingIOError):
                    pass

        # Flush pending flows to repository in batch
        with self._lock:
            if self._pending_flows:
                batch = self._pending_flows[:500]
                self._pending_flows = self._pending_flows[500:]
                self.repo.insert_flow_records_batch(batch)
                self.events_processed += len(batch)
