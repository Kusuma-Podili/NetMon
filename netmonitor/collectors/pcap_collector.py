"""
NetMonitor Packet Capture & DPI Collector
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Captures raw frames from network interfaces or synthetic packet ring buffers,
runs Deep Packet Inspection (DPI), extracts protocol layers, and logs packet details.
"""

from __future__ import annotations
import time
import socket
import select
import logging
from typing import List, Optional

from netmonitor.collectors.base_collector import BaseCollector
from netmonitor.storage.repository import StorageRepository
from netmonitor.storage.models import PacketRecordModel
from netmonitor.protocols.dpi import DeepPacketInspector

logger = logging.getLogger("netmonitor.collectors.pcap")


class PCAPCollector(BaseCollector):
    def __init__(self, repo: StorageRepository, poll_interval: float = 0.5):
        super().__init__(name="PCAPCollector", poll_interval=poll_interval)
        self.repo = repo
        self._frame_counter = 0
        self._inbound_frames: List[bytes] = []

    def inject_frame(self, frame_bytes: bytes) -> None:
        """Injects a raw packet frame for DPI processing."""
        self._inbound_frames.append(frame_bytes)

    def collect_cycle(self) -> None:
        if not self._inbound_frames:
            return

        frames = self._inbound_frames[:100]
        self._inbound_frames = self._inbound_frames[100:]

        for frame in frames:
            self._frame_counter += 1
            dissected = DeepPacketInspector.dissect(frame)

            src_mac = dissected.l2.src_mac if dissected.l2 else "00:00:00:00:00:00"
            dst_mac = dissected.l2.dst_mac if dissected.l2 else "00:00:00:00:00:00"
            vlan_id = dissected.l2.vlan_id if dissected.l2 else None
            eth_type = dissected.l2.ethertype_name if dissected.l2 else "Unknown"

            src_ip = dissected.l3.src_ip if dissected.l3 else "0.0.0.0"
            dst_ip = dissected.l3.dst_ip if dissected.l3 else "0.0.0.0"
            ip_ver = dissected.l3.version if dissected.l3 else 4

            l4_proto = dissected.l4.protocol if dissected.l4 else "RAW"
            src_p = dissected.l4.src_port if dissected.l4 else 0
            dst_p = dissected.l4.dst_port if dissected.l4 else 0
            seq_num = dissected.l4.seq_num if dissected.l4 else None
            ack_num = dissected.l4.ack_num if dissected.l4 else None

            flags_str = ""
            if dissected.l4 and dissected.l4.tcp_flags:
                flags_str = ",".join(k for k, v in dissected.l4.tcp_flags.items() if v)

            l7_proto = dissected.l7.protocol if dissected.l7 else l4_proto
            l7_summary = dissected.l7.summary if dissected.l7 else f"{l4_proto} data ({len(dissected.payload)} bytes)"

            hex_dump = frame[:128].hex()

            rec = PacketRecordModel(
                frame_number=self._frame_counter,
                timestamp=time.time(),
                captured_len=len(frame),
                original_len=len(frame),
                src_mac=src_mac,
                dst_mac=dst_mac,
                vlan_id=vlan_id,
                eth_type=eth_type,
                src_ip=src_ip,
                dst_ip=dst_ip,
                ip_version=ip_ver,
                l4_proto=l4_proto,
                src_port=src_p,
                dst_port=dst_p,
                tcp_flags=flags_str,
                tcp_seq=seq_num,
                tcp_ack=ack_num,
                l7_proto=l7_proto,
                l7_summary=l7_summary,
                raw_hex=hex_dump,
            )

            self.repo.insert_packet_record(rec)
            self.events_processed += 1
