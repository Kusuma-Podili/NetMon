"""
NetMonitor PCAPNG (PCAP Next Generation) File Writer & Exporter
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Generates standard compliant PCAPNG binary capture files (IETF draft-ietf-opsawg-pcapng):
- Section Header Block (SHB: 0x0A0D0D0A)
- Interface Description Block (IDB: 0x00000001)
- Enhanced Packet Block (EPB: 0x00000006) with nanosecond timestamps
"""

from __future__ import annotations
import struct
import time
from typing import List, Tuple, Optional


class PCAPNGExporter:
    SHB_MAGIC = 0x0A0D0D0A
    BYTE_ORDER_MAGIC = 0x1A2B3C4D
    IDB_TYPE = 0x00000001
    EPB_TYPE = 0x00000006

    def __init__(self, section_comment: str = "NetMonitor Enterprise Export"):
        self.section_comment = section_comment
        self.interfaces: List[Tuple[int, str, int]] = []  # (link_type, name, snaplen)
        self.packets: List[bytes] = []

    def add_interface(self, link_type: int = 1, if_name: str = "eth0", snaplen: int = 65535) -> int:
        idx = len(self.interfaces)
        self.interfaces.append((link_type, if_name, snaplen))
        return idx

    def write_shb(self) -> bytes:
        # Section Header Block: Total Length = 28 bytes minimum
        body = struct.pack("<IHHi", self.BYTE_ORDER_MAGIC, 1, 0, -1)
        block_len = 12 + len(body)
        return struct.pack("<III", self.SHB_MAGIC, block_len, self.BYTE_ORDER_MAGIC) + struct.pack("<HHiI", 1, 0, -1, block_len)

    def write_idb(self, link_type: int = 1, snaplen: int = 65535) -> bytes:
        # Interface Description Block: 20 bytes minimum
        body = struct.pack("<HHI", link_type, 0, snaplen)
        block_len = 8 + len(body) + 4
        return struct.pack("<II", self.IDB_TYPE, block_len) + body + struct.pack("<I", block_len)

    def write_epb(self, interface_id: int, timestamp_secs: float, packet_data: bytes) -> bytes:
        ts_micro = int(timestamp_secs * 1_000_000)
        ts_high = (ts_micro >> 32) & 0xFFFFFFFF
        ts_low = ts_micro & 0xFFFFFFFF
        cap_len = len(packet_data)
        orig_len = len(packet_data)

        # 4-byte boundary padding
        pad_len = (4 - (cap_len % 4)) % 4
        padded_data = packet_data + (b"\x00" * pad_len)

        body = struct.pack("<IIII", interface_id, ts_high, ts_low, cap_len) + struct.pack("<I", orig_len) + padded_data
        block_len = 8 + len(body) + 4
        return struct.pack("<II", self.EPB_TYPE, block_len) + body + struct.pack("<I", block_len)

    def export_bytes(self, packet_frames: List[Tuple[float, bytes]]) -> bytes:
        out = bytearray()
        out.extend(self.write_shb())
        if not self.interfaces:
            self.add_interface(link_type=1, if_name="netmonitor-vlan100")

        for link_type, name, snaplen in self.interfaces:
            out.extend(self.write_idb(link_type, snaplen))

        for ts, frame in packet_frames:
            out.extend(self.write_epb(interface_id=0, timestamp_secs=ts, packet_data=frame))

        return bytes(out)
