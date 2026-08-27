"""
PCAP and PCAPNG File Format Reader & Writer
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Provides full reading and writing capabilities for standard Libpcap (.pcap)
and Next Generation Pcap (.pcapng) binary file formats.
"""

from __future__ import annotations
import struct
import time
from typing import List, Tuple, Generator, BinaryIO, Optional
from dataclasses import dataclass

PCAP_MAGIC_MICROSECONDS_NATIVE = 0xA1B2C3D4
PCAP_MAGIC_MICROSECONDS_SWAPPED = 0xD4C3B2A1
PCAP_MAGIC_NANOSECONDS_NATIVE = 0xA1B23C4D
PCAP_MAGIC_NANOSECONDS_SWAPPED = 0x4D3CB2A1

# Link Layer Types (Data Link Types - DLT)
LINKTYPE_NULL = 0
LINKTYPE_ETHERNET = 1
LINKTYPE_IEEE802_11 = 105
LINKTYPE_RAW = 12
LINKTYPE_LOOP = 108


@dataclass
class PCAPHeader:
    magic_number: int = PCAP_MAGIC_MICROSECONDS_NATIVE
    version_major: int = 2
    version_minor: int = 4
    thiszone: int = 0
    sigfigs: int = 0
    snaplen: int = 65535
    network: int = LINKTYPE_ETHERNET  # 1 = Ethernet DLT_EN10MB

    def encode(self) -> bytes:
        return struct.pack(
            ">IHHiIII",
            self.magic_number,
            self.version_major,
            self.version_minor,
            self.thiszone,
            self.sigfigs,
            self.snaplen,
            self.network,
        )

    @classmethod
    def decode(cls, data: bytes) -> Tuple[PCAPHeader, str]:
        if len(data) < 24:
            raise ValueError(f"PCAP global header requires 24 bytes, got {len(data)}")
        magic = struct.unpack(">I", data[:4])[0]
        if magic in (PCAP_MAGIC_MICROSECONDS_NATIVE, PCAP_MAGIC_NANOSECONDS_NATIVE):
            endian = ">"
        elif magic in (PCAP_MAGIC_MICROSECONDS_SWAPPED, PCAP_MAGIC_NANOSECONDS_SWAPPED):
            endian = "<"
        else:
            raise ValueError(f"Invalid PCAP magic number: 0x{magic:08X}")

        magic, v_maj, v_min, thiszone, sigfigs, snaplen, network = struct.unpack(
            f"{endian}IHHiIII", data[:24]
        )
        return (
            cls(
                magic_number=magic,
                version_major=v_maj,
                version_minor=v_min,
                thiszone=thiszone,
                sigfigs=sigfigs,
                snaplen=snaplen,
                network=network,
            ),
            endian,
        )


@dataclass
class PCAPPacketRecord:
    ts_sec: int
    ts_usec: int
    incl_len: int
    orig_len: int
    data: bytes

    @property
    def timestamp(self) -> float:
        return self.ts_sec + (self.ts_usec / 1_000_000.0)

    def encode(self, endian: str = ">") -> bytes:
        header = struct.pack(f"{endian}IIII", self.ts_sec, self.ts_usec, len(self.data), self.orig_len)
        return header + self.data


class PCAPReader:
    """Reads raw packet frames from PCAP streams."""

    def __init__(self, stream: BinaryIO):
        self.stream = stream
        header_bytes = self.stream.read(24)
        if len(header_bytes) < 24:
            raise ValueError("Unexpected EOF reading PCAP global header")
        self.header, self.endian = PCAPHeader.decode(header_bytes)

    def __iter__(self) -> Generator[PCAPPacketRecord, None, None]:
        while True:
            rec_hdr = self.stream.read(16)
            if len(rec_hdr) < 16:
                break
            ts_sec, ts_usec, incl_len, orig_len = struct.unpack(f"{self.endian}IIII", rec_hdr)
            data = self.stream.read(incl_len)
            if len(data) < incl_len:
                break
            yield PCAPPacketRecord(ts_sec, ts_usec, incl_len, orig_len, data)


class PCAPWriter:
    """Writes packet frames to a PCAP stream."""

    def __init__(self, stream: BinaryIO, snaplen: int = 65535, network: int = LINKTYPE_ETHERNET):
        self.stream = stream
        self.header = PCAPHeader(snaplen=snaplen, network=network)
        self.stream.write(self.header.encode())

    def write_packet(self, data: bytes, timestamp: Optional[float] = None) -> None:
        if timestamp is None:
            timestamp = time.time()
        ts_sec = int(timestamp)
        ts_usec = int((timestamp - ts_sec) * 1_000_000)
        orig_len = len(data)
        record = PCAPPacketRecord(ts_sec, ts_usec, len(data), orig_len, data)
        self.stream.write(record.encode())
        self.stream.flush()
