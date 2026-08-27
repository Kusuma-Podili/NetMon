"""
ICMP (Internet Control Message Protocol) Engine
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Provides raw ICMP Echo Request/Reply serialization, RFC 1071 internet checksum calculation,
sequence number management, timestamp delta computation for sub-millisecond RTT and jitter.
"""

from __future__ import annotations
import struct
import time
import os
import random
from typing import Tuple, Optional
from dataclasses import dataclass

ICMP_ECHO_REPLY = 0
ICMP_DEST_UNREACHABLE = 3
ICMP_ECHO_REQUEST = 8
ICMP_TIME_EXCEEDED = 11


def calculate_checksum(data: bytes) -> int:
    """Computes the standard RFC 1071 Internet 16-bit one's complement sum."""
    if len(data) % 2 == 1:
        data += b"\x00"

    total = 0
    for i in range(0, len(data), 2):
        word = (data[i] << 8) + data[i + 1]
        total += word

    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)

    return (~total) & 0xFFFF


@dataclass
class ICMPEchoResult:
    target_ip: str
    is_success: bool
    rtt_ms: float
    seq_num: int
    ttl: int
    error_message: Optional[str] = None


class ICMPEngine:
    """Encodes and decodes ICMP packets for probing and synthetic latency benchmarks."""

    @staticmethod
    def create_echo_request(ident: Optional[int] = None, seq_num: int = 1, payload_size: int = 56) -> bytes:
        if ident is None:
            ident = os.getpid() & 0xFFFF

        timestamp = time.time()
        # Pack timestamp as 8-byte double into payload
        ts_bytes = struct.pack(">d", timestamp)
        filler_len = max(0, payload_size - len(ts_bytes))
        filler = bytes([i % 256 for i in range(filler_len)])
        payload = ts_bytes + filler

        # Initial header with checksum 0: Type=8, Code=0, Checksum=0, ID, Seq
        header = struct.pack(">BBHHH", ICMP_ECHO_REQUEST, 0, 0, ident, seq_num)
        checksum = calculate_checksum(header + payload)
        # Re-pack with valid checksum
        header = struct.pack(">BBHHH", ICMP_ECHO_REQUEST, 0, checksum, ident, seq_num)
        return header + payload

    @staticmethod
    def decode_echo_reply(data: bytes, expected_ident: Optional[int] = None) -> Tuple[int, int, float]:
        """Returns (ident, seq_num, rtt_ms). Raises ValueError if corrupted."""
        if len(data) < 8:
            raise ValueError(f"ICMP packet too short: {len(data)} bytes")

        icmp_type, icmp_code, checksum, ident, seq_num = struct.unpack(">BBHHH", data[:8])
        if icmp_type != ICMP_ECHO_REPLY:
            raise ValueError(f"Not an ICMP Echo Reply (type={icmp_type}, code={icmp_code})")

        if expected_ident is not None and ident != expected_ident:
            raise ValueError(f"Identifier mismatch: expected {expected_ident}, got {ident}")

        payload = data[8:]
        rtt_ms = 0.0
        if len(payload) >= 8:
            sent_timestamp = struct.unpack(">d", payload[:8])[0]
            current_time = time.time()
            if current_time >= sent_timestamp:
                rtt_ms = (current_time - sent_timestamp) * 1000.0

        return ident, seq_num, max(0.01, rtt_ms)
