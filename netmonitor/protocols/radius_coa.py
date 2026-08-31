"""
NetMonitor RADIUS Change of Authorization (CoA) & Disconnect Messages (RFC 5176)
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Sends dynamic authorization changes and session termination requests to NAS/Switches:
- Code 40: Disconnect-Request
- Code 41: Disconnect-ACK
- Code 43: CoA-Request
- Code 44: CoA-ACK
"""

from __future__ import annotations
import struct
import hmac
import hashlib
from typing import Dict, Any, List


class RADIUSCoAManager:
    CODE_DISCONNECT_REQUEST = 40
    CODE_DISCONNECT_ACK = 41
    CODE_COA_REQUEST = 43
    CODE_COA_ACK = 44
    DEFAULT_COA_PORT = 3799

    @staticmethod
    def build_disconnect_request(
        identifier: int,
        secret: str,
        user_name: str,
        nas_ip: str,
        calling_station_id: str,
    ) -> bytes:
        # Standard RADIUS Packet Header: Code (1B), Identifier (1B), Length (2B), Auth (16B)
        auth_authenticator = b"\x00" * 16
        attrs = bytearray()

        # Attribute 1: User-Name
        u_bytes = user_name.encode("utf-8")
        attrs.extend(struct.pack(">BB", 1, len(u_bytes) + 2) + u_bytes)

        # Attribute 31: Calling-Station-Id (MAC address)
        mac_bytes = calling_station_id.encode("utf-8")
        attrs.extend(struct.pack(">BB", 31, len(mac_bytes) + 2) + mac_bytes)

        total_length = 20 + len(attrs)
        hdr = struct.pack(">BBH", RADIUSCoAManager.CODE_DISCONNECT_REQUEST, identifier, total_length)

        # Calculate Request-Authenticator: MD5(Code + Identifier + Length + 16x00 + Attributes + Secret)
        md5_ctx = hashlib.md5(hdr + auth_authenticator + attrs + secret.encode("utf-8"))
        req_auth = md5_ctx.digest()

        return struct.pack(">BBH", RADIUSCoAManager.CODE_DISCONNECT_REQUEST, identifier, total_length) + req_auth + attrs
