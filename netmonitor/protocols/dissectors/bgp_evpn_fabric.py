"""
NetMonitor BGP EVPN & VXLAN Datacenter Fabric Analyzer
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Decodes RFC 7432 BGP Ethernet VPN (EVPN) Network Layer Reachability Information (NLRI):
- Route Type 1: Ethernet Auto-Discovery (A-D) Route
- Route Type 2: MAC/IP Advertisement Route
- Route Type 3: Inclusive Multicast Ethernet Tag (IMET) Route
- Route Type 4: Ethernet Segment Route
- Route Type 5: IP Prefix Route
"""

from __future__ import annotations
import struct
import socket
from typing import Dict, Any, List, Optional


class BGPEVPNRoute:
    def __init__(
        self,
        route_type: int,
        route_distinguisher: str,
        esi: str = "00:00:00:00:00:00:00:00:00:00",
        eth_tag: int = 0,
        mac_address: Optional[str] = None,
        ip_address: Optional[str] = None,
        ip_prefix_len: int = 0,
        vni: int = 0,
    ):
        self.route_type = route_type
        self.route_distinguisher = route_distinguisher
        self.esi = esi
        self.eth_tag = eth_tag
        self.mac_address = mac_address
        self.ip_address = ip_address
        self.ip_prefix_len = ip_prefix_len
        self.vni = vni

    def to_dict(self) -> Dict[str, Any]:
        return {
            "route_type": self.route_type,
            "route_type_name": BGPEVPNFabricAnalyzer.ROUTE_TYPES.get(self.route_type, f"TYPE_{self.route_type}"),
            "rd": self.route_distinguisher,
            "esi": self.esi,
            "eth_tag": self.eth_tag,
            "mac": self.mac_address,
            "ip": self.ip_address,
            "prefix_len": self.ip_prefix_len,
            "vni": self.vni,
        }


class BGPEVPNFabricAnalyzer:
    AFI_L2VPN = 25
    SAFI_EVPN = 70

    ROUTE_TYPES = {
        1: "ETHERNET_AUTO_DISCOVERY",
        2: "MAC_IP_ADVERTISEMENT",
        3: "INCLUSIVE_MULTICAST",
        4: "ETHERNET_SEGMENT",
        5: "IP_PREFIX",
    }

    @staticmethod
    def parse_evpn_nlri(raw_nlri: bytes) -> Optional[BGPEVPNRoute]:
        if len(raw_nlri) < 12:
            return None

        route_type = raw_nlri[0]
        length = raw_nlri[1]

        # Parse 8-byte Route Distinguisher (Type 0: 2-byte ASN: 4-byte ID)
        rd_type = struct.unpack(">H", raw_nlri[2:4])[0]
        if rd_type == 0:
            asn, val = struct.unpack(">HI", raw_nlri[4:10])
            rd_str = f"{asn}:{val}"
        else:
            ip_raw = raw_nlri[4:8]
            val = struct.unpack(">H", raw_nlri[8:10])[0]
            rd_str = f"{socket.inet_ntoa(ip_raw)}:{val}"

        # Route Type 2: MAC/IP Advertisement (RFC 7432 Section 7.2)
        if route_type == 2 and len(raw_nlri) >= 33:
            esi_bytes = raw_nlri[10:20]
            esi_str = ":".join(f"{b:02x}" for b in esi_bytes)
            eth_tag = struct.unpack(">I", raw_nlri[20:24])[0]
            mac_len = raw_nlri[24]
            mac_bytes = raw_nlri[25:31]
            mac_str = ":".join(f"{b:02x}" for b in mac_bytes)
            ip_len = raw_nlri[31]
            ip_str = None
            offset = 32
            if ip_len == 32 and len(raw_nlri) >= offset + 4:
                ip_str = socket.inet_ntoa(raw_nlri[offset:offset + 4])
                offset += 4
            elif ip_len == 128 and len(raw_nlri) >= offset + 16:
                ip_str = socket.inet_ntop(socket.AF_INET6, raw_nlri[offset:offset + 16])
                offset += 16

            # Label / VNI (3 bytes: 24 bits)
            vni = 0
            if len(raw_nlri) >= offset + 3:
                vni_raw = struct.unpack(">I", b"\x00" + raw_nlri[offset:offset + 3])[0]
                vni = vni_raw >> 4

            return BGPEVPNRoute(
                route_type=2,
                route_distinguisher=rd_str,
                esi=esi_str,
                eth_tag=eth_tag,
                mac_address=mac_str,
                ip_address=ip_str,
                ip_prefix_len=ip_len,
                vni=vni,
            )

        # Route Type 5: IP Prefix Route (RFC 9136)
        elif route_type == 5 and len(raw_nlri) >= 28:
            esi_str = ":".join(f"{b:02x}" for b in raw_nlri[10:20])
            eth_tag = struct.unpack(">I", raw_nlri[20:24])[0]
            ip_len = raw_nlri[24]
            ip_str = None
            offset = 25
            if ip_len <= 32 and len(raw_nlri) >= offset + 4:
                ip_str = socket.inet_ntoa(raw_nlri[offset:offset + 4])
                offset += 4

            vni = 0
            if len(raw_nlri) >= offset + 3:
                vni_raw = struct.unpack(">I", b"\x00" + raw_nlri[offset:offset + 3])[0]
                vni = vni_raw >> 4

            return BGPEVPNRoute(
                route_type=5,
                route_distinguisher=rd_str,
                esi=esi_str,
                eth_tag=eth_tag,
                ip_address=ip_str,
                ip_prefix_len=ip_len,
                vni=vni,
            )

        return BGPEVPNRoute(route_type=route_type, route_distinguisher=rd_str)
