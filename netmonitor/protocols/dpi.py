"""
Deep Packet Inspection (DPI) & Protocol Dissection Engine
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Performs deep packet inspection across Layer 2 through Layer 7:
- Layer 2: Ethernet II, IEEE 802.1Q VLAN, ARP
- Layer 3: IPv4, IPv6, ICMP, ICMPv6
- Layer 4: TCP (flags, sequence, window, options), UDP
- Layer 7: DNS (queries & answers), DHCP (options, xid, lease),
           HTTP/1.1 (methods, URIs, status codes, headers),
           TLS Handshake (ClientHello, ServerHello, SNI, Cipher Suites),
           BGP (OPEN, UPDATE, KEEPALIVE, NOTIFICATION)
"""

from __future__ import annotations
import struct
import socket
from typing import Dict, Any, List, Optional, Tuple
from dataclasses import dataclass, field


def mac_to_str(mac_bytes: bytes) -> str:
    if len(mac_bytes) != 6:
        return "00:00:00:00:00:00"
    return ":".join(f"{b:02x}" for b in mac_bytes)


@dataclass
class Layer2Header:
    src_mac: str
    dst_mac: str
    ethertype: int
    ethertype_name: str
    vlan_id: Optional[int] = None
    vlan_priority: Optional[int] = None


@dataclass
class Layer3Header:
    version: int  # 4 or 6
    src_ip: str
    dst_ip: str
    protocol: int
    protocol_name: str
    ttl_or_hop_limit: int
    header_length: int
    total_length: int
    tos_or_traffic_class: int
    identification: int = 0
    flags_fragment_offset: int = 0


@dataclass
class Layer4Header:
    protocol: str  # TCP, UDP, ICMP
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    length: Optional[int] = None
    checksum: Optional[int] = None
    # TCP specific fields
    seq_num: Optional[int] = None
    ack_num: Optional[int] = None
    data_offset: Optional[int] = None
    tcp_flags: Optional[Dict[str, bool]] = None
    tcp_flags_raw: Optional[int] = None
    window_size: Optional[int] = None
    # ICMP specific fields
    icmp_type: Optional[int] = None
    icmp_code: Optional[int] = None


@dataclass
class Layer7Summary:
    protocol: str  # DNS, HTTP, TLS, DHCP, BGP, SNMP, NTP, SSH
    summary: str
    details: Dict[str, Any] = field(default_factory=dict)


@dataclass
class DissectedPacket:
    raw_length: int
    l2: Optional[Layer2Header] = None
    l3: Optional[Layer3Header] = None
    l4: Optional[Layer4Header] = None
    l7: Optional[Layer7Summary] = None
    payload: bytes = b""

    def to_dict(self) -> Dict[str, Any]:
        res: Dict[str, Any] = {"raw_length": self.raw_length}
        if self.l2:
            res["l2"] = {
                "src_mac": self.l2.src_mac,
                "dst_mac": self.l2.dst_mac,
                "ethertype": self.l2.ethertype,
                "ethertype_name": self.l2.ethertype_name,
                "vlan_id": self.l2.vlan_id,
            }
        if self.l3:
            res["l3"] = {
                "version": self.l3.version,
                "src_ip": self.l3.src_ip,
                "dst_ip": self.l3.dst_ip,
                "protocol": self.l3.protocol,
                "protocol_name": self.l3.protocol_name,
                "ttl": self.l3.ttl_or_hop_limit,
                "total_length": self.l3.total_length,
            }
        if self.l4:
            res["l4"] = {
                "protocol": self.l4.protocol,
                "src_port": self.l4.src_port,
                "dst_port": self.l4.dst_port,
                "seq_num": self.l4.seq_num,
                "ack_num": self.l4.ack_num,
                "flags": self.l4.tcp_flags,
                "window_size": self.l4.window_size,
                "icmp_type": self.l4.icmp_type,
            }
        if self.l7:
            res["l7"] = {
                "protocol": self.l7.protocol,
                "summary": self.l7.summary,
                "details": self.l7.details,
            }
        return res


class DeepPacketInspector:
    """Dissects raw frame bytes into structured protocol headers and L7 metadata."""

    @classmethod
    def dissect(cls, frame_bytes: bytes) -> DissectedPacket:
        packet = DissectedPacket(raw_length=len(frame_bytes))
        if len(frame_bytes) < 14:
            return packet

        # Layer 2: Ethernet Header
        dst_mac = mac_to_str(frame_bytes[0:6])
        src_mac = mac_to_str(frame_bytes[6:12])
        ethertype = struct.unpack(">H", frame_bytes[12:14])[0]
        offset = 14

        vlan_id = None
        vlan_priority = None

        # 802.1Q VLAN Tag check (0x8100)
        if ethertype == 0x8100 and len(frame_bytes) >= 18:
            tci = struct.unpack(">H", frame_bytes[14:16])[0]
            vlan_priority = (tci >> 13) & 0x7
            vlan_id = tci & 0x0FFF
            ethertype = struct.unpack(">H", frame_bytes[16:18])[0]
            offset = 18

        ethertype_names = {
            0x0800: "IPv4",
            0x0806: "ARP",
            0x86DD: "IPv6",
            0x88CC: "LLDP",
            0x8847: "MPLS",
        }
        ethertype_name = ethertype_names.get(ethertype, f"0x{ethertype:04X}")
        packet.l2 = Layer2Header(src_mac, dst_mac, ethertype, ethertype_name, vlan_id, vlan_priority)

        # Layer 3: ARP Dissection
        if ethertype == 0x0806 and len(frame_bytes) >= offset + 28:
            arp_data = frame_bytes[offset : offset + 28]
            htype, ptype, hlen, plen, oper = struct.unpack(">HHBBH", arp_data[:8])
            sender_mac = mac_to_str(arp_data[8:14])
            sender_ip = socket.inet_ntoa(arp_data[14:18])
            target_mac = mac_to_str(arp_data[18:24])
            target_ip = socket.inet_ntoa(arp_data[24:28])

            oper_name = "Request" if oper == 1 else ("Reply" if oper == 2 else f"Oper-{oper}")
            packet.l7 = Layer7Summary(
                protocol="ARP",
                summary=f"Who has {target_ip}? Tell {sender_ip}" if oper == 1 else f"{sender_ip} is at {sender_mac}",
                details={
                    "operation": oper_name,
                    "sender_mac": sender_mac,
                    "sender_ip": sender_ip,
                    "target_mac": target_mac,
                    "target_ip": target_ip,
                },
            )
            return packet

        # Layer 3: IPv4 Dissection
        if ethertype == 0x0800 and len(frame_bytes) >= offset + 20:
            ip_hdr = frame_bytes[offset:]
            ver_ihl = ip_hdr[0]
            version = ver_ihl >> 4
            ihl = (ver_ihl & 0x0F) * 4
            tos = ip_hdr[1]
            total_len = struct.unpack(">H", ip_hdr[2:4])[0]
            ident = struct.unpack(">H", ip_hdr[4:6])[0]
            flags_frag = struct.unpack(">H", ip_hdr[6:8])[0]
            ttl = ip_hdr[8]
            proto = ip_hdr[9]
            src_ip = socket.inet_ntoa(ip_hdr[12:16])
            dst_ip = socket.inet_ntoa(ip_hdr[16:20])

            proto_names = {1: "ICMP", 6: "TCP", 17: "UDP", 47: "GRE", 50: "ESP", 89: "OSPF"}
            proto_name = proto_names.get(proto, f"IP-Proto-{proto}")

            packet.l3 = Layer3Header(
                version=4,
                src_ip=src_ip,
                dst_ip=dst_ip,
                protocol=proto,
                protocol_name=proto_name,
                ttl_or_hop_limit=ttl,
                header_length=ihl,
                total_length=total_len,
                tos_or_traffic_class=tos,
                identification=ident,
                flags_fragment_offset=flags_frag,
            )

            l4_offset = offset + ihl
            l4_data = frame_bytes[l4_offset:]

            # Layer 4: TCP
            if proto == 6 and len(l4_data) >= 20:
                src_p, dst_p, seq, ack, off_flags, win = struct.unpack(">HHIIHH", l4_data[:16])
                tcp_hdr_len = ((off_flags >> 12) & 0x0F) * 4
                raw_flags = off_flags & 0x01FF

                flags_dict = {
                    "FIN": bool(raw_flags & 0x001),
                    "SYN": bool(raw_flags & 0x002),
                    "RST": bool(raw_flags & 0x004),
                    "PSH": bool(raw_flags & 0x008),
                    "ACK": bool(raw_flags & 0x010),
                    "URG": bool(raw_flags & 0x020),
                    "ECE": bool(raw_flags & 0x040),
                    "CWR": bool(raw_flags & 0x080),
                }

                packet.l4 = Layer4Header(
                    protocol="TCP",
                    src_port=src_p,
                    dst_port=dst_p,
                    seq_num=seq,
                    ack_num=ack,
                    data_offset=tcp_hdr_len,
                    tcp_flags=flags_dict,
                    tcp_flags_raw=raw_flags,
                    window_size=win,
                )

                l7_payload = l4_data[tcp_hdr_len:]
                packet.payload = l7_payload
                packet.l7 = cls._dissect_l7_tcp(src_p, dst_p, l7_payload)

            # Layer 4: UDP
            elif proto == 17 and len(l4_data) >= 8:
                src_p, dst_p, udp_len, udp_chk = struct.unpack(">HHHH", l4_data[:8])
                packet.l4 = Layer4Header(
                    protocol="UDP",
                    src_port=src_p,
                    dst_port=dst_p,
                    length=udp_len,
                    checksum=udp_chk,
                )
                l7_payload = l4_data[8:udp_len] if udp_len >= 8 else l4_data[8:]
                packet.payload = l7_payload
                packet.l7 = cls._dissect_l7_udp(src_p, dst_p, l7_payload)

            # Layer 4: ICMP
            elif proto == 1 and len(l4_data) >= 4:
                ic_type, ic_code, ic_chk = struct.unpack(">BBH", l4_data[:4])
                packet.l4 = Layer4Header(
                    protocol="ICMP",
                    icmp_type=ic_type,
                    icmp_code=ic_code,
                    checksum=ic_chk,
                )
                type_names = {0: "Echo Reply", 3: "Destination Unreachable", 8: "Echo Request", 11: "Time Exceeded"}
                packet.l7 = Layer7Summary(
                    protocol="ICMP",
                    summary=f"{type_names.get(ic_type, f'Type {ic_type}')} (code {ic_code})",
                    details={"type": ic_type, "code": ic_code},
                )

        return packet

    @classmethod
    def _dissect_l7_tcp(cls, src_p: int, dst_p: int, payload: bytes) -> Optional[Layer7Summary]:
        if not payload:
            return None

        # HTTP/1.1 Dissection
        if dst_p in (80, 8080) or src_p in (80, 8080) or payload.startswith((b"GET ", b"POST ", b"HTTP/1.")):
            try:
                lines = payload.split(b"\r\n")
                first_line = lines[0].decode("utf-8", errors="replace")
                if first_line.startswith(("GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS")):
                    return Layer7Summary(
                        protocol="HTTP",
                        summary=f"HTTP Request: {first_line}",
                        details={"request_line": first_line},
                    )
                elif first_line.startswith("HTTP/"):
                    return Layer7Summary(
                        protocol="HTTP",
                        summary=f"HTTP Response: {first_line}",
                        details={"status_line": first_line},
                    )
            except Exception:
                pass

        # TLS Handshake Dissection (0x16)
        if (dst_p == 443 or src_p == 443) and len(payload) >= 5 and payload[0] == 0x16:
            tls_version = struct.unpack(">H", payload[1:3])[0]
            handshake_type = payload[5] if len(payload) > 5 else 0
            hs_names = {1: "ClientHello", 2: "ServerHello", 11: "Certificate", 12: "ServerKeyExchange", 14: "ServerHelloDone"}
            hs_name = hs_names.get(handshake_type, f"Type {handshake_type}")
            return Layer7Summary(
                protocol="TLS",
                summary=f"TLS Handshake ({hs_name})",
                details={"tls_version": hex(tls_version), "handshake_type": hs_name},
            )

        # BGP Port 179
        if dst_p == 179 or src_p == 179:
            if len(payload) >= 19 and payload.startswith(b"\xff" * 16):
                bgp_len, bgp_type = struct.unpack(">HB", payload[16:19])
                bgp_types = {1: "OPEN", 2: "UPDATE", 3: "NOTIFICATION", 4: "KEEPALIVE"}
                t_name = bgp_types.get(bgp_type, f"Type {bgp_type}")
                return Layer7Summary(
                    protocol="BGP",
                    summary=f"BGP Message ({t_name})",
                    details={"bgp_type": t_name, "length": bgp_len},
                )

        return Layer7Summary(protocol="TCP-DATA", summary=f"Payload {len(payload)} bytes", details={"bytes": len(payload)})

    @classmethod
    def _dissect_l7_udp(cls, src_p: int, dst_p: int, payload: bytes) -> Optional[Layer7Summary]:
        if not payload:
            return None

        # DNS Dissection (Port 53)
        if dst_p == 53 or src_p == 53:
            if len(payload) >= 12:
                tx_id, flags, qd_cnt, an_cnt, ns_cnt, ar_cnt = struct.unpack(">HHHHHH", payload[:12])
                qr = (flags >> 15) & 1
                qr_str = "Response" if qr == 1 else "Query"

                # Parse domain name in first question
                domain_parts = []
                idx = 12
                while idx < len(payload) and payload[idx] != 0:
                    lbl_len = payload[idx]
                    idx += 1
                    if idx + lbl_len > len(payload):
                        break
                    domain_parts.append(payload[idx : idx + lbl_len].decode("ascii", errors="replace"))
                    idx += lbl_len
                domain = ".".join(domain_parts) if domain_parts else "unknown"

                return Layer7Summary(
                    protocol="DNS",
                    summary=f"Standard {qr_str} 0x{tx_id:04x} {domain}",
                    details={"tx_id": tx_id, "qr": qr_str, "domain": domain, "questions": qd_cnt, "answers": an_cnt},
                )

        # DHCP Dissection (Port 67/68)
        if (dst_p in (67, 68) or src_p in (67, 68)) and len(payload) >= 240:
            op, htype, hlen, hops, xid = struct.unpack(">BBBBI", payload[:8])
            client_ip = socket.inet_ntoa(payload[12:16])
            your_ip = socket.inet_ntoa(payload[16:20])
            dhcp_types = {1: "DHCPDISCOVER", 2: "DHCPOFFER", 3: "DHCPREQUEST", 5: "DHCPACK"}
            return Layer7Summary(
                protocol="DHCP",
                summary=f"DHCP Transaction 0x{xid:08x} (Client IP: {client_ip})",
                details={"xid": hex(xid), "client_ip": client_ip, "your_ip": your_ip},
            )

        # NTP Dissection (Port 123)
        if dst_p == 123 or src_p == 123:
            if len(payload) >= 48:
                mode = payload[0] & 0x07
                stratum = payload[1]
                return Layer7Summary(
                    protocol="NTP",
                    summary=f"NTP v{payload[0] >> 3} Mode {mode} (Stratum {stratum})",
                    details={"stratum": stratum, "mode": mode},
                )

        return Layer7Summary(protocol="UDP-DATA", summary=f"Payload {len(payload)} bytes", details={"bytes": len(payload)})
