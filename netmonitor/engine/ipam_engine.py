"""
NetMonitor IPAM (IP Address Management) & Subnet Engine
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Handles CIDR subnet calculations, Variable Length Subnet Masking (VLSM),
IP range overlap detection, broadcast/network boundaries, and IP address allocation tracking.
"""

from __future__ import annotations
import struct
import socket
from typing import List, Dict, Any, Tuple, Optional
from dataclasses import dataclass


def ip_to_int(ip_str: str) -> int:
    return struct.unpack("!I", socket.inet_aton(ip_str))[0]


def int_to_ip(ip_int: int) -> str:
    return socket.inet_ntoa(struct.pack("!I", ip_int))


@dataclass
class SubnetCalculation:
    cidr_string: str
    network_address: str
    broadcast_address: str
    netmask: str
    wildcard_mask: str
    first_usable_ip: str
    last_usable_ip: str
    total_hosts: int
    usable_hosts: int


class SubnetCalculator:
    @staticmethod
    def calculate_ipv4(cidr_str: str) -> SubnetCalculation:
        parts = cidr_str.strip().split("/")
        if len(parts) != 2:
            raise ValueError(f"Invalid CIDR notation: {cidr_str}")

        ip_str = parts[0]
        prefix_len = int(parts[1])
        if prefix_len < 0 or prefix_len > 32:
            raise ValueError(f"Invalid prefix length: {prefix_len}")

        ip_int = ip_to_int(ip_str)
        mask_int = (0xFFFFFFFF << (32 - prefix_len)) & 0xFFFFFFFF if prefix_len > 0 else 0
        wildcard_int = (~mask_int) & 0xFFFFFFFF

        net_int = ip_int & mask_int
        bcast_int = net_int | wildcard_int

        total_hosts = 2 ** (32 - prefix_len)
        if prefix_len == 31:
            usable_hosts = 2
            first_usable = net_int
            last_usable = bcast_int
        elif prefix_len == 32:
            usable_hosts = 1
            first_usable = net_int
            last_usable = net_int
        else:
            usable_hosts = max(0, total_hosts - 2)
            first_usable = net_int + 1
            last_usable = bcast_int - 1

        return SubnetCalculation(
            cidr_string=f"{int_to_ip(net_int)}/{prefix_len}",
            network_address=int_to_ip(net_int),
            broadcast_address=int_to_ip(bcast_int),
            netmask=int_to_ip(mask_int),
            wildcard_mask=int_to_ip(wildcard_int),
            first_usable_ip=int_to_ip(first_usable),
            last_usable_ip=int_to_ip(last_usable),
            total_hosts=total_hosts,
            usable_hosts=usable_hosts,
        )


class IPAMEngine:
    @staticmethod
    def check_overlap(cidr1: str, cidr2: str) -> bool:
        """Returns True if the two CIDR blocks overlap."""
        calc1 = SubnetCalculator.calculate_ipv4(cidr1)
        calc2 = SubnetCalculator.calculate_ipv4(cidr2)

        net1_start = ip_to_int(calc1.network_address)
        net1_end = ip_to_int(calc1.broadcast_address)

        net2_start = ip_to_int(calc2.network_address)
        net2_end = ip_to_int(calc2.broadcast_address)

        return max(net1_start, net2_start) <= min(net1_end, net2_end)

    @staticmethod
    def subdivide_subnet(cidr_str: str, new_prefix: int) -> List[str]:
        """Subdivides a parent subnet into smaller subnets with new_prefix length."""
        calc = SubnetCalculator.calculate_ipv4(cidr_str)
        parent_prefix = int(cidr_str.split("/")[1])
        if new_prefix <= parent_prefix or new_prefix > 32:
            raise ValueError(f"New prefix ({new_prefix}) must be greater than parent prefix ({parent_prefix}) and <= 32")

        step = 2 ** (32 - new_prefix)
        start_int = ip_to_int(calc.network_address)
        end_int = ip_to_int(calc.broadcast_address)

        subnets = []
        curr = start_int
        while curr < end_int:
            subnets.append(f"{int_to_ip(curr)}/{new_prefix}")
            curr += step

        return subnets
