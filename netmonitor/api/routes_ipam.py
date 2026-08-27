"""
API Route Handlers: IPAM Subnets & IP Address Management
"""

from __future__ import annotations
from typing import Dict, Any, Tuple
from netmonitor.storage.repository import StorageRepository
from netmonitor.storage.models import IPBlockModel, IPAddressModel
from netmonitor.engine.ipam_engine import SubnetCalculator, IPAMEngine


class IPAMRoutes:
    @staticmethod
    def handle_list_blocks(repo: StorageRepository) -> Tuple[int, Dict[str, Any]]:
        blocks = repo.list_ip_blocks()
        addresses = repo.list_ip_addresses()
        return 200, {
            "success": True,
            "total_blocks": len(blocks),
            "total_addresses": len(addresses),
            "data": {
                "blocks": [b.to_dict() for b in blocks],
                "addresses": [a.to_dict() for a in addresses],
            },
        }

    @staticmethod
    def handle_create_block(repo: StorageRepository, payload: Dict[str, Any]) -> Tuple[int, Dict[str, Any]]:
        cidr_str = payload.get("cidr_string")
        name = payload.get("name", "New Subnet")
        if not cidr_str or "/" not in cidr_str:
            return 400, {"success": False, "error": "Valid cidr_string (e.g. 10.0.0.0/24) required"}

        try:
            calc = SubnetCalculator.calculate_ipv4(cidr_str)
        except Exception as e:
            return 400, {"success": False, "error": str(e)}

        prefix = int(cidr_str.split("/")[1])
        block = IPBlockModel(
            network_address=calc.network_address,
            cidr=prefix,
            name=name,
            vlan_id=payload.get("vlan_id"),
            total_addresses=calc.total_hosts,
            description=payload.get("description", ""),
        )
        block_id = repo.add_ip_block(block)
        return 201, {"success": True, "block_id": block_id, "data": block.to_dict(), "calculation": calc.__dict__}

    @staticmethod
    def handle_calculate_subnet(query_params: Dict[str, str]) -> Tuple[int, Dict[str, Any]]:
        cidr_str = query_params.get("cidr", "192.168.1.0/24")
        try:
            calc = SubnetCalculator.calculate_ipv4(cidr_str)
            return 200, {"success": True, "data": calc.__dict__}
        except Exception as e:
            return 400, {"success": False, "error": str(e)}
