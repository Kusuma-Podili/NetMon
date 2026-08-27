"""
API Route Handlers: Device Inventory & CMDB
"""

from __future__ import annotations
import json
from typing import Dict, Any, Tuple
from netmonitor.storage.repository import StorageRepository
from netmonitor.storage.models import DeviceModel, InterfaceModel


class DeviceRoutes:
    @staticmethod
    def handle_list_devices(repo: StorageRepository, query_params: Dict[str, str]) -> Tuple[int, Dict[str, Any]]:
        status = query_params.get("status")
        device_type = query_params.get("device_type")
        devices = repo.list_devices(status=status, device_type=device_type)
        return 200, {
            "success": True,
            "total": len(devices),
            "data": [d.to_dict() for d in devices],
        }

    @staticmethod
    def handle_get_device(repo: StorageRepository, device_id: str) -> Tuple[int, Dict[str, Any]]:
        dev = repo.get_device(device_id)
        if not dev:
            return 404, {"success": False, "error": f"Device {device_id} not found"}
        interfaces = repo.get_interfaces_for_device(device_id)
        res = dev.to_dict()
        res["interfaces"] = [i.to_dict() for i in interfaces]
        return 200, {"success": True, "data": res}

    @staticmethod
    def handle_create_device(repo: StorageRepository, payload: Dict[str, Any]) -> Tuple[int, Dict[str, Any]]:
        if not payload.get("hostname") or not payload.get("ip_address"):
            return 400, {"success": False, "error": "Hostname and IP address are required"}

        dev = DeviceModel(
            hostname=payload.get("hostname", ""),
            ip_address=payload.get("ip_address", "127.0.0.1"),
            device_type=payload.get("device_type", "router"),
            vendor=payload.get("vendor", "Cisco"),
            model=payload.get("model", "Catalyst 9300"),
            os_version=payload.get("os_version", "17.3.3"),
            snmp_version=payload.get("snmp_version", "v2c"),
            snmp_community=payload.get("snmp_community", "public"),
            snmp_port=int(payload.get("snmp_port", 161)),
            location=payload.get("location", "Datacenter 1"),
            layer=int(payload.get("layer", 2)),
        )
        dev_id = repo.add_device(dev)
        return 201, {"success": True, "device_id": dev_id, "data": dev.to_dict()}

    @staticmethod
    def handle_delete_device(repo: StorageRepository, device_id: str) -> Tuple[int, Dict[str, Any]]:
        ok = repo.delete_device(device_id)
        if not ok:
            return 404, {"success": False, "error": f"Device {device_id} not found"}
        return 200, {"success": True, "message": f"Device {device_id} deleted successfully"}
