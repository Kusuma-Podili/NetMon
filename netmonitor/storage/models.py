"""
NetMonitor Domain Models
~~~~~~~~~~~~~~~~~~~~~~~~

Defines clean dataclass structures representing network entities, telemetry events,
packet dissections, topology graphs, and IPAM records with serialization helpers.
"""

from __future__ import annotations
import json
import uuid
from dataclasses import dataclass, field, asdict
from datetime import datetime
from typing import Dict, Any, List, Optional


def generate_uuid() -> str:
    return str(uuid.uuid4())


@dataclass
class DeviceModel:
    id: str = field(default_factory=generate_uuid)
    hostname: str = ""
    ip_address: str = "127.0.0.1"
    device_type: str = "router"  # router, core_switch, dist_switch, access_switch, firewall, server
    vendor: str = "Cisco"
    model: str = "Catalyst 9300"
    os_version: str = "17.3.3"
    snmp_version: str = "v2c"
    snmp_community: str = "public"
    snmp_port: int = 161
    status: str = "UP"  # UP, DOWN, DEGRADED, UNKNOWN
    uptime_seconds: int = 0
    cpu_utilization: float = 0.0
    memory_utilization: float = 0.0
    location: str = "Datacenter 1"
    rack_position: str = "Rack-01-U12"
    layer: int = 2
    last_polled_at: Optional[str] = None
    created_at: Optional[str] = None
    updated_at: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class InterfaceModel:
    id: str = field(default_factory=generate_uuid)
    device_id: str = ""
    if_index: int = 1
    if_name: str = "GigabitEthernet0/1"
    if_alias: str = "Uplink to Core"
    if_type: str = "ethernetCsmacd"
    if_speed: int = 1000000000  # 1 Gbps
    if_mac: str = "00:50:56:00:00:01"
    if_ip_address: str = "10.0.0.1"
    if_subnet_mask: str = "255.255.255.0"
    admin_status: str = "UP"
    oper_status: str = "UP"
    in_octets: int = 0
    out_octets: int = 0
    in_packets: int = 0
    out_packets: int = 0
    in_errors: int = 0
    out_errors: int = 0
    in_discards: int = 0
    out_discards: int = 0
    utilization_in_pct: float = 0.0
    utilization_out_pct: float = 0.0
    last_updated: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class MetricRecord:
    id: Optional[int] = None
    entity_type: str = "device"  # device, interface, link, probe
    entity_id: str = ""
    metric_name: str = "cpu"  # cpu, memory, rtt, jitter, packet_loss, bps_in, bps_out, pps_in, pps_out
    metric_value: float = 0.0
    unit: str = "%"
    tags: Dict[str, Any] = field(default_factory=dict)
    timestamp: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        if isinstance(d.get("tags"), str):
            try:
                d["tags"] = json.loads(d["tags"])
            except Exception:
                pass
        return d


@dataclass
class FlowRecordModel:
    id: Optional[int] = None
    flow_type: str = "netflow_v9"  # netflow_v5, netflow_v9, sflow_v5, ipfix
    exporter_ip: str = "10.0.0.1"
    src_ip: str = "192.168.1.100"
    dst_ip: str = "172.16.0.50"
    src_port: int = 54321
    dst_port: int = 443
    protocol: int = 6  # 6=TCP, 17=UDP, 1=ICMP
    protocol_name: str = "TCP"
    tcp_flags: int = 24  # ACK, PSH
    tos: int = 0
    bytes: int = 1500
    packets: int = 10
    duration_ms: int = 120
    src_as: int = 65001
    dst_as: int = 15169
    input_interface: int = 1
    output_interface: int = 2
    timestamp: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class PacketRecordModel:
    id: Optional[int] = None
    frame_number: int = 1
    timestamp: float = 0.0
    captured_len: int = 128
    original_len: int = 128
    src_mac: str = "00:11:22:33:44:55"
    dst_mac: str = "AA:BB:CC:DD:EE:FF"
    vlan_id: Optional[int] = None
    eth_type: str = "IPv4"
    src_ip: str = "10.1.1.5"
    dst_ip: str = "8.8.8.8"
    ip_version: int = 4
    l4_proto: str = "UDP"
    src_port: int = 53530
    dst_port: int = 53
    tcp_flags: str = ""
    tcp_seq: Optional[int] = None
    tcp_ack: Optional[int] = None
    l7_proto: str = "DNS"
    l7_summary: str = "Standard query 0x1234 A netmonitor.io"
    raw_hex: str = ""
    created_at: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class TopologyLinkModel:
    id: str = field(default_factory=generate_uuid)
    source_device_id: str = ""
    source_interface: str = "GigabitEthernet0/1"
    target_device_id: str = ""
    target_interface: str = "GigabitEthernet0/1"
    link_type: str = "ethernet"  # ethernet, fiber, wireless, virtual
    speed_bps: int = 1000000000
    status: str = "UP"  # UP, DOWN, DEGRADED
    latency_ms: float = 0.5
    packet_loss_pct: float = 0.0
    utilization_pct: float = 0.0
    discovery_protocol: str = "LLDP"
    last_seen: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class AlertModel:
    id: str = field(default_factory=generate_uuid)
    rule_id: str = "rule-001"
    entity_type: str = "device"
    entity_id: str = ""
    severity: str = "CRITICAL"  # CRITICAL, MAJOR, MINOR, WARNING, INFO
    title: str = "High CPU Utilization"
    description: str = "Device CPU exceeded 90% threshold for 5 minutes"
    metric_name: Optional[str] = "cpu"
    current_value: Optional[float] = 94.5
    threshold_value: Optional[float] = 90.0
    status: str = "ACTIVE"  # ACTIVE, ACKNOWLEDGED, RESOLVED, SUPPRESSED
    acknowledged_by: Optional[str] = None
    acknowledged_at: Optional[str] = None
    resolved_at: Optional[str] = None
    created_at: Optional[str] = None
    updated_at: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class IncidentModel:
    id: str = field(default_factory=generate_uuid)
    title: str = ""
    summary: str = ""
    severity: str = "MAJOR"
    status: str = "OPEN"  # OPEN, INVESTIGATING, MITIGATED, RESOLVED
    impacted_devices: List[str] = field(default_factory=list)
    impacted_services: List[str] = field(default_factory=list)
    assigned_to: Optional[str] = None
    created_at: Optional[str] = None
    resolved_at: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class ConfigSnapshotModel:
    id: str = field(default_factory=generate_uuid)
    device_id: str = ""
    config_type: str = "running-config"
    content: str = ""
    content_hash: str = ""
    compliance_score: float = 100.0
    violations: List[Dict[str, Any]] = field(default_factory=list)
    author: str = "Automated Backup"
    created_at: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        if isinstance(d.get("violations"), str):
            try:
                d["violations"] = json.loads(d["violations"])
            except Exception:
                pass
        return d


@dataclass
class IPBlockModel:
    id: str = field(default_factory=generate_uuid)
    network_address: str = "10.0.0.0"
    cidr: int = 24
    ip_version: int = 4
    name: str = "Corporate LAN Subnet"
    vlan_id: Optional[int] = 100
    vrf: str = "default"
    status: str = "ACTIVE"
    parent_block_id: Optional[str] = None
    total_addresses: int = 256
    allocated_addresses: int = 45
    description: str = "Workstations & Office Printers"
    created_at: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class IPAddressModel:
    id: str = field(default_factory=generate_uuid)
    block_id: str = ""
    ip_address: str = "10.0.0.15"
    mac_address: Optional[str] = "00:50:56:9a:1b:2c"
    hostname: Optional[str] = "prt-fl01-c10.corp.local"
    device_id: Optional[str] = None
    interface_id: Optional[str] = None
    status: str = "STATIC"  # FREE, RESERVED, ASSIGNED, STATIC, DHCP
    assigned_to: str = "Finance Printer"
    last_seen: Optional[str] = None
    created_at: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class UserModel:
    id: str = field(default_factory=generate_uuid)
    username: str = "admin"
    email: str = "admin@netmonitor.io"
    password_hash: str = ""
    role: str = "admin"  # admin, operator, readonly
    is_active: bool = True
    api_key: Optional[str] = None
    created_at: Optional[str] = None
    last_login: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d.pop("password_hash", None)
        return d


@dataclass
class AuditLogModel:
    id: Optional[int] = None
    user_id: Optional[str] = None
    username: str = "admin"
    action: str = "DEVICE_UPDATE"
    resource_type: str = "device"
    resource_id: Optional[str] = None
    details: str = "{}"
    ip_address: Optional[str] = "127.0.0.1"
    timestamp: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class SyslogModel:
    id: Optional[int] = None
    facility: int = 1
    facility_name: str = "user"
    severity: int = 6
    severity_name: str = "info"
    timestamp: Optional[str] = None
    hostname: str = "router-core-01"
    app_name: str = "OSPF"
    process_id: str = "1234"
    message_id: str = "NBR_STATE_CHG"
    message: str = "Neighbor 10.0.0.2 on GigabitEthernet0/1 changed state to FULL"

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)
