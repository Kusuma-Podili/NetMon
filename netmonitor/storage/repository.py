"""
NetMonitor Storage Repository
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Encapsulates all SQL CRUD operations, aggregation pipelines, time-series queries,
and transaction boundaries for devices, interfaces, metrics, flows, packets,
topology links, alerts, IPAM blocks, configurations, and syslog events.
"""

from __future__ import annotations
import json
import sqlite3
import logging
from typing import List, Optional, Dict, Any, Tuple
from datetime import datetime, timedelta

from netmonitor.storage.database import DatabaseManager, get_db_manager
from netmonitor.storage.models import (
    DeviceModel,
    InterfaceModel,
    MetricRecord,
    FlowRecordModel,
    PacketRecordModel,
    TopologyLinkModel,
    AlertModel,
    ConfigSnapshotModel,
    IPBlockModel,
    IPAddressModel,
    UserModel,
    AuditLogModel,
    SyslogModel,
)

logger = logging.getLogger("netmonitor.storage.repository")


class StorageRepository:
    def __init__(self, db_manager: Optional[DatabaseManager] = None):
        self.db = db_manager or get_db_manager()

    # ==========================================
    # Device Operations
    # ==========================================
    def add_device(self, device: DeviceModel) -> str:
        with self.db.cursor() as cur:
            cur.execute(
                """
                INSERT INTO devices (
                    id, hostname, ip_address, device_type, vendor, model,
                    os_version, snmp_version, snmp_community, snmp_port,
                    status, uptime_seconds, cpu_utilization, memory_utilization,
                    location, rack_position, layer, last_polled_at, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
                ON CONFLICT(id) DO UPDATE SET
                    hostname=excluded.hostname,
                    ip_address=excluded.ip_address,
                    device_type=excluded.device_type,
                    vendor=excluded.vendor,
                    model=excluded.model,
                    status=excluded.status,
                    uptime_seconds=excluded.uptime_seconds,
                    cpu_utilization=excluded.cpu_utilization,
                    memory_utilization=excluded.memory_utilization,
                    last_polled_at=CURRENT_TIMESTAMP,
                    updated_at=CURRENT_TIMESTAMP;
                """,
                (
                    device.id,
                    device.hostname,
                    device.ip_address,
                    device.device_type,
                    device.vendor,
                    device.model,
                    device.os_version,
                    device.snmp_version,
                    device.snmp_community,
                    device.snmp_port,
                    device.status,
                    device.uptime_seconds,
                    device.cpu_utilization,
                    device.memory_utilization,
                    device.location,
                    device.rack_position,
                    device.layer,
                ),
            )
        return device.id

    def get_device(self, device_id: str) -> Optional[DeviceModel]:
        with self.db.connection() as conn:
            cur = conn.cursor()
            cur.execute("SELECT * FROM devices WHERE id = ?;", (device_id,))
            row = cur.fetchone()
            if not row:
                return None
            return DeviceModel(**dict(row))

    def get_device_by_ip(self, ip_address: str) -> Optional[DeviceModel]:
        with self.db.connection() as conn:
            cur = conn.cursor()
            cur.execute("SELECT * FROM devices WHERE ip_address = ?;", (ip_address,))
            row = cur.fetchone()
            if not row:
                return None
            return DeviceModel(**dict(row))

    def list_devices(self, status: Optional[str] = None, device_type: Optional[str] = None) -> List[DeviceModel]:
        query = "SELECT * FROM devices WHERE 1=1"
        params: List[Any] = []
        if status:
            query += " AND status = ?"
            params.append(status)
        if device_type:
            query += " AND device_type = ?"
            params.append(device_type)
        query += " ORDER BY hostname ASC;"

        with self.db.connection() as conn:
            cur = conn.cursor()
            cur.execute(query, tuple(params))
            return [DeviceModel(**dict(row)) for row in cur.fetchall()]

    def delete_device(self, device_id: str) -> bool:
        with self.db.cursor() as cur:
            cur.execute("DELETE FROM devices WHERE id = ?;", (device_id,))
            return cur.rowcount > 0

    def update_device_metrics(self, device_id: str, cpu: float, memory: float, status: str = "UP", uptime: int = 0) -> None:
        with self.db.cursor() as cur:
            cur.execute(
                """
                UPDATE devices SET
                    cpu_utilization = ?,
                    memory_utilization = ?,
                    status = ?,
                    uptime_seconds = ?,
                    last_polled_at = CURRENT_TIMESTAMP,
                    updated_at = CURRENT_TIMESTAMP
                WHERE id = ?;
                """,
                (cpu, memory, status, uptime, device_id),
            )

    # ==========================================
    # Interface Operations
    # ==========================================
    def upsert_interface(self, iface: InterfaceModel) -> str:
        with self.db.cursor() as cur:
            cur.execute(
                """
                INSERT INTO interfaces (
                    id, device_id, if_index, if_name, if_alias, if_type,
                    if_speed, if_mac, if_ip_address, if_subnet_mask,
                    admin_status, oper_status, in_octets, out_octets,
                    in_packets, out_packets, in_errors, out_errors,
                    in_discards, out_discards, utilization_in_pct, utilization_out_pct, last_updated
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
                ON CONFLICT(device_id, if_index) DO UPDATE SET
                    if_name=excluded.if_name,
                    if_alias=excluded.if_alias,
                    if_speed=excluded.if_speed,
                    if_mac=excluded.if_mac,
                    if_ip_address=excluded.if_ip_address,
                    admin_status=excluded.admin_status,
                    oper_status=excluded.oper_status,
                    in_octets=excluded.in_octets,
                    out_octets=excluded.out_octets,
                    in_packets=excluded.in_packets,
                    out_packets=excluded.out_packets,
                    in_errors=excluded.in_errors,
                    out_errors=excluded.out_errors,
                    utilization_in_pct=excluded.utilization_in_pct,
                    utilization_out_pct=excluded.utilization_out_pct,
                    last_updated=CURRENT_TIMESTAMP;
                """,
                (
                    iface.id,
                    iface.device_id,
                    iface.if_index,
                    iface.if_name,
                    iface.if_alias,
                    iface.if_type,
                    iface.if_speed,
                    iface.if_mac,
                    iface.if_ip_address,
                    iface.if_subnet_mask,
                    iface.admin_status,
                    iface.oper_status,
                    iface.in_octets,
                    iface.out_octets,
                    iface.in_packets,
                    iface.out_packets,
                    iface.in_errors,
                    iface.out_errors,
                    iface.in_discards,
                    iface.out_discards,
                    iface.utilization_in_pct,
                    iface.utilization_out_pct,
                ),
            )
        return iface.id

    def get_interfaces_for_device(self, device_id: str) -> List[InterfaceModel]:
        with self.db.connection() as conn:
            cur = conn.cursor()
            cur.execute("SELECT * FROM interfaces WHERE device_id = ? ORDER BY if_index ASC;", (device_id,))
            return [InterfaceModel(**dict(row)) for row in cur.fetchall()]

    # ==========================================
    # Time-Series Metric Operations
    # ==========================================
    def insert_metric(self, record: MetricRecord) -> int:
        tags_str = json.dumps(record.tags) if isinstance(record.tags, dict) else str(record.tags)
        with self.db.cursor() as cur:
            cur.execute(
                """
                INSERT INTO metrics (entity_type, entity_id, metric_name, metric_value, unit, tags, timestamp)
                VALUES (?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP);
                """,
                (record.entity_type, record.entity_id, record.metric_name, record.metric_value, record.unit, tags_str),
            )
            return cur.lastrowid

    def insert_metrics_batch(self, records: List[MetricRecord]) -> None:
        if not records:
            return
        payload = [
            (
                r.entity_type,
                r.entity_id,
                r.metric_name,
                r.metric_value,
                r.unit,
                json.dumps(r.tags) if isinstance(r.tags, dict) else "{}",
            )
            for r in records
        ]
        with self.db.cursor() as cur:
            cur.executemany(
                """
                INSERT INTO metrics (entity_type, entity_id, metric_name, metric_value, unit, tags, timestamp)
                VALUES (?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP);
                """,
                payload,
            )

    def query_metrics(
        self,
        entity_id: str,
        metric_name: str,
        limit: int = 100,
        minutes: int = 60,
    ) -> List[Dict[str, Any]]:
        with self.db.connection() as conn:
            cur = conn.cursor()
            cur.execute(
                """
                SELECT id, entity_type, entity_id, metric_name, metric_value, unit, tags, timestamp
                FROM metrics
                WHERE entity_id = ? AND metric_name = ?
                ORDER BY timestamp DESC
                LIMIT ?;
                """,
                (entity_id, metric_name, limit),
            )
            rows = cur.fetchall()
            return [dict(r) for r in reversed(rows)]

    # ==========================================
    # Flow Records Operations
    # ==========================================
    def insert_flow_records_batch(self, flows: List[FlowRecordModel]) -> None:
        if not flows:
            return
        payload = [
            (
                f.flow_type,
                f.exporter_ip,
                f.src_ip,
                f.dst_ip,
                f.src_port,
                f.dst_port,
                f.protocol,
                f.protocol_name,
                f.tcp_flags,
                f.tos,
                f.bytes,
                f.packets,
                f.duration_ms,
                f.src_as,
                f.dst_as,
                f.input_interface,
                f.output_interface,
            )
            for f in flows
        ]
        with self.db.cursor() as cur:
            cur.executemany(
                """
                INSERT INTO flow_records (
                    flow_type, exporter_ip, src_ip, dst_ip, src_port, dst_port,
                    protocol, protocol_name, tcp_flags, tos, bytes, packets,
                    duration_ms, src_as, dst_as, input_interface, output_interface, timestamp
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP);
                """,
                payload,
            )

    def get_top_talkers(self, limit: int = 10) -> List[Dict[str, Any]]:
        with self.db.connection() as conn:
            cur = conn.cursor()
            cur.execute(
                """
                SELECT src_ip, dst_ip, protocol_name, dst_port,
                       SUM(bytes) as total_bytes,
                       SUM(packets) as total_packets,
                       COUNT(*) as flow_count
                FROM flow_records
                GROUP BY src_ip, dst_ip, protocol_name, dst_port
                ORDER BY total_bytes DESC
                LIMIT ?;
                """,
                (limit,),
            )
            return [dict(r) for r in cur.fetchall()]

    def get_protocol_distribution(self) -> List[Dict[str, Any]]:
        with self.db.connection() as conn:
            cur = conn.cursor()
            cur.execute(
                """
                SELECT protocol_name,
                       SUM(bytes) as total_bytes,
                       SUM(packets) as total_packets,
                       COUNT(*) as flow_count
                FROM flow_records
                GROUP BY protocol_name
                ORDER BY total_bytes DESC;
                """
            )
            return [dict(r) for r in cur.fetchall()]

    def query_recent_flows(self, limit: int = 50) -> List[FlowRecordModel]:
        with self.db.connection() as conn:
            cur = conn.cursor()
            cur.execute(
                """
                SELECT * FROM flow_records
                ORDER BY id DESC
                LIMIT ?;
                """,
                (limit,),
            )
            return [FlowRecordModel(**dict(r)) for r in cur.fetchall()]

    # ==========================================
    # Packet Captures & DPI Operations
    # ==========================================
    def insert_packet_record(self, packet: PacketRecordModel) -> int:
        with self.db.cursor() as cur:
            cur.execute(
                """
                INSERT INTO packet_captures (
                    frame_number, timestamp, captured_len, original_len,
                    src_mac, dst_mac, vlan_id, eth_type, src_ip, dst_ip,
                    ip_version, l4_proto, src_port, dst_port, tcp_flags,
                    tcp_seq, tcp_ack, l7_proto, l7_summary, raw_hex, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP);
                """,
                (
                    packet.frame_number,
                    packet.timestamp,
                    packet.captured_len,
                    packet.original_len,
                    packet.src_mac,
                    packet.dst_mac,
                    packet.vlan_id,
                    packet.eth_type,
                    packet.src_ip,
                    packet.dst_ip,
                    packet.ip_version,
                    packet.l4_proto,
                    packet.src_port,
                    packet.dst_port,
                    packet.tcp_flags,
                    packet.tcp_seq,
                    packet.tcp_ack,
                    packet.l7_proto,
                    packet.l7_summary,
                    packet.raw_hex,
                ),
            )
            return cur.lastrowid

    def list_packets(self, limit: int = 100, proto_filter: Optional[str] = None) -> List[PacketRecordModel]:
        query = "SELECT * FROM packet_captures WHERE 1=1"
        params: List[Any] = []
        if proto_filter:
            query += " AND (l7_proto = ? OR l4_proto = ?)"
            params.extend([proto_filter, proto_filter])
        query += " ORDER BY id DESC LIMIT ?;"
        params.append(limit)

        with self.db.connection() as conn:
            cur = conn.cursor()
            cur.execute(query, tuple(params))
            return [PacketRecordModel(**dict(r)) for r in cur.fetchall()]

    # ==========================================
    # Topology Link Operations
    # ==========================================
    def upsert_topology_link(self, link: TopologyLinkModel) -> str:
        with self.db.cursor() as cur:
            cur.execute(
                """
                INSERT INTO topology_links (
                    id, source_device_id, source_interface, target_device_id, target_interface,
                    link_type, speed_bps, status, latency_ms, packet_loss_pct, utilization_pct,
                    discovery_protocol, last_seen
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
                ON CONFLICT(id) DO UPDATE SET
                    status=excluded.status,
                    latency_ms=excluded.latency_ms,
                    packet_loss_pct=excluded.packet_loss_pct,
                    utilization_pct=excluded.utilization_pct,
                    last_seen=CURRENT_TIMESTAMP;
                """,
                (
                    link.id,
                    link.source_device_id,
                    link.source_interface,
                    link.target_device_id,
                    link.target_interface,
                    link.link_type,
                    link.speed_bps,
                    link.status,
                    link.latency_ms,
                    link.packet_loss_pct,
                    link.utilization_pct,
                    link.discovery_protocol,
                ),
            )
        return link.id

    def list_topology_links(self) -> List[TopologyLinkModel]:
        with self.db.connection() as conn:
            cur = conn.cursor()
            cur.execute("SELECT * FROM topology_links;")
            return [TopologyLinkModel(**dict(r)) for r in cur.fetchall()]

    # ==========================================
    # Alert & Rule Operations
    # ==========================================
    def create_alert(self, alert: AlertModel) -> str:
        with self.db.cursor() as cur:
            cur.execute(
                """
                INSERT INTO alerts (
                    id, rule_id, entity_type, entity_id, severity, title,
                    description, metric_name, current_value, threshold_value,
                    status, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
                ON CONFLICT(id) DO UPDATE SET
                    current_value=excluded.current_value,
                    updated_at=CURRENT_TIMESTAMP;
                """,
                (
                    alert.id,
                    alert.rule_id,
                    alert.entity_type,
                    alert.entity_id,
                    alert.severity,
                    alert.title,
                    alert.description,
                    alert.metric_name,
                    alert.current_value,
                    alert.threshold_value,
                    alert.status,
                ),
            )
        return alert.id

    def list_alerts(self, status: Optional[str] = None, severity: Optional[str] = None, limit: int = 100) -> List[AlertModel]:
        query = "SELECT * FROM alerts WHERE 1=1"
        params: List[Any] = []
        if status:
            query += " AND status = ?"
            params.append(status)
        if severity:
            query += " AND severity = ?"
            params.append(severity)
        query += " ORDER BY created_at DESC LIMIT ?;"
        params.append(limit)

        with self.db.connection() as conn:
            cur = conn.cursor()
            cur.execute(query, tuple(params))
            return [AlertModel(**dict(r)) for r in cur.fetchall()]

    def acknowledge_alert(self, alert_id: str, user: str) -> bool:
        with self.db.cursor() as cur:
            cur.execute(
                """
                UPDATE alerts SET
                    status = 'ACKNOWLEDGED',
                    acknowledged_by = ?,
                    acknowledged_at = CURRENT_TIMESTAMP,
                    updated_at = CURRENT_TIMESTAMP
                WHERE id = ?;
                """,
                (user, alert_id),
            )
            return cur.rowcount > 0

    def resolve_alert(self, alert_id: str) -> bool:
        with self.db.cursor() as cur:
            cur.execute(
                """
                UPDATE alerts SET
                    status = 'RESOLVED',
                    resolved_at = CURRENT_TIMESTAMP,
                    updated_at = CURRENT_TIMESTAMP
                WHERE id = ?;
                """,
                (alert_id,),
            )
            return cur.rowcount > 0

    # ==========================================
    # IPAM Operations
    # ==========================================
    def add_ip_block(self, block: IPBlockModel) -> str:
        with self.db.cursor() as cur:
            cur.execute(
                """
                INSERT OR REPLACE INTO ip_blocks (
                    id, network_address, cidr, ip_version, name, vlan_id, vrf,
                    status, parent_block_id, total_addresses, allocated_addresses, description, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP);
                """,
                (
                    block.id,
                    block.network_address,
                    block.cidr,
                    block.ip_version,
                    block.name,
                    block.vlan_id,
                    block.vrf,
                    block.status,
                    block.parent_block_id,
                    block.total_addresses,
                    block.allocated_addresses,
                    block.description,
                ),
            )
        return block.id

    def list_ip_blocks(self) -> List[IPBlockModel]:
        with self.db.connection() as conn:
            cur = conn.cursor()
            cur.execute("SELECT * FROM ip_blocks ORDER BY network_address ASC;")
            return [IPBlockModel(**dict(r)) for r in cur.fetchall()]

    def add_ip_address(self, addr: IPAddressModel) -> str:
        with self.db.cursor() as cur:
            cur.execute(
                """
                INSERT INTO ip_addresses (
                    id, block_id, ip_address, mac_address, hostname,
                    device_id, interface_id, status, assigned_to, last_seen, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
                ON CONFLICT(ip_address) DO UPDATE SET
                    mac_address=excluded.mac_address,
                    hostname=excluded.hostname,
                    status=excluded.status,
                    assigned_to=excluded.assigned_to,
                    last_seen=CURRENT_TIMESTAMP;
                """,
                (
                    addr.id,
                    addr.block_id,
                    addr.ip_address,
                    addr.mac_address,
                    addr.hostname,
                    addr.device_id,
                    addr.interface_id,
                    addr.status,
                    addr.assigned_to,
                ),
            )
        return addr.id

    def list_ip_addresses(self, block_id: Optional[str] = None) -> List[IPAddressModel]:
        query = "SELECT * FROM ip_addresses WHERE 1=1"
        params: List[Any] = []
        if block_id:
            query += " AND block_id = ?"
            params.append(block_id)
        query += " ORDER BY ip_address ASC;"

        with self.db.connection() as conn:
            cur = conn.cursor()
            cur.execute(query, tuple(params))
            return [IPAddressModel(**dict(r)) for r in cur.fetchall()]

    # ==========================================
    # Configuration Snapshots
    # ==========================================
    def add_config_snapshot(self, snapshot: ConfigSnapshotModel) -> str:
        violations_str = json.dumps(snapshot.violations) if isinstance(snapshot.violations, list) else "[]"
        with self.db.cursor() as cur:
            cur.execute(
                """
                INSERT INTO config_snapshots (
                    id, device_id, config_type, content, content_hash,
                    compliance_score, violations, author, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP);
                """,
                (
                    snapshot.id,
                    snapshot.device_id,
                    snapshot.config_type,
                    snapshot.content,
                    snapshot.content_hash,
                    snapshot.compliance_score,
                    violations_str,
                    snapshot.author,
                ),
            )
        return snapshot.id

    def get_latest_configs_for_device(self, device_id: str, limit: int = 5) -> List[ConfigSnapshotModel]:
        with self.db.connection() as conn:
            cur = conn.cursor()
            cur.execute(
                """
                SELECT * FROM config_snapshots
                WHERE device_id = ?
                ORDER BY created_at DESC
                LIMIT ?;
                """,
                (device_id, limit),
            )
            return [ConfigSnapshotModel(**dict(r)) for r in cur.fetchall()]

    # ==========================================
    # Syslog Ingestion & Query
    # ==========================================
    def insert_syslog_message(self, msg: SyslogModel) -> int:
        with self.db.cursor() as cur:
            cur.execute(
                """
                INSERT INTO syslog_messages (
                    facility, facility_name, severity, severity_name,
                    hostname, app_name, process_id, message_id, message, timestamp
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP);
                """,
                (
                    msg.facility,
                    msg.facility_name,
                    msg.severity,
                    msg.severity_name,
                    msg.hostname,
                    msg.app_name,
                    msg.process_id,
                    msg.message_id,
                    msg.message,
                ),
            )
            return cur.lastrowid

    def list_syslog_messages(self, limit: int = 100, severity: Optional[int] = None) -> List[SyslogModel]:
        query = "SELECT * FROM syslog_messages WHERE 1=1"
        params: List[Any] = []
        if severity is not None:
            query += " AND severity <= ?"
            params.append(severity)
        query += " ORDER BY id DESC LIMIT ?;"
        params.append(limit)

        with self.db.connection() as conn:
            cur = conn.cursor()
            cur.execute(query, tuple(params))
            return [SyslogModel(**dict(r)) for r in cur.fetchall()]
