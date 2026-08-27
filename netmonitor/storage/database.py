"""
NetMonitor Database Manager
~~~~~~~~~~~~~~~~~~~~~~~~~~~

Provides thread-safe connection pooling, SQLite WAL-mode initialization,
table schemas, index creation, and automatic migration for metrics, flows,
devices, topology, alerts, configs, and IPAM.
"""

from __future__ import annotations
import sqlite3
import threading
import os
import logging
from typing import Optional, List, Dict, Any, Generator
from contextlib import contextmanager
from pathlib import Path

logger = logging.getLogger("netmonitor.storage.database")


class DatabaseManager:
    _instance: Optional[DatabaseManager] = None
    _lock = threading.Lock()

    def __init__(self, db_path: str = "netmonitor_data/netmonitor.db"):
        self.db_path = db_path
        self._local = threading.local()
        self._ensure_directory()
        self.init_schema()

    def _ensure_directory(self) -> None:
        p = Path(self.db_path)
        p.parent.mkdir(parents=True, exist_ok=True)

    def _get_connection(self) -> sqlite3.Connection:
        if not hasattr(self._local, "conn") or self._local.conn is None:
            conn = sqlite3.connect(
                self.db_path,
                timeout=30.0,
                check_same_thread=False,
                detect_types=sqlite3.PARSE_DECLTYPES | sqlite3.PARSE_COLNAMES,
            )
            conn.row_factory = sqlite3.Row
            # Enable WAL mode for high concurrency
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA synchronous=NORMAL;")
            conn.execute("PRAGMA foreign_keys=ON;")
            conn.execute("PRAGMA cache_size=-64000;")  # 64MB cache
            self._local.conn = conn
        return self._local.conn

    @contextmanager
    def connection(self) -> Generator[sqlite3.Connection, None, None]:
        conn = self._get_connection()
        try:
            yield conn
        except Exception as e:
            conn.rollback()
            logger.error(f"Database transaction failed: {e}")
            raise

    @contextmanager
    def cursor(self) -> Generator[sqlite3.Cursor, None, None]:
        with self.connection() as conn:
            cur = conn.cursor()
            try:
                yield cur
                conn.commit()
            except Exception:
                conn.rollback()
                raise
            finally:
                cur.close()

    def init_schema(self) -> None:
        """Initialize all enterprise relational tables and indexes."""
        with self.cursor() as cur:
            # Devices Table
            cur.execute("""
            CREATE TABLE IF NOT EXISTS devices (
                id TEXT PRIMARY KEY,
                hostname TEXT NOT NULL UNIQUE,
                ip_address TEXT NOT NULL,
                device_type TEXT NOT NULL, -- router, core_switch, dist_switch, access_switch, firewall, server
                vendor TEXT DEFAULT 'Generic',
                model TEXT DEFAULT 'Virtual Appliance',
                os_version TEXT DEFAULT '1.0.0',
                snmp_version TEXT DEFAULT 'v2c',
                snmp_community TEXT DEFAULT 'public',
                snmp_port INTEGER DEFAULT 161,
                status TEXT DEFAULT 'UP', -- UP, DOWN, DEGRADED, UNKNOWN
                uptime_seconds INTEGER DEFAULT 0,
                cpu_utilization REAL DEFAULT 0.0,
                memory_utilization REAL DEFAULT 0.0,
                location TEXT DEFAULT 'Datacenter A',
                rack_position TEXT DEFAULT 'Rack-01-U10',
                layer INTEGER DEFAULT 2, -- 1: Access, 2: Dist, 3: Core, 4: Edge
                last_polled_at TIMESTAMP,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
            """)

            # Interfaces Table
            cur.execute("""
            CREATE TABLE IF NOT EXISTS interfaces (
                id TEXT PRIMARY KEY,
                device_id TEXT NOT NULL,
                if_index INTEGER NOT NULL,
                if_name TEXT NOT NULL,
                if_alias TEXT DEFAULT '',
                if_type TEXT DEFAULT 'ethernetCsmacd',
                if_speed INTEGER DEFAULT 1000000000, -- in bps (1 Gbps)
                if_mac TEXT DEFAULT '00:00:00:00:00:00',
                if_ip_address TEXT DEFAULT '',
                if_subnet_mask TEXT DEFAULT '',
                admin_status TEXT DEFAULT 'UP', -- UP, DOWN
                oper_status TEXT DEFAULT 'UP', -- UP, DOWN, DORMANT
                in_octets INTEGER DEFAULT 0,
                out_octets INTEGER DEFAULT 0,
                in_packets INTEGER DEFAULT 0,
                out_packets INTEGER DEFAULT 0,
                in_errors INTEGER DEFAULT 0,
                out_errors INTEGER DEFAULT 0,
                in_discards INTEGER DEFAULT 0,
                out_discards INTEGER DEFAULT 0,
                utilization_in_pct REAL DEFAULT 0.0,
                utilization_out_pct REAL DEFAULT 0.0,
                last_updated TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY(device_id) REFERENCES devices(id) ON DELETE CASCADE,
                UNIQUE(device_id, if_index)
            );
            """)

            # Metrics Time-Series Table
            cur.execute("""
            CREATE TABLE IF NOT EXISTS metrics (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                entity_type TEXT NOT NULL, -- device, interface, probe, link
                entity_id TEXT NOT NULL,
                metric_name TEXT NOT NULL, -- cpu, memory, rtt, jitter, packet_loss, bps_in, bps_out, pps_in, pps_out, errors
                metric_value REAL NOT NULL,
                unit TEXT DEFAULT '',
                tags TEXT DEFAULT '{}', -- JSON string tags
                timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
            """)

            # Flow Records Table (NetFlow v5/v9, sFlow, IPFIX)
            cur.execute("""
            CREATE TABLE IF NOT EXISTS flow_records (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                flow_type TEXT NOT NULL, -- netflow_v5, netflow_v9, sflow_v5, ipfix
                exporter_ip TEXT NOT NULL,
                src_ip TEXT NOT NULL,
                dst_ip TEXT NOT NULL,
                src_port INTEGER NOT NULL,
                dst_port INTEGER NOT NULL,
                protocol INTEGER NOT NULL, -- 6=TCP, 17=UDP, 1=ICMP, etc.
                protocol_name TEXT DEFAULT 'UNKNOWN',
                tcp_flags INTEGER DEFAULT 0,
                tos INTEGER DEFAULT 0,
                bytes INTEGER NOT NULL,
                packets INTEGER NOT NULL,
                duration_ms INTEGER DEFAULT 0,
                src_as INTEGER DEFAULT 0,
                dst_as INTEGER DEFAULT 0,
                input_interface INTEGER DEFAULT 0,
                output_interface INTEGER DEFAULT 0,
                timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
            """)

            # Packet Dissection / DPI Captures Table
            cur.execute("""
            CREATE TABLE IF NOT EXISTS packet_captures (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                frame_number INTEGER NOT NULL,
                timestamp REAL NOT NULL,
                captured_len INTEGER NOT NULL,
                original_len INTEGER NOT NULL,
                src_mac TEXT,
                dst_mac TEXT,
                vlan_id INTEGER,
                eth_type TEXT,
                src_ip TEXT,
                dst_ip TEXT,
                ip_version INTEGER,
                l4_proto TEXT,
                src_port INTEGER,
                dst_port INTEGER,
                tcp_flags TEXT,
                tcp_seq INTEGER,
                tcp_ack INTEGER,
                l7_proto TEXT, -- DNS, HTTP, TLS, DHCP, BGP, SNMP
                l7_summary TEXT,
                raw_hex TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
            """)

            # Topology Links Table
            cur.execute("""
            CREATE TABLE IF NOT EXISTS topology_links (
                id TEXT PRIMARY KEY,
                source_device_id TEXT NOT NULL,
                source_interface TEXT NOT NULL,
                target_device_id TEXT NOT NULL,
                target_interface TEXT NOT NULL,
                link_type TEXT DEFAULT 'ethernet', -- ethernet, fiber, wireless, virtual
                speed_bps INTEGER DEFAULT 1000000000,
                status TEXT DEFAULT 'UP', -- UP, DOWN, DEGRADED
                latency_ms REAL DEFAULT 0.5,
                packet_loss_pct REAL DEFAULT 0.0,
                utilization_pct REAL DEFAULT 0.0,
                discovery_protocol TEXT DEFAULT 'LLDP', -- LLDP, CDP, MANUAL, ARP
                last_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY(source_device_id) REFERENCES devices(id) ON DELETE CASCADE,
                FOREIGN KEY(target_device_id) REFERENCES devices(id) ON DELETE CASCADE
            );
            """)

            # Alerts & Incidents
            cur.execute("""
            CREATE TABLE IF NOT EXISTS alerts (
                id TEXT PRIMARY KEY,
                rule_id TEXT NOT NULL,
                entity_type TEXT NOT NULL,
                entity_id TEXT NOT NULL,
                severity TEXT NOT NULL, -- CRITICAL, MAJOR, MINOR, WARNING, INFO
                title TEXT NOT NULL,
                description TEXT NOT NULL,
                metric_name TEXT,
                current_value REAL,
                threshold_value REAL,
                status TEXT DEFAULT 'ACTIVE', -- ACTIVE, ACKNOWLEDGED, RESOLVED, SUPPRESSED
                acknowledged_by TEXT,
                acknowledged_at TIMESTAMP,
                resolved_at TIMESTAMP,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
            """)

            cur.execute("""
            CREATE TABLE IF NOT EXISTS alert_rules (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                description TEXT DEFAULT '',
                entity_type TEXT NOT NULL,
                metric_name TEXT NOT NULL,
                operator TEXT NOT NULL, -- >, <, >=, <=, ==, !=, anomaly
                threshold REAL NOT NULL,
                severity TEXT NOT NULL,
                duration_seconds INTEGER DEFAULT 60,
                enabled INTEGER DEFAULT 1,
                channels TEXT DEFAULT '["web", "email"]', -- JSON list
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
            """)

            # Configuration Drift & Snapshots
            cur.execute("""
            CREATE TABLE IF NOT EXISTS config_snapshots (
                id TEXT PRIMARY KEY,
                device_id TEXT NOT NULL,
                config_type TEXT DEFAULT 'running-config', -- running-config, startup-config
                content TEXT NOT NULL,
                content_hash TEXT NOT NULL,
                compliance_score REAL DEFAULT 100.0,
                violations TEXT DEFAULT '[]', -- JSON array of violations
                author TEXT DEFAULT 'Automated Backup',
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY(device_id) REFERENCES devices(id) ON DELETE CASCADE
            );
            """)

            # IPAM Subnets & IP Blocks
            cur.execute("""
            CREATE TABLE IF NOT EXISTS ip_blocks (
                id TEXT PRIMARY KEY,
                network_address TEXT NOT NULL,
                cidr INTEGER NOT NULL,
                ip_version INTEGER DEFAULT 4,
                name TEXT NOT NULL,
                vlan_id INTEGER,
                vrf TEXT DEFAULT 'default',
                status TEXT DEFAULT 'ACTIVE',
                parent_block_id TEXT,
                total_addresses INTEGER NOT NULL,
                allocated_addresses INTEGER DEFAULT 0,
                description TEXT DEFAULT '',
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
            """)

            cur.execute("""
            CREATE TABLE IF NOT EXISTS ip_addresses (
                id TEXT PRIMARY KEY,
                block_id TEXT NOT NULL,
                ip_address TEXT NOT NULL UNIQUE,
                mac_address TEXT,
                hostname TEXT,
                device_id TEXT,
                interface_id TEXT,
                status TEXT DEFAULT 'RESERVED', -- FREE, RESERVED, ASSIGNED, STATIC, DHCP
                assigned_to TEXT DEFAULT '',
                last_seen TIMESTAMP,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY(block_id) REFERENCES ip_blocks(id) ON DELETE CASCADE
            );
            """)

            # Users & RBAC
            cur.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id TEXT PRIMARY KEY,
                username TEXT NOT NULL UNIQUE,
                email TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                role TEXT DEFAULT 'operator', -- admin, operator, readonly
                is_active INTEGER DEFAULT 1,
                api_key TEXT UNIQUE,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                last_login TIMESTAMP
            );
            """)

            # Audit Logs
            cur.execute("""
            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id TEXT,
                username TEXT NOT NULL,
                action TEXT NOT NULL,
                resource_type TEXT NOT NULL,
                resource_id TEXT,
                details TEXT,
                ip_address TEXT,
                timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
            """)

            # Syslog Messages Table
            cur.execute("""
            CREATE TABLE IF NOT EXISTS syslog_messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                facility INTEGER NOT NULL,
                facility_name TEXT NOT NULL,
                severity INTEGER NOT NULL,
                severity_name TEXT NOT NULL,
                timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                hostname TEXT NOT NULL,
                app_name TEXT DEFAULT '',
                process_id TEXT DEFAULT '',
                message_id TEXT DEFAULT '',
                message TEXT NOT NULL
            );
            """)

            # Create Performance Indexes
            indexes = [
                "CREATE INDEX IF NOT EXISTS idx_metrics_entity ON metrics(entity_type, entity_id, timestamp);",
                "CREATE INDEX IF NOT EXISTS idx_metrics_name_time ON metrics(metric_name, timestamp);",
                "CREATE INDEX IF NOT EXISTS idx_flows_timestamp ON flow_records(timestamp);",
                "CREATE INDEX IF NOT EXISTS idx_flows_src_dst ON flow_records(src_ip, dst_ip);",
                "CREATE INDEX IF NOT EXISTS idx_flows_proto ON flow_records(protocol);",
                "CREATE INDEX IF NOT EXISTS idx_packet_time ON packet_captures(timestamp);",
                "CREATE INDEX IF NOT EXISTS idx_packet_l7 ON packet_captures(l7_proto);",
                "CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status, severity);",
                "CREATE INDEX IF NOT EXISTS idx_alerts_entity ON alerts(entity_type, entity_id);",
                "CREATE INDEX IF NOT EXISTS idx_ipam_addr ON ip_addresses(ip_address);",
                "CREATE INDEX IF NOT EXISTS idx_ipam_block ON ip_addresses(block_id);",
                "CREATE INDEX IF NOT EXISTS idx_syslog_host_time ON syslog_messages(hostname, timestamp);",
                "CREATE INDEX IF NOT EXISTS idx_syslog_severity ON syslog_messages(severity);",
                "CREATE INDEX IF NOT EXISTS idx_topo_links_dev ON topology_links(source_device_id, target_device_id);",
            ]
            for idx in indexes:
                cur.execute(idx)

        logger.info(f"Database schema initialized successfully at {self.db_path}")


def get_db_manager(db_path: Optional[str] = None) -> DatabaseManager:
    if db_path is None:
        db_path = os.environ.get("NETMONITOR_DB_PATH", "netmonitor_data/netmonitor.db")
    with DatabaseManager._lock:
        if DatabaseManager._instance is None or DatabaseManager._instance.db_path != db_path:
            DatabaseManager._instance = DatabaseManager(db_path)
        return DatabaseManager._instance
