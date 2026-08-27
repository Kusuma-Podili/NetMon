"""
NetMonitor Configuration Module
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Handles hierarchical environment variables, YAML/JSON configuration files,
and default settings for all collector daemons, storage engines, and API servers.
"""

from __future__ import annotations
import os
import json
from dataclasses import dataclass, field, asdict
from typing import Dict, Any, List, Optional
from pathlib import Path


@dataclass
class ServerConfig:
    host: str = "0.0.0.0"
    port: int = 8080
    debug: bool = False
    workers: int = 4
    secret_key: str = "netmonitor-super-secret-production-key-change-me"
    jwt_expiry_seconds: int = 86400
    cors_allowed_origins: List[str] = field(default_factory=lambda: ["*"])
    rate_limit_per_minute: int = 1200


@dataclass
class StorageConfig:
    backend: str = "sqlite"  # "sqlite" | "postgres" | "timescale"
    sqlite_path: str = "netmonitor_data/netmonitor.db"
    database_url: Optional[str] = None
    max_connections: int = 20
    connection_timeout: int = 30
    retention_days_raw_metrics: int = 7
    retention_days_hourly_metrics: int = 90
    retention_days_daily_metrics: int = 365
    retention_days_flows: int = 14
    retention_days_packets: int = 3
    retention_days_syslog: int = 30


@dataclass
class SNMPCollectorConfig:
    enabled: bool = True
    listen_trap_port: int = 161
    poll_interval_seconds: int = 60
    timeout_seconds: float = 2.5
    retries: int = 3
    max_concurrent_polls: int = 100
    default_community_v2c: str = "public"
    snmp_v3_user: str = "netadmin"
    snmp_v3_auth_proto: str = "SHA256"  # MD5, SHA, SHA256, SHA512
    snmp_v3_auth_pass: str = "AuthPassSecret123"
    snmp_v3_priv_proto: str = "AES128"  # DES, AES128, AES256
    snmp_v3_priv_pass: str = "PrivPassSecret123"


@dataclass
class FlowCollectorConfig:
    enabled: bool = True
    netflow_v5_v9_port: int = 2055
    sflow_port: int = 6343
    ipfix_port: int = 4739
    max_buffer_records: int = 50000
    aggregation_window_seconds: int = 10
    top_talkers_limit: int = 50


@dataclass
class PacketCaptureConfig:
    enabled: bool = True
    interfaces: List[str] = field(default_factory=lambda: ["eth0", "any"])
    ring_buffer_size_mb: int = 128
    snaplen: int = 65535
    promiscuous: bool = True
    dpi_enabled: bool = True
    bpf_filter: str = ""


@dataclass
class SyslogConfig:
    enabled: bool = True
    udp_port: int = 514
    tcp_port: int = 1514
    rfc5424_strict: bool = False
    rate_limit_eps: int = 5000


@dataclass
class DiscoveryConfig:
    enabled: bool = True
    lldp_interval_seconds: int = 120
    cdp_interval_seconds: int = 120
    arp_scan_subnets: List[str] = field(default_factory=lambda: ["10.0.0.0/24", "192.168.1.0/24"])
    traceroute_mesh_interval: int = 300


@dataclass
class AnomalyDetectionConfig:
    enabled: bool = True
    z_score_threshold: float = 3.0
    holt_winters_alpha: float = 0.2
    holt_winters_beta: float = 0.1
    holt_winters_gamma: float = 0.3
    storm_packet_rate_threshold: int = 50000
    flap_threshold_count: int = 5
    flap_window_seconds: int = 60


@dataclass
class AlertingConfig:
    enabled: bool = True
    deduplication_window_seconds: int = 300
    auto_resolve_timeout_seconds: int = 900
    webhook_urls: List[str] = field(default_factory=list)
    slack_webhook_url: Optional[str] = None
    email_smtp_host: Optional[str] = None
    email_smtp_port: int = 587
    email_smtp_user: Optional[str] = None
    email_smtp_pass: Optional[str] = None
    email_from_address: str = "alerts@netmonitor.io"
    pagerduty_routing_key: Optional[str] = None


@dataclass
class SimulatorConfig:
    enabled: bool = False
    node_count: int = 15
    target_host: str = "127.0.0.1"
    traffic_profile: str = "enterprise_mix"  # "enterprise_mix", "ddos_attack", "bandwidth_spike"
    generate_netflow: bool = True
    generate_sflow: bool = True
    generate_syslog: bool = True
    generate_snmp: bool = True


@dataclass
class NetMonitorConfig:
    environment: str = "development"
    data_dir: str = "netmonitor_data"
    log_level: str = "INFO"
    server: ServerConfig = field(default_factory=ServerConfig)
    storage: StorageConfig = field(default_factory=StorageConfig)
    snmp: SNMPCollectorConfig = field(default_factory=SNMPCollectorConfig)
    flows: FlowCollectorConfig = field(default_factory=FlowCollectorConfig)
    pcap: PacketCaptureConfig = field(default_factory=PacketCaptureConfig)
    syslog: SyslogConfig = field(default_factory=SyslogConfig)
    discovery: DiscoveryConfig = field(default_factory=DiscoveryConfig)
    anomaly: AnomalyDetectionConfig = field(default_factory=AnomalyDetectionConfig)
    alerting: AlertingConfig = field(default_factory=AlertingConfig)
    simulator: SimulatorConfig = field(default_factory=SimulatorConfig)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    def save_json(self, filepath: str) -> None:
        p = Path(filepath)
        p.parent.mkdir(parents=True, exist_ok=True)
        with open(p, "w", encoding="utf-8") as f:
            json.dump(self.to_dict(), f, indent=2)


def get_default_config() -> NetMonitorConfig:
    cfg = NetMonitorConfig()
    # Override from environment variables if present
    if os.environ.get("NETMONITOR_PORT"):
        cfg.server.port = int(os.environ["NETMONITOR_PORT"])
    if os.environ.get("NETMONITOR_ENV"):
        cfg.environment = os.environ["NETMONITOR_ENV"]
    if os.environ.get("NETMONITOR_DATA_DIR"):
        cfg.data_dir = os.environ["NETMONITOR_DATA_DIR"]
        cfg.storage.sqlite_path = os.path.join(cfg.data_dir, "netmonitor.db")
    if os.environ.get("NETMONITOR_LOG_LEVEL"):
        cfg.log_level = os.environ["NETMONITOR_LOG_LEVEL"]
    return cfg


def load_config(filepath: Optional[str] = None) -> NetMonitorConfig:
    if filepath and os.path.exists(filepath):
        with open(filepath, "r", encoding="utf-8") as f:
            data = json.load(f)
            # Recursively populate nested dataclasses
            cfg = NetMonitorConfig()
            if "server" in data:
                cfg.server = ServerConfig(**data["server"])
            if "storage" in data:
                cfg.storage = StorageConfig(**data["storage"])
            if "snmp" in data:
                cfg.snmp = SNMPCollectorConfig(**data["snmp"])
            if "flows" in data:
                cfg.flows = FlowCollectorConfig(**data["flows"])
            if "pcap" in data:
                cfg.pcap = PacketCaptureConfig(**data["pcap"])
            if "syslog" in data:
                cfg.syslog = SyslogConfig(**data["syslog"])
            if "discovery" in data:
                cfg.discovery = DiscoveryConfig(**data["discovery"])
            if "anomaly" in data:
                cfg.anomaly = AnomalyDetectionConfig(**data["anomaly"])
            if "alerting" in data:
                cfg.alerting = AlertingConfig(**data["alerting"])
            if "simulator" in data:
                cfg.simulator = SimulatorConfig(**data["simulator"])
            if "environment" in data:
                cfg.environment = data["environment"]
            if "data_dir" in data:
                cfg.data_dir = data["data_dir"]
            if "log_level" in data:
                cfg.log_level = data["log_level"]
            return cfg
    return get_default_config()
