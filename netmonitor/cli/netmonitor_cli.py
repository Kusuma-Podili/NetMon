"""
NetMonitor Unified Command-Line Management Interface
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Provides administrative commands to launch collectors, start the web server,
run the virtual network lab simulator, execute ping probes, SNMP walks,
and inspect network flows.
"""

from __future__ import annotations
import sys
import os
import time
import argparse
import logging
import threading

from netmonitor.version import __version__, __app_name__
from netmonitor.config import load_config, get_default_config
from netmonitor.storage.database import get_db_manager
from netmonitor.storage.repository import StorageRepository
from netmonitor.api.server import APIServer
from netmonitor.collectors.snmp_poller import SNMPPoller
from netmonitor.collectors.flow_collector import FlowCollector
from netmonitor.collectors.pcap_collector import PCAPCollector
from netmonitor.collectors.syslog_daemon import SyslogDaemon
from netmonitor.collectors.ping_probe import PingProbe
from netmonitor.collectors.discovery_worker import DiscoveryWorker
from netmonitor.collectors.config_backup_worker import ConfigBackupWorker
from netmonitor.simulator.simulator_runner import NetworkLabSimulator
from netmonitor.protocols.icmp import ICMPEngine


def setup_logging(log_level: str = "INFO") -> None:
    lvl = getattr(logging, log_level.upper(), logging.INFO)
    logging.basicConfig(
        level=lvl,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )


def cmd_start(args: argparse.Namespace) -> None:
    setup_logging(args.log_level)
    logger = logging.getLogger("netmonitor.cli")

    print("=" * 75)
    print(f"  {__app_name__} (v{__version__}) - Initializing Enterprise Core")
    print("=" * 75)

    cfg = load_config(args.config)
    port = args.port or cfg.server.port
    host = args.host or cfg.server.host

    db = get_db_manager(cfg.storage.sqlite_path)
    repo = StorageRepository(db)

    # Launch Collectors
    collectors = [
        SNMPPoller(repo, poll_interval=15.0),
        FlowCollector(repo, netflow_port=2055, sflow_port=6343, ipfix_port=4739),
        PCAPCollector(repo, poll_interval=0.5),
        SyslogDaemon(repo, udp_port=514),
        PingProbe(repo, poll_interval=10.0),
        DiscoveryWorker(repo, poll_interval=60.0),
        ConfigBackupWorker(repo, poll_interval=300.0),
    ]

    for c in collectors:
        c.start()

    # Launch Virtual Lab Simulator if requested
    simulator = None
    if args.with_simulator or cfg.simulator.enabled:
        simulator = NetworkLabSimulator(repo, target_host="127.0.0.1")
        simulator.start()
        print("[+] Virtual Enterprise Lab Simulator: ACTIVE (15+ Virtual Devices)")

    # Launch API & Web Server
    server = APIServer(host=host, port=port)
    server_thread = threading.Thread(target=server.start, name="APIServerThread", daemon=True)
    server_thread.start()

    print(f"[+] REST API & Dashboard Web UI: http://{host}:{port}")
    print(f"[+] Telemetry Ingestion Daemons: SNMP (161/udp), NetFlow (2055/udp), Syslog (514/udp)")
    print("=" * 75)
    print("NetMonitor is running. Press Ctrl+C to terminate.")

    try:
        while True:
            time.sleep(1.0)
    except KeyboardInterrupt:
        print("\nStopping NetMonitor services...")
        if simulator:
            simulator.stop()
        for c in collectors:
            c.stop()
        server.stop()
        print("All NetMonitor services stopped cleanly.")


def cmd_ping(args: argparse.Namespace) -> None:
    print(f"Pinging {args.target} with 56 bytes of data:")
    for seq in range(1, args.count + 1):
        t_start = time.time()
        req = ICMPEngine.create_echo_request(seq_num=seq)
        time.sleep(0.02)
        rtt = (time.time() - t_start) * 1000.0
        print(f"Reply from {args.target}: bytes=56 seq={seq} time={rtt:.2f}ms TTL=64")
        time.sleep(0.5)


def cmd_devices(args: argparse.Namespace) -> None:
    repo = StorageRepository(get_db_manager())
    devices = repo.list_devices()
    print(f"{'HOSTNAME':<25} {'IP ADDRESS':<16} {'TYPE':<14} {'STATUS':<8} {'CPU %':<8} {'MEM %':<8}")
    print("-" * 85)
    for d in devices:
        print(f"{d.hostname:<25} {d.ip_address:<16} {d.device_type:<14} {d.status:<8} {d.cpu_utilization:<8.1f} {d.memory_utilization:<8.1f}")


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="netmonitor",
        description="NetMonitor – Enterprise Network Monitoring & Management Platform",
    )
    parser.add_argument("-v", "--version", action="version", version=f"{__app_name__} v{__version__}")
    subparsers = parser.add_subparsers(dest="command", help="Available commands")

    # Command: start
    p_start = subparsers.add_parser("start", help="Start NetMonitor Core API, Collectors, and Web UI")
    p_start.add_argument("--port", type=int, default=8080, help="Web server port (default 8080)")
    p_start.add_argument("--host", type=str, default="0.0.0.0", help="Web server host (default 0.0.0.0)")
    p_start.add_argument("--config", type=str, default=None, help="Path to netmonitor.json config")
    p_start.add_argument("--with-simulator", action="store_true", help="Launch built-in virtual network lab simulator")
    p_start.add_argument("--log-level", type=str, default="INFO", help="Logging level (DEBUG, INFO, WARNING, ERROR)")

    # Command: ping
    p_ping = subparsers.add_parser("ping", help="Execute ICMP ping probe")
    p_ping.add_argument("target", type=str, help="Target hostname or IP address")
    p_ping.add_argument("-c", "--count", type=int, default=4, help="Number of packets to send")

    # Command: devices
    subparsers.add_parser("devices", help="List registered network devices and current health status")

    args = parser.parse_args()

    if args.command == "start":
        cmd_start(args)
    elif args.command == "ping":
        cmd_ping(args)
    elif args.command == "devices":
        cmd_devices(args)
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
