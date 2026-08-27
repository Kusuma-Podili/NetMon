"""
NetMonitor Syslog Ingestion Daemon
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Listens on UDP/TCP port 514 for RFC 3164 and RFC 5424 syslog messages,
parses facilities and severities, stores structured events in the repository,
and dispatches high-severity alert notifications.
"""

from __future__ import annotations
import socket
import select
import logging
from typing import Optional

from netmonitor.collectors.base_collector import BaseCollector
from netmonitor.storage.repository import StorageRepository
from netmonitor.storage.models import SyslogModel
from netmonitor.protocols.syslog import SyslogParser

logger = logging.getLogger("netmonitor.collectors.syslog")


class SyslogDaemon(BaseCollector):
    def __init__(
        self,
        repo: StorageRepository,
        udp_port: int = 514,
        bind_host: str = "0.0.0.0",
        poll_interval: float = 1.0,
    ):
        super().__init__(name="SyslogDaemon", poll_interval=poll_interval)
        self.repo = repo
        self.udp_port = udp_port
        self.bind_host = bind_host
        self._sock: Optional[socket.socket] = None

    def start(self) -> None:
        try:
            self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self._sock.bind((self.bind_host, self.udp_port))
            self._sock.setblocking(False)
            logger.info(f"SyslogDaemon listening on {self.bind_host}:{self.udp_port}/udp")
        except OSError as e:
            logger.warning(f"Could not bind Syslog UDP port {self.udp_port}: {e}")
            self._sock = None
        super().start()

    def stop(self) -> None:
        super().stop()
        if self._sock:
            try:
                self._sock.close()
            except Exception:
                pass
            self._sock = None

    def ingest_message(self, raw_bytes: bytes, sender_ip: str = "127.0.0.1") -> None:
        parsed = SyslogParser.parse(raw_bytes, sender_ip=sender_ip)
        msg_model = SyslogModel(
            facility=parsed.facility,
            facility_name=parsed.facility_name,
            severity=parsed.severity,
            severity_name=parsed.severity_name,
            hostname=parsed.hostname,
            app_name=parsed.app_name,
            process_id=parsed.process_id,
            message_id=parsed.message_id,
            message=parsed.message,
        )
        self.repo.insert_syslog_message(msg_model)
        self.events_processed += 1

    def collect_cycle(self) -> None:
        if self._sock:
            readable, _, _ = select.select([self._sock], [], [], 0.5)
            if readable:
                try:
                    data, addr = self._sock.recvfrom(65535)
                    self.ingest_message(data, sender_ip=addr[0])
                except (socket.error, BlockingIOError):
                    pass
