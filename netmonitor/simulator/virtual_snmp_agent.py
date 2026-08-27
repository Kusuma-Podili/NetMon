"""
NetMonitor Virtual SNMP Agent
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Listens on UDP port 1161 (or 161) and responds to SNMP GetRequests with
dynamically changing MIB-II, IF-MIB, and Cisco enterprise OID values.
"""

from __future__ import annotations
import socket
import select
import logging
import threading
from typing import Dict, Any, Optional

from netmonitor.protocols.snmp_v1_v2c import SNMPMessage, SNMP_PDU_GET_REQUEST, SNMPv1v2cCodec, SNMPVariableBinding
from netmonitor.protocols.asn1 import ASN1Type, OID
from netmonitor.simulator.virtual_device import VirtualDevice

logger = logging.getLogger("netmonitor.simulator.snmp")


class VirtualSNMPAgent:
    def __init__(self, devices: Dict[str, VirtualDevice], port: int = 1161, host: str = "0.0.0.0"):
        self.devices = devices
        self.port = port
        self.host = host
        self._running = False
        self._sock: Optional[socket.socket] = None
        self._thread: Optional[threading.Thread] = None

    def start(self) -> None:
        try:
            self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self._sock.bind((self.host, self.port))
            self._sock.setblocking(False)
            self._running = True
            self._thread = threading.Thread(target=self._loop, name="VirtualSNMPAgent", daemon=True)
            self._thread.start()
            logger.info(f"Virtual SNMP Agent running on {self.host}:{self.port}/udp")
        except OSError as e:
            logger.warning(f"Could not bind Virtual SNMP port {self.port}: {e}")

    def stop(self) -> None:
        self._running = False
        if self._sock:
            self._sock.close()

    def _loop(self) -> None:
        while self._running:
            if not self._sock:
                break
            try:
                readable, _, _ = select.select([self._sock], [], [], 0.5)
                if readable:
                    data, addr = self._sock.recvfrom(65535)
                    self._handle_request(data, addr)
            except Exception as e:
                logger.debug(f"Error in SNMP agent loop: {e}")

    def _handle_request(self, data: bytes, addr: tuple) -> None:
        try:
            req_msg = SNMPMessage.decode(data)
            if req_msg.pdu.pdu_type != SNMP_PDU_GET_REQUEST:
                return

            # Match first virtual device
            vdev = next(iter(self.devices.values())) if self.devices else None
            if not vdev:
                return

            response_vbs = []
            for vb in req_msg.pdu.varbinds:
                oid_str = str(vb.oid)
                # sysUpTime
                if oid_str.startswith(".1.3.6.1.2.1.1.3") or oid_str.startswith("1.3.6.1.2.1.1.3"):
                    response_vbs.append(SNMPVariableBinding(oid=vb.oid, value=int(vdev.device.uptime_seconds * 100), value_type=ASN1Type.TIMETICKS))
                # CPU load
                elif "109.1.1.1.1.5" in oid_str or "25.3.3.1.2" in oid_str:
                    response_vbs.append(SNMPVariableBinding(oid=vb.oid, value=int(vdev.device.cpu_utilization), value_type=ASN1Type.GAUGE32))
                # Memory Used
                elif "48.1.1.1.5" in oid_str:
                    response_vbs.append(SNMPVariableBinding(oid=vb.oid, value=int(vdev.device.memory_utilization * 10_000_000), value_type=ASN1Type.GAUGE32))
                # Memory Free
                elif "48.1.1.1.6" in oid_str:
                    free_pct = max(1.0, 100.0 - vdev.device.memory_utilization)
                    response_vbs.append(SNMPVariableBinding(oid=vb.oid, value=int(free_pct * 10_000_000), value_type=ASN1Type.GAUGE32))
                else:
                    response_vbs.append(SNMPVariableBinding(oid=vb.oid, value="NetMonitor Virtual Appliance", value_type=ASN1Type.OCTET_STRING))

            resp_msg = SNMPv1v2cCodec.create_response(req_msg, response_vbs)
            self._sock.sendto(resp_msg.encode(), addr)
        except Exception as e:
            logger.debug(f"SNMP Agent request handling failed: {e}")
