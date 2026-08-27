"""
Syslog Protocol Parser (RFC 3164 & RFC 5424)
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Implements high-throughput BSD (RFC 3164) and IETF Structured Syslog (RFC 5424)
parsing, facility and severity extraction, structured data decoding, and event classification.
"""

from __future__ import annotations
import re
from typing import Optional, Dict, Any, Tuple
from dataclasses import dataclass
from datetime import datetime

FACILITY_NAMES = {
    0: "kern",
    1: "user",
    2: "mail",
    3: "daemon",
    4: "auth",
    5: "syslog",
    6: "lpr",
    7: "news",
    8: "uucp",
    9: "cron",
    10: "authpriv",
    11: "ftp",
    12: "ntp",
    13: "security",
    14: "console",
    15: "solaris-cron",
    16: "local0",
    17: "local1",
    18: "local2",
    19: "local3",
    20: "local4",
    21: "local5",
    22: "local6",
    23: "local7",
}

SEVERITY_NAMES = {
    0: "emergency",
    1: "alert",
    2: "critical",
    3: "error",
    4: "warning",
    5: "notice",
    6: "informational",
    7: "debug",
}

# RFC 5424 Regex: <PRI>VERSION TIMESTAMP HOSTNAME APP-NAME PROCID MSGID [STRUCTURED-DATA] MSG
RFC5424_PATTERN = re.compile(
    r"^<(?P<pri>\d{1,3})>1\s+"
    r"(?P<timestamp>[^\s]+)\s+"
    r"(?P<hostname>[^\s]+)\s+"
    r"(?P<appname>[^\s]+)\s+"
    r"(?P<procid>[^\s]+)\s+"
    r"(?P<msgid>[^\s]+)\s+"
    r"(?P<structured>(?:\[.+?\]|-))\s*"
    r"(?P<msg>.*)$",
    re.DOTALL,
)

# RFC 3164 Regex: <PRI>TIMESTAMP HOSTNAME TAG: MSG
RFC3164_PATTERN = re.compile(
    r"^<(?P<pri>\d{1,3})>"
    r"(?P<timestamp>[A-Za-z]{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<hostname>[^\s:]+)\s+"
    r"(?:(?P<tag>[^:\s]+):\s*)?"
    r"(?P<msg>.*)$",
    re.DOTALL,
)


@dataclass
class ParsedSyslogMessage:
    facility: int
    facility_name: str
    severity: int
    severity_name: str
    timestamp_str: str
    hostname: str
    app_name: str
    process_id: str
    message_id: str
    structured_data: str
    message: str
    raw_payload: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "facility": self.facility,
            "facility_name": self.facility_name,
            "severity": self.severity,
            "severity_name": self.severity_name,
            "timestamp": self.timestamp_str,
            "hostname": self.hostname,
            "app_name": self.app_name,
            "process_id": self.process_id,
            "message_id": self.message_id,
            "structured_data": self.structured_data,
            "message": self.message,
        }


class SyslogParser:
    """Parses incoming RFC 3164 and RFC 5424 syslog packets."""

    @staticmethod
    def parse_pri(pri_val: int) -> Tuple[int, int, str, str]:
        facility = pri_val >> 3
        severity = pri_val & 0x07
        fac_name = FACILITY_NAMES.get(facility, f"facility-{facility}")
        sev_name = SEVERITY_NAMES.get(severity, f"severity-{severity}")
        return facility, severity, fac_name, sev_name

    @classmethod
    def parse(cls, raw_data: bytes, sender_ip: str = "127.0.0.1") -> ParsedSyslogMessage:
        raw_text = raw_data.decode("utf-8", errors="replace").strip()

        # Try RFC 5424 match
        m5424 = RFC5424_PATTERN.match(raw_text)
        if m5424:
            pri = int(m5424.group("pri"))
            fac, sev, fac_name, sev_name = cls.parse_pri(pri)
            return ParsedSyslogMessage(
                facility=fac,
                facility_name=fac_name,
                severity=sev,
                severity_name=sev_name,
                timestamp_str=m5424.group("timestamp"),
                hostname=m5424.group("hostname"),
                app_name=m5424.group("appname") if m5424.group("appname") != "-" else "",
                process_id=m5424.group("procid") if m5424.group("procid") != "-" else "",
                message_id=m5424.group("msgid") if m5424.group("msgid") != "-" else "",
                structured_data=m5424.group("structured") if m5424.group("structured") != "-" else "",
                message=m5424.group("msg"),
                raw_payload=raw_text,
            )

        # Try RFC 3164 match
        m3164 = RFC3164_PATTERN.match(raw_text)
        if m3164:
            pri = int(m3164.group("pri"))
            fac, sev, fac_name, sev_name = cls.parse_pri(pri)
            return ParsedSyslogMessage(
                facility=fac,
                facility_name=fac_name,
                severity=sev,
                severity_name=sev_name,
                timestamp_str=m3164.group("timestamp"),
                hostname=m3164.group("hostname"),
                app_name=m3164.group("tag") or "",
                process_id="",
                message_id="",
                structured_data="",
                message=m3164.group("msg"),
                raw_payload=raw_text,
            )

        # Fallback for plain messages without header
        return ParsedSyslogMessage(
            facility=1,
            facility_name="user",
            severity=6,
            severity_name="informational",
            timestamp_str=datetime.utcnow().isoformat(),
            hostname=sender_ip,
            app_name="generic",
            process_id="",
            message_id="",
            structured_data="",
            message=raw_text,
            raw_payload=raw_text,
        )

    @classmethod
    def format_rfc5424(
        cls,
        facility: int,
        severity: int,
        hostname: str,
        app_name: str,
        message: str,
        proc_id: str = "1",
        msg_id: str = "ID01",
    ) -> str:
        pri = (facility << 3) | (severity & 0x07)
        timestamp = datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%S.000Z")
        return f"<{pri}>1 {timestamp} {hostname} {app_name} {proc_id} {msg_id} - {message}"
