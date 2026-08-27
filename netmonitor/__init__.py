"""
NetMonitor – Enterprise Network Monitoring and Management Platform
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

A distributed, high-performance network monitoring, telemetry ingestion,
topology mapping, flow analysis, IPAM, and packet inspection platform.

:copyright: (c) 2026 by NetMonitor Core Team.
:license: Proprietary (Closed Source). All Rights Reserved.
"""

from netmonitor.version import __version__, __version_info__, __author__
from netmonitor.config import NetMonitorConfig, load_config, get_default_config

__all__ = [
    "__version__",
    "__version_info__",
    "__author__",
    "NetMonitorConfig",
    "load_config",
    "get_default_config",
]
