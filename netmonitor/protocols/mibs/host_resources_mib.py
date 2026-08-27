"""
RFC 2790 HOST-RESOURCES-MIB Definitions
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Defines CPU, Memory, Disk Storage, and Process metrics for host servers and appliances.
"""

from typing import Dict, Any

HOST_RESOURCES_OIDS: Dict[str, Dict[str, Any]] = {
    # hrSystem (1.3.6.1.2.1.25.1)
    "1.3.6.1.2.1.25.1.1.0": {"name": "hrSystemUptime", "syntax": "TimeTicks", "access": "read-only", "desc": "Host operating system uptime"},
    "1.3.6.1.2.1.25.1.2.0": {"name": "hrSystemDate", "syntax": "DateAndTime", "access": "read-write", "desc": "Host local system date and clock"},
    "1.3.6.1.2.1.25.1.5.0": {"name": "hrSystemNumUsers", "syntax": "Gauge32", "access": "read-only", "desc": "Number of currently active logged in sessions"},
    "1.3.6.1.2.1.25.1.6.0": {"name": "hrSystemProcesses", "syntax": "Gauge32", "access": "read-only", "desc": "Number of running processes in task table"},
    "1.3.6.1.2.1.25.1.7.0": {"name": "hrSystemMaxProcesses", "syntax": "INTEGER", "access": "read-only", "desc": "Maximum PID capacity of kernel"},

    # hrStorageTable (1.3.6.1.2.1.25.2.3.1)
    "1.3.6.1.2.1.25.2.3.1.1": {"name": "hrStorageIndex", "syntax": "INTEGER", "access": "read-only", "desc": "Storage volume unique index"},
    "1.3.6.1.2.1.25.2.3.1.2": {"name": "hrStorageType", "syntax": "OBJECT IDENTIFIER", "access": "read-only", "desc": "RAM, Flash, HardDisk, VirtualMemory"},
    "1.3.6.1.2.1.25.2.3.1.3": {"name": "hrStorageDescr", "syntax": "DisplayString", "access": "read-only", "desc": "Storage label e.g. Physical Memory, /boot, /var"},
    "1.3.6.1.2.1.25.2.3.1.4": {"name": "hrStorageAllocationUnits", "syntax": "INTEGER", "access": "read-only", "desc": "Block allocation size in bytes (e.g. 4096)"},
    "1.3.6.1.2.1.25.2.3.1.5": {"name": "hrStorageSize", "syntax": "INTEGER", "access": "read-write", "desc": "Total storage capacity in allocation units"},
    "1.3.6.1.2.1.25.2.3.1.6": {"name": "hrStorageUsed", "syntax": "INTEGER", "access": "read-only", "desc": "Current allocated storage in units"},

    # hrProcessorTable (1.3.6.1.2.1.25.3.3.1)
    "1.3.6.1.2.1.25.3.3.1.1": {"name": "hrProcessorFrwID", "syntax": "OBJECT IDENTIFIER", "access": "read-only", "desc": "Firmware ID of CPU core"},
    "1.3.6.1.2.1.25.3.3.1.2": {"name": "hrProcessorLoad", "syntax": "INTEGER", "access": "read-only", "desc": "Average processor load percentage over last minute (0-100%)"},
}
