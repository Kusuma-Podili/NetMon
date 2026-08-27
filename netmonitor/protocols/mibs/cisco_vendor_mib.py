"""
Cisco Enterprise Vendor MIB Definitions
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Defines Cisco enterprise OIDs:
- CISCO-PROCESS-MIB (1.3.6.1.4.1.9.9.109.1.1.1) - 5sec, 1min, 5min CPU utilization
- CISCO-MEMORY-POOL-MIB (1.3.6.1.4.1.9.9.48.1.1.1) - Used and free memory bytes
- CISCO-ENVMON-MIB (1.3.6.1.4.1.9.9.13.1) - Temperature sensors, fan states, power supplies
- CISCO-STACK-MIB (1.3.6.1.4.1.9.5.1) - Switch chassis and port status
"""

from typing import Dict, Any

CISCO_OIDS: Dict[str, Dict[str, Any]] = {
    # CISCO-PROCESS-MIB cpmCPUTotalTable
    "1.3.6.1.4.1.9.9.109.1.1.1.1.3": {"name": "cpmCPUTotal5secRev", "syntax": "Gauge32", "access": "read-only", "desc": "CPU utilization in past 5 seconds (0-100%)"},
    "1.3.6.1.4.1.9.9.109.1.1.1.1.4": {"name": "cpmCPUTotal1minRev", "syntax": "Gauge32", "access": "read-only", "desc": "CPU utilization in past 1 minute (0-100%)"},
    "1.3.6.1.4.1.9.9.109.1.1.1.1.5": {"name": "cpmCPUTotal5minRev", "syntax": "Gauge32", "access": "read-only", "desc": "CPU utilization in past 5 minutes (0-100%)"},
    "1.3.6.1.4.1.9.9.109.1.1.1.1.7": {"name": "cpmCPUMonInterval", "syntax": "INTEGER", "access": "read-only", "desc": "CPU sampling interval in seconds"},

    # CISCO-MEMORY-POOL-MIB ciscoMemoryPoolTable
    "1.3.6.1.4.1.9.9.48.1.1.1.2": {"name": "ciscoMemoryPoolName", "syntax": "DisplayString", "access": "read-only", "desc": "Memory pool label e.g. Processor, I/O"},
    "1.3.6.1.4.1.9.9.48.1.1.1.5": {"name": "ciscoMemoryPoolUsed", "syntax": "Gauge32", "access": "read-only", "desc": "Memory currently in use in bytes"},
    "1.3.6.1.4.1.9.9.48.1.1.1.6": {"name": "ciscoMemoryPoolFree", "syntax": "Gauge32", "access": "read-only", "desc": "Memory free and available in bytes"},
    "1.3.6.1.4.1.9.9.48.1.1.1.7": {"name": "ciscoMemoryPoolLargestFree", "syntax": "Gauge32", "access": "read-only", "desc": "Largest contiguous free block"},

    # CISCO-ENVMON-MIB (Hardware Environment Monitoring)
    "1.3.6.1.4.1.9.9.13.1.3.1.2": {"name": "ciscoEnvMonTemperatureStatusDescr", "syntax": "DisplayString", "access": "read-only", "desc": "Temperature sensor location e.g. CPU Core 0"},
    "1.3.6.1.4.1.9.9.13.1.3.1.3": {"name": "ciscoEnvMonTemperatureStatusValue", "syntax": "Gauge32", "access": "read-only", "desc": "Current temperature reading in Celsius"},
    "1.3.6.1.4.1.9.9.13.1.3.1.6": {"name": "ciscoEnvMonTemperatureState", "syntax": "INTEGER", "access": "read-only", "desc": "1=normal, 2=warning, 3=critical, 4=shutdown"},
    "1.3.6.1.4.1.9.9.13.1.4.1.3": {"name": "ciscoEnvMonFanState", "syntax": "INTEGER", "access": "read-only", "desc": "Fan operational status (1=normal, 2=warning, 3=critical)"},
    "1.3.6.1.4.1.9.9.13.1.5.1.3": {"name": "ciscoEnvMonSupplyState", "syntax": "INTEGER", "access": "read-only", "desc": "Power supply status (1=normal, 2=warning, 3=critical)"},
}
