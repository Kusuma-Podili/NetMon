"""
RFC 2863 IF-MIB Definitions (ifXTable & 64-bit High Capacity Counters)
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Defines modern interface extensions including:
- ifName (1.3.6.1.2.1.31.1.1.1.1)
- ifHCInOctets (64-bit counter)
- ifHCOutOctets (64-bit counter)
- ifHighSpeed (in Mbps)
- ifPromiscuousMode
- ifConnectorPresent
- ifAlias
"""

from typing import Dict, Any

IF_MIB_OIDS: Dict[str, Dict[str, Any]] = {
    # ifXTable Entry Columns (1.3.6.1.2.1.31.1.1.1)
    "1.3.6.1.2.1.31.1.1.1.1": {"name": "ifName", "syntax": "DisplayString", "access": "read-only", "desc": "Interface textual name e.g. Gi0/1 or TenGig0/0/1"},
    "1.3.6.1.2.1.31.1.1.1.2": {"name": "ifInMulticastPkts", "syntax": "Counter32", "access": "read-only", "desc": "Multicast packets received"},
    "1.3.6.1.2.1.31.1.1.1.3": {"name": "ifInBroadcastPkts", "syntax": "Counter32", "access": "read-only", "desc": "Broadcast packets received"},
    "1.3.6.1.2.1.31.1.1.1.4": {"name": "ifOutMulticastPkts", "syntax": "Counter32", "access": "read-only", "desc": "Multicast packets transmitted"},
    "1.3.6.1.2.1.31.1.1.1.5": {"name": "ifOutBroadcastPkts", "syntax": "Counter32", "access": "read-only", "desc": "Broadcast packets transmitted"},
    "1.3.6.1.2.1.31.1.1.1.6": {"name": "ifHCInOctets", "syntax": "Counter64", "access": "read-only", "desc": "High capacity 64-bit octets received"},
    "1.3.6.1.2.1.31.1.1.1.7": {"name": "ifHCInUcastPkts", "syntax": "Counter64", "access": "read-only", "desc": "64-bit unicast packets received"},
    "1.3.6.1.2.1.31.1.1.1.8": {"name": "ifHCInMulticastPkts", "syntax": "Counter64", "access": "read-only", "desc": "64-bit multicast packets received"},
    "1.3.6.1.2.1.31.1.1.1.9": {"name": "ifHCInBroadcastPkts", "syntax": "Counter64", "access": "read-only", "desc": "64-bit broadcast packets received"},
    "1.3.6.1.2.1.31.1.1.1.10": {"name": "ifHCOutOctets", "syntax": "Counter64", "access": "read-only", "desc": "High capacity 64-bit octets transmitted"},
    "1.3.6.1.2.1.31.1.1.1.11": {"name": "ifHCOutUcastPkts", "syntax": "Counter64", "access": "read-only", "desc": "64-bit unicast packets transmitted"},
    "1.3.6.1.2.1.31.1.1.1.12": {"name": "ifHCOutMulticastPkts", "syntax": "Counter64", "access": "read-only", "desc": "64-bit multicast packets transmitted"},
    "1.3.6.1.2.1.31.1.1.1.13": {"name": "ifHCOutBroadcastPkts", "syntax": "Counter64", "access": "read-only", "desc": "64-bit broadcast packets transmitted"},
    "1.3.6.1.2.1.31.1.1.1.14": {"name": "ifLinkUpDownTrapEnable", "syntax": "INTEGER", "access": "read-write", "desc": "1=enabled, 2=disabled"},
    "1.3.6.1.2.1.31.1.1.1.15": {"name": "ifHighSpeed", "syntax": "Gauge32", "access": "read-only", "desc": "Bandwidth in Megabits per second (1000=1Gbps, 10000=10Gbps)"},
    "1.3.6.1.2.1.31.1.1.1.16": {"name": "ifPromiscuousMode", "syntax": "INTEGER", "access": "read-write", "desc": "1=true, 2=false"},
    "1.3.6.1.2.1.31.1.1.1.17": {"name": "ifConnectorPresent", "syntax": "INTEGER", "access": "read-only", "desc": "1=true, 2=false"},
    "1.3.6.1.2.1.31.1.1.1.18": {"name": "ifAlias", "syntax": "DisplayString", "access": "read-write", "desc": "Operator configured interface description / circuit ID"},
    "1.3.6.1.2.1.31.1.1.1.19": {"name": "ifCounterDiscontinuityTime", "syntax": "TimeTicks", "access": "read-only", "desc": "Timestamp of counter reset"},
}
