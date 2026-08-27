"""
RFC 4273 BGP4-MIB and RFC 4750 OSPF-MIB Definitions
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Defines routing protocol neighbor state tables:
- bgpPeerTable (1.3.6.1.2.1.15.3.1)
- ospfNbrTable (1.3.6.1.2.1.14.10.1)
"""

from typing import Dict, Any

BGP4_OIDS: Dict[str, Dict[str, Any]] = {
    # bgpPeerTable (1.3.6.1.2.1.15.3.1)
    "1.3.6.1.2.1.15.3.1.1": {"name": "bgpPeerIdentifier", "syntax": "IpAddress", "access": "read-only", "desc": "BGP Router ID of peer"},
    "1.3.6.1.2.1.15.3.1.2": {"name": "bgpPeerState", "syntax": "INTEGER", "access": "read-only", "desc": "1=idle, 2=connect, 3=active, 4=opensent, 5=openconfirm, 6=established"},
    "1.3.6.1.2.1.15.3.1.3": {"name": "bgpPeerAdminStatus", "syntax": "INTEGER", "access": "read-write", "desc": "1=stop, 2=start"},
    "1.3.6.1.2.1.15.3.1.7": {"name": "bgpPeerRemoteAddr", "syntax": "IpAddress", "access": "read-only", "desc": "IPv4 address of remote BGP peer"},
    "1.3.6.1.2.1.15.3.1.9": {"name": "bgpPeerRemoteAs", "syntax": "INTEGER", "access": "read-only", "desc": "Autonomous System (AS) number of peer"},
    "1.3.6.1.2.1.15.3.1.10": {"name": "bgpPeerInUpdates", "syntax": "Counter32", "access": "read-only", "desc": "BGP UPDATE messages received"},
    "1.3.6.1.2.1.15.3.1.11": {"name": "bgpPeerOutUpdates", "syntax": "Counter32", "access": "read-only", "desc": "BGP UPDATE messages sent"},
    "1.3.6.1.2.1.15.3.1.14": {"name": "bgpPeerFsmEstablishedTransitions", "syntax": "Counter32", "access": "read-only", "desc": "Number of times session reached Established"},
    "1.3.6.1.2.1.15.3.1.15": {"name": "bgpPeerFsmEstablishedTime", "syntax": "Gauge32", "access": "read-only", "desc": "Uptime of established peer session in seconds"},
}

OSPF_OIDS: Dict[str, Dict[str, Any]] = {
    # ospfNbrTable (1.3.6.1.2.1.14.10.1)
    "1.3.6.1.2.1.14.10.1.1": {"name": "ospfNbrIpAddr", "syntax": "IpAddress", "access": "read-only", "desc": "IPv4 address of neighbor"},
    "1.3.6.1.2.1.14.10.1.2": {"name": "ospfNbrAddressLessIndex", "syntax": "INTEGER", "access": "read-only", "desc": "Interface index for unnumbered links"},
    "1.3.6.1.2.1.14.10.1.3": {"name": "ospfNbrRtrId", "syntax": "IpAddress", "access": "read-only", "desc": "OSPF Router ID of neighbor"},
    "1.3.6.1.2.1.14.10.1.6": {"name": "ospfNbrState", "syntax": "INTEGER", "access": "read-only", "desc": "1=down, 2=attempt, 3=init, 4=2Way, 5=exchangeStart, 6=exchange, 7=loading, 8=full"},
    "1.3.6.1.2.1.14.10.1.7": {"name": "ospfNbrEvents", "syntax": "Counter32", "access": "read-only", "desc": "OSPF state transitions count"},
    "1.3.6.1.2.1.14.10.1.8": {"name": "ospfNbrLsRetransQLen", "syntax": "Gauge32", "access": "read-only", "desc": "LSA retransmission queue length"},
}
