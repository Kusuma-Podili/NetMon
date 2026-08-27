"""
NetMonitor Enterprise MIB Catalog
"""

from netmonitor.protocols.mibs.rfc1213_mib2 import MIB2_SYSTEM, MIB2_INTERFACES, MIB2_IP, MIB2_ICMP, MIB2_TCP, MIB2_UDP
from netmonitor.protocols.mibs.if_mib import IF_MIB_OIDS
from netmonitor.protocols.mibs.ip_tcp_udp_mibs import IP_MIB_OIDS, TCP_MIB_OIDS, UDP_MIB_OIDS
from netmonitor.protocols.mibs.host_resources_mib import HOST_RESOURCES_OIDS
from netmonitor.protocols.mibs.cisco_vendor_mib import CISCO_OIDS
from netmonitor.protocols.mibs.bgp_ospf_mibs import BGP4_OIDS, OSPF_OIDS

# Unified Global OID Symbol Registry
GLOBAL_OID_REGISTRY = {
    **MIB2_SYSTEM,
    **MIB2_INTERFACES,
    **MIB2_IP,
    **MIB2_ICMP,
    **MIB2_TCP,
    **MIB2_UDP,
    **IF_MIB_OIDS,
    **IP_MIB_OIDS,
    **TCP_MIB_OIDS,
    **UDP_MIB_OIDS,
    **HOST_RESOURCES_OIDS,
    **CISCO_OIDS,
    **BGP4_OIDS,
    **OSPF_OIDS,
}


def lookup_oid_name(oid_str: str) -> str:
    """Returns human-readable MIB object name for given OID string."""
    clean = oid_str.lstrip(".")
    if clean in GLOBAL_OID_REGISTRY:
        return GLOBAL_OID_REGISTRY[clean]["name"]
    # Check parent prefix
    for known_oid, meta in GLOBAL_OID_REGISTRY.items():
        if clean.startswith(known_oid + "."):
            suffix = clean[len(known_oid) + 1 :]
            return f"{meta['name']}.{suffix}"
    return oid_str
