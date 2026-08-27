"""
RFC 2011 / RFC 2012 / RFC 2013 IP, TCP, and UDP MIB Tables
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Defines IP routing tables, ARP address translation tables (ipNetToMedia),
TCP connection tables (tcpConnTable with states), and UDP listener tables.
"""

from typing import Dict, Any

IP_MIB_OIDS: Dict[str, Dict[str, Any]] = {
    # ipAddrTable (1.3.6.1.2.1.4.20.1)
    "1.3.6.1.2.1.4.20.1.1": {"name": "ipAdEntAddr", "syntax": "IpAddress", "access": "read-only", "desc": "IPv4 address assigned to interface"},
    "1.3.6.1.2.1.4.20.1.2": {"name": "ipAdEntIfIndex", "syntax": "INTEGER", "access": "read-only", "desc": "Interface index for IP"},
    "1.3.6.1.2.1.4.20.1.3": {"name": "ipAdEntNetMask", "syntax": "IpAddress", "access": "read-only", "desc": "Subnet mask associated with IP"},
    "1.3.6.1.2.1.4.20.1.4": {"name": "ipAdEntBcastAddr", "syntax": "INTEGER", "access": "read-only", "desc": "Broadcast address least-significant bit"},
    "1.3.6.1.2.1.4.20.1.5": {"name": "ipAdEntReasmMaxSize", "syntax": "INTEGER", "access": "read-only", "desc": "Maximum reassembly buffer size"},

    # ipNetToMediaTable / ARP Table (1.3.6.1.2.1.4.22.1)
    "1.3.6.1.2.1.4.22.1.1": {"name": "ipNetToMediaIfIndex", "syntax": "INTEGER", "access": "read-write", "desc": "Interface index of ARP mapping"},
    "1.3.6.1.2.1.4.22.1.2": {"name": "ipNetToMediaPhysAddress", "syntax": "PhysAddress", "access": "read-write", "desc": "Physical MAC address"},
    "1.3.6.1.2.1.4.22.1.3": {"name": "ipNetToMediaNetAddress", "syntax": "IpAddress", "access": "read-write", "desc": "IP address corresponding to MAC"},
    "1.3.6.1.2.1.4.22.1.4": {"name": "ipNetToMediaType", "syntax": "INTEGER", "access": "read-write", "desc": "1=other, 2=invalid, 3=dynamic, 4=static"},

    # ipRouteTable (1.3.6.1.2.1.4.21.1)
    "1.3.6.1.2.1.4.21.1.1": {"name": "ipRouteDest", "syntax": "IpAddress", "access": "read-write", "desc": "Destination IPv4 network"},
    "1.3.6.1.2.1.4.21.1.2": {"name": "ipRouteIfIndex", "syntax": "INTEGER", "access": "read-write", "desc": "Outgoing interface index"},
    "1.3.6.1.2.1.4.21.1.7": {"name": "ipRouteNextHop", "syntax": "IpAddress", "access": "read-write", "desc": "Next-hop IPv4 gateway"},
    "1.3.6.1.2.1.4.21.1.11": {"name": "ipRouteMask", "syntax": "IpAddress", "access": "read-write", "desc": "Subnet mask of route"},
}

TCP_MIB_OIDS: Dict[str, Dict[str, Any]] = {
    # tcpConnTable (1.3.6.1.2.1.6.13.1)
    "1.3.6.1.2.1.6.13.1.1": {"name": "tcpConnState", "syntax": "INTEGER", "access": "read-write", "desc": "1=closed, 2=listen, 3=synSent, 4=synReceived, 5=established, 6=finWait1, 7=finWait2, 8=closeWait, 9=lastAck, 10=closing, 11=timeWait"},
    "1.3.6.1.2.1.6.13.1.2": {"name": "tcpConnLocalAddress", "syntax": "IpAddress", "access": "read-only", "desc": "Local IPv4 address"},
    "1.3.6.1.2.1.6.13.1.3": {"name": "tcpConnLocalPort", "syntax": "INTEGER", "access": "read-only", "desc": "Local TCP port number"},
    "1.3.6.1.2.1.6.13.1.4": {"name": "tcpConnRemAddress", "syntax": "IpAddress", "access": "read-only", "desc": "Remote peer IPv4 address"},
    "1.3.6.1.2.1.6.13.1.5": {"name": "tcpConnRemPort", "syntax": "INTEGER", "access": "read-only", "desc": "Remote peer TCP port number"},
}

UDP_MIB_OIDS: Dict[str, Dict[str, Any]] = {
    # udpTable (1.3.6.1.2.1.7.5.1)
    "1.3.6.1.2.1.7.5.1.1": {"name": "udpLocalAddress", "syntax": "IpAddress", "access": "read-only", "desc": "Local IP address listening"},
    "1.3.6.1.2.1.7.5.1.2": {"name": "udpLocalPort", "syntax": "INTEGER", "access": "read-only", "desc": "Local UDP port listening"},
}
