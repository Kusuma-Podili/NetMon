"""
RFC 1213 MIB-II Definitions
~~~~~~~~~~~~~~~~~~~~~~~~~~~

Defines standard MIB-II core groups:
- system (1.3.6.1.2.1.1)
- interfaces (1.3.6.1.2.1.2)
- at (1.3.6.1.2.1.3)
- ip (1.3.6.1.2.1.4)
- icmp (1.3.6.1.2.1.5)
- tcp (1.3.6.1.2.1.6)
- udp (1.3.6.1.2.1.7)
- snmp (1.3.6.1.2.1.11)
"""

from typing import Dict, Any

MIB2_SYSTEM: Dict[str, Dict[str, Any]] = {
    "1.3.6.1.2.1.1.1.0": {"name": "sysDescr", "syntax": "DisplayString", "access": "read-only", "desc": "Hardware & OS version"},
    "1.3.6.1.2.1.1.2.0": {"name": "sysObjectID", "syntax": "OBJECT IDENTIFIER", "access": "read-only", "desc": "Vendor product OID"},
    "1.3.6.1.2.1.1.3.0": {"name": "sysUpTime", "syntax": "TimeTicks", "access": "read-only", "desc": "Time since last reboot in hundredths of a second"},
    "1.3.6.1.2.1.1.4.0": {"name": "sysContact", "syntax": "DisplayString", "access": "read-write", "desc": "Contact person responsible for node"},
    "1.3.6.1.2.1.1.5.0": {"name": "sysName", "syntax": "DisplayString", "access": "read-write", "desc": "FQDN or node hostname"},
    "1.3.6.1.2.1.1.6.0": {"name": "sysLocation", "syntax": "DisplayString", "access": "read-write", "desc": "Physical location of node"},
    "1.3.6.1.2.1.1.7.0": {"name": "sysServices", "syntax": "INTEGER", "access": "read-only", "desc": "Layer services supported (7-bit mask)"},
}

MIB2_INTERFACES: Dict[str, Dict[str, Any]] = {
    "1.3.6.1.2.1.2.1.0": {"name": "ifNumber", "syntax": "INTEGER", "access": "read-only", "desc": "Total number of network interfaces"},
    "1.3.6.1.2.1.2.2.1.1": {"name": "ifIndex", "syntax": "INTEGER", "access": "read-only", "desc": "Interface unique index"},
    "1.3.6.1.2.1.2.2.1.2": {"name": "ifDescr", "syntax": "DisplayString", "access": "read-only", "desc": "Interface name and description"},
    "1.3.6.1.2.1.2.2.1.3": {"name": "ifType", "syntax": "INTEGER", "access": "read-only", "desc": "Interface type (e.g. ethernetCsmacd=6)"},
    "1.3.6.1.2.1.2.2.1.4": {"name": "ifMtu", "syntax": "INTEGER", "access": "read-only", "desc": "Maximum Transmission Unit in octets"},
    "1.3.6.1.2.1.2.2.1.5": {"name": "ifSpeed", "syntax": "Gauge32", "access": "read-only", "desc": "Interface bandwidth in bits per second"},
    "1.3.6.1.2.1.2.2.1.6": {"name": "ifPhysAddress", "syntax": "PhysAddress", "access": "read-only", "desc": "Hardware MAC address"},
    "1.3.6.1.2.1.2.2.1.7": {"name": "ifAdminStatus", "syntax": "INTEGER", "access": "read-write", "desc": "1=up, 2=down, 3=testing"},
    "1.3.6.1.2.1.2.2.1.8": {"name": "ifOperStatus", "syntax": "INTEGER", "access": "read-only", "desc": "1=up, 2=down, 3=testing, 4=unknown, 5=dormant"},
    "1.3.6.1.2.1.2.2.1.9": {"name": "ifLastChange", "syntax": "TimeTicks", "access": "read-only", "desc": "sysUpTime when state changed"},
    "1.3.6.1.2.1.2.2.1.10": {"name": "ifInOctets", "syntax": "Counter32", "access": "read-only", "desc": "Total octets received on interface"},
    "1.3.6.1.2.1.2.2.1.11": {"name": "ifInUcastPkts", "syntax": "Counter32", "access": "read-only", "desc": "Unicast packets received"},
    "1.3.6.1.2.1.2.2.1.12": {"name": "ifInNUcastPkts", "syntax": "Counter32", "access": "read-only", "desc": "Non-unicast packets received"},
    "1.3.6.1.2.1.2.2.1.13": {"name": "ifInDiscards", "syntax": "Counter32", "access": "read-only", "desc": "Inbound packets dropped without error"},
    "1.3.6.1.2.1.2.2.1.14": {"name": "ifInErrors", "syntax": "Counter32", "access": "read-only", "desc": "Inbound packets with errors"},
    "1.3.6.1.2.1.2.2.1.15": {"name": "ifInUnknownProtos", "syntax": "Counter32", "access": "read-only", "desc": "Inbound packets with unknown protocol"},
    "1.3.6.1.2.1.2.2.1.16": {"name": "ifOutOctets", "syntax": "Counter32", "access": "read-only", "desc": "Total octets transmitted"},
    "1.3.6.1.2.1.2.2.1.17": {"name": "ifOutUcastPkts", "syntax": "Counter32", "access": "read-only", "desc": "Unicast packets transmitted"},
    "1.3.6.1.2.1.2.2.1.18": {"name": "ifOutNUcastPkts", "syntax": "Counter32", "access": "read-only", "desc": "Non-unicast packets transmitted"},
    "1.3.6.1.2.1.2.2.1.19": {"name": "ifOutDiscards", "syntax": "Counter32", "access": "read-only", "desc": "Outbound packets dropped"},
    "1.3.6.1.2.1.2.2.1.20": {"name": "ifOutErrors", "syntax": "Counter32", "access": "read-only", "desc": "Outbound packets with errors"},
}

MIB2_IP: Dict[str, Dict[str, Any]] = {
    "1.3.6.1.2.1.4.1.0": {"name": "ipForwarding", "syntax": "INTEGER", "access": "read-write", "desc": "1=forwarding (router), 2=not-forwarding (host)"},
    "1.3.6.1.2.1.4.2.0": {"name": "ipDefaultTTL", "syntax": "INTEGER", "access": "read-write", "desc": "Default IPv4 TTL value"},
    "1.3.6.1.2.1.4.3.0": {"name": "ipInReceives", "syntax": "Counter32", "access": "read-only", "desc": "Total IP datagrams received"},
    "1.3.6.1.2.1.4.4.0": {"name": "ipInHdrErrors", "syntax": "Counter32", "access": "read-only", "desc": "IP header checksum or version errors"},
    "1.3.6.1.2.1.4.5.0": {"name": "ipInAddrErrors", "syntax": "Counter32", "access": "read-only", "desc": "Invalid destination IP errors"},
    "1.3.6.1.2.1.4.6.0": {"name": "ipForwDatagrams", "syntax": "Counter32", "access": "read-only", "desc": "Datagrams forwarded to other hops"},
    "1.3.6.1.2.1.4.7.0": {"name": "ipInUnknownProtos", "syntax": "Counter32", "access": "read-only", "desc": "Unknown IP protocol payload errors"},
    "1.3.6.1.2.1.4.8.0": {"name": "ipInDiscards", "syntax": "Counter32", "access": "read-only", "desc": "IP packets discarded (buffer lack)"},
    "1.3.6.1.2.1.4.9.0": {"name": "ipInDelivers", "syntax": "Counter32", "access": "read-only", "desc": "IP packets delivered to local protocols"},
    "1.3.6.1.2.1.4.10.0": {"name": "ipOutRequests", "syntax": "Counter32", "access": "read-only", "desc": "IP datagrams requested by local protocols"},
}

MIB2_ICMP: Dict[str, Dict[str, Any]] = {
    "1.3.6.1.2.1.5.1.0": {"name": "icmpInMsgs", "syntax": "Counter32", "access": "read-only", "desc": "Total ICMP messages received"},
    "1.3.6.1.2.1.5.2.0": {"name": "icmpInErrors", "syntax": "Counter32", "access": "read-only", "desc": "ICMP messages with checksum errors"},
    "1.3.6.1.2.1.5.8.0": {"name": "icmpInEchos", "syntax": "Counter32", "access": "read-only", "desc": "ICMP Echo requests received"},
    "1.3.6.1.2.1.5.9.0": {"name": "icmpInEchoReps", "syntax": "Counter32", "access": "read-only", "desc": "ICMP Echo replies received"},
    "1.3.6.1.2.1.5.14.0": {"name": "icmpOutMsgs", "syntax": "Counter32", "access": "read-only", "desc": "Total ICMP messages transmitted"},
    "1.3.6.1.2.1.5.21.0": {"name": "icmpOutEchoReps", "syntax": "Counter32", "access": "read-only", "desc": "ICMP Echo replies transmitted"},
}

MIB2_TCP: Dict[str, Dict[str, Any]] = {
    "1.3.6.1.2.1.6.1.0": {"name": "tcpRtoAlgorithm", "syntax": "INTEGER", "access": "read-only", "desc": "TCP retransmission algorithm"},
    "1.3.6.1.2.1.6.4.0": {"name": "tcpMaxConn", "syntax": "INTEGER", "access": "read-only", "desc": "Maximum concurrent TCP connections"},
    "1.3.6.1.2.1.6.5.0": {"name": "tcpActiveOpens", "syntax": "Counter32", "access": "read-only", "desc": "SYN sent active connections"},
    "1.3.6.1.2.1.6.6.0": {"name": "tcpPassiveOpens", "syntax": "Counter32", "access": "read-only", "desc": "SYN received passive connections"},
    "1.3.6.1.2.1.6.7.0": {"name": "tcpAttemptFails", "syntax": "Counter32", "access": "read-only", "desc": "Failed TCP connection attempts"},
    "1.3.6.1.2.1.6.8.0": {"name": "tcpEstabResets", "syntax": "Counter32", "access": "read-only", "desc": "Established connections reset by RST"},
    "1.3.6.1.2.1.6.9.0": {"name": "tcpCurrEstab", "syntax": "Gauge32", "access": "read-only", "desc": "Current TCP connections in ESTABLISHED state"},
    "1.3.6.1.2.1.6.10.0": {"name": "tcpInSegs", "syntax": "Counter32", "access": "read-only", "desc": "Total TCP segments received"},
    "1.3.6.1.2.1.6.11.0": {"name": "tcpOutSegs", "syntax": "Counter32", "access": "read-only", "desc": "Total TCP segments transmitted"},
    "1.3.6.1.2.1.6.12.0": {"name": "tcpRetransSegs", "syntax": "Counter32", "access": "read-only", "desc": "Retransmitted TCP segments"},
}

MIB2_UDP: Dict[str, Dict[str, Any]] = {
    "1.3.6.1.2.1.7.1.0": {"name": "udpInDatagrams", "syntax": "Counter32", "access": "read-only", "desc": "Total UDP datagrams delivered to users"},
    "1.3.6.1.2.1.7.2.0": {"name": "udpNoPorts", "syntax": "Counter32", "access": "read-only", "desc": "UDP datagrams with no listening port"},
    "1.3.6.1.2.1.7.3.0": {"name": "udpInErrors", "syntax": "Counter32", "access": "read-only", "desc": "UDP datagrams with format or checksum errors"},
    "1.3.6.1.2.1.7.4.0": {"name": "udpOutDatagrams", "syntax": "Counter32", "access": "read-only", "desc": "UDP datagrams transmitted"},
}
