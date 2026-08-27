# NetMonitor Network Protocols Guide

This document provides deep technical references, packet headers, decoding diagrams, and RFC implementation details for all network protocols supported by NetMonitor.

---

## 1. Simple Network Management Protocol (SNMP)

### 1.1 Architecture & Version Differences
* **SNMPv1 (RFC 1157)**: 32-bit counters, plaintext community strings, 5 basic PDUs (Get, GetNext, Set, Response, Trap).
* **SNMPv2c (RFC 1901-1908)**: 64-bit High-Capacity (HC) counters (`ifHCInOctets`), GetBulkRequest, InformRequest.
* **SNMPv3 (RFC 3411-3418)**: User-based Security Model (USM) providing authentication (MD5, SHA, SHA256) and privacy/encryption (DES, AES128, AES256).

### 1.2 ASN.1 Basic Encoding Rules (BER)
SNMP packets utilize Type-Length-Value (TLV) encoding:
* **Tag Byte**: Encodes ASN.1 class (Universal `0x00`, Application `0x40`, Context-Specific `0x80`) and tag number.
* **Length Byte**: Short form (1 byte for lengths `< 128`), Long form (`0x80 | num_bytes` followed by length value).
* **Value Bytes**: Two's complement integer, variable-length octet string, OID 7-bit continuation sub-identifiers.

---

## 2. Network Flow Telemetry (NetFlow, sFlow, IPFIX)

### 2.1 Cisco NetFlow Version 5
* Fixed 24-byte packet header:
  * `Version` (2 bytes = `0x0005`)
  * `Count` (2 bytes = `1..30`)
  * `SysUptime` (4 bytes)
  * `UnixSeconds` (4 bytes)
  * `UnixNanoSeconds` (4 bytes)
  * `FlowSequence` (4 bytes)
  * `EngineType` & `EngineID` (2 bytes)
  * `SamplingInterval` (2 bytes)
* Followed by 48-byte Flow Records containing source/destination IP, next-hop, input/output interface, packet/byte counts, first/last switched timestamps, transport ports, TCP flags, and IP TOS.

### 2.2 Cisco NetFlow Version 9 (RFC 3954)
* Flexible template-based export mechanism.
* Template FlowSet (`ID = 0`) defines binary record layout.
* Data FlowSet (`ID >= 256`) contains actual field values mapped to the active template.

### 2.3 sFlow Version 5 (RFC 3176)
* Utilizes External Data Representation (XDR) encoding.
* Transmits statistical packet header samples (`Flow Sample`) and interface counter records (`Counter Sample`) with 4-byte boundary padding.

### 2.4 IPFIX (RFC 7011)
* The IETF standard evolution of NetFlow v9.
* Supports variable-length Information Elements (IEs) and Enterprise-specific vendor extensions.

---

## 3. Deep Packet Inspection (DPI) Dissection

### 3.1 Layer 2: Ethernet & 802.1Q VLAN
* Ethernet Frame: 6-byte Destination MAC, 6-byte Source MAC, 2-byte EtherType.
* 802.1Q VLAN Tagging: Injected EtherType `0x8100` followed by 3-bit Priority Code Point (PCP), 1-bit Drop Eligible Indicator (DEI), and 12-bit VLAN Identifier (VID).

### 3.2 Layer 3: IPv4 Header (RFC 791)
* Version (4 bits), IHL (4 bits), Type of Service (8 bits), Total Length (16 bits).
* Identification (16 bits), Flags + Fragment Offset (16 bits), TTL (8 bits), Protocol (8 bits), Header Checksum (16 bits).
* Source IP (32 bits), Destination IP (32 bits).

### 3.3 Layer 4: TCP Segment (RFC 793)
* Source Port (16 bits), Destination Port (16 bits), Sequence Number (32 bits), Acknowledgment Number (32 bits).
* Data Offset (4 bits), Reserved (3 bits), Flags (9 bits: NS, CWR, ECE, URG, ACK, PSH, RST, SYN, FIN), Window Size (16 bits), Checksum (16 bits), Urgent Pointer (16 bits).

---

## 4. Syslog Protocol (RFC 3164 & RFC 5424)

### 4.1 Priority (`PRI`) Calculation
$$PRI = (\text{Facility} \times 8) + \text{Severity}$$

### 4.2 RFC 5424 Message Format
```
<PRI>VERSION TIMESTAMP HOSTNAME APP-NAME PROCID MSGID [STRUCTURED-DATA] MSG
```
* Example: `<14>1 2026-08-27T00:00:00.000Z core-sw01.corp.net OSPF 1234 NBR_CHG - Neighbor 10.0.0.2 changed state to FULL`
