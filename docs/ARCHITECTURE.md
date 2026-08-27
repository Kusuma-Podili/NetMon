# NetMonitor Architecture and Systems Design Document

## 1. System Philosophy and Design Goals

NetMonitor is architected as an **Enterprise Network Observability, Management (NMS), IPAM, and Telemetry Engine** capable of ingesting high-volume flow records, performing Deep Packet Inspection (DPI) in real time, calculating dynamic Layer 2 and Layer 3 graph topologies, evaluating multi-tier alert policies, and rendering responsive user interfaces.

### Core Architectural Tenets:
1. **Low-Latency Ingestion Pipeline**: Asynchronous, non-blocking UDP/TCP listeners backed by thread-safe ring buffers to prevent packet drop during traffic bursts.
2. **Zero-Hard-Dependency Fallback**: Built on robust Python standard library foundations with pluggable high-performance adapters for PostgreSQL/TimescaleDB.
3. **Stateless Scalable Probing**: Distributed daemon model allowing collectors (SNMP, Flow, Syslog, Ping) to operate independently from the REST API gateway.
4. **Rich Layer 2 / Layer 3 Modeling**: Full representation of VLANs, interface speeds, physical MAC addresses, routing tables, and spanning-tree states.

---

## 2. Ingestion Pipeline & Concurrency Model

```
+---------------------------------------------------------------------------------------------------+
|                                 Network Ingress Interfaces                                        |
|   +-------------------+  +-------------------+  +-------------------+  +------------------------+ |
|   | SNMP Trap (161)   |  | NetFlow (2055)    |  | sFlow (6343)      |  | Syslog (514)           | |
|   +-------------------+  +-------------------+  +-------------------+  +------------------------+ |
+---------------------------------------------------------------------------------------------------+
                                                  |
                                                  v
+---------------------------------------------------------------------------------------------------+
|                               Asynchronous Buffer & Worker Layer                                  |
|   +---------------------------------------------------------------------------------------------+ |
|   | Circular Queue Buffers (50,000 max capacity with backpressure handling)                     | |
|   +---------------------------------------------------------------------------------------------+ |
|                                                 |
|                 +-------------------------------+-------------------------------+
|                 v                               v                               v
|      +---------------------+         +---------------------+         +---------------------+
|      | Flow Decoder Worker |         | SNMP Poller Worker  |         | Syslog Classifier   |
|      +---------------------+         +---------------------+         +---------------------+
+---------------------------------------------------------------------------------------------------+
                                                  |
                                                  v
+---------------------------------------------------------------------------------------------------+
|                                     Storage & Analytical Core                                     |
|   +---------------------------------------------------------------------------------------------+ |
|   | SQLite WAL Mode / TimescaleDB Hypertable Engine (Thread-Safe Transaction Isolation)         | |
|   +---------------------------------------------------------------------------------------------+ |
|                                                 |
|                 +-------------------------------+-------------------------------+
|                 v                               v                               v
|      +---------------------+         +---------------------+         +---------------------+
|      | Topology Engine     |         | Anomaly ML Engine   |         | Alert Escalator     |
|      +---------------------+         +---------------------+         +---------------------+
+---------------------------------------------------------------------------------------------------+
                                                  |
                                                  v
+---------------------------------------------------------------------------------------------------+
|                                     Real-Time WebSocket Bus                                       |
|   +---------------------------------------------------------------------------------------------+ |
|   | Connected UI Dashboard Clients & Automated Webhook Dispatchers                              | |
|   +---------------------------------------------------------------------------------------------+ |
+---------------------------------------------------------------------------------------------------+
```

---

## 3. Protocol Codecs Implementation Details

### 3.1 ASN.1 Basic Encoding Rules (BER) & SNMP v1/v2c/v3
* **Tag-Length-Value (TLV) Engine**: Fully RFC 1157 and RFC 3414 compliant encoder and decoder supporting indefinite and multi-byte length prefixes.
* **Variable-Length OID Codec**: Encodes sub-identifiers according to 7-bit base-128 continuation format.
* **SNMPv3 USM**:
  * Key Localization: Generates localized HMAC-MD5, HMAC-SHA1, and HMAC-SHA256 digests bound to authoritative EngineIDs.
  * ScopedPDU Decapsulation: Validates user context names and dispatches Get, GetNext, and Bulk PDUs.

### 3.2 Flow Analysis (NetFlow v5/v9, sFlow v5, IPFIX)
* **NetFlow v5**: Unpacks fixed 24-byte headers and 48-byte records. Computes flow duration, TCP control flags, and Autonomous System (AS) routes.
* **NetFlow v9 & IPFIX**: Dynamic template caching keyed by `(exporter_ip, observation_domain_id, template_id)`. Dynamically evaluates incoming binary records against known template schemas.
* **sFlow v5**: Decodes XDR-encoded datagrams containing Flow Samples (enterprise=0, format=1) with sampled packet headers and Counter Samples (format=2) with 64-bit interface statistics.

### 3.3 Deep Packet Inspection (DPI)
* **Layer 2**: Ethernet II, 802.1Q VLAN tag parsing (Priority Code Point, Drop Eligible Indicator, VLAN ID), and ARP address mapping.
* **Layer 3**: IPv4 header parsing (IHL, DSCP/ECN, Total Length, Identification, Flags, TTL, Protocol, Checksum, Options) and IPv6.
* **Layer 4**: TCP segment analysis (Sequence numbers, Acknowledgements, Data Offset, Flags: SYN, ACK, FIN, RST, PSH, URG, ECE, CWR, Window Scale) and UDP datagram analysis.
* **Layer 7**:
  * DNS: Transaction ID, Query/Response flags, Question name decompression, Resource Record answers.
  * DHCP: Operation, transaction ID, client IP, lease parameters.
  * HTTP/1.1: Request methods (GET, POST, PUT, DELETE), URI paths, status codes (200, 404, 500), and content headers.
  * TLS Handshake: ClientHello / ServerHello dissection, cipher suite extraction, and Server Name Indication (SNI).

---

## 4. Analytical & Machine Learning Engines

### 4.1 Topology Mesh Discovery & Graph Analysis
* **Data Structure**: `NetworkGraph` maintains an adjacency list representation of all nodes and physical links.
* **Shortest Path**: Dijkstra's algorithm with binary min-heap priority queue computing minimum-latency hops between endpoints.
* **Spanning Tree (STP)**: Prim's algorithm computing minimum spanning tree roots and detecting loop-free forwarding vs blocked ports.
* **Hierarchical Coordinates**: Automatically assigns 2D layout coordinates for Core (Layer 3), Distribution (Layer 2), Access (Layer 1), and Edge (Layer 4) tiers.

### 4.2 Statistical Anomaly Detection
* **Z-Score Calculation**: Maintains sliding ring buffers of metric observations:
  $$\mu = \frac{1}{N} \sum_{i=1}^{N} x_i, \quad \sigma = \sqrt{\frac{1}{N} \sum_{i=1}^{N} (x_i - \mu)^2}, \quad Z = \frac{x - \mu}{\sigma}$$
* **Spike / Drop Thresholding**: Emits `AnomalyEvent` when $|Z| \ge 3.0$.
* **Port Flapping Detection**: Sliding window frequency tracker identifying interfaces undergoing multiple status transitions within 60 seconds.

---

## 5. Security, RBAC & Storage Models

* **Multi-Tenant RBAC**: Granular roles: `admin` (full configuration & device management), `operator` (incident acknowledgement & manual backups), `readonly` (telemetry observation).
* **Storage Schema**:
  * `devices`: Hardware inventory, location, SNMP credentials, operating status.
  * `interfaces`: 64-bit throughput octets, error counters, MTU, speed, utilization.
  * `metrics`: High-resolution time-series metric datapoints with JSON tag dimensions.
  * `flow_records`: Ingested flow records with source/destination IP, port, protocol, byte, and packet counts.
  * `packet_captures`: DPI dissected frames with L2-L7 metadata and hex payloads.
  * `topology_links`: Interconnecting links with speed, latency, and discovery protocol.
  * `alerts` & `alert_rules`: Incident tracking, threshold evaluations, and resolution history.
  * `config_snapshots`: Switch/router configuration backups, SHA256 hashes, and CIS compliance violations.
  * `ip_blocks` & `ip_addresses`: IPAM subnet hierarchy and IP allocation tracking.
