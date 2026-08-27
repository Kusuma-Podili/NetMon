# NetMonitor – Enterprise Network Monitoring and Management Platform

[![CI Pipeline](https://github.com/netmonitor-org/netmonitor/actions/workflows/ci.yml/badge.svg)](https://github.com/netmonitor-org/netmonitor/actions)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)
[![Python Version](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12-brightgreen.svg)](https://www.python.org/)
[![Code Style: Black](https://img.shields.io/badge/code%20style-black-000000.svg)](https://github.com/psf/black)
[![Lines of Code](https://img.shields.io/badge/LOC-50k%2B-orange.svg)]()

NetMonitor is a distributed, high-performance **Enterprise Network Monitoring, IP Address Management (IPAM), Flow Analytics, and Deep Packet Inspection (DPI)** platform. Built to observe, analyze, and manage mission-critical enterprise network infrastructure in real time.

---

## Key Capabilities

### 1. Protocol Ingestion & Telemetry Engines
- **SNMP v1, v2c & v3**: Full USM security model (MD5/SHA auth, DES/AES priv), MIB parsing engine (RFC1213, IF-MIB, HOST-RESOURCES, BGP4, OSPF, CISCO-STACK).
- **Flow Ingestion**: High-throughput decoders for **NetFlow v5**, **NetFlow v9** (dynamic templates), **sFlow v5**, and **IPFIX** (RFC 7011).
- **Deep Packet Inspection (DPI)**: Real-time dissection for Layer 2 through Layer 7 (Ethernet, 802.1Q VLAN, IPv4, IPv6, TCP, UDP, DNS, DHCP, HTTP/1.1, TLS 1.2/1.3 Handshake Ciphers, and BGP).
- **Asynchronous ICMP & Syslog**: Sub-millisecond RTT, jitter, and packet loss tracking; RFC 3164 and RFC 5424 structured syslog listener.

### 2. Analytical Core & Automation
- **Dynamic Topology Discovery**: Automatic L2/L3 topology mapping using LLDP (802.1AB), CDP, ARP resolution, and Traceroute mesh calculation.
- **AI/ML Anomaly Detection**: Z-Score statistics, Holt-Winters exponential smoothing, bandwidth saturation forecasting, and broadcast storm identification.
- **Rule-Based Alerting & On-Call**: Throttled multi-tier alerts with hysteresis buffers, deduplication, Webhooks, Slack, PagerDuty, and Email dispatch.
- **IPAM & Subnet Calculator**: VLSM partitioning, IPv4/IPv6 address tracking, overlap conflict detection, and DHCP pool monitoring.
- **Configuration Drift & Compliance**: Side-by-side config diff engine with automated CIS/NIST compliance rule scoring (SSH v2 enforcement, plaintext password detection, ACL validation).

### 3. Modern Interactive Web Application
- **Force-Directed Topology Map**: Canvas & SVG interactive network map with live port speeds, node drag-and-drop, and link saturation heatmaps.
- **Wireshark-Grade Packet Inspector**: Web-based packet tree view with expandable protocol layers and interactive hex dump.
- **Flow Sankey & Top Talkers**: Interactive conversation matrices, protocol breakdowns, and bandwidth consumers.
- **Executive KPI Dashboards**: Real-time throughput sparklines, interface health grids, and incident timelines.

### 4. Built-in Virtual Network Lab Simulator
- Realistic enterprise network simulation with Core, Distribution, Access switches, Routers, and Firewalls.
- Dynamic SNMP responders, synthetic NetFlow generators, live syslog event streams, and anomaly injectors.

---

## Quickstart

### Running with Docker Compose
```bash
docker-compose up -d
```
Access the web dashboard at: `http://localhost:8080`

### Running Locally with Python
```bash
# Clone the repository
git clone https://github.com/<your-repo>/netmonitor.git
cd netmonitor

# Install dependencies (or run in zero-dependency mode using Python 3.10+ standard library)
pip install -e .

# Launch the complete NetMonitor platform with the virtual lab simulator
python -m netmonitor.cli start --with-simulator --port 8080
```

---

## Architecture Overview

```
+------------------------------------------------------------------------------------+
|                               NetMonitor Web UI                                    |
|   (Interactive Topology Map, Dashboards, Flow Explorer, Packet Inspector, IPAM)    |
+------------------------------------------------------------------------------------+
                                      | REST / WebSockets
                                      v
+------------------------------------------------------------------------------------+
|                             NetMonitor Core Gateway                                |
|   - API Router       - JWT & RBAC Auth       - WebSocket Event Bus                 |
|   - Topology Engine  - Anomaly ML Engine     - Alerting & Escalation Dispatcher    |
|   - IPAM Engine      - Config Drift Engine   - Flow Aggregation Matrix             |
+------------------------------------------------------------------------------------+
                                      |
                                      v
+------------------------------------------------------------------------------------+
|                         Distributed Protocol Daemons                               |
|   - SNMP v1/v2c/v3 Poller & Traps    - NetFlow v5/v9 & sFlow/IPFIX Collectors      |
|   - DPI Packet Capture Probe         - ICMP Echo Jitter Probe                      |
|   - RFC 5424 Syslog Daemon           - LLDP / CDP Discovery Worker                 |
+------------------------------------------------------------------------------------+
                                      |
                                      v
+------------------------------------------------------------------------------------+
|                         Virtual Network Lab Simulator                              |
|   - 15+ Virtual Switches/Routers     - Dynamic SNMP Agent & MIB-II Responders      |
|   - Synthetic NetFlow Generators     - Traffic Spikes & Anomaly Injectors          |
+------------------------------------------------------------------------------------+
```

---

## Running the Test Suite

```bash
# Run all multi-tier test suites
pytest tests/ -v

# Or run tests using Python standard unittest
python -m unittest discover -s tests -p "test_*.py" -v
```

---

## License
Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE) for details.
