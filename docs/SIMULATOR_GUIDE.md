# NetMonitor Virtual Enterprise Lab Simulator Guide

The built-in Virtual Network Lab Simulator allows developers, engineers, and testers to run and demonstrate the entire NetMonitor platform without requiring physical hardware switches, routers, or expensive lab appliances.

---

## 1. Simulated Virtual Campus Topology

The default simulator topology deploys a 15-node enterprise campus and datacenter network:

1. **Edge Tier (Layer 4)**:
   * `edge-rtr01.corp.net` (Cisco ASR 1001-X - BGP Primary Transit)
   * `edge-rtr02.corp.net` (Juniper MX204 - BGP Secondary Transit)
   * `fw-perimeter01.corp.net` (Palo Alto PA-3260 - Perimeter Firewall)
2. **Core Tier (Layer 3)**:
   * `core-sw01.corp.net` (Cisco Catalyst 9600 - Datacenter A)
   * `core-sw02.corp.net` (Arista 7050SX3 - Datacenter B)
3. **Distribution Tier (Layer 2)**:
   * `dist-sw01.corp.net` (Building 1 Aggregation Switch)
   * `dist-sw02.corp.net` (Building 2 Aggregation Switch)
   * `dist-sw03.corp.net` (Datacenter Pod 1 Aggregation Switch)
4. **Access Tier (Layer 1)**:
   * `acc-sw01.corp.net` .. `acc-sw04.corp.net` (Floor 1-4 Top-of-Rack Switches)
5. **Server Endpoints (Layer 1)**:
   * `srv-db-cluster01.corp.net` (PostgreSQL Database Master)
   * `srv-k8s-master01.corp.net` (Kubernetes Control Plane)
   * `srv-web-frontend01.corp.net` (Web Frontend DMZ)

---

## 2. Launching the Simulator

### CLI Mode:
```bash
python -m netmonitor.cli start --with-simulator --port 8080
```

### Standalone Simulator Process:
```bash
python -m netmonitor.simulator.simulator_runner --target 127.0.0.1 --nodes 15
```

---

## 3. Real-Time Anomaly Injection

You can trigger synthetic network anomalies on demand:

1. **Volumetric DDoS Attack**: Floods the target device with high packet volumes, driving CPU load to 95%+ and triggering critical alerts.
2. **Bandwidth Saturation Spike**: Increases interface octet throughput by 300%, showing link saturation heatmaps on the topology map.
3. **Interface Flapping**: Toggles interface operational status up/down repeatedly to test port-flap alert dampening.
