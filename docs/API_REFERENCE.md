# NetMonitor REST API & WebSocket Reference

## Base URL
All REST API endpoints are served relative to: `http://<host>:<port>/api/v1`

---

## 1. System & Health Endpoints

### `GET /api/v1/system/health`
Returns the operational health of the NetMonitor server and underlying host.

**Response `200 OK`**:
```json
{
  "status": "healthy",
  "app": "NetMonitor Enterprise",
  "version": "2.4.0",
  "timestamp": 1700000000.0,
  "python_version": "3.10.11",
  "system": "Windows"
}
```

### `GET /api/v1/system/syslog`
Retrieves ingested RFC 3164 / RFC 5424 syslog messages.

**Query Parameters**:
* `limit` (optional, default: `100`): Maximum number of log entries to retrieve.
* `severity` (optional): Filter messages by maximum severity level (0 = Emergency, 6 = Info).

---

## 2. Device Management Endpoints

### `GET /api/v1/devices`
Returns the list of all registered network devices.

**Query Parameters**:
* `status` (optional): Filter by status (`UP`, `DOWN`, `DEGRADED`).
* `device_type` (optional): Filter by device type (`router`, `core_switch`, `dist_switch`, `access_switch`, `firewall`, `server`).

**Response `200 OK`**:
```json
{
  "success": true,
  "total": 15,
  "data": [
    {
      "id": "dev-core-sw01",
      "hostname": "core-sw01.corp.net",
      "ip_address": "10.0.0.1",
      "device_type": "core_switch",
      "vendor": "Cisco",
      "model": "Catalyst 9600",
      "os_version": "IOS-XE 17.6.3",
      "status": "UP",
      "uptime_seconds": 124500,
      "cpu_utilization": 24.5,
      "memory_utilization": 42.0,
      "layer": 3
    }
  ]
}
```

### `GET /api/v1/devices/{id}`
Returns details for a specific device along with its interface table.

### `POST /api/v1/devices`
Registers a new network device for monitoring.

**Request Payload**:
```json
{
  "hostname": "edge-rtr03.corp.net",
  "ip_address": "10.254.0.3",
  "device_type": "router",
  "vendor": "Cisco",
  "model": "ASR 1002-HX",
  "os_version": "IOS-XE 17.6.1",
  "snmp_community": "public",
  "snmp_port": 161,
  "layer": 4
}
```

### `DELETE /api/v1/devices/{id}`
Deletes a network device and its associated telemetry history.

---

## 3. Time-Series Metrics Endpoints

### `GET /api/v1/metrics/query`
Queries time-series telemetry data for a specific device or interface.

**Query Parameters**:
* `entity_id` (required): Device ID or Interface ID.
* `metric_name` (optional, default: `cpu`): Metric to query (`cpu`, `memory`, `rtt`, `jitter`, `packet_loss`, `bps_in`, `bps_out`).
* `limit` (optional, default: `100`): Maximum datapoints to return.

### `GET /api/v1/metrics/summary`
Returns aggregate KPI statistics for the executive dashboard.

---

## 4. Network Topology Endpoints

### `GET /api/v1/topology/graph`
Returns nodes and links formatted for interactive visualization.

### `GET /api/v1/topology/shortest-path`
Calculates Dijkstra shortest path and total latency between two nodes.

**Query Parameters**:
* `source` (required): Source device ID.
* `target` (required): Destination device ID.

### `GET /api/v1/topology/spanning-tree`
Computes Spanning Tree Protocol (STP) tree roots, forwarding links, and blocked loop links.

---

## 5. Flow Analytics Endpoints

### `GET /api/v1/flows/recent`
Returns recently ingested NetFlow v5/v9, sFlow, and IPFIX flow records.

### `GET /api/v1/flows/top-talkers`
Returns the top talkers aggregated by total bytes transmitted.

### `GET /api/v1/flows/protocols`
Returns percentage breakdown of traffic by protocol (TCP, UDP, ICMP, HTTPS, DNS, etc.).

### `GET /api/v1/flows/conversations`
Returns conversation matrices aggregated by source/destination pairs.

---

## 6. Packet Inspection Endpoints

### `GET /api/v1/packets/recent`
Returns deep packet inspection frames captured on monitored interfaces.

**Query Parameters**:
* `limit` (optional, default: `100`): Max packets.
* `protocol` (optional): Filter by L4 or L7 protocol (`DNS`, `HTTP`, `TLS`, `TCP`, `UDP`).

---

## 7. Alerting & Incident Endpoints

### `GET /api/v1/alerts`
Returns active and acknowledged incidents.

### `POST /api/v1/alerts/{id}/ack`
Acknowledges an active incident.

### `POST /api/v1/alerts/{id}/resolve`
Marks an active incident as resolved.

---

## 8. IPAM (IP Address Management) Endpoints

### `GET /api/v1/ipam/blocks`
Returns configured CIDR IP blocks and allocated IP addresses.

### `POST /api/v1/ipam/blocks`
Creates a new CIDR subnet block.

### `GET /api/v1/ipam/calculate`
Calculates subnet boundaries, broadcast address, netmask, wildcard mask, and usable host counts.
