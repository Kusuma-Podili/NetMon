"""
NetMonitor Core HTTP API & Web Server
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Multi-threaded HTTP/1.1 REST API gateway and static UI file server.
Dispatches requests to device, metric, topology, flow, packet, alert, IPAM, and system handlers.
"""

from __future__ import annotations
import os
import json
import urllib.parse
from http.server import HTTPServer, BaseHTTPRequestHandler
from socketserver import ThreadingMixIn
import logging
from typing import Dict, Any, Optional

from netmonitor.storage.repository import StorageRepository, get_db_manager
from netmonitor.api.routes_devices import DeviceRoutes
from netmonitor.api.routes_metrics import MetricsRoutes
from netmonitor.api.routes_topology import TopologyRoutes
from netmonitor.api.routes_flows import FlowRoutes
from netmonitor.api.routes_packets import PacketRoutes
from netmonitor.api.routes_alerts import AlertRoutes
from netmonitor.api.routes_ipam import IPAMRoutes
from netmonitor.api.routes_configs import ConfigRoutes
from netmonitor.api.routes_system import SystemRoutes

logger = logging.getLogger("netmonitor.api.server")


class ThreadedHTTPServer(ThreadingMixIn, HTTPServer):
    daemon_threads = True


class NetMonitorHTTPRequestHandler(BaseHTTPRequestHandler):
    repo: StorageRepository = StorageRepository(get_db_manager())
    static_dir: str = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "web"))

    def _send_json(self, status_code: int, data: Dict[str, Any]) -> None:
        payload = json.dumps(data, default=str).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization, X-API-Key")
        self.end_headers()
        self.wfile.write(payload)

    def _serve_static(self, rel_path: str) -> None:
        if not rel_path or rel_path == "/" or rel_path == "/index.html":
            rel_path = "index.html"
        clean_path = rel_path.lstrip("/").replace("..", "")
        file_path = os.path.join(self.static_dir, clean_path)

        if not os.path.exists(file_path) or os.path.isdir(file_path):
            file_path = os.path.join(self.static_dir, "index.html")

        if not os.path.exists(file_path):
            self._send_json(404, {"error": "UI static files not found"})
            return

        content_types = {
            ".html": "text/html; charset=utf-8",
            ".css": "text/css; charset=utf-8",
            ".js": "application/javascript; charset=utf-8",
            ".json": "application/json; charset=utf-8",
            ".svg": "image/svg+xml",
            ".png": "image/png",
            ".ico": "image/x-icon",
        }
        ext = os.path.splitext(file_path)[1].lower()
        content_type = content_types.get(ext, "text/plain; charset=utf-8")

        with open(file_path, "rb") as f:
            content = f.read()

        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(content)))
        self.send_header("Cache-Control", "no-cache")
        self.end_headers()
        self.wfile.write(content)

    def do_OPTIONS(self) -> None:
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization, X-API-Key")
        self.end_headers()

    def do_GET(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        query_params = dict(urllib.parse.parse_qsl(parsed.query))

        try:
            # API Routing
            if path == "/api/v1/system/health":
                code, data = SystemRoutes.handle_health()
                self._send_json(code, data)
            elif path == "/api/v1/system/syslog":
                code, data = SystemRoutes.handle_syslog_logs(self.repo, query_params)
                self._send_json(code, data)
            elif path == "/api/v1/devices":
                code, data = DeviceRoutes.handle_list_devices(self.repo, query_params)
                self._send_json(code, data)
            elif path.startswith("/api/v1/devices/"):
                dev_id = path[len("/api/v1/devices/") :]
                code, data = DeviceRoutes.handle_get_device(self.repo, dev_id)
                self._send_json(code, data)
            elif path == "/api/v1/metrics/query":
                code, data = MetricsRoutes.handle_query_metrics(self.repo, query_params)
                self._send_json(code, data)
            elif path == "/api/v1/metrics/summary":
                code, data = MetricsRoutes.handle_metrics_summary(self.repo)
                self._send_json(code, data)
            elif path == "/api/v1/topology/graph":
                code, data = TopologyRoutes.handle_get_graph(self.repo)
                self._send_json(code, data)
            elif path == "/api/v1/topology/shortest-path":
                code, data = TopologyRoutes.handle_shortest_path(self.repo, query_params)
                self._send_json(code, data)
            elif path == "/api/v1/topology/spanning-tree":
                code, data = TopologyRoutes.handle_spanning_tree(self.repo)
                self._send_json(code, data)
            elif path == "/api/v1/flows/recent":
                code, data = FlowRoutes.handle_recent_flows(self.repo, query_params)
                self._send_json(code, data)
            elif path == "/api/v1/flows/top-talkers":
                code, data = FlowRoutes.handle_top_talkers(self.repo, query_params)
                self._send_json(code, data)
            elif path == "/api/v1/flows/protocols":
                code, data = FlowRoutes.handle_protocol_distribution(self.repo)
                self._send_json(code, data)
            elif path == "/api/v1/flows/conversations":
                code, data = FlowRoutes.handle_conversation_matrix(self.repo, query_params)
                self._send_json(code, data)
            elif path == "/api/v1/packets/recent":
                code, data = PacketRoutes.handle_list_packets(self.repo, query_params)
                self._send_json(code, data)
            elif path == "/api/v1/alerts":
                code, data = AlertRoutes.handle_list_alerts(self.repo, query_params)
                self._send_json(code, data)
            elif path == "/api/v1/ipam/blocks":
                code, data = IPAMRoutes.handle_list_blocks(self.repo)
                self._send_json(code, data)
            elif path == "/api/v1/ipam/calculate":
                code, data = IPAMRoutes.handle_calculate_subnet(query_params)
                self._send_json(code, data)
            elif path.startswith("/api/v1/configs/device/"):
                dev_id = path[len("/api/v1/configs/device/") :]
                code, data = ConfigRoutes.handle_get_device_configs(self.repo, dev_id)
                self._send_json(code, data)
            elif not path.startswith("/api/"):
                self._serve_static(path)
            else:
                self._send_json(404, {"success": False, "error": f"Endpoint {path} not found"})
        except Exception as e:
            logger.error(f"API Handler error for GET {path}: {e}", exc_info=True)
            self._send_json(500, {"success": False, "error": str(e)})

    def do_POST(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        content_len = int(self.headers.get("Content-Length", 0))
        post_body = self.rfile.read(content_len) if content_len > 0 else b"{}"

        try:
            payload = json.loads(post_body.decode("utf-8")) if post_body else {}
        except Exception:
            self._send_json(400, {"success": False, "error": "Invalid JSON payload"})
            return

        try:
            if path == "/api/v1/devices":
                code, data = DeviceRoutes.handle_create_device(self.repo, payload)
                self._send_json(code, data)
            elif path.startswith("/api/v1/alerts/") and path.endswith("/ack"):
                alert_id = path[len("/api/v1/alerts/") : -len("/ack")]
                code, data = AlertRoutes.handle_acknowledge_alert(self.repo, alert_id, payload)
                self._send_json(code, data)
            elif path.startswith("/api/v1/alerts/") and path.endswith("/resolve"):
                alert_id = path[len("/api/v1/alerts/") : -len("/resolve")]
                code, data = AlertRoutes.handle_resolve_alert(self.repo, alert_id)
                self._send_json(code, data)
            elif path == "/api/v1/ipam/blocks":
                code, data = IPAMRoutes.handle_create_block(self.repo, payload)
                self._send_json(code, data)
            elif path == "/api/v1/configs/diff":
                code, data = ConfigRoutes.handle_compare_configs(self.repo, payload)
                self._send_json(code, data)
            else:
                self._send_json(404, {"success": False, "error": f"Endpoint {path} not found"})
        except Exception as e:
            logger.error(f"API Handler error for POST {path}: {e}", exc_info=True)
            self._send_json(500, {"success": False, "error": str(e)})

    def do_DELETE(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        try:
            if path.startswith("/api/v1/devices/"):
                dev_id = path[len("/api/v1/devices/") :]
                code, data = DeviceRoutes.handle_delete_device(self.repo, dev_id)
                self._send_json(code, data)
            else:
                self._send_json(404, {"success": False, "error": f"Endpoint {path} not found"})
        except Exception as e:
            self._send_json(500, {"success": False, "error": str(e)})

    def log_message(self, format: str, *args: Any) -> None:
        # Suppress noisy standard HTTP access logs
        pass


class APIServer:
    def __init__(self, host: str = "0.0.0.0", port: int = 8080):
        self.host = host
        self.port = port
        self._server: Optional[ThreadedHTTPServer] = None

    def start(self) -> None:
        self._server = ThreadedHTTPServer((self.host, self.port), NetMonitorHTTPRequestHandler)
        logger.info(f"NetMonitor API & Web Server listening on http://{self.host}:{self.port}")
        self._server.serve_forever()

    def stop(self) -> None:
        if self._server:
            self._server.shutdown()
            self._server.server_close()
            logger.info("NetMonitor API Server stopped")


def create_api_server(host: str = "0.0.0.0", port: int = 8080) -> APIServer:
    return APIServer(host=host, port=port)
