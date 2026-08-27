"""
NetMonitor Flow Aggregation & Conversation Matrix Engine
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Aggregates raw flow records into top talker matrices, protocol distribution charts,
and bandwidth consumption summaries for real-time visualization.
"""

from __future__ import annotations
from typing import List, Dict, Any, Tuple
from collections import defaultdict

from netmonitor.storage.models import FlowRecordModel


class FlowAggregator:
    @staticmethod
    def aggregate_conversations(flows: List[FlowRecordModel], top_n: int = 15) -> List[Dict[str, Any]]:
        conversations: Dict[Tuple[str, str], Dict[str, Any]] = defaultdict(
            lambda: {"bytes": 0, "packets": 0, "protocols": set(), "ports": set(), "flow_count": 0}
        )

        for f in flows:
            key = (f.src_ip, f.dst_ip)
            conversations[key]["bytes"] += f.bytes
            conversations[key]["packets"] += f.packets
            conversations[key]["protocols"].add(f.protocol_name)
            conversations[key]["ports"].add(f.dst_port)
            conversations[key]["flow_count"] += 1

        results = []
        for (src, dst), stats in conversations.items():
            results.append({
                "source": src,
                "target": dst,
                "bytes": stats["bytes"],
                "packets": stats["packets"],
                "protocols": list(stats["protocols"]),
                "ports": list(stats["ports"]),
                "flow_count": stats["flow_count"],
            })

        results.sort(key=lambda x: x["bytes"], reverse=True)
        return results[:top_n]

    @staticmethod
    def protocol_breakdown(flows: List[FlowRecordModel]) -> List[Dict[str, Any]]:
        proto_stats: Dict[str, Dict[str, Any]] = defaultdict(lambda: {"bytes": 0, "packets": 0, "flow_count": 0})
        total_bytes = sum(f.bytes for f in flows) or 1

        for f in flows:
            p_name = f.protocol_name or "OTHER"
            proto_stats[p_name]["bytes"] += f.bytes
            proto_stats[p_name]["packets"] += f.packets
            proto_stats[p_name]["flow_count"] += 1

        results = []
        for p_name, stats in proto_stats.items():
            pct = round((stats["bytes"] / total_bytes) * 100.0, 2)
            results.append({
                "protocol": p_name,
                "bytes": stats["bytes"],
                "packets": stats["packets"],
                "flow_count": stats["flow_count"],
                "percentage": pct,
            })

        results.sort(key=lambda x: x["bytes"], reverse=True)
        return results
