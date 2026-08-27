"""
NetMonitor WebSocket Real-Time Event Streamer
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Provides multi-client pub/sub broadcasting for live metric sparklines,
real-time packet dissections, and instant alert push notifications.
"""

from __future__ import annotations
import json
import threading
import logging
from typing import Set, Dict, Any, Callable, Optional

logger = logging.getLogger("netmonitor.api.websocket")


class WebSocketBroadcaster:
    _instance: Optional[WebSocketBroadcaster] = None
    _lock = threading.Lock()

    def __init__(self):
        self._subscribers: Set[Callable[[str], None]] = set()
        self._sub_lock = threading.Lock()

    @classmethod
    def get_instance(cls) -> WebSocketBroadcaster:
        with cls._lock:
            if cls._instance is None:
                cls._instance = cls()
            return cls._instance

    def subscribe(self, callback: Callable[[str], None]) -> None:
        with self._sub_lock:
            self._subscribers.add(callback)

    def unsubscribe(self, callback: Callable[[str], None]) -> None:
        with self._sub_lock:
            self._subscribers.discard(callback)

    def broadcast_json(self, topic: str, data: Dict[str, Any]) -> None:
        msg = json.dumps({"topic": topic, "payload": data})
        with self._sub_lock:
            for cb in list(self._subscribers):
                try:
                    cb(msg)
                except Exception as e:
                    logger.debug(f"Failed to dispatch to subscriber: {e}")
                    self._subscribers.discard(cb)
