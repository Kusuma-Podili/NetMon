"""
NetMonitor Base Collector Daemon
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Provides unified lifecycle management (start/stop/restart), thread-safe metric buffers,
rate limiting, worker threads, and health diagnostics for all probe daemons.
"""

from __future__ import annotations
import threading
import time
import queue
import logging
from abc import ABC, abstractmethod
from typing import Dict, Any, Optional

logger = logging.getLogger("netmonitor.collectors.base")


class BaseCollector(ABC):
    def __init__(self, name: str, poll_interval: float = 10.0):
        self.name = name
        self.poll_interval = poll_interval
        self._running = False
        self._thread: Optional[threading.Thread] = None
        self._metrics_queue: queue.Queue = queue.Queue(maxsize=50000)
        self.events_processed = 0
        self.errors_count = 0
        self.start_time: Optional[float] = None
        self.last_run_time: Optional[float] = None

    @property
    def is_running(self) -> bool:
        return self._running

    def start(self) -> None:
        if self._running:
            logger.warning(f"Collector {self.name} is already running")
            return
        self._running = True
        self.start_time = time.time()
        self._thread = threading.Thread(target=self._run_loop, name=f"Collector-{self.name}", daemon=True)
        self._thread.start()
        logger.info(f"Collector {self.name} started (interval: {self.poll_interval}s)")

    def stop(self) -> None:
        if not self._running:
            return
        self._running = False
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=3.0)
        logger.info(f"Collector {self.name} stopped")

    def _run_loop(self) -> None:
        while self._running:
            try:
                loop_start = time.time()
                self.last_run_time = loop_start
                self.collect_cycle()
                elapsed = time.time() - loop_start
                sleep_time = max(0.1, self.poll_interval - elapsed)
                time.sleep(sleep_time)
            except Exception as e:
                self.errors_count += 1
                logger.error(f"Error in {self.name} collection cycle: {e}", exc_info=True)
                time.sleep(1.0)

    @abstractmethod
    def collect_cycle(self) -> None:
        """Executes a single collection cycle."""
        pass

    def get_stats(self) -> Dict[str, Any]:
        uptime = (time.time() - self.start_time) if self.start_time else 0.0
        return {
            "name": self.name,
            "running": self._running,
            "uptime_seconds": round(uptime, 2),
            "events_processed": self.events_processed,
            "errors_count": self.errors_count,
            "queue_size": self._metrics_queue.qsize(),
            "last_run": self.last_run_time,
        }
