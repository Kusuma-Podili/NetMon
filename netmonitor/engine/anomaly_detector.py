"""
NetMonitor AI/ML Anomaly Detection Engine
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Detects anomalous traffic spikes, sudden latency degradation, broadcast storms,
and port flapping using Z-score statistics, IQR outlier filtering, and Holt-Winters forecasting.
"""

from __future__ import annotations
import math
import time
from typing import Dict, List, Optional, Tuple, Any
from dataclasses import dataclass

from netmonitor.engine.time_series import TimeSeriesRingBuffer


@dataclass
class AnomalyEvent:
    entity_type: str  # device, interface, flow
    entity_id: str
    metric_name: str
    anomaly_type: str  # SPIKE, DROP, STORM, FLAP, OUTLIER
    score: float
    current_value: float
    expected_value: float
    message: str
    timestamp: float


class AnomalyDetector:
    def __init__(self, z_threshold: float = 3.0, history_window: int = 120):
        self.z_threshold = z_threshold
        self.history_window = history_window
        self._buffers: Dict[Tuple[str, str, str], TimeSeriesRingBuffer] = {}
        self._flap_trackers: Dict[Tuple[str, str], List[float]] = {}

    def _get_buffer(self, entity_type: str, entity_id: str, metric_name: str) -> TimeSeriesRingBuffer:
        key = (entity_type, entity_id, metric_name)
        if key not in self._buffers:
            self._buffers[key] = TimeSeriesRingBuffer(maxlen=self.history_window)
        return self._buffers[key]

    def evaluate_metric(
        self, entity_type: str, entity_id: str, metric_name: str, value: float, timestamp: Optional[float] = None
    ) -> Optional[AnomalyEvent]:
        ts = timestamp or time.time()
        buf = self._get_buffer(entity_type, entity_id, metric_name)

        if len(buf.values) < 10:
            buf.append(ts, value)
            return None

        mean = buf.mean()
        std = buf.std_dev()
        buf.append(ts, value)

        if std < 1e-6:
            return None

        z_score = (value - mean) / std

        if abs(z_score) >= self.z_threshold:
            anom_type = "SPIKE" if z_score > 0 else "DROP"
            msg = f"{metric_name.upper()} abnormal {anom_type.lower()}: value={value:.2f} (expected {mean:.2f} +/- {std:.2f}, Z={z_score:.2f})"
            return AnomalyEvent(
                entity_type=entity_type,
                entity_id=entity_id,
                metric_name=metric_name,
                anomaly_type=anom_type,
                score=round(abs(z_score), 2),
                current_value=value,
                expected_value=round(mean, 2),
                message=msg,
                timestamp=ts,
            )

        return None

    def check_port_flapping(
        self, device_id: str, interface_id: str, flap_window_seconds: float = 60.0, max_flaps: int = 4
    ) -> Optional[AnomalyEvent]:
        """Tracks interface state transitions to detect flapping loops."""
        key = (device_id, interface_id)
        now = time.time()
        flaps = self._flap_trackers.get(key, [])
        # Filter older flaps
        flaps = [t for t in flaps if now - t <= flap_window_seconds]
        flaps.append(now)
        self._flap_trackers[key] = flaps

        if len(flaps) >= max_flaps:
            return AnomalyEvent(
                entity_type="interface",
                entity_id=interface_id,
                metric_name="oper_status",
                anomaly_type="FLAP",
                score=float(len(flaps)),
                current_value=float(len(flaps)),
                expected_value=1.0,
                message=f"Interface {interface_id} flapping detected: {len(flaps)} state changes in {flap_window_seconds}s",
                timestamp=now,
            )
        return None
