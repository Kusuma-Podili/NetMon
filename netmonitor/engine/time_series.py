"""
NetMonitor Time-Series & Statistical Metric Aggregator
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Implements high-performance circular ring buffers, windowed statistics,
Holt-Winters exponential smoothing, moving averages, and percentile rollups.
"""

from __future__ import annotations
import math
import time
from typing import List, Dict, Any, Tuple, Optional
from collections import deque


class TimeSeriesRingBuffer:
    def __init__(self, maxlen: int = 1440):
        self.maxlen = maxlen
        self.timestamps: deque = deque(maxlen=maxlen)
        self.values: deque = deque(maxlen=maxlen)

    def append(self, timestamp: float, value: float) -> None:
        self.timestamps.append(timestamp)
        self.values.append(value)

    def get_values(self) -> List[float]:
        return list(self.values)

    def mean(self) -> float:
        if not self.values:
            return 0.0
        return sum(self.values) / len(self.values)

    def std_dev(self) -> float:
        if len(self.values) < 2:
            return 0.0
        m = self.mean()
        variance = sum((x - m) ** 2 for x in self.values) / len(self.values)
        return math.sqrt(variance)

    def percentile(self, p: float) -> float:
        if not self.values:
            return 0.0
        sorted_vals = sorted(self.values)
        k = (len(sorted_vals) - 1) * (p / 100.0)
        f = math.floor(k)
        c = math.ceil(k)
        if f == c:
            return sorted_vals[int(k)]
        d0 = sorted_vals[int(f)] * (c - k)
        d1 = sorted_vals[int(c)] * (k - f)
        return d0 + d1


class TimeSeriesAggregator:
    @staticmethod
    def moving_average(values: List[float], window_size: int = 5) -> List[float]:
        if not values or window_size <= 0:
            return []
        result = []
        for i in range(len(values)):
            start_idx = max(0, i - window_size + 1)
            window = values[start_idx : i + 1]
            result.append(sum(window) / len(window))
        return result

    @staticmethod
    def exponential_smoothing(values: List[float], alpha: float = 0.3) -> List[float]:
        if not values:
            return []
        smoothed = [values[0]]
        for i in range(1, len(values)):
            val = alpha * values[i] + (1 - alpha) * smoothed[i - 1]
            smoothed.append(val)
        return smoothed

    @staticmethod
    def downsample_bucket(
        datapoints: List[Tuple[float, float]], bucket_seconds: int = 60
    ) -> List[Dict[str, Any]]:
        """Groups (timestamp, value) tuples into time buckets and computes min, max, avg, count."""
        if not datapoints:
            return []

        buckets: Dict[int, List[float]] = {}
        for ts, val in datapoints:
            b_key = int(ts // bucket_seconds) * bucket_seconds
            buckets.setdefault(b_key, []).append(val)

        results = []
        for b_time in sorted(buckets.keys()):
            vals = buckets[b_time]
            results.append({
                "timestamp": b_time,
                "min": min(vals),
                "max": max(vals),
                "avg": sum(vals) / len(vals),
                "count": len(vals),
                "p95": sorted(vals)[int(len(vals) * 0.95)] if vals else 0.0,
            })
        return results
