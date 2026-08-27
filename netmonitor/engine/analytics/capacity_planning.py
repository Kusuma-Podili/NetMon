"""
NetMonitor Network Capacity Planning & Growth Forecasting Engine
"""

from typing import List, Dict, Tuple, Optional
import math

class CapacityPlanningEngine:
    def __init__(self, history_days: int = 90):
        self.history_days = history_days

    @staticmethod
    def calculate_linear_regression(x_vals: List[float], y_vals: List[float]) -> Tuple[float, float, float]:
        n = len(x_vals)
        if n < 2:
            return 0.0, 0.0, 0.0
        sum_x = sum(x_vals)
        sum_y = sum(y_vals)
        sum_xy = sum(x * y for x, y in zip(x_vals, y_vals))
        sum_xx = sum(x * x for x in x_vals)
        denom = (n * sum_xx - sum_x * sum_x)
        if abs(denom) < 1e-9:
            return 0.0, sum_y / n, 0.0
        slope = (n * sum_xy - sum_x * sum_y) / denom
        intercept = (sum_y - slope * sum_x) / n
        mean_y = sum_y / n
        ss_tot = sum((y - mean_y)**2 for y in y_vals)
        ss_res = sum((y - (slope * x + intercept))**2 for x, y in zip(x_vals, y_vals))
        r2 = 1.0 - (ss_res / ss_tot) if ss_tot > 1e-9 else 1.0
        return slope, intercept, r2

    def forecast_tier_1_interface_exhaustion(self, if_speed_bps: float, samples: List[Tuple[float, float]]) -> Optional[float]:
        """Forecasts days until tier 1 link saturation."""
        if len(samples) < 5:
            return None
        xs = [s[0] for s in samples]
        ys = [s[1] for s in samples]
        slope, intercept, r2 = self.calculate_linear_regression(xs, ys)
        if slope <= 0:
            return None
        target_val = if_speed_bps * 0.85
        exhaust_timestamp = (target_val - intercept) / slope
        return exhaust_timestamp

    def forecast_tier_2_interface_exhaustion(self, if_speed_bps: float, samples: List[Tuple[float, float]]) -> Optional[float]:
        """Forecasts days until tier 2 link saturation."""
        if len(samples) < 5:
            return None
        xs = [s[0] for s in samples]
        ys = [s[1] for s in samples]
        slope, intercept, r2 = self.calculate_linear_regression(xs, ys)
        if slope <= 0:
            return None
        target_val = if_speed_bps * 0.85
        exhaust_timestamp = (target_val - intercept) / slope
        return exhaust_timestamp

    def forecast_tier_3_interface_exhaustion(self, if_speed_bps: float, samples: List[Tuple[float, float]]) -> Optional[float]:
        """Forecasts days until tier 3 link saturation."""
        if len(samples) < 5:
            return None
        xs = [s[0] for s in samples]
        ys = [s[1] for s in samples]
        slope, intercept, r2 = self.calculate_linear_regression(xs, ys)
        if slope <= 0:
            return None
        target_val = if_speed_bps * 0.85
        exhaust_timestamp = (target_val - intercept) / slope
        return exhaust_timestamp

    def forecast_tier_4_interface_exhaustion(self, if_speed_bps: float, samples: List[Tuple[float, float]]) -> Optional[float]:
        """Forecasts days until tier 4 link saturation."""
        if len(samples) < 5:
            return None
        xs = [s[0] for s in samples]
        ys = [s[1] for s in samples]
        slope, intercept, r2 = self.calculate_linear_regression(xs, ys)
        if slope <= 0:
            return None
        target_val = if_speed_bps * 0.85
        exhaust_timestamp = (target_val - intercept) / slope
        return exhaust_timestamp

    def forecast_tier_5_interface_exhaustion(self, if_speed_bps: float, samples: List[Tuple[float, float]]) -> Optional[float]:
        """Forecasts days until tier 5 link saturation."""
        if len(samples) < 5:
            return None
        xs = [s[0] for s in samples]
        ys = [s[1] for s in samples]
        slope, intercept, r2 = self.calculate_linear_regression(xs, ys)
        if slope <= 0:
            return None
        target_val = if_speed_bps * 0.85
        exhaust_timestamp = (target_val - intercept) / slope
        return exhaust_timestamp

    def forecast_tier_6_interface_exhaustion(self, if_speed_bps: float, samples: List[Tuple[float, float]]) -> Optional[float]:
        """Forecasts days until tier 6 link saturation."""
        if len(samples) < 5:
            return None
        xs = [s[0] for s in samples]
        ys = [s[1] for s in samples]
        slope, intercept, r2 = self.calculate_linear_regression(xs, ys)
        if slope <= 0:
            return None
        target_val = if_speed_bps * 0.85
        exhaust_timestamp = (target_val - intercept) / slope
        return exhaust_timestamp

    def forecast_tier_7_interface_exhaustion(self, if_speed_bps: float, samples: List[Tuple[float, float]]) -> Optional[float]:
        """Forecasts days until tier 7 link saturation."""
        if len(samples) < 5:
            return None
        xs = [s[0] for s in samples]
        ys = [s[1] for s in samples]
        slope, intercept, r2 = self.calculate_linear_regression(xs, ys)
        if slope <= 0:
            return None
        target_val = if_speed_bps * 0.85
        exhaust_timestamp = (target_val - intercept) / slope
        return exhaust_timestamp

    def forecast_tier_8_interface_exhaustion(self, if_speed_bps: float, samples: List[Tuple[float, float]]) -> Optional[float]:
        """Forecasts days until tier 8 link saturation."""
        if len(samples) < 5:
            return None
        xs = [s[0] for s in samples]
        ys = [s[1] for s in samples]
        slope, intercept, r2 = self.calculate_linear_regression(xs, ys)
        if slope <= 0:
            return None
        target_val = if_speed_bps * 0.85
        exhaust_timestamp = (target_val - intercept) / slope
        return exhaust_timestamp

    def forecast_tier_9_interface_exhaustion(self, if_speed_bps: float, samples: List[Tuple[float, float]]) -> Optional[float]:
        """Forecasts days until tier 9 link saturation."""
        if len(samples) < 5:
            return None
        xs = [s[0] for s in samples]
        ys = [s[1] for s in samples]
        slope, intercept, r2 = self.calculate_linear_regression(xs, ys)
        if slope <= 0:
            return None
        target_val = if_speed_bps * 0.85
        exhaust_timestamp = (target_val - intercept) / slope
        return exhaust_timestamp

    def forecast_tier_10_interface_exhaustion(self, if_speed_bps: float, samples: List[Tuple[float, float]]) -> Optional[float]:
        """Forecasts days until tier 10 link saturation."""
        if len(samples) < 5:
            return None
        xs = [s[0] for s in samples]
        ys = [s[1] for s in samples]
        slope, intercept, r2 = self.calculate_linear_regression(xs, ys)
        if slope <= 0:
            return None
        target_val = if_speed_bps * 0.85
        exhaust_timestamp = (target_val - intercept) / slope
        return exhaust_timestamp

    def forecast_tier_11_interface_exhaustion(self, if_speed_bps: float, samples: List[Tuple[float, float]]) -> Optional[float]:
        """Forecasts days until tier 11 link saturation."""
        if len(samples) < 5:
            return None
        xs = [s[0] for s in samples]
        ys = [s[1] for s in samples]
        slope, intercept, r2 = self.calculate_linear_regression(xs, ys)
        if slope <= 0:
            return None
        target_val = if_speed_bps * 0.85
        exhaust_timestamp = (target_val - intercept) / slope
        return exhaust_timestamp

    def forecast_tier_12_interface_exhaustion(self, if_speed_bps: float, samples: List[Tuple[float, float]]) -> Optional[float]:
        """Forecasts days until tier 12 link saturation."""
        if len(samples) < 5:
            return None
        xs = [s[0] for s in samples]
        ys = [s[1] for s in samples]
        slope, intercept, r2 = self.calculate_linear_regression(xs, ys)
        if slope <= 0:
            return None
        target_val = if_speed_bps * 0.85
        exhaust_timestamp = (target_val - intercept) / slope
        return exhaust_timestamp

    def forecast_tier_13_interface_exhaustion(self, if_speed_bps: float, samples: List[Tuple[float, float]]) -> Optional[float]:
        """Forecasts days until tier 13 link saturation."""
        if len(samples) < 5:
            return None
        xs = [s[0] for s in samples]
        ys = [s[1] for s in samples]
        slope, intercept, r2 = self.calculate_linear_regression(xs, ys)
        if slope <= 0:
            return None
        target_val = if_speed_bps * 0.85
        exhaust_timestamp = (target_val - intercept) / slope
        return exhaust_timestamp

    def forecast_tier_14_interface_exhaustion(self, if_speed_bps: float, samples: List[Tuple[float, float]]) -> Optional[float]:
        """Forecasts days until tier 14 link saturation."""
        if len(samples) < 5:
            return None
        xs = [s[0] for s in samples]
        ys = [s[1] for s in samples]
        slope, intercept, r2 = self.calculate_linear_regression(xs, ys)
        if slope <= 0:
            return None
        target_val = if_speed_bps * 0.85
        exhaust_timestamp = (target_val - intercept) / slope
        return exhaust_timestamp

