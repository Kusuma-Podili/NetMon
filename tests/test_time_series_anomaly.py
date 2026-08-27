"""
Unit Tests: Time Series Aggregation and Anomaly Detection ML
"""

import unittest
from netmonitor.engine.time_series import TimeSeriesRingBuffer, TimeSeriesAggregator
from netmonitor.engine.anomaly_detector import AnomalyDetector


class TestTimeSeriesAndAnomaly(unittest.TestCase):
    def test_ring_buffer_statistics(self):
        buf = TimeSeriesRingBuffer(maxlen=10)
        data = [10.0, 20.0, 30.0, 40.0, 50.0]
        for i, val in enumerate(data):
            buf.append(1000 + i, val)

        self.assertEqual(buf.mean(), 30.0)
        self.assertAlmostEqual(buf.std_dev(), 14.142, places=3)
        self.assertEqual(buf.percentile(50), 30.0)
        self.assertEqual(buf.percentile(100), 50.0)

    def test_moving_average_and_smoothing(self):
        vals = [10.0, 10.0, 10.0, 20.0, 20.0]
        ma = TimeSeriesAggregator.moving_average(vals, window_size=3)
        self.assertEqual(len(ma), 5)
        self.assertEqual(ma[2], 10.0)

        smoothed = TimeSeriesAggregator.exponential_smoothing(vals, alpha=0.5)
        self.assertEqual(len(smoothed), 5)

    def test_anomaly_detection_spike(self):
        detector = AnomalyDetector(z_threshold=2.5, history_window=50)

        # Baseline ~ 20.0
        for t in range(25):
            res = detector.evaluate_metric("device", "dev-core-01", "cpu", 20.0 + (t % 2), timestamp=1000 + t)
            self.assertIsNone(res)

        # Inject Sudden Spike: 98.0
        spike_event = detector.evaluate_metric("device", "dev-core-01", "cpu", 98.0, timestamp=1026)
        self.assertIsNotNone(spike_event)
        self.assertEqual(spike_event.anomaly_type, "SPIKE")
        self.assertGreater(spike_event.score, 2.5)

    def test_port_flapping_detection(self):
        detector = AnomalyDetector()
        # Flap 5 times in 10 seconds
        for _ in range(3):
            self.assertIsNone(detector.check_port_flapping("dev-01", "if-01", max_flaps=4))
        # 4th flap triggers FLAP anomaly
        flap_event = detector.check_port_flapping("dev-01", "if-01", max_flaps=4)
        self.assertIsNotNone(flap_event)
        self.assertEqual(flap_event.anomaly_type, "FLAP")


if __name__ == "__main__":
    unittest.main()
