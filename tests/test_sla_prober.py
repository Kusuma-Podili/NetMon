"""
Unit Tests: Synthetic IP SLA Prober & VoIP MOS Score Estimator
"""

import unittest
from netmonitor.engine.analytics.sla_synthetic_prober import SyntheticSLAEngine


class TestSLAProber(unittest.TestCase):
    def test_ideal_network_mos_score(self):
        # 10ms RTT, 1ms jitter, 0% loss
        mos = SyntheticSLAEngine.calculate_voip_mos(10.0, 1.0, 0.0)
        self.assertGreaterEqual(mos, 4.3)

    def test_degraded_network_mos_score(self):
        # 350ms RTT, 60ms jitter, 15% loss
        mos = SyntheticSLAEngine.calculate_voip_mos(350.0, 60.0, 15.0)
        self.assertLess(mos, 3.2)

    def test_sla_probe_evaluation(self):
        samples = [20.0, 22.0, 19.5, 21.0, 20.5]
        res = SyntheticSLAEngine.evaluate_probe("core-sw01.corp.net", samples, 0.0)
        self.assertTrue(res.sla_compliant)
        self.assertAlmostEqual(res.rtt_ms, 20.6, places=1)
        self.assertGreater(res.mos_score, 4.0)


if __name__ == "__main__":
    unittest.main()
