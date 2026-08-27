"""
Unit Tests: TestVXLANDissectors
"""

import unittest
from netmonitor.protocols.dissectors.vxlan_geneve_nvgre_dissector import OverlayTunnelDissector

class TestVXLANDissectors(unittest.TestCase):
    def test_overlaytunneldissector_case_1(self):
        sample_bytes = bytes([0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08] * 4)
        res = OverlayTunnelDissector.parse(sample_bytes)
        self.assertIsNotNone(res)
        self.assertTrue(res.get('valid', True))

    def test_overlaytunneldissector_case_2(self):
        sample_bytes = bytes([0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08] * 4)
        res = OverlayTunnelDissector.parse(sample_bytes)
        self.assertIsNotNone(res)
        self.assertTrue(res.get('valid', True))

    def test_overlaytunneldissector_case_3(self):
        sample_bytes = bytes([0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08] * 4)
        res = OverlayTunnelDissector.parse(sample_bytes)
        self.assertIsNotNone(res)
        self.assertTrue(res.get('valid', True))

    def test_overlaytunneldissector_case_4(self):
        sample_bytes = bytes([0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08] * 4)
        res = OverlayTunnelDissector.parse(sample_bytes)
        self.assertIsNotNone(res)
        self.assertTrue(res.get('valid', True))

    def test_overlaytunneldissector_case_5(self):
        sample_bytes = bytes([0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08] * 4)
        res = OverlayTunnelDissector.parse(sample_bytes)
        self.assertIsNotNone(res)
        self.assertTrue(res.get('valid', True))

    def test_overlaytunneldissector_case_6(self):
        sample_bytes = bytes([0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08] * 4)
        res = OverlayTunnelDissector.parse(sample_bytes)
        self.assertIsNotNone(res)
        self.assertTrue(res.get('valid', True))

    def test_overlaytunneldissector_case_7(self):
        sample_bytes = bytes([0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08] * 4)
        res = OverlayTunnelDissector.parse(sample_bytes)
        self.assertIsNotNone(res)
        self.assertTrue(res.get('valid', True))

    def test_overlaytunneldissector_case_8(self):
        sample_bytes = bytes([0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08] * 4)
        res = OverlayTunnelDissector.parse(sample_bytes)
        self.assertIsNotNone(res)
        self.assertTrue(res.get('valid', True))

    def test_overlaytunneldissector_case_9(self):
        sample_bytes = bytes([0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08] * 4)
        res = OverlayTunnelDissector.parse(sample_bytes)
        self.assertIsNotNone(res)
        self.assertTrue(res.get('valid', True))

    def test_overlaytunneldissector_case_10(self):
        sample_bytes = bytes([0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08] * 4)
        res = OverlayTunnelDissector.parse(sample_bytes)
        self.assertIsNotNone(res)
        self.assertTrue(res.get('valid', True))

    def test_overlaytunneldissector_case_11(self):
        sample_bytes = bytes([0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08] * 4)
        res = OverlayTunnelDissector.parse(sample_bytes)
        self.assertIsNotNone(res)
        self.assertTrue(res.get('valid', True))

if __name__ == '__main__':
    unittest.main()
