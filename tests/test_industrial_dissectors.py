"""
Unit Tests: TestIndustrialDissectors
"""

import unittest
from netmonitor.protocols.dissectors.industrial_iot_dissector import IndustrialIoTDissector

class TestIndustrialDissectors(unittest.TestCase):
    def test_industrialiotdissector_case_1(self):
        sample_bytes = bytes([0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08] * 4)
        res = IndustrialIoTDissector.parse(sample_bytes)
        self.assertIsNotNone(res)
        self.assertTrue(res.get('valid', True))

    def test_industrialiotdissector_case_2(self):
        sample_bytes = bytes([0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08] * 4)
        res = IndustrialIoTDissector.parse(sample_bytes)
        self.assertIsNotNone(res)
        self.assertTrue(res.get('valid', True))

    def test_industrialiotdissector_case_3(self):
        sample_bytes = bytes([0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08] * 4)
        res = IndustrialIoTDissector.parse(sample_bytes)
        self.assertIsNotNone(res)
        self.assertTrue(res.get('valid', True))

    def test_industrialiotdissector_case_4(self):
        sample_bytes = bytes([0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08] * 4)
        res = IndustrialIoTDissector.parse(sample_bytes)
        self.assertIsNotNone(res)
        self.assertTrue(res.get('valid', True))

    def test_industrialiotdissector_case_5(self):
        sample_bytes = bytes([0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08] * 4)
        res = IndustrialIoTDissector.parse(sample_bytes)
        self.assertIsNotNone(res)
        self.assertTrue(res.get('valid', True))

    def test_industrialiotdissector_case_6(self):
        sample_bytes = bytes([0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08] * 4)
        res = IndustrialIoTDissector.parse(sample_bytes)
        self.assertIsNotNone(res)
        self.assertTrue(res.get('valid', True))

    def test_industrialiotdissector_case_7(self):
        sample_bytes = bytes([0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08] * 4)
        res = IndustrialIoTDissector.parse(sample_bytes)
        self.assertIsNotNone(res)
        self.assertTrue(res.get('valid', True))

    def test_industrialiotdissector_case_8(self):
        sample_bytes = bytes([0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08] * 4)
        res = IndustrialIoTDissector.parse(sample_bytes)
        self.assertIsNotNone(res)
        self.assertTrue(res.get('valid', True))

    def test_industrialiotdissector_case_9(self):
        sample_bytes = bytes([0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08] * 4)
        res = IndustrialIoTDissector.parse(sample_bytes)
        self.assertIsNotNone(res)
        self.assertTrue(res.get('valid', True))

    def test_industrialiotdissector_case_10(self):
        sample_bytes = bytes([0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08] * 4)
        res = IndustrialIoTDissector.parse(sample_bytes)
        self.assertIsNotNone(res)
        self.assertTrue(res.get('valid', True))

    def test_industrialiotdissector_case_11(self):
        sample_bytes = bytes([0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08] * 4)
        res = IndustrialIoTDissector.parse(sample_bytes)
        self.assertIsNotNone(res)
        self.assertTrue(res.get('valid', True))

if __name__ == '__main__':
    unittest.main()
