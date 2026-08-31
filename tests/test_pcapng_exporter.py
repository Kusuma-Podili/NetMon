"""
Unit Tests: PCAPNG Capture File Exporter
"""

import unittest
import struct
from netmonitor.protocols.pcapng_exporter import PCAPNGExporter


class TestPCAPNGExporter(unittest.TestCase):
    def setUp(self):
        self.exporter = PCAPNGExporter()

    def test_pcapng_binary_export(self):
        sample_frame = bytes.fromhex("00112233445566778899aabb08004500002812344000400600000a0000010a000002d431005000000064000000c85018ffff00000000")
        frames = [(1700000000.5, sample_frame)]

        binary_data = self.exporter.export_bytes(frames)
        self.assertGreater(len(binary_data), 64)

        # Verify SHB Magic
        shb_magic = struct.unpack("<I", binary_data[:4])[0]
        self.assertEqual(shb_magic, 0x0A0D0D0A)


if __name__ == "__main__":
    unittest.main()
