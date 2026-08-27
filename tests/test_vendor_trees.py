"""
Unit Tests: Vendor MIB Trees
"""

import unittest
from netmonitor.protocols.mibs.trees.cisco_catalyst_tree import CiscoCatalystMIBTree


class TestVendorMIBTrees(unittest.TestCase):
    def test_cisco_catalyst_root_oid(self):
        self.assertEqual(CiscoCatalystMIBTree.ROOT_OID, "1.3.6.1.4.1.9.9")

    def test_cisco_catalyst_table_lookup(self):
        col = CiscoCatalystMIBTree.get_table_1_column(1)
        self.assertIsNotNone(col)
        self.assertIn("symbol", col)

    def test_cisco_catalyst_map_size(self):
        self.assertGreater(len(CiscoCatalystMIBTree.OID_TABLE_MAP), 50)


if __name__ == '__main__':
    unittest.main()
