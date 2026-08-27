"""
Unit Tests: Extended Enterprise MIB Catalogs
"""

import unittest
from netmonitor.protocols.mibs.rmon_mib import RMON_MIB_OIDS
from netmonitor.protocols.mibs.entity_mib import ENTITY_MIB_OIDS
from netmonitor.protocols.mibs.bridge_mib import BRIDGE_MIB_OIDS
from netmonitor.protocols.mibs.ipv6_mib import IPV6_MIB_OIDS
from netmonitor.protocols.mibs.radius_mib import RADIUS_MIB_OIDS
from netmonitor.protocols.mibs.disman_ping_mib import DISMAN_PING_MIB_OIDS
from netmonitor.protocols.mibs.mpls_std_mib import MPLS_STD_MIB_OIDS
from netmonitor.protocols.mibs.isis_mib import ISIS_MIB_OIDS
from netmonitor.protocols.mibs.juniper_vendor_mib import JUNIPER_MIB_OIDS
from netmonitor.protocols.mibs.arista_vendor_mib import ARISTA_MIB_OIDS

class TestExtendedMIBCatalogs(unittest.TestCase):
    def test_rmon_mibs(self):
        self.assertGreater(len(RMON_MIB_OIDS), 10)
    def test_entity_mibs(self):
        self.assertGreater(len(ENTITY_MIB_OIDS), 5)
    def test_bridge_mibs(self):
        self.assertGreater(len(BRIDGE_MIB_OIDS), 5)
    def test_ipv6_mibs(self):
        self.assertGreater(len(IPV6_MIB_OIDS), 5)
    def test_vendor_mibs(self):
        self.assertGreater(len(JUNIPER_MIB_OIDS), 5)
        self.assertGreater(len(ARISTA_MIB_OIDS), 5)

if __name__ == '__main__':
    unittest.main()
