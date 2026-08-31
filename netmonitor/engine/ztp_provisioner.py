"""
NetMonitor Zero-Touch Provisioning (ZTP) & Bare-Metal Bootstrapping
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Automates day-0 bare-metal onboarding via DHCP Option 66/67 and Python/REST boot scripts
for Cisco POAP, Arista Aboot ZTP, and Juniper Zeroize autoinstall.
"""

from __future__ import annotations
import json
from typing import Dict, Any, List, Optional


class ZTPProvisioner:
    DEFAULT_BOOT_PORT = 69  # TFTP port for initial kernel/image pull

    @staticmethod
    def generate_cisco_poap_script(target_hostname: str, mgmt_ip: str, mgmt_gateway: str) -> str:
        return f"""# Python POAP Script for {target_hostname}
import cisco

config = '''
hostname {target_hostname}
interface GigabitEthernet0/0
  ip address {mgmt_ip} 255.255.255.0
  no shutdown
ip route 0.0.0.0 0.0.0.0 {mgmt_gateway}
'''
cisco.ci_exec(config)
"""

    @staticmethod
    def generate_arista_ztp_script(target_hostname: str, mgmt_ip: str, mgmt_gateway: str) -> str:
        return f"""#!/usr/bin/env python
# Arista EOS ZTP Bootstrap for {target_hostname}
import os

eos_config = \"\"\"
hostname {target_hostname}
interface Management1
   ip address {mgmt_ip}/24
ip route 0.0.0.0/0 {mgmt_gateway}
\"\"\"
with open('/mnt/flash/startup-config', 'w') as fp:
    fp.write(eos_config)
"""
