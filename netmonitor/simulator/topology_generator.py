"""
NetMonitor Enterprise Topology Generator
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Generates a realistic 3-tier enterprise campus & datacenter topology:
- Core Layer: core-sw01, core-sw02 (100 Gbps Backbone)
- Distribution Layer: dist-sw01, dist-sw02, dist-sw03, dist-sw04 (40 Gbps Aggregate)
- Access Layer: acc-sw01 .. acc-sw08 (10 Gbps Top-of-Rack / IDF)
- Edge Layer: edge-rtr01, edge-rtr02, fw-perimeter01
- Server Endpoints: srv-db-cluster, srv-k8s-master, srv-web-app01, srv-storage-san
"""

from __future__ import annotations
from typing import List, Tuple
from netmonitor.storage.models import DeviceModel, InterfaceModel, TopologyLinkModel, IPBlockModel, IPAddressModel


class EnterpriseTopologyGenerator:
    @staticmethod
    def generate_devices_and_links() -> Tuple[List[DeviceModel], List[InterfaceModel], List[TopologyLinkModel]]:
        devices: List[DeviceModel] = [
            # Edge Routers & Firewalls (Layer 4)
            DeviceModel(
                id="dev-edge-rtr01",
                hostname="edge-rtr01.corp.net",
                ip_address="10.254.0.1",
                device_type="router",
                vendor="Cisco",
                model="ASR 1001-X",
                os_version="IOS-XE 17.6.1",
                layer=4,
                location="Edge Gateway Cage",
                rack_position="Rack-01-U40",
            ),
            DeviceModel(
                id="dev-edge-rtr02",
                hostname="edge-rtr02.corp.net",
                ip_address="10.254.0.2",
                device_type="router",
                vendor="Juniper",
                model="MX204",
                os_version="Junos 21.4R1",
                layer=4,
                location="Edge Gateway Cage",
                rack_position="Rack-01-U38",
            ),
            DeviceModel(
                id="dev-fw-perim01",
                hostname="fw-perimeter01.corp.net",
                ip_address="10.254.0.254",
                device_type="firewall",
                vendor="Palo Alto",
                model="PA-3260",
                os_version="PAN-OS 10.2.3",
                layer=4,
                location="Edge Security Cage",
                rack_position="Rack-01-U36",
            ),
            # Core Switches (Layer 3)
            DeviceModel(
                id="dev-core-sw01",
                hostname="core-sw01.corp.net",
                ip_address="10.0.0.1",
                device_type="core_switch",
                vendor="Cisco",
                model="Catalyst 9600",
                os_version="IOS-XE 17.6.3",
                layer=3,
                location="Core Datacenter A",
                rack_position="Rack-02-U20",
            ),
            DeviceModel(
                id="dev-core-sw02",
                hostname="core-sw02.corp.net",
                ip_address="10.0.0.2",
                device_type="core_switch",
                vendor="Arista",
                model="7050SX3-48YC8",
                os_version="EOS 4.28.1F",
                layer=3,
                location="Core Datacenter B",
                rack_position="Rack-03-U20",
            ),
            # Distribution Switches (Layer 2)
            DeviceModel(
                id="dev-dist-sw01",
                hostname="dist-sw01.corp.net",
                ip_address="10.1.0.1",
                device_type="dist_switch",
                vendor="Cisco",
                model="Catalyst 9500",
                os_version="IOS-XE 17.3.3",
                layer=2,
                location="Building 1 Aggregation",
                rack_position="Rack-04-U15",
            ),
            DeviceModel(
                id="dev-dist-sw02",
                hostname="dist-sw02.corp.net",
                ip_address="10.1.0.2",
                device_type="dist_switch",
                vendor="Cisco",
                model="Catalyst 9500",
                os_version="IOS-XE 17.3.3",
                layer=2,
                location="Building 2 Aggregation",
                rack_position="Rack-05-U15",
            ),
            DeviceModel(
                id="dev-dist-sw03",
                hostname="dist-sw03.corp.net",
                ip_address="10.1.0.3",
                device_type="dist_switch",
                vendor="Arista",
                model="7050TX3-48C8",
                os_version="EOS 4.28.1F",
                layer=2,
                location="Datacenter Pod 1 Aggregation",
                rack_position="Rack-06-U15",
            ),
            # Access Switches (Layer 1)
            DeviceModel(
                id="dev-acc-sw01",
                hostname="acc-sw01.corp.net",
                ip_address="10.2.1.1",
                device_type="access_switch",
                vendor="Cisco",
                model="Catalyst 9300",
                os_version="IOS-XE 17.3.1",
                layer=1,
                location="Floor 1 IDF-A",
                rack_position="Rack-10-U10",
            ),
            DeviceModel(
                id="dev-acc-sw02",
                hostname="acc-sw02.corp.net",
                ip_address="10.2.1.2",
                device_type="access_switch",
                vendor="Cisco",
                model="Catalyst 9300",
                os_version="IOS-XE 17.3.1",
                layer=1,
                location="Floor 2 IDF-B",
                rack_position="Rack-11-U10",
            ),
            DeviceModel(
                id="dev-acc-sw03",
                hostname="acc-sw03.corp.net",
                ip_address="10.2.2.1",
                device_type="access_switch",
                vendor="Cisco",
                model="Catalyst 9200",
                os_version="IOS-XE 17.3.1",
                layer=1,
                location="Floor 3 IDF-C",
                rack_position="Rack-12-U10",
            ),
            DeviceModel(
                id="dev-acc-sw04",
                hostname="acc-sw04.corp.net",
                ip_address="10.2.2.2",
                device_type="access_switch",
                vendor="Cisco",
                model="Catalyst 9200",
                os_version="IOS-XE 17.3.1",
                layer=1,
                location="Floor 4 IDF-D",
                rack_position="Rack-13-U10",
            ),
            # Servers (Layer 1)
            DeviceModel(
                id="dev-srv-db01",
                hostname="srv-db-cluster01.corp.net",
                ip_address="10.50.1.10",
                device_type="server",
                vendor="Dell",
                model="PowerEdge R750",
                os_version="RHEL 9.2",
                layer=1,
                location="Database Cage A",
                rack_position="Rack-20-U05",
            ),
            DeviceModel(
                id="dev-srv-k8s01",
                hostname="srv-k8s-master01.corp.net",
                ip_address="10.50.1.20",
                device_type="server",
                vendor="HPE",
                model="ProLiant DL380 Gen10",
                os_version="Ubuntu 22.04 LTS",
                layer=1,
                location="K8s Compute Rack",
                rack_position="Rack-21-U05",
            ),
            DeviceModel(
                id="dev-srv-web01",
                hostname="srv-web-frontend01.corp.net",
                ip_address="10.50.1.30",
                device_type="server",
                vendor="Supermicro",
                model="SuperServer 1029P",
                os_version="Debian 12",
                layer=1,
                location="Web DMZ Rack",
                rack_position="Rack-22-U05",
            ),
        ]

        # Generate Interfaces
        interfaces: List[InterfaceModel] = []
        for dev in devices:
            for i in range(1, 9):
                if_speed = 100000000000 if dev.layer == 3 else (40000000000 if dev.layer == 2 else 10000000000)
                iface = InterfaceModel(
                    id=f"if-{dev.id[:8]}-port{i}",
                    device_id=dev.id,
                    if_index=i,
                    if_name=f"HundredGigE0/{i}" if dev.layer == 3 else (f"FortyGigE0/{i}" if dev.layer == 2 else f"GigabitEthernet0/{i}"),
                    if_alias=f"Port-{i} Connection",
                    if_speed=if_speed,
                    if_mac=f"00:50:56:{i:02x}:{dev.layer:02x}:01",
                    if_ip_address=dev.ip_address if i == 1 else "",
                    admin_status="UP",
                    oper_status="UP",
                )
                interfaces.append(iface)

        # Generate Links
        links: List[TopologyLinkModel] = [
            # Edge to Core
            TopologyLinkModel(
                id="link-edge01-core01",
                source_device_id="dev-edge-rtr01",
                source_interface="HundredGigE0/1",
                target_device_id="dev-core-sw01",
                target_interface="HundredGigE0/1",
                link_type="fiber",
                speed_bps=100000000000,
                latency_ms=0.1,
            ),
            TopologyLinkModel(
                id="link-edge02-core02",
                source_device_id="dev-edge-rtr02",
                source_interface="HundredGigE0/1",
                target_device_id="dev-core-sw02",
                target_interface="HundredGigE0/1",
                link_type="fiber",
                speed_bps=100000000000,
                latency_ms=0.1,
            ),
            # Core Interconnect
            TopologyLinkModel(
                id="link-core01-core02",
                source_device_id="dev-core-sw01",
                source_interface="HundredGigE0/8",
                target_device_id="dev-core-sw02",
                target_interface="HundredGigE0/8",
                link_type="fiber",
                speed_bps=100000000000,
                latency_ms=0.05,
            ),
            # Core to Dist
            TopologyLinkModel(
                id="link-core01-dist01",
                source_device_id="dev-core-sw01",
                source_interface="FortyGigE0/2",
                target_device_id="dev-dist-sw01",
                target_interface="FortyGigE0/1",
                link_type="fiber",
                speed_bps=40000000000,
                latency_ms=0.2,
            ),
            TopologyLinkModel(
                id="link-core02-dist02",
                source_device_id="dev-core-sw02",
                source_interface="FortyGigE0/2",
                target_device_id="dev-dist-sw02",
                target_interface="FortyGigE0/1",
                link_type="fiber",
                speed_bps=40000000000,
                latency_ms=0.2,
            ),
            TopologyLinkModel(
                id="link-core01-dist03",
                source_device_id="dev-core-sw01",
                source_interface="FortyGigE0/3",
                target_device_id="dev-dist-sw03",
                target_interface="FortyGigE0/1",
                link_type="fiber",
                speed_bps=40000000000,
                latency_ms=0.2,
            ),
            # Dist to Access
            TopologyLinkModel(
                id="link-dist01-acc01",
                source_device_id="dev-dist-sw01",
                source_interface="GigabitEthernet0/2",
                target_device_id="dev-acc-sw01",
                target_interface="GigabitEthernet0/1",
                link_type="ethernet",
                speed_bps=10000000000,
                latency_ms=0.4,
            ),
            TopologyLinkModel(
                id="link-dist01-acc02",
                source_device_id="dev-dist-sw01",
                source_interface="GigabitEthernet0/3",
                target_device_id="dev-acc-sw02",
                target_interface="GigabitEthernet0/1",
                link_type="ethernet",
                speed_bps=10000000000,
                latency_ms=0.4,
            ),
            TopologyLinkModel(
                id="link-dist02-acc03",
                source_device_id="dev-dist-sw02",
                source_interface="GigabitEthernet0/2",
                target_device_id="dev-acc-sw03",
                target_interface="GigabitEthernet0/1",
                link_type="ethernet",
                speed_bps=10000000000,
                latency_ms=0.4,
            ),
            TopologyLinkModel(
                id="link-dist02-acc04",
                source_device_id="dev-dist-sw02",
                source_interface="GigabitEthernet0/3",
                target_device_id="dev-acc-sw04",
                target_interface="GigabitEthernet0/1",
                link_type="ethernet",
                speed_bps=10000000000,
                latency_ms=0.4,
            ),
            # Dist to Servers
            TopologyLinkModel(
                id="link-dist03-srv-db",
                source_device_id="dev-dist-sw03",
                source_interface="GigabitEthernet0/2",
                target_device_id="dev-srv-db01",
                target_interface="GigabitEthernet0/1",
                link_type="ethernet",
                speed_bps=10000000000,
                latency_ms=0.3,
            ),
            TopologyLinkModel(
                id="link-dist03-srv-k8s",
                source_device_id="dev-dist-sw03",
                source_interface="GigabitEthernet0/3",
                target_device_id="dev-srv-k8s01",
                target_interface="GigabitEthernet0/1",
                link_type="ethernet",
                speed_bps=10000000000,
                latency_ms=0.3,
            ),
            TopologyLinkModel(
                id="link-dist03-srv-web",
                source_device_id="dev-dist-sw03",
                source_interface="GigabitEthernet0/4",
                target_device_id="dev-srv-web01",
                target_interface="GigabitEthernet0/1",
                link_type="ethernet",
                speed_bps=10000000000,
                latency_ms=0.3,
            ),
        ]

        return devices, interfaces, links

    @staticmethod
    def generate_ipam_blocks() -> Tuple[List[IPBlockModel], List[IPAddressModel]]:
        blocks = [
            IPBlockModel(
                id="block-corp-dc",
                network_address="10.0.0.0",
                cidr=16,
                name="Corporate Datacenter Supernet",
                vlan_id=1,
                total_addresses=65536,
                allocated_addresses=240,
                description="Core DC Infrastructure",
            ),
            IPBlockModel(
                id="block-edge-infra",
                network_address="10.254.0.0",
                cidr=24,
                name="Edge Routers & Perimeter Firewalls",
                vlan_id=999,
                parent_block_id="block-corp-dc",
                total_addresses=256,
                allocated_addresses=10,
                description="BGP Transit & Public Gateway",
            ),
            IPBlockModel(
                id="block-campus-wifi",
                network_address="192.168.10.0",
                cidr=24,
                name="Campus Employee WiFi",
                vlan_id=200,
                total_addresses=256,
                allocated_addresses=180,
                description="DHCP Corporate Wireless LAN",
            ),
        ]

        addresses = [
            IPAddressModel(
                id="addr-01",
                block_id="block-corp-dc",
                ip_address="10.0.0.1",
                mac_address="00:50:56:01:03:01",
                hostname="core-sw01.corp.net",
                status="STATIC",
                assigned_to="Core Switch A",
            ),
            IPAddressModel(
                id="addr-02",
                block_id="block-corp-dc",
                ip_address="10.0.0.2",
                mac_address="00:50:56:02:03:01",
                hostname="core-sw02.corp.net",
                status="STATIC",
                assigned_to="Core Switch B",
            ),
            IPAddressModel(
                id="addr-03",
                block_id="block-corp-dc",
                ip_address="10.50.1.10",
                mac_address="00:50:56:01:01:01",
                hostname="srv-db-cluster01.corp.net",
                status="STATIC",
                assigned_to="PostgreSQL Cluster Master",
            ),
        ]

        return blocks, addresses
