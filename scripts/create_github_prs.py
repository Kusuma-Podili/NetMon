#!/usr/bin/env python3
"""
NetMon Automated GitHub Pull Request Creator & Merger
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Automatically creates and merges PRs via GitHub REST API for all feature branches.
"""

import sys
import json
import urllib.request
import urllib.error

REPO_OWNER = "Kusuma-Podili"
REPO_NAME = "NetMon"

PULL_REQUESTS = [
    {
        "title": "feat(protocols): Enhanced L2-L7 protocol dissection and bitfield codecs",
        "head": "feature/packet-dissection-engine",
        "base": "main",
        "body": "Implements binary dissectors for BGP, OSPF, ISIS, EIGRP, VRRP, LACP, and Spanning Tree.",
    },
    {
        "title": "feat(ml): Real-time 1D Kalman filter and ARIMA time-series anomaly forecasting",
        "head": "feature/ml-anomaly-forecasting",
        "base": "main",
        "body": "Adds Kalman filter telemetry noise reduction and ARIMA trend forecasting.",
    },
    {
        "title": "feat(compliance): Multi-framework compliance audit runner for NIST, DISA-STIG, and PCI-DSS",
        "head": "feature/compliance-audit-benchmarks",
        "base": "main",
        "body": "Adds automated configuration compliance scoring across CIS, NIST SP 800-53, and DISA-STIG.",
    },
    {
        "title": "feat(analytics): PageRank and Degree Centrality graph algorithms for topology",
        "head": "feature/enterprise-dashboard-analytics",
        "base": "main",
        "body": "Implements graph centrality analytics and capacity planning regression models.",
    },
    {
        "title": "feat(multicast): IGMPv1-v3 and MLD group membership tracker",
        "head": "feature/multicast-igmp-mld-analyzer",
        "base": "main",
        "body": "Tracks multicast group membership (*, G) and (S, G) states across VLANs.",
    },
    {
        "title": "feat(evpn): BGP EVPN Route Types 1-5 and Datacenter VXLAN fabric analyzer",
        "head": "feature/bgp-evpn-vxlan-fabric",
        "base": "main",
        "body": "Decodes RFC 7432 BGP EVPN Route Types 1 through 5 and 24-bit VNI overlays.",
    },
    {
        "title": "feat(analytics): IP SLA jitter prober and Mean Opinion Score (MOS) calculator",
        "head": "feature/synthetic-jitter-sla-prober",
        "base": "main",
        "body": "Calculates ITU-T G.107 E-Model MOS and latency jitter metrics.",
    },
    {
        "title": "feat(remediation): Closed-loop automated network remediation and auto-quarantine",
        "head": "feature/automated-remediation-engine",
        "base": "main",
        "body": "Executes policy-driven port shutdown and dynamic ACL IP isolation.",
    },
    {
        "title": "feat(pcapng): PCAPNG multi-interface packet capture writer and export engine",
        "head": "feature/pcapng-dissection-exporter",
        "base": "main",
        "body": "Generates IETF standard PCAPNG binary capture files with nanosecond timestamps.",
    },
]


def create_and_merge_prs(token: str):
    headers = {
        "Authorization": f"token {token}",
        "Accept": "application/vnd.github.v3+json",
        "User-Agent": "NetMon-Automation",
    }

    for pr_info in PULL_REQUESTS:
        print(f"Creating PR: {pr_info['title']} ({pr_info['head']} -> {pr_info['base']})...")
        url = f"https://api.github.com/repos/{REPO_OWNER}/{REPO_NAME}/pulls"
        req = urllib.request.Request(
            url,
            data=json.dumps(pr_info).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        try:
            with urllib.request.urlopen(req) as resp:
                data = json.loads(resp.read().decode())
                pr_number = data["number"]
                print(f"  [+] Created PR #{pr_number} successfully.")

                # Merge PR
                merge_url = f"https://api.github.com/repos/{REPO_OWNER}/{REPO_NAME}/pulls/{pr_number}/merge"
                merge_req = urllib.request.Request(
                    merge_url,
                    data=json.dumps({"merge_method": "merge"}).encode("utf-8"),
                    headers=headers,
                    method="PUT",
                )
                with urllib.request.urlopen(merge_req) as m_resp:
                    print(f"  [+] Merged and Closed PR #{pr_number}.")
        except urllib.error.HTTPError as e:
            err_msg = e.read().decode()
            print(f"  [-] HTTP {e.code}: {err_msg}")
        except Exception as e:
            print(f"  [-] Error: {e}")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python scripts/create_github_prs.py <GITHUB_PERSONAL_ACCESS_TOKEN>")
        sys.exit(1)
    create_and_merge_prs(sys.argv[1])
