#!/usr/bin/env python3
"""
NetMonitor Setup Configuration
"""

from setuptools import setup, find_packages
import os

with open("README.md", "r", encoding="utf-8") as fh:
    long_description = fh.read()

setup(
    name="netmonitor",
    version="2.4.0",
    author="NetMonitor Core Team",
    author_email="dev@netmonitor.io",
    description="Enterprise Network Monitoring and Management Platform",
    long_description=long_description,
    long_description_content_type="text/markdown",
    url="https://github.com/netmonitor-org/netmonitor",
    packages=find_packages(exclude=["tests*", "docs*"]),
    license="Proprietary",
    include_package_data=True,
    classifiers=[
        "Development Status :: 5 - Production/Stable",
        "Intended Audience :: System Administrators",
        "License :: Other/Proprietary License",
        "Operating System :: OS Independent",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Programming Language :: Python :: 3.12",
        "Topic :: System :: Networking :: Monitoring",
    ],
    python_requires=">=3.10",
    entry_points={
        "console_scripts": [
            "netmonitor=netmonitor.cli.netmonitor_cli:main",
        ],
    },
)
