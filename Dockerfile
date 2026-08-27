# NetMonitor Core Container
FROM python:3.11-slim

WORKDIR /app

# Install system utilities (libpcap-dev for raw sockets if needed)
RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc \
    iputils-ping \
    tcpdump \
    && rm -rf /var/lib/apt/lists/*

# Copy project files
COPY pyproject.toml setup.py README.md LICENSE /app/
COPY netmonitor /app/netmonitor

# Install netmonitor
RUN pip install --no-cache-dir -e .

# Expose HTTP web/API, SNMP, NetFlow, sFlow, IPFIX, Syslog
EXPOSE 8080 161/udp 2055/udp 6343/udp 4739/udp 514/udp

ENV NETMONITOR_PORT=8080
ENV NETMONITOR_DATA_DIR=/app/data

# Start NetMonitor Core
CMD ["python", "-m", "netmonitor.cli", "start", "--port", "8080"]
