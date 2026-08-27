# NetMon Installation & Dependency Guide

This guide details all environment prerequisites, manifest files, lockfiles, and step-by-step installation instructions for the NetMon Enterprise Platform.

---

## 1. Prerequisites
* **Python Runtime**: Python 3.10, 3.11, or 3.12
* **Package Managers**: `poetry` (>= 1.8.0) or standard `pip` (>= 22.0)
* **OS Support**: Linux (Ubuntu 20.04+, RHEL 8+, Debian 11+), macOS (12+), Windows (10/11 / Server 2019+)

---

## 2. Manifests & Lockfiles Included

NetMon includes locked, deterministic dependency manifests:
* `pyproject.toml` (PEP 518/621 Standard Package Manifest)
* `poetry.lock` (Deterministic Poetry Lockfile)
* `package.json` & `package-lock.json` (Web UI Asset Manifest & Lockfile)
* `setup.py` (Setuptools Build Script)

---

## 3. Installation Methods

### Option A: Installation using Poetry (Recommended)
```bash
# 1. Install Poetry if not already installed
curl -sSL https://install.python-poetry.org | python3 -

# 2. Clone the repository
git clone https://github.com/Kusuma-Podili/NetMon.git
cd NetMon

# 3. Install locked dependencies from poetry.lock
poetry install

# 4. Launch NetMon with virtual lab simulator
poetry run python -m netmonitor start --with-simulator --port 8080
```

### Option B: Standard Virtual Environment & Pip
```bash
# 1. Create and activate a Python virtual environment
python -m venv .venv
# On Linux/macOS:
source .venv/bin/activate
# On Windows (PowerShell):
.venv\Scripts\Activate.ps1

# 2. Install editable package
pip install -e .

# 3. Run test suites
python -m unittest discover -s tests -p "test_*.py" -v

# 4. Launch the application
python -m netmonitor start --with-simulator --port 8080
```

### Option C: Containerized Deployment (Docker / Docker Compose)
```bash
# Build and run NetMon core and simulator containers
docker-compose up -d --build

# View logs
docker-compose logs -f
```

---

## 4. Verifying Installation
Access the health check endpoint:
```bash
curl http://localhost:8080/api/v1/system/health
```
Expected response:
```json
{"status": "healthy", "app": "NetMonitor Enterprise", "version": "2.4.0"}
```
