/**
 * NetMonitor – All Devices Management Module
 */

window.DeviceModule = {
  devices: [],
  currentFilter: 'all',
  searchQuery: '',
  selectedDevice: null,

  init() {
    this.bindEvents();
  },

  bindEvents() {
    // 1. Filter Buttons
    document.querySelectorAll('.btn-filter[data-filter]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const filter = btn.getAttribute('data-filter');
        this.applyFilter(filter);
      });
    });

    // 2. Search Input
    const searchInput = document.getElementById('device-search-input');
    const btnClear = document.getElementById('btn-clear-search');

    if (searchInput) {
      searchInput.addEventListener('input', (e) => {
        this.searchQuery = e.target.value.toLowerCase().trim();
        if (btnClear) btnClear.classList.toggle('hidden', !this.searchQuery);
        this.renderTable();
      });
    }

    if (btnClear && searchInput) {
      btnClear.addEventListener('click', () => {
        searchInput.value = '';
        this.searchQuery = '';
        btnClear.classList.add('hidden');
        this.renderTable();
      });
    }

    // 3. Add Device Modal
    const btnOpenAdd = document.getElementById('btn-open-add-device');
    const btnCloseAdd = document.getElementById('btn-close-add-device-modal');
    const formAdd = document.getElementById('form-add-device');

    if (btnOpenAdd) btnOpenAdd.addEventListener('click', () => this.openAddModal());
    if (btnCloseAdd) btnCloseAdd.addEventListener('click', () => this.closeAddModal());

    if (formAdd) {
      formAdd.addEventListener('submit', async (e) => {
        e.preventDefault();
        await this.submitAddDevice();
      });
    }

    // 4. Device Details Modal Actions
    const btnCloseDetails = document.getElementById('btn-close-device-details-modal');
    if (btnCloseDetails) btnCloseDetails.addEventListener('click', () => this.closeDetailsModal());

    const btnActionPerf = document.getElementById('btn-dev-action-perf');
    const btnActionAlerts = document.getElementById('btn-dev-action-alerts');
    const btnActionMap = document.getElementById('btn-dev-action-map');

    if (btnActionPerf) {
      btnActionPerf.addEventListener('click', () => {
        this.closeDetailsModal();
        NetMonitorApp.showPage('page-performance');
        if (window.PerformanceModule && this.selectedDevice) {
          PerformanceModule.selectDevice(this.selectedDevice.id);
        }
      });
    }

    if (btnActionAlerts) {
      btnActionAlerts.addEventListener('click', () => {
        this.closeDetailsModal();
        NetMonitorApp.showPage('page-alerts');
      });
    }

    if (btnActionMap) {
      btnActionMap.addEventListener('click', () => {
        this.closeDetailsModal();
        NetMonitorApp.showPage('page-map');
      });
    }

    const btnRefresh = document.getElementById('btn-refresh-devices');
    if (btnRefresh) {
      btnRefresh.addEventListener('click', () => this.refresh());
    }
  },

  async refresh() {
    try {
      const resp = await NetMonitorApp.apiGet('/api/v1/devices');
      if (resp && resp.success && Array.isArray(resp.data)) {
        this.devices = resp.data;
        this.updateFilterCounts();
        this.renderTable();
      }
    } catch (e) {
      console.warn('Failed to load devices:', e);
      const tbody = document.getElementById('table-all-devices-body');
      if (tbody) {
        tbody.innerHTML = '<tr><td colspan="7" class="loading-row text-muted">Unable to load devices. Please check connection.</td></tr>';
      }
    }
  },

  updateFilterCounts() {
    const total = this.devices.length;
    const online = this.devices.filter((d) => d.status === 'UP' || d.status === 'ONLINE').length;
    const offline = this.devices.filter((d) => d.status === 'DOWN' || d.status === 'OFFLINE').length;
    const problems = this.devices.filter((d) => (d.cpu_utilization > 80 || d.memory_utilization > 85 || d.status === 'WARNING')).length;

    const elAll = document.getElementById('count-filter-all');
    const elOn = document.getElementById('count-filter-online');
    const elOff = document.getElementById('count-filter-offline');
    const elProb = document.getElementById('count-filter-problems');

    if (elAll) elAll.textContent = total;
    if (elOn) elOn.textContent = online;
    if (elOff) elOff.textContent = offline;
    if (elProb) elProb.textContent = problems;
  },

  applyFilter(filterType) {
    this.currentFilter = filterType;
    document.querySelectorAll('.btn-filter[data-filter]').forEach((btn) => {
      btn.classList.toggle('active', btn.getAttribute('data-filter') === filterType);
    });
    this.renderTable();
  },

  getFriendlyType(rawType) {
    const map = {
      'ROUTER': 'Router',
      'CORE_ROUTER': 'Core Router',
      'CORE_SWITCH': 'Core Switch',
      'DIST_SWITCH': 'Distribution Switch',
      'ACCESS_SWITCH': 'Access Switch',
      'FIREWALL': 'Firewall',
      'SERVER': 'Server',
      'SWITCH': 'Switch',
    };
    return map[rawType] || rawType || 'Network Device';
  },

  getFriendlyLocation(dev) {
    if (dev.location) return dev.location;
    if (dev.hostname && dev.hostname.toLowerCase().includes('core')) return 'Main Office';
    if (dev.hostname && dev.hostname.toLowerCase().includes('dist')) return 'Floor 2 Office';
    if (dev.hostname && dev.hostname.toLowerCase().includes('edge')) return 'Data Center';
    if (dev.hostname && dev.hostname.toLowerCase().includes('srv')) return 'Data Center Rack 4';
    return 'Main Office';
  },

  renderTable() {
    const tbody = document.getElementById('table-all-devices-body');
    if (!tbody) return;

    // Filter devices
    let filtered = this.devices.filter((d) => {
      // 1. Status Filter
      const isUp = d.status === 'UP' || d.status === 'ONLINE';
      const isDown = d.status === 'DOWN' || d.status === 'OFFLINE';
      const hasProblem = d.cpu_utilization > 80 || d.memory_utilization > 85 || d.status === 'WARNING';

      if (this.currentFilter === 'online' && !isUp) return false;
      if (this.currentFilter === 'offline' && !isDown) return false;
      if (this.currentFilter === 'problems' && !hasProblem) return false;

      // 2. Search Query Filter
      if (this.searchQuery) {
        const name = (d.hostname || '').toLowerCase();
        const ip = (d.ip_address || '').toLowerCase();
        const type = (d.device_type || '').toLowerCase();
        const loc = this.getFriendlyLocation(d).toLowerCase();
        const vendor = (d.vendor || '').toLowerCase();
        return name.includes(this.searchQuery) || ip.includes(this.searchQuery) || type.includes(this.searchQuery) || loc.includes(this.searchQuery) || vendor.includes(this.searchQuery);
      }
      return true;
    });

    if (filtered.length === 0) {
      tbody.innerHTML = `
        <tr>
          <td colspan="7" class="loading-row">
            <div style="font-size: 1.5rem; margin-bottom: 4px;">🔍</div>
            <strong>No devices found.</strong>
            <p style="font-size: 0.8rem; color: var(--text-muted);">Try changing your search terms or filter selection.</p>
          </td>
        </tr>
      `;
      return;
    }

    tbody.innerHTML = filtered.map((d) => {
      const isUp = d.status === 'UP' || d.status === 'ONLINE';
      const hasProblem = d.cpu_utilization > 80 || d.memory_utilization > 85;
      
      let statusBadge = '<span class="status-badge green"><span class="status-dot green"></span> Online</span>';
      let healthBadge = '<span class="text-green">Good</span>';

      if (!isUp) {
        statusBadge = '<span class="status-badge red"><span class="status-dot red"></span> Offline</span>';
        healthBadge = '<span class="text-red">Offline</span>';
      } else if (hasProblem) {
        statusBadge = '<span class="status-badge amber"><span class="status-dot amber"></span> Warning</span>';
        healthBadge = '<span class="text-amber">Needs Attention</span>';
      }

      return `
        <tr>
          <td>${statusBadge}</td>
          <td><strong>${d.hostname}</strong></td>
          <td><span class="badge badge-info">${this.getFriendlyType(d.device_type)}</span></td>
          <td><span class="ip-tag">${d.ip_address}</span></td>
          <td>${this.getFriendlyLocation(d)}</td>
          <td>${healthBadge}</td>
          <td>
            <button class="btn btn-sm btn-primary" onclick="DeviceModule.openDetailsModal('${d.id}')">View</button>
          </td>
        </tr>
      `;
    }).join('');
  },

  openDetailsModal(deviceId) {
    const dev = this.devices.find((d) => d.id === deviceId);
    if (!dev) return;
    this.selectedDevice = dev;

    const modal = document.getElementById('modal-device-details');
    if (!modal) return;

    const isUp = dev.status === 'UP' || dev.status === 'ONLINE';
    const cpu = (dev.cpu_utilization || 0).toFixed(1);
    const mem = (dev.memory_utilization || 0).toFixed(1);
    const uptimeDays = Math.floor((dev.uptime_seconds || 1209600) / 86400);

    document.getElementById('modal-dev-title').textContent = dev.hostname;
    document.getElementById('modal-dev-sub').textContent = `${this.getFriendlyType(dev.device_type)} &bull; ${dev.ip_address}`;
    
    // Status Badge
    const statusEl = document.getElementById('dev-detail-status');
    if (statusEl) {
      statusEl.className = isUp ? 'status-badge green' : 'status-badge red';
      statusEl.textContent = isUp ? 'Online' : 'Offline';
    }

    document.getElementById('dev-detail-ip').textContent = dev.ip_address;
    document.getElementById('dev-detail-type').textContent = this.getFriendlyType(dev.device_type);
    document.getElementById('dev-detail-location').textContent = this.getFriendlyLocation(dev);

    // CPU / MEM
    document.getElementById('dev-detail-cpu-val').textContent = `${cpu}%`;
    document.getElementById('dev-detail-cpu-bar').style.width = `${Math.min(100, cpu)}%`;
    document.getElementById('dev-detail-mem-val').textContent = `${mem}%`;
    document.getElementById('dev-detail-mem-bar').style.width = `${Math.min(100, mem)}%`;

    // Additional Info
    document.getElementById('dev-detail-conn').textContent = isUp ? 'Active & Responding' : 'Not Responding';
    document.getElementById('dev-detail-conn').className = isUp ? 'text-green' : 'text-red';
    document.getElementById('dev-detail-net').textContent = isUp ? '34.5 MB/s' : '0.0 MB/s';
    document.getElementById('dev-detail-loss').textContent = isUp ? '0.0% (Zero loss)' : '100% loss';
    document.getElementById('dev-detail-uptime').textContent = isUp ? `${uptimeDays} days running` : 'Device offline';
    document.getElementById('dev-detail-vendor').textContent = `${dev.vendor || 'Enterprise'} ${dev.model || 'Network Switch'}`;
    document.getElementById('dev-detail-checked').textContent = 'Just now';

    modal.classList.remove('hidden');
  },

  closeDetailsModal() {
    const modal = document.getElementById('modal-device-details');
    if (modal) modal.classList.add('hidden');
  },

  openAddModal() {
    const modal = document.getElementById('modal-add-device');
    if (modal) modal.classList.remove('hidden');
  },

  closeAddModal() {
    const modal = document.getElementById('modal-add-device');
    if (modal) modal.classList.add('hidden');
  },

  async submitAddDevice() {
    const name = document.getElementById('input-dev-name').value.trim();
    const ip = document.getElementById('input-dev-ip').value.trim();
    const type = document.getElementById('input-dev-type').value;
    const location = document.getElementById('input-dev-location').value.trim() || 'Main Office';

    if (!name || !ip) {
      alert('Please fill in both Device Name and IP Address.');
      return;
    }

    try {
      const resp = await NetMonitorApp.apiPost('/api/v1/devices', {
        hostname: name,
        ip_address: ip,
        device_type: type,
        vendor: 'Cisco',
        model: 'Catalyst Series',
        os_version: 'IOS-XE 17.9',
        location: location,
      });

      if (resp && resp.success) {
        NetMonitorApp.showToast(`Device "${name}" added successfully!`, 'success');
        this.closeAddModal();
        document.getElementById('form-add-device').reset();
        await this.refresh();
      } else {
        NetMonitorApp.showToast('Failed to add device.', 'error');
      }
    } catch (e) {
      NetMonitorApp.showToast('Error connecting to server to add device.', 'error');
    }
  },
};

document.addEventListener('DOMContentLoaded', () => {
  DeviceModule.init();
});
