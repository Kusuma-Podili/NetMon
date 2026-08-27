/**
 * NetMonitor Web Application Core Bootstrap & Router
 */

const NetMonitorApp = {
  activeTab: 'tab-dashboard',
  refreshIntervalMs: 5000,
  refreshTimer: null,

  async init() {
    console.log('Initializing NetMonitor Enterprise Platform...');
    this.bindNavigation();
    this.bindSimulatorModal();

    // Initial page load for modules
    await this.refreshData();

    // Start auto-sync loop
    this.refreshTimer = setInterval(() => {
      this.refreshData();
    }, this.refreshIntervalMs);
  },

  bindNavigation() {
    const navButtons = document.querySelectorAll('.nav-item');
    navButtons.forEach((btn) => {
      btn.addEventListener('click', (e) => {
        const tabId = btn.getAttribute('data-tab');
        if (!tabId) return;

        navButtons.forEach((b) => b.classList.remove('active'));
        btn.classList.add('active');

        document.querySelectorAll('.tab-pane').forEach((pane) => pane.classList.remove('active'));
        const targetPane = document.getElementById(tabId);
        if (targetPane) {
          targetPane.classList.add('active');
          this.activeTab = tabId;
        }

        const pageTitle = document.getElementById('page-title');
        if (pageTitle) {
          pageTitle.innerText = btn.innerText.trim().replace(/[^\w\s&]/g, '');
        }

        this.onTabActivated(tabId);
      });
    });
  },

  bindSimulatorModal() {
    const btnOpen = document.getElementById('btn-trigger-simulator');
    const modal = document.getElementById('modal-simulator');
    const btnClose = document.getElementById('btn-close-sim-modal');

    if (btnOpen && modal) {
      btnOpen.addEventListener('click', () => modal.classList.remove('hidden'));
    }
    if (btnClose && modal) {
      btnClose.addEventListener('click', () => modal.classList.add('hidden'));
    }
  },

  onTabActivated(tabId) {
    if (tabId === 'tab-topology' && window.TopologyModule) {
      TopologyModule.render();
    } else if (tabId === 'tab-packets' && window.PacketModule) {
      PacketModule.refresh();
    } else if (tabId === 'tab-flows' && window.FlowModule) {
      FlowModule.refresh();
    } else if (tabId === 'tab-devices' && window.DeviceModule) {
      DeviceModule.refresh();
    } else if (tabId === 'tab-ipam' && window.IPAMModule) {
      IPAMModule.refresh();
    } else if (tabId === 'tab-configs' && window.ConfigModule) {
      ConfigModule.refresh();
    } else if (tabId === 'tab-alerts' && window.AlertModule) {
      AlertModule.refresh();
    }
  },

  async refreshData() {
    try {
      if (window.DashboardModule) await DashboardModule.refresh();
      if (this.activeTab === 'tab-topology' && window.TopologyModule) await TopologyModule.refresh();
      if (this.activeTab === 'tab-flows' && window.FlowModule) await FlowModule.refresh();
      if (this.activeTab === 'tab-packets' && window.PacketModule) await PacketModule.refresh();
      if (this.activeTab === 'tab-devices' && window.DeviceModule) await DeviceModule.refresh();
      if (this.activeTab === 'tab-alerts' && window.AlertModule) await AlertModule.refresh();
      if (this.activeTab === 'tab-syslog' && window.SyslogModule) await SyslogModule.refresh();
    } catch (err) {
      console.error('Data refresh error:', err);
    }
  },

  async apiGet(endpoint) {
    const res = await fetch(endpoint);
    if (!res.ok) {
      throw new Error(`API Error ${res.status}: ${res.statusText}`);
    }
    return await res.json();
  },

  async apiPost(endpoint, body) {
    const res = await fetch(endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
    if (!res.ok) {
      throw new Error(`API Error ${res.status}: ${res.statusText}`);
    }
    return await res.json();
  },
};

document.addEventListener('DOMContentLoaded', () => {
  NetMonitorApp.init();
});
