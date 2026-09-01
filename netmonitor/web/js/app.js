/**
 * NetMonitor – Simple, Human-Friendly Application Core & Router
 */

const NetMonitorApp = {
  activePage: 'page-dashboard',
  refreshIntervalMs: 5000,
  refreshTimer: null,
  isRefreshing: false,

  pageMeta: {
    'page-dashboard': { title: 'Network Overview', subtitle: 'Here is the current status of your network.' },
    'page-devices': { title: 'All Devices', subtitle: 'View and manage all devices connected to your network.' },
    'page-map': { title: 'Network Map', subtitle: 'See how your devices are connected.' },
    'page-traffic': { title: 'Network Traffic', subtitle: 'See how much data is moving through your network.' },
    'page-alerts': { title: 'Alerts', subtitle: 'Problems and warnings that need your attention.' },
    'page-ipam': { title: 'IP Addresses', subtitle: 'Manage the IP addresses used by your network.' },
    'page-performance': { title: 'Network Performance', subtitle: 'Check how well your devices are working.' },
    'page-settings': { title: 'Settings & Tools', subtitle: 'Customize dashboard preferences and test tools.' },
  },

  async init() {
    console.log('Starting NetMonitor Human-Friendly Enterprise UI...');
    this.bindNavigation();
    this.bindMobileNav();
    this.bindQuickRefresh();

    // Initial page data load
    await this.refreshData();

    // Setup periodic auto-refresh
    this.startAutoRefresh();
  },

  bindNavigation() {
    const navButtons = document.querySelectorAll('.nav-item');
    navButtons.forEach((btn) => {
      btn.addEventListener('click', () => {
        const targetPage = btn.getAttribute('data-page');
        if (targetPage) {
          this.showPage(targetPage);
        }
      });
    });
  },

  bindMobileNav() {
    const toggleBtn = document.getElementById('btn-toggle-sidebar');
    const sidebar = document.getElementById('sidebar');
    if (toggleBtn && sidebar) {
      toggleBtn.addEventListener('click', () => {
        sidebar.classList.toggle('mobile-open');
      });
    }
  },

  bindQuickRefresh() {
    const btn = document.getElementById('btn-quick-refresh');
    if (btn) {
      btn.addEventListener('click', async () => {
        btn.classList.add('rotating');
        this.showToast('Refreshing network status...', 'info');
        await this.refreshData();
        btn.classList.remove('rotating');
      });
    }
  },

  showPage(pageId) {
    // 1. Update Navigation Menu highlight
    document.querySelectorAll('.nav-item').forEach((b) => {
      b.classList.toggle('active', b.getAttribute('data-page') === pageId);
    });

    // 2. Switch Active Page View
    document.querySelectorAll('.page-view').forEach((view) => {
      view.classList.remove('active');
    });

    const targetView = document.getElementById(pageId);
    if (targetView) {
      targetView.classList.add('active');
      this.activePage = pageId;
    }

    // 3. Update Header Title & Subtitle
    const meta = this.pageMeta[pageId] || { title: 'NetMonitor', subtitle: 'Network Management' };
    const h1 = document.getElementById('main-header-title');
    const sub = document.getElementById('main-header-subtitle');
    if (h1) h1.textContent = meta.title;
    if (sub) sub.textContent = meta.subtitle;

    // Close mobile sidebar if open
    const sidebar = document.getElementById('sidebar');
    if (sidebar) sidebar.classList.remove('mobile-open');

    // Trigger page-specific activator
    this.onPageActivated(pageId);
  },

  showDevicesWithFilter(filterType) {
    this.showPage('page-devices');
    if (window.DeviceModule) {
      DeviceModule.applyFilter(filterType);
    }
  },

  onPageActivated(pageId) {
    if (pageId === 'page-devices' && window.DeviceModule) {
      DeviceModule.refresh();
    } else if (pageId === 'page-map' && window.TopologyModule) {
      TopologyModule.render();
    } else if (pageId === 'page-traffic' && window.TrafficModule) {
      TrafficModule.refresh();
    } else if (pageId === 'page-alerts' && window.AlertModule) {
      AlertModule.refresh();
    } else if (pageId === 'page-ipam' && window.IPAMModule) {
      IPAMModule.refresh();
    } else if (pageId === 'page-performance' && window.PerformanceModule) {
      PerformanceModule.refresh();
    }
  },

  async refreshData() {
    if (this.isRefreshing) return;
    this.isRefreshing = true;

    try {
      if (window.DashboardModule) await DashboardModule.refresh();
      if (this.activePage === 'page-devices' && window.DeviceModule) await DeviceModule.refresh();
      if (this.activePage === 'page-map' && window.TopologyModule) await TopologyModule.refresh();
      if (this.activePage === 'page-traffic' && window.TrafficModule) await TrafficModule.refresh();
      if (this.activePage === 'page-alerts' && window.AlertModule) await AlertModule.refresh();
      if (this.activePage === 'page-ipam' && window.IPAMModule) await IPAMModule.refresh();
      if (this.activePage === 'page-performance' && window.PerformanceModule) await PerformanceModule.refresh();

      // Update sync time text
      const now = new Date();
      const timeStr = now.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
      const syncEl = document.getElementById('sidebar-sync-time');
      if (syncEl) syncEl.textContent = `Updated at ${timeStr}`;
    } catch (err) {
      console.warn('Network sync warning:', err);
    } finally {
      this.isRefreshing = false;
    }
  },

  startAutoRefresh() {
    if (this.refreshTimer) clearInterval(this.refreshTimer);
    this.refreshTimer = setInterval(() => {
      this.refreshData();
    }, this.refreshIntervalMs);
  },

  setRefreshInterval(ms) {
    this.refreshIntervalMs = ms;
    this.startAutoRefresh();
    this.showToast(`Auto-refresh set to every ${ms / 1000}s`, 'success');
  },

  showToast(message, type = 'info') {
    const container = document.getElementById('toast-container');
    if (!container) return;

    const toast = document.createElement('div');
    toast.className = `toast toast-${type}`;
    const icon = type === 'success' ? '✅' : (type === 'error' ? '❌' : (type === 'warning' ? '⚠️' : 'ℹ️'));
    toast.innerHTML = `<span>${icon}</span> <span>${message}</span>`;

    container.appendChild(toast);
    setTimeout(() => {
      toast.style.opacity = '0';
      setTimeout(() => toast.remove(), 300);
    }, 3500);
  },

  async apiGet(endpoint) {
    const res = await fetch(endpoint);
    if (!res.ok) {
      throw new Error(`API Error ${res.status}`);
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
      throw new Error(`API Error ${res.status}`);
    }
    return await res.json();
  },
};

document.addEventListener('DOMContentLoaded', () => {
  NetMonitorApp.init();
});
