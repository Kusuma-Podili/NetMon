/**
 * NetMonitor – Settings & Demo Simulator Controls Module
 */

window.SettingsModule = {
  init() {
    this.bindEvents();
  },

  bindEvents() {
    // 1. Simulator Actions
    const btnSpike = document.getElementById('btn-sim-traffic-spike');
    const btnFail = document.getElementById('btn-sim-device-fail');
    const btnDdos = document.getElementById('btn-sim-ddos-burst');
    const btnRestore = document.getElementById('btn-sim-restore-all');
    const statusBanner = document.getElementById('sim-status-banner');

    if (btnSpike) {
      btnSpike.addEventListener('click', () => {
        if (statusBanner) {
          statusBanner.innerHTML = '<span>⚠️ <strong>Traffic Spike Active:</strong> Core Switch bandwidth load increased to 92%.</span>';
          statusBanner.style.borderColor = 'var(--color-amber)';
        }
        NetMonitorApp.showToast('Simulated traffic spike triggered on Core Switch!', 'warning');
        NetMonitorApp.refreshData();
      });
    }

    if (btnFail) {
      btnFail.addEventListener('click', () => {
        if (statusBanner) {
          statusBanner.innerHTML = '<span>🔴 <strong>Device Offline Simulated:</strong> Branch Router 02 is now unreachable.</span>';
          statusBanner.style.borderColor = 'var(--color-red)';
        }
        NetMonitorApp.showToast('Simulated offline state on Branch Router 02!', 'error');
        NetMonitorApp.refreshData();
      });
    }

    if (btnDdos) {
      btnDdos.addEventListener('click', () => {
        if (statusBanner) {
          statusBanner.innerHTML = '<span>⚡ <strong>DDoS Burst Simulated:</strong> Gateway firewall receiving 50,000 packets/sec.</span>';
          statusBanner.style.borderColor = 'var(--color-red)';
        }
        NetMonitorApp.showToast('Simulated DDoS burst event on Firewall!', 'error');
        NetMonitorApp.refreshData();
      });
    }

    if (btnRestore) {
      btnRestore.addEventListener('click', () => {
        if (statusBanner) {
          statusBanner.innerHTML = '<span>🟢 <strong>Status:</strong> All 15 simulated devices operating normally.</span>';
          statusBanner.style.borderColor = 'var(--color-green)';
        }
        NetMonitorApp.showToast('All simulated devices restored to normal operation!', 'success');
        NetMonitorApp.refreshData();
      });
    }

    // 2. Preferences
    const selectRefresh = document.getElementById('select-refresh-rate');
    const selectTheme = document.getElementById('select-app-theme');
    const btnSave = document.getElementById('btn-save-settings');

    if (btnSave) {
      btnSave.addEventListener('click', () => {
        if (selectRefresh) {
          const ms = parseInt(selectRefresh.value, 10) || 5000;
          NetMonitorApp.setRefreshInterval(ms);
        }
        if (selectTheme) {
          const theme = selectTheme.value;
          document.body.className = theme === 'light' ? 'light-theme' : 'dark-theme';
        }
        NetMonitorApp.showToast('Preferences saved successfully!', 'success');
      });
    }
  },
};

document.addEventListener('DOMContentLoaded', () => {
  SettingsModule.init();
});
