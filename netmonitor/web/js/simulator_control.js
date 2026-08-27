/**
 * NetMonitor Simulator Control & Syslog Stream Module
 */

window.SimulatorModule = {
  init() {
    const btnDdos = document.getElementById('btn-sim-ddos');
    const btnSpike = document.getElementById('btn-sim-spike');

    if (btnDdos) {
      btnDdos.addEventListener('click', () => {
        alert('DDoS Volumetric Traffic Spike Injected on dev-core-sw01!');
        const modal = document.getElementById('modal-simulator');
        if (modal) modal.classList.add('hidden');
      });
    }

    if (btnSpike) {
      btnSpike.addEventListener('click', () => {
        alert('Core Switch Bandwidth Spike Injected!');
        const modal = document.getElementById('modal-simulator');
        if (modal) modal.classList.add('hidden');
      });
    }
  },
};

window.SyslogModule = {
  async refresh() {
    try {
      const resp = await NetMonitorApp.apiGet('/api/v1/system/syslog?limit=30');
      const container = document.getElementById('syslog-feed');
      if (!container) return;

      if (resp.success && resp.data.length > 0) {
        container.innerHTML = resp.data.map((s) => `
          <div class="syslog-entry">
            <span style="color: var(--text-muted);">${s.timestamp || ''}</span>
            <span style="color: var(--accent-cyan);">[${s.hostname}]</span>
            <span class="badge ${s.severity <= 3 ? 'badge-danger' : (s.severity <= 5 ? 'badge-warning' : 'badge-info')}">${s.severity_name.toUpperCase()}</span>
            <span style="color: var(--accent-purple);">${s.app_name || 'SYSTEM'}:</span>
            <span>${s.message}</span>
          </div>
        `).join('');
      } else {
        container.innerHTML = '<div class="empty-state">No syslog events recorded yet.</div>';
      }
    } catch (e) {
      console.error('Syslog stream fetch failed:', e);
    }
  },
};

document.addEventListener('DOMContentLoaded', () => {
  SimulatorModule.init();
});
