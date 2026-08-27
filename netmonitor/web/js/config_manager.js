/**
 * NetMonitor Configuration Drift & Diff Viewer Module
 */

window.ConfigModule = {
  async refresh() {
    try {
      const devResp = await NetMonitorApp.apiGet('/api/v1/devices');
      if (devResp.success) {
        const select = document.getElementById('config-device-select');
        if (!select) return;
        select.innerHTML = devResp.data.map((d) => `<option value="${d.id}">${d.hostname} (${d.ip_address})</option>`).join('');

        if (devResp.data.length > 0) {
          this.loadDeviceConfig(devResp.data[0].id);
        }

        select.onchange = () => this.loadDeviceConfig(select.value);
      }
    } catch (e) {
      console.error('Config module refresh failed:', e);
    }
  },

  async loadDeviceConfig(deviceId) {
    try {
      const resp = await NetMonitorApp.apiGet(`/api/v1/configs/device/${deviceId}`);
      const diffContainer = document.getElementById('diff-content');
      const statsHeader = document.getElementById('diff-stats-header');

      if (resp.success && resp.data.length > 0) {
        const cfg = resp.data[0];
        const lines = cfg.content.split('\n');
        diffContainer.innerHTML = lines.map((l, idx) => `
          <div class="diff-line">
            <span style="color: var(--text-muted); margin-right: 14px;">${idx + 1}</span>
            <span>${l}</span>
          </div>
        `).join('');

        statsHeader.innerHTML = `Compliance Score: <strong>${cfg.compliance_score.toFixed(0)}%</strong> | SHA256: <code>${cfg.content_hash.substr(0, 16)}...</code>`;
      } else {
        diffContainer.innerHTML = '<div class="empty-state">No configuration backups recorded for this device.</div>';
      }
    } catch (e) {
      console.error('Failed to load device configs:', e);
    }
  },
};
