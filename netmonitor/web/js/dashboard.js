/**
 * NetMonitor Executive Dashboard Module
 */

window.DashboardModule = {
  async refresh() {
    try {
      const summaryResp = await NetMonitorApp.apiGet('/api/v1/metrics/summary');
      if (summaryResp.success) {
        const d = summaryResp.data;
        document.getElementById('kpi-total-devices').innerText = d.total_devices;
        document.getElementById('kpi-devices-up').innerHTML = `<span class="badge badge-success">${d.devices_up} UP</span> <span class="badge badge-danger">${d.devices_down} DOWN</span>`;
        document.getElementById('kpi-avg-cpu').innerText = `${d.avg_cpu_utilization}%`;
        document.getElementById('kpi-cpu-bar').style.width = `${d.avg_cpu_utilization}%`;
        document.getElementById('kpi-avg-mem').innerText = `${d.avg_memory_utilization}%`;
        document.getElementById('kpi-mem-bar').style.width = `${d.avg_memory_utilization}%`;
        document.getElementById('kpi-active-alerts').innerText = d.active_alerts_total;
        document.getElementById('kpi-critical-alerts').innerText = `${d.critical_alerts} Critical Incidents`;
      }

      this.renderThroughputChart();
      this.renderRecentAlerts();
    } catch (e) {
      console.error('Dashboard refresh failed:', e);
    }
  },

  renderThroughputChart() {
    const canvas = document.getElementById('chart-throughput');
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    const w = canvas.width;
    const h = canvas.height;

    ctx.clearRect(0, 0, w, h);

    // Draw Grid Lines
    ctx.strokeStyle = '#1f2937';
    ctx.lineWidth = 1;
    for (let y = 40; y < h; y += 40) {
      ctx.beginPath();
      ctx.moveTo(0, y);
      ctx.lineTo(w, y);
      ctx.stroke();
    }

    // Draw Simulated Live Waveform
    const now = Date.now() / 1000;
    ctx.beginPath();
    ctx.strokeStyle = '#3b82f6';
    ctx.lineWidth = 2.5;

    for (let x = 0; x < w; x += 10) {
      const val = Math.sin(now + x * 0.05) * 40 + Math.cos(now * 1.5 + x * 0.02) * 25 + 120;
      if (x === 0) ctx.moveTo(x, val);
      else ctx.lineTo(x, val);
    }
    ctx.stroke();

    // Area Fill
    ctx.lineTo(w, h);
    ctx.lineTo(0, h);
    ctx.fillStyle = 'rgba(59, 130, 246, 0.1)';
    ctx.fill();
  },

  async renderRecentAlerts() {
    const container = document.getElementById('dashboard-recent-alerts');
    if (!container) return;

    try {
      const resp = await NetMonitorApp.apiGet('/api/v1/alerts?limit=4');
      if (resp.success && resp.data.length > 0) {
        container.innerHTML = resp.data.map((a) => `
          <div style="padding: 10px; border-bottom: 1px solid var(--border-color); display: flex; justify-content: space-between; align-items: center;">
            <div>
              <span class="badge ${a.severity === 'CRITICAL' ? 'badge-danger' : 'badge-warning'}">${a.severity}</span>
              <strong style="margin-left: 8px; font-size: 0.85rem;">${a.title}</strong>
              <div style="font-size: 0.75rem; color: var(--text-muted); margin-top: 2px;">${a.description}</div>
            </div>
            <span style="font-size: 0.75rem; color: var(--text-muted); font-family: var(--font-mono);">${a.created_at || 'Just now'}</span>
          </div>
        `).join('');
      } else {
        container.innerHTML = '<div class="empty-state">No active incidents. Network is healthy.</div>';
      }
    } catch (e) {
      console.error('Failed to load recent alerts:', e);
    }
  },
};
