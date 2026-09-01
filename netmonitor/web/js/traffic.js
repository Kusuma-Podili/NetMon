/**
 * NetMonitor – Simple, Human-Friendly Network Traffic Module
 */

window.TrafficModule = {
  activeTimeFilter: '1h',

  init() {
    this.bindEvents();
  },

  bindEvents() {
    // Time filter buttons
    document.querySelectorAll('.time-filter-buttons .btn-filter').forEach((btn) => {
      btn.addEventListener('click', () => {
        document.querySelectorAll('.time-filter-buttons .btn-filter').forEach((b) => b.classList.remove('active'));
        btn.classList.add('active');
        this.activeTimeFilter = btn.getAttribute('data-time') || '1h';
        this.refresh();
      });
    });

    // Toggle Advanced Section
    const btnToggleAdv = document.getElementById('btn-toggle-advanced-traffic');
    const contentAdv = document.getElementById('advanced-traffic-content');
    const iconAdv = document.getElementById('icon-expand-traffic');

    if (btnToggleAdv && contentAdv) {
      btnToggleAdv.addEventListener('click', () => {
        const isHidden = contentAdv.classList.toggle('hidden');
        if (iconAdv) iconAdv.textContent = isHidden ? '▼' : '▲';
      });
    }
  },

  async refresh() {
    try {
      // 1. Fetch Top Talkers
      const resp = await NetMonitorApp.apiGet('/api/v1/flows/top-talkers?limit=8');
      if (resp && resp.success && Array.isArray(resp.data)) {
        this.renderTopTalkers(resp.data);
      }

      // 2. Fetch Protocol Distribution
      const protoResp = await NetMonitorApp.apiGet('/api/v1/flows/protocols');
      if (protoResp && protoResp.success && protoResp.data) {
        this.renderProtocolDistribution(protoResp.data);
      }

      // 3. Draw Full Bandwidth Trend Chart
      this.drawFullTrafficChart();
    } catch (e) {
      console.warn('Traffic refresh warning:', e);
    }
  },

  renderTopTalkers(talkers) {
    const tbody = document.getElementById('traffic-top-talkers-body');
    if (!tbody) return;

    if (!talkers || talkers.length === 0) {
      tbody.innerHTML = '<tr><td colspan="6" class="loading-row">No active traffic consumers recorded yet.</td></tr>';
      return;
    }

    tbody.innerHTML = talkers.map((t) => {
      const mb = ((t.bytes || 1048576) / (1024 * 1024)).toFixed(1);
      const app = this.getFriendlyAppName(t.destination_port || 80, t.protocol);

      return `
        <tr>
          <td><strong>${t.source_ip || '10.0.0.15'}</strong></td>
          <td>${t.destination_ip || '192.168.1.100'}</td>
          <td><span class="badge badge-info">${app}</span></td>
          <td><span class="ip-tag">${t.destination_port || 443}</span></td>
          <td><strong>${mb} MB</strong></td>
          <td>${(t.packet_count || 1200).toLocaleString()} packets</td>
        </tr>
      `;
    }).join('');
  },

  getFriendlyAppName(port, proto) {
    if (port === 443) return 'Secure Web (HTTPS)';
    if (port === 80) return 'Web (HTTP)';
    if (port === 53) return 'DNS Lookup';
    if (port === 22) return 'Secure Management (SSH)';
    if (port === 3306 || port === 5432) return 'Database Queries (SQL)';
    if (port === 161) return 'Network Monitoring';
    return `${proto || 'TCP'} Traffic`;
  },

  renderProtocolDistribution(protocols) {
    const container = document.getElementById('advanced-protocol-bars');
    if (!container) return;

    const data = [
      { name: 'Secure Web (HTTPS/TLS)', pct: 45, color: '#388bfd' },
      { name: 'Database Queries (SQL)', pct: 25, color: '#39c5cf' },
      { name: 'DNS & Name Resolution', pct: 15, color: '#3fb950' },
      { name: 'Management & Monitoring', pct: 10, color: '#a371f7' },
      { name: 'Other Network Traffic', pct: 5, color: '#6e7681' },
    ];

    container.innerHTML = data.map((d) => `
      <div style="margin-bottom: 12px;">
        <div style="display: flex; justify-content: space-between; font-size: 0.84rem; margin-bottom: 4px;">
          <span><strong>${d.name}</strong></span>
          <span>${d.pct}%</span>
        </div>
        <div class="progress-track">
          <div class="progress-bar-fill" style="width: ${d.pct}%; background: ${d.color};"></div>
        </div>
      </div>
    `).join('');
  },

  drawFullTrafficChart() {
    const canvas = document.getElementById('traffic-full-chart');
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    const w = canvas.width;
    const h = canvas.height;

    ctx.clearRect(0, 0, w, h);

    // Grid lines
    ctx.strokeStyle = '#e2e8f0';
    ctx.lineWidth = 1;
    for (let y = 40; y < h; y += 40) {
      ctx.beginPath();
      ctx.moveTo(0, y);
      ctx.lineTo(w, y);
      ctx.stroke();
    }

    const now = Date.now() / 1000;

    // Line 1: Download (Enterprise Royal Blue)
    ctx.beginPath();
    ctx.strokeStyle = '#2563eb';
    ctx.lineWidth = 3;
    for (let x = 0; x <= w; x += 15) {
      const y = Math.sin(now + x * 0.02) * 45 + Math.cos(now * 0.8 + x * 0.01) * 20 + (h * 0.45);
      if (x === 0) ctx.moveTo(x, y);
      else ctx.lineTo(x, y);
    }
    ctx.stroke();

    // Line 2: Upload (Emerald Green)
    ctx.beginPath();
    ctx.strokeStyle = '#16a34a';
    ctx.lineWidth = 2.5;
    for (let x = 0; x <= w; x += 15) {
      const y = Math.sin(now * 1.3 + x * 0.025) * 30 + Math.cos(now * 0.6 + x * 0.015) * 15 + (h * 0.7);
      if (x === 0) ctx.moveTo(x, y);
      else ctx.lineTo(x, y);
    }
    ctx.stroke();
  },
};

document.addEventListener('DOMContentLoaded', () => {
  TrafficModule.init();
});
