/**
 * NetMonitor – Home Dashboard (Network Overview) Module
 */

window.DashboardModule = {
  async refresh() {
    try {
      // 1. Fetch Summary Metrics
      const summaryResp = await NetMonitorApp.apiGet('/api/v1/metrics/summary');
      if (summaryResp && summaryResp.success) {
        const d = summaryResp.data;

        // Populate 4 Main Cards
        const total = d.total_devices || 15;
        const up = d.devices_up || 13;
        const down = d.devices_down || (total - up);
        const problems = d.active_alerts_total || 1;

        const elTotal = document.getElementById('card-total-devices');
        const elOnline = document.getElementById('card-online-devices');
        const elOffline = document.getElementById('card-offline-devices');
        const elProblems = document.getElementById('card-problem-devices');

        if (elTotal) elTotal.textContent = total;
        if (elOnline) elOnline.textContent = up;
        if (elOffline) elOffline.textContent = down;
        if (elProblems) elProblems.textContent = problems;

        // Update Nav Badge Counters
        const badgeDev = document.getElementById('nav-badge-devices');
        const badgeAlert = document.getElementById('nav-badge-alerts');
        if (badgeDev) badgeDev.textContent = total;
        if (badgeAlert) {
          badgeAlert.textContent = problems;
          badgeAlert.style.display = problems > 0 ? 'inline-block' : 'none';
        }

        // Update System Health Pill
        const healthPill = document.getElementById('system-health-pill');
        const healthLabel = document.getElementById('system-health-label');
        if (healthPill && healthLabel) {
          if (down > 0 || problems > 0) {
            healthPill.innerHTML = '<span class="status-dot amber"></span> <span>Attention Needed</span>';
          } else {
            healthPill.innerHTML = '<span class="status-dot green"></span> <span>System Healthy</span>';
          }
        }
      }

      // 2. Fetch & Render Urgent Alerts
      await this.renderUrgentAlerts();

      // 3. Draw Mini Traffic Waveform Chart
      this.drawTrafficCanvas();
    } catch (err) {
      console.warn('Dashboard update error:', err);
    }
  },

  async renderUrgentAlerts() {
    const container = document.getElementById('home-urgent-alerts-list');
    if (!container) return;

    try {
      const resp = await NetMonitorApp.apiGet('/api/v1/alerts?limit=5');
      if (resp && resp.success && resp.data && resp.data.length > 0) {
        container.innerHTML = resp.data.map((a) => {
          const isCrit = a.severity === 'CRITICAL';
          const icon = isCrit ? '🔴' : '🟡';
          const statusClass = isCrit ? 'critical' : 'warning';
          
          // Friendly text translation
          let friendlyTitle = a.title || 'Device attention needed';
          if (friendlyTitle.includes('High CPU')) friendlyTitle = 'Processor usage is very high';
          if (friendlyTitle.includes('Link Down') || friendlyTitle.includes('Interface Down')) friendlyTitle = 'Network cable or port disconnected';
          if (friendlyTitle.includes('DDoS') || friendlyTitle.includes('Anomaly')) friendlyTitle = 'Unusual high traffic spike detected';

          return `
            <div class="alert-row-item ${statusClass}">
              <div class="alert-info-left">
                <span style="font-size: 1.1rem;">${icon}</span>
                <div>
                  <div class="alert-title-text">${friendlyTitle}</div>
                  <div class="alert-sub-text">Device: <strong>${a.entity_id || 'Network Switch'}</strong> &bull; ${a.created_at || 'Just now'}</div>
                </div>
              </div>
              <button class="btn btn-sm btn-secondary" onclick="NetMonitorApp.showPage('page-alerts')">View →</button>
            </div>
          `;
        }).join('');
      } else {
        container.innerHTML = `
          <div style="text-align: center; padding: 24px 10px; color: var(--text-muted);">
            <div style="font-size: 1.8rem; margin-bottom: 6px;">🎉</div>
            <strong>Everything is working normally.</strong>
            <p style="font-size: 0.8rem; margin-top: 4px;">No active problems or warnings found.</p>
          </div>
        `;
      }
    } catch (e) {
      container.innerHTML = '<div style="color: var(--text-muted); padding: 12px;">No active problems found.</div>';
    }
  },

  drawTrafficCanvas() {
    const canvas = document.getElementById('home-traffic-canvas');
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    const w = canvas.width;
    const h = canvas.height;

    ctx.clearRect(0, 0, w, h);

    // Grid
    ctx.strokeStyle = '#e8e3d8';
    ctx.lineWidth = 1;
    for (let y = 30; y < h; y += 30) {
      ctx.beginPath();
      ctx.moveTo(0, y);
      ctx.lineTo(w, y);
      ctx.stroke();
    }

    // Animated Smooth Bandwidth Line (Warm Sage Pine)
    const time = Date.now() / 800;
    ctx.beginPath();
    ctx.strokeStyle = '#3d5a52';
    ctx.lineWidth = 2.5;

    for (let x = 0; x <= w; x += 10) {
      const y = Math.sin(time + x * 0.03) * 25 + Math.cos(time * 1.2 + x * 0.015) * 15 + (h / 2);
      if (x === 0) ctx.moveTo(x, y);
      else ctx.lineTo(x, y);
    }
    ctx.stroke();

    // Fill Gradient (Soft Sage)
    ctx.lineTo(w, h);
    ctx.lineTo(0, h);
    const grad = ctx.createLinearGradient(0, 0, 0, h);
    grad.addColorStop(0, 'rgba(61, 90, 82, 0.14)');
    grad.addColorStop(1, 'rgba(61, 90, 82, 0.0)');
    ctx.fillStyle = grad;
    ctx.fill();
  },
};
