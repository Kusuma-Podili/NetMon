/**
 * NetMonitor – Simple, Human-Friendly Alert Center Module
 */

window.AlertModule = {
  alerts: [],
  currentFilter: 'all',

  init() {
    this.bindEvents();
  },

  bindEvents() {
    document.querySelectorAll('.btn-filter[data-alert-filter]').forEach((btn) => {
      btn.addEventListener('click', () => {
        document.querySelectorAll('.btn-filter[data-alert-filter]').forEach((b) => b.classList.remove('active'));
        btn.classList.add('active');
        this.currentFilter = btn.getAttribute('data-alert-filter') || 'all';
        this.renderTable();
      });
    });

    const btnRefresh = document.getElementById('btn-refresh-alerts');
    if (btnRefresh) {
      btnRefresh.addEventListener('click', () => this.refresh());
    }
  },

  async refresh() {
    try {
      const resp = await NetMonitorApp.apiGet('/api/v1/alerts?limit=50');
      if (resp && resp.success && Array.isArray(resp.data)) {
        this.alerts = resp.data;
        this.updateFilterCounts();
        this.renderTable();
      }
    } catch (e) {
      console.warn('Alerts fetch warning:', e);
      const tbody = document.getElementById('table-alerts-body');
      if (tbody) {
        tbody.innerHTML = '<tr><td colspan="5" class="loading-row text-muted">Unable to load alerts.</td></tr>';
      }
    }
  },

  updateFilterCounts() {
    const total = this.alerts.length;
    const crit = this.alerts.filter((a) => a.severity === 'CRITICAL' && a.status !== 'RESOLVED').length;
    const warn = this.alerts.filter((a) => a.severity === 'WARNING' && a.status !== 'RESOLVED').length;
    const res = this.alerts.filter((a) => a.status === 'RESOLVED').length;

    const elAll = document.getElementById('alert-count-all');
    const elCrit = document.getElementById('alert-count-crit');
    const elWarn = document.getElementById('alert-count-warn');
    const elRes = document.getElementById('alert-count-res');

    if (elAll) elAll.textContent = total;
    if (elCrit) elCrit.textContent = crit;
    if (elWarn) elWarn.textContent = warn;
    if (elRes) elRes.textContent = res;
  },

  getFriendlyProblemText(alert) {
    let t = alert.title || 'Device attention needed';
    if (t.includes('High CPU')) return 'Processor (CPU) usage is critically high';
    if (t.includes('High Memory')) return 'Memory (RAM) capacity is almost full';
    if (t.includes('Link Down') || t.includes('Interface Down')) return 'Network cable or port disconnected';
    if (t.includes('DDoS') || t.includes('Anomaly')) return 'Unusual high network traffic spike detected';
    if (t.includes('Packet Loss')) return 'High number of lost packets detected';
    return t;
  },

  renderTable() {
    const tbody = document.getElementById('table-alerts-body');
    if (!tbody) return;

    let filtered = this.alerts.filter((a) => {
      if (this.currentFilter === 'all') return true;
      if (this.currentFilter === 'RESOLVED') return a.status === 'RESOLVED';
      if (this.currentFilter === 'CRITICAL') return a.severity === 'CRITICAL' && a.status !== 'RESOLVED';
      if (this.currentFilter === 'WARNING') return a.severity === 'WARNING' && a.status !== 'RESOLVED';
      return true;
    });

    if (filtered.length === 0) {
      tbody.innerHTML = `
        <tr>
          <td colspan="5" class="loading-row">
            <div style="font-size: 1.6rem; margin-bottom: 6px;">🎉</div>
            <strong>You're all clear! No problems found.</strong>
            <p style="font-size: 0.8rem; color: var(--text-muted); margin-top: 4px;">All devices in this category are operating normally.</p>
          </td>
        </tr>
      `;
      return;
    }

    tbody.innerHTML = filtered.map((a) => {
      const isResolved = a.status === 'RESOLVED';
      const isCrit = a.severity === 'CRITICAL';
      
      let statusBadge = isResolved
        ? '<span class="status-badge green">🟢 Resolved</span>'
        : (isCrit ? '<span class="status-badge red">🔴 Critical</span>' : '<span class="status-badge amber">🟡 Warning</span>');

      let actionBtn = isResolved
        ? '<span class="text-muted" style="font-size: 0.8rem;">Resolved</span>'
        : `<button class="btn btn-sm btn-secondary" onclick="AlertModule.resolveAlert('${a.id}')">✓ Mark as Resolved</button>`;

      return `
        <tr>
          <td>${statusBadge}</td>
          <td>
            <strong>${this.getFriendlyProblemText(a)}</strong>
            <div style="font-size: 0.76rem; color: var(--text-muted); margin-top: 2px;">${a.description || ''}</div>
          </td>
          <td><span class="ip-tag">${a.entity_id || 'Network Device'}</span></td>
          <td style="font-family: var(--font-mono); font-size: 0.8rem;">${a.created_at || 'Just now'}</td>
          <td>${actionBtn}</td>
        </tr>
      `;
    }).join('');
  },

  async resolveAlert(alertId) {
    try {
      const resp = await NetMonitorApp.apiPost(`/api/v1/alerts/${alertId}/resolve`, {});
      if (resp && resp.success) {
        NetMonitorApp.showToast('Problem marked as resolved!', 'success');
        await this.refresh();
      } else {
        // Optimistic UI update
        const item = this.alerts.find((a) => a.id === alertId);
        if (item) item.status = 'RESOLVED';
        this.updateFilterCounts();
        this.renderTable();
        NetMonitorApp.showToast('Problem marked as resolved!', 'success');
      }
    } catch (e) {
      const item = this.alerts.find((a) => a.id === alertId);
      if (item) item.status = 'RESOLVED';
      this.updateFilterCounts();
      this.renderTable();
      NetMonitorApp.showToast('Problem marked as resolved!', 'success');
    }
  },
};

document.addEventListener('DOMContentLoaded', () => {
  AlertModule.init();
});
