/**
 * NetMonitor Alert Center & Incident Triage Module
 */

window.AlertModule = {
  async refresh() {
    try {
      const resp = await NetMonitorApp.apiGet('/api/v1/alerts?limit=50');
      if (resp.success) {
        const badge = document.getElementById('badge-alert-count');
        const activeCount = resp.data.filter((a) => a.status === 'ACTIVE').length;
        if (badge) {
          badge.textContent = activeCount;
          badge.className = `badge ${activeCount > 0 ? 'badge-danger' : 'badge-success'}`;
        }

        const tbody = document.getElementById('table-alerts-list');
        if (!tbody) return;

        if (resp.data.length === 0) {
          tbody.innerHTML = '<tr><td colspan="7" class="empty-state">No incidents recorded.</td></tr>';
          return;
        }

        tbody.innerHTML = resp.data.map((a) => `
          <tr>
            <td><span class="badge ${a.severity === 'CRITICAL' ? 'badge-danger' : (a.severity === 'MAJOR' ? 'badge-warning' : 'badge-info')}">${a.severity}</span></td>
            <td><strong>${a.title}</strong><div style="font-size: 0.75rem; color: var(--text-muted);">${a.description}</div></td>
            <td>${a.entity_type}: ${a.entity_id}</td>
            <td>${a.metric_name || 'N/A'}: ${a.current_value !== null ? a.current_value : 'N/A'}</td>
            <td><span class="badge ${a.status === 'ACTIVE' ? 'badge-danger' : 'badge-success'}">${a.status}</span></td>
            <td style="font-size: 0.75rem; color: var(--text-muted);">${a.created_at || 'Just now'}</td>
            <td>
              ${a.status === 'ACTIVE' ? `
                <button class="btn btn-outline" style="padding: 4px 8px; font-size: 0.75rem;" onclick="AlertModule.ackAlert('${a.id}')">Ack</button>
                <button class="btn btn-outline" style="padding: 4px 8px; font-size: 0.75rem; margin-left: 4px;" onclick="AlertModule.resolveAlert('${a.id}')">Resolve</button>
              ` : '<span style="color: var(--text-muted); font-size: 0.75rem;">Closed</span>'}
            </td>
          </tr>
        `).join('');
      }
    } catch (e) {
      console.error('Alerts fetch failed:', e);
    }
  },

  async ackAlert(alertId) {
    try {
      await NetMonitorApp.apiPost(`/api/v1/alerts/${alertId}/ack`, { user: 'admin' });
      await this.refresh();
    } catch (e) {
      console.error('Acknowledge failed:', e);
    }
  },

  async resolveAlert(alertId) {
    try {
      await NetMonitorApp.apiPost(`/api/v1/alerts/${alertId}/resolve`, {});
      await this.refresh();
    } catch (e) {
      console.error('Resolve failed:', e);
    }
  },
};
