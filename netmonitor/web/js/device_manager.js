/**
 * NetMonitor Device CMDB Management Module
 */

window.DeviceModule = {
  async refresh() {
    try {
      const resp = await NetMonitorApp.apiGet('/api/v1/devices');
      if (resp.success) {
        const tbody = document.getElementById('table-devices-list');
        if (!tbody) return;

        tbody.innerHTML = resp.data.map((d) => `
          <tr>
            <td><strong>${d.hostname}</strong></td>
            <td>${d.ip_address}</td>
            <td><span class="badge badge-info">${d.device_type}</span></td>
            <td>${d.vendor} ${d.model}</td>
            <td>${d.os_version}</td>
            <td>Layer ${d.layer}</td>
            <td><span class="badge ${d.status === 'UP' ? 'badge-success' : 'badge-danger'}">${d.status}</span></td>
            <td>CPU: ${d.cpu_utilization.toFixed(1)}% | RAM: ${d.memory_utilization.toFixed(1)}%</td>
          </tr>
        `).join('');
      }
    } catch (e) {
      console.error('Device list fetch failed:', e);
    }
  },
};
