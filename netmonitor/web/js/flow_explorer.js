/**
 * NetMonitor Flow Analytics & Protocol Breakdown Module
 */

window.FlowModule = {
  async refresh() {
    try {
      const topResp = await NetMonitorApp.apiGet('/api/v1/flows/top-talkers?limit=10');
      const protoResp = await NetMonitorApp.apiGet('/api/v1/flows/protocols');

      if (topResp.success) {
        const tbody = document.getElementById('table-top-talkers');
        if (tbody) {
          tbody.innerHTML = topResp.data.map((f) => `
            <tr>
              <td>${f.src_ip}</td>
              <td>${f.dst_ip}</td>
              <td><span class="badge badge-info">${f.protocol_name}</span></td>
              <td>${f.dst_port}</td>
              <td>${(f.total_bytes / (1024 * 1024)).toFixed(2)} MB</td>
              <td>${f.total_packets.toLocaleString()}</td>
            </tr>
          `).join('');
        }
      }

      if (protoResp.success) {
        const pContainer = document.getElementById('protocol-distribution-bars');
        if (pContainer) {
          pContainer.innerHTML = protoResp.data.map((p) => `
            <div style="margin-bottom: 12px;">
              <div style="display: flex; justify-content: space-between; font-size: 0.8rem; margin-bottom: 4px;">
                <span><strong>${p.protocol}</strong> (${(p.bytes / (1024 * 1024)).toFixed(1)} MB)</span>
                <span>${p.percentage}%</span>
              </div>
              <div class="progress-bar">
                <div class="progress-fill" style="width: ${p.percentage}%;"></div>
              </div>
            </div>
          `).join('');
        }
      }
    } catch (e) {
      console.error('Flow analytics refresh failed:', e);
    }
  },
};
