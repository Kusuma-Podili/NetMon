/**
 * NetMonitor IPAM & Subnet Management Module
 */

window.IPAMModule = {
  async refresh() {
    try {
      const resp = await NetMonitorApp.apiGet('/api/v1/ipam/blocks');
      if (resp.success) {
        const container = document.getElementById('ipam-blocks-container');
        if (!container) return;

        container.innerHTML = resp.data.blocks.map((b) => {
          const usedPct = Math.round((b.allocated_addresses / b.total_addresses) * 100);
          return `
            <div class="ipam-card">
              <div style="display: flex; justify-content: space-between; align-items: baseline; margin-bottom: 8px;">
                <h4 style="font-size: 1.05rem; font-weight: 700;">${b.network_address}/${b.cidr}</h4>
                <span class="badge badge-info">VLAN ${b.vlan_id || 'N/A'}</span>
              </div>
              <div style="font-size: 0.85rem; color: var(--text-secondary); margin-bottom: 12px;">${b.name}</div>
              <div style="display: flex; justify-content: space-between; font-size: 0.75rem; margin-bottom: 4px;">
                <span>Utilization: ${b.allocated_addresses} / ${b.total_addresses} IPs</span>
                <span>${usedPct}%</span>
              </div>
              <div class="progress-bar">
                <div class="progress-fill" style="width: ${usedPct}%;"></div>
              </div>
            </div>
          `;
        }).join('');
      }
    } catch (e) {
      console.error('IPAM fetch failed:', e);
    }
  },
};
