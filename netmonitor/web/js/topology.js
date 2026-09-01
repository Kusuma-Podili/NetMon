/**
 * NetMonitor – Simple, Human-Friendly Network Map (Topology) Module
 */

window.TopologyModule = {
  graphData: { nodes: [], links: [] },
  zoomLevel: 1.0,
  selectedNode: null,

  init() {
    this.bindControls();
  },

  bindControls() {
    const btnRefresh = document.getElementById('btn-map-refresh');
    const btnZoomIn = document.getElementById('btn-map-zoom-in');
    const btnZoomOut = document.getElementById('btn-map-zoom-out');
    const btnReset = document.getElementById('btn-map-reset');
    const btnCloseCard = document.getElementById('btn-close-map-card');
    const btnCardDetails = document.getElementById('btn-map-card-details');

    if (btnRefresh) btnRefresh.addEventListener('click', () => this.refresh());
    if (btnZoomIn) {
      btnZoomIn.addEventListener('click', () => {
        this.zoomLevel = Math.min(2.0, this.zoomLevel + 0.2);
        this.applyZoom();
      });
    }
    if (btnZoomOut) {
      btnZoomOut.addEventListener('click', () => {
        this.zoomLevel = Math.max(0.5, this.zoomLevel - 0.2);
        this.applyZoom();
      });
    }
    if (btnReset) {
      btnReset.addEventListener('click', () => {
        this.zoomLevel = 1.0;
        this.applyZoom();
      });
    }
    if (btnCloseCard) {
      btnCloseCard.addEventListener('click', () => {
        const card = document.getElementById('map-floating-card');
        if (card) card.classList.add('hidden');
      });
    }
    if (btnCardDetails) {
      btnCardDetails.addEventListener('click', () => {
        if (this.selectedNode && window.DeviceModule) {
          DeviceModule.openDetailsModal(this.selectedNode.id);
        }
      });
    }
  },

  async refresh() {
    const loading = document.getElementById('map-loading-indicator');
    if (loading) loading.classList.remove('hidden');

    try {
      const resp = await NetMonitorApp.apiGet('/api/v1/topology/graph');
      if (resp && resp.success && resp.data) {
        this.graphData = resp.data;
        this.render();
      }
    } catch (e) {
      console.warn('Topology fetch error:', e);
    } finally {
      if (loading) loading.classList.add('hidden');
    }
  },

  applyZoom() {
    const svg = document.getElementById('interactive-network-svg');
    if (!svg) return;
    const g = svg.querySelector('g.viewport-group');
    if (g) {
      g.setAttribute('transform', `scale(${this.zoomLevel})`);
    }
  },

  render() {
    const svg = document.getElementById('interactive-network-svg');
    if (!svg) return;
    svg.innerHTML = '';

    const width = svg.clientWidth || 950;
    const height = 600;

    // Viewport Group for Zooming & Panning
    const gViewport = document.createElementNS('http://www.w3.org/2000/svg', 'g');
    gViewport.setAttribute('class', 'viewport-group');
    gViewport.setAttribute('transform', `scale(${this.zoomLevel})`);
    svg.appendChild(gViewport);

    if (!this.graphData.nodes || this.graphData.nodes.length === 0) {
      this.refresh();
      return;
    }

    // 1. Draw Links
    (this.graphData.links || []).forEach((link) => {
      const src = this.graphData.nodes.find((n) => n.id === link.source);
      const tgt = this.graphData.nodes.find((n) => n.id === link.target);
      if (!src || !tgt) return;

      const isUp = link.status === 'UP';
      const line = document.createElementNS('http://www.w3.org/2000/svg', 'line');
      line.setAttribute('x1', src.x);
      line.setAttribute('y1', src.y);
      line.setAttribute('x2', tgt.x);
      line.setAttribute('y2', tgt.y);
      line.setAttribute('stroke', isUp ? '#94a3b8' : '#f43f5e');
      line.setAttribute('stroke-width', isUp ? '2' : '2.5');
      line.setAttribute('stroke-dasharray', isUp ? 'none' : '4,4');
      line.setAttribute('stroke-opacity', '0.7');
      gViewport.appendChild(line);
    });

    // 2. Draw Nodes (Pastel Accents)
    (this.graphData.nodes || []).forEach((node) => {
      const gNode = document.createElementNS('http://www.w3.org/2000/svg', 'g');
      gNode.setAttribute('transform', `translate(${node.x}, ${node.y})`);
      gNode.style.cursor = 'pointer';

      const isUp = node.status === 'UP';
      const isCore = node.layer === 3 || (node.label && node.label.toLowerCase().includes('core'));
      const isServer = node.layer === 4 || (node.label && node.label.toLowerCase().includes('srv'));
      const radius = isCore ? 20 : (isServer ? 16 : 14);

      // Outer pastel halo
      const halo = document.createElementNS('http://www.w3.org/2000/svg', 'circle');
      halo.setAttribute('r', radius + 5);
      halo.setAttribute('fill', isUp ? 'rgba(64, 145, 108, 0.18)' : 'rgba(225, 29, 72, 0.18)');
      gNode.appendChild(halo);

      // Main Circle (Pastel tones)
      const circle = document.createElementNS('http://www.w3.org/2000/svg', 'circle');
      circle.setAttribute('r', radius);
      circle.setAttribute('fill', isCore ? '#c4b5fd' : (isServer ? '#7dd3fc' : '#86efac'));
      circle.setAttribute('stroke', isUp ? '#2d6a4f' : '#be123c');
      circle.setAttribute('stroke-width', '2.5');
      gNode.appendChild(circle);

      // Icon symbol inside node
      const icon = document.createElementNS('http://www.w3.org/2000/svg', 'text');
      icon.setAttribute('text-anchor', 'middle');
      icon.setAttribute('dominant-baseline', 'central');
      icon.setAttribute('font-size', '11px');
      icon.setAttribute('fill', '#1f2937');
      icon.textContent = isCore ? '👑' : (isServer ? '💾' : '🔌');
      gNode.appendChild(icon);

      // Primary Device Name Label (Warm Dark Espresso)
      const textName = document.createElementNS('http://www.w3.org/2000/svg', 'text');
      textName.setAttribute('y', radius + 15);
      textName.setAttribute('text-anchor', 'middle');
      textName.setAttribute('fill', '#2d2a26');
      textName.setAttribute('font-size', '11px');
      textName.setAttribute('font-weight', '700');
      textName.textContent = node.label ? node.label.split('.')[0] : 'Device';
      gNode.appendChild(textName);

      // Sub IP Label (Warm Stone)
      const textIP = document.createElementNS('http://www.w3.org/2000/svg', 'text');
      textIP.setAttribute('y', radius + 27);
      textIP.setAttribute('text-anchor', 'middle');
      textIP.setAttribute('fill', '#78716c');
      textIP.setAttribute('font-size', '9.5px');
      textIP.setAttribute('font-family', 'var(--font-mono)');
      textIP.textContent = node.ip || '10.0.0.x';
      gNode.appendChild(textIP);

      // Click Event -> Show Floating Card
      gNode.addEventListener('click', (e) => {
        e.stopPropagation();
        this.showFloatingCard(node);
      });

      gViewport.appendChild(gNode);
    });
  },

  showFloatingCard(node) {
    this.selectedNode = node;
    const card = document.getElementById('map-floating-card');
    const nameEl = document.getElementById('map-card-name');
    const bodyEl = document.getElementById('map-card-body');

    if (!card || !bodyEl) return;

    const isUp = node.status === 'UP';
    nameEl.textContent = node.label || 'Device Details';
    bodyEl.innerHTML = `
      <div><strong>Status:</strong> <span class="status-badge ${isUp ? 'green' : 'red'}">${isUp ? '🟢 Online' : '🔴 Offline'}</span></div>
      <div><strong>IP Address:</strong> <span class="ip-tag">${node.ip || '10.0.0.1'}</span></div>
      <div><strong>Device Type:</strong> <span class="badge badge-info">${node.type || 'Router'}</span></div>
      <div><strong>Processor Load:</strong> ${(node.cpu || 20).toFixed(1)}%</div>
      <div><strong>Memory Load:</strong> ${(node.memory || 35).toFixed(1)}%</div>
    `;

    card.classList.remove('hidden');
  },
};

document.addEventListener('DOMContentLoaded', () => {
  TopologyModule.init();
});
