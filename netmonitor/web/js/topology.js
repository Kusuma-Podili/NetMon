/**
 * NetMonitor Interactive Network Topology Graph Module
 */

window.TopologyModule = {
  svg: null,
  graphData: { nodes: [], links: [] },
  selectedNode: null,

  async refresh() {
    try {
      const resp = await NetMonitorApp.apiGet('/api/v1/topology/graph');
      if (resp.success) {
        this.graphData = resp.data;
        this.render();
      }
    } catch (e) {
      console.error('Topology fetch failed:', e);
    }
  },

  render() {
    const svg = document.getElementById('topology-svg');
    if (!svg) return;
    svg.innerHTML = ''; // Clear canvas

    const width = svg.clientWidth || 1000;
    const height = 600;

    // 1. Draw Links
    this.graphData.links.forEach((link) => {
      const srcNode = this.graphData.nodes.find((n) => n.id === link.source);
      const tgtNode = this.graphData.nodes.find((n) => n.id === link.target);
      if (!srcNode || !tgtNode) return;

      const line = document.createElementNS('http://www.w3.org/2000/svg', 'line');
      line.setAttribute('x1', srcNode.x);
      line.setAttribute('y1', srcNode.y);
      line.setAttribute('x2', tgtNode.x);
      line.setAttribute('y2', tgtNode.y);
      line.setAttribute('stroke', link.status === 'UP' ? '#3b82f6' : '#ef4444');
      line.setAttribute('stroke-width', link.speed >= 100000000000 ? '3.5' : (link.speed >= 40000000000 ? '2.5' : '1.5'));
      line.setAttribute('stroke-opacity', '0.6');
      svg.appendChild(line);
    });

    // 2. Draw Nodes
    this.graphData.nodes.forEach((node) => {
      const g = document.createElementNS('http://www.w3.org/2000/svg', 'g');
      g.setAttribute('transform', `translate(${node.x}, ${node.y})`);
      g.style.cursor = 'pointer';

      // Node circle
      const circle = document.createElementNS('http://www.w3.org/2000/svg', 'circle');
      circle.setAttribute('r', node.layer === 3 ? '18' : (node.layer === 2 ? '14' : '11'));
      circle.setAttribute('fill', node.layer === 3 ? '#8b5cf6' : (node.layer === 2 ? '#3b82f6' : (node.layer === 4 ? '#f59e0b' : '#06b6d4')));
      circle.setAttribute('stroke', node.status === 'UP' ? '#10b981' : '#ef4444');
      circle.setAttribute('stroke-width', '2.5');

      // Label text
      const text = document.createElementNS('http://www.w3.org/2000/svg', 'text');
      text.setAttribute('y', 28);
      text.setAttribute('text-anchor', 'middle');
      text.setAttribute('fill', '#f9fafb');
      text.setAttribute('font-size', '11px');
      text.setAttribute('font-family', 'var(--font-mono)');
      text.textContent = node.label.split('.')[0];

      g.appendChild(circle);
      g.appendChild(text);

      g.addEventListener('click', () => this.showNodeDetails(node));
      svg.appendChild(g);
    });
  },

  showNodeDetails(node) {
    const card = document.getElementById('topo-details-card');
    const title = document.getElementById('topo-card-title');
    const body = document.getElementById('topo-card-body');
    const btnClose = document.getElementById('btn-close-topo-card');

    if (!card || !body) return;
    title.textContent = node.label;
    body.innerHTML = `
      <p><strong>IP Address:</strong> ${node.ip}</p>
      <p><strong>Device Type:</strong> <span class="badge badge-info">${node.type}</span></p>
      <p><strong>Network Layer:</strong> Layer ${node.layer}</p>
      <p><strong>Status:</strong> <span class="badge ${node.status === 'UP' ? 'badge-success' : 'badge-danger'}">${node.status}</span></p>
      <p><strong>CPU Load:</strong> ${node.cpu.toFixed(1)}%</p>
      <p><strong>Memory Load:</strong> ${node.memory.toFixed(1)}%</p>
    `;
    card.classList.remove('hidden');

    if (btnClose) {
      btnClose.onclick = () => card.classList.add('hidden');
    }
  },
};
