/**
 * NetMonitor Wireshark-Grade Packet Inspector Module
 */

window.PacketModule = {
  packets: [],

  async refresh() {
    try {
      const resp = await NetMonitorApp.apiGet('/api/v1/packets/recent?limit=50');
      if (resp.success) {
        this.packets = resp.data;
        this.renderTable();
      }
    } catch (e) {
      console.error('Packet inspector fetch failed:', e);
    }
  },

  renderTable() {
    const tbody = document.getElementById('table-packet-frames');
    if (!tbody) return;

    if (this.packets.length === 0) {
      tbody.innerHTML = '<tr><td colspan="7" class="empty-state">No packets captured yet.</td></tr>';
      return;
    }

    tbody.innerHTML = this.packets.map((p) => `
      <tr style="cursor: pointer;" onclick="PacketModule.inspectFrame(${p.frame_number})">
        <td>${p.frame_number}</td>
        <td>${new Date(p.timestamp * 1000).toISOString().substr(11, 8)}</td>
        <td>${p.src_ip}</td>
        <td>${p.dst_ip}</td>
        <td><span class="badge badge-info">${p.l7_proto || p.l4_proto}</span></td>
        <td>${p.captured_len} B</td>
        <td style="color: var(--text-muted);">${p.l7_summary}</td>
      </tr>
    `).join('');
  },

  inspectFrame(frameNum) {
    const packet = this.packets.find((p) => p.frame_number === frameNum);
    if (!packet) return;

    const treeView = document.getElementById('packet-tree-view');
    const hexView = document.getElementById('packet-hex-view');

    // 1. Render Protocol Dissection Tree
    treeView.innerHTML = `
      <div><strong>Frame ${packet.frame_number}:</strong> ${packet.captured_len} bytes on wire</div>
      <div class="tree-node">
        <strong>Ethernet II:</strong> Src: ${packet.src_mac}, Dst: ${packet.dst_mac}
      </div>
      <div class="tree-node">
        <strong>Internet Protocol Version ${packet.ip_version}:</strong> Src: ${packet.src_ip}, Dst: ${packet.dst_ip}
      </div>
      <div class="tree-node">
        <strong>${packet.l4_proto}:</strong> Src Port: ${packet.src_port}, Dst Port: ${packet.dst_port}
        ${packet.tcp_flags ? `<div>Flags: [${packet.tcp_flags}]</div>` : ''}
        ${packet.tcp_seq ? `<div>Seq: ${packet.tcp_seq}, Ack: ${packet.tcp_ack}</div>` : ''}
      </div>
      <div class="tree-node">
        <strong>${packet.l7_proto}:</strong> ${packet.l7_summary}
      </div>
    `;

    // 2. Format Hex Dump
    hexView.textContent = this.formatHexDump(packet.raw_hex || '');
  },

  formatHexDump(hexStr) {
    if (!hexStr) return 'No raw payload available.';
    let out = '';
    for (let i = 0; i < hexStr.length; i += 32) {
      const chunk = hexStr.substr(i, 32);
      const offset = (i / 2).toString(16).padStart(8, '0');
      let bytesFormatted = '';
      let ascii = '';

      for (let j = 0; j < chunk.length; j += 2) {
        const byteHex = chunk.substr(j, 2);
        bytesFormatted += byteHex + ' ';
        const charCode = parseInt(byteHex, 16);
        ascii += (charCode >= 32 && charCode <= 126) ? String.fromCharCode(charCode) : '.';
      }

      out += `${offset}  ${bytesFormatted.padEnd(48, ' ')} |${ascii}|\n`;
    }
    return out;
  },
};
