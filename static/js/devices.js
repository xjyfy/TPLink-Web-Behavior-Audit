// 数据来源设备（v3.4 自 app.js 按页面拆分；全局函数见 js/common.js）
// ---------- 数据来源设备 ----------
if (document.getElementById('devBody')) {
  function loadDevices() {
    api('/api/devices').then(list => {
      document.getElementById('devBody').innerHTML = list.map(d => `
        <tr>
          <td><code>${d.device_ip||''}</code></td>
          <td>${d.device_name||''}</td>
          <td><input id="dev_${(d.device_ip||'').replace(/[^a-zA-Z0-9]/g,'')}" value="${(d.custom_name||'').replace(/"/g,'&quot;')}" placeholder="自定义显示名" style="width:200px;padding:4px;border:1px solid #ccc;border-radius:4px"></td>
          <td>${d.n}</td>
          <td>${d.last_seen||''}</td>
          <td>${d.enabled===0?'<span style="color:#c41d7f">已禁用</span>':'<span class="dot-online"></span>启用'}</td>
          <td>
            <button data-ip="${d.device_ip||''}" class="saveDev">保存</button>
            <button data-ip="${d.device_ip||''}" data-en="${d.enabled===0?1:0}" class="togDev">${d.enabled===0?'启用':'禁用'}</button>
          </td>
        </tr>`).join('') || '<tr><td colspan="7" style="color:#999">暂无设备数据</td></tr>';
      document.querySelectorAll('.saveDev').forEach(b => b.onclick = async () => {
        const ip = b.getAttribute('data-ip');
        const id = 'dev_' + ip.replace(/[^a-zA-Z0-9]/g,'');
        const name = document.getElementById(id).value;
        const r = await fetch('/api/devices/name', {method:'POST', headers:{'Content-Type':'application/json'},
          body: JSON.stringify({device_ip:ip, custom_name:name})}).then(r=>r.json());
        b.textContent = r.ok ? '已保存' : '失败';
      });
      document.querySelectorAll('.togDev').forEach(b => b.onclick = async () => {
        const ip = b.getAttribute('data-ip');
        const en = b.getAttribute('data-en');
        const action = en==='1' ? '启用' : '禁用';
        if (en==='0' && !confirm('确认禁用该设备？禁用后其上报的 syslog 将被丢弃。')) return;
        const r = await fetch('/api/devices/toggle', {method:'POST', headers:{'Content-Type':'application/json'},
          body: JSON.stringify({device_ip:ip, enabled:en==='1'})}).then(r=>r.json());
        if (r.ok) loadDevices(); else alert('操作失败：'+(r.error||''));
      });
    });
  }
  loadDevices();
}
