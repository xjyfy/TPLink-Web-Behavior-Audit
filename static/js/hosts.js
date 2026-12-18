// 终端管理（v3.4 自 app.js 按页面拆分；全局函数见 js/common.js）
// ---------- 终端管理 ----------
if (document.getElementById('hostBody')) {
  let hostPage = 1;
  const HOST_SIZE = 20;
  function loadHosts() {
    const kw = document.getElementById('hKw').value.trim();
    const off = document.getElementById('hOffline') ? document.getElementById('hOffline').value : '';
    const q = new URLSearchParams({page: hostPage, size: HOST_SIZE});
    if (kw) q.set('keyword', kw);
    if (off) q.set('offline_days', off);
    return api('/api/hosts?' + q.toString()).then(d => {
      document.getElementById('onlineCnt').textContent = d.online_total;
      document.getElementById('allCnt').textContent = d.all_total;
      document.getElementById('hTotal').textContent = `共 ${d.total} 台设备`;
      const totalPages = Math.max(1, Math.ceil(d.total / HOST_SIZE));
      document.getElementById('hPageInfo').textContent = `第 ${d.page} / ${totalPages} 页`;
      document.getElementById('hPrev').disabled = d.page <= 1;
      document.getElementById('hNext').disabled = d.page >= totalPages;
      document.getElementById('hostBody').innerHTML = d.rows.map(h => {
        const ip = h.ip||'';
        const p = n => String(n).padStart(2,'0');
        const o = new Date(Date.now()-3600*1000);
        const oneHourAgo = `${o.getFullYear()}-${p(o.getMonth()+1)}-${p(o.getDate())}T${p(o.getHours())}:${p(o.getMinutes())}`;
        const ipLink = ip ? `<a href="/logs?host_ip=${encodeURIComponent(ip)}&start=${oneHourAgo}" style="color:#1f6feb">${ip}</a>` : '';
        return `
        <tr>
          <td><input id="note_${(h.mac||'').replace(/[^a-zA-Z0-9]/g,'')}" value="${(h.note||'').replace(/"/g,'&quot;')}" style="width:160px;padding:4px;border:1px solid #ccc;border-radius:4px"></td>
          <td>${h.online?'<span class="dot-online"></span>在线':'<span class="dot-offline"></span>离线'}</td>
          <td><code>${h.mac||''}</code></td>
          <td style="color:#555">${h.hostname||''}</td>
          <td>${ipLink}</td>
          <td>${h.first_seen||''}</td>
          <td>${h.last_seen||''}</td>
          <td><button data-mac="${h.mac||''}" class="saveNote">保存</button> <button data-mac="${h.mac||''}" class="delHost" style="color:#c41d7f">删除</button></td>
        </tr>`;
      }).join('') || '<tr><td colspan="8" style="color:#999">暂无终端数据（收到 DHCP 日志后自动生成）</td></tr>';
      document.querySelectorAll('.saveNote').forEach(b => b.onclick = async () => {
        const mac = b.getAttribute('data-mac');
        const id = 'note_' + mac.replace(/[^a-zA-Z0-9]/g,'');
        const note = document.getElementById(id).value;
        const r = await fetch('/api/hosts/note', {method:'POST', headers:{'Content-Type':'application/json'},
          body: JSON.stringify({mac, note})}).then(r=>r.json());
        b.textContent = r.ok ? '已保存' : '失败';
        setTimeout(()=>b.textContent='保存', 1500);
      });
      document.querySelectorAll('.delHost').forEach(b => b.onclick = async () => {
        const mac = b.getAttribute('data-mac');
        if (!confirm('确认删除该终端记录？删除后若 DHCP 日志再次出现将自动重新添加。')) return;
        const r = await fetch('/api/hosts/delete', {method:'POST', headers:{'Content-Type':'application/json'},
          body: JSON.stringify({mac})}).then(r=>r.json());
        if (r.ok) loadHosts(); else alert('删除失败：'+(r.error||''));
      });
    }).catch(() => {});
  }
  document.getElementById('hSearch').onclick = () => { hostPage = 1; loadHosts(); };
  const hOff = document.getElementById('hOffline');
  if (hOff) hOff.onchange = () => { hostPage = 1; loadHosts(); };
  document.getElementById('hExport').onclick = () => { window.location = '/api/hosts.csv'; };
  document.getElementById('hImport').onclick = () => document.getElementById('hCsvFile').click();
  document.getElementById('hCsvFile').addEventListener('change', async () => {
    const f = document.getElementById('hCsvFile').files[0];
    document.getElementById('hCsvFile').value = '';
    const msg = document.getElementById('hImportMsg');
    if (!f) return;
    const fd = new FormData(); fd.append('file', f);
    const r = await fetch('/api/hosts/import', {method:'POST', body:fd}).then(r=>r.json());
    msg.textContent = r.ok
      ? ('✔ 成功导入 ' + r.imported + ' 条，跳过 ' + r.skipped + ' 条（MAC 为主键自动覆盖）')
      : ('导入失败：' + (r.error||''));
    if (r.ok) loadHosts();
  });
  document.getElementById('hPrev').onclick = () => { if(hostPage>1){hostPage--;loadHosts();} };
  document.getElementById('hNext').onclick = () => { hostPage++; loadHosts(); };
  loadHosts();
}
withBusy('hSearch', '搜索中…');
