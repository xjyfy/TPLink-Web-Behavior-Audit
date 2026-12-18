// 导出与清理/系统设置（v3.4 自 app.js 按页面拆分；全局函数见 js/common.js）
// ---------- 导出 ----------
if (document.getElementById('exportBtn')) {
  fillLocalDefault();
  document.getElementById('exportBtn').onclick = () => {
    const s = dtToDb(document.getElementById('eStart').value);
    const e = dtToDb(document.getElementById('eEnd').value);
    window.location = `/api/export.csv?start=${s}&end=${e}`;
  };
  document.getElementById('clearBtn').onclick = async () => {
    if (!confirm('确认清空该时间段已导出的日志？此操作不可恢复。')) return;
    const s = dtToDb(document.getElementById('eStart').value);
    const e = dtToDb(document.getElementById('eEnd').value);
    const r = await fetch('/api/clear', {method:'POST', headers:{'Content-Type':'application/json'},
      body: JSON.stringify({start:s, end:e})}).then(r=>r.json());
    document.getElementById('clearResult').textContent = r.ok ? `已删除 ${r.deleted} 条日志` : ('失败: '+(r.error||''));
  };
  document.getElementById('importBtn').onclick = async () => {
    const f = document.getElementById('csvFile').files[0];
    if (!f) return;
    const fd = new FormData(); fd.append('file', f);
    const r = await fetch('/api/import_csv', {method:'POST', body:fd}).then(r=>r.json());
    document.getElementById('importResult').textContent = r.ok ? `成功导入 ${r.imported} 条` : ('失败: '+(r.error||''));
  };
  // 系统设置：保留天数 + 不保存上网行为日志开关
  api('/api/settings').then(s => {
    document.getElementById('setDays').value = s.keep_days;
    document.getElementById('dropWebUsage').checked = !!s.drop_web_usage;
    const cc = document.getElementById('setConcurrency');
    if (cc) cc.value = s.dns_concurrency;
    const de = document.getElementById('dnsEnabled');
    if (de) de.checked = !!s.dns_enabled;
    const dh = document.getElementById('dnsHost');
    if (dh) dh.value = s.dns_host;
    const dp = document.getElementById('dnsPort');
    if (dp) dp.value = s.dns_port;
  });
  const saveDnsBtn = document.getElementById('saveDnsBtn');
  if (saveDnsBtn) saveDnsBtn.onclick = async () => {
    const on = document.getElementById('dnsEnabled').checked;
    const host = document.getElementById('dnsHost').value.trim();
    const port = parseInt(document.getElementById('dnsPort').value);
    if (!host) { document.getElementById('dnsResult').textContent = '接口服务器地址不能为空'; return; }
    if (!port || port < 1 || port > 65535) { document.getElementById('dnsResult').textContent = '端口须在 1-65535 之间'; return; }
    const r = await fetch('/api/settings', {method:'POST', headers:{'Content-Type':'application/json'},
      body: JSON.stringify({dns_enabled: on, dns_host: host, dns_port: port})}).then(r=>r.json());
    document.getElementById('dnsResult').textContent = r.ok ? `已保存：网站名称查询${on?'开启':'关闭'}，接口 ${host}:${port}` : ('失败: '+(r.error||''));
  };
  document.getElementById('saveDaysBtn').onclick = async () => {
    const days = parseInt(document.getElementById('setDays').value);
    const r = await fetch('/api/settings', {method:'POST', headers:{'Content-Type':'application/json'},
      body: JSON.stringify({keep_days:days})}).then(r=>r.json());
    document.getElementById('daysResult').textContent = r.ok ? `已保存：保留 ${days} 天` : ('失败: '+(r.error||''));
  };
  document.getElementById('saveDropBtn').onclick = async () => {
    const on = document.getElementById('dropWebUsage').checked;
    const r = await fetch('/api/settings', {method:'POST', headers:{'Content-Type':'application/json'},
      body: JSON.stringify({drop_web_usage: on})}).then(r=>r.json());
    document.getElementById('dropResult').textContent = r.ok
      ? (on ? '已开启：上网行为日志将被丢弃（约 2 秒内生效）' : '已关闭：上网行为日志将正常入库（约 2 秒内生效）')
      : ('失败: '+(r.error||''));
  };
  const concBtn = document.getElementById('saveConcBtn');
  if (concBtn) concBtn.onclick = async () => {
    const conc = parseInt(document.getElementById('setConcurrency').value);
    if (!conc || conc < 1 || conc > 100) {
      document.getElementById('concResult').textContent = '并发数须在 1-100 之间';
      return;
    }
    const r = await fetch('/api/settings', {method:'POST', headers:{'Content-Type':'application/json'},
      body: JSON.stringify({dns_concurrency: conc})}).then(r=>r.json());
    document.getElementById('concResult').textContent = r.ok ? `已保存：域名解析并发数 ${conc}` : ('失败: '+(r.error||''));
  };
  const resetBreakerBtn = document.getElementById('resetBreakerBtn');
  if (resetBreakerBtn) resetBreakerBtn.onclick = async () => {
    const r = await fetch('/api/resolver/reset', {method:'POST'}).then(r=>r.json());
    document.getElementById('breakerResult').textContent = r.ok ? '已重置域名解析熔断' : ('失败: '+(r.error||''));
  };
  const clearCacheBtn = document.getElementById('clearCacheBtn');
  const loadCacheCount = async () => {
    const el = document.getElementById('cacheCount');
    if (!el) return;
    try {
      const r = await fetch('/api/resolver/cache_count').then(r=>r.json());
      el.textContent = r.ok ? r.count : '-';
    } catch(e) { el.textContent = '-'; }
  };
  loadCacheCount();
  if (clearCacheBtn) clearCacheBtn.onclick = async () => {
    if (!confirm('确认清空全部域名缓存？清空后下次命中会重新调用接口解析。')) return;
    const r = await fetch('/api/resolver/clear_cache', {method:'POST'}).then(r=>r.json());
    document.getElementById('clearCacheResult').textContent = r.ok ? (r.msg||'已清空域名缓存') : ('失败: '+(r.error||''));
    loadCacheCount();
  };
  document.getElementById('restartBtn').onclick = async () => {
    if (!confirm('确认重启 Web 界面进程？约 5 秒无法访问页面；日志接收与入库不受影响。')) return;
    const r = await fetch('/api/restart', {method:'POST'}).then(r=>r.json());
    document.getElementById('restartResult').textContent = r.msg || '重启中...';
    setTimeout(() => window.location.href = '/', 3000);
  };
  // ---------- 排除 IP 管理 ----------
  const exIpBody = document.getElementById('exIpBody');
  const loadExcludedIps = async () => {
    if (!exIpBody) return;
    const r = await fetch('/api/admin/excluded_ips').then(r=>r.json()).catch(()=>({ok:false}));
    const empty = document.getElementById('exIpEmpty');
    if (!r.ok || !r.ips || !r.ips.length) {
      exIpBody.innerHTML = '';
      if (empty) empty.style.display = '';
      return;
    }
    if (empty) empty.style.display = 'none';
    exIpBody.innerHTML = r.ips.map(x => `
      <tr>
        <td>${escapeHtml(x.ip)}</td>
        <td>${escapeHtml(x.note || '')}</td>
        <td>${escapeHtml(x.created_at || '')}</td>
        <td><button class="danger" data-del="${escapeHtml(x.ip)}">删除</button></td>
      </tr>`).join('');
  };
  document.getElementById('addExIpBtn')?.addEventListener('click', async () => {
    const ip = document.getElementById('exIpInput').value.trim();
    const note = document.getElementById('exNoteInput').value.trim();
    const res = document.getElementById('exIpResult');
    if (!ip) { res.textContent = '请输入要排除的 IP'; return; }
    const r = await fetch('/api/admin/excluded_ips', {method:'POST', headers:{'Content-Type':'application/json'},
      body: JSON.stringify({ip, note})}).then(r=>r.json());
    res.textContent = r.ok ? r.msg : ('失败: '+(r.error||''));
    if (r.ok) {
      document.getElementById('exIpInput').value = '';
      document.getElementById('exNoteInput').value = '';
      loadExcludedIps();
    }
  });
  exIpBody?.addEventListener('click', async (e) => {
    const btn = e.target.closest('button[data-del]');
    if (!btn) return;
    if (!confirm(`确认移除排除 IP ${btn.dataset.del}？`)) return;
    const r = await fetch('/api/admin/excluded_ips?ip=' + encodeURIComponent(btn.dataset.del), {method:'DELETE'}).then(r=>r.json());
    document.getElementById('exIpResult').textContent = r.ok ? r.msg : ('失败: '+(r.error||''));
    loadExcludedIps();
  });
  loadExcludedIps();
}
