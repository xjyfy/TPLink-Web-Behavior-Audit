// 设备管理日志（v3.4 自 app.js 按页面拆分；全局函数见 js/common.js）
// ---------- 设备管理日志 ----------
if (document.getElementById('sysLogBody')) {
  let sysPage = 1, sysTotalPages = 1;
  (function initSysRange() {
    const s = document.getElementById('dStart');
    const e = document.getElementById('dEnd');
    if (!s.value) {
      const end = new Date();
      s.value = toLocal(new Date(end.getTime() - 24 * 3600 * 1000));
      e.value = toLocal(end);
    }
  })();
  // 模块下拉：用库中实际出现过的模块填充，避免硬编码漏掉新模块
  api('/api/system_logs/modules').then(d => {
    const sel = document.getElementById('dModule');
    (d.rows || []).forEach(m => {
      if (!m.module) return;
      const o = document.createElement('option');
      o.value = m.module;
      o.textContent = `${m.module}（${m.n}）`;
      sel.appendChild(o);
    });
  }).catch(() => {});

  function buildSysQs() {
    const q = new URLSearchParams({
      start: dtToDb(document.getElementById('dStart').value),
      end: dtToDb(document.getElementById('dEnd').value),
      module: document.getElementById('dModule').value,
      event_type: document.getElementById('dType').value,
      keyword: document.getElementById('dKw').value.trim(),
      page: sysPage, size: 50
    });
    q.forEach((v, k) => { if (!v) q.delete(k); });
    return q;
  }

  function loadSysLogs() {
    const q = buildSysQs();
    const sb = document.getElementById('sysLogBody');
    if (sb) sb.innerHTML = '<tr><td colspan="6" style="text-align:center;color:#888;padding:16px">正在查询…（时间范围越大越慢）</td></tr>';
    return api('/api/system_logs?' + q.toString()).then(d => {
      sysTotalPages = Math.max(1, Math.ceil(d.total / 50));
      document.getElementById('sysTotalLbl').textContent = `共 ${d.total} 条`;
      document.getElementById('sysPageInfo').textContent = `第 ${d.page} / ${sysTotalPages} 页`;
      document.getElementById('dFirstBtn').disabled = d.page <= 1;
      document.getElementById('dPrevBtn').disabled = d.page <= 1;
      document.getElementById('dNextBtn').disabled = d.page >= sysTotalPages;
      document.getElementById('dLastBtn').disabled = d.page >= sysTotalPages;
      if (!d.rows.length) {
        document.getElementById('sysLogBody').innerHTML =
          '<tr><td colspan="6" style="text-align:center;color:#888;padding:16px">该时间段内没有设备系统日志</td></tr>';
        return;
      }
      document.getElementById('sysLogBody').innerHTML = d.rows.map(r => `
        <tr>
          <td>${r.ts}</td>
          <td>${escapeHtml(r.device_name || '')}${r.device_ip ? `<br><span class="hnote">${escapeHtml(r.device_ip)}</span>` : ''}</td>
          <td>${escapeHtml(r.module || '')}</td>
          <td>${escapeHtml(r.level || '')}</td>
          <td><span class="tag tag-${r.event_type || 'other'}">${TAG[r.event_type] || escapeHtml(r.event_type || '')}</span></td>
          <td class="raw" title="${escapeHtml(r.raw || '')}">${escapeHtml(r.raw || '')}</td>
        </tr>`).join('');
    }).catch(() => {});
  }

  document.getElementById('sysSearchBtn').onclick = () => { sysPage = 1; loadSysLogs(); };
  document.getElementById('dPrevBtn').onclick = () => { if (sysPage > 1) { sysPage--; loadSysLogs(); } };
  document.getElementById('dNextBtn').onclick = () => { sysPage++; loadSysLogs(); };
  document.getElementById('dFirstBtn').onclick = () => { sysPage = 1; loadSysLogs(); };
  document.getElementById('dLastBtn').onclick = () => { sysPage = sysTotalPages; loadSysLogs(); };
  document.getElementById('dJumpBtn').onclick = () => {
    const p = parseInt(document.getElementById('dJumpPage').value);
    if (p >= 1 && p <= sysTotalPages) { sysPage = p; loadSysLogs(); }
  };
  document.getElementById('dJumpPage').addEventListener('keydown', e => {
    if (e.key === 'Enter') document.getElementById('dJumpBtn').click();
  });
  document.getElementById('dKw').addEventListener('keydown', e => {
    if (e.key === 'Enter') { sysPage = 1; loadSysLogs(); }
  });
  loadSysLogs();
}
withBusy('sysSearchBtn', '查询中…');
