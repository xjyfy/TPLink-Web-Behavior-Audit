// 日志查询（v3.4 自 app.js 按页面拆分；全局函数见 js/common.js）
// ---------- 日志查询 ----------
// P3 键集分页：游标栈记录每页起点 before_id，上一页弹栈回退，深翻不再 OFFSET
let pageIdx = 1;
let curBefore = null;
let nextBefore = null;
const cursorStack = [];
function resetCursor() { pageIdx = 1; curBefore = null; nextBefore = null; cursorStack.length = 0; }
if (document.getElementById('logBody')) {
  // P3：日志页默认窗口最近 24 小时（空窗口全量 COUNT 过慢）；导出页仍默认 1 小时
  (function default24h() {
    const end = new Date();
    const start = new Date(end.getTime() - 24 * 3600 * 1000);
    if (!document.getElementById('fStart').value) document.getElementById('fStart').value = toLocal(start);
    if (!document.getElementById('fEnd').value) document.getElementById('fEnd').value = toLocal(end);
  })();
  // 从 URL 预填筛选（图表点击跳转过来）
  const up = new URLSearchParams(location.search);
  if (up.get('host_ip')) document.getElementById('fHost').value = up.get('host_ip');
  if (up.get('app_name')) document.getElementById('fApp').value = up.get('app_name');
  if (up.get('keyword')) document.getElementById('fKw').value = up.get('keyword');
  if (up.get('event_type')) document.getElementById('fType').value = up.get('event_type');
  let hostMode = 'ip'; // 'ip' or 'note'
  // 应用类别多选：[] 表示"全部"；否则为已选类别名数组
  let selectedCats = [];
  (function initCatSelect(){
    const sel = document.getElementById('catSel');
    if (!sel) return;
    const btn = document.getElementById('catBtn');
    const menu = document.getElementById('catMenu');
    const grid = document.getElementById('catGrid');
    document.addEventListener('click', e => {
      if (!sel.contains(e.target)) menu.style.display = 'none';
    });
    btn.onclick = (e) => { e.stopPropagation(); menu.style.display = menu.style.display==='none' ? 'block' : 'none'; };
    fetch('/api/categories').then(r=>r.json()).then(d => {
      (d.rows||[]).forEach(c => {
        const lb = document.createElement('label');
        lb.className='cat-opt';
        const cb=document.createElement('input'); cb.type='checkbox'; cb.className='cat-cb'; cb.value=c.k;
        const sp=document.createElement('span'); sp.textContent = c.k;
        lb.appendChild(cb); lb.appendChild(sp);
        grid.appendChild(lb);
      });
      updateCatState();
    });
    function updateCatState(){
      const boxes=[...grid.querySelectorAll('.cat-cb')];
      const allBox=boxes.find(b=>b.value==='');
      const spec=boxes.filter(b=>b.value!=='');
      if (allBox.checked) { spec.forEach(b=>b.checked=false); selectedCats=[]; }
      else selectedCats = spec.filter(b=>b.checked).map(b=>b.value);
      spec.forEach(b=>b.disabled = (selectedCats.length>=5 && !b.checked));
      btn.textContent = (allBox.checked || selectedCats.length===0) ? '全部'
        : selectedCats.length===1 ? selectedCats[0]
        : selectedCats.slice(0,2).join('、') + ' 等' + selectedCats.length + ' 项';
      btn.title='当前选择：' + ((allBox.checked||selectedCats.length===0) ? '全部' : selectedCats.join('、'));
    }
    grid.addEventListener('change', e=>{
      const cb=e.target.closest('.cat-cb'); if(!cb) return;
      if (cb.value==='') {
        grid.querySelectorAll('.cat-cb').forEach(b=>{ if(b.value!=='') b.checked=false; });
      } else if (cb.checked) {
        const allBox=grid.querySelector('.cat-cb[value=""]');
        if (allBox) allBox.checked=false;
        const spec=[...grid.querySelectorAll('.cat-cb')].filter(b=>b.value!==''&&b.checked);
        if (spec.length>5) cb.checked=false; // 最多5种
      }
      updateCatState();
    });
  })();
  function renderHostCell(r) {
    if (hostMode === 'note') {
      return r.host_note ? r.host_note : (r.host_ip||'');
    }
    return (r.host_ip||'') + (r.host_note ? `<br><span class="hnote">${r.host_note}</span>` : '');
  }
  function updateHostHead() {
    document.getElementById('hostHeadMode').textContent = hostMode === 'note' ? '(按备注)' : '(按IP)';
  }
  document.getElementById('hostHead').onclick = () => {
    hostMode = hostMode === 'ip' ? 'note' : 'ip';
    updateHostHead(); loadLogs();
  };
  updateHostHead();

  function buildLogsQs() {
    const q = new URLSearchParams({
      start: dtToDb(document.getElementById('fStart').value),
      end: dtToDb(document.getElementById('fEnd').value),
      host_ip: document.getElementById('fHost').value.trim(),
      event_type: document.getElementById('fType').value,
      app_category: selectedCats.join(','),
      app_name: document.getElementById('fApp').value.trim(),
      keyword: document.getElementById('fKw').value.trim(),
      size: 50
    });
    if (curBefore) q.set('before_id', curBefore);
    q.forEach((v,k)=>{ if(!v) q.delete(k); });
    return q;
  }
  function escHtml(s) {
    return String(s==null?'':s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
  }
  // 应用名列：域名已解析出网站名时，优先显示网站名（无则"未知"）+境内绿点/非境内黄点，点击切换域名；否则显示应用名
  function renderAppName(r) {
    const site = (r.site_name||'').trim();
    if (r.domain && site) {
      const dot = r.geo_tag === 'CN' ? 'dot-green' : 'dot-yellow';
      return `<span class="dot ${dot}"></span><span class="site-txt" data-domain="${escHtml(r.domain)}" data-site="${escHtml(site)}" title="${escHtml(r.domain)}">${escHtml(site)}</span>`;
    }
    return escHtml(r.app_name||'');
  }
  function loadLogs() {
    const q = buildLogsQs();
    const lb = document.getElementById('logBody');
    if (lb) lb.innerHTML = '<tr><td colspan="7" style="text-align:center;color:#888;padding:16px">正在查询…</td></tr>';
    return api('/api/logs?' + q.toString()).then(d => {
      nextBefore = d.next_before_id;
      document.getElementById('totalLbl').textContent = `共 ${d.total} 条`;
      document.getElementById('pageInfo').textContent = `第 ${pageIdx} 页`;
      document.getElementById('prevBtn').disabled = pageIdx <= 1;
      document.getElementById('firstBtn').disabled = pageIdx <= 1;
      document.getElementById('nextBtn').disabled = !d.has_more;
      const upd = document.getElementById('lastUpd');
      if (upd) {
        const now = new Date();
        upd.textContent = '更新于 ' + now.toLocaleTimeString('zh-CN', {hour12:false});
      }
      document.getElementById('logBody').innerHTML = d.rows.map(r => `
        <tr>
          <td>${r.ts}</td>
          <td>${renderHostCell(r)}</td>
          <td><span class="tag tag-${r.event_type}">${TAG[r.event_type]||r.event_type}</span></td>
          <td>${r.app_category||''}</td>
          <td>${renderAppName(r)}</td>
          <td>${r.domain||r.url||''}</td>
          <td class="raw" title="${(r.raw||'').replace(/"/g,'&quot;')}">${r.raw||''}</td>
        </tr>`).join('');
    }).catch(() => {});
  }
  document.getElementById('searchBtn').onclick = () => { resetCursor(); loadLogs(); };
  document.getElementById('exportLogsBtn').onclick = () => {
    const q = buildLogsQs();
    q.delete('page'); q.delete('size'); q.delete('before_id');
    window.location = '/api/logs/export.csv?' + q.toString();
  };
  document.getElementById('prevBtn').onclick = () => {
    if (pageIdx > 1) { curBefore = cursorStack.pop(); pageIdx--; loadLogs(); }
  };
  document.getElementById('nextBtn').onclick = () => {
    if (nextBefore) { cursorStack.push(curBefore); curBefore = nextBefore; pageIdx++; loadLogs(); }
  };
  document.getElementById('firstBtn').onclick = () => { resetCursor(); loadLogs(); };
  loadLogs();
  setInterval(() => {
    if (document.getElementById('liveChk').checked) {
      // 自动刷新时窗口滑动为最近1小时
      const end = new Date();
      const start = new Date(end.getTime() - 3600 * 1000);
      document.getElementById('fStart').value = toLocal(start);
      document.getElementById('fEnd').value = toLocal(end);
      resetCursor();
      loadLogs();
    }
  }, 5000);
}
withBusy('searchBtn', '查询中…');
