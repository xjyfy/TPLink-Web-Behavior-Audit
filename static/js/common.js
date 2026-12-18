// 公共：请求状态/toast/api/转义/时间工具/改密/withBusy（v3.4 自 app.js 按页面拆分；全局函数见 js/common.js）
// 页面逻辑
// ---- 全局请求状态：顶部进度条 + 失败提示，解决"点了按钮不知道在不在查" ----
let _reqN = 0;
function _netBar() {
  let b = document.getElementById('_netBar');
  if (!b) {
    b = document.createElement('div');
    b.id = '_netBar';
    b.style.cssText = 'position:fixed;left:0;top:0;height:3px;width:0;background:#1f6feb;'
      + 'z-index:99999;opacity:0;border-radius:0 2px 2px 0';
    document.body.appendChild(b);
  }
  return b;
}
function _reqStart() {
  _reqN++;
  const b = _netBar();
  clearTimeout(b._t);
  b.style.transition = 'none';
  b.style.width = '28%';
  b.style.opacity = '1';
  // 慢请求（大数据量查询）时进度条持续爬升，避免用户以为卡死
  b._t = setTimeout(() => {
    b.style.transition = 'width 9s cubic-bezier(.1,.7,.3,1)';
    b.style.width = '90%';
  }, 150);
}
function _reqEnd() {
  _reqN = Math.max(0, _reqN - 1);
  if (_reqN) return;
  const b = _netBar();
  clearTimeout(b._t);
  b.style.transition = 'opacity .35s, width .35s';
  b.style.width = '100%';
  b.style.opacity = '0';
  setTimeout(() => { if (!_reqN) b.style.width = '0'; }, 360);
}
function toast(msg, bad) {
  let t = document.getElementById('_toast');
  if (!t) {
    t = document.createElement('div');
    t.id = '_toast';
    t.style.cssText = 'position:fixed;left:50%;top:16px;transform:translateX(-50%);z-index:100000;'
      + 'padding:8px 16px;border-radius:6px;font-size:13px;box-shadow:0 2px 10px rgba(0,0,0,.15);'
      + 'opacity:0;transition:opacity .25s;pointer-events:none;white-space:nowrap';
    document.body.appendChild(t);
  }
  t.textContent = msg;
  t.style.background = bad ? '#fff1f0' : '#f6ffed';
  t.style.color = bad ? '#ad2102' : '#237804';
  t.style.border = '1px solid ' + (bad ? '#ffbb96' : '#b7eb8f');
  t.style.opacity = '1';
  clearTimeout(t._t);
  t._t = setTimeout(() => { t.style.opacity = '0'; }, 2800);
}
const api = (p, opts) => {
  _reqStart();
  return fetch(p, opts).then(r => {
    if (r.status === 401) throw new Error('登录已失效，请重新登录');
    if (!r.ok) throw new Error('HTTP ' + r.status);
    return r.json().catch(() => { throw new Error('返回内容异常（会话可能已过期）'); });
  }).then(d => { _reqEnd(); return d; },
          e => { _reqEnd(); toast('请求失败：' + e.message, true); throw e; });
};
const escapeHtml = s => String(s == null ? '' : s).replace(/[&<>"']/g, c => (
  {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]
));

// 网站名/域名点击切换：所有 .site-txt 统一处理（网站名/未知 <-> 域名），避免各页面重复绑定
document.addEventListener('click', e => {
  const txt = e.target.closest('.site-txt');
  if (!txt) return;
  const d = txt.getAttribute('data-domain');
  txt.textContent = (txt.textContent === d) ? (txt.getAttribute('data-site') || '未知') : d;
});

function fillLocalDefault() {
  // datetime-local 默认值：最近 1 小时
  const f = document.getElementById('fStart');
  if (f && !f.value) {
    const end = new Date();
    const start = new Date(end.getTime() - 3600 * 1000);
    f.value = toLocal(start);
    document.getElementById('fEnd').value = toLocal(end);
  }
  const es = document.getElementById('eStart');
  if (es && !es.value) {
    const end = new Date();
    const start = new Date(end.getTime() - 3600 * 1000);
    es.value = toLocal(start);
    document.getElementById('eEnd').value = toLocal(end);
  }
}
function toLocal(d) {
  const p = n => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${p(d.getMonth()+1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}`;
}
function dtLocal(s) { return s ? s.replace(' ', 'T').slice(0,16) : ''; }
function dtToDb(v) { return v ? v.replace('T', ' ') + ':00' : ''; }

const TAG = { web:'网站', url:'URL', app:'应用', dns:'DNS', dhcp:'DHCP', other:'其他' };

// ---------- 改密 ----------
document.getElementById('chgPwBtn')?.addEventListener('click', async () => {
  const oldp = prompt('请输入当前密码：'); if (oldp===null) return;
  const newp = prompt('请输入新密码（至少6位）：'); if (newp===null) return;
  const r = await fetch('/api/change_password', {method:'POST', headers:{'Content-Type':'application/json'},
    body: JSON.stringify({old_password:oldp, new_password:newp})}).then(r=>r.json());
  alert(r.ok ? '密码修改成功' : '原密码错误');
});

// ---------- 查询按钮统一反馈：点击后禁用并显示"查询中…"，请求返回后恢复 ----------
function withBusy(id, label) {
  const b = document.getElementById(id);
  if (!b || b._busyWrap) return;
  b._busyWrap = true;
  const orig = b.onclick;
  const txt = b.textContent;
  b.onclick = function (ev) {
    if (b.disabled) return;              // 防重复点击
    b.disabled = true;
    b.textContent = label || '查询中…';
    const done = () => { b.disabled = false; b.textContent = txt; };
    let ret;
    try { ret = orig && orig.call(this, ev); }
    catch (e) { done(); toast('查询出错：' + e.message, true); return; }
    if (ret && typeof ret.then === 'function') ret.then(done, done);
    else done();
  };
}
