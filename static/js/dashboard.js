// 总览仪表盘（v3.4 自 app.js 按页面拆分；全局函数见 js/common.js）
// ---------- 总览 ----------
if (document.getElementById('mCpu')) {
  // 宿主机指标
  function loadMetrics() {
    api('/api/host_metrics').then(m => {
      document.getElementById('mCpu').textContent = m.cpu + '%';
      document.getElementById('mMem').textContent = m.mem + '%';
      document.getElementById('mDisk').textContent = m.disk + '%';
      document.getElementById('mDown').textContent = m.down_kbps + ' KB/s';
      document.getElementById('mUp').textContent = '上行 ' + m.up_kbps + ' KB/s';
      document.getElementById('mCpuBar').style.width = m.cpu + '%';
      document.getElementById('mMemBar').style.width = m.mem + '%';
      document.getElementById('mDiskBar').style.width = m.disk + '%';
      // 副信息：CPU核心数 / 内存总量 / 磁盘总量 / 网卡接口速率
      document.getElementById('mCpuSub').textContent = (m.cpu_cores||0) + ' 核';
      document.getElementById('mMemSub').textContent = '总 ' + m.mem_total_gb + ' GB';
      document.getElementById('mDiskSub').textContent = '总 ' + m.disk_total_gb + ' GB · ' + (m.disk_drive||'') + '盘';
      const sp = (m.net_speed_mbps||0) >= 1000
        ? ((m.net_speed_mbps||0)/1000).toFixed(1) + ' Gbps'
        : (m.net_speed_mbps||0) + ' Mbps';
      document.getElementById('mNetSpeed').textContent = '接口 ' + sp + (m.net_iface ? ' · ' + m.net_iface : '');
    });
  }
  loadMetrics(); setInterval(loadMetrics, 2000);

  // 系统时间 + 运行时长
  function tickClock() {
    const now = new Date();
    const days = ['日','一','二','三','四','五','六'];
    document.getElementById('sysDate').textContent =
      `今天是 ${now.getFullYear()}年${now.getMonth()+1}月${now.getDate()}日 星期${days[now.getDay()]}`;
    const p = n => String(n).padStart(2,'0');
    document.getElementById('sysTime').textContent =
      `${p(now.getHours())}:${p(now.getMinutes())}:${p(now.getSeconds())}`;
  }
  tickClock(); setInterval(tickClock, 1000);
  api('/api/uptime').then(u => {
    document.getElementById('sysUptime').textContent =
      `系统已运行：${u.days}天${u.hours}小时${u.minutes}分${u.seconds}秒`;
  });

  // 趋势图固定 24 小时
  api('/api/stats/trend?hours=24').then(t => Charts.line('trend', t.map(x=>x.hr), t.map(x=>x.n), '#1f6feb'));
  api('/api/stats/online_trend?hours=24').then(t => Charts.line('onlineTrend', t.map(x=>x.hr), t.map(x=>x.n), '#2ea44f'));

  // 时间范围联动图表
  function rangeQs() {
    const h = document.querySelector('.range-btn.active').getAttribute('data-h');
    const end = new Date();
    const start = new Date(end.getTime() - h*3600*1000);
    const fmt = d => {
      const p = n => String(n).padStart(2,'0');
      return `${d.getFullYear()}-${p(d.getMonth()+1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}:00`;
    };
    const q = new URLSearchParams();
    q.set('start', fmt(start));
    q.set('end', fmt(end));
    return q.toString();
  }
  function updateFullLinks() {
    // 让"全部"链接继承当前时间范围，而不是全表统计
    const q = rangeQs();
    document.querySelectorAll('.full-link').forEach(a => {
      const base = a.getAttribute('href').split('?')[0];
      a.setAttribute('href', base + '?' + q);
    });
  }
  function loadRangeCharts() {
    api('/api/stats/domains?limit=10&' + rangeQs()).then(d => Charts.bars('domBars', d, k => goLogs({keyword:k}), {showSiteName:true}));
    api('/api/stats/apps?limit=30&' + rangeQs()).then(d => Charts.tagCloud('appBars', d, k => goLogs({app_name:k})));
    api('/api/stats/app_categories?' + rangeQs()).then(d => Charts.donut('catChart', d));
    api('/api/stats/protocol_top?' + rangeQs()).then(d => Charts.bars('protoBars', d));
    // 终端IP TOP10（单列，与其它图表同宽；IP 后显示备注名，在线绿色/离线灰色）
    api('/api/stats/hosts?limit=10&' + rangeQs()).then(d => Charts.bars('hostBars', d, k => goLogs({host_ip:k}), {showNote:true, showOnline:true}));
    // 娱乐应用 TOP10：统计网络购物/网络音乐/视频直播三类应用的终端IP使用次数排行
    api('/api/stats/entertainment_hosts?limit=10&' + rangeQs()).then(d => Charts.bars('entBars', d, k => goLogs({host_ip:k}), {showNote:true, showOnline:true}));
  }
  loadRangeCharts();
  updateFullLinks();
  document.querySelectorAll('.range-btn').forEach(b => b.onclick = () => {
    document.querySelectorAll('.range-btn').forEach(x=>x.classList.remove('active'));
    b.classList.add('active');
    loadRangeCharts();
    updateFullLinks();
  });
}

function goLogs(params) {
  const q = new URLSearchParams(params);
  window.location.href = '/logs?' + q.toString();
}
