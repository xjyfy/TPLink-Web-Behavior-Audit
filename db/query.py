# -*- coding: utf-8 -*-
"""db.query: 日志查询与统计聚合（只读）。"""
import sqlite3
import hashlib
import os
import ipaddress
import threading
import time
from datetime import datetime, timedelta

import config

from .core import *
from .core import (
    _WRITE_LOCK, _LOCK_HOLDER, _PREV_HOLDER, _PRUNE_BATCH, _wlock,
    _PERF_SLOW_SECONDS, _perf_fh, _perf_log, _wal_size,
    _CKPT_INTERVAL, _ckpt,
    _SYS_EXCLUDE_MODULES, _SYS_INSERT, _LOG_INSERT, _is_sys_rec, _sys_rec,
    _conn, _local, _ro_conn,
    _agg_hour, _min10_key, _MIN10_SQL, _is_locked,
    _range_where, _hour_range, _min10_now, _cond, _hour_where)


def _build_logs_where(start=None, end=None, host_ip=None, event_type=None,
                      app_category=None, app_name=None, keyword=None):
    """构造日志查询/导出的 WHERE 与参数。app_category 可为逗号分隔字符串或列表（多选）。"""
    where, params = [], []
    if start:
        where.append("ts >= ?"); params.append(start)
    if end:
        where.append("ts <= ?"); params.append(end)
    if host_ip:
        where.append("host_ip = ?"); params.append(host_ip)
    if event_type:
        where.append("event_type = ?"); params.append(event_type)
    if app_category:
        if isinstance(app_category, str):
            app_category = [x for x in app_category.split(',') if x]
        if app_category:
            ph = ','.join('?' * len(app_category))
            where.append(f"app_category IN ({ph})"); params += app_category
    if app_name:
        where.append("app_name = ?"); params.append(app_name)
    if keyword:
        where.append("(raw LIKE ? OR url LIKE ? OR domain LIKE ? OR app_name LIKE ? OR host_ip LIKE ?)")
        k = '%' + keyword + '%'
        params += [k, k, k, k, k]
    w = ("WHERE " + " AND ".join(where)) if where else ""
    return w, params


_COUNT_CACHE = {}          # (where, params) -> (monotonic_ts, count)；P3：COUNT 60s TTL
_COUNT_TTL = 60.0


def _logs_count(w, params):
    """带 60s TTL 的 COUNT 缓存：翻页/实时刷新不再每次全量 COUNT（P3）。"""
    key = (w, tuple(params))
    now = time.time()
    hit = _COUNT_CACHE.get(key)
    if hit and now - hit[0] < _COUNT_TTL:
        return hit[1]
    c = _conn()
    try:
        n = c.execute(f"SELECT COUNT(*) n FROM logs {w}", params).fetchone()['n']
    finally:
        c.close()
    if len(_COUNT_CACHE) > 64:
        _COUNT_CACHE.clear()
    _COUNT_CACHE[key] = (now, n)
    return n


def query_logs(start=None, end=None, host_ip=None, event_type=None,
               app_category=None, app_name=None, keyword=None, page=1, size=50,
               before_id=None):
    """日志分页。P3：before_id 键集分页（id < before_id），深翻不再 OFFSET 扫描；
    不传 before_id 时保留 page/OFFSET 旧路径兼容外部调用。
    返回 (total, rows, next_before_id, has_more)。"""
    w, params = _build_logs_where(start, end, host_ip, event_type,
                                  app_category, app_name, keyword)
    total = _logs_count(w, params)
    if before_id:
        kw = (w + " AND id < ?") if w else "WHERE id < ?"
        sql = f"SELECT * FROM logs {kw} ORDER BY id DESC LIMIT ?"
        args = params + [int(before_id), size]
    else:
        sql = f"SELECT * FROM logs {w} ORDER BY id DESC LIMIT ? OFFSET ?"
        args = params + [size, (page - 1) * size]
    c = _conn()
    try:
        rows = [dict(r) for r in c.execute(sql, args).fetchall()]
    finally:
        c.close()
    next_before_id = rows[-1]['id'] if rows else None
    return total, rows, next_before_id, len(rows) == size


# 导出行数硬上限：防止无条件全量导出把整机拖死（流式下内存安全，但磁盘/带宽仍要设限）
EXPORT_MAX_ROWS = 1_000_000


def _iter_logs(sql, params, max_rows=EXPORT_MAX_ROWS):
    """专用只读连接 + fetchmany 逐批 yield dict，供流式导出。
    生成器关闭（客户端断开/异常）时 finally 保证连接释放。"""
    c = sqlite3.connect('file:%s?mode=ro' % config.DB_PATH.replace('\\', '/'),
                        uri=True, timeout=30)
    c.row_factory = sqlite3.Row
    try:
        cur = c.execute(sql, params)
        sent = 0
        while sent < max_rows:
            batch = cur.fetchmany(min(2000, max_rows - sent))
            if not batch:
                break
            for r in batch:
                yield dict(r)
            sent += len(batch)
    finally:
        c.close()


def iter_query_logs_all(start=None, end=None, host_ip=None, event_type=None,
                        app_category=None, app_name=None, keyword=None):
    """流式返回满足查询条件的所有日志（供日志查询导出 CSV，替代全量 fetchall）。"""
    w, params = _build_logs_where(start, end, host_ip, event_type,
                                  app_category, app_name, keyword)
    return _iter_logs(f"""SELECT ts, device_name, module, level, host_ip, event_type,
        web_group, domain, url, app_category, app_name, raw
        FROM logs {w} ORDER BY id ASC""", params)


# ---------- 设备管理日志（设备系统日志） ----------
# 该页数据来自 sys_logs 表：入库时已把非行为/非上网行为的记录分流进来，
# 所以这里不再需要 NOT IN 排除条件，查询只扫这张小表。
def _build_syslog_where(start=None, end=None, keyword=None, module=None, event_type=None):
    """构造设备管理日志查询的 WHERE 与参数。"""
    where, params = [], []
    if start:
        where.append("ts >= ?"); params.append(start)
    if end:
        where.append("ts <= ?"); params.append(end)
    if module:
        where.append("module = ?"); params.append(module)
    if event_type:
        where.append("event_type = ?"); params.append(event_type)
    if keyword:
        where.append("(raw LIKE ? OR host_ip LIKE ? OR assigned_ip LIKE ? OR mac LIKE ?)")
        k = '%' + keyword + '%'
        params += [k, k, k, k]
    w = ("WHERE " + " AND ".join(where)) if where else ""
    return w, params


def query_system_logs(start=None, end=None, keyword=None, module=None,
                      event_type=None, page=1, size=50):
    """设备管理日志分页查询，返回 (total, rows)。"""
    w, params = _build_syslog_where(start, end, keyword, module, event_type)
    c = _conn()
    try:
        total = c.execute(f"SELECT COUNT(*) n FROM sys_logs {w}", params).fetchone()['n']
        rows = c.execute(f"""SELECT ts, device_name, device_ip, module, level, event_type,
            host_ip, mac, assigned_ip, url, domain, raw
            FROM sys_logs {w} ORDER BY id DESC LIMIT ? OFFSET ?""",
            params + [size, (page - 1) * size]).fetchall()
    finally:
        c.close()
    return total, [dict(r) for r in rows]


def system_log_modules():
    """设备管理日志中近 7 天实际出现过的 module，用于筛选下拉。"""
    c = _ro_conn()
    rows = c.execute("""SELECT module, COUNT(*) n FROM sys_logs
        WHERE ts >= datetime('now','localtime','-7 days')
        GROUP BY module ORDER BY n DESC""").fetchall()
    return [dict(r) for r in rows]


def summary():
    """总览统计：全部读预聚合表（O(小时数)），不再对 logs 大表做任何 COUNT。

    旧实现里 `SELECT COUNT(*) FROM logs` 是 22GB 全表扫描（12-18 凌晨慢写的触发源），
    `ts LIKE '前缀%'` 也改为显式范围谓词，保证稳定走索引。
    口径说明：domains_today 统计 web+url 两类去重域名（hourly_domain 的入库口径）。
    """
    c = _ro_conn()
    today = datetime.now().strftime('%Y-%m-%d')
    lo, hi = today + ' 00', today + ' 23'
    total_today = c.execute("SELECT COALESCE(SUM(total),0) n FROM hourly_total "
                            "WHERE hour>=? AND hour<=?", (lo, hi)).fetchone()['n']
    hosts_today = c.execute("SELECT COUNT(DISTINCT host_ip) n FROM hourly_hosts "
                            "WHERE hour>=? AND hour<=? AND host_ip IS NOT NULL", (lo, hi)).fetchone()['n']
    domains_today = c.execute("SELECT COUNT(DISTINCT domain) n FROM hourly_domain "
                              "WHERE hour>=? AND hour<=?", (lo, hi)).fetchone()['n']
    total_all = c.execute("SELECT COALESCE(SUM(total),0) n FROM hourly_total").fetchone()['n']
    return {'total_today': total_today, 'hosts_today': hosts_today,
            'domains_today': domains_today, 'total_all': total_all}


def trend(hours=24):
    """日志量趋势：读 min10 汇总表，每 10 分钟一个点（hours 小时 = hours*6 个点）。"""
    c = _conn()
    cur_last = _min10_now()
    total_points = hours * 6
    start_dt = cur_last - timedelta(minutes=10 * (total_points - 1))
    start = start_dt.strftime('%Y-%m-%d %H:%M')
    rows = c.execute("SELECT min10 hr, total n FROM min10_total "
                     "WHERE min10 >= ? ORDER BY min10", (start,)).fetchall()
    c.close()
    d = {r['hr']: r['n'] for r in rows}
    out = []
    cur = start_dt
    for _ in range(total_points):
        hr = cur.strftime('%Y-%m-%d %H:%M')
        out.append({'hr': hr, 'n': d.get(hr, 0)})
        cur += timedelta(minutes=10)
    return out


def online_trend(hours=24):
    """每 10 分钟在线终端数（去重 host_ip）：读 min10_hosts 汇总表。"""
    c = _conn()
    cur_last = _min10_now()
    total_points = hours * 6
    start_dt = cur_last - timedelta(minutes=10 * (total_points - 1))
    start = start_dt.strftime('%Y-%m-%d %H:%M')
    rows = c.execute("SELECT min10 hr, COUNT(*) n FROM min10_hosts "
                     "WHERE min10 >= ? GROUP BY min10 ORDER BY min10", (start,)).fetchall()
    c.close()
    d = {r['hr']: r['n'] for r in rows}
    out = []
    cur = start_dt
    for _ in range(total_points):
        hr = cur.strftime('%Y-%m-%d %H:%M')
        out.append({'hr': hr, 'n': d.get(hr, 0)})
        cur += timedelta(minutes=10)
    return out


def top_hosts(limit=10, start=None, end=None):
    """终端 TOP 排行：读 hourly_host 预聚合表（v3.3-C），不再直查 logs 大表。
    窗口按整点对齐，与 top_domains/娱乐排行同口径。"""
    w, p = _hour_where(start, end)
    c = _conn()
    rows = c.execute(f"""SELECT host_ip k, SUM(n) n FROM hourly_host
        {_cond(w, "host_ip IS NOT NULL AND host_ip != ''")}
        GROUP BY host_ip ORDER BY n DESC LIMIT ?""", p + [limit]).fetchall()
    c.close()
    return [dict(r) for r in rows]


def top_domains(limit=10, start=None, end=None):
    w, p = _hour_where(start, end)
    c = _conn()
    rows = c.execute(f"""SELECT domain k, SUM(n) n FROM hourly_domain
        {w} GROUP BY domain ORDER BY n DESC LIMIT ?""", p + [limit]).fetchall()
    c.close()
    return [dict(r) for r in rows]


def app_categories(start=None, end=None):
    """应用类别分布，排除'网络基础协议'（单独走协议TOP）。读 hourly_app。"""
    w, p = _hour_where(start, end)
    c = _conn()
    rows = c.execute(f"""SELECT app_category k, SUM(n) n FROM hourly_app
        {_cond(w, "app_category != '' AND app_category != '网络基础协议'")}
        GROUP BY app_category ORDER BY n DESC LIMIT 10""", p).fetchall()
    c.close()
    return [dict(r) for r in rows]


def app_categories_all(start=None, end=None):
    """应用类别全量（不分页）。读 hourly_app。"""
    w, p = _hour_where(start, end)
    c = _conn()
    rows = c.execute(f"""SELECT app_category k, SUM(n) n FROM hourly_app
        {_cond(w, "app_category != '' AND app_category != '网络基础协议'")}
        GROUP BY app_category ORDER BY n DESC""", p).fetchall()
    c.close()
    return [dict(r) for r in rows]


def apps_by_category(category, start=None, end=None, limit=200):
    """指定应用类别下的具体应用（app_name）计数，用于类别完整列表页展开明细。读 hourly_app。"""
    w, p = _hour_where(start, end)
    c = _conn()
    rows = c.execute(f"""SELECT app_name k, SUM(n) n FROM hourly_app
        {_cond(w, "app_category=? AND app_name != ''")}
        GROUP BY app_name ORDER BY n DESC LIMIT ?""", p + [category, limit]).fetchall()
    c.close()
    return [dict(r) for r in rows]


def apps_by_category_devices(category, start=None, end=None):
    """指定应用类别下，每个具体应用在时间段内使用的去重终端设备数。
    以 host_ip（真实终端）统计，排除上报设备自身（host_ip != device_ip，即路由器）。
    返回 {app_name: device_count}。直接查 logs。"""
    w, p = _range_where(start, end)
    c = _conn()
    rows = c.execute(f"""SELECT app_name k, COUNT(DISTINCT host_ip) devices
        FROM logs
        {_cond(w, "app_category=? AND app_name != '' AND host_ip IS NOT NULL AND host_ip != '' AND host_ip != device_ip")}
        GROUP BY app_name""", p + [category]).fetchall()
    c.close()
    return {r['k']: r['devices'] for r in rows}


def app_devices(app_name, start=None, end=None, page=1, size=20):
    """指定应用在时间段内使用的终端设备分页列表（去重 host_ip，排除上报设备自身）。
    返回 {total, page, size, rows:[{ip, mac, note, n}]}：IP、MAC(hosts表反查)、备注、使用次数。"""
    w, p = _range_where(start, end)
    cond = _cond(w, "app_name=? AND host_ip IS NOT NULL AND host_ip != '' AND host_ip != device_ip")
    c = _conn()
    total = c.execute(
        "SELECT COUNT(DISTINCT host_ip) n FROM logs " + cond,
        p + [app_name]).fetchone()['n']
    rows = c.execute("""SELECT host_ip ip, COUNT(*) n,
        (SELECT mac FROM hosts h WHERE h.ip = logs.host_ip LIMIT 1) mac,
        (SELECT note FROM hosts h WHERE h.ip = logs.host_ip LIMIT 1) note
        FROM logs """ + cond + " GROUP BY host_ip ORDER BY n DESC LIMIT ? OFFSET ?",
        p + [app_name, size, (page - 1) * size]).fetchall()
    c.close()
    return {'total': total, 'page': page, 'size': size, 'rows': [dict(r) for r in rows]}


def top_apps(limit=10, start=None, end=None):
    """应用TOP，排除"网络基础协议"类别（HTTP/HTTPS/NTP/DNS 等，单独走协议TOP）。
    读 hourly_app，排除该类别 + http/https 名兜底。"""
    w, p = _hour_where(start, end)
    c = _conn()
    rows = c.execute(f"""SELECT app_name k, SUM(n) n FROM hourly_app
        {_cond(w, "app_category != '网络基础协议' AND lower(app_name) NOT IN ('http','https')")}
        GROUP BY app_name ORDER BY n DESC LIMIT ?""", p + [limit]).fetchall()
    c.close()
    return [dict(r) for r in rows]


def protocol_top(start=None, end=None):
    """网络协议TOP：仅日志里有明确协议名的（网络基础协议下的 app_name，如 HTTP/HTTPS/NTP）。
    域名类访问不并入，统一在热门网站图表展示。读 hourly_app。"""
    w, p = _hour_where(start, end)
    c = _conn()
    rows = c.execute(f"""
        SELECT app_name k, SUM(n) n FROM hourly_app
        {_cond(w, "app_category='网络基础协议' AND app_name != ''")}
        GROUP BY app_name
        ORDER BY n DESC LIMIT 10""", p).fetchall()
    c.close()
    return [dict(r) for r in rows]


def protocol_top_all(start=None, end=None):
    """网络协议全量（不分页）。读 hourly_app。"""
    w, p = _hour_where(start, end)
    c = _conn()
    rows = c.execute(f"""
        SELECT app_name k, SUM(n) n FROM hourly_app
        {_cond(w, "app_category='网络基础协议' AND app_name != ''")}
        GROUP BY app_name
        ORDER BY n DESC""", p).fetchall()
    c.close()
    return [dict(r) for r in rows]


# 娱乐应用：网络购物 / 网络音乐 / 视频直播（按终端 IP 统计使用次数）
ENTERTAINMENT_CATEGORIES = ('网络购物', '网络音乐', '视频直播')


def _entertainment_where(start=None, end=None):
    """娱乐应用终端统计的 WHERE 与参数（hourly_host_cat 上按小时范围 + 类别 IN 过滤）。"""
    w, p = _hour_where(start, end)
    ph = ','.join('?' * len(ENTERTAINMENT_CATEGORIES))
    return _cond(w, f"app_category IN ({ph}) AND host_ip IS NOT NULL AND host_ip != ''"), \
        p + list(ENTERTAINMENT_CATEGORIES)


def entertainment_hosts(limit=10, start=None, end=None):
    """娱乐应用使用次数最多的终端 IP 排行（网络购物/网络音乐/视频直播）。读 hourly_host_cat。"""
    w, p = _entertainment_where(start, end)
    c = _conn()
    rows = c.execute(f"""SELECT host_ip k, SUM(n) n FROM hourly_host_cat
        {w} GROUP BY host_ip ORDER BY n DESC LIMIT ?""", p + [limit]).fetchall()
    c.close()
    return [dict(r) for r in rows]


def entertainment_hosts_all(start=None, end=None):
    """娱乐应用终端 IP 全量排行（不分页，供完整列表页）。读 hourly_host_cat。"""
    w, p = _entertainment_where(start, end)
    c = _conn()
    rows = c.execute(f"""SELECT host_ip k, SUM(n) n FROM hourly_host_cat
        {w} GROUP BY host_ip ORDER BY n DESC""", p).fetchall()
    c.close()
    return [dict(r) for r in rows]


def host_entertainment_apps(host_ip, start=None, end=None):
    """指定终端在娱乐应用类别（网络购物/网络音乐/视频直播）下使用的具体应用及次数。
    读 logs（按 host_ip + 时间范围 + 类别过滤，命中 idx_ts_host/idx_host），供完整列表页点击 IP 展开明细。"""
    if not host_ip:
        return []
    # 与 hourly 排名的整点窗口保持一致：start/end 截到整点闭区间，
    # 避免排名含整点时段数据而展开从 start 完整时间起导致的错位/为空
    lo = (start[:13] + ':00:00') if start else None
    hi = (end[:13] + ':59:59') if end else None
    w, p = _range_where(lo, hi)
    ph = ','.join('?' * len(ENTERTAINMENT_CATEGORIES))
    cond = (f"host_ip=? AND event_type='app' AND app_category IN ({ph}) "
            f"AND app_name IS NOT NULL AND app_name != ''")
    c = _conn()
    rows = c.execute(f"""SELECT app_name k, app_category cat, COUNT(*) n FROM logs
        {_cond(w, cond)} GROUP BY app_name, app_category ORDER BY n DESC""",
                     p + [host_ip] + list(ENTERTAINMENT_CATEGORIES)).fetchall()
    c.close()
    return [dict(r) for r in rows]


def iter_export_rows(start=None, end=None):
    """流式返回时间段内全部日志（供"导出与清理"页 CSV，替代全量 fetchall）。"""
    where, params = [], []
    if start:
        where.append("ts >= ?"); params.append(start)
    if end:
        where.append("ts <= ?"); params.append(end)
    w = ("WHERE " + " AND ".join(where)) if where else ""
    return _iter_logs(f"""SELECT ts,device_name,module,level,host_ip,event_type,
        web_group,domain,url,app_category,app_name,raw FROM logs {w} ORDER BY id ASC""", params)
