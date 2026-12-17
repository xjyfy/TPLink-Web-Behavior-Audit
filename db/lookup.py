# -*- coding: utf-8 -*-
"""db.lookup: 主机/设备/域名缓存等页面 lookup（只读）。"""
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


def list_categories():
    """应用类别统计表全量（供日志查询类别下拉）。按使用次数降序。"""
    c = _conn()
    rows = c.execute("SELECT name k, n FROM app_categories ORDER BY n DESC").fetchall()
    c.close()
    return [dict(r) for r in rows]


def online_host_ips(hours=1):
    """最近 hours 小时内在线的去重 host_ip 集合（读 hourly_hosts 预聚合表）。"""
    cutoff_hour = (datetime.now() - timedelta(hours=hours)).strftime('%Y-%m-%d %H')
    c = _conn()
    rows = c.execute("SELECT DISTINCT host_ip FROM hourly_hosts WHERE hour >= ? AND host_ip IS NOT NULL",
                     (cutoff_hour,)).fetchall()
    c.close()
    return {r['host_ip'] for r in rows}


def host_top_apps_domains(host_ip, start=None, end=None, limit=10):
    """指定终端使用最多的应用 与 网站（各 top10），供终端 IP 完整列表页点击展开。
    返回 {'apps':[{k,n}], 'domains':[{k,n}]}。"""
    out = {'apps': [], 'domains': []}
    if not host_ip:
        return out
    w, p = _range_where(start, end)
    c = _conn()
    rows = c.execute(f"""SELECT app_name k, COUNT(*) n FROM logs
        {_cond(w, "host_ip=? AND event_type='app' AND app_name IS NOT NULL AND app_name != ''")}
        GROUP BY app_name ORDER BY n DESC LIMIT ?""", p + [host_ip, limit]).fetchall()
    out['apps'] = [dict(r) for r in rows]
    rows = c.execute(f"""SELECT domain k, COUNT(*) n FROM logs
        {_cond(w, "host_ip=? AND event_type IN ('web','url') AND domain IS NOT NULL AND domain != ''")}
        GROUP BY domain ORDER BY n DESC LIMIT ?""", p + [host_ip, limit]).fetchall()
    out['domains'] = [dict(r) for r in rows]
    c.close()
    return out


def list_hosts_page(keyword=None, page=1, size=20, offline_days=None):
    """终端列表分页查询 + 统计。
    返回 {total(当前筛选匹配数), online_total(最近在线终端数),
          all_total(终端总数), page, size, rows(带 online 标记)}。
    online 判定改用 hourly_hosts 预聚合表（最近2个整点小时内出现过 host_ip 即视为在线），
    避免对 logs 大表做时间过滤聚合，显著提速。
    offline_days: 只看长期离线终端（last_seen 早于 N 天前，或从未有在线记录）。"""
    # 最近1小时窗口覆盖当前及上一整点小时；取这两个整点小时内的活跃 host
    cutoff_hour = (datetime.now() - timedelta(hours=1)).strftime('%Y-%m-%d %H')
    conds, p = [], []
    if keyword:
        conds.append("(mac LIKE ? OR ip LIKE ? OR note LIKE ? OR hostname LIKE ?)")
        k = '%' + keyword + '%'
        p += [k, k, k, k]
    if offline_days:
        off_cutoff = (datetime.now() - timedelta(days=int(offline_days))).strftime('%Y-%m-%d %H:%M:%S')
        conds.append("(last_seen IS NULL OR last_seen < ?)")
        p.append(off_cutoff)
    w = ("WHERE " + " AND ".join(conds)) if conds else ""
    c = _conn()
    all_total = c.execute("SELECT COUNT(*) n FROM hosts").fetchone()['n']
    online_total = c.execute(
        "SELECT COUNT(DISTINCT host_ip) n FROM hourly_hosts WHERE hour >= ? AND host_ip IS NOT NULL",
        (cutoff_hour,)).fetchone()['n']
    total = c.execute(f"SELECT COUNT(*) n FROM hosts {w}", p).fetchone()['n']
    # 长期离线筛选时按“离线最久优先”排序：从未在线的排最前，其余按最后在线时间升序
    order = "ORDER BY (last_seen IS NULL) DESC, last_seen ASC" if offline_days else "ORDER BY last_seen DESC"
    rows = c.execute(f"SELECT * FROM hosts {w} {order} LIMIT ? OFFSET ?",
                     p + [size, (page - 1) * size]).fetchall()
    # 批量判断当前页各 IP 是否在线（读 hourly_hosts，避免逐行查 logs）
    ips = [r['ip'] for r in rows if r['ip']]
    online_ips = set()
    if ips:
        ph = ','.join('?' * len(ips))
        for r in c.execute(
                f"SELECT DISTINCT host_ip FROM hourly_hosts WHERE hour >= ? AND host_ip IN ({ph})",
                [cutoff_hour] + ips).fetchall():
            online_ips.add(r['host_ip'])
    out = []
    for r in rows:
        d = dict(r)
        d['online'] = (d.get('ip') or '') in online_ips
        out.append(d)
    c.close()
    return {'total': total, 'online_total': online_total, 'all_total': all_total,
            'page': page, 'size': size, 'rows': out}


def host_note_map_by_ip():
    """返回 {ip: note}，用于日志列表里按 IP 补备注。"""
    c = _conn()
    rows = c.execute("SELECT ip, note FROM hosts WHERE note IS NOT NULL AND note != ''").fetchall()
    c.close()
    return {r['ip']: r['note'] for r in rows}


# ---------- 数据来源设备 ----------
def list_devices():
    """从 hourly_device 预聚合表聚合出所有上报设备（数量+最近时间），LEFT JOIN devices 取自定义名称与启用状态。"""
    c = _conn()
    rows = c.execute("""
        SELECT h.device_ip,
               (SELECT device_name FROM hourly_device h2 WHERE h2.device_ip=h.device_ip
                 ORDER BY hour DESC LIMIT 1) device_name,
               SUM(h.n) n,
               (SELECT last_ts FROM hourly_device h3 WHERE h3.device_ip=h.device_ip
                 ORDER BY hour DESC LIMIT 1) last_seen,
               COALESCE(d.custom_name, '') custom_name,
               COALESCE(d.enabled, 1) enabled
        FROM hourly_device h LEFT JOIN devices d ON h.device_ip = d.device_ip
        WHERE h.device_ip IS NOT NULL AND h.device_ip != ''
        GROUP BY h.device_ip
        ORDER BY n DESC""").fetchall()
    c.close()
    return [dict(r) for r in rows]


def cache_lookup(domain):
    """查 24h 缓存表，返回未过期的记录 dict；未命中或已过期返回 None。"""
    c = _ro_conn()
    r = c.execute("SELECT domain,site_name,geo_tag,expire_at FROM domain_cache WHERE domain=?", (domain,)).fetchone()
    if not r:
        return None
    now = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    if r['expire_at'] and r['expire_at'] <= now:
        return None
    return dict(r)


def cache_lookup_many(domains, chunk=500):
    """批量查 24h 缓存表，返回未过期的域名集合（一次连接多域名，避免逐条新建连接的开销）。"""
    found = set()
    ds = [d for d in (domains or []) if d]
    if not ds:
        return found
    now = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    c = _ro_conn()
    for i in range(0, len(ds), chunk):
        part = ds[i:i + chunk]
        sql = ("SELECT domain, expire_at FROM domain_cache WHERE domain IN (%s)"
               % ','.join(['?'] * len(part)))
        for r in c.execute(sql, part).fetchall():
            if not r['expire_at'] or r['expire_at'] > now:
                found.add(r['domain'])
    return found


def cache_count():
    """返回域名缓存表(domain_cache)当前条数，供后台显示。"""
    c = _conn()
    n = c.execute("SELECT COUNT(*) FROM domain_cache").fetchone()[0]
    c.close()
    return n


def site_infos(domains):
    """批量查表 A，返回 {domain: {'site_name':..., 'geo_tag':...}}，仅含表 A 已有的域名。供展示用。"""
    out = {}
    if not domains:
        return out
    keys = [d for d in dict.fromkeys(domains) if d]
    if not keys:
        return out
    c = _conn()
    for i in range(0, len(keys), 200):
        chunk = keys[i:i + 200]
        qmarks = ','.join('?' * len(chunk))
        try:
            rows = c.execute(f"SELECT domain,site_name,geo_tag FROM domain_site WHERE domain IN ({qmarks})", chunk).fetchall()
        except sqlite3.OperationalError:
            rows = []
        for r in rows:
            out[r['domain']] = {'site_name': r['site_name'] or '', 'geo_tag': r['geo_tag'] or ''}
    c.close()
    return out


def get_site_info(domain):
    """单条查表 A，返回 (site_name, geo_tag)。"""
    if not domain:
        return '', ''
    info = site_infos([domain]).get(domain)
    return (info['site_name'], info['geo_tag']) if info else ('', '')
