# -*- coding: utf-8 -*-
"""db.ingest: 实时批量入库与聚合增量。"""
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


def insert_many(rows, retries=4):
    """按 module 分流：行为/上网行为进 logs（并维护汇总表），其余进 sys_logs。
    设备日志量很小，通常 sys_rows 为空，几乎不增加写开销。

    写锁冲突时用短等待反复重试，避免整批日志因一次 database is locked 被丢弃。
    """
    log_rows = [r for r in rows if not _is_sys_rec(r)]
    sys_rows = [r for r in rows if _is_sys_rec(r)]
    if not log_rows and not sys_rows:
        return
    last = None
    for attempt in range(retries):
        with _WRITE_LOCK:
            c = _conn()
            try:
                c.execute("PRAGMA busy_timeout=3000")  # 短等待，快速失败后由上层重试
                t0 = time.time()
                if log_rows:
                    c.executemany(_LOG_INSERT, log_rows)
                    _agg_insert_many(c, log_rows)
                if sys_rows:
                    c.executemany(_SYS_INSERT, [_sys_rec(r) for r in sys_rows])
                t1 = time.time()
                c.commit()
                t2 = time.time()
                if (t2 - t0) > _PERF_SLOW_SECONDS:
                    _perf_log('insert_many rows=%d(log=%d,sys=%d) exec=%.2fs commit=%.2fs total=%.2fs wal=%.1fMB'
                              % (len(rows), len(log_rows), len(sys_rows),
                                 t1 - t0, t2 - t1, t2 - t0, _wal_size() / 1048576.0))
                return
            except sqlite3.OperationalError as e:
                try:
                    c.rollback()
                except Exception:
                    pass
                if not _is_locked(e) or attempt == retries - 1:
                    raise
                last = e
            finally:
                c.close()
        time.sleep(0.4 * (2 ** attempt))
    if last:
        raise last


def _agg_insert_many(c, rows):
    """批量增量维护全部 hourly 预聚合表 + min10 预聚合表。"""
    total_map = {}
    host_set = set()
    host_n_map = {}
    host_last_map = {}
    m10_total_map = {}
    m10_host_set = set()
    app_map = {}
    host_cat_map = {}
    cat_map = {}
    domain_map = {}
    device_map = {}
    for r in rows:
        ts = r.get('ts')
        hour = ts[:13] if ts else None
        if not hour:
            continue
        total_map[hour] = total_map.get(hour, 0) + 1
        if r.get('host_ip'):
            host_set.add((hour, r.get('host_ip')))
            hk = (hour, r.get('host_ip'))
            host_n_map[hk] = host_n_map.get(hk, 0) + 1
            hp = r.get('host_ip'); tsv = ts or ''
            if tsv > host_last_map.get(hp, ''):
                host_last_map[hp] = tsv
        m10 = _min10_key(ts)
        if m10:
            m10_total_map[m10] = m10_total_map.get(m10, 0) + 1
            if r.get('host_ip'):
                m10_host_set.add((m10, r.get('host_ip')))
        et = r.get('event_type')
        if et == 'app' and r.get('app_name'):
            key = (hour, r.get('app_category') or '', r.get('app_name'))
            app_map[key] = app_map.get(key, 0) + 1
        if et == 'app' and r.get('host_ip') and r.get('app_category'):
            key = (hour, r.get('host_ip'), r.get('app_category'))
            host_cat_map[key] = host_cat_map.get(key, 0) + 1
        if r.get('app_category'):
            cat_map.setdefault(r.get('app_category'), {'cnt': 0, 'first': ts, 'last': ts})
            ci = cat_map[r.get('app_category')]
            ci['cnt'] += 1
            if ts > (ci['last'] or ''):
                ci['last'] = ts
        if et in ('web', 'url') and r.get('domain'):
            key = (hour, r.get('domain'))
            domain_map[key] = domain_map.get(key, 0) + 1
        if r.get('device_ip'):
            key = (hour, r.get('device_ip'))
            cur = device_map.get(key)
            if cur is None:
                device_map[key] = {'name': r.get('device_name') or '', 'ts': ts, 'cnt': 1}
            else:
                if ts > (cur['ts'] or ''):
                    cur['name'] = r.get('device_name') or ''
                    cur['ts'] = ts
                cur['cnt'] += 1
    # 以下全部改为 executemany 批量提交：同一批内按 key 已聚合，逐条 execute 在高峰（每分钟数千条）
    # 会产生大量语句解析/参数绑定开销，是入库线程 CPU 的主要来源。
    if total_map:
        c.executemany("INSERT INTO hourly_total(hour,total) VALUES(?,?) "
                      "ON CONFLICT(hour) DO UPDATE SET total=total+?",
                      [(h, n, n) for h, n in total_map.items()])
    if host_set:
        c.executemany("INSERT OR IGNORE INTO hourly_hosts(hour,host_ip) VALUES(?,?)", list(host_set))
    if host_n_map:
        c.executemany("INSERT INTO hourly_host(hour,host_ip,n) VALUES(?,?,?) "
                      "ON CONFLICT(hour,host_ip) DO UPDATE SET n=n+?",
                      [(h, ip, n, n) for (h, ip), n in host_n_map.items()])
    if m10_total_map:
        c.executemany("INSERT INTO min10_total(min10,total) VALUES(?,?) "
                      "ON CONFLICT(min10) DO UPDATE SET total=total+?",
                      [(m, n, n) for m, n in m10_total_map.items()])
    if m10_host_set:
        c.executemany("INSERT OR IGNORE INTO min10_hosts(min10,host_ip) VALUES(?,?)", list(m10_host_set))
    if app_map:
        c.executemany("INSERT INTO hourly_app(hour,app_category,app_name,n) VALUES(?,?,?,?) "
                      "ON CONFLICT(hour,app_category,app_name) DO UPDATE SET n=n+?",
                      [(h, cat, name, n, n) for (h, cat, name), n in app_map.items()])
    if host_cat_map:
        c.executemany("INSERT INTO hourly_host_cat(hour,host_ip,app_category,n) VALUES(?,?,?,?) "
                      "ON CONFLICT(hour,host_ip,app_category) DO UPDATE SET n=n+?",
                      [(h, ip, cat, n, n) for (h, ip, cat), n in host_cat_map.items()])
    if domain_map:
        c.executemany("INSERT INTO hourly_domain(hour,domain,n) VALUES(?,?,?) "
                      "ON CONFLICT(hour,domain) DO UPDATE SET n=n+?",
                      [(h, d, n, n) for (h, d), n in domain_map.items()])
    if cat_map:
        c.executemany("INSERT INTO app_categories(name,n,first_seen,last_seen) VALUES(?,?,?,?) "
                      "ON CONFLICT(name) DO UPDATE SET n=n+?, last_seen=excluded.last_seen",
                      [(cat, ci['cnt'], ci['first'], ci['last'], ci['cnt']) for cat, ci in cat_map.items()])
    if device_map:
        c.executemany("INSERT INTO hourly_device(hour,device_ip,device_name,n,last_ts) VALUES(?,?,?,?,?) "
                      "ON CONFLICT(hour,device_ip) DO UPDATE SET n=n+?, device_name=excluded.device_name, last_ts=excluded.last_ts",
                      [(h, ip, info['name'], info['cnt'], info['ts'], info['cnt'])
                       for (h, ip), info in device_map.items()])
    # 终端最后在线时间：本批日志涉及的 IP 批量刷新（每批约 17 个 IP，成本可忽略）。
    # 只更新 hosts 已存在的 IP，且只前进不后退。
    if host_last_map:
        c.executemany("UPDATE hosts SET last_seen=? WHERE ip=? AND (last_seen IS NULL OR last_seen < ?)",
                      [(t, ip, t) for ip, t in host_last_map.items()])
