# -*- coding: utf-8 -*-
"""db.maint: 后台维护：迁移/回填/区间删除/prune。"""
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
from .settings import get_setting, set_setting

# P9 停机维护门标志：存在时 web/ingest 启动阶段 idle 等待（不连库），
# 外部工具可独占执行 VACUUM 等维护；删除标志后各进程自行继续启动。
MAINTENANCE_FLAG = os.path.join(config.DATA_DIR, 'MAINTENANCE')


def wait_maintenance_gate(label):
    """维护门等待循环。watchdog 只拉起死进程，idle 活进程不受影响。"""
    announced = False
    while os.path.exists(MAINTENANCE_FLAG):
        if not announced:
            print('[%s] 检测到维护标志，idle 等待维护结束…' % label)
            announced = True
        time.sleep(5)
    if announced:
        print('[%s] 维护标志已移除，继续启动' % label)


def migrate_sys_logs_if_needed(days=None):
    """一次性把 logs 中"非行为审计/非上网行为"的记录搬进 sys_logs，并从 logs 删除。

    整段在一个写事务内完成：中途失败整体回滚，重跑不会产生重复行；
    完成后写 settings 标记，之后启动不再执行。返回搬移条数（已迁移过返回 0）。
    """
    days = days or config.KEEP_DAYS
    c = _conn()
    try:
        try:
            done = c.execute("SELECT v FROM settings WHERE k='sys_logs_migrated'").fetchone()
        except sqlite3.OperationalError:
            done = None
        if done and done['v'] == '1':
            return 0
        cutoff = (datetime.now() - timedelta(days=days)).strftime('%Y-%m-%d %H:%M:%S')
        exc, web = _SYS_EXCLUDE_MODULES
        c.isolation_level = None          # 手动控制事务边界
        c.execute("CREATE TABLE IF NOT EXISTS settings (k TEXT PRIMARY KEY, v TEXT)")
        c.execute("BEGIN IMMEDIATE")
        cur = c.execute("""INSERT INTO sys_logs
            (ts, device_name, device_ip, module, level, event_type,
             host_ip, mac, assigned_ip, url, domain, raw)
            SELECT ts, device_name, device_ip, module, level, event_type,
                   host_ip, mac, assigned_ip, url, domain, raw
            FROM logs
            WHERE (module IS NULL OR module NOT IN (?,?)) AND ts >= ?""",
            (exc, web, cutoff))
        moved = cur.rowcount
        cur2 = c.execute("""DELETE FROM logs
            WHERE (module IS NULL OR module NOT IN (?,?)) AND ts >= ?""",
            (exc, web, cutoff))
        removed = cur2.rowcount
        c.execute("INSERT OR REPLACE INTO settings(k,v) VALUES('sys_logs_migrated','1')")
        c.execute("COMMIT")
        print('[migrate] 搬入 sys_logs %d 条，从 logs 删除 %d 条' % (moved, removed))
        return moved
    except Exception:
        try:
            c.execute("ROLLBACK")
        except Exception:
            pass
        raise
    finally:
        c.close()


def _recalc_hour_stmts(hour):
    """返回"重算某小时"的全部语句，每条都可单独执行。

    拆成语句列表是为了让调用方"一条语句一个短事务"地跑：单条语句最长也就秒级，
    不会像原来那样把整组 8 条语句圈在一个事务里长时间独占写锁。
    `INDEXED BY idx_ts` 是必须的：本库没有 sqlite_stat1，优化器会把 event_type='app'
    当成首选等值条件而选 idx_event，进而扫全表（1400 万行），单条语句耗时可达数分钟。
    """
    lo = hour + ':00:00'
    hi = hour + ':59:59'
    return [
        ("DELETE FROM hourly_total WHERE hour=?", (hour,)),
        ("INSERT INTO hourly_total(hour,total) "
         "SELECT ?, n FROM (SELECT COUNT(*) AS n FROM logs INDEXED BY idx_ts "
         "WHERE ts>=? AND ts<=?) WHERE n>0", (hour, lo, hi)),
        ("DELETE FROM hourly_hosts WHERE hour=?", (hour,)),
        ("INSERT OR IGNORE INTO hourly_hosts(hour,host_ip) "
         "SELECT ?, host_ip FROM logs INDEXED BY idx_ts "
         "WHERE ts>=? AND ts<=? AND host_ip IS NOT NULL GROUP BY host_ip", (hour, lo, hi)),
        ("DELETE FROM hourly_host WHERE hour=?", (hour,)),
        ("INSERT INTO hourly_host(hour,host_ip,n) "
         "SELECT ?, host_ip, COUNT(*) FROM logs INDEXED BY idx_ts "
         "WHERE ts>=? AND ts<=? AND host_ip IS NOT NULL AND host_ip!='' GROUP BY host_ip",
         (hour, lo, hi)),
        ("DELETE FROM hourly_app WHERE hour=?", (hour,)),
        ("INSERT INTO hourly_app(hour,app_category,app_name,n) "
         "SELECT ?, COALESCE(app_category,''), app_name, COUNT(*) FROM logs INDEXED BY idx_ts "
         "WHERE ts>=? AND ts<=? AND event_type='app' AND app_name IS NOT NULL AND app_name!='' "
         "GROUP BY 2,3", (hour, lo, hi)),
        ("DELETE FROM hourly_host_cat WHERE hour=?", (hour,)),
        ("INSERT INTO hourly_host_cat(hour,host_ip,app_category,n) "
         "SELECT ?, host_ip, app_category, COUNT(*) FROM logs INDEXED BY idx_ts "
         "WHERE ts>=? AND ts<=? AND event_type='app' AND host_ip IS NOT NULL AND host_ip!='' "
         "AND app_category IS NOT NULL AND app_category!='' GROUP BY 2,3", (hour, lo, hi)),
        ("DELETE FROM hourly_domain WHERE hour=?", (hour,)),
        ("INSERT INTO hourly_domain(hour,domain,n) "
         "SELECT ?, domain, COUNT(*) FROM logs INDEXED BY idx_ts "
         "WHERE ts>=? AND ts<=? AND event_type IN ('web','url') AND domain IS NOT NULL AND domain!='' "
         "GROUP BY 2", (hour, lo, hi)),
        ("DELETE FROM hourly_device WHERE hour=?", (hour,)),
        ("INSERT INTO hourly_device(hour,device_ip,device_name,n,last_ts) "
         "SELECT ?, device_ip, device_name, COUNT(*), MAX(ts) FROM logs INDEXED BY idx_ts "
         "WHERE ts>=? AND ts<=? AND device_ip IS NOT NULL AND device_ip!='' GROUP BY 2", (hour, lo, hi)),
    ]


def _recalc_min10_stmts(min10):
    """返回"重算某 10 分钟桶"的全部语句，每条可单独执行。"""
    lo = min10 + ':00'
    hi = min10 + ':59'
    return [
        ("DELETE FROM min10_total WHERE min10=?", (min10,)),
        ("INSERT INTO min10_total(min10,total) "
         "SELECT ?, n FROM (SELECT COUNT(*) AS n FROM logs INDEXED BY idx_ts "
         "WHERE ts>=? AND ts<=?) WHERE n>0", (min10, lo, hi)),
        ("DELETE FROM min10_hosts WHERE min10=?", (min10,)),
        ("INSERT OR IGNORE INTO min10_hosts(min10,host_ip) "
         "SELECT ?, host_ip FROM logs INDEXED BY idx_ts "
         "WHERE ts>=? AND ts<=? AND host_ip IS NOT NULL AND host_ip!='' GROUP BY host_ip",
         (min10, lo, hi)),
    ]



def delete_range(start, end):
    """按时间段删除日志并同步汇总表。

    与 prune 同款机制：rowid 子查询分批删（本机 SQLite 标准版不支持 DELETE ... LIMIT，
    旧写法直接语法报错），每批独立短事务并登记 'prune' 持锁者；
    汇总重算逐条短事务，绝不把整个区间的重算圈进一个长事务独占写锁。
    """
    total = 0
    while True:
        with _wlock('prune'):
            c = _conn()
            try:
                cur = c.execute(
                    "DELETE FROM logs WHERE rowid IN "
                    "(SELECT rowid FROM logs INDEXED BY idx_ts "
                    "WHERE ts >= ? AND ts <= ? ORDER BY ts LIMIT ?)",
                    (start, end, _PRUNE_BATCH))
                n = cur.rowcount
                c.commit()
            finally:
                c.close()
        total += n
        if n < _PRUNE_BATCH:
            break
        time.sleep(0.2)
    _run_short_stmt("DELETE FROM sys_logs WHERE ts >= ? AND ts <= ?", (start, end))
    # 受影响小时桶逐个重算（每条语句独立短事务，批间让入库插队）
    cur_h, e_h = start[:13], end[:13]
    while cur_h <= e_h:
        for sql, args in _recalc_hour_stmts(cur_h):
            _run_short_stmt(sql, args)
        cur_h = (datetime.strptime(cur_h, '%Y-%m-%d %H') + timedelta(hours=1)).strftime('%Y-%m-%d %H')
    # 受影响 10 分钟桶逐个重算
    cur_m, e_m = _min10_key(start), _min10_key(end)
    while cur_m and e_m and cur_m <= e_m:
        for sql, args in _recalc_min10_stmts(cur_m):
            _run_short_stmt(sql, args)
        cur_m = (datetime.strptime(cur_m, '%Y-%m-%d %H:%M') + timedelta(minutes=10)).strftime('%Y-%m-%d %H:%M')
    wal_truncate_if_large()
    return total


def _run_short_stmt(sql, args):
    """单条语句一个独立事务：执行完立即释放进程内写锁并短暂让出，供入库线程插队。

    清理/重算里凡是可能"一条语句要跑几秒"的地方都走这里，绝不把多条语句圈进同一个事务。
    持锁期间登记 'prune'，让卡死守卫知道这是清理在干活。
    """
    with _wlock('prune'):
        c = _conn()
        try:
            c.execute(sql, args)
            c.commit()
        finally:
            c.close()
    time.sleep(0.05)


def prune(days, max_rows=100000):
    """删除早于 days 天的日志及对应汇总桶。

    分批执行：每批一个独立事务并在批间释放写锁 + 短暂休眠，让入库线程插队，
    避免长时间独占写锁导致 syslog 入库 database is locked；
    单轮最多删除 max_rows 行，未删完的部分由下一轮（每小时）继续。

    每批持锁时登记 '_LOCK_HOLDER' = 'prune'，卡死守卫据此知道"是清理在干活"，
    不会把正常清理误判成写库卡死而杀掉进程（12-18 01:12 就发生过一次误杀）。
    """
    cutoff = (datetime.now() - timedelta(days=days)).strftime('%Y-%m-%d %H:%M:%S')
    total = 0
    batches = 0
    t_start = time.time()
    wal_before = _wal_size()
    # 分批删除大表：SQLite 标准版不支持 DELETE ... LIMIT，改用 rowid 子查询取前 N 行
    while True:
        with _wlock('prune'):
            c = _conn()
            try:
                cur = c.execute(
                    "DELETE FROM logs WHERE rowid IN "
                    "(SELECT rowid FROM logs WHERE ts < ? ORDER BY ts LIMIT ?)",
                    (cutoff, _PRUNE_BATCH))
                n = cur.rowcount
                c.commit()
            finally:
                c.close()
        total += n
        batches += 1
        if n < _PRUNE_BATCH or total >= max_rows:
            break
        time.sleep(0.2)
    # 同步汇总表：过期桶删除逐条短事务；重算只在"确实删掉过 logs 行"时才做，
    # 且每条重算语句单独一个事务——历史上正是"整组语句一个事务"把写锁独占几分钟，
    # 让入库线程排队、UDP 队列溢出丢包、前端趋势图归零。
    cutoff_hour = cutoff[:13]
    cutoff_m10 = _min10_key(cutoff)
    for sql, args in [
        ("DELETE FROM sys_logs WHERE ts < ?", (cutoff,)),
        ("DELETE FROM hourly_total WHERE hour < ?", (cutoff_hour,)),
        ("DELETE FROM hourly_hosts WHERE hour < ?", (cutoff_hour,)),
        ("DELETE FROM hourly_host WHERE hour < ?", (cutoff_hour,)),
        ("DELETE FROM hourly_host_cat WHERE hour < ?", (cutoff_hour,)),
        ("DELETE FROM min10_total WHERE min10 < ?", (cutoff_m10,)),
        ("DELETE FROM min10_hosts WHERE min10 < ?", (cutoff_m10,)),
    ]:
        _run_short_stmt(sql, args)
    if total:
        for sql, args in _recalc_hour_stmts(cutoff_hour):
            _run_short_stmt(sql, args)
        if cutoff_m10:
            for sql, args in _recalc_min10_stmts(cutoff_m10):
                _run_short_stmt(sql, args)
    if total >= max_rows:
        print('[prune] 本轮删除 %d 行（达单轮上限），剩余留待下一轮' % total)
    # 留痕：本轮清理一共花多久、删了多少、WAL 前后水位——用来判断 prune 是不是把 IO 吃满
    cost = time.time() - t_start
    if cost >= 5.0 or total:
        _perf_log('prune rows=%d batches=%d %.1fs wal_before=%.1fMB wal_after=%.1fMB'
                  % (total, batches, cost, wal_before / 1048576.0, _wal_size() / 1048576.0))
    # prune 之后顺带把 WAL 物理截断，防止"欠账为 0 但文件涨到 GB 级"
    wal_truncate_if_large()
    # P9：auto_vacuum=INCREMENTAL 开启后顺带回收少量空闲页（每轮 1024 页≈4MB，耗时可控）；
    # 未开启时该语句为 no-op，无副作用。
    try:
        with _wlock('prune'):
            c = _conn()
            try:
                c.execute("PRAGMA incremental_vacuum(1024)")
                c.commit()
            finally:
                c.close()
    except Exception as e:
        _perf_log('incremental_vacuum skip: %s' % e)
    return total
