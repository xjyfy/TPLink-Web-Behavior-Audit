# -*- coding: utf-8 -*-
"""回填族（v3.4 自 maint 拆出）：hourly/min10 缺口回填 + hourly_host 全量回填。

逐小时短事务 + 水位续跑；should_pause 让路实时入库。
"""
import time
from datetime import datetime, timedelta

import config

from .core import *
from .core import _wlock, _conn, _ro_conn, _MIN10_SQL
from .settings import get_setting, set_setting


def _backfill_one_hour(hour_dt):
    """回填单个小时桶：8 条聚合语句放在同一个短事务内，WHERE 只覆盖 [h, h+1)。

    事务持锁时间与"单小时"的数据量成正比，不再是整个 72 小时窗口一次性聚合，
    因此在 16GB 级库上也不会长时间独占 SQLite 写锁。
    说明：app_categories 不参与回填——它的 n 是全量累计值，由入库路径增量维护，
    按时间窗口回填只会把累计值覆盖成窗口内计数。
    """
    hour_key = hour_dt.strftime('%Y-%m-%d %H')
    lo = hour_dt.strftime('%Y-%m-%d %H:00:00')
    hi = (hour_dt + timedelta(hours=1)).strftime('%Y-%m-%d %H:00:00')
    rng = "ts >= ? AND ts < ?"
    sqls = [
        ("INSERT INTO hourly_total(hour,total) SELECT ?, COUNT(*) FROM logs "
         "WHERE " + rng + " GROUP BY 1 "
         "ON CONFLICT(hour) DO UPDATE SET total=excluded.total",
         (hour_key, lo, hi)),
        ("INSERT OR IGNORE INTO hourly_hosts(hour,host_ip) SELECT ?, host_ip FROM logs "
         "WHERE host_ip IS NOT NULL AND host_ip != '' AND " + rng,
         (hour_key, lo, hi)),
        ("INSERT INTO hourly_host(hour,host_ip,n) "
         "SELECT ?, host_ip, COUNT(*) FROM logs INDEXED BY idx_ts "
         "WHERE host_ip IS NOT NULL AND host_ip != '' AND " + rng + " GROUP BY host_ip "
         "ON CONFLICT(hour,host_ip) DO UPDATE SET n=excluded.n",
         (hour_key, lo, hi)),
        ("INSERT INTO hourly_app(hour,app_category,app_name,n) "
         "SELECT ?, COALESCE(app_category,''), app_name, COUNT(*) FROM logs INDEXED BY idx_ts "
         "WHERE event_type='app' AND app_name IS NOT NULL AND app_name != '' AND " + rng +
         " GROUP BY 2,3 "
         "ON CONFLICT(hour,app_category,app_name) DO UPDATE SET n=excluded.n",
         (hour_key, lo, hi)),
        ("INSERT INTO hourly_host_cat(hour,host_ip,app_category,n) "
         "SELECT ?, host_ip, app_category, COUNT(*) FROM logs INDEXED BY idx_ts "
         "WHERE event_type='app' AND host_ip IS NOT NULL AND host_ip != '' "
         "AND app_category IS NOT NULL AND app_category != '' AND " + rng +
         " GROUP BY 2,3 "
         "ON CONFLICT(hour,host_ip,app_category) DO UPDATE SET n=excluded.n",
         (hour_key, lo, hi)),
        ("INSERT INTO hourly_domain(hour,domain,n) SELECT ?, domain, COUNT(*) FROM logs INDEXED BY idx_ts "
         "WHERE event_type IN ('web','url') AND domain IS NOT NULL AND domain != '' AND " + rng +
         " GROUP BY 2 "
         "ON CONFLICT(hour,domain) DO UPDATE SET n=excluded.n",
         (hour_key, lo, hi)),
        ("INSERT INTO hourly_device(hour,device_ip,device_name,n,last_ts) "
         "SELECT ?, device_ip, device_name, COUNT(*), MAX(ts) FROM logs "
         "WHERE device_ip IS NOT NULL AND device_ip != '' AND " + rng +
         " GROUP BY 2 "
         "ON CONFLICT(hour,device_ip) DO UPDATE SET n=excluded.n, "
         "device_name=excluded.device_name, last_ts=excluded.last_ts",
         (hour_key, lo, hi)),
        ("INSERT INTO min10_total(min10,total) SELECT " + _MIN10_SQL + ", COUNT(*) FROM logs "
         "WHERE " + rng + " GROUP BY 1 "
         "ON CONFLICT(min10) DO UPDATE SET total=excluded.total",
         (lo, hi)),
        ("INSERT OR IGNORE INTO min10_hosts(min10,host_ip) SELECT " + _MIN10_SQL + ", host_ip "
         "FROM logs WHERE host_ip IS NOT NULL AND host_ip != '' AND " + rng + " GROUP BY 1,2",
         (lo, hi)),
    ]
    # 每条聚合语句一个独立事务：单次持锁只覆盖"1 小时 × 1 条语句"；
    # 语句之间释放写锁并短暂休眠，让 syslogd 的实时入库能插队写入。
    for sql, args in sqls:
        with _wlock('backfill'):
            c = _conn()
            try:
                c.execute(sql, args)
                c.commit()
            finally:
                c.close()
        time.sleep(0.15)


def _hour_already_backfilled(hour_key):
    """该小时是否已有聚合结果：已有则跳过回填。

    hourly/min10 汇总表由入库路径增量维护，重启后绝大多数小时已经完整，
    逐小时检查可以避免启动时为无意义的重算长时间占用写锁。
    只读检查失败时按"未回填"处理（宁可多算一次，也不能漏）。
    """
    try:
        c = _ro_conn()
        if not c.execute("SELECT 1 FROM hourly_total WHERE hour=?", (hour_key,)).fetchone():
            return False
        if not c.execute("SELECT 1 FROM min10_total WHERE min10 >= ? AND min10 <= ? LIMIT 1",
                         (hour_key + ':00', hour_key + ':50')).fetchone():
            return False
        return True
    except Exception:
        return False


def backfill_hourly(hours=72, sleep_between=1.0, should_pause=None, pause_max=60, recent=2):
    """服务启动时后台执行一次：补 hourly/min10 汇总表里缺失的小时（幂等）。

    起点由 settings 的 agg_backfilled_upto 水位决定：只补水位之后的小时，
    跑完把水位推到当前小时。首次运行没有水位时只补最近 recent 小时
    （聚合表由入库路径增量维护，本来就不缺历史，无需从 72 小时前重扫）。

    按小时分片：每小时一个独立短事务，事务之间释放写锁并休眠；
    已有聚合结果的小时直接跳过。
    should_pause：可选回调，返回 True 表示实时入库正忙，回填会等它消化完再继续。
    """
    now_hour = datetime.now().replace(minute=0, second=0, microsecond=0)
    floor = now_hour - timedelta(hours=hours)
    mark = ''
    try:
        mark = str(get_setting('agg_backfilled_upto', '') or '').strip()
    except Exception:
        mark = ''
    if mark:
        try:
            start = datetime.strptime(mark, '%Y-%m-%d %H')
        except Exception:
            start = now_hour - timedelta(hours=recent)
    else:
        start = now_hour - timedelta(hours=recent)
    if start < floor:
        start = floor

    h = start
    done = 0
    skipped = 0
    while h <= now_hour:
        hour_key = h.strftime('%Y-%m-%d %H')
        if _hour_already_backfilled(hour_key):
            skipped += 1
            h += timedelta(hours=1)
            continue
        # 实时入库优先：忙时先等它把队列消化掉
        if should_pause is not None:
            waited = 0.0
            while waited < pause_max:
                try:
                    if not should_pause():
                        break
                except Exception:
                    break
                time.sleep(0.5)
                waited += 0.5
        try:
            _backfill_one_hour(h)
            done += 1
        except Exception as e:
            print('[hourly-backfill] %s FAIL（已回填 %d 小时）: %s' % (hour_key, done, e))
            return
        time.sleep(sleep_between)
        h += timedelta(hours=1)
    try:
        set_setting('agg_backfilled_upto', now_hour.strftime('%Y-%m-%d %H'))
    except Exception as e:
        print('[hourly-backfill] 写水位失败:', e)
    print('[hourly-backfill] 完成：起点 %s，回填 %d 小时，跳过 %d 小时'
          % (start.strftime('%Y-%m-%d %H'), done, skipped))


def _bf_hourly_host_one(h, advance_mark):
    """回填 hourly_host 单小时（UPSERT 幂等）。advance_mark=True 时推进水位。"""
    hour_key = h.strftime('%Y-%m-%d %H')
    lo = h.strftime('%Y-%m-%d %H:00:00')
    hi = (h + timedelta(hours=1)).strftime('%Y-%m-%d %H:00:00')
    try:
        with _wlock('backfill'):
            c = _conn()
            try:
                c.execute("INSERT INTO hourly_host(hour,host_ip,n) "
                          "SELECT ?, host_ip, COUNT(*) FROM logs INDEXED BY idx_ts "
                          "WHERE ts>=? AND ts<? AND host_ip IS NOT NULL AND host_ip!='' "
                          "GROUP BY host_ip "
                          "ON CONFLICT(hour,host_ip) DO UPDATE SET n=excluded.n",
                          (hour_key, lo, hi))
                c.commit()
            finally:
                c.close()
        if advance_mark:
            set_setting('hourly_host_bf_upto', hour_key)
        return True
    except Exception as e:
        print('[hourly-host-backfill] %s FAIL: %s' % (hour_key, e))
        return False


def backfill_hourly_host(should_pause=None, pause_max=60):
    """一次性回填 hourly_host（v3.3-C 新表）：覆盖整个保留期，逐小时短事务。

    独立水位 hourly_host_bf_upto（与 agg_backfilled_upto 互不影响）：
    每回填完一小时推进一次，崩溃/重启从水位续跑；跑完即幂等跳过。
    之后的小时由入库路径增量维护，无需再回填。

    近 24 个完整小时优先抢跑（短让路 5s）：白天高峰 is_busy 几乎恒真，
    只按水位正向爬会让看板当天窗口缺数小时；抢跑用 UPSERT 幂等，
    不推进水位，正向循环随后仍会完整覆盖。当前小时归入库增量维护。
    """
    try:
        days = int(get_setting('keep_days', config.KEEP_DAYS))
    except Exception:
        days = config.KEEP_DAYS
    now_hour = datetime.now().replace(minute=0, second=0, microsecond=0)
    floor = now_hour - timedelta(hours=24 * days)
    mark = str(get_setting('hourly_host_bf_upto', '') or '').strip()
    if mark:
        try:
            start = datetime.strptime(mark, '%Y-%m-%d %H') + timedelta(hours=1)
        except Exception:
            start = floor
    else:
        start = floor
    rh = max(floor, now_hour - timedelta(hours=24))
    while rh < now_hour:
        waited = 0.0
        while should_pause is not None and waited < 5:
            try:
                if not should_pause():
                    break
            except Exception:
                break
            time.sleep(0.5)
            waited += 0.5
        _bf_hourly_host_one(rh, advance_mark=False)
        rh += timedelta(hours=1)
    if start > now_hour:
        return
    h = start
    done = 0
    while h <= now_hour:
        if should_pause is not None:
            waited = 0.0
            while waited < pause_max:
                try:
                    if not should_pause():
                        break
                except Exception:
                    break
                time.sleep(0.5)
                waited += 0.5
        if not _bf_hourly_host_one(h, advance_mark=True):
            print('[hourly-host-backfill] 中止（已回填 %d 小时）' % done)
            return
        done += 1
        time.sleep(0.15)
        h += timedelta(hours=1)
    print('[hourly-host-backfill] 完成：起点 %s，回填 %d 小时' % (start.strftime('%Y-%m-%d %H'), done))

