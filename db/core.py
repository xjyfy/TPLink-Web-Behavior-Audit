# -*- coding: utf-8 -*-
"""db.core: 连接/写锁/perf 留痕/WAL checkpoint/初始化/公共小工具。"""
import sqlite3
import hashlib
import os
import ipaddress
import threading
import time
from datetime import datetime, timedelta

import config

from .schema import _SCHEMA


# 全局写锁：同进程内所有写操作（insert_many/cache_put/prune 等）串行执行，
# 消除 SQLite WAL 下多写者并发导致的 "database is locked"。
_WRITE_LOCK = threading.Lock()


# 写锁持有者标记：prune / 回填这类"已知会长时间持锁"的操作登记自己的名字，
# 入库线程的卡死守卫据此区分"清理在干活"与"真的卡死"，避免把正常清理误杀成卡死。
_LOCK_HOLDER = {'who': '', 'since': 0.0}


_PREV_HOLDER = threading.local()


# 日志清理分批大小：每批单独事务、批间释放写锁，避免长时间持锁阻塞入库。
# 22GB 库上删 2 万行曾实测单条 DELETE 跑到 90 秒级，降到 5000 让单次持锁可控。
_PRUNE_BATCH = 5000


class _wlock(object):
    """带持有者标记的 _WRITE_LOCK 上下文（只用于 prune / 重算这类可识别的持锁者）。

    insert_many 等入库路径仍直接用 _WRITE_LOCK：卡死守卫看到"没人登记"才知道
    是自己卡住了，该自杀重启；看到 'prune' 则认为是清理在干活，继续等。
    """

    def __init__(self, who):
        self.who = who

    def __enter__(self):
        _WRITE_LOCK.acquire()
        prev = _LOCK_HOLDER['who']
        _PREV_HOLDER.who = prev
        _LOCK_HOLDER['who'] = self.who
        _LOCK_HOLDER['since'] = time.time()
        return self

    def __exit__(self, *exc):
        _LOCK_HOLDER['who'] = getattr(_PREV_HOLDER, 'who', '')
        _LOCK_HOLDER['since'] = 0.0
        _WRITE_LOCK.release()
        return False


def write_lock_holder():
    """返回 (持有者标识, 已持锁秒数)；无人登记时返回 ('', 0.0)。供卡死守卫判断。"""
    who = _LOCK_HOLDER['who']
    if not who:
        return '', 0.0
    return who, time.time() - _LOCK_HOLDER['since']


# ---- 慢写埋点：入库按 executemany / commit 分段计时，超阈值写 data/perf_YYYYMMDD.log ----
# 用途：区分"卡在 SQL 执行"还是"卡在 commit（checkpoint/fsync）"，不必再挂 py-spy。
_PERF_SLOW_SECONDS = 5.0


_perf_fh = {'day': None, 'fh': None}


def _perf_log(text):
    try:
        day = datetime.now().strftime('%Y%m%d')
        if _perf_fh['day'] != day:
            if _perf_fh['fh']:
                try:
                    _perf_fh['fh'].close()
                except Exception:
                    pass
            _perf_fh['fh'] = open(os.path.join(config.DATA_DIR, 'perf_%s.log' % day),
                                  'a', encoding='utf-8', buffering=1)
            _perf_fh['day'] = day
        _perf_fh['fh'].write('%s %s\n'
                             % (datetime.now().strftime('%Y-%m-%d %H:%M:%S'), text))
    except Exception:
        pass


def _wal_size():
    try:
        p = config.DB_PATH + '-wal'
        return os.path.getsize(p) if os.path.exists(p) else 0
    except Exception:
        return -1


# ---- 后台 checkpoint：把 WAL 回写从入库 commit 路径挪走 ----
# 写入连接 wal_autocheckpoint=0 后，commit 不再顺带做 checkpoint；改由独立线程
# 每 10 秒做一次 PASSIVE checkpoint（不阻塞写、不等待读者）。慢也只慢在后台线程，
# 不会再把入库线程卡住 90 秒。
_CKPT_INTERVAL = 10.0


_ckpt = {'thread': None}


# 入库分流口径：这两类留在 logs（行为审计 / 上网行为），其余全部进 sys_logs（设备管理日志）
_SYS_EXCLUDE_MODULES = ('behavior_ctl', 'web_usage')


_SYS_INSERT = """INSERT INTO sys_logs
    (ts, device_name, device_ip, module, level, event_type, host_ip, mac,
     assigned_ip, url, domain, raw)
    VALUES (:ts,:device_name,:device_ip,:module,:level,:event_type,:host_ip,:mac,
            :assigned_ip,:url,:domain,:raw)"""


_LOG_INSERT = """INSERT INTO logs
    (ts, device_name, device_ip, module, level, raw, usergroup, host_ip,
     mac, assigned_ip, event_type, web_group, url, domain,
     app_category, app_name, dns_query)
    VALUES (:ts,:device_name,:device_ip,:module,:level,:raw,:usergroup,:host_ip,
            :mac,:assigned_ip,:event_type,:web_group,:url,:domain,
            :app_category,:app_name,:dns_query)"""


def _is_sys_rec(rec):
    """非行为/非上网行为的记录 -> 设备管理日志（sys_logs）。"""
    return (rec.get('module') or '') not in _SYS_EXCLUDE_MODULES


def _sys_rec(rec):
    """抽取 sys_logs 需要的列（logs 的其余字段该表不存）。"""
    return {
        'ts': rec.get('ts'), 'device_name': rec.get('device_name'),
        'device_ip': rec.get('device_ip'), 'module': rec.get('module'),
        'level': rec.get('level'), 'event_type': rec.get('event_type'),
        'host_ip': rec.get('host_ip'), 'mac': rec.get('mac'),
        'assigned_ip': rec.get('assigned_ip'), 'url': rec.get('url'),
        'domain': rec.get('domain'), 'raw': rec.get('raw'),
    }


def _conn():
    # timeout/busy_timeout 放宽到 30s：另有独立进程（site-name-service）共用本库，
    # 跨进程写竞争时等待锁而不是立刻抛 database is locked。
    c = sqlite3.connect(config.DB_PATH, timeout=30)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA busy_timeout=30000")
    # WAL 下 NORMAL 安全且省掉每次 commit 的 fsync，显著缩短写事务持锁时间
    c.execute("PRAGMA synchronous=NORMAL")
    # 连接级参数：关闭自动 checkpoint（默认 1000 页 / 旧版 4000 页）。
    # 22GB 库上一次内联 checkpoint 可能耗时几十秒，直接把入库线程卡在 commit 里；
    # 改为由 start_checkpoint_thread() 的后台线程每 10 秒做 PASSIVE checkpoint。
    c.execute("PRAGMA wal_autocheckpoint=0")
    return c


def _checkpoint_loop():
    """后台 checkpoint：每 10 秒一次 PASSIVE checkpoint，让 WAL 保持在几 MB 量级。

    - 不拿 _WRITE_LOCK：PASSIVE checkpoint 不阻塞写，入库线程继续往 WAL 追加；
    - 单独一条 autocommit 连接，避免残留读事务把 WAL 钉住；
    - 耗时超阈值或 busy 时写 perf 日志，便于判断"checkpoint 是否真在干活"。
    """
    c = None
    while True:
        try:
            time.sleep(_CKPT_INTERVAL)
            if c is None:
                c = sqlite3.connect(config.DB_PATH, timeout=5, isolation_level=None)
                c.execute("PRAGMA busy_timeout=5000")
            t0 = time.time()
            busy, total, ckpt = c.execute("PRAGMA wal_checkpoint(PASSIVE)").fetchone()
            dur = time.time() - t0
            # 阈值降到 1 秒：平时每轮不到 0.1 秒，只有"真在搬大堆帧"时才留痕，
            # 便于和 perf 里的慢写按时间对齐，判断两者是否在抢 IO。
            if dur >= 1.0 or busy:
                _perf_log('checkpoint busy=%s frames=%s done=%s %.2fs wal=%.1fMB'
                          % (busy, total, ckpt, dur, _wal_size() / 1048576.0))
        except Exception as e:
            _perf_log('checkpoint ERROR %s' % e)
            try:
                if c is not None:
                    c.close()
            except Exception:
                pass
            c = None


def start_checkpoint_thread():
    """启动后台 checkpoint 线程（幂等，重复调用只起一个）。"""
    t = _ckpt.get('thread')
    if t is not None and t.is_alive():
        return t
    t = threading.Thread(target=_checkpoint_loop, name='_wal_ckpt', daemon=True)
    t.start()
    _ckpt['thread'] = t
    return t


def wal_truncate_if_large(min_mb=64):
    """prune 结束后把 WAL 物理截断回几 MB。

    PASSIVE checkpoint 只回写不回缩：帧数欠账可以一直是 0，但文件仍是历史水位
    （实测涨到 4002MB 而欠账为 0）。TRUNCATE 会先补完回写再把文件缩到最小。
    读者占用时返回 busy=1、不截断，属于预期情况，只留痕不报错。
    """
    size = _wal_size()
    if size < min_mb * 1048576:
        return
    c = None
    try:
        c = sqlite3.connect(config.DB_PATH, timeout=10, isolation_level=None)
        c.execute("PRAGMA busy_timeout=5000")
        t0 = time.time()
        busy, total, done = c.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
        _perf_log('wal truncate busy=%s frames=%s done=%s %.2fs before=%.1fMB after=%.1fMB'
                  % (busy, total, done, time.time() - t0,
                     size / 1048576.0, _wal_size() / 1048576.0))
    except Exception as e:
        _perf_log('wal truncate ERROR %s' % e)
    finally:
        if c is not None:
            try:
                c.close()
            except Exception:
                pass


_local = threading.local()


def _ro_conn():
    """线程本地只读连接：设置、缓存这类高频只读查询复用一个连接，
    避免每次调用都新建连接（Windows 下打开 4.8G 库连接开销明显，采样显示占总 CPU 一半）。"""
    c = getattr(_local, 'conn', None)
    if c is None:
        c = _conn()
        _local.conn = c
    return c


def init_db():
    c = _conn()
    # journal_mode 是数据库持久属性，在此设一次即可，不必每个连接重复设置（避免额外抢锁）
    c.execute("PRAGMA journal_mode=WAL")
    c.executescript(_SCHEMA)
    # 迁移：旧库加 hostname 列
    try:
        c.execute("ALTER TABLE hosts ADD COLUMN hostname TEXT DEFAULT ''")
    except sqlite3.OperationalError:
        pass
    # 迁移：devices 加 enabled 列（默认启用）
    try:
        c.execute("ALTER TABLE devices ADD COLUMN enabled INTEGER DEFAULT 1")
    except sqlite3.OperationalError:
        pass
    # 迁移：admin 表由"单管理员(id=1, CHECK)"改为"多用户表(role 角色)"。
    # 旧表无 role 列 -> 重命名重建，原 id=1 管理员迁移为系统管理员。
    cols = [r['name'] for r in c.execute("PRAGMA table_info(admin)").fetchall()]
    if 'role' not in cols:
        c.execute("ALTER TABLE admin RENAME TO admin_old")
        c.execute("""CREATE TABLE admin (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE,
            pw_hash TEXT,
            role TEXT DEFAULT 'admin',
            created_at TEXT
        )""")
        try:
            c.execute("INSERT INTO admin(id,username,pw_hash,role,created_at) "
                      "SELECT id,username,pw_hash,'system',datetime('now','localtime') FROM admin_old WHERE id=1")
        except sqlite3.OperationalError:
            c.execute("INSERT INTO admin(username,pw_hash,role,created_at) "
                      "SELECT username,pw_hash,'system',datetime('now','localtime') FROM admin_old WHERE id=1")
        c.execute("DROP TABLE admin_old")
    # 确保至少存在一个系统管理员（默认 id=1）
    sysrow = c.execute("SELECT id FROM admin WHERE id=1").fetchone()
    if not sysrow:
        other = c.execute("SELECT id FROM admin WHERE role='system' ORDER BY id LIMIT 1").fetchone()
        if other:
            # 已有系统管理员：把 id 校正为 1（迁移历史库可能没有 id=1）
            c.execute("UPDATE admin SET id=1 WHERE id=?", (other['id'],))
        else:
            c.execute("INSERT INTO admin(id, username, pw_hash, role, created_at) "
                      "VALUES (1,?,?,'system',datetime('now','localtime'))",
                      (config.DEFAULT_ADMIN_USER, hash_pw(config.DEFAULT_ADMIN_PASS)))
    c.commit()
    c.close()
    # 后台 checkpoint 线程只由入库进程（ingestd）显式启动：
    # Web 进程只读，不需要也不应该再开一个 checkpoint 线程。


def hash_pw(pw, salt=None):
    if salt is None:
        salt = os.urandom(8).hex()
    h = hashlib.pbkdf2_hmac('sha256', pw.encode(), salt.encode(), 100000)
    return salt + '$' + h.hex()


def verify_pw(pw, stored):
    try:
        salt, _ = stored.split('$', 1)
        return hash_pw(pw, salt) == stored
    except Exception:
        return False


def _agg_hour(rec):
    """返回日志 rec 对应的小时键与 host_ip（用于增量维护 hourly 汇总表）。"""
    ts = rec.get('ts')
    return (ts[:13] if ts else None), (rec.get('host_ip') or None)


def _min10_key(ts):
    """ts('YYYY-MM-DD HH:MM:SS') -> 'YYYY-MM-DD HH:MM'（10 分钟桶，分钟为 10 的倍数）。"""
    if not ts or len(ts) < 16:
        return None
    try:
        m = int(ts[14:16]) // 10 * 10
        return ts[:13] + ':' + str(m).zfill(2)
    except Exception:
        return None


# SQL 表达式：把 logs.ts 转成 10 分钟桶键（供 backfill 从大表回填 10 分钟聚合）
_MIN10_SQL = ("strftime('%Y-%m-%d %H', ts) || ':' || "
              "printf('%02d', (CAST(strftime('%M', ts) AS INTEGER) / 10) * 10)")


def _is_locked(e):
    """判断是否为 SQLite 写锁冲突（可退避重试），而不是语句/约束错误。"""
    return isinstance(e, sqlite3.OperationalError) and 'locked' in str(e).lower()


def _range_where(start=None, end=None, alias=""):
    p = alias + "." if alias else ""
    where, params = [], []
    if start:
        where.append(f"{p}ts >= ?"); params.append(start)
    if end:
        where.append(f"{p}ts <= ?"); params.append(end)
    return ("WHERE " + " AND ".join(where)) if where else "", params


def _hour_range(hours):
    """返回最近 hours 小时窗口的整点起点 hour 键（'%Y-%m-%d %H'）。"""
    now = datetime.now().replace(minute=0, second=0, microsecond=0)
    start = (now - timedelta(hours=hours - 1)).strftime('%Y-%m-%d %H')
    return now, start


def _min10_now():
    """当前时间的 10 分钟桶起点 datetime（分钟截为 10 的倍数）。"""
    now = datetime.now()
    return now.replace(minute=(now.minute // 10) * 10, second=0, microsecond=0)


def _cond(w, extra):
    return (w + " AND " + extra) if w else ("WHERE " + extra)


def _hour_where(start, end):
    """把 start/end（'%Y-%m-%d %H:%M:%S'）转成预聚合表的小时范围 WHERE。"""
    where, p = [], []
    if start:
        where.append("hour >= ?"); p.append(start[:13])
    if end:
        where.append("hour <= ?"); p.append(end[:13])
    return ("WHERE " + " AND ".join(where)) if where else "", p
