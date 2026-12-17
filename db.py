# -*- coding: utf-8 -*-
"""SQLite 数据访问层。"""
import sqlite3
import hashlib
import os
import ipaddress
import threading
import time
from datetime import datetime, timedelta

import config

# 全局写锁：同进程内所有写操作（insert_log/cache_put/prune 等）串行执行，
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

_SCHEMA = """
CREATE TABLE IF NOT EXISTS logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  device_name TEXT,
  device_ip TEXT,
  module TEXT,
  level TEXT,
  raw TEXT,
  usergroup TEXT,
  host_ip TEXT,
  mac TEXT,
  assigned_ip TEXT,
  event_type TEXT,
  web_group TEXT,
  url TEXT,
  domain TEXT,
  app_category TEXT,
  app_name TEXT,
  dns_query TEXT
);
CREATE INDEX IF NOT EXISTS idx_ts ON logs(ts);
CREATE INDEX IF NOT EXISTS idx_host ON logs(host_ip);
CREATE INDEX IF NOT EXISTS idx_event ON logs(event_type);
CREATE INDEX IF NOT EXISTS idx_domain ON logs(domain);
CREATE INDEX IF NOT EXISTS idx_appcat ON logs(app_category);
CREATE INDEX IF NOT EXISTS idx_appname ON logs(app_name);
-- 复合索引：时间过滤 + 聚合列（覆盖最常见的查询模式）
CREATE INDEX IF NOT EXISTS idx_ts_domain ON logs(ts, domain);
CREATE INDEX IF NOT EXISTS idx_ts_appname ON logs(ts, app_name);
CREATE INDEX IF NOT EXISTS idx_ts_host ON logs(ts, host_ip);
CREATE INDEX IF NOT EXISTS idx_ts_event ON logs(ts, event_type);
CREATE INDEX IF NOT EXISTS idx_ts_appcat ON logs(ts, app_category);

-- 设备管理日志（设备系统日志）独立表：
-- logs 只保留行为审计(behavior_ctl)与上网行为(web_usage)两类，
-- 其余（DHCP、Portal 模板下载、Web 登录、重启等）全部落这张小表，
-- 查询只需扫几十到几千行，避免在千万级的 logs 上做 NOT IN 全表过滤。
CREATE TABLE IF NOT EXISTS sys_logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  device_name TEXT,
  device_ip TEXT,
  module TEXT,
  level TEXT,
  event_type TEXT,
  host_ip TEXT,
  mac TEXT,
  assigned_ip TEXT,
  url TEXT,
  domain TEXT,
  raw TEXT
);
CREATE INDEX IF NOT EXISTS idx_sys_ts ON sys_logs(ts);
CREATE INDEX IF NOT EXISTS idx_sys_module ON sys_logs(module);
CREATE INDEX IF NOT EXISTS idx_sys_event ON sys_logs(ts, event_type);

CREATE TABLE IF NOT EXISTS admin (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT UNIQUE,
  pw_hash TEXT,
  role TEXT DEFAULT 'admin',
  created_at TEXT
);

CREATE TABLE IF NOT EXISTS hosts (
  mac TEXT PRIMARY KEY,
  ip TEXT,
  hostname TEXT DEFAULT '',
  first_seen TEXT,
  last_seen TEXT,
  note TEXT DEFAULT ''
);
-- 按 IP 反查终端记录（入库时按 host_ip 批量刷新 last_seen 需要）
CREATE INDEX IF NOT EXISTS idx_hosts_ip ON hosts(ip);

CREATE TABLE IF NOT EXISTS devices (
  device_ip TEXT PRIMARY KEY,
  device_name TEXT,
  custom_name TEXT DEFAULT '',
  enabled INTEGER DEFAULT 1
);

-- 排除 IP 列表：命中该列表的访问日志直接丢弃（不入库、不调网站名查询）
CREATE TABLE IF NOT EXISTS excluded_ips (
  ip TEXT PRIMARY KEY,
  note TEXT DEFAULT '',
  created_at TEXT DEFAULT (datetime('now','localtime'))
);

-- 应用类别统计表：所有在日志中出现过的 app_category，收到新类别自动累加（供日志查询类别下拉等使用）
CREATE TABLE IF NOT EXISTS app_categories (
  name TEXT PRIMARY KEY,
  n INTEGER NOT NULL DEFAULT 0,
  first_seen TEXT,
  last_seen TEXT
);

-- 每小时预聚合汇总表：收到日志时增量累加，趋势查询读此表（O(小时数)），避免对 logs 大表全表聚合。
-- hourly_total: 每小时日志总数（ts 截取到小时）
CREATE TABLE IF NOT EXISTS hourly_total (
  hour TEXT PRIMARY KEY,
  total INTEGER NOT NULL DEFAULT 0
);
-- hourly_hosts: 每小时出现过的去重 host_ip（用于每小时在线终端数）
CREATE TABLE IF NOT EXISTS hourly_hosts (
  hour TEXT NOT NULL,
  host_ip TEXT NOT NULL,
  PRIMARY KEY (hour, host_ip)
);
CREATE INDEX IF NOT EXISTS idx_hh_hour ON hourly_hosts(hour);
-- 每10分钟预聚合表：供趋势图按10分钟一个点显示（避免扫描 logs 大表）。
-- min10_total: 每10分钟日志总数；min10_hosts: 每10分钟出现的去重 host_ip。
-- 桶键格式 'YYYY-MM-DD HH:MM'（分钟为10的倍数）。
CREATE TABLE IF NOT EXISTS min10_total (
  min10 TEXT PRIMARY KEY,
  total INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS min10_hosts (
  min10 TEXT NOT NULL,
  host_ip TEXT NOT NULL,
  PRIMARY KEY (min10, host_ip)
);
-- hourly_app: 每小时应用聚合（热门应用 / 应用类别 / 网络协议）
CREATE TABLE IF NOT EXISTS hourly_app (
  hour TEXT NOT NULL,
  app_category TEXT NOT NULL DEFAULT '',
  app_name TEXT NOT NULL,
  n INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (hour, app_category, app_name)
);
-- hourly_domain: 每小时域名聚合（热门网站）
CREATE TABLE IF NOT EXISTS hourly_domain (
  hour TEXT NOT NULL,
  domain TEXT NOT NULL,
  n INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (hour, domain)
);
-- hourly_device: 每小时设备聚合（设备列表：数量 + 最近时间）
CREATE TABLE IF NOT EXISTS hourly_device (
  hour TEXT NOT NULL,
  device_ip TEXT NOT NULL,
  device_name TEXT,
  n INTEGER NOT NULL DEFAULT 0,
  last_ts TEXT,
  PRIMARY KEY (hour, device_ip)
);
-- hourly_host_cat: 每小时各终端(host_ip)各应用类别的使用次数（供按终端统计的应用排行，如娱乐应用TOP）
CREATE TABLE IF NOT EXISTS hourly_host_cat (
  hour TEXT NOT NULL,
  host_ip TEXT NOT NULL,
  app_category TEXT NOT NULL,
  n INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (hour, host_ip, app_category)
);
CREATE INDEX IF NOT EXISTS idx_hhc_cat ON hourly_host_cat(app_category, hour);

-- 域名/IP ↔ 网站名 长期数据表（对接 site-name-service，仅用于系统数据显示查询；域名/IP 唯一）
CREATE TABLE IF NOT EXISTS domain_site (
  domain TEXT PRIMARY KEY,
  site_name TEXT DEFAULT '',
  geo_tag TEXT DEFAULT '',
  updated_at TEXT
);
-- 域名/IP ↔ 网站名 24 小时缓存表（入库异步解析时先查此表，命中跳过；到期清理回写 domain_site）
CREATE TABLE IF NOT EXISTS domain_cache (
  domain TEXT PRIMARY KEY,
  site_name TEXT DEFAULT '',
  geo_tag TEXT DEFAULT '',
  expire_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_dc_expire ON domain_cache(expire_at);
"""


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
    # 后台 checkpoint：把 WAL 回写与入库 commit 解耦（详见 _checkpoint_loop）
    start_checkpoint_thread()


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


def get_admin():
    """返回系统管理员（id=1）信息。"""
    c = _conn()
    r = c.execute("SELECT * FROM admin WHERE id=1").fetchone()
    c.close()
    return dict(r) if r else None


def get_admin_by_username(username):
    c = _conn()
    r = c.execute("SELECT * FROM admin WHERE username=?", (username,)).fetchone()
    c.close()
    return dict(r) if r else None


def get_admin_by_id(admin_id):
    c = _conn()
    r = c.execute("SELECT * FROM admin WHERE id=?", (admin_id,)).fetchone()
    c.close()
    return dict(r) if r else None


def list_admins():
    c = _conn()
    rows = c.execute("SELECT id, username, role, created_at FROM admin ORDER BY id").fetchall()
    c.close()
    return [dict(r) for r in rows]


def add_admin(username, pw, role='admin'):
    """新增管理员。返回 (ok, err)。"""
    if not username or not pw:
        return False, '用户名和密码不能为空'
    if role not in ('admin', 'audit'):
        return False, '角色不合法'
    c = _conn()
    try:
        c.execute("INSERT INTO admin(username, pw_hash, role, created_at) "
                  "VALUES (?,?,?,datetime('now','localtime'))",
                  (username, hash_pw(pw), role))
        c.commit()
        return True, ''
    except sqlite3.IntegrityError:
        return False, '用户名已存在'
    finally:
        c.close()


def update_admin(admin_id, username=None, pw=None, role=None):
    """修改管理员信息。返回 (ok, err)。"""
    if admin_id == 1:
        # 系统管理员不可改角色、不可删除；仅允许改用户名/密码
        role = 'system'
    sets, p = [], []
    if username is not None:
        sets.append("username=?"); p.append(username)
    if pw:
        sets.append("pw_hash=?"); p.append(hash_pw(pw))
    if role is not None:
        sets.append("role=?"); p.append(role)
    if not sets:
        return True, ''
    c = _conn()
    try:
        c.execute("UPDATE admin SET " + ",".join(sets) + " WHERE id=?", p + [admin_id])
        c.commit()
        return True, ''
    except sqlite3.IntegrityError:
        return False, '用户名已存在'
    finally:
        c.close()


def delete_admin(admin_id):
    """删除管理员。系统管理员(id=1)不可删除。返回 (ok, err)。"""
    if admin_id == 1:
        return False, '系统管理员不可删除'
    c = _conn()
    cur = c.execute("DELETE FROM admin WHERE id=?", (admin_id,))
    c.commit()
    c.close()
    return (cur.rowcount > 0), '' if cur.rowcount else '用户不存在'


def change_password(username, old_pw, new_pw):
    a = get_admin_by_username(username)
    if not a or not verify_pw(old_pw, a['pw_hash']):
        return False
    c = _conn()
    c.execute("UPDATE admin SET pw_hash=? WHERE username=?", (hash_pw(new_pw), username))
    c.commit()
    c.close()
    return True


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


def insert_log(rec, retries=4):
    """rec: dict with normalized fields + ts + device_name/ip/module/level/raw。

    写锁冲突（其它连接/进程正在写、回填、checkpoint）时用短等待反复重试，
    而不是长时间阻塞或直接丢日志。
    """
    last = None
    for attempt in range(retries):
        with _WRITE_LOCK:
            c = _conn()
            try:
                c.execute("PRAGMA busy_timeout=3000")  # 短等待，快速失败后由上层重试
                t0 = time.time()
                if _is_sys_rec(rec):
                    c.execute(_SYS_INSERT, _sys_rec(rec))
                else:
                    c.execute(_LOG_INSERT, rec)
                    _agg_insert(c, rec)
                t1 = time.time()
                c.commit()
                t2 = time.time()
                if (t2 - t0) > _PERF_SLOW_SECONDS:
                    _perf_log('insert_log exec=%.2fs commit=%.2fs total=%.2fs wal=%.1fMB'
                              % (t1 - t0, t2 - t1, t2 - t0, _wal_size() / 1048576.0))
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
        time.sleep(0.5 * (2 ** attempt))
    if last:
        raise last


def _agg_insert(c, rec):
    """单条日志增量维护全部 hourly 预聚合表 + min10 预聚合表。"""
    hour = rec.get('ts')[:13] if rec.get('ts') else None
    if not hour:
        return
    c.execute("INSERT INTO hourly_total(hour,total) VALUES(?,1) "
              "ON CONFLICT(hour) DO UPDATE SET total=total+1", (hour,))
    if rec.get('host_ip'):
        c.execute("INSERT OR IGNORE INTO hourly_hosts(hour,host_ip) VALUES(?,?)", (hour, rec.get('host_ip')))
    # 10 分钟桶增量
    m10 = _min10_key(rec.get('ts'))
    if m10:
        c.execute("INSERT INTO min10_total(min10,total) VALUES(?,1) "
                  "ON CONFLICT(min10) DO UPDATE SET total=total+1", (m10,))
        if rec.get('host_ip'):
            c.execute("INSERT OR IGNORE INTO min10_hosts(min10,host_ip) VALUES(?,?)", (m10, rec.get('host_ip')))
    et = rec.get('event_type')
    if et == 'app' and rec.get('app_name'):
        c.execute("INSERT INTO hourly_app(hour,app_category,app_name,n) VALUES(?,?,?,1) "
                  "ON CONFLICT(hour,app_category,app_name) DO UPDATE SET n=n+1",
                  (hour, rec.get('app_category') or '', rec.get('app_name')))
        if rec.get('host_ip') and rec.get('app_category'):
            c.execute("INSERT INTO hourly_host_cat(hour,host_ip,app_category,n) VALUES(?,?,?,1) "
                      "ON CONFLICT(hour,host_ip,app_category) DO UPDATE SET n=n+1",
                      (hour, rec.get('host_ip'), rec.get('app_category')))
    if et in ('web', 'url') and rec.get('domain'):
        c.execute("INSERT INTO hourly_domain(hour,domain,n) VALUES(?,?,1) "
                  "ON CONFLICT(hour,domain) DO UPDATE SET n=n+1", (hour, rec.get('domain')))
    cat = rec.get('app_category')
    if cat:
        c.execute("INSERT INTO app_categories(name,n,first_seen,last_seen) VALUES(?,1,?,?) "
                  "ON CONFLICT(name) DO UPDATE SET n=n+1, last_seen=excluded.last_seen",
                  (cat, rec.get('ts'), rec.get('ts')))
    if rec.get('device_ip'):
        c.execute("INSERT INTO hourly_device(hour,device_ip,device_name,n,last_ts) VALUES(?,?,?,1,?) "
                  "ON CONFLICT(hour,device_ip) DO UPDATE SET n=n+1, device_name=excluded.device_name, last_ts=excluded.last_ts",
                  (hour, rec.get('device_ip'), rec.get('device_name') or '', rec.get('ts')))
    # 终端最后在线时间：由日志活动维护（不再依赖 DHCP 上报）。
    # 仅更新 hosts 里已存在的 IP（UPDATE 无匹配即空操作），且只前进不后退。
    if rec.get('host_ip') and rec.get('ts'):
        c.execute("UPDATE hosts SET last_seen=? WHERE ip=? AND (last_seen IS NULL OR last_seen < ?)",
                  (rec.get('ts'), rec.get('host_ip'), rec.get('ts')))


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


def query_logs(start=None, end=None, host_ip=None, event_type=None,
               app_category=None, app_name=None, keyword=None, page=1, size=50):
    w, params = _build_logs_where(start, end, host_ip, event_type,
                                  app_category, app_name, keyword)
    c = _conn()
    total = c.execute(f"SELECT COUNT(*) n FROM logs {w}", params).fetchone()['n']
    rows = c.execute(f"""SELECT * FROM logs {w} ORDER BY id DESC LIMIT ? OFFSET ?""",
                    params + [size, (page - 1) * size]).fetchall()
    c.close()
    return total, [dict(r) for r in rows]


def query_logs_all(start=None, end=None, host_ip=None, event_type=None,
                   app_category=None, app_name=None, keyword=None):
    """返回满足查询条件的所有日志（不分页，供日志查询导出 CSV）。"""
    w, params = _build_logs_where(start, end, host_ip, event_type,
                                  app_category, app_name, keyword)
    c = _conn()
    rows = c.execute(f"""SELECT ts, device_name, module, level, host_ip, event_type,
        web_group, domain, url, app_category, app_name, raw
        FROM logs {w} ORDER BY id ASC""", params).fetchall()
    c.close()
    return [dict(r) for r in rows]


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


def summary():
    c = _conn()
    today = datetime.now().strftime('%Y-%m-%d')
    total_today = c.execute("SELECT COUNT(*) n FROM logs WHERE ts LIKE ?", (today + '%',)).fetchone()['n']
    hosts_today = c.execute("SELECT COUNT(DISTINCT host_ip) n FROM logs WHERE ts LIKE ? AND host_ip IS NOT NULL", (today + '%',)).fetchone()['n']
    domains_today = c.execute("SELECT COUNT(DISTINCT domain) n FROM logs WHERE ts LIKE ? AND event_type='web'", (today + '%',)).fetchone()['n']
    total_all = c.execute("SELECT COUNT(*) n FROM logs").fetchone()['n']
    c.close()
    return {'total_today': total_today, 'hosts_today': hosts_today,
            'domains_today': domains_today, 'total_all': total_all}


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


def _recalc_hour(c, hour):
    """从事务连接 c 从 logs 重算某小时的 total / 去重 host / app / domain / device（清理/回填后保持一致）。"""
    for sql, args in _recalc_hour_stmts(hour):
        c.execute(sql, args)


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


def _recalc_min10(c, min10):
    """从事务连接 c 从 logs 重算某 10 分钟桶的 total / 去重 host（清理后保持一致）。"""
    for sql, args in _recalc_min10_stmts(min10):
        c.execute(sql, args)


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


def top_hosts(limit=10, start=None, end=None):
    w, p = _range_where(start, end)
    c = _conn()
    rows = c.execute(f"""SELECT host_ip k, COUNT(*) n FROM logs
        {_cond(w, "host_ip IS NOT NULL")} GROUP BY host_ip ORDER BY n DESC LIMIT ?""", p + [limit]).fetchall()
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


def export_rows(start=None, end=None):
    where, params = [], []
    if start:
        where.append("ts >= ?"); params.append(start)
    if end:
        where.append("ts <= ?"); params.append(end)
    w = ("WHERE " + " AND ".join(where)) if where else ""
    c = _conn()
    rows = c.execute(f"""SELECT ts,device_name,module,level,host_ip,event_type,
        web_group,domain,url,app_category,app_name,raw FROM logs {w} ORDER BY id ASC""", params).fetchall()
    c.close()
    return [dict(r) for r in rows]


def delete_range(start, end):
    total = 0
    with _wlock('prune'):
        # 分批删除大表，避免单个大事务长时间持锁导致 syslog 入库 database is locked
        while True:
            c = _conn()
            try:
                cur = c.execute("DELETE FROM logs WHERE ts >= ? AND ts <= ? LIMIT 20000", (start, end))
                n = cur.rowcount
                c.commit()
            finally:
                c.close()
            total += n
            if n < 20000:
                break
        # 同步 hourly 汇总表：删除受影响小时并重算（保证与 logs 一致）
        c = _conn()
        try:
            # 设备管理日志表同步删除该区间
            c.execute("DELETE FROM sys_logs WHERE ts >= ? AND ts <= ?", (start, end))
            s_h, e_h = start[:13], end[:13]
            cur_h = s_h
            while cur_h <= e_h:
                _recalc_hour(c, cur_h)
                cur_h = (datetime.strptime(cur_h, '%Y-%m-%d %H') + timedelta(hours=1)).strftime('%Y-%m-%d %H')
            # 同步 min10 汇总表：重算受影响 10 分钟桶
            s_m10 = _min10_key(start)
            e_m10 = _min10_key(end)
            cur_m = s_m10
            while cur_m <= e_m10:
                _recalc_min10(c, cur_m)
                cur_m = (datetime.strptime(cur_m, '%Y-%m-%d %H:%M') + timedelta(minutes=10)).strftime('%Y-%m-%d %H:%M')
            c.commit()
        finally:
            c.close()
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
    return total


# ---------- 终端（MAC -> IP 动态映射 + 备注） ----------
def upsert_host(mac, ip, ts=None):
    """DHCP 事件：仅维护 MAC->IP 映射与首次出现时间（first_seen）。
    last_seen（最后在线时间）改由日志入库路径按 host_ip 批量维护，DHCP 不再写入，
    避免"只走 DHCP 才更新"导致静态 IP / 无 DHCP 上报的设备永远没有最后在线时间。"""
    if not mac:
        return
    ts = ts or datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    # 反向解析主机名（DNS / NetBIOS），在写锁外完成，避免持锁阻塞
    hostname = _resolve_hostname(ip)
    with _WRITE_LOCK:
        c = _conn()
        try:
            row = c.execute("SELECT mac, ip FROM hosts WHERE mac=?", (mac,)).fetchone()
            if row:
                old = dict(row)
                new_hostname = hostname if old['ip'] != ip else None
                if new_hostname:
                    c.execute("UPDATE hosts SET ip=?, hostname=? WHERE mac=?", (ip, new_hostname, mac))
                else:
                    c.execute("UPDATE hosts SET ip=? WHERE mac=?", (ip, mac))
            else:
                c.execute("INSERT INTO hosts(mac, ip, hostname, first_seen, last_seen, note) VALUES (?,?,?,?,NULL,'')",
                          (mac, ip, hostname or '', ts))
            c.commit()
        finally:
            c.close()


def _resolve_hostname(ip):
    """反向解析 IP 对应的主机名，失败返回空字符串。"""
    import socket
    if not ip or not ip[0].isdigit():
        return ''
    try:
        name, _, _ = socket.gethostbyaddr(ip)
        return name
    except Exception:
        return ''


def list_hosts(keyword=None):
    w, p = "", []
    if keyword:
        w = "WHERE mac LIKE ? OR ip LIKE ? OR note LIKE ?"
        k = '%' + keyword + '%'
        p = [k, k, k]
    c = _conn()
    rows = c.execute(f"SELECT * FROM hosts {w} ORDER BY last_seen DESC", p).fetchall()
    cutoff = (datetime.now() - timedelta(hours=1)).strftime('%Y-%m-%d %H:%M:%S')
    out = []
    for r in rows:
        d = dict(r)
        online = c.execute(
            "SELECT 1 FROM logs WHERE host_ip=? AND ts>=? LIMIT 1",
            (d.get('ip'), cutoff)).fetchone()
        d['online'] = bool(online)
        out.append(d)
    c.close()
    return out


def set_host_note(mac, note):
    with _WRITE_LOCK:
        c = _conn()
        try:
            c.execute("UPDATE hosts SET note=? WHERE mac=?", (note, mac))
            c.commit()
        finally:
            c.close()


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


def set_device_name(device_ip, custom_name):
    with _WRITE_LOCK:
        c = _conn()
        try:
            c.execute("""INSERT INTO devices(device_ip, custom_name) VALUES(?,?)
                ON CONFLICT(device_ip) DO UPDATE SET custom_name=excluded.custom_name""",
                (device_ip, custom_name))
            c.commit()
        finally:
            c.close()


def set_device_enabled(device_ip, enabled):
    """启用(1)或禁用(0)某数据来源设备。返回 (ok, err)。"""
    with _WRITE_LOCK:
        c = _conn()
        try:
            cur = c.execute("""INSERT INTO devices(device_ip, enabled) VALUES(?,?)
                ON CONFLICT(device_ip) DO UPDATE SET enabled=excluded.enabled""",
                (device_ip, 1 if enabled else 0))
            c.commit()
        finally:
            c.close()
    return True, ''


def get_disabled_devices():
    """返回被禁用的设备 IP 集合。"""
    c = _conn()
    rows = c.execute("SELECT device_ip FROM devices WHERE enabled=0").fetchall()
    c.close()
    return {r['device_ip'] for r in rows}


# ---------- 排除 IP 管理 ----------
def get_excluded_ips():
    """返回排除 IP 集合（命中即丢弃，不入库、不调网站名查询）。"""
    c = _conn()
    rows = c.execute("SELECT ip FROM excluded_ips").fetchall()
    c.close()
    return {r['ip'] for r in rows}


def list_excluded_ips():
    """返回排除 IP 列表（含备注、添加时间）。"""
    c = _conn()
    rows = c.execute("SELECT ip, note, created_at FROM excluded_ips ORDER BY created_at DESC").fetchall()
    c.close()
    return [dict(r) for r in rows]


def add_excluded_ip(ip, note=''):
    """添加排除 IP。返回 (ok, msg)。"""
    ip = str(ip or '').strip()
    if not ip:
        return False, 'IP 不能为空'
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        return False, '无效的 IP 地址'
    with _WRITE_LOCK:
        c = _conn()
        try:
            c.execute("INSERT OR IGNORE INTO excluded_ips (ip, note, created_at) VALUES (?,?,datetime('now','localtime'))",
                      (ip, str(note or '').strip()))
            c.commit()
        finally:
            c.close()
    return True, 'ok'


def remove_excluded_ip(ip):
    """移除排除 IP。"""
    with _WRITE_LOCK:
        c = _conn()
        try:
            c.execute("DELETE FROM excluded_ips WHERE ip=?", (str(ip or '').strip(),))
            c.commit()
        finally:
            c.close()


# ---------- 终端 CSV 导入导出 / 删除 ----------
def export_hosts():
    """导出全部终端（CSV）。"""
    c = _conn()
    rows = c.execute("SELECT mac, ip, hostname, note, first_seen, last_seen FROM hosts ORDER BY last_seen DESC").fetchall()
    c.close()
    return [dict(r) for r in rows]


def normalize_mac(mac):
    """MAC 规范化：统一为分隔符 '-'、去掉两端空白、转大写（支持 ':' 分隔自动转 '-'）。"""
    if not mac:
        return ''
    m = str(mac).strip().replace(':', '-').replace('.', '-').replace(' ', '').upper()
    # 去掉多余分隔符（如 aa-bb-cc-dd-ee-ff 标准 6 组）
    parts = [x for x in m.split('-') if x]
    if len(parts) == 6 and all(len(p) in (1, 2) for p in parts):
        m = '-'.join(p.zfill(2) if len(p) == 1 else p for p in parts)
    return m


def import_host_rows(rows):
    """批量导入终端，以 MAC 为主键自动覆盖。rows: [{mac, ip, hostname, note, first_seen, last_seen}]。
    返回 (ok, imported, skipped, err)。"""
    if not rows:
        return False, 0, 0, '文件为空或没有有效数据'
    with _WRITE_LOCK:
        c = _conn()
        imported = skipped = 0
        try:
            for r in rows:
                mac = normalize_mac(r.get('mac'))
                if not mac:
                    skipped += 1
                    continue
                ip = (r.get('ip') or '').strip() or None
                hostname = (r.get('hostname') or '').strip() or ''
                note = (r.get('note') or '').strip() or ''
                first = (r.get('first_seen') or '').strip() or None
                last = (r.get('last_seen') or '').strip() or None
                c.execute("""INSERT INTO hosts(mac, ip, hostname, first_seen, last_seen, note)
                    VALUES (?,?,?,?,?,?)
                    ON CONFLICT(mac) DO UPDATE SET
                      ip=excluded.ip, hostname=excluded.hostname,
                      first_seen=excluded.first_seen, last_seen=excluded.last_seen,
                      note=excluded.note""",
                    (mac, ip, hostname, first, last, note))
                imported += 1
            c.commit()
            return True, imported, skipped, ''
        except Exception as e:
            c.rollback()
            return False, imported, skipped, '导入失败: ' + str(e)
        finally:
            c.close()


def delete_host(mac):
    """删除终端记录。返回 (ok, err)。删除后若 DHCP 日志再次出现，将自动重新添加。"""
    if not mac:
        return False, '缺少 MAC'
    with _WRITE_LOCK:
        c = _conn()
        try:
            cur = c.execute("DELETE FROM hosts WHERE mac=?", (mac,))
            c.commit()
            return (cur.rowcount > 0), '' if cur.rowcount else '终端不存在'
        finally:
            c.close()


# ---------- 系统设置 ----------
# settings 表建表语句只在进程内执行一次：入库路径每条日志都会读配置，
# 原实现每次读都执行 CREATE TABLE IF NOT EXISTS，高峰时形成不必要的开销。
_SETTINGS_READY = False


def get_setting(key, default=None):
    global _SETTINGS_READY
    c = _ro_conn()
    if not _SETTINGS_READY:
        c.execute("CREATE TABLE IF NOT EXISTS settings (k TEXT PRIMARY KEY, v TEXT)")
        c.commit()
        _SETTINGS_READY = True
    r = c.execute("SELECT v FROM settings WHERE k=?", (key,)).fetchone()
    return r[0] if r else default


def set_setting(key, value):
    with _WRITE_LOCK:
        c = _conn()
        try:
            c.execute("INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
                      (key, str(value)))
            c.commit()
        finally:
            c.close()


# ---------- 应用图标缓存 ----------
def init_icons():
    c = _conn()
    c.execute("""CREATE TABLE IF NOT EXISTS app_icons (
        app_name TEXT PRIMARY KEY,
        icon_path TEXT,
        fetched_at TEXT
    )""")
    c.commit()
    c.close()


def get_icon_path(app_name):
    c = _conn()
    r = c.execute("SELECT icon_path FROM app_icons WHERE app_name=?", (app_name,)).fetchone()
    c.close()
    return r[0] if r else None


def set_icon_path(app_name, path):
    c = _conn()
    c.execute("INSERT INTO app_icons(app_name, icon_path, fetched_at) VALUES(?,?,datetime('now','localtime'))"
              " ON CONFLICT(app_name) DO UPDATE SET icon_path=excluded.icon_path, fetched_at=excluded.fetched_at",
              (app_name, path))
    c.commit()
    c.close()


# ---------- 域名/IP ↔ 网站名 数据层（对接 site-name-service） ----------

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


def cache_put(domain, site_name, geo_tag, ttl_hours=24):
    """写入缓存表（域名IP 唯一），设置 ttl 小时后过期。"""
    expire = (datetime.now() + timedelta(hours=ttl_hours)).strftime('%Y-%m-%d %H:%M:%S')
    with _WRITE_LOCK:
        c = _conn()
        try:
            c.execute("INSERT INTO domain_cache(domain,site_name,geo_tag,expire_at) VALUES(?,?,?,?) "
                      "ON CONFLICT(domain) DO UPDATE SET site_name=excluded.site_name, "
                      "geo_tag=excluded.geo_tag, expire_at=excluded.expire_at",
                      (domain, site_name or '', geo_tag or '', expire))
            c.commit()
        finally:
            c.close()


def prune_cache():
    """清理过期缓存记录并回写表 A(domain_site)。每小时调用一次。
    回写规则：网站名非空 -> upsert 覆盖(保证最新唯一)；
              网站名为空 -> 表 A 无此域名则作为新记录保存，表 A 已有则直接丢弃(不覆盖旧值)。"""
    now = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    with _WRITE_LOCK:
        c = _conn()
        try:
            rows = c.execute("SELECT domain,site_name,geo_tag FROM domain_cache WHERE expire_at IS NULL OR expire_at<=?",
                             (now,)).fetchall()
            for r in rows:
                d, sn, gt = r['domain'], r['site_name'] or '', r['geo_tag'] or ''
                if sn:
                    c.execute("INSERT INTO domain_site(domain,site_name,geo_tag,updated_at) VALUES(?,?,?,?) "
                              "ON CONFLICT(domain) DO UPDATE SET site_name=excluded.site_name, "
                              "geo_tag=excluded.geo_tag, updated_at=excluded.updated_at",
                              (d, sn, gt, now))
                else:
                    exist = c.execute("SELECT 1 FROM domain_site WHERE domain=?", (d,)).fetchone()
                    if not exist:
                        c.execute("INSERT INTO domain_site(domain,site_name,geo_tag,updated_at) VALUES(?,?,?,?)",
                                  (d, '', '', now))
            if rows:
                c.execute("DELETE FROM domain_cache WHERE expire_at IS NULL OR expire_at<=?", (now,))
                c.commit()
        finally:
            c.close()
    return len(rows)


def clear_cache():
    """清空域名缓存表(domain_cache)。后台"清空缓存"按钮调用，返回清空条数。"""
    with _WRITE_LOCK:
        c = _conn()
        try:
            n = c.execute("DELETE FROM domain_cache").rowcount
            c.commit()
        finally:
            c.close()
    return n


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

