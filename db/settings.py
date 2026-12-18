# -*- coding: utf-8 -*-
"""settings/图标/域名缓存（v3.4 自 admin 拆出）：高频读配置 + 解析缓存回写。"""
from datetime import datetime, timedelta

from .core import *
from .core import _ro_conn, _conn, _WRITE_LOCK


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
