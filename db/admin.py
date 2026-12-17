# -*- coding: utf-8 -*-
"""db.admin: 管理写：账号/主机/设备/排除IP/设置/图标/缓存写。"""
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


def set_host_note(mac, note):
    with _WRITE_LOCK:
        c = _conn()
        try:
            c.execute("UPDATE hosts SET note=? WHERE mac=?", (note, mac))
            c.commit()
        finally:
            c.close()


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
    # 登记 'import' 持锁者：大导入是合法长持锁，卡死守卫据此不误杀进程
    with _wlock('import'):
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
