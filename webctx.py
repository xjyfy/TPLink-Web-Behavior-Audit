# -*- coding: utf-8 -*-
"""Web 公共上下文：Flask app 对象、登录/角色装饰器、TTL 缓存与行附加 helper。
路由模块统一 from webctx import ...，避免循环导入；入口 app.py 负责注册。
"""
import os
import threading
import time
from functools import wraps

from flask import Flask, request, session, redirect, url_for, jsonify

import config
import db


START_TIME = time.time()


app = Flask(__name__)
app.config['APP_VERSION'] = config.APP_VERSION

# session 密钥
if os.path.exists(config.SECRET_KEY_FILE):
    app.secret_key = open(config.SECRET_KEY_FILE, 'rb').read()
else:
    app.secret_key = os.urandom(32)
    with open(config.SECRET_KEY_FILE, 'wb') as f:
        f.write(app.secret_key)


def login_required(fn):
    @wraps(fn)
    def wrapper(*a, **kw):
        if not session.get('user'):
            return redirect(url_for('login'))
        return fn(*a, **kw)
    return wrapper


def _current_role():
    return session.get('role') or 'system'


def role_required(*roles):
    """按角色拦截接口。mutate：管理员/系统管理员可写；audit 审计管理员只读。"""
    def deco(fn):
        @wraps(fn)
        def wrapper(*a, **kw):
            if not session.get('user'):
                return jsonify({'ok': False, 'error': '未登录'}), 401
            if _current_role() not in roles:
                return jsonify({'ok': False, 'error': '无权限执行此操作'}), 403
            return fn(*a, **kw)
        return wrapper
    return deco


# 可写操作要求"管理员/系统管理员"；用户管理仅系统管理员
def mutate_required(fn):
    return role_required('system', 'admin')(fn)


def system_required(fn):
    return role_required('system')(fn)


# ---------- 统计结果内存缓存（TTL） ----------
# 总览/报表的统计是对 logs 大表（数百万行）的聚合查询，逐次重查很慢。
# 统计结果本身是"近似实时"即可，用进程内 TTL 缓存（默认 10 秒）避免重复聚合。
_STAT_CACHE = {}
_STAT_CACHE_LOCK = threading.Lock()


def ttl_cache(seconds=10):
    """装饰器：以 函数名 + 请求参数 为 key，缓存视图返回的数据结果 seconds 秒。
    仅用于返回 JSON 数据的统计视图；key 含 request.args，可按时间范围/limit 区分。
    写入时顺手淘汰全部过期项：key 含精确到秒的时间参数，只写不清会无限增长。"""
    def deco(fn):
        @wraps(fn)
        def wrapper(*a, **kw):
            key = (fn.__name__, tuple(sorted(request.args.items(multi=True))))
            now = time.time()
            with _STAT_CACHE_LOCK:
                hit = _STAT_CACHE.get(key)
                if hit and now < hit[0]:
                    return hit[1]
            result = fn(*a, **kw)
            with _STAT_CACHE_LOCK:
                for k in [k for k, v in _STAT_CACHE.items() if now >= v[0]]:
                    _STAT_CACHE.pop(k, None)
                _STAT_CACHE[key] = (now + seconds, result)
            return result
        return wrapper
    return deco


def _range():
    return request.args.get('start') or None, request.args.get('end') or None


def _attach_host_notes(rows):
    """为终端 IP 排行行附加备注名（hosts 表按 IP 反查）与在线标记，供总览图表展示。"""
    if not rows:
        return rows
    nm = db.host_note_map_by_ip()
    online = db.online_host_ips(hours=1)
    for r in rows:
        r['note'] = nm.get(r.get('k'), '')
        r['online'] = 1 if r.get('k') in online else 0
    return rows


def _attach_site_names(rows, key='k'):
    """为域名排行/日志行附加网站名与境内外标记（查表A domain_site，供前端优先显示网站名+绿/黄点）。"""
    if not rows:
        return rows
    doms = [r.get(key) for r in rows if r.get(key)]
    infos = db.site_infos(doms)
    for r in rows:
        info = infos.get(r.get(key))
        r['site_name'] = (info['site_name'] if info else '') or ''
        r['geo_tag'] = (info['geo_tag'] if info else '') or ''
    return rows
