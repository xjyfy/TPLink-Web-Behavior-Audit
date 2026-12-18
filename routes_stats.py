# -*- coding: utf-8 -*-
"""统计 API：总览/趋势/排行/类别/应用明细。"""
import time

from flask import jsonify, request

import db
from webctx import (app, login_required, ttl_cache, START_TIME,
                    _range, _attach_host_notes, _attach_site_names)


# ---------- 统计 API ----------
@app.route('/api/summary')
@login_required
@ttl_cache(10)
def api_summary():
    return db.summary()


@app.route('/api/host_metrics')
@login_required
def api_host_metrics():
    import metrics
    return jsonify(metrics.host_metrics())


@app.route('/api/uptime')
@login_required
def api_uptime():
    up = int(time.time() - START_TIME)
    d, rem = divmod(up, 86400)
    h, rem = divmod(rem, 3600)
    m, s = divmod(rem, 60)
    return jsonify({'uptime_sec': up, 'days': d, 'hours': h, 'minutes': m, 'seconds': s})


@app.route('/api/categories')
@login_required
@ttl_cache(10)
def api_categories():
    """应用类别统计表全量，供日志查询类别多选下拉（新类别自动出现）。"""
    return jsonify({'rows': db.list_categories()})


@app.route('/api/stats/trend')
@login_required
@ttl_cache(10)
def api_trend():
    return db.trend(int(request.args.get('hours', 24)))


@app.route('/api/stats/online_trend')
@login_required
@ttl_cache(10)
def api_online_trend():
    return db.online_trend(int(request.args.get('hours', 24)))


@app.route('/api/stats/hosts')
@login_required
@ttl_cache(10)
def api_stat_hosts():
    s, e = _range()
    return _attach_host_notes(db.top_hosts(int(request.args.get('limit', 10)), s, e))


@app.route('/api/stats/entertainment_hosts')
@login_required
@ttl_cache(10)
def api_entertainment_hosts():
    s, e = _range()
    return _attach_host_notes(db.entertainment_hosts(int(request.args.get('limit', 10)), s, e))


@app.route('/api/stats/entertainment_host_apps')
@login_required
@ttl_cache(10)
def api_entertainment_host_apps():
    """指定终端在娱乐应用类别下的具体应用及次数（供完整列表页点击 IP 展开明细）。"""
    s, e = _range()
    host = request.args.get('host_ip', '')
    return jsonify({'rows': db.host_entertainment_apps(host, s, e)})


@app.route('/api/stats/host_top')
@login_required
def api_host_top():
    """指定终端使用最多的 10 个应用 + 10 个网站（供终端 IP 完整列表页点击 IP 展开）。"""
    s, e = _range()
    host = request.args.get('host_ip', '')
    if not host:
        return jsonify({'apps': [], 'domains': []})
    data = db.host_top_apps_domains(host, s, e)
    _attach_site_names(data.get('domains') or [])
    return jsonify(data)


@app.route('/api/stats/domains')
@login_required
@ttl_cache(10)
def api_domains():
    s, e = _range()
    rows = db.top_domains(int(request.args.get('limit', 10)), s, e)
    _attach_site_names(rows)
    return rows


@app.route('/api/stats/app_categories')
@login_required
@ttl_cache(10)
def api_app_cats():
    s, e = _range()
    return db.app_categories(s, e)


@app.route('/api/stats/apps')
@login_required
@ttl_cache(10)
def api_apps():
    s, e = _range()
    return db.top_apps(int(request.args.get('limit', 10)), s, e)


@app.route('/api/stats/protocol_top')
@login_required
@ttl_cache(10)
def api_protocol_top():
    s, e = _range()
    return db.protocol_top(s, e)


@app.route('/api/stats/all/<chart_type>')
@login_required
def api_stats_all(chart_type):
    s, e = _range()
    page = int(request.args.get('page', 1))
    size = int(request.args.get('size', 20))
    handlers = {
        'domains': lambda: db.top_domains(10000, s, e),
        'apps': lambda: db.top_apps(10000, s, e),
        'app_categories': lambda: db.app_categories_all(s, e),
        'protocol_top': lambda: db.protocol_top_all(s, e),
        'hosts': lambda: db.top_hosts(10000, s, e),
        'entertainment_hosts': lambda: db.entertainment_hosts_all(s, e),
    }
    if chart_type not in handlers:
        return jsonify({'error': 'unknown chart'}), 404
    all_rows = handlers[chart_type]()
    if chart_type in ('hosts', 'entertainment_hosts'):
        all_rows = _attach_host_notes(all_rows)
    if chart_type == 'domains':
        all_rows = _attach_site_names(all_rows)
    total = len(all_rows)
    paged = all_rows[(page-1)*size:page*size]
    return jsonify({'total': total, 'page': page, 'size': size, 'rows': paged})


@app.route('/api/stats/apps_in_category')
@login_required
def api_apps_in_category():
    """返回指定应用类别下的具体应用明细（供类别完整列表页点击展开）。
    每个应用附带该时间段内使用的终端设备数（devices）。"""
    s, e = _range()
    cat = request.args.get('category', '')
    if not cat:
        return jsonify({'rows': []})
    rows = db.apps_by_category(cat, s, e)
    dev = db.apps_by_category_devices(cat, s, e)
    for r in rows:
        r['devices'] = dev.get(r['k'], 0)
    return jsonify({'rows': rows})


@app.route('/api/stats/app_devices')
@login_required
def api_app_devices():
    """返回指定应用在时间段内使用的终端设备分页列表（供悬浮弹框展示）。"""
    s, e = _range()
    app = request.args.get('app', '')
    if not app:
        return jsonify({'total': 0, 'page': 1, 'size': 20, 'rows': []})
    page = int(request.args.get('page', 1))
    size = int(request.args.get('size', 20))
    return jsonify(db.app_devices(app, s, e, page, size))
