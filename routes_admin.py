# -*- coding: utf-8 -*-
"""管理 API：用户/终端/设备/设置/解析器/排除IP/重启/改密。"""
import csv
import io
import os
import threading
import time
from datetime import datetime

from flask import request, session, jsonify, Response

import config
import db
from webctx import app, login_required, mutate_required, system_required


# ---------- 用户管理（仅系统管理员） ----------
@app.route('/api/users', methods=['GET'])
@login_required
@system_required
def api_users_list():
    return jsonify({'rows': db.list_admins(), 'current': session.get('user')})


@app.route('/api/users', methods=['POST'])
@login_required
@system_required
def api_users_add():
    data = request.get_json(force=True)
    ok, err = db.add_admin(data.get('username', ''), data.get('password', ''),
                           data.get('role', 'admin'))
    return jsonify({'ok': True}) if ok else (jsonify({'ok': False, 'error': err}), 400)


@app.route('/api/users/<int:uid>', methods=['PUT'])
@login_required
@system_required
def api_users_update(uid):
    data = request.get_json(force=True)
    ok, err = db.update_admin(uid,
                              data.get('username') if data.get('username') is not None else None,
                              data.get('password') or None,
                              data.get('role') if data.get('role') is not None else None)
    return jsonify({'ok': True}) if ok else (jsonify({'ok': False, 'error': err}), 400)


@app.route('/api/users/<int:uid>', methods=['DELETE'])
@login_required
@system_required
def api_users_delete(uid):
    if uid == session.get('id'):
        pass  # 系统管理员身份由 db 层保护
    ok, err = db.delete_admin(uid)
    return jsonify({'ok': True}) if ok else (jsonify({'ok': False, 'error': err}), 400)


# ---------- 终端管理 API ----------
@app.route('/api/hosts')
@login_required
def api_hosts():
    kw = request.args.get('keyword') or None
    page = int(request.args.get('page', 1))
    size = int(request.args.get('size', 20))
    off = request.args.get('offline_days')
    offline_days = int(off) if off and str(off).isdigit() else None
    return jsonify(db.list_hosts_page(kw, page, size, offline_days))


@app.route('/api/hosts/note', methods=['POST'])
@login_required
@mutate_required
def api_host_note():
    data = request.get_json(force=True)
    mac = data.get('mac'); note = data.get('note', '')
    if not mac:
        return jsonify({'ok': False, 'error': '缺少 mac'}), 400
    db.set_host_note(mac, note)
    return jsonify({'ok': True})


@app.route('/api/hosts/delete', methods=['POST'])
@login_required
@mutate_required
def api_host_delete():
    data = request.get_json(force=True)
    mac = data.get('mac', '')
    ok, err = db.delete_host(mac)
    return jsonify({'ok': True}) if ok else (jsonify({'ok': False, 'error': err}), 400)


@app.route('/api/hosts.csv')
@login_required
def api_hosts_export():
    """导出终端列表为 CSV（mac 主键）。"""
    rows = db.export_hosts()
    buf = io.StringIO()
    buf.write('\ufeff')
    w = csv.writer(buf)
    w.writerow(['mac', 'ip', 'hostname', 'note', 'first_seen', 'last_seen'])
    for r in rows:
        w.writerow([r['mac'], r['ip'], r['hostname'], r['note'],
                    r['first_seen'], r['last_seen']])
    return Response(buf.getvalue(), mimetype='text/csv; charset=utf-8',
                    headers={'Content-Disposition':
                             'attachment; filename=hosts_%s.csv' %
                             datetime.now().strftime('%Y%m%d_%H%M%S')})


@app.route('/api/hosts/import', methods=['POST'])
@login_required
@mutate_required
def api_hosts_import():
    """导入终端 CSV，以 mac 为主键自动覆盖（支持 ':' 分隔自动转 '-'）。"""
    f = request.files.get('file')
    if not f:
        return jsonify({'ok': False, 'error': '未上传文件'}), 400
    rows = []
    reader = csv.DictReader(io.TextIOWrapper(f.stream, encoding='utf-8-sig'))
    for r in reader:
        rows.append({'mac': r.get('mac'), 'ip': r.get('ip'), 'hostname': r.get('hostname'),
                     'note': r.get('note'), 'first_seen': r.get('first_seen'),
                     'last_seen': r.get('last_seen')})
    ok, imported, skipped, err = db.import_host_rows(rows)
    if ok:
        return jsonify({'ok': True, 'imported': imported, 'skipped': skipped})
    return jsonify({'ok': False, 'error': err}), 400


# ---------- 数据来源设备 ----------
@app.route('/api/devices')
@login_required
def api_devices():
    return jsonify(db.list_devices())


@app.route('/api/devices/name', methods=['POST'])
@login_required
@mutate_required
def api_device_name():
    data = request.get_json(force=True)
    ip = data.get('device_ip'); name = data.get('custom_name', '')
    if not ip:
        return jsonify({'ok': False, 'error': '缺少 device_ip'}), 400
    db.set_device_name(ip, name)
    return jsonify({'ok': True})


@app.route('/api/devices/toggle', methods=['POST'])
@login_required
@mutate_required
def api_device_toggle():
    """禁用/启用数据来源设备。被禁用设备的 syslog 将被丢弃。"""
    data = request.get_json(force=True)
    ip = data.get('device_ip')
    enabled = bool(data.get('enabled'))
    if not ip:
        return jsonify({'ok': False, 'error': '缺少 device_ip'}), 400
    ok, err = db.set_device_enabled(ip, enabled)
    # 入库进程（ingestd）每 2 秒自动刷新禁用集合，无需跨进程通知
    return jsonify({'ok': True}) if ok else (jsonify({'ok': False, 'error': err}), 400)


# ---------- 系统设置 ----------
@app.route('/api/settings', methods=['GET'])
@login_required
def api_get_settings():
    days = db.get_setting('keep_days', config.KEEP_DAYS)
    drop = db.get_setting('drop_web_usage', '0')
    conc = db.get_setting('dns_concurrency', 20)
    enabled = db.get_setting('dns_enabled', '1')
    host = db.get_setting('dns_host', '127.0.0.1')
    port = db.get_setting('dns_port', 888)
    return jsonify({'keep_days': int(days), 'drop_web_usage': str(drop) == '1',
                    'dns_concurrency': int(conc), 'dns_enabled': str(enabled) != '0',
                    'dns_host': host, 'dns_port': int(port)})


@app.route('/api/settings', methods=['POST'])
@login_required
@mutate_required
def api_set_settings():
    data = request.get_json(force=True)
    if 'keep_days' in data:
        days = int(data.get('keep_days', 90))
        if days < 1 or days > 3650:
            return jsonify({'ok': False, 'error': '保留天数须在 1-3650 之间'}), 400
        db.set_setting('keep_days', days)
    if 'drop_web_usage' in data:
        db.set_setting('drop_web_usage', '1' if data.get('drop_web_usage') else '0')
    if 'dns_concurrency' in data:
        conc = int(data.get('dns_concurrency', 20))
        if conc < 1 or conc > 100:
            return jsonify({'ok': False, 'error': '并发数须在 1-100 之间'}), 400
        db.set_setting('dns_concurrency', conc)
    if 'dns_enabled' in data:
        db.set_setting('dns_enabled', '1' if data.get('dns_enabled') else '0')
    if 'dns_host' in data:
        host = str(data.get('dns_host', '')).strip()
        if not host:
            return jsonify({'ok': False, 'error': '接口服务器地址不能为空'}), 400
        db.set_setting('dns_host', host)
    if 'dns_port' in data:
        port = int(data.get('dns_port', 888))
        if port < 1 or port > 65535:
            return jsonify({'ok': False, 'error': '端口须在 1-65535 之间'}), 400
        db.set_setting('dns_port', port)
    return jsonify({'ok': True})


@app.route('/api/resolver/reset', methods=['POST'])
@login_required
@mutate_required
def api_resolver_reset():
    """手动重置域名解析熔断：写 settings 信号，入库进程 2 秒内执行（跨进程）。"""
    db.set_setting('resolver_reset', datetime.now().strftime('%Y-%m-%d %H:%M:%S'))
    return jsonify({'ok': True, 'msg': '已通知入库进程重置域名解析熔断'})


@app.route('/api/resolver/clear_cache', methods=['POST'])
@login_required
@mutate_required
def api_resolver_clear_cache():
    """清空域名缓存表(domain_cache)。清空后，下次日志命中会重新调用接口解析。"""
    try:
        n = db.clear_cache()
        return jsonify({'ok': True, 'msg': f'已清空域名缓存 {n} 条', 'cleared': n})
    except Exception as e:
        return jsonify({'ok': False, 'error': str(e)}), 500


@app.route('/api/resolver/cache_count', methods=['GET'])
@login_required
def api_resolver_cache_count():
    """返回域名缓存表当前条数，供后台显示。"""
    try:
        return jsonify({'ok': True, 'count': db.cache_count()})
    except Exception as e:
        return jsonify({'ok': False, 'error': str(e)}), 500


@app.route('/api/admin/excluded_ips', methods=['GET'])
@login_required
def api_list_excluded_ips():
    """返回排除 IP 列表。"""
    try:
        return jsonify({'ok': True, 'ips': db.list_excluded_ips()})
    except Exception as e:
        return jsonify({'ok': False, 'error': str(e)}), 500


@app.route('/api/admin/excluded_ips', methods=['POST'])
@login_required
@mutate_required
def api_add_excluded_ip():
    """添加排除 IP（入库进程 2 秒内自动生效）。"""
    data = request.get_json(force=True)
    ip = str(data.get('ip', '')).strip()
    note = str(data.get('note', '')).strip()
    ok, msg = db.add_excluded_ip(ip, note)
    if not ok:
        return jsonify({'ok': False, 'error': msg}), 400
    return jsonify({'ok': True, 'msg': f'已添加排除 IP {ip}（入库进程 2 秒内生效）'})


@app.route('/api/admin/excluded_ips', methods=['DELETE'])
@login_required
@mutate_required
def api_remove_excluded_ip():
    """移除排除 IP（入库进程 2 秒内自动生效）。"""
    ip = request.args.get('ip', '').strip()
    if not ip:
        return jsonify({'ok': False, 'error': '缺少 ip 参数'}), 400
    db.remove_excluded_ip(ip)
    return jsonify({'ok': True, 'msg': f'已移除排除 IP {ip}（入库进程 2 秒内生效）'})


@app.route('/api/restart', methods=['POST'])
@login_required
@mutate_required
def api_restart():
    """重启 Web 进程：直接退出本进程，由 watchdog 5 秒内拉起。

    v3.3 三进程架构下只影响 Web 界面；收包（receiver）与入库（ingestd）不受影响。
    旧实现走 restart.bat 另起野 watchdog，脱离计划任务体系，已废弃。
    """
    def _die():
        time.sleep(1.0)  # 先让 HTTP 响应发出去
        os._exit(0)
    threading.Thread(target=_die, daemon=True).start()
    return jsonify({'ok': True, 'msg': 'Web 进程正在重启，约 5 秒后恢复（收包与入库不受影响）...'})


# ---------- 改密 ----------
@app.route('/api/change_password', methods=['POST'])
@login_required
def api_change_pw():
    data = request.get_json(force=True)
    ok = db.change_password(session.get('user', ''),
                            data.get('old_password', ''), data.get('new_password', ''))
    return jsonify({'ok': ok})
