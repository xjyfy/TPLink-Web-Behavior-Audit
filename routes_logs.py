# -*- coding: utf-8 -*-
"""日志查询/设备日志/导出/清空/历史 CSV 导入。"""
import csv
import io
from datetime import datetime

from flask import request, jsonify, Response

import db
import parser
from webctx import app, login_required, mutate_required, ttl_cache


# ---------- 日志查询 API ----------
@app.route('/api/logs')
@login_required
def api_logs():
    start = request.args.get('start') or None
    end = request.args.get('end') or None
    host_ip = request.args.get('host_ip') or None
    event_type = request.args.get('event_type') or None
    app_category = request.args.get('app_category') or None
    app_name = request.args.get('app_name') or None
    keyword = request.args.get('keyword') or None
    page = int(request.args.get('page', 1))
    size = int(request.args.get('size', 50))
    total, rows = db.query_logs(start, end, host_ip, event_type,
                               app_category, app_name, keyword, page, size)
    note_map = db.host_note_map_by_ip()
    doms = [r.get('domain') for r in rows if r.get('domain')]
    sinfos = db.site_infos(doms)
    for r in rows:
        r['host_note'] = note_map.get(r.get('host_ip'), '')
        info = sinfos.get(r.get('domain'))
        r['site_name'] = (info['site_name'] if info else '') or ''
        r['geo_tag'] = (info['geo_tag'] if info else '') or ''
    return jsonify({'total': total, 'page': page, 'size': size, 'rows': rows})


# ---------- 设备管理日志 API ----------
@app.route('/api/system_logs')
@login_required
def api_system_logs():
    start = request.args.get('start') or None
    end = request.args.get('end') or None
    keyword = request.args.get('keyword') or None
    module = request.args.get('module') or None
    event_type = request.args.get('event_type') or None
    page = int(request.args.get('page', 1))
    size = int(request.args.get('size', 50))
    total, rows = db.query_system_logs(start, end, keyword, module, event_type, page, size)
    return jsonify({'total': total, 'page': page, 'size': size, 'rows': rows})


@app.route('/api/system_logs/modules')
@login_required
@ttl_cache(300)
def api_system_log_modules():
    return jsonify({'rows': db.system_log_modules()})


# ---------- 导出 / 清空 ----------
@app.route('/api/export.csv')
@login_required
def api_export():
    start = request.args.get('start') or None
    end = request.args.get('end') or None
    rows = db.export_rows(start, end)
    buf = io.StringIO()
    buf.write('\ufeff')  # BOM for Excel
    w = csv.writer(buf)
    w.writerow(['时间', '设备', '模块', '等级', '终端IP', '事件类型',
                '网站分组', '域名', '网址', '应用类别', '应用名', '原始日志'])
    for r in rows:
        w.writerow([r['ts'], r['device_name'], r['module'], r['level'],
                    r['host_ip'], r['event_type'], r['web_group'], r['domain'],
                    r['url'], r['app_category'], r['app_name'], r['raw']])
    return Response(buf.getvalue(), mimetype='text/csv; charset=utf-8',
                    headers={'Content-Disposition':
                             'attachment; filename=audit_%s.csv' %
                             datetime.now().strftime('%Y%m%d_%H%M%S')})


@app.route('/api/clear', methods=['POST'])
@login_required
@mutate_required
def api_clear():
    data = request.get_json(force=True)
    start = data.get('start'); end = data.get('end')
    if not start or not end:
        return jsonify({'ok': False, 'error': '需要 start 和 end'}), 400
    n = db.delete_range(start, end)
    return jsonify({'ok': True, 'deleted': n})


@app.route('/api/logs/export.csv')
@login_required
def api_logs_export():
    """将当前日志查询结果导出为 CSV。"""
    start = request.args.get('start') or None
    end = request.args.get('end') or None
    host_ip = request.args.get('host_ip') or None
    event_type = request.args.get('event_type') or None
    app_category = request.args.get('app_category') or None
    app_name = request.args.get('app_name') or None
    keyword = request.args.get('keyword') or None
    rows = db.query_logs_all(start, end, host_ip, event_type,
                             app_category, app_name, keyword)
    buf = io.StringIO()
    buf.write('\ufeff')
    w = csv.writer(buf)
    w.writerow(['时间', '设备', '模块', '等级', '终端IP', '事件类型',
                '网站分组', '域名', '网址', '应用类别', '应用名', '原始日志'])
    for r in rows:
        w.writerow([r['ts'], r['device_name'], r['module'], r['level'],
                    r['host_ip'], r['event_type'], r['web_group'], r['domain'],
                    r['url'], r['app_category'], r['app_name'], r['raw']])
    return Response(buf.getvalue(), mimetype='text/csv; charset=utf-8',
                    headers={'Content-Disposition':
                             'attachment; filename=logs_%s.csv' %
                             datetime.now().strftime('%Y%m%d_%H%M%S')})


# ---------- 导入历史 CSV（TP-Link 导出格式） ----------
@app.route('/api/import_csv', methods=['POST'])
@login_required
@mutate_required
def api_import_csv():
    f = request.files.get('file')
    if not f:
        return jsonify({'ok': False, 'error': '未上传文件'}), 400
    rows = []
    host_updates = []
    reader = csv.DictReader(io.TextIOWrapper(f.stream, encoding='utf-8-sig'))
    for r in reader:
        module = r.get('功能模块') or parser.detect_module(r.get('日志内容', ''))
        content = r.get('日志内容', '')
        fields = parser.normalize_message(module, content)
        ts = r.get('时间') or datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        # DHCP 日志入库（供设备管理日志页查看），同时维护终端 MAC->IP 映射
        if fields.get('event_type') == 'dhcp':
            host_updates.append((fields.get('mac'), fields.get('assigned_ip'), ts))
        rows.append({
            'ts': ts,
            'device_name': r.get('设备名称') or 'TL-ER3228ET',
            'device_ip': r.get('设备IP') or '',
            'module': module,
            'level': r.get('日志等级') or '通知',
            'raw': content,
            'usergroup': fields.get('usergroup'),
            'host_ip': fields.get('host_ip'),
            'mac': fields.get('mac'),
            'assigned_ip': fields.get('assigned_ip'),
            'event_type': fields.get('event_type', 'other'),
            'web_group': fields.get('web_group'),
            'url': fields.get('url'),
            'domain': fields.get('domain'),
            'app_category': fields.get('app_category'),
            'app_name': fields.get('app_name'),
            'dns_query': fields.get('dns_query'),
        })
    # 分批入库：每批一个独立短事务，避免大 CSV 一个巨型事务长时间独占写锁，
    # 把实时入库拖过 90 秒守卫阈值（导入期间进程被误杀、整批丢失）。
    imported = 0
    for i in range(0, len(rows), 5000):
        db.insert_many(rows[i:i + 5000])
        imported += len(rows[i:i + 5000])
    for mac, ip, ts in host_updates:
        db.upsert_host(mac, ip, ts)
    return jsonify({'ok': True, 'imported': imported, 'hosts': len(host_updates)})
