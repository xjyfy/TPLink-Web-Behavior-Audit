# -*- coding: utf-8 -*-
"""页面路由：登录/登出与各功能页。"""
import os

from flask import request, session, redirect, url_for, render_template

import config
import db
from webctx import app, login_required, system_required


# ---------- 页面 ----------
@app.route('/login', methods=['GET', 'POST'])
def login():
    err = None
    if request.method == 'POST':
        u = request.form.get('username', '')
        p = request.form.get('password', '')
        admin = db.get_admin_by_username(u)
        if admin and db.verify_pw(p, admin['pw_hash']):
            session['user'] = u
            session['role'] = admin['role'] or 'admin'
            return redirect(url_for('dashboard'))
        err = '账号或密码错误'
    return render_template('login.html', err=err)


@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('login'))


@app.route('/')
@login_required
def root():
    return redirect(url_for('dashboard'))


@app.route('/dashboard')
@login_required
def dashboard():
    return render_template('dashboard.html')


@app.route('/logs')
@login_required
def logs_page():
    return render_template('logs.html')


@app.route('/device-logs')
@login_required
def device_logs_page():
    return render_template('device_logs.html')


@app.route('/export')
@login_required
def export_page():
    size = 0
    for suffix in ('', '-wal', '-shm'):
        p = config.DB_PATH + suffix
        try:
            if os.path.exists(p):
                size += os.path.getsize(p)
        except OSError:
            pass
    return render_template('export.html', db_size=size)


@app.route('/hosts')
@login_required
def hosts_page():
    return render_template('hosts.html')


@app.route('/devices')
@login_required
def devices_page():
    return render_template('devices.html')


@app.route('/users')
@login_required
@system_required
def users_page():
    return render_template('users.html')


@app.route('/full/<chart_type>')
@login_required
def full_page(chart_type):
    titles = {
        'domains': '热门网站 - 完整列表',
        'apps': '热门应用 - 完整列表',
        'app_categories': '应用类别 - 完整列表',
        'protocol_top': '网络协议 - 完整列表',
        'hosts': '终端 IP - 完整列表',
        'entertainment_hosts': '娱乐应用 - 终端 IP 完整列表',
    }
    return render_template('full.html', chart_type=chart_type, title=titles.get(chart_type, '完整统计'))
