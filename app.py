# -*- coding: utf-8 -*-
"""网络日志分析 Web 入口（v3.3 架构：本进程只做 Web）。

收包在 receiver.py，入库/prune/backfill/checkpoint/域名解析在 ingestd.py，
三个子进程由 watchdog.py（SYSTEM 计划任务 \\SyslogWatchdog）托管、各自独立拉起。
路由按职责拆分在 routes_*.py，公共上下文在 webctx.py。
"""
import config
import db
from webctx import app

# 导入即注册路由（各模块 from webctx import app，无循环导入）
import routes_pages
import routes_stats
import routes_logs
import routes_admin
import routes_icons

if __name__ == '__main__':
    db.wait_maintenance_gate('web')
    db.init_db()
    print(f"[web] 后台地址 http://localhost:{config.WEB_PORT}")
    app.run(host=config.WEB_HOST, port=config.WEB_PORT, debug=False)
