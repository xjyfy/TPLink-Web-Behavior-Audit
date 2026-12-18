# -*- coding: utf-8 -*-
"""入库进程：消费磁盘 spool → 过滤/解析 → 批量写库，并承担全部后台维护。

进程职责（v3.3 架构拆分）：
- receiver.py  收包写 spool（不碰库）
- ingestd.py   本进程：入库 + prune + backfill + checkpoint + 域名解析
- app.py       Web 只读查询 + 管理写（短事务）

写库卡死守卫只杀本进程：spool 位点之前的数据已持久化，watchdog 拉起后续读，
不再丢内存队列、不影响收包与 Web。
"""
import os
import threading
import time
from datetime import datetime

import config
import db
import parser
import spool
import domain_resolver

# 后台开关/过滤集合：由 watcher 线程每 2 秒从库里刷新（Web 端改设置后最迟 2 秒生效）
_drop_web_usage = False
_disabled_devices = set()
_excluded_ips = set()

_BATCH = 500
_BACKLOG = {'n': 0}

# 写库进度与卡死守卫（沿用 syslogd 时代的三态判定）
_WRITE_STATE = {'start': 0.0, 'rows': 0}
_WRITE_STALL_SECONDS = 90
_KNOWN_LONG_HOLDERS = ('prune', 'backfill', 'import')
_WRITE_STALL_HARD_SECONDS = 900
_GUARD_STATE = {'warned_for': 0.0}


def _dump_stall_stacks(tag):
    try:
        import sys
        import traceback
        names = {t.ident: t.getName() for t in threading.enumerate()}
        frames = sys._current_frames()
        lines = ['---- %s 线程栈（%d 个线程） ----' % (tag, len(frames))]
        for tid, frame in frames.items():
            lines.append('# thread %s (%s)' % (tid, names.get(tid, '?')))
            lines.extend(''.join(traceback.format_stack(frame)).rstrip().split('\n'))
        lines.append('---- 线程栈结束 ----')
        with open(os.path.join(config.DATA_DIR, 'stall.log'), 'a', encoding='utf-8') as f:
            f.write('\n'.join(lines) + '\n')
    except Exception:
        pass


def _write_guard():
    """单次写库超阈值判定卡死，留痕后退出本进程（只杀入库，不杀收包/Web）。"""
    while True:
        time.sleep(5)
        st = _WRITE_STATE['start']
        if not st:
            _GUARD_STATE['warned_for'] = 0.0
            continue
        elapsed = time.time() - st
        if elapsed <= _WRITE_STALL_SECONDS:
            continue
        try:
            who, held = db.write_lock_holder()
        except Exception:
            who, held = '', 0.0
        if who in _KNOWN_LONG_HOLDERS and elapsed < _WRITE_STALL_HARD_SECONDS:
            if not _GUARD_STATE['warned_for']:
                _GUARD_STATE['warned_for'] = st
                msg = ('[ingest] 写库等待 %.0f 秒：%s 正持写锁 %.0f 秒，属已知清理/回填/导入，继续等待'
                       % (elapsed, who, held))
                try:
                    print(msg, flush=True)
                    with open(os.path.join(config.DATA_DIR, 'stall.log'), 'a', encoding='utf-8') as f:
                        f.write('%s %s\n' % (datetime.now().strftime('%Y-%m-%d %H:%M:%S'), msg))
                except Exception:
                    pass
            continue
        msg = ('[ingest] 写库卡死 %.0f 秒（本批 %d 条，持锁者=%s 已持 %.0f 秒），主动退出等待 watchdog 重启'
               % (elapsed, _WRITE_STATE['rows'], who or 'self', held))
        try:
            print(msg, flush=True)
        except Exception:
            pass
        try:
            wal = os.path.join(config.DATA_DIR, 'syslog.db-wal')
            extra = 'backlog=%d wal=%s' % (_BACKLOG['n'],
                                          (os.path.getsize(wal) if os.path.exists(wal) else 'NA'))
        except Exception:
            extra = ''
        try:
            with open(os.path.join(config.DATA_DIR, 'stall.log'), 'a', encoding='utf-8') as f:
                f.write('%s %s %s\n' % (datetime.now().strftime('%Y-%m-%d %H:%M:%S'), msg, extra))
        except Exception:
            pass
        _dump_stall_stacks(msg)
        os._exit(3)


def _settings_watch():
    global _drop_web_usage
    last_reset = ''
    while True:
        try:
            _drop_web_usage = str(db.get_setting('drop_web_usage', '0')) == '1'
            # Web 端"重置熔断"通过 settings 信号跨进程传达
            r = str(db.get_setting('resolver_reset', '') or '')
            if r and r != last_reset:
                last_reset = r
                domain_resolver.reset()
        except Exception as e:
            print("[settings] 读取异常:", e)
        time.sleep(2)


def _disabled_watch():
    global _disabled_devices
    while True:
        try:
            _disabled_devices = db.get_disabled_devices()
        except Exception as e:
            print("[ingest] 读取禁用设备失败:", e)
        time.sleep(2)


def _excluded_watch():
    global _excluded_ips
    while True:
        try:
            _excluded_ips = db.get_excluded_ips()
        except Exception as e:
            print("[ingest] 读取排除 IP 失败:", e)
        time.sleep(2)


def _handle(r):
    """spool 报文 → 待入库 rec；被过滤返回 None。"""
    message = r.get('msg') or ''
    device_ip = r.get('ip') or ''
    module = parser.detect_module(message)
    if device_ip in _disabled_devices:
        return None
    if _drop_web_usage and module == 'web_usage':
        return None
    fields = parser.normalize_message(module, message)
    if fields.get('host_ip') in _excluded_ips or device_ip in _excluded_ips:
        return None
    ts_s = r.get('ts') or datetime.fromtimestamp(r.get('t') or time.time()).strftime('%Y-%m-%d %H:%M:%S')
    if fields.get('event_type') == 'dhcp':
        db.upsert_host(fields.get('mac'), fields.get('assigned_ip'), ts_s)
    rec = {
        'ts': ts_s,
        'device_name': r.get('dev') or 'TL-ER3228ET',
        'device_ip': device_ip,
        'module': module,
        'level': '通知',
        'raw': r.get('raw') or message,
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
    }
    for _d in (rec.get('domain'), rec.get('dns_query')):
        d = domain_resolver.extract_domain(_d)
        if d:
            domain_resolver.submit(d)
    return rec


def is_busy():
    """spool 是否还有积压（供回填让路判断）。"""
    return _BACKLOG['n'] > 0


def _worker():
    reader = spool.Reader()
    while True:
        raws, f, off = reader.next_batch(_BATCH)
        _BACKLOG['n'] = len(raws)
        if not raws:
            time.sleep(0.2)
            continue
        pending = []
        for r in raws:
            try:
                rec = _handle(r)
                if rec is not None:
                    pending.append(rec)
            except Exception as e:
                print("[ingest] 单条解析异常（跳过该条）:", e)
        if pending:
            while True:
                try:
                    _WRITE_STATE['start'] = time.time()
                    _WRITE_STATE['rows'] = len(pending)
                    db.insert_many(pending)
                    break
                except Exception as e:
                    print("[ingest] 写库失败，%d 条保留待重试:" % len(pending), e)
                    time.sleep(0.5)
                finally:
                    _WRITE_STATE['start'] = 0.0
        # 入库成功才推进位点：崩溃重放至多一批（at-least-once）
        reader.commit(f, off)


def _prune_loop():
    time.sleep(60)
    while True:
        try:
            days = int(db.get_setting('keep_days', config.KEEP_DAYS))
            db.prune(days)
        except Exception as e:
            print('[prune]', e)
        time.sleep(3600)


def _backfill_chain():
    """启动回填：先补常规 hourly/min10 缺口，再一次性回填 hourly_host 新表（v3.3-C）。"""
    db.backfill_hourly(should_pause=is_busy)
    db.backfill_hourly_host(should_pause=is_busy)


if __name__ == '__main__':
    db.wait_maintenance_gate('ingest')
    db.init_db()
    db.start_checkpoint_thread()
    try:
        n = db.migrate_sys_logs_if_needed()
        if n:
            print(f"[migrate] 已把 {n} 条设备系统日志迁入 sys_logs")
    except Exception as e:
        print('[migrate] 迁移失败（服务继续启动，下次启动会重试）:', e)
    threading.Thread(target=_backfill_chain, daemon=True).start()
    threading.Thread(target=_settings_watch, daemon=True).start()
    threading.Thread(target=_disabled_watch, daemon=True).start()
    threading.Thread(target=_excluded_watch, daemon=True).start()
    threading.Thread(target=_write_guard, daemon=True).start()
    threading.Thread(target=_prune_loop, daemon=True).start()
    domain_resolver.start()
    print("[ingest] 入库进程启动，消费 spool:", spool.SPOOL_DIR)
    _worker()