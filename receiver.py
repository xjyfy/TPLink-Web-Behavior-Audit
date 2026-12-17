# -*- coding: utf-8 -*-
"""接收进程：UDP 514 收包 → 解析信封 → 追加写磁盘 spool。绝不碰数据库。

与入库进程（ingestd.py）彻底解耦：写库再慢/再卡，收包永远不受影响；
本进程自身只做 recv + 正则 + 顺序写文件，几乎不可能卡死。
原始日志分流（capture_ctl.txt 控制）保留在本进程，分流的是过滤前的原始报文。
"""
import os
import socket
import threading
import time
from datetime import datetime

import config
import parser
import spool


def _decode(data):
    """路由器(TP-Link)多为 GBK，先试 GBK，失败再退 UTF-8。"""
    for enc in ('gbk', 'utf-8'):
        try:
            return data.decode(enc)
        except UnicodeDecodeError:
            continue
    return data.decode('utf-8', errors='replace')


# ============ 原始日志分流（可选，默认关闭；原 syslogd 功能随接收进程保留） ============
CAPTURE_CTL = os.path.join(config.DATA_DIR, 'capture_ctl.txt')
CAPTURE_DIR = os.path.join(config.DATA_DIR, 'capture')
_CAPTURE_FILE = {
    'web_usage': '上网行为.txt',
    'behavior_ctl': 'behavior_ctl.txt',
}
_capture = {'on': False, 'fhs': {}, 'end': 0.0}


def _capture_write(module, message):
    if not _capture['on']:
        return
    fname = _CAPTURE_FILE.get(module)
    if not fname:
        return
    try:
        fh = _capture['fhs'].get(module)
        if fh is None:
            os.makedirs(CAPTURE_DIR, exist_ok=True)
            fh = open(os.path.join(CAPTURE_DIR, fname), 'a', encoding='utf-8')
            _capture['fhs'][module] = fh
        fh.write(datetime.now().strftime('%Y-%m-%d %H:%M:%S') + ' ' + message.rstrip('\n') + '\n')
        fh.flush()
    except Exception as e:
        print("[capture] 写入失败:", e)


def _capture_close():
    for m, fh in list(_capture['fhs'].items()):
        try:
            fh.close()
        except Exception:
            pass
    _capture['fhs'].clear()


def _capture_watch():
    while True:
        try:
            ctl = os.path.exists(CAPTURE_CTL)
            if ctl and not _capture['on']:
                end = 0.0
                try:
                    with open(CAPTURE_CTL, encoding='utf-8') as f:
                        end = float((f.read() or '').strip() or 0)
                except Exception:
                    end = 0.0
                _capture['end'] = end
                _capture['on'] = True
                os.makedirs(CAPTURE_DIR, exist_ok=True)
                for m in _CAPTURE_FILE:
                    if m not in _capture['fhs']:
                        _capture['fhs'][m] = open(os.path.join(CAPTURE_DIR, _CAPTURE_FILE[m]),
                                                  'a', encoding='utf-8')
                print("[capture] 已开启原始日志分流")
            elif ctl and _capture['on'] and _capture['end'] and time.time() >= _capture['end']:
                _capture_close()
                _capture['on'] = False
                try:
                    os.remove(CAPTURE_CTL)
                except Exception:
                    pass
                print("[capture] 分流已到截止时间，文件已关闭")
            elif not ctl and _capture['on']:
                _capture_close()
                _capture['on'] = False
        except Exception as e:
            print("[capture] 监控异常:", e)
        time.sleep(1)


def run():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 * 1024 * 1024)
    sock.bind((config.SYSLOG_UDP_HOST, config.SYSLOG_UDP_PORT))
    try:
        rcv = sock.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF)
    except Exception:
        rcv = '?'
    print(f"[receiver] UDP 监听 {config.SYSLOG_UDP_HOST}:{config.SYSLOG_UDP_PORT} SO_RCVBUF={rcv}")
    w = spool.Writer()
    errors = 0
    while True:
        try:
            data, addr = sock.recvfrom(65535)
            text = _decode(data)
            pkt_ts, device, message = parser.parse_syslog_envelope(text)
            _capture_write(parser.detect_module(message), message)
            w.append({'t': time.time(),
                      'ts': parser.iso(pkt_ts) if pkt_ts else None,
                      'dev': device, 'ip': addr[0],
                      'msg': message, 'raw': text})
        except Exception as e:
            errors += 1
            if errors <= 20 or errors % 1000 == 0:
                print("[receiver] 处理异常:", e)


if __name__ == '__main__':
    threading.Thread(target=_capture_watch, daemon=True).start()
    run()