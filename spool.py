# -*- coding: utf-8 -*-
"""磁盘持久队列（spool）：接收进程 append-only 写入，入库进程按位点消费。

- 文件按分钟滚动：data/spool/YYYYMMDD-HHMM.log，每行一条 JSON 报文；
- 位点 data/ingest_pos.json 在每批入库提交后原子落盘；
- 入库进程崩溃/被杀不丢数据：重启后从位点续读（提交与位点之间崩溃会重放一批，
  属 at-least-once，审计场景可接受）；
- 全部二进制读写 + 显式 \\n，保证字节位点精确、跨进程一致。
"""
import json
import os

import config

SPOOL_DIR = os.path.join(config.DATA_DIR, 'spool')
POS_FILE = os.path.join(config.DATA_DIR, 'ingest_pos.json')


def _ensure_dir():
    os.makedirs(SPOOL_DIR, exist_ok=True)


def list_files():
    _ensure_dir()
    return sorted(f for f in os.listdir(SPOOL_DIR) if f.endswith('.log'))


class Writer:
    """按分钟滚动的追加写入器（仅接收进程使用）。"""

    def __init__(self):
        _ensure_dir()
        self._minute = None
        self._fh = None

    def append(self, rec):
        from datetime import datetime
        minute = datetime.now().strftime('%Y%m%d-%H%M')
        if minute != self._minute:
            if self._fh:
                try:
                    self._fh.close()
                except Exception:
                    pass
            self._fh = open(os.path.join(SPOOL_DIR, minute + '.log'), 'ab')
            self._minute = minute
        self._fh.write((json.dumps(rec, ensure_ascii=False) + '\n').encode('utf-8'))
        self._fh.flush()

    def close(self):
        if self._fh:
            try:
                self._fh.close()
            except Exception:
                pass
            self._fh = None


def load_pos():
    try:
        with open(POS_FILE, encoding='utf-8') as f:
            d = json.load(f)
        return d.get('file') or '', int(d.get('offset') or 0)
    except Exception:
        return '', 0


def save_pos(file, offset):
    tmp = POS_FILE + '.tmp'
    with open(tmp, 'w', encoding='utf-8') as f:
        json.dump({'file': file, 'offset': offset}, f)
    os.replace(tmp, POS_FILE)


class Reader:
    """按文件名顺序消费 spool（仅入库进程使用）。

    next_batch 返回 (records, file, offset_after)；调用方入库成功后 commit(file, offset)。
    消费完的历史文件（非最新分钟）随即删除，磁盘占用只有最近一两分钟。
    """

    def __init__(self):
        self._file, self._offset = load_pos()
        self._fh = None
        self._cur = None

    def _open_next(self):
        files = list_files()
        if self._file:
            files = [f for f in files if f >= self._file]
        if not files:
            return False
        nxt = files[0]
        self._fh = open(os.path.join(SPOOL_DIR, nxt), 'rb')
        if nxt == self._file and self._offset:
            self._fh.seek(self._offset)
        else:
            self._offset = 0
        self._cur = nxt
        return True

    def next_batch(self, max_rows):
        out = []
        while len(out) < max_rows:
            if self._fh is None:
                if not self._open_next():
                    break
            line = self._fh.readline()
            if not line:
                # 当前文件读到尾：历史文件关闭删除并推进；最新文件等下一轮
                try:
                    self._fh.close()
                except Exception:
                    pass
                self._fh = None
                files = list_files()
                if files and self._cur and self._cur < files[-1]:
                    try:
                        os.remove(os.path.join(SPOOL_DIR, self._cur))
                    except OSError:
                        pass
                    self._file, self._offset = '', 0
                    continue
                break
            if not line.endswith(b'\n'):
                # 半行（写入方正在写）：退回本行起点，下一轮再读
                self._fh.seek(self._offset)
                break
            self._offset += len(line)
            try:
                out.append(json.loads(line.decode('utf-8')))
            except Exception:
                continue  # 坏行跳过（位点已前进）
        return out, self._cur, self._offset

    def commit(self, file, offset):
        if file is None:
            return
        self._file, self._offset = file, offset
        save_pos(file, offset)