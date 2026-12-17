# -*- coding: utf-8 -*-
"""看门狗：托管三个子进程，各自独立拉起，输出统一记录到 data/service.log。

v3.3 架构：receiver.py（收包写 spool）/ ingestd.py（入库+维护）/ app.py（Web）。
任一子进程退出只重启它自己：入库卡死被守卫杀掉时，收包与 Web 不受影响，
spool 持久化保证不丢日志。配合 SYSTEM 计划任务 \\SyslogWatchdog 开机自启。
"""
import os
import subprocess
import sys
import time

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
LOG_DIR = os.path.join(BASE_DIR, "data")
LOG = os.path.join(LOG_DIR, "service.log")
EXE = sys.executable  # 用运行看门狗的同款 Python 启动子进程

# (脚本, 退出后重启等待秒数)
CHILDREN = [
    ("receiver.py", 1),
    ("ingestd.py", 5),
    ("app.py", 5),
]

os.makedirs(LOG_DIR, exist_ok=True)


def stamp():
    return time.strftime("%Y-%m-%d %H:%M:%S")


def logline(msg):
    with open(LOG, "a", encoding="utf-8") as f:
        f.write(f"[{stamp()}] {msg}\n")


def start_child(script, log):
    # 强制子进程 UTF-8 输出，避免 service.log 混排 GBK/UTF-8
    env = dict(os.environ)
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONUTF8"] = "1"
    return subprocess.Popen(
        [EXE, os.path.join(BASE_DIR, script)],
        stdout=log,
        stderr=subprocess.STDOUT,
        cwd=BASE_DIR,
        env=env,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )


def main():
    logline(f"watchdog 启动, python={EXE}, children={[c[0] for c in CHILDREN]}")
    state = {}
    for script, delay in CHILDREN:
        log = open(LOG, "a", encoding="utf-8")
        log.write(f"\n===== [{stamp()}] 启动 {script} =====\n")
        log.flush()
        try:
            p = start_child(script, log)
            state[script] = {"p": p, "log": log, "delay": delay, "restart_at": 0.0}
        except Exception as e:
            logline(f"启动 {script} 失败: {e}")
            state[script] = {"p": None, "log": log, "delay": delay,
                             "restart_at": time.time() + 10}
    while True:
        time.sleep(1)
        now = time.time()
        for script, st in state.items():
            p = st["p"]
            if p is None:
                if now >= st["restart_at"]:
                    try:
                        st["p"] = start_child(script, st["log"])
                        logline(f"{script} 已重新启动")
                    except Exception as e:
                        logline(f"启动 {script} 失败: {e}")
                        st["restart_at"] = now + 10
                continue
            code = p.poll()
            if code is not None:
                logline(f"{script} 已退出 (code={code})，{st['delay']} 秒后自动重启")
                st["p"] = None
                st["restart_at"] = now + st["delay"]


if __name__ == "__main__":
    main()