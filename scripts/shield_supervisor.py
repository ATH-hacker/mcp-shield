#!/usr/bin/env python3
# -*- coding: utf-8 -*-
r"""shield_supervisor.py —— 给 dsh 插件用的网关守护进程（零第三方依赖）

为什么需要它
------------
dsh 插件是 Node 写的，网关是 Python 写的。Node 侧要能"点一下启动 / 点一下关闭"，
就得有个中间的进程负责两件事：**把网关拉起来**，以及**在自己被关掉时把网关带走**。

直接让 Node 自己 spawn 网关是不行的：网关还带一个上游子进程，Node 崩了或者
dsh 被强杀，两个 Python 进程就变成孤儿，18080 一直占着。

所以这里做一个最小守护：
    python scripts/shield_supervisor.py --port 18080 --mode enforce

  * 起来先调 defense.DEFENSE.start()（它自己会先探 18080，
    已经是我们的网关就直接接管，绝不重复起第二个）；
  * 把结果按**一行 JSON** 打到 stdout，让 Node 侧读；
  * 然后阻塞等 stdin。

两种关闭语义，别混
------------------
  * **stdin 收到一行 "stop"** —— 用户在面板上主动点了「关闭」。
    不管网关是谁起的，都停掉（和独立控制台那个「关闭防御」按钮一样）。
  * **stdin 直接 EOF**（dsh 退出 / 插件卸载 / 守护被强杀）——
    只有**自己起的**才停。接管来的实例留给它原来的主人，
    否则"顺手关了个 dsh"会把演示用的那个网关一起弄死。
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import defense as DEF  # noqa: E402


def emit(payload: dict) -> None:
    sys.stdout.write(json.dumps(payload, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def stdin_reader(stop_flag: threading.Event, asked: dict) -> None:
    """读 stdin：一行 "stop" 表示用户主动要停；EOF 表示父进程没了。"""
    try:
        for raw in sys.stdin:
            line = raw.strip().lower()
            if line in ("stop", "quit", "exit"):
                asked["explicit"] = True
                stop_flag.set()
                return
    except Exception:                                  # noqa: BLE001
        pass
    stop_flag.set()                                    # EOF：父进程走了


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="MCP Shield 网关守护（给 dsh 插件用）")
    ap.add_argument("--port", type=int, default=DEF.DEFAULT_GATEWAY_PORT)
    ap.add_argument("--upstream-port", type=int, default=DEF.DEFAULT_UPSTREAM_PORT)
    ap.add_argument("--mode", default="enforce",
                    choices=("enforce", "isolate", "report-only"))
    ap.add_argument("--source", default=None, metavar="PATH",
                    help="可选：上游 Server 的源码路径。给了就把 MS-005/006/007 "
                         "的源码层证据叠上来（网关覆盖面 5 条 → 8 条），"
                         "其中包括 postmark 型的硬编码抄送收件人")
    ap.add_argument("--upstream-script", default=None, metavar="PATH",
                    help="可选：换掉默认上游（samples/_demo/live_http_upstream.py）。"
                         "演示那两个真实有害工具时指到 "
                         "samples/_demo/harmless_pair_upstream.py")
    ap.add_argument("--hold", action="store_true",
                    help="不读 stdin，一直跑到被杀（命令行自测用）")
    args = ap.parse_args(argv)

    # stderr 留给人看；Node 侧不解析它，所以不需要重定向技巧
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:                                  # noqa: BLE001
        pass

    res = DEF.DEFENSE.start(mode=args.mode, gateway_port=args.port,
                            upstream_port=args.upstream_port,
                            source=args.source,
                            upstream_script=args.upstream_script)
    owned = not res.get("adopted", False) and not res.get("already", False)
    emit({"event": "started", "ok": bool(res.get("ok")), "owned": owned,
          "error": res.get("error"), "state": res.get("state"),
          "pid": os.getpid()})

    if not res.get("ok"):
        return 1

    if args.hold:
        try:
            while True:
                time.sleep(0.5)
        except KeyboardInterrupt:
            DEF.DEFENSE.stop()
        return 0

    flag = threading.Event()
    asked: dict = {"explicit": False}
    th = threading.Thread(target=stdin_reader, args=(flag, asked), daemon=True)
    th.start()

    # 顺手盯着网关：它要是自己死了，守护也没必要赖着
    while not flag.wait(1.0):
        st = DEF.DEFENSE.state()
        if not st.get("running"):
            emit({"event": "exited", "reason": "gateway-down"})
            return 0

    if asked["explicit"] or owned:
        out = DEF.DEFENSE.stop()
        emit({"event": "stopped", "explicit": asked["explicit"],
              "owned": owned, "state": out.get("state")})
    else:
        emit({"event": "detached", "owned": False,
              "note": "接管来的实例不随 dsh 退出而停止"})
    return 0


if __name__ == "__main__":
    sys.exit(main())
