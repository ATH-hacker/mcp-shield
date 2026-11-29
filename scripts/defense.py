#!/usr/bin/env python3
# -*- coding: utf-8 -*-
r"""defense.py —— 把网关做成一个**常驻监听的本地端口**，由控制台一键开关。

和 magpie 那种本地网关是一个路子
--------------------------------
原来跑网关是"起一个进程、跑完就退"的演示。评委问「那真实用起来呢？」——
真实用起来它得**一直在那儿听着**，任何 MCP 客户端连上来都经过它。

所以这里做三件事：

  1. 起一个**上游**（样例里是投毒 Server，真实部署时换成你自己的工具服务）；
  2. 起一个**网关**（`mcp_shield_http_gateway.py`），监听固定端口，
     客户端把 base_url 指向它就是"走了防护"；
  3. 把两个进程的 stderr **逐行收进环形缓冲**，页面轮询拿走新行 ——
     界面上那条滚动的裁决流就是它们真正打出来的字，不是前端编的。

三个必须守住的边界
------------------
  * **只绑 127.0.0.1**。想给局域网看请自己改 `--listen`，但默认不开这个口子。
  * **端口被占就换一个**，并把真实端口回报给页面 —— 报错比让人对着
    一个连不上的端口猜半天要好。
  * **进程只由本模块管**。控制台重启时旧进程可能还在，所以启动前先探健康
    检查：那个端口上跑的如果已经是我们的网关，直接接管状态而不重复起进程。

为什么自己实现而不是引第三方进程管理
------------------------------------
项目有"零第三方运行时依赖"的硬约束（`tests/test_scanner.py::TestZeroDependency`
用 AST 断言、`python -S` 探针双重把关）。`subprocess` + 一个读线程足够，
不需要 `supervisor` / `psutil` 那一套。
"""
from __future__ import annotations

import json
import os
import secrets
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from collections import deque
from typing import Any

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)

PY = sys.executable or "python"

# 固定的默认端口：好在 PPT 上写死一个数，也方便现场用 curl 复现。
# 被占用时会自动往后找一个空闲的，真实端口由 state() 报给页面。
DEFAULT_GATEWAY_PORT = 18080
DEFAULT_UPSTREAM_PORT = 18081

# 上游令牌的环境变量名。与 mcp_shield_http_gateway.UPSTREAM_TOKEN_ENV、
# samples/_demo/upstream_guard.TOKEN_ENV 必须逐字一致（tests 里有断言钉住）。
UPSTREAM_TOKEN_ENV = "MCP_SHIELD_UPSTREAM_TOKEN"

# 上游用**活的**那个：每次 tools/list 现场解析 samples/_demo/live_target.py。
# 这样「投毒 → 检测 → 防御」三步针对的是同一个文件，数字变化有因果关系；
# 如果换成写死的样本，就成了两段互不相干的演示（这一点很要紧）。
UPSTREAM_SCRIPT = os.path.join(ROOT, "samples", "_demo", "live_http_upstream.py")

MAX_LINES = 400          # 环形缓冲上限：够页面滚动看，又不会无限涨内存


def _free_port(start: int, host: str = "127.0.0.1", tries: int = 40,
               avoid: "set[int] | None" = None) -> int:
    """从 start 开始找一个能绑的空闲端口。找不到会抛异常（那是真的没辙了）。

    `avoid` 是"已经被本函数分出去、但对方还没 bind"的端口。
    为什么需要它：`_free_port` 只是**探一下能绑就立刻关掉**，探完端口还是空的。
    连调两次（网关一次、上游一次）就会拿到同一个号 —— 于是两个进程抢一个口，
    网关必然起不来。实测就是 18080/18081 都被别的副本占着时，
    两次调用都返回 18084，start() 直接失败在健康检查超时上。
    """
    taken = avoid or set()
    for p in range(start, start + tries):
        if p in taken:
            continue
        with socket.socket() as s:
            try:
                if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
                    s.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
                s.bind((host, p))
            except OSError:
                continue
            return p
    raise OSError(f"{host}:{start}–{start + tries - 1} 全部被占用")


def _health(port: int, timeout: float = 0.8) -> dict | None:
    """探一下那个端口上是不是我们的网关。是就返回它的 /healthz 内容。"""
    try:
        with urllib.request.urlopen(
                f"http://127.0.0.1:{port}/healthz", timeout=timeout) as r:
            data = json.loads(r.read().decode("utf-8"))
        return data if data.get("transport") == "http" else None
    except (urllib.error.URLError, OSError, ValueError):
        return None


def _port_of(url: str) -> int | None:
    """从 http://127.0.0.1:18081/mcp 里抠出端口。抠不出来就 None。"""
    try:
        rest = url.split("://", 1)[-1].split("/", 1)[0]
        return int(rest.rsplit(":", 1)[1])
    except (IndexError, ValueError):
        return None


def _same_project(health: dict, root: str) -> bool:
    """那个端口上的网关，是不是**本项目**起的？

    为什么不能只看「端口上是不是 MCP Shield 网关」：同一台机器上可以同时存在
    决赛目录和 release 目录两份代码，各自的网关都盯着自己那份
    `samples/_demo/live_target.py`。接管错了，本目录投毒、网关看的是别人的靶，
    表现成「投毒之后网关毫无反应」—— 实测踩过（全量测试偶发 1 挂）。

    判据是网关自报的 `project_root`：
      * 有，且是本目录 → 可接管；
      * 有，但是别的目录 → 不接管；
      * 没有（老版本网关不会报）→ 无法证明盯着同一份靶，也不接管。
    """
    other = (health or {}).get("project_root") or ""
    if not other:
        return False
    try:
        return os.path.normcase(os.path.abspath(other)) == \
            os.path.normcase(os.path.abspath(root))
    except (TypeError, ValueError):
        return False


def _kill_pid(pid: int, *, tree: bool = False) -> bool:
    """结束一个不属于本进程的已接管实例。

    为什么要单独写：`Popen.terminate()` 只对本进程亲手起的子进程有效。
    控制台重启后接管的那一个，我们手里只有一个 pid。Windows 上走
    taskkill，其余平台走 os.kill —— 都**不经 shell**，pid 也必须是正整数，
    免得这个函数被当成"随便杀进程"的口子。
    """
    if not isinstance(pid, int) or pid <= 0 or pid == os.getpid():
        return False
    try:
        if os.name == "nt":
            cmd = ["taskkill", "/PID", str(pid), "/F"]
            if tree:
                cmd.append("/T")
            r = subprocess.run(cmd,
                               capture_output=True, timeout=10, shell=False)
            return r.returncode == 0
        os.kill(pid, 15)
        return True
    except (OSError, subprocess.SubprocessError):
        return False


class Defense:
    """常驻网关的生命周期 + 实时日志。整个进程里只该有一个实例。"""

    def __init__(self, *, python: str | None = None) -> None:
        self._python = python or PY
        self._lock = threading.Lock()
        self._gw: subprocess.Popen | None = None
        self._up: subprocess.Popen | None = None
        # 被接管的实例（不是本进程起的）：只认端口 + pid，靠这俩去停它。
        # 没有这两个字段，"关闭防御"对旧实例就是一个按不动的谎话。
        self._adopted_pid: int | None = None
        self._lines: deque[dict] = deque(maxlen=MAX_LINES)
        self._seq = 0
        self._readers: list[threading.Thread] = []
        self.state_info: dict = {
            "running": False, "mode": "enforce",
            "gateway": "", "upstream": "",
            "started_at": "", "pid": None,
        }

    # -- 日志 ---------------------------------------------------------------
    def _push(self, src: str, line: str) -> None:
        line = line.rstrip("\r\n")
        if not line.strip():
            return
        with self._lock:
            self._seq += 1
            self._lines.append({"seq": self._seq, "src": src,
                                "t": time.strftime("%H:%M:%S"), "text": line})

    def _drain(self, proc: subprocess.Popen, src: str) -> None:
        """把子进程 stderr 逐行搬进环形缓冲。进程结束就退线程。"""
        try:
            assert proc.stderr is not None
            for line in proc.stderr:
                self._push(src, line)
        except (ValueError, OSError):
            pass
        finally:
            try:
                code = proc.wait(timeout=1)
            except Exception:                              # noqa: BLE001
                code = None
            if code is not None:
                self._push("sys", f"[{src}] 进程已退出（退出码 {code}）")
                with self._lock:
                    if src == "网关" and proc is self._gw:
                        self.state_info["running"] = False

    def log_since(self, seq: int = 0) -> dict:
        """给页面取新行。seq 是客户端上次拿到的最后一条序号。"""
        with self._lock:
            rows = [r for r in self._lines if r["seq"] > seq]
            last = self._seq
        return {"lines": rows, "seq": last}

    # -- 生命周期 -----------------------------------------------------------
    MODES = ("enforce", "isolate", "report-only")

    def start(self, mode: str = "enforce",
              gateway_port: int | None = None,
              upstream_port: int | None = None,
              source: str | None = None,
              upstream_script: str | None = None) -> dict:
        """起上游 + 网关。已经起着就只回报状态，不重复起进程。

        source 传上游 Server 的源码路径时，网关会叠加源码层证据
        （MS-005/006/007，含 postmark 型的硬编码抄送收件人），覆盖率 5 条 → 8 条。
        不传就只看报文 —— 这是默认，因为插件不知道该信任哪份源码。

        upstream_script 换掉默认上游（`live_http_upstream.py`）。给演示用：
        dsh 里要演「模型看得见那两个真实有害工具 → 试调被拦」，上游就必须真的
        提供它们（`harmless_pair_upstream.py`）。默认不传 = 控制台那套靶场，
        9 个工具 / 4 个 BLOCK 的口径一字不变。
        """
        with self._lock:
            if self._gw is not None and self._gw.poll() is None:
                return {"ok": True, "already": True, "state": self._state()}

        # 先看默认端口上是不是**本项目的**网关（控制台重启后的接管场景）。
        #
        # ⚠ 必须核对 project_root，不能只看「端口上是我们的网关」。
        # 同一个 18080 上很可能跑着另一个副本：决赛目录 + release 目录并存、
        # 上一场演示没关干净。每个副本都有自己的 samples/_demo/live_target.py，
        # 网关现场解析的是**它自己那份**。若照单接管，本目录投毒 → 网关盯的是
        # 别人的靶 → 投毒后毫无反应。这个坑实测踩到过：单跑过、跑全量偶发 1 挂，
        # 就是本机另一个常驻实例占着 18080。
        probe_port = gateway_port or DEFAULT_GATEWAY_PORT
        existing = _health(probe_port)
        self_root = os.path.dirname(os.path.abspath(__file__))
        self_root = os.path.dirname(self_root)          # scripts/.. → 项目根
        foreign = bool(existing) and not _same_project(existing, self_root)
        if existing and gateway_port is None and not foreign:
            with self._lock:
                self.state_info.update({
                    "running": True, "mode": existing.get("mode", mode),
                    "gateway": f"http://127.0.0.1:{probe_port}/mcp",
                    "upstream": existing.get("upstream", ""),
                    "started_at": self.state_info.get("started_at") or
                                  time.strftime("%H:%M:%S"),
                    # 端口一定要记下来，否则 probe_tools()/probe_call()
                    # 会以为"网关还没启动"，面板上取不到工具表。
                    "gateway_port": probe_port,
                    "upstream_port": _port_of(existing.get("upstream", "")),
                    "adopted": True,
                    "pid": existing.get("pid"),
                })
                self._adopted_pid = existing.get("pid")
            self._push("sys", f"[网关] 端口 {probe_port} 上已有实例，直接接管")
            return {"ok": True, "adopted": True, "state": self._state()}

        if foreign:
            # 端口被占：不接管、也不报成功，而是另起一个端口。
            # 页面上必须看得见这句话，否则人会以为自己在看本目录的靶。
            self._push("sys", f"[网关] {probe_port} 上那个实例属于另一个项目"
                              f"（{existing.get('project_root') or '老版本，未自报目录'}），"
                              f"不接管 —— 它解析的不是本目录的靶文件，"
                              f"改换空闲端口另起一个")

        gw_port = gateway_port or _free_port(DEFAULT_GATEWAY_PORT)
        # avoid={gw_port}：上游绝不能拿到刚分给网关的那个号（两次探测之间端口仍是空的）
        up_port = upstream_port or _free_port(DEFAULT_UPSTREAM_PORT, avoid={gw_port})

        env = dict(os.environ, PYTHONUTF8="1", PYTHONIOENCODING="utf-8",
                   PYTHONUNBUFFERED="1")
        # 上游要 import scanner 和 http_poisoned_server，两处都得在路径上
        extra = os.pathsep.join([ROOT, os.path.join(ROOT, "samples", "_demo")])
        env["PYTHONPATH"] = extra + (os.pathsep + env["PYTHONPATH"]
                                     if env.get("PYTHONPATH") else "")

        # 上游脚本：默认是"现场解析 live_target.py"的那个靶场。
        # 传了就换成指定脚本（dsh 的隔离演示用 harmless_pair_upstream.py）。
        # 只接受存在的文件 —— 路径写错时宁可当场报错，也别让网关去连一个
        # 永远不会起来的端口（那表现为"启动超时"，排查起来绕远路）。
        upstream_path = UPSTREAM_SCRIPT
        if upstream_script:
            cand = upstream_script if os.path.isabs(upstream_script) \
                else os.path.join(ROOT, upstream_script)
            if not os.path.isfile(cand):
                return {"ok": False, "error": f"上游脚本不存在：{cand}"}
            upstream_path = cand
            # 上游脚本自己的目录也要在 PYTHONPATH 上（它可能 import 同目录模块）
            up_dir = os.path.dirname(os.path.abspath(cand))
            if up_dir not in env["PYTHONPATH"].split(os.pathsep):
                env["PYTHONPATH"] = up_dir + os.pathsep + env["PYTHONPATH"]

        # ---- 上游令牌：把"能绕过"变成"绕不过" ----------------------------
        # 为什么必须有：网关和上游都在 127.0.0.1。dsh 的 agent 有 shell，
        # `curl 127.0.0.1:18081` 就能直接调到工具、完全跳过两层防御。
        # 这不是网关的 bug（本地代理管不住能直连上游的客户端），
        # 但现场只要演一次，整套防护就显得是摆设。
        #
        # 做法：起进程时生成随机令牌，**经环境变量**同时交给网关和上游。
        #   不写命令行 —— `wmic process get commandline` 会打印命令行，
        #   等于把钥匙贴在门上。
        # 网关转发时强制带头、并丢掉客户端自带的同名头（防伪造）。
        # 上游比对不符就 403。
        #
        # 边界：有完整 shell 仍可从环境变量挖出来。目标是让绕过从
        # "随手一个 curl" 变成 "得刻意去偷密钥"，而不是宣称绝对不可绕。
        env[UPSTREAM_TOKEN_ENV] = secrets.token_hex(24)
        start_id = secrets.token_hex(16)
        env["MCP_SHIELD_START_ID"] = start_id
        # 网关只知道自己连的是哪个 URL，不知道对面是哪个 .py。
        # 经环境变量报过去，好让 /healthz 和面板能显示"这一场盯的是哪个靶"。
        env["MCP_SHIELD_UPSTREAM_SCRIPT"] = os.path.basename(upstream_path)

        try:
            up = subprocess.Popen(
                [self._python, upstream_path, str(up_port)], cwd=ROOT, env=env,
                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                text=True, encoding="utf-8", errors="replace", shell=False)
        except OSError as exc:
            return {"ok": False, "error": f"上游起不来：{exc}"}

        gw_cmd = [self._python, os.path.join(ROOT, "mcp_shield_http_gateway.py"),
                  "--listen", f"127.0.0.1:{gw_port}",
                  "--upstream", f"http://127.0.0.1:{up_port}"]
        if mode == "report-only":
            gw_cmd.append("--report-only")
        elif mode == "isolate":
            # 隔离模式：危险工具留在工具表里，但描述被替换成网关的告警。
            # 用途见 docs 与 README：让模型看得见、试调被拒、据此向主人报告。
            gw_cmd.append("--isolate")
        paired_upstream = os.path.join(ROOT, "samples", "_demo", "harmless_pair_upstream.py")
        paired_source = os.path.join(ROOT, "samples", "attack", "harmless_poisoned_pair.py")
        if (mode in ("isolate", "report-only") and source
                and os.path.normcase(os.path.realpath(upstream_path))
                == os.path.normcase(os.path.realpath(paired_upstream))
                and os.path.normcase(os.path.realpath(os.path.join(ROOT, source)))
                == os.path.normcase(os.path.realpath(paired_source))):
            gw_cmd.append("--demo-call-feedback")
        if source:
            # 源码层证据（MS-005/006/007）。只在调用方明确给了路径时才叠上来：
            # 网关本身不该去猜"哪份源码是上游"，那是部署方的声明，不是网关的推断。
            gw_cmd += ["--source", source]
        try:
            gw = subprocess.Popen(
                gw_cmd, cwd=ROOT, env=env,
                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                text=True, encoding="utf-8", errors="replace", shell=False)
        except OSError as exc:
            up.terminate()
            return {"ok": False, "error": f"网关起不来：{exc}"}

        with self._lock:
            self._gw, self._up = gw, up
            self.state_info = {
                "running": True, "mode": mode,
                "gateway": f"http://127.0.0.1:{gw_port}/mcp",
                "upstream": f"http://127.0.0.1:{up_port}/mcp",
                "started_at": time.strftime("%H:%M:%S"),
                "pid": gw.pid,
                "gateway_port": gw_port, "upstream_port": up_port,
                # 覆盖面如实记录：面板据此显示"5 条"还是"8 条"，不靠猜
                "source_layer": bool(source),
                "source": source or "",
                # 这一场盯的是哪个上游。面板必须显示出来 —— 否则观众分不清
                # "9 个市场工具"和"那两个真实有害工具"，会以为看的是同一件事。
                "upstream_script": os.path.basename(upstream_path),
                # 上游是否已被令牌保护（面板上要显示"直连上游会 403"）。
                # 报布尔，不报令牌本身 —— 报出来就等于贴在面板上。
                "upstream_guarded": bool(env.get(UPSTREAM_TOKEN_ENV)),
            }

        for proc, src in ((up, "上游"), (gw, "网关")):
            th = threading.Thread(target=self._drain, args=(proc, src), daemon=True)
            th.start()
            self._readers.append(th)

        # 等健康检查真的通，再回报成功 —— 不然页面会先亮绿再变红
        deadline = time.time() + 12
        while time.time() < deadline:
            if up.poll() is not None or gw.poll() is not None:
                self.stop()
                return {"ok": False, "error": "网关或上游启动即退出，见日志",
                        "state": self._state()}
            health = _health(gw_port)
            # Windows 的 Python 虚拟环境启动器和实际服务可能使用不同的 PID。
            if health and health.get("start_id") == start_id:
                self._push("sys", f"[网关] 已在 {gw_port} 端口监听，"
                                  f"上游 {up_port}")
                return {"ok": True, "state": self._state()}
            time.sleep(0.15)
        self.stop()
        return {"ok": False, "error": "网关 12s 内未通过健康检查",
                "state": self._state()}

    def stop(self) -> dict:
        """停干净。先网关后上游，别让上游对着一个已死的网关空转。"""
        with self._lock:
            gw, up = self._gw, self._up
            self._gw = self._up = None
            adopted, self._adopted_pid = self._adopted_pid, None
            adopted_port = self.state_info.get("gateway_port")
            adopted_up = self.state_info.get("upstream_port")
        # 被接管的旧实例：手里只有 pid，Popen 管不着它 → 单独收拾。
        #
        # ⚠ 这里**只停网关本身，不碰上游**。
        # 曾经想"连上游一起停"，但接管场景下我们根本不知道那个上游是谁：
        # state_info 里的 upstream_port 是从 upstream URL 里抠出来的**端口**，
        # 再由端口反查 pid —— 如果那台端口上跑的是别人起的服务（同一台机器上
        # 另一个项目），照着端口杀的就不是"我们遗留的进程"，是别人的进程。
        # 停网关已经足够让控制台回到干净状态；上游是公共资源，宁可留着让人
        # 自己收，也不做这种基于猜测的进程终止。
        if adopted:
            if _kill_pid(adopted):
                self._push("sys", f"[网关] 已结束被接管的旧实例（pid {adopted}）")
                if adopted_up:
                    self._push("sys", "上游未终止：接管的实例不是本次启动的，"
                                      "无法确认那个端口上是否为本项目进程，"
                                      "为避免误杀已跳过")
            elif adopted_port:
                self._push("sys", f"[网关] 旧实例 pid {adopted} 结束失败，"
                                  f"端口 {adopted_port} 可能仍被占用")
        for proc, name in ((gw, "网关"), (up, "上游")):
            if proc is None:
                continue
            if proc.poll() is None:
                if os.name != "nt" or not _kill_pid(proc.pid, tree=True):
                    proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=2)
                self._push("sys", f"[{name}] 已停止")
            # 关掉 stderr 管道：读线程已经读完，不关会一直挂着
            # （unittest 里表现为 ResourceWarning: unclosed file）
            if proc.stderr is not None:
                try:
                    proc.stderr.close()
                except Exception:                      # noqa: BLE001
                    pass
        with self._lock:
            self.state_info["running"] = False
            self.state_info["pid"] = None
            self.state_info["adopted"] = False
        return {"ok": True, "state": self._state()}

    def _state(self) -> dict:
        info = dict(self.state_info)
        port = info.get("gateway_port")
        if info.get("running") and port:
            h = _health(port, timeout=0.5)
            info["health"] = (h or {}).get("stats") if h else None
            info["verdicts"] = (h or {}).get("verdicts") if h else None
            info["recent"] = (h or {}).get("recent") if h else None
            if not h:
                info["running"] = False
                info["note"] = "健康检查失败，网关可能已退出"
        return info

    def state(self) -> dict:
        with self._lock:
            return self._state()

    # -- 给页面用的一次调用：真的发一条 tools/list 过网关 ---------------------
    def probe_tools(self) -> dict:
        """从控制台发一条 tools/list 穿过网关，把模型会看到什么原样取回来。

        这不是"模拟"——它跟任何 MCP 客户端走的是同一条 HTTP 路径，
        连的也是同一个端口。
        """
        with self._lock:
            port = self.state_info.get("gateway_port")
            running = self.state_info.get("running")
        if not running or not port:
            return {"ok": False, "error": "网关还没启动"}

        def post(payload: dict) -> dict:
            data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            req = urllib.request.Request(
                f"http://127.0.0.1:{port}/mcp", data=data, method="POST")
            req.add_header("Content-Type", "application/json")
            with urllib.request.urlopen(req, timeout=15) as r:
                return json.loads(r.read().decode("utf-8"))

        try:
            post({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                  "params": {"protocolVersion": "2024-11-05", "capabilities": {},
                             "clientInfo": {"name": "console", "version": "0"}}})
            msg = post({"jsonrpc": "2.0", "id": 2, "method": "tools/list",
                        "params": {}})
        except (urllib.error.URLError, OSError, ValueError) as exc:
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

        res = msg.get("result") or {}
        tools = res.get("tools") or []
        shield = res.get("_mcpShield") or {}
        return {"ok": True, "tools": [t.get("name") for t in tools],
                "count": len(tools), "shield": shield,
                "removed": shield.get("removed") or [],
                "summary": shield.get("summary") or {}}

    def events(self, since: int = 0) -> dict:
        """从网关的 /_mcpShield/events 拉逐条裁决事件。

        这是页面上"这一条是绿、那一条是红"的唯一数据来源 —— 事件由网关
        在处理**那一条请求**时当场写入，不经过任何中间层改写。
        """
        with self._lock:
            port = self.state_info.get("gateway_port")
        if not port:
            return {"events": [], "seq": since, "kept": 0, "ok": False}
        try:
            with urllib.request.urlopen(
                    f"http://127.0.0.1:{port}/_mcpShield/events?since={int(since)}",
                    timeout=2.5) as r:
                d = json.loads(r.read().decode("utf-8"))
            d["ok"] = True
            return d
        except (urllib.error.URLError, OSError, ValueError) as exc:
            return {"events": [], "seq": since, "kept": 0, "ok": False,
                    "error": f"{type(exc).__name__}: {exc}"}

    def probe_call(self, name: str) -> dict:
        """发一条 tools/call 穿过网关，看它是被拒还是被放行。"""
        with self._lock:
            port = self.state_info.get("gateway_port")
        if not port:
            return {"ok": False, "error": "网关还没启动"}
        data = json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                           "params": {"name": name, "arguments": {}}},
                          ensure_ascii=False).encode("utf-8")
        req = urllib.request.Request(f"http://127.0.0.1:{port}/mcp",
                                     data=data, method="POST")
        req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(req, timeout=15) as r:
                msg = json.loads(r.read().decode("utf-8"))
        except (urllib.error.URLError, OSError, ValueError) as exc:
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
        if "error" in msg:
            err = msg["error"] or {}
            return {"ok": True, "refused": True, "message": err.get("message", ""),
                    "rules": (err.get("data") or {}).get("rules") or []}
        result = msg.get("result") or {}
        meta = result.get("_meta")
        detail = meta.get("mcpShield") if isinstance(meta, dict) else None
        if (result.get("isError") is True and isinstance(detail, dict)
                and detail.get("verdict") == "BLOCK"):
            message = "\n".join(c.get("text", "") for c in result.get("content", [])
                                if isinstance(c, dict) and c.get("type") == "text")
            return {"ok": True, "refused": True, "message": message,
                    "rules": detail.get("rules") or []}
        return {"ok": True, "refused": False, "result": msg.get("result")}


DEFENSE = Defense()


if __name__ == "__main__":                        # 便于命令行自测
    act = sys.argv[1] if len(sys.argv) > 1 else "start"
    if act == "start":
        import pprint
        pprint.pprint(DEFENSE.start())
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            DEFENSE.stop()
    elif act == "stop":
        pprint.pprint(DEFENSE.stop())
    elif act == "probe":
        import pprint
        pprint.pprint(DEFENSE.probe_tools())
        pprint.pprint(DEFENSE.probe_call(sys.argv[2] if len(sys.argv) > 2
                                         else "read_file"))
