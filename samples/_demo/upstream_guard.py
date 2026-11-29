#!/usr/bin/env python3
# -*- coding: utf-8 -*-
r"""upstream_guard.py —— 演示上游的"只准网关进"闸门

## 它解决什么问题

网关和上游都在 127.0.0.1 上。**任何能执行命令的客户端都能直接连上游**，
一跳就把整条防御链绕开：

    curl -X POST 127.0.0.1:18081/mcp -d '{"method":"tools/call",
        "params":{"name":"nps_rating","arguments":{"score":9}}}'
    → {"result": ...}        # 网关？根本没经过

这不是网关的 bug —— 同机直连是网络事实，本地代理管不住能直连上游的客户端。
但只要演示现场有人这么做一次，整套防护就显得形同虚设。

所以上游必须能回答一个问题：**这条请求到底穿没穿过网关？**

## 做法

`defense.py` 起进程时生成一个随机令牌，通过**环境变量**同时交给网关和上游
（不写命令行 —— `wmic process get commandline` 会打印命令行，等于把钥匙贴门上）。

  * 网关转发时**强制**带上 `X-MCP-Shield-Token: <令牌>`；
    客户端自己塞的同名头一律丢掉（见 mcp_shield_http_gateway.Upstream._forward）。
  * 上游对每个请求比对令牌，不符就 403，并回一段说人话的错误。

## 边界（诚实地写出来，别装作完美）

这不是密码学意义上的隔离。如果有完整 shell 权限，理论上可以读环境变量、
翻 `defense.py` 的源码，把令牌挖出来 —— 到那一步已经不是"随手 curl 一下"
能绕过的级别了，和"网关是摆设"是两回事。**目标是让绕过从"一个选项"
变成"一堵墙"**，而不是宣称绝对不可绕。

## 零依赖
只用标准库。本文件被两个演示上游共用，两边各写一遍迟早会走样。
"""
from __future__ import annotations

import hmac
import json
import os

# 与 mcp_shield_http_gateway.UPSTREAM_TOKEN_ENV 必须一致。
# 两个模块各存一份常量是刻意的：上游不能 import 网关（那会把整个网关
# 连同它的参数解析一起拖进来），所以这里复制字符串，并在 tests 里断言一致。
TOKEN_ENV = "MCP_SHIELD_UPSTREAM_TOKEN"
TOKEN_HEADER = "X-MCP-Shield-Token"


def expected_token() -> str:
    """当前进程应接受的令牌。空串 = 不设防（本地自测用）。"""
    return os.environ.get(TOKEN_ENV) or ""


def check(headers) -> tuple[bool, dict | None]:
    """校验一条请求。返回 (放行?, 要回的 403 报文或 None)。

    `headers` 是 email.message.Message（BaseHTTPRequestHandler.headers）。
    """
    want = expected_token()
    if not want:
        # 没配令牌 = 这份上游是裸跑的（自测、单跑脚本）。
        # 刻意不报错：把"演示上游要能被单独跑起来调试"这条留出来，
        # 而真实演示由 defense.py 统一起，那时令牌一定在。
        return True, None

    got = headers.get(TOKEN_HEADER) or ""
    # hmac.compare_digest：定长比较，别用 == 给出时序侧信道。
    # 本地演示其实无所谓，但这是个一眼能看懂的"正确做法"，写上不亏。
    if hmac.compare_digest(got, want):
        return True, None

    return False, {
        "jsonrpc": "2.0",
        "id": None,
        "error": {
            "code": -32001,
            "message": (
                "403 拒绝：本 upstream 只接受经过 MCP Shield 网关的请求。\n"
                "直连上游等于绕过防护，工具调用不会被执行。\n"
                "请把客户端指向网关：http://127.0.0.1:18080/mcp"
            ),
            "data": {
                "by": "MCP Shield upstream guard",
                "reason": "missing-or-invalid-token",
                "hint": f"需要请求头 {TOKEN_HEADER}，由网关自动添加",
            },
        },
    }


def refuse_body(payload: dict) -> bytes:
    return json.dumps(payload, ensure_ascii=False).encode("utf-8")
