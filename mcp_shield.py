#!/usr/bin/env python3
r"""
mcp_shield.py —— MCP Shield 统一入口。

把四件事收敛到一条命令，避免使用者记四个脚本名：

  scan     静态扫描（Python 用 AST，TS/JS 用文本层状态机）
  probe    运行层取证：真的把 Server 跑起来，抓 tools/list 报文并逐码点解剖
  gateway  可选形态：站在 tools/list 这一跳的 stdio 网关，把不可信工具挡在外面
  config   打印内建规则清单（8 条告警码 + 映射关系）

设计取舍：默认**不合并** scan 与 probe 的结果。两条证据链各自独立输出，
交叉验证才有意义；把运行层结论直接并进静态告警会污染"独立证据"这一定位
（详见 README「创新点 ③」）。

**策略裁决**：scan 会把告警按工具聚合成 BLOCK / WARN / PASS 三级并写进
JSON 的 `policy` 段、SARIF 的 `properties.mcpShieldVerdict`。

**关于「在不在 Agent 的调用路径上」**——这句必须说准，否则容易被读成夸大：
  * 默认形态（scan / probe / 可视化控制台）**不在 Agent 的调用路径上**。
    它们产出的是**可审计的处置建议**，不改变任何一次真实调用的结果。
  * 可选的 `gateway` 形态**在调用路径上**：它夹在 MCP Client 与 Server 之间，
    在 `tools/list` 这一跳把判为 BLOCK 的工具**从响应里移除**，这些工具因此
    不会进入模型的上下文。边界同样要说清：只覆盖 stdio 传输，且只覆盖能在
    报文体上判定的 MS-001/002/003/004/008 五条规则；MS-005/006/007 需要看
    工具实现体，那是 scan 的地盘。详见 mcp_shield_gateway.py 的模块文档。

用法示例：
  python mcp_shield.py scan samples/attack/venomous_server.py
  python mcp_shield.py scan . --json reports/scan.json --sarif reports/scan.sarif
  python mcp_shield.py scan . --block-on ERROR,MS-003 --warn-on WARNING
  python mcp_shield.py probe samples/attack/venomous_server.py
  python mcp_shield.py gateway -- python samples/attack/venomous_server.py
  python mcp_shield.py gateway --source samples/attack/venomous_server.py \\
      -- python samples/attack/venomous_server.py
  python mcp_shield.py config
"""
from __future__ import annotations

import argparse
import json
import sys

from version import __version__


def _selector(raw: str | None, default: tuple[str, ...]) -> tuple[str, ...]:
    r"""把 --block-on / --warn-on 的逗号列表解析成元组；给空就用默认值。

    元素既可以是严重度（ERROR / WARNING），也可以是规则号（MS-003）。
    """
    if not raw:
        return default
    parts = tuple(p.strip() for p in raw.split(",") if p.strip())
    return parts or default


def _cmd_scan(args) -> int:
    """静态扫描：按扩展名分派到 Python 或 TS/JS 扫描器，汇总后统一输出。"""
    import scanner
    import tsjs_scanner

    from scanner import (Finding, RULES, iter_targets, policy_summary,
                         policy_verdicts, render_console, render_sarif)

    targets = iter_targets(args.target)
    if args.lang == "python":
        targets = [t for t in targets if t.endswith(".py")]
    elif args.lang in ("ts", "js"):
        targets = [t for t in targets if tsjs_scanner.is_tsjs(t)]
    if not targets:
        print(f"[!] 目标下没有可扫描的文件: {args.target}", file=sys.stderr)
        return 2

    findings: list[Finding] = []
    tools: list[dict] = []
    errors: list[str] = []
    for t in targets:
        if tsjs_scanner.is_tsjs(t):
            f, tl = tsjs_scanner.scan_tsjs_file(t, errors)
        else:
            f, tl = scanner.scan_file(t, errors)
        findings.extend(f)
        tools.extend(tl)

    block_on = _selector(args.block_on, scanner.DEFAULT_BLOCK_ON)
    warn_on = _selector(args.warn_on, scanner.DEFAULT_WARN_ON)
    verdicts = policy_verdicts(tools, findings, block_on=block_on, warn_on=warn_on)

    if not args.quiet:
        render_console(findings, tools, len(targets), failed=len(errors), verdicts=verdicts)
        by_engine = {"python-ast": 0, "tsjs-text": 0}
        for t in targets:
            by_engine["tsjs-text" if tsjs_scanner.is_tsjs(t) else "python-ast"] += 1
        print(f" 扫描引擎分布: " + "  ".join(f"{k}×{v} 文件" for k, v in by_engine.items() if v))
        if errors:
            print("\n 以下文件未能解析，其内容未被检查：")
            for e in errors:
                print(f"   ! {e}")

    if args.json:
        payload = {
            "scanner": "MCP-Shield",
            "version": __version__,
            "target": args.target,
            "files_scanned": len(targets),
            "tools_discovered": tools,
            "summary": {
                "total": len(findings),
                "by_rule": {r: sum(1 for f in findings if f.rule_id == r)
                            for r in sorted({f.rule_id for f in findings})},
                "by_severity": {s: sum(1 for f in findings if f.severity == s)
                                for s in ("ERROR", "WARNING")},
            },
            # 策略层：静态分析给出的处置建议，不是运行时拦截（见 README「策略裁决」）
            "policy": {
                "block_on": list(block_on),
                "warn_on": list(warn_on),
                "summary": policy_summary(verdicts),
                "verdicts": verdicts,
            },
            "findings": [f.__dict__ for f in findings],
        }
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, ensure_ascii=False, indent=2)
        if not args.quiet:
            print(f"[+] JSON 报告已写入: {args.json}")

    if args.sarif:
        with open(args.sarif, "w", encoding="utf-8") as fh:
            json.dump(render_sarif(findings, args.target, verdicts=verdicts),
                      fh, ensure_ascii=False, indent=2)
        if not args.quiet:
            print(f"[+] SARIF 报告已写入: {args.sarif}")

    # 退出码契约：0 = 干净；1 = 有 ERROR 级告警；2 = 有文件没扫成（不能当成干净）
    if errors:
        return 2
    return 1 if any(f.severity == "ERROR" for f in findings) else 0


def _cmd_probe(args) -> int:
    """运行层取证：拉起 Server 进程，抓 tools/list 并逐码点解剖。"""
    import probe_client

    argv = [args.server] + (args.server_arg or [])
    return probe_client.run_forensics(argv, args.out) if args.out else _probe_stdout(argv)


def _probe_stdout(argv: list[str]) -> int:
    """不带 --out 时不写文件，直接把取证摘要打到屏幕。"""
    import probe_client

    snap = probe_client.capture_tools(argv)
    if not snap.get("ok"):
        print(f"[!] 取证失败: {snap.get('error')}", file=sys.stderr)
        return 2
    info = snap.get("server_info") or {}
    tools = snap.get("tools") or []
    # 注意: capture_tools 里的 poisoned_tools 是「数量」，不是列表；
    # 逐工具的码点明细在 tools[].codepoints 里。
    flagged = [t for t in tools if (t.get("codepoints") or {}).get("total_suspicious")]
    print("=" * 78)
    print(" MCP Shield · 运行层取证（不看源码，只看线上 JSON-RPC 报文）")
    print("=" * 78)
    print(f" serverInfo : {info}")
    print(f" 协议版本   : {snap.get('protocol_version')}")
    print(f" 工具总数   : {len(tools)}")
    print(f" 携带不可见字符的工具: {len(flagged)}")
    for t in flagged:
        cp = t.get("codepoints") or {}
        kinds = ", ".join(f"{k}×{v}" for k, v in (cp.get("by_kind") or {}).items())
        distinct = ", ".join(cp.get("distinct_codepoints") or [])
        print(f"   - {t.get('name')}  {cp.get('total_suspicious')} 处  {kinds}  [{distinct}]")
    print("=" * 78)
    return 0


def _cmd_http(args) -> int:
    """HTTP/SSE 网关形态：远程 MCP Server 的在线裁决。

    与 stdio 网关共用同一个判定内核（`mcp_shield_gateway.evaluate_tools`），
    所以两个传输层的结论必然一致 —— 这条特性由回归用例钉死。
    """
    import mcp_shield_http_gateway

    argv: list[str] = []
    if args.report_only:
        argv.append("--report-only")
    if args.block_on:
        argv += ["--block-on", args.block_on]
    if args.warn_on:
        argv += ["--warn-on", args.warn_on]
    if args.source:
        argv += ["--source", args.source]
    if args.quiet:
        argv.append("--quiet")
    argv += ["--listen", args.listen, "--upstream", args.upstream]
    return mcp_shield_http_gateway.main(argv)


def _cmd_config(args) -> int:
    """打印内建规则表，方便现场说明「我们到底检查什么」。"""
    import scanner
    from scanner import RULES

    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump({"rules": RULES,
                       "policy": {"block_on": list(scanner.DEFAULT_BLOCK_ON),
                                  "warn_on": list(scanner.DEFAULT_WARN_ON)}},
                      fh, ensure_ascii=False, indent=2)
        print(f"[+] 规则清单已写入: {args.json}")
        return 0
    print(f"MCP Shield {__version__} · 内建规则 {len(RULES)} 条")
    print("-" * 78)
    for rid, meta in RULES.items():
        print(f" {rid}  {meta['severity']:<7} {meta['name']}")
        print(f"        attack={meta['attack']}  owasp={meta['owasp_llm']}")
    print("-" * 78)
    print(f" 策略默认：命中 {', '.join(scanner.DEFAULT_BLOCK_ON)} → BLOCK；"
          f"仅命中 {', '.join(scanner.DEFAULT_WARN_ON)} → WARN；无命中 → PASS。")
    print(" 默认形态（scan / probe / 控制台）不在 Agent 的调用路径上，产出的是可审计的处置建议。")
    print(" 可选形态 gateway 在调用路径上：它在 tools/list 这一跳把 BLOCK 的工具从响应里移除。")
    print(" 策略裁决的 BLOCK/WARN 阈值可用 scan --block-on / --warn-on 覆盖。")
    print(" 规则语义与 rules/mcp-python.yaml、rules/mcp-typescript.yaml 一一对应。")
    return 0


def _cmd_gateway(args) -> int:
    """可选的 stdio 网关形态：在 tools/list 这一跳做在线裁决。

    这个子命令只是把参数原样交给 ``mcp_shield_gateway.main()`` —— 网关自己
    负责协议转发、裁决与外层退出码，这里不做任何二次包装，避免两套退出码
    语义打架。
    """
    import mcp_shield_gateway

    argv: list[str] = []
    if args.report_only:
        argv.append("--report-only")
    if args.block_on:
        argv += ["--block-on", args.block_on]
    if args.warn_on:
        argv += ["--warn-on", args.warn_on]
    if args.out:
        argv += ["--out", args.out]
    if args.source:
        argv += ["--source", args.source]
    if args.quiet:
        argv.append("--quiet")
    argv += [args.server] + (args.server_arg or [])
    return mcp_shield_gateway.main(argv)


def main() -> int:
    ap = argparse.ArgumentParser(
        prog="mcp_shield",
        description="MCP Shield · 面向 MCP / Agent 工具链的投毒检测与运行层取证",
    )
    ap.add_argument("--version", action="version", version=f"MCP-Shield {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_scan = sub.add_parser("scan", help="静态扫描（Python AST + TS/JS 文本层）")
    p_scan.add_argument("target", help="待扫描文件或目录")
    p_scan.add_argument("--json", help="输出 JSON 报告路径")
    p_scan.add_argument("--sarif", help="输出 SARIF 报告路径")
    p_scan.add_argument("--lang", choices=["auto", "python", "ts", "js"], default="auto",
                        help="只扫指定语言（默认 auto：按扩展名分派）")
    p_scan.add_argument("--quiet", action="store_true", help="不打印控制台报告")
    p_scan.add_argument("--block-on", default=None, metavar="LIST",
                        help="触发 BLOCK 的严重度或规则号，逗号分隔（默认 ERROR）")
    p_scan.add_argument("--warn-on", default=None, metavar="LIST",
                        help="触发 WARN 的严重度或规则号，逗号分隔（默认 WARNING）")
    p_scan.set_defaults(func=_cmd_scan)

    p_probe = sub.add_parser("probe", help="运行层取证（跑起 Server 抓 tools/list）")
    p_probe.add_argument("server", help="Server 启动命令（如 samples/attack/venomous_server.py）")
    p_probe.add_argument("server_arg", nargs="*", help="传给 Server 的参数")
    p_probe.add_argument("--out", help="报文落盘路径（.jsonl）")
    p_probe.set_defaults(func=_cmd_probe)

    p_http = sub.add_parser(
        "http",
        help="可选形态：HTTP/SSE 网关，为远程 MCP Server 做 tools/list 在线裁决",
    )
    p_http.add_argument("--listen", default="127.0.0.1:9000",
                        help="监听地址（默认 127.0.0.1:9000）")
    p_http.add_argument("--upstream", required=True,
                        help="上游 HTTP MCP Server 的 base URL，如 http://127.0.0.1:8080")
    p_http.add_argument("--source", help="可选：叠上源码层 MS-005/006/007 证据")
    p_http.add_argument("--report-only", action="store_true",
                        help="观察模式：照常裁决并打印，但不移出任何工具")
    p_http.add_argument("--block-on", default=None, metavar="LIST")
    p_http.add_argument("--warn-on", default=None, metavar="LIST")
    p_http.add_argument("--quiet", action="store_true")
    p_http.set_defaults(func=_cmd_http)

    p_conf = sub.add_parser("config", help="打印内建规则清单")
    p_conf.add_argument("--json", help="把规则清单写入 JSON 文件")
    p_conf.set_defaults(func=_cmd_config)

    p_gw = sub.add_parser(
        "gateway",
        help="可选形态：站在 tools/list 这一跳的 stdio 网关（把 BLOCK 的工具挡在模型上下文之外）",
    )
    p_gw.add_argument("server", help="上游 MCP Server 启动命令（如 python）")
    p_gw.add_argument("server_arg", nargs="*", help="传给上游 Server 的参数")
    p_gw.add_argument("--source", help="可选：上游 Server 的源码路径，叠上 MS-005/006/007 源码层证据")
    p_gw.add_argument("--out", default="reports/gateway.jsonl",
                      help="双向报文落盘路径（默认 reports/gateway.jsonl，传 none 不落盘）")
    p_gw.add_argument("--report-only", action="store_true",
                      help="观察模式：照常裁决并打印，但不从响应里移除任何工具")
    p_gw.add_argument("--block-on", default=None, metavar="LIST",
                      help="触发 BLOCK 的严重度或规则号，逗号分隔（默认 ERROR）")
    p_gw.add_argument("--warn-on", default=None, metavar="LIST",
                      help="触发 WARN 的严重度或规则号，逗号分隔（默认 WARNING）")
    p_gw.add_argument("--quiet", action="store_true", help="不打印逐工具裁决表")
    p_gw.set_defaults(func=_cmd_gateway)

    args = ap.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
