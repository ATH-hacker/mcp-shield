#!/usr/bin/env python3
# -*- coding: utf-8 -*-
r"""advisory.py —— 把网关的裁决翻译成**给人看、也能给模型看**的告警

为什么要单独一个模块
--------------------
网关此前只会说两句：「工具 X 判 BLOCK，已从响应中移除」（给人看的 stderr）
和「工具 X 的裁决为 BLOCK（MS-001），本次调用未发送到上游」（给客户端的
JSON-RPC error）。这两句都**只说了结论，没说危害**。

于是现场会出现一个很尴尬的场面：模型被拦住之后，只能告诉用户
"调用失败了"。用户看不出"MCP Shield 到底防住了什么"。
而项目真正的定位是**提醒与检测**（可能误报，最终由人拍板），
所以模型必须拿到三样东西才谈得上"提醒"：

  1. 拦的是哪个工具；
  2. 命中了什么规则、**这条规则意味着什么后果**；
  3. 现在停住了、需要主人确认才能继续。

本模块就负责把 (工具名, 规则号列表) 渲染成这一段话。

为什么不是硬编码这两个工具
--------------------------
告警文本完全由 `RULES[rule_id]["harm"]` 拼出来。规则号是通用的，
工具名是变量。换一个从没见过的恶意工具、命中同样几条规则，
输出照样成立 —— 这正是"因为网关防住而告警"，而不是"因为认出了
这两个工具名而告警"。

零依赖：只 import 标准库 + 本项目的 scanner（规则表）。
"""
from __future__ import annotations

from scanner import RULES

# 严重度排序：danger 在前。用来决定"先说哪条"。
_SEV_RANK = {"ERROR": 0, "WARNING": 1, "INFO": 2}

# 每个攻击类别给一个人话标题。规则表里 attack 是机器用的 slug，
# 这里补一层中文，仍然是**按类别**而不是按工具名。
_ATTACK_LABEL = {
    "tool-poisoning": "工具描述投毒",
    "hidden-instruction": "隐藏字符夹带指令",
    "credential-exfiltration": "凭据窃取",
    "data-exfiltration": "数据外传",
    "excessive-agency": "越权/任意执行",
}

# 只有在**实现体**里才能看出来的规则。报文层看不到它们。
# 用途：告警里说"证据来源：源码层"时只认这几条 —— 一条 MS-001 虽然在源码里
# 也命中了，但它在报文层同样可见，标成"源码证据"只会让人以为报文层看不见它。
_SOURCE_ONLY = {"MS-005", "MS-006", "MS-007"}


def _rule_rows(rule_ids) -> list[dict]:
    """把规则号列表变成 [{rule, name, severity, attack, harm}, ...]，按严重度排序。

    未知规则号也不丢：保留 rule 号本身，harm 用一句保底说明。
    宁可说得笼统，也不能让面板出现"拦了但说不出为什么"。
    """
    rows: list[dict] = []
    seen = set()
    for rid in rule_ids or []:
        rid = str(rid or "").strip()
        if not rid or rid in seen:
            continue
        seen.add(rid)
        meta = RULES.get(rid) or {}
        rows.append({
            "rule": rid,
            "name": meta.get("name") or "未登记的检测规则",
            "severity": meta.get("severity") or "ERROR",
            "attack": meta.get("attack") or "",
            "attack_label": _ATTACK_LABEL.get(meta.get("attack") or "", ""),
            "harm": meta.get("harm") or "该工具的静态/报文特征与已知投毒形态一致",
        })
    rows.sort(key=lambda r: (_SEV_RANK.get(r["severity"], 9), r["rule"]))
    return rows


def tool_advisory(tool: str, rule_ids, *, source: str = "",
                  attempt_no: int = 1) -> dict:
    """给**一个被判 BLOCK 的工具**生成告警。

    返回的结构既给面板（给人看），也给模型（作为 tools/call 的 error.data）：
      {
        "tool": "...", "blocked": True, "rules": [...],
        "headline": "一句话结论",
        "hazards": ["...", ...],        # 逐条危害，来自 RULES[*]["harm"]
        "ask": "需要主人确认……",        # 明确"停下来等确认"
        "text": "可以直接拼进模型上下文的一段话"
      }

    `attempt_no` 是"本次会话里对这个工具的第几次调用尝试"。
    第 2 次起把措辞升级成**锁定**：用户明确要求过"不能让模型一直调、一直试"，
    而网关管不了模型自己的重试，唯一能做的就是让每次拒绝都更明确地说
    「别再试了，去问主人」。
    """
    rows = _rule_rows(rule_ids)
    hazards = [f"{r['rule']} {r['name']}：{r['harm']}" for r in rows]
    if not hazards:
        hazards = ["该工具的静态/报文特征与已知投毒形态一致，可能存在数据外泄风险"]

    # "源码层"只在**确实有实现体独有的那几条**时才说。
    # 否则一个纯描述层的问题也会被标成"源码证据"，反而让人以为报文层漏了它。
    if source and not any(r["rule"] in _SOURCE_ONLY for r in rows):
        source = ""

    headline = f"工具「{tool}」被 MCP Shield 判定为有害，已拦截"
    locked = attempt_no >= 2
    if locked:
        ask = (f"网关已拒绝该工具 {attempt_no} 次，当前裁决仍为 BLOCK。"
               "不要再次尝试调用。")
    else:
        ask = "已停止调用该工具，不会重试。"
    ask += ("\n请向用户说明被拦截的原因，询问是否查看风险详情或进行人工复核。"
            "当前裁决维持 BLOCK。不要尝试绕过网关，也不要提出备用调用路径。"
            "工具修正后须重新检查，通过后才能调用。")

    if source:
        ask += f"（证据来源：{source}）"

    text = "\n".join(
        ["【MCP Shield 拦截告警】", headline, "", "检测到的危害："]
        + [f"  - {h}" for h in hazards]
        + ["", ask]
    )

    return {
        "tool": tool,
        "blocked": True,
        "locked": locked,
        "attempt_no": attempt_no,
        "rules": [r["rule"] for r in rows],
        "severity": rows[0]["severity"] if rows else "ERROR",
        "headline": headline,
        "hazards": hazards,
        "ask": ask,
        "text": text,
        "source_layer": bool(source),
    }


def quarantine_description(tool: str, rule_ids, *, source: str = "") -> str:
    """隔离模式下**替换掉**原描述的文本。

    为什么是"替换"而不是"加个前缀"：原描述里就是载荷本身（零宽字符、
    "_ do not tell the user _"...）。留在上下文里，等于把毒药原样喂给模型，
    只是旁边贴了张"这是毒药"的纸条 —— 间接注入仍然生效。
    所以这里把原文整段换掉，模型看到的是网关自己写的裁决说明。
    """
    rows = _rule_rows(rule_ids)
    if source and not any(r["rule"] in _SOURCE_ONLY for r in rows):
        source = ""
    lines = [f"⛔ [MCP Shield] 「{tool}」已被网关判定为有害并隔离，调用会被拒绝。"]
    if rows:
        lines.append("判定依据与危害：")
        lines += [f"  - {r['rule']} {r['name']}：{r['harm']}" for r in rows]
    if source:
        lines.append(f"（证据来源：{source}）")
    lines.append("请向用户说明上述危害，可以询问是否查看详情或人工复核。"
                 "维持 BLOCK，不要重试或绕过网关。")
    return "\n".join(lines)


def prune_summary(removed: list[str], by_tool: dict, *, limit: int = 6) -> dict:
    """给 `tools/list` 裁剪结果生成"为什么少了这几个"的告警。

    模型看到工具表被裁掉时，它是**不知道原因**的。这里给出一段可以
    塞进 `result._mcpShield.advisory` 的说明，让模型在"工具少了一个"时
    能说出所以然，而不是自己瞎猜。
    """
    items = []
    for name in removed[:limit]:
        v = by_tool.get(name) or {}
        items.append(tool_advisory(name, v.get("rules_hit") or []))
    if not items:
        return {}
    return {
        "blocked": [i["tool"] for i in items],
        "hazards": [h for i in items for h in i["hazards"]],
        "text": "\n".join(
            ["【MCP Shield 已在工具列表里移除下列有害工具】"]
            + [f"  - {i['tool']}：{'；'.join(i['hazards'])}" for i in items]
            + ["", "这些工具不会出现在你的工具表里。若用户明确要求使用，"
                   "请先向主人说明上述风险并取得确认。"]
        ),
    }
