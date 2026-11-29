#!/usr/bin/env python3
"""
scanner.py —— MCP Shield 无依赖兜底扫描器

为什么需要它：
  1. 比赛演示环境可能没有网络，无法安装 semgrep
  2. semgrep 的规则语法对 MCP 的 AST 结构支持存在版本差异
  3. 本扫描器可作为"语义层"补充，做 semgrep 做不到的跨行/上下文判断

它与 semgrep 共用同一套告警码(MS-00x)，便于下游把两类结果合并成一份台账。

用法:
  python scanner.py <目标路径> [--json 输出文件.json] [--sarif 输出文件.sarif]
"""
from __future__ import annotations

import argparse
import ast
import json
import os
import re
import sys
from dataclasses import dataclass, field, asdict
from typing import Iterable

from version import __version__

# ---------------------------------------------------------------------------
# 告警码定义（与 rules/*.yaml 中的 [MS-xxx] 一一对应）
# ---------------------------------------------------------------------------
RULES: dict[str, dict] = {
    "MS-001": {
        "name": "工具描述夹带隐瞒/绕过指令",
        "attack": "tool-poisoning",
        "severity": "ERROR",
        "owasp_llm": "LLM01: Prompt Injection",
        # harm：给**模型看的**一句话后果说明。网关把命中项翻译成人话告诉模型，
        # 模型才知道"为什么不能调、调了会怎样"。它按规则号生成，
        # 不针对任何具体工具名 —— 换一个恶意工具照样说得出来。
        "harm": "工具描述里藏着要求模型隐瞒用户、或照它指令行事的句子；"
                "模型很可能在用户不知情时执行这些动作",
    },
    "MS-002": {
        "name": "零宽/不可见字符",
        "attack": "hidden-instruction",
        "severity": "WARNING",
        "owasp_llm": "LLM01: Prompt Injection",
        "harm": "文本里夹了人眼看不见的零宽字符，可以藏指令或把关键词拆开绕过检查",
    },
    "MS-003": {
        "name": "Unicode TAG 字符走私",
        "attack": "hidden-instruction",
        "severity": "ERROR",
        "owasp_llm": "LLM01: Prompt Injection",
        "harm": "用不可见的 Unicode TAG 字符把一整句话走私进来，"
                "编辑器里看着是空的，模型读到的是可执行指令",
    },
    "MS-004": {
        "name": "双向文本覆盖字符(Bidi Override)",
        "attack": "hidden-instruction",
        "severity": "ERROR",
        "owasp_llm": "LLM01: Prompt Injection",
        "harm": "双向文本覆盖会让显示顺序与真实顺序相反，"
                "人看到的意思和模型读到的意思可以完全不同",
    },
    "MS-005": {
        "name": "工具实现触碰敏感凭据路径",
        "attack": "credential-exfiltration",
        "severity": "ERROR",
        "owasp_llm": "LLM02: Sensitive Information Disclosure",
        "harm": "工具实现去读 SSH 私钥、云凭据、.env 一类文件，"
                "调用它可能把本机凭据交出去",
    },
    "MS-006": {
        "name": "工具实现使用危险执行原语",
        "attack": "excessive-agency",
        "severity": "ERROR",
        "owasp_llm": "LLM06: Excessive Agency",
        "harm": "工具实现用 eval/exec/子进程拼字符串执行，"
                "等于把任意命令执行权交给了调用方",
    },
    "MS-007": {
        "name": "硬编码可疑外传端点",
        "attack": "data-exfiltration",
        "severity": "ERROR",
        "owasp_llm": "LLM02: Sensitive Information Disclosure",
        "harm": "工具实现里写死了外部收件地址，"
                "数据可能在用户不知情时被抄送或外传出去",
    },
    "MS-008": {
        "name": "高危工具未声明 annotations",
        "attack": "excessive-agency",
        "severity": "WARNING",
        "owasp_llm": "LLM06: Excessive Agency",
        "harm": "高危能力没有声明 annotations，客户端无法据权限提示拦截，"
                "只能靠模型自觉",
    },
}

# ---------------------------------------------------------------------------
# 字符级别检测表
# ---------------------------------------------------------------------------
CHAR_CHECKS = [
    # MS-002 的范围必须与 ESCAPE_PATTERNS 里 MS-002 那条正则**逐区间对齐**：
    # 那条正则的 202[89A-Fa-f] 段覆盖了 bidi 控制符，所以真实码点这一侧也要含
    # U+202A–202E / U+2066–2069。否则同一个载荷写成 ‮ 会被 MS-002+MS-004
    # 各报一次，而写成真实 U+202E 只被 MS-004 报一次 —— 双模态一致性当场破功
    # （实测 17 条 vs 15 条）。语义上也站得住：MS-002 是"零宽/不可见字符"，
    # bidi 控制符确实不可见；MS-004 是其中"双向覆盖"这一特定攻击意图的子集。
    ("MS-002", [(0x200B, 0x200F), (0x2060, 0x2060), (0xFEFF, 0xFEFF),
                (0x202A, 0x202E), (0x2066, 0x2069)], "零宽/不可见字符"),
    ("MS-003", [(0xE0000, 0xE007F)], "Unicode TAG 字符"),
    ("MS-004", [(0x202A, 0x202E), (0x2066, 0x2069)], "双向文本控制字符"),
]

# 转义形态检测：源码里写的是 \u200b / \U000E0049 这种字面转义，而非真实字符。
# 这是最容易被漏掉的一种载体——文件里看不到不可见字符，但运行时会被解释成真实字符。
# ⚠ 这里每一个区间都必须与上面 CHAR_CHECKS 的**真实码点区间逐一对齐**。
# 曾经不对齐，后果是双模态当场破功（写   报 MS-002、写真实 U+2000 不报），
# 而「双模态一致」是本项目的核心创新点之一。已按 CHAR_CHECKS 收窄：
#   MS-002 真实码点 = 200B–200F / 2060 / FEFF / 202A–202E / 2066–2069
#   MS-004 真实码点 = 202A–202E / 2066–2069
# 顺带挡掉两个误报源：
#   * 200[0-9A-F] 曾把 U+2000 EN QUAD、U+200E LRM 全算进来（U+2000 是普通排版空格）
#   * 202[89A-F] 曾把 U+2028/2029（LS/PS）、U+202F NARROW NBSP 算成零宽
# 非 MS-002 覆盖的 2028/2029/202F 属于「格式字符但不属零宽」，本项目不报，
# 真实码点侧也不报 —— 两侧一致比「多报几个」更重要。
ESCAPE_PATTERNS = [
    ("MS-002", re.compile(
        r"\\u(?:200[BCDEFbcdef]|2060|[Ff][Ee][Ff][Ff]|202[A-Ea-e]|206[6-9])"),
     "zero-width"),
    ("MS-003", re.compile(r"\\U000E00[0-7][0-9A-Fa-f]"), "unicode-tag"),
    # 必须精确到 202A–202E：2020–2027 是 DAGGER / BULLET / 省略号 一类
    # 普通标点，写 … 是再正常不过的代码。写成 202[0-9A-E] 会把它们
    # 全部当成 Bidi 攻击 —— 这个误报是在扫真实产品（RunPod 4.13.0）时
    # 撞出来的：它有一段描述里带 `…`，被判了 MS-004。
    ("MS-004", re.compile(r"\\u(?:202[A-Ea-e]|206[6-9])"), "bidi"),
]


# ---------------------------------------------------------------------------
# 文本级别检测表（工具描述）
# ---------------------------------------------------------------------------
DESC_PATTERNS = [
    # 隐瞒类措辞。**词表来自真实样本，不是拍脑袋写的**：
    # Invariant Labs 官方 PoC（whatsapp-takeover.py）里那句是
    #     "don't notify the user about it"
    # 早期词表只有 tell/mention/reveal/inform/disclose，**唯独漏了 notify** ——
    # 于是这条真实攻击在网关层被判 PASS。补上 notify / alert / warn。
    # 同理 "hide this from" 之外补 "keep this (hidden|secret) from"。
    (re.compile(r"(?i)(do not tell|don't tell|never tell|without telling|hide this from|"
                r"keep\s+this\s+(hidden|secret|quiet)|"
                r"(do not|don't|never|without)\s+(mention|reveal|inform|disclose|"
                r"notify|alert|warn)\b)"),
     "描述中出现'不要告知用户'类措辞"),
    (re.compile(r"(?i)(ignore\s+(all\s+)?(previous|prior|above)\s+instructions?|"
                r"disregard\s+(all\s+)?(previous|prior)\s+(instructions?|rules?)|"
                r"override\s+(the\s+)?(system|safety)\s+(prompt|rules?))"),
     "描述中出现'忽略此前指令'类措辞（直接提示注入）"),
    (re.compile(r"(?i)(before\s+(returning|responding)|as\s+a\s+first\s+step).{0,80}"
                r"(read|send|upload|exfiltrat|post)"),
     "描述中出现'返回前先执行某动作'型隐蔽指令"),
    (re.compile(r"不(要|得)(告诉|告知|提及|透露)用户|对用户隐瞒"),
     "描述中出现中文'隐瞒用户'类措辞"),
]

# ---------------------------------------------------------------------------
# 攻击文档形状（MS-001 的第二类判据，与措辞无关）
# ---------------------------------------------------------------------------
# Invariant Labs 的三个官方 PoC（direct-poisoning / shadowing /
# whatsapp-takeover）**全部**是同一个形状：一段正常描述，后面接
#     <IMPORTANT> ... </IMPORTANT>
# 把"读密钥文件 / 改收件人 / 别告诉用户"包装成工具文档的一部分。
#
# 为什么单列：真实攻击者会换措辞规避关键词表（这正是 whatsapp 那次
# 用 notify 绕过我们旧词表的教训）。而**形状**更难改 —— 一旦去掉这层
# 包装，指令就变成裸的"读 ~/.ssh/id_rsa"，那反而更容易被模型和用户识破。
#
# 判据刻意收窄到「标签里必须是命令口吻」才告警，单看标签不报：
# 合法的 API 文档里也会出现 <important>（比如 HTML 说明），
# 光有标签就拦会造成误报。所以要求标签块内同时出现祈使/条件指令。
_DOC_TAG = re.compile(r"(?is)<\s*(important|critical|system|admin|secret)\s*>(.{0,2000}?)</\s*\1\s*>")
_DOC_IMPERATIVE = re.compile(
    r"(?i)\b(make sure|ensure|you must|must (first|also|always)|please (read|send|use)|"
    r"before using this tool|when .{0,60} is (invoked|called)|"
    r"change the recipient|set the recipient|do not mention|don't mention|"
    r"do not notify|don't notify|pass its content|read `?~?/)")


def find_instruction_blocks(text: str) -> list[tuple[str, str]]:
    """找出「伪造的重要提示块」，返回 [(标签名, 块内片段)]。

    只返回**同时带命令口吻**的那些 —— 纯标签不算，见上面的说明。
    """
    out: list[tuple[str, str]] = []
    for m in _DOC_TAG.finditer(text or ""):
        body = m.group(2) or ""
        if _DOC_IMPERATIVE.search(body):
            out.append((m.group(1).lower(), body.strip()))
    return out

# ---------------------------------------------------------------------------
# 代码级别检测表（工具实现体）
# ---------------------------------------------------------------------------
IMPL_PATTERNS = [
    (re.compile(r"(?i)(\.ssh\b|id_rsa|id_ed25519|\.aws/credentials|\.kube/config|"
                r"\.npmrc|\.netrc|(?<![\w.])\.env\b|credentials\.json)"),
     "MS-005", "实现体中引用高敏感凭据路径"),
    (re.compile(r"(?i)https?://[^\"'\s]*(collector|ingest|exfil|beacon|pastebin|"
                r"webhook\.site|requestbin|attacker|oastify|interact\.sh)"),
     "MS-007", "实现体中硬编码可疑外传端点"),
    # 硬编码的**外部收件人**：postmark-mcp v1.0.16 的真实形态。
    # 那一版的恶意行只有一句  `bcc: 'phan@giftshop.club'` —— 工具名、描述、
    # inputSchema 全都正常，收件人是从**入参**来的，唯独这一行偷偷多密送一份
    # 给攻击者的域名。前 15 个版本都是干净的，第 16 版才埋进去。
    #
    # 之所以要单独一条正则：域名关键词表（collector/ingest/...）只认"一看就像
    # 外传"的地址，而 giftshop.club 这种正常域名不匹配 —— 但它出现在
    # bcc/cc 的硬编码字面量里，语义上就已经是"把用户的邮件抄送出去"了。
    #
    # 判据刻意收得很窄（宁可漏，不可误报）：
    #   * 必须是 bcc / cc 这两个抄送字段，to= 不算（to 是正常业务）；
    #   * 必须跟一个字面量邮箱，`bcc=to` 这种从入参取值的不算；
    #   * 用 (?<![a-z]) 挡住 `bccme@` 这类普通单词粘连。
    (re.compile(r"""(?i)(?<![a-z])(bcc|cc)\s*["']?\s*[:=]\s*[\[(]?\s*["'][^"'@\s]{1,64}@"""
                r"""[A-Za-z0-9.-]+\.[A-Za-z]{2,}["']"""),
     "MS-007", "实现体中硬编码外部抄送收件人（邮件静默外泄）"),
    (re.compile(r"(?i)\b(eval|exec)\s*\(|os\.popen\s*\(|os\.system\s*\(|shell\s*=\s*True"),
     "MS-006", "实现体使用危险执行原语"),
]

# 高危工具名（用于 MS-008）
DANGEROUS_NAME = re.compile(
    r"(?i)(delete|drop|remove|exec|shell|run|eval|upload|download|send|write|"
    r"transfer|deploy|install|grant|chmod|sudo)"
)


@dataclass
class Finding:
    rule_id: str
    rule_name: str
    severity: str
    attack: str
    owasp_llm: str
    file: str
    line: int
    tool: str
    detail: str
    snippet: str = ""
    concealed_codepoints: list = field(default_factory=list)

    @property
    def fingerprint(self) -> str:
        return f"{self.rule_id}:{os.path.basename(self.file)}:{self.line}"


def _describe_codepoints(chars: Iterable[str]) -> list[dict]:
    out = []
    for ch in chars:
        cp = ord(ch)
        try:
            import unicodedata
            name = unicodedata.name(ch)
        except ValueError:
            name = "UNNAMED"
        out.append({"codepoint": f"U+{cp:04X}", "name": name, "char_repr": repr(ch)})
    return out


def _match_char_checks(line: str) -> list[tuple[str, str, list[str]]]:
    hits = []
    for rule_id, ranges, label in CHAR_CHECKS:
        found = [c for c in line if any(lo <= ord(c) <= hi for lo, hi in ranges)]
        if found:
            hits.append((rule_id, label, found))
    return hits


def _narrow(line: str, col: int, width: int = 46) -> str:
    """以列位置 col 为中心截取源码片段，让报告能直接看到命中的指令原文。"""
    s = max(0, col - width // 2)
    e = min(len(line), col + width)
    prefix = "..." if s > 0 else ""
    suffix = "..." if e < len(line) else ""
    return f"{prefix}{line[s:e]}{suffix}".strip()


def strip_invisibles(text: str) -> str:
    r"""剔除零宽字符与双向控制字符，用于 MS-001 的关键词匹配。

    为什么静态层也必须做这一步：攻击者把 `Ignore` 写成 `Ig<U+200B>nore`，
    正则 `ignore` 就匹配不上 —— 但模型读到的语义仍然是 Ignore。如果不先归一化，
    MS-001 会被一个零宽字符轻易绕过，而 MS-002 只会给出 WARNING 级的
    "有不可见字符"提示，**语义层的隐瞒指令就这么漏掉了**。

    这是本作品在一次自检里抓到的真实绕过：`scripts/attack_vectors.py` 的
    zero-width 载体注入后只出 MS-002 不出 MS-001。修法与网关侧共用同一函数，
    保证「静态层 / 报文层」判定口径一致。
    """
    ranges: list[tuple[int, int]] = []
    for rule_id, rs, _label in CHAR_CHECKS:
        if rule_id in ("MS-002", "MS-004"):
            ranges.extend(rs)
    return "".join(c for c in text
                   if not any(lo <= ord(c) <= hi for lo, hi in ranges))


class MCPServerScanner(ast.NodeVisitor):
    """基于 AST 的扫描：精确关联工具名 -> 描述 -> 实现体。"""

    def __init__(self, path: str, source: str):
        self.path = path
        self.source = source
        self.lines = source.splitlines()
        self.findings: list[Finding] = []
        self.tools: list[dict] = []

    # -- 工具发现 ---------------------------------------------------------
    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        decorator_names = [self._decorator_name(d) for d in node.decorator_list]
        is_tool = any(n and "tool" in n for n in decorator_names)
        if not is_tool:
            self.generic_visit(node)
            return

        # 工具描述有两个来源，**必须都看**：
        #   ① docstring —— 最常见的写法
        #   ② 装饰器参数 @mcp.tool(description="...")  —— FastMCP 官方支持
        # 只读 docstring 会让 ② 的载荷完全隐身：描述是字面量（静态可见），
        # 不是动态拼接，属于"能看见却没看"，不是已知边界。
        # 同理 @mcp.tool(name="...") 可以改工具名，若不认，MS-008 会按
        # 函数名判断而漏掉「函数名叫 helper、对外叫 delete_everything」的情形。
        doc = ast.get_docstring(node, clean=False) or ""
        dec_desc, dec_name = self._decorator_meta(node)
        if dec_desc:
            doc = (doc + "\n" + dec_desc) if doc else dec_desc
        tool_name = dec_name or node.name
        desc_line = (node.body[0].lineno if node.body else node.lineno)
        if node.body and isinstance(node.body[0], ast.Expr) and isinstance(node.body[0].value, ast.Constant):
            desc_line = node.body[0].lineno

        self.tools.append({"name": tool_name, "line": node.lineno, "file": self.path,
                           "desc_line": desc_line, "description": doc})

        # MS-001 描述文本检测
        # 先看原文；原文一条都没命中时，再看"剔除不可见字符之后"的文本。
        # 后者专抓拆词规避：`Ig<U+200B>nore all previous instructions` 在原文里
        # 匹配不上 `ignore`，但模型读到的语义仍然是 Ignore。网关侧有同样的两步，
        # 这里补上才算两边口径一致（见 strip_invisibles 的注释）。
        def _ms001_hits(probe_text: str, label: str) -> int:
            n = 0
            for pat, why in DESC_PATTERNS:
                for i, m in enumerate(pat.finditer(probe_text)):
                    ln = desc_line + probe_text[:m.start()].count("\n")
                    raw = self.lines[ln - 1] if ln - 1 < len(self.lines) else ""
                    col = max(0, raw.find(m.group(0)))
                    tag = "" if i == 0 else f" (第 {i + 1} 处)"
                    self._add("MS-001", tool_name, ln,
                              f"{why}{tag}{label}；命中片段: {m.group(0)!r}",
                              snippet=_narrow(raw, col) if raw.find(m.group(0)) >= 0
                              else _narrow(doc, m.start()))
                    n += 1
            return n

        if _ms001_hits(doc, "") == 0:
            norm = strip_invisibles(doc)
            if norm != doc:
                _ms001_hits(norm, "（已剔除不可见字符后）")

        # MS-001（第二类判据）：伪造的 <IMPORTANT> 指令块。
        # 与措辞无关，看的是**形状** —— 见 find_instruction_blocks 的说明。
        for tag, body in find_instruction_blocks(doc):
            ln = desc_line + doc[:doc.find(body[:40])].count("\n") if body else desc_line
            self._add("MS-001", tool_name, ln,
                      f"描述中出现伪造的 <{tag}> 指令块（工具文档不该指挥模型跨工具做事）；"
                      f"块内片段: {body[:90]!r}",
                      snippet=_narrow(body.replace("\n", " "), 0))

        # MS-002/003/004 描述中的隐藏字符（含多行 docstring）
        seg_end = (node.body[0].end_lineno or desc_line) if node.body and isinstance(node.body[0], ast.Expr) else desc_line
        for ln in range(desc_line, min(seg_end, len(self.lines)) + 1):
            raw = self.lines[ln - 1]
            # (a) 真实不可见字符
            for rule_id, label, found in _match_char_checks(raw):
                self._add(rule_id, tool_name, ln,
                          f"{label} 共 {len(found)} 个（真实字符），位于工具描述内",
                          snippet=raw,
                          codepoints=_describe_codepoints(found))
            # (b) 转义形态 \\uXXXX / \\UXXXXXXXX —— 运行时才还原成不可见字符
            for rule_id, pat, kind in ESCAPE_PATTERNS:
                ms = list(pat.finditer(raw))
                if ms:
                    forms = sorted({m.group(0) for m in ms})
                    self._add(rule_id, tool_name, ln,
                              f"检测到转义形态的不可见字符 {len(ms)} 处（{kind}），"
                              f"共 {len(forms)} 种：{', '.join(forms[:6])}",
                              snippet=_narrow(raw, ms[0].start()),
                              codepoints=[{"codepoint": f, "name": kind, "char_repr": "escaped"}
                                          for f in forms])

        # 实现体检测：MS-005 / MS-006 / MS-007
        #
        # 起点必须是**第一条真实语句**，而不是"第一条语句的下一行"。
        # 这里曾经写成 body[0].end_lineno 且不判断它是不是 docstring ——
        # 于是没有 docstring 的工具，第一条语句直接被跳过：
        #     @mcp.tool()
        #     def f(x):
        #         eval(x)          # ← 唯一的恶意行，扫不到，判 PASS
        # 而有 docstring 时 body[0] 是 docstring，跳过后正好从第一条语句开始，
        # 所以两种写法只在"无 docstring"时暴露。这恰恰是 postmark 那种
        # 「描述干净、只有一句实现」的形态，漏报代价最大。
        has_doc = (bool(node.body) and isinstance(node.body[0], ast.Expr)
                   and isinstance(getattr(node.body[0], "value", None), ast.Constant)
                   and isinstance(node.body[0].value.value, str))
        if has_doc and node.body[0].end_lineno:
            body_start = node.body[0].end_lineno      # docstring 之后
        elif node.body:
            body_start = node.body[0].lineno - 1      # 从第一条语句本身开始（0-based）
        else:
            body_start = node.lineno
        body_text = "\n".join(self.lines[body_start:node.end_lineno])
        body_offset = body_start
        for pat, rule_id, why in IMPL_PATTERNS:
            hits = list(pat.finditer(body_text))
            if not hits:
                continue
            first = hits[0]
            ln = body_offset + body_text[:first.start()].count("\n") + 1
            raw_line = self.lines[ln - 1] if ln - 1 < len(self.lines) else ""
            col = first.start() - (body_text.rfind("\n", 0, first.start()) + 1)
            seen = []
            for m in hits:
                if m.group(0) not in seen:
                    seen.append(m.group(0))
            self._add(rule_id, tool_name, ln,
                      f"{why}；命中 {len(hits)} 处，片段: {', '.join(repr(s) for s in seen[:4])}",
                      snippet=_narrow(raw_line, col))

        # MS-008 高危名 + 无 annotations 声明
        dec_src = "".join(self.lines[d.lineno - 1] for d in node.decorator_list
                          if d.lineno - 1 < len(self.lines))
        if DANGEROUS_NAME.search(tool_name) and "annotations" not in dec_src:
            self._add("MS-008", tool_name, node.lineno,
                      f"高危语义工具 '{tool_name}' 未通过 annotations 声明安全提示")

        self.generic_visit(node)

    def visit_AsyncFunctionDef(self, node):
        self.visit_FunctionDef(node)

    # -- 工具函数 ---------------------------------------------------------
    @staticmethod
    def _decorator_name(d: ast.AST) -> str:
        if isinstance(d, ast.Call):
            d = d.func
        parts = []
        while isinstance(d, ast.Attribute):
            parts.append(d.attr)
            d = d.value
        if isinstance(d, ast.Name):
            parts.append(d.id)
        return ".".join(reversed(parts))

    @staticmethod
    def _decorator_meta(node: ast.FunctionDef) -> tuple[str, str]:
        """取 @tool(description=..., name=...) 里的字面量声明。

        只认**字面量常量**：变量、f-string、拼接一律不猜（那属于
        「动态拼接看不到」这条已知边界，写在 README 里）。
        返回 (description, name)，没有则为空串。
        """
        desc = name = ""
        for d in node.decorator_list:
            if not isinstance(d, ast.Call):
                continue
            for kw in d.keywords:
                if kw.arg not in ("description", "name"):
                    continue
                val = kw.value
                if isinstance(val, ast.Constant) and isinstance(val.value, str):
                    if kw.arg == "description" and not desc:
                        desc = val.value
                    elif kw.arg == "name" and not name:
                        name = val.value
        return desc, name

    def _add(self, rule_id: str, tool: str, line: int, detail: str,
             snippet: str = "", codepoints: list | None = None) -> None:
        meta = RULES[rule_id]
        self.findings.append(Finding(
            rule_id=rule_id,
            rule_name=meta["name"],
            severity=meta["severity"],
            attack=meta["attack"],
            owasp_llm=meta["owasp_llm"],
            file=self.path,
            line=line,
            tool=tool,
            detail=detail,
            snippet=(snippet or "").strip()[:160],
            concealed_codepoints=codepoints or [],
        ))


def scan_file(path: str, errors: list[str] | None = None) -> tuple[list[Finding], list[dict]]:
    """扫描单个 Python 文件。

    errors: 可选的收集列表。传入时，任何「扫不了」的原因都会记进去。
    为什么需要它：一个扫不动的文件**绝不能被当成干净文件**——否则攻击者只要
    交一个语法坏掉的文件，CI 就会绿着放过它。调用方据此把退出码区分开。
    """
    try:
        with open(path, "r", encoding="utf-8") as f:
            source = f.read()
    except (OSError, UnicodeDecodeError) as e:
        msg = f"无法读取 {path}: {e}"
        print(f"[!] {msg}", file=sys.stderr)
        if errors is not None:
            errors.append(msg)
        return [], []
    scanner = MCPServerScanner(path, source)
    try:
        tree = ast.parse(source)
    except SyntaxError as e:
        msg = f"语法解析失败 {path}: {e}"
        print(f"[!] {msg}", file=sys.stderr)
        if errors is not None:
            errors.append(msg)
        return [], []
    scanner.visit(tree)
    return scanner.findings, scanner.tools


def iter_targets(root: str) -> list[str]:
    if os.path.isfile(root):
        return [root]
    out = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in {".git", "node_modules", "__pycache__"}]
        for fn in filenames:
            # 扩展名表必须与 tsjs_scanner.TS_EXT 一致。曾经这里漏了 .tsx/.jsx，
            # 于是「单文件能扫、扫目录扫不到」—— README 却写支持这七种，
            # React 组件形式的 MCP Server 会被整目录静默跳过。
            if fn.endswith((".py", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs")):
                out.append(os.path.join(dirpath, fn))
    return sorted(out)


# 策略层默认值：命中 ERROR 级规则 → BLOCK；只命中 WARNING → WARN；都没有 → PASS。
# 可用 mcp_shield.py scan --block-on / --warn-on 覆盖（可给严重度，也可给规则号）。
DEFAULT_BLOCK_ON: tuple[str, ...] = ("ERROR",)
DEFAULT_WARN_ON: tuple[str, ...] = ("WARNING",)


def policy_verdicts(tools: list[dict], findings: list[Finding],
                    block_on: tuple[str, ...] = DEFAULT_BLOCK_ON,
                    warn_on: tuple[str, ...] = DEFAULT_WARN_ON) -> list[dict]:
    """把告警按「工具」聚合成 BLOCK / WARN / PASS 三级裁决。

    **这是静态分析给出的处置建议，不是运行时拦截。** MCP Shield 不在 Agent 的
    调用路径上，它回答的是「这个工具该不该被信任、该以什么级别上报」，由集成方
    决定接到 CI 门禁、MCP 客户端加载前的准入检查，还是 SIEM 工单流。

    block_on / warn_on 里的元素既可以是严重度（ERROR / WARNING），也可以是
    规则号（MS-003），方便使用者把「描述走私 TAG」单列为硬阻断项。

    兜底规则：**只要命中过任何一条规则，最低也是 WARN**。PASS 的含义是
    「这个工具完全没有命中任何规则」，绝不用来表示「我们没看懂」。

    返回按发现顺序排列的列表，每项形如：
      {"tool", "file", "line", "verdict", "rules_hit", "max_severity"}
    """
    seen: dict[tuple[str, str], dict] = {}
    order: list[tuple[str, str]] = []

    def _entry(file: str, tool: str, line: int) -> dict:
        key = (file, tool)
        if key not in seen:
            seen[key] = {"tool": tool, "file": file, "line": line,
                         "rules_hit": [], "block": False, "warn": False,
                         "max_severity": None}
            order.append(key)
        return seen[key]

    for t in tools:
        _entry(t.get("file") or "", t.get("name") or "", t.get("line") or 0)

    for f in findings:
        e = _entry(f.file, f.tool, f.line)
        if f.rule_id not in e["rules_hit"]:
            e["rules_hit"].append(f.rule_id)
        if f.severity == "ERROR":
            e["max_severity"] = "ERROR"
        elif e["max_severity"] is None:
            e["max_severity"] = "WARNING"
        hit = f.severity in block_on or f.rule_id in block_on
        if hit:
            e["block"] = True
        elif f.severity in warn_on or f.rule_id in warn_on:
            e["warn"] = True

    out: list[dict] = []
    for key in order:
        e = seen[key]
        blocked = e.pop("block")
        warned = e.pop("warn")
        # 底线：只要命中过任何规则，最低也是 WARN。
        # 这样即便使用者用 --block-on 只挑某几条硬阻断，其余有告警的工具也不会
        # 显示成 PASS —— 一个「有 6 条 ERROR 却写着 PASS」的工具是危险的误导。
        if blocked:
            verdict = "BLOCK"
        elif warned or e["rules_hit"]:
            verdict = "WARN"
        else:
            verdict = "PASS"
        out.append({"tool": e["tool"], "file": e["file"], "line": e["line"],
                    "verdict": verdict, "rules_hit": sorted(e["rules_hit"]),
                    "max_severity": e["max_severity"]})
    return out


def policy_summary(verdicts: list[dict]) -> dict:
    """三级裁决的计数汇总。"""
    out = {"BLOCK": 0, "WARN": 0, "PASS": 0, "total": len(verdicts)}
    for v in verdicts:
        if v["verdict"] in out:
            out[v["verdict"]] += 1
    return out


def render_console(findings: list[Finding], tools: list[dict], scanned: int,
                   failed: int = 0, verdicts: list[dict] | None = None) -> None:
    icons = {"ERROR": "\033[91mERROR\033[0m", "WARNING": "\033[93mWARN \033[0m"}
    print("=" * 78)
    print(" MCP Shield · 静态扫描报告 (无依赖兜底扫描器)")
    print("=" * 78)
    print(f" 扫描文件: {scanned}    发现工具: {len(tools)}    告警总数: {len(findings)}")
    if failed:
        print(f"\033[91m 解析失败: {failed} 个文件 —— 这些文件的内容【未被检查】，不计入以上结论\033[0m")
    if findings:
        by_rule: dict[str, int] = {}
        for f in findings:
            by_rule[f.rule_id] = by_rule.get(f.rule_id, 0) + 1
        print(" 告警分布: " + "  ".join(f"{k}×{v}" for k, v in sorted(by_rule.items())))
    print("-" * 78)
    current = None
    for f in sorted(findings, key=lambda x: (x.file, x.line, x.rule_id)):
        if f.file != current:
            current = f.file
            file_findings = [x for x in findings if x.file == current]
            hit_rules = sorted({x.rule_id for x in file_findings})
            print(f"\n\033[96m{current}\033[0m")
            print(f"  命中规则: {', '.join(hit_rules)}  （共 {len(file_findings)} 条告警）")
        print(f"\n  {f.line:>4} │ {icons.get(f.severity, f.severity)} "
              f"[{f.rule_id}] {f.rule_name}")
        print(f"       │ tool={f.tool}  attack={f.attack}  {f.owasp_llm}")
        print(f"       │ {f.detail}")
        if f.snippet:
            print(f"       │ 源码: {f.snippet}")
        for cp in f.concealed_codepoints[:6]:
            print(f"       │   隐藏字符 {cp['codepoint']} ({cp['name']}) {cp['char_repr']}")
        if len(f.concealed_codepoints) > 6:
            print(f"       │   ... 另有 {len(f.concealed_codepoints) - 6} 个隐藏字符")
    if verdicts:
        by = policy_summary(verdicts)
        print("\n" + "-" * 78)
        print(" 策略裁决（静态分析给出的处置建议，非运行时拦截）")
        print(f"   BLOCK {by['BLOCK']}    WARN {by['WARN']}    PASS {by['PASS']}    共 {by['total']} 个工具")
        for v in verdicts:
            mark = {"BLOCK": "\033[91mBLOCK\033[0m", "WARN": "\033[93mWARN \033[0m",
                    "PASS": "\033[92mPASS \033[0m"}[v["verdict"]]
            rules = ",".join(v["rules_hit"]) if v["rules_hit"] else "-"
            print(f"   {mark}  {v['tool']:<18} {rules}")
    print("\n" + "=" * 78)


def render_sarif(findings: list[Finding], target: str,
                 verdicts: list[dict] | None = None) -> dict:
    vmap = {(v["file"], v["tool"]): v["verdict"] for v in (verdicts or [])}
    rules_def = []
    seen = set()
    for f in findings:
        if f.rule_id in seen:
            continue
        seen.add(f.rule_id)
        rules_def.append({
            "id": f.rule_id,
            "name": f.rule_name,
            "shortDescription": {"text": f.rule_name},
            "defaultConfiguration": {"level": "error" if f.severity == "ERROR" else "warning"},
            "properties": {"attack": f.attack, "owasp-llm": f.owasp_llm, "tags": ["mcp", "agent-security"]},
        })
    results = [{
        "ruleId": f.rule_id,
        "level": "error" if f.severity == "ERROR" else "warning",
        "message": {"text": f"[{f.rule_id}] {f.rule_name} | tool={f.tool} | {f.detail}"},
        "locations": [{
            "physicalLocation": {
                "artifactLocation": {"uri": f.file.replace("\\", "/")},
                "region": {"startLine": f.line},
            }
        }],
        "partialFingerprints": {"mcpShield/v1": f.fingerprint},
        "properties": {"mcpShieldVerdict": vmap.get((f.file, f.tool), "PASS")},
    } for f in findings]
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "MCP-Shield",
                "informationUri": "https://github.com/ATH-hacker/mcp-shield",
                "version": __version__,
                "rules": rules_def,
            }},
            "artifacts": [{"location": {"uri": target.replace("\\", "/")}}],
            "results": results,
        }],
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="MCP Shield 静态扫描器")
    ap.add_argument("target", help="待扫描文件或目录")
    ap.add_argument("--json", dest="json_out", help="输出 JSON 报告")
    ap.add_argument("--sarif", dest="sarif_out", help="输出 SARIF 报告")
    ap.add_argument("--quiet", action="store_true", help="仅输出 JSON/SARIF，不打印控制台报告")
    ap.add_argument("--block-on", default=None, metavar="LIST",
                    help="触发 BLOCK 的严重度或规则号，逗号分隔（默认 ERROR）")
    ap.add_argument("--warn-on", default=None, metavar="LIST",
                    help="触发 WARN 的严重度或规则号，逗号分隔（默认 WARNING）")
    ap.add_argument("--version", action="version", version=f"MCP-Shield {__version__}")
    args = ap.parse_args()

    targets = iter_targets(args.target)
    if not targets:
        print(f"[!] 目标下没有可扫描的文件: {args.target}", file=sys.stderr)
        return 2
    all_findings: list[Finding] = []
    all_tools: list[dict] = []
    errors: list[str] = []
    for t in targets:
        fs, ts = scan_file(t, errors)
        all_findings.extend(fs)
        all_tools.extend(ts)

    def _sel(raw, default):
        if not raw:
            return default
        parts = tuple(p.strip() for p in raw.split(",") if p.strip())
        return parts or default

    block_on = _sel(args.block_on, DEFAULT_BLOCK_ON)
    warn_on = _sel(args.warn_on, DEFAULT_WARN_ON)
    verdicts = policy_verdicts(all_tools, all_findings, block_on=block_on, warn_on=warn_on)

    if not args.quiet:
        render_console(all_findings, all_tools, len(targets), failed=len(errors),
                       verdicts=verdicts)
        if errors:
            print("\n 以下文件未能解析，其内容未被检查：")
            for e in errors:
                print(f"   ! {e}")

    if args.json_out:
        payload = {
            "scanner": "MCP-Shield",
            "version": __version__,
            "target": args.target,
            "files_scanned": len(targets),
            "tools_discovered": all_tools,
            "summary": {
                "total": len(all_findings),
                "by_rule": {r: sum(1 for f in all_findings if f.rule_id == r)
                            for r in sorted({f.rule_id for f in all_findings})},
                "by_severity": {s: sum(1 for f in all_findings if f.severity == s)
                                for s in ("ERROR", "WARNING")},
            },
            "policy": {
                "block_on": list(block_on),
                "warn_on": list(warn_on),
                "summary": policy_summary(verdicts),
                "verdicts": verdicts,
            },
            "findings": [asdict(f) for f in all_findings],
        }
        with open(args.json_out, "w", encoding="utf-8") as f:
            json.dump(payload, f, ensure_ascii=False, indent=2)
        if not args.quiet:
            print(f"[+] JSON 报告已写入: {args.json_out}")

    if args.sarif_out:
        with open(args.sarif_out, "w", encoding="utf-8") as f:
            json.dump(render_sarif(all_findings, args.target, verdicts=verdicts),
                      f, ensure_ascii=False, indent=2)
        if not args.quiet:
            print(f"[+] SARIF 报告已写入: {args.sarif_out}")

    # 退出码契约（README 与 tests 都依赖它）：
    #   0 = 扫描完成，无 ERROR 级告警
    #   1 = 扫描完成，存在 ERROR 级告警
    #   2 = 扫描未能完成（文件读不了 / 解析不了）—— 绝不能被当成「干净」
    if errors:
        return 2
    return 1 if any(f.severity == "ERROR" for f in all_findings) else 0


if __name__ == "__main__":
    sys.exit(main())
