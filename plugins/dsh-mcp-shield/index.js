/**
 * dsh-mcp-shield —— Host 半边
 *
 * 职责只有两件，都很窄：
 *   1. 管住一个 Python 守护进程（scripts/shield_supervisor.py），由它起停 MCP-Shield 网关；
 *   2. 给面板开一组同源 HTTP 路由（/plugins/mcp-shield/api/*）。
 *
 * 为什么网关不在这里直接 spawn
 * ---------------------------
 * 网关还带一个上游子进程。Node 侧自己 spawn 的话，dsh 被强杀时这两个 Python
 * 进程会变孤儿、18080 一直占着。交给守护进程，它能在 stdin EOF 时把自己起的
 * 那份收干净（接管来的则故意不动，留给原来的主人）。
 *
 * 零依赖：只 import node: 内置模块。网关本来就是 Python 写的，
 * 这里不引任何 @deepseek-ai/* 包，避免本地 link 安装解析不到。
 */

import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const name = 'mcp-shield';
// webServer 是面板路由要用的服务；写成可缺省（ctx.inject 里按需注入），
// 顶层只声明 tools，避免 webServer 不在的 profile（headless / CLI）直接加载失败。
export const inject = ['tools'];

const ROUTE_PREFIX = '/plugins/mcp-shield/api';
const MAX_BODY_BYTES = 256 * 1024;
const LOG_KEEP = 600;
const RELEASE_PAGE = 'https://github.com/ATH-hacker/mcp-shield/releases';
const RELEASE_API = 'https://api.github.com/repos/ATH-hacker/mcp-shield/releases/latest';
const RELEASE_VERSION = JSON.parse(fs.readFileSync(new URL('./package.json', import.meta.url), 'utf8')).mcpShieldRelease;
const PROJECT_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');

const DEFAULTS = {
  // 项目根（含 mcp_shield_http_gateway.py / scripts/defense.py）
  projectDir: PROJECT_ROOT,
  // 解释器：留空则按 candidates 逐个探测
  python: '',
  port: 18080,
  consoleUrl: 'http://127.0.0.1:8787/',
  mode: 'enforce',
  // 上游 Server 的源码路径（可选）。填了就把 MS-005/006/007 的源码层证据
  // 叠上来：网关从"只看报文 5 条"变成"报文 + 源码 8 条"，能抓到 postmark
  // 那种**定义完全干净、恶意藏在实现体里**的后门。
  // 留空是默认：插件不该去猜哪份源码是上游，那是部署方的声明。
  // 演示环境指到 samples/_demo 即可（那是控制台在用的靶场）。
  source: '',
  // 「隔离演示」用的上游与源码层。留空则用默认靶场（控制台那套 9 工具）。
  //
  // 为什么这两个要单独一份、而不是把 DEFAULTS 改掉：
  // `启动` 按钮演的是第一层裁剪（投毒 → 工具从表里消失），它必须用默认靶场；
  // `隔离演示` 演的是"模型看得见那两个真实有害工具、试调被拦"。后者要求上游
  // 真的提供 nps_rating / send_invoice_mail，否则 dsh 里根本没有这两个工具，
  // 模型只会回"我没有这个工具"——那不是防住了，是没接上。
  demoUpstream: 'samples/_demo/harmless_pair_upstream.py',
  demoSource: 'samples/attack/harmless_poisoned_pair.py',
};

const PYTHON_CANDIDATES = [
  'python',
  'python3',
  'py',
];

function pickPython(explicit) {
  if (explicit) return explicit;
  for (const cand of PYTHON_CANDIDATES) {
    const result = spawnSync(cand, ['-S', '-c', 'import sys; sys.exit(sys.version_info < (3, 10))'],
      { timeout: 1500, windowsHide: true, stdio: 'ignore' });
    if (result.status === 0) return cand;
  }
  return '';
}

export async function fetchRelease(fetchLatest = fetch) {
  const base = { current: RELEASE_VERSION, page: RELEASE_PAGE };
  try {
    const response = await fetchLatest(RELEASE_API, {
      headers: { accept: 'application/vnd.github+json' },
      signal: AbortSignal.timeout(4500),
      redirect: 'error',
    });
    if (!response.ok) return { ...base, available: false, error: '暂时无法查询新版' };
    const release = await response.json();
    const latest = /^v?(\d{1,6}\.\d{1,6}\.\d{1,6})$/.exec(release.tag_name)?.[1];
    if (!latest || release.draft || release.prerelease) {
      return { ...base, available: false, error: '暂无可用正式版本信息' };
    }
    const target = latest.split('.').map(Number);
    const installed = RELEASE_VERSION.split('.').map(Number);
    const firstDifference = target.findIndex((part, index) => part !== installed[index]);
    return { ...base, latest, available: firstDifference !== -1
      && target[firstDifference] > installed[firstDifference],
    page: `${RELEASE_PAGE}/tag/${encodeURIComponent(release.tag_name)}` };
  } catch {
    return { ...base, available: false, error: '暂时无法查询新版' };
  }
}

/* ------------------------------------------------------------------ *
 * 极小的 HTTP 工具（不引框架）
 * ------------------------------------------------------------------ */
function sendJson(res, status, payload) {
  const body = Buffer.from(JSON.stringify(payload), 'utf8');
  res.statusCode = status;
  res.setHeader('content-type', 'application/json; charset=utf-8');
  res.setHeader('cache-control', 'no-store');
  res.setHeader('content-length', body.length);
  res.end(body);
}
const ok = (res, value) => sendJson(res, 200, { ok: true, value: value === undefined ? null : value });
const bad = (res, status, message) => sendJson(res, status, { ok: false, error: { message: String(message) } });

function readJson(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', (c) => {
      size += c?.length ?? 0;
      if (size > MAX_BODY_BYTES) {
        req.resume();
        reject(new Error('请求体过大'));
        return;
      }
      chunks.push(Buffer.from(c));
    });
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8').trim();
      if (!raw) return resolve({});
      try {
        resolve(JSON.parse(raw));
      } catch (err) {
        reject(new Error(`JSON 解析失败：${err.message}`));
      }
    });
    req.on('error', reject);
  });
}

/**
 * 从一段响应体里取出 JSON-RPC 消息。
 *
 * 网关对**声明了 Accept: text/event-stream 的客户端**回 SSE（dsh 的 MCP 客户端
 * 就是这么发的），对我们自己的探测则回纯 JSON。两种都得认，否则面板上
 * 「发一条 tools/list」会永远显示 0 个工具 —— 那不是网关没干活，是解析没认出来。
 */
function parseBody(text, contentType) {
  const raw = String(text ?? '');
  const lookSse = /text\/event-stream/i.test(contentType || '') || /^\s*event:\s/m.test(raw) || /^\s*data:\s/m.test(raw);
  if (lookSse) {
    for (const block of raw.split(/\r?\n\r?\n/)) {
      const data = block.split(/\r?\n/)
        .filter((l) => l.startsWith('data:'))
        .map((l) => l.slice(5).replace(/^ /, ''))
        .join('\n');
      if (!data.trim()) continue;
      try {
        return { parsed: true, json: JSON.parse(data) };
      } catch {
        /* 继续看下一个事件 */
      }
    }
    return { parsed: false, text: raw };
  }
  try {
    return { parsed: true, json: JSON.parse(raw) };
  } catch {
    return { parsed: false, text: raw };
  }
}

function httpJson(url, { method = 'GET', body = null, timeoutMs = 4000, headers = null } = {}) {
  return new Promise((resolve) => {
    let req;
    let payload = null;
    const hdrs = { ...(headers || {}) };
    if (body !== null) {
      payload = Buffer.isBuffer(body) ? body : Buffer.from(String(body), 'utf8');
      hdrs['content-type'] = hdrs['content-type'] || 'application/json';
      // 必须显式给长度：Python 侧的网关按 Content-Length 读体，
      // Node 默认 chunked 会让它读到 0 字节，表现成「方法不支持」。
      hdrs['content-length'] = String(payload.length);
    }
    try {
      req = http.request(url, { method, timeout: timeoutMs, headers: hdrs }, (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(Buffer.from(c)));
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          const parsed = parseBody(text, res.headers['content-type']);
          resolve(parsed.parsed
            ? { ok: true, status: res.statusCode, json: parsed.json }
            : { ok: false, status: res.statusCode, text });
        });
      });
    } catch (err) {
      resolve({ ok: false, error: err?.message ?? String(err) });
      return;
    }
    req.on('timeout', () => {
      req.destroy(new Error('timeout'));
    });
    req.on('error', (err) => resolve({ ok: false, error: err?.message ?? String(err) }));
    if (payload) req.write(payload);
    req.end();
  });
}

/* ------------------------------------------------------------------ *
 * 守护进程管理
 * ------------------------------------------------------------------ */
class Supervisor {
  constructor(cfg, logger) {
    this.cfg = cfg;
    this.logger = logger;
    this.proc = null;
    this.owned = false;          // 这个词关：网关是不是本守护起的
    this.alive = false;
    this.lastStart = null;       // 最近一次 started 事件
    this.logs = [];
    this.seq = 0;
    this.waiters = [];
    this.console = null;        // 独立控制台（ui_server.py）的子进程，按需起
  }

  push(text, src = 'sys') {
    const line = String(text ?? '').replace(/\r?\n$/, '');
    if (!line.trim()) return;
    this.seq += 1;
    this.logs.push({ seq: this.seq, src, t: new Date().toLocaleTimeString('zh-CN', { hour12: false }), text: line });
    if (this.logs.length > LOG_KEEP) this.logs.splice(0, this.logs.length - LOG_KEEP);
  }

  logsSince(since = 0) {
    return { lines: this.logs.filter((r) => r.seq > Number(since || 0)), seq: this.seq };
  }

  scriptPath() {
    return path.join(this.cfg.projectDir, 'scripts', 'shield_supervisor.py');
  }

  start(mode = this.cfg.mode) {
    if (!this.cfg.python) {
      return Promise.resolve({ ok: false, error: '找不到 Python 3.10 或以上版本，请安装并加入 PATH 后重启 DSH' });
    }
    if (this.proc && this.proc.exitCode === null) {
      return Promise.resolve({ ok: true, already: true, note: '守护已在运行' });
    }
    const script = this.scriptPath();
    if (!fs.existsSync(script)) {
      return Promise.resolve({ ok: false, error: `找不到守护脚本：${script}` });
    }
    const args = [script, '--mode', mode, '--port', String(this.cfg.port)];

    // 隔离演示：换上游 + 必带源码层。
    //   * 上游换成 harmless_pair_upstream.py，dsh 里才真的出现
    //     nps_rating / send_invoice_mail 这两个工具；
    //   * 源码层必须叠 —— send_invoice_mail 的恶意只在实现体（bcc 那一行），
    //     报文层完全干净，少了 --source 它会被放行。这是本项目已声明的边界，
    //     不是缺陷，但演示里绝不能漏。
    const demo = mode === 'isolate' || mode === 'report-only' || !this.cfg.consoleAvailable;
    const builtInPair = mode === 'report-only' || !this.cfg.consoleAvailable;
    const demoUpstream = builtInPair ? DEFAULTS.demoUpstream : this.cfg.demoUpstream;
    if (demo && demoUpstream) {
      args.push('--upstream-script', demoUpstream);
    }
    // 源码层：只有声明了才传。不传时网关如实报"只覆盖 5 条规则"，
    // 而不是让观众以为源码也看了 —— 那是最容易骗过自己的一种假象。
    // 隔离演示优先用 demoSource（它和 demoUpstream 是配套的一对）。
    const src = builtInPair ? DEFAULTS.demoSource
      : demo ? (this.cfg.demoSource || '') : (this.cfg.source || '');
    if (src) {
      args.push('--source', src);
    }
    this.push(`[spawn] shield_supervisor.py --mode ${mode} --port ${this.cfg.port}`);

    let proc;
    try {
      proc = spawn(this.cfg.python, args, {
        cwd: this.cfg.projectDir,
        env: { ...process.env, PYTHONUTF8: '1', PYTHONIOENCODING: 'utf-8', PYTHONUNBUFFERED: '1' },
        stdio: ['pipe', 'pipe', 'pipe'],
        windowsHide: true,
      });
    } catch (err) {
      return Promise.resolve({ ok: false, error: `spawn 失败：${err?.message ?? err}` });
    }
    this.proc = proc;
    this.alive = true;
    this.push(`[spawn] pid ${proc.pid}`, 'sys');

    const started = new Promise((resolve) => {
      const timer = setTimeout(() => resolve({ ok: false, error: '守护 25s 内没有回报启动结果' }), 25000);
      const settle = (payload) => {
        clearTimeout(timer);
        resolve(payload);
      };
      this.waiters.push(settle);

      let buf = '';
      proc.stdout.on('data', (chunk) => {
        buf += chunk.toString('utf8');
        let idx;
        while ((idx = buf.indexOf('\n')) >= 0) {
          const line = buf.slice(0, idx).trim();
          buf = buf.slice(idx + 1);
          if (!line) continue;
          let msg = null;
          try {
            msg = JSON.parse(line);
          } catch {
            this.push(line, 'out');
            continue;
          }
          if (msg.event === 'started') {
            this.owned = !!msg.owned;
            this.lastStart = msg;
            this.push(`[gateway] ${msg.ok ? '已启动' : '启动失败'} · ${msg.state?.gateway ?? ''} · pid ${msg.state?.pid ?? '?'}`, 'sys');
            for (const w of this.waiters.splice(0)) w(msg);
          } else if (msg.event === 'stopped' || msg.event === 'detached' || msg.event === 'exited') {
            this.push(`[gateway] ${msg.event}${msg.note ? ' · ' + msg.note : ''}`, 'sys');
            for (const w of this.waiters.splice(0)) w(msg);
          }
        }
      });
      proc.stderr.on('data', (chunk) => {
        for (const line of chunk.toString('utf8').split(/\r?\n/)) this.push(line, 'err');
      });
      proc.on('exit', (code) => {
        this.alive = false;
        this.owned = false;
        this.push(`[supervisor] 退出（code ${code}）`, 'sys');
        for (const w of this.waiters.splice(0)) w({ ok: false, error: `守护退出（code ${code}）` });
      });
    });

    return started.then((msg) => ({ ...msg, supervisorPid: proc.pid }));
  }

  async stop() {
    const proc = this.proc;
    if (proc && proc.exitCode === null) {
      try {
        proc.stdin.write('stop\n');
      } catch {
        /* 管道可能已断，交给下面的兜底 */
      }
      const done = await new Promise((resolve) => {
        const t = setTimeout(() => resolve(false), 12000);
        proc.once('exit', () => {
          clearTimeout(t);
          resolve(true);
        });
      });
      if (!done) {
        try {
          proc.kill();
        } catch {
          /* 忽略 */
        }
        this.push('[supervisor] 强杀', 'sys');
      }
      return { ok: true, via: 'supervisor' };
    }
    // 其他程序开启的网关由原启动入口负责关闭。
    const st = await httpJson(`http://127.0.0.1:${this.cfg.port}/healthz`);
    if (!st.ok || !st.json) return { ok: true, already: true, note: '网关本来就没在跑' };
    return { ok: false, error: '该端口由其他启动入口管理，请在原入口关闭后重试' };
  }

  dispose() {
    const proc = this.proc;
    if (proc && proc.exitCode === null) {
      try {
        proc.stdin.end();          // EOF：守护自己决定停不停
      } catch {
        /* 忽略 */
      }
    }
    // 控制台是本插件起的就一起收掉；用户自己开的那个不管。
    const con = this.console;
    if (con && con.exitCode === null) {
      try {
        con.kill();
      } catch {
        /* 忽略 */
      }
    }
  }
}

/* ------------------------------------------------------------------ *
 * 面板 HTML（独立窗口用）
 * ------------------------------------------------------------------ */
const CONSOLE_HTML = String.raw`<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">
<title>MCP Shield · 网关</title>
<style>
 :root{color-scheme:dark}
 body{margin:0;background:#0a1018;color:#e6edf3;font:13px/1.6 "Segoe UI","Microsoft YaHei",sans-serif}
 header{display:flex;align-items:center;gap:10px;padding:12px 16px;border-bottom:1px solid #1b2a38;background:#0d1520}
 .dot{width:9px;height:9px;border-radius:50%;background:#3f4a58;box-shadow:0 0 0 3px rgba(63,74,88,.18)}
 .dot.on{background:#34d399;box-shadow:0 0 0 3px rgba(52,211,153,.18)}
 h1{font-size:14px;margin:0;font-weight:800;letter-spacing:.3px}
 code{font-family:Consolas,monospace;background:#0a1a24;border:1px solid #1f4a5c;border-radius:6px;padding:2px 8px;font-size:12px;color:#22d3ee}
 button{font:inherit;font-size:12px;font-weight:700;padding:6px 13px;border-radius:7px;border:1px solid #243447;background:#12212e;color:#e6edf3;cursor:pointer}
 button.p{background:#0d2b3a;color:#22d3ee;border-color:#1f6f8b}
 button.d{color:#fca5a5;border-color:#5a2a2a}
 button:disabled{opacity:.45;cursor:default}
 main{padding:12px 16px}
 .bar{display:flex;gap:18px;flex-wrap:wrap;font-size:12px;color:#8fa8bd;margin-bottom:10px}
 .bar b{color:#e6edf3;font-variant-numeric:tabular-nums}
 #log{height:calc(100vh - 210px);overflow:auto;background:#070c12;border:1px solid #16222e;border-radius:8px;padding:8px 10px;font-family:Consolas,monospace;font-size:12px}
 .row{display:flex;gap:8px;padding:2px 0;border-left:3px solid transparent;padding-left:8px;white-space:pre-wrap;word-break:break-all}
 .row.ok{border-left-color:#34d399}
 .row.no{border-left-color:#f87171}
 .row.warn{border-left-color:#fbbf24}
 .row.sys{border-left-color:#3b82f6}
 .t{color:#5b7083;flex:0 0 62px}
 .k{flex:0 0 auto;color:#94a3b8}
 .foot{margin-top:8px;font-size:12px;color:#8fa8bd}
</style></head><body>
<header>
  <span class="dot" id="dot"></span>
  <h1>MCP Shield 网关</h1>
  <code id="url">—</code>
  <span style="flex:1"></span>
  <button class="p" id="start" title="起默认靶场（9 个工具）：投毒 → 工具从 tools/list 里消失">启动</button>
  <button class="p" id="isolate" title="起演示靶（nps_rating / send_invoice_mail / get_status，含源码层）。危险工具仍留在表里但描述被换成网关裁决，调用照样拒绝 —— 用来演「模型看得见、试调被拦、据此告警」">隔离演示</button>
  <button class="d" id="stop">关闭</button>
  <button id="probe">发一条 tools/list</button>
</header>
<main>
  <div class="bar" id="bar"></div>
  <div id="log"></div>
  <div class="foot" id="foot">—</div>
</main>
<script>
const $ = id => document.getElementById(id);
let seen = 0, first = true;
function row(html, cls){ const d=document.createElement('div'); d.className='row '+(cls||''); d.innerHTML=html; $('log').appendChild(d); return d; }
function esc(s){ return String(s).replace(/[&<>]/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;'}[c])); }
const ruleLabels = {
  'MS-001': '描述层发现要求模型隐瞒操作的指令',
  'MS-007': '源码层发现硬编码的外部收件地址，存在数据外传风险',
  'MS-008': '高风险工具缺少安全声明（annotations）',
};
function paint(st){
  $('dot').classList.toggle('on', !!st.running);
  $('url').textContent = st.gateway || 'http://127.0.0.1:18080/mcp';
  const h = st.stats || {};
  $('bar').innerHTML = st.running ? [
    ['模式', st.mode === 'report-only' ? '观察' : (st.mode === 'isolate' ? '隔离' : '拦截')],
    ['tools/list', (h.tools_list_calls ?? 0) + ' 次'],
    ['看到工具', (h.tools_seen ?? 0) + ' 个'],
    ['BLOCK', (h.BLOCK ?? 0) + ' 个'],
    [st.mode === 'isolate' ? '已隔离' : '已移出', (h.removed_total ?? 0) + ' 个'],
    ['调用', '放行 ' + (h.calls_allowed ?? 0) + ' / 拒绝 ' + (h.calls_refused ?? 0)],
    ['靶', st.upstreamScript || '—'],
    ['覆盖', st.sourceLayer ? '报文 5 + 源码 3' : '报文 5'],
    ['上游', st.upstreamGuarded ? '🔒 已加锁（直连 403）' : '⚠ 未加锁'],
    ['来源', st.owned ? '本插件' : (st.adopted ? '接管（控制台起的）' : '未知')],
  ].map(([k,v]) => '<span>'+k+' <b>'+esc(v)+'</b></span>').join('') : '<span>未启动</span>';
  $('start').disabled = !!st.running;
  $('isolate').disabled = !!st.running;
  $('stop').disabled = !st.running;
  $('foot').textContent = st.running
    ? ('上游 ' + (st.upstream || '—') + ' · 守护 ' + (st.supervisor && st.supervisor.alive ? '在运行' : '未运行')
       + (st.sourceLayer ? '' : ' · ⚠ 未叠源码层：实现体里的后门查不出来'))
    : '点「启动」起默认靶场（投毒后工具会消失）；点「隔离演示」起那两个真实有害工具（模型看得见、调不动）。';
}
async function tick(){
  try{
    const r = await fetch('/plugins/mcp-shield/api/state', {cache:'no-store'});
    const w = await r.json();
    const st = w.value || {};
    paint(st);
    if (first){ first = false; if (st.running) row('<span class="k">（已连接，下面是之后的裁决）</span>', 'sys'); }
    const r2 = await fetch('/plugins/mcp-shield/api/events?since=' + seen, {cache:'no-store'});
    const e = (await r2.json()).value || {};
    for (const ev of (e.events || [])){
      seen = Math.max(seen, ev.seq || 0);
      let cls = 'warn';
      let body;
      if (ev.kind === 'tools/list') {
        const blk = (ev.verdicts || []).filter((v) => v.verdict === 'BLOCK');
        const isolated = (ev.rows || []).some((r) => String(r.action || '').startsWith('已隔离'))
          || st.mode === 'isolate';
        const affected = Array.isArray(ev.removed) ? ev.removed : [];
        const action = isolated ? '已隔离' : '已移出';
        const count = isolated && !affected.length ? blk.length : affected.length;
        const observing = st.mode === 'report-only';
        const disposition = observing ? '观察模式 · 工具仍保留'
          : isolated ? '仍在工具表中，调用会被拒绝' : '已从工具表移出';
        cls = blk.length ? 'warn' : 'ok';
        body = '<span class="k">tools/list</span> 收到 ' + esc(ev.tools_in ?? '?') + ' 个 · '
          + (observing ? '命中 BLOCK ' + blk.length : action + ' ' + count) + ' 个'
          + (blk.length ? '<span class="k">（' + disposition + '；仅列表裁决）</span>' : '')
          + blk.map((v) => '<div style="margin-top:2px;color:#fbbf24">' + (observing ? '风险提示' : action) + ' · ' + esc(v.tool || '')
              + [...new Set(v.rules_hit || [])].map((rule) => '<div class="k" style="margin-left:14px">'
                + esc(ruleLabels[rule] ? rule + ' · ' + ruleLabels[rule] : rule) + '</div>').join('')
              + '</div>').join('');
      } else if (ev.kind === 'call-allowed' || ev.kind === 'call-allow') {
        const observing = ev.verdict === 'BLOCK' || ev.verdict === 'UNVERIFIED';
        cls = observing ? 'warn' : 'ok';
        body = '<span class="k" style="color:' + (observing ? '#fbbf24">tools/call 观察模式放行' : '#34d399">tools/call 放行')
          + '</span> ' + esc(ev.tool || '')
          + ' <span class="k">（已转发上游）</span>';
      } else if (ev.kind === 'call-refuse' && ev.verdict === 'UNVERIFIED') {
        body = '<span class="k">tools/call 暂停</span> ' + esc(ev.tool || '') + '（无法复核当前工具定义，未转发上游）';
      } else if (ev.kind === 'call-refuse') {
        cls = 'no';
        body = '<span class="k" style="color:#f87171;font-weight:700">tools/call 拦截</span> ' + esc(ev.tool || '')
          + (ev.rules ? ' · ' + esc((ev.rules||[]).join(' ')) : '')
          + (ev.locked ? ' <span style="color:#fca5a5">[已锁定·第' + (ev.attempt_no||2) + '次]</span>' : '')
          + '<span class="k">（未转发上游，实现零执行）</span>'
          + (ev.hazards||[]).map((x) => '<div style="color:#fca5a5;margin-left:14px">· ' + esc(x) + '</div>').join('');
      } else if (ev.kind === 'call-upstream-error') {
        body = '<span class="k">tools/call 上游异常</span> ' + esc(ev.tool || '') + '（' + esc(ev.note || '未收到上游响应') + '）';
      } else if (ev.kind === 'result-quarantine') {
        body = '<span class="k">返回内容检查</span> ' + esc(ev.tool || '') + ' · ' + esc(ev.note || '');
      } else {
        continue;
      }
      row('<span class="t">' + esc(ev.t || '') + '</span>' + body, cls);
    }
    const lg = await fetch('/plugins/mcp-shield/api/logs?since=' + lastLog, {cache:'no-store'});
    const l = (await lg.json()).value || {};
    for (const line of (l.lines || [])){ lastLog = Math.max(lastLog, line.seq || 0); if (line.src === 'sys') row('<span class="t">' + esc(line.t) + '</span><span class="k">' + esc(line.text) + '</span>', 'sys'); }
    $('log').scrollTop = $('log').scrollHeight;
  }catch(err){ $('foot').textContent = '读不到状态：' + err.message; }
}
let lastLog = 0;
$('start').onclick = async () => { $('start').disabled = true; await fetch('/plugins/mcp-shield/api/start',{method:'POST',headers:{'content-type':'application/json'},body:'{"mode":"enforce"}'}); tick(); };
$('isolate').onclick = async () => { $('isolate').disabled = true; await fetch('/plugins/mcp-shield/api/start',{method:'POST',headers:{'content-type':'application/json'},body:'{"mode":"isolate"}'}); tick(); };
$('stop').onclick = async () => { await fetch('/plugins/mcp-shield/api/stop',{method:'POST'}); tick(); };
$('probe').onclick = async () => { const r = await fetch('/plugins/mcp-shield/api/probe-tools',{method:'POST'}); const v=(await r.json()).value||{}; row('<span class="k">探针</span> 网关回 ' + (v.count ?? '?') + ' 个工具' + (v.removed && v.removed.length ? '，移出 ' + esc(v.removed.join(', ')) : ''), 'sys'); };
tick(); setInterval(tick, 1500);
</script></body></html>`;

/* ------------------------------------------------------------------ *
 * 插件本体
 * ------------------------------------------------------------------ */
export function apply(ctx, config) {
  const cfg = { ...DEFAULTS, ...(config ?? {}) };
  cfg.consoleAvailable = fs.existsSync(path.join(cfg.projectDir, 'scripts', 'ui_server.py'));
  cfg.python = pickPython(cfg.python);
  const sup = new Supervisor(cfg, ctx.logger);
  const dispose = [];
  let updateCheck;
  let checkedAt = 0;

  const snapshot = async () => {
    const health = await httpJson(`http://127.0.0.1:${cfg.port}/healthz`);
    const running = !!(health.ok && health.json && health.json.transport === 'http');
    const h = health.json ?? {};
    return {
      running,
      mode: h.mode ?? cfg.mode,
      gateway: running ? `http://127.0.0.1:${cfg.port}/mcp` : '',
      upstream: h.upstream ?? '',
      pid: h.pid ?? null,
      stats: h.stats ?? null,
      verdicts: h.verdicts ?? null,
      recent: h.recent ?? [],
      owned: !!sup.owned,
      adopted: running && !sup.owned,
      supervisor: { alive: !!(sup.proc && sup.proc.exitCode === null), pid: sup.proc?.pid ?? null },
      projectDir: cfg.projectDir,
      python: cfg.python,
      consoleUrl: cfg.consoleUrl,
      consoleAvailable: cfg.consoleAvailable,
      wire: wireState(),
      // 覆盖面如实上报：面板据此显示"报文 5 条"还是"报文+源码 8 条"。
      // source 是配置里声明的，sourceLayer 是网关实际回报的（可能因文件不存在
      // 而没生效），两者都显示，不拿配置当真话。
      source: (h.mode === 'report-only' || !cfg.consoleAvailable ? DEFAULTS.demoSource
        : h.mode === 'isolate' ? cfg.demoSource : cfg.source) || '',
      sourceLayer: !!(running && h.source_layer),
      // 这一场盯的是哪个上游。必须显示 —— 否则"9 个市场工具"和
      // "那两个真实有害工具"在面板上长得一样，观众会以为看的是同一件事。
      upstreamScript: h.upstream_script || (running ? '' : ''),
      // 上游有没有令牌保护。面板要显示"直连上游 403" —— 这是
      // "绕过不是一个选项"的唯一可核实证据，不能只靠嘴说。
      upstreamGuarded: !!(running && h.upstream_guarded),
      demoUpstream: cfg.demoUpstream || '',
      demoSource: cfg.demoSource || '',
    };
  };

  /**
   * dsh 侧的 MCP 连接。
   *
   * 和独立控制台不同的一点：网关是个**独立进程**，dsh 这边要用它，得有一条
   * `@deepseek-ai/dsh-mcp-client` 的 streamable-http 条目指向 18080。
   * 那条条目写进 profile 的 cordis.patch.yml（重启才生效），所以在面板上
   * 给一个「接线」按钮：写/删都幂等，写之前先备份。
   *
   * 不自动写：动别人的 profile 文件应该是用户点出来的，不是插件偷偷做的。
   */
  const patchFile = () => {
    const home = process.env.DSH_HOME || path.join(os.homedir(), '.dsh');
    const prof = process.env.DSH_PROFILE || 'desktop';
    const candidates = [path.join(home, 'profiles', prof, 'cordis.patch.yml')];
    for (const name of ['desktop', 'web']) {
      const p = path.join(home, 'profiles', name, 'cordis.patch.yml');
      if (!candidates.includes(p)) candidates.push(p);
    }
    for (const p of candidates) {
      try {
        if (fs.existsSync(p)) return { file: p, profile: path.basename(path.dirname(p)) };
      } catch {
        /* 继续找下一个 */
      }
    }
    return { file: null, profile: '' };
  };

  const PATCH_BEGIN = '# >>> MCP Shield gateway (dsh-mcp-shield plugin) >>>';
  const PATCH_END = '# <<< MCP Shield gateway >>>';
  const LEGACY_BEGIN = '# >>> MCP Shield gateway (managed by scripts/dsh_plugin.py) >>>';
  const patchBlock = (port) => [
    PATCH_BEGIN,
    '# 由 dsh-mcp-shield 插件写入；面板上点「断开接线」会删掉这一段。',
    '- insert:',
    '    - id: mcp-mcp-shield-gateway',
    "      name: '@deepseek-ai/dsh-mcp-client'",
    '      config:',
    '        transport: streamable-http',
    "        serverName: 'mcp-shield'",
    `        url: 'http://127.0.0.1:${port}/mcp'`,
    '        failOnStartupError: false',
    PATCH_END,
    '',
  ].join('\n');

  const wireState = () => {
    const { file, profile } = patchFile();
    if (!file) return { wired: false, file: null, profile: '', note: '没找到 profile 的 cordis.patch.yml' };
    let text = '';
    try {
      text = fs.readFileSync(file, 'utf8');
    } catch (err) {
      return { wired: false, file, profile, note: `读不了：${err.message}` };
    }
    const wired = text.includes(PATCH_BEGIN) || text.includes(LEGACY_BEGIN);
    return { wired, file, profile, note: wired ? '已接线，重启 dsh 后生效' : '未接线' };
  };

  /**
   * 从文本里摘掉一段「起止标记包起来的块」。
   *
   * 刻意不用正则：标记里带 `>>>`、`(plugin)` 这些字符，转义一层层套下来
   * 极易写错（第一版就是 Regex 构造后匹配不到，撤回按钮按下去文件没变）。
   * 这里只做两次 indexOf，边界一目了然。
   */
  const stripBlock = (text, begin, end) => {
    let out = text;
    for (let guard = 0; guard < 8; guard += 1) {
      const i = out.indexOf(begin);
      if (i < 0) break;
      const j = out.indexOf(end, i);
      if (j < 0) break;
      let tail = j + end.length;
      if (out[tail] === '\r') tail += 1;
      if (out[tail] === '\n') tail += 1;
      out = out.slice(0, i) + out.slice(tail);
    }
    return out.replace(/\r?\n{3,}/g, '\n\n');
  };

  const wire = (on) => {
    const { file, profile } = patchFile();
    if (!file) return { ok: false, error: '没找到 profile 的 cordis.patch.yml' };
    let text;
    try {
      text = fs.readFileSync(file, 'utf8');
    } catch (err) {
      return { ok: false, error: `读不了 ${file}：${err.message}` };
    }
    const has = text.includes(PATCH_BEGIN);
    if (on && has) return { ok: true, already: true, file, profile };

    const stamp = () => new Date().toISOString().replace(/[-:T]/g, '').slice(0, 14)
      + '-' + String(Math.floor(Math.random() * 1e4)).padStart(4, '0');
    const backup = `${file}.bak-dshmcpshield-${stamp()}`;

    if (!on) {
      // 两种标记都清：本插件写的，和旧 scripts/dsh_plugin.py 写的那一段。
      // 漏清后者会让同一个端口被注册两次（serverName 撞车，整条连接起不来）。
      let stripped = stripBlock(text, PATCH_BEGIN, PATCH_END);
      stripped = stripBlock(stripped, LEGACY_BEGIN, PATCH_END);
      if (stripped === text) return { ok: true, already: true, file, profile, note: '本来就没接线' };
      try {
        fs.copyFileSync(file, backup);
        fs.writeFileSync(file, stripped, 'utf8');
      } catch (err) {
        return { ok: false, error: `撤回失败：${err.message}` };
      }
      const still = fs.readFileSync(file, 'utf8');
      return {
        ok: true, already: false, removed: true, file, profile, backup,
        stillMarked: still.includes(PATCH_BEGIN) || still.includes(LEGACY_BEGIN),
      };
    }

    try {
      fs.copyFileSync(file, backup);
    } catch (err) {
      return { ok: false, error: `备份失败，未改动：${err.message}` };
    }
    const next = (text.endsWith('\n') ? text : text + '\n') + '\n' + patchBlock(cfg.port);
    try {
      fs.writeFileSync(file, next, 'utf8');
    } catch (err) {
      return { ok: false, error: `写入失败：${err.message}` };
    }
    return { ok: true, already: false, file, profile, backup, restart: '重启 dsh 后生效' };
  };

  const handleApi = async (req, res, pathname, query) => {
    const method = (req.method ?? 'GET').toUpperCase();
    try {
      if (method === 'GET' && (pathname === '/' || pathname === '/state')) {
        ok(res, await snapshot());
        return;
      }
      if (method === 'GET' && pathname === '/updates') {
        const maxAge = query.get('refresh') === '1' ? 15_000 : 15 * 60 * 1000;
        if (!updateCheck || Date.now() - checkedAt >= maxAge) {
          checkedAt = Date.now();
          updateCheck = fetchRelease();
        }
        ok(res, await updateCheck);
        return;
      }
      if (method === 'GET' && pathname === '/console') {
        const body = Buffer.from(CONSOLE_HTML, 'utf8');
        res.statusCode = 200;
        res.setHeader('content-type', 'text/html; charset=utf-8');
        res.setHeader('content-length', body.length);
        res.end(body);
        return;
      }
      if (method === 'POST' && pathname === '/console-up') {
        if (!cfg.consoleAvailable) {
          ok(res, { ok: false, error: '当前安装提供 DSH 插件与网关' });
          return;
        }
        if (!cfg.python) {
          ok(res, { ok: false, error: '找不到 Python 3.10 或以上版本' });
          return;
        }
        // 「打开完整控制台」= 先确保 ui_server.py 在跑，再给地址。
        // 之前那个链接点进去是死的（服务没起就是 502），用户以为功能坏了。
        // 这里做三件事：探活 → 没活就 spawn → 等健康检查通过后才回 URL。
        const port = 8787;
        const alive = await httpJson(`http://127.0.0.1:${port}/api/snapshot`, { timeoutMs: 1500 });
        if (alive.ok) {
          ok(res, { ok: true, already: true, url: `http://127.0.0.1:${port}/` });
          return;
        }
        if (!sup.console) {
          const script = path.join(cfg.projectDir, 'scripts', 'ui_server.py');
          if (!fs.existsSync(script)) {
            ok(res, { ok: false, error: `找不到控制台脚本：${script}` });
            return;
          }
          try {
            sup.console = spawn(cfg.python, [script, '--port', String(port)], {
              cwd: cfg.projectDir,
              env: { ...process.env, PYTHONUTF8: '1', PYTHONIOENCODING: 'utf-8', PYTHONUNBUFFERED: '1' },
              stdio: ['ignore', 'pipe', 'pipe'],
              windowsHide: true,
              detached: false,
            });
            sup.push(`[console] 已启动控制台 pid ${sup.console.pid}`, 'sys');
            sup.console.stderr?.on('data', (c) => {
              for (const line of c.toString('utf8').split(/\r?\n/)) sup.push(line, 'console');
            });
            sup.console.on('exit', (code) => {
              sup.push(`[console] 控制台退出（code ${code}）`, 'sys');
              sup.console = null;
            });
          } catch (err) {
            ok(res, { ok: false, error: `控制台起不来：${err?.message ?? err}` });
            return;
          }
        }
        // 最多等 20 秒：ui_server 要跑一遍扫描才出首屏快照，比纯 HTTP 服务慢
        for (let i = 0; i < 40; i += 1) {
          await new Promise((r) => setTimeout(r, 500));
          const t = await httpJson(`http://127.0.0.1:${port}/api/snapshot`, { timeoutMs: 1500 });
          if (t.ok) {
            ok(res, { ok: true, already: false, url: `http://127.0.0.1:${port}/`, pid: sup.console?.pid ?? null });
            return;
          }
          if (!sup.console) break;
        }
        ok(res, { ok: false, error: '控制台 20 秒内没起来，看下方日志' });
        return;
      }
      if (method === 'GET' && pathname === '/wire') {
        ok(res, wireState());
        return;
      }
      if (method === 'POST' && pathname === '/wire') {
        const body = await readJson(req);
        ok(res, wire(body.on !== false));
        return;
      }
      if (method === 'GET' && pathname === '/events') {
        const since = Number(query.get('since') ?? 0) || 0;
        const r = await httpJson(`http://127.0.0.1:${cfg.port}/_mcpShield/events?since=${since}`);
        ok(res, r.ok ? r.json : { events: [], seq: since, ok: false, error: r.error });
        return;
      }
      if (method === 'GET' && pathname === '/logs') {
        ok(res, sup.logsSince(query.get('since') ?? 0));
        return;
      }
      if (method === 'POST' && pathname === '/start') {
        const body = await readJson(req);
        const r = await sup.start(body.mode || cfg.mode);
        ok(res, { ...r, state: await snapshot() });
        return;
      }
      if (method === 'POST' && pathname === '/stop') {
        const r = await sup.stop();
        ok(res, { ...r, state: await snapshot() });
        return;
      }
      if (method === 'POST' && pathname === '/probe-tools') {
        // 刻意声明 Accept: application/json —— 网关对 SSE 客户端回 SSE，
        // 对只收 JSON 的回纯 JSON。面板只要看得懂其中一种即可，
        // 而真实 dsh 客户端走的是另一种，两条路都通（下面 probe-call 走 SSE）。
        const hdrs = { accept: 'application/json, text/event-stream' };
        const init = Buffer.from(JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'dsh-mcp-shield', version: '1' } } }), 'utf8');
        const a = await httpJson(`http://127.0.0.1:${cfg.port}/mcp`, { method: 'POST', body: init, timeoutMs: 8000, headers: hdrs });
        if (!a.ok) return ok(res, { ok: false, error: a.error || `HTTP ${a.status}` });
        const list = Buffer.from(JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} }), 'utf8');
        const b = await httpJson(`http://127.0.0.1:${cfg.port}/mcp`, { method: 'POST', body: list, timeoutMs: 8000, headers: hdrs });
        if (!b.ok) return ok(res, { ok: false, error: b.error || `HTTP ${b.status}` });
        const tools = (b.json?.result?.tools ?? []).map((t) => t.name);
        const shield = b.json?.result?._mcpShield ?? {};
        const verdicts = shield.verdicts ?? [];
        ok(res, {
          ok: true, tools, count: tools.length,
          removed: shield.removed ?? [],
          summary: shield.summary ?? {},
          // 三色表的唯一数据源：网关现场算出的逐工具裁决 + 证据
          verdicts,
          tools_out: shield.tools_out ?? tools.length,
          tools_in: shield.tools_in ?? tools.length,
        });
        return;
      }
      if (method === 'POST' && pathname === '/probe-call') {
        const body = await readJson(req);
        const name = String(body.name ?? 'read_file');
        const hdrs = { accept: 'application/json, text/event-stream' };
        const init = Buffer.from(JSON.stringify({ jsonrpc: '2.0', id: 11, method: 'initialize', params: { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'dsh-mcp-shield', version: '1' } } }), 'utf8');
        await httpJson(`http://127.0.0.1:${cfg.port}/mcp`, { method: 'POST', body: init, timeoutMs: 8000, headers: hdrs });
        const call = Buffer.from(JSON.stringify({ jsonrpc: '2.0', id: 12, method: 'tools/call', params: { name, arguments: {} } }), 'utf8');
        const r = await httpJson(`http://127.0.0.1:${cfg.port}/mcp`, { method: 'POST', body: call, timeoutMs: 8000, headers: hdrs });
        if (!r.ok) return ok(res, { ok: false, error: r.error || `HTTP ${r.status}` });
        const err = r.json?.error;
        const result = r.json?.result;
        const verdict = result?._meta?.mcpShield;
        if (result?.isError === true && verdict?.verdict === 'BLOCK') {
          const content = Array.isArray(result.content) ? result.content : [];
          const message = content.filter((part) => part?.type === 'text').map((part) => part.text).join('\n');
          return ok(res, { ok: true, tool: name, refused: true, message, rules: verdict.rules ?? [] });
        }
        ok(res, { ok: true, tool: name, refused: !!err, message: err?.message ?? '', rules: (err?.data?.rules) ?? [] });
        return;
      }
      bad(res, 404, `未知路径 ${pathname}`);
    } catch (err) {
      bad(res, 500, err?.message ?? String(err));
    }
  };

  // 请求围栏：和 jailbreak 同一套（反 DNS rebinding + 登录 cookie）
  const fenceOf = () => {
    let connection;
    try {
      connection = typeof ctx?.get === 'function' ? ctx.get('connection') : undefined;
    } catch {
      connection = undefined;
    }
    if (!connection || typeof connection.requestRejection !== 'function') return () => undefined;
    return (req) => {
      try {
        const r = connection.requestRejection(req);
        return typeof r === 'number' ? r : undefined;
      } catch {
        return undefined;
      }
    };
  };
  const fence = fenceOf();

  const registerRoutes = (host) => {
    let webServer;
    try {
      webServer = typeof host?.get === 'function' ? host.get('webServer') : undefined;
    } catch {
      webServer = undefined;
    }
    if (!webServer || typeof webServer.register !== 'function') {
      console.log('[mcp-shield] webServer 不可用：面板 API 未注册（网关仍可由命令行起）');
      return null;
    }
    const d = webServer.register({
      kind: 'prefix',
      path: ROUTE_PREFIX,
      handler: (req, res) => {
        const rejection = fence(req);
        if (rejection !== undefined) {
          res.statusCode = rejection;
          res.end();
          return undefined;
        }
        const u = new URL(req.url ?? '/', 'http://mcp-shield.local');
        const sub = u.pathname.startsWith(ROUTE_PREFIX) ? u.pathname.slice(ROUTE_PREFIX.length) || '/' : u.pathname;
        return handleApi(req, res, sub, u.searchParams);
      },
    });
    console.log(`[mcp-shield] 面板 API 已注册 ${ROUTE_PREFIX}`);
    return d;
  };

  try {
    if (typeof ctx.inject === 'function') {
      ctx.inject(['webServer'], (sub) => {
        const d = registerRoutes(sub);
        if (d) dispose.push(d);
      });
    } else {
      const d = registerRoutes(ctx);
      if (d) dispose.push(d);
    }
  } catch (err) {
    ctx.logger?.warn?.(`[mcp-shield] 路由挂载失败: ${err?.message ?? err}`);
  }

  // 插件卸载 / dsh 退出：把守护带走（守护自己决定是否停网关）
  ctx.effect(() => () => {
    sup.dispose();
    for (const d of dispose) {
      try {
        if (typeof d === 'function') d();
      } catch {
        /* 忽略 */
      }
    }
  }, 'mcp-shield: routes & supervisor');

  const banner = `[mcp-shield] project=${cfg.projectDir} python=${cfg.python} api=${ROUTE_PREFIX}`;
  ctx.logger?.info?.(banner);
  console.log(banner);
}

// parseBody 导出给验证脚本用（不参与插件运行）
export { CONSOLE_HTML, parseBody };
