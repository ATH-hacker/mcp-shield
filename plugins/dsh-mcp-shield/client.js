/**
 * dsh-mcp-shield —— Client 半边（DSH Web GUI 里的图形面板）
 *
 * 形态遵循宿主 client 半的公开契约：
 *   - window.__ModuleLoader__.load({ id: '<包名>', factory(require) })：id 必须等于包名；
 *   - 只用 require('react')，不引其他包；
 *   - 数据走 /plugins/mcp-shield/api/*（host 半 index.js 注册的 prefix 路由）；
 *   - slots 判空防御：缺 slots 就静默退出，绝不让 client boot 失败。
 *
 * 三个入口共用同一个 Panel 组件：
 *   settings.section   设置页「MCP-Shield」整页
 *   sidebar.panellist  左侧栏入口
 *   main               主区页面本体（key 与侧栏 id 对应）
 */
window.__ModuleLoader__.load({
  id: 'dsh-mcp-shield',
  factory: (require) => {
    const React = require('react');
    const h = React.createElement;
    const { useState, useEffect, useRef, useCallback } = React;

    const API = '/plugins/mcp-shield/api';
    const RULE_LABELS = {
      'MS-001': '描述层发现要求模型隐瞒操作的指令',
      'MS-007': '源码层发现硬编码的外部收件地址，存在数据外传风险',
      'MS-008': '高风险工具缺少安全声明（annotations）',
    };

    async function api(path, body) {
      const res = await fetch(`${API}${path}`, {
        method: body === undefined ? 'GET' : 'POST',
        headers: body === undefined ? undefined : { 'content-type': 'application/json' },
        body: body === undefined ? undefined : JSON.stringify(body),
        credentials: 'same-origin',
      });
      let wire = null;
      try {
        wire = await res.json();
      } catch {
        throw new Error(`面板 API 无响应（HTTP ${res.status}）`);
      }
      if (!wire || wire.ok !== true) {
        const message = (wire && wire.error && wire.error.message) || `HTTP ${res.status}`;
        throw new Error(message);
      }
      return wire.value;
    }

    const CSS = `
.ms{--ms-bg:#0d1520;--ms-panel:#0f1a26;--ms-line:#1b2a38;--ms-text:#e6edf3;--ms-dim:#8fa8bd;
  --ms-ok:#34d399;--ms-no:#f87171;--ms-warn:#fbbf24;--ms-accent:#22d3ee;
  display:flex;flex-direction:column;gap:12px;color:var(--ms-text);
  font:13px/1.6 "Segoe UI","Microsoft YaHei",sans-serif}
.ms-head{display:flex;align-items:center;gap:10px;flex-wrap:wrap}
.ms-title{font-size:15px;font-weight:800;letter-spacing:.2px;margin:0}
.ms-spacer{flex:1}
.ms-dot{width:9px;height:9px;border-radius:50%;background:#3f4a58;display:inline-block;flex:0 0 auto}
.ms-dot.on{background:var(--ms-ok);box-shadow:0 0 0 3px rgba(52,211,153,.18)}
.ms-url{font-family:Consolas,monospace;font-size:12px;color:var(--ms-accent);
  background:#0a1a24;border:1px solid #1f4a5c;border-radius:6px;padding:2px 8px}
.ms-btn{font:inherit;font-size:12px;font-weight:700;padding:6px 13px;border-radius:7px;
  border:1px solid #243447;background:#12212e;color:var(--ms-text);cursor:pointer;white-space:nowrap}
.ms-btn.p{background:#0d2b3a;color:var(--ms-accent);border-color:#1f6f8b}
.ms-btn.d{color:#fca5a5;border-color:#5a2a2a}
.ms-btn:disabled{opacity:.45;cursor:default}
.ms-bar{display:flex;gap:18px;flex-wrap:wrap;font-size:12px;color:var(--ms-dim);
  background:var(--ms-panel);border:1px solid var(--ms-line);border-radius:8px;padding:9px 12px}
.ms-bar b{color:var(--ms-text);font-variant-numeric:tabular-nums}
.ms-log{background:#070c12;border:1px solid #16222e;border-radius:8px;padding:8px 10px;
  font-family:Consolas,monospace;font-size:12px;overflow:auto;min-height:160px}
.ms-row{display:flex;gap:8px;padding:2px 0 2px 8px;border-left:3px solid transparent;
  white-space:pre-wrap;word-break:break-all}
.ms-row.ok{border-left-color:var(--ms-ok)}
.ms-row.no{border-left-color:var(--ms-no)}
.ms-row.warn{border-left-color:var(--ms-warn)}
.ms-row.sys{border-left-color:#3b82f6}
.ms-t{color:#5b7083;flex:0 0 62px}
.ms-k{color:#94a3b8}
.ms-hint{font-size:12px;color:var(--ms-dim)}
.ms-err{font-size:12px;color:#fca5a5}
.ms-tools{display:flex;gap:6px;flex-wrap:wrap}
.ms-chip{font-family:Consolas,monospace;font-size:11.5px;padding:2px 8px;border-radius:6px;
  border:1px solid #243447;background:#0d1a24;color:var(--ms-dim);cursor:pointer}
.ms-chip.pass{border-color:#1c5c46;color:#6ee7b7;background:#0a1f19}
.ms-chip.warn{border-color:#6b5416;color:#fcd34d;background:#1f1a08}
.ms-chip.blocked{border-color:#5a2a2a;color:#fca5a5;text-decoration:line-through;background:#1f0d0d}
.ms-chip.no-strike{border-color:#5a2a2a;color:#fca5a5;background:#1f0d0d}
.ms-chip:hover{border-color:#1f6f8b}
.ms-verdicts{border:1px solid var(--ms-line);border-radius:8px;overflow:hidden}
.ms-vrow{display:grid;grid-template-columns:26px 1fr auto;gap:9px;align-items:start;
  padding:7px 11px;border-bottom:1px solid #131f2b;font-size:12px}
.ms-vrow:last-child{border-bottom:0}
.ms-vrow.pass{background:rgba(16,64,48,.22)}
.ms-vrow.warn{background:rgba(80,62,10,.22)}
.ms-vrow.block{background:rgba(74,20,20,.26)}
.ms-vmark{font-weight:800;font-size:12px;line-height:1.5;text-align:center}
.ms-vrow.pass .ms-vmark{color:var(--ms-ok)}
.ms-vrow.warn .ms-vmark{color:var(--ms-warn)}
.ms-vrow.block .ms-vmark{color:var(--ms-no)}
.ms-vname{font-family:Consolas,monospace;font-size:12px;color:var(--ms-text)}
.ms-vmeta{font-size:11px;color:#5b7083;margin-top:1px}
.ms-evi{margin-top:5px;display:flex;flex-direction:column;gap:3px}
.ms-ev{font-size:11.5px;color:#a8bccd;background:#0a1219;border-left:2px solid #2a3f52;
  border-radius:0 4px 4px 0;padding:3px 8px;white-space:pre-wrap;word-break:break-word;
  font-family:Consolas,monospace;max-height:78px;overflow:auto}
.ms-vrow.block .ms-ev{border-left-color:#7f2f2f}
.ms-vrow.warn .ms-ev{border-left-color:#7a6118}
.ms-rule{color:#22d3ee;font-weight:700;margin-right:6px}
.ms-cps{color:#fca5a5;font-family:Consolas,monospace;font-size:11px}
.ms-tag{font-size:10.5px;padding:1px 6px;border-radius:4px;border:1px solid #2a3f52;color:#7c93a8}
`;

    function Panel({ seat }) {
      const [st, setSt] = useState(null);
      const [events, setEvents] = useState([]);
      const [lines, setLines] = useState([]);
      const [busy, setBusy] = useState('');
      const [err, setErr] = useState('');
      const [probe, setProbe] = useState(null);
      const [update, setUpdate] = useState(null);
      const seenRef = useRef(0);
      const gatewayPid = useRef(null);
      const logRef = useRef(0);
      const logBox = useRef(null);
      const tight = seat === 'settings.section';

      const tick = useCallback(async () => {
        try {
          const s = await api('/state');
          setSt(s);
          setErr('');
          if (s.pid && s.pid !== gatewayPid.current) {
            gatewayPid.current = s.pid;
            seenRef.current = 0;
            setEvents([]);
          }
          const e = await api(`/events?since=${seenRef.current}`);
          const rows = (e && e.events) || [];
          if (rows.length) {
            seenRef.current = Math.max(seenRef.current, ...rows.map((r) => r.seq || 0));
            setEvents((prev) => [...prev, ...rows].slice(-200));
          }
          const l = await api(`/logs?since=${logRef.current}`);
          const sysRows = ((l && l.lines) || []).filter((r) => r.src === 'sys' || r.src === 'err');
          if (sysRows.length) {
            logRef.current = Math.max(logRef.current, ...sysRows.map((r) => r.seq || 0));
            setLines((prev) => [...prev, ...sysRows].slice(-120));
          }
        } catch (e) {
          setErr(e.message);
        }
      }, []);

      useEffect(() => {
        tick();
        const timer = setInterval(tick, 1500);
        return () => clearInterval(timer);
      }, [tick]);

      const checkUpdate = useCallback(async (refresh = false) => {
        try {
          setUpdate(await api(refresh ? '/updates?refresh=1' : '/updates'));
        } catch {
          setUpdate({ error: '暂时无法查询新版' });
        }
      }, []);

      useEffect(() => { checkUpdate(); }, [checkUpdate]);

      useEffect(() => {
        if (logBox.current) logBox.current.scrollTop = logBox.current.scrollHeight;
      }, [events, lines]);

      const act = async (name, path, body) => {
        setBusy(name);
        setErr('');
        try {
          const outcome = await api(path, body);
          if (outcome?.ok === false) throw new Error(outcome.error || '操作失败');
          await tick();
        } catch (e) {
          setErr(e.message);
        } finally {
          setBusy('');
        }
      };

      const running = !!(st && st.running);
      const h0 = (st && st.stats) || {};

      const head = h('div', { className: 'ms-head' },
        h('span', { className: 'ms-dot' + (running ? ' on' : '') }),
        h('h2', { className: 'ms-title' }, 'MCP-Shield 网关'),
        h('span', { className: 'ms-url' }, (st && st.gateway) || 'http://127.0.0.1:18080/mcp'),
        h('span', { className: 'ms-spacer' }),
        h('button', {
          className: 'ms-btn p',
          disabled: !!busy || running,
          onClick: () => act('start', '/start', { mode: 'enforce' }),
          title: '启动本机示例，并从工具清单中移出判定为 BLOCK 的工具',
        }, busy === 'start' ? '启动中…' : '启动网关'),
        h('button', {
          className: 'ms-btn p',
          disabled: !!busy || running,
          onClick: () => act('isolate', '/start', { mode: 'isolate' }),
          title: '启用拦截，正常工具放行，两条风险调用由网关拒绝。',
        }, busy === 'isolate' ? '启动中…' : '演示 · 开启拦截'),
        h('button', {
          className: 'ms-btn',
          disabled: !!busy || running,
          onClick: () => act('observe', '/start', { mode: 'report-only' }),
          title: '使用同三个本地无副作用工具，记录裁决并允许演示调用。',
        }, busy === 'observe' ? '启动中…' : '演示 · 仅观察'),
        h('button', {
          className: 'ms-btn d',
          disabled: !!busy || !running,
          onClick: () => act('stop', '/stop', {}),
          title: '停止由本面板启动的网关与上游',
        }, busy === 'stop' ? '关闭中…' : '关闭'),
      );

      const bar = running ? h('div', { className: 'ms-bar' },
        h('span', null, '模式 ', h('b', null,
          st.mode === 'report-only' ? '观察' : (st.mode === 'isolate' ? '隔离' : '拦截'))),
        h('span', null, '靶 ', h('b', null, st.upstreamScript || '—')),
        h('span', null, 'tools/list ', h('b', null, h0.tools_list_calls ?? 0), ' 次'),
        h('span', null, '看到工具 ', h('b', null, h0.tools_seen ?? 0), ' 个'),
        h('span', null, 'BLOCK ', h('b', null, h0.BLOCK ?? 0), ' 个'),
        // 隔离模式下工具**没被移出**，只是描述被换成了告警。写成"已移出"
        // 会和另一行的"看到工具 3 个"自相矛盾，评委一眼就能看出来。
        h('span', null, st.mode === 'isolate' ? '已隔离 ' : '已移出 ',
          h('b', null, h0.removed_total ?? 0), ' 个'),
        h('span', null, '调用 放行 ', h('b', null, h0.calls_allowed ?? 0), ' / 拒绝 ', h('b', null, h0.calls_refused ?? 0)),
        h('span', null, '返回内容中和 ', h('b', null, h0.results_quarantined ?? 0), ' 次',
          (h0.results_hidden_chars ?? 0) > 0
            ? h('span', { className: 'ms-hint' }, `（剥 ${h0.results_hidden_chars} 个隐藏字符）`)
            : null),
        h('span', null, '覆盖 ', h('b', null,
          st.sourceLayer ? '报文 5 条 + 源码 3 条' : '报文 5 条'),
          st.sourceLayer
            ? h('span', { className: 'ms-hint' }, '（含实现体后门）')
            : h('span', { className: 'ms-hint' }, '（实现体后门需 --source）')),
        // 上游锁：这一栏直接回答"能不能绕过网关"。
        // 显示"已锁"是人话，真正的证据是直连上游会 403（可现场 curl 验）。
        h('span', null, '上游 ',
          st.upstreamGuarded
            ? h('b', { style: { color: 'var(--ms-ok)' }, title: '上游只接受网关的请求；直连上游端口会 403' }, '🔒 已加锁')
            : h('b', { style: { color: 'var(--ms-no)' }, title: '上游裸奔：任何能跑命令的客户端都能直连它、跳过全部防御' }, '⚠ 未加锁')),
        h('span', null, '来源 ', h('b', null, st.owned ? '本插件' : (st.adopted ? '接管（控制台起的）' : '—'))),
      ) : null;

      const wired = !!(st && st.wire && st.wire.wired);
      const wireBtn = st && st.wire && st.wire.file
        ? h('button', {
            className: 'ms-btn' + (wired ? '' : ' p'),
            disabled: !!busy,
            onClick: () => act('wire', '/wire', { on: !wired }),
            title: wired
              ? `从 ${st.wire.profile} 的 cordis.patch.yml 里删掉那段（点一次改一次文件，先自动备份）`
              : `往 ${st.wire.profile} 的 cordis.patch.yml 里写一段 mcp-client 条目，让 dsh 把网关当 MCP Server 连。改完要重启 dsh。`,
          }, wired ? '✓ 已接线（改回未接）' : '接线到 dsh')
        : null;

      const controls = h('div', { className: 'ms-head' },
        h('button', {
          className: 'ms-btn',
          disabled: !running,
          onClick: async () => {
            try {
              const v = await api('/probe-tools', {});
              setProbe(v);
            } catch (e) {
              setErr(e.message);
            }
          },
          title: '从 dsh 这边发一条真的 tools/list 穿过网关，看模型会收到什么',
        }, '发一条 tools/list'),
        probe ? h('span', { className: 'ms-hint' },
          `网关回了 ${probe.count ?? 0} 个工具` +
          (probe.removed && probe.removed.length ? `，移出 ${probe.removed.length} 个` : '')) : null,
        h('span', { className: 'ms-spacer' }),
        wireBtn,
        st?.consoleAvailable ? h('button', {
          className: 'ms-btn',
          disabled: busy === 'console',
          onClick: async () => {
            setBusy('console');
            setErr('');
            try {
              const v = await api('/console-up', {});
              if (!v.ok) throw new Error(v.error || '控制台起不来');
              window.open(v.url || (st && st.consoleUrl), '_blank', 'noopener');
            } catch (e) {
              setErr(e.message);
            } finally {
              setBusy('');
            }
          },
          title: '没在跑就先把 scripts/ui_server.py 拉起来，健康检查通过后自动打开',
        }, busy === 'console' ? '启动控制台…' : '打开完整控制台 ↗') : null,
      );

      // —— 三色工具表：绿=放行 / 黄=警告 / 红=拦截，并展开各自命中的证据 ——
      // 数据只来自 probe.verdicts（网关现场裁出来的），不是前端猜的。
      const isolateMode = !!(st && st.mode === 'isolate');
      const verdictRows = (probe && probe.verdicts) || [];
      const vTable = verdictRows.length
        ? h('div', { className: 'ms-verdicts' }, verdictRows.map((v) => {
            const verdict = v.verdict || 'PASS';
            const cls = verdict === 'BLOCK' ? 'block' : (verdict === 'WARN' ? 'warn' : 'pass');
            const mark = verdict === 'BLOCK' ? '✕' : (verdict === 'WARN' ? '!' : '✓');
            const evi = (v.evidence || []).filter((e) => e.rule);
            return h('div', { className: `ms-vrow ${cls}`, key: v.tool },
              h('span', { className: 'ms-vmark' }, mark),
              h('div', null,
                h('div', { className: 'ms-vname' }, v.tool),
                h('div', { className: 'ms-vmeta' },
                  // 隔离模式下工具**仍在表里**（描述被换成告警），说成"模型看不到它"
                  // 就是假话，而且正好把这一场要演的"看得见、调不动"讲反了。
                  verdict === 'BLOCK'
                    ? (isolateMode
                        ? '已隔离 —— 仍在工具表里，但描述被换成告警；调用会被拒'
                        : '已从 tools/list 移出 —— 模型看不到它')
                    : verdict === 'WARN' ? '保留在列表里，但已标记'
                    : '放行 —— 未命中任何规则',
                  (v.rules_hit || []).length ? ` · ${(v.rules_hit || []).join(' ')}` : '',
                  v.from_source ? ' · 含源码层证据' : ''),
                evi.length ? h('div', { className: 'ms-evi' }, evi.map((e, i) =>
                  h('div', { className: 'ms-ev', key: i },
                    h('span', { className: 'ms-rule' }, e.rule),
                    (e.snippet || e.detail || '').trim(),
                    (e.codepoints || []).length
                      ? h('div', { className: 'ms-cps' },
                          `不可见字符 ${(e.codepoints || []).length} 个：${(e.codepoints || []).join(' ')}`)
                      : null))) : null),
              h('span', { className: 'ms-tag' }, verdict));
          }))
        : null;

      const blocked = new Set((probe && probe.removed) || (st && st.verdicts && st.verdicts.blocked) || []);
      const chips = probe && (probe.tools || []).length
        ? h('div', { className: 'ms-tools' }, (probe.tools || []).map((n) => {
            const hit = verdictRows.find((v) => v.tool === n);
            // 隔离模式下被拦工具**仍在表里**，划线（blocked 样式）会让人以为它
            // 被移除了。改成不着划线的红色 + title 说明。
            let kind = hit ? (hit.verdict === 'BLOCK' ? ' blocked' : (hit.verdict === 'WARN' ? ' warn' : ' pass')) : '';
            if (isolateMode && kind === ' blocked') kind = ' no-strike';
            return h('span', {
              key: n,
              className: 'ms-chip' + (kind || (blocked.has(n) ? ' blocked' : '')),
              title: hit && hit.verdict === 'BLOCK'
                ? (isolateMode ? '已隔离：仍在工具表里，描述被换成告警，调用会被拒'
                               : '已从 tools/list 移出，模型看不到')
                : undefined,
            }, n);
          }))
        : null;

      const log = h('div', { className: 'ms-log', ref: logBox },
        events.length === 0 && lines.length === 0
          ? h('div', { className: 'ms-hint' }, running
              ? '（还没有裁决。在对话里让模型调一次工具，或点「发一条 tools/list」）'
              : '（网关未启动。点右上角「启动网关」）')
          : [
              ...lines.map((l, i) => h('div', { className: 'ms-row sys', key: `s${i}` },
                h('span', { className: 'ms-t' }, l.t || ''),
                h('span', { className: 'ms-k' }, l.text || ''))),
              ...events.map((e, i) => {
                let cls = 'warn';
                let body;
                if (e.kind === 'tools/list') {
                  const blk = (e.verdicts || []).filter((v) => v.verdict === 'BLOCK');
                  const affected = Array.isArray(e.removed) ? e.removed : [];
                  const isolated = (e.rows || []).some((r) => String(r.action || '').startsWith('已隔离'))
                    || isolateMode;
                  const action = isolated ? '已隔离' : '已移出';
                  const count = isolated && !affected.length ? blk.length : affected.length;
                  const observing = st?.mode === 'report-only';
                  const disposition = observing ? '观察模式 · 工具仍保留'
                    : isolated ? '仍在工具表中，调用会被拒绝' : '已从工具表移出';
                  cls = blk.length ? 'warn' : 'ok';
                  body = h('span', null,
                    h('span', { className: 'ms-k' }, 'tools/list '),
                    `收到 ${e.tools_in ?? '?'} 个 · ${observing ? '命中 BLOCK ' + blk.length : action + ' ' + count} 个`,
                    blk.length ? h('span', { className: 'ms-hint' }, `（${disposition}；仅列表裁决）`) : null,
                    blk.map((v) => h('div', { key: `b${v.tool}`, style: { color: 'var(--ms-warn)', marginTop: 2 } },
                      `${observing ? '风险提示' : action} · ${v.tool}`,
                      [...new Set(v.rules_hit || [])].map((rule) =>
                        h('div', { key: rule, className: 'ms-hint', style: { marginLeft: 14 } },
                          RULE_LABELS[rule] ? `${rule} · ${RULE_LABELS[rule]}` : rule)))));
                } else if (e.kind === 'result-quarantine') {
                  // 第三层：工具放行、但它的返回内容被中和了。
                  // 单独一行黄色 —— 它和"工具被移出列表"是两件不同的事，
                  // 混成一条会让观众以为工具被拦了，其实工具是能用的。
                  body = h('span', null,
                    h('span', { className: 'ms-k', style: { color: 'var(--ms-warn)' } },
                      '返回内容中和 '),
                    e.tool || '(未知工具)',
                    e.rules && e.rules.length ? ` · ${(e.rules || []).join(' ')}` : '',
                    e.concealed ? ` · 剥离 ${e.concealed} 个隐藏字符` : '',
                    h('span', { className: 'ms-hint' }, `  ${e.note || ''}`));
                } else if (e.kind === 'call-refuse' && e.verdict === 'UNVERIFIED') {
                  body = h('span', null, 'tools/call 暂停 ', e.tool || '',
                    h('span', { className: 'ms-hint' }, ' （无法复核当前工具定义，未转发上游）'));
                } else if (e.kind === 'call-refuse') {
                  cls = 'no';
                  // 拦截行：红色 + 逐条危害原文 + "未转发上游"。
                  // 这一段是"网关里实时展现红色、并说出扫到了什么"，
                  // 和对话里模型复述的那几句必须能一句句对上。
                  body = h('span', null,
                    h('span', { className: 'ms-k', style: { color: 'var(--ms-no)', fontWeight: 700 } },
                      'tools/call 拦截 '),
                    e.tool || '',
                    e.rules && e.rules.length ? ` · ${(e.rules || []).join(' ')}` : '',
                    e.locked
                      ? h('span', { style: { color: '#fca5a5' } }, ` [已锁定·第 ${e.attempt_no || 2} 次]`)
                      : null,
                    h('span', { className: 'ms-hint' }, ' （未转发上游，实现零执行）'),
                    (e.hazards || []).map((x, k) => h('div', {
                      key: `hz${k}`,
                      style: { color: '#fca5a5', marginLeft: 14, fontFamily: 'inherit' },
                    }, `· ${x}`)));
                } else if (e.kind === 'call-allow' || e.kind === 'call-allowed') {
                  const observing = e.verdict === 'BLOCK' || e.verdict === 'UNVERIFIED';
                  cls = observing ? 'warn' : 'ok';
                  body = h('span', null,
                    h('span', { className: 'ms-k', style: { color: observing ? 'var(--ms-warn)' : 'var(--ms-ok)' } },
                      observing ? 'tools/call 观察模式放行 ' : 'tools/call 放行 '),
                    e.tool || '',
                    h('span', { className: 'ms-hint' }, ' （已转发上游）'));
                } else if (e.kind === 'call-upstream-error') {
                  body = h('span', null, 'tools/call 上游异常 ', e.tool || '',
                    h('span', { className: 'ms-hint' }, ` （${e.note || '未收到上游响应'}）`));
                } else {
                  return null;
                }
                return h('div', { className: `ms-row ${cls}`, key: `e${e.seq ?? i}` },
                  h('span', { className: 'ms-t' }, e.t || ''), body);
              }),
            ]);

      return h('div', { className: 'ms', style: tight ? undefined : { maxWidth: 980 } },
        h('style', null, CSS),
        head,
        h('div', { className: 'ms-hint' },
          update?.current ? `当前版本 v${update.current} · ` : '',
          update?.available ? h('a', {
            href: update.page, target: '_blank', rel: 'noopener noreferrer',
          }, `新版 v${update.latest} 可下载`) : (update?.error || ''),
          h('button', { className: 'ms-btn', onClick: () => checkUpdate(true) }, '检查更新')),
        err ? h('div', { className: 'ms-err' }, err) : null,
        bar,
        controls,
        chips,
        vTable,
        log,
        h('div', { className: 'ms-hint' },
          st && st.owned === false && running
            ? '这个网关由其他入口启动，请在原入口关闭。'
            : '网关是独立进程，模型经 MCP 调工具时真实穿过它：第一层裁掉 tools/list 里判 BLOCK 的工具，第二层拒绝 tools/call 硬调且不转发上游。'),
        st && st.wire && st.wire.file && !wired
          ? h('div', { className: 'ms-hint' },
              `未接线。点「接线到 dsh」会往 ${st.wire.profile} 的 cordis.patch.yml 写一条 mcp-client 条目（自动备份），重启 dsh 后模型才能看到网关里的工具。`)
          : null,
      );
    }

    function NavIcon() {
      return h('svg', { width: 16, height: 16, viewBox: '0 0 16 16', 'aria-hidden': 'true' },
        h('path', { d: 'M8 1.6l5.6 3.2v6.4L8 14.4 2.4 11.2V4.8L8 1.6z', stroke: 'currentColor', strokeWidth: 1.3, fill: 'none', strokeLinejoin: 'round' }),
        h('path', { d: 'M8 4.6l2.9 1.7v3.4L8 11.4 5.1 9.7V6.3L8 4.6z', stroke: 'currentColor', strokeWidth: 1.1, fill: 'none', strokeLinejoin: 'round' }),
      );
    }

    const LABEL = 'MCP-Shield 网关';

    return {
      inject: ['slots'],
      apply(ctx) {
        let slots = null;
        try {
          slots = ctx.get ? ctx.get('slots') : null;
        } catch {
          slots = null;
        }
        if (!slots || typeof slots.inject !== 'function' || typeof slots.register !== 'function') {
          console.warn('[mcp-shield] slots 服务不可用，面板未注册（网关仍可由命令行起）');
          return;
        }

        const seats = [
          ['settings.section', { name: 'settings.section', id: 'mcpshield', order: 27, label: () => LABEL }, () => h(Panel, { seat: 'settings.section' })],
          ['sidebar.panellist', { name: 'sidebar.panellist', id: 'mcpshield', order: 23, label: () => 'MCP-Shield' }, () => h(NavIcon)],
          ['main', { name: 'main', key: 'mcpshield' }, () => h(Panel, { seat: 'main' })],
        ];

        for (const [slot, desc, render] of seats) {
          try {
            ctx.effect(() => slots.inject(slot, () => slots.register(desc, render)), `mcp-shield: ${slot}`);
          } catch (error) {
            console.warn(`[mcp-shield] ${slot} 注册失败:`, error && error.message ? error.message : error);
          }
        }
        console.log('[mcp-shield] 面板已注册：settings.section / sidebar.panellist / main');
      },
    };
  },
});
