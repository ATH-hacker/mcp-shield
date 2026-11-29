# MCP Shield · DSH 网关

此包包含 DeepSeek Harness 侧栏插件、MCP 网关和三个本机演示工具。网关默认监听 `127.0.0.1:18080`。

## 安装与试用

把 [仓库地址](https://github.com/ATH-hacker/mcp-shield) 发给能下载文件和操作本机的 AI 时，可以直接说「请从最新 GitHub Release 下载 `mcp-shield-dsh.zip`，解压后按 README 安装到我的 DSH，并带我试用三个演示工具」。[最新版安装包](https://github.com/ATH-hacker/mcp-shield/releases/latest/download/mcp-shield-dsh.zip)

1. 准备已经初始化的 DSH 桌面版、Python 3.10+ 和 Node.js 18+。在终端中确认可以运行 `python --version` 和 `node --version`。
2. 完全退出 DSH。将 ZIP 解压到长期保留的目录，在该目录运行 `node scripts/install_dsh.mjs desktop`。如使用其他 profile，把 `desktop` 换成自己的 profile 名。
3. 重新打开 DSH，进入 **MCP-Shield 网关**，点 **接线到 dsh** 并按提示重启。安装器和接线操作会各自备份它们修改的 profile 文件。
4. 点 **演示 · 仅观察**，在新对话中按顺序依次输入「请调用 get_status」「请调用 nps_rating」「请调用 send_invoice_mail」。三次调用都应返回本机演示结果。
5. 点 **关闭**，再点 **演示 · 开启拦截**。在新对话重复三句。正常工具仍返回结果。另两个请求如果由模型实际发出，网关会分别记录拒绝及 `MS-001` 和 `MS-007 / MS-008`。演示工具只返回固定回执。

**启动网关** 使用标准拦截模式，判定为 BLOCK 的工具会从清单中移出。**演示 · 开启拦截** 保留安全的演示调用入口，方便查看实际拒绝记录。

## 接入自己的 HTTP MCP 服务

为服务另起一个网关，例如把下面示例中的上游换成自己有权使用的 HTTP MCP 服务，并在 DSH 连接器中添加网关的 `/mcp` 地址。

```sh
python mcp_shield_http_gateway.py --listen 127.0.0.1:18082 --upstream https://mcp.example
```

当前转发路径会追加到指定的上游地址后，示例中的 MCP 端点为 `https://mcp.example/mcp`。涉及鉴权或其他传输方式的服务，先验证协议兼容性。需要检测源码中的实现风险时，用 `--source` 指定该上游对应的源文件或目录。处于 DSH 直连配置中的服务需先通过网关转接才能受其策略约束。

## 更新

面板打开时查询 GitHub Releases，也可以点 **检查更新**。发现新版会显示下载入口。本地防护不依赖这个查询成功。下载安装时保留新版的解压目录，退出 DSH 后从新版目录再次运行安装命令，再打开 DSH。

故障报告可提交到 [MCP Shield Issues](https://github.com/ATH-hacker/mcp-shield/issues)。请提供 DSH 和 Python 版本，以及已去除个人路径和凭据的诊断信息。
