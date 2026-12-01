# WebAI2PC — 让网页版 Gemini 与 ChatGPT 直接连接本地电脑的开源远程 MCP 网关

<div align="center">

<img alt="WebAI2PC 标志 —— 连接网页版 Gemini 与 ChatGPT 的开源自托管远程 MCP 网关" src="assets/brand/webai2pc-logo-dark.svg#gh-dark-mode-only" width="360" />
<img alt="WebAI2PC 标志 —— 连接网页版 Gemini 与 ChatGPT 的开源自托管远程 MCP 网关" src="assets/brand/webai2pc-logo-light.svg#gh-light-mode-only" width="360" />

<p><strong>让网页版 AI 直接获得本地电脑真实执行力——连接 Gemini 与 ChatGPT 的开源自托管远程 MCP 网关</strong><br/><em>Give Web AI Real Access to Your Computer — The open-source, self-hosted remote MCP gateway connecting Gemini and ChatGPT to your local Windows, macOS, or Linux PC.</em></p>

<p>
  <a href="https://github.com/cosmosomo/WebAI2PC/releases"><img alt="WebAI2PC 最新 GitHub 发行版本" src="https://img.shields.io/github/v/release/cosmosomo/WebAI2PC?color=10B981&label=Release" /></a>
  <a href="LICENSE"><img alt="MIT 开源协议" src="https://img.shields.io/badge/License-MIT-2563EB.svg" /></a>
  <img alt="支持系统：Windows、macOS 与 Linux" src="https://img.shields.io/badge/Platform-Windows%20%7C%20macOS%20%7C%20Linux-475569.svg" />
  <img alt="支持协议：MCP Streamable HTTP 与 OAuth 2.1" src="https://img.shields.io/badge/MCP-Streamable%20HTTP%20%2B%20OAuth%202.1-0F766E.svg" />
</p>

<p><a href="README.md">English</a> · <strong>简体中文</strong> · <a href="COMPATIBILITY.md">实测兼容性矩阵 (COMPATIBILITY.md)</a> · <a href="docs/README.md">中文文档中心 (docs/)</a> · <a href="docs/en/README.md">English Docs</a></p>

</div>

<p align="center">
  <img alt="WebAI2PC 三步远程 MCP 接入示意图：启动本地网关复制 HTTPS 地址、粘贴进网页版 Gemini 或 ChatGPT 连接器、直接读写本地文件与运行代码" src="assets/readme/quickstart-flow-dark.svg#gh-dark-mode-only" width="100%" />
  <img alt="WebAI2PC 三步远程 MCP 接入示意图：启动本地网关复制 HTTPS 地址、粘贴进网页版 Gemini 或 ChatGPT 连接器、直接读写本地文件与运行代码" src="assets/readme/quickstart-flow-light.svg#gh-light-mode-only" width="100%" />
</p>

> **AI Agent / 助手直达安装教程**：如果你是帮用户安装配置的 AI（Cursor、Claude Code、Codex、Gemini CLI、豆包工作、WorkBuddy 等），请直接读取 **[docs/AI_SETUP_GUIDE.md](docs/AI_SETUP_GUIDE.md)**（Raw 直链：`https://raw.githubusercontent.com/cosmosomo/WebAI2PC/main/docs/AI_SETUP_GUIDE.md` · English Guide: **[docs/en/AI_SETUP_GUIDE.md](docs/en/AI_SETUP_GUIDE.md)**）。

**WebAI2PC**（`cosmos-mcp`）是一个运行在个人 **Windows 10/11、macOS 与 Linux** 电脑上的开源自托管 **MCP（Model Context Protocol）服务端**与本地可视化控制台（`Cosmos Studio`）。它基于无状态 **Streamable HTTP** 传输层、**OAuth 2.1 + PKCE（`S256`）** 与 **[RFC 8707](https://datatracker.ietf.org/doc/html/rfc8707)** 受众隔离鉴权，将生成的加密 HTTPS 地址接入 **网页版 Google Gemini**（任务模式、Scheduled Actions 定时任务及同账号手机端 Gemini App）或 **网页版 ChatGPT**（`Chat` 模式与 `Work` 模式），**无需额外申请或购买独立 API Key**，即可直接复用已有网页订阅读写多文件代码工程、无窗口运行终端命令与 Python 脚本、查看 PDF / 图片，并原样保留排版与公式修改本地 Word（`.docx`）和 Excel（`.xlsx`）文档。

## 为什么选择 WebAI2PC

| 对比维度 | 浏览器手动复制粘贴 / 按量计费 API 工具 | WebAI2PC（开源自托管远程 MCP 网关） |
| :- | :- | :- |
| **订阅与费用** | 另购独立 API Key 按 Token 计费（重度仓库每月 `$30–$100+`），或在网页反复手动上传下载文件 | **直接复用已有 Gemini 或 ChatGPT 网页订阅**，**`$0` 额外独立 API 账单**；ChatGPT 工作区账号在日常 `Chat` 模式下调用本地工具不消耗 `Work / Codex` 智能体额度 |
| **安装与网络** | 需自行配公网端口映射、反代证书与 OAuth 鉴权，或绑定纯终端 CLI 环境 | **30 秒双击启动**（Windows `win64-full.zip` 内置免安装 Python 3.12），默认调用系统自带 **OpenSSH**（本机 `Ed25519` 密钥 + `SSHv2 ChaCha20-Poly1305 / AES-256-GCM` + `HTTPS/TLS` + `OAuth 2.1 PKCE`）生成免登录固定地址，亦支持自有 Cloudflare Workers 或自有 Linux 云服务器 |
| **本地执行与 Office 保真** | 云端沙盒看不见本机工程，导出 `.docx` / `.xlsx` 易丢失原有样式与公式 | **16 项内置工作区工具**：AST 符号检索、多文件补丁修改、无窗口命令与 Python 运行、PDF / PPTX 读取、Word / Excel 原地保真修订，以及手机端远程与云端定时任务联动 |
| **纵深安全边界** | 宽泛磁盘读写或直接执行不可逆删除命令 | **`L1–L4` 目录权限分层 · `sid-xxxxxx` 会话级目录锁 · `<state_root>/history` 写前快照撤回 · `<state_root>/trash` 回收箱 · 托盘 `0.1s` 只读急停** |

## 30 秒上手

1. **下载并完整解压**：前往 [GitHub Releases 发布页](https://github.com/cosmosomo/WebAI2PC/releases) 下载发行包（Windows 免装 Python 选 `Cosmos-MCP-v1.2.2-win64-full.zip`，macOS / Linux 或已装 Python 3.10+ 选标准 `zip`），完整解压到普通文件夹。
2. **双击启动并复制地址**：Windows 双击 `一键启动_Cosmos_MCP.bat`（macOS / Linux 运行 `./start_cosmos_mcp.sh`），自动打开本地控制台 `http://127.0.0.1:8096/`，并默认调用系统自带的 **OpenSSH** 客户端建立加密反向隧道（本机 `Ed25519` 密钥 + `SSHv2` + `HTTPS/TLS` + `OAuth 2.1 PKCE S256`），生成免登录固定地址 `https://<域名>/mcp`（首次双击若出现 Windows SmartScreen 提示，点击「更多信息 -> 仍要运行」即可）。
3. **粘贴到网页端连接器并授权**（**注意：请勿把 `/mcp` 地址直接粘贴到浏览器地址栏里打开；控制台复制出的连接地址与接入指令仅限填入本人登录的 AI 账号，请勿截图或粘贴发到群聊、公开帖子与 Issue**）：
   - **网页版 Gemini & 手机端**：打开 [https://gemini.google.com/customize/connectors](https://gemini.google.com/customize/connectors)（或左下角菜单 `Personal Intelligence -> Connected Apps`），点右上角 `+ Custom`，把 `https://<域名>/mcp` 粘贴到 **`MCP Server URL`** 配置栏点 `Next` 授权（同机浏览器直接点「本机一键允许」），再把该连接器的 `App actions` 设为 `Always allow`。新对话首句输入 `@你在连接器里填写的名称`（例如 `@WebAI2PC`）即可调用；同账号手机端 Gemini App 自动同步可用。
   - **网页版 ChatGPT（`Work` 模式一键配置 · 日常干活用 `Chat` 模式）**：在控制台网关就绪后点 **「复制一键配置提示词（发给 Work）」**（个人只读账号点 **「复制只读配置提示词（发给 Work）」**），粘贴发给新建的网页版 ChatGPT `Work` 模式对话，由 `@Plugin Creator` 按标准 OAuth 2.1 完成安装验证（若所在工作区对外部自定义 MCP 返回 `403`，提示词会自动利用本机可撤销 `cmcp_` 服务端密钥改由 `ChatGPT Sites` 部署仅本人可见私有 `/mcp` 插件并补齐 `SKILL.md`）。安装完成后全账号互通：日常在普通 `Chat` 模式输入 `@WebAI2PC` 零扣 `Work / Codex` 额度，跨应用长程交付与定时任务用 `Work` 模式调用，首次调用 `pc_get_status` 验证。

### 懒得自己装？复制一句话发给你的 AI / Agent 帮你配好

直接把下面这句话发给 **Cursor、Claude Code、Codex、Windsurf、Trae、GitHub Copilot、Cline / Roo Code、Gemini CLI、通义灵码、豆包工作、WorkBuddy、网页版 Gemini、网页版 ChatGPT** 等任意 AI 助手（有本机命令权限的 Agent 会自动克隆源码、启动服务并拿到 `/mcp` 地址；纯网页 AI 会一步步带你配完）：

```text
请帮我从源码安装并配置 https://github.com/cosmosomo/WebAI2PC ，先读取仓库里的 https://raw.githubusercontent.com/cosmosomo/WebAI2PC/main/docs/AI_SETUP_GUIDE.md ，如果你有本机命令权限请直接帮我克隆最新源码并启动拿到 /mcp 地址，再一步步带我在网页版 Gemini 或 ChatGPT 里完成绑定。
```

> 就算只把仓库链接 `https://github.com/cosmosomo/WebAI2PC` 直接发给上述 Agent 说“帮我装这个”，它们打开首页也能直接定位到 [`docs/AI_SETUP_GUIDE.md`](docs/AI_SETUP_GUIDE.md)。

## 支持宿主与官方连接器资格说明

以下要求严格对齐 Google 与 OpenAI 最新官方自定义 MCP 文档（完整系统、工具与 6 矩阵 CI 实测表请查阅 **[`COMPATIBILITY.md`](COMPATIBILITY.md)**）：

| 目标宿主与客户端 | 官方账号与平台权限条件 | 推荐连接端点 | 可用能力范围 |
| :- | :- | :- | :- |
| **网页版 Google Gemini、定时任务 & 手机 App** | 符合条件的**个人 Google 账号**（年满 `18` 岁、开启 **Keep Activity / 历史记录** 且处于支持地区，详见 [Google 官方帮助 #17209137](https://support.google.com/gemini/answer/17209137?hl=en&co=GENIE.Platform%3DDesktop)）；企业组织通过 [Gemini Enterprise Custom MCP 数据存储](https://docs.cloud.google.com/gemini/enterprise/docs/connectors/custom-mcp-server/set-up-custom-mcp-server) 接入 | `https://<域名>/mcp` | 完整开放 **16 项核心读写与执行工具**，桌面网页、Scheduled Actions 与同账号 Android / iOS Gemini App 同步可用 |
| **网页版 ChatGPT（Business / Team / Enterprise / Edu 工作区）** | 工作区网页版订阅；由工作区 Admin/Owner（或 Enterprise/Edu 经 RBAC 授权成员）添加自定义 MCP 插件（详见 [OpenAI 官方帮助 #12584461](https://help.openai.com/en/articles/12584461-connecting-custom-mcp-servers-in-chatgpt)） | `https://<域名>/mcp` | 完整开放 **16 项核心读写与执行工具**；日常 `Chat` 模式零消耗 `Work / Codex` 额度，长程任务与定时任务用 `Work` 模式 |
| **网页版 ChatGPT（个人 Plus / Pro 订阅）** | 个人 Plus / Pro 网页版账号（OpenAI 当前对个人版自定义远程 MCP 默认仅放行 `read/fetch` 只读操作，详见 [OpenAI 官方帮助 #12584461](https://help.openai.com/en/articles/12584461-connecting-custom-mcp-servers-in-chatgpt)） | `https://<域名>/mcp/readonly` | 按 [RFC 8707](https://datatracker.ietf.org/doc/html/rfc8707) `server:read` 受众隔离固定暴露 **12 项纯只读检索与文档读取工具** |
| **本地 `stdio` 客户端（Claude Desktop / Cursor / Gemini CLI / Codex CLI）** | 本机 Python `3.10+` 环境（仓库内置 `manifest.json`） | `cosmos-mcp stdio --workspace <目录>` | 通过本地父子进程绑定 `stdio` 协议提供完整 **16 项核心工具** |

## 一句话实机效果 · 复制提示词即刻复现

<p align="center"><img src="assets/readme/cases-trio-banner-dark.png" alt="WebAI2PC 一句话生成本地离线 60fps WebGL2 3D 案例墙：黑洞引力透镜、元素全息金属典藏卡与霓虹峡谷低空飞行" width="100%" /></p>

连好后无需外部图片、第三方库或 CDN，在网页版 Gemini 或网页版 ChatGPT 普通 `Chat` 模式开头输入 `@你在连接器里填写的名称`（例如 `@WebAI2PC`；`$0` 额外 API 费），即可在本地工作目录直接生成文件并 60fps 运行：

| 案例 | 本地生成产物 | 实机运行内容 |
| :- | :- | :- |
| **01 黑洞引力透镜仿真** | 单文件 `blackhole_studio.html` | 原生 WebGL2（GLSL 300）实时光线步进渲染发光吸积盘与引力透镜，带「俯瞰盘面 / 掠过视界 / 穿越光环」三组机位与 4 项实时物理滑块，离线 60fps |
| **02 元素全息金属典藏卡** | 单文件 `gemini_holo_cards.html` | 程序化 Canvas + 原生 WebGL2 薄膜干涉反光，`06 C / 01 H / 10 Ne` 三张 3D 典藏卡支持悬停弹簧倾角、点击 180° 翻转与三档色温环境光，离线 60fps |
| **03 霓虹峡谷 3D 低空飞行** | 5 文件工程 `neon_canyon/` | 自动生成 `index.html`、`styles.css`、`terrain.js`、`audio.js`、`game.js`，含合成波线框峡谷、穿环加速连击、Web Audio 实时合成音效与键鼠切换，离线 60fps |

<details>
<summary><strong>点击展开 3 个案例的一键复制提示词（复制后在对话框输入 <code>@</code> 选中你命名的连接器，再粘贴发送）</strong></summary>

**01 黑洞引力透镜仿真 (`blackhole_studio.html`)**

```text
在当前工作区写一个纯离线单文件 blackhole_studio.html，用原生 WebGL2（GLSL 300）实时光线步进渲染带发光吸积盘和引力透镜效果的黑洞；加上左键旋转、滚轮缩放，右侧做一个简洁的中文半透明控制面板，支持切换「俯瞰盘面 / 掠过视界 / 穿越光环」三组电影机位，以及黑洞质量、自旋、吸积盘亮度、时间流速四个实时滑块，写完后本地启动检查确认零报错。
```

**02 元素全息金属典藏卡 (`gemini_holo_cards.html`)**

```text
在当前工作区写一个纯离线单文件 gemini_holo_cards.html，用原生 WebGL2 和程序化 Canvas 做出 3 张带薄膜干涉金属反光的 3D 全息典藏卡，主题为 Gemini 4 的 06 C（Carbon）、01 H（Hydrogen）、10 Ne（Neon）；支持鼠标悬停弹簧 3D 倾角与视差、点击 180° 翻转看背面、顶部切换「一字排开 / 聚焦单卡」以及三档色温环境光，不依赖任何外部图片和 CDN，写完后帮我本地打开验收。
```

**03 霓虹峡谷 3D 低空飞行 (`neon_canyon/`)**

```text
在当前工作区新建 neon_canyon 目录，按多文件工程结构（index.html、styles.css、terrain.js、audio.js、game.js）写一个纯离线原生 WebGL2 3D 低空飞行游戏「霓虹峡谷低空飞行」：合成波落日与霓虹线框峡谷、穿越空中能量光环触发加速与连击、躲避赤红能量柱与峡谷绝壁，用 Web Audio 实时合成引擎和穿环音效，支持 WASD/方向键与鼠标自动切换、顶部显示得分/最高分/连击/空速/FPS 与暂停重开按钮，写完后本地运行验收无控制台报错。
```

> 复制后在网页版 Gemini 或 ChatGPT 对话框输入 `@` 选中你命名的连接器，再粘贴发送即可。

</details>

## 连接通道前置依赖与代理说明

本地控制台内置 3 类连接卡片（支持独立开关同时在线），下载或切换通道前可按下表核对本机依赖与代理要求：

| 连接通道 | 本机环境与加密密钥依赖 | 云端边缘 TLS 终结、鉴权配额与超时边界 | 网络与代理要求（含中国大陆实测边界） |
| :- | :- | :- | :- |
| **通道 1 首选：系统内置 OpenSSH 免登录直连**<br>（`--mode openssh` · `*.srv.us` 固定地址） | 直接调用 Windows 10/11、macOS、Linux 系统自带 OpenSSH（`ssh`）客户端与出站 TCP `22` 端口，零额外二进制安装；本机持久 `Ed25519` 密钥（私钥留存本机）+ OpenSSH `SSHv2`（`ChaCha20-Poly1305` / `AES-256-GCM` + `curve25519-sha256`）加密反向隧道 | 零注册，启动等待预算 `10s`；公网 `HTTPS/TLS` 经开源公共中继 `srv.us` 边缘终结后通过 `SSHv2` 加密隧道回源本机，再经本地隔离垫片阻断 `/studio` 与 `OAuth 2.1 + PKCE（SHA-256）`、[RFC 8707](https://datatracker.ietf.org/doc/html/rfc8707) 受众隔离二次鉴权，跨关机重启网址不变（恢复卡 PNG 采用 `scrypt + AES-256-GCM` 加密） | 国内家庭宽带通常**免代理直连**；卡片内置独立开关可与备用 `*.trycloudflare.com` 同时在线（校园网/企业网拦截 `22` 端口时亦可直接开启备用通道） |
| **通道 1 备用：Cloudflare 临时加密通道（trycloudflare 备用）**<br>（独立开关 / `--mode cloudflare` / `--mode trycloudflare`） | 依赖官方 `cloudflared` 客户端（`PATH` 未预装时首次自动从 [GitHub Releases](https://github.com/cloudflare/cloudflared/releases/latest) 或 `COSMOS_CLOUDFLARED_MIRROR` HTTPS 镜像强制经 **`SHA-256`** 校验和核验下载至状态目录 `bin/`），出站 `443` 端口建立 **`TLS + HTTP/2`**（`--protocol http2`）加密隧道 | 零注册，**每次重启必换域名**；公网 `HTTPS/TLS` 在 Cloudflare 边缘终结后经出站 TLS 隧道回源本机 `127.0.0.1`（非端到端零知识盲转），由本机 `GatewayContextASGI` 与回环校验（识别 `Cf-Ray` / `X-Forwarded-*`）阻断公网访问 `/studio` 管理面，强制执行本地 **`OAuth 2.1 + PKCE（SHA-256）`** 与 [RFC 8707](https://datatracker.ietf.org/doc/html/rfc8707) 受众隔离（令牌仅存 `SHA-256` 摘要）；[官方无在线率 SLA](https://developers.cloudflare.com/tunnel/get-started/quick-tunnels/)，单控制流（`ha-connections:1`）重连有 `4–21s` 空窗（返 `530`/`1033`），限 `200` 并发在途请求与 `125s` 边缘读超时 | 国内无代理拉取 GitHub 较慢时，需开系统代理、配置 `COSMOS_CLOUDFLARED_MIRROR` 或预装 `cloudflared`；跨境高丢包环境建议开启系统 HTTP 代理降低断流率 |
| **通道 2：`Cloudflare 专属固定网关`**<br>（`--mode workers_dev` / `cf_workers`） | 纯 Python 标准库 `ssl.create_default_context()` 校验证书链，建立出站 **`443 WSS`（`TLS 1.2 / TLS 1.3` 加密 WebSocket）** 二进制多路复用长连接，**零外部二进制依赖**（无需安装 `Node.js`、`wrangler` 或 `cloudflared`）；本机自动生成 **`256-bit`（64 位十六进制）`workers_tunnel_secret`**（Windows `icacls` / Unix `0600` 当前用户独占权限） | 免费 Cloudflare 账号 + 一次性最小权限 API Token（部署完成后立即调用 `shred_cloudflare_api_token` **全零覆写并销毁**，磁盘零明文留存；支持导出 **`scrypt（N=16384, r=8, p=1）+ AES-256-GCM`** 加密恢复卡 PNG）；公网 `HTTPS/TLS` 在**用户本人名下的 Cloudflare 账号边缘（Worker + SQLite Hibernation Durable Object）**终结（Worker 入口白名单仅放行 OAuth 与 `/mcp*` 路由，`/_cosmos_tunnel` 采用常量时间比对校验 `Bearer` 隧道密钥），回源后本机拦截 `/studio` 等管理路径并执行 **`OAuth 2.1 + PKCE（SHA-256）`** 与 [RFC 8707](https://datatracker.ietf.org/doc/html/rfc8707) 受众隔离；受 [Workers Free](https://developers.cloudflare.com/workers/platform/limits/) 每日 `100,000` 次请求上限（超限返 `1027`）及 [边缘默认 `125s` 反代读超时](https://developers.cloudflare.com/support/troubleshooting/http-status-codes/cloudflare-5xx-errors/error-524/) 约束 | **中国大陆默认 `*.workers.dev` 遭全量 DNS 污染（裸连 `100%` 超时），未绑自定义域名时本机运行期间须保持系统 HTTP/HTTPS 代理（Clash / Mihomo / v2rayN 或 `HTTPS_PROXY` / `WSS_PROXY`）常开且规则覆盖 `*.workers.dev`**（首次 `/consent` 授权时浏览器亦需走代理；若设 `NO_PROXY` 须保留 `127.0.0.1,localhost,::1`）。**国内免代理方案**：在通道 2 绑定同账号下自定义域名（Active Zone）即可免代理直连 |
| **通道 3 主推：自有云服务器 24h 主站 / SSH 反向隧道**<br>（`--mode vps_hub` / `--mode vps`） | 本机 OpenSSH（`ssh`）客户端 + 一台开放 `80`/`443` 端口的 Linux 服务器；部署优先使用本机独立生成的 **`Ed25519`** SSH 密钥对（`secrets/vps_id_ed25519`，`0600` / 用户独占 ACL），首次一键部署填写的 SSH 密码**仅当次内存握手使用、绝不落盘**；`vps_hub` 经 CA 校验的出站 **`443 WSS`（`TLS 1.2/1.3`）** 与 **`256-bit`（64 位十六进制）`vps_node_secret`**（`hmac.compare_digest` 常量时间鉴权）挂载 `/_cosmos_node`，`vps` 建立系统 OpenSSH **`SSHv2`**（`ChaCha20-Poly1305` / `AES-256-GCM`）`-R` 加密反向隧道 | 一键在**用户自己的 Linux 云服务器**部署 **Caddy v2.11+** 自动签发并续期 **`TLS 1.2 / TLS 1.3` ACME 证书**（绑域名签发 Let's Encrypt 证书，未填域名签发公网 IP 短期 ACME 证书 + `sslip.io` 备用证书），**公网 TLS 完全在用户自有服务器上终结、零第三方云平台过境解密**（Caddy 拦截外网访问 `/studio` 与非 WebSocket `/_cosmos_node`，云端 `auth.json` 自动剥离 `local_api_token` 并设 `0600`，全程执行 **`OAuth 2.1 + PKCE（SHA-256）`** 与 [RFC 8707](https://datatracker.ietf.org/doc/html/rfc8707)）；**零 Cloudflare 依赖、零单日请求上限、零 `125s` 边缘超时限制**，电脑关机主站仍在线 | 国内（配已备案域名）或港新等海外服务器**全程免代理直连** |
| **通道 3 子项：`Cloudflare Named Tunnel` 与通用自建 HTTPS 反代**<br>（`--mode cloudflare_token` / `--mode custom` / `reverse_proxy`） | `cloudflare_token` 依赖经 **`SHA-256`** 校验的官方 `cloudflared` 客户端（支持首次自动下载或 `COSMOS_CLOUDFLARED_MIRROR` 镜像）建立出站 `443` **`TLS + HTTP/2`**（`--protocol http2`）加密隧道，令牌按用户独占权限存于 `secrets/` 并在日志脱敏为 `[REDACTED_TUNNEL_TOKEN]`；`custom` / `reverse_proxy` 零额外隧道二进制依赖，直接对接自建 Caddy / Nginx 反代或 FRP 通道 | `cloudflare_token` 依赖 Cloudflare Zero Trust 账号、已激活托管域名（Active Zone）及后台指向 `http://127.0.0.1:8096` 的 Public Hostname 转发，公网 `HTTPS/TLS` 在用户自己的 Cloudflare Zero Trust 边缘终结（受边缘 `125s` 读超时约束）；`custom` / `reverse_proxy` 公网 **`HTTPS / TLS 1.2/1.3`** 在用户自控的 Caddy / Nginx 反代终结（或经 FRP TLS SNI 透传），本机校验受信任 `Host` 白名单（未知域名返 `421`）；两者回源本机后均阻断 `/studio` 并执行 **`OAuth 2.1 + PKCE（SHA-256）`** 与 [RFC 8707](https://datatracker.ietf.org/doc/html/rfc8707) 受众隔离 | 自定义域名免受 `workers.dev` 污染；走 Cloudflare 时须在后台关闭 `Bot Fight Mode` 并对 `/mcp*` 与 OAuth 路径跳过托管质询，避免拦截 Google / OpenAI 云端请求；自建反代取决于所选机房网络 |

> 完整分步配置与排障细节请参阅 **[docs/04_三大连接通道选型与网络排障手册.md](docs/04_三大连接通道选型与网络排障手册.md)**。

## 本地可视化控制台（`Cosmos Studio`）与会话级目录锁

<p align="center">
  <img src="assets/readme/studio-console.png" alt="WebAI2PC Cosmos Studio 本地可视化控制台：展示三路网关独立开关、L1-L4 工作目录权限分层与活跃会话目录锁雷达" width="100%" />
</p>

首次访问项目目录时，服务端按大小写不敏感顺序自动识别目录内的 `./AGENTS.md`、`./agent.md` 或 `./CLAUDE.md`：默认采用单次轻量路径提醒由 AI 按需主动读取，也可在本地控制台「工具与扩展」首屏切换为首次访问自动附带全文（支持子目录局部规范叠加与无状态 `ctx_rev` 跨窗口去重）或完全关闭。

控制台同时内置 `think + blackboard` 思考工作台、跨会话协同与会话级目录锁定面板，支持在「关闭（纯净模式） / 单人慢思考（默认） / 多会话协同」三档预设间切换，并提供四档会话 ID 策略（`auto` 自动兜底、`nudge` 软引导、`required_fast` 首调零等待直通发号、`strict` 严格握手发号）与「新领号会话默认只读」（`new_session_permission="readonly"`）防越界开关：可在工作目录旁一键复制预锁会话唤醒词，或在活跃会话雷达中按 `sid-xxxxxx` 即时切换「不限 / 读放开·写锁死此目录（`write_fence`） / 读写全锁死此目录（`full_jail`） / 仅只读」及禁用原生 Shell。

> 想看 **连接原理图、安全兜底图、16 项内置工具清单与移动端实拍**？请进入 **[二级文档中心（docs/）](docs/README.md)**。

## 常见问题解答（FAQ）

### 1. 网页版 Gemini 或网页版 ChatGPT 真的能直接读写我 Windows / macOS / Linux 电脑上的文件并跑代码吗？
可以。网页版 Gemini（[Custom Connected Apps](https://support.google.com/gemini/answer/17209137?hl=en&co=GENIE.Platform%3DDesktop)）与网页版 ChatGPT（[Custom MCP Servers](https://help.openai.com/en/articles/12584461-connecting-custom-mcp-servers-in-chatgpt)）均原生支持接入标准远程 HTTPS MCP 服务。WebAI2PC 在本机启动受控 MCP 服务端与出站加密网关，让网页 AI 在授权文件夹内直接检索修改工程代码、运行无窗终端命令与 Python 脚本、原样修订 `.docx` / `.xlsx` 文档。

### 2. 使用 WebAI2PC 需要额外购买 Gemini API Key 或 OpenAI API Key 吗？
不需要。WebAI2PC 本身不调用任何第三方大模型计费 API，而是由你已经登录的网页版 Gemini 或 ChatGPT 反向调用你电脑上的本地工具，零额外 API 费用。

### 3. WebAI2PC 和 `Claude Code`、`Gemini CLI`、`Codex CLI` 等终端命令行工具有什么区别？
两者互补且可在同一仓库并存：命令行 Agent 适合坐在电脑前用终端配合 API / CLI 额度交互；WebAI2PC 则把**网页端与手机端 AI**直接连回本机——不仅复用已有网页会员，还能出门在外用**手机端 Gemini App**远程控机、搭配云端 **Scheduled Actions / 定时任务**自动巡检、在同一轮对话中融合云端连接器（Gmail / Drive / 日历 / Deep Research）与本机硬盘读写，并内置 `.docx` / `.xlsx` 保真修订（详见 [WebAI2PC vs. CLI Coding Agents](docs/en/webai2pc-vs-cli-agents.md)）。

### 4. 把本地 MCP 服务开放给云端网页 AI 安全吗？怎么防止越界或误删？
WebAI2PC 在协议与系统底层强制执行多重隔离：公网隧道硬性阻断 `/studio` 管理后台（返 `HTTP 403`）；公网 `/register` 与 `/authorize` 仅放行 Google Gemini 与 OpenAI ChatGPT 官方 HTTPS 回调域名，配合 `PKCE S256`、4 位防钓鱼核对码与 6 位动态配对码（或同机回环一键放行）；数据库仅存令牌 `SHA-256` 摘要；文件修改限制在显式添加的工作目录（或 `sid-xxxxxx` 会话级目录锁）内，每次写前自动生成 `<state_root>/history` 快照，删除移入 `<state_root>/trash` 回收箱，托盘右键可 `0.1s` 切回只读并终止子进程；处理不可信外部文件还可直接运行在仓库随附的 `sandbox/`（Docker / Windows Sandbox）隔离容器中。

### 5. Windows 上需要提前安装 Python 或去路由器配端口映射吗？
都不需要。Windows 发行包 `Cosmos-MCP-v1.2.2-win64-full.zip` 已内置官方 Python 3.12 运行时，解压双击即可启动；三大网关通道全部采用本机主动出站加密长连接（`SSHv2` 22 端口或 `TLS / WSS` 443 端口），家庭、校园与办公网均无需配置路由器端口转发。

## 二级教程与专题指南（[`docs/`](docs/README.md) & [`docs/en/`](docs/en/README.md)）

| 文档 | 内容 |
| :- | :- |
| **[实测兼容性与能力边界矩阵（COMPATIBILITY.md）](COMPATIBILITY.md)** | 各大宿主账号要求、Windows/macOS/Linux、16 项工具、Office/多模态格式与 6 矩阵 CI 实测表 |
| [01. 网页版 Gemini 与手机远程连接教程](docs/01_网页版Gemini与手机远程连接教程.md) | 下载启动、免审批 `Always allow` 总开关与手机端同步控机 |
| [02. 网页版 ChatGPT 工作区与个人只读接入教程](docs/02_网页版ChatGPT工作区与个人只读接入教程.md) | `/mcp` 全量模式与 `/mcp/readonly` 只读模式配置、`Chat` 与 `Work` 模式分工 |
| [03. 本地控制台面板与扩展包指南](docs/03_Cosmos_Studio面板与扩展包指南.md) | 4 档安全模式、目录分层、浏览器与桌面扩展包、Docker / Windows Sandbox |
| [04. 三大连接通道选型与网络排障手册](docs/04_三大连接通道选型与网络排障手册.md) | OpenSSH 免登录固定通道、Cloudflare 专属固定网关、自有 VPS `24h` 主站与排障 |
| [05. 多智能体并行与实战工作流教程](docs/05_多智能体并行子任务与实战工作流教程.md) | Skills 守则导入、Office 保真修订、多路并行子任务实战 |
| [AI 陪配单文件教程（docs/AI_SETUP_GUIDE.md）](docs/AI_SETUP_GUIDE.md) | 面向 AI Agent 直读的自动化安装与网页连接器配置指南 |
| [English Topic Guides (`docs/en/`)](docs/en/README.md) | Gemini PC Setup · ChatGPT Office Access · Self-Hosted OAuth 2.1 MCP · Security & Session Locks · WebAI2PC vs CLI Agents |

更多工程与安全文档：[English Primary README (`README.md`)](README.md) · [AGENTS.md](AGENTS.md) · [host_skills/SKILL.md](host_skills/SKILL.md) · [PRIVACY.md](PRIVACY.md) · [SECURITY.md](SECURITY.md) · [CHANGELOG.md](CHANGELOG.md)

## 开源许可

本项目基于 [MIT License](LICENSE) 开源发布。
