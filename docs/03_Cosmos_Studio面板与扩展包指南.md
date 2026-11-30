# 03. Cosmos Studio 面板、Windows 托盘与扩展包指南

`Cosmos Studio` 是随服务内置启动的可视化控制台，用于复制网页端 Gemini 与 ChatGPT 所需的 HTTPS 连接地址、打开内置交互式教程页（`/tutorials`）、切换 4 套明暗双模风格包与 4 套 IP 图标转向姿态、独立开关并存管理 3 类连接网关、管理读写分层工作区与 4 档安全模式、热启停外设扩展包以及恢复文件快照。

## 一、Windows 系统托盘、电源策略与紧急只读切换

- **Windows 托盘四色状态灯与快捷菜单**：在 Windows 桌面会话下启动服务后，任务栏通知区域常驻状态圆点图标（绿色表示公网网关已连接且已有网页会话就绪，蓝色表示本地服务就绪，橙色表示通道正在重连，红色表示连接异常；网络异常时静默更新托盘图标颜色、悬停提示与控制台状态横幅指明本地代理关闭或断网原因，全程零系统气泡弹窗打扰焦点）。右键托盘图标可一键打开控制台面板、复制 MCP 连接地址、复制首句唤醒词或切换为只读浏览模式，也可在「设置 -> 环境与系统」热开关托盘图标（`tray_enabled`）。
- **笔记本交流电与电池智能防休眠**：在「设置 -> 环境与系统」开启「插电防自动休眠」（笔记本合盖仍会断网）开关后，台式机与插交流电源的笔记本会自动维持系统唤醒防止 15 分钟息屏断连；笔记本拔掉电源改用电池供电时自动解除防休眠以节省电量，唤醒后约 1.5 秒内自动重连网关。
- **公网/隧道 `HTTP 403` 硬阻断管理面与免口令切只读**：本地管理面 `/studio` 与 `/api/studio` 仅限本机回环（`127.0.0.1` / `::1`）访问，任何来自公网网关或反向隧道的访问请求均由入站垫片与 `GatewayContextASGI` 直接返回 `HTTP 403` 硬阻断；在主控首页左栏「当前权限设置」4 档切换条点选「只读」或通过系统托盘右键菜单点击「切换为只读安全模式」，无需输入口令即可立即切至 `L1` 只读档位，并在 0.1 秒内终止所有在途命令与外设会话。

## 二、主控首页与「设置」6 大分类说明

1. **主控首页（`http://127.0.0.1:8096/`，`#workbench-view`）**：
   - **顶部双宿主连接卡与配对会话**：面向网页版 Gemini（绑 `/mcp`，名称建议填 `WebAI2PC` 或 `Cosmos`）与网页版 ChatGPT（Team / Enterprise 工作区账号绑 `/mcp`，个人 Plus / Pro 账号绑 `/mcp/readonly`，连接器名建议填 `WebAI2PC`）展示当前可用的 HTTPS 连接地址；网关就绪后在 ChatGPT 页签开放主按钮「复制一键配置提示词（发给 Work）」与「复制只读配置提示词（发给 Work）」（发给 ChatGPT `Work` 模式由 `@Plugin Creator` 按标准 OAuth 2.1 自动接入并验证，装好后日常切回 `Chat` 模式输入 `@你在连接器里填写的名称` 零扣 `Work / Codex` 额度）；可展开「首次绑定步骤与唤醒词」（含「复制 AI 守则」）与「配对与已连会话」（查看 6 位动态配对码、4 位核对码、活跃会话单个断开或点击「全部断开」吊销）；顶栏右侧提供「实战教程」（直达 `/tutorials`）、中英语言切换、深浅色切换及「设置」按钮。
   - **左下「开放工作目录」与 4 档权限实时切换**：点击「选文件夹」调起操作系统原生目录选择框（Windows 64 位 `IFileOpenDialog`、macOS `osascript`、Linux `zenity` / `kdialog`，无图形会话自动回退「浏览目录树」），并提供常用代码目录快选（首次无配置默认创建并开放 `~/CosmosWorkspace`）；支持开启「以只读参考目录添加」将外层总目录设为只读参考（`readonly_workspace_roots`）、内部子项目设为可读写（`workspace_roots`），按最长路径前缀匹配权限（误写只读目录返回 `ERR_READONLY_WORKSPACE`）。同卡片内置「当前权限设置」4 档切换条，可在 `只读`（`L1`）、`仅改文件`（`L2`）、`工作区开发`（`L3` 默认推荐）、`全盘开发`（`L4` 不限目录，保留回收箱与敏感凭据隔离）之间即时热切换（配合系统托盘右键菜单随时急停切只读）。
   - **右下「实时动态与撤回」**：分设 `在途任务`（查看 `pc_bg_command` 状态与尾部日志、一键终止在途任务）、`修改撤回`（所有代码与 `.docx` / `.xlsx` 写操作前自动在 `<state_root>/history` 留存快照，支持对比 Diff 与一键撤回，也可调 `pc_manage_files(action="undo")`）、`回收箱`（从 `<state_root>/trash` 原位恢复被清理文件）与 `调用记录` 四个页签。
2. **「设置」中心 6 大分类（`#settings/<分类>`，支持左侧导航与 URL Hash 直达）**：
   - **① 连接通道（`连接与网关`，`#settings/gateways`）**：3 张连接卡片右上角均配独立开关与实时状态标签，支持同时开启多路网关（如同时开启系统 OpenSSH 固定通道与 `Cloudflare Workers` 互不断连），主控首页顶部可一键切换当前复制的网关地址：第 1 类 **系统内置 OpenSSH 免登录直连**（零登录零额外二进制开箱即连，直接调用系统自带 `ssh` 与本机持久 `Ed25519` 密钥建立 `SSHv2` `ChaCha20-Poly1305 / AES-256-GCM` 加密反向隧道，经 `srv.us` 公网 `HTTPS/TLS` 中继连接 `https://xxxxx.srv.us` 持久固定网址并经本机隔离垫片以 `HTTP 403` 阻断 `/studio` 与执行 `OAuth 2.1 PKCE S256` 鉴权，10 秒启动等待预算，支持导出 `scrypt + AES-256-GCM` 加密 PNG 恢复卡；卡片内同时提供备用 `Cloudflare 临时加密通道（trycloudflare 备用）` 独立开关，由经 `SHA-256` 校验的官方 `cloudflared` 建立出站 `443 TLS + HTTP/2` 加密隧道并经 `Cf-Ray` / `X-Forwarded-*` 回环校验拦截 `/studio`，支持并存或 `22` 端口受阻时启用，同机浏览器点击「本机一键允许连接」直接放行）；第 2 类 **`Cloudflare 专属固定网关`（登录 Cloudflare 注册即用）**（点预填链接贴一次最小权限 API Token，约 3 秒在用户本人 Cloudflare 账号下部署免费 `Worker + SQLite Hibernation Durable Object` 网关如 `https://your-worker.your-subdomain.workers.dev` 获得终身固定网址，API Token 立即经 `shred_cloudflare_api_token` 全零覆写销毁；日常采用纯 Python `ssl.create_default_context()` 建立出站 `443 WSS` `TLS 1.2/1.3` 多路复用长连接，凭本机用户独占 `256-bit` `workers_tunnel_secret` 在 `/_cosmos_tunnel` 执行常量时间校验，公网 `HTTPS/TLS` 在本人账号边缘终结且仅放行 OAuth 与 `/mcp*` 白名单，后续直接拨开关启停免重填令牌）；第 3 类 **自有云服务器 `24h` 主站 或 自有固定域名**（子项 A `vps_hub` / `vps`：填服务器 IP，优先用本机独立生成的 `Ed25519` `vps_id_ed25519` 密钥或指定本地 SSH 私钥，首次 SSH 密码仅内存握手绝不落盘，一键在用户自有 Linux 服务器部署 Caddy v2.11+ 自动签发 `TLS 1.2/1.3` ACME 证书实现公网 TLS 自有终结零第三方过境解密，经出站 `443 WSS` + `256-bit` `vps_node_secret` `hmac.compare_digest` 挂载 `/_cosmos_node` 并剥离云端 `local_api_token` 同时管服务器与本地电脑，或走 OpenSSH `SSHv2` `-R` 反向隧道；子项 B：绑定经 `SHA-256` `cloudflared` 建立出站 `443 TLS + HTTP/2` 且令牌日志脱敏的 `Cloudflare Named Tunnel`，或由用户自控 Caddy / Nginx 终结 `TLS 1.2/1.3` 并经受信任 `Host` `421` 白名单校验的通用自建 HTTPS 反代 `custom`；全通道统一以 `HTTP 403` 硬阻断公网访问 `/studio` 并执行 `OAuth 2.1 + PKCE S256` 与 [RFC 8707](https://datatracker.ietf.org/doc/html/rfc8707) 受众隔离）。底部同时提供 `/u/<secret>` 静态防扫描路径开关（「开启 / 更换路径」）。
   - **② 鉴权与凭据（`#settings/auth`）**：集中管理同机 `127.0.0.1` 回环一键免密状态、6 位动态配对码与 4 位防钓鱼核对码、20 位固定备用口令（Windows DPAPI / 本地加密保存，支持重置口令及一键「擦除本地 txt 明文口令文件」）、可吊销专用访问密钥（PAT `cmcp_*`，本机仅存 `SHA-256` 哈希，支持单条立即吊销）以及 `/u/<secret>` 静态防扫描路径。
   - **③ 环境与系统（`#settings/runtime`）**：扫描并选择默认 Python / Conda / `.venv` / `python-embed` / `uv` 解释器，管理「开机自动启动」、「插电防自动休眠」、「显示系统托盘状态图标」、版本检查升级、服务启停与本机一键卸载。
   - **④ 工具与扩展（`#settings/tools`）**：控制 `AGENTS.md` 项目规范传递模式、网页端免逐步弹窗兼容开关、热启停「受管浏览器包」（`browser`）与「桌面窗口操控包」（`desktop`）、开关「扫描本机全局技能目录（如 .claude / .codex）」（默认关闭隔离外部客户端目录）、保存多设备 `tool_prefix` 工具前缀。内置多格式只读提取与零 C 扩展依赖的 `.docx` / `.xlsx` 安全修订能力（`pc_read_file` 查看图片并提取 PDF、`.docx`、`.xlsx`、`.pptx`；`pc_edit_file` 跨 `<w:r>` 样式节点替换 `.docx` 文字或按 `Sheet!A1` 更新 `.xlsx` 单元格与公式，遇 Word / Excel 打开占用自动返回 `ERR_OFFICE_FILE_LOCKED` 保护原文件）。
   - **⑤ 技能管理（`#settings/skills`）**：包含「本机技能与详情」、「在线市场与体检安装」、「新建技能」与「安全回收箱」四个子页，支持执行三级 AST 安全体检后安装或创建受管技能；默认仅加载开放工作区 `.agents/skills`、内置 `cosmos-mcp-guide` 守则与受管 `skills_store`。
   - **⑥ 外观与语言（`外观与图标`，`#settings/appearance`）**：配合顶栏中英语言切换与深浅色快捷按钮，支持切换 `warm-paper`、`obsidian-emerald`、`cupertino-frost`、`graphite-mono` 4 套明暗双模风格包、4 款 IP 图标包与 4 种视线朝向姿态（URL 附带 `?debug=1` 时可额外显示 `StylePack JSON` 导出按钮）。

## 三、受管浏览器扩展包（`browser` -> `pc_browser_use`）

开启「受管浏览器包」（或运行 `cosmos-mcp permissions --enable-pack browser`）后，在 `L3` 与 `L4` 模式下可使用 `pc_browser_use`（可选安装 `pip install ".[browser]"` 使用 Playwright，未安装时自动复用本机 Edge / Chrome / Chromium 无头 CDP 协议）。

- **独立配置隔离与下载路由**：固定使用 `<状态目录>/browser_profile` 独立目录运行，不读取或干扰个人日常浏览器窗口；内置同步 SSRF 守卫拦截 `file://`、云厂商元数据地址及本机受保护端口，网页下载文件默认保存至当前可读写工作目录。
- **真实 DOM 可见性过滤**：`snapshot`、`click`、`fill`、`select` 会检查元素及祖先节点的 `display`、`visibility`、`opacity` 与非零包围盒尺寸；同名隐藏移动端表单与可见桌面端表单并存时自动命中可见控件，全部不可见时返回 `ok=False` 与 `ERR_ELEMENT_HIDDEN`。
- **支持动作清单**：`open`、`snapshot`（返回可见交互节点引用如 `e1`、当前 `scroll_y` 与总高度 `scroll_height`）、`click`、`fill`、`select`、`scroll`、`list_tabs`、`switch_tab`、`open_login_window`（以 `SW_SHOWNOACTIVATE` 无焦点抢占方式打开受管登录窗口供人工扫码）、`screenshot`、`evaluate`、`close`。

## 四、Windows 桌面窗口操控扩展包（`desktop` -> `pc_cua_window`）

在 Windows 系统开启「桌面窗口操控包」（或运行 `cosmos-mcp permissions --enable-pack desktop`）后，在 `L3` 与 `L4` 模式下可使用 `pc_cua_window`。在 macOS 与 Linux 系统上启动服务时自动跳过注册该扩展包。

- **零抢焦点与作用域围栏**：全程采用离屏 `PrintWindow(2)` 抓图与后台窗口消息，每次调用核验前台焦点未变、物理光标未动、剪贴板零增量。`L3` 模式下仅允许枚举和操作归属当前开放工作目录或当前会话启动的窗口；遇到锁屏或黑屏返回 `ERR_SCREEN_LOCKED_OR_BLACK_FRAME`；关闭含未保存标记的窗口时自动拦截保护。
- **缩放坐标反算与按键合成**：长边超过 `1440px` 的大窗口抓图自动按句柄缓存 `scale_factor`，后续 `click`、`double_click`、`right_click`、`type_text`、`scroll` 在默认 `coord_space="auto"` 下自动反算回真实客户区像素坐标；多输入框按坐标递归定位目标子控件句柄写入文本；`send_keys` 支持解析 `ctrl+s`、`ctrl+shift+z`、`alt+f4` 及方向键与功能键组合。

## 五、使用 `sandbox/` 运行容器或系统沙盒隔离

除应用层读写目录护栏外，仓库根目录 `sandbox/` 提供两套系统级隔离配置：

1. **Docker 非特权容器（Linux / macOS / Windows Docker Desktop）**：
   ```bash
   COSMOS_HOST_WORKSPACE=/path/to/project docker compose -f sandbox/docker-compose.yml up -d --build
   ```
   容器以非特权用户 `cosmos`（`1000:1000`）运行，启用 `no-new-privileges:true` 与 `cap_drop: ALL`，仅挂载指定项目目录。
2. **Windows Sandbox 一次性轻量虚拟机（Windows 10/11 专业版或企业版）**：
   在项目旁创建 `workspace` 文件夹后双击 `sandbox/CosmosMCP_WindowsSandbox.wsb`，即可在独立虚拟机内只读挂载程序目录并启动服务，关闭沙盒窗口后运行环境自动销毁。
