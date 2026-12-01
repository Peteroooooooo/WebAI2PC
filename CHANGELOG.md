# 版本变更记录（CHANGELOG.md）

本项目遵循语义化版本号（Semantic Versioning）规范。

## [1.2.2] - 2026-12-01

围绕可配置会话持久 ID（含 `required_fast` 首调零等待直通发号）与会话级目录锁定引擎（`write_fence` / `full_jail` / `new_session_permission="readonly"`）、`think + blackboard` 慢思考工作台与六维跨会话协同策略、`workers.dev` 应用层双向心跳与防风暴重连自愈、原生多模态处理与双宿主线协议适配、`project_rules_mode` 三态项目规范与无状态 `ctx_rev` 跨窗口去重、连接配对单一真源与 `/consent` 双端防死胡同以及中英双语文档体系（`README.md` / `README_CN.md` / `COMPATIBILITY.md` / 英文专题教程）完成升级收口。

### 新增与升级功能（Added & Changed）
- **可配置持久会话 ID 握手（`auto` / `nudge` / `required_fast` / `strict`）与会话级目录锁定（`sid-xxxxxx`）**：
  - `core/mindboard.py`、`core/guard.py`、`core/proc.py` 与 `protocol/` 联动实现四档 `session_id_policy`：默认 `auto` 零打扰兼容；`nudge` 首次写调用温和提示；`required_fast` 在新对话首调传 `caller="new"`（或留空）时零等待当场签发持久令牌 `sid-xxxxxx`、立即执行本次调用并在普通 JSON 与多模态 `content[0]` 顶部注入 `assigned_session_id` / `session_id` / `_session_notice`（省去额外握手重试往返，同时拒绝伪造/占位词）；`strict` 对全量读写与执行工具强制两步握手核验。开启 `required_fast` 或 `strict` 时动态将 `caller` 修饰为各工具首个必填参数并通过 `notifications/tools/list_changed` 实时推送。
  - 新增请求级 `session_confinement_scope` 与 SQLite 持久化会话安全画像，支持在不突破全局工作目录交集底线的前提下按会话独立配置 `write_fence`（读放开·写锁死锁定子目录，硬拦截 `.git/hooks` 与 `.git/config` 篡改）、`full_jail`（读写与默认 `cwd` 全锁死锁定目录）、`max_tier="readonly"`、`allow_native_shell=False` 及 `new_session_permission="readonly"`（防换号越狱），并为受限 Python 子进程局部注入 `sys.addaudithook` 运行时路径围栏。
  - `Cosmos Studio` 新增四档会话 ID 策略切换、「新领号会话默认锁为只读」开关、工作目录行旁一键「复制预锁会话词」（`POST /api/studio/mindboard/session_lock` `action="mint_preset"`）以及活跃会话雷达实时目录锁/备注名/原生 Shell 管控栏。
- **`workers.dev` 专属网关应用层双向心跳与防风暴自动重连自愈**：
  - `launcher/cf_workers_gateway.py` 与 `CosmosRelayDO` 新增 17 字节二进制应用层双向心跳帧（`FRAME_APP_PING` / `FRAME_APP_PONG`，静默向后兼容存量已部署 Worker），使保活探测真实穿透 Durable Object 数据面而非仅停留在边缘自动 Pong，并支持 `<500ms` 原位 `request_reconnect()`。
  - `launcher/daemon.py` 将 `workers_dev` 端到端 `/healthz` 巡检收敛至 `45s`，隔离 WSS 握手状态重置与端到端连续失败计数，仅在 DO 明确返回 `503 tunnel_offline` / `504 gateway_timeout` 或此前已就绪通道连续退化时触发有界重连（未恢复超时重连严格封顶 `<=2` 次，避免分流代理抖动引发重连风暴）。
- **中英双语主文档体系、`COMPATIBILITY.md` 实测矩阵、GEO 结构化 `FAQ` 与英文场景专题指南**：
  - 重构英文主入口 `README.md`（同步镜像 `README_EN.md`）与完整简体中文主入口 `README_CN.md`，补齐首行 `# H1` 标题、全仓图片语义化 `alt`、官方账号资格对齐说明及结构化 `FAQ`；新增 `COMPATIBILITY.md`（覆盖 7 类宿主/账号档位、三大桌面系统与 6 矩阵 CI、16 核心工具与 Office/多模态保真边界、5 种加密通道），并在 `docs/en/` 新增 5 篇面向 Gemini Web 连 Windows、ChatGPT 本地文件与 Office 修订、自托管 OAuth 2.1 远程 MCP、目录围栏安全架构及对比 CLI Agent 的独立专题指南，同步扩充 `pyproject.toml` 与 `server.json` 检索元数据。
- **`think + blackboard` 慢思考工作台、六维可配策略与 Studio 三档预设 / 活跃会话雷达**：
  - 新增纯标准库 `core/mindboard.py`（SQLite WAL 落盘、责任域历史锚定与 `expected_rev` 乐观并发控制）及六维可热更新 `mindboard_policy`（`mode`、`isolation`、`session_id_policy`、`instructions_mode`、`piggyback_mode`、`scope_guard` 及 `max_piggyback_chars`、`readonly_allow_post`）：默认 `solo` 模式保持精确 16 项核心工具（暴露 `think`，`workspace_memory` 保持 100% 兼容别名可调），切换 `collab` 模式动态暴露 `think + blackboard` 共 17 项工具并自动推送 `notifications/tools/list_changed`，`off` 模式纯净隐藏相关工具与 `session_id` 参数；支持文本与多模态响应首块自动捎带未读定向消息（`_incoming_messages`）与公开黑板提醒（`_blackboard_bell`）。
  - `Cosmos Studio`「工具与扩展」面板新增「思考工作台与跨会话协同」卡片（含「关闭 / 单人慢思考 / 多会话协同」三档联动预设、高级六维策略折叠栏、近期活跃会话雷达及人工定向批注 / 一键解锁责任域操作，完整覆盖中英双语切换）。
- **原生多模态处理内核与 Gemini / ChatGPT 双宿主协议自适应**：
  - 新增零顶层第三方导入的 `core/multimodal.py` 多模态处理内核：`read_file` 原生支持图片无损裁剪（`crop_box`）、GIF/WebP 动图关键帧分镜网格、SVG 源码与 PNG 光栅化双输出、PDF 按页切片与 `auto/image/pdf` 渲染、`.docx/.pptx/.xlsx` 内嵌媒体提取与公式/超宽列检查、`.ipynb` 按 `cell_index` 读取输出图像，以及 7 类音频与 4 类视频按秒切片与纯标准库双色声学波形/削波诊断图；`write_file` 新增 `mode="append_base64"` 分块二进制写入与 `expected_sha256` 落盘校验，并补齐二进制魔数识别与 GB18030 控制字符乱码拦截。
  - `protocol/transport.py` 与 `vps_hub` 按目标宿主自适应多模态线格式：对网页版 Gemini 自动封装 `<=700 KiB` `EmbeddedResource(blob)` 并附任务模式解码指引；对网页版 ChatGPT 保留标准 `ImageContent`（含声学波形图、视频分镜图与 PDF 渲染页）并主动剥离非图像二进制大块以防撑爆上下文，支持 `vps_hub` `/preview/{token}` 经 `/_cosmos_node` WebSocket 按哈希回源拉取预览流。
- **`project_rules_mode` 三态项目规范治理（默认 `hint`）与无状态 `ctx_rev` 跨窗去重**：
  - 统一 `project_rules_mode`（`hint` | `auto` | `off`，默认 `hint`）为单一配置真源：默认 `hint` 模式下首次触达工作区仅返回单行 `<220` 字符路径提醒与 `0` 字节正文，`auto` 模式自动附带规范全文，`off` 模式彻底关闭；11 项核心工具接入 12 位十六进制无状态 `ctx_rev` 版本胶囊，未变更重访保持 `0` 字节静默，文件变更或进入新子目录规则域时自动增量下发，并硬拦截向上遍历宿主机 `~/.*` 全局隐藏目录。
- **网页版 ChatGPT `Work` 模式 `403` 自动降级私有 `ChatGPT Sites` 与可撤销 `cmcp_*` PAT**：
  - 新增回环专属 `POST /api/studio/chatgpt-oneclick` 与 `/api/studio/tokens/mint`，签发或复用仅存 `SHA-256` 摘要、按读写/只读受众隔离的可撤销 `cmcp_*` 个人访问令牌（支持通过 `/u/<endpoint_secret>` 隐身路径门禁并保留 `403` 跨端点越权拦截）。
  - 升级中英双语 `@Plugin Creator` 四步一键配置提示词：优先按标准 OAuth 2.1 接入 `/mcp` 或 `/mcp/readonly`；当工作区策略拦截外部自定义 MCP 返回 `403` 时，自动选用非 `*.workers.dev` 就绪通道在 `ChatGPT Sites` 部署仅本人可见私有插件（剥离转发 `Origin`、通知返 `202`、补齐打包 `SKILL.md`）并实调 `pc_get_status` 完成验证。
- **本机凭据加密箱、独立 `totp_secret.key`、公网 OAuth 回调白名单、`srv.us` 公钥钉死与自更新验签**：
  - 新增 `core/crypto_box.py` `AES-256-GCM` v2 本机加密箱（结合 Windows DPAPI / macOS Keychain / `0600` 独立根密钥，与 `master_seed` 彻底解耦）；将 6 位动态配对码密钥独立隔离至 `secrets/totp_secret*.key`（`0600` 及当前用户独占 ACL），身份恢复卡 PNG 升级至 `scrypt(N=65536, r=8, p=1) + AES-256-GCM` 并完整携带 `endpoint_secret`。
  - 非回环公网 OAuth `/register` 与 `/authorize` 严格锁定 Google Gemini 与 OpenAI ChatGPT 官方 HTTPS 回调地址白名单，并在 `/consent` 页展示回调域名核验与防代点提示；`srv.us` 通道默认钉死官方 `ssh-ed25519` 主机公钥（`StrictHostKeyChecking=yes`）与现代加密套件，`core/net_power.py` 强制出站 `TLS 1.2+` 下限。
  - 新增 `launcher/updater.py`、`cosmos-mcp update` 子命令及 `get_status(check_update=True)` / `bg_command(action="self_update")` 零断流热更新：支持官方 GitHub HTTPS 域名白名单、`SHA256SUMS.txt` / `.sha256` 完整性摘要与 `Ed25519` 离线数字签名核验（`scripts/build_release.py` 同步产出 `.sha256`、`SHA256SUMS.txt` 与可选 `.sig`）、防降级锁、保留临时隧道不断连的工作进程热重载（`worker_hot_reload`）及 15 秒 `/healthz` 看门狗自动回滚。
- **`Check Connectivity` 五层端到端一键连通自检、双语控制台与一键卸载套件**：
  - `launcher/doctor.py` 新增 `run_connectivity_check`（接入 `cosmos-mcp doctor --probe`、`POST /api/studio/connectivity-check` 与 Studio 顶栏/网关卡片自检面板），4 秒内并发探测本机回环 `/healthz` 与 `NO_PROXY`、系统代理与隧道二进制、公网 `/healthz`、OAuth 发现与 `/mcp` 401 Bearer 握手及浏览器直连可达性，支持一键复制脱敏诊断报告。
  - Studio 升级中英双语实时切换、3 组离线原生 WebGL2 本地实机案例以及「工具与扩展」可配置业务边界开关（`allow_loopback_dev`、`protect_dotenv_files`、`protect_host_credentials`、`block_destructive_commands`、`reset_l4_on_reboot` 等）；随包提供 `一键卸载_Cosmos_MCP.bat` 与 `uninstall_cosmos_mcp.sh` 全平台一键清理脚本。

### 修复与改进（Fixed & Improved）
- **连接配对单一真源、`/consent` 双端防死胡同、合盖唤醒/慢网隧道自愈及 `U+200C`/多模态/UTF-8 协议加固**：
  - 统一 `get_canonical_dynamic_pair_code` 6 位动态配对码派生/轮换单一真源，并在 `provision_vps_hub_oneclick` 部署包中以 `0600` 权限同步 `secrets/totp_secret.key` 与隐身路径 `/_cosmos_node` 路由；桌面端 `/consent` 默认展开 6 位动态配对码备选栏、移动端移除不可达的本机回环桥接按钮、无 Cookie 容器回跳 `/consent/complete` 时单次销毁凭证并优雅回退 `?bridge_fallback=1`，同时修复无头 Linux 环境下出站隧道网关误判远端主站模式的问题，并将 `studio.js` 浏览器跨域探测受限状态如实标为 `uncertain`（待确认）消除假绿灯。
  - `SrvUsSshTunnelSupervisor` 为含空格路径补齐引号、解耦 DoH 阻塞门禁、新增 8 字节 `SSH-2.0-` 协议横幅探测自动切代理与慢网重连保护；守护进程连续 3 次公网探测失败自动重启僵尸隧道、工作进程排空延长至 `15s` 并支持多跳 `refresh_token` 宽限重放（`RT1 -> RT2 -> RT3`）与旧网关槽位别名无缝续期。
  - `protocol/dispatcher.py` 对文件写入、多块编辑与脚本执行参数递归剥离宿主回显的 `U+200C` 零宽字符（确保落盘源码零污染），`transport.py` 与 `jsonrpc_lite.py` 对 ChatGPT / OpenAI 宿主剥离 Gemini 专属沙盒提示词，且 `/mcp` 与 `/mcp/readonly` 对非法 UTF-8 请求体统一返回 HTTP `400` 与标准 JSON-RPC `-32700` 解析错误。
- **修复 `DOM-02` Windows AST/ADS 冒号误杀、放行 C++ 扩展 `-I` 编译并阻断跨子目录错替**：
  - 修复 `core/guard.py` 在 Windows 下扫描 `run_python` 代码 AST 字符串时将 `http://`、`v1.2.0:Makefile` 或盘符冒号误判为越界路径或 NTFS 交换数据流（ADS）的问题，放行编译器头文件参数 `-I<workspace>` / `/I<workspace>` 正常编译 C/C++ 原生扩展，并消除 `core/path_heal.py` 跨子目录同名文件的静默错替。
- **受管子进程沙箱 `TMP` 会话隔离、审计 `target_path` 补齐与忙时配置写保护**：
  - `core/proc.py` 与 `core/sandbox_hook.py` 为受限子进程分配按会话隔离的受管 `TMP/TEMP` 临时目录，在 `logs/audit.jsonl` 补齐规范化 `target_path` 字段，并在存在在途活跃任务时保护关键运行配置不被并发改写中断。
- **修复隧道关闭死锁、Cloudflare DO 重放、WebSocket 隐身前缀剥离与跨平台进程锁细节**：
  - 修复 `SrvUsSshTunnelSupervisor.stop()` 先关 `stdout` 后终止子进程导致的 `BufferedReader` 死锁，解决 Cloudflare Durable Object 僵尸连接重放与流式空闲超时拆分问题；补齐 WebSocket 请求对 `/u/<endpoint_secret>` 隐身前缀的统一剥离、进程 `create_token` 防 PID 复用校验、便携版 `<state_root>/python-embed` 优先解析及 Windows 工作进程优雅排空 `Connection: close` 收尾。

## [1.2.1] - 2026-11-27

围绕三路多网关独立开关并存、第 4 档 `L4` 全盘顺畅开发模式、内置 `/tutorials` 交互式教程中心、4 套可替换主题与 4 朝向 IP 图标包、`.env` 外置配置治理、进程守护加固以及新手首屏与授权页无障碍体验做升级收口。

### 新增与升级功能（Added & Changed）
- **三路多网关独立开关同时在线并存**：
  - `Cosmos Studio` 3 张连接卡片（`instant` 免登录 `srv.us`/`trycloudflare`、`workers_dev` Cloudflare 休眠网关、`self_hosted` 自有云服务器 24h 主站或固定域名）右上角均升级为独立启停开关，支持多路网关同时连通在线、互不挤占断连，并在顶部连接栏与教程页提供多网关实时状态切换条；第 2 类网关保存地址后支持免重填 API 令牌直接开关重连。
- **新增第 4 档 `L4` 全盘顺畅开发（不限目录）安全模式**：
  - 在 `L1` 只读浏览、`L2` 仅改文件禁跑命令、`L3` 工作区内顺畅开发基础上新增 `L4`（`tier4_full_power`），允许跨本机任意目录读写文件与执行命令，同时保留 `.undo_history` 写前快照、安全回收箱防物理直删、只读参考目录保护及 `<状态目录>/secrets` 凭据隔离。
- **内置 `/tutorials` 交互式教程中心、4 套明暗风格包与 4 朝向 IP 图标体系**：
  - 新增本地 `http://127.0.0.1:8096/tutorials` 6 章 24 步交互式教程页，自动读取并注入本机当前就绪网关的 `/mcp` 与 `/mcp/readonly` 真实地址及配对码，支持关键词即时检索与学习进度本地保存。
  - 新增 `themes.css` 与 `brand-packs.js` 可替换视觉层，提供 `warm-paper`、`obsidian-emerald`、`cupertino-frost`、`graphite-mono` 4 套明暗双模风格包与 4 套 IP 图标包（支持朝右、正面、朝左与活跃任务自动切换 `working` 专注姿态）。
- **`.env` 外置配置治理、进程守护加固与启动脚本透传保护**：
  - 支持本地未入库 `.env` 外置环境变量加载与 `.env.example` 占位模板治理；加固 `daemon.py` 多网关状态同步、子进程树回收、无弹窗静默重连与 Windows 托盘状态提示。
  - `一键启动_Cosmos_MCP.bat` 与 `start_cosmos_mcp.sh` 新增未解压直接在压缩包预览窗口双击运行时的中文拦截指引，并支持 `start`、`stop`、`restart`、`status`、`doctor`、`permissions`、`agent-setup`、`reset-password`、`uninstall`、`--help` 等子命令原样透传。

### 修复与改进（Fixed & Improved）
- **修复前端首屏对比度、同步打开手势、冷启动引导与本地 Bearer 自动化鉴权**：
  - 修复 `#copy-wake-prompt-btn` 与深色模式下 `/consent` 主按钮 `#local-bridge-approve-btn` 的文字背景对比度，确保 4 套风格浅/深 8 种组合下对比度全部 `>= 4.5:1`；点击 `#open-gemini-connectors-btn` 时立即同步打开新标签页保留浏览器 `userActivation` 手势，后台异步探测 `*.workers.dev` 仅做页面代理提示而不阻断跳转。
  - 收紧 `1280x720` 首屏纵向间距并保持冷启动握手等待期两步引导常驻；在「网页版 ChatGPT」面板补齐操作守则与首句测试词复制按钮；修正 `#theme-toggle-btn` 切换文案并隐藏非调试态下的内部属性与宣传片导出按钮；对齐 `tutorials.html` 按钮名称、中英文菜单对照与 `Cosmos MCP · WebAI2PC 本地控制台` 品牌标识。
  - `studio/routes.py` 支持本机回环请求携带合法 `Authorization: Bearer <local_api_token>` 时免除浏览器随机 `csrf_token` 校验（Cookie 会话仍强制校验 CSRF），便于 CLI 与本地自动化脚本调用 `/api/studio/identity/export_png` 等管理接口。
- **修复真实 Chromium 公网 `/consent` 同机一键放行 `403 origin_mismatch`**：
  - `protocol/oauth.py` 将 `GET /consent` 页面响应头调整为 `Referrer-Policy: same-origin`（仅在带票据或授权码的 `302` 重定向响应保留 `no-referrer`），消除浏览器因 `no-referrer` 将同源表单提交置为 `Origin: null` 的问题。
  - 当同站浏览器因隐私扩展剥离 `Origin` 头时，自动保留所选权限并展开 6 位动态配对码输入框供手动核验；异源请求与 `Sec-Fetch-Site: cross-site` 请求继续返回 `403`。
- **修复首次冷启动默认通道、PNG 恢复卡导入覆盖与自有服务器主站（`vps_hub`）路由**：
  - `launcher/cli.py` 首次冷启动默认使用 `public_gateway`；第 1 类卡片补充临时快速通道与免登录固定网址双向切换按钮；导入恢复卡后先刷新磁盘配置再持久化以保留 `workers_dev` 地址，并支持 `secrets/srvus_ed25519` 变更自动重连。
  - `vps_hub` 模式下默认展开 6 位动态配对码输入框并加密同步本机 `secrets/auth.json`；`dispatcher.py` 在 `target="auto"` 下将相对路径默认路由至在线本地电脑工作区；修正文档中 `--tool-prefix` 与 `scan_host_global_skills` 参数说明及双发行包选择指引。

## [1.2.0] - 2026-11-26

围绕零登录固定连接体验、全链路零回环地址泄露、真实唤醒词复制与离线绿色包做收口加固。

### 新增与升级功能（Added & Changed）
- **第 1 类默认免登录连接支持持久化 `srv.us` 固定网址与 4 秒无感降级**：
  - `launcher/tunnels.py` 新增 `SrvUsSshTunnelSupervisor`，使用本机持久化的 `secrets/srvus_ed25519` 密钥连接 `srv.us:22`，获取跨关机重启不变的 `https://<hash>.srv.us/mcp` 地址；若当前网络封锁 `:22` 端口或节点维护，`launcher/daemon.py` 在 4 秒内无感降级至 `trycloudflare.com` 快速通道。
  - Studio 面板如实区分显示「免登录固定网址（`*.srv.us`）」与「免登录临时网址（`*.trycloudflare.com`，重启会变）」，临时态自动隐藏无效恢复卡导出按钮，并在首次完成网页端 OAuth 绑定后在顶部成功横幅提供一键开启开机自启开关。
- **Cloudflare 网关确定性命名、v2 全量恢复卡与代理切换 2 秒重连**：
  - `launcher/cf_workers_gateway.py` 由本机 `master_seed` 确定性派生默认 Worker 脚本名与子域，并将 `workers_dev_url`、`workers_tunnel_secret` 与 `srvus_ed25519` 私钥一并加密写入 PNG 身份恢复卡（兼容 v1 读取）；代理状态轮询缩短至 2 秒内自动重连。
  - `studio.js` 在点击连接地址复制按钮及切换至网页版 ChatGPT 视图时，对 `*.workers.dev` 地址同步执行浏览器 `/healthz` 直连预检并给出代理分流提示；第 2 类自定义域名框注明 `*.dpdns.org` 需先加入当前 Cloudflare 账号 Active Zone。
- **自有服务器 24 小时常驻主站完整工具包部署与回环桥接容错**：
  - `provision_vps_hub_oneclick` 升级为同步完整 16 核心工具包 `cosmos_mcp` 至 `/opt/cosmos-mcp-hub/` 常驻运行 `cosmos_mcp.launcher.app`（补齐增量 Caddy 配置裸 IP `default_sni`），本地电脑关机时服务器仍独立响应 Linux 工具与令牌续期。
  - `protocol/oauth.py` 当浏览器全局代理误将 `127.0.0.1` 送入代理时，验签通过后自动 `302` 跳回公网 `/consent` 页面并展开 6 位动态配对码输入框。
- **修复首句唤醒词字面量、消除建连期 `127.0.0.1` 泄露与实时安装进度展示**：
  - 修复 `studio.js` 首句唤醒测试词复制字面量问题，输出真实 `@Cosmos` 前缀以触发网页版 Gemini 连接器菜单；修正面板防休眠说明为「插电防自动休眠（笔记本合盖仍会断网）」，明确本地管理口令面板边界。
  - `daemon.py`、`tray.py`、`cli.py`、`app.py` 与 `server.json` 全面移除远程模式建连期间对 `http://127.0.0.1:8096/mcp` 的回退展示与剪贴板复制，未就绪前统一显示「正在建立加密连接…」。
  - `cli.py` 生成的 `一键启动_Cosmos_MCP.bat` 同步内置防 `WindowsApps\python.exe` 空壳多路径探测并清理残留客户端文案；`bootstrap.py` 改为实时输出中文依赖安装进度；`scripts/build_release.py` 支持 `--embed-python-dir` 与 `--wheels-dir` 离线绿色打包。

## [1.1.0] - 2026-11-26

围绕网页版 Google Gemini（含手机端）与网页版 ChatGPT 两个远程连接场景升级三类极简连接架构、裸机防劫持自举、工作区读写分层与 Office 文档安全修订能力。

### 新增与升级功能（Added & Changed）
- **定版 2 类网页宿主 × 3 类连接模式与同机免输口令授权**：
  - 统一收敛至网页版 Google Gemini（任务模式与同账号手机端，绑 `/mcp`）与网页版 ChatGPT（工作区账号绑 `/mcp`，个人账号绑只读 `/mcp/readonly`），清理面板与文档中将 `127.0.0.1` 或桌面 IDE 作为主入口的引导。
  - 新增第 1 类「一键上手就能用」（默认零登录开箱即连，公共网关未配置时自动回退免注册加密通道，同机浏览器通过 `/consent` -> `/oauth/local-bridge` -> `/consent/complete` 三步顶层回环桥接支持一键点击允许免输口令；授权成功即展示首句 `@连接器名` 测试口令一键复制横幅）。
  - 新增第 2 类「登录 Cloudflare 注册一下就行」（点击预填权限链接粘贴一次 API 令牌，约 3 秒自动认领 `*.workers.dev` 并部署免费 SQLite Durable Object 休眠中继网关与 17 字节二进制帧多路复用通道，获得终身固定 HTTPS 网址，令牌部署完即刻清零销毁）。
  - 升级第 3 类「自己的服务器和域名」（支持填写 Linux 服务器 IP 与 SSH 密码一键免明文植钥部署 24 小时常驻主站并自动签发证书，同时管理服务器与挂接的本地电脑，本地电脑关机时返回 `ERR_NODE_OFFLINE`；同时保留 Cloudflare Named Tunnel Token 与自有反向代理固定域名接入）。
- **裸机启动防微软商店 `WindowsApps\python.exe` 劫持与嵌入式绿色包支持**：
  - 升级 `一键启动_Cosmos_MCP.bat`、`start_cosmos_mcp.sh` 与 `launcher/bootstrap.py`：优先使用随包附带的 `python-embed` 绿色解释器或状态目录 `.venv`，严格剔除路径含 `\Microsoft\WindowsApps\` 的微软商店假空壳，自动扫描官方 Python `3.10` 至 `3.14`、Anaconda/Miniconda 及 `uv` 安装目录。
  - `scripts/build_release.py` 新增 `--embed-python-dir <PATH>` 可选参数，支持将解压后的官方 `python-embed` 打包进发行 ZIP 的 `python-embed/` 目录并自动开启 `._pth` 中的 `import site` 与源码检索路径。
- **原生文件夹选择框、目录父只读子读写分层与宿主技能默认隔离**：
  - 新增跨平台无阻塞原生文件夹选择框（Windows 64 位 `IFileOpenDialog`、macOS `osascript`、Linux `zenity`/`kdialog`）与常见代码目录自动发现。
  - 新增只读工作目录列表 `readonly_workspace_roots`，与可读写目录 `workspace_roots` 按最长路径前缀匹配权限（子进程沙盒同步校验并拦截只读目录写入返回 `ERR_READONLY_WORKSPACE`），支持外层总目录只读查阅、内部子项目正常读写。
  - 默认关闭宿主全局技能目录扫描开关（`scan_host_global_skills=False`），隔离本机 `~/.claude/skills`、`~/.codex/skills` 等外部目录，防止串读或污染宿主机全局技能。
- **零 C 扩展 `.docx` 与 `.xlsx` 安全修订能力**：
  - `edit_file` 新增纯标准库 `.docx` 跨 `<w:r>` 节点段落与表格文字替换（保留原有字体样式）及按需加载 `openpyxl` 的 `.xlsx` 单元格坐标修订；检测到文档正被 Word 或 Excel 打开锁表（如 `~$` 锁文件）时返回 `ERR_OFFICE_FILE_LOCKED` 自动保护，写前留存完整二进制快照并支持 `manage_files(action="undo")` 撤回。
- **多设备 `tool_prefix` 热更新、单入口 `target="auto"` 路由、Windows 托盘与笔记本电池保护**：
  - 解耦实例标识与可热更新的 `tool_prefix`，并在全量工具注入 `target="auto"` 参数支持服务器主站与本地电脑子节点按路径自动路由。
  - 新增纯标准库 `ctypes` 实现的 Windows 系统托盘四色状态圆点与快捷菜单，连续重连失败时发送无焦点抢占状态提示；`SleepInhibitor` 新增笔记本电源状态感知，交流电下保持防休眠在线，切换电池供电时自动解除防休眠并在唤醒或切网后约 1.5 秒自动重连。

## [1.0.0] - 2026-11-25

Cosmos MCP 首个公开正式版本发布。

### 新增功能（Added）
- **核心 16 项本地工具集**：内置默认开放的 16 项标准工具（`get_status`、`find_files`、`search_code`、`code_intel`、`read_file`、`batch_probe`、`web_research`、`skill_hub`、`edit_file`、`write_file`、`manage_files`、`workspace_memory`、`skill_manage`、`run_command`、`run_python`、`bg_command`），覆盖代码定位、AST 符号分析、只读批量探针、多处原子编辑、安全回收箱、无窗口命令与 Python 执行、跨会话记忆及本地技能管理。
- **网页端 OAuth 2.1 连接器与 `/mcp/readonly` 只读端点**：支持动态客户端注册（DCR）、`PKCE S256`、移动端友好的中文授权同意页与授权核对码；提供遵循 [RFC 8707](https://datatracker.ietf.org/doc/html/rfc8707) 受众隔离的 `/mcp/readonly` 纯只读端点，以及面向 Google 客户端的 `EmbeddedResource` 原生图片查看能力。
- **自包含运行环境与多模式启动器（`cosmos-mcp`）**：
  - 支持免注册 Cloudflare 临时加密通道（`--mode cloudflare`，默认 `--protocol http2` 兼容代理与校园网，支持 `COSMOS_CLOUDFLARED_MIRROR` 与 `COSMOS_CLOUDFLARED_BIN`）、Cloudflare Named Tunnel 固定域名通道（`--mode cloudflare_token --tunnel-token`）及自有服务器 SSH 反向隧道（`--mode vps`）。
  - 从免安装解压目录启动时自动同步源码至 `<状态目录>/app_src` 并创建 `<状态目录>/.venv`（支持 `COSMOS_WHEELHOUSE` 离线安装与可选 `docs` 依赖失败自动降级），移走原下载目录仍可正常开机自启与运行。
  - Windows 后台守护进程为 `uvicorn`、`cloudflared` 与 `ssh` 绑定父子同生共死 `JobObject`，并配置 `RotatingFileHandler` 轮转写入 `logs/server.log` 与 `logs/supervisor.log`。
- **一键启动脚本与容器沙盒隔离套件**：随仓库提供 `一键启动_Cosmos_MCP.bat`、`start_cosmos_mcp.sh`、`AGENTS.md`、`PRIVACY.md`、`manifest.json`、`server.json` 及 `sandbox/`（Docker 与 Windows Sandbox）隔离配置。
- **Cosmos Studio 本地可视化控制台与可选外设包**：提供五大功能页、单次口令会话解锁与本机一键切只读按钮；内置独立隔离配置目录的 `browser_use` 受管浏览器包与零焦点抢占的 Windows `cua_window` 桌面窗口操控包（非 Windows 平台自动跳过注册）。
- **全仓发行打包与隐私门禁（`scripts/build_release.py`）**：支持生成发行压缩包并对全仓代码、测试、脚本与文档执行 SHA-256 一致性及用户名、主机名、私人路径、私有扩展残留硬拦截检查。
