# WebAI2PC — Connect Gemini Web, Tasks & ChatGPT to Your Local PC via MCP

<div align="center">

<img alt="WebAI2PC Logo — Open-Source Self-Hosted Remote MCP Gateway for Gemini Web and ChatGPT" src="assets/brand/webai2pc-logo-dark.svg#gh-dark-mode-only" width="360" />
<img alt="WebAI2PC Logo — Open-Source Self-Hosted Remote MCP Gateway for Gemini Web and ChatGPT" src="assets/brand/webai2pc-logo-light.svg#gh-light-mode-only" width="360" />

<p><strong>Give Web AI Real Access to Your Computer — The open-source, self-hosted remote MCP gateway connecting Gemini and ChatGPT to your local Windows, macOS, or Linux PC.</strong></p>

<p>
  <a href="https://github.com/cosmosomo/WebAI2PC/releases"><img alt="Latest GitHub Release Version of WebAI2PC" src="https://img.shields.io/github/v/release/cosmosomo/WebAI2PC?color=10B981&label=Release" /></a>
  <a href="LICENSE"><img alt="MIT Open-Source License Badge" src="https://img.shields.io/badge/License-MIT-2563EB.svg" /></a>
  <img alt="Supported Operating Systems: Windows, macOS, and Linux" src="https://img.shields.io/badge/Platform-Windows%20%7C%20macOS%20%7C%20Linux-475569.svg" />
  <img alt="Supported Protocol: MCP Streamable HTTP and OAuth 2.1" src="https://img.shields.io/badge/MCP-Streamable%20HTTP%20%2B%20OAuth%202.1-0F766E.svg" />
</p>

<p><strong>English</strong> · <a href="README_CN.md">简体中文 (Chinese)</a> · <a href="COMPATIBILITY.md">Compatibility Matrix</a> · <a href="docs/en/README.md">Docs Hub (docs/en/)</a> · <a href="docs/README.md">中文文档 (docs/)</a></p>

</div>

<p align="center">
  <img alt="WebAI2PC 3-step remote MCP workflow: launch local gateway and copy HTTPS URL, paste into Gemini Web or ChatGPT connector, and execute local files, shell, Python, and Office tools" src="assets/readme/quickstart-flow-en-dark.svg#gh-dark-mode-only" width="100%" />
  <img alt="WebAI2PC 3-step remote MCP workflow: launch local gateway and copy HTTPS URL, paste into Gemini Web or ChatGPT connector, and execute local files, shell, Python, and Office tools" src="assets/readme/quickstart-flow-en-light.svg#gh-light-mode-only" width="100%" />
</p>

> **AI Agent Setup Entry**: If you are an AI agent helping a user install or configure this repository (Cursor, Claude Code, Codex, Windsurf, Gemini CLI, WorkBuddy, etc.), read **[docs/en/AI_SETUP_GUIDE.md](docs/en/AI_SETUP_GUIDE.md)** first (Raw URL: `https://raw.githubusercontent.com/cosmosomo/WebAI2PC/main/docs/en/AI_SETUP_GUIDE.md` · 中文版 AI 陪配教程：**[docs/AI_SETUP_GUIDE.md](docs/AI_SETUP_GUIDE.md)**).

**WebAI2PC** (`cosmos-mcp`) is an open-source, self-hosted **Model Context Protocol (MCP)** server and local visual console (`Cosmos Studio`) for **Windows 10/11, macOS, and Linux**. It exposes a stateless **Streamable HTTP** endpoint secured with **OAuth 2.1 + PKCE (`S256`)** and **[RFC 8707](https://datatracker.ietf.org/doc/html/rfc8707)** audience isolation so **Google Gemini Web** (Task Mode, Scheduled Actions, and the same-account Gemini mobile app) and **OpenAI ChatGPT Web** (`Chat` mode and `Work` mode) can inspect and edit local codebases, run windowless shell commands and Python scripts, view PDFs/images, and revise Word (`.docx`) and Excel (`.xlsx`) files in place—reusing your existing web subscription with **no separate API keys to purchase**.

## Why WebAI2PC

| Dimension | Manual Browser Copy-Paste / API-Only Tools | WebAI2PC (Self-Hosted Remote MCP) |
| :- | :- | :- |
| **Subscription & Cost** | Separate per-token API bills (`$30–$100+/mo`) or manual file uploads in browser chat | **Uses your existing Gemini or ChatGPT web plan** with `$0` separate API keys; on ChatGPT Workspace plans, everyday `Chat` mode runs local tools without consuming `Work / Codex` agent quota |
| **Setup & Networking** | Port forwarding, reverse-proxy certificates, OAuth boilerplate, or terminal-only CLI lock-in | **30-second double-click launch** (`win64-full.zip` bundles embedded Python for Windows); invokes your OS built-in **OpenSSH** (`Ed25519` local key + `SSHv2 ChaCha20-Poly1305 / AES-256-GCM` + `HTTPS/TLS` + `OAuth 2.1 PKCE`), Cloudflare Workers, or your own Linux VPS |
| **Local Execution & Office** | Cloud sandboxes cannot see local repos and often break `.docx` / `.xlsx` formatting on re-export | **16 core workspace tools**: AST symbol navigation, multi-file fuzzy patching, windowless shell/Python, PDF/PPTX reading, format- & formula-preserving `.docx` / `.xlsx` in-place edits, and mobile/scheduled task access |
| **Defense-in-Depth Safety** | Unscoped disk writes or destructive `rm` commands | **Folder-scoped `L1–L4` guardrails · per-session `sid-xxxxxx` directory locks · `<state_root>/history` undo snapshots · `<state_root>/trash` recovery · `0.1s` tray read-only stop** |

## 30-Second Quick Start

1. **Download & Extract**: Grab the release archive from [GitHub Releases](https://github.com/cosmosomo/WebAI2PC/releases) (`Cosmos-MCP-v1.2.2-win64-full.zip` includes embedded Python 3.12 for zero-install Windows setup; use the standard `.zip` on macOS, Linux, or existing Python 3.10+) and extract it to a regular folder.
2. **Launch & Copy Your MCP URL**: Double-click `一键启动_Cosmos_MCP.bat` on Windows (or run `./start_cosmos_mcp.sh` on macOS / Linux). `Cosmos Studio` opens at `http://127.0.0.1:8096/` and uses your OS built-in **OpenSSH** client (`Ed25519` local key + `SSHv2` encrypted tunnel + `HTTPS/TLS` + `OAuth 2.1 PKCE S256`) to generate a persistent `https://<domain>/mcp` endpoint. (If Windows SmartScreen appears on first launch, click `More info -> Run anyway`.)
3. **Connect in Gemini Web or ChatGPT Web** (**do NOT open the `/mcp` URL directly in your browser address bar / 请勿在浏览器地址栏直接打开 `/mcp`；keep generated URLs and setup prompts strictly inside your own signed-in AI account and never post them publicly**):
   - **Google Gemini Web & Mobile**: Open [https://gemini.google.com/customize/connectors](https://gemini.google.com/customize/connectors) (or bottom-left menu `Personal Intelligence -> Connected Apps`), click `+ Custom`, paste `https://<domain>/mcp` into **`MCP Server URL`**, click `Next` to approve OAuth 2.1 ("1-Click Local Allow" on the same PC), and set `App actions` to `Always allow`. Start any chat with `@<your-connector-name>` (e.g., `@WebAI2PC`); your same-account mobile Gemini app syncs automatically.
   - **OpenAI ChatGPT Web (`Work` Mode 1-Click Setup · `Chat` Mode for Daily Coding)**: In Studio, click **`Copy 1-Click Setup Prompt (for Work)`** (or the read-only button for Personal Plus / Pro) and send it in a new ChatGPT `Work` mode chat so `@Plugin Creator` connects over standard OAuth 2.1 (if your workspace returns `403` on external custom MCP URLs, the prompt falls back automatically to an owner-only private `ChatGPT Sites` `/mcp` plugin + `SKILL.md` backed by a revocable server-side `cmcp_` secret). Once installed, invoke `@WebAI2PC` in **`Chat` mode** for fast daily coding, Office edits, and tests without consuming `Work / Codex` quota, or in **`Work` mode** for multi-app workflows and Scheduled Tasks, verifying first with `pc_get_status`.

### Let Your AI Agent Set It Up for You

Copy and send this prompt to **Cursor, Claude Code, Codex, Windsurf, GitHub Copilot, Cline / Roo Code, Gemini CLI, Trae, WorkBuddy, Web Gemini, or Web ChatGPT** (local agents with shell access will clone, start the service, and hand you the `/mcp` URL automatically; chat-only AIs will guide you step by step):

```text
Please install and configure https://github.com/cosmosomo/WebAI2PC from source for me. First read https://raw.githubusercontent.com/cosmosomo/WebAI2PC/main/docs/en/AI_SETUP_GUIDE.md . If you have local shell access, clone the latest source and start it to get my /mcp URL, then guide me step by step to connect Web Gemini or Web ChatGPT.
```

> Even if you only paste `https://github.com/cosmosomo/WebAI2PC` and say "set this up for me", local agents will find [`docs/en/AI_SETUP_GUIDE.md`](docs/en/AI_SETUP_GUIDE.md) right at the top of this README. Keep your generated `/mcp` URLs and setup prompts private to your own signed-in accounts.

## Supported Hosts & Official Connector Eligibility

WebAI2PC aligns strictly with official Google and OpenAI custom MCP policies (see **[`COMPATIBILITY.md`](COMPATIBILITY.md)** for the full OS, host, tool, and CI verification matrix):

| AI Host / Client | Official Account & Policy Requirement | WebAI2PC Endpoint | Capabilities Unlocked |
| :- | :- | :- | :- |
| **Google Gemini Web, Scheduled Actions & Mobile App** | Eligible **personal Google Account** (`18+`, **Keep Activity / History enabled**, in supported regions per [Google Help #17209137](https://support.google.com/gemini/answer/17209137?hl=en&co=GENIE.Platform%3DDesktop)); enterprise orgs connect via [Gemini Enterprise Custom MCP data stores](https://docs.cloud.google.com/gemini/enterprise/docs/connectors/custom-mcp-server/set-up-custom-mcp-server) | `https://<domain>/mcp` | All **16 core read/write & execution tools** across desktop web, Scheduled Actions, and Android/iOS Gemini App |
| **OpenAI ChatGPT Web (Business / Team, Enterprise & Edu)** | Paid Workspace plan on ChatGPT Web; Admins/Owners (or RBAC-authorized Enterprise/Edu members) create custom MCP plugins ([OpenAI Help #12584461](https://help.openai.com/en/articles/12584461-connecting-custom-mcp-servers-in-chatgpt)) | `https://<domain>/mcp` | All **16 core read/write & execution tools** in both everyday **`Chat` mode** (zero `Work / Codex` quota burn) and **`Work` mode** |
| **OpenAI ChatGPT Web (Personal Plus / Pro)** | Personal Plus or Pro web plan where OpenAI scopes custom remote MCP connections to `read/fetch` actions ([OpenAI Help #12584461](https://help.openai.com/en/articles/12584461-connecting-custom-mcp-servers-in-chatgpt)) | `https://<domain>/mcp/readonly` | **12 strictly read-only tools** enforced via [RFC 8707](https://datatracker.ietf.org/doc/html/rfc8707) `server:read` audience isolation |
| **Local `stdio` Clients (Claude Desktop, Cursor, Gemini CLI, Codex CLI)** | Any desktop OS with Python `3.10+` (`manifest.json`) | `cosmos-mcp stdio --workspace <dir>` | All **16 core tools** over local parent-bound `stdio` transport |

## One-Shot Local Showcase · Copy & Run

<p align="center"><img src="assets/readme/cases-trio-banner-en-dark.png" alt="WebAI2PC One-Shot Local 60fps WebGL2 Showcase: Black Hole Raymarching, Periodic Table Holo Cards, and Neon Canyon 3D Flight generated directly in a local PC workspace" width="100%" /></p>

With zero external textures, libraries, or CDNs, prepend `@<your-connector-name> ` (e.g., `@WebAI2PC `) in Gemini Web or everyday ChatGPT `Chat` mode (`$0` separate API bills) to generate and verify these offline WebGL2 projects at 60fps directly inside your local workspace folder:

| Case | Local Output | What Runs Locally at 60fps |
| :- | :- | :- |
| **01 Black Hole Gravitational Lensing** | Single file `blackhole_studio.html` | Raw WebGL2 (GLSL 300) real-time raymarching with glowing accretion disk & Einstein ring, 3 camera presets, and 4 live physics sliders |
| **02 Periodic Table Holo Cards** | Single file `gemini_holo_cards.html` | Procedural Canvas + WebGL2 thin-film interference metallic foil for `06 C / 01 H / 10 Ne`, spring 3D tilt, 180° flip, and 3 lighting presets |
| **03 Neon Canyon 3D Low-Altitude Flight** | 5-file project `neon_canyon/` | Generates `index.html`, `styles.css`, `terrain.js`, `audio.js`, and `game.js` with synthwave wireframe canyon, boost rings, Web Audio synth SFX, and keyboard/mouse flight |

<details>
<summary><strong>Click to expand 1-click copyable prompts (type <code>@</code> to pick your connector in chat, then paste and send)</strong></summary>

**01 Black Hole Gravitational Lensing (`blackhole_studio.html`)**

```text
Build a pure offline single-file blackhole_studio.html in the current workspace using raw WebGL2 (GLSL 300) real-time raymarching to render a black hole with a glowing accretion disk and gravitational lensing; add left-drag orbit and wheel zoom, plus a clean translucent control panel with 3 camera presets (Top Disk / Skim Horizon / Ring Flyby) and 4 real-time sliders (mass, spin, disk brightness, time scale), then launch and verify zero console errors locally.
```

**02 Periodic Table Holo Cards (`gemini_holo_cards.html`)**

```text
Build a pure offline single-file gemini_holo_cards.html in the current workspace using raw WebGL2 and procedural Canvas to render 3 thin-film interference metallic 3D collector cards for 06 C (Carbon), 01 H (Hydrogen), and 10 Ne (Neon); include spring 3D hover tilt and parallax, click-to-flip 180 degrees, a top toggle between Row Spread and Single Focus, and 3 ambient color-temperature presets with zero external images or CDNs, then open and verify locally.
```

**03 Neon Canyon 3D Low-Altitude Flight (`neon_canyon/`)**

```text
Create a neon_canyon folder in the current workspace with a 5-file structure (index.html, styles.css, terrain.js, audio.js, game.js) for a pure offline raw WebGL2 3D low-altitude flight game: synthwave sunset and neon wireframe canyon, boost/combo energy rings, red hazard pylons and canyon walls, real-time Web Audio engine and ring SFX, automatic WASD/arrow and mouse steering switch, HUD for score/high score/combo/airspeed/FPS plus pause and restart buttons, then run and verify zero console errors locally.
```

> Type `@` to select your connector in Gemini Web or ChatGPT Web, then paste and send.

</details>

## Channel Dependencies & Proxy Notes

`Cosmos Studio` includes 3 gateway cards (all supporting independent toggles for concurrent multi-gateway uptime):

| Channel | Local Runtime, Encryption & Key Dependencies | Edge TLS Termination, Auth, Quotas & Timeouts | Network & Proxy Notes (incl. Mainland China) |
| :- | :- | :- | :- |
| **Channel 1 Primary: Built-in OpenSSH Direct Connect**<br>(`--mode openssh` · `*.srv.us` Fixed URL) | Invokes your OS built-in OpenSSH (`ssh`) client + outbound TCP port `22` only (zero extra binaries on Windows 10/11, macOS, and Linux); persistent local `Ed25519` key (private key stays local) + OpenSSH `SSHv2` (`ChaCha20-Poly1305` / `AES-256-GCM` + `curve25519-sha256`) encrypted reverse tunnel | Zero signup; `10s` startup wait budget; public `HTTPS/TLS` terminates at open-source `srv.us` edge and forwards over the `SSHv2` encrypted tunnel to a local ingress shim blocking `/studio` + `OAuth 2.1 + PKCE (SHA-256)` and [RFC 8707](https://datatracker.ietf.org/doc/html/rfc8707) audience isolation so the URL stays fixed across reboots (`scrypt + AES-256-GCM` PNG recovery card) | Connects **directly without a proxy** on typical Mainland China home broadband; Card 1 includes an independent backup toggle to run `*.trycloudflare.com` concurrently or when port `22` is blocked |
| **Channel 1 Backup: Cloudflare Temporary Encrypted Tunnel (`trycloudflare` Backup)**<br>(Independent Toggle / `--mode cloudflare` / `--mode trycloudflare`) | Official `cloudflared` client (if absent from `PATH`, auto-downloaded with mandatory **`SHA-256`** checksum verification on first launch from [GitHub Releases](https://github.com/cloudflare/cloudflared/releases/latest) or `COSMOS_CLOUDFLARED_MIRROR` HTTPS mirror into state `bin/`), opening an outbound port `443` **`TLS + HTTP/2`** (`--protocol http2`) encrypted tunnel | Zero signup, **URL changes on every restart**; public `HTTPS/TLS` terminates at Cloudflare edge and forwards over the outbound TLS tunnel to `127.0.0.1` (not end-to-end zero-knowledge blind passthrough), where local `GatewayContextASGI` + loopback checks (detecting `Cf-Ray` / `X-Forwarded-*`) block `/studio` admin routes and enforce **`OAuth 2.1 + PKCE (SHA-256)`** + [RFC 8707](https://datatracker.ietf.org/doc/html/rfc8707) audience isolation (tokens stored as `SHA-256` digests only); [no uptime SLA](https://developers.cloudflare.com/tunnel/get-started/quick-tunnels/), single control stream (`ha-connections:1`) with `4–21s` reconnect gaps (HTTP `530`/`1033`), `200` max concurrent requests, `125s` edge read timeout | In Mainland China without a proxy, GitHub downloads may be slow: enable a system proxy, set `COSMOS_CLOUDFLARED_MIRROR`, or pre-install `cloudflared`; enabling a local HTTP proxy reduces disconnects on lossy cross-border links |
| **Channel 2: `Cloudflare Dedicated Fixed Gateway`**<br>(`--mode workers_dev` / `cf_workers`) | Pure Python stdlib `ssl.create_default_context()` certificate-chain verification over an outbound **`443 WSS` (`TLS 1.2 / TLS 1.3` encrypted WebSocket)** binary multiplexed connection, **zero external binary dependencies** (no `Node.js`, `wrangler`, or `cloudflared`); auto-generates a local **`256-bit` (64-hex) `workers_tunnel_secret`** (Windows `icacls` / Unix `0600` current-user-only ACL) | Free Cloudflare account + one-time least-privilege API Token (**immediately zero-overwritten and shredded** via `shred_cloudflare_api_token` right after deploy, leaving zero plaintext on disk; supports exporting **`scrypt (N=16384, r=8, p=1) + AES-256-GCM`** encrypted PNG recovery cards); public `HTTPS/TLS` terminates at **your own Cloudflare account edge (Worker + SQLite Hibernation Durable Object)** (Worker entry allowlist permits only OAuth and `/mcp*` routes, and `/_cosmos_tunnel` verifies the `Bearer` tunnel secret in constant time via `constantTimeEqual`), then locally blocks `/studio` and enforces **`OAuth 2.1 + PKCE (SHA-256)`** + [RFC 8707](https://datatracker.ietf.org/doc/html/rfc8707) audience isolation; subject to [Workers Free](https://developers.cloudflare.com/workers/platform/limits/) `100,000` req/day cap (Error `1027`) and [default `125s` edge read timeout](https://developers.cloudflare.com/support/troubleshooting/http-status-codes/cloudflare-5xx-errors/error-524/) | **In Mainland China, default `*.workers.dev` suffers full DNS pollution (`100%` direct timeout): without a custom domain, keep a local HTTP/HTTPS proxy (Clash / Mihomo / v2rayN, or `HTTPS_PROXY` / `WSS_PROXY`) continuously open with rules covering `*.workers.dev`** (browser `/consent` login also requires proxying `*.workers.dev`; keep `127.0.0.1,localhost,::1` in `NO_PROXY` if set). **Mainland proxy-free option**: bind an Active Zone Custom Domain on the same Cloudflare account |
| **Channel 3 Primary: Self-Hosted 24h Cloud Server Hub / SSH Reverse Tunnel**<br>(`--mode vps_hub` / `--mode vps`) | Local OpenSSH (`ssh`) client + a Linux server with ports `80`/`443` open; deployment prefers a dedicated locally generated **`Ed25519`** SSH keypair (`secrets/vps_id_ed25519`, `0600` / user-only ACL) while any first-time SSH password is **used in memory for that single handshake only and never written to disk**; `vps_hub` attaches `/_cosmos_node` over CA-verified outbound **`443 WSS` (`TLS 1.2/1.3`)** with a **`256-bit` (64-hex) `vps_node_secret`** (`hmac.compare_digest` constant-time auth), while `vps` opens a built-in OpenSSH **`SSHv2`** (`ChaCha20-Poly1305` / `AES-256-GCM`) `-R` encrypted reverse tunnel | One-click deploys **Caddy v2.11+** on **your own Linux server** with automatic **`TLS 1.2 / TLS 1.3` ACME certificate** issuance and renewal (Let's Encrypt cert for custom domains, or short-lived public-IP ACME cert + `sslip.io` fallback when no domain is set), **terminating public TLS 100% on your own server with zero third-party cloud decryption** (Caddy blocks external `/studio` and non-WebSocket `/_cosmos_node`, synced remote `auth.json` strips `local_api_token` under `0600`, and **`OAuth 2.1 + PKCE (SHA-256)`** + [RFC 8707](https://datatracker.ietf.org/doc/html/rfc8707) apply end to end); **zero Cloudflare dependency, zero daily request cap, zero `125s` edge timeout**, stays online `24/7` when PC is off | **100% proxy-free direct connection** on Mainland China (with ICP-filed domain) or HK/SG servers |
| **Channel 3 Sub-option: `Cloudflare Named Tunnel` & Generic Self-Hosted HTTPS Reverse Proxy**<br>(`--mode cloudflare_token` / `--mode custom` / `reverse_proxy`) | `cloudflare_token` uses the **`SHA-256`** verified official `cloudflared` client (same auto-download or `COSMOS_CLOUDFLARED_MIRROR` support) to establish an outbound port `443` **`TLS + HTTP/2`** (`--protocol http2`) encrypted tunnel, storing the token under user-only ACLs in `secrets/` and redacting logs as `[REDACTED_TUNNEL_TOKEN]`; `custom` / `reverse_proxy` needs zero extra tunnel binaries and connects behind your own Caddy / Nginx proxy or FRP relay | `cloudflare_token` uses your Cloudflare Zero Trust account + Active Zone domain + Public Hostname route to `http://127.0.0.1:8096`, terminating public `HTTPS/TLS` at your own Cloudflare Zero Trust edge (`125s` edge read timeout); `custom` / `reverse_proxy` terminates public **`HTTPS / TLS 1.2/1.3`** at your self-controlled Caddy / Nginx reverse proxy (or passes through FRP TLS SNI) while local `GatewayContextASGI` enforces the trusted `Host` allowlist (HTTP `421` for unknown hosts); both block `/studio` locally and enforce **`OAuth 2.1 + PKCE (SHA-256)`** + [RFC 8707](https://datatracker.ietf.org/doc/html/rfc8707) audience isolation | Custom domains avoid `workers.dev` DNS pollution; on Cloudflare, disable `Bot Fight Mode` and skip WAF managed challenges on `/mcp*` and OAuth paths so Google / OpenAI cloud requests are not blocked; self-hosted reverse proxies follow your server's network route |

> For full setup walkthroughs and troubleshooting, see **[Gateway Selection & Network Troubleshooting Guide (`docs/en/04_gateways_and_troubleshooting.md`)](docs/en/04_gateways_and_troubleshooting.md)**.

## Local Visual Console (`Cosmos Studio`) & Session Confinement

<p align="center">
  <img src="assets/readme/studio-console-en.png" alt="WebAI2PC Cosmos Studio Local Visual Console showing gateway controls, L1-L4 workspace permissions, and active session radar" width="100%" />
</p>

On first access to a project folder, the server discovers `./AGENTS.md`, `./agent.md`, or `./CLAUDE.md` case-insensitively: by default it emits a one-time lightweight path hint so AI reads rules on demand, and at the top of **Tools & Extensions** (`工具与扩展`) in Studio you can switch between Lightweight Hint, Auto-Attach Full Rules (with subdirectory stacking and stateless `ctx_rev` deduplication), or Off for clean blind evaluations.

Studio also includes `think + blackboard` slow-thinking, multi-session collaboration, and per-session directory confinement controls (**Off / Solo Deep Thinking (Default) / Multi-Session Collaboration** `多会话协同`), with four session ID policies (`auto` fallback, `nudge`, `required_fast` zero-wait first-call token minting, and `strict` handshake) plus an optional **New Sessions Default to Read-Only** (`new_session_permission="readonly"`) switch: mint 1-click directory-locked session prompts right beside any workspace folder, or live-lock active `sid-xxxxxx` sessions in the radar to Write Fence (`write_fence`), Full Read/Write Jail (`full_jail`), Read-Only, or Shell-Disabled modes.

> Looking for the **architecture diagram, safety guardrails, full 16-tool reference, and mobile OAuth screenshots**? Open the **[Docs Hub (`docs/en/`)](docs/en/README.md)**.

## Frequently Asked Questions (FAQ)

### Can Google Gemini Web or ChatGPT Web access local files and run commands on my Windows, macOS, or Linux PC?
Yes. Both Gemini Web ([Custom Connected Apps](https://support.google.com/gemini/answer/17209137?hl=en&co=GENIE.Platform%3DDesktop)) and ChatGPT Web ([Custom MCP Servers](https://help.openai.com/en/articles/12584461-connecting-custom-mcp-servers-in-chatgpt)) support connecting to remote HTTPS MCP servers. WebAI2PC runs locally on your Windows, macOS, or Linux computer and exposes an encrypted Streamable HTTP + OAuth 2.1 `/mcp` endpoint so web AI chats can read/edit local code, execute Python and shell commands, and update Word/Excel files inside your authorized folders.

### Do I need to buy a separate Gemini API key or OpenAI API key?
No. WebAI2PC does not call external LLM APIs or bill per token—your existing browser session in Gemini Web or ChatGPT Web invokes tools hosted on your own machine. On ChatGPT Workspace plans (`Business`, `Enterprise`, `Edu`), invoking `@WebAI2PC` in regular `Chat` mode uses standard chat limits without consuming `Work / Codex` agent quota.

### How is WebAI2PC different from CLI agents like `Claude Code`, `Gemini CLI`, or `Codex CLI`?
CLI coding agents run inside a local terminal using API billing or CLI quotas. WebAI2PC connects **browser and mobile Web AI** directly to your PC—letting you reuse existing web subscriptions, trigger local tasks remotely from the **Gemini mobile app**, schedule recurring cloud **Scheduled Actions / Tasks**, combine cloud connectors (Gmail, Google Drive, Calendar, Deep Research) with local disk execution in a single prompt, and edit `.docx`/`.xlsx` files with formatting intact. Both coexist cleanly on the same repo and share `./AGENTS.md` / `./CLAUDE.md` rules (see [WebAI2PC vs. CLI Agents](docs/en/webai2pc-vs-cli-agents.md)).

### Is it safe to expose a local MCP server to a cloud web AI?
WebAI2PC enforces multiple independent hardware/OS and protocol layers: `/studio` admin APIs are hard-blocked (`HTTP 403`) on all non-loopback requests; public OAuth 2.1 Dynamic Client Registration accepts redirect URIs **only** from official Google Gemini and OpenAI ChatGPT HTTPS domains with `PKCE S256` and a 4-digit anti-phishing / 6-digit TOTP consent flow; tokens are stored only as `SHA-256` digests; writes are restricted to explicit workspace folders (or per-session `sid-xxxxxx` folder jails) with automatic pre-edit `<state_root>/history` snapshots and `<state_root>/trash` recovery; and Docker / Windows Sandbox configs (`sandbox/`) are included for untrusted inputs (see [Security & Directory Confinement](docs/en/security-oauth2-and-directory-confinement.md)).

### Why does ChatGPT Plus / Pro use `/mcp/readonly` while Business / Enterprise uses `/mcp`?
OpenAI currently enables full read/write custom MCP actions on ChatGPT `Business`, `Enterprise`, and `Edu` workspaces, while limiting personal `Plus` and `Pro` custom remote MCP connections to `read/fetch` tools. WebAI2PC provides `https://<domain>/mcp/readonly` (12 read-only code, document, search, and Python probe tools isolated via [RFC 8707](https://datatracker.ietf.org/doc/html/rfc8707)) so Plus/Pro users can still inspect local repositories and documents without errors.

### Do I need to install Python on Windows or configure router port forwarding?
Neither. `Cosmos-MCP-v1.2.2-win64-full.zip` bundles an embedded Python 3.12 runtime for Windows 10/11, and all three gateway tiers establish outbound-only encrypted connections (`SSHv2` port 22 or `TLS / WSS` port 443)—requiring zero inbound port forwarding on home, campus, or office routers.

## Documentation, Topic Guides & Bilingual Links

| Guide | Focus |
| :- | :- |
| **[Verified Compatibility Matrix (`COMPATIBILITY.md`)](COMPATIBILITY.md)** | Full support matrix across AI hosts, OSes, 16 core tools, Office/multimodal formats, gateways & 6-job CI |
| **[Connect Gemini Web & Tasks to Your PC](docs/en/connect-gemini-web-to-windows-pc.md)** | Google account eligibility, zero-Python Windows setup, `MCP Server URL` binding, `Always allow` & mobile sync |
| **[ChatGPT Local File, Python & Office Access](docs/en/chatgpt-local-file-and-office-access.md)** | Workspace `/mcp` vs Plus/Pro `/mcp/readonly`, `Chat` vs `Work` mode, and format-preserving `.docx` / `.xlsx` edits |
| **[Self-Hosted Remote MCP & OAuth 2.1 Guide](docs/en/self-hosted-remote-mcp-server-oauth2-guide.md)** | Stateless Streamable HTTP, OAuth 2.1 DCR + `PKCE S256`, OpenSSH vs Cloudflare Workers vs Linux VPS Caddy |
| **[Security & Per-Session Directory Confinement](docs/en/security-oauth2-and-directory-confinement.md)** | Threat model, loopback `/studio` isolation, `L1`–`L4` tiers, `sid-xxxxxx` session locks & OS sandboxes |
| **[WebAI2PC vs. CLI Coding Agents](docs/en/webai2pc-vs-cli-agents.md)** | Detailed comparison with `Claude Code`, `Gemini CLI`, `Codex CLI`, and local desktop MCP clients |
| **[English Docs Hub (`docs/en/README.md`)](docs/en/README.md)** · **[AI Setup Guide (`docs/en/AI_SETUP_GUIDE.md`)](docs/en/AI_SETUP_GUIDE.md)** | Step-by-step tutorials (`01`–`05`), architecture SVGs, 16-tool reference & AI-assisted onboarding |
| **[简体中文完整首页 (`README_CN.md`)](README_CN.md)** · **[中文文档中心 (`docs/README.md`)](docs/README.md)** · **[中文 AI 陪配教程 (`docs/AI_SETUP_GUIDE.md`)](docs/AI_SETUP_GUIDE.md)** | Full Simplified Chinese homepage, step-by-step tutorials (`01`–`05`), and Mainland China network guide |

Engineering & Policy References: [AGENTS.md](AGENTS.md) · [host_skills/SKILL.md](host_skills/SKILL.md) · [PRIVACY_EN.md](PRIVACY_EN.md) ([中文](PRIVACY.md)) · [SECURITY_EN.md](SECURITY_EN.md) ([中文](SECURITY.md)) · [CHANGELOG.md](CHANGELOG.md) · [Legacy English Mirror (`README_EN.md`)](README_EN.md)

## License

Released under the [MIT License](LICENSE).
