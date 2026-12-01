# WebAI2PC Documentation Hub

**[English Home (`README.md`)](../../README.md)** · **[简体中文首页 (`README_CN.md`)](../../README_CN.md)** · **[中文文档 (`../README.md`)](../README.md)** · **[Compatibility Matrix (`COMPATIBILITY.md`)](../../COMPATIBILITY.md)** · **[Releases](https://github.com/cosmosomo/WebAI2PC/releases)**

This directory hosts **WebAI2PC**'s step-by-step tutorials, search-intent topic guides, connection architecture diagrams, safety guardrails, and built-in tool references.

## 1. Scenario-Based Tutorials & Topic Guides

| Guide | Audience & Core Topics |
| :- | :- |
| [How to Connect Gemini Web & Tasks to a Local PC](connect-gemini-web-to-windows-pc.md) | Personal Google Account eligibility, Windows zero-Python `win64-full.zip` launch, `MCP Server URL` binding, `Always allow` toggle, and mobile sync |
| [ChatGPT Local File, Python & Office Access Guide](chatgpt-local-file-and-office-access.md) | Workspace `/mcp` vs Personal Plus/Pro `/mcp/readonly` ([RFC 8707](https://datatracker.ietf.org/doc/html/rfc8707)), `Chat` vs `Work` mode quota split, and format-preserving `.docx` / `.xlsx` edits |
| [Self-Hosted Remote MCP Server & OAuth 2.1 Guide](self-hosted-remote-mcp-server-oauth2-guide.md) | Stateless Streamable HTTP, OAuth 2.1 DCR + `PKCE S256`, OpenSSH `srv.us` vs Cloudflare Workers `443 WSS` vs Linux VPS Caddy `TLS 1.3` |
| [Security Model & Per-Session Directory Confinement](security-oauth2-and-directory-confinement.md) | `/studio` loopback isolation, callback allowlists, `L1`–`L4` tiers, per-session `sid-xxxxxx` Write Fence / Full Jail, and `sandbox/` containers |
| [WebAI2PC vs. CLI Coding Agents (`Claude Code`, `Gemini CLI`, `Codex CLI`)](webai2pc-vs-cli-agents.md) | Subscription reuse vs API billing, mobile & Scheduled Tasks, cloud Workspace fusion, and `AGENTS.md` / `CLAUDE.md` coexistence |
| [01. Web Gemini & Mobile Remote Connection Guide](01_web_gemini_and_mobile.md) | Zero-CLI extract & launch, 3 independent gateway switches, Gemini Task Mode `Always allow` setup, and same-account mobile remote control |
| [02. Web ChatGPT Workspace & Personal Read-Only Guide](02_web_chatgpt_workspace_and_readonly.md) | `Work` mode first-time assisted setup vs `Chat` mode zero-agent-quota daily execution, plus Workspace `/mcp` and Personal `/mcp/readonly` configuration |
| [03. Cosmos Studio Console & Extension Packs Guide](03_studio_console_and_extensions.md) | Five console pages, 4 security tiers, parent read-only / child read-write directory layering, managed browser & desktop packs, Docker & Windows Sandbox |
| [04. Three Connection Channels & Network Troubleshooting ](04_gateways_and_troubleshooting.md) | Built-in OpenSSH login-free fixed connect (`Ed25519` + `SSHv2/TLS` · `srv.us` relay / `trycloudflare` `SHA-256` + `TLS+HTTP/2` backup), `Cloudflare Dedicated Fixed Gateway` (`443 WSS` + `256-bit` secret · token shredded), self-hosted `24h` VPS hub (Caddy `TLS 1.2/1.3` self-terminated + `256-bit WSS` / `SSHv2`) & reverse-proxy troubleshooting |
| [05. Multi-Agent Parallel Subtasks & Practical Workflows ](05_multi_agent_workflows.md) | Host Skills rule import, Gemini parallel subtask delegation, safe Office revisions, and background long-task polling |
| [AI Guided Setup Single-File Tutorial (`AI_SETUP_GUIDE.md`) ](AI_SETUP_GUIDE.md) | Complete step-by-step guide designed to be read directly by Web Gemini / ChatGPT |

## 2. Connection Architecture & Host Boundaries

<p align="center">
  <img alt="WebAI2PC Connection Architecture & Host Boundaries" src="../../assets/readme/architecture-dark.svg#gh-dark-mode-only" width="100%" />
  <img alt="WebAI2PC Connection Architecture & Host Boundaries" src="../../assets/readme/architecture-light.svg#gh-light-mode-only" width="100%" />
</p>

## 3. Safety Guardrail Mechanisms

<p align="center">
  <img alt="WebAI2PC Four Safety Guardrails" src="../../assets/readme/safety-dark.svg#gh-dark-mode-only" width="100%" />
  <img alt="WebAI2PC Four Safety Guardrails" src="../../assets/readme/safety-light.svg#gh-light-mode-only" width="100%" />
</p>

## 4. Core Scenarios & Local OAuth Consent UI

<p align="center">
  <img src="../../assets/readme/bento-grid.png" alt="WebAI2PC Core Scenarios Overview" width="100%" />
</p>

<p align="center">
  <img src="../../assets/readme/studio-oauth-mobile.png" alt="WebAI2PC Same-Machine OAuth 2.1 Consent Page & Mobile Console" width="100%" />
</p>

## 5. Quick Reference: 16 Default Built-In Tools

The default tool prefix is `pc_` (for multi-device setups, you can hot-change it in the console or via `--tool-prefix`). Two optional extension packs are disabled by default and can be hot-enabled on demand: `browser` (managed browser `pc_browser_use`) and Windows `desktop` (background window control `pc_cua_window`):

| Tool Name | Category | Description |
| :- | :- | :- |
| `pc_get_status` | Read-only | Inspect system info, workspace directory, security tier, and poll background jobs |
| `pc_find_files` | Read-only | Find workspace files by glob pattern, extension, or directory depth |
| `pc_search_code` | Read-only | Search code and structured documents across files via regex or literal text |
| `pc_code_intel` | Code Intel | Project RepoMap, symbol outline, definition/reference lookup, scoped symbol rename |
| `pc_read_file` | Read-only | Read code by line ranges, view local images directly, extract PDF / `.docx` / `.xlsx` / `.pptx` |
| `pc_batch_probe` | Read-only | Run a single deterministic Python aggregation probe inside a restricted read-only sandbox |
| `pc_web_research` | Read-only | Run local public web and GitHub code searches |
| `pc_skill_hub` | Read-only | Search workspace and managed skill libraries (isolates external global skill directories by default) |
| `pc_edit_file` | File Edit | Patch code replacements, format-preserving `.docx` edits, `.xlsx` cell edits (with lock protection & pre-edit snapshots) |
| `pc_write_file` | File Edit | Create or write files (pre-edit snapshot + syntax validation) |
| `pc_manage_files` | File Mgmt | Directory & file operations (deletions move to `<state_root>/trash`, supports `undo` / `redo`) |
| `pc_workspace_memory` | Collab Log | Read and write cross-session workspace handoff notes |
| `pc_skill_manage` | Skill Mgmt | Create, edit, or remove local `SKILL.md` skills inside controlled directories |
| `pc_run_command` | Execution | Run windowless terminal commands in the background; auto-promotes to background job on timeout |
| `pc_run_python` | Execution | Execute multi-line Python code directly via stdin pipe |
| `pc_bg_command` | Execution | Start, check status, wait, read tail logs, or kill long-running background jobs |

> **Platform & Document Format Boundaries**:
> - **Cross-platform support**: The core MCP server, three gateway channels, and local console run on Windows, macOS, and Linux. The system tray and `pc_cua_window` desktop automation pack are Windows-only. On Linux, `systemd --user` autostart requires `loginctl enable-linger` if you want the service to remain active after logout.
> - **Documents & multimodal**: `pc_read_file` supports images, PDFs (text extraction & page rendering), SVG, audio metadata, and `.docx` / `.xlsx` / `.pptx` extraction. Format-preserving in-place editing via `pc_edit_file` supports `.docx` and `.xlsx`; `.pptx` and `.pdf` are currently read-only extraction.

## 6. Engineering & Security Policies

- [Project Architecture & Maintenance Specification (`AGENTS.md`)](../../AGENTS.md)
- [Host Operational Rules Template (`host_skills/SKILL.md`)](../../host_skills/SKILL.md)
- [Privacy Policy & Zero-Telemetry Statement (`PRIVACY_EN.md`)](../../PRIVACY_EN.md)
- [Security Architecture & Vulnerability Reporting (`SECURITY_EN.md`)](../../SECURITY_EN.md)
- [Changelog (`CHANGELOG.md`)](../../CHANGELOG.md)
