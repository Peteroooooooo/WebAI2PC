# Self-Hosted Remote MCP Server Guide: Streamable HTTP, OAuth 2.1 + PKCE & Multi-Gateway Architecture

> **[Home (`README.md`)](../../README.md)** · **[简体中文 (`README_CN.md`)](../../README_CN.md)** · **[Compatibility Matrix](../../COMPATIBILITY.md)** · **[Docs Hub](README.md)**

Most open-source Model Context Protocol (MCP) servers only implement `stdio` transport for local desktop clients, leaving developers to stitch together reverse proxies, TLS certificates, Dynamic Client Registration, and OAuth 2.1 token stores from scratch when connecting cloud web hosts like **Google Gemini Web** or **OpenAI ChatGPT Web**. **WebAI2PC** (`cosmos-mcp`) provides a production-hardened, self-hosted **Streamable HTTP** remote MCP gateway out of the box.

## 1. Protocol Stack Implemented Out of the Box

WebAI2PC implements the complete remote MCP specification required by Google Gemini and OpenAI ChatGPT custom connectors:

- **Stateless Streamable HTTP Transport**: Runs `StreamableHTTPSessionManager(stateless=True, json_response=True)` over Starlette/Uvicorn so active conversations survive local server restarts, laptop sleep/wake cycles, and edge gateway reconnections without stale `Mcp-Session-Id` 404 failures.
- **Discovery Metadata Endpoints**:
  - `GET /.well-known/oauth-authorization-server` (advertises `authorization_code`, `refresh_token`, `S256` PKCE, and `offline_access` scope).
  - `GET /.well-known/oauth-protected-resource/mcp` and `GET /.well-known/oauth-protected-resource/mcp/readonly` ([RFC 8707](https://datatracker.ietf.org/doc/html/rfc8707) audience-bound Protected Resource Metadata).
- **Dynamic Client Registration (`POST /register`)**: Publicly accepts registration requests **strictly allowlisted** to official Google Gemini and OpenAI ChatGPT HTTPS callback URLs, rejecting arbitrary loopback or custom-scheme redirect URIs on public interfaces.
- **OAuth 2.1 + PKCE (`S256`) & Refresh Replay Grace**: Issues audience-bound tokens stored solely as `SHA-256` digests in `state/oauth.sqlite3`, with atomic refresh-token rotation and an `AES-256-GCM` encrypted `3600`-second concurrent replay cache so parallel multi-tool calls never race during token renewal.
- **AI-Readable Public Docs (`/llms.txt` & `/tutorials.md`)**: Exposes zero-PII setup documentation with zero host/path/port leakage.

## 2. Choosing Your Self-Hosted Ingress Architecture

WebAI2PC lets you run any combination of three remote HTTPS gateway architectures side by side without opening inbound firewall ports on your home or office router:

| Architecture | CLI Flag / Mode | How Traffic Flows | When to Choose It |
| :- | :- | :- | :- |
| **1. Built-in OpenSSH Fixed Tunnel** | `--mode openssh` (with `--mode trycloudflare` backup) | OS built-in `ssh` (`Ed25519` local key + pinned `srv.us` host key) opens an `SSHv2` (`ChaCha20-Poly1305` / `AES-256-GCM`) reverse tunnel -> local ingress shim blocks `/studio` -> OAuth 2.1 `PKCE S256` | Fastest zero-account setup (<10s); URL persists across reboots |
| **2. Your Own Cloudflare Workers + Durable Object** | `--mode workers_dev` | 1-click deploys a Worker + SQLite Hibernation Durable Object to **your Cloudflare account** (API token zero-shredded immediately after deploy); PC maintains an outbound `443 WSS` (`TLS 1.2/1.3`) multiplexed link authenticated via a `256-bit` constant-time `workers_tunnel_secret` | Free permanent `*.workers.dev` or custom domain URL with zero external binaries (`no Node.js / wrangler / cloudflared`) |
| **3. Your Own Linux VPS (`24/7` Hub or SSH Reverse)** | `--mode vps_hub` / `--mode vps` / `--mode custom` | 1-click deploys **Caddy v2.11+** with automatic Let's Encrypt / IP ACME `TLS 1.2/1.3` certs on **your Linux server**; PC attaches `/_cosmos_node` over `443 WSS` (`256-bit` `vps_node_secret`) or `SSHv2 -R` | **Zero third-party cloud TLS decryption**, zero daily request limits, no `125s` Cloudflare edge timeout, `24/7` server availability |

## 3. Headless CLI Deployment Examples

```bash
# Tier 1: Zero-signup persistent OpenSSH gateway
cosmos-mcp agent-setup --mode openssh --workspace "/path/to/project" --no-browser --json

# Tier 2: Reconnect an already-provisioned Cloudflare Workers fixed gateway
cosmos-mcp agent-setup --mode workers_dev --public-url "https://mcp-gw.your-subdomain.workers.dev" --workspace "/path/to/project" --autostart --no-browser --json

# Tier 3: Attach to your self-hosted Linux VPS 24/7 Hub
cosmos-mcp agent-setup --mode vps_hub --public-url "https://mcp.example.com" --workspace "/path/to/project" --autostart --no-browser --json
```

## 4. Handling Cloud Edge Timeouts on Long-Running Tasks

Cloudflare Workers and Quick Tunnels enforce a `125`-second upstream HTTP read timeout ([Cloudflare Error 524](https://developers.cloudflare.com/support/troubleshooting/http-status-codes/cloudflare-5xx-errors/error-524/)). Instead of dropping long test suites or builds, `pc_run_command` and `pc_run_python` automatically promote processes that exceed the foreground wait window into detached `pc_bg_command` jobs and return a `job_id` immediately—allowing Gemini or ChatGPT to poll status and tail logs cleanly over short stateless HTTP calls.

See [04. Three Connection Channels & Network Troubleshooting](04_gateways_and_troubleshooting.md) and [SECURITY_EN.md](../../SECURITY_EN.md) for deep protocol internals.
