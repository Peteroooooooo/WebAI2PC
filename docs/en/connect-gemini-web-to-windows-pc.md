# How to Connect Google Gemini Web & Tasks to Your Local Windows, macOS, or Linux PC via MCP

> **[Home (`README.md`)](../../README.md)** · **[简体中文 (`README_CN.md`)](../../README_CN.md)** · **[Compatibility Matrix](../../COMPATIBILITY.md)** · **[Docs Hub](README.md)**

If you already subscribe to **Google Gemini** on the web (`gemini.google.com`) and want Gemini—including **Gemini Task Mode**, **Scheduled Actions**, and the **Gemini mobile app**—to read and edit local codebases, run Python or terminal commands, inspect PDFs/images, and revise Word or Excel files on your computer without buying separate Gemini API keys, you can connect it directly through **WebAI2PC** (`cosmos-mcp`), an open-source self-hosted remote Model Context Protocol (MCP) gateway.

## 1. Check Official Google Gemini Account Prerequisites First

Before installing anything, verify that your Google account has access to **Custom Connected Apps** in Gemini Web. According to Google's official documentation ([Connect & manage custom apps for Gemini Apps](https://support.google.com/gemini/answer/17209137?hl=en&co=GENIE.Platform%3DDesktop)):

1. **Account Type**: Sign in to `gemini.google.com` with an eligible **personal Google Account** (`18+`, in supported rollout regions).
   - *Note on Work / School Accounts*: Standard Google Workspace work or school accounts currently do not display the consumer `+ Custom` connector button in `gemini.google.com`. Enterprise teams instead connect custom MCP servers through [Google Cloud Gemini Enterprise Custom MCP data stores](https://docs.cloud.google.com/gemini/enterprise/docs/connectors/custom-mcp-server/set-up-custom-mcp-server) after an admin overrides the default organization policy constraint.
2. **Activity Setting**: Ensure **Keep Activity** (Gemini Apps Activity / History) is turned **On**; Google disables custom connected apps when history is turned off.
3. **Protocol Requirement**: Gemini Web connects to remote HTTPS MCP servers supporting standard MCP Streamable HTTP and OAuth 2.1 Dynamic Client Registration (both built into WebAI2PC out of the box).

## 2. Launch WebAI2PC on Windows, macOS, or Linux (No Router Port Forwarding)

Because Gemini Web runs in Google's cloud rather than on `localhost`, it needs a public `https://` endpoint to reach your PC. WebAI2PC handles both the local MCP server and the encrypted outbound tunnel automatically:

1. **Download & Extract**:
   - **Windows 10 / 11 (Zero Python Setup)**: Download `Cosmos-MCP-v1.2.2-win64-full.zip` from [GitHub Releases](https://github.com/cosmosomo/WebAI2PC/releases) (bundles official embedded Python `3.12` and all required dependencies) and extract it to a regular folder.
   - **macOS / Linux (or Existing Python 3.10+)**: Download `Cosmos-MCP-v1.2.2.zip` (or clone `https://github.com/cosmosomo/WebAI2PC.git`).
2. **Start the Local Console**:
   - **Windows**: Double-click `一键启动_Cosmos_MCP.bat`.
   - **macOS / Linux**: Run `./start_cosmos_mcp.sh` in a terminal.
3. **Copy Your `https://<domain>/mcp` Endpoint**:
   - Your browser opens the local `Cosmos Studio` console at `http://127.0.0.1:8096/`.
   - By default, Channel 1 invokes your operating system's built-in **OpenSSH** (`ssh`) client with a local `Ed25519` keypair to establish an `SSHv2` (`ChaCha20-Poly1305` / `AES-256-GCM`) encrypted reverse tunnel via `srv.us`, producing a persistent login-free `https://<subdomain>.srv.us/mcp` URL in under 10 seconds.
   - If your corporate or campus network blocks outbound TCP port `22`, toggle Channel 1's `trycloudflare` port-443 backup, deploy a permanent free **Cloudflare Dedicated Fixed Gateway** (`*.workers.dev/mcp`) in ~3 seconds under Channel 2, or connect your own Linux VPS under Channel 3 (see [04. Gateway Selection & Troubleshooting](04_gateways_and_troubleshooting.md)).

> **Important**: Copy the `https://<domain>/mcp` URL for Gemini's connector dialog—**do not open `/mcp` directly in your browser address bar**, and never share your live gateway URL publicly.

## 3. Bind the MCP Server in Gemini Web & Mobile

1. **Open Gemini Custom Connectors**:
   - Visit [https://gemini.google.com/customize/connectors](https://gemini.google.com/customize/connectors) directly (or click the bottom-left menu in Gemini Web -> `Personal Intelligence` -> `Connected Apps`).
2. **Add Custom MCP Server**:
   - Click **`+ Custom`** in the top-right corner.
   - Paste your `https://<domain>/mcp` endpoint into **`MCP Server URL`** (leave `Additional settings` collapsed; WebAI2PC negotiates OAuth 2.1 Dynamic Client Registration + `PKCE S256` automatically) and click **`Next`**.
3. **Approve Same-Machine OAuth 2.1 Consent**:
   - When the `/consent` page opens on the same PC, verify the 4-digit anti-phishing badge matches your local Studio console and click **`1-Click Local Allow (No Passcode Required)`**. (If authorizing from your phone, enter the 6-digit dynamic pairing code shown in Studio.)
4. **Enable `Always allow` at the Connector Level**:
   - Open your connected app's settings on the `Connectors` page and set **`App actions`** to **`Always allow`**.
   - *Why this matters*: Clicking "Allow" on a single tool confirmation card inside a chat only whitelists that individual tool and can leave the remaining 15 tools prompting on every step. Setting `Always allow` on the connector page enables smooth multi-step autonomous execution.
5. **Invoke `@WebAI2PC` on Web, Mobile, or Scheduled Tasks**:
   - Start a new Gemini conversation, type `@` followed by your connector name (for example `@WebAI2PC`), and ask Gemini to inspect your project, run `pytest`, or summarize local PDFs.
   - Open the **Gemini mobile app** signed in to the same Google account—your connector is automatically available on your phone while your PC is online.

## 4. Safety & Multi-Session Best Practices

- **Folder Confinement**: By default (`L3` Workspace Dev tier), Gemini can only modify files inside the workspace folder(s) you explicitly add in `Cosmos Studio`. Pre-edit snapshots are saved automatically to `<state_root>/history` (`undo`/`redo`), and file deletions move to `<state_root>/trash` rather than running destructive `rm`/`unlink`.
- **Parallel Subtasks**: When asking Gemini to run multi-agent tasks across separate folders or git worktrees, mint a per-session `sid-xxxxxx` directory lock in Studio so each parallel task stays fenced inside its assigned directory (see [Security & Directory Confinement](security-oauth2-and-directory-confinement.md)).
- **Instant Read-Only Stop**: Right-click the Windows system tray icon (or click `Read-Only` in Studio) at any time to downgrade permissions and terminate active child processes within `0.1` seconds.

## 5. Troubleshooting Common Gemini Connection Issues

| Symptom | Cause | Fix |
| :- | :- | :- |
| **No `+ Custom` button on `gemini.google.com/customize/connectors`** | Signed into a work/school Google Workspace account, Keep Activity is off, or region/age eligibility not met | Switch to a personal `18+` Google Account with Keep Activity enabled ([Google Help #17209137](https://support.google.com/gemini/answer/17209137?hl=en&co=GENIE.Platform%3DDesktop)) |
| **Gemini times out on a long build or test command** | Cloud proxy / Cloudflare edge read timeout (`125s`) | WebAI2PC automatically promotes long commands to background jobs (`pc_bg_command`); ask Gemini to poll the returned `job_id` |
| **Cloudflare Custom Domain blocks Google's MCP registration** | Cloudflare `Bot Fight Mode` challenges Google's outbound cloud IP | Disable `Bot Fight Mode` and skip WAF Managed Challenges for `/mcp*`, `/register`, `/authorize`, and `/token` |

For full screenshots of each step, see [01. Web Gemini & Mobile Remote Connection Guide](01_web_gemini_and_mobile.md).
