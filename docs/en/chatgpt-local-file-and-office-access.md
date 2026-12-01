# ChatGPT Local File, Python & Format-Preserving Office Access via MCP (Without API Keys)

> **[Home (`README.md`)](../../README.md)** · **[简体中文 (`README_CN.md`)](../../README_CN.md)** · **[Compatibility Matrix](../../COMPATIBILITY.md)** · **[Docs Hub](README.md)**

ChatGPT on the web cannot natively see folders on your hard drive, run your local Python environment, or revise local Word (`.docx`) and Excel (`.xlsx`) files in place without uploading and re-downloading copies that often lose styling or formulas. **WebAI2PC** (`cosmos-mcp`) bridges **Web ChatGPT** directly to your Windows, macOS, or Linux computer over the standard **Model Context Protocol (MCP)** using your existing ChatGPT web plan—with **no separate OpenAI API keys to buy**.

## 1. Understand OpenAI's Account Tiers: `/mcp` vs. `/mcp/readonly`

OpenAI enforces different custom MCP capabilities depending on your ChatGPT web plan ([Connecting custom MCP servers in ChatGPT](https://help.openai.com/en/articles/12584461-connecting-custom-mcp-servers-in-chatgpt)). WebAI2PC provides two [RFC 8707](https://datatracker.ietf.org/doc/html/rfc8707) audience-isolated endpoints so both workspace and personal subscribers can connect cleanly:

| ChatGPT Web Plan | Recommended Endpoint | Capabilities Unlocked | Official Platform Rule |
| :- | :- | :- | :- |
| **Business / Team, Enterprise & Edu** | `https://<domain>/mcp` | **All 16 core read/write & execution tools**: multi-file code patching, `.docx` / `.xlsx` in-place edits, PDF/PPTX reading, windowless shell & Python execution, background jobs | Full custom MCP support (read + write) on ChatGPT Web; Workspace Admins/Owners (or RBAC-authorized Enterprise/Edu members) manage custom MCP plugins |
| **Personal Plus & Pro** | `https://<domain>/mcp/readonly` | **12 strictly read-only tools** (`readOnlyHint=True`, `server:read` OAuth scope): codebase search, AST symbol navigation, reading code/PDFs/Word/Excel/PowerPoint/images, and deterministic read-only Python probes (`pc_batch_probe`) | OpenAI currently limits personal Plus/Pro custom remote MCP connections to `read/fetch` actions |
| **Free Plan** | Not supported on ChatGPT Web | Use local `stdio` clients or Gemini Web | OpenAI does not currently offer custom remote MCP connectors on the Free plan |

## 2. Setup Once, Then Use Everyday `Chat` Mode Without Burning Agent Quota

1. **Launch WebAI2PC Locally**:
   - Extract the release archive from [GitHub Releases](https://github.com/cosmosomo/WebAI2PC/releases) and run `一键启动_Cosmos_MCP.bat` (Windows) or `./start_cosmos_mcp.sh` (macOS / Linux).
   - Open `http://127.0.0.1:8096/` (**do not open the public `/mcp` URL directly in your browser address bar**).
2. **Connect in ChatGPT Web**:
   - **Direct `Plugins` UI**: In ChatGPT Web (`Business` / `Enterprise` / `Edu`), open `Plugins` -> `+` -> `Add custom MCP server`, paste `https://<domain>/mcp` (or `/mcp/readonly` on Plus/Pro), complete OAuth 2.1 (`PKCE S256`) consent, and install the plugin.
   - **1-Click Assisted Setup via `Work` Mode**: Alternatively, click **`Copy 1-Click Setup Prompt (for Work)`** on the `Web ChatGPT` tab in `Cosmos Studio` and paste it into a new ChatGPT `Work` mode chat. `@Plugin Creator` connects over OAuth 2.1 automatically—and if your workspace blocks external custom MCP URLs (`403`), the prompt automatically deploys an owner-only private `ChatGPT Sites` `/mcp` bridge using a revocable server-side `cmcp_` secret.
3. **Daily Workflow (`Chat` Mode vs. `Work` Mode)**:
   - Once installed, your `@WebAI2PC` plugin is shared across the entire account.
   - Use **everyday `Chat` mode** (`@WebAI2PC ...`) for fast local code edits, running `pytest`, and revising local `.docx` / `.xlsx` documents—this uses standard chat message limits and **consumes zero `Work / Codex` agent quota**.
   - Switch to **`Work` mode** when you want ChatGPT to combine local PC tools with cloud apps (Gmail, Google Drive, Slack, cloud browser) or run recurring Scheduled Tasks.

## 3. Format-Preserving Local Word (`.docx`) & Excel (`.xlsx`) Editing

Uploading complex corporate `.docx` contracts or multi-sheet `.xlsx` financial models to a cloud sandbox and regenerating them from scratch frequently strips custom styles, headers/footers, merged cells, or cross-sheet formulas. WebAI2PC edits local files **in place** on your disk:

1. **Structured Reading (`pc_read_file`)**:
   - Reads `.docx` paragraphs, headings, and tables, `.xlsx` sheet names, cell coordinates, values, and formulas (`sheet="Summary"`), `.pptx` slide text/notes, and `.pdf` text or rendered page images.
2. **Surgical In-Place Revisions (`pc_edit_file`)**:
   - Updates targeted `.docx` paragraphs/runs and `.xlsx` cell ranges while preserving surrounding typography, themes, charts, and formulas.
   - **Lock Detection**: Before writing, WebAI2PC checks for active Microsoft Office lock files (`~$*.docx`, `~$*.xlsx`). If the file is open in Word or Excel, it safely aborts with `ERR_OFFICE_FILE_LOCKED` instead of corrupting your document.
   - **Automatic Undo Snapshot**: Every edit saves a byte-exact pre-edit snapshot to `<state_root>/history` so you can revert in one click from `Cosmos Studio` or via `pc_manage_files(action="undo")`.

## 4. Keep OAuth Sessions Alive Across Reboots

OpenAI's custom MCP connector guide notes that OAuth servers should advertise `offline_access` and issue refresh tokens so connections do not expire mid-week. WebAI2PC's built-in OAuth 2.1 server advertises `offline_access` on `/.well-known/oauth-authorization-server`, runs stateless Streamable HTTP (`StreamableHTTPSessionManager(stateless=True)`), and implements atomic refresh-token rotation with a `3600`-second encrypted concurrent replay grace window (`AES-256-GCM`)—keeping ChatGPT connected seamlessly across PC sleep/wake cycles and service restarts.

For complete endpoint details and error codes, see [02. Web ChatGPT Workspace & Personal Read-Only Guide](02_web_chatgpt_workspace_and_readonly.md) and [COMPATIBILITY.md](../../COMPATIBILITY.md).
