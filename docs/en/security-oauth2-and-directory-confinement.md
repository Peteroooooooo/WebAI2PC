# Security Architecture: OAuth 2.1, Loopback Admin Isolation & Per-Session Directory Confinement

> **[Home (`README.md`)](../../README.md)** · **[简体中文 (`README_CN.md`)](../../README_CN.md)** · **[Compatibility Matrix](../../COMPATIBILITY.md)** · **[Full Security Policy (`SECURITY_EN.md`)](../../SECURITY_EN.md)**

Giving a cloud-hosted LLM access to a local computer requires defense in depth—not blind trust in prompt instructions. **WebAI2PC** (`cosmos-mcp`) enforces cryptographic, network, filesystem, and process-level boundaries in code before any tool touches disk or spawns a subprocess.

## 1. Network & Authentication Boundaries

1. **Hard Loopback Separation for `/studio`**:
   - The `Cosmos Studio` management UI (`/studio`, `/api/studio`) and the passwordless consent helper (`/oauth/local-bridge`) check three conditions simultaneously: TCP peer IP is `127.0.0.1` / `::1`, `Host` header is loopback, and zero proxy-forwarding headers (`Cf-Ray`, `CF-Connecting-IP`, `X-Forwarded-*`) exist. Any request arriving over an OpenSSH, Cloudflare, or VPS tunnel receives an immediate `HTTP 403`.
2. **Official Host Callback Allowlist + OAuth 2.1 `PKCE S256`**:
   - Public `/register` and `/authorize` endpoints accept redirect URIs **only** from official Google Gemini and OpenAI ChatGPT HTTPS domains.
   - Consent (`/consent`) displays a live **4-digit anti-phishing code** synced with your local console; same-machine browsers verify presence via a single-use 30-second HMAC loopback ticket, while mobile or cloud browsers require a **6-digit TOTP pairing code** (`secrets/totp_secret.key`, isolated from `auth.json`).
3. **[RFC 8707](https://datatracker.ietf.org/doc/html/rfc8707) Audience Isolation (`/mcp` vs. `/mcp/readonly`)**:
   - Tokens minted for `/mcp/readonly` carry the `server:read` audience and cannot be replayed against `/mcp` (`HTTP 403 forbidden_cross_resource`).
4. **Zero Plaintext Credentials on Disk**:
   - OAuth access/refresh tokens are stored as `SHA-256` digests in `state/oauth.sqlite3`; local secrets are wrapped in `AES-256-GCM` v2 envelopes rooted in Windows DPAPI, macOS Keychain, or `0600` keyfiles; one-time Cloudflare deployment API tokens are zero-overwritten and shredded immediately after Worker deployment (`shred_cloudflare_api_token`).

## 2. Four Global Permission Tiers (`L1`–`L4`) & Read-Only Reference Roots

`WorkspaceGuard` validates every canonicalized path (`canonical_realpath`, blocking NTFS junction and symlink escapes) and blocks access to `<state_dir>/secrets`, `<state_dir>/state`, and critical OS directories across all tiers:

| Tier | Mode Name | File Read | File Write / Patch | Shell & Python Execution |
| :- | :- | :- | :- | :- |
| **`L1`** | **Read-Only** | Allowed in workspace roots | Blocked | Blocked |
| **`L2`** | **Workspace Edit Only** | Allowed in workspace roots | Allowed in writable workspace roots | Blocked |
| **`L3` (Default)** | **Workspace Dev** | Allowed in workspace & read-only reference roots | Allowed strictly inside `workspace_roots` | Allowed (windowless `CREATE_NO_WINDOW`) |
| **`L4`** | **Full-Disk Dev** | Allowed (except protected state/OS secrets) | Allowed (optional auto-reset to `L3` on reboot) | Allowed |

- **Parent Read-Only + Child Read-Write Layering**: Mount a large monorepo as a read-only reference directory (`readonly_workspace_roots`) and add a single subfolder as writable (`workspace_roots`); longest-prefix matching grants read context across the repo while confining writes to the target subfolder.

## 3. Per-Session Directory Confinement (`sid-xxxxxx`) for Multi-Agent Safety

When running multiple web chat windows or parallel subtasks against the same PC, global workspace settings alone cannot stop Window A from editing Window B's folder. WebAI2PC includes **per-session security profiles** in `Cosmos Studio`:

- **Four Session ID Policies**: `auto` (default zero-friction), `nudge`, `required_fast` (zero-wait server-minted `sid-xxxxxx` on first tool call), and `strict` handshake.
- **New Sessions Default to Read-Only**: Optional switch that automatically caps newly minted `sid-xxxxxx` sessions to `readonly` until you unlock them in the Studio radar.
- **Per-Session Lock Modes**: Pin any `sid-xxxxxx` session in real time (or copy a pre-locked wakeup prompt beside any folder) to:
  - **Write Fence (`write_fence`)**: Read across allowed workspace roots, but write/edit strictly inside the locked subdirectory (with `.git/hooks` and `.git/config` writes blocked).
  - **Full Read/Write Jail (`full_jail`)**: Confine both reads, writes, default `cwd`, and Python `sys.addaudithook` file opens strictly to the locked directory.
  - **Read-Only / Shell-Disabled**: Strip write tools or block native shell commands for untrusted research sessions.

## 4. Recoverable Edits, `0.1s` Kill-Switch & OS Sandboxes

- **Pre-Edit Snapshots & Trash Vault**: `pc_edit_file` and `pc_write_file` snapshot originals to `<state_root>/history` before atomic replacement; `pc_manage_files` moves deleted items to `<state_root>/trash` instead of unlinking them permanently.
- **`0.1s` Emergency Downgrade**: Switching to `Read-Only` from the Windows system tray or Studio console triggers `KillSignalWatchdog`, terminating active child process trees (`JobObject` on Windows) within `0.1` seconds.
- **Container & Hypervisor Configs (`sandbox/`)**: When analyzing untrusted third-party files or web pages susceptible to indirect prompt injection, run WebAI2PC inside the bundled non-root Docker container (`sandbox/docker-compose.yml`, `uid=1000`, `cap_drop: ALL`) or Windows Sandbox (`sandbox/CosmosMCP_WindowsSandbox.wsb`).
