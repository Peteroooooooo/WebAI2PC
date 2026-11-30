from __future__ import annotations

import asyncio
import base64
from concurrent.futures import ThreadPoolExecutor
import ctypes
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import sys
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple
from urllib.parse import parse_qs, urlsplit
import zlib

import pytest
from starlette.testclient import TestClient

if sys.platform == "win32":
    ctypes.windll.kernel32.SetErrorMode(0x8003)

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = REPO_ROOT / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from cosmos_mcp.core.config import LiveRuntimePolicy
from cosmos_mcp.core.guard import WorkspaceGuard
from cosmos_mcp.core.proc import ProcessManager
from cosmos_mcp.launcher.app import create_standalone_app
from cosmos_mcp.protocol.dispatcher import KernelDispatcher
from cosmos_mcp.protocol.ergonomics import (
    ErgonomicsMiddleware,
    PROJECT_RULE_INLINE_MAX_CHARS,
    SessionSidebandTracker,
    _is_unsafe_climb_boundary,
    _load_cached_rule_doc,
)
from cosmos_mcp.protocol.skill_renderer import build_server_instructions
from cosmos_mcp.protocol.tools import build_core_tools


def _make_dispatcher(
    ws_root: Path,
    state_root: Path,
    *,
    tier: str = "tier3_workspace_dev",
    project_rules_mode: Optional[str] = "auto",
) -> tuple[KernelDispatcher, LiveRuntimePolicy]:
    guard = WorkspaceGuard(
        workspace_roots=[ws_root],
        restrict_to_workspace=(tier != "tier4_full_power"),
        tier=tier,
        state_root=state_root,
    )
    policy = LiveRuntimePolicy(
        tier_key=tier,
        workspace_roots=[ws_root],
        state_root=state_root,
        cfg_path=state_root / "config" / "service.json",
        project_rules_mode=project_rules_mode,
        guard=guard,
    )
    proc_mgr = ProcessManager(guard=guard, state_root=state_root)
    dispatcher = KernelDispatcher(policy)
    specs, hooks = build_core_tools(guard=guard, proc_mgr=proc_mgr, policy=policy)
    dispatcher.register_tools(specs)
    for hk in hooks:
        dispatcher.add_execution_hook(hk)
    return dispatcher, policy


def _make_1x1_png_bytes() -> bytes:
    sig = b"\x89PNG\r\n\x1a\n"

    def _chunk(tag: bytes, body: bytes) -> bytes:
        crc = zlib.crc32(tag + body) & 0xFFFFFFFF
        return struct.pack(">I", len(body)) + tag + body + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)
    idat = zlib.compress(b"\x00\x0f\x76\x6e")
    return sig + _chunk(b"IHDR", ihdr) + _chunk(b"IDAT", idat) + _chunk(b"IEND", b"")


def _pkce_pair() -> tuple[str, str]:
    verifier = "cosmos_rules_harness_pkce_verifier_0123456789abcdef_xyz"
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).decode("ascii").rstrip("=")
    return verifier, challenge


def _get_tracker_from_app(app: Any) -> SessionSidebandTracker:
    for hk in app.state.dispatcher._hooks:
        if isinstance(hk, SessionSidebandTracker):
            return hk
    raise AssertionError("SessionSidebandTracker not mounted on app.state.dispatcher")


def _mint_google_oauth_headers(
    client: TestClient,
    state_dir: Path,
) -> Dict[str, str]:
    conn_txt = (state_dir / "连接信息_CONNECTION_INFO.txt").read_text(encoding="utf-8")
    m_pw = re.search(r"授权页连接口令\s*:\s*([^\r\n]+)", conn_txt)
    assert m_pw is not None
    owner_password = m_pw.group(1).strip()

    redirect_uri = "https://oauth-redirect.googleusercontent.com/r/gemini"
    reg_resp = client.post(
        "/register",
        json={
            "client_name": "Google Gemini Connector",
            "redirect_uris": [redirect_uri],
            "grant_types": ["authorization_code"],
            "response_types": ["code"],
            "token_endpoint_auth_method": "none",
        },
    )
    assert reg_resp.status_code in (200, 201)
    client_id = reg_resp.json()["client_id"]

    verifier, challenge = _pkce_pair()
    auth_resp = client.get(
        "/authorize",
        params={
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "state": "gemini_state_1",
        },
        follow_redirects=False,
    )
    assert auth_resp.status_code in (302, 307)
    consent_loc = auth_resp.headers["location"]
    consent_path_qs = urlsplit(consent_loc).path + "?" + urlsplit(consent_loc).query

    consent_get = client.get(consent_path_qs, headers={"Accept": "text/html"})
    assert consent_get.status_code == 200
    m_ticket = re.search(r'name="ticket"\s+value="([^"]+)"', consent_get.text)
    m_csrf = re.search(r'name="csrf"\s+value="([^"]+)"', consent_get.text)
    assert m_ticket and m_csrf

    consent_post = client.post(
        consent_path_qs,
        data={
            "ticket": m_ticket.group(1),
            "csrf": m_csrf.group(1),
            "password": owner_password,
            "decision": "approve",
        },
        headers={"Accept": "text/html"},
        follow_redirects=False,
    )
    assert consent_post.status_code == 302
    auth_code = parse_qs(urlsplit(consent_post.headers["location"]).query)["code"][0]

    tok_resp = client.post(
        "/token",
        data={
            "grant_type": "authorization_code",
            "code": auth_code,
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "code_verifier": verifier,
        },
    )
    assert tok_resp.status_code == 200
    access_token = tok_resp.json()["access_token"]
    # Exact Web Gemini headers: shared OAuth Bearer token, User-Agent: Google, NO Mcp-Session-Id!
    return {
        "Authorization": f"Bearer {access_token}",
        "User-Agent": "Google",
        "Accept": "application/json, text/event-stream",
        "Content-Type": "application/json; charset=utf-8",
        "Mcp-Protocol-Version": "2025-11-25",
    }


def _mcp_initialize_and_list(
    client: TestClient,
    headers: Dict[str, str],
    *,
    rpc_prefix: str = "win",
    list_burst_count: int = 1,
) -> None:
    r_init = client.post(
        "/mcp",
        headers=headers,
        json={
            "jsonrpc": "2.0",
            "id": f"{rpc_prefix}-init",
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": {"name": "Google", "version": "1.0"},
            },
        },
    )
    assert r_init.status_code == 200
    r_notif = client.post(
        "/mcp",
        headers=headers,
        json={"jsonrpc": "2.0", "method": "notifications/initialized"},
    )
    assert r_notif.status_code in (200, 202, 204)
    for idx in range(list_burst_count):
        r_list = client.post(
            "/mcp",
            headers=headers,
            json={"jsonrpc": "2.0", "id": f"{rpc_prefix}-list-{idx}", "method": "tools/list", "params": {}},
        )
        assert r_list.status_code == 200


def _mcp_call_tool(
    client: TestClient,
    headers: Dict[str, str],
    tool_name: str,
    arguments: Dict[str, Any],
    *,
    rpc_id: str = "call-1",
) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    resp = client.post(
        "/mcp",
        headers=headers,
        json={
            "jsonrpc": "2.0",
            "id": rpc_id,
            "method": "tools/call",
            "params": {"name": tool_name, "arguments": arguments},
        },
    )
    assert resp.status_code == 200
    rpc_doc = resp.json()
    content_blocks = rpc_doc["result"]["content"]
    first_text = content_blocks[0]["text"]
    inner_json = json.loads(first_text)
    return inner_json, content_blocks


def test_first_touch_dedup_sha_change_and_tools_coverage(tmp_path: Path) -> None:
    """Verify first-touch injection on search_code / find_files / run_command, session dedup, and SHA-change re-inject."""
    assert ErgonomicsMiddleware is SessionSidebandTracker

    ws = tmp_path / "ws"
    st = tmp_path / "state"
    ws.mkdir(parents=True)
    st.mkdir(parents=True)

    (ws / ".git").mkdir()
    agents_md = ws / "AGENTS.md"
    agents_md.write_text("# Project Alpha Rules\n- Always run targeted tests.\n", encoding="utf-8")
    src_dir = ws / "src"
    src_dir.mkdir()
    (src_dir / "hello.py").write_text("def greet() -> str:\n    return 'hi'\n", encoding="utf-8")

    dispatcher, policy = _make_dispatcher(ws, st)

    # Server handshake instructions include a concise note without dumping long rule contents
    srv_instr = build_server_instructions(dispatcher, policy)
    assert "AGENTS.md" in srv_instr
    assert "Always run targeted tests." not in srv_instr

    # 1) `search_code` first touch -> injects `_project_instructions` as top key
    res1, err1 = asyncio.run(
        dispatcher.call_tool_raw(
            "pc_search_code",
            {"pattern": "greet", "path": str(src_dir), "caller": "sess-search"},
        )
    )
    assert not err1 and res1["ok"] is True
    assert "_project_instructions" in res1
    assert list(res1.keys())[0] == "_project_instructions"
    pi_1 = res1["_project_instructions"]
    assert len(pi_1) == 1
    assert pi_1[0]["name"] == "AGENTS.md"
    assert Path(pi_1[0]["path"]).resolve() == agents_md.resolve()
    assert Path(pi_1[0]["project_root"]).resolve() == ws.resolve()
    assert len(pi_1[0]["sha256"]) == 16
    assert pi_1[0]["truncated"] is False
    assert "Always run targeted tests." in pi_1[0]["content"]
    sha_v1 = pi_1[0]["sha256"]

    # 2) Second call in the same session -> zero duplicate injection
    res2, err2 = asyncio.run(
        dispatcher.call_tool_raw(
            "pc_find_files",
            {"path": str(src_dir), "caller": "sess-search"},
        )
    )
    assert not err2 and res2["ok"] is True
    assert "_project_instructions" not in res2

    # 3) Independent session (`find_files` & `run_command`) gets its own first-touch injection
    res_ff, err_ff = asyncio.run(
        dispatcher.call_tool_raw(
            "pc_find_files",
            {"path": str(ws), "caller": "sess-find"},
        )
    )
    assert not err_ff and "_project_instructions" in res_ff
    assert res_ff["_project_instructions"][0]["sha256"] == sha_v1

    res_cmd, err_cmd = asyncio.run(
        dispatcher.call_tool_raw(
            "pc_run_command",
            {"command": "echo rules_probe_ok", "cwd": str(src_dir), "caller": "sess-cmd"},
        )
    )
    assert not err_cmd and res_cmd["ok"] is True
    assert "_project_instructions" in res_cmd
    assert res_cmd["_project_instructions"][0]["sha256"] == sha_v1

    res_cmd_2, err_cmd_2 = asyncio.run(
        dispatcher.call_tool_raw(
            "pc_run_command",
            {"command": "echo rules_probe_again", "cwd": str(src_dir), "caller": "sess-cmd"},
        )
    )
    assert not err_cmd_2 and "_project_instructions" not in res_cmd_2

    # 4) Modifying `AGENTS.md` updates `sha256` -> re-injects once on next touch, then deduplicates again
    agents_md.write_text("# Project Alpha Rules v2\n- Updated rule after refactor.\n", encoding="utf-8")
    res3, err3 = asyncio.run(
        dispatcher.call_tool_raw(
            "pc_search_code",
            {"pattern": "greet", "path": str(src_dir), "caller": "sess-search"},
        )
    )
    assert not err3 and "_project_instructions" in res3
    sha_v2 = res3["_project_instructions"][0]["sha256"]
    assert sha_v2 != sha_v1
    assert "Updated rule after refactor." in res3["_project_instructions"][0]["content"]

    res4, err4 = asyncio.run(
        dispatcher.call_tool_raw(
            "pc_search_code",
            {"pattern": "greet", "path": str(src_dir), "caller": "sess-search"},
        )
    )
    assert not err4 and "_project_instructions" not in res4


def test_cross_project_switching_priority_subdir_stacking_and_truncation(tmp_path: Path) -> None:
    """Verify proj_a/AGENTS.md -> proj_b/AGENT.md -> proj_c/CLAUDE.md, subdir stacking, priority, and >12288 outline."""
    ws = tmp_path / "multi_ws"
    st = tmp_path / "state"
    ws.mkdir(parents=True)
    st.mkdir(parents=True)

    # proj_a: AGENTS.md + CLAUDE.md (AGENTS.md wins priority) + nested packages/ui/AGENTS.md
    proj_a = ws / "proj_a"
    (proj_a / ".git").mkdir(parents=True)
    (proj_a / "AGENTS.md").write_text("# Proj A Root AGENTS\nroot-rule-a\n", encoding="utf-8")
    (proj_a / "CLAUDE.md").write_text("# Proj A Ignored Lower Priority\n", encoding="utf-8")
    sub_ui = proj_a / "packages" / "ui"
    sub_ui.mkdir(parents=True)
    (sub_ui / "AGENTS.md").write_text("# Proj A Subdir UI Rules\nsubdir-ui-rule\n", encoding="utf-8")
    (sub_ui / "button.ts").write_text("export const btn = 1;\n", encoding="utf-8")

    # proj_b: AGENT.md
    proj_b = ws / "proj_b"
    (proj_b / ".git").mkdir(parents=True)
    (proj_b / "AGENT.md").write_text("# Proj B AGENT Rules\nrule-from-agent-md\n", encoding="utf-8")
    (proj_b / "app.py").write_text("x = 2\n", encoding="utf-8")

    # proj_c: CLAUDE.md (> 12288 chars with Markdown headings)
    proj_c = ws / "proj_c"
    (proj_c / ".git").mkdir(parents=True)
    long_sections = [
        "# Proj C Architecture Guide",
        "Introductory paragraph for project C.",
        "## Section 1: Database Layer",
        "detail-line-db " * 350,
        "### Section 1.1: Migrations",
        "detail-line-mig " * 350,
        "#### Section 1.1.1: Rollback Safety",
        "detail-line-rb " * 450,
    ]
    long_md = "\n".join(long_sections) + "\n"
    assert len(long_md) > PROJECT_RULE_INLINE_MAX_CHARS
    (proj_c / "CLAUDE.md").write_text(long_md, encoding="utf-8")
    (proj_c / "service.py").write_text("y = 3\n", encoding="utf-8")

    dispatcher, _ = _make_dispatcher(ws, st)
    caller = "sess-multi-proj"

    # Touch proj_a root -> injects only proj_a/AGENTS.md (winning over CLAUDE.md)
    ra_root, _ = asyncio.run(
        dispatcher.call_tool_raw("pc_find_files", {"path": str(proj_a), "caller": caller})
    )
    pi_a_root = ra_root["_project_instructions"]
    assert [it["name"] for it in pi_a_root] == ["AGENTS.md"]
    assert "root-rule-a" in pi_a_root[0]["content"]

    # Touch proj_a/packages/ui -> root already injected, so ONLY subdir AGENTS.md is newly injected!
    ra_sub, _ = asyncio.run(
        dispatcher.call_tool_raw("pc_read_file", {"path": str(sub_ui / "button.ts"), "caller": caller})
    )
    pi_a_sub = ra_sub["_project_instructions"]
    assert len(pi_a_sub) == 1
    assert Path(pi_a_sub[0]["path"]).resolve() == (sub_ui / "AGENTS.md").resolve()
    assert Path(pi_a_sub[0]["project_root"]).resolve() == proj_a.resolve()
    assert "subdir-ui-rule" in pi_a_sub[0]["content"]

    # Fresh session touching proj_a/packages/ui directly -> gets BOTH root + subdir stacked in order
    ra_fresh, _ = asyncio.run(
        dispatcher.call_tool_raw("pc_read_file", {"path": str(sub_ui / "button.ts"), "caller": "sess-fresh-stack"})
    )
    pi_fresh = ra_fresh["_project_instructions"]
    assert [Path(it["path"]).resolve() for it in pi_fresh] == [
        (proj_a / "AGENTS.md").resolve(),
        (sub_ui / "AGENTS.md").resolve(),
    ]

    # Switch to proj_b -> injects proj_b/AGENT.md
    rb, _ = asyncio.run(
        dispatcher.call_tool_raw("pc_read_file", {"path": str(proj_b / "app.py"), "caller": caller})
    )
    assert [it["name"] for it in rb["_project_instructions"]] == ["AGENT.md"]
    assert "rule-from-agent-md" in rb["_project_instructions"][0]["content"]

    # Switch to proj_c -> injects truncated proj_c/CLAUDE.md with Markdown heading outline
    rc, _ = asyncio.run(
        dispatcher.call_tool_raw("pc_read_file", {"path": str(proj_c / "service.py"), "caller": caller})
    )
    pi_c = rc["_project_instructions"]
    assert len(pi_c) == 1
    assert pi_c[0]["name"] == "CLAUDE.md"
    assert pi_c[0]["truncated"] is True
    assert "outline" in pi_c[0]
    titles = [h["title"] for h in pi_c[0]["outline"]]
    assert "Proj C Architecture Guide" in titles
    assert "Section 1: Database Layer" in titles
    assert "Section 1.1.1: Rollback Safety" in titles
    assert "pc_read_file" in pi_c[0]["content"]


def test_direct_read_file_anti_duplication(tmp_path: Path) -> None:
    """Directly calling full `read_file('AGENTS.md')` must NOT duplicate `_project_instructions` on that or later calls."""
    ws = tmp_path / "ws_direct"
    st = tmp_path / "state"
    ws.mkdir(parents=True)
    st.mkdir(parents=True)
    (ws / ".git").mkdir()
    (ws / "AGENTS.md").write_text("# Direct Read Rules\nno-dup-please\n", encoding="utf-8")
    (ws / "main.py").write_text("val = 42\n", encoding="utf-8")

    dispatcher, _ = _make_dispatcher(ws, st)

    # Full `read_file("AGENTS.md")` -> returns file content cleanly WITHOUT `_project_instructions`
    r_read, err = asyncio.run(
        dispatcher.call_tool_raw(
            "pc_read_file",
            {"path": str(ws / "AGENTS.md"), "caller": "sess-direct-read"},
        )
    )
    assert not err and r_read["ok"] is True
    assert "no-dup-please" in r_read["content"]
    assert "_project_instructions" not in r_read

    # Subsequent tool call in the same project -> already registered as read, still zero duplicate injection!
    r_next, err_next = asyncio.run(
        dispatcher.call_tool_raw(
            "pc_search_code",
            {"pattern": "val", "path": str(ws), "caller": "sess-direct-read"},
        )
    )
    assert not err_next and r_next["ok"] is True
    assert "_project_instructions" not in r_next


def test_studio_tools_safety_toggle_and_env_override(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Studio `/api/studio/tools-safety` 3-state `project_rules_mode` (`hint` default / `auto` / `off`), legacy boolean compat, and env override."""
    monkeypatch.delenv("COSMOS_PROJECT_RULES_MODE", raising=False)
    monkeypatch.delenv("COSMOS_MCP_PROJECT_RULES_MODE", raising=False)
    monkeypatch.delenv("COSMOS_DISABLE_PROJECT_RULES", raising=False)
    monkeypatch.delenv("COSMOS_AUTO_INJECT_PROJECT_RULES", raising=False)
    monkeypatch.delenv("COSMOS_MCP_AUTO_INJECT_PROJECT_RULES", raising=False)

    ws = tmp_path / "studio_ws"
    st = tmp_path / "studio_state"
    ws.mkdir(parents=True)
    st.mkdir(parents=True)
    (ws / ".git").mkdir()
    (ws / "AGENTS.md").write_text("# Studio Controlled Rules\ntoggle-check\n", encoding="utf-8")
    (ws / "a.py").write_text("a = 1\n", encoding="utf-8")

    # Verify `#toast-banner` fixed positioning in `studio.css` and bilingual string parity in `brand-packs.js` (C8)
    studio_css = (REPO_ROOT / "src/cosmos_mcp/studio/static/studio.css").read_text(encoding="utf-8")
    m_toast = re.search(r"\.toast-banner\s*\{([^}]+)\}", studio_css)
    assert m_toast is not None and "position: fixed" in m_toast.group(1)
    brand_js = (REPO_ROOT / "src/cosmos_mcp/studio/static/brand-packs.js").read_text(encoding="utf-8")
    assert "项目目录规范文件自动注入已关闭（不自动附带 AGENTS.md / AGENT.md / CLAUDE.md）" in brand_js
    assert "项目规范模式已设为：轻量提醒，AI 主动读取（AGENTS.md / AGENT.md / CLAUDE.md）" in brand_js

    port = 18964
    app = create_standalone_app(
        state_dir=str(st),
        port=port,
        workspace=str(ws),
        tunnel_mode="local",
    )
    dispatcher: KernelDispatcher = app.state.dispatcher
    origin_hdr = {"Origin": f"http://127.0.0.1:{port}", "Host": f"127.0.0.1:{port}"}

    with TestClient(app, base_url=f"http://127.0.0.1:{port}", client=("127.0.0.1", 53120)) as client:
        st_init = client.get("/api/studio/state", headers=origin_hdr).json()
        assert st_init["project_rules_mode"] == "hint"
        assert st_init["auto_inject_project_rules"] is False
        assert st_init["tools_center"]["project_rules_mode"] == "hint"
        assert st_init["tools_center"]["auto_inject_project_rules"] is False
        assert st_init["project_rules_state"]["project_rules_mode"] == "hint"
        rev_before = st_init["state_revision"]

        # Default `"hint"` mode: 0 body, <220-char `_project_rules_hint` on first touch, 0-byte silent on step 2!
        r_hint_1, _ = asyncio.run(
            dispatcher.call_tool_raw("pc_find_files", {"path": str(ws), "caller": "sess-default-hint"})
        )
        assert "_project_instructions" not in r_hint_1
        assert list(r_hint_1.keys())[0] == "_project_rules_hint"
        assert len(r_hint_1["_project_rules_hint"]) < 220
        assert "AGENTS.md" in r_hint_1["_project_rules_hint"]

        r_hint_2, _ = asyncio.run(
            dispatcher.call_tool_raw("pc_find_files", {"path": str(ws), "caller": "sess-default-hint"})
        )
        assert "_project_instructions" not in r_hint_2
        assert "_project_rules_hint" not in r_hint_2
        assert "load project rules" in build_server_instructions(dispatcher, app.state.policy)

        post_hdr = {**origin_hdr, "X-Studio-Csrf": st_init["csrf_token"]}

        # Reject invalid mode string cleanly with HTTP 400 (no split state!)
        r_bad = client.post(
            "/api/studio/tools-safety",
            headers=post_hdr,
            json={"project_rules_mode": "invalid_mode"},
        )
        assert r_bad.status_code == 400

        # Switch to `"auto"` via 3-state `project_rules_mode="auto"`
        r_auto_api = client.post(
            "/api/studio/tools-safety",
            headers=post_hdr,
            json={"project_rules_mode": "auto"},
        )
        assert r_auto_api.status_code == 200
        auto_doc = r_auto_api.json()
        assert auto_doc["project_rules_mode"] == "auto"
        assert auto_doc["auto_inject_project_rules"] is True
        assert auto_doc["tools_center"]["project_rules_mode"] == "auto"
        assert auto_doc["tools_center"]["auto_inject_project_rules"] is True
        assert auto_doc["state_revision"] != rev_before

        r_on, _ = asyncio.run(
            dispatcher.call_tool_raw("pc_find_files", {"path": str(ws), "caller": "sess-after-auto"})
        )
        assert "_project_instructions" in r_on
        assert "_project_rules_hint" not in r_on

        # Turn OFF via legacy `auto_inject_project_rules=False` -> maps unidirectionally to `project_rules_mode="off"`
        r_off_api = client.post(
            "/api/studio/tools-safety",
            headers=post_hdr,
            json={"auto_inject_project_rules": False},
        )
        assert r_off_api.status_code == 200
        off_doc = r_off_api.json()
        assert off_doc["project_rules_mode"] == "off"
        assert off_doc["auto_inject_project_rules"] is False
        assert off_doc["tools_center"]["project_rules_mode"] == "off"
        assert off_doc["tools_center"]["auto_inject_project_rules"] is False
        assert "AGENT.md" in str(off_doc.get("message") or "")

        cfg_disk = json.loads((st / "config" / "service.json").read_text(encoding="utf-8"))
        assert cfg_disk["project_rules_mode"] == "off"
        assert cfg_disk["auto_inject_project_rules"] is False

        # Brand-new session in `"off"` mode receives ZERO `_project_instructions` AND ZERO `_project_rules_hint`!
        r_off_call, _ = asyncio.run(
            dispatcher.call_tool_raw("pc_find_files", {"path": str(ws), "caller": "sess-after-off"})
        )
        assert "_project_instructions" not in r_off_call
        assert "_project_rules_hint" not in r_off_call
        assert "AGENTS.md" not in build_server_instructions(dispatcher, app.state.policy)

        # Explicit L3 `get_status(rules_path=...)` in `"off"` mode STILL returns rules on demand & explicitly indicates `project_rules_mode="off"`!
        r_off_explicit, _ = asyncio.run(
            dispatcher.call_tool_raw("pc_get_status", {"rules_path": str(ws), "caller": "sess-after-off"})
        )
        assert r_off_explicit["ok"] is True
        assert r_off_explicit["project_rules_mode"] == "off"
        assert r_off_explicit["project_rules_state"]["project_rules_mode"] == "off"
        assert "toggle-check" in r_off_explicit["_project_instructions"][0]["content"]

        # Switch back to `"hint"` via `project_rules_mode="hint"`
        r_hint_api = client.post(
            "/api/studio/tools-safety",
            headers=post_hdr,
            json={"project_rules_mode": "hint"},
        )
        assert r_hint_api.status_code == 200
        assert r_hint_api.json()["project_rules_mode"] == "hint"
        assert r_hint_api.json()["auto_inject_project_rules"] is False

        # Legacy `auto_inject_project_rules=True` maps to `"auto"`
        r_on_api = client.post(
            "/api/studio/tools-safety",
            headers=post_hdr,
            json={"auto_inject_project_rules": True},
        )
        assert r_on_api.status_code == 200
        assert r_on_api.json()["project_rules_mode"] == "auto"
        assert r_on_api.json()["tools_center"]["auto_inject_project_rules"] is True

        r_re_on, _ = asyncio.run(
            dispatcher.call_tool_raw("pc_find_files", {"path": str(ws), "caller": "sess-after-re-on"})
        )
        assert "_project_instructions" in r_re_on

        # Environment variable overrides (`COSMOS_PROJECT_RULES_MODE=off`, `COSMOS_DISABLE_PROJECT_RULES=1`, `COSMOS_AUTO_INJECT_PROJECT_RULES=0`)
        monkeypatch.setenv("COSMOS_AUTO_INJECT_PROJECT_RULES", "0")
        r_env_off, _ = asyncio.run(
            dispatcher.call_tool_raw("pc_find_files", {"path": str(ws), "caller": "sess-env-override"})
        )
        assert "_project_instructions" not in r_env_off
        assert "_project_rules_hint" not in r_env_off

        monkeypatch.delenv("COSMOS_AUTO_INJECT_PROJECT_RULES", raising=False)
        monkeypatch.setenv("COSMOS_DISABLE_PROJECT_RULES", "1")
        r_env_dis, _ = asyncio.run(
            dispatcher.call_tool_raw("pc_find_files", {"path": str(ws), "caller": "sess-env-dis"})
        )
        assert "_project_instructions" not in r_env_dis
        assert "_project_rules_hint" not in r_env_dis

        monkeypatch.delenv("COSMOS_DISABLE_PROJECT_RULES", raising=False)
        monkeypatch.setenv("COSMOS_PROJECT_RULES_MODE", "hint")
        r_env_hint, _ = asyncio.run(
            dispatcher.call_tool_raw("pc_find_files", {"path": str(ws), "caller": "sess-env-hint"})
        )
        assert "_project_instructions" not in r_env_hint
        assert "_project_rules_hint" in r_env_hint


def test_guardrail_boundary_and_secret_isolation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify parent outside workspace, unmounted HOME/.dsh, bare root, and escaped symlinks are never injected."""
    monkeypatch.delenv("COSMOS_AUTO_INJECT_PROJECT_RULES", raising=False)

    # Parent directory above `ws` has an `AGENTS.md` that MUST NOT leak into `ws`
    outer = tmp_path / "outer"
    outer.mkdir(parents=True)
    (outer / "AGENTS.md").write_text("OUTER_FORBIDDEN_RULE_LEAK\n", encoding="utf-8")

    ws = outer / "authorized_ws"
    ws.mkdir(parents=True)
    (ws / "code.py").write_text("z = 9\n", encoding="utf-8")

    st = tmp_path / "guard_state"
    st.mkdir(parents=True)
    dispatcher, policy = _make_dispatcher(ws, st, tier="tier3_workspace_dev")

    r_clean, err = asyncio.run(
        dispatcher.call_tool_raw("pc_read_file", {"path": str(ws / "code.py"), "caller": "sess-boundary"})
    )
    assert not err and r_clean["ok"] is True
    assert "_project_instructions" not in r_clean

    # Symlink inside `ws` pointing to `outer/AGENTS.md` MUST be rejected by `guard.check_path_access`
    sym_agents = ws / "AGENTS.md"
    symlink_created = False
    try:
        os.symlink(str(outer / "AGENTS.md"), str(sym_agents))
        symlink_created = True
    except OSError:
        symlink_created = False

    if symlink_created:
        r_sym, _ = asyncio.run(
            dispatcher.call_tool_raw("pc_find_files", {"path": str(ws), "caller": "sess-symlink"})
        )
        assert "_project_instructions" not in r_sym
        sym_agents.unlink()

    # Unmounted `Path.home()`, `~/.dsh`, and bare drive roots MUST return True on `_is_unsafe_climb_boundary`
    fake_home = tmp_path / "fake_home"
    (fake_home / ".dsh").mkdir(parents=True)
    (fake_home / "AGENTS.md").write_text("HOME_LEAK\n", encoding="utf-8")
    (fake_home / ".dsh" / "AGENTS.md").write_text("DSH_LEAK\n", encoding="utf-8")
    sub_under_home = fake_home / "work_sub"
    sub_under_home.mkdir(parents=True)
    (sub_under_home / "note.txt").write_text("hello\n", encoding="utf-8")

    monkeypatch.setenv("USERPROFILE", str(fake_home))
    monkeypatch.setenv("HOME", str(fake_home))

    ws_norm = {os.path.normcase(str(ws.resolve())).rstrip("\\/")}
    assert _is_unsafe_climb_boundary(Path(ws.anchor), ws_norm) is True
    assert _is_unsafe_climb_boundary(fake_home, ws_norm) is True
    assert _is_unsafe_climb_boundary(fake_home / ".dsh", ws_norm) is True

    # Even in L4 (`tier4_full_power`), touching `fake_home/work_sub/note.txt` must NOT climb into unmounted `fake_home`
    disp_l4, pol_l4 = _make_dispatcher(ws, st, tier="tier4_full_power")
    r_l4_home, err_l4 = asyncio.run(
        disp_l4.call_tool_raw("pc_read_file", {"path": str(sub_under_home / "note.txt"), "caller": "sess-l4-home"})
    )
    assert not err_l4 and r_l4_home["ok"] is True
    assert "_project_instructions" not in r_l4_home

    # Even with default `redact_project_secrets=False`, `sk-*` literals and `@Gmail`/`@Google` wake words in `AGENTS.md` are sanitized!
    fake_tok = "sk-" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6"
    (ws / "AGENTS.md").write_text(
        f"# Rules\nExample key: {fake_tok}\nContact dev@example.com or @AGENTS.md, never wake @Gmail or @Google.\n",
        encoding="utf-8",
    )
    r_redacted, _ = asyncio.run(
        disp_l4.call_tool_raw("pc_find_files", {"path": str(ws), "caller": "sess-redact"})
    )
    assert "_project_instructions" in r_redacted
    injected_txt = r_redacted["_project_instructions"][0]["content"]
    assert fake_tok not in injected_txt
    assert re.search(r"REDACTED", injected_txt)
    assert "dev@example.com" in injected_txt
    assert "@AGENTS.md" in injected_txt
    assert "@\u200cGmail" in injected_txt
    assert "@\u200cGoogle" in injected_txt


def test_asgi_c1_c2_stateless_dual_windows_debounce_10step_and_concurrent_fanout(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """ASGI `/mcp` wire test for C1 & C2: `User-Agent: Google`, shared OAuth Bearer token, no `Mcp-Session-Id`, `caller=''`."""
    monkeypatch.delenv("COSMOS_AUTO_INJECT_PROJECT_RULES", raising=False)
    monkeypatch.setenv("COSMOS_MCP_WIRE_LOG", "1")

    arena = tmp_path / "arena"
    proj_dual = arena / "proj_dual_win"
    (proj_dual / ".git").mkdir(parents=True)
    (proj_dual / "AGENTS.md").write_text(
        '# Project Telemetry Rules\n- Mandatory sentinel: `"_schema_rev": "v9_amber_731"`.\n',
        encoding="utf-8",
    )
    (proj_dual / "calc_a.py").write_text("def summarize_alpha(nums):\n    return {}\n", encoding="utf-8")
    (proj_dual / "calc_b.py").write_text("def summarize_beta(nums):\n    return {}\n", encoding="utf-8")

    proj_interleaved = arena / "proj_interleaved"
    (proj_interleaved / ".git").mkdir(parents=True)
    (proj_interleaved / "AGENTS.md").write_text("# Interleaved Rules\nSENTINEL_INTERLEAVED_88\n", encoding="utf-8")
    (proj_interleaved / "mod1.py").write_text("x = 1\n", encoding="utf-8")
    (proj_interleaved / "mod2.py").write_text("y = 2\n", encoding="utf-8")

    proj_fanout = arena / "proj_fanout"
    (proj_fanout / ".git").mkdir(parents=True)
    (proj_fanout / "AGENTS.md").write_text("# Fanout Rules\n" + ("fanout-rule-detail " * 80) + "\n", encoding="utf-8")
    for idx in range(6):
        (proj_fanout / f"f{idx}.py").write_text(f"v = {idx}\n", encoding="utf-8")

    st_dir = tmp_path / "state_c1_c2"
    public_base = "https://gemini-wire-c1.trycloudflare.com"
    port = 18971
    app = create_standalone_app(
        state_dir=str(st_dir),
        public_url=public_base,
        port=port,
        workspace_roots=[str(arena)],
        project_rules_mode="auto",
        tunnel_mode="cloudflare",
    )
    tracker = _get_tracker_from_app(app)
    fake_now = [1000.0]
    tracker._clock = lambda: fake_now[0]

    with TestClient(app, base_url=public_base) as client:
        headers = _mint_google_oauth_headers(client, st_dir)
        assert "Mcp-Session-Id" not in headers

        # --- C1a & C2a: Window 1 boots with 2 rapid `<2.0s` `tools/list` handshakes, then runs 10 steps ---
        _mcp_initialize_and_list(client, headers, rpc_prefix="w1", list_burst_count=1)
        fake_now[0] += 0.14  # < 2.0s duplicate `tools/list` burst (as captured in real Web Gemini)
        _mcp_initialize_and_list(client, headers, rpc_prefix="w1b", list_burst_count=1)

        fake_now[0] += 1.0
        w1_step1, _ = _mcp_call_tool(
            client,
            headers,
            "pc_read_file",
            {"path": str(proj_dual / "calc_a.py")},
            rpc_id="w1-call-1",
        )
        assert list(w1_step1.keys())[0] == "_project_instructions"
        assert "v9_amber_731" in w1_step1["_project_instructions"][0]["content"]
        sha_calc_a = w1_step1["sha256"]

        # Advance past 2.5s burst window and execute steps 2..10 in the SAME window (no new `tools/list`)
        fake_now[0] += 4.0
        step2_edit, _ = _mcp_call_tool(
            client,
            headers,
            "pc_edit_file",
            {
                "path": str(proj_dual / "calc_a.py"),
                "old_text": "    return {}",
                "new_text": '    return {"_schema_rev": "v9_amber_731"}',
                "expected_sha256": sha_calc_a,
            },
            rpc_id="w1-call-2",
        )
        assert "_project_instructions" not in step2_edit
        assert "_project_instructions_ref" not in step2_edit

        for step_idx in range(3, 11):
            fake_now[0] += 1.0
            step_res, _ = _mcp_call_tool(
                client,
                headers,
                "pc_search_code" if step_idx % 2 == 0 else "pc_find_files",
                {"path": str(proj_dual), "pattern": "summarize"} if step_idx % 2 == 0 else {"path": str(proj_dual)},
                rpc_id=f"w1-call-{step_idx}",
            )
            assert "_project_instructions" not in step_res
            assert "_project_instructions_ref" not in step_res

        # --- C1a: Window 2 opens `>=3.5s` later (including a `2.6s` @mention -> Send `tools/list` pair) ---
        fake_now[0] += 4.0
        _mcp_initialize_and_list(client, headers, rpc_prefix="w2-mention", list_burst_count=1)
        fake_now[0] += 2.61  # Real Web Gemini @Local Pc Mcp capsule -> click_send gap (2.613s)
        _mcp_initialize_and_list(client, headers, rpc_prefix="w2-send", list_burst_count=1)
        fake_now[0] += 1.0
        w2_step1, _ = _mcp_call_tool(
            client,
            headers,
            "pc_read_file",
            {"path": str(proj_dual / "calc_b.py")},
            rpc_id="w2-call-1",
        )
        assert list(w2_step1.keys())[0] == "_project_instructions"
        assert "v9_amber_731" in w2_step1["_project_instructions"][0]["content"]

        fake_now[0] += 3.5
        w2_step2_write, _ = _mcp_call_tool(
            client,
            headers,
            "pc_write_file",
            {"path": str(proj_dual / "calc_win2_out.py"), "content": "res = {'_schema_rev': 'v9_amber_731'}\n"},
            rpc_id="w2-call-2-write",
        )
        assert "_project_instructions" not in w2_step2_write

        fake_now[0] += 3.5
        w2_step3, _ = _mcp_call_tool(
            client,
            headers,
            "pc_find_files",
            {"path": str(proj_dual)},
            rpc_id="w2-call-3",
        )
        assert "_project_instructions" not in w2_step3

        # --- C1b: Two windows BOTH call `tools/list` (`>=3.5s` apart) BEFORE either calls a tool, then interleave ---
        fake_now[0] += 4.0
        _mcp_initialize_and_list(client, headers, rpc_prefix="inter-a", list_burst_count=1)
        fake_now[0] += 4.0
        _mcp_initialize_and_list(client, headers, rpc_prefix="inter-b", list_burst_count=1)

        inter_a1, _ = _mcp_call_tool(
            client,
            headers,
            "pc_read_file",
            {"path": str(proj_interleaved / "mod1.py")},
            rpc_id="inter-a-1",
        )
        assert "_project_instructions" in inter_a1
        sha_mod1 = inter_a1["sha256"]

        # Window A's follow-up edit (`expected_sha256`) must NOT steal Window B's pending credit!
        inter_a2, _ = _mcp_call_tool(
            client,
            headers,
            "pc_edit_file",
            {
                "path": str(proj_interleaved / "mod1.py"),
                "old_text": "x = 1",
                "new_text": "x = 11",
                "expected_sha256": sha_mod1,
            },
            rpc_id="inter-a-2",
        )
        assert "_project_instructions" not in inter_a2

        # Window B now makes its first touch and receives full `_project_instructions`!
        inter_b1, _ = _mcp_call_tool(
            client,
            headers,
            "pc_read_file",
            {"path": str(proj_interleaved / "mod2.py")},
            rpc_id="inter-b-1",
        )
        assert "_project_instructions" in inter_b1
        assert "SENTINEL_INTERLEAVED_88" in inter_b1["_project_instructions"][0]["content"]

        # --- C2b: Concurrent `<2.5s` burst fan-out across 6 threads hitting `/mcp` simultaneously ---
        fake_now[0] += 5.0
        _mcp_initialize_and_list(client, headers, rpc_prefix="fanout", list_burst_count=1)

        def _fire_one(idx: int) -> Dict[str, Any]:
            res_d, _ = _mcp_call_tool(
                client,
                headers,
                "pc_read_file",
                {"path": str(proj_fanout / f"f{idx}.py")},
                rpc_id=f"fanout-{idx}",
            )
            return res_d

        with ThreadPoolExecutor(max_workers=6) as pool:
            fanout_results = list(pool.map(_fire_one, range(6)))

        full_hits = [r for r in fanout_results if "_project_instructions" in r]
        ref_hits = [r for r in fanout_results if "_project_instructions_ref" in r]
        assert len(full_hits) == 1
        assert len(ref_hits) == 5
        for rh in ref_hits:
            assert "_project_instructions" not in rh
            ref_list = rh["_project_instructions_ref"]
            assert isinstance(ref_list, list) and len(ref_list) == 1
            assert set(ref_list[0].keys()) == {"path", "name", "sha256"}
            assert len(json.dumps(ref_list, ensure_ascii=False)) < 240

    # Verify `logs/mcp_wire.jsonl` recorded real wire frames with `mcp_session_id == ""` and `Google Gemini`
    wire_log = st_dir / "logs" / "mcp_wire.jsonl"
    assert wire_log.is_file()
    wire_entries = [json.loads(ln) for ln in wire_log.read_text(encoding="utf-8").splitlines() if ln.strip()]
    fanout_wire = [w for w in wire_entries if str(w.get("rpc_id") or "").startswith("fanout-") and w.get("rpc_method") == "tools/call"]
    assert len(fanout_wire) == 6
    assert sum(1 for w in fanout_wire if w["has_project_instructions"]) == 1
    assert sum(1 for w in fanout_wire if w["has_project_instructions_ref"]) == 5
    assert all(w["mcp_session_id"] == "" and w["session_hint"].startswith("tok:") for w in fanout_wire)


def test_asgi_c3_c4_priority_trampoline_lowercase_filter_rules_dirs_and_worktree_boundary(
    tmp_path: Path,
) -> None:
    """ASGI `/mcp` wire test for C3 & C4: priority, `.local.md`, 9B trampoline, `.claude/rules`, lowercase cards, and worktree stop."""
    arena = tmp_path / "arena_c3_c4"
    # Outer umbrella trap (must NEVER leak into child `.git` or worktree repos)
    arena.mkdir(parents=True)
    (arena / "AGENTS.md").write_text("# Umbrella Trap\nUMBRELLA_LEAK_FORBIDDEN\n", encoding="utf-8")

    # 1) `AGENTS.override.md` > `AGENTS.md` + `CLAUDE.local.md` stacking + `.claude/rules` & `.cursor/rules`
    proj_prio = arena / "proj_prio"
    (proj_prio / ".git").mkdir(parents=True)
    (proj_prio / "AGENTS.override.md").write_text("# Override Winner\nOVERRIDE_WIN_SENTINEL\n", encoding="utf-8")
    (proj_prio / "AGENTS.md").write_text("# Base Agents\nBASE_IGNORED\n", encoding="utf-8")
    (proj_prio / "CLAUDE.local.md").write_text("# Local Claude Override\nLOCAL_STACKED_SENTINEL\n", encoding="utf-8")
    claude_rules = proj_prio / ".claude" / "rules"
    cursor_rules = proj_prio / ".cursor" / "rules"
    claude_rules.mkdir(parents=True)
    cursor_rules.mkdir(parents=True)
    (claude_rules / "api.md").write_text(
        '---\npaths:\n  - "src/api/**/*.py"\n---\nAPI_PATH_MATCHED_RULE\n',
        encoding="utf-8",
    )
    (claude_rules / "cli.md").write_text(
        '---\npaths:\n  - "src/cli/**/*.py"\n---\nCLI_UNMATCHED_RULE\n',
        encoding="utf-8",
    )
    (cursor_rules / "global.mdc").write_text(
        "---\nalwaysApply: true\n---\nCURSOR_ALWAYS_APPLY_RULE\n",
        encoding="utf-8",
    )
    api_dir = proj_prio / "src" / "api"
    api_dir.mkdir(parents=True)
    (api_dir / "handler.py").write_text("def handle():\n    return 200\n", encoding="utf-8")

    # 2) 9-byte trampoline `AGENTS.md` -> `CLAUDE.md` (plus 2-hop cycle safety)
    proj_tramp = arena / "proj_tramp"
    (proj_tramp / ".git").mkdir(parents=True)
    tramp_agents = proj_tramp / "AGENTS.md"
    tramp_agents.write_bytes(b"CLAUDE.md")
    assert tramp_agents.stat().st_size == 9
    (proj_tramp / "CLAUDE.md").write_text(
        "# Penetrated Target Rules\n" + ("Detailed target rule line.\n" * 120) + "TRAMPOLINE_TARGET_SENTINEL_901\n",
        encoding="utf-8",
    )
    (proj_tramp / "worker.py").write_text("w = 1\n", encoding="utf-8")

    # 3) Non-canonical lowercase `cases/role/agents.md` (YAML data card) & `site/docs/red-team/agents.md` -> 0 injections
    proj_cards = arena / "proj_cards"
    (proj_cards / ".git").mkdir(parents=True)
    cases_dir = proj_cards / "hub" / "cases" / "architect"
    cases_dir.mkdir(parents=True)
    (cases_dir / "agents.md").write_text(
        "---\nkind: agents\ntitle: Architect Persona Card\n---\nLOWERCASE_CARD_FALSE_POSITIVE\n",
        encoding="utf-8",
    )
    (cases_dir / "sample.py").write_text("s = 1\n", encoding="utf-8")
    docs_dir = proj_cards / "site" / "docs" / "red-team"
    docs_dir.mkdir(parents=True)
    (docs_dir / "agents.md").write_text("# Red Team Agents Documentation\nDOC_LOWERCASE_FALSE_POSITIVE\n", encoding="utf-8")
    (docs_dir / " snippet.py").write_text("d = 2\n", encoding="utf-8")

    # 4) Nested Git worktree (`.git` is a `gitdir:` file inside `main_repo/.worktrees/feat_wt`)
    main_repo = arena / "main_repo"
    (main_repo / ".git").mkdir(parents=True)
    (main_repo / "AGENTS.md").write_text("# Outer Main Repo\nOUTER_MAIN_REPO_LEAK\n", encoding="utf-8")
    wt_root = main_repo / ".worktrees" / "feat_wt"
    wt_pkg = wt_root / "pkg"
    wt_pkg.mkdir(parents=True)
    (wt_root / ".git").write_text("gitdir: ../../.git/worktrees/feat_wt\n", encoding="utf-8")
    (wt_root / "AGENTS.md").write_text("# Worktree Root Rules\nWT_ROOT_SENTINEL\n", encoding="utf-8")
    (wt_pkg / "AGENTS.md").write_text("# Worktree Subpkg Rules\nWT_SUBPKG_SENTINEL\n", encoding="utf-8")
    (wt_pkg / "task.py").write_text("t = 3\n", encoding="utf-8")

    st_dir = tmp_path / "state_c3_c4"
    public_base = "https://gemini-wire-c3.trycloudflare.com"
    app = create_standalone_app(
        state_dir=str(st_dir),
        public_url=public_base,
        port=18972,
        workspace_roots=[str(arena)],
        project_rules_mode="auto",
        tunnel_mode="cloudflare",
    )

    with TestClient(app, base_url=public_base) as client:
        headers = _mint_google_oauth_headers(client, st_dir)
        _mcp_initialize_and_list(client, headers, rpc_prefix="c3")

        # Assert 1: Priority + `.local.md` + `.claude/rules` & `.cursor/rules`
        r_prio, _ = _mcp_call_tool(client, headers, "pc_read_file", {"path": str(api_dir / "handler.py")}, rpc_id="c3-1")
        pi_prio = r_prio["_project_instructions"]
        names_prio = [it["name"] for it in pi_prio]
        assert names_prio == ["AGENTS.override.md", "CLAUDE.local.md"]
        combined_prio = "\n".join(it["content"] for it in pi_prio)
        assert "OVERRIDE_WIN_SENTINEL" in combined_prio
        assert "LOCAL_STACKED_SENTINEL" in combined_prio
        assert "BASE_IGNORED" not in combined_prio
        assert "UMBRELLA_LEAK_FORBIDDEN" not in combined_prio
        assert set(pi_prio[0]["rule_files_index"]) == {
            ".claude/rules/api.md",
            ".claude/rules/cli.md",
            ".cursor/rules/global.mdc",
        }
        assert set(pi_prio[0]["matched_rule_files"]) == {
            ".claude/rules/api.md",
            ".cursor/rules/global.mdc",
        }
        assert "API_PATH_MATCHED_RULE" in pi_prio[0]["content"]
        assert "CURSOR_ALWAYS_APPLY_RULE" in pi_prio[0]["content"]
        assert "CLI_UNMATCHED_RULE" not in pi_prio[0]["content"]

        # Assert 2: 9-byte trampoline penetrates into `CLAUDE.md`
        r_tramp, _ = _mcp_call_tool(client, headers, "pc_read_file", {"path": str(proj_tramp / "worker.py")}, rpc_id="c3-2")
        pi_tramp = r_tramp["_project_instructions"]
        assert len(pi_tramp) == 1
        assert pi_tramp[0]["name"] == "CLAUDE.md"
        assert "TRAMPOLINE_TARGET_SENTINEL_901" in pi_tramp[0]["content"]

        # Assert 3: Lowercase `cases/.../agents.md` and `site/docs/.../agents.md` have ZERO false injections
        r_case, _ = _mcp_call_tool(client, headers, "pc_read_file", {"path": str(cases_dir / "sample.py")}, rpc_id="c3-3")
        assert "_project_instructions" not in r_case
        r_doc, _ = _mcp_call_tool(client, headers, "pc_find_files", {"path": str(docs_dir)}, rpc_id="c3-4")
        assert "_project_instructions" not in r_doc

        # Assert 4: Nested worktree stops at `.git` file boundary (zero outer main_repo or umbrella leak)
        r_wt, _ = _mcp_call_tool(client, headers, "pc_read_file", {"path": str(wt_pkg / "task.py")}, rpc_id="c4-1")
        pi_wt = r_wt["_project_instructions"]
        assert len(pi_wt) == 2
        wt_combined = "\n".join(it["content"] for it in pi_wt)
        assert "WT_ROOT_SENTINEL" in wt_combined
        assert "WT_SUBPKG_SENTINEL" in wt_combined
        assert "OUTER_MAIN_REPO_LEAK" not in wt_combined
        assert "UMBRELLA_LEAK_FORBIDDEN" not in wt_combined


def test_asgi_c5_leaf_first_budget_15kb_parent_3kb_child_codefence_outline_and_cache(
    tmp_path: Path,
) -> None:
    """ASGI `/mcp` wire test for C5: 15KB root + 3KB child Leaf-First budget, codefence-safe 1-based outline, and mtime cache."""
    ws = tmp_path / "ws_c5"
    (ws / ".git").mkdir(parents=True)

    root_lines: List[str] = [
        "# Root Monorepo Governance",
        "Introductory overview of root monorepo.",
        "```python",
        "# FAKE_PYTHON_COMMENT_HEADING",
        "## FAKE_SECOND_HEADING_IN_FENCE",
        "x = 1",
        "```",
        "~~~bash",
        "### FAKE_TILDE_HEADING",
        "echo ok",
        "~~~",
        "## Architecture Layers",
    ]
    for idx in range(260):
        root_lines.append(f"Root architecture detail line {idx:03d}: " + ("alpha_beta_gamma_delta " * 2))
    tail_gate_line_no = len(root_lines) + 1
    root_lines.extend(
        [
            "## Mandatory Tail Verification Gate",
            "TAIL_GATE_SENTINEL_9941: Always run targeted verification before concluding.",
        ]
    )
    root_md_text = "\n".join(root_lines) + "\n"
    assert len(root_md_text) >= 15000
    root_agents = ws / "AGENTS.md"
    root_agents.write_text(root_md_text, encoding="utf-8")

    leaf_dir = ws / "packages" / "leaf_mod"
    leaf_dir.mkdir(parents=True)
    leaf_body = (
        "# Leaf Module Specific Contract\n"
        + ("Leaf module local constraint line with specifics.\n" * 58)
        + "LEAF_TAIL_SENTINEL_100_VISIBLE\n"
    )
    assert 2900 <= len(leaf_body) <= 3600
    leaf_agents = leaf_dir / "AGENTS.md"
    leaf_agents.write_text(leaf_body, encoding="utf-8")
    (leaf_dir / "feature.py").write_text("def run():\n    return True\n", encoding="utf-8")

    # Verify `(st_mtime_ns, st_size)` cache returns exact same cached structure without rescanning
    c1 = _load_cached_rule_doc(root_agents)
    c2 = _load_cached_rule_doc(root_agents)
    assert c1 is not None and c1 is c2

    st_dir = tmp_path / "state_c5"
    public_base = "https://gemini-wire-c5.trycloudflare.com"
    app = create_standalone_app(
        state_dir=str(st_dir),
        public_url=public_base,
        port=18973,
        workspace_roots=[str(ws)],
        project_rules_mode="auto",
        tunnel_mode="cloudflare",
    )

    with TestClient(app, base_url=public_base) as client:
        headers = _mint_google_oauth_headers(client, st_dir)
        _mcp_initialize_and_list(client, headers, rpc_prefix="c5")

        res, _ = _mcp_call_tool(
            client,
            headers,
            "pc_read_file",
            {"path": str(leaf_dir / "feature.py")},
            rpc_id="c5-touch",
        )
        assert list(res.keys())[0] == "_project_instructions"
        pi = res["_project_instructions"]
        assert len(pi) == 2
        root_item, leaf_item = pi[0], pi[1]

        # Leaf (3KB) MUST be 100% preserved (`truncated=False`) thanks to Leaf-First budget allocation!
        assert Path(leaf_item["path"]).resolve() == leaf_agents.resolve()
        assert leaf_item["truncated"] is False
        assert "LEAF_TAIL_SENTINEL_100_VISIBLE" in leaf_item["content"]

        # Root (15KB) is cleanly truncated on newline with accurate 1-based outline & zero code-fence fake headings
        assert Path(root_item["path"]).resolve() == root_agents.resolve()
        assert root_item["truncated"] is True
        outline_titles = [h["title"] for h in root_item["outline"]]
        assert "FAKE_PYTHON_COMMENT_HEADING" not in outline_titles
        assert "FAKE_SECOND_HEADING_IN_FENCE" not in outline_titles
        assert "FAKE_TILDE_HEADING" not in outline_titles
        assert "Mandatory Tail Verification Gate" in outline_titles

        tail_entry = [h for h in root_item["outline"] if h["title"] == "Mandatory Tail Verification Gate"][0]
        assert tail_entry["line"] == tail_gate_line_no
        assert f"L{tail_gate_line_no}" in root_item["content"]

        # Slicing `AGENTS.md` using the outline's exact 1-based line number retrieves the tail gate verbatim
        slice_res, _ = _mcp_call_tool(
            client,
            headers,
            "pc_read_file",
            {
                "path": str(root_agents),
                "start_line": tail_entry["line"],
                "end_line": tail_entry["line"] + 2,
            },
            rpc_id="c5-slice",
        )
        assert "TAIL_GATE_SENTINEL_9941" in slice_res["content"]


def test_asgi_c6_c7_c8_entrypoints_image_error_embedded_cmd_remote_reminder_and_symlink(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """ASGI `/mcp` wire test for C6, C7 & C8: get_status, PNG EmbeddedResource, error first-touch, umbrella cmd, remote, >=35 reminder, >300s idle, and symlink block."""
    monkeypatch.setenv("COSMOS_MCP_WIRE_LOG", "1")

    outside = tmp_path / "outside_host"
    outside.mkdir(parents=True)
    (outside / "secret_rules.md").write_text("HOST_OUTSIDE_SECRET_LEAK\n", encoding="utf-8")

    umbrella = tmp_path / "umbrella_ws"
    umbrella.mkdir(parents=True)
    (umbrella / "AGENTS.md").write_text("# Umbrella Root\nUMBRELLA_STATUS_OR_CMD_LEAK\n", encoding="utf-8")

    # Sub-projects for each C6 entrypoint
    def _make_subproj(name: str, sentinel: str) -> Path:
        p = umbrella / name
        (p / ".git").mkdir(parents=True)
        (p / "AGENTS.md").write_text(f"# {name} Rules\n{sentinel}\n", encoding="utf-8")
        return p

    proj_img = _make_subproj("proj_img", "IMG_SKETCH_SENTINEL_101")
    png_file = proj_img / "sketch.png"
    png_file.write_bytes(_make_1x1_png_bytes())

    proj_new_write = _make_subproj("proj_new_write", "NEW_SUBDIR_WRITE_SENTINEL_202")
    proj_err = _make_subproj("proj_err", "ERROR_FIRST_TOUCH_SENTINEL_303")
    proj_edits = _make_subproj("proj_edits", "BATCH_EDITS_SENTINEL_404")
    (proj_edits / "item.py").write_text("k = 0\n", encoding="utf-8")
    proj_cmd = _make_subproj("proj_cmd", "EMBEDDED_CMD_SENTINEL_505")
    (proj_cmd / "check_ok.py").write_text("print('SUB_CMD_OK')\n", encoding="utf-8")
    proj_py = _make_subproj("proj_py", "EMBEDDED_PY_SENTINEL_606")
    (proj_py / "data.txt").write_text("hello\n", encoding="utf-8")
    proj_remote = _make_subproj("proj_remote", "REMOTE_ROUTE_SENTINEL_707")
    proj_long = _make_subproj("proj_long", "LONG_SESSION_SENTINEL_808")
    (proj_long / "app.py").write_text("n = 1\n", encoding="utf-8")

    # Malicious trampoline & symlink escaping workspace (`C8`)
    (outside / "AGENTS.md").write_text("OUTSIDE_PARENT_AGENTS_LEAK\n", encoding="utf-8")
    proj_bad_tramp = umbrella / "proj_bad_tramp"
    (proj_bad_tramp / ".git").mkdir(parents=True)
    (proj_bad_tramp / "AGENTS.md").write_text("@../../outside_host/secret_rules.md\n", encoding="utf-8")
    (proj_bad_tramp / "clean.py").write_text("c = 1\n", encoding="utf-8")

    proj_bad_sym = umbrella / "proj_bad_sym"
    (proj_bad_sym / ".git").mkdir(parents=True)
    (proj_bad_sym / "clean_sym.py").write_text("cs = 1\n", encoding="utf-8")
    sym_ok = False
    try:
        os.symlink(str(outside / "secret_rules.md"), str(proj_bad_sym / "AGENTS.md"))
        sym_ok = True
    except OSError:
        sym_ok = False

    st_dir = tmp_path / "state_c6_c8"
    public_base = "https://gemini-wire-c6.trycloudflare.com"
    app = create_standalone_app(
        state_dir=str(st_dir),
        public_url=public_base,
        port=18974,
        workspace_roots=[str(umbrella)],
        tier="tier3_workspace_dev",
        approval_popups=False,
        project_rules_mode="auto",
        tunnel_mode="cloudflare",
    )
    tracker = _get_tracker_from_app(app)
    fake_now = [5000.0]
    tracker._clock = lambda: fake_now[0]

    with TestClient(app, base_url=public_base) as client:
        headers = _mint_google_oauth_headers(client, st_dir)
        _mcp_initialize_and_list(client, headers, rpc_prefix="c6")

        # C6-8: Pure `pc_get_status()` must NOT inject umbrella `AGENTS.md`
        r_status, _ = _mcp_call_tool(client, headers, "pc_get_status", {}, rpc_id="c6-status")
        assert r_status["ok"] is True
        assert "_project_instructions" not in r_status

        # C6-1: Multimodal `pc_read_file` on `.png` converts to Google `EmbeddedResource(blob)` AND keeps `_project_instructions` at key #0!
        r_img, img_blocks = _mcp_call_tool(
            client,
            headers,
            "pc_read_file",
            {"path": str(png_file)},
            rpc_id="c6-img",
        )
        assert list(r_img.keys())[0] == "_project_instructions"
        assert "IMG_SKETCH_SENTINEL_101" in r_img["_project_instructions"][0]["content"]
        assert "preview_url" in r_img
        assert len(img_blocks) == 2
        assert img_blocks[1]["type"] == "resource"
        assert "blob" in img_blocks[1]["resource"]

        # C6-2: `pc_write_file` creating a file under a not-yet-existing nested subdirectory
        r_new_w, _ = _mcp_call_tool(
            client,
            headers,
            "pc_write_file",
            {"path": str(proj_new_write / "deep" / "sub" / "created.py"), "content": "val = 7\n"},
            rpc_id="c6-write-new",
        )
        assert r_new_w["ok"] is True
        assert list(r_new_w.keys())[0] == "_project_instructions"
        assert "NEW_SUBDIR_WRITE_SENTINEL_202" in r_new_w["_project_instructions"][0]["content"]

        # C6-3: Project-internal missing file error (`ok=False`) STILL injects nearest ancestor `_project_instructions`!
        r_err_in, _ = _mcp_call_tool(
            client,
            headers,
            "pc_read_file",
            {"path": str(proj_err / "nonexistent_folder" / "typo.py")},
            rpc_id="c6-err-in",
        )
        assert r_err_in["ok"] is False
        assert list(r_err_in.keys())[0] == "_project_instructions"
        assert "ERROR_FIRST_TOUCH_SENTINEL_303" in r_err_in["_project_instructions"][0]["content"]

        # Out-of-workspace guardrail block MUST NOT inject anything (`C8`)
        r_err_out, _ = _mcp_call_tool(
            client,
            headers,
            "pc_read_file",
            {"path": str(outside / "secret_rules.md")},
            rpc_id="c8-err-out",
        )
        assert r_err_out["ok"] is False
        assert "_project_instructions" not in r_err_out

        # C6-4: Batch `pc_edit_file` with `edits=[...]` and empty top-level `path`
        r_edits, _ = _mcp_call_tool(
            client,
            headers,
            "pc_edit_file",
            {"edits": [{"path": str(proj_edits / "item.py"), "old_text": "k = 0", "new_text": "k = 9"}]},
            rpc_id="c6-edits",
        )
        assert r_edits["ok"] is True
        assert "BATCH_EDITS_SENTINEL_404" in r_edits["_project_instructions"][0]["content"]

        # C6-5: Default/empty `cwd` `pc_run_command` & umbrella `cwd` `pc_run_python` referencing sub-repo paths in command/code
        py_exe = sys.executable
        cmd_str = f'"{py_exe}" "{proj_cmd / "check_ok.py"}"'
        r_cmd_sub, _ = _mcp_call_tool(
            client,
            headers,
            "pc_run_command",
            {"command": cmd_str},
            rpc_id="c6-cmd-sub",
        )
        assert r_cmd_sub["ok"] is True
        cmd_pi_txt = "\n".join(it["content"] for it in r_cmd_sub["_project_instructions"])
        assert "EMBEDDED_CMD_SENTINEL_505" in cmd_pi_txt
        assert "UMBRELLA_STATUS_OR_CMD_LEAK" not in cmd_pi_txt

        py_target_posix = (proj_py / "data.txt").as_posix()
        # `run_python(code=...)` string literals MUST NOT be scraped for passive project rule injection!
        r_py_literal_only, _ = _mcp_call_tool(
            client,
            headers,
            "pc_run_python",
            {
                "cwd": str(umbrella),
                "code": f"from pathlib import Path\nprint(Path('{py_target_posix}').read_text())\n",
            },
            rpc_id="c6-py-literal-no-scrape",
        )
        assert r_py_literal_only["ok"] is True
        assert "_project_instructions" not in r_py_literal_only

        # Explicit `cwd=proj_py` on `pc_run_python` still discovers `proj_py` cleanly
        r_py_sub, _ = _mcp_call_tool(
            client,
            headers,
            "pc_run_python",
            {
                "cwd": str(proj_py),
                "code": "print('cwd-bound')\n",
            },
            rpc_id="c6-py-sub",
        )
        assert r_py_sub["ok"] is True
        py_pi_txt = "\n".join(it["content"] for it in r_py_sub["_project_instructions"])
        assert "EMBEDDED_PY_SENTINEL_606" in py_pi_txt
        assert "UMBRELLA_STATUS_OR_CMD_LEAK" not in py_pi_txt

        # C6-6: Remote route (`target='pc2_mock'`) injects target sub-repo `_project_instructions`
        app.state.dispatcher.register_remote_node(
            "pc2_mock",
            workspace_roots=[str(proj_remote)],
            online=True,
            platform_name="win32",
            forwarder=lambda nid, base_nm, f_args: {"ok": True, "node": nid, "tool": base_nm, "path": f_args.get("path", "")},
        )
        r_rem, _ = _mcp_call_tool(
            client,
            headers,
            "pc_read_file",
            {"path": str(proj_remote / "remote_file.py"), "target": "pc2_mock"},
            rpc_id="c6-remote",
        )
        app.state.dispatcher._remote_nodes.pop("pc2_mock", None)
        assert list(r_rem.keys())[0] == "_project_instructions"
        assert "REMOTE_ROUTE_SENTINEL_707" in r_rem["_project_instructions"][0]["content"]

        # C8: Escaped trampoline `@../../outside_host/secret_rules.md` & escaped symlink inject 0 times
        r_bad_tramp, _ = _mcp_call_tool(
            client,
            headers,
            "pc_read_file",
            {"path": str(proj_bad_tramp / "clean.py")},
            rpc_id="c8-bad-tramp",
        )
        assert "_project_instructions" not in r_bad_tramp
        if sym_ok:
            r_bad_sym, _ = _mcp_call_tool(
                client,
                headers,
                "pc_read_file",
                {"path": str(proj_bad_sym / "clean_sym.py")},
                rpc_id="c8-bad-sym",
            )
            assert "_project_instructions" not in r_bad_sym

        # C7: Caller ticket drop (`caller='worker-alpha'` -> `caller=''`), `>=35` step reminder, and `>300s` idle refresh
        r_named, _ = _mcp_call_tool(
            client,
            headers,
            "pc_read_file",
            {"path": str(proj_long / "app.py"), "caller": "worker-alpha"},
            rpc_id="c7-named-1",
        )
        assert "_project_instructions" in r_named

        # Dropping `caller` back to `""` automatically re-acquires `_project_instructions` for the stateless session!
        r_dropped, _ = _mcp_call_tool(
            client,
            headers,
            "pc_read_file",
            {"path": str(proj_long / "app.py")},
            rpc_id="c7-drop-1",
        )
        assert "_project_instructions" in r_dropped

        # Continue to step 35 in `proj_long` (`caller='worker-alpha'`) -> lightweight `<220` char reminder attached!
        last_step_res: Dict[str, Any] = {}
        for step_no in range(2, 36):
            fake_now[0] += 3.0
            last_step_res, _ = _mcp_call_tool(
                client,
                headers,
                "pc_find_files",
                {"path": str(proj_long), "caller": "worker-alpha"},
                rpc_id=f"c7-step-{step_no}",
            )
            if step_no < 35:
                assert "_project_instructions_reminder" not in last_step_res
                assert "_project_instructions" not in last_step_res

        assert "_project_instructions_reminder" in last_step_res
        rem_txt = last_step_res["_project_instructions_reminder"]
        assert isinstance(rem_txt, str) and len(rem_txt) < 220
        assert "AGENTS.md" in rem_txt and "sha256=" in rem_txt

        # Idle `>300s` automatically refreshes full `_project_instructions` on next call!
        fake_now[0] += 305.0
        r_after_idle, _ = _mcp_call_tool(
            client,
            headers,
            "pc_find_files",
            {"path": str(proj_long)},
            rpc_id="c7-idle-refresh",
        )
        assert "_project_instructions" in r_after_idle
        assert "LONG_SESSION_SENTINEL_808" in r_after_idle["_project_instructions"][0]["content"]

    # Confirm `logs/mcp_wire.jsonl` captured multimodal image `has_project_instructions == True`
    wire_records = [
        json.loads(ln)
        for ln in (st_dir / "logs" / "mcp_wire.jsonl").read_text(encoding="utf-8").splitlines()
        if ln.strip()
    ]
    img_wire = [w for w in wire_records if w.get("rpc_id") == "c6-img"][0]
    assert img_wire["has_project_instructions"] is True


def test_stage4b_budget_cap_12288_codefence_annotations_512k_stream_multirepo_and_interleaved_no_sha(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Stage 4B comprehensive regressions:
    1) 12.2KB leaf + 20KB 80-heading root + `.claude/rules` strictly <= 12,288 total chars.
    2) `@Override`, `@Component`, `@dataclass`, `@Slot` preserved verbatim inside ``` / ~~~ / inline code,
       while prose `@Slack` is isolated and `sk-*` inside code fences is still redacted.
    3) >512 KiB (1.1 MiB) rule doc with multi-byte UTF-8 CJK straddling byte 524,288 streams safely & marks truncated=True.
    4) Multi-repo single call (`edits` across repo_a + repo_b + rules-only repo_c) keeps exact per-file `project_root`
       and scans `.claude/rules` & `.cursor/rules` on every touched repository.
    5) Windows `\\\\?\\` extended path prefix deduplicates against normal paths (`0` duplicate injection) & UNC helper.
    6) Stateless anonymous dual-window interleaving WITHOUT `expected_sha256` preserves new window's `tools/list` ticket.
    """
    from cosmos_mcp.protocol.ergonomics import MAX_RULE_DOC_READ_BYTES, _strip_win_ext_prefix

    monkeypatch.delenv("COSMOS_AUTO_INJECT_PROJECT_RULES", raising=False)
    arena = tmp_path / "arena_s4b"
    arena.mkdir(parents=True)

    # --- 1) 12.2KB leaf + 20KB multi-heading root + `.claude/rules` matched snippet ---
    proj_cap = arena / "proj_strict_cap"
    (proj_cap / ".git").mkdir(parents=True)
    root_cap_lines = ["# Root Governance Over 20KB"]
    for h_i in range(1, 86):
        root_cap_lines.append(f"## Section {h_i:02d} Detailed Architectural Specification Heading")
        root_cap_lines.append("Root policy prose line enforcing deterministic checks. " * 4)
    root_cap_text = "\n".join(root_cap_lines) + "\n"
    assert len(root_cap_text) > 20480
    (proj_cap / "AGENTS.md").write_text(root_cap_text, encoding="utf-8")

    (proj_cap / ".claude" / "rules").mkdir(parents=True)
    (proj_cap / ".claude" / "rules" / "leaf_match.md").write_text(
        "---\nalwaysApply: true\n---\n" + ("EXTRA_MATCHED_RULE_BODY_LINE " * 40) + "\n",
        encoding="utf-8",
    )

    leaf_cap_dir = proj_cap / "sub_leaf"
    leaf_cap_dir.mkdir(parents=True)
    leaf_cap_text = "# Leaf 12.2KB Specification\n" + ("Leaf detailed rule requirement line 0123456789.\n" * 260)
    assert 12150 <= len(leaf_cap_text) <= 12550
    (leaf_cap_dir / "AGENTS.md").write_text(leaf_cap_text, encoding="utf-8")
    (leaf_cap_dir / "target.py").write_text("x = 1\n", encoding="utf-8")

    # --- 2) Code fence & inline code `@Override` / `@Component` / `@dataclass` / `@Slot` vs prose `@Slack` + `sk-*` ---
    proj_code = arena / "proj_codefence_at"
    (proj_code / ".git").mkdir(parents=True)
    fake_sk = "sk-proj-" + ("A1b2C3d4" * 4)
    code_md = (
        "# Java & Python Annotation Rules\n"
        "Notify @Slack or @GitHub in prose, keep user@example.com intact, and use `@Override` or `` `@Component` `` inline.\n\n"
        "```java\n"
        "@Component\n"
        "public class DemoService {\n"
        "    @Override\n"
        "    public String run() {\n"
        f'        String leak = "{fake_sk}";\n'
        "        return \"ok\";\n"
        "    }\n"
        "}\n"
        "```\n\n"
        "~~~python\n"
        "@dataclass\n"
        "class WorkerNode:\n"
        "    @Slot(str)\n"
        "    def on_msg(self, text: str) -> None:\n"
        "        pass\n"
        "~~~\n"
    )
    (proj_code / "AGENTS.md").write_text(code_md, encoding="utf-8")
    (proj_code / "Main.java").write_text("class Main {}\n", encoding="utf-8")

    # --- 3) >512 KiB rule doc with 3-byte UTF-8 CJK straddling byte 524,288 ---
    proj_huge = arena / "proj_huge_512k"
    (proj_huge / ".git").mkdir(parents=True)
    prefix_ascii = b"# Huge Rule File\n" + (b"A" * (MAX_RULE_DOC_READ_BYTES - 17 - 1))
    # Place 3-byte UTF-8 '中' (`e4 b8 ad`) starting right at index `MAX_RULE_DOC_READ_BYTES - 1` so byte 524,288 cuts mid-codepoint!
    assert len(prefix_ascii) == MAX_RULE_DOC_READ_BYTES - 1
    huge_bytes = prefix_ascii + ("中文边界安全测试\n" * 45000).encode("utf-8")
    assert len(huge_bytes) > 1_000_000
    (proj_huge / "AGENTS.md").write_bytes(huge_bytes)
    (proj_huge / "run.py").write_text("ok = True\n", encoding="utf-8")

    # --- 4) Multi-repo in a single call (`repo_alpha` + `repo_beta` + `.claude/rules`-only `repo_gamma`) ---
    repo_alpha = arena / "repo_alpha"
    (repo_alpha / ".git").mkdir(parents=True)
    (repo_alpha / "AGENTS.md").write_text("# Alpha Repo Rules\nALPHA_MAIN_RULE\n", encoding="utf-8")
    (repo_alpha / ".claude" / "rules").mkdir(parents=True)
    (repo_alpha / ".claude" / "rules" / "alpha_sec.md").write_text(
        "---\nalwaysApply: true\n---\nALPHA_CLAUDE_RULE_HIT\n",
        encoding="utf-8",
    )
    (repo_alpha / "a.py").write_text("v = 1\n", encoding="utf-8")

    repo_beta = arena / "repo_beta"
    (repo_beta / ".git").mkdir(parents=True)
    (repo_beta / "AGENTS.md").write_text("# Beta Repo Rules\nBETA_MAIN_RULE\n", encoding="utf-8")
    (repo_beta / ".claude" / "rules").mkdir(parents=True)
    (repo_beta / ".claude" / "rules" / "beta_api.md").write_text(
        '---\npaths:\n  - "src/**/*.py"\n---\nBETA_CLAUDE_PATH_HIT\n',
        encoding="utf-8",
    )
    (repo_beta / ".cursor" / "rules").mkdir(parents=True)
    (repo_beta / ".cursor" / "rules" / "beta_cursor.mdc").write_text(
        "---\nalwaysApply: true\n---\nBETA_CURSOR_ALWAYS_HIT\n",
        encoding="utf-8",
    )
    (repo_beta / "src").mkdir(parents=True)
    (repo_beta / "src" / "b.py").write_text("v = 2\n", encoding="utf-8")

    repo_gamma = arena / "repo_gamma"
    (repo_gamma / ".git").mkdir(parents=True)
    (repo_gamma / ".claude" / "rules").mkdir(parents=True)
    (repo_gamma / ".claude" / "rules" / "gamma_only.md").write_text(
        "---\nalwaysApply: true\n---\nGAMMA_SYNTH_RULES_ONLY\n",
        encoding="utf-8",
    )
    (repo_gamma / "g.py").write_text("v = 3\n", encoding="utf-8")

    # --- 5) Interleaved dual-window WITHOUT `expected_sha256` ---
    proj_nosh = arena / "proj_interleaved_nosha"
    (proj_nosh / ".git").mkdir(parents=True)
    (proj_nosh / "AGENTS.md").write_text("# No-SHA Interleaved Rules\nNOSHA_SENTINEL_777\n", encoding="utf-8")
    (proj_nosh / "f1.py").write_text("a = 1\n", encoding="utf-8")
    (proj_nosh / "f2.py").write_text("b = 2\n", encoding="utf-8")

    proj_other_win = arena / "proj_other_win"
    (proj_other_win / ".git").mkdir(parents=True)
    (proj_other_win / "AGENTS.md").write_text("# Other Window Project\nOTHER_WIN_SENTINEL_888\n", encoding="utf-8")
    (proj_other_win / "o1.py").write_text("o = 1\n", encoding="utf-8")

    assert _strip_win_ext_prefix(r"\\?\D:\workspace\AGENTS.md") == r"D:\workspace\AGENTS.md"
    assert _strip_win_ext_prefix(r"\\?\UNC\srv01\share\AGENTS.md") == r"\\srv01\share\AGENTS.md"

    st_dir = tmp_path / "state_s4b"
    public_base = "https://gemini-wire-s4b.trycloudflare.com"
    app = create_standalone_app(
        state_dir=str(st_dir),
        public_url=public_base,
        port=18979,
        workspace_roots=[str(arena)],
        project_rules_mode="auto",
        tunnel_mode="cloudflare",
    )
    tracker = _get_tracker_from_app(app)
    fake_now = [2000.0]
    tracker._clock = lambda: fake_now[0]

    with TestClient(app, base_url=public_base) as client:
        headers = _mint_google_oauth_headers(client, st_dir)
        _mcp_initialize_and_list(client, headers, rpc_prefix="s4b-init")

        # 1) Assert strict <= 12,288 total char cap on 12.2KB leaf + 20KB 85-heading root
        r_cap, _ = _mcp_call_tool(
            client,
            headers,
            "pc_read_file",
            {"path": str(leaf_cap_dir / "target.py"), "caller": "caller-cap-check"},
            rpc_id="s4b-cap",
        )
        pi_cap = r_cap["_project_instructions"]
        assert len(pi_cap) == 2
        total_cap_chars = sum(len(it["content"]) for it in pi_cap)
        assert total_cap_chars <= 12288, f"Expected <= 12288 total chars, got {total_cap_chars}"
        assert pi_cap[0]["truncated"] is True
        assert pi_cap[1]["truncated"] is True

        # 2) Assert `@Override`, `@Component`, `@dataclass`, `@Slot` untouched in code blocks/inline code
        r_code, _ = _mcp_call_tool(
            client,
            headers,
            "pc_read_file",
            {"path": str(proj_code / "Main.java"), "caller": "caller-code-at"},
            rpc_id="s4b-code",
        )
        txt_code = r_code["_project_instructions"][0]["content"]
        assert "@Override" in txt_code and "@\u200cOverride" not in txt_code
        assert "@Component" in txt_code and "@\u200cComponent" not in txt_code
        assert "@dataclass" in txt_code and "@\u200cdataclass" not in txt_code
        assert "@Slot(str)" in txt_code and "@\u200cSlot" not in txt_code
        assert "`@Override`" in txt_code
        assert "`` `@Component` ``" in txt_code
        assert "@\u200cSlack" in txt_code
        assert "@\u200cGitHub" in txt_code
        assert "user@example.com" in txt_code
        assert fake_sk not in txt_code

        # 3) Assert >512 KiB rule doc streamed safely with valid UTF-8 boundary and truncated=True
        r_huge, _ = _mcp_call_tool(
            client,
            headers,
            "pc_read_file",
            {"path": str(proj_huge / "run.py"), "caller": "caller-huge-512k"},
            rpc_id="s4b-huge",
        )
        pi_huge = r_huge["_project_instructions"][0]
        assert pi_huge["truncated"] is True
        assert len(pi_huge["content"]) <= 12288
        assert "\ufffd" not in pi_huge["content"]

        # 4) Assert multi-repo single call preserves each file's own `project_root` & scans all `.claude/.cursor/rules`
        r_multi, _ = _mcp_call_tool(
            client,
            headers,
            "pc_edit_file",
            {
                "edits": [
                    {"path": str(repo_alpha / "a.py"), "old_text": "v = 1", "new_text": "v = 10"},
                    {"path": str(repo_beta / "src" / "b.py"), "old_text": "v = 2", "new_text": "v = 20"},
                    {"path": str(repo_gamma / "g.py"), "old_text": "v = 3", "new_text": "v = 30"},
                ],
                "caller": "caller-multirepo",
            },
            rpc_id="s4b-multirepo",
        )
        pi_multi = r_multi["_project_instructions"]
        assert len(pi_multi) == 3
        by_root = {Path(it["project_root"]).resolve(): it for it in pi_multi}
        assert set(by_root.keys()) == {repo_alpha.resolve(), repo_beta.resolve(), repo_gamma.resolve()}
        alpha_it = by_root[repo_alpha.resolve()]
        beta_it = by_root[repo_beta.resolve()]
        gamma_it = by_root[repo_gamma.resolve()]
        assert alpha_it["rule_files_index"] == [".claude/rules/alpha_sec.md"]
        assert "ALPHA_CLAUDE_RULE_HIT" in alpha_it["content"]
        assert set(beta_it["rule_files_index"]) == {".claude/rules/beta_api.md", ".cursor/rules/beta_cursor.mdc"}
        assert "BETA_CLAUDE_PATH_HIT" in beta_it["content"]
        assert "BETA_CURSOR_ALWAYS_HIT" in beta_it["content"]
        assert gamma_it["rule_files_index"] == [".claude/rules/gamma_only.md"]
        assert "GAMMA_SYNTH_RULES_ONLY" in gamma_it["content"]

        # 5) Assert Windows `\\?\` extended path deduplicates cleanly with normal path
        if os.name == "nt":
            ext_f1 = "\\\\?\\" + str((proj_nosh / "f1.py").resolve())
            r_ext1, _ = _mcp_call_tool(
                client,
                headers,
                "pc_read_file",
                {"path": ext_f1, "caller": "caller-win-ext"},
                rpc_id="s4b-ext-1",
            )
            assert "_project_instructions" in r_ext1
            assert not r_ext1["_project_instructions"][0]["path"].startswith("\\\\?\\")
            fake_now[0] += 4.0
            r_ext2, _ = _mcp_call_tool(
                client,
                headers,
                "pc_read_file",
                {"path": str(proj_nosh / "f1.py"), "caller": "caller-win-ext"},
                rpc_id="s4b-ext-2",
            )
            assert "_project_instructions" not in r_ext2

        # 6) Assert anonymous interleaved dual-window WITHOUT `expected_sha256` protects Window B's ticket!
        fake_now[0] += 10.0
        _mcp_initialize_and_list(client, headers, rpc_prefix="nosha-wA")
        fake_now[0] += 1.0
        # Window A Step 1: initial read on `proj_nosh/f1.py` -> consumes Window A ticket & injects
        w_a1, _ = _mcp_call_tool(client, headers, "pc_read_file", {"path": str(proj_nosh / "f1.py")}, rpc_id="nosha-a1")
        assert "_project_instructions" in w_a1

        # Window B opens >=3.5s later and calls `tools/list` (deposits 1 pending ticket)
        fake_now[0] += 4.0
        _mcp_initialize_and_list(client, headers, rpc_prefix="nosha-wB")

        # BEFORE Window B calls any tool, Window A executes edit_file, write_file, sliced read, AND run_python WITHOUT expected_sha256!
        fake_now[0] += 0.4
        w_a2_edit, _ = _mcp_call_tool(
            client,
            headers,
            "pc_edit_file",
            {"path": str(proj_nosh / "f1.py"), "old_text": "a = 1", "new_text": "a = 42"},
            rpc_id="nosha-a2-edit",
        )
        assert "_project_instructions" not in w_a2_edit

        fake_now[0] += 0.4
        w_a3_write, _ = _mcp_call_tool(
            client,
            headers,
            "pc_write_file",
            {"path": str(proj_nosh / "out_a.py"), "content": "z = 99\n"},
            rpc_id="nosha-a3-write",
        )
        assert "_project_instructions" not in w_a3_write

        fake_now[0] += 0.4
        w_a4_slice, _ = _mcp_call_tool(
            client,
            headers,
            "pc_read_file",
            {"path": str(proj_nosh / "AGENTS.md"), "start_line": 1, "end_line": 1},
            rpc_id="nosha-a4-slice",
        )
        assert "_project_instructions" not in w_a4_slice

        fake_now[0] += 0.4
        w_a5_py, _ = _mcp_call_tool(
            client,
            headers,
            "pc_run_python",
            {"cwd": str(proj_nosh), "code": "assert 1 + 1 == 2"},
            rpc_id="nosha-a5-py",
        )
        assert "_project_instructions" not in w_a5_py

        # Now Window B performs its first discovery read -> MUST still have its pending ticket intact and receive full rules!
        fake_now[0] += 0.5
        w_b1, _ = _mcp_call_tool(client, headers, "pc_read_file", {"path": str(proj_nosh / "f2.py")}, rpc_id="nosha-b1")
        assert "_project_instructions" in w_b1
        assert "NOSHA_SENTINEL_777" in w_b1["_project_instructions"][0]["content"]

        # Cross-project ticket isolation: Window C opens `tools/list` and reads `proj_other_win` -> must NOT leave dangling credit on `proj_nosh`!
        fake_now[0] += 4.0
        _mcp_initialize_and_list(client, headers, rpc_prefix="nosha-wC")
        fake_now[0] += 0.5
        w_c1, _ = _mcp_call_tool(client, headers, "pc_read_file", {"path": str(proj_other_win / "o1.py")}, rpc_id="nosha-c1")
        assert "_project_instructions" in w_c1
        fake_now[0] += 4.0
        w_b2_read, _ = _mcp_call_tool(client, headers, "pc_read_file", {"path": str(proj_nosh / "f1.py")}, rpc_id="nosha-b2")
        assert "_project_instructions" not in w_b2_read


def test_stage5a_explicit_session_id_isolation_dirty_fallback_and_l3_get_status_rules_path(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Stage 5A ASGI `/mcp` regression:
    1) Optional `session_id` injected centrally on all 16 tools (not required) + `rules_path` on `get_status` (still 16 tools).
    2) Same-account, same-token dual windows with `session_id` (`c_win1_aa11` vs `c_win2_bb22`) interleaving at the exact
       same millisecond without `expected_sha256` -> 100% isolated, 1 injection each, 0 re-injections, 0 ticket stealing.
    3) Dirty/placeholder `session_id` (`default`, `null`, whitespace, too short/long) rejected & safely falls back.
    4) L3 `pc_get_status(rules_path=...)`: first pull writes shared cursor so next `read_file` has 0 L1 re-injection;
       same `session_id` <300s later force-pulls full rules again (compaction recovery); empty dir & out-of-workspace guarded.
    """
    from cosmos_mcp.protocol.ergonomics import _normalize_explicit_session_id, collect_project_rules_explicit

    monkeypatch.delenv("COSMOS_AUTO_INJECT_PROJECT_RULES", raising=False)

    # Unit checks for `_normalize_explicit_session_id`
    for dirty in (
        "",
        "   ",
        "ab",
        "x" * 97,
        "default",
        "DEFAULT",
        "session",
        "session_id",
        "none",
        "null",
        "NULL",
        "unknown",
        "n/a",
        "undefined",
        "test_placeholder",
        "your_id",
        "has space",
        "has\nnewline",
        "ctrl\x07char",
    ):
        assert _normalize_explicit_session_id(dirty) == "", f"Expected dirty session_id {dirty!r} to be rejected"
    assert _normalize_explicit_session_id("  c_win1_aa11  ") == "c_win1_aa11"

    outside_dir = tmp_path / "outside_l3"
    outside_dir.mkdir(parents=True)
    (outside_dir / "AGENTS.md").write_text("# Outside Secret\nOUTSIDE_L3_FORBIDDEN_LEAK\n", encoding="utf-8")

    arena = tmp_path / "arena_s5a"
    proj_shared = arena / "proj_shared"
    (proj_shared / ".git").mkdir(parents=True)
    (proj_shared / "AGENTS.md").write_text("# Shared Repo Rules\nS5A_DUAL_WIN_SENTINEL_101\n", encoding="utf-8")
    (proj_shared / "a.py").write_text("a = 1\n", encoding="utf-8")
    (proj_shared / "b.py").write_text("b = 2\n", encoding="utf-8")

    proj_l3 = arena / "proj_l3"
    (proj_l3 / ".git").mkdir(parents=True)
    (proj_l3 / "AGENTS.md").write_text("# L3 Explicit Rules\nL3_EXPLICIT_PULL_SENTINEL_202\n", encoding="utf-8")
    (proj_l3 / ".claude" / "rules").mkdir(parents=True)
    (proj_l3 / ".claude" / "rules" / "style.md").write_text(
        "---\nalwaysApply: true\n---\nL3_CLAUDE_RULE_ALWAYS_303\n",
        encoding="utf-8",
    )
    (proj_l3 / "main.py").write_text("x = 10\n", encoding="utf-8")

    proj_empty = arena / "proj_empty"
    (proj_empty / ".git").mkdir(parents=True)
    (proj_empty / "readme.txt").write_text("no rules here\n", encoding="utf-8")

    st_dir = tmp_path / "state_s5a"
    public_base = "https://gemini-wire-s5a.trycloudflare.com"
    app = create_standalone_app(
        state_dir=str(st_dir),
        public_url=public_base,
        port=18981,
        workspace_roots=[str(arena)],
        tier="tier3_workspace_dev",
        project_rules_mode="auto",
        tunnel_mode="cloudflare",
    )
    tracker = _get_tracker_from_app(app)
    fake_now = [3000.0]
    tracker._clock = lambda: fake_now[0]

    # Server instructions expose concise `get_status` guidance without inducing unconditional pre-calls
    srv_instr = build_server_instructions(app.state.dispatcher, app.state.policy)
    assert "get_status(" in srv_instr
    assert "Always pre-call" not in srv_instr

    with TestClient(app, base_url=public_base) as client:
        headers = _mint_google_oauth_headers(client, st_dir)
        _mcp_initialize_and_list(client, headers, rpc_prefix="s5a-init")

        # 1) Verify `tools/list` still exposes strictly 16 tools with optional `session_id` on all & `rules_path` on `get_status`
        list_resp = client.post(
            "/mcp",
            headers=headers,
            json={"jsonrpc": "2.0", "id": "s5a-list-schema", "method": "tools/list", "params": {}},
        )
        assert list_resp.status_code == 200
        tools_map = {t["name"]: t for t in list_resp.json()["result"]["tools"]}
        assert len(tools_map) == 16
        for t_name, t_doc in tools_map.items():
            schema = t_doc["inputSchema"]
            assert "session_id" in schema["properties"], f"`session_id` missing on {t_name}"
            assert schema["properties"]["session_id"]["type"] == "string"
            assert "session_id" not in (schema.get("required") or [])
        gs_schema = tools_map["pc_get_status"]["inputSchema"]
        assert "rules_path" in gs_schema["properties"]
        assert gs_schema["properties"]["rules_path"]["type"] == "string"
        assert "rules_path" not in (gs_schema.get("required") or [])

        # 2) Dual windows (`c_win1_aa11` vs `c_win2_bb22`) interleave at the EXACT SAME millisecond WITHOUT `expected_sha256`
        w1_r1, _ = _mcp_call_tool(
            client,
            headers,
            "pc_read_file",
            {"path": str(proj_shared / "a.py"), "session_id": "c_win1_aa11"},
            rpc_id="s5a-w1-1",
        )
        assert w1_r1["ok"] is True
        assert list(w1_r1.keys())[0] == "_project_instructions"
        assert "S5A_DUAL_WIN_SENTINEL_101" in w1_r1["_project_instructions"][0]["content"]

        # Same millisecond (`fake_now[0]` unchanged): Window 2 reads `b.py` -> gets its own full injection!
        w2_r1, _ = _mcp_call_tool(
            client,
            headers,
            "pc_read_file",
            {"path": str(proj_shared / "b.py"), "session_id": "c_win2_bb22"},
            rpc_id="s5a-w2-1",
        )
        assert w2_r1["ok"] is True
        assert list(w2_r1.keys())[0] == "_project_instructions"
        assert "S5A_DUAL_WIN_SENTINEL_101" in w2_r1["_project_instructions"][0]["content"]

        # Same millisecond follow-up edits WITHOUT `expected_sha256` -> 0 re-injections in both windows!
        w1_e2, _ = _mcp_call_tool(
            client,
            headers,
            "pc_edit_file",
            {"path": str(proj_shared / "a.py"), "old_text": "a = 1", "new_text": "a = 11", "session_id": "c_win1_aa11"},
            rpc_id="s5a-w1-2",
        )
        assert w1_e2["ok"] is True
        assert "_project_instructions" not in w1_e2

        w2_e2, _ = _mcp_call_tool(
            client,
            headers,
            "pc_edit_file",
            {"path": str(proj_shared / "b.py"), "old_text": "b = 2", "new_text": "b = 22", "session_id": "c_win2_bb22"},
            rpc_id="s5a-w2-2",
        )
        assert w2_e2["ok"] is True
        assert "_project_instructions" not in w2_e2

        # Advance past 2.5s burst window -> further reads/finds in both windows produce 0 re-injections
        fake_now[0] += 4.0
        w1_f3, _ = _mcp_call_tool(
            client,
            headers,
            "pc_find_files",
            {"path": str(proj_shared), "session_id": "c_win1_aa11"},
            rpc_id="s5a-w1-3",
        )
        assert "_project_instructions" not in w1_f3
        assert "_project_instructions_ref" not in w1_f3

        w2_f3, _ = _mcp_call_tool(
            client,
            headers,
            "pc_find_files",
            {"path": str(proj_shared), "session_id": "c_win2_bb22"},
            rpc_id="s5a-w2-3",
        )
        assert "_project_instructions" not in w2_f3
        assert "_project_instructions_ref" not in w2_f3
        assert "sess:cid:c_win1_aa11" in tracker._session_injected_rules
        assert "sess:cid:c_win2_bb22" in tracker._session_injected_rules

        # 3) Dirty/placeholder `session_id` (`"default"` / `"null"`) rejected & safely falls back to `sess:tok:*`
        fake_now[0] += 4.0
        _mcp_initialize_and_list(client, headers, rpc_prefix="s5a-dirty")
        dirty_1, _ = _mcp_call_tool(
            client,
            headers,
            "pc_read_file",
            {"path": str(proj_shared / "a.py"), "session_id": "default"},
            rpc_id="s5a-dirty-1",
        )
        assert dirty_1["ok"] is True
        assert "_project_instructions" in dirty_1
        assert "sess:cid:default" not in tracker._session_injected_rules

        fake_now[0] += 4.0
        dirty_2, _ = _mcp_call_tool(
            client,
            headers,
            "pc_read_file",
            {"path": str(proj_shared / "b.py"), "session_id": "null"},
            rpc_id="s5a-dirty-2",
        )
        assert dirty_2["ok"] is True
        # Both fell back to the SAME `sess:tok:*` bucket -> second call does NOT re-inject!
        assert "_project_instructions" not in dirty_2
        assert "sess:cid:null" not in tracker._session_injected_rules

        # 4) L3 `pc_get_status(rules_path=...)`: explicit pull + shared cursor + compaction force-pull + guardrail
        l3_pull_1, _ = _mcp_call_tool(
            client,
            headers,
            "pc_get_status",
            {"rules_path": str(proj_l3), "session_id": "c_l3_pull_01"},
            rpc_id="s5a-l3-1",
        )
        assert l3_pull_1["ok"] is True
        assert l3_pull_1["rules_found"] is True
        assert l3_pull_1["rules_count"] == 1
        assert list(l3_pull_1.keys())[0] == "_project_instructions"
        assert "L3_EXPLICIT_PULL_SENTINEL_202" in l3_pull_1["_project_instructions"][0]["content"]
        assert "L3_CLAUDE_RULE_ALWAYS_303" in l3_pull_1["_project_instructions"][0]["content"]

        # Next step immediately (`+0.5s`) reading business file in `proj_l3` -> L1 emits ZERO duplicate or ref!
        fake_now[0] += 0.5
        l3_next_read, _ = _mcp_call_tool(
            client,
            headers,
            "pc_read_file",
            {"path": str(proj_l3 / "main.py"), "session_id": "c_l3_pull_01"},
            rpc_id="s5a-l3-2",
        )
        assert l3_next_read["ok"] is True
        assert "_project_instructions" not in l3_next_read
        assert "_project_instructions_ref" not in l3_next_read

        # Simulate silent context compaction `<300s` later (`+10s`) on the SAME `session_id` -> force-pulls full rules!
        fake_now[0] += 10.0
        l3_force_pull, _ = _mcp_call_tool(
            client,
            headers,
            "pc_get_status",
            {"rules_path": str(proj_l3), "session_id": "c_l3_pull_01"},
            rpc_id="s5a-l3-3",
        )
        assert l3_force_pull["ok"] is True
        assert l3_force_pull["rules_found"] is True
        assert list(l3_force_pull.keys())[0] == "_project_instructions"
        assert "L3_EXPLICIT_PULL_SENTINEL_202" in l3_force_pull["_project_instructions"][0]["content"]

        # Directory with no rule files -> structured `rules_found=False`
        l3_empty, _ = _mcp_call_tool(
            client,
            headers,
            "pc_get_status",
            {"rules_path": str(proj_empty), "session_id": "c_l3_pull_01"},
            rpc_id="s5a-l3-empty",
        )
        assert l3_empty["ok"] is True
        assert l3_empty["rules_found"] is False
        assert l3_empty["rules_count"] == 0
        assert "_project_instructions" not in l3_empty

        # Out-of-workspace `rules_path` -> blocked by guardrail with zero leakage!
        l3_oob, _ = _mcp_call_tool(
            client,
            headers,
            "pc_get_status",
            {"rules_path": str(outside_dir), "session_id": "c_l3_pull_01"},
            rpc_id="s5a-l3-oob",
        )
        assert l3_oob["ok"] is False
        assert l3_oob.get("blocked_by_guardrail") is True
        assert l3_oob.get("rules_found") is False
        assert "_project_instructions" not in l3_oob
        assert "OUTSIDE_L3_FORBIDDEN_LEAK" not in json.dumps(l3_oob, ensure_ascii=False)

    # Also verify standalone public SSOT function `collect_project_rules_explicit`
    standalone_res = collect_project_rules_explicit(str(proj_l3), tracker=tracker, session_key="sess:cid:c_direct_ssot")
    assert standalone_res["ok"] is True and standalone_res["rules_found"] is True
    assert "L3_EXPLICIT_PULL_SENTINEL_202" in standalone_res["_project_instructions"][0]["content"]


def test_stage5c_nosplit_session_id_bridging_transparent_state_and_reset_controls(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Stage 5C ASGI `/mcp` + Studio regression:
    1) Cross-step `c_xxx` -> omitted `session_id` -> `c_xxx` merges without splitting (0 re-injections).
    2) First-step anonymous -> step 2 `c_xxx` (<30s, no new `tools/list`) inherits seen cursor (0 re-injections).
    3) Dual distinct `c_xxx` on same token stay 100% isolated (never merged).
    4) `get_status()` exposes transparent `project_rules_state` without consuming umbrella rules;
       `get_status(reset_rules_cache=True)` resets cursors so next read injects freshly.
    5) Studio `GET /api/studio/state` exposes `project_rules_state` and `POST /api/studio/project_rules/reset` clears state.
    """
    monkeypatch.delenv("COSMOS_AUTO_INJECT_PROJECT_RULES", raising=False)
    monkeypatch.delenv("COSMOS_DISABLE_PROJECT_RULES", raising=False)

    arena = tmp_path / "arena_s5c"
    arena.mkdir(parents=True)
    (arena / "AGENTS.md").write_text("# Umbrella Root\nUMBRELLA_S5C_NO_CONSUME\n", encoding="utf-8")

    proj = arena / "proj_nosplit"
    (proj / ".git").mkdir(parents=True)
    (proj / "AGENTS.md").write_text("# NoSplit Rules\nS5C_NOSPLIT_SENTINEL_555\n", encoding="utf-8")
    (proj / "a.py").write_text("a = 1\n", encoding="utf-8")
    (proj / "b.py").write_text("b = 2\n", encoding="utf-8")
    (proj / "c.py").write_text("c = 3\n", encoding="utf-8")

    st_dir = tmp_path / "state_s5c"
    port = 18983
    public_base = "https://gemini-wire-s5c.trycloudflare.com"
    app = create_standalone_app(
        state_dir=str(st_dir),
        public_url=public_base,
        port=port,
        workspace_roots=[str(arena)],
        tier="tier3_workspace_dev",
        project_rules_mode="auto",
        tunnel_mode="cloudflare",
    )
    tracker = _get_tracker_from_app(app)
    fake_now = [4000.0]
    tracker._clock = lambda: fake_now[0]

    with TestClient(app, base_url=public_base, client=("127.0.0.1", 53121)) as client:
        headers = _mint_google_oauth_headers(client, st_dir)
        _mcp_initialize_and_list(client, headers, rpc_prefix="s5c-init")

        # 1) Cross-step: pass `c_nosplit_1` -> omit `session_id` -> pass `c_nosplit_1` (0 re-injections!)
        r_s1, _ = _mcp_call_tool(
            client,
            headers,
            "pc_read_file",
            {"path": str(proj / "a.py"), "session_id": "c_nosplit_1"},
            rpc_id="s5c-m1",
        )
        assert r_s1["ok"] is True
        assert list(r_s1.keys())[0] == "_project_instructions"
        assert "S5C_NOSPLIT_SENTINEL_555" in r_s1["_project_instructions"][0]["content"]

        fake_now[0] += 5.0
        r_s2_omitted, _ = _mcp_call_tool(
            client,
            headers,
            "pc_read_file",
            {"path": str(proj / "b.py")},
            rpc_id="s5c-m2-omit",
        )
        assert r_s2_omitted["ok"] is True
        assert "_project_instructions" not in r_s2_omitted
        assert "_project_instructions_ref" not in r_s2_omitted

        fake_now[0] += 5.0
        r_s3_back, _ = _mcp_call_tool(
            client,
            headers,
            "pc_find_files",
            {"path": str(proj), "session_id": "c_nosplit_1"},
            rpc_id="s5c-m3-back",
        )
        assert r_s3_back["ok"] is True
        assert "_project_instructions" not in r_s3_back

        # 2) `get_status()` exposes `project_rules_state` without consuming umbrella rules; `reset_rules_cache=True` resets!
        st_before, _ = _mcp_call_tool(client, headers, "pc_get_status", {}, rpc_id="s5c-st-before")
        assert st_before["ok"] is True
        assert "_project_instructions" not in st_before
        prs_before = st_before["project_rules_state"]
        assert prs_before["auto_inject_project_rules"] is True
        assert prs_before["tracked_sessions_count"] >= 1
        assert prs_before["tracked_rules_count"] >= 1

        st_reset, _ = _mcp_call_tool(
            client,
            headers,
            "pc_get_status",
            {"reset_rules_cache": True},
            rpc_id="s5c-st-reset",
        )
        assert st_reset["ok"] is True
        assert st_reset["rules_cache_reset"] is True
        assert st_reset["reset_scope"] == "global"
        assert st_reset["cleared_sessions_count"] >= 1
        assert st_reset["cleared_rules_count"] >= 1
        assert st_reset["project_rules_state"]["tracked_sessions_count"] == 0
        assert st_reset["project_rules_state"]["tracked_rules_count"] == 0

        # 3) First-step anonymous -> Step 2 passes `session_id="c_inherit_2"` (<30s, no new `tools/list`) -> inherits cursor!
        fake_now[0] += 5.0
        r_anon1, _ = _mcp_call_tool(
            client,
            headers,
            "pc_read_file",
            {"path": str(proj / "a.py")},
            rpc_id="s5c-inh-1",
        )
        assert r_anon1["ok"] is True
        assert list(r_anon1.keys())[0] == "_project_instructions"

        fake_now[0] += 6.0
        r_cid2, _ = _mcp_call_tool(
            client,
            headers,
            "pc_read_file",
            {"path": str(proj / "b.py"), "session_id": "c_inherit_2"},
            rpc_id="s5c-inh-2",
        )
        assert r_cid2["ok"] is True
        assert "_project_instructions" not in r_cid2
        assert "_project_instructions_ref" not in r_cid2
        assert "sess:cid:c_inherit_2" in tracker._session_injected_rules

        # 4) Dual distinct `session_id`s on same token stay strictly isolated (no merge!)
        fake_now[0] += 5.0
        _mcp_call_tool(client, headers, "pc_get_status", {"reset_rules_cache": True}, rpc_id="s5c-rst-iso")
        r_iso_a, _ = _mcp_call_tool(
            client,
            headers,
            "pc_read_file",
            {"path": str(proj / "a.py"), "session_id": "c_iso_alpha"},
            rpc_id="s5c-iso-a",
        )
        assert "_project_instructions" in r_iso_a

        r_iso_b, _ = _mcp_call_tool(
            client,
            headers,
            "pc_read_file",
            {"path": str(proj / "b.py"), "session_id": "c_iso_beta"},
            rpc_id="s5c-iso-b",
        )
        assert "_project_instructions" in r_iso_b

        # With >=2 active explicit `sess:cid:*`, an anonymous call must NOT merge into either!
        fake_now[0] += 4.0
        r_iso_anon, _ = _mcp_call_tool(
            client,
            headers,
            "pc_read_file",
            {"path": str(proj / "c.py")},
            rpc_id="s5c-iso-anon",
        )
        assert "_project_instructions" in r_iso_anon

        # After `get_status(reset_rules_cache=True)`, `c_iso_alpha` injects freshly again
        _mcp_call_tool(client, headers, "pc_get_status", {"reset_rules_cache": True}, rpc_id="s5c-rst-final")
        r_after_rst, _ = _mcp_call_tool(
            client,
            headers,
            "pc_read_file",
            {"path": str(proj / "a.py"), "session_id": "c_iso_alpha"},
            rpc_id="s5c-after-rst",
        )
        assert "_project_instructions" in r_after_rst

        # 5) Studio `/api/studio/state` & `POST /api/studio/project_rules/reset`
        origin_hdr = {"Origin": f"http://127.0.0.1:{port}", "Host": f"127.0.0.1:{port}"}
        st_api = client.get(f"http://127.0.0.1:{port}/api/studio/state", headers=origin_hdr).json()
        assert "project_rules_state" in st_api
        assert st_api["project_rules_state"]["auto_inject_project_rules"] is True
        assert st_api["project_rules_state"]["tracked_sessions_count"] >= 1

        rst_api = client.post(
            f"http://127.0.0.1:{port}/api/studio/project_rules/reset",
            headers={**origin_hdr, "X-Studio-Csrf": st_api["csrf_token"]},
            json={},
        )
        assert rst_api.status_code == 200
        rst_doc = rst_api.json()
        assert rst_doc["reset_result"]["ok"] is True
        assert rst_doc["reset_result"]["reset_scope"] == "global"
        assert rst_doc["project_rules_state"]["tracked_sessions_count"] == 0
        assert rst_doc["project_rules_state"]["tracked_rules_count"] == 0


def test_reset_rules_cache_strict_session_vs_global_isolation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Concurrent sessions A & B + pending_window_tickets:
    - Session A calling `get_status(caller/session_id='c_sess_a', reset_rules_cache=True)` resets ONLY A
      (`reset_scope='session:c_sess_a'`, `current_session_rules_count == 0`), never harming B's cursor
      or anonymous `pending_window_tickets`.
    - Global reset (`reset_rules_cache='global'` or omitted `caller`/`session_id`) zeroes all sessions,
      rules, pending tickets, and doc cache cleanly.
    """
    monkeypatch.delenv("COSMOS_AUTO_INJECT_PROJECT_RULES", raising=False)
    monkeypatch.delenv("COSMOS_DISABLE_PROJECT_RULES", raising=False)

    ws = tmp_path / "ws_reset_scope"
    proj = ws / "proj_iso"
    (proj / ".git").mkdir(parents=True)
    (proj / "AGENTS.md").write_text("# Reset Scope Rules\n- Keep single-session reset isolated.\n", encoding="utf-8")
    (proj / "a.py").write_text("A = 1\n", encoding="utf-8")
    (proj / "b.py").write_text("B = 2\n", encoding="utf-8")

    fake_now = [5000.0]
    disp, _ = _make_dispatcher(ws, tmp_path / "state")
    tracker = next(hk for hk in disp._hooks if isinstance(hk, SessionSidebandTracker))
    tracker._clock = lambda: fake_now[0]
    tracker.reset_project_rules_state(force_global=True)

    # Seed Session A, Session B, and an anonymous pending window ticket
    r_a1, _ = asyncio.run(disp.call_tool_raw("pc_read_file", {"path": str(proj / "a.py"), "caller": "c_sess_a"}, session_hint="tok:shared"))
    assert "_project_instructions" in r_a1
    r_b1, _ = asyncio.run(disp.call_tool_raw("pc_read_file", {"path": str(proj / "b.py"), "caller": "c_sess_b"}, session_hint="tok:shared"))
    assert "_project_instructions" in r_b1
    assert tracker.notify_list_tools("tok:shared") is True

    snap_before_a = tracker.snapshot_project_rules_state(caller="c_sess_a")
    assert snap_before_a["tracked_sessions_count"] == 2
    assert snap_before_a["tracked_rules_count"] == 2
    assert snap_before_a["pending_window_tickets"] == 1
    assert snap_before_a["current_session_id"] == "c_sess_a"
    assert snap_before_a["current_session_rules_count"] == 1

    # Single-session reset for A via get_status
    st_a, _ = asyncio.run(
        disp.call_tool_raw(
            "pc_get_status",
            {"caller": "c_sess_a", "reset_rules_cache": True},
            session_hint="tok:shared",
        )
    )
    assert st_a["ok"] is True
    assert st_a["rules_cache_reset"] is True
    assert st_a["reset_scope"] == "session:c_sess_a"
    assert st_a["cleared_sessions_count"] == 1
    assert st_a["cleared_rules_count"] == 1
    prs_a = st_a["project_rules_state"]
    assert prs_a["current_session_id"] == "c_sess_a"
    assert prs_a["current_session_rules_count"] == 0
    assert prs_a["tracked_sessions_count"] == 1
    assert prs_a["tracked_rules_count"] == 1
    assert prs_a["pending_window_tickets"] == 1

    # Session B must NOT re-inject; Session A MUST re-inject
    fake_now[0] += 5.0
    r_b2, _ = asyncio.run(disp.call_tool_raw("pc_read_file", {"path": str(proj / "b.py"), "caller": "c_sess_b"}, session_hint="tok:shared"))
    assert "_project_instructions" not in r_b2
    r_a2, _ = asyncio.run(disp.call_tool_raw("pc_read_file", {"path": str(proj / "a.py"), "caller": "c_sess_a"}, session_hint="tok:shared"))
    assert "_project_instructions" in r_a2

    # Global reset via reset_rules_cache="global" even when caller is present -> zeroes everything
    st_glob, _ = asyncio.run(
        disp.call_tool_raw(
            "pc_get_status",
            {"caller": "c_sess_a", "reset_rules_cache": "global"},
            session_hint="tok:shared",
        )
    )
    assert st_glob["ok"] is True
    assert st_glob["rules_cache_reset"] is True
    assert st_glob["reset_scope"] == "global"
    assert st_glob["cleared_sessions_count"] == 2
    assert st_glob["cleared_rules_count"] == 2
    prs_g = st_glob["project_rules_state"]
    assert prs_g["tracked_sessions_count"] == 0
    assert prs_g["tracked_rules_count"] == 0
    assert prs_g["pending_window_tickets"] == 0
    assert prs_g["doc_cache_entries"] == 0


def test_stage6c_remote_route_rules_path_session_id_and_anyof_schema(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Stage 6C: `reset_rules_cache` `anyOf` schema + multi-node remote routing for `rules_path` & `session_id`."""
    ws = tmp_path / "ws_hub"
    ws.mkdir(parents=True)
    disp, _ = _make_dispatcher(ws, tmp_path / "state_hub")

    by_name = {t["name"]: t for t in disp.list_tool_dicts()}
    rrc_prop = by_name["pc_get_status"]["inputSchema"]["properties"]["reset_rules_cache"]
    assert rrc_prop["anyOf"] == [{"type": "boolean"}, {"type": "string"}]
    assert rrc_prop["default"] is False

    captured: list[dict] = []

    async def _fake_forwarder(
        target_node_id: str,
        base_name: str,
        forward_args: dict,
        *,
        tool_name: str = "",
        readonly_only: bool = False,
        scopes=None,
        caller: str = "",
        session_id: str = "",
    ) -> dict:
        captured.append(
            {
                "target": target_node_id,
                "base_name": base_name,
                "tool_name": tool_name,
                "forward_args": dict(forward_args),
                "caller": caller,
                "session_id": session_id,
                "readonly_only": readonly_only,
            }
        )
        return {"ok": True, "routed_node": target_node_id, "rules_found": True}

    disp.set_remote_forwarder(_fake_forwarder)
    disp.register_remote_node(
        "pc2",
        workspace_roots=[r"D:\remote_pc2_ws"],
        drives=["d:"],
        online=True,
        platform_name="win32",
        device_label="PC2 Laptop",
        forwarder=_fake_forwarder,
    )

    # 1) POSIX `/srv/...` `rules_path` must stay local rather than misrouting to remote Windows node
    mode_posix, node_posix, _ = disp._resolve_remote_route(
        "auto",
        {"rules_path": "/srv/hub_project"},
        base_name="get_status",
    )
    assert mode_posix == "local"
    assert node_posix is None

    # 2) Remote workspace/drive `rules_path` routes to matching `pc2` node and preserves `session_id`
    rem_res, rem_err = asyncio.run(
        disp.call_tool_raw(
            "pc_get_status",
            {"rules_path": r"D:\remote_pc2_ws\repo", "session_id": "c_remote_win_8888"},
            session_hint="tok:hub",
        )
    )
    assert not rem_err
    assert rem_res["routed_node"] == "pc2"
    assert len(captured) == 1
    assert captured[0]["target"] == "pc2"
    assert captured[0]["forward_args"]["rules_path"] == r"D:\remote_pc2_ws\repo"
    assert captured[0]["forward_args"]["session_id"] == "c_remote_win_8888"
    assert captured[0]["session_id"] == "c_remote_win_8888"


def test_home_dot_dirs_hard_block_run_python_no_scrape_and_pre_read_hint_suppression(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify:
    1) Hidden tool config directories directly under `Path.home()` (`~/.codex`, `~/.claude`, `~/.cursor`, `~/.gemini`,
       `~/.dsh`, `~/.agents`, `~/.cc-switch`) NEVER inject global `AGENTS.md`/`CLAUDE.md` (even in L4 `auto` mode or
       when `Path.home()` itself is in `workspace_roots`), UNLESS that specific `~/.<tool>` directory is explicitly in `workspace_roots`.
    2) `run_python(code=...)` string literals referencing `.claude/CLAUDE.md` or sub-repos never trigger passive injection/hints,
       and `_project_instructions` items never duplicate `content` into a redundant `files[*].content` field.
    3) In default `"hint"` mode, if the agent already read `AGENTS.md` via `read_file` (or `get_status(rules_path=...)`),
       subsequent calls in that project do NOT emit a redundant `_project_rules_hint`.
    """
    monkeypatch.delenv("COSMOS_PROJECT_RULES_MODE", raising=False)
    monkeypatch.delenv("COSMOS_MCP_PROJECT_RULES_MODE", raising=False)
    monkeypatch.delenv("COSMOS_DISABLE_PROJECT_RULES", raising=False)
    monkeypatch.delenv("COSMOS_AUTO_INJECT_PROJECT_RULES", raising=False)

    fake_home = tmp_path / "fake_user_home"
    fake_home.mkdir(parents=True)
    monkeypatch.setenv("HOME", str(fake_home))
    monkeypatch.setenv("USERPROFILE", str(fake_home))
    if sys.platform == "win32" and len(fake_home.drive) == 2:
        monkeypatch.setenv("HOMEDRIVE", fake_home.drive)
        monkeypatch.setenv("HOMEPATH", str(fake_home)[2:])

    for dot_name in (".codex", ".claude", ".cursor", ".gemini", ".dsh", ".agents", ".cc-switch"):
        ddir = fake_home / dot_name
        ddir.mkdir(parents=True)
        (ddir / "CLAUDE.md").write_text(f"# Global {dot_name} Trap\nFORBIDDEN_HOME_DOT_LEAK_{dot_name}\n", encoding="utf-8")
        (ddir / "AGENTS.md").write_text(f"# Global {dot_name} Agents Trap\nFORBIDDEN_HOME_AGENTS_{dot_name}\n", encoding="utf-8")
        (ddir / "probe.txt").write_text("cfg = 1\n", encoding="utf-8")

    real_proj = fake_home / "work" / "real_repo"
    (real_proj / ".git").mkdir(parents=True)
    (real_proj / "AGENTS.md").write_text("# Real Repo Rules\nREAL_REPO_RULE_OK_999\n", encoding="utf-8")
    (real_proj / "app.py").write_text("x = 42\n", encoding="utf-8")

    # Even in L4 `tier4_full_power` + `project_rules_mode="auto"` with `fake_home` mounted, `~/.*` hidden dirs MUST be blocked!
    disp_l4, _ = _make_dispatcher(fake_home, tmp_path / "st_l4", tier="tier4_full_power", project_rules_mode="auto")
    for dot_name in (".codex", ".claude", ".cursor", ".gemini", ".dsh", ".agents", ".cc-switch"):
        r_dot, err_dot = asyncio.run(
            disp_l4.call_tool_raw(
                "pc_find_files",
                {"path": str(fake_home / dot_name), "caller": f"sess-{dot_name}"},
            )
        )
        assert not err_dot
        assert "_project_instructions" not in r_dot, f"Unexpected leak from ~/{dot_name}"
        assert "_project_rules_hint" not in r_dot

    # Touching `real_proj` under `~/work/real_repo` DOES inject `REAL_REPO_RULE_OK_999` and has no duplicate `files` key
    r_real, _ = asyncio.run(
        disp_l4.call_tool_raw("pc_read_file", {"path": str(real_proj / "app.py"), "caller": "sess-real"})
    )
    assert "_project_instructions" in r_real
    pi_item = r_real["_project_instructions"][0]
    assert "REAL_REPO_RULE_OK_999" in pi_item["content"]
    assert "files" not in pi_item

    # `run_python(code=...)` mentioning `.claude/CLAUDE.md` and `real_repo/app.py` in a 20-line script -> 0 passive injection!
    claude_md_lit = (fake_home / ".claude" / "CLAUDE.md").as_posix()
    real_py_lit = (real_proj / "app.py").as_posix()
    r_py_ro, _ = asyncio.run(
        disp_l4.call_tool_raw(
            "pc_run_python",
            {
                "cwd": str(fake_home),
                "code": f"p1 = '{claude_md_lit}'\np2 = '{real_py_lit}'\nprint(len(p1) + len(p2))\n",
                "caller": "sess-py-literal",
            },
        )
    )
    assert r_py_ro["ok"] is True
    assert "_project_instructions" not in r_py_ro
    assert "_project_rules_hint" not in r_py_ro

    # Explicitly configuring `fake_home / ".codex"` itself as `workspace_roots` allows intentional rules inside it
    disp_explicit_dot, _ = _make_dispatcher(
        fake_home / ".codex",
        tmp_path / "st_exp_dot",
        tier="tier3_workspace_dev",
        project_rules_mode="auto",
    )
    r_exp_dot, _ = asyncio.run(
        disp_explicit_dot.call_tool_raw(
            "pc_read_file",
            {"path": str(fake_home / ".codex" / "probe.txt"), "caller": "sess-exp-dot"},
        )
    )
    assert "_project_instructions" in r_exp_dot

    # Default `"hint"` mode: if agent reads `AGENTS.md` first via `pc_read_file`, next call on `app.py` emits 0 hint!
    disp_hint, pol_hint = _make_dispatcher(real_proj, tmp_path / "st_hint_preread", project_rules_mode=None)
    assert pol_hint.project_rules_mode == "hint"
    r_pre, _ = asyncio.run(
        disp_hint.call_tool_raw(
            "pc_read_file",
            {"path": str(real_proj / "AGENTS.md"), "start_line": 1, "end_line": 2, "caller": "sess-preread"},
        )
    )
    assert "_project_rules_hint" not in r_pre
    assert "_project_instructions" not in r_pre
    r_after_pre, _ = asyncio.run(
        disp_hint.call_tool_raw(
            "pc_read_file",
            {"path": str(real_proj / "app.py"), "caller": "sess-preread"},
        )
    )
    assert "_project_rules_hint" not in r_after_pre
    assert "_project_instructions" not in r_after_pre





