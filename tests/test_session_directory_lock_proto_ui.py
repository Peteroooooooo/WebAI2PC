"""Targeted Protocol + Studio API + Headless UI tests for Session ID Handshake & Session Directory Lock (Seat B).

Covers:
1. Dynamic required `caller` schema decoration (`required_fast` & `strict` vs `auto`/`nudge`/`off`),
   zero static `ToolSpec.input_schema` mutation, dot-free opening sentence, LowLevelServer `tools/list`
   parity, and `notifications/tools/list_changed` firing on `session_id_policy` transitions.
2. `strict` and `required_fast` handshakes across read-only and write/exec tools, zero-wait first-call
   execution in `required_fast` with `assigned_session_id`/`session_id`/`_session_notice` as top keys
   (including multimodal `content[0]` JSON blocks), forged/placeholder rejection, and `caller` <-> `session_id` sync.
3. Session confinement (`write_fence`, `full_jail`, `max_tier="readonly"`, `allow_native_shell=False`,
   `new_session_permission="readonly"` anti-escape, universal confinement in `auto`/`nudge`), plus
   dynamic `getattr` delegation to Seat A's `core.mindboard` & `core.guard` contracts.
4. Studio `/api/studio/mindboard/policy` & `/api/studio/mindboard/session_lock` CSRF/Bearer auth,
   `mint_preset` wake prompt generation, live `update`, and connector-refresh toast.
5. Headless Chromium (`1440x900` & `390x844`, `zh` & `en`) interaction, zero horizontal overflow,
   zero hover-hidden buttons, bilingual `ZH_TO_EN`/`PATTERNS` parity, and zero JS/console errors.
"""
from __future__ import annotations

import asyncio
import base64
import contextlib
from contextlib import contextmanager
import json
from pathlib import Path
import re
from typing import Any, Dict, Iterator, List

import pytest
from starlette.testclient import TestClient

from cosmos_mcp.core.config import LiveRuntimePolicy
from cosmos_mcp.core.proc import ProcessManager
from cosmos_mcp.launcher.app import create_standalone_app
from cosmos_mcp.packs.browser import find_system_chromium_binary
from cosmos_mcp.protocol.dispatcher import KernelDispatcher
from cosmos_mcp.protocol.ergonomics import (
    REQUIRED_CALLER_DESCRIPTION,
    compat_mint_and_register_session,
    compat_update_session_lock_policy,
)
from cosmos_mcp.protocol.tools import build_core_tools
from cosmos_mcp.protocol.transport import MCP_SDK_AVAILABLE, create_lowlevel_mcp_server, types as mcp_types
from cosmos_mcp.studio import routes as studio_routes
from _studio_driver import LiveStudioServer, StudioPageDriver

_TINY_PNG_BYTES = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAIAAACQd1PeAAAADElEQVR4nGP4z8AAAAMBAQDJ/pLvAAAAAElFTkSuQmCC"
)


def _build_proto_harness(
    tmp_path: Path,
    *,
    mb_policy: Dict[str, Any] | None = None,
) -> tuple[LiveRuntimePolicy, KernelDispatcher, Path, Path]:
    ws_dir = tmp_path / "ws"
    st_dir = tmp_path / "state"
    ws_dir.mkdir(parents=True, exist_ok=True)
    st_dir.mkdir(parents=True, exist_ok=True)
    pol = LiveRuntimePolicy(state_root=st_dir, workspace_roots=[ws_dir], tier_key="L3")
    if mb_policy is not None:
        studio_routes._save_mindboard_policy(pol, mb_policy)
    guard = pol.guard
    pm = ProcessManager(guard=guard)
    disp = KernelDispatcher(pol)
    specs, hooks = build_core_tools(guard=guard, proc_mgr=pm, policy=pol)
    disp.register_tools(specs)
    for hk in hooks:
        disp.add_execution_hook(hk)
    return pol, disp, ws_dir, st_dir


@contextmanager
def _studio_client_harness(
    tmp_path: Path, port: int = 18981
) -> Iterator[tuple[Any, TestClient, Dict[str, str], str, Path]]:
    ws = tmp_path / "studio_ws"
    proj_sub = ws / "sub_alpha"
    proj_sub.mkdir(parents=True, exist_ok=True)
    (ws / "outer.txt").write_text("outer_content\n", encoding="utf-8")
    (proj_sub / "inner.txt").write_text("inner_content\n", encoding="utf-8")
    st = tmp_path / "studio_state"
    st.mkdir(parents=True, exist_ok=True)
    app = create_standalone_app(
        state_dir=str(st),
        port=port,
        workspace=str(ws),
        tunnel_mode="local",
    )
    auth_doc = json.loads((st / "secrets" / "auth.json").read_text(encoding="utf-8"))
    local_api_token = str(auth_doc["local_api_token"])
    origin_hdr = {"Origin": f"http://127.0.0.1:{port}", "Host": f"127.0.0.1:{port}"}
    try:
        with TestClient(app, base_url=f"http://127.0.0.1:{port}", client=("127.0.0.1", 54321)) as client:
            yield app, client, origin_hdr, local_api_token, ws
    finally:
        for attr_nm, method_nm in (
            ("watchdog", "stop"),
            ("kill_watchdog", "stop"),
            ("sleep_inhibitor", "disable"),
        ):
            obj = getattr(app.state, attr_nm, None)
            if obj is not None and hasattr(obj, method_nm):
                getattr(obj, method_nm)()
        if hasattr(app.state, "dispatcher"):
            app.state.dispatcher.shutdown_packs(prefix_filter="pc")
        if hasattr(app.state, "close_srv_log") and callable(app.state.close_srv_log):
            app.state.close_srv_log()


def test_protocol_dynamic_caller_schema_and_list_changed_notification(tmp_path: Path) -> None:
    pol, disp, _, _ = _build_proto_harness(tmp_path)

    # 1) Default `auto` keeps `caller` optional across all tools
    auto_tools = disp.list_tool_dicts()
    assert len(auto_tools) >= 16
    for t_doc in auto_tools:
        req_list = t_doc["inputSchema"].get("required") or []
        assert "caller" not in req_list, f"caller must be optional in auto mode on {t_doc['name']}"

    list_changed_hits: List[int] = []
    srv = None
    dummy_sess = None
    if MCP_SDK_AVAILABLE:
        srv = create_lowlevel_mcp_server(disp, readonly_only=False)

        class _DummySess:
            async def send_tool_list_changed(self) -> None:
                list_changed_hits.append(1)

        dummy_sess = _DummySess()
        srv.register_session_for_notifications(dummy_sess, None)  # type: ignore[attr-defined]

    # 2) Switch to `required_fast` -> `caller` is required[0], default removed, dot-free description
    studio_routes._save_mindboard_policy(pol, {"session_id_policy": "required_fast"})
    if srv is not None:
        assert len(list_changed_hits) == 1

    rf_tools = disp.list_tool_dicts()
    for t_doc in rf_tools:
        schema = t_doc["inputSchema"]
        assert schema["required"][0] == "caller", f"caller must be first required param on {t_doc['name']}"
        caller_prop = schema["properties"]["caller"]
        assert "default" not in caller_prop, f"caller must have no default on {t_doc['name']}"
        assert caller_prop["description"] == REQUIRED_CALLER_DESCRIPTION
        assert "." not in caller_prop["description"]

    if srv is not None and hasattr(srv, "request_handlers"):
        handler = srv.request_handlers.get(mcp_types.ListToolsRequest)
        if handler is not None:
            srv_res = asyncio.run(handler(mcp_types.ListToolsRequest(method="tools/list")))
            raw_tools = getattr(getattr(srv_res, "root", srv_res), "tools", ())
            assert len(raw_tools) == len(rf_tools)
            for rt in raw_tools:
                assert rt.inputSchema["required"][0] == "caller"
                assert "default" not in rt.inputSchema["properties"]["caller"]

    # 3) Switch to `strict` -> fires `list_changed`, keeps `caller` required
    studio_routes._save_mindboard_policy(pol, {"session_id_policy": "strict"})
    if srv is not None:
        assert len(list_changed_hits) == 2
    for t_doc in disp.list_tool_dicts():
        assert t_doc["inputSchema"]["required"][0] == "caller"

    # 4) Switch back to `auto` & `mode='off'` -> static `ToolSpec.input_schema` completely unpolluted
    studio_routes._save_mindboard_policy(pol, {"session_id_policy": "auto"})
    if srv is not None:
        assert len(list_changed_hits) == 3
    for t_doc in disp.list_tool_dicts():
        assert "caller" not in (t_doc["inputSchema"].get("required") or [])
    for sp in disp.all_registered_specs():
        assert "caller" not in (sp.input_schema.get("required") or [])

    studio_routes._save_mindboard_policy(pol, {"mode": "off", "session_id_policy": "strict"})
    for t_doc in disp.list_tool_dicts():
        assert "caller" not in (t_doc["inputSchema"].get("required") or [])


def test_strict_and_required_fast_handshakes_and_multimodal_top_keys(tmp_path: Path) -> None:
    pol, disp, ws_dir, _ = _build_proto_harness(
        tmp_path,
        mb_policy={"mode": "collab", "session_id_policy": "strict"},
    )
    sample_txt = ws_dir / "sample.txt"
    sample_txt.write_text("line_one\n", encoding="utf-8")
    sample_png = ws_dir / "tiny.png"
    sample_png.write_bytes(_TINY_PNG_BYTES)

    # 1) `strict`: blocks BOTH read-only and write/exec when missing, 'new', placeholder, or forged
    for bad_caller in ("", "new", "default", "main", "sid-unissued99"):
        ro_res, ro_err = asyncio.run(
            disp.call_tool_raw("pc_find_files", {"caller": bad_caller, "path": str(ws_dir)})
        )
        assert ro_err is True
        assert ro_res["ok"] is False
        assert ro_res["error_code"] == "ERR_SESSION_ID_REQUIRED"
        assert ro_res["assigned_session_id"].startswith("sid-")
        assert ro_res["suggested_session_id"] == ro_res["assigned_session_id"]

    wr_blk, wr_err = asyncio.run(
        disp.call_tool_raw("pc_write_file", {"caller": "new", "path": str(ws_dir / "never.txt"), "content": "x"})
    )
    assert wr_err is True and not (ws_dir / "never.txt").exists()
    strict_sid = wr_blk["assigned_session_id"]

    # Retry with issued `strict_sid` via `caller` AND via `session_id` sync
    ro_ok, ro_ok_err = asyncio.run(
        disp.call_tool_raw("pc_read_file", {"caller": strict_sid, "path": str(sample_txt)})
    )
    assert ro_ok_err is False and ro_ok["ok"] is True
    assert ro_ok["session_id"] == strict_sid

    th_ok, th_ok_err = asyncio.run(
        disp.call_tool_raw("pc_think", {"caller": strict_sid, "scope": "Verify caller->session_id sync"})
    )
    assert th_ok_err is False and th_ok["ok"] is True
    assert th_ok["session_id"] == strict_sid

    sid_alias_ok, sid_alias_err = asyncio.run(
        disp.call_tool_raw("pc_find_files", {"session_id": strict_sid, "path": str(ws_dir)})
    )
    assert sid_alias_err is False and sid_alias_ok["ok"] is True
    assert sid_alias_ok["session_id"] == strict_sid

    # 2) `required_fast`: Case A ('new' / '') executes immediately on 1st call with top-3 keys
    studio_routes._save_mindboard_policy(pol, {"session_id_policy": "required_fast"})
    fast_dict, fast_err = asyncio.run(
        disp.call_tool_raw("pc_read_file", {"caller": "new", "path": str(sample_txt)})
    )
    assert fast_err is False and fast_dict["ok"] is True
    assert list(fast_dict.keys())[:3] == ["assigned_session_id", "session_id", "_session_notice"]
    fast_sid = fast_dict["assigned_session_id"]
    assert fast_sid.startswith("sid-")
    assert f"caller='{fast_sid}'" in fast_dict["_session_notice"]

    # Multimodal image read on cold start ('') also injects top-3 keys into content[0] JSON metadata
    mm_blocks, mm_err = asyncio.run(
        disp.call_tool_raw("pc_read_file", {"caller": "", "path": str(sample_png)})
    )
    assert mm_err is False and isinstance(mm_blocks, list) and len(mm_blocks) >= 2
    mm_meta = json.loads(mm_blocks[0]["text"])
    assert list(mm_meta.keys())[:3] == ["assigned_session_id", "session_id", "_session_notice"]
    assert mm_meta["assigned_session_id"] != fast_sid

    # Case B: forged/placeholder caller in `required_fast` is rejected
    forged_res, forged_err = asyncio.run(
        disp.call_tool_raw("pc_read_file", {"caller": "session-1", "path": str(sample_txt)})
    )
    assert forged_err is True and forged_res["error_code"] == "ERR_SESSION_ID_REQUIRED"
    assert forged_res["assigned_session_id"].startswith("sid-")

    # Case C: subsequent call with `fast_sid` succeeds without re-injecting `assigned_session_id`
    sub_res, sub_err = asyncio.run(
        disp.call_tool_raw("pc_read_file", {"caller": fast_sid, "path": str(sample_txt)})
    )
    assert sub_err is False and sub_res["ok"] is True
    assert sub_res["session_id"] == fast_sid
    assert "assigned_session_id" not in sub_res


def test_session_confinement_modes_readonly_shell_and_seat_a_getattr_contract(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pol, disp, ws_dir, st_dir = _build_proto_harness(
        tmp_path,
        mb_policy={"mode": "solo", "session_id_policy": "auto", "new_session_permission": "inherit"},
    )
    dir_a = ws_dir / "dir_a"
    dir_b = ws_dir / "dir_b"
    dir_a.mkdir()
    dir_b.mkdir()
    (dir_a / "a.txt").write_text("from_a\n", encoding="utf-8")
    (dir_b / "b.txt").write_text("from_b\n", encoding="utf-8")

    # 1) Universal confinement in `auto` mode when caller passes a Studio pre-locked `sid-xxxxxx`
    preset = compat_mint_and_register_session(
        st_dir,
        prefix="sid",
        custom_label="Dir B Write Fence",
        default_cwd=str(dir_b),
        locked_roots=[str(dir_b)],
        lock_mode="write_fence",
        issued_by="human_preset",
        guard=pol.guard,
    )
    sid_lock = preset["session_id"]

    # Write fence: reading dir_a allowed, writing dir_a blocked, writing dir_b (including relative path) allowed
    r_ro_a, e_ro_a = asyncio.run(disp.call_tool_raw("pc_read_file", {"caller": sid_lock, "path": str(dir_a / "a.txt")}))
    assert e_ro_a is False and r_ro_a["ok"] is True
    r_wr_a, e_wr_a = asyncio.run(
        disp.call_tool_raw("pc_write_file", {"caller": sid_lock, "path": str(dir_a / "hack.txt"), "content": "nope"})
    )
    assert e_wr_a is True and r_wr_a["error_code"] == "ERR_SESSION_DIRECTORY_LOCKED"
    r_wr_rel, e_wr_rel = asyncio.run(
        disp.call_tool_raw("pc_write_file", {"caller": sid_lock, "path": "rel_in_b.txt", "content": "ok_rel\n"})
    )
    assert e_wr_rel is False and r_wr_rel["ok"] is True and (dir_b / "rel_in_b.txt").is_file()

    # Full jail: reading dir_a also blocked with `ERR_SESSION_DIRECTORY_LOCKED`
    compat_update_session_lock_policy(st_dir, sid_lock, lock_mode="full_jail", allow_native_shell=False, guard=pol.guard)
    r_jail_a, e_jail_a = asyncio.run(
        disp.call_tool_raw("pc_read_file", {"caller": sid_lock, "path": str(dir_a / "a.txt")})
    )
    assert e_jail_a is True and r_jail_a["error_code"] == "ERR_SESSION_DIRECTORY_LOCKED"

    # Shell disabled -> `run_command` & `bg_command(start)` blocked with `ERR_SESSION_SHELL_DISABLED`, `run_python` allowed
    r_sh, e_sh = asyncio.run(disp.call_tool_raw("pc_run_command", {"caller": sid_lock, "command": "echo test"}))
    assert e_sh is True and r_sh["error_code"] == "ERR_SESSION_SHELL_DISABLED"
    r_bg_sh, e_bg_sh = asyncio.run(
        disp.call_tool_raw("pc_bg_command", {"caller": sid_lock, "action": "start", "command": "echo bg"})
    )
    assert e_bg_sh is True and r_bg_sh["error_code"] == "ERR_SESSION_SHELL_DISABLED"
    r_py, e_py = asyncio.run(disp.call_tool_raw("pc_run_python", {"caller": sid_lock, "code": "print(6 * 7)"}))
    assert e_py is False and r_py["ok"] is True and "42" in r_py["stdout"]

    # 2) `new_session_permission="readonly"` prevents escaping a lock by minting a fresh session ID
    studio_routes._save_mindboard_policy(
        pol, {"session_id_policy": "required_fast", "new_session_permission": "readonly"}
    )
    r_swap_wr, e_swap_wr = asyncio.run(
        disp.call_tool_raw("pc_run_python", {"caller": "new", "code": "print('blocked exec')"})
    )
    assert e_swap_wr is True
    assert r_swap_wr["error_code"] == "ERR_SESSION_READONLY_LOCKED"
    assert list(r_swap_wr.keys())[:3] == ["assigned_session_id", "session_id", "_session_notice"]

    # 3) Verify seamless `getattr` delegation when Seat A's `core.mindboard` & `core.guard` functions exist
    import cosmos_mcp.core.guard as guard_mod
    import cosmos_mcp.core.mindboard as mb_mod

    seat_a_calls: List[str] = []
    seat_a_store: Dict[str, Dict[str, Any]] = {}

    def _mock_mint(state_root: Any, **kw: Any) -> Dict[str, Any]:
        seat_a_calls.append("mint")
        prof = {
            "session_id": "sid-seata1",
            "issued_by": kw.get("issued_by", "server_minted"),
            "custom_label": kw.get("custom_label", ""),
            "default_cwd": str(dir_b),
            "locked_roots": [str(dir_b)],
            "lock_mode": "write_fence",
            "max_tier": "readonly" if kw.get("new_session_permission") == "readonly" else "inherit",
            "allow_native_shell": True,
            "last_tool": "",
            "last_target_path": "",
        }
        seat_a_store["sid-seata1"] = prof
        return dict(prof)

    def _mock_get(state_root: Any, session_id: str) -> Dict[str, Any] | None:
        seat_a_calls.append(f"get:{session_id}")
        return dict(seat_a_store[session_id]) if session_id in seat_a_store else None

    def _mock_record(state_root: Any, session_id: str, **kw: Any) -> None:
        seat_a_calls.append(f"record:{session_id}:{kw.get('tool_name')}")

    @contextlib.contextmanager
    def _mock_scope(profile: Dict[str, Any] | None) -> Iterator[None]:
        seat_a_calls.append(f"scope:{(profile or {}).get('session_id')}")
        yield

    monkeypatch.setattr(mb_mod, "mint_and_register_session", _mock_mint, raising=False)
    monkeypatch.setattr(mb_mod, "get_session_security_profile", _mock_get, raising=False)
    monkeypatch.setattr(mb_mod, "record_session_tool_activity", _mock_record, raising=False)
    monkeypatch.setattr(guard_mod, "session_confinement_scope", _mock_scope, raising=False)

    studio_routes._save_mindboard_policy(
        pol, {"session_id_policy": "required_fast", "new_session_permission": "inherit"}
    )
    sa_res, sa_err = asyncio.run(
        disp.call_tool_raw("pc_read_file", {"caller": "new", "path": str(dir_b / "b.txt")})
    )
    assert sa_err is False and sa_res["assigned_session_id"] == "sid-seata1"
    assert "mint" in seat_a_calls
    assert "scope:sid-seata1" in seat_a_calls
    assert "record:sid-seata1:pc_read_file" in seat_a_calls


def test_studio_session_lock_api_auth_csrf_mint_preset_and_toast(tmp_path: Path) -> None:
    with _studio_client_harness(tmp_path) as (app, client, origin_hdr, local_api_token, ws):
        st_init = client.get("/api/studio/state", headers=origin_hdr).json()
        csrf_hdr = {**origin_hdr, "X-Studio-Csrf": st_init["csrf_token"]}
        bearer_hdr = {**origin_hdr, "Authorization": f"Bearer {local_api_token}"}

        # 1) Reject unauthenticated / missing-CSRF calls on `/api/studio/mindboard/session_lock`
        r_no_csrf = client.post(
            "/api/studio/mindboard/session_lock",
            headers=origin_hdr,
            json={"action": "mint_preset", "locked_roots": [str(ws)]},
        )
        assert r_no_csrf.status_code == 403

        # 2) Policy switch `auto` -> `required_fast` emits exact connector-sync toast & persists `new_session_permission`
        r_pol = client.post(
            "/api/studio/mindboard/policy",
            headers=csrf_hdr,
            json={"mindboard_policy": {"session_id_policy": "required_fast", "new_session_permission": "readonly"}},
        )
        assert r_pol.status_code == 200
        pol_doc = r_pol.json()
        assert pol_doc["mindboard_policy"]["session_id_policy"] == "required_fast"
        assert pol_doc["mindboard_policy"]["new_session_permission"] == "readonly"
        assert (
            pol_doc["message"]
            == "已更新会话 ID 策略；若连接器已绑定，建议在 Gemini / ChatGPT 连接器页点一次刷新/同步工具使必填参数立即生效"
        )

        # 3) `action="mint_preset"` via CSRF & `action="update"` via local Bearer token
        sub_dir = ws / "sub_alpha"
        r_mint = client.post(
            "/api/studio/mindboard/session_lock",
            headers=csrf_hdr,
            json={
                "action": "mint_preset",
                "locked_roots": [str(sub_dir)],
                "lock_mode": "write_fence",
                "custom_label": "Alpha 子项目",
            },
        )
        assert r_mint.status_code == 200
        mint_doc = r_mint.json()
        sid = mint_doc["session_id"]
        assert sid.startswith("sid-")
        assert mint_doc["session"]["issued_by"] == "human_preset"
        assert mint_doc["session"]["lock_mode"] == "write_fence"
        assert f'caller="{sid}"' in mint_doc["wake_prompt"]

        ov = client.get("/api/studio/mindboard/overview", headers=csrf_hdr).json()
        ov_ids = {s["session_id"]: s for s in ov["sessions"]}
        assert sid in ov_ids and ov_ids[sid]["custom_label"] == "Alpha 子项目"

        # Live dispatcher respects the preset lock immediately
        disp = app.state.dispatcher
        _, err_out_write = asyncio.run(
            disp.call_tool_raw("pc_write_file", {"caller": sid, "path": str(ws / "blocked_outer.txt"), "content": "x"})
        )
        assert err_out_write is True

        # Upgrade to `full_jail` + `allow_native_shell=False` via Bearer auth
        r_upd = client.post(
            "/api/studio/mindboard/session_lock",
            headers=bearer_hdr,
            json={
                "action": "update",
                "session_id": sid,
                "custom_label": "Alpha 全锁",
                "locked_roots": [str(sub_dir)],
                "lock_mode": "full_jail",
                "allow_native_shell": False,
            },
        )
        assert r_upd.status_code == 200
        assert r_upd.json()["session"]["lock_mode"] == "full_jail"
        assert r_upd.json()["session"]["allow_native_shell"] is False

        res_read_out, err_read_out = asyncio.run(
            disp.call_tool_raw("pc_read_file", {"caller": sid, "path": str(ws / "outer.txt")})
        )
        assert err_read_out is True and res_read_out["error_code"] == "ERR_SESSION_DIRECTORY_LOCKED"


@pytest.mark.skipif(
    not find_system_chromium_binary(),
    reason="Headless Chromium/Edge binary not available on this runner",
)
def test_studio_session_lock_headless_ui_1440_and_390_zh_en(tmp_path: Path) -> None:
    st_dir = tmp_path / "ui_sid_state"
    ws_dir = tmp_path / "ui_sid_ws"
    (ws_dir / "mod_ui").mkdir(parents=True, exist_ok=True)

    with LiveStudioServer(st_dir, ws_dir, tunnel_mode="local", thread_prefix="sid-lock-ui") as srv:
        with StudioPageDriver(tmp_path / "cdp_sid_lock_ui") as driver:
            driver.set_viewport(1440, 900, mobile=False, device_scale_factor=1)
            driver.goto(f"{srv.base_url}/")

            # Verify zero unsolicited clipboard copy on passive load
            assert driver.get_runtime_diagnostics()["copiedHistory"] == []

            # 1) Click `复制预锁会话词` on workspace list -> mints `sid-*` & copies wake prompt
            driver.open_settings("runtime")
            driver.wait_until(
                """() => Boolean(document.querySelector('#workspace-roots-list .ws-preset-lock-btn'))""",
                description="workspace preset lock button rendered",
            )
            driver.evaluate("""() => document.querySelector('#workspace-roots-list .ws-preset-lock-btn').click()""")
            driver.wait_until(
                """() => window.__copiedHistory && window.__copiedHistory.length >= 1""",
                description="preset wake prompt copied to clipboard",
            )
            copied = driver.get_runtime_diagnostics()["copiedHistory"]
            assert any('caller="sid-' in c for c in copied), copied

            # 2) Open Tools & Extensions -> switch to `required_fast` + `new_session_permission='readonly'`
            driver.open_settings("tools")
            driver.evaluate(
                """() => {
                    document.getElementById('mindboard-advanced-details').open = true;
                    document.getElementById('mindboard-radar-details').open = true;
                    document.querySelector('[data-mb-field="session_id_policy"][data-mb-val="required_fast"]').click();
                }"""
            )
            driver.wait_until(
                """() => document.querySelector('[data-mb-field="session_id_policy"][data-mb-val="required_fast"]').classList.contains('active')""",
                description="required_fast radio active",
            )
            driver.evaluate(
                """() => {
                    const chk = document.getElementById('chk-mindboard-new-session-readonly');
                    chk.checked = true;
                    chk.dispatchEvent(new Event('change', { bubbles: true }));
                    document.getElementById('mindboard-refresh-radar-btn').click();
                }"""
            )
            driver.wait_until(
                """() => {
                    const btn = document.getElementById('mindboard-refresh-radar-btn');
                    return Boolean(btn && !btn.disabled && document.querySelectorAll('#mindboard-sessions-list .mb-session-row').length >= 1);
                }""",
                description="preset session visible after radar refresh",
            )

            # 3) Update session lock mode to `full_jail` + disable native shell + custom label
            driver.evaluate(
                """() => {
                    const row = document.querySelector('#mindboard-sessions-list .mb-session-row');
                    row.querySelector('.mb-lock-label-input').value = 'Frontend Sandbox';
                    row.querySelector('.mb-lock-mode-select').value = 'full_jail';
                    row.querySelector('.mb-noshell-chk').checked = true;
                    row.querySelector('.mb-save-lock-btn').click();
                }"""
            )
            driver.wait_until(
                """() => {
                    const pill = document.querySelector('#mindboard-sessions-list .mb-lock-pill');
                    return Boolean(pill && pill.classList.contains('is-jail'));
                }""",
                description="session lock pill updated to full_jail",
            )

            # 4) Sweep 1440x900 & 390x844 across zh & en: zero overflow, zero hidden buttons, full i18n parity
            for lang in ("zh", "en"):
                driver.evaluate(
                    """(l) => {
                        window.WebAI2PCI18n.setLang(l);
                        window.WebAI2PCI18n.apply(l);
                    }""",
                    lang,
                )
                for vw, vh, is_mob, dpr in ((1440, 900, False, 1), (390, 844, True, 2)):
                    driver.set_viewport(vw, vh, mobile=is_mob, device_scale_factor=dpr)
                    check = driver.evaluate(
                        """() => {
                            const iw = window.innerWidth;
                            const sw = document.documentElement.scrollWidth;
                            const card = document.getElementById('mindboard-settings-group');
                            const rect = card.getBoundingClientRect();
                            const btns = Array.from(document.querySelectorAll('#mindboard-studio-card button'));
                            const hiddenBtns = btns.filter(b => {
                                const cs = getComputedStyle(b);
                                return cs.display === 'none' || cs.visibility === 'hidden' || Number(cs.opacity) === 0;
                            });
                            const uiLeaves = Array.from(
                                document.querySelectorAll(
                                    '#mindboard-advanced-details *, ' +
                                    '#mindboard-sessions-list .mb-lock-pill, ' +
                                    '#mindboard-sessions-list .mb-session-lock-bar option, ' +
                                    '#mindboard-sessions-list .mb-noshell-label span, ' +
                                    '#mindboard-sessions-list .mb-save-lock-btn'
                                )
                            ).map(el => (el.childNodes.length === 1 && el.childNodes[0].nodeType === 3) ? el.textContent.trim() : '')
                             .filter(Boolean);
                            return { iw, sw, cardRight: Math.round(rect.right), hiddenBtnCount: hiddenBtns.length, uiLeaves };
                        }"""
                    )
                    assert check["sw"] <= check["iw"] + 1, f"Overflow at {lang}@{vw}x{vh}: {check}"
                    assert check["cardRight"] <= check["iw"] + 1, f"Card overflow at {lang}@{vw}x{vh}: {check}"
                    assert check["hiddenBtnCount"] == 0
                    if lang == "en":
                        # Exclude dynamic workspace directory leaf option name (ASCII `ui_sid_ws` anyway)
                        untranslated = [s for s in check["uiLeaves"] if re.search(r"[\u4e00-\u9fff]", s)]
                        assert untranslated == [], f"Untranslated UI strings in en: {untranslated}"

            diag = driver.get_runtime_diagnostics()
            assert diag["jsErrors"] == []
            assert diag["consoleErrors"] == []
