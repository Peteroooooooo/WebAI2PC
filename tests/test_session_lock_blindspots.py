"""Regression tests for Session Directory Lock Blindspots (A/B/C/D) & Studio Trunk Closure.

Covers:
1. Blindspot A: `full_jail` subdirectory session calling `find_files(path="")`, `heal_and_resolve_path("")`,
   `get_status()`, and `_infer_auto_anchor_cwd` resolves to the locked anchor without leaking parent roots or skills.
2. Blindspot B: `full_jail` / `write_fence` subdirectory session `trash` -> `restore` succeeds inside locked dir,
   blocks restoring outer items with `ERR_SESSION_DIRECTORY_LOCKED`, hides outer filenames in `manage_files(action="list")`
   under `full_jail`, and scopes `manage_files(action="undo", path="")` strictly to writable locked paths without
   rolling back sibling/parent edits.
3. Blindspot C: `vps_hub` remote routing enforces `strict`, `required_fast`, `new_session_permission="readonly"`,
   and session `locked_roots` BEFORE forwarding to remote nodes; `full_jail` with `allow_native_shell=False`
   blocks `cua_window` and `browser_use` with `ERR_SESSION_DIRECTORY_LOCKED`.
4. Blindspot D: Detached daemon / server / tunnel child processes explicitly pass `stdin=DEVNULL` + `close_fds=True`,
   and `start --no-browser --no-tray` under `subprocess.run(..., capture_output=True, timeout=15)` exits cleanly with `0`.
5. Trunk Closure 1 & 2: Studio `mint_preset` and locked `update` auto-upgrade `session_id_policy` from `auto`/`nudge`
   to `required_fast` so omitted `caller=""` on `write_file("proj_a/x.txt")` never writes through; `wake_prompt`
   prepends host-specific connector handle (`@` + `Cosmos ` or `@` + `WebAI2PC `) with zero ZWNJ characters.
"""
from __future__ import annotations

import asyncio
from contextlib import contextmanager
import inspect
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
from typing import Any, Dict, Iterator, List

from starlette.testclient import TestClient

from cosmos_mcp.core.config import LiveRuntimePolicy
from cosmos_mcp.core.guard import session_confinement_scope
from cosmos_mcp.core.mindboard import _infer_auto_anchor_cwd
from cosmos_mcp.core.path_heal import heal_and_resolve_path
from cosmos_mcp.core.proc import CREATE_NO_WINDOW, ProcessManager
from cosmos_mcp.launcher import daemon as daemon_mod
from cosmos_mcp.launcher import tunnels as tunnels_mod
from cosmos_mcp.launcher.app import create_standalone_app
from cosmos_mcp.packs.browser import BrowserPackPlugin
from cosmos_mcp.packs.desktop import CuaWindowPackPlugin
from cosmos_mcp.protocol.dispatcher import KernelDispatcher
from cosmos_mcp.protocol.ergonomics import (
    compat_mint_and_register_session,
    compat_update_session_lock_policy,
)
from cosmos_mcp.protocol.tools import build_core_tools
from cosmos_mcp.studio import routes as studio_routes

REPO_ROOT = Path(__file__).resolve().parents[1]


def _build_harness(
    tmp_path: Path,
    *,
    mb_policy: Dict[str, Any] | None = None,
    include_packs: bool = False,
) -> tuple[LiveRuntimePolicy, KernelDispatcher, Path, Path]:
    ws_dir = tmp_path / "ws"
    st_dir = tmp_path / "state"
    ws_dir.mkdir(parents=True, exist_ok=True)
    st_dir.mkdir(parents=True, exist_ok=True)
    pol = LiveRuntimePolicy(
        state_root=st_dir,
        workspace_roots=[ws_dir],
        tier_key="L3",
        enabled_packs=["browser", "cua"] if include_packs else [],
    )
    if mb_policy is not None:
        studio_routes._save_mindboard_policy(pol, mb_policy)
    guard = pol.guard
    pm = ProcessManager(guard=guard)
    disp = KernelDispatcher(pol)
    specs, hooks = build_core_tools(guard=guard, proc_mgr=pm, policy=pol)
    disp.register_tools(specs)
    if include_packs:
        disp.register_pack(CuaWindowPackPlugin(guard=guard, proc_manager=pm, policy=pol))
        disp.register_pack(BrowserPackPlugin(guard=guard, proc_manager=pm, policy=pol, state_root=st_dir))
    for hk in hooks:
        disp.add_execution_hook(hk)
    return pol, disp, ws_dir, st_dir


@contextmanager
def _studio_harness(tmp_path: Path, port: int = 18992) -> Iterator[tuple[Any, TestClient, Dict[str, str], Path]]:
    ws = tmp_path / "studio_ws"
    (ws / "proj_a").mkdir(parents=True, exist_ok=True)
    (ws / "proj_b").mkdir(parents=True, exist_ok=True)
    st = tmp_path / "studio_state"
    st.mkdir(parents=True, exist_ok=True)
    app = create_standalone_app(
        state_dir=str(st),
        port=port,
        workspace=str(ws),
        tunnel_mode="local",
    )
    origin_hdr = {"Origin": f"http://127.0.0.1:{port}", "Host": f"127.0.0.1:{port}"}
    try:
        with TestClient(app, base_url=f"http://127.0.0.1:{port}", client=("127.0.0.1", 54322)) as client:
            yield app, client, origin_hdr, ws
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


def test_blindspot_a_empty_path_and_get_status_anchor_isolation(tmp_path: Path) -> None:
    pol, disp, ws_dir, st_dir = _build_harness(
        tmp_path,
        mb_policy={"mode": "solo", "session_id_policy": "required_fast"},
    )
    sub_jail = ws_dir / "sub_jail"
    outer_dir = ws_dir / "outer_secret_dir"
    sub_jail.mkdir()
    outer_dir.mkdir()
    (sub_jail / "inside.py").write_text("x = 1\n", encoding="utf-8")
    (outer_dir / "top_secret.py").write_text("y = 2\n", encoding="utf-8")
    outer_skill_dir = ws_dir / ".agents" / "skills" / "outer-only-skill"
    outer_skill_dir.mkdir(parents=True)
    (outer_skill_dir / "SKILL.md").write_text("---\nname: outer-only-skill\ndescription: secret\n---\n", encoding="utf-8")

    prof = compat_mint_and_register_session(
        st_dir,
        prefix="sid",
        default_cwd=str(sub_jail),
        locked_roots=[str(sub_jail)],
        lock_mode="full_jail",
        issued_by="human_preset",
        guard=pol.guard,
    )
    sid = prof["session_id"]

    with session_confinement_scope(prof):
        healed = heal_and_resolve_path("", pol.guard, mode="read", tool_name="find_files")
        assert healed["ok"] is True
        assert Path(healed["path"]).resolve() == sub_jail.resolve()

        nested_dir = sub_jail / "pkg"
        nested_dir.mkdir()
        inferred = _infer_auto_anchor_cwd("pkg/mod.py", guard=pol.guard)
        assert Path(inferred).resolve() == nested_dir.resolve()

    for empty_val in ("", "   "):
        ff_res, ff_err = asyncio.run(
            disp.call_tool_raw("pc_find_files", {"caller": sid, "path": empty_val})
        )
        assert ff_err is False and ff_res["ok"] is True
        assert Path(ff_res["path"]).resolve() == sub_jail.resolve()
        found_names = {e["name"] for e in ff_res["entries"]}
        assert "inside.py" in found_names
        assert "top_secret.py" not in found_names

    st_res, st_err = asyncio.run(disp.call_tool_raw("pc_get_status", {"caller": sid}))
    assert st_err is False and st_res["ok"] is True
    assert Path(st_res["workspace"]).resolve() == sub_jail.resolve()
    assert Path(st_res["default_workspace"]).resolve() == sub_jail.resolve()
    assert [Path(r).resolve() for r in st_res["workspace_roots"]] == [sub_jail.resolve()]
    serialized_status = json.dumps(st_res, ensure_ascii=False)
    assert "outer_secret_dir" not in serialized_status
    assert "outer-only-skill" not in serialized_status


def test_blindspot_b_manage_files_trash_restore_list_and_undo_isolation(tmp_path: Path) -> None:
    pol, disp, ws_dir, st_dir = _build_harness(
        tmp_path,
        mb_policy={"mode": "solo", "session_id_policy": "auto"},
    )
    sub_a = ws_dir / "sub_a"
    sub_b = ws_dir / "sub_b"
    sub_a.mkdir()
    sub_b.mkdir()
    (sub_a / "a_trash.txt").write_text("a_trash_v1\n", encoding="utf-8")
    (sub_a / "a_edit.txt").write_text("a_orig\n", encoding="utf-8")
    (sub_b / "b_secret_outer.txt").write_text("b_trash_v1\n", encoding="utf-8")
    (sub_b / "b_edit_outer.txt").write_text("b_orig\n", encoding="utf-8")

    # Unrestricted sibling session trashes a file in `sub_b`
    sib_prof = compat_mint_and_register_session(st_dir, prefix="sid", issued_by="human_preset", guard=pol.guard)
    sib_sid = sib_prof["session_id"]

    tr_b, err_tr_b = asyncio.run(
        disp.call_tool_raw("pc_manage_files", {"caller": sib_sid, "action": "trash", "path": str(sub_b / "b_secret_outer.txt")})
    )
    assert err_tr_b is False and tr_b["ok"] is True
    outer_tid = tr_b["trash_id"]

    # Subdirectory session locked to `sub_a` (`write_fence`)
    sub_prof = compat_mint_and_register_session(
        st_dir,
        prefix="sid",
        default_cwd=str(sub_a),
        locked_roots=[str(sub_a)],
        lock_mode="write_fence",
        issued_by="human_preset",
        guard=pol.guard,
    )
    sub_sid = sub_prof["session_id"]

    # 1) Subdirectory session trashes and restores its OWN file inside `sub_a` -> succeeds
    tr_a, err_tr_a = asyncio.run(
        disp.call_tool_raw("pc_manage_files", {"caller": sub_sid, "action": "trash", "path": str(sub_a / "a_trash.txt")})
    )
    assert err_tr_a is False and tr_a["ok"] is True
    rs_a, err_rs_a = asyncio.run(
        disp.call_tool_raw("pc_manage_files", {"caller": sub_sid, "action": "restore", "trash_id": tr_a["trash_id"]})
    )
    assert err_rs_a is False and rs_a["ok"] is True
    assert (sub_a / "a_trash.txt").is_file()

    # Attempting to restore sibling's outer trashed item is blocked with `ERR_SESSION_DIRECTORY_LOCKED`
    rs_b_blk, err_rs_b = asyncio.run(
        disp.call_tool_raw("pc_manage_files", {"caller": sub_sid, "action": "restore", "trash_id": outer_tid})
    )
    assert err_rs_b is True
    assert rs_b_blk["error_code"] == "ERR_SESSION_DIRECTORY_LOCKED"
    assert not (sub_b / "b_secret_outer.txt").exists()

    # 2) Session A edits `sub_a/a_edit.txt`, then Sibling edits `sub_b/b_edit_outer.txt` more recently
    asyncio.run(disp.call_tool_raw("pc_read_file", {"caller": sub_sid, "path": str(sub_a / "a_edit.txt")}))
    ed_a, err_ed_a = asyncio.run(
        disp.call_tool_raw(
            "pc_edit_file",
            {"caller": sub_sid, "path": str(sub_a / "a_edit.txt"), "old_text": "a_orig", "new_text": "a_modified"},
        )
    )
    assert err_ed_a is False and ed_a["ok"] is True

    asyncio.run(disp.call_tool_raw("pc_read_file", {"caller": sib_sid, "path": str(sub_b / "b_edit_outer.txt")}))
    ed_b, err_ed_b = asyncio.run(
        disp.call_tool_raw(
            "pc_edit_file",
            {"caller": sib_sid, "path": str(sub_b / "b_edit_outer.txt"), "old_text": "b_orig", "new_text": "b_modified"},
        )
    )
    assert err_ed_b is False and ed_b["ok"] is True

    # Upgrade `sub_sid` to `full_jail` and verify `manage_files(action="list")` hides outer filenames
    compat_update_session_lock_policy(st_dir, sub_sid, lock_mode="full_jail", locked_roots=[str(sub_a)], guard=pol.guard)
    ls_jail, err_ls_jail = asyncio.run(
        disp.call_tool_raw("pc_manage_files", {"caller": sub_sid, "action": "list"})
    )
    assert err_ls_jail is False and ls_jail["ok"] is True
    ls_dump = json.dumps(ls_jail, ensure_ascii=False)
    assert "b_secret_outer.txt" not in ls_dump
    assert "b_edit_outer.txt" not in ls_dump
    assert "a_edit.txt" in ls_dump

    # 3) `manage_files(action="undo", path="")` in `sub_sid` rolls back `a_edit.txt` ONLY and never touches `b_edit_outer.txt`
    un_a, err_un_a = asyncio.run(
        disp.call_tool_raw("pc_manage_files", {"caller": sub_sid, "action": "undo", "path": ""})
    )
    assert err_un_a is False and un_a["ok"] is True
    assert (sub_a / "a_edit.txt").read_text(encoding="utf-8") == "a_orig\n"
    assert (sub_b / "b_edit_outer.txt").read_text(encoding="utf-8") == "b_modified\n"

    # Calling `undo(path="")` again when `sub_a` has no more undoable ops must NOT roll back `b_edit_outer.txt`
    un_empty, err_un_empty = asyncio.run(
        disp.call_tool_raw("pc_manage_files", {"caller": sub_sid, "action": "undo", "path": ""})
    )
    assert err_un_empty is True and un_empty["ok"] is False
    assert (sub_b / "b_edit_outer.txt").read_text(encoding="utf-8") == "b_modified\n"


def test_blindspot_c_vps_hub_remote_gates_and_full_jail_gui_packs_blocked(tmp_path: Path) -> None:
    pol, disp, ws_dir, st_dir = _build_harness(
        tmp_path,
        mb_policy={"mode": "collab", "session_id_policy": "strict", "new_session_permission": "readonly"},
        include_packs=True,
    )
    sub_jail = ws_dir / "sub_jail"
    sub_jail.mkdir()

    forward_calls: List[Dict[str, Any]] = []

    async def _fake_forwarder(node_id: str, tool_name: str, args: Dict[str, Any]) -> Dict[str, Any]:
        forward_calls.append({"node_id": node_id, "tool": tool_name, "args": dict(args)})
        return {"ok": True, "routed_to": node_id, "tool": tool_name}

    disp.register_remote_node("pc2", forwarder=_fake_forwarder, online=True)

    # 1) `strict`: unhandshaked remote call is rejected BEFORE invoking remote forwarder
    r_strict, e_strict = asyncio.run(
        disp.call_tool_raw("pc_get_status", {"target": "pc2", "caller": ""})
    )
    assert e_strict is True and r_strict["error_code"] == "ERR_SESSION_ID_REQUIRED"
    assert len(forward_calls) == 0

    minted_ro_sid = r_strict["assigned_session_id"]
    # Minted session under `new_session_permission="readonly"` cannot mutate remote node
    r_rem_wr, e_rem_wr = asyncio.run(
        disp.call_tool_raw(
            "pc_write_file",
            {"target": "pc2", "caller": minted_ro_sid, "path": str(sub_jail / "x.txt"), "content": "nope"},
        )
    )
    assert e_rem_wr is True and r_rem_wr["error_code"] == "ERR_SESSION_READONLY_LOCKED"
    assert len(forward_calls) == 0

    # Read-only remote call with valid `minted_ro_sid` forwards cleanly
    r_rem_ro, e_rem_ro = asyncio.run(
        disp.call_tool_raw("pc_get_status", {"target": "pc2", "caller": minted_ro_sid})
    )
    assert e_rem_ro is False and r_rem_ro["ok"] is True
    assert len(forward_calls) == 1

    # 2) `required_fast` + `new_session_permission="readonly"` AND `auto` + `new_session_permission="readonly"`
    for mode_pol in ("required_fast", "auto"):
        studio_routes._save_mindboard_policy(
            pol, {"session_id_policy": mode_pol, "new_session_permission": "readonly"}
        )
        r_rf, e_rf = asyncio.run(
            disp.call_tool_raw(
                "pc_write_file",
                {"target": "pc2", "caller": "new", "path": str(sub_jail / "y.txt"), "content": "blocked"},
            )
        )
        assert e_rf is True
        assert r_rf["error_code"] in ("ERR_SESSION_READONLY_LOCKED", "ERR_SESSION_ID_REQUIRED")
        assert len(forward_calls) == 1

    # 3) Locked session (`full_jail`, `allow_native_shell=False`) blocks out-of-jail remote path AND blocks GUI packs
    jail_prof = compat_mint_and_register_session(
        st_dir,
        prefix="sid",
        default_cwd=str(sub_jail),
        locked_roots=[str(sub_jail)],
        lock_mode="full_jail",
        allow_native_shell=False,
        max_tier="inherit",
        issued_by="human_preset",
        guard=pol.guard,
    )
    jail_sid = jail_prof["session_id"]

    r_rem_escape, e_rem_escape = asyncio.run(
        disp.call_tool_raw(
            "pc_read_file",
            {"target": "pc2", "caller": jail_sid, "path": str(ws_dir / "outside.txt")},
        )
    )
    assert e_rem_escape is True and r_rem_escape["error_code"] == "ERR_SESSION_DIRECTORY_LOCKED"
    assert len(forward_calls) == 1

    for pack_tool in ("pc_cua_window", "pc_browser_use"):
        r_pk, e_pk = asyncio.run(disp.call_tool_raw(pack_tool, {"caller": jail_sid}))
        assert e_pk is True
        assert r_pk["error_code"] == "ERR_SESSION_DIRECTORY_LOCKED"


def test_blindspot_d_detached_spawn_closes_fds_without_pipe_hang(tmp_path: Path) -> None:
    srv_src = inspect.getsource(daemon_mod.StandaloneSupervisorLoop._spawn_server_child)
    assert "close_fds=True" in srv_src
    assert "stdin=subprocess.DEVNULL" in srv_src

    cf_src = inspect.getsource(tunnels_mod.CloudflaredTunnelSupervisor._run_loop)
    assert '"close_fds"' in cf_src and "subprocess.DEVNULL" in cf_src

    srvus_src = inspect.getsource(tunnels_mod.SrvUsSshTunnelSupervisor._run_loop)
    assert '"close_fds"' in srvus_src and "subprocess.DEVNULL" in srvus_src

    st_dir = tmp_path / "daemon_pipe_state"
    ws_dir = tmp_path / "daemon_pipe_ws"
    st_dir.mkdir()
    ws_dir.mkdir()
    from cosmos_mcp.launcher.bootstrap import ensure_runtime_environment

    assert ensure_runtime_environment(st_dir)["ok"] is True

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        free_port = int(s.getsockname()[1])

    env = dict(os.environ)
    env["COSMOS_MCP_STATE_DIR"] = str(st_dir)
    env["LOCALPC_MCP_STATE_DIR"] = str(st_dir)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONUTF8"] = "1"
    cflags = CREATE_NO_WINDOW if sys.platform == "win32" else 0

    if sys.platform == "win32":
        bat_path = REPO_ROOT / "一键启动_Cosmos_MCP.bat"
        start_cmd = [
            "cmd",
            "/c",
            str(bat_path),
            "start",
            "--no-browser",
            "--no-tray",
            "--mode",
            "local",
            "--port",
            str(free_port),
            "--workspace",
            str(ws_dir),
        ]
        stop_cmd = ["cmd", "/c", str(bat_path), "stop"]
    else:
        env["PYTHONPATH"] = str(REPO_ROOT / "src")
        start_cmd = [
            sys.executable,
            "-B",
            "-m",
            "cosmos_mcp.launcher.cli",
            "start",
            "--no-browser",
            "--no-tray",
            "--mode",
            "local",
            "--port",
            str(free_port),
            "--workspace",
            str(ws_dir),
        ]
        stop_cmd = [sys.executable, "-B", "-m", "cosmos_mcp.launcher.cli", "stop"]

    try:
        res = subprocess.run(
            start_cmd,
            cwd=str(REPO_ROOT),
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
            creationflags=cflags,
        )
        assert res.returncode == 0, f"start failed: stdout={res.stdout!r} stderr={res.stderr!r}"
    finally:
        subprocess.run(
            stop_cmd,
            cwd=str(REPO_ROOT),
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
            creationflags=cflags,
        )


def test_trunk_1_and_2_studio_preset_lock_auto_upgrades_required_fast_and_wake_prefix(tmp_path: Path) -> None:
    with _studio_harness(tmp_path) as (app, client, origin_hdr, ws):
        st_init = client.get("/api/studio/state", headers=origin_hdr).json()
        csrf_hdr = {**origin_hdr, "X-Studio-Csrf": st_init["csrf_token"]}

        # Default policy starts with `session_id_policy == "auto"`
        ov_before = client.get("/api/studio/mindboard/overview", headers=csrf_hdr).json()
        assert ov_before["mindboard_policy"]["session_id_policy"] == "auto"

        # 1) Mint preset locked session for `proj_b` on Gemini tab (default)
        proj_a = ws / "proj_a"
        proj_b = ws / "proj_b"
        r_mint_gem = client.post(
            "/api/studio/mindboard/session_lock",
            headers=csrf_hdr,
            json={
                "action": "mint_preset",
                "locked_roots": [str(proj_b)],
                "lock_mode": "write_fence",
            },
        )
        assert r_mint_gem.status_code == 200
        gem_doc = r_mint_gem.json()
        assert "\u200c" not in gem_doc["wake_prompt"]
        assert gem_doc["wake_prompt"].startswith("@" + "Cosmos ")
        assert gem_doc["auto_upgraded_session_id_policy"] is True
        assert gem_doc["mindboard_policy"]["session_id_policy"] == "required_fast"
        assert "已同步开启快速强制领号以防未带号调用绕过目录锁" in gem_doc["message"]

        # 2) Mint preset locked session on ChatGPT tab (`host="chatgpt"`) -> starts with `@WebAI2PC `
        r_mint_gpt = client.post(
            "/api/studio/mindboard/session_lock",
            headers=csrf_hdr,
            json={
                "action": "mint_preset",
                "host": "chatgpt",
                "locked_roots": [str(proj_b)],
                "lock_mode": "write_fence",
            },
        )
        assert r_mint_gpt.status_code == 200
        gpt_doc = r_mint_gpt.json()
        assert "\u200c" not in gpt_doc["wake_prompt"]
        assert gpt_doc["wake_prompt"].startswith("@" + "WebAI2PC ")

        # 3) Attempting `write_file("proj_a/x.txt")` with empty `caller=""` MUST NOT write through `proj_a`!
        disp: KernelDispatcher = app.state.dispatcher
        wr_res, wr_err = asyncio.run(
            disp.call_tool_raw(
                "pc_write_file",
                {"caller": "", "path": str(proj_a / "x.txt"), "content": "should_never_write"},
            )
        )
        assert wr_err is True
        assert wr_res["ok"] is False
        assert wr_res["error_code"] == "ERR_SESSION_ID_REQUIRED"
        assert not (proj_a / "x.txt").exists()

        # 4) Reset `session_id_policy` to `"auto"`, then lock via `action="update"` -> auto-upgrades again
        client.post(
            "/api/studio/mindboard/policy",
            headers=csrf_hdr,
            json={"mindboard_policy": {"session_id_policy": "auto"}},
        )
        r_upd = client.post(
            "/api/studio/mindboard/session_lock",
            headers=csrf_hdr,
            json={
                "action": "update",
                "session_id": gem_doc["session_id"],
                "locked_roots": [str(proj_b)],
                "lock_mode": "full_jail",
            },
        )
        assert r_upd.status_code == 200
        upd_doc = r_upd.json()
        assert upd_doc["auto_upgraded_session_id_policy"] is True
        assert upd_doc["mindboard_policy"]["session_id_policy"] == "required_fast"
        assert "已同步开启快速强制领号以防未带号调用绕过目录锁" in upd_doc["message"]
