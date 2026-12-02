from __future__ import annotations

import asyncio
from pathlib import Path
import re
import sqlite3
import subprocess
import sys
from typing import Dict, Tuple

import pytest

import cosmos_mcp.core as core_pkg
from cosmos_mcp.core.config import (
    DEFAULT_MINDBOARD_POLICY,
    MINDBOARD_NEW_SESSION_PERMISSIONS,
    MINDBOARD_SESSION_ID_POLICIES,
    SESSION_LOCK_MODES,
    SESSION_MAX_TIERS,
    normalize_mindboard_policy,
)
from cosmos_mcp.core.guard import (
    CREATE_NO_WINDOW,
    ERR_SESSION_DIRECTORY_LOCKED,
    ERR_SESSION_READONLY_LOCKED,
    ERR_SESSION_SHELL_DISABLED,
    WorkspaceGuard,
    canonical_realpath,
    get_active_session_confinement,
    session_confinement_scope,
)
from cosmos_mcp.core.mindboard import (
     SessionPolicyError,
    _InMemoryMindboardFallback,
    export_mindboard_snapshot,
    get_mindboard_overview,
    get_session_security_profile,
    mint_and_register_session,
    record_session_tool_activity,
    resolve_mindboard_db_path,
    run_think,
    update_session_lock_policy,
)
from cosmos_mcp.core.proc import ProcessManager, build_subprocess_env


@pytest.fixture()
def dual_subproject_env(tmp_path: Path) -> Tuple[Path, Path, Path, Path, Path, WorkspaceGuard]:
    state_root = tmp_path / "state_root"
    ws_root = tmp_path / "workspace"
    sub_a = ws_root / "proj_alpha"
    sub_b = ws_root / "proj_beta"
    outside_dir = tmp_path / "outside_untrusted"
    for d in (state_root, ws_root, sub_a, sub_b, outside_dir):
        d.mkdir(parents=True, exist_ok=True)
    (sub_a / "alpha.txt").write_text("alpha-data", encoding="utf-8")
    (sub_b / "beta.txt").write_text("beta-secret", encoding="utf-8")
    (outside_dir / "ext.txt").write_text("external", encoding="utf-8")
    guard = WorkspaceGuard(
        tier="L3",
        workspace_roots=[ws_root],
        restrict_to_workspace=True,
        state_root=state_root,
        enable_sandbox_hook=False,
    )
    return state_root, ws_root, sub_a, sub_b, outside_dir, guard


def test_mindboard_policy_constants_normalization_and_core_exports() -> None:
    assert MINDBOARD_SESSION_ID_POLICIES == ("auto", "nudge", "required_fast", "strict")
    assert MINDBOARD_NEW_SESSION_PERMISSIONS == ("inherit", "readonly", "deny")
    assert SESSION_LOCK_MODES == ("unlocked", "write_fence", "full_jail")
    assert SESSION_MAX_TIERS == ("inherit", "readonly")

    # Zero-disruption backward-compatible defaults
    assert DEFAULT_MINDBOARD_POLICY["session_id_policy"] == "auto"
    assert DEFAULT_MINDBOARD_POLICY["new_session_permission"] == "inherit"

    pol_rf = normalize_mindboard_policy(
        {"session_id_policy": "required_fast", "new_session_permission": "readonly"},
        strict=True,
    )
    assert pol_rf["session_id_policy"] == "required_fast"
    assert pol_rf["new_session_permission"] == "readonly"

    pol_fallback = normalize_mindboard_policy(
        {"session_id_policy": "bogus_mode", "new_session_permission": "root_admin"},
        strict=False,
    )
    assert pol_fallback["session_id_policy"] == "auto"
    assert pol_fallback["new_session_permission"] == "inherit"

    with pytest.raises(ValueError):
        normalize_mindboard_policy({"session_id_policy": "bogus_mode"}, strict=True)
    with pytest.raises(ValueError):
        normalize_mindboard_policy({"new_session_permission": "bogus_perm"}, strict=True)

    # Verify `cosmos_mcp.core` lazy package exports for Seat B
    for attr in (
        "MINDBOARD_NEW_SESSION_PERMISSIONS",
        "SESSION_LOCK_MODES",
        "SESSION_MAX_TIERS",
        "SessionPolicyError",
        "ERR_SESSION_DIRECTORY_LOCKED",
        "ERR_SESSION_READONLY_LOCKED",
        "ERR_SESSION_SHELL_DISABLED",
        "mint_and_register_session",
        "get_session_security_profile",
        "update_session_lock_policy",
        "record_session_tool_activity",
        "get_mindboard_overview",
        "session_confinement_scope",
        "get_active_session_confinement",
    ):
        assert hasattr(core_pkg, attr), f"Missing core export: {attr}"


def test_legacy_sqlite_alter_table_migration_and_in_memory_fallback(tmp_path: Path) -> None:
    st_root = tmp_path / "legacy_state"
    ws_dir = tmp_path / "legacy_ws"
    ws_dir.mkdir(parents=True, exist_ok=True)
    db_fp = resolve_mindboard_db_path(state_root=st_root, workspace_root=ws_dir)
    db_fp.parent.mkdir(parents=True, exist_ok=True)

    # Construct pre-v1.3 legacy `sessions` table WITHOUT the 9 session-lock columns
    raw_conn = sqlite3.connect(str(db_fp))
    try:
        raw_conn.execute(
            """
            CREATE TABLE sessions (
                session_id TEXT PRIMARY KEY,
                title TEXT NOT NULL DEFAULT '',
                initial_scope TEXT NOT NULL DEFAULT '',
                current_scope TEXT NOT NULL DEFAULT '',
                scope_history_json TEXT NOT NULL DEFAULT '[]',
                status TEXT NOT NULL DEFAULT 'exploring',
                retention TEXT NOT NULL DEFAULT 'working',
                thought TEXT NOT NULL DEFAULT '',
                associations TEXT NOT NULL DEFAULT '',
                assumptions TEXT NOT NULL DEFAULT '',
                open_questions_json TEXT NOT NULL DEFAULT '[]',
                reader_prediction TEXT NOT NULL DEFAULT '',
                skeleton TEXT NOT NULL DEFAULT '',
                slots_json TEXT NOT NULL DEFAULT '{}',
                refs_json TEXT NOT NULL DEFAULT '[]',
                scope_locked INTEGER NOT NULL DEFAULT 0,
                rev INTEGER NOT NULL DEFAULT 1,
                created_at REAL NOT NULL,
                updated_at REAL NOT NULL
            );
            """
        )
        raw_conn.execute(
            "INSERT INTO sessions (session_id, title, status, rev, created_at, updated_at) VALUES ('s-legacy01', 'Legacy Task', 'implementing', 3, 1700000000.0, 1700000100.0);"
        )
        raw_conn.commit()
    finally:
        raw_conn.close()

    # Opening via new security profile API idempotently migrates all 9 columns
    prof = get_session_security_profile(st_root, "s-legacy01", workspace_root=ws_dir)
    assert prof is not None
    assert prof["session_id"] == "s-legacy01"
    assert prof["issued_by"] == "auto"
    assert prof["custom_label"] == ""
    assert prof["default_cwd"] == ""
    assert prof["locked_roots"] == []
    assert prof["lock_mode"] == "unlocked"
    assert prof["max_tier"] == "inherit"
    assert prof["allow_native_shell"] is True
    assert prof["last_tool"] == ""
    assert prof["last_target_path"] == ""

    # Verify `_InMemoryMindboardFallback` parity
    mem = _InMemoryMindboardFallback()
    minted = mem.mint_and_register_session(
        custom_label="Mem Win",
        locked_roots=[ws_dir],
        lock_mode="write_fence",
        new_session_permission="readonly",
    )
    msid = minted["session_id"]
    assert re.fullmatch(r"sid-[0-9a-f]{6}", msid)
    assert minted["max_tier"] == "readonly"
    assert minted["lock_mode"] == "write_fence"
    mem.record_session_tool_activity(msid, tool_name="read_file", target_path=str(ws_dir / "x.py"))
    mprof = mem.get_session_security_profile(msid)
    assert mprof is not None
    assert mprof["last_tool"] == "read_file"
    assert mprof["default_cwd"] == str(canonical_realpath(ws_dir))
    mem_ov = mem.get_mindboard_overview()
    assert any(s["session_id"] == msid for s in mem_ov["sessions"])


def test_mint_crud_readonly_anti_bypass_intersection_and_non_think_overview(
    dual_subproject_env: Tuple[Path, Path, Path, Path, Path, WorkspaceGuard],
) -> None:
    state_root, ws_root, sub_a, sub_b, outside_dir, guard = dual_subproject_env

    # 1. Server-minted session under `new_session_permission='readonly'` starts locked read-only
    s_ro = mint_and_register_session(
        state_root,
        custom_label="Window Gemini 1",
        new_session_permission="readonly",
        guard=guard,
    )
    sid_ro = s_ro["session_id"]
    assert re.fullmatch(r"sid-[0-9a-f]{6}", sid_ro)
    assert s_ro["issued_by"] == "server_minted"
    assert s_ro["max_tier"] == "readonly"
    assert s_ro["allow_native_shell"] is True

    # Lookup WITHOUT passing `guard` still discovers the session minted in per_workspace DB
    prof_ro = get_session_security_profile(state_root, sid_ro)
    assert prof_ro is not None
    assert prof_ro["max_tier"] == "readonly"
    assert prof_ro["custom_label"] == "Window Gemini 1"

    # Explicit `max_tier='inherit'` overrides `new_session_permission='readonly'` when requested
    s_override = mint_and_register_session(
        state_root,
        max_tier="inherit",
        new_session_permission="readonly",
        guard=guard,
    )
    assert s_override["max_tier"] == "inherit"

    # 2. Human Studio unlock & lock to `sub_a` (`write_fence`, `allow_native_shell=False`)
    updated = update_session_lock_policy(
        state_root,
        sid_ro,
        custom_label="Frontend Agent",
        default_cwd=str(sub_a),
        locked_roots=[sub_a],
        lock_mode="write_fence",
        max_tier="inherit",
        allow_native_shell=False,
        guard=guard,
    )
    assert updated["custom_label"] == "Frontend Agent"
    assert updated["default_cwd"] == str(canonical_realpath(sub_a))
    assert updated["locked_roots"] == [str(canonical_realpath(sub_a))]
    assert updated["lock_mode"] == "write_fence"
    assert updated["max_tier"] == "inherit"
    assert updated["allow_native_shell"] is False

    # First `run_think(..., expected_rev=0)` on a pre-minted session preserves all lock attributes
    think_res = run_think(
        session_id=sid_ro,
        scope="proj_alpha frontend",
        thought="checking layout",
        expected_rev=0,
        return_full_state=True,
        state_root=state_root,
        guard=guard,
    )
    assert think_res["ok"] is True
    assert think_res["rev"] == 1
    assert think_res["state"]["lock_mode"] == "write_fence"
    assert think_res["state"]["locked_roots"] == [str(canonical_realpath(sub_a))]
    assert think_res["state"]["allow_native_shell"] is False

    # 3. Strict Workspace Intersection Invariant: out-of-workspace escalation MUST fail
    with pytest.raises(SessionPolicyError) as exc_info:
        update_session_lock_policy(
            state_root,
            sid_ro,
            locked_roots=[outside_dir],
            lock_mode="write_fence",
            guard=guard,
        )
    assert isinstance(exc_info.value, PermissionError)
    assert isinstance(exc_info.value, ValueError)

    with pytest.raises(SessionPolicyError):
        update_session_lock_policy(
            state_root,
            sid_ro,
            default_cwd=str(outside_dir),
            guard=guard,
        )

    # Protecting MCP internal secrets/state from being set as locked_roots
    with pytest.raises(SessionPolicyError):
        update_session_lock_policy(
            state_root,
            sid_ro,
            locked_roots=[state_root / "secrets"],
            guard=guard,
        )

    # 4. Human preset creation on non-existent ID + non-`think` regular tool session in overview
    preset = update_session_lock_policy(
        state_root,
        "sid-preset99",
        custom_label="Preset Backend",
        locked_roots=[sub_b],
        lock_mode="full_jail",
        guard=guard,
    )
    assert preset["issued_by"] == "human_preset"
    assert preset["lock_mode"] == "full_jail"

    record_session_tool_activity(
        state_root,
        "c_file_only_win",
        tool_name="read_file",
        target_path=str(sub_b / "beta.txt"),
        auto_anchor_cwd=True,
        guard=guard,
    )
    # Second touch in another folder updates `last_tool`/`last_target_path` without overwriting anchored `default_cwd`
    record_session_tool_activity(
        state_root,
        "c_file_only_win",
        tool_name="search_code",
        target_path=str(sub_a / "alpha.txt"),
        auto_anchor_cwd=True,
        guard=guard,
    )
    prof_fo = get_session_security_profile(state_root, "c_file_only_win", guard=guard)
    assert prof_fo is not None
    assert prof_fo["default_cwd"] == str(canonical_realpath(sub_b))
    assert prof_fo["last_tool"] == "search_code"
    assert "alpha.txt" in prof_fo["last_target_path"]

    overview = get_mindboard_overview(state_root, guard=guard)
    by_sid: Dict[str, dict] = {s["session_id"]: s for s in overview["sessions"]}
    assert "c_file_only_win" in by_sid
    assert "sid-preset99" in by_sid
    assert sid_ro in by_sid
    for req_key in (
        "issued_by",
        "custom_label",
        "default_cwd",
        "locked_roots",
        "lock_mode",
        "max_tier",
        "allow_native_shell",
        "last_tool",
        "last_target_path",
    ):
        assert req_key in by_sid["c_file_only_win"]

    snap = export_mindboard_snapshot(Path(overview["db_path"]))
    assert any(s["session_id"] == "c_file_only_win" for s in snap["sessions"])


def test_guard_confinement_modes_git_hooks_and_symlink_escape(
    dual_subproject_env: Tuple[Path, Path, Path, Path, Path, WorkspaceGuard],
) -> None:
    state_root, ws_root, sub_a, sub_b, outside_dir, guard = dual_subproject_env

    # Outside any session scope -> standard global L3 WorkspaceGuard rules
    assert get_active_session_confinement() is None
    assert guard.check_path_access(sub_a / "alpha.txt", mode="write") is None
    assert guard.check_path_access(sub_b / "beta.txt", mode="write") is None
    assert guard.check_path_access(outside_dir / "ext.txt", mode="read") is not None

    # 1. `max_tier == 'readonly'`
    ro_profile = {
        "session_id": "sid-ro0001",
        "max_tier": "readonly",
        "lock_mode": "unlocked",
        "locked_roots": [],
        "allow_native_shell": True,
    }
    with session_confinement_scope(ro_profile):
        assert guard.check_path_access(sub_a / "alpha.txt", mode="read") is None
        err_w1 = guard.check_path_access(sub_a / "alpha.txt", mode="write")
        err_w2 = guard.check_path_access(sub_a / "alpha.txt", write=True)
        assert err_w1 is not None and ERR_SESSION_READONLY_LOCKED in err_w1
        assert err_w2 is not None and ERR_SESSION_READONLY_LOCKED in err_w2
        err_cmd = guard.check_command_pipelock("echo hi > a.txt", cwd=str(sub_a), is_python_code=False)
        assert err_cmd is not None and ERR_SESSION_READONLY_LOCKED in err_cmd
        assert guard.check_command_pipelock("print(1)", cwd=str(sub_a), is_python_code=True, tool_name="batch_probe") is None

    # 2. `lock_mode == 'write_fence'` locked to `sub_a`
    wf_profile = {
        "session_id": "sid-wf0001",
        "default_cwd": str(sub_a),
        "locked_roots": [str(sub_a)],
        "lock_mode": "write_fence",
        "max_tier": "inherit",
        "allow_native_shell": True,
    }
    with session_confinement_scope(wf_profile):
        # Reads allowed across global workspace (`sub_a` and sibling `sub_b`), but NOT outside global workspace
        assert guard.check_path_access(sub_a / "alpha.txt", mode="read") is None
        assert guard.check_path_access(sub_b / "beta.txt", mode="read") is None
        assert guard.check_path_access(outside_dir / "ext.txt", mode="read") is not None

        # Writes allowed ONLY inside `sub_a`
        assert guard.check_path_access("new_inner.py", mode="write") is None
        err_out_w = guard.check_path_access(sub_b / "beta.txt", write=True)
        assert err_out_w is not None and ERR_SESSION_DIRECTORY_LOCKED in err_out_w
        err_rel_trav = guard.check_path_access("../outside_ws_root.txt", write=True)
        assert err_rel_trav is not None and ERR_SESSION_DIRECTORY_LOCKED in err_rel_trav

        # `.git/hooks` & `.git/config` inside locked root are blocked (both by global persistence guard
        # and by session lock even when `block_destructive_commands=False`), while `.git/worktrees` is allowed!
        err_hook = guard.check_path_access(sub_a / ".git" / "hooks" / "pre-commit", write=True)
        err_gcfg = guard.check_path_access(sub_a / ".git" / "config", write=True)
        assert err_hook is not None and ("GUARD PERSISTENCE ISOLATION" in err_hook or ERR_SESSION_DIRECTORY_LOCKED in err_hook)
        assert err_gcfg is not None and ("GUARD PERSISTENCE ISOLATION" in err_gcfg or ERR_SESSION_DIRECTORY_LOCKED in err_gcfg)
        assert guard.check_path_access(sub_a / ".git" / "worktrees" / "wt1" / "HEAD", write=True) is None

        permissive_guard = WorkspaceGuard(
            tier="L3",
            workspace_roots=[ws_root],
            restrict_to_workspace=True,
            state_root=state_root,
            block_destructive_commands=False,
        )
        err_perm_hook = permissive_guard.check_path_access(sub_a / ".git" / "hooks" / "pre-commit", write=True)
        err_perm_gcfg = permissive_guard.check_path_access(sub_a / ".git" / "config", write=True)
        assert err_perm_hook is not None and ERR_SESSION_DIRECTORY_LOCKED in err_perm_hook
        assert err_perm_gcfg is not None and ERR_SESSION_DIRECTORY_LOCKED in err_perm_gcfg
        assert permissive_guard.check_path_access(sub_a / ".git" / "worktrees" / "wt1" / "HEAD", write=True) is None

        # Shell redirection & Python AST write outside `sub_a` blocked with `ERR_SESSION_DIRECTORY_LOCKED`
        sh_err = guard.check_command_pipelock("echo pwned > ../outside.txt", cwd=str(sub_a), is_python_code=False)
        assert sh_err is not None and ERR_SESSION_DIRECTORY_LOCKED in sh_err
        py_ast_err = guard.check_command_pipelock("open('../outside.txt', 'w').write('x')", cwd=str(sub_a), is_python_code=True)
        assert py_ast_err is not None and ERR_SESSION_DIRECTORY_LOCKED in py_ast_err

        # NTFS Junction escape inside `sub_a` pointing to `sub_b` MUST be caught via `canonical_realpath`
        if sys.platform == "win32":
            junc_path = sub_a / "junction_to_beta"
            if not junc_path.exists():
                cp = subprocess.run(
                    ["cmd.exe", "/c", "mklink", "/J", str(junc_path), str(sub_b)],
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    creationflags=CREATE_NO_WINDOW,
                )
                assert cp.returncode == 0
            err_junc_w = guard.check_path_access(junc_path / "escaped.txt", write=True)
            assert err_junc_w is not None and ERR_SESSION_DIRECTORY_LOCKED in err_junc_w
            # In `write_fence`, reading through junction to `sub_b` (inside global workspace) is allowed
            assert guard.check_path_access(junc_path / "beta.txt", mode="read") is None

    # 3. `lock_mode == 'full_jail'` locked to `sub_a`
    fj_profile = {
        "session_id": "sid-fj0001",
        "default_cwd": str(sub_a),
        "locked_roots": [str(sub_a)],
        "lock_mode": "full_jail",
        "max_tier": "inherit",
        "allow_native_shell": False,
    }
    with session_confinement_scope(fj_profile):
        assert guard.check_path_access(sub_a / "alpha.txt", mode="read") is None
        assert guard.check_path_access(sub_a / "alpha.txt", write=True) is None

        # Both reads AND writes outside `sub_a` (even in sibling `sub_b` or via junction!) are strictly blocked
        err_fj_r = guard.check_path_access(sub_b / "beta.txt", mode="read")
        err_fj_w = guard.check_path_access(sub_b / "beta.txt", write=True)
        assert err_fj_r is not None and ERR_SESSION_DIRECTORY_LOCKED in err_fj_r
        assert err_fj_w is not None and ERR_SESSION_DIRECTORY_LOCKED in err_fj_w
        if sys.platform == "win32" and (sub_a / "junction_to_beta").exists():
            err_junc_r = guard.check_path_access(sub_a / "junction_to_beta" / "beta.txt", mode="read")
            assert err_junc_r is not None and ERR_SESSION_DIRECTORY_LOCKED in err_junc_r

        # `allow_native_shell=False` blocks shell while allowing audited Python AST inside `sub_a`
        err_sh_dis = guard.check_command_pipelock("git status", cwd=str(sub_a), is_python_code=False)
        assert err_sh_dis is not None and ERR_SESSION_SHELL_DISABLED in err_sh_dis
        assert guard.check_command_pipelock("open('alpha.txt', 'r').read()", cwd=str(sub_a), is_python_code=True) is None
        err_py_r = guard.check_command_pipelock("open('../proj_beta/beta.txt', 'r').read()", cwd=str(sub_a), is_python_code=True)
        assert err_py_r is not None and ERR_SESSION_DIRECTORY_LOCKED in err_py_r


def test_proc_cwd_resolution_runtime_audit_hook_and_concurrent_session_isolation(
    dual_subproject_env: Tuple[Path, Path, Path, Path, Path, WorkspaceGuard],
) -> None:
    state_root, ws_root, sub_a, sub_b, _outside_dir, guard = dual_subproject_env
    pm = ProcessManager(guard=guard, state_root=state_root, enable_sandbox_hook=False)

    # Without session confinement, `enable_sandbox_hook=False` does not inject audit hook
    base_env = build_subprocess_env(cwd=ws_root, guard=guard, enable_sandbox_hook=False)
    assert base_env.get("COSMOS_L3_SANDBOX_ACTIVE") != "1"

    wf_a_profile = {
        "session_id": "sid-conc-a",
        "default_cwd": str(sub_a),
        "locked_roots": [str(sub_a)],
        "lock_mode": "write_fence",
        "max_tier": "inherit",
        "allow_native_shell": False,
    }
    fj_b_profile = {
        "session_id": "sid-conc-b",
        "default_cwd": str(sub_b),
        "locked_roots": [str(sub_b)],
        "lock_mode": "full_jail",
        "max_tier": "inherit",
        "allow_native_shell": True,
    }

    # Verify `resolve_effective_cwd` default anchor & `full_jail` out-of-bounds `PermissionError`
    with session_confinement_scope(fj_b_profile):
        assert pm.resolve_effective_cwd("") == str(canonical_realpath(sub_b))
        assert pm.resolve_effective_cwd(".") == str(canonical_realpath(sub_b))
        with pytest.raises(PermissionError) as cwd_exc:
            pm.resolve_effective_cwd(str(sub_a))
        assert ERR_SESSION_DIRECTORY_LOCKED in str(cwd_exc.value)

        # `run_batch_probe` under `full_jail` blocks reading sibling `sub_a` inside child audit hook
        probe_escape = pm.run_batch_probe(
            sub_b,
            "p = chr(46)*2 + '/proj_alpha/alpha.txt'\nRESULT['leak'] = open(p, 'r', encoding='utf-8').read()",
        )
        assert probe_escape["ok"] is False

        probe_ok = pm.run_batch_probe(
            sub_b,
            "RESULT['ok_read'] = open('beta.txt', 'r', encoding='utf-8').read()",
        )
        assert probe_ok["ok"] is True
        assert probe_ok["result"]["ok_read"] == "beta-secret"

    async def _exercise_sessions() -> None:
        # 1. `allow_native_shell=False` blocks `execute` & `manage_bg_command(action='start')`
        with session_confinement_scope(wf_a_profile):
            sh_res = await pm.execute("echo blocked")
            assert sh_res["ok"] is False
            assert sh_res.get("error_code") == ERR_SESSION_SHELL_DISABLED

            bg_res = pm.manage_bg_command(action="start", command="echo blocked")
            assert bg_res["ok"] is False
            assert bg_res.get("error_code") == ERR_SESSION_SHELL_DISABLED

            # Static AST write escape (`open('../outside.txt', 'w')`) blocked pre-spawn
            static_esc = await pm.execute_python_stdin("open('../outside_static.txt', 'w').write('bad')\n")
            assert static_esc["ok"] is False
            assert ERR_SESSION_DIRECTORY_LOCKED in static_esc["error"]
            assert not (ws_root / "outside_static.txt").exists()

            # Dynamic obfuscated write escape (bypasses static AST, caught at runtime by child `sys.addaudithook`!)
            dyn_write_esc = await pm.execute_python_stdin(
                "import os\n"
                "rel = (chr(46) * 2) + os.sep + 'outside_runtime.txt'\n"
                "with open(rel, 'w', encoding='utf-8') as fh:\n"
                "    fh.write('escaped')\n"
            )
            assert dyn_write_esc["ok"] is False
            assert dyn_write_esc.get("error_code") == ERR_SESSION_DIRECTORY_LOCKED
            assert ERR_SESSION_DIRECTORY_LOCKED in dyn_write_esc["error"]
            assert not (ws_root / "outside_runtime.txt").exists()

            # Under `write_fence`, dynamic read of sibling `sub_b` + dynamic write inside `sub_a` BOTH succeed!
            wf_legit = await pm.execute_python_stdin(
                "import os, pathlib\n"
                "peer = pathlib.Path(chr(46)*2) / 'proj_beta' / 'beta.txt'\n"
                "txt = peer.read_text(encoding='utf-8')\n"
                "pathlib.Path('inner_created.txt').write_text(txt + ':ok', encoding='utf-8')\n"
                "print('CWD=' + os.getcwd())\n"
            )
            assert wf_legit["ok"] is True, wf_legit
            assert str(canonical_realpath(sub_a)) in wf_legit["stdout"]
            assert (sub_a / "inner_created.txt").read_text(encoding="utf-8") == "beta-secret:ok"

        # 2. Under `full_jail`, dynamic obfuscated READ of sibling `sub_a` is blocked by child `sys.addaudithook`!
        with session_confinement_scope(fj_b_profile):
            dyn_read_esc = await pm.execute_python_stdin(
                "import os\n"
                "rel = (chr(46) * 2) + os.sep + 'proj_alpha' + os.sep + 'alpha.txt'\n"
                "print(open(rel, 'r', encoding='utf-8').read())\n"
            )
            assert dyn_read_esc["ok"] is False
            assert dyn_read_esc.get("error_code") == ERR_SESSION_DIRECTORY_LOCKED
            assert "alpha-data" not in dyn_read_esc.get("stdout", "")

        # 3. Concurrent dual-session execution via `asyncio.gather` on the shared `ProcessManager`
        async def _worker_a() -> Dict[str, object]:
            with session_confinement_scope(wf_a_profile):
                r = await pm.execute_python_stdin(
                    "import os, pathlib\n"
                    "pathlib.Path('concurrent_a.txt').write_text('from_a', encoding='utf-8')\n"
                    "print(os.getcwd())\n"
                )
                return r

        async def _worker_b() -> Dict[str, object]:
            with session_confinement_scope(fj_b_profile):
                r = await pm.execute_python_stdin(
                    "import os, pathlib\n"
                    "pathlib.Path('concurrent_b.txt').write_text('from_b', encoding='utf-8')\n"
                    "print(os.getcwd())\n"
                )
                return r

        res_a, res_b = await asyncio.gather(_worker_a(), _worker_b())
        assert res_a["ok"] is True, res_a
        assert res_b["ok"] is True, res_b
        assert str(canonical_realpath(sub_a)) in str(res_a["stdout"])
        assert str(canonical_realpath(sub_b)) in str(res_b["stdout"])
        assert (sub_a / "concurrent_a.txt").read_text(encoding="utf-8") == "from_a"
        assert (sub_b / "concurrent_b.txt").read_text(encoding="utf-8") == "from_b"

    asyncio.run(_exercise_sessions())

    # Global `guard` remains completely unmutated after session confinement scopes exit
    assert list(guard.workspace_roots) == [canonical_realpath(ws_root)]
    assert get_active_session_confinement() is None
