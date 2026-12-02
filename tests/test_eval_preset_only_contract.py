from __future__ import annotations

import asyncio
import json
from pathlib import Path
import time
import pytest
from starlette.testclient import TestClient

from cosmos_mcp.core import mindboard as mb_mod
from cosmos_mcp.core.config import LiveRuntimePolicy, MINDBOARD_NEW_SESSION_PERMISSIONS, normalize_mindboard_policy
from cosmos_mcp.core.guard import WorkspaceGuard
from cosmos_mcp.launcher.app import create_standalone_app
from cosmos_mcp.protocol.ergonomics import (
    PRESET_ONLY_CALLER_DESCRIPTION,
    apply_dynamic_session_id_schema,
    normalize_mindboard_policy_dict,
)


def _setup_eval_app(tmp_path: Path, *, isolation: str = "global"):
    state_root = tmp_path / "eval_mcp_state"
    ws_web = tmp_path / "arena" / "02_submissions" / "run_demo" / "web"
    q01 = ws_web / "q01"
    q02 = ws_web / "q02"
    q01.mkdir(parents=True, exist_ok=True)
    q02.mkdir(parents=True, exist_ok=True)
    (q01 / "TASK.md").write_text("# Task Q01\n", encoding="utf-8")
    (q01 / "solver.py").write_text("print('q01')\n", encoding="utf-8")
    (q02 / "TASK.md").write_text("# Task Q02\n", encoding="utf-8")
    (q02 / "cracker_secret.py").write_text("SECRET = 42\n", encoding="utf-8")
    (ws_web / "parent_canary.py").write_text("CANARY = 1\n", encoding="utf-8")

    (state_root / "config").mkdir(parents=True, exist_ok=True)
    service_doc = {
        "port": 18096,
        "tool_prefix": "pc",
        "permission_tier": "tier3_workspace_dev",
        "workspace_roots": [str(ws_web)],
        "readonly_workspace_roots": [],
        "toolset_profile": "standard",
        "prompt_profile": "lean",
        "disabled_tools": ["web_research", "blackboard", "workspace_memory"],
        "enabled_packs": [],
        "enable_sandbox_hook": True,
        "project_rules_mode": "off",
        "scan_host_global_skills": False,
        "approval_popups": False,
        "tray_enabled": False,
        "keep_awake": False,
        "mindboard_policy": {
            "mode": "solo",
            "isolation": isolation,
            "session_id_policy": "strict",
            "new_session_permission": "deny",
            "piggyback_mode": "off",
            "instructions_mode": "off",
            "readonly_allow_post": False,
            "scope_guard": "lock_initial",
        },
    }
    (state_root / "config" / "service.json").write_text(
        json.dumps(service_doc, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    app = create_standalone_app(
        state_dir=str(state_root),
        host="127.0.0.1",
        port=18096,
        prefix="pc",
        tool_prefix="pc",
        tunnel_mode="local",
    )
    return app, state_root, ws_web, q01, q02


def test_preset_only_config_aliases_and_dynamic_schema() -> None:
    assert "deny" in MINDBOARD_NEW_SESSION_PERMISSIONS
    assert "deny" in mb_mod.MINDBOARD_NEW_SESSION_PERMISSIONS

    pol_explicit = normalize_mindboard_policy(
        {"session_id_policy": "strict", "new_session_permission": "deny"},
        strict=True,
    )
    assert pol_explicit["session_id_policy"] == "strict"
    assert pol_explicit["new_session_permission"] == "deny"

    pol_bool_alias = normalize_mindboard_policy({"preset_only": True}, strict=True)
    assert pol_bool_alias["session_id_policy"] == "strict"
    assert pol_bool_alias["new_session_permission"] == "deny"

    pol_sid_alias = normalize_mindboard_policy({"session_id_policy": "preset_only"}, strict=True)
    assert pol_sid_alias["session_id_policy"] == "strict"
    assert pol_sid_alias["new_session_permission"] == "deny"

    erg_alias = normalize_mindboard_policy_dict({"preset_only": True})
    assert erg_alias["session_id_policy"] == "strict"
    assert erg_alias["new_session_permission"] == "deny"

    schema = apply_dynamic_session_id_schema(
        {"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]},
        mb_active=True,
        mb_pol=pol_explicit,
        base_name="read_file",
    )
    assert schema["required"][0] == "caller"
    desc = schema["properties"]["caller"]["description"]
    assert desc == PRESET_ONLY_CALLER_DESCRIPTION
    assert "pass 'new'" not in desc


def test_storage_refuses_server_minted_when_new_session_permission_is_deny(tmp_path: Path) -> None:
    st_root = tmp_path / "st"
    ws = tmp_path / "ws"
    ws.mkdir(parents=True)
    guard = WorkspaceGuard(workspace_roots=[ws], restrict_to_workspace=True, tier="L3", state_root=st_root)

    with pytest.raises(mb_mod.SessionPolicyError, match="PRESET SESSION REQUIRED"):
        mb_mod.mint_and_register_session(
            st_root,
            issued_by="server_minted",
            new_session_permission="deny",
            guard=guard,
        )

    # Human/harness preset minting remains allowed
    preset = mb_mod.mint_and_register_session(
        st_root,
        session_id="eval_run1_q01_deadbeef",
        issued_by="human_preset",
        new_session_permission="deny",
        lock_mode="full_jail",
        locked_roots=[ws],
        default_cwd=str(ws),
        guard=guard,
    )
    assert preset["session_id"] == "eval_run1_q01_deadbeef"
    assert preset["lock_mode"] == "full_jail"


def test_dispatcher_deny_refuses_minting_and_enforces_full_jail_plus_ms_readonly_freeze(tmp_path: Path) -> None:
    app, state_root, ws_web, q01, q02 = _setup_eval_app(tmp_path, isolation="global")
    guard = WorkspaceGuard(
        workspace_roots=[ws_web],
        restrict_to_workspace=True,
        tier="L3",
        state_root=state_root,
        enable_sandbox_hook=True,
    )

    tok_q01 = "eval_b1_q01_a1b2c3d4"
    tok_q02 = "eval_b1_q02_e5f6a7b8"
    mb_mod.update_session_lock_policy(
        state_root,
        tok_q01,
        custom_label="q01",
        default_cwd=str(q01),
        locked_roots=[str(q01)],
        lock_mode="full_jail",
        max_tier="inherit",
        allow_native_shell=True,
        guard=guard,
        workspace_root=ws_web,
        isolation="global",
    )
    mb_mod.update_session_lock_policy(
        state_root,
        tok_q02,
        custom_label="q02",
        default_cwd=str(q02),
        locked_roots=[str(q02)],
        lock_mode="full_jail",
        max_tier="inherit",
        allow_native_shell=True,
        guard=guard,
        workspace_root=ws_web,
        isolation="global",
    )

    dispatcher = app.state.dispatcher

    def _call(tool_name: str, args: dict):
        return asyncio.run(dispatcher.call_tool_raw(tool_name, args))

    # 1) Missing caller, caller='new', dirty caller='default', and typo caller='eval_wrong' MUST NOT mint any sid-* rows
    for bad_args in (
        {"path": "TASK.md"},
        {"path": "TASK.md", "caller": "new"},
        {"path": "TASK.md", "caller": "default"},
        {"path": "TASK.md", "caller": "eval_b1_q01_wronghex"},
    ):
        res, is_err = _call("pc_read_file", bad_args)
        assert is_err is True
        assert res["ok"] is False
        assert res["error_code"] == "ERR_SESSION_ID_REQUIRED"
        assert res["preset_only"] is True
        assert res["assigned_session_id"] is None
        assert "suggested_session_id" not in res
        assert "never mints temporary `sid-*` tokens" in res["error"]

    ov = mb_mod.get_mindboard_overview(state_root, guard=guard, workspace_root=ws_web, isolation="global")
    all_sids = {s["session_id"] for s in ov["sessions"]}
    assert all_sids == {tok_q01, tok_q02}, f"Unexpected minted sessions found: {all_sids}"

    # 2) Valid preminted token executes inside its own q01 full_jail (supporting both 'TASK.md' and duplicated 'q01/TASK.md')
    r_ok, err_ok = _call("pc_read_file", {"path": "TASK.md", "caller": tok_q01})
    assert err_ok is False and r_ok["ok"] is True
    assert "Task Q01" in r_ok["content"]

    r_dup, err_dup = _call("pc_read_file", {"path": "q01/TASK.md", "caller": tok_q01})
    assert err_dup is False and r_dup["ok"] is True
    assert "Task Q01" in r_dup["content"]

    # 3) Sibling q02 access and cross-subdir / parent did_you_mean filename leakage are strictly blocked
    r_cross, err_cross = _call("pc_read_file", {"path": "../q02/TASK.md", "caller": tok_q01})
    assert err_cross is True and r_cross["ok"] is False
    assert r_cross.get("blocked_by_guardrail") is True

    r_miss_sib, _ = _call("pc_read_file", {"path": "cracker_secret.py", "caller": tok_q01})
    assert r_miss_sib["ok"] is False
    assert r_miss_sib.get("suggested_paths") == []
    assert "cracker_secret" not in json.dumps(r_miss_sib.get("suggested_paths") or [])

    r_miss_parent, _ = _call("pc_read_file", {"path": "parent_canary.py", "caller": tok_q01})
    assert r_miss_parent["ok"] is False
    assert r_miss_parent.get("suggested_paths") == []

    # Same-jail typo formats cleanly relative to q01 ('solver.py', not 'q01/solver.py')
    r_typo, _ = _call("pc_read_file", {"path": "solvr.py", "caller": tok_q01})
    assert r_typo["ok"] is False
    assert r_typo.get("suggested_paths") == ["solver.py"]

    # 4) Write succeeds before freeze, then <15ms max_tier='readonly' freeze immediately blocks write/exec
    w_before, w_err_before = _call(
        "pc_write_file",
        {"path": "ans.txt", "content": "ok\n", "caller": tok_q01},
    )
    assert w_err_before is False and w_before["ok"] is True

    t0 = time.perf_counter()
    frozen = mb_mod.update_session_lock_policy(
        state_root,
        tok_q01,
        max_tier="readonly",
        guard=guard,
        workspace_root=ws_web,
        isolation="global",
    )
    freeze_ms = (time.perf_counter() - t0) * 1000.0
    assert frozen["max_tier"] == "readonly"
    assert freeze_ms < 50.0

    w_after, w_err_after = _call(
        "pc_write_file",
        {"path": "ans.txt", "content": "tamper\n", "overwrite_unread": True, "caller": tok_q01},
    )
    assert w_err_after is True and w_after["ok"] is False
    assert w_after["error_code"] == "ERR_SESSION_READONLY_LOCKED"

    # q02 remains writable while q01 is frozen
    w_q02, w_err_q02 = _call(
        "pc_write_file",
        {"path": "ans2.txt", "content": "q02_ok\n", "caller": tok_q02},
    )
    assert w_err_q02 is False and w_q02["ok"] is True


def test_studio_http_batch_premint_and_fast_readonly_freeze(tmp_path: Path) -> None:
    app, state_root, ws_web, q01, q02 = _setup_eval_app(tmp_path, isolation="global")
    auth_doc = json.loads((state_root / "secrets" / "auth.json").read_text(encoding="utf-8"))
    tok = auth_doc["local_api_token"]
    headers = {
        "Authorization": f"Bearer {tok}",
        "Origin": "http://127.0.0.1:18096",
    }

    with TestClient(app, base_url="http://127.0.0.1:18096", client=("127.0.0.1", 50000)) as client:
        r_batch = client.post(
            "/api/studio/mindboard/session_lock",
            headers=headers,
            json={
                "action": "batch_update",
                "batch": [
                    {
                        "session_id": "eval_http_q01_11223344",
                        "custom_label": "q01",
                        "default_cwd": str(q01),
                        "locked_roots": [str(q01)],
                        "lock_mode": "full_jail",
                        "max_tier": "inherit",
                        "allow_native_shell": True,
                    },
                    {
                        "session_id": "eval_http_q02_55667788",
                        "custom_label": "q02",
                        "default_cwd": str(q02),
                        "locked_roots": [str(q02)],
                        "lock_mode": "full_jail",
                        "max_tier": "inherit",
                        "allow_native_shell": False,
                    },
                ],
            },
        )
        assert r_batch.status_code == 200
        b_doc = r_batch.json()
        assert b_doc["ok"] is True
        assert b_doc["count"] == 2
        assert b_doc.get("overview") is None

        r_freeze = client.post(
            "/api/studio/mindboard/session_lock",
            headers=headers,
            json={
                "action": "update",
                "session_id": "eval_http_q01_11223344",
                "max_tier": "readonly",
                "include_overview": False,
            },
        )
        assert r_freeze.status_code == 200
        f_doc = r_freeze.json()
        assert f_doc["ok"] is True
        assert f_doc["session"]["max_tier"] == "readonly"
        assert f_doc.get("overview") is None
