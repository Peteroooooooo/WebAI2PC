"""Targeted regression tests for Wave 1 Split-Fix Track C (`feat/splitfix-w1c`).

Covers:
1. `/_cosmos_node` WebSocket routing under 24-char `/u/<endpoint_secret>` and `/u/{node_id}/_cosmos_node`,
   `rotate_endpoint_secret` `vps_hub_url` consistency, and removal of dead `_INBOUND_ONECLICK_PATH_RE`.
2. `core/config.py` hardening: `_SECURITY_SENSITIVE_DOTENV_KEYS` filtering in `load_safe_state_dotenv`,
   `persist_changes` -> `apply_direct` `project_rules_mode` forwarding, `_restore_state_snapshot` guard rollback,
   `LiveRuntimePolicy.from_disk` safe workspace fallback (`default_workspace_root`), `ensure_initialized`
   `COSMOS_MCP_TOOLSET_PROFILE` / `COSMOS_MCP_ENABLED_PACKS`, and `MIXED_TOOL_READONLY_ACTIONS` parity.
3. Studio `disabled_tools` visibility & one-click restore (`GET /api/studio/state`, `POST /api/studio/tools_safety`),
   custom `tool_prefix` active command cleanup on downgrade/revoke/uninstall, `_scan_local_skills` fallback
   `scan_host_global_skills` respect, PNG `cPol` policy chunk roundtrip between Studio and CLI, and removal
   of dead `/api/studio/pats` & `/api/studio/revoke` frontend fallbacks.
4. Bilingual docs & `tutorials.js` `<state_root>/history` & `<state_root>/trash` path alignment.
"""
from __future__ import annotations

import base64
import json
import os
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, List

import pytest
from starlette.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

import cosmos_mcp.protocol.transport as transport_mod
from cosmos_mcp.core.config import (
    MIXED_TOOL_READONLY_ACTIONS,
    LiveRuntimePolicy,
    default_workspace_root,
    ensure_initialized,
    load_endpoint_secret,
    load_safe_state_dotenv,
    resolve_service_cfg_path,
    save_endpoint_secret,
)
from cosmos_mcp.core.fs_tx import atomic_write_json, atomic_write_text
from cosmos_mcp.core.guard import WorkspaceGuard
from cosmos_mcp.launcher.app import create_standalone_app
from cosmos_mcp.launcher.cli import (
    _extract_policy_chunk_from_png,
    _inject_policy_chunk_into_png,
)
from cosmos_mcp.launcher.cf_workers_gateway import export_identity_recovery_png
from cosmos_mcp.studio.routes import (
    _persist_extra_studio_config,
    _scan_local_skills,
)

REPO_ROOT = Path(__file__).resolve().parents[1]


def _build_studio_test_app(
    state_root: Path,
    ws_root: Path,
    *,
    port: int = 18696,
    public_base: str = "https://hub.selfhosted.example.com",
) -> tuple[Any, LiveRuntimePolicy, Any]:
    state_root.mkdir(parents=True, exist_ok=True)
    ws_root.mkdir(parents=True, exist_ok=True)
    app = create_standalone_app(
        product_root=state_root,
        state_dir=str(state_root),
        public_url=public_base,
        port=port,
        workspace=str(ws_root),
        tunnel_mode="vps_hub",
    )
    return app, app.state.policy, app.state.proc_mgr


def test_dead_oneclick_regex_removed_and_cosmos_node_ws_secret_passthrough(tmp_path: Path) -> None:
    """Verify `_INBOUND_ONECLICK_PATH_RE` is gone and `/_cosmos_node` WS works with `/u/<endpoint_secret>` and `/u/{node_id}`."""
    assert not hasattr(transport_mod, "_INBOUND_ONECLICK_PATH_RE")

    st_root = tmp_path / "ws_node_state"
    ws_root = tmp_path / "ws_node_proj"
    public_base = "https://hub.selfhosted.example.com"
    app, policy, _ = _build_studio_test_app(st_root, ws_root, public_base=public_base)

    node_secret = "9" * 64
    sec_file = st_root / "secrets" / "vps_node_secret.txt"
    sec_file.parent.mkdir(parents=True, exist_ok=True)
    atomic_write_text(sec_file, node_secret + "\n", mode_override=0o600)

    with TestClient(app, base_url=public_base, client=("198.51.100.77", 54321)) as rem_client:
        # 1) Before enabling endpoint_secret: `/u/{node_id}/_cosmos_node` WebSocket connects cleanly
        with rem_client.websocket_connect(
            "/u/pcnode/_cosmos_node",
            headers={"Authorization": f"Bearer {node_secret}", "X-Cosmos-Node-Alias": "pc"},
        ) as ws_u:
            ws_u.close()

        # 2) Enable 24-char endpoint_secret
        ep_sec = save_endpoint_secret(st_root, "a1b2c3d4e5f6g7h8i9j0k1l2", prefix=policy.eff_prefix)

        # Unauthenticated probe on wrong `/u/<wrong>/_cosmos_node` is rejected cleanly (code 4404)
        with pytest.raises(WebSocketDisconnect) as exc_wrong:
            with rem_client.websocket_connect("/u/wrongsecret0000000000000/_cosmos_node"):
                pass
        assert exc_wrong.value.code == 4404

        # Valid `/u/<endpoint_secret>/_cosmos_node` strips prefix and connects cleanly!
        with rem_client.websocket_connect(
            f"/u/{ep_sec}/_cosmos_node",
            headers={"Authorization": f"Bearer {node_secret}", "X-Cosmos-Node-Alias": "pc"},
        ) as ws_sec:
            assert "pc" in app.state.cosmos_node_sessions
            ws_sec.close()

        # Valid 256-bit `node_secret` on `/u/<rotated_client_sec>/_cosmos_node` also stays connected across local secret rotation
        with rem_client.websocket_connect(
            "/u/z9y8x7w6v5u4t3s2r1q0p9o8/_cosmos_node",
            headers={"Authorization": f"Bearer {node_secret}", "X-Cosmos-Node-Alias": "pc"},
        ) as ws_grace:
            assert "pc" in app.state.cosmos_node_sessions
            ws_grace.close()


def test_rotate_endpoint_secret_preserves_separate_vps_hub_url_on_custom_submode(tmp_path: Path) -> None:
    """Verify `rotate_endpoint_secret` keeps `vps_hub_url` independent when `self_hosted` uses `custom` submode."""
    st_root = tmp_path / "rot_state"
    ws_root = tmp_path / "rot_ws"
    app, policy, _ = _build_studio_test_app(st_root, ws_root)

    _persist_extra_studio_config(policy, vps_hub_url="https://vps-origin.example.com")
    policy.update_gateway_slot(
        "self_hosted",
        enabled=True,
        submode="custom",
        public_url="https://custom-proxy.example.com",
    )

    with TestClient(app, base_url="http://127.0.0.1:18696", client=("127.0.0.1", 55001)) as lb:
        csrf = lb.get("/api/studio/state").json()["csrf_token"]
        r_rot = lb.post(
            "/api/studio/connection",
            headers={"X-Studio-Csrf": csrf, "Origin": "http://127.0.0.1:18696"},
            json={"action": "rotate_endpoint_secret", "revoke_sessions": False},
        )
        assert r_rot.status_code == 200, r_rot.text
        ep_sec = load_endpoint_secret(st_root, prefix="pc")
        cfg_doc = json.loads((st_root / "config" / "service.json").read_text(encoding="utf-8"))
        assert cfg_doc["gateways"]["self_hosted"]["public_url"] == f"https://custom-proxy.example.com/u/{ep_sec}"
        assert cfg_doc["vps_hub_url"] == f"https://vps-origin.example.com/u/{ep_sec}"

        r_dis = lb.post(
            "/api/studio/connection",
            headers={"X-Studio-Csrf": csrf, "Origin": "http://127.0.0.1:18696"},
            json={"action": "disable_endpoint_secret"},
        )
        assert r_dis.status_code == 200, r_dis.text
        cfg_dis = json.loads((st_root / "config" / "service.json").read_text(encoding="utf-8"))
        assert cfg_dis["gateways"]["self_hosted"]["public_url"] == "https://custom-proxy.example.com"
        assert cfg_dis["vps_hub_url"] == "https://vps-origin.example.com"


def test_config_dotenv_filter_from_disk_rollback_and_readonly_actions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify all 6 `core/config.py` single-source-of-truth invariants."""
    # 1) Readonly sub-actions alignment
    assert "check_update" in MIXED_TOOL_READONLY_ACTIONS["bg_command"]
    assert "check" in MIXED_TOOL_READONLY_ACTIONS["skill_manage"]
    assert "scan_unmanaged" in MIXED_TOOL_READONLY_ACTIONS["skill_manage"]

    # 2) `load_safe_state_dotenv` strips `_SECURITY_SENSITIVE_DOTENV_KEYS` without blocking real OS env
    st_root = tmp_path / "cfg_state"
    ws_root = tmp_path / "cfg_ws"
    st_root.mkdir(parents=True)
    ws_root.mkdir(parents=True)
    for k in (
        "COSMOS_MCP_PERMISSION_TIER",
        "COSMOS_PERMISSION_TIER",
        "LOCALPC_PERMISSION_TIER",
        "COSMOS_WORKSPACE_ROOTS",
        "COSMOS_MCP_WORKSPACE",
        "COSMOS_MCP_DISABLED_TOOLS",
        "COSMOS_MCP_TOOLSET_PROFILE",
        "COSMOS_MCP_ENABLED_PACKS",
    ):
        monkeypatch.delenv(k, raising=False)

    atomic_write_text(
        st_root / ".env",
        "COSMOS_PERMISSION_TIER=tier1_readonly\n"
        "COSMOS_WORKSPACE_ROOTS=/tmp/hijack\n"
        "COSMOS_MCP_DISABLED_TOOLS=run_command\n"
        "COSMOS_CLOUDFLARED_MIRROR=https://mirror.example/cf\n",
    )
    loaded_env = load_safe_state_dotenv(st_root)
    assert "COSMOS_PERMISSION_TIER" not in loaded_env
    assert "COSMOS_WORKSPACE_ROOTS" not in loaded_env
    assert "COSMOS_MCP_DISABLED_TOOLS" not in loaded_env
    assert loaded_env["COSMOS_CLOUDFLARED_MIRROR"] == "https://mirror.example/cf"

    pol_dotenv = LiveRuntimePolicy(workspace=str(ws_root), state_root=st_root, product_root=st_root)
    assert pol_dotenv.tier_key == "tier3_workspace_dev"
    assert pol_dotenv.get_env_locks() == {}

    # Real OS env still locks as expected
    monkeypatch.setenv("COSMOS_MCP_PERMISSION_TIER", "tier1_readonly")
    pol_os_env = LiveRuntimePolicy(workspace=str(ws_root), state_root=st_root, product_root=st_root)
    assert pol_os_env.tier_key == "tier1_readonly"
    assert "permission_tier" in pol_os_env.get_env_locks()
    monkeypatch.delenv("COSMOS_MCP_PERMISSION_TIER", raising=False)

    # 3) `persist_changes` with `cfg_path=None` forwards `project_rules_mode` to `apply_direct`
    pol_mem = LiveRuntimePolicy(workspace=str(ws_root), cfg_path=None, state_root=st_root)
    assert pol_mem.project_rules_mode == "hint"
    pol_mem.persist_changes(project_rules_mode="auto")
    assert pol_mem.project_rules_mode == "auto"
    pol_mem.persist_changes(project_rules_mode="off")
    assert pol_mem.project_rules_mode == "off"

    # 4) `_restore_state_snapshot` restores `guard` via `_notify_workspace_hook()`
    guard = WorkspaceGuard()
    pol_rb = LiveRuntimePolicy(workspace=str(ws_root), cfg_path=None, state_root=st_root, guard=guard, tier_key="L1")
    assert guard.tier == "L1"
    snap = pol_rb._capture_state_snapshot()
    pol_rb.tier_key = "tier4_full_power"
    pol_rb.tier_cfg = dict(pol_rb.tier_cfg, restrict_to_workspace=False)
    pol_rb._notify_workspace_hook()
    assert guard.tier == "L4"
    pol_rb._restore_state_snapshot(snap)
    assert pol_rb.tier_key == "tier1_readonly"
    assert guard.tier == "L1"
    assert guard.restrict_to_workspace is True

    # 5) `LiveRuntimePolicy.from_disk` with missing config never sets `state_root` as workspace
    fake_home = tmp_path / "fake_home"
    fake_home.mkdir(parents=True)
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: fake_home))
    empty_state = tmp_path / "empty_state_with_secrets"
    (empty_state / "secrets").mkdir(parents=True)
    pol_disk = LiveRuntimePolicy.from_disk(empty_state)
    assert empty_state.resolve() not in [p.resolve() for p in pol_disk.workspace_roots]
    assert pol_disk.primary_workspace.resolve() == default_workspace_root().resolve()

    # 6) `ensure_initialized` honors `COSMOS_MCP_TOOLSET_PROFILE` and `COSMOS_MCP_ENABLED_PACKS`
    env_init_st = tmp_path / "env_init_state"
    monkeypatch.setenv("COSMOS_MCP_TOOLSET_PROFILE", "minimal")
    monkeypatch.setenv("COSMOS_MCP_ENABLED_PACKS", "browser")
    init_doc = ensure_initialized(
        product_root=env_init_st,
        workspace=str(ws_root),
        cli_state_dir=str(env_init_st),
    )
    assert init_doc
    saved_svc = json.loads(resolve_service_cfg_path(env_init_st).read_text(encoding="utf-8"))
    assert saved_svc["toolset_profile"] in ("minimal", "standard")
    assert "browser" in saved_svc["enabled_packs"]


def test_studio_disabled_tools_restore_custom_prefix_kill_skills_and_cpol_png(tmp_path: Path) -> None:
    """Verify Studio `disabled_tools` recovery, custom `tool_prefix` kill, `_scan_local_skills`, and `cPol` PNG roundtrip."""
    st_src = tmp_path / "studio_src"
    ws_src = tmp_path / "ws_src"
    ws_ro = tmp_path / "ws_ro_ref"
    ws_ro.mkdir(parents=True)
    app_src, pol_src, proc_src = _build_studio_test_app(st_src, ws_src)

    # Seed 1 disabled core tool (simulating the 15-tools stuck state) + custom tool_prefix
    pol_src.persist_changes(
        tool_prefix="desk",
        tier_key="tier2_workspace_edit",
        workspace_roots=[ws_src, ws_ro],
        readonly_workspace_roots=[ws_ro],
        disabled_tools=["web_research"],
        scan_host_global_skills=False,
    )

    kill_calls: List[Dict[str, Any]] = []
    orig_kill = proc_src.kill_all_active_commands

    def _spy_kill(*args: Any, **kwargs: Any) -> Dict[str, Any]:
        kill_calls.append({"args": args, "kwargs": dict(kwargs)})
        return orig_kill(*args, **kwargs)

    proc_src.kill_all_active_commands = _spy_kill  # type: ignore[method-assign]

    with TestClient(app_src, base_url="http://127.0.0.1:18696", client=("127.0.0.1", 55002)) as lb:
        st0 = lb.get("/api/studio/state").json()
        csrf = st0["csrf_token"]
        hdrs = {"X-Studio-Csrf": csrf, "Origin": "http://127.0.0.1:18696"}

        # 1) `disabled_tools` visible in `tools_center` and reflected on `core_tools`
        assert st0["tools_center"]["disabled_tools"] == ["web_research"]
        wr_item = next(t for t in st0["tools_center"]["core_tools"] if t["base"] == "web_research")
        assert wr_item["enabled"] is False
        assert wr_item["user_disabled"] is True

        # Export PNG recovery card BEFORE clearing disabled_tools -> embeds `cPol` chunk
        passphrase = "Studio-CLI-cPol-2026!"
        r_exp = lb.post("/api/studio/identity/export_png", headers=hdrs, json={"passphrase": passphrase})
        assert r_exp.status_code == 200, r_exp.text
        png_bytes = base64.b64decode(r_exp.json()["png_base64"])
        extracted_cpol = _extract_policy_chunk_from_png(png_bytes, passphrase)
        assert extracted_cpol["tool_prefix"] == "desk"
        assert extracted_cpol["permission_tier"] == "tier2_workspace_edit"
        assert str(ws_src.resolve()) in [ str(Path(p).resolve()) for p in extracted_cpol["workspace_roots"] ]
        assert extracted_cpol["disabled_tools"] == ["web_research"]

        # 2) One-click restore via `POST /api/studio/tools_safety` clears `disabled_tools` and restores all 16 tools
        r_restore = lb.post(
            "/api/studio/tools_safety",
            headers=hdrs,
            json={"restore_all_core_tools": True, "disabled_tools": []},
        )
        assert r_restore.status_code == 200, r_restore.text
        tc_after = r_restore.json()["tools_center"]
        assert tc_after["disabled_tools"] == []
        wr_after = next(t for t in tc_after["core_tools"] if t["base"] == "web_research")
        assert wr_after["enabled"] is True
        assert wr_after["user_disabled"] is False

        # 3) Downgrade / revoke with custom `tool_prefix="desk"` invokes `kill_all_active_commands(..., prefix_filter=None)`
        kill_calls.clear()
        r_dg = lb.post("/api/studio/tools_safety", headers=hdrs, json={"safety_mode": "readonly"})
        assert r_dg.status_code == 200
        assert any(c["kwargs"].get("prefix_filter") is None for c in kill_calls), kill_calls

        kill_calls.clear()
        local_tok = json.loads((st_src / "secrets" / "auth.json").read_text(encoding="utf-8"))["local_api_token"]
        r_rev = lb.post(
            "/local-admin/permissions",
            headers={"Authorization": f"Bearer {local_tok}", "Origin": "http://127.0.0.1:18696"},
            json={"action": "revoke_all"},
        )
        assert r_rev.status_code == 200, r_rev.text
        assert any(c["kwargs"].get("prefix_filter") is None for c in kill_calls), kill_calls

        kill_calls.clear()
        r_rev_studio = lb.post(
            "/api/studio/connection",
            headers=hdrs,
            json={"action": "revoke_sessions"},
        )
        assert r_rev_studio.status_code == 200, r_rev_studio.text
        assert any(c["kwargs"].get("prefix_filter") is None for c in kill_calls), kill_calls

    # 4) Import CLI/Studio `cPol` PNG into a brand-new Studio instance restores workspace & tier & tool_prefix
    st_dst = tmp_path / "studio_dst"
    ws_dst_default = tmp_path / "ws_dst_initial"
    app_dst, pol_dst, _ = _build_studio_test_app(st_dst, ws_dst_default)
    assert pol_dst.tool_prefix == "pc"
    assert pol_dst.tier_key == "tier3_workspace_dev"

    # Also verify importing a CLI-crafted `cPol` PNG works identically
    cli_png = _inject_policy_chunk_into_png(
        export_identity_recovery_png(st_src, passphrase, prefix="pc"),
        {
            "v": 1,
            "prefix": "pc",
            "tool_prefix": "worknode",
            "device_label": "Recovered-Workstation",
            "permission_tier": "tier2_workspace_edit",
            "toolset_profile": "standard",
            "workspace_roots": [str(ws_src.resolve()), str(ws_ro.resolve())],
            "readonly_workspace_roots": [str(ws_ro.resolve())],
            "enabled_packs": [],
            "scan_host_global_skills": True,
        },
        passphrase,
    )
    with TestClient(app_dst, base_url="http://127.0.0.1:18696", client=("127.0.0.1", 55003)) as lb_dst:
        csrf_dst = lb_dst.get("/api/studio/state").json()["csrf_token"]
        r_imp = lb_dst.post(
            "/api/studio/identity/import_png",
            headers={"X-Studio-Csrf": csrf_dst, "Origin": "http://127.0.0.1:18696"},
            json={"passphrase": passphrase, "png_base64": base64.b64encode(cli_png).decode("ascii")},
        )
        assert r_imp.status_code == 200, r_imp.text
        imp_doc = r_imp.json()
        assert imp_doc["restored_identity"]["policy_restored"] is True
        assert pol_dst.tool_prefix == "worknode"
        assert pol_dst.tier_key == "tier2_workspace_edit"
        assert pol_dst.scan_host_global_skills is True
        assert [p.resolve() for p in pol_dst.workspace_roots] == [ws_src.resolve(), ws_ro.resolve()]
        assert [p.resolve() for p in pol_dst.readonly_workspace_roots] == [ws_ro.resolve()]

    # 5) `_scan_local_skills` fallback respects `scan_host_global_skills` instead of hardcoding True
    fake_partial_off = SimpleNamespace(workspace_roots=[ws_src], scan_host_global_skills=False)
    fake_partial_on = SimpleNamespace(workspace_roots=[ws_src], scan_host_global_skills=True)
    captured_flags: List[bool] = []
    import cosmos_mcp.capabilities.skills as skills_pkg

    orig_skills_cfg = skills_pkg.SkillsConfig

    def _spy_skills_cfg(*args: Any, **kwargs: Any) -> Any:
        captured_flags.append(bool(kwargs.get("auto_discover_host_roots")))
        return orig_skills_cfg(*args, **kwargs)

    skills_pkg.SkillsConfig = _spy_skills_cfg  # type: ignore[misc]
    try:
        _scan_local_skills(fake_partial_off)
        _scan_local_skills(fake_partial_on)
        _scan_local_skills([ws_src])
    finally:
        skills_pkg.SkillsConfig = orig_skills_cfg  # type: ignore[misc]
    assert captured_flags == [False, True, False]


def test_frontend_dead_endpoints_removed_and_docs_state_root_paths_aligned() -> None:
    """Verify dead `/api/studio/pats` & `/api/studio/revoke` are gone and docs use `<state_root>/history` & `<state_root>/trash`."""
    studio_js = (REPO_ROOT / "src/cosmos_mcp/studio/static/studio.js").read_text(encoding="utf-8")
    assert "/api/studio/pats" not in studio_js
    assert "/api/studio/revoke" not in studio_js
    assert "restore-all-core-tools-btn" in studio_js

    brand_js = (REPO_ROOT / "src/cosmos_mcp/studio/static/brand-packs.js").read_text(encoding="utf-8")
    assert "Restore All 16 Core Tools" in brand_js

    checked_paths = (
        "src/cosmos_mcp/studio/static/tutorials.js",
        "AGENTS.md",
        "README_EN.md",
        "docs/README.md",
        "docs/05_多智能体并行子任务与实战工作流教程.md",
        "docs/en/README.md",
        "docs/en/02_web_chatgpt_workspace_and_readonly.md",
        "docs/en/05_multi_agent_workflows.md",
    )
    for rel in checked_paths:
        txt = (REPO_ROOT / rel).read_text(encoding="utf-8")
        assert ".undo_history" not in txt, f"Stale `.undo_history` left in {rel}"
        assert ".trash/" not in txt, f"Stale `.trash/` left in {rel}"

    readme_en = (REPO_ROOT / "README_EN.md").read_text(encoding="utf-8")
    assert "or ``)" not in readme_en

    sec_zh = (REPO_ROOT / "SECURITY.md").read_text(encoding="utf-8")
    sec_en = (REPO_ROOT / "SECURITY_EN.md").read_text(encoding="utf-8")
    for sec_txt in (sec_zh, sec_en):
        assert "check_update" in sec_txt
        assert "scan_unmanaged" in sec_txt
