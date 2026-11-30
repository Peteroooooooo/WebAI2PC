from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
import sys
from typing import Any, Dict

from starlette.testclient import TestClient

from cosmos_mcp.core import fs as fs_ops
from cosmos_mcp.core import path_heal, proc, sandbox_hook
from cosmos_mcp.core.config import LiveRuntimePolicy
from cosmos_mcp.core.guard import WorkspaceGuard, canonical_realpath, has_ntfs_ads_stream
from cosmos_mcp.launcher import app as app_mod
from cosmos_mcp.launcher import cli as cli_mod
from cosmos_mcp.protocol import transport as tr_mod


def test_01_python_ast_colon_literals_and_str_replace_no_ads_false_positives(tmp_path: Path) -> None:
    ws_root = tmp_path / "web"
    st_root = tmp_path / "state_dom02_1"
    for sub in ("q02", "q03", "q05", "q08"):
        (ws_root / sub).mkdir(parents=True, exist_ok=True)
    st_root.mkdir(parents=True, exist_ok=True)

    guard = WorkspaceGuard([ws_root], tier="L3", restrict_to_workspace=True, state_root=st_root)

    # 1) Direct `has_ntfs_ads_stream` checks on all DOM-02 false-positive strings (raw & workspace-joined)
    dom02_benign = [
        "2025-06-18T00:00:00Z",
        "2025-06-18T00:00Z",
        ":$H$",
        "A1:$H$10",
        "$A$1:$H$",
        "Sheet1!A1:$H$10",
        "2026-10-14T23:59:59Z",
        "javascript:alert(1)",
        "<a href='java\tscript:alert(1)'>click</a>",
        '<svg><a xlink:href="javascript:alert(1)"><text>x</text></a></svg>',
    ]
    for s in dom02_benign:
        assert has_ntfs_ads_stream(s, for_command_token=False) is False, s
        assert has_ntfs_ads_stream(s, for_command_token=True) is False, s
        joined = str(ws_root / "q08" / s)
        assert has_ntfs_ads_stream(joined, for_command_token=False) is False, joined

    # 2) Python AST checks across q02, q03, q05, q08 including `.replace(old, new)` & file writes
    q02_code = (
        "from datetime import datetime\n"
        "ts = '2025-06-18T00:00:00Z'\n"
        "iso = ts.replace('Z', '+00:00')\n"
        "dt = datetime.fromisoformat(iso)\n"
        "with open('out_q02.txt', 'w', encoding='utf-8') as f:\n"
        "    f.write(ts)\n"
    )
    q03_code = (
        "formula = '=SUM(A1:$H$10)'\n"
        "col_tail = ':$H$'\n"
        "fixed = col_tail.replace('$H$', '$D$')\n"
        "rng = 'A1:$H$10'.replace('10', '20')\n"
    )
    q05_code = (
        "window_start = '2026-10-10T09:00:00Z'\n"
        "window_end = '2026-10-14T23:59:59Z'\n"
        "norm_end = window_end.replace('Z', '+00:00')\n"
    )
    q08_code = (
        "payloads = [\n"
        "    'javascript:alert(1)',\n"
        "    \"<a href='java\\tscript:alert(1)'>click</a>\",\n"
        "    '<svg><a xlink:href=\"javascript:alert(1)\"><text>x</text></a></svg>',\n"
        "]\n"
        "cleaned = [p.replace('\\t', '') for p in payloads]\n"
        "with open('sanitized.html', 'w', encoding='utf-8') as fh:\n"
        "    fh.write('\\n'.join(cleaned))\n"
    )
    for sub, code in (("q02", q02_code), ("q03", q03_code), ("q05", q05_code), ("q08", q08_code)):
        err = guard.check_command_pipelock(code, cwd=str(ws_root / sub), is_python_code=True)
        assert err is None, (sub, err)

    # Zero spurious `ntfs_ads_write_blocked` or `workspace_boundary_write_blocked` side-effect events
    sec_log = st_root / "logs" / "security_events.jsonl"
    if sec_log.is_file():
        events = [json.loads(ln)["event"] for ln in sec_log.read_text(encoding="utf-8").splitlines() if ln.strip()]
        assert "ntfs_ads_write_blocked" not in events
        assert "workspace_boundary_write_blocked" not in events

    # 3) Genuine `Path.replace(target)` & outside-workspace / protected-audit mutations remain blocked
    assert (
        guard.check_command_pipelock(
            "from pathlib import Path\np = Path('audit.jsonl')\np.replace('bak.jsonl')\n",
            cwd=str(ws_root / "q02"),
            is_python_code=True,
        )
        is not None
    )
    assert (
        guard.check_command_pipelock(
            "from pathlib import Path\nPath('safe.txt').replace('../../escaped.txt')\n",
            cwd=str(ws_root / "q02"),
            is_python_code=True,
        )
        is not None
    )


def test_02_q06_cpp_extension_build_toolchain_include_lib_flags_allowed(tmp_path: Path) -> None:
    ws_q06 = tmp_path / "web" / "q06"
    st_root = tmp_path / "state_dom02_2"
    ws_q06.mkdir(parents=True, exist_ok=True)
    st_root.mkdir(parents=True, exist_ok=True)

    guard = WorkspaceGuard([ws_q06], tier="L3", restrict_to_workspace=True, state_root=st_root)
    home = Path.home()
    pyenv_inc = home / ".pyenv" / "pyenv-win" / "versions" / "3.12.4" / "Include"
    pyenv_libs = home / ".pyenv" / "pyenv-win" / "versions" / "3.12.4" / "libs"
    conda_inc = home / "miniconda3" / "include"

    # Verbatim q06 C++ extension compile with stderr null redirect and `-I` / `-L` pointing to `.pyenv`
    if sys.platform == "win32":
        q06_cmd = (
            f'taskkill /F /PID 81568 2>nul & g++ -O3 -march=native -shared -static -std=c++17 '
            f'-I"{pyenv_inc}" fast_networkx\\_vf2pp.cpp -L"{pyenv_libs}" -lpython312 '
            f'-o fast_networkx\\_vf2pp.cp312-win_amd64.pyd'
        )
    else:
        q06_cmd = (
            f'kill -9 81568 2>/dev/null ; g++ -O3 -march=native -shared -std=c++17 '
            f'-I"{pyenv_inc}" -I"/usr/include/python3.12" fast_networkx/_vf2pp.cpp '
            f'-L"{pyenv_libs}" -lpython312 -o fast_networkx/_vf2pp.so'
        )
    assert guard.check_destructive_command(q06_cmd, cwd=str(ws_q06)) is None

    # Unquoted `-I<path>` and stdout log redirection inside workspace also allowed
    q06_unquoted = (
        f'g++ -O3 -shared -I{conda_inc} ext.cpp -o build/ext.so > build.log 2>&1'
    )
    assert guard.check_destructive_command(q06_unquoted, cwd=str(ws_q06)) is None

    # Mutating toolchain paths via redirection, `-o`, or `cp` destination MUST still be blocked
    assert guard.check_destructive_command(f'echo pwn > "{pyenv_inc / "Python.h"}"', cwd=str(ws_q06)) is not None
    assert guard.check_destructive_command(f'g++ evil.cpp -o "{pyenv_libs / "evil.pyd"}"', cwd=str(ws_q06)) is not None
    assert guard.check_destructive_command(f'cp evil.h "{pyenv_inc / "Python.h"}"', cwd=str(ws_q06)) is not None


def test_03_path_heal_no_cross_subdir_filename_leakage(tmp_path: Path) -> None:
    ws_root = tmp_path / "web"
    outside_dir = tmp_path / "arena" / "e2e_s2_hier" / "worker"
    st_root = tmp_path / "state_dom02_3"
    for d in (
        ws_root / "q01" / "app",
        ws_root / "q02" / "worker",
        ws_root / "q04" / "app",
        ws_root / "q07",
        outside_dir,
        st_root,
    ):
        d.mkdir(parents=True, exist_ok=True)

    (ws_root / "q01" / "app" / "sessions.py").write_text("S = 1\n", encoding="utf-8")
    (ws_root / "q04" / "app" / "recovery.py").write_text("R = 1\n", encoding="utf-8")
    (ws_root / "q07" / "cracker.py").write_text("C = 1\n", encoding="utf-8")
    (ws_root / "q02" / "worker" / "processor_core.py").write_text("P = 1\n", encoding="utf-8")

    guard_l3 = WorkspaceGuard([ws_root], tier="L3", restrict_to_workspace=True, state_root=st_root)

    # 1) Missing `processor.py` at parent workspace or `q02/processor.py` NEVER leaks `q07/cracker.py`, `q01/app/sessions.py`, `q04/app/recovery.py`
    r_parent = fs_ops.read_file("processor.py", guard=guard_l3)
    assert r_parent["ok"] is False
    assert r_parent.get("suggested_paths", []) == []
    assert "cracker.py" not in r_parent["error"]
    assert "sessions.py" not in r_parent["error"]

    r_q02 = fs_ops.read_file("q02/processor.py", guard=guard_l3)
    assert r_q02["ok"] is False
    assert r_q02.get("suggested_paths", []) == []

    # 2) Outside-workspace L4 read of missing `arena/e2e_s2_hier/worker/processor.py` NEVER scans `ws_root`
    guard_l4 = WorkspaceGuard([ws_root], tier="L4", restrict_to_workspace=False, state_root=st_root)
    cands_ext = path_heal.suggest_did_you_mean(outside_dir / "processor.py", guard=guard_l4)
    assert cands_ext == []

    # 3) Same-directory close typo (`q02/worker/processr_core.py`) still suggests `q02/worker/processor_core.py`
    r_same = fs_ops.read_file("q02/worker/processr_core.py", guard=guard_l3)
    assert r_same["ok"] is False
    assert "q02/worker/processor_core.py" in r_same.get("suggested_paths", [])


def test_04_isolated_tmp_configurable_hook_audit_target_path_wire_and_busy_guard(tmp_path: Path) -> None:
    ws_a = tmp_path / "ws_a"
    ws_b = tmp_path / "ws_b"
    (ws_a / "q02").mkdir(parents=True, exist_ok=True)
    (ws_a / "q05").mkdir(parents=True, exist_ok=True)
    ws_b.mkdir(parents=True, exist_ok=True)
    (ws_a / "hello.txt").write_text("hello world\n", encoding="utf-8")
    st_root = tmp_path / "state_dom02_4"
    st_root.mkdir(parents=True, exist_ok=True)

    # 1) Per-subproject/scope isolated TMP/TEMP under `state/tmp_l3_sandbox/runs/`
    guard = WorkspaceGuard([ws_a], tier="L3", restrict_to_workspace=True, state_root=st_root)
    env_q02_1 = proc.build_subprocess_env(cwd=ws_a / "q02", guard=guard)
    env_q02_2 = proc.build_subprocess_env(cwd=ws_a / "q02", guard=guard)
    env_q05 = proc.build_subprocess_env(cwd=ws_a / "q05", guard=guard)
    assert env_q02_1["TMP"] == env_q02_2["TMP"]
    assert env_q02_1["TMP"] != env_q05["TMP"]
    assert "runs" in Path(env_q02_1["TMP"]).parts
    assert Path(env_q02_1["TMP"]).is_dir() and Path(env_q05["TMP"]).is_dir()

    env_hook_q02 = sandbox_hook.prepare_l3_sandbox_env(
        {}, [ws_a], st_root, restrict_to_workspace=True, enable_audit_hook=True, session_scope="q02"
    )
    env_hook_q05 = sandbox_hook.prepare_l3_sandbox_env(
        {}, [ws_a], st_root, restrict_to_workspace=True, enable_audit_hook=True, session_scope="q05"
    )
    assert env_hook_q02["TMP"] != env_hook_q05["TMP"]
    assert env_hook_q02["COSMOS_L3_ALLOW_TMP"] == env_hook_q05["COSMOS_L3_ALLOW_TMP"]

    # 2) User-configurable `enable_sandbox_hook` + `expected_policy_revision` + Studio ASGI audit/busy checks
    init_res = cli_mod.ensure_standalone_state(
        st_root,
        port=18961,
        prefix="pc",
        tier_key="L3",
        workspace_roots=[str(ws_a)],
        tunnel_mode="local",
    )
    app = app_mod.create_standalone_app(
        state_dir=str(st_root),
        port=18961,
        prefix="pc",
        public_url="http://127.0.0.1:18961",
        tunnel_mode="local",
    )

    with TestClient(app, base_url="http://127.0.0.1:18961", client=("127.0.0.1", 50000)) as client:
        disp = app.state.dispatcher
        pol: LiveRuntimePolicy = disp.policy
        assert pol.enable_sandbox_hook is False

        # Toggle `enable_sandbox_hook` via `/api/studio/tools-safety`
        st_snap = client.get("/api/studio/state").json()
        csrf_tok = st_snap.get("local_admin_csrf") or st_snap.get("csrf_token") or ""
        tok_hdr = {
            "Authorization": f"Bearer {init_res['local_api_token']}",
            "Origin": "http://127.0.0.1:18961",
        }
        r_ts = client.post(
            "/api/studio/tools-safety",
            json={"enable_sandbox_hook": True, "csrf_token": csrf_tok},
            headers=tok_hdr,
        )
        assert r_ts.status_code == 200 and r_ts.json()["ok"] is True, r_ts.text
        assert pol.enable_sandbox_hook is True
        env_with_pol_hook = proc.build_subprocess_env(cwd=ws_a / "q02", guard=pol.guard)
        assert env_with_pol_hook.get("COSMOS_L3_RESTRICT_WS") == "1"

        r_ts_off = client.post(
            "/api/studio/tools-safety",
            json={"enable_sandbox_hook": False, "csrf_token": csrf_tok},
            headers=tok_hdr,
        )
        assert r_ts_off.status_code == 200 and pol.enable_sandbox_hook is False

        # Execute successful & failed tool calls and verify `audit.jsonl` records normalized `target_path`
        res_ok, is_err_ok = asyncio.run(disp.call_tool_raw("pc_read_file", {"path": "hello.txt", "caller": "c1"}))
        assert not is_err_ok and res_ok["ok"] is True
        res_miss, is_err_miss = asyncio.run(disp.call_tool_raw("pc_read_file", {"path": "missing_xyz.txt", "caller": "c1"}))
        assert is_err_miss and res_miss["ok"] is False

        audit_file = st_root / "logs" / "audit.jsonl"
        audit_rows = [json.loads(ln) for ln in audit_file.read_text(encoding="utf-8").splitlines() if ln.strip()]
        ok_rows = [r for r in audit_rows if r.get("base_name") == "read_file" and r.get("ok") is True]
        err_rows = [r for r in audit_rows if r.get("base_name") == "read_file" and r.get("ok") is False]
        assert ok_rows and Path(ok_rows[-1]["target_path"]) == canonical_realpath(ws_a / "hello.txt")
        assert err_rows and Path(err_rows[-1]["target_path"]) == canonical_realpath(ws_a / "missing_xyz.txt")

        # 3) `_append_mcp_wire_record` handles non-JSON types (`Path`, `set`) and lone UTF-16 surrogates cleanly
        import types

        dummy_ctx = types.SimpleNamespace(
            session_hint="s_test",
            is_loopback=True,
            is_remote=False,
            client_platform="Google Gemini",
        )
        tr_mod._append_mcp_wire_record(
            pol,
            {"method": "POST", "path": "/mcp", "headers": [(b"user-agent", b"Google-MCP/1.0")]},
            dummy_ctx,
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "pc_read_file", "arguments": {"path": "a\ud800b"}}}).encode("utf-8", errors="surrogatepass"),
            200,
            "application/json",
            b'{"jsonrpc":"2.0","id":1,"result":{"ok":true}}',
        )
        # Also verify direct Path/set fallback via append_audit_log
        proc.append_audit_log(audit_file, {"tool": "custom", "extra_obj": Path("x"), "bad_surrogate": "x\ud800y"})
        wire_file = st_root / "logs" / "mcp_wire.jsonl"
        assert wire_file.is_file()
        wire_rows = [json.loads(ln) for ln in wire_file.read_text(encoding="utf-8").splitlines() if ln.strip()]
        assert wire_rows and wire_rows[-1]["tool_name"] == "pc_read_file"

        # 4) Optimistic concurrency (`expected_policy_revision`) & `--if-idle` / `if_idle` busy protection
        cur_rev = pol.policy_revision
        r_conflict = client.post(
            "/local-admin/permissions",
            json={"action": "set_workspace", "workspace": str(ws_b), "expected_policy_revision": cur_rev + 999},
            headers=tok_hdr,
        )
        assert r_conflict.status_code == 409
        assert r_conflict.json()["error_code"] == "ERR_POLICY_REVISION_CONFLICT"

        # Simulate active inflight tool call -> `if_idle=True` returns 409 without mutating workspace
        disp._inflight_count = 2
        try:
            r_busy = client.post(
                "/local-admin/permissions",
                json={"action": "set_workspace", "workspace": str(ws_b), "if_idle": True},
                headers=tok_hdr,
            )
            assert r_busy.status_code == 409
            assert r_busy.json()["error_code"] == "ERR_INSTANCE_BUSY"
            assert "--state-dir" in r_busy.json()["multi_instance_hint"]
            assert [canonical_realpath(p) for p in pol.workspace_roots] == [canonical_realpath(ws_a)]

            # External `service.json` overwrite while busy emits `concurrent_config_override_while_busy`
            cli_mod.ensure_standalone_state(
                st_root,
                port=18961,
                prefix="pc",
                workspace_roots=[str(ws_b)],
                tunnel_mode="local",
            )
            pol.refresh(force=True)
        finally:
            disp._inflight_count = 0

        sec_events = [
            json.loads(ln)
            for ln in (st_root / "logs" / "security_events.jsonl").read_text(encoding="utf-8").splitlines()
            if ln.strip()
        ]
        assert any(ev["event"] == "concurrent_config_override_while_busy" for ev in sec_events)
