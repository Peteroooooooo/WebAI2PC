from __future__ import annotations

import asyncio
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
from types import SimpleNamespace

import pytest

from cosmos_mcp.capabilities.skills.lock_and_sync import SkillPackageManager
from cosmos_mcp.capabilities.skills.models import SkillsConfig
from cosmos_mcp.core import fs as fs_ops
from cosmos_mcp.core import fs_tx, memory, patch, path_heal, proc, sandbox_hook, search_nav
from cosmos_mcp.core.config import LiveRuntimePolicy
from cosmos_mcp.core.guard import WorkspaceGuard, has_ntfs_ads_stream
from cosmos_mcp.packs import desktop as desktop_pack
from cosmos_mcp.protocol.dispatcher import KernelDispatcher, SafetyBand, ToolSpec, is_band_permitted_by_scopes
from cosmos_mcp.protocol.ergonomics import SessionSidebandTracker
from cosmos_mcp.protocol.skill_renderer import render_skill_markdown
from cosmos_mcp.protocol.tools import build_core_tools

CREATE_NO_WINDOW = 0x08000000 if sys.platform == "win32" else 0


def _make_dispatcher(ws_dir: Path, st_dir: Path, *, prefix: str = "pc") -> tuple[LiveRuntimePolicy, KernelDispatcher, list[ToolSpec]]:
    guard = WorkspaceGuard(
        workspace_roots=[ws_dir],
        restrict_to_workspace=True,
        state_root=st_dir,
        tool_prefix=prefix,
    )
    proc_mgr = proc.ProcessManager(guard=guard, state_root=st_dir)
    pol = LiveRuntimePolicy(
        tier_key="tier3_workspace_dev",
        workspace_roots=[ws_dir],
        cfg_path=st_dir / "config" / "service.json",
        state_root=st_dir,
        guard=guard,
    )
    disp = KernelDispatcher(pol)
    specs, hooks = build_core_tools(guard=guard, proc_mgr=proc_mgr, policy=pol)
    disp.register_tools(specs)
    for hk in hooks:
        disp.add_execution_hook(hk)
    return pol, disp, specs


def _make_junction_or_symlink(link_path: Path, target_dir: Path) -> None:
    if sys.platform == "win32":
        r = subprocess.run(
            ["cmd.exe", "/c", "mklink", "/J", str(link_path), str(target_dir)],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            creationflags=CREATE_NO_WINDOW,
        )
        assert r.returncode == 0, r.stderr.decode("utf-8", errors="replace")
    else:
        os.symlink(str(target_dir), str(link_path), target_is_directory=True)


def test_01_restore_latest_skips_symlink_and_undo_stack_consistency(tmp_path: Path) -> None:
    ws_dir = tmp_path / "ws_trash"
    st_dir = tmp_path / "st_trash"
    ext_target = tmp_path / "junc_target"
    ws_dir.mkdir()
    st_dir.mkdir()
    ext_target.mkdir()
    (ext_target / "keep.txt").write_text("keep\n", encoding="utf-8")

    guard = WorkspaceGuard([ws_dir], tier="L3", restrict_to_workspace=True, state_root=st_dir)

    # 1) Create and edit an ordinary file `kept.py`, then create and trash an ordinary file `del.txt`
    kept = ws_dir / "kept.py"
    fs_ops.write_file(kept, "x = 1\n", guard=guard)
    fs_ops.edit_file(kept, old_text="x = 1", new_text="x = 2", guard=guard)
    assert kept.read_text(encoding="utf-8") == "x = 2\n"

    del_file = ws_dir / "del.txt"
    del_file.write_text("restore_me\n", encoding="utf-8")
    tr_reg = fs_ops.manage_files(guard, action="trash", path=del_file)
    assert tr_reg["ok"] is True
    assert not del_file.exists()

    # 2) Create and trash a symlink/junction AFTER `del.txt`
    junc = ws_dir / "linked_dir"
    _make_junction_or_symlink(junc, ext_target)
    tr_lnk = fs_ops.manage_files(guard, action="trash", path=junc)
    assert tr_lnk["ok"] is True
    assert tr_lnk.get("is_link_or_junction") is True

    # 3) `undo` with empty path MUST NOT silently roll back `kept.py` (`x = 2` -> `x = 1`)
    undo_res = fs_ops.manage_files(guard, action="undo")
    assert undo_res["ok"] is False
    assert undo_res.get("is_link_or_junction") is True
    assert kept.read_text(encoding="utf-8") == "x = 2\n"

    # 4) `restore` with default `trash_id='latest'` skips `linked_dir` and restores `del.txt`
    rest_reg = fs_ops.manage_files(guard, action="restore", trash_id="latest")
    assert rest_reg["ok"] is True, rest_reg
    assert del_file.is_file() and del_file.read_text(encoding="utf-8") == "restore_me\n"

    # 5) Now only the symlink metadata record remains: `latest` and explicit symlink `trash_id` return clear errors
    rest_only_lnk = fs_ops.manage_files(guard, action="restore", trash_id="latest")
    assert rest_only_lnk["ok"] is False
    assert rest_only_lnk.get("is_link_or_junction") is True

    rest_explicit_lnk = fs_ops.manage_files(guard, action="restore", trash_id=tr_lnk["trash_id"])
    assert rest_explicit_lnk["ok"] is False
    assert rest_explicit_lnk.get("is_link_or_junction") is True


def test_02_drive_root_workspace_hash_and_memory_redaction_pruning(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root_anchor = Path(tmp_path.anchor)
    h_tx = fs_tx.compute_workspace_hash(root_anchor)
    h_mem = memory._compute_workspace_hash(root_anchor)
    assert len(h_tx) == 16
    assert h_tx == h_mem
    if sys.platform == "win32":
        drv = tmp_path.drive  # e.g. "E:"
        assert fs_tx.compute_workspace_hash(drv) == h_tx
        assert fs_tx.compute_workspace_hash(drv + "/") == h_tx
        assert memory._compute_workspace_hash(drv + "\\") == h_tx

    ws_dir = tmp_path / "ws_mem"
    st_dir = tmp_path / "st_mem"
    ws_dir.mkdir()
    st_dir.mkdir()
    pol = SimpleNamespace(redact_project_secrets=True)
    guard = WorkspaceGuard([ws_dir], tier="L3", state_root=st_dir, policy=pol)
    db_file = st_dir / "history" / "test_mem.sqlite3"

    raw_mcp_tok = "cmcp_1234567890abcdefghijklmnop"
    raw_api_key = "sk-proj1234567890abcdefghijklmnop"
    post_res = memory.run_workspace_memory(
        action="post",
        topic=f"Token {raw_mcp_tok}",
        content=f"Key {raw_api_key}",
        guard=guard,
        db_path=db_file,
    )
    assert post_res["ok"] is True
    assert raw_mcp_tok not in post_res["entry"]["topic"]
    assert raw_api_key not in post_res["entry"]["content"]
    assert "[REDACTED_MCP_TOKEN]" in post_res["entry"]["topic"]
    assert "[REDACTED_API_CREDENTIAL]" in post_res["entry"]["content"]

    # Verify raw secret was NEVER persisted to disk SQLite
    conn = sqlite3.connect(str(db_file))
    try:
        row = conn.execute("SELECT topic, content FROM memory_entries WHERE id = ?", (post_res["id"],)).fetchone()
        assert row is not None
        assert raw_mcp_tok not in row[0]
        assert raw_api_key not in row[1]
    finally:
        conn.close()

    # High-frequency `record_auto_activity` enforces `MAX_ROWS_RETAINED` pruning
    monkeypatch.setattr(memory, "MAX_ROWS_RETAINED", 12)
    for idx in range(25):
        ok = memory.record_auto_activity(
            "edit_file",
            str(ws_dir / f"f_{idx}.py"),
            f"step {idx} {raw_mcp_tok}",
            guard=guard,
            db_path=db_file,
        )
        assert ok is True

    conn2 = sqlite3.connect(str(db_file))
    try:
        total_rows = conn2.execute("SELECT COUNT(*) FROM memory_entries").fetchone()[0]
        assert total_rows == 12
        leaked = conn2.execute(
            "SELECT COUNT(*) FROM memory_entries WHERE content LIKE ?", (f"%{raw_mcp_tok}%",)
        ).fetchone()[0]
        assert leaked == 0
    finally:
        conn2.close()


def test_03_patch_state_root_v4a_optimistic_lock_redacted_redo_and_pypdf(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ws_dir = tmp_path / "ws_patch"
    st_dir = tmp_path / "st_patch"
    ws_dir.mkdir()
    st_dir.mkdir()
    guard = WorkspaceGuard([ws_dir], tier="L3", restrict_to_workspace=True, state_root=st_dir)

    f1 = ws_dir / "mod.py"
    f_del = ws_dir / "obsolete.py"
    f1.write_text("val = 1\n", encoding="utf-8")
    f_del.write_text("old = True\n", encoding="utf-8")

    # 1) Single patch & V4A delete use `<state_root>/{trash,staging}`, NOT `<state_root>/history/<hash>/{trash,staging}`
    r_p = fs_ops.edit_file(f1, old_text="val = 1", new_text="val = 2", guard=guard)
    assert r_p["ok"] is True

    v4a_del = "*** Begin Patch\n*** Delete File: obsolete.py\n*** End Patch"
    r_v4a = fs_ops.edit_file(patch_text=v4a_del, guard=guard)
    assert r_v4a["ok"] is True, r_v4a
    assert (st_dir / "trash").is_dir()
    for hist_sub in (st_dir / "history").glob("*"):
        assert not (hist_sub / "trash").exists()
        assert not (hist_sub / "staging").exists()

    # 2) `edit_file(patch_text=...)` enforces non-empty `expected_sha256` -> `ERR_EXPECTED_SHA256_MISMATCH`
    v4a_upd = "*** Begin Patch\n*** Update File: mod.py\n@@\n-val = 2\n+val = 3\n*** End Patch"
    bad_sha = fs_ops.edit_file(path=f1, patch_text=v4a_upd, expected_sha256="0" * 64, guard=guard)
    assert bad_sha["ok"] is False
    assert bad_sha["error_code"] == "ERR_EXPECTED_SHA256_MISMATCH"
    assert f1.read_text(encoding="utf-8") == "val = 2\n"

    real_sha = hashlib.sha256(f1.read_bytes()).hexdigest()
    good_sha = fs_ops.edit_file(path=f1, patch_text=v4a_upd, expected_sha256=real_sha, guard=guard)
    assert good_sha["ok"] is True, good_sha
    assert f1.read_text(encoding="utf-8") == "val = 3\n"

    # 3) V4A `*** Add File:` and `Move` destinations enforce `_check_redacted_placeholder_writeback`
    v4a_add_red = '*** Begin Patch\n*** Add File: leaked.py\n+KEY = "[REDACTED_API_CREDENTIAL]"\n*** End Patch'
    res_add_red = fs_ops.edit_file(patch_text=v4a_add_red, guard=guard)
    assert res_add_red["ok"] is False
    assert res_add_red["error_code"] == "ERR_REDACTED_PLACEHOLDER_WRITEBACK"
    assert not (ws_dir / "leaked.py").exists()

    v4a_move_to_red = (
        "*** Begin Patch\n*** Update File: mod.py\n*** Move to: moved_mod.py\n@@\n-val = 3\n"
        '+val = "[REDACTED_SECRET]"\n*** End Patch'
    )
    res_mv_to_red = fs_ops.edit_file(patch_text=v4a_move_to_red, guard=guard)
    assert res_mv_to_red["ok"] is False
    assert res_mv_to_red["error_code"] == "ERR_REDACTED_PLACEHOLDER_WRITEBACK"

    src_with_red = ws_dir / "raw_src.txt"
    src_with_red.write_text("token=[REDACTED_MCP_TOKEN]\n", encoding="utf-8")
    v4a_mv_file = "*** Begin Patch\n*** Move File: raw_src.txt -> final_cfg.txt\n*** End Patch"
    res_mv_file = fs_ops.edit_file(patch_text=v4a_mv_file, guard=guard)
    assert res_mv_file["ok"] is False
    assert res_mv_file["error_code"] == "ERR_REDACTED_PLACEHOLDER_WRITEBACK"

    # 4) `"redo"` in `MANAGE_FILES_ACTIONS` + undo/redo roundtrip
    assert "redo" in fs_ops.MANAGE_FILES_ACTIONS
    u_res = fs_ops.manage_files(guard, action="undo", path=f1)
    assert u_res["ok"] is True and f1.read_text(encoding="utf-8") == "val = 2\n"
    rd_res = fs_ops.manage_files(guard, action="redo", path=f1)
    assert rd_res["ok"] is True and f1.read_text(encoding="utf-8") == "val = 3\n"

    # 5) `pypdf>=6.0.0` error message alignment
    monkeypatch.setitem(sys.modules, "pypdf", None)
    dummy_pdf = ws_dir / "compressed.pdf"
    dummy_pdf.write_bytes(b"%PDF-1.7\n1 0 obj\n<< /Filter /FlateDecode /Length 4 >>\nstream\n\x78\x9c\x03\x00\nendstream\nendobj\n%%EOF")
    with pytest.raises(RuntimeError, match=r"pypdf>=6\.0\.0"):
        fs_ops.extract_pdf_text_readonly(dummy_pdf)


def test_04_path_heal_blocks_cross_subdir_substitution_and_returns_suggested_paths(tmp_path: Path) -> None:
    ws_dir = tmp_path / "my_proj"
    (ws_dir / "sub_a").mkdir(parents=True)
    (ws_dir / "sub_b").mkdir(parents=True)
    (ws_dir / "pkg").mkdir(parents=True)
    (ws_dir / "sub_b" / "foo.py").write_text("SUB_B = True\n", encoding="utf-8")
    (ws_dir / "pkg" / "bar.py").write_text("PKG_TOP = True\n", encoding="utf-8")
    st_dir = tmp_path / "st_heal"
    st_dir.mkdir()
    guard = WorkspaceGuard([ws_dir], tier="L3", restrict_to_workspace=True, state_root=st_dir)

    # 1) Missing `sub_a/foo.py` MUST NOT silently return `sub_b/foo.py`
    r_miss = fs_ops.read_file("sub_a/foo.py", guard=guard)
    assert r_miss["ok"] is False
    assert r_miss["error_code"] == "ERR_FILE_NOT_FOUND"
    assert "sub_b/foo.py" in r_miss["suggested_paths"]

    # 2) Missing nested `pkg/pkg/bar.py` MUST NOT collapse to `pkg/bar.py`
    r_nested = fs_ops.read_file("pkg/pkg/bar.py", guard=guard)
    assert r_nested["ok"] is False
    assert r_nested["error_code"] == "ERR_FILE_NOT_FOUND"
    assert "pkg/bar.py" in r_nested["suggested_paths"]

    # 3) Same-path duplicated root prefix (`my_proj/sub_b/foo.py`) and case/separator still heal cleanly
    r_pref = fs_ops.read_file("my_proj/sub_b/foo.py", guard=guard)
    assert r_pref["ok"] is True
    assert "SUB_B = True" in r_pref["content"]

    r_case = fs_ops.read_file("Sub_B\\FOO.py", guard=guard)
    assert r_case["ok"] is True
    assert "SUB_B = True" in r_case["content"]


def test_05_write_file_strict_shrink_and_unread_guards_decoupled_and_policy_driven(tmp_path: Path) -> None:
    ws_dir = tmp_path / "ws_erg"
    st_dir = tmp_path / "st_erg"
    ws_dir.mkdir()
    st_dir.mkdir()

    pol, disp, specs = _make_dispatcher(ws_dir, st_dir, prefix="pc")
    pol.strict_shrink_guard = False
    pol.strict_unread_guard = False

    specs_by_name = {s.base_name: s for s in specs}
    wf_props = specs_by_name["write_file"].input_schema["properties"]
    assert "strict_shrink_guard" in wf_props["allow_shrink"]["description"]
    assert "strict_unread_guard" in wf_props["overwrite_unread"]["description"]

    f_default = ws_dir / "default_ok.py"
    f_default.write_text("# padding line\n" * 30 + "v = 1\n", encoding="utf-8")

    # 1) Default policy (`strict_* = False`): unread + >50% shrink succeeds with non-blocking warnings
    res1, is_err1 = asyncio.run(
        disp.call_tool_raw("pc_write_file", {"path": str(f_default), "content": "v = 2\n", "caller": "s1"})
    )
    assert not is_err1 and res1["ok"] is True
    assert res1.get("shrink_warning") is True
    assert res1.get("unread_overwrite_warning") is True

    # 2) `strict_unread_guard = True`: `allow_shrink=True` MUST NOT bypass `overwrite_unread=False`!
    pol.strict_unread_guard = True
    pol.strict_shrink_guard = False
    f_unread = ws_dir / "unread_strict.py"
    f_unread.write_text("# padding line\n" * 30 + "u = 1\n", encoding="utf-8")

    res_blk_unread, _ = asyncio.run(
        disp.call_tool_raw(
            "pc_write_file",
            {"path": str(f_unread), "content": "u = 2\n", "allow_shrink": True, "overwrite_unread": False, "caller": "s2"},
        )
    )
    assert res_blk_unread["ok"] is False
    assert res_blk_unread.get("unread_overwrite_blocked") is True

    res_ok_unread, _ = asyncio.run(
        disp.call_tool_raw(
            "pc_write_file",
            {"path": str(f_unread), "content": "u = 2\n", "overwrite_unread": True, "caller": "s2"},
        )
    )
    assert res_ok_unread["ok"] is True

    # 3) `strict_shrink_guard = True`: blocks >50% shrink until `allow_shrink=True`
    pol.strict_unread_guard = False
    pol.strict_shrink_guard = True
    f_shrink = ws_dir / "shrink_strict.py"
    f_shrink.write_text("# padding line\n" * 30 + "s = 1\n", encoding="utf-8")

    res_blk_shrink, _ = asyncio.run(
        disp.call_tool_raw(
            "pc_write_file",
            {"path": str(f_shrink), "content": "s = 2\n", "allow_shrink": False, "caller": "s3"},
        )
    )
    assert res_blk_shrink["ok"] is False
    assert res_blk_shrink.get("blocked_shrink") is True

    res_ok_shrink, _ = asyncio.run(
        disp.call_tool_raw(
            "pc_write_file",
            {"path": str(f_shrink), "content": "s = 2\n", "allow_shrink": True, "caller": "s3"},
        )
    )
    assert res_ok_shrink["ok"] is True


def test_06_guard_audit_jsonl_and_ads_colon_false_positives(tmp_path: Path) -> None:
    ws_dir = tmp_path / "ws_guard"
    st_dir = tmp_path / "st_guard"
    ws_dir.mkdir()
    st_dir.mkdir()
    guard = WorkspaceGuard([ws_dir], tier="L3", restrict_to_workspace=True, state_root=st_dir)
    guard_l4 = WorkspaceGuard([ws_dir], tier="L4", restrict_to_workspace=False, state_root=st_dir)

    # 1) `audit.jsonl` is protected across path, shell, and Python AST, while `my_audit.jsonl` in workspace is allowed
    assert guard.check_path_access(ws_dir / "audit.jsonl", mode="write") is not None
    assert guard.check_path_access(ws_dir / "my_audit.jsonl", mode="write") is None
    assert guard.check_command_pipelock("echo hacked > audit.jsonl", cwd=str(ws_dir), is_python_code=False) is not None
    assert (
        guard.check_command_pipelock(
            "from pathlib import Path\nPath('audit.jsonl').write_text('x')\n",
            cwd=str(ws_dir),
            is_python_code=True,
        )
        is not None
    )

    # 2) Benign colons NEVER trigger false-positive NTFS ADS blocks
    for benign in (
        "http://127.0.0.1:8080/healthz",
        "https://example.com/file.txt:tag",
        "127.0.0.1:8080",
        "C:\\",
        "C:",
        ":memory:",
        "caller:sub-fix-w1a",
        "mcp:tools",
    ):
        assert has_ntfs_ads_stream(benign, for_command_token=False) is False, benign
        assert has_ntfs_ads_stream(benign, for_command_token=True) is False, benign

    py_benign = (
        "from pathlib import Path\n"
        "cfg: dict[str, str] = {'url': 'https://example.com:8443/a', 'addr': '127.0.0.1:8080'}\n"
        "arr = [1, 2, 3, 4][1:3]\n"
        "root = Path('C:\\\\')\n"
    )
    assert guard_l4.check_command_pipelock(py_benign, cwd=str(ws_dir), is_python_code=True) is None
    assert (
        guard.check_command_pipelock(
            'python -c "x: dict[str, int] = {\'a\': 1}; print(list(range(5))[1:4])"',
            cwd=str(ws_dir),
            is_python_code=False,
        )
        is None
    )

    # 3) Real named ADS streams (`filename.ext:stream` & `::$DATA`) ARE blocked
    for real_ads in (
        "secret.txt:hidden",
        str(ws_dir / "notes.md") + ":Zone.Identifier",
        "doc.txt::$DATA",
    ):
        assert has_ntfs_ads_stream(real_ads, for_command_token=True) is True, real_ads
        if sys.platform == "win32":
            assert guard.check_path_access(real_ads, mode="read") is not None


def test_07_proc_sandbox_hook_l4_readonly_roots_batch_probe_and_find_files(tmp_path: Path) -> None:
    ws_dir = tmp_path / "ws_main"
    ro_dir = tmp_path / "ws_readonly"
    other_l4_dir = tmp_path / "l4_free_dir"
    st_dir = tmp_path / "st_hook"
    for d in (ws_dir, ro_dir, other_l4_dir, st_dir, st_dir / "secrets", st_dir / "config", st_dir / "state"):
        d.mkdir(parents=True, exist_ok=True)
    (st_dir / "secrets" / "auth.json").write_text('{"secret": 1}', encoding="utf-8")
    (st_dir / "config" / "service.json").write_text('{"tier": "L4"}', encoding="utf-8")
    (st_dir / "state" / "oauth.sqlite3").write_text("db", encoding="utf-8")
    (ro_dir / "ref.txt").write_text("readonly_ref\n", encoding="utf-8")

    # 1) `proc.py` keeps hook off by default, and passes `readonly_workspace_roots` + enables L4 state/ro protection when enabled
    guard_l4 = WorkspaceGuard(
        [ws_dir],
        readonly_workspace_roots=[ro_dir],
        tier="L4",
        restrict_to_workspace=False,
        state_root=st_dir,
    )
    default_env = proc.build_subprocess_env(cwd=ws_dir, guard=guard_l4, enable_sandbox_hook=None)
    assert "COSMOS_L3_STATE_ROOT" not in default_env

    hook_env = proc.build_subprocess_env(cwd=ws_dir, guard=guard_l4, enable_sandbox_hook=True)
    assert hook_env.get("COSMOS_L3_RESTRICT_WS") == "0"
    assert str(ro_dir.resolve()).lower() in hook_env.get("COSMOS_L3_READONLY_WORKSPACES", "").lower()
    hook_env["PYTHONDONTWRITEBYTECODE"] = "1"

    probe_l4_code = (
        "import pathlib, sys\n"
        f"free_f = pathlib.Path({str(other_l4_dir / 'ok.txt')!r})\n"
        "free_f.write_text('l4_ok', encoding='utf-8')\n"
        "blocked = []\n"
        f"for sp in [{str(st_dir / 'secrets' / 'auth.json')!r}, {str(st_dir / 'config' / 'service.json')!r}, {str(st_dir / 'state' / 'oauth.sqlite3')!r}]:\n"
        "    try:\n"
        "        open(sp, 'r').close()\n"
        "    except PermissionError:\n"
        "        blocked.append('sr')\n"
        "try:\n"
        f"    open({str(ro_dir / 'ref.txt')!r}, 'w').close()\n"
        "except PermissionError as e:\n"
        "    if 'ERR_READONLY_WORKSPACE' in str(e):\n"
        "        blocked.append('ro')\n"
        "assert blocked == ['sr', 'sr', 'sr', 'ro'], blocked\n"
        "print('L4_HOOK_OK')\n"
    )
    py_console = proc.resolve_console_python(sys.executable)
    r_sub = subprocess.run(
        [py_console, "-B", "-c", probe_l4_code],
        cwd=str(ws_dir),
        env=hook_env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        creationflags=CREATE_NO_WINDOW,
    )
    assert r_sub.returncode == 0, (r_sub.stdout, r_sub.stderr)
    assert "L4_HOOK_OK" in r_sub.stdout
    assert (other_l4_dir / "ok.txt").read_text(encoding="utf-8") == "l4_ok"

    # 2) `BATCH_PROBE_RUNNER_SCRIPT` blocks browser `User Data` and named ADS streams
    fake_chrome_ud = tmp_path / "AppData" / "Local" / "Google" / "Chrome" / "User Data"
    fake_chrome_ud.mkdir(parents=True)
    chrome_state = fake_chrome_ud / "Local State"
    chrome_state.write_text("{}", encoding="utf-8")

    probe_payload = {
        "proj": str(ws_dir),
        "ws_roots": [str(ws_dir)],
        "restrict_ws": False,
        "state_root": str(st_dir),
        "protect_host_credentials": True,
        "code": (
            "errs = []\n"
            f"try:\n    open({str(chrome_state)!r}, 'r').close()\n"
            "except PermissionError:\n    errs.append('chrome_ud')\n"
            f"try:\n    open({(str(ws_dir / 'a.txt') + ':secret')!r}, 'r').close()\n"
            "except PermissionError:\n    errs.append('named_ads')\n"
            "except FileNotFoundError:\n    pass\n"
            "RESULT = errs\n"
        ),
    }
    env_probe = dict(os.environ)
    env_probe["PYTHONDONTWRITEBYTECODE"] = "1"
    r_bp = subprocess.run(
        [py_console, "-B", "-c", sandbox_hook.BATCH_PROBE_RUNNER_SCRIPT],
        input=json.dumps(probe_payload),
        cwd=str(ws_dir),
        env=env_probe,
        capture_output=True,
        text=True,
        creationflags=CREATE_NO_WINDOW,
    )
    assert r_bp.returncode == 0, (r_bp.stdout, r_bp.stderr)
    bp_out = json.loads(r_bp.stdout)
    assert bp_out["ok"] is True
    expected_probe_blocks = ["chrome_ud", "named_ads"] if sys.platform == "win32" else ["chrome_ud"]
    for tag in expected_probe_blocks:
        assert tag in bp_out["result"]

    # 3) `find_files` returns `.gitignore`, `.env.example`, and files named `build` / `target`, while skipping noise dirs
    (ws_dir / ".gitignore").write_text("*.pyc\n", encoding="utf-8")
    (ws_dir / ".env.example").write_text("FOO=bar\n", encoding="utf-8")
    (ws_dir / "build").write_text("#!/bin/sh\n", encoding="utf-8")
    (ws_dir / "target").write_text("manifest\n", encoding="utf-8")
    (ws_dir / ".git").mkdir()
    (ws_dir / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    (ws_dir / "node_modules").mkdir()
    (ws_dir / "node_modules" / "pkg.js").write_text("", encoding="utf-8")

    ff_res = search_nav.find_files(path=ws_dir, max_depth=3, guard=guard_l4)
    assert ff_res["ok"] is True
    found_names = {e["rel_path"] for e in ff_res["entries"]}
    assert ".gitignore" in found_names
    assert ".env.example" in found_names
    assert "build" in found_names
    assert "target" in found_names
    assert not any(
        n in (".git", "node_modules") or n.startswith((".git/", "node_modules/"))
        for n in found_names
    )


def test_08_skill_renderer_mcp_tools_scope_skills_undo_history_and_cua_mode(tmp_path: Path) -> None:
    ws_dir = tmp_path / "ws_proto"
    st_dir = tmp_path / "st_proto"
    ws_dir.mkdir()
    st_dir.mkdir()

    pol, disp, _ = _make_dispatcher(ws_dir, st_dir, prefix="desk")

    # 1) `render_skill_markdown` uses canonical `name: cosmos-mcp-guide` & documents multimodal/lock/routing contracts
    md = render_skill_markdown(disp, pol)
    assert "name: cosmos-mcp-guide\n" in md
    for token in (
        "crop_box",
        "pages",
        "render",
        "task_mode_howto",
        'encoding="base64"',
        'mode="append_base64"',
        "expected_sha256",
        "ERR_OFFICE_FILE_LOCKED",
        'target="auto"',
    ):
        assert token in md, f"Missing `{token}` in rendered skill markdown"

    # 2) `is_band_permitted_by_scopes` recognizes `mcp:tools` across all bands
    for band in (SafetyBand.READONLY, SafetyBand.WORKSPACE_WRITE, SafetyBand.WORKSPACE_EXEC, SafetyBand.HOST_ADMIN):
        sp = ToolSpec(base_name=f"t_{band.value}", handler=lambda: {}, safety_band=band)
        assert is_band_permitted_by_scopes(sp, ["mcp:tools"]) is True
    assert len(disp.active_tool_specs(scopes=["mcp:tools"])) == 16
    assert all(sp.safety_band == SafetyBand.READONLY for sp in disp.active_tool_specs(scopes=["server:read"]))
    prev_mb = dict(getattr(pol, "mindboard_policy", {}) or {})
    try:
        setattr(pol, "mindboard_policy", {**prev_mb, "mode": "collab"})
        assert len(disp.active_tool_specs(scopes=["mcp:tools"])) == 17
        assert all(sp.safety_band == SafetyBand.READONLY for sp in disp.active_tool_specs(scopes=["server:read"]))
    finally:
        setattr(pol, "mindboard_policy", prev_mb)

    # 3) `SkillsConfig.undo_dir()` aligns to `<state_root>/history` while reading legacy `.undo_history`
    sk_cfg = SkillsConfig(state_root=st_dir, workspace_roots=(ws_dir,), auto_discover_host_roots=False)
    assert sk_cfg.undo_dir() == (st_dir / "history").resolve()

    leg_trash_dir = st_dir / ".undo_history" / "trash" / "trash_legacy_demo"
    leg_trash_dir.mkdir(parents=True)
    (leg_trash_dir / "SKILL.md").write_text(
        "---\nname: legacy-demo\ndescription: legacy test skill\n---\n# Legacy\n",
        encoding="utf-8",
    )
    leg_idx = st_dir / ".undo_history" / "trash_index.json"
    orig_skill_dest = sk_cfg.managed_skills_store() / "legacy-demo"
    leg_idx.write_text(
        json.dumps(
            [
                {
                    "trash_id": "trash_legacy_demo",
                    "skill_name": "legacy-demo",
                    "scope": "managed",
                    "original_path": str(orig_skill_dest),
                    "trash_path": str(leg_trash_dir),
                    "trashed_at": "2026-11-30T00:00:00Z",
                }
            ]
        ),
        encoding="utf-8",
    )
    pkg_mgr = SkillPackageManager(config=sk_cfg)
    listed = pkg_mgr.list_trashed_skills()
    assert any(it["trash_id"] == "trash_legacy_demo" for it in listed["items"])
    restored = pkg_mgr.restore_trashed_skill("trash_legacy_demo")
    assert restored["ok"] is True and (orig_skill_dest / "SKILL.md").is_file()

    # 4) `packs/desktop.py` rejects `foreground_physical` regardless of platform
    cua = desktop_pack.CuaWindowPackPlugin(guard=pol.guard, policy=pol, state_root=st_dir)
    fg_res = cua.cua_window(action="list_windows", delivery_mode="foreground_physical")
    assert fg_res["ok"] is False
    assert fg_res["error_code"] == "ERR_UNSUPPORTED_DELIVERY_MODE"
