from __future__ import annotations

"""Targeted regression suite for Track 3 holistic stability upgrade:
1. Stateless `ctx_rev` session hash capsule (A/B/C/D four-way determinism, multimodal image, error parent dir, `edits`/`paths`).
2. Atomic file transactions (`undo`/`redo` non-symlink `os.replace`), POSIX `flock` release order, `pre_read_bytes` zero-second-read,
   `.redo/` + trash + `bg_jobs` physical cleanup, Office 64MB/128MB ZipBomb fuse, multi-chunk & symbol link/redacted guards,
   multi-workspace `disallow_overwrite`, V4A `*** End Patch` literal safety, `rg --no-config` `rc==1` `.gitignore` safety,
   POSIX sentinel `-1` abnormal exit code, and `asyncio.to_thread` `_LAST_KILL_DIAGNOSTICS` propagation.
3. Studio console UX closure (fixed viewport toast, top-of-tools project rules group + workbench jump chip, primary inline tree picker,
   unified `只读参考目录`, PAT `<select>` right padding, `state_root` in `get_autostart_status`, `reset_l4_on_reboot`, dual stop actions,
   and `brand-packs.js` `ZH_TO_EN` parity).
4. Bilingual `README.md` / `README_EN.md` project rules auto-discovery documentation.
"""

import asyncio
import base64
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
from typing import Optional
import zipfile
import zlib

import pytest
from starlette.testclient import TestClient

from cosmos_mcp.core import code as ast_intel, fs as file_ops, fs_io, fs_tx, patch as patch_ops, proc as proc_ops, search_nav
from cosmos_mcp.core.config import LiveRuntimePolicy
from cosmos_mcp.core.contracts import CTX_REV_CORE_TOOLS, CTX_REV_DESCRIPTION
from cosmos_mcp.core.guard import WorkspaceGuard
from cosmos_mcp.launcher.app import create_standalone_app
from cosmos_mcp.protocol.dispatcher import KernelDispatcher
from cosmos_mcp.protocol.ergonomics import SessionSidebandTracker
from cosmos_mcp.protocol.tools import build_core_tools

REPO_ROOT = Path(__file__).resolve().parents[1]
CREATE_NO_WINDOW = 0x08000000 if sys.platform == "win32" else 0


def _make_1x1_png_bytes() -> bytes:
    sig = b"\x89PNG\r\n\x1a\n"
    ihdr_data = struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)
    ihdr = struct.pack(">I", len(ihdr_data)) + b"IHDR" + ihdr_data + struct.pack(">I", zlib.crc32(b"IHDR" + ihdr_data) & 0xFFFFFFFF)
    raw_px = zlib.compress(b"\x00\xff\x00\x00")
    idat = struct.pack(">I", len(raw_px)) + b"IDAT" + raw_px + struct.pack(">I", zlib.crc32(b"IDAT" + raw_px) & 0xFFFFFFFF)
    iend = struct.pack(">I", 0) + b"IEND" + struct.pack(">I", zlib.crc32(b"IEND") & 0xFFFFFFFF)
    return sig + ihdr + idat + iend


def _make_minimal_docx_bytes(paragraph_text: str) -> bytes:
    buf = io.BytesIO()
    xml_body = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
        f"<w:body><w:p><w:r><w:t>{paragraph_text}</w:t></w:r></w:p></w:body></w:document>"
    ).encode("utf-8")
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("word/document.xml", xml_payload := xml_body)
    _ = xml_payload
    return buf.getvalue()


def _build_dispatcher_bundle(
    ws_roots: list[Path],
    state_dir: Path,
    tier: str = "tier3_workspace_dev",
    *,
    project_rules_mode: Optional[str] = "auto",
):
    state_dir.mkdir(parents=True, exist_ok=True)
    guard = WorkspaceGuard(
        workspace_roots=ws_roots,
        restrict_to_workspace=(tier != "tier4_full_power"),
        tier=tier,
        state_root=state_dir,
    )
    cfg_p = state_dir / "config" / "service.json"
    pol = LiveRuntimePolicy(
        workspace_roots=ws_roots,
        tier_key=tier,
        state_root=state_dir,
        cfg_path=cfg_p,
        project_rules_mode=project_rules_mode,
        guard=guard,
    )
    pm = proc_ops.ProcessManager(guard=guard, state_root=state_dir)
    disp = KernelDispatcher(pol)
    specs, hooks = build_core_tools(guard=guard, proc_mgr=pm, policy=pol)
    disp.register_tools(specs)
    for hk in hooks:
        disp.add_execution_hook(hk)
    tracker = next(hk for hk in hooks if isinstance(hk, SessionSidebandTracker))
    return disp, pol, tracker


# ---------------------------------------------------------------------------
# 1. Stateless `ctx_rev` Session Hash Capsule (A / B / C / D)
# ---------------------------------------------------------------------------


def test_auto_inject_ctx_rev_tools_schema_and_four_way_stateless_capsule(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("COSMOS_PROJECT_RULES_MODE", raising=False)
    monkeypatch.delenv("COSMOS_MCP_PROJECT_RULES_MODE", raising=False)
    monkeypatch.delenv("COSMOS_AUTO_INJECT_PROJECT_RULES", raising=False)
    monkeypatch.delenv("COSMOS_DISABLE_PROJECT_RULES", raising=False)

    ws = tmp_path / "ws"
    proj_a = ws / "proj_a"
    (proj_a / ".git").mkdir(parents=True)
    (proj_a / "AGENTS.md").write_text("# Proj A v1\nRULE_ALPHA_V1\n", encoding="utf-8")
    (proj_a / "mod.py").write_text("x = 1\n", encoding="utf-8")
    (proj_a / "icon.png").write_bytes(_make_1x1_png_bytes())

    sub_a = proj_a / "sub"
    sub_a.mkdir(parents=True)
    (sub_a / "AGENTS.md").write_text("# Sub A\nRULE_SUB_A\n", encoding="utf-8")
    (sub_a / "leaf.py").write_text("y = 2\n", encoding="utf-8")

    proj_b = ws / "proj_b"
    (proj_b / ".git").mkdir(parents=True)
    (proj_b / "CLAUDE.md").write_text("# Proj B\nRULE_BETA_V1\n", encoding="utf-8")
    (proj_b / "b.py").write_text("b = 3\n", encoding="utf-8")

    disp1, pol1, tracker1 = _build_dispatcher_bundle([ws], tmp_path / "st1")
    fake_now = [1000.0]
    tracker1._clock = lambda: fake_now[0]

    # Verify exact 11 core tools expose `ctx_rev` in inputSchema
    expected_11 = {
        "get_status",
        "find_files",
        "search_code",
        "code_intel",
        "read_file",
        "edit_file",
        "write_file",
        "manage_files",
        "run_command",
        "run_python",
        "batch_probe",
    }
    assert CTX_REV_CORE_TOOLS == expected_11
    tool_dicts = {t["name"]: t for t in disp1.list_tool_dicts()}
    for base_t in expected_11:
        props = tool_dicts[f"pc_{base_t}"]["inputSchema"]["properties"]
        assert props["ctx_rev"] == {"type": "string", "description": CTX_REV_DESCRIPTION}
        assert "ctx_rev" not in (tool_dicts[f"pc_{base_t}"]["inputSchema"].get("required") or [])
    assert "ctx_rev" not in tool_dicts["pc_bg_command"]["inputSchema"]["properties"]

    # Case C1: Unseen session -> top-injects `_project_instructions` + 12-char `ctx_rev`
    r1, err1 = asyncio.run(
        disp1.call_tool_raw("pc_read_file", {"path": str(proj_a / "mod.py")}, session_hint="tok:shared_u1")
    )
    assert not err1
    assert list(r1.keys())[:2] == ["_project_instructions", "ctx_rev"]
    rev_a_v1 = r1["ctx_rev"]
    assert isinstance(rev_a_v1, str) and len(rev_a_v1) == 12
    assert "RULE_ALPHA_V1" in r1["_project_instructions"][0]["content"]

    # Case A: Brand-new restarted server (empty memory!) receives `ctx_rev == rules_rev` -> 100% omits full body!
    disp_reboot, _, tracker_reboot = _build_dispatcher_bundle([ws], tmp_path / "st_reboot")
    assert tracker_reboot.snapshot_project_rules_state()["tracked_sessions_count"] == 0
    r_case_a, err_a = asyncio.run(
        disp_reboot.call_tool_raw(
            "pc_read_file",
            {"path": str(proj_a / "mod.py"), "ctx_rev": rev_a_v1},
            session_hint="tok:shared_u1",
        )
    )
    assert not err_a
    assert list(r_case_a.keys())[0] == "ctx_rev"
    assert r_case_a["ctx_rev"] == rev_a_v1
    assert "_project_instructions" not in r_case_a
    assert "_project_rules_ref" not in r_case_a

    # Case C2: Shared `sess:tok:*` already SEEN without a ticket and `ctx_rev` omitted -> 0-byte silent!
    fake_now[0] += 5.0
    r_case_c_ref, err_c = asyncio.run(
        disp1.call_tool_raw("pc_find_files", {"path": str(proj_a)}, session_hint="tok:shared_u1")
    )
    assert not err_c
    assert "_project_instructions" not in r_case_c_ref
    assert "_project_rules_ref" not in r_case_c_ref
    assert "_project_rules_hint" not in r_case_c_ref
    assert "ctx_rev" not in r_case_c_ref

    # Case B1: Switching sub-project (`proj_b`) with old `ctx_rev != rules_rev` -> injects at key #0 & updates `ctx_rev`!
    r_case_b_switch, err_bs = asyncio.run(
        disp1.call_tool_raw(
            "pc_read_file",
            {"path": str(proj_b / "b.py"), "ctx_rev": rev_a_v1},
            session_hint="tok:shared_u1",
        )
    )
    assert not err_bs
    assert list(r_case_b_switch.keys())[:2] == ["_project_instructions", "ctx_rev"]
    rev_b = r_case_b_switch["ctx_rev"]
    assert rev_b != rev_a_v1 and len(rev_b) == 12
    assert "RULE_BETA_V1" in r_case_b_switch["_project_instructions"][0]["content"]

    # Case B2: Editing `./AGENTS.md` on disk while passing `rev_a_v1` -> injects updated rules at key #0 & updates `ctx_rev`!
    (proj_a / "AGENTS.md").write_text("# Proj A v2\nRULE_ALPHA_V2_UPDATED\n", encoding="utf-8")
    r_case_b_edit, err_be = asyncio.run(
        disp1.call_tool_raw(
            "pc_read_file",
            {"path": str(proj_a / "mod.py"), "ctx_rev": rev_a_v1},
            session_hint="tok:shared_u1",
        )
    )
    assert not err_be
    assert list(r_case_b_edit.keys())[:2] == ["_project_instructions", "ctx_rev"]
    rev_a_v2 = r_case_b_edit["ctx_rev"]
    assert rev_a_v2 != rev_a_v1
    assert "RULE_ALPHA_V2_UPDATED" in r_case_b_edit["_project_instructions"][0]["content"]

    # Multimodal image `read_file`: Case Cseen is 0-byte silent (no ref/ctx_rev overhead), Case A echoes `ctx_rev`
    fake_now[0] += 5.0
    img_c, err_ic = asyncio.run(
        disp1.call_tool_raw("pc_read_file", {"path": str(proj_a / "icon.png")}, session_hint="tok:shared_u1")
    )
    assert not err_ic and isinstance(img_c, list)
    meta_c = json.loads(img_c[0]["text"])
    assert "ctx_rev" not in meta_c
    assert "_project_rules_ref" not in meta_c
    assert "_project_instructions" not in meta_c

    img_a, err_ia = asyncio.run(
        disp1.call_tool_raw(
            "pc_read_file",
            {"path": str(proj_a / "icon.png"), "ctx_rev": rev_a_v2},
            session_hint="tok:shared_u1",
        )
    )
    assert not err_ia and isinstance(img_a, list)
    meta_a = json.loads(img_a[0]["text"])
    assert list(meta_a.keys())[0] == "ctx_rev"
    assert "_project_rules_ref" not in meta_a
    assert "_project_instructions" not in meta_a

    # `edits[*].path`, `paths[*]`, and `is_ok=False` non-existent file inside `sub_a` -> computes stacked `rules_rev`!
    r_err_sub, is_err_sub = asyncio.run(
        disp1.call_tool_raw(
            "pc_edit_file",
            {"edits": [{"path": str(sub_a / "missing_dir" / "nope.py"), "old_text": "a", "new_text": "b"}]},
            session_hint="tok:fresh_err_tok",
        )
    )
    assert is_err_sub is True and r_err_sub["ok"] is False
    assert list(r_err_sub.keys())[:2] == ["_project_instructions", "ctx_rev"]
    assert len(r_err_sub["_project_instructions"]) == 2
    rev_sub = r_err_sub["ctx_rev"]

    r_probe_paths, _ = asyncio.run(
        disp1.call_tool_raw(
            "pc_batch_probe",
            {"code": "RESULT = len(PATHS)", "paths": [str(sub_a / "leaf.py")], "ctx_rev": rev_sub},
            session_hint="tok:fresh_err_tok",
        )
    )
    assert r_probe_paths["ctx_rev"] == rev_sub
    assert "_project_instructions" not in r_probe_paths

    # Case D: Disabling `auto_inject_project_rules` (`-> project_rules_mode="off"`) immediately stops all rules & hints!
    pol1.persist_changes(auto_inject_project_rules=False)
    assert pol1.project_rules_mode == "off"
    assert pol1.auto_inject_project_rules is False
    r_case_d, _ = asyncio.run(
        disp1.call_tool_raw(
            "pc_read_file",
            {"path": str(proj_a / "mod.py"), "ctx_rev": rev_a_v2},
            session_hint="tok:brand_new_off",
        )
    )
    assert "_project_instructions" not in r_case_d
    assert "_project_rules_hint" not in r_case_d
    assert "_project_rules_ref" not in r_case_d
    assert "ctx_rev" not in r_case_d

    # Case E: Out-of-the-box system default is `project_rules_mode == "hint"` (0 body, <220-char hint once, step 2 silent, L3 pull works)
    disp_def, pol_def, _ = _build_dispatcher_bundle([ws], tmp_path / "st_default_hint", project_rules_mode=None)
    assert pol_def.project_rules_mode == "hint"
    assert pol_def.auto_inject_project_rules is False
    r_hint_1, _ = asyncio.run(
        disp_def.call_tool_raw("pc_read_file", {"path": str(proj_a / "mod.py")}, session_hint="tok:hint_u1")
    )
    assert "_project_instructions" not in r_hint_1
    assert list(r_hint_1.keys())[0] == "_project_rules_hint"
    assert len(r_hint_1["_project_rules_hint"]) < 220
    assert "\n" not in r_hint_1["_project_rules_hint"]
    assert "AGENTS.md" in r_hint_1["_project_rules_hint"]

    r_hint_2, _ = asyncio.run(
        disp_def.call_tool_raw("pc_find_files", {"path": str(proj_a)}, session_hint="tok:hint_u1")
    )
    assert "_project_instructions" not in r_hint_2
    assert "_project_rules_hint" not in r_hint_2

    r_hint_l3, _ = asyncio.run(
        disp_def.call_tool_raw("pc_get_status", {"rules_path": str(proj_a)}, session_hint="tok:hint_u1")
    )
    assert r_hint_l3["project_rules_mode"] == "hint"
    assert "RULE_ALPHA_V2_UPDATED" in r_hint_l3["_project_instructions"][0]["content"]


# ---------------------------------------------------------------------------
# 2. Core File Tx, POSIX Lock, ZipBomb, Link/Redacted Guards, Patch, Search & Proc
# ---------------------------------------------------------------------------


def test_core_tools_undo_redo_atomic_no_copy2_redo_cleanup_and_posix_flock_order(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 1) Static check: zero `shutil.copy2` in `undo_last_edit`
    import inspect as py_inspect

    undo_src = py_inspect.getsource(fs_tx.undo_last_edit)
    assert "shutil.copy2" not in undo_src

    # 2) POSIX `CrossProcessFileLock.release` order: `flock(LOCK_UN)` -> `close()`, NEVER `unlink` on POSIX!
    events: list[str] = []

    class _FakeFH:
        def fileno(self) -> int:
            return 99

        def close(self) -> None:
            events.append("close")

    fake_fcntl = type(
        "FakeFcntl",
        (),
        {"LOCK_UN": 8, "flock": staticmethod(lambda fd, op: events.append(f"flock:{fd}:{op}"))},
    )
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setitem(sys.modules, "fcntl", fake_fcntl)
    lock_file = tmp_path / "posix_shared.lock"
    lock_file.write_bytes(b"0")
    lk = fs_tx.CrossProcessFileLock(str(lock_file))
    lk._rlock.acquire()
    lk._depth = 1
    lk._fh = _FakeFH()  # type: ignore[assignment]
    lk._lock_path = lock_file
    lk.release()
    assert events == ["flock:99:8", "close"]
    assert lock_file.exists(), "POSIX lock file must NEVER be unlinked during unlock!"
    monkeypatch.undo()

    # 3) `write_file` passes `pre_read_bytes` to `save_undo_snapshot` (zero second disk read) & `.redo/` physical cleanup
    ws = tmp_path / "ws_tx"
    ws.mkdir(parents=True)
    st = tmp_path / "state_tx"
    guard = WorkspaceGuard(workspace_roots=[ws], state_root=st, tier="L3")
    target = ws / "app.py"
    target.write_bytes(b"v = 1\n")

    seen_pre_read: list[bytes | None] = []
    orig_save_snap = fs_io.save_undo_snapshot

    def _spy_save_snap(p, pre_read_bytes=None, **kw):
        seen_pre_read.append(pre_read_bytes)
        return orig_save_snap(p, pre_read_bytes=pre_read_bytes, **kw)

    monkeypatch.setattr(fs_io, "save_undo_snapshot", _spy_save_snap)
    w_res = fs_io.write_file(target, "v = 2\n", workspace_root=ws, state_root=st, guard=guard)
    assert w_res["ok"] is True
    assert seen_pre_read == [b"v = 1\n"]
    monkeypatch.setattr(fs_io, "save_undo_snapshot", orig_save_snap)

    # Undo creates `.redo/` physical file; Redo pops & deletes `.redo/` physical file; new write clears `.redo/` physical file!
    undo_base = fs_tx.resolve_undo_dir(target, workspace_root=ws, state_root=st, guard=guard)
    redo_dir = undo_base / ".redo"
    u1 = fs_tx.undo_last_edit(target, action="undo", workspace_root=ws, state_root=st, guard=guard)
    assert u1["ok"] is True and target.read_text(encoding="utf-8") == "v = 1\n"
    assert len(list(redo_dir.glob("*"))) == 1

    r1 = fs_tx.undo_last_edit(target, action="redo", workspace_root=ws, state_root=st, guard=guard)
    assert r1["ok"] is True and target.read_text(encoding="utf-8") == "v = 2\n"
    assert list(redo_dir.glob("*")) == []

    # Undo again -> write_file (`_clear_redo_for_path`) + orphan file in `.redo/` -> `prune_undo_snapshots` cleans all!
    assert fs_tx.undo_last_edit(target, action="undo", workspace_root=ws, state_root=st, guard=guard)["ok"] is True
    assert len(list(redo_dir.glob("*"))) == 1
    assert fs_io.write_file(target, "v = 3\n", workspace_root=ws, state_root=st, guard=guard)["ok"] is True
    assert list(redo_dir.glob("*")) == []

    orphan_redo = redo_dir / "orphan_unreferenced.py"
    orphan_redo.write_text("orphan = 1\n", encoding="utf-8")
    pr_res = fs_tx.prune_undo_snapshots(undo_base)
    assert pr_res["evicted_count"] >= 1
    assert not orphan_redo.exists()


def test_core_tools_trash_500_cap_and_bg_jobs_eviction_physical_cleanup(tmp_path: Path) -> None:
    ws = tmp_path / "ws_evict"
    ws.mkdir(parents=True)
    st = tmp_path / "state_evict"
    guard = WorkspaceGuard(workspace_roots=[ws], state_root=st, tier="L3")

    # Seed 500 existing trash records pointing to a physical file in `trash_dir`, then trash 1 more item
    probe_f = ws / "new_victim.txt"
    probe_f.write_text("fresh", encoding="utf-8")
    undo_base = fs_tx.resolve_undo_dir(probe_f, workspace_root=ws, state_root=st, guard=guard)
    undo_base.mkdir(parents=True, exist_ok=True)
    trash_dir = fs_tx.resolve_trash_storage_dir(probe_f, state_root=st, guard=guard)
    trash_dir.mkdir(parents=True, exist_ok=True)
    old_phys = trash_dir / "trash_1000_0001_evicted.txt"
    old_phys.write_text("old_payload", encoding="utf-8")

    seeded = [
        {"trash_id": f"trash_2000_{i:04d}_keep.txt", "original_path": str(ws / f"k{i}.txt"), "trash_path": str(trash_dir / f"keep_{i}"), "ts": 2000 + i}
        for i in range(499)
    ]
    seeded.append(
        {"trash_id": "trash_1000_0001_evicted.txt", "original_path": str(ws / "ev.txt"), "trash_path": str(old_phys), "ts": 1000}
    )
    (undo_base / "trash_index.json").write_text(json.dumps(seeded), encoding="utf-8")

    tr_res = fs_tx.safe_trash_file(probe_f, workspace_root=ws, state_root=st, guard=guard)
    assert tr_res["ok"] is True
    assert not old_phys.exists(), "Evicted >500th trash payload must be physically removed from trash_dir"

    # Seed > MAX_BG_HISTORY_ENTRIES finished jobs in ProcessManager -> oldest physical logs in `logs/bg_jobs/` cleaned!
    pm = proc_ops.ProcessManager(guard=guard, state_root=st)
    bg_dir = pm.bg_logs_dir
    bg_dir.mkdir(parents=True, exist_ok=True)
    old_jid = "bg_oldest_evict"
    old_log = bg_dir / f"{old_jid}.log"
    old_err = bg_dir / f"{old_jid}.err.log"
    old_rc = bg_dir / f"{old_jid}.rc"
    old_log.write_text("out", encoding="utf-8")
    old_err.write_text("err", encoding="utf-8")
    old_rc.write_text("0", encoding="utf-8")

    pm._persisted_jobs[old_jid] = {
        "job_id": old_jid,
        "exit_code": 0,
        "started_at": 1.0,
        "ended_at": 2.0,
        "log_path": str(old_log),
        "err_log_path": str(old_err),
        "rc_path": str(old_rc),
    }
    for i in range(proc_ops.MAX_BG_HISTORY_ENTRIES):
        jid_i = f"bg_newer_{i:03d}"
        pm._persisted_jobs[jid_i] = {
            "job_id": jid_i,
            "exit_code": 0,
            "started_at": 100.0 + i,
            "ended_at": 200.0 + i,
        }
    pm._save_persisted_ledger()
    assert old_jid not in pm._persisted_jobs
    assert not old_log.exists() and not old_err.exists() and not old_rc.exists()


def test_core_tools_office_zipbomb_fuse_link_redacted_guards_and_multiws_disallow_overwrite(tmp_path: Path) -> None:
    ws1 = tmp_path / "ws1"
    ws2 = tmp_path / "ws2"
    outside = tmp_path / "outside"
    ws1.mkdir()
    ws2.mkdir()
    outside.mkdir()
    st = tmp_path / "state_sec"
    disp, pol, _ = _build_dispatcher_bundle([ws1, ws2], st)
    g = pol.guard

    # 1) ZipBomb >64 MiB single entry & >128 MiB cumulative uncompressed in `.docx` / `.xlsx` / `.pptx`
    bomb_docx = ws1 / "bomb_entry.docx"
    with zipfile.ZipFile(bomb_docx, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr("word/document.xml", b"<w:document/>")
    # Patch central directory & local header `file_size` to 65 MiB without writing 65 MiB to disk!
    raw_zip = bytearray(bomb_docx.read_bytes())
    fake_sz = struct.pack("<I", 65 * 1024 * 1024)
    # Local file header uncompressed size at offset 22..26; central directory uncompressed size at cd_offset + 24..28
    raw_zip[22:26] = fake_sz
    cd_idx = raw_zip.index(b"PK\x01\x02")
    raw_zip[cd_idx + 24 : cd_idx + 28] = fake_sz
    bomb_docx.write_bytes(bytes(raw_zip))

    rd_bomb = file_ops.read_file(bomb_docx, guard=g)
    assert rd_bomb["ok"] is False
    assert rd_bomb.get("error_code") == "ERR_OFFICE_ZIP_BOMB"

    ed_bomb = file_ops.edit_docx_text_stdlib(bomb_docx, old_text="a", new_text="b", guard=g)
    assert ed_bomb["ok"] is False
    assert ed_bomb.get("error_code") == "ERR_OFFICE_ZIP_BOMB"

    # Cumulative >128 MiB across 3 entries of 45 MiB each on `.pptx`
    bomb_pptx = ws1 / "bomb_total.pptx"
    with zipfile.ZipFile(bomb_pptx, "w", compression=zipfile.ZIP_STORED) as zf:
        for k in range(1, 4):
            zf.writestr(f"ppt/slides/slide{k}.xml", b"<p:sld/>")
    raw_pz = bytearray(bomb_pptx.read_bytes())
    sz_45m = struct.pack("<I", 45 * 1024 * 1024)
    pos = 0
    while True:
        lf_i = raw_pz.find(b"PK\x03\x04", pos)
        if lf_i < 0:
            break
        raw_pz[lf_i + 22 : lf_i + 26] = sz_45m
        pos = lf_i + 4
    pos = 0
    while True:
        cd_i = raw_pz.find(b"PK\x01\x02", pos)
        if cd_i < 0:
            break
        raw_pz[cd_i + 24 : cd_i + 28] = sz_45m
        pos = cd_i + 4
    bomb_pptx.write_bytes(bytes(raw_pz))
    rd_p_bomb = file_ops.read_file(bomb_pptx, guard=g)
    assert rd_p_bomb["ok"] is False and rd_p_bomb.get("error_code") == "ERR_OFFICE_ZIP_BOMB"

    # 2) Redacted placeholder writeback blocked on `fs.edit_file` multi-chunk AND `code` symbol edits
    py_sec = ws1 / "secrets_cfg.py"
    py_sec.write_text("def get_key():\n    return 'real_token_123'\n", encoding="utf-8")

    mc_red = file_ops.edit_file(
        edits=[{"path": str(py_sec), "old_text": "real_token_123", "new_text": "[REDACTED_API_CREDENTIAL]"}],
        guard=g,
    )
    assert mc_red["ok"] is False and mc_red.get("redacted_placeholder_blocked") is True

    sym_rep_red = ast_intel.replace_symbol_body(
        py_sec, "get_key", "def get_key():\n    return '[REDACTED_SECRET]'\n", guard=g
    )
    assert sym_rep_red["ok"] is False and sym_rep_red.get("redacted_placeholder_blocked") is True

    sym_ins_red = ast_intel.insert_after_symbol(
        py_sec, "get_key", "BACKUP = '[REDACTED_MCP_TOKEN]'\n", guard=g
    )
    assert sym_ins_red["ok"] is False and sym_ins_red.get("redacted_placeholder_blocked") is True

    # Symlink escape blocked on multi-chunk `edit_file` and `replace_symbol_body`
    out_py = outside / "escape.py"
    out_py.write_text("def f():\n    return 1\n", encoding="utf-8")
    link_py = ws1 / "sym_escape.py"
    try:
        os.symlink(str(out_py), str(link_py))
        sym_created = True
    except OSError:
        sym_created = False
    if sym_created:
        assert file_ops.edit_file(edits=[{"path": str(link_py), "old_text": "1", "new_text": "2"}], guard=g)["ok"] is False
        assert ast_intel.replace_symbol_body(link_py, "f", "def f():\n    return 2\n", guard=g)["ok"] is False

    # 3) Multi-workspace `disallow_overwrite` (`overwrite=False`) blocks overwriting existing file in `ws2`!
    ws2_existing = ws2 / "sub_mod.py"
    ws2_existing.write_text("ORIG = True\n", encoding="utf-8")
    ov_res, ov_err = asyncio.run(
        disp.call_tool_raw(
            "pc_write_file",
            {"path": "sub_mod.py", "content": "ORIG = False\n", "overwrite": False},
        )
    )
    assert ov_err is True and ov_res["ok"] is False
    assert ov_res.get("blocked_by_disallow_overwrite") is True
    assert ws2_existing.read_text(encoding="utf-8") == "ORIG = True\n"


def test_core_tools_v4a_end_patch_literal_rg_no_config_rc1_sentinel_neg1_and_kill_diagnostics(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ws = tmp_path / "ws_misc"
    ws.mkdir(parents=True)
    st = tmp_path / "state_misc"
    guard = WorkspaceGuard(workspace_roots=[ws], state_root=st, tier="L3")

    # 1) V4A patch modifying code that contains literal `*** End Patch` & `*** Begin Patch`
    target_py = ws / "parser_sample.py"
    target_py.write_text(
        'def check(line: str) -> bool:\n    return "*** End Patch" in line\n',
        encoding="utf-8",
    )
    v4a_text = (
        "*** Begin Patch\n"
        f"*** Update File: {target_py.name}\n"
        "@@ def check(line: str) -> bool: @@\n"
        ' def check(line: str) -> bool:\n'
        '-    return "*** End Patch" in line\n'
        '+    return line.strip() in ("*** Begin Patch", "*** End Patch")\n'
        "*** End Patch\n"
    )
    ops, perr = patch_ops.parse_v4a_patch(v4a_text)
    assert perr is None and len(ops) == 1
    ap_res = file_ops.edit_file(patch_text=v4a_text, guard=guard)
    assert ap_res["ok"] is True
    assert 'line.strip() in ("*** Begin Patch", "*** End Patch")' in target_py.read_text(encoding="utf-8")

    # 2) `search_nav`: `rg` gets `--no-config` and `rc == 1` on UTF-8 CJK query NEVER triggers `.gitignore`-ignoring Python scan!
    (ws / ".git").mkdir()
    (ws / ".gitignore").write_text("ignored_secret.py\n", encoding="utf-8")
    (ws / "ignored_secret.py").write_text("机密哨兵_GITIGNORED_UTF8 = 1\n", encoding="utf-8")
    (ws / "tracked.py").write_text("normal_code = 1\n", encoding="utf-8")

    captured_rg_cmds: list[list[str]] = []
    orig_sub_run = search_nav.subprocess.run

    def _spy_rg_run(cmd, *a, **kw):
        captured_rg_cmds.append(list(cmd))
        return orig_sub_run(cmd, *a, **kw)

    if search_nav.find_ripgrep_binary():
        monkeypatch.setattr(search_nav.subprocess, "run", _spy_rg_run)
        s_res = search_nav.search_code("机密哨兵_GITIGNORED_UTF8", path=ws, guard=guard)
        monkeypatch.setattr(search_nav.subprocess, "run", orig_sub_run)
        assert captured_rg_cmds and "--no-config" in captured_rg_cmds[0]
        assert s_res["ok"] is True
        assert s_res["engine"] == "ripgrep"
        assert s_res["count"] == 0, "rc==1 must NOT fall back to .gitignore-ignoring pure-Python scan!"

    # 3) POSIX `_BG_SENTINEL_SCRIPT`: when non-child PID disappears without `.rc`, writes `-1` (NOT `0`)!
    posix_sentinel = proc_ops._BG_SENTINEL_SCRIPT.split("\n    else:\n        deadline = time.monotonic() + ttl", 1)[1]
    assert "_write_rc_once(rc_path, -1)" in posix_sentinel
    assert "_write_rc_once(rc_path, 0)" not in posix_sentinel

    # 4) `asyncio.to_thread` preserves `get_last_kill_diagnostics()` on event-loop thread!
    proc_ops._LAST_KILL_DIAGNOSTICS.value = None

    async def _run_cross_thread_kill_diag() -> dict:
        await asyncio.to_thread(proc_ops.terminate_verified_pid_tree, 99999991, "mismatch_token_xyz")
        return proc_ops.get_last_kill_diagnostics()

    diag_res = asyncio.run(_run_cross_thread_kill_diag())
    assert isinstance(diag_res, dict)
    # Dead non-existent PID records `terminated=False` cleanly and is readable on caller thread; test explicit worker write too:
    async def _run_worker_diag_write() -> dict:
        def _worker():
            proc_ops._record_kill_diagnostics(
                terminated=True, pid_reused=False, still_running=[], errors=["sample_note"]
            )

        proc_ops._LAST_KILL_DIAGNOSTICS.value = None
        await asyncio.to_thread(_worker)
        return proc_ops.get_last_kill_diagnostics()

    diag_worker = asyncio.run(_run_worker_diag_write())
    assert diag_worker["terminated"] is True
    assert diag_worker["errors"] == ["sample_note"]


# ---------------------------------------------------------------------------
# 3 & 4. Studio Console UX Closure, Autostart/Dual-Stop, i18n & Bilingual README
# ---------------------------------------------------------------------------


def test_studio_tools_i18n_ux_toast_tree_primary_l4_reboot_dual_stop_and_readmes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    css_txt = (REPO_ROOT / "src" / "cosmos_mcp" / "studio" / "static" / "studio.css").read_text(encoding="utf-8")
    html_txt = (REPO_ROOT / "src" / "cosmos_mcp" / "studio" / "static" / "index.html").read_text(encoding="utf-8")
    js_txt = (REPO_ROOT / "src" / "cosmos_mcp" / "studio" / "static" / "studio.js").read_text(encoding="utf-8")
    routes_txt = (REPO_ROOT / "src" / "cosmos_mcp" / "studio" / "routes.py").read_text(encoding="utf-8")
    bp_txt = (REPO_ROOT / "src" / "cosmos_mcp" / "studio" / "static" / "brand-packs.js").read_text(encoding="utf-8")
    readme_zh = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    readme_en = (REPO_ROOT / "README_EN.md").read_text(encoding="utf-8")

    # 1) Fixed viewport `.toast-banner` & PAT `<select>` right padding
    assert "z-index: 9999;" in css_txt
    assert "max-width: min(420px, calc(100vw - 32px));" in css_txt
    assert "padding: 6px 36px 6px 10px;" in css_txt

    # 2) Unified `只读参考目录` (zero `只读父目录` in routes.py, studio.js, index.html)
    assert "只读父目录" not in routes_txt
    assert "只读父目录" not in js_txt
    assert "只读父目录" not in html_txt
    assert "只读参考目录" in js_txt and "只读参考目录" in routes_txt

    # 3) In-page directory tree picker is primary button in `.wb-ws-add-bar` `.copy-row`, native OS picker is secondary
    assert 'class="btn btn-primary" id="open-tree-picker-btn"' in html_txt
    assert 'class="btn-link-subtle" id="pick-local-folder-btn"' in html_txt
    assert html_txt.index('id="open-tree-picker-btn"') < html_txt.index('id="pick-local-folder-btn"')

    # 4) `project_rules_mode` 3-state UI, `reset_l4_on_reboot` & dual stop buttons + `ZH_TO_EN` parity
    for zh_phrase in (
        "项目上下文与规范",
        "项目规范传递模式（AGENTS.md / AGENT.md / CLAUDE.md）",
        "轻量提醒，AI 主动读取（默认）",
        "首触自动附带全文",
        "完全关闭（不注入也不提醒）",
        "重启后若上次为全盘开发（L4）自动回落工作区开发（L3）",
        "仅本次停止",
        "停止并关闭开机自启",
    ):
        assert f'"{zh_phrase}":' in bp_txt, f"Missing ZH_TO_EN entry for {zh_phrase!r}"

    # 5) Bilingual READMEs include `./AGENTS.md` / `./agent.md` / `./CLAUDE.md` discovery & Studio toggle, zero `---`
    assert "./AGENTS.md" in readme_zh and "./agent.md" in readme_zh and "./CLAUDE.md" in readme_zh
    assert "ctx_rev" in readme_zh and "工具与扩展" in readme_zh
    assert "\n---\n" not in readme_zh
    assert "./AGENTS.md" in readme_en and "./agent.md" in readme_en and "./CLAUDE.md" in readme_en
    assert "ctx_rev" in readme_en and "Tools & Extensions" in readme_en
    assert "\n---\n" not in readme_en

    # 6) Live Studio API verification: `get_autostart_status(state_root=...)`, `reset_l4_on_reboot`, and dual stop
    import cosmos_mcp.studio.routes as studio_routes

    autostart_calls: list[dict] = []
    disable_calls: list[dict] = []

    def _fake_get_autostart(**kw):
        autostart_calls.append(dict(kw))
        return {"enabled": True, "boundary_notice": ""}

    def _fake_disable_autostart(**kw):
        disable_calls.append(dict(kw))
        return {"ok": True, "enabled": False}

    monkeypatch.setattr(studio_routes, "get_autostart_status", _fake_get_autostart)
    monkeypatch.setattr(studio_routes, "disable_autostart", _fake_disable_autostart)

    st_dir = tmp_path / "state_studio_api"
    ws_dir = tmp_path / "ws_studio_api"
    ws_dir.mkdir(parents=True)
    port = 18991
    app = create_standalone_app(
        state_dir=str(st_dir),
        public_url=f"http://127.0.0.1:{port}",
        port=port,
        workspace_roots=[str(ws_dir)],
        tier="tier3_workspace_dev",
    )
    origin_hdr = {"Origin": f"http://127.0.0.1:{port}", "Host": f"127.0.0.1:{port}"}
    with TestClient(app, base_url=f"http://127.0.0.1:{port}", client=("127.0.0.1", 54111)) as client:
        st0 = client.get("/api/studio/state", headers=origin_hdr).json()
        assert autostart_calls and Path(autostart_calls[-1]["state_root"]).resolve() == st_dir.resolve()
        assert st0["reset_l4_on_reboot"] is True
        assert st0["connection"]["reset_l4_on_reboot"] is True
        csrf = st0["csrf_token"]
        post_hdr = {**origin_hdr, "X-Studio-Csrf": csrf}

        # Toggle `reset_l4_on_reboot` -> False via `set_runtime_prefs`
        r_prefs = client.post(
            "/api/studio/connection",
            headers=post_hdr,
            json={"action": "set_runtime_prefs", "keep_awake": True, "autostart": False, "reset_l4_on_reboot": False},
        )
        assert r_prefs.status_code == 200
        d_prefs = r_prefs.json()
        assert d_prefs["reset_l4_on_reboot"] is False
        assert d_prefs["connection"]["reset_l4_on_reboot"] is False

        # Dual stop: 1) `disable_autostart=False` ("仅本次停止") -> does NOT call `disable_autostart` on stop
        disable_calls.clear()
        r_stop_once = client.post(
            "/api/studio/service-control",
            headers=post_hdr,
            json={"action": "stop", "disable_autostart": False, "signal_only": True},
        ).json()
        assert r_stop_once["ok"] is True
        assert r_stop_once["autostart_disabled"] is False
        assert disable_calls == []

        # Dual stop: 2) `disable_autostart=True` ("停止并关闭开机自启") -> calls `disable_autostart(state_root=...)`!
        r_stop_dis = client.post(
            "/api/studio/service-control",
            headers=post_hdr,
            json={"action": "stop", "disable_autostart": True, "signal_only": True},
        ).json()
        assert r_stop_dis["ok"] is True
        assert r_stop_dis["autostart_disabled"] is True
        assert len(disable_calls) == 1
        assert Path(disable_calls[0]["state_root"]).resolve() == st_dir.resolve()
